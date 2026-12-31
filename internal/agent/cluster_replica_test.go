// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestClusterReplicaCheckMasterStaysHealthyWhenMemberFailsOrStale(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")

	// Before any member has acknowledged, the master's own authority check is still healthy.
	if checks := ClusterReplicaChecks(master, time.Minute); len(checks) != 1 || checks[0].Name != clusterReplicaCheck || checks[0].Status != "healthy" || checks[0].Freshness != "fresh" || checks[0].Error != "" {
		t.Fatalf("master check before member ack = %#v, want healthy", checks)
	}

	// An unreachable or failing member must not mark the master itself failed; the error stays on the member's row.
	recordClusterReplicaAck(master, member.State.HostID, protocol.ClusterReplicaStatus{Error: "member-1 could not be reached"})
	if checks := ClusterReplicaChecks(master, time.Minute); len(checks) != 1 || checks[0].Name != clusterReplicaCheck || checks[0].Status != "healthy" || checks[0].Freshness != "fresh" || checks[0].Error != "" {
		t.Fatalf("master check with unreachable member = %#v, want healthy", checks)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	reported := ClusterReplicaMembership(master, &membership)
	memberReported := false
	for _, m := range reported.Members {
		if m.HostID == member.State.HostID {
			memberReported = m.ReplicaError == "member-1 could not be reached" && !m.ReplicaObservedAt.IsZero()
		}
	}
	if !memberReported {
		t.Fatalf("member replica error was not preserved on member row: %#v", reported.Members)
	}

	// A stale member acknowledgement must also leave the master healthy.
	clusterReplicaMu.Lock()
	clusterReplicaAcks[master.dir][member.State.HostID] = protocol.ClusterReplicaStatus{Generation: 1, ReceivedAt: time.Now().UTC().Add(-5 * time.Minute)}
	clusterReplicaMu.Unlock()
	if checks := ClusterReplicaChecks(master, time.Minute); len(checks) != 1 || checks[0].Status != "healthy" || checks[0].Freshness != "fresh" {
		t.Fatalf("master check with stale member ack = %#v, want healthy", checks)
	}

	// By contrast, a master-local storage-lease preparation failure stops every replica push and
	// must surface on the master's own check until preparation succeeds again.
	prevPrepare := prepareClusterStorageLeaseForPush
	t.Cleanup(func() { prepareClusterStorageLeaseForPush = prevPrepare })
	prepareClusterStorageLeaseForPush = func(context.Context, *Store) error {
		return errors.New("this host has not joined every configured sanlock lockspace: foreign lockspace")
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Second); err == nil {
		t.Fatal("push succeeded despite storage lease preparation failure")
	}
	if checks := ClusterReplicaChecks(master, time.Minute); len(checks) != 1 || checks[0].Status != "failed" || !strings.Contains(checks[0].Error, "foreign lockspace") {
		t.Fatalf("master check after local lease preparation failure = %#v, want failed with reason", checks)
	}
	prepareClusterStorageLeaseForPush = func(context.Context, *Store) error { return nil }
	if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Second); err != nil {
		t.Fatalf("push after lease recovery failed: %v", err)
	}
	if checks := ClusterReplicaChecks(master, time.Minute); len(checks) != 1 || checks[0].Status != "healthy" || checks[0].Error != "" {
		t.Fatalf("master check after lease recovery = %#v, want healthy", checks)
	}
}

func memberPeerKeyPEM(t *testing.T, s *Store) string {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	return state.KeyPEM
}

func storedReplica(t *testing.T, s *Store) *clusterReplicaRecord {
	t.Helper()
	record, err := loadClusterReplica(s)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// A full push: the master signs its own durable authority, the member verifies it against
// the cluster CA it already holds, stores it privately, and changes nothing because of it.
func serveMemberPeerCountingPosts(t *testing.T, master, member *Store, posts *atomic.Int32) *httptest.Server {
	t.Helper()
	inner := ClusterPeerHandler(member)
	server := servePeerTLS(t, member, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == clusterReplicaPath {
			posts.Add(1)
		}
		inner.ServeHTTP(w, r)
	}))
	setMemberPeerOrigin(t, master, member.State.HostID, server.URL)
	t.Cleanup(func() { ClearClusterReplicaStateForTest(master); ClearClusterReplicaStateForTest(member) })
	return server
}

// POST is skipped only after this master has a successful POST ack for the member, never
// because the member's GET alone reports a matching generation.
func TestClusterReplicaPushShortCircuitsOnPostAckOnly(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	var posts atomic.Int32
	serveMemberPeerCountingPosts(t, master, member, &posts)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("first push: %v", err)
	}
	if posts.Load() != 1 {
		t.Fatalf("first push POST count = %d, want 1", posts.Load())
	}
	// A restart clears POST acks while the member still holds the replica and GET matches.
	ClearClusterReplicaPostAcksForTest(master)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("push after restart: %v", err)
	}
	if posts.Load() != 2 {
		t.Fatalf("push after restart POST count = %d, want 2", posts.Load())
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("idempotent push: %v", err)
	}
	if posts.Load() != 2 {
		t.Fatalf("idempotent push POST count = %d, want 2", posts.Load())
	}
}

// A steady cluster never re-POSTs, so the skipped push's GET must refresh the member
// acknowledgement timestamp reported on the member row.
func TestClusterReplicaSkippedPushKeepsTheMasterCheckFresh(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	var posts atomic.Int32
	serveMemberPeerCountingPosts(t, master, member, &posts)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("first push: %v", err)
	}
	aged := time.Now().UTC().Add(-2 * time.Minute)
	clusterReplicaMu.Lock()
	ack := clusterReplicaAcks[master.dir][member.State.HostID]
	ack.ReceivedAt = aged
	clusterReplicaAcks[master.dir][member.State.HostID] = ack
	clusterReplicaMu.Unlock()
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("steady push: %v", err)
	}
	if posts.Load() != 1 {
		t.Fatalf("steady push POST count = %d, want 1", posts.Load())
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	reported := ClusterReplicaMembership(master, &membership)
	refreshed := false
	for _, m := range reported.Members {
		if m.HostID == member.State.HostID {
			refreshed = m.ReplicaObservedAt.After(aged) && m.ReplicaError == ""
		}
	}
	if !refreshed {
		t.Fatalf("steady push did not refresh member replica observation: %#v", reported.Members)
	}
	if checks := ClusterReplicaChecks(master, 10*time.Second); len(checks) != 1 || checks[0].Status != "healthy" {
		t.Fatalf("steady master check = %#v", checks)
	}
}

func TestClusterReplicaMemberCheckTracksAuthenticatedObservation(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	var posts atomic.Int32
	serveMemberPeerCountingPosts(t, master, member, &posts)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	record, err := loadClusterReplica(member)
	if err != nil || record == nil {
		t.Fatalf("stored replica = %#v, %v", record, err)
	}
	record.ReceivedAt = time.Now().UTC().Add(-3 * time.Minute)
	if err := saveClusterReplica(member, *record); err != nil {
		t.Fatal(err)
	}
	expiredPoll := record.ReceivedAt.Add(time.Minute)
	clusterReplicaMu.Lock()
	clusterReplicaPolls[member.dir] = expiredPoll
	clusterReplicaMu.Unlock()
	checks := ClusterReplicaChecks(member, 10*time.Second)
	if len(checks) != 1 || checks[0].Status != "unknown" || checks[0].Freshness != "stale" || checks[0].Error == "" {
		t.Fatalf("expired member observation = %#v", checks)
	}
	if !checks[0].ObservedAt.Equal(expiredPoll) {
		t.Errorf("expired check time = %s, want last authenticated observation %s", checks[0].ObservedAt, expiredPoll)
	}

	beforePoll := time.Now().UTC()
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if posts.Load() != 1 {
		t.Fatalf("unchanged replica was posted again: %d POSTs", posts.Load())
	}
	checks = ClusterReplicaChecks(member, 10*time.Second)
	if len(checks) != 1 || checks[0].Status != "healthy" || checks[0].Freshness != "fresh" || checks[0].Error != "" {
		t.Fatalf("polled member observation = %#v", checks)
	}
	if checks[0].ObservedAt.Before(beforePoll) {
		t.Errorf("fresh check reused an old sample: %s before %s", checks[0].ObservedAt, beforePoll)
	}
	repeated := ClusterReplicaChecks(member, 10*time.Second)
	if len(repeated) != 1 || !repeated[0].ObservedAt.Equal(checks[0].ObservedAt) {
		t.Fatalf("reading health invented a new observation: %#v -> %#v", checks, repeated)
	}
	after, err := loadClusterReplica(member)
	if err != nil || after == nil {
		t.Fatalf("stored replica after poll = %#v, %v", after, err)
	}
	if !after.ReceivedAt.Equal(record.ReceivedAt) || after.Digest != record.Digest || after.Replica.Generation != record.Replica.Generation {
		t.Fatalf("poll changed the durable replica: %#v -> %#v", record, after)
	}
}

func TestClusterAuthorityReplicaRoundTrip(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	vlan := protocol.NetworkRegistration{ID: "vlan-100", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Servers", Kind: "vlan", Source: protocol.GuestBridge("nex1", 100), Uplink: "nex1", VLAN: 100, Generation: 1}
	writeAppliedClusterNetwork(t, master, vlan)

	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("push: %v", err)
	}
	record := storedReplica(t, member)
	if record == nil || !record.Verified || record.Replica.Generation != 1 {
		t.Fatalf("stored replica = %#v", record)
	}
	if record.Replica.MemberHostID != member.State.HostID || record.Replica.MasterHostID != master.State.HostID || record.Replica.ClusterID != "cluster-1" {
		t.Fatalf("replica is not addressed to this member: %#v", record.Replica)
	}
	if len(record.Replica.Networks) != 1 || record.Replica.Networks[0].ID != vlan.ID {
		t.Fatalf("replica networks = %#v", record.Replica.Networks)
	}
	if record.Replica.CAKeyWrapped == nil || record.Replica.CAKeyWrapped.Ciphertext == "" {
		t.Fatal("replica carries no wrapped cluster CA key")
	}
	if strings.Contains(record.Replica.CAKeyWrapped.Ciphertext, "PRIVATE KEY") {
		t.Fatal("cluster CA key is not sealed")
	}
	info, err := os.Stat(clusterReplicaFile(member))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("replica file mode = %v (%v)", info, err)
	}

	// The member acted on nothing: its own membership, cluster VM records and networks are
	// exactly what they were, and the replica is not an authority for any of them.
	membership, err := Membership(member)
	if err != nil || membership.MasterHostID != master.State.HostID || len(membership.Members) != 2 {
		t.Fatalf("member membership changed: %#v (%v)", membership, err)
	}
	vms, err := loadClusterVMs(member)
	if err != nil || len(vms.VMs) != 0 {
		t.Fatalf("member adopted cluster VM records: %#v (%v)", vms.VMs, err)
	}
	applied, err := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil || len(applied) != 0 {
		t.Fatalf("member applied a replicated network: %#v (%v)", applied, err)
	}

	// Both sides report it as observed state, and the member's health check is honest.
	status := ClusterReplicaReport(member)
	if status == nil || status.Generation != 1 || status.Digest != record.Digest || !status.Verified {
		t.Fatalf("member replica report = %#v", status)
	}
	reported := ClusterReplicaMembership(master, &membership)
	found := false
	for _, m := range reported.Members {
		if m.HostID == member.State.HostID {
			found = m.ReplicaGeneration == 1 && m.ReplicaDigest == record.Digest && !m.ReplicaObservedAt.IsZero()
		}
	}
	if !found {
		t.Fatalf("master did not report the member's acknowledged replica: %#v", reported.Members)
	}
	for _, check := range ClusterReplicaChecks(member, time.Minute) {
		if check.Name != clusterReplicaCheck || check.Status != "healthy" {
			t.Fatalf("member replica check = %#v", check)
		}
	}
	for _, check := range ClusterReplicaChecks(master, time.Minute) {
		if check.Status != "healthy" {
			t.Fatalf("master replica check = %#v", check)
		}
	}

	// Re-pushing an unchanged authority is idempotent: the generation does not move and
	// the member keeps exactly the same content digest.
	if err = PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("second push: %v", err)
	}
	again := storedReplica(t, member)
	if again.Replica.Generation != 1 || again.Digest != record.Digest {
		t.Fatalf("idempotent push changed the replica: %#v", again)
	}

	// A durable authority write advances the generation on the next push.
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-200", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Storage", Kind: "vlan", Source: protocol.GuestBridge("nex1", 200), Uplink: "nex1", VLAN: 200, Generation: 1})
	if err = PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("third push: %v", err)
	}
	next := storedReplica(t, member)
	if next.Replica.Generation != 2 || next.Digest == record.Digest || len(next.Replica.Networks) != 2 {
		t.Fatalf("authority change did not advance the replica: %#v", next.Replica)
	}
}

// Tampering with any replicated record invalidates the signature, and a section that is
// dropped or rewritten is refused rather than stored as a shorter authority.
func TestClusterAuthorityReplicaTamperIsRefused(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-100", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Servers", Kind: "vlan", Source: protocol.GuestBridge("nex1", 100), Uplink: "nex1", VLAN: 100, Generation: 1})
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("push: %v", err)
	}
	good := storedReplica(t, member).Replica
	caller := protocol.ClusterMember{HostID: master.State.HostID}

	tampered := good
	tampered.Networks = append([]protocol.NetworkRegistration(nil), good.Networks...)
	tampered.Networks[0].Uplink = "attacker0"
	sections, err := tampered.SectionDigests()
	if err != nil {
		t.Fatal(err)
	}
	tampered.Sections = sections // even with honest digests, the CA signature fails.
	if _, err := acceptClusterAuthorityReplica(member, caller, tampered); err == nil || !strings.Contains(err.Error(), "not signed by this cluster's CA") {
		t.Fatalf("tampered record accepted: %v", err)
	}

	rewritten := good
	rewritten.Sections = append([]protocol.ClusterReplicaSection(nil), good.Sections...)
	rewritten.Sections[1].SHA256 = strings.Repeat("0", 64)
	if _, err := acceptClusterAuthorityReplica(member, caller, rewritten); err == nil || !strings.Contains(err.Error(), "section digest does not match") {
		t.Fatalf("rewritten section digest accepted: %v", err)
	}

	truncated := good
	truncated.Sections = good.Sections[:len(good.Sections)-1]
	if _, err := acceptClusterAuthorityReplica(member, caller, truncated); err == nil || !strings.Contains(err.Error(), "does not declare every section") {
		t.Fatalf("truncated replica accepted: %v", err)
	}

	foreign := good
	foreign.MemberHostID = "someone-else"
	if _, err := acceptClusterAuthorityReplica(member, caller, foreign); err == nil || !strings.Contains(err.Error(), "addressed to another host") {
		t.Fatalf("replica for another host accepted: %v", err)
	}

	if stored := storedReplica(t, member); stored.Digest == "" || stored.Replica.Networks[0].Uplink != "nex1" {
		t.Fatalf("a refusal replaced the stored replica: %#v", stored.Replica.Networks)
	}
	status := ClusterReplicaReport(member)
	if status == nil || status.Generation != good.Generation {
		t.Fatalf("member replica report after refusals = %#v", status)
	}
}

// The wrapped cluster CA key opens only on the member it was addressed to.
func TestClusterAuthorityReplicaWrapIsMemberOnly(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	first, second := peerStore(t, "member-1", "other-cluster"), peerStore(t, "member-2", "another-cluster")
	joinPeerMember(t, master, first)
	joinPeerMember(t, master, second)
	serveMemberPeer(t, master, first)
	serveMemberPeer(t, master, second)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("push: %v", err)
	}
	firstReplica, secondReplica := storedReplica(t, first).Replica, storedReplica(t, second).Replica
	if firstReplica.CAKeyWrapped.Ciphertext == secondReplica.CAKeyWrapped.Ciphertext {
		t.Fatal("both members received the same wrapped key")
	}
	clusterPeerMu.Lock()
	masterState, err := loadClusterPeer(master)
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	opened, err := unwrapClusterCAKey(memberPeerKeyPEM(t, first), firstReplica)
	if err != nil || opened != masterState.CAKeyPEM {
		t.Fatalf("intended member could not open its wrapped cluster CA key: %v", err)
	}
	if _, err = unwrapClusterCAKey(memberPeerKeyPEM(t, second), firstReplica); err == nil {
		t.Fatal("another member opened a wrapped cluster CA key")
	}
	// The same member cannot replay another generation's wrap either: the key schedule
	// is bound to cluster, member and generation.
	replayed := firstReplica
	replayed.Generation++
	if _, err = unwrapClusterCAKey(memberPeerKeyPEM(t, first), replayed); err == nil {
		t.Fatal("a wrapped cluster CA key opened at another generation")
	}
}

// Generation rules: a lower generation is refused, an equal generation with different
// contents is refused and reported, and an equal generation with the same contents is an
// idempotent acknowledgement.
func TestClusterAuthorityReplicaGenerationRules(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-100", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Servers", Kind: "vlan", Source: protocol.GuestBridge("nex1", 100), Uplink: "nex1", VLAN: 100, Generation: 1})
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("first push: %v", err)
	}
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-200", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Storage", Kind: "vlan", Source: protocol.GuestBridge("nex1", 200), Uplink: "nex1", VLAN: 200, Generation: 1})
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("second push: %v", err)
	}
	current := storedReplica(t, member)
	if current.Replica.Generation != 2 {
		t.Fatalf("stored generation = %d", current.Replica.Generation)
	}
	caller := protocol.ClusterMember{HostID: master.State.HostID}

	signer, err := clusterCASigner(master)
	if err != nil {
		t.Fatal(err)
	}
	older := current.Replica
	older.Generation = 1
	older.Networks = older.Networks[:1]
	if older.Sections, err = older.SectionDigests(); err != nil {
		t.Fatal(err)
	}
	if err = signClusterAuthorityReplica(signer, &older); err != nil {
		t.Fatal(err)
	}
	if _, err = acceptClusterAuthorityReplica(member, caller, older); err == nil || !strings.Contains(err.Error(), "older than the stored replica") {
		t.Fatalf("rollback accepted: %v", err)
	}

	conflicting := current.Replica
	conflicting.Networks = append([]protocol.NetworkRegistration(nil), conflicting.Networks...)
	conflicting.Networks[0].Name = "Renamed elsewhere"
	if conflicting.Sections, err = conflicting.SectionDigests(); err != nil {
		t.Fatal(err)
	}
	if err = signClusterAuthorityReplica(signer, &conflicting); err != nil {
		t.Fatal(err)
	}
	if _, err = acceptClusterAuthorityReplica(member, caller, conflicting); err == nil || !strings.Contains(err.Error(), "already stored with different contents") {
		t.Fatalf("conflicting same-generation replica accepted: %v", err)
	}

	ack, err := acceptClusterAuthorityReplica(member, caller, current.Replica)
	if err != nil || ack.Generation != 2 || ack.Digest != current.Digest || !ack.Verified {
		t.Fatalf("idempotent re-push = %#v (%v)", ack, err)
	}
	if stored := storedReplica(t, member); stored.Replica.Generation != 2 || stored.Digest != current.Digest {
		t.Fatalf("stored replica changed: %#v", stored)
	}
}

// A master that crashes after numbering its authority and before pushing resumes with the
// same generation. The generation never goes backwards and never renumbers unchanged work.
func TestClusterAuthorityGenerationSurvivesCrashBeforePush(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	_, digest, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	first, err := advanceClusterAuthorityGeneration(master, digest)
	if err != nil || first != 1 {
		t.Fatalf("first generation = %d (%v)", first, err)
	}
	// The process is gone here: nothing was pushed. A new one loads the persisted value.
	if err = master.Close(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := OpenStore(master.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reloaded.Close() })
	reloaded.State.HostID, reloaded.State.ClusterID = master.State.HostID, master.State.ClusterID
	_, sameDigest, err := buildClusterAuthorityReplica(reloaded)
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := advanceClusterAuthorityGeneration(reloaded, sameDigest)
	if err != nil || resumed != first {
		t.Fatalf("resumed generation = %d, want %d (%v)", resumed, first, err)
	}
	writeAppliedClusterNetwork(t, reloaded, protocol.NetworkRegistration{ID: "vlan-100", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Servers", Kind: "vlan", Source: protocol.GuestBridge("nex1", 100), Uplink: "nex1", VLAN: 100, Generation: 1})
	_, changed, err := buildClusterAuthorityReplica(reloaded)
	if err != nil {
		t.Fatal(err)
	}
	next, err := advanceClusterAuthorityGeneration(reloaded, changed)
	if err != nil || next != first+1 {
		t.Fatalf("changed generation = %d (%v)", next, err)
	}
	stored, storedDigest, err := ClusterAuthorityGeneration(master)
	if err != nil || stored != next || storedDigest != changed {
		t.Fatalf("persisted generation = %d/%s (%v)", stored, storedDigest, err)
	}
}

// A member that lost its replica, and a member that was unreachable for a push, are both
// caught up from the next tick without the generation moving.
func TestClusterAuthorityReplicaLaggingMemberCatchesUp(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	server := serveMemberPeer(t, master, member)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("push: %v", err)
	}
	if err := os.Remove(clusterReplicaFile(member)); err != nil {
		t.Fatal(err)
	}
	// The master is unreachable for one pass; the failure is reported, not fatal.
	server.CloseClientConnections()
	setMemberPeerOrigin(t, master, member.State.HostID, "https://127.0.0.1:1")
	if err := PushClusterAuthorityReplicas(context.Background(), master, time.Second); err == nil {
		t.Fatal("unreachable member reported a successful push")
	}
	setMemberPeerOrigin(t, master, member.State.HostID, server.URL)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("catch-up push: %v", err)
	}
	after := storedReplica(t, member)
	generation, digest, err := ClusterAuthorityGeneration(master)
	if err != nil {
		t.Fatal(err)
	}
	if after == nil || !after.Verified || after.Replica.Generation != generation || after.Digest != digest {
		t.Fatalf("catch-up replica = %#v, want generation %d", after, generation)
	}
}

// Only ready members hold a replica. A pending, failed or ejected host is never sent one.
func TestClusterAuthorityReplicaSkipsMembersThatAreNotReady(t *testing.T) {
	for _, status := range []string{"pending", "failed", "ejected"} {
		t.Run(status, func(t *testing.T) {
			master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
			joinPeerMember(t, master, member)
			serveMemberPeer(t, master, member)
			setMemberStatus(t, master, member.State.HostID, status)
			if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
				t.Fatalf("push: %v", err)
			}
			if record := storedReplica(t, member); record != nil {
				t.Fatalf("%s member received a replica: %#v", status, record.Replica)
			}
		})
	}
}

// The replica is bounded on the wire and on disk: a body over the limit is refused rather
// than truncated into a shorter authority.
func TestClusterAuthorityReplicaSizeIsBounded(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	server := serveMemberPeer(t, master, member)
	client, err := ClusterMemberPeerClient(master, server.URL, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	body := append(bytes.Repeat([]byte("a"), protocol.ClusterReplicaLimit+1024), '"', '}')
	request, err := http.NewRequest(http.MethodPost, server.URL+clusterReplicaPath, bytes.NewReader(append([]byte(`{"cluster_id":"`), body...)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized replica status = %d", response.StatusCode)
	}
	if record := storedReplica(t, member); record != nil {
		t.Fatalf("oversized replica was stored: %#v", record)
	}
	oversized := clusterReplicaRecord{Replica: protocol.ClusterAuthorityReplica{VMs: json.RawMessage(append(append([]byte(`"`), bytes.Repeat([]byte("a"), protocol.ClusterReplicaLimit)...), '"'))}}
	if err = saveClusterReplica(member, oversized); err == nil {
		t.Fatal("an oversized replica was stored")
	}
}

// Concurrent authority writes and pushes must not race, and the member must end holding
// one consistent, verified replica.
func TestClusterAuthorityReplicaConcurrentPushes(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-" + string(rune('a'+i)), ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Net", Kind: "vlan", Source: protocol.GuestBridge("nex1", 100+i), Uplink: "nex1", VLAN: 100 + i, Generation: 1})
		}()
		go func() {
			defer wg.Done()
			_ = PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second)
		}()
	}
	wg.Wait()
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("final push: %v", err)
	}
	record := storedReplica(t, member)
	generation, digest, err := ClusterAuthorityGeneration(master)
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || !record.Verified || record.Replica.Generation != generation || record.Digest != digest {
		t.Fatalf("member replica = %#v, master at %d/%s", record, generation, digest)
	}
}

// A stored replica grants nothing. A member holding a replica that names it as the owner
// of a VM still has no durable execution record of its own, so no start is admitted and no
// permit exists: the replica is a recoverable copy, never an authority.
func TestClusterAuthorityReplicaGrantsNoExecution(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	vmID := "12345678-1234-4234-8234-123456789012"
	spec := clusterVMTestSpec(vmID, member.State.HostID)
	clusterVMMu.Lock()
	state, err := loadClusterVMs(master)
	if err == nil {
		state.VMs[vmID] = clusterVMRecord{ClusterID: "cluster-1", VMID: vmID, HostID: member.State.HostID, State: "stopped", Epoch: 4, Spec: *spec}
		err = saveClusterVMs(master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err = PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("push: %v", err)
	}
	record := storedReplica(t, member)
	if record == nil || !strings.Contains(string(record.Replica.VMs), vmID) {
		t.Fatalf("replica does not carry the VM ownership record: %#v", record)
	}
	vms, err := loadClusterVMs(member)
	if err != nil || len(vms.VMs) != 0 {
		t.Fatalf("member adopted the replicated owner record: %#v (%v)", vms.VMs, err)
	}
	permit := "permit"
	if err = clusterVMLocal(member, vmID, "start", &permit, false, nil, nil); err == nil {
		t.Fatal("a replica admitted a start on the member")
	}
	if _, err = os.Stat(filepath.Join(member.dir, "cluster/vms.json")); !os.IsNotExist(err) {
		t.Fatalf("member wrote a cluster VM record from a replica: %v", err)
	}
}

// Owner records are pruned only from their owner's own delete tombstones, never
// from absence or while another host still defines it. A tombstone also prunes a
// record whose update never settled, because a deleted VM ID can take no further update.
func TestPruneClusterVMOwnersUsesDeleteTombstonesOnly(t *testing.T) {
	deleted := "11111111-1111-4111-8111-111111111111"
	kept := "22222222-2222-4222-8222-222222222222"
	pending := "33333333-3333-4333-8333-333333333333"
	elsewhere := "44444444-4444-4444-8444-444444444444"
	state := clusterVMState{
		VMs: map[string]clusterVMRecord{
			deleted:   {ClusterID: "cluster-1", VMID: deleted, HostID: "member-1", State: "stopped"},
			kept:      {ClusterID: "cluster-1", VMID: kept, HostID: "member-1", State: "running"},
			pending:   {ClusterID: "cluster-1", VMID: pending, HostID: "member-1", State: "stopped", PendingUpdate: &clusterVMPendingUpdate{OperationID: "op-1"}},
			elsewhere: {ClusterID: "cluster-1", VMID: elsewhere, HostID: "member-2", State: "running"},
		},
		Inventory: map[string]clusterVMInventory{
			"member-1": {HostID: "member-1", Generation: 2, Deleted: []string{deleted, pending, elsewhere}},
			"member-2": {HostID: "member-2", Generation: 2, VMs: []protocol.VMCreateSpec{{ID: elsewhere}}},
		},
	}
	pruned := pruneClusterVMOwners(&state, "member-1")
	slices.Sort(pruned)
	if !slices.Equal(pruned, []string{deleted, pending}) {
		t.Fatalf("pruned = %#v", pruned)
	}
	for _, id := range []string{kept, elsewhere} {
		if _, ok := state.VMs[id]; !ok {
			t.Fatalf("owner record %s was pruned", id)
		}
	}
	// A host cannot prune a record it does not own, and absence alone prunes nothing.
	state.Inventory["member-2"] = clusterVMInventory{HostID: "member-2", Generation: 2}
	if pruned = pruneClusterVMOwners(&state, "member-2"); len(pruned) != 0 || len(state.VMs) != 2 {
		t.Fatalf("absence pruned records: %#v / %#v", pruned, state.VMs)
	}
}

// A settled catalog goes with the deleted VM; unresolved snapshot state or an unfinished
// move keeps the record.
func TestPruneClusterVMOwnersDiscardsSettledCatalogOnly(t *testing.T) {
	const settled, recovering, snapshotting, moving = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	catalog := []protocol.ClusterVMSnapshot{{ID: "point-1"}}
	state := clusterVMState{
		VMs: map[string]clusterVMRecord{
			settled:      {ClusterID: "cluster-1", VMID: settled, HostID: "member-1", State: "stopped", Snapshots: catalog},
			recovering:   {ClusterID: "cluster-1", VMID: recovering, HostID: "member-1", State: "stopped", Snapshots: catalog, PendingRecovery: &protocol.ClusterVMRecoveryReservation{}},
			snapshotting: {ClusterID: "cluster-1", VMID: snapshotting, HostID: "member-1", State: "stopped", PendingSnapshot: &protocol.ClusterVMSnapshot{}},
			moving:       {ClusterID: "cluster-1", VMID: moving, HostID: "member-1", State: "stopped", Snapshots: catalog, PendingMigration: &clusterVMPendingMigration{}},
		},
		Inventory: map[string]clusterVMInventory{
			"member-1": {HostID: "member-1", Generation: 2, Deleted: []string{settled, recovering, snapshotting, moving}},
		},
	}
	if pruned := pruneClusterVMOwners(&state, "member-1"); !slices.Equal(pruned, []string{settled}) {
		t.Fatalf("pruned = %#v", pruned)
	}
	if len(state.VMs) != 3 {
		t.Fatalf("records after prune: %#v", state.VMs)
	}
}

// The storage peer list fails closed on an incomplete journal, exactly
// as the network and ISO lists do, and a member detaches nothing when it receives that.
func TestClusterStoragePeerListFailsClosedOnIncompleteJournal(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "shared", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}, Generation: 1}
	writeAppliedClusterStorage(t, master, storage)
	if err := os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, "unreadable.json"), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	client, err := ClusterPeerClient(member, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	for _, path := range []string{"/api/v1/cluster/storage", "/api/v1/cluster/storage/repo-1"} {
		response, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1<<16))
		response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "managed journal is incomplete") {
			t.Fatalf("%s status = %d (%s)", path, response.StatusCode, strings.TrimSpace(string(body)))
		}
	}
	// The member aborts at the master list, so nothing is reconciled and nothing detached.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(member)
	if err == nil {
		state.MasterURL = server.URL
		err = saveClusterPeer(member, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	writeAppliedClusterStorage(t, member, storage)
	err = reconcileClusterStorageFromMaster(context.Background(), member, 5*time.Second)
	if err == nil || clusterReconcileErrorStage(err) != "master-list" {
		t.Fatalf("member reconcile = %v (stage %s)", err, clusterReconcileErrorStage(err))
	}
	applied, checks := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		t.Fatal("member journal became unreadable")
	}
	for _, entry := range applied {
		if entry.ID == storage.ID && entry.Tombstone {
			t.Fatal("member detached a repository after an incomplete master list")
		}
	}
}

func TestClusterReplicaMemberErrorHidesTransportDetail(t *testing.T) {
	timeout := &url.Error{Op: "Get", URL: "https://192.0.2.7:8443/api/v1/cluster/replica", Err: context.DeadlineExceeded}
	refused := &url.Error{Op: "Get", URL: "https://192.0.2.7:8443/api/v1/cluster/replica", Err: errors.New("connection refused")}
	for _, tc := range []struct {
		member protocol.ClusterMember
		err    error
		want   string
	}{
		{protocol.ClusterMember{HostID: "host-2", Hostname: "node-b"}, timeout, "node-b did not answer in time"},
		{protocol.ClusterMember{HostID: "host-2"}, refused, "host-2 could not be reached"},
	} {
		got := clusterReplicaMemberError(tc.member, tc.err)
		if got != tc.want || strings.Contains(got, "192.0.2.7") {
			t.Fatalf("got %q, want %q", got, tc.want)
		}
	}
	if got := clusterReplicaMemberError(protocol.ClusterMember{HostID: "host-2"}, errors.New("cluster member refused the authority replica")); got != "cluster member refused the authority replica" {
		t.Fatalf("peer refusal rewritten: %q", got)
	}
}
