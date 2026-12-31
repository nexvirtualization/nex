// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const testMemberOrigin = "https://member.example.test:9444"

// clusterJoinLab is a master serving its real peer listener and a joining host holding a fresh
// Controller-style invitation for it.
func clusterJoinLab(t *testing.T) (*Store, *Store, *httptest.Server, protocol.ClusterJoinInvitation) {
	t.Helper()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "member-cluster")
	for _, s := range []*Store{master, member} {
		if err := EnsureClusterMembership(s); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	// EnsureClusterMembership already minted the master CA the listener takes its TLS
	// configuration from; the first invitation is issued for the running listener so the
	// master records its real peer origin.
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	invitation, err := CreateClusterJoinInvitation(master, server.URL, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	return master, member, server, invitation
}

func TestClusterSanlockHostIDsAreNeverReused(t *testing.T) {
	membership := protocol.ClusterMembership{NextSanlockHostID: 3, Members: []protocol.ClusterMember{{HostID: "master", SanlockHostID: 1}, {HostID: "member", SanlockHostID: 2}}}
	if next, err := nextClusterSanlockHostID(&membership); err != nil || next != 3 {
		t.Fatalf("next ID = %d (%v), want 3", next, err)
	}
	membership.Members[1].Status = "ejected"
	if next, err := nextClusterSanlockHostID(&membership); err != nil || next != 4 {
		t.Fatalf("rejoin ID = %d (%v), want a never-reused ID 4", next, err)
	}
}

func clusterJoinCommand(operationID string, member *Store, invitation protocol.ClusterJoinInvitation) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "cluster-join", Cluster: &protocol.ClusterCommand{RequestID: "request-" + operationID, Action: "join", MemberHostID: member.State.HostID, MasterURL: invitation.MasterURL, ClusterCAPEM: invitation.ClusterCAPEM, Invitation: invitation.Invitation, PeerOrigin: testMemberOrigin}}
}

func clusterMember(t *testing.T, master *Store, hostID string) protocol.ClusterMember {
	t.Helper()
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	found := protocol.ClusterMember{}
	for _, member := range membership.Members {
		if member.HostID == hostID {
			if found.HostID != "" {
				t.Fatalf("host %s has more than one membership row", hostID)
			}
			found = member
		}
	}
	return found
}

func TestClusterJoinCommandCompletesEveryStage(t *testing.T) {
	master, member, _, invitation := clusterJoinLab(t)
	result, changed := ExecuteClusterJoin(context.Background(), member, clusterJoinCommand("join-1", member, invitation))
	if result.Status != "succeeded" || result.Error != "" || !changed {
		t.Fatalf("join result = %+v, identity changed = %v", result, changed)
	}
	if member.State.ClusterID != "cluster-1" {
		t.Fatalf("member cluster identity = %q", member.State.ClusterID)
	}
	row := clusterMember(t, master, "member-1")
	if row.Status != "ready" || row.PeerOrigin != testMemberOrigin {
		t.Fatalf("membership row = %+v", row)
	}
	status := ClusterJoinReport(member)
	if status == nil || status.Stage != "ready" || status.Status != "succeeded" || status.OperationID != "join-1" {
		t.Fatalf("join report = %+v", status)
	}
	// An exact redelivery of the same command is idempotent and admits no second member.
	if result, _ = ExecuteClusterJoin(context.Background(), member, clusterJoinCommand("join-1", member, invitation)); result.Status != "succeeded" {
		t.Fatalf("redelivered join result = %+v", result)
	}
	if row = clusterMember(t, master, "member-1"); row.Status != "ready" {
		t.Fatalf("membership row after redelivery = %+v", row)
	}
}

// A master whose membership still holds the removed snapshot growth flag clears it when it
// admits a host: a previous-release joiner sends no growth header and would abandon a join
// whose membership kept the flag, leaving a stale row on the master.
func TestClusterJoinClearsTheRemovedSnapshotGrowthFlag(t *testing.T) {
	master, member, _, invitation := clusterJoinLab(t)
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership.SnapshotVolumeGrowth = true
	if err = saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
	if result, _ := ExecuteClusterJoin(context.Background(), member, clusterJoinCommand("join-1", member, invitation)); result.Status != "succeeded" {
		t.Fatalf("join result = %+v", result)
	}
	for _, s := range []*Store{master, member} {
		if membership, err := Membership(s); err != nil || membership.SnapshotVolumeGrowth {
			t.Fatalf("%s membership kept the growth flag: %v", s.State.HostID, err)
		}
	}
}

// A master of a single-host cluster never advertises itself, so the first brokered invitation
// records the master_url it was issued for; a later one can neither move nor re-ask for it.
func TestClusterJoinInvitationRecordsMasterPeerOrigin(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	if row := clusterMember(t, master, "master-1"); row.PeerOrigin != "" {
		t.Fatalf("master row before any invitation = %+v", row)
	}
	if _, err := CreateClusterJoinInvitation(master, "http://192.0.2.11:9444", "member-1"); err == nil {
		t.Fatal("invitation minted for a non-HTTPS master origin")
	}
	if row := clusterMember(t, master, "master-1"); row.PeerOrigin != "" {
		t.Fatalf("refused origin recorded: %+v", row)
	}
	before := clusterMember(t, master, "master-1").Generation
	first, err := CreateClusterJoinInvitation(master, "https://192.0.2.11:9444/", "member-1")
	if err != nil {
		t.Fatal(err)
	}
	row := clusterMember(t, master, "master-1")
	if row.PeerOrigin != "https://192.0.2.11:9444" || first.MasterURL != "https://192.0.2.11:9444" {
		t.Fatalf("first invitation = %q, master row = %+v", first.MasterURL, row)
	}
	// The advertise path records an observation, not a membership change: no generation bump.
	if row.Generation != before {
		t.Fatalf("generation moved from %d to %d", before, row.Generation)
	}
	second, err := CreateClusterJoinInvitation(master, "https://192.0.2.99:9444", "member-2")
	if err != nil {
		t.Fatal(err)
	}
	if row = clusterMember(t, master, "master-1"); row.PeerOrigin != "https://192.0.2.11:9444" || second.MasterURL != "https://192.0.2.11:9444" {
		t.Fatalf("second invitation = %q, master row = %+v", second.MasterURL, row)
	}
}

// Without master_url, persist the listener address. Only wildcard binds need the default
// route, and the port must match the listener because the recorded origin persists.
func TestClusterJoinInvitationWorksOutMasterPeerOrigin(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	own, ownErr := ownPeerOrigin()
	invitation, err := CreateClusterJoinInvitation(master, "", "member-1")
	if ownErr != nil {
		if err == nil || err.Error() != ownErr.Error() {
			t.Fatalf("no default route: err = %v, want %v", err, ownErr)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if own.Port() != "9444" || own.Hostname() == "" || invitation.MasterURL != own.String() || clusterMember(t, master, "master-1").PeerOrigin != own.String() {
		t.Fatalf("own origin %q, invitation %q, master row %+v", own, invitation.MasterURL, clusterMember(t, master, "master-1"))
	}

	// An operator-chosen listen address is the one a joining host must dial.
	setAgentSeam(t, &ClusterPeerListen, "192.0.2.50:9500")
	bound := peerStore(t, "master-2", "cluster-2")
	if err = EnsureClusterMembership(bound); err != nil {
		t.Fatal(err)
	}
	invitation, err = CreateClusterJoinInvitation(bound, "", "member-1")
	if err != nil {
		t.Fatal(err)
	}
	if invitation.MasterURL != "https://192.0.2.50:9500" || clusterMember(t, bound, "master-2").PeerOrigin != invitation.MasterURL {
		t.Fatalf("invitation %q, master row %+v", invitation.MasterURL, clusterMember(t, bound, "master-2"))
	}

	// This machine may lack an IPv6 route. Check only that wildcard fallback
	// keeps the configured port and returns a non-wildcard address.
	for i, listen := range []string{"[::]:9444", "[::0]:9444"} {
		ClusterPeerListen = listen
		wildcard := peerStore(t, fmt.Sprintf("master-w%d", i), fmt.Sprintf("cluster-w%d", i))
		if err = EnsureClusterMembership(wildcard); err != nil {
			t.Fatal(err)
		}
		if invitation, err = CreateClusterJoinInvitation(wildcard, "", "member-1"); err != nil {
			t.Fatal(err)
		}
		u, parseErr := url.Parse(invitation.MasterURL)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		if u.Port() != "9444" || u.Hostname() == "" || net.ParseIP(u.Hostname()).IsUnspecified() {
			t.Fatalf("a %s bind gave %q, want the default-route address on port 9444", listen, invitation.MasterURL)
		}
	}

	// A literal IPv6 listen address is the one a joining host must dial, brackets and all.
	ClusterPeerListen = "[2001:db8::1]:9444"
	literal := peerStore(t, "master-6", "cluster-6")
	if err = EnsureClusterMembership(literal); err != nil {
		t.Fatal(err)
	}
	if invitation, err = CreateClusterJoinInvitation(literal, "", "member-1"); err != nil {
		t.Fatal(err)
	}
	if invitation.MasterURL != "https://[2001:db8::1]:9444" {
		t.Fatalf("invitation %q, want the configured IPv6 listen address", invitation.MasterURL)
	}
}

func TestClusterJoinInvitationBindsCSRAtRedemptionAndReplays(t *testing.T) {
	master, member, _, invitation := clusterJoinLab(t)
	decoded, err := decodePeerOffer(invitation.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.CSRHash != "" || decoded.MemberHostID != "member-1" || decoded.ClusterID != "cluster-1" {
		t.Fatalf("invitation = %+v", decoded)
	}
	if until := time.Until(invitation.ExpiresAt); until <= 14*time.Minute || until > 15*time.Minute {
		t.Fatalf("invitation expires in %s", until)
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	request := peerJoinRequest{Offer: decoded.Token, HostID: "member-1", Hostname: "member.example.test", CSRPEM: csr}
	first, err := acceptPeerJoin(master, request)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := acceptPeerJoin(master, request)
	if err != nil || replay.CertificatePEM != first.CertificatePEM {
		t.Fatalf("replay = %v, same certificate = %v", err, replay.CertificatePEM == first.CertificatePEM)
	}
	if row := clusterMember(t, master, "member-1"); row.Status != "ready" {
		t.Fatalf("membership row = %+v", row)
	}
	// Once bound, the invitation admits that CSR and no other.
	_, other, err := peerKeyCSR("member-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = acceptPeerJoin(master, peerJoinRequest{Offer: decoded.Token, HostID: "member-1", Hostname: "member.example.test", CSRPEM: other}); err == nil {
		t.Fatal("bound invitation accepted a replacement key")
	}
}

func TestClusterJoinInvitationIsSingleUseAndExpires(t *testing.T) {
	master, member, _, invitation := clusterJoinLab(t)
	decoded, err := decodePeerOffer(invitation.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	// The invitation names one member host; no other host can redeem it.
	other := peerStore(t, "member-2", "other-cluster")
	otherCSR, err := ClusterJoinCSR(other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = acceptPeerJoin(master, peerJoinRequest{Offer: decoded.Token, HostID: "member-2", Hostname: "other.example.test", CSRPEM: otherCSR}); err == nil {
		t.Fatal("invitation redeemed by another host")
	}
	// An invitation cannot be minted for a host that is already a member.
	if _, err = acceptPeerJoin(master, peerJoinRequest{Offer: decoded.Token, HostID: "member-1", Hostname: "member.example.test", CSRPEM: csr}); err != nil {
		t.Fatal(err)
	}
	if _, err = CreateClusterJoinInvitation(master, "https://master.example.test", "member-1"); err == nil {
		t.Fatal("invitation minted for an existing member")
	}
	// An expired invitation is refused even with the right host and CSR.
	expired, err := CreateClusterJoinInvitation(master, "https://master.example.test", "member-3")
	if err != nil {
		t.Fatal(err)
	}
	expiredOffer, err := decodePeerOffer(expired.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		for id, offer := range state.Offers {
			offer.Expires = time.Now().Add(-time.Minute)
			state.Offers[id] = offer
		}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	third := peerStore(t, "member-3", "other-cluster")
	thirdCSR, err := ClusterJoinCSR(third)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = acceptPeerJoin(master, peerJoinRequest{Offer: expiredOffer.Token, HostID: "member-3", Hostname: "member-3.example.test", CSRPEM: thirdCSR}); err == nil {
		t.Fatal("expired invitation was redeemed")
	}
}

func writeManagedJournal(t *testing.T, dir, operationID string, cmd protocol.Command) {
	t.Helper()
	b, err := json.Marshal(map[string]any{"command": cmd, "result": protocol.Result{OperationID: operationID, Status: "succeeded"}, "stage": "defined"})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, operationID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestClusterJoinPrecheckRefusals(t *testing.T) {
	ctx := context.Background()
	if err := ClusterJoinPrecheck(ctx, peerStore(t, "", ""), nil); err == nil {
		t.Fatal("unenrolled Core passed the precheck")
	}
	host := peerStore(t, "member-1", "member-cluster")
	if err := EnsureClusterMembership(host); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(host.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ClusterJoinPrecheck(ctx, host, nil); err != nil {
		t.Fatalf("clean single-host master refused: %v", err)
	}
	vm := protocol.VMCreateSpec{ID: "12345678-1234-4234-8234-123456789012", ClusterID: "member-cluster", HostID: "member-1", Name: "Guest",
		CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "storage", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		Boot:  protocol.VMBoot{Firmware: "bios"}}
	writeManagedJournal(t, dir, "vm-1", protocol.Command{OperationID: "vm-1", Kind: "vm-create", VM: &vm})
	if err := ClusterJoinPrecheck(ctx, host, nil); err == nil {
		t.Fatal("a host with a managed VM passed the precheck")
	}
	if err := os.Remove(filepath.Join(dir, "vm-1.json")); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, dir, "storage-1", protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &protocol.StorageRegistration{ID: "storage-1", Name: "shared", Kind: protocol.StorageKindNFS, ClusterID: "member-cluster", HostID: "member-1", Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports", Directory: "guests"}}, Generation: 1}})
	if err := ClusterJoinPrecheck(ctx, host, nil); err == nil {
		t.Fatal("a host with remote storage passed the precheck")
	}
	if err := os.Remove(filepath.Join(dir, "storage-1.json")); err != nil {
		t.Fatal(err)
	}
	// A host that already belongs to another cluster cannot join a second one.
	master, member, _, invitation := clusterJoinLab(t)
	if result, _ := ExecuteClusterJoin(ctx, member, clusterJoinCommand("join-1", member, invitation)); result.Status != "succeeded" {
		t.Fatalf("join result = %+v", result)
	}
	if err := ClusterJoinPrecheck(ctx, member, nil); err == nil {
		t.Fatal("an existing member passed the precheck")
	}
	if err := ClusterJoinPrecheck(ctx, master, nil); err == nil {
		t.Fatal("a master with members passed the precheck")
	}
}

// A master whose cluster lost every other host to an eject keeps the ejected rows as security
// history; they must not hold it in the old cluster for ever.
func TestMasterWithOnlyEjectedMembersJoinsAnotherCluster(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 1)
	ejectMember(t, lab, "op-eject-before-join")
	master := lab.host("master-1")
	oldCluster := master.State.ClusterID
	if state := peerState(t, master); len(state.Membership.Members) != 2 || state.Transfer == nil || state.Transfer.Stage != "done" {
		t.Fatalf("fixture: membership %+v transfer %+v", state.Membership.Members, state.Transfer)
	}
	if err := ClusterJoinPrecheck(ctx, master, nil); err != nil {
		t.Fatalf("a master whose other members are all ejected was refused: %v", err)
	}

	other := peerStore(t, "other-master", "other-cluster")
	if err := EnsureClusterMembership(other); err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(other)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(other))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	invitation, err := CreateClusterJoinInvitation(other, server.URL, master.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	if result, _ := ExecuteClusterJoin(ctx, master, clusterJoinCommand("join-after-eject", master, invitation)); result.Status != "succeeded" {
		t.Fatalf("join result = %+v", result)
	}
	state := peerState(t, master)
	if master.State.ClusterID != "other-cluster" || master.State.ClusterID == oldCluster || state.Membership.ClusterID != "other-cluster" || state.Membership.MasterHostID != "other-master" {
		t.Fatalf("the host did not move to the other cluster: store %q membership %+v", master.State.ClusterID, state.Membership)
	}
	if row := clusterMember(t, other, "master-1"); row.Status != "ready" {
		t.Fatalf("the other cluster's row for the joined host = %+v", row)
	}
}

// A master that took authority by a planned change holds the old cluster's authority counter
// and its signed replica. Joining another cluster must leave neither behind: they would be
// reported as this host's in the new cluster and refuse the new cluster's lower-generation replicas.
func TestPromotedMasterJoinsAnotherClusterWithoutOldClusterAuthority(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 2)
	if result := ExecuteClusterTransfer(ctx, lab.host("master-1"), transferCommand("op-change-before-join", "master-change", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("master change = %#v", result)
	}
	promoted := lab.host("member-1")
	AdvanceClusterAuthorityTransfer(ctx, promoted, 20*time.Second)
	for _, id := range []string{"master-1", "member-2"} {
		writeClusterVMInventory(t, promoted, id, nil)
		if result := ExecuteClusterTransfer(ctx, promoted, transferCommand("op-eject-"+id, "eject", id, "member-1")); result.Status != "succeeded" {
			t.Fatalf("eject %s = %#v", id, result)
		}
	}
	before := peerState(t, promoted)
	replica, err := loadClusterReplica(promoted)
	if err != nil || replica == nil || before.AuthorityGeneration < 2 {
		t.Fatalf("fixture: replica %v (%v), authority generation %d", replica != nil, err, before.AuthorityGeneration)
	}
	if err := ClusterJoinPrecheck(ctx, promoted, nil); err != nil {
		t.Fatalf("a promoted master whose other members are all ejected was refused: %v", err)
	}

	other := peerStore(t, "other-master", "other-cluster")
	if err := EnsureClusterMembership(other); err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(other)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(other))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	invitation, err := CreateClusterJoinInvitation(other, server.URL, promoted.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	if result, _ := ExecuteClusterJoin(ctx, promoted, clusterJoinCommand("join-after-promotion", promoted, invitation)); result.Status != "succeeded" {
		t.Fatalf("join result = %+v", result)
	}
	after := peerState(t, promoted)
	if after.AuthorityGeneration != 0 || after.AuthorityDigest != "" {
		t.Fatalf("the joined host kept the old cluster's authority counter: %d %q", after.AuthorityGeneration, after.AuthorityDigest)
	}
	if kept, err := loadClusterReplicaUnchecked(promoted); err != nil || kept != nil {
		t.Fatalf("the joined host kept the old cluster's replica: %v (%v)", kept != nil, err)
	}

	// The new cluster's master pushes its first, lower-generation replica to the joined host.
	joinedServer := httptest.NewUnstartedServer(ClusterPeerHandler(promoted))
	joinedConfig, err := ClusterPeerTLSConfig(promoted)
	if err != nil {
		t.Fatal(err)
	}
	joinedServer.TLS = joinedConfig
	joinedServer.StartTLS()
	t.Cleanup(joinedServer.Close)
	setMemberPeerOrigin(t, other, promoted.State.HostID, joinedServer.URL)
	t.Cleanup(func() { ClearClusterReplicaStateForTest(other); ClearClusterReplicaStateForTest(promoted) })
	if err := PushClusterAuthorityReplicas(ctx, other, 20*time.Second); err != nil {
		t.Fatalf("the new cluster's replica was refused by the joined host: %v", err)
	}
	if stored, err := loadClusterReplica(promoted); err != nil || stored == nil || stored.Replica.ClusterID != "other-cluster" {
		t.Fatalf("the joined host did not store the new cluster's replica: %+v (%v)", stored, err)
	}
}

func TestClusterJoinPrecheckRefusesAnEjectStillFinishing(t *testing.T) {
	lab := newTransferLab(t, 1)
	ejectMember(t, lab, "op-eject-unfinished")
	master := lab.host("master-1")
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		state.Transfer.Stage, state.Transfer.Status = "remove", "pending"
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	err = ClusterJoinPrecheck(context.Background(), master, nil)
	if err == nil || err.Error() != "an eject from this host's cluster is still finishing; wait for it to complete, then retry the join" {
		t.Fatalf("a master with an eject still running: %v", err)
	}
}

func TestClusterJoinPrecheckStillRefusesLiveMembersAndMembers(t *testing.T) {
	const refusal = "only the master of its own single-host cluster can join another cluster"
	lab := newTransferLab(t, 2)
	ejectMember(t, lab, "op-eject-one-of-two")
	master, survivor := lab.host("master-1"), lab.host("member-2")
	// member-1 is ejected, member-2 was never ejected: its row is live.
	if err := ClusterJoinPrecheck(context.Background(), master, nil); err == nil || err.Error() != refusal {
		t.Fatalf("a master with a live, never-ejected member: %v", err)
	}
	if err := ClusterJoinPrecheck(context.Background(), survivor, nil); err == nil || err.Error() != refusal {
		t.Fatalf("a member of another cluster: %v", err)
	}
}

func TestClusterJoinResumesFromEveryPersistedStage(t *testing.T) {
	for _, stage := range clusterJoinStages[:len(clusterJoinStages)-1] {
		t.Run(stage, func(t *testing.T) {
			ctx := context.Background()
			master, member, _, invitation := clusterJoinLab(t)
			joinedFirst := stage == "rehomed" || stage == "advertised"
			if stage == "joined" {
				// The csr stage persists the CSR before the stage advances, so a record
				// resumed at "joined" always has one to present.
				if _, err := ClusterJoinCSR(member); err != nil {
					t.Fatal(err)
				}
			}
			if joinedFirst {
				// These stages are only reachable on a host the master already admitted.
				csr, err := ClusterJoinCSR(member)
				if err != nil {
					t.Fatal(err)
				}
				bound, err := bindClusterJoinInvitation(invitation.Invitation, csr)
				if err != nil {
					t.Fatal(err)
				}
				if err = JoinClusterPeer(ctx, member, invitation.MasterURL, invitation.ClusterCAPEM, bound); err != nil {
					t.Fatal(err)
				}
			}
			pending := &clusterPendingJoin{OperationID: "join-" + stage, MasterURL: invitation.MasterURL, CAPEM: invitation.ClusterCAPEM, Invitation: invitation.Invitation, PeerOrigin: testMemberOrigin, Stage: stage}
			if err := savePendingJoin(member, pending); err != nil {
				t.Fatal(err)
			}
			if got := ClusterJoinReport(member); got == nil || got.Stage != stage {
				t.Fatalf("persisted stage = %+v", got)
			}
			if changed := ResumeClusterJoin(ctx, member); changed == joinedFirst {
				t.Fatalf("identity change reported = %v at stage %s", changed, stage)
			}
			status := ClusterJoinReport(member)
			if status == nil || status.Stage != "ready" || status.Status != "succeeded" {
				t.Fatalf("resumed join = %+v", status)
			}
			if member.State.ClusterID != "cluster-1" {
				t.Fatalf("member cluster identity = %q", member.State.ClusterID)
			}
			if row := clusterMember(t, master, "member-1"); row.Status != "ready" || row.PeerOrigin != testMemberOrigin {
				t.Fatalf("membership row = %+v", row)
			}
		})
	}
}

// Membership is already effective while rehoming still needs attention.
func TestClusterJoinReportsNeedsAttentionWhileJoinedAndNotRehomed(t *testing.T) {
	ctx := context.Background()
	_, member, _, invitation := clusterJoinLab(t)
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := bindClusterJoinInvitation(invitation.Invitation, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(ctx, member, invitation.MasterURL, invitation.ClusterCAPEM, bound); err != nil {
		t.Fatal(err)
	}
	if err = savePendingJoin(member, &clusterPendingJoin{OperationID: "join-1", Stage: "rehomed", PeerOrigin: testMemberOrigin}); err != nil {
		t.Fatal(err)
	}
	status := ClusterJoinReport(member)
	if status == nil || status.Stage != "rehomed" || status.Status != "needs_attention" {
		t.Fatalf("interrupted join report = %+v", status)
	}
}

func TestConcurrentClusterJoinAttemptsAdmitOneMember(t *testing.T) {
	master, member, _, invitation := clusterJoinLab(t)
	cmd := clusterJoinCommand("join-1", member, invitation)
	var wg sync.WaitGroup
	results := make([]protocol.Result, 4)
	for i := range results {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], _ = ExecuteClusterJoin(context.Background(), member, cmd)
		}(i)
	}
	wg.Wait()
	for i, result := range results {
		if result.Status != "succeeded" {
			t.Fatalf("concurrent attempt %d = %+v", i, result)
		}
	}
	if row := clusterMember(t, master, "member-1"); row.Status != "ready" {
		t.Fatalf("membership row = %+v", row)
	}
	membership, err := Membership(master)
	if err != nil || len(membership.Members) != 2 {
		t.Fatalf("membership = %+v, %v", membership, err)
	}
}

func TestClusterRequestInviteAnswersOnlyItsOwnMaster(t *testing.T) {
	master, member, _, _ := clusterJoinLab(t)
	result := ExecuteClusterRequest(master, protocol.ClusterRequest{RequestID: "request-1", ClusterID: "cluster-1", HostID: "master-1", Action: "invite", MemberHostID: member.State.HostID, MasterURL: "https://master.example.test"})
	if result.Status != "succeeded" || result.Invitation == nil || result.Invitation.Invitation == "" || result.Invitation.ClusterCAPEM == "" {
		t.Fatalf("invite result = %+v", result)
	}
	for _, request := range []protocol.ClusterRequest{
		{RequestID: "request-2", ClusterID: "cluster-1", HostID: "other-host", Action: "invite", MemberHostID: "member-1", MasterURL: "https://master.example.test"},
		{RequestID: "request-3", ClusterID: "other-cluster", HostID: "master-1", Action: "invite", MemberHostID: "member-1", MasterURL: "https://master.example.test"},
		{RequestID: "request-4", ClusterID: "cluster-1", HostID: "master-1", Action: "eject", MemberHostID: "member-1", MasterURL: "https://master.example.test"},
		{RequestID: "", ClusterID: "cluster-1", HostID: "master-1", Action: "invite", MemberHostID: "member-1", MasterURL: "https://master.example.test"},
		{RequestID: "request-5", ClusterID: "cluster-1", HostID: "master-1", Action: "invite", MemberHostID: "member-1", MasterURL: "http://master.example.test"},
	} {
		if result = ExecuteClusterRequest(master, request); result.Status != "failed" || result.Invitation != nil {
			t.Fatalf("request %+v = %+v", request, result)
		}
	}
}

// Only pre-admission retries are bounded. The master can commit before losing the reply,
// and neither minting nor redemption accepts an existing member.
func TestJoinNeverReportsFailedAfterTheMasterMayHaveAdmittedIt(t *testing.T) {
	ctx := context.Background()
	master, member, _, invitation := clusterJoinLab(t)
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := bindClusterJoinInvitation(invitation.Invitation, csr)
	if err != nil {
		t.Fatal(err)
	}
	// The master admits the host; its reply never reaches the joining Core, which stays at
	// stage "joined" with the invitation it was given.
	if _, err = acceptPeerJoin(master, peerJoinRequest{Offer: mustDecodeOffer(t, bound).Token, HostID: member.State.HostID, Hostname: "member.example.test", CSRPEM: csr}); err != nil {
		t.Fatal(err)
	}
	if row := clusterMember(t, master, member.State.HostID); row.Status != "ready" {
		t.Fatalf("the master did not admit the host: %+v", row)
	}
	pending := &clusterPendingJoin{OperationID: "join-lost", MasterURL: invitation.MasterURL, CAPEM: invitation.ClusterCAPEM, Invitation: invitation.Invitation, Stage: "joined", Attempts: clusterJoinMaxAttempts, LastError: "cluster master did not answer"}
	if err = savePendingJoin(member, pending); err != nil {
		t.Fatal(err)
	}
	if status := ClusterJoinReport(member); status == nil || status.Status == "failed" {
		t.Fatalf("an admitted host reported %+v", status)
	}
	// And the truth is still learnable: the same invitation replays past its own expiry,
	// because the certificate it already issued cannot admit anything new.
	expireClusterJoinOffers(t, master)
	if status := advanceClusterJoin(ctx, member, pending); status.Status != "succeeded" || pending.Stage != "ready" {
		t.Fatalf("the join could not be completed after the reply was lost: %+v (%s)", status, pending.Stage)
	}
}

func mustDecodeOffer(t *testing.T, invitation string) peerOffer {
	t.Helper()
	decoded, err := decodePeerOffer(invitation)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func expireClusterJoinOffers(t *testing.T, master *Store) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	for id, offer := range state.Offers {
		offer.Expires = time.Now().Add(-time.Minute)
		state.Offers[id] = offer
	}
	if err = saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
}

// The invitation is a bearer credential. Remove it from disk as soon as redemption finishes.
func TestJoinInvitationIsScrubbedOnceRedeemed(t *testing.T) {
	ctx := context.Background()
	_, member, _, invitation := clusterJoinLab(t)
	cmd := clusterJoinCommand("join-scrub", member, invitation)
	if result, _ := ExecuteClusterJoin(ctx, member, cmd); result.Status != "succeeded" {
		t.Fatalf("join = %+v", result)
	}
	pending, err := loadPendingJoin(member)
	if err != nil || pending == nil {
		t.Fatalf("pending join = %+v (%v)", pending, err)
	}
	if pending.Invitation != "" {
		t.Fatal("the redeemed invitation is still stored on the joining host")
	}
	b, err := os.ReadFile(clusterStatePath(member))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), invitation.Invitation) {
		t.Fatal("the invitation is still at rest in cluster/peer.json")
	}
}

// A local join must preserve the only durable record of a Controller-driven join.
func TestCompleteClusterJoinStagesKeepsAnExistingJoinRecord(t *testing.T) {
	ctx := context.Background()
	master, member, _, invitation := clusterJoinLab(t)
	existing := &clusterPendingJoin{OperationID: "join-controller", MasterURL: invitation.MasterURL, CAPEM: invitation.ClusterCAPEM, Stage: "csr", Status: "pending"}
	if err := savePendingJoin(member, existing); err != nil {
		t.Fatal(err)
	}
	// The host-local path has already completed the exchange by the time it runs.
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := bindClusterJoinInvitation(invitation.Invitation, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(ctx, member, invitation.MasterURL, invitation.ClusterCAPEM, bound); err != nil {
		t.Fatal(err)
	}
	status := CompleteClusterJoinStages(ctx, member, testMemberOrigin)
	if status.OperationID != "join-controller" {
		t.Fatalf("the host-local path discarded the Controller-driven join record: %+v", status)
	}
	pending, err := loadPendingJoin(member)
	if err != nil || pending == nil || pending.OperationID != "join-controller" {
		t.Fatalf("stored join record = %+v (%v)", pending, err)
	}
	if row := clusterMember(t, master, member.State.HostID); row.Status != "ready" {
		t.Fatalf("membership row = %+v", row)
	}
}

// The process-local redemption mutex depends on exclusive ownership of the agent state directory.
func TestOneProcessOwnsTheAgentStateDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	first, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err = OpenStore(dir); err == nil {
		t.Fatal("a second agent opened the same state directory")
	} else if !strings.Contains(err.Error(), "another agent process owns the state directory") {
		t.Fatalf("second open = %v", err)
	}
}

func TestClusterJoinRefusalsThatNothingCovered(t *testing.T) {
	ctx := context.Background()
	master, member, _, invitation := clusterJoinLab(t)
	// A master cannot mint an invitation for itself.
	if _, err := CreateClusterJoinInvitation(master, "https://master.example.test", master.State.HostID); err == nil {
		t.Fatal("a master minted a join invitation for itself")
	}
	// A join command addressed to another host is refused before anything is recorded.
	elsewhere := clusterJoinCommand("join-elsewhere", member, invitation)
	elsewhere.Cluster.MemberHostID = "somebody-else"
	if result, changed := ExecuteClusterJoin(ctx, member, elsewhere); result.Status != "failed" || changed || !strings.Contains(result.Error, "sent to the wrong host") {
		t.Fatalf("join addressed elsewhere = %+v (changed %v)", result, changed)
	}
	if pending, err := loadPendingJoin(member); err != nil || pending != nil {
		t.Fatalf("a refused join recorded state: %+v (%v)", pending, err)
	}
	// A second join for a different operation is refused while the first is in progress.
	if err := savePendingJoin(member, &clusterPendingJoin{OperationID: "join-first", Stage: "csr", Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	second := clusterJoinCommand("join-second", member, invitation)
	if result, _ := ExecuteClusterJoin(ctx, member, second); result.Status != "failed" || !strings.Contains(result.Error, "already joining a cluster") {
		t.Fatalf("second concurrent join = %+v", result)
	}
	if pending, err := loadPendingJoin(member); err != nil || pending == nil || pending.OperationID != "join-first" {
		t.Fatalf("the in-progress record was replaced: %+v (%v)", pending, err)
	}
}

// A detached repository leaves a tombstone with no kind. Ignore it during precheck
// to match the Controller preview, which omits the detached repository.
func TestClusterJoinPrecheckIgnoresADetachedRepository(t *testing.T) {
	ctx := context.Background()
	host := peerStore(t, "member-1", "member-cluster")
	if err := EnsureClusterMembership(host); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(host.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	repo := protocol.StorageRegistration{ID: "repo-1", Name: "shared", Kind: protocol.StorageKindNFS, ClusterID: "member-cluster", HostID: "member-1",
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports", Directory: "guests"}}, Generation: 1}
	writeManagedJournal(t, dir, "storage-1", protocol.Command{OperationID: "storage-1", Kind: "storage-register", Storage: &repo})
	if err := ClusterJoinPrecheck(ctx, host, nil); err == nil {
		t.Fatal("a host holding a live remote repository passed the precheck")
	}
	writeManagedJournal(t, dir, "storage-1-detach", protocol.Command{OperationID: "storage-1-detach", Kind: "storage-detach",
		StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: repo.ID, ClusterID: repo.ClusterID, HostID: repo.HostID, ExpectedGeneration: 1}})
	if err := ClusterJoinPrecheck(ctx, host, nil); err != nil {
		t.Fatalf("a host that has detached its only remote repository is still refused: %v", err)
	}
	// One rule for both callers: Core's precheck and the Controller's preview read the same
	// predicate, so a detached repository can never be eligible on one side and not the other.
	if protocol.StorageBlocksClusterJoin(protocol.StorageRegistration{ID: repo.ID, Generation: 2, Tombstone: true}) {
		t.Fatal("a tombstoned registration blocks a join")
	}
	if !protocol.StorageBlocksClusterJoin(repo) {
		t.Fatal("a live NFS registration does not block a join")
	}
	if protocol.StorageBlocksClusterJoin(protocol.StorageRegistration{ID: "local", Path: "/srv/local"}) {
		t.Fatal("a local repository blocks a join")
	}
}

func TestClusterJoinAbandonFencesAbsentAndQueuedCommands(t *testing.T) {
	for _, queued := range []bool{false, true} {
		t.Run(fmt.Sprint("queued=", queued), func(t *testing.T) {
			host := peerStore(t, "member-1", "source-1")
			command := protocol.Command{OperationID: "join-1", Kind: "cluster-join", Cluster: &protocol.ClusterCommand{Action: "join", MemberHostID: host.State.HostID}}
			if queued {
				if err := applyResponse(host, protocol.ReportResponse{Commands: []protocol.Command{command}}); err != nil {
					t.Fatal(err)
				}
				if !host.State.Journal[command.OperationID].JoinNotStarted {
					t.Fatal("new join did not record that it has not started")
				}
			}
			request := protocol.ClusterRequest{RequestID: command.OperationID, ClusterID: host.State.ClusterID, HostID: host.State.HostID, Action: "join-abandon"}
			result, err := abandonClusterJoin(host, request)
			if err != nil || result.Status != "succeeded" || result.RequestID != request.RequestID || result.HostID != request.HostID || result.ClusterID != request.ClusterID || result.ObservedAt.IsZero() {
				t.Fatalf("abandon = %+v, %v", result, err)
			}
			// Restart from the published state, then deliver the original response late.
			data, err := os.ReadFile(filepath.Join(host.dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			var recovered State
			if err := json.Unmarshal(data, &recovered); err != nil {
				t.Fatal(err)
			}
			host.State = recovered
			if err := applyResponse(host, protocol.ReportResponse{Commands: []protocol.Command{command}}); err != nil {
				t.Fatalf("late response: %v", err)
			}
			entry := host.State.Journal[command.OperationID]
			if !entry.JoinAbandoned || entry.JoinNotStarted || entry.Status != "failed" || nextManagedCommand(host.State.Journal, "", nil) != "" {
				t.Fatalf("late command revived abandoned join: %+v", entry)
			}
			retry, err := abandonClusterJoin(host, request)
			if err != nil || retry.Status != "succeeded" {
				t.Fatalf("retry = %+v, %v", retry, err)
			}
			other := command
			other.Kind = "vm-power"
			if err := applyResponse(host, protocol.ReportResponse{Commands: []protocol.Command{other}}); err == nil {
				t.Fatal("fence accepted reuse by a different command kind")
			}
		})
	}
}

func TestClusterJoinAbandonRefusesStartedLegacyAndAmbiguous(t *testing.T) {
	for _, scenario := range []string{"started", "legacy", "pending-stage", "wrong-host", "wrong-cluster", "wrong-kind"} {
		t.Run(scenario, func(t *testing.T) {
			host := peerStore(t, "member-1", "source-1")
			command := protocol.Command{OperationID: "join-1", Kind: "cluster-join", Cluster: &protocol.ClusterCommand{Action: "join", MemberHostID: host.State.HostID}}
			if err := applyResponse(host, protocol.ReportResponse{Commands: []protocol.Command{command}}); err != nil {
				t.Fatal(err)
			}
			request := protocol.ClusterRequest{RequestID: command.OperationID, ClusterID: host.State.ClusterID, HostID: host.State.HostID, Action: "join-abandon"}
			switch scenario {
			case "started":
				if err := markClusterJoinStarted(host, command.OperationID); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join(host.dir, "state.json"))
				if err != nil {
					t.Fatal(err)
				}
				var recovered State
				if err := json.Unmarshal(data, &recovered); err != nil {
					t.Fatal(err)
				}
				host.State = recovered
			case "legacy":
				entry := host.State.Journal[command.OperationID]
				entry.JoinNotStarted = false
				host.State.Journal[command.OperationID] = entry
			case "pending-stage":
				if err := savePendingJoin(host, &clusterPendingJoin{OperationID: command.OperationID, Stage: "joined", Status: "pending"}); err != nil {
					t.Fatal(err)
				}
			case "wrong-host":
				request.HostID = "other"
			case "wrong-cluster":
				request.ClusterID = "other"
			case "wrong-kind":
				entry := host.State.Journal[command.OperationID]
				entry.Command = &protocol.Command{OperationID: command.OperationID, Kind: "vm-power"}
				host.State.Journal[command.OperationID] = entry
			}
			result, err := abandonClusterJoin(host, request)
			if err != nil || result.Status != "failed" || host.State.Journal[command.OperationID].JoinAbandoned {
				t.Fatalf("unsafe abandon = %+v, %v", result, err)
			}
		})
	}
}

func TestClusterJoinAbandonRequiresDurableFence(t *testing.T) {
	host := peerStore(t, "member-1", "source-1")
	request := protocol.ClusterRequest{RequestID: "join-1", ClusterID: host.State.ClusterID, HostID: host.State.HostID, Action: "join-abandon"}
	host.beforePublish = func() error { return fmt.Errorf("injected save failure") }
	result, err := abandonClusterJoin(host, request)
	if err == nil || result.Status == "succeeded" {
		t.Fatalf("unpublished fence = %+v, %v", result, err)
	}
	if _, ok := host.State.Journal[request.RequestID]; ok {
		t.Fatal("failed fence left an in-memory tombstone")
	}
	host.beforePublish = nil
	result, err = abandonClusterJoin(host, request)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("retry = %+v, %v", result, err)
	}
}

func TestClusterJoinAbandonUncertainPublicationAndUnreadableState(t *testing.T) {
	host := peerStore(t, "member-1", "source-1")
	request := protocol.ClusterRequest{RequestID: "join-1", ClusterID: host.State.ClusterID, HostID: host.State.HostID, Action: "join-abandon"}
	host.afterPublish = func() error { return fmt.Errorf("injected post-publication failure") }
	result, err := abandonClusterJoin(host, request)
	if err == nil || result.Status == "succeeded" {
		t.Fatalf("uncertain publication = %+v, %v", result, err)
	}
	host.afterPublish = nil
	result, err = abandonClusterJoin(host, request)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("publication retry = %+v, %v", result, err)
	}
	if err := os.WriteFile(clusterStatePath(host), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	request.RequestID = "join-2"
	result, err = abandonClusterJoin(host, request)
	if err != nil || result.Status != "failed" {
		t.Fatalf("unreadable join state = %+v, %v", result, err)
	}
	if _, ok := host.State.Journal[request.RequestID]; ok {
		t.Fatal("unreadable join state produced a fence")
	}
}

// A refused join that carried no retained bonds handed the master nothing, so it must not leave
// the source fence behind: every later invitation would be refused as another pending join.
func TestRefusedJoinWithoutRetainedBondsReleasesSourceFence(t *testing.T) {
	ctx := context.Background()
	master, member, _, invitation := clusterJoinLab(t)
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := bindClusterJoinInvitation(invitation.Invitation, csr)
	if err != nil {
		t.Fatal(err)
	}
	expireClusterJoinOffers(t, master)
	if err = JoinClusterPeer(ctx, member, invitation.MasterURL, invitation.ClusterCAPEM, bound); err == nil || !strings.Contains(err.Error(), "rejected join") {
		t.Fatalf("expired invitation = %v, want the master's refusal", err)
	}
	if peerState(t, member).SourceBondJoin != nil {
		t.Fatal("a refused join without retained bonds kept the source bond-join fence")
	}
	fresh, err := CreateClusterJoinInvitation(master, invitation.MasterURL, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	if bound, err = bindClusterJoinInvitation(fresh.Invitation, csr); err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(ctx, member, fresh.MasterURL, fresh.ClusterCAPEM, bound); err != nil {
		t.Fatalf("join with a fresh invitation: %v", err)
	}
}

func TestSourceBondJoinFreezesRegistryCommands(t *testing.T) {
	s := peerStore(t, "source-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.SourceBondJoin = &sourceBondJoin{SourceClusterID: s.State.ClusterID, DestinationClusterID: "cluster-2", OfferHash: "offer-1"}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"network-register", "network-update", "network-map", "network-remove"} {
		if err := clusterRegistryCommandWritable(s, protocol.Command{Kind: kind}); err == nil {
			t.Errorf("%s bypassed the source join fence", kind)
		}
	}
	network := protocol.NetworkRegistration{ID: "network-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "Guests", Kind: "vlan", Uplink: "nic0", VLAN: 10, Source: protocol.GuestBridge("nic0", 10)}
	command := protocol.Command{OperationID: "register-1", Kind: "network-register", Network: &network}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	result, err := runManagedCommand(context.Background(), engine, s, command)
	if err != nil || result.Status != "failed" || result.Error != "cluster mutations are frozen for retained bond join adoption" {
		t.Fatalf("ordinary VLAN registration bypassed source fence: %+v %v", result, err)
	}
	if _, ok := engine.JournaledCommand(command.OperationID); ok {
		t.Fatal("frozen command reached the native journal")
	}
	peer.SourceBondJoin = nil
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	if err := clusterRegistryCommandWritable(s, command); err != nil {
		t.Fatalf("cleared source fence still blocked registration: %v", err)
	}
}

func TestNoBondJoinRecordsRehomeBoundary(t *testing.T) {
	s := rehomeMember(t)
	data, err := os.ReadFile(filepath.Join(s.dir, "network/bond-rehome.json"))
	if err != nil {
		t.Fatalf("join omitted durable no-bond boundary: %v", err)
	}
	var marker struct {
		OldCluster string            `json:"old_cluster"`
		NewCluster string            `json:"new_cluster"`
		Pairs      []json.RawMessage `json:"pairs"`
	}
	if err := json.Unmarshal(data, &marker); err != nil {
		t.Fatal(err)
	}
	if marker.OldCluster != "old-cluster" || marker.NewCluster != "new-cluster" || len(marker.Pairs) != 0 {
		t.Fatalf("unexpected no-bond join boundary: %+v", marker)
	}
}

func TestAnonymousJoinDoesNotResumeBondAdoption(t *testing.T) {
	j := newRetainedJoinLab(t)
	state, err := loadClusterPeer(j.master)
	if err != nil {
		t.Fatal(err)
	}
	state.PendingBondJoin = &pendingBondJoin{OfferDigest: "unavailable"}
	if err := saveClusterPeer(j.master, state); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	ClusterPeerHandler(j.master).ServeHTTP(w, httptest.NewRequest(http.MethodPost, clusterJoinPath, strings.NewReader(`{}`)))
	if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != "join refused" {
		t.Fatalf("anonymous request reached recovery: %d %s", w.Code, w.Body.String())
	}
}

func TestRefusedRetainedBondJoinReleasesSourceFence(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint(restart), func(t *testing.T) {
			j := newRetainedJoinLab(t)
			oldExport := exportRetainedBondJoin
			exportRetainedBondJoin = func(context.Context, *vmhost.ManagedEngine, string, string) ([]protocol.BondRegistration, error) {
				return j.records, nil
			}
			t.Cleanup(func() { exportRetainedBondJoin = oldExport })
			conflict := destinationRetainedBond(j.records[0], j.master.State.ClusterID)
			conflict.MemberAccess = nil
			if err := vmhost.NewManaged(filepath.Join(j.master.dir, vmhost.JournalDir)).AdoptBondAuthority(context.Background(), j.master.State.ClusterID, j.master.State.HostID, []protocol.BondRegistration{conflict}); err != nil {
				t.Fatal(err)
			}
			if restart {
				state, err := loadClusterPeer(j.source)
				if err != nil {
					t.Fatal(err)
				}
				state.SourceBondJoin = &sourceBondJoin{OfferHash: fmt.Sprintf("%x", sha256.Sum256([]byte(j.offer.Token))), SourceClusterID: j.source.State.ClusterID, DestinationClusterID: j.master.State.ClusterID, CSRHash: j.offer.CSRHash, Bonds: j.records}
				if err := saveClusterPeer(j.source, state); err != nil {
					t.Fatal(err)
				}
			}
			if err := JoinClusterPeer(context.Background(), j.source, j.offer.URL, j.offer.CAPEM, j.invitation); err == nil {
				t.Fatal("conflicting bond joined")
			}
			state, err := loadClusterPeer(j.source)
			if err != nil || state.SourceBondJoin != nil {
				t.Fatalf("definite refusal retained source fence: %+v %v", state.SourceBondJoin, err)
			}
			masterState, err := loadClusterPeer(j.master)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := validatePeerJoinOffer(masterState, j.request, false); err == nil {
				t.Fatal("refused offer remained redeemable")
			}
		})
	}
}

func TestReplacementInvitationRecoversUncommittedSourceFence(t *testing.T) {
	j := newRetainedJoinLab(t)
	oldExport := exportRetainedBondJoin
	exportRetainedBondJoin = func(context.Context, *vmhost.ManagedEngine, string, string) ([]protocol.BondRegistration, error) {
		return j.records, nil
	}
	t.Cleanup(func() { exportRetainedBondJoin = oldExport })
	if err := JoinClusterPeer(context.Background(), j.source, j.offer.URL, j.offer.CAPEM, j.invitation); err != errBondPermitPending {
		t.Fatalf("prepare: %v", err)
	}
	state, err := loadClusterPeer(j.source)
	if err != nil || state.SourceBondJoin == nil {
		t.Fatalf("preparation lost source fence: %v", err)
	}
	original := *state.SourceBondJoin
	invitation, err := CreateClusterJoinInvitation(j.master, j.offer.URL, j.source.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := bindClusterJoinInvitation(invitation.Invitation, j.csr)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(bound)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRetainedJoinRecoveryOffer(offer, &original); err != nil {
		t.Fatalf("replacement lacks authenticated noncommit proof: %v", err)
	}
	forged := offer
	forged.RecoveryExpires = time.Now().Add(time.Hour)
	if err := verifyRetainedJoinRecoveryOffer(forged, &original); err == nil {
		t.Fatal("unsigned replacement accepted")
	}
	if err := JoinClusterPeer(context.Background(), j.source, j.offer.URL, j.offer.CAPEM, bound); err != errBondPermitPending {
		t.Fatalf("replacement could not prepare: %v", err)
	}
	state, err = loadClusterPeer(j.source)
	if err != nil || state.SourceBondJoin == nil || state.SourceBondJoin.OfferHash == original.OfferHash {
		t.Fatalf("replacement source fence was not durable: %+v %v", state.SourceBondJoin, err)
	}
	masterState, err := loadClusterPeer(j.master)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validatePeerJoinOffer(masterState, j.request, false); err == nil {
		t.Fatal("superseded offer remained redeemable")
	}
	// A replacement's refusal proof covers its predecessors, never a later attempt.
	later, err := CreateClusterJoinInvitation(j.master, j.offer.URL, j.source.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	boundLater, err := bindClusterJoinInvitation(later.Invitation, j.csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := JoinClusterPeer(context.Background(), j.source, j.offer.URL, j.offer.CAPEM, boundLater); err != errBondPermitPending {
		t.Fatalf("later replacement: %v", err)
	}
	state, err = loadClusterPeer(j.source)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRetainedJoinRecoveryOffer(offer, state.SourceBondJoin); err == nil {
		t.Fatal("stale replacement could abandon a later source fence")
	}
}

func TestRefusedRetainedJoinReplyLossKeepsReplacementProof(t *testing.T) {
	j := newRetainedJoinLab(t)
	oldExport := exportRetainedBondJoin
	exportRetainedBondJoin = func(context.Context, *vmhost.ManagedEngine, string, string) ([]protocol.BondRegistration, error) {
		return j.records, nil
	}
	t.Cleanup(func() { exportRetainedBondJoin = oldExport })
	conflict := destinationRetainedBond(j.records[0], j.master.State.ClusterID)
	conflict.MemberAccess = nil
	if err := vmhost.NewManaged(filepath.Join(j.master.dir, vmhost.JournalDir)).AdoptBondAuthority(context.Background(), j.master.State.ClusterID, j.master.State.HostID, []protocol.BondRegistration{conflict}); err != nil {
		t.Fatal(err)
	}
	j.lab.drop(j.master.State.HostID, "POST:"+clusterJoinPath)
	if err := JoinClusterPeer(context.Background(), j.source, j.offer.URL, j.offer.CAPEM, j.invitation); err == nil {
		t.Fatal("lost refusal reported success")
	}
	state, err := loadClusterPeer(j.source)
	if err != nil || state.SourceBondJoin == nil {
		t.Fatalf("lost refusal cleared source fence: %v", err)
	}
	invitation, err := CreateClusterJoinInvitation(j.master, j.offer.URL, j.source.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := bindClusterJoinInvitation(invitation.Invitation, j.csr)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(bound)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRetainedJoinRecoveryOffer(offer, state.SourceBondJoin); err != nil {
		t.Fatalf("lost refusal destroyed durable recovery proof: %v", err)
	}
	j.lab.drop(j.master.State.HostID, "")
	if err := JoinClusterPeer(context.Background(), j.source, j.offer.URL, j.offer.CAPEM, bound); err == nil {
		t.Fatal("conflicting replacement joined")
	}
	state, err = loadClusterPeer(j.source)
	if err != nil || state.SourceBondJoin != nil {
		t.Fatalf("replacement refusal kept source fence: %+v %v", state.SourceBondJoin, err)
	}
}

func TestExpiredBondJoinPreparationAllowsNewInvitation(t *testing.T) {
	j := newRetainedJoinLab(t)
	if ready, err := prepareBondJoin(j.master, &j.request); err != nil || ready {
		t.Fatalf("prepare: %v %v", ready, err)
	}
	state, err := loadClusterPeer(j.master)
	if err != nil {
		t.Fatal(err)
	}
	for key, offer := range state.Offers {
		offer.Expires = time.Now().Add(-time.Minute)
		state.Offers[key] = offer
	}
	if err := saveClusterPeer(j.master, state); err != nil {
		t.Fatal(err)
	}
	records, err := readBondJoinAdmissions(j.master)
	if err != nil {
		t.Fatal(err)
	}
	for i := range records {
		records[i].Expires = time.Now().Add(-time.Minute)
	}
	if err := saveBondJoinAdmissions(j.master, records); err != nil {
		t.Fatal(err)
	}
	invitation, err := CreateClusterJoinInvitation(j.master, j.lab.origin[j.master.State.HostID], j.source.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(invitation.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	request := j.request
	request.Offer = offer.Token
	if ready, err := prepareBondJoin(j.master, &request); err != nil || ready {
		t.Fatalf("new preparation: %v %v", ready, err)
	}
	pushReplicas(t, j.master)
	if ready, err := prepareBondJoin(j.master, &request); err != nil || !ready {
		t.Fatalf("new authority was not adopted: %v %v", ready, err)
	}
}

func TestPendingBondJoinSettlesAfterExistingMemberUnanswered(t *testing.T) {
	j := newRetainedJoinLab(t)
	if ready, err := prepareBondJoin(j.master, &j.request); err != nil || ready {
		t.Fatalf("prepare: %v %v", ready, err)
	}
	pushReplicas(t, j.master)
	if ready, err := prepareBondJoin(j.master, &j.request); err != nil || !ready {
		t.Fatalf("ready: %v %v", ready, err)
	}
	if _, err := acceptPeerJoin(j.master, j.request); err != nil {
		t.Fatal(err)
	}
	if err := resumePendingBondJoin(context.Background(), j.master); err != errBondPermitPending {
		t.Fatalf("initial adoption: %v", err)
	}
	state, err := loadClusterPeer(j.master)
	if err != nil {
		t.Fatal(err)
	}
	var behind []string
	for _, member := range state.Membership.Members {
		if member.HostID != j.master.State.HostID && member.HostID != j.source.State.HostID {
			behind = append(behind, member.HostID)
		}
	}
	markMembersBehind(t, j.master, behind...)
	_, digest, err := buildClusterAuthorityReplica(j.master)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := advanceClusterAuthorityGeneration(j.master, digest); err != nil {
		t.Fatal(err)
	}
	if err := resumePendingBondJoin(context.Background(), j.master); err != nil {
		t.Fatalf("unanswered member held committed adoption: %v", err)
	}
	state, err = loadClusterPeer(j.master)
	if err != nil || state.PendingBondJoin != nil {
		t.Fatalf("fence remained: %+v %v", state.PendingBondJoin, err)
	}
}

func TestPendingBondJoinRetiresAfterAuthenticatedRepoint(t *testing.T) {
	j := newRetainedJoinLab(t)
	j.commit(t)
	state, err := loadClusterPeer(j.master)
	if err != nil {
		t.Fatal(err)
	}
	admissions, err := readBondJoinAdmissions(j.master)
	if err != nil || len(admissions) != 1 {
		t.Fatalf("admissions: %v", err)
	}
	state.PendingBondJoin = &pendingBondJoin{OfferDigest: admissions[0].OfferDigest}
	if err := saveClusterPeer(j.master, state); err != nil {
		t.Fatal(err)
	}
	replica, _, err := buildClusterAuthorityReplica(j.master)
	if err != nil {
		t.Fatal(err)
	}
	membership := nextClusterMembership(state.Membership, "member-1", "")
	notice := protocol.ClusterAuthorityNotice{ClusterID: state.Membership.ClusterID, OperationID: "repoint-pending-join", Action: "promote", FromHostID: "member-1", ToHostID: j.master.State.HostID, TargetHostID: j.master.State.HostID, AuthorityGeneration: state.AuthorityGeneration + 1, Membership: membership, IssuedAt: time.Now().UTC()}
	if err := signClusterAuthorityNotice(state.CAKeyPEM, &notice); err != nil {
		t.Fatal(err)
	}
	caller, found := clusterMemberByID(state.Membership, "member-1")
	if !found {
		t.Fatal("successor missing")
	}
	if _, err := applyClusterRepoint(j.master, caller, protocol.ClusterTransferRequest{OperationID: notice.OperationID, Action: "repoint", Notice: notice}); err != nil {
		t.Fatal(err)
	}
	if err := resumePendingBondJoin(context.Background(), j.master); err == nil {
		t.Fatal("repoint without committed successor replica retired fence")
	}
	replica.Membership, replica.MasterHostID, replica.MemberHostID, replica.Generation = membership, "member-1", j.master.State.HostID, state.AuthorityGeneration+1
	if replica.Sections, err = replica.SectionDigests(); err != nil {
		t.Fatal(err)
	}
	signer, err := parseClusterCAKey(state.CAKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := signClusterAuthorityReplica(signer, &replica); err != nil {
		t.Fatal(err)
	}
	if err := replica.Valid(); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterReplica(j.master, clusterReplicaRecord{Replica: replica, Verified: true, ReceivedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if err := resumePendingBondJoin(context.Background(), j.master); err != nil {
		t.Fatalf("signed successor left stale adoption fence: %v", err)
	}
	state, err = loadClusterPeer(j.master)
	if err != nil || state.PendingBondJoin != nil {
		t.Fatalf("demoted master retained fence: %+v %v", state.PendingBondJoin, err)
	}
}

func TestReplacementInvitationsRespectDecoderBound(t *testing.T) {
	for _, kind := range []string{"brokered", "csr"} {
		t.Run(kind, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			member := peerStore(t, "member-1", "source-1")
			csr, err := ClusterJoinCSR(member)
			if err != nil {
				t.Fatal(err)
			}
			refused := false
			var first peerOffer
			for i := 0; i < 160; i++ {
				var encoded string
				if kind == "brokered" {
					invitation, err := CreateClusterJoinInvitation(s, "https://master.example.test", member.State.HostID)
					encoded = invitation.Invitation
					if err != nil {
						if !strings.Contains(err.Error(), "size limit") || encoded != "" {
							t.Fatalf("invitation %d: %v", i+1, err)
						}
						refused = true
						break
					}
				} else {
					_, encoded, err = CreateClusterJoinOffer(s, "https://master.example.test", member.State.HostID, csr)
					if err != nil {
						if !strings.Contains(err.Error(), "size limit") || encoded != "" {
							t.Fatalf("offer %d: %v", i+1, err)
						}
						refused = true
						break
					}
				}
				offer, err := decodePeerOffer(encoded)
				if err != nil {
					t.Fatalf("producer returned invalid invitation %d: %v", i+1, err)
				}
				if len(encoded) > 8192 {
					t.Fatal("invitation exceeds the join command contract")
				}
				if i == 0 {
					first = offer
				}
				bound, err := bindClusterJoinInvitation(encoded, csr)
				if err != nil || ValidateClusterJoinOffer(bound) != nil {
					t.Fatalf("invitation %d cannot bind CSR: %v", i+1, err)
				}
			}
			if !refused {
				t.Fatal("unbounded replacement proof was issued")
			}
			state, err := loadClusterPeer(s)
			if err != nil {
				t.Fatal(err)
			}
			digest := offerDigest(first.Token, first.ClusterID, first.MasterHostID, first.MemberHostID, first.CSRHash)
			if offer, ok := state.Offers[digest]; !ok || !offer.Expires.IsZero() || offer.CertificatePEM != "" {
				t.Fatal("superseded offer refusal was lost")
			}
		})
	}
}
