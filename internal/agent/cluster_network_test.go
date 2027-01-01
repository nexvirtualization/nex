// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func writeAppliedClusterNetwork(t *testing.T, s *Store, network protocol.NetworkRegistration) {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	network.MemberAccess, network.OperationID, network.Status, network.Error = nil, "", "", ""
	if network.Generation == 0 {
		network.Generation = 1
	}
	op := "network-" + network.ID
	journal, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: op, Kind: "network-register", Network: &network},
		"result":  protocol.Result{OperationID: op, Status: "succeeded"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, op+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
}

// writeAppliedClusterNetworkMap journals a succeeded network-map, as the master's Core records
// one for a detected or operator-chosen member uplink.
func writeAppliedClusterNetworkMap(t *testing.T, s *Store, id string, expected uint64, row protocol.HostUplink) {
	t.Helper()
	op := "map-" + id + "-" + row.HostID + "-" + strconv.FormatUint(expected, 10)
	journal, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: op, Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "map", ResourceID: id, ClusterID: s.State.ClusterID, HostID: s.State.HostID,
			ExpectedGeneration: expected, HostUplink: &row,
		}},
		"result": protocol.Result{OperationID: op, Status: "succeeded"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, op+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestClusterNetworkPeerListAndMemberReconcile(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	vlan := protocol.NetworkRegistration{
		ID: "vlan-100", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Servers",
		Kind: "vlan", Source: protocol.GuestBridge("nex1", 100), Uplink: "nex1", VLAN: 100, Generation: 1,
	}
	local := protocol.NetworkRegistration{
		ID: "local-br", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "nex0 untagged",
		Kind: "bridge", Source: "br0", Uplink: "nex0",
	}
	writeAppliedClusterNetwork(t, master, vlan)
	writeAppliedClusterNetwork(t, master, local)
	writeAppliedClusterNetworkMap(t, master, vlan.ID, 1, protocol.HostUplink{HostID: member.State.HostID, Uplink: "nex1", Method: "detected"})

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

	resp, err := client.Get(server.URL + "/api/v1/cluster/networks")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d", resp.StatusCode)
	}
	var listed []protocol.NetworkRegistration
	if err = json.NewDecoder(resp.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 || listed[0].ID != vlan.ID || listed[0].HostID != member.State.HostID {
		t.Fatalf("peer network list = %#v", listed)
	}

	applied := false
	previous := applyClusterNetwork
	t.Cleanup(func() { applyClusterNetwork = previous })
	applyClusterNetwork = func(_ context.Context, s *Store, network protocol.NetworkRegistration) error {
		applied = true
		writeAppliedClusterNetwork(t, s, network)
		return nil
	}
	if err = reconcileClusterNetworksFromMaster(context.Background(), member, time.Second); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !applied {
		t.Fatal("member did not apply cluster VLAN")
	}
	reported := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{vlan, local})
	if len(reported[0].MemberAccess) != 1 || reported[0].MemberAccess[0].HostID != member.State.HostID || reported[0].MemberAccess[0].Error != "" || !reported[0].MemberAccess[0].UplinkPresent {
		t.Fatalf("member access = %#v", reported[0].MemberAccess)
	}
	if len(reported[1].MemberAccess) != 0 {
		t.Fatalf("host-local bridge carried member access: %#v", reported[1].MemberAccess)
	}
}

// Member rows are the master's report of its own cluster. A member reporting placeholder rows
// for its peers invents cluster state it is not responsible for, and an ejected host's last
// report must stop being reported rather than persisting in the process-local map.
func TestClusterMemberAccessIsReportedOnlyByTheMaster(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	ClearClusterNetworkAccessForTest(member)
	vlan := protocol.NetworkRegistration{ID: "vlan-1", ClusterID: "cluster-1", HostID: master.State.HostID, Kind: "vlan", Source: "nex1v10", Uplink: "nex1", VLAN: 10, Generation: 1}
	if reported := ClusterNetworkMemberAccess(member, []protocol.NetworkRegistration{vlan}); len(reported[0].MemberAccess) != 0 {
		t.Fatalf("member reported cluster network member access: %#v", reported[0].MemberAccess)
	}
}

// Discarding the network converge result left a member whose VLAN never materialized
// reporting itself healthy. The check states the outcome only; remote error text may name
// hosts or credentials and never belongs in a reported check.
func TestClusterConvergeChecksSurfaceMemberFailures(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	ClearClusterConvergeStatusForTest(member)
	if checks := ClusterConvergeChecks(master); len(checks) != 1 || checks[0].Status != "healthy" {
		t.Fatalf("master converge clear checks: %#v", checks)
	}
	checks := ClusterConvergeChecks(member)
	if len(checks) != 1 || checks[0].Status != "unknown" {
		t.Fatalf("first pass checks = %#v", checks)
	}
	recordClusterConverge(member, clusterNetworkConvergeCheck, errors.New("transport failed: secret-marker"))
	checks = ClusterConvergeChecks(member)
	if len(checks) != 1 || checks[0].Status != "failed" || checks[0].Error != "The last attempt failed." || strings.Contains(checks[0].Error, "secret") {
		t.Fatalf("network converge check = %#v", checks)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(member)
	if err == nil {
		state.Membership.MasterHostID = member.State.HostID
		err = saveClusterPeer(member, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	checks = ClusterConvergeChecks(member)
	if len(checks) != 1 || checks[0].Status != "healthy" || checks[0].Freshness != "fresh" {
		t.Fatalf("new master converge clears = %#v", checks)
	}
}

// A journal entry records what this host was asked to apply, not what is on the host now.
// Converge that short-circuits on it reports a removed guest bridge as present forever.
func TestClusterNetworkConvergeObservesTheBridgeOnAJournalMatch(t *testing.T) {
	member := peerStore(t, "member-1", "cluster-1")
	vlan := protocol.NetworkRegistration{
		ID: "vlan-100", ClusterID: "cluster-1", HostID: member.State.HostID, Name: "Servers",
		Kind: "vlan", Source: protocol.GuestBridge("nexqa", 100), Uplink: "nexqa", VLAN: 100, Generation: 1,
	}
	writeAppliedClusterNetwork(t, member, vlan)
	if err := applyClusterNetworkNative(context.Background(), member, vlan); err == nil {
		t.Fatal("converge reported a guest bridge that is not present on this host")
	}
}

// clusterJournalEntries counts the managed journal files a store holds. A member converge pass
// runs every probe tick, so how many entries a persistently failing resource mints per day is
// the safety property here: the engine refuses every managed operation past 10000 entries.
func clusterJournalEntries(t *testing.T, s *Store) int {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.dir, vmhost.JournalDir))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		// The engine keeps its lock file in the same directory.
		if filepath.Ext(e.Name()) == ".json" {
			n++
		}
	}
	return n
}

// useClusterNetworkSysfs points the apply precheck at scratch sysfs and procfs roots, and
// native network applies at a scratch /etc/network of this test's own: a guest bridge
// stanza another test left in the package-wide one reads as foreign to the next test.
func useClusterNetworkSysfs(t *testing.T) string {
	t.Helper()
	sys, proc := t.TempDir()+"/", t.TempDir()+"/"
	t.Cleanup(vmhost.NetworkSysfsRootsForTests(sys, proc))
	t.Cleanup(vmhost.HostNetworkDirForTests(t.TempDir()))
	return sys
}

func qaClusterVLAN(s *Store) protocol.NetworkRegistration {
	return protocol.NetworkRegistration{
		ID: "vlan-100", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "Servers",
		Kind: "vlan", Source: protocol.GuestBridge("nexqa", 100), Uplink: "nexqa", VLAN: 100, Generation: 1,
	}
}

// Recheck missing uplinks on every tick. Journaling the refusal would replay it
// under the same operation ID until the UTC hour changes.
func TestClusterNetworkApplyRefusalJournalsNothingAndRetriesWhenTheCauseIsFixed(t *testing.T) {
	member := peerStore(t, "member-1", "cluster-1")
	sys := useClusterNetworkSysfs(t)
	vlan := qaClusterVLAN(member)
	for pass := 0; pass < 3; pass++ {
		err := applyClusterNetworkNative(context.Background(), member, vlan)
		var refusal clusterConvergeRefusal
		if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "nexqa") {
			t.Fatalf("pass %d apply error = %v", pass, err)
		}
		if n := clusterJournalEntries(t, member); n != 0 {
			t.Fatalf("pass %d: a persistently refused apply journalled %d entries", pass, n)
		}
	}
	// The operator creates the uplink. The very next pass must attempt the apply for real,
	// in the same clock hour, rather than replaying the stored failure.
	if err := os.MkdirAll(sys+vlan.Uplink, 0700); err != nil {
		t.Fatal(err)
	}
	if err := applyClusterNetworkNative(context.Background(), member, vlan); err == nil {
		t.Fatal("apply succeeded although this host has no such uplink")
	}
	if n := clusterJournalEntries(t, member); n != 1 {
		t.Fatalf("member did not retry on the next tick after the cause was fixed: %d journal entries", n)
	}
}

// The bound the hour-pinned operation ID buys: a failure the precheck cannot see coming still
// journals at most one entry per UTC hour, so a member that never converges writes at most 24
// entries per resource per day and cannot reach the engine's 10000-entry cap by itself.
func TestClusterNetworkUnexpectedFailureJournalsAtMostOncePerHour(t *testing.T) {
	member := peerStore(t, "member-1", "cluster-1")
	sys := useClusterNetworkSysfs(t)
	vlan := qaClusterVLAN(member)
	// The precheck passes; the native apply still fails, because the real host has no such NIC.
	if err := os.MkdirAll(sys+vlan.Uplink, 0700); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 9, 19, 0, 0, 0, 0, time.UTC)
	previous := clusterConvergeNow
	t.Cleanup(func() { clusterConvergeNow = previous })
	for tick := time.Duration(0); tick < 24*time.Hour; tick += time.Minute {
		clusterConvergeNow = func() time.Time { return base.Add(tick) }
		if err := applyClusterNetworkNative(context.Background(), member, vlan); err == nil {
			t.Fatalf("apply succeeded at %v", tick)
		}
	}
	if n := clusterJournalEntries(t, member); n > 24 {
		t.Fatalf("a day of failing converge passes journalled %d entries", n)
	}
}

// A replayed journal failure is not an observation. Re-posting it with this pass's clock made
// the master's member_access row look like a fresh observation of a condition nobody checked.
func TestClusterNetworkReplayedFailureKeepsTheMastersObservation(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	ClearClusterNetworkAccessForTest(master)
	vlan := protocol.NetworkRegistration{
		ID: "vlan-100", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Servers",
		Kind: "vlan", Source: protocol.GuestBridge("nex1", 100), Uplink: "nex1", VLAN: 100, Generation: 1,
	}
	writeAppliedClusterNetwork(t, master, vlan)
	writeAppliedClusterNetworkMap(t, master, vlan.ID, 1, protocol.HostUplink{HostID: member.State.HostID, Uplink: "nex1", Method: "detected"})
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)

	previous := applyClusterNetwork
	t.Cleanup(func() { applyClusterNetwork = previous })
	applyClusterNetwork = func(context.Context, *Store, protocol.NetworkRegistration) error {
		return clusterConvergeRefusalf("uplink nex1 does not exist on this host")
	}
	if err = reconcileClusterNetworksFromMaster(context.Background(), member, time.Second); err == nil {
		t.Fatal("reconcile reported success for a refused apply")
	}
	reported := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{vlan})
	if len(reported[0].MemberAccess) != 1 || reported[0].MemberAccess[0].Error == "" {
		t.Fatalf("freshly refused apply was not reported: %#v", reported[0].MemberAccess)
	}
	firstSeen := reported[0].MemberAccess[0].ObservedAt
	if time.Since(firstSeen) > time.Minute {
		t.Fatalf("a freshly evaluated refusal carried an old observation time: %v", firstSeen)
	}

	replayedAt := time.Now().UTC().Add(-42 * time.Minute)
	applyClusterNetwork = func(context.Context, *Store, protocol.NetworkRegistration) error {
		return clusterReplayedFailure{at: replayedAt, detail: "uplink nex1 does not exist on this host"}
	}
	time.Sleep(time.Millisecond)
	if err = reconcileClusterNetworksFromMaster(context.Background(), member, time.Second); err == nil {
		t.Fatal("reconcile reported success for a replayed failure")
	}
	reported = ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{vlan})
	if len(reported[0].MemberAccess) != 1 || !reported[0].MemberAccess[0].ObservedAt.Equal(firstSeen) {
		t.Fatalf("a replayed journal failure was re-stamped as a new observation: %#v", reported[0].MemberAccess)
	}
}

// The precheck must refuse exactly the host preconditions the native apply refuses, and must
// never approve on a condition it cannot see: it only ever returns a refusal or nil.
func TestClusterNetworkApplyPrecheckRefusals(t *testing.T) {
	sys := useClusterNetworkSysfs(t)
	vlan := protocol.NetworkRegistration{
		ID: "vlan-100", ClusterID: "cluster-1", Kind: "vlan",
		Source: protocol.GuestBridge("nexqa", 100), Uplink: "nexqa", VLAN: 100, Generation: 1,
	}
	mk := func(parts ...string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(append([]string{sys}, parts...)...), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := clusterNetworkApplyRefusal(protocol.NetworkRegistration{ID: "x", Kind: "vlan", Uplink: "nexqa"}); err == nil {
		t.Fatal("precheck accepted an invalid VLAN registration")
	}
	if err := clusterNetworkApplyRefusal(vlan); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing uplink = %v", err)
	}
	mk("nexqa", "bridge")
	if err := clusterNetworkApplyRefusal(vlan); err == nil || !strings.Contains(err.Error(), "physical NIC or bond") {
		t.Fatalf("bridge uplink = %v", err)
	}
	if err := os.RemoveAll(filepath.Join(sys, "nexqa", "bridge")); err != nil {
		t.Fatal(err)
	}
	mk("bond9", "bonding")
	if err := os.Symlink(filepath.Join(sys, "bond9"), filepath.Join(sys, "nexqa", "master")); err != nil {
		t.Fatal(err)
	}
	if err := clusterNetworkApplyRefusal(vlan); err == nil || !strings.Contains(err.Error(), "member of bond") {
		t.Fatalf("bond member uplink = %v", err)
	}
	if err := os.Remove(filepath.Join(sys, "nexqa", "master")); err != nil {
		t.Fatal(err)
	}
	mk("nexqa.100")
	mk("someone-else")
	if err := os.Symlink(filepath.Join(sys, "someone-else"), filepath.Join(sys, "nexqa.100", "master")); err != nil {
		t.Fatal(err)
	}
	if err := clusterNetworkApplyRefusal(vlan); err == nil || !strings.Contains(err.Error(), "already used by") {
		t.Fatalf("claimed VLAN device = %v", err)
	}
	if err := os.Remove(filepath.Join(sys, "nexqa.100", "master")); err != nil {
		t.Fatal(err)
	}
	mk(vlan.Source)
	if err := clusterNetworkApplyRefusal(vlan); err == nil || !strings.Contains(err.Error(), "not a bridge") {
		t.Fatalf("bridge name taken = %v", err)
	}
	mk(vlan.Source, "bridge")
	if err := clusterNetworkApplyRefusal(vlan); err != nil {
		t.Fatalf("precheck refused a host that satisfies every visible precondition: %v", err)
	}
}

func TestClusterNetworkMemberAccessAwaitingPlaceholder(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	ClearClusterNetworkAccessForTest(master)
	vlan := protocol.NetworkRegistration{ID: "vlan-1", ClusterID: "cluster-1", HostID: master.State.HostID, Kind: "vlan", Source: "nex1v10", Uplink: "nex1", VLAN: 10, Generation: 1}
	reported := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{vlan})
	if len(reported[0].MemberAccess) != 1 || reported[0].MemberAccess[0].Error != "awaiting member reconciliation" {
		t.Fatalf("placeholder = %#v", reported[0].MemberAccess)
	}
}

func p06PrivateCommand(s *Store, id, operation string) protocol.Command {
	return protocol.Command{OperationID: operation, Kind: "network-register", Network: &protocol.NetworkRegistration{ID: id, Name: id, ClusterID: s.State.ClusterID, HostID: s.State.HostID, Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
}

func p06WriteJournal(t *testing.T, s *Store, command protocol.Command, status, stage string) {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: command.OperationID, Status: status}, "stage": stage})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, command.OperationID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestP06MasterPrivateReconcileContinuesAfterRevokedPeerAndRecoversCreate(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	bad := p06PrivateCommand(s, "a-revoked", "bad-create")
	bad.Network.Private.VNI = 1
	bad.Network.Source, _ = vmhost.PrivateNetworkDevices(bad.Network.ID)
	bad.Network.Private.Bindings = []protocol.PrivateBinding{{HostID: "revoked-1", Interface: "eth0", Address: "192.0.2.2"}}
	p06WriteJournal(t, s, bad, "succeeded", "")
	good := p06PrivateCommand(s, "z-healthy", "good-create")
	good.Network.Private.VNI = 2
	good.Network.Source, _ = vmhost.PrivateNetworkDevices(good.Network.ID)
	p06WriteJournal(t, s, good, "pending", "private-applying")
	if err := reconcileMasterPrivateNetworks(context.Background(), s, time.Second); err == nil {
		t.Fatal("revoked peer was ignored")
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	_, result, exists, err := engine.PrivateNetworkRegistrationResult(good.OperationID)
	if err != nil || !exists || result.Status != "succeeded" {
		t.Fatalf("healthy create not recovered: %+v %v", result, err)
	}
	if err := reconcileMasterPrivateNetworks(context.Background(), s, time.Second); err == nil {
		t.Fatal("revoked peer was ignored on retry")
	}
}

func TestUnconfirmedPrivateRestoreDoesNotResumePendingMutation(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Restricted = &clusterRestrictedRecord{Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	command := p06PrivateCommand(s, "pending-network", "pending-create")
	command.Network.Private.VNI = 1
	command.Network.Source, _ = vmhost.PrivateNetworkDevices(command.Network.ID)
	command.Network.Private.Bindings = []protocol.PrivateBinding{{HostID: s.State.HostID, Interface: "eth0", Address: "192.0.2.1"}}
	p06WriteJournal(t, s, command, "pending", "private-applying")
	if err := reconcileMasterPrivateNetworks(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	_, result, exists, err := engine.PrivateNetworkRegistrationResult(command.OperationID)
	if err != nil || !exists || result.Status != "pending" {
		t.Fatalf("unconfirmed master resumed a network mutation: %+v %v", result, err)
	}
}

func TestP06ResumePrivateAdmissionsKeepsLaterResultsAfterError(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	bad := p06PrivateCommand(s, "a-bad", "bad-admission")
	bad.Network.HostID = "old-master"
	bad.Network.Private.Bindings = []protocol.PrivateBinding{{HostID: "revoked-1", Interface: "eth0", Address: "192.0.2.2"}}
	if _, err := reservePrivateVNI(s, bad); err != nil {
		t.Fatal(err)
	}
	good := p06PrivateCommand(s, "z-good", "good-admission")
	normalized, err := reservePrivateVNI(s, good)
	if err != nil {
		t.Fatal(err)
	}
	p06WriteJournal(t, s, normalized, "succeeded", "")
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	results, err := resumePrivateNetworkAdmissions(context.Background(), s, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)))
	if err == nil {
		t.Fatal("bad retarget error was discarded")
	}
	if len(results) != 1 || results[0].OperationID != good.OperationID {
		t.Fatalf("later admission starved: %+v %v", results, err)
	}
}

func TestP06PromotionRetainsRemovedPrivateAllocationWithoutLocalTombstone(t *testing.T) {
	lab := promotionLab(t, 2)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	create := p06PrivateCommand(master, "retired-network", "retired-create")
	normalized, err := reservePrivateVNI(master, create)
	if err != nil {
		t.Fatal(err)
	}
	p06WriteJournal(t, master, normalized, "succeeded", "")
	remove := protocol.Command{OperationID: "retired-remove", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: create.Network.ID, ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1}}
	p06WriteJournal(t, master, remove, "succeeded", "")
	pushReplicas(t, master)
	if len(storedReplica(t, candidate).Replica.RetiredPrivateVNIReservations) != 1 {
		t.Fatal("removed allocation missing from signed authority")
	}
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("promote-retired", "member-1"))
	if result.Status != "succeeded" {
		t.Fatalf("promotion: %+v", result)
	}
	engine := vmhost.NewManaged(filepath.Join(candidate.dir, vmhost.JournalDir))
	results, err := resumePrivateNetworkAdmissions(context.Background(), candidate, engine)
	if err != nil || len(results) != 0 {
		t.Fatalf("retired allocation resumed: %+v %v", results, err)
	}
	if _, _, exists, err := engine.PrivateNetworkRegistrationResult(create.OperationID); err != nil || exists {
		t.Fatalf("retired create was journaled: %t %v", exists, err)
	}
	replica, _, err := buildClusterAuthorityReplica(candidate)
	if err != nil || len(replica.RetiredPrivateVNIReservations) != 1 {
		t.Fatalf("rebuilt authority lost removal: %+v %v", replica.RetiredPrivateVNIReservations, err)
	}
	pushReplicas(t, candidate)
	next := lab.host("member-2")
	if len(storedReplica(t, next).Replica.RetiredPrivateVNIReservations) != 1 {
		t.Fatal("next promotion target lost retirement")
	}
	lab.powerOff(candidate.State.HostID)
	command := promoteCommand("promote-retired-again", next.State.HostID)
	command.Cluster.FenceHostIDs = promotionVerdict(t, next).FenceHostIDs
	if result := ExecuteClusterPromotion(context.Background(), next, command); result.Status != "succeeded" {
		t.Fatalf("second promotion: %+v", result)
	}
	if results, err := resumePrivateNetworkAdmissions(context.Background(), next, vmhost.NewManaged(filepath.Join(next.dir, vmhost.JournalDir))); err != nil || len(results) != 0 {
		t.Fatalf("second promotion replayed retirement: %+v %v", results, err)
	}
	other := &Store{dir: candidate.dir, State: State{ClusterID: "different-cluster"}}
	if retired, err := retiredPrivateNetworkAllocations(other, nil); err != nil || len(retired) != 0 {
		t.Fatalf("old cluster retirement leaked: %+v %v", retired, err)
	}
}

func TestP06ResumePrivateAdmissionsSkipsSettledAuthorityWork(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	command := p06PrivateCommand(master, "settled-network", "settled-create")
	normalized, err := reservePrivateVNI(master, command)
	if err != nil {
		t.Fatal(err)
	}
	p06WriteJournal(t, master, normalized, "succeeded", "")
	master.State.Journal[command.OperationID] = JournalEntry{Status: "succeeded"}
	if err := master.Save(); err != nil {
		t.Fatal(err)
	}
	before := peerState(t, master).AuthorityGeneration
	results, err := resumePrivateNetworkAdmissions(context.Background(), master, vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)))
	if err != nil || len(results) != 0 {
		t.Fatalf("settled admission replayed: %+v %v", results, err)
	}
	if after := peerState(t, master).AuthorityGeneration; after != before {
		t.Fatalf("settled admission rebuilt/pushed authority: %d -> %d", before, after)
	}
}

func TestP06PrivateRetirementValidation(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	command := p06PrivateCommand(s, "retired-network", "retired-create")
	if _, err := reservePrivateVNI(s, command); err != nil {
		t.Fatal(err)
	}
	reservations, err := loadPrivateVNIs(s)
	if err != nil {
		t.Fatal(err)
	}
	replica := protocol.ClusterAuthorityReplica{ClusterID: s.State.ClusterID, PrivateVNIReservations: reservations, RetiredPrivateVNIReservations: reservations}
	if err := validatePrivateNetworkRetirements(replica); err != nil {
		t.Fatal(err)
	}
	replica.Networks = []protocol.NetworkRegistration{{ID: command.Network.ID}}
	if err := validatePrivateNetworkRetirements(replica); err == nil {
		t.Fatal("live network retired")
	}
	replica.Networks = nil
	replica.ClusterID = "other-cluster"
	if err := validatePrivateNetworkRetirements(replica); err == nil {
		t.Fatal("foreign allocation retired")
	}
	replica.ClusterID = s.State.ClusterID
	replica.PrivateVNIReservations = nil
	if err := validatePrivateNetworkRetirements(replica); err == nil {
		t.Fatal("unretained allocation retired")
	}
}

func TestP06PrivateRetirementAdoptionPinsConfirmedGeneration(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	command := p06PrivateCommand(master, "retired-network", "retired-create")
	normalized, err := reservePrivateVNI(master, command)
	if err != nil {
		t.Fatal(err)
	}
	p06WriteJournal(t, master, normalized, "succeeded", "")
	pushReplicas(t, master)
	confirmed := storedReplica(t, candidate).Replica
	remove := protocol.Command{OperationID: "retired-remove", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: command.Network.ID, ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1}}
	p06WriteJournal(t, master, remove, "succeeded", "")
	pushReplicas(t, master)
	latest := storedReplica(t, candidate).Replica
	if latest.Generation <= confirmed.Generation || len(latest.RetiredPrivateVNIReservations) != 1 {
		t.Fatal("fixture did not advance removal authority")
	}
	peer := peerState(t, candidate)
	peer.Transfer = &clusterTransferRecord{OperationID: "promotion-confirmed", Action: "promote", Role: "candidate", AuthorityGeneration: confirmed.Generation}
	if err := saveClusterPeer(candidate, peer); err != nil {
		t.Fatal(err)
	}
	if err := adoptPrivateVNIs(candidate, confirmed.PrivateVNIReservations); err == nil {
		t.Fatal("newer retirement mixed into an older confirmed adoption")
	}
	if _, err := os.Stat(retiredPrivateVNIFile(candidate)); !os.IsNotExist(err) {
		t.Fatalf("unconfirmed retirement persisted: %v", err)
	}
}

func TestPrivateFailedMapMarkerRecoversAfterRestart(t *testing.T) {
	for _, test := range []struct{ status, stage string }{{"failed", "validating"}, {"failed", "private-applying"}, {"needs_attention", "private-applying"}, {"succeeded", "private-applying"}} {
		t.Run(test.status+"/"+test.stage, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			command := protocol.Command{OperationID: "map-1", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: "net-1", ClusterID: "cluster-1", HostID: "master-1", ExpectedGeneration: 1, PrivateBinding: &protocol.PrivateBinding{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}}}
			writeResourceRemovalJournal(t, s, command, test.status, test.stage)
			storage, err := loadClusterStorage(s)
			if err != nil {
				t.Fatal(err)
			}
			key := clusterResourceMutationKey("network", "net-1")
			storage.Mutations[key] = command.OperationID
			if err = saveClusterStorage(s, storage); err != nil {
				t.Fatal(err)
			}
			completion, resumed, err := reconcilePendingResourceRemoval(context.Background(), s, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)))
			if err != nil {
				t.Fatal(err)
			}
			storage, err = loadClusterStorage(s)
			if err != nil {
				t.Fatal(err)
			}
			if test.status == "failed" && test.stage != "private-applying" {
				if !resumed || completion.result.Status != "failed" || storage.Mutations[key] != "" {
					t.Fatalf("failed map did not release exact marker: %+v %v %+v", completion, resumed, storage.Mutations)
				}
			} else if resumed || storage.Mutations[key] != command.OperationID {
				t.Fatalf("unsettled map lost its fence: %v %+v", resumed, storage.Mutations)
			}
		})
	}
}

func TestPrivateRegisterReplayPreservesDurableOutcomeWithoutPeers(t *testing.T) {
	for _, status := range []string{"succeeded", "failed", "needs_attention"} {
		t.Run(status, func(t *testing.T) {
			master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other")
			joinPeerMember(t, master, member)
			original := protocol.Command{OperationID: "private-1", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
			normalized, err := reservePrivateVNI(master, original)
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(master.dir, vmhost.JournalDir)
			if err = os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			journal, err := json.Marshal(map[string]any{"command": normalized, "original_command": original, "stage": "applying", "result": protocol.Result{OperationID: original.OperationID, Status: status, Error: "durable result", ObservedAt: time.Now().UTC()}})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(dir, original.OperationID+".json"), journal, 0600); err != nil {
				t.Fatal(err)
			}
			engine := vmhost.NewManaged(dir)
			if _, _, exists, err := engine.PrivateNetworkRegistrationResult(original.OperationID); err != nil || !exists {
				t.Fatalf("invalid fixture: %v %v", exists, err)
			}
			result, err := runManagedCommand(context.Background(), engine, master, original)
			if err != nil {
				t.Fatal(err)
			}
			if status == "failed" {
				if result.Status != "failed" || result.Error != "durable result" {
					t.Fatalf("replaced durable failure: %+v", result)
				}
			} else if result.Status != "needs_attention" && result.Status != status {
				t.Fatalf("lost durable outcome after admission refusal: %+v", result)
			}
			if status == "succeeded" {
				t.Run("after-removal", func(t *testing.T) {
					removal := protocol.Command{OperationID: "remove-1", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: "net-1", ClusterID: "cluster-1", HostID: "master-1", ExpectedGeneration: 1}}
					writeResourceRemovalJournal(t, master, removal, "succeeded", "removing")
					result, err := runManagedCommand(context.Background(), engine, master, original)
					if err != nil || result.Status != "succeeded" || result.Error != "durable result" {
						t.Fatalf("removed network lost its original creation result: %+v %v", result, err)
					}
				})
			}
			changed := original
			network := *original.Network
			network.Name = "changed request"
			changed.Network = &network
			result, err = runManagedCommand(context.Background(), engine, master, changed)
			if err != nil || result.Status != "failed" || result.Error == "durable result" {
				t.Fatalf("changed request replayed original result: %+v %v", result, err)
			}
		})
	}
}

func TestPrivateFailedMapFinisherReleasesMarker(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	original := protocol.Command{OperationID: "private-1", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	normalized, err := reservePrivateVNI(s, original)
	if err != nil {
		t.Fatal(err)
	}
	writeAppliedClusterNetwork(t, s, *normalized.Network)
	command := protocol.Command{OperationID: "map-1", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: "net-1", ClusterID: "cluster-1", HostID: "master-1", ExpectedGeneration: 1, PrivateBinding: &protocol.PrivateBinding{HostID: "master-1"}}}
	finish, err := BeginClusterResourceRemoval(context.Background(), s, command)
	if err != nil {
		t.Fatal(err)
	}
	writeResourceRemovalJournal(t, s, command, "failed", "validating")
	finish(true, true)
	storage, err := loadClusterStorage(s)
	if err != nil || storage.Mutations[clusterResourceMutationKey("network", "net-1")] != "" {
		t.Fatalf("definite failed map retained marker: %+v %v", storage.Mutations, err)
	}
}

func TestP06PrivateNetworkAccessIncludesOnlyParticipants(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	a := peerStore(t, "member-a", "other-a")
	b := peerStore(t, "member-b", "other-b")
	joinPeerMember(t, master, a)
	joinPeerMember(t, master, b)
	network := protocol.NetworkRegistration{ID: "private-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Kind: "private", Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID, Interface: "eth0", Address: "192.0.2.1"}, {HostID: a.State.HostID, Interface: "eth0", Address: "192.0.2.2"}}}}
	for _, bindings := range [][]protocol.PrivateBinding{network.Private.Bindings, network.Private.Bindings[1:]} {
		network.Private.Bindings = bindings
		rows := ClusterNetworkMemberAccess(master, []protocol.NetworkRegistration{network})[0].MemberAccess
		if len(rows) != len(bindings) {
			t.Fatalf("participant rows = %+v, bindings = %+v", rows, bindings)
		}
		for _, row := range rows {
			bound := false
			for _, binding := range bindings {
				bound = bound || binding.HostID == row.HostID
			}
			if !bound {
				t.Fatalf("unbound host reported as awaiting verification: %+v", row)
			}
		}
	}
}

func TestP06PlacementReplyScopesCurrentNetworks(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	member.State.ClusterID = master.State.ClusterID
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
	vm.ClusterID = master.State.ClusterID
	vm.NICs = []protocol.VMNIC{{NetworkID: "selected-bridge", Model: "virtio"}}
	command := protocol.Command{OperationID: "placement-many-networks", Kind: "vm-create", VM: vm}
	dir := filepath.Join(member.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(command protocol.Command) {
		t.Helper()
		data, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: command.OperationID, Status: "succeeded"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, command.OperationID+".json"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(command) // Exact replay needs no native placement commands.
	for i := 0; i < 300; i++ {
		id := fmt.Sprintf("old-private-%03d", i)
		private := &protocol.PrivateNetwork{VNI: uint32(i + 1), MTU: 1450}
		for j := 0; j < 20; j++ {
			private.Bindings = append(private.Bindings, protocol.PrivateBinding{HostID: fmt.Sprintf("host-%d", j), Interface: "eth0", Address: fmt.Sprintf("192.0.2.%d", j+1)})
		}
		bridge, _ := vmhost.PrivateNetworkDevices(id)
		writeAppliedClusterNetwork(t, member, protocol.NetworkRegistration{ID: id, ClusterID: member.State.ClusterID, HostID: member.State.HostID, Kind: "private", Source: bridge, Generation: 1, Private: private})
		if i%2 == 0 {
			write(protocol.Command{OperationID: "remove-" + id, Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: id, ClusterID: member.State.ClusterID, HostID: member.State.HostID, ExpectedGeneration: 1}})
		}
	}
	writeAppliedClusterNetwork(t, member, protocol.NetworkRegistration{ID: "selected-bridge", ClusterID: member.State.ClusterID, HostID: member.State.HostID, Kind: "bridge", Source: "br0"})
	var selected protocol.ClusterMember
	for _, candidate := range membership.Members {
		if candidate.HostID == member.State.HostID {
			selected = candidate
		}
	}
	reply, err := clusterVMPlacement(context.Background(), master, membership, selected, command)
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Networks) != 1 || reply.Networks[0].ID != "selected-bridge" || reply.Networks[0].Source != "br0" || reply.Networks[0].Tombstone {
		t.Fatalf("placement returned %d networks instead of the selected bridge", len(reply.Networks))
	}
	missing := *vm
	missing.NICs = []protocol.VMNIC{{NetworkID: "missing-bridge", Model: "virtio"}}
	if err := observeClusterMACClaims(context.Background(), master, membership, command.OperationID, missing, nil, reply.Networks); err == nil || !strings.Contains(err.Error(), "authoritative network inventory is incomplete") {
		t.Fatalf("missing network did not refuse MAC observation: %v", err)
	}
	write(protocol.Command{OperationID: "remove-selected-bridge", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: "selected-bridge", ClusterID: member.State.ClusterID, HostID: member.State.HostID, ExpectedGeneration: 1}})
	reply, err = clusterVMPlacement(context.Background(), master, membership, selected, command)
	if err != nil || len(reply.Networks) != 0 {
		t.Fatalf("deleted registration remained in placement observation: %d networks, %v", len(reply.Networks), err)
	}
	if err := observeClusterMACClaims(context.Background(), master, membership, command.OperationID, *vm, nil, reply.Networks); err == nil || !strings.Contains(err.Error(), "authoritative network inventory is incomplete") {
		t.Fatalf("deleted network did not refuse MAC observation: %v", err)
	}
}

func TestP06RetiredPrivateAuthorityIgnoresAtomicStagingFiles(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	dir := filepath.Join(s.dir, "retired/private-authority")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".write-interrupted"), []byte("{partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := retiredPrivateReservations(s, s.State.ClusterID, nil); err != nil {
		t.Fatalf("atomic staging file blocked retained allocations: %v", err)
	}
	command := protocol.Command{OperationID: "create-after-interrupted-archive", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "private-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	if _, err := reservePrivateVNI(s, command); err != nil {
		t.Fatalf("atomic staging file blocked a new allocation: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "invalid.json"), []byte("{partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := retiredPrivateReservations(s, s.State.ClusterID, nil); err == nil {
		t.Fatal("invalid archive was ignored")
	}
}

func TestClusterUntaggedEnslavedUplinkNeverJournalsAndRetriesImmediately(t *testing.T) {
	member := peerStore(t, "member-1", "cluster-1")
	sys := useClusterNetworkSysfs(t)
	n := qaClusterVLAN(member)
	n.VLAN, n.Source = 0, protocol.GuestBridge(n.Uplink, 0)
	if err := os.MkdirAll(sys+n.Uplink, 0700); err != nil {
		t.Fatal(err)
	}
	link := sys + n.Uplink + "/master"
	if err := os.Symlink(sys+"otherbr", link); err != nil {
		t.Fatal(err)
	}
	before := clusterConvergeNow
	t.Cleanup(func() { clusterConvergeNow = before })
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	for hour := 0; hour < 24; hour++ {
		now := start.Add(time.Duration(hour) * time.Hour)
		clusterConvergeNow = func() time.Time { return now }
		err := applyClusterNetworkNative(context.Background(), member, n)
		var refusal clusterConvergeRefusal
		if !errors.As(err, &refusal) || err.Error() != "uplink nexqa already belongs to otherbr; choose a VLAN ID or register that bridge" {
			t.Fatalf("hour %d: %v", hour, err)
		}
		if count := clusterJournalEntries(t, member); count != 0 {
			t.Fatalf("hour %d journal entries: %d", hour, count)
		}
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	// The scratch NIC cannot apply natively. A journal entry proves the retry reached
	// Execute within the same hour.
	if err := applyClusterNetworkNative(context.Background(), member, n); err == nil {
		t.Fatal("scratch native apply unexpectedly succeeded")
	}
	if count := clusterJournalEntries(t, member); count != 1 {
		t.Fatalf("retry journal entries: %d", count)
	}
}

func TestSharedNetworkMigrationRefusalTakesPriority(t *testing.T) {
	master, member := joinedPair(t)
	a, b := master.State.HostID, member.State.HostID
	m, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	n := sharedLAN(a, 1, b, "br1")
	writeAppliedClusterNetwork(t, master, n)
	other := sharedLAN(a, 1, b, "br2")
	other.ID, other.Name = "shared-2", "Second LAN"
	writeAppliedClusterNetwork(t, master, other)
	next := protocol.VMCreateSpec{NICs: []protocol.VMNIC{{NetworkID: n.ID}, {NetworkID: other.ID}}}
	if err := sharedNetworkAdmission(master, m, b, protocol.VMCreateSpec{}, next); err == nil || errors.Is(err, errClusterVMMigrationTargetRefused) {
		t.Fatalf("pending checks = %v", err)
	}
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(master) })
	clusterNetworkMu.Lock()
	clusterNetworkAccessFor(master)[other.ID] = map[string]protocol.ClusterNetworkAccess{
		b: {NetworkID: other.ID, HostID: b, Generation: 1, Error: "wrong LAN", ObservedAt: time.Now()},
	}
	clusterNetworkMu.Unlock()
	if err := sharedNetworkAdmission(master, m, b, protocol.VMCreateSpec{}, next); !errors.Is(err, errClusterVMMigrationTargetRefused) || !strings.Contains(err.Error(), "wrong LAN") {
		t.Fatalf("known failure hidden during migration recheck: %v", err)
	}
}

func TestSharedNetworkCloneRead(t *testing.T) {
	master, member := joinedPair(t)
	a, b := master.State.HostID, member.State.HostID
	n := sharedLAN(a, 1, b, "br1")
	writeAppliedClusterNetwork(t, master, n)
	base := masterPeerURL(t, member)
	c, err := ClusterPeerClient(member, base)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	check := func(query string, want int) {
		t.Helper()
		resp, err := c.Get(base + clusterNetworkPath + n.ID + query)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %q = %d, want %d", query, resp.StatusCode, want)
		}
	}
	check("", 200)
	check("?for_clone=bad", 400)
	check("?for_clone=admit&restore_operation_id=abc", 400)
	check("?for_clone=define", 409)
	check("?for_clone=admit", 409)
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(master) })
	clusterNetworkMu.Lock()
	clusterNetworkAccessFor(master)[n.ID] = map[string]protocol.ClusterNetworkAccess{
		b: {NetworkID: n.ID, HostID: b, Generation: 1, Bridge: "br1", UplinkPresent: true, ObservedAt: time.Now()},
	}
	clusterNetworkMu.Unlock()
	check("?for_clone=admit", 200)
	release := holdSharedNetwork(master, n.ID)
	check("?for_clone=admit", 409)
	release()
	check("?for_clone=admit", 200)
}
