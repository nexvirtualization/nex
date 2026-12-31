// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The per-host uplink rows exist only in the master's journal and in its signed replica. A
// host that becomes master, by promotion or by a planned change, must adopt them into its own
// registration, or every other host resolves to no uplink and each operator-chosen map is lost.
func seedUplinkRowNetwork(t *testing.T, lab *transferLab) protocol.NetworkRegistration {
	t.Helper()
	master, candidate := lab.host("master-1"), lab.host("member-1")
	vlan := clusterVLAN("vlan-4", "cluster-1", master.State.HostID, "Lab", "nex2", 4, 1)
	writeAppliedClusterNetwork(t, master, vlan)
	writeAppliedClusterNetworkMap(t, master, vlan.ID, 1, protocol.HostUplink{HostID: "member-1", Uplink: "nex0", Method: "detected"})
	writeAppliedClusterNetworkMap(t, master, vlan.ID, 2, protocol.HostUplink{HostID: "member-2", Uplink: "bond0", Method: "manual"})
	writeAppliedClusterNetworkRename(t, master, vlan.ID, 3, "Renamed")
	// The candidate holds the copy the master resolved for it, one reconcile behind.
	writeAppliedClusterNetwork(t, candidate, clusterVLAN(vlan.ID, "cluster-1", "member-1", "Lab", "nex0", 4, 1))
	return vlan
}

func requireAdoptedUplinkRows(t *testing.T, candidate *Store, id string) {
	t.Helper()
	adopted := masterNetwork(t, candidate, id)
	want := []protocol.HostUplink{{HostID: "member-2", Uplink: "bond0", Method: "manual"}, {HostID: "master-1", Uplink: "nex2", Method: "manual"}}
	if len(adopted.HostUplinks) != len(want) || adopted.Uplink != "nex0" || adopted.Source != "nex0v4" || adopted.Name != "Renamed" || adopted.Generation < 4 {
		t.Fatalf("adopted network = %+v", adopted)
	}
	for _, row := range want {
		if !containsHostUplink(adopted.HostUplinks, row) {
			t.Fatalf("adopted rows %+v lack %+v", adopted.HostUplinks, row)
		}
	}
	for host, uplink := range map[string]string{"member-1": "nex0", "member-2": "bond0", "master-1": "nex2"} {
		if got := clusterNetworkFor(adopted, host, candidate.State.HostID).Uplink; got != uplink {
			t.Fatalf("new master resolves %s to %q, want %q", host, got, uplink)
		}
	}
}

func containsHostUplink(rows []protocol.HostUplink, row protocol.HostUplink) bool {
	for _, m := range rows {
		if m == row {
			return true
		}
	}
	return false
}

func TestPromotedMasterKeepsHostUplinkRows(t *testing.T) {
	lab := promotionLab(t, 2)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	vlan := seedUplinkRowNetwork(t, lab)
	pushReplicas(t, master)

	lab.powerOff("master-1")
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-promote-uplinks", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	requireAdoptedUplinkRows(t, candidate, vlan.ID)
}

func TestPlannedMasterChangeKeepsHostUplinkRows(t *testing.T) {
	lab := newTransferLab(t, 2)
	source, target := lab.host("master-1"), lab.host("member-1")
	vlan := seedUplinkRowNetwork(t, lab)

	if result := ExecuteClusterTransfer(context.Background(), source, transferCommand("op-transfer-uplinks", "master-change", target.State.HostID, source.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("master change = %#v", result)
	}
	requireAdoptedUplinkRows(t, target, vlan.ID)
}

func TestPromotedMasterAndMemberConvergeMTU(t *testing.T) {
	// The promoted master must adopt the replica's MTU even if its local copy lags.
	lab := promotionLab(t, 2)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	vlan := clusterVLAN("vlan-mtu", "cluster-1", master.State.HostID, "Workloads", "nex2", 110, 1)
	writeAppliedClusterNetwork(t, master, vlan)
	mtu := 9000
	masterEngine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	res, err := masterEngine.Execute(context.Background(), protocol.Command{
		OperationID: "op-mtu-1",
		Kind:        "network-update",
		ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "update", ResourceID: vlan.ID,
			ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 1,
			MTU: &mtu,
		},
	}, nil)
	if err != nil || res.Status != "succeeded" {
		t.Fatalf("master network-update: %+v %v", res, err)
	}
	writeAppliedClusterNetwork(t, candidate, clusterVLAN(vlan.ID, "cluster-1", "member-1", "Workloads", "nex0", 110, 1))
	pushReplicas(t, master)
	lab.powerOff("master-1")
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-promote-mtu", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	adopted := masterNetwork(t, candidate, vlan.ID)
	if adopted.MTU != 9000 {
		t.Fatalf("promoted master lost MTU: %+v", adopted)
	}

	// Leave MTU refusals out of the journal so raising the uplink MTU allows an immediate retry.
	_, member := joinedPair(t)
	sys := useClusterNetworkSysfs(t)
	t.Cleanup(vmhost.HostNetworkDirForTests(t.TempDir()))
	fakeNIC(t, sys, "nexqa")
	if err := os.WriteFile(filepath.Join(sys, "nexqa", "mtu"), []byte("1500\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeAppliedClusterNetwork(t, member, clusterVLAN("vlan-conv", "cluster-1", member.State.HostID, "Workloads", "nexqa", 110, 1))
	desired := clusterVLAN("vlan-conv", "cluster-1", member.State.HostID, "Workloads", "nexqa", 110, 2)
	desired.MTU = 9000
	err = applyClusterNetworkNative(context.Background(), member, desired)
	var refusal clusterConvergeRefusal
	if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "exceeds uplink nexqa MTU 1500") {
		t.Fatalf("want precheck refusal for small uplink MTU, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(sys, "nexqa", "mtu"), []byte("9000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Bridge does not exist in fake sysfs, so EnsureAppliedNetwork returns missing bridge after the update journal succeeds.
	_ = applyClusterNetworkNative(context.Background(), member, desired)
	memberApplied := masterNetwork(t, member, "vlan-conv")
	if memberApplied.Generation != 2 || memberApplied.MTU != 9000 {
		t.Fatalf("member did not converge after uplink MTU fix: %+v", memberApplied)
	}
}

// An hour-pinned remap that failed natively is replayed on every later pass. The replay is a
// stored result, not a fresh observation, so it must not re-stamp the master's member row.
func TestReplayedLocalRemapFailureIsNotAFreshObservation(t *testing.T) {
	_, member := joinedPair(t)
	sys := useClusterNetworkSysfs(t)
	t.Cleanup(vmhost.HostNetworkDirForTests(t.TempDir()))
	fakeNIC(t, sys, "nexqb")
	previous := clusterConvergeNow
	t.Cleanup(func() { clusterConvergeNow = previous })
	now := time.Now()
	clusterConvergeNow = func() time.Time { return now }
	writeAppliedClusterNetwork(t, member, clusterVLAN("vlan-4", "cluster-1", member.State.HostID, "Lab", "nexqa", 4, 1))
	desired := clusterVLAN("vlan-4", "cluster-1", member.State.HostID, "Lab", "nexqb", 4, 2)

	// The native rebuild cannot run here (no real NIC), so the remap fails and is journalled.
	first := applyClusterNetworkNative(context.Background(), member, desired)
	var replayed clusterReplayedFailure
	if first == nil || errors.As(first, &replayed) {
		t.Fatalf("first remap = %v, want a fresh failure", first)
	}
	time.Sleep(time.Millisecond)
	second := applyClusterNetworkNative(context.Background(), member, desired)
	if !errors.As(second, &replayed) || replayed.detail != first.Error() {
		t.Fatalf("second remap = %v, want the replayed failure %q", second, first)
	}
}

// The map fence runs ahead of Core's validation, so a malformed map must fail the operation
// instead of dereferencing a payload the Controller never supplied.
func TestMapFenceRefusesAMalformedLifecycle(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	lifecycle := func(action string, row *protocol.HostUplink) *protocol.ResourceLifecycleRequest {
		return &protocol.ResourceLifecycleRequest{Resource: "network", Action: action, ResourceID: "vlan-4", ClusterID: "cluster-1", HostID: master.State.HostID, ExpectedGeneration: 1, HostUplink: row}
	}
	row := &protocol.HostUplink{HostID: "member-1", Uplink: "nex0", Method: "manual"}
	for name, cmd := range map[string]protocol.Command{
		"no host uplink":        {OperationID: strings.Repeat("a", 64), Kind: "network-map", ResourceLifecycle: lifecycle("map", nil)},
		"another command kind":  {OperationID: strings.Repeat("b", 64), Kind: "network-update", ResourceLifecycle: lifecycle("map", row)},
		"a media lifecycle":     {OperationID: strings.Repeat("c", 64), Kind: "media-remove", ResourceLifecycle: lifecycle("map", row)},
		"an unnamed host in it": {OperationID: strings.Repeat("d", 64), Kind: "network-map", ResourceLifecycle: lifecycle("map", &protocol.HostUplink{})},
	} {
		if _, err := BeginClusterResourceRemoval(context.Background(), master, cmd); err == nil {
			t.Fatalf("%s: the fence accepted a malformed map", name)
		}
	}
}

// Every network-register carrying host uplink rows is checked on the master's managed-command
// admission path, not by a removal hook a replay or direct call could skip.
func TestNetworkRegisterAdmissionChecksHostUplinkRows(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	register := func(id string, rows ...protocol.HostUplink) protocol.Result {
		vlan := clusterVLAN("vlan-"+id, "cluster-1", master.State.HostID, "Lab", "nex2", 4, 1)
		vlan.HostUplinks = rows
		result, _ := runManagedCommand(context.Background(), engine, master, protocol.Command{OperationID: strings.Repeat(id, 64), Kind: "network-register", Network: &vlan})
		return result
	}
	want := "host stranger is not a ready member of this cluster"
	if result := register("a", protocol.HostUplink{HostID: "stranger", Uplink: "nex0", Method: "manual"}); result.Status == "succeeded" || result.Error != want {
		t.Fatalf("non-member row: status %q error %q, want refusal %q", result.Status, result.Error, want)
	}
	if err := registrationUplinkRefusal(master, protocol.NetworkRegistration{HostUplinks: []protocol.HostUplink{{HostID: "member-1", Uplink: "nex0", Method: "manual"}}}); err != nil {
		t.Fatalf("ready member row refused: %v", err)
	}
	// Admission succeeds, but native apply needs a real uplink.
	if result := register("b", protocol.HostUplink{HostID: "member-1", Uplink: "nex0", Method: "manual"}); strings.Contains(result.Error, "not a ready member") {
		t.Fatalf("ready member row refused at admission: %#v", result)
	}
	peer := peerState(t, master)
	for i := range peer.Membership.Members {
		if peer.Membership.Members[i].HostID == "member-2" {
			peer.Membership.Members[i].Status = "pending"
		}
	}
	if err := saveClusterPeer(master, peer); err != nil {
		t.Fatal(err)
	}
	want = "host member-2 is not a ready member of this cluster"
	if result := register("c", protocol.HostUplink{HostID: "member-2", Uplink: "nex0", Method: "manual"}); result.Status == "succeeded" || result.Error != want {
		t.Fatalf("not-ready row: status %q error %q, want refusal %q", result.Status, result.Error, want)
	}
}
