// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// sharedLAN is shared network VLAN1 as host holds it, over the bridges given as host, bridge pairs.
func sharedLAN(host string, generation uint64, pairs ...string) protocol.NetworkRegistration {
	n := protocol.NetworkRegistration{ID: "shared-1", ClusterID: "cluster-1", HostID: host, Name: "VLAN1", Kind: "shared", Generation: generation}
	for i := 0; i < len(pairs); i += 2 {
		n.Bridges = append(n.Bridges, protocol.HostBridge{HostID: pairs[i], Bridge: pairs[i+1]})
	}
	n.Source = protocol.LocalBridge(n, host)
	return n
}

func sharedLANEdit(s *Store, generation uint64, bridges []protocol.HostBridge) *protocol.ResourceLifecycleRequest {
	return &protocol.ResourceLifecycleRequest{Resource: "network", Action: "update", ResourceID: "shared-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: generation, Bridges: bridges}
}

// HA restarts and evacuations ask the same planner.
func TestSharedNetworkPlacementSkipsHostsItLeavesOut(t *testing.T) {
	record := clusterVMRecord{VMID: schedVM1, ClusterID: "cluster-1", HostID: "a", Spec: *clusterVMTestSpec(schedVM1, "a")}
	record.Spec.Disks = nil
	record.Spec.NICs = []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio"}}
	n := sharedLAN("a", 1, "a", "br0", "b", "br1", "c", "br0")
	n.MemberAccess = []protocol.ClusterNetworkAccess{
		{NetworkID: n.ID, HostID: "a", Generation: 1, ObservedAt: time.Now(), Bridge: "br0", UplinkPresent: true},
		{NetworkID: n.ID, HostID: "b", Generation: 1, ObservedAt: time.Now(), Bridge: "br1", UplinkPresent: true},
		{NetworkID: n.ID, HostID: "c", Generation: 1, ObservedAt: time.Now(), Error: "br0" + sharedBridgeUnreachable},
	}
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "a", Generation: 1}
	for host, name := range map[string]string{"a": "node1", "b": "node2", "c": "node3", "d": "node4"} {
		membership.Members = append(membership.Members, protocol.ClusterMember{HostID: host, Hostname: name, Status: "ready", Generation: 1, PeerOrigin: "https://" + name + ".example"})
	}
	p := &evacuationPlanner{membership: membership, networks: []protocol.NetworkRegistration{n}, count: map[string]int{}, dedicated: map[string]int{}}
	hosts, why, vmLevel := p.candidates(record, nil)
	if !slices.Equal(hosts, []string{"b"}) || vmLevel {
		t.Fatalf("candidates = %v (%s), want only the ready host", hosts, why)
	}
	for _, want := range []string{"VLAN1 isn't set up on node4", "host node3 cannot use network VLAN1: br0 can't reach the cluster master."} {
		if !strings.Contains(why, want) {
			t.Errorf("reason %q lacks %q", why, want)
		}
	}
	if err := p.unreachable(record, "d"); !errors.Is(err, errClusterVMMigrationTargetRefused) {
		t.Errorf("a host left out must be refused as a target, got %v", err)
	}
	// A host still being checked is not chosen, and the VM waits instead of being given up.
	checking := "VLAN1 on node2 is still being checked. Try again in a moment."
	for name, row := range map[string]protocol.ClusterNetworkAccess{
		"no answer yet":   {HostID: "b", Generation: 1, Error: clusterNetworkAccessAwaiting},
		"no report":       {HostID: "other"},
		"an older bridge": {HostID: "b", Generation: 0, Bridge: "br0", UplinkPresent: true},
	} {
		p.networks[0].MemberAccess[1] = row
		if hosts, why, vmLevel := p.candidates(record, nil); len(hosts) != 0 || !vmLevel || !strings.Contains(why, checking) {
			t.Errorf("%s: candidates = %v (%s), %v", name, hosts, why, vmLevel)
		}
	}
}

func TestMasterChangeCarriesSharedNetwork(t *testing.T) {
	for name, tc := range map[string]struct {
		held   *protocol.NetworkRegistration
		list   []protocol.HostBridge
		source string
	}{
		"own bridge": {
			held: new(sharedLAN("member-1", 1, "master-1", "br0", "member-1", "br7")),
			list: []protocol.HostBridge{{HostID: "master-1", Bridge: "br0"}, {HostID: "member-1", Bridge: "br7"}, {HostID: "member-2", Bridge: "lan.5"}}, source: "br7",
		},
		"left out": {
			held: new(sharedLAN("member-1", 1, "master-1", "br0", "member-1", "br7")),
			list: []protocol.HostBridge{{HostID: "master-1", Bridge: "br0"}, {HostID: "member-2", Bridge: "lan.5"}},
		},
		// The bridge does not exist on the new master, which must not cost the cluster the network.
		"never applied": {
			list: []protocol.HostBridge{{HostID: "master-1", Bridge: "br0"}, {HostID: "member-1", Bridge: "br7"}}, source: "br7",
		},
	} {
		t.Run(name, func(t *testing.T) {
			useClusterNetworkSysfs(t)
			lab := newTransferLab(t, 2)
			source, target := lab.host("master-1"), lab.host("member-1")
			writeAppliedClusterNetwork(t, source, sharedLAN("master-1", 1, "master-1", "br0", "member-1", "br7"))
			writeJournalEntry(t, source, protocol.Command{OperationID: "edit-1", Kind: "network-update", ResourceLifecycle: sharedLANEdit(source, 1, tc.list)})
			if tc.held != nil {
				writeAppliedClusterNetwork(t, target, *tc.held)
			}
			if result := ExecuteClusterTransfer(context.Background(), source, transferCommand("op-transfer-shared", "master-change", "member-1", "master-1")); result.Status != "succeeded" {
				t.Fatalf("master change = %#v", result)
			}
			got := masterNetwork(t, target, "shared-1")
			if !slices.Equal(got.Bridges, tc.list) || got.Source != tc.source || got.HostID != "member-1" || got.Generation != 2 || got.Name != "VLAN1" {
				t.Fatalf("new master holds %+v", got)
			}
			if served := clusterNetworkFor(got, "member-2", "member-1"); !slices.Equal(served.Bridges, tc.list) || served.Source != protocol.LocalBridge(got, "member-2") {
				t.Fatalf("new master serves %+v", served)
			}
		})
	}
}

func TestMasterChangeRejectsDivergentSharedNetwork(t *testing.T) {
	master, member := joinedPair(t)
	n := sharedLAN(master.State.HostID, 2, master.State.HostID, "br0", member.State.HostID, "br7")
	held := clusterNetworkFor(n, member.State.HostID, master.State.HostID)
	writeAppliedClusterNetwork(t, member, held)
	check := func(network protocol.NetworkRegistration) error {
		replica := protocol.ClusterAuthorityReplica{MasterHostID: master.State.HostID, Networks: []protocol.NetworkRegistration{network}}
		return adoptClusterNetworkUplinks(t.Context(), member, replica, "transfer", map[string]bool{})
	}
	if err := check(n); err != nil {
		t.Fatal(err)
	}
	changed := n
	changed.Bridges = changed.Bridges[1:]
	changed.Source = ""
	if err := check(changed); err == nil {
		t.Fatal("accepted conflicting host lists at the same generation")
	}
	changed = n
	changed.Name = "Other"
	if err := check(changed); err == nil {
		t.Fatal("accepted conflicting names at the same generation")
	}
}

func TestMasterChangeKeepsSharedNetworkRemoval(t *testing.T) {
	for _, action := range []string{"master-change", "promote", "never pulled", "eject cleanup"} {
		t.Run(action, func(t *testing.T) {
			lab := promotionLab(t, 1)
			source, target := lab.host("master-1"), lab.host("member-1")
			network := sharedLAN("master-1", 1, "master-1", "br0", "member-1", "br7")
			writeAppliedClusterNetwork(t, source, network)
			if action != "never pulled" {
				writeAppliedClusterNetwork(t, target, clusterNetworkFor(network, "member-1", "master-1"))
			}
			if action == "eject cleanup" {
				ejectSharedNetwork(t, target)
			}
			// The signed replica reaches the candidate before its next network pull.
			remove := sharedLANEdit(source, 1, nil)
			remove.Action = "remove"
			writeJournalEntry(t, source, protocol.Command{OperationID: "remove-1", Kind: "network-remove", ResourceLifecycle: remove})
			var result protocol.Result
			if action != "master-change" {
				pushReplicas(t, source)
				if action == "eject cleanup" {
					// Replaying adoption after an interruption must keep the permanent deletion.
					replica := storedReplica(t, target).Replica
					if err := adoptClusterNetworkUplinks(t.Context(), target, replica, "op-promote", map[string]bool{}); err != nil {
						t.Fatal(err)
					}
				}
				// A later network pull than the replica can also bring a new registration.
				newer := sharedLAN("member-1", 1, "member-1", "br9")
				newer.ID = "shared-2"
				writeAppliedClusterNetwork(t, target, newer)
				lab.powerOff("master-1")
				result = ExecuteClusterPromotion(t.Context(), target, promoteCommand("op-promote", "member-1"))
			} else {
				result = ExecuteClusterTransfer(t.Context(), source, transferCommand("op-transfer", action, "member-1", "master-1"))
			}
			if result.Status != "succeeded" {
				t.Fatalf("master change = %+v", result)
			}
			engine := vmhost.NewManaged(filepath.Join(target.dir, vmhost.JournalDir))
			if removed, err := engine.NetworkRemoved("shared-1"); err != nil || !removed {
				t.Fatalf("new master lost the network removal: %v", err)
			}
			networks, err := clusterReplicaNetworks(target)
			if err != nil || len(networks) == 0 || networks[0].ID != "shared-1" || !networks[0].Tombstone {
				t.Fatalf("next replica lost the removal: %+v, %v", networks, err)
			}
			if action != "master-change" && (len(networks) != 2 || networks[1].Tombstone || networks[1].ID != "shared-2") {
				t.Fatalf("promotion lost the newer registration: %+v", networks)
			}
		})
	}
}

func ejectSharedNetwork(t *testing.T, target *Store) {
	t.Helper()
	engine := vmhost.NewManaged(filepath.Join(target.dir, vmhost.JournalDir))
	remove := sharedLANEdit(target, 1, nil)
	remove.Action = "remove"
	cmd := protocol.Command{OperationID: "cleanup", Kind: "network-remove", ResourceLifecycle: remove}
	result, err := engine.ExecuteEjectCleanup(t.Context(), cmd, remove.ClusterID, remove.HostID, 1)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("eject cleanup: %+v %v", result, err)
	}
}

func TestPromotionAfterSharedNetworkPull(t *testing.T) {
	for _, test := range []string{"removed", "still pending", "eject cleanup"} {
		t.Run(test, func(t *testing.T) {
			lab := promotionLab(t, 1)
			source, target := lab.host("master-1"), lab.host("member-1")
			network := sharedLAN("master-1", 1, "master-1", "br0", "member-1", "br7")
			writeAppliedClusterNetwork(t, source, network)
			writeAppliedClusterNetwork(t, target, clusterNetworkFor(network, "member-1", "master-1"))
			key := clusterResourceMutationKey("network", network.ID)
			if err := saveClusterStorage(source, clusterStorageState{Mutations: map[string]string{key: "remove-1"}}); err != nil {
				t.Fatal(err)
			}
			pushReplicas(t, source)
			engine := vmhost.NewManaged(filepath.Join(target.dir, vmhost.JournalDir))
			switch test {
			case "removed":
				// The member saw the removal before the next signed replica.
				remove := sharedLANEdit(source, 1, nil)
				remove.Action = "remove"
				writeJournalEntry(t, source, protocol.Command{OperationID: "remove-1", Kind: "network-remove", ResourceLifecycle: remove})
				if err := pullNetworks(target); err != nil {
					t.Fatal(err)
				}
			case "eject cleanup":
				ejectSharedNetwork(t, target)
			}
			lab.powerOff("master-1")
			if result := ExecuteClusterPromotion(t.Context(), target, promoteCommand("op-promote", "member-1")); result.Status != "succeeded" {
				t.Fatalf("promotion = %+v", result)
			}
			wantRemoved := test == "removed"
			if removed, err := engine.NetworkRemoved(network.ID); err != nil || removed != wantRemoved {
				t.Fatalf("removed = %v, want %v, err %v", removed, wantRemoved, err)
			}
			if storage, err := loadClusterStorage(target); err != nil || (storage.Mutations[key] == "") != wantRemoved {
				t.Fatalf("promotion lost the deletion outcome: %+v, %v", storage.Mutations, err)
			}
		})
	}
}

// writeJournalEntry journals cmd as succeeded.
func writeJournalEntry(t *testing.T, s *Store, cmd protocol.Command) {
	t.Helper()
	writeResourceRemovalJournal(t, s, cmd, "succeeded", "complete")
}

func TestEjectDropsSharedNetworkRow(t *testing.T) {
	useClusterNetworkSysfs(t)
	ctx := context.Background()
	lab := newTransferLab(t, 2)
	master, ejected := lab.host("master-1"), lab.host("member-1")
	all := []string{"master-1", "br0", "member-1", "br0", "member-2", "br0"}
	writeAppliedClusterNetwork(t, master, sharedLAN("master-1", 1, all...))
	only := sharedLAN("master-1", 1, "member-1", "br9")
	only.ID, only.Name = "shared-2", "Alone"
	writeAppliedClusterNetwork(t, master, only)
	own := protocol.NetworkRegistration{ID: "own", ClusterID: "cluster-1", HostID: "member-1", Name: "node2 untagged", Kind: "bridge", Source: "br0"}
	writeAppliedClusterNetwork(t, ejected, own)
	writeAppliedClusterNetwork(t, ejected, sharedLAN("member-1", 1, all...))

	if result := ExecuteClusterTransfer(ctx, master, transferCommand("eject-shared", "eject", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("eject = %+v", result)
	}
	got := masterNetwork(t, master, "shared-1")
	if want := []protocol.HostBridge{{HostID: "master-1", Bridge: "br0"}, {HostID: "member-2", Bridge: "br0"}}; !slices.Equal(got.Bridges, want) || got.Generation != 2 || got.Source != "br0" {
		t.Fatalf("network after eject = %+v", got)
	}
	if got = masterNetwork(t, master, "shared-2"); got.Generation != 2 || got.Bridges == nil || len(got.Bridges) != 0 || got.Name != only.Name {
		t.Fatalf("expected the network to survive without a host: %+v", got)
	}
	if err := reconcileEjectedClusterReferences(ctx, master); err != nil {
		t.Fatal(err)
	}
	if got = masterNetwork(t, master, "shared-1"); got.Generation != 2 {
		t.Fatalf("a repeated pass advanced the network to %d", got.Generation)
	}

	// The ejected host forgets the shared network and keeps its own network on the same bridge.
	engine := vmhost.NewManaged(filepath.Join(ejected.dir, vmhost.JournalDir))
	if err := detachClusterSharedResources(ctx, ejected, engine, &clusterTransferRecord{OperationID: "leave"}); err != nil {
		t.Fatal(err)
	}
	networks, err := engine.AppliedNetworks()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range networks {
		if n.ID == "shared-1" && !n.Tombstone || n.ID == "own" && (n.Tombstone || n.Source != "br0") {
			t.Fatalf("ejected host holds %+v", networks)
		}
	}
}

func TestRejoinDoesNotRestoreTheLastSharedBridge(t *testing.T) {
	master, member := joinedPair(t)
	n := sharedLAN(master.State.HostID, 1, member.State.HostID, "br0")
	writeAppliedClusterNetwork(t, master, n)
	writeAppliedClusterNetwork(t, member, clusterNetworkFor(n, member.State.HostID, master.State.HostID))
	setMemberStatus(t, master, member.State.HostID, "ejected")
	_, csr, err := peerKeyCSR(member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	_, offer, err := CreateClusterJoinOffer(master, masterPeerURL(t, member), member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	request := peerJoinRequest{Offer: mustDecodeOffer(t, offer).Token, HostID: member.State.HostID, Hostname: "member.example.test", CSRPEM: csr}
	if _, err = acceptPeerJoin(master, request); err == nil || !strings.Contains(err.Error(), "shared network") {
		t.Fatalf("rejoin before cleanup: %v", err)
	}
	if err = reconcileEjectedClusterReferences(t.Context(), master); err != nil {
		t.Fatal(err)
	}
	if _, err = acceptPeerJoin(master, request); err != nil {
		t.Fatal(err)
	}
	got := masterNetwork(t, master, n.ID)
	if got.Bridges == nil || len(got.Bridges) != 0 || got.Generation != 2 {
		t.Fatalf("rejoined host was included: %+v", got)
	}
	if err = applyClusterNetworkNative(t.Context(), member, clusterNetworkFor(got, member.State.HostID, master.State.HostID)); err != nil {
		t.Fatal(err)
	}
	if local, ok := liveMemberNetwork(t, member, n.ID); !ok || local.Source != "" || local.Bridges == nil || len(local.Bridges) != 0 {
		t.Fatalf("member kept its old bridge: %+v", local)
	}
}

func TestEjectSharedNetworkWaitsForAnUnresolvedChange(t *testing.T) {
	useClusterNetworkSysfs(t)
	for _, cause := range []string{"needs_attention", "removal"} {
		t.Run(cause, func(t *testing.T) {
			ctx := context.Background()
			lab := newTransferLab(t, 2)
			master := lab.host("master-1")
			n := sharedLAN("master-1", 1, "master-1", "br0", "member-1", "br0")
			writeAppliedClusterNetwork(t, master, n)
			key := clusterResourceMutationKey("network", n.ID)
			pending := protocol.Command{OperationID: "interrupted", Kind: "network-update", ResourceLifecycle: sharedLANEdit(master, 1, n.Bridges)}
			if cause == "removal" {
				storage, err := loadClusterStorage(master)
				if err != nil {
					t.Fatal(err)
				}
				storage.Mutations[key] = "interrupted"
				if err = saveClusterStorage(master, storage); err != nil {
					t.Fatal(err)
				}
			} else {
				writeResourceRemovalJournal(t, master, pending, cause, "validating")
			}
			setMemberStatus(t, master, "member-1", "ejected")
			if err := reconcileEjectedClusterReferences(ctx, master); err != nil {
				t.Fatal("an unresolved change blocked the pass:", err)
			}
			if got := masterNetwork(t, master, n.ID); got.Generation != 1 || len(got.Bridges) != 2 {
				t.Fatalf("network changed under an unresolved change: %+v", got)
			}
			if cause == "removal" {
				clearClusterStorageMutation(master, key, "interrupted")
			} else {
				writeResourceRemovalJournal(t, master, pending, "failed", "validating")
			}
			if err := reconcileEjectedClusterReferences(ctx, master); err != nil {
				t.Fatal(err)
			}
			if got := masterNetwork(t, master, n.ID); got.Generation != 2 || len(got.Bridges) != 1 {
				t.Fatalf("network was not pruned once settled: %+v", got)
			}
		})
	}
}

func TestSharedNetworkEditIsFencedByMaster(t *testing.T) {
	useClusterNetworkSysfs(t)
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	writeAppliedClusterNetwork(t, master, sharedLAN("master-1", 1, "master-1", "br0", "member-1", "br0"))
	vm := *clusterVMTestSpec(schedVM1, "member-1")
	vm.NICs = []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio"}}
	writeClusterVMInventory(t, master, "member-1", []protocol.VMCreateSpec{vm})
	edit := func(bridges []protocol.HostBridge) error {
		_, err := BeginClusterResourceRemoval(context.Background(), master, protocol.Command{OperationID: "edit", Kind: "network-update", ResourceLifecycle: sharedLANEdit(master, 1, bridges)})
		return err
	}
	if err := edit([]protocol.HostBridge{{HostID: "master-1", Bridge: "br0"}}); err == nil {
		t.Error("a host was dropped while its VM uses the network")
	}
	if err := edit([]protocol.HostBridge{{HostID: "master-1", Bridge: "br0"}, {HostID: "stranger", Bridge: "br0"}}); err == nil {
		t.Error("a host outside the cluster was added")
	}
	if err := edit([]protocol.HostBridge{{HostID: "member-1", Bridge: "br0"}, {HostID: "master-1", Bridge: "br0"}}); err != nil {
		t.Error("an unchanged list was refused:", err)
	}
}

// A host with a shared network of its own one-host cluster joins another: the record moves with the
// host's other networks and is then dropped as not the new master's. The bridge is not touched.
func TestJoinAllowsOwnSharedNetwork(t *testing.T) {
	s := peerStore(t, "node-9", "solo")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	n := sharedLAN("node-9", 1, "node-9", "br0")
	n.ClusterID = "solo"
	writeAppliedClusterNetwork(t, s, n)
	if err := ClusterJoinPrecheck(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := vmhost.RehomeClusterScope(dir, "cluster-1", "node-9"); err != nil {
		t.Fatal(err)
	}
	s.State.ClusterID = "cluster-1"
	if err := removeOrphanClusterNetworks(t.Context(), s, map[string]bool{}, time.Minute); err != nil {
		t.Fatal(err)
	}
	networks, err := vmhost.NewManaged(dir).AppliedNetworks()
	if err != nil || len(networks) != 1 || !networks[0].Tombstone {
		t.Fatalf("networks after join = %+v, %v", networks, err)
	}
}

func TestRestoreToSharedNetwork(t *testing.T) {
	stubRestoreNativeNetwork(t)
	s := seedBackupMaster(t)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	shared := func(pairs ...string) {
		n := sharedLAN(s.State.HostID, 1, pairs...)
		n.ClusterID = s.State.ClusterID
		writeAppliedClusterNetwork(t, s, n)
	}
	vm := protocol.VMCreateSpec{ID: schedVM1, NICs: []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio", MAC: "52:54:00:12:34:56"}}}
	refs := &protocol.BackupReferences{Networks: []protocol.BackupNetworkReference{{ID: "shared-1", Name: "VLAN1", Kind: "shared", Source: "br0"}}}

	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br7")
	shared(s.State.HostID, "br7", "other", "br0")
	nics, adapters, _, err := restoreNetworks(t.Context(), s, engine, vm, refs, nil)
	if err != nil || len(nics) != 1 || nics[0].NetworkID != "shared-1" || adapters[0].Match != "same" {
		t.Fatalf("included host: %+v %+v %v", nics, adapters, err)
	}
	// A backup from another cluster finds the shared network by name.
	foreign := vm
	foreign.NICs = []protocol.VMNIC{{NetworkID: "old", Model: "virtio", MAC: "52:54:00:12:34:56"}}
	nics, adapters, _, err = restoreNetworks(t.Context(), s, engine, foreign, &protocol.BackupReferences{Networks: []protocol.BackupNetworkReference{{ID: "old", Name: "VLAN1", Kind: "shared"}}}, nil)
	if err != nil || len(nics) != 1 || nics[0].NetworkID != "shared-1" || adapters[0].Match != "name" {
		t.Fatalf("by name: %+v %+v %v", nics, adapters, err)
	}
	// A network that does not work here leaves the adapter out and says why. A VM that is replaced
	// keeps the adapter it already has.
	fakeLink(t, sys, "br7", "0")
	nics, adapters, notes, err := restoreNetworks(t.Context(), s, engine, vm, refs, nil)
	if err != nil || len(nics) != 0 || adapters[0].Match != "unavailable" || len(notes) != 1 || notes[0].Message != "br7 has no link. Check its cable and switch port. Add the adapter when the network is ready." {
		t.Fatalf("unplugged bridge: %+v %+v %+v %v", nics, adapters, notes, err)
	}
	if nics, _, _, err = restoreNetworks(t.Context(), s, engine, vm, refs, nil, vm.NICs...); err != nil || len(nics) != 1 {
		t.Fatalf("replaced VM on an unplugged bridge: %+v %v", nics, err)
	}

	shared("other", "br0")
	nics, adapters, _, err = restoreNetworks(t.Context(), s, engine, vm, refs, nil)
	if err != nil || len(nics) != 0 || adapters[0].Match != "unmatched" || len(adapters[0].Network.Choices) != 0 {
		t.Fatalf("host left out: %+v %+v %v", nics, adapters, err)
	}
	_, adapters, _, err = restoreNetworks(t.Context(), s, engine, vm, refs, protocol.RestoreNetworkMap{"shared-1": {NetworkID: "shared-1"}})
	if err != nil || adapters[0].Match != "unavailable" {
		t.Fatalf("host left out, chosen: %+v %v", adapters, err)
	}
}

func TestCrossSiteSkipsSharedNetworkThatDoesNotWorkThere(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	offered := func(pairs ...string) bool {
		t.Helper()
		n := sharedLAN("dst-1", 1, pairs...)
		n.ClusterID = "cluster-dst"
		writeAppliedClusterNetwork(t, l.dst, n)
		l.host.hostNetworks["dst-1"] = []protocol.NetworkRegistration{{ID: "dst-lan", Name: "Office LAN", Kind: "vlan", VLAN: 10}, n}
		_, plan := l.preflight(nil, nil)
		if len(plan.NICs) != 1 {
			t.Fatalf("plan = %+v", plan)
		}
		return slices.ContainsFunc(plan.NICs[0].Candidates, func(c protocol.CrossSiteChoice) bool { return c.ID == "shared-1" })
	}
	if !offered("dst-1", "br0") {
		t.Error("a working shared network was not offered")
	}
	if offered("other", "br0") {
		t.Error("a shared network that leaves the host out was offered")
	}
	fakeLink(t, sys, "br0", "0")
	if offered("dst-1", "br0", "other", "br0") {
		t.Error("an unplugged shared network was offered")
	}
}

// A VM is put only where its shared network works. One already there is left alone.
func TestSharedNetworkAdmitsVMsOnlyWhereItWorks(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	writeAppliedClusterNetwork(t, s, sharedLAN("host-a", 1, "host-a", "br0", "member-b", "br0"))
	on, off := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a"), *clusterVMTestSpec("22222222-2222-4222-8222-222222222222", "host-a")
	on.Name = "on-shared"
	on.NICs = []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	create := func(vm protocol.VMCreateSpec) error {
		return clusterVMLocalPlacement(s, vm.ID, "define", nil, true, &vm, nil, &clusterPlacementReply{Generation: membership.Generation, VMID: vm.ID, VM: vm, Accepted: true})
	}
	edit := func(operation string, previous, next protocol.VMCreateSpec) error {
		return clusterVMLocalUpdatePlacement(s, next.ID, "update-reserve", operation, &previous, &next, nil, &clusterPlacementReply{Generation: membership.Generation, VMID: next.ID, VM: next, Accepted: true})
	}
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || err.Error() != "host host-a cannot use network VLAN1: br0 has no link. Check its cable and switch port." {
			t.Errorf("%s = %v", what, err)
		}
	}
	if err := create(off); err != nil {
		t.Fatal(err)
	}
	fakeLink(t, sys, "br0", "0")
	refused("create", create(on))
	onto := off
	onto.Revision++
	onto.NICs = []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio", MAC: "52:54:00:00:00:02"}}
	refused("edit onto it", edit("edit-1", off, onto))
	if state, err := loadClusterVMs(s); err != nil || len(state.VMs) != 1 || state.VMs[off.ID].PendingUpdate != nil {
		t.Fatalf("a refusal changed the records: %+v, %v", state, err)
	}
	fakeLink(t, sys, "br0", "1")
	if err := errors.Join(create(on), edit("edit-1", off, onto)); err != nil {
		t.Fatal(err)
	}
	// The network fails later: the saved requests can be repeated, and the VM edited and started.
	fakeLink(t, sys, "br0", "0")
	if err := errors.Join(create(on), edit("edit-1", off, onto)); err != nil {
		t.Errorf("repeated requests = %v", err)
	}
	renamed := on
	renamed.Revision++
	renamed.Name = "renamed"
	if err := edit("edit-2", on, renamed); err != nil {
		t.Errorf("edit that leaves the adapter alone = %v", err)
	}
	if err := clusterVMLocalUpdate(s, on.ID, "update-abort", "edit-2", nil, nil, &vmhost.VMUpdateEvidence{OperationID: "edit-2", Status: "failed", Previous: on, Current: renamed}); err != nil {
		t.Fatal(err)
	}
	permit, epoch := "", uint64(0)
	if err := clusterVMLocalBound(s, on.ID, "start", "start-1", 0, &permit, false, nil, &epoch); err != nil {
		t.Errorf("start = %v", err)
	}
}

// The master asks the same of a member's VMs before it records them.
func TestMasterAdmitsMemberVMsOnlyWhereTheSharedNetworkWorks(t *testing.T) {
	setAgentSeam(t, &osHostname, func() (string, error) { return "host-b", nil })
	master, member, _, _ := cpuPeerPair(t)
	b := member.State.HostID
	fakeBridge(t, useClusterNetworkSysfs(t), "br0")
	n := sharedLAN(master.State.HostID, 1, master.State.HostID, "br0", b, "br1")
	n.ClusterID = master.State.ClusterID
	writeAppliedClusterNetwork(t, master, n)
	setAgentSeam(t, &localClusterVMPlacement, func(_ context.Context, _ *Store, generation uint64, operation string, cmd protocol.Command) (clusterPlacementReply, error) {
		return clusterPlacementReply{Generation: generation, OperationID: operation, VMID: cmd.VM.ID, VM: *cmd.VM, Accepted: true}, nil
	})
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(master) })
	report := func(access protocol.ClusterNetworkAccess) {
		access.NetworkID, access.HostID, access.Generation, access.ObservedAt = "shared-1", b, 1, time.Now()
		clusterNetworkMu.Lock()
		clusterNetworkAccessFor(master)["shared-1"] = map[string]protocol.ClusterNetworkAccess{b: access}
		clusterNetworkMu.Unlock()
	}
	vm := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", b)
	vm.ClusterID = master.State.ClusterID
	onto := vm
	onto.Revision++
	onto.NICs = []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	other := onto
	other.ID, other.Name, other.Revision = "22222222-2222-4222-8222-222222222222", "other", 0
	other.Folder = protocol.StorageFolder(other.Name, other.ID)
	other.NICs = []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio", MAC: "52:54:00:00:00:02"}}
	create := func(vm protocol.VMCreateSpec) error {
		return clusterVMDefineRequestPeer(t.Context(), member, vm, "create-"+vm.ID)
	}
	edit := func() error {
		return clusterVMUpdateRequestPeer(t.Context(), member, vm.ID, "update-reserve", "edit-1", &vm, &onto, nil)
	}
	if err := create(vm); err != nil {
		t.Fatal(err)
	}
	refused := func(want string) {
		t.Helper()
		for what, err := range map[string]error{"create": create(other), "edit": edit()} {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s = %v, want %q", what, err, want)
			}
		}
	}
	refused("VLAN1 on host-b is still being checked. Try again in a moment.")
	report(protocol.ClusterNetworkAccess{Error: "br1" + sharedBridgeUnreachable})
	refused("host host-b cannot use network VLAN1: br1" + sharedBridgeUnreachable)
	if state, err := loadClusterVMs(master); err != nil || len(state.VMs) != 1 || state.VMs[vm.ID].PendingUpdate != nil {
		t.Fatalf("a refusal changed the records: %+v, %v", state, err)
	}
	report(protocol.ClusterNetworkAccess{UplinkPresent: true, Bridge: "br1"})
	if err := errors.Join(create(other), edit()); err != nil {
		t.Fatal(err)
	}
}

func TestMoveRefusesAHostWhoseSharedNetworkDoesNotWork(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	fakeBridge(t, useClusterNetworkSysfs(t), "br0")
	writeAppliedClusterNetwork(t, l.master, sharedLAN("master-1", 1, "master-1", "br0", "member-1", "br1"))
	record := l.record()
	record.Spec.NICs = []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	writeClusterVMRecord(t, l.master, record)
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(l.master) })
	report := func(problem string) {
		clusterNetworkMu.Lock()
		clusterNetworkAccessFor(l.master)["shared-1"] = map[string]protocol.ClusterNetworkAccess{
			"member-1": {NetworkID: "shared-1", HostID: "member-1", Generation: 1, Bridge: "br1", UplinkPresent: problem == "", Error: problem, ObservedAt: time.Now()},
		}
		clusterNetworkMu.Unlock()
	}
	preview := func() string {
		answer := ExecuteClusterVMMovePreview(t.Context(), l.master, protocol.ClusterRequest{RequestID: "preview-1", ClusterID: "cluster-1", HostID: "master-1",
			Action: protocol.ClusterVMMovePreviewAction, VMMove: &protocol.ClusterVMMovePreviewRequest{VMID: labVMA, TargetHostID: "member-1"}})
		if answer.VMMove == nil {
			t.Fatalf("preview = %+v", answer)
		}
		return answer.VMMove.Blocker
	}
	for i, want := range []string{"is still being checked. Try again in a moment.", "cannot use network VLAN1: br1" + sharedBridgeUnreachable} {
		if i == 1 {
			report("br1" + sharedBridgeUnreachable)
		}
		if got := preview(); !strings.Contains(got, want) {
			t.Errorf("preview = %q, want %q", got, want)
		}
		if result := l.move("move-"+strconv.Itoa(i), "member-1"); result.Status != "failed" || !strings.Contains(result.Error, want) {
			t.Errorf("move = %+v, want %q", result, want)
		}
		if got := l.record(); got.PendingMigration != nil || got.HostID != "master-1" || l.libvirt.called("member-1:import") != 0 {
			t.Fatalf("a refused move changed the record: %+v", got)
		}
	}
	report("")
	if got := preview(); got != "" {
		t.Errorf("preview = %q", got)
	}
	if result := l.move("move-ok", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
}

// newSharedNetworkHALab is an haLab whose VM uses a shared network over pairs. The recovery tries the
// master before member-2. report sets the one access row the master holds.
func newSharedNetworkHALab(t *testing.T, ha protocol.ClusterHA, pairs ...string) (l *haLab, report func(host, problem string)) {
	t.Helper()
	l = newHALab(t, ha)
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(l.master) })
	n := sharedLAN("master-1", 1, pairs...)
	writeAppliedClusterNetwork(t, l.master, n)
	record := l.record()
	record.Spec.NICs = []protocol.VMNIC{{NetworkID: "shared-1", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	writeClusterVMRecord(t, l.master, record)
	l.reportLayout("member-1")
	return l, func(host, problem string) {
		clusterNetworkMu.Lock()
		defer clusterNetworkMu.Unlock()
		clusterNetworkAccessFor(l.master)["shared-1"] = map[string]protocol.ClusterNetworkAccess{
			host: {NetworkID: "shared-1", HostID: host, Generation: 1, Bridge: protocol.LocalBridge(n, host), UplinkPresent: problem == "", Error: problem, ObservedAt: time.Now()},
		}
	}
}

func TestRestartElsewhereSkipsHostsWithoutTheSharedNetwork(t *testing.T) {
	for name, ha := range map[string]protocol.ClusterHA{
		"no wishes":          haDefault(haDown),
		"wishes the master":  haDefault(haDown, haPlacement(protocol.HAPlacement{PreferredHostIDs: []string{"master-1"}})),
		"spreads the policy": haDefault(haDown, haPlacement(protocol.HAPlacement{Spread: true})),
	} {
		t.Run(name, func(t *testing.T) {
			l, report := newSharedNetworkHALab(t, ha, "member-1", "br1", "member-2", "br2")
			report("member-2", "br2 isn't on this host.")
			l.fail("member-1", time.Hour)
			l.tick()
			// With no host left the reason of the first one shows, and the next pass tries again.
			if job := l.job(); job == nil || job.VMs[0].Stage != protocol.RecoveryStageFailed || !strings.Contains(job.VMs[0].Error, "VLAN1 isn't set up on ") || l.record().HostID != "member-1" {
				t.Fatalf("no host works: %+v", job)
			}
			report("member-2", "")
			l.tick()
			job := l.finish()
			if job.VMs[0].Stage != protocol.RecoveryStageStarted || l.record().HostID != "member-2" {
				t.Fatalf("restart = %+v on %s", job, l.record().HostID)
			}
		})
	}
}

// A host the operator chose is never swapped for another.
func TestRecoveryKeepsTheChosenHost(t *testing.T) {
	l, report := newSharedNetworkHALab(t, haOn, "member-1", "br1", "member-2", "br2")
	report("member-2", "")
	l.powerOff("member-1")
	for host, want := range map[string]string{"": "member-2", "member-2": "member-2", "master-1": ""} {
		_, preflight, err := clusterRecoveryPreflight(t.Context(), l.master, protocol.RecoveryPlan{VMs: []protocol.RecoveryVMChoice{{VMID: labVMA, HostID: host}}})
		if err != nil || len(preflight.VMs) != 1 || preflight.VMs[0].HostID != want || preflight.Ready != (want != "") {
			t.Errorf("chosen %q: %+v, %v", host, preflight.VMs, err)
		}
	}
}

// A restarted master has no access reports yet. A restart it had begun waits for them.
func TestRestartElsewhereWaitsForTheCheckAfterAMasterRestart(t *testing.T) {
	l, report := newSharedNetworkHALab(t, haDefault(haDown), "member-1", "br1", "member-2", "br2")
	report("member-2", "")
	l.fail("member-1", time.Hour)
	l.tick()
	ClearClusterNetworkAccessForTest(l.master)
	advanceClusterRecovery(t.Context(), l.master)
	if job := l.job(); job == nil || job.State != protocol.RecoveryJobRunning || !strings.Contains(job.VMs[0].Error, "still being checked") {
		t.Fatalf("job after the restart = %+v", job)
	}
	report("member-2", "")
	if job := l.finish(); job.VMs[0].Stage != protocol.RecoveryStageStarted || l.record().HostID != "member-2" {
		t.Fatalf("finished = %+v", job)
	}
}

func TestRestartElsewhereGivesUpOnATargetThatDied(t *testing.T) {
	l, report := newSharedNetworkHALab(t, haDefault(haDown), "member-1", "br1", "member-2", "br2")
	report("member-2", "")
	l.fail("member-1", time.Hour)
	l.tick()
	ClearClusterNetworkAccessForTest(l.master)
	l.fail("member-2", time.Hour)
	if job := l.finish(); job == nil || job.State == protocol.RecoveryJobRunning || l.record().HostID != "member-1" {
		t.Fatalf("job = %+v", job)
	}
}

// One miswired host must not stop another host's VMs from being restarted on the master.
func TestRestartOnTheMasterBesideAMiswiredHost(t *testing.T) {
	l, report := newSharedNetworkHALab(t, haDefault(haDown), "master-1", "br0", "member-1", "br1", "member-2", "br2")
	fakeBridge(t, useClusterNetworkSysfs(t), "br0")
	report("member-2", "br2"+sharedBridgeUnreachable)
	l.fail("member-1", time.Hour)
	l.tick()
	if job := l.finish(); job.VMs[0].Stage != protocol.RecoveryStageStarted || l.record().HostID != "master-1" {
		t.Fatalf("restart = %+v", job)
	}
}

// From the check of an edit to its end the master puts no VM on the network, whoever is offline.
func TestSharedNetworkEditKeepsNewVMsOff(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	sys := useClusterNetworkSysfs(t)
	fakeBridge(t, sys, "br0")
	writeAppliedClusterNetwork(t, master, sharedLAN("master-1", 1, "master-1", "br0", "member-1", "br0"))
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if err = saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	arriving := protocol.VMCreateSpec{NICs: []protocol.VMNIC{{NetworkID: "shared-1"}}}
	admit := func() error {
		return sharedNetworkAdmission(master, membership, "master-1", protocol.VMCreateSpec{}, arriving)
	}
	// Neither member has reported its VMs, so only their own rows are fixed.
	edit := func(pairs ...string) (func(bool, bool), error) {
		return BeginClusterResourceRemoval(t.Context(), master, protocol.Command{OperationID: strings.Repeat("a", 64), Kind: "network-update",
			ResourceLifecycle: sharedLANEdit(master, 1, sharedLAN("master-1", 1, pairs...).Bridges)})
	}
	if _, err = edit("master-1", "br0"); err == nil {
		t.Fatal("a silent host was dropped")
	}
	if err = admit(); err != nil {
		t.Fatalf("after a refused edit = %v", err)
	}
	finish, err := edit("master-1", "br0", "member-1", "br0", "member-2", "br0")
	if err != nil {
		t.Fatal(err)
	}
	if err = admit(); err == nil || err.Error() != "VLAN1 is being changed. Try again in a moment." {
		t.Fatalf("during an edit = %v", err)
	}
	if err = sharedNetworkAdmission(master, membership, "master-1", arriving, arriving); err != nil {
		t.Fatalf("a VM already on the network = %v", err)
	}
	finish(false, false)
	if err = admit(); err != nil {
		t.Fatalf("after a failed edit = %v", err)
	}
}

func TestAppsUseSharedNetworkBridge(t *testing.T) {
	n := sharedLAN("a", 1, "a", "br0", "b", "lan.5")
	for host, want := range map[string]string{"a": "br0", "b": "lan.5", "c": ""} {
		if got := appsLANBridge(&n, host, "a"); got != want {
			t.Errorf("bridge on %s = %q, want %q", host, got, want)
		}
	}
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	writeAppliedClusterNetwork(t, master, sharedLAN("master-1", 1, "member-1", "br0", "member-2", "lan5"))
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	facts, regs := appsLANNetworks(master, membership)
	for _, f := range facts {
		if f.ID == "shared-1" {
			if !slices.Equal(f.Hosts, []string{"member-1", "member-2"}) || f.Kind != "shared" || regs["shared-1"].Name != "VLAN1" {
				t.Fatalf("facts = %+v", f)
			}
			return
		}
	}
	t.Fatalf("no shared network in %+v", facts)
}

func TestLocalSharedNetworkRegistrationShape(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	s.State.ClusterID, s.State.HostID = "cluster-1", "a"
	valid := func(change func(*protocol.NetworkRegistration)) bool {
		n := sharedLAN("a", 1, "a", "br0")
		change(&n)
		return validateLocalNetworkRegister(s, protocol.Command{Network: &n})
	}
	if !valid(func(*protocol.NetworkRegistration) {}) {
		t.Error("a shared network was refused")
	}
	for name, change := range map[string]func(*protocol.NetworkRegistration){
		"no bridges":   func(n *protocol.NetworkRegistration) { n.Bridges, n.Source = nil, "" },
		"wrong source": func(n *protocol.NetworkRegistration) { n.Source = "br9" },
		"bridge kind":  func(n *protocol.NetworkRegistration) { n.Kind = "bridge" },
	} {
		if valid(change) {
			t.Errorf("%s was accepted", name)
		}
	}
}
