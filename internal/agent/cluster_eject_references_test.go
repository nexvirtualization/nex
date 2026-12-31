// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func ejectReferenceNetwork(t *testing.T, s *Store) protocol.NetworkRegistration {
	t.Helper()
	n := clusterVLAN("vlan-eject", s.State.ClusterID, s.State.HostID, "Servers", "nex1", 100, 1)
	writeAppliedClusterNetwork(t, s, n)
	writeAppliedClusterNetworkMap(t, s, n.ID, 1, protocol.HostUplink{HostID: "member-1", Uplink: "nex2", Method: "manual"})
	writeAppliedClusterNetworkMap(t, s, n.ID, 2, protocol.HostUplink{HostID: "member-2", Uplink: "bond0", Method: "detected"})
	return n
}

func TestClusterEjectPrunesPrivatePeerWithoutRemovingNetwork(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	bridge, _ := vmhost.PrivateNetworkDevices("private-1")
	network := protocol.NetworkRegistration{ID: "private-1", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}, {HostID: "member-2", Interface: "eth0", Address: "192.0.2.3"}}}}
	writeAppliedClusterNetwork(t, master, network)
	reservation := privateReservationForTest(network.ID, "private-create-1", 7)
	if err := savePrivateVNIs(master, []protocol.PrivateVNIReservation{reservation}); err != nil {
		t.Fatal(err)
	}
	old := retirePrivatePeer
	t.Cleanup(func() { retirePrivatePeer = old })
	retired := false
	retirePrivatePeer = func(_ context.Context, _ *vmhost.ManagedEngine, command protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
		release, err := admit()
		if err != nil {
			return protocol.Result{}, err
		}
		defer release()
		retired = true
		result := protocol.Result{OperationID: command.OperationID, Status: "succeeded"}
		data, err := json.Marshal(map[string]any{"command": command, "result": result})
		if err != nil {
			return result, err
		}
		return result, os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, command.OperationID+".json"), data, 0600)
	}
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("eject-private", "eject", "member-1", "master-1"))
	if result.Status != "succeeded" || !retired {
		t.Fatalf("eject did not retire private peer: %+v", result)
	}
	networks, err := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil || len(networks) != 1 || networks[0].Generation != 2 || networks[0].Private == nil || len(networks[0].Private.Bindings) != 2 || networks[0].Private.Bindings[0].HostID != "master-1" || networks[0].Private.Bindings[1].HostID != "member-2" {
		t.Fatalf("private network was not safely pruned: %+v, %v", networks, err)
	}
}

func TestClusterEjectPrivateDeferralDoesNotBlockReplication(t *testing.T) {
	for _, cause := range []string{"mutation", "pending", "needs_attention"} {
		t.Run(cause, func(t *testing.T) {
			ctx := context.Background()
			lab := newTransferLab(t, 2)
			master, kept := lab.host("master-1"), lab.host("member-2")
			vlan := ejectReferenceNetwork(t, master)
			bridge, _ := vmhost.PrivateNetworkDevices("private-1")
			n := protocol.NetworkRegistration{ID: "private-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}}}}
			writeAppliedClusterNetwork(t, master, n)
			if err := savePrivateVNIs(master, []protocol.PrivateVNIReservation{privateReservationForTest(n.ID, "private-create", 7)}); err != nil {
				t.Fatal(err)
			}
			// Resume after the durable membership commit, before reference cleanup.
			record := &clusterTransferRecord{OperationID: "eject-private-deferred", Action: "eject", Role: "source", TargetHostID: "member-1", Stage: "freeze", Frozen: true, Status: "pending"}
			if err := saveClusterTransfer(master, record); err != nil {
				t.Fatal(err)
			}
			if err := freezeClusterAuthority(master, record); err != nil {
				t.Fatal(err)
			}
			if err := removeClusterMembership(master, record); err != nil {
				t.Fatal(err)
			}
			if cause == "mutation" {
				storage, err := loadClusterStorage(master)
				if err != nil {
					t.Fatal(err)
				}
				storage.Mutations[clusterResourceMutationKey("network", n.ID)] = "interrupted"
				if err := saveClusterStorage(master, storage); err != nil {
					t.Fatal(err)
				}
			} else {
				cmd := protocol.Command{OperationID: "interrupted", Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "update", ResourceID: n.ID, ClusterID: n.ClusterID, HostID: n.HostID, ExpectedGeneration: 1, Name: "Renamed"}}
				writeResourceRemovalJournal(t, master, cmd, cause, "validating")
			}
			// Use ExecutePrivatePeerRetirement itself: an admission stub hides lost sentinels.
			AdvanceClusterAuthorityTransfer(ctx, master, time.Second)
			if transfer := peerState(t, master).Transfer; transfer == nil || transfer.Stage != "done" {
				t.Fatalf("private deferral stalled eject: %+v", transfer)
			}
			replica, err := loadClusterReplica(kept)
			if err != nil || replica == nil || !replica.Verified {
				t.Fatalf("private deferral blocked replica publication: %+v %v", replica, err)
			}
			foundVLAN, foundPrivate := false, false
			for _, network := range replica.Replica.Networks {
				if network.ID == vlan.ID {
					foundVLAN = network.Generation == 4 && len(network.HostUplinks) == 1 && network.HostUplinks[0].HostID == "member-2"
				}
				if network.ID == n.ID {
					foundPrivate = network.Generation == 1 && len(network.Private.Bindings) == 2
				}
			}
			if !foundVLAN || !foundPrivate {
				t.Fatalf("deferred private retirement changed authority or blocked VLAN retirement: %+v", replica.Replica.Networks)
			}
			vms, err := loadClusterVMs(master)
			if err != nil {
				t.Fatal(err)
			}
			if _, exists := vms.Inventory["member-1"]; exists {
				t.Fatal("private retirement deferral blocked VM inventory pruning")
			}
			command := vmhost.PrivatePeerRetirementCommand(n, "member-1", 1)
			if _, err := os.Stat(filepath.Join(master.dir, vmhost.JournalDir, command.OperationID+".json")); !os.IsNotExist(err) {
				t.Fatalf("deferral poisoned stable retirement receipt: %v", err)
			}
		})
	}
}

func requireEjectReferenceNetwork(t *testing.T, networks []protocol.NetworkRegistration, n protocol.NetworkRegistration, generation uint64) {
	t.Helper()
	want := []protocol.HostUplink{{HostID: "member-2", Uplink: "bond0", Method: "detected"}}
	if len(networks) != 1 || networks[0].ID != n.ID || networks[0].Generation != generation || !reflect.DeepEqual(networks[0].HostUplinks, want) || networks[0].Uplink != n.Uplink || networks[0].Source != n.Source || networks[0].Tombstone {
		t.Fatalf("ejected host references survived or another host's network changed: %+v", networks)
	}
}

func TestClusterEjectRetiresOperationalReferencesBeforeReplication(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 2)
	master, kept := lab.host("master-1"), lab.host("member-2")
	n := ejectReferenceNetwork(t, master)
	owner := labVM("cluster-1", "66666666-6666-4666-8666-666666666666", "member-2")
	writeClusterVMRecord(t, master, owner)
	before := peerState(t, master).Membership

	result := ExecuteClusterTransfer(ctx, master, transferCommand("eject-references", "eject", "member-1", "master-1"))
	if result.Status != "succeeded" {
		t.Fatalf("eject = %+v", result)
	}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	inventory, _ := engine.Applied(ctx)
	requireEjectReferenceNetwork(t, inventory.Networks, n, 4)
	for _, access := range ClusterNetworkMemberAccess(master, inventory.Networks)[0].MemberAccess {
		if access.HostID == "member-1" {
			t.Fatal("ejected host retained a network access column")
		}
	}
	membership := peerState(t, master).Membership
	was, _ := clusterMemberByID(before, "member-1")
	now, exists := clusterMemberByID(membership, "member-1")
	if !exists || now.Status != "ejected" || now.CertificateSHA256 != was.CertificateSHA256 || now.SanlockHostGeneration != was.SanlockHostGeneration || membership.NextSanlockHostID != before.NextSanlockHostID {
		t.Fatalf("ejection security history changed: before %+v, after %+v", before, membership)
	}
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := state.Inventory["member-1"]; exists {
		t.Fatal("eject kept the retired host's observed VM inventory until another report")
	}
	if !reflect.DeepEqual(state.VMs[owner.VMID], owner) {
		t.Fatal("remaining host's VM authority changed")
	}
	replica, err := loadClusterReplica(kept)
	if err != nil || replica == nil || !replica.Verified {
		t.Fatalf("remaining member has no verified replica: %+v, %v", replica, err)
	}
	requireEjectReferenceNetwork(t, replica.Replica.Networks, n, 4)
	if err := verifyClusterAuthorityReplica(peerState(t, kept).CAPEM, replica.Replica); err != nil {
		t.Fatal(err)
	}
}

func TestClusterEjectReferenceCleanupRetriesAfterRestartAndRepairsTerminalEject(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 2)
	master, kept := lab.host("master-1"), lab.host("member-2")
	n := ejectReferenceNetwork(t, master)
	// Stop at the actual durable membership commit, as a crash between remove and repoint would.
	record := &clusterTransferRecord{OperationID: "eject-restart", Action: "eject", Role: "source", TargetHostID: "member-1", Stage: "freeze", Frozen: true, Status: "pending"}
	if err := saveClusterTransfer(master, record); err != nil {
		t.Fatal(err)
	}
	if err := freezeClusterAuthority(master, record); err != nil {
		t.Fatal(err)
	}
	if err := removeClusterMembership(master, record); err != nil {
		t.Fatal(err)
	}
	broken := filepath.Join(master.dir, vmhost.JournalDir, "unreadable.json")
	if err := os.WriteFile(broken, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	// A fresh Store has no process-local cleanup progress to rely on.
	restarted := &Store{dir: master.dir, State: master.State}
	AdvanceClusterAuthorityTransfer(ctx, restarted, time.Second)
	pending := peerState(t, restarted).Transfer
	if pending == nil || pending.Stage != "repoint" || pending.Attempts == 0 || pending.LastError == "" {
		t.Fatalf("journal failure was falsely completed: %+v", pending)
	}
	if _, err := os.Stat(broken); err != nil {
		t.Fatal("cleanup discarded unreadable journal evidence:", err)
	}
	if err := os.Remove(broken); err != nil {
		t.Fatal(err)
	}
	lab.drop("member-2", "!"+clusterReplicaPath)
	AdvanceClusterAuthorityTransfer(ctx, restarted, time.Second)
	if done := peerState(t, restarted).Transfer; done == nil || done.Stage != "done" {
		t.Fatalf("membership transfer did not resume: %+v", done)
	}
	inventory, _ := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).Applied(ctx)
	requireEjectReferenceNetwork(t, inventory.Networks, n, 4)
	lab.drop("member-2", "")
	if err := PushClusterAuthorityReplicas(ctx, restarted, 20*time.Second); err != nil {
		t.Fatal("replica did not recover after delivery outage:", err)
	}
	replica, err := loadClusterReplica(kept)
	if err != nil || replica == nil || !replica.Verified {
		t.Fatalf("replica after retry = %+v, %v", replica, err)
	}
	requireEjectReferenceNetwork(t, replica.Replica.Networks, n, 4)

	// Upgrade repair: old terminal eject receipts must not suppress membership-derived cleanup.
	writeAppliedClusterNetworkMap(t, master, n.ID, 4, protocol.HostUplink{HostID: "member-1", Uplink: "nex2", Method: "manual"})
	writeClusterVMInventory(t, master, "member-1", nil)
	restarted = &Store{dir: master.dir, State: master.State}
	AdvanceClusterAuthorityTransfer(ctx, restarted, time.Second)
	inventory, _ = vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).Applied(ctx)
	requireEjectReferenceNetwork(t, inventory.Networks, n, 6)
	state, err := loadClusterVMs(restarted)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := state.Inventory["member-1"]; exists {
		t.Fatal("terminal eject upgrade repair retained observed inventory")
	}
	entries, err := os.ReadDir(filepath.Join(master.dir, vmhost.JournalDir))
	if err != nil {
		t.Fatal(err)
	}
	AdvanceClusterAuthorityTransfer(ctx, restarted, time.Second)
	after, err := os.ReadDir(filepath.Join(master.dir, vmhost.JournalDir))
	if err != nil || len(after) != len(entries) {
		t.Fatalf("settled cleanup grew the journal: %d -> %d, %v", len(entries), len(after), err)
	}
}

func TestClusterEjectReferenceRepairPreservesNonEjectedMappings(t *testing.T) {
	lab := newTransferLab(t, 3)
	master := lab.host("master-1")
	n := ejectReferenceNetwork(t, master)
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("eject-nonready-maps", "eject", "member-1", "master-1"))
	if result.Status != "succeeded" {
		t.Fatalf("eject = %+v", result)
	}
	writeAppliedClusterNetworkMap(t, master, n.ID, 4, protocol.HostUplink{HostID: "member-3", Uplink: "nex3", Method: "manual"})
	writeAppliedClusterNetworkMap(t, master, n.ID, 5, protocol.HostUplink{HostID: "unknown-host", Uplink: "nex4", Method: "manual"})
	writeAppliedClusterNetworkMap(t, master, n.ID, 6, protocol.HostUplink{HostID: "member-1", Uplink: "nex2", Method: "manual"})
	peer := peerState(t, master)
	for i := range peer.Membership.Members {
		switch peer.Membership.Members[i].HostID {
		case "member-2":
			peer.Membership.Members[i].Status = "failed"
		case "member-3":
			peer.Membership.Members[i].Status = "pending"
		}
	}
	if err := saveClusterPeer(master, peer); err != nil {
		t.Fatal(err)
	}
	AdvanceClusterAuthorityTransfer(context.Background(), master, time.Second)
	networks, err := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		t.Fatal(err)
	}
	want := []protocol.HostUplink{
		{HostID: "member-2", Uplink: "bond0", Method: "detected"},
		{HostID: "member-3", Uplink: "nex3", Method: "manual"},
		{HostID: "unknown-host", Uplink: "nex4", Method: "manual"},
	}
	if len(networks) != 1 || networks[0].Generation != 8 || !reflect.DeepEqual(networks[0].HostUplinks, want) {
		t.Fatalf("cleanup treated unknown/nonready hosts as ejected: %+v", networks)
	}
}

func TestClusterEjectReferenceRepairDefersUnresolvedNetworkLifecycles(t *testing.T) {
	for _, action := range []string{"remove", "update", "map"} {
		t.Run(action, func(t *testing.T) {
			ctx := context.Background()
			lab := newTransferLab(t, 2)
			master, kept := lab.host("master-1"), lab.host("member-2")
			n := ejectReferenceNetwork(t, master)
			if result := ExecuteClusterTransfer(ctx, master, transferCommand("eject-unresolved", "eject", "member-1", "master-1")); result.Status != "succeeded" {
				t.Fatalf("eject = %+v", result)
			}
			writeAppliedClusterNetworkMap(t, master, n.ID, 4, protocol.HostUplink{HostID: "member-1", Uplink: "nex2", Method: "manual"})
			cmd := protocol.Command{OperationID: "interrupted-" + action, Kind: "network-" + action, ResourceLifecycle: &protocol.ResourceLifecycleRequest{
				Resource: "network", Action: action, ResourceID: n.ID, ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 5,
			}}
			if action == "update" {
				cmd.ResourceLifecycle.Name = "Renamed"
			}
			if action == "map" {
				cmd.ResourceLifecycle.HostUplink = &protocol.HostUplink{HostID: "member-2", Uplink: "nex3", Method: "manual"}
			}
			key := clusterResourceMutationKey("network", n.ID)
			if action == "remove" {
				storage, err := loadClusterStorage(master)
				if err != nil {
					t.Fatal(err)
				}
				storage.Mutations[key] = cmd.OperationID
				if err := saveClusterStorage(master, storage); err != nil {
					t.Fatal(err)
				}
				if err := PushClusterAuthorityReplicas(ctx, master, 20*time.Second); err != nil {
					t.Fatal("retirement blocked a persisted removal intent before native journaling:", err)
				}
			}
			writeResourceRemovalJournal(t, master, cmd, "needs_attention", "removing")
			restarted := &Store{dir: master.dir, State: master.State}
			ClearClusterReplicaPostAcksForTest(restarted)
			if err := PushClusterAuthorityReplicas(ctx, restarted, 20*time.Second); err != nil {
				t.Fatal("retirement blocked an unresolved lifecycle's replica recovery:", err)
			}
			for _, entry := range journalEntries(t, restarted) {
				if entry.Command.Kind == "network-map" && entry.Result.Status == "failed" {
					t.Fatalf("deferral poisoned a stable retirement receipt: %+v", entry)
				}
			}
			if action == "remove" {
				writeClusterVMInventory(t, restarted, "master-1", nil)
				writeClusterVMInventory(t, restarted, "member-2", nil)
				finish, err := BeginClusterResourceRemoval(ctx, restarted, cmd)
				if err != nil {
					t.Fatal("interrupted removal could not obtain its fresh exact replica ACK:", err)
				}
				finish(false, true)
				storage, err := loadClusterStorage(restarted)
				if err != nil || storage.Mutations[key] != cmd.OperationID {
					t.Fatalf("admission discarded an earlier uncertain removal marker: %+v, %v", storage.Mutations, err)
				}
				replica, err := loadClusterReplica(kept)
				if err != nil || replica == nil || len(replica.Replica.ResourceMutations) != 1 || replica.Replica.ResourceMutations[0].OperationID != cmd.OperationID {
					t.Fatalf("replica lost the pending removal fence: %+v, %v", replica, err)
				}
				// A definitive no-effects refusal keeps generation 5; cleanup must remain retryable.
				writeResourceRemovalJournal(t, restarted, cmd, "failed", "validating")
				finish(true, true)
			} else {
				writeResourceRemovalJournal(t, restarted, cmd, "failed", "validating")
			}
			AdvanceClusterAuthorityTransfer(ctx, restarted, time.Second)
			inventory, _ := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).Applied(ctx)
			requireEjectReferenceNetwork(t, inventory.Networks, n, 6)
		})
	}
}
func TestClusterEjectRetiresBondBinding(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	b := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	b2 := b
	b2.HostID = "member-2"
	b2.Device = "bond1"
	b2.MAC = "02:00:00:00:00:02"
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{b, b2}}
	request := &protocol.BondRequest{OperationID: "bond-create-eject", HostID: "master-1", Action: "create", Bond: bond}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: request}, func() (func(), error) { return func() {}, nil })
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("bond: %+v %v", result, err)
	}
	result = ExecuteClusterTransfer(context.Background(), master, transferCommand("eject-bond", "eject", "member-1", "master-1"))
	if result.Status != "succeeded" {
		t.Fatalf("eject: %+v", result)
	}
	if err := reconcileEjectedClusterReferences(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	got, err := engine.AppliedBonds()
	if err != nil || len(got) != 1 || got[0].Bond.Generation != 2 || len(got[0].Bond.Bindings) != 1 || got[0].Bond.Bindings[0].HostID != "member-2" {
		t.Fatalf("retired bond: %+v %v", got, err)
	}
}
