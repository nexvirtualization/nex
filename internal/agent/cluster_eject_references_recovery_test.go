// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func commitEjectReferenceMembership(t *testing.T, s *Store) *clusterTransferRecord {
	t.Helper()
	record := &clusterTransferRecord{OperationID: "eject-reference-recovery", Action: "eject", Role: "source", TargetHostID: "member-1", Stage: "freeze", Frozen: true, Status: "pending"}
	if err := saveClusterTransfer(s, record); err != nil {
		t.Fatal(err)
	}
	if err := freezeClusterAuthority(s, record); err != nil {
		t.Fatal(err)
	}
	if err := removeClusterMembership(s, record); err != nil {
		t.Fatal(err)
	}
	return record
}

func TestClusterEjectReferenceJournalFailureDoesNotBlockSignedMembership(t *testing.T) {
	for _, delivery := range []string{"repoint", "replica"} {
		t.Run(delivery, func(t *testing.T) {
			ctx := context.Background()
			lab := newTransferLab(t, 2)
			master, kept := lab.host("master-1"), lab.host("member-2")
			ejectReferenceNetwork(t, master)
			if err := PushClusterAuthorityReplicas(ctx, master, time.Second); err != nil {
				t.Fatal(err)
			}
			before, err := loadClusterReplica(kept)
			if err != nil || before == nil || !before.Verified {
				t.Fatalf("initial replica = %+v, %v", before, err)
			}
			record := commitEjectReferenceMembership(t, master)
			broken := filepath.Join(master.dir, vmhost.JournalDir, "unreadable.json")
			if err := os.WriteFile(broken, []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			restarted := &Store{dir: master.dir, State: master.State}
			if delivery == "repoint" {
				err = repointClusterMembers(ctx, restarted, record, time.Second)
			} else {
				err = PushClusterAuthorityReplicas(ctx, restarted, time.Second)
			}
			if err == nil {
				t.Fatal("unreadable resource evidence was silently treated as repaired")
			}
			membership := peerState(t, kept).Membership
			member, found := clusterMemberByID(membership, "member-1")
			if !found || member.Status != "ejected" || membership.Generation != record.MembershipGeneration {
				t.Fatalf("committed revocation did not reach the survivor: %+v", membership)
			}
			after, err := loadClusterReplica(kept)
			if err != nil || after == nil || !reflect.DeepEqual(after.Replica, before.Replica) {
				t.Fatalf("resource failure published a replacement authority snapshot: %+v, %v", after, err)
			}
			if body, err := os.ReadFile(broken); err != nil || string(body) != "{" {
				t.Fatalf("bad journal evidence changed: %q, %v", body, err)
			}
		})
	}
}

func TestClusterEjectReferenceFailedClearRecoversAtSameGenerationAfterRestart(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	n := ejectReferenceNetwork(t, master)
	commitEjectReferenceMembership(t, master)
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	// A stale interrupted update can settle as a definitive refusal without advancing
	// the network. Older cleanup versions durably failed their clear behind this fence.
	blocker := protocol.Command{OperationID: "interrupted-stale-rename", Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "update", ResourceID: n.ID, ClusterID: n.ClusterID, HostID: n.HostID, ExpectedGeneration: 2, Name: "Renamed",
	}}
	writeResourceRemovalJournal(t, master, blocker, "needs_attention", "validating")
	clear := protocol.Command{
		OperationID: fmt.Sprintf("%x", sha256.Sum256([]byte("eject-network-uplink\x00"+n.ClusterID+"\x00"+n.ID+"\x00member-1\x003"))),
		Kind:        "network-map",
		ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "map", ResourceID: n.ID, ClusterID: n.ClusterID, HostID: n.HostID,
			ExpectedGeneration: 3, HostUplink: &protocol.HostUplink{HostID: "member-1"},
		},
	}
	if result, err := engine.Execute(ctx, clear, nil); err != nil || result.Status != "failed" {
		t.Fatalf("legacy clear did not retain a durable refusal: %+v, %v", result, err)
	}
	if err := reconcileEjectedClusterReferences(ctx, master); err != nil {
		t.Fatal("unresolved lifecycle was not deferred:", err)
	}
	if result, err := engine.Execute(ctx, blocker, nil); err != nil || result.Status != "failed" {
		t.Fatalf("stale blocker did not settle without effects: %+v, %v", result, err)
	}
	before := memberNetworks(t, master)
	if len(before) != 1 || before[0].Generation != 3 || len(before[0].HostUplinks) != 2 {
		t.Fatalf("blocker settlement changed the mapped network: %+v", before)
	}
	restarted := &Store{dir: master.dir, State: master.State}
	AdvanceClusterAuthorityTransfer(ctx, restarted, time.Second)
	requireEjectReferenceNetwork(t, memberNetworks(t, restarted), n, 4)
	seen := 0
	for _, entry := range journalEntries(t, restarted) {
		if entry.Command.OperationID == clear.OperationID {
			seen++
			if entry.Result.Status != "succeeded" || !reflect.DeepEqual(entry.Command, clear) {
				t.Fatalf("failed clear did not reconcile its original receipt: %+v", entry)
			}
		}
	}
	if seen != 1 {
		t.Fatalf("clear receipt count = %d, want one retained operation", seen)
	}
	AdvanceClusterAuthorityTransfer(ctx, restarted, time.Second)
	requireEjectReferenceNetwork(t, memberNetworks(t, restarted), n, 4)
}

func TestClusterEjectReferenceInterruptedClearSettlesAfterRejoin(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	n := ejectReferenceNetwork(t, master)
	commitEjectReferenceMembership(t, master)
	clear := protocol.Command{
		OperationID: fmt.Sprintf("%x", sha256.Sum256([]byte("eject-network-uplink\x00"+n.ClusterID+"\x00"+n.ID+"\x00member-1\x003"))),
		Kind:        "network-map",
		ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource: "network", Action: "map", ResourceID: n.ID, ClusterID: n.ClusterID, HostID: n.HostID,
			ExpectedGeneration: 3, HostUplink: &protocol.HostUplink{HostID: "member-1"},
		},
	}
	writeResourceRemovalJournal(t, master, clear, "pending", "validating")
	replacement := peerStore(t, "member-1", "replacement-cluster")
	joinPeerMember(t, master, replacement)
	writeClusterVMInventory(t, master, replacement.State.HostID, nil)
	restarted := &Store{dir: master.dir, State: master.State}
	AdvanceClusterAuthorityTransfer(ctx, restarted, time.Second)
	found := false
	for _, entry := range journalEntries(t, restarted) {
		if entry.Command.OperationID == clear.OperationID {
			found = true
			if entry.Result.Status != "failed" || !reflect.DeepEqual(entry.Command, clear) {
				t.Fatalf("superseded clear still blocks network edits: %+v", entry)
			}
		}
	}
	if !found {
		t.Fatal("recovery discarded the interrupted retirement receipt")
	}
	networks := memberNetworks(t, restarted)
	if len(networks) != 1 || networks[0].Generation != 3 || len(networks[0].HostUplinks) != 2 {
		t.Fatalf("rejoin recovery changed the retained uplinks: %+v", networks)
	}
	vms, err := loadClusterVMs(restarted)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := vms.Inventory[replacement.State.HostID]; !found {
		t.Fatal("rejoin recovery pruned the new inventory")
	}
	remap := protocol.Command{OperationID: "remap-after-interrupted-retirement", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		Resource: "network", Action: "map", ResourceID: n.ID, ClusterID: n.ClusterID, HostID: n.HostID, ExpectedGeneration: 3,
		HostUplink: &protocol.HostUplink{HostID: "member-2", Uplink: "bond1", Method: "manual"},
	}}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	if result, err := engine.Execute(ctx, remap, nil); err != nil || result.Status != "succeeded" {
		t.Fatalf("superseded retirement blocked a new mapping: %+v, %v", result, err)
	}
	networks = memberNetworks(t, restarted)
	wantUplinks := []protocol.HostUplink{{HostID: "member-1", Uplink: "nex2", Method: "manual"}, {HostID: "member-2", Uplink: "bond1", Method: "manual"}}
	if len(networks) != 1 || networks[0].Generation != 4 || !reflect.DeepEqual(networks[0].HostUplinks, wantUplinks) {
		t.Fatalf("new mapping did not preserve the rejoined host: %+v", networks)
	}
}

func TestClusterEjectReferenceCleanupDoesNotHoldClusterLocksOrClearAConcurrentRejoin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	n := ejectReferenceNetwork(t, master)
	commitEjectReferenceMembership(t, master)
	storage := protocol.StorageRegistration{
		ID: "reconcile-shared", ClusterID: n.ClusterID, HostID: n.HostID, Name: "Shared", Kind: protocol.StorageKindNFS,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}},
	}
	writeResourceRemovalJournal(t, master, protocol.Command{OperationID: "reconcile-storage", Kind: "storage-register", Storage: &storage}, "succeeded", "registered")
	vm := *clusterVMTestSpec("77777777-7777-4777-8777-777777777777", n.HostID)
	vm.Disks[0].StorageID = storage.ID
	writeResourceRemovalJournal(t, master, protocol.Command{OperationID: "reconcile-create", Kind: "vm-create", VM: &vm}, "needs_attention", "defining")
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	entered, release := make(chan struct{}), make(chan struct{}, 1)
	admission := make(chan error, 1)
	nativeDone := make(chan error, 1)
	go func() {
		nativeDone <- engine.ReconcileRemoteVMCreateStopped(ctx, func(context.Context, protocol.VMCreateSpec) error {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			var err error
			if !clusterVMMu.TryLock() {
				err = errors.New("cleanup holds clusterVMMu while waiting for operations.lock")
			} else {
				if !clusterPeerMu.TryLock() {
					err = errors.New("cleanup holds clusterPeerMu while waiting for operations.lock")
				} else {
					clusterPeerMu.Unlock()
				}
				clusterVMMu.Unlock()
			}
			admission <- err
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			return errors.New("test stops before native VM observation")
		}, nil)
	}()
	select {
	case <-entered:
	case err := <-nativeDone:
		t.Fatalf("native reconciliation ended before admission: %v", err)
	case <-ctx.Done():
		t.Fatal("native reconciliation never reached its admission callback")
	}
	cleanupDone := make(chan error, 1)
	go func() { cleanupDone <- reconcileEjectedClusterReferences(ctx, master) }()
	select {
	case err := <-cleanupDone:
		release <- struct{}{}
		t.Fatalf("cleanup passed the native operation lock: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release <- struct{}{}
	var overlap error
	select {
	case overlap = <-admission:
	case <-ctx.Done():
		t.Fatal("native admission deadlocked with reference cleanup")
	}
	if overlap == nil {
		// Rejoin wins while cleanup waits for the native lock. Its admission must
		// re-read membership rather than clearing this newly active host's row.
		replacement := peerStore(t, "member-1", "replacement-cluster")
		joinPeerMember(t, master, replacement)
		writeClusterVMInventory(t, master, replacement.State.HostID, nil)
	}
	release <- struct{}{}
	select {
	case err := <-nativeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("native reconciliation did not finish")
	}
	select {
	case err := <-cleanupDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("reference cleanup did not finish after native reconciliation")
	}
	if overlap != nil {
		t.Fatal(overlap)
	}
	networks := memberNetworks(t, master)
	if len(networks) != 1 || networks[0].Generation != 3 || len(networks[0].HostUplinks) != 2 {
		t.Fatalf("cleanup cleared a concurrent rejoin's uplink: %+v", networks)
	}
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	if _, found := state.Inventory["member-1"]; !found {
		t.Fatal("cleanup pruned the rejoined host's new inventory")
	}
}
