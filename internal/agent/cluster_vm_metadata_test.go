// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestApplyClusterVMSnapshotMetadata(t *testing.T) {
	created := time.Date(2026, 9, 26, 1, 0, 0, 0, time.UTC)
	snap := protocol.ClusterVMSnapshot{
		ID: "snapshot-001", VMID: "11111111-1111-4111-8111-111111111111", Name: "before",
		Description: "old", CreatedAt: created, SpecRevision: 1,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
	}
	other := snap
	other.ID, other.Name = "snapshot-002", "other"
	record := clusterVMRecord{
		ClusterID: "cluster-1", VMID: snap.VMID, HostID: "host-a", Spec: *clusterVMTestSpec(snap.VMID, "host-a"),
		Snapshots: []protocol.ClusterVMSnapshot{snap, other},
	}
	updated, err := applyClusterVMSnapshotMetadata(&record, protocol.VMSnapshotRequest{SnapshotID: snap.ID, Name: "after", Description: "new"})
	if err != nil || updated.Name != "after" || updated.Description != "new" || updated.ID != snap.ID ||
		updated.CreatedAt != created || updated.SpecSHA256 != snap.SpecSHA256 || record.Snapshots[0].Name != "after" {
		t.Fatalf("metadata update failed: %+v err=%v", updated, err)
	}
	if _, err := applyClusterVMSnapshotMetadata(&record, protocol.VMSnapshotRequest{SnapshotID: snap.ID, Name: "other"}); !errors.Is(err, ErrSnapshotMetadataConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
	if _, err := applyClusterVMSnapshotMetadata(&record, protocol.VMSnapshotRequest{SnapshotID: "missing-1", Name: "gone"}); !errors.Is(err, ErrSnapshotMetadataNotFound) {
		t.Fatalf("missing snapshot: %v", err)
	}
	record.PendingRecovery = &protocol.ClusterVMRecoveryReservation{TargetSnapshotID: "unrelated", OperationID: "op-create"}
	pending := snap
	pending.ID, pending.Name = "op-create", "pending-create"
	record.PendingSnapshot = &pending
	if _, err := applyClusterVMSnapshotMetadata(&record, protocol.VMSnapshotRequest{SnapshotID: snap.ID, Name: "safe"}); !errors.Is(err, ErrSnapshotMetadataPending) {
		t.Fatalf("any pending recovery must block metadata: %v", err)
	}
	record.PendingRecovery = nil
	if _, err := applyClusterVMSnapshotMetadata(&record, protocol.VMSnapshotRequest{SnapshotID: snap.ID, Name: "pending-create"}); !errors.Is(err, ErrSnapshotMetadataConflict) {
		t.Fatalf("pending create name must stay reserved: %v", err)
	}
}

func TestUpdateClusterVMSnapshotMetadataRequiresReplicaConfirm(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	writeClusterVMSnapshotTestStorage(t, s)
	keepNoFileRecoveryRecords(t)
	if err := clusterVMLocal(s, vm.ID, "define", nil, true, vm, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vm.ID]
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-001", "snapshot-create", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	snap := snapshotDescriptorForTest(reservation, "before", "old")
	record.Snapshots = []protocol.ClusterVMSnapshot{snap}
	state.VMs[vm.ID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	updated, err := UpdateClusterVMSnapshotMetadata(context.Background(), s, vm.ID, snap.ID, "after", "new")
	if err != nil || updated.Name != "after" || updated.Description != "new" {
		t.Fatalf("single-host metadata confirm: %#v err=%v", updated, err)
	}
	clusterReplicaMu.Lock()
	clusterReplicaPushing[s.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() {
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, s.dir)
		clusterReplicaMu.Unlock()
	})
	if _, err := UpdateClusterVMSnapshotMetadata(context.Background(), s, vm.ID, snap.ID, "blocked", "busy"); err == nil {
		t.Fatal("metadata succeeded while replica push was already in flight")
	}
}

// A background replica push in flight must delay a snapshot reservation, not fail it.
func TestPushReplicasWaitingForBusyOutlastsBackgroundPush(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	clusterReplicaMu.Lock()
	clusterReplicaPushing[s.dir] = true
	clusterReplicaMu.Unlock()
	time.AfterFunc(600*time.Millisecond, func() {
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, s.dir)
		clusterReplicaMu.Unlock()
	})
	if err := pushReplicasWaitingForBusy(context.Background(), s); err != nil {
		t.Fatalf("push did not wait for the background push: %v", err)
	}
}

// A background push that never finishes ends the wait at its bound, and a cancelled caller
// stops waiting at once; both report the busy refusal instead of blocking the reservation.
func TestPushReplicasWaitingForBusyIsBounded(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	clusterReplicaMu.Lock()
	clusterReplicaPushing[s.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() {
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, s.dir)
		clusterReplicaMu.Unlock()
	})
	setAgentSeam(t, &clusterPushBusyWait, 300*time.Millisecond)

	started := time.Now()
	if err := pushReplicasWaitingForBusy(context.Background(), s); !errors.Is(err, errClusterAuthorityReplicaBusy) {
		t.Fatalf("a push that never finishes = %v, want the busy refusal", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("wait outlasted its bound: %s", elapsed)
	}

	clusterPushBusyWait = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	started = time.Now()
	if err := pushReplicasWaitingForBusy(ctx, s); !errors.Is(err, errClusterAuthorityReplicaBusy) {
		t.Fatalf("cancelled wait = %v, want the busy refusal", err)
	}
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("cancelled wait kept waiting: %s", elapsed)
	}
}

// Another writer changing the cluster authority while a snapshot's replica push is in flight
// must delay the snapshot, not fail it: the push is retried with the new authority instead of
// reporting needs_attention for an operation that then succeeds on its own.
func TestPushReplicasWaitingForBusyRetriesAnAuthorityChangedMidPush(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.hosts[0], lab.hosts[1]
	var changed atomic.Bool
	lab.intercept.Store(func(host string, r *http.Request) {
		if host != member.State.HostID || r.Method != http.MethodPost || r.URL.Path != clusterReplicaPath || !changed.CompareAndSwap(false, true) {
			return
		}
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		state, err := loadClusterVMs(master)
		if err == nil {
			vm := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", master.State.HostID)
			state.VMs[vm.ID] = clusterVMRecord{ClusterID: master.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, Epoch: 1, State: "stopped", Spec: vm}
			err = saveClusterVMs(master, state)
		}
		if err != nil {
			t.Error(err)
		}
	})
	if err := pushReplicasWaitingForBusy(context.Background(), master); err != nil {
		t.Fatalf("an authority change during the push failed it instead of retrying: %v", err)
	}
	if !changed.Load() {
		t.Fatal("the authority did not change during the push")
	}
}
