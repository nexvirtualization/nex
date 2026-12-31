// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestClusterVMRecoveryReservationIsExactAndReplayable(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "host-a", Epoch: 7, State: "stopped", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "operation-1", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		t.Fatal(err)
	}
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		t.Fatalf("exact operation replay refused: %v", err)
	}
	changed := reservation
	changed.Kind = "snapshot-revert"
	if err := reserveClusterVMRecovery(&record, changed); err == nil {
		t.Fatal("different intent reused a pending operation ID")
	}
	changed = reservation
	changed.Epoch++
	if err := reserveClusterVMRecovery(&record, changed); err == nil {
		t.Fatal("stale owner epoch was admitted")
	}
	changed = reservation
	changed.DiskIdentitySHA256 = strings.Repeat("b", 64)
	if err := reserveClusterVMRecovery(&record, changed); err == nil {
		t.Fatal("different disk identity was admitted")
	}
	if record.PendingRecovery == nil || *record.PendingRecovery != reservation {
		t.Fatalf("failed replays changed the durable pending intent: %#v", record.PendingRecovery)
	}

	next := spec
	next.Revision++
	if err := reserveClusterVMUpdate(&record, "host-a", "update-1", next); err == nil {
		t.Fatal("definition update crossed a pending snapshot reservation")
	}
}

func TestReserveClusterVMSnapshotPersistsExactCatalogIntentAndBlocksStorageMutation(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec(vmID, "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	createdAt := time.Date(2026, 9, 25, 12, 30, 0, 0, time.UTC)
	command := protocol.Command{
		OperationID: "snapshot_op-1", Kind: "snapshot-create", VM: &spec,
		Snapshot: &protocol.VMSnapshotRequest{Name: "before-upgrade", Description: "pre-upgrade"},
	}
	intent := strings.Repeat("c", 64)
	reservation, err := ReserveClusterVMSnapshot(context.Background(), s, command, 1, intent, createdAt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if reservation.IntentSHA256 != intent || reservation.SpecRevision != spec.Revision || reservation.VMID != vmID {
		t.Fatalf("reservation lost exact request binding: %#v", reservation)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vmID]
	if record.PendingRecovery == nil || *record.PendingRecovery != reservation || record.PendingSnapshot == nil ||
		record.PendingSnapshot.ID != command.OperationID || record.PendingSnapshot.Name != command.Snapshot.Name || !record.PendingSnapshot.CreatedAt.Equal(createdAt) {
		t.Fatalf("master did not persist exact pending snapshot intent: %#v", record)
	}
	wantDependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
	if err != nil || !reflect.DeepEqual(record.PendingSnapshot.Dependencies, &wantDependencies) {
		t.Fatalf("master did not persist exact snapshot resource dependencies: %#v (%v)", record.PendingSnapshot.Dependencies, err)
	}
	listed, err := ListClusterVMSnapshots(context.Background(), s, vmID)
	if err != nil || len(listed) != 0 {
		t.Fatalf("unsettled snapshot leaked into catalog: %#v (%v)", listed, err)
	}

	// Once a repository mutation is durable, a new snapshot reservation must refuse
	// before changing the VM record. Both paths use VM → storage lock order.
	if err := settleClusterVMRecovery(&record, "host-a", protocol.ClusterVMRecoveryEvidence{
		Reservation: reservation, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("a", 64),
	}); err != nil {
		t.Fatal(err)
	}
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	storage := clusterStorageState{Mutations: map[string]string{"repo-1": "storage-update-1"}}
	if err := saveClusterStorage(s, storage); err != nil {
		t.Fatal(err)
	}
	command.OperationID = "snapshot_op-2"
	if _, err := ReserveClusterVMSnapshot(context.Background(), s, command, 2, strings.Repeat("d", 64), createdAt.Add(time.Minute), nil); err == nil || !strings.Contains(err.Error(), "mutation pending") {
		t.Fatalf("snapshot admission crossed a pending storage mutation: %v", err)
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if state.VMs[vmID].PendingRecovery != nil {
		t.Fatal("refused snapshot admission persisted a reservation")
	}
}

// After graceful shutdown the master's state can lag by a minute. It admits snapshots
// for running, defined or stopped VMs and lets the owner choose how to capture the guest.
func TestSnapshotReservationAdmitsEveryRecordedPowerStateACaptureExistsFor(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec(vmID, "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "snapshot_state-1", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "state-1"}}
	createdAt := time.Date(2026, 10, 15, 14, 39, 42, 0, time.UTC)
	for i, tc := range []struct {
		recorded string
		admitted bool
	}{{"running", true}, {"stopped", true}, {"defined", true}, {"stopping", false}} {
		state, err := loadClusterVMs(s)
		if err != nil {
			t.Fatal(err)
		}
		record := state.VMs[vmID]
		record.State, record.PendingRecovery, record.PendingSnapshot = tc.recorded, nil, nil
		state.VMs[vmID] = record
		if err := saveClusterVMs(s, state); err != nil {
			t.Fatal(err)
		}
		_, err = ReserveClusterVMSnapshot(context.Background(), s, command, uint64(i+1), strings.Repeat("a", 64), createdAt, nil)
		if got := mustLoadClusterVMs(t, s).VMs[vmID]; (err == nil) != tc.admitted || (got.PendingRecovery != nil) != tc.admitted {
			t.Fatalf("recorded state %q: admitted=%v want %v err=%v record=%+v", tc.recorded, err == nil, tc.admitted, err, got)
		}
	}
}

// The same on the revert path: a revert needs a recorded defined or stopped guest, so the
// reservation first reports the stop the owner observes.
func TestSnapshotRevertReservationReportsTheOwnersObservedStop(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec(vmID, "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	autostartVirsh(t, vmID, "22222222-2222-4222-8222-222222222222")
	t.Setenv("NEX_TEST_STATE", "shut off")
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[vmID]
	created, err := clusterVMRecoveryReservationFor(record, "snapshot_point-1", "snapshot-create", strings.Repeat("c", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	target := snapshotDescriptorForTest(created, "point-1", "")
	record.State, record.Snapshots = "running", []protocol.ClusterVMSnapshot{target}
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "snapshot_revert-1", Kind: "snapshot-revert", VM: &spec,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
	if _, err := ReserveClusterVMSnapshotRevert(context.Background(), s, command, 2, strings.Repeat("b", 64), spec, nil); err != nil {
		t.Fatalf("revert refused although the guest is observed shut off: %v", err)
	}
	if got := mustLoadClusterVMs(t, s).VMs[vmID]; got.State != "stopped" || got.PendingRecovery == nil {
		t.Fatalf("master record after the revert reservation = state %q recovery %v", got.State, got.PendingRecovery)
	}
}

// Deleting a point does not need the guest shut off: Core merges a running guest's layers with
// libvirt's live block commit. The master therefore admits a delete whichever of running, defined
// or stopped it records, and refuses a state no merge exists for.
func TestSnapshotDeleteReservationAdmitsEveryRecordedPowerStateAMergeExistsFor(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec(vmID, "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[vmID]
	created, err := clusterVMRecoveryReservationFor(record, "snapshot_point-1", "snapshot-create", strings.Repeat("c", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	target := snapshotDescriptorForTest(created, "point-1", "")
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		recorded string
		admitted bool
	}{{"running", true}, {"stopped", true}, {"defined", true}, {"stopping", false}} {
		state := mustLoadClusterVMs(t, s)
		record := state.VMs[vmID]
		record.State, record.PendingRecovery, record.PendingSnapshot = tc.recorded, nil, nil
		state.VMs[vmID] = record
		if err := saveClusterVMs(s, state); err != nil {
			t.Fatal(err)
		}
		command := protocol.Command{OperationID: fmt.Sprintf("snapshot_delete-%d", i), Kind: "snapshot-delete", VM: &spec,
			Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
		_, err := ReserveClusterVMSnapshotDelete(context.Background(), s, command, uint64(i+2), strings.Repeat("a", 64), nil)
		if got := mustLoadClusterVMs(t, s).VMs[vmID]; (err == nil) != tc.admitted || (got.PendingRecovery != nil) != tc.admitted {
			t.Fatalf("recorded state %q: delete admitted=%v want %v err=%v record=%+v", tc.recorded, err == nil, tc.admitted, err, got)
		}
	}
}

func TestSnapshotRevertReservationAndSettlementAreMasterDerivedAndReplayable(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	captured := *clusterVMTestSpec(vmID, "host-a")
	captured.Name = "captured name"
	captured.Description = "captured description"
	captured.Tags = []string{"captured"}
	captured.Autostart = true
	captured.CPU.Count = 2
	captured.Memory.SizeMiB = 1024
	captured.Disks = append([]protocol.VMDisk(nil), captured.Disks...)
	current := captured
	current.Disks = append([]protocol.VMDisk(nil), current.Disks...)
	current.Name = "operator current name"
	current.Description = "operator current description"
	current.Tags = []string{"current", "operator"}
	current.Autostart = false
	current.CPU.Count = 4
	current.Memory.SizeMiB = 2048
	current.Disks[0].StorageID = "repo-current"
	current.Revision = captured.Revision + 1
	if err := clusterVMLocal(s, current.ID, "define", nil, true, &current, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vmID]
	record.Spec, record.Autostart, record.State = current, current.Autostart, "stopped"
	capturedSHA, capturedDiskSHA, err := clusterVMRecoveryDigests(captured)
	if err != nil {
		t.Fatal(err)
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
	if err != nil {
		t.Fatal(err)
	}
	target := protocol.ClusterVMSnapshot{
		ID: "snapshot-point-a", VMID: vmID, Name: "renamed point", Description: "renamed later",
		CreatedAt: time.Date(2026, 9, 26, 2, 0, 0, 0, time.UTC), SpecRevision: captured.Revision,
		SpecSHA256: capturedSHA, DiskIdentitySHA256: capturedDiskSHA, Dependencies: &dependencies,
	}
	wrongRevision := target
	wrongRevision.SpecRevision++
	if _, _, err := clusterVMRevertReservationFor(record, "revert-operation-1", strings.Repeat("a", 64), 10, wrongRevision, captured); err == nil {
		t.Fatal("snapshot descriptor revision was accepted despite matching captured spec hashes")
	}
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{
		OperationID: "revert-operation-1", Kind: "snapshot-revert", VM: &current,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target},
	}
	request := clusterVMRequest{
		VMID: vmID, Action: "snapshot-reserve", RecoveryKind: "snapshot-revert", OperationID: command.OperationID,
		VM: &current, Snapshot: command.Snapshot, CapturedSpec: &captured, IntentSHA256: strings.Repeat("a", 64), OwnerOperationOrder: 10,
	}
	for _, storageID := range []string{"repo-1", "repo-current"} {
		storage := clusterStorageState{
			Mutations: map[string]string{storageID: "storage-update-pending"},
		}
		if err := saveClusterStorage(s, storage); err != nil {
			t.Fatal(err)
		}
		if got, err := loadClusterStorage(s); err != nil || got.Mutations[storageID] == "" {
			t.Fatalf("test mutation did not persist for %s: %#v (%v)", storageID, got.Mutations, err)
		}
		if _, err := reserveClusterVMSnapshotLocked(s, "host-a", request); err == nil || !strings.Contains(err.Error(), "storage source has a mutation pending") {
			t.Fatalf("revert crossed a pending mutation for source %s (current=%#v captured=%#v): %v", storageID, current.Disks, captured.Disks, err)
		}
	}
	if err := saveClusterStorage(s, clusterStorageState{Mutations: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	runningRecord := record
	runningRecord.State = "running"
	state.VMs[vmID] = runningRecord
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	if _, err := reserveClusterVMSnapshotLocked(s, "host-a", request); err == nil || !strings.Contains(err.Error(), "stop the VM") {
		t.Fatalf("revert accepted a running VM: %v", err)
	}
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	ack, err := reserveClusterVMSnapshotLocked(s, "host-a", request)
	if err != nil {
		t.Fatal(err)
	}
	reservation := *ack.SnapshotReservation
	if !validClusterVMSnapshotReservationAck(ack, request, "cluster-1", "host-a") {
		t.Fatal("master revert reservation did not echo the exact target, captured spec, and expected result")
	}
	changedAck := ack
	changedReservation := reservation
	changedReservation.TargetSnapshotSHA256 = strings.Repeat("0", 64)
	changedAck.SnapshotReservation = &changedReservation
	if validClusterVMSnapshotReservationAck(changedAck, request, "cluster-1", "host-a") {
		t.Fatal("changed target descriptor was accepted in the reservation acknowledgement")
	}
	expected, err := protocol.ClusterVMSnapshotRevertSpec(captured, current)
	if err != nil {
		t.Fatal(err)
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	reserved := state.VMs[vmID]
	if reserved.PendingRecovery == nil || *reserved.PendingRecovery != reservation {
		t.Fatalf("master did not persist the exact revert reservation: %#v", reserved.PendingRecovery)
	}
	if reserved.PendingRecoveryResultSpec == nil || !reflect.DeepEqual(*reserved.PendingRecoveryResultSpec, expected) {
		t.Fatalf("master derived result mismatch: got %#v, want %#v", reserved.PendingRecoveryResultSpec, expected)
	}
	if !reflect.DeepEqual(reserved.Spec, current) || len(reserved.Snapshots) != 1 || !reflect.DeepEqual(reserved.Snapshots[0], target) {
		t.Fatalf("master changed the VM or target catalog before effects: %#v", reserved)
	}
	if reservation.TargetSnapshotID != target.ID || reservation.TargetSnapshotSHA256 == "" || reservation.ResultSpecSHA256 == "" {
		t.Fatalf("reservation omitted target/result binding: %#v", reservation)
	}
	if replay, err := reserveClusterVMSnapshotLocked(s, "host-a", request); err != nil || replay.SnapshotReservation == nil || *replay.SnapshotReservation != reservation {
		t.Fatalf("exact reservation replay failed: %#v (%v)", replay, err)
	}
	t.Run("already-admitted-result-remains-frozen", func(t *testing.T) {
		legacy := expected
		legacy.CPU, legacy.Memory, legacy.NICs = captured.CPU, captured.Memory, captured.NICs
		legacy.MediaID, legacy.DriversMediaID = captured.MediaID, captured.DriversMediaID
		frozen := reservation
		frozen.ResultSpecSHA256, _, err = clusterVMRecoveryDigests(legacy)
		if err != nil {
			t.Fatal(err)
		}
		pending := reserved
		pending.PendingRecovery, pending.PendingRecoveryResultSpec = &frozen, &legacy
		retry := request
		retry.IntentJournal, err = json.Marshal(map[string]any{"snapshot_revert": map[string]any{"result_spec": legacy}})
		if err != nil {
			t.Fatal(err)
		}
		state.VMs[vmID] = record
		if err := saveClusterVMs(s, state); err != nil {
			t.Fatal(err)
		}
		if _, err := reserveClusterVMSnapshotLocked(s, "host-a", retry); err == nil {
			t.Fatal("an unadmitted old-policy intent obtained a new reservation")
		}
		state.VMs[vmID] = pending
		if err := saveClusterVMs(s, state); err != nil {
			t.Fatal(err)
		}
		replay, err := reserveClusterVMSnapshotLocked(s, "host-a", retry)
		if err != nil || replay.SnapshotReservation == nil || *replay.SnapshotReservation != frozen ||
			!validClusterVMSnapshotReservationAck(replay, retry, "cluster-1", "host-a") {
			t.Fatalf("admitted result was reinterpreted on retry: %+v (%v)", replay, err)
		}
		wrong := legacy
		wrong.Memory.SizeMiB++
		pending.PendingRecoveryResultSpec = &wrong
		state.VMs[vmID] = pending
		if err := saveClusterVMs(s, state); err == nil {
			t.Fatal("changed frozen result crossed durable replica validation")
		}
		pending.PendingRecoveryResultSpec = &legacy
		evidence := protocol.ClusterVMRecoveryEvidence{Reservation: frozen, Outcome: "completed", JournalSHA256: strings.Repeat("e", 64), ResultSpec: &legacy}
		if err := settleClusterVMRecovery(&pending, "host-a", evidence); err != nil || !reflect.DeepEqual(pending.Spec, legacy) {
			t.Fatalf("exact admitted result could not settle: %+v (%v)", pending.Spec, err)
		}
		state.VMs[vmID] = reserved
		if err := saveClusterVMs(s, state); err != nil {
			t.Fatal(err)
		}
	})
	changedTarget := target
	changedTarget.Description = "stale catalog metadata"
	changed := request
	changed.Snapshot = &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &changedTarget}
	if _, err := reserveClusterVMSnapshotLocked(s, "host-a", changed); err == nil {
		t.Fatal("revert reservation accepted a stale target descriptor")
	}
	changed = request
	changedCaptured := captured
	changedCaptured.CPU.Count++
	changed.CapturedSpec = &changedCaptured
	if _, err := reserveClusterVMSnapshotLocked(s, "host-a", changed); err == nil {
		t.Fatal("revert reservation accepted a captured spec with a different descriptor hash")
	}
	changed = request
	changed.OperationID = "different-operation"
	changed.Snapshot = &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}
	if _, err := reserveClusterVMSnapshotLocked(s, "host-a", changed); err == nil {
		t.Fatal("different operation was admitted while another revert was pending")
	}

	failed := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("b", 64)}
	if err := settleClusterVMRecovery(&reserved, "host-a", failed); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reserved.Spec, current) || reserved.PendingRecovery != nil || reserved.PendingRecoveryResultSpec != nil || len(reserved.Snapshots) != 1 {
		t.Fatalf("failed-before-effects changed the VM or target catalog: %#v", reserved)
	}
	state.VMs[vmID] = reserved
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}

	// A new exact operation can now reserve and complete. Its result preserves
	// current identity/presentation fields while restoring captured execution data.
	request.OperationID = "revert-operation-2"
	request.OwnerOperationOrder = 11
	ack, err = reserveClusterVMSnapshotLocked(s, "host-a", request)
	if err != nil {
		t.Fatal(err)
	}
	reservation = *ack.SnapshotReservation
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record = state.VMs[vmID]
	result := *request.VM
	result, err = protocol.ClusterVMSnapshotRevertSpec(captured, *request.VM)
	if err != nil {
		t.Fatal(err)
	}
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("c", 64), ResultSpec: &result}
	encodedReplica, err := json.Marshal(state.VMs)
	if err != nil {
		t.Fatal(err)
	}
	var replicaVMs map[string]clusterVMRecord
	if err := json.Unmarshal(encodedReplica, &replicaVMs); err != nil || replicaVMs[vmID].PendingRecoveryResultSpec == nil ||
		!reflect.DeepEqual(*replicaVMs[vmID].PendingRecoveryResultSpec, result) {
		t.Fatalf("replicated pending revert lost the master's expected result: %#v (%v)", replicaVMs[vmID], err)
	}
	promoted := clusterVMState{VMs: replicaVMs}
	if _, err := settleClusterVMRecoveryInventory(&promoted, "host-a", map[string]protocol.ClusterVMRecoveryEvidence{reservation.OperationID: evidence}); err != nil {
		t.Fatalf("promoted master could not settle exact revert evidence: %v", err)
	}
	if !reflect.DeepEqual(promoted.VMs[vmID].Spec, result) || promoted.VMs[vmID].PendingRecovery != nil {
		t.Fatalf("promoted master did not apply the reserved revert result: %#v", promoted.VMs[vmID])
	}
	if err := settleClusterVMRecovery(&record, "host-a", evidence); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(record.Spec, result) || record.Autostart != current.Autostart || record.Spec.Name != current.Name ||
		!reflect.DeepEqual(record.Spec.Tags, current.Tags) || record.Spec.Revision != current.Revision+1 ||
		len(record.Snapshots) != 1 || !reflect.DeepEqual(record.Snapshots[0], target) || record.PendingRecovery != nil || record.PendingRecoveryResultSpec != nil {
		t.Fatalf("completed revert did not atomically update only the master VM definition: %#v", record)
	}
	if err := settleClusterVMRecovery(&record, "host-a", evidence); err != nil {
		t.Fatalf("exact lost-ack settlement replay failed: %v", err)
	}
	changedEvidence := evidence
	changedResult := result
	changedResult.Name = "forged identity"
	changedEvidence.ResultSpec = &changedResult
	if err := settleClusterVMRecovery(&record, "host-a", changedEvidence); err == nil {
		t.Fatal("changed result reused an already settled revert operation")
	}
}

func TestSnapshotRevertReservationAcceptsDefinedNeverStartedVM(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec(vmID, "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	specSHA, diskSHA, err := clusterVMRecoveryDigests(spec)
	if err != nil {
		t.Fatal(err)
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	target := protocol.ClusterVMSnapshot{
		ID: "snapshot-point-defined", VMID: vmID, Name: "defined point",
		CreatedAt: time.Date(2026, 9, 26, 3, 0, 0, 0, time.UTC), SpecRevision: spec.Revision,
		SpecSHA256: specSHA, DiskIdentitySHA256: diskSHA, Dependencies: &dependencies,
	}
	record := state.VMs[vmID]
	record.Spec, record.Autostart, record.State = spec, spec.Autostart, "defined"
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	request := clusterVMRequest{
		VMID: vmID, Action: "snapshot-reserve", RecoveryKind: "snapshot-revert", OperationID: "revert-defined-1",
		VM: &spec, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target},
		CapturedSpec: &spec, IntentSHA256: strings.Repeat("b", 64), OwnerOperationOrder: 3,
	}
	if _, err := reserveClusterVMSnapshotLocked(s, "host-a", request); err != nil {
		t.Fatalf("defined never-started VM must be eligible for stopped snapshot revert: %v", err)
	}
}

func TestClusterVMInventorySettlesCompletedRevertFromOwnerEvidence(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	writeClusterVMSnapshotTestStorage(t, s)
	keepNoFileRecoveryRecords(t)
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	captured := *clusterVMTestSpec(vmID, "host-a")
	captured.CPU.Count = 2
	current := *clusterVMTestSpec(vmID, "host-a")
	current.Revision = captured.Revision + 1
	current.CPU.Count = 4
	if err := clusterVMLocal(s, current.ID, "define", nil, true, &current, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vmID]
	record.Spec, record.State = current, "stopped"
	capturedSHA, capturedDiskSHA, err := clusterVMRecoveryDigests(captured)
	if err != nil {
		t.Fatal(err)
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
	if err != nil {
		t.Fatal(err)
	}
	target := protocol.ClusterVMSnapshot{
		ID: "snapshot-point-a", VMID: vmID, Name: "target", CreatedAt: time.Date(2026, 9, 26, 2, 0, 0, 0, time.UTC),
		SpecRevision: captured.Revision, SpecSHA256: capturedSHA, DiskIdentitySHA256: capturedDiskSHA, Dependencies: &dependencies,
	}
	reservation, result, err := clusterVMRevertReservationFor(record, "revert-operation-1", strings.Repeat("a", 64), 10, target, captured)
	if err != nil {
		t.Fatal(err)
	}
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	record.PendingRecovery = &reservation
	record.PendingRecoveryResultSpec = &result
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	evidence := protocol.ClusterVMRecoveryEvidence{
		Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("b", 64), ResultSpec: &result,
	}
	inventory := clusterVMInventory{
		// Until the master acknowledges settlement, managedCurrent keeps exposing
		// the prior VM projection even though the native journal has terminal evidence.
		HostID: "host-a", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{current},
		Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{vmID: "shut off"},
		Recoveries: map[string]protocol.ClusterVMRecoveryEvidence{reservation.OperationID: evidence},
	}
	if err := recordClusterVMInventory(s, membership, inventory); err != nil {
		t.Fatalf("completed revert inventory could not settle: %v", err)
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	settled := state.VMs[vmID]
	if !reflect.DeepEqual(settled.Spec, result) || settled.PendingRecovery != nil || settled.PendingRecoveryResultSpec != nil ||
		settled.LastSettledRecovery == nil || !reflect.DeepEqual(*settled.LastSettledRecovery, evidence) {
		t.Fatalf("completed revert was not settled with the current-generation owner inventory: %#v", settled)
	}
}

func TestCompletedRevertInventoryEvidenceMatchesPreOrPostProjection(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	record := clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, Epoch: 1, State: "stopped", Spec: spec}
	reservation, result, _ := snapshotRevertReservationForTest(t, record, "revert-operation-1", 1)
	evidence := protocol.ClusterVMRecoveryEvidence{
		Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("b", 64), ResultSpec: &result,
	}
	specSHA, diskSHA, err := clusterVMRecoveryDigests(spec)
	if err != nil {
		t.Fatal(err)
	}
	if !clusterVMRevertInventoryMatchesEvidence(reservation, spec, evidence, specSHA, diskSHA) {
		t.Fatal("exact old projection with completed revert evidence was omitted")
	}
	resultSHA, resultDiskSHA, err := clusterVMRecoveryDigests(result)
	if err != nil {
		t.Fatal(err)
	}
	if !clusterVMRevertInventoryMatchesEvidence(reservation, result, evidence, resultSHA, resultDiskSHA) {
		t.Fatal("exact post-revert projection with completed evidence was omitted")
	}
	changedOld := spec
	changedOld.Name = "stale divergent projection"
	changedOldSHA, changedOldDiskSHA, err := clusterVMRecoveryDigests(changedOld)
	if err != nil {
		t.Fatal(err)
	}
	if clusterVMRevertInventoryMatchesEvidence(reservation, changedOld, evidence, changedOldSHA, changedOldDiskSHA) {
		t.Fatal("divergent old projection was accepted")
	}
	changedResult := result
	changedResult.Name = "different post-revert projection"
	if clusterVMRevertInventoryMatchesEvidence(reservation, changedResult, evidence, "", "") {
		t.Fatal("divergent post-revert projection was accepted")
	}
}

func TestDeniedSnapshotAdmissionReplaysAndStaleOwnerOrderCannotReacquire(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[spec.ID]
	prior, err := clusterVMRecoveryReservationFor(record, "snapshot-existing", "snapshot-create", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	record.Snapshots = []protocol.ClusterVMSnapshot{snapshotDescriptorForTest(prior, "before-upgrade", "")}
	state.VMs[spec.ID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{
		OperationID: "snapshot-denied", Kind: "snapshot-create", VM: &spec,
		Snapshot: &protocol.VMSnapshotRequest{Name: "BEFORE-UPGRADE"},
	}
	deniedCommand := command
	createdAt := time.Date(2026, 9, 25, 15, 0, 0, 0, time.UTC)
	first, err := ReserveClusterVMSnapshot(context.Background(), s, command, 20, strings.Repeat("b", 64), createdAt, nil)
	if err != nil || first.AdmissionRefusal != "name-in-use" {
		t.Fatalf("duplicate name did not return a durable exact denial: %#v (%v)", first, err)
	}
	// A lost reserve reply retries the same operation order and receives the same
	// denied reservation, never an executable acknowledgement.
	replayed, err := ReserveClusterVMSnapshot(context.Background(), s, command, 20, strings.Repeat("b", 64), createdAt, nil)
	if err != nil || replayed != first {
		t.Fatalf("lost denial acknowledgement was not replayed exactly: %#v / %#v (%v)", first, replayed, err)
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record = state.VMs[spec.ID]
	if record.PendingRecovery == nil || *record.PendingRecovery != first || len(record.Snapshots) != 1 {
		t.Fatalf("denial did not remain reserved without changing catalog: %#v", record)
	}
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: first, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("c", 64)}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := settleClusterVMSnapshotStateLocked(s, &state, membership, s.State.HostID, evidence, nil, nil); err != nil {
		t.Fatalf("exact denied no-effects evidence was not settleable: %v", err)
	}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	if state.VMs[spec.ID].PendingRecovery != nil || state.VMs[spec.ID].LastSettledRecovery == nil ||
		!reflect.DeepEqual(*state.VMs[spec.ID].LastSettledRecovery, evidence) || len(state.VMs[spec.ID].Snapshots) != 1 {
		t.Fatalf("denial settlement changed catalog or lost its receipt: %#v", state.VMs[spec.ID])
	}

	// A later successful operation advances the per-owner order watermark after
	// the bounded LastSettledRecovery receipt moves on.
	command = protocol.Command{
		OperationID: "snapshot-later", Kind: "snapshot-create", VM: &spec,
		Snapshot: &protocol.VMSnapshotRequest{Name: "after-upgrade"},
	}
	later, err := ReserveClusterVMSnapshot(context.Background(), s, command, 21, strings.Repeat("d", 64), createdAt.Add(time.Minute), nil)
	if err != nil || later.AdmissionRefusal != "" {
		t.Fatalf("later available snapshot was not admitted: %#v (%v)", later, err)
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record = state.VMs[spec.ID]
	descriptor := *record.PendingSnapshot
	laterEvidence := protocol.ClusterVMRecoveryEvidence{Reservation: later, Outcome: "completed", JournalSHA256: strings.Repeat("e", 64), Snapshot: &descriptor}
	if err := settleClusterVMSnapshotStateLocked(s, &state, membership, s.State.HostID, laterEvidence, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	// Owner epochs advance on ordinary start/stop transitions. The monotonic
	// journal order still fences old operations after that same owner advances.
	record = state.VMs[spec.ID]
	record.Epoch++
	state.VMs[spec.ID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	// A normal same-owner definition update must preserve the bounded order
	// watermark too. Use the new exact spec with the old order to isolate that
	// check from the ordinary spec-mismatch guard.
	record = state.VMs[spec.ID]
	updatedSpec := record.Spec
	updatedSpec.Revision++
	if err := reserveClusterVMUpdate(&record, record.HostID, "update-after-snapshot", updatedSpec); err != nil {
		t.Fatal(err)
	}
	if err := commitClusterVMUpdate(&record, record.HostID, vmhost.VMUpdateEvidence{
		OperationID: "update-after-snapshot", Status: "succeeded", Previous: record.Spec, Current: updatedSpec,
	}); err != nil {
		t.Fatal(err)
	}
	state.VMs[spec.ID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	lateReplay := deniedCommand
	lateReplay.VM = &updatedSpec
	if _, err := ReserveClusterVMSnapshot(context.Background(), s, lateReplay, 20, strings.Repeat("b", 64), createdAt, nil); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("delayed duplicate denial reacquired after a later settlement: %v", err)
	}
}

func TestFullSnapshotCatalogDenialFitsFailedSettlementHeadroom(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[spec.ID]
	for i := 0; i < clusterVMSnapshotLimit; i++ {
		id := fmt.Sprintf("saved-snapshot-%02d", i)
		reservation, err := clusterVMRecoveryReservationFor(record, id, "snapshot-create", strings.Repeat("a", 64), uint64(i+1))
		if err != nil {
			t.Fatal(err)
		}
		record.Snapshots = append(record.Snapshots, snapshotDescriptorForTest(reservation, fmt.Sprintf("point-%02d", i), ""))
	}
	state.VMs[spec.ID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{
		OperationID: "snapshot-full-denial", Kind: "snapshot-create", VM: &spec,
		Snapshot: &protocol.VMSnapshotRequest{Name: "next-point"},
	}
	createdAt := time.Date(2026, 9, 25, 16, 0, 0, 0, time.UTC)
	reservation, err := ReserveClusterVMSnapshot(context.Background(), s, command, 50, strings.Repeat("b", 64), createdAt, nil)
	if err != nil || reservation.AdmissionRefusal != "catalog-full" {
		t.Fatalf("full catalog did not return its durable denial: %#v (%v)", reservation, err)
	}
	state, err = loadClusterVMs(s)
	if err != nil || state.VMs[spec.ID].PendingRecovery == nil || *state.VMs[spec.ID].PendingRecovery != reservation {
		t.Fatalf("full-catalog denial did not retain the exact pending reservation: %#v (%v)", state.VMs[spec.ID], err)
	}
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("c", 64)}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := settleClusterVMSnapshotStateLocked(s, &state, membership, s.State.HostID, evidence, nil, nil); err != nil {
		t.Fatalf("full-catalog denial could not settle within reserved headroom: %v", err)
	}
	if len(state.VMs[spec.ID].Snapshots) != clusterVMSnapshotLimit || state.VMs[spec.ID].PendingRecovery != nil {
		t.Fatalf("full-catalog denial changed entries or retained its fence: %#v", state.VMs[spec.ID])
	}
}

func TestClusterSnapshotCatalogPermanentlyRejectsReusedSnapshotID(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "host-a", Epoch: 3, State: "stopped", Spec: spec}
	first, err := clusterVMRecoveryReservationFor(record, "snapshot_old", "snapshot-create", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := clusterVMRecoveryReservationFor(record, "snapshot_new", "snapshot-create", strings.Repeat("b", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	record.LastSettledRecovery = &protocol.ClusterVMRecoveryEvidence{Reservation: second, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("c", 64)}
	record.Snapshots = []protocol.ClusterVMSnapshot{snapshotDescriptorForTest(first, "older", "")}
	if err := reserveClusterVMRecovery(&record, first); err == nil {
		t.Fatal("an older cataloged snapshot ID was reacquired after the bounded receipt moved on")
	}
}

func TestSnapshotReservationRechecksAuthorityAfterConcurrentFreeze(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	req := clusterVMRequest{
		VMID: spec.ID, Action: "snapshot-reserve", OperationID: "snapshot-race",
		VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "race-point"},
		SnapshotCreatedAt: time.Now().UTC(), IntentSHA256: strings.Repeat("a", 64), OwnerOperationOrder: 1,
	}

	// Hold the peer-state lock until the reservation has acquired the VM lock.
	// This models freezeClusterAuthority's final locked freeze write racing an
	// otherwise-ready reservation after the freeze replica has been built.
	clusterPeerMu.Lock()
	done := make(chan error, 1)
	go func() {
		clusterVMMu.Lock()
		_, err := reserveClusterVMSnapshotLocked(s, "host-a", req)
		clusterVMMu.Unlock()
		done <- err
	}()
	deadline := time.Now().Add(time.Second)
	for {
		if !clusterVMMu.TryLock() {
			break
		}
		clusterVMMu.Unlock()
		if time.Now().After(deadline) {
			clusterPeerMu.Unlock()
			t.Fatal("snapshot reservation did not reach the peer-lock boundary")
		}
		runtime.Gosched()
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	peer.Transfer = &clusterTransferRecord{Action: "promote", Stage: "replicate", Frozen: true}
	if err := saveClusterPeer(s, peer); err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "frozen") {
		t.Fatalf("reservation crossed an authority freeze: %v", err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if state.VMs[spec.ID].PendingRecovery != nil {
		t.Fatal("refused reservation was persisted after authority freeze")
	}
}

func TestClusterVMRecoveryGuardsExistingMasterActionsButNotEmergencyStop(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[spec.ID]
	record.State = "running"
	reservation, result, target := snapshotRevertReservationForTest(t, record, "operation-1", 1)
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	record.PendingRecoveryResultSpec = &result
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		t.Fatal(err)
	}
	state.VMs[spec.ID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	if err := clusterVMLocal(s, spec.ID, "start", nil, false, nil, nil); err == nil {
		t.Fatal("start crossed pending snapshot recovery")
	}
	if err := clusterVMLocal(s, spec.ID, "reboot", nil, false, nil, nil); err == nil {
		t.Fatal("reboot crossed pending snapshot recovery")
	}
	if err := clusterVMLocal(s, spec.ID, "media", nil, false, nil, nil); err == nil {
		t.Fatal("media change crossed pending snapshot recovery")
	}
	if err := clusterVMLocal(s, spec.ID, "define", nil, false, &spec, nil); err == nil {
		t.Fatal("definition confirmation crossed pending snapshot recovery")
	}
	// Emergency reducing power stays available and changes no recovery receipt.
	if err := clusterVMLocal(s, spec.ID, "stop", nil, false, nil, nil); err != nil {
		t.Fatalf("emergency stop was blocked: %v", err)
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if state.VMs[spec.ID].PendingRecovery == nil || state.VMs[spec.ID].LastSettledRecovery != nil {
		t.Fatal("stop released or settled an unresolved recovery reservation")
	}
}

func TestClusterVMRecoverySettlementRequiresExactTerminalEvidenceAndKeepsReplay(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "host-a", Epoch: 7, State: "stopped", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "operation-1", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-upgrade", "pre-upgrade")
	record.PendingSnapshot = &descriptor
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("a", 64), Snapshot: &descriptor}
	wrong := evidence
	wrong.Reservation.OwnerHostID = "host-b"
	if err := settleClusterVMRecovery(&record, "host-a", wrong); err == nil {
		t.Fatal("evidence from a different owner was accepted")
	}
	unknown := evidence
	unknown.Outcome = "partial"
	if err := settleClusterVMRecovery(&record, "host-a", unknown); err == nil {
		t.Fatal("partial native result released the reservation")
	}
	wrongDependencies := evidence
	wrongDescriptor := descriptor
	wrongDescriptor.Dependencies = &protocol.ClusterVMSnapshotDependencies{StorageIDs: []string{"other-repo"}, NetworkIDs: []string{}, MediaIDs: []string{}}
	wrongDependencies.Snapshot = &wrongDescriptor
	if err := settleClusterVMRecovery(&record, "host-a", wrongDependencies); err == nil {
		t.Fatal("descriptor with mismatched historical resource dependencies was accepted")
	}
	missingDependencies := evidence
	missingDescriptor := descriptor
	missingDescriptor.Dependencies = nil
	missingDependencies.Snapshot = &missingDescriptor
	if err := settleClusterVMRecovery(&record, "host-a", missingDependencies); err == nil {
		t.Fatal("new reservation accepted a completed descriptor with unknown dependencies")
	}
	if record.PendingRecovery == nil {
		t.Fatal("rejected evidence released the pending reservation")
	}
	if err := settleClusterVMRecovery(&record, "host-a", evidence); err != nil {
		t.Fatal(err)
	}
	if record.PendingRecovery != nil || record.LastSettledRecovery == nil {
		t.Fatalf("terminal evidence did not move to bounded replay receipt: %#v", record)
	}
	if len(record.Snapshots) != 1 || !reflect.DeepEqual(record.Snapshots[0], descriptor) {
		t.Fatalf("settled descriptor was not committed to the master catalog: %#v", record.Snapshots)
	}
	if err := settleClusterVMRecovery(&record, "host-a", evidence); err != nil {
		t.Fatalf("exact evidence replay was not idempotent: %v", err)
	}
	if err := reserveClusterVMRecovery(&record, reservation); !errors.Is(err, errClusterVMRecoverySettled) {
		t.Fatalf("terminal operation ID was reused: %v", err)
	}
}

func TestSnapshotSettlementWithoutRecordedDependenciesStaysConservative(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	record := clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: "host-a", Epoch: 7, State: "stopped", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "undeclared-deps-snapshot-1", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-dependency-field", "")
	descriptor.Dependencies = nil
	record.PendingSnapshot = &descriptor
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("a", 64), Snapshot: &descriptor}
	if err := settleClusterVMRecovery(&record, "host-a", evidence); err != nil {
		t.Fatalf("exact evidence without recorded dependencies could not settle: %v", err)
	}
	if len(record.Snapshots) != 1 || record.Snapshots[0].Dependencies != nil {
		t.Fatalf("descriptor was incorrectly upgraded to an invented empty dependency set: %#v", record.Snapshots)
	}
	if clusterVMSnapshotUsesResource(record, "network", "unrecorded-network") || clusterVMSnapshotUsesResource(record, "media", "unrecorded-media") || !clusterVMSnapshotUsesResource(record, "storage", "unrecorded-storage") {
		t.Fatal("unknown retained dependencies must protect storage, not historical external attachments")
	}
}

func TestPendingRevertDeleteResourceUseGatesOnCapturedAndCurrentDeps(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	record := clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: "host-a", Epoch: 1, State: "stopped", Spec: spec}
	reservation := snapshotDeleteReservationForTest(t, &record, "delete-op", 1)
	record.PendingRecovery = &reservation
	deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
	if err != nil || len(deps.StorageIDs) == 0 {
		t.Fatalf("fixture deps unavailable: %#v (%v)", deps, err)
	}
	used := deps.StorageIDs[0]
	if !clusterVMSnapshotUsesResource(record, "storage", used) {
		t.Fatal("pending delete ignored captured/current storage dependency")
	}
	if clusterVMSnapshotUsesResource(record, "storage", "unrelated-storage") || clusterVMSnapshotUsesResource(record, "network", "unrelated-network") {
		t.Fatal("pending delete treated an unrelated resource as in use")
	}
}

func snapshotDeleteReservationForTest(t *testing.T, record *clusterVMRecord, operationID string, ownerOrder uint64) protocol.ClusterVMRecoveryReservation {
	t.Helper()
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	specSHA, diskSHA, err := clusterVMRecoveryDigests(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	target := protocol.ClusterVMSnapshot{
		ID: "snapshot-target-delete", VMID: record.VMID, Name: "delete-target", CreatedAt: time.Date(2026, 9, 26, 3, 0, 0, 0, time.UTC),
		SpecRevision: record.Spec.Revision, SpecSHA256: specSHA, DiskIdentitySHA256: diskSHA, Dependencies: &dependencies,
	}
	reservation, err := clusterVMDeleteReservationFor(*record, operationID, strings.Repeat("d", 64), ownerOrder, target)
	if err != nil {
		t.Fatal(err)
	}
	record.Snapshots = append(append([]protocol.ClusterVMSnapshot{}, record.Snapshots...), target)
	return reservation
}

func snapshotDescriptorForTest(reservation protocol.ClusterVMRecoveryReservation, name, description string) protocol.ClusterVMSnapshot {
	spec := clusterVMTestSpec(reservation.VMID, reservation.OwnerHostID)
	dependencies, _ := protocol.ClusterVMSnapshotDependenciesForSpec(*spec)
	return protocol.ClusterVMSnapshot{
		ID: reservation.OperationID, VMID: reservation.VMID, Name: name, Description: description,
		CreatedAt: time.Now().UTC(), SpecRevision: reservation.SpecRevision,
		SpecSHA256: reservation.SpecSHA256, DiskIdentitySHA256: reservation.DiskIdentitySHA256,
		Dependencies: &dependencies,
	}
}

func snapshotRevertReservationForTest(t *testing.T, record clusterVMRecord, operationID string, ownerOrder uint64) (protocol.ClusterVMRecoveryReservation, protocol.VMCreateSpec, protocol.ClusterVMSnapshot) {
	t.Helper()
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	specSHA, diskSHA, err := clusterVMRecoveryDigests(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	target := protocol.ClusterVMSnapshot{
		ID: "snapshot-target-1", VMID: record.VMID, Name: "target", CreatedAt: time.Date(2026, 9, 26, 2, 0, 0, 0, time.UTC),
		SpecRevision: record.Spec.Revision, SpecSHA256: specSHA, DiskIdentitySHA256: diskSHA, Dependencies: &dependencies,
	}
	reservation, err := clusterVMRecoveryReservationFor(record, operationID, "snapshot-revert", strings.Repeat("d", 64), ownerOrder)
	if err != nil {
		t.Fatal(err)
	}
	result, err := protocol.ClusterVMSnapshotRevertSpec(record.Spec, record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	resultSHA, _, err := clusterVMRecoveryDigests(result)
	if err != nil {
		t.Fatal(err)
	}
	targetSHA, err := protocol.ClusterVMSnapshotDescriptorSHA256(target)
	if err != nil {
		t.Fatal(err)
	}
	reservation.TargetSnapshotID = target.ID
	reservation.TargetSnapshotSHA256 = targetSHA
	reservation.ResultSpecSHA256 = resultSHA
	return reservation, result, target
}

func TestClusterVMRecoveryInventoryIsMasterOnlyAndBounded(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{
		{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: "member-1", Hostname: "member-1", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "master-1")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "master-1", Epoch: 1, State: "stopped", Spec: spec}
	reservation, result, target := snapshotRevertReservationForTest(t, record, "operation-1", 1)
	record.PendingRecovery = &reservation
	record.PendingRecoveryResultSpec = &result
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}); err != nil {
		t.Fatal(err)
	}
	snapshots, reported, err := ClusterVMSnapshotInventory(s)
	if err != nil || !reported || len(snapshots) != 1 || !reflect.DeepEqual(snapshots[0], record.Snapshots[0]) {
		t.Fatalf("master snapshot catalog = %#v, reported %v, err %v", snapshots, reported, err)
	}
	got, reported, err := ClusterVMRecoveryInventory(s)
	if err != nil || !reported || len(got) != 1 || got[0] != reservation {
		t.Fatalf("master inventory = %#v, reported %v, err %v", got, reported, err)
	}
	membership.MasterHostID = "member-1"
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	snapshots, reported, err = ClusterVMSnapshotInventory(s)
	if err != nil || reported || len(snapshots) != 0 {
		t.Fatalf("member reported master snapshot catalog: %#v, reported %v, err %v", snapshots, reported, err)
	}
	got, reported, err = ClusterVMRecoveryInventory(s)
	if err != nil || reported || len(got) != 0 {
		t.Fatalf("member reported master authority: %#v, reported %v, err %v", got, reported, err)
	}

	// A master refuses an over-limit projection instead of truncating it.
	membership.MasterHostID = "master-1"
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	large := clusterVMState{VMs: make(map[string]clusterVMRecord)}
	for i := 0; i < 3000; i++ {
		id := fmt.Sprintf("00000000-0000-4000-8000-%012x", i+1)
		itemSpec := *clusterVMTestSpec(id, "master-1")
		item := clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: "master-1", Epoch: 1, State: "stopped", Spec: itemSpec}
		entry, err := clusterVMRecoveryReservationFor(item, "operation-"+id, "snapshot-create", strings.Repeat("d", 64), 1)
		if err != nil {
			t.Fatal(err)
		}
		item.PendingRecovery = &entry
		descriptor := snapshotDescriptorForTest(entry, "pending-"+id, "")
		item.PendingSnapshot = &descriptor
		large.VMs[id] = item
	}
	largeBytes, err := json.Marshal(large)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clusterVMFile(s), largeBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ClusterVMRecoveryInventory(s); err == nil {
		t.Fatal("over-limit snapshot inventory was truncated or accepted")
	}
}

func TestClusterVMRecoveryStorageDependencyUsesReservedVMDisks(t *testing.T) {
	vm := clusterVMRecord{Spec: protocol.VMCreateSpec{Disks: []protocol.VMDisk{{StorageID: "repo-a"}}}}
	if clusterVMRecoveryUsesStorage(vm, "repo-a") {
		t.Fatal("VM without a recovery reservation was treated as a blocker")
	}
	vm.PendingRecovery = &protocol.ClusterVMRecoveryReservation{}
	if !clusterVMRecoveryUsesStorage(vm, "repo-a") {
		t.Fatal("pending snapshot did not retain its repository dependency")
	}
	if clusterVMRecoveryUsesStorage(vm, "repo-b") {
		t.Fatal("unrelated repository was blocked")
	}
}

func TestRetainedSnapshotCatalogReleasesHistoricalExternalResources(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", master.State.HostID)
	spec.NICs = []protocol.VMNIC{{NetworkID: "network-1", Model: "virtio"}}
	spec.MediaID = "media-1"
	record := clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, Epoch: 1, State: "stopped", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-old", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-resource-edit", "")
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	descriptor.Dependencies = &dependencies
	record.Snapshots = []protocol.ClusterVMSnapshot{descriptor}
	bindSnapshotMediaHistoryForTest(t, master, &record, spec, false)
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	state.VMs[spec.ID] = record
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []protocol.Command{
		{OperationID: "remove-network", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: "network-1", ClusterID: spec.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1}},
		{OperationID: "remove-media", Kind: "media-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "media", Action: "remove", ResourceID: "media-1", ClusterID: spec.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1}},
	} {
		if _, err := BeginClusterResourceRemoval(context.Background(), master, cmd); err == nil || !strings.Contains(err.Error(), "cluster VM definition") {
			t.Fatalf("current %s attachment did not block removal: %v", cmd.ResourceLifecycle.Resource, err)
		}
		record.Spec.NICs, record.Spec.MediaID = nil, ""
		record.PendingUpdate = &clusterVMPendingUpdate{OperationID: "update-resource", Next: spec}
		state.VMs[spec.ID] = record
		if err := saveClusterVMs(master, state); err != nil {
			t.Fatal(err)
		}
		if _, err := BeginClusterResourceRemoval(context.Background(), master, cmd); err == nil || !strings.Contains(err.Error(), "cluster VM definition") {
			t.Fatalf("pending update lost its %s reservation: %v", cmd.ResourceLifecycle.Resource, err)
		}
		record.PendingUpdate = nil
		pendingDelete, err := clusterVMDeleteReservationFor(record, "delete-pending", strings.Repeat("d", 64), 2, descriptor)
		if err != nil {
			t.Fatal(err)
		}
		record.PendingRecovery = &pendingDelete
		state.VMs[spec.ID] = record
		if err := saveClusterVMs(master, state); err != nil {
			t.Fatal(err)
		}
		if _, err := BeginClusterResourceRemoval(context.Background(), master, cmd); err == nil || !strings.Contains(err.Error(), "retained VM snapshot") {
			t.Fatalf("unresolved snapshot lost its %s reservation: %v", cmd.ResourceLifecycle.Resource, err)
		}
		record.PendingRecovery = nil
		state.VMs[spec.ID] = record
		if err := saveClusterVMs(master, state); err != nil {
			t.Fatal(err)
		}
		finish, err := BeginClusterResourceRemoval(context.Background(), master, cmd)
		if err != nil {
			t.Fatalf("historical-only %s blocked removal: %v", cmd.ResourceLifecycle.Resource, err)
		}
		finish(false, true)
		record.Spec = spec
		state.VMs[spec.ID] = record
		if err := saveClusterVMs(master, state); err != nil {
			t.Fatal(err)
		}
	}
	state, err = loadClusterVMs(master)
	if err != nil || !reflect.DeepEqual(state.VMs[spec.ID].Snapshots, []protocol.ClusterVMSnapshot{descriptor}) {
		t.Fatalf("resource removal changed the durable capture provenance: %#v (%v)", state.VMs[spec.ID], err)
	}
}

func TestClusterStorageDetachIsRefusedWhileVMRecoveryUsesRepository(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", Name: "shared", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}, Generation: 1}
	writeAppliedClusterStorage(t, s, storage)
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "master-1")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "master-1", Epoch: 1, State: "stopped", Spec: spec}
	reservation := snapshotDeleteReservationForTest(t, &record, "operation-1", 1)
	record.PendingRecovery = &reservation
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "detach-1", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", ExpectedGeneration: 1}}
	if finish, err := BeginClusterStorageMutation(context.Background(), s, command); err == nil {
		if finish != nil {
			finish(true, true)
		}
		t.Fatal("storage detach crossed a pending snapshot repository dependency")
	} else if !strings.Contains(err.Error(), "snapshot recovery") {
		t.Fatalf("unexpected refusal: %v", err)
	}
	record.PendingRecovery = nil
	record.Snapshots = []protocol.ClusterVMSnapshot{snapshotDescriptorForTest(reservation, "before-detach", "")}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	state.VMs[spec.ID] = record
	if err = saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	if finish, err := BeginClusterStorageMutation(context.Background(), s, command); err == nil {
		if finish != nil {
			finish(true, true)
		}
		t.Fatal("storage detach crossed a retained snapshot storage dependency")
	} else if !strings.Contains(err.Error(), "retained VM snapshot") {
		t.Fatalf("unexpected retained-snapshot refusal: %v", err)
	}
	credentialRotation := storage
	credentialRotation.CredentialReceipt = "credential-next"
	credentialRotation.CredentialPresent = true
	update := protocol.Command{OperationID: "credential-rotate-1", Kind: "storage-update", StorageLifecycle: &protocol.StorageLifecycleRequest{
		Action: "update", RepositoryID: storage.ID, ClusterID: storage.ClusterID, HostID: storage.HostID,
		ExpectedGeneration: storage.Generation, Registration: &credentialRotation,
	}}
	finish, err := BeginClusterStorageMutation(context.Background(), s, update)
	if err != nil {
		t.Fatalf("credential rotation was incorrectly blocked by retained snapshot identity: %v", err)
	}
	finish(true, true)
}

func TestClusterStorageDetachSnapshotHistoryBlocksOldRepositoryAfterCurrentDefinitionMoves(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	storageA := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", Name: "snapshot source", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports/a"}}, Generation: 1}
	storageB := protocol.StorageRegistration{ID: "repo-b", ClusterID: "cluster-1", HostID: "master-1", Name: "current source", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports/b"}}, Generation: 1}
	writeAppliedClusterStorage(t, s, storageA)
	writeAppliedClusterStorage(t, s, storageB)

	// Inventory names B, so only the retained snapshot descriptor protects A here.
	// This isolates the authority check. A real vm-update also retains removed disk files.
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "master-1")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: spec.HostID, Epoch: 1, State: "stopped", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-old", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-storage-edit", "")
	record.Spec.Disks[0].StorageID = storageB.ID
	record.Spec.Revision++
	record.Snapshots = []protocol.ClusterVMSnapshot{descriptor}
	if !clusterVMSnapshotUsesResource(record, "storage", storageA.ID) || clusterVMSnapshotUsesResource(record, "storage", storageB.ID) {
		t.Fatalf("fixture does not isolate the historical A dependency from current B: %#v", record.Snapshots[0].Dependencies)
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}); err != nil {
		t.Fatal(err)
	}

	detachA := protocol.Command{OperationID: "detach-a", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: storageA.ID, ClusterID: storageA.ClusterID, HostID: storageA.HostID, ExpectedGeneration: storageA.Generation}}
	if finish, err := BeginClusterStorageMutation(context.Background(), s, detachA); err == nil {
		if finish != nil {
			finish(true, true)
		}
		t.Fatal("cluster master allowed detaching A despite the retained snapshot")
	} else if err.Error() != "cluster repository is required by a retained VM snapshot" {
		t.Fatalf("historical A dependency returned the wrong refusal: %v", err)
	}

	// B is not protected by this snapshot-specific reservation: the master refuses it because
	// the VM's current definition uses it, not because of the snapshot.
	detachB := protocol.Command{OperationID: "detach-b", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: storageB.ID, ClusterID: storageB.ClusterID, HostID: storageB.HostID, ExpectedGeneration: storageB.Generation}}
	if finish, err := BeginClusterStorageMutation(context.Background(), s, detachB); err == nil || err.Error() != "storage cannot detach while used by VM "+spec.Name+" ("+spec.ID+")" {
		if finish != nil {
			finish(true, true)
		}
		t.Fatalf("detach of the VM's current repository B = %v, want the VM named, not the snapshot on A", err)
	}
}

func TestClusterVMRecoveryReservationReplicatesAndBlocksEject(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false), maintenanceMember("member-1", false))
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "member-1")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "member-1", Epoch: 2, State: "stopped", Spec: spec}
	reservation := snapshotDeleteReservationForTest(t, &record, "operation-1", 1)
	record.PendingRecovery = &reservation
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}); err != nil {
		t.Fatal(err)
	}
	raw, err := clusterReplicaVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	var replicated map[string]clusterVMRecord
	if err := json.Unmarshal(raw, &replicated); err != nil {
		t.Fatal(err)
	}
	if replicated[spec.ID].PendingRecovery == nil || *replicated[spec.ID].PendingRecovery != reservation {
		t.Fatalf("pending recovery was not included in the existing VM authority replica: %#v", replicated[spec.ID])
	}

	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 3, Members: []protocol.ClusterMember{{HostID: "member-1", Status: "ready", Generation: 3}}}
	inventory := clusterVMInventory{HostID: "member-1", Generation: 3}
	state := clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}, Inventory: map[string]clusterVMInventory{"member-1": inventory}}
	if err := clusterEjectOwnerRefusal(state, membership, membership.Members[0], false); err == nil || !strings.Contains(err.Error(), "unfinished snapshot tasks") {
		t.Fatalf("eject ignored unresolved snapshot recovery: %v", err)
	}
}

func TestClusterVMRecoveryEvidenceWireContractRejectsUnsupportedOutcomes(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "host-a", Epoch: 1, State: "defined", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "operation-1", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{"completed", "failed-before-effects"} {
		evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: outcome, JournalSHA256: strings.Repeat("a", 64)}
		if outcome == "completed" {
			descriptor := snapshotDescriptorForTest(reservation, "before-upgrade", "")
			evidence.Snapshot = &descriptor
		}
		if err := evidence.Valid(); err != nil {
			t.Fatalf("valid terminal outcome %q rejected: %v", outcome, err)
		}
	}
	for _, outcome := range []string{"partial", "unknown", "failed-after-effects", ""} {
		evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: outcome, JournalSHA256: strings.Repeat("a", 64)}
		if err := evidence.Valid(); err == nil {
			t.Fatalf("unsafe terminal outcome %q accepted", outcome)
		}
	}
}

func TestClusterVMSnapshotSettlementAckRequiresExactEvidence(t *testing.T) {
	reservation, err := clusterVMRecoveryReservationFor(
		clusterVMRecord{ClusterID: "cluster-1", VMID: "11111111-1111-4111-8111-111111111111", HostID: "host-a", Epoch: 1,
			Spec: *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")},
		"snapshot-one", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-upgrade", "")
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("a", 64), Snapshot: &descriptor}
	ack := clusterVMRequest{VMID: reservation.VMID, Action: "snapshot-settle", SnapshotSettled: true, RecoveryEvidence: &evidence}
	if !validClusterVMSnapshotSettlementAck(ack, evidence) {
		t.Fatal("exact owner-settlement acknowledgement was rejected")
	}
	for _, rejected := range []clusterVMRequest{{}, {VMID: reservation.VMID, Action: "snapshot-settle", RecoveryEvidence: &evidence}} {
		if validClusterVMSnapshotSettlementAck(rejected, evidence) {
			t.Fatalf("settlement accepted an empty or missing-positive-ack response: %#v", rejected)
		}
	}
	changed := evidence
	changed.JournalSHA256 = strings.Repeat("b", 64)
	ack.RecoveryEvidence = &changed
	if validClusterVMSnapshotSettlementAck(ack, evidence) {
		t.Fatal("settlement accepted an acknowledgement for different owner evidence")
	}
}

func TestClusterEjectRefusesVMWithRetainedSnapshotCatalog(t *testing.T) {
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "member-1")
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: spec.ID, HostID: "member-1", Epoch: 1, State: "stopped", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-one", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	record.Snapshots = []protocol.ClusterVMSnapshot{snapshotDescriptorForTest(reservation, "before-upgrade", "")}
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 3, Members: []protocol.ClusterMember{{HostID: "member-1", Status: "ready", Generation: 3}}}
	state := clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}, Inventory: map[string]clusterVMInventory{
		"member-1": {HostID: "member-1", Generation: 3, VMs: []protocol.VMCreateSpec{spec}, Observed: map[string]string{spec.ID: "shut off"}},
	}}
	if err := clusterEjectOwnerRefusal(state, membership, membership.Members[0], false); err == nil || !strings.Contains(err.Error(), "snapshots that are not yet transferable") {
		t.Fatalf("eject allowed retained snapshots to leave the master catalog: %v", err)
	}
}

func TestUnrelatedOwnerGrowthCannotConsumePendingSnapshotSettlementHeadroom(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	record := clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, Epoch: 1, State: "stopped", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-one", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-upgrade", "")
	record.PendingRecovery, record.PendingSnapshot = &reservation, &descriptor
	original := clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}
	if err := saveClusterVMs(s, original); err != nil {
		t.Fatalf("initial pending reservation did not fit: %v", err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	currentMembership := peer.Membership
	peer.Membership = protocol.ClusterMembership{}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(s, original); err == nil {
		t.Fatal("pending snapshot owner write proceeded with invalid cluster authority")
	}
	peer.Membership = currentMembership
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	peer, err = loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	prospective := clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}
	ownerFits := func(state clusterVMState) bool {
		vmBytes, err := json.Marshal(state.VMs)
		if err != nil || len(vmBytes) > protocol.ClusterReplicaLimit {
			return false
		}
		replica, _, err := buildClusterAuthorityReplicaForMembership(s, peer.Membership, vmBytes)
		return err == nil && clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM) == nil
	}
	var fittingState clusterVMState
	foundHeadroomBoundary := false
	for count := 1; count <= 300 && !foundHeadroomBoundary; count++ {
		id := fmt.Sprintf("22222222-2222-4222-8222-%012x", count)
		filler := *clusterVMTestSpec(id, "host-a")
		filler.Description = strings.Repeat("x", 4096)
		prospective.VMs[id] = clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: "host-a", State: "defined", Spec: filler}
		if !ownerFits(prospective) {
			low, high := 0, 4095
			best := -1
			for low <= high {
				mid := low + (high-low)/2
				entry := prospective.VMs[id]
				entry.Spec.Description = strings.Repeat("x", mid)
				prospective.VMs[id] = entry
				if ownerFits(prospective) {
					best = mid
					low = mid + 1
				} else {
					high = mid - 1
				}
			}
			if best < 0 {
				break
			}
			entry := prospective.VMs[id]
			entry.Spec.Description = strings.Repeat("x", best)
			prospective.VMs[id] = entry
		}
		if !ownerFits(prospective) {
			break
		}
		if err := clusterVMRecoverySettlementHeadroom(s, prospective); err != nil {
			fittingState = prospective
			foundHeadroomBoundary = true
		}
	}
	if !foundHeadroomBoundary {
		t.Fatal("test could not find valid owner growth that fits while pending but not after settlement")
	}
	actualBytes, err := json.Marshal(fittingState.VMs)
	if err != nil || len(actualBytes) > protocol.ClusterReplicaLimit || !ownerFits(fittingState) {
		t.Fatalf("fixture does not fit the current owner body: bytes=%d err=%v", len(actualBytes), err)
	}
	if err := saveClusterVMs(s, fittingState); err == nil {
		t.Fatal("unrelated owner growth consumed the capacity reserved for snapshot settlement")
	}
	stored, err := loadClusterVMs(s)
	if err != nil || len(stored.VMs) != 1 || stored.VMs[spec.ID].PendingRecovery == nil || *stored.VMs[spec.ID].PendingRecovery != reservation || stored.VMs[spec.ID].Snapshots != nil {
		t.Fatalf("rejected growth changed or lost the durable reservation: %#v (%v)", stored, err)
	}
}

func TestClusterVMRecoveryInventoryIgnoresObsoleteHistoryAndSettlesCurrentOperation(t *testing.T) {
	priorSpec := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	priorRecord := clusterVMRecord{ClusterID: "cluster-1", VMID: priorSpec.ID, HostID: "host-a", Epoch: 1, State: "stopped", Spec: priorSpec}
	prior, err := clusterVMRecoveryReservationFor(priorRecord, "operation-old", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	currentSpec := priorSpec
	currentSpec.Revision = 1
	currentRecord := clusterVMRecord{ClusterID: "cluster-1", VMID: currentSpec.ID, HostID: "host-a", Epoch: 2, State: "stopped", Spec: currentSpec}
	current := snapshotDeleteReservationForTest(t, &currentRecord, "operation-current", 2)
	currentRecord.PendingRecovery = &current
	state := clusterVMState{VMs: map[string]clusterVMRecord{currentSpec.ID: currentRecord}}
	priorDescriptor := snapshotDescriptorForTest(prior, "old", "")
	oldEvidence := protocol.ClusterVMRecoveryEvidence{Reservation: prior, Outcome: "completed", JournalSHA256: strings.Repeat("a", 64), Snapshot: &priorDescriptor}
	currentEvidence := protocol.ClusterVMRecoveryEvidence{Reservation: current, Outcome: "completed", JournalSHA256: strings.Repeat("b", 64)}
	deleted := prior
	deleted.VMID = "22222222-2222-4222-8222-222222222222"
	deletedEvidence := protocol.ClusterVMRecoveryEvidence{Reservation: deleted, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("c", 64)}
	recoveries := map[string]protocol.ClusterVMRecoveryEvidence{
		prior.OperationID:   oldEvidence,
		current.OperationID: currentEvidence,
		deleted.OperationID: deletedEvidence,
	}
	if _, err := settleClusterVMRecoveryInventory(&state, "host-a", recoveries); err != nil {
		t.Fatal(err)
	}
	got := state.VMs[currentSpec.ID]
	if got.PendingRecovery != nil || got.LastSettledRecovery == nil || *got.LastSettledRecovery != currentEvidence {
		t.Fatalf("obsolete journal history blocked or replaced current settlement: %#v", got)
	}
	if len(got.Snapshots) != 0 {
		t.Fatalf("settled snapshot delete left catalog entries: %#v", got.Snapshots)
	}
}

// This fixture binds synthetic native metadata to the master catalog; it exercises
// authority/removal policy, not libvirt or physical ISO-chain correctness.
func bindSnapshotMediaHistoryForTest(t *testing.T, s *Store, record *clusterVMRecord, captured protocol.VMCreateSpec, external bool) {
	t.Helper()
	id := record.Snapshots[0].ID
	mode := "no"
	if external {
		mode = "external"
	}
	// The overlay lies in the VM's folder on a file repository, where a recovery record can name it.
	overlay := "/vm/cd-overlay.qcow2"
	storage, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	for _, repo := range storage {
		if len(captured.Disks) != 0 && repo.ID == captured.Disks[0].StorageID && repo.Path != "" {
			overlay = filepath.Join(repo.Path, protocol.NexShareVMsDir, captured.Folder, "cd-overlay.qcow2")
		}
	}
	point := fmt.Appendf(nil, `<domainsnapshot><name>nex-%s</name><disks><disk name="sda" snapshot="%s"><source file="%s"/></disk></disks><domain type="kvm"><uuid>%s</uuid><devices><disk type="file" device="cdrom"><source file="/iso/installer.iso"/><target dev="sda" bus="sata"/><readonly/></disk></devices></domain></domainsnapshot>`, id, mode, overlay, captured.ID)
	journal, err := json.Marshal(map[string]any{"command": protocol.Command{Kind: "snapshot-create", OperationID: id, VM: &captured}})
	if err != nil {
		t.Fatal(err)
	}
	history := protocol.ClusterVMSnapshotHistory{VMID: captured.ID, Current: id,
		Points:   []protocol.ClusterVMSnapshotHistoryItem{{ID: id, SHA256: clusterBackupHash(point)}},
		Journals: []protocol.ClusterVMSnapshotHistoryItem{{ID: id, SHA256: clusterBackupHash(journal)}}}
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	for _, raw := range [][]byte{point, journal} {
		if err := writeClusterVMSnapshotHistoryItem(s, protocol.ClusterVMSnapshotHistoryBlob{SHA256: clusterBackupHash(raw), Data: raw}); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeClusterVMSnapshotHistory(s, history); err != nil {
		t.Fatal(err)
	}
	binding, err := history.Binding()
	if err != nil {
		t.Fatal(err)
	}
	record.SnapshotHistory = &binding
}

func TestClusterMediaRemovalProtectsNativeSnapshotArtifacts(t *testing.T) {
	for _, mode := range []string{"external", "missing-history", "unknown-capture", "historical-only"} {
		t.Run(mode, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			captured := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
			captured.MediaID = "old-iso"
			record := clusterVMRecord{VMID: captured.ID, ClusterID: captured.ClusterID, HostID: captured.HostID, Spec: captured, State: "stopped", Epoch: 1}
			record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "old-point")}
			record.Spec.MediaID = ""
			if mode == "unknown-capture" {
				record.Snapshots[0].Dependencies = nil
			} else if mode != "missing-history" {
				bindSnapshotMediaHistoryForTest(t, s, &record, captured, mode == "external")
			}
			writeClusterVMRecord(t, s, record)
			command := protocol.Command{OperationID: "remove-old-iso", Kind: "media-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
				Resource: "media", Action: "remove", ResourceID: "old-iso", ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: 1}}
			finish, err := BeginClusterResourceRemoval(context.Background(), s, command)
			if mode == "historical-only" {
				if err != nil {
					t.Fatal(err)
				}
				finish(false, true)
			} else if err == nil {
				finish(false, true)
				t.Fatal("removal crossed an actual or unverified snapshot artifact")
			}
		})
	}
}
