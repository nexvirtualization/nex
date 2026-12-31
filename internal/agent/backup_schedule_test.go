// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func testPolicy() protocol.BackupPolicy {
	return protocol.BackupPolicy{
		ID: "pol-1", ScheduleID: "sch-1", ClusterID: "cluster-1", Name: "Nightly", Enabled: true,
		RepositoryID: "repo-1", CaptureMode: protocol.BackupCaptureStopped, TimeZone: "UTC",
		Rule:  protocol.BackupScheduleRule{Frequency: protocol.BackupScheduleDaily, Hour: 2, Minute: 0},
		VMIDs: []string{"vm-1"}, Retention: protocol.BackupRetention{KeepLatest: 7}, Revision: 1,
		NextDispatchAt: time.Date(2026, 9, 27, 2, 0, 0, 0, time.UTC),
	}
}

func TestPeerRestoreReplyRejectsSameOperationDifferentTarget(t *testing.T) {
	master := protocol.BackupRun{
		OperationID: "restore-op", Kind: protocol.BackupKindRestoreReplace, ClusterID: "cluster-1", HostID: "member-1",
		RepositoryID: "repo-1", RecoveryPointID: "point-1", VMID: "11111111-1111-4111-8111-111111111111",
		IntentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Status: "pending", Stage: "reserved", CreatedAt: time.Now().UTC(),
	}
	memberRun := master
	memberRun.VMID = "22222222-2222-4222-8222-222222222222"
	work := pendingPeerBackup{run: master, member: protocol.ClusterMember{HostID: "member-1"}}
	reply := clusterBackupPeerResponse{Result: protocol.Result{OperationID: master.OperationID, Status: "pending"},
		IntentSHA256: master.IntentSHA256, Run: &memberRun}
	if peerBackupReplyMatches(work, reply) {
		t.Fatal("same operation ID must not accept a different restore target")
	}
	for name, change := range map[string]func(*protocol.BackupRun){
		"foreign cluster": func(run *protocol.BackupRun) { run.ClusterID = "other-cluster" },
		"missing host":    func(run *protocol.BackupRun) { run.HostID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			other := master
			change(&other)
			reply.Run = &other
			if peerBackupReplyMatches(work, reply) {
				t.Fatal("peer reply did not bind cluster and execution host")
			}
		})
	}
}

func TestEvaluateBackupScheduleTickMissesWithoutCatchUpStorm(t *testing.T) {
	position := BackupSchedulePosition{LastSlot: time.Date(2026, 9, 20, 2, 0, 0, 0, time.UTC)}
	now := time.Date(2026, 9, 27, 3, 0, 0, 0, time.UTC)
	tick, moved, err := EvaluateBackupScheduleTick(testPolicy(), position, []string{"vm-1"}, now, map[string]protocol.BackupRun{}, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tick.Dispatch) != 1 {
		t.Fatalf("want one dispatch, got %d", len(tick.Dispatch))
	}
	if len(tick.Missed) == 0 || len(tick.Missed) > protocol.BackupMissedCatchUpCap {
		t.Fatalf("missed count out of bounds: %d", len(tick.Missed))
	}
	if want := time.Date(2026, 9, 27, 2, 0, 0, 0, time.UTC); !moved.LastSlot.Equal(want) {
		t.Fatalf("last slot=%s want=%s", moved.LastSlot, want)
	}
}

func TestEvaluateBackupScheduleTickLongDowntimeUsesLatestSlot(t *testing.T) {
	position := BackupSchedulePosition{LastSlot: time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC)}
	now := time.Date(2026, 9, 27, 3, 0, 0, 0, time.UTC)
	tick, moved, err := EvaluateBackupScheduleTick(testPolicy(), position, []string{"vm-1"}, now, map[string]protocol.BackupRun{}, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 9, 27, 2, 0, 0, 0, time.UTC)
	if len(tick.Dispatch) != 1 || !tick.Dispatch[0].OccurrenceAt.Equal(want) || !moved.LastSlot.Equal(want) {
		t.Fatalf("long downtime must dispatch latest occurrence: %+v %+v", tick, moved)
	}
}

func TestApplyBackupScheduleTickQueuesPastTheLimitAndHonorsVMOverride(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	vms, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"vm-1", "vm-2"} {
		vms.VMs[id] = clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: "host-a", State: "stopped", Epoch: 1, Spec: *clusterVMTestSpec(id, "host-a")}
	}
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	policy.VMIDs = []string{"vm-1", "vm-2"}
	policy.Limits.MaxConcurrent = 1
	policy.Overrides = []protocol.BackupPolicyVMOverride{{VMID: "vm-1", CaptureMode: protocol.BackupCaptureAuto, Retention: &protocol.BackupRetention{KeepLatest: 2}}}
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(s, time.Date(2026, 9, 27, 2, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 2 {
		t.Fatalf("runs = %v, %v", runs, err)
	}
	statuses := map[string]string{}
	for _, run := range runs {
		statuses[run.VMID] = run.Status
		if run.VMID == "vm-1" && (run.CaptureMode != protocol.BackupCaptureAuto || run.Retention == nil || run.Retention.KeepLatest != 2) {
			t.Fatalf("VM override was not captured: %+v", run)
		}
	}
	if statuses["vm-1"] != "pending" || statuses["vm-2"] != "pending" {
		t.Fatalf("a workload past the job's number was not queued: %v", statuses)
	}
}

func TestApplyBackupScheduleTickMissingVMDoesNotStarveOtherPolicies(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	vms, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	vms.VMs["vm-1"] = clusterVMRecord{ClusterID: "cluster-1", VMID: "vm-1", HostID: "host-a", State: "stopped", Epoch: 1, Spec: *clusterVMTestSpec("vm-1", "host-a")}
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	gone, live := testPolicy(), testPolicy()
	gone.ID, gone.ScheduleID, gone.VMIDs = "pol-a", "sch-a", []string{"vm-gone"}
	live.ID, live.ScheduleID = "pol-b", "sch-b"
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{gone.ID: gone, live.ID: live}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(s, time.Date(2026, 9, 27, 2, 5, 0, 0, time.UTC)); err != nil {
		t.Fatalf("one policy with a VM that left the cluster aborted the tick: %v", err)
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		t.Fatal(err)
	}
	statuses := map[string]string{}
	for _, run := range runs {
		statuses[run.PolicyID] = run.Status
	}
	if statuses["pol-a"] != "failed" || statuses["pol-b"] != "pending" {
		t.Fatalf("occurrences = %v, want pol-a failed and pol-b pending", statuses)
	}
	positions, err := loadBackupSchedulePositions(s)
	for _, id := range []string{"pol-a", "pol-b"} {
		if err != nil || !positions[id].LastSlot.Equal(time.Date(2026, 9, 27, 2, 0, 0, 0, time.UTC)) {
			t.Fatalf("%s position did not advance: %+v %v", id, positions, err)
		}
	}
}

// A due slot on a repository being forgotten is recorded with that reason, not as a busy repository.
func TestApplyBackupScheduleTickRecordsSlotOnRepositoryBeingRemoved(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	vms, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	vms.VMs["vm-1"] = clusterVMRecord{ClusterID: "cluster-1", VMID: "vm-1", HostID: "host-a", State: "stopped", Epoch: 1, Spec: *clusterVMTestSpec("vm-1", "host-a")}
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	blockStorageRemoval(s, policy.RepositoryID, "forget-1")
	t.Cleanup(func() { unblockStorageRemoval(s, policy.RepositoryID, "forget-1") })
	if _, err := ApplyBackupScheduleTick(s, time.Date(2026, 9, 27, 2, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 1 || runs[0].Status != "skipped_overlap" || runs[0].Error != storageRemovalRefused {
		t.Fatalf("a due slot on a repository being removed = %+v %v, want the storage removal reason", runs, err)
	}
}

func TestApplyBackupScheduleTickRecordsSlotWhenRepositoryBusy(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	vms, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	vms.VMs["vm-1"] = clusterVMRecord{ClusterID: "cluster-1", VMID: "vm-1", HostID: "host-a", State: "stopped", Epoch: 1, Spec: *clusterVMTestSpec("vm-1", "host-a")}
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Lock()
	mutation, err := reserveBackupRepositoryMutation(s, policy.RepositoryID)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	defer mutation.release()
	if _, err := ApplyBackupScheduleTick(s, time.Date(2026, 9, 27, 2, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 1 || runs[0].Status != "skipped_overlap" || runs[0].VMID != "vm-1" {
		t.Fatalf("a due slot hit a busy repository without a run record: %+v %v", runs, err)
	}
}

func TestEvaluateBackupScheduleTickRefusesDuplicateOccurrence(t *testing.T) {
	policy := testPolicy()
	slot := time.Date(2026, 9, 27, 2, 0, 0, 0, time.UTC)
	occ := protocol.BackupOccurrenceID(policy.ScheduleID, "vm-1", slot)
	existing := map[string]protocol.BackupRun{
		occ: {OperationID: occ, OccurrenceID: occ, Status: "pending"},
	}
	tick, moved, err := EvaluateBackupScheduleTick(policy, BackupSchedulePosition{}, []string{"vm-1"}, slot.Add(time.Hour), existing, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tick.Dispatch)+len(tick.Skipped)+len(tick.Missed) != 0 || !moved.LastSlot.Equal(slot) {
		t.Fatalf("an occurrence already run must not run or be recorded again: %+v %+v", tick, moved)
	}
}

func TestEvaluateBackupScheduleTickControllerAbsentLogic(t *testing.T) {
	// Scheduler advances with no Controller connection: only Core policy state matters.
	policy := testPolicy()
	policy.CaptureMode = protocol.BackupCaptureAuto
	now := time.Date(2026, 9, 27, 2, 5, 0, 0, time.UTC)
	tick, _, err := EvaluateBackupScheduleTick(policy, BackupSchedulePosition{}, []string{"vm-1"}, now, map[string]protocol.BackupRun{}, map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(tick.Dispatch) != 1 || tick.Dispatch[0].Kind != protocol.BackupKindScheduled {
		t.Fatalf("Controller-absent tick must dispatch scheduled run: %+v", tick.Dispatch)
	}
	if tick.Dispatch[0].OccurrenceID == "" || tick.Dispatch[0].PolicyRevision != 1 {
		t.Fatal("occurrence identity and policy revision required before dispatch")
	}
}

func TestEvaluateBackupScheduleTickOverlapSkips(t *testing.T) {
	now := time.Date(2026, 9, 27, 2, 5, 0, 0, time.UTC)
	tick, _, err := EvaluateBackupScheduleTick(testPolicy(), BackupSchedulePosition{}, []string{"vm-1"}, now, map[string]protocol.BackupRun{}, map[string]bool{"vm-1": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(tick.Dispatch) != 0 || len(tick.Skipped) != 1 || tick.Skipped[0].Status != "skipped_overlap" {
		t.Fatalf("overlap must skip: dispatch=%d skipped=%v", len(tick.Dispatch), tick.Skipped)
	}
}

func TestBackupPolicyUpdateRequiresCurrentRevision(t *testing.T) {
	s := seedBackupMaster(t)
	backupSeedNFSRepo(t, s)
	vm := clusterVMTestSpec("vm-1", "host-a")
	otherVM := clusterVMTestSpec("vm-2", "host-a")
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID:      {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: *vm},
		otherVM.ID: {ClusterID: otherVM.ClusterID, VMID: otherVM.ID, HostID: otherVM.HostID, State: "stopped", Spec: *otherVM},
	}}); err != nil {
		t.Fatal(err)
	}
	create := testPolicy()
	if _, err := UpsertClusterBackupPolicy(s, create); err != nil {
		t.Fatal(err)
	}
	if _, err := UpsertClusterBackupPolicy(s, create); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("update without revision: %v", err)
	}
	zero := uint64(0)
	create.ID, create.ScheduleID, create.ExpectedRevision = "pol-2", "sch-2", &zero
	if _, err := UpsertClusterBackupPolicy(s, create); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("create with expected revision: %v", err)
	}

	update := testPolicy()
	current := uint64(1)
	update.ExpectedRevision = &current
	update.Retention.KeepLatest = 9
	command := protocol.Command{OperationID: "policy-update-1", Kind: "backup-policy-upsert", BackupPolicy: &update}
	request := BackupRequest{Command: &command}
	first := acceptBackupRequest(context.Background(), s, request)
	if first.Err != nil || first.Result == nil || first.Result.Status != "succeeded" || first.Policy == nil || first.Policy.Revision != 2 {
		t.Fatalf("update: %+v", first)
	}
	replay := acceptBackupRequest(context.Background(), s, request)
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "succeeded" {
		t.Fatalf("exact replay: %+v", replay)
	}
	stored, err := GetClusterBackupPolicy(s, update.ID)
	if err != nil || stored.Revision != 2 || stored.Retention.KeepLatest != 9 || stored.ExpectedRevision != nil {
		t.Fatalf("stored policy after replay: %+v, %v", stored, err)
	}
	if _, err := SetClusterBackupPolicyPaused(s, update.ID, true); err != nil {
		t.Fatal(err)
	}
	stale := testPolicy()
	staleRevision := uint64(1)
	stale.ExpectedRevision = &staleRevision
	stale.VMIDs = []string{otherVM.ID}
	stale.Retention.KeepLatest = 3
	staleCommand := protocol.Command{OperationID: "policy-stale-1", Kind: "backup-policy-upsert", BackupPolicy: &stale}
	staleRequest := BackupRequest{Command: &staleCommand}
	if got := acceptBackupRequest(context.Background(), s, staleRequest); !errors.Is(got.Err, ErrBackupConflict) {
		t.Fatalf("stale update after pause: %+v", got)
	}
	if got := acceptBackupRequest(context.Background(), s, staleRequest); got.Err != nil || got.Result == nil || got.Result.Status != "failed" {
		t.Fatalf("stale exact replay: %+v", got)
	}
	stored, err = GetClusterBackupPolicy(s, update.ID)
	if err != nil || stored.Revision != 3 || !stored.Paused || len(stored.VMIDs) != 1 || stored.Retention.KeepLatest != 9 {
		t.Fatalf("stale update changed policy: %+v, %v", stored, err)
	}
	current = stored.Revision
	stale.ExpectedRevision = &current
	stale.Name = "Edited"
	if _, err := UpsertClusterBackupPolicy(s, stale); err != nil {
		t.Fatalf("current revision update: %v", err)
	}
	stale.Retention.KeepLatest = 1
	if _, err := UpsertClusterBackupPolicy(s, stale); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("stale update after VM/retention change: %v", err)
	}
	stored, err = GetClusterBackupPolicy(s, update.ID)
	if err != nil || stored.Revision != 4 || len(stored.VMIDs) != 1 || stored.VMIDs[0] != otherVM.ID || stored.Retention.KeepLatest != 3 {
		t.Fatalf("later stale update changed policy: %+v, %v", stored, err)
	}
}

func deletePolicyCommand(id, policy, name string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "backup-policy-delete", PolicyDelete: &protocol.DeleteBackupPolicyRequest{PolicyID: policy, Confirmation: name}}
}

func TestDeleteBackupPolicy(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	backupSeedNFSRepo(t, master)
	vm := *clusterVMTestSpec("vm-1", member.State.HostID)
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm}}}); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	if _, err := UpsertClusterBackupPolicy(master, policy); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	saveRun := func(id, status string) {
		t.Helper()
		if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1",
			RepositoryID: "repo-1", PolicyID: policy.ID, Stage: "reserved", Status: status, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	del := func(id, name string, reserveOnly bool) BackupResponse {
		return acceptBackupRequest(context.Background(), master, BackupRequest{Command: ptr(deletePolicyCommand(id, "pol-1", name)), ReserveOnly: reserveOnly})
	}
	stillThere := func(label string) {
		t.Helper()
		if _, err := GetClusterBackupPolicy(master, "pol-1"); err != nil {
			t.Fatalf("%s: policy is gone: %v", label, err)
		}
	}
	refused := func(id, name, want string) {
		t.Helper()
		response := del(id, name, false)
		if response.Err != nil || response.Result == nil || response.Result.Status != "failed" || !strings.Contains(response.Result.Error, want) {
			t.Fatalf("%s: %+v, want refusal containing %q", id, response, want)
		}
		stillThere(id)
	}

	refused("delete-name", "wrong", `type the backup job name "Nightly"`)
	saveRun("run-active", "pending")
	refused("delete-running", "Nightly", "run-active")
	saveRun("run-active", "succeeded")

	response := del("delete-1", "Nightly", false)
	if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
		t.Fatalf("delete: %+v", response)
	}
	if _, err := GetClusterBackupPolicy(master, "pol-1"); !errors.Is(err, ErrBackupPolicyNotFound) {
		t.Fatalf("policy survived delete: %v", err)
	}
	if _, err := loadClusterBackupRun(master, "run-active"); err != nil {
		t.Fatalf("run history was removed: %v", err)
	}
	before, _ := listClusterBackupRuns(master)
	if _, err := ApplyBackupScheduleTick(master, time.Date(2026, 9, 28, 2, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if after, _ := listClusterBackupRuns(master); len(after) != len(before) {
		t.Fatalf("scheduler still runs the deleted policy: %d runs, was %d", len(after), len(before))
	}

	if replay := del("delete-1", "Nightly", false); replay.Err != nil || replay.Result == nil || replay.Result.Status != "succeeded" {
		t.Fatalf("replay: %+v", replay)
	}
	if changed := del("delete-1", "Other", false); !errors.Is(changed.Err, ErrBackupConflict) {
		t.Fatalf("changed payload: %+v", changed)
	}
	if absent := del("delete-2", "Nightly", false); !errors.Is(absent.Err, ErrBackupPolicyNotFound) {
		t.Fatalf("absent policy under a new request_id: %+v", absent)
	}

	// A crash after the delete but before the receipt settled: the retry succeeds.
	if _, err := UpsertClusterBackupPolicy(master, policy); err != nil {
		t.Fatal(err)
	}
	if reserved := del("delete-3", "Nightly", true); reserved.Err != nil || reserved.Result == nil || reserved.Result.Status != "pending" {
		t.Fatalf("reserve: %+v", reserved)
	}
	if err := deleteClusterBackupPolicy(master, *deletePolicyCommand("delete-3", "pol-1", "Nightly").PolicyDelete); err != nil {
		t.Fatal(err)
	}
	if retry := del("delete-3", "Nightly", false); retry.Err != nil || retry.Result == nil || retry.Result.Status != "succeeded" {
		t.Fatalf("retry after crash: %+v", retry)
	}
}

// A run reserved for a policy a delete already removed is refused, and a delete racing with a
// reservation either refuses or leaves no pending run of the policy.
func TestPolicyDeleteRacesRunReservation(t *testing.T) {
	master := newTransferLab(t, 1).host("master-1")
	backupSeedNFSRepo(t, master)
	vm := *clusterVMTestSpec("vm-1", master.State.HostID)
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm}}}); err != nil {
		t.Fatal(err)
	}
	reserve := func(policyID, id string) error {
		_, err := ReserveClusterBackupRun(master, protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindPolicyRunNow, ClusterID: "cluster-1", VMID: "vm-1",
			RepositoryID: "repo-1", PolicyID: policyID, RecoveryPointID: id, PointPath: testBackupPointPath("cluster-1", id), CaptureMode: protocol.BackupCaptureStopped,
			Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()})
		return err
	}
	if err := reserve("pol-0", "run-00000000"); !errors.Is(err, ErrBackupPolicyNotFound) {
		t.Fatalf("reserve for a missing policy: %v", err)
	}
	for i := 1; i <= 20; i++ {
		policy := testPolicy()
		policy.ID, policy.ScheduleID = fmt.Sprintf("pol-%d", i), fmt.Sprintf("sch-%d", i)
		if _, err := UpsertClusterBackupPolicy(master, policy); err != nil {
			t.Fatal(err)
		}
		runID := fmt.Sprintf("run-race-%02d", i)
		reserved := make(chan error)
		go func() { reserved <- reserve(policy.ID, runID) }()
		deleteErr := deleteClusterBackupPolicy(master, protocol.DeleteBackupPolicyRequest{PolicyID: policy.ID, Confirmation: "Nightly"})
		reserveErr := <-reserved
		_, getErr := GetClusterBackupPolicy(master, policy.ID)
		if deleteErr == nil && (!errors.Is(getErr, ErrBackupPolicyNotFound) || reserveErr == nil) {
			t.Fatalf("round %d: delete succeeded but policy %v, reserve %v", i, getErr, reserveErr)
		}
		if deleteErr != nil && (getErr != nil || reserveErr != nil) {
			t.Fatalf("round %d: delete refused (%v) but policy %v, reserve %v", i, deleteErr, getErr, reserveErr)
		}
	}
}

// A delete of a policy that does not exist writes no pending receipt, so a crash-retry can
// only find a policy gone because the delete removed it.
func TestDeleteMissingPolicyLeavesNoReceipt(t *testing.T) {
	master := newTransferLab(t, 0).host("master-1")
	response := acceptBackupRequest(context.Background(), master, BackupRequest{Command: ptr(deletePolicyCommand("delete-9", "pol-9", "x")), ReserveOnly: true})
	if !errors.Is(response.Err, ErrBackupPolicyNotFound) {
		t.Fatalf("reserve: %+v", response)
	}
	if _, err := loadClusterBackupMetadataReceipt(master, "delete-9"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("receipt written for a missing policy: %v", err)
	}
}

// A run of uncertain outcome can still settle as a success and then apply the policy's
// retention, so it holds the policy like a pending run does.
func TestPolicyDeleteRefusedWhileRunNeedsAttention(t *testing.T) {
	master := seedBackupMaster(t)
	policy := testPolicy()
	if err := saveClusterBackupPolicies(master, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: "run-1", Kind: protocol.BackupKindScheduled, ClusterID: "cluster-1", VMID: "vm-1", RepositoryID: "repo-1",
		PolicyID: policy.ID, Stage: "publishing", Status: "needs_attention", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	req := protocol.DeleteBackupPolicyRequest{PolicyID: policy.ID, Confirmation: policy.Name}
	var refusal backupRefusal
	if err := deleteClusterBackupPolicy(master, req); !errors.As(err, &refusal) {
		t.Fatalf("delete with an unresolved run: %v", err)
	}
	if _, err := GetClusterBackupPolicy(master, policy.ID); err != nil {
		t.Fatalf("policy removed under an unresolved run: %v", err)
	}
	run.Status, run.Stage = "failed", "failed"
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if err := deleteClusterBackupPolicy(master, req); err != nil {
		t.Fatalf("delete after the run settled: %v", err)
	}
}

func TestBackupPolicyRefusesUnknownAndForeignVMs(t *testing.T) {
	s := seedBackupMaster(t)
	backupSeedNFSRepo(t, s)
	foreign := clusterVMTestSpec("foreign-vm", "host-a")
	foreign.ClusterID = "other-cluster"
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{
		foreign.ID: {ClusterID: foreign.ClusterID, VMID: foreign.ID, HostID: foreign.HostID, State: "stopped", Spec: *foreign},
	}}); err != nil {
		t.Fatal(err)
	}
	for _, vmID := range []string{"missing-vm", foreign.ID} {
		policy := testPolicy()
		policy.VMIDs = []string{vmID}
		if _, err := UpsertClusterBackupPolicy(s, policy); !errors.Is(err, ErrBackupInvalid) {
			t.Fatalf("VM %q: want invalid policy, got %v", vmID, err)
		}
	}
	policies, err := ListClusterBackupPolicies(s)
	if err != nil || len(policies) != 0 {
		t.Fatalf("rejected policies persisted: %v, %v", policies, err)
	}
}

// memberBackupJob is a cluster whose one job backs up a VM on the member, replicated to the
// member. It returns the master, the member and the job's first slot.
func memberBackupJob(t *testing.T) (*transferLab, *Store, *Store, time.Time) {
	t.Helper()
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	backupSeedNFSRepo(t, master)
	vm := *clusterVMTestSpec("vm-1", member.State.HostID)
	for _, host := range []*Store{master, member} {
		if err := saveClusterVMs(host, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm}}}); err != nil {
			t.Fatal(err)
		}
	}
	saved, err := UpsertClusterBackupPolicy(master, testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	return lab, master, member, saved.NextDispatchAt
}

func slotRuns(t *testing.T, s *Store) []protocol.BackupRun {
	t.Helper()
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		t.Fatal(err)
	}
	return runs
}

// With the master powered off, the member fires its own VM's slot from its replica, exactly once:
// a later tick, a lost schedule position and the master returning mid-slot run nothing again, and
// the master never fires another host's VM.
func TestMemberFiresItsOwnSlotWithMasterOffline(t *testing.T) {
	lab, master, member, slot := memberBackupJob(t)
	lab.powerOff("master-1")
	if _, err := ApplyBackupScheduleTick(member, slot.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	runs := slotRuns(t, member)
	occurrence := protocol.BackupOccurrenceID("sch-1", "vm-1", slot)
	if len(runs) != 1 || runs[0].OperationID != occurrence || runs[0].HostID != member.State.HostID || runs[0].Status != "pending" {
		t.Fatalf("member runs = %+v, want the slot reserved on the member", runs)
	}
	if entry, ok := member.State.Journal[occurrence]; !ok || entry.Command == nil || entry.Command.Kind != protocol.BackupKindBackupNow {
		t.Fatalf("the member did not queue its backup: %+v", entry)
	}
	if err := os.Remove(filepath.Join(member.dir, backupScheduleFile)); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{slot.Add(10 * time.Minute), slot.Add(15 * time.Minute)} {
		if _, err := ApplyBackupScheduleTick(member, at); err != nil {
			t.Fatal(err)
		}
	}
	lab.powerOn("master-1")
	if _, err := ApplyBackupScheduleTick(master, slot.Add(20*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if runs := slotRuns(t, member); len(runs) != 1 {
		t.Fatalf("the slot ran again on the member: %+v", runs)
	}
	if runs := slotRuns(t, master); len(runs) != 0 {
		t.Fatalf("the master fired another host's VM: %+v", runs)
	}
	// The member's next inventory reports the run, which the master's history keeps as the
	// member's run of the slot; neither host fires the slot again.
	reportMemberBackupRuns(t, master, member)
	if runs := slotRuns(t, master); len(runs) != 1 || runs[0].OperationID != occurrence || runs[0].Kind != protocol.BackupKindScheduled ||
		runs[0].HostID != member.State.HostID || runs[0].PolicyID != "pol-1" || runs[0].OccurrenceID != occurrence || runs[0].Manual {
		t.Fatalf("the master's history = %+v", runs)
	}
	pushReplicas(t, master)
	for _, host := range []*Store{master, member} {
		if _, err := ApplyBackupScheduleTick(host, slot.Add(25*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if runs := slotRuns(t, host); len(runs) != 1 {
			t.Fatalf("the slot ran again on %s: %+v", host.State.HostID, runs)
		}
	}
}

// A member captures only a VM its own records give it: never one its restriction names, and never
// while the VM is being moved, even though the VM is still defined there.
func TestMemberCapturesOnlyItsAdmittedVM(t *testing.T) {
	lab, master, member, slot := memberBackupJob(t)
	peer, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	peer.Restricted = &clusterRestrictedRecord{Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason, Since: time.Now().UTC(), Conflicts: []string{"vm-1"}}
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	lab.powerOff("master-1")
	if _, err := ApplyBackupScheduleTick(member, slot.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if runs := slotRuns(t, member); len(runs) != 0 {
		t.Fatalf("a restricted host captured a VM another host may hold: %+v", runs)
	}
	if _, err := ReservePolicyRunNow(member, "pol-1", "vm-1", "vm-run-now-1"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("run now on a restricted host = %v", err)
	}
	peer.Restricted = nil
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	lab.powerOn("master-1")
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs["vm-1"]
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: member.State.HostID, TargetHostID: master.State.HostID, Stage: clusterVMMigratePrepare}
	state.VMs["vm-1"] = record
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	if _, err := ReservePolicyRunNow(member, "pol-1", "vm-1", "vm-run-now-2"); !errors.Is(err, ErrBackupConflict) || !strings.Contains(err.Error(), "being moved") {
		t.Fatalf("run now of a VM being moved = %v", err)
	}
	if runs := slotRuns(t, member); len(runs) != 0 {
		t.Fatalf("runs = %+v", runs)
	}
}

// reportMemberBackupRuns delivers the member's unreported runs as its next inventory post does.
func reportMemberBackupRuns(t *testing.T, master, member *Store) {
	t.Helper()
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	recordHostBackupRuns(master, membership, member.State.HostID, unreportedBackupRuns(member, membership))
}

// A cluster update replicated to a member holds its slots; afterwards the latest held slot runs once.
func TestMemberHoldsSlotsDuringClusterUpdate(t *testing.T) {
	_, master, member, slot := memberBackupJob(t)
	setTestClusterUpdate(t, master, protocol.ClusterUpdateRunning)
	pushReplicas(t, master)
	if _, err := ApplyBackupScheduleTick(member, slot.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if runs := slotRuns(t, member); len(runs) != 0 {
		t.Fatalf("runs during the update = %+v", runs)
	}
	setTestClusterUpdate(t, master, protocol.ClusterUpdateFinalized)
	pushReplicas(t, master)
	for _, at := range []time.Time{slot.Add(40 * time.Minute), slot.Add(45 * time.Minute)} {
		if _, err := ApplyBackupScheduleTick(member, at); err != nil {
			t.Fatal(err)
		}
	}
	if runs := slotRuns(t, member); len(runs) != 1 || !runs[0].OccurrenceAt.Equal(slot) {
		t.Fatalf("the held slot did not run exactly once after the update: %+v", runs)
	}
}

// A one-VM run now is reserved and queued on the VM's own host from its replica, with no master
// receipt and the master powered off; any other host refuses it.
func TestPolicyRunNowOnTheVMHost(t *testing.T) {
	lab, master, member, _ := memberBackupJob(t)
	lab.powerOff("master-1")
	run, err := ReservePolicyRunNow(member, "pol-1", "vm-1", "vm-run-now-1")
	if err != nil || run.HostID != member.State.HostID || run.Kind != protocol.BackupKindPolicyRunNow || run.Status != "pending" {
		t.Fatalf("run now on the member = %+v, %v", run, err)
	}
	if entry, ok := member.State.Journal[run.OperationID]; !ok || entry.Command == nil || entry.Command.Kind != protocol.BackupKindBackupNow {
		t.Fatalf("the member did not queue its backup: %+v", entry)
	}
	if again, err := ReservePolicyRunNow(member, "pol-1", "vm-1", "vm-run-now-1"); err != nil || again.OperationID != run.OperationID {
		t.Fatalf("retry = %+v, %v", again, err)
	}
	if _, err := ReservePolicyRunNow(member, "pol-1", "vm-1", "vm-run-now-2"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("a second run of a busy VM = %v", err)
	}
	if _, err := ReservePolicyRunNow(master, "pol-1", "vm-1", "vm-run-now-3"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("run now on a host without the VM = %v", err)
	}
	lab.powerOn("master-1")
	reportMemberBackupRuns(t, master, member)
	if got, err := loadClusterBackupRun(master, run.OperationID); err != nil || got.Kind != protocol.BackupKindPolicyRunNow ||
		got.HostID != member.State.HostID || got.PolicyID != "pol-1" || got.OccurrenceID != "" {
		t.Fatalf("the master's history = %+v, %v", got, err)
	}
}

// A job delete that reaches the old master after a master change says so plainly instead of
// "backup state is unavailable on this host".
func TestOldMasterRefusesAJobDeletePlainly(t *testing.T) {
	_, master, _, _ := memberBackupJob(t)
	pushReplicas(t, master)
	if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("to-member", "master-change", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("master change to the member = %#v", result)
	}
	err := deleteClusterBackupPolicy(master, protocol.DeleteBackupPolicyRequest{PolicyID: "pol-1", Confirmation: "Nightly"})
	if !errors.Is(err, ErrBackupUnavailable) || err.Error() != "this host is not the cluster master; try again once the cluster master change finishes" {
		t.Fatalf("delete on the old master = %v", err)
	}
}

// A job delete that reaches the master after it handed its authority away, while its membership
// still names it, gets the same plain answer, not the hand-off's internal wording.
func TestHandedOffMasterRefusesAJobDeletePlainly(t *testing.T) {
	_, master, _, _ := memberBackupJob(t)
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(master)
	if err == nil {
		peer.Transfer = &clusterTransferRecord{Action: "master-change", Role: "source", TargetHostID: "member-1", Frozen: true, HandedOff: true}
		err = saveClusterPeer(master, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	err = deleteClusterBackupPolicy(master, protocol.DeleteBackupPolicyRequest{PolicyID: "pol-1", Confirmation: "Nightly"})
	if !errors.Is(err, ErrBackupUnavailable) || err.Error() != "this host is not the cluster master; try again once the cluster master change finishes" {
		t.Fatalf("delete on the handed-off master = %v", err)
	}
	// Its scheduler reads its own jobs until its membership changes, so it records no run of them.
	policies, err := loadClusterBackupPolicies(master)
	if err != nil {
		t.Fatal(err)
	}
	run, err := buildOccurrenceRun(policies.Policies["pol-1"], "vm-1", time.Now().UTC().Truncate(time.Minute), "missed", "missed", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := saveScheduledBackupRun(master, run); err == nil {
		t.Fatal("the handed-off master recorded a scheduled run of its own jobs")
	}
}

// A master that is demoted never runs a job it deleted while it was master. Its replica is the one
// it held before it became master and still lists that job, so it waits for the new master's and
// then runs the jobs that still exist.
func TestDemotedMasterRunsNoJobItDeleted(t *testing.T) {
	_, master, member, slot := memberBackupJob(t)
	kept := testPolicy()
	kept.ID, kept.ScheduleID, kept.Name = "pol-2", "sch-2", "Kept"
	if _, err := UpsertClusterBackupPolicy(master, kept); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	ctx := context.Background()
	if result := ExecuteClusterTransfer(ctx, master, transferCommand("to-member", "master-change", "member-1", "master-1")); result.Status != "succeeded" {
		t.Fatalf("master change to the member = %#v", result)
	}
	AdvanceClusterAuthorityTransfer(ctx, member, 20*time.Second)
	if err := deleteClusterBackupPolicy(member, protocol.DeleteBackupPolicyRequest{PolicyID: "pol-1", Confirmation: "Nightly"}); err != nil {
		t.Fatal(err)
	}
	if result := ExecuteClusterTransfer(ctx, member, transferCommand("back", "master-change", "master-1", "member-1")); result.Status != "succeeded" {
		t.Fatalf("master change back = %#v", result)
	}
	if _, err := ApplyBackupScheduleTick(member, slot.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	if _, err := ApplyBackupScheduleTick(member, slot.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if runs := slotRuns(t, member); len(runs) != 1 || runs[0].PolicyID != "pol-2" || !runs[0].OccurrenceAt.Equal(slot) {
		t.Fatalf("the demoted master's runs = %+v, want only the kept job's slot", runs)
	}
}

// A member whose replica is not verified cannot read its jobs: the scheduler waits and keeps its
// place in each job's schedule.
func TestMemberKeepsSchedulePositionsWithoutAVerifiedReplica(t *testing.T) {
	_, _, member, slot := memberBackupJob(t)
	if _, err := ApplyBackupScheduleTick(member, slot.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	before, err := loadBackupSchedulePositions(member)
	if err != nil || before["pol-1"].LastSlot.IsZero() {
		t.Fatalf("positions = %+v, %v", before, err)
	}
	record, err := loadClusterReplicaUnchecked(member)
	if err != nil || record == nil {
		t.Fatal(err)
	}
	record.Verified = false
	if err := saveClusterReplica(member, *record); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(member, slot.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if after, err := loadBackupSchedulePositions(member); err != nil || !maps.Equal(after, before) {
		t.Fatalf("positions without a verified replica = %+v, %v; want %+v", after, err, before)
	}
}
