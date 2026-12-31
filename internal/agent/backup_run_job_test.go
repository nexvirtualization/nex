// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// seedRunJob saves a two-VM job whose schedule has nothing due at now.
func seedRunJob(t *testing.T, now time.Time) *Store {
	t.Helper()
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
	policy.NextDispatchAt = now.Add(24 * time.Hour)
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	return s
}

func schedulePosition(t *testing.T, s *Store) BackupSchedulePosition {
	t.Helper()
	positions, err := loadBackupSchedulePositions(s)
	if err != nil {
		t.Fatal(err)
	}
	return positions["pol-1"]
}

func runJobCommand(id, policyID string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: protocol.BackupKindPolicyRunNow, BackupPolicy: &protocol.BackupPolicy{ID: policyID}}
}

func runsByStatus(t *testing.T, s *Store) map[string]int {
	t.Helper()
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, run := range runs {
		if run.Kind != protocol.BackupKindScheduled || run.PolicyID != "pol-1" || !run.Manual {
			t.Fatalf("job run is not a manual occurrence of the job: %+v", run)
		}
		out[run.Status]++
	}
	return out
}

func TestPolicyRunJobDispatchesEveryVMOnceAsManualOccurrence(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := seedRunJob(t, now)
	reserveAt := func(cmd protocol.Command, admitted time.Time) {
		t.Helper()
		if err := reserveBackupMetadataReceipt(s, cmd); err != nil {
			t.Fatal(err)
		}
		receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		receipt.ObservedAt = admitted
		if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
			t.Fatal(err)
		}
	}
	cmd := runJobCommand("run-job-1", "pol-1")
	reserveAt(cmd, now)
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
		t.Fatalf("run job: %+v", response)
	}
	policy, err := GetClusterBackupPolicy(s, "pol-1")
	if err != nil || policy.RunRequestedAt.IsZero() || policy.Revision != 1 {
		t.Fatalf("run request not kept on the policy without a revision change: %+v, %v", policy, err)
	}
	// A second request before the scheduler runs replaces the first.
	second := runJobCommand("run-job-2", "pol-1")
	reserveAt(second, now.Add(3*time.Second))
	if replaced := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &second}); replaced.Err != nil || replaced.Result.Status != "succeeded" ||
		!replaced.Result.ObservedAt.Equal(now.Add(3*time.Second)) {
		t.Fatalf("second request: %+v", replaced)
	}
	if _, err := ApplyBackupScheduleTick(s, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := runsByStatus(t, s); got["pending"] != 2 || len(got) != 1 {
		t.Fatalf("runs = %v, want both VMs pending once", got)
	}
	runs, _ := listClusterBackupRuns(s)
	if !runs[0].OccurrenceAt.Equal(now.Add(3 * time.Second)) {
		t.Fatalf("occurrence at %v, want the latest request time", runs[0].OccurrenceAt)
	}
	if !schedulePosition(t, s).LastSlot.IsZero() {
		t.Fatal("a run request fired a schedule slot")
	}

	// An interrupted request retried after the scheduler ran names the same occurrences.
	for _, original := range []protocol.Command{cmd, second} {
		receipt, err := loadClusterBackupMetadataReceipt(s, original.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		receipt.Status = "pending"
		if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
			t.Fatal(err)
		}
		if retry := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &original}); retry.Err != nil || retry.Result.Status != "succeeded" {
			t.Fatalf("retry: %+v", retry)
		}
	}
	if _, err := ApplyBackupScheduleTick(s, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := runsByStatus(t, s); got["pending"] != 2 || len(got) != 1 {
		t.Fatalf("retry ran the job again: %v", got)
	}

	// A later run while the first is still running skips each busy VM, as a schedule would.
	// (Requests within the same second name the same occurrence, so this one is a minute on.)
	if _, err := RequestClusterBackupPolicyRun(s, "pol-1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(s, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := runsByStatus(t, s); got["pending"] != 2 || got["skipped_overlap"] != 2 {
		t.Fatalf("runs = %v, want the busy VMs skipped", got)
	}
}

// Distinguish an unfinished VM change from a busy repository so the operator knows what to check.
func TestSkippedBackupNamesTheVMsUnfinishedChange(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s := seedRunJob(t, now)
	vms, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	held := vms.VMs["vm-2"]
	held.PendingUpdate = &clusterVMPendingUpdate{OperationID: "disk-move", Next: held.Spec}
	vms.VMs["vm-2"] = held
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	if _, err := RequestClusterBackupPolicyRun(s, "pol-1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(s, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 2 {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	for _, run := range runs {
		want, reason := "pending", ""
		if run.VMID == "vm-2" {
			want, reason = "skipped_overlap", "an earlier change to this VM has not finished; see its task in Activity"
		}
		if run.Status != want || run.Error != reason {
			t.Fatalf("run of %s = %s %q, want %s %q", run.VMID, run.Status, run.Error, want, reason)
		}
	}
}

// Pausing or disabling a job stops only its schedule: a waiting run survives the pause, the
// scheduler runs it, and the due scheduled occurrence still does not dispatch.
func TestPolicyRunJobRunsPausedAndDisabledJobs(t *testing.T) {
	now := time.Now().UTC()
	s := seedRunJob(t, now)
	cmd := runJobCommand("run-paused", "pol-1")
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "succeeded" {
		t.Fatalf("run job: %+v", response)
	}
	if _, err := SetClusterBackupPolicyPaused(s, "pol-1", true); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterBackupPolicies(s)
	if err != nil {
		t.Fatal(err)
	}
	policy := state.Policies["pol-1"]
	if policy.RunRequestedAt.IsZero() {
		t.Fatalf("pausing dropped the waiting run: %+v", policy)
	}
	// A schedule slot is due, but the job is paused.
	policy.NextDispatchAt = now.Add(-24 * time.Hour)
	state.Policies["pol-1"] = policy
	if err := saveClusterBackupPolicies(s, state); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(s, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := runsByStatus(t, s); got["pending"] != 2 || len(got) != 1 {
		t.Fatalf("runs = %v, want only the requested run of both VMs", got)
	}
	if !schedulePosition(t, s).LastSlot.IsZero() {
		t.Fatal("a paused job's schedule fired")
	}

	// A disabled job runs on request too; its busy VMs are skipped as overlap.
	state, _ = loadClusterBackupPolicies(s)
	policy = state.Policies["pol-1"]
	policy.Paused, policy.Enabled = false, false
	state.Policies["pol-1"] = policy
	if err := saveClusterBackupPolicies(s, state); err != nil {
		t.Fatal(err)
	}
	if _, err := RequestClusterBackupPolicyRun(s, "pol-1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(s, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := runsByStatus(t, s); got["pending"] != 2 || got["skipped_overlap"] != 2 {
		t.Fatalf("runs = %v, want the disabled job's request recorded", got)
	}
}

func TestPolicyRunJobRefusesUnknownJob(t *testing.T) {
	now := time.Now().UTC()
	s := seedRunJob(t, now)
	missing := runJobCommand("run-missing", "pol-none")
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &missing}); !errors.Is(response.Err, ErrBackupPolicyNotFound) {
		t.Fatalf("unknown job: %+v", response)
	}
	if receipt, err := loadClusterBackupMetadataReceipt(s, missing.OperationID); err != nil || receipt.Status != "failed" {
		t.Fatalf("unknown job receipt = %+v, %v", receipt, err)
	}
	if _, err := ApplyBackupScheduleTick(s, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if runs, _ := listClusterBackupRuns(s); len(runs) != 0 {
		t.Fatalf("refused requests ran: %+v", runs)
	}
}

// The schedule's own occurrences are not manual, and a settlement that does not repeat the
// marker keeps it on the run.
func TestPolicyRunJobManualMarker(t *testing.T) {
	now := time.Now().UTC()
	s := seedRunJob(t, now)
	if _, err := RequestClusterBackupPolicyRun(s, "pol-1", now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	state, _ := loadClusterBackupPolicies(s)
	policy := state.Policies["pol-1"]
	policy.NextDispatchAt = now.Add(-24 * time.Hour) // one schedule slot is due
	state.Policies["pol-1"] = policy
	if err := saveClusterBackupPolicies(s, state); err != nil {
		t.Fatal(err)
	}
	// One tick runs the due schedule slot and the request: the slot's runs start first, so the
	// request's runs of the same VMs are skipped as overlap, and only those are manual.
	if _, err := ApplyBackupScheduleTick(s, now); err != nil {
		t.Fatal(err)
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 4 {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	for _, run := range runs {
		if run.Manual != (run.Status == "skipped_overlap") {
			t.Fatalf("manual marker on the wrong run: %+v", run)
		}
	}
	for _, run := range runs {
		if raw, _ := json.Marshal(run); run.Manual != strings.Contains(string(raw), `"manual"`) {
			t.Fatalf("an older Controller reads manual only on a manual run: %s", raw)
		}
	}

	// A manual run that settles keeps its marker though the report omits it.
	if _, err := RequestClusterBackupPolicyRun(s, "pol-1", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		if run.Status == "pending" {
			run.Status, run.Stage, run.Error = "failed", "failed", "test failure"
			if err := SettleClusterBackupRun(s, run, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := ApplyBackupScheduleTick(s, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	runs, _ = listClusterBackupRuns(s)
	for _, run := range runs {
		if !run.OccurrenceAt.Equal(now.Add(time.Hour).Truncate(time.Second)) || run.Status != "pending" {
			continue
		}
		run.Manual = false
		run.Status, run.Stage, run.Error = "failed", "failed", "test failure"
		if err := SettleClusterBackupRun(s, run, nil); err != nil {
			t.Fatal(err)
		}
		if settled, err := loadClusterBackupRun(s, run.OperationID); err != nil || !settled.Manual || settled.Status != "failed" {
			t.Fatalf("settlement lost the manual marker: %+v, %v", settled, err)
		}
		return
	}
	t.Fatalf("the second requested run did not start: %+v", runs)
}

// An edit replaces the policy but keeps a run that is waiting; it cannot add one.
func TestPolicyUpsertKeepsWaitingRunAndCannotRequestOne(t *testing.T) {
	now := time.Now().UTC()
	s := seedRunJob(t, now)
	if _, err := RequestClusterBackupPolicyRun(s, "pol-1", now); err != nil {
		t.Fatal(err)
	}
	policy, _ := GetClusterBackupPolicy(s, "pol-1")
	edit := policy
	edit.Name, edit.RunRequestedAt, edit.ExpectedRevision = "Renamed", time.Time{}, &policy.Revision
	saved, err := UpsertClusterBackupPolicy(s, edit)
	if err != nil || !saved.RunRequestedAt.Equal(policy.RunRequestedAt) {
		t.Fatalf("edit dropped the waiting run: %+v, %v", saved, err)
	}
	fresh := testPolicy()
	fresh.ID, fresh.ScheduleID, fresh.RunRequestedAt = "pol-2", "sch-2", now
	if created, err := UpsertClusterBackupPolicy(s, fresh); err != nil || !created.RunRequestedAt.IsZero() {
		t.Fatalf("an upsert requested a run: %+v, %v", created, err)
	}
}

// Each host runs every new whole-job request once for its own VMs: a member that is away never
// holds back a later request, and a retried earlier request never moves the latest one back.
func TestRunJobRequestNeverWaitsForAnotherHost(t *testing.T) {
	lab, master, member, slot := memberBackupJob(t)
	// Requests and ticks stay hours before the job's own daily slot, so the slot never fires as well.
	at := slot.Add(-12 * time.Hour)
	if _, err := RequestClusterBackupPolicyRun(master, "pol-1", at); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	if _, err := ApplyBackupScheduleTick(member, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	first := protocol.BackupOccurrenceID("sch-1", "vm-1", at)
	if runs := slotRuns(t, member); len(runs) != 1 || !runs[0].Manual || runs[0].OperationID != first {
		t.Fatalf("member runs = %+v, want the requested occurrence", runs)
	}
	// The member goes away without reporting; a later request is still taken.
	lab.powerOff("member-1")
	next := at.Add(time.Hour)
	if policy, err := RequestClusterBackupPolicyRun(master, "pol-1", next); err != nil || !policy.RunRequestedAt.Equal(next) {
		t.Fatalf("a request while a member is away = %+v, %v", policy, err)
	}
	if policy, err := RequestClusterBackupPolicyRun(master, "pol-1", at); err != nil || !policy.RunRequestedAt.Equal(next) {
		t.Fatalf("a retried earlier request moved the latest back: %+v, %v", policy, err)
	}
	lab.powerOn("member-1")
	pushReplicas(t, master)
	for _, tick := range []time.Time{next.Add(time.Minute), next.Add(2 * time.Minute)} {
		if _, err := ApplyBackupScheduleTick(member, tick); err != nil {
			t.Fatal(err)
		}
	}
	if runs := slotRuns(t, member); len(runs) != 2 || runs[0].OperationID != protocol.BackupOccurrenceID("sch-1", "vm-1", next) {
		t.Fatalf("member runs = %+v, want the later request run once", runs)
	}
}
