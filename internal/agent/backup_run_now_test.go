// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A repository that refuses writes must not hold a published backup's
// settlement; Core then completes the journal it missed without a Controller.
func TestPolicyRunNowSettlesDespiteWriteDenialAndRecoversJournal(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	vm := *clusterVMTestSpec("vm-1", s.State.HostID)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {
		ClusterID: s.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm,
	}}}); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	policy.Paused = true
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "retention-retry", Kind: protocol.BackupKindPolicyRunNow,
		BackupPolicy: &protocol.BackupPolicy{ID: policy.ID}, VM: &protocol.VMCreateSpec{ID: vm.ID}}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("run-now reservation: %+v", response)
	}
	if err := completeBackupMetadataRequest(s, cmd.OperationID, cmd, response, nil); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	seedPublishedPointAt(t, mount, run.PointPath, "repo-1", s.State.ClusterID, vm.ID)
	manifest, digest, err := vmhost.ReadBackupManifest(filepath.Join(mount, filepath.FromSlash(run.PointPath)))
	if err != nil {
		t.Fatal(err)
	}
	run.Status, run.Stage = "succeeded", "published"
	point := protocol.BackupRecoveryPoint{ID: run.RecoveryPointID, RepositoryID: run.RepositoryID,
		ClusterID: run.ClusterID, Path: run.PointPath, SourceVMID: run.VMID, CapturedAt: manifest.CapturedAt,
		Consistency: manifest.Consistency, ManifestSHA256: digest}
	previousWrite := verifyBackupRepository
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error { return errors.New("repository refuses writes") }
	t.Cleanup(func() { verifyBackupRepository = previousWrite })
	if err := SettleClusterBackupRun(s, run, &point); err != nil {
		t.Fatal("write denial blocked settlement:", err)
	}
	canceled, cancelSettlement := context.WithCancel(context.Background())
	cancelSettlement()
	if err := settleClusterBackupRun(canceled, s, run, &point); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled retry entered settlement: %v", err)
	}
	if err := completeBackgroundManagedCommand(s, managedCompletion{result: protocol.Result{
		OperationID: cmd.OperationID, Status: "needs_attention", ObservedAt: time.Now().UTC(),
	}, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	if replay := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd}); replay.Err != nil || replay.Result == nil || replay.Result.Status != "succeeded" {
		t.Fatalf("settled run-now replay: %+v", replay)
	}
	verifyBackupRepository = previousWrite
	entry := s.State.Journal[cmd.OperationID]
	if !publishedLocalBackupNeedsReconcile(s, entry) {
		t.Fatal("published policy run was not selected for Core-owned retry")
	}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	runUntil := func(operationID string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		done := make(chan error, 1)
		go func() {
			done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 20 * time.Millisecond})
		}()
		for {
			raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
			var observed State
			if err == nil && json.Unmarshal(raw, &observed) == nil && observed.Journal[operationID].Status == "succeeded" {
				break
			}
			select {
			case err := <-done:
				t.Fatalf("Core Run stopped before journal recovery: %v", err)
			case <-time.After(20 * time.Millisecond):
			case <-ctx.Done():
				<-done
				t.Fatalf("Core Run did not recover the published backup journal: %+v", s.State.Journal[operationID])
			}
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Core Run stopped with error: %v", err)
		}
	}
	runUntil(cmd.OperationID)
	replay := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "succeeded" {
		t.Fatalf("settled policy run did not survive exact replay: %+v", replay)
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.Status != "succeeded" {
		t.Fatalf("retained run: %+v, %v", run, err)
	}
	if points, err := listedTestPoints(s); err != nil || len(points) != 1 || points[0].ID != runPoint(t, s, cmd.OperationID) {
		t.Fatalf("catalog changed on exact retry: %+v, %v", points, err)
	}
	entry = s.State.Journal[cmd.OperationID]
	entry.Status = "needs_attention" // Crash after the durable run, before journal completion.
	s.State.Journal[cmd.OperationID] = entry
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if !publishedLocalBackupNeedsReconcile(s, entry) {
		t.Fatal("succeeded run with unfinished journal was not selected")
	}
	runUntil(cmd.OperationID)

	scheduled := protocol.BackupRun{OperationID: "scheduled-retention-retry", Kind: protocol.BackupKindScheduled,
		ClusterID: s.State.ClusterID, VMID: vm.ID, RepositoryID: policy.RepositoryID, PolicyID: policy.ID,
		ScheduleID: policy.ScheduleID, Retention: &policy.Retention, CaptureMode: policy.CaptureMode,
		Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	scheduled, scheduledCmd, err := prepareScheduledBackupRun(s, scheduled, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReserveClusterBackupRun(s, scheduled); err != nil {
		t.Fatal(err)
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{scheduledCmd}}); err != nil {
		t.Fatal(err)
	}
	seedPublishedPointAt(t, mount, scheduled.PointPath, "repo-1", s.State.ClusterID, vm.ID)
	manifest, digest, err = vmhost.ReadBackupManifest(filepath.Join(mount, filepath.FromSlash(scheduled.PointPath)))
	if err != nil {
		t.Fatal(err)
	}
	scheduled.Status, scheduled.Stage = "succeeded", "published"
	point = protocol.BackupRecoveryPoint{ID: scheduled.RecoveryPointID, RepositoryID: scheduled.RepositoryID,
		ClusterID: scheduled.ClusterID, Path: scheduled.PointPath, SourceVMID: scheduled.VMID, CapturedAt: manifest.CapturedAt,
		Consistency: manifest.Consistency, ManifestSHA256: digest}
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error { return errors.New("repository refuses writes") }
	if err := SettleClusterBackupRun(s, scheduled, &point); err != nil {
		t.Fatal("scheduled write denial blocked settlement:", err)
	}
	if err := completeBackgroundManagedCommand(s, managedCompletion{result: protocol.Result{
		OperationID: scheduled.OperationID, Status: "needs_attention", ObservedAt: time.Now().UTC(),
	}, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	verifyBackupRepository = previousWrite
	if !publishedLocalBackupNeedsReconcile(s, s.State.Journal[scheduled.OperationID]) {
		t.Fatal("scheduled published run was not selected")
	}
	runUntil(scheduled.OperationID)
	if run, err := loadClusterBackupRun(s, scheduled.OperationID); err != nil || run.Status != "succeeded" || run.Kind != protocol.BackupKindScheduled {
		t.Fatalf("scheduled run changed identity or remained unsettled: %+v, %v", run, err)
	}
}

func TestPolicyRunNowAcknowledgesReservedRun(t *testing.T) {
	s := seedBackupMaster(t)
	if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: t.TempDir(),
	}); err != nil {
		t.Fatal(err)
	}
	vm := *clusterVMTestSpec("vm-1", s.State.HostID)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {
		ClusterID: s.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm,
	}}}); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "run-now-ack", Kind: protocol.BackupKindPolicyRunNow,
		BackupPolicy: &protocol.BackupPolicy{ID: policy.ID}, VM: &protocol.VMCreateSpec{ID: vm.ID}}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if response.Err != nil || response.Result == nil || response.Result.Status != "pending" || response.Result.ObservedAt.IsZero() {
		t.Fatalf("reserved run was not acknowledged: %+v", response)
	}
	if _, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID); err == nil {
		t.Fatal("one VM's run-now left a receipt on the master")
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	run.Status, run.Stage = "succeeded", "published"
	point := protocol.BackupRecoveryPoint{ID: run.RecoveryPointID, RepositoryID: run.RepositoryID, Path: run.PointPath,
		ClusterID: run.ClusterID, SourceVMID: run.VMID, CapturedAt: time.Now().UTC(),
		Consistency: protocol.BackupCaptureStopped, ManifestSHA256: strings.Repeat("a", 64)}
	if err := SettleClusterBackupRun(s, run, &point); err != nil {
		t.Fatal(err)
	}
	replay := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "succeeded" {
		t.Fatalf("exact replay did not report the terminal run: %+v", replay)
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 1 {
		t.Fatalf("exact replay duplicated run: %+v, %v", runs, err)
	}
}

func TestControllerPolicyRunNowReusesJournalIdentity(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	vm := *clusterVMTestSpec("vm-1", s.State.HostID)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {
		ClusterID: s.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm,
	}}}); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "controller-run-now", Kind: protocol.BackupKindPolicyRunNow,
		BackupPolicy: &protocol.BackupPolicy{ID: policy.ID, ClusterID: s.State.ClusterID}, VM: &protocol.VMCreateSpec{ID: vm.ID}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("Controller run-now reservation: %+v", response)
	}
	if err := completeBackupMetadataRequest(s, cmd.OperationID, cmd, response, nil); err != nil {
		t.Fatalf("pending reservation stopped the Core Run loop: %v", err)
	}
	entry := s.State.Journal[cmd.OperationID]
	if entry.Command == nil || entry.Command.Kind != protocol.BackupKindBackupNow || entry.Status != "pending" {
		t.Fatalf("Controller operation did not become executable backup: %+v", entry)
	}
	if nextManagedCommand(s.State.Journal, "", nil) != cmd.OperationID ||
		dispatchCommand(entry).Kind != protocol.BackupKindBackupNow {
		t.Fatal("reserved Controller backup is not dispatchable")
	}
	outcomes := policyRunNowOutcomes(s, commandOutcomes(s.State.Journal, nil))
	if len(outcomes) != 1 || outcomes[0].Kind != protocol.BackupKindPolicyRunNow || outcomes[0].ID != vm.ID {
		t.Fatalf("Controller outcome lost request kind: %+v", outcomes)
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatalf("exact Controller replay rejected: %v", err)
	}
	changed := cmd
	changed.VM = &protocol.VMCreateSpec{ID: "other-vm"}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{changed}}); err == nil {
		t.Fatal("changed Controller replay reused operation ID")
	}
	// A restart after reservation but before journal transition retries the same run.
	entry.Command = &cmd
	s.State.Journal[cmd.OperationID] = entry
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	replay := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "pending" ||
		s.State.Journal[cmd.OperationID].Command.Kind != protocol.BackupKindBackupNow {
		t.Fatalf("reserved run was not resumed: %+v", replay)
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 1 {
		t.Fatalf("Controller reservation count: %+v, %v", runs, err)
	}
	run := runs[0]
	run.Status, run.Stage, run.Error = "failed", "failed", "simulated backup failure"
	if err := SettleClusterBackupRun(s, run, nil); err != nil {
		t.Fatal(err)
	}
	entry = s.State.Journal[cmd.OperationID]
	entry.Status, entry.Error, entry.ObservedAt = run.Status, run.Error, time.Now().UTC()
	s.State.Journal[cmd.OperationID] = entry
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatalf("terminal Controller command replay rejected: %v", err)
	}
	replay = acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "failed" || replay.Result.Error != run.Error {
		t.Fatalf("terminal exact replay: %+v", replay)
	}
}

func TestControllerPolicyRunNowRunLoopDispatchesAfterReservation(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	vm := *clusterVMTestSpec("vm-1", s.State.HostID)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {
		ClusterID: s.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm,
	}}}); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "run-loop-policy", Kind: protocol.BackupKindPolicyRunNow,
		BackupPolicy: &protocol.BackupPolicy{ID: policy.ID}, VM: &protocol.VMCreateSpec{ID: vm.ID}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 20 * time.Millisecond})
	}()
	for {
		run, err := loadClusterBackupRun(s, cmd.OperationID)
		if err == nil && run.Status == "failed" {
			// Only the backup worker's execution reads the local VM definition, which this host lacks.
			if run.Error != "source VM definition is unavailable" || run.HostID != s.State.HostID {
				t.Fatalf("reserved run failed before local execution: %+v", run)
			}
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Core Run stopped before backup settlement: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("Core Run did not dispatch the reserved backup")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Core Run stopped with error: %v", err)
	}
}

func TestBackupTaskOutcomeTargets(t *testing.T) {
	journal := map[string]JournalEntry{
		"app": {Status: "pending", Command: &protocol.Command{
			Kind: protocol.BackupKindAppBackupNow, AppBackup: &protocol.AppBackupNowRequest{AppID: "feeds"},
		}},
		"job": {Status: "pending", Command: &protocol.Command{
			Kind: protocol.BackupKindPolicyRunNow, BackupPolicy: &protocol.BackupPolicy{ID: "nightly"},
		}},
		"vm": {Status: "pending", Command: &protocol.Command{
			Kind: protocol.BackupKindPolicyRunNow, BackupPolicy: &protocol.BackupPolicy{ID: "nightly"}, VM: &protocol.VMCreateSpec{ID: "guest"},
		}},
		// A job's slot captures as backup-now and names its job; a manual Back up now names none.
		"bso-1": {Status: "pending", Command: &protocol.Command{
			Kind: protocol.BackupKindBackupNow, Backup: &protocol.BackupNowRequest{RepositoryID: "repo", PolicyID: "nightly"}, VM: &protocol.VMCreateSpec{ID: "guest"},
		}},
		"manual": {Status: "pending", Command: &protocol.Command{
			Kind: protocol.BackupKindBackupNow, Backup: &protocol.BackupNowRequest{RepositoryID: "repo"}, VM: &protocol.VMCreateSpec{ID: "guest"},
		}},
	}
	outcomes := commandOutcomes(journal, nil)
	if len(outcomes) != 5 || outcomes[0].ID != "feeds" || outcomes[1].ID != "guest" || outcomes[1].Action != "nightly" ||
		outcomes[2].ID != "nightly" || outcomes[2].Action != "job" || outcomes[3].ID != "guest" || outcomes[3].Action != "" ||
		outcomes[4].ID != "guest" || outcomes[4].Action != "vm" {
		t.Fatalf("backup task outcomes: %+v", outcomes)
	}
}

// A pending Controller-dispatched backup reports why it is waiting as a queued outcome, and the
// reason clears when the member answers normally. A member-side peer entry never reports one:
// the master's own entry carries the reason.
func TestPendingPeerBackupReportsBlockerReason(t *testing.T) {
	s := &Store{dir: t.TempDir(), State: State{Journal: map[string]JournalEntry{"run-1": {
		Status: "pending", RequestedAt: time.Now(),
		Command: &protocol.Command{OperationID: "run-1", Kind: protocol.BackupKindBackupNow, VM: &protocol.VMCreateSpec{ID: "vm-1"}},
	}}}}
	if got := commandOutcomes(s.State.Journal, nil); len(got) != 1 || got[0].Status != "queued" || got[0].Error != "" {
		t.Fatalf("no reason yet: %+v", got)
	}
	noteBlocker(s, "run-1", peerBackupUnreachable)
	got := commandOutcomes(s.State.Journal, nil)
	if len(got) != 1 || got[0].Status != "queued" || got[0].Error != peerBackupUnreachable {
		t.Fatalf("reason not reported: %+v", got)
	}
	noteBlocker(s, "run-1", "")
	if got := commandOutcomes(s.State.Journal, nil); len(got) != 1 || got[0].Error != "" {
		t.Fatalf("reason not cleared: %+v", got)
	}
	entry := s.State.Journal["run-1"]
	entry.Status = "succeeded"
	s.State.Journal["run-1"] = entry
	noteBlocker(s, "run-1", "late")
	if s.State.Journal["run-1"].Error != "" {
		t.Fatal("settled entry was changed")
	}
}

func backupEntry(id, vm string, order int) JournalEntry {
	return JournalEntry{Status: "pending", Order: uint64(order), RequestedAt: time.Now(),
		Command: &protocol.Command{OperationID: id, Kind: protocol.BackupKindBackupNow, VM: &protocol.VMCreateSpec{ID: vm}}}
}

// A queued backup blocked by another run says so, and the reason clears once it is picked.
func TestQueuedBackupReportsWhyItIsBlocked(t *testing.T) {
	first, second := backupEntry("run-1", "vm-1", 1), backupEntry("run-2", "vm-1", 2)
	s := &Store{dir: t.TempDir(), State: State{Journal: map[string]JournalEntry{"run-1": first, "run-2": second}}}
	noteQueuedBackupBlockers(s, "run-1", "", nil)
	if got := s.State.Journal["run-2"].Error; got == "" {
		t.Fatal("blocked backup has no reason")
	}
	if got := s.State.Journal["run-1"].Error; got != "" {
		t.Fatalf("picked backup shows a reason: %q", got)
	}
	noteQueuedBackupBlockers(s, "run-2", "", nil)
	if got := s.State.Journal["run-2"].Error; got != "" {
		t.Fatalf("reason not cleared once picked: %q", got)
	}
	other := backupEntry("run-3", "vm-9", 3)
	s.State.Journal["run-3"] = other
	noteQueuedBackupBlockers(s, "", "run-2", map[string]bool{"run-3": true})
	if got := s.State.Journal["run-3"].Error; got == "" {
		t.Fatal("backup waiting for its turn has no reason")
	}
}

// A direct dispatch to an unreachable member records the reason on the pending run.
func TestDirectPeerBackupRecordsUnreachableMember(t *testing.T) {
	s := &Store{dir: t.TempDir(), State: State{Journal: map[string]JournalEntry{"run-1": backupEntry("run-1", "vm-1", 1)}}}
	next := peerBackoff{}
	notePeerBackupAnswer(s, next, peerBackupCompletion{run: protocol.BackupRun{OperationID: "run-1"}, err: errors.New("dial tcp: refused")})
	if got := s.State.Journal["run-1"].Error; got != peerBackupUnreachable {
		t.Fatalf("reason = %q", got)
	}
}

// The deadline explanation survives a later unresolved observation but not a real outcome.
func TestDeadlineReasonSurvivesUnresolvedObservation(t *testing.T) {
	entry := backupEntry("run-1", "vm-1", 1)
	entry.Status, entry.Error = "needs_attention", stalledRunReason()
	s := &Store{dir: t.TempDir(), State: State{Journal: map[string]JournalEntry{"run-1": entry}}}
	observe := func(status, msg string) JournalEntry {
		done := managedCompletion{background: true, result: protocol.Result{OperationID: "run-1", Status: status, Error: msg, ObservedAt: time.Now()}}
		if err := completeBackgroundManagedCommand(s, done, nil); err != nil {
			t.Fatal(err)
		}
		return s.State.Journal["run-1"]
	}
	if e := observe("needs_attention", "published recovery point is absent"); e.Error != stalledRunReason() {
		t.Fatalf("deadline reason replaced: %q", e.Error)
	}
	if e := observe("failed", "real failure"); e.Status != "failed" || e.Error != "real failure" {
		t.Fatalf("outcome hidden: %+v", e)
	}
}

// An observation that decides nothing never rewrites a run that already needs attention.
func TestPeerObservationUnsettled(t *testing.T) {
	reply := func(status string) clusterBackupPeerResponse {
		return clusterBackupPeerResponse{Result: protocol.Result{Status: status}}
	}
	cases := []struct {
		name string
		peer peerBackupCompletion
		want bool
	}{
		{"transport error", peerBackupCompletion{err: errors.New("dial tcp: refused")}, true},
		{"permanent refusal", peerBackupCompletion{err: permanentPeerBackupError{errors.New("refused")}}, true},
		{"member still running", peerBackupCompletion{reply: reply("pending")}, true},
		{"member needs attention", peerBackupCompletion{reply: reply("needs_attention")}, true},
		{"member succeeded", peerBackupCompletion{reply: reply("succeeded")}, false},
		{"member failed", peerBackupCompletion{reply: reply("failed")}, false},
		{"success with a late error", peerBackupCompletion{reply: reply("succeeded"), err: errors.New("settling")}, false},
	}
	for _, tc := range cases {
		if got := peerObservationUnsettled(tc.peer); got != tc.want {
			t.Errorf("%s: unsettled = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A member-side peer entry never reports a queued outcome, even with a blocker reason.
func TestMemberPeerBackupEntryReportsNoPhantomOutcome(t *testing.T) {
	entry := backupEntry("run-b", "vm-1", 1)
	entry.PeerDispatched, entry.Error = true, "waiting for another backup or snapshot to finish"
	if got := commandOutcomes(map[string]JournalEntry{"run-b": entry}, nil); len(got) != 0 {
		t.Fatalf("member reported a phantom outcome: %+v", got)
	}
}

// Several blockers change in one pass.
func TestBlockersBatch(t *testing.T) {
	journal := map[string]JournalEntry{}
	for i, id := range []string{"a", "b", "c"} {
		journal[id] = backupEntry(id, "vm-1", i+1)
	}
	s := &Store{dir: t.TempDir(), State: State{Journal: journal}}
	noteQueuedBackupBlockers(s, "a", "", nil)
	for _, id := range []string{"b", "c"} {
		if s.State.Journal[id].Error == "" {
			t.Fatalf("%s has no blocker", id)
		}
	}
	if _, err := os.Stat(s.dir + "/state.json"); err != nil {
		t.Fatalf("blockers were not persisted: %v", err)
	}
}

// A stalled local backup still owns its worker: snapshots of that VM wait, other VMs do not.
func TestSnapshotsWaitForLiveBackupWorkerOfSameVM(t *testing.T) {
	snapshot := func(id, vm string, order uint64) JournalEntry {
		return JournalEntry{Status: "pending", Order: order, Command: &protocol.Command{OperationID: id, Kind: "snapshot-create", VM: &protocol.VMCreateSpec{ID: vm}}}
	}
	backup := backupEntry("backup-1", "vm-1", 1)
	backup.Status = "needs_attention"
	journal := map[string]JournalEntry{"backup-1": backup, "snap-same": snapshot("snap-same", "vm-1", 2), "snap-other": snapshot("snap-other", "vm-2", 3)}
	live := map[string]bool{"backup-1": true}
	blocked := commandsOfLiveBackupVMs(journal, live)
	if !blocked["snap-same"] || blocked["snap-other"] || blocked["backup-1"] {
		t.Fatalf("blocked = %v", blocked)
	}
	if next := nextManagedCommand(journal, "", nil, live, blocked); next != "snap-other" {
		t.Fatalf("next = %q", next)
	}
	if blocked := commandsOfLiveBackupVMs(journal, nil); len(blocked) != 0 {
		t.Fatalf("no live worker still blocked: %v", blocked)
	}
}

// A needs-attention journal entry of a member that cannot settle it does not pin a transfer.
func TestUnobservableMemberJournalEntryDoesNotBlockTransfer(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	run := boundsRun(master, "on-member-1", "member-1", "needs_attention")
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	cmd := appBackupCommand(run)
	master.State.Journal = map[string]JournalEntry{run.OperationID: {Command: &cmd, Status: "needs_attention"}}
	if err := unsettledBackupTransferRefusal(master, "eject", "member-2"); err == nil {
		t.Fatal("an unresolved run on a ready member must still block")
	}
	if err := unsettledBackupTransferRefusal(master, "eject", "member-1"); err != nil {
		t.Fatalf("journal entry of the ejected member blocked the eject: %v", err)
	}
}

// An aged receipt is only settled when the change is not refused for another reason.
func TestTransferRefusalLeavesAgedReceiptsAloneWhenRefusing(t *testing.T) {
	s := seedBackupMaster(t)
	digest := strings.Repeat("a", 64)
	old := protocol.BackupMetadataReceipt{OperationID: "old-op", Kind: "backup-repository-register", IntentSHA256: digest, Status: "pending", ObservedAt: time.Now().Add(-2 * peerBackupRunLimit)}
	fresh := protocol.BackupMetadataReceipt{OperationID: "fresh-op", Kind: "backup-repository-register", IntentSHA256: digest, Status: "pending", ObservedAt: time.Now()}
	for _, receipt := range []protocol.BackupMetadataReceipt{old, fresh} {
		if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
			t.Fatal(err)
		}
	}
	if err := unsettledBackupTransferRefusal(s, "promote", ""); err == nil {
		t.Fatal("a fresh pending receipt must refuse")
	}
	if got, err := loadClusterBackupMetadataReceipt(s, "old-op"); err != nil || got.Status != "pending" {
		t.Fatalf("refused change still settled the aged receipt: %+v, %v", got, err)
	}
}

// A busy repository is a retryable answer to a member backup request, not a permanent refusal.
func TestMemberBackupRequestOnBusyRepositoryIsRetryable(t *testing.T) {
	s := seedBackupMaster(t)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID}
	clusterBackupAuthorityMu.Lock()
	mutation, err := reserveBackupRepositoryMutation(s, repo.ID)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	defer mutation.release()
	cmd := protocol.Command{OperationID: "busy-backup", Kind: protocol.BackupKindBackupNow,
		Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID}}
	response := acceptBackupRequest(t.Context(), s, BackupRequest{Command: &cmd, PeerRepository: &repo})
	if !errors.Is(response.Err, ErrBackupUnavailable) || errors.Is(response.Err, ErrBackupConflict) {
		t.Fatalf("busy repository answered %v, want a retryable unavailable", response.Err)
	}
}

func setTestClusterUpdate(t *testing.T, s *Store, state string) {
	t.Helper()
	now := time.Now().UTC()
	rollout := &protocol.ClusterUpdateRollout{ID: "ru-1", ClusterID: s.State.ClusterID, Sequence: 2, RunningVMs: "refuse",
		State: state, Phase: "hosts", CreatedAt: now, UpdatedAt: now}
	if err := saveClusterUpdate(s, rollout); err != nil {
		t.Fatal(err)
	}
}

func TestBackupDispatchHeldDuringClusterUpdate(t *testing.T) {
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
	setTestClusterUpdate(t, s, protocol.ClusterUpdateRunning)
	if !clusterUpdateInProgress(s) {
		t.Fatal("a running rollout is not reported as in progress")
	}
	// The 02:00 slot falls due during the update and is held, not recorded missed or skipped.
	if _, err := ApplyBackupScheduleTick(s, time.Date(2026, 9, 27, 2, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if runs, err := listClusterBackupRuns(s); err != nil || len(runs) != 0 {
		t.Fatalf("runs during the update = %+v, %v", runs, err)
	}
	setTestClusterUpdate(t, s, protocol.ClusterUpdateFinalized)
	for _, at := range []time.Time{time.Date(2026, 9, 27, 2, 40, 0, 0, time.UTC), time.Date(2026, 9, 27, 2, 45, 0, 0, time.UTC)} {
		if _, err := ApplyBackupScheduleTick(s, at); err != nil {
			t.Fatal(err)
		}
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 1 || runs[0].Status != "pending" || !runs[0].OccurrenceAt.Equal(time.Date(2026, 9, 27, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("the held slot did not run exactly once after the update: %+v %v", runs, err)
	}
}

func TestRestoreRefusedDuringClusterUpdate(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s, "point-1")
	setTestClusterUpdate(t, s, protocol.ClusterUpdatePaused)
	restore := protocol.Command{OperationID: "restore-held", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: s.State.HostID}}
	if err := ensureBackupRunReserved(s, restore); !errors.Is(err, errBackupHeldForUpdate) {
		t.Fatalf("restore during a cluster update = %v", err)
	}
	if _, err := loadClusterBackupRun(s, restore.OperationID); err == nil {
		t.Fatal("a held restore left a run record")
	}
	setTestClusterUpdate(t, s, protocol.ClusterUpdateAborted)
	if err := ensureBackupRunReserved(s, restore); err != nil {
		t.Fatalf("restore after the update = %v", err)
	}
}
