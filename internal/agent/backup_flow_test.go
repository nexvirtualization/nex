// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func seedFlowRepository(t *testing.T, s *Store, points ...string) string {
	t.Helper()
	mount := t.TempDir()
	if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	for _, id := range points {
		seedPublishedPoint(t, mount, "repo-1", s.State.ClusterID, id)
	}
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	tagPointPolicy(t, s, "repo-1", "policy-1", points...)
	return mount
}

// tagPointPolicy records the creating policy in published points' manifests, as a job's
// capture does, and lists the repository again.
func tagPointPolicy(t *testing.T, s *Store, repositoryID, policyID string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		editPointManifest(t, s, repositoryID, id, func(m *protocol.BackupManifest) { m.PolicyID = policyID })
	}
}

// editPointManifest rewrites a published point's manifest, as another capture would have
// written it, and lists the repository again.
func editPointManifest(t *testing.T, s *Store, repositoryID, id string, edit func(*protocol.BackupManifest)) protocol.BackupRecoveryPoint {
	t.Helper()
	repo, err := GetClusterBackupRepository(s, repositoryID)
	if err != nil {
		t.Fatal(err)
	}
	point, err := refreshedPoint(context.Background(), s, repositoryID, id)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(repo.MountPath, filepath.FromSlash(point.Path))
	manifest, _, err := vmhost.ReadBackupManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	edit(&manifest)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.refreshBackupListing(context.Background(), repositoryID); err != nil {
		t.Fatal(err)
	}
	if point, err = refreshedPoint(context.Background(), s, repositoryID, id); err != nil {
		t.Fatal(err)
	}
	return point
}

// defineReplaceVM defines replaceCommand's VM on s, the only host that admits its replace.
func defineReplaceVM(t *testing.T, s *Store) {
	t.Helper()
	writeSnapshotTestVMJournalWithDisk(t, s, clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID), filepath.Join(t.TempDir(), "disk-0.qcow2"))
}

func replaceCommand(id string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: protocol.BackupKindRestoreReplace,
		RestoreReplace: &protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			OriginalVMID: "11111111-1111-4111-8111-111111111111", StorageID: "storage-1", ConfirmReplace: true}}
}

// runHoldsPoint reports whether the restore run still holds its point in use.
func runHoldsPoint(t *testing.T, s *Store, operationID string) bool {
	t.Helper()
	run, err := loadClusterBackupRun(s, operationID)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	return run.Status == "pending" || run.Status == "needs_attention"
}

func TestRestoreReplaceUnprovenCheckpointRefusesBeforeStaging(t *testing.T) {
	s := seedBackupMaster(t)
	mount := seedFlowRepository(t, s)
	cmd := replaceCommand("replace-unproven")
	vmID := cmd.RestoreReplace.OriginalVMID
	seedPublishedPoint(t, mount, "repo-1", s.State.ClusterID, "point-1", vmID)
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec(vmID, s.State.HostID)
	disk := filepath.Join(t.TempDir(), "disk-0.qcow2")
	if err := os.WriteFile(disk, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	writeSnapshotTestVMJournalWithDisk(t, s, vm, disk)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(`#!/bin/sh
case "$3" in
domstate) echo 'shut off';;
checkpoint-list) printf 'foreign\n\n';;
*) exit 1;;
esac
`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	setAgentSeam(t, &restoreWrite, func(*vmhost.ManagedEngine, context.Context, string, protocol.VMCreateSpec, vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		t.Fatal("replacement wrote after a checkpoint refusal")
		return vmhost.RestoreOutputs{}, nil
	})
	result, err := executeRestoreReplace(context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "backup checkpoint Nex didn't make") {
		t.Fatalf("checkpoint refusal: %+v, %v", result, err)
	}
	if _, err := os.Stat(restoreStagingDir(s, cmd.OperationID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("checkpoint refusal created restore staging: %v", err)
	}
	if runHoldsPoint(t, s, cmd.OperationID) {
		t.Fatal("checkpoint refusal left a pin")
	}
}

// A repository read failure before replacement touches the original VM
// must fail the run and release both the pin and the VM.
func TestRestoreReplaceReadFailureBeforeEffectsFails(t *testing.T) {
	s := seedBackupMaster(t)
	mount := seedFlowRepository(t, s, "point-1")
	hidden := filepath.Join(t.TempDir(), "point-1")
	defineReplaceVM(t, s)
	execute, reconcile := replaceCommand("replace-read"), replaceCommand("replace-reconcile")
	if err := ensureBackupRunReserved(s, execute); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(testBackupPointDir(mount, "cluster-1", "point-1"), hidden); err != nil {
		t.Fatal(err)
	}
	result, err := executeRestoreReplace(context.Background(), s, execute, time.Now().UTC())
	if err != nil || result.Status != "failed" || runHoldsPoint(t, s, execute.OperationID) {
		t.Fatalf("read failure before effects: %+v %v pinned=%t", result, err, runHoldsPoint(t, s, execute.OperationID))
	}
	// One replace of a VM at a time: the next is reserved once the first settled.
	if err := ensureBackupRunReserved(s, reconcile); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(s, reconcile.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	run.Status, run.Error = "needs_attention", "repository read timed out"
	if err := SettleClusterBackupRun(s, run, nil); err != nil {
		t.Fatal(err)
	}
	result, err = reconcileRestoreReplaceAttention(context.Background(), s.dir, s.State, reconcile)
	if err != nil || result.Status != "failed" || runHoldsPoint(t, s, reconcile.OperationID) {
		t.Fatalf("reconcile without retained original: %+v %v", result, err)
	}
}

// Keep the pin and withhold failure status until settlement succeeds.
func TestFailReplaceRunKeepsRunUncertainWhenSettlementIsRefused(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s, "point-1")
	defineReplaceVM(t, s)
	cmd := replaceCommand("replace-frozen")
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterTransfer(s, &clusterTransferRecord{OperationID: "freeze", Action: "promote", Role: "source",
		Stage: "freeze", Status: "pending", TargetHostID: "member-1", Frozen: true}); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if result := settleRestoreRun(s, run, "failed", "refused"); result.Status != "needs_attention" || !runHoldsPoint(t, s, cmd.OperationID) {
		t.Fatalf("unsettled failure: %+v", result)
	}
}

// A failed reservation leaves no durable run to wait for, so the command must fail.
func TestUnreservedRestoreFails(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	cmd := protocol.Command{OperationID: "restore-missing", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "Restored", StorageID: "storage-1", HostID: s.State.HostID}}
	if result, err := executeRestoreAsNew(context.Background(), s, cmd, time.Now().UTC()); err != nil || result.Status != "failed" {
		t.Fatalf("restore without a reservable run: %+v %v", result, err)
	}
}

// Retention runs outside the cluster backup lock, skips undeletable points
// and keeps the point being settled regardless of its capture timestamp.
func TestRetentionKeepsSettlingPointAndSkipsUndeletablePoint(t *testing.T) {
	s := seedBackupMaster(t)
	mount := seedFlowRepository(t, s, "newer", "old-a", "old-b", "new")
	now := time.Now().UTC()
	catalog := map[string]protocol.BackupRecoveryPoint{}
	// "new" is settling but its host's clock was behind; "newer" really is newer.
	for id, age := range map[string]time.Duration{"newer": time.Hour, "old-a": 2 * time.Hour, "old-b": 3 * time.Hour, "new": 4 * time.Hour} {
		catalog[id] = editPointManifest(t, s, "repo-1", id, func(m *protocol.BackupManifest) { m.CapturedAt = now.Add(-age) })
	}
	// old-a's manifest now names another cluster, so it is not this cluster's to rank or delete.
	manifestPath := filepath.Join(testBackupPointDir(mount, "cluster-1", "old-a"), "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, bytes.Replace(raw, []byte(`"cluster_id":"cluster-1"`), []byte(`"cluster_id":"cluster-2"`), 1), 0600); err != nil {
		t.Fatal(err)
	}
	created := now.Add(-time.Hour)
	run := protocol.BackupRun{OperationID: "new", Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID,
		VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: "new", PointPath: testBackupPointPath(s.State.ClusterID, "new"), Stage: "reserved", Status: "pending",
		PolicyID: "policy-1", CreatedAt: created, Retention: &protocol.BackupRetention{KeepLatest: 1}}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	previous := verifyBackupRepository
	t.Cleanup(func() { verifyBackupRepository = previous })
	entered, release := make(chan struct{}, 1), make(chan struct{})
	verifyBackupRepository = func(ctx context.Context, repo protocol.BackupRepository) error {
		// Only this test's repository: a leftover goroutine from another test must not take the slot.
		if repo.MountPath == mount {
			select {
			case entered <- struct{}{}:
				<-release
			default:
			}
		}
		return previous(ctx, repo)
	}
	settled := run
	settled.Status, settled.Stage, settled.CreatedAt = "succeeded", "published", now
	point := catalog["new"]
	if err := SettleClusterBackupRun(s, settled, &point); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { runBackupRetentionPass(context.Background(), s); close(done) }()
	select {
	case <-entered:
		if !clusterBackupAuthorityMu.TryLock() {
			close(release)
			<-done
			t.Fatal("retention held the cluster backup lock across repository I/O")
		}
		clusterBackupAuthorityMu.Unlock()
		close(release)
	case <-done:
		t.Fatal("the retention pass did not list the repository")
	}
	<-done
	for _, id := range []string{"new", "newer"} {
		if _, err := refreshedPoint(context.Background(), s, "repo-1", id); err != nil {
			t.Fatalf("retention pruned %s: %v", id, err)
		}
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "old-b"); !errors.Is(err, errBackupNotListed) {
		t.Fatal("retention kept an expired own point:", err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "old-a"); err != nil {
		t.Fatal("retention deleted another cluster's point:", err)
	}
	saved, err := loadClusterBackupRun(s, "new")
	if err != nil || saved.Status != "succeeded" || saved.Error != "" || !saved.CreatedAt.Equal(created) {
		t.Fatalf("settled run: %+v %v", saved, err)
	}
	if err := SettleClusterBackupRun(s, settled, &point); err != nil {
		t.Fatal("retention note broke the exact settlement retry:", err)
	}
}

// Late settlement protects the older point for this pass without changing its retention rank.
func TestLateSettlementKeepsNewerPoint(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s, "older", "newer")
	now := time.Now().UTC()
	for id, age := range map[string]time.Duration{"older": 2 * time.Hour, "newer": time.Hour} {
		editPointManifest(t, s, "repo-1", id, func(m *protocol.BackupManifest) { m.CapturedAt = now.Add(-age) })
	}
	run := protocol.BackupRun{OperationID: "older", Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID,
		VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: "older", PointPath: testBackupPointPath(s.State.ClusterID, "older"), Stage: "reserved", Status: "pending",
		PolicyID: "policy-1", CreatedAt: now.Add(-2 * time.Hour), Retention: &protocol.BackupRetention{KeepLatest: 1}}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	point, err := refreshedPoint(context.Background(), s, "repo-1", "older")
	if err != nil {
		t.Fatal(err)
	}
	run.Status, run.Stage = "succeeded", "published"
	if err := SettleClusterBackupRun(s, run, &point); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"older", "newer"} {
		if _, err := refreshedPoint(context.Background(), s, "repo-1", id); err != nil {
			t.Fatalf("late settlement pruned %s: %v", id, err)
		}
	}
	if err := pruneTestSource(context.Background(), s, "repo-1", "vm-1", "policy-1", protocol.BackupRetention{KeepLatest: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "newer"); err != nil {
		t.Fatal("retention pruned the newest point:", err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "older"); !errors.Is(err, errBackupNotListed) {
		t.Fatal("a later pass kept the expired older point:", err)
	}
}

// The executor omits the policy from its settlement report. Retention needs
// the reserved policy to prune the right points.
func TestExecutorSettlementAppliesReservedPolicyRetention(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s, "old", "new")
	now := time.Now().UTC()
	for id, age := range map[string]time.Duration{"old": 2 * time.Hour, "new": time.Hour} {
		editPointManifest(t, s, "repo-1", id, func(m *protocol.BackupManifest) { m.CapturedAt = now.Add(-age) })
	}
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "new", Kind: protocol.BackupKindPolicyRunNow,
		ClusterID: s.State.ClusterID, VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: "new", PointPath: testBackupPointPath(s.State.ClusterID, "new"), Stage: "reserved",
		Status: "pending", PolicyID: "policy-1", CreatedAt: now, Retention: &protocol.BackupRetention{KeepLatest: 1}}); err != nil {
		t.Fatal(err)
	}
	point, err := refreshedPoint(context.Background(), s, "repo-1", "new")
	if err != nil {
		t.Fatal(err)
	}
	point.PolicyID = ""
	if err := SettleClusterBackupRun(s, protocol.BackupRun{OperationID: "new", Kind: protocol.BackupKindBackupNow,
		ClusterID: s.State.ClusterID, VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: "new", PointPath: testBackupPointPath(s.State.ClusterID, "new"),
		Stage: "published", Status: "succeeded", CreatedAt: now}, &point); err != nil {
		t.Fatal(err)
	}
	runBackupRetentionPass(context.Background(), s)
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "new"); err != nil {
		t.Fatal("retention pruned the settled point:", err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "old"); !errors.Is(err, errBackupNotListed) {
		t.Fatal("settlement left the policy's expired point:", err)
	}
}

// Pruning must release the cluster backup lock before repository I/O
// and release the point once deletion finishes.
func TestPruneDeletesOutsideLock(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s, "expired", "kept")
	now := time.Now().UTC()
	for id, age := range map[string]time.Duration{"expired": 2 * time.Hour, "kept": time.Hour} {
		editPointManifest(t, s, "repo-1", id, func(m *protocol.BackupManifest) { m.CapturedAt = now.Add(-age) })
	}
	previous, previousRead := verifyBackupRepository, verifyBackupRepositoryRead
	t.Cleanup(func() { verifyBackupRepository, verifyBackupRepositoryRead = previous, previousRead })
	var heldLock bool
	calls := 0
	observe := func() {
		calls++
		if !clusterBackupAuthorityMu.TryLock() {
			heldLock = true
			return
		}
		clusterBackupAuthorityMu.Unlock()
	}
	verifyBackupRepository = func(ctx context.Context, repo protocol.BackupRepository) error {
		observe()
		return previous(ctx, repo)
	}
	verifyBackupRepositoryRead = func(ctx context.Context, repo protocol.BackupRepository) error {
		observe()
		return previousRead(ctx, repo)
	}
	if err := pruneTestSource(context.Background(), s, "repo-1", "vm-1", "policy-1", protocol.BackupRetention{KeepLatest: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if calls < 2 || heldLock {
		t.Fatalf("prune I/O: calls=%d under backup lock=%v", calls, heldLock)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "expired"); !errors.Is(err, errBackupNotListed) {
		t.Fatal("expired point was not pruned:", err)
	}
	if len(clusterBackupPruning) != 0 {
		t.Fatal("prune left its point marked:", clusterBackupPruning)
	}
}

// Once publication starts, retries reconcile the existing capture and remove
// leftover work. A settled run completes a stale journal entry.
func TestInterruptedPublicationIsNotCapturedAgain(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	seedCoreVM(t, s, "vm-1", "app")
	cmd := protocol.Command{OperationID: "backup-interrupted", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatal(err)
	}
	if err := saveBackupPublicationRun(s, cmd, protocol.BackupRun{}, time.Now().UTC(), "pending", ""); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(s.dir, "backup-staging", cmd.OperationID)
	if err := os.MkdirAll(work, 0700); err != nil {
		t.Fatal(err)
	}
	result, err := executeBackupNow(context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "interrupted") {
		t.Fatalf("interrupted publication was captured again: %+v %v", result, err)
	}
	if _, err := os.Stat(work); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("capture work of the interrupted attempt was left behind:", err)
	}
	entry := JournalEntry{Command: &cmd, Status: "needs_attention"}
	if !publishedLocalBackupNeedsReconcile(s, entry) {
		t.Fatal("failed run with a stale journal was not selected")
	}
	if got := reconcilePublishedBackupNow(context.Background(), s, cmd, "", time.Now().UTC()); got.Status != "failed" {
		t.Fatalf("settled run was not copied to the journal: %+v", got)
	}
}

// A failed first read can leave the run reserved before publication. Once the repository
// confirms there's no point, fail the run and free the VM's backup slot.
func TestBackupStoppedBeforePublicationSettlesAndFreesTheVM(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	seedCoreVM(t, s, "vm-1", "app")
	cmd := protocol.Command{OperationID: "backup-unread", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: protocol.BackupCaptureStopped}}
	previous := verifyBackupRepositoryRead
	t.Cleanup(func() { verifyBackupRepositoryRead = previous })
	verifyBackupRepositoryRead = func(context.Context, protocol.BackupRepository) error {
		return errors.New("certificate does not match the pinned SHA-256")
	}
	result, err := executeBackupNow(context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("unreadable repository: %+v %v", result, err)
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.Stage != "reserved" || run.Status != "pending" {
		t.Fatalf("run after the failed read: %+v %v", run, err)
	}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "needs_attention", Error: result.Error}
	if !publishedLocalBackupNeedsReconcile(s, s.State.Journal[cmd.OperationID]) {
		t.Fatal("stopped run not selected for reconcile")
	}
	verifyBackupRepositoryRead = previous
	// The run never recorded why it stopped; the journal's reason names the failure.
	got := reconcilePublishedBackupNow(context.Background(), s, cmd, result.Error, time.Now().UTC())
	if got.Status != "failed" || !strings.Contains(got.Error, "certificate does not match") {
		t.Fatalf("run that never reached publication stayed unsettled or lost its reason: %+v", got)
	}
	if err := completeBackgroundManagedCommand(s, managedCompletion{result: got, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.Status != "failed" {
		t.Fatalf("run after reconcile: %+v %v", run, err)
	}
	if hasUnsettledBackup(s.State.Journal, "vm-1") {
		t.Fatal("the stopped run still holds the VM's backup slot")
	}
}

// A capture that stops before publication can report its own failure
// without waiting for the repository to come back.
func TestStoppedBackupFailsWithItsReasonWhenRepositoryIsUnreachable(t *testing.T) {
	s := seedBackupMaster(t)
	mount := seedFlowRepository(t, s)
	seedCoreVM(t, s, "vm-1", "app")
	cmd := protocol.Command{OperationID: "backup-capture", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: protocol.BackupCaptureStopped}}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatal(err)
	}
	const reason = "the VM snapshot could not be taken"
	testBackupMounts.Delete(mount)
	if got := reconcilePublishedBackupNow(context.Background(), s, cmd, reason, time.Now().UTC()); got.Status != "failed" || got.Error != reason {
		t.Fatalf("stopped run with an unreachable repository = %+v", got)
	}
}

// interruptedPublication is a backup whose save was cut off: its run is at publication needing
// attention, its work folder is on the host and part of its upload is on the repository.
func interruptedPublication(t *testing.T, consistency string) (*Store, protocol.Command, string) {
	t.Helper()
	s := seedBackupMaster(t)
	mount := seedFlowRepository(t, s)
	seedCoreVM(t, s, "vm-1", "app")
	cmd := protocol.Command{OperationID: "backup-cut-off", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: consistency}}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatal(err)
	}
	if err := saveBackupPublicationRun(s, cmd, protocol.BackupRun{}, time.Now().UTC(), "needs_attention", "write: host is down"); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(mount, filepath.FromSlash(filepath.Dir(run.PointPath)), ".staging-"+filepath.Base(run.PointPath))
	if err := os.MkdirAll(staging, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "vda.qcow2"), []byte("part of an upload"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupCaptureWorkDir(s, cmd.OperationID), 0700); err != nil {
		t.Fatal(err)
	}
	// The repository's server is off: its mount is gone.
	testBackupMounts.Delete(mount)
	return s, cmd, mount
}

func repositoryFiles(t *testing.T, mount string) []string {
	t.Helper()
	var files []string
	if err := filepath.Walk(mount, func(path string, info os.FileInfo, err error) error {
		files = append(files, path)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

// outageClock stands in the outage wait's clock and returns what moves it on.
func outageClock(t *testing.T) func(time.Duration) {
	t.Helper()
	now := time.Now()
	previous := backupClock
	backupClock = func() time.Time { return now }
	t.Cleanup(func() { backupClock = previous })
	return func(d time.Duration) { now = now.Add(d) }
}

// The outage grace period starts when the host detects the outage, regardless of run age.
// Once it expires, fail the interrupted save without repository I/O to free the VM's backup slot.
func TestInterruptedPublicationFailsWhenRepositoryIsUnreachable(t *testing.T) {
	s, cmd, mount := interruptedPublication(t, protocol.BackupCaptureStopped)
	advance := outageClock(t)
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	// The host restarts an hour after the cut, before its mounts are back.
	run.UpdatedAt = run.UpdatedAt.Add(-time.Hour)
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	before := repositoryFiles(t, mount)
	for _, wait := range []time.Duration{0, backupUnreachableGrace - time.Minute} {
		advance(wait)
		if got := reconcilePublishedBackupNow(context.Background(), s, cmd, "write: host is down", time.Now().UTC()); got.Status != "needs_attention" {
			t.Fatalf("interrupted publication %v into the outage = %+v", wait, got)
		}
	}
	advance(time.Minute)
	got := reconcilePublishedBackupNow(context.Background(), s, cmd, "write: host is down", time.Now().UTC())
	if got.Status != "failed" || got.Error != backupUnreachableMessage {
		t.Fatalf("interrupted publication with an unreachable repository = %+v", got)
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.Status != "failed" {
		t.Fatalf("run after reconcile: %+v %v", run, err)
	}
	if _, err := os.Stat(backupCaptureWorkDir(s, cmd.OperationID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("capture work was left behind:", err)
	}
	if after := repositoryFiles(t, mount); !slices.Equal(before, after) {
		t.Fatalf("the repository changed: %v, was %v", after, before)
	}
}

// An NFS hard mount whose server is off stays listed and blocks every read of it. A pass checks
// the mount in a child process first, so it counts the repository unreachable instead of hanging.
func TestHungRepositoryMountCountsAsUnreachable(t *testing.T) {
	s, cmd, mount := interruptedPublication(t, protocol.BackupCaptureStopped)
	testBackupMounts.Store(mount, true) // the mount is still listed
	previous, timeout := backupMountProbe, backupMountProbeTimeout
	t.Cleanup(func() { backupMountProbe, backupMountProbeTimeout = previous, timeout })
	backupMountProbe = func(string) *exec.Cmd { return exec.Command("sleep", "60") }
	backupMountProbeTimeout = 50 * time.Millisecond
	advance := outageClock(t)
	started := time.Now()
	got := reconcilePublishedBackupNow(context.Background(), s, cmd, "write: host is down", time.Now().UTC())
	if got.Status != "needs_attention" || got.Error != "the backup repository does not answer" || time.Since(started) > 5*time.Second {
		t.Fatalf("pass over a hung mount = %+v after %v", got, time.Since(started))
	}
	advance(backupUnreachableGrace)
	if got := reconcilePublishedBackupNow(context.Background(), s, cmd, "write: host is down", time.Now().UTC()); got.Status != "failed" {
		t.Fatalf("pass once the mount stayed hung = %+v", got)
	}
}

// A capture that stalled past its deadline (then Core restarted), or that a change of cluster
// master found pending on the new master, keeps no record of how far it got. It settles like an
// interrupted save, whether or not its repository answers.
func TestCutOffBackupSettlesAtEveryStage(t *testing.T) {
	for _, stage := range []string{"run_deadline", "authority_transfer"} {
		for _, reachable := range []bool{true, false} {
			s, cmd, mount := interruptedPublication(t, protocol.BackupCaptureStopped)
			advance := outageClock(t)
			if reachable {
				testBackupMounts.Store(mount, true)
			}
			run, err := loadClusterBackupRun(s, cmd.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			run.Status, run.Stage, run.Error = "needs_attention", stage, stalledRunReason()
			want := run.Error
			if stage == "authority_transfer" {
				run.Error, want = backupAuthorityMovedError, "the cluster master changed while this backup ran; back up again"
			}
			if err := saveClusterBackupRun(s, run); err != nil {
				t.Fatal(err)
			}
			if !reachable {
				want = backupUnreachableMessage
				if got := reconcilePublishedBackupNow(context.Background(), s, cmd, run.Error, time.Now().UTC()); got.Status != "needs_attention" {
					t.Fatalf("%s run, first unreachable pass = %+v", stage, got)
				}
				advance(backupUnreachableGrace)
			}
			if got := reconcilePublishedBackupNow(context.Background(), s, cmd, run.Error, time.Now().UTC()); got.Status != "failed" || got.Error != want {
				t.Fatalf("%s run, repository reachable %v = %+v", stage, reachable, got)
			}
		}
	}
}

// Reserve HTTP 409 for generation changes so clients can distinguish a host outside a cluster.
func TestBackupPagesOutsideAClusterAreUnavailable(t *testing.T) {
	lonely := &Store{dir: t.TempDir(), State: State{HostID: "host-lonely"}}
	w := httptest.NewRecorder()
	statsChannelHandler(http.NotFoundHandler(), lonely).ServeHTTP(w, httptest.NewRequest("GET", "/backup-runs?cursor=1&generation="+strings.Repeat("a", 64), nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("page status outside a cluster=%d", w.Code)
	}
}

// A policy's retention ranks and prunes only the points that policy created;
// other policies' and manual backups' points stay however old they are.
func TestRetentionPrunesOnlyThePolicysOwnPoints(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s, "a-old", "a-new", "b-old", "manual-old")
	tagPointPolicy(t, s, "repo-1", "policy-2", "b-old")
	tagPointPolicy(t, s, "repo-1", "", "manual-old")
	now := time.Now().UTC()
	for id, age := range map[string]time.Duration{"a-old": 4 * time.Hour, "b-old": 5 * time.Hour, "manual-old": 6 * time.Hour, "a-new": time.Hour} {
		editPointManifest(t, s, "repo-1", id, func(m *protocol.BackupManifest) { m.CapturedAt = now.Add(-age) })
	}
	if err := pruneTestSource(context.Background(), s, "repo-1", "vm-1", "policy-1", protocol.BackupRetention{KeepLatest: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "a-old"); !errors.Is(err, errBackupNotListed) {
		t.Fatal("the policy's own expired point was kept:", err)
	}
	for _, id := range []string{"a-new", "b-old", "manual-old"} {
		if _, err := refreshedPoint(context.Background(), s, "repo-1", id); err != nil {
			t.Fatalf("policy-1 retention pruned %s: %v", id, err)
		}
	}
	if err := pruneTestSource(context.Background(), s, "repo-1", "vm-1", "", protocol.BackupRetention{KeepLatest: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "manual-old"); err != nil {
		t.Fatal("retention without a policy pruned a manual point:", err)
	}
}

// Retention after an application run prunes only that application's points of the job, by the
// application's own retention, and keeps protected points and points in use; VM points and another
// application's points are left to their own runs.
func TestRetentionPrunesPerApplication(t *testing.T) {
	s := seedBackupMaster(t)
	mount := seedFlowRepository(t, s, "vm-old-1", "vm-old-2")
	radarr, sonarr := backupTestApplication(backupTestRadarrID, "Radarr"), backupTestApplication(backupTestSonarrID, "Sonarr")
	ages := map[string]time.Duration{"vm-old-1": 9 * time.Hour, "vm-old-2": 10 * time.Hour}
	sources := map[string]protocol.Application{}
	for i, id := range []string{"r1", "r2", "r3", "r4", "r5"} {
		sources[id], ages[id] = radarr, time.Duration(i+1)*time.Hour
	}
	for i, id := range []string{"s1", "s2", "s3"} {
		sources[id], ages[id] = sonarr, time.Duration(i+1)*time.Hour
	}
	for id, app := range sources {
		seedAppPointAt(t, mount, "site/cluster-1/apps/"+app.Settings.Name+"/"+id, "repo-1", s.State.ClusterID, app, map[string]string{"CONFIG": "config-tar"})
	}
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for id, age := range ages {
		editPointManifest(t, s, "repo-1", id, func(m *protocol.BackupManifest) { m.PolicyID, m.CapturedAt = "policy-1", now.Add(-age) })
	}
	if _, err := SetClusterBackupPointProtected(s, protocol.ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "r4", Protected: true}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindAppRestoreRecreate, ClusterID: s.State.ClusterID,
		AppID: radarr.ID, RepositoryID: "repo-1", RecoveryPointID: "r3", Stage: "reserved", Status: "needs_attention", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	policy := protocol.BackupPolicy{Retention: protocol.BackupRetention{KeepLatest: 2},
		Apps: []protocol.BackupPolicyApp{{AppID: radarr.ID, Retention: &protocol.BackupRetention{KeepLatest: 1}}, {AppID: sonarr.ID}}}
	settled := func(app protocol.Application, point string) {
		t.Helper()
		retention := policy.EffectiveAppRetention(app.ID)
		pruneBackupRepository(context.Background(), s, "repo-1", []protocol.BackupRun{{OperationID: point, AppID: app.ID, RepositoryID: "repo-1",
			PolicyID: "policy-1", RecoveryPointID: point, Retention: &retention}})
	}
	kept := func(want ...string) {
		t.Helper()
		catalog, err := listedTestPoints(s)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, point := range catalog {
			got = append(got, point.ID)
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Fatalf("kept %v, want %v", got, want)
		}
	}
	settled(radarr, "r1")
	kept("r1", "r3", "r4", "s1", "s2", "s3", "vm-old-1", "vm-old-2")
	if _, err := os.Stat(filepath.Join(mount, "site", "cluster-1", "apps", "Radarr", "r2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a pruned application point is still on the destination: %v", err)
	}
	settled(sonarr, "s1")
	kept("r1", "r3", "r4", "s1", "s2", "vm-old-1", "vm-old-2")
}

// A point ID is a second plus 48 bits of its operation's digest, so two runs can draw the same
// one. Reservation refuses a point another run holds or the repository's listing shows.
func TestBackupPointIDCollisionIsRefused(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s, "held")
	now := time.Now().UTC()
	run := func(operationID, pointID, vmName string) protocol.BackupRun {
		return protocol.BackupRun{OperationID: operationID, Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID,
			VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: pointID, Stage: "reserved", Status: "pending", CreatedAt: now,
			PointPath: "site/" + s.State.ClusterID + "/vms/" + vmName + "/" + pointID}
	}
	if _, err := ReserveClusterBackupRun(s, run("op-listed", "held", "other")); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("reserved a point the listing holds: %v", err)
	}
	if _, err := ReserveClusterBackupRun(s, run("op-a", "drawn", "app")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReserveClusterBackupRun(s, run("op-a", "drawn", "app")); err != nil {
		t.Fatal("a retry of the same run was refused:", err)
	}
	if _, err := ReserveClusterBackupRun(s, run("op-b", "drawn", "app")); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("reserved a point another run holds: %v", err)
	}
}

// A member backs up its own VM while the master is powered off, under the update hold it reads
// from its replica; the master refuses the VM and names the host that holds it.
func TestMemberBacksUpItsOwnVMWithoutTheMaster(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	vm := *clusterVMTestSpec("vm-1", member.State.HostID)
	vm.ClusterID = master.State.ClusterID
	vms := clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm}}}
	for _, s := range []*Store{master, member} {
		if err := saveClusterVMs(s, vms); err != nil {
			t.Fatal(err)
		}
	}
	backupOf := func(id string) protocol.Command {
		return protocol.Command{OperationID: id, Kind: protocol.BackupKindBackupNow,
			VM:     &protocol.VMCreateSpec{ID: vm.ID, ClusterID: vm.ClusterID, HostID: member.State.HostID},
			Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	}
	setTestClusterUpdate(t, master, protocol.ClusterUpdateRunning)
	pushReplicas(t, master)
	if err := ensureBackupRunReserved(member, backupOf("during-update")); !errors.Is(err, errBackupHeldForUpdate) {
		t.Fatalf("member capture during a cluster update = %v", err)
	}
	setTestClusterUpdate(t, master, protocol.ClusterUpdateFinalized)
	pushReplicas(t, master)
	refused := acceptBackupRequest(ctx, master, BackupRequest{Command: &protocol.Command{OperationID: "on-master",
		Kind: protocol.BackupKindBackupNow, VM: &protocol.VMCreateSpec{ID: vm.ID, ClusterID: vm.ClusterID, HostID: master.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}})
	if !errors.Is(refused.Err, ErrBackupConflict) || !strings.Contains(refused.Err.Error(), member.State.HostID) {
		t.Fatalf("master capture of a member's VM = %v", refused.Err)
	}

	lab.powerOff(master.State.HostID)
	cmd := backupOf("member-capture")
	if err := ensureBackupRunReserved(member, cmd); err != nil {
		t.Fatalf("member capture without the master: %v", err)
	}
	run, err := loadClusterBackupRun(member, cmd.OperationID)
	if err != nil || run.HostID != member.State.HostID || run.Status != "pending" || run.PointPath == "" {
		t.Fatalf("member run: %+v, %v", run, err)
	}
	if repo, err := adoptBackupRepository(ctx, member, "repo-1"); err != nil || repo.MountPath != mount {
		t.Fatalf("member did not adopt the repository from its replica: %+v, %v", repo, err)
	}
}
