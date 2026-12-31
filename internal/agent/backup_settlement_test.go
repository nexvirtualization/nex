// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A host demoted by a takeover keeps its restore journal entry needs_attention; only the new
// master's terminal record of that exact run may settle it.
func demotedBackupLab(t *testing.T) (master, member *Store, entry JournalEntry) {
	lab := newTransferLab(t, 1)
	master, member = lab.host("master-1"), lab.host("member-1")
	cmd := protocol.Command{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "vm-new"}}
	return master, member, JournalEntry{Status: "needs_attention", Error: "interrupted by takeover", Command: &cmd}
}

// A VM capture is settled by the host that ran it, from its own publication, never from the
// master's record: the master may be away, and the capture is that host's alone.
func TestDemotedHostSettlesOnlyRestoresFromTheMaster(t *testing.T) {
	master, member, entry := demotedBackupLab(t)
	if demotedBackupNeedsSettlement(master, entry) || !demotedBackupNeedsSettlement(member, entry) {
		t.Fatal("only a host that is no longer master settles a restore from the master's record")
	}
	// A restore as new this host runs is its own to re-drive, even when the master has no record
	// of it yet; settling it from the master would fail it and leave its run holding the new VM's
	// name and addresses for good.
	if err := saveClusterBackupRun(member, protocol.BackupRun{OperationID: entry.Command.OperationID, Kind: entry.Command.Kind, ClusterID: member.State.ClusterID,
		NewVMID: "vm-new", HostID: member.State.HostID, RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "staging", Status: "needs_attention",
		CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if demotedBackupNeedsSettlement(member, entry) {
		t.Fatal("a host's own restore as new was handed to the master to settle")
	}
	capture := protocol.Command{OperationID: "capture-1", Kind: protocol.BackupKindBackupNow, VM: clusterVMTestSpec("vm-1", member.State.HostID),
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	if demotedBackupNeedsSettlement(member, JournalEntry{Status: "needs_attention", Command: &capture}) {
		t.Fatal("a VM capture waits for the master's record")
	}
	if err := saveClusterBackupRun(member, protocol.BackupRun{OperationID: capture.OperationID, Kind: capture.Kind, ClusterID: member.State.ClusterID,
		VMID: "vm-1", HostID: member.State.HostID, RepositoryID: "repo-1", RecoveryPointID: "point-2", IntentSHA256: strings.Repeat("a", 64),
		Stage: "publication", Status: "needs_attention", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	member.State.Journal[capture.OperationID] = JournalEntry{Status: "needs_attention", Command: &capture}
	if err := markDemotedMasterBackupJournal(member); err != nil {
		t.Fatal(err)
	}
	if member.State.Journal[capture.OperationID].PeerDispatched {
		t.Fatal("a demoted master handed its own VM capture to the new master")
	}
}

func TestDemotedRestoreFailsOnlyWhenMasterAnswersItHasNoRecord(t *testing.T) {
	_, member, entry := demotedBackupLab(t)
	entry.Command.OperationID = "unknown-run"
	result := settleBackupFromMaster(context.Background(), member, *entry.Command, entry.Error)
	if result.Status != "failed" || !strings.Contains(result.Error, "no record of this backup") {
		t.Fatalf("a run the master answered it does not hold must settle failed: %+v", result)
	}
	// An unreachable master is no answer.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(member)
	if err == nil {
		state.MasterURL = "https://127.0.0.1:1"
		err = saveClusterPeer(member, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if result := settleBackupFromMaster(context.Background(), member, *entry.Command, entry.Error); result.Status != "needs_attention" {
		t.Fatalf("an unreachable master must not settle the entry: %+v", result)
	}
}

func TestDemotedRestoreSettlesFromMasterRun(t *testing.T) {
	master, member, entry := demotedBackupLab(t)
	cmd := protocol.Command{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "vm-new"}}
	entry.Command = &cmd
	if !demotedBackupNeedsSettlement(member, entry) {
		t.Fatal("a restore entry on a demoted host must be eligible")
	}
	run := protocol.BackupRun{OperationID: cmd.OperationID, Kind: cmd.Kind, ClusterID: master.State.ClusterID, NewVMID: "vm-new",
		RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "placement", Status: "needs_attention", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if result := settleBackupFromMaster(context.Background(), member, cmd, "x"); result.Status != "needs_attention" {
		t.Fatalf("a non-terminal master run settled a restore: %+v", result)
	}
	run.Stage, run.Status, run.Error = "failed", "failed", "restore placement was refused"
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	// A placement record kept here is a local effect: a failed outcome must not hide it.
	journal := filepath.Join(member.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(journal, cmd.OperationID+".json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if result := settleBackupFromMaster(context.Background(), member, cmd, "x"); result.Status != "needs_attention" {
		t.Fatalf("a failed restore with local effects settled: %+v", result)
	}
	if err := os.Remove(filepath.Join(journal, cmd.OperationID+".json")); err != nil {
		t.Fatal(err)
	}
	if result := settleBackupFromMaster(context.Background(), member, cmd, "x"); result.Status != "failed" || result.Error != run.Error {
		t.Fatalf("the master's failed restore did not settle the entry: %+v", result)
	}
}

func TestDemotedRestoreRejectsRunOfAnotherVM(t *testing.T) {
	master, member, entry := demotedBackupLab(t)
	if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: entry.Command.OperationID, Kind: entry.Command.Kind, ClusterID: master.State.ClusterID,
		NewVMID: "vm-new", RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "failed", Status: "failed", Error: "x", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	restore := *entry.Command.Restore
	restore.NewVMID = "vm-other"
	entry.Command.Restore = &restore
	if result := settleBackupFromMaster(context.Background(), member, *entry.Command, entry.Error); result.Status != "needs_attention" {
		t.Fatalf("a terminal run of a different VM settled the entry: %+v", result)
	}
}

func TestDemotedBackupIsNotSettledByAnUnwritableMaster(t *testing.T) {
	master, member, entry := demotedBackupLab(t)
	entry.Command.OperationID = "unknown-run"
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		state.Transfer = &clusterTransferRecord{Frozen: true}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if result := settleBackupFromMaster(context.Background(), member, *entry.Command, entry.Error); result.Status != "needs_attention" {
		t.Fatalf("a frozen master's refusal was taken as no record of the run: %+v", result)
	}
}

// An application restore that a demoted host still has pending ends needs_attention there, and
// the new master's final record of the run then settles it.
func TestDemotedAppRestoreSettlesFromMasterRun(t *testing.T) {
	master, member, _ := demotedBackupLab(t)
	cmd := appRestoreReplace("app-restore-1", restoreOtherApp, "point-1")
	run := protocol.BackupRun{OperationID: cmd.OperationID, Kind: cmd.Kind, ClusterID: master.State.ClusterID, AppID: restoreOtherApp,
		RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(member, run); err != nil {
		t.Fatal(err)
	}
	result := driveAppRestore(context.Background(), member, cmd.OperationID)
	if result.Status != "needs_attention" || !strings.Contains(result.Error, "no longer the cluster master") {
		t.Fatalf("a demoted host's restore = %+v", result)
	}
	member.State.Journal[cmd.OperationID] = JournalEntry{Status: "pending", Command: &cmd}
	if err := completeBackgroundManagedCommand(member, managedCompletion{result: result, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	entry := member.State.Journal[cmd.OperationID]
	if !demotedBackupNeedsSettlement(member, entry) {
		t.Fatalf("the entry cannot be settled: %+v", entry)
	}
	run.Stage, run.Status = "succeeded", "succeeded"
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if settled := settleBackupFromMaster(context.Background(), member, cmd, entry.Error); settled.Status != "succeeded" {
		t.Fatalf("the master's final record did not settle the entry: %+v", settled)
	}
}

// boundsRun is an application's scheduled run: the master dispatches and observes only those on members.
func boundsRun(master *Store, id, hostID, status string) protocol.BackupRun {
	h := fmt.Sprintf("%x", sha256.Sum256([]byte(id)))
	return protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindScheduled, ClusterID: master.State.ClusterID, HostID: hostID,
		RepositoryID: "repo-1", AppID: h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32],
		Stage: "reserved", Status: status, CreatedAt: time.Now().UTC().Add(-3 * time.Hour)}
}

// Silence and missing owner access cannot prove execution failed. Preserve each
// reservation as needs_attention so returning members can settle it without replay.
func TestUnservableMemberRunsRemainUncertain(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	seedFlowRepository(t, master)
	now := time.Now()
	backoff := peerBackoff{}
	backoff["silent"] = peerBackoffEntry{answer: peerBackupUnreachable, since: now.Add(-2 * peerBackupSilentLimit)}
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	undialable := protocol.ClusterMember{HostID: "undialable-1", Hostname: "undialable-1",
		CertificateSHA256: strings.Repeat("c", 64), Generation: state.Membership.Generation, Status: "failed"}
	state.Membership.Members = append(state.Membership.Members, undialable)
	if err := saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
	for _, run := range []protocol.BackupRun{
		boundsRun(master, "silent", member.State.HostID, "pending"),
		boundsRun(master, "self", master.State.HostID, "pending"),
		boundsRun(master, "self-attention", master.State.HostID, "needs_attention"),
		boundsRun(master, "gone", "ejected-host", "needs_attention"),
		boundsRun(master, "undialable", undialable.HostID, "pending"),
	} {
		if err := saveClusterBackupRun(master, run); err != nil {
			t.Fatal(err)
		}
	}
	if _, ready := nextPendingPeerBackup(master, backoff, now); ready {
		t.Fatal("an unservable run was dispatched")
	}
	for _, id := range []string{"silent", "self", "self-attention", "gone", "undialable"} {
		run, err := loadClusterBackupRun(master, id)
		if err != nil || run.Status != "needs_attention" || run.Error == "" {
			t.Fatalf("run %s = %+v, %v", id, run, err)
		}
	}
	if work, ready := nextPendingPeerBackup(master, peerBackoff{}, now); !ready || work.run.OperationID != "silent" || !work.observe {
		t.Fatalf("a returning member must be observed without restarting it: ready=%v work=%+v", ready, work)
	}
}

// A pending run reserved on a member that is not ready, or on the member being ejected, must
// not refuse the transfer.
func TestPendingRunOfUnreadyOrEjectedMemberDoesNotBlockTransfer(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	run := boundsRun(master, "on-member-1", "member-1", "pending")
	run.AppID, run.VMID = "", "vm-on-member-1"
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if err := unsettledBackupTransferRefusal(master, "promote", "member-2"); err == nil {
		t.Fatal("a pending run on a ready member must still block a transfer")
	}
	if err := unsettledBackupTransferRefusal(master, "eject", "member-1"); err != nil {
		t.Fatalf("pending run on the eject target blocked the eject: %v", err)
	}
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	for i := range state.Membership.Members {
		if state.Membership.Members[i].HostID == "member-1" {
			state.Membership.Members[i].Status = "failed"
		}
	}
	if err := saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
	if err := unsettledBackupTransferRefusal(master, "promote", "member-2"); err != nil {
		t.Fatalf("pending run on a member that is not ready blocked the transfer: %v", err)
	}
}

// A missing cluster record is not evidence that an admitted command never ran.
func TestMissingNeedsAttentionBackupStillExcludesNewRun(t *testing.T) {
	s := seedBackupMaster(t)
	vm := clusterVMTestSpec("vm-1", s.State.HostID)
	backup := func(id string) protocol.Command {
		return protocol.Command{OperationID: id, Kind: protocol.BackupKindBackupNow, VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	}
	stale := backup("stale")
	journal := map[string]JournalEntry{
		"stale": {Command: &stale, Status: "needs_attention", Order: 1},
	}
	fresh := backup("fresh")
	journal["fresh"] = JournalEntry{Command: &fresh, Status: "pending", Order: 2}
	s.State.Journal = journal
	if next := nextManagedCommand(journal, "", nil); next != "" {
		t.Fatalf("precondition: needs_attention entry should block, got %q", next)
	}
	result, settled := journalBackupSettlement(s, journal["stale"])
	if settled {
		t.Fatalf("unknown outcome was terminalized: %+v", result)
	}
	if result := unreservedBackupResult(s, stale, time.Now().UTC(), ErrBackupNotFound); result.Status != "needs_attention" {
		t.Fatalf("missing admitted execution was failed: %+v", result)
	}
	if next := nextManagedCommand(journal, "", nil); next != "" {
		t.Fatalf("unknown execution released same-VM exclusion: %q", next)
	}
	journal["stale"] = JournalEntry{Command: &stale, Status: "pending", PeerDispatched: true, Order: 1}
	if result := unreservedBackupResult(s, stale, time.Now().UTC(), ErrBackupNotFound); result.Status != "needs_attention" {
		t.Fatalf("missing peer-admitted execution was failed: %+v", result)
	}
}

// A metadata request that fails because its policy or repository does not exist is terminal,
// so its receipt must not stay pending and refuse every later authority change.
func TestFailedMetadataRequestReceiptDoesNotBlockAuthorityChange(t *testing.T) {
	s := seedBackupMaster(t)
	cmd := protocol.Command{OperationID: "run-now-nopolicy", Kind: protocol.BackupKindPolicyRunNow,
		BackupPolicy: &protocol.BackupPolicy{ID: "nonexistent"}}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if !errors.Is(response.Err, ErrBackupPolicyNotFound) {
		t.Fatalf("response = %+v", response)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil || receipt.Status != "failed" {
		t.Fatalf("receipt = %+v, %v", receipt, err)
	}
	if err := unsettledBackupTransferRefusal(s, "promote", "member-1"); err != nil {
		t.Fatalf("failed receipt blocked the transfer: %v", err)
	}
}

func TestBackupHealthErrorNamesPinChanges(t *testing.T) {
	err := errors.New("ssh: handshake failed: backup SFTP host key differs from pinned key")
	if got, _ := backupHealthError(err); !strings.Contains(got, "host key") {
		t.Fatalf("host key change reason missing: %q", got)
	}
	observed := strings.Repeat("c", 64)
	err = fmt.Errorf("operation error S3: ListObjectsV2, https response error: %w", &url.Error{Op: "Get", URL: "https://objects.home.test/b", Err: s3CertificatePinError{Observed: observed}})
	if got, _ := backupHealthError(err); !strings.Contains(got, "it presents "+observed) || !strings.Contains(got, "typed ID confirmation") {
		t.Fatalf("S3 certificate change reason missing: %q", got)
	}
	for _, detail := range []string{"dial tcp 192.0.2.1:22: i/o timeout", s3CertificatePinError{Observed: observed}.Error()} {
		if got, _ := backupHealthError(errors.New(detail)); got != "backup repository health probe failed" {
			t.Fatalf("probe detail leaked into health: %q", got)
		}
	}
}

func TestPublishedBackupExactRetrySettlesAfterAuthorityCatchesUp(t *testing.T) {
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "published-retry", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: master.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	if err := applyResponse(master, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	seedCoreVM(t, master, "vm-1", "app")
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	reserved, err := loadClusterBackupRun(master, cmd.OperationID)
	if err != nil || reserved.PointPath == "" {
		t.Fatalf("reserved run: %+v, %v", reserved, err)
	}
	if err := saveBackupPublicationRun(master, cmd, reserved, reserved.CreatedAt, "pending", ""); err != nil {
		t.Fatal(err)
	}
	seedPublishedPointAt(t, mount, reserved.PointPath, "repo-1", "cluster-1", "vm-1")
	pointDir := filepath.Join(mount, filepath.FromSlash(reserved.PointPath))
	before, err := os.ReadDir(pointDir)
	if err != nil {
		t.Fatal(err)
	}
	beforeHashes := make(map[string][sha256.Size]byte, len(before))
	for _, file := range before {
		data, err := os.ReadFile(filepath.Join(pointDir, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		beforeHashes[file.Name()] = sha256.Sum256(data)
	}
	pushReplicas(t, master)
	// Settlement is never gated on member replicas; a frozen authority is the
	// admission refusal that leaves the published point unsettled.
	transfer := &clusterTransferRecord{OperationID: "freeze-settlement", Action: "promote", Role: "source",
		Stage: "freeze", Status: "pending", TargetHostID: member.State.HostID, Frozen: true}
	if err := saveClusterTransfer(master, transfer); err != nil {
		t.Fatal(err)
	}
	result, err := executeBackupNow(context.Background(), master, cmd, time.Now().UTC())
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("settlement refusal: %+v, %v", result, err)
	}
	if err := completeBackgroundManagedCommand(master, managedCompletion{result: result, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	if run, err := loadClusterBackupRun(master, cmd.OperationID); err != nil || run.Status != "pending" {
		t.Fatalf("run before retry: %+v, %v", run, err)
	}
	if points, err := listedTestPoints(master); err != nil || len(points) != 0 {
		t.Fatalf("catalog before retry: %+v, %v", points, err)
	}
	transfer.Stage, transfer.Status, transfer.Frozen = "aborted", "failed", false
	if err := saveClusterTransfer(master, transfer); err != nil {
		t.Fatal(err)
	}
	previousWrite, previousRead := verifyBackupRepository, verifyBackupRepositoryRead
	t.Cleanup(func() { verifyBackupRepository, verifyBackupRepositoryRead = previousWrite, previousRead })
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error {
		return errors.New("repository refuses writes")
	}
	verifyBackupRepositoryRead = func(context.Context, protocol.BackupRepository) error {
		return errors.New("repository cannot be read")
	}
	// An exact request answers from the journal; the background reconciler,
	// not the request, does the repository work.
	if replay := acceptBackupRequest(context.Background(), master, BackupRequest{Command: &cmd}); replay.Err != nil ||
		replay.Result == nil || replay.Result.Status != "needs_attention" {
		t.Fatalf("exact request while unsettled: %+v", replay)
	}
	journaled := *master.State.Journal[cmd.OperationID].Command
	// While the destination cannot be read, the reconcile neither recaptures nor gives up.
	if unreadable := reconcilePublishedBackupNow(context.Background(), master, journaled, "", time.Now().UTC()); unreadable.Status != "needs_attention" {
		t.Fatalf("unreadable destination reconcile settled: %+v", unreadable)
	}
	verifyBackupRepositoryRead = previousWrite
	retry := reconcilePublishedBackupNow(context.Background(), master, journaled, "", time.Now().UTC())
	if retry.Status != "succeeded" {
		t.Fatalf("reconcile did not settle: %+v", retry)
	}
	if err := completeBackgroundManagedCommand(master, managedCompletion{result: retry, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	if run, err := loadClusterBackupRun(master, cmd.OperationID); err != nil || run.Status != "succeeded" {
		t.Fatalf("run after retry: %+v, %v", run, err)
	}
	points, err := listedTestPoints(master)
	if err != nil || len(points) != 1 || points[0].ID != runPoint(t, master, cmd.OperationID) || points[0].ManifestSHA256 == "" {
		t.Fatalf("catalog after retry: %+v, %v", points, err)
	}
	replay := acceptBackupRequest(context.Background(), master, BackupRequest{Command: &cmd})
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "succeeded" {
		t.Fatalf("settled reply replay: %+v", replay)
	}
	after, err := os.ReadDir(pointDir)
	if err != nil || len(after) != len(before) {
		t.Fatalf("published artifacts changed: %d -> %d, %v", len(before), len(after), err)
	}
	for _, file := range after {
		data, err := os.ReadFile(filepath.Join(pointDir, file.Name()))
		if err != nil || sha256.Sum256(data) != beforeHashes[file.Name()] {
			t.Fatalf("published artifact %s changed: %v", file.Name(), err)
		}
	}
}
