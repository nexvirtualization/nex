// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Keep the reason for a full backup separate from errors so the UI doesn't
// flag a successful run as needing attention.
func TestFullBackupRecordsItsReasonNotAnError(t *testing.T) {
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	c := newChainVM(t, s, backend)
	want := func(run protocol.BackupRun, reason string) {
		t.Helper()
		if run.Status != "succeeded" || run.Error != "" || run.FullReason != reason {
			t.Fatalf("run %s: error %q, reason %q, want %q", run.Status, run.Error, run.FullReason, reason)
		}
	}
	first := c.backup(t, 0, "")
	want(first, backupFullFirst)
	c.write(t, "write -P 7 5M 64k")
	second := c.backup(t, 1, first.RecoveryPointID)
	want(second, "")

	if err := os.Remove(filepath.Join(repo.MountPath, filepath.FromSlash(first.PointPath), "vda.qcow2")); err != nil {
		t.Fatal(err)
	}
	c.write(t, "write -P 8 6M 64k")
	damaged := c.backup(t, 0, "")
	want(damaged, backupFullDamaged)

	// The host lost what it kept to compare with.
	if err := os.RemoveAll(filepath.Join(s.dir, vmhost.JournalDir, c.vm.ID+".backup-index")); err != nil {
		t.Fatal(err)
	}
	c.write(t, "write -P 9 7M 64k")
	untracked := c.backup(t, 0, "")
	want(untracked, backupFullUntracked)

	restore := protocol.BackupRun{OperationID: "replace-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: repo.ID,
		Kind: protocol.BackupKindRestoreReplace, VMID: c.vm.ID, Status: "succeeded", Stage: restoreCommitting, CreatedAt: untracked.CreatedAt.Add(1)}
	if err := saveClusterBackupRun(s, restore); err != nil {
		t.Fatal(err)
	}
	want(c.backup(t, 0, ""), backupFullRestored)
}

// A settlement resumed from the saved run, after a lost publish reply or a restart, keeps the reason.
func TestResumedFullBackupKeepsItsReason(t *testing.T) {
	s := seedBackupMaster(t)
	_, backend := testNFSCBTBackend(t, s)
	c := newChainVM(t, s, backend)
	cmd, run, _ := c.attempt(t)
	run.Status, run.Stage, run.ManifestSHA256 = "pending", "publication", ""
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	result := reconcilePublishedBackupNow(t.Context(), s, cmd, "", run.CreatedAt)
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil || result.Status != "succeeded" || run.Status != "succeeded" || run.Error != "" || run.FullReason != backupFullFirst {
		t.Fatalf("resumed backup: %+v, run %+v, %v", result, run, err)
	}
}
