// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// sharedRunsRepository registers repo-1 for a site, so new points are laid out by name.
func sharedRunsRepository(t *testing.T, s *Store) (protocol.BackupRepository, string) {
	t.Helper()
	mount := t.TempDir()
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, SiteName: "Site A", Name: "Shared", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	return repo, mount
}

// listedSeededPoint publishes a point in repo-1 and returns its entry in a fresh listing.
func listedSeededPoint(t *testing.T, s *Store, mount, pointPath, clusterID, vmID string) protocol.BackupRecoveryPoint {
	t.Helper()
	seedPublishedPointAt(t, mount, pointPath, "repo-1", clusterID, vmID)
	listing, err := s.refreshBackupListing(context.Background(), "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	point, ok := listedPoint(listing, path.Base(pointPath))
	if !ok {
		t.Fatalf("seeded point %s is not listed", pointPath)
	}
	return point
}

// foreignPointPath is where another cluster, at another site, published foreign-1.
var foreignPointPath = protocol.BackupPointPath("Site B", "Other cluster", "cluster-other", protocol.BackupLayoutVMs, "app", "vm-foreign", "foreign-1")

func manifestCount(t *testing.T, mount string) int {
	t.Helper()
	count := 0
	if err := filepath.WalkDir(mount, func(_ string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Name() == "manifest.json" {
			count++
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return count
}

// restoreReadsPoint runs the restore read path: the digest-bound manifest check and the
// artifact copy from the point's own folder.
func restoreReadsPoint(t *testing.T, s *Store, repo protocol.BackupRepository, point protocol.BackupRecoveryPoint) {
	t.Helper()
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _, err := validatedBackupRestoreManifest(context.Background(), s, repo, point.Path, point.ManifestSHA256)
	if err != nil {
		t.Fatalf("%s manifest: %v", point.ID, err)
	}
	dir := t.TempDir()
	if err := backend.CopyPoint(context.Background(), point.Path, dir, manifest); err != nil {
		t.Fatalf("%s copy: %v", point.ID, err)
	}
	for _, disk := range manifest.Disks {
		if _, err := os.Stat(filepath.Join(dir, disk.Filename)); err != nil {
			t.Fatalf("%s artifact %s not restored: %v", point.ID, disk.Filename, err)
		}
	}
}

// A backup-now in a VM-only cluster publishes under vms/, in a folder named by its reservation time.
func TestBackupNowPublishesUnderVMsInADatedFolder(t *testing.T) {
	s := seedBackupMaster(t)
	s.State.ClusterName = "Rack 1"
	repo, mount := sharedRunsRepository(t, s)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	stoppedBackupSource(t, s, vm)
	cmd := protocol.Command{OperationID: "nested-1", Kind: protocol.BackupKindBackupNow,
		VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID}}
	result, err := runTestBackup(t, context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("backup: %+v, %v", result, err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	want := protocol.BackupPointPath("Site A", "Rack 1", s.State.ClusterID, protocol.BackupLayoutVMs, vm.Name, vm.ID, protocol.BackupPointID(run.CreatedAt, s.State.HostID+"/"+cmd.OperationID))
	if run.PointPath != want || run.RecoveryPointID != path.Base(want) || !strings.HasPrefix(run.RecoveryPointID, run.CreatedAt.UTC().Format("20060102T150405Z")+"-") {
		t.Fatalf("run = %+v; want path %q", run, want)
	}
	if _, err := os.Stat(filepath.Join(mount, filepath.FromSlash(want), "manifest.json")); err != nil {
		t.Fatalf("point not published at %s: %v", want, err)
	}
	if _, err := os.Lstat(filepath.Join(mount, cmd.OperationID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("new point also published flat: %v", err)
	}
	nested, err := refreshedPoint(context.Background(), s, repo.ID, run.RecoveryPointID)
	if err != nil || nested.Path != want {
		t.Fatalf("catalog point %+v, %v", nested, err)
	}
	restoreReadsPoint(t, s, repo, nested)
}

func TestBackupRetryAfterVMRenamePublishesOnePoint(t *testing.T) {
	s := seedBackupMaster(t)
	s.State.ClusterName = "Rack 1"
	repo, mount := sharedRunsRepository(t, s)
	seedCoreVM(t, s, "vm-1", "Before rename")
	cmd := protocol.Command{OperationID: "rename-retry", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", Name: "Before rename", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID}}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatal(err)
	}
	reserved, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if want := protocol.BackupPointPath("Site A", "Rack 1", s.State.ClusterID, protocol.BackupLayoutVMs, "Before rename", "vm-1",
		protocol.BackupPointID(reserved.CreatedAt, s.State.HostID+"/"+cmd.OperationID)); reserved.PointPath != want {
		t.Fatalf("reserved path %q, want %q", reserved.PointPath, want)
	}
	// The first attempt published before its reply was lost; then the VM was renamed.
	seedPublishedPointAt(t, mount, reserved.PointPath, repo.ID, s.State.ClusterID, "vm-1")
	renamed := cmd
	renamedVM := *cmd.VM
	renamedVM.Name = "After rename"
	renamed.VM = &renamedVM
	result, err := executeBackupNow(context.Background(), s, renamed, time.Now().UTC())
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("retry: %+v, %v", result, err)
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.PointPath != reserved.PointPath || run.Status != "succeeded" {
		t.Fatalf("retried run %+v, %v", run, err)
	}
	if point, err := refreshedPoint(context.Background(), s, repo.ID, reserved.RecoveryPointID); err != nil || point.Path != reserved.PointPath {
		t.Fatalf("catalog point %+v, %v", point, err)
	}
	if n := manifestCount(t, mount); n != 1 {
		t.Fatalf("rename produced %d points", n)
	}
}

// A scheduled occurrence's folder is named by its slot: preparing it again, later and after its
// reservation was lost, or once it is reserved, names the same folder.
func TestScheduledOccurrenceRetryKeepsItsFolder(t *testing.T) {
	s := seedBackupMaster(t)
	s.State.ClusterName = "Rack 1"
	sharedRunsRepository(t, s)
	seedCoreVM(t, s, "vm-1", "guest")
	policy := testPolicy()
	policy.ClusterID = s.State.ClusterID
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	slot := time.Date(2026, 11, 30, 2, 0, 0, 0, time.UTC)
	prepare := func() protocol.BackupRun {
		t.Helper()
		run, err := buildOccurrenceRun(policy, "vm-1", slot, "reserved", "pending", "")
		if err != nil {
			t.Fatal(err)
		}
		prepared, _, err := prepareScheduledBackupRun(s, run, nil)
		if err != nil {
			t.Fatal(err)
		}
		return prepared
	}
	first := prepare()
	want := "Site A/Rack 1/vms/guest/" + protocol.BackupPointID(slot, s.State.HostID+"/"+first.OperationID)
	if first.PointPath != want || first.RecoveryPointID != path.Base(want) || !strings.HasPrefix(first.RecoveryPointID, "20261130T020000Z-") {
		t.Fatalf("prepared run %+v, want path %q", first, want)
	}
	if again := prepare(); again.PointPath != first.PointPath || again.RecoveryPointID != first.RecoveryPointID {
		t.Fatalf("a lost reservation prepared again names %q, then %q", first.PointPath, again.PointPath)
	}
	if _, err := ReserveClusterBackupRun(s, first); err != nil {
		t.Fatal(err)
	}
	seedCoreVM(t, s, "vm-1", "renamed")
	if retried := prepare(); retried.PointPath != first.PointPath || retried.RecoveryPointID != first.RecoveryPointID {
		t.Fatalf("a retried occurrence names %q, then %q", first.PointPath, retried.PointPath)
	}
}

func TestRestoreAsNewOfForeignPointReadsItsPath(t *testing.T) {
	s := seedBackupMaster(t)
	repo, mount := sharedRunsRepository(t, s)
	foreign := listedSeededPoint(t, s, mount, foreignPointPath, "cluster-other", "vm-foreign")
	cmd := protocol.Command{OperationID: "restore-foreign", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: repo.ID, RecoveryPointID: foreign.ID,
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "From the bank", StorageID: "storage-1", HostID: s.State.HostID}}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatalf("restore-as-new of a foreign point refused: %v", err)
	}
	// The host binds the point when it starts the restore.
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err == nil {
		err = bindRestorePoint(context.Background(), s, cmd, &run)
	}
	if err != nil {
		t.Fatal(err)
	}
	if run, err = loadClusterBackupRun(s, cmd.OperationID); err != nil || run.PointPath != foreign.Path || run.ManifestSHA256 != foreign.ManifestSHA256 {
		t.Fatalf("restore run %+v, %v", run, err)
	}
	// The pin is this cluster's own; it never reaches the origin cluster.
	if pins := s.pointsInUse(); !pins[foreign.ID] {
		t.Fatalf("restore pin %v, %v", pins, err)
	}
	restoreReadsPoint(t, s, repo, foreign)
}

func TestOrphanCleanupDeletesNestedOwnPoint(t *testing.T) {
	s := seedBackupMaster(t)
	s.State.ClusterName = "Rack 1"
	repo, mount := sharedRunsRepository(t, s)
	own := protocol.BackupPointPath("Site A", "Rack 1", s.State.ClusterID, protocol.BackupLayoutVMs, "gone", "vm-gone", "gone-1")
	listedSeededPoint(t, s, mount, own, s.State.ClusterID, "vm-gone")
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: ptr(orphanCommand("clean-own", orphanRequest([]string{"vm-gone"}, 1, 0, false)))})
	if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
		t.Fatalf("orphan cleanup: %+v", response)
	}
	rec, err := loadOrphanCleanup(s, "clean-own")
	if err != nil || len(rec.Points) != 1 || rec.Points[0].Path != own || rec.Points[0].Status != "deleted" {
		t.Fatalf("cleanup record %+v, %v", rec, err)
	}
	if _, err := os.Stat(filepath.Join(mount, filepath.FromSlash(own))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nested own point survived cleanup: %v", err)
	}
	// A resumed plan confirms the point is gone at its recorded path, not at the root.
	rec.Points[0].Status = "pending"
	if err := deleteOrphanedPoint(context.Background(), s, mustOpenBackend(t, s, repo), testListing(s), rec.Request, &rec.Points[0]); err != nil || rec.Points[0].Status != "deleted" {
		t.Fatalf("resumed delete %+v, %v", rec.Points[0], err)
	}
}

func mustOpenBackend(t *testing.T, s *Store, repo protocol.BackupRepository) backupRepositoryStorage {
	t.Helper()
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

// seedCoreVM records vmID under name in Core's cluster VM state.
func seedCoreVM(t *testing.T, s *Store, vmID, name string) {
	t.Helper()
	vm := *clusterVMTestSpec(vmID, s.State.HostID)
	vm.ClusterID, vm.Name = s.State.ClusterID, name
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm}}}); err != nil {
		t.Fatal(err)
	}
}

func TestBackupReservationPathUsesCoreVMName(t *testing.T) {
	s := seedBackupMaster(t)
	s.State.ClusterName = "Rack 1"
	repo, _ := sharedRunsRepository(t, s)
	seedCoreVM(t, s, "vm-1", "Core name")
	cmd := protocol.Command{OperationID: "core-name", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", Name: "Controller name", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID}}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil || run.PointPath != protocol.BackupPointPath("Site A", "Rack 1", s.State.ClusterID, protocol.BackupLayoutVMs, "Core name", "vm-1",
		protocol.BackupPointID(run.CreatedAt, s.State.HostID+"/"+cmd.OperationID)) {
		t.Fatalf("reserved run %+v, %v", run, err)
	}
}

func TestBackupReservationWithoutRepositoryRecordSavesNoRun(t *testing.T) {
	s := seedBackupMaster(t)
	seedCoreVM(t, s, "vm-1", "guest")
	cmd := protocol.Command{OperationID: "no-repo", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", Name: "guest", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-missing"}}
	if err := ensureBackupRunReserved(s, cmd); err == nil {
		t.Fatal("reservation without a repository record succeeded")
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err == nil {
		t.Fatalf("failed reservation saved a run: %+v", run)
	}
}
