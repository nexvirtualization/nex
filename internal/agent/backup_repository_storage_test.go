// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestFilesystemBackupBoundaryRejectsIncompleteAndCorruptPoints(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-good")
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(mount, testBackupFolder, "point-incomplete"), 0700); err != nil {
		t.Fatal(err)
	}
	scan, err := scanBackupRepository(context.Background(), s, backend, "repo-1")
	if err != nil || len(scan.Points) != 1 || scan.Points[0].ID != "point-good" {
		t.Fatalf("walk included incomplete point: %+v, %v", scan, err)
	}
	if _, _, err := backend.StatPoint(context.Background(), testBackupPointPath("cluster-1", "point-incomplete")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a folder without a manifest is not a point: %v", err)
	}
	if err := os.WriteFile(filepath.Join(mount, testBackupFolder, "point-good", "vda.qcow2"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backend.StatPoint(context.Background(), testBackupPointPath("cluster-1", "point-good")); err == nil {
		t.Fatal("corrupt point was readable")
	}
	// A damaged point of this cluster can still be deleted.
	if err := backend.Delete(context.Background(), testBackupPointPath("cluster-1", "point-good")); err != nil {
		t.Fatalf("damaged own point: %v", err)
	}
}

// The real guest and the native snapshot operation are simulated. The image,
// indexing, read-back and restore checks still use the actual QEMU tools.
func stubBackupSnapshot(t *testing.T) {
	t.Helper()
	setAgentSeam(t, &backupSnapshotDrive, func(context.Context, *Store, *vmhost.ManagedEngine, protocol.Command, uint64) (protocol.Result, error) {
		return protocol.Result{Status: "succeeded"}, nil
	})
	setAgentSeam(t, &backupSnapshotRoom, func(context.Context, *Store, *vmhost.ManagedEngine, protocol.VMCreateSpec) string { return "" })
	setAgentSeam(t, &openBackupSnapshot, func(e *vmhost.ManagedEngine, ctx context.Context, id, run, mode, dir string) (vmhost.BackupSnapshot, error) {
		vm, err := e.VMDefinition(id)
		if err != nil {
			return vmhost.BackupSnapshot{}, err
		}
		disks, err := e.BackupDiskSources(id)
		if err != nil {
			return vmhost.BackupSnapshot{}, err
		}
		return vmhost.BackupSnapshot{VM: vm, CreatedAt: time.Now().UTC(), Disks: disks, Consistency: protocol.BackupCaptureStopped, Close: func() {}}, nil
	})
}

func runTestBackup(t *testing.T, ctx context.Context, s *Store, cmd protocol.Command, observed time.Time) (protocol.Result, error) {
	t.Helper()
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	return executeBackupNow(ctx, s, cmd, observed)
}

// stoppedBackupSource simulates libvirt but uses real QCOW2 images for
// capture, publication readback and restore.
func stoppedBackupSource(t *testing.T, s *Store, vm *protocol.VMCreateSpec) string {
	t.Helper()
	backupRequireTools(t, "qemu-img", "qemu-nbd")
	stubBackupSnapshot(t)
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := state.VMs[vm.ID]; !ok {
		if state.VMs == nil {
			state.VMs = map[string]clusterVMRecord{}
		}
		state.VMs[vm.ID] = clusterVMRecord{ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Epoch: 1, Spec: *vm}
		if err := saveClusterVMs(s, state); err != nil {
			t.Fatal(err)
		}
	}
	disk := filepath.Join(t.TempDir(), "source.qcow2")
	backupRunCmd(t, "", "qemu-img", "create", "-f", "qcow2", disk, "1G")
	writeSnapshotTestVMJournalWithDisk(t, s, vm, disk)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(`#!/bin/sh
case " $* " in
*' dumpxml '*) echo '<domain type="kvm"><name>test</name></domain>';;
*' checkpoint-list '*) echo;;
*) echo 'shut off';;
esac
`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return disk
}

// A backup job submits online capture for all its VMs. One that is shut off is backed up stopped,
// and the stopped point answers the online request, also when publication's reply was lost and
// the run settles from the published manifest.
func TestOnlineRequestForAShutOffVMPublishesAStoppedPoint(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	disk := stoppedBackupSource(t, s, vm)
	previous := publishFilesystemBackupPoint
	publishFilesystemBackupPoint = func(ctx context.Context, root, pointPath string, manifest protocol.BackupManifest, files map[string]string, streams ...vmhost.BackupStream) (string, error) {
		if _, err := vmhost.PublishBackupRecoveryPoint(ctx, root, pointPath, manifest, files, streams...); err != nil {
			return "", err
		}
		return "", errors.Join(vmhost.ErrBackupPublishUncertain, errors.New("repository parent sync reply lost after publication"))
	}
	t.Cleanup(func() { publishFilesystemBackupPoint = previous })
	cmd := protocol.Command{OperationID: "online-shut-off", Kind: protocol.BackupKindBackupNow,
		VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: protocol.BackupCaptureOnline}}
	result, err := runTestBackup(t, context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("online request for a shut-off VM: %+v, %v", result, err)
	}
	point, err := refreshedPoint(context.Background(), s, "repo-1", runPoint(t, s, cmd.OperationID))
	if err != nil || point.Consistency != protocol.BackupCaptureStopped {
		t.Fatalf("catalog point %+v, %v; want a stopped point", point, err)
	}
	if err := os.Remove(disk); err != nil {
		t.Fatal(err)
	}
	backend := filesystemBackupStorage{repo: protocol.BackupRepository{ID: point.RepositoryID, ClusterID: point.ClusterID, MountPath: mount}, readVerified: true}
	ctx := context.Background()
	manifest, digest, err := backend.StatPoint(ctx, point.Path)
	if err != nil || digest != point.ManifestSHA256 || manifest.CBT == nil || manifest.CBT.Depth != 0 {
		t.Fatalf("baseline manifest unavailable: %s, %v", digest, err)
	}
	staging := t.TempDir()
	if err := backend.CopyPoint(ctx, point.Path, staging, manifest); err != nil {
		t.Fatal(err)
	}
	backupRunCmd(t, staging, "qemu-img", "check", manifest.Disks[0].Filename)
}

func TestFilesystemPostRenameErrorReconcilesPublishedPoint(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	stoppedBackupSource(t, s, vm)
	previous := publishFilesystemBackupPoint
	publishFilesystemBackupPoint = func(ctx context.Context, root, pointPath string, manifest protocol.BackupManifest, files map[string]string, streams ...vmhost.BackupStream) (string, error) {
		if _, err := vmhost.PublishBackupRecoveryPoint(ctx, root, pointPath, manifest, files, streams...); err != nil {
			return "", err
		}
		return "", errors.Join(vmhost.ErrBackupPublishUncertain, errors.New("repository parent sync reply lost after publication"))
	}
	t.Cleanup(func() { publishFilesystemBackupPoint = previous })
	cmd := protocol.Command{OperationID: "post-rename-error", Kind: protocol.BackupKindBackupNow,
		VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	result, err := runTestBackup(t, context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("published point reported failed after lost sync reply: %+v, %v", result, err)
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.Status != "succeeded" {
		t.Fatalf("published run was not settled: %+v, %v", run, err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", runPoint(t, s, cmd.OperationID)); err != nil {
		t.Fatalf("published point missing from catalog: %v", err)
	}
	publishFilesystemBackupPoint = func(ctx context.Context, root, pointPath string, manifest protocol.BackupManifest, files map[string]string, streams ...vmhost.BackupStream) (string, error) {
		streams[0].Capture = func(context.Context, io.WriterAt) error { return errors.New("capture failed") }
		return vmhost.PublishBackupRecoveryPoint(ctx, root, pointPath, manifest, files, streams...)
	}
	cmd.OperationID = "pre-rename-error"
	result, err = runTestBackup(t, context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "failed" {
		t.Fatalf("prepublication error remained unsettled: %+v, %v", result, err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil || run.Status != "failed" {
		t.Fatalf("prepublication run was not settled: %+v, %v", run, err)
	}
	if _, err := os.Lstat(filepath.Join(mount, filepath.FromSlash(run.PointPath))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prepublication error left a point: %v", err)
	}
	publishFilesystemBackupPoint = func(context.Context, string, string, protocol.BackupManifest, map[string]string, ...vmhost.BackupStream) (string, error) {
		return "", errors.Join(vmhost.ErrBackupPublishUncertain, errors.New("rename reply lost before publication"))
	}
	cmd.OperationID = "uncertain-no-point"
	result, err = runTestBackup(t, context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "failed" {
		t.Fatalf("absent uncertain publication remained unsettled: %+v, %v", result, err)
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.Status != "failed" {
		t.Fatalf("absent publication run was not terminal: %+v, %v", run, err)
	}
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatalf("abort fence blocked catalog rebuild: %v", err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", runPoint(t, s, cmd.OperationID)); !errors.Is(err, errBackupNotListed) {
		t.Fatalf("abort fence became a catalog point: %v", err)
	}
	fenced := runPointPath(t, s, cmd.OperationID)
	staging := filepath.Join(mount, filepath.FromSlash(path.Dir(fenced)), ".staging-"+path.Base(fenced))
	if err := os.WriteFile(filepath.Join(mount, filepath.FromSlash(fenced)), []byte("nex-backup-abort:"), 0600); err != nil {
		t.Fatal(err)
	}
	repo, err := GetClusterBackupRepository(s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.(filesystemBackupStorage).Abort(context.Background(), fenced); err != nil {
		t.Fatalf("interrupted fence did not resume: %v", err)
	}
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatalf("resumed fence blocked catalog rebuild: %v", err)
	}
	if err := os.Mkdir(staging, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staging, filepath.Join(mount, filepath.FromSlash(fenced))); err == nil {
		t.Fatal("late publication replaced the abort fence")
	}
	if err := backend.(filesystemBackupStorage).Abort(context.Background(), runPointPath(t, s, "post-rename-error")); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("abort accepted a cataloged published point: %v", err)
	}
	if err := backend.(filesystemBackupStorage).Abort(context.Background(), fenced); err != nil {
		t.Fatalf("abort retry refused its fenced staging directory: %v", err)
	}
	if _, err := os.Lstat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fenced staging directory remained: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(mount, filepath.FromSlash(path.Dir(fenced)), "foreign-fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := backend.(filesystemBackupStorage).Abort(context.Background(), path.Dir(fenced)+"/foreign-fifo"); err == nil {
		t.Fatal("abort accepted a foreign FIFO")
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	if err == nil {
		peer.Restricted = &clusterRestrictedRecord{Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason, Since: time.Now().UTC()}
		err = saveClusterPeer(s, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.(filesystemBackupStorage).Abort(context.Background(), testBackupPointPath("cluster-1", "restricted-abort")); err == nil || err.Error() != clusterSupersededReason {
		t.Fatalf("restricted host reached the repository before refusal: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(mount, testBackupFolder, "restricted-abort")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restricted host changed the repository: %v", err)
	}
}

func TestBackupHealthSaveMergesCurrentRecordAndRejectsChangedIdentity(t *testing.T) {
	s := seedBackupMaster(t)
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	stale := repo
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		t.Fatal(err)
	}
	current := state.Repositories[repo.ID]
	current.Name = "Renamed"
	state.Repositories[repo.ID] = current
	if err := saveClusterBackupRepositories(s, state); err != nil {
		t.Fatal(err)
	}
	stale.Health = protocol.BackupRepositoryHealth{Status: "offline", ObservedAt: time.Now().UTC()}
	if err := saveClusterBackupRepositoryAccess(s, stale); err != nil {
		t.Fatal(err)
	}
	state, err = loadClusterBackupRepositories(s)
	if err != nil || state.Repositories[repo.ID].Name != "Renamed" || state.Repositories[repo.ID].Health.Status != "offline" {
		t.Fatalf("stale observation overwrote current registration: %+v, %v", state.Repositories[repo.ID], err)
	}
	current = state.Repositories[repo.ID]
	changed := *current.Identity
	changed.FilesystemID = "different"
	current.Identity = &changed
	state.Repositories[repo.ID] = current
	if err := saveClusterBackupRepositories(s, state); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRepositoryAccess(s, stale); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("stale identity observation accepted: %v", err)
	}
	stale.Identity = current.Identity
	current.Health = protocol.BackupRepositoryHealth{Status: "online", ObservedAt: stale.Health.ObservedAt.Add(time.Second)}
	state.Repositories[repo.ID] = current
	if err := saveClusterBackupRepositories(s, state); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRepositoryAccess(s, stale); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("older health observation accepted: %v", err)
	}
}

// Pruning, protection and rebuild need only manifests and artifact sizes.
// Restores still hash every artifact.
func TestFilesystemMetadataReadsSkipArtifactContent(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1")
	if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	// Same-size content change: only a hashing read can detect it.
	if err := os.WriteFile(filepath.Join(mount, testBackupFolder, "point-1", "vda.qcow2"), bytes.Repeat([]byte("x"), len(seedDiskPayload)), 0600); err != nil {
		t.Fatal(err)
	}
	if listing, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil || len(listing.Points) != 1 {
		t.Fatalf("the listing hashed artifact content: %v %v", listing, err)
	}
	repo, err := GetClusterBackupRepository(s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := copyBackupPoint(t, backend, "point-1"); err == nil {
		t.Fatal("restore copy accepted changed artifact content")
	}
	if _, err := SetClusterBackupPointProtected(s, protocol.ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1"}); err != nil {
		t.Fatalf("protection hashed artifact content: %v", err)
	}
	if err := backend.Delete(context.Background(), testBackupPointPath("cluster-1", "point-1")); err != nil {
		t.Fatalf("prune hashed artifact content: %v", err)
	}
}

// copyBackupPoint copies a point's artifacts as restore does; the copy verifies every digest.
func copyBackupPoint(t *testing.T, backend backupRepositoryStorage, id string) error {
	manifest, _, err := backend.StatPoint(context.Background(), testBackupPointPath("cluster-1", id))
	if err != nil {
		return err
	}
	return backend.CopyPoint(context.Background(), testBackupPointPath("cluster-1", id), t.TempDir(), manifest)
}

// A catalog rebuilt from the repository alone recovers each point's creating
// policy from its manifest, so retention still prunes those points.
func TestCatalogRebuildRestoresPolicyIDForRetention(t *testing.T) {
	s := seedBackupMaster(t)
	mount := seedFlowRepository(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	for id, policy := range map[string]string{"old": "policy-1", "new": "policy-1", "manual": ""} {
		seedPublishedPoint(t, mount, "repo-1", s.State.ClusterID, id)
		name := filepath.Join(mount, testBackupFolder, id, "manifest.json")
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var manifest protocol.BackupManifest
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		manifest.PolicyID = policy
		manifest.CapturedAt = now.Add(-time.Hour)
		if id == "new" {
			manifest.CapturedAt = now
		}
		if raw, err = json.Marshal(manifest); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"old": "policy-1", "new": "policy-1", "manual": ""} {
		if point, err := refreshedPoint(context.Background(), s, "repo-1", id); err != nil || point.PolicyID != want {
			t.Fatalf("rebuilt %s policy %q: %v", id, point.PolicyID, err)
		}
	}
	if err := pruneTestSource(context.Background(), s, "repo-1", "vm-1", "policy-1", protocol.BackupRetention{KeepLatest: 1}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "old"); !errors.Is(err, errBackupNotListed) {
		t.Fatal("rebuilt policy point was not pruned:", err)
	}
	for _, id := range []string{"new", "manual"} {
		if _, err := refreshedPoint(context.Background(), s, "repo-1", id); err != nil {
			t.Fatalf("retention pruned %s: %v", id, err)
		}
	}
}

func restoreFilesystemTestBackend(t *testing.T, s *Store, mount string) filesystemBackupStorage {
	t.Helper()
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", SiteName: "site-a", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	return backend.(filesystemBackupStorage)
}

// A hung share must not hold the cluster-wide authority lock: mount inspection and
// reads happen before it, and it covers only the commit.
func TestFilesystemDeleteAndAbortReachTheMountOutsideClusterPeerMu(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	seedPublishedPointAt(t, mount, "site-a/cluster-1/vms/app/point-a", "repo-1", "cluster-1", "vm-1")
	backend := restoreFilesystemTestBackend(t, s, mount)
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	previous, previousRead := verifyBackupRepository, verifyBackupRepositoryRead
	t.Cleanup(func() { verifyBackupRepository, verifyBackupRepositoryRead = previous, previousRead })
	var calls, held int
	observe := func() {
		calls++
		if !clusterPeerMu.TryLock() {
			held++
			return
		}
		clusterPeerMu.Unlock()
	}
	verifyBackupRepository = func(ctx context.Context, repo protocol.BackupRepository) error {
		observe()
		return previous(ctx, repo)
	}
	verifyBackupRepositoryRead = func(ctx context.Context, repo protocol.BackupRepository) error {
		observe()
		return previousRead(ctx, repo)
	}
	if err := backend.Abort(context.Background(), "site-a/cluster-1/vms/app/point-lost"); err != nil {
		t.Fatal(err)
	}
	if err := backend.Delete(context.Background(), "site-a/cluster-1/vms/app/point-a"); err != nil {
		t.Fatal(err)
	}
	if calls == 0 || held != 0 {
		t.Fatalf("mount checks: %d calls, %d ran under clusterPeerMu", calls, held)
	}
}

func TestReadBoundedBackupFileRefusesOversizeAndSymlinks(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(file, bytes.Repeat([]byte("x"), 11), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedBackupFile(file, 10); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("oversize file read: %v", err)
	}
	if raw, err := readBoundedBackupFile(file, 11); err != nil || len(raw) != 11 {
		t.Fatalf("file at the limit refused: %v", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedBackupFile(link, 100); err == nil {
		t.Fatal("symlink followed")
	}
}

// sharedTreeOwnPath and its siblings name the shared-repository fixture: this cluster's points,
// another cluster's, and points of earlier builds' layouts. Every repository kind's fake lays it
// out the same way, so checkSharedBackupTreeWalk proves each kind reads it identically.
func sharedTreeOwnPath(s *Store, id string) string {
	return "site-a/" + protocol.BackupNameSegment(s.State.ClusterName, s.State.ClusterID) + "/vms/app/" + id
}

const (
	sharedTreeForeignCluster = "cluster-b"
	sharedTreeForeignDir     = "site-b/cluster-b/vms/app"
	// sharedTreeOldPath is a point of the four-segment layout of earlier builds.
	sharedTreeOldPath = "site-a/old/app/point-old"
)

// seedOldLayoutPoint moves a published point into a legacy layout that Core can't write directly.
func seedOldLayoutPoint(t *testing.T, mount, oldPath, repoID, clusterID, vmID string) {
	t.Helper()
	staged := t.TempDir()
	id := path.Base(oldPath)
	seedPublishedPointAt(t, staged, testBackupPointPath(clusterID, id), repoID, clusterID, vmID)
	target := filepath.Join(mount, filepath.FromSlash(oldPath))
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(testBackupPointDir(staged, clusterID, id), target); err != nil {
		t.Fatal(err)
	}
}

// seedSharedBackupTree lays the fixture out on a filesystem mount:
//   - point-legacy and sharedTreeOldPath: points of this cluster in the flat and four-segment
//     layouts of earlier builds, which are not read;
//   - <own>/point-own: readable; <own>/point-bad: corrupt manifest (an own problem);
//     <own>/point-gone: a folder without a manifest (nothing to catalogue);
//   - site-b/cluster-b/app/point-foreign: readable; point-broken: missing artifact;
//     .staging-point-wip: an unfinished publish (both skipped);
//   - noise the walk ignores: a hidden work folder, a folder failing the name rule, a file,
//     and a stray object beside the subfolders of site-a, a site folder named like a point ID.
func seedSharedBackupTree(t *testing.T, s *Store, mount string) {
	t.Helper()
	seedOldLayoutPoint(t, mount, "point-legacy", "repo-old", s.State.ClusterID, "vm-1")
	seedOldLayoutPoint(t, mount, sharedTreeOldPath, "repo-old", s.State.ClusterID, "vm-1")
	for _, id := range []string{"point-own", "point-bad"} {
		seedPublishedPointAt(t, mount, sharedTreeOwnPath(s, id), "repo-1", s.State.ClusterID, "vm-1")
	}
	for _, id := range []string{"point-foreign", "point-broken"} {
		seedPublishedPointAt(t, mount, sharedTreeForeignDir+"/"+id, "repo-b", sharedTreeForeignCluster, "vm-b")
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(mount, name)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(mount, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(sharedTreeOwnPath(s, "point-bad")+"/manifest.json", "{")
	if err := os.Remove(filepath.Join(mount, sharedTreeForeignDir, "point-broken", "vda.qcow2")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{sharedTreeOwnPath(s, "point-gone"), sharedTreeForeignDir + "/.staging-point-wip", ".nex-backup-work/op-1", "bad:name/cluster/vm/point-x"} {
		if err := os.MkdirAll(filepath.Join(mount, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	write("notes.txt", "hello")
	write("site-a/.DS_Store", "x")
}

// checkSharedBackupTreeWalk asserts the walk of the shared-repository fixture.
func checkSharedBackupTreeWalk(t *testing.T, s *Store, backend backupRepositoryStorage) {
	t.Helper()
	scan, err := scanBackupRepository(context.Background(), s, backend, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]protocol.BackupRecoveryPoint{}
	for _, point := range scan.Points {
		if point.RepositoryID != "repo-1" || point.Valid() != nil {
			t.Fatalf("invalid walked point %+v", point)
		}
		got[point.ID] = point
	}
	want := map[string][2]string{
		"point-own":     {sharedTreeOwnPath(s, "point-own"), s.State.ClusterID},
		"point-foreign": {sharedTreeForeignDir + "/point-foreign", sharedTreeForeignCluster},
		"point-broken":  {sharedTreeForeignDir + "/point-broken", sharedTreeForeignCluster},
	}
	if len(got) != len(want) {
		t.Fatalf("walked points %+v", scan.Points)
	}
	for id, w := range want {
		if point := got[id]; point.Path != w[0] || point.ClusterID != w[1] {
			t.Fatalf("point %s = %+v, want path %s cluster %s", id, point, w[0], w[1])
		}
	}
	// point-bad is this cluster's and unreadable, so the walk is incomplete; point-broken's
	// manifest reads, so it is listed as damaged.
	if !scan.Incomplete || got["point-broken"].Unrestorable != "damaged" || got["point-foreign"].Unrestorable != "" {
		t.Fatalf("incomplete %v, points %+v", scan.Incomplete, scan.Points)
	}
}

// The walk takes a point's owner from its manifest, then from its folder: a point whose
// manifest cannot be read is own only inside this cluster's <site>/<cluster>/ folder, and a
// record nesting a manifest names no owner. A delete intent an earlier build left is ignored.
// A protect marker that is not a regular file is never opened and its point is skipped. An
// unreadable point that may be this cluster's leaves the walk incomplete; another cluster's does not.
func TestBackupRepositoryWalkDecidesOwnersAndRefusesSpecialMarkers(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	seedSharedBackupTree(t, s, mount)
	backend := restoreFilesystemTestBackend(t, s, mount)
	sameClusterName := "site-b/" + protocol.BackupNameSegment(s.State.ClusterName, s.State.ClusterID) + "/vms/app/point-samename"
	tombstone := sharedTreeForeignDir + "/point-tomb"
	for pointPath, manifest := range map[string]string{sameClusterName: "{", tombstone: `{"manifest":{"cluster_id":"` + s.State.ClusterID + `"}}`} {
		seedPublishedPointAt(t, mount, pointPath, "repo-1", "cluster-x", "vm-1")
		if err := os.WriteFile(filepath.Join(mount, filepath.FromSlash(pointPath), "manifest.json"), []byte(manifest), 0600); err != nil {
			t.Fatal(err)
		}
	}
	own := sharedTreeOwnPath(s, "point-own")
	if err := os.WriteFile(filepath.Join(mount, filepath.FromSlash(path.Dir(own)), ".nex-delete-point-own"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	fifo := sharedTreeOwnPath(s, "point-fifo")
	seedPublishedPointAt(t, mount, fifo, "repo-1", s.State.ClusterID, "vm-1")
	if err := syscall.Mkfifo(filepath.Join(mount, filepath.FromSlash(fifo), protocol.BackupProtectMarkerName), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(mount, sharedTreeForeignDir, "point-foreign", protocol.BackupProtectMarkerName)); err != nil {
		t.Fatal(err)
	}
	scan, err := scanBackupRepository(context.Background(), s, backend, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	// point-bad, point-fifo, point-foreign behind its symlinked marker, point-samename and
	// point-tomb are skipped; point-broken is listed as damaged.
	if len(scan.Points) != 2 || scan.Points[0].Path != own && scan.Points[1].Path != own || !scan.Incomplete {
		t.Fatalf("points %+v, incomplete %v", scan.Points, scan.Incomplete)
	}
	for _, ownPoint := range []string{fifo, sharedTreeOwnPath(s, "point-bad")} {
		if err := os.RemoveAll(filepath.Join(mount, filepath.FromSlash(ownPoint))); err != nil {
			t.Fatal(err)
		}
	}
	if scan, err = scanBackupRepository(context.Background(), s, backend, "repo-1"); err != nil || scan.Incomplete {
		t.Fatalf("another cluster's unreadable points made the walk incomplete: %+v, %v", scan, err)
	}
}

// A walk over an SFTP repository reads every point over one connection.
func TestSFTPRepositoryWalkUsesOneConnection(t *testing.T) {
	root := t.TempDir()
	s, repo := testSFTPRepository(t, root)
	for i := range 5 {
		seedPublishedPointAt(t, root, sharedTreeOwnPath(s, fmt.Sprintf("point-%d", i)), "repo-1", s.State.ClusterID, "vm-1")
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	before := testSFTPConnections.Load()
	scan, err := scanBackupRepository(context.Background(), s, backend, "repo-1")
	if err != nil || len(scan.Points) != 5 {
		t.Fatalf("walk %+v, %v", scan, err)
	}
	if opened := testSFTPConnections.Load() - before; opened != 1 {
		t.Fatalf("walk opened %d connections", opened)
	}
}

const (
	backupTestRadarrID = "00000000-0000-4000-8000-0000000000a1"
	backupTestSonarrID = "00000000-0000-4000-8000-0000000000a2"
)

// backupTestApplication is an application whose SECRET answer is a password.
func backupTestApplication(id, name string) protocol.Application {
	compose := strings.Replace(appsCompose, "    PORT: Web port\n", "    PORT: Web port\n    SECRET: {label: Secret, type: password}\n", 1) +
		"    environment:\n      SECRET: ${SECRET}\n"
	return protocol.Application{ID: id, Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose, Folder: protocol.StorageFolder(name, id),
		Settings: protocol.AppSettings{Name: name, Copies: 1, Answers: map[string]string{"PORT": "8080", "SECRET": "hunter2-long"},
			Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: protocol.AppStorageHost}}}}
}

// seedAppPointAt publishes an application point at a repo-relative path, with one folder file
// per variable under volumes/, laid out as a capture publishes it.
func seedAppPointAt(t *testing.T, mount, pointPath, repoID, clusterID string, app protocol.Application, folders map[string]string) {
	t.Helper()
	dir := filepath.Join(mount, filepath.FromSlash(pointPath))
	if err := os.MkdirAll(filepath.Join(dir, "volumes"), 0755); err != nil {
		t.Fatal(err)
	}
	record, sum := protocol.BackupAppRecord(app)
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestAppVersion, Kind: protocol.BackupSourceApp, RecoveryPointID: path.Base(pointPath), RepositoryID: repoID,
		ClusterID: clusterID, CapturedAt: time.Now().UTC().Truncate(time.Second), Consistency: protocol.BackupCaptureStopped,
		SourceAppID: app.ID, SourceAppName: app.Settings.Name, App: record, AppSHA256: sum, Complete: true, Success: 1,
	}
	for _, variable := range slices.Sorted(maps.Keys(folders)) {
		volume := protocol.BackupAppVolume{Variable: variable, Storage: protocol.AppStorageHost, Filename: protocol.BackupAppVolumeFilename(variable),
			Size: int64(len(folders[variable])), SHA256: sha256Hex([]byte(folders[variable])), Files: 1}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(volume.Filename)), []byte(folders[variable]), 0600); err != nil {
			t.Fatal(err)
		}
		manifest.Volumes = append(manifest.Volumes, volume)
	}
	if err := manifest.Valid(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// The walk reads <site>/<cluster>/vms|apps/<name>/<point> only, including a VM named like a type
// folder; points of earlier builds' layouts are left alone. Application points carry their
// application, never a VM.
func TestBackupRepositoryWalkReadsTypedFolders(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	backend := restoreFilesystemTestBackend(t, s, mount)
	own := "site-a/" + protocol.BackupNameSegment(s.State.ClusterName, s.State.ClusterID)
	vms := map[string]string{
		"point-typed":     own + "/vms/web/point-typed",
		"point-typed-vms": own + "/vms/vms/point-typed-vms",
	}
	for _, pointPath := range vms {
		seedPublishedPointAt(t, mount, pointPath, "repo-1", s.State.ClusterID, "vm-1")
	}
	for _, oldPath := range []string{"point-flat", own + "/web/point-old", own + "/apps/point-oldapps", own + "/vms/point-oldvms"} {
		seedOldLayoutPoint(t, mount, oldPath, "repo-1", s.State.ClusterID, "vm-1")
	}
	apps := map[string][2]string{
		"point-app":  {own + "/apps/Radarr/point-app", s.State.ClusterID},
		"point-fapp": {"site-b/cluster-b/apps/Sonarr/point-fapp", sharedTreeForeignCluster},
	}
	seedAppPointAt(t, mount, apps["point-app"][0], "repo-1", s.State.ClusterID, backupTestApplication(backupTestRadarrID, "Radarr"), map[string]string{"CONFIG": "config-tar"})
	seedAppPointAt(t, mount, apps["point-fapp"][0], "repo-b", sharedTreeForeignCluster, backupTestApplication(backupTestSonarrID, "Sonarr"), nil)
	scan, err := scanBackupRepository(context.Background(), s, backend, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	if scan.Incomplete || len(scan.Points) != len(vms)+len(apps) {
		t.Fatalf("points %+v, incomplete %v", scan.Points, scan.Incomplete)
	}
	for _, point := range scan.Points {
		if err := point.Valid(); err != nil {
			t.Fatalf("invalid walked point %+v", point)
		}
		if want, ok := vms[point.ID]; ok {
			if point.Path != want || point.SourceKind != "" || point.SourceVMID != "vm-1" || point.ClusterID != s.State.ClusterID {
				t.Fatalf("VM point %+v, want path %s", point, want)
			}
			continue
		}
		want := apps[point.ID]
		if point.Path != want[0] || point.ClusterID != want[1] || point.SourceKind != protocol.BackupSourceApp || point.SourceVMID != "" ||
			point.SourceAppID == "" || point.SourceAppName != path.Base(path.Dir(want[0])) {
			t.Fatalf("application point %+v, want %v", point, want)
		}
	}
}

// Every new point uses the typed layout, in a VM-only cluster too, and its folder is named by the
// given time. A retry of a reserved run reads the run's folder back.
func TestNewBackupPointPathTypedAndDated(t *testing.T) {
	s := seedBackupMaster(t)
	repo := protocol.BackupRepository{SiteName: "site-a"}
	cluster := "site-a/" + protocol.BackupNameSegment(ClusterName(s), s.State.ClusterID)
	at := time.Date(2026, 11, 30, 2, 0, 0, 0, time.UTC)
	got := newBackupPointPath(s, repo, protocol.BackupLayoutVMs, "web", "vm-1", "op-1", at)
	if got != cluster+"/vms/web/"+protocol.BackupPointID(at, s.State.HostID+"/op-1") || !strings.HasPrefix(path.Base(got), "20261130T020000Z-") {
		t.Fatalf("VM point in a VM-only cluster: %s", got)
	}
	// Another host running the same operation, from records that are stale, never shares the
	// VM point's staging folder or point.
	owner := s.State.HostID
	s.State.HostID = "other-host"
	if other := newBackupPointPath(s, repo, protocol.BackupLayoutVMs, "web", "vm-1", "op-1", at); other == got {
		t.Fatalf("two hosts share the point %s", other)
	}
	s.State.HostID = owner
	if got := newBackupPointPath(s, repo, protocol.BackupLayoutApps, "Radarr", backupTestRadarrID, "op-2", at); got != cluster+"/apps/Radarr/"+protocol.BackupPointID(at, "op-2") {
		t.Fatalf("application point: %s", got)
	}
	reserved := protocol.BackupRun{OperationID: "op-1", Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID, VMID: "vm-1",
		RepositoryID: "repo-1", RecoveryPointID: path.Base(got), PointPath: got, Stage: "reserved", Status: "pending", CreatedAt: at}
	if err := saveClusterBackupRun(s, reserved); err != nil {
		t.Fatal(err)
	}
	if again := newBackupPointPath(s, repo, protocol.BackupLayoutVMs, "renamed", "vm-1", "op-1", at.Add(time.Hour)); again != got {
		t.Fatalf("retry reserved %s, then %s", got, again)
	}
}
