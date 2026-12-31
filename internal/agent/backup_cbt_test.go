// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const testCBTFolder = "site/cluster-1/vms/app"

func testCBTRun(repoID string) *protocol.BackupRun {
	return &protocol.BackupRun{ClusterID: "cluster-1", VMID: "vm-1", RepositoryID: repoID, PolicyID: "policy-1", PointPath: testCBTFolder + "/next"}
}

// publishTestCBTPoint publishes a CBT point whose disk lies over its parent's, and records the
// successful run that published it.
func publishTestCBTPoint(t *testing.T, s *Store, backend backupRepositoryStorage, repo protocol.BackupRepository, id string, parent *protocol.BackupManifest, parentDigest string, generation uint64) (protocol.BackupManifest, string) {
	t.Helper()
	return publishCBTPointForPolicy(t, s, backend, repo, id, parent, parentDigest, generation, "policy-1")
}

func publishCBTPointForPolicy(t *testing.T, s *Store, backend backupRepositoryStorage, repo protocol.BackupRepository, id string, parent *protocol.BackupManifest, parentDigest string, generation uint64, policy string) (protocol.BackupManifest, string) {
	t.Helper()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(dir, "vda.qcow2")
	args := []string{"create", "-f", "qcow2", disk, "1M"}
	cbt := &protocol.BackupCBT{Checkpoint: "nex-cbt-" + id, RootID: id, DiskGeneration: generation}
	if parent != nil {
		args = []string{"create", "-f", "qcow2", "-u", "-F", "qcow2", "-b", "../" + parent.RecoveryPointID + "/vda.qcow2", disk, "1M"}
		cbt.ParentID, cbt.ParentSHA256, cbt.RootID, cbt.Depth = parent.RecoveryPointID, parentDigest, parent.CBT.RootID, parent.CBT.Depth+1
	}
	if output, err := exec.Command("qemu-img", args...).CombinedOutput(); err != nil {
		t.Fatalf("qemu-img: %v\n%s", err, output)
	}
	m := testS3Manifest(nil)
	m.RecoveryPointID, m.RepositoryID, m.PolicyID, m.Consistency, m.CBT = id, repo.ID, policy, protocol.BackupCaptureOnline, cbt
	m.CapturedAt = time.Now().UTC().Add(time.Duration(cbt.Depth) * time.Second)
	var err error
	if m.Disks[0].SHA256, m.Disks[0].Size, err = backupFileDigest(ctx, disk); err != nil {
		t.Fatal(err)
	}
	m.Disks[0].Filename = "vda.qcow2"
	pointPath := testCBTFolder + "/" + id
	digest, err := backend.Publish(ctx, pointPath, m, map[string]string{"vda.qcow2": disk})
	if err != nil {
		t.Fatalf("publish %s: %v", id, err)
	}
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "op-" + id, Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID,
		VMID: m.SourceVMID, HostID: s.State.HostID, RepositoryID: repo.ID, RecoveryPointID: id, PointPath: pointPath, PolicyID: m.PolicyID, ManifestSHA256: digest,
		Stage: "published", Status: "succeeded", CreatedAt: m.CapturedAt}); err != nil {
		t.Fatal(err)
	}
	return m, digest
}

func testNFSCBTBackend(t *testing.T, s *Store) (protocol.BackupRepository, backupRepositoryStorage) {
	t.Helper()
	mount := t.TempDir()
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, Identity: &protocol.NFSStorageIdentity{}, MountPath: mount}
	testBackupMounts.Store(mount, true)
	backupSaveRepos(t, s, repo)
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	return repo, backend
}

func TestCBTParentMissingTakesFull(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, _ := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 3)
	diskDigest := root.DiskIdentitySHA256
	vm := protocol.VMCreateSpec{ID: "vm-1"}
	if parent, _, _ := backupCBTParent(ctx, s, backend, testCBTRun(repo.ID), vm, diskDigest, 3); parent.RecoveryPointID != "root" {
		t.Fatalf("present parent was not chosen: %q", parent.RecoveryPointID)
	}
	if err := os.RemoveAll(filepath.Join(repo.MountPath, testCBTFolder, "root")); err != nil {
		t.Fatal(err)
	}
	if parent, digest, err := backupCBTParent(ctx, s, backend, testCBTRun(repo.ID), vm, diskDigest, 3); err != nil || parent.CBT != nil || digest != "" {
		t.Fatalf("a missing parent manifest was used: %q", parent.RecoveryPointID)
	}
	// The same missing files on a share that no longer answers prove nothing.
	if _, _, err := backupCBTParent(ctx, s, unreachableBackupStorage{backend}, testCBTRun(repo.ID), vm, diskDigest, 3); err == nil || !strings.HasPrefix(err.Error(), backupParentUnread) {
		t.Fatalf("a share that went away was read as a missing parent: %v", err)
	}
}

// A parent deleted while its incremental is captured (retention keeping a newer point another
// host published) fails the check made just before publishing, so no point is published, and a
// point published anyway in the moment between is never settled as a success.
func TestIncrementalWhoseParentIsDeletedIsNotPublished(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, _ := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 3)
	parent, digest, _ := backupCBTParent(ctx, s, backend, testCBTRun(repo.ID), protocol.VMCreateSpec{ID: "vm-1"}, root.DiskIdentitySHA256, 3)
	if parent.RecoveryPointID != "root" {
		t.Fatalf("parent = %q", parent.RecoveryPointID)
	}
	child := root
	child.RecoveryPointID = "child"
	child.CBT = &protocol.BackupCBT{Checkpoint: "nex-cbt-child", ParentID: "root", ParentSHA256: digest, RootID: "root", Depth: 1, DiskGeneration: 3}
	if _, err := resolveBackupCBT(ctx, backend, testCBTFolder+"/child", child); err != nil {
		t.Fatalf("a present parent was refused: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(repo.MountPath, testCBTFolder, "root")); err != nil {
		t.Fatal(err)
	}
	_, err := resolveBackupCBT(ctx, backend, testCBTFolder+"/child", child)
	if err == nil || err.Error() != "the backup root that this one builds on is missing" {
		t.Fatalf("publishing over a deleted parent = %v", err)
	}
}

// If the parent disappears between the last check and publication, settlement removes the
// orphaned incremental and fails the run so the checkpoint clears and the next backup is full.
func TestIncrementalPublishedOverDeletedParentFailsAndIsRemoved(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	seedCoreVM(t, s, "vm-1", "app")
	cmd := protocol.Command{OperationID: "cbt-orphan", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID}}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Dir(filepath.Join(repo.MountPath, run.PointPath))
	publish := func(m protocol.BackupManifest, pointPath string, args ...string) string {
		disk := filepath.Join(t.TempDir(), "vda.qcow2")
		if output, err := exec.Command("qemu-img", append(append([]string{"create", "-f", "qcow2"}, args...), disk, "1M")...).CombinedOutput(); err != nil {
			t.Fatalf("qemu-img: %v\n%s", err, output)
		}
		if m.Disks[0].SHA256, m.Disks[0].Size, err = backupFileDigest(ctx, disk); err != nil {
			t.Fatal(err)
		}
		digest, err := backend.Publish(ctx, pointPath, m, map[string]string{"vda.qcow2": disk})
		if err != nil {
			t.Fatal(err)
		}
		return digest
	}
	root := testS3Manifest(nil)
	root.RecoveryPointID, root.RepositoryID, root.Consistency = "root", repo.ID, protocol.BackupCaptureOnline
	root.CBT = &protocol.BackupCBT{Checkpoint: "nex-cbt-root", RootID: "root", DiskGeneration: 1}
	root.Disks[0].Filename = "vda.qcow2"
	setTestCapturedSpec(&root)
	rootDigest := publish(root, filepath.Dir(run.PointPath)+"/root")
	child := root
	child.Disks = slices.Clone(root.Disks)
	child.RecoveryPointID = run.RecoveryPointID
	child.CBT = &protocol.BackupCBT{Checkpoint: "nex-cbt-child", ParentID: "root", ParentSHA256: rootDigest, RootID: "root", Depth: 1, DiskGeneration: 1}
	publish(child, run.PointPath, "-u", "-F", "qcow2", "-b", "../root/vda.qcow2")
	if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(folder, "root")); err != nil {
		t.Fatal(err)
	}

	got := settlePublishedBackupNow(ctx, s, backend, repo, run, cmd, time.Now().UTC())
	if got == nil || got.Status != "failed" {
		t.Fatalf("settling an incremental over a deleted parent = %+v", got)
	}
	if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.Status != "failed" {
		t.Fatalf("run after settlement: %+v %v", run, err)
	}
	if _, _, err := backend.StatPoint(ctx, run.PointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the unverifiable point stayed in the repository: %v", err)
	}
	next := run
	next.PointPath = filepath.Dir(run.PointPath) + "/next"
	if parent, _, err := backupCBTParent(ctx, s, backend, &next, protocol.VMCreateSpec{ID: "vm-1"}, root.DiskIdentitySHA256, 1); err != nil || parent.CBT != nil {
		t.Fatalf("the next backup builds on %q instead of a full", parent.RecoveryPointID)
	}
}

// shortReadBackend fails every read of the point "root" the way a truncated read does:
// ErrBackupConflict that is not damage of the point.
type shortReadBackend struct{ backupRepositoryStorage }

func (b shortReadBackend) StatPoint(ctx context.Context, point string) (protocol.BackupManifest, string, error) {
	if filepath.Base(point) == "root" {
		return protocol.BackupManifest{}, "", fmt.Errorf("%w: short read", ErrBackupConflict)
	}
	return b.backupRepositoryStorage.StatPoint(ctx, point)
}

// A conflict that is not damage, such as a short read, keeps the published point and the run
// open for the next settle rather than deleting a good backup.
func TestIncrementalPublishedKeepsPointOnAReadConflict(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	seedCoreVM(t, s, "vm-1", "app")
	root, rootDigest := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 3)
	child, _ := publishTestCBTPoint(t, s, backend, repo, "child", &root, rootDigest, 3)
	run := *testCBTRun(repo.ID)
	run.OperationID, run.RecoveryPointID, run.PointPath = "cbt-short", "child", testCBTFolder+"/child"
	cmd := protocol.Command{OperationID: run.OperationID, Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID}}
	if _, err := resolveBackupCBT(ctx, shortReadBackend{backend}, run.PointPath, child); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("verify over a short read = %v", err)
	}
	got := settlePublishedBackupNow(ctx, s, shortReadBackend{backend}, repo, run, cmd, time.Now().UTC())
	if got != nil && got.Status == "failed" {
		t.Fatalf("a read conflict failed the run: %+v", got)
	}
	if _, _, err := backend.StatPoint(ctx, run.PointPath); err != nil {
		t.Fatalf("a read conflict removed the published point: %v", err)
	}
}

// The newest manifest alone can't establish a usable parent. A missing or damaged
// ancestor forces a full backup so later incrementals can continue the chain.
func TestBrokenChainStartsAFull(t *testing.T) {
	for name, damage := range map[string]func(point string) error{
		"missing":        os.RemoveAll,
		"disk cut short": func(point string) error { return os.Truncate(filepath.Join(point, "vda.qcow2"), 1<<10) },
		"disk missing":   func(point string) error { return os.Remove(filepath.Join(point, "vda.qcow2")) },
		"manifest corrupt": func(point string) error {
			return os.WriteFile(filepath.Join(point, "manifest.json"), []byte("{"), 0600)
		},
		"manifest invalid": func(point string) error {
			return os.WriteFile(filepath.Join(point, "manifest.json"), []byte("{}"), 0600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := seedBackupMaster(t)
			repo, backend := testNFSCBTBackend(t, s)
			c := newChainVM(t, s, backend)
			root := c.backup(t, 0, "")
			c.write(t, "write -P 5 5M 64k")
			child := c.backup(t, 1, root.RecoveryPointID)
			if err := damage(filepath.Join(repo.MountPath, root.PointPath)); err != nil {
				t.Fatal(err)
			}
			c.write(t, "write -P 6 6M 64k")
			full := c.backup(t, 0, "")
			c.write(t, "write -P 7 7M 64k")
			c.backup(t, 1, full.RecoveryPointID)
			if _, _, err := backend.StatPoint(t.Context(), child.PointPath); err != nil {
				t.Fatalf("the point over the damaged chain was changed: %v", err)
			}
		})
	}
}

// The parent comes from this host's own runs, with no replica of the master's history: a member
// keeps its chain while the master is away, and a point another host captured is never a parent,
// because only that host holds its checkpoint.
func TestCBTParentIsThisHostsOwnCapture(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, _ := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 3)
	if err := saveClusterPeer(s, clusterPeerState{Membership: protocol.ClusterMembership{ClusterID: s.State.ClusterID, MasterHostID: "master-away", Generation: 2,
		Members: []protocol.ClusterMember{{HostID: "master-away", Status: "ready"}, {HostID: s.State.HostID, Status: "ready"}}}}); err != nil {
		t.Fatal(err)
	}
	vm := protocol.VMCreateSpec{ID: "vm-1"}
	if parent, _, _ := backupCBTParent(ctx, s, backend, testCBTRun(repo.ID), vm, root.DiskIdentitySHA256, 3); parent.RecoveryPointID != "root" {
		t.Fatalf("a member did not continue its own chain without the master: %q", parent.RecoveryPointID)
	}
	run, err := loadClusterBackupRun(s, "op-root")
	if err != nil {
		t.Fatal(err)
	}
	run.HostID = "another-host"
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	if parent, _, err := backupCBTParent(ctx, s, backend, testCBTRun(repo.ID), vm, root.DiskIdentitySHA256, 3); err != nil || parent.CBT != nil {
		t.Fatal("another host's capture was used as a parent")
	}
}

func TestDiskGenerationBumpBreaksContinuity(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, _ := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 3)
	vm := protocol.VMCreateSpec{ID: "vm-1"}
	if parent, _, err := backupCBTParent(ctx, s, backend, testCBTRun(repo.ID), vm, root.DiskIdentitySHA256, 4); err != nil || parent.CBT != nil {
		t.Fatal("a parent from an earlier disk generation was used")
	}
}

// Generation 0 means Core never counted the VM's disks on this host (a point of an earlier
// format or a host with no record), so it never matches.
func TestUncountedDiskGenerationTakesFull(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, _ := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 0)
	if parent, _, err := backupCBTParent(context.Background(), s, backend, testCBTRun(repo.ID), protocol.VMCreateSpec{ID: "vm-1"}, root.DiskIdentitySHA256, 0); err != nil || parent.CBT != nil {
		t.Fatal("a parent was used at disk generation 0")
	}
}

func TestSMB3TakesIncrementals(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	backend := testSMBFilesystemBackend(t, s, t.TempDir())
	repo, err := GetClusterBackupRepository(s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	filesystem, ok := backend.(filesystemBackupStorage)
	if !ok {
		t.Fatalf("SMB3 repository uses %T, not the shared filesystem backend", backend)
	}
	filesystem.repo.SiteName = "" // testCBTFolder is in the "site" folder
	backend = filesystem
	root, rootDigest := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 1)
	child, _ := publishTestCBTPoint(t, s, backend, repo, "child", &root, rootDigest, 1)
	parent, _, _ := backupCBTParent(ctx, s, backend, testCBTRun(repo.ID), protocol.VMCreateSpec{ID: "vm-1"}, root.DiskIdentitySHA256, 1)
	if parent.RecoveryPointID != "child" || parent.CBT.Depth != 1 {
		t.Fatalf("SMB3 incremental parent = %q", parent.RecoveryPointID)
	}
	if _, err := stageBackupCBTImages(ctx, backend, testCBTFolder+"/child", child, t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreIncrementalChainIsStagedAsAChain(t *testing.T) {
	backupRequireTools(t, "qemu-img", "qemu-io")
	ctx := context.Background()
	source, repository := t.TempDir(), t.TempDir()
	for _, id := range []string{"root", "leaf"} {
		if err := os.Mkdir(filepath.Join(source, id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	const disk = "disk.qcow2"
	rootDir, leafDir := filepath.Join(source, "root"), filepath.Join(source, "leaf")
	backupRunCmd(t, rootDir, "qemu-img", "create", "-f", "qcow2", disk, "2M")
	backupRunCmd(t, rootDir, "qemu-io", "-f", "qcow2", "-c", "write -P 0x6a 0 1M", disk)
	backupRunCmd(t, leafDir, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", "../root/"+disk, disk)
	backupRunCmd(t, leafDir, "qemu-io", "-f", "qcow2", "-c", "write -z 0 64k", disk)

	publish := func(id, dir string, cbt protocol.BackupCBT) (protocol.BackupManifest, string) {
		t.Helper()
		filename := filepath.Join(dir, disk)
		m := testS3Manifest(nil)
		m.RecoveryPointID, m.CBT = id, &cbt
		var err error
		m.Disks[0].SHA256, m.Disks[0].Size, err = backupFileDigest(ctx, filename)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := vmhost.PublishBackupRecoveryPoint(ctx, repository, "site/cluster/vms/vm/"+id, m, map[string]string{disk: filename})
		if err != nil {
			t.Fatal(err)
		}
		return m, digest
	}
	_, rootDigest := publish("root", rootDir, protocol.BackupCBT{Checkpoint: "cp-root", RootID: "root"})
	leaf, _ := publish("leaf", leafDir, protocol.BackupCBT{Checkpoint: "cp-leaf", ParentID: "root", ParentSHA256: rootDigest, RootID: "root", Depth: 1})
	backend := filesystemBackupStorage{repo: protocol.BackupRepository{ID: leaf.RepositoryID, ClusterID: leaf.ClusterID, MountPath: repository}, readVerified: true}

	wrong := leaf
	link := *leaf.CBT
	link.ParentSHA256 = strings.Repeat("a", 64)
	wrong.CBT = &link
	if _, err := resolveBackupCBT(ctx, backend, "site/cluster/vms/vm/leaf", wrong); err == nil {
		t.Fatal("resolved a chain with a mismatched parent digest")
	}

	capture := t.TempDir()
	if _, err := stageBackupCBTImages(ctx, backend, "site/cluster/vms/vm/leaf", leaf, capture); err != nil {
		t.Fatal(err)
	}
	backupRunCmd(t, filepath.Join(capture, "leaf"), "qemu-io", "-f", "qcow2", "-c", "read -P 0x6a 64k 960k", disk)

	// The restore stages the chain as a chain, each point in its own folder; a retry keeps what
	// verifies and copies again what does not.
	staging := t.TempDir()
	src, err := stageRestorePoint(ctx, backend, "site/cluster/vms/vm/leaf", staging, leaf)
	if err != nil {
		t.Fatal(err)
	}
	if len(src.Disks) != 1 || src.Disks[0].Filename != "leaf/"+disk || src.Dir != staging {
		t.Fatalf("staged source %+v", src)
	}
	backupRunCmd(t, staging, "qemu-io", "-f", "qcow2", "-c", "read -P 0 0 64k", "-c", "read -P 0x6a 64k 960k", src.Disks[0].Filename)
	if err := os.WriteFile(filepath.Join(staging, "root", disk), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	if retry, err := stageRestorePoint(ctx, backend, "site/cluster/vms/vm/leaf", staging, leaf); err != nil || retry.Disks[0] != src.Disks[0] {
		t.Fatalf("retry = %+v, %v", retry, err)
	}
	backupRunCmd(t, staging, "qemu-io", "-f", "qcow2", "-c", "read -P 0x6a 64k 960k", src.Disks[0].Filename)

	backupRunCmd(t, leafDir, "qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", filepath.Join(rootDir, disk), disk)
	if _, err := inspectBackupCBTImage(filepath.Join(leafDir, disk), "../root/"+disk); err == nil {
		t.Fatal("accepted absolute backing filename")
	}
	backupRunCmd(t, rootDir, "qemu-img", "create", "-f", "qcow2", "-o", "data_file=external.raw", "external.qcow2", "2M")
	if _, err := inspectBackupCBTImage(filepath.Join(rootDir, "external.qcow2"), ""); err == nil {
		t.Fatal("accepted external data file")
	}
}

func TestCBTRetentionRefusesDependentAndUnreadableChildren(t *testing.T) {
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, mount := sharedRunsRepository(t, s)
	backend := mustOpenBackend(t, s, repo).(filesystemBackupStorage)
	const vmID = "vm-retention"
	pointPath := func(id string) string {
		return protocol.BackupPointPath(repo.SiteName, ClusterName(s), s.State.ClusterID, protocol.BackupLayoutVMs, vmID, vmID, id)
	}
	var policyID string
	writePoint := func(id string, cbt *protocol.BackupCBT, capturedAt time.Time) protocol.BackupRecoveryPoint {
		t.Helper()
		rel := pointPath(id)
		seedPublishedPointAt(t, mount, rel, repo.ID, s.State.ClusterID, vmID)
		dir := filepath.Join(mount, filepath.FromSlash(rel))
		manifest, _, err := vmhost.ReadBackupManifest(dir)
		if err != nil {
			t.Fatal(err)
		}
		manifest.CBT, manifest.CapturedAt = cbt, capturedAt
		manifest.PolicyID = policyID
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		manifest, digest, err := backend.StatPoint(ctx, rel)
		if err != nil {
			t.Fatal(err)
		}
		return backupPointFromManifest(manifest, repo.ID, rel, digest)
	}
	capturedAt := time.Now().UTC()
	root := writePoint("root", &protocol.BackupCBT{Checkpoint: "checkpoint-root", RootID: "root"}, capturedAt)
	child := writePoint("child", &protocol.BackupCBT{
		Checkpoint: "checkpoint-child", ParentID: root.ID, ParentSHA256: root.ManifestSHA256, RootID: root.ID, Depth: 1,
	}, capturedAt.Add(-time.Minute))
	if err := deleteTestPoint(ctx, s, backend, repo.ID, root.ID); !errors.Is(err, errBackupHasDependent) {
		t.Fatalf("pruned a parent needed by a child: %v", err)
	}
	req := pointDeleteRequest([]string{root.ID}, 0, false)
	if rec, err := cleanupBackupOrphans(ctx, s, "delete-parent", req); err != nil || rec.Status != "failed" ||
		!strings.Contains(rec.Points[0].Reason, "required by child: consolidation failed") {
		t.Fatalf("explicit deletion did not refuse the parent: %+v, %v", rec, err)
	}
	if _, digest, err := backend.StatPoint(ctx, root.Path); err != nil || digest != root.ManifestSHA256 {
		t.Fatalf("failed consolidation lost the parent: %v", err)
	}
	unreadable := filepath.Join(mount, filepath.FromSlash(pointPath("unreadable")))
	if err := os.Mkdir(unreadable, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unreadable, "manifest.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := deleteTestPoint(ctx, s, backend, repo.ID, child.ID); err == nil || !strings.Contains(err.Error(), "unreadable") {
		t.Fatalf("pruned with unreadable sibling: %v", err)
	}
	if err := os.RemoveAll(unreadable); err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{
		OperationID: "capture-after-delete", Kind: protocol.BackupKindBackupNow,
		RepositoryID: repo.ID, ClusterID: s.State.ClusterID, VMID: vmID,
		RecoveryPointID: "capture-after-delete", Stage: "reserved", Status: "pending", CreatedAt: time.Now(),
	}
	checking := backupListObserver{backupRepositoryStorage: backend, beforeList: func() {
		if _, err := ReserveClusterBackupRun(s, run); !errors.Is(err, ErrBackupConflict) {
			t.Errorf("capture admitted during the delete's dependency check: %v", err)
		}
	}}
	if err := deleteTestPoint(ctx, s, checking, repo.ID, child.ID); err != nil {
		t.Fatalf("delete leaf: %v", err)
	}
	if _, _, err := backend.StatPoint(ctx, pointPath(child.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("child still exists: %v", err)
	}
	// The parent sorts first when the child clock ran behind.
	child = writePoint("child-retry", &protocol.BackupCBT{
		Checkpoint: "checkpoint-child-retry", ParentID: root.ID, ParentSHA256: root.ManifestSHA256, RootID: root.ID, Depth: 1,
	}, capturedAt.Add(-time.Minute))
	if err := backend.Abort(ctx, pointPath("aborted-publication")); err != nil {
		t.Fatal(err)
	}
	req = pointDeleteRequest([]string{root.ID, child.ID}, 0, false)
	rec, err := cleanupBackupOrphans(ctx, s, "delete-chain", req)
	if err != nil || rec.Status != "succeeded" || rec.Points[0].RecoveryPointID != root.ID ||
		rec.Points[0].Status != "deleted" || rec.Points[1].Status != "deleted" {
		t.Fatalf("cleanup did not retry the selected parent after deleting its child: %+v, %v", rec, err)
	}
	root = writePoint("root-again", &protocol.BackupCBT{Checkpoint: "checkpoint-root", RootID: "root-again"}, capturedAt)
	if _, err := ReserveClusterBackupRun(s, run); err != nil {
		t.Fatalf("capture blocked after deletion: %v", err)
	}
	if err := deleteTestPoint(ctx, s, backend, repo.ID, root.ID); err != nil {
		t.Fatalf("prune with active capture: %v", err)
	}
	if _, _, err := backend.StatPoint(ctx, pointPath(root.ID)); err != nil {
		t.Fatalf("prune did not preserve a potential parent during capture: %v", err)
	}
	if err := SettleClusterBackupRun(s, protocol.BackupRun{
		OperationID: run.OperationID, Kind: run.Kind, RepositoryID: repo.ID,
		ClusterID: s.State.ClusterID, VMID: vmID, RecoveryPointID: run.RecoveryPointID,
		Stage: "failed", Status: "failed", CreatedAt: run.CreatedAt,
	}, nil); err != nil {
		t.Fatal(err)
	}
	otherRepo := repo
	otherRepo.ID, otherRepo.Name, otherRepo.MountPath = "repo-2", "Other", t.TempDir()
	otherRepo, err = upsertTestBackupRepository(s, otherRepo)
	if err != nil {
		t.Fatal(err)
	}
	run.OperationID, run.RecoveryPointID, run.RepositoryID = "other-capture", "other-capture", otherRepo.ID
	if _, err := ReserveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	run.Status, run.Stage = "needs_attention", "publication"
	if err := SettleClusterBackupRun(s, run, nil); err != nil {
		t.Fatal(err)
	}
	standalone := listedSeededPoint(t, s, mount, pointPath("standalone"), s.State.ClusterID, vmID)
	if err := deleteTestPoint(ctx, s, backend, repo.ID, standalone.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backend.StatPoint(ctx, pointPath(standalone.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("another repository's unsettled publication blocked standalone cleanup: %v", err)
	}

	if err := deleteTestPoint(ctx, s, backend, repo.ID, root.ID); err != nil {
		t.Fatalf("delete root after capture ends: %v", err)
	}
	if _, _, err := backend.StatPoint(ctx, pointPath(root.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root still exists: %v", err)
	}
	// Policy retention orders equal timestamps by ID. The root sorts first.
	policyID = "retention-policy"
	root = writePoint("a-root", &protocol.BackupCBT{Checkpoint: "checkpoint-root", RootID: "a-root"}, capturedAt)
	child = writePoint("b-child", &protocol.BackupCBT{
		Checkpoint: "checkpoint-child", ParentID: root.ID, ParentSHA256: root.ManifestSHA256, RootID: root.ID, Depth: 1,
	}, capturedAt)
	newest := writePoint("new-baseline", &protocol.BackupCBT{Checkpoint: "checkpoint-new", RootID: "new-baseline"}, capturedAt.Add(time.Minute))
	if err := pruneTestSource(ctx, s, repo.ID, vmID, policyID, protocol.BackupRetention{KeepLatest: 1}, newest.ID); err != nil {
		t.Fatal(err)
	}
	for _, point := range []protocol.BackupRecoveryPoint{root, child} {
		if _, _, err := backend.StatPoint(ctx, pointPath(point.ID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("policy retention left %s: %v", point.ID, err)
		}
	}
	if _, _, err := backend.StatPoint(ctx, pointPath(newest.ID)); err != nil {
		t.Fatalf("policy retention deleted the new baseline: %v", err)
	}

}

type backupListObserver struct {
	backupRepositoryStorage
	beforeList func()
}

func (b backupListObserver) List(ctx context.Context, dir string) ([]protocol.BackupFileEntry, error) {
	b.beforeList()
	return b.backupRepositoryStorage.List(ctx, dir)
}

func TestS3CBTChain(t *testing.T) {
	b, _ := testS3Storage(t)
	testS3CBTChain(t, b)
}

// A sibling whose manifest cannot be read refuses the delete, even on a later listing page.
func TestS3CBTUnreadableSiblingOnLaterPage(t *testing.T) {
	b, fake := testS3Storage(t)
	fake.listPage = 1
	parent := "site/cluster-1/vms/vm-1/"
	fake.objects[b.pointKey(parent+"first", "disk.qcow2")] = []byte("data")
	fake.objects[b.pointKey(parent+"last", "manifest.json")] = []byte("{")
	point := protocol.BackupRecoveryPoint{ID: "first", Path: parent + "first", ManifestSHA256: strings.Repeat("a", 64)}
	if err := checkBackupPointDependents(context.Background(), b, point, nil); err == nil || !strings.Contains(err.Error(), "last") {
		t.Fatalf("an unreadable sibling manifest allowed deletion: %v", err)
	}
}

func TestS3CBTChainRustFS(t *testing.T) {
	endpoint := os.Getenv("NEX_TEST_RUSTFS_ENDPOINT")
	if endpoint == "" {
		t.Skip("set NEX_TEST_RUSTFS_ENDPOINT to a disposable RustFS instance")
	}
	upstream, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(upstream))
	defer proxy.Close()
	ctx := context.Background()
	store := seedBackupMaster(t)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: store.State.ClusterID, Name: "Test", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: proxy.URL, Bucket: "cbt-" + strings.ToLower(rand.Text()), Prefix: "test", CertificateSHA256: sha256Hex(proxy.Certificate().Raw)}, CredentialRef: "key-1"}
	b, err := newS3BackupStorageWithCredential(store, repo, protocol.StorageCredentials{Username: "nex-test-access", Secret: "nex-test-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(repo.S3Source.Bucket)}); err != nil {
		t.Fatal(err)
	}
	if err := b.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	testS3CBTChain(t, b)
}

func testS3CBTChain(t *testing.T, b *s3BackupStorage) {
	t.Helper()
	backupRequireTools(t, "qemu-img", "qemu-io")
	ctx := context.Background()
	reader := *b
	reader.client = s3.New(b.client.Options())
	const folder = "site/cluster-1/vms/vm"
	const disk = "disk.qcow2"
	source := t.TempDir()
	var lastDigest, lastID string
	var points []protocol.BackupManifest
	for depth, id := range []string{"full", "delta-one", "delta-two"} {
		dir := filepath.Join(source, id)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		m := testS3Manifest(nil)
		m.ClusterID = b.s.State.ClusterID
		m.RecoveryPointID = id
		m.CBT = &protocol.BackupCBT{Checkpoint: "cp-" + id, RootID: "full", Depth: depth, ParentID: lastID, ParentSHA256: lastDigest}
		switch depth {
		case 0:
			backupRunCmd(t, dir, "qemu-img", "create", "-f", "qcow2", disk, "2M")
			backupRunCmd(t, dir, "qemu-io", "-f", "qcow2", "-c", "write -P 0x6a 0 1M", disk)
		case 1:
			backupRunCmd(t, dir, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", "../"+lastID+"/"+disk, disk)
			backupRunCmd(t, dir, "qemu-io", "-f", "qcow2", "-c", "write -z 0 64k", disk)
		case 2:
			backupRunCmd(t, dir, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", "../"+lastID+"/"+disk, disk)
			backupRunCmd(t, dir, "qemu-io", "-f", "qcow2", "-c", "write -P 0x4b 64k 64k", disk)
		}
		file := filepath.Join(dir, disk)
		var err error
		m.Disks[0].SHA256, m.Disks[0].Size, err = backupFileDigest(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		folderPath := folder + "/" + id
		files := map[string]string{disk: file}
		lastDigest, err = b.Publish(ctx, folderPath, m, files)
		if err != nil {
			t.Fatal(err)
		}
		if retry, err := reader.Publish(ctx, folderPath, m, files); err != nil || retry != lastDigest {
			t.Fatalf("publication retry = %q, %v", retry, err)
		}
		catalogS3PointAt(t, b, folderPath, m)
		lastID = id
		points = append(points, m)
	}
	leafPath := folder + "/delta-two"
	for i, point := range points[:2] {
		cataloged := backupPointFromManifest(point, b.repo.ID, folder+"/"+point.RecoveryPointID, "")
		if err := checkBackupPointDependents(ctx, b, cataloged, nil); !errors.Is(err, errBackupHasDependent) {
			t.Fatalf("ancestor %d deletion = %v", i, err)
		}
	}

	for i, expected := range []string{"read -P 0x6a 0 1M", "read -P 0 0 64k"} {
		point := points[i]
		dir := t.TempDir()
		src, err := stageRestorePoint(ctx, &reader, folder+"/"+point.RecoveryPointID, dir, point)
		if err != nil {
			t.Fatal(err)
		}
		backupRunCmd(t, dir, "qemu-io", "-f", "qcow2", "-c", expected, src.Disks[0].Filename)
	}

	staging := t.TempDir()
	src, err := stageRestorePoint(ctx, &reader, leafPath, staging, points[2])
	if err != nil {
		t.Fatal(err)
	}
	backupRunCmd(t, staging, "qemu-io", "-f", "qcow2", "-c", "read -P 0 0 64k", "-c", "read -P 0x4b 64k 64k", "-c", "read -P 0x6a 128k 896k", src.Disks[0].Filename)

	for _, id := range []string{"delta-two", "delta-one", "full"} {
		if err := b.Delete(ctx, folder+"/"+id); err != nil {
			t.Fatal(err)
		}
	}
	if keys, err := b.list(ctx, b.key(folder+"/")); err != nil || len(keys) > 0 {
		t.Fatalf("deleted chain left %v, %v", keys, err)
	}
}

// The stop bitmap or local block index lets a stopped VM capture skip downloading the parent
// chain. Capture must work with an unreadable parent image and every point must restore exactly.
func TestStoppedBackupIncrementalRestore(t *testing.T) {
	backupRequireTools(t, "qemu-img", "qemu-io", "qemu-nbd")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	vm := clusterVMTestSpec(schedVM1, s.State.HostID)
	disk := stoppedBackupSource(t, s, vm)
	backupRunCmd(t, "", "qemu-io", "-c", "write -P 42 0 8M", disk)
	policy := testPolicy()
	policy.VMIDs = []string{vm.ID}
	var m protocol.BackupManifest
	var pointPath string
	policy.Retention = protocol.BackupRetention{KeepLatest: 3}
	for i := range 7 {
		mode := protocol.BackupCaptureAuto
		if i == 0 {
			mode = protocol.BackupCaptureOnline
		} else if i == 1 {
			mode = protocol.BackupCaptureStopped
		}
		switch i {
		case 1:
			backupRunCmd(t, "", "qemu-io", "-c", "write -z 0 1M", "-c", "write -P 23 9M 64k", disk)
		case 4:
			// Without a change list the capture compares the disk with the block index.
			backupRunCmd(t, "", "qemu-io", "-c", "write -P 24 20M 4k", disk)
		case 5:
			backupRunCmd(t, "", "qemu-io", "-c", "write -P 25 30M 64k", disk)
		}
		// The parent's image in the repository is garbage while the capture runs: an incremental
		// that read it back would fail, or start a full.
		var restoreParent func()
		if i > 0 {
			parentDisk := filepath.Join(repo.MountPath, pointPath, m.Disks[0].Filename)
			original, err := os.ReadFile(parentDisk)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(parentDisk, make([]byte, len(original)), 0644); err != nil {
				t.Fatal(err)
			}
			restoreParent = func() {
				if err := os.WriteFile(parentDisk, original, 0644); err != nil {
					t.Fatal(err)
				}
			}
		}
		policy.CaptureMode = mode
		if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
			t.Fatal(err)
		}
		slot := policy.NextDispatchAt.AddDate(0, 0, i)
		run, err := buildOccurrenceRun(policy, vm.ID, slot, "reserved", "pending", "")
		if err != nil {
			t.Fatal(err)
		}
		run, cmd, err := prepareScheduledBackupRun(s, run, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReserveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
		result, err := runTestBackup(t, ctx, s, cmd, time.Now().UTC())
		if restoreParent != nil {
			restoreParent()
		}
		if err != nil || result.Status != "succeeded" {
			t.Fatalf("capture %d: %+v %v", i, result, err)
		}
		pointPath = runPointPath(t, s, cmd.OperationID)
		lastParent := m.RecoveryPointID
		m, _, err = backend.StatPoint(ctx, pointPath)
		if err != nil || m.PolicyID != policy.ID || m.Consistency != protocol.BackupCaptureStopped {
			t.Fatalf("capture %d: %s %v", i, m.Consistency, err)
		}
		t.Logf("policy capture %d: %d bytes", i, m.Disks[0].Size)
		if i > 0 && (m.CBT == nil || m.CBT.Depth != i || m.CBT.ParentID != lastParent || m.Disks[0].Size >= 2<<20) {
			t.Fatalf("capture %d: expected a small incremental, got %+v, %d bytes", i, m.CBT, m.Disks[0].Size)
		}
		if err := pruneTestSource(ctx, s, policy.RepositoryID, vm.ID, policy.ID, policy.Retention, m.RecoveryPointID); err != nil {
			t.Fatal(err)
		}
		src, err := stageRestorePoint(ctx, backend, pointPath, t.TempDir(), m)
		if err != nil {
			t.Fatal(err)
		}
		backupRunCmd(t, "", "qemu-img", "compare", disk, filepath.Join(src.Dir, src.Disks[0].Filename))
	}
}
