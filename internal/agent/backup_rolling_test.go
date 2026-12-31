// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Each disk references the previous disk, with a different marker per layer.
// Compare every surviving restore against the untouched original chain.
func TestRollingBackupRetention(t *testing.T) {
	backupRequireTools(t, "qemu-img", "qemu-io")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	source := t.TempDir()
	const disk = "disk.qcow2"
	var ids, digests []string
	for depth := range 8 {
		id := fmt.Sprintf("p%d", depth)
		dir := filepath.Join(source, id)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		m := testS3Manifest(nil)
		m.RecoveryPointID, m.PolicyID = id, "policy-1"
		m.CapturedAt = time.Now().UTC().Add(time.Duration(depth) * time.Second)
		m.CBT = &protocol.BackupCBT{Checkpoint: id, Depth: depth, RootID: "p0", DiskGeneration: 1}
		if depth == 0 {
			backupRunCmd(t, dir, "qemu-img", "create", "-f", "qcow2", disk, "1M")
		} else {
			m.CBT.ParentID, m.CBT.ParentSHA256 = ids[depth-1], digests[depth-1]
			backupRunCmd(t, dir, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", "../"+m.CBT.ParentID+"/"+disk, disk)
		}
		backupRunCmd(t, dir, "qemu-io", "-f", "qcow2", "-c", fmt.Sprintf("write -P %d %dk 64k", depth+1, 64*depth), disk)
		if depth == 5 {
			backupRunCmd(t, dir, "qemu-io", "-f", "qcow2", "-c", "write -z 0 64k", disk)
		}
		file := filepath.Join(dir, disk)
		var err error
		m.Disks[0].SHA256, m.Disks[0].Size, err = backupFileDigest(ctx, file)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := backend.Publish(ctx, testCBTFolder+"/"+id, m, map[string]string{disk: file})
		if err != nil {
			t.Fatal(err)
		}
		if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "op-" + id, Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID,
			VMID: m.SourceVMID, HostID: s.State.HostID, RepositoryID: repo.ID, RecoveryPointID: id, PointPath: testCBTFolder + "/" + id,
			PolicyID: m.PolicyID, ManifestSHA256: digest, Stage: "published", Status: "succeeded", CreatedAt: m.CapturedAt}); err != nil {
			t.Fatal(err)
		}
		ids, digests = append(ids, id), append(digests, digest)
		if depth < 6 {
			continue
		}
		if err := pruneTestSource(ctx, s, repo.ID, m.SourceVMID, m.PolicyID, protocol.BackupRetention{KeepLatest: 3}, id); err != nil {
			t.Fatal(err)
		}
		vm := protocol.VMCreateSpec{ID: m.SourceVMID}
		parent, sum, _ := backupCBTParent(ctx, s, backend, testCBTRun(repo.ID), vm, m.DiskIdentitySHA256, 1)
		if parent.RecoveryPointID != id || sum != digest {
			t.Fatalf("next backup cannot continue from %s after retention", id)
		}
		listing, err := s.refreshBackupListing(ctx, repo.ID)
		if err != nil || listing.Incomplete || len(listing.Points) != 3 {
			t.Fatalf("retained %d points after %s: %v", len(listing.Points), id, err)
		}
		for i := depth - 2; i <= depth; i++ {
			p, ok := listedPoint(listing, ids[i])
			want := protocol.BackupChain{RootID: ids[depth-2], Depth: i - (depth - 2)}
			kind := protocol.BackupTypeFull
			if want.Depth != 0 {
				want.ParentID = ids[i-1]
				kind = protocol.BackupTypeIncremental
			}
			if !ok || p.Chain != want || p.BackupType != kind || p.ManifestSHA256 != digests[i] || p.Unrestorable != "" || p.Missing {
				t.Fatalf("point %s after %s: %+v", ids[i], id, p)
			}
			manifest, digest, err := backend.StatPoint(ctx, p.Path)
			if err != nil || digest != digests[i] {
				t.Fatalf("original manifest changed for %s: %v", ids[i], err)
			}
			src, err := stageRestorePoint(ctx, backend, p.Path, t.TempDir(), manifest)
			if err != nil {
				t.Fatal(err)
			}
			backupRunCmd(t, src.Dir, "qemu-img", "compare", filepath.Join(source, p.ID, disk), src.Disks[0].Filename)
		}
	}
}

type interruptedMerge struct {
	backupRepositoryStorage
	published bool
}

func (b *interruptedMerge) Publish(ctx context.Context, point string, m protocol.BackupManifest, files map[string]string, streams ...vmhost.BackupStream) (string, error) {
	if _, err := b.backupRepositoryStorage.Publish(ctx, point, m, files, streams...); err != nil {
		return "", err
	}
	b.published = true
	return "", errors.New("lost merge publication reply")
}

func TestRollingBackupRetry(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	t.Run("filesystem", func(t *testing.T) {
		s := seedBackupMaster(t)
		repo, b := testNFSCBTBackend(t, s)
		checkRollingRetry(t, s, repo, b)
	})
	t.Run("sftp", func(t *testing.T) {
		s, repo := testSFTPRepository(t, t.TempDir())
		repo.SiteName = ""
		backupSaveRepos(t, s, repo)
		checkRollingRetry(t, s, repo, mustOpenBackend(t, s, repo))
	})
	t.Run("s3", func(t *testing.T) {
		b, _ := testS3Storage(t)
		checkRollingRetry(t, b.s, b.repo, b)
	})
}

// deleteRootByHand is the operator's deletion of the standalone backup "root".
func deleteRootByHand(ctx context.Context, s *Store, b backupRepositoryStorage, listing backupListing) error {
	root, _ := listedPoint(listing, "root")
	result := &protocol.BackupOrphanPointResult{Path: root.Path, ClusterID: root.ClusterID, VMID: root.SourceVMID, ManifestSHA256: root.ManifestSHA256}
	if err := deleteOrphanedPoint(ctx, s, b, listing, pointDeleteRequest([]string{"root"}, 0, false), result); err != nil {
		return err
	}
	if result.Status != "deleted" {
		return errors.New(result.Reason)
	}
	return nil
}

func checkRollingRetry(t *testing.T, s *Store, repo protocol.BackupRepository, b backupRepositoryStorage) {
	t.Helper()
	ctx := context.Background()
	policy, remove := "policy-1", func(b backupRepositoryStorage, listing backupListing) error {
		run := *testCBTRun(repo.ID)
		run.RecoveryPointID = "child"
		run.Retention = &protocol.BackupRetention{KeepLatest: 1}
		return pruneListedSource(ctx, s, b, listing, run)
	}
	if repo.Kind == protocol.BackupRepoKindGDrive { // retention never merges there
		policy, remove = "", func(b backupRepositoryStorage, listing backupListing) error {
			return deleteRootByHand(ctx, s, b, listing)
		}
	}
	root, digest := publishCBTPointForPolicy(t, s, b, repo, "root", nil, "", 1, policy)
	child, childDigest := publishCBTPointForPolicy(t, s, b, repo, "child", &root, digest, 1, policy)
	listing, err := s.listBackupRepository(ctx, b, repo.ID)
	if err != nil {
		t.Fatal(err)
	}
	interrupted := &interruptedMerge{backupRepositoryStorage: b}
	if err := remove(interrupted, listing); err == nil || !interrupted.published {
		t.Fatalf("lost merge response: %v", err)
	}
	if _, _, err := b.StatPoint(ctx, testCBTFolder+"/root"); err != nil {
		t.Fatalf("lost original before readback: %v", err)
	}
	if _, err := verifiedRollingBase(ctx, b, testCBTFolder+"/child", child, childDigest); !errors.As(err, new(backupPointDamaged)) {
		t.Fatalf("unverified merge after publication: %v", err)
	}
	retry := func() error {
		fresh, err := s.listBackupRepository(ctx, b, repo.ID)
		if err != nil {
			return err
		}
		return remove(b, fresh)
	}
	if repo.MountPath != "" {
		// A complete-looking replacement whose bytes were damaged must
		// never justify removing the last good copy.
		file := filepath.Join(repo.MountPath, testCBTFolder, "child", childDigest, "child", child.Disks[0].Filename)
		good, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, make([]byte, len(good)), 0600); err != nil {
			t.Fatal(err)
		}
		if err := retry(); err == nil {
			t.Fatal("pruned with a damaged replacement")
		}
		if _, err := stageRestorePoint(ctx, b, testCBTFolder+"/child", t.TempDir(), child); err != nil {
			t.Fatalf("original chain no longer restores: %v", err)
		}
		if err := os.WriteFile(file, good, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := retry(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.StatPoint(ctx, testCBTFolder+"/root"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root after retry: %v", err)
	}
	if _, err := stageRestorePoint(ctx, b, testCBTFolder+"/child", t.TempDir(), child); err != nil {
		t.Fatal(err)
	}
	if repo.MountPath != "" {
		seal := filepath.Join(repo.MountPath, testCBTFolder, "child", childDigest, "child", backupBaseSealName)
		if err := os.WriteFile(seal, []byte(childDigest), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := stageRestorePoint(ctx, b, testCBTFolder+"/child", t.TempDir(), child); !errors.As(err, new(backupPointDamaged)) {
			t.Fatalf("altered seal on restore: %v", err)
		}
		fresh, err := s.listBackupRepository(ctx, b, repo.ID)
		if err != nil || len(fresh.Points) != 1 || fresh.Points[0].Unrestorable != "damaged" {
			t.Fatalf("altered seal on refresh: %+v %v", fresh.Points, err)
		}
	}
}

func TestRollingBackupLongChain(t *testing.T) {
	backupRequireTools(t, "qemu-img", "qemu-io")
	dir := t.TempDir()
	chain := make([]backupChainPoint, 66)
	for i := range chain {
		m := testS3Manifest(nil)
		m.RecoveryPointID = fmt.Sprintf("p%d", i)
		chain[i].BackupManifest = m
		folder := filepath.Join(dir, m.RecoveryPointID)
		if err := os.Mkdir(folder, 0700); err != nil {
			t.Fatal(err)
		}
		disk := m.Disks[0].Filename
		if i == 0 {
			backupRunCmd(t, folder, "qemu-img", "create", "-f", "qcow2", disk, "1M")
			backupRunCmd(t, folder, "qemu-io", "-f", "qcow2", "-c", "write -P 17 0 64k", disk)
		} else {
			backupRunCmd(t, folder, "qemu-img", "create", "-u", "-f", "qcow2", "-F", "qcow2", "-b", fmt.Sprintf("../p%d/%s", i-1, disk), disk, "1M")
		}
	}
	slices.Reverse(chain)
	if _, err := inspectStagedChain(context.Background(), dir, chain); err != nil {
		t.Fatal(err)
	}
	disk := chain[0].Disks[0].Filename
	if _, err := inspectBackupCBTImage(filepath.Join(dir, "p63", disk), ""); err != nil {
		t.Fatal(err)
	}
	backupRunCmd(t, dir, "qemu-io", "-f", "qcow2", "-c", "read -P 17 0 64k", filepath.Join("p65", disk))
}

func TestRollingBackupRestoreReservation(t *testing.T) {
	s := seedBackupMaster(t)
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	clusterBackupPruning["parent"] = "vm-1"
	defer delete(clusterBackupPruning, "parent")
	run := protocol.BackupRun{Kind: protocol.BackupKindRestoreNew, Status: "pending", SourceVMID: "vm-1", RecoveryPointID: "child"}
	if err := saveClusterBackupRun(s, run); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("restore admitted during parent removal: %v", err)
	}
}

func TestRollingBackupFlattenSpace(t *testing.T) {
	chain := make([]backupChainPoint, backupFlattenInterval+1)
	chain[0].CapturedSpec = []byte(`{"disks":[{"size_gib":1}]}`)
	if err := requireBackupCBTStagingBlocks(1<<18, 4096, chain, 0); err == nil {
		t.Fatal("no allowance for intermediate image overhead")
	}
	if err := requireBackupCBTStagingBlocks(1<<19, 4096, chain, 0); err != nil {
		t.Fatal(err)
	}
}

func TestRollingBackupProtectedBranch(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, b := testNFSCBTBackend(t, s)
	root, digest := publishTestCBTPoint(t, s, b, repo, "root", nil, "", 1)
	protected, _ := publishTestCBTPoint(t, s, b, repo, "protected", &root, digest, 1)
	latest, _ := publishTestCBTPoint(t, s, b, repo, "latest", &root, digest, 1)
	if err := b.SetProtected(ctx, testCBTFolder+"/protected", true); err != nil {
		t.Fatal(err)
	}
	if err := pruneTestSource(ctx, s, repo.ID, root.SourceVMID, root.PolicyID, protocol.BackupRetention{KeepLatest: 1}, latest.RecoveryPointID); err != nil {
		t.Fatal(err)
	}
	listing, err := s.refreshBackupListing(ctx, repo.ID)
	if err != nil || len(listing.Points) != 2 {
		t.Fatalf("retained %d points: %v", len(listing.Points), err)
	}
	for _, m := range []protocol.BackupManifest{protected, latest} {
		point, ok := listedPoint(listing, m.RecoveryPointID)
		if !ok || point.Protected != (point.ID == "protected") || point.BackupType != protocol.BackupTypeFull {
			t.Fatalf("branch after retention: %+v", point)
		}
		if _, err := stageRestorePoint(ctx, b, point.Path, t.TempDir(), m); err != nil {
			t.Fatal(err)
		}
	}
}

type pruneDuringRestore struct {
	backupRepositoryStorage
	prune func()
}

func (b *pruneDuringRestore) CopyPoint(ctx context.Context, point, dir string, m protocol.BackupManifest) error {
	if b.prune != nil {
		b.prune()
		b.prune = nil
	}
	return b.backupRepositoryStorage.CopyPoint(ctx, point, dir, m)
}

func TestRollingBackupRestoreAcrossRetention(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, digest := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 1)
	child, sum := publishTestCBTPoint(t, s, backend, repo, "child", &root, digest, 1)
	leaf, _ := publishTestCBTPoint(t, s, backend, repo, "leaf", &child, sum, 1)
	member := &pruneDuringRestore{backend, func() {
		if err := pruneTestSource(ctx, s, repo.ID, root.SourceVMID, root.PolicyID, protocol.BackupRetention{KeepLatest: 2}, leaf.RecoveryPointID); err != nil {
			t.Fatal(err)
		}
	}}
	if _, err := stageRestorePoint(ctx, member, testCBTFolder+"/leaf", t.TempDir(), leaf); err != nil {
		t.Errorf("member restore during retention: %v", err)
	}
	if err := os.Remove(filepath.Join(repo.MountPath, testCBTFolder, "child", child.Disks[0].Filename)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readBoundBackupManifest(ctx, backend, testCBTFolder+"/child", sum); err != nil {
		t.Errorf("binding consolidated point: %v", err)
	}
	for _, m := range []protocol.BackupManifest{child, leaf} {
		if _, err := stageRestorePoint(ctx, backend, testCBTFolder+"/"+m.RecoveryPointID, t.TempDir(), m); err != nil {
			t.Errorf("restore %s without obsolete delta: %v", m.RecoveryPointID, err)
		}
	}
	listing, err := s.refreshBackupListing(ctx, repo.ID)
	if err != nil || len(listing.Points) != 2 || listing.Points[0].Unrestorable != "" || listing.Points[1].Unrestorable != "" {
		t.Fatalf("listing after delta removal: %+v %v", listing.Points, err)
	}
}
