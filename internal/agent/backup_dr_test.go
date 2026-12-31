// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func seedPublishedPoint(t *testing.T, mount, repoID, clusterID, pointID string, sourceVMID ...string) {
	t.Helper()
	vmID := "vm-1"
	if len(sourceVMID) > 0 {
		vmID = sourceVMID[0]
	}
	seedPublishedPointAt(t, mount, testBackupPointPath(clusterID, pointID), repoID, clusterID, vmID)
}

// testBackupPointPath is where seedPublishedPoint publishes a point: the folder of its VM, named
// app, in its cluster's folder of the "site" site.
func testBackupPointPath(clusterID, pointID string) string {
	return "site/" + clusterID + "/vms/app/" + pointID
}

// testBackupFolder is the folder of cluster-1's points seedPublishedPoint publishes.
const testBackupFolder = "site/cluster-1/vms/app"

// testBackupPointDir is the folder of a point seedPublishedPoint published on mount.
func testBackupPointDir(mount, clusterID, pointID string) string {
	return filepath.Join(mount, filepath.FromSlash(testBackupPointPath(clusterID, pointID)))
}

// seedPublishedPointAt publishes a point at a repo-relative path, `<site>/<cluster>/vms|apps/<name>/<id>`.
func seedPublishedPointAt(t *testing.T, mount, pointPath, repoID, clusterID, vmID string) {
	t.Helper()
	seedPublishedPointCaptured(t, mount, pointPath, repoID, clusterID, vmID, protocol.BackupCaptureStopped)
}

func seedPublishedPointCaptured(t *testing.T, mount, pointPath, repoID, clusterID, vmID, consistency string) {
	t.Helper()
	seedPublishedPointNICs(t, mount, pointPath, repoID, clusterID, vmID, consistency, nil)
}

// seedDiskPayload is a seeded point's disk image: the header of an empty 1 GiB qcow2 image,
// which a restore's staging checks.
var seedDiskPayload = func() []byte {
	b := make([]byte, 512)
	binary.BigEndian.PutUint32(b[0:], 0x514649fb) // magic
	binary.BigEndian.PutUint32(b[4:], 3)          // version
	binary.BigEndian.PutUint32(b[20:], 16)        // cluster bits
	binary.BigEndian.PutUint64(b[24:], 1<<30)     // virtual size
	binary.BigEndian.PutUint32(b[100:], 104)      // header length
	return b
}()

// seedPublishedPointNICs publishes a point whose captured VM has the given network interfaces.
func seedPublishedPointNICs(t *testing.T, mount, pointPath, repoID, clusterID, vmID, consistency string, nics []protocol.VMNIC) {
	t.Helper()
	pointID := pointPath[strings.LastIndex(pointPath, "/")+1:]
	diskPath := filepath.Join(t.TempDir(), "vda.qcow2")
	payload := seedDiskPayload
	if err := os.WriteFile(diskPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	digest := hex.EncodeToString(sum[:])
	captured := protocol.VMCreateSpec{
		ID: vmID, ClusterID: clusterID, HostID: "host-a", Name: "app", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 1, Model: "host-model"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "storage-1", Name: "disk", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		NICs:  nics, Boot: protocol.VMBoot{Firmware: "bios"},
	}
	spec, err := json.Marshal(captured)
	if err != nil {
		t.Fatal(err)
	}
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: pointID, RepositoryID: repoID,
		ClusterID: clusterID, SourceVMID: vmID, SourceVMName: "app", CapturedAt: time.Now().UTC().Truncate(time.Second),
		Consistency: consistency, SpecSHA256: sha256Hex(spec),
		DiskIdentitySHA256: strings.Repeat("b", 64), CapturedSpec: spec,
		Disks: []protocol.BackupDiskArtifact{{
			Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: int64(len(payload)), SHA256: digest,
		}},
		Complete: true, Success: 1,
	}
	if _, err := vmhost.PublishBackupRecoveryPoint(context.Background(), mount, pointPath, manifest, map[string]string{"vda.qcow2": diskPath}); err != nil {
		t.Fatal(err)
	}
}

// testBackupRepositoryStorage opens a registered repository's backend.
func testBackupRepositoryStorage(t *testing.T, s *Store, repositoryID string) backupRepositoryStorage {
	t.Helper()
	repo, err := GetClusterBackupRepository(s, repositoryID)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

// testPointProtected reads a point's repository protection as the walk does.
func testPointProtected(t *testing.T, s *Store, repositoryID, pointID string) bool {
	t.Helper()
	protected, err := backupPointProtected(context.Background(), testBackupRepositoryStorage(t, s, repositoryID), testBackupPointPath(s.State.ClusterID, pointID))
	if err != nil {
		t.Fatal(err)
	}
	return protected
}

func replaceCatalogedPointWithValidManifest(t *testing.T, s *Store, repo protocol.BackupRepository, pointID string) {
	t.Helper()
	if _, err := s.refreshBackupListing(context.Background(), repo.ID); err != nil {
		t.Fatal(err)
	}
	pointDir := testBackupPointDir(repo.MountPath, s.State.ClusterID, pointID)
	manifest, _, err := vmhost.ReadBackupManifest(pointDir)
	if err != nil {
		t.Fatal(err)
	}
	manifest.CapturedAt = manifest.CapturedAt.Add(time.Second)
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := vmhost.AtomicWrite(filepath.Join(pointDir, "manifest.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (filesystemBackupStorage{repo: repo}).StatPoint(context.Background(), testBackupPointPath("cluster-1", pointID)); err != nil {
		t.Fatalf("replacement manifest must remain fully valid: %v", err)
	}
}

// refreshTestBackupListing lists repo-1 again on the master.
func refreshTestBackupListing(t *testing.T, s *Store) {
	t.Helper()
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
}

// seedTestListedPoint publishes point-1 of vm-1 in repo-1 and lists the repository.
func seedTestListedPoint(t *testing.T, s *Store) {
	t.Helper()
	repo, err := GetClusterBackupRepository(s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	seedPublishedPoint(t, repo.MountPath, "repo-1", s.State.ClusterID, "point-1")
	refreshTestBackupListing(t, s)
}

func TestRestoreManifestMustMatchListedDigest(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1")
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	replaceCatalogedPointWithValidManifest(t, s, repo, "point-1")
	point, err := listedBackupPoint(s, repo.ID, "point-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := validatedBackupRestoreManifest(context.Background(), s, repo, point.Path, point.ManifestSHA256); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("valid same-ID replacement must not satisfy the listed digest: %v", err)
	}
	for _, cmd := range []protocol.Command{
		{OperationID: "restore-changed", Kind: protocol.BackupKindRestoreNew,
			Restore: &protocol.RestoreAsNewRequest{RepositoryID: repo.ID, RecoveryPointID: "point-1",
				NewVMID: "11111111-1111-4111-8111-111111111111", NewVMName: "Restored", StorageID: "storage-1"}},
	} {
		result, err := executeBackupCommand(context.Background(), s.dir, s.State, cmd)
		if err != nil || result.Status != "failed" {
			t.Fatalf("%s must refuse changed manifest before placement: %+v err=%v", cmd.Kind, result, err)
		}
		if _, err := os.Stat(filepath.Join(s.dir, "backup-restore", cmd.OperationID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s copied changed point: %v", cmd.Kind, err)
		}
	}
}

func stubReplaceClusterOwner(t *testing.T) {
	t.Helper()
	list, publish := listReplaceSnapshots, publishReplacedVM
	listReplaceSnapshots = func(context.Context, *Store, string) ([]protocol.ClusterVMSnapshot, error) { return nil, nil }
	publishReplacedVM = func(context.Context, *Store) {}
	t.Cleanup(func() { listReplaceSnapshots, publishReplacedVM = list, publish })
}

func TestBackupRetentionRemovesPayloadAfterPublicationAndKeepsPointsInUse(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-a")
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-b")
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-newest")
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for id, age := range map[string]time.Duration{"point-newest": time.Hour, "point-a": 2 * time.Hour, "point-b": 3 * time.Hour} {
		editPointManifest(t, s, "repo-1", id, func(m *protocol.BackupManifest) {
			m.PolicyID, m.CapturedAt = "policy-1", now.Add(-age)
		})
	}
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "restore-a", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1",
		RepositoryID: "repo-1", RecoveryPointID: "point-a", NewVMID: "vm-new", Stage: "staging", Status: "pending", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := pruneTestSource(context.Background(), s, "repo-1", "vm-1", "policy-1", protocol.BackupRetention{KeepLatest: 0}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(testBackupPointDir(mount, "cluster-1", "point-a")); err != nil {
		t.Fatalf("payload in use was deleted: %v", err)
	}
	if _, err := os.Stat(testBackupPointDir(mount, "cluster-1", "point-b")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unprotected payload was retained: %v", err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "point-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "point-b"); !errors.Is(err, errBackupNotListed) {
		t.Fatalf("pruned payload remains cataloged: %v", err)
	}
}

func TestRestoreAsNewPreEffectPlacementRefusalFailsAndReleasesPoint(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1")
	refreshTestBackupListing(t, s)
	cmd := protocol.Command{OperationID: "restore-placement-refused", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-unavailable", HostID: s.State.HostID}}
	result, err := executeRestoreAsNew(context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "failed" || result.Error == "" {
		t.Fatalf("pre-effect restore placement refusal must fail with reason: %+v %v", result, err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil || run.Status != "failed" || run.Stage != restoreStaging || run.Error != result.Error {
		t.Fatalf("run lost definite refusal: %+v %v", run, err)
	}
	pins := s.pointsInUse()
	if pins["point-1"] {
		t.Fatalf("pin remained after definite refusal: %+v %v", pins, err)
	}
}

func TestRestoreAsNewCapacityHeadsUp(t *testing.T) {
	h := newAsNewTestHost(t)
	restoreSettings = func(_ *vmhost.ManagedEngine, _ context.Context, spec *protocol.VMCreateSpec) ([]protocol.BackupAdvisory, error) {
		spec.Memory.Mode = "maximum"
		return []protocol.BackupAdvisory{{Code: "memory_mode_changed", Message: "Dedicated memory is unavailable."}}, nil
	}
	result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" || result.Error != "" || h.writes != 1 {
		t.Fatalf("restore: %+v %v", result, err)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	var spec protocol.VMCreateSpec
	if err != nil || json.Unmarshal(run.AdmittedSpec, &spec) != nil || spec.Memory.Mode != "maximum" || run.Error != "" || !slices.ContainsFunc(run.Advisories, func(a protocol.BackupAdvisory) bool { return a.Code == "memory_mode_changed" }) {
		t.Fatalf("run: %+v %v", run, err)
	}
}

func TestRestoresSharePointAndChooseDistinctTargets(t *testing.T) {
	s := seedBackupMaster(t)
	backupSeedNFSRepo(t, s)
	seedTestListedPoint(t, s)
	makeRestore := func(operationID, vmID string) protocol.Command {
		return protocol.Command{OperationID: operationID, Kind: protocol.BackupKindRestoreNew,
			Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
				NewVMID: vmID, NewVMName: operationID, StorageID: "storage-1", HostID: s.State.HostID}}
	}
	first := makeRestore("restore-first", "22222222-2222-4222-8222-222222222222")
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &first}); response.Err != nil {
		t.Fatalf("first restore admission: %+v", response)
	}
	run, err := loadClusterBackupRun(s, first.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	run.Status, run.Stage, run.Error = "needs_attention", "placement", "native placement unresolved"
	if err := SettleClusterBackupRun(s, run, nil); err != nil {
		t.Fatal(err)
	}
	entry := s.State.Journal[first.OperationID]
	entry.Status, entry.Error = "needs_attention", run.Error
	s.State.Journal[first.OperationID] = entry
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	// Promotion transfers the run, while the new master's journal does not contain the old
	// master's execution command.
	delete(s.State.Journal, first.OperationID)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	// An exact retry journals the unfinished run again; it resumes with the point it was bound to.
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &first}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("promoted master did not resume the unfinished restore: %+v", response)
	}
	if resumed, err := loadClusterBackupRun(s, first.OperationID); err != nil || resumed.PointPath != run.PointPath || resumed.ManifestSHA256 != run.ManifestSHA256 {
		t.Fatalf("resumed run = %+v, %v", resumed, err)
	}
	changed := makeRestore(first.OperationID, "44444444-4444-4444-8444-444444444444")
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &changed}); !errors.Is(response.Err, ErrBackupConflict) {
		t.Fatalf("changed intent reused retained restore operation: %+v", response)
	}
	second := makeRestore("restore-second", "33333333-3333-4333-8333-333333333333")
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &second}); response.Err != nil {
		t.Fatalf("distinct target blocked by another restore of the point: %+v", response)
	}
	copyRequest := makeRestore("restore-same-target", first.Restore.NewVMID)
	if response := acceptBackupRequest(t.Context(), s, BackupRequest{Command: &copyRequest}); response.Err != nil {
		t.Fatalf("second copy: %+v", response)
	}
	if copyRun, err := loadClusterBackupRun(s, copyRequest.OperationID); err != nil || copyRun.NewVMID == run.NewVMID {
		t.Fatalf("same target: %+v %v", copyRun, err)
	}
	for _, id := range []string{first.OperationID, second.OperationID, copyRequest.OperationID} {
		if !s.pointsInUse()["point-1"] {
			t.Fatalf("point released while restore %s is unfinished", id)
		}
		run, err := loadClusterBackupRun(s, id)
		if err != nil {
			t.Fatal(err)
		}
		run.Status, run.Stage, run.Error = "failed", "failed", "restore abandoned"
		if err := SettleClusterBackupRun(s, run, nil); err != nil {
			t.Fatal(err)
		}
	}
	if s.pointsInUse()["point-1"] {
		t.Fatal("point still in use after both restores ended")
	}
}

func TestRestoreReservationLateErrorKeepsPointInUse(t *testing.T) {
	s := seedBackupMaster(t)
	backupSeedNFSRepo(t, s)
	seedTestListedPoint(t, s)
	previous := reserveBackupRun
	reserveBackupRun = func(store *Store, run protocol.BackupRun) (protocol.BackupRun, error) {
		if _, err := previous(store, run); err != nil {
			return protocol.BackupRun{}, err
		}
		return protocol.BackupRun{}, errors.New("simulated failed durability acknowledgment")
	}
	t.Cleanup(func() { reserveBackupRun = previous })
	cmd := protocol.Command{OperationID: "restore-late-error", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: s.State.HostID}}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if response.Err == nil {
		t.Fatalf("expected simulated reservation failure: %+v", response)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil || run.Status != "pending" {
		t.Fatalf("durable run disappeared: %+v %v", run, err)
	}
	pins := s.pointsInUse()
	if !pins["point-1"] {
		t.Fatalf("pin cleared despite uncertain reservation: %+v %v", pins, err)
	}
}

func TestRestoreReservationRefusalLeavesPointFree(t *testing.T) {
	for _, collision := range []bool{false, true} {
		name := "write refused"
		if collision {
			name = "operation collision"
		}
		t.Run(name, func(t *testing.T) {
			s := seedBackupMaster(t)
			backupSeedNFSRepo(t, s)
			seedTestListedPoint(t, s)
			cmd := protocol.Command{OperationID: "restore-reserve-refused", Kind: protocol.BackupKindRestoreNew,
				Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
					NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: s.State.HostID}}
			if collision {
				if _, err := ReserveClusterBackupRun(s, protocol.BackupRun{
					OperationID: cmd.OperationID, Kind: protocol.BackupKindRestoreNew, ClusterID: s.State.ClusterID,
					HostID: s.State.HostID, RepositoryID: "repo-1", RecoveryPointID: "other-point",
					NewVMID: cmd.Restore.NewVMID, IntentSHA256: strings.Repeat("a", 64),
					Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC(),
				}); err != nil {
					t.Fatal(err)
				}
			} else {
				previous := reserveBackupRun
				reserveBackupRun = func(*Store, protocol.BackupRun) (protocol.BackupRun, error) {
					return protocol.BackupRun{}, errors.New("simulated prewrite refusal")
				}
				t.Cleanup(func() { reserveBackupRun = previous })
			}
			if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd}); response.Err == nil {
				t.Fatal("restore reservation refusal was accepted")
			}
			pins := s.pointsInUse()
			if pins["point-1"] {
				t.Fatalf("refused restore left the point in use: %+v", pins)
			}
		})
	}
}

func TestBackupRestoreRefusesManifestPointAlias(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	repo, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-real")
	if err := os.Symlink(testBackupPointDir(mount, "cluster-1", "point-real"), testBackupPointDir(mount, "cluster-1", "point-alias")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (filesystemBackupStorage{repo: repo}).StatPoint(context.Background(), testBackupPointPath("cluster-1", "point-alias")); err == nil {
		t.Fatalf("alias must not select a different recovery point: %v", err)
	}
}

// A point whose captured spec today's rules reject stays listed; only its restore is refused.
func TestRestoreAsNewRefusesSpecTodaysRulesReject(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPointWithRejectedSpec(t, mount, "repo-1", "cluster-1", "point-rejected-spec")
	refreshTestBackupListing(t, s)
	cmd := protocol.Command{
		OperationID: "restore-nospec", Kind: "backup-restore-as-new",
		Restore: &protocol.RestoreAsNewRequest{
			RepositoryID: "repo-1", RecoveryPointID: "point-rejected-spec",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: s.State.HostID,
		},
	}
	result, err := executeBackupCommand(context.Background(), s.dir, s.State, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "failed" || !strings.Contains(result.Error, "VM settings cannot be restored") {
		t.Fatalf("want a refused restore, got %#v", result)
	}
}

func seedPublishedPointWithRejectedSpec(t *testing.T, mount, repoID, clusterID, pointID string) {
	t.Helper()
	diskPath := filepath.Join(t.TempDir(), "vda.qcow2")
	payload := []byte("point-data")
	if err := os.WriteFile(diskPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	spec := json.RawMessage(`{"id":"vm-1","name":"app","cpu":{"count":0},"field_from_another_build":true}`)
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: pointID, RepositoryID: repoID,
		ClusterID: clusterID, SourceVMID: "vm-1", SourceVMName: "app", CapturedAt: time.Now().UTC().Truncate(time.Second),
		Consistency: protocol.BackupCaptureStopped, SpecSHA256: sha256Hex(spec), CapturedSpec: spec,
		DiskIdentitySHA256: strings.Repeat("b", 64),
		Disks: []protocol.BackupDiskArtifact{{
			Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: int64(len(payload)), SHA256: hex.EncodeToString(sum[:]),
		}},
		Complete: true, Success: 1,
	}
	if _, err := vmhost.PublishBackupRecoveryPoint(context.Background(), mount, testBackupPointPath(clusterID, pointID), manifest, map[string]string{"vda.qcow2": diskPath}); err != nil {
		t.Fatal(err)
	}
}

func writeSnapshotTestVMJournalWithDisk(t *testing.T, s *Store, vm *protocol.VMCreateSpec, disk string) {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm},
		"result":  protocol.Result{OperationID: "create-1", Status: "succeeded"},
		"stage":   "defined",
		"disks":   []string{disk},
		"targets": []string{"vda"},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "create-1.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

// Protection is the marker in the point folder, so a fresh listing on any master reads it back.
func TestProtectionSurvivesAFreshListing(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-old")
	refreshTestBackupListing(t, s)
	if _, err := SetClusterBackupPointProtected(s, protocol.ProtectRecoveryPointRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-old", Protected: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(backupListingPath(s, "repo-1")); err != nil {
		t.Fatal(err)
	}
	point, err := refreshedPoint(context.Background(), s, "repo-1", "point-old")
	if err != nil || !point.Protected {
		t.Fatalf("protection must come back with a fresh listing: %#v err=%v", point, err)
	}
	if !testPointProtected(t, s, "repo-1", "point-old") {
		t.Fatal("repository protect marker missing")
	}
}

func TestListingSkipsInvalidManifests(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-ok")
	badDir := testBackupPointDir(mount, "cluster-1", "point-bad")
	if err := os.MkdirAll(badDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "manifest.json"), []byte(`{"version":1,"complete":false}`), 0644); err != nil {
		t.Fatal(err)
	}
	listing, err := s.refreshBackupListing(context.Background(), "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(listing.Points) != 1 || listing.Points[0].ID != "point-ok" || !listing.Incomplete {
		t.Fatalf("only the valid point is listed, and an unreadable own point leaves the listing incomplete: %#v", listing)
	}
}

func TestRepositoryRefreshRetriesPendingReceipt(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-ok")
	cmd := protocol.Command{OperationID: "rebuild-retry", Kind: "backup-repository-refresh",
		BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-1"}}
	reserved := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd, ReserveOnly: true})
	if reserved.Err != nil || reserved.Result == nil || reserved.Result.Status != "pending" {
		t.Fatalf("reserve rebuild: %+v", reserved)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	settleBackupMetadataResponse(s, cmd, receipt, BackupResponse{Err: ErrBackupUnavailable})
	status := acceptBackupRequestUnrecorded(context.Background(), s, BackupRequest{OperationID: cmd.OperationID})
	if status.Err != nil || status.Result == nil || status.Result.Status != "pending" || status.Result.Error == "" {
		t.Fatalf("reserved rebuild status: %+v", status)
	}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" ||
		len(response.Catalog) != 1 || response.Catalog[0].ID != "point-ok" {
		t.Fatalf("pending rebuild did not resume: %+v", response)
	}
	replay := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "succeeded" {
		t.Fatalf("settled rebuild did not replay: %+v", replay)
	}
}

func TestRepositoryRefreshLocalRetrySettlesControllerJournal(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-ok")
	cmd := protocol.Command{OperationID: "rebuild-controller-retry", Kind: "backup-repository-refresh",
		BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-1"}}
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd, ReserveOnly: true}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("reserve: %+v", response)
	}
	s.State.Journal[cmd.OperationID] = JournalEntry{Status: "needs_attention", Error: "corrupt artifact",
		Command: &cmd, ObservedAt: time.Now().UTC()}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
		t.Fatalf("repaired Core-local retry: %+v", response)
	}
	entry := s.State.Journal[cmd.OperationID]
	if entry.Status != "succeeded" || entry.Error != "" {
		t.Fatalf("Controller journal did not settle: %+v", entry)
	}
	status := acceptBackupRequestUnrecorded(context.Background(), s, BackupRequest{OperationID: cmd.OperationID})
	if status.Err != nil || status.Result == nil || status.Result.Status != "succeeded" {
		t.Fatalf("Core operation status stayed stale: %+v", status)
	}
	outcomes := commandOutcomes(s.State.Journal, nil)
	if len(outcomes) != 1 || outcomes[0].OperationID != cmd.OperationID || outcomes[0].Status != "succeeded" {
		t.Fatalf("Core outcome projection: %+v", outcomes)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(s.dir)
	if err == nil {
		defer reopened.Close()
	}
	if err != nil || reopened.State.Journal[cmd.OperationID].Status != "succeeded" {
		t.Fatalf("durable Controller journal: %+v %v", reopened, err)
	}
}

func TestRepositoryRefreshReceiptReconcilesStaleJournalAfterRestart(t *testing.T) {
	s := seedBackupMaster(t)
	cmd := protocol.Command{OperationID: "rebuild-crash-gap", Kind: "backup-repository-refresh",
		BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-1"}}
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd, ReserveOnly: true}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("reserve: %+v", response)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Status, receipt.Error, receipt.ObservedAt = "succeeded", "", time.Now().UTC()
	if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
		t.Fatal(err)
	}
	s.State.Journal[cmd.OperationID] = JournalEntry{Status: "needs_attention", Error: "interrupted before journal settlement", Command: &cmd}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	// Only the writable cluster authority may settle a journal from its receipt.
	transfer := &clusterTransferRecord{OperationID: "freeze-journal", Action: "promote", Role: "source",
		Stage: "freeze", Status: "pending", TargetHostID: "member-1", Frozen: true}
	if err := saveClusterTransfer(reopened, transfer); err != nil {
		t.Fatal(err)
	}
	if err := reconcileCatalogMetadataJournal(reopened, cmd.OperationID); err == nil ||
		reopened.State.Journal[cmd.OperationID].Status != "needs_attention" {
		t.Fatalf("frozen authority settled journal: %+v %v", reopened.State.Journal[cmd.OperationID], err)
	}
	transfer.Stage, transfer.Status, transfer.Frozen = "aborted", "failed", false
	if err := saveClusterTransfer(reopened, transfer); err != nil {
		t.Fatal(err)
	}
	if err := reconcileCatalogMetadataJournal(reopened, cmd.OperationID); err != nil {
		t.Fatal(err)
	}
	if reopened.State.Journal[cmd.OperationID].Status != "succeeded" {
		t.Fatal("durable receipt did not settle stale journal")
	}
	entry := reopened.State.Journal[cmd.OperationID]
	entry.Status = "failed"
	entry.Error = "terminal result"
	reopened.State.Journal[cmd.OperationID] = entry
	if err := reconcileCatalogMetadataJournal(reopened, cmd.OperationID); err != nil || reopened.State.Journal[cmd.OperationID].Status != "failed" {
		t.Fatalf("terminal result was changed: %+v %v", reopened.State.Journal[cmd.OperationID], err)
	}
	entry.Status = "needs_attention"
	wrong := cmd
	wrong.BackupRefresh = &protocol.BackupRefreshRequest{RepositoryID: "repo-other"}
	entry.Command = &wrong
	reopened.State.Journal[cmd.OperationID] = entry
	if err := reconcileCatalogMetadataJournal(reopened, cmd.OperationID); !errors.Is(err, ErrBackupConflict) ||
		reopened.State.Journal[cmd.OperationID].Status != "needs_attention" {
		t.Fatalf("mismatched intent settled: %+v %v", reopened.State.Journal[cmd.OperationID], err)
	}
}

// A receipt settled outside the Run loop, such as by a worker that lost its
// reply, reaches the Controller-visible journal on a later backup tick.
func TestRunLoopSettlesRefreshJournalFromLaterReceipt(t *testing.T) {
	s := seedBackupMaster(t)
	cmd := protocol.Command{OperationID: "rebuild-run-loop", Kind: "backup-repository-refresh",
		BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-1"}}
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd, ReserveOnly: true}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("reserve: %+v", response)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	s.State.Journal[cmd.OperationID] = JournalEntry{Status: "needs_attention", Error: "scan reply lost", Command: &cmd}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	worker := &Store{dir: s.dir, State: copyState(s.State)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: time.Hour, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 20 * time.Millisecond})
	}()
	// Any answered request proves Run finished its startup reconciliation.
	runLoopPeerRequest(t, ctx, s, done, BackupRequest{})
	receipt.Status, receipt.ObservedAt = "succeeded", time.Now().UTC()
	clusterBackupAuthorityMu.Lock()
	err = saveClusterBackupMetadataReceipt(worker, receipt)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for {
		raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
		var observed State
		if err == nil && json.Unmarshal(raw, &observed) == nil && observed.Journal[cmd.OperationID].Status == "succeeded" {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Core Run stopped before journal settlement: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("Core Run left the catalog journal needing attention after its receipt settled")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Core Run stopped with error: %v", err)
	}
}

func TestRepositoryRefreshReceiptWriteFailureIsPersistenceError(t *testing.T) {
	for _, failedScan := range []bool{false, true} {
		name := "success"
		if failedScan {
			name = "failed-scan"
		}
		t.Run(name, func(t *testing.T) {
			s := seedBackupMaster(t)
			cmd := protocol.Command{OperationID: "rebuild-receipt-failure", Kind: "backup-repository-refresh",
				BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-1"}}
			if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd, ReserveOnly: true}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
				t.Fatalf("reserve: %+v", response)
			}
			receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			previous := writeBackupMetadataReceipt
			writeBackupMetadataReceipt = func(string, []byte, os.FileMode) error {
				return errors.New("injected receipt write failure")
			}
			t.Cleanup(func() { writeBackupMetadataReceipt = previous })
			response := BackupResponse{Result: &protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}}
			if failedScan {
				response = BackupResponse{Err: ErrBackupUnavailable}
			}
			got := settleBackupMetadataResponse(s, cmd, receipt, response)
			var persistence persistenceError
			if !errors.As(got.Err, &persistence) {
				t.Fatalf("receipt write failure was not fatal persistence error: %+v", got)
			}
		})
	}
}

func TestRepositoryRefreshReceiptAdmissionRefusalIsNotPersistenceError(t *testing.T) {
	s := seedBackupMaster(t)
	cmd := protocol.Command{OperationID: "rebuild-admission-refusal", Kind: "backup-repository-refresh",
		BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-1"}}
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd, ReserveOnly: true}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("reserve: %+v", response)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	// Settlement is never gated on member replicas; a frozen authority is the
	// admission refusal left for it.
	if err := saveClusterTransfer(s, &clusterTransferRecord{OperationID: "freeze-receipt", Action: "promote", Role: "source",
		Stage: "freeze", Status: "pending", TargetHostID: "member-1", Frozen: true}); err != nil {
		t.Fatal(err)
	}
	got := settleBackupMetadataResponse(s, cmd, receipt, BackupResponse{Result: &protocol.Result{
		OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC(),
	}})
	var persistence persistenceError
	if got.Err == nil || errors.As(got.Err, &persistence) {
		t.Fatalf("authority admission refusal was classified as storage failure: %+v", got)
	}
	stored, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil || stored.Status != "pending" {
		t.Fatalf("refused receipt changed: %+v %v", stored, err)
	}
}

func TestRepositoryRefreshJournalWriteFailureRecoversFromReceipt(t *testing.T) {
	s := seedBackupMaster(t)
	cmd := protocol.Command{OperationID: "rebuild-journal-failure", Kind: "backup-repository-refresh",
		BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-1"}}
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd, ReserveOnly: true}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("reserve: %+v", response)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	s.State.Journal[cmd.OperationID] = JournalEntry{Status: "needs_attention", Command: &cmd}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s.beforePublish = func() error { return errors.New("injected journal write failure") }
	response := settleBackupMetadataResponse(s, cmd, receipt, BackupResponse{Result: &protocol.Result{
		OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC(),
	}})
	var persistence persistenceError
	if !errors.As(response.Err, &persistence) {
		t.Fatalf("journal write failure was not fatal: %+v", response)
	}
	s.beforePublish = nil
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.State.Journal[cmd.OperationID].Status != "needs_attention" {
		t.Fatal("injected failure unexpectedly persisted journal")
	}
	if err := reconcileCatalogMetadataJournal(reopened, cmd.OperationID); err != nil ||
		reopened.State.Journal[cmd.OperationID].Status != "succeeded" {
		t.Fatalf("receipt did not recover journal: %+v %v", reopened.State.Journal[cmd.OperationID], err)
	}
}
