// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestVerifyBackupRepositoryRejectsWrongMountedSource(t *testing.T) {
	oldRoot, oldRun := storageMountRoot, nativeRun
	storageMountRoot = t.TempDir()
	t.Cleanup(func() { storageMountRoot, nativeRun = oldRoot, oldRun })
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindNFS,
		Source:   protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
		Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export/backups", FilesystemID: "0:42"},
	}
	repo.MountPath = remoteMountPath(backupStorageRegistration(repo))
	nativeRun = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name != "findmnt" {
			t.Fatalf("unexpected native call: %s", name)
		}
		return []byte("other.example.test:/export/backups nfs4 rw,hard " + repo.MountPath + "\n"), nil
	}
	if err := VerifyBackupRepository(context.Background(), repo); err == nil {
		t.Fatal("backup repository must reject a different mounted NFS source")
	}
}

func TestSMBBackupRegistrationUsesSealedMountAndPrivateCredential(t *testing.T) {
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups", Directory: "cluster-1"},
		SMBIdentity:   &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)},
		CredentialRef: "receipt-1",
	}
	registration := backupStorageRegistration(repo)
	if registration.Kind != protocol.StorageKindSMB || registration.Source.SMB != repo.SMBSource ||
		registration.Identity.SMB != repo.SMBIdentity || registration.CredentialReceipt != repo.CredentialRef ||
		registration.Source.NFS != nil {
		t.Fatalf("incorrect SMB backup storage registration: %+v", registration)
	}
	repo.SMBIdentity.Server = "other.example.test"
	repo.MountPath = remoteMountPath(registration)
	if err := VerifyBackupRepository(context.Background(), repo); err == nil {
		t.Fatal("backup repository must reject a changed SMB source before mount access")
	}
}

func TestBackupFilesystemPublicationProbe(t *testing.T) {
	root := t.TempDir()
	stale, recent := filepath.Join(root, ".nex-backup-probe-crashed"), filepath.Join(root, ".nex-backup-probe-running")
	for _, dir := range []string{stale, recent} {
		if err := os.MkdirAll(filepath.Join(dir, "artifact"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	if err := probeBackupFilesystemPublication(root); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(recent) {
		t.Fatalf("publication probe left stale or removed live entries: %v, %v", entries, err)
	}
	if err := probeBackupFilesystemPublication(filepath.Join(root, "absent")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing repository root must fail: %v", err)
	}
}

// tempBackupSMBCredentialRoot keeps the sealed credential directory inside the test.
func tempBackupSMBCredentialRoot(t *testing.T) string {
	t.Helper()
	previous := backupSMBCredentialRoot
	backupSMBCredentialRoot = filepath.Join(t.TempDir(), "backup-smb-credentials")
	t.Cleanup(func() { backupSMBCredentialRoot = previous })
	return backupSMBCredentialRoot
}

func TestVerifySMBBackupReadSkipsPublicationProbe(t *testing.T) {
	root := t.TempDir()
	previousInspect, previousQEMU, previousProbe := inspectBackupSMB, probeBackupQEMUAccess, probeBackupPublication
	t.Cleanup(func() {
		inspectBackupSMB, probeBackupQEMUAccess, probeBackupPublication = previousInspect, previousQEMU, previousProbe
	})
	inspectBackupSMB = func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: root, Observed: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{
			Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32),
		}}}, nil
	}
	qemuCalls, publicationCalls := 0, 0
	probeBackupQEMUAccess = func(context.Context, string) error { qemuCalls++; return nil }
	probeBackupPublication = func(string) error { publicationCalls++; return errors.New("repository is read-only") }
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
		SMBIdentity:   &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)},
		CredentialRef: "receipt-1", MountPath: root,
	}
	if err := VerifyBackupRepositoryRead(context.Background(), repo); err != nil {
		t.Fatalf("read verification: %v", err)
	}
	if qemuCalls != 0 || publicationCalls != 0 {
		t.Fatalf("read verification wrote to repository: QEMU=%d publication=%d", qemuCalls, publicationCalls)
	}
	if err := VerifyBackupRepository(context.Background(), repo); err == nil {
		t.Fatal("writable verification accepted denied publication")
	}
	if qemuCalls != 1 || publicationCalls != 1 {
		t.Fatalf("writable verification skipped probes: QEMU=%d publication=%d", qemuCalls, publicationCalls)
	}
	repo.SMBIdentity.MarkerID = strings.Repeat("b", 32)
	if err := VerifyBackupRepositoryRead(context.Background(), repo); err == nil {
		t.Fatal("read verification accepted wrong share marker")
	}
}

func TestPrepareBackupRepositorySMBSealsCredentialFile(t *testing.T) {
	root, credentialRoot := t.TempDir(), tempBackupSMBCredentialRoot(t)
	var seen string
	previousUnits, previousPrepare := storageUnitRoot, prepareBackupSMB
	storageUnitRoot = t.TempDir()
	t.Cleanup(func() { storageUnitRoot, prepareBackupSMB = previousUnits, previousPrepare })
	prepareBackupSMB = func(ctx context.Context, registration protocol.StorageRegistration) (storageAccess, error) {
		credential, err := credentialFile(ctx, registration)
		if err != nil {
			return storageAccess{}, err
		}
		info, err := os.Stat(credential)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("credential mode: %v, %v", info, err)
		}
		if data, err := os.ReadFile(credential); err != nil || string(data) != "username=backup\npassword=private-example-secret\ndomain=EXAMPLE\n" {
			t.Fatalf("credential body: %q, %v", data, err)
		}
		seen = credential
		return storageAccess{Path: root, Observed: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{
			Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32),
		}}}, nil
	}
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindSMB3,
		SMBSource: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"}, CredentialRef: "receipt-1",
	}
	creds := protocol.StorageCredentials{Username: "backup", Secret: "private-example-secret", Domain: "EXAMPLE"}
	for i := 0; i < 2; i++ {
		prepared, err := PrepareBackupRepositorySMB(context.Background(), repo, creds)
		if err != nil || prepared.MountPath != root || prepared.SMBIdentity == nil {
			t.Fatalf("prepare %d: %+v, %v", i, prepared, err)
		}
		if seen != filepath.Join(credentialRoot, repo.CredentialRef) {
			t.Fatalf("mount read %q, not the sealed credential file", seen)
		}
	}
	if err := DetachBackupRepository(context.Background(), repo); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(seen); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sealed credential survived detach: %v", err)
	}
	for _, domain := range []string{"EX,AMPLE", "EX=AMPLE", "EX\nAMPLE", "EX AMPLE"} {
		bad := creds
		bad.Domain = domain
		if _, err := PrepareBackupRepositorySMB(context.Background(), repo, bad); err == nil {
			t.Fatalf("domain %q accepted", domain)
		}
	}
}

// Preparing a mount that already uses the sealed file must not seal again.
func TestPrepareBackupRepositorySMBKeepsSealedFileOfMountedRepository(t *testing.T) {
	root, credentialRoot := t.TempDir(), tempBackupSMBCredentialRoot(t)
	previousUnits, previousPrepare := storageUnitRoot, prepareBackupSMB
	storageUnitRoot = t.TempDir()
	t.Cleanup(func() { storageUnitRoot, prepareBackupSMB = previousUnits, previousPrepare })
	prepareBackupSMB = func(context.Context, protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: root, Observed: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{
			Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32),
		}}}, nil
	}
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindSMB3,
		SMBSource: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"}, CredentialRef: "receipt-1",
	}
	registration := backupStorageRegistration(repo)
	_, unitPath := remoteUnitPath(registration)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0700); err != nil {
		t.Fatal(err)
	}
	sealed := filepath.Join(credentialRoot, repo.CredentialRef)
	unit := remoteUnit("//smb.example.test/backups", remoteMountPath(registration), "cifs", smbMountOptions("1000", "1000", sealed))
	if err := os.WriteFile(unitPath, unit, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(credentialRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sealed, []byte("already written"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareBackupRepositorySMB(context.Background(), repo, protocol.StorageCredentials{Username: "backup", Secret: "private-example-secret"}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(sealed); err != nil || string(got) != "already written" {
		t.Fatalf("prepare rewrote the file: %q %v", got, err)
	}
}

func TestPrepareBackupRepositorySMBRejectsCredentialRotationBeforeWritingMaterial(t *testing.T) {
	credentialRoot := tempBackupSMBCredentialRoot(t)
	previousUnits := storageUnitRoot
	storageUnitRoot = t.TempDir()
	t.Cleanup(func() { storageUnitRoot = previousUnits })
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
		CredentialRef: "new-receipt",
	}
	registration := backupStorageRegistration(repo)
	_, unitPath := remoteUnitPath(registration)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0700); err != nil {
		t.Fatal(err)
	}
	oldUnit := remoteUnit("//smb.example.test/backups", remoteMountPath(registration), "cifs",
		smbMountOptions("1000", "1000", filepath.Join(credentialRoot, "old-receipt")))
	if err := os.WriteFile(unitPath, oldUnit, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareBackupRepositorySMB(context.Background(), repo, protocol.StorageCredentials{Username: "backup", Secret: "new-secret"}); err == nil {
		t.Fatal("mounted repository accepted credential rotation without a dependency-safe remount")
	}
	if data, err := os.ReadFile(unitPath); err != nil || string(data) != string(oldUnit) {
		t.Fatalf("failed rotation changed the mount unit: %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(credentialRoot, repo.CredentialRef)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed rotation materialized new credentials: %v", err)
	}
}

// testBackupFolderPath is the <site>/<cluster>/vms/<vm> folder the tests below publish into.
const testBackupFolderPath = "site/cluster/vms/vm"

// testBackupFolder returns a repository root and its testBackupFolderPath folder.
func testBackupFolder(t *testing.T) (repo, folder string) {
	repo = t.TempDir()
	return repo, filepath.Join(repo, filepath.FromSlash(testBackupFolderPath))
}

func TestPublishBackupRecoveryPointRequiresCompleteManifest(t *testing.T) {
	repo, root := testBackupFolder(t)
	diskPath := filepath.Join(t.TempDir(), "vda.qcow2")
	if err := os.WriteFile(diskPath, []byte("standalone-disk"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := fileSHA256(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: "point-1", RepositoryID: "repo-1",
		ClusterID: "cluster-1", SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: testBackupSpecSHA256, CapturedSpec: testBackupSpec, DiskIdentitySHA256: strings.Repeat("b", 64),
		Disks:    []protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: size, SHA256: sum}},
		Complete: true, Success: 1,
	}
	digest, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+manifest.RecoveryPointID, manifest, map[string]string{"vda.qcow2": diskPath})
	if err != nil || len(digest) != 64 {
		t.Fatalf("publish: digest=%q err=%v", digest, err)
	}
	if _, err := os.Stat(filepath.Join(root, "point-1", backupManifestName)); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), backupStagingPrefix) {
			t.Fatalf("staging directory remained after publish: %s", entry.Name())
		}
	}
	incomplete := manifest
	incomplete.RecoveryPointID = "point-2"
	incomplete.Success = 0
	if _, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+incomplete.RecoveryPointID, incomplete, map[string]string{"vda.qcow2": diskPath}); err == nil {
		t.Fatal("success=0 must never publish")
	}
	if _, err := os.Stat(filepath.Join(root, "point-2")); !os.IsNotExist(err) {
		t.Fatal("incomplete recovery point must not exist")
	}
}

func TestPublishBackupRecoveryPointExactRetrySettlesWithoutRepublish(t *testing.T) {
	repo, root := testBackupFolder(t)
	diskPath := filepath.Join(t.TempDir(), "vda.qcow2")
	if err := os.WriteFile(diskPath, []byte("standalone-disk"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := fileSHA256(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: "point-retry", RepositoryID: "repo-1",
		ClusterID: "cluster-1", SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: testBackupSpecSHA256, CapturedSpec: testBackupSpec, DiskIdentitySHA256: strings.Repeat("b", 64),
		Disks:    []protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: size, SHA256: sum}},
		Complete: true, Success: 1,
	}
	first, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+manifest.RecoveryPointID, manifest, map[string]string{"vda.qcow2": diskPath})
	if err != nil || len(first) != 64 {
		t.Fatalf("first publish: digest=%q err=%v", first, err)
	}
	before, err := os.ReadFile(filepath.Join(root, "point-retry", backupManifestName))
	if err != nil {
		t.Fatal(err)
	}
	retried := manifest
	retried.CapturedAt = retried.CapturedAt.Add(time.Minute)
	again, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+retried.RecoveryPointID, retried, map[string]string{"vda.qcow2": diskPath})
	if err != nil || again != first {
		t.Fatalf("exact retry must reuse published digest: got=%q want=%q err=%v", again, first, err)
	}
	after, err := os.ReadFile(filepath.Join(root, "point-retry", backupManifestName))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("exact retry must not rewrite the published manifest")
	}
	changed := manifest
	changed.CapturedSpec = json.RawMessage(`{"id":"vm-1","name":"other"}`)
	changed.SpecSHA256 = sha256Hex(changed.CapturedSpec)
	if _, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+changed.RecoveryPointID, changed, map[string]string{"vda.qcow2": diskPath}); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("different input against the same point id must conflict: %v", err)
	}
	changed = manifest
	changed.Disks = append([]protocol.BackupDiskArtifact(nil), manifest.Disks...)
	changed.Disks[0].SHA256 = strings.Repeat("c", 64)
	if _, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+changed.RecoveryPointID, changed, map[string]string{"vda.qcow2": diskPath}); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("different artifact against the same point id must conflict: %v", err)
	}
}

func TestReadBackupManifestRefusesCorruptPayload(t *testing.T) {
	root := t.TempDir()
	point := filepath.Join(root, "point-1")
	if err := os.MkdirAll(point, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(point, backupManifestName), []byte(`{"version":1,"complete":true,"success":1`), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadBackupManifest(point); err == nil {
		t.Fatal("corrupt manifest must be refused")
	}
	bad := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: "point-1", RepositoryID: "repo-1",
		ClusterID: "cluster-1", SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: testBackupSpecSHA256, CapturedSpec: testBackupSpec, DiskIdentitySHA256: strings.Repeat("b", 64),
		Disks:    []protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: 1, SHA256: strings.Repeat("c", 64)}},
		Complete: true, Success: 0,
	}
	raw, _ := json.Marshal(bad)
	if err := os.WriteFile(filepath.Join(point, backupManifestName), raw, 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadBackupManifest(point); err == nil {
		t.Fatal("success=0 manifest must be refused")
	}
}

func TestCopyBackupArtifactsLocalPreservesDigests(t *testing.T) {
	repo, root := testBackupFolder(t)
	diskPath := filepath.Join(t.TempDir(), "vda.qcow2")
	payload := []byte("restore-source")
	if err := os.WriteFile(diskPath, payload, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: "point-1", RepositoryID: "repo-1",
		ClusterID: "cluster-1", SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: testBackupSpecSHA256, CapturedSpec: testBackupSpec, DiskIdentitySHA256: strings.Repeat("b", 64),
		Disks:    []protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}},
		Complete: true, Success: 1,
	}
	if _, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+manifest.RecoveryPointID, manifest, map[string]string{"vda.qcow2": diskPath}); err != nil {
		t.Fatal(err)
	}
	local := filepath.Join(t.TempDir(), "restore-local")
	if err := CopyBackupArtifactsLocal(context.Background(), filepath.Join(root, "point-1"), local, manifest); err != nil {
		t.Fatal(err)
	}
	got, size, err := fileSHA256(filepath.Join(local, "vda.qcow2"))
	if err != nil || got != hex.EncodeToString(sum[:]) || size != int64(len(payload)) {
		t.Fatalf("local copy digest=%s size=%d err=%v", got, size, err)
	}
	if err := CopyBackupArtifactsLocal(context.Background(), filepath.Join(root, "point-1"), local, manifest); err != nil {
		t.Fatalf("same-operation copy retry: %v", err)
	}
	if err := os.WriteFile(filepath.Join(local, "vda.qcow2"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CopyBackupArtifactsLocal(context.Background(), filepath.Join(root, "point-1"), local, manifest); err != nil {
		t.Fatalf("interrupted copy retry: %v", err)
	}
	got, size, err = fileSHA256(filepath.Join(local, "vda.qcow2"))
	if err != nil || got != hex.EncodeToString(sum[:]) || size != int64(len(payload)) {
		t.Fatalf("retried copy digest=%s size=%d err=%v", got, size, err)
	}
}

func TestReadBackupManifestChecksCapturedSpecDigest(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware = "bios"
	vm.MediaID = ""
	vm.Boot.MediaBootOrder = 0
	manifest, err := BuildBackupManifest("point-1", "repo-1", "cluster-1", vm.ID, vm.Name,
		protocol.BackupCaptureStopped, strings.Repeat("b", 64), vm,
		[]protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", SHA256: strings.Repeat("a", 64), Size: 1}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest.CapturedSpec = bytes.Replace(manifest.CapturedSpec, []byte(`"name":"`+vm.Name+`"`), []byte(`"name":"changed after capture"`), 1)
	point := filepath.Join(t.TempDir(), "point-1")
	if err := os.Mkdir(point, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(point, backupManifestName), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadBackupManifest(point); err == nil {
		t.Fatal("changed captured spec must not restore")
	}
}

func TestPublishBackupRecoveryPointCreatesNestedFoldersWithoutFollowingSymlinks(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware = "bios"
	vm.MediaID = ""
	vm.Boot.MediaBootOrder = 0
	payload := []byte("disk")
	sum := sha256.Sum256(payload)
	disk := filepath.Join(t.TempDir(), "vda.qcow2")
	if err := os.WriteFile(disk, payload, 0600); err != nil {
		t.Fatal(err)
	}
	manifest, err := BuildBackupManifest("point-1", "repo-1", "cluster-1", vm.ID, vm.Name, protocol.BackupCaptureStopped, strings.Repeat("b", 64), vm,
		[]protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(payload))}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	files := map[string]string{"vda.qcow2": disk}
	if _, err := PublishBackupRecoveryPoint(context.Background(), root, "../point-1", manifest, files); err == nil {
		t.Fatal("traversing point path accepted")
	}
	if _, err := PublishBackupRecoveryPoint(context.Background(), root, "Site/Cluster/vms/VM/point-1", manifest, files); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadBackupManifest(filepath.Join(root, "Site", "Cluster", "vms", "VM", "point-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "Site", "Cluster", "vms", "VM", backupStagingPrefix+"point-1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging left beside the point: %v", err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "Other")); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishBackupRecoveryPoint(context.Background(), root, "Other/Cluster/vms/VM/point-1", manifest, files); err == nil {
		t.Fatal("symlinked site folder was followed")
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("publication wrote through a symlink: %v", entries)
	}
}

func TestRestoreSpecRejectsUnsafeOrWrongVMIdentity(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware = "bios"
	vm.MediaID = ""
	vm.Boot.MediaBootOrder = 0
	vm.Disks[0].BootOrder = 1
	if _, err := BuildRestoreAsNewSpec(vm, protocol.RestoreAsNewRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "../other-vm",
		NewVMName: "restored", StorageID: "storage-1",
	}, "cluster-1", "host-1"); err == nil {
		t.Fatal("restore VM ID must not escape its storage directory")
	}
	if _, err := BuildRestoreAsNewSpec(vm, protocol.RestoreAsNewRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "22222222-2222-4222-8222-222222222222",
		NewVMName: "restored", StorageID: "storage-1", HostID: "other-host",
	}, "cluster-1", "host-1"); err == nil {
		t.Fatal("restore must not place on a different host than requested")
	}
	other := vm
	other.ID = "22222222-2222-4222-8222-222222222222"
	other.Folder = testVMFolder(other)
	if _, err := BuildRestoreReplaceSpec(vm, other, protocol.RestoreReplaceRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1", OriginalVMID: vm.ID,
		StorageID: "storage-1", ConfirmReplace: true,
	}); err == nil {
		t.Fatal("replace must reject another VM's recovery point")
	}
}

func TestRestoreFirmwareRequiresMatchingState(t *testing.T) {
	vm := managedTestVM()
	var manifest protocol.BackupManifest
	captured := func() json.RawMessage {
		raw, err := json.Marshal(vm)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	manifest.CapturedSpec = captured()
	if err := ValidateBackupFirmwareForRestore(manifest); err != nil {
		t.Fatalf("missing NVRAM can be initialized: %v", err)
	}
	manifest.Firmware = []protocol.BackupFirmwareArtifact{{Kind: "nvram", Filename: "nvram", SHA256: strings.Repeat("a", 64), Size: 1}}
	if err := ValidateBackupFirmwareForRestore(manifest); err != nil {
		t.Fatalf("complete UEFI NVRAM should be supported: %v", err)
	}
	vm.Boot.Firmware = "bios"
	vm.Boot.TPM = protocol.TPM20
	manifest.CapturedSpec = captured()
	if err := ValidateBackupFirmwareForRestore(manifest); err == nil {
		t.Fatal("BIOS restore must refuse unexpected NVRAM")
	}
	manifest.Firmware = []protocol.BackupFirmwareArtifact{{Kind: "swtpm", Filename: "swtpm.tar", SHA256: strings.Repeat("b", 64), Size: 1}}
	if err := ValidateBackupFirmwareForRestore(manifest); err != nil {
		t.Fatalf("complete TPM artifact should pass profile validation: %v", err)
	}
	vm.Boot.TPM = protocol.TPMNone
	manifest.CapturedSpec, manifest.Firmware = captured(), nil
	if err := ValidateBackupFirmwareForRestore(manifest); err != nil {
		t.Fatal(err)
	}
}

// testAcquisition records into memory only.
func testAcquisition() Acquisition {
	owned := []OwnedArtifact{}
	return Acquisition{Owned: &owned, Save: func() error { return nil }}
}

func TestManagedTPMStateSourceRequiresDefaultUUIDTree(t *testing.T) {
	oldRoot := backupTPMStateRoot
	backupTPMStateRoot = t.TempDir()
	t.Cleanup(func() { backupTPMStateRoot = oldRoot })
	vm := managedTestVM()
	domain := managedDomain{UUID: vm.ID}
	domain.Devices.TPM = emulatedTPM()
	defaultBase := filepath.Join(backupTPMStateRoot, vm.ID)
	for _, source := range []string{"", filepath.Join(defaultBase, "tpm2")} {
		if source == "" {
			domain.Devices.TPM.Backend.Source = nil
		} else {
			domain.Devices.TPM.Backend.Source = &managedTPMSource{Type: "dir", Path: source}
		}
		got, err := managedTPMStateSource(domain, vm.ID)
		if err != nil || got != defaultBase {
			t.Fatalf("source %q: got %q, want %q: %v", source, got, defaultBase, err)
		}
	}
	if err := os.MkdirAll(filepath.Join(defaultBase, "tpm2"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defaultBase, "tpm2", "tpm2-00.permall"), []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}
	domain.Devices.TPM.Backend.Source = &managedTPMSource{Type: "dir", Path: filepath.Join(defaultBase, "tpm2")}
	artifacts, err := snapshotFirmwareSources(context.Background(), domain, vm.ID, t.TempDir(), "backup", "")
	if err != nil || len(artifacts) != 1 || artifacts[0].SourcePath != defaultBase || !artifacts[0].SourceManifest.Exists {
		t.Fatalf("restored TPM capture source: %+v, %v", artifacts, err)
	}
	if _, err := copyManagedSnapshotFirmware(context.Background(), artifacts[0].SourcePath, filepath.Join(t.TempDir(), "swtpm-tree")); err != nil {
		t.Fatalf("capturing restored TPM tree: %v", err)
	}
	domain.Devices.TPM.Backend.Source.Path = filepath.Join(backupTPMStateRoot, "foreign", "tpm2")
	if _, err := managedTPMStateSource(domain, vm.ID); err == nil {
		t.Fatal("foreign TPM tree must be refused")
	}
}

func TestBackupTPMRootAccessibleCreatesOnlyMissingNativeRoot(t *testing.T) {
	oldRoot := backupTPMStateRoot
	parent := t.TempDir()
	backupTPMStateRoot = filepath.Join(parent, "swtpm")
	t.Cleanup(func() { backupTPMStateRoot = oldRoot })
	if err := backupTPMRootAccessible(os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("first TPM restore should create native state root: %v", err)
	}
	info, err := os.Lstat(backupTPMStateRoot)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0711 {
		t.Fatalf("native state root must be a traversable directory: %v %v", info, err)
	}
	if err := os.Remove(backupTPMStateRoot); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(parent, backupTPMStateRoot); err != nil {
		t.Fatal(err)
	}
	if err := backupTPMRootAccessible(os.Getuid(), os.Getgid()); err == nil {
		t.Fatal("symlinked TPM state root was accepted")
	}
	if err := os.Remove(backupTPMStateRoot); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{parent, filepath.Dir(parent)} {
		if err := os.Chmod(dir, 0711); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(backupTPMStateRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := backupTPMRootAccessible(os.Getuid()+1, os.Getgid()+1); err == nil {
		t.Fatal("preexisting inaccessible TPM root was accepted")
	}
}

func TestRestoreTPMRootMustBeTraversableBySwtpm(t *testing.T) {
	oldRoot := backupTPMStateRoot
	backupTPMStateRoot = t.TempDir()
	t.Cleanup(func() { backupTPMStateRoot = oldRoot })
	if err := os.Chmod(backupTPMStateRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := backupTPMRootAccessible(os.Getuid()+1, os.Getgid()+1); err == nil {
		t.Fatal("TPM root inaccessible to swtpm must be refused")
	}
}

func TestUnpackRestoreTPMRejectsUnsafeArchiveEntries(t *testing.T) {
	for _, entry := range []tar.Header{
		{Name: "swtpm-tree/tpm2/../escape", Typeflag: tar.TypeReg, Size: 1},
		{Name: "swtpm-tree/tpm2/link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
	} {
		t.Run(entry.Name, func(t *testing.T) {
			archivePath := filepath.Join(t.TempDir(), "swtpm.tar")
			f, err := os.Create(archivePath)
			if err != nil {
				t.Fatal(err)
			}
			w := tar.NewWriter(f)
			if err := w.WriteHeader(&entry); err != nil {
				t.Fatal(err)
			}
			if entry.Size > 0 {
				_, _ = w.Write([]byte("x"))
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if err := unpackRestoreTPM(context.Background(), archivePath, t.TempDir(), os.Getuid(), os.Getgid()); err == nil {
				t.Fatal("unsafe TPM archive entry must be refused")
			}
		})
	}
}

func TestReadBackupManifestRefusesBasenameMismatch(t *testing.T) {
	repo, root := testBackupFolder(t)
	diskPath := filepath.Join(t.TempDir(), "vda.qcow2")
	if err := os.WriteFile(diskPath, []byte("disk"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := fileSHA256(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: "point-real", RepositoryID: "repo-1",
		ClusterID: "cluster-1", SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: testBackupSpecSHA256, CapturedSpec: testBackupSpec, DiskIdentitySHA256: strings.Repeat("b", 64),
		Disks:    []protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: size, SHA256: sum}},
		Complete: true, Success: 1,
	}
	if _, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+manifest.RecoveryPointID, manifest, map[string]string{"vda.qcow2": diskPath}); err != nil {
		t.Fatal(err)
	}
	wrong := filepath.Join(root, "point-alias")
	if err := os.Rename(filepath.Join(root, "point-real"), wrong); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadBackupManifest(wrong); err == nil {
		t.Fatal("basename mismatch must be refused")
	}
}

func TestCopyAndHashRefuseSymlinkArtifacts(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.qcow2")
	if err := os.WriteFile(real, []byte("payload"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.qcow2")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := fileSHA256(link); err == nil {
		t.Fatal("hash must refuse symlink")
	}
	dest := filepath.Join(dir, "out.qcow2")
	if err := copyRegularFileExclusive(context.Background(), protocol.BackupProgressDownload, link, dest, ""); err == nil {
		t.Fatal("copy must refuse symlink source")
	}
}

func TestBuildRestoreAsNewSpecUsesNewIdentityAndDisconnectedNICs(t *testing.T) {
	captured := managedTestVM()
	captured.Boot.Firmware = "bios"
	captured.MediaID = ""
	captured.Boot.MediaBootOrder = 0
	captured.Disks[0].BootOrder = 1
	req := protocol.RestoreAsNewRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1",
		NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored-guest", StorageID: "storage-restore",
	}
	got, err := BuildRestoreAsNewSpec(captured, req, "cluster-x", "host-y")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != req.NewVMID || got.Name != req.NewVMName || got.HostID != "host-y" || got.ClusterID != "cluster-x" {
		t.Fatalf("identity: %#v", got)
	}
	// A copy is a new VM: a new folder from its own name and ID, never the original's.
	if got.Folder != "restored-guest-"+req.NewVMID || protocol.ValidateVMSpec(got) != nil {
		t.Fatalf("restored copy folder %q", got.Folder)
	}
	if got.StartAfterCreate || got.Autostart || len(got.NICs) != 0 || got.MediaID != "" {
		t.Fatalf("must stay stopped and disconnected: %#v", got)
	}
	if got.Disks[0].StorageID != req.StorageID {
		t.Fatalf("storage remap: %#v", got.Disks)
	}
}

func TestBuildRestoreReplaceSpecKeepsIdentityForRecordedSettings(t *testing.T) {
	current := managedTestVM()
	current.Revision = 3
	current.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:01"}}
	captured := managedTestVM()
	captured.Boot.Firmware = "bios"
	captured.MediaID = ""
	captured.Boot.MediaBootOrder = 0
	captured.Disks[0].BootOrder = 1
	captured.Name, captured.Folder = "captured-name", "captured-name-"+captured.ID
	req := protocol.RestoreReplaceRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1",
		OriginalVMID: current.ID, StorageID: "storage-replace", ConfirmReplace: true,
	}
	got, err := BuildRestoreReplaceSpec(current, captured, req)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != current.ID || got.Name != current.Name || got.Folder != current.Folder || got.HostID != current.HostID || got.ClusterID != current.ClusterID {
		t.Fatalf("must keep original identity and folder: %#v", got)
	}
	if got.Revision != 4 || len(got.NICs) != 0 || got.StartAfterCreate || got.Autostart || got.MediaID != "" {
		t.Fatalf("replace must bump revision without copying the current adapters: %#v", got)
	}
	if got.Disks[0].StorageID != req.StorageID {
		t.Fatalf("storage remap: %#v", got.Disks)
	}
}

func TestCaptureBackupDiskRefusesBackingLink(t *testing.T) {
	fakeCommand(t, "qemu-img", `case "$*" in
*convert*) touch "$6";;
*--backing-chain*) printf '%s\n' '[{"filename":"'"$5"'","format":"qcow2","backing-filename":"base.qcow2","full-backing-filename":"/tmp/base.qcow2"},{"filename":"/tmp/base.qcow2","format":"qcow2"}]';;
*check*) exit 0;;
*) exit 1;;
esac`)
	source := filepath.Join(t.TempDir(), "source.qcow2")
	dest := filepath.Join(t.TempDir(), "dest.qcow2")
	if err := os.WriteFile(source, []byte("src"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CaptureBackupDisk(context.Background(), source, dest, 1<<30); err == nil {
		t.Fatal("backing-linked convert must be refused")
	}
}

func TestPublishBackupRecoveryPointRequiresValidatedSuccess(t *testing.T) {
	repo, root := testBackupFolder(t)
	diskPath := filepath.Join(t.TempDir(), "vda.qcow2")
	if err := os.WriteFile(diskPath, []byte("disk"), 0600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := fileSHA256(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	base := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: "point-ok", RepositoryID: "repo-1",
		ClusterID: "cluster-1", SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureOnline,
		SpecSHA256: testBackupSpecSHA256, CapturedSpec: testBackupSpec, DiskIdentitySHA256: strings.Repeat("b", 64),
		Disks:    []protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: size, SHA256: sum}},
		Complete: true, Success: 1,
	}
	if _, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+base.RecoveryPointID, base, map[string]string{"vda.qcow2": diskPath}); err != nil {
		t.Fatal(err)
	}
	missingStats := base
	missingStats.RecoveryPointID = "point-fail"
	missingStats.Success = 0
	if _, err := PublishBackupRecoveryPoint(context.Background(), repo, testBackupFolderPath+"/"+missingStats.RecoveryPointID, missingStats, map[string]string{"vda.qcow2": diskPath}); err == nil {
		t.Fatal("success=0 must not publish")
	}
	if _, err := os.Stat(filepath.Join(root, "point-fail")); !os.IsNotExist(err) {
		t.Fatal("failed online backup must leave no published point")
	}
}

func TestBackupDiskSourcesReadsManagedJournalHeads(t *testing.T) {
	dir := t.TempDir()
	engine := NewManaged(dir)
	vm := managedTestVM()
	vm.Boot.Firmware = "bios"
	vm.MediaID = ""
	disk := filepath.Join(dir, "disk-0.qcow2")
	if err := os.WriteFile(disk, []byte("qcow"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := engine.save(managedJournal{
		Command: protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &vm},
		Result:  protocol.Result{OperationID: "create-1", Status: "succeeded"},
		Stage:   "defined",
		Disks:   []string{disk},
		Targets: []string{"vda"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := engine.BackupDiskSources(vm.ID)
	if err != nil || len(got) != 1 || got[0].Target != "vda" || got[0].Source != disk {
		t.Fatalf("disk sources: %#v err=%v", got, err)
	}
}

// Online backup refused every UEFI or TPM guest, so a running Windows VM could not be backed up at
// all. Online capture now admits them, and a VM that is off answers an online request with a
// stopped capture, so a backup job need not care which of its VMs are running.
func TestRefuseOnlineBackupAdmission(t *testing.T) {
	for _, c := range []struct {
		consistency, state string
		admitted           bool
	}{
		{protocol.BackupCaptureOnline, "running", true},
		{protocol.BackupCaptureOnline, "shut off", true},
		{protocol.BackupCaptureOnline, "paused", false},
		{protocol.BackupCaptureStopped, "shut off", true},
		{protocol.BackupCaptureStopped, "running", false},
		{protocol.BackupCaptureQuiesced, "running", true},
		{protocol.BackupCaptureQuiesced, "shut off", true},
		{protocol.BackupCaptureQuiesced, "paused", false},
	} {
		if reason := RefuseOnlineBackupAdmission(c.consistency, c.state); (reason == "") != c.admitted {
			t.Errorf("%s backup of a %s VM: admitted=%v, reason %q", c.consistency, c.state, reason == "", reason)
		}
	}
}

func TestPrepareBackupSMBChecksMarkerBeforeProbeAndDropsNewUnitOnFailure(t *testing.T) {
	oldRun, oldMount, oldUnit, oldAccess, oldProbe := nativeRun, storageMountRoot, storageUnitRoot, smbPathAccess, probeBackupPublication
	t.Cleanup(func() {
		nativeRun, storageMountRoot, storageUnitRoot, smbPathAccess, probeBackupPublication = oldRun, oldMount, oldUnit, oldAccess, oldProbe
	})
	root := t.TempDir()
	storageMountRoot, storageUnitRoot = filepath.Join(root, "mounts"), filepath.Join(root, "units")
	credentials := filepath.Join(root, "credentials")
	if err := os.MkdirAll(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credentials, "receipt-1"), []byte("username=backup\npassword=example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), storageCredentialRootKey{}, credentials)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindSMB3,
		SMBSource: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"}, CredentialRef: "receipt-1"}
	path := remoteMountPath(backupStorageRegistration(repo))
	_, unitPath := remoteUnitPath(backupStorageRegistration(repo))
	// QEMU runs as this test's account, so everything after the publication probe succeeds.
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	var unit string
	nativeRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "id" && args[0] == "-u":
			return []byte(uid + "\n"), nil
		case name == "id":
			return []byte(gid + "\n"), nil
		case name == "findmnt":
			return []byte("//smb.example.test/backups cifs rw,vers=3.1.1,seal,cache=strict,uid=" + uid + ",gid=" + gid + ",file_mode=0600,dir_mode=0700 " + path + "\n"), nil
		case name == "systemctl" && args[0] == "enable":
			raw, _ := os.ReadFile(unitPath)
			unit = string(raw)
		}
		return nil, nil
	}
	smbPathAccess = func(path, _ string) (storageAccess, error) { return storageAccess{Path: path}, nil }
	if err := os.MkdirAll(path, 0755); err != nil {
		t.Fatal(err)
	}
	marker, err := smbMarker(path)
	if err != nil {
		t.Fatal(err)
	}

	repo.SMBIdentity = &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)}
	probed := false
	probeBackupPublication = func(string) error { probed = true; return nil }
	if _, err := PrepareBackupRepository(ctx, repo); err == nil {
		t.Fatal("a share with another marker was accepted")
	}
	if probed {
		t.Fatal("a share with another marker was written to")
	}
	if !strings.Contains(unit, "nosuid,nodev,noexec") {
		t.Fatalf("backup mount is not restricted to data: %s", unit)
	}

	repo.SMBIdentity.MarkerID = marker
	probeBackupPublication = func(string) error { return errors.New("rename is unsupported") }
	if _, err := PrepareBackupRepository(ctx, repo); err == nil {
		t.Fatal("repository that failed its publication probe was accepted")
	}
	if _, err := os.Lstat(unitPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed first registration left its mount unit: %v", err)
	}
}

func TestMigrationExportsTheRunningGuestsVariableStore(t *testing.T) {
	previousDir := firmwareVariablesDir
	firmwareVariablesDir = t.TempDir()
	t.Cleanup(func() { firmwareVariablesDir = previousDir })
	vm := managedTestVM()
	vm.Boot.Firmware = "uefi"
	domain, err := testDomainXML(vm, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/srv/vda.qcow2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	nvram := firmwareVariablesPath(vm.ID)
	if err := os.WriteFile(nvram, []byte("guest boot entries"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_DOMAIN", string(domain))
	fakeCommand(t, "virsh", `[ "$3" = dumpxml ] || exit 1; printf '%s' "$VMHOST_DOMAIN"`)
	workRoot := t.TempDir()
	firmware, err := NewManaged(t.TempDir()).captureMigrationFirmware(t.Context(), vm.ID, workRoot, true)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("guest boot entries"))
	if len(firmware) != 1 || firmware[0].Kind != "nvram" || firmware[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("running UEFI guest's variable store was not captured: %+v", firmware)
	}
}

func TestMigrationExportsTheRunningGuestsTPMState(t *testing.T) {
	setForTest(t, &backupTPMStateRoot, t.TempDir())
	setForTest(t, &firmwareVariablesDir, t.TempDir())
	vm := managedTestVM()
	vm.Boot.TPM = protocol.TPM20
	domain, err := testDomainXML(vm, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/srv/vda.qcow2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(firmwareVariablesPath(vm.ID), []byte("guest boot entries"), 0600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(backupTPMStateRoot, vm.ID, "tpm2", "tpm2-00.permall")
	if err := os.MkdirAll(filepath.Dir(state), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte("sealed secrets"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_DOMAIN", string(domain))
	fakeCommand(t, "virsh", `[ "$3" = dumpxml ] || exit 1; printf '%s' "$VMHOST_DOMAIN"`)
	workRoot := t.TempDir()
	firmware, err := NewManaged(t.TempDir()).captureMigrationFirmware(t.Context(), vm.ID, workRoot, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(firmware) != 2 || firmware[0].Kind != "nvram" || firmware[1].Kind != "swtpm" || firmware[1].Filename != "swtpm.tar" {
		t.Fatalf("running vTPM guest's firmware state was not captured: %+v", firmware)
	}
	if sum, size, err := fileSHA256(filepath.Join(workRoot, "swtpm.tar")); err != nil || sum != firmware[1].SHA256 || size != firmware[1].Size {
		t.Fatalf("recorded TPM archive differs from the staged file: %v", err)
	}
	if fileExists(filepath.Join(workRoot, "swtpm-tree")) {
		t.Fatal("the TPM copy was left beside the archive")
	}
}

// copyNVRAMVolumeRaw records an NVRAM volume's guest-visible content for running and stopped
// captures alike, and only from the very image bytes the manifest read before it described.
func TestCopyNVRAMVolumeRawWritesTheRecordedStateOnly(t *testing.T) {
	// qemu-img convert -f qcow2 -O raw <image> <raw>: the stand-in image is already its content.
	fakeCommand(t, "qemu-img", `case "$1" in convert) cp "$6" "$7";; *) exit 2;; esac`)
	dir := t.TempDir()
	volume := filepath.Join(dir, "volume")
	const image = "variable store image"
	if err := os.WriteFile(volume, []byte(image), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(image))
	want := managedSnapshotFileManifest{Exists: true, Files: []managedSnapshotFileMetadata{{RelativePath: "root", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(image))}}}
	ctx := context.Background()

	dest := filepath.Join(dir, "nvram")
	if err := copyNVRAMVolumeRaw(ctx, volume, dest, want); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dest); err != nil || string(got) != image {
		t.Fatalf("recorded NVRAM content %q: %v", got, err)
	}
	if fileExists(dest + ".qcow2") {
		t.Fatal("the volume's image copy was left beside the artifact")
	}

	// The volume changed after its manifest was read: nothing is recorded.
	if err := os.WriteFile(volume, []byte("variable store IMAGE"), 0600); err != nil {
		t.Fatal(err)
	}
	changed := filepath.Join(dir, "changed")
	if err := copyNVRAMVolumeRaw(ctx, volume, changed, want); !errors.Is(err, errBackupFirmwareChanged) {
		t.Fatalf("a volume that changed after its manifest was copied: %v", err)
	}
	if fileExists(changed) || fileExists(changed+".qcow2") {
		t.Fatal("changed NVRAM state left an artifact")
	}

	// A volume that does not exist has no manifest to copy by.
	if err := copyNVRAMVolumeRaw(ctx, volume, filepath.Join(dir, "absent"), managedSnapshotFileManifest{}); err == nil {
		t.Fatal("a missing NVRAM volume was recorded")
	}

	// An image qemu-img cannot read is reported and leaves nothing behind.
	if err := os.WriteFile(volume, []byte(image), 0600); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "qemu-img", `exit 1`)
	unreadable := filepath.Join(dir, "unreadable")
	if err := copyNVRAMVolumeRaw(ctx, volume, unreadable, want); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("an unreadable image: %v", err)
	}
	if fileExists(unreadable) || fileExists(unreadable+".qcow2") {
		t.Fatal("an unreadable NVRAM image left an artifact")
	}
}

// testBackupSpec is a captured spec for VM "vm-1" as a manifest stores it, and its digest.
var testBackupSpec = json.RawMessage(`{"id":"vm-1"}`)
var testBackupSpecSHA256 = sha256Hex(testBackupSpec)

// testAppBackupManifest is an application manifest with CONFIG and DATA folders, and their
// local tar files keyed by point-relative name.
func testAppBackupManifest(t *testing.T, id string) (protocol.BackupManifest, map[string]string) {
	t.Helper()
	app := protocol.Application{ID: "00000000-0000-4000-8000-0000000000a1", Settings: protocol.AppSettings{Name: "radarr"}}
	record, appSHA := protocol.BackupAppRecord(app)
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestAppVersion, Kind: protocol.BackupSourceApp, RecoveryPointID: id, RepositoryID: "repo-1",
		ClusterID: "cluster-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SourceAppID: app.ID, SourceAppName: app.Settings.Name, App: record, AppSHA256: appSHA, Complete: true, Success: 1,
	}
	files := map[string]string{}
	dir := t.TempDir()
	for _, variable := range []string{"CONFIG", "DATA"} {
		payload := []byte(strings.ToLower(variable) + " folder tar")
		local := filepath.Join(dir, variable+".tar")
		if err := os.WriteFile(local, payload, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(payload)
		volume := protocol.BackupAppVolume{Variable: variable, Storage: protocol.AppStorageHost, Filename: protocol.BackupAppVolumeFilename(variable),
			Size: int64(len(payload)), SHA256: hex.EncodeToString(sum[:]), Files: 1}
		manifest.Volumes = append(manifest.Volumes, volume)
		files[volume.Filename] = local
	}
	if err := manifest.Valid(); err != nil {
		t.Fatal(err)
	}
	return manifest, files
}

// An application point keeps its folders in volumes/: publish stages and verifies them there,
// reads and restore copies check them, and a damaged or diverted folder file is refused.
func TestPublishBackupRecoveryPointStoresApplicationVolumes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	pointPath := "site/cluster/apps/radarr/point-app"
	manifest, files := testAppBackupManifest(t, "point-app")
	for name, bad := range map[string]map[string]string{
		"unprefixed": {"config.tar": files["volumes/config.tar"], "volumes/data.tar": files["volumes/data.tar"]},
		"nested":     {"volumes/volumes/config.tar": files["volumes/config.tar"], "volumes/data.tar": files["volumes/data.tar"]},
		"missing":    {"volumes/config.tar": files["volumes/config.tar"]},
	} {
		if _, err := PublishBackupRecoveryPoint(ctx, root, pointPath, manifest, bad); err == nil {
			t.Fatalf("%s staging file set accepted", name)
		}
	}
	// A folder file that does not match the manifest fails the publish and leaves nothing.
	swapped := map[string]string{"volumes/config.tar": files["volumes/data.tar"], "volumes/data.tar": files["volumes/config.tar"]}
	if _, err := PublishBackupRecoveryPoint(ctx, root, pointPath, manifest, swapped); err == nil {
		t.Fatal("mismatched folder file published")
	}
	parent := filepath.Join(root, "site", "cluster", "apps", "radarr")
	for _, name := range []string{"point-app", backupStagingPrefix + "point-app"} {
		if _, err := os.Lstat(filepath.Join(parent, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed publish left %s: %v", name, err)
		}
	}
	digest, err := PublishBackupRecoveryPoint(ctx, root, pointPath, manifest, files)
	if err != nil {
		t.Fatal(err)
	}
	point := filepath.Join(parent, "point-app")
	for _, volume := range manifest.Volumes {
		if got, err := os.ReadFile(filepath.Join(point, filepath.FromSlash(volume.Filename))); err != nil || int64(len(got)) != volume.Size {
			t.Fatalf("%s not published: %q %v", volume.Filename, got, err)
		}
	}
	if _, read, err := ReadBackupManifest(point); err != nil || read != digest {
		t.Fatalf("published manifest: %v", err)
	}
	if err := CheckPublishedBackupArtifactSizes(point, manifest); err != nil {
		t.Fatal(err)
	}
	if again, err := PublishBackupRecoveryPoint(ctx, root, pointPath, manifest, files); err != nil || again != digest {
		t.Fatalf("exact retry: %q %v", again, err)
	}
	changed := manifest
	changed.Volumes = slices.Clone(manifest.Volumes)
	changed.Volumes[1].SHA256 = strings.Repeat("c", 64)
	if _, err := PublishBackupRecoveryPoint(ctx, root, pointPath, changed, files); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("different folder against the same point id: %v", err)
	}
	local := filepath.Join(t.TempDir(), "restore-local")
	if err := CopyBackupArtifactsLocal(ctx, point, local, manifest); err != nil {
		t.Fatal(err)
	}
	for _, volume := range manifest.Volumes {
		if sum, size, err := fileSHA256(filepath.Join(local, filepath.FromSlash(volume.Filename))); err != nil || sum != volume.SHA256 || size != volume.Size {
			t.Fatalf("restore copy of %s: %v", volume.Filename, err)
		}
	}

	config := filepath.Join(point, "volumes", "config.tar")
	original, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, bytes.ToUpper(original), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CopyBackupArtifactsLocal(ctx, point, t.TempDir(), manifest); err == nil {
		t.Fatal("same-size corrupt folder file copied")
	}
	if _, err := PublishBackupRecoveryPoint(ctx, root, pointPath, manifest, files); err == nil {
		t.Fatal("retry settled on a corrupt folder file")
	}
	if err := os.WriteFile(config, original[:3], 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPublishedBackupArtifactSizes(point, manifest); err == nil {
		t.Fatal("shrunk folder file accepted")
	}
	if err := os.WriteFile(config, original, 0600); err != nil {
		t.Fatal(err)
	}
	// volumes/ must be the point's own folder, never a symlink to a copy elsewhere.
	elsewhere := filepath.Join(t.TempDir(), "volumes")
	if err := os.Rename(filepath.Join(point, "volumes"), elsewhere); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(point, "volumes")); err != nil {
		t.Fatal(err)
	}
	if err := CheckPublishedBackupArtifactSizes(point, manifest); err == nil {
		t.Fatal("symlinked volumes folder accepted")
	}
	if err := CopyBackupArtifactsLocal(ctx, point, t.TempDir(), manifest); err == nil {
		t.Fatal("symlinked volumes folder copied")
	}
}

func TestIncrementalAppArchivePatchesIndependentPoint(t *testing.T) {
	ctx, root := t.Context(), t.TempDir()
	manifest, files := testAppBackupManifest(t, "first")
	parent := "site/cluster/apps/radarr"
	setData := func(data []byte) {
		t.Helper()
		v := &manifest.Volumes[1]
		if err := os.WriteFile(files[v.Filename], data, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		v.Size, v.SHA256 = int64(len(data)), hex.EncodeToString(sum[:])
	}
	initial := bytes.Repeat([]byte("a"), 3<<20)
	setData(initial)
	if _, err := PublishBackupRecoveryPoint(ctx, root, parent+"/first", manifest, files); err != nil {
		t.Fatal(err)
	}
	filename := manifest.Volumes[1].Filename
	previous := previousAppArchives(filepath.Join(root, parent), manifest)[filename]
	if previous != filepath.Join(root, parent, "first", filename) {
		t.Fatalf("wrong prior point %q", previous)
	}
	foreign := manifest
	foreign.SourceAppID = "00000000-0000-4000-8000-0000000000b2"
	if other := previousAppArchives(filepath.Join(root, parent), foreign); len(other) != 0 {
		t.Fatal("reused an unrelated application's archive")
	}
	next := bytes.Clone(initial)
	next[1<<20] = 'b'
	next = append(next, 'c')
	setData(next)
	manifest.RecoveryPointID = "second"
	if _, err := PublishBackupRecoveryPoint(ctx, root, parent+"/second", manifest, files); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(previous); err != nil || !bytes.Equal(got, initial) {
		t.Fatalf("previous archive changed: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(root, parent, "first")); err != nil {
		t.Fatal(err)
	}
	restore := filepath.Join(t.TempDir(), "restore")
	if err := CopyBackupArtifactsLocal(ctx, filepath.Join(root, parent, "second"), restore, manifest); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(restore, filename)); err != nil || !bytes.Equal(got, next) {
		t.Fatalf("independent restore: %v", err)
	}
}

func TestPatchAppArchiveSkipsEqualBlocks(t *testing.T) {
	// A read-only target permits comparisons but any unnecessary write fails.
	path := filepath.Join(t.TempDir(), "volume.tar")
	if err := os.WriteFile(path, bytes.Repeat([]byte("a"), 1<<20+7), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := patchAppArchive(t.Context(), out, in, 1<<20+7); err != nil {
		t.Fatal(err)
	}
}

// stopAfterReads is a context cancelled once it was asked about reads times.
type stopAfterReads struct {
	context.Context
	reads int
}

func (c *stopAfterReads) Err() error {
	if c.reads--; c.reads < 0 {
		return context.Canceled
	}
	return nil
}

func TestBackupDataBytesLeavesOutEmptySpace(t *testing.T) {
	requireQemuNBD(t)
	disk := filepath.Join(t.TempDir(), "disk.qcow2")
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", disk, "64M")
	qemuTool(t, "", "qemu-io", "-c", "write -P 7 8M 4M", disk)
	c := IndexedCapture{Disk: BackupDiskSource{Source: disk, Bytes: 64 << 20}}
	if got, err := c.CaptureBytes(t.Context()); err != nil || got != 4<<20 {
		t.Fatalf("data = %d, %v", got, err)
	}
	missing := IndexedCapture{Disk: BackupDiskSource{Source: disk + ".gone", Bytes: 64 << 20}}
	if _, err := missing.CaptureBytes(t.Context()); err == nil {
		t.Fatal("accepted an unreadable disk")
	}
}

// Backup shares have no client cache, so each checksum read costs a round trip.
func TestHashReaderReadsLargeBlocks(t *testing.T) {
	for _, size := range []int{0, 1, hashBlock - 1, hashBlock, hashBlock + 1, 3*hashBlock + 7} {
		data := bytes.Repeat([]byte("nex!"), size/4+1)[:size]
		r := &recordingReader{r: bytes.NewReader(data)}
		n, sum, err := HashReader(r)
		if want := sha256.Sum256(data); err != nil || n != int64(size) || sum != hex.EncodeToString(want[:]) {
			t.Fatalf("%d bytes hashed as %d %s: %v", size, n, sum, err)
		}
		if r.first != hashBlock {
			t.Fatalf("first read asked for %d bytes, want %d", r.first, hashBlock)
		}
	}
	// The last is what a connection closed before its end returns: never a complete file.
	for _, broken := range []error{errors.New("share went away"), io.ErrUnexpectedEOF} {
		if _, sum, err := HashReader(io.MultiReader(bytes.NewReader(make([]byte, hashBlock+5)), iotest.ErrReader(broken))); !errors.Is(err, broken) || sum != "" {
			t.Fatalf("a failed read = %q, %v", sum, err)
		}
	}
}

type recordingReader struct {
	r     io.Reader
	first int
}

func (r *recordingReader) Read(b []byte) (int, error) {
	if r.first == 0 {
		r.first = len(b)
	}
	return r.r.Read(b)
}

// Stopping Core ends a read-back at once, and the caller never calls the data damaged.
func TestReadBackStopsWithItsContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(path, make([]byte, 3*hashBlock), 0600); err != nil {
		t.Fatal(err)
	}
	sum, size, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fileSHA256Context(&stopAfterReads{context.Background(), 2}, path); !errors.Is(err, context.Canceled) {
		t.Fatalf("read-back of a stopped run = %v", err)
	}
	for _, digest := range []string{sum, "other"} {
		if same, err := fileHolds(context.Background(), path, digest, size); err != nil || same != (digest == sum) {
			t.Fatalf("fileHolds = %v, %v", same, err)
		}
	}
	if same, err := fileHolds(&stopAfterReads{context.Background(), 2}, path, sum, size); same || !errors.Is(err, context.Canceled) {
		t.Fatalf("fileHolds of a stopped run = %v, %v", same, err)
	}
	// Data already restored stays whole when the check before the copy is stopped.
	ctx := &stopAfterReads{context.Background(), 2}
	if err := writeOwnedFile(ctx, "restore", path, path, OwnedArtifact{}, sum, size); !errors.Is(err, context.Canceled) {
		t.Fatalf("restore of a stopped run = %v", err)
	}
	if got, _, err := fileSHA256(path); err != nil || got != sum {
		t.Fatalf("the restored file changed: %v", err)
	}
}

// A read error is reported as one, without the host's path, never as damaged data.
func TestUnreadableDataIsNoMismatch(t *testing.T) {
	same, err := fileHolds(context.Background(), "/proc/self/mem", "sum", 0)
	if same || !errors.Is(err, syscall.EIO) || strings.Contains(err.Error(), "/proc") {
		t.Fatalf("fileHolds = %v, %v", same, err)
	}
	if same, err := fileHolds(context.Background(), filepath.Join(t.TempDir(), "gone"), "sum", 0); same || err != nil {
		t.Fatalf("fileHolds of a missing file = %v, %v", same, err)
	}
}
