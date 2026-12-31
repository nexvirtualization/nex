// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const testAppVolumesPointPath = "site-a/cluster-1/apps/Radarr/point-app"

// testAppVolumesPoint is an application manifest with CONFIG and DATA folders, and their
// local tar files keyed by point-relative name.
func testAppVolumesPoint(t *testing.T, repoID, clusterID string) (protocol.BackupManifest, map[string]string) {
	t.Helper()
	app := backupTestApplication(backupTestRadarrID, "Radarr")
	record, appSHA := protocol.BackupAppRecord(app)
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestAppVersion, Kind: protocol.BackupSourceApp, RecoveryPointID: path.Base(testAppVolumesPointPath),
		RepositoryID: repoID, ClusterID: clusterID, CapturedAt: time.Now().UTC().Truncate(time.Second), Consistency: protocol.BackupCaptureStopped,
		SourceAppID: app.ID, SourceAppName: app.Settings.Name, App: record, AppSHA256: appSHA, Complete: true, Success: 1,
	}
	files := map[string]string{}
	dir := t.TempDir()
	for _, variable := range []string{"CONFIG", "DATA"} {
		payload := []byte(strings.ToLower(variable) + " folder tar bytes")
		local := filepath.Join(dir, variable+".tar")
		if err := os.WriteFile(local, payload, 0600); err != nil {
			t.Fatal(err)
		}
		volume := protocol.BackupAppVolume{Variable: variable, Storage: protocol.AppStorageHost, Filename: protocol.BackupAppVolumeFilename(variable),
			Size: int64(len(payload)), SHA256: sha256Hex(payload), Files: 1}
		manifest.Volumes = append(manifest.Volumes, volume)
		files[volume.Filename] = local
	}
	if err := manifest.Valid(); err != nil {
		t.Fatal(err)
	}
	return manifest, files
}

// testPointObjects reaches a test repository's stored point objects by point-relative name.
type testPointObjects struct {
	put    func(name string, data []byte)
	remove func(name string)
	exists func(name string) bool
}

func testPointFiles(t *testing.T, pointDir string) testPointObjects {
	return testPointObjects{
		put: func(name string, data []byte) {
			if err := os.WriteFile(filepath.Join(pointDir, filepath.FromSlash(name)), data, 0600); err != nil {
				t.Fatal(err)
			}
		},
		remove: func(name string) {
			if err := os.Remove(filepath.Join(pointDir, filepath.FromSlash(name))); err != nil {
				t.Fatal(err)
			}
		},
		exists: func(name string) bool {
			_, err := os.Lstat(filepath.Join(pointDir, filepath.FromSlash(name)))
			return err == nil
		},
	}
}

// requireAppVolumesRoundTrip publishes a two-folder application point and takes it through
// stat, restore copy, protection and delete, refusing a damaged folder archive and an unexpected
// file in volumes/ on the way.
func requireAppVolumesRoundTrip(t *testing.T, s *Store, backend backupRepositoryStorage, repoID string, objects testPointObjects) {
	t.Helper()
	ctx := context.Background()
	manifest, files := testAppVolumesPoint(t, repoID, s.State.ClusterID)
	// What the repository holds is read back before the point exists: nothing checks it later.
	config, _ := os.ReadFile(files["volumes/config.tar"])
	other := filepath.Join(t.TempDir(), "config.tar")
	if err := os.WriteFile(other, bytes.ToUpper(config), 0600); err != nil {
		t.Fatal(err)
	}
	damaged, damagedPath := manifest, path.Dir(testAppVolumesPointPath)+"/point-damaged"
	damaged.RecoveryPointID = path.Base(damagedPath)
	if _, err := backend.Publish(ctx, damagedPath, damaged, map[string]string{"volumes/config.tar": other, "volumes/data.tar": files["volumes/data.tar"]}); err == nil {
		t.Fatal("a folder archive that differs from the manifest was published")
	}
	if _, _, err := backend.StatPoint(ctx, damagedPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused point exists: %v", err)
	}
	progress := vmhost.NewTransferProgress("backup-1")
	progress.Step(50, 100, appPublicationBytes(backend, manifest))
	digest, err := backend.Publish(vmhost.WithTransferProgress(ctx, progress), testAppVolumesPointPath, manifest, files)
	if err != nil {
		t.Fatal(err)
	}
	last := manifest.Volumes[len(manifest.Volumes)-1].Size
	phase := protocol.BackupProgressVerify
	if _, drive := backend.(gdriveBackupStorage); drive {
		phase = protocol.BackupProgressUpload
	}
	if got, _ := progress.Snapshot(); got.Phase != phase || got.DoneBytes != last || got.Percent != 99 {
		t.Fatalf("a saved and checked point counted %+v", got)
	}
	if !objects.exists("manifest.json") || !objects.exists("volumes/config.tar") || !objects.exists("volumes/data.tar") {
		t.Fatal("published point does not hold its folders under volumes/")
	}
	if again, err := backend.Publish(ctx, testAppVolumesPointPath, manifest, files); err != nil || again != digest {
		t.Fatalf("exact retry: %q %v", again, err)
	}
	stored, observed, err := backend.StatPoint(ctx, testAppVolumesPointPath)
	if err != nil || observed != digest || stored.SourceAppID != backupTestRadarrID || len(stored.Volumes) != 2 {
		t.Fatalf("stat: %+v %v", stored, err)
	}
	local := filepath.Join(t.TempDir(), "restore-local")
	if err := backend.CopyPoint(ctx, testAppVolumesPointPath, local, manifest); err != nil {
		t.Fatal(err)
	}
	for name, source := range files {
		want, _ := os.ReadFile(source)
		if got, err := os.ReadFile(filepath.Join(local, filepath.FromSlash(name))); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("restore copy of %s: %q %v", name, got, err)
		}
	}

	objects.put("volumes/config.tar", bytes.ToUpper(config))
	if err := backend.CopyPoint(ctx, testAppVolumesPointPath, t.TempDir(), manifest); err == nil {
		t.Fatal("same-size corrupt folder archive copied")
	}
	objects.put("volumes/config.tar", config[:4])
	if _, _, err := backend.StatPoint(ctx, testAppVolumesPointPath); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("folder archive of the wrong size read: %v", err)
	}
	objects.put("volumes/config.tar", config)

	if err := backend.SetProtected(ctx, testAppVolumesPointPath, true); err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(ctx, backend, testAppVolumesPointPath); err != nil || !protected {
		t.Fatalf("protection not reported: %t %v", protected, err)
	}
	if err := backend.SetProtected(ctx, testAppVolumesPointPath, false); err != nil {
		t.Fatal(err)
	}
	// The whole folder goes, a file an operator left in volumes/ too.
	objects.put("volumes/notes.txt", []byte("operator file"))
	if err := backend.Delete(ctx, testAppVolumesPointPath); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"manifest.json", "volumes/config.tar", "volumes/data.tar", "volumes", ""} {
		if objects.exists(name) {
			t.Fatalf("deleted point left %q", name)
		}
	}
}

func TestFilesystemApplicationPointVolumesRoundTrip(t *testing.T) {
	for _, kind := range []string{protocol.BackupRepoKindNFS, protocol.BackupRepoKindSMB3} {
		t.Run(kind, func(t *testing.T) {
			s := seedBackupMaster(t)
			mount := t.TempDir()
			var backend backupRepositoryStorage = restoreFilesystemTestBackend(t, s, mount)
			if kind == protocol.BackupRepoKindSMB3 {
				backend = testSMBFilesystemBackend(t, s, mount)
			}
			requireAppVolumesRoundTrip(t, s, backend, "repo-1", testPointFiles(t, filepath.Join(mount, filepath.FromSlash(testAppVolumesPointPath))))
		})
	}
}

// testSMBFilesystemBackend registers repo-1 as an SMB3 repository mounted at mount.
func testSMBFilesystemBackend(t *testing.T, s *Store, mount string) backupRepositoryStorage {
	t.Helper()
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{RequestID: "credential-smb", RegistrationRequestID: "backup-credential:smb3:register-smb",
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "example-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, SiteName: "site-a", Name: "Primary", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
		SMBIdentity:   &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)},
		CredentialRef: receipt.Receipt, MountPath: mount}
	testBackupMounts.Store(mount, true)
	backupSaveRepos(t, s, repo)
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

// A failed filesystem publish leaves nothing; a crashed one leaves only the staging folder,
// which is never a point, and the abort clears it with its volumes/ folder.
func TestFilesystemInterruptedApplicationPublishLeavesNoPoint(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	backend := restoreFilesystemTestBackend(t, s, mount)
	manifest, files := testAppVolumesPoint(t, "repo-1", s.State.ClusterID)
	// One folder archive vanishes from capture staging while the folders are copied.
	files["volumes/data.tar"] += ".missing"
	if _, err := backend.Publish(context.Background(), testAppVolumesPointPath, manifest, files); err == nil {
		t.Fatal("interrupted publish succeeded")
	}
	if _, _, err := backend.StatPoint(context.Background(), testAppVolumesPointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted publish left a point: %v", err)
	}
	parent := filepath.Join(mount, filepath.FromSlash(path.Dir(testAppVolumesPointPath)))
	if err := os.MkdirAll(filepath.Join(parent, ".staging-point-app", "volumes"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(parent, ".staging-point-app", "volumes", "config.tar"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backend.StatPoint(context.Background(), testAppVolumesPointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a crashed publish's staging folder read as a point: %v", err)
	}
	if err := backend.Abort(context.Background(), testAppVolumesPointPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(parent, ".staging-point-app")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abort left the staging folder: %v", err)
	}
}

func TestSFTPApplicationPointVolumesRoundTrip(t *testing.T) {
	root := t.TempDir()
	store, repo := testSFTPRepository(t, root)
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		t.Fatal(err)
	}
	requireAppVolumesRoundTrip(t, store, backend, repo.ID, testPointFiles(t, filepath.Join(root, filepath.FromSlash(testAppVolumesPointPath))))
}

// An SFTP publish interrupted before its rename leaves some folder archives in its staging
// folder but no point; a retry commits it by the rename, and an abort removes the staging
// folder with everything in it.
func TestSFTPInterruptedApplicationPublishLeavesNoPoint(t *testing.T) {
	root := t.TempDir()
	store, repo := testSFTPRepository(t, root)
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	manifest, files := testAppVolumesPoint(t, repo.ID, store.State.ClusterID)
	data := files["volumes/data.tar"]
	broken := map[string]string{"volumes/config.tar": files["volumes/config.tar"], "volumes/data.tar": data + ".missing"}
	if _, err := backend.Publish(ctx, testAppVolumesPointPath, manifest, broken); err == nil {
		t.Fatal("publish without a folder archive succeeded")
	}
	staging := testPointFiles(t, filepath.Join(root, filepath.FromSlash(path.Dir(testAppVolumesPointPath)), ".staging-"+path.Base(testAppVolumesPointPath)))
	if staging.exists("manifest.json") || !staging.exists("volumes/config.tar") {
		t.Fatal("interrupted publish staged its manifest or no folder archive")
	}
	if _, _, err := backend.StatPoint(ctx, testAppVolumesPointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted publish left a point: %v", err)
	}
	digest, err := backend.Publish(ctx, testAppVolumesPointPath, manifest, files)
	if err != nil {
		t.Fatal(err)
	}
	if staging.exists("") {
		t.Fatal("the staging folder was not renamed into place")
	}
	if _, observed, err := backend.StatPoint(ctx, testAppVolumesPointPath); err != nil || observed != digest {
		t.Fatalf("resumed point: %v", err)
	}

	aborted, abortedFiles := testAppVolumesPoint(t, repo.ID, store.State.ClusterID)
	aborted.RecoveryPointID = "point-abort"
	abortedPath := path.Join(path.Dir(testAppVolumesPointPath), aborted.RecoveryPointID)
	abortedFiles["volumes/data.tar"] += ".missing"
	if _, err := backend.Publish(ctx, abortedPath, aborted, abortedFiles); err == nil {
		t.Fatal("publish without a folder archive succeeded")
	}
	abortedObjects := testPointFiles(t, filepath.Join(root, filepath.FromSlash(path.Dir(abortedPath)), ".staging-"+aborted.RecoveryPointID))
	if !abortedObjects.exists("volumes/config.tar") {
		t.Fatal("interrupted publish uploaded no folder archive to abort")
	}
	if err := backend.(sftpBackupStorage).Abort(ctx, abortedPath); err != nil {
		t.Fatal(err)
	}
	if abortedObjects.exists("") {
		t.Fatal("abort left the staging folder")
	}
}

func TestS3ApplicationPointVolumesRoundTrip(t *testing.T) {
	b, fake := testS3Storage(t)
	b.repo.SiteName = "site-a"
	if err := writeClusterBackupRepositories(b.s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{b.repo.ID: b.repo}}); err != nil {
		t.Fatal(err)
	}
	key := func(name string) string { return strings.TrimSuffix(b.pointKey(testAppVolumesPointPath, name), "/") }
	requireAppVolumesRoundTrip(t, b.s, b, b.repo.ID, testPointObjects{
		put: func(name string, data []byte) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			fake.objects[key(name)] = data
		},
		remove: func(name string) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			delete(fake.objects, key(name))
		},
		exists: func(name string) bool {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			for object := range fake.objects {
				if object == key(name) || strings.HasPrefix(object, key(name)+"/") {
					return true
				}
			}
			return false
		},
	})
}

// S3 writes the manifest last: with its PUT refused, the folder archives are stored but the
// point is not, and the abort removes them.
func TestS3InterruptedApplicationPublishLeavesNoPoint(t *testing.T) {
	b, fake := testS3Storage(t)
	b.repo.SiteName = "site-a"
	ctx := context.Background()
	manifest, files := testAppVolumesPoint(t, b.repo.ID, b.s.State.ClusterID)
	fake.denyManifestPut = true
	if _, err := b.Publish(ctx, testAppVolumesPointPath, manifest, files); err == nil {
		t.Fatal("publish with the manifest refused succeeded")
	}
	fake.denyManifestPut = false
	fake.mu.Lock()
	_, manifestStored := fake.objects[b.pointKey(testAppVolumesPointPath, "manifest.json")]
	_, configStored := fake.objects[b.pointKey(testAppVolumesPointPath, "volumes/config.tar")]
	_, dataStored := fake.objects[b.pointKey(testAppVolumesPointPath, "volumes/data.tar")]
	fake.mu.Unlock()
	if manifestStored || !configStored || !dataStored {
		t.Fatalf("manifest stored=%t, archives stored=%t/%t", manifestStored, configStored, dataStored)
	}
	if _, _, err := b.StatPoint(ctx, testAppVolumesPointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted publish left a point: %v", err)
	}
	if err := b.Abort(ctx, testAppVolumesPointPath); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	_, dataStored = fake.objects[b.pointKey(testAppVolumesPointPath, "volumes/data.tar")]
	fake.mu.Unlock()
	if dataStored {
		t.Fatal("abort left the folder archive")
	}
	if _, _, err := b.StatPoint(ctx, testAppVolumesPointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("aborted point read: %v", err)
	}
}

// A settings-only application point has no folder archives: its delete record names the
// manifest alone.
func TestS3SettingsOnlyApplicationPointDeletes(t *testing.T) {
	b, fake := testS3Storage(t)
	b.repo.SiteName = "site-a"
	ctx := context.Background()
	if err := writeClusterBackupRepositories(b.s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{b.repo.ID: b.repo}}); err != nil {
		t.Fatal(err)
	}
	manifest, _ := testAppVolumesPoint(t, b.repo.ID, b.s.State.ClusterID)
	manifest.Volumes = nil
	if _, err := b.Publish(ctx, testAppVolumesPointPath, manifest, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, testAppVolumesPointPath); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for key := range fake.objects {
		if strings.HasPrefix(key, b.pointKey(testAppVolumesPointPath, "")) {
			t.Errorf("deleted point left %s", key)
		}
	}
}

// A filesystem delete removes a symlink an operator left in volumes/, never what it points to.
func TestFilesystemDeleteRemovesSymlinkNotItsTarget(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	backend := restoreFilesystemTestBackend(t, s, mount)
	ctx := context.Background()
	manifest, files := testAppVolumesPoint(t, "repo-1", s.State.ClusterID)
	if _, err := backend.Publish(ctx, testAppVolumesPointPath, manifest, files); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(target), filepath.Join(mount, filepath.FromSlash(testAppVolumesPointPath), "volumes", "link")); err != nil {
		t.Fatal(err)
	}
	if err := backend.Delete(ctx, testAppVolumesPointPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(mount, filepath.FromSlash(path.Dir(testAppVolumesPointPath)), ".deleting-point-app")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted point remained: %v", err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "keep" {
		t.Fatalf("delete followed a symlink: %q %v", got, err)
	}
}
