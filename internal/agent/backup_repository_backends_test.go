// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// backendCase is one repository kind under test: a master's store, its backend, and raw access
// to what the backend stored, which stands in for a crash between two of the backend's steps.
type backendCase struct {
	s       *Store
	backend backupRepositoryStorage
	put     func(t *testing.T, name string, data []byte) // stores a file at a repository-relative name
	remove  func(t *testing.T, name string)
	has     func(t *testing.T, name string) bool // something is stored at name or below it
	// crashMidDelete leaves what a delete of point leaves when Core stops right after its first step.
	crashMidDelete func(t *testing.T, point string)
}

// localBackendCase gives raw access to a repository whose files live at root on this host:
// a filesystem mount, or the folder the in-process SFTP server serves.
func localBackendCase(s *Store, backend backupRepositoryStorage, root string) backendCase {
	local := func(name string) string { return filepath.Join(root, filepath.FromSlash(name)) }
	return backendCase{s: s, backend: backend,
		put: func(t *testing.T, name string, data []byte) {
			t.Helper()
			if err := os.MkdirAll(filepath.Dir(local(name)), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(local(name), data, 0644); err != nil {
				t.Fatal(err)
			}
		},
		remove: func(t *testing.T, name string) {
			t.Helper()
			if err := os.RemoveAll(local(name)); err != nil {
				t.Fatal(err)
			}
		},
		has: func(t *testing.T, name string) bool {
			t.Helper()
			_, err := os.Lstat(local(name))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			return err == nil
		},
		crashMidDelete: func(t *testing.T, point string) {
			t.Helper()
			if err := os.Rename(local(point), local(path.Join(path.Dir(point), ".deleting-"+path.Base(point)))); err != nil {
				t.Fatal(err)
			}
		},
	}
}

func filesystemBackendCase(t *testing.T) backendCase {
	t.Helper()
	s := seedBackupMaster(t)
	mount := t.TempDir()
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
	return localBackendCase(s, backend, mount)
}

func sftpBackendCase(t *testing.T) backendCase {
	t.Helper()
	root := t.TempDir()
	s, repo := testSFTPRepository(t, root)
	repo.SiteName = "" // the "site" folder testBackupPointPath writes in
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	return localBackendCase(s, backend, root)
}

func s3BackendCase(t *testing.T) backendCase {
	t.Helper()
	b, fake := testS3Storage(t)
	key := func(name string) string { return b.root + name }
	return backendCase{s: b.s, backend: b,
		put: func(t *testing.T, name string, data []byte) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			fake.objects[key(name)] = data
		},
		remove: func(t *testing.T, name string) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			for k := range fake.objects {
				if k == key(name) || strings.HasPrefix(k, key(name)+"/") {
					delete(fake.objects, k)
				}
			}
		},
		has: func(t *testing.T, name string) bool {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			for k := range fake.objects {
				if k == key(name) || strings.HasPrefix(k, key(name)+"/") {
					return true
				}
			}
			return false
		},
		crashMidDelete: func(t *testing.T, point string) {
			fake.mu.Lock()
			defer fake.mu.Unlock()
			fake.objects[key(path.Join(path.Dir(point), ".deleting-"+path.Base(point)))] = []byte(b.s.State.ClusterID + "\n")
			delete(fake.objects, key(point+"/manifest.json"))
		},
	}
}

var backendCases = map[string]func(*testing.T) backendCase{
	"filesystem": filesystemBackendCase,
	"s3":         s3BackendCase,
	"sftp":       sftpBackendCase,
	"gdrive":     driveBackendCase,
}

// publishBackendPoint publishes a one-disk point of clusterID at the test folder.
func publishBackendPoint(t *testing.T, c backendCase, clusterID, id string) (protocol.BackupManifest, string) {
	t.Helper()
	manifest, files := testSFTPPoint(t, clusterID, id)
	digest, err := c.backend.Publish(context.Background(), testBackupPointPath("cluster-1", id), manifest, files)
	if err != nil {
		t.Fatalf("publish %s: %v", id, err)
	}
	return manifest, digest
}

// seedRawBackendPoint stores a complete point of clusterID at point, as another cluster sharing
// the repository would have written it.
func seedRawBackendPoint(t *testing.T, c backendCase, point, clusterID string) {
	t.Helper()
	manifest, _ := testSFTPPoint(t, clusterID, path.Base(point))
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	c.put(t, point+"/disk.qcow2", []byte("disk"))
	c.put(t, point+"/manifest.json", raw)
}

func scannedPointIDs(t *testing.T, c backendCase) []string {
	t.Helper()
	scan, err := scanBackupRepository(context.Background(), c.s, c.backend, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, point := range scan.Points {
		ids = append(ids, point.ID)
	}
	slices.Sort(ids)
	return ids
}

// A publish that stopped part way leaves its own staging copy; the retry reuses that name and
// leaves nothing beside the point. An exact retry after a publish reports the same point.
func testPublishRetryReusesOwnStaging(t *testing.T, c backendCase) {
	ctx := context.Background()
	point := testBackupPointPath("cluster-1", "point-1")
	c.put(t, testBackupFolder+"/.staging-point-1/disk.qcow2", []byte("di"))
	manifest, digest := publishBackendPoint(t, c, "cluster-1", "point-1")
	if _, stored, err := c.backend.StatPoint(ctx, point); err != nil || stored != digest {
		t.Fatalf("published point: %s, %v", stored, err)
	}
	entries, err := c.backend.List(ctx, testBackupFolder)
	if err != nil || len(entries) != 1 || entries[0].Name != "point-1" {
		t.Fatalf("folder after the retried publish: %+v, %v", entries, err)
	}
	_, files := testSFTPPoint(t, "cluster-1", "point-1")
	if again, err := c.backend.Publish(ctx, point, manifest, files); err != nil || again != digest {
		t.Fatalf("exact retry after publication: %s, %v", again, err)
	}
}

func TestFilesystemPublishRetryReusesOwnStaging(t *testing.T) {
	testPublishRetryReusesOwnStaging(t, filesystemBackendCase(t))
}

func TestSFTPPublishRetryReusesOwnStaging(t *testing.T) {
	testPublishRetryReusesOwnStaging(t, sftpBackendCase(t))
}

// S3 has no staging folder: a publish whose manifest PUT failed retries over its own uploads,
// and the conditional manifest PUT commits exactly once.
func TestS3PublishRetryCommitsOnce(t *testing.T) {
	ctx := context.Background()
	b, fake := testS3Storage(t)
	manifest, files := testSFTPPoint(t, "cluster-1", "point-1")
	point := testBackupPointPath("cluster-1", "point-1")
	fake.denyManifestPut = true
	if _, err := b.Publish(ctx, point, manifest, files); err == nil {
		t.Fatal("publish without its manifest succeeded")
	}
	fake.denyManifestPut = false
	if _, _, err := b.StatPoint(ctx, point); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("uploads without a manifest are a point: %v", err)
	}
	digest, err := b.Publish(ctx, point, manifest, files)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := b.Publish(ctx, point, manifest, files); err != nil || again != digest {
		t.Fatalf("exact retry after publication: %s, %v", again, err)
	}
	other := manifest
	other.SourceVMID = "vm-2"
	setTestCapturedSpec(&other)
	if _, err := b.Publish(ctx, point, other, files); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("a second manifest replaced the published one: %v", err)
	}
}

// The master's abort marker takes the point name, so a publisher still running after the master
// gave up cannot publish there, and the point reads as absent.
func testAbortFenceBlocksLatePublish(t *testing.T, c backendCase, staging bool) {
	ctx := context.Background()
	point := testBackupPointPath("cluster-1", "point-late")
	if staging {
		c.put(t, testBackupFolder+"/.staging-point-late/disk.qcow2", []byte("di"))
	}
	if err := c.backend.Abort(ctx, point); err != nil {
		t.Fatal(err)
	}
	if err := c.backend.Abort(ctx, point); err != nil {
		t.Fatalf("abort retry: %v", err)
	}
	if staging && c.has(t, testBackupFolder+"/.staging-point-late") {
		t.Fatal("abort left the staging copy")
	}
	manifest, files := testSFTPPoint(t, "cluster-1", "point-late")
	if _, err := c.backend.Publish(ctx, point, manifest, files); err == nil {
		t.Fatal("a late publish replaced the abort marker")
	}
	if c.has(t, testBackupFolder+"/.staging-point-late") {
		t.Fatal("a late publish left a staging copy")
	}
	if _, _, err := c.backend.StatPoint(ctx, point); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("aborted point is not absent: %v", err)
	}
	if ids := scannedPointIDs(t, c); len(ids) != 0 {
		t.Fatalf("aborted point listed: %v", ids)
	}
	publishBackendPoint(t, c, "cluster-1", "point-done")
	if err := c.backend.Abort(ctx, testBackupPointPath("cluster-1", "point-done")); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("abort of a published point: %v", err)
	}
	if _, _, err := c.backend.StatPoint(ctx, testBackupPointPath("cluster-1", "point-done")); err != nil {
		t.Fatalf("abort changed a published point: %v", err)
	}
}

func TestAbortFenceBlocksLatePublish(t *testing.T) {
	testAbortFenceBlocksLatePublish(t, filesystemBackendCase(t), true)
}

func TestSFTPAbortFenceBlocksLatePublish(t *testing.T) {
	testAbortFenceBlocksLatePublish(t, sftpBackendCase(t), true)
}

func TestS3AbortFenceBlocksLatePublish(t *testing.T) {
	testAbortFenceBlocksLatePublish(t, s3BackendCase(t), false)
}

// A delete takes the point out of listings in its first step; when Core stops right after it,
// the master's sweep finishes the removal. Another cluster's leftovers are not swept.
func testDeleteRenameThenRemoveSurvivesCrash(t *testing.T, c backendCase) {
	ctx := context.Background()
	publishBackendPoint(t, c, "cluster-1", "point-a")
	publishBackendPoint(t, c, "cluster-1", "point-b")
	if err := c.backend.SetProtected(ctx, testBackupPointPath("cluster-1", "point-a"), true); err != nil {
		t.Fatal(err)
	}
	if err := c.backend.Delete(ctx, testBackupPointPath("cluster-1", "point-a")); err != nil {
		t.Fatal(err)
	}
	if c.has(t, testBackupFolder+"/point-a") || c.has(t, testBackupFolder+"/.deleting-point-a") {
		t.Fatal("delete left the point behind")
	}
	if err := c.backend.Delete(ctx, testBackupPointPath("cluster-1", "point-a")); err != nil {
		t.Fatalf("delete retry of a removed point: %v", err)
	}
	c.crashMidDelete(t, testBackupPointPath("cluster-1", "point-b"))
	if _, _, err := c.backend.StatPoint(ctx, testBackupPointPath("cluster-1", "point-b")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a point being deleted still reads: %v", err)
	}
	if ids := scannedPointIDs(t, c); len(ids) != 0 {
		t.Fatalf("a point being deleted is listed: %v", ids)
	}
	foreign := testBackupFolder + "/.deleting-point-c"
	seedRawBackendPoint(t, c, testBackupFolder+"/point-c", "cluster-2")
	c.crashMidDelete(t, testBackupFolder+"/point-c")
	if !c.has(t, foreign+"/manifest.json") {
		// S3 names the deleting cluster in its marker; the other kinds keep the manifest.
		c.put(t, foreign, []byte("cluster-2\n"))
	}
	if err := c.backend.Sweep(ctx, testBackupFolder); err != nil {
		t.Fatal(err)
	}
	if c.has(t, testBackupFolder+"/.deleting-point-b") || c.has(t, testBackupFolder+"/point-b") {
		t.Fatal("sweep did not finish the interrupted delete")
	}
	if !c.has(t, foreign) {
		t.Fatal("sweep removed another cluster's delete")
	}
}

func TestDeleteRenameThenRemoveSurvivesCrash(t *testing.T) {
	testDeleteRenameThenRemoveSurvivesCrash(t, filesystemBackendCase(t))
}

func TestSFTPDeleteRenameThenRemoveSurvivesCrash(t *testing.T) {
	testDeleteRenameThenRemoveSurvivesCrash(t, sftpBackendCase(t))
}

func TestS3DeleteManifestFirstSurvivesCrash(t *testing.T) {
	testDeleteRenameThenRemoveSurvivesCrash(t, s3BackendCase(t))
}

// Writes and deletes stay inside this site's folder of this cluster, and only this cluster's
// points are deleted or protected, whatever folder they sit in.
func testWriteOutsideOwnPrefixRefused(t *testing.T, c backendCase) {
	ctx := context.Background()
	outside := "site/cluster-2/vms/app/point-x"
	manifest, files := testSFTPPoint(t, "cluster-1", "point-x")
	if _, err := c.backend.Publish(ctx, outside, manifest, files); !errors.Is(err, errBackupNotOwn) {
		t.Fatalf("publish outside the own folder: %v", err)
	}
	if err := c.backend.Abort(ctx, outside); !errors.Is(err, errBackupNotOwn) {
		t.Fatalf("abort outside the own folder: %v", err)
	}
	if err := c.backend.Sweep(ctx, path.Dir(outside)); err != nil {
		t.Fatalf("sweep outside the own folder: %v", err)
	}
	if c.has(t, "site/cluster-2") {
		t.Fatal("a refused write reached the repository")
	}
	seedRawBackendPoint(t, c, outside, "cluster-2")
	if err := c.backend.Delete(ctx, outside); !errors.Is(err, errBackupNotOwn) {
		t.Fatalf("delete outside the own folder: %v", err)
	}
	// Another cluster with the same folder name shares the folder; its points stay its own.
	foreign := testBackupPointPath("cluster-1", "point-y")
	seedRawBackendPoint(t, c, foreign, "cluster-2")
	if err := c.backend.Delete(ctx, foreign); !errors.Is(err, errBackupNotOwn) {
		t.Fatalf("delete of another cluster's point: %v", err)
	}
	if err := c.backend.SetProtected(ctx, foreign, true); !errors.Is(err, errBackupNotOwn) {
		t.Fatalf("protect of another cluster's point: %v", err)
	}
	if !c.has(t, outside+"/manifest.json") || !c.has(t, foreign+"/manifest.json") || c.has(t, foreign+"/"+protocol.BackupProtectMarkerName) {
		t.Fatal("a refused delete or protect changed another cluster's point")
	}
}

func TestWriteOutsideOwnPrefixRefused(t *testing.T) {
	testWriteOutsideOwnPrefixRefused(t, filesystemBackendCase(t))
}

func TestSFTPWriteOutsideOwnPrefixRefused(t *testing.T) {
	testWriteOutsideOwnPrefixRefused(t, sftpBackendCase(t))
}

func TestS3WriteOutsideOwnPrefixRefused(t *testing.T) {
	testWriteOutsideOwnPrefixRefused(t, s3BackendCase(t))
}

// Protection is one marker in the point folder, written and removed plainly by the master.
func testProtectionIsOneMarker(t *testing.T, c backendCase) {
	ctx := context.Background()
	point := testBackupPointPath("cluster-1", "point-p")
	publishBackendPoint(t, c, "cluster-1", "point-p")
	if err := c.backend.SetProtected(ctx, point, true); err != nil {
		t.Fatal(err)
	}
	raw, err := c.backend.Read(ctx, point+"/"+protocol.BackupProtectMarkerName, protocol.BackupProtectMarkerMaxBytes)
	if err != nil || string(raw) != string(protocol.NewBackupProtectMarker("point-p")) {
		t.Fatalf("protection marker %q, %v", raw, err)
	}
	if protected, err := backupPointProtected(ctx, c.backend, point); err != nil || !protected {
		t.Fatalf("protected point reads %v, %v", protected, err)
	}
	for range 2 {
		if err := c.backend.SetProtected(ctx, point, false); err != nil {
			t.Fatal(err)
		}
	}
	if protected, err := backupPointProtected(ctx, c.backend, point); err != nil || protected {
		t.Fatalf("unprotected point reads %v, %v", protected, err)
	}
}

func TestFilesystemProtectionIsOneMarker(t *testing.T) {
	testProtectionIsOneMarker(t, filesystemBackendCase(t))
}

func TestSFTPProtectionIsOneMarker(t *testing.T) {
	testProtectionIsOneMarker(t, sftpBackendCase(t))
}

func TestS3ProtectionIsOneMarker(t *testing.T) {
	testProtectionIsOneMarker(t, s3BackendCase(t))
}

// Files the removed coordination mechanisms left in a repository are ignored: the v098 fixture
// lists the same points with them in place.
func testListIgnoresLeftoverFiles(t *testing.T, c backendCase, leftovers []string) {
	source := filepath.Join("testdata", "backup-repository", "v098")
	err := filepath.WalkDir(source, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(source, name)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		c.put(t, filepath.ToSlash(rel), raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := scanBackupRepository(context.Background(), c.s, c.backend, "repo-1")
	if err != nil || before.Incomplete || len(before.Points) != 7 {
		t.Fatalf("fixture scan: %d points, incomplete %v, %v", len(before.Points), before.Incomplete, err)
	}
	for _, name := range leftovers {
		c.put(t, name, []byte(`{"deleting_cluster_id":"cluster-fixture","manifest":"e30="}`))
	}
	after, err := scanBackupRepository(context.Background(), c.s, c.backend, "repo-1")
	if err != nil || after.Incomplete {
		t.Fatalf("scan with leftovers: incomplete %v, %v", after.Incomplete, err)
	}
	if len(after.Points) != len(before.Points) {
		t.Fatalf("leftovers changed the listing: %d points, want %d", len(after.Points), len(before.Points))
	}
	for i := range after.Points {
		if after.Points[i].ID != before.Points[i].ID || after.Points[i].Protected != before.Points[i].Protected ||
			after.Points[i].ManifestSHA256 != before.Points[i].ManifestSHA256 {
			t.Fatalf("leftovers changed point %s: %+v", before.Points[i].ID, after.Points[i])
		}
	}
}

const fixtureChainFolder = "site-fixture/cluster-fixture/vms/fixture-chain"

func TestListIgnoresLeftoverFenceAndIntentFiles(t *testing.T) {
	testListIgnoresLeftoverFiles(t, filesystemBackendCase(t), []string{
		".nex-cbt-fence/gate/source-folders-v1/keep",
		fixtureChainFolder + "/.nex-cbt-fence/reader-ABC/keep",
		fixtureChainFolder + "/.nex-delete-pt-fixture-chain-0",
		fixtureChainFolder + "/.nex-delete-pt-fixture-chain-gone",
		fixtureChainFolder + "/pt-fixture-chain-1/.nex-protected.rm-ABC",
		fixtureChainFolder + "/.staging-pt-fixture-chain-9/vda.qcow2",
	})
}

func TestSFTPListIgnoresLeftoverStageRecords(t *testing.T) {
	testListIgnoresLeftoverFiles(t, sftpBackendCase(t), []string{
		fixtureChainFolder + "/.nex-intent-pt-fixture-chain-2",
		fixtureChainFolder + "/.nex-abort-pt-fixture-chain-1",
		fixtureChainFolder + "/.nex-delete-pt-fixture-chain-0",
		fixtureChainFolder + "/.nex-delete-pt-fixture-chain-0.stage",
		fixtureChainFolder + "/.nex-deleted-pt-fixture-chain-0",
		fixtureChainFolder + "/pt-fixture-chain-1/.nex-manifest",
		fixtureChainFolder + "/pt-fixture-chain-1/.nex-protected.rm-ABC",
	})
}

func TestS3ListIgnoresLeftoverIntentsAndTombstones(t *testing.T) {
	testListIgnoresLeftoverFiles(t, s3BackendCase(t), []string{
		".nex-cbt-fence/gate",
		fixtureChainFolder + "/.nex-intent-pt-fixture-chain-2",
		fixtureChainFolder + "/.nex-abort-pt-fixture-chain-1",
		fixtureChainFolder + "/pt-fixture-chain-0/.nex-delete.json",
	})
}

// The master's health pass finishes a delete Core stopped part way through.
func TestHealthPassSweepsInterruptedDeletes(t *testing.T) {
	c := filesystemBackendCase(t)
	publishBackendPoint(t, c, "cluster-1", "point-a")
	c.crashMidDelete(t, testBackupPointPath("cluster-1", "point-a"))
	if err := probeClusterBackupRepositories(context.Background(), c.s, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	waitBackupUpkeep(c.s)
	if c.has(t, testBackupFolder+"/.deleting-point-a") {
		t.Fatal("the health pass left an interrupted delete")
	}
}

// The health pass sweep and a delete can remove the same renamed folder at once; the one that
// finds it already gone has still seen it removed.
func TestConcurrentSweepsOfOneInterruptedDeleteBothSucceed(t *testing.T) {
	for name, open := range backendCases {
		t.Run(name, func(t *testing.T) {
			c := open(t)
			ctx := context.Background()
			for round := 0; round < 10; round++ {
				for i := 0; i < 4; i++ {
					id := "point-" + string(rune('a'+i))
					seedRawBackendPoint(t, c, testBackupPointPath("cluster-1", id), "cluster-1")
					for f := 0; f < 8; f++ {
						c.put(t, testBackupPointPath("cluster-1", id)+"/extra-"+string(rune('a'+f)), []byte("x"))
					}
					c.crashMidDelete(t, testBackupPointPath("cluster-1", id))
				}
				errs := make(chan error, 2)
				for range 2 {
					go func() { errs <- c.backend.Sweep(ctx, testBackupFolder) }()
				}
				for range 2 {
					if err := <-errs; err != nil {
						t.Fatalf("round %d: sweep of an interrupted delete another sweep was removing: %v", round, err)
					}
				}
				if c.has(t, testBackupFolder+"/.deleting-point-a") {
					t.Fatalf("round %d: an interrupted delete is left", round)
				}
			}
		})
	}
}

// A health probe that finishes in time stays online however long the sweep after it runs.
func TestSlowSweepNeverMarksARepositoryOffline(t *testing.T) {
	s := seedBackupMaster(t)
	fake := &fakeS3{objects: map[string][]byte{}}
	server := httptest.NewTLSServer(fake)
	t.Cleanup(server.Close)
	previous := newBackupS3Client
	newBackupS3Client = func(options s3.Options) *s3.Client {
		options.HTTPClient = server.Client()
		return s3.New(options)
	}
	t.Cleanup(func() { newBackupS3Client = previous })
	t.Cleanup(func() { waitBackupUpkeep(s) })
	receipt, err := saveCredentialHandoff(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "test-key", Secret: "test-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Test", SiteName: "site", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: server.URL, Bucket: "backups", Prefix: "cluster-1"}, CredentialRef: receipt.Receipt}
	backupSaveRepos(t, s, repo)
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	proofKey := backend.(*s3BackupStorage).multipartProofKey()
	s3MultipartProof.Delete(proofKey)
	t.Cleanup(func() { s3MultipartProof.Delete(proofKey) })
	leftover := "cluster-1/" + testBackupFolder + "/.deleting-point-a"
	fake.objects[leftover] = []byte(s.State.ClusterID + "\n")
	fake.objects["cluster-1/"+testBackupFolder+"/point-a/disk.qcow2"] = []byte("disk")
	// The probe lists only its own probe object; the sweep lists the site's folders, and here
	// cannot finish until the probe pass has returned. A sweep inside the probe's budget would
	// time the probe out.
	probed := make(chan struct{})
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Query().Has("list-type") && strings.Contains(r.URL.Query().Get("prefix"), "site/") {
			<-probed
		}
	}
	err = probeClusterBackupRepositories(context.Background(), s, 10*time.Second)
	close(probed)
	if err != nil {
		t.Fatal(err)
	}
	got, err := GetClusterBackupRepository(s, "repo-1")
	if err != nil || got.Health.Status != "online" || got.Access.Status != "ok" {
		t.Fatalf("health after a probe that passed and a slow sweep: %+v %+v, %v", got.Health, got.Access, err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		fake.mu.Lock()
		_, left := fake.objects[leftover]
		fake.mu.Unlock()
		_, active := backupUpkeepActive.Load(backupRepoKey{s.dir, "repo-1"})
		if !left && !active {
			break // the sweep finished the delete and its upkeep released the repository
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow sweep never finished the interrupted delete")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// An abort that fails to write the marker, with nothing at the point's name, reports that
// failure, not a conflict with a point that does not exist.
func TestSFTPAbortReportsAWriteFailureNotAConflict(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("a read-only folder does not stop root")
	}
	root := t.TempDir()
	s, repo := testSFTPRepository(t, root)
	repo.SiteName = ""
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	c := localBackendCase(s, backend, root)
	publishBackendPoint(t, c, "cluster-1", "point-a")
	folder := filepath.Join(root, filepath.FromSlash(testBackupFolder))
	if err := os.Chmod(folder, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(folder, 0700) })
	err = backend.Abort(context.Background(), testBackupPointPath("cluster-1", "point-b"))
	if err == nil || errors.Is(err, ErrBackupConflict) {
		t.Fatalf("abort with an unwritable folder: %v", err)
	}
}

func TestSMBBackupRegistrationRequiresOperationBoundCredentialAndExactSource(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:smb3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "backup", Secret: "private-example-secret"}}
	receipt, err := saveCredentialHandoff(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, SiteName: "Site A", Name: "Primary", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups", Directory: "cluster-1"},
		CredentialRef: receipt.Receipt,
	}
	previous := prepareBackupRepositorySMBNative
	t.Cleanup(func() { prepareBackupRepositorySMBNative = previous })
	called := 0
	prepareBackupRepositorySMBNative = func(_ context.Context, got protocol.BackupRepository, creds protocol.StorageCredentials) (protocol.BackupRepository, error) {
		called++
		if got.ID != repo.ID || creds != handoff.Credentials {
			t.Fatalf("incorrect SMB prepare scope: %+v %+v", got, creds)
		}
		got.MountPath = t.TempDir()
		got.SMBIdentity = &protocol.SMBStorageIdentity{Server: repo.SMBSource.Server, Share: repo.SMBSource.Share, MarkerID: strings.Repeat("a", 32)}
		return got, nil
	}
	if _, err := prepareBackupRepositoryForRegistration(context.Background(), s, repo, "register-other", "", nil); err == nil || called != 0 {
		t.Fatalf("wrong registration operation reached mount: %v, calls=%d", err, called)
	}
	invalid := repo
	invalid.SMBSource = &protocol.SMBStorageSource{Server: "smb.example.test", Share: "../backups"}
	if _, err := prepareBackupRepositoryForRegistration(context.Background(), s, invalid, "register-1", "", nil); err == nil || called != 0 {
		t.Fatalf("invalid SMB share reached mount: %v, calls=%d", err, called)
	}
	prepared, err := prepareBackupRepositoryForRegistration(context.Background(), s, repo, "register-1", "", nil)
	if err != nil || called != 1 {
		t.Fatalf("prepare: %+v, %v, calls=%d", prepared, err, called)
	}
	changed := prepared
	changed.SMBIdentity = &protocol.SMBStorageIdentity{Server: "other.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)}
	if _, err := upsertClusterBackupRepositoryPrepared(s, repo, changed, false, nil); err == nil {
		t.Fatal("changed prepared SMB identity was accepted")
	}
	saved, err := upsertClusterBackupRepositoryPrepared(s, repo, prepared, false, nil)
	if err != nil {
		t.Fatalf("durable SMB registration: %+v, %v", saved, err)
	}
	if creds, err := ResolveBackupCredential(s, saved); err != nil || creds != handoff.Credentials {
		t.Fatalf("strict credential lookup: %+v, %v", creds, err)
	}
	if _, err := openBackupRepositoryStorage(s, saved); err != nil {
		t.Fatalf("SMB backend unavailable after durable registration: %v", err)
	}
	stale := saved
	stale.CredentialRef = "stale-ref"
	backend, err := openBackupRepositoryStorage(s, stale)
	if err != nil {
		t.Fatalf("reads through the mounted SMB repository needed its credential: %v", err)
	}
	if err := backend.Verify(context.Background()); err == nil {
		t.Fatal("old SMB credential reference was accepted for writes")
	}
}

func TestSMBPeerBackupRefusesMemberWithoutDestinationCapability(t *testing.T) {
	s := peerStore(t, "host-b", "cluster-1")
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
		CredentialRef: "receipt-1",
	}
	cmd := protocol.Command{Kind: protocol.BackupKindBackupNow, OperationID: "backup-1"}
	got := acceptBackupRequestUnrecorded(context.Background(), s, BackupRequest{Command: &cmd, PeerRepository: &repo})
	if !errors.Is(got.Err, ErrBackupInvalid) {
		t.Fatalf("unproven member accepted SMB backup dispatch: %v", got.Err)
	}
}

func TestAdoptedSMBRepositoryVerifiesReplicatedMarker(t *testing.T) {
	s := seedBackupMaster(t)
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{RequestID: "credential-smb",
			RegistrationRequestID: "backup-credential:smb3:register-smb",
			ClusterID:             s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "example-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cluster := &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)}
	replicated := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindSMB3,
		SMBSource: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"}, SMBIdentity: cluster,
		CredentialRef: receipt.Receipt, MountPath: "/old"}
	previous := prepareBackupRepositorySMBNative
	t.Cleanup(func() { prepareBackupRepositorySMBNative = previous })
	var expected *protocol.SMBStorageIdentity
	prepareBackupRepositorySMBNative = func(_ context.Context, r protocol.BackupRepository, _ protocol.StorageCredentials) (protocol.BackupRepository, error) {
		expected = r.SMBIdentity
		if r.SMBIdentity == nil || r.SMBIdentity.MarkerID != cluster.MarkerID {
			return protocol.BackupRepository{}, errors.New("SMB repository marker does not match registration")
		}
		r.MountPath = t.TempDir()
		return r, nil
	}
	_, _, release, err := stageClusterBackupAuthorityActivation(s, &protocol.ClusterBackupAuthority{Repositories: []protocol.BackupRepository{replicated}}, 5)
	if err != nil {
		t.Fatalf("promotion refused the replicated share: %v", err)
	}
	release()
	if !samePeerSMBIdentity(expected, cluster) {
		t.Fatalf("promotion prepared the share without the cluster marker: %+v", expected)
	}
	unexpected := portablePeerRepository(replicated)
	if _, err := prepareBackupRepositoryForAdoption(context.Background(), s, unexpected, nil); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("adoption without the cluster marker could create a new one: %v", err)
	}
}
