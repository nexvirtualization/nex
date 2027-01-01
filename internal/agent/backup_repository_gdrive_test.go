// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// driveTestRepository is repo-1 on a fake Google Drive, and raw access to what is stored there.
type driveTestRepository struct {
	fake    *fakeDrive
	s       *Store
	repo    protocol.BackupRepository
	backend gdriveBackupStorage
}

func newDriveTestRepository(t *testing.T, s *Store, site string) *driveTestRepository {
	t.Helper()
	fake := newFakeDrive(t)
	fake.childDelay = 5200 * time.Millisecond // as measured
	_, root := fake.newRepository(t)
	credential := fake.signIn("account-1")
	credential.FolderID = root.id
	secret, err := json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{RequestID: "credential-1", RegistrationRequestID: "backup-credential:gdrive:register-1",
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: protocol.StorageCredentials{Username: "account-1", Secret: string(secret)}})
	if err != nil {
		t.Fatal(err)
	}
	identity := gdriveIdentity("account-1", root.id)
	r := &driveTestRepository{fake: fake, s: s, repo: protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, SiteName: site,
		Name: "Drive", Kind: protocol.BackupRepoKindGDrive, CredentialRef: receipt.Receipt, RemoteIdentity: &identity,
		GDriveSource: &protocol.BackupGDriveSource{AccountID: "account-1", AccountEmail: "account-1@example.com", FolderID: root.id, FolderName: "Nex Backups"}}}
	backupSaveRepos(t, s, r.repo)
	backend, err := openBackupRepositoryStorage(s, r.repo)
	if err != nil {
		t.Fatal(err)
	}
	r.backend = backend.(gdriveBackupStorage)
	return r
}

func newDriveTest(t *testing.T) *driveTestRepository {
	t.Helper()
	return newDriveTestRepository(t, seedBackupMaster(t), "")
}

// otherHost is the same repository through a host that knows nothing of what this one just did.
func (r *driveTestRepository) otherHost() gdriveBackupStorage {
	b := r.backend
	b.client = anotherDriveClient(b.client)
	return b
}

func (r *driveTestRepository) root() string { return r.repo.GDriveSource.FolderID }

func (r *driveTestRepository) lock() func() {
	r.fake.mu.Lock()
	return r.fake.mu.Unlock
}

// at returns everything stored at a path, by exact name. The caller holds the fake's lock.
func (r *driveTestRepository) at(name string) []*fakeDriveFile {
	parents := []string{r.root()}
	var found []*fakeDriveFile
	for _, segment := range strings.Split(name, "/") {
		found = nil
		for _, id := range slices.Sorted(maps.Keys(r.fake.files)) {
			f := r.fake.files[id]
			if f.Name == segment && slices.Contains(parents, f.Parents[0]) && !r.fake.gone(f) && !f.Trashed {
				found = append(found, f)
			}
		}
		parents = nil
		for _, f := range found {
			parents = append(parents, f.ID)
		}
	}
	return found
}

func (r *driveTestRepository) stored(name string) int {
	defer r.lock()()
	return len(r.at(name))
}

// newFile puts a file or folder in Drive as another host would. The caller holds the fake's lock.
func (r *driveTestRepository) newFile(parent string, f driveFile, content []byte) *fakeDriveFile {
	if f.ID == "" {
		f.ID = r.fake.newID()
	}
	f.Parents = []string{parent}
	properties := map[string]string{driveRepositoryProperty: r.root()}
	for key, value := range f.Properties {
		properties[key] = value
	}
	f.Properties = properties
	r.fake.put("account-1", f, content)
	return r.fake.files[f.ID]
}

func (r *driveTestRepository) folder(name string) *fakeDriveFile {
	if found := r.at(name); len(found) > 0 {
		return found[0]
	}
	parent := r.root()
	if dir := path.Dir(name); dir != "." {
		parent = r.folder(dir).ID
	}
	return r.newFile(parent, driveFile{Name: path.Base(name), MimeType: driveFolderType}, nil)
}

func (r *driveTestRepository) put(name string, data []byte) {
	defer r.lock()()
	if found := r.at(name); len(found) > 0 {
		r.fake.change(found[0], func() { found[0].content = data })
		return
	}
	parent := r.root()
	if dir := path.Dir(name); dir != "." {
		parent = r.folder(dir).ID
	}
	r.newFile(parent, driveFile{Name: path.Base(name)}, data)
}

// remove deletes what is at a path, long enough ago for every listing to know.
func (r *driveTestRepository) remove(name string) {
	unlock := r.lock()
	for _, f := range r.at(name) {
		r.fake.remove(f)
	}
	unlock()
	r.fake.advance(driveListingDelay)
}

func (r *driveTestRepository) export(t *testing.T) string {
	t.Helper()
	defer r.lock()()
	dir := t.TempDir()
	var walk func(parent, dir string)
	walk = func(parent, dir string) {
		for _, f := range r.fake.files {
			target := filepath.Join(dir, f.Name)
			switch {
			case f.Parents[0] != parent || r.fake.gone(f):
			case f.MimeType == driveFolderType:
				if err := os.MkdirAll(target, 0755); err != nil {
					t.Fatal(err)
				}
				walk(f.ID, target)
			default:
				writeBackupTreeFile(t, target, f.content)
			}
		}
	}
	walk(r.root(), dir)
	return dir
}

// commit stores a complete, committed point under parent as another host's Publish leaves it.
// The caller holds the fake's lock.
func (r *driveTestRepository) commit(t *testing.T, parent string, manifest protocol.BackupManifest) *fakeDriveFile {
	t.Helper()
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	state := r.fake.newID()
	folder := r.newFile(parent, driveFile{Name: manifest.RecoveryPointID, MimeType: driveFolderType,
		Properties: map[string]string{driveStateProperty: state, driveManifestProperty: sha256Hex(raw)}}, nil)
	r.newFile(folder.ID, driveFile{Name: "manifest.json"}, raw)
	r.newFile(folder.ID, driveFile{Name: "disk.qcow2"}, []byte("disk"))
	r.newFile(folder.ID, driveFile{ID: state, Name: driveStateName,
		Properties: map[string]string{driveOutcomeProperty: driveCommitted, driveManifestProperty: sha256Hex(raw)}}, nil)
	return folder
}

func (r *driveTestRepository) backendCase() backendCase {
	return backendCase{s: r.s, backend: r.backend,
		put:    func(_ *testing.T, name string, data []byte) { r.put(name, data) },
		remove: func(_ *testing.T, name string) { r.remove(name) },
		// Drive keeps the folder of a VM without backups. The shared tests want to know that nothing is in it.
		has: func(t *testing.T, name string) bool {
			t.Helper()
			dir, base := path.Split(name)
			entries, err := r.backend.List(t.Context(), strings.TrimSuffix(dir, "/"))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			found := slices.ContainsFunc(entries, func(e protocol.BackupFileEntry) bool { return e.Name == base })
			if found && name == testBackupFolder {
				entries, err = r.backend.List(t.Context(), name)
				if err != nil {
					t.Fatal(err)
				}
				return len(entries) > 0
			}
			return found
		},
		crashMidDelete: func(t *testing.T, point string) {
			t.Helper()
			defer r.lock()()
			for _, f := range r.at(point) {
				r.fake.change(f, func() { f.Name = backupDeletingPrefix + f.Name })
			}
		},
	}
}

func driveBackendCase(t *testing.T) backendCase {
	t.Helper()
	return newDriveTest(t).backendCase()
}

func driveSharedKindRepository(t *testing.T, s *Store) sharedKindRepository {
	r := newDriveTestRepository(t, s, "site-a")
	return sharedKindRepository{backend: r.backend,
		put: func(t *testing.T, tree string) {
			t.Helper()
			walkBackupTree(t, tree, func(rel string, data []byte, emptyDir bool) {
				if data != nil {
					r.put(rel, data)
				} else if emptyDir {
					defer r.lock()()
					r.folder(rel)
				}
			})
		},
		export: r.export,
	}
}

const driveTestPoint = testBackupFolder + "/point-1"

func (r *driveTestRepository) publish(t *testing.T, b backupRepositoryStorage, id string) (protocol.BackupManifest, map[string]string, error) {
	t.Helper()
	manifest, files := testSFTPPoint(t, "cluster-1", id)
	_, err := b.Publish(t.Context(), testBackupPointPath("cluster-1", id), manifest, files)
	return manifest, files, err
}

func (r *driveTestRepository) mustPublish(t *testing.T, id string) (protocol.BackupManifest, map[string]string) {
	t.Helper()
	manifest, files, err := r.publish(t, r.backend, id)
	if err != nil {
		t.Fatalf("publish %s: %v", id, err)
	}
	return manifest, files
}

func requireDrivePoint(t *testing.T, b backupRepositoryStorage, id string, published bool) {
	t.Helper()
	_, _, err := b.StatPoint(t.Context(), testBackupPointPath("cluster-1", id))
	if published && err != nil || !published && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("point %s, published %t: %v", id, published, err)
	}
}

func badDriveRequest() string { return `{"error":{"code":400,"errors":[{"reason":"badRequest"}]}}` }

// onDriveSleep runs do once, after a wait of this host's has moved the clock by the given part of it.
func onDriveSleep(b *gdriveBackupStorage, part time.Duration, do func()) {
	sleep, done := b.client.env.sleep, false
	b.client.env.sleep = func(ctx context.Context, d time.Duration) error {
		if done || d < driveListingDelay-2*time.Second {
			return sleep(ctx, d)
		}
		done = true
		if err := sleep(ctx, part); err != nil {
			return err
		}
		do()
		return sleep(ctx, d-part)
	}
}

func TestDriveAbortFenceBlocksLatePublish(t *testing.T) {
	testAbortFenceBlocksLatePublish(t, driveBackendCase(t), false)
}

func TestDriveDeleteRenameThenRemoveSurvivesCrash(t *testing.T) {
	testDeleteRenameThenRemoveSurvivesCrash(t, driveBackendCase(t))
}

func TestDriveWriteOutsideOwnPrefixRefused(t *testing.T) {
	testWriteOutsideOwnPrefixRefused(t, driveBackendCase(t))
}

func TestDriveProtectionIsOneMarker(t *testing.T) {
	testProtectionIsOneMarker(t, driveBackendCase(t))
}

func TestDriveListIgnoresLeftoverFiles(t *testing.T) {
	testListIgnoresLeftoverFiles(t, driveBackendCase(t), []string{
		".nex-cbt-fence/gate",
		fixtureChainFolder + "/.nex-delete-pt-fixture-chain-0",
		fixtureChainFolder + "/pt-fixture-chain-1/.nex-protected.rm-ABC",
		fixtureChainFolder + "/.staging-pt-fixture-chain-9/vda.qcow2",
	})
}

func TestDriveApplicationPointVolumesRoundTrip(t *testing.T) {
	r := newDriveTestRepository(t, seedBackupMaster(t), "site-a")
	name := func(name string) string { return strings.TrimSuffix(testAppVolumesPointPath+"/"+name, "/") }
	requireAppVolumesRoundTrip(t, r.s, r.backend, r.repo.ID, testPointObjects{
		put:    func(file string, data []byte) { r.put(name(file), data) },
		remove: func(file string) { r.remove(name(file)) },
		exists: func(file string) bool { return r.stored(name(file)) > 0 },
	})
}

func TestDriveRollingBackupRetry(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	r := newDriveTest(t)
	checkRollingRetry(t, r.s, r.repo, r.backend)
}

// The user's own files are neither listed nor named in a request, whatever they are called, and what
// someone else shared is not trusted.
func TestDriveListsOnlyItsOwn(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-1")
	r.fake.advance(driveListingDelay)
	list := func() (int, []protocol.BackupFileEntry) {
		t.Helper()
		before := r.fake.count("list")
		entries, err := r.backend.List(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		return r.fake.count("list") - before, entries
	}
	pages, before := list()
	for i := range 10000 {
		r.fake.add("account-1", driveFile{ID: fmt.Sprintf("private-%d", i), Name: "manifest.json"}, []byte("mine"))
	}
	r.fake.add("account-1", driveFile{ID: "private-inside", Name: "site", MimeType: driveFolderType, Parents: []string{r.root()}}, nil)
	r.fake.add("account-2", driveFile{ID: "private-shared", Name: "evil", MimeType: driveFolderType, Parents: []string{r.root()},
		Properties: map[string]string{driveRepositoryProperty: r.root()}}, nil, "account-1")
	again, after := list()
	if again != pages || len(after) != len(before) {
		t.Fatalf("%d pages and %+v, before %d and %+v", again, after, pages, before)
	}
	defer r.lock()()
	if slices.ContainsFunc(r.fake.requests, func(q string) bool { return strings.Contains(q, "private-") }) {
		t.Fatal("a request named one of the user's files")
	}
}

// raceDrivePublishAndAbort lets two hosts publish and abort one point at once, again and again.
func raceDrivePublishAndAbort(t *testing.T, rounds int, listDelay time.Duration) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-0")
	other := r.otherHost()
	r.fake.listDelay = listDelay
	published := 0
	for round := range rounds {
		id := fmt.Sprintf("race-%d", round)
		point := testBackupPointPath("cluster-1", id)
		manifest, files := testSFTPPoint(t, "cluster-1", id)
		var publishErr, abortErr error
		var both sync.WaitGroup
		both.Go(func() {
			_, publishErr = r.backend.Publish(t.Context(), point, manifest, files)
		})
		both.Go(func() {
			time.Sleep(time.Duration(round%20) * time.Millisecond / 2)
			abortErr = other.Abort(t.Context(), point)
		})
		both.Wait()
		r.fake.advance(driveListingDelay)
		switch {
		case publishErr == nil && errors.Is(abortErr, ErrBackupConflict):
			published++
			requireDrivePoint(t, other, id, true)
		case abortErr == nil && errors.Is(publishErr, ErrBackupConflict):
			requireDrivePoint(t, r.backend, id, false)
			if n := r.stored(point + "/disk.qcow2"); n != 0 {
				t.Fatalf("round %d: the aborted publish left %d disks", round, n)
			}
		default:
			t.Fatalf("round %d: publish %v, abort %v", round, publishErr, abortErr)
		}
	}
	ids := scannedPointIDs(t, r.backendCase())
	if len(ids) != published+1 {
		t.Fatalf("%d points listed, %d published", len(ids), published+1)
	}
	t.Logf("%d of %d published", published, rounds)
}

func TestDriveCommitAndAbortHaveOneWinner(t *testing.T) { raceDrivePublishAndAbort(t, 200, 0) }

func TestDriveDelayedListing(t *testing.T) {
	t.Run("race", func(t *testing.T) { raceDrivePublishAndAbort(t, 60, driveListingDelay-time.Second) })

	// An abort's folder is not listed when the publish starts. Only the publish's wait shows it.
	t.Run("publish waits", func(t *testing.T) {
		r := newDriveTest(t)
		r.mustPublish(t, "point-0")
		r.fake.listDelay = driveListingDelay - time.Second
		aborter := r.otherHost()
		var publishErr error
		onDriveSleep(&aborter, 2*time.Second, func() { _, _, publishErr = r.publish(t, r.backend, "point-1") })
		if err := aborter.Abort(t.Context(), driveTestPoint); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(publishErr, ErrBackupConflict) {
			t.Fatalf("publish beside an abort it could not see: %v", publishErr)
		}
		requireDrivePoint(t, r.otherHost(), "point-1", false)
	})

	// The publish's folder is not listed when the abort starts, and it commits while the abort waits. Only
	// the abort's second listing shows it.
	t.Run("abort looks again", func(t *testing.T) {
		r := newDriveTest(t)
		r.mustPublish(t, "point-0")
		r.fake.listDelay = driveListingDelay - time.Second
		aborter, publisher := r.otherHost(), r.otherHost()
		waiting, resume, aborted := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		aborter.client.env.sleep = func(ctx context.Context, d time.Duration) error {
			if d >= driveListingDelay-2*time.Second {
				close(waiting)
				<-resume
			}
			return r.fake.sleep(ctx, d)
		}
		onDriveSleep(&publisher, 2*time.Second, func() {
			go func() {
				aborted <- aborter.Abort(t.Context(), driveTestPoint)
			}()
			select {
			case <-waiting:
			case <-time.After(10 * time.Second):
				t.Error("the abort did not wait")
			}
		})
		if _, _, err := r.publish(t, publisher, "point-1"); err != nil {
			t.Fatalf("publish that committed first: %v", err)
		}
		select {
		case <-waiting:
		default:
			t.Fatal("the publish did not wait before its commit")
		}
		close(resume)
		if err := <-aborted; !errors.Is(err, ErrBackupConflict) {
			t.Fatalf("abort of a point it saw only later: %v", err)
		}
		requireDrivePoint(t, r.otherHost(), "point-1", true)
		if n := r.stored(driveTestPoint); n != 1 {
			t.Fatalf("%d folders are left; the abort's own should be gone", n)
		}
	})
}

// The abort marks the point between the publish's last look and its commit.
func TestDriveAbortAtTheMomentOfCommit(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-0")
	aborter := r.otherHost()
	var abortErr error
	// The first create is the point's folder, the second its state file.
	r.fake.inject(&fakeDriveFault{on: "create", skip: 1, times: 1, before: func() { abortErr = aborter.Abort(t.Context(), driveTestPoint) }})
	if _, _, err := r.publish(t, r.backend, "point-1"); !errors.Is(err, ErrBackupConflict) || abortErr != nil {
		t.Fatalf("publish %v, abort %v", err, abortErr)
	}
	requireDrivePoint(t, r.backend, "point-1", false)
}

func TestDriveLostCommitReplySucceeds(t *testing.T) {
	for name, faults := range map[string][]*fakeDriveFault{
		"once": {{on: "create", skip: 1, times: 1, lostReply: true}},
		"and no answer after it": {{on: "create", skip: 1, times: 1, lostReply: true},
			{on: "create", skip: 1, status: http.StatusServiceUnavailable}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newDriveTest(t)
			r.mustPublish(t, "point-0")
			r.fake.inject(faults...)
			r.mustPublish(t, "point-1")
			requireDrivePoint(t, r.otherHost(), "point-1", true)
			if n := r.stored(driveTestPoint + "/" + driveStateName); n != 1 {
				t.Fatalf("%d state files", n)
			}
		})
	}
}

func TestDriveLostAbortReplySucceeds(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-0")
	r.fake.inject(&fakeDriveFault{on: "create", skip: 1, times: 1, lostReply: true})
	if err := r.backend.Abort(t.Context(), driveTestPoint); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.publish(t, r.otherHost(), "point-1"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("publish after the abort: %v", err)
	}
	if n := r.stored(driveTestPoint); n != 1 {
		t.Fatalf("%d folders", n)
	}
}

// failDriveCommit publishes everything of a point but its commit.
func (r *driveTestRepository) failDriveCommit(t *testing.T, id string, manifest protocol.BackupManifest, files map[string]string) {
	t.Helper()
	r.fake.inject(&fakeDriveFault{on: "create", skip: 1, status: http.StatusBadRequest, body: badDriveRequest()})
	defer r.fake.inject()
	if _, err := r.backend.Publish(t.Context(), testBackupPointPath("cluster-1", id), manifest, files); err == nil || errors.Is(err, ErrBackupConflict) {
		t.Fatalf("publish without its commit: %v", err)
	}
}

func TestDrivePublishRetryUploadsOnce(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-0")
	manifest, files := testSFTPPoint(t, "cluster-1", "point-1")
	r.failDriveCommit(t, "point-1", manifest, files)
	received := r.fake.received
	r.fake.advance(driveListingDelay)
	if _, err := r.otherHost().Publish(t.Context(), driveTestPoint, manifest, files); err != nil {
		t.Fatal(err)
	}
	if r.fake.received != received || r.stored(driveTestPoint) != 1 {
		t.Fatalf("the retry sent %d bytes again and left %d folders", r.fake.received-received, r.stored(driveTestPoint))
	}
	if _, err := r.backend.Publish(t.Context(), driveTestPoint, manifest, files); err != nil || r.fake.received != received {
		t.Fatalf("retry of a published point: %v", err)
	}

	manifest, files = testSFTPPoint(t, "cluster-1", "point-2")
	point := testBackupPointPath("cluster-1", "point-2")
	r.failDriveCommit(t, "point-2", manifest, files)
	r.put(point+"/disk.qcow2", []byte("DISK"))
	received = r.fake.received
	if _, err := r.backend.Publish(t.Context(), point, manifest, files); err != nil {
		t.Fatal(err)
	}
	if sent := r.fake.received - received; sent != 4 || r.stored(point+"/disk.qcow2") != 1 {
		t.Fatalf("replacing the damaged disk sent %d bytes and left %d", sent, r.stored(point+"/disk.qcow2"))
	}
	if err := r.backend.CopyPoint(t.Context(), point, t.TempDir(), manifest); err != nil {
		t.Fatal(err)
	}
	other := manifest
	other.SourceVMID = "vm-2"
	setTestCapturedSpec(&other)
	if _, err := r.backend.Publish(t.Context(), point, other, files); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("a second manifest for a published point: %v", err)
	}
}

// Files can take longer to send than the client remembers an unused ID.
func TestDrivePublishOfManyDays(t *testing.T) {
	r := newDriveTestRepository(t, seedBackupMaster(t), "site-a")
	// The first chunk is the manifest.
	r.fake.inject(&fakeDriveFault{on: "chunk", skip: 1, times: 1, before: func() { r.fake.advance(driveIDLife + time.Hour) }})
	manifest, files := testAppVolumesPoint(t, r.repo.ID, "cluster-1")
	if _, err := r.backend.Publish(t.Context(), testAppVolumesPointPath, manifest, files); err != nil {
		t.Fatal(err)
	}
}

func driveCBTPoint(t *testing.T, id, parent string) (protocol.BackupManifest, map[string]string) {
	t.Helper()
	manifest, files := testSFTPPoint(t, "cluster-1", id)
	manifest.Consistency = protocol.BackupCaptureOnline
	manifest.CBT = &protocol.BackupCBT{Checkpoint: "nex-cbt-" + id, RootID: id, DiskGeneration: 1}
	if parent != "" {
		manifest.CBT.ParentID, manifest.CBT.ParentSHA256, manifest.CBT.RootID, manifest.CBT.Depth = parent, strings.Repeat("a", 64), parent, 1
	}
	if err := manifest.Valid(); err != nil {
		t.Fatal(err)
	}
	return manifest, files
}

func TestDriveUnfinishedPointHasNoManifest(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	base, files := driveCBTPoint(t, "point-0", "")
	digest, err := r.backend.Publish(ctx, testBackupPointPath("cluster-1", "point-0"), base, files)
	if err != nil {
		t.Fatal(err)
	}
	child, files := driveCBTPoint(t, "point-1", "point-0")
	r.failDriveCommit(t, "point-1", child, files)
	parent := backupPointFromManifest(base, r.repo.ID, testBackupPointPath("cluster-1", "point-0"), digest)
	names := func() []string {
		t.Helper()
		entries, err := r.backend.List(ctx, driveTestPoint)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, entry := range entries {
			names = append(names, entry.Name)
		}
		return names
	}
	if got := names(); slices.Contains(got, "manifest.json") || !slices.Contains(got, drivePendingManifest) {
		t.Fatalf("unfinished point holds %v", got)
	}
	if _, err := r.backend.Read(ctx, driveTestPoint+"/manifest.json", protocol.BackupManifestMaxBytes); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read: %v", err)
	}
	requireDrivePoint(t, r.backend, "point-1", false)
	scan, err := scanBackupRepository(ctx, r.s, r.backend, r.repo.ID)
	if err != nil || scan.Incomplete || len(scan.Points) != 1 {
		t.Fatalf("scan %+v %v", scan, err)
	}
	if err := checkBackupPointDependents(ctx, r.backend, parent, nil); err != nil {
		t.Fatalf("an unfinished backup holds its parent: %v", err)
	}

	// A crash between the commit and the rename.
	r.fake.inject(&fakeDriveFault{on: "rename", status: http.StatusBadRequest, body: badDriveRequest()})
	if _, err := r.backend.Publish(ctx, driveTestPoint, child, files); err != nil {
		t.Fatal(err)
	}
	r.fake.inject()
	if r.stored(driveTestPoint+"/manifest.json") != 0 {
		t.Fatal("the rename was not stopped")
	}
	if got := names(); !slices.Contains(got, "manifest.json") || slices.Contains(got, drivePendingManifest) {
		t.Fatalf("committed point holds %v", got)
	}
	if _, err := r.backend.Read(ctx, driveTestPoint+"/manifest.json", protocol.BackupManifestMaxBytes); err != nil {
		t.Fatal(err)
	}
	requireDrivePoint(t, r.backend, "point-1", true)
	if ids := scannedPointIDs(t, r.backendCase()); len(ids) != 2 {
		t.Fatalf("listed %v", ids)
	}
	if err := checkBackupPointDependents(ctx, r.backend, parent, nil); !errors.Is(err, errBackupHasDependent) {
		t.Fatalf("a committed backup does not hold its parent: %v", err)
	}
	if err := r.backend.Sweep(ctx, testBackupFolder); err != nil {
		t.Fatal(err)
	}
	if r.stored(driveTestPoint+"/manifest.json") != 1 || r.stored(driveTestPoint+"/"+drivePendingManifest) != 0 {
		t.Fatal("the sweep did not finish the rename")
	}
	requireDrivePoint(t, r.otherHost(), "point-1", true)
}

func TestDriveUploadsAreNotDuplicated(t *testing.T) {
	r := newDriveTest(t)
	// The first chunk is the manifest, the second the disk.
	r.fake.inject(&fakeDriveFault{on: "chunk", times: 2, lostReply: true}, &fakeDriveFault{on: "status", times: 1, lostReply: true})
	r.mustPublish(t, "point-1")
	if disks, manifests := r.stored(driveTestPoint+"/disk.qcow2"), r.stored(driveTestPoint+"/manifest.json"); disks != 1 || manifests != 1 {
		t.Fatalf("%d disks and %d manifests", disks, manifests)
	}
}

func TestDrivePreparesOnlyNewEmptyRepositories(t *testing.T) {
	for _, mode := range []string{"new", "interrupted", "reconnect", "recover", "adopt"} {
		t.Run(mode, func(t *testing.T) {
			r := newDriveTestRepository(t, seedBackupMaster(t), "site")
			credentials, err := ResolveBackupCredential(r.s, r.repo)
			if err != nil {
				t.Fatal(err)
			}
			request := r.repo
			if mode != "reconnect" {
				backupSaveRepos(t, r.s)
			}
			if mode == "recover" {
				r.folder("previous/cluster/vms")
			}
			if mode == "interrupted" {
				r.folder("site/cluster-1/vms")
			}
			if mode == "adopt" {
				_, err = prepareGDriveBackupRepository(t.Context(), r.s, request, credentials)
			} else {
				request.RemoteIdentity = nil
				request.CredentialRef = backupTestCredHandoff(t, r.s, "credential-new", "backup-credential:gdrive:register-new", request.ID, credentials)
				replace := ""
				if mode == "reconnect" {
					replace = request.ID
				}
				_, err = prepareBackupRepositoryForRegistration(t.Context(), r.s, request, "register-new", replace, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "new" || mode == "interrupted" {
				want = 1
			}
			for _, name := range []string{"site", "site/cluster-1", "site/cluster-1/vms", "site/cluster-1/apps"} {
				if n := r.stored(name); n != want {
					t.Errorf("%s has %d folders, want %d", name, n, want)
				}
			}
		})
	}
}

func TestDriveWaitingForFoldersCanCancel(t *testing.T) {
	r := newDriveTest(t)
	b, err := r.backend.fresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	release, err := b.client.recent.lockFolder(t.Context(), r.root(), "site")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(10 * time.Millisecond)
		cancel()
	}()
	if _, err := b.makePointFolder(ctx, driveTestPoint, ""); !errors.Is(err, context.Canceled) || r.stored("site") != 0 {
		release()
		t.Fatalf("cancelled creation: %v", err)
	}
	release()
	b.client.recent.mu.Lock()
	leaked := len(b.client.recent.folders)
	b.client.recent.mu.Unlock()
	if leaked != 0 {
		t.Fatalf("%d folder locks remained after release", leaked)
	}
}

func TestDriveEnsureFoldersGuardsShortPath(t *testing.T) {
	r := newDriveTest(t)
	b, err := r.backend.fresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, segments := range [][]string{nil, {}, {"site"}, {"site", "cluster-1"}} {
		if _, err := b.ensureFolders(t.Context(), segments); !errors.Is(err, ErrBackupInvalid) {
			t.Errorf("ensureFolders(%q) = %v, want ErrBackupInvalid", segments, err)
		}
	}
	for _, point := range []string{"", "site", "site/cluster-1", "site//vms/workload-1/point-1"} {
		if err := r.backend.prepareSharedFolders(t.Context(), point); !errors.Is(err, ErrBackupInvalid) {
			t.Errorf("prepareSharedFolders(%q) = %v, want ErrBackupInvalid", point, err)
		}
	}
}

func TestDrivePrepareSharedFoldersCachesCoalescesAndInvalidates(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	requests := func() int {
		defer r.lock()()
		return len(r.fake.requests)
	}

	if err := r.backend.prepareSharedFolders(ctx, "site/cluster-1/vms/workload-1/point-1"); err != nil {
		t.Fatal(err)
	}
	if r.stored("site/cluster-1/vms") != 1 {
		t.Fatal("shared folders were not created")
	}
	afterFirst := requests()
	if afterFirst == 0 {
		t.Fatal("expected metadata RPCs on initial prepareSharedFolders")
	}
	// Repeated preflight for the same shared path avoids repeating Drive RPCs.
	if err := r.backend.prepareSharedFolders(ctx, "site/cluster-1/vms/workload-2/point-2"); err != nil {
		t.Fatal(err)
	}
	if got := requests(); got != afterFirst {
		t.Fatalf("cached prepareSharedFolders fired %d RPCs, want 0", got-afterFirst)
	}
	// A different shared path under the same root is verified separately.
	if err := r.backend.prepareSharedFolders(ctx, "site/cluster-1/apps/app-1/point-1"); err != nil {
		t.Fatal(err)
	}
	if r.stored("site/cluster-1/apps") != 1 || requests() <= afterFirst {
		t.Fatal("distinct shared path was not verified")
	}

	// TTL expiry triggers re-verification.
	r.fake.advance(driveSharedFolderTTL)
	beforeExpiry := requests()
	if err := r.backend.prepareSharedFolders(ctx, "site/cluster-1/vms/workload-3/point-3"); err != nil {
		t.Fatal(err)
	}
	if requests() <= beforeExpiry {
		t.Fatal("expired shared-folder cache entry was not re-verified")
	}

	// errDriveFolderGone invalidates cached shared folders for that root.
	unlock := r.lock()
	rootFile := r.fake.files[r.root()]
	rootFile.Trashed = true
	unlock()
	if _, err := r.backend.root().Root(ctx); !errors.Is(err, errDriveFolderGone) {
		t.Fatalf("trashed root: %v", err)
	}
	unlock = r.lock()
	rootFile.Trashed = false
	unlock()
	beforeGone := requests()
	if err := r.backend.prepareSharedFolders(ctx, "site/cluster-1/vms/workload-4/point-4"); err != nil {
		t.Fatal(err)
	}
	if requests() <= beforeGone {
		t.Fatal("errDriveFolderGone did not invalidate shared-folder cache")
	}

	// Credential retirement invalidates cached shared folders for that credential reference.
	forgetDriveClient(r.repo.CredentialRef)
	beforeForget := requests()
	if err := r.backend.prepareSharedFolders(ctx, "site/cluster-1/vms/workload-5/point-5"); err != nil {
		t.Fatal(err)
	}
	if requests() <= beforeForget {
		t.Fatal("credential retirement did not invalidate shared-folder cache")
	}

	// Concurrent preflight checks for the same shared path coalesce into one verification pass,
	// and cancelling one waiter does not fail the others.
	r.fake.advance(driveSharedFolderTTL)
	entered := make(chan struct{})
	release := make(chan struct{})
	r.fake.inject(&fakeDriveFault{on: "list", times: 1, before: func() {
		close(entered)
		<-release
	}})
	listsBefore := r.fake.count("list")
	var wg sync.WaitGroup
	errs := make([]error, 4)
	wg.Add(1)
	go func() {
		defer wg.Done()
		errs[0] = r.backend.prepareSharedFolders(ctx, "site/cluster-1/vms/workload-a/point-1")
	}()
	<-entered
	for i := 1; i < len(errs); i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = r.backend.prepareSharedFolders(ctx, fmt.Sprintf("site/cluster-1/vms/workload-%d/point-1", idx))
		}(i)
	}
	waitCtx, cancelWait := context.WithCancel(ctx)
	waitErr := make(chan error, 1)
	go func() {
		waitErr <- r.backend.prepareSharedFolders(waitCtx, "site/cluster-1/vms/workload-cancel/point-1")
	}()
	time.Sleep(10 * time.Millisecond)
	cancelWait()
	if err := <-waitErr; !errors.Is(err, context.Canceled) {
		close(release)
		t.Fatalf("cancelled waiter = %v, want context.Canceled", err)
	}
	close(release)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("concurrent preflight %d = %v", i, err)
		}
	}
	if lists := r.fake.count("list") - listsBefore; lists != 2 {
		t.Fatalf("coalesced concurrent preflight issued %d list RPCs, want 2", lists)
	}
}

func TestDriveConcurrentDisjointFolderCreationDoesNotBlock(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	unlock := r.lock()
	r.folder("site/cluster-1/vms")
	unlock()

	blocked := make(chan struct{})
	unblock := make(chan struct{})
	r.fake.inject(&fakeDriveFault{on: "create", times: 1, before: func() {
		close(blocked)
		<-unblock
	}})

	b1, err := r.backend.fresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := r.backend.fresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done1 := make(chan error, 1)
	go func() {
		_, err := b1.makePointFolder(ctx, "site/cluster-1/vms/workload-0/point-0", "")
		done1 <- err
	}()
	<-blocked

	// Disjoint workload folder creation must proceed without waiting on workload-0.
	if _, err := b2.makePointFolder(ctx, "site/cluster-1/vms/workload-1/point-1", ""); err != nil {
		close(unblock)
		t.Fatalf("disjoint workload folder creation failed while sibling was blocked: %v", err)
	}
	close(unblock)
	if err := <-done1; err != nil {
		t.Fatalf("blocked workload folder creation failed: %v", err)
	}
	for _, name := range []string{"site/cluster-1/vms/workload-0/point-0", "site/cluster-1/vms/workload-1/point-1"} {
		if n := r.stored(name); n != 1 {
			t.Errorf("%s has %d folders, want 1", name, n)
		}
	}
	b1.client.recent.mu.Lock()
	leaked := len(b1.client.recent.folders)
	b1.client.recent.mu.Unlock()
	if leaked != 0 {
		t.Fatalf("%d folder locks remained after completion", leaked)
	}
}

func TestDriveConcurrentFirstFolders(t *testing.T) {
	r := newDriveTest(t)
	r.fake.listDelay = driveListingDelay - time.Second
	// Both runs listed an empty repository before either started creating folders.
	var runs []gdriveBackupStorage
	for range 2 {
		b, err := r.backend.fresh(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		runs = append(runs, b)
	}
	var both sync.WaitGroup
	for i, b := range runs {
		both.Go(func() {
			if _, err := b.makePointFolder(t.Context(), fmt.Sprintf("site/cluster-1/vms/workload-%d/point", i), ""); err != nil {
				t.Error(err)
			}
		})
	}
	both.Wait()
	for _, name := range []string{"site", "site/cluster-1", "site/cluster-1/vms", "site/cluster-1/vms/workload-0/point", "site/cluster-1/vms/workload-1/point"} {
		if n := r.stored(name); n != 1 {
			t.Errorf("%s has %d folders", name, n)
		}
	}
}

func TestDriveMemberWaitsForSharedFolders(t *testing.T) {
	lab, _, _, r, work := memberUploadsToDrive(t, 1)
	shared := path.Dir(path.Dir(work.run.PointPath))
	if r.stored(shared) != 1 || r.stored(path.Dir(work.run.PointPath)) != 0 {
		t.Fatalf("the master did not prepare just the common folders for %s", work.run.PointPath)
	}
	unlock := r.lock()
	for _, f := range r.fake.files {
		if f.ID != r.root() && f.MimeType == driveFolderType {
			f.listAt = r.fake.now().Add(5 * time.Second)
			f.listed = nil
		}
	}
	unlock()
	member := r.otherHost()
	member.s = lab.host("member-1")
	b, err := member.fresh(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.makePointFolder(t.Context(), work.run.PointPath, ""); err != nil {
		t.Fatal(err)
	}
	if r.stored(shared) != 1 || r.stored(work.run.PointPath) != 1 {
		t.Fatal("the member did not reuse the master's folders")
	}
}

func TestDriveDuplicateFolders(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	r.mustPublish(t, "point-a")
	unlock := r.lock()
	first := r.at(testBackupFolder)[0].ID
	second := r.newFile(r.at(path.Dir(testBackupFolder))[0].ID, driveFile{Name: "app", MimeType: driveFolderType}, nil).ID
	manifest, _ := testSFTPPoint(t, "cluster-1", "point-b")
	r.commit(t, second, manifest)
	unlock()
	if ids := scannedPointIDs(t, r.backendCase()); !slices.Equal(ids, []string{"point-a", "point-b"}) {
		t.Fatalf("listed %v", ids)
	}
	if err := r.backend.CopyPoint(ctx, testBackupPointPath("cluster-1", "point-b"), t.TempDir(), manifest); err != nil {
		t.Fatal(err)
	}
	r.mustPublish(t, "point-c")
	unlock = r.lock()
	if folder := r.at(testBackupPointPath("cluster-1", "point-c"))[0]; folder.Parents[0] != first {
		t.Fatal("the new point is not in the oldest folder")
	}

	// One digest twice is one point. Two digests are a damaged one.
	r.commit(t, first, manifest)
	unlock()
	requireDrivePoint(t, r.backend, "point-b", true)
	unlock = r.lock()
	changed := manifest
	changed.SourceVMID = "vm-2"
	setTestCapturedSpec(&changed)
	r.commit(t, first, changed)
	unlock()
	scan, err := scanBackupRepository(ctx, r.s, r.backend, r.repo.ID)
	if err != nil || scan.Incomplete || len(scan.Points) != 3 {
		t.Fatalf("scan %+v %v", scan, err)
	}
	for _, point := range scan.Points {
		if want := map[bool]string{true: "damaged"}[point.ID == "point-b"]; point.Unrestorable != want {
			t.Fatalf("point %s is %q", point.ID, point.Unrestorable)
		}
	}
	if err := r.backend.CopyPoint(ctx, testBackupPointPath("cluster-1", "point-b"), t.TempDir(), manifest); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("restore of two different backups with one name: %v", err)
	}
	if err := r.backend.Delete(ctx, testBackupPointPath("cluster-1", "point-b")); err != nil {
		t.Fatal(err)
	}
	if n := r.stored(testBackupPointPath("cluster-1", "point-b")); n != 0 {
		t.Fatalf("%d folders are left", n)
	}
	if ids := scannedPointIDs(t, r.backendCase()); !slices.Equal(ids, []string{"point-a", "point-c"}) {
		t.Fatalf("listed %v", ids)
	}
}

// A point of one name can be this cluster's in one folder and another cluster's in the next.
func TestDriveDeleteStaysInScope(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	r.mustPublish(t, "point-1")
	r.mustPublish(t, "point-2")
	r.put(testBackupFolder+"/notes.txt", []byte("mine"))
	foreign, _ := testSFTPPoint(t, "cluster-2", "point-1")
	unlock := r.lock()
	copied := r.commit(t, r.at(testBackupFolder)[0].ID, foreign)
	unlock()
	if err := r.backend.Delete(ctx, driveTestPoint); !errors.Is(err, errBackupNotOwn) || r.stored(driveTestPoint) != 2 {
		t.Fatalf("delete with another cluster's backup of the same name: %v, %d left", err, r.stored(driveTestPoint))
	}
	unlock = r.lock()
	r.fake.remove(copied)
	unlock()
	r.fake.advance(driveListingDelay)
	if err := r.backend.Delete(ctx, driveTestPoint); err != nil {
		t.Fatal(err)
	}
	if r.stored(driveTestPoint) != 0 || r.stored(testBackupPointPath("cluster-1", "point-2")+"/disk.qcow2") != 1 || r.stored(testBackupFolder+"/notes.txt") != 1 {
		t.Fatal("the delete did not remove exactly one point")
	}
	// Nothing is published at an abort's folder, and it must keep refusing.
	if err := r.backend.Abort(ctx, driveTestPoint); err != nil {
		t.Fatal(err)
	}
	if err := r.backend.Delete(ctx, driveTestPoint); err != nil || r.stored(driveTestPoint+"/"+driveStateName) != 1 {
		t.Fatalf("delete of an aborted point: %v", err)
	}
}

func TestDriveFullStorageStopsBeforeDisks(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	for _, id := range []string{"point-0", "point-1"} {
		r.mustPublish(t, id)
	}
	manifest, files := testSFTPPoint(t, "cluster-1", "point-2")
	point := testBackupPointPath("cluster-1", "point-2")
	r.failDriveCommit(t, "point-2", manifest, files)
	received, started := r.fake.received, r.fake.count("start")
	r.fake.limit, r.fake.otherUsage = 1000, 5000
	if _, _, err := r.publish(t, r.backend, "point-3"); !errors.Is(err, errDriveStorageFull) {
		t.Fatalf("publish to a full account: %v", err)
	}
	if r.fake.received != received || r.fake.count("start") != started {
		t.Fatal("a backup that does not fit was sent")
	}
	requireDriveWritesWithoutUploads(t, r, point)
	if _, err := r.backend.Publish(ctx, point, manifest, files); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("publish of the aborted point: %v", err)
	}
}

// requireDriveWritesWithoutUploads settles unfinished, protects point-0 and deletes point-1.
func requireDriveWritesWithoutUploads(t *testing.T, r *driveTestRepository, unfinished string) {
	t.Helper()
	ctx, kept := t.Context(), testBackupPointPath("cluster-1", "point-0")
	if err := r.backend.Abort(ctx, unfinished); err != nil {
		t.Fatal(err)
	}
	if r.stored(unfinished+"/disk.qcow2") != 0 {
		t.Fatal("the abort left the disk")
	}
	if err := r.backend.Delete(ctx, driveTestPoint); err != nil {
		t.Fatal(err)
	}
	if err := r.backend.SetProtected(ctx, kept, true); err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(ctx, r.otherHost(), kept); err != nil || !protected {
		t.Fatalf("protected %t %v", protected, err)
	}
	if err := r.backend.SetProtected(ctx, kept, false); err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(ctx, r.otherHost(), kept); err != nil || protected {
		t.Fatalf("protected %t %v", protected, err)
	}
	if err := r.backend.Sweep(ctx, testBackupFolder); err != nil {
		t.Fatal(err)
	}
	if ids := scannedPointIDs(t, r.backendCase()); !slices.Equal(ids, []string{"point-0"}) {
		t.Fatalf("listed %v", ids)
	}
}

func TestDriveUploadLimitFailsTheRun(t *testing.T) {
	r := newDriveTest(t)
	for _, id := range []string{"point-0", "point-1"} {
		r.mustPublish(t, id)
	}
	received := r.fake.received
	r.fake.dailyLimit["account-1"] = true
	if _, _, err := r.publish(t, r.backend, "point-2"); !errors.Is(err, errDriveUploadLimit) || r.fake.received != received {
		t.Fatalf("publish over the daily limit: %v, %d bytes sent", err, r.fake.received-received)
	}
	starts := r.fake.count("start")
	if err := r.backend.Verify(t.Context()); !errors.Is(err, errDriveUploadLimit) {
		t.Fatalf("verify while the limit is remembered: %v", err)
	}
	if _, _, err := r.publish(t, r.backend, "point-3"); !errors.Is(err, errDriveUploadLimit) || r.fake.count("start") != starts {
		t.Fatalf("publish while the limit is remembered: %v", err)
	}
	requireDriveWritesWithoutUploads(t, r, testBackupPointPath("cluster-1", "point-2"))

	// A run that meets the limit fails with its text, and the next is refused before its VM is touched.
	driveUploadLimits.Clear()
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", r.s.State.HostID)
	stoppedBackupSource(t, r.s, vm)
	for i, wantStarts := range []int{1, 0} {
		starts = r.fake.count("start")
		cmd := protocol.Command{OperationID: fmt.Sprintf("over-the-limit-%d", i), Kind: protocol.BackupKindBackupNow,
			VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
		result, err := runTestBackup(t, t.Context(), r.s, cmd, time.Now().UTC())
		if err != nil || result.Status != "failed" || result.Error != errDriveUploadLimit.Error() {
			t.Fatalf("run %d: %+v %v", i, result, err)
		}
		if n := r.fake.count("start") - starts; n != wantStarts {
			t.Fatalf("run %d started %d uploads", i, n)
		}
	}
}

func TestDriveMissingChecksumIsHashed(t *testing.T) {
	r := newDriveTest(t)
	r.fake.noChecksum = true
	manifest, _ := r.mustPublish(t, "point-1")
	if r.fake.count("download") < 2 {
		t.Fatal("the stored files were not read back")
	}
	if err := r.backend.CopyPoint(t.Context(), driveTestPoint, t.TempDir(), manifest); err != nil {
		t.Fatal(err)
	}
	r.put(driveTestPoint+"/disk.qcow2", []byte("DISK"))
	if err := r.backend.CopyPoint(t.Context(), driveTestPoint, t.TempDir(), manifest); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("a damaged disk without a checksum: %v", err)
	}
	second, files := testSFTPPoint(t, "cluster-1", "point-2")
	r.failDriveCommit(t, "point-2", second, files)
	received := r.fake.received
	if _, err := r.backend.Publish(t.Context(), testBackupPointPath("cluster-1", "point-2"), second, files); err != nil || r.fake.received != received {
		t.Fatalf("retry: %v, %d bytes sent", err, r.fake.received-received)
	}
}

func TestDriveCorruptArtifactIsRefused(t *testing.T) {
	r := newDriveTest(t)
	manifest, files := r.mustPublish(t, "point-1")
	r.put(driveTestPoint+"/disk.qcow2", []byte("DISK"))
	if err := r.backend.CopyPoint(t.Context(), driveTestPoint, t.TempDir(), manifest); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("copy: %v", err)
	}

	if _, err := r.backend.Publish(t.Context(), driveTestPoint, manifest, files); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("retry of a publish whose disk changed since: %v", err)
	}

	// The local file is not what the manifest says.
	manifest, files = testSFTPPoint(t, "cluster-1", "point-2")
	if err := os.WriteFile(files["disk.qcow2"], []byte("DISK"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.backend.Publish(t.Context(), testBackupPointPath("cluster-1", "point-2"), manifest, files); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("publish of another disk: %v", err)
	}
	requireDrivePoint(t, r.backend, "point-2", false)

	// Google's copy changes while the publish waits.
	b := r.otherHost()
	onDriveSleep(&b, time.Second, func() { r.put(testBackupPointPath("cluster-1", "point-3")+"/disk.qcow2", []byte("DISK")) })
	if _, _, err := r.publish(t, b, "point-3"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("publish of a disk that changed in Drive: %v", err)
	}
	requireDrivePoint(t, r.backend, "point-3", false)
}

func TestDriveListingCost(t *testing.T) {
	r := newDriveTest(t)
	unlock := r.lock()
	parent := r.folder(testBackupFolder).ID
	manifest, _ := testSFTPPoint(t, "cluster-1", "point")
	for i := range 1000 {
		manifest.RecoveryPointID = fmt.Sprintf("point-%d", i)
		r.commit(t, parent, manifest)
	}
	unlock()
	for _, warm := range []bool{false, true} {
		before := len(r.fake.requests)
		if ids := scannedPointIDs(t, r.backendCase()); len(ids) != 1000 {
			t.Fatalf("%d points", len(ids))
		}
		if cost := len(r.fake.requests) - before; warm && cost > 20 {
			t.Fatalf("%d requests with the manifests in memory", cost)
		}
	}
}

// listings is how many pages of listings of the whole repository were read.
func (r *driveTestRepository) listings() (n int) {
	defer r.lock()()
	for _, request := range r.fake.requests {
		if request == "list "+driveOwnQuery(driveRepositoryProperty, r.root()) {
			n++
		}
	}
	return n
}

// Reading one backup costs the same few requests however many others there are.
func TestDriveOneBackupIsReadAlone(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	manifest, _ := r.mustPublish(t, "point-1")
	app, files := testAppVolumesPoint(t, r.repo.ID, "cluster-1")
	appPath := "site/cluster-1/apps/Radarr/" + app.RecoveryPointID
	if _, err := r.backend.Publish(ctx, appPath, app, files); err != nil {
		t.Fatal(err)
	}
	unlock := r.lock()
	base := driveTestPoint + "/" + strings.Repeat("a", 64)
	r.commit(t, r.folder(base).ID, manifest)
	unlock()
	r.fake.advance(driveListingDelay)
	b := r.otherHost()
	if err := b.Verify(ctx); err != nil { // it has its token now
		t.Fatal(err)
	}
	stat := func(name string) func() error {
		return func() error { _, _, err := b.StatPoint(ctx, name); return err }
	}
	folder := func(dir string, entries int) func() error {
		return func() error {
			page, err := queryBackupFiles(ctx, r.s, r.repo.ID, dir, "", "")
			if err == nil && len(page.Entries) != entries {
				err = fmt.Errorf("%d entries", len(page.Entries))
			}
			return err
		}
	}
	wrong := manifest
	wrong.SourceVMID = "vm-2"
	setTestCapturedSpec(&wrong)
	if err := b.CopyPoint(ctx, driveTestPoint, t.TempDir(), wrong); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("copied for another manifest: %v", err)
	}
	reads := map[string]func() error{
		"point":            stat(driveTestPoint),
		"merged base":      stat(base + "/point-1"),
		"application":      stat(appPath),
		"copy":             func() error { return b.CopyPoint(ctx, driveTestPoint, t.TempDir(), manifest) },
		"copy application": func() error { return b.CopyPoint(ctx, appPath, t.TempDir(), app) },
		"explorer folder":  folder(driveTestPoint, 4),
		"explorer vms":     folder("site/cluster-1/vms", 1),
		"explorer apps":    folder("site/cluster-1/apps", 1),
		"explorer file": func() error {
			page, err := queryBackupFiles(ctx, r.s, r.repo.ID, driveTestPoint+"/manifest.json", "", "1")
			if err == nil && (page.Content == nil || !strings.Contains(*page.Content, "point-1")) {
				err = errors.New("no content")
			}
			return err
		},
	}
	cost := func(name string) int {
		t.Helper()
		driveContents.forget(r.repo.CredentialRef)
		before, listings := len(r.fake.requests), r.listings()
		if err := reads[name](); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n := r.listings() - listings; n != 0 {
			t.Errorf("%s listed the whole repository %d times", name, n)
		}
		return len(r.fake.requests) - before
	}
	alone := map[string]int{}
	for name := range reads {
		if alone[name] = cost(name); alone[name] > 16 {
			t.Errorf("%s: %d requests", name, alone[name])
		}
	}
	unlock = r.lock()
	parent := r.folder(testBackupFolder).ID
	for i := range 1000 {
		manifest.RecoveryPointID = fmt.Sprintf("other-%d", i)
		r.commit(t, parent, manifest)
	}
	manifest.RecoveryPointID = "point-1"
	unlock()
	for name := range reads {
		if n := cost(name); n != alone[name] {
			t.Errorf("%s: %d requests with 1,000 other backups, %d without", name, n, alone[name])
		}
	}
	entries, err := b.List(ctx, testBackupFolder)
	if err != nil || len(entries) != 1001 {
		t.Fatalf("the folder of 1,001 backups lists %d: %v", len(entries), err)
	}
}

// What this host just did is right in such a read too, and what is not found is looked for in a full listing.
func TestDriveOneBackupIsReadAsItIs(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	r.fake.listDelay = driveListingDelay - time.Second
	r.mustPublish(t, "point-1")
	unlock := r.lock()
	// Another backup of the same name, for another VM.
	foreign, _ := testSFTPPoint(t, "cluster-2", "point-1")
	r.commit(t, r.folder("site/cluster-2/vms/app").ID, foreign)
	unlock()
	before := r.listings()
	manifest, _, err := r.backend.StatPoint(ctx, driveTestPoint)
	if err != nil || manifest.ClusterID != "cluster-1" || r.listings() != before {
		t.Fatalf("a new point of this host: %+v %v, %d listings", manifest, err, r.listings()-before)
	}
	marker := driveTestPoint + "/" + protocol.BackupProtectMarkerName
	if _, err := r.backend.Read(ctx, marker, 1024); !errors.Is(err, os.ErrNotExist) || r.listings() == before {
		t.Fatalf("a missing marker: %v, %d listings", err, r.listings()-before)
	}
	if err := r.backend.SetProtected(ctx, driveTestPoint, true); err != nil {
		t.Fatal(err)
	}
	before = r.listings()
	if _, err := r.backend.Read(ctx, marker, 1024); err != nil || r.listings() != before {
		t.Fatalf("a new marker of this host: %v, %d listings", err, r.listings()-before)
	}
	if err := r.backend.SetProtected(ctx, driveTestPoint, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.backend.Read(ctx, marker, 1024); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a marker this host just removed: %v", err)
	}
	if entries, err := r.backend.List(ctx, path.Dir(testBackupFolder)); err != nil || len(entries) != 1 {
		t.Fatalf("listed the folders of VMs: %+v %v", entries, err)
	}
	if err := r.backend.Delete(ctx, driveTestPoint); err != nil {
		t.Fatal(err)
	}
	requireDrivePoint(t, r.backend, "point-1", false)
	if entries, err := r.backend.List(ctx, testBackupFolder); err != nil || len(entries) != 0 {
		t.Fatalf("listed after the delete: %+v %v", entries, err)
	}
	if entries, err := r.backend.List(ctx, path.Dir(testBackupFolder)); err != nil || len(entries) != 1 {
		t.Fatalf("listed the empty folder of a VM: %+v %v", entries, err)
	}
	r.fake.advance(driveListingDelay) // the other cluster's backup is listed now
	if scan, err := scanBackupRepository(ctx, r.s, r.backend, r.repo.ID); err != nil || scan.Incomplete || len(scan.Points) != 1 {
		t.Fatalf("scan with the empty folder of a VM: %+v %v", scan, err)
	}
}

// A point copied back by hand has no state file. A merged base beside it, in a folder of the same name that
// was never published, is not its base.
func TestDriveMergedBaseIsInThePublishedPoint(t *testing.T) {
	r := newDriveTest(t)
	manifest, _ := testSFTPPoint(t, "cluster-1", "point-1")
	unlock := r.lock()
	parent := r.folder(testBackupFolder).ID
	copied := r.commit(t, parent, manifest)
	delete(r.fake.files, copied.Properties[driveStateProperty])
	delete(copied.Properties, driveStateProperty)
	unpublished := r.newFile(parent, driveFile{Name: "point-1", MimeType: driveFolderType}, nil)
	digest := strings.Repeat("a", 64)
	r.commit(t, r.newFile(unpublished.ID, driveFile{Name: digest, MimeType: driveFolderType}, nil).ID, manifest)
	unlock()
	r.fake.advance(2 * time.Hour)
	requireDrivePoint(t, r.backend, "point-1", true)
	if _, _, err := r.backend.StatPoint(t.Context(), driveTestPoint+"/"+digest+"/point-1"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a base outside the published backup: %v", err)
	}
}

// A chain is walked in one listing, and staging it for a restore takes no more than that.
func TestDriveRestoreOfALongChain(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	r := newDriveTest(t)
	ctx := t.Context()
	var leaf protocol.BackupManifest
	var parent *protocol.BackupManifest
	digest := ""
	for i := range 30 {
		leaf, digest = publishTestCBTPoint(t, r.s, r.backend, r.repo, fmt.Sprintf("chain-%d", i), parent, digest, 1)
		parent = ptr(leaf)
	}
	b, leafPath := r.otherHost(), testCBTFolder+"/chain-29"
	listings := func(do func() error) int {
		t.Helper()
		before := r.listings()
		if err := do(); err != nil {
			t.Fatal(err)
		}
		return r.listings() - before
	}
	resolve := func(backend backupRepositoryStorage) func() error {
		return func() error {
			chain, err := resolveBackupCBT(ctx, backend, leafPath, leaf)
			if err == nil && len(chain) != 30 {
				err = fmt.Errorf("a chain of %d", len(chain))
			}
			return err
		}
	}
	if n := listings(resolve(b)); n != 1 {
		t.Errorf("resolving the chain took %d listings", n)
	}
	session, done, err := b.session(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if n := listings(resolve(session)); n != 0 {
		t.Errorf("resolving the chain on a session took %d more listings", n)
	}
	staging := t.TempDir()
	if n := listings(func() error { _, err := stageRestorePoint(ctx, b, leafPath, staging, leaf); return err }); n != 1 {
		t.Errorf("staging the chain took %d listings", n)
	}
	if entries, err := os.ReadDir(staging); err != nil || len(entries) != 30 {
		t.Fatalf("staged %d backups: %v", len(entries), err)
	}
}

// Another host merges the start of the chain, for a deletion by hand, while it is being copied for a restore.
func TestDriveRestoreAcrossAMerge(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	r := newDriveTest(t)
	ctx := t.Context()
	root, digest := publishCBTPointForPolicy(t, r.s, r.backend, r.repo, "root", nil, "", 1, "")
	child, digest := publishCBTPointForPolicy(t, r.s, r.backend, r.repo, "child", &root, digest, 1, "")
	leaf, _ := publishCBTPointForPolicy(t, r.s, r.backend, r.repo, "leaf", &child, digest, 1, "")
	r.fake.advance(2 * time.Hour)
	other := r.otherHost()
	if _, err := resolveBackupCBT(ctx, r.backend, testCBTFolder+"/leaf", leaf); err != nil { // the manifests are in memory now
		t.Fatal(err)
	}
	merged := false
	r.fake.inject(&fakeDriveFault{on: "download", times: 1, before: func() {
		merged = true
		listing, err := r.s.listBackupRepository(ctx, other, r.repo.ID)
		if err == nil {
			err = deleteRootByHand(ctx, r.s, other, listing)
		}
		if err != nil {
			t.Error(err)
		}
		r.fake.advance(r.fake.childDelay) // what was in the deleted folder is gone too
	}})
	staging := t.TempDir()
	if _, err := stageRestorePoint(ctx, r.backend, testCBTFolder+"/leaf", staging, leaf); err != nil || !merged {
		t.Fatalf("restore during a merge, merged %t: %v", merged, err)
	}
	if entries, err := os.ReadDir(staging); err != nil || len(entries) != 2 {
		t.Fatalf("staged %d backups: %v", len(entries), err)
	}
}

func TestDriveOrphansAreSizedFromTheListing(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-1")
	r.mustPublish(t, "point-2")
	if err := saveClusterVMs(r.s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.refreshBackupListing(t.Context(), r.repo.ID); err != nil {
		t.Fatal(err)
	}
	before := len(r.fake.requests)
	for unknown := range 2 {
		query, err := queryBackupOrphans(t.Context(), r.s, r.repo.ID)
		if err != nil || len(query.Groups) != 1 || query.Groups[0].SizeBytes != int64(2-unknown)*int64(len("disk")) || query.Groups[0].SizeUnknownPoints != unknown {
			t.Fatalf("orphans %+v %v", query, err)
		}
		listing, _ := r.s.backupListing(r.repo.ID)
		listing.Points[0].SizeBytes = 0
		if err := writeBackupListing(r.s, listing); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(r.fake.requests) - before; n != 0 {
		t.Fatalf("%d requests", n)
	}
}

// waited is what do slept for on this host's clock.
func (r *driveTestRepository) waited(do func()) (d time.Duration) {
	before := len(r.fake.waits)
	do()
	for _, wait := range r.fake.waits[before:] {
		d += wait
	}
	return d
}

// A file whose folder is not listed, or a new backup that lacks a file, can be Google being slow. After one
// wait it is not, and the next listing does not wait for it again.
func TestDriveWaitsOnceForTheSameTrouble(t *testing.T) {
	scan := func(t *testing.T, r *driveTestRepository, b gdriveBackupStorage) time.Duration {
		t.Helper()
		return r.waited(func() {
			if _, err := scanBackupRepository(t.Context(), r.s, b, r.repo.ID); err != nil {
				t.Fatal(err)
			}
		})
	}
	trouble := map[string]func(r *driveTestRepository, id string){
		"moved file": func(r *driveTestRepository, id string) {
			defer r.lock()()
			f := r.at(testBackupPointPath("cluster-1", id) + "/disk.qcow2")[0]
			r.fake.change(f, func() { f.Parents = []string{fakeDriveMyRoot + "account-1"} })
		},
		"damaged": func(r *driveTestRepository, id string) {
			r.remove(testBackupPointPath("cluster-1", id) + "/disk.qcow2")
		},
	}
	for name, cause := range trouble {
		t.Run(name, func(t *testing.T) {
			r := newDriveTest(t)
			r.mustPublish(t, "point-1")
			r.mustPublish(t, "point-2")
			b := r.otherHost()
			for _, id := range []string{"point-1", "point-2"} {
				cause(r, id)
				if d := scan(t, r, b); d < driveListingDelay-time.Second {
					t.Fatalf("%s: waited %v", id, d)
				}
				for range 2 {
					if d := scan(t, r, b); d != 0 {
						t.Fatalf("%s: waited %v again", id, d)
					}
				}
			}
			if name == "moved file" {
				// Moved again, into a folder that can be new.
				unlock := r.lock()
				for _, f := range r.fake.files {
					if f.Name == "disk.qcow2" && f.Parents[0] == fakeDriveMyRoot+"account-1" {
						f.Parents = []string{"a-new-folder"}
					}
				}
				unlock()
				if d := scan(t, r, b); d == 0 {
					t.Fatal("did not wait for another folder")
				}
			}
			// A commit and an abort wait as before.
			if d := r.waited(func() { r.mustPublish(t, "point-3") }); d < driveListingDelay-time.Second {
				t.Fatalf("a publish waited %v", d)
			}
			if d := r.waited(func() {
				if err := b.Abort(t.Context(), testBackupPointPath("cluster-1", "point-4")); err != nil {
					t.Fatal(err)
				}
			}); d < driveListingDelay-time.Second {
				t.Fatalf("an abort waited %v", d)
			}
		})
	}

	// Google surely lists what is older than an hour.
	r := newDriveTest(t)
	r.mustPublish(t, "point-1")
	r.remove(driveTestPoint + "/disk.qcow2")
	r.fake.advance(driveSettled)
	if d := scan(t, r, r.otherHost()); d != 0 {
		t.Fatalf("waited %v for an old backup", d)
	}
}

// Before a delete, every look at a new backup without a manifest waits.
func TestDriveDeleteWaitsForAnUnlistedDependent(t *testing.T) {
	r := newDriveTest(t)
	ctx := t.Context()
	base, files := driveCBTPoint(t, "point-0", "")
	digest, err := r.backend.Publish(ctx, testBackupPointPath("cluster-1", "point-0"), base, files)
	if err != nil {
		t.Fatal(err)
	}
	child, files := driveCBTPoint(t, "point-1", "point-0")
	if _, err := r.backend.Publish(ctx, driveTestPoint, child, files); err != nil {
		t.Fatal(err)
	}
	hide := func(d time.Duration) {
		defer r.lock()()
		f := r.at(driveTestPoint + "/manifest.json")[0]
		f.listed, f.listAt = nil, r.fake.now().Add(d)
	}
	parent := backupPointFromManifest(base, r.repo.ID, testBackupPointPath("cluster-1", "point-0"), digest)
	hide(driveListingDelay - time.Second)
	b := r.otherHost()
	if err := checkBackupPointDependents(ctx, b, parent, nil); !errors.Is(err, errBackupHasDependent) {
		t.Fatalf("the base may be deleted: %v", err)
	}
	hide(2*driveListingDelay - time.Second)
	if err := deleteListedPoint(ctx, r.s, b, parent, false); !errors.As(err, new(backupPointDamaged)) {
		t.Fatalf("delete with a committed but unreadable child: %v", err)
	}
	requireDrivePoint(t, b, "point-0", true)
	hide(2*driveListingDelay - time.Second)
	if _, _, err := b.StatPoint(ctx, driveTestPoint); !errors.As(err, new(backupPointDamaged)) {
		t.Fatalf("stat with a missing committed manifest: %v", err)
	}
	hide(2*driveListingDelay - time.Second)
	if d := r.waited(func() {
		if _, err := b.Read(ctx, driveTestPoint+"/manifest.json", protocol.BackupManifestMaxBytes); !errors.As(err, new(backupPointDamaged)) {
			t.Fatalf("read: %v", err)
		}
	}); d > driveListingDelay {
		t.Fatalf("one read waited %v", d)
	}
	hide(2*driveListingDelay - time.Second)
	if _, err := scanBackupRepository(ctx, r.s, b, r.repo.ID); err != nil { // has waited for this backup
		t.Fatal(err)
	}
	if err := checkBackupPointDependents(ctx, b, parent, nil); !errors.Is(err, errBackupHasDependent) {
		t.Fatalf("the base may be deleted after a scan: %v", err)
	}
}

// Two tries of one publish share a folder. The slower one must not clear what the faster one committed.
func TestDriveSlowerPublishKeepsTheFastersFiles(t *testing.T) {
	r := newDriveTest(t)
	manifest, files := testSFTPPoint(t, "cluster-1", "point-1")
	r.failDriveCommit(t, "point-1", manifest, files)
	r.fake.advance(driveListingDelay)
	slow, fast := r.otherHost(), r.otherHost()
	onDriveSleep(&slow, time.Second, func() {
		if _, err := fast.Publish(t.Context(), driveTestPoint, manifest, files); err != nil {
			t.Error(err)
		}
	})
	if _, err := slow.Publish(t.Context(), driveTestPoint, manifest, files); err != nil {
		t.Fatal(err)
	}
	if r.stored(driveTestPoint) != 1 || r.stored(driveTestPoint+"/disk.qcow2") != 1 {
		t.Fatal("the committed backup lost its disk")
	}
	requireDrivePoint(t, r.otherHost(), "point-1", true)
}

// Repositories on one account can be signed in separately. What one of them did, all of this host know.
func TestDriveSignInsShareTheirChanges(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-1")
	r.fake.advance(time.Hour)
	r.fake.listDelay = 6 * time.Second
	if err := r.backend.SetProtected(t.Context(), driveTestPoint, true); err != nil {
		t.Fatal(err)
	}
	r.fake.mu.Lock()
	r.fake.refresh["another-refresh-token"] = "account-1"
	r.fake.mu.Unlock()
	credential := r.backend.client.credential
	credential.RefreshToken = "another-refresh-token"
	b := r.backend
	b.client = driveClientFor("account-1", credential)
	if protected, err := backupPointProtected(t.Context(), b, driveTestPoint); err != nil || !protected {
		t.Fatalf("protected: %t %v", protected, err)
	}
}

// The listing of a folder that went to the trash meanwhile must not be believed.
func TestDriveFolderInTheTrashStopsARead(t *testing.T) {
	for name, read := range map[string]func(b gdriveBackupStorage) error{
		"all": func(b gdriveBackupStorage) error { _, _, err := b.session(t.Context()); return err },
		"one": func(b gdriveBackupStorage) error { _, _, err := b.StatPoint(t.Context(), driveTestPoint); return err },
	} {
		t.Run(name, func(t *testing.T) {
			r := newDriveTest(t)
			r.mustPublish(t, "point-1")
			r.fake.inject(&fakeDriveFault{on: "list", times: 1, before: func() {
				defer r.lock()()
				r.fake.files[r.root()].Trashed = true
			}})
			if err := read(r.otherHost()); !errors.Is(err, errDriveFolderGone) {
				t.Fatalf("read: %v", err)
			}
		})
	}
}

// Of several manifests in a folder, the committed one counts.
func TestDriveManifestIsTheCommittedOne(t *testing.T) {
	r := newDriveTest(t)
	manifest, files := testSFTPPoint(t, "cluster-1", "point-1")
	r.fake.inject(&fakeDriveFault{on: "rename", status: http.StatusBadRequest, body: badDriveRequest()})
	digest, err := r.backend.Publish(t.Context(), driveTestPoint, manifest, files)
	if err != nil {
		t.Fatal(err)
	}
	r.put(driveTestPoint+"/manifest.json", []byte("{}"))
	if _, got, err := r.otherHost().StatPoint(t.Context(), driveTestPoint); err != nil || got != digest {
		t.Fatalf("read %s: %v", got, err)
	}
}

func TestDriveSweepLeavesOtherClustersAlone(t *testing.T) {
	r := newDriveTest(t)
	const foreignFolder = "site/cluster-2/vms/app"
	foreign, _ := testSFTPPoint(t, "cluster-2", "point-1")
	unlock := r.lock()
	r.folder(foreignFolder + "/" + backupDeletingPrefix + "point-9")
	// Copied into this cluster's folder, with its first name still.
	r.commit(t, r.folder(testBackupFolder).ID, foreign)
	r.at(driveTestPoint + "/manifest.json")[0].Name = drivePendingManifest
	unlock()
	for _, dir := range []string{foreignFolder, testBackupFolder} {
		if err := r.backend.Sweep(t.Context(), dir); err != nil {
			t.Fatal(err)
		}
	}
	if r.stored(foreignFolder+"/"+backupDeletingPrefix+"point-9") != 1 {
		t.Fatal("the sweep removed another cluster's folder that names no owner")
	}
	if r.stored(driveTestPoint+"/"+drivePendingManifest) != 1 {
		t.Fatal("the sweep renamed another cluster's manifest")
	}
}

func TestDriveRestoreResumesDownload(t *testing.T) {
	r := newDriveTest(t)
	content := driveTestContent(driveMiB)
	manifest := testS3Manifest(content)
	disk := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(disk, content, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.backend.Publish(t.Context(), driveTestPoint, manifest, map[string]string{"disk.qcow2": disk}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.backend.StatPoint(t.Context(), driveTestPoint); err != nil { // the manifest is in memory now
		t.Fatal(err)
	}
	downloads := r.fake.count("download")
	r.fake.inject(&fakeDriveFault{on: "download", times: 1, drop: true, dropAfter: driveMiB * 6 / 10})
	dir := t.TempDir()
	if err := r.backend.CopyPoint(t.Context(), driveTestPoint, dir, manifest); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "disk.qcow2")); err != nil || !bytes.Equal(got, content) {
		t.Fatalf("restored %d bytes: %v", len(got), err)
	}
	if n := r.fake.count("download") - downloads; n != 2 {
		t.Fatalf("%d downloads", n)
	}
	r.put(driveTestPoint+"/disk.qcow2", append(slices.Clone(content[1:]), 0))
	r.fake.inject(&fakeDriveFault{on: "download", times: 1, drop: true, dropAfter: 10})
	if err := r.backend.CopyPoint(t.Context(), driveTestPoint, t.TempDir(), manifest); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("restore of another content: %v", err)
	}
}

func requireNoDriveCommit(t *testing.T, r *driveTestRepository) {
	t.Helper()
	defer r.lock()()
	for _, f := range r.fake.files {
		if f.Properties[driveOutcomeProperty] == driveCommitted {
			t.Fatal("the point was committed")
		}
	}
}

// A folder or manifest goes to the trash while the publish waits, or right before it commits.
func TestDriveFolderInTheTrashStopsThePublish(t *testing.T) {
	trash := func(r *driveTestRepository, name string) func() {
		return func() {
			defer r.lock()()
			folder := r.fake.files[r.root()]
			if name != "" {
				folder = r.at(name)[0]
			}
			r.fake.change(folder, func() { folder.Trashed = true })
		}
	}
	const pending = driveTestPoint + "/" + drivePendingManifest
	for name, want := range map[string]error{"": errDriveFolderGone, testBackupFolder: ErrBackupConflict, driveTestPoint: ErrBackupConflict, pending: ErrBackupConflict} {
		t.Run("waiting/"+name, func(t *testing.T) {
			r := newDriveTest(t)
			b := r.otherHost()
			onDriveSleep(&b, time.Second, trash(r, name))
			if _, _, err := r.publish(t, b, "point-1"); !errors.Is(err, want) {
				t.Fatalf("published: %v", err)
			}
			requireNoDriveCommit(t, r)
			if name == pending && r.stored(driveTestPoint+"/disk.qcow2") != 0 {
				t.Fatal("lost manifest left the disk behind")
			}
		})
	}
	t.Run("committing", func(t *testing.T) {
		r := newDriveTest(t)
		// The root is read twice around each of the two listings, then once more for the commit.
		listed := 0
		r.fake.inject(&fakeDriveFault{on: "get", before: func() {
			if r.fake.count("list") >= 2 {
				if listed++; listed == 2 {
					trash(r, "")()
				}
			}
		}})
		if _, _, err := r.publish(t, r.backend, "point-1"); !errors.Is(err, errDriveFolderGone) {
			t.Fatalf("published: %v", err)
		}
		requireNoDriveCommit(t, r)
	})
}

// A decision that was removed again proves nothing about who won.
func TestDriveRemovedDecisionIsAConflict(t *testing.T) {
	for name, remove := range map[string]func(*fakeDrive, *fakeDriveFile){
		"trash":   func(_ *fakeDrive, f *fakeDriveFile) { f.Trashed = true },
		"deleted": func(fake *fakeDrive, f *fakeDriveFile) { fake.remove(f) },
	} {
		for _, step := range []string{"publish", "abort"} {
			t.Run(name+"/"+step, func(t *testing.T) {
				r := newDriveTest(t)
				r.mustPublish(t, "point-0")
				manifest, files := testSFTPPoint(t, "cluster-1", "point-1")
				r.failDriveCommit(t, "point-1", manifest, files)
				unlock := r.lock()
				folder := r.at(driveTestPoint)[0]
				remove(r.fake, r.newFile(folder.ID, driveFile{ID: folder.Properties[driveStateProperty], Name: driveStateName,
					Properties: map[string]string{driveOutcomeProperty: driveCommitted}}, nil))
				unlock()
				r.fake.advance(driveListingDelay)
				var err error
				if step == "publish" {
					_, err = r.backend.Publish(t.Context(), driveTestPoint, manifest, files)
				} else {
					err = r.backend.Abort(t.Context(), driveTestPoint)
				}
				if !errors.Is(err, ErrBackupConflict) || errors.Is(err, os.ErrNotExist) {
					t.Fatalf("got %v", err)
				}
				requireDrivePoint(t, r.backend, "point-1", false)
				if r.stored(driveTestPoint+"/disk.qcow2") != 1 {
					t.Fatal("files were removed without a decision")
				}
			})
		}
	}
}

// Another host commits as soon as its slow uploads end. Until Google lists the last of them, or the
// folder the point is in, the point is new, not damaged and not missing.
func TestDriveNewPointIsNeverDamaged(t *testing.T) {
	reads := map[string]func(*driveTestRepository) error{
		"scan": func(r *driveTestRepository) error {
			scan, err := scanBackupRepository(t.Context(), r.s, r.otherHost(), r.repo.ID)
			if err == nil && (scan.Incomplete || len(scan.Points) != 1 || scan.Points[0].Unrestorable != "") {
				err = fmt.Errorf("scan %+v", scan)
			}
			return err
		},
		"stat": func(r *driveTestRepository) error {
			_, _, err := r.otherHost().StatPoint(t.Context(), driveTestPoint)
			return err
		},
	}
	hide := func(t *testing.T, hidden string, read func(*driveTestRepository) error) {
		r := newDriveTest(t)
		// The disk takes longer than the wait, so the commit follows at once.
		r.fake.inject(&fakeDriveFault{on: "chunk", skip: 1, times: 1, before: func() { r.fake.advance(time.Minute) }})
		r.mustPublish(t, "point-1")
		unlock := r.lock()
		name := driveTestPoint + hidden
		if hidden == "" {
			name = testBackupFolder
		}
		file := r.at(name)[0]
		file.listed, file.listAt = nil, r.fake.now().Add(driveListingDelay-time.Second)
		unlock()
		if err := read(r); err != nil {
			t.Fatal(err)
		}
	}
	for _, hidden := range []string{"/disk.qcow2", "/" + driveStateName, ""} {
		for name, read := range reads {
			t.Run(name+"/hidden"+hidden, func(t *testing.T) { hide(t, hidden, read) })
		}
	}
	t.Run("damaged", func(t *testing.T) {
		r := newDriveTest(t)
		r.mustPublish(t, "point-1")
		r.remove(driveTestPoint + "/disk.qcow2")
		scan, err := scanBackupRepository(t.Context(), r.s, r.otherHost(), r.repo.ID)
		if err != nil || len(scan.Points) != 1 || scan.Points[0].Unrestorable != "damaged" {
			t.Fatalf("scan %+v %v", scan, err)
		}
	})
}

// Sign-in and network trouble is never a missing or a conflicting backup.
func TestDriveTroubleIsNotAnAnswerAboutABackup(t *testing.T) {
	r := newDriveTest(t)
	manifest, files := r.mustPublish(t, "point-1")
	clear(r.fake.refresh)
	r.fake.advance(2 * time.Hour)
	b, ctx := r.backend, t.Context()
	_, _, statErr := b.StatPoint(ctx, driveTestPoint)
	_, readErr := b.Read(ctx, driveTestPoint+"/manifest.json", protocol.BackupManifestMaxBytes)
	_, listErr := b.List(ctx, testBackupFolder)
	_, publishErr := b.Publish(ctx, driveTestPoint, manifest, files)
	for name, err := range map[string]error{"stat": statErr, "read": readErr, "list": listErr, "publish": publishErr,
		"abort": b.Abort(ctx, driveTestPoint), "delete": b.Delete(ctx, driveTestPoint), "sweep": b.Sweep(ctx, testBackupFolder),
		"protect": b.SetProtected(ctx, driveTestPoint, true), "verify": b.Verify(ctx)} {
		if !errors.Is(err, errDriveSignIn) || errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrBackupConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// When Google does not answer, a read gives up once.
func TestDriveUnreachableIsNotTriedAsAFullListing(t *testing.T) {
	r := newDriveTest(t)
	r.mustPublish(t, "point-1")
	r.fake.inject(&fakeDriveFault{on: "list", drop: true})
	if d := r.waited(func() {
		if _, _, err := r.backend.StatPoint(t.Context(), driveTestPoint); !errors.Is(err, errDriveUnreachable) {
			t.Fatalf("read: %v", err)
		}
	}); d > driveRetryLimit {
		t.Fatalf("waited %v", d)
	}
}

func TestDriveBackendRefusesAnotherIdentity(t *testing.T) {
	r := newDriveTest(t)
	credential, err := ResolveBackupCredential(r.s, r.repo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newGDriveBackupStorageWithCredential(r.s, r.repo, credential); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*protocol.BackupRepository, *protocol.StorageCredentials){
		"account": func(_ *protocol.BackupRepository, c *protocol.StorageCredentials) { c.Username = "account-2" },
		"folder": func(repo *protocol.BackupRepository, _ *protocol.StorageCredentials) {
			repo.GDriveSource.FolderID = "other"
		},
		"no identity": func(repo *protocol.BackupRepository, _ *protocol.StorageCredentials) { repo.RemoteIdentity = nil },
		"not JSON":    func(_ *protocol.BackupRepository, c *protocol.StorageCredentials) { c.Secret = "private-text" },
		"another type": func(_ *protocol.BackupRepository, c *protocol.StorageCredentials) {
			c.Secret = strings.Replace(c.Secret, "authorized_user", "private-text", 1)
		},
		"no token": func(_ *protocol.BackupRepository, c *protocol.StorageCredentials) {
			c.Secret = `{"type":"authorized_user","client_id":"private-text","client_secret":"private-text"}`
		},
	} {
		repo, changed := r.repo, credential
		source := *repo.GDriveSource
		repo.GDriveSource = &source
		edit(&repo, &changed)
		if _, err := newGDriveBackupStorageWithCredential(r.s, repo, changed); err == nil || strings.Contains(err.Error(), "private-text") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDriveProbeLeavesNothing(t *testing.T) {
	r := newDriveTest(t)
	if err := r.backend.Probe(t.Context()); err != nil {
		t.Fatal(err)
	}
	entries, err := r.backend.List(t.Context(), "")
	if err != nil || len(entries) != 0 || r.fake.count("start") != 1 {
		t.Fatalf("left %+v %v", entries, err)
	}
	r.fake.limit, r.fake.otherUsage = 1, 1
	if err := r.backend.Probe(t.Context()); !errors.Is(err, errDriveStorageFull) {
		t.Fatalf("probe of a full account: %v", err)
	}
}

func TestDriveGoogleDocumentsAreOther(t *testing.T) {
	r := newDriveTest(t)
	unlock := r.lock()
	r.newFile(r.root(), driveFile{Name: "link", MimeType: "application/vnd.google-apps.shortcut"}, nil)
	unlock()
	entries, err := r.backend.List(t.Context(), "")
	if err != nil || len(entries) != 1 || entries[0].Type != protocol.BackupFileOther {
		t.Fatalf("listed %+v %v", entries, err)
	}
	if _, err := r.backend.Read(t.Context(), "link", 100); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("read: %v", err)
	}
}
