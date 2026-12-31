// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// bundledMediaFixture stages a miniature virtio-win ISO where the installer places the real one,
// payload/<sha256>/virtio-win.iso, and a temporary default storage tree.
func bundledMediaFixture(t *testing.T) (storage string) {
	t.Helper()
	root := t.TempDir()
	storage = filepath.Join(root, "images")
	if err := os.MkdirAll(storage, 0755); err != nil {
		t.Fatal(err)
	}
	mini := testISOBytes(40000)
	sum := sha256.Sum256(mini)
	digest := hex.EncodeToString(sum[:])
	payload := filepath.Join(root, "payload")
	if err := os.MkdirAll(filepath.Join(payload, digest), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(payload, digest, "virtio-win.iso"), mini, 0444); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &PayloadDir, payload)
	setForTest(t, &BundledVirtIOWinSize, int64(len(mini)))
	setForTest(t, &BundledVirtIOWinSHA256, digest)
	return storage
}

func storageRegisterJournal(op, id, path string) managedJournal {
	return managedJournal{
		Command: protocol.Command{OperationID: op, Kind: "storage-register", Storage: &protocol.StorageRegistration{
			ID: id, ClusterID: "cluster-1", HostID: "host-1", Name: DefaultStorageName, Path: path,
		}},
		Result: protocol.Result{OperationID: op, Status: "succeeded"},
		Stage:  "verified",
	}
}

func TestSeedBundledMediaPublishesOnce(t *testing.T) {
	ctx := context.Background()
	storage := bundledMediaFixture(t)
	e := startEngine(t)
	storageID := "storage-1"
	if err := e.save(storageRegisterJournal("storage-op", storageID, storage)); err != nil {
		t.Fatal(err)
	}
	if err := e.seedBundledMedia(ctx, "cluster-1", "host-1", storage); err != nil {
		t.Fatal(err)
	}
	media, err := e.AppliedMedia(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(media) != 1 || media[0].Name != BundledVirtIOWinName || media[0].StorageID != storageID || media[0].File != protocol.NexShareISODir+"/"+BundledVirtIOWinName {
		t.Fatalf("seeded media = %+v", media)
	}
	dest := filepath.Join(storage, protocol.NexShareISODir, BundledVirtIOWinName)
	if err := verifyISOFile(ctx, storage, dest); err != nil {
		t.Fatal(err)
	}
	// Deleting the ISO later must not cause a second seed to resurrect it.
	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	if err := e.seedBundledMedia(ctx, "cluster-1", "host-1", storage); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("second seed recreated deleted bundled ISO: %v", err)
	}
}

// The service runs with UMask=0077, and the media directory the seed creates
// first must stay traversable by QEMU or every later ISO import to that storage fails.
func TestSeedBundledMediaCreatesTraversableDirectoryUnderServiceUmask(t *testing.T) {
	storage := bundledMediaFixture(t)
	e := startEngine(t)
	if err := e.save(storageRegisterJournal("storage-op", "storage-1", storage)); err != nil {
		t.Fatal(err)
	}
	old := syscall.Umask(0077)
	defer syscall.Umask(old)
	if err := e.seedBundledMedia(context.Background(), "cluster-1", "host-1", storage); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(storage, "nex/iso"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0711 {
		t.Fatalf("nex/iso mode %v, want 0711", info.Mode().Perm())
	}
}

// The payload and the library share nex-data; a hardlinked library copy made the storage
// guard refuse every VM with the driver disc attached.
func TestSeedBundledMediaPassesStartupGuard(t *testing.T) {
	storage := bundledMediaFixture(t)
	e := startEngine(t)
	if err := e.save(storageRegisterJournal("storage-op", "storage-1", storage)); err != nil {
		t.Fatal(err)
	}
	if err := e.seedBundledMedia(context.Background(), "cluster-1", "host-1", storage); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(storage, protocol.NexShareISODir, BundledVirtIOWinName)
	if err := startupDiskFile(dest); err != nil {
		t.Fatal(err)
	}
}

func TestSeedBundledMediaRetriesFailedImport(t *testing.T) {
	storage := bundledMediaFixture(t)
	e := startEngine(t)
	if err := e.save(storageRegisterJournal("storage-op", "storage-1", storage)); err != nil {
		t.Fatal(err)
	}
	failed := protocol.Media{ID: "failed", ClusterID: "cluster-1", HostID: "host-1", StorageID: "storage-1", Name: BundledVirtIOWinName, SizeBytes: BundledVirtIOWinSize, SHA256: BundledVirtIOWinSHA256}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "failed-import", Kind: "iso-import", Media: &failed}, Result: protocol.Result{OperationID: "failed-import", Status: "failed"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.seedBundledMedia(context.Background(), "cluster-1", "host-1", storage); err != nil {
		t.Fatal(err)
	}
	media, err := e.AppliedMedia(context.Background())
	if err != nil || len(media) != 1 || media[0].Name != BundledVirtIOWinName {
		t.Fatalf("failed import blocked bundled media seeding: %+v %v", media, err)
	}
}

// A detached default-storage registration must not receive the bundled ISO: media on a
// storage ID the projection no longer holds is adopted as needing attention, not usable.
func TestSeedBundledMediaUsesLiveDefaultStorageAfterDetach(t *testing.T) {
	storage := bundledMediaFixture(t)
	e := startEngine(t)
	for _, j := range []managedJournal{
		// Journal names sort the detached registration first.
		storageRegisterJournal("a-register", "old-storage", storage),
		{Command: protocol.Command{OperationID: "b-detach", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "old-storage", ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1}}, Result: protocol.Result{OperationID: "b-detach", Status: "succeeded"}, Stage: "verified"},
		storageRegisterJournal("c-register", "new-storage", storage),
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.seedBundledMedia(context.Background(), "cluster-1", "host-1", storage); err != nil {
		t.Fatal(err)
	}
	media, err := e.AppliedMedia(context.Background())
	if err != nil || len(media) != 1 {
		t.Fatalf("bundled media was not seeded: %+v %v", media, err)
	}
	if media[0].StorageID != "new-storage" {
		t.Fatalf("bundled media published to %q, not the live default storage", media[0].StorageID)
	}
	js := journalsOf(t, e)
	if _, _, _, err := resolveMediaPath(context.Background(), js, media[0].ID); err != nil {
		t.Fatalf("seeded media is not usable: %v", err)
	}
}

func TestSeedBundledMediaSkipsDetachedOnlyDefaultStorage(t *testing.T) {
	storage := bundledMediaFixture(t)
	e := startEngine(t)
	for _, j := range []managedJournal{
		storageRegisterJournal("a-register", "old-storage", storage),
		{Command: protocol.Command{OperationID: "b-detach", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "old-storage", ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1}}, Result: protocol.Result{OperationID: "b-detach", Status: "succeeded"}, Stage: "verified"},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.seedBundledMedia(context.Background(), "cluster-1", "host-1", storage); err != nil {
		t.Fatal(err)
	}
	if js := journalsOf(t, e); len(js) != 2 {
		t.Fatalf("seeded media onto detached storage: %+v", js)
	}
}

func TestSeedBundledMediaNoopsWithoutPackageFile(t *testing.T) {
	oldDir := PayloadDir
	PayloadDir = t.TempDir()
	t.Cleanup(func() { PayloadDir = oldDir })
	e := startEngine(t)
	if err := e.SeedBundledMedia(context.Background(), "cluster-1", "host-1"); err != nil {
		t.Fatal(err)
	}
	if js := journalsOf(t, e); len(js) != 0 {
		t.Fatalf("unexpected journal %+v", js)
	}
}

// The seed copies unlocked, but a storage detach that lands before it journals must
// win; the seed decides under the operations lock and discards the published copy.
func TestSeedBundledMediaDiscardsCopyWhenStorageDetachedMeanwhile(t *testing.T) {
	storage := bundledMediaFixture(t)
	e := startEngine(t)
	if err := e.save(storageRegisterJournal("a-register", "storage-1", storage)); err != nil {
		t.Fatal(err)
	}
	held, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.seedBundledMedia(context.Background(), "cluster-1", "host-1", storage) }()
	// Wait until the copy is published (or the seed finished without waiting for the lock).
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
		if isos, _ := filepath.Glob(filepath.Join(storage, "nex/iso", "*.iso")); len(isos) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("bundled copy was never published")
		}
	}
	time.Sleep(10 * time.Millisecond)
	detach := managedJournal{Command: protocol.Command{OperationID: "b-detach", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "storage-1", ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1}}, Result: protocol.Result{OperationID: "b-detach", Status: "succeeded"}, Stage: "verified"}
	if err = e.save(detach); err != nil {
		t.Fatal(err)
	}
	unlock(held)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if isos, _ := filepath.Glob(filepath.Join(storage, "nex/iso", "*.iso")); len(isos) != 0 {
		t.Fatalf("discarded copy left behind: %v", isos)
	}
}
