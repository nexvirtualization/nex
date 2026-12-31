// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// An imported ISO keeps its name on storage. A second ISO of that name, on disk or still being
// written by another import, gets part of its ID's digest.
func TestISOFilePathKeepsTheNameAndAvoidsCollisions(t *testing.T) {
	dir := t.TempDir()
	m := protocol.Media{ID: "media-2", Name: "debian.iso"}
	path, err := isoFilePath(dir, m, nil)
	if err != nil || path != filepath.Join(dir, "debian.iso") {
		t.Fatalf("first ISO stored as %q, %v", path, err)
	}
	if err = os.WriteFile(path, nil, 0644); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(m.ID))
	want := filepath.Join(dir, "debian-"+hex.EncodeToString(digest[:4])+".iso")
	if path, err = isoFilePath(dir, m, nil); err != nil || path != want {
		t.Fatalf("second ISO stored as %q, %v; want %q", path, err, want)
	}
	writing := managedJournal{Command: protocol.Command{OperationID: "other", Kind: "iso-import"}, Result: protocol.Result{Status: "pending"}, MediaPath: want}
	if path, err = isoFilePath(dir, m, []managedJournal{writing}); err == nil {
		t.Fatalf("an ISO took %q while another import was writing it", path)
	}
	// An interrupted import keeps its name until it is resolved, so replaying it cannot claim a
	// later import's file.
	if err = os.Remove(filepath.Join(dir, "debian.iso")); err != nil {
		t.Fatal(err)
	}
	interrupted := managedJournal{Command: protocol.Command{OperationID: "old", Kind: "iso-import"}, Result: protocol.Result{Status: "needs_attention"}, MediaPath: filepath.Join(dir, "debian.iso")}
	if path, err = isoFilePath(dir, m, []managedJournal{interrupted}); err != nil || path != want {
		t.Fatalf("ISO beside an interrupted import stored as %q, %v; want %q", path, err, want)
	}
}

func TestScanStorageMediaDiscoversPreExistingISOsAndSkipsInternalPaths(t *testing.T) {
	root := t.TempDir()
	// Pre-existing ISOs at root, in user subfolders, and under nex/iso/.
	writeTestISO(t, filepath.Join(root, "ubuntu-24.04.iso"))
	writeTestISO(t, filepath.Join(root, "linux", "debian-13.ISO"))
	writeTestISO(t, filepath.Join(root, "nex", "iso", "uploaded.iso"))

	// Internal, hidden and invalid images stay out of the ISO library.
	writeTestISO(t, filepath.Join(root, "nex", "vms", "vm-1", "seed.iso"))
	writeTestISO(t, filepath.Join(root, "nex", "apps", "app-1", "data.iso"))
	writeTestISO(t, filepath.Join(root, "nex", "controller", "c-1", "seed.iso"))
	writeTestISO(t, filepath.Join(root, "nex", "detached", "d-1.iso"))
	writeTestISO(t, filepath.Join(root, ".nex-recovery", "hidden.iso"))
	writeTestISO(t, filepath.Join(root, ".hidden.iso"))
	if err := os.WriteFile(filepath.Join(root, "not-an-iso.iso"), make([]byte, 40<<10), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "too-small.iso"), []byte("CD001"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ubuntu-24.04.iso.partial"), make([]byte, 40<<10), 0644); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "escape.iso")
	writeTestISO(t, outside)
	if err := os.Symlink(outside, filepath.Join(root, "escape.iso")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(root, "linked-dir")); err != nil {
		t.Fatal(err)
	}

	repo := protocol.StorageRegistration{
		ID:        "stor-smb-1",
		ClusterID: "cluster-1",
		HostID:    "host-1",
		Name:      "NAS ISOs",
		Path:      root,
		Capabilities: protocol.StorageCapabilities{
			ISO: true,
		},
	}
	items, exhaustive, err := ScanStorageMedia(context.Background(), repo)
	if err != nil || !exhaustive {
		t.Fatalf("ScanStorageMedia: exhaustive=%v err=%v", exhaustive, err)
	}
	wantFiles := map[string]bool{
		"ubuntu-24.04.iso":     true,
		"linux/debian-13.ISO":  true,
		"nex/iso/uploaded.iso": true,
	}
	if len(items) != len(wantFiles) {
		t.Fatalf("discovered %d ISOs (%+v), want %d", len(items), items, len(wantFiles))
	}
	for _, m := range items {
		if !wantFiles[m.File] {
			t.Errorf("unexpected discovered ISO file %q", m.File)
		}
		if m.ID != protocol.MediaIDForFile(repo.ID, m.File) {
			t.Errorf("ISO %q id = %q, want deterministic %q", m.File, m.ID, protocol.MediaIDForFile(repo.ID, m.File))
		}
		if m.Name != filepath.Base(m.File) || m.SizeBytes != 40<<10 || m.Status != "succeeded" {
			t.Errorf("unexpected ISO metadata: %+v", m)
		}
		if err := verifyISOFile(context.Background(), root, filepath.Join(root, filepath.FromSlash(m.File))); err != nil {
			t.Errorf("verifyISOFile(%q): %v", m.File, err)
		}
	}
	// Symlink pointing outside root must be rejected by verifyISOFile.
	if err := verifyISOFile(context.Background(), root, filepath.Join(root, "escape.iso")); err == nil {
		t.Fatal("verifyISOFile accepted symlink escaping storage root")
	}
}

func TestStorageMonitorInvalidateMediaBeatsInFlightScan(t *testing.T) {
	root := t.TempDir()
	repo := protocol.StorageRegistration{
		ID:           "stor-race",
		ClusterID:    "cluster-1",
		HostID:       "host-1",
		Name:         "Race Share",
		Path:         root,
		Capabilities: protocol.StorageCapabilities{ISO: true},
	}
	started := make(chan struct{})
	release := make(chan struct{})
	mon := newStorageMonitor(2*time.Second, func(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
		select {
		case <-started:
		default:
			close(started)
		}
		<-release
		return storageAccess{Path: s.Path, Available: 1 << 30, Total: 2 << 30}, nil
	})
	mon.Tick(context.Background(), []protocol.StorageRegistration{repo})
	<-started
	// Simulate an iso-import finishing and invalidating media while the pre-import probe is in flight.
	mon.InvalidateMedia(repo.ID)
	close(release)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		obs := mon.Overlay([]protocol.StorageRegistration{repo})
		if len(obs) == 1 && obs[0].Access.Status == "available" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, scanned := mon.Media([]protocol.StorageRegistration{repo})
	if len(scanned) != 0 {
		t.Fatalf("in-flight probe overrode InvalidateMedia and marked storage scanned: %v", scanned)
	}
	// A subsequent tick after invalidation completes cleanly and marks the storage scanned.
	mon.Tick(context.Background(), []protocol.StorageRegistration{repo})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, scanned = mon.Media([]protocol.StorageRegistration{repo})
		if len(scanned) == 1 && scanned[0] == repo.ID {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("follow-up tick did not mark storage scanned: %v", scanned)
}

// Overlapping repositories (a share and a folder of it) name one file twice; removing it under
// one ID is refused while a VM uses it under the other.
func TestRemovingAnISOChecksItsOtherIDOnAnOverlappingRepository(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "installers", "linux.iso")
	writeTestISO(t, path)
	parent := lifecycleLocalStorage("stor-parent", root)
	nested := lifecycleLocalStorage("stor-nested", filepath.Join(root, "installers"))
	vm := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", ClusterID: "cluster-1", HostID: "host-1", Name: "guest",
		MediaID: protocol.MediaIDForFile(parent.ID, "installers/linux.iso"),
		Disks:   []protocol.VMDisk{{StorageID: "other-storage", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}}
	js := []managedJournal{
		{Command: protocol.Command{OperationID: "reg-parent", Kind: "storage-register", Storage: &parent}, AppliedStorage: &parent, Result: protocol.Result{OperationID: "reg-parent", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "reg-nested", Kind: "storage-register", Storage: &nested}, AppliedStorage: &nested, Result: protocol.Result{OperationID: "reg-nested", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "vm", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "vm", Status: "succeeded"}},
	}
	nestedID := protocol.MediaIDForFile(nested.ID, "linux.iso")
	if err := sameFileMediaRefusal(js, nestedID, path); err == nil || !strings.Contains(err.Error(), vm.ID) {
		t.Fatalf("removal through the nested repository = %v", err)
	}
	if err := sameFileMediaRefusal(js, vm.MediaID, path); err != nil {
		t.Fatalf("the VM's own ID is checked by mediaRemovalRefusal, not here: %v", err)
	}
}

// The master's check for an ISO's users also looks under the ID an overlapping repository gives
// the same file, so a member VM using it through the share holds a removal through the folder.
func TestMediaAliasesIncludeAnOverlappingRepositorysID(t *testing.T) {
	root := t.TempDir()
	writeTestISO(t, filepath.Join(root, "installers", "linux.iso"))
	parent := lifecycleLocalStorage("stor-parent", root)
	nested := lifecycleLocalStorage("stor-nested", filepath.Join(root, "installers"))
	e := NewManaged(t.TempDir())
	for _, repo := range []protocol.StorageRegistration{parent, nested} {
		repo := repo
		if err := e.save(managedJournal{Command: protocol.Command{OperationID: "reg-" + repo.ID, Kind: "storage-register", Storage: &repo}, AppliedStorage: &repo,
			Result: protocol.Result{OperationID: "reg-" + repo.ID, Status: "succeeded", ObservedAt: time.Now().UTC()}, Stage: "registered"}); err != nil {
			t.Fatal(err)
		}
	}
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	var observed []protocol.StorageRegistration
	for _, s := range storageProjection(js) {
		observed = append(observed, s)
	}
	nestedID := protocol.MediaIDForFile(nested.ID, "linux.iso")
	// Before the monitor has seen the file, as just after a restart, its other ID cannot be named.
	previous := mediaMonitor.Swap(nil)
	t.Cleanup(func() { mediaMonitor.Store(previous) })
	if _, known := e.MediaAliases(nestedID); known {
		t.Fatal("nested repositories with the file unseen named every alias")
	}
	// A removal that recorded the file's path names it without the monitor, so one interrupted
	// after its unlink, the file gone for good, can still settle.
	removal := protocol.ResourceLifecycleRequest{Resource: "media", Action: "remove", ResourceID: nestedID, ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1}
	removalJournal := managedJournal{Command: protocol.Command{OperationID: "rm-nested", Kind: "media-remove", ResourceLifecycle: &removal},
		Result: protocol.Result{OperationID: "rm-nested", Status: "pending"}, Stage: "removing", MediaPath: filepath.Join(nested.Path, "linux.iso")}
	if err := e.save(removalJournal); err != nil {
		t.Fatal(err)
	}
	if got, known := e.MediaAliases(nestedID); !known || !slices.Contains(got, protocol.MediaIDForFile(parent.ID, "installers/linux.iso")) {
		t.Fatalf("a removal's recorded path did not name the file's other ID: %v (known %v)", got, known)
	}
	if err := os.Remove(filepath.Join(e.stateDir, "rm-nested.json")); err != nil {
		t.Fatal(err)
	}
	scannedStorageMonitor(t, observed...)
	if got, known := e.MediaAliases(nestedID); !known || !slices.Contains(got, protocol.MediaIDForFile(parent.ID, "installers/linux.iso")) {
		t.Fatalf("aliases of the nested ID = %v (known %v)", got, known)
	}
	// A file no complete scan of every repository finds is not there to have other IDs, so its
	// removal (deleted outside Nex, say) need not wait.
	if _, known := e.MediaAliases(protocol.MediaIDForFile(nested.ID, "gone.iso")); !known {
		t.Fatal("a file absent from complete scans of every repository was taken as unknown")
	}
}

// An ISO this host imported stays resolvable when a scan would stop short of it: a share holding
// more ISOs than the scan cap, sorted ahead of it, must not hide a VM's install media.
func TestAnImportedISOResolvesPastTheScanCap(t *testing.T) {
	root := t.TempDir()
	for i := range maxISOScanFiles {
		writeTestISO(t, filepath.Join(root, "nex", "iso", fmt.Sprintf("a-%04d.iso", i)))
	}
	path := filepath.Join(root, "nex", "iso", "zz-imported.iso")
	writeTestISO(t, path)
	repo := lifecycleLocalStorage("stor-big", root)
	imported := lifecycleMedia(protocol.MediaIDForFile(repo.ID, "nex/iso/zz-imported.iso"), repo.ClusterID, repo.HostID, repo.ID)
	imported.File = "nex/iso/zz-imported.iso"
	js := []managedJournal{
		{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &repo}, AppliedStorage: &repo, Result: protocol.Result{OperationID: "reg", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "imp", Kind: "iso-import", Media: &imported}, MediaPath: path, Result: protocol.Result{OperationID: "imp", Status: "succeeded"}},
	}
	if _, got, _, err := resolveMediaPath(context.Background(), js, imported.ID); err != nil || got != path {
		t.Fatalf("an imported ISO past the scan cap: %q %v", got, err)
	}
}

// A scan that could not read part of the share must not count as proof its absent ISOs are gone.
func TestScanStorageMediaIsNotExhaustiveAfterAReadError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads unreadable directories")
	}
	root := t.TempDir()
	writeTestISO(t, filepath.Join(root, "visible.iso"))
	locked := filepath.Join(root, "locked")
	writeTestISO(t, filepath.Join(locked, "hidden.iso"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0755) })
	items, exhaustive, err := ScanStorageMedia(context.Background(), lifecycleLocalStorage("stor-locked", root))
	if err != nil || exhaustive || len(items) != 1 {
		t.Fatalf("scan with an unreadable folder: items=%+v exhaustive=%v err=%v", items, exhaustive, err)
	}
}

// A share that goes away while it is being scanned leaves its empty mount point to be read, which
// must not count as a complete scan.
func TestScanStorageMediaRefusesAShareThatUnmountedDuringTheWalk(t *testing.T) {
	share := protocol.StorageRegistration{ID: "stor-nfs", Kind: protocol.StorageKindNFS, Path: t.TempDir(),
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/isos"}}}
	checks := 0
	SetStorageRootMounted(func(string) bool { checks++; return checks == 1 })
	t.Cleanup(func() { SetStorageRootMounted(func(string) bool { return true }) })
	if _, exhaustive, err := ScanStorageMedia(context.Background(), share); err == nil || exhaustive {
		t.Fatalf("a share that unmounted during its scan was read as complete: exhaustive=%v err=%v", exhaustive, err)
	}
}

// verifyISOFile accepts only a path a scan would report, so an intermediate symlink cannot point
// an attachment into a Nex internal directory inside the root.
func TestVerifyISOFileRejectsAnIntermediateSymlinkIntoNexInternals(t *testing.T) {
	root := t.TempDir()
	writeTestISO(t, filepath.Join(root, "nex", "vms", "vm-1", "seed.iso"))
	if err := os.Symlink(filepath.Join(root, "nex", "vms", "vm-1"), filepath.Join(root, "linux")); err != nil {
		t.Fatal(err)
	}
	if err := verifyISOFile(context.Background(), root, filepath.Join(root, "linux", "seed.iso")); err == nil {
		t.Fatal("verifyISOFile followed an intermediate symlink into nex/vms")
	}
	// A folder moved away and replaced by a symlink to another scanned folder must not hand a
	// cached ID the other folder's ISO.
	writeTestISO(t, filepath.Join(root, "other", "disc.iso"))
	if err := os.Symlink(filepath.Join(root, "other"), filepath.Join(root, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := verifyISOFile(context.Background(), root, filepath.Join(root, "moved", "disc.iso")); err == nil {
		t.Fatal("verifyISOFile followed a folder symlink to another ISO")
	}
	if err := verifyISOFile(context.Background(), root, filepath.Join(root, "other", "disc.iso")); err != nil {
		t.Fatalf("the ISO at its own path was refused: %v", err)
	}
}

// A probe that succeeded is reported at once; an ISO scan that then hangs, as one on a stuck share
// can, delays only the ISO list, not the repository's availability.
func TestStorageMonitorRecordsAccessBeforeASlowISOScan(t *testing.T) {
	repo := lifecycleLocalStorage("stor-slow", t.TempDir())
	release := make(chan struct{})
	mon := newStorageMonitor(20*time.Millisecond, func(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: s.Path, Available: 1 << 30, Total: 2 << 30}, nil
	})
	mon.scan = func(ctx context.Context, s protocol.StorageRegistration) ([]protocol.Media, bool, error) {
		<-release
		return ScanStorageMedia(ctx, s)
	}
	mon.Tick(context.Background(), []protocol.StorageRegistration{repo})
	time.Sleep(60 * time.Millisecond)
	mon.Tick(context.Background(), []protocol.StorageRegistration{repo})
	if obs := mon.Overlay([]protocol.StorageRegistration{repo}); obs[0].Access.Status != "healthy" {
		t.Fatalf("a slow ISO scan marked healthy storage %q: %s", obs[0].Access.Status, obs[0].Access.Error)
	}
	if _, scanned := mon.Media([]protocol.StorageRegistration{repo}); len(scanned) != 0 {
		t.Fatalf("an unfinished scan counted as complete: %v", scanned)
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mon.Tick(context.Background(), []protocol.StorageRegistration{repo})
		if _, scanned := mon.Media([]protocol.StorageRegistration{repo}); len(scanned) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the scan never completed after the share recovered")
}

// A scan that returns only after its time ran out (cancelled, as Tick does at the deadline) was
// already marked stale, and its result must not count as complete.
func TestStorageMonitorDoesNotPublishALateScan(t *testing.T) {
	repo := lifecycleLocalStorage("stor-late", t.TempDir())
	mon := newStorageMonitor(time.Second, func(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: s.Path, Available: 1 << 30, Total: 2 << 30}, nil
	})
	started := make(chan struct{})
	mon.scan = func(ctx context.Context, s protocol.StorageRegistration) ([]protocol.Media, bool, error) {
		close(started)
		<-ctx.Done()
		return nil, true, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	mon.Tick(ctx, []protocol.StorageRegistration{repo})
	<-started
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mon.mu.Lock()
		running := mon.running
		mon.mu.Unlock()
		if running == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, scanned := mon.Media([]protocol.StorageRegistration{repo}); len(scanned) != 0 {
		t.Fatalf("a scan that ran out of time counted as complete: %v", scanned)
	}
}

// A caller without the monitor, such as the managed command worker, still invalidates the host
// monitor's ISO scan after an import or removal, so a stale scan cannot prune the new ISO.
// scannedStorageMonitor installs a storage monitor that has scanned repos, as the agent's monitor
// has by the time a command needs its ISO list.
func scannedStorageMonitor(t *testing.T, repos ...protocol.StorageRegistration) *StorageMonitor {
	t.Helper()
	mon := newStorageMonitor(time.Second, func(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: s.Path, Available: 1 << 30, Total: 2 << 30}, nil
	})
	previous := mediaMonitor.Swap(mon)
	t.Cleanup(func() { mediaMonitor.Store(previous) })
	// Checked before each tick, so no scan is still running when it returns.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, scanned := mon.Media(repos); len(scanned) == len(repos) {
			return mon
		}
		if time.Now().After(deadline) {
			t.Fatal("the repositories were never scanned")
		}
		mon.Tick(context.Background(), repos)
		time.Sleep(10 * time.Millisecond)
	}
}

func TestInvalidateHostMediaReachesTheHostMonitor(t *testing.T) {
	repo := lifecycleLocalStorage("stor-invalidate", t.TempDir())
	mon := scannedStorageMonitor(t, repo)
	InvalidateHostMedia(repo.ID)
	if _, scanned := mon.Media([]protocol.StorageRegistration{repo}); len(scanned) != 0 {
		t.Fatalf("the host monitor still counts its pre-import scan as complete: %v", scanned)
	}
}

// A replay holding the operations lock finds an ISO's repository from the monitor's last scan and
// touches no storage, so a share that hangs after that scan cannot hold the lock.
func TestCachedMediaStorageReadsNoStorage(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "disc.iso")
	writeTestISO(t, path)
	repo := lifecycleLocalStorage("stor-cached", root)
	js := []managedJournal{{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &repo}, AppliedStorage: &repo, Result: protocol.Result{OperationID: "reg", Status: "succeeded"}}}
	observed := storageProjection(js)[repo.ID]
	mon := newStorageMonitor(time.Second, func(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: s.Path, Available: 1 << 30, Total: 2 << 30}, nil
	})
	previous := mediaMonitor.Swap(mon)
	t.Cleanup(func() { mediaMonitor.Store(previous) })
	deadline := time.Now().Add(2 * time.Second)
	for {
		mon.Tick(context.Background(), []protocol.StorageRegistration{observed})
		if media, _ := mon.Media([]protocol.StorageRegistration{observed}); len(media) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the repository was never scanned")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Let any scan the last Tick started finish, so none sees the removal below.
	for {
		mon.mu.Lock()
		running := mon.running
		mon.mu.Unlock()
		if running == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The file going away (as a hung share's would stop answering) changes nothing until the next scan.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if id, ok := cachedMediaStorage(js, protocol.MediaIDForFile(repo.ID, "disc.iso")); !ok || id != repo.ID {
		t.Fatalf("cached repository lookup = %q %v", id, ok)
	}
}

// A removed ISO leaves the host monitor's cached scan at once, so the next report does not list it
// again (and the Controller re-adopt it) before its repository is scanned anew.
func TestForgetHostMediaDropsARemovedISOFromTheCache(t *testing.T) {
	root := t.TempDir()
	keep, gone := filepath.Join(root, "keep.iso"), filepath.Join(root, "linux", "gone.iso")
	writeTestISO(t, keep)
	writeTestISO(t, gone)
	repo := lifecycleLocalStorage("stor-forget", root)
	mon := newStorageMonitor(time.Second, func(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: s.Path, Available: 1 << 30, Total: 2 << 30}, nil
	})
	previous := mediaMonitor.Swap(mon)
	t.Cleanup(func() { mediaMonitor.Store(previous) })
	deadline := time.Now().Add(2 * time.Second)
	for {
		mon.Tick(context.Background(), []protocol.StorageRegistration{repo})
		if media, _ := mon.Media([]protocol.StorageRegistration{repo}); len(media) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the repository was never scanned")
		}
		time.Sleep(10 * time.Millisecond)
	}
	forgetHostMedia(gone)
	media, scanned := mon.Media([]protocol.StorageRegistration{repo})
	if len(media) != 1 || media[0].File != "keep.iso" || len(scanned) != 0 {
		t.Fatalf("after the removal the cache lists %+v, scanned %v", media, scanned)
	}
}

// A FIFO named .iso is not opened: opening it would block the scan until something writes to it.
func TestScanStorageMediaSkipsAFIFONamedISO(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "hung.iso"), 0644); err != nil {
		t.Fatal(err)
	}
	writeTestISO(t, filepath.Join(root, "real.iso"))
	done := make(chan struct{})
	go func() {
		defer close(done)
		if items, exhaustive, err := ScanStorageMedia(context.Background(), lifecycleLocalStorage("stor-fifo", root)); err != nil || !exhaustive || len(items) != 1 {
			t.Errorf("scan with a FIFO: %+v %v %v", items, exhaustive, err)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the scan blocked on a FIFO named .iso")
	}
}

// An interrupted removal settles on the file's absence only on a present, mounted repository; an
// unmounted share hides the file too.
func TestInterruptedMediaRemovalSettlesOnlyOnAMountedShare(t *testing.T) {
	root := t.TempDir()
	share := protocol.StorageRegistration{ID: "stor-nfs", ClusterID: "cluster-1", HostID: "host-1", Name: "share",
		Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/isos"}}}
	applied := share
	applied.Path, applied.Generation = root, 1
	for _, mounted := range []bool{false, true} {
		e := NewManaged(t.TempDir())
		if err := e.save(managedJournal{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &share}, AppliedStorage: &applied,
			Result: protocol.Result{OperationID: "reg", Status: "succeeded", ObservedAt: time.Now().UTC()}, Stage: "registered"}); err != nil {
			t.Fatal(err)
		}
		removal := protocol.ResourceLifecycleRequest{Resource: "media", Action: "remove", ResourceID: protocol.MediaIDForFile(share.ID, "old.iso"), ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1}
		j := managedJournal{
			Command:   protocol.Command{OperationID: "rm", Kind: "media-remove", ResourceLifecycle: &removal},
			Result:    protocol.Result{OperationID: "rm", Status: "pending"},
			Stage:     "removing",
			MediaPath: filepath.Join(root, "old.iso"),
		}
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
		SetStorageRootMounted(func(string) bool { return mounted })
		r, err := e.reconcile(context.Background(), j)
		if err != nil {
			t.Fatal(err)
		}
		SetStorageRootMounted(func(string) bool { return true })
		if (r.Status == "succeeded") != mounted {
			t.Fatalf("mounted=%v: interrupted removal settled as %q: %+v", mounted, r.Status, r)
		}
		if mounted {
			continue
		}
		// It waits rather than fails, and settles once the share is back.
		if r.Status != "needs_attention" {
			t.Fatalf("an interrupted removal on an unmounted share became %q: %+v", r.Status, r)
		}
		again, err := e.readJournal("rm.json")
		if err != nil {
			t.Fatal(err)
		}
		if r, err := e.reconcile(context.Background(), again); err != nil || r.Status != "succeeded" {
			t.Fatalf("the removal did not settle once the share was back: %+v %v", r, err)
		}
	}
}

// An interrupted removal settles only when every repository holding the file can be read: a local
// repository enclosing an unmounted share's mount point does not prove the file gone, and neither
// does a file whose state cannot be read.
func TestInterruptedMediaRemovalNeedsTheFilesOwnShare(t *testing.T) {
	root := t.TempDir()
	local := lifecycleLocalStorage("stor-local", root)
	share := protocol.StorageRegistration{ID: "stor-nfs", ClusterID: "cluster-1", HostID: "host-1", Name: "share",
		Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "192.0.2.20", Export: "/isos"}}}
	applied := share
	applied.Path, applied.Generation = filepath.Join(root, "mnt"), 1
	if err := os.MkdirAll(applied.Path, 0o755); err != nil {
		t.Fatal(err)
	}
	reconcileRemoval := func(path string, mounted bool) protocol.Result {
		t.Helper()
		e := NewManaged(t.TempDir())
		for _, reg := range []struct {
			cmd     protocol.StorageRegistration
			applied protocol.StorageRegistration
		}{{local, local}, {share, applied}} {
			c, a := reg.cmd, reg.applied
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "reg-" + c.ID, Kind: "storage-register", Storage: &c}, AppliedStorage: &a,
				Result: protocol.Result{OperationID: "reg-" + c.ID, Status: "succeeded", ObservedAt: time.Now().UTC()}, Stage: "registered"}); err != nil {
				t.Fatal(err)
			}
		}
		removal := protocol.ResourceLifecycleRequest{Resource: "media", Action: "remove", ResourceID: protocol.MediaIDForFile(share.ID, "old.iso"), ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1}
		j := managedJournal{Command: protocol.Command{OperationID: "rm", Kind: "media-remove", ResourceLifecycle: &removal},
			Result: protocol.Result{OperationID: "rm", Status: "pending"}, Stage: "removing", MediaPath: path}
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
		SetStorageRootMounted(func(p string) bool { return mounted || p != remoteMountPath(share) })
		defer SetStorageRootMounted(func(string) bool { return true })
		r, err := e.reconcile(context.Background(), j)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := reconcileRemoval(filepath.Join(applied.Path, "old.iso"), false); r.Status != "needs_attention" {
		t.Fatalf("an unmounted share inside a local repository settled the removal as %q", r.Status)
	}
	if r := reconcileRemoval(filepath.Join(applied.Path, "old.iso"), true); r.Status != "succeeded" {
		t.Fatalf("the removal did not settle on its mounted share: %+v", r)
	}
	// A file whose state cannot be read is not proven gone: here a file stands where its folder
	// should be, an error other than absence for any user, root included.
	blocked := filepath.Join(applied.Path, "blocked")
	if err := os.WriteFile(blocked, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if r := reconcileRemoval(filepath.Join(blocked, "old.iso"), true); r.Status != "needs_attention" {
		t.Fatalf("an unreadable file's removal settled as %q", r.Status)
	}
}

// Recovering an interrupted upload accepts the published file only with the size and SHA-256 the
// upload recorded; another valid ISO at that path is not the import.
func TestInterruptedISOImportRecoveryChecksTheDigest(t *testing.T) {
	for _, same := range []bool{false, true} {
		root := t.TempDir()
		path := filepath.Join(root, "nex", "iso", "disc.iso")
		writeTestISO(t, path)
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		if !same {
			sum[0] ^= 0xff
		}
		repo := lifecycleLocalStorage("stor-local", root)
		m := protocol.Media{ID: protocol.MediaIDForFile(repo.ID, "nex/iso/disc.iso"), ClusterID: repo.ClusterID, HostID: repo.HostID, StorageID: repo.ID, Name: "disc.iso", File: "nex/iso/disc.iso",
			SizeBytes: int64(len(body)), SHA256: hex.EncodeToString(sum[:]), OperationID: "imp", Status: "queued"}
		j := managedJournal{Command: protocol.Command{OperationID: "imp", Kind: "iso-import", Media: &m}, Result: protocol.Result{OperationID: "imp", Status: "pending"}, Stage: "receiving", MediaPath: path}
		if err := verifyImportedISO(context.Background(), j); (err == nil) != same {
			t.Fatalf("same content=%v: recovery verification = %v", same, err)
		}
		// A download interrupted before it recorded what it received cannot claim the file.
		download := m
		download.SizeBytes, download.SHA256, download.URL = 0, "", "https://example.org/disc.iso"
		j.Command.Media = &download
		if err := verifyImportedISO(context.Background(), j); err == nil {
			t.Fatal("a download with nothing recorded accepted the file at its path")
		}
	}
}

// An unmounted share's empty mount point is not an exhaustively scanned, empty share. A share whose
// folder is a subfolder of the export is judged by its mount point, not by that subfolder.
func TestScanStorageMediaRefusesAnUnmountedShare(t *testing.T) {
	folder := filepath.Join(t.TempDir(), "isos")
	writeTestISO(t, filepath.Join(folder, "disc.iso"))
	share := protocol.StorageRegistration{ID: "stor-nfs", ClusterID: "cluster-1", HostID: "host-1", Name: "share", Path: folder,
		Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports", Directory: "isos"}}}
	t.Cleanup(func() { SetStorageRootMounted(func(string) bool { return true }) })
	for _, mounted := range []bool{false, true} {
		SetStorageRootMounted(func(root string) bool { return mounted && root == remoteMountPath(share) })
		items, exhaustive, err := ScanStorageMedia(context.Background(), share)
		if mounted && (err != nil || !exhaustive || len(items) != 1) {
			t.Fatalf("a mounted share with a subfolder was not scanned: %+v %v %v", items, exhaustive, err)
		}
		if !mounted && (err == nil || exhaustive) {
			t.Fatalf("an unmounted share scanned as complete: exhaustive=%v err=%v", exhaustive, err)
		}
	}
}

// A repository that cannot be scanned blocks its detach only on an ISO that may be its own: one
// the storage monitor last saw on another repository does not hold it.
func TestUnscannableRepositoryIgnoresAnISOSeenElsewhere(t *testing.T) {
	isoRoot := t.TempDir()
	writeTestISO(t, filepath.Join(isoRoot, "disc.iso"))
	isos := lifecycleLocalStorage("stor-isos", isoRoot)
	dead := lifecycleLocalStorage("stor-dead", filepath.Join(t.TempDir(), "unmounted"))
	isoID := protocol.MediaIDForFile(isos.ID, "disc.iso")
	vm := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", ClusterID: "cluster-1", HostID: "host-1", Name: "guest", MediaID: isoID,
		Disks: []protocol.VMDisk{{StorageID: isos.ID, Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}}
	js := []managedJournal{
		{Command: protocol.Command{OperationID: "reg-isos", Kind: "storage-register", Storage: &isos}, AppliedStorage: &isos, Result: protocol.Result{OperationID: "reg-isos", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "reg-dead", Kind: "storage-register", Storage: &dead}, AppliedStorage: &dead, Result: protocol.Result{OperationID: "reg-dead", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "vm", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "vm", Status: "succeeded"}},
	}
	if deps := storageContentDependencies(js, dead.ID); len(deps) != 1 {
		t.Fatalf("without a scan of the other repository the dead one must fail closed: %v", deps)
	}
	mon := newStorageMonitor(time.Second, func(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
		return storageAccess{Path: s.Path, Available: 1 << 30, Total: 2 << 30}, nil
	})
	previous := mediaMonitor.Swap(mon)
	t.Cleanup(func() { mediaMonitor.Store(previous) })
	// The agent ticks the monitor with the journal's projection, as here.
	observed := storageProjection(js)[isos.ID]
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mon.Tick(context.Background(), []protocol.StorageRegistration{observed})
		if media, _ := mon.Media([]protocol.StorageRegistration{observed}); len(media) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if deps := storageContentDependencies(js, dead.ID); len(deps) != 0 {
		t.Fatalf("an ISO seen on another repository held the dead one: %v", deps)
	}
}

// AppliedMedia scans this host's live ISO-capable storage repositories.
func (e *ManagedEngine) AppliedMedia(ctx context.Context) ([]protocol.Media, error) {
	storage, checks := e.AppliedStorage()
	for _, check := range checks {
		if check.Status == "failed" {
			return nil, ErrManagedJournalIncomplete
		}
	}
	media, _ := ScanManagedMedia(ctx, storage)
	return media, nil
}
