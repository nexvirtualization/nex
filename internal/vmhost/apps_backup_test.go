// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const appFolderTestVolume = "nex-111111111111-config"

// appFolderTestVolumeDir makes the volume's _data folder in a temporary directory.
func appFolderTestVolumeDir(t *testing.T, parent string) string {
	t.Helper()
	dir := filepath.Join(parent, "_data")
	if err := os.MkdirAll(dir, 0750); err != nil {
		t.Fatal(err)
	}
	restore := appVolumeDir
	appVolumeDir = func(context.Context, string, bool) (string, error) { return dir, nil }
	t.Cleanup(func() { appVolumeDir = restore })
	return dir
}

// appFolderTestShares points the storage mount at a temporary directory whose folders count as mounted.
func appFolderTestShares(t *testing.T) string {
	t.Helper()
	oldRoot, oldMounted := storageMountRoot, appShareMounted
	storageMountRoot = t.TempDir()
	appShareMounted = func(*os.File) bool { return true }
	t.Cleanup(func() { storageMountRoot, appShareMounted = oldRoot, oldMounted })
	if err := os.Mkdir(filepath.Join(storageMountRoot, "nfs-1"), 0755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(storageMountRoot, "nfs-1")
}

func writeTestFiles(t *testing.T, files map[string]string) {
	t.Helper()
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0640); err != nil {
			t.Fatal(err)
		}
	}
}

// tarEntries lists an archive's entries by name with their contents.
func tarEntries(t *testing.T, b []byte) map[string]string {
	t.Helper()
	entries := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return entries
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		entries[h.Name] = string(data)
		if h.Typeflag == tar.TypeSymlink {
			entries[h.Name] = "-> " + h.Linkname
		}
	}
}

// onHeader runs change once, when the archive has written the header naming the given entry and
// before the entry's data is read.
type onHeader struct {
	bytes.Buffer
	entry  string
	change func()
}

func (w *onHeader) Write(p []byte) (int, error) {
	if w.change != nil && bytes.Contains(p, []byte(w.entry)) {
		change := w.change
		w.change = nil
		change()
	}
	return w.Buffer.Write(p)
}

func TestAppFolderReadCountsFilesAndSkipsLinksAndSockets(t *testing.T) {
	parent, err := os.MkdirTemp("", "nexvol") // short, so a socket path fits
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(parent) })
	dir := appFolderTestVolumeDir(t, parent)
	outside := t.TempDir()
	writeTestFiles(t, map[string]string{
		filepath.Join(dir, "db", "notes.db"): "notes",
		filepath.Join(dir, "a.txt"):          "alpha",
		filepath.Join(outside, "secret"):     "host-only",
	})
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "dirlink")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	socket, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	var stream bytes.Buffer
	got, err := ReadAppFolder(context.Background(), AppFolderSource{Volume: appFolderTestVolume}, false, &stream)
	if err != nil {
		t.Fatal(err)
	}
	if got.Files != 2 || got.ChangedFiles != 0 || got.Bytes != int64(stream.Len()) || len(got.SHA256) != 64 {
		t.Fatalf("copy = %+v, stream %d bytes", got, stream.Len())
	}
	entries := tarEntries(t, stream.Bytes())
	want := map[string]string{"./": "", "a.txt": "alpha", "db/": "", "db/notes.db": "notes", "dirlink": "-> " + outside, "link": "-> " + filepath.Join(outside, "secret")}
	if len(entries) != len(want) {
		t.Fatalf("entries = %v", entries)
	}
	for name, text := range want {
		if entries[name] != text {
			t.Fatalf("entry %s = %q, want %q (all %v)", name, entries[name], text, entries)
		}
	}
	// The move stream is the same archive.
	var moved bytes.Buffer
	if copied, err := ReadAppVolume(context.Background(), appFolderTestVolume, &moved); err != nil || copied.SHA256 != got.SHA256 || !bytes.Equal(moved.Bytes(), stream.Bytes()) {
		t.Fatalf("move copy = %+v %v", copied, err)
	}

	// A folder that is itself a link is refused, not followed.
	if err := os.Rename(dir, dir+"-real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+"-real", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAppFolder(context.Background(), AppFolderSource{Volume: appFolderTestVolume}, false, io.Discard); err == nil {
		t.Fatal("read through a linked volume folder")
	}
	// So is a volume whose path on the host passes through a link.
	linked := t.TempDir()
	relative, err := filepath.Rel(linked, parent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(relative, filepath.Join(linked, "docker")); err != nil {
		t.Fatal(err)
	}
	appVolumeDir = func(context.Context, string, bool) (string, error) {
		return filepath.Join(linked, "docker", filepath.Base(dir)+"-real", "_data"), nil
	}
	if err := os.Mkdir(filepath.Join(dir+"-real", "_data"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAppFolder(context.Background(), AppFolderSource{Volume: appFolderTestVolume}, false, io.Discard); err == nil {
		t.Fatal("read through a link on the volume's path")
	}
	if _, err := ReadAppFolder(context.Background(), AppFolderSource{Volume: "../../etc"}, false, io.Discard); err == nil {
		t.Fatal("read a folder that is not an application's")
	}
}

func TestAppFolderCancelWithinFile(t *testing.T) {
	dir := appFolderTestVolumeDir(t, t.TempDir())
	writeTestFiles(t, map[string]string{filepath.Join(dir, "data.db"): strings.Repeat("x", 1<<20)})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	w := &onHeader{entry: strings.Repeat("x", 128), change: cancel}
	_, err := ReadAppFolder(ctx, AppFolderSource{Volume: appFolderTestVolume}, false, w)
	if !errors.Is(err, context.Canceled) || w.Len() >= 1<<20 {
		t.Fatalf("read %d bytes before cancellation: %v", w.Len(), err)
	}
}

func TestAppFolderStoppedReadFailsWhenAFileShrinks(t *testing.T) {
	dir := appFolderTestVolumeDir(t, t.TempDir())
	file := filepath.Join(dir, "grow.db")
	writeTestFiles(t, map[string]string{file: strings.Repeat("x", 4096)})
	w := &onHeader{entry: "grow.db", change: func() { os.Truncate(file, 10) }}
	if _, err := ReadAppFolder(context.Background(), AppFolderSource{Volume: appFolderTestVolume}, false, w); err == nil {
		t.Fatal("a stopped read accepted a file that shrank")
	}
	if _, busy := appVolumeWriting.Load(appFolderTestVolume); busy {
		t.Fatal("a failed read left the volume busy")
	}
}

func TestAppFolderLiveReadPadsTruncatesAndLeavesOutVanishedFiles(t *testing.T) {
	dir := appFolderTestVolumeDir(t, t.TempDir())
	writeTestFiles(t, map[string]string{
		filepath.Join(dir, "a.log"):    "first",
		filepath.Join(dir, "b.gone"):   "vanishes",
		filepath.Join(dir, "c.shrink"): strings.Repeat("x", 4096),
		filepath.Join(dir, "d.grow"):   "abc",
		filepath.Join(dir, "e.same"):   "same",
	})
	changes := []struct {
		entry  string
		change func()
	}{
		{"a.log", func() { os.Remove(filepath.Join(dir, "b.gone")) }},
		{"c.shrink", func() { os.Truncate(filepath.Join(dir, "c.shrink"), 10) }},
		{"d.grow", func() {
			f, _ := os.OpenFile(filepath.Join(dir, "d.grow"), os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("defgh")
			f.Close()
		}},
	}
	w := &onHeader{}
	next := func() {}
	next = func() {
		if len(changes) == 0 {
			return
		}
		w.entry, w.change = changes[0].entry, func() { changes[0].change(); changes = changes[1:]; next() }
	}
	next()
	got, err := ReadAppFolder(context.Background(), AppFolderSource{Volume: appFolderTestVolume}, true, w)
	if err != nil {
		t.Fatal(err)
	}
	if got.Files != 4 || got.ChangedFiles != 3 {
		t.Fatalf("copy = %+v", got)
	}
	entries := tarEntries(t, w.Bytes())
	if _, ok := entries["b.gone"]; ok {
		t.Fatal("a vanished file was written as an entry")
	}
	if entries["c.shrink"] != strings.Repeat("x", 10)+strings.Repeat("\x00", 4086) {
		t.Fatalf("shrunk file was not padded: %d bytes", len(entries["c.shrink"]))
	}
	if entries["d.grow"] != "abc" || entries["e.same"] != "same" || entries["a.log"] != "first" {
		t.Fatalf("entries = %v", entries)
	}
}

func TestAppFolderShareReadStaysOnTheMountedShare(t *testing.T) {
	share := appFolderTestShares(t)
	outside := t.TempDir()
	writeTestFiles(t, map[string]string{
		filepath.Join(share, "media", "films", "a.mkv"): "film",
		filepath.Join(outside, "secret"):                "host-only",
	})
	src := AppFolderSource{StorageID: "nfs-1", Path: "media/films"}
	var stream bytes.Buffer
	got, err := ReadAppFolder(context.Background(), src, false, &stream)
	if err != nil || got.Files != 1 || tarEntries(t, stream.Bytes())["a.mkv"] != "film" {
		t.Fatalf("share read = %+v %v", got, err)
	}
	if err := os.Symlink(outside, filepath.Join(share, "out")); err != nil {
		t.Fatal(err)
	}
	// A link that stays on the share is refused too: a folder is reached only by its own path.
	if err := os.Symlink("media", filepath.Join(share, "alias")); err != nil {
		t.Fatal(err)
	}
	for label, bad := range map[string]AppFolderSource{
		"link on the path":  {StorageID: "nfs-1", Path: "out"},
		"link in directory": {StorageID: "nfs-1", Directory: "out", Path: "x"},
		"link on the share": {StorageID: "nfs-1", Directory: "alias", Path: "films"},
		"parent":            {StorageID: "nfs-1", Path: "../x"},
		"absolute":          {StorageID: "nfs-1", Path: outside},
		"nex folder":        {StorageID: "nfs-1", Path: "nex/vms/x"},
		"bad storage":       {StorageID: "../nfs-1", Path: "media"},
		"both kinds":        {Volume: appFolderTestVolume, StorageID: "nfs-1", Path: "media"},
	} {
		if _, err := ReadAppFolder(context.Background(), bad, false, io.Discard); err == nil {
			t.Errorf("%s: read", label)
		}
	}
	appShareMounted = func(*os.File) bool { return false }
	if _, err := ReadAppFolder(context.Background(), src, false, io.Discard); err == nil || !strings.Contains(err.Error(), "not mounted") {
		t.Fatalf("read an unmounted share: %v", err)
	}
}

func TestAppFolderShareMountedNeedsAMountRoot(t *testing.T) {
	for path, want := range map[string]bool{t.TempDir(): false, "/proc": true} {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := appShareMounted(f); got != want {
			t.Errorf("%s mounted = %v, want %v", path, got, want)
		}
		f.Close()
	}
}

// appFolderTestStream reads a folder made from files into a stream to stage.
func appFolderTestStream(t *testing.T, files map[string]string) ([]byte, AppFolderCopy) {
	t.Helper()
	share := appFolderTestShares(t)
	source := filepath.Join(share, "source")
	for name, text := range files {
		writeTestFiles(t, map[string]string{filepath.Join(source, name): text})
	}
	var stream bytes.Buffer
	got, err := ReadAppFolder(context.Background(), AppFolderSource{StorageID: "nfs-1", Path: "source"}, false, &stream)
	if err != nil {
		t.Fatal(err)
	}
	return stream.Bytes(), got
}

func readFolderFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		return "missing"
	}
	return string(b)
}

func TestAppFolderStageRefusesAMismatchedStreamAndRemovesTheStage(t *testing.T) {
	stream, sum := appFolderTestStream(t, map[string]string{"db.sqlite": "restored"})
	dest := AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/DATA"}
	folder := filepath.Join(storageMountRoot, "nfs-1", "nex/apps", appsTestApp, "DATA")
	writeTestFiles(t, map[string]string{filepath.Join(folder, "db.sqlite"): "current"})
	ctx := context.Background()
	for label, try := range map[string]func() error{
		"sum": func() error {
			return StageAppFolder(ctx, dest, "op-1", bytes.NewReader(stream), strings.Repeat("0", 64), sum.Bytes)
		},
		"size": func() error {
			return StageAppFolder(ctx, dest, "op-1", bytes.NewReader(stream), sum.SHA256, sum.Bytes+1)
		},
		"cut": func() error {
			return StageAppFolder(ctx, dest, "op-1", bytes.NewReader(stream[:700]), sum.SHA256, sum.Bytes)
		},
	} {
		if err := try(); err == nil {
			t.Errorf("%s: staged", label)
		}
		if _, err := os.Lstat(folder + ".nex-stage-" + restoreTag("op-1")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: the stage was left: %v", label, err)
		}
	}
	if err := StageAppFolder(ctx, dest, "../op", bytes.NewReader(stream), sum.SHA256, sum.Bytes); err == nil {
		t.Fatal("staged under an unsafe operation ID")
	}
	if readFolderFile(t, filepath.Join(folder, "db.sqlite")) != "current" {
		t.Fatal("staging touched the live folder")
	}
}

func TestAppFolderStageSwapAndDropConvergeAfterACrash(t *testing.T) {
	stream, sum := appFolderTestStream(t, map[string]string{"db.sqlite": "restored"})
	dest := AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/DATA"}
	folder := filepath.Join(storageMountRoot, "nfs-1", "nex/apps", appsTestApp, "DATA")
	stage, prev := folder+".nex-stage-"+restoreTag("op-1"), folder+".nex-prev-"+restoreTag("op-1")
	ctx := context.Background()
	live := func() string { return readFolderFile(t, filepath.Join(folder, "db.sqlite")) }
	gone := func(name string) bool { _, err := os.Lstat(name); return errors.Is(err, os.ErrNotExist) }
	stageIt := func() {
		t.Helper()
		if err := StageAppFolder(ctx, dest, "op-1", bytes.NewReader(stream), sum.SHA256, sum.Bytes); err != nil {
			t.Fatal(err)
		}
		if readFolderFile(t, filepath.Join(stage, "db.sqlite")) != "restored" {
			t.Fatal("the stage does not hold the stream")
		}
	}
	writeTestFiles(t, map[string]string{filepath.Join(folder, "db.sqlite"): "current"})

	// A stage left by a crash is made again; removing it, also twice, leaves the folder as it was.
	stageIt()
	stageIt()
	for range 2 {
		if err := RemoveStagedAppFolder(ctx, dest, "op-1"); err != nil || live() != "current" || !gone(stage) {
			t.Fatalf("remove stage = %v, live %q", err, live())
		}
	}

	// A crash between the two renames: the swap finishes it, and once swapped does nothing more.
	stageIt()
	if err := DropRetainedAppFolder(ctx, dest, "op-1"); err == nil || live() != "current" {
		t.Fatalf("dropped before the swap: %v", err)
	}
	if err := os.Rename(folder, prev); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := SwapAppFolder(ctx, dest, "op-1"); err != nil || live() != "restored" {
			t.Fatalf("swap after crash = %v, live %q", err, live())
		}
	}
	if err := StageAppFolder(ctx, dest, "op-1", bytes.NewReader(nil), sum.SHA256, sum.Bytes); err != nil {
		t.Fatalf("re-running a finished stage: %v", err)
	}
	if err := DropRetainedAppFolder(ctx, AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/OTHER"}, "op-1"); err == nil {
		t.Fatal("dropped a folder with nothing swapped in")
	}

	// Drop: the restored copy stays and the previous one is removed, also on a re-run.
	for range 2 {
		if err := DropRetainedAppFolder(ctx, dest, "op-1"); err != nil || live() != "restored" || !gone(prev) || !gone(stage) {
			t.Fatalf("drop = %v, live %q", err, live())
		}
	}
	if err := SwapAppFolder(ctx, dest, "op-1"); err == nil {
		t.Fatal("swapped with nothing staged")
	}
}

func TestAppFolderSwapOfAVolumeAndOfAFolderThatDidNotExist(t *testing.T) {
	stream, sum := appFolderTestStream(t, map[string]string{"settings.xml": "restored"})
	ctx := context.Background()
	dir := appFolderTestVolumeDir(t, t.TempDir())
	writeTestFiles(t, map[string]string{filepath.Join(dir, "settings.xml"): "current"})
	volume := AppFolderSource{Volume: appFolderTestVolume}
	if err := StageAppFolder(ctx, volume, "op-2", bytes.NewReader(stream), sum.SHA256, sum.Bytes); err != nil {
		t.Fatal(err)
	}
	if err := SwapAppFolder(ctx, volume, "op-2"); err != nil || readFolderFile(t, filepath.Join(dir, "settings.xml")) != "restored" {
		t.Fatalf("volume swap = %v", err)
	}
	if err := DropRetainedAppFolder(ctx, volume, "op-2"); err != nil || readFolderFile(t, filepath.Join(dir, "settings.xml")) != "restored" {
		t.Fatalf("volume drop = %v", err)
	}

	// A share folder the application never made: staging makes its parents.
	fresh := AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/NEW"}
	folder := filepath.Join(storageMountRoot, "nfs-1", "nex/apps", appsTestApp, "NEW")
	if err := StageAppFolder(ctx, fresh, "op-2", bytes.NewReader(stream), sum.SHA256, sum.Bytes); err != nil {
		t.Fatal(err)
	}
	// A crash after the empty retained folder was made: the swap finishes.
	if err := os.Mkdir(folder+".nex-prev-"+restoreTag("op-2"), 0755); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := SwapAppFolder(ctx, fresh, "op-2"); err != nil || readFolderFile(t, filepath.Join(folder, "settings.xml")) != "restored" {
			t.Fatalf("fresh swap = %v", err)
		}
	}
}

func TestAppFolderBesideFolderIsUniqueAndConverges(t *testing.T) {
	stream, sum := appFolderTestStream(t, map[string]string{"photo.jpg": "restored"})
	ctx := context.Background()
	share := filepath.Join(storageMountRoot, "nfs-1")
	dest := AppFolderSource{StorageID: "nfs-1", Directory: "team", Path: "media/photos"}
	date := time.Date(2026, 11, 14, 3, 0, 0, 0, time.UTC)
	writeTestFiles(t, map[string]string{
		filepath.Join(share, "team", "media", "photos", "photo.jpg"):                    "current",
		filepath.Join(share, "team", "media", "photos.restored-2026-11-14", "keep.jpg"): "earlier",
	})
	name, err := BesideFolderName(ctx, dest, date)
	if err != nil || name != "photos.restored-2026-11-14-2" {
		t.Fatalf("beside name = %q %v", name, err)
	}
	if err := StageAppFolder(ctx, dest, "op-3", bytes.NewReader(stream), sum.SHA256, sum.Bytes); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateBesideFolder(ctx, dest, "op-3", "photos.restored-2026-11-14"); err == nil {
		t.Fatal("took a folder that already exists")
	}
	if _, err := CreateBesideFolder(ctx, dest, "op-3", "../escape"); err == nil {
		t.Fatal("accepted a name that is not a beside folder")
	}
	for range 2 {
		got, err := CreateBesideFolder(ctx, dest, "op-3", name)
		if err != nil || got != (AppFolderSource{StorageID: "nfs-1", Directory: "team", Path: "media/" + name}) {
			t.Fatalf("beside = %+v %v", got, err)
		}
	}
	beside := filepath.Join(share, "team", "media", name)
	if _, err := os.Lstat(filepath.Join(beside, ".nex-restore-"+restoreTag("op-3"))); err != nil {
		t.Fatalf("the beside folder is not marked as the operation's: %v", err)
	}
	if readFolderFile(t, filepath.Join(beside, "photo.jpg")) != "restored" || readFolderFile(t, filepath.Join(share, "team", "media", "photos", "photo.jpg")) != "current" {
		t.Fatal("the beside folder does not hold the restored copy next to the original")
	}
	if next, err := BesideFolderName(ctx, dest, date); err != nil || next != "photos.restored-2026-11-14-3" {
		t.Fatalf("next beside name = %q %v", next, err)
	}
	// Another restore of the same folder that picked the same name neither takes nor removes it.
	if err := StageAppFolder(ctx, dest, "op-4", bytes.NewReader(stream), sum.SHA256, sum.Bytes); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateBesideFolder(ctx, dest, "op-4", name); err == nil {
		t.Fatal("a second restore took the first one's beside folder")
	}
	if err := RemoveStagedAppFolder(ctx, dest, "op-4"); err != nil || readFolderFile(t, filepath.Join(beside, "photo.jpg")) != "restored" {
		t.Fatalf("a second restore's rollback removed the first one's folder: %v", err)
	}

	// Settling keeps the folder and removes only the mark.
	for range 2 {
		if err := SettleBesideFolder(ctx, dest, "op-3", name); err != nil {
			t.Fatal(err)
		}
	}
	if entries, err := os.ReadDir(beside); err != nil || len(entries) != 1 || entries[0].Name() != "photo.jpg" {
		t.Fatalf("settled beside folder = %v %v", entries, err)
	}
	if readFolderFile(t, filepath.Join(share, "team", "media", "photos.restored-2026-11-14", "keep.jpg")) != "earlier" {
		t.Fatal("removed an earlier restore")
	}
	if _, err := BesideFolderName(ctx, AppFolderSource{Volume: appFolderTestVolume}, date); err == nil {
		t.Fatal("a volume has no beside folder")
	}
}

func TestAppFolderMeasureAndFreeSpace(t *testing.T) {
	dir := appFolderTestVolumeDir(t, t.TempDir())
	writeTestFiles(t, map[string]string{filepath.Join(dir, "a"): "12345", filepath.Join(dir, "sub", "b"): "678"})
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	volume := AppFolderSource{Volume: appFolderTestVolume}
	if size, err := MeasureAppFolder(ctx, volume, 2*time.Second); err != nil || size != 8 {
		t.Fatalf("size = %d %v", size, err)
	}
	if _, err := MeasureAppFolder(ctx, volume, 0); !errors.Is(err, ErrAppFolderSizeUnknown) {
		t.Fatalf("a timed-out size = %v", err)
	}
	if free, err := AppFolderFreeSpace(ctx, volume); err != nil || free == 0 {
		t.Fatalf("free = %d %v", free, err)
	}
	// A volume not made yet is measured on Docker's volumes folder, and the check never makes it.
	oldRoot := appVolumesRoot
	appVolumesRoot = t.TempDir()
	t.Cleanup(func() { appVolumesRoot = oldRoot })
	appVolumeDir = func(_ context.Context, name string, create bool) (string, error) {
		if create {
			t.Fatal("the free-space check made a volume")
		}
		return "", errors.New("Error: No such volume: " + name)
	}
	if free, err := AppFolderFreeSpace(ctx, volume); err != nil || free == 0 {
		t.Fatalf("free for a volume not made yet = %d %v", free, err)
	}
	appFolderTestShares(t)
	if free, err := AppFolderFreeSpace(ctx, AppFolderSource{StorageID: "nfs-1", Path: "not/made/yet"}); err != nil || free == 0 {
		t.Fatalf("share free = %d %v", free, err)
	}
}

func TestAppFolderStepsWaitForABusyFolder(t *testing.T) {
	appFolderTestVolumeDir(t, t.TempDir())
	ctx := context.Background()
	volume := AppFolderSource{Volume: appFolderTestVolume}
	appVolumeWriting.Store(appFolderTestVolume, true)
	defer appVolumeWriting.Delete(appFolderTestVolume)
	if _, err := ReadAppFolder(ctx, volume, true, io.Discard); !errors.Is(err, ErrAppVolumeBusy) {
		t.Errorf("read = %v", err)
	}
	if err := StageAppFolder(ctx, volume, "op-4", bytes.NewReader(nil), "", 0); !errors.Is(err, ErrAppVolumeBusy) {
		t.Errorf("stage = %v", err)
	}
	for label, step := range map[string]func(context.Context, AppFolderSource, string) error{"swap": SwapAppFolder, "unstage": RemoveStagedAppFolder, "drop": DropRetainedAppFolder} {
		if err := step(ctx, volume, "op-4"); !errors.Is(err, ErrAppVolumeBusy) {
			t.Errorf("%s = %v", label, err)
		}
	}
}

// A beside folder is only ever one the operation made: a folder with that name that is not the
// operation's is never replaced, taken or removed, even when the operation's stage failed.
func TestAppFolderBesideFolderNeverTakesAnotherFolder(t *testing.T) {
	stream, sum := appFolderTestStream(t, map[string]string{"photo.jpg": "restored"})
	ctx := context.Background()
	media := filepath.Join(storageMountRoot, "nfs-1", "media")
	dest := AppFolderSource{StorageID: "nfs-1", Path: "media/photos"}
	name := "photos.restored-2026-11-14"
	foreign := filepath.Join(media, name)
	writeTestFiles(t, map[string]string{filepath.Join(media, "photos", "photo.jpg"): "current"})

	// The name was recorded, the stage failed, and someone else made the folder meanwhile.
	if err := StageAppFolder(ctx, dest, "op-6", bytes.NewReader(stream), strings.Repeat("0", 64), sum.Bytes); err == nil {
		t.Fatal("staged a mismatched stream")
	}
	writeTestFiles(t, map[string]string{filepath.Join(foreign, "mine.jpg"): "operator"})
	if _, err := CreateBesideFolder(ctx, dest, "op-6", name); err == nil {
		t.Fatal("took a folder the operation did not make")
	}

	// An empty folder with the name is not replaced by the restored copy.
	os.Remove(filepath.Join(foreign, "mine.jpg"))
	if err := StageAppFolder(ctx, dest, "op-6", bytes.NewReader(stream), sum.SHA256, sum.Bytes); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateBesideFolder(ctx, dest, "op-6", name); err == nil {
		t.Fatal("replaced an empty folder with the restored copy")
	}
	if entries, err := os.ReadDir(foreign); err != nil || len(entries) != 0 {
		t.Fatalf("the empty folder changed: %v %v", entries, err)
	}
	os.Remove(foreign)

	// A create a crash interrupted after claiming the name finishes on a re-run.
	if err := os.Mkdir(foreign, 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFiles(t, map[string]string{filepath.Join(foreign, ".nex-restore-"+restoreTag("op-6")): ""})
	if _, err := CreateBesideFolder(ctx, dest, "op-6", name); err != nil || readFolderFile(t, filepath.Join(foreign, "photo.jpg")) != "restored" {
		t.Fatalf("interrupted create = %v", err)
	}
	if _, err := os.Lstat(filepath.Join(media, "photos.nex-stage-"+restoreTag("op-6"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the stage was left after the create")
	}
}

// A missing data folder is never read as an empty one when a restore's working folders show it
// was moved aside: a move would otherwise copy nothing and remove the volume with its contents.
func TestAppFolderReadRefusesAFolderAnInterruptedSwapMovedAside(t *testing.T) {
	ctx := context.Background()
	parent := t.TempDir()
	dir := appFolderTestVolumeDir(t, parent)
	writeTestFiles(t, map[string]string{filepath.Join(dir, "db"): "data"})
	if err := os.Rename(dir, dir+".nex-prev-"+restoreTag("op-1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir+".nex-stage-"+restoreTag("op-1"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAppFolder(ctx, AppFolderSource{Volume: appFolderTestVolume}, false, io.Discard); err == nil {
		t.Fatal("read a volume without its data folder as empty")
	}
	if _, err := ReadAppVolume(ctx, appFolderTestVolume, io.Discard); err == nil {
		t.Fatal("moved a volume without its data folder as empty")
	}
	if _, err := MeasureAppFolder(ctx, AppFolderSource{Volume: appFolderTestVolume}, time.Second); err == nil {
		t.Fatal("measured a volume without its data folder as empty")
	}
	// A volume Docker does not have is still an empty archive.
	appVolumeDir = func(_ context.Context, name string, _ bool) (string, error) {
		return "", errors.New("Error: No such volume: " + name)
	}
	if got, err := ReadAppFolder(ctx, AppFolderSource{Volume: appFolderTestVolume}, false, io.Discard); err != nil || got.Files != 0 {
		t.Fatalf("volume never made = %+v %v", got, err)
	}

	share := appFolderTestShares(t)
	src := AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/DATA"}
	if got, err := ReadAppFolder(ctx, src, false, io.Discard); err != nil || got.Files != 0 {
		t.Fatalf("share folder never made = %+v %v", got, err)
	}
	if err := os.MkdirAll(filepath.Join(share, "nex/apps", appsTestApp, "DATA.nex-prev-"+restoreTag("op-1")), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAppFolder(ctx, src, false, io.Discard); err == nil {
		t.Fatal("read a share folder an interrupted swap moved aside as empty")
	}
}

func TestAppFolderStoppedReadFailsWhenAFileGrowsOrIsRewritten(t *testing.T) {
	dir := appFolderTestVolumeDir(t, t.TempDir())
	file := filepath.Join(dir, "app.db")
	for label, change := range map[string]func(){
		"grows": func() {
			f, _ := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
			f.WriteString("more")
			f.Close()
		},
		"rewritten": func() {
			os.WriteFile(file, []byte("other"), 0640)
			later := time.Now().Add(time.Minute)
			os.Chtimes(file, later, later)
		},
	} {
		writeTestFiles(t, map[string]string{file: "start"})
		w := &onHeader{entry: "app.db", change: change}
		if _, err := ReadAppFolder(context.Background(), AppFolderSource{Volume: appFolderTestVolume}, false, w); err == nil {
			t.Errorf("%s: a stopped read accepted a file that changed", label)
		}
	}
}

// countingReader counts what staging took from the stream.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func TestAppFolderStageStopsAtTheExpectedSize(t *testing.T) {
	stream, sum := appFolderTestStream(t, map[string]string{"big.bin": strings.Repeat("x", 1<<20)})
	dest := AppFolderSource{StorageID: "nfs-1", Path: "restored"}
	const want = 4096
	r := &countingReader{r: bytes.NewReader(stream)}
	if err := StageAppFolder(context.Background(), dest, "op-7", r, sum.SHA256, want); err == nil {
		t.Fatal("staged an oversized stream")
	}
	if r.n > want+1 {
		t.Fatalf("staging read %d bytes of a stream expected to be %d", r.n, want)
	}
	if _, err := os.Lstat(filepath.Join(storageMountRoot, "nfs-1", "restored.nex-stage-"+restoreTag("op-7"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the stage was left")
	}
}

// paxSparseStream is an archive holding db.sqlite as a GNU sparse file (PAX format 1.0), which
// tar.Writer cannot write: its extended header is written as a file, then marked as one.
func paxSparseStream(t *testing.T) []byte {
	t.Helper()
	var pax string
	for _, record := range []string{"GNU.sparse.major=1", "GNU.sparse.minor=0", "GNU.sparse.name=db.sqlite", "GNU.sparse.realsize=4"} {
		n := len(record) + 3
		if len(strconv.Itoa(n))+len(record)+2 > n {
			n++
		}
		pax += strconv.Itoa(n) + " " + record + "\n"
	}
	sparseMap := []byte("1\n0\n4\n")
	data := append(append(sparseMap, make([]byte, 512-len(sparseMap))...), "data"...)
	var stream bytes.Buffer
	tw := tar.NewWriter(&stream)
	for _, entry := range []struct {
		name string
		body []byte
	}{{"PaxHeaders/db.sqlite", []byte(pax)}, {"db.sqlite", data}} {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Typeflag: tar.TypeReg, Mode: 0600, Size: int64(len(entry.body)),
			Uid: os.Getuid(), Gid: os.Getgid(), Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	b := stream.Bytes()
	b[156] = tar.TypeXHeader
	copy(b[148:156], "        ")
	var sum int
	for _, c := range b[:512] {
		sum += int(c)
	}
	copy(b[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

// A restore stream holding a sparse file, which ReadAppFolder never writes, is refused and its
// stage removed; so is a hard link or a device.
func TestAppFolderStageRefusesSparseAndIrregularEntries(t *testing.T) {
	share := appFolderTestShares(t)
	dest := AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/DATA"}
	folder := filepath.Join(share, "nex/apps", appsTestApp, "DATA")
	streams := map[string][]byte{"pax sparse": paxSparseStream(t)}
	for label, header := range map[string]*tar.Header{
		"hard link": {Name: "db.sqlite", Typeflag: tar.TypeLink, Linkname: "other", Mode: 0600},
		"device":    {Name: "dev", Typeflag: tar.TypeChar, Mode: 0600},
	} {
		var stream bytes.Buffer
		tw := tar.NewWriter(&stream)
		if err := errors.Join(tw.WriteHeader(header), tw.Close()); err != nil {
			t.Fatal(label, err)
		}
		streams[label] = stream.Bytes()
	}
	for label, stream := range streams {
		sum := sha256.Sum256(stream)
		err := StageAppFolder(context.Background(), dest, "op-1", bytes.NewReader(stream), hex.EncodeToString(sum[:]), int64(len(stream)))
		if err == nil {
			t.Errorf("%s: staged", label)
		}
		if _, statErr := os.Lstat(folder + ".nex-stage-" + restoreTag("op-1")); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("%s: the stage was left: %v", label, statErr)
		}
	}
}

// A share folder inside a folder a restore moved aside is missing, not empty.
func TestAppFolderReadRefusesAFolderWhoseParentAnInterruptedSwapMovedAside(t *testing.T) {
	ctx := context.Background()
	share := appFolderTestShares(t)
	src := AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/DATA/movies"}
	if err := os.MkdirAll(filepath.Join(share, "nex/apps", appsTestApp, "DATA.nex-prev-"+restoreTag("op-1"), "movies"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAppFolder(ctx, src, false, io.Discard); err == nil || !strings.Contains(err.Error(), "folder above it") {
		t.Fatalf("read a share folder whose parent was moved aside as empty: %v", err)
	}
	if _, err := MeasureAppFolder(ctx, src, time.Second); err == nil {
		t.Fatal("measured a share folder whose parent was moved aside as empty")
	}
	// Without a restore's working folder it is a folder never made.
	if err := os.Rename(filepath.Join(share, "nex/apps", appsTestApp, "DATA.nex-prev-"+restoreTag("op-1")), filepath.Join(share, "nex/apps", appsTestApp, "other")); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadAppFolder(ctx, src, false, io.Discard); err != nil || got.Files != 0 {
		t.Fatalf("share folder never made = %+v %v", got, err)
	}
}

// Removing the stage of a folder that was never staged, in a volume Docker does not have or under a
// share folder never made, does nothing.
func TestAppFolderRemoveStageOfAFolderNeverStaged(t *testing.T) {
	ctx := context.Background()
	appFolderTestShares(t)
	if err := RemoveStagedAppFolder(ctx, AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/DATA"}, "op-1"); err != nil {
		t.Fatalf("remove stage under a share folder never made: %v", err)
	}
	restore := appVolumeDir
	appVolumeDir = func(_ context.Context, name string, _ bool) (string, error) {
		return "", errors.New("Error: No such volume: " + name)
	}
	t.Cleanup(func() { appVolumeDir = restore })
	if err := RemoveStagedAppFolder(ctx, AppFolderSource{Volume: appFolderTestVolume}, "op-1"); err != nil {
		t.Fatalf("remove stage in a volume never made: %v", err)
	}
}

// The folders a restore's stage made go when the restore rolls back: once the stage is removed, the
// folder, if empty, goes with the folders above it that it left empty, up to its top folder. A
// folder that holds anything, and the folder above it, stay.
func TestAppFolderExistsAndRemoveEmptyAfterTheStageIsRemoved(t *testing.T) {
	stream, sum := appFolderTestStream(t, map[string]string{"settings.xml": "restored"})
	ctx := context.Background()
	share := filepath.Join(storageMountRoot, "nfs-1")
	fresh := AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/NEW"}
	if there, err := AppFolderExists(ctx, fresh); err != nil || there {
		t.Fatalf("a folder never made exists = %v %v", there, err)
	}
	if err := StageAppFolder(ctx, fresh, "op-3", bytes.NewReader(stream), sum.SHA256, sum.Bytes); err != nil {
		t.Fatal(err)
	}
	if err := RemoveEmptyAppFolder(ctx, fresh, "op-3"); err == nil {
		t.Fatal("removed a folder whose restore is not undone")
	}
	if err := RemoveStagedAppFolder(ctx, fresh, "op-3"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := RemoveEmptyAppFolder(ctx, fresh, "op-3"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(share, "nex/apps", appsTestApp)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the application's folder was left: %v", err)
	}
	if _, err := os.Stat(filepath.Join(share, "nex/apps")); err != nil {
		t.Fatalf("the top folder was removed: %v", err)
	}

	// Kept data beside it keeps the application's folder; a folder that holds anything stays.
	kept := filepath.Join(share, "nex/apps", appsTestApp, "DATA", "db.sqlite")
	writeTestFiles(t, map[string]string{kept: "kept"})
	if err := os.Mkdir(filepath.Join(share, "nex/apps", appsTestApp, "NEW"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := RemoveEmptyAppFolder(ctx, fresh, "op-3"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveEmptyAppFolder(ctx, AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/DATA"}, "op-3"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(share, "nex/apps", appsTestApp, "NEW")); !errors.Is(err, os.ErrNotExist) || readFolderFile(t, kept) != "kept" {
		t.Fatalf("after removing beside kept data: %v, kept %q", err, readFolderFile(t, kept))
	}

	// A share folder an unfinished restore moved aside is neither there nor missing.
	if err := os.Rename(filepath.Join(share, "nex/apps", appsTestApp, "DATA"), filepath.Join(share, "nex/apps", appsTestApp, "DATA.nex-prev-"+restoreTag("op-9"))); err != nil {
		t.Fatal(err)
	}
	if _, err := AppFolderExists(ctx, AppFolderSource{StorageID: "nfs-1", Path: "nex/apps/" + appsTestApp + "/DATA"}); err == nil {
		t.Fatal("a folder moved aside read as missing")
	}

	// A volume: removed through Docker only once empty.
	dir := appFolderTestVolumeDir(t, t.TempDir())
	volume := AppFolderSource{Volume: appFolderTestVolume}
	var removed []string
	oldDocker := Docker
	Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		removed = append(removed, strings.Join(args, " "))
		return nil, nil
	}
	t.Cleanup(func() { Docker = oldDocker })
	writeTestFiles(t, map[string]string{filepath.Join(dir, "settings.xml"): "kept"})
	if there, err := AppFolderExists(ctx, volume); err != nil || !there {
		t.Fatalf("a volume exists = %v %v", there, err)
	}
	if err := RemoveEmptyAppFolder(ctx, volume, "op-3"); err != nil || len(removed) != 0 {
		t.Fatalf("a volume that holds data: %v, %v", err, removed)
	}
	if err := os.Remove(filepath.Join(dir, "settings.xml")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveEmptyAppFolder(ctx, volume, "op-3"); err != nil || len(removed) != 1 || removed[0] != "volume rm "+appFolderTestVolume {
		t.Fatalf("an empty volume: %v, %v", err, removed)
	}
	// Docker says a volume is missing in two ways; a Swarm manager also looks among cluster volumes.
	for _, answer := range []string{"Error: No such volume: %s", "Error response from daemon: volume %s not found"} {
		appVolumeDir = func(_ context.Context, name string, _ bool) (string, error) {
			return "", fmt.Errorf(answer, name)
		}
		if there, err := AppFolderExists(ctx, volume); err != nil || there {
			t.Fatalf("%q: a volume never made exists = %v %v", answer, there, err)
		}
		if err := RemoveEmptyAppFolder(ctx, volume, "op-3"); err != nil {
			t.Fatalf("%q: %v", answer, err)
		}
	}
}
