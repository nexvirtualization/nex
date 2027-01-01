// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func requireQemuNBD(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"qemu-img", "qemu-io", "qemu-nbd"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable", tool)
		}
	}
}

func TestBackupMapKeepsDataPastRegionLimit(t *testing.T) {
	const size = 2*maxBackupRegions + 1
	var raw bytes.Buffer
	raw.Grow(size * 42)
	raw.WriteByte('[')
	for i := range size {
		if i > 0 {
			raw.WriteByte(',')
		}
		fmt.Fprintf(&raw, `{"start":%d,"length":1,"zero":%t}`, i, i%2 != 0)
	}
	raw.WriteByte(']')
	regions, err := readDiskMap(&raw, size, false)
	if err != nil || len(regions) != maxBackupRegions || regions[len(regions)-1] != (BackupRegion{size - 3, 3}) {
		t.Fatalf("fragmented disk read plan: %d regions, %v", len(regions), err)
	}
}

func qemuTool(t *testing.T, dir, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return string(out)
}

func TestBackupReaderHoldsSnapshotLockAfterCoreClosesItsFile(t *testing.T) {
	requireQemuNBD(t)
	dir := t.TempDir()
	disk := BackupDiskSource{Source: filepath.Join(dir, "disk"), Bytes: 8 << 20}
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", disk.Source, "8M")
	lock, err := managedSnapshotLock(t.Context(), dir, "vm", syscall.LOCK_SH)
	if err != nil {
		t.Fatal(err)
	}
	disk.lock = lock
	reader, err := openNBDExport(t.Context(), disk, disk.Bytes)
	// A crash closes Core's descriptor without explicitly unlocking the file.
	lock.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(reader.clients) < 2 {
		t.Error("large capture did not open parallel readers")
	}
	other, err := tryManagedSnapshotOperationLock(t.Context(), dir, "vm")
	if err == nil {
		managedSnapshotUnlock(other)
		t.Error("another operation acquired the lock while qemu-nbd was reading")
	}
	if err := reader.close(); err != nil {
		t.Fatal(err)
	}
	other, err = tryManagedSnapshotOperationLock(t.Context(), dir, "vm")
	if err != nil {
		t.Fatal(err)
	}
	managedSnapshotUnlock(other)
}

// A frozen disk is backed up against its block index: a full, then increments holding only the
// blocks that changed (zeroed blocks included), each restoring to the disk exactly through its
// chain, and an unchanged disk writing an empty delta. Nothing is read from the repository.
func TestIndexedCaptureWritesOnlyChangedBlocks(t *testing.T) {
	requireQemuNBD(t)
	ctx := context.Background()
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state"))
	disk := filepath.Join(root, "disk.qcow2")
	const size = 64<<20 + 4096 // a short last block
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", disk, "67112960")
	qemuTool(t, "", "qemu-io", "-c", "write -P 1 0 16M", "-c", "write -P 2 32M 1M", "-c", "write -P 3 64M 4k", disk)
	source := BackupDiskSource{Target: "vda", Source: disk, Bytes: size}
	repo := filepath.Join(root, "repo")
	capture := func(point, parent string, changed []BackupRegion) string {
		t.Helper()
		dir := filepath.Join(repo, point)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "vda.qcow2")
		c := IndexedCapture{VMID: "vm", Scope: "repo job folder", Index: parent, Point: point, Disk: source,
			Dest: testBackupStream(t, path), Changed: changed}
		if parent != "" {
			c.Backing = "../" + parent + "/vda.qcow2"
		}
		if err := e.CaptureIndexedDisk(ctx, c); err != nil {
			t.Fatalf("capture %s: %v", point, err)
		}
		qemuTool(t, "", "qemu-img", "check", "-q", path)
		qemuTool(t, "", "qemu-img", "compare", "-f", "qcow2", "-F", "qcow2", path, disk)
		return path
	}
	full := capture("p0", "", nil)
	if info, _ := os.Stat(full); info.Size() < 17<<20 {
		t.Fatalf("full holds %d bytes", info.Size())
	}
	if !e.HasBackupIndex("vm", "repo job folder", "p0", []BackupDiskSource{source}) {
		t.Fatal("full saved no index")
	}

	qemuTool(t, "", "qemu-io", "-c", "write -P 7 1M 64k", "-c", "write -z 4M 128k", "-c", "write -P 9 64M 4k", disk)
	delta := capture("p1", "p0", nil)
	if info, _ := os.Stat(delta); info.Size() > 1<<20 {
		t.Fatalf("increment holds %d bytes", info.Size())
	}

	// The same write again changes nothing.
	qemuTool(t, "", "qemu-io", "-c", "write -P 7 1M 64k", disk)
	empty := capture("p2", "p1", nil)
	// Compared field by field: newer qemu-img versions add fields to each extent.
	var extents []struct {
		Start, Length       int64
		Present, Zero, Data bool
	}
	out := qemuTool(t, "", "qemu-img", "map", "--output=json", detachedImage(empty))
	if err := json.Unmarshal([]byte(out), &extents); err != nil || len(extents) != 1 || extents[0].Start != 0 ||
		extents[0].Length != 67112960 || extents[0].Present || !extents[0].Zero || extents[0].Data {
		t.Fatalf("unchanged disk wrote data: %s (%v)", out, err)
	}
	// Regions the caller names are widened to whole blocks.
	qemuTool(t, "", "qemu-io", "-c", "write -P 5 8M 64k", disk)
	capture("p3", "p2", []BackupRegion{{8<<20 + 100, 10}})
	if err := e.CaptureIndexedDisk(ctx, IndexedCapture{VMID: "vm", Scope: "other", Index: "p3", Point: "x", Disk: source, Backing: "../p3/vda.qcow2", Dest: testBackupStream(t, filepath.Join(root, "bad"))}); err == nil {
		t.Fatal("a capture used another scope's index")
	}
	if err := e.RetireBackupIndexes("vm", "repo job folder", "p3", nil); err != nil {
		t.Fatal(err)
	}
	if e.HasBackupIndex("vm", "repo job folder", "p2", []BackupDiskSource{source}) || !e.HasBackupIndex("vm", "repo job folder", "p3", []BackupDiskSource{source}) {
		t.Fatal("retirement kept the wrong index")
	}
}

// Reject any access the upload cannot serve, including a second write to a
// cluster or a header before the end of the stream.
type testImageStream struct {
	file *os.File
	next int64
}

func testBackupStream(t *testing.T, path string) *testImageStream {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return &testImageStream{file: f, next: backupIndexBlock}
}

func (w *testImageStream) WriteAt(p []byte, offset int64) (int, error) {
	switch {
	case offset == 0 && w.next > backupIndexBlock && len(p) == backupIndexBlock:
		w.next = -1
	case offset == w.next && len(p) == backupIndexBlock:
		w.next += int64(len(p))
	default:
		return 0, errors.New("unexpected write in backup stream")
	}
	return w.file.WriteAt(p, offset)
}

func TestStreamedBackupImages(t *testing.T) {
	requireQemuNBD(t)
	for _, tc := range []struct {
		name   string
		size   int64
		writes []string
	}{
		{"empty", 8 << 20, nil},
		{"full", 8 << 20, []string{"write -P 5 0 8M"}},
		{"striped", 22<<20 + 512, []string{"write -P 1 0 3M", "write -P 2 3M 8M", "write -P 3 12M 10M", "write -P 4 22M 512"}},
		{"fragmented", 1025 << 20, []string{"write -P 4 8k 4k", "write -P 8 511M 2M", "write -P 7 1024M 64k"}},
		{"odd", backupIndexBlock + 512, []string{"write -P 6 64k 512"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src, dest := filepath.Join(dir, "disk"), filepath.Join(dir, "backup")
			qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", src, strconv.FormatInt(tc.size, 10))
			for _, write := range tc.writes {
				qemuTool(t, "", "qemu-io", "-c", write, src)
			}
			e := NewManaged(filepath.Join(dir, "state"))
			stream := testBackupStream(t, dest)
			c := IndexedCapture{VMID: "vm", Scope: "scope", Point: "point", Disk: BackupDiskSource{Target: "vda", Source: src, Bytes: tc.size}, Dest: stream}
			if err := e.CaptureIndexedDisk(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			info, err := stream.file.Stat()
			if err != nil || stream.next != -1 || info.Size() > BackupImageMaxBytes(tc.size) {
				t.Fatalf("incomplete or oversized upload: %v, %v", info, err)
			}
			qemuTool(t, "", "qemu-img", "check", "-q", dest)
			qemuTool(t, "", "qemu-img", "compare", "-f", "qcow2", "-F", "qcow2", dest, src)
		})
	}
}

type discardImageData struct{}

func (discardImageData) WriteAt(data []byte, _ int64) (int, error) { return len(data), nil }

// Fill enough clusters to cross both L2 and refcount block boundaries.
// The sparse metadata check catches missing or leaked clusters without 2 GiB of I/O.
func TestBackupImageRefcountBoundary(t *testing.T) {
	requireQemuNBD(t)
	meta, err := os.CreateTemp(t.TempDir(), "check")
	if err != nil {
		t.Fatal(err)
	}
	defer meta.Close()
	image := backupImage{dst: discardImageData{}, metadata: meta, next: backupIndexBlock, current: -1}
	block := make([]byte, backupIndexBlock)
	const size = 2 << 30
	for i := range backupIndexBlocks(size) {
		if err := image.block(i, block, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := image.finish(t.Context(), size, ""); err != nil {
		t.Fatal(err)
	}
	if info, err := meta.Stat(); err != nil || info.Size() != BackupImageMaxBytes(size) {
		t.Fatalf("full image did not match advertised size: %v %v", info, err)
	}
}

type cancelledImageWrite struct {
	*testImageStream
	cancel context.CancelFunc
}

func (w cancelledImageWrite) WriteAt(p []byte, off int64) (int, error) {
	w.cancel()
	return w.testImageStream.WriteAt(p, off)
}

type shortImageWrite struct{ *testImageStream }

func (w shortImageWrite) WriteAt(p []byte, off int64) (int, error) {
	if off != 0 {
		return len(p) - 1, nil
	}
	return w.testImageStream.WriteAt(p, off)
}

func TestIncompleteImageGetsNoHeaderOrIndex(t *testing.T) {
	requireQemuNBD(t)
	dir := t.TempDir()
	disk := BackupDiskSource{Target: "vda", Source: filepath.Join(dir, "src"), Bytes: 8 << 20}
	qemuTool(t, "", "qemu-img", "create", "-q", "-f", "qcow2", disk.Source, "8M")
	qemuTool(t, "", "qemu-io", "-c", "write -P 1 0 8M", disk.Source)
	e := NewManaged(filepath.Join(dir, "state"))
	for _, failure := range []string{"write", "cancel", "check"} {
		t.Run(failure, func(t *testing.T) {
			stream := testBackupStream(t, filepath.Join(dir, failure))
			c := IndexedCapture{VMID: "vm", Scope: "s", Point: "p", Disk: disk, Dest: stream}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := io.ErrShortWrite
			if failure == "write" {
				c.Dest = shortImageWrite{stream}
			} else if failure == "cancel" {
				c.Dest = cancelledImageWrite{stream, cancel}
				want = context.Canceled
			} else {
				tool, err := exec.LookPath("qemu-img")
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv("REAL_IMG", tool)
				fakeCommand(t, "qemu-img", `if [ "$1" = check ]; then exit 1; fi
exec "$REAL_IMG" "$@"`)
				want = nil
			}
			err := e.CaptureIndexedDisk(ctx, c)
			if failure == "cancel" && stream.next != 2*backupIndexBlock {
				t.Errorf("writes continued after cancellation, next offset %d", stream.next)
			}
			if err == nil || want != nil && !errors.Is(err, want) || stream.next < 0 || e.HasBackupIndex("vm", "s", "p", []BackupDiskSource{disk}) {
				t.Fatalf("after failed %s, next offset %d, error %v", failure, stream.next, err)
			}
		})
	}
}

func TestReadDiskMapRejectsMalformedJSON(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		size int64
		held bool
	}{
		{"empty-input", "", 65536, false},
		{"not-array", `{"start":0,"length":65536,"zero":false}`, 65536, false},
		{"truncated-json", `[{"start":0,"length":65536,"zero":false`, 65536, false},
		{"trailing-garbage", `[{"start":0,"length":65536,"zero":false}] trailing`, 65536, false},
		{"gap-in-extents", `[{"start":0,"length":4096,"zero":false},{"start":8192,"length":57344,"zero":false}]`, 65536, false},
		{"zero-length", `[{"start":0,"length":0,"zero":false},{"start":0,"length":65536,"zero":false}]`, 65536, false},
		{"negative-length", `[{"start":0,"length":-1,"zero":false}]`, 65536, false},
		{"oversized-extent", `[{"start":0,"length":131072,"zero":false}]`, 65536, false},
		{"short-total", `[{"start":0,"length":32768,"zero":false}]`, 65536, false},
		{"missing-present-when-held", `[{"start":0,"length":65536,"zero":false}]`, 65536, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := readDiskMap(strings.NewReader(tc.raw), tc.size, tc.held); err == nil {
				t.Fatalf("accepted malformed disk map %q: %v", tc.raw, got)
			}
		})
	}
}

func TestDetachedImageSelectsDriver(t *testing.T) {
	for _, tc := range []struct {
		path   string
		driver string
	}{
		{"/var/lib/nex/images/disk.qcow2", "file"},
		{"/dev/vg-shared/vm-disk", "host_device"},
	} {
		got := detachedImage(tc.path)
		if !strings.HasPrefix(got, "json:") {
			t.Fatalf("detachedImage(%q) = %q, missing json: prefix", tc.path, got)
		}
		var parsed struct {
			Driver  string `json:"driver"`
			Backing any    `json:"backing"`
			File    struct {
				Driver   string `json:"driver"`
				Filename string `json:"filename"`
			} `json:"file"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(got, "json:")), &parsed); err != nil {
			t.Fatalf("detachedImage(%q) invalid JSON %q: %v", tc.path, got, err)
		}
		if parsed.Driver != "qcow2" || parsed.Backing != nil || parsed.File.Driver != tc.driver || parsed.File.Filename != tc.path {
			t.Fatalf("detachedImage(%q) = %+v, want driver=%s", tc.path, parsed, tc.driver)
		}
	}
}

func TestHasBackupIndexStreamVerifiesIntegrity(t *testing.T) {
	e := NewManaged(t.TempDir())
	disk := BackupDiskSource{Target: "vda", Bytes: 2 << 20}
	path := e.backupIndexPath("vm", "scope", "point", disk.Target)
	idx := newBackupIndex(disk.Bytes)
	copy(idx.sum(0), []byte("0123456789abcdef"))
	if err := idx.save(path); err != nil {
		t.Fatal(err)
	}
	if !e.HasBackupIndex("vm", "scope", "point", []BackupDiskSource{disk}) {
		t.Fatal("valid index rejected")
	}
	if e.HasBackupIndex("vm", "scope", "point", []BackupDiskSource{{Target: "vda", Bytes: disk.Bytes + backupIndexBlock}}) {
		t.Fatal("wrong disk size accepted")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a byte in the digest body and confirm streaming verification catches it.
	corrupt := append([]byte(nil), raw...)
	corrupt[len(backupIndexMagic)+8] ^= 0xff
	if err := os.WriteFile(path, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	if e.HasBackupIndex("vm", "scope", "point", []BackupDiskSource{disk}) {
		t.Fatal("corrupted index accepted")
	}
	// Truncate the index file and confirm rejection.
	if err := os.WriteFile(path, raw[:len(raw)-1], 0600); err != nil {
		t.Fatal(err)
	}
	if e.HasBackupIndex("vm", "scope", "point", []BackupDiskSource{disk}) {
		t.Fatal("truncated index accepted")
	}
}
