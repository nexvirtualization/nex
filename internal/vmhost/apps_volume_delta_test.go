// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const deltaSrc, deltaDst = "nex-111111111111-src", "nex-111111111111-dst"

// deltaVolumes points deltaSrc and deltaDst at two empty folders.
func deltaVolumes(t *testing.T) (src, dst string) {
	t.Helper()
	src, dst = filepath.Join(t.TempDir(), "_data"), filepath.Join(t.TempDir(), "_data")
	for _, dir := range []string{src, dst} {
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}
	restore := appVolumeDir
	appVolumeDir = func(_ context.Context, name string, _ bool) (string, error) {
		if name == deltaDst {
			return dst, nil
		}
		return src, nil
	}
	t.Cleanup(func() { appVolumeDir = restore })
	return src, dst
}

func deltaWrite(t *testing.T, name, text string, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(name, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

// deltaCopy brings deltaDst up to date with deltaSrc, as a move does, and returns what each side
// reported and the stream.
func deltaCopy(t *testing.T, compare string) (read, wrote protocol.AppVolumeCopy, stream []byte) {
	t.Helper()
	ctx := context.Background()
	list, err := ListAppVolume(ctx, deltaDst, compare == protocol.AppVolumeCompareContent)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if read, err = ReadAppVolumeDelta(ctx, protocol.AppVolumeDeltaRequest{Volume: deltaSrc, Compare: compare, List: list}, &b); err != nil {
		t.Fatal(err)
	}
	if read.Bytes != int64(b.Len()) {
		t.Fatalf("read %+v, streamed %d bytes", read, b.Len())
	}
	wrote, err = WriteAppVolumeDelta(ctx, deltaDst, bytes.NewReader(b.Bytes()))
	if err != nil || wrote.SHA256 != read.SHA256 || wrote.Bytes != read.Bytes {
		t.Fatalf("wrote %+v %v, read %+v", wrote, err, read)
	}
	return read, wrote, b.Bytes()
}

// deltaTree is the tree summary of a volume as it is on disk.
func deltaTree(t *testing.T, name string) string {
	t.Helper()
	entries, err := ListAppVolume(context.Background(), name, true)
	if err != nil {
		t.Fatal(err)
	}
	return AppVolumeTree(entries)
}

func deltaSameTree(t *testing.T) {
	t.Helper()
	if src, dst := deltaTree(t, deltaSrc), deltaTree(t, deltaDst); src != dst {
		t.Fatal("the destination differs from the source")
	}
}

// deltaSent names the files a stream carries with their contents.
func deltaSent(t *testing.T, stream []byte) []string {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(stream))
	var sent []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return sent
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg && h.PAXRecords["NEX.keep"] != "1" {
			sent = append(sent, h.Name)
		}
	}
}

func deltaArchive(t *testing.T, headers ...*tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, h := range headers {
		h.Format = tar.FormatPAX
		if h.Uid == 0 && h.Gid == 0 {
			h.Uid, h.Gid = os.Getuid(), os.Getgid()
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		tw.Write(bytes.Repeat([]byte("x"), int(h.Size)))
	}
	tw.Close()
	return b.Bytes()
}

var deltaTime = time.Unix(1_700_000_000, 123_456_789)

func TestAppVolumeDeltaUnchangedTreeSendsOnlyKeeps(t *testing.T) {
	src, _ := deltaVolumes(t)
	big := strings.Repeat("contents of a large file ", 40_000)
	deltaWrite(t, filepath.Join(src, "db", "big.db"), big, deltaTime)
	deltaWrite(t, filepath.Join(src, "notes"), "notes", deltaTime)
	if _, _, stream := deltaCopy(t, protocol.AppVolumeCompareMetadata); len(deltaSent(t, stream)) != 2 {
		t.Fatalf("first copy sent %v", deltaSent(t, stream))
	}
	for _, compare := range []string{protocol.AppVolumeCompareMetadata, protocol.AppVolumeCompareContent} {
		read, wrote, stream := deltaCopy(t, compare)
		if sent := deltaSent(t, stream); len(sent) != 0 || bytes.Contains(stream, []byte("contents of a large file")) || read.Bytes > 16<<10 {
			t.Fatalf("%s: an unchanged tree sent %v in %d bytes", compare, sent, read.Bytes)
		}
		if compare == protocol.AppVolumeCompareContent && (read.Tree == "" || read.Tree != wrote.Tree) {
			t.Fatalf("tree read %q, written %q", read.Tree, wrote.Tree)
		}
	}
	deltaSameTree(t)
}

func TestAppVolumeDeltaMetadataSendsChangedFiles(t *testing.T) {
	for label, change := range map[string]func(t *testing.T, name string){
		"size": func(t *testing.T, name string) { deltaWrite(t, name, "changed!", deltaTime) },
		"mtime": func(t *testing.T, name string) {
			if err := os.Chtimes(name, deltaTime, deltaTime.Add(time.Nanosecond)); err != nil {
				t.Fatal(err)
			}
		},
		"mode": func(t *testing.T, name string) {
			if err := os.Chmod(name, 0600); err != nil {
				t.Fatal(err)
			}
		},
		"owner": func(t *testing.T, name string) {
			if os.Geteuid() != 0 {
				t.Skip("changing a file's owner needs root")
			}
			if err := os.Lchown(name, 1234, 1234); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(label, func(t *testing.T) {
			src, _ := deltaVolumes(t)
			deltaWrite(t, filepath.Join(src, "same"), "same", deltaTime)
			deltaWrite(t, filepath.Join(src, "file"), "file", deltaTime)
			deltaCopy(t, protocol.AppVolumeCompareMetadata)
			change(t, filepath.Join(src, "file"))
			if _, _, stream := deltaCopy(t, protocol.AppVolumeCompareMetadata); !slices.Equal(deltaSent(t, stream), []string{"file"}) {
				t.Fatalf("sent %v, want only the changed file", deltaSent(t, stream))
			}
			deltaSameTree(t)
		})
	}
}

func TestAppVolumeDeltaContentCatchesSameMetadata(t *testing.T) {
	src, dst := deltaVolumes(t)
	deltaWrite(t, filepath.Join(src, "data"), "aaaa", deltaTime)
	deltaCopy(t, protocol.AppVolumeCompareMetadata)
	deltaWrite(t, filepath.Join(src, "data"), "bbbb", deltaTime)

	if _, _, stream := deltaCopy(t, protocol.AppVolumeCompareMetadata); len(deltaSent(t, stream)) != 0 {
		t.Fatalf("metadata mode sent %v", deltaSent(t, stream))
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "data")); string(b) != "aaaa" {
		t.Fatalf("metadata mode wrote %q", b)
	}
	read, wrote, stream := deltaCopy(t, protocol.AppVolumeCompareContent)
	if !slices.Equal(deltaSent(t, stream), []string{"data"}) || read.Tree != wrote.Tree {
		t.Fatalf("content mode sent %v; tree read %q, written %q", deltaSent(t, stream), read.Tree, wrote.Tree)
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "data")); string(b) != "bbbb" {
		t.Fatalf("content mode wrote %q", b)
	}
	deltaSameTree(t)
}

func TestAppVolumeDeltaRemovesWhatIsGone(t *testing.T) {
	src, dst := deltaVolumes(t)
	deltaWrite(t, filepath.Join(src, "kept"), "kept", deltaTime)
	deltaWrite(t, filepath.Join(src, "gone"), "gone", deltaTime)
	deltaWrite(t, filepath.Join(src, "folder", "inner"), "inner", deltaTime)
	deltaWrite(t, filepath.Join(src, "to-link"), "file", deltaTime)
	if err := os.Symlink("kept", filepath.Join(src, "to-file")); err != nil {
		t.Fatal(err)
	}
	deltaCopy(t, protocol.AppVolumeCompareMetadata)

	for _, name := range []string{"gone", "folder", "to-link", "to-file"} {
		if err := os.RemoveAll(filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("kept", filepath.Join(src, "to-link")); err != nil {
		t.Fatal(err)
	}
	deltaWrite(t, filepath.Join(src, "to-file"), "now a file", deltaTime)
	deltaCopy(t, protocol.AppVolumeCompareMetadata)

	for _, name := range []string{"gone", "folder"} {
		if _, err := os.Lstat(filepath.Join(dst, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s was not removed: %v", name, err)
		}
	}
	if target, err := os.Readlink(filepath.Join(dst, "to-link")); err != nil || target != "kept" {
		t.Fatalf("to-link = %q %v", target, err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "to-file")); err != nil || string(b) != "now a file" {
		t.Fatalf("to-file = %q %v", b, err)
	}
	deltaSameTree(t)
}

func TestAppVolumeDeltaInterruptedWriteLeavesNoFinalFile(t *testing.T) {
	src, dst := deltaVolumes(t)
	big := strings.Repeat("x", 256<<10)
	deltaWrite(t, filepath.Join(src, "big"), big, deltaTime)
	ctx := context.Background()
	var stream bytes.Buffer
	if _, err := ReadAppVolumeDelta(ctx, protocol.AppVolumeDeltaRequest{Volume: deltaSrc, Compare: protocol.AppVolumeCompareMetadata}, &stream); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteAppVolumeDelta(ctx, deltaDst, bytes.NewReader(stream.Bytes()[:stream.Len()/2])); err == nil {
		t.Fatal("a stream cut inside a file was accepted")
	}
	if info, err := os.Stat(filepath.Join(dst, "big")); err == nil && info.Size() == int64(len(big)) && info.ModTime().Equal(deltaTime) {
		t.Fatal("the cut file looks complete")
	}
	if left, _ := filepath.Glob(filepath.Join(dst, ".nex-delta-*")); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
}

func TestAppVolumeDeltaKeepOfMissingFileFails(t *testing.T) {
	_, dst := deltaVolumes(t)
	deltaWrite(t, filepath.Join(dst, "short"), "abc", deltaTime)
	for _, name := range []string{"missing", "short"} {
		stream := deltaArchive(t,
			&tar.Header{Typeflag: tar.TypeDir, Name: "./", Mode: 0755},
			&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0644, PAXRecords: map[string]string{"NEX.keep": "1", "NEX.size": "5"}})
		if _, err := WriteAppVolumeDelta(context.Background(), deltaDst, bytes.NewReader(stream)); err == nil {
			t.Errorf("kept %s, which is not here at its size", name)
		}
	}
}

func TestAppVolumeDeltaTreeSummariesMatch(t *testing.T) {
	src, dst := deltaVolumes(t)
	deltaWrite(t, filepath.Join(src, "a", "b", "c", "deep"), "deep", deltaTime)
	deltaWrite(t, filepath.Join(src, "read-only", "file"), "file", deltaTime)
	if err := os.Chmod(filepath.Join(src, "read-only"), 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		os.Chmod(filepath.Join(src, "read-only"), 0755)
		os.Chmod(filepath.Join(dst, "read-only"), 0755)
	})
	for name, target := range map[string]string{"relative": "a/b", "absolute": "/etc/passwd", filepath.Join("a", "up"): "../read-only/file"} {
		if err := os.Symlink(target, filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	// The second copy keeps every file, and must still agree.
	for range 2 {
		read, wrote, _ := deltaCopy(t, protocol.AppVolumeCompareContent)
		if read.Tree == "" || read.Tree != wrote.Tree || wrote.Tree != deltaTree(t, deltaDst) || wrote.Tree != deltaTree(t, deltaSrc) {
			t.Fatalf("tree read %q, written %q, on disk %q", read.Tree, wrote.Tree, deltaTree(t, deltaDst))
		}
	}
	if info, err := os.Stat(filepath.Join(dst, "read-only")); err != nil || info.Mode().Perm() != 0555 {
		t.Fatalf("read-only = %v %v", info, err)
	}
}

func TestAppVolumeDeltaRefusesUnsafeNames(t *testing.T) {
	src, dst := deltaVolumes(t)
	outside := t.TempDir()
	deltaWrite(t, filepath.Join(src, "file"), "file", deltaTime)
	ctx := context.Background()
	for _, name := range []string{"../x", filepath.Join(outside, "x")} {
		list := []protocol.AppVolumeEntry{{Path: name, Type: "file", Size: 1}}
		if _, err := ReadAppVolumeDelta(ctx, protocol.AppVolumeDeltaRequest{Volume: deltaSrc, Compare: protocol.AppVolumeCompareMetadata, List: list}, io.Discard); err == nil {
			t.Errorf("a list naming %q was accepted", name)
		}
	}
	root := &tar.Header{Typeflag: tar.TypeDir, Name: "./", Mode: 0755}
	for label, stream := range map[string][]byte{
		"parent":   deltaArchive(t, root, &tar.Header{Typeflag: tar.TypeReg, Name: "../x", Mode: 0644, Size: 1}),
		"absolute": deltaArchive(t, root, &tar.Header{Typeflag: tar.TypeReg, Name: filepath.Join(outside, "x"), Mode: 0644, Size: 1}),
		"keep":     deltaArchive(t, root, &tar.Header{Typeflag: tar.TypeReg, Name: "../x", Mode: 0644, PAXRecords: map[string]string{"NEX.keep": "1", "NEX.size": "1"}}),
		"via link": deltaArchive(t, root, &tar.Header{Typeflag: tar.TypeSymlink, Name: "out", Linkname: outside}, &tar.Header{Typeflag: tar.TypeReg, Name: "out/x", Mode: 0644, Size: 1}),
	} {
		if _, err := WriteAppVolumeDelta(ctx, deltaDst, bytes.NewReader(stream)); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("a stream wrote outside the volume: %v", entries)
	}
	if entries, _ := os.ReadDir(filepath.Dir(dst)); len(entries) != 1 {
		t.Fatalf("a stream wrote beside the volume: %v", entries)
	}
	if _, err := WriteAppVolumeDelta(ctx, "../../etc", bytes.NewReader(nil)); err == nil {
		t.Fatal("wrote a volume that is not an application's")
	}
}

// A catch-up compares contents, so a file whose only change is its modification time is kept, not
// sent, and the new host takes its new time.
func TestAppVolumeDeltaContentKeepsFileWithNewTime(t *testing.T) {
	src, dst := deltaVolumes(t)
	deltaWrite(t, filepath.Join(src, "data"), "data", deltaTime)
	deltaCopy(t, protocol.AppVolumeCompareContent)
	later := deltaTime.Add(time.Hour)
	if err := os.Chtimes(filepath.Join(src, "data"), later, later); err != nil {
		t.Fatal(err)
	}
	read, wrote, stream := deltaCopy(t, protocol.AppVolumeCompareContent)
	if sent := deltaSent(t, stream); len(sent) != 0 || read.Tree != wrote.Tree {
		t.Fatalf("sent %v; tree read %q, written %q", sent, read.Tree, wrote.Tree)
	}
	if info, err := os.Stat(filepath.Join(dst, "data")); err != nil || !info.ModTime().Equal(later) {
		t.Fatalf("kept file = %v %v, want time %v", info, err, later)
	}
	deltaSameTree(t)
}

// A kept file that changed on the new host after its list was taken fails the catch-up, even with
// the same size and modification time; a catch-up that lists again then copies it.
func TestAppVolumeDeltaRefusesFileChangedSinceList(t *testing.T) {
	ctx := context.Background()
	src, dst := deltaVolumes(t)
	deltaWrite(t, filepath.Join(src, "data"), "aaaa", deltaTime)
	deltaCopy(t, protocol.AppVolumeCompareContent)
	stale, err := ListAppVolume(ctx, deltaDst, true)
	if err != nil {
		t.Fatal(err)
	}
	deltaWrite(t, filepath.Join(dst, "data"), "zzzz", deltaTime)
	var b bytes.Buffer
	if _, err = ReadAppVolumeDelta(ctx, protocol.AppVolumeDeltaRequest{Volume: deltaSrc, Compare: protocol.AppVolumeCompareContent, List: stale}, &b); err != nil {
		t.Fatal(err)
	}
	if _, err = WriteAppVolumeDelta(ctx, deltaDst, bytes.NewReader(b.Bytes())); err == nil || !strings.Contains(err.Error(), "changed on the new host since it was listed") {
		t.Fatalf("kept a file that changed since its list: %v", err)
	}
	read, wrote, _ := deltaCopy(t, protocol.AppVolumeCompareContent)
	if got, _ := os.ReadFile(filepath.Join(dst, "data")); string(got) != "aaaa" || read.Tree != wrote.Tree {
		t.Fatalf("after listing again the new host holds %q", got)
	}
	deltaSameTree(t)
}
