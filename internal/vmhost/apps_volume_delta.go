// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// Delta copies of an application volume for a move: the new host lists what it holds, the
// old host streams the volume leaving out the contents of files the new host already has, and the
// new host applies the stream without wiping first.

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// AppVolumeListLimit caps a volume list's encoded size. Tests shrink it.
var AppVolumeListLimit int64 = 64 << 20

// ErrAppVolumeTooManyFiles means a volume's list would pass AppVolumeListLimit; such a volume is
// copied whole.
var ErrAppVolumeTooManyFiles = errors.New("the folder holds too many files to compare")

// AppVolumeWait is how often a delta read that compares contents says it is still there while it
// hashes a file, well within the two minutes the hosts allow a copy to stay silent; AppVolumeHash
// makes that hash. Tests change both.
var (
	AppVolumeWait = 30 * time.Second
	AppVolumeHash = sha256.New
)

// ListAppVolume returns the entries of one application volume, with each file's SHA-256 when hashes
// is set, and its change time and inode. A volume this host never made has none.
func ListAppVolume(ctx context.Context, name string, hashes bool) ([]protocol.AppVolumeEntry, error) {
	src := AppFolderSource{Volume: name}
	release, err := holdAppFolder(src)
	if err != nil {
		return nil, err
	}
	defer release()
	var entries []protocol.AppVolumeEntry
	var size, newest int64
	walk := &appFolderWalk{ctx: ctx, tw: tar.NewWriter(io.Discard)}
	walk.each = func(h *tar.Header, f *os.File) error {
		e, err := volumeEntry(h, f, hashes, nil)
		if err == nil && e.Type == "file" {
			var info fs.FileInfo
			if info, err = f.Stat(); err == nil {
				e.CTime, e.Inode = volumeFileStamp(info)
				newest = max(newest, e.CTime)
			}
		}
		if err != nil {
			return err
		}
		// Only the entries are wanted, never the contents.
		h.Size = 0
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if size += int64(len(line)) + 1; size > AppVolumeListLimit {
			return fmt.Errorf("%w: more than %d", ErrAppVolumeTooManyFiles, len(entries))
		}
		entries = append(entries, e)
		return nil
	}
	if err = walk.run(src); err != nil {
		return nil, err
	}
	// Change times move in clock ticks: once the newest one's tick is over, any later change shows.
	if wait := time.Until(time.Unix(0, newest).Add(appVolumeTick)); wait > 0 && wait <= appVolumeTick {
		time.Sleep(wait)
	}
	return entries, nil
}

// appVolumeTick is longer than the clock tick a file's change time moves in.
const appVolumeTick = 20 * time.Millisecond

// ReadAppVolumeDelta writes one application volume to w as a tar stream in walk order, like
// ReadAppFolder, but a file the list shows the other host already holds is a keep entry: a header
// with no contents and the records NEX.keep and NEX.size. In content mode every file also carries
// NEX.sha256, and the result's Tree sums the volume as read. While it hashes a file, a PAX global
// header with the record NEX.wait goes out about every AppVolumeWait, flushed when w can flush.
func ReadAppVolumeDelta(ctx context.Context, req protocol.AppVolumeDeltaRequest, w io.Writer) (protocol.AppVolumeCopy, error) {
	content := req.Compare == protocol.AppVolumeCompareContent
	if !content && req.Compare != protocol.AppVolumeCompareMetadata {
		return protocol.AppVolumeCopy{}, fmt.Errorf("unknown comparison %q", req.Compare)
	}
	have := make(map[string]protocol.AppVolumeEntry, len(req.List))
	for _, e := range req.List {
		if !fs.ValidPath(e.Path) {
			return protocol.AppVolumeCopy{}, fmt.Errorf("the list holds an unsafe name %q", e.Path)
		}
		have[e.Path] = e
	}
	src := AppFolderSource{Volume: req.Volume}
	release, err := holdAppFolder(src)
	if err != nil {
		return protocol.AppVolumeCopy{}, err
	}
	defer release()
	var entries []protocol.AppVolumeEntry
	sum := &streamSum{hash: sha256.New()}
	walk := &appFolderWalk{ctx: ctx, tw: tar.NewWriter(io.MultiWriter(w, sum)), live: req.Live, pax: true}
	// One clock for the whole walk: many files each hashed within the wait add up to a silence.
	next := time.Now().Add(AppVolumeWait)
	walk.each = func(h *tar.Header, f *os.File) error {
		e, err := volumeEntry(h, f, content, func() error {
			if time.Now().Before(next) {
				return nil
			}
			next = time.Now().Add(AppVolumeWait)
			err := walk.tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"NEX.wait": "1"}})
			if flusher, ok := w.(interface{ Flush() }); ok && err == nil {
				flusher.Flush()
			}
			return err
		})
		if err != nil {
			return err
		}
		entries = append(entries, e)
		if e.Type != "file" {
			return nil
		}
		h.PAXRecords = map[string]string{}
		if content {
			h.PAXRecords["NEX.sha256"] = e.SHA256
		}
		if old, ok := have[e.Path]; ok && sameVolumeFile(old, e, content) {
			h.Size = 0
			h.PAXRecords["NEX.keep"], h.PAXRecords["NEX.size"] = "1", strconv.FormatInt(e.Size, 10)
			// The new host keeps the file only if it is still the one it listed.
			if content && old.Inode != 0 {
				h.PAXRecords["NEX.ctime"], h.PAXRecords["NEX.inode"] = strconv.FormatInt(old.CTime, 10), strconv.FormatUint(old.Inode, 10)
			}
		}
		return nil
	}
	if err = walk.run(src); err == nil {
		err = walk.tw.Close()
	}
	c := sum.result()
	if content {
		c.Tree = AppVolumeTree(entries)
	}
	return c, err
}

// sameVolumeFile reports whether the other host's entry old already holds the file e: by contents
// in content mode, by modification time otherwise, and always by size, mode and owner.
func sameVolumeFile(old, e protocol.AppVolumeEntry, content bool) bool {
	if old.Type != "file" || old.Size != e.Size || old.Mode != e.Mode || old.UID != e.UID || old.GID != e.GID {
		return false
	}
	if content {
		return old.SHA256 != "" && old.SHA256 == e.SHA256
	}
	return old.ModTime.Equal(e.ModTime)
}

// volumeEntry describes the entry a walk is about to archive; with hashes, a file's entry carries
// the SHA-256 of its contents, read from f, and wait, when set, runs between the reads.
func volumeEntry(h *tar.Header, f *os.File, hashes bool, wait func() error) (protocol.AppVolumeEntry, error) {
	e := protocol.AppVolumeEntry{Path: strings.TrimSuffix(h.Name, "/"), Type: "file", Size: h.Size, ModTime: h.ModTime,
		Mode: uint32(volumeMode(h)), UID: h.Uid, GID: h.Gid}
	switch h.Typeflag {
	case tar.TypeDir:
		e.Type = "dir"
	case tar.TypeSymlink:
		e.Type, e.Link = "link", h.Linkname
	}
	if hashes && e.Type == "file" {
		sum := AppVolumeHash()
		var dst io.Writer = sum
		if wait != nil {
			dst = waitingWriter{sum, wait}
		}
		if _, err := io.Copy(dst, io.NewSectionReader(f, 0, e.Size)); err != nil {
			return e, err
		}
		e.SHA256 = hex.EncodeToString(sum.Sum(nil))
	}
	return e, nil
}

// waitingWriter runs wait before each write to w.
type waitingWriter struct {
	w    io.Writer
	wait func() error
}

func (w waitingWriter) Write(p []byte) (int, error) {
	if err := w.wait(); err != nil {
		return 0, err
	}
	return w.w.Write(p)
}

// AppVolumeTree sums a volume's entries, one line each in path order, so two hosts can tell they
// hold the same folder. A folder's size and a link's time are left out: the first depends on the
// filesystem's history, and a link's time is never copied.
func AppVolumeTree(entries []protocol.AppVolumeEntry) string {
	sorted := slices.SortedFunc(slices.Values(entries), func(a, b protocol.AppVolumeEntry) int { return strings.Compare(a.Path, b.Path) })
	sum := sha256.New()
	for _, e := range sorted {
		mode, uid, gid := strconv.FormatUint(uint64(e.Mode), 8), strconv.Itoa(e.UID), strconv.Itoa(e.GID)
		mtime := strconv.FormatInt(e.ModTime.UnixNano(), 10)
		var fields []string
		switch e.Type {
		case "file":
			fields = []string{"file", e.Path, strconv.FormatInt(e.Size, 10), mode, uid, gid, mtime, e.SHA256}
		case "dir":
			fields = []string{"dir", e.Path, mode, uid, gid, mtime}
		case "link":
			fields = []string{"link", e.Path, uid, gid, e.Link}
		}
		io.WriteString(sum, strings.Join(fields, "\x00")+"\n")
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// WriteAppVolumeDelta brings one application volume up to date with a stream from
// ReadAppVolumeDelta on another host, without wiping it first, through the volume's root as
// WriteAppVolume does. Whatever the stream does not name is removed. Tree is set when every file in
// the stream carried its SHA-256.
func WriteAppVolumeDelta(ctx context.Context, name string, r io.Reader) (protocol.AppVolumeCopy, error) {
	if !appVolumeName.MatchString(name) {
		return protocol.AppVolumeCopy{}, errors.New("not an application volume")
	}
	release, err := reserveAppFolder(name)
	if err != nil {
		return protocol.AppVolumeCopy{}, err
	}
	defer release()
	dir, err := appVolumeDir(ctx, name, true)
	if err != nil {
		return protocol.AppVolumeCopy{}, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return protocol.AppVolumeCopy{}, err
	}
	defer root.Close()
	sum := &streamSum{hash: sha256.New()}
	stream := io.TeeReader(r, sum)
	entries, hashed, err := applyVolumeDelta(ctx, root, tar.NewReader(stream))
	if err == nil {
		// Only padding follows the end of the archive; the sum covers the whole stream.
		_, err = io.Copy(io.Discard, stream)
	}
	c := sum.result()
	if err == nil && hashed {
		c.Tree = AppVolumeTree(entries)
	}
	return c, err
}

// applyVolumeDelta applies a delta stream to root and returns the entries it now holds, and whether
// every file among them came with its SHA-256.
func applyVolumeDelta(ctx context.Context, root *os.Root, tr *tar.Reader) ([]protocol.AppVolumeEntry, bool, error) {
	var entries []protocol.AppVolumeEntry
	hashed := true
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			return nil, false, err
		}
		// The reader is still hashing; see ReadAppVolumeDelta.
		if header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name, err := volumeEntryName(header)
		if err != nil {
			return nil, false, err
		}
		e, _ := volumeEntry(header, nil, false, nil)
		e.Path = name
		switch header.Typeflag {
		case tar.TypeDir:
			if err = deltaFolder(root, name); err == nil {
				err = root.Lchown(name, header.Uid, header.Gid)
			}
		case tar.TypeReg:
			e.SHA256 = header.PAXRecords["NEX.sha256"]
			hashed = hashed && e.SHA256 != ""
			if header.PAXRecords["NEX.keep"] == "1" {
				if e.Size, err = strconv.ParseInt(header.PAXRecords["NEX.size"], 10, 64); err == nil {
					err = keepFile(root, name, e.Size, header)
				}
			} else {
				e.SHA256, err = deltaFile(root, name, header, tr)
			}
		case tar.TypeSymlink:
			if err = root.RemoveAll(name); err == nil {
				err = root.Symlink(header.Linkname, name)
			}
			if err == nil {
				err = root.Lchown(name, header.Uid, header.Gid)
			}
		default:
			return nil, false, fmt.Errorf("the copy holds %q, which is not a file, folder or link", header.Name)
		}
		if err != nil {
			return nil, false, err
		}
		entries = append(entries, e)
	}
	// What the stream does not name is gone from the other host, as is a temporary file an earlier,
	// interrupted copy left.
	named := map[string]bool{".": true}
	for _, e := range entries {
		named[e.Path] = true
	}
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || named[p] {
			return err
		}
		if err = root.RemoveAll(p); err == nil && d.IsDir() {
			err = fs.SkipDir
		}
		return err
	})
	if err != nil {
		return nil, false, err
	}
	// Folders last: removing and renaming change a folder's time, and a read-only one could not be
	// filled.
	for _, e := range slices.Backward(entries) {
		if e.Type == "dir" {
			if err := errors.Join(root.Chmod(e.Path, fs.FileMode(e.Mode)), root.Chtimes(e.Path, e.ModTime, e.ModTime)); err != nil {
				return nil, false, err
			}
		}
	}
	return entries, hashed, nil
}

// deltaFolder makes the folder name, replacing a file or link in its way, and leaves it writable
// until its mode is set last.
func deltaFolder(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err == nil && info.IsDir() {
		return root.Chmod(name, 0700)
	}
	if err == nil {
		err = root.Remove(name)
	}
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		err = root.Mkdir(name, 0700)
	}
	return err
}

// deltaFile writes a file beside its old copy, gives it its owner, mode and time, and only then
// renames it over the old one, so a cut stream never leaves a file that looks complete. It returns
// the SHA-256 of what it wrote.
func deltaFile(root *os.Root, name string, header *tar.Header, r io.Reader) (string, error) {
	temp := path.Join(path.Dir(name), ".nex-delta-"+rand.Text())
	f, err := root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, sum), r)
	if err = errors.Join(err, f.Close()); err == nil {
		err = settleVolumeFile(root, temp, header)
	}
	// A rename replaces a file or link, but not a folder.
	if info, e := root.Lstat(name); err == nil && e == nil && info.IsDir() {
		err = root.RemoveAll(name)
	}
	if err == nil {
		err = root.Rename(temp, name)
	}
	if err != nil {
		root.Remove(temp)
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// keepFile checks that a file the stream keeps is here, a regular file of its size and, when the
// stream names them, with the change time and inode this host listed, and gives it the stream's
// owner, mode and time. A change time cannot be set back, so any change since the list shows.
func keepFile(root *os.Root, name string, size int64, header *tar.Header) error {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return fmt.Errorf("the copy keeps %s, which is missing or different here", name)
	}
	if ctime, inode := header.PAXRecords["NEX.ctime"], header.PAXRecords["NEX.inode"]; ctime != "" || inode != "" {
		if c, i := volumeFileStamp(info); ctime != strconv.FormatInt(c, 10) || inode != strconv.FormatUint(i, 10) {
			return fmt.Errorf("a kept file changed on the new host since it was listed: %s", name)
		}
	}
	return settleVolumeFile(root, name, header)
}

// volumeFileStamp is a file's change time, in nanoseconds, and its inode.
func volumeFileStamp(info fs.FileInfo) (int64, uint64) {
	st := info.Sys().(*syscall.Stat_t)
	return st.Ctim.Nano(), st.Ino
}

func settleVolumeFile(root *os.Root, name string, header *tar.Header) error {
	err := root.Lchown(name, header.Uid, header.Gid)
	// The mode follows the owner, whose change clears set-ID bits.
	if err == nil {
		err = errors.Join(root.Chmod(name, volumeMode(header)), root.Chtimes(name, header.ModTime, header.ModTime))
	}
	return err
}
