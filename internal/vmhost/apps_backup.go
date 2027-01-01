// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// Native steps of application backups and restores:
// reading one application folder into a tar stream, and staging, swapping and dropping a restored
// copy of it. Each step takes the operation ID and finds where an earlier, interrupted run of the
// same step stopped from the folders on disk, so the executor can run it again after a crash.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// AppFolderSource is one application folder on this host: a "This host" Docker volume, or a folder
// on a share, reached through the share's storage mount rather than an application's bind.
type AppFolderSource struct {
	Volume    string
	StorageID string
	Directory string
	Path      string
}

// AppFolderCopy is what a read wrote: the stream's sum and length, the files in it, and, for a live
// read, how many entries (files, folders or links) changed or vanished while they were read.
type AppFolderCopy struct {
	SHA256       string
	Bytes        int64
	Files        int
	ChangedFiles int
}

// appVolumesRoot is where Docker keeps volumes (the image pins its data root). Tests replace it.
var appVolumesRoot = "/var/lib/docker/volumes"

// ErrAppFolderSizeUnknown means the folder could not be measured within its time.
var ErrAppFolderSizeUnknown = errors.New("the folder's size is unknown")

// appShareMounted reports whether the opened share folder is a mount, so an unmounted share's empty
// mountpoint is never read as the folder or written to. Tests replace it.
var appShareMounted = func(share *os.File) bool {
	var st unix.Statx_t
	err := unix.Statx(int(share.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &st)
	return err == nil && st.Attributes_mask&st.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0
}

var besideSuffix = regexp.MustCompile(`^\.restored-[0-9]{4}-[0-9]{2}-[0-9]{2}(-[0-9]{1,4})?$`)

// key checks the folder and names it in appVolumeWriting.
func (f AppFolderSource) key() (string, error) {
	if f.Volume != "" {
		if f.StorageID != "" || f.Directory != "" || f.Path != "" || !appVolumeName.MatchString(f.Volume) {
			return "", errors.New("not an application volume")
		}
		return f.Volume, nil
	}
	if !identifier.MatchString(f.StorageID) || f.Directory != "" && !protocol.ValidAppSharePath(f.Directory) || !protocol.ValidAppSharePath(f.Path) {
		return "", errors.New("invalid share folder")
	}
	// As for binds: of the folders Nex keeps for itself on a share, only nex/apps is the applications'.
	if !strings.HasPrefix(strings.ToLower(f.Path), protocol.NexShareAppsDir+"/") && protocol.NexSharePath(f.Path) {
		return "", fmt.Errorf("%s is a folder Nex keeps for itself", f.Path)
	}
	return f.StorageID + ":" + path.Join(f.Directory, f.Path), nil
}

// holdAppFolder marks the folder busy until release. A volume shares its mark with moves and the
// Files API; a share folder's mark keeps only these steps apart, and the backup hold does the rest.
func holdAppFolder(f AppFolderSource) (func(), error) {
	key, err := f.key()
	if err != nil {
		return nil, err
	}
	return reserveAppFolder(key)
}

// openBeneath opens rel below the folder dir without following a link anywhere on the way.
func openBeneath(dir int, rel string, flags int) (*os.File, error) {
	fd, err := unix.Openat2(dir, rel, &unix.OpenHow{Flags: uint64(flags | unix.O_NOFOLLOW | unix.O_CLOEXEC), Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: rel, Err: err}
	}
	return os.NewFile(uintptr(fd), rel), nil
}

// openHostPath opens an absolute host path without following a link anywhere on it.
func openHostPath(name string, flags int) (*os.File, error) {
	base, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(base)
	return openBeneath(base, strings.TrimPrefix(name, "/"), flags)
}

// rootAt makes an os.Root of an opened folder, for the steps that need one, without looking its
// path up again.
func rootAt(dir *os.File) (*os.Root, error) {
	return os.OpenRoot("/proc/self/fd/" + strconv.Itoa(int(dir.Fd())))
}

// openShare opens a share's storage mount and refuses it if the share is not mounted.
func openShare(storageID string) (*os.File, error) {
	// A missing storage folder is an unmounted share, never a folder that was not made yet.
	share, err := openHostPath(filepath.Join(storageMountRoot, storageID), unix.O_RDONLY|unix.O_DIRECTORY)
	if err == nil && !appShareMounted(share) {
		share.Close()
		err = errors.New("no mount")
	}
	if err != nil {
		return nil, fmt.Errorf("storage %s is not mounted on this host", storageID)
	}
	return share, nil
}

// openAppFolderParent opens the folder holding f and returns it with f's name in it. create makes a
// missing volume, or the missing folders above a share folder.
func openAppFolderParent(ctx context.Context, f AppFolderSource, create bool) (*os.File, string, error) {
	if f.Volume != "" {
		dir, err := appVolumeDir(ctx, f.Volume, create)
		if err != nil {
			return nil, "", err
		}
		parent, err := openHostPath(filepath.Dir(dir), unix.O_RDONLY|unix.O_DIRECTORY)
		return parent, filepath.Base(dir), err
	}
	parent, err := openShare(f.StorageID)
	if err != nil {
		return nil, "", err
	}
	rel := path.Join(f.Directory, f.Path)
	for _, part := range strings.Split(path.Dir(rel), "/") {
		if part == "." {
			break
		}
		if create {
			if err = unix.Mkdirat(int(parent.Fd()), part, 0755); errors.Is(err, unix.EEXIST) {
				err = nil
			}
		}
		var next *os.File
		if err == nil {
			next, err = openBeneath(int(parent.Fd()), part, unix.O_RDONLY|unix.O_DIRECTORY)
		}
		parent.Close()
		if err != nil {
			return nil, "", err
		}
		parent = next
	}
	return parent, path.Base(rel), nil
}

// noSuchVolume is Docker's answer for a volume this host never made. A Swarm manager, which also
// looks among cluster volumes, words it "volume <name> not found".
func noSuchVolume(err error) bool {
	return err != nil && noSuchVolumeAnswer.MatchString(err.Error())
}

var noSuchVolumeAnswer = regexp.MustCompile(`(?i)no such volume|volume \S+ not found`)

// movedAside reports whether a restore's working folders for base are in dir.
func movedAside(dir *os.File, base string) (bool, error) {
	names, err := dir.Readdirnames(-1)
	return slices.ContainsFunc(names, func(n string) bool {
		return strings.HasPrefix(n, base+".nex-stage-") || strings.HasPrefix(n, base+".nex-prev-")
	}), err
}

// ReadAppFolder writes one application folder to w as a tar stream. Every entry is opened below the
// folder without following a link, and links are archived as links, so nothing outside the folder is
// read; sockets, pipes and devices are not data and are left out. A folder this host never made is an
// empty archive.
//
// A stopped read expects the files to hold still: one that vanishes or changes in any way fails the read. A live
// read keeps going: a file that vanished before it was opened is left out, one that shrank is padded
// with zeros and one that grew is cut at the size it had when opened, and each is counted as changed.
func ReadAppFolder(ctx context.Context, src AppFolderSource, live bool, w io.Writer) (AppFolderCopy, error) {
	release, err := holdAppFolder(src)
	if err != nil {
		return AppFolderCopy{}, err
	}
	defer release()
	sum := &streamSum{hash: sha256.New()}
	walk := &appFolderWalk{ctx: ctx, tw: tar.NewWriter(io.MultiWriter(w, sum)), live: live}
	if err = walk.run(src); err == nil {
		err = walk.tw.Close()
	}
	return AppFolderCopy{SHA256: hex.EncodeToString(sum.hash.Sum(nil)), Bytes: sum.n, Files: walk.files, ChangedFiles: walk.changed}, err
}

// MeasureAppFolder adds up the sizes of a folder's files, without following links, within bound.
// A folder that takes longer, as a large share can, is ErrAppFolderSizeUnknown.
func MeasureAppFolder(ctx context.Context, src AppFolderSource, bound time.Duration) (int64, error) {
	if _, err := src.key(); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	// A caller sharing one budget across folders has none left for this one.
	if ctx.Err() != nil {
		return 0, ErrAppFolderSizeUnknown
	}
	type result struct {
		size int64
		err  error
	}
	// A share that stops answering can block a walk in the kernel; it finishes on its own.
	done := make(chan result, 1)
	go func() {
		walk := &appFolderWalk{ctx: ctx}
		err := walk.run(src)
		done <- result{walk.size, err}
	}()
	select {
	case r := <-done:
		if ctx.Err() != nil {
			return 0, ErrAppFolderSizeUnknown
		}
		return r.size, r.err
	case <-ctx.Done():
		return 0, ErrAppFolderSizeUnknown
	}
}

// AppFolderFreeSpace is the space free where the folder and its staged copy are kept.
func AppFolderFreeSpace(ctx context.Context, dest AppFolderSource) (uint64, error) {
	if _, err := dest.key(); err != nil {
		return 0, err
	}
	var dir *os.File
	var err error
	if dest.Volume != "" {
		// A volume's staged copy sits beside its _data; one not made yet will be in Docker's volumes
		// folder, on the same filesystem.
		if dir, _, err = openAppFolderParent(ctx, dest, false); noSuchVolume(err) {
			dir, err = openHostPath(appVolumesRoot, unix.O_RDONLY|unix.O_DIRECTORY)
		}
	} else {
		dir, err = openShare(dest.StorageID)
	}
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	var st unix.Statfs_t
	if err = unix.Fstatfs(int(dir.Fd()), &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// appFolderWalk archives one folder into tw, or, with no tw, only adds up its files' sizes; a probe
// only finds whether the folder is there. pax keeps modification times to the nanosecond. each, when
// set, sees every header before it is written, with the opened file for a regular file: it may add
// PAX records, and a Size it sets to 0 leaves the file's contents out.
type appFolderWalk struct {
	ctx            context.Context
	tw             *tar.Writer
	live, pax      bool
	each           func(h *tar.Header, f *os.File) error
	probe, found   bool
	size           int64
	files, changed int
}

// run walks the folder src. A volume Docker does not have, or a share folder that was never made,
// is empty. A volume without its data folder, or a share folder a restore moved aside, is an error,
// never an empty copy: a move would then remove the volume with what it holds.
func (w *appFolderWalk) run(src AppFolderSource) error {
	parent, base, err := openAppFolderParent(w.ctx, src, false)
	if src.Volume != "" && noSuchVolume(err) {
		return nil
	}
	if src.Volume == "" && errors.Is(err, fs.ErrNotExist) {
		aside, e := folderAboveAside(src)
		if e == nil && aside {
			e = fmt.Errorf("%s is missing while a restore of a folder above it is unfinished", src.Path)
		}
		return e
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	folder, err := openBeneath(int(parent.Fd()), base, unix.O_RDONLY|unix.O_DIRECTORY)
	if src.Volume == "" && errors.Is(err, fs.ErrNotExist) {
		aside, e := movedAside(parent, base)
		if e == nil && aside {
			e = fmt.Errorf("%s is missing while a restore of it is unfinished", src.Path)
		}
		return e
	}
	if err != nil {
		return err
	}
	defer folder.Close()
	if w.found = true; w.probe {
		return nil
	}
	return w.folder(folder, ".")
}

// folderAboveAside reports whether a restore moved aside the first missing folder above the share
// folder src, which then reads as missing rather than as never made.
func folderAboveAside(src AppFolderSource) (bool, error) {
	dir, err := openShare(src.StorageID)
	if err != nil {
		return false, err
	}
	defer func() { dir.Close() }()
	for _, part := range strings.Split(path.Dir(path.Join(src.Directory, src.Path)), "/") {
		if part == "." {
			break
		}
		next, err := openBeneath(int(dir.Fd()), part, unix.O_RDONLY|unix.O_DIRECTORY)
		if errors.Is(err, fs.ErrNotExist) {
			return movedAside(dir, part)
		}
		if err != nil {
			return false, err
		}
		dir.Close()
		dir = next
	}
	return false, nil
}

// skip leaves out, in a live read, an entry that changed kind under the walk, and counts it.
func (w *appFolderWalk) skip() bool {
	if w.live {
		w.changed++
	}
	return w.live
}

// vanished skips an entry that is gone, or was replaced by a link, by the time it is opened.
func (w *appFolderWalk) vanished(err error) bool {
	return (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR)) && w.skip()
}

func (w *appFolderWalk) header(info fs.FileInfo, name, link string, f *os.File) (*tar.Header, error) {
	header, err := tar.FileInfoHeader(info, link)
	if err != nil {
		return nil, err
	}
	header.Name, header.Uname, header.Gname = name, "", ""
	if w.pax {
		// Access and change times are not copied; they only make each header longer.
		header.Format, header.AccessTime, header.ChangeTime = tar.FormatPAX, time.Time{}, time.Time{}
	}
	if w.each != nil {
		err = w.each(header, f)
	}
	if err == nil {
		err = w.tw.WriteHeader(header)
	}
	return header, err
}

// folder archives the opened folder dir as name, then what it holds. The folder itself comes first,
// as "./": an application that writes into it needs its owner.
func (w *appFolderWalk) folder(dir *os.File, name string) error {
	if w.tw != nil {
		info, err := dir.Stat()
		if err == nil {
			_, err = w.header(info, name+"/", "", nil)
		}
		if err != nil {
			return err
		}
	}
	entries, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}
	slices.Sort(entries)
	fd := int(dir.Fd())
	for _, entry := range entries {
		if err = w.ctx.Err(); err != nil {
			return err
		}
		child := path.Join(name, entry)
		var st unix.Stat_t
		if err = unix.Fstatat(fd, entry, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if w.vanished(err) {
				continue
			}
			return err
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			var sub *os.File
			if sub, err = openBeneath(fd, entry, unix.O_RDONLY|unix.O_DIRECTORY); err == nil {
				err = w.folder(sub, child)
				sub.Close()
			} else if w.vanished(err) {
				err = nil
			}
		case unix.S_IFREG:
			if w.tw == nil {
				w.files++
				w.size += st.Size
				continue
			}
			err = w.file(fd, entry, child)
		case unix.S_IFLNK:
			if w.tw != nil {
				err = w.link(fd, entry, child)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// file archives one file. It is opened and checked before its header is written, so a file that
// vanished or changed kind is never written as an empty entry.
func (w *appFolderWalk) file(dir int, entry, name string) error {
	f, err := openBeneath(dir, entry, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY)
	if err != nil {
		if w.vanished(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		if w.skip() {
			return nil
		}
		return fmt.Errorf("%s changed while it was read", name)
	}
	header, err := w.header(info, name, "", f)
	if err != nil {
		return err
	}
	n, err := io.CopyN(w.tw, &managedContextReader{w.ctx, f}, header.Size)
	changed := false
	if err == io.EOF {
		if !w.live {
			return fmt.Errorf("%s shrank while it was read", name)
		}
		changed = true
		_, err = io.CopyN(w.tw, &managedContextReader{w.ctx, zeros{}}, header.Size-n)
	}
	if err != nil {
		return err
	}
	if !changed {
		after, err := f.Stat()
		changed = err != nil || !unchanged(info, after)
		if changed && !w.live {
			return fmt.Errorf("%s changed while it was read", name)
		}
	}
	if changed {
		w.changed++
	}
	w.files++
	return nil
}

func (w *appFolderWalk) link(dir int, entry, name string) error {
	f, err := openBeneath(dir, entry, unix.O_PATH)
	if err != nil {
		if w.vanished(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		if w.skip() {
			return nil
		}
		return fmt.Errorf("%s changed while it was read", name)
	}
	target := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(int(f.Fd()), "", target)
	if err != nil {
		return err
	}
	_, err = w.header(info, name, string(target[:n]), nil)
	return err
}

// unchanged compares a file's size, modification and change times before and after its read.
func unchanged(before, after fs.FileInfo) bool {
	a, okA := before.Sys().(*syscall.Stat_t)
	b, okB := after.Sys().(*syscall.Stat_t)
	return okA && okB && before.Size() == after.Size() && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// appFolderStep opens the folder holding dest, holding dest busy, for one restore step on it.
func appFolderStep(ctx context.Context, dest AppFolderSource, operationID string, create bool) (parent *os.File, base string, done func(), err error) {
	if !identifier.MatchString(operationID) {
		return nil, "", nil, errors.New("invalid operation ID")
	}
	release, err := holdAppFolder(dest)
	if err != nil {
		return nil, "", nil, err
	}
	if parent, base, err = openAppFolderParent(ctx, dest, create); err != nil {
		release()
		return nil, "", nil, err
	}
	return parent, base, func() { parent.Close(); release() }, nil
}

func existsIn(dir *os.File, name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return err == nil, err
}

// renameIn renames within dir and makes the rename durable before the step reports it.
func renameIn(dir *os.File, from, to string) error {
	if err := unix.Renameat(int(dir.Fd()), from, int(dir.Fd()), to); err != nil {
		return err
	}
	return dir.Sync()
}

func removeIn(dir *os.File, name string) error {
	root, err := rootAt(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.RemoveAll(name)
}

// StageAppFolder writes a stream from ReadAppFolder beside dest, as <folder>.nex-stage-r<op8>
// on the same filesystem, and keeps it only if the stream has the expected sum and length. It
// replaces whatever an interrupted stage of the same operation left; once the operation has swapped,
// it does nothing. After a drop or an undo it would stage again: the restore run's stage says
// when the operation is past staging. It reads no more than wantSize+1 bytes of r.
func StageAppFolder(ctx context.Context, dest AppFolderSource, operationID string, r io.Reader, wantSHA string, wantSize int64) error {
	parent, base, done, err := appFolderStep(ctx, dest, operationID, true)
	if err != nil {
		return err
	}
	defer done()
	stage, prev := restoreFolderNames(base, operationID)
	if swapped, err := existsIn(parent, prev); err != nil || swapped {
		return err
	}
	if err = removeIn(parent, stage); err != nil {
		return err
	}
	if err = unix.Mkdirat(int(parent.Fd()), stage, 0700); err != nil {
		return err
	}
	err = extractStage(ctx, parent, stage, r, wantSHA, wantSize)
	if err != nil {
		err = errors.Join(err, removeIn(parent, stage))
	}
	return err
}

func extractStage(ctx context.Context, parent *os.File, stage string, r io.Reader, wantSHA string, wantSize int64) error {
	dir, err := openBeneath(int(parent.Fd()), stage, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer dir.Close()
	root, err := rootAt(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	sum := &streamSum{hash: sha256.New()}
	// A stream longer than the backup's stops one byte past it, so it cannot fill the disk.
	stream := io.TeeReader(io.LimitReader(r, wantSize+1), sum)
	if err = extractVolume(ctx, root, tar.NewReader(stream)); err != nil {
		return err
	}
	// Only padding follows the end of the archive; the sum covers the whole stream.
	if _, err = io.Copy(io.Discard, stream); err != nil {
		return err
	}
	if got := hex.EncodeToString(sum.hash.Sum(nil)); got != wantSHA || sum.n != wantSize {
		return fmt.Errorf("the restored copy does not match the backup (%d bytes, SHA-256 %s)", sum.n, got)
	}
	// The executor records the folder staged after this; its files must survive a power loss.
	return unix.Syncfs(int(dir.Fd()))
}

// SwapAppFolder puts the staged copy in place of dest by two renames: dest to
// <folder>.nex-prev-r<op8>, kept until the restore settles, then the stage to dest. A folder
// that did not exist is retained as an empty one. After a crash between the renames it finishes the
// swap; once swapped, it does nothing.
func SwapAppFolder(ctx context.Context, dest AppFolderSource, operationID string) error {
	parent, base, done, err := appFolderStep(ctx, dest, operationID, false)
	if err != nil {
		return err
	}
	defer done()
	stage, prev := restoreFolderNames(base, operationID)
	staged, current, retained, err := folderStates(parent, stage, base, prev)
	switch {
	case err != nil:
		return err
	case !staged && retained && current:
		return nil
	case !staged:
		return errors.New("nothing is staged to put in place")
	case retained && current:
		return fmt.Errorf("%s changed during the restore", base)
	case !retained && current:
		err = renameIn(parent, base, prev)
	case !retained:
		if err = unix.Mkdirat(int(parent.Fd()), prev, 0755); err == nil {
			err = parent.Sync()
		}
	}
	if err == nil {
		err = renameIn(parent, stage, base)
	}
	return err
}

// restoreFolderNames are the folders a restore keeps beside base, named after its operation as a
// VM restore's outputs are: its staged copy and, once swapped, the previous contents.
func restoreFolderNames(base, operationID string) (stage, prev string) {
	tag := restoreTag(operationID)
	return base + ".nex-stage-" + tag, base + ".nex-prev-" + tag
}

// folderStates reports which of the stage, the folder and the retained contents are there.
func folderStates(parent *os.File, stage, base, prev string) (staged, current, retained bool, err error) {
	if staged, err = existsIn(parent, stage); err == nil {
		if current, err = existsIn(parent, base); err == nil {
			retained, err = existsIn(parent, prev)
		}
	}
	return
}

// RemoveStagedAppFolder removes, as a restore rolls back, the copy StageAppFolder staged beside dest.
// A rollback only happens before anything is put in place, so the stage is all there is to remove.
// Where there is no volume, or no folder above the folder, nothing was staged.
func RemoveStagedAppFolder(ctx context.Context, dest AppFolderSource, operationID string) error {
	parent, base, done, err := appFolderStep(ctx, dest, operationID, false)
	if noSuchVolume(err) || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer done()
	stage, _ := restoreFolderNames(base, operationID)
	return removeIn(parent, stage)
}

// DropRetainedAppFolder removes the previous contents a finished swap kept, once the restore has
// settled. It refuses while the swap is unfinished, which would leave the folder empty.
func DropRetainedAppFolder(ctx context.Context, dest AppFolderSource, operationID string) error {
	parent, base, done, err := appFolderStep(ctx, dest, operationID, false)
	if err != nil {
		return err
	}
	defer done()
	stage, prev := restoreFolderNames(base, operationID)
	staged, current, _, err := folderStates(parent, stage, base, prev)
	if err == nil && (staged || !current) {
		err = errors.New("the restored copy is not in place")
	}
	if err == nil {
		err = removeIn(parent, prev)
	}
	return err
}

// AppFolderExists reports whether this host has the folder dest: a volume Docker has, or a share
// folder that was made. As for a read, a share folder a restore moved aside is an error.
func AppFolderExists(ctx context.Context, dest AppFolderSource) (bool, error) {
	if _, err := dest.key(); err != nil {
		return false, err
	}
	walk := &appFolderWalk{ctx: ctx, probe: true}
	err := walk.run(dest)
	return walk.found, err
}

// RemoveEmptyAppFolder removes, as a restore rolls back, a folder its stage made once the stage is
// removed: the volume, or the share folder and the empty folders above it inside its top folder. A folder
// that holds anything was not the restore's to remove and is left as it is.
func RemoveEmptyAppFolder(ctx context.Context, dest AppFolderSource, operationID string) error {
	parent, base, done, err := appFolderStep(ctx, dest, operationID, false)
	if noSuchVolume(err) || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer done()
	if aside, err := movedAside(parent, base); err != nil || aside {
		return errors.Join(err, errors.New("the restored copy is not undone"))
	}
	if dest.Volume != "" {
		folder, err := openBeneath(int(parent.Fd()), base, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		_, err = folder.Readdirnames(1)
		folder.Close()
		if err != io.EOF {
			return err // nil when it holds something
		}
		_, err = Docker(ctx, nil, "volume", "rm", dest.Volume)
		return err
	}
	// The folder, then each folder above it that is left empty, up to its top folder: nex/apps
	// for one Core made, the first folder otherwise. The folder itself is there only if it was.
	if err = removeEmptyIn(parent, base); err != nil {
		return err
	}
	share, err := openShare(dest.StorageID)
	if err != nil {
		return err
	}
	defer share.Close()
	parts := strings.Split(dest.Path, "/")
	top := 1
	if strings.HasPrefix(dest.Path, protocol.NexShareAppsDir+"/") {
		top = 2
	}
	for i := len(parts) - 2; i >= top; i-- {
		dir, err := openBeneath(int(share.Fd()), path.Join(dest.Directory, path.Join(parts[:i]...)), unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return err
		}
		err = removeEmptyIn(dir, parts[i])
		dir.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// removeEmptyIn removes the folder name in dir if it is empty.
func removeEmptyIn(dir *os.File, name string) error {
	err := unix.Unlinkat(int(dir.Fd()), name, unix.AT_REMOVEDIR)
	if errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

// BesideFolderName is the first free <folder>.restored-<date>[-n] next to a share folder, for a
// restored copy that must not overwrite the original. The executor records it before
// CreateBesideFolder, so a retry uses the same name.
func BesideFolderName(ctx context.Context, dest AppFolderSource, date time.Time) (string, error) {
	if dest.Volume != "" {
		return "", errors.New("only a share folder is restored beside the original")
	}
	if _, err := dest.key(); err != nil {
		return "", err
	}
	parent, base, err := openAppFolderParent(ctx, dest, false)
	if err != nil {
		return "", err
	}
	defer parent.Close()
	name := base + ".restored-" + date.UTC().Format("2006-01-02")
	for n := 1; n < 10000; n++ {
		candidate := name
		if n > 1 {
			candidate += "-" + strconv.Itoa(n)
		}
		if taken, err := existsIn(parent, candidate); err != nil || !taken {
			return candidate, err
		}
	}
	return "", errors.New("no free name for the restored folder")
}

// CreateBesideFolder moves the stage of dest into a new folder name next to it and returns that
// folder. The folder is made exclusively and marked .nex-restore-r<op8> before anything moves
// into it, so a folder with that name that is not this operation's is never taken or replaced; a
// re-run after a crash finishes the move. SettleBesideFolder removes the mark.
func CreateBesideFolder(ctx context.Context, dest AppFolderSource, operationID, name string) (AppFolderSource, error) {
	beside, parent, base, done, err := besideStep(ctx, dest, operationID, name)
	if err != nil {
		return AppFolderSource{}, err
	}
	defer done()
	stage, _ := restoreFolderNames(base, operationID)
	if err = createBeside(parent, stage, name, ".nex-restore-"+restoreTag(operationID)); err != nil {
		return AppFolderSource{}, err
	}
	return beside, nil
}

func createBeside(parent *os.File, stage, name, mark string) error {
	staged, err := existsIn(parent, stage)
	if err != nil {
		return err
	}
	folder, err := openBeneath(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY)
	if errors.Is(err, fs.ErrNotExist) && staged {
		// Making a folder is exclusive on every filesystem; a rename could replace an empty one.
		if err = unix.Mkdirat(int(parent.Fd()), name, 0700); err == nil {
			folder, err = openBeneath(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY)
		}
		if err == nil {
			err = createFileIn(folder, mark)
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		return errors.New("nothing is staged to put beside the folder")
	}
	if folder != nil {
		defer folder.Close()
	}
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			err = fmt.Errorf("%s already exists; choose another name", name)
		}
		return err
	}
	if ours, err := existsIn(folder, mark); err != nil || !ours {
		return errors.Join(err, fmt.Errorf("%s already exists; choose another name", name))
	}
	if !staged {
		return nil
	}
	from, err := openBeneath(int(parent.Fd()), stage, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer from.Close()
	entries, err := from.Readdirnames(-1)
	for _, entry := range entries {
		if err = moveNoReplace(from, folder, entry); errors.Is(err, unix.EEXIST) {
			err = fmt.Errorf("%s changed during the restore", name)
		}
		if err != nil {
			return err
		}
	}
	// The folder takes the restored folder's owner, mode and time, then the stage goes.
	info, err := from.Stat()
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	if err = errors.Join(folder.Chown(int(st.Uid), int(st.Gid)), folder.Chmod(info.Mode()&(fs.ModePerm|fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky))); err != nil {
		return err
	}
	if err = unix.Futimes(int(folder.Fd()), []unix.Timeval{unix.NsecToTimeval(st.Atim.Nano()), unix.NsecToTimeval(st.Mtim.Nano())}); err != nil {
		return err
	}
	if err = folder.Sync(); err == nil {
		err = unix.Unlinkat(int(parent.Fd()), stage, unix.AT_REMOVEDIR)
	}
	if err == nil {
		err = parent.Sync()
	}
	return err
}

// moveNoReplace moves entry from one folder to another, refusing with EEXIST to replace one there.
func moveNoReplace(from, to *os.File, entry string) error {
	return renameNoReplaceAt(int(from.Fd()), entry, int(to.Fd()), entry)
}

// RenameNoReplace renames from to to, refusing with EEXIST to replace anything at to.
func RenameNoReplace(from, to string) error {
	return renameNoReplaceAt(unix.AT_FDCWD, from, unix.AT_FDCWD, to)
}

var renameat2 = unix.Renameat2

// renameNoReplaceAt renames, refusing with EEXIST to replace the target. NFS does not offer that
// rename, so there a file gets its new name as a second link, which is refused if the name is
// taken, and then loses the old one.
func renameNoReplaceAt(fromDir int, from string, toDir int, to string) error {
	err := renameat2(fromDir, from, toDir, to, unix.RENAME_NOREPLACE)
	if !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOSYS) {
		return err
	}
	var source, target unix.Stat_t
	if err = unix.Fstatat(fromDir, from, &source, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if source.Mode&unix.S_IFMT == unix.S_IFDIR {
		// A folder cannot be linked. Its rename can replace nothing but an empty folder.
		if err = unix.Fstatat(toDir, to, &target, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			return unix.EEXIST
		} else if !errors.Is(err, unix.ENOENT) {
			return err
		}
		return unix.Renameat(fromDir, from, toDir, to)
	}
	if err = unix.Linkat(fromDir, from, toDir, to, 0); errors.Is(err, unix.EEXIST) {
		// An interrupted rename left both names on the one file.
		if statErr := unix.Fstatat(toDir, to, &target, unix.AT_SYMLINK_NOFOLLOW); statErr != nil ||
			target.Dev != source.Dev || target.Ino != source.Ino || target.Nlink < 2 {
			return err
		}
	} else if err != nil {
		return err
	}
	return unix.Unlinkat(fromDir, from, 0)
}

func createFileIn(dir *os.File, name string) error {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	unix.Close(fd)
	return dir.Sync()
}

// SettleBesideFolder removes the operation's mark from the folder CreateBesideFolder made, once the
// restore has settled; the folder is then the operator's. Once settled, it does nothing.
func SettleBesideFolder(ctx context.Context, dest AppFolderSource, operationID, name string) error {
	_, parent, base, done, err := besideStep(ctx, dest, operationID, name)
	if err != nil {
		return err
	}
	defer done()
	stage, _ := restoreFolderNames(base, operationID)
	if staged, err := existsIn(parent, stage); err != nil || staged {
		return errors.Join(err, errors.New("the restored folder is not in place"))
	}
	folder, err := openBeneath(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer folder.Close()
	if err = unix.Unlinkat(int(folder.Fd()), ".nex-restore-"+restoreTag(operationID), 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return folder.Sync()
}

func besideStep(ctx context.Context, dest AppFolderSource, operationID, name string) (AppFolderSource, *os.File, string, func(), error) {
	if dest.Volume != "" {
		return AppFolderSource{}, nil, "", nil, errors.New("only a share folder is restored beside the original")
	}
	parent, base, done, err := appFolderStep(ctx, dest, operationID, false)
	if err != nil {
		return AppFolderSource{}, nil, "", nil, err
	}
	if !strings.HasPrefix(name, base) || !besideSuffix.MatchString(name[len(base):]) {
		done()
		return AppFolderSource{}, nil, "", nil, fmt.Errorf("%q is not a restored folder of %s", name, base)
	}
	beside := dest
	beside.Path = path.Join(path.Dir(dest.Path), name)
	return beside, parent, base, done, nil
}

// New points are time-prefixed. A concurrent prune or an unavailable previous
// point just means uploading a full archive. Every new point stands alone.
func previousAppArchives(parent string, current protocol.BackupManifest) map[string]string {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return nil
	}
	for _, entry := range slices.Backward(entries) {
		if !entry.IsDir() || !protocol.ValidSnapshotOperationID(entry.Name()) {
			continue
		}
		dir := filepath.Join(parent, entry.Name())
		prior, _, err := ReadBackupManifest(dir)
		if err != nil || prior.RepositoryID != current.RepositoryID || prior.ClusterID != current.ClusterID ||
			prior.SourceAppID != current.SourceAppID || len(prior.Volumes) == 0 {
			continue
		}
		archives := map[string]string{}
		for _, v := range prior.Volumes {
			archives[v.Filename] = filepath.Join(dir, v.Filename)
		}
		return archives
	}
	return nil
}

// Clone into a separate staging inode, never a hard link to a published point.
// If the share cannot clone, try a server-side range copy. A partial copy is
// safe: patchAppArchive writes every byte it cannot match, including the tail.
func seedAppArchive(ctx context.Context, previous string, out *os.File, size int64) bool {
	in, err := openHostPath(previous, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return false
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	if info.Size() <= size && unix.IoctlFileClone(int(out.Fd()), int(in.Fd())) == nil {
		return true
	}
	var src, dst int64
	for limit := min(size, info.Size()); src < limit && ctx.Err() == nil; {
		n, err := unix.CopyFileRange(int(in.Fd()), &src, int(out.Fd()), &dst, int(min(64<<20, limit-src)), 0)
		if err != nil || n == 0 {
			break
		}
		TransferProgressFrom(ctx).alive()
	}
	return dst > 0
}

// Compare the newly captured tar with the independent copy, rewriting only
// changed blocks. Publication still verifies the whole result against the fresh
// capture digest, including bytes reused from a damaged or stale archive.
func patchAppArchive(ctx context.Context, out, in *os.File, size int64) error {
	progress := TransferProgressFrom(ctx)
	fresh, prior := make([]byte, 1<<20), make([]byte, 1<<20)
	for offset := int64(0); offset < size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		block := fresh[:min(int64(len(fresh)), size-offset)]
		if _, err := io.ReadFull(in, block); err != nil {
			return err
		}
		n, err := out.ReadAt(prior[:len(block)], offset)
		if err != nil && err != io.EOF {
			return err
		}
		if !bytes.Equal(block, prior[:n]) {
			if _, err := out.WriteAt(block, offset); err != nil {
				return err
			}
		}
		offset += int64(len(block))
		progress.Add(int64(len(block)))
	}
	return nil
}
