// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/nexvirtualization/nex/internal/protocol"
	"golang.org/x/sys/unix"
)

// Serialize browser operations locally. Callers fence native writers before mutations;
// external writers must be quiesced. Filesystem identity checks are not compare-and-swap.
var appsFilesMu sync.Mutex

func appFilesInRoot(ctx context.Context, root int, scope string, q protocol.AppFilesRequest) (protocol.AppFilesResult, error) {
	var err error
	var out protocol.AppFilesResult
	if err := q.Valid(); err != nil {
		return out, err
	}
	if protectedStoragePath(q.Path) || protectedStoragePath(q.Destination) {
		return out, errors.New("Nex control paths are protected")
	}
	appsFilesMu.Lock()
	defer appsFilesMu.Unlock()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	stat := func(path string) (unix.Stat_t, error) {
		var st unix.Stat_t
		fd, e := openStoragePath(root, path, unix.O_PATH)
		if e != nil {
			return st, e
		}
		defer unix.Close(fd)
		e = unix.Fstat(fd, &st)
		if e == nil && st.Mode&unix.S_IFMT != unix.S_IFDIR && (st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1) {
			e = errors.New("links and special files are not accessible")
		}
		return st, e
	}
	identity := func(st *unix.Stat_t, path string) string { return storageFileIdentity(st, scope, 0, path) }
	parent := func(path string) (int, string, error) {
		p, n := filepath.Split(path)
		fd, e := openStoragePath(root, strings.TrimSuffix(p, "/"), unix.O_RDONLY|unix.O_DIRECTORY)
		return fd, n, e
	}
	read := func(path string) ([]byte, string, error) {
		fd, e := openStoragePath(root, path, unix.O_RDONLY|unix.O_NONBLOCK)
		if e != nil {
			return nil, "", e
		}
		f := os.NewFile(uintptr(fd), "application file")
		defer f.Close()
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil {
			return nil, "", e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Size > protocol.AppFileBytesLimit {
			return nil, "", errors.New("only bounded regular files without hard links can be read")
		}
		b, e := io.ReadAll(io.LimitReader(f, protocol.AppFileBytesLimit+1))
		if len(b) > protocol.AppFileBytesLimit {
			return nil, "", errors.New("file exceeds limit")
		}
		var after unix.Stat_t
		if e == nil {
			e = unix.Fstat(fd, &after)
		}
		if e == nil && identity(&st, path) != identity(&after, path) {
			e = errors.New("file changed during read")
		}
		return b, identity(&after, path), e
	}
	if q.Operation == "list" {
		fd, e := openStoragePath(root, q.Path, unix.O_RDONLY|unix.O_DIRECTORY)
		if e != nil {
			return out, e
		}
		f := os.NewFile(uintptr(fd), "application directory")
		defer f.Close()
		names, e := f.Readdirnames(protocol.AppFileEntriesLimit + 1)
		if e != nil && e != io.EOF {
			return out, e
		}
		if len(names) > protocol.AppFileEntriesLimit {
			return out, errors.New("directory exceeds entry limit")
		}
		sort.Strings(names)
		out.Entries = []protocol.StorageFileEntry{}
		for _, n := range names {
			if protectedStoragePath(n) {
				continue
			}
			p := filepath.ToSlash(filepath.Join(q.Path, n))
			st, e := stat(p)
			if e != nil {
				continue
			}
			entry := storageFileEntry(n, &st, scope, 0, p)
			out.Entries = append(out.Entries, entry)
		}
		return out, nil
	}
	if q.Operation == "read" || q.Operation == "download" {
		out.Content, out.Identity, err = read(q.Path)
		return out, err
	}
	if q.Operation == "mkdir" {
		fd, n, e := parent(q.Path)
		if e != nil {
			return out, e
		}
		defer unix.Close(fd)
		if e = unix.Mkdirat(fd, n, 0755); e != nil {
			return out, e
		}
		return out, syncAppFileDirectories(fd)
	}
	var source unix.Stat_t
	if q.Operation != "write" && q.Operation != "upload" {
		source, err = stat(q.Path)
		if err != nil {
			return out, err
		}
		if identity(&source, q.Path) != q.Identity {
			return out, errors.New("source changed since inspection")
		}
	}
	destination := q.Destination
	if q.Operation == "write" || q.Operation == "upload" {
		destination = q.Path
	}
	if q.Operation == "delete" {
		fd, n, e := parent(q.Path)
		if e != nil {
			return out, e
		}
		defer unix.Close(fd)
		var now unix.Stat_t
		if e = unix.Fstatat(fd, n, &now, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return out, e
		}
		if identity(&now, q.Path) != q.Identity {
			return out, errors.New("source changed")
		}
		flags := 0
		if source.Mode&unix.S_IFMT == unix.S_IFDIR {
			flags = unix.AT_REMOVEDIR
		}
		if e = unix.Unlinkat(fd, n, flags); e != nil {
			return out, e
		}
		return out, syncAppFileDirectories(fd)
	}
	// Copy and move intentionally cover single files; folders can be renamed and empty
	// folders deleted. No recursive operation can consume unbounded work or partially delete a tree.
	if q.Operation == "copy" && source.Mode&unix.S_IFMT != unix.S_IFREG {
		return out, errors.New("copy supports regular files only")
	}
	dfd, dn, err := parent(destination)
	if err != nil {
		return out, err
	}
	defer unix.Close(dfd)
	checkDestination := func() error {
		var st unix.Stat_t
		e := unix.Fstatat(dfd, dn, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(e, unix.ENOENT) {
			if q.Overwrite {
				return errors.New("destination disappeared")
			}
			return nil
		}
		if e != nil {
			return e
		}
		if !q.Overwrite {
			return errors.New("destination exists; explicit overwrite and identity required")
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || identity(&st, destination) != q.DestinationIdentity {
			return errors.New("destination changed or is not a regular file")
		}
		return nil
	}
	if err = checkDestination(); err != nil {
		return out, err
	}
	if q.Operation == "rename" || q.Operation == "move" {
		sfd, sn, e := parent(q.Path)
		if e != nil {
			return out, e
		}
		defer unix.Close(sfd)
		var now unix.Stat_t
		if e = unix.Fstatat(sfd, sn, &now, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return out, e
		}
		if identity(&now, q.Path) != q.Identity {
			return out, errors.New("source changed")
		}
		flags := uint(unix.RENAME_NOREPLACE)
		if q.Overwrite {
			flags = 0
		}
		if e = unix.Renameat2(sfd, sn, dfd, dn, flags); e != nil {
			return out, e
		}
		return out, syncAppFileDirectories(sfd, dfd)
	}
	content := q.Content
	if q.Operation == "copy" {
		var id string
		content, id, err = read(q.Path)
		if err != nil {
			return out, err
		}
		if id != q.Identity {
			return out, errors.New("source changed")
		}
	}
	// A random sibling created with O_EXCL avoids both truncation and link traversal.
	name := ".nex-file-" + randomFileSuffix()
	fd, err := unix.Openat(dfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return out, err
	}
	defer unix.Unlinkat(dfd, name, 0)
	f := os.NewFile(uintptr(fd), "application upload")
	// Preserve an existing application's ownership and access mode when replacing it.
	// New files use the platform's normal root ownership and readable file mode.
	mode := uint32(0644)
	if q.Overwrite {
		var st unix.Stat_t
		e := unix.Fstatat(dfd, dn, &st, unix.AT_SYMLINK_NOFOLLOW)
		if e != nil {
			f.Close()
			return out, e
		}
		mode = st.Mode & 0777
		err = unix.Fchown(fd, int(st.Uid), int(st.Gid))
	}
	if err == nil {
		err = unix.Fchmod(fd, mode)
	}
	if err == nil {
		_, err = f.Write(content)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if err = checkDestination(); err != nil {
		return out, err
	}
	flags := uint(unix.RENAME_NOREPLACE)
	if q.Overwrite {
		flags = 0
	}
	if err = unix.Renameat2(dfd, name, dfd, dn, flags); err != nil {
		return out, err
	}
	if err = syncAppFileDirectories(dfd); err != nil {
		return out, err
	}
	var st unix.Stat_t
	err = unix.Fstatat(dfd, dn, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		out.Identity = identity(&st, destination)
	}
	if err != nil {
		err = errors.New("file operation applied but result inspection failed; outcome uncertain, inspect before retrying: " + err.Error())
	}
	return out, err
}

var appFilesSyncDirectory = unix.Fsync

// A namespace change is acknowledged only after the directory entries are durable.
func syncAppFileDirectories(fds ...int) error {
	for _, fd := range fds {
		if err := appFilesSyncDirectory(fd); err != nil {
			return errors.New("file operation applied but directory sync failed; outcome uncertain, inspect before retrying: " + err.Error())
		}
	}
	return nil
}
