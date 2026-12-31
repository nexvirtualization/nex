// SPDX-License-Identifier: AGPL-3.0-only
package appruntime

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func readTrusted(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("trusted path must be canonical and absolute")
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return readAt(fd, strings.TrimPrefix(path, "/"), limit, 0)
}

// Walk pinned directory descriptors, never following a symlink, and validate
// each opened inode before reading. Atomic replacement cannot redirect the walk.
func readAt(root int, path string, limit int64, uid uint32) ([]byte, error) {
	parts := strings.Split(path, "/")
	fd, err := unix.FcntlInt(uintptr(root), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { unix.Close(fd) }()
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, errors.New("invalid trusted path component")
		}
		var st unix.Stat_t
		if err = unix.Fstat(fd, &st); err != nil {
			return nil, err
		}
		if st.Uid != uid || st.Mode&0022 != 0 {
			return nil, fmt.Errorf("untrusted parent ownership or permissions (uid=%d mode=%o)", st.Uid, st.Mode)
		}
		flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, part, flags, 0)
		if err != nil {
			return nil, err
		}
		unix.Close(fd)
		fd = next
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Uid != uid || st.Mode&0022 != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > limit || st.Size < 0 {
		return nil, errors.New("untrusted file ownership, permissions, type or size")
	}
	// Dup so os.File owns only its descriptor.
	copyFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(copyFD), "trusted metadata")
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("trusted file exceeds bound")
	}
	return data, err
}
