// SPDX-License-Identifier: AGPL-3.0-only
package controllerrecovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const maxDatabaseBytes int64 = 512 << 20
const maxPrivateBytes int64 = 64 << 10

func absolute(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", errors.New("explicit absolute paths are required")
	}
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		if part == ".." {
			return "", errors.New("parent traversal is not permitted")
		}
	}
	return filepath.Clean(path), nil
}

func openDirectory(path string, private bool) (*os.File, error) {
	return openDirectoryPath(path, private, false)
}

func openDirectoryPath(path string, private, output bool) (*os.File, error) {
	path, err := absolute(path)
	if err != nil {
		return nil, err
	}
	descriptor, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	for _, part := range strings.Split(path, "/") {
		if part != "" {
			next, openErr := unix.Openat(descriptor, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			unix.Close(descriptor)
			if openErr != nil {
				return nil, fmt.Errorf("real directory required: %w", openErr)
			}
			descriptor = next
		}
		var stat unix.Stat_t
		if err = unix.Fstat(descriptor, &stat); err != nil {
			unix.Close(descriptor)
			return nil, err
		}
		if (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) && (output || os.Geteuid() != 0)) ||
			(stat.Mode&0022 != 0 && !(stat.Uid == 0 && stat.Mode&unix.S_ISVTX != 0)) {
			unix.Close(descriptor)
			return nil, errors.New("unsafe directory ownership or permissions")
		}
	}
	directory := os.NewFile(uintptr(descriptor), path)
	info, err := directory.Stat()
	if err != nil || (private && info.Mode().Perm()&0077 != 0) {
		directory.Close()
		return nil, errors.New("selected directory must be private (0700)")
	}
	return directory, nil
}

func openPrivate(path string, limit int64) (*os.File, error) {
	return openRegular(path, limit, true)
}

func openRegular(path string, limit int64, private bool) (*os.File, error) {
	path, err := absolute(path)
	if err != nil {
		return nil, err
	}
	parent, err := openDirectory(filepath.Dir(path), false)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	descriptor, err := unix.Openat(int(parent.Fd()), filepath.Base(path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(descriptor), path)
	info, err := file.Stat()
	var stat, parentStat unix.Stat_t
	statErr := unix.Fstat(descriptor, &stat)
	parentErr := unix.Fstat(int(parent.Fd()), &parentStat)
	unsafeMode := os.FileMode(0022)
	if private {
		unsafeMode = 0077
	}
	if err != nil || statErr != nil || parentErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&unsafeMode != 0 ||
		stat.Nlink != 1 || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) && !(os.Geteuid() == 0 && stat.Uid == parentStat.Uid)) || info.Size() > limit {
		file.Close()
		return nil, errors.New("bounded regular private file with safe ownership and no hard links required")
	}
	return file, nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
	file, err := openPrivate(path, limit)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("private file exceeds size bound")
	}
	return data, err
}

func writePrivate(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func lockFile(path string, create bool) (*os.File, error) {
	parent, err := openDirectory(filepath.Dir(path), false)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	flags := os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if create {
		flags |= os.O_CREATE
	}
	file, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	checked, err := openPrivate(path, maxPrivateBytes)
	if err == nil {
		openedInfo, openedErr := file.Stat()
		checkedInfo, checkedErr := checked.Stat()
		checked.Close()
		if openedErr != nil || checkedErr != nil || !os.SameFile(openedInfo, checkedInfo) {
			err = errors.New("offline lock changed during validation")
		} else {
			err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		}
	}
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("offline lock unavailable: %w", err)
	}
	return file, nil
}

func absent(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("must not exist: %s", filepath.Base(path))
}

func stageTarget(target string) (string, *os.File, error) {
	target, err := absolute(target)
	if err != nil {
		return "", nil, err
	}
	parent, err := openDirectoryPath(filepath.Dir(target), true, true)
	if err != nil {
		return "", nil, err
	}
	var stat unix.Stat_t
	if err = unix.Fstat(int(parent.Fd()), &stat); err != nil || stat.Uid != uint32(os.Geteuid()) {
		parent.Close()
		return "", nil, errors.New("private destination parent must be owned by the invoking account")
	}
	if err = absent(target); err != nil {
		parent.Close()
		return "", nil, err
	}
	stage, err := os.MkdirTemp(filepath.Dir(target), ".controller-recovery-")
	if err != nil {
		parent.Close()
		return "", nil, err
	}
	return stage, parent, nil
}

func publish(ctx context.Context, stage, target string, parent *os.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	directory, err := os.Open(stage)
	if err != nil {
		return err
	}
	err = directory.Sync()
	directory.Close()
	if err != nil {
		return err
	}
	if err = unix.Renameat2(int(parent.Fd()), filepath.Base(stage), int(parent.Fd()), filepath.Base(target), unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("new-target publication refused: %w", err)
	}
	if err = parent.Sync(); err != nil {
		return fmt.Errorf("complete target published but parent durability unconfirmed; inspect target before retry: %w", err)
	}
	return nil
}
