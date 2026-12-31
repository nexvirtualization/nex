// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	localFilesInspect   = prepareLocal
	localFilesMountInfo = func() ([]byte, error) { return os.ReadFile("/proc/self/mountinfo") }
	// localFilesUUID is the UUID blkid reads from the filesystem on a block device, or "".
	localFilesUUID = func(device string) string {
		out, err := run(context.Background(), "blkid", "-o", "value", "-s", "UUID", device)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
)

// hostMount is one line of the host's mount table.
type hostMount struct{ id, root, point, fstype, source string }

func hostMounts(mountinfo []byte) ([]hostMount, error) {
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	var mounts []hostMount
	scanner := bufio.NewScanner(bytes.NewReader(mountinfo))
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			return nil, errors.New("invalid host mount table")
		}
		m := hostMount{id: fields[0], root: unescape.Replace(fields[3]), point: unescape.Replace(fields[4])}
		if !filepath.IsAbs(m.point) {
			return nil, errors.New("invalid host mount path")
		}
		// The type and source follow the separator that ends the optional fields.
		if i := slices.Index(fields[6:], "-"); i >= 0 && 6+i+2 < len(fields) {
			m.fstype, m.source = fields[6+i+1], unescape.Replace(fields[6+i+2])
		}
		mounts = append(mounts, m)
	}
	return mounts, scanner.Err()
}

// coveringMount is the mount path lies on.
func coveringMount(path string, mountinfo []byte) (hostMount, error) {
	mounts, err := hostMounts(mountinfo)
	if err != nil {
		return hostMount{}, err
	}
	var covering hostMount
	for _, m := range mounts {
		if path != m.point && m.point != "/" && !strings.HasPrefix(path, m.point+"/") {
			continue
		}
		if !filepath.IsAbs(m.root) {
			return hostMount{}, errors.New("invalid host mount path")
		}
		if len(m.point) >= len(covering.point) {
			covering = m
		}
	}
	if covering.point == "" {
		return hostMount{}, errors.New("local filesystem mount is unavailable")
	}
	return covering, nil
}

// filesystemUUID is the UUID of the mounted filesystem when it lies on a block device, or "".
func (m hostMount) filesystemUUID() string {
	if !strings.HasPrefix(m.source, "/dev/") {
		return ""
	}
	return localFilesUUID(m.source)
}

// localFilesystemIdentity binds the registration to the filesystem and the
// specific mount covering the repository, including bind-mount roots, and to the
// UUID of that filesystem when it lies on a block device (empty when unreadable).
// Mount IDs and device numbers are not stable across boots and are not persisted.
func localFilesystemIdentity(path, fsid string, mountinfo []byte) (*protocol.LocalStorageIdentity, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || fsid == "" || fsid == "0000000000000000" {
		return nil, errors.New("local filesystem identity is unavailable")
	}
	m, err := coveringMount(path, mountinfo)
	if err != nil {
		return nil, err
	}
	return &protocol.LocalStorageIdentity{FilesystemID: fsid, MountPoint: m.point, MountRoot: m.root, FilesystemUUID: m.filesystemUUID()}, nil
}

func observedLocalFilesIdentity(access storageAccess) (*protocol.LocalStorageIdentity, error) {
	mounts, err := localFilesMountInfo()
	if err != nil {
		return nil, errors.New("cannot inspect local filesystem mount")
	}
	return localFilesystemIdentity(access.Path, access.FilesystemID, mounts)
}

// localFilesystemUnknown refuses to add a local folder whose filesystem Core could not identify.
func localFilesystemUnknown(err error) error {
	log.Printf("local storage was not added: %v", err)
	return errors.New("Core could not identify the filesystem this folder is on; check that its disk is mounted, then try again")
}

// filesystemRecorded reports whether s can prove it is the storage that was registered.
func filesystemRecorded(s protocol.StorageRegistration) bool {
	local := s.Identity.Local
	return s.StorageKind() != protocol.StorageKindLocal || local != nil && local.FilesystemID != "" && local.MountPoint != "" && local.MountRoot != ""
}

// onXFS reports whether path lies on a mounted XFS filesystem.
func onXFS(path string) bool {
	mounts, err := localFilesMountInfo()
	if err != nil {
		return false
	}
	m, err := coveringMount(path, mounts)
	return err == nil && m.fstype == "xfs"
}

func verifyLocalFilesIdentity(storage protocol.StorageRegistration) error {
	if !filesystemRecorded(storage) {
		return errors.New("local repository has no registration-time filesystem identity; filesystem browsing is unavailable")
	}
	access, err := localFilesInspect(storage)
	if err != nil {
		return err
	}
	current, err := observedLocalFilesIdentity(access)
	if err != nil {
		return err
	}
	registered := *storage.Identity.Local
	// blkid can fail, so a UUID missing on either side is unknown, not a mismatch.
	if registered.FilesystemUUID == "" || current.FilesystemUUID == "" {
		registered.FilesystemUUID = current.FilesystemUUID
	} else if registered.FilesystemUUID == current.FilesystemUUID && onXFS(access.Path) {
		// XFS derives its filesystem ID from the device number, which can change at a reboot. On
		// Btrfs only that ID tells one subvolume from another.
		registered.FilesystemID = current.FilesystemID
	}
	if registered != *current {
		return errors.New("local repository filesystem or mount differs from its registration")
	}
	return nil
}
