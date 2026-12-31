// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The host-to-host disk transfer (internal/agent/disk_transfer.go) writes only to paths this
// file approves: a file directly inside a VM's directory of a registered file repository, or an
// existing logical volume of a registered shared LVM volume group.

var diskTransferFileName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// diskTransferFileRoot is the directory a usable file repository keeps its VM directories under.
func diskTransferFileRoot(s protocol.StorageRegistration) (string, bool) {
	if s.Tombstone || s.Status != "" && s.Status != "succeeded" || protocol.IsSharedLVM(s) {
		return "", false
	}
	switch s.StorageKind() {
	case protocol.StorageKindLocal, protocol.StorageKindNFS, protocol.StorageKindZFS, protocol.StorageKindSMB:
		root := storageRegistrationPath(s)
		if root == "" || !filepath.IsAbs(root) {
			return "", false
		}
		return filepath.Clean(root), true
	}
	return "", false
}

// diskTransferVolumeRepository finds the registered shared LVM repository of an LV path.
func diskTransferVolumeRepository(registrations []protocol.StorageRegistration, path string) (protocol.StorageRegistration, bool) {
	vg, _, ok := lvmVolumeOf(path)
	if !ok {
		return protocol.StorageRegistration{}, false
	}
	for _, s := range registrations {
		if !s.Tombstone && (s.Status == "" || s.Status == "succeeded") && sharedLVMVolumeGroup(s) == vg {
			return s, true
		}
	}
	return protocol.StorageRegistration{}, false
}

// diskTransferDirShape reports whether dir has the shape of a VM directory, <root>/nex/vms/<folder>.
func diskTransferDirShape(dir string) bool {
	return filepath.IsAbs(dir) && filepath.Clean(dir) == dir && protocol.ValidStorageFolder(filepath.Base(dir)) &&
		nexVMsDir(filepath.Dir(dir))
}

// nexVMsDir reports whether dir is a storage root's nex/vms folder.
func nexVMsDir(dir string) bool {
	return strings.HasSuffix(dir, "/"+protocol.NexShareVMsDir)
}

// diskTransferFileShape reports whether path has the shape of a transferred file: a plainly
// named file directly inside a VM directory.
func diskTransferFileShape(path string) bool {
	base := filepath.Base(path)
	return diskTransferFileName.MatchString(base) && base != "." && base != ".." && !strings.HasSuffix(base, ".part") &&
		diskTransferDirShape(filepath.Dir(path))
}

// NoSymlinksBelow refuses a path with a symbolic link, or a non-directory parent, below root.
// Components that do not exist yet are accepted: the caller creates them.
func NoSymlinksBelow(root, path string) error {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return errors.New(path + " is outside " + root)
	}
	p := root
	parts := strings.Split(rel, "/")
	for i, part := range parts {
		p = filepath.Join(p, part)
		info, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New(p + " is a symbolic link")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return errors.New(p + " is not a directory")
		}
	}
	return nil
}

// DiskTransferTargetAllowed returns the repository a transfer may write target on, or why not.
func DiskTransferTargetAllowed(registrations []protocol.StorageRegistration, target string) (protocol.StorageRegistration, error) {
	if !filepath.IsAbs(target) || filepath.Clean(target) != target {
		return protocol.StorageRegistration{}, errors.New("target " + target + " is not a canonical absolute path")
	}
	if s, ok := diskTransferVolumeRepository(registrations, target); ok {
		if err := checkManagedVolume(target); err != nil {
			return protocol.StorageRegistration{}, fmt.Errorf("target %s: %w", target, err)
		}
		return s, nil
	}
	if !diskTransferFileShape(target) {
		return protocol.StorageRegistration{}, errors.New("target " + target + " is not a file of a VM directory or a VM volume")
	}
	root := strings.TrimSuffix(filepath.Dir(filepath.Dir(target)), "/"+protocol.NexShareVMsDir)
	for _, s := range registrations {
		if r, ok := diskTransferFileRoot(s); ok && r == root {
			if err := NoSymlinksBelow(root, target); err != nil {
				return protocol.StorageRegistration{}, fmt.Errorf("target %s: %w", target, err)
			}
			return s, nil
		}
	}
	return protocol.StorageRegistration{}, errors.New("target " + target + " is not on a storage repository registered on this host")
}

// DiskTransferSourceAllowed accepts a regular file under <repository>/nex/vms/<folder>/ of a
// registered file repository, or an existing logical volume of a registered shared LVM volume group.
func DiskTransferSourceAllowed(registrations []protocol.StorageRegistration, source string) error {
	if !filepath.IsAbs(source) || filepath.Clean(source) != source {
		return errors.New("source " + source + " is not a canonical absolute path")
	}
	if _, ok := diskTransferVolumeRepository(registrations, source); ok {
		return checkManagedVolume(source)
	}
	for _, s := range registrations {
		root, ok := diskTransferFileRoot(s)
		if !ok {
			continue
		}
		rest, found := strings.CutPrefix(source, filepath.Join(root, protocol.NexShareVMsDir)+"/")
		parts := strings.Split(rest, "/")
		if !found || len(parts) < 2 || !protocol.ValidStorageFolder(parts[0]) {
			continue
		}
		if err := NoSymlinksBelow(root, source); err != nil {
			return err
		}
		if info, err := os.Lstat(source); err != nil || !info.Mode().IsRegular() {
			return errors.New("source " + source + " is not a file")
		}
		return nil
	}
	return errors.New("source " + source + " is not a VM file or volume of a storage repository registered on this host")
}

// ReserveDiskTransferSpace proves the repository is ready and has bytes free beside its reserve.
func (e *ManagedEngine) ReserveDiskTransferSpace(ctx context.Context, storageID string, bytes uint64) error {
	js, _ := e.readable()
	_, _, err := managedStorageByID(ctx, js, storageID, bytes)
	return err
}

// CreateDiskTransferDir creates the VM directory dir of storageID's repository as a new VM would
// have it, with the folders above it (a host that never held a VM on it has none), each with the
// same ownership, modes and symlink checks as every other VM directory. dir must be
// <repository root>/nex/vms/<folder> of that repository; one that already exists is accepted, for
// the caller to check. created reports that this call's exclusive mkdir made dir.
func (e *ManagedEngine) CreateDiskTransferDir(ctx context.Context, storageID, dir string) (created bool, err error) {
	js, _ := e.readable()
	s, err := managedStorage(js, storageID)
	if err != nil {
		return false, err
	}
	root, ok := diskTransferFileRoot(s)
	if !ok || !diskTransferDirShape(dir) || filepath.Dir(dir) != filepath.Join(root, protocol.NexShareVMsDir) {
		return false, errors.New("directory " + dir + " is not a VM directory of repository " + storageID)
	}
	if err = managedRepositorySubdir(ctx, js, storageID, filepath.Dir(dir)); err != nil {
		return false, err
	}
	if _, created, err = managedDirectory(dir); err != nil {
		return false, err
	}
	if created {
		if err = syncManagedDir(filepath.Dir(dir)); err != nil {
			return true, err
		}
	}
	return created, managedRepositorySubdir(ctx, js, storageID, dir)
}

// DiskTransferRebase points the received qcow2 image at its backing file without opening it.
func DiskTransferRebase(ctx context.Context, path, backing string) error {
	if _, err := nativeRun(ctx, "qemu-img", "rebase", "-u", "-f", "qcow2", "-F", "qcow2", "-b", backing, path); err != nil {
		return fmt.Errorf("cannot point %s at its backing file: %w", filepath.Base(path), err)
	}
	return nil
}

// DiskTransferOpenBlock opens an existing VM volume to read or to write in place.
func DiskTransferOpenBlock(path string, write bool) (*os.File, error) {
	if err := checkManagedVolume(path); err != nil {
		return nil, err
	}
	flag := os.O_RDONLY
	if write {
		flag = os.O_RDWR
	}
	return openVolume(path, flag)
}

// DiskTransferNewVolumeAllowed is DiskTransferTargetAllowed for a logical volume the receiver is
// about to create: a Nex VM volume of a registered shared LVM volume group, without needing it to
// exist yet.
func DiskTransferNewVolumeAllowed(registrations []protocol.StorageRegistration, target string) (protocol.StorageRegistration, error) {
	s, ok := diskTransferVolumeRepository(registrations, target)
	vg, name, named := lvmVolumeOf(target)
	if !ok || !named || !lvmGuestVolumeNameFits(vg, name) {
		return protocol.StorageRegistration{}, errors.New("target " + target + " is not a VM volume of a shared LVM repository registered on this host")
	}
	return s, nil
}

// TakeDiskTransferVolume makes the volume path for a transfer, sized for a qcow2 image of
// virtualBytes as a new VM disk's is, held exclusively on this host and recorded in acquire. A
// volume acquire records is held again once its identity is checked; any other is refused.
func TakeDiskTransferVolume(ctx context.Context, acquire Acquisition, path string, virtualBytes uint64) error {
	vg, name, ok := lvmVolumeOf(path)
	if !ok || virtualBytes == 0 {
		return errors.New("invalid VM volume to create")
	}
	_, err := acquire.Take(ctx, path, func() error { return lvmCreateImage(ctx, vg, name, virtualBytes) })
	return err
}
