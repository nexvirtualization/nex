// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// OwnedArtifact is a file, folder or logical volume an operation made with its own exclusive
// create (O_EXCL, mkdir, lvcreate), recorded with the identity read back right after it: device and
// inode for a file or folder, lv_uuid for a volume. An operation removes, reactivates or writes over
// an artifact only while it still has that identity; anything else it leaves for an operator.
type OwnedArtifact struct {
	Path       string `json:"path"`
	Device     uint64 `json:"device,omitempty"`
	Inode      uint64 `json:"inode,omitempty"`
	VolumeUUID string `json:"volume_uuid,omitempty"`
	// Tree is a directory the operation built whole under another name and renamed into place (a
	// snapshot point's TPM state tree), so its contents are the operation's too.
	Tree bool `json:"tree,omitempty"`
}

// ArtifactIdentity reads path's identity. A symbolic link has none.
func ArtifactIdentity(ctx context.Context, path string) (OwnedArtifact, error) {
	if _, _, volume := lvmVolumeOf(path); volume {
		id, err := lvmVolumeUUID(ctx, path)
		return OwnedArtifact{Path: path, VolumeUUID: id}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return OwnedArtifact{}, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSymlink != 0 {
		return OwnedArtifact{}, errors.New(path + " has no file identity")
	}
	return OwnedArtifact{Path: path, Device: uint64(stat.Dev), Inode: stat.Ino}, nil
}

// Holds reports whether the artifact is still the one recorded. One that is gone is not.
func (a OwnedArtifact) Holds(ctx context.Context) (bool, error) {
	if _, _, volume := lvmVolumeOf(a.Path); volume {
		if exists, err := lvmVolumeExists(ctx, a.Path); err != nil || !exists {
			return false, err
		}
	}
	now, err := ArtifactIdentity(ctx, a.Path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	now.Tree = a.Tree
	return err == nil && now == a, err
}

// lvmVolumeUUID reads a logical volume's lv_uuid, which lvrename keeps.
func lvmVolumeUUID(ctx context.Context, path string) (string, error) {
	vg, name, _ := lvmVolumeOf(path)
	out, err := nativeRun(ctx, "lvs", "--noheadings", "--options", "lv_uuid", vg+"/"+name)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(out))
	if id == "" || len(strings.Fields(id)) != 1 {
		return "", errors.New("the identity of volume " + path + " is unavailable")
	}
	return id, nil
}

// vmFolderNames are folder and its numbered names (protocol.NumberedStorageFolder), in order; none
// for a folder that is not valid.
func vmFolderNames(folder string) []string {
	if !protocol.ValidStorageFolder(folder) {
		return nil
	}
	names := []string{folder}
	for n := 1; n <= protocol.MaxStorageFolderNumber; n++ {
		names = append(names, protocol.NumberedStorageFolder(folder, n))
	}
	return names
}

// BusyVMFolders lists which of folder's names exist in root, a storage's nex/vms or nex/apps
// folder, as anything but an empty directory.
func BusyVMFolders(root, folder string) ([]string, error) {
	var busy []string
	for _, name := range vmFolderNames(folder) {
		if held, err := vmFolderBusy(filepath.Join(root, name)); err != nil {
			return nil, err
		} else if held {
			busy = append(busy, name)
		}
	}
	return busy, nil
}

// FirstFreeFolder is the first of folder's names that busy does not list.
func FirstFreeFolder(folder string, busy []string) (string, error) {
	names := vmFolderNames(folder)
	if names == nil {
		return "", errors.New(folder + " is not a VM or application folder name")
	}
	for _, name := range names {
		if !slices.Contains(busy, name) {
			return name, nil
		}
	}
	return "", fmt.Errorf("folder %s and its numbered names up to -%d hold other files; remove leftover folders in Files", folder, protocol.MaxStorageFolderNumber)
}

// FreeVMFolder is the first of folder's names that is free in every one of roots.
func FreeVMFolder(roots []string, folder string) (string, error) {
	var busy []string
	for _, root := range roots {
		held, err := BusyVMFolders(root, folder)
		if err != nil {
			return "", err
		}
		busy = append(busy, held...)
	}
	return FirstFreeFolder(folder, busy)
}

// FreeFolderOn is the first of folder's names that none of storages reports holding files.
func FreeFolderOn(storages map[string]MigrationStorage, folder string) (string, error) {
	var busy []string
	for _, s := range storages {
		busy = append(busy, s.BusyFolders...)
	}
	return FirstFreeFolder(folder, busy)
}

// vmFolderBusy reports whether dir exists as anything but an empty directory.
func vmFolderBusy(dir string) (bool, error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.IsDir() {
		return true, err
	}
	entries, err := os.ReadDir(dir)
	return len(entries) > 0, err
}

// vmFolderRoots are the nex/vms folders of the file storages spec's disks use.
func vmFolderRoots(js []managedJournal, spec protocol.VMCreateSpec) []string {
	var roots []string
	for _, d := range spec.Disks {
		if s, err := managedStorage(js, d.StorageID); err == nil && migrationFileStorage(s) && sharedLVMVolumeGroup(s) == "" {
			if root := filepath.Join(storageRegistrationPath(s), protocol.NexShareVMsDir); !slices.Contains(roots, root) {
				roots = append(roots, root)
			}
		}
	}
	return roots
}

// vmFolderLookupTimeout bounds VMFolderFor, which runs before a create is journaled, so a storage
// mount that does not answer cannot hold the caller.
const vmFolderLookupTimeout = 5 * time.Second

// VMFolderFor is the folder a new VM of spec gets: spec's, or the first numbered one free on every
// file storage its disks use. A lookup that fails or does not finish in time leaves spec's folder,
// which the create then uses only if it is free.
func (e *ManagedEngine) VMFolderFor(spec protocol.VMCreateSpec) string {
	js, _ := e.readable()
	found := make(chan string, 1)
	go func() {
		folder, err := FreeVMFolder(vmFolderRoots(js, spec), spec.Folder)
		if err != nil {
			folder = spec.Folder
		}
		found <- folder
	}()
	select {
	case folder := <-found:
		return folder
	case <-time.After(vmFolderLookupTimeout):
		return spec.Folder
	}
}

// Acquisition is where an operation records what it makes before writing into it: a live move's
// TPM record or a disk transfer's reservation. Save persists *Owned.
type Acquisition struct {
	Owned *[]OwnedArtifact
	Save  func() error
}

// Take returns path's identity for writing into it: the recorded one when the artifact still holds
// it (a volume is then held exclusively here and checked again), or that of a new artifact create
// made, recorded before anything is written. An artifact found unrecorded makes create fail.
func (a Acquisition) Take(ctx context.Context, path string, create func() error) (OwnedArtifact, error) {
	if owned, recorded := a.Recorded(path); recorded {
		holds, err := owned.Holds(ctx)
		if vg, name, volume := lvmVolumeOf(path); holds && err == nil && volume {
			if _, err = nativeRun(ctx, "lvchange", "--activate", "ey", vg+"/"+name); err == nil {
				holds, err = owned.Holds(ctx)
			}
		}
		if err != nil || !holds {
			return OwnedArtifact{}, errors.Join(errors.New(path+" is no longer the one this operation made; inspect it on the host"), err)
		}
		return owned, nil
	}
	if err := create(); err != nil {
		return OwnedArtifact{}, fmt.Errorf("%s already exists or cannot be created; another VM or a leftover may hold it, so inspect it before recovery: %w", path, err)
	}
	return a.Record(ctx, path, false)
}

// Record saves the identity of path, which this operation has just made; tree marks a directory it
// built whole, whose contents are its too.
func (a Acquisition) Record(ctx context.Context, path string, tree bool) (OwnedArtifact, error) {
	owned, err := ArtifactIdentity(ctx, path)
	if err == nil {
		owned.Tree = tree
		*a.Owned = append(*a.Owned, owned)
		err = a.Save()
	}
	return owned, err
}

// Recorded returns the record of path, if any.
func (a Acquisition) Recorded(path string) (OwnedArtifact, bool) {
	i := slices.IndexFunc(*a.Owned, func(o OwnedArtifact) bool { return o.Path == path })
	if i < 0 {
		return OwnedArtifact{}, false
	}
	return (*a.Owned)[i], true
}

// CreateEmptyFile makes path exclusively, empty and owner-only.
func CreateEmptyFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err == nil {
		err = f.Close()
	}
	return err
}

// writeOwnedFile copies source into destination, a file this operation owns as owned, unless it
// already holds sha256 and size. The file is opened, checked to still be owned, rewritten, and
// checked to hold sha256 and size.
func writeOwnedFile(ctx context.Context, phase, source, destination string, owned OwnedArtifact, sha256 string, size int64) error {
	if same, _ := fileHolds(ctx, destination, sha256, size); same || ctx.Err() != nil {
		return ctx.Err()
	}
	in, err := openRegularNoFollow(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(destination, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer out.Close()
	info, err := out.Stat()
	if err != nil {
		return err
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || uint64(stat.Dev) != owned.Device || stat.Ino != owned.Inode {
		return errors.New(destination + " is no longer the file this operation made; inspect it on the host")
	}
	if err = out.Truncate(0); err != nil {
		return err
	}
	TransferProgressFrom(ctx).Begin(phase, 0, size)
	if err = copyFileCounted(ctx, out, in); err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if err = out.Close(); err != nil {
		return err
	}
	if same, err := fileHolds(ctx, destination, sha256, size); err != nil {
		return err
	} else if !same {
		return errors.New(destination + " does not hold the restored data once written")
	}
	return nil
}

// syncOwnedDir makes an artifact removal durable in its parent directory. Tests replace it.
var syncOwnedDir = syncManagedDir

// RemoveOwned removes an artifact while it still has its recorded identity: a TPM container is
// unmounted first, a tree goes with its contents, and a folder goes only once empty. One that is
// gone, changed or (a folder) still holds what others made is left.
func RemoveOwned(ctx context.Context, a OwnedArtifact) error {
	holds, err := a.Holds(ctx)
	if err != nil || !holds {
		return err
	}
	_, _, volume := lvmVolumeOf(a.Path)
	switch {
	case tpmContainer(a.Path):
		return removeTPMContainer(ctx, a.Path)
	case volume:
		return lvmRemoveVolume(ctx, a.Path)
	case a.Tree:
		if err = os.RemoveAll(a.Path); err == nil {
			err = syncOwnedDir(filepath.Dir(a.Path))
		}
		return err
	}
	if err = os.Remove(a.Path); errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncOwnedDir(filepath.Dir(a.Path))
}
