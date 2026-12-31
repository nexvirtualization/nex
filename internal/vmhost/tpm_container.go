// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A TPM VM with a disk keeps its swtpm state in a TPM container beside its first disk: a small
// ext4 filesystem in a logical volume of its own on shared LVM, or in an image file in its VM
// directory on file storage (local, ZFS, NFS, SMB). Only the host running the VM mounts it, at
// libvirt's own state directory /var/lib/libvirt/swtpm/<uuid>, so the domain XML, AppArmor's
// per-VM rule and libvirt's TPM handling stay as they are: libvirt sees ext4, never the storage
// below, and carries a live migration's TPM state in QEMU's migration stream. One writer at a
// time: the exclusive LV lock on shared LVM, ext4 multi-mount protection on an image, and the
// prepare hook refusing a start without the mount (StorageGuard). A diskless VM keeps libvirt's
// state directory on its host.

// tpmContainerBytes is the size of a TPM container; the state tree is tens of KiB.
const tpmContainerBytes = 16 << 20

// tpmScratchRoot is where a container is mounted for a copy or an inspection, unless it is a
// VM's current container mounted at the VM's state directory.
var tpmScratchRoot = "/run/nex/tpm"

var (
	errTPMStateUnreadable = errors.New("the VM's TPM state could not be opened; check its storage, then try again")
	errTPMStateInUse      = errors.New("another host may still be running this VM: its TPM state is in use; shut the VM down there, then try again")
)

func tpmStateDir(vmID string) string { return filepath.Join(backupTPMStateRoot, vmID) }

// managedTPMContainerPath places a TPM VM's container with its first disk: nex-<vm>-tpm in its
// volume group, tpm.img in its VM directory. A diskless VM keeps libvirt's per-host state ("").
func managedTPMContainerPath(v protocol.VMCreateSpec, disks []string) string {
	if !v.Boot.TPMEnabled() || len(v.Disks) == 0 || len(disks) == 0 {
		return ""
	}
	if vg, name, ok := lvmVolumeOf(disks[0]); ok {
		if prefix := restoreVolumePrefix(name); prefix != "" {
			return lvmVolumePath(vg, prefix+"tpm")
		}
		return lvmVolumePath(vg, lvmVolumeName(v.ID, "tpm"))
	}
	return filepath.Join(filepath.Dir(disks[0]), "tpm.img")
}

// vmTPMContainer is the TPM container vmID uses on this host: the one its arrival recorded, or
// the one its first disk places; "" for a VM without one. A failed revision never counts.
func vmTPMContainer(js []managedJournal, vmID string) string {
	latest, err := managedCurrent(js, vmID)
	if err != nil || !latest.Command.VM.Boot.TPMEnabled() {
		return ""
	}
	if latest.TPMContainer != "" {
		return latest.TPMContainer
	}
	return managedTPMContainerPath(*latest.Command.VM, latest.Disks)
}

// MigrationTPMContainer is the TPM container a live migration of operationID fills on its
// target, beside current: nex-<vm>-tpm-<tag> or tpm-<tag>.img; "" when current is "".
func MigrationTPMContainer(current, operationID string) string {
	if current == "" {
		return ""
	}
	tag := lvmOperationTag(operationID)
	if vg, name, ok := lvmVolumeOf(current); ok {
		return lvmVolumePath(vg, lvmVolumeName(lvmVolumeVM(name), "tpm-"+tag))
	}
	return filepath.Join(filepath.Dir(current), "tpm-"+tag+".img")
}

// snapshotTPMVolume names a TPM container a snapshot operation adds on shared LVM, like
// snapshotNVRAMVolume: role "" is a capture's copy or a revert's staged container, "prev-" the
// container a revert sets aside.
func snapshotTPMVolume(vg, vmID, operationID, role string) string {
	return lvmVolumePath(vg, lvmVolumeName(vmID, "snap-"+lvmOperationTag(operationID)+"-"+role+"swtpm"))
}

// tpmContainer reports a path naming a TPM container: a VM's current one, a live migration's, a
// snapshot copy, a revert's staged or set-aside one, a restore's, or one still being built.
func tpmContainer(path string) bool {
	if _, name, ok := lvmVolumeOf(path); ok {
		role := strings.TrimSuffix(strings.TrimPrefix(name, lvmVolumeName(lvmVolumeVM(name), "")), "-partial")
		return role == "tpm" || strings.HasPrefix(role, "tpm-") || strings.HasSuffix(role, "-tpm") || strings.HasSuffix(role, "swtpm")
	}
	base := filepath.Base(path)
	return strings.HasPrefix(base, "tpm") && strings.Contains(base, ".img") &&
		protocol.ValidStorageFolder(filepath.Base(filepath.Dir(path))) && nexVMsDir(filepath.Dir(filepath.Dir(path)))
}

// tpmContainerOf reports whether container path's name binds it to vmID: a volume named for the VM,
// or an image in a folder of the VM (protocol.StorageFolderOf).
func tpmContainerOf(path, vmID string) bool {
	if _, name, ok := lvmVolumeOf(path); ok {
		return lvmVolumeVM(name) == vmID
	}
	return protocol.StorageFolderOf(filepath.Base(filepath.Dir(path)), vmID)
}

// tpmContainerMount is the VM state directory container path is mounted at, or "". A volume names
// its VM; an image is looked for at every VM's state directory, since its folder does not.
func tpmContainerMount(path string) (string, error) {
	var dirs []string
	if _, name, ok := lvmVolumeOf(path); ok {
		dirs = []string{tpmStateDir(lvmVolumeVM(name))}
	} else {
		entries, err := os.ReadDir(backupTPMStateRoot)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		for _, entry := range entries {
			if uuidPattern.MatchString(entry.Name()) {
				dirs = append(dirs, tpmStateDir(entry.Name()))
			}
		}
	}
	for _, mp := range dirs {
		source, err := tpmMountSource(mp)
		if err != nil {
			return "", err
		}
		if source == tpmMountName(path) {
			return mp, nil
		}
	}
	return "", nil
}

// tpmMountSource is what is mounted at mp: the device-mapper name of a logical volume, the image
// file a loop device reads, or "" when nothing is.
var tpmMountSource = func(mp string) (string, error) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", errors.New("cannot read this host's mount table")
	}
	device := ""
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[4] == mp {
			device = f[2] // the last mount at mp is the one in use
		}
	}
	if device == "" {
		return "", nil
	}
	sys := filepath.Join("/sys/dev/block", device)
	if backing, err := os.ReadFile(filepath.Join(sys, "loop", "backing_file")); err == nil {
		return strings.TrimSpace(string(backing)), nil
	}
	if name, err := os.ReadFile(filepath.Join(sys, "dm", "name")); err == nil {
		return "dm:" + strings.TrimSpace(string(name)), nil
	}
	return "device " + device, nil
}

// tpmMountName is what tpmMountSource reports for a mounted container.
func tpmMountName(path string) string {
	if vg, name, ok := lvmVolumeOf(path); ok {
		return "dm:" + strings.ReplaceAll(vg, "-", "--") + "-" + strings.ReplaceAll(name, "-", "--")
	}
	return path
}

// createTPMContainer creates an empty container at path; reuse accepts the one an earlier
// attempt of the same operation created.
func createTPMContainer(ctx context.Context, path string, reuse bool) error {
	if exists, err := tpmContainerExists(ctx, path); err != nil || exists && reuse {
		return err
	}
	_, err := copyTPMContainer(ctx, "", path)
	return err
}

func tpmContainerExists(ctx context.Context, path string) (bool, error) {
	if _, _, ok := lvmVolumeOf(path); ok {
		return lvmVolumeExists(ctx, path)
	}
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// copyTPMContainer builds a new TPM container at destination holding a verified copy of the
// state tree at source (a directory or another container), or empty when source is "". It is
// built under a partial name and takes destination's name only once verified, so an
// interrupted build never leaves a container at that name.
func copyTPMContainer(ctx context.Context, source, destination string) (managedSnapshotFileManifest, error) {
	if exists, err := tpmContainerExists(ctx, destination); err != nil || exists {
		if err == nil {
			err = errors.New("TPM container " + destination + " already exists; inspect it on the host")
		}
		return managedSnapshotFileManifest{}, err
	}
	partial := nvramCopyPartial(destination)
	if err := removeTPMContainer(ctx, partial); err != nil {
		return managedSnapshotFileManifest{}, err
	}
	vg, name, volume := lvmVolumeOf(partial)
	var err error
	if volume {
		err = lvmCreateVolume(ctx, vg, name, tpmContainerBytes)
	} else {
		err = createTPMImage(partial)
	}
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	args := []string{"-q", "-F", "-L", "nex-tpm", "-m", "0"}
	extended := "root_owner=0:0"
	if !volume {
		// Multi-mount protection makes a second host's read-write mount of the image fail while
		// the host using it keeps the protection block updated.
		args = append(args, "-O", "mmp")
		extended += ",mmp_update_interval=5"
	}
	if _, err = nativeRun(ctx, "mkfs.ext4", append(args, "-E", extended, partial)...); err != nil {
		return managedSnapshotFileManifest{}, fmt.Errorf("cannot format TPM container %s: %w", partial, err)
	}
	var manifest managedSnapshotFileManifest
	err = withTPMContainerMounted(ctx, partial, false, func(root string) error {
		// The root is laid out like libvirt's own state directory.
		if err := os.Remove(filepath.Join(root, "lost+found")); err != nil {
			return err
		}
		if err := os.Chmod(root, 0711); err != nil {
			return err
		}
		var err error
		if source == "" {
			manifest, err = managedSnapshotManifest(ctx, root)
		} else {
			manifest, err = copyTPMTree(ctx, source, root)
		}
		if err != nil {
			return err
		}
		return syncManagedDir(root)
	})
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	if err = renameFirmwareState(ctx, partial, destination); err != nil {
		return managedSnapshotFileManifest{}, err
	}
	return manifest, syncFirmwareStateDir(destination)
}

func createTPMImage(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	truncateErr := f.Truncate(tpmContainerBytes)
	syncErr := f.Sync()
	if err = errors.Join(truncateErr, syncErr, f.Close()); err != nil {
		return err
	}
	return syncManagedDir(filepath.Dir(path))
}

// copyTPMTree copies the state tree at source into the empty root of a mounted container,
// root's own owner and mode included, and proves the copy and an unchanged source.
func copyTPMTree(ctx context.Context, source, root string) (managedSnapshotFileManifest, error) {
	var manifest managedSnapshotFileManifest
	err := withTPMTree(ctx, source, func(dir string) error {
		before, err := managedSnapshotManifest(ctx, dir)
		if err != nil {
			return err
		}
		if !before.Exists {
			return errors.New("TPM state to copy is missing")
		}
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return errors.New("TPM state to copy is not a directory")
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			child, err := os.Lstat(filepath.Join(dir, entry.Name()))
			if err != nil {
				return err
			}
			if err = copySnapshotNode(ctx, filepath.Join(dir, entry.Name()), filepath.Join(root, entry.Name()), child); err != nil {
				return err
			}
		}
		if err = copySnapshotMetadata(root, info); err != nil {
			return err
		}
		after, err := managedSnapshotManifest(ctx, dir)
		if err != nil {
			return err
		}
		if manifest, err = managedSnapshotManifest(ctx, root); err != nil {
			return err
		}
		if !snapshotManifestsEqual(before, after) || !snapshotManifestsEqual(after, manifest) {
			return errors.New("TPM container copy differs from its source")
		}
		return nil
	})
	return manifest, err
}

// withTPMTree runs fn on the state tree path names: a directory as it is, a container where it
// is mounted as its VM's state directory, or otherwise mounted read-only for fn.
func withTPMTree(ctx context.Context, path string, fn func(dir string) error) error {
	if !tpmContainer(path) {
		return fn(path)
	}
	mp, err := tpmContainerMount(path)
	if err != nil {
		return err
	}
	if mp != "" {
		return fn(mp)
	}
	return withTPMContainerMounted(ctx, path, true, fn)
}

// tpmContainerManifest describes the state tree a container holds; a missing container has an
// empty manifest.
func tpmContainerManifest(ctx context.Context, path string) (managedSnapshotFileManifest, error) {
	exists, err := tpmContainerExists(ctx, path)
	if err != nil || !exists {
		return managedSnapshotFileManifest{}, err
	}
	var manifest managedSnapshotFileManifest
	err = withTPMTree(ctx, path, func(dir string) error {
		var err error
		manifest, err = managedSnapshotManifest(ctx, dir)
		return err
	})
	return manifest, err
}

// tpmScratchMount is where path is mounted for a copy or an inspection.
func tpmScratchMount(path string) string {
	name := filepath.Base(path)
	if _, _, volume := lvmVolumeOf(path); !volume {
		name = filepath.Base(filepath.Dir(path)) + "-" + name
	}
	return filepath.Join(tpmScratchRoot, name)
}

// withTPMContainerMounted mounts path under tpmScratchRoot for fn and unmounts it again.
func withTPMContainerMounted(ctx context.Context, path string, readOnly bool, fn func(root string) error) error {
	mp := tpmScratchMount(path)
	// A mount left by an interrupted copy is never trusted.
	if err := unmountTPMAt(ctx, mp); err != nil {
		return err
	}
	if err := mountTPMContainerAt(ctx, path, mp, readOnly); err != nil {
		return err
	}
	err := fn(mp)
	if unmountErr := unmountTPMAt(context.WithoutCancel(ctx), mp); err == nil {
		err = unmountErr
	}
	return err
}

const zfsSuperMagic = 0x2fc12fc1

var tpmImageStatfs = syscall.Statfs

// tpmImageDirectIO is how the loop device of the image at path reads it. Direct I/O makes
// multi-mount protection read the NFS or SMB server's copy of its protection block rather than
// this host's cache. ZFS refuses direct I/O smaller than a page, which ext4 needs to read its
// superblock, and does not need it: a pool is imported by one host, so every mount of the image
// shares that host's cache. Writes are as durable either way: the mount is synchronous and the
// loop device passes each flush on as an fsync of the image.
func tpmImageDirectIO(path string) (string, error) {
	var stat syscall.Statfs_t
	if err := tpmImageStatfs(path, &stat); err != nil {
		return "", err
	}
	if uint64(stat.Type) == zfsSuperMagic {
		return "off", nil
	}
	return "on", nil
}

// mountTPMContainerAt mounts container path at mp. A volume is activated exclusively first; an
// image is mounted through a loop device, which is detached lazily: it goes away with the mount.
func mountTPMContainerAt(ctx context.Context, path, mp string, readOnly bool) error {
	options := "noatime,sync,nodev,nosuid,noexec"
	if readOnly {
		options = "ro," + options
	}
	device := path
	vg, name, volume := lvmVolumeOf(path)
	if volume {
		if _, err := nativeRun(ctx, "lvchange", "--activate", "ey", vg+"/"+name); err != nil {
			return fmt.Errorf("cannot activate TPM container %s on this host; another host may be using it: %w", path, err)
		}
	} else {
		directIO, err := tpmImageDirectIO(path)
		var out []byte
		if err == nil {
			out, err = nativeRun(ctx, "losetup", "--find", "--show", "--direct-io="+directIO, path)
		}
		if err != nil || !strings.HasPrefix(strings.TrimSpace(string(out)), "/dev/loop") {
			log.Printf("cannot attach TPM container %s: %v", path, err)
			return errTPMStateUnreadable
		}
		device = strings.TrimSpace(string(out))
		defer func() { _, _ = nativeRun(context.WithoutCancel(ctx), "losetup", "-d", device) }()
	}
	if err := os.MkdirAll(mp, 0711); err != nil {
		return err
	}
	if _, err := hostMountRun(ctx, "mount", "-t", "ext4", "-o", options, device, mp); err != nil {
		log.Printf("cannot mount TPM container %s: %v", path, err)
		// The loop device is new, so only multi-mount protection makes the kernel answer EBUSY.
		if !volume && strings.Contains(err.Error(), "already mounted or mount point busy") {
			return errTPMStateInUse
		}
		return errTPMStateUnreadable
	}
	return nil
}

func unmountTPMAt(ctx context.Context, mp string) error {
	source, err := tpmMountSource(mp)
	if err != nil || source == "" {
		return err
	}
	if _, err = hostMountRun(ctx, "umount", mp); err != nil {
		return fmt.Errorf("cannot unmount TPM state at %s: %w", mp, err)
	}
	return nil
}

// hostMountRun runs mount or umount in PID 1's mount namespace. nex-core-local runs in a private
// mount namespace (PrivateTmp and the Protect* settings of its unit), where a mount is invisible
// to libvirt, swtpm and the storage-guard hook; the host's mounts still propagate into it.
func hostMountRun(ctx context.Context, args ...string) ([]byte, error) {
	return nativeRun(ctx, "nsenter", append([]string{"--mount=/proc/1/ns/mnt", "--"}, args...)...)
}

// mountTPMContainer mounts path where libvirt keeps vmID's TPM state. A mount of path there is
// accepted as it is; any other mount, or TPM state of this host already there, is refused
// rather than hidden.
func mountTPMContainer(ctx context.Context, path, vmID string) error {
	mp := tpmStateDir(vmID)
	source, err := tpmMountSource(mp)
	if err != nil || source == tpmMountName(path) {
		return err
	}
	if source != "" {
		return errors.New("another TPM container is mounted at " + mp + "; inspect it on the host")
	}
	if entries, err := os.ReadDir(mp); err == nil && len(entries) > 0 {
		return errors.New("VM " + vmID + " has TPM state of this host at " + mp + "; inspect it before its TPM container is mounted there")
	}
	// swtpm runs as tss and must pass through the state root, which libvirt makes 0711; Core
	// creating it first under its 0077 umask would leave it 0700.
	if err := os.MkdirAll(backupTPMStateRoot, 0711); err != nil {
		return err
	}
	if err := os.Chmod(backupTPMStateRoot, 0711); err != nil {
		return err
	}
	return mountTPMContainerAt(ctx, path, mp, false)
}

// unmountTPMContainer unmounts whatever TPM container is mounted at vmID's state directory.
func unmountTPMContainer(ctx context.Context, vmID string) error {
	return unmountTPMAt(ctx, tpmStateDir(vmID))
}

// unmountTPMContainerPath unmounts container path from its VM's state directory when it is
// mounted there, before the container is renamed or removed.
func unmountTPMContainerPath(ctx context.Context, path string) error {
	mp, err := tpmContainerMount(path)
	if err != nil || mp == "" {
		return err
	}
	return unmountTPMAt(ctx, mp)
}

// removeTPMContainer removes a container; one that no longer exists is already removed. A mount
// of it left by an interrupted copy or inspection goes first: a mounted volume cannot be removed.
func removeTPMContainer(ctx context.Context, path string) error {
	if err := unmountTPMContainerPath(ctx, path); err != nil {
		return err
	}
	if err := unmountTPMAt(ctx, tpmScratchMount(path)); err != nil {
		return err
	}
	if _, _, ok := lvmVolumeOf(path); ok {
		return lvmRemoveVolume(ctx, path)
	}
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncManagedDir(filepath.Dir(path))
}

// verifyTPMState checks the TPM state mounted for vmID before a relocated VM is defined: the
// state file swtpm keeps, or nothing at all for a VM never started yet.
func verifyTPMState(vmID string) error {
	dir := tpmStateDir(vmID)
	if entries, err := os.ReadDir(dir); err == nil && len(entries) == 0 {
		return nil
	}
	info, err := os.Lstat(filepath.Join(dir, "tpm2", "tpm2-00.permall"))
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return errors.New("the TPM container of VM " + vmID + " holds no TPM state; inspect it before moving the VM")
	}
	return nil
}

// mountVMTPM mounts vmID's TPM container where libvirt keeps its TPM state, once its volumes
// are held exclusively here.
func mountVMTPM(ctx context.Context, js []managedJournal, vmID string) error {
	path := vmTPMContainer(js, vmID)
	if path == "" {
		return nil
	}
	source, err := tpmMountSource(tpmStateDir(vmID))
	if err != nil || source == tpmMountName(path) {
		return err
	}
	if source == "" && vmStoppedHere(ctx, vmID) != nil {
		return nil
	}
	return mountTPMContainer(ctx, path, vmID)
}
