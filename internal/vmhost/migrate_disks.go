// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// A VM whose disks sit on host-local storage moves by copy: the source host inspects what it holds,
// the target prepares the places the copies land, and whichever host a finished or undone move leaves
// behind removes its files. The bytes travel by the agent's host-to-host data plane; the helpers here
// are the native side of it.

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// maxMigrationDisks is the number of disks a VM has at most (protocol.ValidateVMSpec).
const maxMigrationDisks = 8

// MigrationStorage is a registration on this host that copied VM disks may land on.
type MigrationStorage struct {
	Registration protocol.StorageRegistration `json:"registration"`
	FreeBytes    uint64                       `json:"free_bytes"`
	// BusyFolders are the arriving VM's folder names (its own and the numbered ones) that already
	// hold files on this storage, so the move picks one that is free.
	BusyFolders []string `json:"busy_folders,omitempty"`
}

// MigrationBusyFolders fills in each file storage's BusyFolders for a VM whose folder is folder.
func MigrationBusyFolders(storages []MigrationStorage, folder string) error {
	for i := range storages {
		if s := storages[i].Registration; migrationFileStorage(s) {
			busy, err := BusyVMFolders(filepath.Join(storageRegistrationPath(s), protocol.NexShareVMsDir), folder)
			if err != nil {
				return err
			}
			storages[i].BusyFolders = busy
		}
	}
	return nil
}

// MigrationDiskLayer is one image of a disk's chain and its size on disk.
type MigrationDiskLayer struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

// MigrationDiskSource is a disk of a VM as its source host holds it: Storage is the registration
// holding the chain, Layers the chain head first (the order of MigrationLayout.DiskChains), and
// VirtualBytes the virtual size of the head image.
type MigrationDiskSource struct {
	Index        int                          `json:"index"`
	Storage      protocol.StorageRegistration `json:"storage"`
	Layers       []MigrationDiskLayer         `json:"layers"`
	VirtualBytes int64                        `json:"virtual_bytes"`
}

// migrationJournals reads the managed journals under the operations lock.
func (e *ManagedEngine) migrationJournals(ctx context.Context) ([]managedJournal, error) {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	return e.journals()
}

// migrationFileStorage reports a registration that keeps VM disks as files in a directory.
func migrationFileStorage(s protocol.StorageRegistration) bool {
	switch s.StorageKind() {
	case protocol.StorageKindLocal, protocol.StorageKindNFS, protocol.StorageKindZFS, protocol.StorageKindSMB:
		return true
	}
	return false
}

// migrationVMDir is the directory of the VM whose recorded folder is folder on registration s.
func migrationVMDir(s protocol.StorageRegistration, folder string) string {
	return filepath.Join(storageRegistrationPath(s), protocol.NexShareVMsDir, folder)
}

// migrationVMDirOf reports whether dir is a folder of vmID (protocol.StorageFolderOf) in one of
// roots, the nex/vms folders of this host's file registrations.
func migrationVMDirOf(roots []string, vmID, dir string) bool {
	return slices.Contains(roots, filepath.Dir(dir)) && protocol.StorageFolderOf(filepath.Base(dir), vmID)
}

// migrationImageName requires path to be a canonical file name directly inside dir.
func migrationImageName(dir, path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != dir {
		return errors.New("image " + path + " is not directly inside its VM directory " + dir)
	}
	return nil
}

// migrationRealDirs requires the VM directory and the nex and nex/vms folders above it, when they
// exist, to be real directories rather than symlinks.
func migrationRealDirs(dir string) error {
	for _, d := range []string{filepath.Dir(filepath.Dir(dir)), filepath.Dir(dir), dir} {
		info, err := os.Lstat(d)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New(d + " is not a plain directory")
		}
	}
	return nil
}

// MigrationTargetStorage lists this host's registrations of the cluster that are succeeded, not
// tombstoned, file based (local, zfs, nfs, smb) or shared LVM, VM-disk capable and ready
// now, with the free bytes that readiness check reports.
func (e *ManagedEngine) MigrationTargetStorage(ctx context.Context, clusterID, hostID string) ([]MigrationStorage, error) {
	js, err := e.migrationJournals(ctx)
	if err != nil {
		return nil, err
	}
	return migrationTargetStorage(ctx, js, clusterID, hostID)
}

func migrationTargetStorage(ctx context.Context, js []managedJournal, clusterID, hostID string) ([]MigrationStorage, error) {
	var out []MigrationStorage
	for _, s := range storageProjection(js) {
		caps := s.Capabilities
		if reflect.ValueOf(caps).IsZero() {
			caps = storageCapabilities(s)
		}
		if s.ClusterID != clusterID || s.HostID != hostID || s.Tombstone || !migrationFileStorage(s) && !protocol.IsSharedLVM(s) || !caps.VMDisk {
			continue
		}
		access, err := managedStorageReadyFn(ctx, s, 0)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			continue
		}
		out = append(out, MigrationStorage{Registration: s, FreeBytes: access.Available})
	}
	slices.SortFunc(out, func(a, b MigrationStorage) int { return strings.Compare(a.Registration.ID, b.Registration.ID) })
	return out, nil
}

// MigrationDiskPaths is the target chain of a copied disk of spec on file registration s, head
// first: <storage root>/nex/vms/<folder>/disk-<index>.qcow2, then disk-<index>.layer-<k>.qcow2 for
// k = 1..layers-1, where folder is the VM's recorded folder, which must be one of its ID.
func MigrationDiskPaths(s protocol.StorageRegistration, spec protocol.VMCreateSpec, index, layers int) ([]string, error) {
	if !migrationFileStorage(s) {
		return nil, errors.New("storage " + s.Name + " keeps no disk files, so a VM's disks cannot be copied onto it")
	}
	folder := spec.Folder
	if !protocol.StorageFolderOf(folder, spec.ID) || index < 0 || index >= maxMigrationDisks {
		return nil, errors.New("invalid VM folder or disk index")
	}
	if layers < 1 || layers > maxManagedDiskChain {
		return nil, fmt.Errorf("a disk's image chain has between 1 and %d layers, not %d", maxManagedDiskChain, layers)
	}
	if !filepath.IsAbs(storageRegistrationPath(s)) {
		return nil, errors.New("storage " + s.Name + " has no usable path on this host")
	}
	dir := migrationVMDir(s, folder)
	paths := []string{filepath.Join(dir, fmt.Sprintf("disk-%d.qcow2", index))}
	for k := 1; k < layers; k++ {
		paths = append(paths, filepath.Join(dir, fmt.Sprintf("disk-%d.layer-%d.qcow2", index, k)))
	}
	return paths, nil
}

// MigrationChainTargets is the target chain of a copied disk on registration s, head first, for the
// disk's chain on the source. On a file repository it is MigrationDiskPaths. On shared LVM every
// layer is a volume named as Nex names them: nex-<vm>-disk<N> for the disk's own image,
// nex-<vm>-snap-<tag>-<target> for a snapshot overlay, and nex-<vm>-disk<N>-layer<k> for any other.
func MigrationChainTargets(s protocol.StorageRegistration, spec protocol.VMCreateSpec, index int, sourceChain []string) ([]string, error) {
	vg := sharedLVMVolumeGroup(s)
	if vg == "" {
		return MigrationDiskPaths(s, spec, index, len(sourceChain))
	}
	vmID := spec.ID
	if !uuidPattern.MatchString(vmID) || index < 0 || index >= maxMigrationDisks {
		return nil, errors.New("invalid VM identity or disk index")
	}
	if len(sourceChain) < 1 || len(sourceChain) > maxManagedDiskChain {
		return nil, fmt.Errorf("a disk's image chain has between 1 and %d layers, not %d", maxManagedDiskChain, len(sourceChain))
	}
	paths := make([]string, len(sourceChain))
	for k, source := range sourceChain {
		base, path := filepath.Base(source), lvmVolumePath(vg, lvmVolumeName(vmID, "disk"+strconv.Itoa(index)+"-layer"+strconv.Itoa(k)))
		if base == fmt.Sprintf("disk-%d.qcow2", index) {
			path = lvmVolumePath(vg, lvmDiskName(vmID, index))
		} else if operation, target, ok := migrationSnapshotOverlay(base); ok {
			var err error
			if path, err = snapshotOverlayPath("/dev/"+vg, vmID, operation, target); err != nil {
				return nil, err
			}
		}
		_, name, ok := lvmVolumeOf(path)
		if !ok || !lvmGuestVolumeNameFits(vg, name) || slices.Contains(paths[:k], path) {
			return nil, errors.New("disk " + strconv.Itoa(index) + " of VM " + vmID + " has layers that cannot be named as volumes of " + s.Name)
		}
		paths[k] = path
	}
	return paths, nil
}

// migrationSnapshotOverlay splits the file name of a snapshot overlay, snapshot-<operation>-<target>.qcow2.
func migrationSnapshotOverlay(base string) (operation, target string, ok bool) {
	rest, found := strings.CutPrefix(base, "snapshot-")
	rest, found2 := strings.CutSuffix(rest, ".qcow2")
	i := strings.LastIndex(rest, "-")
	if !found || !found2 || i <= 0 || i == len(rest)-1 {
		return "", "", false
	}
	return rest[:i], rest[i+1:], true
}

// MigrationFirmwarePaths are where a VM with UEFI variables or a TPM whose first disk's head is
// firstDisk keeps its firmware state, beside that disk: nvram and tpm, volumes on shared LVM or
// files in the VM directory, "" for state the VM does not have.
func MigrationFirmwarePaths(spec protocol.VMCreateSpec, firstDisk string) (nvram, tpm string) {
	return managedNVRAMPath(spec, []string{firstDisk}), managedTPMContainerPath(spec, []string{firstDisk})
}

// MigrationFirmwareVolumeBytes is the room a firmware state of kind ("nvram" or "tpm") takes as a
// volume of shared LVM: the VM's own store or container, or a snapshot point's copy of it.
func MigrationFirmwareVolumeBytes(kind string) int64 {
	if kind == "tpm" {
		return tpmContainerBytes
	}
	return nvramVolumeBytes
}

// migrationImage is what qemu-img reports about one image.
type migrationImage struct {
	VirtualSize int64  `json:"virtual-size"`
	Backing     string `json:"backing-filename"`
}

// migrationImageInfo reads an image's header without taking its write lock, so a running guest's
// disk can be inspected.
func migrationImageInfo(ctx context.Context, path string) (migrationImage, error) {
	out, err := nativeRun(ctx, "qemu-img", "info", "--force-share", "--output=json", "-f", "qcow2", path)
	if err != nil {
		return migrationImage{}, err
	}
	var img migrationImage
	if err = json.Unmarshal(out, &img); err != nil || img.VirtualSize <= 0 {
		return migrationImage{}, errors.New("qemu-img reported no usable size")
	}
	return img, nil
}

// MigrationDiskSources inspects, on the source host, the disks at indexes of a VM: the registration
// its storage names on this host, every chain layer of layout.DiskChains (each a regular file
// directly inside the VM's directory on that registration), its size, and the head's virtual size.
func (e *ManagedEngine) MigrationDiskSources(ctx context.Context, spec protocol.VMCreateSpec, layout MigrationLayout, indexes []int) ([]MigrationDiskSource, error) {
	js, err := e.migrationJournals(ctx)
	if err != nil {
		return nil, err
	}
	registrations := storageProjection(js)
	out := make([]MigrationDiskSource, 0, len(indexes))
	for _, i := range indexes {
		if i < 0 || i >= len(spec.Disks) || i >= len(layout.DiskChains) || len(layout.DiskChains[i]) == 0 {
			return nil, fmt.Errorf("VM %s has no disk %d to copy", spec.ID, i)
		}
		name := spec.Disks[i].Name
		s, ok := registrations[spec.Disks[i].StorageID]
		if !ok || !migrationFileStorage(s) {
			return nil, fmt.Errorf("disk %s of VM %s is not on file storage registered on this host, so it cannot be copied", name, spec.ID)
		}
		dir := migrationVMDir(s, spec.Folder)
		if err = migrationRealDirs(dir); err != nil {
			return nil, fmt.Errorf("disk %s of VM %s: %w", name, spec.ID, err)
		}
		source := MigrationDiskSource{Index: i, Storage: s}
		for _, path := range layout.DiskChains[i] {
			if err = migrationImageName(dir, path); err != nil {
				return nil, fmt.Errorf("disk %s of VM %s: %w", name, spec.ID, err)
			}
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("disk %s of VM %s has an image that is missing or not a regular file: %s", name, spec.ID, path)
			}
			source.Layers = append(source.Layers, MigrationDiskLayer{Path: path, Bytes: info.Size()})
		}
		img, err := migrationImageInfo(ctx, layout.DiskChains[i][0])
		if err != nil {
			return nil, fmt.Errorf("cannot read the size of disk %s of VM %s: %w", name, spec.ID, err)
		}
		source.VirtualBytes = img.VirtualSize
		out = append(out, source)
	}
	return out, nil
}

// MigrationLocalFirmware reports which firmware state the move carries as files rather than
// leaving it where the layout names it: a diskless VM's state on its host (a UEFI variable store
// under firmwareVariablesDir or not recorded, a TPM without a container), or, for a layout marked
// LocalFirmware, all of the VM's firmware state, which travels with its copied first disk.
func MigrationLocalFirmware(spec protocol.VMCreateSpec, layout MigrationLayout) (nvram, tpm bool) {
	if layout.LocalFirmware {
		return spec.Boot.Firmware == "uefi", spec.Boot.TPMEnabled()
	}
	nvram = spec.Boot.Firmware == "uefi" && (layout.NVRAM == "" || strings.HasPrefix(layout.NVRAM, firmwareVariablesDir+string(filepath.Separator)))
	tpm = spec.Boot.TPMEnabled() && layout.TPM == ""
	return nvram, tpm
}

// ExportMigrationFirmware writes the VM's host-local firmware state as plain files in dir: nvram
// and, unless the guest runs, swtpm.tar (a running guest's TPM state travels in libvirt's migration
// stream). An interrupted export is redone. A VM with no host-local firmware yields nothing.
func (e *ManagedEngine) ExportMigrationFirmware(ctx context.Context, vmID string, layout MigrationLayout, dir string, running bool) ([]protocol.BackupFirmwareArtifact, error) {
	if layout.Spec.ID != vmID || !filepath.IsAbs(dir) {
		return nil, errors.New("VM firmware export arguments are invalid")
	}
	nvram, tpm := MigrationLocalFirmware(layout.Spec, layout)
	tpm = tpm && !running
	if !nvram && !tpm {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	for _, name := range []string{"nvram", "swtpm.tar", "swtpm-tree"} {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
			return nil, err
		}
	}
	captured, err := e.captureMigrationFirmware(ctx, vmID, dir, running)
	if err != nil {
		return nil, err
	}
	var artifacts []protocol.BackupFirmwareArtifact
	for _, a := range captured {
		if a.Kind == "nvram" && nvram || a.Kind == "swtpm" && tpm {
			artifacts = append(artifacts, a)
		} else if err := os.Remove(filepath.Join(dir, a.Filename)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	if nvram && !slices.ContainsFunc(artifacts, func(a protocol.BackupFirmwareArtifact) bool { return a.Kind == "nvram" }) ||
		tpm && !slices.ContainsFunc(artifacts, func(a protocol.BackupFirmwareArtifact) bool { return a.Kind == "swtpm" }) {
		return nil, errors.New("VM " + vmID + " has no firmware state on this host to move")
	}
	return artifacts, nil
}

// InstallMigrationFirmware installs the files the data plane staged in dir where this host keeps
// the firmware state of a VM with the target disks layout.Disks, beside its first disk: the NVRAM
// store and, for a stopped relocation, the TPM container. Each is made here and recorded in
// acquire, the move's transfer reservation; a retry rewrites only what that record lists.
func (e *ManagedEngine) InstallMigrationFirmware(ctx context.Context, operationID string, spec protocol.VMCreateSpec, layout MigrationLayout, dir string, artifacts []protocol.BackupFirmwareArtifact, running bool, acquire Acquisition) error {
	if !filepath.IsAbs(dir) {
		return errors.New("VM firmware staging directory is invalid")
	}
	nvram, tpm := MigrationLocalFirmware(spec, layout)
	tpm = tpm && !running
	if nvram {
		if _, err := installMigrationNVRAM(ctx, spec, layout.Disks, dir, artifacts, acquire); err != nil {
			return err
		}
	}
	if tpm {
		// An unrecorded container is refused; a recorded one is accepted when it holds this state. A
		// diskless VM's state is libvirt's own directory on this host, which a retry finds again.
		container := managedTPMContainerPath(spec, layout.Disks)
		_, recorded := acquire.Recorded(container)
		if err := installMigrationTPM(ctx, spec, operationID, dir, artifacts, recorded || container == "", container); err != nil {
			return err
		}
		if !recorded && container != "" {
			_, err := acquire.Record(ctx, container, false)
			return err
		}
	}
	return nil
}

// RemoveMigrationFirmware removes the host-local NVRAM store and swtpm state directory of vmID: the
// source after a verified cutover, the target when a move is undone. It refuses while libvirt
// defines vmID here in a state other than shut off, and removes nothing but those two paths.
func (e *ManagedEngine) RemoveMigrationFirmware(ctx context.Context, vmID string) error {
	state, err := MigrationDomainState(ctx, vmID)
	if err != nil {
		return err
	}
	if state != "absent" && state != "shut off" {
		return errors.New("VM " + vmID + " is " + state + " on this host; its firmware state stays until the VM is shut off or removed")
	}
	state, err = tpmMountSource(tpmStateDir(vmID))
	if err != nil {
		return err
	}
	if state != "" {
		return errors.New("a TPM container is mounted at " + tpmStateDir(vmID) + "; inspect it on the host before its VM's firmware state is removed")
	}
	// Neither call follows a symlink at its own path: a link is removed, never its target.
	if err = os.Remove(firmwareVariablesPath(vmID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.RemoveAll(tpmStateDir(vmID))
}

// PrecreateMigrationOverlays creates, on the target of a live move with storage copy, the empty image
// libvirt's incremental copy fills for each disk index in indexes: layout.DiskChains[i][0] with
// layout.DiskChains[i][1] as its backing file, or a plain image for a chain of one, of virtual size
// virtualBytes[i]. Each head is a file in the VM folder the transfer reserved, or a volume, made
// exclusively and recorded in acquire before the image is written; a retry rewrites only a recorded head.
func (e *ManagedEngine) PrecreateMigrationOverlays(ctx context.Context, spec protocol.VMCreateSpec, layout MigrationLayout, indexes []int, virtualBytes map[int]int64, acquire Acquisition) error {
	js, err := e.migrationJournals(ctx)
	if err != nil {
		return err
	}
	registrations := storageProjection(js)
	for _, i := range indexes {
		if i < 0 || i >= len(spec.Disks) || i >= len(layout.DiskChains) || len(layout.DiskChains[i]) == 0 || virtualBytes[i] <= 0 {
			return fmt.Errorf("VM %s has no disk %d to prepare for the move", spec.ID, i)
		}
		name, chain := spec.Disks[i].Name, layout.DiskChains[i]
		s, ok := registrations[spec.Disks[i].StorageID]
		var create func() error
		switch {
		case ok && protocol.IsSharedLVM(s):
			vg := sharedLVMVolumeGroup(s)
			for _, path := range chain[:min(len(chain), 2)] {
				if got, volume, named := lvmVolumeOf(path); !named || got != vg || lvmVolumeVM(volume) != spec.ID {
					return fmt.Errorf("disk %s of VM %s: image %s is not a volume of this VM in volume group %s", name, spec.ID, path, vg)
				}
			}
			_, volume, _ := lvmVolumeOf(chain[0])
			create = func() error { return lvmCreateImage(ctx, vg, volume, uint64(virtualBytes[i])) }
		case ok && migrationFileStorage(s):
			dir := migrationVMDir(s, spec.Folder)
			for _, path := range chain[:min(len(chain), 2)] {
				if err = migrationImageName(dir, path); err != nil {
					return fmt.Errorf("disk %s of VM %s: %w", name, spec.ID, err)
				}
			}
			create = func() error { return CreateEmptyFile(chain[0]) }
		default:
			return fmt.Errorf("disk %s of VM %s is not on storage registered on this host", name, spec.ID)
		}
		if err = precreateMigrationOverlay(ctx, acquire, chain, virtualBytes[i], create); err != nil {
			return fmt.Errorf("disk %s of VM %s: %w", name, spec.ID, err)
		}
	}
	return nil
}

func precreateMigrationOverlay(ctx context.Context, acquire Acquisition, chain []string, size int64, create func() error) error {
	head, backing := chain[0], ""
	if len(chain) > 1 {
		backing = chain[1]
	}
	_, recorded := acquire.Recorded(head)
	if _, err := acquire.Take(ctx, head, create); err != nil {
		return err
	}
	if recorded {
		if img, err := migrationImageInfo(ctx, head); err == nil && img.VirtualSize == size && img.Backing == backing {
			return nil
		}
	}
	return migrationImageCreate(ctx, head, backing, size)
}

// migrationImageCreate writes an empty qcow2 image of size at path, backed by backing when given.
func migrationImageCreate(ctx context.Context, head, backing string, size int64) error {
	args := []string{"create", "-f", "qcow2"}
	if backing != "" {
		args = append(args, "-b", backing, "-F", "qcow2")
	}
	if _, err := nativeRun(ctx, "qemu-img", append(args, head, strconv.FormatInt(size, 10))...); err != nil {
		return fmt.Errorf("cannot create image %s: %w", head, err)
	}
	return nil
}

// RemoveMigrationDisks deletes exactly the listed image files of vmID's disks, their `.part`
// siblings, and then the VM directory when it is empty. Every path must be a canonical absolute file
// directly inside <registration root>/nex/vms/<vmID>/ of a file registration on this host, below no
// symlinks; otherwise nothing is deleted. Absent files are already removed.
func (e *ManagedEngine) RemoveMigrationDisks(ctx context.Context, vmID string, paths []string) error {
	if !uuidPattern.MatchString(vmID) {
		return errors.New("invalid VM identity")
	}
	if len(paths) == 0 {
		return nil
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	roots := migrationVMRootsOf(js)
	var remove, parents []string
	for _, path := range paths {
		dir := filepath.Dir(path)
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || !migrationVMDirOf(roots, vmID, dir) {
			return errors.New("image " + path + " of VM " + vmID + " is not inside a VM directory of this host's storage")
		}
		if err = migrationRealDirs(dir); err != nil {
			return fmt.Errorf("image %s of VM %s: %w", path, vmID, err)
		}
		for _, file := range []string{path, path + ".part"} {
			if info, err := os.Lstat(file); err == nil && !info.Mode().IsRegular() {
				return errors.New("image " + file + " of VM " + vmID + " is not a regular file")
			} else if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			remove = append(remove, file)
		}
		if !slices.Contains(parents, dir) {
			parents = append(parents, dir)
		}
	}
	for _, file := range remove {
		if err = os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, dir := range parents {
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			if err = os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			dir = filepath.Dir(dir)
		}
		if err = syncManagedDir(dir); err != nil {
			return err
		}
	}
	return nil
}

// MigrationExtra is a file or directory tree a VM keeps beside its disks, such as a snapshot
// point's firmware copy, with the bytes it holds.
type MigrationExtra struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
	Tree  bool   `json:"tree,omitempty"`
}

// migrationVMRoots lists the nex/vms folder of every file registration of this host.
func (e *ManagedEngine) migrationVMRoots(ctx context.Context, vmID string) ([]string, error) {
	if !uuidPattern.MatchString(vmID) {
		return nil, errors.New("invalid VM identity")
	}
	js, err := e.migrationJournals(ctx)
	if err != nil {
		return nil, err
	}
	return migrationVMRootsOf(js), nil
}

func migrationVMRootsOf(js []managedJournal) []string {
	var roots []string
	for _, s := range storageProjection(js) {
		if migrationFileStorage(s) {
			roots = append(roots, filepath.Join(storageRegistrationPath(s), protocol.NexShareVMsDir))
		}
	}
	return roots
}

// migrationInVMDir requires path to be a canonical absolute name directly inside a folder of vmID
// in one of roots, below no symlink.
func migrationInVMDir(roots []string, vmID, path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !migrationVMDirOf(roots, vmID, filepath.Dir(path)) {
		return errors.New(path + " of VM " + vmID + " is not inside a VM directory of this host's storage")
	}
	if err := migrationRealDirs(filepath.Dir(path)); err != nil {
		return fmt.Errorf("%s of VM %s: %w", path, vmID, err)
	}
	return nil
}

// migrationTreeName requires a plain file name for an archive in a staging directory.
func migrationTreeName(dir, name string) error {
	if !filepath.IsAbs(dir) || name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return errors.New("VM extra staging location is invalid")
	}
	return nil
}

// MigrationExtraSizes stats paths on the source: each must be directly inside the VM's directory
// on a registration of this host. A regular file's Bytes is its size; a directory tree's is the
// total size of its regular files.
func (e *ManagedEngine) MigrationExtraSizes(ctx context.Context, vmID string, paths []string) ([]MigrationExtra, error) {
	roots, err := e.migrationVMRoots(ctx, vmID)
	if err != nil {
		return nil, err
	}
	out := make([]MigrationExtra, 0, len(paths))
	for _, path := range paths {
		if err = migrationInVMDir(roots, vmID, path); err != nil {
			return nil, err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("%s of VM %s is missing or unreadable: %w", path, vmID, err)
		}
		extra := MigrationExtra{Path: path}
		switch {
		case info.Mode().IsRegular():
			extra.Bytes = info.Size()
		case info.IsDir():
			extra.Tree = true
			err = filepath.WalkDir(path, func(p string, _ fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if err = ctx.Err(); err != nil {
					return err
				}
				child, err := os.Lstat(p)
				if err != nil {
					return err
				}
				switch {
				case child.Mode().IsRegular():
					extra.Bytes += child.Size()
				case !child.IsDir():
					return errors.New(p + " of VM " + vmID + " is neither a regular file nor a directory")
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		default:
			return nil, errors.New(path + " of VM " + vmID + " is neither a regular file nor a directory")
		}
		out = append(out, extra)
	}
	return out, nil
}

// ExportMigrationTree writes dir/<name>.tar holding the directory tree at path: relative names,
// regular files and directories only, with each entry's mode, owner and group. It returns the
// archive's size. The archive is rewritten by every call.
func (e *ManagedEngine) ExportMigrationTree(ctx context.Context, vmID, path, dir, name string) (int64, error) {
	if err := migrationTreeName(dir, name); err != nil {
		return 0, err
	}
	roots, err := e.migrationVMRoots(ctx, vmID)
	if err != nil {
		return 0, err
	}
	if err = migrationInVMDir(roots, vmID, path); err != nil {
		return 0, err
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return 0, errors.New(path + " of VM " + vmID + " is not a directory")
	}
	size, err := archiveMigrationTree(ctx, path, dir, name)
	if err != nil {
		return 0, fmt.Errorf("cannot archive %s of VM %s: %w", path, vmID, err)
	}
	return size, nil
}

// archiveMigrationTree writes dir/<name>.tar for the tree at root, under a .part name that takes the
// archive's name only once complete, and returns its size.
func archiveMigrationTree(ctx context.Context, root, dir, name string) (int64, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return 0, err
	}
	archive := filepath.Join(dir, name+".tar")
	part := archive + ".part"
	if err := os.Remove(part); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	out, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	defer os.Remove(part)
	err = writeMigrationTree(ctx, root, tar.NewWriter(out))
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return 0, err
	}
	if err = os.Rename(part, archive); err != nil {
		return 0, err
	}
	if err = syncManagedDir(dir); err != nil {
		return 0, err
	}
	info, err := os.Stat(archive)
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func writeMigrationTree(ctx context.Context, root string, tw *tar.Writer) error {
	files, total := 0, int64(0)
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() && (!info.Mode().IsRegular() || stat.Nlink != 1) {
			return errors.New(p + " is not a plain file or directory")
		}
		files++
		if files > maxManagedSnapshotFirmwareFiles {
			return errors.New("the tree holds too many files")
		}
		relative, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		hdr := &tar.Header{Name: filepath.ToSlash(relative), Mode: int64(info.Mode().Perm()), Uid: int(stat.Uid), Gid: int(stat.Gid), Typeflag: tar.TypeReg, Size: info.Size()}
		if info.IsDir() {
			hdr.Typeflag, hdr.Size = tar.TypeDir, 0
			hdr.Name += "/"
		}
		total += hdr.Size
		if total > maxManagedSnapshotFirmwareBytes {
			return errors.New("the tree is larger than a firmware copy can be")
		}
		if err = tw.WriteHeader(hdr); err != nil || info.IsDir() {
			return err
		}
		in, err := openRegularNoFollow(p)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.CopyN(tw, in, hdr.Size)
		return err
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// InstallMigrationTree extracts dir/<name>.tar into the new directory dst, which must be directly
// inside the VM's directory on a registration of this host, restoring each entry's mode, owner and
// group. The tree is built beside dst and renamed into place, so an interrupted install leaves
// no partial dst; an existing dst holding exactly the same content is a completed retry. It reports
// whether it made dst.
func (e *ManagedEngine) InstallMigrationTree(ctx context.Context, vmID, dir, name, dst string) (bool, error) {
	if err := migrationTreeName(dir, name); err != nil {
		return false, err
	}
	roots, err := e.migrationVMRoots(ctx, vmID)
	if err != nil {
		return false, err
	}
	if err = migrationInVMDir(roots, vmID, dst); err != nil {
		return false, err
	}
	parent := filepath.Dir(dst)
	if info, err := os.Lstat(parent); err != nil || !info.IsDir() {
		return false, errors.New("the VM directory " + parent + " does not exist on this host")
	}
	temp, err := os.MkdirTemp(parent, ".nex-tree-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(temp)
	if err = extractMigrationTree(ctx, filepath.Join(dir, name+".tar"), temp); err != nil {
		return false, fmt.Errorf("cannot install %s of VM %s: %w", dst, vmID, err)
	}
	want, err := managedSnapshotManifest(ctx, temp)
	if err != nil {
		return false, err
	}
	if _, err = os.Lstat(dst); err == nil {
		have, err := managedSnapshotManifest(ctx, dst)
		if err != nil {
			return false, err
		}
		if !snapshotManifestsEqual(have, want) {
			return false, errors.New(dst + " of VM " + vmID + " already exists with other content; inspect it before moving the VM")
		}
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err = os.Rename(temp, dst); err != nil {
		return false, err
	}
	return true, syncManagedDir(parent)
}

// extractMigrationTree unpacks archive into the existing empty directory root.
func extractMigrationTree(ctx context.Context, archive, root string) error {
	f, err := openRegularNoFollow(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	type owned struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}
	var directories []owned
	files, total := 0, int64(0)
	tr := tar.NewReader(f)
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(hdr.Name, "/")
		if name == "" || name != "." && (filepath.IsAbs(name) || filepath.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../")) ||
			name == "." && hdr.Typeflag != tar.TypeDir {
			return errors.New("the archive holds an unsafe path")
		}
		files++
		total += hdr.Size
		if files > maxManagedSnapshotFirmwareFiles || total > maxManagedSnapshotFirmwareBytes || hdr.Size < 0 || hdr.Uid < 0 || hdr.Gid < 0 {
			return errors.New("the archive is larger than a firmware copy can be")
		}
		path := filepath.Join(root, name)
		perm := os.FileMode(hdr.Mode) & 0777
		switch hdr.Typeflag {
		case tar.TypeDir:
			if name != "." {
				if err = os.Mkdir(path, 0700); err != nil {
					return err
				}
			}
			directories = append(directories, owned{path, perm, hdr.Uid, hdr.Gid})
		case tar.TypeReg:
			out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			_, err = io.CopyN(out, tr, hdr.Size)
			if err == nil {
				err = out.Sync()
			}
			if closeErr := out.Close(); err == nil {
				err = closeErr
			}
			if err == nil {
				err = os.Lchown(path, hdr.Uid, hdr.Gid)
			}
			if err == nil {
				err = os.Chmod(path, perm)
			}
			if err != nil {
				return err
			}
		default:
			return errors.New("the archive holds a file type other than files and directories")
		}
	}
	if len(directories) == 0 || directories[0].path != root {
		return errors.New("the archive does not start with its root directory")
	}
	// Children first: a directory's mode may forbid writing into it.
	for _, d := range slices.Backward(directories) {
		if err = os.Lchown(d.path, d.uid, d.gid); err == nil {
			err = os.Chmod(d.path, d.mode)
		}
		if err == nil {
			err = syncManagedDir(d.path)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// RemoveMigrationExtras removes the listed files and directory trees a VM keeps beside its disks;
// a TPM container is unmounted first. Every path must be a canonical name directly inside the VM's
// directory on a registration of this host, below no symlink, and not itself a symlink; otherwise
// nothing is removed. Absent paths are already removed.
func (e *ManagedEngine) RemoveMigrationExtras(ctx context.Context, vmID string, paths []string) error {
	roots, err := e.migrationVMRoots(ctx, vmID)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if err = migrationInVMDir(roots, vmID, path); err != nil {
			return err
		}
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New(path + " of VM " + vmID + " is a symlink")
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, path := range paths {
		if tpmContainer(path) {
			err = removeTPMContainer(ctx, path)
		} else if err = os.RemoveAll(path); err == nil {
			err = syncManagedDir(filepath.Dir(path))
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// restoreOnto writes source, which holds sha256 and size, onto path, which the restore takes through
// acquire: a volume of volumeBytes holding the image as format, whose source is checked first, or a
// file checked once written.
func restoreOnto(ctx context.Context, acquire Acquisition, source, path, format string, volumeBytes uint64, sha256 string, size int64) error {
	vg, name, volume := lvmVolumeOf(path)
	if !volume {
		owned, err := acquire.Take(ctx, path, func() error { return CreateEmptyFile(path) })
		if err != nil {
			return err
		}
		return writeOwnedFile(ctx, protocol.BackupProgressRestore, source, path, owned, sha256, size)
	}
	if same, err := fileHolds(ctx, source, sha256, size); err != nil {
		return err
	} else if !same {
		return errors.New("restore artifact " + filepath.Base(source) + " digest mismatch")
	}
	if _, err := acquire.Take(ctx, path, func() error { return lvmCreateImage(ctx, vg, name, volumeBytes) }); err != nil {
		return err
	}
	return restoreVolumeImage(ctx, source, format, path, volumeBytes)
}

// installMigrationNVRAM writes the VM's variable store from its artifact onto the file or volume the
// move takes through acquire, beside the VM's first disk.
func installMigrationNVRAM(ctx context.Context, spec protocol.VMCreateSpec, disks []string, localDir string, firmware []protocol.BackupFirmwareArtifact, acquire Acquisition) (string, error) {
	var artifact *protocol.BackupFirmwareArtifact
	for i := range firmware {
		if firmware[i].Kind == "nvram" {
			artifact = &firmware[i]
		}
	}
	if spec.Boot.Firmware != "uefi" {
		if artifact != nil {
			return "", errors.New("a BIOS VM move has unexpected firmware state")
		}
		return "", nil
	}
	if artifact == nil || artifact.Valid() != nil {
		return "", errors.New("a UEFI VM move requires one valid NVRAM artifact")
	}
	path := managedNVRAMPath(spec, disks)
	if !nvramVolume(path) {
		if err := firmwareVariablesFile(path); err != nil {
			return "", err
		}
		if err := singleLinkNVRAM(path); err != nil {
			return "", err
		}
	}
	if err := restoreOnto(ctx, acquire, filepath.Join(localDir, artifact.Filename), path, "raw", nvramVolumeBytes, artifact.SHA256, artifact.Size); err != nil {
		return "", err
	}
	if nvramVolume(path) {
		return path, verifyRestoreNVRAM(ctx, path, *artifact)
	}
	uid, gid, err := backupNVRAMOwner(ctx)
	if err != nil {
		return "", err
	}
	if err := os.Chown(path, uid, gid); err != nil {
		return "", err
	}
	if err := os.Chmod(path, 0600); err != nil {
		return "", err
	}
	if err := syncManagedDir(filepath.Dir(path)); err != nil {
		return "", err
	}
	if err := verifyRestoreNVRAM(ctx, path, *artifact); err != nil {
		return "", err
	}
	return path, nil
}

func singleLinkNVRAM(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return errors.New("restored NVRAM has another filesystem link")
	}
	return nil
}
