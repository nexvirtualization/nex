// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// A cross-site move copies a stopped VM's files to another cluster with the host-to-host data
// plane. The helpers here are the source host's native side of what a local-disk move does not
// need: a disk chain that lies in logical volumes of shared LVM, firmware that lies on shared
// storage, and the clean removal of the source copy once the operator confirms it.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// CrossSiteDiskSources inspects, on the source host, the disks at indexes of a VM: a disk on file
// storage as MigrationDiskSources does, and a disk on shared LVM layer by layer, every layer one of
// the VM's own volumes in the repository's volume group and its size the volume's. A volume needs
// no activation to be sized.
func (e *ManagedEngine) CrossSiteDiskSources(ctx context.Context, spec protocol.VMCreateSpec, layout MigrationLayout, indexes []int) ([]MigrationDiskSource, error) {
	js, err := e.migrationJournals(ctx)
	if err != nil {
		return nil, err
	}
	registrations := storageProjection(js)
	var fileIndexes []int
	for _, i := range indexes {
		if i < 0 || i >= len(spec.Disks) {
			return nil, fmt.Errorf("VM %s has no disk %d to copy", spec.ID, i)
		}
		if s, ok := registrations[spec.Disks[i].StorageID]; !ok || sharedLVMVolumeGroup(s) == "" {
			fileIndexes = append(fileIndexes, i)
		}
	}
	var files []MigrationDiskSource
	if len(fileIndexes) != 0 {
		if files, err = e.MigrationDiskSources(ctx, spec, layout, fileIndexes); err != nil {
			return nil, err
		}
	}
	out := make([]MigrationDiskSource, 0, len(indexes))
	for _, i := range indexes {
		if k := slices.IndexFunc(files, func(source MigrationDiskSource) bool { return source.Index == i }); k >= 0 {
			out = append(out, files[k])
			continue
		}
		source, err := lvmDiskSource(ctx, spec, layout, i, registrations[spec.Disks[i].StorageID])
		if err != nil {
			return nil, err
		}
		out = append(out, source)
	}
	return out, nil
}

// lvmDiskSource describes disk i of spec, whose chain lies in the volume group of s.
func lvmDiskSource(ctx context.Context, spec protocol.VMCreateSpec, layout MigrationLayout, i int, s protocol.StorageRegistration) (MigrationDiskSource, error) {
	name, vg := spec.Disks[i].Name, sharedLVMVolumeGroup(s)
	if i >= len(layout.DiskChains) || len(layout.DiskChains[i]) == 0 {
		return MigrationDiskSource{}, fmt.Errorf("VM %s has no disk %d to copy", spec.ID, i)
	}
	sizes, err := lvmVolumeSizes(ctx, vg)
	if err != nil {
		return MigrationDiskSource{}, fmt.Errorf("disk %s of VM %s: %w", name, spec.ID, err)
	}
	source := MigrationDiskSource{Index: i, Storage: s, VirtualBytes: int64(spec.Disks[i].SizeGiB) << 30}
	for _, path := range layout.DiskChains[i] {
		pathVG, volume, ok := lvmVolumeOf(path)
		if !ok || pathVG != vg || lvmVolumeVM(volume) != spec.ID {
			return MigrationDiskSource{}, fmt.Errorf("disk %s of VM %s has an image that is not one of its volumes on storage %s: %s", name, spec.ID, s.Name, path)
		}
		bytes, found := sizes[volume]
		if !found || bytes <= 0 {
			return MigrationDiskSource{}, fmt.Errorf("disk %s of VM %s has a volume that does not exist: %s", name, spec.ID, path)
		}
		source.Layers = append(source.Layers, MigrationDiskLayer{Path: path, Bytes: bytes})
	}
	return source, nil
}

// lvmVolumeSizes lists the size in bytes of every volume of vg, active or not.
func lvmVolumeSizes(ctx context.Context, vg string) (map[string]int64, error) {
	if !sharedVolumeGroupName.MatchString(vg) {
		return nil, errors.New("invalid shared volume group name")
	}
	out, err := nativeRun(ctx, "lvs", "--noheadings", "--nosuffix", "--units", "b", "--separator", "|", "-o", "lv_name,lv_size", vg)
	if err != nil {
		return nil, fmt.Errorf("cannot list volumes of %s: %w", vg, err)
	}
	sizes := map[string]int64{}
	for _, line := range strings.Split(string(out), "\n") {
		name, size, found := strings.Cut(strings.TrimSpace(line), "|")
		if !found || name == "" {
			continue
		}
		bytes, err := strconv.ParseInt(strings.SplitN(strings.TrimSpace(size), ".", 2)[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("volume %s of %s reports an unreadable size", name, vg)
		}
		sizes[name] = bytes
	}
	return sizes, nil
}

// crossSiteHolds are the VMs whose volumes a cross-site send reads, by state directory and VM: the
// open snapshot lock of each. DeactivateVMVolumes, which every release of a stopped VM's volumes
// goes through (the stop pass among them), refuses while a snapshot operation of the VM holds that
// lock, so the hold keeps the volumes active until the send releases it. It lives as long as this
// process; after a restart the next activation takes it again.
var crossSiteHolds = struct {
	sync.Mutex
	held map[string]*os.File
}{held: map[string]*os.File{}}

// holdCrossSiteVolumes takes vmID's hold; it reports whether this call took it.
func (e *ManagedEngine) holdCrossSiteVolumes(ctx context.Context, vmID string) (bool, error) {
	key := e.stateDir + "\x00" + vmID
	crossSiteHolds.Lock()
	defer crossSiteHolds.Unlock()
	if crossSiteHolds.held[key] != nil {
		return false, nil
	}
	f, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, vmID)
	if err != nil {
		return false, err
	}
	crossSiteHolds.held[key] = f
	return true, nil
}

// releaseCrossSiteHold ends vmID's hold and reports whether there was one.
func (e *ManagedEngine) releaseCrossSiteHold(vmID string) bool {
	key := e.stateDir + "\x00" + vmID
	crossSiteHolds.Lock()
	defer crossSiteHolds.Unlock()
	f := crossSiteHolds.held[key]
	managedSnapshotUnlock(f)
	delete(crossSiteHolds.held, key)
	return f != nil
}

// ActivateCrossSiteVolumes activates, exclusively, every shared LVM volume of the stopped VM spec
// on this host so the data plane can read them, and holds them active against every release but
// ReleaseCrossSiteVolumes. Exclusive activation fails while another host holds a volume, which is
// the proof no second host runs the VM. It refuses unless libvirt here shows the VM shut off or not
// defined, or while a snapshot operation of the VM runs, and does not mount the VM's TPM container.
// It takes the managed operations lock: never call it from inside Execute.
func (e *ManagedEngine) ActivateCrossSiteVolumes(ctx context.Context, spec protocol.VMCreateSpec) error {
	if err := vmStoppedHere(ctx, spec.ID); err != nil {
		return err
	}
	took, err := e.holdCrossSiteVolumes(ctx, spec.ID)
	if err != nil {
		return err
	}
	if err = e.activateCrossSiteVolumes(ctx, spec); err != nil && took {
		e.releaseCrossSiteHold(spec.ID)
	}
	return err
}

func (e *ManagedEngine) activateCrossSiteVolumes(ctx context.Context, spec protocol.VMCreateSpec) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	return activateVMVolumes(ctx, js, spec, "ey")
}

// ReleaseCrossSiteVolumes ends the hold of ActivateCrossSiteVolumes and gives the volumes back
// like any stopped VM's. The hold ends even when the release is refused (the VM runs, or a
// snapshot operation works on the volumes); the volumes then stay active on this host, which is
// harmless, and the next release retries.
func (e *ManagedEngine) ReleaseCrossSiteVolumes(ctx context.Context, spec protocol.VMCreateSpec) error {
	e.releaseCrossSiteHold(spec.ID)
	return e.DeactivateVMVolumes(ctx, spec)
}

// AbandonCrossSiteVolumes ends a hold on the VM's volumes that this process still has, as a copy
// must once its sender stopped before its end, and gives the volumes back. Without a hold it does nothing and
// touches no volume, so it is safe for any VM.
func (e *ManagedEngine) AbandonCrossSiteVolumes(ctx context.Context, spec protocol.VMCreateSpec) error {
	if !e.releaseCrossSiteHold(spec.ID) {
		return nil
	}
	return e.DeactivateVMVolumes(ctx, spec)
}

// ExportCrossSiteFirmware writes the stopped VM's UEFI variables and TPM state as plain files in
// dir, as ExportMigrationFirmware does: nvram and swtpm.tar. The destination installs them where it
// keeps a new VM's own.
func (e *ManagedEngine) ExportCrossSiteFirmware(ctx context.Context, vmID string, layout MigrationLayout, dir string) ([]protocol.BackupFirmwareArtifact, error) {
	// A cross-site move copies every disk, so all of the VM's firmware travels from beside its first
	// disk.
	layout.NVRAM, layout.TPM, layout.LocalFirmware = "", "", true
	return e.ExportMigrationFirmware(ctx, vmID, layout, dir, false)
}

// CrossSiteLiveFirmware is where this host keeps the variable store and the TPM container of the
// VM that arrives with spec and the disk heads disks, the places InstallMigrationFirmware gives
// them beside its first disk. "" is state the VM does not have. A snapshot point's history names
// the stores it was taken from, which this is where they now are.
func (e *ManagedEngine) CrossSiteLiveFirmware(_ context.Context, spec protocol.VMCreateSpec, disks []string) (nvram, tpm string, err error) {
	return managedNVRAMPath(spec, disks), managedTPMContainerPath(spec, disks), nil
}

// MigrationStorageFirmware lists the firmware state the layout keeps beside the VM's first disk:
// the UEFI variable store and the TPM container, each a logical volume or a file in the VM directory.
func MigrationStorageFirmware(spec protocol.VMCreateSpec, layout MigrationLayout) []string {
	// Where the source keeps the state, not whether a move carries it.
	layout.LocalFirmware = false
	nvram, tpm := MigrationLocalFirmware(spec, layout)
	var paths []string
	if spec.Boot.Firmware == "uefi" && !nvram && layout.NVRAM != "" {
		paths = append(paths, layout.NVRAM)
	}
	if spec.Boot.TPMEnabled() && !tpm && layout.TPM != "" {
		paths = append(paths, layout.TPM)
	}
	return paths
}

// RemoveMigrationVolumes removes the listed logical volumes of vmID: the source copy of a VM that
// lay on shared LVM, after a verified cutover. Every path must be one of the VM's own volumes in a
// volume group of a shared LVM registration on this host, otherwise nothing is removed. It refuses
// while libvirt defines vmID here in a state other than shut off, or while its TPM container is
// mounted. A volume that no longer exists is already removed.
func (e *ManagedEngine) RemoveMigrationVolumes(ctx context.Context, vmID string, paths []string) error {
	if !uuidPattern.MatchString(vmID) {
		return errors.New("invalid VM identity")
	}
	if len(paths) == 0 {
		return nil
	}
	js, err := e.migrationJournals(ctx)
	if err != nil {
		return err
	}
	var groups []string
	for _, s := range storageProjection(js) {
		if vg := sharedLVMVolumeGroup(s); vg != "" && !s.Tombstone {
			groups = append(groups, vg)
		}
	}
	for _, path := range paths {
		vg, name, ok := lvmVolumeOf(path)
		if !ok || lvmVolumeVM(name) != vmID || !slices.Contains(groups, vg) {
			return errors.New("volume " + path + " is not a volume of VM " + vmID + " on this host's shared storage")
		}
	}
	state, err := MigrationDomainState(ctx, vmID)
	if err != nil {
		return err
	}
	if state != "absent" && state != "shut off" {
		return errors.New("VM " + vmID + " is " + state + " on this host; its volumes stay until the VM is shut off or removed")
	}
	mounted, err := tpmMountSource(tpmStateDir(vmID))
	if err != nil {
		return err
	}
	if mounted != "" {
		return errors.New("a TPM container is mounted at " + tpmStateDir(vmID) + "; inspect it on the host before its VM's volumes are removed")
	}
	for _, path := range paths {
		if err = lvmRemoveVolume(ctx, filepath.Clean(path)); err != nil {
			return err
		}
	}
	return nil
}
