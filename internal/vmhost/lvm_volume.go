// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A VM on a shared LVM repository keeps every disk, snapshot overlay and UEFI variable store
// in its own logical volume holding a qcow2 image, the same format as every other repository.
// The volume name carries the VM identity (nex-<vm>-disk<N>, nex-<vm>-snap-<operation tag>-<target>,
// nex-<vm>-nvram), so the name alone binds a volume to its owner. lvmlockd's LV lock, taken by
// activation, is what stops two hosts from running the same VM.

var lvmVolumeNamePattern = regexp.MustCompile(`^nex-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[a-zA-Z0-9_.+-]{1,86}$`)

func lvmVolumeName(vmID, suffix string) string { return "nex-" + vmID + "-" + suffix }

func lvmDiskName(vmID string, index int) string {
	return lvmVolumeName(vmID, "disk"+strconv.Itoa(index))
}

func lvmNVRAMName(vmID string) string { return lvmVolumeName(vmID, "nvram") }

// snapshotNVRAMVolume names an NVRAM volume a snapshot operation adds beside the VM's own: role
// "" is a capture's copy or a revert's staged store, "prev-" the store a revert sets aside. Like
// an overlay it carries the operation's tag, so its device-mapper name stays within bounds.
func snapshotNVRAMVolume(vg, vmID, operationID, role string) string {
	return lvmVolumePath(vg, lvmVolumeName(vmID, "snap-"+lvmOperationTag(operationID)+"-"+role+"nvram"))
}

func lvmVolumePath(vg, name string) string { return "/dev/" + vg + "/" + name }

// lvmOperationTag stands for an operation ID in the name of a volume a guest opens. While it
// sets up a guest's device access, libvirt (11.3) resolves /dev/<vg>/<lv> to the whole path
// /dev/mapper/<vg>-<lv>, every '-' in either name doubled, and copies it into device-mapper's
// 128-byte name field; a longer path fails the start or snapshot with "Unable to get devmapper
// targets for <path>: Success". An operation ID may have 64 characters, so the volume name
// carries a fixed 12-digit digest of it instead.
func lvmOperationTag(operationID string) string {
	sum := sha256.Sum256([]byte(operationID))
	return hex.EncodeToString(sum[:6])
}

// lvmGuestVolumeNameFits reports whether libvirt can set up a guest's access to the volume.
func lvmGuestVolumeNameFits(vg, name string) bool {
	mapper := "/dev/mapper/" + strings.ReplaceAll(vg, "-", "--") + "-" + strings.ReplaceAll(name, "-", "--")
	return len(mapper) < 128
}

// lvmVolumeOf splits a Nex VM volume path /dev/<vg>/nex-<vm>-<suffix>.
func lvmVolumeOf(path string) (vg, name string, ok bool) {
	rest, found := strings.CutPrefix(path, "/dev/")
	if !found || filepath.Clean(path) != path {
		return "", "", false
	}
	vg, name, found = strings.Cut(rest, "/")
	if !found || !sharedVolumeGroupName.MatchString(vg) || !lvmVolumeNamePattern.MatchString(name) {
		return "", "", false
	}
	return vg, name, true
}

// lvmVolumeVM returns the VM identity a volume name carries.
func lvmVolumeVM(name string) string {
	return strings.TrimPrefix(name, "nex-")[:36]
}

// sharedLVMVolumeGroup is the recorded volume group of a shared LVM repository, or "".
func sharedLVMVolumeGroup(s protocol.StorageRegistration) string {
	if !protocol.IsSharedLVM(s) || !sharedVolumeGroupName.MatchString(s.Source.ISCSI.VolumeGroup) {
		return ""
	}
	return s.Source.ISCSI.VolumeGroup
}

// managedVMOwns reports whether path is an image, overlay or firmware copy of vmID on repository
// s: below a folder of vmID (protocol.StorageFolderOf) in nex/vms under the observed repository
// root, or on shared LVM a volume of the recorded volume group named for the VM.
func managedVMOwns(s protocol.StorageRegistration, root, vmID, path string) bool {
	if vg := sharedLVMVolumeGroup(s); vg != "" {
		return strings.HasPrefix(path, lvmVolumePath(vg, lvmVolumeName(vmID, "")))
	}
	rest, ok := strings.CutPrefix(path, filepath.Join(root, protocol.NexShareVMsDir)+string(os.PathSeparator))
	folder, _, inside := strings.Cut(rest, string(os.PathSeparator))
	return ok && inside && protocol.StorageFolderOf(folder, vmID)
}

// checkManagedVolume is the block counterpart of the regular, single-link file check: the
// path must be the device node udev publishes for an active logical volume. Tests stand files in for
// device nodes.
var checkManagedVolume = func(path string) error {
	if _, _, ok := lvmVolumeOf(path); !ok {
		return errors.New("VM volume path is not a Nex logical volume")
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return errors.New("VM volume is missing or not active on this host")
	}
	info, err := os.Stat(real)
	if err != nil || info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice != 0 {
		return errors.New("VM volume is not a block device")
	}
	return nil
}

// lvmExtentBytes reads the volume group's extent size, the unit every volume is rounded to.
func lvmExtentBytes(ctx context.Context, vg string) (uint64, error) {
	out, err := nativeRun(ctx, "vgs", "--noheadings", "--nosuffix", "--units", "b", "-o", "vg_extent_size", vg)
	if err != nil {
		return 0, fmt.Errorf("cannot read volume group %s: %w", vg, err)
	}
	extent, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || extent == 0 {
		return 0, errors.New("volume group reported an invalid extent size")
	}
	return extent, nil
}

// lvmImageBytes is the volume size a qcow2 image of virtualBytes needs when every cluster is
// allocated: a shared volume group cannot hold thin pools, so the volume is the whole reserve.
func lvmImageBytes(ctx context.Context, virtualBytes uint64) (uint64, error) {
	out, err := run(ctx, "qemu-img", "measure", "-O", "qcow2", "--size", strconv.FormatUint(virtualBytes, 10), "--output=json")
	if err != nil {
		return 0, err
	}
	var measured struct {
		FullyAllocated uint64 `json:"fully-allocated"`
	}
	if json.Unmarshal(out, &measured) != nil || measured.FullyAllocated < virtualBytes {
		return 0, errors.New("qemu-img returned an invalid image size measurement")
	}
	return measured.FullyAllocated, nil
}

// lvmCreateVolume creates and exclusively activates one volume of at least bytes, rounded up
// to whole extents. lvcreate refuses an existing name, so a volume is never reused.
func lvmCreateVolume(ctx context.Context, vg, name string, bytes uint64, tags ...string) error {
	extent, err := lvmExtentBytes(ctx, vg)
	if err != nil {
		return err
	}
	size := (bytes + extent - 1) / extent * extent
	args := []string{"--yes", "--activate", "ey", "--size", strconv.FormatUint(size, 10) + "b", "--name", name}
	for _, tag := range tags {
		args = append(args, "--addtag", tag)
	}
	if _, err = nativeRun(ctx, "lvcreate", append(args, vg)...); err != nil {
		return fmt.Errorf("cannot create volume %s/%s: %w", vg, name, err)
	}
	return nil
}

// lvmCreateImage creates a volume sized for a fully allocated qcow2 of virtualBytes.
func lvmCreateImage(ctx context.Context, vg, name string, virtualBytes uint64) error {
	bytes, err := lvmImageBytes(ctx, virtualBytes)
	if err != nil {
		return err
	}
	return lvmCreateVolume(ctx, vg, name, bytes)
}

// lvmFullImageReserve returns the extent-rounded fully allocated qcow2 size and extent size.
func lvmFullImageReserve(ctx context.Context, vg string, virtual uint64) (full, extent uint64, err error) {
	if virtual == 0 {
		return 0, 0, errors.New("image virtual capacity is unknown")
	}
	size, err := lvmImageBytes(ctx, virtual)
	if err != nil {
		return 0, 0, err
	}
	extent, err = lvmExtentBytes(ctx, vg)
	if err != nil {
		return 0, 0, err
	}
	if size > math.MaxUint64-(extent-1) {
		return 0, 0, errors.New("image reserve overflows LVM extent rounding")
	}
	return (size + extent - 1) / extent * extent, extent, nil
}

// lvmGrowImage extends a volume to hold a fully allocated qcow2 of virtualBytes, rounded up
// to whole extents. A volume already that large is left alone, so a retry is harmless.
func lvmGrowImage(ctx context.Context, vg, name string, virtualBytes uint64) error {
	size, _, err := lvmFullImageReserve(ctx, vg, virtualBytes)
	if err != nil {
		return err
	}
	return lvmGrowToBytes(ctx, vg, name, size)
}

func lvmGrowToBytes(ctx context.Context, vg, name string, size uint64) error {
	out, err := nativeRun(ctx, "lvs", "--noheadings", "--nosuffix", "--units", "b", "-o", "lv_size", vg+"/"+name)
	if err != nil {
		return fmt.Errorf("cannot read volume %s/%s: %w", vg, name, err)
	}
	if have, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64); err == nil && have >= size {
		return nil
	}
	if _, err = nativeRun(ctx, "lvextend", "--yes", "--size", strconv.FormatUint(size, 10)+"b", vg+"/"+name); err != nil {
		return fmt.Errorf("cannot extend volume %s/%s: %w", vg, name, err)
	}
	return nil
}

// Replay can remove volumes before shared LVM runtime setup. Request discard
// on the removal itself so LVM handles it while it owns the extents.
func lvremove(ctx context.Context, vg, name string) error {
	_, err := nativeRun(ctx, "lvremove", "--yes", "--config", "devices { issue_discards = 1 }", vg+"/"+name)
	return err
}

// lvmRemoveVolume deactivates and removes one volume. A volume that no longer exists is
// already removed, so an interrupted delete can be repeated.
func lvmRemoveVolume(ctx context.Context, path string) error {
	vg, name, ok := lvmVolumeOf(path)
	if !ok {
		return errors.New("refusing to remove a volume outside the Nex naming scheme")
	}
	volumes, err := lvmVMVolumes(ctx, vg, lvmVolumeVM(name))
	if err != nil {
		return err
	}
	for _, v := range volumes {
		if v.Name != name {
			continue
		}
		if err = lvremove(ctx, vg, name); err != nil {
			return fmt.Errorf("cannot remove volume %s: %w", path, err)
		}
	}
	return nil
}

type lvmVolume struct {
	Name   string
	Active bool // active on this host
}

// lvmVolumes lists the volume group's volumes, including inactive volumes without device nodes.
func lvmVolumes(ctx context.Context, vg string) ([]lvmVolume, error) {
	if !sharedVolumeGroupName.MatchString(vg) {
		return nil, errors.New("invalid shared volume group name")
	}
	out, err := nativeRun(ctx, "lvs", "--noheadings", "--binary", "--separator", "|", "-o", "lv_name,lv_active_locally", vg)
	if err != nil {
		return nil, fmt.Errorf("cannot list volumes of %s: %w", vg, err)
	}
	var volumes []lvmVolume
	for _, line := range strings.Split(string(out), "\n") {
		name, active, found := strings.Cut(strings.TrimSpace(line), "|")
		if !found || name == "" {
			continue
		}
		volumes = append(volumes, lvmVolume{Name: name, Active: strings.TrimSpace(active) == "1"})
	}
	return volumes, nil
}

// lvmVMVolumes lists vmID's volumes in vg and whether each is active on this host.
func lvmVMVolumes(ctx context.Context, vg, vmID string) ([]lvmVolume, error) {
	volumes, err := lvmVolumes(ctx, vg)
	if err != nil {
		return nil, err
	}
	prefix := lvmVolumeName(vmID, "")
	return slices.DeleteFunc(volumes, func(v lvmVolume) bool {
		return !lvmVolumeNamePattern.MatchString(v.Name) || !strings.HasPrefix(v.Name, prefix)
	}), nil
}

// lvmVolumeExists reports whether a VM or detached disk volume exists, active or not.
// A missing device node proves nothing on its own: an inactive volume has none.
func lvmVolumeExists(ctx context.Context, path string) (bool, error) {
	if vg, name, ok := lvmVolumeOf(path); ok {
		volumes, err := lvmVMVolumes(ctx, vg, lvmVolumeVM(name))
		if err != nil {
			return false, err
		}
		for _, v := range volumes {
			if v.Name == name {
				return true, nil
			}
		}
		return false, nil
	}
	if vg, name, _, ok := lvmDetachedVolumeOf(path); ok {
		volumes, err := lvmVolumes(ctx, vg)
		if err != nil {
			return false, err
		}
		for _, v := range volumes {
			if v.Name == name {
				return true, nil
			}
		}
		return false, nil
	}
	return false, errors.New("invalid VM volume path")
}

// lvmFreeDiskPath picks the first disk volume name of vmID in vg that no volume, active or
// not, holds and taken does not reserve. An inactive volume has no device node, so only LVM's
// own listing proves a name free.
func lvmFreeDiskPath(ctx context.Context, vg, vmID string, taken map[string]bool) (string, error) {
	volumes, err := lvmVMVolumes(ctx, vg, vmID)
	if err != nil {
		return "", err
	}
	for n := range 64 {
		name := lvmDiskName(vmID, n)
		if path := lvmVolumePath(vg, name); !taken[path] && !slices.ContainsFunc(volumes, func(v lvmVolume) bool { return v.Name == name }) {
			return path, nil
		}
	}
	return "", nil
}

// vmVolumeGroups lists the recorded volume groups of the shared LVM repositories v's disks use.
func vmVolumeGroups(js []managedJournal, v protocol.VMCreateSpec) []string {
	var groups []string
	for _, d := range v.Disks {
		s, err := managedStorage(js, d.StorageID)
		if err != nil {
			continue
		}
		if vg := sharedLVMVolumeGroup(s); vg != "" && !slices.Contains(groups, vg) {
			groups = append(groups, vg)
		}
	}
	return groups
}

// nvramVolumeBytes is the guest-visible size an NVRAM volume is sized for; OVMF variable
// templates are at most 4 MiB.
const nvramVolumeBytes = 4 << 20

// activateVMVolumes activates every volume of v on this host with lvchange mode "ey"
// (exclusive) or "sy" (shared, only while a live migration runs). Exclusive activation fails
// while another host holds a volume, which is the proof no second host runs the VM. It never
// mounts the VM's TPM container: probes activate to read disks, and only a start or an offline
// operation on the TPM state mounts it (mountVMTPM), which on NFS waits out multi-mount
// protection.
func activateVMVolumes(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec, mode string) error {
	for _, vg := range vmAllVolumeGroups(js, v) {
		if err := lvmActivateVM(ctx, vg, v.ID, mode); err != nil {
			return err
		}
	}
	return nil
}

// lvmActivateVolumes activates exactly the volumes among paths on this host, exclusively; other
// paths are ignored.
func lvmActivateVolumes(ctx context.Context, paths []string) error {
	args := []string{"--activate", "ey"}
	for _, path := range paths {
		if vg, name, ok := lvmVolumeOf(path); ok && !slices.Contains(args, vg+"/"+name) {
			args = append(args, vg+"/"+name)
		}
	}
	if len(args) == 2 {
		return nil
	}
	if _, err := nativeRun(ctx, "lvchange", args...); err != nil {
		return fmt.Errorf("cannot activate the VM's volumes on this host; another host may be running it: %w", err)
	}
	return nil
}

// lvmActivateVM activates vmID's volumes in vg. TPM containers are only ever held exclusively:
// a live migration's source and target each write their own.
func lvmActivateVM(ctx context.Context, vg, vmID, mode string) error {
	volumes, err := lvmVMVolumes(ctx, vg, vmID)
	if err != nil {
		return err
	}
	args := []string{"--activate", mode}
	for _, volume := range volumes {
		if mode == "ey" || !tpmContainer(lvmVolumePath(vg, volume.Name)) {
			args = append(args, vg+"/"+volume.Name)
		}
	}
	if len(args) == 2 {
		return nil
	}
	if _, err = nativeRun(ctx, "lvchange", args...); err != nil {
		return fmt.Errorf("cannot activate the VM's volumes on this host; another host may be running it: %w", err)
	}
	return nil
}

// pathVolumeGroups lists the volume groups of the Nex volumes among paths.
func pathVolumeGroups(paths []string) []string {
	var groups []string
	for _, path := range paths {
		if vg, _, ok := lvmVolumeOf(path); ok && !slices.Contains(groups, vg) {
			groups = append(groups, vg)
		}
	}
	return groups
}

// removeDeletedVMVolumes runs after a deleted VM is undefined. Like libvirt removing a file
// store on undefine, nvram, the volume the definition used as its variable store, always goes;
// with deleteDisks every remaining volume of the VM goes too (firmware snapshot copies,
// overlays a failed operation left), and otherwise the retained volumes are only deactivated.
func removeDeletedVMVolumes(ctx context.Context, vg, vmID, nvram string, deleteDisks bool) error {
	volumes, err := lvmVMVolumes(ctx, vg, vmID)
	if err != nil {
		return err
	}
	inactive := []string{"--activate", "n"}
	for _, volume := range volumes {
		if deleteDisks || lvmVolumePath(vg, volume.Name) == nvram {
			if err = lvremove(ctx, vg, volume.Name); err != nil {
				return fmt.Errorf("cannot remove volume %s/%s: %w", vg, volume.Name, err)
			}
		} else if volume.Active {
			inactive = append(inactive, vg+"/"+volume.Name)
		}
	}
	if len(inactive) > 2 {
		if _, err = nativeRun(ctx, "lvchange", inactive...); err != nil {
			return fmt.Errorf("cannot deactivate the deleted VM's retained volumes: %w", err)
		}
	}
	return nil
}

// deactivateStoppedVMVolumes releases v's volumes active on this host, and the TPM container
// mounted for it, once libvirt confirms the VM is shut off or no longer defined here. A running
// or unobservable VM keeps them: Core never pulls storage from under a guest, and the next stop
// observation releases them.
func deactivateStoppedVMVolumes(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec) error {
	groups := vmAllVolumeGroups(js, v)
	mounted, err := tpmMountSource(tpmStateDir(v.ID))
	if err != nil {
		return err
	}
	if len(groups) == 0 && mounted == "" {
		return nil
	}
	for _, j := range js {
		start := j.Command.Kind == "vm-create" && j.Stage != "validating" ||
			j.Command.Kind == "vm-power" && j.Command.Power != nil && j.Command.Power.Action == "start"
		uncertain := j.Result.Status != "failed" && j.Result.Status != "succeeded" ||
			j.Command.Kind == "vm-create" && j.StartOutcome == startOutcomeUncertainRequest
		if !start || !uncertain {
			continue
		}
		id, _ := managedIdentity(j.Command)
		if id == v.ID {
			defined := domains(ctx)
			if defined == nil || !defined[strings.ToLower(v.ID)] {
				return errors.New("VM start outcome is uncertain; its storage stays held")
			}
			_, err := managedVirsh(ctx, "domjobinfo", v.ID)
			if !exitedWithError(err) || !strings.HasSuffix(err.Error(), ": error: Requested operation is not valid: domain is not running") {
				return errors.New("VM has an active or unknown domain job; its storage stays held")
			}
		}
	}
	if err := vmStoppedHere(ctx, v.ID); err != nil {
		return err
	}
	if err := unmountTPMContainer(ctx, v.ID); err != nil {
		return err
	}
	for _, vg := range groups {
		if err := lvmDeactivateVM(ctx, vg, v.ID); err != nil {
			return err
		}
	}
	return nil
}

// vmStoppedHere succeeds only when libvirt here shows vmID shut off or does not define it.
func vmStoppedHere(ctx context.Context, vmID string) error {
	defined := domains(ctx)
	if defined == nil {
		return errors.New("libvirt did not list domains; VM volumes stay active")
	}
	if defined[strings.ToLower(vmID)] {
		if state, err := managedVirsh(ctx, "domstate", vmID); err != nil || strings.TrimSpace(string(state)) != "shut off" {
			return errors.New("VM is not confirmed shut off; its volumes stay active")
		}
	}
	return nil
}

func lvmDeactivateVM(ctx context.Context, vg, vmID string) error {
	volumes, err := lvmVMVolumes(ctx, vg, vmID)
	if err != nil {
		return err
	}
	args := []string{"--activate", "n"}
	for _, volume := range volumes {
		if volume.Active {
			args = append(args, vg+"/"+volume.Name)
		}
	}
	if len(args) == 2 {
		return nil
	}
	if _, err = nativeRun(ctx, "lvchange", args...); err != nil {
		return fmt.Errorf("cannot deactivate the VM's volumes: %w", err)
	}
	return nil
}

// activateStoppedVMVolumes activates a VM's volumes in vg exclusively for an offline read
// outside the managed journal, such as a stopped backup. release deactivates them again
// unless the VM started meanwhile.
func activateStoppedVMVolumes(ctx context.Context, vg, vmID string) (release func(), err error) {
	if err = lvmActivateVM(ctx, vg, vmID, "ey"); err != nil {
		return nil, err
	}
	return func() {
		if vmStoppedHere(ctx, vmID) == nil {
			_ = lvmDeactivateVM(ctx, vg, vmID)
		}
	}, nil
}

// ActivateVMVolumes activates every shared LVM volume of spec on this host: shared for the
// duration of a live migration on source and target, otherwise exclusively, with the TPM
// container mounted for the guest. Repositories are resolved from this host's storage records,
// so it also serves a target that does not yet define the VM. It takes the managed operations
// lock: never call it from inside Execute.
func (e *ManagedEngine) ActivateVMVolumes(ctx context.Context, spec protocol.VMCreateSpec, shared bool) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	if shared {
		return activateVMVolumes(ctx, js, spec, "sy")
	}
	if err = activateVMVolumes(ctx, js, spec, "ey"); err != nil {
		return err
	}
	return mountVMTPM(ctx, js, spec.ID)
}

// DeactivateVMVolumes releases spec's volumes on this host after the VM stopped or moved
// away. It refuses unless libvirt here shows the VM shut off or not defined, and while a
// snapshot operation of the VM works on the volumes holding only the VM's snapshot lock;
// the caller retries a refused release. It takes the managed operations lock: never
// call it from inside Execute.
func (e *ManagedEngine) DeactivateVMVolumes(ctx context.Context, spec protocol.VMCreateSpec) error {
	snapshot, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, spec.ID)
	if err != nil {
		return err
	}
	defer managedSnapshotUnlock(snapshot)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	return deactivateStoppedVMVolumes(ctx, js, spec)
}

// vmAllVolumeGroups lists the volume groups of v's disks and of every journaled revision of it: a
// snapshot point's disks can lie in a volume group the current definition no longer uses.
func vmAllVolumeGroups(js []managedJournal, v protocol.VMCreateSpec) []string {
	all := protocol.VMCreateSpec{Disks: slices.Clone(v.Disks)}
	for _, j := range js {
		if j.Command.VM != nil && j.Command.VM.ID == v.ID {
			all.Disks = append(all.Disks, j.Command.VM.Disks...)
		}
	}
	return vmVolumeGroups(js, all)
}

// releaseStoppedVMVolumes deactivates vmID's volumes, from every journaled revision of it,
// after a VM operation that left the VM shut off. A failure leaves them exclusively active
// on this owner, which is safe; the next stop observation retries.
func releaseStoppedVMVolumes(ctx context.Context, js []managedJournal, vmID string) {
	_ = deactivateStoppedVMVolumes(ctx, js, protocol.VMCreateSpec{ID: vmID})
}

// releaseVMVolumes is releaseStoppedVMVolumes for an offline operation that ran outside
// Execute, so it takes the managed operations lock itself.
func (e *ManagedEngine) releaseVMVolumes(ctx context.Context, vmID string) {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return
	}
	defer unlock(lock)
	if js, err := e.journals(); err == nil {
		releaseStoppedVMVolumes(ctx, js, vmID)
	}
}

// activateStoppedVM activates vmID's volumes and mounts its TPM container for an offline read
// outside Execute, such as a stopped backup's firmware copy; releaseVMVolumes gives them back.
func (e *ManagedEngine) activateStoppedVM(ctx context.Context, vmID string) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	if err = activateVMVolumes(ctx, js, protocol.VMCreateSpec{ID: vmID}, "ey"); err != nil {
		return err
	}
	return mountVMTPM(ctx, js, vmID)
}

// releaseProbedVMVolumes is releaseVMVolumes for a read-only probe outside Execute, such as a
// detach precheck or recovery evidence, which activated the volumes only to read them. A stopped
// snapshot operation holds only the VM's snapshot lock while it works on the volumes, and settles
// through this probe while holding it, so the release tries that lock once and then waits briefly
// for the managed operations lock; while either is held, the next probe retries.
func (e *ManagedEngine) releaseProbedVMVolumes(ctx context.Context, vmID string) {
	if js, err := e.journals(); err != nil || len(vmAllVolumeGroups(js, protocol.VMCreateSpec{ID: vmID})) == 0 {
		return
	}
	snapshot, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, vmID)
	if err != nil {
		return
	}
	defer managedSnapshotUnlock(snapshot)
	lockCtx, cancel := context.WithTimeout(ctx, time.Second)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(lockCtx)
	cancel()
	if err != nil {
		return
	}
	defer unlock(lock)
	if js, err := e.journals(); err == nil {
		releaseStoppedVMVolumes(ctx, js, vmID)
	}
}

// managedNVRAMPath places a UEFI VM's variable store with its first disk, so the store lives and
// moves with the VM's storage: a volume on shared LVM, nvram.fd in the VM directory on file
// storage. A diskless VM keeps libvirt's per-host store.
func managedNVRAMPath(v protocol.VMCreateSpec, disks []string) string {
	if v.Boot.Firmware != "uefi" {
		return ""
	}
	if len(v.Disks) == 0 || len(disks) == 0 {
		return firmwareVariablesPath(v.ID)
	}
	if vg, name, ok := lvmVolumeOf(disks[0]); ok {
		if prefix := restoreVolumePrefix(name); prefix != "" {
			return lvmVolumePath(vg, prefix+"nvram")
		}
		return lvmVolumePath(vg, lvmNVRAMName(v.ID))
	}
	return filepath.Join(filepath.Dir(disks[0]), "nvram.fd")
}

// vmDirNVRAMFile reports a variable store kept in a VM directory on file storage.
func vmDirNVRAMFile(path string) bool {
	return filepath.Base(path) == "nvram.fd" &&
		protocol.ValidStorageFolder(filepath.Base(filepath.Dir(path))) && nexVMsDir(filepath.Dir(filepath.Dir(path)))
}

// nvramVolume reports a variable store kept in a VM's NVRAM volume or snapshot copy of it.
func nvramVolume(path string) bool {
	_, name, ok := lvmVolumeOf(path)
	return ok && strings.HasSuffix(name, "-nvram")
}

// initNVRAMVolume writes the firmware's variable template into a new VM's NVRAM volume as
// qcow2. libvirt instantiates a template only into a missing file, never into a block device,
// and qcow2 keeps the guest-visible size of the template whatever the extent rounding.
func initNVRAMVolume(ctx context.Context, vmID, path string) error {
	b, err := managedVirsh(ctx, "dumpxml", vmID, "--inactive")
	if err != nil {
		return errors.New("cannot read the firmware selected for the VM")
	}
	var domain struct {
		NVRAM struct {
			Template       string `xml:"template,attr"`
			TemplateFormat string `xml:"templateFormat,attr"`
		} `xml:"os>nvram"`
	}
	if xml.Unmarshal(b, &domain) != nil || !filepath.IsAbs(domain.NVRAM.Template) || filepath.Clean(domain.NVRAM.Template) != domain.NVRAM.Template {
		return errors.New("libvirt did not select a UEFI variable template for the VM")
	}
	// Firmware descriptors may ship a qcow2 template; libvirt reports its format, raw if absent.
	format := domain.NVRAM.TemplateFormat
	if format == "" {
		format = "raw"
	}
	if format != "raw" && format != "qcow2" {
		return errors.New("libvirt selected a UEFI variable template of an unsupported format")
	}
	if _, err = run(ctx, "qemu-img", "convert", "-f", format, "-O", "qcow2", domain.NVRAM.Template, path); err != nil {
		return errors.New("cannot write the UEFI variable template to the VM's NVRAM volume")
	}
	if _, err = run(ctx, "qemu-img", "compare", "-f", format, "-F", "qcow2", domain.NVRAM.Template, path); err != nil {
		return errors.New("VM NVRAM volume differs from its UEFI variable template")
	}
	return nil
}

const nvramInitializationStage = "initializing-nvram"

// The pending marker is saved before define selects the firmware template. Only a new store
// that has never been admitted to start may be rewritten after an interrupted conversion.
func (e *ManagedEngine) finishNVRAMInitialization(ctx context.Context, j *managedJournal) error {
	if j.NVRAMInitializationPath == "" || j.NVRAMInitialized {
		return nil
	}
	var expected managedDomain
	path := j.NVRAMInitializationPath
	_, name, owned := lvmVolumeOf(path)
	if j.Command.VM == nil || xml.Unmarshal(j.Domain, &expected) != nil || !nvramVolume(path) ||
		expected.OS.NVRAM.location() != path || !owned || lvmVolumeVM(name) != j.Command.VM.ID {
		return errors.New("VM NVRAM initialization intent is invalid")
	}
	if state, err := ManagedVMState(ctx, j.Command.VM.ID); err != nil || state != "shut off" {
		return errors.New("VM must remain stopped until NVRAM initialization completes")
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	if err := activateVMVolumes(ctx, js, *j.Command.VM, "ey"); err != nil {
		return err
	}
	domain, err := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
	if err != nil || validateManagedDefinition(domain, j.Domain, j.Command.VM.USBDevices) != nil {
		return errors.New("VM definition is not confirmed before NVRAM initialization")
	}
	if err := setAutostart(ctx, j.Command.VM.ID); err != nil {
		return err
	}
	j.Stage = nvramInitializationStage
	if err := e.save(*j); err != nil {
		return err
	}
	// Check the volume again after an interruption, before writing the template.
	if a, ok := (Acquisition{Owned: &j.EditArtifacts}).Recorded(path); ok {
		if holds, err := a.Holds(ctx); err != nil || !holds {
			return errors.New("the VM's new firmware volume changed before initialization")
		}
	}
	if err := initNVRAMVolume(ctx, j.Command.VM.ID, path); err != nil {
		return err
	}
	j.NVRAMInitialized, j.Stage = true, "defined"
	if err := e.save(*j); err != nil {
		j.NVRAMInitialized, j.Stage = false, nvramInitializationStage
		return err
	}
	return nil
}

// restoreVolumeImage writes a verified backup image of format onto a VM volume with qemu-img
// convert and proves the volume shows the same guest data. The volume is one the caller made and
// holds (Acquisition.Take); it is never created here.
func restoreVolumeImage(ctx context.Context, source, format, destination string, virtualBytes uint64) error {
	if _, _, ok := lvmVolumeOf(destination); !ok {
		return errors.New("invalid restore volume destination")
	}
	// convert and compare follow a qcow2 backing file or data file, and the flat result would
	// pass any check; the artifact itself must carry none, as on the file restore path. Raw is
	// read as plain bytes.
	switch format {
	case "raw":
	case "qcow2":
		if err := checkImage(ctx, source); err != nil {
			return err
		}
	default:
		return errors.New("unsupported restore image format")
	}
	progress, size := TransferProgressFrom(ctx), int64(virtualBytes)
	progress.Begin(protocol.BackupProgressRestore, 0, size)
	if _, err := runQemuImgProgress(ctx, size, "convert", "-f", format, "-O", "qcow2", source, destination); err != nil {
		return errors.New("cannot write the backup image onto its restore volume")
	}
	progress.Begin(protocol.BackupProgressVerify, 0, size)
	if _, err := runQemuImgProgress(ctx, size, "compare", "-f", format, "-F", "qcow2", source, destination); err != nil {
		return errors.New("restored volume differs from its backup artifact")
	}
	return checkImage(ctx, destination)
}

// nvramVolumeRawDigest is the SHA-256 and size of an NVRAM volume's guest-visible content,
// the form a backup artifact records.
func nvramVolumeRawDigest(ctx context.Context, path string) (digest string, size int64, err error) {
	err = withRawNVRAMVolume(ctx, path, func(raw string) (err error) {
		digest, size, err = fileSHA256(raw)
		return err
	})
	return digest, size, err
}

// withRawNVRAMVolume gives use a private raw copy of an NVRAM volume's guest-visible content.
func withRawNVRAMVolume(ctx context.Context, path string, use func(raw string) error) error {
	dir, err := os.MkdirTemp("", "nex-nvram-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	raw := filepath.Join(dir, "nvram")
	if _, err = run(ctx, "qemu-img", "convert", "-f", "qcow2", "-O", "raw", path, raw); err != nil {
		return errors.New("cannot read the VM's NVRAM volume")
	}
	return use(raw)
}

// writeNVRAMVolume replaces the content of an NVRAM volume with the raw store at source and proves
// the volume shows it.
func writeNVRAMVolume(ctx context.Context, source, path, digest string) error {
	if _, err := run(ctx, "qemu-img", "convert", "-f", "raw", "-O", "qcow2", source, path); err != nil {
		return fmt.Errorf("cannot write the VM's NVRAM volume: %w", err)
	}
	f, err := openVolume(path, os.O_RDONLY)
	if err != nil {
		return err
	}
	if err = errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if got, _, err := nvramVolumeRawDigest(ctx, path); err != nil || got != digest {
		return errors.New("the VM's NVRAM volume does not show the firmware variables written to it")
	}
	return nil
}

// qcow2ImageEnd is the length of the qcow2 image written at the start of a volume. A running
// guest holds its NVRAM volume's write lock, so the check shares it.
func qcow2ImageEnd(ctx context.Context, path string) (int64, error) {
	out, err := run(ctx, "qemu-img", "check", "-U", "-f", "qcow2", "--output=json", path)
	if err != nil {
		return 0, errors.New("VM volume image failed qemu-img check")
	}
	var check struct {
		ImageEnd int64 `json:"image-end-offset"`
	}
	if json.Unmarshal(out, &check) != nil || check.ImageEnd <= 0 || check.ImageEnd > maxManagedSnapshotFirmwareBytes {
		return 0, errors.New("VM volume image has an invalid length")
	}
	return check.ImageEnd, nil
}

// openVolume opens a VM volume's device node; tests stand files in for device nodes.
var openVolume = func(path string, flag int) (*os.File, error) { return os.OpenFile(path, flag, 0) }

// nvramVolumeManifest describes an NVRAM volume by the bytes of its qcow2 image, so a byte
// copy onto another volume has the same manifest. A missing volume has an empty manifest.
func nvramVolumeManifest(ctx context.Context, path string) (managedSnapshotFileManifest, error) {
	exists, err := lvmVolumeExists(ctx, path)
	if err != nil || !exists {
		return managedSnapshotFileManifest{}, err
	}
	end, err := qcow2ImageEnd(ctx, path)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	f, err := openVolume(path, os.O_RDONLY)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.CopyN(h, f, end); err != nil {
		return managedSnapshotFileManifest{}, err
	}
	files := []managedSnapshotFileMetadata{{RelativePath: "root", SHA256: hex.EncodeToString(h.Sum(nil)), Size: end}}
	encoded, err := json.Marshal(files)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	digest := sha256.Sum256(encoded)
	return managedSnapshotFileManifest{Exists: true, SHA256: hex.EncodeToString(digest[:]), Files: files}, nil
}

// nvramCopyPartial is the volume a new NVRAM copy is written to. It takes the copy's name only
// once verified, so an interrupted copy never leaves an unreadable volume at that name.
func nvramCopyPartial(path string) string { return path + "-partial" }

// copyNVRAMVolume copies the qcow2 image of one NVRAM volume byte for byte onto another.
// destination must be a new volume; create makes it first, a revert reuses the VM's own.
func copyNVRAMVolume(ctx context.Context, source, destination string, create bool) (managedSnapshotFileManifest, error) {
	sourceManifest, err := nvramVolumeManifest(ctx, source)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	if !sourceManifest.Exists {
		return managedSnapshotFileManifest{}, errors.New("VM NVRAM volume is missing")
	}
	target := destination
	if create {
		vg, name, ok := lvmVolumeOf(destination)
		name = nvramCopyPartial(name)
		if !ok {
			return managedSnapshotFileManifest{}, errors.New("invalid NVRAM volume destination")
		}
		if exists, err := lvmVolumeExists(ctx, destination); err != nil || exists {
			if err == nil {
				err = errors.New("snapshot firmware destination already exists")
			}
			return managedSnapshotFileManifest{}, err
		}
		// An existing partial volume is an interrupted copy, never a verified one.
		target = lvmVolumePath(vg, name)
		if err = lvmRemoveVolume(ctx, target); err != nil {
			return managedSnapshotFileManifest{}, err
		}
		if err = lvmCreateVolume(ctx, vg, name, uint64(sourceManifest.Files[0].Size)); err != nil {
			return managedSnapshotFileManifest{}, err
		}
	}
	in, err := openVolume(source, os.O_RDONLY)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	defer in.Close()
	out, err := openVolume(target, os.O_WRONLY)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	_, copyErr := io.CopyN(out, in, sourceManifest.Files[0].Size)
	syncErr := out.Sync()
	closeErr := out.Close()
	if err = errors.Join(copyErr, syncErr, closeErr); err != nil {
		return managedSnapshotFileManifest{}, err
	}
	manifest, err := nvramVolumeManifest(ctx, target)
	if err != nil {
		return managedSnapshotFileManifest{}, err
	}
	if !snapshotManifestsEqual(manifest, sourceManifest) {
		return managedSnapshotFileManifest{}, errors.New("VM firmware snapshot copy differs from its source")
	}
	if target != destination {
		if err = renameFirmwareState(ctx, target, destination); err != nil {
			return managedSnapshotFileManifest{}, err
		}
	}
	return manifest, nil
}
