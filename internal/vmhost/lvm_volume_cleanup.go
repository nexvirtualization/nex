// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// ErrSharedLVMVolumeActiveElsewhere reports that lvmlockd holds the volume's lock on another host.
var ErrSharedLVMVolumeActiveElsewhere = errors.New("the volume is active on another host")

// SharedLVMVolume is one logical volume of a shared volume group, whatever created it.
type SharedLVMVolume struct {
	Name        string
	Size        uint64
	ActiveLocal bool
	VMID        string // set only when the name follows the Nex VM volume scheme
	Kind        string // what the name says the volume holds; see SharedLVMVolumeKind
}

var (
	lvmDiskSuffix  = regexp.MustCompile(`^(r[0-9a-f]{8}-)?disk[0-9]+$`)
	lvmLayerSuffix = regexp.MustCompile(`^disk[0-9]+-layer[0-9]+$`)
)

// SharedLVMVolumeKind is what a volume holds, as far as its name says: one of disk, disk_layer
// (a layer of a disk being moved in), snapshot, restore (a restore's staged copy), nvram, tpm,
// vm_other (another volume of a Nex VM), recovery_record, lock_leases (lvmlockd's sanlock lease
// volume) or other (a name Nex does not use).
func SharedLVMVolumeKind(name string) string {
	switch name {
	case SharedLVMManifestVolume:
		return "recovery_record"
	case "lvmlock":
		return "lock_leases"
	}
	if _, ok := DetachedDiskIDFromVolumeName(name); ok {
		return "detached_disk"
	}
	if SharedLVMVolumeVMID(name) == "" {
		return "other"
	}
	suffix := name[len("nex-")+36+1:]
	switch {
	case lvmDiskSuffix.MatchString(suffix):
		return "disk"
	case lvmLayerSuffix.MatchString(suffix):
		return "disk_layer"
	case strings.HasPrefix(suffix, "snap-"):
		return "snapshot"
	case strings.HasPrefix(suffix, "restore-"):
		return "restore"
	case suffix == "nvram" || restoreVolumePrefix(name) != "" && strings.HasSuffix(suffix, "-nvram"):
		return "nvram"
	case suffix == "tpm" || strings.HasPrefix(suffix, "tpm-") || restoreVolumePrefix(name) != "" && strings.HasSuffix(suffix, "-tpm"):
		return "tpm"
	}
	return "vm_other"
}

// SharedLVMVolumeVMID is the VM a volume name belongs to under the Nex VM volume scheme, or "".
func SharedLVMVolumeVMID(name string) string {
	if !lvmVolumeNamePattern.MatchString(name) {
		return ""
	}
	return lvmVolumeVM(name)
}

// ListSharedLVMVolumeDetails lists every logical volume of the repository's volume group,
// including volumes Nex did not create, with the group's size and free space.
func ListSharedLVMVolumeDetails(ctx context.Context, s protocol.StorageRegistration) ([]SharedLVMVolume, protocol.StorageVolumeGroup, error) {
	var group protocol.StorageVolumeGroup
	vg := sharedLVMVolumeGroup(s)
	if vg == "" {
		return nil, group, errors.New("the repository is not a shared LVM repository")
	}
	out, err := nativeRun(ctx, "lvs", "--noheadings", "--binary", "--units", "b", "--nosuffix", "--separator", "|", "-o", "lv_name,lv_size,lv_active_locally", vg)
	if err != nil {
		return nil, group, fmt.Errorf("cannot list volumes of %s: %w", vg, err)
	}
	var volumes []SharedLVMVolume
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) != 3 || fields[0] == "" {
			continue
		}
		size, err := strconv.ParseUint(strings.TrimSpace(fields[1]), 10, 64)
		if err != nil {
			return nil, group, fmt.Errorf("volume %s reported an invalid size", fields[0])
		}
		volumes = append(volumes, SharedLVMVolume{Name: fields[0], Size: size, ActiveLocal: strings.TrimSpace(fields[2]) == "1", VMID: SharedLVMVolumeVMID(fields[0]), Kind: SharedLVMVolumeKind(fields[0])})
	}
	out, err = nativeRun(ctx, "vgs", "--noheadings", "--units", "b", "--nosuffix", "--separator", "|", "-o", "vg_size,vg_free", vg)
	if err != nil {
		return nil, group, fmt.Errorf("cannot read volume group %s: %w", vg, err)
	}
	size, free, found := strings.Cut(strings.TrimSpace(string(out)), "|")
	if group.Size, err = strconv.ParseUint(size, 10, 64); err != nil || !found {
		return nil, group, errors.New("volume group reported an invalid size")
	}
	if group.Free, err = strconv.ParseUint(free, 10, 64); err != nil {
		return nil, group, errors.New("volume group reported an invalid free space")
	}
	return volumes, group, nil
}

// RemoveSharedLVMVolume removes one volume of the repository's volume group. A volume that is
// already gone reports absent, so an interrupted delete can be repeated. The caller decides
// whether the volume is unowned; this refuses only Nex's own metadata, a volume in use here,
// and one lvmlockd has locked on another host.
func RemoveSharedLVMVolume(ctx context.Context, s protocol.StorageRegistration, name string) (absent bool, err error) {
	if name == SharedLVMManifestVolume || name == "lvmlock" {
		return false, errors.New("Nex metadata volumes are protected")
	}
	vg := sharedLVMVolumeGroup(s)
	if vg == "" {
		return false, errors.New("the repository is not a shared LVM repository")
	}
	volumes, err := lvmVolumes(ctx, vg)
	if err != nil {
		return false, err
	}
	for _, v := range volumes {
		if v.Name != name {
			continue
		}
		if v.Active {
			return false, errors.New("the volume is active on this host")
		}
		if err = lvremove(ctx, vg, name); err != nil {
			if lockedElsewhere(err) {
				return false, ErrSharedLVMVolumeActiveElsewhere
			}
			return false, fmt.Errorf("cannot remove volume %s: %w", name, err)
		}
		return false, nil
	}
	return true, nil
}

// lockedElsewhere reports whether lvmlockd refused the command because another host holds the
// lock. The error message keeps only the last stderr line, which is often a generic closing
// line ("Failed to lock logical volume"), so the full stderr is searched.
func lockedElsewhere(err error) bool {
	text := err.Error()
	var failed *commandError
	if errors.As(err, &failed) {
		text = failed.stderr
	}
	return strings.Contains(text, "LV locked by other host") || (strings.Contains(text, "lock") && strings.Contains(text, "held"))
}
