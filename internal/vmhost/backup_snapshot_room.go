// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// vgFreeBytes reads a volume group's free bytes now; tests replace it.
var vgFreeBytes = func(ctx context.Context, vg string) (uint64, error) {
	out, err := nativeRun(ctx, "vgs", "--noheadings", "--nosuffix", "--units", "b", "-o", "vg_free", vg)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
}

// snapshotImageBytes sizes the volume of one new snapshot layer; tests replace it.
var snapshotImageBytes = lvmImageBytes

// SharedSnapshotRoomRefusal checks the peak new allocation per shared VG, including
// firmware copies. Existing layers are already reflected in the VG's free space.
// Use compact sizing only after cluster admission and local compatibility checks.
func (e *ManagedEngine) SharedSnapshotRoomRefusal(ctx context.Context, vm protocol.VMCreateSpec) string {
	need, reason := e.sharedSnapshotRequirements(ctx, vm)
	if reason != "" {
		return reason
	}
	return snapshotRoomRefusal(ctx, need)
}

// SharedSnapshotCapacity reports one row per volume group without returning group names or native errors.
func (e *ManagedEngine) SharedSnapshotCapacity(ctx context.Context, vm protocol.VMCreateSpec) protocol.BackupSnapshotCapacity {
	need, reason := e.sharedSnapshotRequirements(ctx, vm)
	capacity := protocol.BackupSnapshotCapacity{Volumes: make([]protocol.BackupCapacityBytes, 0, len(need))}
	if reason != "" {
		capacity.Error = protocol.BackupSnapshotCapacityUnavailable
		return capacity
	}
	for _, vg := range slices.Sorted(maps.Keys(need)) {
		required := need[vg]
		volume := protocol.BackupCapacityBytes{RequiredBytes: &required}
		if free, err := vgFreeBytes(ctx, vg); err == nil {
			volume.AvailableBytes = &free
		} else {
			capacity.Error = protocol.BackupSnapshotCapacityUnavailable
		}
		capacity.Volumes = append(capacity.Volumes, volume)
	}
	return capacity
}

func (e *ManagedEngine) sharedSnapshotRequirements(ctx context.Context, vm protocol.VMCreateSpec) (map[string]uint64, string) {
	registrations, checks := e.AppliedStorage()
	for _, check := range checks {
		if check.Status != "healthy" && check.Status != "passed" {
			return nil, "the managed storage state is unavailable"
		}
	}
	byID := make(map[string]protocol.StorageRegistration, len(registrations))
	for _, registration := range registrations {
		byID[registration.ID] = registration
	}
	compact := sharedSnapshotRoomCanGrow(ctx, vm, byID)
	need := map[string]uint64{}
	extents := map[string]uint64{}
	for i, disk := range vm.Disks {
		registration := byID[disk.StorageID]
		vg := sharedLVMVolumeGroup(registration)
		if vg == "" {
			continue
		}
		extent, ok := extents[vg]
		if !ok {
			var err error
			if extent, err = lvmExtentBytes(ctx, vg); err != nil {
				return nil, "the extent size of the shared volume group " + vg + " is not known: " + err.Error()
			}
			extents[vg] = extent
		}
		if disk.SizeGiB <= 0 || uint64(disk.SizeGiB) > math.MaxUint64>>30 {
			return nil, "the snapshot disk capacity is invalid"
		}
		virtual := uint64(disk.SizeGiB) << 30
		bytes, err := snapshotImageBytes(ctx, virtual)
		if err != nil {
			return nil, "the size of the snapshot volume cannot be measured: " + err.Error()
		}
		if compact {
			bytes = snapshotLayerBytes(virtual, bytes)
		}
		volumes := []uint64{bytes}
		if i == 0 && vm.Boot.Firmware == "uefi" {
			volumes = append(volumes, nvramVolumeBytes)
		}
		if i == 0 && vm.Boot.TPMEnabled() {
			volumes = append(volumes, tpmContainerBytes)
		}
		for _, volume := range volumes {
			if volume > math.MaxUint64-(extent-1) {
				return nil, "the snapshot capacity exceeds the shared volume group size limit"
			}
			rounded := (volume + extent - 1) / extent * extent
			if rounded > math.MaxUint64-need[vg] {
				return nil, "the snapshot capacity exceeds the shared volume group size limit"
			}
			need[vg] += rounded
		}
	}
	return need, ""
}

func sharedSnapshotRoomCanGrow(ctx context.Context, vm protocol.VMCreateSpec, byID map[string]protocol.StorageRegistration) bool {
	checked := map[string]bool{}
	for _, disk := range vm.Disks {
		if checked[disk.StorageID] {
			continue
		}
		storage := byID[disk.StorageID]
		vg, iscsi := sharedLVMVolumeGroup(storage), storage.Identity.ISCSI
		if vg == "" {
			continue
		}
		if iscsi == nil || RequireSharedLVMCompactionReady(ctx, SharedLVMManifestRepository{
			ID: storage.ID, Name: storage.Name, Generation: storage.Generation,
			VolumeGroup: vg, VolumeGroupUUID: iscsi.VolumeGroupUUID,
		}) != nil {
			return false
		}
		checked[disk.StorageID] = true
	}
	if len(checked) == 0 {
		return false
	}
	raw, err := managedSnapshotProbe(ctx, "dumpxml", vm.ID, "--inactive")
	var domain managedDomain
	if err != nil || xml.Unmarshal(raw, &domain) != nil || domain.UUID != vm.ID {
		return false
	}
	return growableSnapshotDomain(domain)
}

// snapshotRoomRefusal compares what each volume group must hold with its free bytes now; a volume
// group whose free space cannot be read is refused.
func snapshotRoomRefusal(ctx context.Context, need map[string]uint64) string {
	for _, vg := range slices.Sorted(maps.Keys(need)) {
		free, err := vgFreeBytes(ctx, vg)
		if err != nil {
			return "the free space of the shared volume group " + vg + " is not known"
		}
		if free < need[vg] {
			needed := (need[vg]-1)>>30 + 1
			return fmt.Sprintf("the shared volume group %s has %d GiB free, but the snapshot needs %d GiB", vg, free>>30, needed)
		}
	}
	return ""
}
