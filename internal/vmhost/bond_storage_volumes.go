// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// InspectBondStorageLVMPath checks the registered LUN and VG before lockspace
// rejoin; ordinary storage inspection requires the lockspace already started.
func InspectBondStorageLVMPath(ctx context.Context, storage protocol.StorageRegistration) error {
	if !protocol.IsSharedLVM(storage) || storage.Identity.ISCSI == nil {
		return errors.New("shared LVM registration identity is unavailable")
	}
	source, identity := storage.Source.ISCSI, storage.Identity.ISCSI
	var portals []string
	for _, path := range source.Portals() {
		portal, err := canonicalISCSIPortal(path)
		if err != nil {
			return err
		}
		portals = append(portals, portal)
	}
	sessions, err := nativeRun(ctx, "iscsiadm", "-m", "session", "-P", "1")
	// A multipath LUN is reachable through any one path.
	if err != nil || !slices.ContainsFunc(portals, func(portal string) bool { return strictISCSISession(sessions, portal, source.TargetIQN) == nil }) {
		return errors.New("shared LVM iSCSI session is unavailable")
	}
	devices, err := nativeRun(ctx, "lsblk", "--json", "--tree", "--output", "PATH,TYPE,UUID,WWN,FSTYPE,HCTL")
	if err != nil {
		return errors.New("shared LVM LUN observation is unavailable")
	}
	pv, err := sharedLVMPhysicalVolume(devices, source, source.LUN)
	if err != nil {
		return err
	}
	out, err := nativeRun(ctx, "vgs", "--noheadings", "--nosuffix", "--units", "b", "--separator", "|", "-o", "vg_uuid,vg_lock_type,vg_size,vg_free,pv_name", source.VolumeGroup)
	if err != nil {
		return errors.New("shared LVM volume group observation is unavailable")
	}
	fields := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(fields) != 5 || strings.TrimSpace(fields[0]) != identity.VolumeGroupUUID || strings.TrimSpace(fields[1]) != "sanlock" || !sameBlockDevice(strings.TrimSpace(fields[4]), pv.Path) || source.TargetIQN != identity.TargetIQN || source.LUN != identity.LUN || canonicalWWID(pv.WWID) != canonicalWWID(identity.WWID) {
		return errors.New("shared LVM LUN or volume group identity changed")
	}
	return nil
}

type bondObservedVolume struct {
	name, uuid, mode, tags string
	open                   bool
}

func bondStorageVolumes(ctx context.Context, vg string) ([]bondObservedVolume, error) {
	if !sharedVolumeGroupName.MatchString(vg) {
		return nil, errors.New("invalid shared volume group")
	}
	out, err := nativeRun(ctx, "lvs", "--noheadings", "--binary", "--separator", "|", "-o", "lv_name,lv_uuid,lv_active_locally,lv_tags,lv_device_open", vg)
	if err != nil {
		return nil, errors.New("logical volume observation is unavailable")
	}
	modes, err := bondStorageLockModes(ctx, vg)
	if err != nil {
		return nil, err
	}
	var volumes []bondObservedVolume
	seen := map[string]bool{}
	seenUUID := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) != 5 {
			return nil, errors.New("logical volume observation is ambiguous")
		}
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		name, uuid, active := fields[0], fields[1], fields[2]
		key := strings.ReplaceAll(uuid, "-", "")
		if name == "" || uuid == "" || key == "" || len(strings.Fields(uuid)) != 1 || len(uuid) > 128 || seen[name] || seenUUID[key] || active != "0" && active != "1" || fields[4] != "0" && fields[4] != "1" {
			return nil, errors.New("logical volume identity or activation is ambiguous")
		}
		seen[name] = true
		seenUUID[key] = true
		mode := ""
		if active == "1" {
			mode = modes[key]
			if mode == "" {
				return nil, errors.New("active logical volume lock mode is unavailable")
			}
		}
		volumes = append(volumes, bondObservedVolume{name: name, uuid: uuid, mode: mode, tags: fields[3], open: fields[4] == "1"})
	}
	return volumes, nil
}

// lv_active_exclusively does not reliably report lvmlockd's shared lock mode.
// Read the exact local lockspace resource instead.
func bondStorageLockModes(ctx context.Context, vg string) (map[string]string, error) {
	lvmlockctlDump.Lock()
	out, err := nativeRun(ctx, "lvmlockctl", "--info", "--dump")
	lvmlockctlDump.Unlock()
	if err != nil {
		return nil, errors.New("logical volume lock observation is unavailable")
	}
	modes := map[string]string{}
	inVG, found := false, false
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		values := map[string]string{}
		for _, field := range fields {
			key, value, ok := strings.Cut(field, "=")
			if ok {
				if _, exists := values[key]; exists {
					return nil, errors.New("logical volume lock observation is ambiguous")
				}
				values[key] = value
			}
		}
		if values["info"] == "ls" {
			inVG = values["vg_name"] == vg
			if inVG {
				if found || values["lm_type"] != "sanlock" || values["create_done"] != "1" || values["create_fail"] != "0" {
					return nil, errors.New("logical volume lockspace is ambiguous")
				}
				found = true
			}
			continue
		}
		if !inVG {
			continue
		}
		if values["info"] == "r_action" {
			return nil, errors.New("logical volume lock operation is in progress")
		}
		if values["info"] != "r" || values["type"] != "lv" {
			continue
		}
		uuid := strings.ReplaceAll(values["name"], "-", "")
		if uuid == "" || modes[uuid] != "" {
			return nil, errors.New("logical volume lock identity is ambiguous")
		}
		switch values["mode"] {
		case "ex":
			modes[uuid] = "ey"
		case "sh":
			modes[uuid] = "sy"
		case "un":
			modes[uuid] = "inactive"
		default:
			return nil, errors.New("logical volume lock mode is ambiguous")
		}
	}
	if !found {
		return nil, errors.New("logical volume lockspace is unavailable")
	}
	for key, value := range modes {
		if value == "inactive" {
			delete(modes, key)
		}
	}
	return modes, nil
}

// SnapshotBondStorageVolumes accepts only exact journal-proven volume paths. The
// caller must first fence consumers and verify their VMs are stopped.
func SnapshotBondStorageVolumes(ctx context.Context, vg string, knownPaths map[string]bool) ([]BondStorageVolume, error) {
	observed, err := bondStorageVolumes(ctx, vg)
	if err != nil {
		return nil, err
	}
	var snapshot []BondStorageVolume
	for _, volume := range observed {
		if volume.mode == "" {
			continue
		}
		if !lvmVolumeNamePattern.MatchString(volume.name) || volume.tags != "" || volume.open || !knownPaths[lvmVolumePath(vg, volume.name)] {
			return nil, errors.New("active logical volume is not proven to belong to a stopped Nex VM")
		}
		snapshot = append(snapshot, BondStorageVolume{Name: volume.name, UUID: volume.uuid, Mode: volume.mode})
	}
	slices.SortFunc(snapshot, func(a, b BondStorageVolume) int { return strings.Compare(a.Name, b.Name) })
	return snapshot, nil
}

func changeBondStorageVolumes(ctx context.Context, vg BondStorageVolumeGroup, restore bool) error {
	observed, err := bondStorageVolumes(ctx, vg.Name)
	if err != nil {
		return err
	}
	for _, current := range observed {
		if current.mode != "" && !slices.ContainsFunc(vg.Volumes, func(v BondStorageVolume) bool { return v.Name == current.name && v.UUID == current.uuid }) {
			return errors.New("unrecorded active logical volume appeared")
		}
	}
	for _, volume := range vg.Volumes {
		observed, err := bondStorageVolumes(ctx, vg.Name)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(observed, func(v bondObservedVolume) bool { return v.name == volume.Name })
		if index < 0 || observed[index].uuid != volume.UUID || observed[index].tags != "" || (!restore && observed[index].open) {
			return errors.New("saved logical volume identity changed")
		}
		current := observed[index].mode
		want := ""
		if restore {
			want = volume.Mode
		}
		if current == want {
			continue
		}
		if current != "" && (!restore && current != volume.Mode || restore) {
			return errors.New("saved logical volume activation changed")
		}
		arg := "n"
		if restore {
			arg = volume.Mode
		}
		if _, err := nativeRun(ctx, "lvchange", "--activate", arg, vg.Name+"/"+volume.Name); err != nil {
			return errors.New("logical volume activation outcome is uncertain")
		}
		observed, err = bondStorageVolumes(ctx, vg.Name)
		index = slices.IndexFunc(observed, func(v bondObservedVolume) bool { return v.name == volume.Name })
		if err != nil || index < 0 || observed[index].uuid != volume.UUID || observed[index].tags != "" || observed[index].mode != want {
			return errors.New("logical volume activation is not confirmed")
		}
	}
	return nil
}
