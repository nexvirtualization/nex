// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// PlacementUnobserved is a placement check that could not read this host's own state, such as its
// journal or libvirt: not a refusal, and asking again may succeed. Its message is the cause's.
type PlacementUnobserved struct{ Err error }

func (e PlacementUnobserved) Error() string { return e.Err.Error() }
func (e PlacementUnobserved) Unwrap() error { return e.Err }

// CheckVMPlacement performs the native, no-effect part of vm-create or vm-update
// admission.  The operations lock makes its journal snapshot and native observations
// coherent with Execute; Execute repeats these checks before it changes anything.
func (e *ManagedEngine) CheckVMPlacement(ctx context.Context, cmd protocol.Command) ([]protocol.StorageRegistration, error) {
	if (cmd.Kind != "vm-create" && cmd.Kind != "vm-update") || validateManaged(cmd) != nil {
		return nil, errors.New("VM placement requires a valid vm-create or vm-update command")
	}
	if !filepath.IsAbs(e.stateDir) || filepath.Clean(e.stateDir) == "/" {
		return nil, errors.New("managed state requires an absolute non-root directory")
	}
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return nil, PlacementUnobserved{err}
	}
	defer unlock(lock)
	ctx, releasePrivateAuthority := beginPrivateNetworkAuthorityScope(ctx)
	defer releasePrivateAuthority()
	js, err := e.journals()
	if err != nil {
		return nil, PlacementUnobserved{err}
	}
	for i, old := range js {
		if old.Command.OperationID != cmd.OperationID {
			continue
		}
		if old.Stage == "normalizing" && old.Result.Status == "pending" && validateNormalizedVMCommand(old.Command, cmd) == nil {
			js = append(js[:i], js[i+1:]...)
			break
		}
		if !sameManagedCommand(old.Command, cmd) {
			return nil, errors.New("operation ID already belongs to different input")
		}
		// Execute owns replay and reconciliation of a journaled operation.  Do not
		// turn its pending, failed, or uncertain result into a fresh admission
		// refusal: the caller must reach Execute so it reports the durable outcome.
		return placementRecordedStorage(js, *cmd.VM), nil
	}
	if cmd.Kind == "vm-create" {
		return e.checkVMCreatePlacement(ctx, js, *cmd.VM)
	}
	return e.checkVMUpdatePlacementCommand(ctx, js, cmd)
}

func placementRecordedStorage(js []managedJournal, v protocol.VMCreateSpec) []protocol.StorageRegistration {
	ids := []string{}
	for _, disk := range v.Disks {
		if !slices.Contains(ids, disk.StorageID) {
			ids = append(ids, disk.StorageID)
		}
	}
	for _, id := range []string{v.MediaID, v.DriversMediaID} {
		if storageID, ok := cachedMediaStorage(js, id); ok && !slices.Contains(ids, storageID) {
			ids = append(ids, storageID)
		}
	}
	out := make([]protocol.StorageRegistration, 0, len(ids))
	for _, id := range ids {
		if storage, err := managedStorage(js, id); err == nil {
			out = append(out, storage)
		}
	}
	return out
}

func sameManagedCommand(a, b protocol.Command) bool {
	got, _ := json.Marshal(a)
	want, _ := json.Marshal(b)
	return string(got) == string(want)
}

func (e *ManagedEngine) checkVMCreatePlacement(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec) ([]protocol.StorageRegistration, error) {
	targets, _, err := managedDiskPlan(js, v)
	if err != nil {
		return nil, err
	}
	storage, err := placementStorage(ctx, js, v, targets)
	if err != nil {
		return nil, err
	}
	if err = placementNetworks(ctx, js, v); err != nil {
		return nil, err
	}
	if err = placementMedia(ctx, js, v, false); err != nil {
		return nil, err
	}
	if err = e.managedCapacity(ctx, v, js); err != nil {
		return nil, err
	}
	if err = vmConflict(js, v); err != nil {
		return nil, err
	}
	if err = placementLibvirtConflict(ctx, v); err != nil {
		return nil, err
	}
	return storage, nil
}

func (e *ManagedEngine) checkVMUpdatePlacement(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec) ([]protocol.StorageRegistration, error) {
	return e.checkVMUpdatePlacementCommand(ctx, js, protocol.Command{Kind: "vm-update", VM: &v})
}

func (e *ManagedEngine) checkVMUpdatePlacementCommand(ctx context.Context, js []managedJournal, cmd protocol.Command) ([]protocol.StorageRegistration, error) {
	v := *cmd.VM
	cur, err := managedCurrent(js, v.ID)
	if err != nil {
		return nil, err
	}
	if v.Revision != cur.Command.VM.Revision+1 {
		return nil, fmt.Errorf("VM definition revision %d is not current; refresh the VM and edit again", v.Revision)
	}
	stops, err := validateDiskUpdate(*cur.Command.VM, v, cmd.DiskDetach)
	if err != nil {
		return nil, err
	}

	state, err := managedVirsh(ctx, "domstate", v.ID)
	if err != nil {
		return nil, errors.New("VM not found or its state cannot be established on this host")
	}
	observed := strings.TrimSpace(string(state))
	if observed == domainAsleep {
		return nil, errors.New("VM is asleep; use Start to wake it before editing it")
	}
	if observed != "running" && observed != "shut off" {
		return nil, errors.New("VM is " + observed + "; resolve that state before editing it")
	}
	running := observed == "running"
	if firmwareMigratesAnchor(*cur.Command.VM, v) && running {
		return nil, errors.New("stop the VM first to change firmware and TPM storage")
	}
	if (cmd.DiskDetach != nil || cmd.DiskAttach != nil) && running {
		return nil, errors.New("stop the VM before migrating, detaching or attaching a disk")
	}
	detachIdx := -1
	if cmd.DiskDetach != nil {
		if len(retainedSnapshotIDs(js, v.ID)) > 0 {
			return nil, diskSnapshotsRefusal(cmd.DiskDetach)
		}
		detachIdx = slices.IndexFunc(cur.Command.VM.Disks, func(d protocol.VMDisk) bool { return d.Name == cmd.DiskDetach.DiskName })
		if detachIdx < 0 {
			return nil, fmt.Errorf("disk %s not found on VM", cmd.DiskDetach.DiskName)
		}
		if err := validateDetachBootOrder(*cur.Command.VM, v, cmd.DiskDetach.DiskName); err != nil && cmd.DiskDetach.DestinationStorageID == "" {
			return nil, err
		}
		if chains, chainErr := managedDiskChains(cur); chainErr != nil {
			return nil, chainErr
		} else if len(chains[detachIdx]) > 1 {
			return nil, diskSnapshotsRefusal(cmd.DiskDetach)
		}
	}
	if _, err := validateNICUpdate(*cur.Command.VM, v, running); err != nil {
		return nil, err
	}
	if running && len(stops) != 0 {
		names := make([]string, len(stops))
		for i, stop := range stops {
			names[i] = string(stop)
		}
		return nil, errors.New("stop the VM first to change " + strings.Join(names, ", "))
	}
	if running {
		if err = placementLiveUpdate(ctx, v); err != nil {
			return nil, err
		}
	}
	if v.Name != cur.Command.VM.Name {
		names, err := managedVirsh(ctx, "list", "--all", "--name")
		if err != nil {
			return nil, err
		}
		for _, name := range strings.Split(string(names), "\n") {
			if name == v.Name {
				return nil, errors.New("VM name already exists")
			}
		}
	}
	if len(cur.Disks) != len(cur.Command.VM.Disks) || len(cur.Targets) != len(cur.Command.VM.Disks) {
		return nil, errors.New("Core's record of the VM's disks is incomplete; check the VM on its host before editing")
	}
	layout, err := managedUpdateLayoutWithDisk(ctx, js, cur, v, cmd.DiskDetach, cmd.DiskAttach)
	if err != nil {
		return nil, err
	}
	storage, err := placementStorage(ctx, js, v, layout.Targets_)
	if err != nil {
		return nil, err
	}
	if detachIdx >= 0 {
		detachStorageID := cur.Command.VM.Disks[detachIdx].StorageID
		s, access, readyErr := managedStorageByID(ctx, js, detachStorageID, 0)
		if readyErr != nil {
			return nil, readyErr
		}
		if s.ClusterID != v.ClusterID || s.HostID != v.HostID {
			return nil, errors.New("storage scope does not match the VM")
		}
		var destPath string
		if vg := sharedLVMVolumeGroup(s); vg != "" {
			destPath = DetachedLVMVolumePath(vg, cmd.DiskDetach.DetachedID)
		} else {
			destPath = DetachedDiskFilePath(access.Path, cmd.DiskDetach.DetachedID)
		}
		if exists, existsErr := managedDiskPathExists(ctx, destPath); existsErr != nil {
			return nil, existsErr
		} else if exists {
			return nil, errors.New("detached disk destination already exists")
		}
		if !slices.ContainsFunc(storage, func(r protocol.StorageRegistration) bool { return r.ID == s.ID }) {
			s.Access = observedStorageAccess(access, time.Now().UTC())
			storage = append(storage, s)
		}
	}
	if cmd.DiskAttach != nil {
		s, access, readyErr := managedStorageByID(ctx, js, cmd.DiskAttach.StorageID, 0)
		if readyErr != nil {
			return nil, readyErr
		}
		var claimedPath string
		if vg := sharedLVMVolumeGroup(s); vg != "" {
			claimedPath = DetachedLVMVolumePath(vg, cmd.DiskAttach.DetachedID)
		} else {
			claimedPath = DetachedDiskFilePath(access.Path, cmd.DiskAttach.DetachedID)
		}
		if journalClaimedDetachedPathsExcluding(js, cmd.OperationID)[filepath.Clean(claimedPath)] {
			return nil, errors.New("detached disk is claimed by an in-progress VM operation")
		}
	}
	if !MediaEjectOnly(*cur.Command.VM, v) {
		if err = placementNetworks(ctx, js, v); err != nil {
			return nil, err
		}
	}
	if err = placementMedia(ctx, js, v, true); err != nil {
		return nil, err
	}
	if !running {
		var timing []*GuestTiming
		if updateKeepsGuestTiming(*cur.Command.VM, v) {
			persistent, err := dumpManagedDomain(ctx, v.ID, false)
			if err != nil {
				return nil, err
			}
			timing = append(timing, guestTimingFromDomain(persistent))
		}
		if err = e.managedCapacity(ctx, v, js, timing...); err != nil {
			return nil, err
		}
	}
	return storage, nil
}

func placementStorage(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec, targets []managedTarget) ([]protocol.StorageRegistration, error) {
	required := map[string]uint64{}
	for _, target := range targets {
		required[target.ID] = target.Bytes
	}
	ids := make([]string, 0, len(v.Disks)+2)
	for _, disk := range v.Disks {
		if !slices.Contains(ids, disk.StorageID) {
			ids = append(ids, disk.StorageID)
		}
	}
	for _, id := range []string{v.MediaID, v.DriversMediaID} {
		if id == "" {
			continue
		}
		media, _, _, err := resolveMediaPath(ctx, js, id)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(ids, media.StorageID) {
			ids = append(ids, media.StorageID)
		}
	}
	out := make([]protocol.StorageRegistration, 0, len(ids))
	for _, id := range ids {
		s, access, err := managedStorageByID(ctx, js, id, required[id])
		if err != nil {
			return nil, err
		}
		if s.ClusterID != v.ClusterID || s.HostID != v.HostID {
			return nil, errors.New("storage scope does not match the VM")
		}
		s.Access = observedStorageAccess(access, time.Now().UTC())
		out = append(out, s)
	}
	return out, nil
}

func placementNetworks(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec) error {
	for _, nic := range v.NICs {
		n, err := managedNetwork(js, nic.NetworkID)
		if err != nil {
			return err
		}
		if n.ClusterID != v.ClusterID || n.HostID != v.HostID {
			return errors.New("network scope does not match the VM")
		}
		if err = verifyPrivateVMNetwork(ctx, n, v); err != nil {
			return err
		}
	}
	return nil
}

// CheckRestoreNetwork observes a registered network before a stopped restore attaches it.
// Private networks also need authority evidence and are checked by the caller.
func CheckRestoreNetwork(ctx context.Context, network protocol.NetworkRegistration) error {
	return verifyNetwork(ctx, network)
}

func placementMedia(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec, requireStorage bool) error {
	_, _, err := managedMediaPaths(ctx, js, v, requireStorage)
	return err
}

func managedMediaPaths(ctx context.Context, js []managedJournal, v protocol.VMCreateSpec, requireStorage bool) (string, string, error) {
	var paths [2]string
	for i, id := range []string{v.MediaID, v.DriversMediaID} {
		if id == "" {
			continue
		}
		m, path, root, err := resolveMediaPath(ctx, js, id)
		if err != nil {
			return "", "", err
		}
		if m.ClusterID != v.ClusterID || m.HostID != v.HostID {
			return "", "", errors.New("media scope does not match the VM")
		}
		if requireStorage || storageWasPrepared(js, m.StorageID) {
			if _, _, err = managedStorageByID(ctx, js, m.StorageID, 0); err != nil {
				return "", "", err
			}
		}
		if err = verifyISOFile(ctx, root, path); err != nil {
			return "", "", err
		}
		paths[i] = path
	}
	return paths[0], paths[1], nil
}

func placementLiveUpdate(ctx context.Context, v protocol.VMCreateSpec) error {
	persistent, err := dumpManagedDomain(ctx, v.ID, false)
	if err != nil {
		return err
	}
	live, err := dumpManagedDomain(ctx, v.ID, true)
	if err != nil {
		return err
	}
	held := map[string]bool{}
	for _, nic := range live.Devices.Interfaces {
		held[nic.MAC.Address] = true
	}
	for _, nic := range persistent.Devices.Interfaces {
		delete(held, nic.MAC.Address)
	}
	for i, nic := range v.NICs {
		if mac := protocol.NICMAC(v.ID, i, nic); held[mac] {
			return fmt.Errorf("network interface MAC %s is still attached to the running VM; wait for the guest to release it or stop the VM, then save again", mac)
		}
	}
	return nil
}

func placementLibvirtConflict(ctx context.Context, v protocol.VMCreateSpec) error {
	ids, err := managedVirsh(ctx, "list", "--all", "--uuid")
	if err != nil {
		return PlacementUnobserved{err}
	}
	names, err := managedVirsh(ctx, "list", "--all", "--name")
	if err != nil {
		return PlacementUnobserved{err}
	}
	for _, id := range strings.Fields(string(ids)) {
		if id == v.ID {
			return errors.New("a VM with this ID already exists")
		}
	}
	for _, name := range strings.Split(string(names), "\n") {
		if name == v.Name {
			return errors.New("VM name " + v.Name + " already exists on this host")
		}
	}
	return nativeMACConflict(ctx, strings.Fields(string(ids)), v)
}

// Check both views: a removed interface may remain live until the guest releases it.
func nativeMACConflict(ctx context.Context, ids []string, v protocol.VMCreateSpec) error {
	for _, id := range ids {
		for _, args := range [][]string{{"dumpxml", id}, {"dumpxml", id, "--inactive"}} {
			b, err := managedVirsh(ctx, args...)
			var domain managedDomain
			if err != nil || xml.Unmarshal(b, &domain) != nil || domain.UUID != id || domain.Name == "" {
				return PlacementUnobserved{errors.New("cannot read an existing VM definition to check MAC uniqueness")}
			}
			for _, nic := range domain.Devices.Interfaces {
				mac, parseErr := net.ParseMAC(nic.MAC.Address)
				if parseErr != nil || len(mac) != 6 {
					return errors.New("cannot read an existing VM network address to check MAC uniqueness")
				}
				if slices.Contains(vmMACs(v), strings.ToLower(nic.MAC.Address)) {
					return errors.New("MAC address " + nic.MAC.Address + " is already used by VM " + domain.Name + " on this host")
				}
			}
		}
	}
	return nil
}

// CheckNativeMACClaims checks every native domain for a bounded set of proposed addresses.
// vmID may identify the local owner whose existing devices are checked separately.
func CheckNativeMACClaims(ctx context.Context, vmID string, macs []string) error {
	if (vmID != "" && !uuidPattern.MatchString(vmID)) || len(macs) > 8 {
		return errors.New("invalid native MAC inventory request")
	}
	seen := map[string]bool{}
	var v protocol.VMCreateSpec
	for _, mac := range macs {
		hw, err := net.ParseMAC(mac)
		if err != nil || len(hw) != 6 || hw.String() != mac || hw[0]&1 != 0 || (hw[0]|hw[1]|hw[2]|hw[3]|hw[4]|hw[5]) == 0 || seen[mac] {
			return errors.New("invalid native MAC inventory request")
		}
		seen[mac] = true
		v.NICs = append(v.NICs, protocol.VMNIC{MAC: mac})
	}
	ids, err := managedVirsh(ctx, "list", "--all", "--uuid")
	if err != nil {
		return errors.New("cannot list existing VMs to check MAC uniqueness")
	}
	var others []string
	seenIDs := map[string]bool{}
	for _, id := range strings.Fields(string(ids)) {
		if !uuidPattern.MatchString(id) || seenIDs[id] {
			return errors.New("cannot read existing VM inventory to check MAC uniqueness")
		}
		seenIDs[id] = true
		if id != vmID {
			others = append(others, id)
		}
	}
	return nativeMACConflict(ctx, others, v)
}
