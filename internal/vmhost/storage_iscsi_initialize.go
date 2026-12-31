// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// iscsiInitializationIntent is the exact size and derived physical volume UUID
// Core recorded before writing a LUN.
type iscsiInitializationIntent struct {
	SizeBytes uint64
	UUID      string
}

// newISCSIInitializationIdentity generates the volume group name before Core writes the LUN.
func newISCSIInitializationIdentity(v *protocol.ISCSIStorageSource) (err error) {
	v.VolumeGroup, err = newSharedVolumeGroupName()
	return err
}

func initializationUUID(v *protocol.ISCSIStorageSource) string {
	return sharedLVMPhysicalVolumeUUID(v.VolumeGroup)
}

// WithInspection keeps the failure that left an initialization needing attention and reports
// the newest inspection result after it, so repeated inspection never erases the cause.
func WithInspection(failure string, inspection error) string {
	failure, _, _ = strings.Cut(failure, "; latest inspection: ")
	return failure + "; latest inspection: " + inspection.Error()
}

var initializeISCSIHolders = os.ReadDir
var initializeISCSIOpen = openInitializationDevice

type initializationBlock struct {
	MajorMinor  string                `json:"maj:min"`
	Path        string                `json:"path"`
	Type        string                `json:"type"`
	HCTL        string                `json:"hctl"`
	WWN         string                `json:"wwn"`
	Size        uint64                `json:"size"`
	RO          *bool                 `json:"ro"`
	UUID        string                `json:"uuid"`
	FSType      string                `json:"fstype"`
	PTType      string                `json:"pttype"`
	PTUUID      string                `json:"ptuuid"`
	PartUUID    string                `json:"partuuid"`
	SectorBytes uint32                `json:"log-sec"`
	Mountpoints []string              `json:"mountpoints"`
	Children    []initializationBlock `json:"children"`
	// paths are a multipath device's path disks, which only this device may hold.
	paths []initializationBlock
}

func openInitializationDevice(path, majorMinor string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice != 0 {
		f.Close()
		return nil, errors.New("initialization target is not a block device")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || fmt.Sprintf("%d:%d", unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev))) != majorMinor {
		f.Close()
		return nil, errors.New("initialization device number changed")
	}
	return f, nil
}

// initializationDeviceNumber is the maj:min of the block device path names now.
var initializationDeviceNumber = func(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeDevice == 0 || info.Mode()&os.ModeCharDevice != 0 {
		return "", errors.New("not a block device")
	}
	return fmt.Sprintf("%d:%d", unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev))), nil
}

// initializationPathBound refuses a write by /dev name once the name no longer resolves to the
// device Core validated and holds open: the kernel may have reused it for another disk.
func initializationPathBound(b initializationBlock) error {
	if number, err := initializationDeviceNumber(b.Path); err != nil || number != b.MajorMinor {
		return fmt.Errorf("%w: %s no longer names the validated LUN", ErrStorageRollbackUncertain, b.Path)
	}
	return nil
}

type iscsiInitializeKey struct{}

// iscsiInitialization is a journaled format intent. Started durably records that writing may
// begin; it runs immediately before the first write (wipefs).
type iscsiInitialization struct {
	SizeBytes uint64
	Started   func() error
}

// startInitialization opens the selected, logged-in LUN by its proven device number, refuses it
// while this host uses it, and then durably records that writing starts. The caller closes f.
func startInitialization(ctx context.Context, s protocol.StorageRegistration, i iscsiInitialization) (initializationBlock, *os.File, error) {
	intent := iscsiInitializationIntent{SizeBytes: i.SizeBytes}
	b, err := waitInitializationDevice(ctx, s, intent)
	if err != nil {
		return b, nil, err
	}
	f, err := initializeISCSIOpen(b.Path, b.MajorMinor)
	if err != nil {
		return b, nil, err
	}
	again, err := initializationDevice(ctx, s, intent)
	if err != nil || again.Path != b.Path || again.MajorMinor != b.MajorMinor {
		err = errors.New("iSCSI initialization identity changed")
	}
	if err == nil {
		err = initializationUnused(ctx, again)
	}
	if err == nil {
		err = i.Started()
	}
	if err != nil {
		f.Close()
		return b, nil, err
	}
	return again, f, nil
}

func proveInitializationAbsent(ctx context.Context, s protocol.StorageRegistration, i iscsiInitializationIntent, removeOwnedPV bool) error {
	b, err := waitInitializationDevice(ctx, s, i)
	if err != nil {
		return err
	}
	if err = initializationUnused(ctx, b); err != nil {
		return err
	}
	if b.FSType == "LVM2_member" && strings.EqualFold(b.UUID, i.UUID) {
		if !removeOwnedPV {
			return errors.New("a pre-write initialization cannot own the recorded physical volume")
		}
		if err = removeOrphanInitializationPV(ctx, b, i.UUID); err != nil {
			return err
		}
		if b, err = waitInitializationDevice(ctx, s, i); err != nil {
			return err
		}
	}
	if initializationIdentityPresent(b, i) {
		return errors.New("the LUN carries the recorded initialization identity")
	}
	return nil
}

// removeOrphanInitializationPV removes the physical volume an initialization wrote when its
// volume group was never created. A PV with Core's derived UUID and no volume group is Core's
// own partial write and holds no data; a PV in a volume group stays, and pvremove refuses it too.
func removeOrphanInitializationPV(ctx context.Context, b initializationBlock, uuid string) error {
	out, err := nativeRun(ctx, "pvs", "--noheadings", "--separator", "|", "-o", "pv_uuid,vg_name", b.Path)
	if err != nil {
		return fmt.Errorf("cannot read the recorded physical volume: %w", err)
	}
	pvUUID, vg, found := strings.Cut(strings.TrimSpace(string(out)), "|")
	if !found || !strings.EqualFold(strings.TrimSpace(pvUUID), uuid) {
		return errors.New("the LUN's physical volume report does not match the recorded physical volume")
	}
	if strings.TrimSpace(vg) != "" {
		return errors.New("the LUN carries the recorded volume group")
	}
	if err = initializationPathBound(b); err != nil {
		return err
	}
	if _, err = nativeRun(ctx, "pvremove", "--config", "global/use_lvmlockd=0", b.Path); err != nil {
		return fmt.Errorf("cannot remove the recorded physical volume: %w", err)
	}
	if _, err = nativeRun(ctx, "udevadm", "settle", "--timeout=10"); err != nil {
		return fmt.Errorf("disks did not finish refreshing after the old LVM physical volume was removed: %w", err)
	}
	return nil
}

// AbandonISCSIInitialization settles an interrupted initialization as failed once Core proves
// the LUN carries none of the recorded identities. Before Started, proof never removes a PV.
// The journal stays, so replaying that operation never writes the LUN again; a new request
// is required. The proof cleans up only initialization-owned sessions and nodes.
func (e *ManagedEngine) AbandonISCSIInitialization(ctx context.Context, operationID string) error {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return err
	}
	defer unlock(lock)
	js, err := e.journals()
	if err != nil {
		return err
	}
	for _, j := range js {
		if j.Command.OperationID != operationID || j.Command.Kind != "storage-register" || j.Command.StorageInitialization == nil {
			continue
		}
		if j.Stage == "abandoned" {
			return nil
		}
		// The engine lock excludes a live writer, including one that has not reached Started.
		if (j.Result.Status != "needs_attention" && j.Result.Status != "pending") || (j.Stage != "validating" && j.Stage != "initializing") || j.AppliedStorage == nil || j.AppliedStorage.Source.ISCSI == nil {
			break
		}
		s := *j.AppliedStorage
		sessionCtx, err := storageContextAt(ctx, filepath.Join(filepath.Dir(e.stateDir), credentialDirectory))
		if err != nil {
			return err
		}
		intent := iscsiInitializationIntent{SizeBytes: j.Command.StorageInitialization.ExpectedSizeBytes, UUID: initializationUUID(s.Source.ISCSI)}
		started := j.Stage == "initializing"
		if err = withISCSISession(sessionCtx, s, started, func() error { return proveInitializationAbsent(ctx, s, intent, started) }); err != nil {
			return fmt.Errorf("the LUN stays reserved because Core cannot prove it is free of this initialization: %w", err)
		}
		failure := j.Result.Error
		if j.Stage == "validating" {
			j.Result.Error = "initialization abandoned before LUN writes began; Core will not write it for this request. Earlier failure: " + failure
		} else {
			j.Result.Error = "initialization abandoned after Core proved the LUN carries no recorded volume group; Core will not write it again for this request. Earlier failure: " + failure
		}
		j.Stage, j.Result.Status, j.Result.ObservedAt = "abandoned", "failed", time.Now().UTC()
		return e.save(j)
	}
	return errors.New("only an initialization that needs attention can be abandoned")
}

func initializationIdentityPresent(b initializationBlock, i iscsiInitializationIntent) bool {
	recorded := []string{i.UUID}
	for _, found := range []string{b.UUID, b.PTUUID, b.PartUUID} {
		if found != "" && slices.ContainsFunc(recorded, func(id string) bool { return strings.EqualFold(id, found) }) {
			return true
		}
	}
	return slices.ContainsFunc(b.Children, func(child initializationBlock) bool { return initializationIdentityPresent(child, i) })
}

var errInitializationDevicePending = errors.New("selected iSCSI LUN identity is not available yet")

func waitInitializationDevice(ctx context.Context, s protocol.StorageRegistration, i iscsiInitializationIntent) (initializationBlock, error) {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return initializationBlock{}, err
		}
		b, err := initializationDevice(ctx, s, i)
		if !errors.Is(err, errInitializationDevicePending) || attempt == 11 {
			return b, err
		}
		select {
		case <-ctx.Done():
			return initializationBlock{}, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func initializationDevice(ctx context.Context, s protocol.StorageRegistration, i iscsiInitializationIntent) (initializationBlock, error) {
	v := s.Source.ISCSI
	raw, err := nativeRun(ctx, "iscsiadm", "-m", "session", "-P", "3")
	if err != nil {
		return initializationBlock{}, err
	}
	disks, err := iscsiAttachedDisks(raw, v.TargetIQN, v.LUN)
	if err != nil {
		return initializationBlock{}, err
	}
	var path, selectedHCTL string
	sessionPaths := map[string]string{} // disk path -> HCTL, of each selected session
	for _, p := range iscsiPaths(v) {
		portal, err := canonicalISCSIPortal(p.Portal)
		if err != nil {
			return initializationBlock{}, err
		}
		if err := strictISCSISession(raw, portal, v.TargetIQN); err != nil {
			if v.Multipath() {
				continue // a multipath LUN needs one usable path
			}
			return initializationBlock{}, err
		}
		matches := 0
		for _, disk := range disks {
			if disk.portal == portal && disk.state == "running" {
				matches++
				path, selectedHCTL = disk.path, disk.hctl
				sessionPaths[path] = selectedHCTL
			}
		}
		if matches != 1 && !(v.Multipath() && matches == 0) {
			return initializationBlock{}, errors.New("iSCSI session does not identify exactly one selected LUN")
		}
	}
	if len(sessionPaths) == 0 {
		return initializationBlock{}, errors.New("iSCSI session does not identify exactly one selected LUN")
	}
	raw, err = nativeRun(ctx, "lsblk", "--json", "--tree", "--bytes", "--output", "PATH,MAJ:MIN,TYPE,HCTL,WWN,SIZE,RO,UUID,FSTYPE,PTTYPE,PTUUID,PARTUUID,LOG-SEC,MOUNTPOINTS")
	if err != nil {
		return initializationBlock{}, err
	}
	var list struct {
		Devices []initializationBlock `json:"blockdevices"`
	}
	if json.Unmarshal(raw, &list) != nil || list.Devices == nil {
		return initializationBlock{}, errors.New("invalid initialization device inspection")
	}
	if v.Multipath() {
		return initializationMultipathDevice(list.Devices, v, sessionPaths, i)
	}
	var found initializationBlock
	count := 0
	var selected initializationBlock
	selectedCount := 0
	var walk func([]initializationBlock)
	walk = func(blocks []initializationBlock) {
		for _, b := range blocks {
			if b.Path == path {
				selected, selectedCount = b, selectedCount+1
			}
			if b.Type == "disk" && canonicalWWID(b.WWN) == canonicalWWID(v.WWID) {
				count++
				found = b
			}
			walk(b.Children)
		}
	}
	walk(list.Devices)
	// Login can precede udev's WWID even after its current queue has settled.
	if count == 0 && (selectedCount == 0 || selectedCount == 1 && selected.Type == "disk" && selected.WWN == "" && selected.MajorMinor != "" && selected.Mountpoints != nil && selected.HCTL == selectedHCTL && selected.Size == i.SizeBytes && selected.RO != nil && !*selected.RO) {
		return initializationBlock{}, errInitializationDevicePending
	}
	if count != 1 || found.Path != path || found.Type != "disk" || found.HCTL != selectedHCTL || found.Size != i.SizeBytes || found.MajorMinor == "" || found.RO == nil || *found.RO || found.Mountpoints == nil {
		return initializationBlock{}, errors.New("iSCSI device identity, capacity or path is ambiguous or changed")
	}
	return found, nil
}

// initializationMultipathDevice is the one multipath device that every disk of the LUN sits
// under, the selected sessions' disks among them.
func initializationMultipathDevice(devices []initializationBlock, v *protocol.ISCSIStorageSource, sessionPaths map[string]string, i iscsiInitializationIntent) (initializationBlock, error) {
	var disks []initializationBlock
	var walk func([]initializationBlock)
	walk = func(blocks []initializationBlock) {
		for _, b := range blocks {
			if b.Type == "disk" && canonicalWWID(b.WWN) == canonicalWWID(v.WWID) {
				disks = append(disks, b)
			}
			walk(b.Children)
		}
	}
	walk(devices)
	var m initializationBlock
	selected := 0
	for n, disk := range disks {
		// A path whose session is recovering is still the LUN's; the map decides whether it is used.
		if hctl, ok := sessionPaths[disk.Path]; ok {
			selected++
			if disk.HCTL != hctl {
				return initializationBlock{}, errors.New("iSCSI device identity, capacity or path is ambiguous or changed")
			}
		}
		if disk.Size != i.SizeBytes {
			return initializationBlock{}, errors.New("iSCSI device identity, capacity or path is ambiguous or changed")
		}
		if len(disk.Children) == 0 {
			return initializationBlock{}, errInitializationDevicePending
		}
		if len(disk.Children) != 1 || disk.Children[0].Type != "mpath" || n > 0 && (disk.Children[0].Path != m.Path || disk.Children[0].MajorMinor != m.MajorMinor) {
			return initializationBlock{}, errors.New("every path to the iSCSI LUN must sit under one multipath device")
		}
		m = disk.Children[0]
	}
	// Login can precede udev's WWID and multipathd's map even after its current queue has settled.
	if selected < len(sessionPaths) {
		return initializationBlock{}, errInitializationDevicePending
	}
	if m.Path == "" || m.MajorMinor == "" || m.Size != i.SizeBytes || m.RO == nil || *m.RO || m.Mountpoints == nil {
		return initializationBlock{}, errors.New("iSCSI multipath device identity, capacity or path is ambiguous or changed")
	}
	m.paths = disks
	return m, nil
}

// initializationUnused refuses a LUN that this host is using: the device or any partition is
// mounted or swap, or held by multipath, device-mapper, md or LVM. A multipath device's path
// disks may be held by that device alone. Existing contents are not a refusal; the operator's
// typed confirmation accepted that they are erased.
func initializationUnused(ctx context.Context, b initializationBlock) error {
	if b.Mountpoints == nil {
		return errors.New("initialization target mount state is unknown")
	}
	for _, mount := range b.Mountpoints {
		if mount != "" {
			return errors.New("initialization target is mounted or in use as swap")
		}
	}
	holders := filepath.Join("/sys/class/block", filepath.Base(b.Path), "holders")
	if b.Type == "mpath" {
		holders = filepath.Join("/sys/dev/block", b.MajorMinor, "holders")
	}
	entries, err := initializeISCSIHolders(holders)
	if err != nil || len(entries) != 0 {
		return errors.New("initialization target holders are present or unknown")
	}
	for _, child := range b.Children {
		if err := initializationUnused(ctx, child); err != nil {
			return err
		}
	}
	// device-mapper names its kernel device dm-<minor>.
	_, minor, _ := strings.Cut(b.MajorMinor, ":")
	for _, path := range b.paths {
		for _, mount := range path.Mountpoints {
			if mount != "" {
				return errors.New("a path of the initialization target is mounted or in use as swap")
			}
		}
		entries, err := initializeISCSIHolders(filepath.Join("/sys/class/block", filepath.Base(path.Path), "holders"))
		if path.Mountpoints == nil || err != nil || len(entries) != 1 || entries[0].Name() != "dm-"+minor {
			return errors.New("a path of the initialization target is held by something other than its multipath device")
		}
	}
	return ctx.Err()
}

func initializationDescriptor(f *os.File) string {
	return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd())
}
