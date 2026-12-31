// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// Shared LVM on iSCSI: the LUN is one LVM physical volume holding one volume group with lock
// type sanlock, used by every cluster member. lvmlockd takes the volume group and logical volume
// locks through the sanlock daemon the lease runtime already runs; Core tells LVM this host's
// cluster sanlock host ID. Logical volumes themselves belong to the VM disk code.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var sharedVolumeGroupName = regexp.MustCompile(`^nex_[0-9a-f]{32}$`)

// lvmLocalConfHeader marks lvmlocal.conf as Core's. LVM reads it over lvm.conf, so its settings
// reach every LVM command, including the ones that start lvmlockd lockspaces.
const lvmLocalConfHeader = "# Written by Nex Core for shared LVM on iSCSI; local changes are replaced.\n"

func lvmLocalConfPath() string { return filepath.Join(sanlockRuntimeRoot, "etc/lvm/lvmlocal.conf") }

func lvmLocalConf(hostID uint64) string {
	return lvmLocalConfHeader + "global {\n\tuse_lvmlockd = 1\n}\nlocal {\n\thost_id = " + strconv.FormatUint(hostID, 10) + "\n}\n"
}

func newSharedVolumeGroupName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "nex_" + hex.EncodeToString(b), nil
}

func sharedLVMPath(v *protocol.ISCSIStorageSource) string { return "/dev/" + v.VolumeGroup }

// sharedLVMPhysicalVolumeUUID is the physical volume UUID Core writes for a volume group. It
// follows from the journaled name, so an inspection can tell this initialization's LUN apart
// from one that still carries older LVM metadata.
func sharedLVMPhysicalVolumeUUID(vg string) string {
	id := strings.TrimPrefix(vg, "nex_")
	return id[0:6] + "-" + id[6:10] + "-" + id[10:14] + "-" + id[14:18] + "-" + id[18:22] + "-" + id[22:26] + "-" + id[26:32]
}

type sanlockHostIDKey struct{}

// WithSanlockHostID carries this host's cluster sanlock host ID into storage preparation, which
// configures lvmlockd with it before it touches a shared volume group.
func WithSanlockHostID(ctx context.Context, id uint64) context.Context {
	return context.WithValue(ctx, sanlockHostIDKey{}, id)
}

var sharedLVMTool = exec.LookPath

// SharedLVMAvailable is whether this host has the nex-cluster layer and its LVM lock tools.
func SharedLVMAvailable() bool {
	if !ClusterLayerMerged() {
		return false
	}
	for _, tool := range []string{"vgcreate", "lvmlockd", "lvmlockctl"} {
		if _, err := sharedLVMTool(tool); err != nil {
			return false
		}
	}
	return true
}

// EnsureSharedLVMRuntime points LVM at lvmlockd with this host's cluster sanlock host ID and starts
// lvmlockd on the sanlock runtime. LVM hands lvmlockd the host ID when a lockspace starts, so
// a changed ID needs no lvmlockd restart.
func EnsureSharedLVMRuntime(ctx context.Context, hostID uint64) error {
	if hostID == 0 || hostID > protocol.ClusterSanlockMaxHostID {
		return errors.New("shared LVM needs this host's cluster sanlock host ID")
	}
	if err := EnsureSanlockRuntime(ctx); err != nil {
		return err
	}
	sanlockRuntimeMu.Lock()
	defer sanlockRuntimeMu.Unlock()
	path, want := lvmLocalConfPath(), lvmLocalConf(hostID)
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if string(current) != want {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err := AtomicWrite(path, []byte(want), 0644); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	if err := enableUnitsNow(ctx, "lvmlockd.service"); err != nil {
		return fmt.Errorf("enable lvmlockd: %w", err)
	}
	return nil
}

// sharedLVMRuntime configures lvmlockd when the caller supplied the cluster host ID. Without one
// (a journal replay after a restart), the runtime must already be configured from cluster state.
func sharedLVMRuntime(ctx context.Context) error {
	if id, ok := ctx.Value(sanlockHostIDKey{}).(uint64); ok {
		return EnsureSharedLVMRuntime(ctx, id)
	}
	current, err := os.ReadFile(lvmLocalConfPath())
	if err != nil || !strings.HasPrefix(string(current), lvmLocalConfHeader) {
		return errors.New("shared LVM needs this host's cluster sanlock host ID; Core configures lvmlockd once the host is a ready cluster member")
	}
	return nil
}

// iscsiImportKey carries the LUN size the operator confirmed for an import of the volume group
// already on the LUN.
type iscsiImportKey struct{}

// prepareSharedLVM runs once the LUN's session is up. On the confirmed initialization it creates
// the volume group; every host then starts the volume group's lockspace and reports it.
func prepareSharedLVM(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
	v := s.Source.ISCSI
	if err := sharedLVMRuntime(ctx); err != nil {
		return storageAccess{}, err
	}
	if initialization, ok := ctx.Value(iscsiInitializeKey{}).(iscsiInitialization); ok {
		if err := initializeSharedLVM(ctx, s, initialization); err != nil {
			return storageAccess{}, err
		}
	}
	// An import holds the LUN to the size and WWID the operator confirmed before joining its
	// lockspace; the read-only device check is the one initialization uses.
	if size, ok := ctx.Value(iscsiImportKey{}).(uint64); ok {
		if _, err := waitInitializationDevice(ctx, s, iscsiInitializationIntent{SizeBytes: size}); err != nil {
			return storageAccess{}, err
		}
	}
	if _, err := waitSharedLVMPhysicalVolume(ctx, v); err != nil {
		return storageAccess{}, err
	}
	if err := StartSharedLVMLockspace(ctx, v.VolumeGroup); err != nil {
		return storageAccess{}, err
	}
	if err := waitSharedLVMLockspace(ctx, v.VolumeGroup); err != nil {
		return storageAccess{}, fmt.Errorf("%w: observe lockspace start: %v", ErrStorageRollbackUncertain, err)
	}
	access, err := observeSharedLVM(ctx, v)
	if err != nil {
		return storageAccess{}, fmt.Errorf("%w: observe started lockspace: %v", ErrStorageRollbackUncertain, err)
	}
	return access, nil
}

// sharedLVMLockspaceStartWait bounds how long a preparation waits for lvmlockd to finish
// joining: sanlock first waits out this host ID's previous lease after an unclean shutdown.
var sharedLVMLockspaceStartWait, sharedLVMLockspacePoll = 3 * time.Minute, 2 * time.Second

// SharedLVMJoinTimeout bounds a member's preparation of a shared volume group: the login, then
// `vgchange --lockstart`, which waits for sanlock to join the lockspace ("a few seconds to 3 min").
const SharedLVMJoinTimeout = 4 * time.Minute

// waitSharedLVMLockspace returns once the volume group's lockspace is no longer starting here.
// observeSharedLVM then reports whether it started.
func waitSharedLVMLockspace(ctx context.Context, vg string) error {
	ctx, cancel := context.WithTimeout(ctx, sharedLVMLockspaceStartWait)
	defer cancel()
	for {
		lockspace, err := sharedLVMLockspace(ctx, vg)
		if err != nil || !lockspace.Found || lockspace.Started || lockspace.Failed {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the lockspace of volume group %s is still starting: %w", vg, ctx.Err())
		case <-time.After(sharedLVMLockspacePoll):
		}
	}
}

// initializeSharedLVM erases the selected, logged-in LUN and creates the registration's volume
// group on it. Errors before Started wrote nothing.
func initializeSharedLVM(ctx context.Context, s protocol.StorageRegistration, i iscsiInitialization) error {
	// Creation, activation and owned-PV cleanup must all be available before the first write.
	for _, tool := range []string{"wipefs", "pvcreate", "vgcreate", "vgchange", "vgs", "lvmlockctl", "pvs", "pvremove", "udevadm"} {
		if _, err := sharedLVMTool(tool); err != nil {
			return fmt.Errorf("shared LVM initialization requires %s: %w", tool, err)
		}
	}
	vg := s.Source.ISCSI.VolumeGroup
	b, f, err := startInitialization(ctx, s, i)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = nativeRun(ctx, "wipefs", "--all", initializationDescriptor(f)); err != nil {
		return fmt.Errorf("%w: signature wipe outcome requires inspection: %v", ErrStorageRollbackUncertain, err)
	}
	// pvcreate takes LVM's global lock, which lives in a sanlock volume group and so does not
	// exist before the first one. This LUN was just proved unused, so the PV is written without it.
	// LVM takes a /dev name, not the held descriptor, so each write first proves the name.
	if err = initializationPathBound(b); err != nil {
		return err
	}
	if _, err = nativeRun(ctx, "pvcreate", "--config", "global/use_lvmlockd=0", "--uuid", sharedLVMPhysicalVolumeUUID(vg), "--norestorefile", b.Path); err != nil {
		return fmt.Errorf("%w: physical volume initialization outcome requires inspection: %v", ErrStorageRollbackUncertain, err)
	}
	if err = initializationPathBound(b); err != nil {
		return err
	}
	if _, err = nativeRun(ctx, "vgcreate", "--shared", "--locktype", "sanlock", vg, b.Path); err != nil {
		return fmt.Errorf("%w: volume group creation outcome requires inspection: %v", ErrStorageRollbackUncertain, err)
	}
	return nil
}

// sharedLVMPhysicalVolume finds the registration's LUN carrying the physical volume Core wrote. A
// multipath LUN's physical volume is its multipath device.
func sharedLVMPhysicalVolume(raw []byte, v *protocol.ISCSIStorageSource, lun uint64) (iscsiPhysicalVolumeInfo, error) {
	if v.Multipath() {
		m, disks, err := iscsiMultipathMap(raw, v)
		if err != nil {
			return iscsiPhysicalVolumeInfo{}, err
		}
		if m.FSType != "LVM2_member" || m.UUID != sharedLVMPhysicalVolumeUUID(v.VolumeGroup) {
			return iscsiPhysicalVolumeInfo{}, errors.New("the iSCSI multipath device does not carry this repository's shared LVM physical volume")
		}
		return iscsiPhysicalVolumeInfo{Path: m.Path, WWID: disks[0].WWN}, nil
	}
	var list iscsiBlockList
	if err := json.Unmarshal(raw, &list); err != nil {
		return iscsiPhysicalVolumeInfo{}, errors.New("invalid lsblk output")
	}
	var found []iscsiPhysicalVolumeInfo
	for _, b := range list.BlockDevices {
		if b.Type == "disk" && b.Path != "" && canonicalWWID(b.WWN) == canonicalWWID(v.WWID) && iscsiHCTLMatches(b.HCTL, lun) &&
			b.FSType == "LVM2_member" && b.UUID == sharedLVMPhysicalVolumeUUID(v.VolumeGroup) {
			found = append(found, iscsiPhysicalVolumeInfo{Path: b.Path, WWID: b.WWN})
		}
	}
	if len(found) != 1 {
		return iscsiPhysicalVolumeInfo{}, errors.New("the iSCSI LUN does not carry exactly one shared LVM physical volume of this repository")
	}
	return found[0], nil
}

// sameBlockDevice reports whether two names reach one device node. LVM can name a multipath
// device /dev/dm-N where lsblk names it /dev/mapper/<wwid>.
func sameBlockDevice(a, b string) bool {
	if a == b {
		return true
	}
	x, errA := os.Stat(a)
	y, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(x, y)
}

// observeSharedLVM is the access probe: the target is logged in, its LUN carries the volume
// group's physical volume, the volume group is visible with lock type sanlock, and this host
// has started its lockspace. Capacity is the volume group's free extents.
func observeSharedLVM(ctx context.Context, v *protocol.ISCSIStorageSource) (storageAccess, error) {
	active, err := iscsiSessionActive(ctx, v)
	if err != nil {
		return storageAccess{}, err
	}
	if !active {
		return storageAccess{}, errors.New("iSCSI target is not logged in")
	}
	out, err := nativeRun(ctx, "lsblk", "--json", "--tree", "--output", "PATH,TYPE,UUID,WWN,FSTYPE,HCTL")
	if err != nil {
		return storageAccess{}, err
	}
	pv, err := sharedLVMPhysicalVolume(out, v, v.LUN)
	if err != nil {
		return storageAccess{}, err
	}
	// Probes repeat every few seconds. A locked vgs costs a sanlock paxos ballot, ~24 MiB of
	// reads from the shared LUN on a 4K-sector target, and the report needs no lock.
	out, err = nativeRun(ctx, "vgs", "--nolocking", "--noheadings", "--nosuffix", "--units", "b", "--separator", "|", "-o", "vg_uuid,vg_lock_type,vg_size,vg_free,pv_name", v.VolumeGroup)
	if err != nil {
		return storageAccess{}, fmt.Errorf("volume group %s is not visible: %w", v.VolumeGroup, err)
	}
	fields := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(fields) != 5 {
		return storageAccess{}, errors.New("volume group " + v.VolumeGroup + " must sit on exactly one physical volume")
	}
	uuid, lockType, pvName := strings.TrimSpace(fields[0]), strings.TrimSpace(fields[1]), strings.TrimSpace(fields[4])
	size, sizeErr := strconv.ParseUint(strings.TrimSpace(fields[2]), 10, 64)
	free, freeErr := strconv.ParseUint(strings.TrimSpace(fields[3]), 10, 64)
	if uuid == "" || sizeErr != nil || freeErr != nil || free > size {
		return storageAccess{}, errors.New("invalid volume group report")
	}
	if lockType != "sanlock" {
		return storageAccess{}, errors.New("volume group " + v.VolumeGroup + " is not a sanlock shared volume group")
	}
	if !sameBlockDevice(pvName, pv.Path) {
		return storageAccess{}, errors.New("volume group " + v.VolumeGroup + " is not on the registered LUN")
	}
	lockspace, err := sharedLVMLockspace(ctx, v.VolumeGroup)
	if err != nil {
		return storageAccess{}, err
	}
	if !lockspace.Found {
		return storageAccess{}, errors.New("the lockspace of volume group " + v.VolumeGroup + " is not started on this host")
	}
	if lockspace.Failed {
		return storageAccess{}, errors.New("the lockspace of volume group " + v.VolumeGroup + " failed to start on this host")
	}
	if !lockspace.Started {
		return storageAccess{}, errors.New("the lockspace of volume group " + v.VolumeGroup + " is still starting")
	}
	if strings.ReplaceAll(lockspace.UUID, "-", "") != strings.ReplaceAll(uuid, "-", "") {
		return storageAccess{}, errors.New("the started lockspace belongs to another volume group named " + v.VolumeGroup)
	}
	return storageAccess{
		Path:      sharedLVMPath(v),
		Identity:  "iscsi-lvm:" + v.TargetIQN + ":" + strconv.FormatUint(v.LUN, 10) + ":" + pv.WWID + ":" + uuid,
		Observed:  protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: v.TargetIQN, LUN: v.LUN, WWID: pv.WWID, VolumeGroupUUID: uuid}},
		Total:     size,
		Available: free,
		Health:    "healthy",
	}, nil
}

// inspectSharedLVM is observeSharedLVM held to the recorded identity; it never logs in or starts
// a lockspace, so a guest start cannot repair access on its own.
func inspectSharedLVM(ctx context.Context, s protocol.StorageRegistration) (storageAccess, error) {
	recorded := s.Identity.ISCSI
	if recorded == nil || recorded.VolumeGroupUUID == "" {
		return storageAccess{}, errors.New("shared LVM storage has no recorded volume group identity")
	}
	a, err := observeSharedLVM(ctx, s.Source.ISCSI)
	if err != nil {
		return storageAccess{}, err
	}
	if got := a.Observed.ISCSI; got.VolumeGroupUUID != recorded.VolumeGroupUUID || canonicalWWID(got.WWID) != canonicalWWID(recorded.WWID) {
		return storageAccess{}, errors.New("shared LVM volume group does not match its recorded identity")
	}
	return a, nil
}

type sharedLVMLockspaceState struct {
	Found, Started, Failed bool
	UUID                   string
}

// lvmlockctlDump serializes lvmlockctl --dump: it receives lvmlockd's answer on one fixed socket
// name, so a second dump at the same time fails to bind it (exit 158, -EADDRINUSE).
var lvmlockctlDump sync.Mutex

// sharedLVMLockspace reads lvmlockd's own record of the volume group's lockspace. The raw dump
// says whether the start completed; the formatted --info output does not.
func sharedLVMLockspace(ctx context.Context, vg string) (sharedLVMLockspaceState, error) {
	lvmlockctlDump.Lock()
	out, err := nativeRun(ctx, "lvmlockctl", "--info", "--dump")
	lvmlockctlDump.Unlock()
	if err != nil {
		return sharedLVMLockspaceState{}, fmt.Errorf("lvmlockd is not answering: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "info=ls ") {
			continue
		}
		values := map[string]string{}
		for _, field := range strings.Fields(line) {
			if key, value, ok := strings.Cut(field, "="); ok {
				values[key] = value
			}
		}
		if values["vg_name"] != vg {
			continue
		}
		failed := values["create_fail"] == "1"
		started := values["lm_type"] == "sanlock" && values["create_done"] == "1" && !failed
		return sharedLVMLockspaceState{Found: true, Started: started, Failed: failed, UUID: values["vg_uuid"]}, nil
	}
	return sharedLVMLockspaceState{}, nil
}

// StartSharedLVMLockspace joins this host to the volume group's lockspace unless it has or is
// already joining. A start can take minutes after an unclean shutdown; lvmlockd finishes it even
// if ctx ends first, and a failed start is retried.
func StartSharedLVMLockspace(ctx context.Context, vg string) error {
	if !sharedVolumeGroupName.MatchString(vg) {
		return errors.New("invalid shared volume group name")
	}
	lockspace, err := sharedLVMLockspace(ctx, vg)
	if err != nil || lockspace.Found && !lockspace.Failed {
		return err
	}
	if _, err = nativeRun(ctx, "vgchange", "--lockstart", vg); err != nil {
		return fmt.Errorf("%w: start the lockspace of volume group %s: %v", ErrStorageRollbackUncertain, vg, err)
	}
	return nil
}

// stopSharedLVMLockspace leaves the lockspace on detach. lvmlockd refuses while a logical
// volume is active here, which keeps a detach from cutting off a running VM.
func stopSharedLVMLockspace(ctx context.Context, vg string) error {
	lockspace, err := sharedLVMLockspace(ctx, vg)
	if err != nil || !lockspace.Found {
		return err
	}
	if _, err = nativeRun(ctx, "vgchange", "--lockstop", vg); err != nil {
		return fmt.Errorf("stop the lockspace of volume group %s: %w", vg, err)
	}
	return nil
}
