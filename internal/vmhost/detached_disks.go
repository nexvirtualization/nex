// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"golang.org/x/sys/unix"
)

// parkedFirmwareName matches a VM's UEFI settings and its TPM container, which a live migration
// gives a tag.
var parkedFirmwareName = regexp.MustCompile(`^(nvram\.fd|tpm(-[0-9a-f]+)?\.img)$`)

var lvmDetachedVolumeNamePattern = regexp.MustCompile(`^nex-detached-[0-9a-f]{16}$`)

// managedDiskMove records one atomic disk rehome performed by a stopped vm-update.
type managedDiskMove struct {
	Source string `json:"source"`
	Dest   string `json:"dest"`
	Kind   string `json:"kind"` // "attach" or "detach"
}

// DetachedDiskFilePath returns the filesystem path for detachedID under repoRoot.
func DetachedDiskFilePath(repoRoot, detachedID string) string {
	return filepath.Join(repoRoot, protocol.NexShareDetachedDir, detachedID+".qcow2")
}

// DetachedLVMVolumeName returns the shared LVM logical volume name for detachedID.
func DetachedLVMVolumeName(detachedID string) string {
	return "nex-detached-" + detachedID
}

// DetachedLVMVolumePath returns the /dev/<vg>/nex-detached-<id> path for detachedID.
func DetachedLVMVolumePath(vg, detachedID string) string {
	return lvmVolumePath(vg, DetachedLVMVolumeName(detachedID))
}

// DetachedDiskIDFromVolumeName extracts the 16-hex detached ID from a shared LVM volume name.
func DetachedDiskIDFromVolumeName(name string) (string, bool) {
	if !lvmDetachedVolumeNamePattern.MatchString(name) {
		return "", false
	}
	return strings.TrimPrefix(name, "nex-detached-"), true
}

// DetachedDiskIDFromRelPath identifies a disk and its parked firmware for deletion checks.
func DetachedDiskIDFromRelPath(relPath string) (string, bool) {
	rest, ok := strings.CutPrefix(relPath, protocol.NexShareDetachedDir+"/")
	if !ok || strings.Contains(rest, "/") {
		return "", false
	}
	id, _, ok := strings.Cut(strings.ToLower(rest), ".qcow2")
	if !ok || !protocol.ValidDetachedDiskID(id) {
		return "", false
	}
	return id, true
}

// parkedFirmwarePath is where a migrated disk's original keeps name, one of the VM's firmware files.
func parkedFirmwarePath(diskPath, name string) string {
	return diskPath + "." + name
}

// DetachedFirmware picks, from the names in a detached disks folder, the UEFI settings and TPM state
// kept with the detached original named disk. Any other file has none.
func DetachedFirmware(disk string, names []string) []string {
	id, ok := strings.CutSuffix(disk, ".qcow2")
	if !ok || !protocol.ValidDetachedDiskID(id) {
		return nil
	}
	var kept []string
	for _, name := range names {
		if file, ok := strings.CutPrefix(name, disk+"."); ok && parkedFirmwareName.MatchString(file) {
			kept = append(kept, name)
		}
	}
	return kept
}

// RemoveDetachedFirmware removes the DetachedFirmware of the detached original at diskPath, once
// that disk is deleted.
func RemoveDetachedFirmware(diskPath string) error {
	dir := filepath.Dir(diskPath)
	if !strings.HasSuffix(dir, "/"+protocol.NexShareDetachedDir) {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	removed := false
	for _, name := range DetachedFirmware(filepath.Base(diskPath), names) {
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if !singleLinkRegularFile(path, info) {
			return errors.New("firmware kept with a detached disk is not a regular file")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		removed = true
	}
	if !removed {
		return nil
	}
	return syncManagedDir(dir)
}

func lvmDetachedVolumeOf(path string) (vg, name, detachedID string, ok bool) {
	rest, found := strings.CutPrefix(path, "/dev/")
	if !found || filepath.Clean(path) != path {
		return "", "", "", false
	}
	vg, name, found = strings.Cut(rest, "/")
	if !found || !sharedVolumeGroupName.MatchString(vg) {
		return "", "", "", false
	}
	id, valid := DetachedDiskIDFromVolumeName(name)
	if !valid {
		return "", "", "", false
	}
	return vg, name, id, true
}

func lvmAnyVolumeOf(path string) (vg, name string, ok bool) {
	if vg, name, ok = lvmVolumeOf(path); ok {
		return vg, name, true
	}
	vg, name, _, ok = lvmDetachedVolumeOf(path)
	return vg, name, ok
}

// managedDiskPathExists checks whether a VM or detached disk exists on LVM or a filesystem.
func managedDiskPathExists(ctx context.Context, path string) (bool, error) {
	if _, _, ok := lvmAnyVolumeOf(path); ok {
		return lvmVolumeExists(ctx, path)
	}
	_, err := os.Lstat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// DetachedFileIdentity computes the stat/inode identity fingerprint. On cluster-shared
// filesystems (NFS/SMB), host-local mount device numbers (st.Dev) and client mount modes differ
// across hosts, so shared repositories hash server-stable attributes instead.
func DetachedFileIdentity(storage protocol.StorageRegistration, detachedID string, info os.FileInfo) (string, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("cannot inspect detached disk file metadata")
	}
	return detachedFileIdentityFromStat(storage, detachedID, st), nil
}

func detachedFileIdentityFromStat(storage protocol.StorageRegistration, detachedID string, st *syscall.Stat_t) string {
	gen := storage.Generation
	if gen == 0 {
		gen = 1
	}
	rel := protocol.NexShareDetachedDir + "/" + detachedID + ".qcow2"
	if protocol.IsClusterSharedStorage(storage) {
		return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%q:%d:%q:%d:%d:%d:%d",
			storage.ID, gen, rel, st.Ino, st.Size, st.Mtim.Sec, st.Mtim.Nsec)))
	}
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%q:%d:%q:%d:%d:%d:%d:%d",
		storage.ID, gen, rel, st.Dev, st.Ino, st.Mode, st.Ctim.Sec, st.Ctim.Nsec)))
}

// DetachedDiskInspection is the verified Core observation of a detached disk ready for attach.
type DetachedDiskInspection struct {
	Path    string
	SizeGiB int
	Thin    bool
}

type lvmDetachedVolumeInfo struct {
	Name        string
	Size        uint64
	ActiveLocal bool
	UUID        string
}

func lvmDetachedVolumes(ctx context.Context, vg string) ([]lvmDetachedVolumeInfo, error) {
	if !sharedVolumeGroupName.MatchString(vg) {
		return nil, errors.New("invalid shared volume group name")
	}
	out, err := nativeRun(ctx, "lvs", "--noheadings", "--binary", "--units", "b", "--nosuffix", "--separator", "|", "-o", "lv_name,lv_size,lv_active_locally,lv_uuid", vg)
	if err != nil {
		return nil, fmt.Errorf("cannot list volumes of %s: %w", vg, err)
	}
	var volumes []lvmDetachedVolumeInfo
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Split(strings.TrimSpace(line), "|")
		if len(fields) != 4 || fields[0] == "" {
			continue
		}
		if _, ok := DetachedDiskIDFromVolumeName(fields[0]); !ok {
			continue
		}
		size, err := strconv.ParseUint(strings.TrimSpace(fields[1]), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("volume %s reported an invalid size", fields[0])
		}
		volumes = append(volumes, lvmDetachedVolumeInfo{
			Name:        fields[0],
			Size:        size,
			ActiveLocal: strings.TrimSpace(fields[2]) == "1",
			UUID:        strings.TrimSpace(fields[3]),
		})
	}
	slices.SortFunc(volumes, func(a, b lvmDetachedVolumeInfo) int { return strings.Compare(a.Name, b.Name) })
	return volumes, nil
}

func inspectFlatQcow2(ctx context.Context, path string) (uint64, error) {
	b, err := run(ctx, "qemu-img", "info", "--force-share", "--output=json", path)
	if err != nil {
		return 0, err
	}
	var raw map[string]any
	if json.Unmarshal(b, &raw) != nil || raw["format"] != "qcow2" {
		return 0, errors.New("detached disk image must be qcow2")
	}
	if unsupportedImageMetadata(raw, false) {
		return 0, errors.New("backing chains, external data files and encrypted images are unsupported")
	}
	var meta struct {
		VirtualSize uint64 `json:"virtual-size"`
	}
	if json.Unmarshal(b, &meta) != nil || meta.VirtualSize == 0 {
		return 0, errors.New("detached disk reported an invalid virtual size")
	}
	if meta.VirtualSize%(1<<30) != 0 {
		return 0, errors.New("detached disk virtual size must be an exact whole number of GiB")
	}
	gib := meta.VirtualSize >> 30
	if gib < 1 || gib > 2048 {
		return 0, errors.New("detached disk virtual size must be between 1 and 2048 GiB")
	}
	return meta.VirtualSize, nil
}

// InspectDetachedDiskForStorage verifies repository readiness and inspects one detached disk.
// On shared LVM, the LV is activated exclusively only for inspection and always deactivated
// via defer before returning.
func InspectDetachedDiskForStorage(ctx context.Context, s protocol.StorageRegistration, detachedID, expectedIdentity string) (DetachedDiskInspection, error) {
	access, err := managedStorageReadyFn(ctx, s, 0)
	if err != nil {
		return DetachedDiskInspection{}, err
	}
	return inspectDetachedDisk(ctx, s, access.Path, detachedID, expectedIdentity)
}

func inspectDetachedDisk(ctx context.Context, s protocol.StorageRegistration, repoRoot, detachedID, expectedIdentity string) (DetachedDiskInspection, error) {
	if !protocol.ValidDetachedDiskID(detachedID) {
		return DetachedDiskInspection{}, errors.New("detached disk ID must be 16 lowercase hexadecimal characters")
	}
	if protocol.IsSharedLVM(s) {
		vg := sharedLVMVolumeGroup(s)
		if vg == "" {
			return DetachedDiskInspection{}, errors.New("shared LVM repository has no valid volume group")
		}
		lvName := DetachedLVMVolumeName(detachedID)
		volumes, err := lvmDetachedVolumes(ctx, vg)
		if err != nil {
			return DetachedDiskInspection{}, err
		}
		idx := slices.IndexFunc(volumes, func(v lvmDetachedVolumeInfo) bool { return v.Name == lvName })
		if idx < 0 {
			return DetachedDiskInspection{}, errors.New("detached disk not found on repository")
		}
		vol := volumes[idx]
		if vol.ActiveLocal {
			return DetachedDiskInspection{}, errors.New("detached disk volume is active on this host")
		}
		if expectedIdentity != "" && vol.UUID != expectedIdentity {
			return DetachedDiskInspection{}, errors.New("detached disk changed since inspection")
		}
		lvPath := lvmVolumePath(vg, lvName)
		if _, err := nativeRun(ctx, "lvchange", "--activate", "ey", vg+"/"+lvName); err != nil {
			if lockedElsewhere(err) {
				return DetachedDiskInspection{}, ErrSharedLVMVolumeActiveElsewhere
			}
			return DetachedDiskInspection{}, fmt.Errorf("cannot activate detached disk volume: %w", err)
		}
		virtualBytes, inspectErr := inspectFlatQcow2(ctx, lvPath)
		deactivateCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if _, err := nativeRun(deactivateCtx, "lvchange", "--activate", "n", vg+"/"+lvName); err != nil {
			return DetachedDiskInspection{}, errors.Join(inspectErr, fmt.Errorf("cannot release detached disk volume: %w", err))
		}
		if inspectErr != nil {
			return DetachedDiskInspection{}, inspectErr
		}
		return DetachedDiskInspection{Path: lvPath, SizeGiB: int(virtualBytes >> 30)}, nil
	}
	path := DetachedDiskFilePath(repoRoot, detachedID)
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DetachedDiskInspection{}, errors.New("detached disk not found on repository")
		}
		return DetachedDiskInspection{}, err
	}
	if !singleLinkRegularFile(path, info) {
		return DetachedDiskInspection{}, errors.New("detached disk must be a single-link regular file without symlinks")
	}
	identity, err := DetachedFileIdentity(s, detachedID, info)
	if err != nil {
		return DetachedDiskInspection{}, err
	}
	if expectedIdentity != "" && identity != expectedIdentity {
		return DetachedDiskInspection{}, errors.New("detached disk changed since inspection")
	}
	virtualBytes, err := inspectFlatQcow2(ctx, path)
	if err != nil {
		return DetachedDiskInspection{}, err
	}
	return DetachedDiskInspection{Path: path, SizeGiB: int(virtualBytes >> 30), Thin: true}, nil
}

// ListDetachedSharedLVMDisks discovers detached disks in a shared LVM volume group without
// activating any LV. SizeGiB is derived from lv_size >> 30; attach verifies virtual-size.
func ListDetachedSharedLVMDisks(ctx context.Context, s protocol.StorageRegistration) ([]protocol.StorageDetachedDisk, error) {
	vg := sharedLVMVolumeGroup(s)
	if vg == "" {
		return nil, errors.New("the repository is not a shared LVM repository")
	}
	volumes, err := lvmDetachedVolumes(ctx, vg)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.StorageDetachedDisk, 0, len(volumes))
	for _, v := range volumes {
		id, ok := DetachedDiskIDFromVolumeName(v.Name)
		if !ok {
			continue
		}
		gib := int(v.Size >> 30)
		item := protocol.StorageDetachedDisk{
			ID:        id,
			Kind:      "volume",
			Format:    "qcow2",
			SizeBytes: v.Size,
			SizeGiB:   gib,
			Thin:      false,
			Identity:  v.UUID,
		}
		switch {
		case v.ActiveLocal:
			item.Reason = "active on the cluster master"
		case gib < 1 || gib > 2048:
			item.Reason = "detached disk size must be between 1 and 2048 GiB"
		default:
			item.Attachable = true
		}
		out = append(out, item)
	}
	return out, nil
}

// ListDetachedFilesystemDisks scans <repoRoot>/nex/detached/*.qcow2 and inspects each entry.
func ListDetachedFilesystemDisks(ctx context.Context, s protocol.StorageRegistration, repoRoot string) ([]protocol.StorageDetachedDisk, error) {
	dir := filepath.Join(repoRoot, protocol.NexShareDetachedDir)
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []protocol.StorageDetachedDisk{}, nil
		}
		return nil, err
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New(protocol.NexShareDetachedDir + " is not a regular directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.StorageDetachedDisk, 0, len(entries))
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".qcow2")
		if !ok || !protocol.ValidDetachedDiskID(id) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, statErr := os.Lstat(path)
		if statErr != nil {
			continue
		}
		item := protocol.StorageDetachedDisk{
			ID:        id,
			Kind:      "file",
			Format:    "qcow2",
			SizeBytes: uint64(max(info.Size(), 0)),
			Thin:      true,
			Modified:  info.ModTime().UTC(),
		}
		if idStr, idErr := DetachedFileIdentity(s, id, info); idErr == nil {
			item.Identity = idStr
		}
		if !singleLinkRegularFile(path, info) {
			item.Reason = "detached disk must be a single-link regular file without symlinks"
			out = append(out, item)
			continue
		}
		virtualBytes, inspectErr := inspectFlatQcow2(ctx, path)
		if inspectErr != nil {
			item.Reason = inspectErr.Error()
			out = append(out, item)
			continue
		}
		item.SizeBytes = virtualBytes
		item.SizeGiB = int(virtualBytes >> 30)
		item.Attachable = true
		out = append(out, item)
	}
	slices.SortFunc(out, func(a, b protocol.StorageDetachedDisk) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func validateRehomedDisksJournal(j managedJournal) error {
	if len(j.RehomedDisks) == 0 {
		return nil
	}
	if j.Command.Kind != "vm-update" || (j.Command.DiskDetach == nil && j.Command.DiskAttach == nil) {
		return errors.New("unexpected rehomed disk record in managed journal")
	}
	for _, m := range j.RehomedDisks {
		if (m.Kind != "attach" && m.Kind != "detach") ||
			!filepath.IsAbs(m.Source) || filepath.Clean(m.Source) != m.Source ||
			!filepath.IsAbs(m.Dest) || filepath.Clean(m.Dest) != m.Dest || m.Source == m.Dest {
			return errors.New("invalid rehomed disk record in managed journal")
		}
	}
	return nil
}

func moveManagedDisk(ctx context.Context, js []managedJournal, storageID string, move managedDiskMove) error {
	srcExists, err := managedDiskPathExists(ctx, move.Source)
	if err != nil {
		return err
	}
	dstExists, err := managedDiskPathExists(ctx, move.Dest)
	if err != nil {
		return err
	}
	if !srcExists && dstExists {
		// Idempotent replay: move already completed. Ensure an attached LVM volume is active
		// locally for observeDefinition (releaseStoppedVMVolumes deactivates it afterward).
		if vg, name, ok := lvmAnyVolumeOf(move.Dest); ok {
			if move.Kind == "attach" {
				if _, err := nativeRun(ctx, "lvchange", "--activate", "ey", vg+"/"+name); err != nil {
					return fmt.Errorf("cannot activate attached disk volume: %w", err)
				}
			}
			return nil
		}
		return syncDiskMove(move)
	}
	// A move without an atomic rename that was interrupted leaves both names on the one file.
	if srcExists && dstExists && !sameFile(move.Source, move.Dest) {
		return errors.New("disk move destination already exists")
	}
	if !srcExists && !dstExists {
		return errors.New("detached disk source is missing")
	}
	if srcVG, srcName, ok := lvmAnyVolumeOf(move.Source); ok {
		dstVG, dstName, dstOK := lvmAnyVolumeOf(move.Dest)
		if !dstOK || srcVG != dstVG {
			return errors.New("LVM disk move must stay within the same volume group")
		}
		if move.Kind == "detach" {
			if _, err := nativeRun(ctx, "lvchange", "--activate", "n", srcVG+"/"+srcName); err != nil {
				return fmt.Errorf("cannot deactivate disk volume before detach: %w", err)
			}
			if _, err := nativeRun(ctx, "lvrename", srcVG, srcName, dstName); err != nil {
				return fmt.Errorf("cannot rename disk volume to detached area: %w", err)
			}
			return nil
		}
		if _, err := nativeRun(ctx, "lvrename", srcVG, srcName, dstName); err != nil {
			return fmt.Errorf("cannot rename detached volume into VM: %w", err)
		}
		if _, err := nativeRun(ctx, "lvchange", "--activate", "ey", dstVG+"/"+dstName); err != nil {
			return fmt.Errorf("cannot activate attached disk volume: %w", err)
		}
		return nil
	}
	if err := managedRepositorySubdir(ctx, js, storageID, filepath.Dir(move.Dest)); err != nil {
		return err
	}
	if err := renameNoReplaceAt(unix.AT_FDCWD, move.Source, unix.AT_FDCWD, move.Dest); err != nil {
		return fmt.Errorf("cannot move disk image: %w", err)
	}
	return syncDiskMove(move)
}

func sameFile(a, b string) bool {
	first, firstErr := os.Lstat(a)
	second, secondErr := os.Lstat(b)
	return firstErr == nil && secondErr == nil && os.SameFile(first, second)
}

func syncDiskMove(move managedDiskMove) error {
	if err := syncManagedDir(filepath.Dir(move.Source)); err != nil {
		return err
	}
	return syncManagedDir(filepath.Dir(move.Dest))
}

func verifyManagedDiskMoveComplete(ctx context.Context, move managedDiskMove) error {
	srcExists, err := managedDiskPathExists(ctx, move.Source)
	if err != nil {
		return err
	}
	dstExists, err := managedDiskPathExists(ctx, move.Dest)
	if err != nil {
		return err
	}
	if srcExists || !dstExists {
		return errors.New("VM disk move is incomplete")
	}
	return nil
}

func validateDetachBootOrder(cur, next protocol.VMCreateSpec, diskName string) error {
	if len(next.Disks) == 0 && next.Boot.MediaBootOrder > 0 {
		return nil
	}
	if cur.Boot.MediaBootOrder > 0 {
		return nil
	}
	for _, d := range cur.Disks {
		if d.Name != diskName && d.BootOrder > 0 {
			return nil
		}
	}
	return errors.New("assign a boot order to another disk or the install media before detaching this disk")
}

// finishRehomedDisksUpdate rolls forward an interrupted stopped vm-update carrying
// RehomedDisks (attach or detach) across allocating, defining, and detaching stages.
func (e *ManagedEngine) finishRehomedDisksUpdate(ctx context.Context, j *managedJournal, js []managedJournal) error {
	if j.Command.VM == nil || len(j.RehomedDisks) == 0 || len(j.Domain) == 0 {
		return errors.New("Core has no record of the interrupted disk move")
	}
	state, err := managedVirsh(ctx, "domstate", j.Command.VM.ID)
	if err != nil || strings.TrimSpace(string(state)) != "shut off" {
		return errors.New("shut the VM off to finish the interrupted disk move")
	}
	prev, err := managedCurrent(js, j.Command.VM.ID)
	if err != nil || prev.Command.VM.Revision+1 != j.Command.VM.Revision {
		return errors.New("VM predecessor revision is unavailable")
	}
	domainMatches := func() bool {
		b, readErr := managedVirsh(ctx, "dumpxml", j.Command.VM.ID, "--inactive")
		return readErr == nil && validateManagedDefinition(b, j.Domain, j.Command.VM.USBDevices) == nil
	}
	if j.Command.DiskDetach != nil {
		idx := slices.IndexFunc(prev.Command.VM.Disks, func(d protocol.VMDisk) bool { return d.Name == j.Command.DiskDetach.DiskName })
		if idx < 0 {
			return errors.New("detached disk not found in predecessor VM definition")
		}
		storageID := prev.Command.VM.Disks[idx].StorageID
		if _, _, err := managedStorageByID(ctx, js, storageID, 0); err != nil {
			return err
		}
		if dst := j.Command.DiskDetach.DestinationStorageID; dst != "" {
			// An interruption before define may leave an incomplete file. Never
			// promote it or replay a switch against a possibly changed source.
			if j.Stage == "allocating" || !domainMatches() {
				return errors.New("the disk migration was interrupted; Core is still checking which disk the VM uses")
			}
			if _, _, err := managedStorageByID(ctx, js, dst, 0); err != nil {
				return err
			}
			if _, err := inspectFlatQcow2(ctx, j.Disks[idx]); err != nil {
				return err
			}
		} else if !domainMatches() {
			if hasFirmwareMove(*j) {
				if err := moveFirmwareForUpdate(ctx, js, *j, prev); err != nil {
					return err
				}
			}
			if err := e.applyStopped(ctx, j, *prev.Command.VM); err != nil {
				return err
			}
		}
		j.Stage = "detaching"
		if err := e.save(*j); err != nil {
			return err
		}
		for _, move := range j.RehomedDisks {
			if err := moveManagedDisk(ctx, js, storageID, move); err != nil {
				return err
			}
		}
		return setAutostart(ctx, j.Command.VM.ID)
	}
	if j.Command.DiskAttach != nil {
		storageID := j.Command.DiskAttach.StorageID
		if _, _, err := managedStorageByID(ctx, js, storageID, 0); err != nil {
			return err
		}
		for _, move := range j.RehomedDisks {
			if err := moveManagedDisk(ctx, js, storageID, move); err != nil {
				return err
			}
		}
		if hasFirmwareMove(*j) {
			if err := migrateFirmwareHostToStorage(ctx, *j); err != nil {
				return err
			}
		}
		if j.NVRAMInitializationPath != "" && !j.NVRAMInitialized {
			exists, err := lvmVolumeExists(ctx, j.NVRAMInitializationPath)
			if err != nil {
				return err
			}
			if !exists {
				vg, name, _ := lvmVolumeOf(j.NVRAMInitializationPath)
				if err := lvmCreateImage(ctx, vg, name, nvramVolumeBytes); err != nil {
					return err
				}
			}
		}
		if len(prev.Command.VM.Disks) == 0 && j.TPMContainer != "" && j.FirmwareMoveNewTPM == "" {
			if err := createTPMContainer(ctx, j.TPMContainer, true); err != nil {
				return err
			}
		}
		if !domainMatches() {
			if err := e.applyStopped(ctx, j, *prev.Command.VM); err != nil {
				return err
			}
		}
		if err := e.finishNVRAMInitialization(ctx, j); err != nil {
			return err
		}
		return setAutostart(ctx, j.Command.VM.ID)
	}
	return errors.New("interrupted disk move command is invalid")
}

func journalClaimedDetachedPaths(js []managedJournal) map[string]bool {
	return journalClaimedDetachedPathsExcludingShared(sharedJournalsOf(js), "")
}

func journalClaimedDetachedPathsShared(js []*managedJournal) map[string]bool {
	return journalClaimedDetachedPathsExcludingShared(js, "")
}

func journalClaimedDetachedPathsExcluding(js []managedJournal, excludeOpID string) map[string]bool {
	return journalClaimedDetachedPathsExcludingShared(sharedJournalsOf(js), excludeOpID)
}

func journalClaimedDetachedPathsExcludingShared(js []*managedJournal, excludeOpID string) map[string]bool {
	claimed := map[string]bool{}
	for _, j := range js {
		if j.Result.Status != "pending" && j.Result.Status != "needs_attention" {
			continue
		}
		if excludeOpID != "" && j.Command.OperationID == excludeOpID {
			continue
		}
		for _, move := range j.RehomedDisks {
			claimed[move.Source] = true
			claimed[move.Dest] = true
		}
		if j.Command.DiskAttach != nil {
			if s, err := managedStorageShared(js, j.Command.DiskAttach.StorageID); err == nil {
				if vg := sharedLVMVolumeGroup(s); vg != "" {
					claimed[DetachedLVMVolumePath(vg, j.Command.DiskAttach.DetachedID)] = true
				} else if root := storageRegistrationPath(s); root != "" {
					claimed[DetachedDiskFilePath(root, j.Command.DiskAttach.DetachedID)] = true
				}
			}
		}
	}
	return claimed
}

// ClaimedDetachedDiskPaths returns detached disk paths referenced by in-progress local journals.
func (e *ManagedEngine) ClaimedDetachedDiskPaths() (map[string]bool, error) {
	js, err := e.journalsShared()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]bool{}, nil
		}
		return nil, err
	}
	return journalClaimedDetachedPathsShared(js), nil
}

// WithDetachedDiskDeleteLock serializes local/ZFS detached disk deletion against the journal/
// operations.lock and refuses while any unresolved local journal claims path.
func (e *ManagedEngine) WithDetachedDiskDeleteLock(ctx context.Context, path string, fn func() error) error {
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return err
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
	if journalClaimedDetachedPaths(js)[filepath.Clean(path)] {
		return errors.New("detached disk is claimed by an in-progress VM operation")
	}
	return fn()
}
