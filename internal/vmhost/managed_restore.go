// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A restore writes only outputs named after its operation: the VM folder <name>-r<tag>-<id> on
// file storage, the volumes nex-<id>-r<tag>-* on shared LVM, and the firmware state inside or
// beside them. Each is created exclusively; a retry first removes what its own earlier attempt
// left under those names. Nothing found under another name is ever written to.

// ErrRestoreDefining reports that a restore's definition step already began, so its outputs
// belong to a journal and are never written again: RestoreDefine continues it.
var ErrRestoreDefining = errors.New("the restore is already saving the VM's settings")

// ErrDiskSizeChanged reports a VM disk whose virtual size is not the one its settings give it. A
// restore as new that wrote such a disk can never be defined, so it fails and RestoreDiscard
// removes it.
var ErrDiskSizeChanged = errors.New("VM virtual disk size changed")

// RestoreSource is what a restore writes from: files staged in Dir. A disk's Filename may name
// the top of a staged chain whose backing files lie in Dir; the stager checked every image.
// Images, instead of Disks, are the top images of the disks' chains, in the order of the VM's
// disks, read where they lie without taking their locks: a clone's point.
type RestoreSource struct {
	Dir      string
	Disks    []protocol.BackupDiskArtifact
	Images   []string
	Firmware []protocol.BackupFirmwareArtifact
}

// RestoreOutputs is what a restore wrote: the definition it registers, with its own folder
// and provisioning, and the disks and firmware state named after the operation.
type RestoreOutputs struct {
	Spec  protocol.VMCreateSpec
	Disks []string
	NVRAM string
	TPM   string
	// CloneBridges pins the shared bridge for each network until the domain XML is journalled.
	CloneBridges map[string]string
}

// restoreTag names a restore's outputs: r and eight hex digits of the operation ID's digest, so
// two operations never share a name whatever their IDs look like.
func restoreTag(operationID string) string {
	return "r" + lvmOperationTag(operationID)[:8]
}

// restoreVolumePrefix is the name prefix of a restore's volumes when name is one of them.
func restoreVolumePrefix(name string) string {
	if !lvmVolumeNamePattern.MatchString(name) {
		return ""
	}
	prefix := name[:len("nex-")+36+1]
	tag, _, ok := strings.Cut(name[len(prefix):], "-")
	if !ok || len(tag) != 9 || tag[0] != 'r' || strings.Trim(tag[1:], "0123456789abcdef") != "" {
		return ""
	}
	return prefix + tag + "-"
}

// vmRestoreTag names the outputs of operationID's restore of spec. It carries spec's host as well
// as the operation: one restore as new sent to two hosts must never write the same shared storage.
func vmRestoreTag(spec protocol.VMCreateSpec, operationID string) string {
	return restoreTag(spec.HostID + "/" + operationID)
}

// restorePlan is where operationID writes spec: its own folder, and each disk's provisioning
// adapted to what its storage offers, as a clone adapts.
func (e *ManagedEngine) restorePlan(js []managedJournal, operationID string, spec protocol.VMCreateSpec) (RestoreOutputs, []managedTarget, error) {
	tag := vmRestoreTag(spec, operationID)
	spec.Folder = protocol.TaggedStorageFolder(protocol.StorageFolder(spec.Name, spec.ID), tag)
	spec.Disks = slices.Clone(spec.Disks)
	for i, d := range spec.Disks {
		s, err := managedStorage(js, d.StorageID)
		if err != nil {
			return RestoreOutputs{}, nil, err
		}
		t, err := managedStorageTarget(&s, spec.Folder)
		if err != nil {
			return RestoreOutputs{}, nil, err
		}
		if t.validateProvisioning(d.Thin) != nil {
			spec.Disks[i].Thin = !d.Thin
		}
	}
	targets, disks, err := managedDiskPlan(js, spec)
	if err != nil {
		return RestoreOutputs{}, nil, err
	}
	for i, path := range disks {
		if vg, _, ok := lvmVolumeOf(path); ok {
			disks[i] = lvmVolumePath(vg, lvmVolumeName(spec.ID, tag+"-disk"+strconv.Itoa(i)))
		}
	}
	return RestoreOutputs{Spec: spec, Disks: disks, NVRAM: managedNVRAMPath(spec, disks), TPM: managedTPMContainerPath(spec, disks)}, targets, nil
}

// RestoreWrite writes the staged source as the outputs of operationID for spec, which RestorePlan
// made: each disk with
// qemu-img convert from its staged chain and then checked, the NVRAM and the TPM state. A retry
// removes this operation's partial outputs and writes them again; once the definition step began
// it refuses with ErrRestoreDefining.
func (e *ManagedEngine) RestoreWrite(ctx context.Context, operationID string, spec protocol.VMCreateSpec, src RestoreSource) (RestoreOutputs, error) {
	if e == nil || !protocol.ValidSnapshotOperationID(operationID) || !uuidPattern.MatchString(spec.ID) || !filepath.IsAbs(src.Dir) || len(src.Disks)+len(src.Images) != len(spec.Disks) {
		return RestoreOutputs{}, errors.New("restore arguments are invalid")
	}
	if err := protocol.ValidateVMSpec(spec); err != nil {
		return RestoreOutputs{}, err
	}
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		return RestoreOutputs{}, err
	}
	vmLock, err := managedSnapshotOperationLock(ctx, e.stateDir, spec.ID)
	if err != nil {
		return RestoreOutputs{}, err
	}
	defer managedSnapshotUnlock(vmLock)
	js, err := e.journals()
	if err != nil {
		return RestoreOutputs{}, err
	}
	if slices.ContainsFunc(js, func(j managedJournal) bool { return j.Command.OperationID == operationID }) {
		return RestoreOutputs{}, ErrRestoreDefining
	}
	if err := vmConflict(js, spec); err != nil {
		return RestoreOutputs{}, err
	}
	out, targets, err := e.restorePlan(js, operationID, spec)
	if err != nil {
		return RestoreOutputs{}, err
	}
	if !reflect.DeepEqual(out.Spec, spec) {
		return RestoreOutputs{}, errors.New("the restored VM's settings differ from what the restore placed")
	}
	sources, err := CheckRestoreSource(ctx, src, out.Spec)
	if err != nil {
		return RestoreOutputs{}, err
	}
	if err := removeRestoreOutputs(ctx, out, targets); err != nil {
		return RestoreOutputs{}, err
	}
	for _, t := range targets {
		if _, _, err := managedStorageByID(ctx, js, t.ID, t.Bytes); err != nil {
			return RestoreOutputs{}, err
		}
		if t.VolumeGroup != "" {
			continue
		}
		if err := managedRepositorySubdir(ctx, js, t.ID, filepath.Dir(t.Dir)); err != nil {
			return RestoreOutputs{}, err
		}
		if err := os.Mkdir(t.Dir, 0711); err != nil {
			return RestoreOutputs{}, err
		}
		// The service's UMask=0077 must not remove QEMU's directory traversal.
		if err := os.Chmod(t.Dir, 0711); err != nil {
			return RestoreOutputs{}, err
		}
	}
	if err := e.managedCapacity(ctx, out.Spec, js); err != nil {
		return RestoreOutputs{}, err
	}
	diskTargets, _, _ := managedTargets(out.Spec)
	for i, path := range out.Disks {
		if err := writeRestoreDisk(ctx, sources[i], path, out.Spec.Disks[i]); err != nil {
			return RestoreOutputs{}, fmt.Errorf("disk %s: %w", diskTargets[i], err)
		}
	}
	if err := writeRestoreNVRAM(ctx, out, src); err != nil {
		return RestoreOutputs{}, err
	}
	if err := writeRestoreTPM(ctx, out, src); err != nil {
		return RestoreOutputs{}, err
	}
	for _, t := range targets {
		if t.VolumeGroup == "" {
			if err := syncManagedDir(t.Dir); err != nil {
				return RestoreOutputs{}, err
			}
		}
	}
	return out, nil
}

// CheckRestoreSource proves a staged point or clone copy fits spec before anything is written,
// and returns the image each of spec's disks is written from, in order: each disk image is as
// large as spec says, since the written disk keeps its source's size, and a TPM archive unpacks
// into the state swtpm needs.
func CheckRestoreSource(ctx context.Context, src RestoreSource, spec protocol.VMCreateSpec) ([]string, error) {
	targets, _, _ := managedTargets(spec)
	sources := make([]string, len(targets))
	if src.Images == nil && len(src.Disks) != len(targets) {
		return nil, fmt.Errorf("the backup has %d disks, not the %d its VM settings name", len(src.Disks), len(targets))
	}
	for i, target := range targets {
		var size uint64
		if src.Images != nil {
			sources[i] = src.Images[i]
			img, err := migrationImageInfo(ctx, sources[i])
			if err != nil {
				return nil, fmt.Errorf("disk %s: %w", target, err)
			}
			size = uint64(img.VirtualSize)
		} else {
			// A backup lists its disks in the order of the VM's, under the names they had. Those need
			// not be the names the restored VM gives them.
			target = src.Disks[i].Target
			if !filepath.IsLocal(src.Disks[i].Filename) {
				return nil, fmt.Errorf("the backup has no file for disk %s", target)
			}
			sources[i] = filepath.Join(src.Dir, src.Disks[i].Filename)
			var err error
			if size, err = qcow2VirtualSize(sources[i]); err != nil {
				return nil, fmt.Errorf("disk %s: %w", target, err)
			}
		}
		if size != uint64(spec.Disks[i].SizeGiB)<<30 {
			return nil, fmt.Errorf("the backup's disk %s is %d bytes, not the %d GiB its VM settings give it", target, size, spec.Disks[i].SizeGiB)
		}
	}
	artifact, err := restoreFirmwareArtifact(src, "swtpm")
	if err != nil || artifact == nil {
		return sources, err
	}
	tree, err := os.MkdirTemp(src.Dir, ".tpm-check-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tree)
	if err := unpackRestoreTPM(ctx, filepath.Join(src.Dir, artifact.Filename), tree, os.Getuid(), os.Getgid()); err != nil {
		return nil, fmt.Errorf("the backup's TPM state is not in the layout Nex restores; restore an earlier backup (%w)", err)
	}
	return sources, nil
}

// qcow2VirtualSize reads a qcow2 image's virtual size from its header.
func qcow2VirtualSize(path string) (uint64, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var header [32]byte
	if _, err := io.ReadFull(f, header[:]); err != nil || binary.BigEndian.Uint32(header[:]) != 0x514649fb {
		return 0, errors.New("the image is not qcow2")
	}
	return binary.BigEndian.Uint64(header[24:]), nil
}

// restoreFiles are the outputs whose last write a restore as new records: its disks, then any NVRAM.
func restoreFiles(disks []string, nvram string) []string {
	if nvram == "" {
		return disks
	}
	return append(slices.Clone(disks), nvram)
}

// restoreWrittenTimes is when each of paths was last written; a volume, which keeps no such
// time, has the zero time.
func restoreWrittenTimes(paths []string) ([]time.Time, error) {
	times := make([]time.Time, len(paths))
	for i, path := range paths {
		if _, _, volume := lvmVolumeOf(path); volume {
			continue
		}
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		times[i] = info.ModTime()
	}
	return times, nil
}

// removeRestoreOutputs removes what an earlier attempt of the same operation wrote: its folder
// on each file storage and its volumes on shared LVM. Every name carries the operation's tag.
func removeRestoreOutputs(ctx context.Context, out RestoreOutputs, targets []managedTarget) error {
	for _, t := range targets {
		if t.VolumeGroup == "" && filepath.Base(t.Dir) == out.Spec.Folder {
			if err := os.RemoveAll(t.Dir); err != nil {
				return err
			}
		}
	}
	for _, path := range append(slices.Clone(out.Disks), out.NVRAM, out.TPM) {
		if _, name, ok := lvmVolumeOf(path); ok && restoreVolumePrefix(name) != "" {
			if err := lvmRemoveVolume(ctx, path); err != nil {
				return err
			}
			if err := lvmRemoveVolume(ctx, nvramCopyPartial(path)); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeRestoreDisk converts the image source, and any chain below it, into one image at path, a
// file or a volume the restore creates now, and checks the result. The source is only read, and
// never locked: a clone reads the layers of a running VM's point.
func writeRestoreDisk(ctx context.Context, source, path string, disk protocol.VMDisk) error {
	virtual := uint64(disk.SizeGiB) << 30
	args := []string{"-U", "-f", "qcow2", "-O", "qcow2"}
	if vg, name, ok := lvmVolumeOf(path); ok {
		if err := lvmCreateImage(ctx, vg, name, virtual); err != nil {
			return err
		}
	} else if !disk.Thin {
		args = append(args, "-o", "preallocation=falloc")
	}
	progress := TransferProgressFrom(ctx)
	progress.Begin(protocol.BackupProgressRestore, 0, int64(virtual))
	if _, err := runQemuImgProgress(ctx, int64(virtual), "convert", append(args, source, path)...); err != nil {
		return errors.New("cannot write the backup image")
	}
	return checkImage(ctx, path)
}

// restoreFirmwareArtifact is the staged firmware state of kind, nil when the backup has none. A
// staged file may lie in a folder of the source, so its name is checked without it.
func restoreFirmwareArtifact(src RestoreSource, kind string) (*protocol.BackupFirmwareArtifact, error) {
	for _, artifact := range src.Firmware {
		if artifact.Kind == kind {
			named := artifact
			named.Filename = filepath.Base(artifact.Filename)
			if named.Valid() != nil || !filepath.IsLocal(artifact.Filename) {
				return nil, errors.New("the backup's " + kind + " state is invalid")
			}
			return &artifact, nil
		}
	}
	return nil, nil
}

// The Core image ships both raw templates with its OVMF firmware.
var ovmfDir = "/usr/share/OVMF"

// writeRestoreNVRAM writes a UEFI VM's variable store: a file in the restore's folder or a
// volume the restore creates, holding the staged store, then checks its digest.
func writeRestoreNVRAM(ctx context.Context, out RestoreOutputs, src RestoreSource) error {
	artifact, err := restoreFirmwareArtifact(src, "nvram")
	if err != nil {
		return err
	}
	if out.Spec.Boot.Firmware != "uefi" {
		if artifact != nil {
			return errors.New("BIOS restore has unexpected firmware state")
		}
		return nil
	}
	var source string
	if artifact == nil {
		if src.Images != nil {
			return errors.New("a UEFI clone requires its variable store")
		}
		name := "OVMF_VARS_4M.fd"
		if out.Spec.Boot.SecureBootEnabled() {
			name = "OVMF_VARS_4M.ms.fd"
		}
		source = filepath.Join(ovmfDir, name)
		sum, size, err := fileSHA256Context(ctx, source)
		if err != nil || size == 0 {
			return errors.New("the UEFI variable template is unavailable. Repair Nex Core or choose another host")
		}
		artifact = &protocol.BackupFirmwareArtifact{SHA256: sum, Size: size}
	} else {
		source = filepath.Join(src.Dir, artifact.Filename)
	}
	if vg, name, ok := lvmVolumeOf(out.NVRAM); ok {
		if err := lvmCreateVolume(ctx, vg, name, nvramVolumeBytes); err != nil {
			return err
		}
		if _, err := run(ctx, "qemu-img", "convert", "-f", "raw", "-O", "qcow2", source, out.NVRAM); err != nil {
			return errors.New("cannot write the restored NVRAM volume")
		}
		return verifyRestoreNVRAM(ctx, out.NVRAM, *artifact)
	}
	if err := firmwareVariablesFile(out.NVRAM); err != nil {
		return err
	}
	if err := copyNewFile(source, out.NVRAM); err != nil {
		return err
	}
	uid, gid, err := backupNVRAMOwner(ctx)
	if err != nil {
		return err
	}
	if err = os.Chown(out.NVRAM, uid, gid); err != nil {
		return err
	}
	return verifyRestoreNVRAM(ctx, out.NVRAM, *artifact)
}

// writeNVRAMTemplate writes the variable store of a UEFI VM that has none yet, the copy of the
// firmware's template libvirt would otherwise make at the first start. Moves, snapshots and backups
// then find the store of a VM that was never started.
func writeNVRAMTemplate(ctx context.Context, v protocol.VMCreateSpec, path string) error {
	return writeRestoreNVRAM(ctx, RestoreOutputs{Spec: v, NVRAM: path}, RestoreSource{})
}

// copyNewFile copies source to destination, which it creates, and syncs it.
func copyNewFile(source, destination string) error {
	in, err := openRegularNoFollow(source)
	if err != nil {
		return err
	}
	defer in.Close()
	f, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, in)
	return errors.Join(copyErr, f.Sync(), f.Close())
}

// writeRestoreTPM unpacks the staged TPM archive into the restore's new TPM container.
func writeRestoreTPM(ctx context.Context, out RestoreOutputs, src RestoreSource) error {
	artifact, err := restoreFirmwareArtifact(src, "swtpm")
	if err != nil {
		return err
	}
	if !out.Spec.Boot.TPMEnabled() {
		if artifact != nil {
			return errors.New("restore has unexpected TPM state")
		}
		return nil
	}
	if out.TPM == "" {
		return errors.New("the restored VM has no TPM storage")
	}
	if artifact == nil {
		if src.Images != nil {
			return errors.New("a TPM clone requires its TPM state")
		}
		return createTPMContainer(ctx, out.TPM, false)
	}
	uid, gid, err := backupTPMOwner()
	if err != nil {
		return err
	}
	tree, err := os.MkdirTemp(src.Dir, ".tpm-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tree)
	if err := unpackRestoreTPM(ctx, filepath.Join(src.Dir, artifact.Filename), tree, uid, gid); err != nil {
		return err
	}
	_, err = copyTPMContainer(ctx, tree, out.TPM)
	return err
}

func verifyRestoreNVRAM(ctx context.Context, path string, artifact protocol.BackupFirmwareArtifact) error {
	if nvramVolume(path) {
		sum, size, err := nvramVolumeRawDigest(ctx, path)
		if err != nil || sum != artifact.SHA256 || size != artifact.Size {
			return errors.New("restored NVRAM digest mismatch")
		}
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		return errors.New("restored NVRAM has unsafe permissions")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	uid, gid, ownerErr := backupNVRAMOwner(ctx)
	if !ok || ownerErr != nil || stat.Uid != uint32(uid) || stat.Gid != uint32(gid) || stat.Nlink != 1 {
		return errors.New("restored NVRAM owner differs from libvirt QEMU")
	}
	sum, size, err := fileSHA256(path)
	if err != nil || sum != artifact.SHA256 || size != artifact.Size {
		return errors.New("restored NVRAM digest mismatch")
	}
	return nil
}

var backupNVRAMOwner = func(ctx context.Context) (int, int, error) {
	uid, gid, err := libvirtQEMUIdentity(ctx)
	if err != nil {
		return 0, 0, err
	}
	u, err := strconv.Atoi(uid)
	if err != nil {
		return 0, 0, err
	}
	g, err := strconv.Atoi(gid)
	return u, g, err
}

// RestorePlan is what a restore of operationID writes for spec: the definition it registers, in
// the restore's own folder with each disk's provisioning adapted to its storage, which the
// restore asks the master to place, and the outputs named after the operation.
func (e *ManagedEngine) RestorePlan(operationID string, spec protocol.VMCreateSpec) (RestoreOutputs, error) {
	js, err := e.journals()
	if err != nil {
		return RestoreOutputs{}, err
	}
	out, _, err := e.restorePlan(js, operationID, spec)
	return out, err
}

// RestoredOutputs returns what operationID's definition step recorded, and false when that step
// has not begun on this host: then nothing of the restore is registered and RestoreWrite may run.
func (e *ManagedEngine) RestoredOutputs(operationID string) (RestoreOutputs, bool, error) {
	js, err := e.journals()
	if errors.Is(err, os.ErrNotExist) {
		return RestoreOutputs{}, false, nil
	}
	if err != nil {
		return RestoreOutputs{}, false, err
	}
	for _, j := range js {
		if j.Command.OperationID != operationID {
			continue
		}
		if !j.BackupRestore || j.Command.VM == nil {
			return RestoreOutputs{}, false, errors.New("the operation's saved record is not a restore")
		}
		out := RestoreOutputs{Spec: *j.Command.VM, Disks: slices.Clone(j.Disks), TPM: j.TPMContainer}
		var domain managedDomain
		if err := xml.Unmarshal(j.Domain, &domain); err != nil {
			return RestoreOutputs{}, false, errors.New("the restore's saved settings cannot be read")
		}
		out.NVRAM = domain.OS.NVRAM.location()
		return out, true, nil
	}
	return RestoreOutputs{}, false, nil
}

// lockRestoreDefine takes the operations lock for a definition step, in a private network
// authority scope when the caller holds that guard.
func (e *ManagedEngine) lockRestoreDefine(ctx context.Context) (context.Context, func(), error) {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return ctx, nil, err
	}
	if _, private := ctx.Value(privateNetworkBondGuardKey{}).(privateNetworkBondGuard); !private {
		return ctx, func() { unlock(lock) }, nil
	}
	ctx, releaseAuthority := beginPrivateNetworkAuthorityScope(ctx)
	return ctx, func() { releaseAuthority(); unlock(lock) }, nil
}

// RestoreDefine registers what RestoreWrite wrote. It persists stage defining with the exact
// domain XML first, then defines the VM: a new UUID as new, or for replace the VM's own UUID
// after its snapshots are deleted and its originals retained (see restoreReplaceOriginals). A
// retry compares the live definition with the saved XML and finishes, or reports.
func (e *ManagedEngine) RestoreDefine(ctx context.Context, operationID string, out RestoreOutputs, replace bool) error {
	spec := out.Spec
	if e == nil || !protocol.ValidSnapshotOperationID(operationID) || !uuidPattern.MatchString(spec.ID) || len(out.Disks) != len(spec.Disks) {
		return errors.New("restore definition arguments are invalid")
	}
	kind := "vm-create"
	if replace {
		kind = "vm-update"
	}
	if err := ValidateManagedCommand(protocol.Command{OperationID: operationID, Kind: kind, VM: &spec}); err != nil {
		return err
	}
	vmLock, err := managedSnapshotOperationLock(ctx, e.stateDir, spec.ID)
	if err != nil {
		return err
	}
	defer managedSnapshotUnlock(vmLock)
	ctx, release, err := e.lockRestoreDefine(ctx)
	if err != nil {
		return err
	}
	defer release()
	js, err := e.journals()
	if err != nil {
		return err
	}
	// The release reads the journals again, so the new definition's volumes are among them.
	defer func() {
		after, err := e.journals()
		if err != nil {
			after = js
		}
		releaseStoppedVMVolumes(context.WithoutCancel(ctx), after, spec.ID)
	}()
	for _, prior := range js {
		if prior.Command.OperationID != operationID {
			continue
		}
		if prior.Command.Kind != kind || prior.Command.VM == nil || !reflect.DeepEqual(*prior.Command.VM, spec) || !slices.Equal(prior.Disks, out.Disks) {
			return errors.New("the restore's saved settings differ from this request")
		}
		if prior.Stage == "defined" && prior.Result.Status == "succeeded" {
			return nil
		}
		return e.finishRestoreDefine(ctx, js, prior)
	}
	state, err := MigrationDomainState(ctx, spec.ID)
	switch {
	case err != nil:
		return err
	case !replace && state != "absent":
		return errors.New("a VM with this ID already exists")
	case replace && state != "shut off":
		return errors.New("Shut down the original VM before replacing it.")
	}
	if err := vmConflict(js, spec); err != nil {
		return err
	}
	if !replace {
		names, err := managedVirsh(ctx, "list", "--all", "--name")
		if err != nil {
			return err
		}
		if slices.Contains(strings.Split(string(names), "\n"), spec.Name) {
			return errors.New("VM name " + spec.Name + " already exists on this host")
		}
	}
	if err := managedCapacityAt(ctx, e.stateDir, &spec, js, nil, true); err != nil {
		return err
	}
	nets := make([]protocol.NetworkRegistration, len(spec.NICs))
	for i, nic := range spec.NICs {
		if nets[i], err = managedNetwork(js, nic.NetworkID); err != nil {
			return err
		}
		if bridge := out.CloneBridges[nic.NetworkID]; bridge != "" && nets[i].Source != bridge {
			return errors.New("the shared bridge changed during the copy")
		}
		if err = verifyNetwork(ctx, nets[i]); err != nil {
			return err
		}
	}
	leases, err := managedSanlockVMLeases(ctx, js, spec)
	if err != nil {
		return err
	}
	if err = ensureManagedSanlockVMResources(ctx, leases); err != nil {
		return err
	}
	diskTargets, mediaTarget, driversTarget := managedTargets(spec)
	j := managedJournal{
		Command: protocol.Command{OperationID: operationID, Kind: kind, VM: &spec},
		Result:  protocol.Result{OperationID: operationID, Status: "pending", ObservedAt: time.Now().UTC()},
		Stage:   "defining", Disks: slices.Clone(out.Disks), Targets: diskTargets, MediaTarget: mediaTarget,
		DriversTarget: driversTarget, TPMContainer: out.TPM, BackupRestore: true,
	}
	j.DiskChains = make([][]string, len(out.Disks))
	for i, path := range out.Disks {
		j.DiskChains[i] = []string{path}
	}
	if !replace {
		if j.RestoreWritten, err = restoreWrittenTimes(restoreFiles(out.Disks, out.NVRAM)); err != nil {
			return err
		}
	}
	j.MediaPath, j.DriversPath, err = managedMediaPaths(ctx, js, spec, false)
	if err != nil {
		return err
	}
	j.Domain, err = storageDomainXML(ctx, js, spec, nets, out.Disks, diskTargets, mediaTarget, j.MediaPath, driversTarget, j.DriversPath, out.NVRAM, leases)
	if err != nil {
		return err
	}
	if replace {
		if j.Retained, j.RetainedStorage, j.RetainedFrom, err = e.planRestoreRetained(ctx, js, operationID, spec.ID); err != nil {
			return err
		}
	}
	// A restored VM's next CBT backup must be a full.
	if err = e.bumpDiskGeneration(spec.ID); err != nil {
		return err
	}
	if err = e.save(j); err != nil {
		return err
	}
	return e.finishRestoreDefine(ctx, js, j)
}

// finishRestoreDefine drives a saved definition step to its end: for replace it deletes the
// VM's snapshots and moves its originals into the retained set, each step recorded and safe to
// repeat; then it defines the saved XML unless libvirt already holds it, and observes the VM.
func (e *ManagedEngine) finishRestoreDefine(ctx context.Context, js []managedJournal, j managedJournal) error {
	if len(j.RetainedFrom) != 0 {
		if err := e.retainRestoreOriginals(ctx, js, j); err != nil {
			return err
		}
	}
	if err := e.observer()(ctx, j, "shut off"); err != nil {
		domainPath := filepath.Join(e.stateDir, j.Command.OperationID+".xml")
		if err := atomicWrite(domainPath, j.Domain); err != nil {
			return err
		}
		if _, err := managedVirsh(ctx, "define", domainPath); err != nil {
			return errors.New("Core cannot confirm the VM's settings were saved; check the VM on its host before retrying")
		}
		if err := setAutostart(ctx, j.Command.VM.ID); err != nil {
			return err
		}
		if err := e.observer()(ctx, j, "shut off"); err != nil {
			return err
		}
	}
	if len(j.RetainedFrom) != 0 {
		// Only retire the old definition's checkpoints after the replacement landed.
		if err := e.retireCheckpointMetadata(ctx, j.Command.VM.ID, j.Disks); err != nil {
			return err
		}
	}
	j.Stage = "defined"
	j.Result = protocol.Result{OperationID: j.Command.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}
	return e.save(j)
}

// BuildRestoreAsNewSpec reconstructs a stopped VM definition for restore-as-new:
// new identity, remapped storage, cleared media, and disconnected NICs (none attached).
func BuildRestoreAsNewSpec(captured protocol.VMCreateSpec, req protocol.RestoreAsNewRequest, clusterID, hostID string) (protocol.VMCreateSpec, error) {
	if err := req.Valid(); err != nil {
		return protocol.VMCreateSpec{}, err
	}
	if !uuidPattern.MatchString(req.NewVMID) {
		return protocol.VMCreateSpec{}, errors.New("restored VM ID must be a UUID")
	}
	if req.HostID != "" && req.HostID != hostID {
		return protocol.VMCreateSpec{}, errors.New("restore target host does not match this host")
	}
	if captured.ID == "" || len(captured.Disks) == 0 {
		return protocol.VMCreateSpec{}, errors.New("captured VM specification is incomplete")
	}
	out := captured
	out.ID = req.NewVMID
	out.Name = cmp.Or(req.NewVMName, captured.Name)
	out.Folder = protocol.StorageFolder(out.Name, out.ID)
	out.ClusterID = clusterID
	out.HostID = hostID
	out.Revision = 0
	out.StartAfterCreate = false
	out.Autostart = false
	out.MediaID = ""
	out.DriversMediaID = ""
	out.Devices = nil // a copy never takes the host's hardware
	out.USBDevices = nil
	out.Boot.MediaBootOrder = 0
	// The caller attaches the resolved adapters.
	out.NICs = nil
	out.Disks = restoreDisks(captured.Disks, req.StorageID)
	if err := protocol.ValidateVMSpec(out); err != nil {
		return protocol.VMCreateSpec{}, err
	}
	return out, nil
}

// restoreDisks places every captured disk on storageID, the first bootable if none was.
func restoreDisks(captured []protocol.VMDisk, storageID string) []protocol.VMDisk {
	disks := slices.Clone(captured)
	hasBoot := false
	for i := range disks {
		disks[i].StorageID = storageID
		hasBoot = hasBoot || disks[i].BootOrder > 0
	}
	if !hasBoot && len(disks) > 0 {
		disks[0].BootOrder = 1
	}
	return disks
}

// BuildRestoreReplaceSpec keeps the target identity and advances its revision.
// The caller resolves the recorded adapters, media and devices on this host.
func BuildRestoreReplaceSpec(current, captured protocol.VMCreateSpec, req protocol.RestoreReplaceRequest) (protocol.VMCreateSpec, error) {
	if err := req.Valid(); err != nil {
		return protocol.VMCreateSpec{}, err
	}
	if current.ID == "" || current.ID != req.OriginalVMID {
		return protocol.VMCreateSpec{}, errors.New("original VM identity does not match the replace request")
	}
	if captured.ID != current.ID || len(captured.Disks) == 0 {
		return protocol.VMCreateSpec{}, errors.New("captured VM specification is incomplete")
	}
	out := captured
	out.ID = current.ID
	out.Name = current.Name
	out.Folder = current.Folder
	out.ClusterID = current.ClusterID
	out.HostID = current.HostID
	out.Revision = current.Revision + 1
	out.StartAfterCreate = false
	out.Autostart = false
	out.MediaID = ""
	out.DriversMediaID = ""
	out.Devices, out.USBDevices, out.NICs = nil, nil, nil
	out.Boot.MediaBootOrder = 0
	out.Disks = restoreDisks(captured.Disks, req.StorageID)
	if err := protocol.ValidateVMSpec(out); err != nil {
		return protocol.VMCreateSpec{}, err
	}
	return out, nil
}

// retainedPath is where a replace of operationID sets an original aside: retained/<op>/ beside
// a file, or a volume renamed nex-<id>-k<tag>-<suffix> in its volume group.
func retainedPath(path, operationID string) string {
	if vg, name, ok := lvmVolumeOf(path); ok {
		return lvmVolumePath(vg, lvmVolumeName(lvmVolumeVM(name), "k"+lvmOperationTag(operationID)[:8]+"-"+name[len("nex-")+37:]))
	}
	return filepath.Join(filepath.Dir(path), "retained", operationID, filepath.Base(path))
}

// planRestoreRetained lists the originals a replace of vmID keeps, each with where it goes and
// its storage: every layer of the VM's disks, its variable store and its TPM container.
func (e *ManagedEngine) planRestoreRetained(ctx context.Context, js []managedJournal, operationID, vmID string) (to []string, storage map[string]string, from []string, err error) {
	if retainedSnapshotDeleteRefusal(js, vmID) != nil {
		return nil, nil, nil, errors.New("delete the VM's snapshots before replacing it")
	}
	cur, err := managedCurrent(js, vmID)
	if err != nil {
		return nil, nil, nil, err
	}
	chains, err := e.diskChains(ctx, js, cur)
	if err != nil {
		return nil, nil, nil, err
	}
	storage = map[string]string{}
	add := func(path, storageID string) error {
		if path == "" || slices.Contains(from, path) {
			return nil
		}
		dest := retainedPath(path, operationID)
		if slices.Contains(to, dest) {
			return errors.New("two of the VM's originals would be set aside under one name")
		}
		from, to, storage[dest] = append(from, path), append(to, dest), storageID
		return nil
	}
	disks := cur.Command.VM.Disks
	for i, chain := range chains {
		for _, path := range chain {
			if err := add(path, disks[i].StorageID); err != nil {
				return nil, nil, nil, err
			}
		}
	}
	if len(disks) == 0 {
		return to, storage, from, nil
	}
	domain, err := dumpManagedDomain(ctx, vmID, false)
	if err != nil {
		return nil, nil, nil, errors.New("the VM's current settings cannot be read")
	}
	if nvram := domain.OS.NVRAM.location(); nvram != "" && nvram != firmwareVariablesPath(vmID) {
		if err := add(nvram, disks[0].StorageID); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := add(vmTPMContainer(js, vmID), disks[0].StorageID); err != nil {
		return nil, nil, nil, err
	}
	return to, storage, from, nil
}

// retainRestoreOriginals moves a replaced VM's originals into its retained set, as its journal
// lists them. A move already made is skipped, so an interrupted replace resumes here.
func (e *ManagedEngine) retainRestoreOriginals(ctx context.Context, js []managedJournal, j managedJournal) error {
	vmID := j.Command.VM.ID
	if state, err := ManagedVMState(ctx, vmID); err != nil || state != "shut off" {
		return errors.New("Shut down the original VM before replacing it.")
	}
	if retainedSnapshotDeleteRefusal(js, vmID) != nil {
		return errors.New("delete the VM's snapshots before replacing it")
	}
	if _, err := e.ownedCheckpointNames(ctx, vmID, nil); err != nil {
		return err
	}
	return moveRetained(ctx, j.RetainedFrom, j.Retained)
}

// moveRetained moves each original in from to its place in the retained set, to. A move already
// made is skipped, so an interrupted move resumes.
func moveRetained(ctx context.Context, from, to []string) error {
	if len(from) != len(to) {
		return errors.New("the record of the VM's originals is damaged")
	}
	for i, from := range from {
		to := to[i]
		if moved, err := snapshotLayerExists(ctx, to); err != nil || moved {
			if err != nil {
				return err
			}
			continue
		}
		if present, err := snapshotLayerExists(ctx, from); err != nil || !present {
			return errors.Join(errors.New("the VM's original "+from+" is missing; check the VM on its host"), err)
		}
		if _, _, volume := lvmVolumeOf(to); !volume {
			if err := os.MkdirAll(filepath.Dir(to), 0700); err != nil {
				return err
			}
		}
		if err := renameFirmwareState(ctx, from, to); err != nil {
			return err
		}
		if err := syncFirmwareStateDir(to); err != nil {
			return err
		}
	}
	return nil
}

// RestoreDiscard removes what a restore of operationID wrote once the restore failed. A restore
// as new whose definition step never succeeded is undefined and its journal removed first, so
// a retry finds nothing registered; any other registered restore is never discarded.
func (e *ManagedEngine) RestoreDiscard(ctx context.Context, operationID string, spec protocol.VMCreateSpec) error {
	return e.restoreDiscard(ctx, operationID, spec, nil)
}

// ErrRestoredVMUsed refuses to discard a restored VM that this host may have used.
var ErrRestoredVMUsed = errors.New("the restored VM was used on this host")

// RestoreDiscardUnused is RestoreDiscard for a restore as new whose VM is registered too, provided
// nothing on this host has used it: it is stopped, no other operation names it, and its file disks
// and NVRAM are unchanged since it was defined. A VM that was used, or any on shared LVM, answers
// ErrRestoredVMUsed and stays, with its outputs. kept is the VM the cluster keeps under this ID;
// nothing is removed if its files carry this restore's names.
func (e *ManagedEngine) RestoreDiscardUnused(ctx context.Context, operationID string, spec, kept protocol.VMCreateSpec) error {
	return e.restoreDiscard(ctx, operationID, spec, &kept)
}

func (e *ManagedEngine) restoreDiscard(ctx context.Context, operationID string, spec protocol.VMCreateSpec, kept *protocol.VMCreateSpec) error {
	if e == nil || !protocol.ValidSnapshotOperationID(operationID) || !uuidPattern.MatchString(spec.ID) {
		return errors.New("restore discard arguments are invalid")
	}
	registered := kept != nil
	if registered && strings.HasSuffix(kept.Folder, "-"+vmRestoreTag(spec, operationID)+"-"+spec.ID) {
		return errors.New("the cluster's VM uses this restore's files, so nothing was removed")
	}
	vmLock, err := managedSnapshotOperationLock(ctx, e.stateDir, spec.ID)
	if err != nil {
		return err
	}
	defer managedSnapshotUnlock(vmLock)
	if registered {
		// No start can come between the check that the VM was never used and its removal.
		lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
		if err != nil {
			return err
		}
		defer unlock(lock)
	}
	js, err := e.journals()
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(js, func(j managedJournal) bool { return j.Command.OperationID == operationID }); i >= 0 {
		if err := e.undefineRestore(ctx, js, js[i], spec, registered); err != nil {
			return err
		}
		if js, err = e.journals(); err != nil {
			return err
		}
	}
	out, targets, err := e.restorePlan(js, operationID, spec)
	if err != nil {
		return err
	}
	return removeRestoreOutputs(ctx, out, targets)
}

// undefineRestore removes the VM a restore as new defined, which never started, and then its
// journal, the record that it was registered. A registered VM is removed only when registered is
// set, no other operation on this host names it and its disks and NVRAM are as the restore wrote
// them, so a start outside Nex counts as use too.
func (e *ManagedEngine) undefineRestore(ctx context.Context, js []managedJournal, j managedJournal, spec protocol.VMCreateSpec, registered bool) error {
	if !j.BackupRestore || j.Command.Kind != "vm-create" || j.Command.VM == nil || j.Command.VM.ID != spec.ID || j.Result.Status == "succeeded" && !registered {
		return errors.New("the restored VM is already registered on this host")
	}
	registered = j.Result.Status == "succeeded"
	if registered && slices.ContainsFunc(js, func(other managedJournal) bool {
		return other.Command.OperationID != j.Command.OperationID && migrationJournalVM(other.Command) == spec.ID
	}) {
		return ErrRestoredVMUsed
	}
	if registered {
		var domain managedDomain
		if err := xml.Unmarshal(j.Domain, &domain); err != nil {
			return errors.New("the restore's saved settings cannot be read")
		}
		written, err := restoreWrittenTimes(restoreFiles(j.Disks, domain.OS.NVRAM.location()))
		if err != nil {
			return err
		}
		// A volume keeps no write time, so a copy on shared LVM always counts as used.
		if !slices.EqualFunc(written, j.RestoreWritten, time.Time.Equal) || slices.ContainsFunc(written, time.Time.IsZero) {
			return ErrRestoredVMUsed
		}
	}
	state, err := MigrationDomainState(ctx, spec.ID)
	if err != nil {
		return err
	}
	if state != "absent" {
		if state != "shut off" && registered {
			return ErrRestoredVMUsed
		}
		if state != "shut off" {
			return errors.New("the restored VM is " + state + "; stop it before its restore is removed")
		}
		if _, err := managedVirsh(ctx, "undefine", spec.ID, "--keep-nvram", "--keep-tpm"); err != nil {
			return err
		}
		if state, err := MigrationDomainState(ctx, spec.ID); err != nil || state != "absent" {
			return errors.New("libvirt still holds the restored VM after it was removed")
		}
	}
	if err := os.Remove(e.diskGenerationPath(spec.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(filepath.Join(e.stateDir, j.Command.OperationID+".xml")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(filepath.Join(e.stateDir, j.Command.OperationID+".json"))
}
