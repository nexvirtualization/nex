// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// snapshotCloneRepository stands in for the repository and recovery point BuildRestoreAsNewSpec
// validates: a clone is registered through the restore-as-new path, and its point is a snapshot,
// not a backup.
const snapshotCloneRepository = "snapshot-clone"

// SnapshotClonePlan is what a clone of one snapshot point reads on the source's host before any
// byte is copied: the VM's definition at the point and, for each of its disks, the images that
// hold the disk's content at the point.
type SnapshotClonePlan struct {
	Spec protocol.VMCreateSpec
	// Disks lists, in the order of Spec.Disks, each disk's chain at the point, head first, with
	// each layer's size. Each layer is one the point keeps read-only, so reading it never disturbs
	// a running source.
	Disks    [][]MigrationDiskLayer
	firmware []managedSnapshotFirmwareArtifact
	sourceVM string
}

// layerBytes is the size of one image of a chain: a file's length, or a volume's.
var layerBytes = func(path string) (int64, error) {
	if _, _, volume := lvmVolumeOf(path); volume {
		f, err := openVolume(path, os.O_RDONLY)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		return f.Seek(0, io.SeekEnd)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return 0, errors.New("image " + path + " is missing or not a regular file")
	}
	return info.Size(), nil
}

// PlanSnapshotClone finds each disk's content at the point from the chain its settled capture
// recorded and libvirt's verified snapshot metadata. It changes nothing.
func (e *ManagedEngine) PlanSnapshotClone(ctx context.Context, target protocol.ClusterVMSnapshot) (SnapshotClonePlan, error) {
	if e == nil || target.Valid() != nil {
		return SnapshotClonePlan{}, errors.New("snapshot clone arguments are invalid")
	}
	js, err := e.journals()
	if err != nil {
		return SnapshotClonePlan{}, errors.New("managed snapshot journal is unavailable")
	}
	source, err := e.snapshotRevertSource(js, target)
	if err != nil || source.Command.VM == nil || source.Snapshot == nil {
		return SnapshotClonePlan{}, errors.New("snapshot has no settled local capture to clone")
	}
	if err = e.HoldCloneSource(ctx, target.VMID); err != nil {
		return SnapshotClonePlan{}, err
	}
	defer e.ReleaseCloneSource(ctx, target.VMID)
	effective, err := e.frozenSnapshotDisks(ctx, js, source)
	if err != nil {
		return SnapshotClonePlan{}, err
	}
	spec := *source.Command.VM
	disks := make([][]MigrationDiskLayer, len(spec.Disks))
	for i, disk := range effective {
		if disk.Source == "" {
			return SnapshotClonePlan{}, errors.New("the snapshot did not capture disk " + disk.Target)
		}
		chain, err := observeManagedDiskChain(ctx, disk.Source)
		if err != nil {
			return SnapshotClonePlan{}, fmt.Errorf("cannot read the chain of disk %s at the point: %w", disk.Target, err)
		}
		for _, path := range chain {
			bytes, err := layerBytes(path)
			if err != nil {
				return SnapshotClonePlan{}, fmt.Errorf("disk %s: %w", disk.Target, err)
			}
			disks[i] = append(disks[i], MigrationDiskLayer{Path: path, Bytes: bytes})
		}
	}
	return SnapshotClonePlan{Spec: spec, Disks: disks, firmware: source.Snapshot.Firmware, sourceVM: target.VMID}, nil
}

func (e *ManagedEngine) frozenSnapshotDisks(ctx context.Context, js []managedJournal, source managedJournal) ([]managedSnapshotDiskObservation, error) {
	if _, err := e.verifiedSnapshotRevertTargetDigest(ctx, js, source); err != nil {
		return nil, err
	}
	native, _, err := readManagedNativeSnapshotXML(ctx, source.Command.VM.ID, managedSnapshotNativeName(source.Command.OperationID))
	if err != nil {
		return nil, errors.New("the snapshot's native metadata cannot be read: " + err.Error())
	}
	// The capture recorded each disk's real target: a disk added or removed since creation
	// leaves the definition's positional names different from the domain's.
	if len(source.Snapshot.Before.Disks) != len(source.Command.VM.Disks) {
		return nil, errors.New("the snapshot's capture does not list its disks")
	}
	// A delete that merged a layer away leaves the point naming the layer below; the effective
	// target follows that and refuses any chain the capture did not record.
	effective, err := effectiveSnapshotTarget(ctx, source.Snapshot.Before, []byte(native.savedDefinition()))
	if err != nil {
		return nil, err
	}
	return effective.Disks, nil
}

// SnapshotCloneSpec derives, on the host that registers the clone, the stopped VM it registers from
// the source's definition at the point, and proves this host's storage has room for it, and for
// incoming, the bytes by storage the copy takes there on its way, and the host can run the VM. It
// changes nothing.
func (e *ManagedEngine) SnapshotCloneSpec(ctx context.Context, source protocol.VMCreateSpec, req protocol.SnapshotCloneRequest, clusterID, hostID string, incoming map[string]uint64) (protocol.VMCreateSpec, error) {
	if e == nil || req.Valid() != nil {
		return protocol.VMCreateSpec{}, errors.New("snapshot clone arguments are invalid")
	}
	js, err := e.journals()
	if err != nil {
		return protocol.VMCreateSpec{}, errors.New("managed journal is unavailable")
	}
	spec, err := BuildSnapshotCloneSpec(source, req, clusterID, hostID)
	if err != nil {
		return spec, err
	}
	if err = shapeCloneSpec(js, &spec, source.NICs, req.NetworkIDs); err != nil {
		return spec, err
	}
	if err = e.cloneTargetAbsent(ctx, js, spec); err != nil {
		return spec, err
	}
	targets, _, err := managedDiskPlan(js, spec)
	if err != nil {
		return spec, err
	}
	for _, t := range targets {
		if _, _, err = managedStorageByID(ctx, js, t.ID, t.Bytes+incoming[t.ID]); err != nil {
			return spec, err
		}
	}
	return spec, e.managedCapacity(ctx, spec, js)
}

// BuildSnapshotCloneSpec is the clone's definition as BuildRestoreAsNewSpec makes it, before
// SnapshotCloneSpec fits it to the host: its identity, name, host and the storage of each disk.
func BuildSnapshotCloneSpec(source protocol.VMCreateSpec, req protocol.SnapshotCloneRequest, clusterID, hostID string) (protocol.VMCreateSpec, error) {
	return BuildRestoreAsNewSpec(source, protocol.RestoreAsNewRequest{
		RepositoryID: snapshotCloneRepository, RecoveryPointID: snapshotCloneRepository,
		NewVMID: req.NewVMID, NewVMName: req.NewVMName, StorageID: req.StorageID, HostID: hostID,
	}, clusterID, hostID)
}

// SnapshotCloneIncoming is where a clone's copy waits on the host that registers it until it is
// written as the clone's disks: each disk's chain, head first, on the storage that disk goes to,
// as files of a folder of its own or as volumes, named after the clone and operationID. layers is
// each disk's chain length. It changes nothing.
func (e *ManagedEngine) SnapshotCloneIncoming(clone protocol.VMCreateSpec, operationID string, layers []int) ([][]string, error) {
	js, err := e.journals()
	if err != nil {
		return nil, errors.New("managed journal is unavailable")
	}
	if len(layers) != len(clone.Disks) {
		return nil, errors.New("the copy does not list the clone's disks")
	}
	tag := "c" + lvmOperationTag(clone.HostID + "/" + operationID)[:8]
	folder := protocol.TaggedStorageFolder(protocol.StorageFolder(clone.Name, clone.ID), tag)
	paths := make([][]string, len(clone.Disks))
	for i, disk := range clone.Disks {
		s, err := managedStorage(js, disk.StorageID)
		if err != nil {
			return nil, err
		}
		t, err := managedStorageTarget(&s, folder)
		if err != nil {
			return nil, err
		}
		if layers[i] < 1 || layers[i] > maxManagedDiskChain {
			return nil, fmt.Errorf("a disk's image chain has between 1 and %d layers, not %d", maxManagedDiskChain, layers[i])
		}
		for k := range layers[i] {
			name := "disk" + strconv.Itoa(i) + "-" + strconv.Itoa(k)
			if t.VolumeGroup != "" {
				paths[i] = append(paths[i], lvmVolumePath(t.VolumeGroup, lvmVolumeName(clone.ID, tag+"-"+name)))
			} else {
				paths[i] = append(paths[i], filepath.Join(t.Dir, name+".qcow2"))
			}
		}
	}
	return paths, nil
}

// cloneTargetAbsent refuses a name or identity the host already has, before any copy.
func (e *ManagedEngine) cloneTargetAbsent(ctx context.Context, js []managedJournal, spec protocol.VMCreateSpec) error {
	if err := vmConflict(js, spec); err != nil {
		return err
	}
	names, err := managedVirsh(ctx, "list", "--all", "--name")
	if err != nil {
		return err
	}
	for _, name := range strings.Split(string(names), "\n") {
		if name == spec.Name {
			return errors.New("VM name " + spec.Name + " already exists on this host")
		}
	}
	return nil
}

// StageSnapshotCloneFirmware writes the point's NVRAM and TPM state into dir, which is empty and
// private to this clone, as a restore reads them: the raw variable store and an archive of the TPM
// state. The disks are never staged: a clone reads them where the point keeps them.
func (e *ManagedEngine) StageSnapshotCloneFirmware(ctx context.Context, plan SnapshotClonePlan, dir string) ([]protocol.BackupFirmwareArtifact, error) {
	if e == nil || !filepath.IsAbs(dir) {
		return nil, errors.New("snapshot clone staging arguments are invalid")
	}
	if err := e.HoldCloneSource(ctx, plan.sourceVM); err != nil {
		return nil, err
	}
	defer e.ReleaseCloneSource(ctx, plan.sourceVM)
	return stageFirmware(ctx, dir, plan.firmware, true)
}

// HoldCloneSource makes the source VM's disk layers readable while a clone reads them. Shared
// LVM keeps a stopped VM's volumes inactive, so its chain cannot even be opened until they are
// activated; a running VM already holds them. ReleaseCloneSource gives them back, also on a later
// drive of the clone than the one that held them.
func (e *ManagedEngine) HoldCloneSource(ctx context.Context, vmID string) error {
	if state, err := ManagedVMState(ctx, vmID); err == nil && state != "running" {
		return e.activateStoppedVM(ctx, vmID)
	}
	return nil
}

// ReleaseCloneSource gives back the volumes HoldCloneSource took for a stopped VM.
func (e *ManagedEngine) ReleaseCloneSource(ctx context.Context, vmID string) {
	if state, err := ManagedVMState(ctx, vmID); err == nil && state != "running" {
		e.releaseVMVolumes(ctx, vmID)
	}
}
