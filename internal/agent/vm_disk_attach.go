// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// ClusterDetachedDiskClaim reserves one detached disk on the cluster master while a VM
// update is pending, preventing concurrent attach or deletion.
type ClusterDetachedDiskClaim struct {
	StorageID  string `json:"storage_id"`
	DetachedID string `json:"detached_id"`
}

var (
	inspectDetachedDiskForStorage = vmhost.InspectDetachedDiskForStorage
	listDetachedSharedLVMDisks    = vmhost.ListDetachedSharedLVMDisks
	listDetachedFilesystemDisks   = vmhost.ListDetachedFilesystemDisks
)

func detachedDiskClaim(state clusterVMState, previous *protocol.VMCreateSpec, detach *protocol.VMDiskDetachRequest, attach *protocol.VMDiskAttachRequest) (*ClusterDetachedDiskClaim, error) {
	if previous == nil && (attach != nil || detach != nil) {
		return nil, errors.New("disk operations require the previous VM definition")
	}
	var claim ClusterDetachedDiskClaim
	switch {
	case attach != nil:
		claim = ClusterDetachedDiskClaim{StorageID: attach.StorageID, DetachedID: attach.DetachedID}
	case detach != nil:
		idx := slices.IndexFunc(previous.Disks, func(d protocol.VMDisk) bool { return d.Name == detach.DiskName })
		if idx < 0 {
			return nil, errors.New("disk to detach is missing from the previous VM definition")
		}
		claim = ClusterDetachedDiskClaim{StorageID: previous.Disks[idx].StorageID, DetachedID: detach.DetachedID}
	default:
		return nil, nil
	}
	if holder, busy := clusterDetachedDiskClaimed(state, claim.StorageID, claim.DetachedID, previous.ID); busy {
		return nil, fmt.Errorf("detached disk %s is reserved by a pending operation on VM %s", claim.DetachedID, holder)
	}
	return &claim, nil
}

func clusterDetachedDiskClaimed(state clusterVMState, storageID, detachedID, excludeVMID string) (string, bool) {
	for vmID, record := range state.VMs {
		if vmID == excludeVMID || record.PendingUpdate == nil || record.PendingUpdate.DetachedClaim == nil {
			continue
		}
		c := record.PendingUpdate.DetachedClaim
		if c.DetachedID == detachedID && (storageID == "" || c.StorageID == storageID) {
			return vmID, true
		}
	}
	return "", false
}

func detachedVolumeClaimed(vms clusterVMState, storageID, volumeName string) bool {
	id, ok := vmhost.DetachedDiskIDFromVolumeName(volumeName)
	if !ok {
		return false
	}
	_, claimed := clusterDetachedDiskClaimed(vms, storageID, id, "")
	return claimed
}

// ClusterVMDiskCommand translates disk migration, detach and attach into a revisioned
// vm-update carrying the original OperationID and DiskDetach/DiskAttach payload, for both
// local-only and shared-storage VMs. Redelivered operations reuse the exact journaled command.
func ClusterVMDiskCommand(ctx context.Context, s *Store, cmd protocol.Command) (protocol.Command, error) {
	if cmd.Kind != "vm-disk-migrate" && cmd.Kind != "vm-disk-detach" && cmd.Kind != "vm-disk-attach" {
		return cmd, nil
	}
	if err := vmhost.ValidateManagedCommand(cmd); err != nil {
		return cmd, err
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if journaled, ok := engine.JournaledCommand(cmd.OperationID); ok {
		if cmd.DiskDetach != nil && journaled.Kind == "vm-update" && journaled.VM != nil && reflect.DeepEqual(journaled.DiskDetach, cmd.DiskDetach) {
			return journaled, nil
		}
		if cmd.Kind == "vm-disk-attach" && journaled.Kind == "vm-update" && journaled.VM != nil && reflect.DeepEqual(journaled.DiskAttach, cmd.DiskAttach) {
			return journaled, nil
		}
		return cmd, errors.New("operation ID already belongs to different input")
	}
	if cmd.DiskDetach != nil {
		req := *cmd.DiskDetach
		cur, err := engine.VMDefinition(req.VMID)
		if err != nil {
			return cmd, err
		}
		if cur.ClusterID != req.ClusterID || cur.HostID != req.HostID {
			return cmd, errors.New("VM cluster or host does not match this host's record")
		}
		if req.ExpectedRevision != nil && *req.ExpectedRevision != cur.Revision {
			return cmd, fmt.Errorf("VM definition revision %d is not current; refresh the VM and edit again", *req.ExpectedRevision+1)
		}
		idx := slices.IndexFunc(cur.Disks, func(d protocol.VMDisk) bool { return d.Name == req.DiskName })
		if idx < 0 {
			return cmd, fmt.Errorf("disk %s not found on VM", req.DiskName)
		}
		next := cur
		if req.DestinationStorageID != "" {
			if cur.Disks[idx].StorageID == req.DestinationStorageID {
				return cmd, errors.New("choose another storage repository")
			}
			next.Disks = slices.Clone(cur.Disks)
			next.Disks[idx].StorageID = req.DestinationStorageID
		} else {
			next.Disks = make([]protocol.VMDisk, 0, len(cur.Disks)-1)
			next.Disks = append(next.Disks, cur.Disks[:idx]...)
			next.Disks = append(next.Disks, cur.Disks[idx+1:]...)
			hasBoot := next.Boot.MediaBootOrder > 0
			for _, d := range next.Disks {
				if d.BootOrder > 0 {
					hasBoot = true
					break
				}
			}
			if !hasBoot {
				if len(next.Disks) == 0 {
					next.Boot.MediaBootOrder = 1
				} else {
					return cmd, errors.New("assign a boot order to another disk or the install media before detaching this disk")
				}
			}
		}
		next.Revision = cur.Revision + 1
		next.StartAfterCreate = false
		detachCopy := req
		update := protocol.Command{OperationID: cmd.OperationID, Kind: "vm-update", VM: &next, DiskDetach: &detachCopy}
		if err := vmhost.ValidateManagedCommand(update); err != nil {
			return cmd, err
		}
		return update, nil
	}
	req := *cmd.DiskAttach
	cur, err := engine.VMDefinition(req.VMID)
	if err != nil {
		return cmd, err
	}
	if cur.ClusterID != req.ClusterID || cur.HostID != req.HostID {
		return cmd, errors.New("VM cluster or host does not match this host's record")
	}
	if req.ExpectedRevision != nil && *req.ExpectedRevision != cur.Revision {
		return cmd, fmt.Errorf("VM definition revision %d is not current; refresh the VM and edit again", *req.ExpectedRevision+1)
	}
	if len(cur.Disks) >= 8 {
		return cmd, errors.New("a VM allows at most 8 disks")
	}
	if slices.ContainsFunc(cur.Disks, func(d protocol.VMDisk) bool { return d.Name == req.Name }) {
		return cmd, errors.New("disk names must be unique within a VM")
	}
	if req.BootOrder > 0 && (cur.Boot.MediaBootOrder == req.BootOrder || slices.ContainsFunc(cur.Disks, func(d protocol.VMDisk) bool { return d.BootOrder == req.BootOrder })) {
		return cmd, errors.New("boot order values must be unique across disks and the install media")
	}
	registrations, checks := engine.AppliedStorage()
	if !managedVMChecksReady(checks) {
		return cmd, errors.New("managed storage state is unavailable")
	}
	storageIdx := slices.IndexFunc(registrations, func(r protocol.StorageRegistration) bool {
		return r.ID == req.StorageID && r.ClusterID == req.ClusterID && !r.Tombstone
	})
	if storageIdx < 0 {
		return cmd, errors.New("storage is not registered on this host")
	}
	storage := registrations[storageIdx]
	inspected, err := inspectDetachedDiskForStorage(ctx, storage, req.DetachedID, req.SourceIdentity)
	if err != nil {
		return cmd, err
	}
	next := cur
	next.Disks = append(slices.Clone(cur.Disks), protocol.VMDisk{
		StorageID: req.StorageID,
		Name:      req.Name,
		SizeGiB:   inspected.SizeGiB,
		Bus:       req.Bus,
		Thin:      !protocol.IsSharedLVM(storage),
		BootOrder: req.BootOrder,
	})
	next.Revision = cur.Revision + 1
	next.StartAfterCreate = false
	attachCopy := req
	update := protocol.Command{OperationID: cmd.OperationID, Kind: "vm-update", VM: &next, DiskAttach: &attachCopy}
	if err := vmhost.ValidateManagedCommand(update); err != nil {
		return cmd, err
	}
	return update, nil
}

func executeDetachedDisks(ctx context.Context, s *Store, storage protocol.StorageRegistration) (protocol.StorageFilesResult, error) {
	var out protocol.StorageFilesResult
	shared := protocol.IsClusterSharedStorage(storage)
	var peer clusterPeerState
	if shared {
		clusterPeerMu.Lock()
		var err error
		peer, err = storageVolumesMaster(s, false)
		clusterPeerMu.Unlock()
		if err != nil {
			return out, errors.New("detached disk discovery on shared storage requires the cluster master")
		}
	}
	var disks []protocol.StorageDetachedDisk
	var err error
	var root string
	if protocol.IsSharedLVM(storage) {
		disks, err = listDetachedSharedLVMDisks(ctx, storage)
		if err != nil {
			return out, err
		}
	} else {
		root, _, err = validatedStorageFilesRoot(ctx, s, storage, "")
		if err != nil {
			return out, err
		}
		disks, err = listDetachedFilesystemDisks(ctx, storage, root)
		if err != nil {
			return out, err
		}
	}
	if shared {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		if _, err := os.Stat(clusterVMFile(s)); err != nil {
			return out, errors.New("the cluster VM inventory is not available on this host")
		}
		vms, err := loadClusterVMs(s)
		if err != nil {
			return out, errors.New("the cluster VM inventory cannot be read")
		}
		silent := unansweredMember(s, peer, vms)
		for i := range disks {
			if !disks[i].Attachable {
				continue
			}
			if silent != "" {
				disks[i].Attachable = false
				disks[i].Reason = "cluster member " + silent + " is not answering"
				continue
			}
			if holder, claimed := clusterDetachedDiskClaimed(vms, storage.ID, disks[i].ID, ""); claimed {
				disks[i].Attachable = false
				disks[i].Reason = "detached disk is reserved by a pending disk operation on VM " + holder
			}
		}
	} else {
		claimed, claimErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).ClaimedDetachedDiskPaths()
		if claimErr != nil {
			return out, errors.New("managed VM state is unavailable")
		}
		for i := range disks {
			if !disks[i].Attachable {
				continue
			}
			if claimed[vmhost.DetachedDiskFilePath(root, disks[i].ID)] {
				disks[i].Attachable = false
				disks[i].Reason = "detached disk is claimed by an in-progress VM operation"
			}
		}
	}
	out.DetachedDisks = disks
	return out, nil
}
