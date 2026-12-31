// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The logical volumes of a shared LVM repository; tests replace both.
var (
	listSharedLVMVolumeDetails = vmhost.ListSharedLVMVolumeDetails
	removeSharedLVMVolume      = vmhost.RemoveSharedLVMVolume
)

// executeStorageVolumes lists or deletes the logical volumes of a shared LVM repository on the
// cluster master, the one host holding every cluster VM record. A volume is deleted only when
// it is classified again, under the cluster VM lock, as owned by nothing.
func executeStorageVolumes(ctx context.Context, s *Store, storage protocol.StorageRegistration, req protocol.StorageFilesRequest) (protocol.StorageFilesResult, error) {
	var out protocol.StorageFilesResult
	if !protocol.IsSharedLVM(storage) {
		return out, errors.New("only shared iSCSI storage has volumes")
	}
	clusterPeerMu.Lock()
	peer, err := storageVolumesMaster(s, req.Action == "delete-volume")
	clusterPeerMu.Unlock()
	if err != nil {
		return out, err
	}
	// The manifest writer never does LUN I/O under clusterVMMu, so the manifest is read before it.
	manifest, manifestErr := readClusterStorageManifest(ctx, storage.Source.ISCSI.VolumeGroup)
	if req.Action == "volumes" {
		volumes, group, err := listSharedLVMVolumeDetails(ctx, storage)
		if err != nil {
			return out, err
		}
		restoreAdmissionMu.Lock()
		defer restoreAdmissionMu.Unlock()
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		vms, held, err := loadStorageVolumeOwners(s, peer.Membership)
		if err != nil {
			return out, err
		}
		out.Volumes = classifySharedVolumes(volumes, vms, held, manifest, manifestErr, membersUnsure(s, peer, vms), storage.ID)
		out.VolumeGroup = &group
		return out, nil
	}
	// The locks are held through the removal, so neither an import, restore or clone recording a VM
	// for this volume nor a handoff of the master's authority can come between the verdict and lvremove.
	restoreAdmissionMu.Lock()
	defer restoreAdmissionMu.Unlock()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	if peer, err = storageVolumesMaster(s, true); err != nil {
		return out, err
	}
	vms, held, err := loadStorageVolumeOwners(s, peer.Membership)
	if err != nil {
		return out, err
	}
	// The owner follows from the name; the removal itself refuses a volume active here and
	// reports one already gone.
	volume := vmhost.SharedLVMVolume{Name: req.Path, VMID: vmhost.SharedLVMVolumeVMID(req.Path), Kind: vmhost.SharedLVMVolumeKind(req.Path)}
	verdict := classifySharedVolumes([]vmhost.SharedLVMVolume{volume}, vms, held, manifest, manifestErr, membersUnsure(s, peer, vms), storage.ID)[0]
	if !verdict.Deletable {
		return out, errors.New("cannot delete " + req.Path + ": " + verdict.Reason)
	}
	absent, err := removeSharedLVMVolume(ctx, storage, req.Path)
	if err != nil {
		return out, err
	}
	out.Status = "succeeded"
	if absent {
		out.Status = "absent"
	}
	return out, nil
}

// storageVolumesMaster refuses a host that is not the cluster master; the caller holds clusterPeerMu.
func storageVolumesMaster(s *Store, writable bool) (clusterPeerState, error) {
	state, err := loadClusterPeer(s)
	if err != nil {
		return state, err
	}
	if state.Membership.MasterHostID != s.State.HostID {
		return state, errors.New("volume operations require the cluster master")
	}
	if writable {
		return state, clusterAuthorityWritable(state)
	}
	return state, nil
}

// unansweredMember names a ready member the master is not hearing from, or whose VM report is
// behind, unless an operator confirmed it powered off and it has not answered since. Its VMs
// may be newer than its last report, so while it is silent no volume can be proven unowned.
// The caller holds clusterVMMu.
func unansweredMember(s *Store, peer clusterPeerState, vms clusterVMState) string {
	for _, member := range reportingMembers(s, peer, vms) {
		if _, silent := peer.SilentSince[member.HostID]; silent || member.ReplicaAckExcluded {
			return cmp.Or(member.Hostname, member.HostID)
		}
	}
	return ""
}

// reportingMembers are the ready members besides the master, without those an operator confirmed
// powered off that have not answered since. The caller holds clusterVMMu.
func reportingMembers(s *Store, peer clusterPeerState, vms clusterVMState) []protocol.ClusterMember {
	var members []protocol.ClusterMember
	for _, member := range peer.Membership.Members {
		_, off := vms.PoweredOff[member.HostID]
		off = off && !clusterHostPoweredOffInvalidatedLocked(s, member.HostID)
		if member.HostID != peer.Membership.MasterHostID && member.Status == "ready" && !off {
			members = append(members, member)
		}
	}
	return members
}

// unreportedClones says which ready member the master does not know the unfinished clones and
// restores of, or "". The claims it accepted from its members are lost when Core restarts, so each
// member must have reported since, for the current membership. The caller holds clusterVMMu.
func unreportedClones(s *Store, peer clusterPeerState, vms clusterVMState) string {
	runner, running := storeRunners.Load(s.dir)
	for _, member := range reportingMembers(s, peer, vms) {
		name := cmp.Or(member.Hostname, member.HostID)
		reported := false
		if running {
			_, reported = runner.(*storeRunnerRegistration).inventories.Load(member.HostID)
		}
		inventory := vms.Inventory[member.HostID]
		if !reported || inventory.Generation != peer.Membership.Generation {
			return "host " + name + " has not reported its VMs yet. Try again in a minute."
		}
		if inventory.CloneVMs == nil {
			return "host " + name + " has not reported its unfinished clones. Check its clones in Activity, then try again."
		}
	}
	return ""
}

// membersUnsure says why the members' reports do not prove a volume unowned, or "".
func membersUnsure(s *Store, peer clusterPeerState, vms clusterVMState) string {
	if silent := unansweredMember(s, peer, vms); silent != "" {
		return "cluster member " + silent + " is not answering"
	}
	return unreportedClones(s, peer, vms)
}

// loadStorageVolumeOwners reads the cluster VM records and the VMs whose volumes an unfinished
// restore, clone or incoming cross-site move is writing before the VM is recorded; the caller holds
// restoreAdmissionMu and clusterVMMu. A record that cannot be read is not evidence that nothing owns a volume, so it
// is refused.
func loadStorageVolumeOwners(s *Store, membership protocol.ClusterMembership) (clusterVMState, map[string]bool, error) {
	if _, err := os.Stat(clusterVMFile(s)); err != nil {
		return clusterVMState{}, nil, errors.New("the cluster VM inventory is not available on this host")
	}
	vms, err := loadClusterVMs(s)
	if err != nil {
		return vms, nil, errors.New("the cluster VM inventory cannot be read")
	}
	held, err := unfinishedVMs(s, membership, vms)
	if err != nil {
		return vms, nil, err
	}
	for key, accepted := range restoreClaimsAccepted {
		if strings.HasPrefix(key, s.dir+"\x00") {
			held[accepted.claim.VMID] = true
		}
	}
	clusterCrossSiteMu.Lock()
	incoming, err := loadCrossSiteIncomingLocked(s)
	clusterCrossSiteMu.Unlock()
	if err != nil {
		return vms, nil, err
	}
	for _, in := range incoming.Transfers {
		if in.Stage == crossSiteReserved || in.Stage == crossSiteCommitting {
			held[in.VMID] = true
		}
	}
	return vms, held, nil
}

var errClonesUnread = errors.New("Nex cannot read an unfinished clone on this host, so it cannot tell which files a VM needs. Check the clone in Activity, then try again.")

// unfinishedVMs are the VMs an unfinished backup, restore or clone still needs. A stopped run no
// longer needs a VM deleted on the host that runs it, where that ID can never be defined again, nor
// any VM once that host was ejected: nothing there can finish it for this cluster.
// The caller holds restoreAdmissionMu and clusterVMMu.
func unfinishedVMs(s *Store, membership protocol.ClusterMembership, vms clusterVMState) (map[string]bool, error) {
	held := map[string]bool{}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return nil, err
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for _, run := range runs {
		if backupRunSettled(run.Status) {
			continue
		}
		if member, known := clusterMemberByID(membership, run.HostID); run.Status == "needs_attention" && known && member.Status == "ejected" {
			continue
		}
		for _, id := range []string{run.VMID, run.NewVMID} {
			deleted := false
			if run.Status == "needs_attention" && run.HostID == s.State.HostID {
				if deleted, err = engine.VMDeleted(id); err != nil {
					return nil, err
				}
			} else if run.Status == "needs_attention" {
				deleted = slices.Contains(vms.Inventory[run.HostID].Deleted, id)
			}
			if !deleted {
				held[id] = true
			}
		}
	}
	// A clone holds its new VM's ID by its claim on the host that writes it: this one, or a member
	// that reported it.
	clones, err := readCloneClaims(s)
	if err != nil {
		return nil, errClonesUnread
	}
	for _, clone := range clones {
		held[clone.Spec.ID] = true
	}
	for host, inventory := range vms.Inventory {
		if host == s.State.HostID || !restoreHostCurrent(membership, host) {
			continue
		}
		for _, id := range inventory.CloneVMs {
			held[id] = true
		}
	}
	return held, nil
}

// classifySharedVolumes names what owns each volume; held are the VMs of unfinished operations
// and unsure why the members' reports prove nothing (membersUnsure). Only a volume nothing in this
// cluster claims is deletable, only while every member answers and has reported, and a Nex VM volume only when the recovery record
// could be read.
func classifySharedVolumes(volumes []vmhost.SharedLVMVolume, vms clusterVMState, held map[string]bool, manifest *vmhost.SharedLVMManifest, manifestErr error, unsure string, storageID ...string) []protocol.StorageVolume {
	repoID := ""
	if len(storageID) > 0 {
		repoID = storageID[0]
	}
	type vmOwner struct{ name, hostID string }
	owners := map[string]vmOwner{}
	// A VM a host reports owns its volumes before the master seeds its owner record.
	for _, inventory := range vms.Inventory {
		for _, spec := range inventory.VMs {
			owners[spec.ID] = vmOwner{spec.Name, inventory.HostID}
		}
	}
	for id, record := range vms.VMs {
		owners[id] = vmOwner{record.Spec.Name, record.HostID}
	}
	awaiting := map[string]string{}
	if manifest != nil {
		for _, vm := range manifest.VMs {
			awaiting[vm.Spec.ID] = vm.Spec.Name
		}
	}
	out := make([]protocol.StorageVolume, 0, len(volumes))
	for _, v := range volumes {
		volume := protocol.StorageVolume{Name: v.Name, Size: v.Size, ActiveLocal: v.ActiveLocal, Kind: v.Kind, VMID: v.VMID}
		owner, owned := owners[v.VMID]
		switch {
		case v.Name == vmhost.SharedLVMManifestVolume:
			volume.Owner, volume.Reason = "metadata", "Nex recovery metadata"
		case v.Name == "lvmlock":
			volume.Owner, volume.Reason = "metadata", "the volume group's lock leases"
		case v.Kind == "detached_disk":
			volume.Owner = "detached"
		case v.VMID == "":
			volume.Owner = "foreign"
		case owned:
			volume.Owner, volume.VMName, volume.HostID, volume.Reason = "vm", owner.name, owner.hostID, "owned by VM "+owner.name
		default:
			name, pending := awaiting[v.VMID]
			switch {
			case held[v.VMID]:
				volume.Owner, volume.Reason = "operation", "an unfinished clone, restore, replacement or incoming move uses this volume"
			case pending:
				volume.Owner, volume.VMName, volume.Reason = "awaiting_import", name, "this VM can be imported from the recovery record"
			default:
				volume.Owner = "none"
			}
		}
		if volume.Owner == "none" || volume.Owner == "foreign" || volume.Owner == "detached" {
			switch {
			case v.ActiveLocal:
				volume.Reason = "active on the cluster master"
			case volume.Owner == "none" && manifestErr != nil:
				volume.Reason = "the recovery record cannot be read"
			case unsure != "":
				volume.Reason = unsure
			case volume.Owner == "detached" && detachedVolumeClaimed(vms, repoID, v.Name):
				volume.Reason = "detached disk is reserved by a pending disk operation"
			default:
				volume.Deletable = true
			}
		}
		out = append(out, volume)
	}
	return out
}
