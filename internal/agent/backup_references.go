// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Capture only the resources this VM uses, from this host's own records. Missing
// names make matching harder on a new cluster, but never stop the capture.
func backupReferences(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, vm protocol.VMCreateSpec) (*protocol.BackupReferences, []protocol.BackupAdvisory) {
	refs := &protocol.BackupReferences{TagColours: map[string]string{}}
	var notes []protocol.BackupAdvisory
	missing := func(subject string) {
		notes = append(notes, protocol.BackupAdvisory{Code: "references_missing", Subject: subject, Message: "Could not record " + subject + ". Check it when restoring this VM."})
	}
	membership, err := Membership(s)
	if err != nil {
		missing("cluster settings")
	}
	member, _ := clusterMemberByID(membership, vm.HostID)
	for i := range vm.Devices {
		refs.Devices = append(refs.Devices, protocol.BackupDeviceReference{Host: member.Hostname, PCI: &vm.Devices[i]})
	}
	for i := range vm.USBDevices {
		refs.Devices = append(refs.Devices, protocol.BackupDeviceReference{Host: member.Hostname, USB: &vm.USBDevices[i]})
	}
	for _, tag := range vm.Tags {
		if colour := membership.TagColours[tag]; colour != "" {
			refs.TagColours[tag] = colour
		}
	}
	if membership.HA != nil {
		if cover, ok := effectiveClusterHAPolicy(*membership.HA, clusterVMRecord{VMID: vm.ID, Spec: vm}); ok && cover.Source == protocol.HASourceDirect {
			refs.Policies.HA = []string{cover.Policy.Name}
		}
	}

	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		missing("the guest operating system")
	} else {
		refs.DetectedOS = state.VMs[vm.ID].DetectedOS
		if local, ok := state.LocalDetectedOS[vm.ID]; ok && (refs.DetectedOS == nil || local.ObservedAt.After(refs.DetectedOS.ObservedAt)) {
			refs.DetectedOS = &local
		}
	}

	var jobs []protocol.BackupPolicy
	var snapshots []protocol.SnapshotPolicy
	networks, _ := engine.AppliedNetworks()
	if membership.MasterHostID == s.State.HostID {
		jobs, err = ListClusterBackupPolicies(s)
		if err != nil {
			missing("backup policies")
		}
		snapshots, err = ListClusterSnapshotPolicies(s)
		if err != nil {
			missing("snapshot policies")
		}
	} else if replica, err := loadClusterReplicaUnchecked(s); err == nil && replica != nil && replica.Verified && replica.Replica.ClusterID == s.State.ClusterID && replica.Replica.MemberHostID == s.State.HostID && replica.Replica.MasterHostID == membership.MasterHostID {
		networks = append(networks, replica.Replica.Networks...)
		if manifest := replica.Replica.BackupManifest; manifest != nil {
			err = walkClusterBackupAuthorityPages(s, manifest, func(page *protocol.ClusterBackupAuthority) error {
				jobs = append(jobs, page.Definitions...)
				snapshots = append(snapshots, page.SnapshotPolicies...)
				return nil
			})
			if err != nil {
				missing("all backup and snapshot policies")
			}
		}
	} else {
		missing("backup and snapshot policies")
	}
	for _, p := range jobs {
		if !slices.Contains(p.VMIDs, vm.ID) {
			continue
		}
		job := protocol.BackupJobReference{Name: p.Name}
		for i, override := range p.Overrides {
			if override.VMID == vm.ID {
				job.Override = &p.Overrides[i]
				break
			}
		}
		refs.Policies.Backup = append(refs.Policies.Backup, job)
	}
	for _, p := range snapshots {
		if slices.Contains(p.VMIDs, vm.ID) {
			refs.Policies.Snapshot = append(refs.Policies.Snapshot, p.Name)
		}
	}

	deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		missing("network, storage and media names")
		return refs, notes
	}
	for _, id := range deps.NetworkIDs {
		i := slices.IndexFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == id && !n.Tombstone })
		if i < 0 {
			missing("a network name")
			continue
		}
		n := networks[i]
		if n.Private != nil {
			n.MTU = n.Private.MTU
		}
		refs.Networks = append(refs.Networks, protocol.BackupNetworkReference{ID: id, Name: n.Name, Kind: n.Kind, Source: n.Source, Uplink: n.Uplink, VLAN: n.VLAN, MTU: n.MTU})
	}
	storage, _ := engine.AppliedStorage()
	for _, id := range deps.StorageIDs {
		i := slices.IndexFunc(storage, func(r protocol.StorageRegistration) bool { return r.ID == id && !r.Tombstone })
		if i < 0 {
			missing("a storage name")
			continue
		}
		refs.Storages = append(refs.Storages, protocol.BackupStorageReference{ID: id, Name: storage[i].Name, Kind: storage[i].StorageKind()})
	}
	if len(deps.MediaIDs) != 0 {
		media, _ := hostMedia(ctx, s, storage)
		for _, id := range deps.MediaIDs {
			i := slices.IndexFunc(media, func(m protocol.Media) bool { return m.ID == id })
			if i < 0 {
				missing("a disc name")
				continue
			}
			refs.Media = append(refs.Media, protocol.BackupMediaReference{ID: id, Name: media[i].Name})
		}
	}
	return refs, notes
}
