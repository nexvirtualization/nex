// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"maps"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func sharedJournalsOf(js []managedJournal) []*managedJournal {
	if len(js) == 0 {
		return nil
	}
	out := make([]*managedJournal, len(js))
	for i := range js {
		out[i] = &js[i]
	}
	return out
}

func copyJournalsFromShared(js []*managedJournal) []managedJournal {
	out := make([]managedJournal, len(js))
	for i, j := range js {
		out[i] = deepCopy(*j)
	}
	return out
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneTimePtr(p *time.Time) *time.Time {
	return clonePtr(p)
}

func cloneStorageSource(s protocol.StorageSource) protocol.StorageSource {
	s.NFS = clonePtr(s.NFS)
	s.ZFS = clonePtr(s.ZFS)
	s.SMB = clonePtr(s.SMB)
	s.ISCSI = clonePtr(s.ISCSI)
	return s
}

func cloneStorageIdentity(id protocol.StorageIdentity) protocol.StorageIdentity {
	id.Local = clonePtr(id.Local)
	id.NFS = clonePtr(id.NFS)
	id.ZFS = clonePtr(id.ZFS)
	id.SMB = clonePtr(id.SMB)
	id.ISCSI = clonePtr(id.ISCSI)
	return id
}

func cloneZFSPoolStatus(p *protocol.ZFSPoolStatus) *protocol.ZFSPoolStatus {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Scan = clonePtr(p.Scan)
	cp.Devices = slices.Clone(p.Devices)
	return &cp
}

func cloneStorageRecoveryManifest(m *protocol.StorageRecoveryManifest) *protocol.StorageRecoveryManifest {
	if m == nil {
		return nil
	}
	cp := *m
	if m.Pending != nil {
		cp.Pending = make([]protocol.StorageImportPendingVM, len(m.Pending))
		for i, item := range m.Pending {
			item.Networks = slices.Clone(item.Networks)
			item.MissingRepositories = slices.Clone(item.MissingRepositories)
			item.UnrecordedVolumes = slices.Clone(item.UnrecordedVolumes)
			cp.Pending[i] = item
		}
	}
	return &cp
}

func cloneStorageRegistration(s protocol.StorageRegistration) protocol.StorageRegistration {
	s.Source = cloneStorageSource(s.Source)
	s.Identity = cloneStorageIdentity(s.Identity)
	s.Capabilities.EligibleHostIDs = slices.Clone(s.Capabilities.EligibleHostIDs)
	s.Access.AvailableBytes = clonePtr(s.Access.AvailableBytes)
	s.Access.EffectiveQuotaBytes = clonePtr(s.Access.EffectiveQuotaBytes)
	s.Access.ZFSPool = cloneZFSPoolStatus(s.Access.ZFSPool)
	s.MemberAccess = slices.Clone(s.MemberAccess)
	s.RecoveryManifest = cloneStorageRecoveryManifest(s.RecoveryManifest)
	s.ImportFound = clonePtr(s.ImportFound)
	if s.ZFSHostAccess != nil {
		rows := make([]protocol.ZFSHostAccess, len(s.ZFSHostAccess))
		for i, row := range s.ZFSHostAccess {
			row.AvailableBytes = clonePtr(row.AvailableBytes)
			row.Pool = cloneZFSPoolStatus(row.Pool)
			rows[i] = row
		}
		s.ZFSHostAccess = rows
	}
	return s
}

func cloneNetworkRegistration(n protocol.NetworkRegistration) protocol.NetworkRegistration {
	if n.Private != nil {
		p := *n.Private
		p.Bindings = slices.Clone(p.Bindings)
		n.Private = &p
	}
	if n.MemberAccess != nil {
		rows := make([]protocol.ClusterNetworkAccess, len(n.MemberAccess))
		for i, row := range n.MemberAccess {
			row.Peers = slices.Clone(row.Peers)
			row.ExpiresAt = cloneTimePtr(row.ExpiresAt)
			rows[i] = row
		}
		n.MemberAccess = rows
	}
	n.HostUplinks = slices.Clone(n.HostUplinks)
	n.Bridges = slices.Clone(n.Bridges)
	return n
}

func cloneBondBinding(b protocol.BondBinding) protocol.BondBinding {
	b.Members = slices.Clone(b.Members)
	return b
}

func cloneBond(b protocol.Bond) protocol.Bond {
	if b.Bindings != nil {
		bindings := make([]protocol.BondBinding, len(b.Bindings))
		for i, binding := range b.Bindings {
			bindings[i] = cloneBondBinding(binding)
		}
		b.Bindings = bindings
	}
	return b
}

func cloneBondStatus(s protocol.BondStatus) protocol.BondStatus {
	s.Members = slices.Clone(s.Members)
	return s
}

func cloneBondRegistration(r protocol.BondRegistration) protocol.BondRegistration {
	r.Bond = cloneBond(r.Bond)
	if r.Previous != nil {
		p := cloneBond(*r.Previous)
		r.Previous = &p
	}
	if r.MemberAccess != nil {
		rows := make([]protocol.BondStatus, len(r.MemberAccess))
		for i, row := range r.MemberAccess {
			rows[i] = cloneBondStatus(row)
		}
		r.MemberAccess = rows
	}
	if r.Observations != nil {
		rows := make([]protocol.BondStatus, len(r.Observations))
		for i, row := range r.Observations {
			rows[i] = cloneBondStatus(row)
		}
		r.Observations = rows
	}
	if r.Reservations != nil {
		rows := make([]protocol.BondChildReservation, len(r.Reservations))
		for i, row := range r.Reservations {
			row.Binding = cloneBondBinding(row.Binding)
			rows[i] = row
		}
		r.Reservations = rows
	}
	r.EjectedBindings = maps.Clone(r.EjectedBindings)
	return r
}

func cloneVMCreateSpec(v protocol.VMCreateSpec) protocol.VMCreateSpec {
	v.CPU.Features = slices.Clone(v.CPU.Features)
	v.CPU.Limit = slices.Clone(v.CPU.Limit)
	v.Disks = slices.Clone(v.Disks)
	v.NICs = slices.Clone(v.NICs)
	v.Tags = slices.Clone(v.Tags)
	v.Devices = slices.Clone(v.Devices)
	if v.USBDevices != nil {
		devs := make([]protocol.VMUSBDevice, len(v.USBDevices))
		for i, dev := range v.USBDevices {
			dev.Device = clonePtr(dev.Device)
			dev.Port = clonePtr(dev.Port)
			devs[i] = dev
		}
		v.USBDevices = devs
	}
	return v
}

func cloneResult(r protocol.Result) protocol.Result {
	if r.Bond != nil {
		b := cloneBondRegistration(*r.Bond)
		r.Bond = &b
	}
	if r.BondNetwork != nil {
		bn := *r.BondNetwork
		if bn.Bond != nil {
			b := cloneBond(*bn.Bond)
			bn.Bond = &b
		}
		if bn.Network != nil {
			n := cloneNetworkRegistration(*bn.Network)
			bn.Network = &n
		}
		r.BondNetwork = &bn
	}
	return r
}
