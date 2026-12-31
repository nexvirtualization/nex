// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"strings"
	"time"
)

// Import placement modes. An empty Placement is StorageImportSpread.
const (
	StorageImportSpread       = "spread"
	StorageImportSameHostname = "same-hostname"
	StorageImportManual       = "manual"
)

// StorageImportMaxVMs bounds HostMap, AllowUnrecordedVolumes and SnapshotSettlements.
const StorageImportMaxVMs = 1024

// StorageImportRequest is the operator's confirmation that Core may attach a repository that
// already carries Nex data, keeping it: the Nex shared LVM volume group an inspection found on
// an iSCSI LUN (never erasing the LUN), or an existing NFS export, SMB share, local filesystem or
// ZFS pool whose recovery record Core restores the repository identity from. It is the only place the typed confirmation
// is checked, so a Controller that relays it adds no judgement of its own.
type StorageImportRequest struct {
	// ExpectedSizeBytes is the LUN size of an iSCSI import; the other imports have none.
	ExpectedSizeBytes uint64 `json:"expected_size_bytes,omitempty"`
	Confirmation      string `json:"confirmation"`
	// FilesystemUUID names the unmounted filesystem a Local import mounts; the registration then
	// has no path, and Core mounts the filesystem at its own mount point.
	FilesystemUUID string `json:"filesystem_uuid,omitempty"`
	// FormerHostPoweredOff is the operator's confirmation that the host that last used a ZFS pool or
	// a local filesystem is powered off, so Core may take the storage from it. A host that answers
	// is refused whatever the operator confirms.
	FormerHostPoweredOff bool `json:"former_host_powered_off,omitempty"`
}

// Valid checks a confirmed import. The client names the volume group inspection reported;
// Core still proves the LUN carries it and assigns the repository ID. An NFS or SMB import
// types its export or share; Core compares the record on it with the mounted repository. A ZFS
// import types its pool, and Core finds the dataset and its mount path; a local import types the
// mounted path, or the UUID of the unmounted filesystem Core mounts.
func (i StorageImportRequest) Valid(s StorageRegistration) error {
	if i.FormerHostPoweredOff && s.Source.ZFS == nil && s.StorageKind() != StorageKindLocal {
		return errors.New("only a ZFS or local import confirms that the host that last used it is powered off")
	}
	if i.FilesystemUUID != "" && (s.StorageKind() != StorageKindLocal || s.Path != "" || !storageUUID.MatchString(i.FilesystemUUID) || strings.ToLower(i.FilesystemUUID) != i.FilesystemUUID) {
		return errors.New("a local import names either the mounted path or the UUID of an unmounted filesystem")
	}
	switch {
	case s.Source.NFS != nil:
		if i.ExpectedSizeBytes != 0 || i.Confirmation != "IMPORT "+s.Source.NFS.Server+":"+s.Source.NFS.Export {
			return errors.New("to confirm the import, type IMPORT followed by server:export exactly")
		}
	case s.Source.SMB != nil:
		if i.ExpectedSizeBytes != 0 || i.Confirmation != "IMPORT //"+s.Source.SMB.Server+"/"+s.Source.SMB.Share {
			return errors.New("to confirm the import, type IMPORT followed by //server/share exactly")
		}
	case s.Source.ZFS != nil:
		v := *s.Source.ZFS
		if i.ExpectedSizeBytes != 0 || i.Confirmation != "IMPORT "+v.Pool {
			return errors.New("to confirm the import, type IMPORT followed by the pool name exactly")
		}
		if s.Path != "" || v.MountPath != "" || strings.Contains(v.Pool, "/") {
			return errors.New("a ZFS import names the pool, and optionally its dataset; the host finds the mount path")
		}
		// Core finds the dataset when none is named, and its mount path.
		if v.Dataset == "" {
			v.Dataset = v.Pool
		}
		v.MountPath = "/mnt"
		s.Source.ZFS = &v
	case s.StorageKind() == StorageKindLocal:
		want := s.Path
		if i.FilesystemUUID != "" {
			want = i.FilesystemUUID
			s.Path = "/mnt" // Core mounts the filesystem at its own mount point.
		}
		if i.ExpectedSizeBytes != 0 || i.Confirmation != "IMPORT "+want {
			return errors.New("to confirm the import, type IMPORT followed by the path or filesystem UUID exactly")
		}
	default:
		v := s.Source.ISCSI
		if i.ExpectedSizeBytes == 0 || v == nil || i.Confirmation != "IMPORT "+v.WWID {
			return errors.New("import needs the exact LUN size and WWID confirmation")
		}
	}
	if s.ID != "" {
		return errors.New("an import adds a new repository and cannot reuse an existing ID")
	}
	return validateStorageRegistration(s, true, false, false)
}

// What an import found on the storage it registered.
const (
	StorageImportRecordFound = "found"
	StorageImportRecordNone  = "none"
	// StorageImportRecordUnusable is a shared LVM record Core cannot use. A file storage with one
	// is refused instead.
	StorageImportRecordUnusable = "unusable"
)

// StorageImportFound is what Import existing data found: whether the storage held a recovery record,
// and the number of VMs in it, before Core wrote its own.
type StorageImportFound struct {
	Record string `json:"record"`
	VMs    int    `json:"vms"`
}

// ValidNFSStorageSource and ValidSMBStorageSource report whether a source read from a
// recovery record is one Core would have accepted at registration.
func ValidNFSStorageSource(v NFSStorageSource) bool {
	return storageServer(v.Server) && storagePath(v.Export) && storageSubdirectory(v.Directory)
}

func ValidSMBStorageSource(v SMBStorageSource) bool {
	return storageServer(v.Server) && ValidSMBShare(v.Share) && storageSubdirectory(v.Directory)
}

// StorageImportVMsRequest imports the VMs still waiting in a repository's recovery manifest.
// NetworkMap maps a network ID of the cluster that wrote the manifest to a network of this cluster;
// awaiting VMs whose networks all resolve, by this map or by an unambiguous same name, import.
// Placement chooses each VM's host. HostMap names a host per VM ID: in manual placement it
// names exactly the VMs to import, otherwise it overrides individual VMs.
// AllowUnrecordedVolumes lists the VMs whose unrecorded nex-<vm>-* volumes Core leaves in place.
// SnapshotSettlements states, per VM ID, whether a live snapshot delete the old owner left half
// done had pivoted (SnapshotSettlePivoted or SnapshotSettleNotPivoted).
type StorageImportVMsRequest struct {
	StorageID              string            `json:"storage_id"`
	NetworkMap             map[string]string `json:"network_map,omitempty"`
	Placement              string            `json:"placement,omitempty"`
	HostMap                map[string]string `json:"host_map,omitempty"`
	AllowUnrecordedVolumes []string          `json:"allow_unrecorded_volumes,omitempty"`
	SnapshotSettlements    map[string]string `json:"snapshot_settlements,omitempty"`
}

func (r StorageImportVMsRequest) Valid() error {
	if !storageOpaqueID.MatchString(r.StorageID) || len(r.NetworkMap) > 256 {
		return errors.New("VM import needs a repository ID and at most 256 network mappings")
	}
	for from, to := range r.NetworkMap {
		if !storageOpaqueID.MatchString(from) || !storageOpaqueID.MatchString(to) {
			return errors.New("VM import network mappings must name network IDs")
		}
	}
	switch r.Placement {
	case "", StorageImportSpread, StorageImportSameHostname:
	case StorageImportManual:
		if len(r.HostMap) == 0 {
			return errors.New("manual VM import placement needs a host for each VM to import")
		}
	default:
		return errors.New("VM import placement must be spread, same-hostname or manual")
	}
	if len(r.HostMap) > StorageImportMaxVMs || len(r.AllowUnrecordedVolumes) > StorageImportMaxVMs || len(r.SnapshotSettlements) > StorageImportMaxVMs {
		return errors.New("VM import names at most 1024 VMs in host_map, allow_unrecorded_volumes and snapshot_settlements")
	}
	for vm, host := range r.HostMap {
		if !storageUUID.MatchString(vm) || !storageOpaqueID.MatchString(host) {
			return errors.New("VM import host_map must map VM IDs to host IDs")
		}
	}
	for _, vm := range r.AllowUnrecordedVolumes {
		if !storageUUID.MatchString(vm) {
			return errors.New("VM import allow_unrecorded_volumes must list VM IDs")
		}
	}
	for vm, settlement := range r.SnapshotSettlements {
		if !storageUUID.MatchString(vm) || settlement != SnapshotSettlePivoted && settlement != SnapshotSettleNotPivoted {
			return errors.New("VM import snapshot_settlements must map VM IDs to pivoted or not_pivoted")
		}
	}
	return nil
}

// StorageRecoveryManifest is the cluster master's observation of the recovery record Core keeps
// on a shared repository (a shared LVM manifest, or the .nex-recovery record on an NFS or SMB
// repository): the VM records a fresh cluster imports along with the repository. It is
// reported, never stored by the Controller; the record on the repository is the durable one.
type StorageRecoveryManifest struct {
	// WrittenAt is absent when the record was never written or cannot be read.
	WrittenAt time.Time `json:"written_at,omitzero"`
	// VMs counts the VMs the last written manifest records, including awaiting ones.
	VMs   int    `json:"vms"`
	Error string `json:"error,omitempty"`
	// Pending lists manifest VMs that have not been imported into this cluster yet.
	Pending []StorageImportPendingVM `json:"pending,omitempty"`
}

// StorageImportPendingVM is a VM from the manifest that waits for its networks to be mapped,
// for repositories that are not attached yet, for the operator to accept unrecorded volumes or
// to settle an interrupted live snapshot delete (NeedsSnapshotSettlement), or whose import
// failed with Error. LastHostHostname is the host name of the VM's owner when the entry was
// written; SameHostnameHostID is this cluster's eligible host with that name.
type StorageImportPendingVM struct {
	VMID                    string                    `json:"vm_id"`
	Name                    string                    `json:"name"`
	Networks                []StorageImportNetwork    `json:"networks,omitempty"`
	Error                   string                    `json:"error,omitempty"`
	LastHostHostname        string                    `json:"last_host_hostname,omitempty"`
	SameHostnameHostID      string                    `json:"same_hostname_host_id,omitempty"`
	MissingRepositories     []StorageImportRepository `json:"missing_repositories,omitempty"`
	UnrecordedVolumes       []string                  `json:"unrecorded_volumes,omitempty"`
	NeedsSnapshotSettlement bool                      `json:"needs_snapshot_settlement,omitempty"`
}

// StorageImportRepository is a shared repository a manifest VM uses that this cluster has not
// registered and reachable yet. Kind is empty for shared LVM, which names VolumeGroup; an NFS or
// SMB repository names its Location (server:export or //server/share).
type StorageImportRepository struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	VolumeGroup string `json:"volume_group,omitempty"`
	Kind        string `json:"kind,omitempty"`
	Location    string `json:"location,omitempty"`
}

// StorageImportNetwork is a network of the cluster that wrote the manifest. MappedTo is this
// cluster's network with the same name, when exactly one exists.
type StorageImportNetwork struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	VLAN     int    `json:"vlan,omitempty"`
	MappedTo string `json:"mapped_to,omitempty"`
}

// ImportedSnapshotRevertRefusal explains why a point taken before a VM was imported into this
// cluster cannot be restored: its recorded definition belongs to the cluster that captured it.
const ImportedSnapshotRevertRefusal = "this snapshot was taken in another cluster before the VM was imported; it can be deleted but not restored"
