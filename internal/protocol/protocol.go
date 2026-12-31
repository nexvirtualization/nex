// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "time"

// Version is the report protocol number. It is deliberately distinct from every earlier number so a mismatched peer is refused rather than degraded.
const Version = 3

type Site struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type Cluster struct {
	ID           string `json:"id"`
	SiteID       string `json:"site_id"`
	Name         string `json:"name"`
	MasterHostID string `json:"master_host_id"`
	// TagColours is the master's ClusterMembership.TagColours, read from its last report.
	TagColours map[string]string `json:"tag_colours,omitempty"`
}
type Check struct {
	Freshness   string     `json:"freshness,omitempty"`
	Name        string     `json:"name"`
	Status      string     `json:"status"`
	ObservedAt  time.Time  `json:"observed_at"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	Error       string     `json:"error,omitempty"`
}
type NIC struct {
	Name         string   `json:"name"`
	MAC          string   `json:"mac"`
	PermanentMAC string   `json:"permanent_mac,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	Master       string   `json:"master,omitempty"`
	Parent       string   `json:"parent,omitempty"`
	Addresses    []string `json:"addresses"`
	State        string   `json:"state"`
	// SpeedMbps is the negotiated link speed; absent when the kernel does not know it.
	SpeedMbps uint32 `json:"speed_mbps,omitempty"`
}
type Disk struct {
	Name           string  `json:"name"`
	SizeBytes      uint64  `json:"size_bytes"`
	AvailableBytes *uint64 `json:"available_bytes,omitempty"`
}
type VM struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
	// Guest is present for running VMs on Core builds that observe guest channels.
	Guest *GuestInfo `json:"guest,omitempty"`
	// Usage is present for running VMs on Core builds that sample it. It is absent for
	// stopped VMs and whenever the host could not sample this VM within its probe deadline.
	Usage *VMUsage `json:"usage,omitempty"`
}

// VMUsage is what the host measured of a running VM's resource consumption. It is sampled
// from libvirt without taking the domain's job, so libvirt answers some of it only when no
// other operation holds the VM: every optional member is honest-unknown when absent, which
// is a different fact from the number being zero. Nothing here is durable. The host keeps
// the previous CPU counter in memory and reports the rate itself, because a Controller that
// subtracted two cumulative counters would be deriving cluster state a host already knows.
type VMUsage struct {
	// ObservedAt is when this sample was taken, not when it was reported. A host that could
	// not resample a VM within its probe deadline re-reports the previous sample unchanged,
	// so this timestamp is the only honest statement of how old these numbers are.
	ObservedAt time.Time `json:"observed_at"`
	// SampleWindowMS is the wall-clock gap between the two samples CPUPercent averages over,
	// floored at 1 so a rate never arrives with a window rounded away to zero. It is zero
	// when CPUPercent is absent.
	SampleWindowMS uint32 `json:"sample_window_ms"`
	// CPUPercent is whole percent of this VM's own allocated vCPUs, rounded, averaged over
	// SampleWindowMS: 100 means every vCPU was busy for the whole window. It is absent until
	// a second sample exists, so a VM that just started, an agent that just restarted and a
	// VM whose counter reset all report no rate for one probe instead of a wrong one. The
	// host threads emulating the VM's devices are included, so a busy VM can pass 100; the
	// value is clamped at 1000, because anything above that is arithmetic, not observation.
	CPUPercent *uint16 `json:"cpu_percent,omitempty"`
	// MemoryAssignedBytes is what the guest currently may use and MemoryMaximumBytes its
	// configured ceiling. This is allocation, never usage. Nex does not report memory used
	// inside the guest: that needs balloon statistics a Nex VM definition does not enable,
	// and the guest agent has no command for it.
	MemoryAssignedBytes uint64 `json:"memory_assigned_bytes"`
	MemoryMaximumBytes  uint64 `json:"memory_maximum_bytes"`
	// MemoryHostBytes is the resident host memory this VM's process occupies: what the VM
	// costs the host, not what the guest is using. Absent when libvirt could not read it
	// without waiting for another operation on this VM.
	MemoryHostBytes *uint64 `json:"memory_host_bytes,omitempty"`
	// DiskUsedBytes is the space this VM's own disk images occupy in their repository right
	// now, and DiskCapacityBytes the virtual size the guest sees; a thin disk grows towards
	// the second. CD drives, firmware variable stores and any image outside the per-VM
	// directory Nex writes are not counted. Both are absent when libvirt could not read them
	// without waiting for another operation on this VM.
	DiskUsedBytes     *uint64 `json:"disk_used_bytes,omitempty"`
	DiskCapacityBytes *uint64 `json:"disk_capacity_bytes,omitempty"`
}

// DiskMigrationProgress is the host's live copy or readback sample for one stopped VM.
type DiskMigrationProgress struct {
	VMID           string    `json:"vm_id"`
	OperationID    string    `json:"operation_id"`
	Phase          string    `json:"phase"`
	DoneBytes      int64     `json:"done_bytes"`
	TotalBytes     int64     `json:"total_bytes,omitempty"`
	BytesPerSecond int64     `json:"bytes_per_second,omitempty"`
	ObservedAt     time.Time `json:"observed_at"`
}

// ManagedState lists succeeded registrations and VM definitions from the host journal.
// Cluster, host and resource IDs are host-owned and stable across Controllers; adoption
// still records each entry under the current cluster/host, which is a no-op for hosts that
// presented their own identity at enrollment.
type ManagedState struct {
	PrivateTransports  []PrivateTransportOption `json:"private_transports,omitempty"`
	ClusterName        string                   `json:"cluster_name,omitempty"`
	ClusterConvergence *ClusterConvergence      `json:"cluster_convergence,omitempty"`
	// DetectedOS is the cluster master's durable last successful OS observation per VM.
	DetectedOS             map[string]DetectedOS         `json:"detected_os,omitempty"`
	Storage                []StorageRegistration         `json:"storage,omitempty"`
	StorageInitializations []StorageInitializationResult `json:"storage_initializations,omitempty"`
	Networks               []NetworkRegistration         `json:"networks,omitempty"`
	Bonds                  []BondRegistration            `json:"bonds,omitempty"`
	BondMemberChoices      []BondMemberChoice            `json:"bond_member_choices,omitempty"`
	BondLocalOutcomes      []BondStatus                  `json:"bond_local_outcomes,omitempty"`
	BondNetworkOperations  []BondNetworkOperation        `json:"bond_network_operations,omitempty"`
	BondManagementChanges  []BondRequest                 `json:"bond_management_changes,omitempty"`
	Media                  []Media                       `json:"media,omitempty"`
	MediaScannedStorages   []string                      `json:"media_scanned_storages,omitempty"`
	VMs                    []VMCreateSpec                `json:"vms,omitempty"`
	// MissingVMs names entries of VMs whose persistent domain libvirt no longer lists; the
	// journal still holds them, but a Controller must not adopt them as live guests.
	MissingVMs []string `json:"missing_vms,omitempty"`
	// DeletedVMs are intentional vm-delete tombstones so a Controller drops its mirror; this is
	// not the same as MissingVMs (accidental undefine while the journal still expects the VM).
	DeletedVMs []VMTombstone `json:"deleted_vms,omitempty"`
	// RetainedOriginals names this host's VMs that still have disks, firmware variables or
	// vTPM state kept by an edit or restore replace and not yet released.
	RetainedOriginals []string `json:"retained_originals,omitempty"`
	// Appliances are the Controller appliance VMs this host deployed and owns.
	Appliances []Appliance `json:"appliances,omitempty"`
	// Outcomes are journal entries that ended failed or needs_attention: task history a
	// replaced Controller records so host truth is not lost with the old database.
	Outcomes           []ManagedOutcome           `json:"outcomes,omitempty"`
	ISODownloads       []ISODownloadProgress      `json:"iso_downloads,omitempty"`
	DiskMigrations     []DiskMigrationProgress    `json:"disk_migrations,omitempty"`
	CredentialReceipts []StorageCredentialReceipt `json:"credential_receipts,omitempty"`
	ZFSProvisions      []ZFSProvisionHostResult   `json:"zfs_provisions,omitempty"`
	Membership         *ClusterMembership         `json:"membership,omitempty"`
	// UpdateRollout is the cluster master's durable rollout record (cluster/update.json).
	UpdateRollout *ClusterUpdateRollout `json:"update_rollout,omitempty"`
	// Evacuations are the cluster master's durable host evacuations in progress or waiting for a
	// return.
	Evacuations []ClusterEvacuation `json:"evacuations,omitempty"`
	// Recovery is the cluster master's durable guided VM recovery (cluster/recovery.json).
	Recovery *RecoveryJob `json:"recovery,omitempty"`
	// HARefusals is, on the cluster master, why each cluster VM that HA could not restart on
	// its own is not protectable (no disk lease, a passthrough device, no disk), by VM ID.
	HARefusals map[string]string `json:"ha_refusals,omitempty"`
	// HAStatus, HAApprovals and HAEvents are, on the cluster master, each VM's effective policy
	// and checks, the actions waiting for an operator, and the newest HA events (at most 100).
	HAStatus    []HAVMStatus `json:"ha_status,omitempty"`
	HAApprovals []HAApproval `json:"ha_approvals,omitempty"`
	HAEvents    []HAEvent    `json:"ha_events,omitempty"`
	// Apps is, on the cluster master, the applications setting and what it observes of them.
	Apps *AppsReport `json:"apps,omitempty"`
	// PeerOrigin is this host's own cluster-peer address as it works it out at report time: what
	// a cluster master would dial to reach it. It is an observation for the join dialog to
	// prefill; the join itself records the member's peer origin durably on the master.
	PeerOrigin string `json:"peer_origin,omitempty"`
	// Join is this host's durable staged cluster join, reported until it is ready so a
	// replaced Controller adopts an interrupted join instead of losing it.
	Join *ClusterJoinStatus `json:"join,omitempty"`
	// Replica is this member's stored copy of the master's signed cluster authority. It is
	// observed state: what this host holds and how fresh it is. Nothing acts on it, no
	// health is derived from it, and the Controller mirrors it without storing it.
	Replica *ClusterReplicaStatus `json:"replica,omitempty"`
	// Transfer is this host's own part of a planned master change or a member eject. Every
	// participant reports its own stage; the Controller assembles the picture and drives
	// nothing, so a transfer finishes with no Controller connection at all.
	Transfer *ClusterTransferStatus `json:"transfer,omitempty"`
	// Authority is the cluster master's own durable authority number and the content digest it
	// numbered. Only a master reports it, and it is what a member's reported replica
	// generation is compared against: without it a replica that is one generation behind is
	// indistinguishable from a current one.
	Authority *ClusterAuthorityRecord `json:"authority,omitempty"`
	// RecoveryReservations is the cluster master's durable set of unresolved snapshot
	// reservations. Members do not report or adopt this state; a fresh Controller
	// observes it from the master without storing an authoritative copy.
	RecoveryReservations         []ClusterVMRecoveryReservation `json:"recovery_reservations,omitempty"`
	RecoveryReservationsReported bool                           `json:"recovery_reservations_reported,omitempty"`
	// ClusterVMSnapshots is the current master's complete compact snapshot catalog.
	// Members leave it unreported; an empty slice with Reported=true is an
	// authoritative empty catalog, while false means the Controller must not
	// treat absence as deletion.
	ClusterVMSnapshots         []ClusterVMSnapshot `json:"cluster_vm_snapshots,omitempty"`
	ClusterVMSnapshotsReported bool                `json:"cluster_vm_snapshots_reported,omitempty"`
	// ClusterVMOwners is the current master's owner of every cluster VM from cluster/vms.json, so a
	// Controller places each VM on the host the master records, including after a move.
	// Reported=true with an empty slice is an authoritative empty list.
	ClusterVMOwners         []ClusterVMOwnership `json:"cluster_vm_owners,omitempty"`
	ClusterVMOwnersReported bool                 `json:"cluster_vm_owners_reported,omitempty"`
	// ClusterVMMigrations are the master's VM moves in progress, for display.
	ClusterVMMigrations []ClusterVMMigration `json:"cluster_vm_migrations,omitempty"`
	// ClusterVMCrossSite are this master's cross-site moves, outgoing and incoming, for display.
	ClusterVMCrossSite []ClusterVMCrossSite `json:"cluster_vm_cross_site,omitempty"`
	// Promotion is a candidate's own operator-confirmed promotion: its durable stage and, when
	// it has one, the structured verdict of the proof. The Controller displays it.
	Promotion *ClusterPromotionStatus `json:"promotion,omitempty"`
	// Restricted is this host's own Core-enforced refusal to act on cluster authority while it
	// cannot prove it holds the current one. It is reported so an operator sees why a host
	// starts nothing; it is enforced on Core whether or not anything is reading it.
	Restricted *ClusterRestrictedStatus `json:"restricted,omitempty"`
	// BackupRepositories is the current master's NFS backup destination catalog.
	// Reported=true with an empty slice is an authoritative empty list.
	BackupRepositories         []BackupRepository `json:"backup_repositories,omitempty"`
	BackupRepositoriesReported bool               `json:"backup_repositories_reported,omitempty"`
	// BackupPolicies are master-owned job/schedule definitions.
	BackupPolicies         []BackupPolicy `json:"backup_policies,omitempty"`
	BackupPoliciesReported bool           `json:"backup_policies_reported,omitempty"`
	// SnapshotPolicies are the master-owned scheduled-snapshot definitions.
	SnapshotPolicies         []SnapshotPolicy `json:"snapshot_policies,omitempty"`
	SnapshotPoliciesReported bool             `json:"snapshot_policies_reported,omitempty"`
}

// Ports lists the physical NICs or bonds enslaved to this bridge.
func (n NIC) Ports(all []NIC) []string {
	var ports []string
	for _, port := range all {
		if port.Master == n.Name && (port.Kind == "physical" || port.Kind == "bond") {
			ports = append(ports, port.Name)
		}
	}
	return ports
}

// CPUBaseline is a Core-master observation of a common CPU definition for current members.
// A VM stores its selected model/features independently; refresh never changes a VM.
type CPUBaseline struct {
	Model       string       `json:"model"`
	Features    []CPUFeature `json:"features"`
	Machine     string       `json:"machine"`
	Generation  uint64       `json:"generation"`
	MemberCount int          `json:"member_count"`
	ObservedAt  time.Time    `json:"observed_at"`
	Error       string       `json:"error,omitempty"`
	// VendorID is set when the members have different CPU vendors: the definition is only
	// common to them with this fixed guest vendor (see GuestCPUVendorIntel).
	VendorID string `json:"vendor_id,omitempty"`
	// ExcludedMembers names the members left out of this baseline: only members whose cluster
	// status is not ready.
	ExcludedMembers []string `json:"excluded_members,omitempty"`
}

type Inventory struct {
	CurrentUsage   *CurrentUsage `json:"current_usage,omitempty"`
	ObservedAt     time.Time     `json:"observed_at"`
	Hostname       string        `json:"hostname"`
	CPUModel       string        `json:"cpu_model"`
	CPUModels      []string      `json:"cpu_models"`
	CPUBaseline    *CPUBaseline  `json:"cpu_baseline,omitempty"`
	CPUCount       int           `json:"cpu_count"`
	MemoryBytes    uint64        `json:"memory_bytes"`
	Virtualization []string      `json:"virtualization"`
	OSVersion      string        `json:"os_version"`
	AgentVersion   string        `json:"agent_version"`
	// UptimeSeconds is how long the host had been up at observed_at; absent when the agent does not report it.
	UptimeSeconds uint64 `json:"uptime_seconds,omitempty"`
	NICs          []NIC  `json:"nics"`
	// Managed is the cluster-scoped configuration this host has durably applied, reported from
	// the Core journal. Controller mirrors it: any entry it does not hold is adopted with the
	// same identity and name, so a replaced Controller recovers a cluster from its master.
	Managed *ManagedState `json:"managed,omitempty"`
	// ManagementNetwork is this host's own staged/applied management network change,
	// host-scoped rather than cluster-scoped. It is the only path by which a Controller
	// learns that a rollback deadline is running.
	ManagementNetwork *ManagementNetworkStatus `json:"management_network,omitempty"`
	// Image is this host's image update state (booted, staged and previous release,
	// phase, rollback floor, state format).
	Image  *ImageStatus `json:"image,omitempty"`
	Disks  []Disk       `json:"disks"`
	VMs    []VM         `json:"vms"`
	Checks []Check      `json:"checks"`
}

// ImageUpdateCapability says this host runs an image updater, so it can check, stage and apply
// image updates.
const ImageUpdateCapability = "image-update-v1"

// ImageRelease names one release on the host's slots.
type ImageRelease struct {
	Label    string `json:"label"`
	Sequence int    `json:"sequence"`
	RootHash string `json:"root_hash,omitempty"`
	Slot     string `json:"slot,omitempty"`
}

// ImageError is a stable code with one literal message.
type ImageError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ImageOperation is the host's latest update operation.
type ImageOperation struct {
	ID         string      `json:"id"`
	Kind       string      `json:"kind"`
	Phase      string      `json:"phase"`
	Sequence   int         `json:"sequence,omitempty"`
	Error      *ImageError `json:"error,omitempty"`
	StartedAt  time.Time   `json:"started_at"`
	FinishedAt *time.Time  `json:"finished_at,omitempty"`
}

// ControllerImageStatus is Core's comparison of its installed appliance and the last verified release.
type ControllerImageStatus struct {
	Status        string                  `json:"status"`
	CurrentSHA256 string                  `json:"current_sha256,omitempty"`
	Available     *ControllerImageRelease `json:"available,omitempty"`
	CheckedAt     *time.Time              `json:"checked_at,omitempty"`
}

type ControllerImageRelease struct {
	Label    string `json:"label"`
	Sequence int    `json:"sequence"`
	SHA256   string `json:"sha256,omitempty"`
}

// ImageStatus is Inventory.Image. Core owns every fact in it (the disks and the host's
// /var/lib/nex/image/state.json hold them); the Controller only displays what the host reports.
type ImageStatus struct {
	Controller    *ControllerImageStatus `json:"controller,omitempty"`
	Booted        ImageRelease           `json:"booted"`
	Staged        *ImageRelease          `json:"staged,omitempty"`
	Previous      *ImageRelease          `json:"previous,omitempty"`
	Available     *ImageRelease          `json:"available,omitempty"`
	Channel       string                 `json:"channel,omitempty"`
	Phase         string                 `json:"phase"`
	RollbackFloor int                    `json:"rollback_floor"`
	StateFormat   int                    `json:"state_format"`
	// SecureBoot is whether the firmware booted this image with Secure Boot enforcing; absent when the
	// host cannot tell. Without it the verity root is tamper-evident only to a runtime attacker.
	SecureBoot *bool           `json:"secure_boot,omitempty"`
	Operation  *ImageOperation `json:"operation,omitempty"`
	Failure    *ImageError     `json:"failure,omitempty"`
	// BaseURL is the update server this host reads (host-scoped setting, /etc/nex/updates.conf); empty when
	// none is configured. Media is the host's last scan of offline bundles.
	BaseURL string       `json:"base_url,omitempty"`
	Media   []ImageMedia `json:"media,omitempty"`
}

// ImageMedia is one offline update bundle the host found. Channels are read from the unverified
// channel.json for display; the host verifies everything on import.
type ImageMedia struct {
	ID        string              `json:"id"`
	Source    string              `json:"source"`
	Mounted   bool                `json:"mounted"`
	Channels  []ImageMediaChannel `json:"channels,omitempty"`
	Checksums bool                `json:"has_sha256sums"`
}

type ImageMediaChannel struct {
	Name     string `json:"name"`
	Sequence int    `json:"sequence"`
}
type Host struct {
	Capabilities []string   `json:"capabilities,omitempty"`
	ID           string     `json:"id"`
	ClusterID    string     `json:"cluster_id"`
	Hostname     string     `json:"hostname"`
	Revoked      bool       `json:"revoked"`
	Connection   string     `json:"connection"`
	LastSeen     *time.Time `json:"last_seen"`
	Inventory    *Inventory `json:"inventory"`
}

// EnrollRequest presents the host-owned identity: the host generates host_id, and as a
// cluster master cluster_id and cluster_name, on first enrollment and keeps them across Controllers.
// host_id and cluster_id are required on first enrollment; a token bound to a revoked host may
// omit them, and the Controller keeps that host's recorded identity. It never mints one.
type EnrollRequest struct {
	Version     int    `json:"version"`
	Token       string `json:"token"`
	CSRPEM      string `json:"csr_pem"`
	Hostname    string `json:"hostname"`
	HostID      string `json:"host_id,omitempty"`
	ClusterID   string `json:"cluster_id,omitempty"`
	ClusterName string `json:"cluster_name,omitempty"`
}

// EnrollResponse echoes the adopted identity, equal to the request's when presented.
// Rotation responses carry only host_id.
type EnrollResponse struct {
	HostID         string `json:"host_id"`
	ClusterID      string `json:"cluster_id,omitempty"`
	ClusterName    string `json:"cluster_name,omitempty"`
	CertificatePEM string `json:"certificate_pem"`
	CAPEM          string `json:"ca_pem"`
}
type RotateRequest struct {
	Version int    `json:"version"`
	CSRPEM  string `json:"csr_pem"`
}
type Command struct {
	ClusterRename     *ClusterRenameRequest           `json:"cluster_rename,omitempty"`
	ClusterHA         *ClusterHARequest               `json:"cluster_ha,omitempty"`
	ClusterHAApproval *ClusterHAApprovalRequest       `json:"cluster_ha_approval,omitempty"`
	ClusterTagColour  *ClusterTagColourRequest        `json:"cluster_tag_colour,omitempty"`
	Apps              *AppsCommand                    `json:"apps,omitempty"`
	Storage           *StorageRegistration            `json:"storage,omitempty"`
	Network           *NetworkRegistration            `json:"network,omitempty"`
	Bond              *BondRequest                    `json:"bond,omitempty"`
	BondNetwork       *BondNetworkRequest             `json:"bond_network,omitempty"`
	BondNetworkResume *BondNetworkResumeRequest       `json:"bond_network_resume,omitempty"`
	BondNetworkCancel *BondNetworkCancelRequest       `json:"bond_network_cancel,omitempty"`
	Media             *Media                          `json:"media,omitempty"`
	VM                *VMCreateSpec                   `json:"vm,omitempty"`
	NormalizeNICs     bool                            `json:"normalize_nics,omitempty"`
	Snapshot          *VMSnapshotRequest              `json:"snapshot,omitempty"`
	Backup            *BackupNowRequest               `json:"backup,omitempty"`
	Restore           *RestoreAsNewRequest            `json:"restore,omitempty"`
	RestoreReplace    *RestoreReplaceRequest          `json:"restore_replace,omitempty"`
	BackupProtect     *ProtectRecoveryPointRequest    `json:"backup_protect,omitempty"`
	BackupRefresh     *BackupRefreshRequest           `json:"backup_refresh,omitempty"`
	BackupRepository  *BackupRepository               `json:"backup_repository,omitempty"`
	ForgetRepository  *ForgetRepositoryRequest        `json:"forget_repository,omitempty"`
	OrphanCleanup     *OrphanCleanupRequest           `json:"orphan_cleanup,omitempty"`
	BackupPolicy      *BackupPolicy                   `json:"backup_policy,omitempty"`
	PolicyDelete      *DeleteBackupPolicyRequest      `json:"delete_backup_policy,omitempty"`
	SnapshotPolicy    *SnapshotPolicy                 `json:"snapshot_policy,omitempty"`
	DeleteSnapPolicy  *DeleteSnapshotPolicyRequest    `json:"delete_snapshot_policy,omitempty"`
	Power             *VMPowerRequest                 `json:"power,omitempty"`
	Delete            *VMDeleteRequest                `json:"delete,omitempty"`
	VMMedia           *VMMediaRequest                 `json:"vm_media,omitempty"`
	DiskDetach        *VMDiskDetachRequest            `json:"disk_detach,omitempty"`
	DiskAttach        *VMDiskAttachRequest            `json:"disk_attach,omitempty"`
	StorageLifecycle  *StorageLifecycleRequest        `json:"storage_lifecycle,omitempty"`
	ResourceLifecycle *ResourceLifecycleRequest       `json:"resource_lifecycle,omitempty"`
	CredentialRetire  *StorageCredentialRetireRequest `json:"credential_retire,omitempty"`
	ZFSProvision      *ZFSProvisionRequest            `json:"zfs_provision,omitempty"`
	ZFSReplace        *ZFSReplaceRequest              `json:"zfs_replace,omitempty"`
	Cluster           *ClusterCommand                 `json:"cluster,omitempty"`
	ManagementNetwork *ManagementNetworkRequest       `json:"management_network,omitempty"`
	ImageUpdate       *ImageUpdateRequest             `json:"image_update,omitempty"`
	SystemDiskReplace *SystemDiskReplaceRequest       `json:"system_disk_replace,omitempty"`
	OperationID       string                          `json:"operation_id"`
	Kind              string                          `json:"kind"`

	// ReplaceRepository is the repository ID typed to confirm that a backup-repository-register
	// replaces the credential, SFTP host key or S3 certificate pin of an existing registration.
	ReplaceRepository string `json:"replace_repository,omitempty"`
	// ReleaseRetained is the vm-release-retained payload.
	ReleaseRetained *VMReleaseRetainedRequest `json:"release_retained,omitempty"`
	// StorageInitialization asks Core to erase an iSCSI LUN and create a shared LVM volume group on it.
	StorageInitialization *StorageInitializationRequest `json:"storage_initialization,omitempty"`
	// StorageImport asks Core to attach a LUN's existing shared LVM volume group without erasing it.
	StorageImport *StorageImportRequest `json:"storage_import,omitempty"`
	// StorageImportVMs is the storage-import-vms payload.
	StorageImportVMs *StorageImportVMsRequest `json:"storage_import_vms,omitempty"`
	// ControllerHandover is the cluster-controller-handover payload, addressed to the cluster master.
	ControllerHandover *ControllerHandoverRequest `json:"controller_handover,omitempty"`
	// AppBackup, AppRestoreReplace and AppRestoreRecreate are the app-backup-now,
	// app-restore-replace and app-restore-recreate payloads.
	AppBackup          *AppBackupNowRequest       `json:"app_backup,omitempty"`
	AppRestoreReplace  *AppRestoreReplaceRequest  `json:"app_restore_replace,omitempty"`
	AppRestoreRecreate *AppRestoreRecreateRequest `json:"app_restore_recreate,omitempty"`
}
type Result struct {
	Bond        *BondRegistration     `json:"bond,omitempty"`
	BondNetwork *BondNetworkOperation `json:"bond_network,omitempty"`
	OperationID string                `json:"operation_id"`
	Status      string                `json:"status"`
	Error       string                `json:"error,omitempty"`
	ObservedAt  time.Time             `json:"observed_at"`
}

// MaxReportCapabilities is how many capabilities one report may advertise. The agent's tests keep
// every capability it can advertise within it, so a Core never outgrows the Controller it ships with.
const MaxReportCapabilities = 256

type ReportRequest struct {
	Capabilities       []string                 `json:"capabilities,omitempty"`
	Version            int                      `json:"version"`
	Sequence           uint64                   `json:"sequence"`
	Inventory          *Inventory               `json:"inventory,omitempty"`
	Results            []Result                 `json:"results"`
	StorageDiscoveries []StorageDiscoveryResult `json:"storage_discoveries,omitempty"`
	ClusterResults     []ClusterResult          `json:"cluster_results,omitempty"`
}
type ReportResponse struct {
	Commands            []Command                 `json:"commands"`
	AcknowledgedResults []string                  `json:"acknowledged_results"`
	Consoles            []ConsoleRequest          `json:"consoles,omitempty"`
	CredentialOffers    []StorageCredentialOffer  `json:"credential_offers,omitempty"`
	StorageDiscoveries  []StorageDiscoveryRequest `json:"storage_discoveries,omitempty"`
	StatsChannels       []StatsChannelRequest     `json:"stats_channels,omitempty"`
	ClusterRequests     []ClusterRequest          `json:"cluster_requests,omitempty"`
}

type Operation struct {
	ID        string    `json:"id"`
	HostID    string    `json:"host_id"`
	Kind      string    `json:"kind"`
	RequestID string    `json:"request_id"`
	Status    string    `json:"status"`
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Actor     string    `json:"actor"`
	// The operations list sets VMID on a task about one existing VM whose request the Controller
	// stored, and Action on a vm-power or app-power task.
	VMID   string `json:"vm_id,omitempty"`
	Action string `json:"action,omitempty"`
	// AppName names an application task's application; AppID is set while the cluster master reports it.
	AppID   string `json:"app_id,omitempty"`
	AppName string `json:"app_name,omitempty"`
	// BackupJob names the backup job whose scheduled or whole-job run a backup-now task is.
	BackupJob string `json:"backup_job,omitempty"`
	// DetachedID is the detached disk the host reports a finished detach or disk migration left behind.
	DetachedID string `json:"detached_id,omitempty"`
}
type Audit struct {
	Detail     string    `json:"detail,omitempty"`
	ID         int64     `json:"id"`
	Actor      string    `json:"actor"`
	Credential string    `json:"credential,omitempty"` // "session" or "token:<id>:<name>"; empty for hosts and the Controller
	Action     string    `json:"action"`
	ResourceID string    `json:"resource_id"`
	CreatedAt  time.Time `json:"created_at"`
}
