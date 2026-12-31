// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const ISCSIInspectCapability = "storage-iscsi-inspect-v1"

// ISCSIInitializeCapability permits an iSCSI registration to ask Core to erase a LUN and
// initialize it as a shared LVM volume group (Command.StorageInitialization).
const ISCSIInitializeCapability = "storage-iscsi-initialize-v1"

// ISCSISharedLVMCapability marks a host with the nex-cluster LVM lock tools,
// able to create or join a shared_lvm iSCSI repository.
const ISCSISharedLVMCapability = "iscsi-shared-lvm"

// ISCSIMultipathCapability permits an iSCSI source with AdditionalPortals: the host ships
// multipath-tools and uses the LUN through dm-multipath.
const ISCSIMultipathCapability = "storage-iscsi-multipath-v1"

// MaxISCSIAdditionalPortals bounds a multipath source to four paths.
const MaxISCSIAdditionalPortals = 3

const (
	StorageKindLocal = "local"
	StorageKindNFS   = "nfs"
	StorageKindZFS   = "zfs"
	StorageKindSMB   = "smb"
	StorageKindISCSI = "iscsi"
)

// ISCSIModeSharedLVM identifies the cluster's sanlock-locked LVM volume group.
const ISCSIModeSharedLVM = "shared_lvm"

type NFSStorageSource struct {
	Server    string `json:"server"`
	Export    string `json:"export"`
	Directory string `json:"directory,omitempty"`
}
type ZFSStorageSource struct {
	Pool      string `json:"pool"`
	Dataset   string `json:"dataset"`
	MountPath string `json:"mount_path"`
}
type SMBStorageSource struct {
	Server string `json:"server"`
	Share  string `json:"share"`
	// Directory is a validated existing subdirectory beneath Share, never an SMB path.
	Directory string `json:"directory,omitempty"`
}
type ISCSIStorageSource struct {
	Portal string `json:"portal"`
	// AdditionalPortals are further portals of the same target that reach the same LUN. With
	// any set, each host logs in to every portal and uses the LUN through one dm-multipath
	// device. Fixed at registration; requires ISCSIMultipathCapability.
	AdditionalPortals []string `json:"additional_portals,omitempty"`
	TargetIQN         string   `json:"target_iqn"`
	LUN               uint64   `json:"lun"`
	WWID              string   `json:"wwid"`
	// Mode must be explicit so an obsolete request cannot acquire destructive meaning.
	Mode string `json:"mode"`
	// VolumeGroup names a shared_lvm repository's volume group. Core generates it before it
	// writes the LUN and reports it read-only; cluster members import it from the master.
	VolumeGroup string `json:"volume_group,omitempty"`
}

// Multipath reports whether the LUN is used through dm-multipath.
func (v *ISCSIStorageSource) Multipath() bool { return v != nil && len(v.AdditionalPortals) > 0 }

// Equal compares every source field, including the portal list in order.
func (v ISCSIStorageSource) Equal(o ISCSIStorageSource) bool {
	return v.Portal == o.Portal && slices.Equal(v.AdditionalPortals, o.AdditionalPortals) && v.TargetIQN == o.TargetIQN &&
		v.LUN == o.LUN && v.WWID == o.WWID && v.Mode == o.Mode && v.VolumeGroup == o.VolumeGroup
}

// Portals lists every portal, the primary first.
func (v *ISCSIStorageSource) Portals() []string {
	return append([]string{v.Portal}, v.AdditionalPortals...)
}

// StorageSource carries only typed, non-secret connection configuration. Local repositories
// keep using the StorageRegistration.Path field.
type StorageSource struct {
	NFS   *NFSStorageSource   `json:"nfs,omitempty"`
	ZFS   *ZFSStorageSource   `json:"zfs,omitempty"`
	SMB   *SMBStorageSource   `json:"smb,omitempty"`
	ISCSI *ISCSIStorageSource `json:"iscsi,omitempty"`
}

type LocalStorageIdentity struct {
	FilesystemUUID string `json:"filesystem_uuid"`
	// Core's registration-time filesystem and mount location. Empty when Core could not
	// observe them, which cannot safely authorize filesystem browsing.
	FilesystemID string `json:"filesystem_id,omitempty"`
	MountPoint   string `json:"mount_point,omitempty"`
	MountRoot    string `json:"mount_root,omitempty"`
}
type NFSStorageIdentity struct {
	Server       string `json:"server"`
	Export       string `json:"export"`
	FilesystemID string `json:"filesystem_id"`
}
type ZFSStorageIdentity struct {
	PoolGUID    string `json:"pool_guid"`
	DatasetGUID string `json:"dataset_guid"`
}
type SMBStorageIdentity struct {
	Server       string `json:"server"`
	Share        string `json:"share"`
	FilesystemID string `json:"filesystem_id"`
	// MarkerID is a Core-created durable marker inside the share. CIFS statfs identity is not
	// stable across reconnects, so MarkerID establishes that the same share remains mounted.
	MarkerID string `json:"marker_id,omitempty"`
}
type ISCSIStorageIdentity struct {
	TargetIQN string `json:"target_iqn"`
	LUN       uint64 `json:"lun"`
	WWID      string `json:"wwid"`
	// VolumeGroupUUID is the LVM UUID Core observed for a shared_lvm volume group.
	VolumeGroupUUID string `json:"volume_group_uuid,omitempty"`
}

// StorageIdentity is observed and canonicalized by Core. It is how Core detects a replaced
// mount or an alias; a registration request may leave it empty until Core verifies the source.
type StorageIdentity struct {
	Local *LocalStorageIdentity `json:"local,omitempty"`
	NFS   *NFSStorageIdentity   `json:"nfs,omitempty"`
	ZFS   *ZFSStorageIdentity   `json:"zfs,omitempty"`
	SMB   *SMBStorageIdentity   `json:"smb,omitempty"`
	ISCSI *ISCSIStorageIdentity `json:"iscsi,omitempty"`
}

// String is a stable, secret-free identity comparison value for Core-to-Core access reports.
func (s StorageIdentity) String() string { b, _ := json.Marshal(s); return string(b) }

type StorageCapabilities struct {
	VMDisk          bool     `json:"vm_disk"`
	ISO             bool     `json:"iso"`
	Thin            bool     `json:"thin"`
	Thick           bool     `json:"thick"`
	Shared          bool     `json:"shared"`
	EligibleHostIDs []string `json:"eligible_host_ids,omitempty"`
}

type StorageAccess struct {
	Status              string    `json:"status"`
	Readable            bool      `json:"readable"`
	Writable            bool      `json:"writable"`
	TotalBytes          uint64    `json:"total_bytes,omitempty"`
	AvailableBytes      *uint64   `json:"available_bytes,omitempty"`
	EffectiveQuotaBytes *uint64   `json:"effective_quota_bytes,omitempty"`
	ObservedAt          time.Time `json:"observed_at,omitempty"`
	Error               string    `json:"error,omitempty"`
	// ZFSPool carries `zpool status` detail for a ZFS repository, so a degraded pool
	// reports which device failed and how far its resilver has got.
	ZFSPool *ZFSPoolStatus `json:"zfs_pool,omitempty"`
	// ISCSIPaths reports each portal's path to a multipath iSCSI LUN on this host.
	ISCSIPaths []ISCSIPathStatus `json:"iscsi_paths,omitempty"`
}

// ISCSIPathStatus is one portal's path to a multipath LUN. State is "active" (logged in and
// in use by the multipath device), "failed" (logged in but the device reports it failed) or
// "missing" (no session or no device for this portal).
type ISCSIPathStatus struct {
	Portal string `json:"portal"`
	State  string `json:"state"`
}

// StorageLifecycleRequest changes an existing repository. Register deliberately remains the
// Command.Storage shape; that lets local journals replay unchanged.
type StorageLifecycleRequest struct {
	Action             string               `json:"action"`
	RepositoryID       string               `json:"repository_id"`
	ClusterID          string               `json:"cluster_id"`
	HostID             string               `json:"host_id"`
	ExpectedGeneration uint64               `json:"expected_generation,omitempty"`
	Registration       *StorageRegistration `json:"registration,omitempty"`
	CredentialReceipt  string               `json:"credential_receipt,omitempty"`
}

// StorageCredentialOffer only grants an addressed Core the chance to redeem an opaque handle.
// It never contains credential bytes and is safe in the normal report response.
type StorageCredentialOffer struct {
	Handle                string    `json:"handle"`
	RequestID             string    `json:"request_id"`
	ClusterID             string    `json:"cluster_id"`
	HostID                string    `json:"host_id"`
	RepositoryID          string    `json:"repository_id,omitempty"`
	RegistrationRequestID string    `json:"registration_request_id,omitempty"`
	ExpiresAt             time.Time `json:"expires_at"`
}

// StorageCredentials appears only in the transient, authenticated credential handoff body.
// It must never be embedded in Command, a journal record, inventory, result, or diagnostic.
type StorageCredentials struct {
	Username      string `json:"username,omitempty"`
	Secret        string `json:"secret,omitempty"`
	Domain        string `json:"domain,omitempty"`
	SSHPrivateKey string `json:"ssh_private_key,omitempty"`
	SSHKnownHosts string `json:"ssh_known_hosts,omitempty"`
}
type StorageCredentialHandoff struct {
	Offer       StorageCredentialOffer `json:"offer"`
	Credentials StorageCredentials     `json:"credentials"`
}
type StorageCredentialReceipt struct {
	Receipt               string    `json:"receipt"`
	RequestID             string    `json:"request_id"`
	ClusterID             string    `json:"cluster_id"`
	HostID                string    `json:"host_id"`
	RepositoryID          string    `json:"repository_id,omitempty"`
	RegistrationRequestID string    `json:"registration_request_id,omitempty"`
	Status                string    `json:"status"`
	Error                 string    `json:"error,omitempty"`
	RetireEligible        bool      `json:"retire_eligible,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
}

// StorageCredentialRetireRequest removes an unreferenced Core-local credential receipt. The
// receipt is opaque: this command never carries credential bytes or a password-derived value.
type StorageCredentialRetireRequest struct {
	Receipt   string `json:"receipt"`
	ClusterID string `json:"cluster_id"`
	HostID    string `json:"host_id"`
}

// StorageDiscoveryRequest is a short-lived Core observation request.  It is never a
// repository command: neither the Controller nor Core journals it, and credentials (if
// supplied for SMB discovery) exist only for this one authenticated exchange.
type StorageDiscoveryRequest struct {
	RequestID   string              `json:"request_id"`
	ClusterID   string              `json:"cluster_id"`
	HostID      string              `json:"host_id"`
	Kind        string              `json:"kind"`
	Server      string              `json:"server,omitempty"`
	Path        string              `json:"path,omitempty"`
	TargetIQN   string              `json:"target_iqn,omitempty"`
	Credentials *StorageCredentials `json:"credentials,omitempty"`
	// Import asks a Local or ZFS scan for what Import existing data can attach: ZFS pools the
	// host's disks hold that are not imported, or filesystems that are not mounted, beside the
	// mounted candidates, each of which then reports RecoveryRecord.
	Import bool `json:"import,omitempty"`
}

type StorageDiscoveryCandidate struct {
	Kind      string        `json:"kind"`
	Source    StorageSource `json:"source"`
	Path      string        `json:"path,omitempty"`
	Browsable bool          `json:"browsable"`
	// Existing is true when Core observed a leftover or current Nex repository
	// marker in that folder. It is advisory for picking; registration still
	// verifies identity and access.
	Existing bool       `json:"existing,omitempty"`
	Device   *ZFSDevice `json:"device,omitempty"`
	// AdvertisedPortals are the portals an iSCSI target reported in SendTargets discovery,
	// canonical host:port. They are offered as additional paths; nothing is logged in.
	AdvertisedPortals []string `json:"advertised_portals,omitempty"`
	// ZFSPool is a pool an import scan found that is not imported; Filesystem is a filesystem
	// it found that is not mounted. RecoveryRecord says a mounted candidate's .nex-recovery
	// directory holds a recovery record; an unmounted one is never read, so it is unknown.
	ZFSPool        *ZFSImportablePool `json:"zfs_pool,omitempty"`
	Filesystem     *LocalFilesystem   `json:"filesystem,omitempty"`
	RecoveryRecord bool               `json:"recovery_record,omitempty"`
}

// ZFSImportablePool is a pool `zpool import` lists. Foreign says another system imported it last,
// named by LastHostname; importing it then needs the operator's confirmation that that system is
// powered off, unless SameMachine says it was an earlier installation on this same machine, which
// Core proved from the hardware, not from the name. NexRepositoryID is the repository ID its name nex-<id> carries, when it has one.
type ZFSImportablePool struct {
	Name            string `json:"name"`
	GUID            string `json:"guid"`
	State           string `json:"state"`
	LastHostname    string `json:"last_hostname,omitempty"`
	Foreign         bool   `json:"foreign,omitempty"`
	SameMachine     bool   `json:"same_machine,omitempty"`
	NexRepositoryID string `json:"nex_repository_id,omitempty"`
}

// LocalFilesystem is an ext4, XFS or Btrfs filesystem on a disk, partition, md array or local LVM
// volume that is not mounted and is not on a system disk.
type LocalFilesystem struct {
	UUID      string `json:"uuid"`
	Type      string `json:"type"`
	Label     string `json:"label,omitempty"`
	SizeBytes uint64 `json:"size_bytes,omitempty"`
}

type ZFSDevice struct {
	ByID        string `json:"by_id"`
	Model       string `json:"model,omitempty"`
	Serial      string `json:"serial,omitempty"`
	SizeBytes   uint64 `json:"size_bytes"`
	Rotational  bool   `json:"rotational"`
	Eligibility string `json:"eligibility"`
	Fingerprint string `json:"fingerprint"`
}

type ZFSProvisionDevice struct {
	ByID              string `json:"by_id"`
	Serial            string `json:"serial"`
	SizeBytes         uint64 `json:"size_bytes"`
	EraseConfirmation string `json:"erase_confirmation,omitempty"`
	Fingerprint       string `json:"fingerprint"`
}

type ZFSProvisionHost struct {
	HostID  string               `json:"host_id"`
	Layout  string               `json:"layout"`
	Devices []ZFSProvisionDevice `json:"devices"`
	// Spares are hot spares: ZFS resilvers onto one by itself when a data disk fails.
	// They satisfy no part of the layout rule, so they are counted separately.
	Spares []ZFSProvisionDevice `json:"spares,omitempty"`
}

// ZFSReplaceRequest replaces one failed leaf of a provisioned pool with one disk the
// operator picked from the same discovery listing the wizard uses. OldDevice is the leaf
// as `zpool status` reports it on that host; Core revalidates both against a fresh
// observation before it touches anything.
type ZFSReplaceRequest struct {
	OperationID  string             `json:"operation_id"`
	RepositoryID string             `json:"repository_id"`
	ClusterID    string             `json:"cluster_id"`
	HostID       string             `json:"host_id"`
	OldDevice    string             `json:"old_device"`
	Device       ZFSProvisionDevice `json:"device"`
}

func (r ZFSReplaceRequest) Valid() error {
	if err := requireNonEmptyBoundedID(r.OperationID, "ZFS disk replacement requires an operation ID"); err != nil {
		return err
	}
	if !storageOpaqueID.MatchString(r.OperationID) {
		return errors.New("ZFS disk replacement requires an operation ID")
	}
	if !storageOpaqueID.MatchString(r.RepositoryID) || !storageOpaqueID.MatchString(r.ClusterID) || !storageOpaqueID.MatchString(r.HostID) {
		return errors.New("ZFS disk replacement requires a repository, pool and host")
	}
	// The failed leaf is named exactly as the pool observation reports it, which for a
	// provisioned repository is the by-id path of the partition ZFS created on the disk
	// the pool was given.
	if !strings.HasPrefix(r.OldDevice, "/dev/disk/by-id/") || strings.ContainsAny(r.OldDevice, "\x00\r\n") {
		return errors.New("ZFS disk replacement names the failed device by its /dev/disk/by-id path")
	}
	if r.OldDevice == r.Device.ByID || strings.HasPrefix(r.OldDevice, r.Device.ByID+"-part") {
		return errors.New("the replacement must be a different disk from the failed one")
	}
	return validZFSDevice(r.Device)
}

// Repository identity is deliberately absent: Nex Core assigns it while
// durably accepting this master-owned request.
type ZFSProvisionRequest struct {
	// RepositoryID is empty for a new repository. A later cluster-scoped host
	// configuration names an existing Core-owned identity only.
	RepositoryID string             `json:"repository_id,omitempty"`
	Name         string             `json:"name"`
	ClusterID    string             `json:"cluster_id"`
	Scope        string             `json:"scope"`
	Hosts        []ZFSProvisionHost `json:"hosts"`
}

type ZFSProvisionHostResult struct {
	RepositoryID string               `json:"repository_id"`
	ClusterID    string               `json:"cluster_id"`
	Name         string               `json:"name"`
	Scope        string               `json:"scope"`
	HostID       string               `json:"host_id"`
	Layout       string               `json:"layout"`
	Devices      []ZFSProvisionDevice `json:"devices"`
	Status       string               `json:"status"`
	Error        string               `json:"error,omitempty"`
	PoolGUID     string               `json:"pool_guid,omitempty"`
	DatasetGUID  string               `json:"dataset_guid,omitempty"`
}

// ISCSILUNDiscovery contains only observed identity from a transient read-only inspection.
type ISCSILUNDiscovery struct {
	LUN            uint64 `json:"lun"`
	WWID           string `json:"wwid,omitempty"`
	FilesystemUUID string `json:"filesystem_uuid,omitempty"`
	FilesystemType string `json:"filesystem_type,omitempty"`
	SizeBytes      uint64 `json:"size_bytes,omitempty"`
	Error          string `json:"error,omitempty"`
	// VolumeGroup names the Nex shared LVM volume group found on the LUN, derived from the
	// physical volume UUID Core writes. An import attaches it instead of erasing the LUN.
	VolumeGroup string `json:"volume_group,omitempty"`
	// LeasesChecked says the volume group's sanlock lockspace was read. LeaseHostIDs are the
	// host IDs still holding it: another host may be using the LUN, or one stopped uncleanly.
	LeasesChecked bool     `json:"leases_checked,omitempty"`
	LeaseHostIDs  []uint64 `json:"lease_host_ids,omitempty"`
}

// StorageDiscoveryResult deliberately returns only operator-safe source metadata and
// directory names. Credentials, mount options, device paths and command output stay Core-local.
type StorageDiscoveryResult struct {
	RequestID  string                      `json:"request_id"`
	ClusterID  string                      `json:"cluster_id"`
	HostID     string                      `json:"host_id"`
	Status     string                      `json:"status"`
	Candidates []StorageDiscoveryCandidate `json:"candidates,omitempty"`
	// ISCSILUNs is omitted when empty: on a succeeded selected-target result, absence means none.
	ISCSILUNs  []ISCSILUNDiscovery `json:"iscsi_luns,omitempty"`
	Error      string              `json:"error,omitempty"`
	ObservedAt time.Time           `json:"observed_at"`
}

var zfsName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*(/[A-Za-z0-9][A-Za-z0-9_.:-]*)*$`)
var storageSMBShareName = regexp.MustCompile(`^[\pL\pN][\pL\pN ._$:()\-]*$`)
var storageUUID = regexp.MustCompile(`^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$`)
var iscsiWWID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,255}$`)
var storageOpaqueID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
var storageMarkerID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var zfsDeviceFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
var sharedVolumeGroup = regexp.MustCompile(`^nex_[0-9a-f]{32}$`)

func storagePath(raw string) bool {
	return filepath.IsAbs(raw) && raw != "/" && filepath.Clean(raw) == raw && !strings.ContainsAny(raw, "\x00\r\n")
}
func storageManagedMountPath(raw string) bool {
	return storagePath(raw) && !strings.ContainsAny(raw, "%\\") && !strings.ContainsFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}
func storageServer(raw string) bool {
	return raw != "" && len(raw) <= 253 && !strings.ContainsAny(raw, "/\\\x00 \t\r\n;'\"`$&|<>()")
}

// canonicalISCSIPortal returns host:port with a lowercase host and the default port 3260
// filled in, or "" when raw is not a plain host[:port].
func canonicalISCSIPortal(raw string) string {
	host, port, found := strings.Cut(raw, ":")
	if !found {
		port = "3260"
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if host == "" || err != nil || n == 0 || strings.ContainsFunc(host, func(c rune) bool {
		return !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '.' && c != '-'
	}) {
		return ""
	}
	return strings.ToLower(host) + ":" + strconv.FormatUint(n, 10)
}

func storageSubdirectory(raw string) bool {
	if raw == "" {
		return true
	}
	return !filepath.IsAbs(raw) && filepath.Clean(raw) == raw && raw != "." && raw != ".." && !strings.HasPrefix(raw, "../") && !strings.ContainsAny(raw, "\\\x00\r\n") && !strings.ContainsFunc(raw, unicode.IsControl)
}

// ValidSMBShare checks a share name from registration or discovery.
func ValidSMBShare(raw string) bool {
	return utf8.RuneCountInString(raw) <= 254 && strings.TrimSpace(raw) == raw && storageSMBShareName.MatchString(raw)
}

// ValidSMBDomain accepts an empty domain or a plain domain/workgroup name. It is used for
// mount credentials, so it refuses every separator or quoting character.
func ValidSMBDomain(raw string) bool {
	if raw == "" {
		return true
	}
	return len(raw) <= 253 && strings.TrimSpace(raw) == raw && !strings.ContainsAny(raw, "/\\=, \t;'\"`$&|<>()") && !strings.ContainsFunc(raw, unicode.IsControl)
}

// ValidateStorageRegistration validates client-supplied intent as well as Core replay input.
// Empty Kind with only Path is the v1 local-directory representation and normalizes to local
// for callers through StorageKind; it is intentionally not rewritten in old journals.
func ValidateStorageRegistration(s StorageRegistration, allowEmptyID bool) error {
	return validateStorageRegistration(s, allowEmptyID, false, false)
}

// ValidateStoredStorageRegistration also accepts Core's resolved safe mount path for a
// remote source. The request validator above deliberately rejects it: Core chooses mount paths.
func ValidateStoredStorageRegistration(s StorageRegistration, allowEmptyID bool) error {
	return validateStorageRegistration(s, allowEmptyID, true, false)
}

func validateStorageRegistration(s StorageRegistration, allowEmptyID, allowResolvedPath, failedInitialization bool) error {
	if !allowEmptyID && s.ID == "" {
		return errors.New("storage repository ID is required")
	}
	kind := s.StorageKind()
	if kind == "" {
		return errors.New("storage type must be Local, NFS, ZFS, SMB or iSCSI")
	}
	if s.Tombstone {
		return errors.New("this storage repository was removed and cannot be added again")
	}
	if !allowResolvedPath && s.Identity.count() != 0 {
		return errors.New("storage identity is detected by the host and cannot be set")
	}
	if s.Identity.SMB != nil && s.Identity.SMB.MarkerID != "" && !storageMarkerID.MatchString(s.Identity.SMB.MarkerID) {
		return errors.New("SMB storage marker ID must be 32 lowercase hexadecimal characters")
	}
	if s.Source.count() > 1 {
		return errors.New("storage repository must have exactly one storage type")
	}
	switch kind {
	case StorageKindLocal:
		if !storagePath(s.Path) || s.Source.count() != 0 {
			return errors.New("local storage needs an absolute path, such as /srv/vms")
		}
	case StorageKindNFS:
		if s.Source.NFS == nil || !storageServer(s.Source.NFS.Server) || !storagePath(s.Source.NFS.Export) || !storageSubdirectory(s.Source.NFS.Directory) || (s.Path != "" && (!allowResolvedPath || !storagePath(s.Path))) {
			return errors.New("NFS storage needs a server and an absolute export path, such as /export/vms")
		}
	case StorageKindZFS:
		v := s.Source.ZFS
		if v == nil || !zfsName.MatchString(v.Pool) || !zfsName.MatchString(v.Dataset) || !storageManagedMountPath(v.MountPath) || (s.Path != "" && (!allowResolvedPath || !storagePath(s.Path))) {
			return errors.New("ZFS storage needs a pool, a dataset and an absolute mount path")
		}
	case StorageKindSMB:
		v := s.Source.SMB
		if v == nil || !storageServer(v.Server) || !ValidSMBShare(v.Share) || !storageSubdirectory(v.Directory) || (s.Path != "" && (!allowResolvedPath || !storagePath(s.Path))) {
			return errors.New("SMB storage needs a server and share")
		}
	case StorageKindISCSI:
		v := s.Source.ISCSI
		validTarget := v != nil && ValidISCSITarget(v.TargetIQN)
		if failedInitialization && v != nil {
			// Older admission allowed these targets; retain them only as failed pre-write evidence.
			validTarget = (strings.HasPrefix(v.TargetIQN, "iqn.") || strings.HasPrefix(v.TargetIQN, "eui.") || strings.HasPrefix(v.TargetIQN, "naa.")) && !strings.ContainsAny(v.TargetIQN, "/\\\x00 \t\r\n")
		}
		if v == nil || !storageServer(v.Portal) || !validTarget || !iscsiWWID.MatchString(v.WWID) {
			return errors.New("iSCSI storage needs a portal, a target IQN and a LUN WWID")
		}
		if len(v.AdditionalPortals) > MaxISCSIAdditionalPortals {
			return fmt.Errorf("iSCSI storage allows at most %d additional portals", MaxISCSIAdditionalPortals)
		}
		seen := map[string]bool{canonicalISCSIPortal(v.Portal): true}
		for _, portal := range v.AdditionalPortals {
			if !storageServer(portal) || canonicalISCSIPortal(portal) != portal || seen[portal] {
				return errors.New("each additional portal must be a different host:port of the same target")
			}
			seen[portal] = true
		}
		if v.Mode != ISCSIModeSharedLVM {
			return errors.New("iSCSI storage must use Shared iSCSI mode")
		}
		if !sharedVolumeGroup.MatchString(v.VolumeGroup) {
			return errors.New("Shared iSCSI storage needs the volume group the host created when it initialized the LUN")
		}
		if s.Path != "" && (!allowResolvedPath || s.Path != "/dev/"+v.VolumeGroup) {
			return errors.New("the host finds the Shared iSCSI volume group path itself; leave the path empty")
		}
		if s.CredentialReceipt != "" || s.CredentialPresent || s.CredentialRequestID != "" {
			return errors.New("iSCSI storage does not use CHAP; allow this host on the target instead")
		}
	default:
		return errors.New("storage type must be Local, NFS, ZFS, SMB or iSCSI")
	}
	return nil
}

// IsClusterSharedStorage identifies source types that may legitimately be prepared on
// more than one Core. It is not a VM execution lease: callers still authorize a
// single writable VM owner through the cluster master.
func IsClusterSharedStorage(s StorageRegistration) bool {
	return s.StorageKind() == StorageKindNFS || s.StorageKind() == StorageKindSMB || IsSharedLVM(s)
}

// IsSharedLVM identifies an iSCSI repository holding the cluster's sanlock-locked LVM volume group.
func IsSharedLVM(s StorageRegistration) bool {
	return s.StorageKind() == StorageKindISCSI && s.Source.ISCSI != nil && s.Source.ISCSI.Mode == ISCSIModeSharedLVM
}

// StorageBlocksClusterJoin keeps Core's precheck and the Controller preview in sync.
// A detached repository has neither kind nor path, so StorageKind returns "".
// This tombstone represents no active remote storage and cannot block a join.
func StorageBlocksClusterJoin(s StorageRegistration) bool {
	return !s.Tombstone && s.StorageKind() != StorageKindLocal
}

func (s StorageSource) count() int {
	n := 0
	if s.NFS != nil {
		n++
	}
	if s.ZFS != nil {
		n++
	}
	if s.SMB != nil {
		n++
	}
	if s.ISCSI != nil {
		n++
	}
	return n
}

func (s StorageIdentity) count() int {
	n := 0
	if s.Local != nil {
		n++
	}
	if s.NFS != nil {
		n++
	}
	if s.ZFS != nil {
		n++
	}
	if s.SMB != nil {
		n++
	}
	if s.ISCSI != nil {
		n++
	}
	return n
}

// StorageKind returns local for v1 path-only registrations; all v2 callers should persist Kind.
func (s StorageRegistration) StorageKind() string {
	if s.Kind == "" && s.Path != "" && s.Source.count() == 0 {
		return StorageKindLocal
	}
	return s.Kind
}

func ValidateStorageLifecycle(v StorageLifecycleRequest) error {
	if v.RepositoryID == "" || v.ClusterID == "" || v.HostID == "" {
		return errors.New("storage lifecycle needs repository, cluster and host IDs")
	}
	switch v.Action {
	case "update":
		if v.ExpectedGeneration == 0 || v.Registration == nil {
			return errors.New("storage update needs expected generation and registration")
		}
		if v.Registration.ID != "" && v.Registration.ID != v.RepositoryID {
			return errors.New("storage update repository ID does not match registration")
		}
		if err := ValidateStorageRegistration(*v.Registration, true); err != nil {
			return fmt.Errorf("storage update: %w", err)
		}
	case "recheck":
		if v.Registration != nil || v.CredentialReceipt != "" {
			return errors.New("storage recheck cannot change configuration or credentials")
		}
	case "detach":
		if v.ExpectedGeneration == 0 || v.Registration != nil || v.CredentialReceipt != "" {
			return errors.New("storage detach needs expected generation only")
		}
	default:
		return errors.New("storage lifecycle action must be update, recheck or detach")
	}
	return nil
}

// ValidateStorageUpdate compares an update with Core's current registration. Shared LVM
// identity and transport are initialization-owned; generic updates may only rename it.
func ValidateStorageUpdate(current StorageRegistration, request StorageLifecycleRequest) error {
	if err := ValidateStorageLifecycle(request); err != nil {
		return err
	}
	if request.Action != "update" {
		return nil
	}
	next := *request.Registration
	if !IsSharedLVM(current) && !IsSharedLVM(next) {
		return nil
	}
	if !IsSharedLVM(current) || !IsSharedLVM(next) {
		return errors.New("Shared iSCSI mode cannot be changed; initialize a new repository instead")
	}
	if !current.Source.ISCSI.Equal(*next.Source.ISCSI) || request.CredentialReceipt != "" ||
		next.CredentialReceipt != "" || next.CredentialPresent || next.CredentialRequestID != "" {
		return errors.New("only the name of Shared iSCSI storage can be changed")
	}
	return nil
}

func ValidateStorageCredentialRetire(v StorageCredentialRetireRequest) error {
	if !storageOpaqueID.MatchString(v.Receipt) || !storageOpaqueID.MatchString(v.ClusterID) || !storageOpaqueID.MatchString(v.HostID) {
		return errors.New("credential retirement needs valid receipt, cluster and host IDs")
	}
	return nil
}

func ValidateStorageDiscovery(v StorageDiscoveryRequest) error {
	if !storageOpaqueID.MatchString(v.RequestID) || !storageOpaqueID.MatchString(v.ClusterID) || !storageOpaqueID.MatchString(v.HostID) {
		return errors.New("storage discovery needs valid request, cluster and host IDs")
	}
	if v.Kind != StorageKindLocal && v.Kind != StorageKindNFS && v.Kind != StorageKindZFS && v.Kind != StorageKindSMB && v.Kind != StorageKindISCSI && v.Kind != "zfs-device" {
		return errors.New("storage scan type must be Local, NFS, ZFS, SMB, iSCSI or ZFS disks")
	}
	if v.Server != "" && !storageServer(v.Server) {
		return errors.New("server name or address is not valid")
	}
	if v.Path != "" && !storagePath(v.Path) {
		return errors.New("path must be an absolute path, such as /export/vms")
	}
	if v.Credentials != nil && (len(v.Credentials.Secret) > 4096 || len(v.Credentials.Username) > 253 || !ValidSMBDomain(v.Credentials.Domain) || strings.ContainsAny(v.Credentials.Username+v.Credentials.Secret+v.Credentials.Domain, "\x00\r\n")) {
		return errors.New("username, password or domain is not valid")
	}
	if v.Kind == StorageKindSMB && v.Server == "" {
		return errors.New("enter the SMB server to scan")
	}
	if v.Kind == StorageKindISCSI && v.Server == "" {
		return errors.New("enter the iSCSI portal to scan")
	}
	if v.TargetIQN != "" && (v.Kind != StorageKindISCSI || !ValidISCSITarget(v.TargetIQN)) {
		return errors.New("target IQN applies only to an iSCSI scan and must be valid")
	}
	if v.Kind == StorageKindISCSI && v.Credentials != nil {
		return errors.New("iSCSI scan does not use CHAP; allow this host on the target instead")
	}
	if v.Import && v.Kind != StorageKindLocal && v.Kind != StorageKindZFS {
		return errors.New("a scan for existing data applies only to Local and ZFS storage")
	}
	return nil
}

// MaxISCSILUNDiscoveries bounds one selected-target inspection result.
const MaxISCSILUNDiscoveries = 64

// MaxStorageDiscoveryCandidates bounds the candidates of one scan.
const MaxStorageDiscoveryCandidates = 256

// ValidateStorageDiscoveryResult bounds the one field family a Core could otherwise use to
// inflate controller memory or put control characters in front of an operator.
func ValidateStorageDiscoveryResult(v StorageDiscoveryResult) error {
	if len(v.ISCSILUNs) > MaxISCSILUNDiscoveries || (len(v.ISCSILUNs) > 0 && v.Status != "succeeded") || !printableASCII(v.Error, 511) || len(v.Candidates) > MaxStorageDiscoveryCandidates {
		return errors.New("the host returned a storage scan result that could not be read")
	}
	for _, c := range v.Candidates {
		if p := c.ZFSPool; p != nil && (!zfsName.MatchString(p.Name) || !printableASCII(p.GUID, 32) || !printableASCII(p.State, 63) || !printableASCII(p.LastHostname, 255) || p.NexRepositoryID != "" && !storageOpaqueID.MatchString(p.NexRepositoryID)) {
			return errors.New("the host returned a storage scan result that could not be read")
		}
		if f := c.Filesystem; f != nil && (!storageUUID.MatchString(f.UUID) || f.Type != "ext4" && f.Type != "xfs" && f.Type != "btrfs" || !printableASCII(f.Label, 255)) {
			return errors.New("the host returned a storage scan result that could not be read")
		}
	}
	seen := make(map[uint64]bool, len(v.ISCSILUNs))
	for _, lun := range v.ISCSILUNs {
		if seen[lun.LUN] || !printableASCII(lun.WWID, 255) || !printableASCII(lun.FilesystemUUID, 255) || !printableASCII(lun.FilesystemType, 63) || !printableASCII(lun.Error, 511) || !ValidISCSILUNImportObservation(lun) {
			return errors.New("the host returned a storage scan result that could not be read")
		}
		seen[lun.LUN] = true
	}
	return nil
}

// ValidISCSILUNImportObservation checks the import fields of one inspected LUN: they describe only
// a Core-written shared LVM physical volume, and lease host IDs come only from a lockspace read.
func ValidISCSILUNImportObservation(lun ISCSILUNDiscovery) bool {
	if lun.VolumeGroup == "" {
		return !lun.LeasesChecked && len(lun.LeaseHostIDs) == 0
	}
	if !sharedVolumeGroup.MatchString(lun.VolumeGroup) || (!lun.LeasesChecked && len(lun.LeaseHostIDs) != 0) || len(lun.LeaseHostIDs) > int(ClusterSanlockMaxHostID) {
		return false
	}
	seen := make(map[uint64]bool, len(lun.LeaseHostIDs))
	for _, id := range lun.LeaseHostIDs {
		if id == 0 || id > ClusterSanlockMaxHostID || seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

func printableASCII(value string, limit int) bool {
	if len(value) > limit {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < ' ' || value[i] > '~' {
			return false
		}
	}
	return true
}

// ValidISCSITarget accepts an iSCSI name (RFC 3720 allows at most 223 bytes) without URL
// delimiters or control characters.
func ValidISCSITarget(target string) bool {
	if len(target) > 223 || !(strings.HasPrefix(target, "iqn.") || strings.HasPrefix(target, "eui.") || strings.HasPrefix(target, "naa.")) {
		return false
	}
	for _, c := range target {
		if c < '!' || c > '~' || strings.ContainsRune("/\\", c) {
			return false
		}
	}
	return true
}

func ValidateZFSProvision(v ZFSProvisionRequest) error {
	if !storageOpaqueID.MatchString(v.ClusterID) || (v.RepositoryID != "" && !storageOpaqueID.MatchString(v.RepositoryID)) || strings.TrimSpace(v.Name) == "" || len(v.Name) > 128 || (v.Scope != "host" && v.Scope != "cluster") || len(v.Hosts) == 0 {
		return errors.New("a ZFS pool needs a name of up to 128 characters, a scope and at least one host")
	}
	seen := map[string]bool{}
	for _, host := range v.Hosts {
		if !storageOpaqueID.MatchString(host.HostID) || seen[host.HostID] || !ValidZFSLayout(ZFSLayout(host.Layout, len(host.Devices)), len(host.Devices)) {
			return errors.New("each host must be chosen once, with a disk layout that suits its disk count")
		}
		seen[host.HostID] = true
		byID := map[string]bool{}
		for _, device := range append(append([]ZFSProvisionDevice{}, host.Devices...), host.Spares...) {
			if err := validZFSDevice(device); err != nil {
				return err
			}
			if byID[device.ByID] {
				return errors.New("the same disk is selected twice")
			}
			byID[device.ByID] = true
		}
	}
	if v.Scope == "host" && len(v.Hosts) != 1 {
		return errors.New("a single-host ZFS pool needs exactly one host")
	}
	return nil
}

// validZFSDevice applies the selected-disk rules shared by provisioning and replacement:
// a stable by-id identity, a serial, a size, the discovery fingerprint, and an erase
// confirmation that names the disk it erases.
func validZFSDevice(device ZFSProvisionDevice) error {
	if !strings.HasPrefix(device.ByID, "/dev/disk/by-id/") || strings.ContainsAny(device.ByID, "\x00\r\n") || device.Serial == "" || device.SizeBytes == 0 || !zfsDeviceFingerprint.MatchString(device.Fingerprint) {
		return errors.New("a selected disk has no stable ID, serial or size; scan the disks again")
	}
	if device.EraseConfirmation != "" && device.EraseConfirmation != device.ByID {
		return errors.New("to confirm the erase, type the selected disk's /dev/disk/by-id path")
	}
	return nil
}

// ValidZFSLayout reports whether an explicit layout can be built from exactly
// this many devices. An empty layout is not a layout: callers that accept the
// Core default resolve it with ZFSLayout first, so the default is visible where
// it is applied rather than hidden in this check.
func ValidZFSLayout(layout string, devices int) bool {
	switch layout {
	case "single":
		return devices == 1
	case "mirror":
		return devices == 2 || devices == 3
	case "raidz1":
		return devices >= 3
	case "raidz2":
		return devices >= 4
	case "raidz3":
		return devices >= 5
	case "striped_mirrors":
		return devices >= 4 && devices%2 == 0
	}
	return false
}

// ZFSLayout applies Core's fixed defaults when an operator did not request an
// override. It is shared by validation, the host worker and API clients.
func ZFSLayout(layout string, devices int) string {
	if layout != "" {
		return layout
	}
	if devices == 1 {
		return "single"
	}
	if devices == 2 {
		return "mirror"
	}
	return "raidz1"
}
