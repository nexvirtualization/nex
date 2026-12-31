// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// BackupManifestVersion is the version every new VM point writes; a point is incremental when
	// it has a cbt block. Version 1 is the same format, written before incrementals existed.
	BackupManifestVersion = 3
	BackupCaptureAuto     = "auto"
	BackupCaptureStopped  = "stopped"
	// BackupCaptureOnline is a crash-consistent snapshot of a running VM.
	BackupCaptureOnline   = "crash"
	BackupCaptureQuiesced = "quiesced"
	BackupKindBackupNow   = "backup-now"
	BackupKindRestoreNew  = "backup-restore-as-new"
	BackupRepoKindNFS     = "nfs"
	BackupRepoKindSMB3    = "smb3"
	BackupRepoKindS3      = "s3"
	BackupRepoKindSFTP    = "sftp"
	BackupRepoKindGDrive  = "gdrive"
)

// Application recovery points.
const (
	// BackupManifestAppVersion is the version every new application point writes. Version 2 is the
	// same format, written before custom Docker Swarm networks were recorded.
	BackupManifestAppVersion = 4
	// BackupSourceApp is the kind of an application manifest and recovery point.
	BackupSourceApp              = "app"
	BackupAppStorageShare        = "share"
	BackupAppSkipNotSelected     = "not-selected"
	BackupAppSkipUndecided       = "undecided"
	BackupKindAppBackupNow       = "app-backup-now"
	BackupKindAppRestoreReplace  = "app-restore-replace"
	BackupKindAppRestoreRecreate = "app-restore-recreate"
	// backupAppMaxFolders bounds the folders of one application in a point, job or request.
	backupAppMaxFolders = 128
	// backupAppRecordMaxBytes leaves a quarter of the manifest cap for the folder lists: at most
	// backupAppMaxFolders entries of bounded text, about 2 KiB each.
	backupAppRecordMaxBytes = BackupManifestMaxBytes * 3 / 4
)

// ValidBackupConsistency reports whether consistency is a known backup capture mode.
func ValidBackupConsistency(consistency string) bool {
	switch consistency {
	case BackupCaptureStopped, BackupCaptureOnline, BackupCaptureQuiesced:
		return true
	default:
		return false
	}
}

// ValidBackupCaptureMode accepts a requested mode, including automatic selection.
func ValidBackupCaptureMode(mode string) bool {
	return mode == BackupCaptureAuto || ValidBackupConsistency(mode)
}

// ValidBackupAppCaptureMode accepts a requested application capture mode; quiesced is VM-only.
func ValidBackupAppCaptureMode(mode string) bool {
	return mode == BackupCaptureAuto || mode == BackupCaptureStopped || mode == BackupCaptureOnline
}

// BackupConsistencyRunning includes requests that may capture a running VM.
func BackupConsistencyRunning(consistency string) bool {
	return consistency == BackupCaptureAuto || consistency == BackupCaptureOnline || consistency == BackupCaptureQuiesced
}

// BackupRepository is the master-owned backup destination registration.
// Schema validity does not imply that a Core supports the destination kind.
type BackupRepository struct {
	ID        string `json:"id"`
	ClusterID string `json:"cluster_id"`
	Name      string `json:"name"`
	// SiteName is the Controller-supplied site of the cluster, fixed at registration; it
	// names the top folder of new recovery points.
	SiteName             string                            `json:"site_name,omitempty"`
	Kind                 string                            `json:"kind"`
	Source               NFSStorageSource                  `json:"source,omitempty,omitzero"`
	Identity             *NFSStorageIdentity               `json:"identity,omitempty"`
	SMBSource            *SMBStorageSource                 `json:"smb_source,omitempty"`
	S3Source             *BackupS3Source                   `json:"s3_source,omitempty"`
	SFTPSource           *BackupSFTPSource                 `json:"sftp_source,omitempty"`
	GDriveSource         *BackupGDriveSource               `json:"gdrive_source,omitempty"`
	SMBIdentity          *SMBStorageIdentity               `json:"smb_identity,omitempty"`
	RemoteIdentity       *BackupRemoteIdentity             `json:"remote_identity,omitempty"`
	CredentialRef        string                            `json:"credential_ref,omitempty"`
	Health               BackupRepositoryHealth            `json:"health,omitempty"`
	LastHealthTransition *BackupRepositoryHealthTransition `json:"last_health_transition,omitempty"`
	MountPath            string                            `json:"mount_path,omitempty"`
	Access               StorageAccess                     `json:"access,omitempty"`
	// MemberAccess is master-reported per-host observed write/restore access.
	MemberAccess []ClusterStorageAccess `json:"member_access,omitempty"`
	CreatedAt    time.Time              `json:"created_at,omitempty"`
	UpdatedAt    time.Time              `json:"updated_at,omitempty"`
}

type BackupS3Source struct {
	Endpoint string `json:"endpoint"`
	Bucket   string `json:"bucket"`
	Prefix   string `json:"prefix,omitempty"`
	// Region signs requests; empty means us-east-1.
	Region string `json:"region,omitempty"`
	// CertificateSHA256 pins the endpoint's leaf certificate (lowercase hex SHA-256 of its DER)
	// in place of system-root and hostname verification, for self-signed endpoints. Empty uses
	// the system roots. It is trust, not identity: a re-pin replaces the repository in place.
	CertificateSHA256 string `json:"certificate_sha256,omitempty"`
}

type BackupSFTPSource struct {
	Host          string `json:"host"`
	Port          uint16 `json:"port,omitempty"`
	Root          string `json:"root"`
	HostKeySHA256 string `json:"host_key_sha256"`
}

// BackupGDriveSource is Nex's folder in one Google account's Drive. The IDs identify it; the
// email and folder name are for display and can change.
type BackupGDriveSource struct {
	AccountID    string `json:"account_id"`
	AccountEmail string `json:"account_email,omitempty"`
	FolderID     string `json:"folder_id"`
	FolderName   string `json:"folder_name"`
}

// Fingerprint is a Core-observed, backend-specific destination identity.
type BackupRemoteIdentity struct {
	Fingerprint string `json:"fingerprint"`
}

// A repository whose code is storage_full or upload_limit is online: it reads, and takes no backups.
const (
	BackupHealthSignIn        = "sign_in"
	BackupHealthFolderMissing = "folder_missing"
	BackupHealthStorageFull   = "storage_full"
	BackupHealthUploadLimit   = "upload_limit"
	BackupHealthClock         = "clock"
)

type BackupRepositoryHealth struct {
	Status     string    `json:"status,omitempty"`
	ObservedAt time.Time `json:"observed_at,omitempty"`
	Error      string    `json:"error,omitempty"`
	Code       string    `json:"code,omitempty"` // BackupHealth*, when the operator can act on it
}

type BackupRepositoryHealthTransition struct {
	Status string    `json:"status"`
	At     time.Time `json:"at"`
	Error  string    `json:"error,omitempty"`
}

func (r BackupRepository) Valid() error {
	if !ValidSnapshotOperationID(r.ID) || (r.ClusterID != "" && len(r.ClusterID) > 128) ||
		!ValidResourceName(r.Name) || len(r.SiteName) > 200 || !utf8.ValidString(r.SiteName) {
		return errors.New("backup repository identity is invalid")
	}
	if r.CredentialRef != "" && !ValidSnapshotOperationID(r.CredentialRef) {
		return errors.New("backup repository credential reference is invalid")
	}
	if r.Health.Status != "" && r.Health.Status != "online" && r.Health.Status != "offline" && r.Health.Status != "unknown" || len(r.Health.Error) > 4096 {
		return errors.New("backup repository health is invalid")
	}
	if (r.Health.Status == "online" || r.Health.Status == "offline") && r.Health.ObservedAt.IsZero() {
		return errors.New("backup repository health observation time is missing")
	}
	if r.LastHealthTransition != nil && (r.LastHealthTransition.Status != "offline" && r.LastHealthTransition.Status != "recovered" ||
		r.LastHealthTransition.At.IsZero() || len(r.LastHealthTransition.Error) > 4096) {
		return errors.New("backup repository health transition is invalid")
	}
	if r.RemoteIdentity != nil && !lowerSHA256(r.RemoteIdentity.Fingerprint) {
		return errors.New("backup repository remote identity is invalid")
	}
	if r.GDriveSource != nil && r.Kind != BackupRepoKindGDrive {
		return errors.New("backup repository source is for another kind")
	}
	switch r.Kind {
	case BackupRepoKindNFS:
		if r.SMBSource != nil || r.S3Source != nil || r.SFTPSource != nil || r.SMBIdentity != nil || r.RemoteIdentity != nil || r.CredentialRef != "" || !validBackupNFS(r.Source) {
			return errors.New("backup repository NFS source is invalid")
		}
	case BackupRepoKindSMB3:
		// Server/Share become mount.cifs What=//Server/Share; reuse the storage mount
		// validators so shell metacharacters never reach the unit file.
		if r.Source != (NFSStorageSource{}) || r.SMBSource == nil || r.S3Source != nil || r.SFTPSource != nil || r.Identity != nil || r.RemoteIdentity != nil || !storageServer(r.SMBSource.Server) || !ValidSMBShare(r.SMBSource.Share) || !validBackupRelative(r.SMBSource.Directory) {
			return errors.New("backup repository SMB3 source is invalid")
		}
	case BackupRepoKindS3:
		if r.Source != (NFSStorageSource{}) || r.SMBSource != nil || r.S3Source == nil || r.SFTPSource != nil || r.Identity != nil || r.SMBIdentity != nil || !validBackupS3(*r.S3Source) {
			return errors.New("backup repository S3 source is invalid")
		}
	case BackupRepoKindSFTP:
		if r.Source != (NFSStorageSource{}) || r.SMBSource != nil || r.S3Source != nil || r.SFTPSource == nil || r.Identity != nil || r.SMBIdentity != nil || !validBackupHost(r.SFTPSource.Host) || !validBackupRoot(r.SFTPSource.Root) || !validBackupHostKey(r.SFTPSource.HostKeySHA256) {
			return errors.New("backup repository SFTP source is invalid")
		}
	case BackupRepoKindGDrive:
		if r.Source != (NFSStorageSource{}) || r.SMBSource != nil || r.S3Source != nil || r.SFTPSource != nil || r.GDriveSource == nil || r.Identity != nil || r.SMBIdentity != nil || r.GDriveSource.Valid() != nil {
			return errors.New("backup repository Google Drive source is invalid")
		}
	default:
		return errors.New("backup repository kind is invalid")
	}
	if BackupKindIsRemote(r.Kind) && r.MountPath != "" {
		return errors.New("remote backup repository cannot have a mount path")
	}
	if r.MountPath != "" && (!filepath.IsAbs(r.MountPath) || filepath.Clean(r.MountPath) != r.MountPath) {
		return errors.New("backup repository mount path is invalid")
	}
	return nil
}

func validBackupNFS(source NFSStorageSource) bool {
	return !(strings.TrimSpace(source.Server) == "" || strings.TrimSpace(source.Export) == "" ||
		strings.ContainsAny(source.Server, "/\\\x00") || strings.ContainsRune(source.Export, '\x00') ||
		(source.Directory != "" && (filepath.IsAbs(source.Directory) || strings.Contains(source.Directory, "..") ||
			strings.ContainsRune(source.Directory, '\x00'))))
}

// validBackupText bounds a destination field and refuses control characters,
// which would otherwise reach mount options, request lines and operator views.
func validBackupText(value string, max int) bool {
	return len(value) <= max && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

// validBackupHost accepts a bare DNS name or IP address; a port has its own field.
func validBackupHost(host string) bool {
	return host != "" && validBackupText(host, 253) && !strings.ContainsAny(host, "/\\@ ") &&
		(!strings.Contains(host, ":") || net.ParseIP(host) != nil)
}

func validBackupComponent(value string) bool {
	return value != "" && value != "." && value != ".." && validBackupText(value, 255) && !strings.ContainsAny(value, "/\\")
}

func validBackupRelative(path string) bool {
	return path == "" || !filepath.IsAbs(path) && filepath.Clean(path) == path && path != "." && path != ".." &&
		!strings.HasPrefix(path, "../") && validBackupText(path, 1024) && !strings.Contains(path, "\\")
}

func validBackupRoot(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && validBackupText(path, 1024)
}

func validBackupS3(source BackupS3Source) bool {
	endpoint, err := url.Parse(source.Endpoint)
	if err != nil || !validBackupText(source.Endpoint, 1024) || endpoint.Scheme != "https" || endpoint.User != nil ||
		endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.Fragment != "" || !validBackupHost(endpoint.Hostname()) {
		return false
	}
	if port := endpoint.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return validBackupComponent(source.Bucket) && validBackupRelative(source.Prefix) && validBackupS3Region(source.Region) &&
		(source.CertificateSHA256 == "" || lowerSHA256(source.CertificateSHA256))
}

func (source BackupGDriveSource) Valid() error {
	if !validGoogleID(source.AccountID) || !validGoogleID(source.FolderID) || !validBackupText(source.AccountEmail, 320) ||
		!validBackupGDriveFolder(source.FolderName) {
		return errors.New("backup repository Google Drive source is invalid")
	}
	return nil
}

func validBackupGDriveFolder(name string) bool {
	return strings.TrimSpace(name) != "" && utf8.RuneCountInString(name) <= BackupGDriveFolderLimit && validBackupText(name, len(name))
}

func validGoogleID(id string) bool {
	return id != "" && len(id) <= 128 && !strings.ContainsFunc(id, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_'
	})
}

func validBackupS3Region(region string) bool {
	if region == "" {
		return true
	}
	if len(region) > 32 {
		return false
	}
	for _, c := range region {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func validBackupHostKey(fingerprint string) bool {
	if !strings.HasPrefix(fingerprint, "SHA256:") {
		return false
	}
	decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(fingerprint, "SHA256:"))
	return err == nil && len(decoded) == sha256.Size
}

// BackupDiskArtifact describes one complete standalone disk image in a recovery point.
type BackupDiskArtifact struct {
	Target   string `json:"target"`
	Filename string `json:"filename"`
	Format   string `json:"format"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

func (d BackupDiskArtifact) Valid() error { return d.valid(false) }

func (d BackupDiskArtifact) valid(streaming bool) error {
	digestOK := lowerSHA256(d.SHA256)
	if streaming {
		digestOK = d.SHA256 == "" && d.Size == 0
	}
	if d.Target == "" || len(d.Target) > 16 || d.Format != "qcow2" || d.Size < 0 ||
		!digestOK || !safeBackupRelativePath(d.Filename) {
		return errors.New("backup disk artifact is invalid")
	}
	return nil
}

// BackupReferences describes the resources named by a VM's captured definition.
// It deliberately excludes credentials, storage paths and cluster-specific network bindings.
type BackupReferences struct {
	Networks   []BackupNetworkReference `json:"networks,omitempty"`
	Storages   []BackupStorageReference `json:"storages,omitempty"`
	Media      []BackupMediaReference   `json:"media,omitempty"`
	Devices    []BackupDeviceReference  `json:"devices,omitempty"`
	Policies   BackupPolicyReferences   `json:"policies,omitzero"`
	TagColours map[string]string        `json:"tag_colours,omitempty"`
	DetectedOS *DetectedOS              `json:"detected_os,omitempty"`
}

type BackupNetworkReference struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Source string `json:"source,omitempty"`
	Uplink string `json:"uplink,omitempty"`
	VLAN   int    `json:"vlan,omitempty"`
	MTU    int    `json:"mtu,omitempty"`
}

type BackupStorageReference struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type BackupMediaReference struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type BackupDeviceReference struct {
	Host string       `json:"host"`
	PCI  *VMDevice    `json:"pci,omitempty"`
	USB  *VMUSBDevice `json:"usb,omitempty"`
}

type BackupPolicyReferences struct {
	Backup   []BackupJobReference `json:"backup,omitempty"`
	HA       []string             `json:"ha,omitempty"`
	Snapshot []string             `json:"snapshot,omitempty"`
}

type BackupJobReference struct {
	Name     string                  `json:"name"`
	Override *BackupPolicyVMOverride `json:"override,omitempty"`
}

type BackupAdvisory struct {
	Code     string `json:"code"`
	Subject  string `json:"subject,omitempty"`
	Recorded string `json:"recorded,omitempty"`
	Message  string `json:"message"`
}

// BackupManifest is the versioned recovery-point descriptor written to the repository.
// Incomplete or corrupt manifests are never restorable. Versions 1 and 3 describe VMs: CapturedSpec
// is the VM definition used to register a restored guest, kept as stored and hashed by SpecSHA256,
// and a cbt block records checkpoint ancestry. Versions 2 and 4 describe an application, including
// its record and folders.
type BackupManifest struct {
	References         *BackupReferences        `json:"references,omitempty"`
	Version            int                      `json:"version"`
	Kind               string                   `json:"kind,omitempty"`
	RecoveryPointID    string                   `json:"recovery_point_id"`
	RepositoryID       string                   `json:"repository_id"`
	ClusterID          string                   `json:"cluster_id"`
	SourceVMID         string                   `json:"source_vm_id"`
	SourceVMName       string                   `json:"source_vm_name,omitempty"`
	PolicyID           string                   `json:"policy_id,omitempty"` // creating policy; empty for manual backups
	CapturedAt         time.Time                `json:"captured_at"`
	Consistency        string                   `json:"consistency"`
	SpecSHA256         string                   `json:"spec_sha256"`
	DiskIdentitySHA256 string                   `json:"disk_identity_sha256"`
	CapturedSpec       json.RawMessage          `json:"captured_spec,omitempty"`
	Disks              []BackupDiskArtifact     `json:"disks"`
	Firmware           []BackupFirmwareArtifact `json:"firmware,omitempty"`
	SourceAppID        string                   `json:"source_app_id,omitempty"`
	SourceAppName      string                   `json:"source_app_name,omitempty"`
	App                json.RawMessage          `json:"app,omitempty"`
	AppSHA256          string                   `json:"app_sha256,omitempty"`
	Volumes            []BackupAppVolume        `json:"volumes,omitempty"`
	Skipped            []BackupAppSkipped       `json:"skipped,omitempty"`
	CBT                *BackupCBT               `json:"cbt,omitempty"`
	Complete           bool                     `json:"complete"`
	Success            int                      `json:"success"`
}

// BackupCBT binds a VM backup to its checkpoint and, for a delta, its parent manifest.
// DiskGeneration is the VM's disk generation on its host at capture: a later disk change
// on that host makes the point unusable as a parent.
type BackupCBT struct {
	DiskGeneration uint64            `json:"disk_generation"`
	SourceHeads    map[string]string `json:"source_heads,omitempty"`
	Checkpoint     string            `json:"checkpoint"`
	ParentID       string            `json:"parent_id,omitempty"`
	ParentSHA256   string            `json:"parent_sha256,omitempty"`
	RootID         string            `json:"root_id"`
	Depth          int               `json:"depth"`
}

// BackupAppVolume is one application folder in a recovery point: the uncompressed tar of a
// storage variable at BackupAppVolumeFilename. Files counts the tar's entries.
type BackupAppVolume struct {
	Variable      string `json:"variable"`
	Label         string `json:"label,omitempty"`
	ContainerPath string `json:"container_path,omitempty"`
	// Storage is AppStorageHost or BackupAppStorageShare. A share folder records its storage
	// registration, the folder relative to the share, and whether the operator picked it
	// (AppStorage.Path) rather than Nex creating it.
	Storage      string `json:"storage"`
	StorageID    string `json:"storage_id,omitempty"`
	StorageName  string `json:"storage_name,omitempty"`
	Path         string `json:"path,omitempty"`
	OperatorPath bool   `json:"operator_path,omitempty"`
	Filename     string `json:"filename"`
	Size         int64  `json:"size"`
	SHA256       string `json:"sha256"`
	Files        int64  `json:"files"`
	// ChangedFiles counts files that changed while a live capture read them.
	ChangedFiles int64 `json:"changed_files,omitempty"`
}

// BackupAppSkipped is a folder the application maps that is not in the point, with the reason:
// BackupAppSkipNotSelected or BackupAppSkipUndecided.
type BackupAppSkipped struct {
	Variable      string `json:"variable"`
	Label         string `json:"label,omitempty"`
	ContainerPath string `json:"container_path,omitempty"`
	Storage       string `json:"storage"`
	Reason        string `json:"reason"`
}

// AppBackupFolder is one folder an application maps, as the backup job editor lists it
// (AppsRequestBackupFolders). Storage is AppStorageHost, kept by HostID (empty when it cannot be
// told), or BackupAppStorageShare: StorageID, StorageName and Path, which the operator picked
// (OperatorPath) or Nex created. SharedWith names the other applications that map the same share
// folder or one inside or around it. Size is measured on request and never stored; SizeUnknown
// when it could not be measured in time.
type AppBackupFolder struct {
	Variable      string                 `json:"variable"`
	Label         string                 `json:"label,omitempty"`
	ContainerPath string                 `json:"container_path,omitempty"`
	Storage       string                 `json:"storage"`
	HostID        string                 `json:"host_id,omitempty"`
	StorageID     string                 `json:"storage_id,omitempty"`
	StorageName   string                 `json:"storage_name,omitempty"`
	Path          string                 `json:"path,omitempty"`
	OperatorPath  bool                   `json:"operator_path,omitempty"`
	SharedWith    []AppBackupFolderShare `json:"shared_with,omitempty"`
	Size          int64                  `json:"size"`
	SizeUnknown   bool                   `json:"size_unknown,omitempty"`
}

// AppBackupFolderShare is another application's folder on the same share folder.
type AppBackupFolderShare struct {
	AppID    string `json:"app_id"`
	AppName  string `json:"app_name"`
	Variable string `json:"variable"`
}

// BackupAppVolumeFilename is the point-relative file of a storage variable's folder.
func BackupAppVolumeFilename(variable string) string {
	return "volumes/" + strings.ToLower(variable) + ".tar"
}

func validBackupAppFolder(variable, label, containerPath, storage string) bool {
	return appVariable.MatchString(variable) && validBackupText(label, 200) &&
		(containerPath == "" || strings.HasPrefix(containerPath, "/") && validBackupText(containerPath, 1024)) &&
		(storage == AppStorageHost || storage == BackupAppStorageShare)
}

func (v BackupAppVolume) valid(consistency string) bool {
	if !validBackupAppFolder(v.Variable, v.Label, v.ContainerPath, v.Storage) || v.Filename != BackupAppVolumeFilename(v.Variable) ||
		v.Size < 0 || v.Files < 0 || v.ChangedFiles < 0 || v.ChangedFiles > 0 && consistency != BackupCaptureOnline || !lowerSHA256(v.SHA256) {
		return false
	}
	if v.Storage == AppStorageHost {
		return v.StorageID == "" && v.StorageName == "" && v.Path == "" && !v.OperatorPath
	}
	return v.StorageID != "" && len(v.StorageID) <= 128 && !strings.ContainsAny(v.StorageID, "/ ") &&
		validBackupText(v.StorageName, 200) && ValidAppSharePath(v.Path)
}

// BackupAppRecord is the application record an application point keeps, encoded, and its
// app_sha256. It drops what only describes the running deployment, and the logo when the record
// would crowd the folder lists out of the manifest cap. A record of very long answers can still
// exceed the cap, which the manifest write refuses.
func BackupAppRecord(app Application) (json.RawMessage, string) {
	app.Move, app.Leases, app.PreviousDNSName, app.PreviousSwarmNetworks, app.BackupHold, app.LastHostIDs = nil, nil, "", nil, nil, nil
	app.StopPending = false
	app.Revision, app.DeployedRevision, app.RestartRevision = 0, 0, 0
	raw, _ := json.Marshal(app)
	if len(raw) > backupAppRecordMaxBytes {
		app.Logo, app.LogoType = nil, ""
		raw, _ = json.Marshal(app)
	}
	return raw, backupRecordSHA256(raw)
}

// backupRecordSHA256 hashes a captured spec or application record as stored, compacted the way
// encoding/json writes it, so a point stays valid after the struct gains or loses fields. Invalid
// JSON hashes to "".
func backupRecordSHA256(raw json.RawMessage) string {
	canonical, err := json.Marshal(raw)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// Spec decodes the captured VM definition of a VM manifest without validating it.
func (m BackupManifest) Spec() (VMCreateSpec, error) {
	var spec VMCreateSpec
	if len(m.CapturedSpec) == 0 {
		return spec, errors.New("backup manifest has no captured VM definition")
	}
	return spec, json.Unmarshal(m.CapturedSpec, &spec)
}

// ValidateRestoreSpec checks a point's captured VM definition when a restore is admitted, so a
// later, stricter rule refuses the restore but never hides the point.
func ValidateRestoreSpec(spec VMCreateSpec) error {
	if err := ValidateVMSpec(spec); err != nil {
		return fmt.Errorf("the backup's VM settings cannot be restored: %w", err)
	}
	return nil
}

// Application decodes the application record of an application manifest.
func (m BackupManifest) Application() (Application, error) {
	var app Application
	if len(m.App) == 0 {
		return app, errors.New("backup manifest has no application record")
	}
	return app, json.Unmarshal(m.App, &app)
}

// validBackupAppFolders accepts a folder selection keyed by storage variable.
func validBackupAppFolders(folders map[string]bool) bool {
	if len(folders) > backupAppMaxFolders {
		return false
	}
	seen := map[string]bool{}
	for variable := range folders {
		if !appVariable.MatchString(variable) || seen[strings.ToLower(variable)] {
			return false
		}
		seen[strings.ToLower(variable)] = true
	}
	return true
}

// validBackupAppSkips accepts the reasons a run gives for the folders it left out.
func validBackupAppSkips(skipped map[string]string) bool {
	folders := make(map[string]bool, len(skipped))
	for variable, reason := range skipped {
		if reason != BackupAppSkipNotSelected && reason != BackupAppSkipUndecided {
			return false
		}
		folders[variable] = true
	}
	return validBackupAppFolders(folders)
}

// What a restore does with one folder (AppRestoreFolder.Action).
const (
	AppRestoreOverwrite = "overwrite" // the point's copy takes the folder's place
	AppRestoreBeside    = "beside"    // a share folder the operator picked is restored next to it, and the application repointed
	AppRestoreNew       = "new"       // the restore makes the folder: a replace's folder with no current location gets a "This host" volume
	AppRestoreKeep      = "keep"      // the folder is left as it is, for Reason
	// Reasons a restore keeps a folder, besides a point's skip reasons.
	AppRestoreNotInPoint = "not-in-point" // the point has no copy of a folder the application maps now
	AppRestoreNotMapped  = "not-mapped"   // the application no longer maps the point's folder
	AppRestoreKeptData   = "kept-data"    // a recreate keeps the data the application's removal left, as asked
)

// AppRestoreFolder is what a restore does with one folder of an application: its Action,
// and the folder: a "This host" volume on HostID, or Path on the share StorageID, with Beside the
// new folder next to it for AppRestoreBeside. A run's plan (BackupRun.AppRestore) records only the
// folders it puts in place, without the descriptive fields.
type AppRestoreFolder struct {
	Variable      string `json:"variable"`
	Label         string `json:"label,omitempty"`
	ContainerPath string `json:"container_path,omitempty"`
	Action        string `json:"action"`
	Storage       string `json:"storage"`
	HostID        string `json:"host_id,omitempty"`
	StorageID     string `json:"storage_id,omitempty"`
	StorageName   string `json:"storage_name,omitempty"`
	Path          string `json:"path,omitempty"`
	Beside        string `json:"beside,omitempty"`
	Reason        string `json:"reason,omitempty"`
	// KeptData is a recreate's folder that holds data the application's removal left.
	KeptData bool `json:"kept_data,omitempty"`
	// KeptOn, in a recreate's preview, are the application's other hosts that keep such data in
	// this "This host" folder; it stays there, and a later move to one of them replaces it.
	// KeptOnUnknown are those of its other hosts that could not be asked.
	KeptOn        []string `json:"kept_on,omitempty"`
	KeptOnUnknown []string `json:"kept_on_unknown,omitempty"`
}

// AppBackupPoint answers AppsRequestBackupPoint: an application recovery point as a restore dialog
// shows it, its record with password answers blank. For a replace over the application named in
// the request, or else a recreate with the request's choices, Restore says what happens to each
// folder, and Refusal why the restore would be refused now. ForeignCluster is a point another
// cluster made, which a recreate must confirm.
type AppBackupPoint struct {
	Application Application        `json:"application"`
	CapturedAt  time.Time          `json:"captured_at"`
	Consistency string             `json:"consistency"`
	Volumes     []BackupAppVolume  `json:"volumes,omitempty"`
	Skipped     []BackupAppSkipped `json:"skipped,omitempty"`
	Restore     []AppRestoreFolder `json:"restore,omitempty"`
	Refusal     string             `json:"refusal,omitempty"`
	// ForeignCluster is set when another cluster made the point.
	ForeignCluster bool `json:"foreign_cluster,omitempty"`
}

// appFolderPath reports whether path is the folder Core makes on a share for variable of application
// appID: nex/apps/<the application's folder>/<variable>.
func appFolderPath(appID, variable, path string) bool {
	rest, ok := strings.CutPrefix(path, NexShareAppsDir+"/")
	folder, last, _ := strings.Cut(rest, "/")
	return ok && last == variable && StorageFolderOf(folder, appID)
}

// validAppRestorePlan accepts a run's plan for application appID: distinct folders, each put in place
// on one host or share; a share folder the restore makes is the one Core keeps for the application.
func validAppRestorePlan(appID string, plan []AppRestoreFolder) bool {
	variables := make([]string, len(plan))
	for i, f := range plan {
		variables[i] = f.Variable
		host := f.Storage == AppStorageHost && f.Action != AppRestoreBeside && f.HostID != "" && len(f.HostID) <= 128 &&
			!strings.ContainsAny(f.HostID, "/ ") && f.StorageID == "" && f.Path == "" && f.Beside == ""
		share := f.Storage == BackupAppStorageShare && f.HostID == "" && f.StorageID != "" &&
			len(f.StorageID) <= 128 && !strings.ContainsAny(f.StorageID, "/ ") && ValidAppSharePath(f.Path) &&
			(f.Action == AppRestoreBeside) == (f.Beside != "") &&
			(f.Beside == "" || !strings.Contains(f.Beside, "/") && strings.HasPrefix(f.Beside, path.Base(f.Path)+".restored-") && ValidAppSharePath(f.Beside)) &&
			(f.Action != AppRestoreNew || appFolderPath(appID, f.Variable, f.Path))
		if f.Action != AppRestoreOverwrite && f.Action != AppRestoreBeside && f.Action != AppRestoreNew ||
			f.Label != "" || f.ContainerPath != "" || f.StorageName != "" || f.Reason != "" || f.KeptData || f.KeptOn != nil || f.KeptOnUnknown != nil || !host && !share {
			return false
		}
	}
	return validBackupAppVariables(variables)
}

// validBackupAppVariables accepts a list of storage variables that stay distinct when case is folded.
func validBackupAppVariables(variables []string) bool {
	folders := make(map[string]bool, len(variables))
	for _, variable := range variables {
		folders[variable] = true
	}
	return len(folders) == len(variables) && validBackupAppFolders(folders)
}

// BackupFirmwareArtifact names a captured firmware payload relative to the recovery point.
type BackupFirmwareArtifact struct {
	Kind     string `json:"kind"`
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

func (f BackupFirmwareArtifact) Valid() error {
	if (f.Kind != "nvram" && f.Kind != "swtpm") || !safeBackupRelativePath(f.Filename) ||
		!lowerSHA256(f.SHA256) || f.Size < 0 {
		return errors.New("backup firmware artifact is invalid")
	}
	return nil
}

// SizeBytes is the total size of the point's disk, firmware and application folder artifacts.
func (m BackupManifest) SizeBytes() int64 {
	var total int64
	for _, disk := range m.Disks {
		total += disk.Size
	}
	for _, firmware := range m.Firmware {
		total += firmware.Size
	}
	for _, volume := range m.Volumes {
		total += volume.Size
	}
	return total
}

// IsAppManifestVersion reports whether version is an application backup manifest version.
func IsAppManifestVersion(version int) bool {
	return version == 2 || version == BackupManifestAppVersion
}

func (m BackupManifest) Valid() error { return m.valid(false) }

// ValidateCapture checks the VM and file names before streaming. Only a
// completed manifest with every file digest can pass Valid.
func (m BackupManifest) ValidateCapture() error {
	if IsAppManifestVersion(m.Version) {
		return errors.New("expected a VM backup")
	}
	return m.valid(true)
}

func (m BackupManifest) valid(streaming bool) error {
	if IsAppManifestVersion(m.Version) {
		return m.validApp()
	}
	if m.Kind != "" || m.SourceAppID != "" || m.SourceAppName != "" || len(m.App) != 0 || m.AppSHA256 != "" ||
		len(m.Volumes) != 0 || len(m.Skipped) != 0 {
		return errors.New("backup manifest identity is invalid")
	}
	if (m.Version != 1 && m.Version != BackupManifestVersion) || !ValidSnapshotOperationID(m.RecoveryPointID) ||
		!ValidSnapshotOperationID(m.RepositoryID) || m.ClusterID == "" || m.SourceVMID == "" ||
		m.CapturedAt.IsZero() || !ValidBackupConsistency(m.Consistency) ||
		!lowerSHA256(m.SpecSHA256) || !lowerSHA256(m.DiskIdentitySHA256) ||
		len(m.Disks) == 0 || len(m.Disks) > 32 || (m.PolicyID != "" && !ValidSnapshotOperationID(m.PolicyID)) {
		return errors.New("backup manifest identity is invalid")
	}
	if cbt := m.CBT; cbt != nil {
		if !ValidSnapshotOperationID(cbt.Checkpoint) ||
			!ValidSnapshotOperationID(cbt.RootID) || cbt.Depth < 0 {
			return errors.New("backup checkpoint is invalid")
		}
		if len(cbt.SourceHeads) != 0 {
			if len(cbt.SourceHeads) != len(m.Disks) {
				return errors.New("backup checkpoint source heads are incomplete")
			}
			for _, disk := range m.Disks {
				if !lowerSHA256(cbt.SourceHeads[disk.Target]) {
					return errors.New("backup checkpoint source head is invalid")
				}
			}
		}
		if cbt.Depth == 0 {
			if cbt.RootID != m.RecoveryPointID || cbt.ParentID != "" || cbt.ParentSHA256 != "" {
				return errors.New("backup checkpoint root is invalid")
			}
		} else if !ValidSnapshotOperationID(cbt.ParentID) || !lowerSHA256(cbt.ParentSHA256) ||
			cbt.ParentID == m.RecoveryPointID || cbt.RootID == m.RecoveryPointID ||
			(cbt.Depth == 1) != (cbt.ParentID == cbt.RootID) {
			return errors.New("backup checkpoint parent is invalid")
		}
	}
	if !m.Complete || m.Success != 1 {
		return errors.New("backup manifest is incomplete")
	}
	// Only the identity is read here: the spec is decoded and validated when a restore is admitted.
	var spec struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(m.CapturedSpec, &spec) != nil || spec.ID != m.SourceVMID {
		return errors.New("backup manifest captured spec identity is invalid")
	}
	if backupRecordSHA256(m.CapturedSpec) != m.SpecSHA256 {
		return errors.New("backup manifest captured spec digest does not match")
	}
	seen := map[string]bool{}
	for _, disk := range m.Disks {
		if disk.valid(streaming) != nil || seen[disk.Target] || seen[disk.Filename] ||
			m.CBT != nil && filepath.Ext(disk.Filename) != ".qcow2" {
			return errors.New("backup manifest disk set is invalid")
		}
		seen[disk.Target], seen[disk.Filename] = true, true
	}
	seenFW := map[string]bool{}
	for _, fw := range m.Firmware {
		if fw.Valid() != nil || seenFW[fw.Kind] || seen[fw.Filename] ||
			m.CBT != nil && (fw.Kind == "nvram" && fw.Filename != "nvram" || fw.Kind == "swtpm" && fw.Filename != "swtpm.tar") {
			return errors.New("backup manifest firmware set is invalid")
		}
		seenFW[fw.Kind], seen[fw.Filename] = true, true
	}
	return nil
}

func (m BackupManifest) validApp() error {
	if m.CBT != nil || m.Kind != BackupSourceApp || !ValidSnapshotOperationID(m.RecoveryPointID) ||
		!ValidSnapshotOperationID(m.RepositoryID) || m.ClusterID == "" || !ValidAppID(m.SourceAppID) || !ValidResourceName(m.SourceAppName) ||
		m.CapturedAt.IsZero() || m.Consistency != BackupCaptureStopped && m.Consistency != BackupCaptureOnline ||
		(m.PolicyID != "" && !ValidSnapshotOperationID(m.PolicyID)) ||
		m.SourceVMID != "" || m.SourceVMName != "" || m.SpecSHA256 != "" || m.DiskIdentitySHA256 != "" || len(m.CapturedSpec) != 0 ||
		len(m.Disks) != 0 || len(m.Firmware) != 0 {
		return errors.New("backup manifest identity is invalid")
	}
	if !m.Complete || m.Success != 1 {
		return errors.New("backup manifest is incomplete")
	}
	// Settings are checked when a restore is admitted, so a later, stricter rule never hides an
	// existing point.
	app, err := m.Application()
	if err != nil || app.ID != m.SourceAppID {
		return errors.New("backup manifest application record is invalid")
	}
	if !lowerSHA256(m.AppSHA256) || backupRecordSHA256(m.App) != m.AppSHA256 {
		return errors.New("backup manifest application record digest does not match")
	}
	if len(m.Volumes)+len(m.Skipped) > backupAppMaxFolders {
		return errors.New("backup manifest volume set is invalid")
	}
	seen := map[string]bool{}
	for _, volume := range m.Volumes {
		if !volume.valid(m.Consistency) || seen[strings.ToLower(volume.Variable)] {
			return errors.New("backup manifest volume set is invalid")
		}
		seen[strings.ToLower(volume.Variable)] = true
	}
	for _, skipped := range m.Skipped {
		if !validBackupAppFolder(skipped.Variable, skipped.Label, skipped.ContainerPath, skipped.Storage) ||
			skipped.Reason != BackupAppSkipNotSelected && skipped.Reason != BackupAppSkipUndecided || seen[strings.ToLower(skipped.Variable)] {
			return errors.New("backup manifest skipped folder set is invalid")
		}
		seen[strings.ToLower(skipped.Variable)] = true
	}
	return nil
}

func safeBackupRelativePath(name string) bool {
	return name != "" && utf8.ValidString(name) && len(name) <= 200 &&
		!filepath.IsAbs(name) && filepath.Clean(name) == name && name != "." && name != ".." &&
		!strings.HasPrefix(name, ".."+string(filepath.Separator)) &&
		!strings.ContainsRune(name, '\x00') && !strings.ContainsAny(name, `/\`)
}

// BackupChain is the operator-visible lineage from a published CBT manifest.
type BackupChain struct {
	ParentID string `json:"parent_id,omitempty"`
	RootID   string `json:"root_id"`
	Depth    int    `json:"depth"`
}

const (
	BackupTypeFull        = "full"
	BackupTypeIncremental = "incremental"
)

// BackupRecoveryPoint is one point of the master's listing of a repository, read from its manifest.
type BackupRecoveryPoint struct {
	ID           string `json:"id"`
	RepositoryID string `json:"repository_id"`
	ClusterID    string `json:"cluster_id"`
	// Path is the repository-relative folder of the point, <site>/<cluster>/vms|apps/<name>/<id>.
	Path           string    `json:"path"`
	SourceVMID     string    `json:"source_vm_id"`
	SourceVMName   string    `json:"source_vm_name,omitempty"`
	CapturedAt     time.Time `json:"captured_at"`
	Consistency    string    `json:"consistency"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	// SizeBytes is BackupManifest.SizeBytes; zero in records catalogued before sizes.
	SizeBytes  int64       `json:"size_bytes,omitempty"`
	BackupType string      `json:"backup_type,omitempty"`
	Chain      BackupChain `json:"chain,omitzero"`
	Protected  bool        `json:"protected,omitempty"`
	PolicyID   string      `json:"policy_id,omitempty"` // creating policy; empty for manual backups
	// SourceKind is BackupSourceApp for an application point, which names its application in
	// SourceAppID and SourceAppName and leaves SourceVMID empty; empty for a VM point.
	SourceKind    string `json:"source_kind,omitempty"`
	SourceAppID   string `json:"source_app_id,omitempty"`
	SourceAppName string `json:"source_app_name,omitempty"`
	// Own marks this cluster's point: its manifest names this cluster, or it was taken of a VM
	// guided recovery brought here from the point's cluster.
	Own bool `json:"own,omitempty"`
	// Missing marks an own point a successful run published that the repository no longer holds.
	Missing bool `json:"missing,omitempty"`
	// Unrestorable says why the point cannot be restored: "parent missing", "damaged" or "parent damaged".
	Unrestorable string `json:"unrestorable,omitempty"`
	// RestoreTest is the latest restore of this point from this cluster's run history, set when
	// a catalog page is answered; absent when the point was never restored.
	RestoreTest     *BackupRestoreTest `json:"restore_test,omitempty"`
	RestoreTestedAt *time.Time         `json:"restore_tested_at,omitempty"`
}

func (p BackupRecoveryPoint) Valid() error {
	if !ValidSnapshotOperationID(p.ID) || !ValidSnapshotOperationID(p.RepositoryID) ||
		p.ClusterID == "" || !p.validSource() || !p.validChain() || !backupPathMatchesSource(p.Path, p.SourceKind == BackupSourceApp) || p.CapturedAt.IsZero() ||
		!p.Missing && !ValidBackupConsistency(p.Consistency) || !lowerSHA256(p.ManifestSHA256) || p.SizeBytes < 0 || len(p.Unrestorable) > 256 ||
		!ValidBackupPointPath(p.Path, p.ID) {
		return errors.New("backup recovery point is invalid")
	}
	return nil
}

func (p BackupRecoveryPoint) validChain() bool {
	if p.Chain == (BackupChain{}) {
		return p.BackupType == "" || p.BackupType == BackupTypeFull
	}
	if p.SourceKind != "" || !ValidSnapshotOperationID(p.Chain.RootID) || p.Chain.Depth < 0 {
		return false
	}
	if p.Chain.Depth == 0 {
		return p.BackupType == BackupTypeFull && p.Chain.RootID == p.ID && p.Chain.ParentID == ""
	}
	return p.BackupType == BackupTypeIncremental && ValidSnapshotOperationID(p.Chain.ParentID) &&
		p.Chain.ParentID != p.ID && p.Chain.RootID != p.ID &&
		(p.Chain.Depth == 1) == (p.Chain.ParentID == p.Chain.RootID)
}

func (p BackupRecoveryPoint) validSource() bool {
	switch p.SourceKind {
	case "":
		return p.SourceVMID != "" && p.SourceAppID == "" && p.SourceAppName == ""
	case BackupSourceApp:
		return p.SourceVMID == "" && p.SourceVMName == "" && ValidAppID(p.SourceAppID) && ValidResourceName(p.SourceAppName) &&
			p.Consistency != BackupCaptureQuiesced
	}
	return false
}

// backupPathMatchesSource reports whether a point or run path lies under the type folder of its
// source: apps/ for an application, vms/ for a VM.
func backupPathMatchesSource(path string, app bool) bool {
	kind := BackupLayoutVMs
	if app {
		kind = BackupLayoutApps
	}
	segments := strings.Split(path, "/")
	return len(segments) == 5 && segments[2] == kind
}

// SourceKey identifies what a point protects, for retention: the VM ID of a VM point, or
// BackupAppSourceKey of an application point's application.
func (p BackupRecoveryPoint) SourceKey() string {
	if p.SourceKind == BackupSourceApp {
		return BackupAppSourceKey(p.SourceAppID)
	}
	return p.SourceVMID
}

// BackupAppSourceKey is the source key of an application, distinct from any VM ID.
func BackupAppSourceKey(appID string) string {
	return "app:" + appID
}

// BackupNowRequest starts a full backup of one VM into a registered repository.
// Omitted consistency means auto; published manifests record the actual capture.
type BackupNowRequest struct {
	RepositoryID string `json:"repository_id"`
	Consistency  string `json:"consistency,omitempty"`
	// PolicyID is set by the scheduler; manual backups have none.
	PolicyID string `json:"policy_id,omitempty"`
}

func (r BackupNowRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RepositoryID) || r.PolicyID != "" && !ValidSnapshotOperationID(r.PolicyID) {
		return errors.New("backup-now repository is invalid")
	}
	if r.Consistency != "" && !ValidBackupCaptureMode(r.Consistency) {
		return errors.New("capture mode must be Automatic, Stopped only, Online (crash-consistent) or Quiesced")
	}
	return nil
}

// EffectiveConsistency returns the capture mode used when Consistency is omitted.
func (r BackupNowRequest) EffectiveConsistency() string {
	if r.Consistency == "" {
		return BackupCaptureAuto
	}
	return r.Consistency
}

// RestorePolicyGrants comes from the authenticated API, never the backup or the operator's input.
type RestorePolicyGrants struct {
	Backup   bool `json:"backup,omitempty"`
	Snapshot bool `json:"snapshot,omitempty"`
	HA       bool `json:"ha,omitempty"`
}

// RestoreAsNewRequest restores a recovery point as a new stopped VM from local copies.
type RestoreAsNewRequest struct {
	ControllerIDChecked bool                `json:"controller_id_checked,omitempty"`
	HeldVMID            string              `json:"held_vm_id,omitempty"` // Recorded ID already in use in another connected cluster.
	PolicyGrants        RestorePolicyGrants `json:"policy_grants,omitzero"`
	RepositoryID        string              `json:"repository_id"`
	RecoveryPointID     string              `json:"recovery_point_id"`
	NewVMID             string              `json:"new_vm_id"`
	NewVMName           string              `json:"new_vm_name,omitempty"`
	NetworkMap          RestoreNetworkMap   `json:"network_map,omitempty"`
	StorageID           string              `json:"storage_id"`
	HostID              string              `json:"host_id"`
}

func (r RestoreAsNewRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RepositoryID) || !ValidSnapshotOperationID(r.RecoveryPointID) ||
		!storageUUID.MatchString(r.NewVMID) || r.NewVMID != strings.ToLower(r.NewVMID) || r.NewVMName != "" && !ValidResourceName(r.NewVMName) || !r.NetworkMap.Valid() ||
		r.StorageID == "" || len(r.StorageID) > 128 || len(r.HostID) > 128 {
		return errors.New("restore-as-new request is invalid")
	}
	return nil
}

// RestoreClaim is what a restore as new takes for its new VM: its ID, name and the MAC addresses
// its interfaces keep. Its host agrees it with every other host of the cluster before it writes.
type RestoreClaim struct {
	OperationID string   `json:"operation_id"`
	VMID        string   `json:"vm_id"`
	Name        string   `json:"name"`
	MACs        []string `json:"macs,omitempty"`
	// Withdraw gives up a claim the host accepted earlier, for a clone that failed.
	Withdraw bool `json:"withdraw,omitempty"`
}

func (c RestoreClaim) Valid() error {
	if !ValidSnapshotOperationID(c.OperationID) || !storageUUID.MatchString(c.VMID) || !ValidResourceName(c.Name) || len(c.MACs) > 8 {
		return errors.New("invalid restore claim")
	}
	return nil
}

// RestoreClaimReply is another host's answer to a RestoreClaim. Refusal says why the ID or name is
// not free; MACs are the addresses the restore must replace.
type RestoreClaimReply struct {
	Taken   string   `json:"taken,omitempty"`
	Refusal string   `json:"refusal,omitempty"`
	MACs    []string `json:"macs,omitempty"`
}

// AppBackupNowRequest starts a full backup of one application into a registered repository.
// Folders ticks the storage variables to back up; every other folder is skipped and reported.
// Omitted consistency means auto.
type AppBackupNowRequest struct {
	AppID        string          `json:"app_id"`
	RepositoryID string          `json:"repository_id"`
	Consistency  string          `json:"consistency,omitempty"`
	Folders      map[string]bool `json:"folders,omitempty"`
	// PolicyID is set by the scheduler; manual backups have none.
	PolicyID string `json:"policy_id,omitempty"`
}

func (r AppBackupNowRequest) Valid() error {
	if !ValidAppID(r.AppID) || !ValidSnapshotOperationID(r.RepositoryID) || r.PolicyID != "" && !ValidSnapshotOperationID(r.PolicyID) ||
		!validBackupAppFolders(r.Folders) {
		return errors.New("app-backup-now request is invalid")
	}
	if r.Consistency != "" && !ValidBackupAppCaptureMode(r.Consistency) {
		return errors.New("capture mode must be Automatic, Stopped only or Online (crash-consistent)")
	}
	return nil
}

// AppRestoreReplaceRequest restores an application's recovery point over the application.
type AppRestoreReplaceRequest struct {
	AppID           string `json:"app_id"`
	RepositoryID    string `json:"repository_id"`
	RecoveryPointID string `json:"recovery_point_id"`
	ConfirmReplace  bool   `json:"confirm_replace"`
}

func (r AppRestoreReplaceRequest) Valid() error {
	if !ValidAppID(r.AppID) || !ValidSnapshotOperationID(r.RepositoryID) || !ValidSnapshotOperationID(r.RecoveryPointID) {
		return errors.New("app-restore-replace request is invalid")
	}
	if !r.ConfirmReplace {
		return errors.New("app-restore-replace requires confirm_replace")
	}
	return nil
}

// AppRestoreRecreateRequest brings back an application that no longer exists from a recovery
// point, with its original ID. HostID holds its "This host" folders, Storage places its share
// folders, and Name replaces the original name when that is taken. KeepData lists folders kept
// from its removal whose current data stays; ConfirmReplaceData confirms the point replaces the
// other kept folders, and ConfirmForeignCluster that another cluster's point no longer runs there.
type AppRestoreRecreateRequest struct {
	RepositoryID          string            `json:"repository_id"`
	RecoveryPointID       string            `json:"recovery_point_id"`
	HostID                string            `json:"host_id,omitempty"`
	Name                  string            `json:"name,omitempty"`
	Storage               []AppStorage      `json:"storage,omitempty"`
	SwarmNetworks         map[string]string `json:"swarm_networks,omitempty"`
	KeepData              []string          `json:"keep_data,omitempty"`
	ConfirmReplaceData    bool              `json:"confirm_replace_data,omitempty"`
	ConfirmForeignCluster bool              `json:"confirm_foreign_cluster,omitempty"`
}

func (r AppRestoreRecreateRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RepositoryID) || !ValidSnapshotOperationID(r.RecoveryPointID) ||
		len(r.HostID) > 128 || strings.ContainsAny(r.HostID, "/ ") || r.Name != "" && (!ValidResourceName(r.Name) || len(r.Name) > 63) ||
		len(r.Storage) > backupAppMaxFolders || len(r.SwarmNetworks) > AppMaxSwarmNetworks || !validBackupAppVariables(r.KeepData) {
		return errors.New("app-restore-recreate request is invalid")
	}
	for src, dst := range r.SwarmNetworks {
		if !ValidAppID(src) || (dst != "" && dst != "host" && !ValidAppID(dst)) {
			return errors.New("app-restore-recreate swarm_networks mapping is invalid")
		}
	}
	seen := map[string]bool{}
	for _, st := range r.Storage {
		if err := st.valid(); err != nil {
			return err
		}
		if seen[strings.ToLower(st.Variable)] {
			return fmt.Errorf("storage %q is repeated", st.Variable)
		}
		seen[strings.ToLower(st.Variable)] = true
	}
	return nil
}

// BackupRun is the master-owned durable per-operation record under backup/runs/.
type BackupRun struct {
	// Only authorized memberships wait for the master to see the restored VM.
	PendingPolicies *BackupPolicyReferences `json:"pending_policies,omitempty"`
	Advisories      []BackupAdvisory        `json:"advisories,omitempty"`
	OperationID     string                  `json:"operation_id"`
	Kind            string                  `json:"kind"`
	ClusterID       string                  `json:"cluster_id"`
	VMID            string                  `json:"vm_id,omitempty"`
	HostID          string                  `json:"host_id,omitempty"`
	RepositoryID    string                  `json:"repository_id"`
	RecoveryPointID string                  `json:"recovery_point_id,omitempty"`
	// PointPath is fixed when a backup run is reserved, before staging; publish, retry,
	// abort and settle use it so a rename mid-run cannot produce a second copy.
	PointPath string `json:"point_path,omitempty"`
	NewVMID   string `json:"new_vm_id,omitempty"`
	// AdmittedSpec is a VM restore's definition, kept once the restoring host admits it, so every
	// later drive defines the same VM.
	AdmittedSpec json.RawMessage `json:"admitted_spec,omitempty"`
	// ForeignSource keeps an unrelated cluster's restore from testing a local workload.
	ForeignSource bool `json:"foreign_source,omitempty"`
	// SourceVMID is the VM a restore as new's point was taken from, kept with its AdmittedSpec.
	SourceVMID string `json:"source_vm_id,omitempty"`
	// DeletedSnapshots are the snapshots a restore replace deletes before it replaces the VM,
	// listed when it starts.
	DeletedSnapshots []string         `json:"deleted_snapshots,omitempty"`
	PolicyID         string           `json:"policy_id,omitempty"`
	ScheduleID       string           `json:"schedule_id,omitempty"`
	OccurrenceID     string           `json:"occurrence_id,omitempty"`
	PolicyRevision   uint64           `json:"policy_revision,omitempty"`
	CaptureMode      string           `json:"capture_mode,omitempty"`
	Retention        *BackupRetention `json:"retention,omitempty"`
	OccurrenceAt     time.Time        `json:"occurrence_at,omitempty"`
	Stage            string           `json:"stage"`
	Status           string           `json:"status"`
	Error            string           `json:"error,omitempty"`
	// Manual marks a scheduled-kind run that an operator's run of the whole job started, not
	// the schedule.
	Manual bool `json:"manual,omitempty"`
	// SnapshotID and SnapshotName are the snapshot the run took of its VM before the capture
	// (origin backup in the VM's catalog). SnapshotError is why that step did not happen, or why
	// the previous backup snapshot could not be deleted; the run's own status is not affected.
	SnapshotID    string `json:"snapshot_id,omitempty"`
	SnapshotName  string `json:"snapshot_name,omitempty"`
	SnapshotError string `json:"snapshot_error,omitempty"`
	// FullReason is why a VM backup that could have been incremental saved a full image. It is
	// information, never a problem with the run.
	FullReason     string `json:"full_reason,omitempty"`
	IntentSHA256   string `json:"intent_sha256,omitempty"`
	ManifestSHA256 string `json:"manifest_sha256,omitempty"`
	// PointDeleted marks a successful backup run whose point Nex has since deleted, so the
	// listing does not report it missing.
	PointDeleted bool      `json:"point_deleted,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	// AppID names the application of an application run, in place of VMID; AppFolders is the
	// folder selection the run was reserved with.
	AppID      string          `json:"app_id,omitempty"`
	AppFolders map[string]bool `json:"app_folders,omitempty"`
	// AppRestore is an application restore's plan, fixed before it holds the application: each
	// folder it puts in place, and where. AppRecreate is a recreate's request, which its plan and
	// record are made from.
	AppRestore  []AppRestoreFolder         `json:"app_restore,omitempty"`
	AppRecreate *AppRestoreRecreateRequest `json:"app_recreate,omitempty"`
	// AppSkipped is what an application backup left out: each folder's storage variable and why
	// (BackupAppSkipNotSelected or BackupAppSkipUndecided). AppChangedFiles counts the files a live
	// capture saw change; AppStoppedSeconds is how long a stopped capture had the application stopped.
	AppSkipped        map[string]string `json:"app_skipped,omitempty"`
	AppChangedFiles   int64             `json:"app_changed_files,omitempty"`
	AppStoppedSeconds int64             `json:"app_stopped_seconds,omitempty"`
}

// BackupMetadataReceipt preserves the outcome of one Core metadata mutation
// across master promotion so the same operation ID can be retried exactly.
type BackupMetadataReceipt struct {
	OperationID  string    `json:"operation_id"`
	Kind         string    `json:"kind"`
	IntentSHA256 string    `json:"intent_sha256"`
	Status       string    `json:"status"`
	Error        string    `json:"error,omitempty"`
	ObservedAt   time.Time `json:"observed_at"`
}

func (r BackupMetadataReceipt) Valid() error {
	if !ValidSnapshotOperationID(r.OperationID) || r.Kind == "" || len(r.Kind) > 128 ||
		!lowerSHA256(r.IntentSHA256) || !backupRunStatusOK(r.Status) ||
		len(r.Error) > 4096 || r.ObservedAt.IsZero() {
		return errors.New("backup metadata receipt is invalid")
	}
	return nil
}

func backupRunStatusOK(status string) bool {
	switch status {
	case "pending", "succeeded", "failed", "needs_attention", "missed", "skipped_overlap":
		return true
	default:
		return false
	}
}

// Valid validates durable records, not command admission. Unknown operation kinds
// remain readable so history and unresolved work survive removal of an operation.
func (r BackupRun) Valid() error {
	if !ValidSnapshotOperationID(r.OperationID) || r.Kind == "" || len(r.Kind) > 128 ||
		r.ClusterID == "" || !ValidSnapshotOperationID(r.RepositoryID) || len(r.HostID) > 128 || len(r.VMID) > 128 || len(r.NewVMID) > 128 || len(r.SourceVMID) > 128 || r.Stage == "" ||
		!backupRunStatusOK(r.Status) || r.CreatedAt.IsZero() {
		return errors.New("backup run record is invalid")
	}
	if r.IntentSHA256 != "" && !lowerSHA256(r.IntentSHA256) {
		return errors.New("backup run intent digest is invalid")
	}
	if r.ManifestSHA256 != "" && !lowerSHA256(r.ManifestSHA256) {
		return errors.New("backup run manifest digest is invalid")
	}
	if r.PointPath != "" && (!ValidBackupPointPath(r.PointPath, r.RecoveryPointID) || !backupPathMatchesSource(r.PointPath, r.AppID != "")) {
		return errors.New("backup run point path is invalid")
	}
	if r.CaptureMode != "" && !ValidBackupCaptureMode(r.CaptureMode) {
		return errors.New("backup run capture mode is invalid")
	}
	appKind := r.Kind == BackupKindAppBackupNow || r.Kind == BackupKindAppRestoreReplace || r.Kind == BackupKindAppRestoreRecreate
	appOutcome := len(r.AppSkipped) != 0 || r.AppChangedFiles != 0 || r.AppStoppedSeconds != 0
	if r.AppID == "" && (appKind || len(r.AppFolders) != 0 || len(r.AppRestore) != 0 || appOutcome) || r.AppID != "" && (!ValidAppID(r.AppID) ||
		r.VMID != "" || r.NewVMID != "" || r.CaptureMode == BackupCaptureQuiesced || !validBackupAppFolders(r.AppFolders) ||
		!validAppRestorePlan(r.AppID, r.AppRestore) ||
		!validBackupAppSkips(r.AppSkipped) || r.AppChangedFiles < 0 || r.AppStoppedSeconds < 0) ||
		r.AppRecreate != nil && (r.Kind != BackupKindAppRestoreRecreate || r.AppRecreate.Valid() != nil) {
		return errors.New("backup run application record is invalid")
	}
	if r.Retention != nil {
		if err := r.Retention.Valid(); err != nil {
			return err
		}
	}
	if r.OccurrenceID != "" && !ValidSnapshotOperationID(r.OccurrenceID) {
		return errors.New("backup run occurrence id is invalid")
	}
	if r.PolicyID != "" && !ValidSnapshotOperationID(r.PolicyID) {
		return errors.New("backup run policy id is invalid")
	}
	if r.ScheduleID != "" && !ValidSnapshotOperationID(r.ScheduleID) {
		return errors.New("backup run schedule id is invalid")
	}
	if r.SnapshotID != "" && !ValidSnapshotOperationID(r.SnapshotID) || len(r.SnapshotName) > 64 || len(r.SnapshotError) > 4096 {
		return errors.New("backup run snapshot record is invalid")
	}
	if (r.Kind == BackupKindScheduled || r.Kind == BackupKindPolicyRunNow) && r.RepositoryID == "" {
		return errors.New("scheduled backup run requires a repository")
	}
	return nil
}
