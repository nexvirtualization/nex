// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// A cross-site move carries one stopped VM from a cluster to another cluster the same Controller
// manages. Both cluster masters are Nex Core: the destination master keeps a durable incoming
// reservation, the source master runs the move as a durable job and keeps the fence on the VM
// until the destination has durably committed. The Controller only relays the three brokered
// requests below in memory, hands the destination's single-use credential to the source master
// inside one durable command, and shows what the two masters report.

// CrossSiteTransferVersion is the version of the control and data protocol between the two
// clusters; a destination refuses a commit that names another one.
const CrossSiteTransferVersion = 1

// Brokered ClusterRequest actions. Source preflight goes to the source master, the other two to
// the destination master, addressed by ClusterRequest.ClusterID and HostID.
const (
	CrossSiteActionSourcePreflight      = "cross-site-source-preflight"
	CrossSiteActionDestinationPreflight = "cross-site-destination-preflight"
	CrossSiteActionAccept               = "cross-site-accept"
)

// Durable command kinds, all sent to the source master, and their ClusterCommand actions.
const (
	CrossSiteKindMigrate = "cluster-migrate-site"
	CrossSiteKindCancel  = "cluster-migrate-site-cancel"
	CrossSiteKindCleanup = "cluster-migrate-site-cleanup"

	CrossSiteActionMigrate = "migrate-site"
	CrossSiteActionCancel  = "migrate-site-cancel"
	CrossSiteActionCleanup = "migrate-site-cleanup"
)

// Stages of ClusterVMCrossSite.Stage on the source master.
const (
	CrossSiteStagePreparing  = "preparing"  // probing the destination and checking the VM
	CrossSiteStageStopping   = "stopping"   // shutting the guest down, then sealing it
	CrossSiteStageCopying    = "copying"    // the source host is sending the disks
	CrossSiteStageCommitting = "committing" // the destination is creating the VM
	CrossSiteStageCommitted  = "committed"  // the destination owns the VM; the source copy is kept
	CrossSiteStageCancelling = "cancelling"
	CrossSiteStageCleaning   = "cleaning" // removing the source copy
)

// CrossSiteRequest is the body of the three brokered actions. VMID names the VM on the source
// master. DestinationHostID and the optional maps go to the destination master; Source is the
// source master's own answer, relayed unchanged so the destination can check it. StorageMap and
// NetworkMap override Core's suggestion, by source storage and network ID.
type CrossSiteRequest struct {
	VMID              string                 `json:"vm_id,omitempty"`
	DestinationHostID string                 `json:"destination_host_id,omitempty"`
	StorageMap        map[string]string      `json:"storage_map,omitempty"`
	NetworkMap        map[string]string      `json:"network_map,omitempty"`
	Source            *CrossSiteSourceAnswer `json:"source,omitempty"`
}

func (r CrossSiteRequest) Valid(action string) error {
	if action == CrossSiteActionSourcePreflight {
		if err := requireNonEmptyBoundedID(r.VMID, "a cross-site preflight requires the VM"); err != nil {
			return err
		}
		if r.DestinationHostID != "" || r.StorageMap != nil || r.NetworkMap != nil || r.Source != nil {
			return errors.New("a source preflight names only its VM")
		}
		return nil
	}
	if action != CrossSiteActionDestinationPreflight && action != CrossSiteActionAccept {
		return errors.New("unknown cross-site action")
	}
	if r.VMID != "" {
		return errors.New("a destination request carries the source answer, not a VM")
	}
	if err := requireNonEmptyBoundedID(r.DestinationHostID, "a cross-site request requires the destination host"); err != nil {
		return err
	}
	if r.Source == nil {
		return errors.New("a destination request requires the source preflight answer")
	}
	if err := validCrossSiteMap(r.StorageMap); err != nil {
		return err
	}
	if err := validCrossSiteMap(r.NetworkMap); err != nil {
		return err
	}
	return r.Source.Valid()
}

func validCrossSiteMap(m map[string]string) error {
	if len(m) > 64 {
		return errors.New("a cross-site mapping names at most 64 entries")
	}
	for from, to := range m {
		if from == "" || to == "" || len(from) > maxClusterWireID || len(to) > maxClusterWireID {
			return errors.New("a cross-site mapping needs a source and a destination ID")
		}
	}
	return nil
}

// CrossSiteFile is one file the copy carries, in the order both clusters number them. Kind is
// "disk" (Disk is its index in the VM definition and Layer its place in the backing chain, 0 the
// head the guest writes), "nvram" (UEFI variables), "swtpm" (TPM state), or the firmware copy a
// snapshot point keeps, "snapshot-nvram" (the variable store, sent raw) or "snapshot-tpm" (the TPM
// state, sent as a tar archive of its tree). Whatever form the source keeps a point's copy in (a
// file, a directory, or a volume of shared LVM), the destination builds it in the form its own
// storage keeps it. A snapshot copy names its point (Point, the snapshot operation ID) and the disk
// (Disk) whose storage it lies beside.
type CrossSiteFile struct {
	Index  int    `json:"index"`
	Kind   string `json:"kind"`
	Disk   int    `json:"disk"`
	Layer  int    `json:"layer"`
	Point  string `json:"point,omitempty"`
	Format string `json:"format"` // qcow2 or raw
	Bytes  int64  `json:"bytes"`
}

// snapshotFirmware reports a file that is a snapshot point's firmware copy.
func (f CrossSiteFile) snapshotFirmware() bool {
	return f.Kind == "snapshot-nvram" || f.Kind == "snapshot-tpm"
}

// CrossSiteSourceDisk is a disk of the VM as the source cluster holds it. Bytes is the total of
// its backing chain: every layer is copied and snapshot points keep working.
type CrossSiteSourceDisk struct {
	Name        string `json:"name"`
	SizeGiB     int    `json:"size_gib"`
	StorageID   string `json:"storage_id"`
	StorageName string `json:"storage_name,omitempty"`
	StorageKind string `json:"storage_kind,omitempty"`
	Bytes       int64  `json:"bytes"`
}

// CrossSiteSourceNIC is an interface of the VM. MAC is the effective address, derived or manual.
type CrossSiteSourceNIC struct {
	NetworkID   string `json:"network_id"`
	NetworkName string `json:"network_name,omitempty"`
	VLAN        int    `json:"vlan,omitempty"`
	MAC         string `json:"mac"`
	Model       string `json:"model"`
}

// CrossSiteBackupPolicy is a backup policy the VM is in. OnlyVM says the VM is its only member,
// so the move pauses the policy instead of removing the VM from it. Recovery points stay in the
// source cluster's repositories either way.
type CrossSiteBackupPolicy struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	OnlyVM bool   `json:"only_vm,omitempty"`
}

// CrossSiteSourceAnswer is the source master's read-only answer to a preflight: what the VM is,
// what the copy carries, and everything that blocks the move, in Core's own words. SpecSHA256
// fingerprints the definition; the source master checks it again before it stops the guest.
type CrossSiteSourceAnswer struct {
	ClusterID      string                  `json:"cluster_id"`
	HostID         string                  `json:"host_id"`
	Hostname       string                  `json:"hostname,omitempty"`
	CoreVersion    string                  `json:"core_version,omitempty"`
	VM             VMCreateSpec            `json:"vm"`
	Running        bool                    `json:"running"`
	Disks          []CrossSiteSourceDisk   `json:"disks"`
	NICs           []CrossSiteSourceNIC    `json:"nics"`
	Files          []CrossSiteFile         `json:"files"`
	TotalBytes     int64                   `json:"total_bytes"`
	SnapshotCount  int                     `json:"snapshot_count,omitempty"`
	Media          []string                `json:"media,omitempty"`
	BackupPolicies []CrossSiteBackupPolicy `json:"backup_policies,omitempty"`
	CPUXML         string                  `json:"cpu_xml,omitempty"`
	SpecSHA256     string                  `json:"spec_sha256"`
	Blockers       []string                `json:"blockers,omitempty"`
}

func (a CrossSiteSourceAnswer) Valid() error {
	if a.ClusterID == "" || len(a.ClusterID) > maxClusterWireID || a.HostID == "" || len(a.HostID) > maxClusterWireID || a.VM.ID == "" {
		return errors.New("cross-site source answer does not name its VM, host and cluster")
	}
	if err := ValidateVMSpec(a.VM); err != nil {
		return err
	}
	if len(a.Disks) != len(a.VM.Disks) || len(a.NICs) != len(a.VM.NICs) || len(a.Files) > 4096 || len(a.Media) > 2 || len(a.BackupPolicies) > 256 || len(a.Blockers) > 64 || len(a.CPUXML) > 16<<10 {
		return errors.New("cross-site source answer is inconsistent or too large")
	}
	if _, err := hex.DecodeString(a.SpecSHA256); err != nil || len(a.SpecSHA256) != 64 {
		return errors.New("cross-site source answer has no definition fingerprint")
	}
	for i, file := range a.Files {
		if file.Index != i || file.Bytes < 0 || file.Format != "qcow2" && file.Format != "raw" || file.Kind != "disk" && file.Kind != "nvram" && file.Kind != "swtpm" && !file.snapshotFirmware() {
			return errors.New("cross-site source answer lists an invalid file")
		}
		if file.snapshotFirmware() && (!ValidSnapshotOperationID(file.Point) || file.Disk < 0 || file.Disk >= len(a.VM.Disks)) {
			return errors.New("cross-site source answer lists an invalid snapshot file")
		}
	}
	return nil
}

// CrossSiteChoice is a destination storage registration, network or backup policy the operator
// may pick. FreeBytes is what the target host can still write, for storage.
type CrossSiteChoice struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind,omitempty"`
	FreeBytes int64  `json:"free_bytes,omitempty"`
}

// CrossSitePlanDisk and CrossSitePlanNIC are Core's choice for one disk or interface of the VM
// on the destination, with the other usable ones. Both rows of a source storage or network show
// the same choice: the maps are by source ID. A NIC keeps its MAC unless MACCollision names the
// destination VM that already uses it, in which case the move assigns the NIC a new one.
type CrossSitePlanDisk struct {
	Name            string            `json:"name"`
	SourceStorageID string            `json:"source_storage_id"`
	StorageID       string            `json:"storage_id,omitempty"`
	Bytes           int64             `json:"bytes"`
	Candidates      []CrossSiteChoice `json:"candidates,omitempty"`
}

type CrossSitePlanNIC struct {
	Index           int               `json:"index"`
	SourceNetworkID string            `json:"source_network_id"`
	NetworkID       string            `json:"network_id,omitempty"`
	MAC             string            `json:"mac"`
	MACKept         bool              `json:"mac_kept"`
	MACCollision    string            `json:"mac_collision,omitempty"`
	Candidates      []CrossSiteChoice `json:"candidates,omitempty"`
}

// CrossSitePlan is the destination master's answer to a preflight: the target host, Core's
// storage and network choice and everything that blocks it. Notices are plain-language effects
// the operator should read once before confirming. Nothing is stored until accept.
type CrossSitePlan struct {
	ClusterID      string              `json:"cluster_id"`
	HostID         string              `json:"host_id"`
	Hostname       string              `json:"hostname,omitempty"`
	CoreVersion    string              `json:"core_version,omitempty"`
	Disks          []CrossSitePlanDisk `json:"disks"`
	NICs           []CrossSitePlanNIC  `json:"nics"`
	StorageMap     map[string]string   `json:"storage_map,omitempty"`
	NetworkMap     map[string]string   `json:"network_map,omitempty"`
	TotalBytes     int64               `json:"total_bytes"`
	BackupPolicies []CrossSiteChoice   `json:"backup_policies,omitempty"`
	Notices        []string            `json:"notices,omitempty"`
	Blockers       []string            `json:"blockers,omitempty"`
}

// CrossSiteEndpoint is an HTTPS address the source reaches the destination at, with the SHA-256
// of the TLS leaf certificate it must present and the bearer token that authorizes this one
// transfer. The token is a secret: only the Controller's memory, the command to the source
// master and the source master's own file ever hold it, and none logs or audits it.
type CrossSiteEndpoint struct {
	Origin    string `json:"origin"`
	PinSHA256 string `json:"tls_pin_sha256"`
	Token     string `json:"token"`
}

func (e CrossSiteEndpoint) Valid() error {
	if err := validCrossSiteOrigin(e.Origin, e.PinSHA256); err != nil {
		return err
	}
	if len(e.Token) < 32 || len(e.Token) > 256 {
		return errors.New("the other site's transfer token is missing or not valid")
	}
	return nil
}

// validCrossSiteOrigin requires https://host or https://host:port, with a host name (an IPv6
// address may carry its zone, escaped as %25) and a port from 1 to 65535, and a hex SHA-256 pin in
// either case.
func validCrossSiteOrigin(origin, pin string) error {
	u, err := url.Parse(origin)
	if err != nil || len(origin) > 255 || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(origin, "#") {
		return errors.New("the other site's address must be https://host or https://host:port, with nothing after it")
	}
	if port, portErr := strconv.Atoi(u.Port()); strings.HasSuffix(u.Host, ":") || u.Port() != "" && (portErr != nil || port < 1 || port > 65535) {
		return errors.New("the other site's address must be https://host or https://host:port, with nothing after it")
	}
	if _, err := hex.DecodeString(pin); err != nil || len(pin) != 64 {
		return errors.New("the other site's address has no valid certificate fingerprint")
	}
	return nil
}

// CrossSiteMaxMembers bounds the destination members a source keeps for one transfer.
const CrossSiteMaxMembers = 64

// CrossSiteMember is a destination cluster host the source may ask for the master: its peer origin
// and the SHA-256 of the TLS leaf certificate it must present.
type CrossSiteMember struct {
	HostID    string `json:"host_id"`
	Origin    string `json:"origin"`
	PinSHA256 string `json:"tls_pin_sha256"`
}

func (m CrossSiteMember) Valid() error {
	if err := requireNonEmptyBoundedID(m.HostID, "x"); err != nil {
		return errors.New("cross-site member has no host")
	}
	return validCrossSiteOrigin(m.Origin, m.PinSHA256)
}

// ValidCrossSiteMembers checks a destination member list: bounded and every member well formed.
func ValidCrossSiteMembers(members []CrossSiteMember) error {
	if len(members) > CrossSiteMaxMembers {
		return errors.New("cross-site acceptance lists too many destination members")
	}
	for _, member := range members {
		if err := member.Valid(); err != nil {
			return err
		}
	}
	return nil
}

// CrossSiteFileTarget is where file Index lands on the receiving host. Size is the bytes the
// sender must deliver. BackingTarget is the file the receiver rebases this layer onto.
type CrossSiteFileTarget struct {
	Index         int    `json:"index"`
	Target        string `json:"target"`
	Format        string `json:"format"`
	Size          int64  `json:"size"`
	BackingTarget string `json:"backing_target,omitempty"`
}

// CrossSiteAccept is the destination master's answer to an accept: its durable incoming
// reservation. Control is the destination master's peer route for status, commit and cancel;
// Members are the destination's ready hosts, which the source asks when that host no longer
// answers as master. Receiver is the target host's data endpoint. StorageMap and NetworkMap are
// the mappings the reservation settled on. SpecSHA256 is the source definition it accepted.
type CrossSiteAccept struct {
	TransferID           string                `json:"transfer_id"`
	DestinationClusterID string                `json:"destination_cluster_id"`
	DestinationHostID    string                `json:"destination_host_id"`
	Control              CrossSiteEndpoint     `json:"control"`
	Members              []CrossSiteMember     `json:"members,omitempty"`
	Receiver             CrossSiteEndpoint     `json:"receiver"`
	Files                []CrossSiteFileTarget `json:"files"`
	StorageMap           map[string]string     `json:"storage_map,omitempty"`
	NetworkMap           map[string]string     `json:"network_map,omitempty"`
	SpecSHA256           string                `json:"spec_sha256"`
	ExpiresAt            time.Time             `json:"expires_at"`
}

func (a CrossSiteAccept) Valid() error {
	if !ValidSnapshotOperationID(a.TransferID) || requireNonEmptyBoundedID(a.DestinationClusterID, "x") != nil || requireNonEmptyBoundedID(a.DestinationHostID, "x") != nil {
		return errors.New("cross-site acceptance does not name its transfer and destination")
	}
	if err := errors.Join(a.Control.Valid(), ValidCrossSiteMembers(a.Members), a.Receiver.Valid(), validCrossSiteMap(a.StorageMap), validCrossSiteMap(a.NetworkMap)); err != nil {
		return err
	}
	if _, err := hex.DecodeString(a.SpecSHA256); err != nil || len(a.SpecSHA256) != 64 || a.ExpiresAt.IsZero() || len(a.Files) > 4096 {
		return errors.New("cross-site acceptance is incomplete")
	}
	for i, file := range a.Files {
		if file.Index != i || file.Target == "" || len(file.Target) > 4096 || file.Size < 0 || file.Format != "qcow2" && file.Format != "raw" {
			return errors.New("cross-site acceptance lists an invalid file target")
		}
	}
	return nil
}

// CrossSiteAnswer is ClusterResult.CrossSite: exactly the one member the action answers.
type CrossSiteAnswer struct {
	Source      *CrossSiteSourceAnswer `json:"source,omitempty"`
	Destination *CrossSitePlan         `json:"destination,omitempty"`
	Accept      *CrossSiteAccept       `json:"accept,omitempty"`
}

// Valid checks an answer of a succeeded action; a failed result carries no answer.
func (a CrossSiteAnswer) Valid(action string) error {
	switch action {
	case CrossSiteActionSourcePreflight:
		if a.Source == nil || a.Destination != nil || a.Accept != nil {
			return errors.New("a source preflight answers with the VM summary only")
		}
		return a.Source.Valid()
	case CrossSiteActionDestinationPreflight:
		if a.Destination == nil || a.Source != nil || a.Accept != nil {
			return errors.New("a destination preflight answers with the plan only")
		}
		return a.Destination.Valid()
	case CrossSiteActionAccept:
		if a.Accept == nil || a.Source != nil || a.Destination != nil {
			return errors.New("an acceptance answers with the reservation only")
		}
		return a.Accept.Valid()
	}
	return errors.New("unknown cross-site action")
}

func (p CrossSitePlan) Valid() error {
	if p.ClusterID == "" || len(p.ClusterID) > maxClusterWireID || p.HostID == "" || len(p.HostID) > maxClusterWireID {
		return errors.New("cross-site plan does not name its destination")
	}
	if len(p.Disks) > 64 || len(p.NICs) > 64 || len(p.Notices) > 16 || len(p.Blockers) > 64 || len(p.BackupPolicies) > 256 {
		return errors.New("cross-site plan is too large")
	}
	return errors.Join(validCrossSiteMap(p.StorageMap), validCrossSiteMap(p.NetworkMap))
}

// CrossSiteCommand is ClusterCommand.CrossSite, sent to the source master. A migrate carries the
// destination's accept answer, secrets included, which the Controller scrubs after the reported
// outcome or its delivery window. A cancel and a cleanup name the VM and the selected move operation.
type CrossSiteCommand struct {
	OperationID string           `json:"operation_id,omitempty"`
	VMID        string           `json:"vm_id"`
	Accept      *CrossSiteAccept `json:"accept,omitempty"`
}

func (c CrossSiteCommand) Valid(action string) error {
	if err := requireNonEmptyBoundedID(c.VMID, "a cross-site command requires the VM"); err != nil {
		return err
	}
	if action != CrossSiteActionMigrate {
		if !ValidSnapshotOperationID(c.OperationID) {
			return errors.New("a cross-site cancel or cleanup requires the selected move operation")
		}
		if c.Accept != nil {
			return errors.New("only a cross-site move carries the destination's acceptance")
		}
		return nil
	}
	if c.OperationID != "" {
		return errors.New("a cross-site move cannot select another operation")
	}
	if c.Accept == nil {
		return errors.New("a cross-site move requires the destination's acceptance")
	}
	return c.Accept.Valid()
}

// ClusterVMCrossSite is a master's durable record of one cross-site move, reported for display.
// The source master reports "outgoing" from its accepted command until the source copy is
// removed, so it outlives the cutover; the destination master reports "incoming" from its
// reservation until the commit or expiry. Committed says the destination owns the VM and the
// move can no longer be cancelled. SourceCopy is "kept" while the non-runnable recovery copy
// stays on the source hosts and the operator may remove it.
type ClusterVMCrossSite struct {
	VMID                 string     `json:"vm_id"`
	Name                 string     `json:"name,omitempty"`
	TransferID           string     `json:"transfer_id"`
	OperationID          string     `json:"operation_id,omitempty"`
	Direction            string     `json:"direction"` // outgoing or incoming
	SourceClusterID      string     `json:"source_cluster_id,omitempty"`
	SourceHostID         string     `json:"source_host_id,omitempty"`
	DestinationClusterID string     `json:"destination_cluster_id,omitempty"`
	DestinationHostID    string     `json:"destination_host_id,omitempty"`
	Stage                string     `json:"stage"`
	Bytes                int64      `json:"bytes,omitempty"`
	TotalBytes           int64      `json:"total_bytes,omitempty"`
	BytesPerSecond       int64      `json:"bytes_per_second,omitempty"`
	Committed            bool       `json:"committed"`
	Cancellable          bool       `json:"cancellable"`
	NeedsAttention       bool       `json:"needs_attention,omitempty"`
	SourceCopy           string     `json:"source_copy,omitempty"`
	SourceCopyBytes      int64      `json:"source_copy_bytes,omitempty"`
	Error                string     `json:"error,omitempty"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
}
