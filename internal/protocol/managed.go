// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// GuestCPUVendorIntel is the one fixed guest CPU vendor Core renders. QEMU derives some CPUID
// bits from the vendor a guest sees (an AMD guest with several cores per socket gets
// cmp_legacy, which no Intel host provides), so only a guest that sees an Intel CPU on every
// host keeps the identical CPU libvirt requires when it moves live between Intel and AMD hosts.
const GuestCPUVendorIntel = "GenuineIntel"

// ResourceLifecycleRequest removes an existing cluster VLAN network or imported ISO, renames
// a network, or maps a cluster host to the NIC that carries a cluster VLAN on it. Registration
// deliberately remains the Command.Network/Command.Media shape, whose resource ID is
// reserved permanently; a lifecycle change gets its own operation slot.
type ResourceLifecycleRequest struct {
	Resource           string `json:"resource"`
	Action             string `json:"action"`
	ResourceID         string `json:"resource_id"`
	ClusterID          string `json:"cluster_id"`
	HostID             string `json:"host_id"`
	ExpectedGeneration uint64 `json:"expected_generation,omitempty"`
	// Name is the new network name; update only. The VLAN tag and the master's own uplink
	// cannot change: changing either is a removal and a fresh registration.
	Name string `json:"name,omitempty"`
	// MTU sets the host VLAN/bridge interface MTU; update only on kind vlan (0 resets to default).
	MTU *int `json:"mtu,omitempty"`
	// HostUplink is the member's new map row; map only. An empty Uplink clears the row so
	// the member detects its uplink again.
	HostUplink     *HostUplink     `json:"host_uplink,omitempty"`
	PrivateBinding *PrivateBinding `json:"private_binding,omitempty"`
	// Bridges replaces a shared network's whole host list; update only. Absent leaves it alone.
	Bridges []HostBridge `json:"bridges,omitzero"`
}

// ValidateResourceLifecycle checks the shape Controller and Core enforce identically.
func ValidateResourceLifecycle(v ResourceLifecycleRequest) error {
	if v.Bridges != nil && len(v.Bridges) == 0 {
		return errSharedNetworkNeedsHost
	}
	return ValidateResourceLifecycleRecord(v)
}

// ValidateResourceLifecycleRecord also accepts Core's empty bridge list after
// the last included host was ejected. Operator requests always need a host.
func ValidateResourceLifecycleRecord(v ResourceLifecycleRequest) error {
	if v.Resource != "network" && v.Resource != "media" {
		return errors.New("resource lifecycle applies to a network or media")
	}
	if v.ResourceID == "" || v.ClusterID == "" || v.HostID == "" {
		return errors.New("resource lifecycle needs resource, cluster and host IDs")
	}
	if v.ExpectedGeneration == 0 {
		return errors.New("resource lifecycle needs the expected generation")
	}
	switch v.Action {
	case "remove":
		if v.Name != "" || v.MTU != nil || v.HostUplink != nil || v.PrivateBinding != nil || v.Bridges != nil {
			return errors.New("resource removal must not carry a name, link settings or uplink")
		}
	case "update":
		if v.Resource != "network" || v.HostUplink != nil || v.PrivateBinding != nil {
			return errors.New("only a network can be updated")
		}
		if v.Name == "" && v.MTU == nil && v.Bridges == nil {
			return errors.New("a network update needs a name, MTU or host bridges")
		}
		if v.Bridges != nil {
			if v.MTU != nil {
				return errors.New("a shared network uses each bridge's own MTU")
			}
			if err := validateBridgeRows(v.Bridges); err != nil {
				return err
			}
		}
		if v.Name != "" && !ValidResourceName(v.Name) {
			return errors.New("network name must be 1 to 200 characters (fewer with accented or non-Latin letters), with no slashes or control characters")
		}
		if v.MTU != nil && *v.MTU != 0 && (*v.MTU < MinNICMTU || *v.MTU > MaxNICMTU) {
			return fmt.Errorf("a network MTU must be 0 (default) or between %d and %d", MinNICMTU, MaxNICMTU)
		}
	case "map":
		if v.Resource != "network" || v.Name != "" || v.MTU != nil || v.Bridges != nil || (v.HostUplink == nil) == (v.PrivateBinding == nil) {
			return errors.New("a network map needs exactly one uplink or private transport binding")
		}
		if v.HostUplink != nil {
			if err := ValidateHostUplink(*v.HostUplink); err != nil {
				return err
			}
		} else {
			if err := ValidatePrivateBinding(*v.PrivateBinding); err != nil {
				return err
			}
		}
	default:
		return errors.New("resource lifecycle action must be remove, update or map")
	}
	return nil
}

// ValidResourceName is the shared name rule for operator-named cluster resources.
func ValidResourceName(name string) bool {
	return utf8.ValidString(name) && len(name) <= 200 && strings.TrimSpace(name) != "" && !strings.ContainsFunc(name, func(r rune) bool {
		return r == '/' || unicode.IsControl(r) || r == '￾' || r == '￿'
	})
}

// Appliance is a Controller appliance VM the host deployed through its local engine, reported
// from that engine's deploy journal so a replaced Controller re-adopts it as protected.
type Appliance struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	RequestID string `json:"request_id"`
	Role      string `json:"role"`
}

// ManagedOutcome reports queued work and retained outcomes, keyed by the host's operation ID.
type ManagedOutcome struct {
	OperationID string `json:"operation_id"`
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	// Power action, backup-policy-run-now target type or a backup job capture's job ID.
	Action string `json:"action,omitempty"`
	// DetachedID is the detached disk a succeeded vm-disk-detach or vm-disk-migrate left behind.
	DetachedID string `json:"detached_id,omitempty"`
	// Original Core journal times.
	RequestedAt time.Time `json:"requested_at,omitzero"`
	ObservedAt  time.Time `json:"observed_at,omitzero"`
}

// ISODownloadProgress is a live Core observation, absent once the import settles.
type ISODownloadProgress struct {
	OperationID   string `json:"operation_id"`
	ReceivedBytes int64  `json:"received_bytes"`
	TotalBytes    int64  `json:"total_bytes,omitempty"`
	// BytesPerSecond is Core's measured transfer rate; zero once no byte arrived for 5 s.
	BytesPerSecond int64 `json:"bytes_per_second,omitempty"`
}

type StorageRegistration struct {
	ID          string `json:"id"`
	ClusterID   string `json:"cluster_id"`
	HostID      string `json:"host_id"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	// Kind is local, nfs, zfs, smb or iscsi. Empty Kind with Path remains a v1 local record.
	Kind                string              `json:"kind,omitempty"`
	Source              StorageSource       `json:"source,omitempty"`
	Identity            StorageIdentity     `json:"identity,omitempty"`
	Generation          uint64              `json:"generation,omitempty"`
	Tombstone           bool                `json:"tombstone,omitempty"`
	CredentialReceipt   string              `json:"credential_receipt,omitempty"`
	CredentialRequestID string              `json:"credential_request_id,omitempty"`
	CredentialPresent   bool                `json:"credential_present,omitempty"`
	Capabilities        StorageCapabilities `json:"capabilities,omitempty"`
	Access              StorageAccess       `json:"access,omitempty"`
	// MemberAccess is master-reported, per-host observed access for a cluster remote
	// repository. It remains empty for host-local repositories and iSCSI single-writer use.
	MemberAccess []ClusterStorageAccess `json:"member_access,omitempty"`
	// RecoveryManifest is the master-reported state of a shared LVM repository's recovery
	// manifest. It is an observation, never journaled.
	RecoveryManifest *StorageRecoveryManifest `json:"recovery_manifest,omitempty"`
	// ImportFound is what Import existing data found on the storage; absent on storage added new.
	ImportFound *StorageImportFound `json:"import_found,omitempty"`
	// ZFSHostAccess is the master-owned observation for a cluster-scoped local
	// ZFS repository. It is explicitly not shared storage: each host has its
	// own pool/dataset identity and placement probes the selected host again.
	ZFSHostAccess []ZFSHostAccess `json:"zfs_host_access,omitempty"`
	// ZFSProvisioned marks a local registration created from a Core-owned ZFS
	// provision record. Scope is host or cluster; Controller mirrors this resource
	// only from the cluster master, independent of report order.
	ZFSProvisioned bool   `json:"zfs_provisioned,omitempty"`
	ZFSScope       string `json:"zfs_scope,omitempty"`
}

type ZFSHostAccess struct {
	HostID         string    `json:"host_id"`
	PoolGUID       string    `json:"pool_guid,omitempty"`
	DatasetGUID    string    `json:"dataset_guid,omitempty"`
	Path           string    `json:"path,omitempty"`
	Readable       bool      `json:"readable"`
	Writable       bool      `json:"writable"`
	TotalBytes     uint64    `json:"total_bytes,omitempty"`
	AvailableBytes *uint64   `json:"available_bytes,omitempty"`
	ObservedAt     time.Time `json:"observed_at,omitempty"`
	Error          string    `json:"error,omitempty"`
	// Pool is Core's `zpool status` observation for this host's pool, passed
	// through by the Controller and stored nowhere.
	Pool *ZFSPoolStatus `json:"pool,omitempty"`
}

// ZFSPoolStatus is a transient Core observation of one imported pool: its state, the
// sentences ZFS itself prints, the running or latest scan, and each leaf device. Nothing durable
// is derived from it; a fresh Controller sees it again on the next report.
type ZFSPoolStatus struct {
	Name   string `json:"name,omitempty"`
	State  string `json:"state"`
	Status string `json:"status,omitempty"`
	Action string `json:"action,omitempty"`
	// NeedsAttention is Core's one rule for a pool an operator must look at: it is not ONLINE, a
	// device reported errors, or data is damaged. A pool stays ONLINE through the last two.
	NeedsAttention bool `json:"needs_attention,omitempty"`
	// DataErrors counts the damage ZFS knows of and cannot repair.
	DataErrors string          `json:"data_errors,omitempty"`
	Scan       *ZFSPoolScan    `json:"scan,omitempty"`
	Devices    []ZFSPoolDevice `json:"devices,omitempty"`
}

// ZFSPoolScan is a scrub or resilver. ZFS reports its sizes already formatted, so they
// are carried as the strings it produced rather than re-derived here. Times are RFC 3339 in UTC.
type ZFSPoolScan struct {
	Function  string `json:"function"`
	State     string `json:"state"`
	StartTime string `json:"start_time,omitempty"`
	EndTime   string `json:"end_time,omitempty"`
	ToExamine string `json:"to_examine,omitempty"`
	Examined  string `json:"examined,omitempty"`
	Issued    string `json:"issued,omitempty"`
	// Processed is what a scrub repaired or a resilver rebuilt; Errors is damage it could not repair.
	Processed string `json:"processed,omitempty"`
	Errors    string `json:"errors,omitempty"`
}

// ZFSPoolDevice is one leaf of the vdev tree, named as the pool was created: the
// /dev/disk/by-id path for a provisioned repository.
type ZFSPoolDevice struct {
	Name  string `json:"name"`
	Path  string `json:"path,omitempty"`
	State string `json:"state"`
	// Parent is "replacing" or "spare" when this leaf sits under an in-flight
	// replacement or activated-spare vdev; empty for an ordinary data leaf.
	Parent         string `json:"parent,omitempty"`
	ReadErrors     string `json:"read_errors,omitempty"`
	WriteErrors    string `json:"write_errors,omitempty"`
	ChecksumErrors string `json:"checksum_errors,omitempty"`
}

type NetworkRegistration struct {
	ID        string          `json:"id"`
	ClusterID string          `json:"cluster_id"`
	HostID    string          `json:"host_id"`
	Name      string          `json:"name"`
	Kind      string          `json:"kind"`
	Source    string          `json:"source"`
	Uplink    string          `json:"uplink,omitempty"`
	VLAN      int             `json:"vlan,omitempty"`
	MTU       int             `json:"mtu,omitempty"`
	Private   *PrivateNetwork `json:"private,omitempty"`
	// Generation is the master's desired revision for cluster-shared (VLAN) networks.
	// Host-local bridge/libvirt registrations leave it zero; members treat zero as 1.
	Generation  uint64 `json:"generation,omitempty"`
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	// MemberAccess is master-reported, per-host apply status for cluster-shared VLAN networks.
	MemberAccess []ClusterNetworkAccess `json:"member_access,omitempty"`
	// HostUplinks is the master's record of the NIC that carries this cluster VLAN on each other
	// host; kind vlan on the master only. Members receive their own row resolved into Uplink.
	HostUplinks []HostUplink `json:"host_uplinks,omitempty"`
	// Bridges lists the hosts in a shared network and the existing bridge each one uses; kind
	// shared only. Every host holds the whole list and its own bridge in Source, which is empty
	// on a host the network does not include.
	Bridges []HostBridge `json:"bridges,omitzero"`
	// Tombstone marks a network the host durably removed, so a Controller drops its mirror
	// row and never re-adopts the registration it still holds in an older report.
	Tombstone bool `json:"tombstone,omitempty"`
}

// HostBridge names the bridge one host already has for a shared network. Nex never creates,
// changes or removes it.
type HostBridge struct {
	HostID string `json:"host_id"`
	Bridge string `json:"bridge"`
}

var bridgeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

// ValidBridgeName reports whether name can be a bridge a guest network uses.
func ValidBridgeName(name string) bool { return bridgeName.MatchString(name) }

var (
	dockerBridge  = regexp.MustCompile(`^(docker0|docker_gwbridge|br-[0-9a-f]{12})$`)
	privateBridge = regexp.MustCompile(`^npb[0-9a-f]{10}$`)
)

// ReservedBridge says why no shared network may use the bridge called name with these ports in it:
// it is Docker's, or Nex built it for a private network or a cluster VLAN. Empty when one may.
func ReservedBridge(name string, ports []string) string {
	if dockerBridge.MatchString(name) {
		return "belongs to Docker"
	}
	nexBuilt := privateBridge.MatchString(name)
	for _, port := range ports {
		uplink, tag := port, 0
		if parent, suffix, tagged := strings.Cut(port, "."); tagged {
			if n, err := strconv.Atoi(suffix); err == nil {
				uplink, tag = parent, n
			}
		}
		nexBuilt = nexBuilt || name == GuestBridge(uplink, tag)
	}
	if nexBuilt {
		return "was made by Nex for another network"
	}
	return ""
}

// BridgeObserved refuses a shared network's bridge unless the host called name reports it with a
// network card, bond or VLAN in it, and it is nobody else's.
func BridgeObserved(nics []NIC, name, bridge string) error {
	found, connected := false, false
	var ports []string
	for _, nic := range nics {
		found = found || nic.Name == bridge && nic.Kind == "bridge"
		if nic.Master == bridge {
			ports = append(ports, nic.Name)
			connected = connected || nic.Kind == "physical" || nic.Kind == "bond" || nic.Kind == "vlan"
		}
	}
	if !found {
		return fmt.Errorf("host %s has no bridge named %s; choose a bridge it reports", name, bridge)
	}
	if reason := ReservedBridge(bridge, ports); reason != "" {
		return fmt.Errorf("bridge %s on host %s %s; choose another bridge", bridge, name, reason)
	}
	if !connected {
		return fmt.Errorf("bridge %s on host %s has no network card in it; choose another bridge", bridge, name)
	}
	return nil
}

var errSharedNetworkNeedsHost = errors.New("a shared network needs a bridge on at least one host")

// ValidateHostBridges checks a shared network's host list: at least one host, one bridge each.
func ValidateHostBridges(bridges []HostBridge) error {
	if len(bridges) == 0 {
		return errSharedNetworkNeedsHost
	}
	return validateBridgeRows(bridges)
}

func validateBridgeRows(bridges []HostBridge) error {
	seen := map[string]bool{}
	for _, row := range bridges {
		if row.HostID == "" || !ValidBridgeName(row.Bridge) {
			return errors.New("each shared network host needs a host ID and a bridge name of up to 15 characters")
		}
		if seen[row.HostID] {
			return errors.New("a shared network uses one bridge on each host")
		}
		seen[row.HostID] = true
	}
	return nil
}

// LocalBridge returns the bridge that carries shared network n on host, empty when the network
// does not include that host.
func LocalBridge(n NetworkRegistration, host string) string {
	for _, row := range n.Bridges {
		if row.HostID == host {
			return row.Bridge
		}
	}
	return ""
}

// ValidateSharedNetwork checks a kind "shared" registration's shape on both Controller and Core.
func ValidateSharedNetwork(n NetworkRegistration) error {
	if n.Kind != "shared" || n.Uplink != "" || n.VLAN != 0 || n.MTU != 0 || n.Private != nil || len(n.HostUplinks) != 0 {
		return errors.New("a shared network carries only a name and its host bridges")
	}
	// Ejecting the last included host leaves an explicit empty list in inventory.
	if n.Bridges == nil || n.Generation <= 1 && len(n.Bridges) == 0 {
		return errSharedNetworkNeedsHost
	}
	if err := validateBridgeRows(n.Bridges); err != nil {
		return err
	}
	if n.Source != LocalBridge(n, n.HostID) {
		return errors.New("a shared network's source must be this host's own bridge")
	}
	return nil
}

// HostUplink maps one cluster host to the local NIC or bond that carries a cluster VLAN there.
type HostUplink struct {
	HostID string `json:"host_id"`
	Uplink string `json:"uplink"`
	// Method is "detected" when the master heard the host's probe frames on the VLAN through
	// Uplink, or "manual" when an operator chose it. Detection never replaces a manual row.
	Method string `json:"method,omitempty"`
}

// ValidateHostUplink checks a map row; an empty Uplink (and Method) clears the row.
func ValidateHostUplink(m HostUplink) error {
	if m.HostID == "" {
		return errors.New("an uplink map needs a host ID")
	}
	if m.Uplink == "" && m.Method == "" {
		return nil
	}
	if !uplinkName.MatchString(m.Uplink) || (m.Method != "detected" && m.Method != "manual") {
		return errors.New("uplink must be a network port name of up to 10 characters")
	}
	return nil
}

// LocalUplink returns the NIC that carries cluster VLAN n on host: the host's map row, else the
// registration's own uplink when host is the cluster master. Empty means the host has none yet.
func LocalUplink(n NetworkRegistration, host, master string) string {
	for _, m := range n.HostUplinks {
		if m.HostID == host {
			return m.Uplink
		}
	}
	if host == master {
		return n.Uplink
	}
	return ""
}

type Media struct {
	URL         string `json:"url,omitempty"`
	ID          string `json:"id"`
	ClusterID   string `json:"cluster_id"`
	HostID      string `json:"host_id"`
	StorageID   string `json:"storage_id"`
	Name        string `json:"name"`
	SizeBytes   int64  `json:"size_bytes"`
	SHA256      string `json:"sha256,omitempty"`
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	// File is the ISO's slash-separated path relative to its storage root
	// (e.g. "nex/iso/debian.iso", "ubuntu.iso", or "linux/debian.iso").
	File string `json:"file,omitempty"`
}

// MediaIDForFile returns the deterministic 64-hex identifier for an ISO file at
// relPath (slash-separated path relative to the storage root) on storageID.
func MediaIDForFile(storageID, relPath string) string {
	sum := sha256.Sum256([]byte("nex-iso\x00" + storageID + "\x00" + relPath))
	return hex.EncodeToString(sum[:])
}

// ValidISORelPath reports whether relPath is a clean, safe slash-separated path
// to an .iso file relative to a storage root. Hidden segments (leading '.') and
// Nex internal directories other than nex/iso are excluded.
func ValidISORelPath(relPath string) bool {
	if relPath == "" || len(relPath) > 512 || !utf8.ValidString(relPath) || strings.ContainsAny(relPath, "\\\x00\r\n") || strings.HasPrefix(relPath, "/") || strings.HasSuffix(relPath, "/") {
		return false
	}
	if path.Clean(relPath) != relPath || !strings.HasSuffix(strings.ToLower(relPath), ".iso") {
		return false
	}
	parts := strings.Split(relPath, "/")
	for _, seg := range parts {
		if seg == "" || len(seg) > 200 || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return false
		}
		for _, r := range seg {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
	}
	if strings.EqualFold(parts[0], NexShareDir) {
		return len(parts) >= 3 && strings.EqualFold(parts[1], "iso")
	}
	return true
}

// ISOFileName is the file an ISO named name is stored as under nex/iso: the name made valid on
// every storage kind (BackupNameSegment, falling back to id), ending .iso.
func ISOFileName(name, id string) string {
	file := BackupNameSegment(name, id)
	if !strings.HasSuffix(strings.ToLower(file), ".iso") {
		file += ".iso"
	}
	return file
}

// ValidISOFile reports whether file is a name ISOFileName, or its collision suffix, can produce.
func ValidISOFile(file string) bool {
	if len(file) > 128 || !strings.HasSuffix(strings.ToLower(file), ".iso") || strings.Trim(file, ". ") != file {
		return false
	}
	for _, r := range file {
		if r < 0x20 || r > 0x7e || strings.ContainsRune(`<>:"/\|?*`, r) {
			return false
		}
	}
	return validBackupNameResult(file)
}

// CPUFeature pins a native feature requirement or exclusion in a named CPU definition.
type CPUFeature struct {
	Name   string `json:"name" xml:"name,attr"`
	Policy string `json:"policy" xml:"policy,attr"`
}

// VMCPU carries the vCPU count, optional topology and fixed CPU definition. A zero topology
// means one socket, Count cores, one thread.
type VMCPU struct {
	Count    int          `json:"count"`
	Sockets  int          `json:"sockets"`
	Cores    int          `json:"cores"`
	Threads  int          `json:"threads"`
	Model    string       `json:"model"`
	Features []CPUFeature `json:"features,omitempty"`
	// VendorID fixes the CPU vendor the guest sees, whichever host runs it. Empty keeps the
	// host's own vendor.
	VendorID string `json:"vendor_id,omitempty"`
	// Limit holds the features the VM had before Core turned some off at a start from off, because
	// a host of the cluster lacks them; Core turns them back on, and never more, once every host
	// has them. Empty while Features are the VM's own.
	Limit []CPUFeature `json:"limit,omitempty"`
	// Keep leaves the features as they are when the cluster's hosts change.
	Keep bool `json:"keep,omitempty"`
	// Nil leaves nested virtualization up to the CPU model.
	Nested *bool `json:"nested,omitempty"`
}

// VMMemory is the ceiling in both modes: dedicated preallocates and locks it while running;
// stopped dedicated VMs retain their Core capacity commitment. Maximum only caps it.
type VMMemory struct {
	Mode    string `json:"mode"`
	SizeMiB int    `json:"size_mib"`
}

// DiskCacheModes are the cache modes a disk accepts. A disk with no value (one created before
// the field existed) keeps the host's behaviour until an operator picks a mode.
var DiskCacheModes = []string{"none", "directsync", "writethrough", "writeback", "unsafe"}

type VMDisk struct {
	StorageID string `json:"storage_id"`
	Name      string `json:"name"`
	SizeGiB   int    `json:"size_gib"`
	Bus       string `json:"bus"`
	Thin      bool   `json:"thin"`
	BootOrder int    `json:"boot_order"`
	Cache     string `json:"cache,omitempty"`
}

// KeepUnsentSettings preserves omitted nested virtualization and disk cache settings on edits.
// New VMs default nested virtualization to off, and new disks default to "none". The request's
// disk slice stays untouched.
func KeepUnsentSettings(cur *VMCreateSpec, next *VMCreateSpec) {
	stored := map[string]string{}
	if cur != nil {
		if next.CPU.Nested == nil && cur.CPU.Nested != nil {
			v := *cur.CPU.Nested
			next.CPU.Nested = &v
		}
		for _, d := range cur.Disks {
			stored[d.Name] = d.Cache
		}
	} else if next.CPU.Nested == nil {
		v := false
		next.CPU.Nested = &v
	}
	next.Disks = slices.Clone(next.Disks)
	for i, d := range next.Disks {
		if d.Cache != "" {
			continue
		}
		if mode, known := stored[d.Name]; known {
			next.Disks[i].Cache = mode
		} else {
			next.Disks[i].Cache = "none"
		}
	}
}

// VMNIC's MAC is empty for a MAC derived from the VM ID and interface index. MTU is 0 for the
// network's own MTU; a value is only accepted on virtio, the one model that can tell the guest.
type VMNIC struct {
	ID        string `json:"id,omitempty"`
	NetworkID string `json:"network_id"`
	Model     string `json:"model"`
	MAC       string `json:"mac"`
	MTU       int    `json:"mtu,omitempty"`
	// DisableRXChecksumOffload disables checksum and dependent segmentation offloads toward the guest.
	DisableRXChecksumOffload bool `json:"disable_rx_checksum_offload,omitempty"`
}

// NICModels are the adapter models Core can define. virtio is paravirtualised and needs a guest
// driver; the rest emulate real cards so a guest without virtio drivers still gets a network.
// rtl8139 is a 100 Mbit part and vmxnet3 exists for guests that already have vmxnet3 drivers.
var NICModels = []string{"virtio", "e1000", "e1000e", "rtl8139", "vmxnet3"}

// MTU bounds: below 1280 breaks IPv6, and 9216 is the largest jumbo frame common NICs accept.
const (
	MinNICMTU = 1280
	MaxNICMTU = 9216
)

// VMBoot's MediaBootOrder is the CD drive's place in the boot order. Every VM has the drive,
// so the order is kept while it is empty and an ISO can be ejected from a running guest.
type VMBoot struct {
	Firmware       string `json:"firmware"`
	Machine        string `json:"machine"`
	MediaBootOrder int    `json:"media_boot_order"`
	// SecureBoot is "on" or "off" for UEFI. "" keeps the host default, which is on: that is
	// what libvirt already selected for every UEFI VM defined before this field existed, so
	// an older definition re-sent unchanged keeps the firmware it was installed with.
	SecureBoot string `json:"secure_boot,omitempty"`
	// TPM is "2.0" for an emulated TPM 2.0 device, "none" or "" for no TPM. "" is no TPM so
	// that a definition written before this field existed keeps exactly the devices it had.
	TPM string `json:"tpm,omitempty"`
}

// MaxVMDisks is the most disks a VM has.
const MaxVMDisks = 8

// Secure Boot and TPM values accepted in VMBoot.
const (
	SecureBootDefault = ""
	SecureBootOn      = "on"
	SecureBootOff     = "off"
	TPMNone           = "none"
	TPM20             = "2.0"
)

// SecureBootOn reports whether this definition boots with Secure Boot: UEFI with the field
// unset or "on". BIOS never has it.
func (b VMBoot) SecureBootEnabled() bool {
	return b.Firmware == "uefi" && b.SecureBoot != SecureBootOff
}

// TPMEnabled reports whether this definition carries an emulated TPM device.
func (b VMBoot) TPMEnabled() bool { return b.TPM == TPM20 }

// VMDevice is one physical PCI function passed through to a VM. Address says where it sits now;
// VendorID and DeviceID are its identity, so Core refuses a different part that reused the
// address. Name is a display label only.
type VMDevice struct {
	Address  string `json:"address"` // 0000:01:00.0
	VendorID string `json:"vendor_id"`
	DeviceID string `json:"device_id"`
	Name     string `json:"name,omitempty"`
}

// MaxVMDevices bounds the passthrough list; a GPU with its audio function is two.
const MaxVMDevices = 8

// VMHostBoundRefusal is why Core refuses to move, relocate or copy a VM that holds devices.
const VMHostBoundRefusal = "this VM uses physical devices of its host; remove them (VM must be stopped) before moving it"

var (
	pciAddress = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)
	pciID      = regexp.MustCompile(`^[0-9a-f]{4}$`)
)

// sameDevices compares two passthrough lists by address and identity, ignoring order and labels.
func sameDevices(a, b []VMDevice) bool {
	key := func(list []VMDevice) []string {
		out := make([]string, 0, len(list))
		for _, d := range list {
			out = append(out, d.Address+" "+d.VendorID+":"+d.DeviceID)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(key(a), key(b))
}

// validateDevices checks the passthrough list's shape. Whether each device exists, is free and is
// safe to give away is the host's decision when it defines the VM.
func validateDevices(devices []VMDevice) error {
	if len(devices) > MaxVMDevices {
		return fmt.Errorf("a VM allows at most %d physical devices", MaxVMDevices)
	}
	seen := map[string]bool{}
	for _, d := range devices {
		if !pciAddress.MatchString(d.Address) || !pciID.MatchString(d.VendorID) || !pciID.MatchString(d.DeviceID) {
			return errors.New("a physical device needs a lower-case PCI address such as 0000:01:00.0 and four-digit vendor and device IDs")
		}
		if seen[d.Address] {
			return errors.New("a physical device is listed twice")
		}
		seen[d.Address] = true
		if len(d.Name) > 200 {
			return errors.New("a physical device name is too long")
		}
	}
	return nil
}

// VMCreateSpec is a VM's complete definition. It is the vm-create payload and, at a later
// Revision, the vm-update payload; the host journals every revision and reports the current one.
type VMCreateSpec struct {
	ID          string   `json:"id"`
	ClusterID   string   `json:"cluster_id"`
	HostID      string   `json:"host_id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	GuestOS     string   `json:"guest_os"`
	CPU         VMCPU    `json:"cpu"`
	Memory      VMMemory `json:"memory"`
	Disks       []VMDisk `json:"disks"`
	NICs        []VMNIC  `json:"nics"`
	Boot        VMBoot   `json:"boot"`
	MediaID     string   `json:"media_id"`
	// DriversMediaID is the ISO in the VM's second CD drive, for a driver disc an installer
	// needs alongside the install media (Windows and VirtIO storage, for example). Empty
	// leaves that drive empty; the drive itself always exists.
	DriversMediaID   string `json:"drivers_media_id,omitempty"`
	StartAfterCreate bool   `json:"start_after_create"`
	Autostart        bool   `json:"autostart"`
	// Tags are operator labels kept with the definition, so a new Controller adopts them with
	// the VM. They change nothing on the guest.
	Tags []string `json:"tags,omitempty"`
	// Devices are physical PCI functions of the VM's host passed through to the guest. A VM that
	// holds any is bound to its host: it cannot be moved. Only an own-cluster restore with the original ID can reclaim them.
	Devices    []VMDevice    `json:"devices,omitempty"`
	USBDevices []VMUSBDevice `json:"usb_devices,omitempty"`
	// Revision is 0 at creation and current + 1 for each edit; Core refuses any other value.
	Revision int `json:"revision"`
	// Folder is the VM's folder under nex/vms on file storage (StorageFolder). Core chooses it at
	// creation and keeps it: a create ignores a sent folder, and an edit may only repeat it.
	Folder string `json:"folder,omitempty"`
}

// VMDeleteRequest removes one managed VM definition from its assigned host. DeleteDisks
// unlinks the guest disk files after undefine; when false the files are retained on storage.
// The VM's snapshots are always deleted with it. SnapshotCount is how many the client showed;
// Core does not check it, and only the previous release still needs it.
type VMDeleteRequest struct {
	VMID          string `json:"vm_id"`
	ClusterID     string `json:"cluster_id"`
	HostID        string `json:"host_id"`
	DeleteDisks   bool   `json:"delete_disks"`
	SnapshotCount int    `json:"snapshot_count,omitempty"`
}

// VMTombstone tells Controllers a managed VM was intentionally deleted and should leave the
// mirror. It is reported from Core's journal, not invented by Controller.
type VMTombstone struct {
	ID        string `json:"id"`
	ClusterID string `json:"cluster_id"`
	HostID    string `json:"host_id"`
	Tombstone bool   `json:"tombstone"`
}

// VMChange names one difference between two revisions that a running guest cannot take;
// Core refuses the whole edit before any effect, and the form disables the field while running.
type VMChange string

func sameOptionalBool(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// NeedsStop lists what changing cur into next requires the VM to be shut off for, and refuses
// what no edit may change. Disks match by name and interfaces by MAC (derived ones resolved
// from the VM identity), so a reordered list is not a change. Additions and removals of disks
// (except a SATA disk, which QEMU cannot hot-plug) and interfaces, the install media, the
// description, the guest OS hint and autostart apply to a running guest.
// Individual USB assignments also apply live when changed without other guest settings.
func NeedsStop(cur, next VMCreateSpec) ([]VMChange, error) {
	var out []VMChange
	add := func(changed bool, what string) {
		if changed {
			out = append(out, VMChange(what))
		}
	}
	add(cur.Name != next.Name, "the name")
	add(cur.CPU.Count != next.CPU.Count || cur.CPU.Sockets != next.CPU.Sockets ||
		cur.CPU.Cores != next.CPU.Cores || cur.CPU.Threads != next.CPU.Threads ||
		cur.CPU.Model != next.CPU.Model || !slices.Equal(cur.CPU.Features, next.CPU.Features) ||
		cur.CPU.VendorID != next.CPU.VendorID || cur.CPU.Keep != next.CPU.Keep ||
		!sameOptionalBool(cur.CPU.Nested, next.CPU.Nested), "the CPU configuration")
	add(cur.Memory != next.Memory, "the memory")
	add(cur.Boot.Firmware != next.Boot.Firmware || cur.Boot.Machine != next.Boot.Machine, "the firmware or machine type")
	add(cur.Boot.SecureBootEnabled() != next.Boot.SecureBootEnabled(), "Secure Boot")
	// Adding a TPM is safe while stopped. Removing it can strand sealed secrets
	// such as a BitLocker key and leave the guest unbootable. Without <tpm>,
	// libvirt skips cleanup on deletion, orphaning the endorsement key and sealed
	// state in /var/lib/libvirt/swtpm/<uuid>. Delete and recreate the VM to omit the TPM.
	if cur.Boot.TPMEnabled() && !next.Boot.TPMEnabled() {
		return nil, errors.New("a VM's TPM cannot be removed after creation: anything the guest sealed to it, including a Windows BitLocker key, would be lost. Delete the VM and create it without a TPM instead")
	}
	add(cur.Boot.TPMEnabled() != next.Boot.TPMEnabled(), "the TPM")
	add((len(cur.Disks) == 0) != (len(next.Disks) == 0) && (cur.Boot.Firmware == "uefi" || next.Boot.Firmware == "uefi" || cur.Boot.TPMEnabled() || next.Boot.TPMEnabled()), "firmware and TPM storage")
	add(cur.Boot.MediaBootOrder != next.Boot.MediaBootOrder, "the boot order")
	add(!sameDevices(cur.Devices, next.Devices), "the physical devices")
	add(!SameUSBDevices(cur.USBDevices, next.USBDevices) && !USBOnlyUpdate(cur, next), "USB assignments together with other settings")
	before := map[string]VMDisk{}
	for _, d := range cur.Disks {
		before[d.Name] = d
	}
	for _, d := range next.Disks {
		old, known := before[d.Name]
		if !known {
			add(d.Bus == "sata", "a SATA disk cannot be added while the VM runs: use VirtIO or SCSI, or stop the VM")
			continue
		}
		if old.StorageID != d.StorageID || old.Thin != d.Thin {
			return nil, fmt.Errorf("disk %s: storage and provisioning cannot be changed after creation", d.Name)
		}
		if d.SizeGiB < old.SizeGiB {
			return nil, fmt.Errorf("disk %s: a disk can only be grown, never shrunk", d.Name)
		}
		add(old.Bus != d.Bus, "disk "+d.Name+"'s bus")
		add(old.Cache != d.Cache, "disk "+d.Name+"'s cache mode")
		add(old.BootOrder != d.BootOrder, "the boot order")
	}
	macs := map[string]VMNIC{}
	ids := map[string]VMNIC{}
	for i, n := range cur.NICs {
		macs[NICMAC(cur.ID, i, n)] = n
		if n.ID != "" {
			if _, duplicate := ids[n.ID]; duplicate {
				return nil, errors.New("this VM already lists the same network adapter twice")
			}
			ids[n.ID] = n
		}
	}
	seen := map[string]bool{}
	for i, n := range next.NICs {
		if n.ID != "" {
			if seen[n.ID] {
				return nil, errors.New("the same network adapter is listed twice")
			}
			seen[n.ID] = true
			if old, known := ids[n.ID]; known {
				if n.MAC == "" {
					return nil, errors.New("an existing network adapter must keep its MAC address")
				}
				if old.MAC != n.MAC || old.NetworkID != n.NetworkID || old.Model != n.Model || old.MTU != n.MTU || old.DisableRXChecksumOffload != n.DisableRXChecksumOffload {
					add(true, "network interface "+n.ID)
				}
			} else if n.DisableRXChecksumOffload {
				add(true, "network interface "+n.ID)
			}
			continue
		}
		mac := NICMAC(next.ID, i, n)
		old, known := macs[mac]
		if !known && n.DisableRXChecksumOffload || known && old.ID == "" && (old.NetworkID != n.NetworkID || old.Model != n.Model || old.MTU != n.MTU || old.DisableRXChecksumOffload != n.DisableRXChecksumOffload) {
			add(true, "network interface "+mac)
		}
	}
	return out, nil
}

// NICMAC is an interface's effective address: the manual one, or the one derived from the VM
// identity and interface index.
func NICMAC(vmID string, index int, n VMNIC) string {
	if n.MAC != "" {
		return n.MAC
	}
	return DerivedMAC(vmID, index)
}

// VMNICClaimsEqual compares ownership and ordered NIC claims, not adapter settings.
func VMNICClaimsEqual(previous, next VMCreateSpec) bool {
	if previous.ID != next.ID || previous.ClusterID != next.ClusterID || previous.HostID != next.HostID || len(previous.NICs) != len(next.NICs) {
		return false
	}
	for index, before := range previous.NICs {
		after := next.NICs[index]
		if before.ID != after.ID || before.NetworkID != after.NetworkID || NICMAC(previous.ID, index, before) != NICMAC(next.ID, index, after) {
			return false
		}
	}
	return true
}

var vmTag = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
var diskName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
var machineType = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
var cpuModel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func ValidCPUModel(model string) bool { return cpuModel.MatchString(model) }

// Topology resolves the sockets × cores × threads a domain uses, applying the documented
// default when the operator left the topology unset. ValidateVMSpec has already checked
// that a supplied topology multiplies to Count.
func (c VMCPU) Topology() (sockets, cores, threads int) {
	if c.Sockets == 0 && c.Cores == 0 && c.Threads == 0 {
		return 1, c.Count, 1
	}
	return c.Sockets, c.Cores, c.Threads
}

// DerivedMAC returns the stable MAC for a VM's interface index: the QEMU locally administered
// unicast prefix 52:54:00, two octets from the VM ID and the index. Indices differ by the last
// octet, so the at most 8 interfaces a VM may have never collide with each other.
func DerivedMAC(vmID string, index int) string {
	h := sha256.Sum256([]byte(vmID))
	return fmt.Sprintf("52:54:00:%02x:%02x:%02x", h[0], h[1], byte(index))
}

// ValidateCPUFeatures bounds the explicit native CPU definition, independently of guest OS.
func ValidateCPUFeatures(model string, features []CPUFeature) error {
	if len(features) > 512 {
		return errors.New("CPU feature limit exceeded")
	}
	if len(features) > 0 && (model == "host-model" || model == "host-passthrough" || model == "max" || !ValidCPUModel(model)) {
		return errors.New("CPU features can only be set on a named CPU model, not host-model, host-passthrough or max")
	}
	seen := map[string]bool{}
	for _, f := range features {
		if !ValidCPUModel(f.Name) || seen[f.Name] || (f.Policy != "require" && f.Policy != "disable") {
			return errors.New("each CPU feature must be a valid name, listed once, set to require or disable")
		}
		seen[f.Name] = true
	}
	return nil
}

// validCPULimit accepts no limit, or one naming the CPU's features in the same order.
func validCPULimit(c VMCPU) error {
	if len(c.Limit) == 0 {
		return nil
	}
	if err := ValidateCPUFeatures(c.Model, c.Limit); err != nil {
		return err
	}
	if len(c.Limit) != len(c.Features) {
		return errors.New("a CPU feature limit must name the CPU's features")
	}
	for i, f := range c.Limit {
		if c.Features[i].Name != f.Name {
			return errors.New("a CPU feature limit must name the CPU's features")
		}
	}
	return nil
}

// ValidateCPUVendor accepts no fixed vendor, or the Intel vendor on a named CPU model.
func ValidateCPUVendor(model, vendorID string) error {
	if vendorID == "" {
		return nil
	}
	if vendorID != GuestCPUVendorIntel || model == "host-model" || model == "host-passthrough" || model == "max" || !ValidCPUModel(model) {
		return errors.New("the CPU vendor can only be fixed to " + GuestCPUVendorIntel + ", on a named CPU model")
	}
	return nil
}

// ValidateVMSpec checks the bounds Controller and Core enforce identically on a VM
// specification. Identity, resource references, cluster-wide MAC uniqueness and host capacity
// belong to their owners and are not checked here.
func ValidateVMSpec(v VMCreateSpec) error {
	if v.CPU.Nested != nil && *v.CPU.Nested && v.CPU.Model != "host-passthrough" {
		return errors.New("Nested virtualization needs the Host passthrough CPU model.")
	}
	if err := ValidateCPUFeatures(v.CPU.Model, v.CPU.Features); err != nil {
		return err
	}
	if err := validCPULimit(v.CPU); err != nil {
		return err
	}
	if err := ValidateCPUVendor(v.CPU.Model, v.CPU.VendorID); err != nil {
		return err
	}
	if !utf8.ValidString(v.Name) || len(v.Name) > 200 || strings.TrimSpace(v.Name) == "" || strings.ContainsFunc(v.Name, func(r rune) bool {
		return r == '/' || unicode.IsControl(r) || r == '\ufffe' || r == '\uffff'
	}) {
		return errors.New("VM name must be 1 to 200 characters (fewer with accented or non-Latin letters), with no slashes or control characters")
	}
	if v.Folder != "" && !StorageFolderOf(v.Folder, v.ID) {
		return errors.New("VM storage folder is invalid")
	}
	if v.GuestOS != "" && v.GuestOS != "linux" && v.GuestOS != "windows" && v.GuestOS != "other" {
		return errors.New("guest OS must be Linux, Windows or Other")
	}
	if len(v.Description) > 4096 {
		return errors.New("description must be at most 4096 characters")
	}
	if len(v.Tags) > 16 {
		return errors.New("a VM allows at most 16 tags")
	}
	for i, t := range v.Tags {
		if !vmTag.MatchString(t) {
			return fmt.Errorf("tag %q must be 1 to 32 lowercase letters, digits or hyphens", t)
		}
		if slices.Contains(v.Tags[:i], t) {
			return fmt.Errorf("tag %q is repeated", t)
		}
	}
	if v.CPU.Count < 1 {
		return errors.New("a VM needs at least 1 vCPU")
	}
	if v.CPU.Sockets != 0 || v.CPU.Cores != 0 || v.CPU.Threads != 0 {
		if v.CPU.Sockets < 1 || v.CPU.Cores < 1 || v.CPU.Threads < 1 || v.CPU.Sockets*v.CPU.Cores*v.CPU.Threads != v.CPU.Count {
			return errors.New("sockets × cores × threads must equal the vCPU count")
		}
	}
	if v.CPU.Model != "host-passthrough" && v.CPU.Model != "host-model" && !ValidCPUModel(v.CPU.Model) {
		return errors.New("invalid CPU model")
	}
	if v.Memory.Mode != "dedicated" && v.Memory.Mode != "maximum" {
		return errors.New("memory mode must be Dedicated or Maximum")
	}
	if v.Memory.SizeMiB < 512 {
		return errors.New("memory must be at least 512 MiB")
	}
	if v.Boot.Firmware != "uefi" && v.Boot.Firmware != "bios" {
		return errors.New("firmware must be UEFI or BIOS")
	}
	if v.Boot.Machine != "" && !machineType.MatchString(v.Boot.Machine) {
		return errors.New("machine type must be a machine name such as q35")
	}
	switch v.Boot.SecureBoot {
	case SecureBootDefault, SecureBootOff:
	case SecureBootOn:
		if v.Boot.Firmware != "uefi" {
			return errors.New("Secure Boot needs UEFI firmware")
		}
	default:
		return errors.New("Secure Boot must be on or off")
	}
	switch v.Boot.TPM {
	case "", TPMNone, TPM20:
	default:
		return errors.New("TPM must be 2.0 or none")
	}
	if v.DriversMediaID != "" && v.DriversMediaID == v.MediaID {
		return errors.New("the driver disc must differ from the install media")
	}
	if err := validateDevices(v.Devices); err != nil {
		return err
	}
	if err := ValidateUSBDevices(v.USBDevices); err != nil {
		return err
	}
	// A passed-through device pins all guest RAM for DMA, which a memory balloon cannot coexist
	// with; dedicated memory is the mode without one.
	if len(v.Devices) > 0 && v.Memory.Mode != "dedicated" {
		return errors.New("a VM with passed-through devices needs dedicated memory, because its RAM stays locked for the device")
	}
	if len(v.Disks) > MaxVMDisks {
		return errors.New("a VM allows at most 8 disks")
	}
	if len(v.NICs) > 8 {
		return errors.New("a VM allows at most 8 network interfaces")
	}
	orders, names := map[int]bool{}, map[string]bool{}
	boot := func(o int) error {
		if o < 0 {
			return errors.New("boot order must not be negative")
		}
		if o > 0 {
			if orders[o] {
				return errors.New("boot order values must be unique across disks and the install media")
			}
			orders[o] = true
		}
		return nil
	}
	for _, d := range v.Disks {
		if d.StorageID == "" {
			return errors.New("choose a storage repository for each disk")
		}
		if !diskName.MatchString(d.Name) {
			return errors.New("each disk needs a name of letters, digits, dot, dash or underscore starting with a letter or digit")
		}
		if names[d.Name] {
			return errors.New("disk names must be unique within a VM")
		}
		names[d.Name] = true
		if d.SizeGiB < 1 || d.SizeGiB > 2048 {
			return errors.New("each disk must be 1 to 2048 GiB")
		}
		if d.Bus != "virtio" && d.Bus != "sata" && d.Bus != "scsi" {
			return errors.New("disk bus must be VirtIO, SATA or SCSI")
		}
		if d.Cache != "" && !slices.Contains(DiskCacheModes, d.Cache) {
			return errors.New("Disk cache must be No cache, Direct sync, Write through, Write back or Write back (unsafe).")
		}
		if err := boot(d.BootOrder); err != nil {
			return err
		}
	}
	if err := boot(v.Boot.MediaBootOrder); err != nil {
		return err
	}
	if len(orders) == 0 {
		return errors.New("at least one disk or the install media must have a boot order")
	}
	// Boot order values must be unique and positive, not contiguous: libvirt orders devices by
	// bootindex and tolerates gaps, and a host can hold one: a Core cleared the CD
	// drive's order on eject, so its records carry a gap. Rejecting that gap would
	// make a re-adopting Controller discard the VM over a boot order the host still holds.
	macs := map[string]bool{}
	for _, n := range v.NICs {
		if n.NetworkID == "" {
			return errors.New("each network interface needs a network")
		}
		if !slices.Contains(NICModels, n.Model) {
			return errors.New("network adapter model must be one of " + strings.Join(NICModels, ", "))
		}
		if n.DisableRXChecksumOffload && n.Model != "virtio" {
			return errors.New("receive checksum offload can only be disabled on a virtio adapter")
		}
		// Only virtio's host_mtu tells the guest about the change. With an emulated
		// adapter the host MTU would change while the guest kept 1500.
		if n.MTU != 0 {
			if n.Model != "virtio" {
				return errors.New("an MTU can only be set on a virtio adapter; other models take their MTU from inside the guest")
			}
			if n.MTU < MinNICMTU || n.MTU > MaxNICMTU {
				return fmt.Errorf("a network adapter MTU must be between %d and %d", MinNICMTU, MaxNICMTU)
			}
		}
		if n.MAC == "" {
			continue
		}
		hw, err := net.ParseMAC(n.MAC)
		if err != nil || len(hw) != 6 || hw.String() != n.MAC || hw[0]&1 != 0 || (hw[0]|hw[1]|hw[2]|hw[3]|hw[4]|hw[5]) == 0 {
			return errors.New("MAC address must be a lower-case unicast address such as 52:54:00:12:34:56")
		}
		if macs[n.MAC] {
			return errors.New("MAC addresses must be unique within a VM")
		}
		macs[n.MAC] = true
	}
	return nil
}

var uplinkName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,9}$`)

// GuestBridge derives the deterministic bridge name for a VLAN network: uplink name plus
// "v" and the tag. Names stay within IFNAMSIZ (15) because uplinks are limited to 10 characters.
func GuestBridge(uplink string, vlan int) string { return fmt.Sprintf("%sv%d", uplink, vlan) }

// ValidUplink reports whether name can be an uplink NIC: plain, at most 10 characters.
func ValidUplink(name string) bool { return uplinkName.MatchString(name) }

// ValidateVLAN checks a kind "vlan" registration's shape on both Controller and Core.
func ValidateVLAN(n NetworkRegistration) error {
	if n.Kind != "vlan" || !uplinkName.MatchString(n.Uplink) || n.VLAN < 0 || n.VLAN > 4094 || n.Source != GuestBridge(n.Uplink, n.VLAN) {
		return errors.New("a VLAN network needs an uplink port name of up to 10 characters and a VLAN ID from 0 to 4094")
	}
	if n.MTU != 0 && (n.MTU < MinNICMTU || n.MTU > MaxNICMTU) {
		return fmt.Errorf("a network MTU must be 0 (default) or between %d and %d", MinNICMTU, MaxNICMTU)
	}
	return nil
}

// IsClusterSharedNetwork identifies guest networks the cluster master owns and members must
// materialize. VLAN, private and shared registrations are cluster-wide; bridge and libvirt network registrations
// stay host-local (including each host's automatic untagged defaults).
func IsClusterSharedNetwork(n NetworkRegistration) bool {
	return n.Kind == "vlan" || n.Kind == "private" || n.Kind == "shared"
}

// NetworkGeneration returns the effective desired generation for member reconcile.
func NetworkGeneration(n NetworkRegistration) uint64 {
	if n.Generation == 0 {
		return 1
	}
	return n.Generation
}
