// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Applications: container applications that Core installs and runs on the cluster's container
// nodes. The whole setting is ClusterMembership.Apps on the cluster master (cluster/peer.json),
// carried in the authority replica like the HA setting, so a promoted master and a fresh
// Controller both recover it. What runs, and how healthy it is, the master observes again and
// reports; it is never stored.

// Command kinds. Each carries Command.Apps and is addressed to the cluster master.
const (
	AppsHostKind   = "apps-host"   // turn one host's switch on or off
	AppInstallKind = "app-install" // install an application
	AppUpdateKind  = "app-update"  // change its settings, apply a catalogue update, or both
	AppPowerKind   = "app-power"   // start, stop or restart it
	AppRemoveKind  = "app-remove"  // remove it, keeping or deleting its data
	AppMoveKind    = "app-move"    // move a single-copy application, with its folders on its host, to another host
	// AppRebalanceKind spreads a scaled application's copies evenly across its hosts again.
	AppRebalanceKind = "app-rebalance"
	// AppReinstallKind installs a removed application again onto the folders it kept (AppsReport.Kept).
	AppReinstallKind = "app-reinstall"
	AppClearKeptKind = "app-clear-kept"
	// AppsRegistryKind adds an image registry sign-in, or changes the one recorded for its address;
	// AppsRegistryRemoveKind removes it.
	AppsRegistryKind       = "apps-registry"
	AppsRegistryRemoveKind = "apps-registry-remove"
	// AppsSwarmNetworkCreateKind creates an encrypted Docker Swarm overlay network on the cluster
	// master; AppsSwarmNetworkRemoveKind removes an unused one.
	AppsSwarmNetworkCreateKind = "apps-swarm-network-create"
	AppsSwarmNetworkRemoveKind = "apps-swarm-network-remove"
)

// AppsCommandKinds lists every applications command kind.
var AppsCommandKinds = []string{AppsHostKind, AppInstallKind, AppUpdateKind, AppPowerKind, AppRemoveKind, AppClearKeptKind, AppMoveKind, AppRebalanceKind, AppReinstallKind, AppsRegistryKind, AppsRegistryRemoveKind, AppsSwarmNetworkCreateKind, AppsSwarmNetworkRemoveKind}

// Round-trip request actions (ClusterRequest.Action with ClusterRequest.Apps), answered by the
// master once and stored by no one.
const (
	AppsRequestCatalogue = "apps-catalogue" // the verified catalogue entries
	AppsRequestDescribe  = "apps-describe"  // the install or edit form, and a check of settings
	AppsRequestAsset     = "apps-asset"     // one catalogue screenshot
	AppsRequestLogs      = "apps-logs"      // the newest lines of an application's logs
	// AppsRequestBackupFolders lists an application's folders for the backup job editor.
	AppsRequestBackupFolders = "apps-backup-folders"
	// AppsRequestBackupPoint reads an application recovery point for a restore dialog.
	AppsRequestBackupPoint = "apps-backup-point"
)

// Field kinds of the install form.
const (
	AppFieldStorage  = "storage"
	AppFieldPort     = "port"
	AppFieldText     = "text"
	AppFieldPassword = "password"
	AppFieldBool     = "bool"
)

// Storage targets. Anything else is the ID of one of the cluster's NFS or SMB storage
// registrations.
const AppStorageHost = "host"

// Application sources.
const (
	AppSourceCatalogue = "catalogue"
	AppSourceCustom    = "custom"
	// AppSourceCatalogueExact is used only in the app-install command.
	AppSourceCatalogueExact = "catalogue-exact"
)

// Desired states and power actions.
const (
	AppRunning = "running"
	AppStopped = "stopped"

	AppPowerStart   = "start"
	AppPowerStop    = "stop"
	AppPowerRestart = "restart"
)

// Observed application states.
const (
	AppStateRunning  = "running"  // every copy runs, and the master found no problem
	AppStateStarting = "starting" // being deployed or its copies are starting
	AppStateDegraded = "degraded" // some copies run, or every copy of the deployed revision runs with an error
	AppStateStopped  = "stopped"  // stopped by the operator, or its only host is switched off
	AppStateFailed   = "failed"   // Core could not deploy it, or no copy runs
	AppStateUnknown  = "unknown"  // the master cannot reach the container nodes
	AppStateMoving   = "moving"   // moving to another host (Application.Move)
)

// Move phases (AppMove.Phase). The first six are the master's steps; a move ends with no AppMove
// left (moved), or with failed or done, kept to tell the operator until the application next changes.
const (
	AppMovePrecopy = "precopy" // its folders are copied to the new host while it still runs
	AppMoveStop    = "stop"    // its copies stop, and the hosts it may run on confirm they stopped
	AppMoveCopy    = "copy"    // its folders on "This host" are copied from the old host to the new one
	AppMoveStart   = "start"   // it is pinned to the new host and starts there
	AppMoveClean   = "clean"   // the copy on the old host is removed
	AppMoveUndo    = "undo"    // the move failed: it stops on the new host, which drops its copy, then starts where it ran
	// AppMoveFailed: it runs where it ran before, with that host's data untouched; Error says why.
	AppMoveFailed = "failed"
	// AppMoveDone: it moved, but the copy on the old host could not be removed; Error says why.
	AppMoveDone = "done"
)

// A host's applications engine states: its Docker and its place in the swarm.
const (
	AppNodeNone     = "none"     // Docker not running for applications: nothing installed yet, or never on
	AppNodeCreating = "creating" // Docker starting or joining the swarm
	AppNodeReady    = "ready"    // running and part of the swarm
	AppNodeStopped  = "stopped"  // stopped because the switch is off
	AppNodeFailed   = "failed"
	AppNodeUnknown  = "unknown" // the host is not answering the master, or the master has not looked yet
)

// Limits keep the record well inside the authority replica.
const (
	AppComposeLimit    = 32 << 10
	AppLogoLimit       = 32 << 10
	AppMaxApplications = 200
	AppMaxCopies       = 32
	AppAnswerLimit     = 4096
	AppLogLinesLimit   = 1000
	AppAssetLimit      = 2 << 20
	// AppMaxKept bounds ClusterApps.Kept; the oldest removed application is forgotten first.
	AppMaxKept = 32
	// AppMaxEvents bounds AppStatus.Events.
	AppMaxEvents = 20
	// AppTextLimit bounds a package's post-install notes and first sign-in text.
	AppTextLimit = 2048
)

// OfficialCatalogueID is the ID of the official catalogue source.
const OfficialCatalogueID = "official"

// OfficialCatalogueURL is where the official catalogue's bundle is published.
const OfficialCatalogueURL = "https://raw.githubusercontent.com/nexvirtualization/nex-catalogue/published/v1/"

// OfficialCatalogueIssuesURL opens a new problem report on the official catalogue's issue form.
const OfficialCatalogueIssuesURL = "https://github.com/nexvirtualization/nex-catalogue/issues/new?template=app-issue.yml"

var (
	appVariable  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	appPackageID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	appUUID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	appDigest    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ClusterApps is the cluster's whole applications setting.
type ClusterApps struct {
	// Generation increments on every accepted change.
	Generation uint64 `json:"generation"`
	// Hosts holds each host's switch. A host that is absent is on.
	Hosts        map[string]AppsHost `json:"hosts,omitempty"`
	Applications []Application       `json:"applications,omitempty"`
	// Removals are removed applications whose stack, and data when asked, Core is still clearing.
	Removals []AppRemoval `json:"removals,omitempty"`
	// Operations are the newest commands applied (at most AppRecentOperations), so a retried
	// command, however late, is answered without being applied again.
	Operations []string `json:"operations,omitempty"`
	// OperationApps maps each applications command in Operations to the application it acted on,
	// so a fresh Controller can still list an application's tasks. It is bounded with Operations;
	// an application restore names its application; an application backup has no entry.
	OperationApps map[string]string `json:"operation_apps,omitempty"`
	// Kept are removed applications whose data was kept, newest last (at most AppMaxKept), which
	// app-reinstall can install again onto the same folders.
	Kept []AppKept `json:"kept,omitempty"`
	// Registries are the image registry sign-ins every deploy and image check uses
	// Their passwords never leave the cluster's hosts.
	Registries []AppRegistry `json:"registries,omitempty"`
	// SwarmNetworks are operator-created encrypted Docker Swarm overlay networks managed by the
	// cluster master.
	SwarmNetworks []AppSwarmNetwork `json:"swarm_networks,omitempty"`
	// SwarmNetworkRemovals are deleted custom Docker Swarm overlay networks whose Docker objects
	// the master reconciler is still removing.
	SwarmNetworkRemovals []AppSwarmNetwork `json:"swarm_network_removals,omitempty"`
	// EmptySwarmSwept records that the cluster master completed its empty-cluster orphan Swarm
	// overlay sweep before stopping Docker on cluster hosts, so restarts or master transfers after
	// Swarm quorum drops can finish shutting down remaining hosts. Core/peer metadata, omitted from
	// Controller reports.
	EmptySwarmSwept bool `json:"empty_swarm_swept,omitempty"`
}

// AppMaxSwarmNetworks bounds ClusterApps.SwarmNetworks.
const AppMaxSwarmNetworks = 32

// AppMaxSwarmAttachments bounds an application's custom Docker Swarm network attachments.
const AppMaxSwarmAttachments = 8

// AppSwarmNetwork states as observed by the master reconciler.
const (
	AppSwarmNetworkReady    = "ready"
	AppSwarmNetworkPending  = "pending"
	AppSwarmNetworkRemoving = "removing"
	AppSwarmNetworkError    = "error"
)

// AppSwarmNetwork is an operator-created encrypted Docker Swarm overlay network owned by Core.
// Every network is always created with --driver overlay --scope swarm
// --opt encrypted, so its traffic is encrypted across the cluster management network.
type AppSwarmNetwork struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Internal   bool   `json:"internal,omitempty"`
	Attachable bool   `json:"attachable,omitempty"`
	// MTU sets com.docker.network.driver.mtu; 0 keeps Docker's default (1450).
	MTU int `json:"mtu,omitempty"`
	// Optional IPv4 IPAM settings; leave Subnet empty for Docker Swarm automatic allocation.
	Subnet  string `json:"subnet,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	IPRange string `json:"ip_range,omitempty"`
	// Optional Docker network labels (com.docker.* and nex.* are reserved).
	Labels    map[string]string `json:"labels,omitempty"`
	CreatedAt time.Time         `json:"created_at,omitzero"`
}

// AppSwarmNetworkStatus is one custom Docker Swarm network as recorded and observed on the master.
type AppSwarmNetworkStatus struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Internal   bool              `json:"internal,omitempty"`
	Attachable bool              `json:"attachable,omitempty"`
	MTU        int               `json:"mtu,omitempty"`
	Subnet     string            `json:"subnet,omitempty"`
	Gateway    string            `json:"gateway,omitempty"`
	IPRange    string            `json:"ip_range,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	CreatedAt  time.Time         `json:"created_at,omitzero"`
	State      string            `json:"state"`
	Error      string            `json:"error,omitempty"`
}

// AppSwarmAttachment joins one service of an application to a custom Docker Swarm overlay network.
type AppSwarmAttachment struct {
	NetworkID string `json:"network_id"`
	// Service names the Compose service to attach; empty attaches the package's primary service.
	Service string `json:"service,omitempty"`
	// Aliases are extra DNS names for this service on the network (in addition to the application's
	// DNS name on its primary service).
	Aliases []string `json:"aliases,omitempty"`
}

var (
	appSwarmNetworkName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	appSwarmLabelKey    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	nonUnicastIPv4      = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
)

// ValidAppSwarmNetworkName reports whether name is a valid, non-reserved Docker Swarm network name.
func ValidAppSwarmNetworkName(name string) bool {
	if !appSwarmNetworkName.MatchString(name) {
		return false
	}
	switch name {
	case "default", "host", "lan", "bridge", "none", "ingress", "docker_gwbridge", "nex-apps":
		return false
	}
	return !strings.HasPrefix(name, "nex-") && !strings.HasPrefix(name, "nex_") && !strings.HasPrefix(name, "docker_")
}

// Valid checks a custom Docker Swarm overlay network definition.
func (n AppSwarmNetwork) Valid(requireID bool) error {
	if requireID && !appUUID.MatchString(n.ID) {
		return errors.New("a Docker Swarm network needs a valid UUID")
	}
	if n.ID != "" && !appUUID.MatchString(n.ID) {
		return errors.New("invalid Docker Swarm network ID")
	}
	if !ValidAppSwarmNetworkName(n.Name) {
		return errors.New("the network name must be 1 to 63 lowercase letters, digits, hyphens or underscores, and must not use a reserved Docker or Nex name")
	}
	if n.MTU != 0 && (n.MTU < 576 || n.MTU > 9216) {
		return errors.New("MTU must be 576 to 9216")
	}
	if n.Subnet == "" {
		if n.Gateway != "" || n.IPRange != "" {
			return errors.New("an IPv4 gateway or IP range requires an IPv4 subnet")
		}
	} else {
		sub, err := netip.ParsePrefix(n.Subnet)
		if err != nil || !sub.Addr().Is4() || sub != sub.Masked() || sub.Bits() < 8 || sub.Bits() > 30 {
			return errors.New("the IPv4 subnet must be a network CIDR from /8 to /30, such as 10.50.0.0/24")
		}
		for _, blocked := range nonUnicastIPv4 {
			if sub.Overlaps(blocked) {
				return fmt.Errorf("the IPv4 subnet %s overlaps reserved range %s", sub, blocked)
			}
		}
		if n.Gateway != "" {
			gw, err := netip.ParseAddr(n.Gateway)
			if err != nil || !gw.Is4() || gw.Zone() != "" || !sub.Contains(gw) || !AppHostAddress(netip.PrefixFrom(gw, sub.Bits())) {
				return fmt.Errorf("the IPv4 gateway must be a host address inside %s", sub)
			}
		}
		if n.IPRange != "" {
			r, err := netip.ParsePrefix(n.IPRange)
			if err != nil || !r.Addr().Is4() || r != r.Masked() || r.Bits() < sub.Bits() || r.Bits() > 30 || !sub.Contains(r.Addr()) {
				return fmt.Errorf("the IPv4 IP range must be a smaller block inside %s", sub)
			}
		}
	}
	if len(n.Labels) > 16 {
		return errors.New("at most 16 network labels")
	}
	for k, v := range n.Labels {
		lower := strings.ToLower(k)
		if !appSwarmLabelKey.MatchString(k) || strings.HasPrefix(lower, "com.docker.") || strings.HasPrefix(lower, "nex.") {
			return fmt.Errorf("invalid or reserved label key %q", k)
		}
		if !validAppRegistryText(v, 256) {
			return fmt.Errorf("label %s value must be at most 256 printable characters", k)
		}
	}
	return nil
}

func (a AppSwarmAttachment) valid() error {
	if !appUUID.MatchString(a.NetworkID) {
		return errors.New("each Docker Swarm network attachment needs a valid network ID")
	}
	if a.Service != "" && !validAppService(a.Service) {
		return errors.New("each Docker Swarm network attachment needs a valid service")
	}
	if len(a.Aliases) > 4 {
		return errors.New("at most 4 DNS aliases per Docker Swarm network attachment")
	}
	seen := map[string]bool{}
	for _, alias := range a.Aliases {
		if !appPackageID.MatchString(alias) {
			return fmt.Errorf("DNS alias %q must be 1 to 63 lowercase letters, digits or hyphens", alias)
		}
		if seen[alias] {
			return fmt.Errorf("DNS alias %q is repeated", alias)
		}
		seen[alias] = true
	}
	return nil
}

// AppRegistry is the sign-in for one image registry. Its password, like a password answer, stays on
// the master: the report lists only the address and user name, and an edit that leaves the password
// blank keeps the one recorded.
type AppRegistry struct {
	// Server is the registry's host name or IP address, with an optional port, as AppRegistryServer
	// writes it; docker.io is Docker Hub.
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
}

// AppMaxRegistries bounds ClusterApps.Registries.
const AppMaxRegistries = 16

// AppRegistryServer is the form a registry address is recorded and matched in: lower case, with
// Docker Hub's other name, index.docker.io, as docker.io, as Docker reads image references.
func AppRegistryServer(server string) string {
	server = strings.ToLower(server)
	if server == "index.docker.io" {
		return "docker.io"
	}
	return server
}

var appRegistryHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// validAppRegistryServer accepts a host name or IP address with an optional port, an IPv6
// address in brackets.
func validAppRegistryServer(server string) bool {
	host := server
	if h, port, err := net.SplitHostPort(server); err == nil {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
		host = h
	} else if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		host = server[1 : len(server)-1]
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Zone() == "" && a.Is4() != strings.HasPrefix(server, "[")
	}
	return len(host) <= 253 && !strings.HasPrefix(server, "[") && appRegistryHost.MatchString(host)
}

// validAppRegistryText accepts a user name or password of printable characters.
func validAppRegistryText(s string, limit int) bool {
	return len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

func (r AppRegistry) valid() error {
	if r.Server != AppRegistryServer(r.Server) || !validAppRegistryServer(r.Server) {
		return errors.New("the registry address must be a host name or IP address with an optional port, such as registry.example.com:5000")
	}
	// Docker splits its user:password sign-in at the first colon.
	if r.Username == "" || !validAppRegistryText(r.Username, 256) || strings.Contains(r.Username, ":") {
		return errors.New("the user name must be 1 to 256 printable characters, without a colon")
	}
	if !validAppRegistryText(r.Password, AppAnswerLimit) {
		return fmt.Errorf("the password or token must be at most %d printable characters", AppAnswerLimit)
	}
	return nil
}

// AppRecentOperations bounds ClusterApps.Operations.
const AppRecentOperations = 64

// AppKept is a removed application whose folders Core left in place: its record as it was when
// removed, so it can be installed again with the same ID, settings and folders.
type AppKept struct {
	Application Application `json:"application"`
	RemovedAt   time.Time   `json:"removed_at"`
}

// AppRemoval is a removed application Core finishes clearing even across a master restart.
type AppRemoval struct {
	Application Application `json:"application"`
	DeleteData  bool        `json:"delete_data,omitempty"`
}

type AppsHost struct {
	Enabled bool `json:"enabled"`
}

// CatalogueSource is the fixed official catalogue Core fetches.
type CatalogueSource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Official bool   `json:"official,omitempty"`
}

// Application is one installed application.
type Application struct {
	ID     string    `json:"id"`
	Source AppSource `json:"source"`
	// Compose is the package's or the operator's Compose file as installed.
	Compose  string      `json:"compose"`
	Settings AppSettings `json:"settings"`
	// Logo is a custom application's own logo; catalogue applications use the catalogue's.
	Logo     []byte `json:"logo,omitempty"`
	LogoType string `json:"logo_type,omitempty"` // image/svg+xml or image/png
	Desired  string `json:"desired"`
	// Revision increments on every change; Core deploys until DeployedRevision matches.
	Revision         uint64 `json:"revision"`
	DeployedRevision uint64 `json:"deployed_revision,omitempty"`
	// PreviousDNSName stays reserved until fresh host stop proof and replacement deployment
	// (or removal) prove the old alias is unused. It is Core/peer metadata, omitted from Controller reports.
	PreviousDNSName string `json:"previous_dns_name,omitempty"`
	// PreviousSwarmNetworks keeps custom Swarm network attachments/aliases reserved across an edit
	// until fresh host stop proof and replacement deployment prove old endpoints are gone.
	// Core/peer metadata, omitted from Controller reports.
	PreviousSwarmNetworks []AppSwarmAttachment `json:"previous_swarm_networks,omitempty"`
	// StopPending records that Core tore down this application's stack (for an isolation cutover or
	// legacy stack-overlay replacement) and must confirm every cluster host stopped before
	// redeploying, even across restarts, master transfers, or custom network deletion. Core/peer
	// metadata, omitted from Controller reports.
	StopPending bool `json:"stop_pending,omitempty"`
	// RestartRevision is the revision a restart was asked at; Core replaces every copy once it
	// deploys that revision.
	RestartRevision uint64 `json:"restart_revision,omitempty"`
	// Digests are the image digests Swarm resolved at the last deploy, by image reference.
	Digests map[string]string `json:"digests,omitempty"`
	// Move is its move to another host, in progress or just ended.
	Move *AppMove `json:"move,omitempty"`
	// BackupHold keeps it stopped for a backup or restore run without changing Desired. The run
	// is the authority: Core clears a hold whose run has settled or is gone.
	BackupHold *AppBackupHold `json:"backup_hold,omitempty"`
	// Leases are the addresses DHCP servers gave its automatic network attachments, written by
	// Core alone. An automatic attachment without one is left out of the deploy.
	Leases []AppLease `json:"leases,omitempty"`
	// Folder is its folder under nex/apps on shares (StorageFolder), chosen by Core at install and
	// kept: a rename never moves it.
	Folder string `json:"folder,omitempty"`
	// LastHostIDs are the hosts its copies were last seen running on, so a stopped application
	// stays listed under them.
	LastHostIDs []string  `json:"last_host_ids,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// AppMove is an application's move to another host, which the cluster master carries out phase by
// phase and resumes from this record after a restart or a change of master.
type AppMove struct {
	// From is the host it ran on, when it ran on one; its data there is kept until the move succeeds.
	From string `json:"from,omitempty"`
	To   string `json:"to"`
	// HostIDs are the hosts it was allowed on before the move, restored when the move fails.
	HostIDs []string `json:"host_ids,omitempty"`
	Phase   string   `json:"phase"`
	// Since is when the phase began; a phase that waits too long fails the move.
	Since time.Time `json:"since"`
	Error string    `json:"error,omitempty"`
	// Seeded says the pre-copy finished, so the copy phase sends only what changed since.
	Seeded bool `json:"seeded,omitempty"`
}

// AppMoveProgress is how far a running move's copy has got. Pass is AppMovePrecopy, or "catchup"
// for the copy phase; TotalBytes is left out while unknown.
type AppMoveProgress struct {
	Pass       string `json:"pass"`
	DoneBytes  int64  `json:"done_bytes"`
	TotalBytes int64  `json:"total_bytes,omitempty"`
}

// AppBackupHold is the backup or restore run that holds an application stopped, and since when.
type AppBackupHold struct {
	OperationID string    `json:"operation_id"`
	Since       time.Time `json:"since"`
}

// Moving reports a move still in progress.
func (a Application) Moving() bool {
	return a.Move != nil && a.Move.Phase != AppMoveFailed && a.Move.Phase != AppMoveDone
}

// ValidAppID reports whether id has the form of an application ID, which StackName needs.
func ValidAppID(id string) bool { return appUUID.MatchString(id) }

// StackName is the Swarm stack an application runs as.
func (a Application) StackName() string {
	return "nex-" + strings.ReplaceAll(a.ID, "-", "")[:12]
}

// AppDNSName is the application name other applications use on Nex's shared overlay. Docker
// aliases are ASCII DNS labels, so punctuation and whitespace collapse to one hyphen. The
// display name remains unchanged.
func AppDNSName(name string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range name {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			if hyphen {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			hyphen = false
		} else if b.Len() > 0 {
			hyphen = true
		}
	}
	out := b.String()
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	if out == "" {
		out = "app"
	}
	return out
}

type AppSource struct {
	Kind        string `json:"kind"`
	CatalogueID string `json:"catalogue_id,omitempty"`
	AppID       string `json:"app_id,omitempty"`
	// Digest is the package's content digest in the catalogue index when installed or updated.
	Digest  string `json:"digest,omitempty"`
	Version string `json:"version,omitempty"`
}

// AppSettings are the operator's choices: what the install wizard and the edit dialog set.
type AppSettings struct {
	Name    string            `json:"name"`
	Answers map[string]string `json:"answers,omitempty"`
	Storage []AppStorage      `json:"storage,omitempty"`
	// HostIDs are the hosts it may run on; empty means any host with the switch on.
	HostIDs []string `json:"host_ids,omitempty"`
	// Copies is how many copies each scaled service runs (AppForm.ScaleServices); 1 unless the
	// package is scalable. Without Redundancy every service runs this many, as before.
	Copies int      `json:"copies"`
	Group  string   `json:"group,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	// Advanced holds what the package did not ask for.
	Advanced AppAdvanced `json:"advanced,omitempty"`
	// Overrides is the operator's edit of the rendered Compose file under Review, re-applied
	// over each new render. Empty means none.
	Overrides string `json:"overrides,omitempty"`
	// Networks give one service its own address on cluster networks.
	Networks []AppNetwork `json:"networks,omitempty"`
	// SwarmNetworks attach services to custom encrypted Docker Swarm overlay networks.
	// When PrimaryNetwork names one of them, it replaces nex-apps
	// as the application's primary Swarm network.
	SwarmNetworks []AppSwarmAttachment `json:"swarm_networks,omitempty"`
	// PrimaryNetwork supplies the default gateway or primary Swarm network: "host" for Docker's
	// default shared overlay (nex-apps) and host egress, an attached cluster network ID, or an
	// attached custom Docker Swarm network ID; empty keeps the legacy first-gateway routing.
	PrimaryNetwork string `json:"primary_network,omitempty"`
	// PublishPorts controls whether service ports are published on cluster host addresses.
	// Absent keeps the saved choice on edits; on new installs, defaults to true on Swarm networks
	// and false on dedicated cluster networks or isolated internal Swarm networks.
	PublishPorts *bool `json:"publish_ports,omitempty"`
	// Hardware passes host devices through to services, as a VM's devices are.
	Hardware []AppHardware `json:"hardware,omitempty"`
	// Redundancy is how its copies spread, update, restart, check their health and share a host.
	// Nil renders the defaults.
	Redundancy *AppRedundancy `json:"redundancy,omitempty"`
	// IgnoredUpdate is the catalogue package version the operator chose to skip, as
	// AppStatus.UpdateDigest offered it. Core does not offer that version again, and offers the next
	// one. IgnoredImages is the same for newer images under the same tags: the key UpdateDigest held
	// with UpdateImages. Ignoring a package does not hide newer images.
	// Changing only these fields does not redeploy the application.
	IgnoredUpdate string `json:"ignored_update,omitempty"`
	IgnoredImages string `json:"ignored_images,omitempty"`
}

// Update orders, failure actions and restart conditions of AppRedundancy. Empty means Core's default.
const (
	AppUpdateStartFirst = "start-first" // a new copy starts before the old one stops
	AppUpdateStopFirst  = "stop-first"  // the old copy stops first

	AppUpdateRollback = "rollback" // the default
	AppUpdatePause    = "pause"
	AppUpdateContinue = "continue"

	AppRestartOnFailure = "on-failure"
	AppRestartAny       = "any" // the default, as before redundancy settings
	AppRestartNone      = "none"
)

// AppRedundancy is the operator's choice of how an application's copies run. Every field is
// optional, and zero means Core's default. The services it scales are the package's
// (AppForm.ScaleServices), each running AppSettings.Copies copies; every other service runs one.
type AppRedundancy struct {
	// MaxPerHost caps the copies of each scaled service on one host. 0 is Core's default: 1 while
	// the application's hosts can hold every copy that way, otherwise no cap.
	MaxPerHost int              `json:"max_per_host,omitempty"`
	Update     AppUpdatePolicy  `json:"update,omitzero"`
	Restart    AppRestartPolicy `json:"restart,omitzero"`
	// Health adds or overrides a service's health check; a service not listed keeps the package's.
	Health []AppHealthCheck `json:"health,omitempty"`
	// Resources limit and reserve CPU and memory for each copy of a service, inside the hosts'
	// applications memory cap.
	Resources []AppResources `json:"resources,omitempty"`
}

// AppUpdatePolicy is how a scaled service's copies are replaced on an update or rebalance.
type AppUpdatePolicy struct {
	// Order is AppUpdateStartFirst or AppUpdateStopFirst. Empty lets Core choose: start-first for
	// scaled services whose copies share no folder on "This host", stop-first otherwise.
	// Core refuses start-first where two copies would write the same folder on one host.
	Order string `json:"order,omitempty"`
	// Parallelism is how many copies are replaced at once; 0 is 1.
	Parallelism int `json:"parallelism,omitempty"`
	// DelaySeconds is the wait between copies; MonitorSeconds how long each new copy is watched
	// for failure before the next. 0 is Core's default.
	DelaySeconds   int `json:"delay_seconds,omitempty"`
	MonitorSeconds int `json:"monitor_seconds,omitempty"`
	// FailureAction is AppUpdateRollback, AppUpdatePause or AppUpdateContinue.
	FailureAction string `json:"failure_action,omitempty"`
}

// AppRestartPolicy is when Swarm replaces a copy that stopped.
type AppRestartPolicy struct {
	// Condition is AppRestartOnFailure, AppRestartAny or AppRestartNone.
	Condition    string `json:"condition,omitempty"`
	DelaySeconds int    `json:"delay_seconds,omitempty"`
	// MaxAttempts is how many restarts WindowSeconds allows; 0 is no limit.
	MaxAttempts   int `json:"max_attempts,omitempty"`
	WindowSeconds int `json:"window_seconds,omitempty"`
}

// AppHealthCheck is the operator's health check for one service: a command run in the container
// (exit status 0 is healthy), or an HTTP path fetched from Port inside it. With neither it keeps the
// package's check and changes only the timings given; Disable turns the service's check off.
type AppHealthCheck struct {
	Service  string `json:"service"`
	Command  string `json:"command,omitempty"`
	HTTPPath string `json:"http_path,omitempty"`
	Port     int    `json:"port,omitempty"`
	Disable  bool   `json:"disable,omitempty"`
	// Timings; 0 keeps the package's or Docker's default.
	IntervalSeconds    int `json:"interval_seconds,omitempty"`
	TimeoutSeconds     int `json:"timeout_seconds,omitempty"`
	Retries            int `json:"retries,omitempty"`
	StartPeriodSeconds int `json:"start_period_seconds,omitempty"`
}

// AppResources limits and reserves CPU (thousandths of a CPU) and memory (MiB) for each copy of
// one service. 0 sets nothing.
type AppResources struct {
	Service          string `json:"service"`
	CPUMillis        int    `json:"cpu_millis,omitempty"`
	MemoryMiB        int    `json:"memory_mib,omitempty"`
	ReserveCPUMillis int    `json:"reserve_cpu_millis,omitempty"`
	ReserveMemoryMiB int    `json:"reserve_memory_mib,omitempty"`
	// SharedMemoryMiB sizes /dev/shm, OpenFiles limits open files, StopSeconds is how long a
	// stopping copy has before it is killed, and Init runs an init process first in each copy
	// 0 and false keep the package's value.
	SharedMemoryMiB int  `json:"shared_memory_mib,omitempty"`
	OpenFiles       int  `json:"open_files,omitempty"`
	StopSeconds     int  `json:"stop_seconds,omitempty"`
	Init            bool `json:"init,omitempty"`
}

func (r AppRedundancy) valid() error {
	if r.MaxPerHost < 0 || r.MaxPerHost > AppMaxCopies {
		return fmt.Errorf("copies per host must be 0 to %d", AppMaxCopies)
	}
	u := r.Update
	if u.Order != "" && u.Order != AppUpdateStartFirst && u.Order != AppUpdateStopFirst {
		return errors.New("the update order must be start-first or stop-first")
	}
	if u.Parallelism < 0 || u.Parallelism > AppMaxCopies {
		return fmt.Errorf("copies updated at once must be 0 to %d", AppMaxCopies)
	}
	if !seconds(u.DelaySeconds, 3600) || !seconds(u.MonitorSeconds, 3600) {
		return errors.New("the update delay and watch time must be 0 to 3600 seconds")
	}
	if u.FailureAction != "" && u.FailureAction != AppUpdateRollback && u.FailureAction != AppUpdatePause && u.FailureAction != AppUpdateContinue {
		return errors.New("a failed update must roll back, pause or continue")
	}
	rs := r.Restart
	if rs.Condition != "" && rs.Condition != AppRestartOnFailure && rs.Condition != AppRestartAny && rs.Condition != AppRestartNone {
		return errors.New("restart must be on-failure, any or none")
	}
	if !seconds(rs.DelaySeconds, 3600) || rs.MaxAttempts < 0 || rs.MaxAttempts > 100 || !seconds(rs.WindowSeconds, 86400) {
		return errors.New("restart delay must be 0 to 3600 seconds, attempts 0 to 100 and the window 0 to 86400 seconds")
	}
	if len(r.Health) > 16 || len(r.Resources) > 16 {
		return errors.New("at most 16 health checks and 16 resource settings")
	}
	checked := map[string]bool{}
	for _, h := range r.Health {
		if !validAppService(h.Service) || checked[h.Service] {
			return errors.New("each health check names a different service")
		}
		checked[h.Service] = true
		if err := h.valid(); err != nil {
			return err
		}
	}
	limited := map[string]bool{}
	for _, res := range r.Resources {
		if !validAppService(res.Service) || limited[res.Service] {
			return errors.New("each resource setting names a different service")
		}
		limited[res.Service] = true
		for _, cpu := range []int{res.CPUMillis, res.ReserveCPUMillis} {
			if cpu != 0 && (cpu < 10 || cpu > 256000) {
				return errors.New("CPU must be 0.01 to 256 CPUs")
			}
		}
		for _, mem := range []int{res.MemoryMiB, res.ReserveMemoryMiB} {
			if mem != 0 && (mem < 6 || mem > 4<<20) {
				return errors.New("memory must be 6 MiB to 4 TiB")
			}
		}
		if res.CPUMillis != 0 && res.ReserveCPUMillis > res.CPUMillis || res.MemoryMiB != 0 && res.ReserveMemoryMiB > res.MemoryMiB {
			return errors.New("a reservation cannot be more than its limit")
		}
		if res.SharedMemoryMiB < 0 || res.SharedMemoryMiB > 16384 || res.MemoryMiB != 0 && res.SharedMemoryMiB > res.MemoryMiB {
			return errors.New("shared memory must be 1 to 16384 MiB and no more than the memory limit")
		}
		if res.OpenFiles != 0 && (res.OpenFiles < 1024 || res.OpenFiles > 1048576) {
			return errors.New("the open files limit must be 1024 to 1048576")
		}
		if !seconds(res.StopSeconds, 3600) {
			return errors.New("the wait before stopping must be 0 to 3600 seconds")
		}
	}
	return nil
}

func (h AppHealthCheck) valid() error {
	if h.Command != "" && h.HTTPPath != "" {
		return errors.New("a health check runs a command or fetches a path, not both")
	}
	if h.Disable && (h.Command != "" || h.HTTPPath != "" || h.IntervalSeconds != 0 || h.TimeoutSeconds != 0 || h.Retries != 0 || h.StartPeriodSeconds != 0) {
		return errors.New("a health check that is turned off takes nothing else")
	}
	if len(h.Command) > 256 || strings.IndexFunc(h.Command, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
		return errors.New("a health check command is up to 256 printable ASCII characters")
	}
	if h.HTTPPath != "" && (!strings.HasPrefix(h.HTTPPath, "/") || len(h.HTTPPath) > 256 || strings.IndexFunc(h.HTTPPath, func(r rune) bool { return r <= 0x20 || r > 0x7e }) >= 0) {
		return errors.New("a health check path starts with / and is up to 256 characters without spaces")
	}
	if (h.HTTPPath != "") != (h.Port != 0) || h.Port < 0 || h.Port > 65535 {
		return errors.New("a health check path needs the container port it is served on, from 1 to 65535")
	}
	if !seconds(h.IntervalSeconds, 3600) || !seconds(h.TimeoutSeconds, 600) || h.Retries < 0 || h.Retries > 20 || !seconds(h.StartPeriodSeconds, 3600) {
		return errors.New("health check interval and start period must be 0 to 3600 seconds, timeout 0 to 600 and retries 0 to 20")
	}
	return nil
}

func seconds(n, max int) bool { return n >= 0 && n <= max }

// validAppService accepts a Compose service name.
func validAppService(s string) bool { return appPackageID.MatchString(s) || appVariable.MatchString(s) }

// HasNetworkPolicy reports whether the settings choose a primary network or port publication.
func (s AppSettings) HasNetworkPolicy() bool {
	return s.PrimaryNetwork != "" || s.PublishPorts != nil
}

// AppMainLAN is the network ID of each host's management network, its management bridge. Core
// no longer attaches new applications to it; one already attached keeps the attachment.
const AppMainLAN = "lan"

// Attachment address modes.
const (
	AppNetworkStatic = "static"
	AppNetworkDHCP   = "dhcp"
)

// AppMaxNetworks bounds an application's network attachments.
const AppMaxNetworks = 4

// AppNetwork gives one service its own address on a cluster network, as a VM NIC has.
type AppNetwork struct {
	// NetworkID is a cluster VLAN, private or shared network registration, or AppMainLAN.
	NetworkID string `json:"network_id"`
	Service   string `json:"service"`
	Mode      string `json:"mode"`
	// Address is the fixed IPv4 address with its prefix length (static only).
	Address string `json:"address,omitempty"`
	// Gateway is the fixed default gateway (static only, absent with NoGateway).
	Gateway string `json:"gateway,omitempty"`
	// NoGateway keeps the default route on the application's own container networking.
	NoGateway bool `json:"no_gateway,omitempty"`
}

// AppLease is the address a DHCP server gave one automatic attachment.
type AppLease struct {
	NetworkID string `json:"network_id"`
	Address   string `json:"address"` // IPv4 address with its prefix length
	Gateway   string `json:"gateway,omitempty"`
}

// AppLANLink is the short name of an attachment's host links: nxa<link> carries the
// application's address, nxb<link> joins the network's bridge.
func AppLANLink(appID, networkID string) string {
	sum := sha256.Sum256([]byte("nex-app-link\x00" + appID + "\x00" + networkID))
	return hex.EncodeToString(sum[:5])
}

// AppLANMAC is an attachment's hardware address: locally administered and unicast, clear of
// the VM (52:54:00) and Docker (02:42) ranges, and the same on every host it runs on.
func AppLANMAC(appID, networkID string) string {
	sum := sha256.Sum256([]byte("nex-app-mac\x00" + appID + "\x00" + networkID))
	return fmt.Sprintf("06:%02x:%02x:%02x:%02x:%02x", sum[0], sum[1], sum[2], sum[3], sum[4])
}

// ParseAppAddress reads an attachment address: IPv4 with a prefix of /8 to /30 that is neither
// the network's own nor its broadcast address.
func ParseAppAddress(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() || p.Bits() < 8 || p.Bits() > 30 {
		return netip.Prefix{}, errors.New("an address must be IPv4 with its prefix length from /8 to /30, such as 192.0.2.10/24")
	}
	if !AppHostAddress(p) {
		return netip.Prefix{}, fmt.Errorf("%s is the network's own or broadcast address", p.Addr())
	}
	return p, nil
}

// AppHostAddress reports whether p's address is neither its network's nor its broadcast address.
func AppHostAddress(p netip.Prefix) bool {
	b := p.Addr().As4()
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	host := uint32(1)<<(32-p.Bits()) - 1
	return n&host != 0 && n&host != host
}

func (n AppNetwork) valid() error {
	if n.NetworkID == "" || len(n.NetworkID) > 128 || strings.ContainsAny(n.NetworkID, "/ ") {
		return errors.New("each network attachment names a cluster network")
	}
	if !validAppService(n.Service) {
		return errors.New("each network attachment names a service")
	}
	switch n.Mode {
	case AppNetworkDHCP:
		if n.Address != "" || n.Gateway != "" {
			return errors.New("an automatic address takes no fixed address or gateway")
		}
	case AppNetworkStatic:
		p, err := ParseAppAddress(n.Address)
		if err != nil {
			return err
		}
		if n.NoGateway {
			if n.Gateway != "" {
				return errors.New("choose a gateway or no gateway, not both")
			}
			return nil
		}
		gw, err := netip.ParseAddr(n.Gateway)
		if err != nil || !gw.Is4() {
			return errors.New("a fixed address needs an IPv4 gateway, or choose no gateway")
		}
		if !p.Masked().Contains(gw) || gw == p.Addr() || !AppHostAddress(netip.PrefixFrom(gw, p.Bits())) {
			return fmt.Errorf("the gateway %s must be another address in %s", gw, p.Masked())
		}
	default:
		return errors.New("choose an automatic or a fixed address for each network")
	}
	return nil
}

// AppStorage maps one storage variable, or an extra mount, to where it lives.
type AppStorage struct {
	Variable string `json:"variable"`
	// Target is AppStorageHost or the ID of a cluster NFS or SMB storage registration.
	Target string `json:"target"`
	// Path is an existing folder on the share, relative to its root, to use instead of the
	// folder Core creates. Empty for host storage.
	Path string `json:"path,omitempty"`
}

// AppAdvanced is the Advanced section of each wizard step.
type AppAdvanced struct {
	Mounts []AppMount `json:"mounts,omitempty"`
	Ports  []AppPort  `json:"ports,omitempty"`
	Env    []AppEnv   `json:"env,omitempty"`
	// DNSServers and ExtraHosts replace a service's name servers and extra host names, for the
	// services they name.
	DNSServers []AppDNSServer `json:"dns_servers,omitempty"`
	ExtraHosts []AppExtraHost `json:"extra_hosts,omitempty"`
}

type AppMount struct {
	Service string     `json:"service"`
	Path    string     `json:"path"` // inside the container
	Storage AppStorage `json:"storage"`
	// ReadOnly mounts it read-only.
	ReadOnly bool `json:"read_only,omitempty"`
}

type AppPort struct {
	Service   string `json:"service"`
	Published int    `json:"published"`
	Target    int    `json:"target"`
	Protocol  string `json:"protocol,omitempty"` // tcp (default) or udp
	// Variable is the Compose environment variable that controls Published on a package-described
	// port in AppForm.Runs, omitted for fixed port bindings and user-supplied extra ports.
	Variable string `json:"variable,omitempty"`
}

type AppEnv struct {
	Service string `json:"service"`
	Name    string `json:"name"`
	Value   string `json:"value"`
}

// AppDNSServer is one name server of a service: an IPv4 or IPv6 address.
type AppDNSServer struct {
	Service string `json:"service"`
	Address string `json:"address"`
}

// AppExtraHost makes a host name resolve to an address inside a service.
type AppExtraHost struct {
	Service string `json:"service"`
	Name    string `json:"name"`
	Address string `json:"address"`
}

// AppRemoveRequest is shared by the Controller and host-local DELETE routes.
type AppRemoveRequest struct {
	RequestID         string          `json:"request_id"`
	DeleteData        bool            `json:"delete_data,omitempty"`
	Confirmation      string          `json:"confirmation,omitempty"`
	ExpectedRemovedAt json.RawMessage `json:"expected_removed_at,omitempty"`
}

// A supplied timestamp selects a distinct command, even if the timestamp is null
// or malformed. A clear must never fall through to removing an installed app.
func (r AppRemoveRequest) Command(clusterID, appID string) (string, AppsCommand) {
	c := AppsCommand{ClusterID: clusterID, AppID: appID, DeleteData: r.DeleteData}
	if r.ExpectedRemovedAt == nil {
		return AppRemoveKind, c
	}
	if err := json.Unmarshal(r.ExpectedRemovedAt, &c.ExpectedRemovedAt); err != nil {
		c.ExpectedRemovedAt = time.Time{}
	}
	return AppClearKeptKind, c
}

// AppsCommand is the payload of every applications command.
type AppsCommand struct {
	ClusterID string `json:"cluster_id"`
	// ExpectedGeneration guards apps-host against a lost update.
	ExpectedGeneration uint64 `json:"expected_generation,omitempty"`
	// AppID names the application of app-update, app-power, app-remove, app-clear-kept, app-move, app-rebalance and
	// app-reinstall (a kept application). On app-install it is the ID the client proposes
	// so the task names its application from the start; Core refuses an
	// ID already in use or kept, and chooses one itself when it is empty.
	AppID string `json:"app_id,omitempty"`
	// ExpectedRevision guards app-update and app-move.
	ExpectedRevision uint64 `json:"expected_revision,omitempty"`

	HostID  string `json:"host_id,omitempty"` // apps-host; app-move's new host
	Enabled bool   `json:"enabled,omitempty"` // apps-host

	// Source, Compose and Logo describe what app-install installs.
	Source   AppSource `json:"source,omitempty"`
	Compose  string    `json:"compose,omitempty"`
	Logo     []byte    `json:"logo,omitempty"`
	LogoType string    `json:"logo_type,omitempty"`
	// Settings are app-install's choices, or app-update's and app-reinstall's new ones (nil keeps them).
	Settings *AppSettings `json:"settings,omitempty"`
	// CatalogueDigest requires that package on a catalogue install or selects it on an update.
	CatalogueDigest string `json:"catalogue_digest,omitempty"`
	// RefreshImages asks app-update to run the newer images offered under its tags (AppStatus.UpdateImages).
	RefreshImages bool `json:"refresh_images,omitempty"`
	// Registry is the sign-in apps-registry records, its server written as AppRegistryServer does; a
	// blank password keeps the recorded one. apps-registry-remove names only the server.
	Registry *AppRegistry `json:"registry,omitempty"`
	// SwarmNetwork is the Docker Swarm overlay network apps-swarm-network-create records;
	// SwarmNetworkID names the network apps-swarm-network-remove deletes.
	// SwarmNetworksSet distinguishes a caller that explicitly sent settings.swarm_networks (even as
	// an empty array to detach all custom Swarm networks) from an older client that omitted it.
	SwarmNetwork     *AppSwarmNetwork `json:"swarm_network,omitempty"`
	SwarmNetworkID   string           `json:"swarm_network_id,omitempty"`
	SwarmNetworksSet bool             `json:"swarm_networks_set,omitempty"`

	Action            string    `json:"action,omitempty"`             // app-power
	DeleteData        bool      `json:"delete_data,omitempty"`        // app-remove or app-clear-kept
	ExpectedRemovedAt time.Time `json:"expected_removed_at,omitzero"` // app-clear-kept
}

// Valid checks a command's shape; Core checks it against the package and the cluster.
func (c AppsCommand) Valid(kind string) error {
	if c.ClusterID == "" || len(c.ClusterID) > 128 {
		return errors.New("an applications command needs a cluster ID")
	}
	needApp := func() error {
		if !appUUID.MatchString(c.AppID) {
			return errors.New("an application ID is required")
		}
		return nil
	}
	switch kind {
	case AppsHostKind:
		if c.HostID == "" || len(c.HostID) > 128 {
			return errors.New("the switch needs a host ID")
		}
	case AppInstallKind:
		if c.Settings == nil || c.AppID != "" && !appUUID.MatchString(c.AppID) {
			return errors.New("an install carries settings and, optionally, the application ID it proposes")
		}
		if err := c.Source.validInstall(c.Compose); err != nil {
			return err
		}
		if c.CatalogueDigest != "" {
			if c.Source.Kind != AppSourceCatalogue {
				return errors.New("a catalogue digest requires a catalogue install")
			}
			if !appDigest.MatchString(c.CatalogueDigest) {
				return errors.New("invalid package version")
			}
		}
		if err := validLogo(c.Logo, c.LogoType); err != nil {
			return err
		}
		if c.Source.Kind == AppSourceCatalogue && len(c.Logo) > 0 {
			return errors.New("a catalogue application uses the catalogue's logo")
		}
		return c.Settings.Valid()
	case AppUpdateKind:
		if err := needApp(); err != nil {
			return err
		}
		if c.Settings == nil && c.CatalogueDigest == "" && c.Logo == nil && !c.RefreshImages {
			return errors.New("an update changes settings, the logo, the package version or the images")
		}
		if c.CatalogueDigest != "" && !appDigest.MatchString(c.CatalogueDigest) {
			return errors.New("invalid package version")
		}
		if err := validLogo(c.Logo, c.LogoType); err != nil {
			return err
		}
		if c.Settings != nil {
			return c.Settings.valid(!c.SwarmNetworksSet)
		}
	case AppPowerKind:
		if err := needApp(); err != nil {
			return err
		}
		if c.Action != AppPowerStart && c.Action != AppPowerStop && c.Action != AppPowerRestart {
			return errors.New("power action must be start, stop or restart")
		}
	case AppClearKeptKind:
		if c.ExpectedRemovedAt.IsZero() {
			return errors.New("clearing a removed application requires its removal time")
		}
		return needApp()
	case AppRemoveKind:
		if !c.ExpectedRemovedAt.IsZero() {
			return errors.New("a removal time requires a kept application")
		}
		return needApp()
	case AppRebalanceKind:
		return needApp()
	case AppReinstallKind:
		if err := needApp(); err != nil {
			return err
		}
		if c.Settings != nil {
			return c.Settings.valid(!c.SwarmNetworksSet)
		}
	case AppMoveKind:
		if err := needApp(); err != nil {
			return err
		}
		if c.HostID == "" || len(c.HostID) > 128 {
			return errors.New("a move needs the host to move to")
		}
	case AppsRegistryKind:
		if c.Registry == nil {
			return errors.New("a registry sign-in is required")
		}
		return c.Registry.valid()
	case AppsRegistryRemoveKind:
		if c.Registry == nil || c.Registry.Username != "" || c.Registry.Password != "" {
			return errors.New("removing a registry names only its address")
		}
		if c.Registry.Server != AppRegistryServer(c.Registry.Server) || !validAppRegistryServer(c.Registry.Server) {
			return errors.New("invalid registry address")
		}
	case AppsSwarmNetworkCreateKind:
		if c.SwarmNetwork == nil {
			return errors.New("a Docker Swarm network definition is required")
		}
		return c.SwarmNetwork.Valid(false)
	case AppsSwarmNetworkRemoveKind:
		if !appUUID.MatchString(c.SwarmNetworkID) {
			return errors.New("removing a Docker Swarm network needs a valid network ID")
		}

	default:
		return errors.New("unknown applications command")
	}
	return nil
}

func (s AppSource) validInstall(compose string) error {
	switch s.Kind {
	case AppSourceCatalogue:
		if s.CatalogueID != OfficialCatalogueID || !appPackageID.MatchString(s.AppID) {
			return errors.New("a catalogue install names the official catalogue and a valid app")
		}
		if compose != "" {
			return errors.New("a catalogue install takes the package's file, not a pasted one")
		}
	case AppSourceCustom:
		if s.CatalogueID != "" || s.AppID != "" || s.Digest != "" {
			return errors.New("a custom application has no catalogue")
		}
		if strings.TrimSpace(compose) == "" || len(compose) > AppComposeLimit {
			return fmt.Errorf("the Compose file is empty or over %d KiB", AppComposeLimit>>10)
		}
	default:
		return errors.New("source must be catalogue or custom")
	}
	return nil
}

func validLogo(logo []byte, kind string) error {
	if len(logo) == 0 {
		if kind != "" {
			return errors.New("a logo type was given without a logo")
		}
		return nil
	}
	if len(logo) > AppLogoLimit {
		return fmt.Errorf("the logo is over %d KiB", AppLogoLimit>>10)
	}
	if kind != "image/svg+xml" && kind != "image/png" {
		return errors.New("the logo must be SVG or PNG")
	}
	return nil
}

// Valid checks the settings' shape.
func (s AppSettings) Valid() error {
	return s.valid(false)
}

func (s AppSettings) valid(allowOmittedSwarmPrimary bool) error {
	if !ValidResourceName(s.Name) || len(s.Name) > 63 {
		return errors.New("the name must be 1 to 63 characters (fewer with accented or non-Latin letters), with no slashes or control characters")
	}
	if len(s.Answers) > 64 {
		return errors.New("at most 64 settings")
	}
	for k, v := range s.Answers {
		if !appVariable.MatchString(k) {
			return fmt.Errorf("invalid setting name %q", k)
		}
		if len(v) > AppAnswerLimit || strings.ContainsRune(v, 0) {
			return fmt.Errorf("setting %s is too long", k)
		}
	}
	seen := map[string]bool{}
	storages := append([]AppStorage{}, s.Storage...)
	for _, m := range s.Advanced.Mounts {
		storages = append(storages, m.Storage)
	}
	// Each name becomes a folder of the share relay, so it must be valid and unique across the
	// package's storage and the extra folders.
	for _, st := range storages {
		if err := st.valid(); err != nil {
			return err
		}
		if seen[strings.ToLower(st.Variable)] {
			return fmt.Errorf("storage %q is repeated", st.Variable)
		}
		seen[strings.ToLower(st.Variable)] = true
	}
	if err := sortedUnique(s.HostIDs, 64, func(h string) bool { return h != "" && len(h) <= 128 && !strings.ContainsAny(h, "/ ") }); err != nil {
		return fmt.Errorf("hosts: %w", err)
	}
	if s.Copies < 1 || s.Copies > AppMaxCopies {
		return fmt.Errorf("copies must be 1 to %d", AppMaxCopies)
	}
	if s.Group != "" && (!ValidResourceName(s.Group) || len(s.Group) > 63) {
		return errors.New("the group name must be at most 63 characters without slashes or control characters")
	}
	if err := sortedUnique(s.Tags, 16, vmTag.MatchString); err != nil {
		return fmt.Errorf("tags: %w", err)
	}
	if len(s.Overrides) > AppComposeLimit {
		return fmt.Errorf("the edited file is over %d KiB", AppComposeLimit>>10)
	}
	if len(s.Networks) > AppMaxNetworks {
		return fmt.Errorf("at most %d networks", AppMaxNetworks)
	}
	attached := map[string]bool{}
	for _, n := range s.Networks {
		if err := n.valid(); err != nil {
			return err
		}
		if attached[n.NetworkID] {
			return errors.New("each network can be attached once")
		}
		attached[n.NetworkID] = true
	}
	if len(s.SwarmNetworks) > AppMaxSwarmAttachments {
		return fmt.Errorf("at most %d Docker Swarm network attachments", AppMaxSwarmAttachments)
	}
	swarmAttached := map[string]bool{}
	swarmPairs := map[[2]string]bool{}
	for _, sn := range s.SwarmNetworks {
		if err := sn.valid(); err != nil {
			return err
		}
		pair := [2]string{sn.NetworkID, sn.Service}
		if swarmPairs[pair] {
			return errors.New("each Docker Swarm network can be attached once per service")
		}
		swarmPairs[pair] = true
		swarmAttached[sn.NetworkID] = true
	}
	if err := validAppHardware(s.Hardware); err != nil {
		return err
	}
	if s.Redundancy != nil {
		if err := s.Redundancy.valid(); err != nil {
			return err
		}
	}
	if s.IgnoredUpdate != "" && !appDigest.MatchString(s.IgnoredUpdate) {
		return errors.New("invalid ignored package version")
	}
	if s.IgnoredImages != "" && !appDigest.MatchString(s.IgnoredImages) {
		return errors.New("invalid ignored images")
	}
	if s.PrimaryNetwork != "" {
		// Core checks the primary against the saved attachments after merging an older client's edit.
		deferSwarmPrimaryCheck := allowOmittedSwarmPrimary && len(s.SwarmNetworks) == 0 && appUUID.MatchString(s.PrimaryNetwork)
		if s.PrimaryNetwork != "host" && !attached[s.PrimaryNetwork] && !swarmAttached[s.PrimaryNetwork] && !deferSwarmPrimaryCheck {
			return errors.New("the primary network must be host or an attached network")
		}
		for _, n := range s.Networks {
			if n.NetworkID == s.PrimaryNetwork {
				if n.NoGateway {
					return errors.New("the primary network needs a default gateway")
				}
			} else if !n.NoGateway {
				return errors.New("additional networks must have no default gateway")
			}
		}
	}
	return s.Advanced.valid()
}

func (st AppStorage) valid() error {
	if !appVariable.MatchString(st.Variable) {
		return fmt.Errorf("invalid storage name %q", st.Variable)
	}
	if st.Target == "" || st.Target == "." || st.Target == ".." || len(st.Target) > 128 || strings.ContainsAny(st.Target, "/ ") {
		return errors.New("each storage needs a target: this host or a cluster share")
	}
	if st.Target == AppStorageHost && st.Path != "" {
		return errors.New("a folder can only be chosen on a share")
	}
	if st.Path != "" && !ValidAppSharePath(st.Path) {
		return errors.New("the share folder must be a relative path without . or .. parts")
	}
	return nil
}

// Nex keeps everything it writes on a file-backed storage root in one folder: VM directories,
// ISOs, detached disks and the folders Core makes for applications.
const (
	NexShareDir         = "nex"
	NexShareVMsDir      = NexShareDir + "/vms"
	NexShareISODir      = NexShareDir + "/iso"
	NexShareDetachedDir = NexShareDir + "/detached"
	NexShareAppsDir     = NexShareDir + "/apps"
	// NexShareControllerDir holds the Controller appliance VM, which is not a managed VM.
	NexShareControllerDir = NexShareDir + "/controller"
)

// StorageFolder is the folder Core makes for a VM under NexShareVMsDir or an application under
// NexShareAppsDir: its name under the backup name rule with whitespace as '-' (at most 64 bytes),
// then '-' and its full ID, so no two VMs or applications share a folder. Core chooses it once and
// records it; a rename never moves it.
func StorageFolder(name, id string) string {
	if !ValidAppID(id) {
		return ""
	}
	if folder := backupNameRule(strings.Join(strings.Fields(name), "-")) + "-" + id; ValidStorageFolder(folder) {
		return folder
	}
	return "unnamed-" + id
}

// MaxStorageFolderNumber is the highest counter NumberedStorageFolder inserts.
const MaxStorageFolderNumber = 99

// NumberedStorageFolder is folder with counter n (1 to MaxStorageFolderNumber) before its ID,
// <name>-<n>-<id>, the name Core tries when folder already holds files on a storage. The name part
// is shortened so the result stays within the name rule's 64 bytes. It is "" for an invalid input.
func NumberedStorageFolder(folder string, n int) string {
	if n < 1 || n > MaxStorageFolderNumber {
		return ""
	}
	return TaggedStorageFolder(folder, strconv.Itoa(n))
}

// TaggedStorageFolder is folder with tag before its ID, <name>-<tag>-<id>, the name part
// shortened so the result stays within the name rule's 64 bytes. It is "" for an invalid input.
func TaggedStorageFolder(folder, tag string) string {
	if !ValidStorageFolder(folder) || tag == "" {
		return ""
	}
	i := len(folder) - len("-00000000-0000-0000-0000-000000000000")
	suffix := "-" + tag
	name := strings.TrimRight(folder[:min(i, backupNameSegmentMaxBytes-len(suffix))], ". ")
	return name + suffix + folder[i:]
}

// ValidStorageFolder accepts a folder StorageFolder can make. Folders come from peers, recovery
// manifests and backups, so they are checked wherever they are read.
func ValidStorageFolder(folder string) bool {
	i := len(folder) - len("-00000000-0000-0000-0000-000000000000")
	return i > 0 && folder[i] == '-' && ValidAppID(folder[i+1:]) && !strings.ContainsRune(folder, ' ') &&
		backupNameRule(folder[:i]) == folder[:i] && validBackupNameResult(folder)
}

// StorageFolderOf reports whether folder is the folder StorageFolder can make for the VM or
// application id: one that ends in exactly that ID.
func StorageFolderOf(folder, id string) bool {
	return ValidAppID(id) && ValidStorageFolder(folder) && strings.HasSuffix(folder, "-"+id)
}

// NexSharePath reports whether a folder on a share is one Nex keeps for itself: the nex folder,
// or a hidden .nex* control file.
func NexSharePath(p string) bool {
	first, _, _ := strings.Cut(strings.ToLower(p), "/")
	return first == NexShareDir || strings.HasPrefix(first, ".nex")
}

// ValidAppSharePath accepts a relative folder on a share, without empty, . or .. parts.
func ValidAppSharePath(p string) bool {
	if p == "" || len(p) > 1024 || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (a AppAdvanced) valid() error {
	if len(a.Mounts) > 32 || len(a.Ports) > 32 || len(a.Env) > 64 {
		return errors.New("too many advanced settings")
	}
	for _, m := range a.Mounts {
		if !validAppService(m.Service) || !strings.HasPrefix(m.Path, "/") || len(m.Path) > 1024 || strings.ContainsAny(m.Path, ":\x00") {
			return errors.New("each extra folder needs a service and an absolute path inside it")
		}
		if err := m.Storage.valid(); err != nil {
			return err
		}
	}
	for _, p := range a.Ports {
		if !validAppService(p.Service) || p.Published < 1 || p.Published > 65535 || p.Target < 1 || p.Target > 65535 {
			return errors.New("each extra port needs a service and ports from 1 to 65535")
		}
		if p.Protocol != "" && p.Protocol != "tcp" && p.Protocol != "udp" {
			return errors.New("port protocol must be tcp or udp")
		}
		if p.Variable != "" {
			return errors.New("extra port cannot set a package variable")
		}
	}
	for _, e := range a.Env {
		if !validAppService(e.Service) || !appVariable.MatchString(e.Name) || len(e.Value) > AppAnswerLimit {
			return errors.New("each extra variable needs a service, a name and a value")
		}
	}
	if len(a.DNSServers) > appDNSServersMax || len(a.ExtraHosts) > appExtraHostsMax {
		return errors.New("too many advanced settings")
	}
	servers := map[string]int{}
	for _, d := range a.DNSServers {
		servers[d.Service]++
		if !validAppService(d.Service) || !validAppAddress(d.Address) || servers[d.Service] > 3 {
			return errors.New("each service has up to 3 DNS servers, each an IPv4 or IPv6 address")
		}
	}
	hosts, names := map[string]int{}, map[[2]string]bool{}
	for _, h := range a.ExtraHosts {
		name := strings.ToLower(h.Name)
		hosts[h.Service]++
		if !validAppService(h.Service) || len(name) > 253 || !appRegistryHost.MatchString(name) || !validAppAddress(h.Address) || hosts[h.Service] > 32 {
			return errors.New("each service has up to 32 extra host names, each a host name and an IPv4 or IPv6 address")
		}
		if names[[2]string{h.Service, name}] {
			return fmt.Errorf("extra host name %s is given twice", h.Name)
		}
		names[[2]string{h.Service, name}] = true
	}
	return nil
}

// Settings may name any services, which only rendering checks against the package, so besides the
// caps per service the lists are capped in all, at 16 services' worth.
const (
	appDNSServersMax = 16 * 3
	appExtraHostsMax = 16 * 32
)

// validAppAddress accepts an IPv4 or IPv6 address without a zone.
func validAppAddress(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Zone() == ""
}

// Sources returns the fixed official catalogue.
func (ClusterApps) Sources() []CatalogueSource {
	return []CatalogueSource{{ID: OfficialCatalogueID, Name: "Nex catalogue", URL: OfficialCatalogueURL, Official: true}}
}

// HostEnabled reports a host's switch; a host never switched is on.
func (a ClusterApps) HostEnabled(hostID string) bool {
	h, ok := a.Hosts[hostID]
	return !ok || h.Enabled
}

// Application finds an installed application by ID.
func (a ClusterApps) Application(id string) (Application, bool) {
	i := slices.IndexFunc(a.Applications, func(x Application) bool { return x.ID == id })
	if i < 0 {
		return Application{}, false
	}
	return a.Applications[i], true
}

// SwarmNetwork finds a custom Docker Swarm overlay network by ID.
func (a ClusterApps) SwarmNetwork(id string) (AppSwarmNetwork, bool) {
	i := slices.IndexFunc(a.SwarmNetworks, func(x AppSwarmNetwork) bool { return x.ID == id })
	if i < 0 {
		return AppSwarmNetwork{}, false
	}
	return a.SwarmNetworks[i], true
}

// AppsQuery is the body of an applications round-trip request.
type AppsQuery struct {
	Files *AppFilesRequest `json:"files,omitempty"`
	// CatalogueID and AppID name a catalogue package (describe, asset).
	CatalogueID string `json:"catalogue_id,omitempty"`
	AppID       string `json:"app_id,omitempty"`
	// CatalogueDigest requires this package when describing a catalogue install.
	CatalogueDigest string `json:"catalogue_digest,omitempty"`
	// Compose is a pasted file to describe.
	Compose string `json:"compose,omitempty"`
	// ApplicationID names an installed application (describe for editing, logs).
	ApplicationID string `json:"application_id,omitempty"`
	// Settings, when given to describe, are checked and rendered for Review.
	Settings         *AppSettings `json:"settings,omitempty"`
	SwarmNetworksSet bool         `json:"swarm_networks_set,omitempty"`
	Path             string       `json:"path,omitempty"`  // asset
	Lines            int          `json:"lines,omitempty"` // logs
	// Service and Since narrow logs to one service and to lines from that time on.
	Service string    `json:"service,omitempty"`
	Since   time.Time `json:"since,omitzero"`
	// RepositoryID and RecoveryPointID name an application recovery point (backup point); Recreate,
	// the choices of a recreate from it to check.
	RepositoryID    string                     `json:"repository_id,omitempty"`
	RecoveryPointID string                     `json:"recovery_point_id,omitempty"`
	Recreate        *AppRestoreRecreateRequest `json:"recreate,omitempty"`
	// Refresh asks apps-catalogue to download the catalogue again first.
	Refresh bool `json:"refresh,omitempty"`
}

func (q AppsQuery) Valid(action string) error {
	if q.CatalogueDigest != "" && action != AppsRequestDescribe {
		return errors.New("only describe takes a catalogue digest")
	}
	if action == AppsRequestFiles {
		if !appUUID.MatchString(q.ApplicationID) || q.Files == nil {
			return errors.New("files needs an application and request")
		}
		return q.Files.Valid()
	}
	if q.Files != nil {
		return errors.New("unexpected files request")
	}
	if q.Refresh && action != AppsRequestCatalogue {
		return errors.New("only the catalogue request takes refresh")
	}
	pkg := q.CatalogueID == OfficialCatalogueID && appPackageID.MatchString(q.AppID)
	if (q.CatalogueID != "" || q.AppID != "") && !pkg {
		return errors.New("a catalogue request names the official catalogue and a valid app")
	}
	switch action {
	case AppsRequestCatalogue:
		if q != (AppsQuery{Refresh: q.Refresh}) {
			return errors.New("the catalogue request takes only refresh")
		}
	case AppsRequestDescribe:
		sources := 0
		if pkg {
			sources++
		}
		if q.Compose != "" {
			sources++
		}
		if q.ApplicationID != "" {
			sources++
		}
		if sources != 1 {
			return errors.New("describe one package, one pasted file or one application")
		}
		if q.CatalogueDigest != "" {
			if !pkg {
				return errors.New("a catalogue digest requires a catalogue package")
			}
			if !appDigest.MatchString(q.CatalogueDigest) {
				return errors.New("invalid package version")
			}
		}
		if q.ApplicationID != "" && !appUUID.MatchString(q.ApplicationID) {
			return errors.New("invalid application ID")
		}
		if len(q.Compose) > AppComposeLimit {
			return fmt.Errorf("the Compose file is over %d KiB", AppComposeLimit>>10)
		}
		if q.Settings != nil {
			return q.Settings.valid(q.ApplicationID != "" && !q.SwarmNetworksSet)
		}
	case AppsRequestAsset:
		if !pkg || !ValidAppSharePath(q.Path) || !strings.HasPrefix(q.Path, "screenshots/") {
			return errors.New("an asset request names a package and one of its screenshots")
		}
	case AppsRequestLogs:
		if !appUUID.MatchString(q.ApplicationID) || q.Lines < 1 || q.Lines > AppLogLinesLimit {
			return fmt.Errorf("logs need an application and 1 to %d lines", AppLogLinesLimit)
		}
		if q.Service != "" && !validAppService(q.Service) {
			return errors.New("invalid service name")
		}
	case AppsRequestBackupFolders:
		if !appUUID.MatchString(q.ApplicationID) || q != (AppsQuery{ApplicationID: q.ApplicationID}) {
			return errors.New("backup folders take one application")
		}
	case AppsRequestBackupPoint:
		point := AppsQuery{ApplicationID: q.ApplicationID, RepositoryID: q.RepositoryID, RecoveryPointID: q.RecoveryPointID, Recreate: q.Recreate}
		if !ValidSnapshotOperationID(q.RepositoryID) || !ValidSnapshotOperationID(q.RecoveryPointID) ||
			q.ApplicationID != "" && (!appUUID.MatchString(q.ApplicationID) || q.Recreate != nil) || q != point ||
			q.Recreate != nil && (q.Recreate.RepositoryID != q.RepositoryID || q.Recreate.RecoveryPointID != q.RecoveryPointID || q.Recreate.Valid() != nil) {
			return errors.New("a backup point read names a repository, a recovery point and, for a replace, the application, or a recreate's choices")
		}
	default:
		return errors.New("unknown applications request")
	}
	return nil
}

// AppsAnswer is the master's answer to an applications round-trip request.
type AppsAnswer struct {
	Files     *AppFilesResult `json:"files,omitempty"`
	Catalogue *AppsCatalogue  `json:"catalogue,omitempty"`
	Form      *AppForm        `json:"form,omitempty"`
	Asset     []byte          `json:"asset,omitempty"`
	AssetType string          `json:"asset_type,omitempty"`
	Logs      string          `json:"logs,omitempty"`
	// BackupFolders answers AppsRequestBackupFolders.
	BackupFolders []AppBackupFolder `json:"backup_folders,omitempty"`
	// BackupPoint answers AppsRequestBackupPoint.
	BackupPoint *AppBackupPoint `json:"backup_point,omitempty"`
}

type AppsCatalogue struct {
	Sources []CatalogueStatus `json:"sources"`
	Entries []CatalogueEntry  `json:"entries"`
	// Total is the number of matching entries before limit/offset slicing when paginated.
	Total int `json:"total,omitempty"`
	// Shelf is the catalogue's one curated list, shown first; nil when it has none.
	Shelf *CatalogueShelf `json:"shelf,omitempty"`
	// Sets are groups of related apps installed together with shared folders already chosen.
	Sets []CatalogueSet `json:"sets,omitempty"`
}

// CatalogueShelf is a catalogue's curated list of apps, in its order. It carries no ratings or counts.
type CatalogueShelf struct {
	CatalogueID string   `json:"catalogue_id"`
	Title       string   `json:"title"`
	AppIDs      []string `json:"app_ids"`
}

// CatalogueSet is a group of a catalogue's apps installed in one go. The console installs each with
// its own app-install, choosing the same folder for every storage variable a Folder lists.
type CatalogueSet struct {
	CatalogueID string               `json:"catalogue_id"`
	ID          string               `json:"id"`
	Name        string               `json:"name"`
	Summary     string               `json:"summary,omitempty"`
	AppIDs      []string             `json:"app_ids"`
	Folders     []CatalogueSetFolder `json:"folders,omitempty"`
}

// CatalogueSetFolder is one folder the apps of a set share: Apps maps each app ID to its storage
// variable that uses it.
type CatalogueSetFolder struct {
	ID    string            `json:"id"`
	Label string            `json:"label"`
	Apps  map[string]string `json:"apps"`
}

// CatalogueStatus is what Core last fetched from one source.
type CatalogueStatus struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Official bool   `json:"official,omitempty"`
	// VerifiedAt and Commit describe the bundle in use; Error the newest failed fetch.
	VerifiedAt time.Time `json:"verified_at,omitempty"`
	Commit     string    `json:"commit,omitempty"`
	Error      string    `json:"error,omitempty"`
	// IssuesURL opens a new problem report for the catalogue's apps. A client may append the app,
	// version and setup query fields to fill in the form.
	IssuesURL string `json:"issues_url,omitempty"`
}

// CatalogueEntry is one app in a verified catalogue.
type CatalogueEntry struct {
	CatalogueID string   `json:"catalogue_id"`
	AppID       string   `json:"app_id"`
	Name        string   `json:"name"`
	Summary     string   `json:"summary"`
	Description string   `json:"description,omitempty"`
	Category    string   `json:"category"`
	Version     string   `json:"version,omitempty"`
	Website     string   `json:"website,omitempty"`
	SourceURL   string   `json:"source_url,omitempty"`
	License     string   `json:"license,omitempty"`
	Scalable    bool     `json:"scalable,omitempty"`
	Tested      bool     `json:"tested,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Logo        []byte   `json:"logo,omitempty"`
	LogoType    string   `json:"logo_type,omitempty"`
	LogoURL     string   `json:"logo_url,omitempty"`
	Screenshots []string `json:"screenshots,omitempty"`
	Digest      string   `json:"digest"`
	// Version is the application's own, never a bare "latest". The details below are optional.
	Publisher       string           `json:"publisher,omitempty"`
	DocsURL         string           `json:"docs_url,omitempty"`
	ReleaseNotesURL string           `json:"release_notes_url,omitempty"`
	Web             *AppWebInterface `json:"web,omitempty"`
	// Scale are the services that may run several copies.
	Scale []string `json:"scale,omitempty"`
	// Ports are the ports it opens by default; Architectures the CPU architectures its images
	// run on (amd64, arm64); MemoryMiB its rough memory need.
	Ports         []CataloguePort `json:"ports,omitempty"`
	Architectures []string        `json:"architectures,omitempty"`
	MemoryMiB     int             `json:"memory_mib,omitempty"`
	// WorksWith are apps of the same catalogue it is often used with.
	WorksWith []string `json:"works_with,omitempty"`
	// PostInstall is what to do after installing it; FirstSignIn how to sign in the first time,
	// such as the default user and where the generated password is. Plain text.
	PostInstall string `json:"post_install,omitempty"`
	FirstSignIn string `json:"first_sign_in,omitempty"`
	// AddedAt and UpdatedAt are when the package was added to the catalogue and last changed.
	AddedAt   time.Time `json:"added_at,omitzero"`
	UpdatedAt time.Time `json:"updated_at,omitzero"`
	// Incompatible says why this cluster's application hosts cannot run it, such as an image
	// without their CPU architecture; empty when they can or Core cannot tell.
	Incompatible string `json:"incompatible,omitempty"`
}

// CataloguePort is one port a package opens by default.
type CataloguePort struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // tcp or udp
	Label    string `json:"label,omitempty"`
}

// AppWebInterface is where a package's web interface listens: a container port of one service,
// with its scheme (http or https) and path ("/" when empty).
type AppWebInterface struct {
	Service string `json:"service"`
	Port    int    `json:"port"`
	Scheme  string `json:"scheme"`
	Path    string `json:"path,omitempty"`
}

// AppWebAddress is one address an application's web interface answers at, as Core resolves it:
// on a host where its port is published (HostID), or on the application's own network address
// (no HostID).
type AppWebAddress struct {
	HostID string `json:"host_id,omitempty"`
	URL    string `json:"url"`
}

// AppForm is the install or edit form Core builds for one package or file.
type AppForm struct {
	Name     string     `json:"name"`
	Summary  string     `json:"summary,omitempty"`
	Scalable bool       `json:"scalable,omitempty"`
	Services []string   `json:"services"`
	Fields   []AppField `json:"fields"`
	// PrimaryService is the service a dedicated primary network attaches to.
	PrimaryService string `json:"primary_service,omitempty"`
	// Storage targets, hosts and ports in use on this cluster.
	StorageTargets []AppStorageTarget `json:"storage_targets"`
	Hosts          []AppFormHost      `json:"hosts"`
	UsedPorts      []int              `json:"used_ports,omitempty"`
	// Blockers stop any install; Problems are what is wrong with the settings given.
	Blockers []string `json:"blockers,omitempty"`
	Problems []string `json:"problems,omitempty"`
	// Failover is the one-line failover label for Review, for the settings given.
	Failover string `json:"failover,omitempty"`
	// Rendered is a Compose preview for the settings given, with password substitutions masked.
	Rendered string `json:"rendered,omitempty"`
	// Current holds the installed settings when describing an application for editing.
	Current *AppSettings `json:"current,omitempty"`
	// Networks are the cluster networks an application can have its own address on.
	Networks []AppFormNetwork `json:"networks,omitempty"`
	// SwarmNetworks are the cluster's custom encrypted Docker Swarm overlay networks.
	SwarmNetworks []AppSwarmNetwork `json:"swarm_networks,omitempty"`
	// Version is the application's version: the package's own, or its primary image's version
	// label or tag, never a bare "latest".
	Version string `json:"version,omitempty"`
	// Web is the web interface the package declares; Addresses where it answers for the
	// settings given, for Review.
	Web       *AppWebInterface `json:"web,omitempty"`
	Addresses []AppWebAddress  `json:"addresses,omitempty"`
	// PostInstall and FirstSignIn are the package's notes (CatalogueEntry), also for an installed one.
	PostInstall string `json:"post_install,omitempty"`
	FirstSignIn string `json:"first_sign_in,omitempty"`
	// ScaleServices are the services that run AppSettings.Copies copies; every other runs one.
	ScaleServices []string `json:"scale_services,omitempty"`
	// CopiesBlockers say why it cannot run several copies, for the settings given; empty when it
	// can.
	CopiesBlockers []AppCopiesBlocker `json:"copies_blockers,omitempty"`
	// PortConflicts are published ports of the settings given that another application already
	// publishes; Problems name them too.
	PortConflicts []AppPortConflict `json:"port_conflicts,omitempty"`
	// Runs is what it runs: each service with its image, version, ports and folders.
	Runs []AppServiceInfo `json:"runs,omitempty"`
	// Warnings do not stop an install, such as a memory need above what application hosts have free.
	Warnings []string `json:"warnings,omitempty"`
}

// Reasons an application cannot run several copies (AppCopiesBlocker.Code).
const (
	AppCopiesNotScalable = "not-scalable" // the package runs one copy
	AppCopiesHostStorage = "host-storage" // a folder is on "This host"
	AppCopiesNetworks    = "networks"     // it has its own address on a network
	AppCopiesHardware    = "hardware"     // it passes host devices through
	AppCopiesHosts       = "hosts"        // fewer than two hosts may run it
)

// AppCopiesBlocker is one reason an application cannot run several copies, and what it is about.
type AppCopiesBlocker struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// AppPortConflict is a published port another application already publishes on hosts it may run on.
type AppPortConflict struct {
	Published int      `json:"published"`
	Protocol  string   `json:"protocol"`
	AppID     string   `json:"app_id"`
	AppName   string   `json:"app_name"`
	HostIDs   []string `json:"host_ids,omitempty"`
}

// AppServiceInfo is one service of a package as it would run.
type AppServiceInfo struct {
	Service string `json:"service"`
	Image   string `json:"image"`
	Version string `json:"version,omitempty"`
	// Scales says it runs AppSettings.Copies copies.
	Scales  bool               `json:"scales,omitempty"`
	Ports   []AppPort          `json:"ports,omitempty"`
	Folders []AppServiceFolder `json:"folders,omitempty"`
}

// AppServiceFolder is a folder a service keeps, by its path inside the container, and the storage
// question it belongs to, if any.
type AppServiceFolder struct {
	Path     string `json:"path"`
	Variable string `json:"variable,omitempty"`
}

// AppFormNetwork is one network an application can be attached to.
type AppFormNetwork struct {
	ID   string `json:"id"` // a cluster network registration ID, or AppMainLAN
	Name string `json:"name"`
	Kind string `json:"kind"` // vlan, private, shared or lan
	// Hosts are the hosts it reaches; an application attached to it runs only there.
	Hosts []string `json:"hosts"`
	// Prefix is the main network's IPv4 range, where its fixed addresses must lie.
	Prefix string `json:"prefix,omitempty"`
}

type AppField struct {
	Variable string `json:"variable"`
	Label    string `json:"label"`
	Kind     string `json:"kind"`
	Default  string `json:"default,omitempty"`
	Help     string `json:"help,omitempty"`
	Required bool   `json:"required,omitempty"`
	// Service and Path say where a storage or port field is used.
	Service string `json:"service,omitempty"`
	Path    string `json:"path,omitempty"`
	// Generate is the form a password field's value must take, from the package. Clients generate
	// values in it; Core refuses a new or changed answer that does not match. Nil means any value,
	// and clients generate AppSecretAlnum of 24 characters.
	Generate *AppSecretFormat `json:"generate,omitempty"`
}

// Password field formats a package can ask for with generate:.
const (
	AppSecretAlnum     = "alnum"     // letters and digits
	AppSecretHex       = "hex"       // hexadecimal digits, exactly Length of them
	AppSecretPassword  = "password"  // upper and lower case letters, digits and AppSecretSymbols, each at least once
	AppSecretBase64    = "base64"    // Bytes random bytes, standard base64 with padding
	AppSecretBase64URL = "base64url" // Bytes random bytes, URL-safe base64 without padding
	AppSecretUUID      = "uuid"      // a random (version 4) UUID
)

// AppSecretSymbols are the symbols clients put in a generated AppSecretPassword value: safe in shell,
// YAML, URLs and connection strings without quoting.
const AppSecretSymbols = "-_.~+=!^"

// AppSecretFormat describes the value an application needs for one password field. Core fills in
// every default, so clients read the numbers as given.
type AppSecretFormat struct {
	Format string `json:"format"`
	// Length is how many characters clients generate for alnum, hex and password values.
	Length int `json:"length,omitempty"`
	// MinLength and MaxLength bound a typed alnum or password value; MaxLength 0 is no limit.
	MinLength int `json:"min_length,omitempty"`
	MaxLength int `json:"max_length,omitempty"`
	// Bytes is how many random bytes a base64 or base64url value encodes.
	Bytes int `json:"bytes,omitempty"`
	// Prefix is fixed text the value starts with, such as "base64:"; it is not random.
	Prefix string `json:"prefix,omitempty"`
}

type AppStorageTarget struct {
	ID   string `json:"id"` // AppStorageHost or a storage registration ID
	Name string `json:"name"`
	Kind string `json:"kind"` // host, nfs or smb
}

type AppFormHost struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// AppsReport is the master's applications inventory.
type AppsReport struct {
	Generation uint64 `json:"generation"`
	// Unobserved is true until the master first looks at its applications after Core starts: what
	// is installed is known, but not what runs or where.
	Unobserved bool             `json:"unobserved,omitempty"`
	Hosts      []AppsHostStatus `json:"hosts"`
	Managers   int              `json:"managers"`
	// Orchestration says whether deploy, scale and restart can happen now; when false, Detail
	// says why. Running applications keep running either way.
	Orchestration bool              `json:"orchestration"`
	Detail        string            `json:"detail,omitempty"`
	Applications  []AppStatus       `json:"applications"`
	Fetches       []CatalogueStatus `json:"fetches,omitempty"`
	// OperationApps is ClusterApps.OperationApps.
	OperationApps map[string]string `json:"operation_apps,omitempty"`
	// Kept are the removed applications whose data was kept, passwords redacted.
	Kept []AppKept `json:"kept,omitempty"`
	// ImagesCheckedAt is when this master last asked the registry for newer images,
	// and ImagesError why some could not be checked then.
	ImagesCheckedAt time.Time `json:"images_checked_at,omitzero"`
	ImagesError     string    `json:"images_error,omitempty"`
	// Registries are ClusterApps.Registries without their passwords.
	Registries []AppRegistry `json:"registries,omitempty"`
	// SharedNetworkReady is true when the master verified the built-in encrypted nex-apps Swarm
	// overlay in Docker during its latest reconciliation pass.
	SharedNetworkReady bool `json:"shared_network_ready,omitempty"`
	// SwarmNetworks are the cluster's custom encrypted Docker Swarm overlay networks with their
	// observed state on the master.
	SwarmNetworks []AppSwarmNetworkStatus `json:"swarm_networks,omitempty"`
}

type AppsHostStatus struct {
	HostID  string `json:"host_id"`
	Enabled bool   `json:"enabled"`
	// Node is the host's applications engine state (AppNode*).
	Node    string `json:"node"`
	Address string `json:"address,omitempty"`
	Manager bool   `json:"manager,omitempty"`
	Error   string `json:"error,omitempty"`
}

// AppPublishedPort is one port Swarm publishes on a host, as observed.
type AppPublishedPort struct {
	Service   string `json:"service"`
	HostID    string `json:"host_id"`
	Address   string `json:"address"`
	Published int    `json:"published"`
	Target    int    `json:"target"`
	Protocol  string `json:"protocol"`
	Mode      string `json:"mode"`
}

// AppStatus is one application as recorded (passwords redacted) and as observed.
type AppStatus struct {
	Application Application `json:"application"`
	State       string      `json:"state"`
	Running     int         `json:"running"`
	Wanted      int         `json:"wanted"`
	// PrimaryService is the package service the primary network attaches to.
	PrimaryService string `json:"primary_service,omitempty"`
	// PublishedPorts are observed only when PublishedPortsKnown; otherwise unknown, with any error.
	PublishedPorts      []AppPublishedPort `json:"published_ports,omitempty"`
	PublishedPortsKnown bool               `json:"published_ports_known,omitempty"`
	PublishedPortsError string             `json:"published_ports_error,omitempty"`
	// Hosts are the hosts its copies run on.
	Hosts []string `json:"hosts,omitempty"`
	// Copies are its running copies, each a container a console can open in.
	Copies []AppCopy `json:"copies,omitempty"`
	Error  string    `json:"error,omitempty"`
	// UpdateDigest is the newer package version in the catalogue, if any. When UpdateImages is set
	// it is instead a key over the newer image digests the registry serves under the same tags:
	// app-update applies it with RefreshImages, and AppSettings.IgnoredImages skips it.
	UpdateDigest  string `json:"update_digest,omitempty"`
	UpdateVersion string `json:"update_version,omitempty"`
	UpdateImages  bool   `json:"update_images,omitempty"`
	// Failover is the one-line failover label for its current storage choices.
	Failover string `json:"failover,omitempty"`
	// Networks are its addresses on its network attachments, in their order.
	Networks []AppNetworkState `json:"networks,omitempty"`
	// Web are the addresses its web interface answers at.
	Web []AppWebAddress `json:"web,omitempty"`
	// Rebalance says its copies are spread unevenly across its hosts and app-rebalance can even
	// them out without stopping it.
	Rebalance bool `json:"rebalance,omitempty"`
	// Events are the newest things that happened to its copies (at most AppMaxEvents), newest
	// last. They are observed, not kept: a restarted master starts a new list.
	Events []AppEvent `json:"events,omitempty"`
	// MoveProgress is how far its move's copy has got, while one runs.
	MoveProgress *AppMoveProgress `json:"move_progress,omitempty"`
}

// Copy health (AppCopy.Health); empty when the service has no health check. Swarm replaces a copy
// whose check fails, so a running copy is never unhealthy; AppEventUnhealthy records one that was.
const (
	AppHealthStarting = "starting"
	AppHealthHealthy  = "healthy"
)

// Application event kinds (AppEvent.Kind).
const (
	AppEventStarted   = "started"       // a copy started, other than by a deploy
	AppEventExited    = "exited"        // a copy stopped with an error
	AppEventOOM       = "out-of-memory" // a copy was stopped for using too much memory
	AppEventUnhealthy = "unhealthy"     // a copy's health check failed
	AppEventHealthy   = "healthy"       // a copy's health check passed again
	AppEventRejected  = "rejected"      // a copy could not start
)

// AppEvent is one thing that happened to a copy of an application.
type AppEvent struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Service string    `json:"service,omitempty"`
	HostID  string    `json:"host_id,omitempty"`
	Task    string    `json:"task,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

// AppNetworkState is one attachment as Core sees it.
type AppNetworkState struct {
	NetworkID string `json:"network_id"`
	// Address is the address in use, empty while it has none.
	Address string `json:"address,omitempty"`
	MAC     string `json:"mac"`
	// Detail says why it has no address, or what is wrong with it.
	Detail string `json:"detail,omitempty"`
	// Hosts are the cluster's hosts the network reaches, where the application may move to.
	Hosts []string `json:"hosts,omitempty"`
}

// AppCopy is one running copy of an application: its Swarm task, its service as the Compose file
// names it, and the host it runs on.
type AppCopy struct {
	Task    string               `json:"task"`
	Service string               `json:"service"`
	HostID  string               `json:"host_id"`
	Network *AppContainerNetwork `json:"network,omitempty"`
	// Health is AppHealthStarting or AppHealthHealthy; StartedAt is when the
	// container started; Restarts how many earlier copies in its place stopped since the last deploy.
	Health    string    `json:"health,omitempty"`
	StartedAt time.Time `json:"started_at,omitzero"`
	Restarts  int       `json:"restarts,omitempty"`
}

// AppsHostRequest is the master's peer request that a host bring its own Docker to the cluster's
// applications: started or stopped, in the master's swarm, with the share folders it binds.
type AppsHostRequest struct {
	Enabled bool `json:"enabled"`
	// Advertise is the host's management address, which Swarm uses between hosts.
	Advertise string `json:"advertise,omitempty"`
	// Join, when the host is in no swarm, joins it to the master's.
	Join *AppsJoin `json:"join,omitempty"`
	// SwarmID is the master's swarm: a host in any other swarm leaves it first.
	SwarmID string `json:"swarm_id,omitempty"`
	// Binds are the share folders the host binds, one per application folder.
	Binds []AppsBind `json:"binds,omitempty"`
	// Promote asks a manager host to promote these swarm nodes (a new master that is not one).
	Promote []string `json:"promote,omitempty"`
	// ManagerToken asks a manager host for the token that joins as a manager.
	ManagerToken bool `json:"manager_token,omitempty"`
	// RemoveVolumes removes the host's volumes whose names start with it.
	RemoveVolumes string `json:"remove_volumes,omitempty"`
	// LAN says Links and Leases are complete: the network attachments the host keeps ready and
	// the automatic addresses it holds. Without it the host keeps what it has. The master sets
	// these three for every host while the cluster has applications.
	LAN    bool               `json:"lan,omitempty"`
	Links  []AppsLink         `json:"links,omitempty"`
	Leases []AppsLeaseRequest `json:"leases,omitempty"`
}

// AppsLink is one attachment's links on a host: nxa<Name> with the attachment's hardware
// address, joined to Bridge through nxb<Name>, and the address settings Docker reads for it.
type AppsLink struct {
	Name   string `json:"name"` // protocol.AppLANLink
	Bridge string `json:"bridge"`
	MAC    string `json:"mac"`
	// MTU is the link's MTU; 0 keeps the bridge's own.
	MTU int `json:"mtu,omitempty"`
	// Network names the address settings; empty while an automatic attachment has no address.
	Network string `json:"network,omitempty"`
	Subnet  string `json:"subnet,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Address string `json:"address,omitempty"`
}

// AppsLeaseRequest asks the host to hold one automatic address on a link.
type AppsLeaseRequest struct {
	Link     string `json:"link"`
	Hostname string `json:"hostname"`
	// Requested is the recorded address, asked for again first (with its prefix length).
	Requested string `json:"requested,omitempty"`
}

// AppsLinkStatus says whether one link is ready.
type AppsLinkStatus struct {
	Name  string `json:"name"`
	Ready bool   `json:"ready"`
	Error string `json:"error,omitempty"`
}

// AppsLeaseStatus is the automatic address a host holds on one link.
type AppsLeaseStatus struct {
	Link string `json:"link"`
	// Address is empty while the host has none: none offered yet, or the lease expired.
	Address string    `json:"address,omitempty"`
	Gateway string    `json:"gateway,omitempty"`
	Expires time.Time `json:"expires,omitzero"`
	// Lost says the server refused the address the host held or asked for, or the lease ran out
	// with no server answering: the recorded address is no longer this attachment's.
	Lost  bool   `json:"lost,omitempty"`
	Error string `json:"error,omitempty"`
}

// AppVolumeCopy is what a host read or wrote of one application volume moving between hosts: the
// SHA-256 and length of the archive stream, which the master compares end to end. Tree, set by a
// delta copy that compared contents, sums the whole volume as it is (AppVolumeEntry lines), so the
// master can tell that both hosts hold the same folder.
type AppVolumeCopy struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Tree   string `json:"tree,omitempty"`
}

// AppVolumeEntry is one file, folder or link in an application volume. Path is relative and
// slash-separated, with the volume's own folder as "."; Type is "file", "dir" or "link". SHA256 is
// a file's contents, when asked for. CTime, in nanoseconds, and Inode are a file's on the host that
// listed it, so it can tell a kept file changed since.
type AppVolumeEntry struct {
	Path    string    `json:"path"`
	Type    string    `json:"type"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mtime"`
	Mode    uint32    `json:"mode"`
	UID     int       `json:"uid"`
	GID     int       `json:"gid"`
	Link    string    `json:"link,omitempty"`
	SHA256  string    `json:"sha256,omitempty"`
	CTime   int64     `json:"ctime,omitempty"`
	Inode   uint64    `json:"inode,omitempty"`
}

// AppVolumeListRequest asks a host for the entries of one of its volumes, with each file's SHA-256
// when Hashes is set.
type AppVolumeListRequest struct {
	Volume string `json:"volume"`
	Hashes bool   `json:"hashes,omitempty"`
}

// AppVolumeList is a volume's entries; a volume the host does not have has none.
type AppVolumeList struct {
	Entries []AppVolumeEntry `json:"entries"`
}

// How a delta read decides which files the other host already has (AppVolumeDeltaRequest.Compare).
const (
	AppVolumeCompareMetadata = "metadata" // by size, modification time, mode and owner
	AppVolumeCompareContent  = "content"  // by SHA-256, size, mode and owner
)

// AppVolumeDeltaRequest asks the old host for one volume as a stream that leaves out the contents of
// files List, the new host's entries, already holds. Live reads a volume still in use.
type AppVolumeDeltaRequest struct {
	Volume  string           `json:"volume"`
	Compare string           `json:"compare"`
	Live    bool             `json:"live,omitempty"`
	List    []AppVolumeEntry `json:"list,omitempty"`
}

// AppsPullRequest asks a host to pull images ahead of an application moving to it.
type AppsPullRequest struct {
	Images []string `json:"images"`
}

type AppsJoin struct {
	Token   string `json:"token"`
	Manager string `json:"manager"` // address:port of a manager
}

// AppsBind binds one share folder on a host at /var/lib/nex/apps/binds/<Name>. Name is
// "<application ID>/<variable>"; the folder is Path beneath Directory, the registered directory of
// the storage registration StorageID, which is where Nex keeps its own folders on that share.
type AppsBind struct {
	Name      string `json:"name"`
	StorageID string `json:"storage_id"`
	Directory string `json:"directory,omitempty"`
	Path      string `json:"path"`
}

// AppsHostEngine is a host's answer about its Docker and its place in the swarm.
type AppsHostEngine struct {
	Usage                  *StackUsageSample              `json:"usage,omitempty"`
	ContainerNetworks      map[string]AppContainerNetwork `json:"container_networks,omitempty"`
	ContainerNetworksError string                         `json:"container_networks_error,omitempty"`
	State                  string                         `json:"state"`
	NodeID                 string                         `json:"node_id,omitempty"`
	SwarmID                string                         `json:"swarm_id,omitempty"`
	// Manager says this host is a manager that can act: part of a working majority.
	Manager bool `json:"manager,omitempty"`
	// Running are the stacks with a container still running on this host.
	Running      []string          `json:"running,omitempty"`
	ManagerToken string            `json:"manager_token,omitempty"`
	Error        string            `json:"error,omitempty"`
	Links        []AppsLinkStatus  `json:"links,omitempty"`
	Leases       []AppsLeaseStatus `json:"leases,omitempty"`
}
