// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A management edit can cut off the host. The host rolls back unless it observes
// connectivity and an operator confirms before the deadline. RecoverManagementNetwork
// runs at every agent start so rollback survives power loss without a Controller or browser.
//
// Apply and rollback preserve guest taps on br0 (see applyManagementBridge).
// Host checks read guest VLAN stanzas in interfaces.d. Rendering preserves the
// source line and leaves those stanzas and bridges intact.
//
// Only the installer writes the MAC-bound nexN names in /etc/systemd/network/*.link.
// Renames take effect at boot, too late for rollback, so edits use existing names.

const (
	managementBridge = "br0"
	// Match the installer's first line exactly to recognize a fresh host without a state file.
	managementHeader = "# Nex Core: interface identity is bound by MAC in /etc/systemd/network."
	dhcpcdHeader     = "# Nex Core: only management DHCP owns routes and DNS."
	resolvHeader     = "# Nex Core DNS"

	// Stages of the durable record. A record is never deleted: the last outcome stays
	// readable. They are reported in inventory, so the strings live in protocol.
	managementCancelled  = protocol.ManagementNetworkCancelled
	managementRolledBack = protocol.ManagementNetworkRolledBack

	// ManagementRollbackRequested is the reason recorded when the operator cancels an applied,
	// unconfirmed change: the same restore as the automatic one, asked for early. It is a
	// recorded reason, not an error, and RequestedRollback on the record says so in a field
	// rather than leaving the two apart only by their wording.
	ManagementRollbackRequested = "rolled back at the operator's request"

	// The operator chooses the window per request; these bound it. Too short cannot be confirmed
	// by hand, too long leaves a host unreachable for most of a working day.
	DefaultManagementWindow = 10 * time.Minute
	MinManagementWindow     = 2 * time.Minute
	MaxManagementWindow     = 30 * time.Minute
)

// ErrManagementNetworkConflict marks every refusal that is a conflict rather than bad input:
// a revision mismatch, an action that does not match the recorded stage, or a confirmation the
// host cannot justify. The command and REST layers map it to 409; its text is the wire-visible
// marker the Controller matches, so it is declared once in protocol.
var ErrManagementNetworkConflict = errors.New(protocol.ManagementNetworkConflict)

// etcRoot is "/" on a host; tests point it at a scratch directory so no test can reach the real
// /etc. Commands (ifdown/ifup) are executed through run, whose PATH tests already replace.
var (
	etcRoot = "/"
	// bootIdentity is how every rollback trigger avoids the wall clock, and bridgeAddrs is how
	// a connectivity observation is checked against the management bridge. Both are variables
	// so a test can inject a wrong RTC, a jumped clock or a DHCP lease; nothing else rewrites
	// them.
	bootIdentity = systemBootIdentity
	bridgeAddrs  = systemBridgeAddrs
	managementMu sync.Mutex
)

// The spec and its inventory projection are wire types: they are declared in protocol (the
// Controller decodes both) and aliased here so this package keeps reading as the owner of the
// rules. Name is the on-host interface name (the installer's nexN), MAC binds it, and exactly
// one NIC carries Management.
type (
	ManagementNIC           = protocol.ManagementNIC
	ManagementNetworkSpec   = protocol.ManagementNetworkSpec
	ManagementNetworkStatus = protocol.ManagementNetworkStatus
)

// ManagementNetworkFiles is the rendered (or snapshotted) content of the three files an edit
// touches. A nil field means the file does not exist: rollback removes it again.
type ManagementNetworkFiles struct {
	Interfaces *string `json:"interfaces,omitempty"`
	DHCPCD     *string `json:"dhcpcd,omitempty"`
	Resolv     *string `json:"resolv,omitempty"`
}

// ManagementNetworkRecord is <state-dir>/network/management-network.json: the staged change, the files it
// replaces and the rollback deadline. It is the only durable record of the edit, and it is
// written before /etc is touched so a crash can always be resolved from it.
type ManagementNetworkRecord struct {
	OperationID        string                  `json:"operation_id"`
	StorageGuard       string                  `json:"storage_guard,omitempty"`
	StorageScope       *BondStorageScope       `json:"storage_scope,omitempty"`
	IPv6RaisedLinks    []string                `json:"ipv6_raised_links,omitempty"`
	ApplyIncomplete    bool                    `json:"apply_incomplete,omitempty"`
	BondFinalized      bool                    `json:"bond_finalized,omitempty"`
	BridgeRollbackFrom *managementBridgeConfig `json:"bridge_rollback_from,omitempty"`
	BridgeRestored     bool                    `json:"bridge_restored,omitempty"`
	IPv6CreatedVLANs   []string                `json:"ipv6_created_vlans,omitempty"`
	BondFiles          []managementBondFile    `json:"bond_files,omitempty"`
	BondMutation       *managementBondMutation `json:"bond_mutation,omitempty"`
	Revision           uint64                  `json:"revision"`
	Stage              string                  `json:"stage"`
	Spec               ManagementNetworkSpec   `json:"spec"`
	Previous           *ManagementNetworkFiles `json:"previous,omitempty"`
	WindowSeconds      int                     `json:"window_seconds"`
	Deadline           time.Time               `json:"deadline,omitempty"`
	AppliedAt          time.Time               `json:"applied_at,omitempty"`
	ConfirmedAt        time.Time               `json:"confirmed_at,omitempty"`
	ConnectivityAt     time.Time               `json:"connectivity_at,omitempty"`
	ConnectivityKind   string                  `json:"connectivity_kind,omitempty"`
	Error              string                  `json:"error,omitempty"`
	// BootID and AppliedUptime are what make the rollback triggers independent of the wall
	// clock, which is the one thing a host cut off by its own new configuration may come back
	// without: BootID is /proc/sys/kernel/random/boot_id at apply, so "this host rebooted" is a
	// string comparison and never a timestamp one, and AppliedUptime is /proc/uptime at the
	// same instant, so "the window ran out" is measured inside a single boot. Deadline stays,
	// but only as the wall-clock value an operator is shown. A record written before these
	// fields existed carries neither and falls back to the clock comparisons it was written
	// with; the reason recorded then names the clock as the only remaining measure.
	BootID        string        `json:"boot_id,omitempty"`
	AppliedUptime time.Duration `json:"applied_uptime_ns,omitempty"`
	// RequestedRollback is set when the rollback was the operator's own cancel of an applied
	// change rather than a deadline, a reboot or a failed apply. It is reported, so a
	// Controller can show a deliberate undo as an outcome instead of a failure.
	RequestedRollback bool `json:"requested_rollback,omitempty"`
	// SSHBaseline is the SSH sockets that were open when the change was applied. Only a
	// connection made afterwards is evidence that the new address works.
	SSHBaseline []uint64  `json:"ssh_baseline,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Validation

var (
	managementNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)
)

func ipv4(s string) (uint32, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return 0, false
	}
	b := a.As4()
	return binary.BigEndian.Uint32(b[:]), true
}

// managementCIDR accepts IPv4 prefixes /1 through /32, excluding 0.0.0.0,
// loopback, multicast and reserved addresses. Prefixes shorter than /31
// also exclude the network and broadcast addresses.
func managementCIDR(s string) (ip, mask uint32, ok bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() || p.Bits() < 1 {
		return 0, 0, false
	}
	if ip, ok = ipv4(p.Addr().String()); !ok {
		return 0, 0, false
	}
	mask = ^uint32(0) << (32 - p.Bits())
	ok = ip != 0 && ip>>24 != 127 && ip>>28 < 14
	if p.Bits() < 31 && (ip&^mask == 0 || ip&^mask == ^mask) {
		ok = false
	}
	return ip, mask, ok
}

// ValidateManagementNetworkSpec holds every rule the installer enforces, with a message that
// names the offending interface instead of the installer's single combined sentence.
func ValidateManagementNetworkSpec(spec ManagementNetworkSpec) error {
	if spec.Bond != nil {
		if _, err := managementMutationBinding(spec); err != nil {
			return err
		}
	}
	for _, server := range spec.DNS {
		if _, ok := ipv4(server); !ok {
			return fmt.Errorf("DNS server %q is not an IPv4 address", server)
		}
	}
	names, macs, addresses := map[string]bool{}, map[string]bool{}, map[uint32]bool{}
	management := 0
	ipv6Addresses := map[netip.Addr]bool{}
	for _, nic := range spec.Interfaces {
		switch {
		// managementBridge is the name the render gives the bridge itself, so a NIC called br0
		// would produce two stanzas for one device and an apply that cannot come up.
		case len(nic.Name) > 15 || !managementNamePattern.MatchString(nic.Name) || nic.Name == "lo" || nic.Name == managementBridge:
			return fmt.Errorf("interface name %q is not a usable interface name", nic.Name)
		case names[nic.Name]:
			return fmt.Errorf("interface %s is listed twice", nic.Name)
		}
		if nic.BondID != "" && (!identifier.MatchString(nic.BondID) || (!nic.Management && nic.VLAN == 0 && nic.Mode == "dhcp")) {
			return fmt.Errorf("interface %s needs a valid management bond identity", nic.Name)
		}
		hw, err := net.ParseMAC(nic.MAC)
		if err != nil || !strings.EqualFold(nic.MAC, hw.String()) {
			return fmt.Errorf("interface %s has an invalid MAC address", nic.Name)
		}
		// A multicast (odd first octet) or all-zero address never identifies a NIC.
		if hw[0]&1 != 0 || hw.String() == "00:00:00:00:00:00" {
			return fmt.Errorf("interface %s needs a unicast hardware address", nic.Name)
		}
		mac := hw.String()
		if nic.BridgeMAC != "" {
			bridge, err := net.ParseMAC(nic.BridgeMAC)
			if !nic.Management || err != nil || len(bridge) != 6 || bridge[0]&1 != 0 || bridge.String() == "00:00:00:00:00:00" || bridge.String() != nic.BridgeMAC {
				return fmt.Errorf("interface %s needs a valid management bridge MAC", nic.Name)
			}
		}
		if macs[mac] {
			return fmt.Errorf("MAC address %s is used by two interfaces", mac)
		}
		if nic.VLAN < 0 || nic.VLAN > 4094 {
			return fmt.Errorf("interface %s has VLAN %d outside 0-4094", nic.Name, nic.VLAN)
		}
		names[nic.Name], macs[mac] = true, true
		if nic.IPv6Address != "" {
			prefix, err := netip.ParsePrefix(nic.IPv6Address)
			if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || !prefix.Addr().IsGlobalUnicast() || prefix.Addr().IsLinkLocalUnicast() || prefix.Bits() == 0 {
				return fmt.Errorf("interface %s needs a usable IPv6 address in CIDR form", nic.Name)
			}
			if ipv6Addresses[prefix.Addr()] {
				return fmt.Errorf("IPv6 address %s is used by two interfaces", nic.IPv6Address)
			}
			ipv6Addresses[prefix.Addr()] = true
		}
		switch nic.Mode {
		case "disabled":
			if nic.Management || nic.Address != "" || nic.Gateway != "" || (nic.VLAN != 0 && nic.IPv6Address == "") {
				return fmt.Errorf("disabled interface %s must carry no address, gateway, VLAN or management role", nic.Name)
			}
		case "dhcp":
			if nic.Address != "" || nic.Gateway != "" {
				return fmt.Errorf("interface %s uses DHCP, so it must carry no address or gateway", nic.Name)
			}
		case "static":
			ip, mask, ok := managementCIDR(nic.Address)
			if !ok {
				return fmt.Errorf("interface %s needs a usable IPv4 address in CIDR form, for example 192.0.2.10/24", nic.Name)
			}
			if addresses[ip] {
				return fmt.Errorf("address %s is used by two interfaces", nic.Address)
			}
			addresses[ip] = true
			if nic.Gateway != "" {
				gateway, valid := ipv4(nic.Gateway)
				if !nic.Management || !valid || gateway&mask != ip&mask || gateway == ip ||
					(mask != 0xfffffffe && mask != 0xffffffff && (gateway&^mask == 0 || gateway&^mask == ^mask)) {
					return fmt.Errorf("interface %s needs a gateway inside its own subnet, and only the management interface may have one", nic.Name)
				}
			}
		default:
			return fmt.Errorf("interface %s has unknown mode %q", nic.Name, nic.Mode)
		}
		if nic.Management {
			management++
		}
	}
	if management != 1 {
		return fmt.Errorf("exactly one management interface is required, %d given", management)
	}
	return nil
}

func managementNIC(spec ManagementNetworkSpec) ManagementNIC {
	for _, nic := range spec.Interfaces {
		if nic.Management {
			return nic
		}
	}
	return ManagementNIC{}
}

func managementPort(nic ManagementNIC) string {
	if nic.VLAN == 0 {
		return nic.Name
	}
	return fmt.Sprintf("%s.%d", nic.Name, nic.VLAN)
}

// Rendering

// RenderManagementNetwork follows the format and order in installer/gui/nex-network.c.
// Guests and the host share the management NIC through br0. Other enabled NICs
// use their own logical interfaces and cannot set routes or resolv.conf via DHCP.
func RenderManagementNetwork(spec ManagementNetworkSpec) (ManagementNetworkFiles, error) {
	if err := ValidateManagementNetworkSpec(spec); err != nil {
		return ManagementNetworkFiles{}, err
	}
	// dhcpcd's own request list has no DNS servers; the package dhcpcd.conf adds them and this
	// whole-file render replaces it, so without the line the lease never carries option 6.
	dhcpcd := dhcpcdHeader + "\noption domain_name_servers, domain_name, domain_search\n"
	interfaces := managementHeader + "\n# Nex Core agent adds guest VLAN bridges under interfaces.d.\n" +
		"source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n"
	managementDHCP, customDNS := false, len(spec.DNS) > 0
	for _, nic := range spec.Interfaces {
		port := managementPort(nic)
		logical := port
		if nic.Management {
			logical = managementBridge
		}
		interfaces += fmt.Sprintf("\n# %s (%s)\n", nic.Name, nic.MAC)
		if nic.BondID != "" {
			interfaces += fmt.Sprintf("# nex-bond-id %s\n", nic.BondID)
		}
		if (nic.VLAN != 0 || nic.Management) && nic.BondID == "" {
			interfaces += fmt.Sprintf("iface %s inet manual\n", nic.Name)
		}
		if nic.VLAN != 0 && nic.Management {
			interfaces += fmt.Sprintf("iface %s inet manual\n    vlan-raw-device %s\n", port, nic.Name)
		}
		if nic.Mode == "disabled" && nic.IPv6Address == "" {
			if nic.BondID == "" {
				interfaces += fmt.Sprintf("iface %s inet manual\n", nic.Name)
			}
			continue
		}
		if nic.BondID != "" && !nic.Management && nic.Mode == "disabled" && nic.VLAN == 0 {
			interfaces += fmt.Sprintf("auto %s\niface %s inet6 static\n    address %s\n", logical, logical, nic.IPv6Address)
			continue
		}
		if nic.BondID != "" && !nic.Management && nic.VLAN == 0 {
			interfaces += fmt.Sprintf("# nex-bond-ipv4 %s\n", nic.Address)
			if nic.IPv6Address != "" {
				interfaces += fmt.Sprintf("iface %s inet6 static\n    address %s\n", logical, nic.IPv6Address)
			}
			continue
		}
		mode := nic.Mode
		if mode == "disabled" {
			mode = "manual"
		}
		interfaces += fmt.Sprintf("auto %s\niface %s inet %s\n", logical, logical, mode)
		if nic.Mode == "static" {
			interfaces += fmt.Sprintf("    address %s\n", nic.Address)
			if nic.Gateway != "" {
				interfaces += fmt.Sprintf("    gateway %s\n", nic.Gateway)
			}
		} else if nic.Management {
			managementDHCP = true
			if customDNS {
				dhcpcd += fmt.Sprintf("\ninterface %s\n    nohook resolv.conf\n", logical)
			}
		} else if nic.Mode == "dhcp" {
			dhcpcd += fmt.Sprintf("\ninterface %s\n    nogateway\n    nohook resolv.conf\n", logical)
		}
		if nic.Management {
			bridgeMAC := nic.MAC
			if nic.BridgeMAC != "" {
				bridgeMAC = nic.BridgeMAC
			}
			interfaces += fmt.Sprintf("    bridge_ports %s\n    bridge_stp off\n    bridge_fd 0\n    bridge_hw %s\n", port, bridgeMAC)
		} else if nic.VLAN != 0 {
			interfaces += fmt.Sprintf("    vlan-raw-device %s\n", nic.Name)
		}
		if nic.IPv6Address != "" {
			interfaces += fmt.Sprintf("iface %s inet6 static\n    address %s\n", logical, nic.IPv6Address)
		}
	}
	files := ManagementNetworkFiles{Interfaces: &interfaces, DHCPCD: &dhcpcd}
	// Management DHCP without an override owns resolv.conf; otherwise Nex writes it.
	if !managementDHCP || customDNS {
		resolv := resolvHeader + "\n"
		for _, server := range spec.DNS {
			resolv += "nameserver " + server + "\n"
		}
		files.Resolv = &resolv
	}
	return files, nil
}

// Persistent management record

func managementRecordPath(dir string) string {
	return filepath.Join(dir, "network/management-network.json")
}

func loadManagementRecord(dir string) (*ManagementNetworkRecord, error) {
	b, err := os.ReadFile(managementRecordPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec := &ManagementNetworkRecord{}
	if err := json.Unmarshal(b, rec); err != nil {
		return nil, fmt.Errorf("management network record unreadable: %v", err)
	}
	return rec, nil
}

func saveManagementRecord(dir string, rec *ManagementNetworkRecord) error {
	rec.UpdatedAt = time.Now().UTC()
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	// Before the agent first opens its store, this writer creates network/ itself. The rollback
	// record must survive power loss before /etc changes, so its folder's entry is synced on every
	// save: a retry after a failed sync must not skip it.
	if err := os.MkdirAll(filepath.Dir(managementRecordPath(dir)), 0700); err != nil {
		return err
	}
	if err := syncManagedDir(dir); err != nil {
		return err
	}
	return atomicWrite(managementRecordPath(dir), append(b, '\n'))
}

// Configuration files under /etc

func managementTargets() (interfaces, dhcpcd, resolv string) {
	return filepath.Join(etcRoot, "etc/network/interfaces"),
		filepath.Join(etcRoot, "etc/dhcpcd.conf"),
		filepath.Join(etcRoot, "etc/resolv.conf")
}

// readManagementTarget reads one target file, refusing anything that is not a plain file: a
// symlink or a device would make an atomic rename either escape /etc or silently do nothing.
// A missing file returns nil, which rollback reproduces by removing the file again.
func readManagementTarget(path string) (*string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%s); replace it with a plain file before changing the management network", path, info.Mode().Type())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := string(b)
	return &text, nil
}

// snapshotManagementFiles requires exact Nex headers before Core can overwrite
// /etc/network/interfaces or /etc/dhcpcd.conf. Always save and restore resolv.conf
// without a header check because dhcpcd can own it.
func snapshotManagementFiles() (*ManagementNetworkFiles, error) {
	interfacesPath, dhcpcdPath, resolvPath := managementTargets()
	files := &ManagementNetworkFiles{}
	for _, target := range []struct {
		path, header string
		into         **string
	}{{interfacesPath, managementHeader, &files.Interfaces}, {dhcpcdPath, dhcpcdHeader, &files.DHCPCD}, {resolvPath, "", &files.Resolv}} {
		content, err := readManagementTarget(target.path)
		if err != nil {
			return nil, err
		}
		if target.header != "" {
			if content == nil {
				return nil, fmt.Errorf("%s is missing; Nex Core will not create a management network configuration it cannot prove it rendered", target.path)
			}
			if first, _, _ := strings.Cut(*content, "\n"); first != target.header {
				return nil, fmt.Errorf("%s was not written by Nex Core or the Nex installer; edit it from the host console instead", target.path)
			}
		}
		*target.into = content
	}
	return files, nil
}

// writeManagementFiles replaces the targets through temp file + rename, so a crash leaves each
// file either wholly old or wholly new. A nil field is a file that must not exist.
func writeManagementFiles(files ManagementNetworkFiles) error {
	interfacesPath, dhcpcdPath, resolvPath := managementTargets()
	for _, target := range []struct {
		path    string
		content *string
	}{{interfacesPath, files.Interfaces}, {dhcpcdPath, files.DHCPCD}, {resolvPath, files.Resolv}} {
		if target.content == nil {
			if err := os.Remove(target.path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target.path), 0755); err != nil {
			return err
		}
		if err := AtomicWrite(target.path, []byte(*target.content), 0644); err != nil {
			return fmt.Errorf("write %s: %v", target.path, err)
		}
	}
	return nil
}

// Management bridge

// managementBridgePorts is /sys/class/net/br0/brif: every device currently enslaved to the
// management bridge. Guests on the untagged default network (managed.go DefaultNetworks
// registers one per bridge on a physical port) have their tap devices here, beside the uplink.
func managementBridgePorts() []string {
	entries, err := os.ReadDir(sysNet + managementBridge + "/brif")
	if err != nil {
		return nil
	}
	ports := make([]string, 0, len(entries))
	for _, e := range entries {
		ports = append(ports, e.Name())
	}
	sort.Strings(ports)
	return ports
}

// guestPortsOnManagementBridge is every port of br0 that is not its management uplink: guest
// taps that would lose their networking if the bridge were torn down and rebuilt.
func guestPortsOnManagementBridge(uplink string) []string {
	var guests []string
	for _, port := range managementBridgePorts() {
		if port != uplink {
			guests = append(guests, port)
		}
	}
	return guests
}

// managementBridgeConfig is what a rendered /etc/network/interfaces says br0 must look like.
// It is parsed out of the file rather than built from a spec because rollback's target is the
// previous file, which no spec describes: one parser gives apply and rollback one code path.
type managementBridgeConfig struct {
	Port    string // the single uplink port named by bridge_ports
	MAC     string // bridge_hw
	Method  string // static | dhcp | manual
	Address string
	Gateway string
}

func parseManagementBridge(interfaces string) managementBridgeConfig {
	cfg, inside := managementBridgeConfig{}, false
	for _, line := range strings.Split(interfaces, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch fields[0] {
		case "iface":
			// "iface br0 inet <method>" opens the stanza; any other iface closes it.
			inside = len(fields) >= 4 && fields[1] == managementBridge && fields[2] == "inet"
			if inside {
				cfg.Method = fields[3]
			}
			continue
		case "auto", "allow-hotplug", "source", "source-directory", "mapping":
			inside = false
			continue
		}
		if !inside || len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "address":
			cfg.Address = fields[1]
		case "gateway":
			cfg.Gateway = fields[1]
		case "bridge_ports":
			cfg.Port = fields[1]
		case "bridge_hw":
			cfg.MAC = fields[1]
		}
	}
	return cfg
}

// attachManagementPort makes port a port of br0, creating the 802.1Q sub-interface first when
// the management NIC carries a VLAN. It adds a port; it never removes one it did not add.
func attachManagementPort(ctx context.Context, port string) error {
	if raw, tag, tagged := strings.Cut(port, "."); tagged {
		if !exists(sysNet + raw) {
			return fmt.Errorf("%s does not exist on this host", raw)
		}
		if _, err := run(ctx, "ip", "link", "set", raw, "up"); err != nil {
			return fmt.Errorf("bring up %s: %v", raw, err)
		}
		if !exists(sysNet + port) {
			if _, err := run(ctx, "ip", "link", "add", "link", raw, "name", port, "type", "vlan", "id", tag); err != nil {
				return fmt.Errorf("create %s: %v", port, err)
			}
		}
	} else if !exists(sysNet + port) {
		return fmt.Errorf("%s does not exist on this host", port)
	}
	if _, err := run(ctx, "ip", "link", "set", port, "up"); err != nil {
		return fmt.Errorf("bring up %s: %v", port, err)
	}
	if _, err := run(ctx, "ip", "link", "set", port, "master", managementBridge); err != nil {
		return fmt.Errorf("enslave %s to %s: %v", port, managementBridge, err)
	}
	return nil
}

// applyManagementBridge updates br0 in place for both apply and rollback.
// ifdown deletes the bridge and ifup restores only bridge_ports, leaving guest
// taps disconnected until their domains restart. Use ifup only when br0 is absent.
//
// Keep br0 up while changing the MAC, addresses, default route and DHCP client.
// On an interface or VLAN change, attach the new uplink before detaching only
// the old one. Leave guest ports alone. At boot ifupdown reads the same settings.
func applyManagementBridge(ctx context.Context, want, have managementBridgeConfig) error {
	if !exists(sysNet + managementBridge) {
		if _, err := run(ctx, "ifup", managementBridge); err != nil {
			return fmt.Errorf("bring up %s: %v", managementBridge, err)
		}
		return nil
	}
	if want.Port != "" && want.Port != have.Port {
		if err := attachManagementPort(ctx, want.Port); err != nil {
			return err
		}
		if have.Port != "" && exists(sysNet+have.Port) && master(have.Port) == managementBridge {
			if _, err := run(ctx, "ip", "link", "set", have.Port, "nomaster"); err != nil {
				return fmt.Errorf("detach %s from %s: %v", have.Port, managementBridge, err)
			}
		}
	}
	if want.MAC != "" && !strings.EqualFold(want.MAC, netAttr(managementBridge, "address")) {
		if _, err := run(ctx, "ip", "link", "set", managementBridge, "address", want.MAC); err != nil {
			return fmt.Errorf("set the hardware address of %s: %v", managementBridge, err)
		}
	}
	if _, err := run(ctx, "ip", "link", "set", managementBridge, "up"); err != nil {
		return fmt.Errorf("bring up %s: %v", managementBridge, err)
	}
	if want.Method == "dhcp" {
		if have.Method != "dhcp" && have.Address != "" {
			// A static address left behind would outlive the lease that replaces it.
			if _, err := run(ctx, "ip", "-4", "addr", "flush", "dev", managementBridge); err != nil {
				return fmt.Errorf("clear the addresses of %s: %v", managementBridge, err)
			}
		}
		// dhcpcd is the host's DHCP client (installer/packages.txt); -n rebinds a running one
		// and starts it otherwise, so it re-reads the /etc/dhcpcd.conf just written.
		if _, err := run(ctx, "dhcpcd", "-n", managementBridge); err != nil {
			return fmt.Errorf("start DHCP on %s: %v", managementBridge, err)
		}
		return nil
	}
	if have.Method == "dhcp" {
		// No lease may re-add an address over the static one that replaces it.
		_, _ = run(ctx, "dhcpcd", "-k", managementBridge)
	}
	if want.Address != have.Address {
		if _, err := run(ctx, "ip", "-4", "addr", "flush", "dev", managementBridge); err != nil {
			return fmt.Errorf("clear the addresses of %s: %v", managementBridge, err)
		}
		if want.Address != "" {
			if _, err := run(ctx, "ip", "-4", "addr", "add", want.Address, "dev", managementBridge); err != nil {
				return fmt.Errorf("set %s on %s: %v", want.Address, managementBridge, err)
			}
		}
	}
	switch {
	case want.Gateway != "":
		if _, err := run(ctx, "ip", "-4", "route", "replace", "default", "via", want.Gateway, "dev", managementBridge); err != nil {
			return fmt.Errorf("set the default route via %s: %v", want.Gateway, err)
		}
	case have.Gateway != "":
		_, _ = run(ctx, "ip", "-4", "route", "del", "default", "dev", managementBridge)
	}
	return nil
}

// currentManagementBridge is what br0 is configured as right now, read from the interfaces file
// on disk rather than from the record: it is correct both after a completed file swap and after
// a crash that never performed one.
func currentManagementBridge() managementBridgeConfig {
	interfaces, _, _ := managementTargets()
	content, err := readManagementTarget(interfaces)
	if err != nil || content == nil {
		return managementBridgeConfig{}
	}
	return parseManagementBridge(*content)
}

// ManagementEtcRootForTests points the three management files at root and returns the restore
// function. It exists for the cross-package end-to-end check, where a command the Controller
// queued is executed by the real agent against this engine and must not reach the real /etc;
// production code never calls it.
func ManagementEtcRootForTests(root string) func() {
	managementMu.Lock()
	defer managementMu.Unlock()
	previous := etcRoot
	etcRoot = root
	return func() {
		managementMu.Lock()
		defer managementMu.Unlock()
		etcRoot = previous
	}
}

// ManagementConnectivityForTests records the observation a confirm depends on, bypassing the
// check that the connection carrying it terminated on the management bridge. It exists for the
// cross-package end-to-end checks, which run entirely over loopback and therefore cannot
// produce a connection that terminated anywhere else; production code never calls it, and what
// the check itself accepts and refuses is covered in this package.
func ManagementConnectivityForTests(dir string) error {
	managementMu.Lock()
	defer managementMu.Unlock()
	rec, err := loadManagementRecord(dir)
	if err != nil || rec == nil || rec.Stage != protocol.ManagementNetworkApplied {
		return err
	}
	rec.ConnectivityAt, rec.ConnectivityKind = time.Now().UTC(), "controller-report"
	return saveManagementRecord(dir, rec)
}

func conflictf(format string, args ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, args...), ErrManagementNetworkConflict)
}

// Host network checks

// guestVLANUplinks groups guest bridge ports by uplink. The agent's stanzas in
// /etc/network/interfaces.d persist even if the Controller loses track of a VLAN.
func guestVLANUplinks() map[string][]string {
	dir := filepath.Join(etcRoot, "etc/network/interfaces.d")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	used := map[string][]string{}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "nex-") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "bridge_ports" {
				uplink, _, _ := strings.Cut(fields[1], ".")
				used[uplink] = append(used[uplink], fields[1])
			}
		}
	}
	return used
}

// checkManagementSpecAgainstHost is everything the validator cannot know from the spec alone:
// that the interfaces it names are the ones on this machine, that it does not take a
// registered guest network dark, and that the management uplink can be moved without tearing
// down a bridge guests are attached to. All three are refusals at stage time, where nothing
// has been touched yet, rather than an apply that comes up wrong and self-rolls back.
func checkManagementSpecAgainstHost(spec ManagementNetworkSpec, rendered ManagementNetworkFiles) error {
	for _, nic := range spec.Interfaces {
		if nic.BridgeMAC != "" && !strings.EqualFold(nic.BridgeMAC, netAttr(managementBridge, "address")) {
			return errors.New("the management bridge MAC must match its observed address")
		}
		if spec.Bond != nil && nic.BondID == spec.Bond.Bond.ID {
			continue // The staged mutation verifies this candidate and its physical members.
		}
		if exists(sysNet+nic.Name+"/bonding") && (nic.BondID == "" || netAttr(nic.Name, "ifalias") != "nex-bond:"+nic.BondID) {
			return fmt.Errorf("interface %s is a bond; staged bond management requires an owned bond transaction", nic.Name)
		}
		if nic.BondID != "" && (!exists(sysNet+nic.Name+"/bonding") || netAttr(nic.Name, "ifalias") != "nex-bond:"+nic.BondID) {
			return fmt.Errorf("management bond %s ownership is unavailable", nic.Name)
		}
		if m := master(nic.Name); m != "" && exists(sysNet+m+"/bonding") && (nic.Management || nic.Mode != "disabled" || nic.IPv6Address != "" || nic.VLAN != 0) {
			return fmt.Errorf("interface %s belongs to bond %s and cannot be configured separately", nic.Name, m)
		}
		switch mac := netAttr(nic.Name, "address"); {
		case mac == "":
			return fmt.Errorf("interface %s does not exist on this host", nic.Name)
		case !strings.EqualFold(mac, nic.MAC):
			return fmt.Errorf("interface %s has hardware address %s on this host, not %s; the spec names a different card", nic.Name, mac, nic.MAC)
		}
	}
	guests := guestVLANUplinks()
	for _, nic := range spec.Interfaces {
		ports := guests[nic.Name]
		if len(ports) == 0 {
			continue
		}
		if nic.Mode == "disabled" {
			return fmt.Errorf("interface %s carries registered guest networks (%s) and cannot be disabled; remove those networks first", nic.Name, strings.Join(ports, ", "))
		}
		if port := managementPort(nic); nic.Management {
			for _, guest := range ports {
				if guest == port {
					return fmt.Errorf("%s is already the port of a registered guest network; the management interface cannot share it", port)
				}
			}
		}
	}
	want, have := parseManagementBridge(deref(rendered.Interfaces)), currentManagementBridge()
	if want.Port == have.Port || !exists(sysNet+managementBridge) {
		return nil
	}
	if m := master(want.Port); m != "" && m != managementBridge {
		return fmt.Errorf("%s is already a port of bridge %s; free it before making it the management uplink", want.Port, m)
	}
	if attached := guestPortsOnManagementBridge(have.Port); len(attached) > 0 && have.Port == "" {
		return fmt.Errorf("%s does not record which port uplinks it, and guests are attached to it (%s); moving the management uplink would mean rebuilding the bridge and cutting them off. Change the uplink from the host console, or move those guests first",
			managementBridge, strings.Join(attached, ", "))
	}
	return nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Management change state machine

// verifyManagementBondsLocked checks every management-relevant bond NIC against current authority.
func verifyManagementBondsLocked(ctx context.Context, engine *ManagedEngine, spec ManagementNetworkSpec, desired []protocol.Bond) error {
	js, bad := engine.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	for _, nic := range spec.Interfaces {
		if !managementBondRelevant(nic) {
			continue
		}
		if spec.Bond != nil && nic.BondID == spec.Bond.Bond.ID {
			continue // Its exact signed child permit is held by the admission callback.
		}
		var bond *protocol.Bond
		for i := range desired {
			if desired[i].ID == nic.BondID {
				bond = &desired[i]
				break
			}
		}
		if bond == nil {
			return fmt.Errorf("management bond %s has no current authority", nic.Name)
		}
		hostID := ""
		for _, journal := range js {
			if journal.BondRecord != nil && journal.BondRecord.Local && journal.Command.Bond != nil && journal.Command.Bond.Bond.ID == nic.BondID && journal.BondRecord.Binding.Device == nic.Name && strings.EqualFold(journal.BondRecord.Binding.MAC, nic.MAC) {
				hostID = journal.Command.Bond.HostID
			}
		}
		matched := false
		for _, binding := range bond.Bindings {
			if binding.HostID == hostID && binding.Device == nic.Name && strings.EqualFold(binding.MAC, nic.MAC) {
				matched = true
			}
		}
		if hostID == "" || !matched {
			return fmt.Errorf("management bond %s binding is unavailable", nic.Name)
		}
		status, err := engine.observeManagedBondCurrentLocked(ctx, js, *bond, hostID)
		if err != nil || !status.Usable || status.Device != nic.Name {
			return fmt.Errorf("management bond %s current health is unavailable", nic.Name)
		}
	}
	return nil
}

// StageManagementNetwork validates the spec, snapshots the files it would replace and records
// the intent. It writes nothing into /etc, so a staged change that is never applied costs
// nothing and can be cancelled or simply replaced.
func StageManagementNetwork(dir string, spec ManagementNetworkSpec, operationID string, expectedRevision uint64, window time.Duration) (*ManagementNetworkRecord, error) {
	return StageManagementNetworkAdmitted(context.Background(), dir, spec, operationID, expectedRevision, window, nil)
}

func StageManagementNetworkAdmitted(ctx context.Context, dir string, spec ManagementNetworkSpec, operationID string, expectedRevision uint64, window time.Duration, admit func(ManagementNetworkSpec) ([]protocol.Bond, func(), error)) (*ManagementNetworkRecord, error) {
	engine := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
		return nil, err
	}
	interfacesTarget, _, _ := managementTargets()
	previousMain, _ := os.ReadFile(interfacesTarget)
	admissionSpec := managementBondAdmissionSpec(string(previousMain), spec)
	hasBond := spec.Bond != nil
	for _, nic := range admissionSpec.Interfaces {
		hasBond = hasBond || managementBondRelevant(nic)
	}
	if hasBond {
		lock, err := (&Engine{config: Config{StateDir: engine.stateDir}}).lock(ctx)
		if err != nil {
			return nil, err
		}
		defer unlock(lock)
		if admit == nil {
			return nil, errors.New("management bond authority is unavailable")
		}
		desired, release, err := admit(admissionSpec)
		if err != nil {
			return nil, err
		}
		defer release()
		if err := verifyManagementBondsLocked(ctx, engine, admissionSpec, desired); err != nil {
			return nil, err
		}
	}

	managementMu.Lock()
	defer managementMu.Unlock()
	currentMain, _ := os.ReadFile(interfacesTarget)
	if string(currentMain) != string(previousMain) {
		return nil, conflictf("management configuration changed; retry staging")
	}
	if operationID == "" {
		return nil, errors.New("an operation ID is required")
	}
	if window == 0 {
		window = DefaultManagementWindow
	}
	if window < MinManagementWindow || window > MaxManagementWindow {
		return nil, fmt.Errorf("rollback window must be between %v and %v", MinManagementWindow, MaxManagementWindow)
	}
	rendered, err := RenderManagementNetwork(spec)
	if err != nil {
		return nil, err
	}
	current, err := loadManagementRecord(dir)
	if err != nil {
		return nil, err
	}
	revision := uint64(0)
	if current != nil {
		if current.StorageGuard != "" {
			return nil, conflictf("storage quiescence is still active")
		}
		revision = current.Revision
		if current.OperationID == operationID && current.Stage == protocol.ManagementNetworkStaged {
			// An exact retry of the same staging replays it. The same id carrying a different
			// spec is not a retry at all: answering "succeeded" would report on the recorded
			// change while the operator is looking at the one they just sent.
			if !reflect.DeepEqual(current.Spec, spec) {
				return nil, conflictf("management network change %s is already staged with a different configuration", operationID)
			}
			return current, nil
		}
		if current.Stage == protocol.ManagementNetworkApplied {
			return nil, conflictf("a management network change is already applied and waiting to be confirmed or rolled back")
		}
	}
	if expectedRevision != 0 && expectedRevision != revision {
		return nil, conflictf("management network revision is %d, not %d", revision, expectedRevision)
	}
	if err = checkManagementSpecAgainstHost(spec, rendered); err != nil {
		return nil, err
	}
	previous, err := snapshotManagementFiles()
	if err != nil {
		return nil, err
	}
	if err := preservePrivateTransportBindings(engine, deref(previous.Interfaces), spec); err != nil {
		return nil, err
	}
	mutation, err := snapshotManagementBondMutation(ctx, engine, deref(previous.Interfaces), spec)
	if err != nil {
		return nil, err
	}
	var bondFiles []managementBondFile
	if hasBond || strings.Contains(deref(previous.Interfaces), "# nex-bond-id ") {
		bondFiles, err = snapshotManagementBondFiles(engine, deref(previous.Interfaces), spec)
		if err != nil {
			return nil, err
		}
	}
	rec := &ManagementNetworkRecord{
		OperationID:   operationID,
		Revision:      revision,
		Stage:         protocol.ManagementNetworkStaged,
		Spec:          spec,
		Previous:      previous,
		BondFiles:     bondFiles,
		BondMutation:  mutation,
		WindowSeconds: int(window / time.Second),
	}
	if err := saveManagementRecord(dir, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// ApplyManagementNetwork swaps the files in and bounces the management interface. The record is
// moved to "applied" with its deadline *before* /etc is touched: a crash between the two leaves
// a record that promises a rollback of files that were never changed, which is harmless, while
// the opposite order could leave a host on a new configuration no record knows about.
func ApplyManagementNetwork(ctx context.Context, dir, operationID string) (*ManagementNetworkRecord, error) {
	return ApplyManagementNetworkAdmitted(ctx, dir, operationID, nil)
}

func ApplyManagementNetworkAdmitted(ctx context.Context, dir, operationID string, admit func(ManagementNetworkSpec) ([]protocol.Bond, func(), error)) (*ManagementNetworkRecord, error) {
	pre, err := loadManagementRecord(dir)
	if err != nil {
		return nil, err
	}
	engine := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
		return nil, err
	}
	lock, err := (&Engine{config: Config{StateDir: engine.stateDir}}).lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock(lock)
	hasBond := false
	var desired []protocol.Bond
	admissionSpec := ManagementNetworkSpec{}
	if pre != nil {
		hasBond = pre.Spec.Bond != nil
		previous := ""
		if pre.Previous != nil {
			previous = deref(pre.Previous.Interfaces)
		}
		admissionSpec = managementBondAdmissionSpec(previous, pre.Spec)
		for _, nic := range admissionSpec.Interfaces {
			hasBond = hasBond || managementBondRelevant(nic)
		}
	}
	if hasBond {
		if admit == nil {
			return nil, errors.New("management bond authority is unavailable")
		}
		var release func()
		desired, release, err = admit(admissionSpec)
		if err != nil {
			return nil, err
		}
		defer release()
	}

	managementMu.Lock()
	defer managementMu.Unlock()
	rec, err := loadManagementRecord(dir)
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.OperationID != operationID {
		return nil, conflictf("no management network change is staged as %s", operationID)
	}
	if pre == nil || !reflect.DeepEqual(pre.Spec, rec.Spec) {
		return nil, conflictf("management bond changed; retry the apply")
	}
	if rec.Stage == protocol.ManagementNetworkApplied {
		return rec, nil // the same apply, repeated; the deadline is the one already recorded
	}
	if rec.Stage != protocol.ManagementNetworkStaged {
		return nil, conflictf("management network change %s is %s", operationID, rec.Stage)
	}
	for _, nic := range rec.Spec.Interfaces {
		if managementBondRelevant(nic) && !hasBond {
			return nil, conflictf("management bond changed; retry the apply")
		}
	}
	if hasBond {
		if err := managementBondStoragePrepared(rec); err != nil {
			return nil, err
		}
		if err := verifyManagementBondsLocked(ctx, engine, admissionSpec, desired); err != nil {
			return nil, err
		}
	}
	files, err := RenderManagementNetwork(rec.Spec)
	if err != nil {
		return nil, err
	}
	// The snapshot is what a rollback restores, so it must still be what is on disk.
	current, err := snapshotManagementFiles()
	if err != nil {
		return nil, err
	}
	if !sameManagementFiles(current, rec.Previous) {
		return nil, conflictf("the host network configuration changed since this edit was staged; stage it again")
	}
	if err := preservePrivateTransportBindings(engine, deref(current.Interfaces), rec.Spec); err != nil {
		return nil, err
	}
	// DHCP may replace resolv.conf through its hook, but a host where that hook cannot do so must
	// keep the resolver configuration it already has. A nil render therefore leaves it alone
	// during apply; the snapshot still restores a genuinely absent file on rollback.
	if files.Resolv == nil {
		files.Resolv = current.Resolv
	}
	rec.IPv6CreatedVLANs, rec.IPv6RaisedLinks = nil, nil
	for _, nic := range rec.Spec.Interfaces {
		if !nic.Management && nic.VLAN != 0 && nic.IPv6Address != "" && !exists(sysNet+managementPort(nic)) {
			rec.IPv6CreatedVLANs = append(rec.IPv6CreatedVLANs, managementPort(nic))
			flags, err := strconv.ParseUint(netAttr(nic.Name, "flags"), 0, 32)
			if err != nil {
				return nil, fmt.Errorf("inspect %s link flags: %w", nic.Name, err)
			}
			if flags&1 == 0 && !slices.Contains(rec.IPv6RaisedLinks, nic.Name) {
				rec.IPv6RaisedLinks = append(rec.IPv6RaisedLinks, nic.Name)
			}
		}
	}
	if err := verifyManagementBondApplyOwnership(ctx, engine, rec.BondMutation); err != nil {
		return nil, err
	}
	if m := rec.BondMutation; m != nil && (m.Request.Bond.Mode == "802.3ad" || m.Before != nil && m.Before.Mode == "802.3ad") {
		previous, ok := ParseManagementNetworkSpec(deref(rec.Previous.Interfaces), nil)
		if !ok {
			return nil, errors.New("previous management network is unavailable")
		}
		members := slices.Clone(m.Binding.Members)
		if m.BeforeBinding != nil {
			members = append(members, m.BeforeBinding.Members...)
		}
		if err := verifyIndependentBondRecovery(ctx, previous, rec.Spec, members); err != nil {
			return nil, err
		}
	}
	now := time.Now().UTC()
	rec.Stage, rec.AppliedAt, rec.Deadline, rec.Error = protocol.ManagementNetworkApplied, now, now.Add(time.Duration(rec.WindowSeconds)*time.Second), ""
	rec.ApplyIncomplete = true
	// The clock-free copy of the same deadline. Both are recorded before /etc is touched, so a
	// host that comes back with a wrong RTC still knows whether it rebooted and how much of its
	// window it has spent. Only a boot identity this host can actually read is recorded.
	rec.BootID, rec.AppliedUptime, rec.SSHBaseline = "", 0, sshInodes()
	if id, uptime, ok := bootIdentity(); ok && id != "" {
		rec.BootID, rec.AppliedUptime = id, uptime
	}
	if err := saveManagementRecord(dir, rec); err != nil {
		return nil, err
	}
	if err := createManagementBondCandidate(ctx, rec.BondMutation); err != nil {
		return nil, errors.Join(err, rollbackFailedManagementApply(dir, rec, "the management bond candidate could not be created"))
	}
	have := parseManagementBridge(deref(current.Interfaces))
	if err := writeManagementFiles(files); err != nil {
		return nil, errors.Join(err, rollbackFailedManagementApply(dir, rec, "applying the new configuration failed"))
	}
	if err := applyManagementBondMutation(ctx, engine, rec.BondMutation); err != nil {
		return nil, errors.Join(err, rollbackFailedManagementApply(dir, rec, "the new management bond could not be applied"))
	}
	if err := applyManagementBondFiles(ctx, engine, rec.BondFiles, false); err != nil {
		return nil, errors.Join(err, rollbackFailedManagementApply(dir, rec, "the new bond address could not be applied"))
	}
	if err := applyManagementBridge(ctx, parseManagementBridge(*files.Interfaces), have); err != nil {
		return nil, errors.Join(err, rollbackFailedManagementApply(dir, rec, "the new configuration would not come up"))
	}
	if err := applyManagementIPv6(ctx, deref(current.Interfaces), *files.Interfaces, rec); err != nil {
		return nil, errors.Join(err, rollbackFailedManagementApply(dir, rec, "the new IPv6 configuration would not come up"))
	}
	if err := finalizeManagementBond(engine, rec); err != nil {
		return nil, errors.Join(err, rollbackFailedManagementApply(dir, rec, "the management bond receipt could not be saved"))
	}
	rec.ApplyIncomplete = false
	return rec, saveManagementRecord(dir, rec)
}

func sameManagementFiles(a, b *ManagementNetworkFiles) bool {
	if a == nil || b == nil {
		return a == b
	}
	same := func(x, y *string) bool {
		return (x == nil) == (y == nil) && (x == nil || *x == *y)
	}
	return same(a.Interfaces, b.Interfaces) && same(a.DHCPCD, b.DHCPCD) && same(a.Resolv, b.Resolv)
}

// systemBridgeAddrs is every IPv4 address currently configured on the management bridge. It is
// what "the host was reached over the new configuration" means on a DHCP management interface,
// where the address the spec asks for is whatever the lease gave.
func systemBridgeAddrs() []netip.Addr {
	iface, err := net.InterfaceByName(managementBridge)
	if err != nil {
		return nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range addrs {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, prefix.Addr().Unmap())
		}
	}
	return out
}

// onManagementBridge checks the connection's local address against the configured
// static address or, for DHCP, the addresses currently assigned to br0.
func onManagementBridge(spec ManagementNetworkSpec, local netip.Addr) bool {
	local = local.Unmap()
	if !local.IsValid() || local.IsLoopback() || local.IsUnspecified() {
		return false
	}
	nic := managementNIC(spec)
	if nic.Mode == "static" {
		prefix, err := netip.ParsePrefix(nic.Address)
		return err == nil && prefix.Addr().Unmap() == local
	}
	for _, addr := range bridgeAddrs() {
		if addr.Unmap() == local {
			return true
		}
	}
	return false
}

// ConnectionAddr extracts the IP from a host:port pair. An invalid address,
// including one from a Unix socket, cannot establish connectivity.
func ConnectionAddr(hostPort string) netip.Addr {
	ap, err := netip.ParseAddrPort(hostPort)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// RecordManagementConnectivity accepts an authenticated Controller report, local API
// request or SSH session over the management bridge. Confirmation cancels rollback,
// so a second NIC, loopback or a cached browser tab cannot establish connectivity.
//
// local is the client socket address for reports and the listening address for
// incoming requests. The peer must be on another machine.
func RecordManagementConnectivity(dir, kind string, at time.Time, local, peer netip.Addr) error {
	managementMu.Lock()
	defer managementMu.Unlock()
	switch kind {
	case "controller-report", "local-api", "local-ssh":
	default:
		return fmt.Errorf("unknown connectivity observation %q", kind)
	}
	rec, err := loadManagementRecord(dir)
	if err != nil || rec == nil || rec.Stage != protocol.ManagementNetworkApplied {
		return err
	}
	if at.Before(rec.AppliedAt) || !rec.ConnectivityAt.IsZero() {
		return nil
	}
	if !onManagementBridge(rec.Spec, local) || !peer.IsValid() || peer.Unmap().IsLoopback() || isHostAddress(peer) {
		return nil
	}
	rec.ConnectivityAt, rec.ConnectivityKind = at.UTC(), kind
	return saveManagementRecord(dir, rec)
}

// procNetTCP are the kernel socket tables read for SSH evidence; tests point them at samples.
var procNetTCP = []string{"/proc/net/tcp", "/proc/net/tcp6"}

// hostAddrs is every address assigned to this machine, so that a session opened from the host
// itself to its own new address is never taken for a connection from the network.
var hostAddrs = func() []netip.Addr {
	prefixes, _ := net.InterfaceAddrs()
	var out []netip.Addr
	for _, a := range prefixes {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, prefix.Addr().Unmap())
		}
	}
	return out
}

func isHostAddress(addr netip.Addr) bool {
	return slices.Contains(hostAddrs(), addr.Unmap())
}

const sshPort = 22

// sshConnection is one established connection to the SSH server, from /proc/net/tcp or tcp6.
type sshConnection struct {
	local, peer netip.Addr
	inode       uint64
}

// establishedSSH lists the established connections to port 22. The inode names the socket, so
// a connection that was open before a change is told from one made after it.
func establishedSSH() []sshConnection {
	var out []sshConnection
	for _, path := range procNetTCP {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			// sl local_address rem_address st tx:rx tr:tm retrnsmt uid timeout inode; 01 is ESTABLISHED.
			fields := strings.Fields(line)
			if len(fields) < 10 || fields[3] != "01" {
				continue
			}
			local, localPort, ok := procNetAddr(fields[1])
			peer, _, peerOK := procNetAddr(fields[2])
			inode, err := strconv.ParseUint(fields[9], 10, 64)
			if ok && peerOK && err == nil && localPort == sshPort {
				out = append(out, sshConnection{local, peer, inode})
			}
		}
	}
	return out
}

// sshInodes is the set of SSH sockets open right now.
func sshInodes() []uint64 {
	var out []uint64
	for _, c := range establishedSSH() {
		out = append(out, c.inode)
	}
	return out
}

// ObserveManagementSSH records an SSH connection to the management bridge from another machine,
// the way RecordManagementConnectivity records the other kinds. It is the proof available to an
// operator who has only the host console: they reconnect over SSH to the new address, and the
// host itself sees that the connection terminated there. Only a connection opened after the
// change was applied counts: an already open session proves nothing about the new address.
func ObserveManagementSSH(dir string, at time.Time) error {
	managementMu.Lock()
	rec, err := loadManagementRecord(dir)
	managementMu.Unlock()
	if err != nil || rec == nil || rec.Stage != protocol.ManagementNetworkApplied {
		return err
	}
	for _, c := range establishedSSH() {
		if slices.Contains(rec.SSHBaseline, c.inode) {
			continue
		}
		if err = RecordManagementConnectivity(dir, "local-ssh", at, c.local, c.peer); err != nil {
			return err
		}
	}
	return nil
}

// procNetAddr parses "ADDR:PORT" from /proc/net/tcp or tcp6. The kernel prints an address as
// native-endian 32-bit words, four bytes for IPv4 and four words for IPv6, in hex.
func procNetAddr(s string) (netip.Addr, uint16, bool) {
	host, port, ok := strings.Cut(s, ":")
	p, err := strconv.ParseUint(port, 16, 16)
	if !ok || err != nil || (len(host) != 8 && len(host) != 32) {
		return netip.Addr{}, 0, false
	}
	var raw [16]byte
	for i := range len(host) / 8 {
		word, err := strconv.ParseUint(host[i*8:i*8+8], 16, 32)
		if err != nil {
			return netip.Addr{}, 0, false
		}
		binary.NativeEndian.PutUint32(raw[i*4:], uint32(word))
	}
	if len(host) == 8 {
		return netip.AddrFrom4([4]byte(raw[:4])), uint16(p), true
	}
	return netip.AddrFrom16(raw).Unmap(), uint16(p), true
}

// ManagementAddress is the IPv4 address the host web page is served on: the first one on the
// management bridge. Invalid when the bridge has none.
func ManagementAddress() netip.Addr {
	for _, addr := range bridgeAddrs() {
		if addr.Is4() && !addr.IsLinkLocalUnicast() {
			return addr
		}
	}
	return netip.Addr{}
}

// ConfirmManagementNetwork keeps an applied change. It is refused until the host has observed
// its own connectivity over the new configuration, and after the deadline, when the change has
// been (or is about to be) rolled back.
func ConfirmManagementNetwork(dir, operationID string) (*ManagementNetworkRecord, error) {
	engine := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
		return nil, err
	}
	rec, release, err := lockManagementRecord(context.Background(), engine, dir)
	if err != nil {
		return nil, err
	}
	defer release()
	if rec == nil || rec.OperationID != operationID {
		return nil, conflictf("no management network change is applied as %s", operationID)
	}
	if rec.Stage == protocol.ManagementNetworkConfirmed {
		return rec, finalizeManagementRecordBond(dir, engine, rec)
	}
	if rec.Stage != protocol.ManagementNetworkApplied {
		return nil, conflictf("management network change %s is %s", operationID, rec.Stage)
	}
	if rec.ApplyIncomplete {
		return nil, conflictf("the management network apply was interrupted; the previous configuration is being restored")
	}
	// The same clock-free measure recovery uses, so a confirm can never be accepted for a
	// change the next recovery pass is about to restore.
	if managementRollbackDue(rec) != "" {
		return nil, conflictf("the rollback deadline for %s has passed; the previous configuration is being restored", operationID)
	}
	if rec.ConnectivityAt.IsZero() {
		return nil, conflictf("this host has not yet been reached over an address of %s itself under the new configuration; a Controller report that arrived over another interface, or a local API call from this machine, does not count", managementBridge)
	}
	if err := verifyManagementBondReady(context.Background(), engine, rec); err != nil {
		return nil, err
	}
	rec.Stage, rec.ConfirmedAt, rec.Revision, rec.Previous = protocol.ManagementNetworkConfirmed, time.Now().UTC(), rec.Revision+1, nil
	rec.Deadline = time.Time{}
	if err := saveManagementRecord(dir, rec); err != nil {
		return nil, err
	}
	return rec, finalizeManagementRecordBond(dir, engine, rec)
}

// CancelManagementNetwork undoes a change the operator no longer wants. A staged change is
// discarded, having touched nothing. An applied, unconfirmed change is rolled back at once,
// which is what an operator who can see the new configuration is wrong, and still has a
// connection to say so, needs: strictly safer than waiting the window out, and the same restore
// the deadline would have performed. A confirmed, cancelled or already rolled-back change is a
// conflict: there is nothing left to undo, and saying otherwise would hide a live configuration.
func CancelManagementNetwork(ctx context.Context, dir, operationID string) (*ManagementNetworkRecord, error) {
	engine := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
		return nil, err
	}
	rec, release, err := lockManagementRecord(ctx, engine, dir)
	if err != nil {
		return nil, err
	}
	defer release()
	if rec == nil || rec.OperationID != operationID {
		return nil, conflictf("no management network change is staged as %s", operationID)
	}
	switch rec.Stage {
	case managementCancelled:
		return rec, nil
	case protocol.ManagementNetworkStaged:
		// Staged work never applied the bond child. Finalizing it would write a terminal
		// receipt for that OperationID and poison a later Apply that reuses the same child.
		rec.Stage, rec.Previous, rec.BondMutation, rec.BondFiles = managementCancelled, nil, nil, nil
		if err := saveManagementRecord(dir, rec); err != nil {
			return nil, err
		}
		return rec, nil
	case protocol.ManagementNetworkApplied:
		// The restore itself may cut this host off the Controller, so nothing here depends on
		// reporting the result: rollbackLocked is re-runnable and leaves the record "applied"
		// until the previous configuration is actually back up, so a repeated cancel resumes it.
		rec.RequestedRollback = true
		return rec, rollbackLocked(ctx, dir, rec, ManagementRollbackRequested)
	default:
		return nil, conflictf("management network change %s is %s and cannot be cancelled", operationID, rec.Stage)
	}
}

// RollbackManagementNetwork restores the snapshot and brings the management interface back on
// it. It is safe to run repeatedly and at any time: restoring files that are already correct
// changes nothing, and the record only leaves "applied" once the interface is actually back up,
// so a rollback interrupted half way is retried by the next call instead of being forgotten.
func RollbackManagementNetwork(ctx context.Context, dir, reason string) (*ManagementNetworkRecord, error) {
	engine := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
		return nil, err
	}
	rec, release, err := lockManagementRecord(ctx, engine, dir)
	if err != nil {
		return nil, err
	}
	defer release()
	if rec == nil || rec.Stage != protocol.ManagementNetworkApplied {
		return rec, nil
	}
	return rec, rollbackLocked(ctx, dir, rec, reason)
}

// lockManagementRecord returns the management record with managementMu held. A record that
// carries bond work also gets the managed operations.lock, which is held for whole managed
// operations and must not stall the rollback of an ordinary address change. The lock order
// is operations.lock before managementMu, so the record is peeked, the mutex released, the
// lock taken, and the record loaded again.
func lockManagementRecord(ctx context.Context, engine *ManagedEngine, dir string) (*ManagementNetworkRecord, func(), error) {
	var lock *os.File
	release := func() {
		managementMu.Unlock()
		if lock != nil {
			unlock(lock)
		}
	}
	for {
		managementMu.Lock()
		rec, err := loadManagementRecord(dir)
		if err != nil {
			release()
			return nil, func() {}, err
		}
		appliedWork := rec != nil && rec.Stage == protocol.ManagementNetworkApplied && (rec.BondMutation != nil || len(rec.BondFiles) != 0)
		terminalReceipt := rec != nil && rec.BondMutation != nil && !rec.BondFinalized && (rec.Stage == protocol.ManagementNetworkConfirmed || rec.Stage == managementRolledBack || rec.Stage == managementCancelled)
		if lock != nil || !appliedWork && !terminalReceipt {
			return rec, release, nil
		}
		managementMu.Unlock()
		if lock, err = (&Engine{config: Config{StateDir: engine.stateDir}}).lock(ctx); err != nil {
			lock = nil
			return nil, func() {}, err
		}
	}
}

func rollbackFailedManagementApply(dir string, rec *ManagementNetworkRecord, reason string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return rollbackLocked(ctx, dir, rec, reason)
}

func finalizeManagementRecordBond(dir string, engine *ManagedEngine, rec *ManagementNetworkRecord) error {
	if rec.BondFinalized {
		return nil
	}
	if err := finalizeManagementBond(engine, rec); err != nil {
		return err
	}
	if rec.BondMutation != nil && (rec.Stage == protocol.ManagementNetworkConfirmed || rec.Stage == managementRolledBack || rec.Stage == managementCancelled) {
		rec.BondFinalized = true
		return saveManagementRecord(dir, rec)
	}
	return nil
}

func rollbackLocked(ctx context.Context, dir string, rec *ManagementNetworkRecord, reason string) error {
	if rec.Previous == nil {
		return errors.New("no previous management network configuration was recorded")
	}
	// What the bridge is on right now, read from disk: correct both when the apply completed
	// its file swap and when it crashed before one, where there is nothing to undo.
	have := currentManagementBridge()
	wanted, err := RenderManagementNetwork(rec.Spec)
	if err != nil {
		return err
	}
	if rec.BondMutation != nil {
		engine := NewManaged(filepath.Join(dir, JournalDir))
		current, err := snapshotManagementFiles()
		if err != nil {
			return err
		}
		matches := func(now, old, candidate *string) bool {
			return (now == nil && old == nil || now != nil && old != nil && *now == *old) || (now == nil && candidate == nil || now != nil && candidate != nil && *now == *candidate)
		}
		if !matches(current.Interfaces, rec.Previous.Interfaces, wanted.Interfaces) || !matches(current.DHCPCD, rec.Previous.DHCPCD, wanted.DHCPCD) {
			return errors.New("management network files changed; rollback needs attention")
		}
		if err := verifyManagementBondRollbackOwnership(ctx, engine, rec.BondMutation); err != nil {
			if unidentifiedManagementBondCreation(rec.BondMutation) {
				previous := *rec.Previous
				if !matches(current.Resolv, rec.Previous.Resolv, wanted.Resolv) {
					previous.Resolv = current.Resolv
				}
				if restoreErr := writeManagementFiles(previous); restoreErr != nil {
					rec.Error = "management network settings could not be restored, and Core cannot tell whether it made the new bond; check the host's network on its console"
					return errors.Join(err, restoreErr, saveManagementRecord(dir, rec))
				}
				rec.Error = "management network settings were restored, but Core cannot tell whether it made the new bond; check the host's network"
				return errors.Join(err, saveManagementRecord(dir, rec))
			}
			return err
		}
	}
	if !rec.BridgeRestored && rec.BridgeRollbackFrom == nil {
		rec.BridgeRollbackFrom = &have
		if err := saveManagementRecord(dir, rec); err != nil {
			return err
		}
	}
	if err := writeManagementFiles(*rec.Previous); err != nil {
		rec.Error = reason
		return errors.Join(err, saveManagementRecord(dir, rec))
	}
	if err := applyManagementBondFiles(ctx, NewManaged(filepath.Join(dir, JournalDir)), rec.BondFiles, true); err != nil {
		rec.Error = reason
		return errors.Join(err, saveManagementRecord(dir, rec))
	}
	bondErr := rollbackManagementBondMutation(ctx, NewManaged(filepath.Join(dir, JournalDir)), rec.BondMutation)
	if bondErr == nil {
		if !rec.BridgeRestored {
			if err := applyManagementBridge(ctx, parseManagementBridge(deref(rec.Previous.Interfaces)), *rec.BridgeRollbackFrom); err != nil {
				// The files are already back; only the interface reconfiguration is outstanding, and
				// the record stays "applied" so the next recovery pass retries exactly this step.
				rec.Error = reason
				return errors.Join(err, saveManagementRecord(dir, rec))
			}
			rec.BridgeRestored = true
			if err := saveManagementRecord(dir, rec); err != nil {
				return err
			}
		}
		if m := rec.BondMutation; m != nil && m.Before != nil && m.CandidatePortCreated && m.CandidatePort != m.Bridge.Port && exists(sysNet+m.CandidatePort) {
			if master(m.CandidatePort) != "" {
				return errors.New("candidate management VLAN is still in use")
			}
			if !managementCandidateOwned(ctx, m) {
				return errors.New("candidate management VLAN ownership changed")
			}
			if err := managementBondIP(ctx, "link", "delete", "dev", m.CandidatePort); err != nil {
				return err
			}
		}
	}
	// /etc is already restored; keep peeling the live IPv6 path even when bond undo fails so a
	// half-finished rollback does not leave the new addresses (or created VLANs) behind.
	ipv6Err := applyManagementIPv6(ctx, deref(wanted.Interfaces), deref(rec.Previous.Interfaces), nil)
	cleanupErr := cleanupManagementIPv6VLANs(ctx, rec)
	if cleanupErr == nil {
		cleanupErr = restoreManagementIPv6Links(ctx, rec)
	}
	if bondErr != nil || ipv6Err != nil || cleanupErr != nil {
		rec.Error = reason
		return errors.Join(bondErr, ipv6Err, cleanupErr, saveManagementRecord(dir, rec))
	}
	rec.Stage, rec.Error, rec.Deadline = managementRolledBack, reason, time.Time{}
	if err := saveManagementRecord(dir, rec); err != nil {
		return err
	}
	return finalizeManagementRecordBond(dir, NewManaged(filepath.Join(dir, JournalDir)), rec)
}

// RecoverManagementNetwork is called unconditionally when the agent starts, and again on every
// probe tick, which is the in-process deadline timer. It rolls back an applied, unconfirmed
// change when the deadline has passed, and also when the host has restarted since the apply:
// a reboot is not evidence that the new configuration works, the operator's window was spent
// while the host was down, and the previous configuration is the one known to work. Within the
// window, with no reboot, it leaves the change alone so the operator can still confirm it.
func RecoverManagementNetwork(ctx context.Context, dir string) (*ManagementNetworkRecord, error) {
	engine := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
		return nil, err
	}
	rec, release, err := lockManagementRecord(ctx, engine, dir)
	if err != nil {
		return nil, err
	}
	defer release()
	if rec == nil {
		return nil, nil
	}
	if rec.Stage != protocol.ManagementNetworkApplied {
		return rec, finalizeManagementRecordBond(dir, engine, rec)
	}
	if rec.ApplyIncomplete {
		return rec, rollbackLocked(ctx, dir, rec, "the management network apply was interrupted")
	}
	if reason := managementRollbackDue(rec); reason != "" {
		return rec, rollbackLocked(ctx, dir, rec, reason)
	}
	return rec, nil
}

const (
	managementDeadlineReason = "the change was not confirmed before the rollback deadline"
	managementRebootReason   = "the host restarted before the change was confirmed"
)

// managementRollbackDue prefers boot ID and uptime because a network change can
// cut off NTP and leave the hardware clock behind the apply time on reboot.
// A changed boot ID triggers rollback regardless of wall time. Within one boot,
// /proc/uptime counts suspend time toward the confirmation window.
// The displayed deadline is a fallback when boot ID or uptime is unavailable.
func managementRollbackDue(rec *ManagementNetworkRecord) string {
	if rec.BridgeRollbackFrom != nil {
		if rec.Error != "" {
			return rec.Error
		}
		return "the management network rollback was interrupted"
	}
	id, uptime, ok := bootIdentity()
	if rec.BootID != "" && id != "" {
		if id != rec.BootID {
			return managementRebootReason
		}
		if ok {
			if uptime-rec.AppliedUptime >= time.Duration(rec.WindowSeconds)*time.Second {
				return managementDeadlineReason
			}
			return ""
		}
		// Same boot, but no elapsed time to measure it with: the clock below is all that is left.
	}
	if ok && id == "" && !rec.AppliedAt.IsZero() && time.Now().Add(-uptime).After(rec.AppliedAt) {
		return managementRebootReason
	}
	if !rec.Deadline.IsZero() && time.Now().After(rec.Deadline) {
		return managementDeadlineReason
	}
	return ""
}

// managementNICComment matches the section headers both the installer and the renderer write:
// "# nex0 (52:54:00:12:34:56)" or "# enp1s0 (52:54:00:12:34:56) -> nex0".
var managementNICComment = regexp.MustCompile(`(?i)^#\s+(\S+)\s+\(([0-9a-f:]+)\)(?:\s*->\s*(\S+))?\s*$`)

// ParseManagementNetworkSpec recovers a ManagementNetworkSpec from Nex-rendered interfaces and
// resolv.conf content. interfaces must begin with managementHeader; otherwise ok is false and
// the files are treated as foreign. A nil resolv yields an empty DNS list.
func ParseManagementNetworkSpec(interfaces string, resolv *string) (ManagementNetworkSpec, bool) {
	if !strings.HasPrefix(interfaces, managementHeader) {
		return ManagementNetworkSpec{}, false
	}
	bridge := parseManagementBridge(interfaces)
	if bridge.Port == "" || (bridge.Method != "static" && bridge.Method != "dhcp") {
		return ManagementNetworkSpec{}, false
	}
	mgmtName, vlan := bridge.Port, 0
	if raw, tag, tagged := strings.Cut(bridge.Port, "."); tagged {
		mgmtName, vlan = raw, 0
		if n, err := fmt.Sscanf(tag, "%d", &vlan); n != 1 || err != nil || vlan < 1 || vlan > 4094 {
			return ManagementNetworkSpec{}, false
		}
	}
	type pending struct {
		name, mac string
		body      string
	}
	var sections []pending
	var cur *pending
	for _, line := range strings.Split(interfaces, "\n") {
		if m := managementNICComment.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			name := m[1]
			if m[3] != "" {
				name = m[3]
			}
			hw, err := net.ParseMAC(m[2])
			if err != nil {
				continue
			}
			sections = append(sections, pending{name: name, mac: hw.String()})
			cur = &sections[len(sections)-1]
			continue
		}
		if cur != nil {
			cur.body += line + "\n"
		}
	}
	byName := map[string]ManagementNIC{}
	for _, sec := range sections {
		nic := ManagementNIC{Name: sec.name, MAC: sec.mac, Mode: "disabled"}
		for _, line := range strings.Split(sec.body, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 3 && fields[0] == "#" && fields[1] == "nex-bond-id" {
				nic.BondID = fields[2]
			}
		}
		logical := sec.name
		if sec.name == mgmtName {
			logical = managementBridge
		}
		for _, line := range strings.Split(sec.body, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && fields[0] == "iface" && (fields[2] == "inet" || fields[2] == "inet6") {
				if raw, tag, ok := strings.Cut(fields[1], "."); ok && raw == sec.name {
					if _, err := fmt.Sscanf(tag, "%d", &nic.VLAN); err == nil {
						logical = fields[1]
					}
				} else if len(fields) == 4 && fields[2] == "inet6" && fields[3] == "static" {
					logical = fields[1]
				}
			} else if len(fields) == 2 && fields[0] == "address" && strings.Contains(fields[1], ":") {
				nic.IPv6Address = fields[1]
			}
		}
		if sec.name == mgmtName {
			nic.Mode, nic.Management, nic.VLAN = bridge.Method, true, vlan
			if bridge.MAC != "" && !strings.EqualFold(bridge.MAC, nic.MAC) {
				nic.BridgeMAC = bridge.MAC
			}
			if bridge.Method == "static" {
				nic.Address, nic.Gateway = bridge.Address, bridge.Gateway
			}
			if nic.MAC == "" && bridge.MAC != "" {
				if hw, err := net.ParseMAC(bridge.MAC); err == nil {
					nic.MAC = hw.String()
				}
			}
			byName[nic.Name] = nic
			continue
		}
		mode := secondaryIfaceMode(sec.body, logical)
		nic.Mode = mode
		if mode == "static" {
			nic.Address, nic.Gateway = secondaryIfaceAddress(sec.body, logical)
			if nic.Gateway != "" {
				// Only the management interface may carry a gateway.
				nic.Gateway = ""
			}
		}
		if nic.BondID != "" && nic.VLAN == 0 {
			for _, line := range strings.Split(sec.body, "\n") {
				if address, ok := strings.CutPrefix(strings.TrimSpace(line), "# nex-bond-ipv4 "); ok {
					nic.Mode, nic.Address = "static", address
				}
			}
		}
		byName[nic.Name] = nic
	}
	if _, ok := byName[mgmtName]; !ok {
		mac := bridge.MAC
		if hw, err := net.ParseMAC(mac); err == nil {
			mac = hw.String()
		}
		byName[mgmtName] = ManagementNIC{Name: mgmtName, MAC: mac, Mode: bridge.Method, VLAN: vlan, Address: bridge.Address, Gateway: bridge.Gateway, Management: true}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	spec := ManagementNetworkSpec{Interfaces: make([]ManagementNIC, 0, len(names))}
	for _, name := range names {
		spec.Interfaces = append(spec.Interfaces, byName[name])
	}
	if resolv != nil && (strings.HasPrefix(*resolv, resolvHeader) || strings.HasPrefix(*resolv, "# Nex Core installer DNS")) {
		for _, line := range strings.Split(*resolv, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "nameserver" {
				if _, ok := ipv4(fields[1]); ok {
					spec.DNS = append(spec.DNS, fields[1])
				}
			}
		}
	}
	if err := ValidateManagementNetworkSpec(spec); err != nil {
		return ManagementNetworkSpec{}, false
	}
	return spec, true
}

func secondaryIfaceMode(body, name string) string {
	mode, auto := "disabled", false
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch fields[0] {
		case "auto", "allow-hotplug":
			if len(fields) >= 2 && fields[1] == name {
				auto = true
			}
		case "iface":
			if len(fields) >= 4 && fields[1] == name && fields[2] == "inet" {
				switch fields[3] {
				case "dhcp", "static":
					mode = fields[3]
				case "manual":
					mode = "disabled"
				}
			}
		}
	}
	if mode != "disabled" && !auto {
		// A static/dhcp stanza without auto is not brought up; treat as disabled.
		return "disabled"
	}
	return mode
}

func secondaryIfaceAddress(body, name string) (address, gateway string) {
	inside := false
	for _, line := range strings.Split(body, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch fields[0] {
		case "iface":
			inside = len(fields) >= 4 && fields[1] == name && fields[2] == "inet"
			continue
		case "auto", "allow-hotplug", "source", "source-directory", "mapping":
			inside = false
			continue
		}
		if !inside || len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "address":
			address = fields[1]
		case "gateway":
			gateway = fields[1]
		}
	}
	return address, gateway
}

// currentManagementNetworkSpec is the on-disk configuration parsed for inventory. It returns
// ok=false when the files are foreign or incomplete; callers then omit Current rather than
// inventing one.
func currentManagementNetworkSpec() (ManagementNetworkSpec, bool) {
	interfacesPath, _, resolvPath := managementTargets()
	interfaces, err := readManagementTarget(interfacesPath)
	if err != nil || interfaces == nil {
		return ManagementNetworkSpec{}, false
	}
	resolv, err := readManagementTarget(resolvPath)
	if err != nil {
		resolv = nil
	}
	return ParseManagementNetworkSpec(*interfaces, resolv)
}

// ReadManagementNetworkStatus reports the remaining confirmation window and,
// when Nex manages the files on disk, the live configuration before staging.
func ReadManagementNetworkStatus(dir string) (*ManagementNetworkStatus, error) {
	managementMu.Lock()
	defer managementMu.Unlock()
	rec, err := loadManagementRecord(dir)
	if err != nil {
		return nil, err
	}
	current, hasCurrent := currentManagementNetworkSpec()
	if rec == nil {
		if !hasCurrent {
			return nil, nil
		}
		return &ManagementNetworkStatus{
			Revision: 0, Stage: protocol.ManagementNetworkNone, Current: &current, ObservedGateway: observedManagementGateway("/proc/net/route"), ObservedAt: time.Now().UTC(),
		}, nil
	}
	status := &ManagementNetworkStatus{
		Revision: rec.Revision, Stage: rec.Stage, OperationID: rec.OperationID, WindowSeconds: rec.WindowSeconds,
		Spec: &rec.Spec, Deadline: rec.Deadline, LastError: rec.Error, RequestedRollback: rec.RequestedRollback,
		ObservedGateway: observedManagementGateway("/proc/net/route"),
		ObservedAt:      time.Now().UTC(),
	}
	if hasCurrent {
		status.Current = &current
	}
	if rec.Stage == protocol.ManagementNetworkApplied {
		// What is left of the window, measured the way the rollback measures it, so the
		// countdown an operator watches cannot disagree with the trigger.
		remaining := time.Until(rec.Deadline)
		if id, uptime, ok := bootIdentity(); ok && id != "" && id == rec.BootID {
			remaining = time.Duration(rec.WindowSeconds)*time.Second - (uptime - rec.AppliedUptime)
		}
		if remaining > 0 {
			status.SecondsRemaining = int(remaining / time.Second)
		}
	}
	return status, nil
}

func observedManagementGateway(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || fields[0] != managementBridge || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 16)
		if err != nil || flags&3 != 3 {
			continue
		}
		value, err := strconv.ParseUint(fields[2], 16, 32)
		if err == nil && value != 0 {
			return netip.AddrFrom4([4]byte{byte(value), byte(value >> 8), byte(value >> 16), byte(value >> 24)}).String()
		}
	}
	_ = scanner.Err() // a read error reads as unset, like a missing entry
	return ""
}

// readKernelBootID reads and validates the kernel boot identity shared by management-network
// rollback and cluster VM start admission.
func readKernelBootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", errors.New("local boot identity is unavailable")
	}
	id := strings.TrimSpace(string(b))
	if !uuidPattern.MatchString(id) {
		return "", errors.New("local boot identity is unavailable")
	}
	return id, nil
}

// systemBootIdentity reads the kernel's boot identity, which is what lets every rollback
// trigger avoid the wall clock. /proc/sys/kernel/random/boot_id is regenerated on each boot and
// is only ever compared for equality. /proc/uptime measures elapsed time inside this boot; it
// counts time spent suspended, so a suspended host spends its rollback window. An unreadable
// boot id yields "", an unreadable uptime yields ok=false, and each falls back to the recorded
// wall-clock deadline, which is the only measure left.
func systemBootIdentity() (id string, uptime time.Duration, ok bool) {
	if bootID, err := readKernelBootID(); err == nil {
		id = bootID
	}
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return id, 0, false
	}
	field, _, _ := strings.Cut(string(b), " ")
	seconds, err := time.ParseDuration(field + "s")
	if err != nil {
		return id, 0, false
	}
	return id, seconds, true
}

// preservePrivateTransportBindings prevents a management edit from changing a local
// interface carrying an applied or unresolved private-network transport.
func preservePrivateTransportBindings(engine *ManagedEngine, current string, desired ManagementNetworkSpec) error {
	js, bad := engine.readable()
	if len(bad) != 0 {
		return ErrManagedJournalIncomplete
	}
	networks, err := privateNetworksForApply(js)
	if err != nil {
		return err
	}
	return validateManagementPrivateChanges(networks, current, desired)
}

func validateManagementPrivateChanges(networks []protocol.NetworkRegistration, current string, desired ManagementNetworkSpec) error {
	old, ok := ParseManagementNetworkSpec(current, nil)
	if !ok && len(networks) != 0 {
		return errors.New("private transport configuration is not known")
	}
	for _, network := range networks {
		if network.Private == nil {
			continue
		}
		for _, binding := range network.Private.Bindings {
			if binding.HostID != network.HostID {
				continue
			}
			matches := func(nic ManagementNIC) bool {
				logical := managementPort(nic)
				if nic.Management {
					logical = managementBridge
				}
				return logical == binding.Interface || nic.Name == binding.Interface
			}
			controlled := false
			for _, nic := range desired.Interfaces {
				controlled = controlled || matches(nic)
			}
			for _, nic := range old.Interfaces {
				controlled = controlled || matches(nic)
			}
			if !controlled {
				continue
			}
			if !ok {
				return errors.New("private transport configuration is not known")
			}
			found := false
			for _, before := range old.Interfaces {
				if !matches(before) {
					continue
				}
				for _, after := range desired.Interfaces {
					if reflect.DeepEqual(before, after) {
						found = true
					}
				}
			}
			if !found {
				return fmt.Errorf("interface %s carries a private network transport; change its binding first", binding.Interface)
			}

		}
	}
	return nil
}
