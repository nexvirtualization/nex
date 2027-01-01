// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Network attachments: an application's own address on a cluster network, as a VM NIC has. The
// operator's choice is AppSettings.Networks and an automatic address's lease Application.Leases,
// both in the master's applications record; everything else here is derived from them and from the
// master's network records, so a promoted master or a fresh Controller rebuilds it all.
//
// For each attachment the master works out, on each host the application may run on, the bridge
// the network has there and the host's links (vmhost/apps_lan_host.go), and from the address the
// names of the config-only and swarm networks Docker uses. The names carry a fingerprint of the
// address settings, so a change is a new network: the application is deployed on it, its old copy
// stopping first, and the old networks are removed once nothing uses them.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// appsMainBridge is every host's management bridge, which carries its main untagged network.
const appsMainBridge = "br0"

// appsLANName matches the swarm and config-only networks Core makes for attachments.
var appsLANName = regexp.MustCompile(`^nex-[0-9a-f]{12}-[0-9]-[0-9a-f]{8}(-c)?$`)

// appsMainPrefix is the IPv4 range of the master's main network. Tests replace it.
var appsMainPrefix = func() (netip.Prefix, bool) {
	iface, err := net.InterfaceByName(appsMainBridge)
	if err != nil {
		return netip.Prefix{}, false
	}
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
			ones, _ := n.Mask.Size()
			addr, _ := netip.AddrFromSlice(n.IP.To4())
			return netip.PrefixFrom(addr, ones).Masked(), true
		}
	}
	return netip.Prefix{}, false
}

// appsLANNetworks lists the networks an application can be attached to, from the master's own
// records: its cluster VLAN, private and shared network registrations, each with the hosts it reaches, and
// the hosts' management network, which reaches every host whose management address is in the
// master's range. Only applications already attached to the management network keep it; the
// form does not offer it. It returns each registration by ID too; the management network has none.
func appsLANNetworks(s *Store, membership protocol.ClusterMembership) ([]apps.LANFacts, map[string]protocol.NetworkRegistration) {
	master := s.State.HostID
	hosts := appsMemberHosts(membership)
	regs := map[string]protocol.NetworkRegistration{}
	networks, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	var out []apps.LANFacts
	prefix, known := appsMainPrefix()
	var reserved []string
	if known || slices.ContainsFunc(networks, func(n protocol.NetworkRegistration) bool {
		return appsUsesManagementBridge(n.Bridges)
	}) {
		addresses := appsAddresses(membership)
		reachable := []string{}
		for _, h := range hosts {
			if a, err := netip.ParseAddr(addresses[h]); err == nil && a.Is4() {
				reserved = append(reserved, a.String())
				if prefix.Contains(a) {
					reachable = append(reachable, h)
				}
			}
		}
		if known {
			main := protocol.AppFormNetwork{ID: protocol.AppMainLAN, Name: "Host management network", Kind: "lan", Hosts: reachable, Prefix: prefix.String()}
			out = append(out, apps.LANFacts{AppFormNetwork: main, Management: true, Avoid: reserved})
		}
	}
	slices.SortFunc(networks, func(a, b protocol.NetworkRegistration) int { return strings.Compare(a.Name, b.Name) })
	for _, n := range networks {
		if !protocol.IsClusterSharedNetwork(n) || n.Tombstone || n.ClusterID != membership.ClusterID {
			continue
		}
		f := apps.LANFacts{AppFormNetwork: protocol.AppFormNetwork{ID: n.ID, Name: n.Name, Kind: n.Kind, Hosts: []string{}}}
		if appsUsesManagementBridge(n.Bridges) {
			f.Management, f.Avoid = true, reserved
		}
		for _, h := range hosts {
			if appsLANBridge(&n, h, master) != "" {
				f.Hosts = append(f.Hosts, h)
			}
		}
		regs[n.ID] = n
		out = append(out, f)
	}
	return out, regs
}

func appsUsesManagementBridge(rows []protocol.HostBridge) bool {
	return slices.ContainsFunc(rows, func(row protocol.HostBridge) bool { return row.Bridge == appsMainBridge })
}

// Adding br0 can put an existing application on the management LAN without an application edit.
func appsManagementBridgeRefusal(m protocol.ClusterMembership, networks []protocol.NetworkRegistration, id string, changed []protocol.HostBridge) error {
	if m.Apps == nil || !appsUsesManagementBridge(changed) {
		return nil
	}
	all := appsConnectionPeers(*m.Apps)
	joining := map[string]string{}
	for _, app := range all {
		if ip, _, ok := strings.Cut(appsAddressOn(app, id), "/"); ok {
			joining[ip] = app.Settings.Name
		}
	}
	if len(joining) == 0 {
		return nil
	}
	addresses := appsAddresses(m)
	for _, host := range appsMemberHosts(m) {
		if ip := addresses[host]; joining[ip] != "" {
			return fmt.Errorf("application %s uses %s, a host's own address on the management network", joining[ip], ip)
		}
	}
	aliases := []string{protocol.AppMainLAN}
	for _, n := range networks {
		if n.ID != id && !n.Tombstone && n.ClusterID == m.ClusterID && appsUsesManagementBridge(n.Bridges) {
			aliases = append(aliases, n.ID)
		}
	}
	for _, app := range all {
		for _, alias := range aliases {
			ip, _, _ := strings.Cut(appsAddressOn(app, alias), "/")
			if joining[ip] != "" {
				return fmt.Errorf("application %s uses %s, already used by %s on the management network", joining[ip], ip, app.Settings.Name)
			}
		}
	}
	return nil
}

// appsLANBridge is the bridge a network has on a host, "" when it does not reach that host. A nil
// registration is the main network.
func appsLANBridge(n *protocol.NetworkRegistration, host, master string) string {
	switch {
	case n == nil:
		return appsMainBridge
	case n.Kind == "private":
		if n.Private != nil && slices.ContainsFunc(n.Private.Bindings, func(b protocol.PrivateBinding) bool { return b.HostID == host && b.Interface != "" }) {
			bridge, _ := vmhost.PrivateNetworkDevices(n.ID)
			return bridge
		}
	case n.Kind == "shared":
		return protocol.LocalBridge(*n, host)
	default:
		if uplink := protocol.LocalUplink(*n, host, master); uplink != "" {
			return protocol.GuestBridge(uplink, n.VLAN)
		}
	}
	return ""
}

// appsOnMainLAN reports settings attached to the hosts' management network.
func appsOnMainLAN(s protocol.AppSettings) bool {
	return slices.ContainsFunc(s.Networks, func(n protocol.AppNetwork) bool { return n.NetworkID == protocol.AppMainLAN })
}

// appsMainLANProblem refuses a new attachment to the hosts' management network: applications
// attach to cluster networks or use Docker's. An application already attached keeps it.
func appsMainLANProblem(settings, previous protocol.AppSettings) string {
	if appsOnMainLAN(settings) && !appsOnMainLAN(previous) {
		return "Applications can no longer be attached to the host management network; choose a cluster network or Docker."
	}
	return ""
}

// appsUsedAddresses records, on each network, the addresses applications other than exceptID
// have: fixed ones and recorded leases.
func appsUsedAddresses(networks []apps.LANFacts, a protocol.ClusterApps, exceptID string) {
	// Older applications and shared networks can name the same LAN by different IDs.
	aliases := map[string]string{}
	for _, n := range networks {
		if n.Management {
			aliases[n.ID] = protocol.AppMainLAN
		}
	}
	used := map[string][]string{}
	for _, app := range appsConnectionPeers(a) {
		if app.ID == exceptID {
			for _, lease := range app.Leases {
				for i := range networks {
					if networks[i].ID == lease.NetworkID {
						networks[i].Lease = lease.Address
					}
				}
			}
			continue
		}
		for _, n := range app.Settings.Networks {
			if address := appsAddressOn(app, n.NetworkID); address != "" {
				id := cmp.Or(aliases[n.NetworkID], n.NetworkID)
				used[id] = append(used[id], address)
			}
		}
	}
	for i, n := range networks {
		networks[i].Used = used[cmp.Or(aliases[n.ID], n.ID)]
	}
}

// appsAddressOn is the address, with its prefix length, an application has on a network: its
// fixed address or its recorded lease; "" when it has none.
func appsAddressOn(app protocol.Application, networkID string) string {
	address, _ := appsAddressing(app, networkID)
	return address
}

// appsAddressing is an attachment's address and gateway, "" when it has none yet.
func appsAddressing(app protocol.Application, networkID string) (address, gateway string) {
	i := slices.IndexFunc(app.Settings.Networks, func(n protocol.AppNetwork) bool { return n.NetworkID == networkID })
	if i < 0 {
		return "", ""
	}
	n := app.Settings.Networks[i]
	primary := app.Settings.PrimaryNetwork
	if n.Mode == protocol.AppNetworkStatic {
		if primary != "" && primary != networkID {
			return n.Address, ""
		}
		return n.Address, n.Gateway
	}
	j := slices.IndexFunc(app.Leases, func(l protocol.AppLease) bool { return l.NetworkID == networkID })
	if j < 0 {
		return "", ""
	}
	if n.NoGateway || primary != "" && primary != networkID {
		return app.Leases[j].Address, ""
	}
	return app.Leases[j].Address, app.Leases[j].Gateway
}

// appsAttachment is one network attachment as the master deploys it.
type appsAttachment struct {
	network protocol.AppNetwork
	reg     *protocol.NetworkRegistration // nil for the main network
	// link is the host links without their bridge, which differs by host.
	link protocol.AppsLink
	// swarm is the swarm network's name, "" while the attachment has no address, or while a
	// primary network's lease has no gateway.
	swarm string
}

// appsAttachments works out an application's attachments. A network the master no longer has
// gives no attachment; admission refuses it and the cluster refuses removing a network in use.
func appsAttachments(app protocol.Application, regs map[string]protocol.NetworkRegistration) []appsAttachment {
	var out []appsAttachment
	for i, n := range app.Settings.Networks {
		a := appsAttachment{network: n}
		if n.NetworkID != protocol.AppMainLAN {
			reg, ok := regs[n.NetworkID]
			if !ok {
				out = append(out, a)
				continue
			}
			a.reg = &reg
		}
		a.link = protocol.AppsLink{Name: protocol.AppLANLink(app.ID, n.NetworkID), MAC: protocol.AppLANMAC(app.ID, n.NetworkID)}
		if a.reg != nil && a.reg.Kind == "private" && a.reg.Private != nil {
			a.link.MTU = a.reg.Private.MTU
		}
		// A primary network whose lease has no gateway waits; it never falls back to host egress.
		if address, gateway := appsAddressing(app, n.NetworkID); address != "" && (gateway != "" || n.NetworkID != app.Settings.PrimaryNetwork) {
			p, err := netip.ParsePrefix(address)
			if err != nil {
				out = append(out, a)
				continue
			}
			sum := sha256.Sum256([]byte(strings.Join([]string{a.link.Name, a.link.MAC, address, gateway, strconv.Itoa(a.link.MTU)}, "\x00")))
			a.swarm = fmt.Sprintf("%s-%d-%s", app.StackName(), i, hex.EncodeToString(sum[:4]))
			a.link.Network, a.link.Subnet, a.link.Gateway, a.link.Address = a.swarm+"-c", p.Masked().String(), gateway, p.Addr().String()
		}
		out = append(out, a)
	}
	return out
}

// appsAwaitsLease reports an automatic attachment without an address yet.
func appsAwaitsLease(atts []appsAttachment) bool {
	return slices.ContainsFunc(atts, func(a appsAttachment) bool {
		return a.network.Mode == protocol.AppNetworkDHCP && a.link.Name != "" && a.swarm == ""
	})
}

// appsAwaitsPrimary reports a dedicated primary network without a usable address and gateway.
// Deploying without it would route the application through its host instead.
func appsAwaitsPrimary(app protocol.Application, atts []appsAttachment) bool {
	return slices.ContainsFunc(atts, func(a appsAttachment) bool {
		return a.network.NetworkID == app.Settings.PrimaryNetwork && a.swarm == ""
	})
}

// appsRunHosts are the hosts an application may run on: those every attached network reaches,
// of the ones the operator chose. nil when it has no attachments.
func appsRunHosts(settings protocol.AppSettings, facts apps.ClusterFacts) []string {
	reach := apps.Reach(settings, facts)
	if reach == nil || len(settings.HostIDs) == 0 {
		return reach
	}
	return slices.DeleteFunc(reach, func(h string) bool { return !slices.Contains(settings.HostIDs, h) })
}

// appsLANRender is the part of a render input the attachments decide.
func appsLANRender(app protocol.Application, atts []appsAttachment, facts apps.ClusterFacts) (lan, reach []string) {
	for _, a := range atts {
		lan = append(lan, a.swarm)
	}
	return lan, apps.Reach(app.Settings, facts)
}

// appsLinksFor lists the links one host keeps for every application allowed there.
func appsLinksFor(plans map[string][]appsAttachment, a protocol.ClusterApps, facts apps.ClusterFacts, host, master string) []protocol.AppsLink {
	var out []protocol.AppsLink
	for _, app := range a.Applications {
		if !slices.Contains(appsRunHosts(app.Settings, facts), host) {
			continue
		}
		for _, att := range plans[app.ID] {
			if att.link.Name == "" {
				continue
			}
			if bridge := appsLANBridge(att.reg, host, master); bridge != "" {
				link := att.link
				link.Bridge = bridge
				out = append(out, link)
			}
		}
	}
	return out
}

func appsHostName(facts apps.ClusterFacts, id string) string {
	if i := slices.IndexFunc(facts.Hosts, func(h protocol.AppFormHost) bool { return h.ID == id }); i >= 0 {
		return facts.Hosts[i].Name
	}
	return id
}

// appsEnsureLANNetworks makes, on the master, the config-only and swarm networks of every
// attachment that has an address. present lists the networks the master's Docker has.
func appsEnsureLANNetworks(ctx context.Context, atts []appsAttachment, present []string) error {
	for _, a := range atts {
		if a.swarm == "" || slices.Contains(present, a.swarm) {
			continue
		}
		if !slices.Contains(present, a.link.Network) {
			if _, err := appsDocker(ctx, nil, vmhost.AppsConfigNetworkArgs(a.link)...); err != nil && !strings.Contains(err.Error(), "already exists") {
				return fmt.Errorf("could not record the address settings for its network: %w", err)
			}
		}
		args := []string{"network", "create", "--driver", "ipvlan", "--scope", "swarm", "--config-from", a.link.Network}
		if a.link.Gateway == "" {
			// No gateway: Docker then gives this network no default route, and the application's
			// outbound traffic keeps to its own container networking.
			args = append(args, "--internal")
		}
		if _, err := appsDocker(ctx, nil, append(args, a.swarm)...); err != nil && !strings.Contains(err.Error(), "already exists") {
			return fmt.Errorf("could not make its network: %w", err)
		}
	}
	return nil
}

// appsLANPresent lists the attachment networks the master's Docker has.
func appsLANPresent(ctx context.Context) ([]string, error) {
	out, err := appsDocker(ctx, nil, "network", "ls", "--format", "{{.Name}}")
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(strings.Fields(string(out)), func(n string) bool { return !appsLANName.MatchString(n) }), nil
}

// appsRemoveLANNetworks removes an application's attachment networks that are not wanted, swarm
// networks before the config-only ones they come from. Docker refuses one still in use; that is
// an error, and the next pass tries again.
func appsRemoveLANNetworks(ctx context.Context, app protocol.Application, wanted []appsAttachment, present []string) error {
	keep := map[string]bool{}
	for _, a := range wanted {
		keep[a.swarm], keep[a.link.Network] = a.swarm != "", a.swarm != ""
	}
	var errs []error
	for _, config := range []bool{false, true} {
		for _, name := range present {
			if !strings.HasPrefix(name, app.StackName()+"-") || keep[name] || strings.HasSuffix(name, "-c") != config {
				continue
			}
			if _, err := appsDocker(ctx, nil, "network", "rm", name); err != nil && !strings.Contains(err.Error(), "not found") {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// appsNetworkStates reports each attachment: its address and hardware address, or why it has none.
func appsNetworkStates(app protocol.Application, facts apps.ClusterFacts, seen appsObservation) []protocol.AppNetworkState {
	var out []protocol.AppNetworkState
	for _, n := range app.Settings.Networks {
		name := n.NetworkID
		var reach []string
		if i := slices.IndexFunc(facts.Networks, func(f apps.LANFacts) bool { return f.ID == n.NetworkID }); i >= 0 {
			name, reach = facts.Networks[i].Name, facts.Networks[i].Hosts
		}
		address, gateway := appsAddressing(app, n.NetworkID)
		state := protocol.AppNetworkState{NetworkID: n.NetworkID, MAC: protocol.AppLANMAC(app.ID, n.NetworkID), Address: address, Hosts: reach}
		if address == "" {
			state.Detail = "Waiting for an address from " + name + "."
		} else if n.NetworkID == app.Settings.PrimaryNetwork && gateway == "" {
			state.Detail = "The primary network lease from " + name + " has no default gateway; the application will wait."
		}
		link := protocol.AppLANLink(app.ID, n.NetworkID)
		for _, h := range appsRunHosts(app.Settings, facts) {
			e := seen.Hosts[h]
			if i := slices.IndexFunc(e.Links, func(l protocol.AppsLinkStatus) bool { return l.Name == link && l.Error != "" }); i >= 0 {
				state.Detail = appsHostName(facts, h) + ": " + e.Links[i].Error
				break
			}
			// Why the holder has no address: no server answers, it refused, or the lease ran out.
			if i := slices.IndexFunc(e.Leases, func(l protocol.AppsLeaseStatus) bool { return l.Link == link && l.Error != "" }); i >= 0 && state.Address == "" {
				state.Detail = "No address from " + name + ": " + e.Leases[i].Error
				break
			}
		}
		out = append(out, state)
	}
	return out
}

// appsNetworkUser names an application, installed or being removed, attached to a network.
func appsNetworkUser(a *protocol.ClusterApps, networkID string) string {
	if a == nil {
		return ""
	}
	for _, app := range appsConnectionPeers(*a) {
		if slices.ContainsFunc(app.Settings.Networks, func(n protocol.AppNetwork) bool { return n.NetworkID == networkID }) {
			return app.Settings.Name
		}
	}
	return ""
}

// appsNetworkUserOn names an application attached to a network whose copies were last seen on host.
// One not seen anywhere yet may be starting there.
func appsNetworkUserOn(a *protocol.ClusterApps, networkID, host string) string {
	if a == nil {
		return ""
	}
	elsewhere := func(app protocol.Application) bool {
		return len(app.LastHostIDs) > 0 && !app.Moving() && !slices.Contains(app.LastHostIDs, host)
	}
	there := *a
	there.Applications = slices.DeleteFunc(slices.Clone(a.Applications), elsewhere)
	there.Removals = slices.DeleteFunc(slices.Clone(a.Removals), func(r protocol.AppRemoval) bool { return elsewhere(r.Application) })
	return appsNetworkUser(&there, networkID)
}

// appsLeaseHolder is the host that holds an application's automatic addresses: the one its copy
// runs on, else the master or the first answering host it may run on. One host at a time asks,
// with the attachment's hardware address, so the server keeps one lease wherever it runs.
func appsLeaseHolder(app protocol.Application, facts apps.ClusterFacts, previous appsObservation, master string) string {
	run := appsRunHosts(app.Settings, facts)
	for _, h := range run {
		if slices.Contains(previous.Hosts[h].Running, app.StackName()) {
			return h
		}
	}
	if slices.Contains(run, master) {
		return master
	}
	for _, h := range run {
		if previous.Hosts[h].State == protocol.AppNodeReady {
			return h
		}
	}
	if len(run) > 0 {
		return run[0]
	}
	return ""
}

// appsLeasesFor lists the automatic addresses one host holds.
func appsLeasesFor(plan appsPlan, a protocol.ClusterApps, host string) []protocol.AppsLeaseRequest {
	var out []protocol.AppsLeaseRequest
	for _, app := range a.Applications {
		if plan.holders[app.ID] != host {
			continue
		}
		for _, att := range plan.atts[app.ID] {
			if att.network.Mode != protocol.AppNetworkDHCP || att.link.Name == "" {
				continue
			}
			requested, _ := appsAddressing(app, att.network.NetworkID)
			out = append(out, protocol.AppsLeaseRequest{Link: att.link.Name, Hostname: appsDHCPHostname(app.Settings.Name), Requested: requested})
		}
	}
	return out
}

// appsDHCPHostname is the name an application gives DHCP servers: its name, DNS-safe.
func appsDHCPHostname(name string) string {
	return protocol.AppDNSName(name)
}

// appsRecordLeases records what each holder reports: a new or changed lease, or one it lost. The
// record changes the attachment's network, which deploys the application on its new address, or
// leaves it out of the deploy until a server answers again. It returns the applications as now
// recorded, and those with a new address: their hosts learn its network on the next pass, so they
// are deployed then.
func appsRecordLeases(ctx context.Context, s *Store, clusterID string, a protocol.ClusterApps, plan appsPlan, seen *appsObservation) (protocol.ClusterApps, map[string]bool) {
	type change struct {
		appID string
		lease protocol.AppLease
		drop  bool
	}
	var changes []change
	for _, app := range a.Applications {
		holder := plan.holders[app.ID]
		for _, att := range plan.atts[app.ID] {
			if att.network.Mode != protocol.AppNetworkDHCP || holder == "" {
				continue
			}
			e := seen.Hosts[holder]
			i := slices.IndexFunc(e.Leases, func(l protocol.AppsLeaseStatus) bool { return l.Link == att.link.Name })
			if i < 0 {
				continue
			}
			status := e.Leases[i]
			j := slices.IndexFunc(app.Leases, func(l protocol.AppLease) bool { return l.NetworkID == att.network.NetworkID })
			switch {
			case status.Address != "" && (j < 0 || app.Leases[j].Address != status.Address || app.Leases[j].Gateway != status.Gateway):
				changes = append(changes, change{app.ID, protocol.AppLease{NetworkID: att.network.NetworkID, Address: status.Address, Gateway: status.Gateway}, false})
			case status.Address == "" && status.Lost && j >= 0:
				changes = append(changes, change{app.ID, protocol.AppLease{NetworkID: att.network.NetworkID}, true})
			}
		}
	}
	if len(changes) == 0 {
		return a, nil
	}
	apply := func(x *protocol.ClusterApps) error {
		for _, c := range changes {
			i := slices.IndexFunc(x.Applications, func(app protocol.Application) bool { return app.ID == c.appID })
			if i < 0 {
				continue
			}
			app := &x.Applications[i]
			app.Leases = slices.DeleteFunc(app.Leases, func(l protocol.AppLease) bool { return l.NetworkID == c.lease.NetworkID })
			if !c.drop {
				app.Leases = append(app.Leases, c.lease)
			}
		}
		return nil
	}
	if err := changeClusterApps(ctx, s, clusterID, apply); err != nil {
		log.Printf("applications: recording addresses: %v", err)
		return a, nil
	}
	_ = apply(&a)
	moved := map[string]bool{}
	for _, c := range changes {
		moved[c.appID] = moved[c.appID] || !c.drop
	}
	return a, moved
}
