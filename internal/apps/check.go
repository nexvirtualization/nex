// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// ClusterFacts is what Check needs to know about the cluster.
type ClusterFacts struct {
	StorageTargets []protocol.AppStorageTarget
	// Hosts are every host of the cluster and its switch.
	Hosts []protocol.AppFormHost
	// UsedPorts are the ports the cluster's other applications publish.
	UsedPorts []UsedPort
	// Online, when non-empty, marks hosts the master currently considers reachable, so automatic
	// single-host pinning chooses an online host over an offline one.
	Online map[string]bool
	// Networks are the networks an application can be attached to.
	Networks []LANFacts
	// SwarmNetworks are the cluster's custom encrypted Docker Swarm overlay networks.
	SwarmNetworks []protocol.AppSwarmNetwork
}

// LANFacts is one network an application can be attached to.
type LANFacts struct {
	protocol.AppFormNetwork
	// Management is true for the management network and shared networks using its bridge.
	Management bool
	// Lease is the address the application being edited keeps if it stays on DHCP.
	Lease string
	// Used are the addresses, with prefix lengths, other applications have on it.
	Used []string
	// Avoid are the hosts' own addresses on it.
	Avoid []string
}

// Reach lists the switched-on hosts every attached network reaches, in facts order; nil when it
// is attached to none.
func Reach(s protocol.AppSettings, facts ClusterFacts) []string {
	if len(s.Networks) == 0 {
		return nil
	}
	out := []string{}
	for _, h := range facts.Hosts {
		if h.Enabled && !slices.ContainsFunc(s.Networks, func(n protocol.AppNetwork) bool {
			i := slices.IndexFunc(facts.Networks, func(f LANFacts) bool { return f.ID == n.NetworkID })
			return i < 0 || !slices.Contains(facts.Networks[i].Hosts, h.ID)
		}) {
			out = append(out, h.ID)
		}
	}
	return out
}

// checkLAN lists the problems with an application's network attachments.
func checkLAN(p Package, s protocol.AppSettings, facts ClusterFacts, add func(string, ...any)) {
	if len(s.Networks) == 0 {
		return
	}
	var managementIPs []netip.Addr
	for _, n := range s.Networks {
		if n.NetworkID == s.PrimaryNetwork && n.Service != p.PrimaryService {
			add("The primary network must attach to the primary service %s.", p.PrimaryService)
		}
		i := slices.IndexFunc(facts.Networks, func(f LANFacts) bool { return f.ID == n.NetworkID })
		if i < 0 {
			add("Network %s is not in this cluster.", n.NetworkID)
			continue
		}
		f := facts.Networks[i]
		if !slices.Contains(p.Services, n.Service) {
			add("%s: %s is not a service of this application.", f.Name, n.Service)
		}
		for _, h := range s.HostIDs {
			if !slices.Contains(f.Hosts, h) {
				add("%s does not reach %s.", f.Name, hostName(facts, h))
			}
		}
		ip := n.Address
		if n.Mode != protocol.AppNetworkStatic {
			if !f.Management || f.Lease == "" {
				continue
			}
			ip = f.Lease
		}
		address, err := protocol.ParseAppAddress(ip)
		if err != nil {
			add("%s: %v.", f.Name, err)
			continue
		}
		if f.Management {
			if slices.Contains(managementIPs, address.Addr()) {
				add("%s is already used by another attachment on the management network.", address.Addr())
			}
			managementIPs = append(managementIPs, address.Addr())
		}
		if n.Mode != protocol.AppNetworkStatic {
			continue
		}
		if f.Kind == "lan" {
			prefix, err := netip.ParsePrefix(f.Prefix)
			if err != nil {
				add("The address range of %s is unknown; choose an automatic address.", f.Name)
			} else if prefix.Bits() != address.Bits() || !prefix.Contains(address.Addr()) {
				add("%s must be an address in %s.", n.Address, f.Prefix)
			}
		}
		if slices.ContainsFunc(f.Avoid, func(a string) bool { other, err := netip.ParseAddr(a); return err == nil && other == address.Addr() }) {
			add("%s is a host's own address on %s.", address.Addr(), f.Name)
		}
		for _, used := range f.Used {
			other, err := netip.ParsePrefix(used)
			switch {
			case err != nil:
			case other.Addr() == address.Addr():
				add("%s is already used by another application on %s.", address.Addr(), f.Name)
			case other.Masked() != address.Masked():
				add("Other applications on %s use %s; use an address in it.", f.Name, other.Masked())
			}
		}
	}
	if len(s.HostIDs) == 0 && len(Reach(s, facts)) == 0 {
		add("No host that runs applications reaches every network it is attached to.")
	}
}

func hostName(facts ClusterFacts, id string) string {
	if i := slices.IndexFunc(facts.Hosts, func(h protocol.AppFormHost) bool { return h.ID == id }); i >= 0 {
		return facts.Hosts[i].Name
	}
	return id
}

// Check lists, in plain words, what is wrong with settings for this package on this cluster.
func Check(p Package, s protocol.AppSettings, facts ClusterFacts) []string {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	available := func(target string) bool {
		return slices.ContainsFunc(facts.StorageTargets, func(t protocol.AppStorageTarget) bool { return t.ID == target })
	}

	for _, f := range p.Fields {
		answer, answered := s.Answers[f.Variable]
		switch {
		case f.Kind == protocol.AppFieldStorage:
			i := slices.IndexFunc(s.Storage, func(st protocol.AppStorage) bool { return st.Variable == f.Variable })
			if i < 0 {
				add("Choose where %s is stored.", f.Label)
			} else if !available(s.Storage[i].Target) {
				add("%s is on storage this cluster does not have.", f.Label)
			} else if protocol.NexSharePath(s.Storage[i].Path) {
				add("%s: %s is a folder Nex keeps for itself; choose another folder.", f.Label, s.Storage[i].Path)
			}
		case f.Required && answer == "":
			add("%s needs a value.", f.Label)
		case f.Kind == protocol.AppFieldPort:
			if !answered {
				answer = f.Default
			}
			n, err := strconv.Atoi(answer)
			if err != nil || n < 1 || n > 65535 {
				add("%s must be a port from 1 to 65535.", f.Label)
			}
		}
	}

	for _, m := range s.Advanced.Mounts {
		if !slices.Contains(p.Services, m.Service) {
			add("Extra folder %s: %s is not a service of this application.", m.Path, m.Service)
		}
		if !available(m.Storage.Target) {
			add("Extra folder %s is on storage this cluster does not have.", m.Path)
		} else if protocol.NexSharePath(m.Storage.Path) {
			add("Extra folder %s: %s is a folder Nex keeps for itself; choose another folder.", m.Path, m.Storage.Path)
		}
	}
	for _, port := range s.Advanced.Ports {
		if !slices.Contains(p.Services, port.Service) {
			add("Extra port %d: %s is not a service of this application.", port.Published, port.Service)
		}
	}
	for _, e := range s.Advanced.Env {
		if !slices.Contains(p.Services, e.Service) {
			add("Extra variable %s: %s is not a service of this application.", e.Name, e.Service)
		}
	}
	if !slices.ContainsFunc(facts.Hosts, func(h protocol.AppFormHost) bool { return h.Enabled }) {
		add("No host has applications switched on.")
	}
	for _, id := range s.HostIDs {
		i := slices.IndexFunc(facts.Hosts, func(h protocol.AppFormHost) bool { return h.ID == id })
		if i < 0 {
			add("Host %s is not in this cluster.", id)
		} else if !facts.Hosts[i].Enabled {
			add("%s has applications switched off.", facts.Hosts[i].Name)
		}
	}
	if s.Copies > 1 {
		for _, b := range CopiesBlockers(p, s, facts) {
			// Several copies on one host still run; the blocker only says they share it.
			if b.Code != protocol.AppCopiesHosts {
				add("%s", b.Detail)
			}
		}
	}
	if hostStorage(p, s) && len(s.HostIDs) != 1 {
		add(ErrHostStorageSingleHost)
	}
	checkLAN(p, s, facts, add)
	checkSwarmNetworks(p, s, facts, add)
	checkRedundancy(p, s, facts, add)
	return problems
}

// checkSwarmNetworks lists the problems with an application's custom Docker Swarm network attachments.
func checkSwarmNetworks(p Package, s protocol.AppSettings, facts ClusterFacts, add func(string, ...any)) {
	byID := map[string]protocol.AppSwarmNetwork{}
	for _, n := range facts.SwarmNetworks {
		byID[n.ID] = n
	}
	primarySwarm, isPrimarySwarm := byID[s.PrimaryNetwork]
	if len(s.SwarmNetworks) == 0 && !isPrimarySwarm {
		return
	}
	seen := map[[2]string]bool{}
	primaryOnPrimaryService := false
	for _, att := range s.SwarmNetworks {
		net, ok := byID[att.NetworkID]
		if !ok {
			add("Docker Swarm network %s is not in this cluster.", att.NetworkID)
			continue
		}
		svc := att.Service
		if svc == "" {
			svc = p.PrimaryService
		} else if !slices.Contains(p.Services, svc) {
			add("%s: %s is not a service of this application.", net.Name, svc)
			continue
		}
		key := [2]string{att.NetworkID, svc}
		if seen[key] {
			add("%s is attached to %s more than once.", net.Name, svc)
			continue
		}
		seen[key] = true
		if isPrimarySwarm && primarySwarm.Internal && !net.Internal {
			add("%s is not internal; an application whose primary network is internal (%s) cannot also attach a non-internal Docker Swarm network.", net.Name, primarySwarm.Name)
		}
		if att.NetworkID == s.PrimaryNetwork && svc == p.PrimaryService {
			primaryOnPrimaryService = true
		}
	}
	if isPrimarySwarm && !primaryOnPrimaryService {
		add("The primary Docker Swarm network must attach to the primary service %s.", p.PrimaryService)
	}
}

// CopiesBlockers explains how to resolve settings that prevent copies from
// running on different hosts. It returns nil if the settings allow this.
func CopiesBlockers(p Package, s protocol.AppSettings, facts ClusterFacts) []protocol.AppCopiesBlocker {
	if !p.Scalable {
		return []protocol.AppCopiesBlocker{{Code: protocol.AppCopiesNotScalable, Detail: "This application runs one copy only."}}
	}
	var out []protocol.AppCopiesBlocker
	if onHost := hostFolders(p, s); len(onHost) > 0 {
		out = append(out, protocol.AppCopiesBlocker{Code: protocol.AppCopiesHostStorage,
			Detail: strings.Join(onHost, ", ") + ` on "This host" keeps every copy on one host; store it on a cluster share to run several copies.`})
	}
	if len(s.Networks) > 0 {
		out = append(out, protocol.AppCopiesBlocker{Code: protocol.AppCopiesNetworks,
			Detail: "An application with its own network address runs as one copy; remove its network attachments to run several."})
	}
	if len(s.Hardware) > 0 {
		out = append(out, protocol.AppCopiesBlocker{Code: protocol.AppCopiesHardware,
			Detail: "An application that uses host devices runs as one copy; remove its devices to run several."})
	}
	if len(candidateHosts(s, facts)) < 2 {
		out = append(out, protocol.AppCopiesBlocker{Code: protocol.AppCopiesHosts,
			Detail: "Fewer than two hosts may run it, so its copies cannot be on different hosts; switch applications on for another host or let it run on more hosts."})
	}
	return out
}

// hostFolders names the application's folders on "This host".
func hostFolders(p Package, s protocol.AppSettings) []string {
	var out []string
	for _, f := range p.Fields {
		if f.Kind == protocol.AppFieldStorage && slices.ContainsFunc(s.Storage, func(st protocol.AppStorage) bool {
			return st.Variable == f.Variable && st.Target == protocol.AppStorageHost
		}) {
			out = append(out, f.Label)
		}
	}
	for _, m := range s.Advanced.Mounts {
		if m.Storage.Target == protocol.AppStorageHost {
			out = append(out, "Extra folder "+m.Path)
		}
	}
	return out
}

// candidateHosts are the switched-on hosts the application may run on.
func candidateHosts(s protocol.AppSettings, facts ClusterFacts) []string {
	reach := Reach(s, facts)
	var out []string
	for _, h := range facts.Hosts {
		if h.Enabled && (len(s.HostIDs) == 0 || slices.Contains(s.HostIDs, h.ID)) && (reach == nil || slices.Contains(reach, h.ID)) {
			out = append(out, h.ID)
		}
	}
	return out
}

// updateOrder is the update order of the application's scaled services: the operator's, or
// start-first when several copies share no folder on "This host" and, as hostPorts says, no port
// of their own host. One copy keeps stop-first, so an update never runs two copies on its folders.
func updateOrder(p Package, s protocol.AppSettings, hostPorts bool) string {
	switch {
	case s.Redundancy != nil && s.Redundancy.Update.Order != "":
		return s.Redundancy.Update.Order
	case s.Copies <= 1 || hostStorage(p, s) || hostPorts:
		return protocol.AppUpdateStopFirst
	}
	return protocol.AppUpdateStartFirst
}

// PublishesPorts says whether an application publishes its ports on host addresses: as its
// settings choose or, when they do not (installs before the choice existed), unless its primary
// network is a dedicated cluster network or an internal Docker Swarm network.
func PublishesPorts(s protocol.AppSettings, swarm []protocol.AppSwarmNetwork) bool {
	if s.PublishPorts != nil {
		return *s.PublishPorts
	}
	if s.PrimaryNetwork == "" || s.PrimaryNetwork == "host" {
		return true
	}
	i := slices.IndexFunc(swarm, func(n protocol.AppSwarmNetwork) bool { return n.ID == s.PrimaryNetwork })
	return i >= 0 && !swarm[i].Internal
}

// hostPort says whether a service of a rendered file publishes a port on its own host only.
func hostPort(svc *yaml.Node) bool {
	// A host-mode port without a published number, or with 0, gets one Docker picks per task, so
	// it binds nothing fixed.
	return slices.ContainsFunc(items(get(svc, "ports")), func(port *yaml.Node) bool {
		published := value(get(port, "published"))
		return value(get(port, "mode")) == "host" && published != "" && published != "0"
	})
}

// scaledHostPorts says whether a scaled service of a rendered file publishes a port on its own
// host only.
func scaledHostPorts(root *yaml.Node, scale []string) bool {
	for name, svc := range services(root) {
		if slices.Contains(scale, name) && hostPort(svc) {
			return true
		}
	}
	return false
}

// HostPortProblem is the problem with a rendered file whose copies publish a port on their own
// host: more copies than the hosts it may use, or a start-first update that starts a copy while
// every such host already runs one.
func HostPortProblem(rendered string, s protocol.AppSettings, facts ClusterFacts) string {
	root, err := load(rendered)
	if err != nil {
		return ""
	}
	hosts := len(candidateHosts(s, facts))
	if hosts == 0 {
		// The missing hosts are reported on their own.
		return ""
	}
	for _, svc := range services(root) {
		if !hostPort(svc) {
			continue
		}
		deploy := get(svc, "deploy")
		copies, _ := strconv.Atoi(value(get(deploy, "replicas")))
		if copies > hosts {
			return fmt.Sprintf("Each copy takes its port on its own host, so %d copies need %d hosts; run fewer copies or let it run on more hosts.", copies, copies)
		}
		// A rollback starts copies the same way an update does.
		for _, config := range []string{"update_config", "rollback_config"} {
			update := get(deploy, config)
			if value(get(update, "order")) != protocol.AppUpdateStartFirst {
				continue
			}
			parallelism, _ := strconv.Atoi(value(get(update, "parallelism")))
			if (parallelism == 0 && value(get(update, "parallelism")) != "") || parallelism > copies {
				// Swarm replaces every copy at once when parallelism is 0, and never more than that.
				parallelism = copies
			}
			if copies+max(parallelism, 1) > hosts {
				return "A start-first update needs a host its copies do not use, because each copy takes its port on its own host; choose stop-first or let it run on more hosts."
			}
		}
	}
	return ""
}

// checkRedundancy lists the problems with an application's redundancy settings that depend on
// its package and the cluster; protocol.AppSettings.Valid has checked their ranges.
func checkRedundancy(p Package, s protocol.AppSettings, facts ClusterFacts, add func(string, ...any)) {
	r := s.Redundancy
	if r == nil {
		return
	}
	for _, h := range r.Health {
		if !slices.Contains(p.Services, h.Service) {
			add("Health check: %s is not a service of this application.", h.Service)
		}
	}
	for _, res := range r.Resources {
		if !slices.Contains(p.Services, res.Service) {
			add("Resources: %s is not a service of this application.", res.Service)
		}
	}
	if r.Update.Order == protocol.AppUpdateStartFirst {
		switch {
		case hostStorage(p, s):
			add(`A start-first update would run two copies on the same folder on "This host"; choose stop-first.`)
		case len(s.Networks) > 0:
			add("A start-first update would need its network address twice; choose stop-first.")
		case len(s.Hardware) > 0:
			add("A start-first update would need its devices twice; choose stop-first.")
		}
	}
	hosts := len(candidateHosts(s, facts))
	if r.MaxPerHost == 0 || s.Copies < 2 || len(p.Scale) == 0 || hosts == 0 {
		return
	}
	if room := r.MaxPerHost * hosts; s.Copies > room {
		add("With at most %d per host, %d hosts hold %d copies, not %d; allow more copies per host.", r.MaxPerHost, hosts, room, s.Copies)
	}
}

// RoomProblem is the problem with a rendered file whose start-first update has no room for its new
// copies under the most-copies-per-host limit. It reads the rendered order, which overrides and a
// host-mode port can change.
func RoomProblem(rendered string, s protocol.AppSettings, facts ClusterFacts) string {
	r := s.Redundancy
	hosts := len(candidateHosts(s, facts))
	if r == nil || r.MaxPerHost == 0 || s.Copies < 2 || hosts == 0 {
		return ""
	}
	root, err := load(rendered)
	if err != nil {
		return ""
	}
	for _, svc := range services(root) {
		deploy := get(svc, "deploy")
		copies, _ := strconv.Atoi(value(get(deploy, "replicas")))
		if copies < 2 {
			continue
		}
		// A rollback starts copies the same way an update does.
		for _, config := range []string{"update_config", "rollback_config"} {
			update := get(deploy, config)
			if value(get(update, "order")) != protocol.AppUpdateStartFirst {
				continue
			}
			parallelism, _ := strconv.Atoi(value(get(update, "parallelism")))
			if (parallelism == 0 && value(get(update, "parallelism")) != "") || parallelism > copies {
				parallelism = copies
			}
			if copies+max(parallelism, 1) > r.MaxPerHost*hosts {
				return fmt.Sprintf("With at most %d per host, a start-first update or rollback has no room for its new copies; allow more copies per host or choose stop-first.", r.MaxPerHost)
			}
		}
	}
	return ""
}

// ErrHostStorageSingleHost is emitted when an application with host-local storage is not pinned
// to a single host.
const ErrHostStorageSingleHost = "Storage on a host keeps the application on that one host; choose exactly one host."

// PinHostStorage keeps an application with storage on a host on one host: when no host is
// chosen, it prefers an online host that runs applications (and reaches any attached networks),
// falling back to the first enabled host.
func PinHostStorage(p Package, s protocol.AppSettings, facts ClusterFacts) protocol.AppSettings {
	if !hostStorage(p, s) || len(s.HostIDs) != 0 {
		return s
	}
	reach := Reach(s, facts)
	eligible := func(h protocol.AppFormHost) bool {
		return h.Enabled && (reach == nil || slices.Contains(reach, h.ID))
	}
	for _, onlineOnly := range []bool{true, false} {
		if onlineOnly && len(facts.Online) == 0 {
			continue
		}
		for _, h := range facts.Hosts {
			if eligible(h) && (!onlineOnly || facts.Online[h.ID]) {
				s.HostIDs = []string{h.ID}
				return s
			}
		}
	}
	for _, h := range facts.Hosts {
		if h.Enabled {
			s.HostIDs = []string{h.ID}
			break
		}
	}
	return s
}

// Failover is the one-line failover label for these settings.
func Failover(p Package, s protocol.AppSettings, facts ClusterFacts) string {
	hosts := s.HostIDs
	if reach := Reach(s, facts); len(hosts) == 0 && reach != nil {
		hosts = reach
	}
	if len(hosts) != 1 && !hostStorage(p, s) {
		return "Starts on another host if its host fails."
	}
	name := "one host"
	if len(hosts) == 1 {
		name = hostName(facts, hosts[0])
	}
	return "Runs on " + name + " only; no automatic failover."
}

// UsedPort is one port an application publishes.
type UsedPort struct {
	Published      int
	Protocol       string // tcp or udp
	AppID, AppName string
	// HostIDs are the hosts it is published on: every host for an ingress port, and the hosts the
	// application may run on, empty for any, for a host-mode one.
	HostIDs []string
	Ingress bool
}

// PortProblem names a port entry in a rendered file Swarm cannot publish as written: one bound to a
// host address, which Swarm drops to publish on every address, or one Docker would refuse.
func PortProblem(rendered string) error {
	root, err := load(rendered)
	if err != nil {
		return err
	}
	for name, svc := range services(root) {
		for _, v := range items(get(svc, "ports")) {
			var address, published, target, mode string
			if v.Kind == yaml.MappingNode {
				address, published, target, mode = value(get(v, "host_ip")), value(get(v, "published")), value(get(v, "target")), value(get(v, "mode"))
			} else if parts := splitTop(v.Value); len(parts) > 0 {
				target = parts[len(parts)-1]
				if len(parts) > 1 {
					published = parts[len(parts)-2]
				}
				address = strings.Join(parts[:max(len(parts)-2, 0)], ":")
			}
			if v.Kind == yaml.MappingNode && (strings.Contains(published, "-") || strings.Contains(target, "-")) {
				return fmt.Errorf("service %s: a long-form port takes one published and one container port, not a range", name)
			}
			if address != "" {
				return fmt.Errorf("service %s: a port names host address %s, but Swarm publishes it on every address; remove the address", name, address)
			}
			target, proto := portProtocol(v, target)
			targets, err := portNumbers(target)
			if err != nil {
				return fmt.Errorf("service %s: invalid container port %q", name, target)
			}
			if p := strings.ToLower(proto); p != "tcp" && p != "udp" && p != "sctp" {
				return fmt.Errorf("service %s: invalid port protocol %q", name, proto)
			}
			if mode != "" && mode != "ingress" && mode != "host" {
				return fmt.Errorf("service %s: invalid port mode %q", name, mode)
			}
			if published == "" || published == "0" {
				continue
			}
			hosts, err := portNumbers(published)
			if err != nil {
				return fmt.Errorf("service %s: %w", name, err)
			}
			if len(targets) > 1 && len(targets) != len(hosts) {
				return fmt.Errorf("service %s: published ports %s do not match container ports %s", name, published, target)
			}
		}
	}
	return nil
}

// PublishedPorts lists the ports a rendered file publishes, for the application and the hosts
// it may run on given (empty for any).
func PublishedPorts(rendered, appID, appName string, hostIDs []string) ([]UsedPort, error) {
	root, err := load(rendered)
	if err != nil {
		return nil, err
	}
	var out []UsedPort
	for name, svc := range services(root) {
		for _, v := range items(get(svc, "ports")) {
			published, target := portSides(v)
			// Docker picks a free host port for 0, as for none.
			if published == "" || published == "0" {
				continue
			}
			numbers, err := portNumbers(published)
			if err != nil {
				return nil, fmt.Errorf("service %s: %w", name, err)
			}
			protocolName, mode := "tcp", "ingress"
			if v.Kind == yaml.MappingNode {
				protocolName, mode = cmp.Or(value(get(v, "protocol")), protocolName), cmp.Or(value(get(v, "mode")), mode)
			} else if _, suffix, ok := strings.Cut(target, "/"); ok {
				protocolName = suffix
			}
			protocolName = strings.ToLower(protocolName)
			for _, n := range numbers {
				u := UsedPort{Published: n, Protocol: protocolName, AppID: appID, AppName: appName, Ingress: mode != "host"}
				if !u.Ingress {
					u.HostIDs = hostIDs
				}
				out = append(out, u)
			}
		}
	}
	return out, nil
}

// PortConflicts lists the ports in mine that another application in others already publishes on
// a host both use, once per port and application.
func PortConflicts(mine, others []UsedPort) []protocol.AppPortConflict {
	var out []protocol.AppPortConflict
	for _, m := range mine {
		for _, o := range others {
			if o.AppID == m.AppID || o.Published != m.Published || o.Protocol != m.Protocol {
				continue
			}
			// An ingress port is published on every host; host-mode ports meet where their hosts do.
			hosts := o.HostIDs
			switch {
			case o.Ingress:
				hosts = m.HostIDs
				if m.Ingress {
					hosts = nil
				}
			case !m.Ingress && len(m.HostIDs) > 0 && len(o.HostIDs) > 0:
				hosts = slices.DeleteFunc(slices.Clone(o.HostIDs), func(h string) bool { return !slices.Contains(m.HostIDs, h) })
				if len(hosts) == 0 {
					continue
				}
			case !m.Ingress && len(o.HostIDs) == 0:
				hosts = m.HostIDs
			}
			c := protocol.AppPortConflict{Published: o.Published, Protocol: o.Protocol, AppID: o.AppID, AppName: o.AppName, HostIDs: hosts}
			if !slices.ContainsFunc(out, func(x protocol.AppPortConflict) bool {
				return x.Published == c.Published && x.Protocol == c.Protocol && x.AppID == c.AppID
			}) {
				out = append(out, c)
			}
		}
	}
	return out
}
