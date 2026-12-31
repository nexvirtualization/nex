// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/nexvirtualization/nex/internal/appruntime"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// shareRoot is where each host binds the checked share folders its applications use.
const shareRoot = "/var/lib/nex/apps/binds/"

var appID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// SharedNetworkName is the Core-owned encrypted overlay through which applications reach one
// another. It is derived swarm state, not an operator-selectable network.
const SharedNetworkName = "nex-apps"

const sharedNetworkKey = "nex_apps"

// RenderInput is what Render needs for one application.
type RenderInput struct {
	Hardware map[string]HardwareService
	Compose  string
	AppID    string
	Settings protocol.AppSettings
	// Hosts are the cluster's hosts with the switch on.
	Hosts []string
	// LAN names the network Core made for each of Settings.Networks, in order; an empty name,
	// or a missing one, leaves that attachment out.
	LAN []string
	// Reach, when set, are the enabled hosts every attached network reaches.
	Reach []string
	// SwarmNetworks are the cluster's custom encrypted Docker Swarm overlay networks.
	SwarmNetworks []protocol.AppSwarmNetwork
	// SwarmNetworkDockerIDs maps Core Swarm network IDs to verified Docker network IDs for live
	// deployment so Docker resolves the exact verified overlay rather than matching a name against
	// an unrelated network ID. Previews leave this empty to keep human-readable network names.
	SwarmNetworkDockerIDs map[string]string
	// AllowLegacyNetworkLabels strips reserved nex.* / com.docker.stack.* network labels from
	// previously stored Compose files before rendering instead of failing validation.
	AllowLegacyNetworkLabels bool
	// AllowLegacyOverrideLabels strips reserved network labels from previously stored
	// Settings.Overrides before rendering instead of failing validation.
	AllowLegacyOverrideLabels bool
}

// Render produces the file Core passes to docker stack deploy. Docker interpolates that file
// again, so every literal $ in it is written as $$.
func Render(in RenderInput) (string, error) {
	return renderCompose(in, false)
}

// RenderPreview validates the same values as Render and masks password substitutions in the
// file shown to the operator.
func RenderPreview(in RenderInput) (string, error) {
	return renderCompose(in, true)
}

func renderCompose(in RenderInput, preview bool) (string, error) {
	root, err := load(in.Compose)
	if err != nil {
		return "", err
	}
	p, err := parse(root, in.AllowLegacyNetworkLabels)
	if err != nil {
		return "", err
	}
	if !appID.MatchString(in.AppID) {
		return "", errors.New("invalid application ID")
	}
	s := in.Settings
	if s.Copies > 1 && (!p.Scalable || len(s.Networks) > 0) {
		return "", errors.New("this application runs one copy only")
	}
	storage, err := storageChoices(p, s)
	if err != nil {
		return "", err
	}
	if hostStorage(p, s) && len(s.HostIDs) != 1 {
		return "", errors.New("storage on a host keeps the application on that one host; choose exactly one host")
	}
	if r := s.Redundancy; r != nil {
		for _, h := range r.Health {
			if !slices.Contains(p.Services, h.Service) {
				return "", fmt.Errorf("health check: no service %s", h.Service)
			}
		}
		for _, res := range r.Resources {
			if !slices.Contains(p.Services, res.Service) {
				return "", fmt.Errorf("resources: no service %s", res.Service)
			}
		}
		if r.Update.Order == protocol.AppUpdateStartFirst && hostStorage(p, s) {
			return "", errors.New(`a start-first update would run two copies on the same folder on "This host"; choose stop-first`)
		}
	}
	// allowed holds the volume sources Render writes, the only ones the rendered file may use.
	allowed := map[string]bool{}
	source := func(variable string) (path, kind string) {
		path, kind = shareRoot+StorageBindName(in.AppID, storage[variable]), "bind"
		if storage[variable].Target == protocol.AppStorageHost {
			path, kind = "nex_"+strings.ToLower(variable), "volume"
		}
		allowed[path] = true
		return path, kind
	}

	// Parse left only ${VAR} sources of storage variables and named volumes to rewrite.
	del(root, "version")
	for _, svc := range services(root) {
		for _, v := range items(get(svc, "volumes")) {
			src, _ := volumeSides(v)
			variable := p.volumes[src]
			if r, ok := wholeRef(src); ok {
				variable = r.name
			}
			if variable == "" {
				continue
			}
			path, kind := source(variable)
			if v.Kind == yaml.MappingNode {
				set(v, "source", str(path))
				set(v, "type", str(kind))
				if kind == "volume" {
					del(v, "bind")
				} else {
					del(v, "volume")
				}
				continue
			}
			parts := splitTop(v.Value)
			parts[0] = path
			v.Value = strings.Join(parts, ":")
		}
	}
	for _, m := range s.Advanced.Mounts {
		svc := get(get(root, "services"), m.Service)
		if svc == nil {
			return "", fmt.Errorf("extra folder %s: no service %s", m.Path, m.Service)
		}
		entry, _ := source(m.Storage.Variable)
		entry += ":" + escape(m.Path)
		if m.ReadOnly {
			entry += ":ro"
		}
		volumes := sequence(svc, "volumes")
		volumes.Content = append(volumes.Content, str(entry))
	}
	for _, port := range s.Advanced.Ports {
		svc := get(get(root, "services"), port.Service)
		if svc == nil {
			return "", fmt.Errorf("extra port %d: no service %s", port.Published, port.Service)
		}
		ports := sequence(svc, "ports")
		ports.Content = append(ports.Content, mapping(
			str("target"), num(port.Target), str("published"), num(port.Published),
			str("protocol"), str(cmp.Or(port.Protocol, "tcp")), str("mode"), str("ingress")))
	}
	for _, e := range s.Advanced.Env {
		svc := get(get(root, "services"), e.Service)
		if svc == nil {
			return "", fmt.Errorf("extra variable %s: no service %s", e.Name, e.Service)
		}
		setEnv(svc, e.Name, escape(e.Value))
	}
	// Name servers and extra host names replace the package's, for the services they name.
	replaced := map[string]bool{}
	addLookup := func(service, key, entry string) error {
		svc := get(get(root, "services"), service)
		if svc == nil || svc.Kind != yaml.MappingNode {
			return fmt.Errorf("%s: no service %s", entry, service)
		}
		if !replaced[service+" "+key] {
			del(svc, key)
			replaced[service+" "+key] = true
		}
		list := sequence(svc, key)
		list.Content = append(list.Content, str(entry))
		return nil
	}
	for _, d := range s.Advanced.DNSServers {
		if err := addLookup(d.Service, "dns", d.Address); err != nil {
			return "", fmt.Errorf("DNS server %w", err)
		}
	}
	for _, h := range s.Advanced.ExtraHosts {
		// The Compose loader splits each entry at its first colon, so an IPv6 address needs no brackets.
		if err := addLookup(h.Service, "extra_hosts", h.Name+":"+h.Address); err != nil {
			return "", fmt.Errorf("extra host name %w", err)
		}
	}

	lookup := func(name string) (string, bool) {
		if v, ok := s.Answers[name]; ok {
			return v, true
		}
		i := slices.IndexFunc(p.Fields, func(f protocol.AppField) bool { return f.Variable == name })
		if i >= 0 && !p.Fields[i].Required {
			return p.Fields[i].Default, true
		}
		return "", false
	}
	passwords := map[string]bool{}
	if preview {
		for _, f := range p.Fields {
			if f.Kind == protocol.AppFieldPassword {
				passwords[f.Variable] = true
			}
		}
	}
	masked := map[*yaml.Node]string{}
	err = walkStrings(root, func(n *yaml.Node) error {
		if !strings.Contains(n.Value, "$") {
			return nil
		}
		v, err := interpolate(n.Value, lookup)
		if err != nil {
			return err
		}
		if len(passwords) > 0 {
			// Masking only nonempty lookup results keeps the same interpolation branches.
			usesPassword := false
			visible, _ := interpolate(n.Value, func(name string) (string, bool) {
				answer, ok := lookup(name)
				if answer != "" && passwords[name] {
					usesPassword = true
					return "********", ok
				}
				return answer, ok
			})
			if usesPassword {
				masked[n] = escape(visible)
			}
		}
		n.Value = escape(v)
		return nil
	})
	if err != nil {
		return "", err
	}
	var volumes []*yaml.Node
	for _, variable := range slices.Sorted(maps.Keys(storage)) {
		if storage[variable].Target == protocol.AppStorageHost {
			volumes = append(volumes, str("nex_"+strings.ToLower(variable)), mapping(str("name"), str(VolumeName(in.AppID, variable))))
		}
	}
	// The package's own declarations all became storage variables.
	del(root, "volumes")
	if len(volumes) > 0 {
		set(root, "volumes", mapping(volumes...))
	}

	if strings.TrimSpace(s.Overrides) != "" {
		over, err := load(s.Overrides)
		if err != nil {
			return "", fmt.Errorf("the edited file: %w", err)
		}
		if in.AllowLegacyOverrideLabels {
			stripReservedNetworkLabels(over)
		}
		// Review displays runtime-scoped service keys. Resolve those back to package
		// identities before merging so settings and hardware admission keep using
		// the original names, without creating a second service on each retry.
		overServices := get(over, "services")
		seen := map[string]bool{}
		if overServices != nil && overServices.Kind == yaml.MappingNode {
			for i := 0; i < len(overServices.Content); i += 2 {
				key := overServices.Content[i]
				for name := range services(root) {
					if key.Value == RenderedServiceName(in.AppID, name) {
						if get(get(root, "services"), key.Value) != nil {
							return "", fmt.Errorf("the edited file uses ambiguous service name %s", key.Value)
						}
						key.Value = name
						break
					}
				}
				if seen[key.Value] {
					return "", fmt.Errorf("the edited file specifies service %s more than once", key.Value)
				}
				seen[key.Value] = true
			}
		}
		var used []string
		err = walkStrings(over, func(n *yaml.Node) error {
			return eachRef(n.Value, func(r ref) { used = append(used, r.name) })
		})
		if err != nil {
			return "", fmt.Errorf("the edited file: %w", err)
		}
		if len(used) > 0 {
			return "", fmt.Errorf("the edited file uses ${%s}; write $$ for a literal $", used[0])
		}
		merge(root, over)
	}
	// Interpolation, or a quoted override, leaves a long-form port number a string, which Docker
	// refuses: it must be an integer. The decimal value is written, so 0100 cannot read as octal.
	for _, svc := range services(root) {
		for _, port := range items(get(svc, "ports")) {
			for _, key := range []string{"target", "published"} {
				if n := get(port, key); n != nil && n.Kind == yaml.ScalarNode {
					if number, err := strconv.Atoi(n.Value); err == nil {
						n.Tag, n.Style, n.Value = "!!int", 0, strconv.Itoa(number)
					}
				}
			}
		}
	}
	if !PublishesPorts(s, in.SwarmNetworks) {
		for _, svc := range services(root) {
			for get(svc, "ports") != nil {
				del(svc, "ports")
			}
		}
	}
	isDedicatedClusterPrimary := s.PrimaryNetwork != "" && s.PrimaryNetwork != "host" &&
		!slices.ContainsFunc(in.SwarmNetworks, func(n protocol.AppSwarmNetwork) bool { return n.ID == s.PrimaryNetwork })
	if isDedicatedClusterPrimary {
		for _, svc := range services(root) {
			for _, port := range items(get(svc, "ports")) {
				if value(get(port, "mode")) == "host" {
					return "", errors.New("host-mode published ports need the host or Swarm primary network; use ingress publication or turn published ports off")
				}
			}
		}
	}
	if err := checkNetworks(root, masked); err != nil {
		return "", err
	}

	if err := rejectHardwareMarkers(root); err != nil {
		return "", err
	}
	// Copies and hosts are Nex settings; an edited file does not change them. An application
	// attached to networks runs only on hosts every one of them reaches.
	hostIDs := s.HostIDs
	if in.Reach != nil {
		hostIDs = slices.DeleteFunc(slices.Clone(in.Reach), func(h string) bool { return len(s.HostIDs) > 0 && !slices.Contains(s.HostIDs, h) })
		if len(hostIDs) == 0 {
			return "", errors.New("no host it may run on reaches all its networks")
		}
	}
	var constraints []string
	switch {
	case len(hostIDs) == 1:
		constraints = []string{"node.labels.nex.host == " + hostIDs[0]}
	case len(hostIDs) > 1:
		// Swarm constraints are all required, so "one of these hosts" is "none of the others".
		for _, h := range in.Hosts {
			if !slices.Contains(hostIDs, h) {
				constraints = append(constraints, "node.labels.nex.host != "+h)
			}
		}
	}
	// Keep policy-bearing tasks off unverified or older Swarm workers.
	if s.PrimaryNetwork != "" {
		constraints = append(constraints, "node.labels.nex.policy == 1")
	}
	// Without redundancy settings every service runs s.Copies, as installs before them did; with
	// them only the package's scaled services do.
	hosts := len(in.Hosts)
	if len(hostIDs) > 0 {
		hosts = len(hostIDs)
	}
	// The update order follows the ports the merged, published file keeps, not the package's.
	order := updateOrder(p, s, scaledHostPorts(root, p.Scale))
	for name, svc := range services(root) {
		if svc.Kind != yaml.MappingNode {
			continue // checkServices refuses it below
		}
		deploy := child(svc, "deploy")
		copies := s.Copies
		if s.Redundancy != nil {
			isScaled := slices.Contains(p.Scale, name)
			if !isScaled {
				copies = 1
			}
			renderRedundancy(svc, name, *s.Redundancy, copies, isScaled, order, hosts)
			if err := sharedMemoryFits(svc, name, s.Redundancy.Resources, masked); err != nil {
				return "", err
			}
		}
		set(deploy, "replicas", num(copies))
		if len(constraints) > 0 {
			list := sequence(child(deploy, "placement"), "constraints")
			for _, c := range constraints {
				if !slices.ContainsFunc(list.Content, func(n *yaml.Node) bool { return n.Value == c }) {
					list.Content = append(list.Content, str(c))
				}
			}
		}
	}
	for name, h := range in.Hardware {
		svc := get(get(root, "services"), name)
		if svc == nil {
			return "", fmt.Errorf("hardware is set for service %s, which this application does not have", name)
		}
		if s.Copies != 1 {
			return "", errors.New("an application that uses hardware must run exactly one copy")
		}
		deploy := child(svc, "deploy")
		if h.Stage {
			set(deploy, "replicas", num(0))
		}
		set(child(deploy, "update_config"), "order", str("stop-first"))
		set(child(deploy, "rollback_config"), "order", str("stop-first"))
		list := sequence(child(deploy, "placement"), "constraints")
		list.Content = append(list.Content, str("node.labels."+h.Label+" == "+h.Digest))
		if labels := get(svc, "labels"); labels != nil && labels.Kind == yaml.SequenceNode {
			normalized := mapping()
			for _, label := range labels.Content {
				key, value, _ := strings.Cut(label.Value, "=")
				v := str(value)
				k := set(normalized, key, v)
				if visible, ok := masked[label]; ok {
					visibleKey, visibleValue, _ := strings.Cut(visible, "=")
					if visibleKey != key {
						masked[k] = visibleKey
					}
					masked[v] = visibleValue
				}
			}
			set(svc, "labels", normalized)
		}
		markers := map[string]string{appruntime.LabelApp: in.AppID, appruntime.LabelService: name, appruntime.LabelRevision: h.Revision, appruntime.LabelDigest: h.Digest, appruntime.LabelToken: h.Token}
		for _, k := range slices.Sorted(maps.Keys(markers)) {
			v := markers[k]
			set(child(svc, "labels"), k, str(v))
		}
	}
	swarmByID := map[string]protocol.AppSwarmNetwork{}
	for _, n := range in.SwarmNetworks {
		swarmByID[n.ID] = n
	}
	primarySwarm, isPrimarySwarm := swarmByID[s.PrimaryNetwork]

	// Application traffic between hosts crosses the management network, so every network the
	// stack makes, its default one included, is encrypted. Normalize YAML null network entries
	// (e.g. `networks:\n  backend:`) to mappings so they never skip encryption or isolation.
	// When an isolated (--internal) custom Swarm overlay is the primary network, mark every
	// stack-created overlay internal and give it a distinct internal network key so editing an
	// existing stack from external <-> internal makes Docker create a fresh network with the new
	// isolation policy rather than reusing the old one.
	networks := child(root, "networks")
	if get(networks, "default") == nil {
		set(networks, "default", mapping())
	}
	for i := 0; i < len(networks.Content); i += 2 {
		val := networks.Content[i+1]
		if val.Kind == yaml.ScalarNode && val.Tag == "!!null" {
			networks.Content[i+1] = mapping()
		}
	}
	internalRename := map[string]string{}
	usedInternalNames := map[string]bool{}
	for name, n := range pairs(networks) {
		if n.Kind != yaml.MappingNode {
			continue
		}
		if driver := value(get(n, "driver")); value(get(n, "external")) == "true" || driver != "" && driver != "overlay" {
			continue
		}
		set(child(n, "driver_opts"), "encrypted", str("true"))
		if isPrimarySwarm && primarySwarm.Internal {
			set(n, "internal", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
			candidate := name + "_internal"
			for suffix := 2; get(networks, candidate) != nil || usedInternalNames[candidate]; suffix++ {
				candidate = name + "_internal_" + strconv.Itoa(suffix)
			}
			internalRename[name] = candidate
			usedInternalNames[candidate] = true
		}
	}
	if len(internalRename) > 0 {
		for i := 0; i < len(networks.Content); i += 2 {
			if renamed, ok := internalRename[networks.Content[i].Value]; ok {
				networks.Content[i].Value = renamed
			}
		}
		for _, svc := range services(root) {
			attached := get(svc, "networks")
			if attached == nil || len(attached.Content) == 0 {
				if renamed, ok := internalRename["default"]; ok {
					set(svc, "networks", mapping(str(renamed), mapping()))
				}
				continue
			}
			switch attached.Kind {
			case yaml.SequenceNode:
				for _, item := range attached.Content {
					if renamed, ok := internalRename[item.Value]; ok {
						item.Value = renamed
					}
				}
			case yaml.MappingNode:
				for i := 0; i < len(attached.Content); i += 2 {
					if renamed, ok := internalRename[attached.Content[i].Value]; ok {
						attached.Content[i].Value = renamed
					}
				}
			}
		}
	}
	defaultStackNet := cmp.Or(internalRename["default"], "default")

	// Track Core-added external attachment keys so we never add package service aliases to them
	// and never collide with existing stack-private network names.
	attachedKeys := map[string]bool{sharedNetworkKey: true}
	// Keep companion services on the application's private networks. Its primary service also
	// joins Core's shared overlay (nex-apps) unless a custom Docker Swarm overlay was chosen as
	// the primary network, which replaces nex-apps for isolation.
	primary := get(get(root, "services"), p.PrimaryService)
	if primary == nil || primary.Kind != yaml.MappingNode {
		return "", fmt.Errorf("primary service %s is missing", p.PrimaryService)
	}
	if !isPrimarySwarm {
		set(networks, sharedNetworkKey, mapping(str("external"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}, str("name"), str(SharedNetworkName)))
		attachNetwork(primary, sharedNetworkKey, defaultStackNet, mapping(str("aliases"), &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{str(protocol.AppDNSName(s.Name))}}))
	}
	// Each custom Docker Swarm network attachment joins its target service to that Core-owned
	// encrypted overlay network, publishing the application's DNS name on the primary service plus
	// any operator-chosen aliases.
	swarmKeys := map[string]string{}
	nextSwarmIdx := 0
	for _, att := range s.SwarmNetworks {
		net, ok := swarmByID[att.NetworkID]
		if !ok {
			return "", fmt.Errorf("Docker Swarm network %s is not in this cluster", att.NetworkID)
		}
		svcName := cmp.Or(att.Service, p.PrimaryService)
		svc := get(get(root, "services"), svcName)
		if svc == nil || svc.Kind != yaml.MappingNode {
			return "", fmt.Errorf("Docker Swarm network attachment: no service %s", svcName)
		}
		key, exists := swarmKeys[net.ID]
		if !exists {
			for {
				candidate := swarmPrefix + "_" + strconv.Itoa(nextSwarmIdx)
				nextSwarmIdx++
				if get(networks, candidate) == nil {
					key = candidate
					break
				}
			}
			swarmKeys[net.ID] = key
			attachedKeys[key] = true
			extName := net.Name
			if !preview && in.SwarmNetworkDockerIDs[net.ID] != "" {
				extName = in.SwarmNetworkDockerIDs[net.ID]
			}
			set(networks, key, mapping(str("external"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}, str("name"), str(extName)))
		}
		var aliases []*yaml.Node
		seenAlias := map[string]bool{}
		if svcName == p.PrimaryService {
			dnsName := protocol.AppDNSName(s.Name)
			aliases = append(aliases, str(dnsName))
			seenAlias[dnsName] = true
		}
		for _, alias := range att.Aliases {
			if !seenAlias[alias] {
				aliases = append(aliases, str(alias))
				seenAlias[alias] = true
			}
		}
		opts := mapping()
		if len(aliases) > 0 {
			set(opts, "aliases", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: aliases})
		}
		attachNetwork(svc, key, defaultStackNet, opts)
	}
	// Each network attachment joins its service to the network Core made for it, which it names.
	for i, n := range s.Networks {
		if i >= len(in.LAN) || in.LAN[i] == "" {
			continue
		}
		svc := get(get(root, "services"), n.Service)
		if svc == nil || svc.Kind != yaml.MappingNode {
			return "", fmt.Errorf("network attachment: no service %s", n.Service)
		}
		key := lanPrefix + strconv.Itoa(i)
		attachedKeys[key] = true
		set(networks, key, mapping(str("external"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}, str("name"), str(in.LAN[i])))
		switch attached := get(svc, "networks"); {
		case attached == nil:
			// It used the stack's default network implicitly; it keeps it.
			set(svc, "networks", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{str(defaultStackNet), str(key)}})
		case attached.Kind == yaml.MappingNode:
			set(attached, key, mapping())
		default:
			sequence(svc, "networks").Content = append(sequence(svc, "networks").Content, str(key))
		}
		// The attachment's address can be held by one copy at a time, so the old copy stops
		// before its replacement starts.
		deploy := child(svc, "deploy")
		set(child(deploy, "update_config"), "order", str("stop-first"))
		set(child(deploy, "rollback_config"), "order", str("stop-first"))
	}
	if err := checkServices(root, allowed, masked); err != nil {
		return "", err
	}

	// Docker stack deploy appends the Compose service key as an alias on EVERY network.
	// Scope those keys so a second install cannot publish the package name on nex-apps.
	// Package names remain aliases only on private networks; all settings above use them.
	for name, svc := range services(root) {
		if attached := get(svc, "networks"); attached == nil || len(attached.Content) == 0 {
			set(svc, "networks", mapping(str(defaultStackNet), mapping()))
		}
		if attached := get(svc, "networks"); attached != nil && attached.Kind == yaml.SequenceNode {
			set(svc, "networks", networkMapping(attached))
		}
		for network := range pairs(get(svc, "networks")) {
			if attachedKeys[network] {
				continue
			}
			aliases := sequence(child(get(svc, "networks"), network), "aliases")
			aliases.Content = append(aliases.Content, str(name))
		}
	}
	declared := get(root, "services")
	for i := 0; i < len(declared.Content); i += 2 {
		declared.Content[i].Value = RenderedServiceName(in.AppID, declared.Content[i].Value)
	}

	if len(masked) > 0 {
		applyPreviewMasks(root, masked)
	}
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}

func applyPreviewMasks(n *yaml.Node, masked map[*yaml.Node]string) {
	if visible, ok := masked[n]; ok {
		n.Value = visible
	}
	if n.Kind == yaml.MappingNode {
		// Reserve literal keys first. Identical masks get distinct keys without using the passwords.
		used := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if _, hidden := masked[key]; !hidden {
				used[key.Value] = true
			}
		}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if visible, hidden := masked[key]; hidden {
				key.Value = visible
				for suffix := 2; used[key.Value]; suffix++ {
					key.Value = visible + "-" + strconv.Itoa(suffix)
				}
				used[key.Value] = true
			}
			applyPreviewMasks(n.Content[i+1], masked)
		}
		return
	}
	for _, child := range n.Content {
		applyPreviewMasks(child, masked)
	}
}

// Core's redundancy defaults, in seconds.
const (
	updateDelaySeconds   = 10
	updateMonitorSeconds = 30
	restartDelaySeconds  = 5
)

// spreadLabel is the node label that names each host, by which copies spread.
const spreadLabel = "node.labels.nex.host"

// renderRedundancy writes the operator's redundancy settings into one service that runs copies
// copies, and Core's default wherever neither the operator nor the package set a value. A scaled
// service spreads its copies over the hosts and replaces them one at a time in order; hosts is how
// many hosts the application may run on. Network attachments and hardware later force stop-first.
func renderRedundancy(svc *yaml.Node, name string, r protocol.AppRedundancy, copies int, scaled bool, order string, hosts int) {
	deploy := child(svc, "deploy")
	if scaled {
		u := r.Update
		parallelism := max(u.Parallelism, 1)
		if copies > 1 {
			placement := child(deploy, "placement")
			preferences := sequence(placement, "preferences")
			if !slices.ContainsFunc(preferences.Content, func(n *yaml.Node) bool { return value(get(n, "spread")) == spreadLabel }) {
				preferences.Content = append(preferences.Content, mapping(str("spread"), str(spreadLabel)))
			}
			// One copy per host by default, while the hosts also leave room for a start-first
			// update's new copies; a full cap would stall that update.
			perHost := r.MaxPerHost
			room := copies
			if order == protocol.AppUpdateStartFirst {
				room += parallelism
			}
			if perHost == 0 && hosts >= room {
				perHost = 1
			}
			if perHost > 0 {
				set(placement, "max_replicas_per_node", num(perHost))
			}
		}
		for _, key := range []string{"update_config", "rollback_config"} {
			c := child(deploy, key)
			fill(c, "order", u.Order != "", str(order))
			fill(c, "parallelism", u.Parallelism != 0, num(parallelism))
			fill(c, "delay", u.DelaySeconds != 0, seconds(cmp.Or(u.DelaySeconds, updateDelaySeconds)))
			fill(c, "monitor", u.MonitorSeconds != 0, seconds(cmp.Or(u.MonitorSeconds, updateMonitorSeconds)))
		}
		// A rollback cannot itself roll back, so only the update has a failure action.
		fill(child(deploy, "update_config"), "failure_action", u.FailureAction != "", str(cmp.Or(u.FailureAction, protocol.AppUpdateRollback)))
	}

	rs := r.Restart
	restart := child(deploy, "restart_policy")
	fill(restart, "condition", rs.Condition != "", str(cmp.Or(rs.Condition, protocol.AppRestartAny)))
	fill(restart, "delay", rs.DelaySeconds != 0, seconds(cmp.Or(rs.DelaySeconds, restartDelaySeconds)))
	if rs.MaxAttempts != 0 {
		set(restart, "max_attempts", num(rs.MaxAttempts))
	}
	if rs.WindowSeconds != 0 {
		set(restart, "window", seconds(rs.WindowSeconds))
	}

	if i := slices.IndexFunc(r.Health, func(h protocol.AppHealthCheck) bool { return h.Service == name }); i >= 0 {
		h := r.Health[i]
		if h.Disable {
			set(svc, "healthcheck", mapping(str("disable"), &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}))
		} else {
			hc := child(svc, "healthcheck")
			test := h.Command
			if h.HTTPPath != "" {
				// The image needs wget or curl; most that serve a web page have one.
				url := "'" + strings.ReplaceAll("http://127.0.0.1:"+strconv.Itoa(h.Port)+h.HTTPPath, "'", `'\''`) + "'"
				test = "wget -q -O /dev/null " + url + " || curl -fsS -o /dev/null " + url
			}
			if test != "" {
				del(hc, "disable")
				set(hc, "test", &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{str("CMD-SHELL"), str(escape(test))}})
			}
			for _, t := range []struct {
				key string
				n   int
			}{{"interval", h.IntervalSeconds}, {"timeout", h.TimeoutSeconds}, {"start_period", h.StartPeriodSeconds}} {
				if t.n != 0 {
					set(hc, t.key, seconds(t.n))
				}
			}
			if h.Retries != 0 {
				set(hc, "retries", num(h.Retries))
			}
		}
	}

	if i := slices.IndexFunc(r.Resources, func(res protocol.AppResources) bool { return res.Service == name }); i >= 0 {
		res := r.Resources[i]
		for _, t := range []struct {
			key         string
			cpu, memory int
		}{{"limits", res.CPUMillis, res.MemoryMiB}, {"reservations", res.ReserveCPUMillis, res.ReserveMemoryMiB}} {
			if t.cpu != 0 {
				set(child(child(deploy, "resources"), t.key), "cpus", str(strconv.FormatFloat(float64(t.cpu)/1000, 'f', -1, 64)))
			}
			if t.memory != 0 {
				set(child(child(deploy, "resources"), t.key), "memory", str(strconv.Itoa(t.memory)+"M"))
			}
		}
		if res.SharedMemoryMiB != 0 {
			// Swarm ignores shm_size, so /dev/shm is a tmpfs of that size in place of the package's.
			for _, key := range []string{"volumes", "tmpfs"} {
				if list := get(svc, key); list != nil && list.Kind == yaml.SequenceNode {
					list.Content = slices.DeleteFunc(list.Content, onSharedMemory)
				} else if list != nil && onSharedMemory(list) {
					del(svc, key)
				}
			}
			volumes := sequence(svc, "volumes")
			volumes.Content = append(volumes.Content, mapping(str("type"), str("tmpfs"), str("target"), str("/dev/shm"),
				str("tmpfs"), mapping(str("size"), num(res.SharedMemoryMiB<<20))))
		}
		if res.OpenFiles != 0 {
			set(child(svc, "ulimits"), "nofile", mapping(str("soft"), num(res.OpenFiles), str("hard"), num(res.OpenFiles)))
		}
		if res.StopSeconds != 0 {
			set(svc, "stop_grace_period", seconds(res.StopSeconds))
		}
		if res.Init {
			set(svc, "init", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
		}
	}
}

// onSharedMemory reports whether a volume or tmpfs entry mounts something on /dev/shm.
func onSharedMemory(v *yaml.Node) bool {
	_, target := volumeSides(v)
	path, _, _ := strings.Cut(v.Value, ":")
	return target == "/dev/shm" || v.Kind == yaml.ScalarNode && path == "/dev/shm"
}

// composeBytes is a size as a compose file writes one: 536870912, 512m, 1.5GiB.
var composeBytes = regexp.MustCompile(`^(\d+(?:\.\d+)?) ?([kKmMgGtTpP]?)[iI]?[bB]?$`)

// sharedMemoryFits refuses a service's shared memory above its rendered memory limit, the
// operator's or the package's own, since the copy's memory counts it.
func sharedMemoryFits(svc *yaml.Node, name string, resources []protocol.AppResources, masked map[*yaml.Node]string) error {
	i := slices.IndexFunc(resources, func(res protocol.AppResources) bool { return res.Service == name })
	if i < 0 || resources[i].SharedMemoryMiB == 0 {
		return nil
	}
	memory := get(get(get(get(svc, "deploy"), "resources"), "limits"), "memory")
	limit := value(memory)
	m := composeBytes.FindStringSubmatch(limit)
	if m == nil {
		return nil // no limit, or one written in a way Core does not read
	}
	n, _ := strconv.ParseFloat(m[1], 64)
	power := strings.Index("bkmgtp", strings.ToLower(cmp.Or(m[2], "b")))
	if float64(resources[i].SharedMemoryMiB<<20) > n*float64(uint64(1)<<(10*power)) {
		if _, hidden := masked[memory]; hidden {
			return fmt.Errorf("resources: shared memory for %s is more than its memory limit", name)
		}
		return fmt.Errorf("resources: shared memory for %s is more than its memory limit of %s", name, limit)
	}
	return nil
}

// fill sets key to v when the operator chose v, or when the package left key unset.
func fill(m *yaml.Node, key string, chosen bool, v *yaml.Node) {
	if chosen || get(m, key) == nil {
		set(m, key, v)
	}
}

func seconds(n int) *yaml.Node { return str(strconv.Itoa(n) + "s") }

// attachNetwork adds one service network in long form, preserving every existing attachment.
func attachNetwork(svc *yaml.Node, name, defaultNet string, options *yaml.Node) {
	attached := get(svc, "networks")
	switch {
	case attached == nil || len(attached.Content) == 0:
		set(svc, "networks", mapping(str(defaultNet), mapping(), str(name), options))
	case attached.Kind == yaml.MappingNode:
		set(attached, name, options)
	default:
		long := networkMapping(attached)
		set(long, name, options)
		set(svc, "networks", long)
	}
}

// RenderedStackNetwork describes one stack-created Docker network emitted by Render.
type RenderedStackNetwork struct {
	Name     string
	Internal bool
}

// RenderedStackNetworks returns the Docker network names and expected internal flags of every
// stack-owned (non-external) network actually referenced by at least one service in a rendered
// Compose file. Docker CLI 26.1.5 only creates stack networks referenced by services.
func RenderedStackNetworks(rendered, stack string) ([]RenderedStackNetwork, error) {
	root, err := load(rendered)
	if err != nil {
		return nil, err
	}
	referenced := map[string]bool{}
	for _, svc := range services(root) {
		attached := get(svc, "networks")
		if attached == nil || len(attached.Content) == 0 {
			referenced["default"] = true
			continue
		}
		for _, n := range items(attached) {
			referenced[n.Value] = true
		}
		for key := range pairs(attached) {
			referenced[key] = true
		}
	}
	var out []RenderedStackNetwork
	for key, n := range pairs(get(root, "networks")) {
		if !referenced[key] || n == nil || n.Kind != yaml.MappingNode || strings.EqualFold(value(get(n, "external")), "true") {
			continue
		}
		out = append(out, RenderedStackNetwork{
			Name:     stack + "_" + key,
			Internal: strings.EqualFold(value(get(n, "internal")), "true"),
		})
	}
	return out, nil
}

// networkMapping promotes sequence entries to keys and keeps their preview masks attached.
func networkMapping(attached *yaml.Node) *yaml.Node {
	long := mapping()
	for _, n := range items(attached) {
		if get(long, n.Value) == nil {
			*n = *str(n.Value)
			long.Content = append(long.Content, n, mapping())
		}
	}
	return long
}

// storageChoices maps every storage variable and extra folder to its location.
func storageChoices(p Package, s protocol.AppSettings) (map[string]protocol.AppStorage, error) {
	chosen := map[string]protocol.AppStorage{}
	for _, st := range s.Storage {
		chosen[st.Variable] = st
	}
	out := map[string]protocol.AppStorage{}
	for _, f := range p.Fields {
		if f.Kind != protocol.AppFieldStorage {
			continue
		}
		st, ok := chosen[f.Variable]
		if !ok {
			return nil, fmt.Errorf("choose where %s is stored", f.Label)
		}
		out[f.Variable] = st
	}
	for _, m := range s.Advanced.Mounts {
		v := m.Storage.Variable
		if !variableName.MatchString(v) {
			return nil, fmt.Errorf("extra folder %s needs a name of letters, digits and _", m.Path)
		}
		if prev, ok := out[v]; ok && prev != m.Storage {
			return nil, fmt.Errorf("storage %s has two different locations", v)
		}
		if slices.ContainsFunc(p.Fields, func(f protocol.AppField) bool { return f.Variable == v && f.Kind != protocol.AppFieldStorage }) {
			return nil, fmt.Errorf("extra folder name %s is already a setting", v)
		}
		out[v] = m.Storage
	}
	// Host volumes are named by the lowercase variable.
	lower := map[string]string{}
	for v := range out {
		if prev, ok := lower[strings.ToLower(v)]; ok {
			return nil, fmt.Errorf("storage %s and %s differ only in case", prev, v)
		}
		lower[strings.ToLower(v)] = v
	}
	return out, nil
}

// hostStorage reports whether any of the application's storage is on a host.
func hostStorage(p Package, s protocol.AppSettings) bool {
	for _, st := range s.Storage {
		if st.Target == protocol.AppStorageHost && slices.ContainsFunc(p.Fields, func(f protocol.AppField) bool {
			return f.Variable == st.Variable && f.Kind == protocol.AppFieldStorage
		}) {
			return true
		}
	}
	return slices.ContainsFunc(s.Advanced.Mounts, func(m protocol.AppMount) bool { return m.Storage.Target == protocol.AppStorageHost })
}

// setEnv sets one environment variable in either Compose form.
func setEnv(svc *yaml.Node, name, value string) {
	env := get(svc, "environment")
	if env != nil && env.Kind == yaml.SequenceNode {
		for _, e := range env.Content {
			if k, _, _ := strings.Cut(e.Value, "="); k == name {
				e.Value = name + "=" + value
				return
			}
		}
		env.Content = append(env.Content, str(name+"="+value))
		return
	}
	set(child(svc, "environment"), name, str(value))
}

// merge lays src over dst: mappings merge, anything else replaces.
func merge(dst, src *yaml.Node) {
	for k, v := range pairs(src) {
		if d := get(dst, k); d != nil && d.Kind == yaml.MappingNode && v.Kind == yaml.MappingNode {
			merge(d, v)
		} else {
			set(dst, k, v)
		}
	}
}

// child returns the mapping under key, replacing anything else there.
func child(m *yaml.Node, key string) *yaml.Node {
	c := get(m, key)
	if c == nil || c.Kind != yaml.MappingNode {
		c = mapping()
		set(m, key, c)
	}
	return c
}

// sequence returns the sequence under key, replacing anything else there.
func sequence(m *yaml.Node, key string) *yaml.Node {
	c := get(m, key)
	if c == nil || c.Kind != yaml.SequenceNode {
		c = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		set(m, key, c)
	}
	return c
}

func escape(s string) string { return strings.ReplaceAll(s, "$", "$$") }

// VolumeName is the host's named volume that holds one "This host" folder of an application.
func VolumeName(appID, variable string) string {
	return protocol.Application{ID: appID}.StackName() + "-" + strings.ToLower(variable)
}

// StorageBindName changes the actual bind source whenever its share or folder changes. A task
// scheduled before a returning host applies its binds then waits for an absent path, never an
// old location. The name is derived from Core's durable settings and survives interrupted deploys.
func StorageBindName(appID string, st protocol.AppStorage) string {
	if st.Path == "" {
		st.Path = protocol.NexShareAppsDir + "/" + appID + "/" + st.Variable
	}
	b, _ := json.Marshal(st)
	return fmt.Sprintf("%s/%s-%x", appID, st.Variable, sha256.Sum256(b))
}

// HardwareService is supplied only by Core after policy admission.
type HardwareService struct {
	Label, Digest, Revision, Token string
	Stage                          bool
}

func rejectHardwareMarkers(root *yaml.Node) error {
	if strings.Contains(root.Value, appruntime.LabelPrefix) || strings.HasPrefix(root.Value, "NEX_HARDWARE_") || strings.HasPrefix(root.Value, "com.docker.swarm.") || strings.Contains(root.Value, "nex.hardware.") {
		return errors.New("the application uses a name or label reserved for Nex hardware access or Docker Swarm; remove it")
	}
	for _, child := range root.Content {
		if err := rejectHardwareMarkers(child); err != nil {
			return err
		}
	}
	return nil
}

// RenderedServiceName is the stable Compose key, derived entirely from Core application state.
// The underscore keeps Docker's automatic alias distinct from operator DNS labels.
func RenderedServiceName(appID, service string) string {
	return protocol.Application{ID: appID}.StackName() + "_" + service
}

// PackageServiceName restores package names in observations, including older running stacks.
func PackageServiceName(stack, service string) string {
	return strings.TrimPrefix(service, stack+"_")
}
