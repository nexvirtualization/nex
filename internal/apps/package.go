// SPDX-License-Identifier: AGPL-3.0-only

// Package apps reads and renders application Compose files for Nex Core. It does no I/O.
//
//   - Parse reads a Compose file with an optional x-nex block into a Package: the manifest, the
//     services and images, and the operator questions (Fields) inferred from the file's variables.
//     Every folder is storage the operator places: a ${VAR} volume source or a named volume
//     becomes a storage field, and a literal host path is refused.
//   - Package.ValidateCatalogue adds the rules a catalogue package must meet.
//   - Check lists the problems with an operator's settings on a cluster, and Failover gives the
//     one-line failover label for them.
//   - Render produces the file Core passes to docker stack deploy.
//   - PublishedPorts lists the ports a rendered file publishes, and WebAddresses
//     resolves the package's web interface to the addresses it answers at.
package apps

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Categories are the catalogue's categories.
var Categories = []string{
	"media", "downloads", "productivity", "reading", "photos", "documents", "home-automation",
	"networking", "security", "development", "monitoring", "tools", "communication", "finance",
	"games", "ai", "management", "other",
}

const (
	maxVariables = 64
	// maxNodes bounds the file once its YAML aliases are expanded.
	maxNodes = 100000
	// maxRangePorts bounds the ports one port range lists in Runs and Ports.
	maxRangePorts = 64
)

var (
	variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	packageID    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// Architectures are the CPU architectures, as image platforms name them, a package may list.
	Architectures = []string{"amd64", "arm64", "arm", "386", "ppc64le", "s390x", "riscv64"}
)

// Package is what Core understands of one Compose file.
type Package struct {
	Name, Summary, Description, Category string
	Website, Source, License             string
	// Publisher is who maintains it; Docs and ReleaseNotes are links.
	Publisher, Docs, ReleaseNotes string
	// PostInstall is what to do after installing it, and FirstSignIn how to sign in the first
	// time, such as the default user and where the generated password is. Plain text.
	PostInstall, FirstSignIn string
	Scalable                 bool
	// Scale are the services that may run several copies, sorted: x-nex.scale, or the primary
	// service alone for scalable: true. Empty unless Scalable.
	Scale []string
	Tags  []string
	// Kind is "" or "container".
	Kind           string
	Services       []string // sorted
	PrimaryService string   // reached through the application's inter-application DNS name
	// Fields are the operator questions, in the order the file first uses them.
	Fields []protocol.AppField
	// Images holds each service's image, in file order.
	Images []string
	// Version is the application's version: x-nex.version, or the primary service's image tag
	// unless that is latest. Empty when neither says one.
	Version string
	// Web is the web interface the package declares. A file without x-nex gets the first TCP
	// port its primary service publishes, over http. Nil when it has none.
	Web *protocol.AppWebInterface
	// Architectures are the CPU architectures its images run on, empty when it does not say;
	// MemoryMiB is its rough memory need, 0 when it does not say.
	Architectures []string
	MemoryMiB     int
	// WorksWith are catalogue apps it is often used with, by package ID.
	WorksWith []string
	// Runs is each service as it runs with the default answers, in file order; Ports the ports
	// it opens with them.
	Runs  []protocol.AppServiceInfo
	Ports []protocol.CataloguePort

	// volumes maps each named volume to the storage variable it became.
	volumes map[string]string
}

type manifest struct {
	Name        string            `yaml:"name"`
	Summary     string            `yaml:"summary"`
	Description string            `yaml:"description"`
	Category    string            `yaml:"category"`
	Website     string            `yaml:"website"`
	Source      string            `yaml:"source"`
	License     string            `yaml:"license"`
	Scalable    bool              `yaml:"scalable"`
	Scale       []string          `yaml:"scale"`
	Primary     string            `yaml:"primary_service"`
	Tags        []string          `yaml:"tags"`
	Kind        string            `yaml:"kind"`
	Options     map[string]option `yaml:"options"`

	Version       string                    `yaml:"version"`
	Publisher     string                    `yaml:"publisher"`
	Docs          string                    `yaml:"docs"`
	ReleaseNotes  string                    `yaml:"release_notes"`
	Web           *protocol.AppWebInterface `yaml:"web"`
	Architectures []string                  `yaml:"architectures"`
	MemoryMiB     int                       `yaml:"memory_mib"`
	WorksWith     []string                  `yaml:"works_with"`
	PostInstall   string                    `yaml:"post_install"`
	FirstSignIn   string                    `yaml:"first_sign_in"`
}

// option is a label, or the long form {label, type, help, generate}.
type option struct {
	Label    string        `yaml:"label"`
	Type     string        `yaml:"type"`
	Help     string        `yaml:"help"`
	Generate *secretFormat `yaml:"generate"`
}

func (o *option) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		o.Label = n.Value
		return nil
	}
	type plain option
	return n.Decode((*plain)(o))
}

// Parse reads a Compose file. A file without x-nex is a custom application: its questions are
// labelled with their variable names.
func Parse(compose string) (Package, error) {
	root, err := load(compose)
	if err != nil {
		return Package{}, err
	}
	return parse(root, false)
}

// ParseExisting reads an already-stored Compose file, stripping reserved Nex/stack network labels
// that predated the network-label restriction so installed, kept, and backed-up applications
// remain manageable and recoverable across upgrades.
func ParseExisting(compose string) (Package, error) {
	root, err := load(compose)
	if err != nil {
		return Package{}, err
	}
	return parse(root, true)
}

// parse reads a loaded file and removes its x-nex block.
func parse(root *yaml.Node, allowLegacyNetworkLabels bool) (Package, error) {
	var m manifest
	x := get(root, "x-nex")
	if x != nil {
		if err := x.Decode(&m); err != nil {
			return Package{}, fmt.Errorf("x-nex: %w", err)
		}
		del(root, "x-nex")
	}
	if err := m.valid(); err != nil {
		return Package{}, err
	}
	switch m.Kind {
	case "", "container":
	case "vm":
		return Package{}, errors.New("VM applications are not supported yet")
	default:
		return Package{}, fmt.Errorf("unknown application kind %q", m.Kind)
	}
	if err := checkServices(root, nil, nil); err != nil {
		return Package{}, err
	}
	if allowLegacyNetworkLabels {
		stripReservedNetworkLabels(root)
	}
	if err := checkNetworks(root, nil); err != nil {
		return Package{}, err
	}
	p := Package{
		Name: m.Name, Summary: m.Summary, Description: m.Description, Category: m.Category,
		Website: m.Website, Source: m.Source, License: m.License, Tags: m.Tags, Kind: m.Kind,
		Publisher: m.Publisher, Docs: m.Docs, ReleaseNotes: m.ReleaseNotes, PostInstall: m.PostInstall, FirstSignIn: m.FirstSignIn,
		Architectures: m.Architectures, MemoryMiB: m.MemoryMiB, WorksWith: m.WorksWith,
	}
	firstService := ""
	images := map[string]string{}
	for name, svc := range services(root) {
		if firstService == "" {
			firstService = name
		}
		p.Services = append(p.Services, name)
		p.Images = append(p.Images, get(svc, "image").Value)
		images[name] = get(svc, "image").Value
	}
	slices.Sort(p.Services)
	var err error
	var portService string
	p.Fields, portService, p.volumes, err = questions(root, m.Options)
	if err != nil {
		return p, err
	}
	p.PrimaryService = m.Primary
	p.PrimaryService = cmp.Or(p.PrimaryService, portService)
	if p.PrimaryService == "" && len(p.Services) > 0 {
		p.PrimaryService = firstService
	}
	if !slices.Contains(p.Services, p.PrimaryService) {
		return Package{}, fmt.Errorf("primary service %q is not a service in the file", p.PrimaryService)
	}
	p.Version = m.Version
	if tag, _ := imageTag(images[p.PrimaryService]); p.Version == "" && !strings.EqualFold(tag, "latest") {
		p.Version = tag
	}
	for _, name := range m.Scale {
		if !slices.Contains(p.Services, name) {
			return Package{}, fmt.Errorf("x-nex scale: %s is not a service in the file", name)
		}
	}
	p.Scale = slices.Compact(slices.Sorted(slices.Values(m.Scale)))
	if len(p.Scale) == 0 && m.Scalable {
		p.Scale = []string{p.PrimaryService}
	}
	p.Scalable = len(p.Scale) > 0
	p.Runs, p.Ports = serviceRuns(root, p)
	switch {
	case m.Web != nil:
		web := *m.Web
		web.Service, web.Scheme = cmp.Or(web.Service, p.PrimaryService), cmp.Or(web.Scheme, "http")
		if !slices.Contains(p.Services, web.Service) {
			return Package{}, fmt.Errorf("x-nex web: %s is not a service in the file", web.Service)
		}
		p.Web = &web
	case x == nil:
		i := slices.IndexFunc(p.Runs, func(r protocol.AppServiceInfo) bool { return r.Service == p.PrimaryService })
		if j := slices.IndexFunc(p.Runs[i].Ports, func(port protocol.AppPort) bool { return port.Protocol == "tcp" }); j >= 0 {
			p.Web = &protocol.AppWebInterface{Service: p.PrimaryService, Port: p.Runs[i].Ports[j].Target, Scheme: "http"}
		}
	}
	return p, nil
}

// valid checks the x-nex details Core shows or uses as given.
func (m manifest) valid() error {
	if m.Version != "" && (len(m.Version) > 64 || strings.EqualFold(m.Version, "latest") || strings.IndexFunc(m.Version, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0) {
		return fmt.Errorf("x-nex version %q must be the application's own version, such as 1.2.3", m.Version)
	}
	if w := m.Web; w != nil {
		if w.Port < 1 || w.Port > 65535 {
			return errors.New("x-nex web needs the port its service listens on, from 1 to 65535")
		}
		if w.Scheme != "" && w.Scheme != "http" && w.Scheme != "https" {
			return errors.New("x-nex web scheme must be http or https")
		}
		if w.Path != "" && (!strings.HasPrefix(w.Path, "/") || len(w.Path) > 256 || strings.ContainsAny(w.Path, "?#") || strings.IndexFunc(w.Path, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0) {
			return errors.New("x-nex web path must start with / and be up to 256 characters without spaces, ? or #")
		}
	}
	for _, a := range m.Architectures {
		if !slices.Contains(Architectures, a) {
			return fmt.Errorf("x-nex architectures: unknown architecture %q; use %s", a, strings.Join(Architectures, ", "))
		}
	}
	if m.MemoryMiB < 0 || m.MemoryMiB > 4<<20 {
		return errors.New("x-nex memory_mib must be 0 to 4194304")
	}
	if len(m.WorksWith) > 16 {
		return errors.New("x-nex works_with lists at most 16 apps")
	}
	for _, id := range m.WorksWith {
		if !packageID.MatchString(id) {
			return fmt.Errorf("x-nex works_with: %q is not a catalogue app ID", id)
		}
	}
	if len(m.Publisher) > 128 || len(m.Docs) > 2048 || len(m.ReleaseNotes) > 2048 {
		return errors.New("x-nex publisher is at most 128 characters, and docs and release_notes at most 2048")
	}
	if len(m.PostInstall) > protocol.AppTextLimit || len(m.FirstSignIn) > protocol.AppTextLimit {
		return fmt.Errorf("x-nex post_install and first_sign_in are at most %d characters each", protocol.AppTextLimit)
	}
	return nil
}

// RunsOn reports whether the package's images run on a CPU architecture; a package that lists
// none is taken to run anywhere.
func (p Package) RunsOn(arch string) bool {
	return len(p.Architectures) == 0 || slices.Contains(p.Architectures, arch)
}

// serviceRuns lists what each service runs with the default answers, and the ports the file opens.
func serviceRuns(root *yaml.Node, p Package) ([]protocol.AppServiceInfo, []protocol.CataloguePort) {
	field := func(variable string) protocol.AppField {
		if i := slices.IndexFunc(p.Fields, func(f protocol.AppField) bool { return f.Variable == variable }); i >= 0 {
			return p.Fields[i]
		}
		return protocol.AppField{}
	}
	var runs []protocol.AppServiceInfo
	var opens []protocol.CataloguePort
	for name, svc := range services(root) {
		image := get(svc, "image").Value
		info := protocol.AppServiceInfo{Service: name, Image: image, Scales: slices.Contains(p.Scale, name)}
		if tag, _ := imageTag(image); !strings.EqualFold(tag, "latest") {
			info.Version = tag
		}
		if name == p.PrimaryService {
			info.Version = p.Version
		}
		for _, v := range items(get(svc, "volumes")) {
			src, dst := volumeSides(v)
			folder := protocol.AppServiceFolder{Path: dst}
			switch sourceKind(src) {
			case sourceVariable:
				r, _ := wholeRef(src)
				folder.Variable = r.name
			case sourceNamed:
				folder.Variable = p.volumes[src]
			default:
				continue
			}
			info.Folders = append(info.Folders, folder)
		}
		for _, v := range items(get(svc, "ports")) {
			published, target := portSides(v)
			label, variable := "", ""
			if r, ok := wholeRef(published); ok {
				f := field(r.name)
				published, label, variable = f.Default, f.Label, r.name
			}
			target, proto := portProtocol(v, target)
			targets, err := portNumbers(target)
			if err != nil {
				continue
			}
			publishedPorts, _ := portNumbers(published)
			for i, t := range targets[:min(len(targets), maxRangePorts)] {
				port := protocol.AppPort{Service: name, Target: t, Protocol: proto, Variable: variable}
				if i < len(publishedPorts) {
					port.Published = publishedPorts[i]
				}
				info.Ports = append(info.Ports, port)
				open := protocol.CataloguePort{Port: port.Published, Protocol: proto, Label: label}
				if open.Port != 0 && (proto == "tcp" || proto == "udp") && !slices.ContainsFunc(opens, func(o protocol.CataloguePort) bool { return o.Port == open.Port && o.Protocol == proto }) {
					opens = append(opens, open)
				}
			}
		}
		runs = append(runs, info)
	}
	return runs, opens
}

// ValidateCatalogue checks the rules a catalogue package meets beyond any Compose file. Images
// may use a latest tag; a package that then gives no x-nex version shows no version, and the
// catalogue repository's own checks require one.
func (p Package) ValidateCatalogue() error {
	if p.Name == "" || p.Summary == "" || p.Category == "" {
		return errors.New("x-nex needs a name, a summary and a category")
	}
	if !slices.Contains(Categories, p.Category) {
		return fmt.Errorf("unknown category %q", p.Category)
	}
	for _, image := range p.Images {
		tag, digest := imageTag(image)
		if strings.Contains(image, "$") || digest == "" && tag == "" {
			return fmt.Errorf("image %s must specify a tag or digest", image)
		}
	}
	return nil
}

// imageTag splits the tag and digest off an image reference.
func imageTag(image string) (tag, digest string) {
	image, digest, _ = strings.Cut(image, "@")
	_, tag, _ = strings.Cut(image[strings.LastIndex(image, "/")+1:], ":")
	return tag, digest
}

// checkServices refuses what a Swarm service cannot run, what would make docker stack deploy
// read files on the Core host, and host paths given to a container. With allowed set, the file
// is rendered and its only volume sources are the allowed ones.
func checkServices(root *yaml.Node, allowed map[string]bool, masked map[*yaml.Node]string) error {
	if s := get(root, "services"); s == nil || s.Kind != yaml.MappingNode || len(s.Content) == 0 {
		return errors.New("the file has no services")
	}
	for name, svc := range services(root) {
		if svc.Kind != yaml.MappingNode {
			return fmt.Errorf("service %s is empty", name)
		}
		if img := get(svc, "image"); img == nil || img.Kind != yaml.ScalarNode || img.Value == "" {
			return fmt.Errorf("service %s has no image", name)
		}
		if get(svc, "build") != nil {
			return fmt.Errorf("service %s: building images is not supported; use a published image", name)
		}
		if v := get(svc, "privileged"); v != nil && strings.EqualFold(v.Value, "true") {
			return fmt.Errorf("service %s: privileged containers cannot run as Swarm services", name)
		}
		if get(svc, "network_mode") != nil {
			return fmt.Errorf("service %s: network_mode cannot be used with Swarm services", name)
		}
		if get(svc, "devices") != nil {
			return fmt.Errorf("service %s: device access cannot be used with Swarm services", name)
		}
		if v := get(get(svc, "deploy"), "mode"); v != nil && v.Value == "global" {
			return fmt.Errorf("service %s: global mode is not supported; choose the number of copies instead", name)
		}
		if get(svc, "env_file") != nil || get(svc, "extends") != nil {
			return fmt.Errorf("service %s: env_file and extends are not supported; write the settings in the file", name)
		}
		for _, v := range items(get(svc, "volumes")) {
			src, dst := volumeSides(v)
			_, maskedEntry := masked[v]
			_, maskedSource := masked[get(v, "source")]
			_, maskedTarget := masked[get(v, "target")]
			switch kind := sourceKind(src); {
			case kind == sourceNone || allowed[src]:
			case kind == sourcePath:
				if maskedEntry || maskedSource || maskedTarget {
					return fmt.Errorf("service %s: volumes cannot use a host path; use a ${VARIABLE} to choose the folder when installing", name)
				}
				return fmt.Errorf("service %s: folders are chosen when installing; use a ${VARIABLE} for %s instead of the host path %s", name, dst, src)
			case allowed != nil:
				if maskedEntry || maskedSource {
					return fmt.Errorf("service %s: volumes must use one of this application's folders", name)
				}
				return fmt.Errorf("service %s: volume %s is not one of this application's folders", name, src)
			}
		}
	}
	for name, vol := range pairs(get(root, "volumes")) {
		external := get(vol, "external")
		if get(vol, "driver") != nil || get(vol, "driver_opts") != nil || external != nil && !strings.EqualFold(external.Value, "false") {
			return fmt.Errorf("volume %s: Nex manages application storage; remove the volume driver settings", name)
		}
	}
	for _, key := range []string{"configs", "secrets"} {
		for name, c := range pairs(get(root, key)) {
			if get(c, "file") != nil {
				return fmt.Errorf("%s %s: files cannot be used; put the content in the file", key, name)
			}
		}
	}
	return nil
}

// lanPrefix names the networks Core adds for an application's own addresses (Render).
const lanPrefix = "nex_lan"

// swarmPrefix is the base name Core uses when generating collision-free keys for attached custom
// Docker Swarm overlays (Render).
const swarmPrefix = "nex_swarm"

func isReservedNetworkLabel(key string) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	return strings.HasPrefix(low, "nex.") || strings.HasPrefix(low, "com.docker.stack.")
}

// stripReservedNetworkLabels removes reserved nex.* and com.docker.stack.* label entries from all
// declared networks in root (both mapping and sequence forms) so previously stored Compose files
// remain renderable while Docker never receives spoofed ownership labels.
func stripReservedNetworkLabels(root *yaml.Node) {
	for _, network := range pairs(get(root, "networks")) {
		labels := get(network, "labels")
		if labels == nil {
			continue
		}
		switch labels.Kind {
		case yaml.MappingNode:
			var kept []*yaml.Node
			for i := 0; i+1 < len(labels.Content); i += 2 {
				if isReservedNetworkLabel(labels.Content[i].Value) {
					continue
				}
				kept = append(kept, labels.Content[i], labels.Content[i+1])
			}
			labels.Content = kept
		case yaml.SequenceNode:
			var kept []*yaml.Node
			for _, item := range labels.Content {
				key, _, _ := strings.Cut(item.Value, "=")
				if isReservedNetworkLabel(key) {
					continue
				}
				kept = append(kept, item)
			}
			labels.Content = kept
		}
	}
}

// checkNetworks keeps a file to networks of its own: encrypted overlays Swarm makes for the stack.
// Joining any other network is what the operator's network attachments are for, so a file may
// not name, import or configure one, nor use the names Core gives the attachments.
func checkNetworks(root *yaml.Node, masked map[*yaml.Node]string) error {
	for name, network := range pairs(get(root, "networks")) {
		if network != nil && network.Kind != yaml.MappingNode && !(network.Kind == yaml.ScalarNode && network.Tag == "!!null") {
			return fmt.Errorf("network %s: expected a mapping", name)
		}
		if name == sharedNetworkKey {
			return fmt.Errorf("network %s is kept for communication between applications", name)
		}
		external := get(network, "external")
		networkName := value(get(network, "name"))
		legacyName := value(get(external, "name"))
		driver := value(get(network, "driver"))
		if driver == "host" || networkName == "host" || legacyName == "host" ||
			name == "host" && networkName == "" && legacyName == "" && external != nil && !strings.EqualFold(external.Value, "false") {
			return fmt.Errorf("network %s: host networking is not supported", name)
		}
		if strings.HasPrefix(name, lanPrefix) {
			return fmt.Errorf("network %s: names starting %s are kept for the networks Nex attaches", name, lanPrefix)
		}
		if external != nil && !strings.EqualFold(external.Value, "false") || networkName != "" || get(network, "ipam") != nil {
			return fmt.Errorf("network %s: an application cannot join or name a network of its own choosing; attach a cluster network when installing it instead", name)
		}
		if driver != "" && driver != "overlay" {
			return fmt.Errorf("network %s: only the default network driver is supported", name)
		}
		for option := range pairs(get(network, "driver_opts")) {
			if option != "encrypted" {
				return fmt.Errorf("network %s: Nex sets the network options; remove %s", name, option)
			}
		}
		if labels := get(network, "labels"); labels != nil {
			checkLabelKey := func(key string) error {
				if isReservedNetworkLabel(key) {
					return fmt.Errorf("network %s: label %s is reserved for Nex", name, key)
				}
				return nil
			}
			for key := range pairs(labels) {
				if err := checkLabelKey(key); err != nil {
					return err
				}
			}
			for _, item := range items(labels) {
				key, _, _ := strings.Cut(item.Value, "=")
				if err := checkLabelKey(key); err != nil {
					return err
				}
			}
		}
	}
	for name, svc := range services(root) {
		attached := get(svc, "networks")
		for _, n := range items(attached) {
			_, hidden := masked[n]
			if n.Value == sharedNetworkKey {
				if hidden {
					return fmt.Errorf("service %s: only Nex can attach the shared application network", name)
				}
				return fmt.Errorf("service %s: network %s is kept for communication between applications", name, sharedNetworkKey)
			}
			if strings.HasPrefix(n.Value, lanPrefix) {
				if hidden {
					return fmt.Errorf("service %s: network names reserved for Nex attachments cannot be used", name)
				}
				return fmt.Errorf("service %s: network %s is kept for the networks Nex attaches", name, n.Value)
			}
		}
		for n := range pairs(attached) {
			if n == sharedNetworkKey {
				return fmt.Errorf("service %s: network %s is kept for communication between applications", name, n)
			}
			if strings.HasPrefix(n, lanPrefix) {
				return fmt.Errorf("service %s: network %s is kept for the networks Nex attaches", name, n)
			}
		}
	}
	return nil
}

// use is what the file does with one variable.
type use struct {
	field      protocol.AppField
	refs       int // references anywhere
	sources    int // references that are a whole volume source
	published  bool
	hasDefault bool
}

// questions infers the operator questions from the file's variable references and named
// volumes, identifies the first service declaring a published port, and maps each named volume to its variable.
func questions(root *yaml.Node, options map[string]option) ([]protocol.AppField, string, map[string]string, error) {
	uses := map[string]*use{}
	var order []string
	err := walkStrings(root, func(n *yaml.Node) error {
		return eachRef(n.Value, func(r ref) {
			u := uses[r.name]
			if u == nil {
				u = &use{field: protocol.AppField{Variable: r.name}}
				uses[r.name] = u
				order = append(order, r.name)
			}
			u.refs++
			switch r.op {
			case ":-", "-":
				if !u.hasDefault {
					u.hasDefault, u.field.Default = true, r.arg
				}
			case ":?", "?":
				u.field.Help = cmp.Or(u.field.Help, r.arg)
			}
		})
	})
	if err != nil {
		return nil, "", nil, err
	}

	var portService string
	var named []protocol.AppField // Variable holds the volume name until the fields are built
	for name, svc := range services(root) {
		for _, v := range items(get(svc, "volumes")) {
			src, dst := volumeSides(v)
			switch sourceKind(src) {
			case sourceVariable:
				r, _ := wholeRef(src)
				u := uses[r.name]
				u.sources++
				if u.field.Service == "" {
					u.field.Service, u.field.Path = name, dst
				}
			case sourceNamed:
				if !slices.ContainsFunc(named, func(f protocol.AppField) bool { return f.Variable == src }) {
					named = append(named, protocol.AppField{Variable: src, Service: name, Path: dst})
				}
			}
		}
		for _, v := range items(get(svc, "ports")) {
			published, target := portSides(v)
			if r, ok := wholeRef(published); ok {
				u := uses[r.name]
				u.published = true
				if u.field.Service == "" {
					targetPort, proto := portProtocol(v, target)
					path := targetPort
					if proto != "" && !strings.EqualFold(proto, "tcp") {
						path = targetPort + "/" + strings.ToLower(proto)
					}
					u.field.Service, u.field.Path = name, path
				}
				portService = cmp.Or(portService, name)
				continue
			}
			if published == "" || strings.Contains(published, "$") {
				continue
			}
			if _, err := portNumbers(published); err != nil {
				return nil, "", nil, fmt.Errorf("service %s: %w", name, err)
			}
			portService = cmp.Or(portService, name)
		}
	}

	if len(order)+len(named) > maxVariables {
		return nil, "", nil, fmt.Errorf("the file has %d settings; at most %d are allowed", len(order)+len(named), maxVariables)
	}
	for name := range options {
		if uses[name] == nil && !slices.ContainsFunc(named, func(f protocol.AppField) bool { return f.Variable == name }) {
			return nil, "", nil, fmt.Errorf("option %s is not used in the file", name)
		}
	}
	fields := make([]protocol.AppField, 0, len(order))
	for _, name := range order {
		u, o := uses[name], options[name]
		f := u.field
		f.Label = cmp.Or(o.Label, name)
		f.Help = cmp.Or(o.Help, f.Help)
		switch {
		case o.Type != "":
			f.Kind = o.Type
		case u.sources > 0:
			f.Kind = protocol.AppFieldStorage
		case u.published:
			f.Kind = protocol.AppFieldPort
		default:
			f.Kind = protocol.AppFieldText
		}
		if u.sources > 0 && f.Kind != protocol.AppFieldStorage {
			return nil, "", nil, fmt.Errorf("%s is a volume source, so it is storage; remove its type", name)
		}
		switch f.Kind {
		case protocol.AppFieldStorage:
			if u.sources == 0 {
				return nil, "", nil, fmt.Errorf("%s is marked as storage but is not a volume source", name)
			}
			if u.sources != u.refs {
				return nil, "", nil, fmt.Errorf("%s is a volume source and is also used elsewhere; use a separate variable", name)
			}
			f.Default = protocol.AppStorageHost
		case protocol.AppFieldPort, protocol.AppFieldText, protocol.AppFieldPassword, protocol.AppFieldBool:
			f.Required = !u.hasDefault
		default:
			return nil, "", nil, fmt.Errorf("option %s has unknown type %q", name, f.Kind)
		}
		if o.Generate != nil {
			if f.Kind != protocol.AppFieldPassword {
				return nil, "", nil, fmt.Errorf("option %s: generate needs type: password", name)
			}
			spec, err := secretSpec(name, *o.Generate)
			if err != nil {
				return nil, "", nil, err
			}
			if f.Default != "" && !SecretFits(*spec, f.Default) {
				return nil, "", nil, fmt.Errorf("option %s: its default is not %s", name, SecretDescription(*spec))
			}
			f.Generate = spec
		}
		if f.Kind != protocol.AppFieldStorage && f.Kind != protocol.AppFieldPort {
			f.Service, f.Path = "", ""
		}
		fields = append(fields, f)
	}

	volumes := map[string]string{}
	for _, f := range named {
		name := f.Variable
		f.Variable = volumeVariable(name)
		if !variableName.MatchString(f.Variable) {
			return nil, "", nil, fmt.Errorf("volume %s needs a name that starts with a letter", name)
		}
		if uses[f.Variable] != nil {
			return nil, "", nil, fmt.Errorf("volume %s and ${%s} would be the same setting; rename one", name, f.Variable)
		}
		for other, v := range volumes {
			if v == f.Variable {
				return nil, "", nil, fmt.Errorf("volumes %s and %s would be the same setting; rename one", other, name)
			}
		}
		f.Label = cmp.Or(options[name].Label, name)
		f.Help = options[name].Help
		f.Kind, f.Default = protocol.AppFieldStorage, protocol.AppStorageHost
		fields = append(fields, f)
		volumes[name] = f.Variable
	}
	return fields, portService, volumes, nil
}

// volumeVariable is the storage variable of a named volume: upper case, with _ for anything
// but letters, digits and _.
func volumeVariable(volume string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' {
			return r
		}
		return '_'
	}, strings.ToUpper(volume))
}

// Volume source kinds.
const (
	sourceNone     = iota // an anonymous volume or tmpfs
	sourceVariable        // exactly one ${VAR}
	sourceNamed           // a named volume
	sourcePath            // a host path
)

func sourceKind(source string) int {
	if source == "" {
		return sourceNone
	}
	if _, ok := wholeRef(source); ok {
		return sourceVariable
	}
	// Compose reads a source starting with /, . or ~ as a path; one built from variables could
	// be any path.
	if strings.ContainsAny(source[:1], "/.~") || strings.Contains(source, "$") {
		return sourcePath
	}
	return sourceNamed
}

// volumeSides returns a volume entry's source, empty for an anonymous volume or tmpfs, and its
// container path.
func volumeSides(v *yaml.Node) (source, target string) {
	if v.Kind == yaml.MappingNode {
		if value(get(v, "type")) == "tmpfs" {
			return "", value(get(v, "target"))
		}
		return value(get(v, "source")), value(get(v, "target"))
	}
	parts := splitTop(v.Value)
	if len(parts) < 2 {
		return "", ""
	}
	return parts[0], parts[1]
}

// portSides returns a port entry's published side, empty when it publishes none, and its target.
func portSides(v *yaml.Node) (published, target string) {
	if v.Kind == yaml.MappingNode {
		return value(get(v, "published")), value(get(v, "target"))
	}
	parts := splitTop(v.Value)
	if len(parts) < 2 {
		return "", ""
	}
	return parts[len(parts)-2], parts[len(parts)-1]
}

// portProtocol splits the protocol off a port entry's target side: tcp unless it says udp or another.
func portProtocol(v *yaml.Node, target string) (string, string) {
	if v.Kind == yaml.MappingNode {
		return target, cmp.Or(value(get(v, "protocol")), "tcp")
	}
	if t, proto, ok := strings.Cut(target, "/"); ok {
		return t, proto
	}
	return target, "tcp"
}

// portNumbers reads a published port or range such as 8000-8010.
func portNumbers(s string) ([]int, error) {
	low, high, isRange := strings.Cut(s, "-")
	first, err1 := strconv.Atoi(low)
	last, err2 := first, error(nil)
	if isRange {
		last, err2 = strconv.Atoi(high)
	}
	if err1 != nil || err2 != nil || first < 1 || last > 65535 || first > last {
		return nil, fmt.Errorf("invalid published port %q", s)
	}
	var out []int
	for p := first; p <= last; p++ {
		out = append(out, p)
	}
	return out, nil
}

// splitTop splits a short-syntax entry at colons outside ${...} and [...].
func splitTop(s string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		case ':':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// webPublished is the host port a rendered file publishes a web interface's TCP port on, 0 for
// none, and whether it is published only on the hosts that run a copy.
func webPublished(web protocol.AppWebInterface, appID, rendered string) (int, bool) {
	root, err := load(rendered)
	if err != nil {
		return 0, false
	}
	for _, v := range items(get(get(get(root, "services"), RenderedServiceName(appID, web.Service)), "ports")) {
		published, target := portSides(v)
		target, proto := portProtocol(v, target)
		publishedPorts, err1 := portNumbers(published)
		targets, err2 := portNumbers(target)
		if err1 != nil || err2 != nil || !strings.EqualFold(proto, "tcp") {
			continue
		}
		for i, t := range targets {
			if t == web.Port && i < len(publishedPorts) {
				return publishedPorts[i], v.Kind == yaml.MappingNode && value(get(v, "mode")) == "host"
			}
		}
	}
	return 0, false
}

// WebAddresses resolves a web interface to where it answers for an application's rendered file
// and settings: on each host, by name, that publishes the port the file gives it (every host that
// runs applications, or only those the application may run on for a host-mode port), and at each
// of own, the application's own addresses on the networks its web service is attached to, at the
// container port. An address of own may carry its prefix length.
func WebAddresses(web protocol.AppWebInterface, appID, rendered string, s protocol.AppSettings, facts ClusterFacts, own []string) []protocol.AppWebAddress {
	link := func(host string, port int) string {
		u := url.URL{Scheme: web.Scheme, Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: cmp.Or(web.Path, "/")}
		return u.String()
	}
	var out []protocol.AppWebAddress
	if port, hostMode := webPublished(web, appID, rendered); port != 0 {
		candidates := candidateHosts(s, facts)
		for _, h := range facts.Hosts {
			if h.Enabled && h.Name != "" && h.Name != h.ID && (!hostMode || slices.Contains(candidates, h.ID)) {
				out = append(out, protocol.AppWebAddress{HostID: h.ID, URL: link(h.Name, port)})
			}
		}
	}
	for _, a := range own {
		if address, _, _ := strings.Cut(a, "/"); address != "" {
			out = append(out, protocol.AppWebAddress{URL: link(address, web.Port)})
		}
	}
	return out
}

// load parses a YAML mapping with its aliases and merge keys expanded, so the rest of the
// package sees each value where it applies.
func load(text string) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, fmt.Errorf("the file is not valid YAML: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, errors.New("the file is not a Compose file")
	}
	budget := maxNodes
	root := flatten(doc.Content[0], &budget)
	if budget < 0 {
		return nil, errors.New("the file is too large once its aliases are expanded")
	}
	return root, nil
}

// flatten copies n with aliases replaced by their targets and merge keys applied.
func flatten(n *yaml.Node, budget *int) *yaml.Node {
	if *budget--; *budget < 0 {
		return n
	}
	if n.Kind == yaml.AliasNode {
		return flatten(n.Alias, budget)
	}
	c := *n
	c.Anchor, c.Content = "", nil
	if n.Kind != yaml.MappingNode {
		for _, x := range n.Content {
			c.Content = append(c.Content, flatten(x, budget))
		}
		return &c
	}
	var merges []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.ShortTag() == "!!merge" {
			v = flatten(v, budget)
			if v.Kind == yaml.SequenceNode {
				merges = append(merges, v.Content...)
			} else {
				merges = append(merges, v)
			}
			continue
		}
		c.Content = append(c.Content, flatten(k, budget), flatten(v, budget))
	}
	// Keys already present win, and earlier merge sources win over later ones.
	for _, m := range merges {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if get(&c, m.Content[i].Value) == nil {
				c.Content = append(c.Content, m.Content[i], m.Content[i+1])
			}
		}
	}
	return &c
}

// walkStrings calls fn for every string value, skipping mapping keys.
func walkStrings(n *yaml.Node, fn func(*yaml.Node) error) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if n.ShortTag() == "!!str" {
			return fn(n)
		}
	case yaml.MappingNode:
		for i := 1; i < len(n.Content); i += 2 {
			if err := walkStrings(n.Content[i], fn); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if err := walkStrings(c, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

// pairs iterates a mapping's keys and values; anything else yields nothing.
func pairs(m *yaml.Node) iter.Seq2[string, *yaml.Node] {
	return func(yield func(string, *yaml.Node) bool) {
		if m == nil || m.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(m.Content); i += 2 {
			if !yield(m.Content[i].Value, m.Content[i+1]) {
				return
			}
		}
	}
}

func services(root *yaml.Node) iter.Seq2[string, *yaml.Node] {
	return pairs(get(root, "services"))
}

func items(n *yaml.Node) []*yaml.Node {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

func get(m *yaml.Node, key string) *yaml.Node {
	for k, v := range pairs(m) {
		if k == key {
			return v
		}
	}
	return nil
}

func value(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}

// set replaces a key's value or appends it, and returns the key node.
func set(m *yaml.Node, key string, v *yaml.Node) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = v
			return m.Content[i]
		}
	}
	k := str(key)
	m.Content = append(m.Content, k, v)
	return k
}

func del(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = slices.Delete(m.Content, i, i+2)
			return
		}
	}
}

func str(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }

func num(i int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(i)}
}

func mapping(content ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: content}
}
