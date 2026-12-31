// SPDX-License-Identifier: AGPL-3.0-only
// Package appruntime authorizes narrowly scoped device additions before Debian runc create.
package appruntime

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	LabelPrefix   = "io.nex.hardware."
	LabelApp      = LabelPrefix + "application"
	LabelService  = LabelPrefix + "service"
	LabelRevision = LabelPrefix + "revision"
	LabelDigest   = LabelPrefix + "digest"
	LabelToken    = LabelPrefix + "grant"
)

var containerID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var swarmID = regexp.MustCompile(`^[a-z0-9]{25}$`)
var pciAddress = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)

// Projection is a derived, per-host projection of committed Core policy. The
// agent publishes it atomically under its existing operations lock.
type Projection struct {
	NodeID string  `json:"node_id"`
	Grants []Grant `json:"grants"`
}

type Grant struct {
	AppID            string   `json:"application_id"`
	Service          string   `json:"service"`
	Revision         string   `json:"revision"`
	Digest           string   `json:"digest"`
	Token            string   `json:"token"`
	SwarmServiceName string   `json:"swarm_service_name"`
	SwarmServiceID   string   `json:"swarm_service_id"`
	Devices          []Device `json:"devices"`
}

type Device struct {
	Path       string `json:"path"`
	Major      int64  `json:"major"`
	Minor      int64  `json:"minor"`
	PCIAddress string `json:"pci_address"`
	// USB identifies a claimed USB device's usbfs node; PCIAddress is then empty.
	USB    string `json:"usb,omitempty"`
	Driver string `json:"driver"`
	Access string `json:"access"`
}

type Authorizer struct {
	DockerRoot     string
	ProjectionPath string
}

type metadata struct {
	ID      string
	Name    string
	Managed bool
	Config  struct{ Labels map[string]string }
}

type trustedReader func(string, int64) ([]byte, error)

// Prepare authenticates Docker's persisted container identity without calling
// Docker or opening the agent Store. nil means an ordinary, unmarked container.
func (a Authorizer) Prepare(id string) (*Grant, error) {
	return a.prepare(id, readTrusted)
}

func (a Authorizer) prepare(id string, read trustedReader) (*Grant, error) {
	if !containerID.MatchString(id) {
		return nil, errors.New("invalid Docker container ID")
	}
	if !filepath.IsAbs(a.DockerRoot) {
		return nil, errors.New("Docker root must be absolute")
	}
	data, err := read(filepath.Join(a.DockerRoot, "containers", id, "config.v2.json"), 4<<20)
	if err != nil {
		return nil, fmt.Errorf("trusted Docker metadata: %w", err)
	}
	var m metadata
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("Docker metadata: %w", err)
	}
	if m.ID != id {
		return nil, errors.New("Docker metadata container ID mismatch")
	}
	marked := false
	for key := range m.Config.Labels {
		if strings.HasPrefix(key, LabelPrefix) {
			marked = true
		}
	}
	if !marked {
		return nil, nil
	}
	labels := m.Config.Labels
	if !m.Managed || !swarmID.MatchString(labels["com.docker.swarm.task.id"]) || !swarmID.MatchString(labels["com.docker.swarm.service.id"]) || labels["com.docker.swarm.task.name"] == "" || m.Name != "/"+labels["com.docker.swarm.task.name"] {
		return nil, errors.New("hardware grant requires a Docker-managed Swarm task")
	}
	if _, ok := labels["com.docker.swarm.task"]; !ok {
		return nil, errors.New("missing Docker Swarm task marker")
	}
	data, err = read(a.ProjectionPath, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("trusted hardware projection: %w", err)
	}
	var p Projection
	if err = json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if !swarmID.MatchString(p.NodeID) || p.NodeID != labels["com.docker.swarm.node.id"] || len(p.Grants) > 4096 {
		return nil, errors.New("invalid hardware projection or Swarm node mismatch")
	}
	var match *Grant
	for _, g := range p.Grants {
		if g.Token != labels[LabelToken] {
			continue
		}
		if match != nil {
			return nil, errors.New("this container matches more than one hardware approval")
		}
		if err := validateGrant(g); err != nil {
			return nil, err
		}
		if g.AppID != labels[LabelApp] || g.Service != labels[LabelService] || g.Revision != labels[LabelRevision] || g.Digest != labels[LabelDigest] || g.SwarmServiceName != labels["com.docker.swarm.service.name"] || g.SwarmServiceID != labels["com.docker.swarm.service.id"] {
			return nil, errors.New("this container's hardware approval is for a different service or revision")
		}
		copy := g
		match = &copy
	}
	if match == nil {
		return nil, errors.New("Nex has not approved hardware for this container")
	}
	return match, nil
}

func validateGrant(g Grant) error {
	for _, s := range []string{g.AppID, g.Service, g.Revision, g.Digest, g.Token, g.SwarmServiceName} {
		if s == "" || len(s) > 256 || strings.ContainsAny(s, "\x00\r\n") {
			return errors.New("invalid hardware grant identity")
		}
	}
	if !swarmID.MatchString(g.SwarmServiceID) || len(g.Devices) > 64 {
		return errors.New("invalid hardware grant service or device bound")
	}
	paths := map[string]bool{}
	numbers := map[[2]int64]bool{}
	for _, d := range g.Devices {
		pair := [2]int64{d.Major, d.Minor}
		usb := d.USB != "" && len(d.USB) <= 1024 && !strings.ContainsAny(d.USB, "\x00\r\n") && d.PCIAddress == "" && d.Major == 189 && d.Driver == "usb"
		pci := d.USB == "" && pciAddress.MatchString(d.PCIAddress) && d.Driver != "" && d.Driver != "vfio-pci" && !strings.ContainsAny(d.Driver, "/\x00\r\n")
		if !strings.HasPrefix(d.Path, "/dev/") || filepath.Clean(d.Path) != d.Path || d.Path == "/dev/" || d.Major <= 0 || d.Major > 0xfff || d.Minor < 0 || d.Minor > 0xfffff || !usb && !pci || (d.Access != "r" && d.Access != "w" && d.Access != "rw") || paths[d.Path] || numbers[pair] {
			return errors.New("invalid or duplicate exact native character device")
		}
		paths[d.Path] = true
		numbers[pair] = true
	}
	return nil
}

// AuthorizeAndPatch must run under the caller's existing operations lock. The
// caller keeps that lock through native runtime creation and retains uncertain
// claims after interruption. recheck must validate current safe native-driver
// inventory and ownership for every descriptor, including hardware-free grants.
func (a Authorizer) AuthorizeAndPatch(id string, spec []byte, recheck func(Grant) error) ([]byte, error) {
	return a.authorizeAndPatch(id, spec, recheck, readTrusted)
}
func (a Authorizer) authorizeAndPatch(id string, spec []byte, recheck func(Grant) error, read trustedReader) ([]byte, error) {
	g, err := a.prepare(id, read)
	if err != nil {
		return nil, err
	}
	if g == nil {
		if err := rejectOCIMarkers(spec); err != nil {
			return nil, err
		}
		return spec, nil
	}
	if recheck == nil {
		return nil, errors.New("current hardware identity check required")
	}
	patched, err := patch(spec, g.Devices)
	if err != nil {
		return nil, err
	}
	// Do not let a callback mutate the authorized device slice.
	checked := *g
	checked.Devices = append([]Device(nil), g.Devices...)
	if err := recheck(checked); err != nil {
		return nil, fmt.Errorf("current hardware identity: %w", err)
	}
	return patched, nil
}

func rejectOCIMarkers(spec []byte) error {
	var s struct {
		Annotations map[string]string `json:"annotations"`
		Process     struct {
			Env []string `json:"env"`
		} `json:"process"`
	}
	if err := json.Unmarshal(spec, &s); err != nil {
		return err
	}
	for key := range s.Annotations {
		if strings.HasPrefix(key, LabelPrefix) {
			return errors.New("the container has a Nex hardware label but no Nex hardware approval")
		}
	}
	for _, env := range s.Process.Env {
		if strings.HasPrefix(env, "NEX_HARDWARE_") {
			return errors.New("the container has a Nex hardware variable but no Nex hardware approval")
		}
	}
	return nil
}
