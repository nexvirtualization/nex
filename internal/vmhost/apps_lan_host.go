// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// This host's part of application network attachments. Each attachment has a veth pair: nxb<link>
// is a port of the network's bridge, as a VM's tap is, and nxa<link> stays in the host with the
// attachment's hardware address and no address of its own. Docker gives the application's container
// an ipvlan (L2) interface on nxa<link>, so the container uses that hardware address on the network
// from any host it runs on, and the bridge learns it like any VM's. A config-only Docker network
// per attachment carries the address settings the master chose; the swarm network the master makes
// from it is what the application joins.
//
// The links are in host.json, so a host that restarts makes them again before Docker starts, even
// before their bridges: Docker loads an ipvlan network only when it starts, and only if its parent
// nxa<link> exists then. A private or VLAN network's bridge can come up later; its port joins it then.

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	appsLinkName    = regexp.MustCompile(`^[0-9a-f]{10}$`)
	appsLinkMAC     = regexp.MustCompile(`^06(:[0-9a-f]{2}){5}$`)
	appsLinkBridge  = regexp.MustCompile(`^(br0|npb[0-9a-f]{10}|[a-zA-Z0-9][a-zA-Z0-9_-]{0,9}v[0-9]{1,4})$`)
	appsLinkNetwork = regexp.MustCompile(`^nex-[0-9a-f]{12}-[0-9]-[0-9a-f]{8}-c$`)
	// appsOverlayDevice is an overlay network's VXLAN device as Docker names it: vx-<VNI>-<network ID prefix>.
	appsOverlayDevice = regexp.MustCompile(`^vx-[0-9a-f]{6}-[0-9a-z]{5}$`)
)

// Docker loads an attachment's ipvlan network only when it starts. One it could not load, because
// nxa<link> was missing, stays in its store but not in memory, and every later task on it fails
// with "failed to update ipvlan store ... key modified" until Docker restarts.
// appsDockerRestartOwedPath records that Nex made the parent of such a network while Docker was
// running, so a restart of Core while the restart waits still owes it; a reboot restarts Docker
// anyway. Tests point it at a scratch file. Both are used under appsHostMu.
// appsDockerUnprobed holds the links made while Docker ran but could not be asked about, so the
// next pass asks again while their parent still exists.
var (
	appsDockerRestartOwedPath = "/run/nex/docker-restart-owed"
	appsDockerRestarted       time.Time
	appsDockerUnprobed        []protocol.AppsLink
)

// appsDockerRestartGap is the least time between two such restarts, so they can never loop.
const appsDockerRestartGap = 30 * time.Minute

// appsIP runs one ip command. Tests replace it.
var appsIP = func(ctx context.Context, args ...string) error {
	_, err := run(ctx, "ip", args...)
	return err
}

func validLinks(links []protocol.AppsLink) error {
	seen := map[string]bool{}
	for _, l := range links {
		if !appsLinkName.MatchString(l.Name) || seen[l.Name] || !appsLinkMAC.MatchString(l.MAC) || !appsLinkBridge.MatchString(l.Bridge) || l.MTU != 0 && (l.MTU < 576 || l.MTU > 9216) {
			return fmt.Errorf("invalid network attachment %q", l.Name)
		}
		seen[l.Name] = true
		if l.Network == "" {
			if l.Subnet != "" || l.Gateway != "" || l.Address != "" {
				return fmt.Errorf("network attachment %s has address settings without a name", l.Name)
			}
			continue
		}
		subnet, err := netip.ParsePrefix(l.Subnet)
		address, err2 := netip.ParseAddr(l.Address)
		if !appsLinkNetwork.MatchString(l.Network) || err != nil || err2 != nil || !subnet.Addr().Is4() || subnet != subnet.Masked() || !subnet.Contains(address) {
			return fmt.Errorf("invalid address settings for network attachment %s", l.Name)
		}
		if gw, err := netip.ParseAddr(l.Gateway); l.Gateway != "" && (err != nil || !subnet.Contains(gw) || gw == address) {
			return fmt.Errorf("invalid gateway for network attachment %s", l.Name)
		}
	}
	return nil
}

// applyLinks makes each link's veth pair: the right hardware address and MTU, joined to its bridge
// (again after the bridge was rebuilt) and up. It returns each link's problem, if any, by name.
func applyLinks(ctx context.Context, links []protocol.AppsLink) map[string]string {
	problems := map[string]string{}
	// The links made now, or not yet asked about; only a parent that exists helps a restarted Docker.
	made := slices.DeleteFunc(appsDockerUnprobed, func(l protocol.AppsLink) bool { return !exists(sysNet + "nxa" + l.Name) })
	appsDockerUnprobed = nil
	for _, l := range links {
		missing := !exists(sysNet + "nxa" + l.Name)
		if err := applyLink(ctx, l); err != nil {
			problems[l.Name] = err.Error()
		}
		// Even if joining its bridge failed.
		if l.Network != "" && missing && exists(sysNet+"nxa"+l.Name) {
			made = append(made, l)
		}
	}
	// A running Docker that already has a new link's address settings started without its parent.
	// The check asks Docker nothing unless it runs: connecting to its socket would start it.
	if len(made) > 0 {
		running := systemctl(ctx, "is-active", "--quiet", "docker.service") == nil
		switch {
		case !running && ctx.Err() != nil:
			appsDockerUnprobed = made // the request ended before systemd said whether Docker runs
		case running:
			names, err := Docker(ctx, nil, "network", "ls", "--format", "{{.Name}}")
			if err != nil {
				appsDockerUnprobed = made
			} else if slices.ContainsFunc(strings.Fields(string(names)), func(n string) bool {
				return slices.ContainsFunc(made, func(l protocol.AppsLink) bool { return l.Network == n })
			}) {
				err := os.MkdirAll(filepath.Dir(appsDockerRestartOwedPath), 0700)
				if err == nil {
					err = os.WriteFile(appsDockerRestartOwedPath, nil, 0600)
				}
				if err != nil {
					log.Printf("applications host: could not record that Docker must restart: %v", err)
					appsDockerUnprobed = made
				}
			}
		}
	}
	restartStaleDocker(ctx)
	return problems
}

// restartStaleDocker restarts Docker once, when it started without an attachment's parent, so it
// loads that network again. It waits while a folder is being written (a move or restore) and
// for appsDockerRestartGap after the last restart. While Docker is stopped it removes overlay
// VXLAN devices left in the host's namespace: Docker makes them there and moves them into a
// network's namespace, so one left behind makes the next join fail with "file exists". With
// Docker stopped, none of them is in use.
func restartStaleDocker(ctx context.Context) {
	if !exists(appsDockerRestartOwedPath) || time.Since(appsDockerRestarted) < appsDockerRestartGap {
		return
	}
	writing := false
	appVolumeWriting.Range(func(any, any) bool { writing = true; return false })
	if writing {
		return
	}
	log.Printf("applications host: restarting Docker, which started before an application network attachment it uses existed")
	appsDockerRestarted = time.Now()
	if err := systemctl(ctx, "stop", "docker.socket", "docker.service"); err != nil {
		log.Printf("applications host: could not stop Docker: %v", err)
		return
	}
	if err := os.Remove(appsDockerRestartOwedPath); err != nil && !os.IsNotExist(err) {
		log.Printf("applications host: could not clear the owed Docker restart: %v", err)
	}
	devices, _ := os.ReadDir(sysNet)
	for _, d := range devices {
		if appsOverlayDevice.MatchString(d.Name()) && master(d.Name()) == "" {
			if err := appsIP(ctx, "link", "del", "dev", d.Name()); err != nil {
				log.Printf("applications host: could not remove Docker's stale device %s: %v", d.Name(), err)
			}
		}
	}
	if err := systemctl(ctx, "start", "docker.service"); err != nil {
		log.Printf("applications host: could not start Docker: %v", err)
	}
}

func applyLink(ctx context.Context, l protocol.AppsLink) error {
	inside, port := "nxa"+l.Name, "nxb"+l.Name
	if !exists(sysNet + inside) {
		if err := appsIP(ctx, "link", "add", inside, "address", l.MAC, "type", "veth", "peer", "name", port); err != nil {
			return fmt.Errorf("could not make the links of %s: %v", l.Name, err)
		}
		// Neither end carries an address of the host's own, IPv6 link-local ones included.
		for _, dev := range []string{inside, port} {
			if err := appsIP(ctx, "link", "set", "dev", dev, "addrgenmode", "none"); err != nil {
				return err
			}
		}
	}
	if netAttr(inside, "address") != l.MAC {
		if err := appsIP(ctx, "link", "set", "dev", inside, "address", l.MAC); err != nil {
			return err
		}
	}
	mtu := strconv.Itoa(l.MTU)
	if l.MTU == 0 {
		mtu = netAttr(l.Bridge, "mtu")
	}
	for _, dev := range []string{port, inside} {
		if mtu != "" && netAttr(dev, "mtu") != mtu {
			if err := appsIP(ctx, "link", "set", "dev", dev, "mtu", mtu); err != nil {
				return err
			}
		}
	}
	if !exists(sysNet + l.Bridge + "/bridge") {
		return fmt.Errorf("the network's bridge %s is not on this host", l.Bridge)
	}
	if master(port) != l.Bridge {
		if err := appsIP(ctx, "link", "set", "dev", port, "master", l.Bridge); err != nil {
			return fmt.Errorf("could not join %s to %s: %v", l.Name, l.Bridge, err)
		}
	}
	for _, dev := range []string{port, inside} {
		if netAttr(dev, "operstate") != "up" {
			if err := appsIP(ctx, "link", "set", "dev", dev, "up"); err != nil {
				return err
			}
		}
	}
	return nil
}

// AppsConfigNetworkArgs are the docker arguments that make a link's config-only network: the
// address settings Docker reads for the attachment on every host, the master included, where its
// swarm network is made from it.
func AppsConfigNetworkArgs(l protocol.AppsLink) []string {
	args := []string{"network", "create", "--config-only", "-o", "parent=nxa" + l.Name, "-o", "ipvlan_mode=l2",
		"--ipam-driver", AppsIPAMDriver, "--subnet", l.Subnet, "--ip-range", l.Address + "/32"}
	if l.Gateway != "" {
		args = append(args, "--gateway", l.Gateway)
	}
	return append(args, l.Network)
}

// ensureLinkNetworks makes the config-only network of each link that has address settings, and
// removes what the record retired: a retired network first, and a link's veth pair once no
// network of it is left, so a copy still using it is never cut off. It returns the record's
// retired links still to remove, and each link's problem by name.
func ensureLinkNetworks(ctx context.Context, links, retired []protocol.AppsLink, problems map[string]string) []protocol.AppsLink {
	networks := map[string]bool{}
	var listErr error
	if slices.ContainsFunc(links, func(l protocol.AppsLink) bool { return l.Network != "" && problems[l.Name] == "" }) {
		var names []byte
		names, listErr = Docker(ctx, nil, "network", "ls", "--format", "{{.Name}}")
		for _, name := range strings.Fields(string(names)) {
			networks[name] = true
		}
	}
	for _, l := range links {
		if l.Network == "" || problems[l.Name] != "" {
			continue
		}
		if listErr != nil {
			problems[l.Name] = fmt.Sprintf("Could not read the address settings of %s: %v", l.Name, listErr)
			continue
		}
		if networks[l.Network] {
			continue
		}
		if _, err := Docker(ctx, nil, AppsConfigNetworkArgs(l)...); err != nil && !strings.Contains(err.Error(), "already exists") {
			problems[l.Name] = fmt.Sprintf("Could not record the address settings of %s: %v", l.Name, err)
		} else {
			networks[l.Network] = true
		}
	}
	var left []protocol.AppsLink
	for _, r := range retired {
		if r.Network != "" {
			if _, err := Docker(ctx, nil, "network", "rm", r.Network); err != nil && !strings.Contains(err.Error(), "not found") {
				left = append(left, r) // still used by a stopping copy; again next time
				continue
			}
			r.Network, r.Subnet, r.Gateway, r.Address = "", "", "", ""
		}
		left = append(left, r)
	}
	var out []protocol.AppsLink
	for _, r := range left {
		inUse := slices.ContainsFunc(links, func(l protocol.AppsLink) bool { return l.Name == r.Name }) ||
			slices.ContainsFunc(left, func(o protocol.AppsLink) bool { return o.Name == r.Name && o.Network != "" })
		if r.Network != "" {
			out = append(out, r)
			continue
		}
		if inUse {
			continue
		}
		if exists(sysNet+"nxa"+r.Name) && appsIP(ctx, "link", "del", "dev", "nxa"+r.Name) != nil {
			out = append(out, r)
		}
	}
	return out
}

// retireLinks lists the links and address settings the host had, or was still removing, that the
// new request no longer wants.
func retireLinks(previous, retired, wanted []protocol.AppsLink) []protocol.AppsLink {
	out := slices.Clone(retired)
	for _, p := range previous {
		keep := slices.ContainsFunc(wanted, func(w protocol.AppsLink) bool { return w.Name == p.Name && w.Network == p.Network })
		if !keep && !slices.ContainsFunc(out, func(o protocol.AppsLink) bool { return o.Name == p.Name && o.Network == p.Network }) {
			out = append(out, p)
		}
	}
	return slices.DeleteFunc(out, func(o protocol.AppsLink) bool {
		return slices.ContainsFunc(wanted, func(w protocol.AppsLink) bool { return w.Name == o.Name && w.Network == o.Network })
	})
}

func linkStatuses(links []protocol.AppsLink, problems map[string]string) []protocol.AppsLinkStatus {
	var out []protocol.AppsLinkStatus
	for _, l := range links {
		out = append(out, protocol.AppsLinkStatus{Name: l.Name, Ready: problems[l.Name] == "", Error: problems[l.Name]})
	}
	return out
}

// privateApplicationPorts admits recorded attachments, including those awaiting cleanup.
// The caller holds appsHostMu while inspecting the bridge and its ports.
func privateApplicationPorts(ctx context.Context, bridge string) (map[string]bool, error) {
	record, err := loadAppsHost()
	if err != nil {
		return nil, fmt.Errorf("read application network attachments: %w", err)
	}
	allowed := map[string]bool{}
	for _, link := range append(slices.Clone(record.Links), record.Retired...) {
		inside, port := "nxa"+link.Name, "nxb"+link.Name
		if link.Bridge != bridge || !exists(sysNet+port) {
			continue
		}
		if err := validLinks([]protocol.AppsLink{link}); err != nil {
			return nil, err
		}
		mtu := netAttr(bridge, "mtu")
		if master(port) != bridge || master(inside) != "" || netAttr(inside, "address") != link.MAC ||
			netAttr(port, "mtu") != mtu || netAttr(inside, "mtu") != mtu ||
			netAttr(port, "ifindex") == "" || netAttr(inside, "ifindex") == "" ||
			netAttr(port, "iflink") != netAttr(inside, "ifindex") || netAttr(inside, "iflink") != netAttr(port, "ifindex") {
			return nil, fmt.Errorf("application network attachment %s changed", link.Name)
		}
		for _, dev := range []string{inside, port} {
			if err := verifyPrivateNoHostNetwork(ctx, dev); err != nil {
				return nil, err
			}
		}
		allowed[port] = true
	}
	return allowed, nil
}
