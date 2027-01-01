// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// lanDocker plays the master's Docker networks over a fakeCluster.
type lanDocker struct {
	mu       sync.Mutex
	networks map[string]string // name to its create command
	inUse    map[string]bool
	calls    []string
	shared   bool
}

func installLAN(t *testing.T, f *fakeCluster) *lanDocker {
	t.Helper()
	d := &lanDocker{networks: map[string]string{}, inUse: map[string]bool{}}
	restore, restorePrefix := appsDocker, appsMainPrefix
	appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		if args[0] != "network" {
			return f.docker(ctx, stdin, args...)
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		d.calls = append(d.calls, strings.Join(args, " "))
		name := args[len(args)-1]
		switch args[1] {
		case "inspect":
			if strings.HasPrefix(name, "nex-") && strings.HasSuffix(name, "_default") {
				return []byte(`{"Driver":"overlay","Scope":"swarm","Options":{"encrypted":""}}`), nil
			}
			if name != appspec.SharedNetworkName || !d.shared {
				return nil, errors.New("no such network: " + name)
			}
			return []byte(`{"Driver":"overlay","Scope":"swarm","Options":{"encrypted":""}}`), nil
		case "ls":
			var out []string
			for n := range d.networks {
				out = append(out, n)
			}
			return []byte(strings.Join(out, "\n")), nil
		case "create":
			if name == appspec.SharedNetworkName {
				d.shared = true
				return nil, nil
			}
			if d.networks[name] != "" {
				return nil, errors.New("network with name " + name + " already exists")
			}
			d.networks[name] = strings.Join(args, " ")
		case "rm":
			if d.inUse[name] {
				return nil, errors.New("network " + name + " is in use")
			}
			delete(d.networks, name)
		}
		return nil, nil
	}
	appsMainPrefix = func() (netip.Prefix, bool) { return netip.MustParsePrefix("192.0.2.0/24"), true }
	t.Cleanup(func() { appsDocker, appsMainPrefix = restore, restorePrefix })
	return d
}

func (d *lanDocker) names() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for n := range d.networks {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// installMainLAN installs an application as one attached to the hosts' management network before
// Core stopped offering it: installed without attachments, then given them in its record.
func installMainLAN(t *testing.T, master *Store, settings *protocol.AppSettings) protocol.Application {
	t.Helper()
	ctx := context.Background()
	plain := *settings
	plain.Networks, plain.PrimaryNetwork = nil, ""
	if r := ExecuteApps(ctx, master, appsCommand("install-main-lan", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: &plain})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		app := &a.Applications[len(a.Applications)-1]
		app.Settings.Networks, app.Settings.PrimaryNetwork = settings.Networks, settings.PrimaryNetwork
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	installed := appsRecord(t, master).Applications
	return installed[len(installed)-1]
}

// An application attached to the management network: the master sends its host the links,
// makes the networks from the address, deploys the application on them, moves it to new ones when
// the address changes and removes the old ones once nothing uses them, and removes them all with
// the application. A network in use by an application cannot be removed.
func TestAppsLANAttachment(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	d := installLAN(t, f)
	hosts := f
	settings := appsSettings("Camera")
	settings.Networks = []protocol.AppNetwork{{NetworkID: protocol.AppMainLAN, Service: "web", Mode: protocol.AppNetworkStatic, Address: "192.0.2.50/24", Gateway: "192.0.2.1"}}
	// Core hides the management network and rejects explicit requests for it on new applications.
	membership, _ := Membership(master)
	form, err := appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{Compose: appsCompose, Settings: settings})
	if err != nil || slices.ContainsFunc(form.Networks, func(n protocol.AppFormNetwork) bool { return n.ID == protocol.AppMainLAN }) ||
		!slices.ContainsFunc(form.Problems, func(p string) bool {
			return strings.Contains(p, "no longer be attached to the host management network")
		}) {
		t.Fatalf("install form %+v, %v", form, err)
	}
	if r := ExecuteApps(ctx, master, appsCommand("new-lan", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})); r.Status != "failed" || !strings.Contains(r.Error, "host management network") {
		t.Fatalf("installed on the management network: %+v", r)
	}
	app := installMainLAN(t, master, settings)
	// An application already attached keeps it: its edit form offers it, and its addresses are
	// still checked. The member's address is outside the management network, so only the master
	// may run it.
	membership, _ = Membership(master)
	if form, err = appsDescribe(context.Background(), master, membership, appsRecord(t, master), protocol.AppsQuery{ApplicationID: app.ID}); err != nil || !slices.ContainsFunc(form.Networks, func(n protocol.AppFormNetwork) bool { return n.ID == protocol.AppMainLAN }) {
		t.Fatalf("edit form %+v, %v", form, err)
	}
	for name, bad := range map[string]protocol.AppNetwork{
		"host address": {NetworkID: protocol.AppMainLAN, Service: "web", Mode: protocol.AppNetworkStatic, Address: "192.0.2.10/24", Gateway: "192.0.2.1"},
		"outside":      {NetworkID: protocol.AppMainLAN, Service: "web", Mode: protocol.AppNetworkStatic, Address: "198.51.100.5/24", Gateway: "198.51.100.1"},
	} {
		s := app.Settings
		s.Networks = []protocol.AppNetwork{bad}
		if r := ExecuteApps(ctx, master, appsCommand("bad-"+name, protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &s})); r.Status != "failed" || strings.Contains(r.Error, "no longer") {
			t.Fatalf("%s: edited %+v", name, r)
		}
	}
	for range 3 {
		appsPass(ctx, master, hosts)
	}
	app = appsRecord(t, master).Applications[0]
	link := protocol.AppLANLink(app.ID, protocol.AppMainLAN)
	asks := f.asks["master-1"]
	req := asks[len(asks)-1]
	if !req.LAN || len(req.Links) != 1 || req.Links[0].Name != link || req.Links[0].Bridge != "br0" || req.Links[0].MAC != protocol.AppLANMAC(app.ID, protocol.AppMainLAN) ||
		req.Links[0].Subnet != "192.0.2.0/24" || req.Links[0].Address != "192.0.2.50" || req.Links[0].Gateway != "192.0.2.1" {
		t.Fatalf("master asked %+v", req)
	}
	// The member does not reach the address's network, so it is sent a complete list with no links.
	if m := f.asks["member-1"]; len(m) == 0 || !m[len(m)-1].LAN || len(m[len(m)-1].Links) != 0 {
		t.Fatalf("member asked %+v", m)
	}
	swarm := strings.TrimSuffix(req.Links[0].Network, "-c")
	if got := d.names(); !slices.Equal(got, []string{swarm, swarm + "-c"}) {
		t.Fatalf("networks %v", got)
	}
	if create := d.networks[swarm]; create != "network create --driver ipvlan --scope swarm --config-from "+swarm+"-c "+swarm {
		t.Fatalf("swarm network: %s", create)
	}
	rendered := f.deployed[app.StackName()]
	if !strings.Contains(rendered, "nex_lan0: {}") || !strings.Contains(rendered, "name: "+swarm) || !strings.Contains(rendered, "order: stop-first") {
		t.Fatalf("rendered:\n%s", rendered)
	}
	membership, _ = Membership(master)
	report := appsReportFor(master, membership)
	// Only the master reaches the management network, so the console offers no host to move it to.
	if n := report.Applications[0].Networks; len(n) != 1 || n[0].Address != "192.0.2.50/24" || n[0].MAC != req.Links[0].MAC || n[0].Detail != "" || !slices.Equal(n[0].Hosts, []string{"master-1"}) {
		t.Fatalf("report networks %+v", n)
	}

	// No gateway: a new network, internal so it carries no default route, and the old one goes
	// once Swarm no longer uses it.
	d.inUse[swarm] = true
	edited := app.Settings
	edited.Networks = []protocol.AppNetwork{{NetworkID: protocol.AppMainLAN, Service: "web", Mode: protocol.AppNetworkStatic, Address: "192.0.2.51/24", NoGateway: true}}
	if r := ExecuteApps(ctx, master, appsCommand("app-2", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &edited})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPass(ctx, master, hosts)
	asks = f.asks["master-1"]
	next := strings.TrimSuffix(asks[len(asks)-1].Links[0].Network, "-c")
	if next == swarm || !strings.HasSuffix(d.networks[next], "--internal "+next) || !strings.Contains(f.deployed[app.StackName()], "name: "+next) || d.networks[swarm] == "" {
		t.Fatalf("after the edit: %v; %s", d.names(), d.networks[next])
	}
	delete(d.inUse, swarm)
	appsPass(ctx, master, hosts)
	if got := d.names(); !slices.Equal(got, []string{next, next + "-c"}) {
		t.Fatalf("old networks left: %v", got)
	}

	if name := appsNetworkUser(membership.Apps, "vlan-1"); name != "" {
		t.Fatalf("a network no application uses is used by %s", name)
	}
	if _, err := BeginClusterResourceRemoval(ctx, master, protocol.Command{OperationID: strings.Repeat("b", 64), Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{
		ClusterID: "cluster-1", HostID: "master-1", Resource: "network", ResourceID: protocol.AppMainLAN, Action: "remove"}}); err == nil || !strings.Contains(err.Error(), "used by application Camera") {
		t.Fatalf("removal of a network in use: %v", err)
	}

	// Removal takes the networks with the application.
	d.inUse[next] = true
	if r := ExecuteApps(ctx, master, appsCommand("app-3", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPass(ctx, master, hosts)
	if len(appsRecord(t, master).Removals) != 1 {
		t.Fatal("finished removing while its network was still in use")
	}
	delete(d.inUse, next)
	appsPass(ctx, master, hosts)
	if len(appsRecord(t, master).Removals) != 0 || len(d.names()) != 0 {
		t.Fatalf("removal left %v", d.names())
	}
}

func TestAppsSharedManagementAddresses(t *testing.T) {
	master, f := appsLab(t)
	installLAN(t, f)
	for _, bridge := range []string{"br0", "br1"} {
		n := sharedLAN("master-1", 1, "master-1", bridge)
		n.ID, n.Name = "shared-"+bridge, bridge
		writeAppliedClusterNetwork(t, master, n)
	}
	static := func(id, address string) protocol.AppNetwork {
		return protocol.AppNetwork{NetworkID: id, Service: "web", Mode: protocol.AppNetworkStatic, Address: address + "/24", NoGateway: true}
	}
	settings := appsSettings("Camera")
	settings.Networks = []protocol.AppNetwork{static(protocol.AppMainLAN, "192.0.2.50")}
	legacy := installMainLAN(t, master, settings)
	install := func(id, network, address, want string) {
		t.Helper()
		s := appsSettings(id)
		s.PublishPorts = new(false)
		s.Networks = []protocol.AppNetwork{static(network, address)}
		r := ExecuteApps(t.Context(), master, appsCommand(id, protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: s}))
		if want == "" && r.Status != "succeeded" || want != "" && (r.Status != "failed" || !strings.Contains(r.Error, want)) {
			t.Errorf("%s: %s %s, want %q", id, r.Status, r.Error, want)
		}
	}
	facts := []appspec.LANFacts{{AppFormNetwork: protocol.AppFormNetwork{ID: "shared-br0"}, Management: true}}
	appsUsedAddresses(facts, protocol.ClusterApps{Removals: []protocol.AppRemoval{{Application: legacy}}}, "")
	if !slices.Contains(facts[0].Used, "192.0.2.50/24") {
		t.Fatal("released an address while the application is still being removed")
	}
	install("host", "shared-br0", "192.0.2.10", "a host's own address")
	install("legacy", "shared-br0", "192.0.2.50", "already used by another application")
	install("separate", "shared-br1", "192.0.2.50", "")
	install("shared", "shared-br0", "192.0.2.51", "")
	settings.Networks = []protocol.AppNetwork{static(protocol.AppMainLAN, "192.0.2.51")}
	if r := ExecuteApps(t.Context(), master, appsCommand("edit-legacy", protocol.AppUpdateKind, protocol.AppsCommand{AppID: legacy.ID, ExpectedRevision: legacy.Revision, Settings: settings})); r.Status != "failed" || !strings.Contains(r.Error, "already used by another application") {
		t.Fatalf("legacy edit accepted the shared address: %+v", r)
	}
	settings.Networks = []protocol.AppNetwork{static(protocol.AppMainLAN, "192.0.2.50"), static("shared-br0", "192.0.2.50")}
	if r := ExecuteApps(t.Context(), master, appsCommand("edit-alias", protocol.AppUpdateKind, protocol.AppsCommand{AppID: legacy.ID, ExpectedRevision: legacy.Revision, Settings: settings})); r.Status != "failed" || !strings.Contains(r.Error, "already used by another attachment") {
		t.Fatalf("legacy edit accepted duplicate attachments: %+v", r)
	}
}

func TestAppsSharedManagementRetainedLease(t *testing.T) {
	master, f := appsLab(t)
	installLAN(t, f)
	shared := sharedLAN("master-1", 1, "master-1", "br0")
	writeAppliedClusterNetwork(t, master, shared)
	settings := appsSettings("Camera")
	automatic := protocol.AppNetwork{NetworkID: protocol.AppMainLAN, Service: "web", Mode: protocol.AppNetworkDHCP}
	settings.Networks = []protocol.AppNetwork{automatic}
	installMainLAN(t, master, settings)
	hosts := dhcpHostsEnsurer(f, &protocol.AppsLeaseStatus{Address: "192.0.2.60/24", Gateway: "192.0.2.1"})
	for range 3 {
		appsPass(t.Context(), master, hosts)
	}
	app := appsRecord(t, master).Applications[0]
	if len(app.Leases) != 1 {
		t.Fatalf("expected a management lease, got %+v", app.Leases)
	}
	fixed := protocol.AppNetwork{NetworkID: shared.ID, Service: "web", Mode: protocol.AppNetworkStatic, Address: app.Leases[0].Address, NoGateway: true}
	update := func(op string, networks ...protocol.AppNetwork) protocol.Result {
		settings.Networks = networks
		return ExecuteApps(t.Context(), master, appsCommand(op, protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: settings}))
	}
	if r := update("keep-lease", fixed, automatic); r.Status != "failed" || !strings.Contains(r.Error, "already used by another attachment") {
		t.Fatalf("duplicate address across a static attachment and retained lease: %+v", r)
	}
	if r := update("release-lease", fixed); r.Status != "succeeded" {
		t.Fatalf("the removed attachment still reserved its lease: %+v", r)
	}
}

func TestAppsSharedNetworkAddingManagementBridge(t *testing.T) {
	master, f := appsLab(t)
	installLAN(t, f)
	n := sharedLAN("master-1", 1, "master-1", "br7")
	writeAppliedClusterNetwork(t, master, n)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	app := protocol.Application{ID: "camera", Settings: *appsSettings("Camera")}
	app.Settings.Networks = []protocol.AppNetwork{{NetworkID: n.ID, Mode: protocol.AppNetworkStatic, Address: "192.0.2.10/24"}}
	legacy := protocol.Application{ID: "recorder", Settings: *appsSettings("Recorder")}
	legacy.Settings.Networks = []protocol.AppNetwork{{NetworkID: protocol.AppMainLAN, Mode: protocol.AppNetworkDHCP}}
	legacy.Leases = []protocol.AppLease{{NetworkID: protocol.AppMainLAN, Address: "192.0.2.50/24"}}
	membership.Apps = &protocol.ClusterApps{Applications: []protocol.Application{app, legacy}}
	add := func(bridge string) error {
		rows := append(slices.Clone(n.Bridges), protocol.HostBridge{HostID: "member-1", Bridge: bridge})
		return clusterNetworkBridgesRefusal(master, membership, *sharedLANEdit(master, 1, rows))
	}
	if err := add("br1"); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"192.0.2.10", "192.0.2.50"} {
		app.Settings.Networks[0].Address = address + "/24"
		if err := add("br0"); err == nil || !strings.Contains(err.Error(), address) {
			t.Errorf("adding management bridge with occupied address %s: %v", address, err)
		}
	}
	app.Settings.Networks[0].Address = "192.0.2.51/24"
	if err := add("br0"); err != nil {
		t.Fatal(err)
	}
}

// A VLAN attachment goes only to hosts the VLAN reaches, with each host's bridge.
func TestAppsLANReach(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	installLAN(t, f)
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-20", ClusterID: "cluster-1", HostID: "master-1", Name: "Cameras",
		Kind: "vlan", Source: protocol.GuestBridge("nex1", 20), Uplink: "nex1", VLAN: 20})
	writeAppliedClusterNetworkMap(t, master, "vlan-20", 1, protocol.HostUplink{HostID: "member-1", Uplink: "eth2", Method: "manual"})
	settings := &protocol.AppSettings{Name: "Recorder", Copies: 1, Networks: []protocol.AppNetwork{{NetworkID: "vlan-20", Service: "web", Mode: protocol.AppNetworkStatic, Address: "198.51.100.7/24", NoGateway: true}}}
	compose := strings.Replace(appsCompose, `    volumes: ["${CONFIG}:/config"]`+"\n", "", 1)
	compose = strings.Replace(compose, "    CONFIG: Settings storage\n", "", 1)
	if r := ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	for host, bridge := range map[string]string{"master-1": "nex1v20", "member-1": "eth2v20"} {
		asks := f.asks[host]
		if req := asks[len(asks)-1]; !req.LAN || len(req.Links) != 1 || req.Links[0].Bridge != bridge {
			t.Fatalf("%s asked %+v", host, req)
		}
	}
	app := appsRecord(t, master).Applications[0]
	if rendered := f.deployed[app.StackName()]; strings.Contains(rendered, "placement") {
		t.Fatalf("both hosts reach the VLAN, yet it was constrained:\n%s", rendered)
	}
}

// dhcpHostsEnsurer answers for the master with the lease its Core holds.
func dhcpHostsEnsurer(f *fakeCluster, lease *protocol.AppsLeaseStatus) HostEnsurer {
	return hostEnsurerFunc(func(ctx context.Context, s *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
		e, err := f.EnsureHost(ctx, s, hostID, req)
		for _, l := range req.Leases {
			if err == nil && hostID == "master-1" {
				status := *lease
				status.Link = l.Link
				e.Leases = append(e.Leases, status)
			}
		}
		return e, err
	})
}

// An automatic address: the host the application runs on holds the lease, the master records
// each lease it reports and deploys on it, and leaves the network out while there is none.
func TestAppsLANLeases(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	d := installLAN(t, f)
	lease := &protocol.AppsLeaseStatus{}
	hosts := dhcpHostsEnsurer(f, lease)
	settings := appsSettings("My Camera")
	settings.Networks = []protocol.AppNetwork{{NetworkID: protocol.AppMainLAN, Service: "web", Mode: protocol.AppNetworkDHCP}}
	installMainLAN(t, master, settings)
	last := func() protocol.AppsHostRequest { asks := f.asks["master-1"]; return asks[len(asks)-1] }
	for range 3 {
		appsPass(ctx, master, hosts)
	}
	app := appsRecord(t, master).Applications[0]
	if l := last().Leases; len(l) != 1 || l[0].Link != protocol.AppLANLink(app.ID, protocol.AppMainLAN) || l[0].Hostname != "my-camera" || l[0].Requested != "" {
		t.Fatalf("leases asked %+v", l)
	}
	if links := last().Links; len(links) != 1 || links[0].Network != "" {
		t.Fatalf("links before an address: %+v", links)
	}
	if f.deployed[app.StackName()] != "" || len(d.names()) != 0 {
		t.Fatal("deployed before its first address")
	}
	membership, _ := Membership(master)
	if status := appsReportFor(master, membership).Applications[0]; status.State != protocol.AppStateStarting || len(status.Networks) != 1 || status.Networks[0].Detail != "Waiting for an address from Host management network." {
		t.Fatalf("report %+v", status)
	}

	*lease = protocol.AppsLeaseStatus{Address: "192.0.2.60/24", Gateway: "192.0.2.1"}
	appsPass(ctx, master, hosts)
	app = appsRecord(t, master).Applications[0]
	if len(app.Leases) != 1 || app.Leases[0] != (protocol.AppLease{NetworkID: protocol.AppMainLAN, Address: "192.0.2.60/24", Gateway: "192.0.2.1"}) {
		t.Fatalf("lease recorded %+v", app.Leases)
	}
	appsPass(ctx, master, hosts)
	first := strings.TrimSuffix(last().Links[0].Network, "-c")
	if first == "" || !strings.Contains(f.deployed[app.StackName()], "name: "+first) {
		t.Fatalf("not deployed on its lease:\n%s", f.deployed[app.StackName()])
	}
	if l := last().Leases; l[0].Requested != "192.0.2.60/24" {
		t.Fatalf("the recorded address is not asked for again: %+v", l)
	}

	// The server gives another address: a new network for it.
	*lease = protocol.AppsLeaseStatus{Address: "192.0.2.61/24", Gateway: "192.0.2.1"}
	appsPass(ctx, master, hosts)
	appsPass(ctx, master, hosts)
	if next := strings.TrimSuffix(last().Links[0].Network, "-c"); next == first || !strings.Contains(f.deployed[app.StackName()], "name: "+next) {
		t.Fatalf("not moved to the new lease: %s", f.deployed[app.StackName()])
	}

	// The lease runs out with no server answering: off that network until one answers.
	*lease = protocol.AppsLeaseStatus{Lost: true, Error: "Its address lease ran out and no DHCP server answered."}
	appsPass(ctx, master, hosts)
	app = appsRecord(t, master).Applications[0]
	if len(app.Leases) != 0 || strings.Contains(f.deployed[app.StackName()], "nex_lan0") {
		t.Fatalf("kept an expired lease: %+v\n%s", app.Leases, f.deployed[app.StackName()])
	}
	appsPass(ctx, master, hosts)
	membership, _ = Membership(master)
	if n := appsReportFor(master, membership).Applications[0].Networks; n[0].Address != "" || !strings.Contains(n[0].Detail, "ran out") {
		t.Fatalf("report %+v", n)
	}
}
