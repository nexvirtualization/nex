// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"slices"
	"strings"
	"testing"
)

func TestNetworkPolicyWaitsForPrimaryDHCPGateway(t *testing.T) {
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000000", Settings: protocol.AppSettings{PrimaryNetwork: "lan", Networks: []protocol.AppNetwork{{NetworkID: "lan", Mode: protocol.AppNetworkDHCP}, {NetworkID: "secondary", Mode: protocol.AppNetworkDHCP, NoGateway: true}}}, Leases: []protocol.AppLease{{NetworkID: "lan", Address: "192.0.2.10/24"}, {NetworkID: "secondary", Address: "198.51.100.10/24", Gateway: "198.51.100.1"}}}
	regs := map[string]protocol.NetworkRegistration{"lan": {ID: "lan"}, "secondary": {ID: "secondary"}}
	if atts := appsAttachments(app, regs); !appsAwaitsLease(atts) || atts[0].swarm != "" {
		t.Fatalf("primary without router became deployable: %+v", atts)
	}
	// The held lease still counts as used and is requested again on renewal.
	if address := appsAddressOn(app, "lan"); address != "192.0.2.10/24" {
		t.Fatalf("held lease not reported: %q", address)
	}
	if states := appsNetworkStates(app, apps.ClusterFacts{}, appsObservation{}); !strings.Contains(states[0].Detail, "no default gateway") {
		t.Fatalf("waiting reason missing: %+v", states[0])
	}
	app.Leases[0].Gateway = "192.0.2.1"
	if atts := appsAttachments(app, regs); appsAwaitsLease(atts) || atts[0].swarm == "" || atts[0].link.Gateway != "192.0.2.1" || atts[1].link.Gateway != "" {
		t.Fatalf("primary with router not deployable: %+v", atts)
	}
	if address, gateway := appsAddressing(app, "lan"); address != "192.0.2.10/24" || gateway != "192.0.2.1" {
		t.Fatalf("primary lost route: %s %s", address, gateway)
	}
	if _, gateway := appsAddressing(app, "secondary"); gateway != "" {
		t.Fatalf("secondary kept router %s", gateway)
	}
	app.Settings.PrimaryNetwork = "host"
	if _, gateway := appsAddressing(app, "lan"); gateway != "" {
		t.Fatal("host-primary kept LAN router")
	}
	app.Settings.PrimaryNetwork = ""
	if address, _ := appsAddressing(app, "lan"); address == "" {
		t.Fatal("legacy DHCP changed")
	}
}

func TestNetworkPolicyKeptOnAnEditThatOmitsIt(t *testing.T) {
	off := false
	app := protocol.Application{Settings: protocol.AppSettings{PrimaryNetwork: "host", PublishPorts: &off}}
	kept := appsKeepNetworkPolicy(protocol.AppSettings{Name: "Edited"}, app.Settings)
	if kept.PrimaryNetwork != "host" {
		t.Fatalf("edit lost policy: %+v", kept)
	}
}

func TestNetworkPolicyObservedPortsIncludeFixedComposePorts(t *testing.T) {
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000000"}
	stack := app.StackName()
	old := appsDocker
	defer func() { appsDocker = old }()
	failed := false
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "service" && args[1] == "ls" {
			return []byte(`{"ID":"svc","Name":"` + stack + `_` + stack + `_web","Replicas":"1/1"}`), nil
		}
		if args[0] == "service" && args[1] == "ps" {
			return []byte(`{"ID":"task","Name":"` + stack + `_` + stack + `_web.1","Node":"core","DesiredState":"Running","CurrentState":"Running"}`), nil
		}
		if args[0] == "service" && args[1] == "inspect" {
			if failed {
				return nil, errors.New("unavailable")
			}
			if strings.Contains(args[3], "{{json .}}") {
				t.Fatal("inspection exposes whole service including secrets")
			}
			return []byte(`{"Spec":{"Name":"` + stack + `_` + stack + `_web"},"Endpoint":{"Ports":[{"Protocol":"tcp","TargetPort":80,"PublishedPort":8080,"PublishMode":"ingress"},{"Protocol":"udp","TargetPort":53,"PublishedPort":5353,"PublishMode":"host"}]}}`), nil
		}
		return nil, errors.New("unexpected Docker call")
	}
	observe := func() appsSeenApp {
		seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{"host-a": {State: protocol.AppNodeReady}, "host-b": {State: protocol.AppNodeReady}}, Hostnames: map[string]string{"core": "host-a"}, Apps: map[string]appsSeenApp{}}
		appsObserve(context.Background(), protocol.ClusterApps{Applications: []protocol.Application{app}}, &seen)
		return seen.Apps[app.ID]
	}
	got := observe()
	if !got.PublishedPortsKnown || len(got.PublishedPorts) != 3 {
		t.Fatalf("observed endpoints: %+v", got)
	}
	for _, p := range got.PublishedPorts {
		if p.Service != "web" || p.Mode == "host" && p.HostID != "host-a" {
			t.Fatalf("incorrect endpoint: %+v", p)
		}
	}
	failed = true
	got = observe()
	if got.PublishedPortsKnown || got.PublishedPortsError == "" || len(got.PublishedPorts) != 0 {
		t.Fatalf("failure reported as none: %+v", got)
	}
}

func TestNetworkPolicyDurableRetryAndReplica(t *testing.T) {
	master, f := appsLab(t)
	old := appsNetworkPolicyStatus
	defer func() { appsNetworkPolicyStatus = old }()
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	on := true
	settings := appsSettings("Reader")
	settings.PrimaryNetwork = "host"
	settings.PublishPorts = &on
	cmd := appsCommand("network-policy", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})
	if r := ExecuteApps(context.Background(), master, cmd); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	app := appsRecord(t, master).Applications[0]
	if rendered := f.deployed[app.StackName()]; rendered == "" || !strings.Contains(rendered, "ports:") {
		t.Fatalf("host primary did not publish ports or did not deploy:\n%s", rendered)
	}
	record := appsRecord(t, master)
	if r := ExecuteApps(context.Background(), master, cmd); r.Status != "succeeded" || appsRecord(t, master).Generation != record.Generation {
		t.Fatalf("retry changed record: %+v", r)
	}
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	app = replica.Membership.Apps.Applications[0]
	if app.Settings.PrimaryNetwork != "host" || app.Settings.PublishPorts == nil || !*app.Settings.PublishPorts {
		t.Fatalf("replica lost policy: %+v", app.Settings)
	}
	state, err := loadClusterPeer(master)
	if err != nil || state.Membership.Apps.Applications[0].Settings.PrimaryNetwork != "host" {
		t.Fatalf("durable policy lost: %+v %v", state.Membership.Apps, err)
	}
}

// A deployed application is never redeployed without its dedicated primary: that would send its
// traffic through the host.
func TestNetworkPolicyPrimaryLeaseNeverFallsBackToHost(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	old := appsNetworkPolicyStatus
	defer func() { appsNetworkPolicyStatus = old }()
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	installLAN(t, f)
	leaseStatus := &protocol.AppsLeaseStatus{Address: "192.0.2.60/24", Gateway: "192.0.2.1"}
	hosts := dhcpHostsEnsurer(f, leaseStatus)
	settings := appsSettings("Camera")
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-20", ClusterID: "cluster-1", HostID: "master-1", Name: "Cameras", Kind: "vlan", Source: protocol.GuestBridge("nex1", 20), Uplink: "nex1", VLAN: 20})
	settings.PrimaryNetwork = "vlan-20"
	settings.Networks = []protocol.AppNetwork{{NetworkID: "vlan-20", Service: "web", Mode: protocol.AppNetworkDHCP}}
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 4 {
		appsPass(ctx, master, hosts)
	}
	app := appsRecord(t, master).Applications[0]
	deployed := f.deployed[app.StackName()]
	if !strings.Contains(deployed, "nex_lan0") {
		t.Fatalf("not deployed on its primary:\n%s", deployed)
	}
	// A new dedicated-primary install without a publication choice publishes nothing on hosts.
	if p := app.Settings.PublishPorts; p == nil || *p || strings.Contains(deployed, "ports:") {
		t.Fatalf("install published host ports: %v\n%s", p, deployed)
	}
	stack := app.StackName()
	lease := func(status protocol.AppsLeaseStatus) {
		*leaseStatus = status
		appsPass(ctx, master, hosts)
		appsPass(ctx, master, hosts)
	}
	detail := func() string {
		membership, _ := Membership(master)
		return appsReportFor(master, membership).Applications[0].Networks[0].Detail
	}
	// Renewed at the same address by a server that gives no router: what runs stays in place.
	lease(protocol.AppsLeaseStatus{Address: "192.0.2.60/24"})
	if f.deployed[stack] != deployed || !strings.Contains(detail(), "no default gateway") {
		t.Fatalf("same-address lease without a router changed the deployment:\n%s", f.deployed[stack])
	}
	// Stop still takes effect while the primary waits.
	app = appsRecord(t, master).Applications[0]
	if r := ExecuteApps(ctx, master, appsCommand("stop", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPass(ctx, master, hosts)
	if app = appsRecord(t, master).Applications[0]; f.deployed[stack] != "" || app.DeployedRevision != app.Revision {
		t.Fatalf("stop ignored while the primary waits: deployed %d of %d\n%s", app.DeployedRevision, app.Revision, f.deployed[stack])
	}
	if r := ExecuteApps(ctx, master, appsCommand("start", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStart})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	lease(protocol.AppsLeaseStatus{Address: "192.0.2.60/24", Gateway: "192.0.2.1"})
	if !strings.Contains(f.deployed[stack], "nex_lan0") {
		t.Fatalf("not redeployed when its gateway returned:\n%s", f.deployed[stack])
	}
	// Renewed at another address without a router, or lost: no container keeps the old address.
	for _, status := range []protocol.AppsLeaseStatus{
		{Address: "192.0.2.61/24"},
		{Lost: true, Error: "Its address lease ran out and no DHCP server answered."},
	} {
		lease(status)
		if f.deployed[stack] != "" || detail() == "" {
			t.Fatalf("kept running without its recorded primary address after %+v:\n%s", status, f.deployed[stack])
		}
		if state := func() string { m, _ := Membership(master); return appsReportFor(master, m).Applications[0].State }(); state != protocol.AppStateStarting {
			t.Fatalf("waiting application reported %s", state)
		}
		lease(protocol.AppsLeaseStatus{Address: "192.0.2.61/24", Gateway: "192.0.2.1"})
		if !strings.Contains(f.deployed[stack], "nex_lan0") {
			t.Fatalf("not redeployed when a lease with a gateway returned:\n%s", f.deployed[stack])
		}
	}
}

func TestNetworkPolicyUpdateWhilePrimaryWaits(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	old := appsNetworkPolicyStatus
	defer func() { appsNetworkPolicyStatus = old }()
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	installLAN(t, f)
	leaseStatus := &protocol.AppsLeaseStatus{Address: "192.0.2.60/24", Gateway: "192.0.2.1"}
	hosts := dhcpHostsEnsurer(f, leaseStatus)
	on := true
	settings := appsSettings("Camera")
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-20", ClusterID: "cluster-1", HostID: "master-1", Name: "Cameras", Kind: "vlan", Source: protocol.GuestBridge("nex1", 20), Uplink: "nex1", VLAN: 20})
	settings.PrimaryNetwork, settings.PublishPorts = "vlan-20", &on
	settings.Networks = []protocol.AppNetwork{{NetworkID: "vlan-20", Service: "web", Mode: protocol.AppNetworkDHCP}}
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 4 {
		appsPass(ctx, master, hosts)
	}
	app := appsRecord(t, master).Applications[0]
	stack := app.StackName()
	if !strings.Contains(f.deployed[stack], "ports:") || !strings.Contains(f.deployed[stack], "nex_lan0") {
		t.Fatalf("initial deployment missed published port or primary: %s", f.deployed[stack])
	}
	// A service settings update waits for the primary gateway before deploying.
	leaseStatus.Gateway = ""
	running := f.deployed[stack]
	for range 3 {
		appsPass(ctx, master, hosts)
	}
	app = appsRecord(t, master).Applications[0]
	if f.deployed[stack] != running || app.DeployedRevision != app.Revision {
		t.Fatal("unchanged revision disturbed by same-address gateway loss")
	}
	updated := app.Settings
	updated.Advanced.Env = []protocol.AppEnv{{Service: "web", Name: "MODE", Value: "updated"}}
	if r := ExecuteApps(ctx, master, appsCommand("update", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &updated})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	pending := appsRecord(t, master).Applications[0]
	docker := appsDocker
	removals, deploys := 0, 0
	failRemoval := true
	appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		if args := withoutRegistryConfig(args); args[0] == "stack" && args[1] == "deploy" {
			deploys++
		}
		if args[0] == "stack" && args[1] == "rm" {
			removals++
			if failRemoval {
				return nil, errors.New("removal unavailable")
			}
		}
		return docker(ctx, stdin, args...)
	}
	appsPass(ctx, master, hosts)
	if removals != 1 || f.deployed[stack] != running || !strings.Contains(appsSeen.Apps[app.ID].Error, "removal unavailable") {
		t.Fatal("pending update did not attempt removal or lost its failure")
	}
	failRemoval = false
	for range 3 {
		appsPass(ctx, master, hosts)
	}
	if removals != 2 || deploys != 0 || f.deployed[stack] != "" || appsRendered[app.ID] != "" {
		t.Fatalf("outdated stack kept ports or redeployed without gateway: removals=%d deploys=%d stack=%s", removals, deploys, f.deployed[stack])
	}
	if seen := appsSeen.Apps[app.ID]; !seen.PublishedPortsKnown || len(seen.PublishedPorts) != 0 {
		t.Fatalf("removed stack still reports published ports: %+v", seen)
	}
	app = appsRecord(t, master).Applications[0]
	if app.DeployedRevision != pending.DeployedRevision || app.Revision != pending.Revision || app.DeployedRevision == app.Revision {
		t.Fatal("waiting update falsely recorded as deployed")
	}
	leaseStatus.Gateway = "192.0.2.1"
	f.deployErr = true
	for range 2 {
		appsPass(ctx, master, hosts)
	}
	if deploys == 0 || !strings.Contains(appsSeen.Apps[app.ID].Error, "deployment failed") || f.deployed[stack] != "" || appsRecord(t, master).Applications[0].DeployedRevision != pending.DeployedRevision {
		t.Fatal("failed recovery changed deployed state")
	}
	f.deployErr = false
	for range 3 {
		appsPass(ctx, master, hosts)
	}
	appsDocker = docker
	app = appsRecord(t, master).Applications[0]
	if app.DeployedRevision != app.Revision || !strings.Contains(f.deployed[stack], "nex_lan0") || !strings.Contains(f.deployed[stack], "ports:") || !strings.Contains(f.deployed[stack], "MODE: updated") {
		t.Fatalf("recovery lost the primary, published ports, or updated setting: %s", f.deployed[stack])
	}
	// Application removal also works while the unchanged running primary waits.
	leaseStatus.Gateway = ""
	appsPass(ctx, master, hosts)
	if r := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, hosts)
	}
	if f.deployed[stack] != "" || len(appsRecord(t, master).Removals) != 0 {
		t.Fatal("application removal blocked by missing gateway")
	}
}

func TestNetworkPolicyInstallAndEditWithOfflineMember(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	f.silent["member-1"] = true
	old := appsNetworkPolicyStatus
	defer func() { appsNetworkPolicyStatus = old }()
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, _ protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{}, errors.New("unreachable")
	}

	settings := appsSettings("Notes")
	settings.PrimaryNetwork = "host"
	if r := ExecuteApps(ctx, master, appsCommand("install-offline", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings,
	})); r.Status != "succeeded" {
		t.Fatalf("install with offline member failed: %+v", r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	app := appsRecord(t, master).Applications[0]
	if app.DeployedRevision != 1 || f.nodes["master-1"] == nil || f.nodes["master-1"].labels["nex.policy"] != "1" {
		t.Fatalf("master did not label/deploy with offline member: deployed=%d node=%+v", app.DeployedRevision, f.nodes["master-1"])
	}
	if !strings.Contains(f.deployed[app.StackName()], "node.labels.nex.policy == 1") {
		t.Fatalf("rendered stack missing policy constraint:\n%s", f.deployed[app.StackName()])
	}

	updated := app.Settings
	updated.Advanced.Env = []protocol.AppEnv{{Service: "web", Name: "MODE", Value: "edited"}}
	if r := ExecuteApps(ctx, master, appsCommand("edit-offline", protocol.AppUpdateKind, protocol.AppsCommand{
		AppID: app.ID, ExpectedRevision: app.Revision, Settings: &updated,
	})); r.Status != "succeeded" {
		t.Fatalf("edit with offline member failed: %+v", r)
	}
}

func TestAppsFirstInstallInitializesSwarmWithOfflineMember(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	f.silent["member-1"] = true
	if r := ExecuteApps(ctx, master, appsCommand("first-install", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes"),
	})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPass(ctx, master, f)
	if !f.saw("swarm init") {
		t.Fatal("fresh cluster waited for offline member instead of initializing Swarm immediately")
	}
	if !appsSwarmEver(master) {
		t.Fatal("AppsSwarmEver was not persisted before swarm init")
	}
	for range 2 {
		appsPass(ctx, master, f)
	}
	if len(f.deployed) != 1 {
		t.Fatal("first install did not deploy on online master")
	}
}

func TestAppsPinHostStoragePrefersOnlineHost(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	// Put member-1 before master-1 so auto-pinning must use reachability rather than member order.
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(master)
	if err == nil {
		peer.Membership.Members = []protocol.ClusterMember{peer.Membership.Members[1], peer.Membership.Members[0]}
		err = saveClusterPeer(master, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	old := appsNetworkPolicyStatus
	defer func() { appsNetworkPolicyStatus = old }()
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, _ protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{}, errors.New("unreachable")
	}

	settings := appsSettings("Notes")
	settings.HostIDs = nil
	if r := ExecuteApps(ctx, master, appsCommand("pin-online", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings,
	})); r.Status != "succeeded" {
		t.Fatalf("install failed: %+v", r)
	}
	got := appsRecord(t, master).Applications[0].Settings.HostIDs
	if len(got) != 1 || got[0] != "master-1" {
		t.Fatalf("auto-pinned hosts = %v, want [master-1]", got)
	}
}

func TestNetworkPolicyTransientProbeTimeoutDoesNotDrainVerifiedNode(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	old := appsNetworkPolicyStatus
	defer func() { appsNetworkPolicyStatus = old }()

	timedOut := false
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		if timedOut {
			return protocol.ClusterUpdateHostStatus{}, context.DeadlineExceeded
		}
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}

	settings := appsSettings("Notes")
	settings.PrimaryNetwork = "host"
	if r := ExecuteApps(ctx, master, appsCommand("install-verified", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings,
	})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	if n := f.nodes["member-1"]; n == nil || n.drained || n.labels["nex.policy"] != "1" {
		t.Fatalf("member-1 was not verified and labeled before timeout: %+v", n)
	}

	timedOut = true
	appsPass(ctx, master, f)
	if n := f.nodes["member-1"]; n.drained || n.labels["nex.policy"] != "1" {
		t.Fatalf("transient probe timeout drained or unlabeled verified node: %+v", n)
	}
}

// An application recorded before host ports returned has no publishing choice; its edit form shows
// the one Core applies, so the switch does not claim a state the hosts do not have.
func TestAppsDescribeShowsTheEffectivePublishingChoice(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Settings.PublishPorts = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	record := appsRecord(t, master)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	form, err := appsDescribe(ctx, master, membership, record, protocol.AppsQuery{ApplicationID: record.Applications[0].ID})
	if err != nil || form.Current == nil || form.Current.PublishPorts == nil || !*form.Current.PublishPorts {
		t.Fatalf("an unrecorded choice on the default app network was not shown as publishing: %+v %v", form, err)
	}
}

// A published port Docker would refuse, as an override can write, is a problem rather than a
// deployment saved and failed later.
func TestAppsRenderedPortProblemsReportsAPortDockerRefuses(t *testing.T) {
	rendered := "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"65536:8080\"\n"
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000009", Settings: protocol.AppSettings{Name: "Bad port"}}
	if problems := appsRenderedPortProblems(rendered, app, apps.ClusterFacts{}, nil); len(problems) == 0 {
		t.Fatal("an out-of-range published port was accepted")
	}
	// A bind address Swarm would drop is refused even with no fixed host port.
	rendered = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"127.0.0.1::8080\"\n"
	if problems := appsRenderedPortProblems(rendered, app, apps.ClusterFacts{}, nil); len(problems) == 0 {
		t.Fatal("a port bound to a host address was accepted")
	}
}

// A removed application keeps its published ports reserved until Core confirms its stack gone:
// were Swarm to fail removing it, a new application on the same port would fail to deploy.
func TestARemovedApplicationKeepsItsPortsUntilItsStackIsGone(t *testing.T) {
	removed := protocol.Application{
		ID:       "00000000-0000-4000-8000-00000000000a",
		Compose:  "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n",
		Settings: protocol.AppSettings{Name: "Old site", Copies: 1},
	}
	cluster := protocol.ClusterApps{Removals: []protocol.AppRemoval{{Application: removed}}}
	holds := func(ports []apps.UsedPort, port int, appID string) bool {
		return slices.ContainsFunc(ports, func(p apps.UsedPort) bool { return p.Published == port && p.AppID == appID })
	}
	if ports := appsPublished(cluster, []string{"host-1"}, "", appsObservation{}); !holds(ports, 8080, removed.ID) {
		t.Fatalf("a removal still clearing its stack released its port: %+v", ports)
	}
	// Once Core confirms its stack gone, as for a kept application whose data is discarded, the
	// port is free for another application.
	gone := appsObservation{StacksRemoved: map[string]bool{removed.ID: true}}
	if ports := appsPublished(cluster, []string{"host-1"}, "", gone); holds(ports, 8080, removed.ID) {
		t.Fatalf("a removal whose stack is gone kept its port: %+v", ports)
	}
	// An application whose update to 8081 failed still holds the 8080 Swarm publishes.
	updated := removed
	updated.Compose = strings.Replace(removed.Compose, "8080:80", "8081:80", 1)
	seen := appsObservation{Reserved: map[string][]protocol.AppPublishedPort{updated.ID: {{Service: "web", Published: 8080, Target: 80, Protocol: "tcp", Mode: "ingress"}}}}
	ports := appsPublished(protocol.ClusterApps{Applications: []protocol.Application{updated}}, []string{"host-1"}, "", seen)
	if !holds(ports, 8080, updated.ID) || !holds(ports, 8081, updated.ID) {
		t.Fatalf("an application whose update failed did not hold both ports: %+v", ports)
	}
	// Removed after that failed update, its stack still running, it still holds the 8080 Swarm
	// publishes as well as the 8081 its file asks for.
	removing := protocol.ClusterApps{Removals: []protocol.AppRemoval{{Application: updated}}}
	seen = appsObservation{Reserved: map[string][]protocol.AppPublishedPort{updated.ID: {{Published: 8080, Target: 80, Protocol: "tcp", Mode: "ingress"}}}}
	if ports := appsPublished(removing, []string{"host-1"}, "", seen); !holds(ports, 8080, updated.ID) || !holds(ports, 8081, updated.ID) {
		t.Fatalf("a removal still running did not hold the port Swarm publishes: %+v", ports)
	}
}

// A move in progress holds its host-mode ports on its destination, and on the hosts it returns to
// should it fail, until it settles.
func TestAMovingApplicationHoldsItsPortsOnItsDestination(t *testing.T) {
	app := protocol.Application{
		ID:       "00000000-0000-4000-8000-00000000000b",
		Compose:  "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - target: 80\n        published: 8080\n        mode: host\n",
		Settings: protocol.AppSettings{Name: "Pinned", Copies: 1, HostIDs: []string{"host-1"}},
		Move:     &protocol.AppMove{From: "host-1", To: "host-2", HostIDs: []string{"host-1"}, Phase: protocol.AppMoveStop},
	}
	ports := appsPublished(protocol.ClusterApps{Applications: []protocol.Application{app}}, []string{"host-1", "host-2"}, "", appsObservation{})
	if !slices.ContainsFunc(ports, func(p apps.UsedPort) bool {
		return p.Published == 8080 && slices.Contains(p.HostIDs, "host-1") && slices.Contains(p.HostIDs, "host-2")
	}) {
		t.Fatalf("a move did not hold its port on its destination and its source: %+v", ports)
	}
}

// A move that began before the application could run anywhere returns there should it fail, so
// its ports count on every host until it settles.
func TestAMoveFromAnyHostHoldsItsPortsEverywhere(t *testing.T) {
	app := protocol.Application{
		Settings: protocol.AppSettings{HostIDs: []string{"host-2"}},
		Move:     &protocol.AppMove{To: "host-2", Phase: protocol.AppMoveStart},
	}
	if hosts := appsPortHosts(app); hosts != nil {
		t.Fatalf("a move from any host held its ports only on %v", hosts)
	}
}
