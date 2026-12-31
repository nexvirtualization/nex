// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/appruntime"
	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func hardwareMembership() (protocol.ClusterMembership, protocol.Application) {
	hardware := []protocol.AppHardware{{Service: "web", HostID: "master-1", Devices: []protocol.VMDevice{{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "5678"}}}}
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000001", Compose: "services:\n  web:\n    image: example/web:1\n", Settings: protocol.AppSettings{Name: "web", Copies: 1, Hardware: hardware}, Revision: 1}
	m := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{{HostID: "master-1", Status: "ready"}, {HostID: "member-1", Status: "ready"}}, Apps: &protocol.ClusterApps{Hosts: map[string]protocol.AppsHost{"master-1": {Enabled: true}, "member-1": {Enabled: true}}, Applications: []protocol.Application{app}}, HA: &protocol.ClusterHA{Policies: []protocol.HAPolicy{{ApplicationHardware: []protocol.HAApplicationHardware{{ApplicationID: app.ID, Service: "web", Hosts: []protocol.HAApplicationHardwareHost{{HostID: "member-1", Mode: protocol.AppHardwareDisallow}}}}}}}}
	return m, app
}
func TestAppHardwareAdmissionAndExplicitFallback(t *testing.T) {
	m, app := hardwareMembership()
	if err := validateAppHardware(m); err != nil {
		t.Fatal(err)
	}
	if h, ok := appHardwareHost(m, app, "web", "master-1"); !ok || h.Mode != protocol.AppHardwareDevices || len(h.Devices) != 1 {
		t.Fatalf("device host lost its devices: %+v %v", h, ok)
	}
	for _, host := range []string{"member-1", "new-host"} {
		if _, ok := appHardwareHost(m, app, "web", host); ok {
			t.Fatal("excluded or unknown host admitted")
		}
	}
	// The policy's choice for the device host never replaces the application's own devices.
	m.HA.Policies[0].ApplicationHardware[0].Hosts = append(m.HA.Policies[0].ApplicationHardware[0].Hosts, protocol.HAApplicationHardwareHost{HostID: "master-1", Mode: protocol.AppHardwareDisallow})
	if h, ok := appHardwareHost(m, app, "web", "master-1"); !ok || h.Mode != protocol.AppHardwareDevices {
		t.Fatal("policy overrode the device host")
	}
	// A host no policy names runs the service without hardware.
	m.HA = nil
	if h, ok := appHardwareHost(m, app, "web", "member-1"); !ok || h.Mode != protocol.AppHardwareNone || len(h.Devices) != 0 {
		t.Fatalf("unnamed host: %+v %v", h, ok)
	}
	m.Apps.Applications[0].Settings.Copies = 2
	if validateAppHardware(m) == nil {
		t.Fatal("scaled exclusive hardware")
	}
	m.Apps.Applications[0].Settings.Copies = 1
	m.Apps.Applications[0].Settings.Hardware[0].Service = "gone"
	if validateAppHardware(m) == nil {
		t.Fatal("hardware for a missing service")
	}
	m.Apps.Applications[0].Settings.Hardware[0].Service = "web"
	m.Apps.Applications[0].Settings.Hardware[0].HostID = "gone-host"
	if validateAppHardware(m) == nil {
		t.Fatal("hardware on an unknown host")
	}
	// A policy fallback for a removed application is inert.
	m, _ = hardwareMembership()
	m.Apps.Applications = nil
	if err := validateAppHardware(m); err != nil {
		t.Fatal(err)
	}
	// Two services cannot hold the same device on one host, whether their own or a replacement.
	m, app = hardwareMembership()
	other := app
	other.ID, other.Settings.Name, other.Settings.Hardware = "00000000-0000-4000-8000-000000000002", "other", []protocol.AppHardware{{Service: "web", HostID: "member-1", Devices: app.Settings.Hardware[0].Devices}}
	m.Apps.Applications = append(m.Apps.Applications, other)
	if err := validateAppHardware(m); err != nil {
		t.Fatal(err)
	}
	m.HA.Policies[0].ApplicationHardware[0].Hosts[0] = protocol.HAApplicationHardwareHost{HostID: "member-1", Mode: protocol.AppHardwareDevices, Devices: app.Settings.Hardware[0].Devices}
	if validateAppHardware(m) == nil {
		t.Fatal("replacement device shared with another service's own device")
	}
}

func TestAppHardwareNodeLabelRetriesAndFailures(t *testing.T) {
	for _, name := range []string{"absent removal", "existing removal", "empty removal", "new addition", "unchanged addition", "replacement", "inspect failure", "remove failure"} {
		t.Run(name, func(t *testing.T) {
			docker := appsDocker
			defer func() { appsDocker = docker }()
			labels := map[string]string{}
			value, wantUpdates := "", 0
			if name == "existing removal" || name == "replacement" || name == "remove failure" {
				labels["nex.hardware.test"] = "old"
				wantUpdates = 1
			}
			if name == "empty removal" {
				labels["nex.hardware.test"] = ""
				wantUpdates = 1
			}
			if name == "new addition" || name == "unchanged addition" || name == "replacement" {
				value, wantUpdates = "current", 1
			}
			if name == "unchanged addition" {
				labels["nex.hardware.test"], wantUpdates = value, 0
			}
			failure := errors.New("native node failure")
			updates := 0
			appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				if args[0] != "node" || args[len(args)-1] != "node-id" {
					t.Fatal(args)
				}
				if args[1] == "inspect" {
					if name == "inspect failure" {
						return nil, failure
					}
					return json.Marshal(labels)
				}
				updates++
				if args[2] == "--label-rm" {
					if _, exists := labels[args[3]]; !exists {
						return nil, errors.New("key does not exist in node's labels")
					}
					if name == "remove failure" {
						return nil, failure
					}
					delete(labels, args[3])
				} else {
					key, val, _ := strings.Cut(args[3], "=")
					labels[key] = val
				}
				return nil, nil
			}
			for attempt := 0; attempt < 2; attempt++ {
				err := appHardwareNodeLabel(context.Background(), "node-id", "nex.hardware.test", value)
				if strings.HasSuffix(name, "failure") {
					if !errors.Is(err, failure) {
						t.Fatal("native failure hidden", err)
					}
					break
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if updates != wantUpdates {
				t.Fatalf("native updates %d want %d", updates, wantUpdates)
			}
		})
	}
}
func TestAppHardwareDigestDoesNotRestartHealthyServices(t *testing.T) {
	m, app := hardwareMembership()
	before := appHardwareRender(m, app)
	m.HA.Enabled = true
	m.HA.Policies[0].Name = "renamed"
	m.Apps.Generation++
	m.Apps.Applications[0].DeployedRevision = 1
	if !reflect.DeepEqual(before, appHardwareRender(m, app)) {
		t.Fatal("unrelated HA/observation changes restarted hardware")
	}
	m.HA.Policies[0].ApplicationHardware[0].Hosts[0].Mode = protocol.AppHardwareNone
	if reflect.DeepEqual(before, appHardwareRender(m, app)) {
		t.Fatal("fallback change retained old grant")
	}
	m, app = hardwareMembership()
	app.Settings.Hardware[0].Devices[0].Address = "0000:02:00.0"
	if reflect.DeepEqual(before, appHardwareRender(m, app)) {
		t.Fatal("device change retained old grant")
	}
}
func TestAppHardwarePeerAuthAndStaleProjection(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, clusterAppsPath+"hardware", nil)
	w := httptest.NewRecorder()
	ClusterAppsHandler(s).ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code)
	}
	old := appHardwareAvailable
	appHardwareAvailable = func() bool { return true }
	defer func() { appHardwareAvailable = old }()
	m, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	req := appHardwareRequest(m)
	req.Check = true
	req.PolicyDigest = "stale"
	if _, err = appHardwareApply(context.Background(), s, req); err == nil {
		t.Fatal("stale digest accepted")
	}
	req = appHardwareRequest(m)
	req.Check = true
	req.Generation++
	if _, err = appHardwareApply(context.Background(), s, req); err == nil {
		t.Fatal("stale authority accepted")
	}
	resolve := appHardwareResolve
	appHardwareResolve = func(string, vmhost.AppHardwareClaim) ([]vmhost.AppCharDevice, error) {
		return nil, errors.New("device missing")
	}
	defer func() { appHardwareResolve = resolve }()
	req = appHardwareRequest(m)
	req.Check = true
	req.Grants = []protocol.AppHardwarePeerGrant{{ApplicationID: "00000000-0000-4000-8000-000000000001", Service: "web", Devices: []protocol.VMDevice{{Address: "0000:01:00.0"}}}}
	if _, err = appHardwareApply(context.Background(), s, req); err == nil {
		t.Fatal("missing device silently became none")
	}
}
func TestAppRuntimeRetainsUncertainConsumersAndRetries(t *testing.T) {
	claims := map[string]appruntime.Grant{}
	g := appruntime.Grant{AppID: "app", Service: "web", Token: "token", Devices: []appruntime.Device{{PCIAddress: "0000:01:00.0", Major: 226, Minor: 128}}}
	if err := reserveAppRuntimeContainer(claims, "container-a", g); err != nil {
		t.Fatal(err)
	}
	// Failed runc create leaves the exact same durable intent; only its own retry may use it.
	if err := reserveAppRuntimeContainer(claims, "container-a", g); err != nil {
		t.Fatal(err)
	}
	if reserveAppRuntimeContainer(claims, "container-b", g) == nil {
		t.Fatal("overlapping native task")
	}
	changed := g
	changed.Token = "new"
	if reserveAppRuntimeContainer(claims, "container-a", changed) == nil {
		t.Fatal("changed retry")
	}
	fallback := appruntime.Grant{AppID: g.AppID, Service: g.Service, Token: "fallback"}
	if reserveAppRuntimeContainer(claims, "fallback-task", fallback) == nil {
		t.Fatal("hardware-free fallback overlapped retained service task")
	}
	none := appruntime.Grant{AppID: "other", Service: "web"}
	if err := reserveAppRuntimeContainer(claims, "container-c", none); err != nil {
		t.Fatal(err)
	}
	delete(claims, "container-a")
	if err := reserveAppRuntimeContainer(claims, "container-b", g); err != nil {
		t.Fatal(err)
	}
}
func TestAppRuntimeNonCreateVerbsKeepDebianArguments(t *testing.T) {
	old := appRuntimeCommand
	defer func() { appRuntimeCommand = old }()
	failure := errors.New("native failure")
	for _, args := range [][]string{{"--root", "/run/example", "start", "id"}, {"exec", "id", "echo", "ok"}, {"state", "id"}} {
		appRuntimeCommand = func(_ context.Context, got []string, _ io.Reader, _, _ io.Writer) error {
			if !reflect.DeepEqual(args, got) {
				t.Fatal(got)
			}
			return failure
		}
		if err := RunAppRuntime(context.Background(), t.TempDir(), args, nil, io.Discard, io.Discard); !errors.Is(err, failure) {
			t.Fatal(err)
		}
	}
}

func TestAppRuntimeOrdinaryCreateWithoutManagedState(t *testing.T) {
	prepare, command := appRuntimePrepare, appRuntimeCommand
	defer func() { appRuntimePrepare = prepare; appRuntimeCommand = command }()
	appRuntimePrepare = func(string, string) (*appruntime.Grant, error) { return nil, nil }
	called := false
	appRuntimeCommand = func(context.Context, []string, io.Reader, io.Writer, io.Writer) error { called = true; return nil }
	args := []string{"create", "--bundle", t.TempDir(), strings.Repeat("a", 64)}
	if err := RunAppRuntime(context.Background(), t.TempDir(), args, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("ordinary container did not reach Debian runc")
	}
}

func TestAppHardwarePolicyReplicatesAndAdoptsWithoutController(t *testing.T) {
	updater := currentImageUpdater()
	SetImageUpdater(&hardwareCompatUpdater{})
	t.Cleanup(func() { SetImageUpdater(updater) })
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	if r := ExecuteApps(ctx, master, appsCommand("hardware-install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	a := appsRecord(t, master).Applications[0]
	old, call := appHardwareAvailable, appHardwareCall
	appHardwareAvailable = func() bool { return true }
	defer func() { appHardwareAvailable, appHardwareCall = old, call }()
	var checked []string
	appHardwareCall = func(_ context.Context, _ *Store, host string, req protocol.AppHardwarePeerRequest) error {
		if !req.Check {
			t.Fatal("admission published grants")
		}
		checked = append(checked, host)
		return nil
	}
	settings := a.Settings
	settings.Hardware = []protocol.AppHardware{{Service: "web", HostID: "master-1", USBDevices: []protocol.VMUSBDevice{{ID: "11111111-1111-4111-8111-111111111111", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd"}}}}}
	if r := ExecuteApps(ctx, master, appsCommand("hardware-devices", protocol.AppUpdateKind, protocol.AppsCommand{AppID: a.ID, ExpectedRevision: a.Revision, Settings: &settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	a = appsRecord(t, master).Applications[0]
	ha := protocol.ClusterHA{Policies: []protocol.HAPolicy{{ID: "hardware", Name: "Hardware", Return: protocol.HAReturn{Mode: protocol.HAReturnStay}, Limits: protocol.HALimits{MaxActionsPerHour: 1}, ApplicationHardware: []protocol.HAApplicationHardware{{ApplicationID: a.ID, Service: "web", Hosts: []protocol.HAApplicationHardwareHost{{HostID: "member-1", Mode: protocol.AppHardwareDevices, Devices: []protocol.VMDevice{{Address: "0000:05:00.0", VendorID: "1234", DeviceID: "5678"}}}}}}}}}
	cmd := protocol.Command{OperationID: "hardware-policy", Kind: "cluster-ha", ClusterHA: &protocol.ClusterHARequest{ClusterID: "cluster-1", HA: ha}}
	if r := ExecuteClusterHA(ctx, master, cmd); r.Status != "succeeded" {
		t.Fatal(r)
	}
	clusterPeerMu.Lock()
	adopted, err := appHardwareMembershipLocked(member)
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	adoptedApps := copyClusterApps(adopted.Apps).Applications
	if adopted.HA == nil || !sameClusterHA(*adopted.HA, ha) || len(adoptedApps) != 1 || !reflect.DeepEqual(adoptedApps[0].Settings.Hardware, settings.Hardware) {
		t.Fatal("adoption lost the application's devices or its fallback policy")
	}
	// The application may run only on the master, so the member's replacement is never checked.
	if !reflect.DeepEqual(checked, []string{"master-1"}) {
		t.Fatalf("admission checked %v; want only the device host", checked)
	}
	// Disabled automatic HA must preserve the independent hardware mapping, and a
	// fresh runtime projection is fully derivable from the authenticated replica.
	if adopted.HA.Enabled || len(appHardwareRender(adopted, a)) != 1 {
		t.Fatal("disabled HA lost safety mapping")
	}
	cmd.OperationID = "hardware-stale"
	cmd.ClusterHA.HA.Policies[0].Name = "Changed"
	if r := ExecuteClusterHA(ctx, master, cmd); r.Status != "failed" {
		t.Fatal("stale CAS accepted", r)
	}
}

func TestAppHardwareStagesIdentityBeforeGrantAndKeepsHealthyService(t *testing.T) {
	m, app := hardwareMembership()
	seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{"master-1": {State: protocol.AppNodeReady, NodeID: "aaaaaaaaaaaaaaaaaaaaaaaaa"}, "member-1": {State: protocol.AppNodeReady, NodeID: "bbbbbbbbbbbbbbbbbbbbbbbbb"}}}
	docker, call := appsDocker, appHardwareCall
	defer func() { appsDocker = docker; appHardwareCall = call }()
	staged, granted, adds := 0, 0, 0
	labels := map[string]string{}
	appsDocker = func(_ context.Context, data []byte, args ...string) ([]byte, error) {
		args = withoutRegistryConfig(args)
		if len(args) > 1 && args[0] == "stack" && args[1] == "deploy" {
			staged++
			if !strings.Contains(string(data), "replicas: 0") {
				t.Fatal("service scheduled before identity was granted")
			}
			return nil, nil
		}
		if len(args) > 1 && args[0] == "service" && args[1] == "inspect" {
			if strings.Contains(strings.Join(args, " "), "ContainerSpec.Labels") {
				b, _ := json.Marshal(labels)
				return b, nil
			}
			return []byte(`"ccccccccccccccccccccccccc"`), nil
		}
		if len(args) > 2 && args[0] == "node" && args[2] == "--label-add" {
			adds++
			if args[len(args)-1] != "aaaaaaaaaaaaaaaaaaaaaaaaa" {
				t.Fatal("disallowed host got positive eligibility")
			}
		}
		if len(args) > 1 && args[0] == "node" && args[1] == "inspect" {
			return []byte(`{}`), nil
		}
		if len(args) > 2 && args[0] == "node" && args[2] == "--label-rm" {
			return nil, errors.New("key does not exist in node's labels")
		}
		return nil, nil
	}
	appHardwareCall = func(_ context.Context, _ *Store, _ string, req protocol.AppHardwarePeerRequest) error {
		for _, g := range req.Grants {
			if staged == 0 || g.SwarmServiceID != "ccccccccccccccccccccccccc" {
				t.Fatal("grant published before exact service ID")
			}
			granted++
		}
		return nil
	}
	in, err := appHardwareDeploy(context.Background(), &Store{}, m, app, appspec.RenderInput{}, seen)
	if err != nil {
		t.Fatal(err)
	}
	if staged != 1 || granted != 1 || adds != 1 || in.Hardware["web"].Stage {
		t.Fatalf("stage=%d grant=%d labels=%d", staged, granted, adds)
	}
	labels[appruntime.LabelToken] = in.Hardware["web"].Token
	if _, err = appHardwareDeploy(context.Background(), &Store{}, m, app, appspec.RenderInput{}, seen); err != nil {
		t.Fatal(err)
	}
	if staged != 1 {
		t.Fatal("healthy unchanged service was zeroed again")
	}
}

func TestAppRuntimeDeleteReleasesOnlyAfterNativeAbsence(t *testing.T) {
	base, id := runtimeOrphanFixture(t)
	path := filepath.Join(base, "journal/apps-runtime-containers.json")
	g := runtimeOrphanGrant("app", "web")
	claims := map[string]appruntime.Grant{id: g}
	if err := appHardwareWrite(path, claims); err != nil {
		t.Fatal(err)
	}
	old := appRuntimeCommand
	defer func() { appRuntimeCommand = old }()
	appRuntimeCommand = func(context.Context, []string, io.Reader, io.Writer, io.Writer) error {
		return errors.New("delete uncertain")
	}
	if deleteAppRuntimeContainer(context.Background(), path, id, []string{"delete", id}, nil, io.Discard, io.Discard, claims) == nil {
		t.Fatal("uncertain delete succeeded")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]appruntime.Grant
	if json.Unmarshal(data, &persisted) != nil || persisted[id].Token != g.Token {
		t.Fatal("uncertain deletion released intent")
	}
	appRuntimeCommand = func(context.Context, []string, io.Reader, io.Writer, io.Writer) error { return nil }
	if err = deleteAppRuntimeContainer(context.Background(), path, id, []string{"delete", id}, nil, io.Discard, io.Discard, claims); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "{}" {
		t.Fatal("successful native deletion retained task", string(data))
	}
}

func hardwareStore(t *testing.T, m protocol.ClusterMembership) *Store {
	t.Helper()
	s, _ := appsLab(t)
	for i := range m.HA.Policies {
		p := &m.HA.Policies[i]
		p.ID, p.Name = "hardware", "Hardware"
		p.Return.Mode = protocol.HAReturnStay
		p.Limits.MaxActionsPerHour = 1
	}
	clusterPeerMu.Lock()
	p, err := loadClusterPeer(s)
	if err == nil {
		p.Membership.Apps, p.Membership.HA = m.Apps, m.HA
		err = p.Membership.Valid()
		if err == nil {
			err = saveClusterPeer(s, p)
		}
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAppHardwareTransientInspectRestoresCachedFinal(t *testing.T) {
	ctx := context.Background()
	m, app := hardwareMembership()
	app.Desired, app.DeployedRevision = protocol.AppRunning, app.Revision
	m.Apps.Applications[0] = app
	s := hardwareStore(t, m)
	docker, call := appsDocker, appHardwareCall
	defer func() { appsDocker, appHardwareCall = docker, call; delete(appsRendered, app.ID) }()
	in := appspec.RenderInput{Hosts: []string{"master-1"}, Hardware: appHardwareRender(m, app)}
	final, err := appsRender(app, in)
	if err != nil {
		t.Fatal(err)
	}
	appsRendered[app.ID] = appsDigest(final)
	failLabels, failID := true, false
	var replicas []string
	appsDocker = func(_ context.Context, data []byte, args ...string) ([]byte, error) {
		args = withoutRegistryConfig(args)
		joined := strings.Join(args, " ")
		switch {
		case args[0] == "node" && args[1] == "inspect":
			return []byte(`{}`), nil
		case args[0] == "network" && args[1] == "inspect":
			return []byte(`{"Driver":"overlay","Scope":"swarm","Options":{"encrypted":""}}`), nil
		case strings.Contains(joined, "ContainerSpec.Labels"):
			if failLabels {
				failLabels = false
				return nil, errors.New("temporary inspect failure")
			}
			b, _ := json.Marshal(map[string]string{appruntime.LabelToken: in.Hardware["web"].Token})
			return b, nil
		case strings.Contains(joined, "{{json .ID}}"):
			if failID {
				failID = false
				return nil, errors.New("temporary identity failure")
			}
			return []byte(`"ccccccccccccccccccccccccc"`), nil
		case len(args) > 1 && args[0] == "stack" && args[1] == "deploy":
			if strings.Contains(string(data), "replicas: 0") {
				replicas = append(replicas, "0")
			} else if strings.Contains(string(data), "replicas: 1") {
				replicas = append(replicas, "1")
			} else {
				t.Fatal(string(data))
			}
		}
		return nil, nil
	}
	appHardwareCall = func(context.Context, *Store, string, protocol.AppHardwarePeerRequest) error { return nil }
	seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{"master-1": {State: protocol.AppNodeReady, NodeID: "node"}}}
	for _, interrupted := range []bool{false, true} {
		failLabels, failID = true, interrupted
		next, e := appHardwareDeploy(ctx, s, m, app, in, seen)
		if interrupted {
			if e == nil {
				t.Fatal("identity failure ignored")
			}
			next, e = appHardwareDeploy(ctx, s, m, app, in, seen)
		}
		if e != nil {
			t.Fatal(e)
		}
		if e = appsDeployFenced(appsMoveFence{ctx: ctx, store: s}, m.ClusterID, nil, app, next); e != nil {
			t.Fatal(e)
		}
	}
	if !reflect.DeepEqual(replicas, []string{"0", "1", "0", "1"}) {
		t.Fatalf("deploy replicas %v", replicas)
	}
}

func TestAppHardwareUnrelatedMutationWithoutPeer(t *testing.T) {
	m, app := hardwareMembership()
	ordinary := app
	ordinary.ID = "00000000-0000-4000-8000-000000000002"
	ordinary.Settings.Name = "Ordinary"
	ordinary.Settings.Hardware = nil
	ordinary.Desired = protocol.AppRunning
	m.Apps.Applications = append(m.Apps.Applications, ordinary)
	s := hardwareStore(t, m)
	call := appHardwareCall
	defer func() { appHardwareCall = call }()
	appHardwareCall = func(context.Context, *Store, string, protocol.AppHardwarePeerRequest) error {
		t.Error("unrelated mutation contacted hardware peer")
		return errors.New("offline")
	}
	settings := ordinary.Settings
	settings.Name = "Renamed"
	if r := ExecuteApps(context.Background(), s, appsCommand("rename-ordinary", protocol.AppUpdateKind, protocol.AppsCommand{AppID: ordinary.ID, ExpectedRevision: ordinary.Revision, Settings: &settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for i, kind := range []string{protocol.AppPowerKind, protocol.AppRemoveKind} {
		cmd := appsCommand([]string{"stop-ordinary", "remove-ordinary"}[i], kind, protocol.AppsCommand{AppID: ordinary.ID, Action: protocol.AppPowerStop})
		if kind == protocol.AppRemoveKind {
			cmd.Apps.Action = ""
		}
		if r := ExecuteApps(context.Background(), s, cmd); r.Status != "succeeded" {
			t.Fatal(r)
		}
	}
	// An application's hardware leaves with it; removal needs no destination check.
	if r := ExecuteApps(context.Background(), s, appsCommand("remove-mapped", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal("hardware application not removed", r)
	}
}

func TestAppHardwareNetworkAdmissionAndPublication(t *testing.T) {
	updater := currentImageUpdater()
	SetImageUpdater(&hardwareCompatUpdater{})
	t.Cleanup(func() { SetImageUpdater(updater) })
	m, app := hardwareMembership()
	app.Compose += "  api:\n    image: example/api:1\n"
	app.Settings.Networks = []protocol.AppNetwork{{NetworkID: protocol.AppMainLAN, Service: "api", Mode: protocol.AppNetworkStatic, Address: "192.0.2.50/24", Gateway: "192.0.2.1"}}
	app.Settings.Hardware[0].HostID = "member-1"
	m.Apps.Applications[0] = app
	m.HA.Policies[0].ApplicationHardware[0].Hosts = []protocol.HAApplicationHardwareHost{{HostID: "master-1", Mode: protocol.AppHardwareDisallow}}
	s, f := appsLab(t)
	installLAN(t, f)
	call, docker := appHardwareCall, appsDocker
	defer func() { appHardwareCall, appsDocker = call, docker; delete(appsRendered, app.ID) }()
	appHardwareCall = func(context.Context, *Store, string, protocol.AppHardwarePeerRequest) error { return nil }
	// The member's address is outside the main LAN in appsLab.
	current, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	current.Apps, current.HA = m.Apps, m.HA
	m.Members = current.Members
	before := cloneHardwareMembership(t, current)
	before.Apps.Applications[0].Settings.Hardware = nil
	// Its device host is off the application's network and the policy excludes the master.
	if err = appHardwareCheck(context.Background(), s, before, current); err == nil || !strings.Contains(err.Error(), "no host it may run on") {
		t.Fatalf("network-ineligible hardware: %v", err)
	}
	m.HA.Policies[0].ApplicationHardware[0].Hosts[0].Mode = protocol.AppHardwareNone
	var adds []string
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "service" {
			if strings.Contains(strings.Join(args, " "), "ContainerSpec.Labels") {
				return []byte(`{}`), nil
			}
			return []byte(`"service-id"`), nil
		}
		if len(args) > 2 && args[0] == "node" && args[2] == "--label-add" {
			adds = append(adds, args[len(args)-1])
		}
		if len(args) > 1 && args[0] == "node" && args[1] == "inspect" {
			return []byte(`{}`), nil
		}
		return nil, nil
	}
	seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{"master-1": {State: protocol.AppNodeReady, NodeID: "node-master"}, "member-1": {State: protocol.AppNodeReady, NodeID: "node-member"}}}
	_, err = appHardwareDeploy(context.Background(), s, m, app, appspec.RenderInput{Reach: []string{"master-1"}}, seen)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(adds, []string{"node-master"}) {
		t.Fatalf("network eligibility labels: %v", adds)
	}
}

func TestAppHardwareCleanupPublishesStoppedMappings(t *testing.T) {
	m, app := hardwareMembership()
	app.Desired = protocol.AppStopped
	m.Apps.Applications[0] = app
	call, docker := appHardwareCall, appsDocker
	defer func() { appHardwareCall, appsDocker = call, docker }()
	appsDocker = func(context.Context, []byte, ...string) ([]byte, error) { return nil, errors.New("no service ID") }
	called := false
	appHardwareCall = func(_ context.Context, _ *Store, _ string, req protocol.AppHardwarePeerRequest) error {
		called = true
		if len(req.Grants) != 1 || req.Grants[0].ApplicationID != app.ID || req.Grants[0].SwarmServiceID != "" {
			t.Fatalf("stopped mapping lost: %+v", req.Grants)
		}
		return nil
	}
	appHardwareCleanup(context.Background(), &Store{dir: t.TempDir()}, m, appsObservation{Hosts: map[string]protocol.AppsHostEngine{"master-1": {State: protocol.AppNodeReady, NodeID: "node"}}})
	if !called {
		t.Fatal("retained mapping suppressed cleanup")
	}
}

func TestAppHardwareCleanupReleasesOnlyUnmappedUnconsumed(t *testing.T) {
	ctx := context.Background()
	m, a := hardwareMembership()
	a.Desired = protocol.AppStopped
	a.Settings.Hardware = nil
	b := a
	b.ID = "00000000-0000-4000-8000-000000000002"
	b.Settings.Name = "Other"
	device := func(address string) protocol.VMDevice {
		return protocol.VMDevice{Address: address, VendorID: "1002", DeviceID: "1234"}
	}
	free := vmhost.AppHardwareClaim{ApplicationID: a.ID, Service: "web", Device: device("0000:01:00.0")}
	held := vmhost.AppHardwareClaim{ApplicationID: a.ID, Service: "web", Device: device("0000:02:00.0")}
	mapped := vmhost.AppHardwareClaim{ApplicationID: b.ID, Service: "web", Device: device("0000:03:00.0")}
	// B keeps its devices on the master but may currently run only on the member. Its
	// missing Swarm service cannot release the master's still-mapped reservation.
	b.Settings.Hardware = []protocol.AppHardware{{Service: "web", HostID: "master-1", Devices: []protocol.VMDevice{mapped.Device}}}
	m.Apps.Applications = []protocol.Application{a, b}
	m.HA.Policies[0].ApplicationHardware = []protocol.HAApplicationHardware{{ApplicationID: b.ID, Service: "web", Hosts: []protocol.HAApplicationHardwareHost{{HostID: "member-1", Mode: protocol.AppHardwareNone}}}}
	m.HA.Policies[0].Placement.AvoidHostIDs = []string{"master-1"}
	s := hardwareStore(t, m)
	current, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := vmhost.AppHardwareProjection{Version: vmhost.AppHardwareVersion{Revision: 1}, Claims: []vmhost.AppHardwareClaim{free, held, mapped}}
	raw, _ := json.Marshal(p)
	sum := sha256.Sum256(raw)
	p.Version.Digest = fmt.Sprintf("%x", sum)
	if err = appHardwareWrite(filepath.Join(dir, "apps-hardware.json"), p); err != nil {
		t.Fatal(err)
	}
	if err = appHardwareWrite(filepath.Join(dir, "apps-runtime-containers.json"), map[string]appruntime.Grant{"uncertain": {AppID: a.ID, Service: "web", Devices: []appruntime.Device{{PCIAddress: held.Device.Address}}}}); err != nil {
		t.Fatal(err)
	}
	if err = appHardwareWrite(filepath.Join(dir, "apps-runtime-releasing.json"), []string{}); err != nil {
		t.Fatal(err)
	}
	available, call, docker, read := appHardwareAvailable, appHardwareCall, appsDocker, appHardwareRead
	defer func() {
		appHardwareAvailable, appHardwareCall, appsDocker, appHardwareRead = available, call, docker, read
	}()
	appHardwareAvailable = func() bool { return true }
	// Simulate trusted journal reads in this unprivileged fixture; production retains
	// runtimeRead's root ownership checks. Claim locking and CAS writes remain real.
	appHardwareRead = func(path string, v any) error {
		data, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		return json.Unmarshal(data, v)
	}

	appsDocker = func(context.Context, []byte, ...string) ([]byte, error) {
		t.Fatal("Docker inspect while reconciling ungranted claims")
		return nil, nil
	}
	appHardwareCall = func(ctx context.Context, s *Store, _ string, req protocol.AppHardwarePeerRequest) error {
		_, e := appHardwareApply(ctx, s, req)
		if e != nil {
			t.Fatal(e)
		}
		return e
	}
	appHardwareCleanup(ctx, s, current, appsObservation{Hosts: map[string]protocol.AppsHostEngine{"master-1": {State: protocol.AppNodeReady, NodeID: "node"}}})
	got, err := vmhost.NewManaged(dir).AppHardwareClaims(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Claims, []vmhost.AppHardwareClaim{held, mapped}) {
		t.Fatalf("retained claims %+v", got.Claims)
	}
}

func TestAppHardwarePreflightOwnership(t *testing.T) {
	available, resolve, updater := appHardwareAvailable, appHardwareResolve, currentImageUpdater()
	appHardwareAvailable = func() bool { return true }
	appHardwareResolve = func(string, vmhost.AppHardwareClaim) ([]vmhost.AppCharDevice, error) { return nil, nil }
	SetImageUpdater(&hardwareCompatUpdater{})
	t.Cleanup(func() { appHardwareAvailable, appHardwareResolve = available, resolve; SetImageUpdater(updater) })
	for _, owner := range []string{"free", "same", "application", "stopped VM", "pending VM", "uncertain VM"} {
		t.Run(owner, func(t *testing.T) {
			m, app := hardwareMembership()
			s := hardwareStore(t, m)
			m, _ = Membership(s)
			dir := filepath.Join(s.dir, vmhost.JournalDir)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			d := protocol.VMDevice{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "5678"}
			if owner == "same" || owner == "application" {
				c := vmhost.AppHardwareClaim{ApplicationID: app.ID, Service: "web", Device: d}
				if owner == "application" {
					c.Service = "retained-service"
				}
				p := vmhost.AppHardwareProjection{Version: vmhost.AppHardwareVersion{Revision: 1}, Claims: []vmhost.AppHardwareClaim{c}}
				raw, _ := json.Marshal(p)
				sum := sha256.Sum256(raw)
				p.Version.Digest = fmt.Sprintf("%x", sum)
				if err := appHardwareWrite(filepath.Join(dir, "apps-hardware.json"), p); err != nil {
					t.Fatal(err)
				}
			}
			if strings.Contains(owner, "VM") {
				status := "succeeded"
				if owner == "pending VM" {
					status = "pending"
				}
				if owner == "uncertain VM" {
					status = "needs_attention"
				}
				vm := protocol.VMCreateSpec{ID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster-1", HostID: "master-1", Name: "Stopped", GuestOS: "linux",
					CPU: protocol.VMCPU{Count: 2, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 2048},
					Disks: []protocol.VMDisk{{StorageID: "storage-1", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 1}}, Boot: protocol.VMBoot{Firmware: "uefi"}, Devices: []protocol.VMDevice{d}}
				command := protocol.Command{OperationID: "vm-owner", Kind: "vm-create", VM: &vm}
				if err := vmhost.ValidateManagedCommand(command); err != nil {
					t.Fatal(err)
				}
				j := map[string]any{"command": command, "result": protocol.Result{OperationID: "vm-owner", Status: status}}
				if err := appHardwareWrite(filepath.Join(dir, "vm-owner.json"), j); err != nil {
					t.Fatal(err)
				}
			}
			before, err := vmhost.NewManaged(dir).AppHardwareClaims(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			req := appHardwareRequest(m)
			req.Check = true
			req.Grants = []protocol.AppHardwarePeerGrant{{ApplicationID: app.ID, Service: "web", Devices: []protocol.VMDevice{d}}}
			for range 2 {
				_, err = appHardwareApply(context.Background(), s, req)
				conflict := owner != "free" && owner != "same"
				if (err != nil) != conflict {
					t.Fatalf("ownership %s: %v", owner, err)
				}
				if strings.Contains(owner, "VM") && (err == nil || !strings.Contains(err.Error(), "reserved VM")) {
					t.Fatalf("unexpected VM refusal: %v", err)
				}
				after, e := vmhost.NewManaged(dir).AppHardwareClaims(context.Background())
				if e != nil || !reflect.DeepEqual(before, after) {
					t.Fatalf("preflight changed claims: %+v %v", after, e)
				}
				if _, e := os.Stat(appHardwareProjectionPath(s.dir)); !os.IsNotExist(e) {
					t.Fatalf("preflight published runtime grants: %v", e)
				}
			}
		})
	}
}

func TestAppHardwarePrefersDeviceHostThenFallsBack(t *testing.T) {
	m, app := hardwareMembership()
	m.HA = nil // the member is left to run the service without hardware
	docker, call := appsDocker, appHardwareCall
	defer func() { appsDocker, appHardwareCall = docker, call; delete(appsRendered, app.ID) }()
	for name, tc := range map[string]struct {
		masterState string
		masterFails bool
		refusedApp  string // a service the device host left out of its publication
		want        string
	}{
		"device host ready":          {protocol.AppNodeReady, false, "", "node-master"},
		"device host refuses grants": {protocol.AppNodeReady, true, "", "node-member"},
		"device host not answering":  {protocol.AppNodeUnknown, false, "", "node-member"},
		// Another application's unplugged device must not move this one off its devices.
		"other service refused": {protocol.AppNodeReady, false, "00000000-0000-4000-8000-000000000009", "node-master"},
		"this service refused":  {protocol.AppNodeReady, false, app.ID, "node-member"},
	} {
		t.Run(name, func(t *testing.T) {
			labelled := map[string]bool{}
			appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				switch {
				case args[0] == "service" && strings.Contains(strings.Join(args, " "), "ContainerSpec.Labels"):
					return json.Marshal(map[string]string{appruntime.LabelToken: appHardwareRender(m, app)["web"].Token})
				case args[0] == "service":
					return []byte(`"ccccccccccccccccccccccccc"`), nil
				case args[0] == "node" && args[1] == "inspect":
					b, _ := json.Marshal(map[string]string{appHardwareRender(m, app)["web"].Label: "old"})
					return b, nil
				case args[0] == "node" && args[2] == "--label-add":
					labelled[args[len(args)-1]] = true
				}
				return nil, nil
			}
			grants := map[string][]protocol.AppHardwarePeerGrant{}
			appHardwareCall = func(_ context.Context, _ *Store, host string, req protocol.AppHardwarePeerRequest) error {
				grants[host] = req.Grants
				if host == "master-1" && tc.masterFails {
					return errors.New("selected device missing")
				}
				if host == "master-1" && tc.refusedApp != "" {
					return appHardwareRefused{{ApplicationID: tc.refusedApp, Service: "web", Error: "the selected USB device or port is missing"}}
				}
				return nil
			}
			seen := appsObservation{Hosts: map[string]protocol.AppsHostEngine{"master-1": {State: tc.masterState, NodeID: "node-master"}, "member-1": {State: protocol.AppNodeReady, NodeID: "node-member"}}}
			if _, err := appHardwareDeploy(context.Background(), &Store{dir: t.TempDir()}, m, app, appspec.RenderInput{}, seen); err != nil {
				t.Fatal(err)
			}
			if len(labelled) != 1 || !labelled[tc.want] {
				t.Fatalf("labelled %v; want only %s", labelled, tc.want)
			}
			// The member's grant never carries the device host's devices.
			if g := grants["member-1"]; len(g) != 1 || len(g[0].Devices) != 0 || len(g[0].USBDevices) != 0 {
				t.Fatalf("member grant %+v", g)
			}
		})
	}
}

func TestAppHardwareAdmissionChecksProposedServicesTogether(t *testing.T) {
	updater, call := currentImageUpdater(), appHardwareCall
	SetImageUpdater(&hardwareCompatUpdater{})
	t.Cleanup(func() { SetImageUpdater(updater); appHardwareCall = call })
	for _, name := range []string{"two proposed overlap", "unchanged service overlap", "distinct devices", "unchanged", "remove service", "remove device"} {
		t.Run(name, func(t *testing.T) {
			m, app := hardwareMembership()
			app.Compose += "  worker:\n    image: example/worker:1\n"
			app.Settings.HostIDs = []string{"master-1"}
			usb := protocol.VMUSBDevice{ID: "11111111-1111-4111-8111-111111111111", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd"}}
			web := protocol.AppHardware{Service: "web", HostID: "master-1", USBDevices: []protocol.VMUSBDevice{usb}}
			worker := web
			worker.Service = "worker"
			worker.USBDevices = []protocol.VMUSBDevice{{ID: "22222222-2222-4222-8222-222222222222", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd", Serial: "radio-1"}}}
			app.Settings.Hardware = nil
			if name != "two proposed overlap" && name != "distinct devices" {
				app.Settings.Hardware = []protocol.AppHardware{web}
			}
			if name == "remove device" {
				app.Settings.Hardware[0].USBDevices = append(app.Settings.Hardware[0].USBDevices, protocol.VMUSBDevice{ID: "33333333-3333-4333-8333-333333333333", Name: "Other", Device: &protocol.USBDeviceSelector{VendorID: "4321", ProductID: "dcba"}})
			}
			m.Apps.Applications[0] = app
			// An unchanged mapping on another host must not require that host to answer.
			other := app
			other.ID, other.Settings.Name = "00000000-0000-4000-8000-000000000002", "Other"
			other.Settings.HostIDs = []string{"member-1"}
			other.Settings.Hardware = []protocol.AppHardware{{Service: "web", HostID: "member-1", Devices: []protocol.VMDevice{{Address: "0000:02:00.0", VendorID: "1234", DeviceID: "5678"}}}}
			m.Apps.Applications = append(m.Apps.Applications, other)
			s := hardwareStore(t, m)
			before := appsRecord(t, s)
			settings := app.Settings
			settings.Hardware = []protocol.AppHardware{web, worker}
			switch name {
			case "distinct devices":
				settings.Hardware[0].USBDevices = []protocol.VMUSBDevice{{ID: usb.ID, Name: usb.Name, Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd", Serial: "radio-2"}}}
			case "unchanged":
				settings.Name = "Renamed"
				settings.Hardware = app.Settings.Hardware
			case "remove service":
				settings.Hardware = nil
			case "remove device":
				settings.Hardware = []protocol.AppHardware{web}
				settings.Hardware[0].USBDevices = settings.Hardware[0].USBDevices[:1]
			}
			// The host claim checker can detect overlapping selectors from vendor, product
			// and serial alone, without resolving device nodes or checking physical USB eligibility.
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "sys/bus/usb/devices"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
				t.Fatal(err)
			}
			checks := 0
			appHardwareCall = func(ctx context.Context, _ *Store, host string, req protocol.AppHardwarePeerRequest) error {
				if host != "master-1" || !req.Check {
					t.Fatalf("unexpected preflight: %s %+v", host, req)
				}
				checks++
				var claims []vmhost.AppHardwareClaim
				for _, g := range req.Grants {
					claims = append(claims, appHardwareClaims(g.ApplicationID, g.Service, protocol.HAApplicationHardwareHost{Devices: g.Devices, USBDevices: g.USBDevices})...)
				}
				return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).CheckAppHardwareClaims(ctx, root, claims)
			}
			result := ExecuteApps(context.Background(), s, appsCommand("combined-hardware", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &settings}))
			conflict := strings.HasSuffix(name, "overlap")
			if conflict {
				if result.Status == "succeeded" || !strings.Contains(result.Error, "USB device is claimed") {
					t.Fatalf("conflicting selectors admitted: %+v", result)
				}
				if after := appsRecord(t, s); !reflect.DeepEqual(before, after) {
					t.Fatal("refused update changed durable applications")
				}
			} else if result.Status != "succeeded" {
				t.Fatal(result)
			}
			wantChecks := 1
			if name == "unchanged" || strings.HasPrefix(name, "remove") {
				wantChecks = 0
			}
			if checks != wantChecks {
				t.Fatalf("host checks %d, want %d", checks, wantChecks)
			}
		})
	}
}

type hardwareCompatUpdater struct {
	fakeUpdater
	prepares int
	refusal  error
}

func (u *hardwareCompatUpdater) PrepareApplicationHardware(context.Context) error {
	u.prepares++
	return u.refusal
}
func (u *hardwareCompatUpdater) CheckApplicationHardware(context.Context) error { return u.refusal }

func TestAppHardwareCompatibilityAdmission(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	m, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	available, updater := appHardwareAvailable, currentImageUpdater()
	appHardwareAvailable = func() bool { return true }
	t.Cleanup(func() { appHardwareAvailable = available; SetImageUpdater(updater) })
	for _, check := range []bool{true, false} {
		req := appHardwareRequest(m)
		req.Check = check
		if !check {
			req.Grants = []protocol.AppHardwarePeerGrant{{ApplicationID: "00000000-0000-4000-8000-000000000001", Service: "web"}}
		}
		SetImageUpdater(nil)
		if _, err := appHardwareApply(ctx, s, req); err == nil || !strings.Contains(err.Error(), "updater") {
			t.Fatalf("absent updater admitted: %v", err)
		}
		SetImageUpdater(&fakeUpdater{})
		if _, err := appHardwareApply(ctx, s, req); err == nil {
			t.Fatal("old updater admitted hardware")
		}
		u := &hardwareCompatUpdater{refusal: errors.New("upgrade fallback")}
		SetImageUpdater(u)
		if _, err := appHardwareApply(ctx, s, req); err == nil || !strings.Contains(err.Error(), "upgrade fallback") || u.prepares != 1 {
			t.Fatalf("preparation not enforced: %v %+v", err, u)
		}
	}
	req := appHardwareRequest(m)
	req.Check = true
	u := &hardwareCompatUpdater{}
	SetImageUpdater(u)
	if _, err := appHardwareApply(ctx, s, req); err != nil || u.prepares != 1 {
		t.Fatalf("check did not reserve floor: %v", err)
	}
	// Ordinary empty cleanup neither requires nor reserves a hardware floor.
	SetImageUpdater(nil)
	req.Check = false
	if _, err := appHardwareApply(ctx, s, req); err != nil {
		t.Fatal(err)
	}
}

func TestAppHardwarePolicyCompatibilityMasterAndDestination(t *testing.T) {
	ctx := context.Background()
	s := peerStore(t, "master-1", "cluster-1")
	proposed, _ := hardwareMembership()
	current := cloneHardwareMembership(t, proposed)
	current.Apps.Applications[0].Settings.Hardware = nil
	current.HA = nil
	updater, call := currentImageUpdater(), appHardwareCall
	t.Cleanup(func() { SetImageUpdater(updater); appHardwareCall = call })
	u := &hardwareCompatUpdater{refusal: errors.New("master fallback unsupported")}
	SetImageUpdater(u)
	called := false
	appHardwareCall = func(context.Context, *Store, string, protocol.AppHardwarePeerRequest) error {
		called = true
		return nil
	}
	if err := appHardwareCheck(ctx, s, current, proposed); err == nil || !strings.Contains(err.Error(), "master fallback") || called {
		t.Fatalf("unprepared master admitted: %v", err)
	}
	u.refusal = nil
	var checks []string
	appHardwareCall = func(_ context.Context, _ *Store, host string, req protocol.AppHardwarePeerRequest) error {
		if !req.Check {
			t.Fatal("not a preparation check")
		}
		checks = append(checks, fmt.Sprintf("%s:%d", host, len(req.Grants[0].Devices)))
		return errors.New("destination fallback unsupported")
	}
	// The device host is checked with the application's devices.
	if err := appHardwareCheck(ctx, s, current, proposed); err == nil || !reflect.DeepEqual(checks, []string{"master-1:1"}) || u.prepares != 2 {
		t.Fatalf("device host escaped: %v checks=%v prepares=%d", err, checks, u.prepares)
	}
	// Replacement devices the policy names are checked on their host; the unchanged
	// device host is not, and neither is a host left to run without hardware.
	current = cloneHardwareMembership(t, proposed)
	current.HA = nil
	proposed.HA.Policies[0].ApplicationHardware[0].Hosts = []protocol.HAApplicationHardwareHost{{HostID: "member-1", Mode: protocol.AppHardwareNone}}
	if err := appHardwareCheck(ctx, s, current, proposed); err != nil || len(checks) != 1 {
		t.Fatalf("hardware-free host checked: %v %v", err, checks)
	}
	proposed.HA.Policies[0].ApplicationHardware[0].Hosts[0] = protocol.HAApplicationHardwareHost{HostID: "member-1", Mode: protocol.AppHardwareDevices, Devices: []protocol.VMDevice{{Address: "0000:05:00.0", VendorID: "1234", DeviceID: "5678"}}}
	checks = nil
	if err := appHardwareCheck(ctx, s, current, proposed); err == nil || !reflect.DeepEqual(checks, []string{"member-1:1"}) || u.prepares != 3 {
		t.Fatalf("policy host escaped: %v checks=%v prepares=%d", err, checks, u.prepares)
	}
	// Leaving the service no host at all is refused.
	proposed.Apps.Applications[0].Settings.HostIDs = []string{"member-1"}
	proposed.HA.Policies[0].ApplicationHardware[0].Hosts[0].Mode = protocol.AppHardwareDisallow
	if err := appHardwareCheck(ctx, s, current, proposed); err == nil {
		t.Fatal("hardware with no host admitted")
	}
	if err := appHardwareCheck(ctx, s, current, current); err != nil {
		t.Fatal(err)
	}
	if u.prepares != 3 {
		t.Fatal("unchanged settings reserved hardware floor")
	}
}

func TestAppHardwareUnrelatedOfflineMappingDoesNotBlockEdits(t *testing.T) {
	current, _ := hardwareMembership()
	a := current.HA.Policies[0].ApplicationHardware[0]
	a.Hosts = []protocol.HAApplicationHardwareHost{{HostID: "member-1", Mode: protocol.AppHardwareNone}}
	b := a
	b.Service = "other"
	current.Apps.Applications[0].Compose += "  other:\n    image: example/other:1\n"
	current.HA.Policies = []protocol.HAPolicy{{ID: "a", ApplicationHardware: []protocol.HAApplicationHardware{a}}, {ID: "b", ApplicationHardware: []protocol.HAApplicationHardware{b}}}
	updater, call := currentImageUpdater(), appHardwareCall
	t.Cleanup(func() { SetImageUpdater(updater); appHardwareCall = call })
	u := &hardwareCompatUpdater{refusal: errors.New("no live readiness needed")}
	SetImageUpdater(u)
	appHardwareCall = func(context.Context, *Store, string, protocol.AppHardwarePeerRequest) error {
		t.Fatal("contacted unchanged offline destination")
		return nil
	}
	s := peerStore(t, "master-1", "cluster-1")
	for _, edit := range []string{"remove mapping", "remove policy", "rename", "add exclusion"} {
		t.Run(edit, func(t *testing.T) {
			// JSON round trip gives independent slices for the proposed edit.
			proposed := cloneHardwareMembership(t, current)
			switch edit {
			case "remove mapping":
				proposed.HA.Policies[0].ApplicationHardware = nil
			case "remove policy":
				proposed.HA.Policies = proposed.HA.Policies[1:]
			case "rename":
				proposed.HA.Policies[0].Name = "Renamed"
			case "add exclusion":
				proposed.HA.Policies[0].ApplicationHardware[0].Hosts = append(proposed.HA.Policies[0].ApplicationHardware[0].Hosts, protocol.HAApplicationHardwareHost{HostID: "master-1", Mode: protocol.AppHardwareDisallow})
			}
			if err := appHardwareCheck(context.Background(), s, current, proposed); err != nil {
				t.Fatal(err)
			}
		})
	}
	if u.prepares != 0 {
		t.Fatalf("unrelated edits prepared %d times", u.prepares)
	}
}

func cloneHardwareMembership(t *testing.T, m protocol.ClusterMembership) protocol.ClusterMembership {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out protocol.ClusterMembership
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAppHardwareChangedDestinationAndPlacementOnly(t *testing.T) {
	current, _ := hardwareMembership()
	current.HA.Policies[0].ApplicationHardware[0].Hosts = []protocol.HAApplicationHardwareHost{{HostID: "master-1", Mode: protocol.AppHardwareNone}, {HostID: "member-1", Mode: protocol.AppHardwareNone}}
	previousUpdater, previousCall := currentImageUpdater(), appHardwareCall
	t.Cleanup(func() { SetImageUpdater(previousUpdater); appHardwareCall = previousCall })
	u := &hardwareCompatUpdater{}
	SetImageUpdater(u)
	s := peerStore(t, "master-1", "cluster-1")
	var checked []string
	appHardwareCall = func(_ context.Context, _ *Store, host string, _ protocol.AppHardwarePeerRequest) error {
		checked = append(checked, host)
		return nil
	}
	// Only the newly allowed member is checked when its placement exclusion is removed.
	current.HA.Policies[0].Placement.AvoidHostIDs = []string{"member-1"}
	proposed := cloneHardwareMembership(t, current)
	proposed.HA.Policies[0].Placement.AvoidHostIDs = nil
	if err := appHardwareCheck(context.Background(), s, current, proposed); err != nil {
		t.Fatal(err)
	}
	if len(checked) != 1 || checked[0] != "member-1" || u.prepares != 1 {
		t.Fatalf("checked=%v prepares=%d", checked, u.prepares)
	}
}
