// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestAppsObserveCopyNetworks(t *testing.T) {
	old := appsDocker
	t.Cleanup(func() { appsDocker = old })
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111"}
	stack := app.StackName()
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[1] == "ls" {
			return []byte(`{"ID":"svc","Name":"` + stack + `_web","Replicas":"2/2"}`), nil
		}
		return []byte(`{"ID":"task-local","Name":"` + stack + `_web.1","Node":"local","DesiredState":"Running","CurrentState":"Running"}` + "\n" + `{"ID":"task-remote","Name":"` + stack + `_web.2","Node":"remote","DesiredState":"Running","CurrentState":"Running"}`), nil
	}
	network := protocol.AppContainerNetwork{ContainerID: strings.Repeat("a", 64), Addresses: []protocol.AppContainerAddress{{Network: "ingress", Address: "192.0.2.5"}}}
	for _, tc := range []struct {
		name               string
		engine             protocol.AppsHostEngine
		wantNil, wantError bool
	}{
		{"remote", protocol.AppsHostEngine{State: protocol.AppNodeReady, ContainerNetworks: map[string]protocol.AppContainerNetwork{"task-remote": network}}, false, false},
		{"older", protocol.AppsHostEngine{State: protocol.AppNodeReady}, true, false},
		{"wrong task", protocol.AppsHostEngine{State: protocol.AppNodeReady, ContainerNetworks: map[string]protocol.AppContainerNetwork{"another-task": network}}, false, true},
		{"not found", protocol.AppsHostEngine{State: protocol.AppNodeReady, ContainerNetworks: map[string]protocol.AppContainerNetwork{}}, false, true},
		{"member failed", protocol.AppsHostEngine{State: protocol.AppNodeUnknown, ContainerNetworks: map[string]protocol.AppContainerNetwork{"task-remote": network}}, false, true},
		{"host error", protocol.AppsHostEngine{State: protocol.AppNodeReady, Error: "unreachable", ContainerNetworks: map[string]protocol.AppContainerNetwork{"task-remote": network}}, false, true},
		{"inspection error", protocol.AppsHostEngine{State: protocol.AppNodeReady, ContainerNetworksError: "inspection failed", ContainerNetworks: map[string]protocol.AppContainerNetwork{"task-remote": network}}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := appsObservation{Apps: map[string]appsSeenApp{}, Hostnames: map[string]string{"local": "host-a", "remote": "host-b"}, Hosts: map[string]protocol.AppsHostEngine{
				"host-a": {State: protocol.AppNodeReady, ContainerNetworks: map[string]protocol.AppContainerNetwork{"task-local": network, "task-remote": network}}, "host-b": tc.engine,
			}}
			appsObserve(context.Background(), protocol.ClusterApps{Applications: []protocol.Application{app}}, &seen)
			copies := seen.Apps[app.ID].Copies
			if len(copies) != 2 || copies[0].Network == nil || copies[0].Network.Error != "" {
				t.Fatal(copies)
			}
			got := copies[1].Network
			if (got == nil) != tc.wantNil {
				t.Fatalf("%+v", got)
			}
			if got != nil && ((got.Error != "") != tc.wantError || tc.wantError && len(got.Addresses) != 0) {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestAppsHostNetworkPeerRoundTrip(t *testing.T) {
	original := protocol.AppsHostEngine{State: protocol.AppNodeReady, ContainerNetworks: map[string]protocol.AppContainerNetwork{"task": {Addresses: []protocol.AppContainerAddress{}}}}
	data, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var got protocol.AppsHostEngine
	if err = json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	network := appsCopyNetwork(got, "task")
	if network == nil || network.Addresses == nil || network.Error != "" {
		t.Fatalf("%s", data)
	}
}

func TestAppsStaleCopyNetworks(t *testing.T) {
	network := &protocol.AppContainerNetwork{Addresses: []protocol.AppContainerAddress{{Network: "lan", Address: "192.0.2.5"}}}
	copies := []protocol.AppCopy{{Task: "task", Network: network}, {Task: "older"}}
	for _, at := range []time.Time{{}, time.Now().Add(-4 * appsTick)} {
		got := appsFreshCopyNetworks(copies, at)
		if got[0].Network.Error == "" || len(got[0].Network.Addresses) != 0 || got[1].Network != nil {
			t.Fatal(got)
		}
		if copies[0].Network != network || len(network.Addresses) != 1 {
			t.Fatal("changed cached observation")
		}
	}
	if got := appsFreshCopyNetworks(copies, time.Now()); got[0].Network != network {
		t.Fatal(got)
	}
}

func TestAppsCarriedManagerNetworkObservationIsInvalidated(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	for _, hostID := range []string{"manager-2", "worker-1"} {
		member := peerStore(t, hostID, "other-"+hostID)
		joinPeerMember(t, master, member)
		serveMemberPeer(t, master, member)
	}
	for _, hostID := range []string{"master-1", "member-1", "manager-2", "worker-1"} {
		f.nodes[hostID] = &fakeNode{manager: hostID != "worker-1", docker: true, label: hostID}
	}
	networks := map[string]map[string]protocol.AppContainerNetwork{}
	hosts := hostEnsurerFunc(func(ctx context.Context, s *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
		engine, err := f.EnsureHost(ctx, s, hostID, req)
		if err == nil {
			engine.ContainerNetworks = networks[hostID]
		}
		return engine, err
	})
	for _, hostID := range []string{"master-1", "manager-2"} {
		result := ExecuteApps(ctx, master, appsCommand("install-"+hostID, protocol.AppInstallKind, protocol.AppsCommand{
			Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: "services:\n  web:\n    image: example/web:1\n",
			Settings: &protocol.AppSettings{Name: "App " + hostID, Copies: 1, HostIDs: []string{hostID}},
		}))
		if result.Status != "succeeded" {
			t.Fatal(result)
		}
	}
	for _, app := range appsRecord(t, master).Applications {
		networks[app.Settings.HostIDs[0]] = map[string]protocol.AppContainerNetwork{
			"task" + app.StackName()[4:]: {ContainerID: strings.Repeat("a", 64), Addresses: []protocol.AppContainerAddress{{Network: "lan", Address: "192.0.2.5"}}},
		}
	}
	for range 3 {
		appsPass(ctx, master, hosts)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range appsReportFor(master, membership).Applications {
		if len(status.Copies) != 1 || status.Copies[0].Network == nil || len(status.Copies[0].Network.Addresses) != 1 {
			t.Fatalf("initial addresses were not observed: %+v", status)
		}
	}
	if result := ExecuteApps(ctx, master, appsCommand("disable-manager", protocol.AppsHostKind, protocol.AppsCommand{
		HostID: "manager-2", ExpectedGeneration: appsRecord(t, master).Generation,
	})); result.Status != "succeeded" {
		t.Fatal(result)
	}
	// Swarm still sees all four nodes, but Core cannot reach the enabled worker to promote it.
	// The disabled manager therefore keeps running and its old engine status is carried forward.
	f.silent["worker-1"] = true
	membership, err = Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	for pass := range 5 {
		appsPass(ctx, master, hosts)
		seen := appsPrevious()
		if engine := seen.Hosts["manager-2"]; engine.State != protocol.AppNodeReady || !engine.Manager || engine.Error != "" {
			t.Fatalf("pass %d lost retained manager status: %+v", pass, engine)
		}
		if node := f.nodes["manager-2"]; !node.manager || !node.docker || node.drained {
			t.Fatalf("pass %d unexpectedly stopped or drained the manager: %+v", pass, node)
		}
		report := appsReportFor(master, membership)
		if !report.Orchestration {
			t.Fatalf("pass %d did not finish observation: %+v", pass, report)
		}
		for _, status := range report.Applications {
			if status.State != protocol.AppStateRunning || status.Running != 1 || status.Wanted != 1 || len(status.Copies) != 1 {
				t.Fatalf("pass %d lost Swarm's running copy: %+v", pass, status)
			}
			copy := status.Copies[0]
			if copy.Network == nil {
				t.Fatalf("pass %d lost network support: %+v", pass, copy)
			}
			if copy.HostID == "manager-2" {
				if copy.Network.Error == "" || len(copy.Network.Addresses) != 0 || copy.Network.ContainerID != "" {
					t.Fatalf("pass %d renewed cached addresses: %+v", pass, copy.Network)
				}
			} else if copy.Network.Error != "" || len(copy.Network.Addresses) != 1 {
				t.Fatalf("pass %d invalidated fresh addresses: %+v", pass, copy.Network)
			}
		}
		for _, status := range appsForController(report).Applications {
			if status.Copies[0].Network == nil {
				t.Fatalf("pass %d omitted networks: %+v", pass, status)
			}
		}
	}
	if f.saw("node promote id-worker-1") || f.saw("node demote id-manager-2") {
		t.Fatalf("the unavailable replacement should prevent a manager handoff: %q", f.calls)
	}
}

// A task Swarm rejected is shut down with the reason, while its replacement waits with none: an
// application short of copies says why, and an error of a task since replaced by a running one,
// or of a slot the service no longer has, is not reported.
func TestAppsObserveReportsWhyServiceIsShort(t *testing.T) {
	old := appsDocker
	t.Cleanup(func() { appsDocker = old })
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Desired: protocol.AppRunning}
	stack := app.StackName()
	task := func(slot, desired, current, err string) string {
		return `{"ID":"t","Name":"` + stack + `_web.` + slot + `","Node":"local","DesiredState":"` + desired + `","CurrentState":"` + current + `","Error":"` + err + `"}`
	}
	const busy = "failed to update ipvlan store: key modified"
	for _, tc := range []struct {
		name, replicas string
		tasks          []string
		wantError      string
		wantState      string
	}{
		{"stuck", "0/1", []string{task("1", "Running", "Pending 1 second ago", ""), task("1", "Shutdown", "Rejected 5 seconds ago", busy)}, busy, protocol.AppStateFailed},
		{"recovered", "1/1", []string{task("1", "Running", "Running 1 minute ago", ""), task("1", "Shutdown", "Rejected 2 minutes ago", busy)}, "", protocol.AppStateRunning},
		{"one slot short", "1/2", []string{task("1", "Running", "Running 1 minute ago", ""), task("1", "Shutdown", "Failed 2 minutes ago", "old"), task("2", "Running", "Preparing 1 second ago", ""), task("2", "Shutdown", "Rejected 3 seconds ago", busy)}, busy, protocol.AppStateDegraded},
		{"scaled down", "1/1", []string{task("1", "Running", "Running 1 minute ago", ""), task("2", "Shutdown", "Failed 1 hour ago", "old")}, "", protocol.AppStateRunning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				switch {
				case args[1] == "ls":
					return []byte(`{"ID":"svc","Name":"` + stack + `_web","Replicas":"` + tc.replicas + `"}`), nil
				case args[1] == "ps":
					var out []string
					for _, line := range tc.tasks {
						if !slices.Contains(args, "desired-state=running") || strings.Contains(line, `"DesiredState":"Running"`) {
							out = append(out, line)
						}
					}
					return []byte(strings.Join(out, "\n")), nil
				}
				return []byte(`{"Spec":{"Name":"` + stack + `_web"},"Endpoint":{"Ports":[]}}`), nil
			}
			seen := appsObservation{Apps: map[string]appsSeenApp{}, Hostnames: map[string]string{"local": "host-a"}, Hosts: map[string]protocol.AppsHostEngine{}}
			appsObserve(context.Background(), protocol.ClusterApps{Applications: []protocol.Application{app}}, &seen)
			v := seen.Apps[app.ID]
			if v.Error != tc.wantError || appsState(app, v, true) != tc.wantState {
				t.Fatalf("error %q, state %s", v.Error, appsState(app, v, true))
			}
		})
	}
}

func TestAppsWithdrawPublishedPortsRetriesOnlyOwnedServices(t *testing.T) {
	master, _ := appsLab(t)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	off, on := false, true
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000001", Settings: protocol.AppSettings{PublishPorts: &off}}
	publishedApp := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: protocol.AppSettings{PublishPorts: &on}}
	stack := app.StackName()
	apps := protocol.ClusterApps{Applications: []protocol.Application{app, publishedApp}}
	fence := appsMoveFence{context.Background(), master, membership}
	var updates int
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch args[1] {
		case "ls":
			return fmt.Appendf(nil, "{\"ID\":\"owned\",\"Name\":%q}\n{\"ID\":\"unlabelled\",\"Name\":%q}\n{\"ID\":\"published\",\"Name\":%q}\n{\"ID\":\"foreign\",\"Name\":\"foreign_web\"}", stack+"_web", stack+"_other", publishedApp.StackName()+"_web"), nil
		case "inspect":
			if !slices.Equal(args[4:], []string{"owned", "unlabelled"}) {
				t.Fatalf("inspect args: %q", args)
			}
			ports := `[{"TargetPort":80,"Protocol":"tcp","PublishMode":"ingress"},{"TargetPort":53,"Protocol":"udp","PublishMode":"host"}]`
			if updates >= 2 {
				ports = "null"
			}
			return fmt.Appendf(nil, "{\"ID\":\"owned\",\"Stack\":%q,\"Ports\":%s}\n{\"ID\":\"unlabelled\",\"Stack\":\"\",\"Ports\":%s}", stack, ports, ports), nil
		case "update":
			want := []string{"service", "update", "--detach=true", "--no-resolve-image", "--publish-rm", "target=80,protocol=tcp,mode=ingress", "--publish-rm", "target=53,protocol=udp,mode=host", "owned"}
			if updates == 2 {
				want = []string{"service", "update", "--detach=true", "--no-resolve-image", "owned"}
			}
			if !slices.Equal(args, want) {
				t.Fatalf("update args: %q", args)
			}
			updates++
			if updates == 1 {
				return nil, errors.New("swarm unavailable")
			}
			return nil, nil
		default:
			t.Fatalf("unexpected Docker command: %q", args)
			return nil, nil
		}
	}
	if err := appsWithdrawPublishedPorts(fence, apps); err == nil {
		t.Fatal("expected removal to report the Swarm failure")
	}
	for range 2 {
		if err := appsWithdrawPublishedPorts(fence, apps); err != nil {
			t.Fatal(err)
		}
	}
	if updates != 3 {
		t.Fatalf("attempted %d service updates, want a failure, retry and rollback cleanup", updates)
	}
}

func TestAppsWithdrawPublishedPortsKeepsTheRollbackSpecMidRollout(t *testing.T) {
	master, _ := appsLab(t)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	off := false
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000001", Settings: protocol.AppSettings{PublishPorts: &off}}
	apps := protocol.ClusterApps{Applications: []protocol.Application{app}}
	fence := appsMoveFence{context.Background(), master, membership}
	state, ports, updates := "updating", "null", 0
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch args[1] {
		case "ls":
			return fmt.Appendf(nil, "{\"ID\":\"owned\",\"Name\":%q}", app.StackName()+"_web"), nil
		case "inspect":
			return fmt.Appendf(nil, "{\"ID\":\"owned\",\"UpdateState\":%q,\"Stack\":%q,\"Ports\":%s,\"PreviousPorts\":true}", state, app.StackName(), ports), nil
		case "update":
			updates++
			return nil, nil
		}
		t.Fatalf("unexpected Docker command: %q", args)
		return nil, nil
	}
	for _, ports = range []string{"null", `[{"TargetPort":80,"Protocol":"tcp","PublishMode":"ingress"}]`} {
		for _, state = range []string{"updating", "paused", "rollback_started", "rollback_paused"} {
			if err := appsWithdrawPublishedPorts(fence, apps); err != nil || updates != 0 {
				t.Fatalf("%s with ports %s: rollback spec replaced mid-rollout: %v, %d updates", state, ports, err, updates)
			}
		}
	}
	ports = "null"
	state = "completed"
	if err := appsWithdrawPublishedPorts(fence, apps); err != nil || updates != 1 {
		t.Fatalf("rollback spec not advanced after the rollout: %v, %d updates", err, updates)
	}
}

func TestAppsPassWithdrawsPortsWhenPublishPortsIsFalse(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	oldPolicy := appsNetworkPolicyStatus
	defer func() { appsNetworkPolicyStatus = oldPolicy }()
	appsNetworkPolicyStatus = func(_ context.Context, _ *Store, m protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
		return protocol.ClusterUpdateHostStatus{HostID: m.HostID}, nil
	}
	off := false
	settings := appsSettings("Notes")
	settings.PublishPorts = &off
	if result := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{
		Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings,
	})); result.Status != "succeeded" {
		t.Fatal(result)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	app := appsRecord(t, master).Applications[0]
	stack := app.StackName()
	docker := appsDocker
	withdrawn := false
	appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		if len(args) > 4 && args[0] == "service" && args[1] == "inspect" && args[3] == appsPortPolicyInspectFormat && !withdrawn {
			return fmt.Appendf(nil, "{\"ID\":%q,\"Stack\":%q,\"Ports\":[{\"TargetPort\":80,\"Protocol\":\"tcp\",\"PublishMode\":\"ingress\"}]}", args[4], stack), nil
		}
		if len(args) > 2 && args[0] == "service" && args[1] == "update" && slices.Contains(args, "--no-resolve-image") {
			withdrawn = withdrawn || slices.Contains(args, "--publish-rm")
			return nil, nil
		}
		return docker(ctx, stdin, args...)
	}
	appsPass(ctx, master, f)
	if !withdrawn {
		t.Fatal("reconciliation left an unpublished application's host port published")
	}
	if current := appsRecord(t, master).Applications[0]; current.Revision != app.Revision || current.DeployedRevision != app.DeployedRevision {
		t.Fatal("withdrawing a host port unexpectedly changed the application revision")
	}
}

func TestAppsObserveUnattributedPublishedPortsStayUnknown(t *testing.T) {
	_, _ = appsLab(t)
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000001"}
	service := app.StackName() + "_web"
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch args[1] {
		case "ls":
			return fmt.Appendf(nil, "{\"ID\":\"owned\",\"Name\":%q,\"Replicas\":\"0/1\"}", service), nil
		case "inspect":
			return fmt.Appendf(nil, "{\"Spec\":{\"Name\":%q},\"Endpoint\":{\"Ports\":[{\"PublishedPort\":8080,\"TargetPort\":80,\"Protocol\":\"tcp\",\"PublishMode\":\"host\"}]}}", service), nil
		case "ps":
			return nil, nil
		default:
			return nil, errors.New("unexpected Docker command")
		}
	}
	seen := appsObservation{Apps: map[string]appsSeenApp{}}
	appsObserve(context.Background(), protocol.ClusterApps{Applications: []protocol.Application{app}}, &seen)
	if got := seen.Apps[app.ID]; got.PublishedPortsKnown || got.PublishedPortsError == "" {
		t.Fatalf("reported absence instead of an incomplete host-port observation: %+v", got)
	}
}

// A removed application whose stack Swarm still runs keeps the ports Swarm publishes for it, which
// conflict checks count until the stack is gone.
func TestAppsObserveKeepsTheObservedPortsOfARemovalStillRunning(t *testing.T) {
	_, _ = appsLab(t)
	removed := protocol.Application{ID: "00000000-0000-4000-8000-000000000002"}
	service := removed.StackName() + "_web"
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch args[1] {
		case "ls":
			return fmt.Appendf(nil, "{\"ID\":\"left\",\"Name\":%q,\"Replicas\":\"1/1\"}", service), nil
		case "inspect":
			return fmt.Appendf(nil, "{\"Spec\":{\"Name\":%q},\"Endpoint\":{\"Ports\":[{\"PublishedPort\":8080,\"TargetPort\":80,\"Protocol\":\"tcp\",\"PublishMode\":\"ingress\"}]}}", service), nil
		case "ps":
			return nil, nil
		default:
			return nil, errors.New("unexpected Docker command")
		}
	}
	seen := appsObservation{Apps: map[string]appsSeenApp{}}
	appsObserve(context.Background(), protocol.ClusterApps{Removals: []protocol.AppRemoval{{Application: removed}}}, &seen)
	if got := seen.Reserved[removed.ID]; len(got) != 1 || got[0].Published != 8080 {
		t.Fatalf("the ports of a removal still running were not observed: %+v", seen.Reserved)
	}
}

// A pass whose Swarm inspection fails keeps the ports the previous pass confirmed, for installed
// applications and removals alike; a pass that confirms none releases them.
func TestAFailedInspectionKeepsTheConfirmedPorts(t *testing.T) {
	apps := protocol.ClusterApps{
		Applications: []protocol.Application{{ID: "00000000-0000-4000-8000-000000000003"}},
		Removals:     []protocol.AppRemoval{{Application: protocol.Application{ID: "00000000-0000-4000-8000-000000000004"}}},
	}
	port := []protocol.AppPublishedPort{{Published: 8080, Target: 80, Protocol: "tcp", Mode: "ingress"}}
	previous := appsObservation{ClusterID: "c", Reserved: map[string][]protocol.AppPublishedPort{
		apps.Applications[0].ID: port, apps.Removals[0].Application.ID: port, "00000000-0000-4000-8000-0000000000ff": port,
	}}
	previous.StacksRemoved = map[string]bool{apps.Removals[0].Application.ID: true}
	failed := appsObservation{ClusterID: "c"}
	failed.carryReserved(previous, apps)
	if !failed.StacksRemoved[apps.Removals[0].Application.ID] {
		t.Fatal("a pass that stopped short forgot a removal's stack was confirmed gone")
	}
	if len(failed.Reserved) != 2 || len(failed.Reserved[apps.Applications[0].ID]) != 1 || len(failed.Reserved[apps.Removals[0].Application.ID]) != 1 {
		t.Fatalf("a failed inspection lost the confirmed ports, or kept a gone application's: %+v", failed.Reserved)
	}
	confirmed := appsObservation{ClusterID: "c"}
	confirmed.reserve(apps.Applications[0].ID, nil)
	confirmed.carryReserved(previous, apps)
	if got := confirmed.Reserved[apps.Applications[0].ID]; len(got) != 0 {
		t.Fatalf("a confirmed release was overridden by the previous pass: %+v", got)
	}
	other := appsObservation{ClusterID: "d"}
	if other.carryReserved(previous, apps); len(other.Reserved) != 0 {
		t.Fatalf("another cluster's reservations were carried: %+v", other.Reserved)
	}
}

// An installed application's ports are reserved only from an inspection that confirms them; an
// incomplete one leaves the previous pass's reservation to be carried.
func TestAppsObserveReservesOnlyConfirmedPorts(t *testing.T) {
	_, _ = appsLab(t)
	app := protocol.Application{ID: "00000000-0000-4000-8000-000000000005"}
	service := app.StackName() + "_web"
	mode := "ingress"
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch args[1] {
		case "ls":
			return fmt.Appendf(nil, "{\"ID\":\"owned\",\"Name\":%q,\"Replicas\":\"1/1\"}", service), nil
		case "inspect":
			return fmt.Appendf(nil, "{\"Spec\":{\"Name\":%q},\"Endpoint\":{\"Ports\":[{\"PublishedPort\":8080,\"TargetPort\":80,\"Protocol\":\"tcp\",\"PublishMode\":%q}]}}", service, mode), nil
		case "ps":
			return nil, nil
		default:
			return nil, errors.New("unexpected Docker command")
		}
	}
	observe := func() appsObservation {
		seen := appsObservation{Apps: map[string]appsSeenApp{}, Hosts: map[string]protocol.AppsHostEngine{"host-1": {State: protocol.AppNodeReady}}}
		appsObserve(context.Background(), protocol.ClusterApps{Applications: []protocol.Application{app}}, &seen)
		return seen
	}
	if seen := observe(); len(seen.Reserved[app.ID]) != 1 || seen.Reserved[app.ID][0].Published != 8080 {
		t.Fatalf("a confirmed published port was not reserved: %+v", seen.Reserved)
	}
	// A host-mode port no copy accounts for is held on every host, though the display reports the
	// observation incomplete.
	mode = "host"
	if seen := observe(); len(seen.Reserved[app.ID]) != 1 || seen.Reserved[app.ID][0].Mode != "ingress" || seen.Apps[app.ID].PublishedPortsKnown {
		t.Fatalf("an unattributed host-mode port was not held on every host: %+v %+v", seen.Reserved[app.ID], seen.Apps[app.ID])
	}
}

// Conflict checks hold a host-mode port on each host where a task of its service runs or starts,
// one Swarm is still stopping included, and on every host when a task's host cannot be named or
// the tasks are unknown.
func TestAppsReservedPortsHoldHostModePortsWhereverATaskRuns(t *testing.T) {
	stack := protocol.Application{ID: "00000000-0000-4000-8000-000000000007"}.StackName()
	var endpoint appsServiceInspect
	if err := json.Unmarshal(fmt.Appendf(nil, `{"Spec":{"Name":%q},"Endpoint":{"Ports":[{"PublishedPort":8080,"TargetPort":80,"Protocol":"tcp","PublishMode":"host"}]}}`, stack+"_web"), &endpoint); err != nil {
		t.Fatal(err)
	}
	hostnames := map[string]string{"node-1": "host-1", "node-2": "host-2"}
	tasks := []appsTask{
		{Name: stack + "_web.1", Node: "node-1", DesiredState: "Running", CurrentState: "Running 2 minutes ago"},
		{Name: stack + "_web.2", Node: "node-2", DesiredState: "Shutdown", CurrentState: "Running 5 minutes ago"},
		{Name: stack + "_web.3", Node: "node-1", DesiredState: "Shutdown", CurrentState: "Shutdown 1 hour ago"},
	}
	got := appsReservedPorts(stack, []appsServiceInspect{endpoint}, tasks, hostnames)
	if len(got) != 2 || got[0].HostID != "host-1" || got[1].HostID != "host-2" || got[0].Mode != "host" {
		t.Fatalf("a host-mode port was not held on each host a task runs on: %+v", got)
	}
	// A task Swarm has placed on a host and wants running holds the port there before it starts.
	preparing := []appsTask{tasks[0], {Name: stack + "_web.2", Node: "node-2", DesiredState: "Running", CurrentState: "Preparing 3 seconds ago"}}
	if got := appsReservedPorts(stack, []appsServiceInspect{endpoint}, preparing, hostnames); len(got) != 2 || got[1].HostID != "host-2" {
		t.Fatalf("a task placed but not yet started did not hold its host: %+v", got)
	}
	unnamed := append(slices.Clone(tasks), appsTask{Name: stack + "_web.4", Node: "node-9", DesiredState: "Running", CurrentState: "Starting 1 second ago"})
	if got := appsReservedPorts(stack, []appsServiceInspect{endpoint}, unnamed, hostnames); len(got) != 1 || got[0].Mode != "ingress" {
		t.Fatalf("a task on a host Core cannot name did not hold the port on every host: %+v", got)
	}
	if got := appsReservedPorts(stack, []appsServiceInspect{endpoint}, nil, hostnames); len(got) != 1 || got[0].Mode != "ingress" {
		t.Fatalf("a host-mode port with its tasks unknown was not held on every host: %+v", got)
	}
}

// A host that is no longer master forgets what it saw of Swarm, so should it become master again it
// reads Swarm afresh rather than carry what it saw before.
func TestAHostThatIsNoLongerMasterForgetsWhatItSaw(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	previous := appsPrevious()
	t.Cleanup(func() {
		appsSeenMu.Lock()
		appsSeen = previous
		appsSeenMu.Unlock()
	})
	appsSeenMu.Lock()
	appsSeen = appsObservation{ClusterID: "cluster-1", Reserved: map[string][]protocol.AppPublishedPort{"00000000-0000-4000-8000-000000000008": {{Published: 8080, Protocol: "tcp", Mode: "ingress"}}}}
	appsSeenMu.Unlock()
	appsPass(context.Background(), member, newFakeCluster(t))
	if seen := appsPrevious(); len(seen.Reserved) != 0 || seen.ClusterID != "" {
		t.Fatalf("a member kept what it saw as master: %+v", seen)
	}
}

// A stack whose listing may lag the ports it holds keeps them: a removal until Core confirms it
// gone, whatever the pass sees (its services gone, or only some), and an installed application
// whose pass went wrong, its stack perhaps coming down part by part. A healthy application's
// confirmed ports replace its old ones.
func TestALaggingStackKeepsWhatItHeld(t *testing.T) {
	// Swarm part way through an update or rollback lags the same way: old tasks still hold ports.
	for _, updating := range []bool{false, true} {
		laggingStackKeepsWhatItHeld(t, updating)
	}
}

func laggingStackKeepsWhatItHeld(t *testing.T, updating bool) {
	t.Helper()
	removal := protocol.Application{ID: "00000000-0000-4000-8000-00000000000d"}
	failing := protocol.Application{ID: "00000000-0000-4000-8000-00000000000e"}
	healthy := protocol.Application{ID: "00000000-0000-4000-8000-00000000000f"}
	apps := protocol.ClusterApps{Applications: []protocol.Application{failing, healthy}, Removals: []protocol.AppRemoval{{Application: removal}}}
	web := protocol.AppPublishedPort{Service: "web", Published: 8080, Protocol: "tcp", Mode: "ingress"}
	api := protocol.AppPublishedPort{Service: "api", Published: 9090, Protocol: "tcp", Mode: "ingress"}
	held := []protocol.AppPublishedPort{web, api}
	previous := appsObservation{ClusterID: "c", Reserved: map[string][]protocol.AppPublishedPort{removal.ID: held, failing.ID: held, healthy.ID: held}}
	seen := appsObservation{ClusterID: "c", Apps: map[string]appsSeenApp{failing.ID: {Error: "waiting for its copies to stop"}}}
	if updating {
		seen.Apps[failing.ID] = appsSeenApp{Updating: true}
	}
	seen.reserve(removal.ID, nil)
	seen.reserve(failing.ID, []protocol.AppPublishedPort{api})
	seen.reserve(healthy.ID, []protocol.AppPublishedPort{api})
	seen.carryReserved(previous, apps)
	for _, id := range []string{removal.ID, failing.ID} {
		if got := seen.Reserved[id]; len(got) != 2 || !slices.Contains(got, web) || !slices.Contains(got, api) {
			t.Fatalf("%s released a port it may still hold: %+v", id, got)
		}
	}
	if got := seen.Reserved[healthy.ID]; len(got) != 1 || got[0] != api {
		t.Fatalf("a healthy application kept a port Swarm confirmed it no longer publishes: %+v", got)
	}
	// An application whose pass went wrong elsewhere trusts the confirmed ports of a service Swarm
	// still lists: one moved from 7070 to 9090 does not keep 7070.
	moved := protocol.Application{ID: "00000000-0000-4000-8000-000000000010"}
	old := protocol.AppPublishedPort{Service: "api", Published: 7070, Protocol: "tcp", Mode: "ingress"}
	after := appsObservation{ClusterID: "c", Apps: map[string]appsSeenApp{moved.ID: {Error: "another service keeps failing", Services: []string{"api"}}}}
	after.reserve(moved.ID, []protocol.AppPublishedPort{api})
	after.carryReserved(appsObservation{ClusterID: "c", Reserved: map[string][]protocol.AppPublishedPort{moved.ID: {old}}}, protocol.ClusterApps{Applications: []protocol.Application{moved}})
	if !updating {
		if got := after.Reserved[moved.ID]; len(got) != 1 || got[0] != api {
			t.Fatalf("a listed service kept a port Swarm confirmed it moved from: %+v", got)
		}
	}
}
