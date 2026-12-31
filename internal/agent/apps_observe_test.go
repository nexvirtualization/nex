// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// observeFake plays the master's Docker for appsObserve: one service of the application, its tasks
// as docker service ps lists them, and when each task entered its state.
type observeFake struct {
	replicas string
	tasks    []string
	stamps   map[string]time.Time
	service  string // the service inspect line
	noStamps bool
}

func (f *observeFake) docker(_ context.Context, _ []byte, args ...string) ([]byte, error) {
	switch {
	case args[0] == "service" && args[1] == "ls":
		return []byte(`{"ID":"svc","Name":"` + observeService + `","Replicas":"` + f.replicas + `"}`), nil
	case args[0] == "service" && args[1] == "ps":
		return []byte(strings.Join(f.tasks, "\n")), nil
	case args[0] == "inspect" && args[2] == "task":
		if f.noStamps {
			return nil, errors.New("inspection unavailable")
		}
		var out []string
		var missing error
		for _, id := range args[5:] {
			if at, ok := f.stamps[id]; ok {
				out = append(out, fmt.Sprintf(`{"ID":%q,"Status":{"Timestamp":%q}}`, id, at.Format(time.RFC3339Nano)))
			} else {
				// As docker does for a task Swarm trimmed: the others are printed, and the command fails.
				missing = errors.New("Error: No such object: " + id)
			}
		}
		return []byte(strings.Join(out, "\n")), missing
	case args[0] == "service" && args[1] == "inspect":
		return []byte(f.service), nil
	}
	return nil, errors.New("unexpected Docker call")
}

var (
	observeApp     = protocol.Application{ID: "22222222-2222-4222-8222-222222222222", Desired: protocol.AppRunning}
	observeStack   = observeApp.StackName()
	observeService = observeStack + "_" + observeStack + "_web"
)

func observeTask(id string, slot int, node, desired, current, err string) string {
	return fmt.Sprintf(`{"ID":%q,"Name":"%s.%d","Node":%q,"DesiredState":%q,"CurrentState":%q,"Error":%q}`, id, observeService, slot, node, desired, current, err)
}

func observeServiceLine(replicas int, order, update string, checked bool) string {
	health := "null"
	if checked {
		health = `{"Test":["CMD","true"]}`
	}
	status := "null"
	if update != "" {
		status = `{"State":"` + update + `"}`
	}
	return fmt.Sprintf(`{"Spec":{"Name":%q,"Mode":{"Replicated":{"Replicas":%d}},"UpdateConfig":{"Order":%q},"TaskTemplate":{"ContainerSpec":{"Healthcheck":%s}}},"UpdateStatus":%s,"Endpoint":{"Ports":[]}}`, observeService, replicas, order, health, status)
}

func observeWith(t *testing.T, f *observeFake, app protocol.Application, available map[string]bool) appsSeenApp {
	t.Helper()
	old := appsDocker
	appsDocker = f.docker
	defer func() { appsDocker = old }()
	seen := appsObservation{Apps: map[string]appsSeenApp{}, Hostnames: map[string]string{"node-a": "host-a", "node-b": "host-b"}, Hosts: map[string]protocol.AppsHostEngine{}, Available: available}
	appsObserve(context.Background(), protocol.ClusterApps{Applications: []protocol.Application{app}}, &seen)
	return seen.Apps[app.ID]
}

func forgetObservedHistory(t *testing.T) {
	clear(appsEvents)
	clear(appsNoted)
	clear(appsSlots)
	t.Cleanup(func() {
		clear(appsEvents)
		clear(appsNoted)
		clear(appsSlots)
	})
}

// Each copy carries its health, start time and restarts, and what happened to the copies becomes
// events once, with the time Swarm recorded. Restarts outlive Swarm's short task history and start
// again from zero at a deploy. Without the task times nothing is guessed.
func TestAppsObserveReportsCopyHealthRestartsAndEvents(t *testing.T) {
	forgetObservedHistory(t)
	base := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	stamps := map[string]time.Time{}
	for i, id := range []string{"t0", "t1", "t2", "t3", "u1", "u2", "w1", "w2", "t4", "t5"} {
		stamps[id] = base.Add(time.Duration(i) * time.Minute)
	}
	f := &observeFake{replicas: "2/3", stamps: stamps, service: observeServiceLine(3, "start-first", "", true), tasks: []string{
		observeTask("t3", 1, "node-a", "Running", "Running 2 minutes ago", ""),
		observeTask("t2", 1, "node-a", "Shutdown", "Failed 3 minutes ago", "task: non-zero exit (137)"),
		observeTask("t1", 1, "node-a", "Shutdown", "Failed 4 minutes ago", "task: non-zero exit (1)"),
		observeTask("t0", 1, "node-a", "Shutdown", "Shutdown 1 hour ago", ""),
		observeTask("tz", 1, "node-a", "Shutdown", "Shutdown 2 hours ago", ""), // trimmed before its inspection
		observeTask("u2", 2, "node-b", "Running", "Starting 5 seconds ago", ""),
		observeTask("u1", 2, "node-b", "Shutdown", "Failed 1 minute ago", "dockerexec: unhealthy container"),
		observeTask("w2", 3, "node-b", "Running", "Running 1 minute ago", ""),
		observeTask("w1", 3, "node-b", "Shutdown", "Failed 2 minutes ago", "dockerexec: unhealthy container"),
	}}

	f.noStamps = true
	v := observeWith(t, f, observeApp, nil)
	if len(v.Copies) != 3 || !v.Copies[0].StartedAt.IsZero() || len(appsEvents[observeApp.ID]) != 0 || len(appsNoted) != 0 {
		t.Fatalf("guessed times or events without them: %+v, events %+v", v.Copies, appsEvents[observeApp.ID])
	}

	f.noStamps = false
	for range 2 {
		v = observeWith(t, f, observeApp, nil)
	}
	got := map[string]protocol.AppCopy{}
	for _, c := range v.Copies {
		got[c.Task] = protocol.AppCopy{HostID: c.HostID, Health: c.Health, StartedAt: c.StartedAt, Restarts: c.Restarts}
	}
	want := map[string]protocol.AppCopy{
		"t3": {HostID: "host-a", Health: protocol.AppHealthHealthy, StartedAt: stamps["t3"], Restarts: 2},
		"u2": {HostID: "host-b", Health: protocol.AppHealthStarting, StartedAt: stamps["u2"], Restarts: 1},
		"w2": {HostID: "host-b", Health: protocol.AppHealthHealthy, StartedAt: stamps["w2"], Restarts: 1},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("copies = %+v\nwant %+v", got, want)
	}
	kinds := func() []string {
		var out []string
		for _, e := range appsEvents[observeApp.ID] {
			out = append(out, e.Task+" "+e.Kind)
		}
		return out
	}
	wantKinds := []string{"t1 exited", "t2 out-of-memory", "t3 started", "u1 unhealthy", "w1 unhealthy", "w2 healthy"}
	if !slices.Equal(kinds(), wantKinds) {
		t.Fatalf("events = %q, want %q (each once)", kinds(), wantKinds)
	}
	if e := appsEvents[observeApp.ID][1]; e.Service != "web" || e.HostID != "host-a" || !e.At.Equal(stamps["t2"]) || e.Detail != "task: non-zero exit (137)" {
		t.Fatalf("event = %+v", e)
	}

	// Swarm forgets the oldest tasks and the running copy fails again.
	stamps["t3"] = base.Add(7*time.Minute + 30*time.Second)
	f.tasks = append([]string{
		observeTask("t4", 1, "node-a", "Running", "Running 1 second ago", ""),
		observeTask("t3", 1, "node-a", "Shutdown", "Failed 10 seconds ago", "task: non-zero exit (1)"),
		observeTask("t2", 1, "node-a", "Shutdown", "Failed 3 minutes ago", "task: non-zero exit (137)"),
	}, f.tasks[4:]...)
	v = observeWith(t, f, observeApp, nil)
	if i := slices.IndexFunc(v.Copies, func(c protocol.AppCopy) bool { return c.Task == "t4" }); i < 0 || v.Copies[i].Restarts != 3 {
		t.Fatalf("restarts did not carry over Swarm's history: %+v", v.Copies)
	}
	if k := kinds(); !slices.Equal(k[len(k)-2:], []string{"t3 exited", "t4 started"}) || appsNoted["t1 exited"] {
		t.Fatalf("events = %q, noted %v", k, appsNoted)
	}

	// A deploy replaces the copy: its count starts again.
	f.tasks = append([]string{
		observeTask("t5", 1, "node-a", "Running", "Running 1 second ago", ""),
		observeTask("t4", 1, "node-a", "Shutdown", "Shutdown 1 second ago", ""),
	}, f.tasks[1:]...)
	v = observeWith(t, f, observeApp, nil)
	if i := slices.IndexFunc(v.Copies, func(c protocol.AppCopy) bool { return c.Task == "t5" }); i < 0 || v.Copies[i].Restarts != 0 {
		t.Fatalf("a deploy kept the restart count: %+v", v.Copies)
	}

	// An old observation never presents its health as current, and a removed application's events go.
	if stale := appsFreshCopyNetworks(v.Copies, time.Now().Add(-time.Hour)); slices.ContainsFunc(stale, func(c protocol.AppCopy) bool { return c.Health != "" }) {
		t.Fatalf("stale copies kept their health: %+v", stale)
	}
	old := appsDocker
	appsDocker = f.docker
	appsObserve(context.Background(), protocol.ClusterApps{}, &appsObservation{Apps: map[string]appsSeenApp{}})
	appsDocker = old
	if len(appsEvents) != 0 {
		t.Fatalf("removed application kept its events: %+v", appsEvents)
	}
}

// Rebalance is wanted only for a service of several copies that start before the old ones stop,
// all running, piled unevenly on the hosts it may use, and not already being replaced.
func TestAppsObserveFlagsUnevenStartFirstCopies(t *testing.T) {
	forgetObservedHistory(t)
	both := map[string]bool{"host-a": true, "host-b": true}
	pinned := observeApp
	pinned.Settings.HostIDs = []string{"host-a"}
	piled := []string{
		observeTask("a1", 1, "node-a", "Running", "Running 1 hour ago", ""),
		observeTask("a2", 2, "node-a", "Running", "Running 1 hour ago", ""),
		observeTask("a3", 3, "node-a", "Running", "Running 1 hour ago", ""),
	}
	spread := []string{piled[0], piled[1], observeTask("b3", 3, "node-b", "Running", "Running 1 hour ago", "")}
	for _, tc := range []struct {
		name      string
		f         observeFake
		app       protocol.Application
		available map[string]bool
		want      bool
	}{
		{"uneven", observeFake{replicas: "3/3", tasks: piled, service: observeServiceLine(3, "start-first", "", false)}, observeApp, both, true},
		{"stop-first", observeFake{replicas: "3/3", tasks: piled, service: observeServiceLine(3, "stop-first", "", false)}, observeApp, both, false},
		{"already updating", observeFake{replicas: "3/3", tasks: piled, service: observeServiceLine(3, "start-first", "updating", false)}, observeApp, both, false},
		{"still placing copies", observeFake{replicas: "3/4", tasks: piled, service: observeServiceLine(4, "start-first", "", false)}, observeApp, both, false},
		{"one host available", observeFake{replicas: "3/3", tasks: piled, service: observeServiceLine(3, "start-first", "", false)}, observeApp, map[string]bool{"host-a": true, "host-b": false}, false},
		{"pinned to one host", observeFake{replicas: "3/3", tasks: piled, service: observeServiceLine(3, "start-first", "", false)}, pinned, both, false},
		{"even", observeFake{replicas: "3/3", tasks: spread, service: observeServiceLine(3, "start-first", "", false)}, observeApp, both, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := observeWith(t, &tc.f, tc.app, tc.available).Rebalance; got != tc.want {
				t.Fatalf("rebalance = %v, want %v", got, tc.want)
			}
		})
	}
}

// A host that can run copies again has uneven applications that may use it spread once, through
// app-rebalance's own forced rolling update; a new master, an even application or one that may
// not use the host is left alone.
func TestAppsRebalanceWhenAHostReturns(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	if r := ExecuteApps(ctx, master, appsCommand("app-1", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	if available := appsPrevious().Available; !available["master-1"] || !available["member-1"] {
		t.Fatalf("available hosts = %v", available)
	}
	apps := appsRecord(t, master)
	app := apps.Applications[0] // pinned to master-1
	service := app.StackName() + "_" + app.StackName() + "_web"
	var updates []string
	docker := appsDocker
	appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "service" && args[1] == "inspect" && args[3] == appsServiceInspectFormat && args[4] == service:
			return []byte(`{"Spec":{"Name":"` + service + `","Mode":{"Replicated":{"Replicas":2}},"UpdateConfig":{"Order":"start-first"}}}`), nil
		case args[0] == "service" && args[1] == "update":
			updates = append(updates, strings.Join(args, " "))
			return nil, nil
		}
		return docker(ctx, stdin, args...)
	}
	t.Cleanup(func() { appsDocker = docker })
	fault := ""
	rebalance := func(before, now []string, uneven bool) []string {
		updates = nil
		previous := appsObservation{ClusterID: "cluster-1", Available: map[string]bool{}}
		for _, h := range before {
			previous.Available[h] = true
		}
		if before == nil {
			previous.Available = nil
		}
		seen := appsObservation{ClusterID: "cluster-1", Available: map[string]bool{}, Apps: map[string]appsSeenApp{app.ID: {Rebalance: uneven, Error: fault}}}
		for _, h := range now {
			seen.Available[h] = true
		}
		appsRebalanceReturned(ctx, master, apps, previous, &seen)
		if len(updates) > 0 && seen.Apps[app.ID].Rebalance {
			t.Fatal("still reported uneven after rebalancing")
		}
		return updates
	}
	if got := rebalance([]string{"member-1"}, []string{"master-1", "member-1"}, true); !slices.Equal(got, []string{"service update --force --detach " + service}) {
		t.Fatalf("updates = %q", got)
	}
	// A rollback this pass first sees is not forced away.
	fault = "Swarm rolled back the last update of web"
	if got := rebalance([]string{"member-1"}, []string{"master-1", "member-1"}, true); len(got) != 0 {
		t.Fatalf("rebalanced a rolled-back application: %q", got)
	}
	fault = ""
	for name, got := range map[string][]string{
		"no earlier observation": rebalance(nil, []string{"master-1", "member-1"}, true),
		"nothing returned":       rebalance([]string{"master-1", "member-1"}, []string{"master-1", "member-1"}, true),
		"even":                   rebalance([]string{"member-1"}, []string{"master-1", "member-1"}, false),
		"may not use the host":   rebalance([]string{"master-1"}, []string{"master-1", "member-1"}, true),
	} {
		if len(got) != 0 {
			t.Fatalf("%s: updates = %q", name, got)
		}
	}
}

// The web interface the package declares answers at each host that publishes its port and at the
// application's own address on its service's networks, only while a copy of that service runs.
func TestAppsWebAddresses(t *testing.T) {
	web := &protocol.AppWebInterface{Service: "web", Port: 8080, Scheme: "https", Path: "/admin"}
	app := protocol.Application{Settings: protocol.AppSettings{Networks: []protocol.AppNetwork{{NetworkID: "lan", Service: "db"}, {NetworkID: "lan", Service: "web"}}}}
	status := protocol.AppStatus{
		Copies: []protocol.AppCopy{{Task: "t", Service: "web", HostID: "host-a"}},
		PublishedPorts: []protocol.AppPublishedPort{
			{Service: "web", HostID: "host-a", Address: "192.0.2.10", Published: 18080, Target: 8080, Protocol: "tcp", Mode: "ingress"},
			{Service: "web", HostID: "host-b", Address: "2001:db8::2", Published: 18080, Target: 8080, Protocol: "tcp", Mode: "ingress"},
			{Service: "web", HostID: "host-a", Address: "192.0.2.10", Published: 19090, Target: 9090, Protocol: "tcp", Mode: "ingress"},
			{Service: "db", HostID: "host-a", Address: "192.0.2.10", Published: 18081, Target: 8080, Protocol: "tcp", Mode: "ingress"},
		},
		Networks: []protocol.AppNetworkState{{NetworkID: "lan", Address: "192.0.2.50/24"}, {NetworkID: "lan", Address: "192.0.2.51/24"}},
	}
	want := []protocol.AppWebAddress{
		{HostID: "host-a", URL: "https://192.0.2.10:18080/admin"},
		{HostID: "host-b", URL: "https://[2001:db8::2]:18080/admin"},
		{URL: "https://192.0.2.51:8080/admin"},
	}
	if got := appsWebAddresses(web, app, status); !slices.Equal(got, want) {
		t.Fatalf("addresses = %+v\nwant %+v", got, want)
	}
	if got := appsWebAddresses(&protocol.AppWebInterface{Service: "web", Port: 8080, Scheme: "http"}, protocol.Application{}, status); len(got) != 2 || got[0].URL != "http://192.0.2.10:18080/" {
		t.Fatalf("default path: %+v", got)
	}
	status.Copies = nil
	if got := appsWebAddresses(web, app, status); got != nil {
		t.Fatalf("addresses without a running copy: %+v", got)
	}
	if got := appsWebAddresses(nil, app, status); got != nil {
		t.Fatalf("addresses without a web interface: %+v", got)
	}
}

// An update Swarm rolled back or paused leaves the old copies running; the application says so
// rather than reading as running the new version.
func TestAppsObserveReportsARolledBackUpdate(t *testing.T) {
	forgetObservedHistory(t)
	tasks := []string{observeTask("t1", 1, "node-a", "Running", "Running 1 minute ago", ""), observeTask("u1", 2, "node-b", "Running", "Running 1 minute ago", "")}
	for state, want := range map[string]string{"rollback_completed": "rolled back", "paused": "is paused", "completed": ""} {
		f := &observeFake{replicas: "2/2", tasks: tasks, stamps: map[string]time.Time{}, service: observeServiceLine(2, "start-first", state, true)}
		v := observeWith(t, f, observeApp, nil)
		if want == "" && v.Error != "" || !strings.Contains(v.Error, want) {
			t.Errorf("%s: error %q", state, v.Error)
		}
		deployed := observeApp
		deployed.Revision, deployed.DeployedRevision = 1, 1
		if got, running := appsState(deployed, v, true), want == ""; (got == protocol.AppStateRunning) != running || !running && got != protocol.AppStateDegraded {
			t.Errorf("%s: state %s", state, got)
		}
	}
}

// A running application's hosts are saved on its record, kept when it stops, follow a move and are
// cleared by a reinstall.
func TestAppsLastHostIDsPersistAcrossStopAndClearOnReinstall(t *testing.T) {
	ctx := context.Background()
	master, f := appsLab(t)
	if r := ExecuteApps(ctx, master, appsCommand("app-install", protocol.AppInstallKind, protocol.AppsCommand{
		Source:   protocol.AppSource{Kind: protocol.AppSourceCustom},
		Compose:  appsCompose,
		Settings: appsSettings("Notes"),
	})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	rec := appsRecord(t, master)
	app := rec.Applications[0]
	if !slices.Equal(app.LastHostIDs, []string{"master-1"}) {
		t.Fatalf("LastHostIDs after running = %v, want [master-1]", app.LastHostIDs)
	}
	appsPass(ctx, master, f)
	if got := appsRecord(t, master).Generation; got != rec.Generation {
		t.Fatalf("a pass with unchanged hosts wrote the record: generation %d to %d", rec.Generation, got)
	}

	if r := ExecuteApps(ctx, master, appsCommand("app-stop", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 2 {
		appsPass(ctx, master, f)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	status := appsForController(appsReportFor(master, membership)).Applications[0]
	if status.State != protocol.AppStateStopped || len(status.Hosts) != 0 || !slices.Equal(status.Application.LastHostIDs, []string{"master-1"}) {
		t.Fatalf("stopped status = %+v", status)
	}
	if raw, _ := protocol.BackupAppRecord(status.Application); strings.Contains(string(raw), "last_host_ids") {
		t.Fatalf("backup record kept last_host_ids: %s", raw)
	}

	// A stopped application that finishes moving is listed under its new host.
	moving := appsRecord(t, master).Applications[0]
	moving.Move = &protocol.AppMove{From: "master-1", To: "member-1", Phase: protocol.AppMoveStart, Since: time.Now().UTC()}
	if err := changeClusterApps(ctx, master, membership.ClusterID, func(a *protocol.ClusterApps) error {
		a.Applications[0].Move = moving.Move
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := appsMoveStep(ctx, master, membership.ClusterID, moving, "", "", false, []string{"member-1"}); err != nil {
		t.Fatal(err)
	}
	if got := appsRecord(t, master).Applications[0].LastHostIDs; !slices.Equal(got, []string{"member-1"}) {
		t.Fatalf("LastHostIDs after the move = %v, want [member-1]", got)
	}

	if r := ExecuteApps(ctx, master, appsCommand("app-rm", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 2 {
		appsPass(ctx, master, f)
	}
	if r := ExecuteApps(ctx, master, appsCommand("app-reinstall", protocol.AppReinstallKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if got := appsRecord(t, master).Applications[0].LastHostIDs; len(got) != 0 {
		t.Fatalf("reinstalled app kept LastHostIDs = %v", got)
	}
}
