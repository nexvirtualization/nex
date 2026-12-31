// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// appsSecretCompose is appsCompose with a signing key the application needs as 64 hex digits.
const appsSecretCompose = `x-nex:
  name: Notes
  summary: Notes
  category: productivity
  options:
    CONFIG: Settings storage
    PORT: Web port
    KEY:
      label: Signing key
      type: password
      generate: {format: hex, length: 64}
services:
  web:
    image: example/notes:1.2.3
    ports: ["${PORT:-8080}:8080"]
    volumes: ["${CONFIG}:/config"]
    environment:
      KEY: ${KEY}
`

func TestAppsSecretFormatCheckedForNewAndChangedAnswersOnly(t *testing.T) {
	ctx := context.Background()
	master, _ := appsLab(t)
	withKey := func(key string) *protocol.AppSettings {
		s := appsSettings("Notes")
		s.Answers = map[string]string{"KEY": key}
		return s
	}
	install := func(op, compose, key string) protocol.Result {
		return ExecuteApps(ctx, master, appsCommand(op, protocol.AppInstallKind, protocol.AppsCommand{
			Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: compose, Settings: withKey(key)}))
	}
	if r := install("install-bad", appsSecretCompose, "abc123abc123abc123abc123"); r.Status != "failed" || !strings.Contains(r.Error, "Signing key must be exactly 64 hexadecimal digits") {
		t.Fatalf("install with a key in the wrong form = %+v", r)
	}
	// The same file with no format, installed with a 24-character key.
	plain := strings.Replace(appsSecretCompose, "      generate: {format: hex, length: 64}\n", "", 1)
	if r := install("install-plain", plain, "abc123abc123abc123abc123"); r.Status != "succeeded" {
		t.Fatal(r)
	}
	// A package update that starts asking for hex, as a newer catalogue version would.
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Compose = appsSecretCompose
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app := appsRecord(t, master).Applications[0]
	edit := func(op, key string) protocol.Result {
		current := appsRecord(t, master).Applications[0]
		return ExecuteApps(ctx, master, appsCommand(op, protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: current.Revision,
			Settings: withKey(key)}))
	}
	// Its recorded key is kept, so the stricter file does not block the edit.
	if r := edit("edit-same-key", "abc123abc123abc123abc123"); r.Status != "succeeded" {
		t.Fatalf("an unchanged recorded key blocked the edit: %+v", r)
	}
	if r := edit("edit-bad-key", "changed-but-not-hex"); r.Status != "failed" || !strings.Contains(r.Error, "Signing key must be") {
		t.Fatalf("a changed key in the wrong form = %+v", r)
	}
	if r := edit("edit-good-key", strings.Repeat("ab", 32)); r.Status != "succeeded" {
		t.Fatalf("a changed key in the right form = %+v", r)
	}
}

// Swarm leaks a task's addresses on the networks that outlive its stack (nex-apps) when the
// stack's own network is deleted while the task is still stopping. The stack's networks must go
// only once no task of it is left, except one on a node Swarm reports down.
func TestAppsStackRemoveDeletesNetworksOnlyOnceTasksAreGone(t *testing.T) {
	old := appsDocker
	t.Cleanup(func() { appsDocker = old })
	var calls []string
	tasks := `{"ID":"t1","Node":"id-up","CurrentState":"Running 2 seconds ago"}`
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		call := strings.Join(args, " ")
		calls = append(calls, call)
		switch {
		case strings.HasPrefix(call, "stack services"):
			return []byte("svc-1\nsvc-2\n"), nil
		case strings.HasPrefix(call, "stack ps") && tasks == "":
			return nil, errors.New("nothing found in stack: nex-app")
		case strings.HasPrefix(call, "stack ps"):
			return []byte(tasks), nil
		case strings.HasPrefix(call, "node ls"):
			return []byte(`{"ID":"id-up","Status":"Ready"}` + "\n" + `{"ID":"id-down","Status":"Down"}`), nil
		}
		return nil, nil
	}
	if err := appsStackRemove(context.Background(), "nex-app"); err == nil || !slices.Contains(calls, "service rm svc-1 svc-2") || slices.Contains(calls, "stack rm nex-app") {
		t.Fatalf("a stopping task let the stack's networks go: %v %v", err, calls)
	}
	calls, tasks = nil, `{"ID":"t1","Node":"id-down","CurrentState":"Running 1 minute ago"}`
	if err := appsStackRemove(context.Background(), "nex-app"); err != nil || !slices.Contains(calls, "stack rm nex-app") {
		t.Fatalf("a task on a down node held the removal: %v %v", err, calls)
	}
	calls, tasks = nil, `{"ID":"t1","Node":"id-removed","CurrentState":"Running 1 hour ago"}`
	if err := appsStackRemove(context.Background(), "nex-app"); err != nil || !slices.Contains(calls, "stack rm nex-app") {
		t.Fatalf("a task on a node no longer in the swarm held the removal: %v %v", err, calls)
	}
	calls, tasks = nil, `{"ID":"t1","Node":"","CurrentState":"Pending 1 second ago"}`
	if err := appsStackRemove(context.Background(), "nex-app"); err == nil || slices.Contains(calls, "stack rm nex-app") {
		t.Fatalf("an unassigned task let the stack's networks go: %v %v", err, calls)
	}
	calls, tasks = nil, ""
	if err := appsStackRemove(context.Background(), "nex-app"); err != nil || calls[len(calls)-1] != "stack rm nex-app" {
		t.Fatalf("removal with no task left: %v %v", err, calls)
	}
}

func TestAppsScopedServiceUsage(t *testing.T) {
	service := appsTestStack + "_web"
	got := appsContainers([]dockerContainer{{ID: appsTestWeb1, Labels: appsTestLabels(appsTestStack, service, appsTestStack+"_"+service+".2.task")}})
	if len(got) != 1 || got[0].service != "web" || got[0].slot != 2 {
		t.Fatalf("scoped task lost package service or slot: %+v", got)
	}
}

func TestAppsServiceNameTransitionAuthorityLostDuringListing(t *testing.T) {
	s, f := appsLab(t)
	m, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", DeployedRevision: 1}
	scaled := false
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "stack" && args[1] == "services" {
			clusterPeerMu.Lock()
			state, err := loadClusterPeer(s)
			if err == nil {
				state.Membership.Generation++
				err = saveClusterPeer(s, state)
			}
			clusterPeerMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			return []byte(app.StackName() + "_web\n"), nil
		}
		scaled = true
		return nil, nil
	}
	err = appsPrepareServiceNames(appsMoveFence{context.Background(), s, m}, f, nil, nil, app, appsObservation{})
	if err == nil || scaled {
		t.Fatalf("lost authority scaled services: scaled=%v, error=%v", scaled, err)
	}
}

func TestAppsServiceNameTransitionWaitsForHosts(t *testing.T) {
	s, f := appsLab(t)
	m, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	// A renamed application stops its services before the new name can answer.
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", DeployedRevision: 1, PreviousDNSName: "old-notes"}
	stack := app.StackName()
	service := stack + "_" + stack + "_web"
	listed := service + "\n"
	scaleErr := false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fence := appsMoveFence{ctx, s, m}
	hosts := []string{"master-1", "member-1"}
	requests := map[string]protocol.AppsHostRequest{}
	for _, host := range hosts {
		f.nodes[host] = &fakeNode{}
		requests[host] = protocol.AppsHostRequest{Enabled: true}
	}
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "stack" && args[1] == "services" {
			return []byte(listed), nil
		}
		if args[0] != "service" || args[1] != "scale" || args[2] != "--detach" || args[3] != service+"=0" {
			t.Fatalf("unexpected transition command: %v", args)
		}
		if scaleErr {
			return nil, errors.New("scale failed")
		}
		return nil, nil
	}
	prepare := func() error { return appsPrepareServiceNames(fence, f, hosts, requests, app, appsObservation{}) }
	f.running["member-1"] = []string{stack}
	if err := prepare(); err == nil || !strings.Contains(err.Error(), "still runs") {
		t.Fatalf("replacement allowed while old writer runs: %v", err)
	}
	scaleErr = true
	if err := prepare(); err == nil || !strings.Contains(err.Error(), "scale failed") {
		t.Fatalf("ignored scale failure: %v", err)
	}
	scaleErr = false
	f.running["member-1"] = nil
	f.silent["member-1"] = true
	if err := prepare(); err == nil {
		t.Fatal("silent host treated as stopped")
	}
	// A restart with no in-memory progress repeats the same checks. Even an empty
	// service list after interrupted removal cannot release a still-running writer.
	listed = ""
	f.silent["member-1"] = false
	f.running["member-1"] = []string{stack}
	if err := prepare(); err == nil {
		t.Fatal("empty service list treated as stopped containers")
	}
	f.running["member-1"] = nil
	delete(requests, "member-1")
	if err := prepare(); err == nil {
		t.Fatal("disabled host treated as stopped")
	}
	requests["member-1"] = protocol.AppsHostRequest{Enabled: true}
	if err := prepare(); err != nil {
		t.Fatalf("confirmed transition did not resume: %v", err)
	}
	app.PreviousDNSName = ""
	listed = service + "\n"
	f.silent["member-1"] = true
	if err := prepare(); err != nil {
		t.Fatalf("settled service unnecessarily stopped: %v", err)
	}
	cancel()
	if err := prepare(); err == nil {
		t.Fatal("cancelled authority allowed deployment")
	}
}

func TestAppsDeployAcceptanceKeepsPreviousName(t *testing.T) {
	s, _ := appsLab(t)
	ctx := context.Background()
	if r := ExecuteApps(ctx, s, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: "services:\n  web:\n    image: example/web:1\n", Settings: &protocol.AppSettings{Name: "Before", Copies: 1}})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app := appsRecord(t, s).Applications[0]
	settings := app.Settings
	settings.Name = "After"
	if r := ExecuteApps(ctx, s, appsCommand("rename", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app = appsRecord(t, s).Applications[0]
	for range 2 {
		if err := appsRecordDeploy(ctx, s, "cluster-1", app, nil); err != nil {
			t.Fatal(err)
		}
		if got := appsRecord(t, s).Applications[0]; got.PreviousDNSName != "before" || got.DeployedRevision != app.Revision {
			t.Fatalf("acceptance released alias: %+v", got)
		}
	}
}

func TestAppsStoppedRenameAndRemovalRequireHostProof(t *testing.T) {
	s, f := appsLab(t)
	ctx := context.Background()
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: protocol.AppSettings{Name: "After"}, PreviousDNSName: "before", Revision: 2, DeployedRevision: 2, Desired: protocol.AppStopped}
	if err := changeClusterApps(ctx, s, "cluster-1", func(a *protocol.ClusterApps) error { a.Applications = []protocol.Application{app}; return nil }); err != nil {
		t.Fatal(err)
	}
	m, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	fence := appsMoveFence{ctx, s, m}
	hosts := []string{"master-1", "member-1"}
	requests := map[string]protocol.AppsHostRequest{}
	for _, host := range hosts {
		f.nodes[host] = &fakeNode{}
		requests[host] = protocol.AppsHostRequest{Enabled: true}
	}
	servicesRemain := false
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "stack" && args[1] == "services" {
			if servicesRemain {
				return []byte("service"), nil
			}
			return nil, nil
		}
		// A removed service's task is listed until it has stopped.
		if args[0] == "stack" && args[1] == "ps" && servicesRemain {
			return []byte(`{"ID":"task-1","Node":"","CurrentState":"Pending 1 second ago"}`), nil
		}
		return f.docker(ctx, nil, args...)
	}
	for _, removal := range []bool{false, true} {
		check := func() error {
			if removal {
				return appsFinishRemoval(ctx, s, f, hosts, requests, protocol.AppRemoval{Application: app}, &appsObservation{Hosts: map[string]protocol.AppsHostEngine{}})
			}
			return appsDeployWithNames(fence, f, hosts, requests, app, appspec.RenderInput{}, appsObservation{})
		}
		servicesRemain = true
		if err := check(); err == nil {
			t.Fatal("accepted removal is not service removal proof")
		}
		servicesRemain = false
		f.running["member-1"] = []string{app.StackName()}
		if err := check(); err == nil {
			t.Fatal("running old container released name")
		}
		f.running["member-1"] = nil
		f.silent["member-1"] = true
		if err := check(); err == nil {
			t.Fatal("silent host released name")
		}
		f.silent["member-1"] = false
		delete(requests, "member-1")
		if err := check(); err == nil {
			t.Fatal("disabled host released name")
		}
		requests["member-1"] = protocol.AppsHostRequest{Enabled: true}
		if err := check(); err != nil {
			t.Fatal(err)
		}
	}
}

// Simulation: Swarm has pruned the old primary service, but its container still
// runs on a worker. Listing only the replacement's tasks cannot prove the old alias gone.
func TestAppsRenamePrunedPrimaryKeepsName(t *testing.T) {
	ctx := context.Background()
	s, f := appsLab(t)
	if r := ExecuteApps(ctx, s, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: "services:\n  web:\n    image: example/web:1\n", Settings: &protocol.AppSettings{Name: "Before", Copies: 1}})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, s, f)
	}
	app := appsRecord(t, s).Applications[0]
	settings := app.Settings
	settings.Name = "After"
	if r := ExecuteApps(ctx, s, appsCommand("rename", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, Settings: &settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if err := changeClusterApps(ctx, s, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Compose = "services:\n  replacement:\n    image: example/web:2\n"
		a.Applications[0].Revision++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	f.running["member-1"] = []string{app.StackName()}
	for range 2 {
		appsPass(ctx, s, f)
		if got := appsRecord(t, s).Applications[0]; got.PreviousDNSName != "before" {
			t.Fatal("pruned service's running container released its old alias")
		}
	}
}

// Simulation: exercise native command acceptance and fresh host observations; no Docker runs.
func TestAppsPendingRenameDrainRetry(t *testing.T) {
	for _, listing := range []string{"old-primary", "replacement", "absent"} {
		t.Run(listing, func(t *testing.T) {
			s, f := appsLab(t)
			ctx := context.Background()
			m, err := Membership(s)
			if err != nil {
				t.Fatal(err)
			}
			app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Compose: "services:\n  replacement:\n    image: example/web:2\n", Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Settings: protocol.AppSettings{Name: "After", Copies: 1}, PreviousDNSName: "before", Revision: 2, DeployedRevision: 2, Desired: protocol.AppRunning}
			if err := changeClusterApps(ctx, s, m.ClusterID, func(a *protocol.ClusterApps) error { a.Applications = []protocol.Application{app}; return nil }); err != nil {
				t.Fatal(err)
			}
			fence := appsMoveFence{ctx, s, m}
			hosts := []string{"master-1", "member-1"}
			requests := map[string]protocol.AppsHostRequest{}
			for _, host := range hosts {
				f.nodes[host] = &fakeNode{}
				requests[host] = protocol.AppsHostRequest{Enabled: true}
			}
			service := app.StackName() + "_" + app.StackName() + "_" + listing
			listed := service
			if listing == "absent" {
				listed = ""
			}
			scaled, deploys := 0, 0
			failScale, loseDeployReply, changeRevision := false, false, false
			appsDocker = func(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
				args = withoutRegistryConfig(args)
				switch args[0] + " " + args[1] {
				case "stack services":
					return []byte(listed), nil
				case "service scale":
					scaled++
					if len(args) != 4 || args[3] != service+"=0" {
						t.Fatalf("wrong drain: %v", args)
					}
					if failScale {
						return nil, errors.New("interrupted drain")
					}
					return nil, nil
				case "stack deploy":
					deploys++
					if strings.Contains(string(stdin), "before") {
						t.Fatal("replacement resurrects old alias")
					}
					if changeRevision {
						if err := changeClusterApps(ctx, s, m.ClusterID, func(a *protocol.ClusterApps) error { a.Applications[0].Revision++; return nil }); err != nil {
							t.Fatal(err)
						}
					}
					if loseDeployReply {
						return nil, errors.New("accepted deployment reply lost")
					}
				}
				return f.docker(ctx, stdin, args...)
			}
			run := func() error {
				return appsDeployWithNames(fence, f, hosts, requests, app, appspec.RenderInput{Hosts: hosts}, appsObservation{})
			}
			held := func() {
				t.Helper()
				got := appsRecord(t, s).Applications[0]
				if got.PreviousDNSName != "before" {
					t.Fatal("released reservation without proof")
				}
				if got.Compose != app.Compose || !sameAppsJSON(got.Source, app.Source) {
					t.Fatal("source metadata changed")
				}
			}
			f.running["member-1"] = []string{app.StackName()}
			for range 2 {
				if err := run(); err == nil {
					t.Fatal("old container allowed deployment")
				}
				held()
			}
			if deploys != 0 {
				t.Fatal("deployed before stop proof")
			}
			f.running["member-1"] = nil
			f.silent["member-1"] = true
			if err := run(); err == nil {
				t.Fatal("silent host allowed deployment")
			}
			held()
			f.silent["member-1"] = false
			delete(requests, "member-1")
			if err := run(); err == nil {
				t.Fatal("disabled host allowed deployment")
			}
			held()
			requests["member-1"] = protocol.AppsHostRequest{Enabled: true}
			if listed != "" {
				failScale = true
				if err := run(); err == nil {
					t.Fatal("interrupted scale allowed deployment")
				}
				held()
				failScale = false
			}
			loseDeployReply = true
			if err := run(); err == nil {
				t.Fatal("lost reply released reservation")
			}
			held()
			// Simulate interrupted prune: no service remains, but an old container still runs.
			listed = ""
			clear(appsRendered)
			clear(appsRestarted)
			if err := s.Save(); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = OpenStore(s.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			fence.store = s
			f.running["member-1"] = []string{app.StackName()}
			before := deploys
			if err := run(); err == nil {
				t.Fatal("interrupted prune bypassed stop proof")
			}
			held()
			if deploys != before {
				t.Fatal("retry deployed before fresh stop proof")
			}
			f.running["member-1"] = nil
			loseDeployReply = false
			// Even an accepted revision with a populated cache must be redeployed after draining.
			rendered, err := appsRender(app, appspec.RenderInput{Hosts: hosts})
			if err != nil {
				t.Fatal(err)
			}
			appsRendered[app.ID] = appsDigest(rendered)
			if err := run(); err != nil {
				t.Fatal(err)
			}
			if deploys != before+1 || appsRecord(t, s).Applications[0].PreviousDNSName != "" {
				t.Fatal("proven-drained retry did not deploy and release")
			}
			if listing != "absent" && scaled == 0 {
				t.Fatal("never drained listed services")
			}
			if err := changeClusterApps(ctx, s, m.ClusterID, func(a *protocol.ClusterApps) error { a.Applications[0] = app; return nil }); err != nil {
				t.Fatal(err)
			}
			changeRevision = true
			if err := run(); err != nil {
				t.Fatal(err)
			}
			held()
		})
	}
}

// Simulation: native commands can return after the master's authority changed.
func TestAppsRenameDeploymentAuthorityLost(t *testing.T) {
	for _, command := range []string{"service scale", "stack deploy"} {
		t.Run(command, func(t *testing.T) {
			s, f := appsLab(t)
			ctx := context.Background()
			m, err := Membership(s)
			if err != nil {
				t.Fatal(err)
			}
			app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Compose: "services:\n  web:\n    image: example/web:1\n", Settings: protocol.AppSettings{Name: "After", Copies: 1}, PreviousDNSName: "before", Revision: 2, Desired: protocol.AppRunning}
			if err := changeClusterApps(ctx, s, m.ClusterID, func(a *protocol.ClusterApps) error { a.Applications = []protocol.Application{app}; return nil }); err != nil {
				t.Fatal(err)
			}
			for _, h := range []string{"master-1", "member-1"} {
				f.nodes[h] = &fakeNode{}
			}
			deployed := false
			appsDocker = func(_ context.Context, stdin []byte, args ...string) ([]byte, error) {
				args = withoutRegistryConfig(args)
				if args[0] == "stack" && args[1] == "services" {
					return []byte(app.StackName() + "_" + app.StackName() + "_web"), nil
				}
				if args[0]+" "+args[1] == command {
					clusterPeerMu.Lock()
					state, err := loadClusterPeer(s)
					if err == nil {
						state.Membership.Generation++
						err = saveClusterPeer(s, state)
					}
					clusterPeerMu.Unlock()
					if err != nil {
						t.Fatal(err)
					}
				}
				if args[0] == "stack" && args[1] == "deploy" {
					deployed = true
				}
				return f.docker(ctx, stdin, args...)
			}
			err = appsDeployWithNames(appsMoveFence{ctx, s, m}, f, []string{"master-1", "member-1"}, map[string]protocol.AppsHostRequest{"master-1": {Enabled: true}, "member-1": {Enabled: true}}, app, appspec.RenderInput{Hosts: []string{"master-1", "member-1"}}, appsObservation{})
			clusterPeerMu.Lock()
			state, readErr := loadClusterPeer(s)
			clusterPeerMu.Unlock()
			if readErr != nil {
				t.Fatal(readErr)
			}
			if err == nil || state.Membership.Apps.Applications[0].PreviousDNSName != "before" {
				t.Fatalf("lost authority released reservation: %v", err)
			}
			if command == "service scale" && deployed {
				t.Fatal("deployed after drain lost authority")
			}
		})
	}
}
