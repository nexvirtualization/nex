// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestSwarmNetworkInternalTighteningAndAlreadyInternalEdit(t *testing.T) {
	ctx := context.Background()
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	isoID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	isoNet := protocol.AppSwarmNetwork{ID: isoID, Name: "iso-net", Internal: true}
	app := protocol.Application{
		ID:               "11111111-1111-4111-8111-111111111111",
		Compose:          "services:\n  web:\n    image: nginx:1.27\n",
		Desired:          protocol.AppRunning,
		Revision:         2,
		DeployedRevision: 1,
		Settings: protocol.AppSettings{
			Name:           "IsoApp",
			Copies:         1,
			HostIDs:        []string{"master-1"},
			PrimaryNetwork: isoID,
			SwarmNetworks:  []protocol.AppSwarmAttachment{{NetworkID: isoID}},
		},
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.SwarmNetworks = []protocol.AppSwarmNetwork{isoNet}
		a.Applications = []protocol.Application{app}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	membership, _ = Membership(master)

	origDocker := appsDocker
	t.Cleanup(func() { appsDocker = origDocker })

	// A live service on the external nex-apps network requires teardown and host
	// stop confirmation before the isolated revision can deploy.
	var order []string
	liveHasExternal := true
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			if liveHasExternal {
				return []byte(app.StackName() + "_" + app.StackName() + "_web\n"), nil
			}
			return nil, nil
		case args[0] == "service" && args[1] == "inspect":
			if liveHasExternal {
				return []byte(`{"Spec":[{"Target":"did-nex-apps"}],"Prev":null}`), nil
			}
			return []byte(`{"Spec":[{"Target":"did-iso-net"}],"Prev":null}`), nil
		case args[0] == "service" && args[1] == "rm":
			liveHasExternal = false
			return nil, nil
		case args[0] == "stack" && args[1] == "ps":
			return nil, nil
		case args[0] == "stack" && args[1] == "rm":
			order = append(order, "stack-rm")
			return nil, nil
		case slices.Contains(args, "stack") && slices.Contains(args, "deploy"):
			order = append(order, "stack-deploy")
			return nil, nil
		case args[0] == "network" && args[1] == "inspect":
			target := args[len(args)-1]
			if target == "did-nex-apps" {
				return json.Marshal(appsSwarmNetworkInspect{
					ID: "did-nex-apps", Name: "nex-apps", Driver: "overlay", Scope: "swarm", Internal: false,
					Options: map[string]string{"encrypted": ""},
				})
			}
			return json.Marshal(appsSwarmNetworkInspect{
				ID: "did-iso", Name: target, Driver: "overlay", Scope: "swarm", Internal: true,
				Options: map[string]string{"encrypted": ""},
			})
		case args[0] == "network" && args[1] == "ls":
			return nil, nil
		default:
			return nil, nil
		}
	}
	ensurer := recordingHostEnsurer(func(_ string, _ protocol.AppsHostRequest) {
		order = append(order, "host-confirm-stopped")
	})
	fence := appsMoveFence{ctx: ctx, store: master, membership: membership}
	requests := map[string]protocol.AppsHostRequest{"master-1": {Enabled: true}}
	if err := appsDeployWithNames(fence, ensurer, []string{"master-1"}, requests, app, appspec.RenderInput{
		Hosts:         []string{"master-1"},
		SwarmNetworks: []protocol.AppSwarmNetwork{isoNet},
	}, appsObservation{}); err != nil {
		t.Fatalf("appsDeployWithNames internal tightening: %v", err)
	}
	if !slices.Equal(order, []string{"stack-rm", "host-confirm-stopped", "stack-deploy"}) {
		t.Fatalf("expected stack-rm + host stop proof before stack-deploy on external->internal cutover, got %v", order)
	}

	// Internal-only stacks skip teardown to preserve rolling updates and Swarm rollback.
	order = nil
	liveHasExternal = false
	app.Revision = 3
	app.DeployedRevision = 2
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			return []byte(app.StackName() + "_" + app.StackName() + "_web\n"), nil
		case args[0] == "service" && args[1] == "inspect":
			if strings.Contains(strings.Join(args, " "), "TaskTemplate.Networks") {
				return []byte(`{"Spec":[{"Target":"did-iso-net"},{"Target":"did-iso-default"}],"Prev":null}`), nil
			}
			return []byte(`{"Name":"` + app.StackName() + `_` + app.StackName() + `_web","Image":"nginx:1.27@sha256:aaa"}`), nil
		case args[0] == "stack" && args[1] == "rm":
			order = append(order, "stack-rm")
			return nil, nil
		case slices.Contains(args, "stack") && slices.Contains(args, "deploy"):
			order = append(order, "stack-deploy")
			return nil, nil
		case args[0] == "network" && args[1] == "inspect":
			target := args[len(args)-1]
			return json.Marshal(appsSwarmNetworkInspect{
				ID: target, Name: target, Driver: "overlay", Scope: "swarm", Internal: true,
				Options: map[string]string{"encrypted": ""},
			})
		case args[0] == "network" && args[1] == "ls":
			return nil, nil
		default:
			return nil, nil
		}
	}
	if err := appsDeployWithNames(fence, ensurer, []string{"master-1"}, requests, app, appspec.RenderInput{
		Hosts:         []string{"master-1"},
		SwarmNetworks: []protocol.AppSwarmNetwork{isoNet},
	}, appsObservation{}); err != nil {
		t.Fatalf("appsDeployWithNames already-internal edit: %v", err)
	}
	if !slices.Equal(order, []string{"stack-deploy"}) {
		t.Fatalf("routine edit on already-internal stack must not tear down stack, got %v", order)
	}

	// A restart after stack removal can erase the in-memory flag before the first deploy
	// is recorded. Even with no services left, workers must confirm they stopped.
	appZero := app
	appZero.Revision = 2
	appZero.DeployedRevision = 0
	delete(appsRendered, appZero.ID)
	delete(appsCutoverStopPending, appZero.ID)
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if slices.Contains(args, "stack") && slices.Contains(args, "deploy") {
			t.Fatal("must not deploy before host stop confirmation succeeds")
		}
		return nil, nil
	}
	// Even a disabled member must confirm AppNodeStopped before drain or cutover.
	if err := appsConfirmHostStopped(fence, ensurer, "member-off", appZero.StackName(), requests, appsObservation{}); err == nil {
		t.Fatal("expected unknown disabled member to block cutover stop confirmation")
	}
	stoppedSeen := appsObservation{
		Hosts: map[string]protocol.AppsHostEngine{"member-off": {State: protocol.AppNodeStopped}},
	}
	if err := appsConfirmHostStopped(fence, ensurer, "member-off", appZero.StackName(), requests, stoppedSeen); err != nil {
		t.Fatalf("expected freshly stopped disabled member to pass stop proof, got %v", err)
	}
	// Once the disabled member confirms it stopped, switching to an internal network
	// must restore replicas even with PreviousSwarmNetworks populated.
	appDrain := app
	appDrain.PreviousSwarmNetworks = []protocol.AppSwarmAttachment{{NetworkID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}}
	var scaled bool
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			return []byte(appDrain.StackName() + "_" + appDrain.StackName() + "_web\n"), nil
		case args[0] == "service" && args[1] == "scale":
			scaled = true
			return nil, nil
		default:
			return nil, nil
		}
	}
	if err := appsPrepareServiceNames(fence, ensurer, []string{"master-1", "member-off"}, requests, appDrain, stoppedSeen); err != nil || !scaled {
		t.Fatalf("expected attachment drain with freshly stopped disabled member to succeed: scaled=%v err=%v", scaled, err)
	}
	// Missing service-referenced network (Moby 26.1.5 404 on manager lookup failure) must fail
	// closed in appsStackHasExternalNetwork rather than being skipped as absent.
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			return []byte("svc-1\n"), nil
		case args[0] == "service" && args[1] == "inspect":
			return []byte(`{"Spec":[{"Target":"did-remote-overlay"}],"Prev":null}`), nil
		case args[0] == "network" && args[1] == "ls":
			return nil, nil
		case args[0] == "network" && args[1] == "inspect":
			return nil, errors.New("Error response from daemon: network did-remote-overlay not found")
		default:
			return nil, nil
		}
	}
	if hasExt, _, err := appsStackHasExternalNetwork(ctx, app.StackName(), nil); !hasExt || err == nil {
		t.Fatalf("missing service-referenced network must fail closed: hasExt=%v err=%v", hasExt, err)
	}
	// Authority freeze between `stack services` and `service rm` inside appsStackRemoveFenced must
	// stop before issuing `service rm`.
	freezeCtx, freezeCancel := context.WithCancel(ctx)
	freezeFence := appsMoveFence{ctx: freezeCtx, store: master, membership: membership}
	serviceRmCalled := false
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			freezeCancel()
			return []byte("svc-1\n"), nil
		case args[0] == "service" && args[1] == "rm":
			serviceRmCalled = true
			return nil, nil
		default:
			return nil, nil
		}
	}
	if err := appsStackRemoveFenced(freezeFence, app.StackName()); err == nil || serviceRmCalled {
		t.Fatalf("authority freeze before service rm must block teardown: rmCalled=%v err=%v", serviceRmCalled, err)
	}
	// Interrupted cutover retry with 0 live services still requires host stop confirmation.
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if slices.Contains(args, "stack") && slices.Contains(args, "deploy") {
			t.Fatal("must not deploy before host stop confirmation succeeds")
		}
		return nil, nil
	}
	failingEnsurer := failingHostEnsurer
	if err := appsDeployWithNames(fence, failingEnsurer, []string{"master-1"}, requests, appZero, appspec.RenderInput{
		Hosts:         []string{"master-1"},
		SwarmNetworks: []protocol.AppSwarmNetwork{isoNet},
	}, appsObservation{}); err == nil || !strings.Contains(err.Error(), "confirm the application stopped") {
		t.Fatalf("expected interrupted cutover retry with 0 live services to require host stop proof, got %v", err)
	}

	// Keep rollback networks until SwarmKit's PreviousSpec releases them.
	// Setting retryNextTick would poll every 15 seconds for a change that requires a deploy.
	stack := app.StackName()
	var prunedIDs []string
	prevRefsOldNet := true
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "network" && args[1] == "ls":
			return []byte("did-old-default " + stack + "_default\ndid-iso-default " + stack + "_default_internal\n"), nil
		case args[0] == "stack" && args[1] == "services":
			return []byte("svc-1\n"), nil
		case args[0] == "service" && args[1] == "inspect":
			if prevRefsOldNet {
				return []byte(`{"Spec":[{"Target":"did-iso-default"}],"Prev":[{"Target":"did-old-default"}]}`), nil
			}
			return []byte(`{"Spec":[{"Target":"did-iso-default"}],"Prev":null}`), nil
		case args[0] == "network" && args[1] == "rm":
			prunedIDs = append(prunedIDs, args[2])
			return nil, nil
		default:
			return nil, nil
		}
	}
	wantByName := map[string]bool{stack + "_default_internal": true}
	if retry := appsPruneStaleStackNetworksWithWant(fence, stack, wantByName); retry || len(prunedIDs) != 0 {
		t.Fatalf("must not prune or poll-retry network held by rollback PreviousSpec: retry=%v pruned=%v", retry, prunedIDs)
	}
	prevRefsOldNet = false
	if retry := appsPruneStaleStackNetworksWithWant(fence, stack, wantByName); retry || !slices.Equal(prunedIDs, []string{"did-old-default"}) {
		t.Fatalf("expected stale network pruned once PreviousSpec released it: retry=%v pruned=%v", retry, prunedIDs)
	}
}

func TestSwarmNetworkExternalFallbackDoesNotMaskServiceRefError(t *testing.T) {
	origDocker := appsDocker
	t.Cleanup(func() { appsDocker = origDocker })

	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			return []byte("svc-1\n"), nil
		case args[0] == "service" && args[1] == "inspect":
			return []byte(`{"Spec":[{"Target":"zzz-service-ref"}],"Prev":null}`), nil
		case args[0] == "network" && args[1] == "ls":
			return []byte("aaa-leftover-ext\n"), nil
		case args[0] == "network" && args[1] == "inspect":
			if len(args) > 5 {
				return nil, errors.New("Error response from daemon: network zzz-service-ref not found")
			}
			target := args[len(args)-1]
			if target == "aaa-leftover-ext" {
				return json.Marshal(appsSwarmNetworkInspect{ID: "aaa-leftover-ext", Name: "nex-app_default", Internal: false})
			}
			return nil, errors.New("Error response from daemon: network zzz-service-ref not found")
		default:
			return nil, nil
		}
	}
	hasExt, hasSvc, err := appsStackHasExternalNetwork(context.Background(), "nex-app", nil)
	if err == nil || !hasExt || !hasSvc {
		t.Fatalf("leftover external network must not mask service-reference 404: hasExt=%v hasSvc=%v err=%v", hasExt, hasSvc, err)
	}

	// An allowed IPvLAN gateway sets Internal=false but can coexist with an internal
	// Swarm primary. Removing it from allowedLAN must trigger teardown.
	lanName := "nex-111111111111-0-abcdef12"
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			return []byte("svc-1\n"), nil
		case args[0] == "service" && args[1] == "inspect":
			return []byte(`{"Spec":[{"Target":"did-iso"},{"Target":"did-lan"}],"Prev":null}`), nil
		case args[0] == "network" && args[1] == "ls":
			return nil, nil
		case args[0] == "network" && args[1] == "inspect":
			return []byte(
				`{"Id":"did-iso","Name":"iso-net","Driver":"overlay","Scope":"swarm","Internal":true,"Options":{"encrypted":""}}` + "\n" +
					`{"Id":"did-lan","Name":"` + lanName + `","Driver":"ipvlan","Scope":"swarm","Internal":false}` + "\n",
			), nil
		default:
			return nil, nil
		}
	}
	if hasExt, hasSvc, err := appsStackHasExternalNetwork(context.Background(), "nex-app", []string{lanName}); err != nil || hasExt || !hasSvc {
		t.Fatalf("permitted IPvLAN attachment must not trigger external cutover teardown: hasExt=%v hasSvc=%v err=%v", hasExt, hasSvc, err)
	}
	if hasExt, _, err := appsStackHasExternalNetwork(context.Background(), "nex-app", nil); err != nil || !hasExt {
		t.Fatalf("detached/unpermitted IPvLAN attachment must still trigger cutover teardown: hasExt=%v err=%v", hasExt, err)
	}
	// Detached gatewayless IPvLAN also requires teardown because Moby connects
	// internal IPvLAN endpoints to their physical parent interface.
	appsDocker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		switch {
		case args[0] == "stack" && args[1] == "services":
			return []byte("svc-1\n"), nil
		case args[0] == "service" && args[1] == "inspect":
			return []byte(`{"Spec":[{"Target":"did-iso"},{"Target":"did-lan-int"}],"Prev":null}`), nil
		case args[0] == "network" && args[1] == "ls":
			return nil, nil
		case args[0] == "network" && args[1] == "inspect":
			return []byte(
				`{"Id":"did-iso","Name":"iso-net","Driver":"overlay","Scope":"swarm","Internal":true,"Options":{"encrypted":""}}` + "\n" +
					`{"Id":"did-lan-int","Name":"` + lanName + `","Driver":"ipvlan","Scope":"swarm","Internal":true}` + "\n",
			), nil
		default:
			return nil, nil
		}
	}
	if hasExt, _, err := appsStackHasExternalNetwork(context.Background(), "nex-app", []string{lanName}); err != nil || hasExt {
		t.Fatalf("permitted gatewayless IPvLAN attachment must not trigger teardown: hasExt=%v err=%v", hasExt, err)
	}
	if hasExt, _, err := appsStackHasExternalNetwork(context.Background(), "nex-app", nil); err != nil || !hasExt {
		t.Fatalf("detached gatewayless IPvLAN (Internal:true) must still trigger cutover teardown: hasExt=%v err=%v", hasExt, err)
	}
}

var failingHostEnsurer = hostEnsurerFunc(func(_ context.Context, _ *Store, _ string, _ protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
	return protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: "unreachable"}, errors.New("unreachable")
})
