// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

const appsStackNetworksInspectFormat = `{"Spec":{{json .Spec.TaskTemplate.Networks}},"Prev":{{if .PreviousSpec}}{{json .PreviousSpec.TaskTemplate.Networks}}{{else}}null{{end}}}`

// appsAllServiceNetworkRefs returns every Docker network ID/name referenced by any Swarm service's
// current Spec or rollback PreviousSpec so custom Swarm network deletion does not break rollbacks.
func appsAllServiceNetworkRefs(ctx context.Context) (map[string]bool, error) {
	svcOut, err := appsDocker(ctx, nil, "service", "ls", "--format", "{{.ID}}")
	if err != nil {
		return nil, err
	}
	serviceIDs := strings.Fields(string(svcOut))
	if len(serviceIDs) == 0 {
		return map[string]bool{}, nil
	}
	return appsInspectServiceNetworkRefs(ctx, serviceIDs)
}

func appsInspectServiceNetworkRefsSplit(ctx context.Context, serviceIDs []string) (liveRefs, prevOnlyRefs map[string]bool, err error) {
	inspected, err := appsDockerLines[struct {
		Spec []struct{ Target string }
		Prev []struct{ Target string }
	}](ctx, append([]string{"service", "inspect", "--format", appsStackNetworksInspectFormat}, serviceIDs...)...)
	if err != nil {
		return nil, nil, err
	}
	liveRefs = map[string]bool{}
	prevOnlyRefs = map[string]bool{}
	for _, svc := range inspected {
		for _, net := range svc.Spec {
			if net.Target != "" {
				liveRefs[net.Target] = true
			}
		}
	}
	for _, svc := range inspected {
		for _, net := range svc.Prev {
			if net.Target != "" && !liveRefs[net.Target] {
				prevOnlyRefs[net.Target] = true
			}
		}
	}
	return liveRefs, prevOnlyRefs, nil
}

func appsInspectServiceNetworkRefs(ctx context.Context, serviceIDs []string) (map[string]bool, error) {
	liveRefs, prevOnlyRefs, err := appsInspectServiceNetworkRefsSplit(ctx, serviceIDs)
	if err != nil {
		return nil, err
	}
	for k := range prevOnlyRefs {
		liveRefs[k] = true
	}
	return liveRefs, nil
}

// appsStackServiceNetworkRefsSplit returns live Spec and rollback-only PreviousSpec network
// references for stack, plus whether any service currently exists.
func appsStackServiceNetworkRefsSplit(ctx context.Context, stack string) (liveRefs, prevOnlyRefs map[string]bool, hasServices bool, err error) {
	svcOut, err := appsDocker(ctx, nil, "stack", "services", "--format", "{{.ID}}", stack)
	if err != nil {
		return nil, nil, false, err
	}
	serviceIDs := strings.Fields(string(svcOut))
	if len(serviceIDs) == 0 {
		return map[string]bool{}, map[string]bool{}, false, nil
	}
	liveRefs, prevOnlyRefs, err = appsInspectServiceNetworkRefsSplit(ctx, serviceIDs)
	return liveRefs, prevOnlyRefs, true, err
}

// appsStackServiceNetworkRefs returns the set of Docker network IDs/names referenced by live
// services' current Spec or rollback PreviousSpec, plus whether any service currently exists.
func appsStackServiceNetworkRefs(ctx context.Context, stack string) (refs map[string]bool, hasServices bool, err error) {
	liveRefs, prevOnlyRefs, hasServices, err := appsStackServiceNetworkRefsSplit(ctx, stack)
	if err != nil {
		return nil, hasServices, err
	}
	for k := range prevOnlyRefs {
		liveRefs[k] = true
	}
	return liveRefs, hasServices, nil
}

// appsStackHasExternalNetwork reports external access through live, rollback or stack-owned
// networks and whether any services exist. Failed live lookups return hasExt=true with an error.
// A 404 on a rollback-only reference permits teardown only with confirmed manager control.
func appsStackHasExternalNetwork(ctx context.Context, stack string, allowedLAN []string) (hasExt bool, hasServices bool, err error) {
	liveRefs, prevOnlyRefs, hasServices, err := appsStackServiceNetworkRefsSplit(ctx, stack)
	if err != nil {
		return true, hasServices, err
	}
	targets := maps.Clone(liveRefs)
	for k := range prevOnlyRefs {
		targets[k] = true
	}
	netOut, err := appsDocker(ctx, nil, "network", "ls", "--no-trunc", "--filter", "label=com.docker.stack.namespace="+stack, "--format", "{{.ID}}")
	if err != nil {
		return true, hasServices, err
	}
	for _, id := range strings.Fields(string(netOut)) {
		targets[id] = true
	}
	if len(targets) == 0 {
		return false, hasServices, nil
	}
	// Moby connects even gatewayless --internal IPvLAN endpoints to the physical parent.
	// Allow only named Swarm IPvLAN attachments in allowedLAN. Other drivers must be internal.
	isAllowed := func(info appsSwarmNetworkInspect) bool {
		if info.Driver == "ipvlan" {
			return info.Scope == "swarm" && info.Name != "" && slices.Contains(allowedLAN, info.Name)
		}
		return info.Internal
	}
	targetList := slices.Sorted(maps.Keys(targets))
	infos, batchErr := appsDockerLines[appsSwarmNetworkInspect](ctx, append([]string{"network", "inspect", "--format", "{{json .}}"}, targetList...)...)
	if batchErr == nil && len(infos) == len(targetList) {
		for _, info := range infos {
			if !isAllowed(info) {
				return true, hasServices, nil
			}
		}
		return false, hasServices, nil
	}
	// Fall back to individual inspection; validate every target (never let an earlier unused
	// external stack network mask a failed inspection of a live service reference, and never ignore
	// a Docker 404 on a live reference or an ambiguous lookup failure on a rollback reference).
	foundExt := false
	managerChecked := false
	for _, target := range targetList {
		var info appsSwarmNetworkInspect
		if err := appsDockerJSON(ctx, &info, "network", "inspect", "--format", "{{json .}}", target); err != nil {
			if isDockerNetworkMissing(err) {
				if !liveRefs[target] && !prevOnlyRefs[target] {
					continue
				}
				if !liveRefs[target] && prevOnlyRefs[target] {
					if !managerChecked {
						nodeOut, nodeErr := appsDocker(ctx, nil, "node", "ls", "--format", "{{.ID}}")
						if nodeErr != nil || len(strings.Fields(string(nodeOut))) == 0 {
							return true, hasServices, fmt.Errorf("could not verify rollback network %s referenced by stack %s: %w", target, stack, err)
						}
						managerChecked = true
					}
					// Confirmed-absent rollback-only reference (e.g. deleted LAN IPvLAN network
					// retained in SwarmKit PreviousSpec): treat as external so fenced teardown
					// removes the stale rollback history cleanly.
					foundExt = true
					continue
				}
			}
			return true, hasServices, fmt.Errorf("could not verify network %s referenced by stack %s: %w", target, stack, err)
		}
		if !isAllowed(info) {
			foundExt = true
		}
	}
	return foundExt, hasServices, nil
}

// appsIsStopPending reports whether app has an unresolved post-teardown host-stop barrier in
// replicated Core state (Application.StopPending) or in-memory state.
func appsIsStopPending(s *Store, app protocol.Application) bool {
	if app.StopPending || appsCutoverStopPending[app.ID] {
		return true
	}
	if s == nil {
		return false
	}
	if _, cur, err := clusterApps(s); err == nil {
		if live, ok := cur.Application(app.ID); ok && live.StopPending {
			return true
		}
	}
	return false
}

// appsSetStopPending persists Application.StopPending in replicated ClusterApps (and syncs the
// in-memory map for synthetic tests without a stored Application record). Always checks master
// authority before mutating ClusterApps, and when pending is true requires ready-member authority
// replica acknowledgement (including on retries where StopPending is already set locally) before
// any native teardown can proceed.
func appsSetStopPending(fence appsMoveFence, appID string, pending bool) error {
	if fence.store != nil && fence.membership.ClusterID != "" {
		if err := fence.check(); err != nil {
			return err
		}
		err := changeClusterApps(fence.ctx, fence.store, fence.membership.ClusterID, func(a *protocol.ClusterApps) error {
			i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == appID })
			if i < 0 || a.Applications[i].StopPending == pending {
				return errAppsUnchanged
			}
			a.Applications[i].StopPending = pending
			return nil
		})
		if err != nil && !errors.Is(err, errAppsUnchanged) {
			return err
		}
		if pending {
			if err := fence.check(); err != nil {
				return err
			}
			if err := pushRequiredAppsAuthorityReplicas(fence.ctx, fence.store, clusterMaintenanceReplicaPushTimeout); err != nil {
				return fmt.Errorf("could not replicate stop barrier to cluster members before teardown: %w", err)
			}
		}
	}
	if pending {
		appsCutoverStopPending[appID] = true
	} else {
		delete(appsCutoverStopPending, appID)
	}
	return nil
}

// appsTearDownStackForCutover enforces a host-stop barrier: Core persists and replicates
// Application.StopPending, removes the stack and confirms every host stopped before hardware
// staging and deployment. Stack removal always runs before host stop confirmation (idempotent
// when already removed) so a failed earlier `stack rm` cannot deadlock after settings change, and
// the barrier survives retries, Core restarts, master transfers and custom network deletion.
func appsTearDownStackForCutover(fence appsMoveFence, ensurer HostEnsurer, hosts []string, requests map[string]protocol.AppsHostRequest, app protocol.Application, seen appsObservation) error {
	stack := app.StackName()
	if err := appsSetStopPending(fence, app.ID, true); err != nil {
		return fmt.Errorf("could not record stack stop check: %w", err)
	}
	if err := appsStackRemoveFenced(fence, stack); err != nil {
		return err
	}
	delete(appsRendered, app.ID)
	for _, host := range hosts {
		if err := appsConfirmHostStopped(fence, ensurer, host, stack, requests, seen); err != nil {
			return err
		}
	}
	if err := appsSetStopPending(fence, app.ID, false); err != nil {
		return fmt.Errorf("could not clear stack stop check: %w", err)
	}
	delete(appsRendered, app.ID)
	return nil
}

// appsVerifyStackNetworks verifies that Docker materialized every referenced stack-created network
// in rendered with the expected encryption and internal isolation flags, and removes any stale
// stack-owned overlay not referenced by live services or their SwarmKit rollback PreviousSpec.
// Returns retryNextTick=true only when listing, inspection, or removal transiently failed.
func appsVerifyStackNetworks(fence appsMoveFence, stack, rendered string) (retryNextTick bool, err error) {
	ctx := fence.ctx
	want, err := appspec.RenderedStackNetworks(rendered, stack)
	if err != nil {
		return true, err
	}
	wantByName := map[string]bool{}
	for _, w := range want {
		wantByName[w.Name] = true
		var info appsSwarmNetworkInspect
		if err := appsDockerJSON(ctx, &info, "network", "inspect", "--format", "{{json .}}", w.Name); err != nil {
			return true, fmt.Errorf("could not verify stack network %s after deploy: %w", w.Name, err)
		}
		if info.Driver != "overlay" || info.Scope != "swarm" || !appsSwarmNetworkEncrypted(info.Options) {
			return true, fmt.Errorf("stack network %s is not an encrypted Swarm overlay", w.Name)
		}
		if info.Internal != w.Internal {
			return true, fmt.Errorf("stack network %s isolation (internal=%t) does not match desired policy (internal=%t)", w.Name, info.Internal, w.Internal)
		}
	}
	return appsPruneStaleStackNetworksWithWant(fence, stack, wantByName), nil
}

// appsPruneStaleStackNetworks removes leftover stack-owned overlay networks from an earlier
// isolation polarity, returning retryNextTick=true only when listing, inspection, or removal
// transiently failed (networks pinned solely by SwarmKit rollback PreviousSpec wait for the next
// deploy/update rather than polling every 15s).
func appsPruneStaleStackNetworks(fence appsMoveFence, stack, rendered string) bool {
	want, err := appspec.RenderedStackNetworks(rendered, stack)
	if err != nil {
		return true
	}
	wantByName := map[string]bool{}
	for _, w := range want {
		wantByName[w.Name] = true
	}
	return appsPruneStaleStackNetworksWithWant(fence, stack, wantByName)
}

func appsPruneStaleStackNetworksWithWant(fence appsMoveFence, stack string, wantByName map[string]bool) bool {
	ctx := fence.ctx
	out, err := appsDocker(ctx, nil, "network", "ls", "--no-trunc", "--filter", "label=com.docker.stack.namespace="+stack, "--format", "{{.ID}} {{.Name}}")
	if err != nil {
		log.Printf("applications: listing stale stack networks for %s: %v", stack, err)
		return true
	}
	var candidates [][2]string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || wantByName[fields[1]] {
			continue
		}
		candidates = append(candidates, [2]string{fields[0], fields[1]})
	}
	if len(candidates) == 0 {
		return false
	}
	// Never delete a network still referenced by a service's live Spec or SwarmKit rollback
	// PreviousSpec: Swarm 26.1.5 only indexes Spec for network removal, so deleting a PreviousSpec
	// network would break automatic rollback on health-check failure.
	inUse, _, refErr := appsStackServiceNetworkRefs(ctx, stack)
	if refErr != nil {
		log.Printf("applications: inspecting service network refs before pruning %s: %v", stack, refErr)
		return true
	}
	retryNextTick := false
	for _, c := range candidates {
		if inUse[c[0]] || inUse[c[1]] {
			// Pinned by live Spec or rollback PreviousSpec: wait for next deploy/update instead of
			// polling every 15s (PreviousSpec does not expire on a timer in SwarmKit 26.1.5).
			continue
		}
		if fence.store != nil {
			if err := fence.check(); err != nil {
				return true
			}
		}
		if _, rmErr := appsDocker(ctx, nil, "network", "rm", c[0]); rmErr != nil && !isDockerNetworkMissing(rmErr) {
			log.Printf("applications: removing stale stack network %s (%s): %v", c[1], c[0], rmErr)
			retryNextTick = true
		}
	}
	return retryNextTick
}
