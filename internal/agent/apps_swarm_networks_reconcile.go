// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const appSwarmNetworkLabel = "nex.swarm_network"

const appSwarmSweepProbeLabel = "nex.swarm_sweep_probe"

// appsSwarmNetworkCreateArgs builds the docker network create command for one custom Swarm overlay.
// Encryption (--opt encrypted) is always enforced.
func appsSwarmNetworkCreateArgs(n protocol.AppSwarmNetwork) []string {
	args := []string{
		"network", "create",
		"--driver", "overlay",
		"--scope", "swarm",
		"--opt", "encrypted",
		"--label", appSwarmNetworkLabel + "=" + n.ID,
	}
	if n.Internal {
		args = append(args, "--internal")
	}
	if n.Attachable {
		args = append(args, "--attachable")
	}
	if n.MTU > 0 {
		args = append(args, "--opt", "com.docker.network.driver.mtu="+strconv.Itoa(n.MTU))
	}
	if n.Subnet != "" {
		args = append(args, "--subnet", n.Subnet)
		if n.Gateway != "" {
			args = append(args, "--gateway", n.Gateway)
		}
		if n.IPRange != "" {
			args = append(args, "--ip-range", n.IPRange)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(n.Labels)) {
		args = append(args, "--label", k+"="+n.Labels[k])
	}
	return append(args, n.Name)
}

type appsSwarmNetworkIPAMConfig struct {
	Subnet  string `json:"Subnet"`
	IPRange string `json:"IPRange"`
	Gateway string `json:"Gateway"`
}

type appsSwarmNetworkInspect struct {
	ID         string            `json:"ID"`
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	Scope      string            `json:"Scope"`
	Internal   bool              `json:"Internal"`
	Attachable bool              `json:"Attachable"`
	Options    map[string]string `json:"Options"`
	Labels     map[string]string `json:"Labels"`
	IPAM       struct {
		Config []appsSwarmNetworkIPAMConfig `json:"Config"`
	} `json:"IPAM"`
}

// appsEnsureSwarmNetworks removes deleting and orphaned Core-labelled Swarm networks, then creates
// and verifies every recorded custom Swarm overlay network on the master's Swarm. Every Docker
// mutation checks fence first and re-verifies the current ClusterApps record before deleting an
// orphan so an outgoing master cannot remove a network created by its successor.
func appsEnsureSwarmNetworks(fence appsMoveFence, networks, removals []protocol.AppSwarmNetwork) (ready map[string]bool, dockerIDs map[string]string, errs map[string]string, removedIDs []string) {
	ready = map[string]bool{}
	dockerIDs = map[string]string{}
	errs = map[string]string{}
	ctx := fence.ctx
	wanted := map[string]bool{}
	for _, n := range networks {
		wanted[n.ID] = true
	}
	removingByID := map[string]protocol.AppSwarmNetwork{}
	for _, r := range removals {
		removingByID[r.ID] = r
	}

	// Track Docker IDs seen for Core-labelled Swarm networks so we delete only by exact Docker ID.
	// Exclude stack-owned networks (`com.docker.stack.namespace` non-empty) so a stack network can
	// never displace or masquerade as a Core-owned custom overlay.
	labelled := map[string]struct{ dockerID, name string }{}
	out, lsErr := appsDocker(ctx, nil, "network", "ls", "--no-trunc", "--filter", "scope=swarm", "--filter", "label="+appSwarmNetworkLabel, "--format", "{{.ID}}\t{{.Name}}\t{{.Label \""+appSwarmNetworkLabel+"\"}}\t{{.Label \"com.docker.stack.namespace\"}}")
	if lsErr != nil {
		log.Printf("applications: listing Core-labelled Docker Swarm networks: %v", lsErr)
	} else {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var dockerID, name, netID, stackNS string
			if strings.Contains(line, "\t") {
				parts := strings.Split(line, "\t")
				if len(parts) < 3 {
					continue
				}
				dockerID, name, netID = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2])
				if len(parts) >= 4 {
					stackNS = strings.TrimSpace(parts[3])
				}
			} else {
				fields := strings.Fields(line)
				if len(fields) < 3 {
					continue
				}
				dockerID, name, netID = fields[0], fields[1], fields[2]
				if len(fields) >= 4 {
					stackNS = fields[3]
				}
			}
			if dockerID == "" || name == "" || netID == "" || stackNS != "" {
				continue
			}
			labelled[netID] = struct{ dockerID, name string }{dockerID, name}
		}
	}

	// Inspect all Swarm services' current Spec and rollback PreviousSpec before deleting any
	// custom Swarm overlay so explicit deletion or orphan cleanup cannot remove a network that
	// SwarmKit 26.1.5 still needs for automatic rollback.
	var serviceNetRefs map[string]bool
	var serviceNetRefsErr error
	serviceNetRefsLoaded := false
	loadServiceNetRefs := func() (map[string]bool, error) {
		if !serviceNetRefsLoaded {
			serviceNetRefs, serviceNetRefsErr = appsAllServiceNetworkRefs(ctx)
			serviceNetRefsLoaded = true
		}
		return serviceNetRefs, serviceNetRefsErr
	}

	// Never delete by name after a failed listing. Keep removals pending on any inspect
	// or removal error, even a 404. Moby 26.1.5's FindNetwork can mask a cluster lookup failure.
	for _, r := range removals {
		if err := fence.check(); err != nil {
			errs[r.ID] = err.Error()
			continue
		}
		if lsErr != nil {
			errs[r.ID] = fmt.Sprintf("could not list Docker Swarm networks before removing %s: %v", r.Name, lsErr)
			continue
		}
		refs, refErr := loadServiceNetRefs()
		if refErr != nil {
			errs[r.ID] = fmt.Sprintf("could not inspect Swarm service rollback references before removing %s: %v", r.Name, refErr)
			continue
		}
		if found, ok := labelled[r.ID]; ok {
			if refs[found.dockerID] || refs[r.Name] {
				errs[r.ID] = fmt.Sprintf("waiting for Swarm service rollback history to release Docker Swarm network %s", r.Name)
				continue
			}
			// Recheck master authority immediately before the Docker mutation (loadServiceNetRefs
			// above can execute multiple Docker RPCs).
			if err := fence.check(); err != nil {
				errs[r.ID] = err.Error()
				continue
			}
			if _, rmErr := appsDocker(ctx, nil, "network", "rm", found.dockerID); rmErr != nil {
				errs[r.ID] = fmt.Sprintf("could not remove Docker Swarm network %s: %v", r.Name, rmErr)
				continue
			}
			delete(labelled, r.ID)
			removedIDs = append(removedIDs, r.ID)
			continue
		}
		// Moby's local fallback still lists ingress. Confirm absence or foreign ownership
		// against fresh labels from the manager before retiring a removal.
		verifiedRows, probeErr := appsProbeSwarmNetworkList(fence)
		if probeErr != nil {
			errs[r.ID] = fmt.Sprintf("could not confirm removal of Docker Swarm network %s: %v", r.Name, probeErr)
			continue
		}
		var labelMatchedIDs []string
		var nameMatchedIDs []string
		for _, row := range verifiedRows {
			if row.stackNS != "" {
				continue
			}
			if row.netID == r.ID {
				labelMatchedIDs = append(labelMatchedIDs, row.dockerID)
			} else if row.name == r.Name {
				nameMatchedIDs = append(nameMatchedIDs, row.dockerID)
			}
		}
		if len(labelMatchedIDs) > 0 {
			failedLabel := false
			for _, did := range labelMatchedIDs {
				if refs[did] || refs[r.Name] {
					errs[r.ID] = fmt.Sprintf("waiting for Swarm service rollback history to release Docker Swarm network %s", r.Name)
					failedLabel = true
					break
				}
				if err := fence.check(); err != nil {
					errs[r.ID] = err.Error()
					failedLabel = true
					break
				}
				if _, rmErr := appsDocker(ctx, nil, "network", "rm", did); rmErr != nil {
					errs[r.ID] = fmt.Sprintf("could not remove Docker Swarm network %s: %v", r.Name, rmErr)
					failedLabel = true
					break
				}
			}
			if !failedLabel {
				removedIDs = append(removedIDs, r.ID)
			}
			continue
		}
		failed := false
		for _, candidateID := range nameMatchedIDs {
			var insp appsSwarmNetworkInspect
			inspErr := appsDockerJSON(ctx, &insp, "network", "inspect", "--format", "{{json .}}", candidateID)
			if inspErr != nil {
				// Fail closed on every candidate inspect error (including 404, which Moby 26.1.5
				// can return when cluster lookup fails for an existing overlay).
				errs[r.ID] = fmt.Sprintf("could not confirm removal of Docker Swarm network %s: %v", r.Name, inspErr)
				failed = true
				break
			}
			if insp.Name == r.Name && insp.Scope == "swarm" && insp.Labels[appSwarmNetworkLabel] == r.ID && insp.Labels["com.docker.stack.namespace"] == "" {
				if refs[cmp.Or(insp.ID, candidateID)] || refs[r.Name] {
					errs[r.ID] = fmt.Sprintf("waiting for Swarm service rollback history to release Docker Swarm network %s", r.Name)
					failed = true
					break
				}
				if err := fence.check(); err != nil {
					errs[r.ID] = err.Error()
					failed = true
					break
				}
				if _, rmErr := appsDocker(ctx, nil, "network", "rm", cmp.Or(insp.ID, candidateID)); rmErr != nil {
					errs[r.ID] = fmt.Sprintf("could not remove Docker Swarm network %s: %v", r.Name, rmErr)
					failed = true
					break
				}
			}
		}
		if !failed {
			removedIDs = append(removedIDs, r.ID)
		}
	}

	// This sweep and the final sweep before Docker stops catch orphaned overlays
	// missed during a brief Raft outage between probes.
	if lsErr == nil {
		for id, found := range labelled {
			if wanted[id] || removingByID[id].ID != "" {
				continue
			}
			if err := fence.check(); err != nil {
				break
			}
			refs, refErr := loadServiceNetRefs()
			if refErr != nil || refs[found.dockerID] || refs[found.name] {
				continue
			}
			// Re-read current durable state and recheck captured authority tenure immediately before
			// deleting so a concurrent create or master transfer cannot be undone.
			if fence.store != nil {
				_, current, err := clusterApps(fence.store)
				if err != nil || slices.ContainsFunc(current.SwarmNetworks, func(n protocol.AppSwarmNetwork) bool { return n.ID == id }) {
					continue
				}
			}
			if err := fence.check(); err != nil {
				break
			}
			if _, rmErr := appsDocker(ctx, nil, "network", "rm", found.dockerID); rmErr != nil && !isDockerNetworkMissing(rmErr) {
				log.Printf("applications: removing orphaned Docker Swarm network %s (%s): %v", found.name, found.dockerID, rmErr)
			}
		}
	}

	for _, n := range networks {
		if err := fence.check(); err != nil {
			errs[n.ID] = err.Error()
			continue
		}
		if did, err := appsEnsureOneSwarmNetwork(fence, n, labelled[n.ID].dockerID, lsErr == nil); err != nil {
			errs[n.ID] = err.Error()
		} else {
			ready[n.ID] = true
			if did != "" {
				dockerIDs[n.ID] = did
			}
		}
	}
	return ready, dockerIDs, errs, removedIDs
}

func isDockerNetworkMissing(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such network") || (strings.Contains(msg, "network ") && strings.Contains(msg, " not found"))
}

func appsSwarmNetworkEncrypted(opts map[string]string) bool {
	val, ok := opts["encrypted"]
	return ok && !strings.EqualFold(val, "false") && val != "0"
}

// appsFindExactNetworkIDs returns full Docker network IDs whose exact Name matches name, avoiding
// Docker's hex ID-prefix ambiguity on short names such as "a", "db", or "cafe". Uses literal
// `name=<name>` (without regex anchors, which Moby 26.1.5 forwards literally to SwarmKit) and
// verifies exact equality on the returned Name field.
func appsFindExactNetworkIDs(ctx context.Context, name string, swarmOnly bool) ([]string, error) {
	args := []string{"network", "ls", "--no-trunc"}
	if swarmOnly {
		args = append(args, "--filter", "scope=swarm")
	}
	args = append(args, "--filter", "name="+name, "--format", "{{.ID}} {{.Name}}")
	out, err := appsDocker(ctx, nil, args...)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == name {
			ids = append(ids, fields[0])
		}
	}
	return ids, nil
}

func appsEnsureOneSwarmNetwork(fence appsMoveFence, n protocol.AppSwarmNetwork, knownDockerID string, lsSucceeded bool) (string, error) {
	ctx := fence.ctx
	var info appsSwarmNetworkInspect
	needCreate := false
	if knownDockerID != "" {
		if err := appsDockerJSON(ctx, &info, "network", "inspect", "--format", "{{json .}}", knownDockerID); err != nil {
			if isDockerNetworkMissing(err) {
				needCreate = true
			} else {
				return "", fmt.Errorf("could not inspect Docker Swarm network %s: %w", n.Name, err)
			}
		}
	} else if lsSucceeded {
		// Core-labelled listing succeeded and did not include n.ID: create directly rather than
		// inspecting by name (which fails with ambiguous ID-prefix errors on short hex names).
		needCreate = true
	} else {
		// Listing failed earlier; look up exact name or inspect by name before attempting create.
		err := appsDockerJSON(ctx, &info, "network", "inspect", "--format", "{{json .}}", n.Name)
		if err != nil {
			if isDockerNetworkMissing(err) {
				needCreate = true
			} else {
				return "", fmt.Errorf("could not inspect Docker Swarm network %s: %w", n.Name, err)
			}
		} else if info.Name != n.Name {
			needCreate = true
		}
	}
	if needCreate {
		if err := fence.check(); err != nil {
			return "", err
		}
		var verifyTarget string
		createOut, err := appsDocker(ctx, nil, appsSwarmNetworkCreateArgs(n)...)
		if err != nil {
			if !strings.Contains(strings.ToLower(err.Error()), "already exists") {
				return "", fmt.Errorf("could not create Docker Swarm network %s: %w", n.Name, err)
			}
			// Prefer Swarm-scope exact matches first so a same-named local bridge does not shadow
			// an existing Core-owned Swarm overlay, falling back to all scopes to surface conflicts.
			if exactIDs, lsExactErr := appsFindExactNetworkIDs(ctx, n.Name, true); lsExactErr == nil && len(exactIDs) > 0 {
				verifyTarget = exactIDs[0]
			} else if exactIDs, lsExactErr := appsFindExactNetworkIDs(ctx, n.Name, false); lsExactErr == nil && len(exactIDs) > 0 {
				verifyTarget = exactIDs[0]
			} else {
				verifyTarget = n.Name
			}
		} else {
			verifyTarget = cmp.Or(strings.TrimSpace(string(createOut)), n.Name)
		}
		info = appsSwarmNetworkInspect{}
		if err = appsDockerJSON(ctx, &info, "network", "inspect", "--format", "{{json .}}", verifyTarget); err != nil {
			return "", fmt.Errorf("could not verify Docker Swarm network %s after creating it: %w", n.Name, err)
		}
	}
	if info.Name != n.Name {
		return "", fmt.Errorf("Docker network inspect for %s matched unrelated network %s", n.Name, cmp.Or(info.Name, info.ID))
	}
	if info.Driver != "overlay" || info.Scope != "swarm" || !appsSwarmNetworkEncrypted(info.Options) {
		return "", fmt.Errorf("Docker network %s exists but is not an encrypted Swarm overlay", n.Name)
	}
	if owner := info.Labels[appSwarmNetworkLabel]; owner != n.ID || info.Labels["com.docker.stack.namespace"] != "" {
		return "", fmt.Errorf("Docker network %s exists but is not owned by this Nex network record", n.Name)
	}
	if info.Internal != n.Internal || info.Attachable != n.Attachable {
		return "", fmt.Errorf("Docker network %s does not match its recorded Nex settings", n.Name)
	}
	actualMTU := info.Options["com.docker.network.driver.mtu"]
	if n.MTU > 0 {
		if actualMTU != strconv.Itoa(n.MTU) {
			return "", fmt.Errorf("Docker network %s MTU does not match its recorded Nex setting (%d)", n.Name, n.MTU)
		}
	} else if actualMTU != "" {
		return "", fmt.Errorf("Docker network %s MTU (%s) does not match default Nex setting", n.Name, actualMTU)
	}
	if n.Subnet != "" {
		if !appsSwarmIPAMMatches(n, info.IPAM.Config) {
			return "", fmt.Errorf("Docker network %s IPAM does not match its recorded Nex subnet settings", n.Name)
		}
	}
	for k, v := range n.Labels {
		if actual, ok := info.Labels[k]; !ok || actual != v {
			return "", fmt.Errorf("Docker network %s label %s does not match its recorded Nex value", n.Name, k)
		}
	}
	return cmp.Or(info.ID, knownDockerID), nil
}

func appsSwarmIPAMMatches(n protocol.AppSwarmNetwork, configs []appsSwarmNetworkIPAMConfig) bool {
	wantSub, err := netip.ParsePrefix(n.Subnet)
	if err != nil {
		return false
	}
	for _, cfg := range configs {
		gotSub, err := netip.ParsePrefix(cfg.Subnet)
		if err != nil || gotSub != wantSub {
			continue
		}
		if n.Gateway != "" {
			wantGW, err1 := netip.ParseAddr(n.Gateway)
			gotGW, err2 := netip.ParseAddr(cfg.Gateway)
			if err1 != nil || err2 != nil || gotGW != wantGW {
				continue
			}
		}
		if n.IPRange != "" {
			wantRange, err1 := netip.ParsePrefix(n.IPRange)
			gotRange, err2 := netip.ParsePrefix(cfg.IPRange)
			if err1 != nil || err2 != nil || gotRange != wantRange {
				continue
			}
		}
		return true
	}
	return false
}

type appsSwarmNetworkRow struct {
	dockerID string
	name     string
	netID    string
	stackNS  string
}

// appsProbeSwarmNetworkList checks manager control before and after listing networks.
// Only SwarmKit's manager store sees the unattached, non-ingress probe, so its presence
// rules out Moby 26.1.5's silent fallback to local inventory.
func appsProbeSwarmNetworkList(fence appsMoveFence) ([]appsSwarmNetworkRow, error) {
	ctx := fence.ctx
	if err := fence.check(); err != nil {
		return nil, err
	}
	if nodeOut, nodeErr := appsDocker(ctx, nil, "node", "ls", "--format", "{{.ID}}"); nodeErr != nil || len(strings.Fields(string(nodeOut))) == 0 {
		return nil, fmt.Errorf("Swarm manager control is unavailable")
	}
	var probeBuf [8]byte
	if _, err := rand.Read(probeBuf[:]); err != nil {
		return nil, fmt.Errorf("generating Swarm inventory probe name: %w", err)
	}
	probeName := "nex-sweep-probe-" + hex.EncodeToString(probeBuf[:])
	probeOut, createErr := appsDocker(ctx, nil, "network", "create",
		"--driver", "overlay",
		"--scope", "swarm",
		"--opt", "encrypted",
		"--internal",
		"--label", appSwarmSweepProbeLabel+"=1",
		probeName,
	)
	if createErr != nil {
		return nil, fmt.Errorf("creating Swarm network inventory probe: %w", createErr)
	}
	probeID := strings.TrimSpace(string(probeOut))
	if probeID == "" {
		return nil, errors.New("Docker returned no ID for Swarm network inventory probe")
	}
	probeRemoved := false
	// Fence cancellation must not cancel cleanup. Later probes remove leftovers after a crash.
	defer func() {
		if !probeRemoved {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_, _ = appsDocker(cleanupCtx, nil, "network", "rm", probeID)
		}
	}()
	lsOut, lsErr := appsDocker(ctx, nil, "network", "ls", "--no-trunc", "--filter", "scope=swarm", "--format", "{{.ID}}\t{{.Name}}\t{{.Label \""+appSwarmNetworkLabel+"\"}}\t{{.Label \"com.docker.stack.namespace\"}}\t{{.Label \""+appSwarmSweepProbeLabel+"\"}}")
	if lsErr != nil {
		return nil, lsErr
	}
	var rows []appsSwarmNetworkRow
	var staleProbes []string
	sawProbe := false
	for _, line := range strings.Split(strings.TrimSpace(string(lsOut)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var dockerID, name, netID, stackNS, probeLabel string
		if strings.Contains(line, "\t") {
			parts := strings.Split(line, "\t")
			if len(parts) < 2 {
				continue
			}
			dockerID, name = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			if len(parts) >= 3 {
				netID = strings.TrimSpace(parts[2])
			}
			if len(parts) >= 4 {
				stackNS = strings.TrimSpace(parts[3])
			}
			if len(parts) >= 5 {
				probeLabel = strings.TrimSpace(parts[4])
			}
		} else {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			dockerID, name = fields[0], fields[1]
			if len(fields) >= 3 {
				netID = fields[2]
			}
			if len(fields) >= 4 {
				stackNS = fields[3]
			}
			if len(fields) >= 5 {
				probeLabel = fields[4]
			}
		}
		if dockerID == "" || name == "" {
			continue
		}
		if dockerID == probeID || name == probeName {
			sawProbe = true
			continue
		}
		if probeLabel != "" {
			staleProbes = append(staleProbes, dockerID)
			continue
		}
		rows = append(rows, appsSwarmNetworkRow{dockerID: dockerID, name: name, netID: netID, stackNS: stackNS})
	}
	if !sawProbe {
		return nil, errors.New("Docker network listing omitted the Swarm inventory probe; Swarm manager network inventory is unavailable")
	}
	for _, staleID := range staleProbes {
		if err := fence.check(); err != nil {
			return nil, err
		}
		if _, rmErr := appsDocker(ctx, nil, "network", "rm", staleID); rmErr != nil {
			return nil, fmt.Errorf("removing stale Swarm inventory probe %s: %w", staleID, rmErr)
		}
	}
	if err := fence.check(); err != nil {
		return nil, err
	}
	if _, rmErr := appsDocker(ctx, nil, "network", "rm", probeID); rmErr != nil {
		return nil, fmt.Errorf("removing Swarm network inventory probe %s: %w", probeName, rmErr)
	}
	probeRemoved = true
	if nodeOut, nodeErr := appsDocker(ctx, nil, "node", "ls", "--format", "{{.ID}}"); nodeErr != nil || len(strings.Fields(string(nodeOut))) == 0 {
		return nil, fmt.Errorf("Swarm manager control is unavailable")
	}
	return rows, nil
}

// appsSweepOrphanSwarmNetworks removes any leftover Core-labelled custom Swarm overlays from
// Docker using a probe-verified SwarmKit Raft inventory, fencing every deletion against master
// authority and current durable state.
func appsSweepOrphanSwarmNetworks(fence appsMoveFence, clearingRemovalIDs ...string) error {
	ctx := fence.ctx
	rows, err := appsProbeSwarmNetworkList(fence)
	if err != nil {
		return err
	}
	var orphans []appsSwarmNetworkRow
	for _, row := range rows {
		if row.netID == "" || row.stackNS != "" {
			continue
		}
		orphans = append(orphans, row)
	}
	if len(orphans) == 0 {
		return nil
	}
	refs, refErr := appsAllServiceNetworkRefs(ctx)
	if refErr != nil {
		return fmt.Errorf("could not inspect Swarm service rollback references: %w", refErr)
	}
	for _, o := range orphans {
		if refs[o.dockerID] || refs[o.name] {
			return fmt.Errorf("waiting for Swarm service rollback history to release Docker Swarm network %s", o.name)
		}
		if fence.store != nil {
			_, current, err := clusterApps(fence.store)
			if err != nil {
				return err
			}
			if slices.ContainsFunc(current.SwarmNetworks, func(n protocol.AppSwarmNetwork) bool { return n.ID == o.netID }) ||
				(!slices.Contains(clearingRemovalIDs, o.netID) &&
					slices.ContainsFunc(current.SwarmNetworkRemovals, func(n protocol.AppSwarmNetwork) bool { return n.ID == o.netID })) {
				continue
			}
		}
		if err := fence.check(); err != nil {
			return err
		}
		if _, rmErr := appsDocker(ctx, nil, "network", "rm", o.dockerID); rmErr != nil {
			return fmt.Errorf("could not remove orphaned Docker Swarm network %s: %w", o.name, rmErr)
		}
	}
	return nil
}

// appsSetEmptySwarmSwept persists ClusterApps.EmptySwarmSwept in replicated ClusterApps so an
// interrupted empty-cluster shutdown survives restarts and master transfers even after Swarm quorum
// drops. When swept is true, requires ready-member authority replica acknowledgement (including on
// retries where EmptySwarmSwept is already set locally) before stopping peer Swarm managers.
func appsSetEmptySwarmSwept(fence appsMoveFence, swept bool) error {
	if fence.store == nil || fence.membership.ClusterID == "" {
		return nil
	}
	if err := fence.check(); err != nil {
		return err
	}
	err := changeClusterApps(fence.ctx, fence.store, fence.membership.ClusterID, func(a *protocol.ClusterApps) error {
		if a.EmptySwarmSwept == swept {
			return errAppsUnchanged
		}
		a.EmptySwarmSwept = swept
		return nil
	})
	if err != nil && !errors.Is(err, errAppsUnchanged) {
		return err
	}
	if swept {
		if err := fence.check(); err != nil {
			return err
		}
		if err := pushRequiredAppsAuthorityReplicas(fence.ctx, fence.store, clusterMaintenanceReplicaPushTimeout); err != nil {
			return fmt.Errorf("could not replicate Swarm cleanup marker to cluster members before stopping Docker: %w", err)
		}
	}
	return nil
}

type appsSwarmManagerNode struct {
	id          string
	status      string
	unreachable bool
	tier        int // 0 = Unreachable, 1 = Reachable (non-Leader), 2 = Leader
}

func parseAppsSwarmManagers(nodes []appsSwarmNode) []appsSwarmManagerNode {
	var managers []appsSwarmManagerNode
	for _, n := range nodes {
		id := strings.TrimSpace(n.ID)
		status := strings.TrimSpace(n.ManagerStatus)
		if id == "" || status == "" {
			continue
		}
		reachable := strings.EqualFold(status, "leader") || strings.EqualFold(status, "reachable")
		unreachable := !reachable
		tier := 1
		if unreachable {
			tier = 0
		} else if strings.EqualFold(status, "leader") {
			tier = 2
		}
		managers = append(managers, appsSwarmManagerNode{
			id:          id,
			status:      status,
			unreachable: unreachable,
			tier:        tier,
		})
	}
	return managers
}

// appsDemotePeerManagersForShutdown preserves quorum by demoting unreachable managers
// first, then reachable followers. The leader goes last because leadership must transfer.
func appsDemotePeerManagersForShutdown(fence appsMoveFence, localNodeID string) error {
	if localNodeID == "" {
		return errors.New("local Docker Swarm manager reported no node identity")
	}
	nodes, err := appsDockerLines[appsSwarmNode](fence.ctx, "node", "ls", "--format", "{{json .}}")
	if err != nil {
		return err
	}
	managers := parseAppsSwarmManagers(nodes)
	totalManagers := len(managers)
	reachableManagers := 0
	localReachable := false
	var peerManagers []appsSwarmManagerNode
	for _, m := range managers {
		if !m.unreachable {
			reachableManagers++
		}
		if m.id == localNodeID {
			localReachable = !m.unreachable
			continue
		}
		peerManagers = append(peerManagers, m)
	}
	if !localReachable {
		return fmt.Errorf("local Docker Swarm node %s is not a reachable manager", localNodeID)
	}
	if len(peerManagers) == 0 {
		return nil
	}
	slices.SortFunc(peerManagers, func(a, b appsSwarmManagerNode) int {
		if c := cmp.Compare(a.tier, b.tier); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})
	// SwarmKit 26.1.5 removes Raft voters asynchronously. Demote one peer per call and
	// allow stops only once node ls confirms the local node is reachable and the sole manager.
	target := peerManagers[0]
	nextTotal := totalManagers - 1
	nextReachable := reachableManagers
	if !target.unreachable {
		nextReachable--
	}
	if nextTotal > 0 && nextReachable < nextTotal/2+1 {
		return fmt.Errorf("cannot demote peer Swarm manager %s without losing Raft quorum (%d/%d reachable)", target.id, nextReachable, nextTotal)
	}
	if err := fence.check(); err != nil {
		return err
	}
	if _, err := appsDocker(fence.ctx, nil, "node", "demote", target.id); err != nil {
		return fmt.Errorf("demoting peer Swarm manager %s before shutdown: %w", target.id, err)
	}
	afterNodes, err := appsDockerLines[appsSwarmNode](fence.ctx, "node", "ls", "--format", "{{json .}}")
	if err != nil {
		return fmt.Errorf("verifying peer Swarm manager %s stepped down: %w", target.id, err)
	}
	afterManagers := parseAppsSwarmManagers(afterNodes)
	afterLocalReachable := false
	for _, m := range afterManagers {
		if m.id != localNodeID {
			return fmt.Errorf("waiting for peer Swarm manager %s to finish stepping down before stopping Docker", m.id)
		}
		if !m.unreachable {
			afterLocalReachable = true
		}
	}
	if !afterLocalReachable {
		return fmt.Errorf("local Docker Swarm node %s is not confirmed as a reachable manager after demoting %s", localNodeID, target.id)
	}
	return nil
}
