// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Applications. The cluster master keeps the whole
// setting in ClusterMembership.Apps (cluster/peer.json), carried in the authority replica like
// the HA setting, so a promoted master and a fresh Controller recover every switch and application.
// The master's reconciler (apps_reconcile.go) makes the container nodes and
// the swarm match it; what it observes is reported, never stored.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/appcatalogue"
	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// errAppsUnchanged tells changeClusterApps that a command asks for what is already recorded: a
// retry that took effect, answered as success without a write.
var errAppsUnchanged = errors.New("unchanged")

// changeClusterApps applies change to the master's applications setting and saves it. Only the
// master changes it, and only while it may write cluster authority. A change that would not fit
// the replicated record is refused before it is saved.
func changeClusterApps(ctx context.Context, s *Store, clusterID string, change func(*protocol.ClusterApps) error) error {
	appsFilesChangeMu.Lock()
	defer appsFilesChangeMu.Unlock()
	load := func() (clusterPeerState, protocol.ClusterApps, error) {
		state, err := loadClusterPeer(s)
		if err != nil {
			return state, protocol.ClusterApps{}, err
		}
		if state.Membership.Valid() != nil || state.Membership.ClusterID != clusterID || state.Membership.MasterHostID != s.State.HostID {
			return state, protocol.ClusterApps{}, errors.New("only the cluster master may change this cluster's applications")
		}
		if err = clusterAuthorityWritable(state); err != nil {
			return state, protocol.ClusterApps{}, err
		}
		return state, copyClusterApps(state.Membership.Apps), nil
	}
	clusterPeerMu.Lock()
	_, before, err := load()
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	next := copyClusterApps(&before)
	if err = change(&next); err != nil {
		return err
	}
	maps.DeleteFunc(next.OperationApps, func(op, _ string) bool { return !slices.Contains(next.Operations, op) })
	// A removed application installed again, by reinstall or by a restore that recreates it, is no
	// longer kept: a recreate only once its hold ends, so one that rolls back leaves the record.
	next.Kept = slices.DeleteFunc(next.Kept, func(k protocol.AppKept) bool {
		app, installed := next.Application(k.Application.ID)
		return installed && app.BackupHold == nil
	})
	currentMembership, e := Membership(s)
	if e != nil {
		return e
	}
	swarmNetworksCheck := appsHasSwarmNetworks(&next) && (!appsHasSwarmNetworks(&before) || len(next.SwarmNetworks) > len(before.SwarmNetworks))
	if swarmNetworksCheck {
		allowPoweredOff := !appsHasExplicitSwarmNetworks(&next) && !appsHasExplicitSwarmNetworks(&before)
		if e = appsSwarmNetworksMembersFor(ctx, s, currentMembership, allowPoweredOff); e != nil {
			return e
		}
		if e = reserveLocalAppSwarmNetworks(ctx); e != nil {
			return e
		}
	}
	if slices.ContainsFunc(next.Applications, func(app protocol.Application) bool {
		previous, _ := before.Application(app.ID)
		return appsNetworkPolicyChanged(app.Settings, previous.Settings)
	}) {
		if e = reserveLocalAppNetworkPolicy(ctx); e != nil {
			return e
		}
	}
	proposed := currentMembership
	proposed.Apps = &next
	// Only a change to an application's devices is checked on its hosts: moves and their
	// undo must not depend on a destination answering.
	if slices.ContainsFunc(next.Applications, func(app protocol.Application) bool {
		previous, _ := before.Application(app.ID)
		return !sameAppsJSON(previous.Settings.Hardware, app.Settings.Hardware)
	}) {
		e = appHardwareCheck(ctx, s, currentMembership, proposed)
	} else {
		e = validateAppHardware(proposed)
	}
	if e != nil {
		return e
	}
	for _, app := range next.Applications {
		if len(appHardwareMappings(proposed, app)) == 0 {
			continue
		}
		previous, exists := before.Application(app.ID)
		if !exists || !sameAppsJSON(previous.Settings, app.Settings) || !sameAppsJSON(before.Hosts, next.Hosts) {
			if e = appHardwareReachCheck(proposed, app, appspec.Reach(app.Settings, appsFacts(s, proposed, next, app.ID))); e != nil {
				return e
			}
		}
	}
	next.Generation = before.Generation + 1
	// Kept records are a convenience: the oldest is forgotten, its folders left in place, before
	// a change is refused for want of room.
	var forgotten []string
	for err = appsReplicaFits(s, next); err != nil; err = appsReplicaFits(s, next) {
		id, ok := appsForgetOldestKept(&next)
		if !ok {
			break
		}
		forgotten = append(forgotten, id)
	}
	if err != nil {
		return err
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if err := appsFilesSealChanges(ctx, s, peer.Membership, before, next); err != nil {
		return err
	}
	clusterPeerMu.Lock()
	state, current, err := load()
	if err == nil && !sameAppsJSON(current, before) {
		err = errors.New("the applications setting changed at the same time; try again")
	}
	if err == nil && swarmNetworksCheck && state.Membership.Generation != currentMembership.Generation {
		err = errors.New("cluster membership changed at the same time; try again")
	}
	if err == nil {
		proposed := state.Membership
		proposed.Apps = &next
		err = validateAppHardware(proposed)
	}
	if err == nil {
		state.Membership.Apps = &next
		err = saveClusterPeer(s, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if len(forgotten) > 0 {
		log.Printf("applications: the record was full, so it no longer keeps the removed applications %s; their folders are left in place", strings.Join(forgotten, ", "))
	}
	_ = PushClusterAuthorityReplicas(ctx, s, clusterMaintenanceReplicaPushTimeout)
	return nil
}

// appsReplicaFits refuses applications the cluster's replicated record has no room for. It builds
// the replica, which takes the peer lock itself.
func appsReplicaFits(s *Store, next protocol.ClusterApps) error {
	replica, _, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return err
	}
	replica.Membership.Apps = &next
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM) != nil {
		return errors.New("the cluster's replicated record has no room for this; remove applications or shorten their files")
	}
	return nil
}

func copyClusterApps(a *protocol.ClusterApps) protocol.ClusterApps {
	var out protocol.ClusterApps
	if a == nil {
		return out
	}
	b, _ := json.Marshal(a)
	_ = json.Unmarshal(b, &out)
	return out
}

func sameAppsJSON(a, b any) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(x) == string(y)
}

// clusterApps is the master's current applications setting.
func clusterApps(s *Store) (protocol.ClusterMembership, protocol.ClusterApps, error) {
	membership, err := Membership(s)
	if err != nil {
		return membership, protocol.ClusterApps{}, err
	}
	return membership, copyClusterApps(membership.Apps), nil
}

// ExecuteApps runs one applications command on the cluster master.
func ExecuteApps(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if !slices.Contains(protocol.AppsCommandKinds, cmd.Kind) || cmd.Apps == nil || !protocol.ValidSnapshotOperationID(cmd.OperationID) {
		result.Error = "invalid applications command"
		return result
	}
	v := *cmd.Apps
	if cmd.Kind == protocol.AppInstallKind {
		exact := v.Source.Kind == protocol.AppSourceCatalogueExact
		if exact != (v.CatalogueDigest != "") {
			result.Error = "This catalogue install request is missing its package source or checksum."
			return result
		}
		if exact {
			v.Source.Kind = protocol.AppSourceCatalogue
		}
	}
	if err := v.Valid(cmd.Kind); err != nil {
		result.Error = err.Error()
		return result
	}
	var change func(*protocol.ClusterApps) error
	// appID is the application the command acts on, recorded in OperationApps.
	appID := v.AppID
	switch cmd.Kind {
	case protocol.AppsHostKind:
		membership, err := Membership(s)
		if err != nil {
			result.Error = err.Error()
			return result
		}
		if member, ok := clusterMemberByID(membership, v.HostID); !ok || member.Status == "ejected" {
			result.Error = "no such host in this cluster"
			return result
		}
		change = func(a *protocol.ClusterApps) error {
			if a.HostEnabled(v.HostID) == v.Enabled {
				return errAppsUnchanged
			}
			if a.Generation != v.ExpectedGeneration {
				return errAppsGenerationChanged
			}
			if a.Hosts == nil {
				a.Hosts = map[string]protocol.AppsHost{}
			}
			a.Hosts[v.HostID] = protocol.AppsHost{Enabled: v.Enabled}
			return nil
		}
	case protocol.AppInstallKind:
		change = func(a *protocol.ClusterApps) error {
			if err := appsInstall(ctx, s, a, v); err != nil {
				return err
			}
			appID = a.Applications[len(a.Applications)-1].ID
			return nil
		}
	case protocol.AppUpdateKind:
		change = func(a *protocol.ClusterApps) error { return appsUpdate(ctx, s, a, v) }
	case protocol.AppPowerKind:
		change = func(a *protocol.ClusterApps) error {
			return appsEdit(a, v.AppID, func(app *protocol.Application) error {
				switch v.Action {
				case protocol.AppPowerStart:
					app.Desired = protocol.AppRunning
				case protocol.AppPowerStop:
					app.Desired = protocol.AppStopped
				case protocol.AppPowerRestart:
					if app.Desired != protocol.AppRunning {
						return errors.New("start the application before restarting it")
					}
					app.RestartRevision = app.Revision + 1
				}
				return nil
			})
		}
	case protocol.AppClearKeptKind:
		change = func(a *protocol.ClusterApps) error { return appsForget(a, v) }
	case protocol.AppRemoveKind:
		change = func(a *protocol.ClusterApps) error {
			i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == v.AppID })
			if i < 0 {
				if slices.ContainsFunc(a.Removals, func(r protocol.AppRemoval) bool { return r.Application.ID == v.AppID }) {
					return errAppsUnchanged
				}
				return errors.New("no such installed application")
			}
			if a.Applications[i].Moving() {
				return errAppsMoving
			}
			if a.Applications[i].BackupHold != nil {
				return errAppBackupHeld
			}
			a.Removals = append(a.Removals, protocol.AppRemoval{Application: a.Applications[i], DeleteData: v.DeleteData})
			if !v.DeleteData {
				kept := a.Applications[i]
				kept.PreviousDNSName = ""
				kept.PreviousSwarmNetworks = nil
				kept.StopPending = false
				a.Kept = append(a.Kept, protocol.AppKept{Application: kept, RemovedAt: time.Now().UTC()})
				for len(a.Kept) > protocol.AppMaxKept {
					if _, ok := appsForgetOldestKept(a); !ok {
						break
					}
				}
			}
			a.Applications = slices.Delete(a.Applications, i, i+1)
			return nil
		}
	case protocol.AppMoveKind:
		change = func(a *protocol.ClusterApps) error { return appsMove(s, a, v) }
	case protocol.AppRebalanceKind:
		if err := appsRebalance(ctx, s, cmd.OperationID, v); err != nil {
			result.Error = err.Error()
			return result
		}
		// Swarm carries the rebalance out; the record only notes the operation.
		change = func(*protocol.ClusterApps) error { return nil }
	case protocol.AppReinstallKind:
		change = func(a *protocol.ClusterApps) error { return appsReinstall(ctx, s, a, v) }
	case protocol.AppsRegistryKind:
		change = func(a *protocol.ClusterApps) error { return appsSetRegistry(a, v) }
	case protocol.AppsRegistryRemoveKind:
		change = func(a *protocol.ClusterApps) error { return appsRemoveRegistry(a, v) }
	case protocol.AppsSwarmNetworkCreateKind:
		change = func(a *protocol.ClusterApps) error { return appsCreateSwarmNetwork(ctx, s, a, v) }
	case protocol.AppsSwarmNetworkRemoveKind:
		change = func(a *protocol.ClusterApps) error { return appsRemoveSwarmNetwork(a, v) }
	}
	err := changeClusterApps(ctx, s, v.ClusterID, func(a *protocol.ClusterApps) error {
		if slices.Contains(a.Operations, cmd.OperationID) {
			return errAppsUnchanged
		}
		if err := change(a); err != nil {
			return err
		}
		a.Operations = append(a.Operations, cmd.OperationID)
		if extra := len(a.Operations) - protocol.AppRecentOperations; extra > 0 {
			a.Operations = slices.Delete(a.Operations, 0, extra)
		}
		if appID != "" {
			if a.OperationApps == nil {
				a.OperationApps = map[string]string{}
			}
			a.OperationApps[cmd.OperationID] = appID
		}
		return nil
	})
	if err != nil && !errors.Is(err, errAppsUnchanged) {
		result.Error = err.Error()
		return result
	}
	result.Status = "succeeded"
	appsWake()
	return result
}

// errAppsMoving refuses a change while the master moves the application, which it does from the
// record as it stands.
var errAppsMoving = errors.New("the application is moving to another host; try again when the move has finished")

// appsEdit changes one application and moves it to its next revision. A change made after a move
// ended clears what the record says about that move. Nothing changes it while a move or a backup
// hold has it.
func appsEdit(a *protocol.ClusterApps, id string, edit func(*protocol.Application) error) error {
	i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == id })
	if i < 0 {
		return errors.New("no such application")
	}
	app := &a.Applications[i]
	if app.Moving() {
		return errAppsMoving
	}
	if app.BackupHold != nil {
		return errAppBackupHeld
	}
	before := *app
	if err := edit(app); err != nil {
		return err
	}
	if sameAppsJSON(before, *app) {
		return errAppsUnchanged
	}
	if app.Move == before.Move {
		app.Move = nil
	}
	app.Revision++
	app.UpdatedAt = time.Now().UTC()
	return nil
}

// appsForgetOldestKept forgets the oldest kept record, its folders left in place, but never one
// whose application is installed: only a held recreate is both, and its rollback keeps the record.
func appsForgetOldestKept(a *protocol.ClusterApps) (string, bool) {
	i := slices.IndexFunc(a.Kept, func(k protocol.AppKept) bool {
		_, installed := a.Application(k.Application.ID)
		return !installed
	})
	if i < 0 {
		return "", false
	}
	id := a.Kept[i].Application.ID
	a.Kept = slices.Delete(a.Kept, i, i+1)
	return id, true
}

// Reinstallation preserves the ID. A held restore can even retain both records.
func appsForget(a *protocol.ClusterApps, v protocol.AppsCommand) error {
	removing := slices.ContainsFunc(a.Removals, func(r protocol.AppRemoval) bool { return r.Application.ID == v.AppID })
	i := slices.IndexFunc(a.Kept, func(k protocol.AppKept) bool { return k.Application.ID == v.AppID })
	if _, installed := a.Application(v.AppID); installed || i < 0 || !a.Kept[i].RemovedAt.Equal(v.ExpectedRemovedAt) {
		return errors.New("the removed application has changed; refresh the list and try again")
	}
	if removing {
		return errAppsRemoving
	}
	if v.DeleteData {
		a.Removals = append(a.Removals, protocol.AppRemoval{Application: a.Kept[i].Application, DeleteData: true})
	}
	a.Kept = slices.Delete(a.Kept, i, i+1)
	return nil
}

var errAppsRemoving = errors.New("the application is still being removed; try again when it is gone")

// appsReinstall installs a removed application again from its kept record with the same ID, so it
// finds its folders as it left them: a catalogue application at the catalogue's current version, a
// custom one from its kept file, with new settings when given. changeClusterApps then forgets the
// kept record.
func appsReinstall(ctx context.Context, s *Store, a *protocol.ClusterApps, v protocol.AppsCommand) error {
	i := slices.IndexFunc(a.Kept, func(k protocol.AppKept) bool { return k.Application.ID == v.AppID })
	switch {
	case i < 0:
		return errors.New("no removed application with kept data has this ID")
	case slices.ContainsFunc(a.Applications, func(x protocol.Application) bool { return x.ID == v.AppID }):
		return errAppBackupHeld
	case slices.ContainsFunc(a.Removals, func(r protocol.AppRemoval) bool { return r.Application.ID == v.AppID }):
		return errAppsRemoving
	case len(a.Applications) >= protocol.AppMaxApplications:
		return fmt.Errorf("a cluster runs at most %d applications", protocol.AppMaxApplications)
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	app := a.Kept[i].Application
	var pkg appspec.Package
	if app.Source.Kind == protocol.AppSourceCatalogue {
		var raw appcatalogue.RawApp
		if raw, pkg, err = appsCataloguePackage(s, app.Source.CatalogueID, app.Source.AppID, ""); err != nil {
			return err
		}
		if raw.Digest != app.Source.Digest {
			app.Compose, app.Source.Digest, app.Source.Version, app.Digests = raw.Manifest, raw.Digest, pkg.Version, nil
		}
	} else if pkg, err = appsParseExisting(app.Compose); err != nil {
		return err
	}
	if !pkg.RunsOn(runtime.GOARCH) {
		return errors.New(appsArchitectureProblem(pkg))
	}
	previous := app.Settings
	if v.Settings != nil {
		app.Settings = appsKeepPasswords(pkg, previous.Answers, appsKeepSwarmNetworks(v.SwarmNetworksSet, v.Settings.PrimaryNetwork, appsKeepNetworkPolicy(*v.Settings, previous), previous))
		// It comes back onto its kept folders, and onto their host when they are on one; only a folder
		// its package added since is chosen afresh.
		app.Settings.Storage, app.Settings.Advanced.Mounts = previous.Storage, previous.Advanced.Mounts
		for _, st := range v.Settings.Storage {
			if !slices.ContainsFunc(previous.Storage, func(p protocol.AppStorage) bool { return p.Variable == st.Variable }) {
				app.Settings.Storage = append(app.Settings.Storage, st)
			}
		}
		onHost := func(st protocol.AppStorage) bool { return st.Target == protocol.AppStorageHost }
		if slices.ContainsFunc(previous.Storage, onHost) || slices.ContainsFunc(previous.Advanced.Mounts, func(m protocol.AppMount) bool { return onHost(m.Storage) }) {
			app.Settings.HostIDs = previous.HostIDs
		}
	}
	if !pkg.Scalable {
		app.Settings.Copies = 1
	}
	if problem := appsMainLANProblem(app.Settings, previous); problem != "" {
		return errors.New(problem)
	}
	// Its stack and addresses went with the removal; Core deploys it and leases addresses afresh.
	app.Desired, app.Revision, app.UpdatedAt = protocol.AppRunning, app.Revision+1, time.Now().UTC()
	app.DeployedRevision, app.RestartRevision, app.Move, app.Leases = 0, 0, nil, nil
	app.PreviousDNSName, app.PreviousSwarmNetworks, app.StopPending, app.LastHostIDs = "", nil, false, nil
	facts := appsFacts(s, membership, *a, app.ID)
	if len(app.Settings.HostIDs) == 0 {
		facts.Online = appsProbeHostOnline(ctx, s, membership, *a)
	}
	if err = appsAdmitExisting(pkg, &app, facts, appsConnectionPeers(*a), previous.Answers, app.Settings.Overrides == previous.Overrides); err != nil {
		return err
	}
	a.Applications = append(a.Applications, app)
	return nil
}

// appsRebalance spreads a running application's copies across its hosts again. Swarm places a copy
// only when it starts, so each service that runs several copies and starts a new copy before
// stopping the old one is replaced copy by copy with a forced update; nothing goes offline, and
// Swarm finishes the update if the master restarts. A retry that took effect forces nothing. An
// operator's request (one with an operation) needs writable cluster authority and copies the last
// observation found uneven, so it never forces a replacement that has nowhere better to go.
func appsRebalance(ctx context.Context, s *Store, operationID string, v protocol.AppsCommand) error {
	membership, a, err := clusterApps(s)
	if err != nil {
		return err
	}
	if membership.ClusterID != v.ClusterID || membership.MasterHostID != s.State.HostID {
		return errors.New("only the cluster master may change this cluster's applications")
	}
	if slices.Contains(a.Operations, operationID) {
		return nil
	}
	app, ok := a.Application(v.AppID)
	switch {
	case !ok:
		return errors.New("no such application")
	case app.Moving():
		return errAppsMoving
	case app.BackupHold != nil:
		return errAppBackupHeld
	case app.Desired != protocol.AppRunning:
		return errors.New("start the application before rebalancing it")
	case app.DeployedRevision != app.Revision:
		return errors.New("the application is still being deployed; try again when it runs")
	}
	seen := appsPrevious()
	if seen.ClusterID != v.ClusterID || !seen.Orchestration {
		return errors.New("copies cannot be moved while the applications control is not available")
	}
	// A forced update would restart a service Swarm rolled back on its old version and clear the
	// mark of that rollback, so nothing is moved while the application reports a problem.
	if seen.Apps[app.ID].Error != "" {
		return errors.New("the application reports a problem; resolve it before moving its copies")
	}
	if operationID != "" {
		clusterPeerMu.Lock()
		peer, err := loadClusterPeer(s)
		clusterPeerMu.Unlock()
		if err == nil {
			err = clusterAuthorityWritable(peer)
		}
		if err != nil {
			return err
		}
		if !seen.Apps[app.ID].Rebalance {
			return errors.New("its copies are already spread as evenly as its hosts allow")
		}
	}
	out, err := appsDocker(ctx, nil, "stack", "services", "--format", "{{.Name}}", app.StackName())
	if err != nil {
		return err
	}
	var services []appsServiceInspect
	if names := strings.Fields(string(out)); len(names) > 0 {
		if services, err = appsDockerLines[appsServiceInspect](ctx, append([]string{"service", "inspect", "--format", appsServiceInspectFormat}, names...)...); err != nil {
			return err
		}
	}
	// Swarm may have rolled back or paused an update since the last observation.
	for _, svc := range services {
		if u := svc.UpdateStatus; u != nil && (u.State == "rollback_started" || u.State == "rollback_completed" || u.State == "paused" || u.State == "rollback_paused") {
			return errors.New("Swarm rolled back or paused an update of the application; resolve it before moving its copies")
		}
	}
	var moved bool
	for _, svc := range services {
		spec := svc.Spec
		if spec.Mode.Replicated == nil || spec.Mode.Replicated.Replicas < 2 || spec.UpdateConfig == nil || spec.UpdateConfig.Order != "start-first" {
			continue
		}
		if _, err = appsDocker(ctx, nil, "service", "update", "--force", "--detach", spec.Name); err != nil {
			return err
		}
		moved = true
	}
	if !moved {
		return errors.New("only copies that start before the old one stops can be moved without an outage, and this application has none")
	}
	return nil
}
