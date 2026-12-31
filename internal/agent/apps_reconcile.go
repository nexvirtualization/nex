// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The master starts Swarm if needed and manages it through its local Docker socket.
// Enabled peers join and bind their share folders. The master labels nodes and keeps
// one manager below three hosts or three otherwise, always including itself.
// Disabled hosts must drain and step down as managers before Docker stops.
//
// Each pass deploys revisions ahead of Swarm, finishes removals and reports observations
// through appsReportFor. Observations live in memory, so a promoted master rebuilds them
// from the recorded settings and the state it finds on the hosts.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var (
	appsTick   = 15 * time.Second
	appsWakeCh = make(chan struct{}, 1)
	// appsPassMu serialises passes.
	appsPassMu sync.Mutex

	appsSeenMu sync.Mutex
	appsSeen   appsObservation
	// appsLocalDockerEnabled reports from host-local disk state whether Core left Docker enabled on
	// this host, surviving agent restarts without touching Docker when nothing was ever installed.
	appsLocalDockerEnabled = vmhost.AppsHostEnabled
	// appsLocalSwarmSwept / appsMarkLocalSwarmSwept persist completion of this host's empty-cluster
	// Swarm overlay sweep and sole-voter check before stopping peers, so retries, restarts, and
	// interrupted final stops finish cleanly without repeating the sweep.
	appsLocalSwarmSwept          = vmhost.AppsHostSwarmSwept
	appsMarkLocalSwarmSwept      = vmhost.MarkAppsHostSwarmSwept
	appsLocalDockerUnitsInactive = vmhost.AppsDockerUnitsInactive
	appsLeaveSwarm               = vmhost.LeaveAppsSwarm
	appsEmptySwarmSwept          bool
	// appsRendered is the digest of the file last deployed per application, so a change of the
	// hosts it may use is deployed although its revision did not move. It is forgotten when the
	// swarm changes, so a new swarm gets every application again.
	appsRendered = map[string]string{}
	// appsPrimaryDeployed is the dedicated primary address each application was last deployed
	// with, "" once its stack was taken down waiting for that network. Unknown after a restart.
	appsPrimaryDeployed = map[string]string{}
	// appsStaleStackNetworks tracks applications whose stale stack-owned network cleanup failed or
	// remained pinned by SwarmKit rollback PreviousSpec so cleanup retries on subsequent passes
	// even after the last custom Swarm overlay is removed, without polling in steady state.
	appsStaleStackNetworks = map[string]bool{}
	// appsCutoverStopPending tracks applications whose external->internal cutover tore down an old
	// stack and still needs host stop confirmation before replacement deployment.
	appsCutoverStopPending = map[string]bool{}
	// appsRestarted is the restart revision whose copies were last replaced, per application.
	appsRestarted = map[string]uint64{}
	// appsSwarmID is the swarm appsRendered describes.
	appsSwarmID string
	// appsNoControl counts passes in a row in which the master's Docker was in a swarm without a
	// working majority and no other host could make it a manager.
	appsNoControl int

	// What appsObserve learns from Swarm's task history across passes; a restarted master learns it
	// again from the history Swarm keeps. appsEvents (under appsSeenMu) are each application's
	// newest events; appsNoted the task endings and restarts already made events; appsSlots each
	// copy's place with the copy last seen there and how many copies before it failed.
	appsEvents = map[string][]protocol.AppEvent{}
	appsNoted  = map[string]bool{}
	appsSlots  = map[string]appsSlot{}
)

type appsSlot struct {
	task     string
	restarts int
}

// appsNoControlPasses is how many such passes (about two minutes) before the master rebuilds the
// swarm from its records.
const appsNoControlPasses = 8

// appsObservation is what the master saw in its newest pass.
type appsObservation struct {
	ObservedAt            time.Time // pass start; old observations must not present IPs as fresh
	ClusterID             string
	Hosts                 map[string]protocol.AppsHostEngine // by host ID
	Managers              map[string]bool                    // host IDs whose node is a manager
	Hostnames             map[string]string                  // swarm node hostname to host ID
	Available             map[string]bool                    // host IDs switched on whose node is ready
	Memory                map[string]int64                   // host ID to the memory its swarm node reports, in bytes
	Orchestration         bool
	Observed              bool // the pass read what runs and where, or nothing is installed
	SharedNetworkReady    bool
	Detail                string
	SwarmNetworksReady    map[string]bool
	SwarmNetworkDockerIDs map[string]string
	SwarmNetworkErrors    map[string]string
	Apps                  map[string]appsSeenApp // by application ID
	// StacksRemoved are removed applications whose stack Core confirmed gone in this pass.
	StacksRemoved map[string]bool
	// Reserved are the ports Swarm last confirmed each application, installed or still being
	// removed, publishes. One a pass could not inspect keeps the previous pass's, so a failed
	// inspection never frees a port Swarm may still hold.
	Reserved map[string][]protocol.AppPublishedPort
}

// mergeReserved adds the previous pass's reservation of appID to what this pass confirmed, for a
// stack whose listing may lag the ports it still holds (a removal until it is confirmed gone).
// listed, when not nil, keeps out the previous ports of services Swarm still lists, whose ports this
// pass confirmed.
func (seen *appsObservation) mergeReserved(previous appsObservation, appID string, listed []string) {
	if _, confirmed := seen.Reserved[appID]; !confirmed {
		return
	}
	for _, p := range previous.Reserved[appID] {
		if !slices.Contains(seen.Reserved[appID], p) && !slices.Contains(listed, p.Service) {
			seen.Reserved[appID] = append(seen.Reserved[appID], p)
		}
	}
}

func (seen *appsObservation) reserve(appID string, ports []protocol.AppPublishedPort) {
	if seen.Reserved == nil {
		seen.Reserved = map[string][]protocol.AppPublishedPort{}
	}
	seen.Reserved[appID] = slices.Clone(ports)
}

// carryReserved keeps the previous pass's reservations of the applications given that this pass
// could not confirm.
func (seen *appsObservation) carryReserved(previous appsObservation, apps protocol.ClusterApps) {
	if previous.ClusterID != seen.ClusterID {
		return
	}
	ids := make([]string, 0, len(apps.Applications)+len(apps.Removals))
	for _, app := range apps.Applications {
		ids = append(ids, app.ID)
	}
	for _, removal := range apps.Removals {
		ids = append(ids, removal.Application.ID)
		id := removal.Application.ID
		// A stack confirmed gone stays gone, though this pass did not get as far as confirming it.
		if previous.StacksRemoved[id] && !seen.StacksRemoved[id] {
			if seen.StacksRemoved == nil {
				seen.StacksRemoved = map[string]bool{}
			}
			seen.StacksRemoved[id] = true
		}
		seen.mergeReserved(previous, id, nil)
	}
	// An application Swarm is updating keeps what it held besides what Swarm shows now, old tasks
	// still holding the previous version's ports; one whose pass went wrong, its stack perhaps
	// coming down part by part, keeps the ports of the services Swarm no longer lists.
	for _, app := range apps.Applications {
		if v := seen.Apps[app.ID]; v.Updating {
			seen.mergeReserved(previous, app.ID, nil)
		} else if v.Error != "" {
			seen.mergeReserved(previous, app.ID, v.Services)
		}
	}
	for _, id := range ids {
		if _, confirmed := seen.Reserved[id]; !confirmed {
			if ports, ok := previous.Reserved[id]; ok {
				seen.reserve(id, ports)
			}
		}
	}
}

type appsSeenApp struct {
	Running, Wanted     int
	Hosts               []string
	Copies              []protocol.AppCopy
	Error               string
	PublishedPorts      []protocol.AppPublishedPort
	PublishedPortsKnown bool
	PublishedPortsError string
	// Updating says Swarm is part way through an update or rollback of one of its services, whose
	// old tasks can still hold the ports the previous version published. Services are the services
	// Swarm lists for it.
	Updating bool
	Services []string
	// HeldStopped is the backup or restore whose hold every host confirmed stopped in this pass.
	HeldStopped string
	// Rebalance says a service of several copies that update start-first has them spread
	// unevenly over the hosts they may use.
	Rebalance bool
}

// appsPlan is what a pass derives for the applications' network attachments.
type appsPlan struct {
	facts   appspec.ClusterFacts
	atts    map[string][]appsAttachment // by application ID
	holders map[string]string           // the host holding each application's automatic addresses
}

// HostEnsurer reaches a host's applications engine: this host's directly, a member's over the
// peer API.
type HostEnsurer interface {
	EnsureHost(ctx context.Context, s *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error)
}

// appsWake asks for a pass now, after a command changed the setting.
func appsWake() {
	select {
	case appsWakeCh <- struct{}{}:
	default:
	}
}

// RunApps advances the master's applications until ctx ends. On a member a pass does nothing.
func RunApps(ctx context.Context, s *Store, hosts HostEnsurer) {
	defer appsFetchWork.Wait()
	ticker := time.NewTicker(appsTick)
	defer ticker.Stop()
	for {
		appsPass(ctx, s, hosts)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-appsWakeCh:
		}
	}
}

func appsPrevious() appsObservation {
	appsSeenMu.Lock()
	defer appsSeenMu.Unlock()
	return appsSeen
}

func appsPass(ctx context.Context, s *Store, ensurer HostEnsurer) {
	appsPassMu.Lock()
	defer appsPassMu.Unlock()
	if err := reconcileAppRuntimeConsumers(ctx, s.dir); err != nil {
		log.Printf("applications: local runtime reconciliation: %v", err)
	}
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		appsEmptySwarmSwept = false
		// What this host saw as master goes stale under another; should it become master again it
		// reads Swarm afresh.
		appsSeenMu.Lock()
		appsSeen = appsObservation{}
		appsSeenMu.Unlock()
		return
	}
	apps := sweepAppBackupHolds(ctx, s, copyClusterApps(membership.Apps))
	resumeAppRestores(ctx, s)
	appsMovePrune(s, apps)
	previous := appsPrevious()
	seen := appsObservation{ObservedAt: time.Now(), ClusterID: membership.ClusterID, Hosts: map[string]protocol.AppsHostEngine{}, Managers: map[string]bool{}, Hostnames: map[string]string{}, Apps: map[string]appsSeenApp{}}
	defer func() {
		seen.carryReserved(previous, apps)
		appsSeenMu.Lock()
		appsSeen = seen
		appsSeenMu.Unlock()
	}()
	appsRefreshCataloguesSoon(ctx, s)
	master := s.State.HostID
	hosts := appsMemberHosts(membership)
	if len(apps.Applications) == 0 && len(apps.Removals) == 0 && len(apps.SwarmNetworks) == 0 && len(apps.SwarmNetworkRemovals) == 0 {
		seen.Observed = true
		// After a restart, host.json and EmptySwarmSwept can reveal an interrupted shutdown.
		// Skip ejected and stopped hosts, and leave Docker alone if nothing was running.
		prevMaster := previous.Hosts[master]
		diskEnabled := appsLocalDockerEnabled()
		masterRunning := prevMaster.State == protocol.AppNodeReady || prevMaster.State == protocol.AppNodeCreating || diskEnabled
		stopHosts := map[string]bool{}
		for _, h := range hosts {
			p, ok := previous.Hosts[h]
			if ok && p.State == protocol.AppNodeStopped {
				seen.Hosts[h] = p
				continue
			}
			if ok && p.State != "" && p.State != protocol.AppNodeNone {
				stopHosts[h] = true
			} else if (masterRunning && diskEnabled) || (apps.EmptySwarmSwept && h != master) {
				stopHosts[h] = true
			}
		}
		if masterRunning {
			stopHosts[master] = true
		}
		if !masterRunning && len(stopHosts) == 0 && !apps.EmptySwarmSwept {
			appsEmptySwarmSwept = false
			seen.Detail = "Nothing is installed yet."
			return
		}
		work, cancel := appsMoveContext(ctx, s, membership)
		defer cancel()
		stopFence := appsMoveFence{work, s, membership}
		deferShutdown := func(detail, masterErr string) {
			for _, h := range hosts {
				if _, set := seen.Hosts[h]; set {
					continue
				}
				if p, ok := previous.Hosts[h]; ok {
					seen.Hosts[h] = p
				}
			}
			if cur, ok := seen.Hosts[master]; !ok || cur.State == protocol.AppNodeUnknown {
				seen.Hosts[master] = protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: masterErr}
			}
			seen.Detail = detail
		}
		localSwept := appsLocalSwarmSwept()
		alreadySwept := apps.EmptySwarmSwept || appsEmptySwarmSwept || localSwept
		hasPeerStops := len(stopHosts) > 1 || (len(stopHosts) == 1 && !stopHosts[master])
		if masterRunning {
			// Sweep Core-labelled overlays and demote peer managers while Swarm still has quorum.
			info, err := appsLocalSwarm(work)
			if err != nil {
				// A crash can interrupt the final stop before host.json is saved. Require
				// a local sweep record and both Docker units inactive to finish without Swarm.
				if !localSwept || !appsLocalDockerUnitsInactive(work) {
					deferShutdown("Waiting to check Docker Swarm networks before stopping Docker: "+err.Error(), err.Error())
					return
				}
			} else {
				switch {
				case info.LocalNodeState == "active" && info.ControlAvailable && info.Cluster != nil:
					if !alreadySwept {
						if sweepErr := appsSweepOrphanSwarmNetworks(stopFence); sweepErr != nil {
							deferShutdown("Waiting to clean up Docker Swarm networks before stopping Docker: "+sweepErr.Error(), sweepErr.Error())
							return
						}
					}
					if demoteErr := appsDemotePeerManagersForShutdown(stopFence, info.NodeID); demoteErr != nil {
						deferShutdown("Waiting to step down peer Docker Swarm managers before stopping Docker: "+demoteErr.Error(), demoteErr.Error())
						return
					}
				case info.LocalNodeState == "inactive" && (alreadySwept || !hasPeerStops):
					// Local Docker is not in any Swarm (e.g. failed initial swarm init on this host,
					// or sweep already completed).
				default:
					msg := fmt.Sprintf("Swarm manager state is %s (control_available=%t)", cmp.Or(info.LocalNodeState, "unknown"), info.ControlAvailable)
					deferShutdown("Waiting for Docker Swarm control before stopping Docker: "+msg, msg)
					return
				}
			}
			if !alreadySwept {
				// Replicate EmptySwarmSwept only if custom networks already require state_format 13.
				// Use host.json alone for older members or fallback slots to preserve rollback.
				if localAppSwarmNetworksReserved() {
					if err := appsSetEmptySwarmSwept(stopFence, true); err != nil {
						if !isAppSwarmNetworksIncompatible(err) {
							deferShutdown("Waiting to record Docker Swarm cleanup before stopping Docker: "+err.Error(), err.Error())
							return
						}
					} else {
						apps.EmptySwarmSwept = true
					}
				}
				if err := appsMarkLocalSwarmSwept(); err != nil {
					deferShutdown("Waiting to record Docker Swarm cleanup before stopping Docker: "+err.Error(), err.Error())
					return
				}
				appsEmptySwarmSwept = true
			} else if apps.EmptySwarmSwept && !appsEmptySwarmSwept {
				// On retry or after restart where EmptySwarmSwept is already set locally, ensure
				// ready members acknowledged the replica before stopping peers.
				if err := appsSetEmptySwarmSwept(stopFence, true); err != nil && !isAppSwarmNetworksIncompatible(err) {
					deferShutdown("Waiting to replicate Docker Swarm cleanup before stopping Docker: "+err.Error(), err.Error())
					return
				}
				if !appsLocalSwarmSwept() {
					if err := appsMarkLocalSwarmSwept(); err != nil {
						deferShutdown("Waiting to record Docker Swarm cleanup before stopping Docker: "+err.Error(), err.Error())
						return
					}
				}
				appsEmptySwarmSwept = true
			}
		} else if !alreadySwept && hasPeerStops {
			deferShutdown("Waiting for Docker Swarm control before stopping Docker: local Docker is not running", "local Docker is not running")
			return
		}
		seen.Detail = "Nothing is installed yet."
		// Recheck authority before each stop. Retry failed or unknown stops until every peer
		// reports AppNodeStopped or the operator confirms power-off. Stop the master last,
		// clearing its Docker setting but keeping Swarm on disk for the next install.
		allMembersStopped := true
		var peerStopErr string
		for _, h := range slices.Sorted(maps.Keys(stopHosts)) {
			if h == master {
				continue
			}
			if err := stopFence.check(); err != nil {
				seen.Hosts[h] = protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: err.Error()}
				allMembersStopped = false
				if peerStopErr == "" {
					peerStopErr = err.Error()
				}
				continue
			}
			engine, err := ensurer.EnsureHost(work, s, h, protocol.AppsHostRequest{Enabled: false})
			if err != nil {
				if clusterHostPoweredOff(s, h) {
					seen.Hosts[h] = protocol.AppsHostEngine{State: protocol.AppNodeStopped}
					continue
				}
				engine = protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: err.Error()}
			}
			seen.Hosts[h] = engine
			if engine.State != protocol.AppNodeStopped {
				allMembersStopped = false
				if peerStopErr == "" && engine.Error != "" {
					peerStopErr = engine.Error
				}
			}
		}
		if !allMembersStopped && peerStopErr != "" {
			seen.Detail = "Waiting for cluster hosts to stop Docker: " + peerStopErr
		}
		masterStopped := !stopHosts[master]
		if stopHosts[master] {
			if !allMembersStopped {
				if p, ok := previous.Hosts[master]; ok {
					seen.Hosts[master] = p
				} else {
					seen.Hosts[master] = protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: "waiting for member hosts to stop Docker"}
				}
			} else if err := stopFence.check(); err != nil {
				seen.Hosts[master] = protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: err.Error()}
			} else {
				engine, err := ensurer.EnsureHost(work, s, master, protocol.AppsHostRequest{Enabled: false})
				if err != nil {
					engine = protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: err.Error()}
				} else if engine.State == protocol.AppNodeStopped {
					masterStopped = true
					appsEmptySwarmSwept = false
				}
				seen.Hosts[master] = engine
			}
		}
		if allMembersStopped && masterStopped && apps.EmptySwarmSwept {
			if err := appsSetEmptySwarmSwept(stopFence, false); err == nil {
				appsEmptySwarmSwept = false
			}
		}
		return
	}
	appsEmptySwarmSwept = false
	if apps.EmptySwarmSwept {
		_ = appsSetEmptySwarmSwept(appsMoveFence{ctx, s, membership}, false)
	}
	hasApps := len(apps.Applications) > 0 || len(apps.Removals) > 0
	withdraw := func() {
		if !hasApps {
			return
		}
		work, cancel := appsMoveContext(ctx, s, membership)
		defer cancel()
		if err := appsWithdrawPublishedPorts(appsMoveFence{work, s, membership}, apps); err != nil {
			if seen.Detail != "" {
				seen.Detail += " "
			}
			seen.Detail += "Could not withdraw application host ports: " + err.Error()
		}
	}
	withdrawOnExistingManager := func() {
		if !hasApps {
			return
		}
		info, err := appsLocalSwarm(ctx)
		if err == nil && info.LocalNodeState == "active" && info.ControlAvailable && info.Cluster != nil {
			withdraw()
		}
	}
	if hasApps {
		if err = appsConnectionNamespaceError(protocol.ClusterApps{Applications: apps.Applications, SwarmNetworks: apps.SwarmNetworks}); err != nil {
			seen.Detail = err.Error()
			withdrawOnExistingManager()
			return
		}
	}
	addresses := appsAddresses(membership)
	requests := map[string]protocol.AppsHostRequest{}
	var directories map[string]string
	var plan appsPlan
	var regs map[string]protocol.NetworkRegistration
	if hasApps {
		directories, err = appsShareDirectories(s)
		if err != nil {
			// Hosts keep their binds until the master can read its shares again.
			seen.Detail = err.Error()
			withdrawOnExistingManager()
			return
		}
		plan = appsPlan{facts: appsFacts(s, membership, apps, ""), atts: map[string][]appsAttachment{}, holders: map[string]string{}}
		_, regs = appsLANNetworks(s, membership)
		for _, app := range apps.Applications {
			plan.atts[app.ID] = appsAttachments(app, regs)
			plan.holders[app.ID] = appsLeaseHolder(app, plan.facts, previous, master)
		}
	}
	for _, h := range hosts {
		if apps.HostEnabled(h) {
			req := protocol.AppsHostRequest{Enabled: true, Advertise: addresses[h]}
			if hasApps {
				req.Binds = appsBindsFor(apps, directories, h)
				req.LAN, req.Links, req.Leases = true, appsLinksFor(plan.atts, apps, plan.facts, h, master), appsLeasesFor(plan, apps, h)
			}
			requests[h] = req
		}
	}

	// The master's Docker runs while the cluster has applications or custom Swarm networks, even
	// with its own switch off: it holds the control. Switched off, it runs no copies and binds no
	// folders.
	masterReq, ok := requests[master]
	if !ok {
		masterReq = protocol.AppsHostRequest{Enabled: true, Advertise: addresses[master]}
		if hasApps {
			masterReq.LAN, masterReq.Leases = true, appsLeasesFor(plan, apps, master)
		}
	}
	engine, err := ensurer.EnsureHost(ctx, s, master, masterReq)
	if err != nil {
		engine = protocol.AppsHostEngine{State: protocol.AppNodeFailed, Error: err.Error()}
	}
	seen.Hosts[master] = engine
	swarmID, err := appsMasterSwarm(ctx, s, ensurer, hosts, apps, requests, addresses, &seen)
	if err != nil {
		seen.Detail = err.Error()
		return
	}
	if swarmID != appsSwarmID {
		appsSwarmID = swarmID
		clear(appsRendered)
		clear(appsPrimaryDeployed)
		clear(appsStaleStackNetworks)
		clear(appsCutoverStopPending)
		clear(appsRestarted)
	}
	// Withdraw publications an application no longer allows before a missing lease or a storage fence can block deployment.
	withdraw()
	token, err := appsDocker(ctx, nil, "swarm", "join-token", "-q", "worker")
	if err != nil {
		seen.Detail = "Could not read the swarm's join token: " + err.Error()
		return
	}
	join := &protocol.AppsJoin{Token: strings.TrimSpace(string(token)), Manager: net.JoinHostPort(addresses[master], "2377")}
	hasPolicy := appsHasNetworkPolicy(&apps)
	policyOK := map[string]bool{master: true}
	if hasPolicy {
		policyOK = appsProbePolicyMembers(ctx, s, membership)
	}
	type answer struct {
		hostID string
		engine protocol.AppsHostEngine
	}
	answers := make(chan answer)
	asked := 0
	for _, h := range hosts {
		req, on := requests[h]
		if h == master || !on {
			continue
		}
		if !hasPolicy || policyOK[h] {
			req.Join, req.SwarmID = join, swarmID
		}
		requests[h] = req
		asked++
		// Hosts answer at once, but a silent host must not hold up the others.
		go func() {
			engine, err := ensurer.EnsureHost(ctx, s, h, req)
			if err != nil {
				engine = protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: err.Error()}
			}
			answers <- answer{h, engine}
		}()
	}
	for range asked {
		a := <-answers
		seen.Hosts[a.hostID] = a.engine
	}
	stoppable := map[string]bool{}
	if err = appsTendSwarmPolicy(ctx, s, hosts, apps, swarmID, hasPolicy, policyOK, stoppable, &seen); err != nil {
		seen.Detail = err.Error()
		return
	}
	if hasApps {
		if err = appsEnsureSharedNetwork(ctx); err != nil {
			seen.Detail = err.Error()
			return
		}
		seen.SharedNetworkReady = true
	}
	var removedSwarmIDs []string
	seen.SwarmNetworksReady, seen.SwarmNetworkDockerIDs, seen.SwarmNetworkErrors, removedSwarmIDs = appsEnsureSwarmNetworks(appsMoveFence{ctx, s, membership}, apps.SwarmNetworks, apps.SwarmNetworkRemovals)
	if len(removedSwarmIDs) > 0 {
		markSwept := false
		if _, cur, curErr := clusterApps(s); curErr == nil &&
			len(cur.Applications) == 0 && len(cur.Removals) == 0 && len(cur.SwarmNetworks) == 0 &&
			!slices.ContainsFunc(cur.SwarmNetworkRemovals, func(r protocol.AppSwarmNetwork) bool {
				return !slices.Contains(removedSwarmIDs, r.ID)
			}) {
			// Removing the last standalone Swarm network empties durable ClusterApps; sweep any
			// leftover Core-labelled overlays (including any ID in removedSwarmIDs that reappeared
			// after a transient listing blip) and atomically record EmptySwarmSwept when clearing
			// SwarmNetworkRemovals so a master transfer to a Docker-disabled host before the next
			// pass cannot lose shutdown intent and strand Docker on the former master.
			if err := appsSweepOrphanSwarmNetworks(appsMoveFence{ctx, s, membership}, removedSwarmIDs...); err != nil {
				log.Printf("applications: sweeping orphan Swarm overlays before clearing last network removal: %v", err)
				seen.Detail = "Waiting to clean up Docker Swarm networks before finishing removal: " + err.Error()
				if seen.SwarmNetworkErrors == nil {
					seen.SwarmNetworkErrors = map[string]string{}
				}
				for _, id := range removedSwarmIDs {
					seen.SwarmNetworkErrors[id] = err.Error()
				}
				removedSwarmIDs = nil
			} else {
				markSwept = true
			}
		}
		if len(removedSwarmIDs) > 0 {
			appsFinishSwarmNetworkRemovals(ctx, s, membership.ClusterID, removedSwarmIDs, markSwept)
		}
	}
	for _, h := range hosts {
		if h == master || apps.HostEnabled(h) {
			continue
		}
		// Docker stops on a switched-off host once the swarm has drained it and it no longer
		// manages. Keep its engine status until then, but not its unrefreshed network facts.
		if p, ok := previous.Hosts[h]; ok && p.State == protocol.AppNodeReady && !stoppable[h] {
			if p.ContainerNetworks != nil {
				p.ContainerNetworks = nil
				p.ContainerNetworksError = "Container network observation is stale."
			}
			seen.Hosts[h] = p
			continue
		}
		engine, err := ensurer.EnsureHost(ctx, s, h, protocol.AppsHostRequest{Enabled: false})
		if err != nil {
			engine = protocol.AppsHostEngine{State: protocol.AppNodeUnknown, Error: err.Error()}
		}
		seen.Hosts[h] = engine
	}
	seen.Orchestration = true
	seen.Observed = !hasApps
	if !hasApps {
		return
	}
	appsCheckImagesSoon(membership.ClusterID, apps, appsImagesEvery)
	// Each new or lost automatic address is recorded before the deploys below use it.
	apps, moved := appsRecordLeases(ctx, s, membership.ClusterID, apps, plan, &seen)
	for _, app := range apps.Applications {
		plan.atts[app.ID] = appsAttachments(app, regs)
	}
	for _, removal := range apps.Removals {
		if err := appsFilesReconcileFence(ctx, s, membership, protocol.ClusterApps{Generation: apps.Generation, Removals: []protocol.AppRemoval{removal}}); err != nil {
			seen.Detail = err.Error()
			continue
		}
		if err := appsFinishRemoval(ctx, s, ensurer, hosts, requests, removal, &seen); err != nil {
			log.Printf("applications: removing %s: %v", removal.Application.ID, err)
			continue
		}
		delete(appsRendered, removal.Application.ID)
		delete(appsStaleStackNetworks, removal.Application.ID)
		delete(appsCutoverStopPending, removal.Application.ID)
		delete(appsRestarted, removal.Application.ID)
		emptiesCluster := false
		if _, cur, curErr := clusterApps(s); curErr == nil &&
			len(cur.Applications) == 0 && len(cur.SwarmNetworks) == 0 && len(cur.SwarmNetworkRemovals) == 0 &&
			len(cur.Removals) == 1 && cur.Removals[0].Application.ID == removal.Application.ID {
			emptiesCluster = true
		}
		markAppRemovalSwept := false
		if emptiesCluster && localAppSwarmNetworksReserved() {
			if sweepErr := appsSweepOrphanSwarmNetworks(appsMoveFence{ctx, s, membership}); sweepErr != nil {
				log.Printf("applications: sweeping orphan Swarm overlays before clearing last app removal: %v", sweepErr)
				seen.Detail = "Waiting to clean up Docker Swarm networks before finishing removal: " + sweepErr.Error()
				continue
			}
			markAppRemovalSwept = true
		}
		clearRemoval := func(setSwept bool) error {
			return changeClusterApps(ctx, s, membership.ClusterID, func(a *protocol.ClusterApps) error {
				i := slices.IndexFunc(a.Removals, func(r protocol.AppRemoval) bool { return r.Application.ID == removal.Application.ID })
				if i < 0 {
					return errAppsUnchanged
				}
				a.Removals = slices.Delete(a.Removals, i, i+1)
				if setSwept && len(a.Applications) == 0 && len(a.Removals) == 0 && len(a.SwarmNetworks) == 0 && len(a.SwarmNetworkRemovals) == 0 {
					a.EmptySwarmSwept = true
				}
				return nil
			})
		}
		clearedErr := clearRemoval(markAppRemovalSwept)
		if clearedErr != nil && markAppRemovalSwept {
			if isAppSwarmNetworksIncompatible(clearedErr) {
				clearedErr = clearRemoval(false)
			} else {
				log.Printf("applications: recording Docker Swarm cleanup before clearing last app removal: %v", clearedErr)
				seen.Detail = "Waiting to record Docker Swarm cleanup before finishing removal: " + clearedErr.Error()
				continue
			}
		}
		if clearedErr == nil && emptiesCluster {
			appsWake()
		}
	}
	// A removal that succeeded above is deliberately still in this pass's snapshot, so its alias
	// stays unavailable until the next pass. A removal that failed must keep blocking it.
	if err = appsConnectionNamespaceError(apps); err != nil {
		seen.Detail = err.Error()
		return
	}
	var enabled []string
	for _, h := range hosts {
		if apps.HostEnabled(h) {
			enabled = append(enabled, h)
		}
	}
	filesFenced := map[string]bool{}
	present, err := appsLANPresent(ctx)
	if err != nil {
		seen.Detail = "Could not read the applications' networks: " + err.Error()
		return
	}
	appHardwareCleanup(ctx, s, membership, seen)
	for _, app := range apps.Applications {
		atts := plan.atts[app.ID]
		if app.BackupHold != nil {
			// A backup or restore holds it stopped, and reads its folders once the hosts confirm it;
			// Desired stays as the operator set it, and it is deployed again once the hold ends.
			v := appsSeenApp{HeldStopped: app.BackupHold.OperationID}
			if err := appsMoveStopped(appsMoveFence{ctx, s, membership}, ensurer, app, "", hosts, requests); err != nil {
				v = appsSeenApp{Error: err.Error()}
			}
			seen.Apps[app.ID] = v
			continue
		}
		if app.Moving() && app.Move.Phase == protocol.AppMovePrecopy {
			// It keeps running as deployed while it copies ahead: the move's revision would restart it.
			continue
		}
		if appsMoveHolds(app) || moved[app.ID] || app.DeployedRevision == 0 && appsAwaitsLease(atts) {
			continue // Starting, until each automatic address has its first lease and its hosts know it
		}
		// Never deployed without its primary, which would send its traffic through the host. A
		// lease that kept its address and only lost its gateway leaves an unchanged revision in
		// place. An outdated revision comes down so pending changes (including port removal) do
		// not leave the old policy running. Losing the address also brings the stack down. It is
		// deployed again once a lease with a gateway returns.
		if app.Desired == protocol.AppRunning && appsAwaitsPrimary(app, atts) {
			deployed, known := appsPrimaryDeployed[app.ID]
			if address := appsAddressOn(app, app.Settings.PrimaryNetwork); (app.DeployedRevision != app.Revision || address == "" || address != deployed) && (!known || deployed != "") {
				if err := appsStackRemove(ctx, app.StackName()); err != nil {
					seen.Apps[app.ID] = appsSeenApp{Error: err.Error()}
					continue
				}
				delete(appsRendered, app.ID)
				appsPrimaryDeployed[app.ID] = ""
			}
			continue
		}
		if err := appsFilesReconcileFence(ctx, s, membership, protocol.ClusterApps{Generation: apps.Generation, Applications: []protocol.Application{app}}); err != nil {
			seen.Apps[app.ID] = appsSeenApp{Error: err.Error()}
			continue
		}
		filesFenced[app.ID] = true
		moveCtx, cancelMove := appsMoveContext(ctx, s, membership)
		moveFence := appsMoveFence{moveCtx, s, membership}
		if moveFence.check() != nil {
			cancelMove()
			continue
		}
		lan, reach := appsLANRender(app, atts, plan.facts)
		if block := appsSwarmNetworkBlock(app, seen.SwarmNetworkErrors); block != "" && app.Desired == protocol.AppRunning {
			// When tightening an application from external egress onto an internal primary Swarm
			// network, persist Application.StopPending in replicated ClusterApps, tear down the
			// outdated non-internal stack, and confirm hosts stopped so old external egress does not
			// stay running while the new internal network fails. Already-isolated stacks (and
			// transient inspection errors) stay untouched and report the block.
			if app.DeployedRevision != app.Revision && appsPrimarySwarmInternal(app, apps.SwarmNetworks) {
				hasExt, _, extErr := appsStackHasExternalNetwork(moveCtx, app.StackName(), lan)
				if extErr != nil {
					seen.Apps[app.ID] = appsSeenApp{Error: block + " " + extErr.Error()}
					cancelMove()
					continue
				}
				if hasExt || appsIsStopPending(s, app) {
					stopErr := moveFence.check()
					if stopErr == nil {
						stopErr = appsSetStopPending(moveFence, app.ID, true)
					}
					if stopErr == nil {
						stopErr = appsStackRemoveFenced(moveFence, app.StackName())
					}
					if stopErr == nil {
						for _, host := range hosts {
							if stopErr = appsConfirmHostStopped(moveFence, ensurer, host, app.StackName(), requests, seen); stopErr != nil {
								break
							}
						}
					}
					if stopErr == nil {
						stopErr = appsSetStopPending(moveFence, app.ID, false)
					}
					if stopErr != nil {
						seen.Apps[app.ID] = appsSeenApp{Error: block + " " + stopErr.Error()}
						cancelMove()
						continue
					}
					delete(appsRendered, app.ID)
				}
			}
			seen.Apps[app.ID] = appsSeenApp{Error: block}
			cancelMove()
			continue
		}
		err := appsEnsureLANNetworks(moveCtx, atts, present)
		if err == nil && app.Moving() {
			err = moveFence.check()
		}
		if err == nil {
			err = appsDeployWithNames(moveFence, ensurer, hosts, requests, app, appspec.RenderInput{
				Hosts:                 enabled,
				LAN:                   lan,
				Reach:                 reach,
				SwarmNetworks:         apps.SwarmNetworks,
				SwarmNetworkDockerIDs: seen.SwarmNetworkDockerIDs,
			}, seen)
		}
		if err != nil {
			seen.Apps[app.ID] = appsSeenApp{Error: err.Error()}
			cancelMove()
			continue
		}
		if app.Moving() && moveFence.check() != nil {
			cancelMove()
			continue
		}
		// Once Swarm runs it on its current networks, the ones it left go.
		if err := appsRemoveLANNetworks(moveCtx, app, atts, present); err != nil {
			log.Printf("applications: removing old networks of %s: %v", app.ID, err)
		}
		cancelMove()
	}
	appsObserve(ctx, apps, &seen)
	appsRecordLastHosts(ctx, s, membership.ClusterID, apps, seen)
	appsRebalanceReturned(ctx, s, apps, previous, &seen)
	for _, app := range apps.Applications {
		if app.Moving() {
			if !filesFenced[app.ID] {
				if err := appsFilesReconcileFence(ctx, s, membership, protocol.ClusterApps{Generation: apps.Generation, Applications: []protocol.Application{app}}); err != nil {
					seen.Apps[app.ID] = appsSeenApp{Error: err.Error()}
					continue
				}
			}
			appsAdvanceMove(ctx, s, ensurer, membership, app, hosts, requests, &seen)
		}
	}
}

// appsConnectionNamespaceError catches records written before connection-name admission existed,
// as well as any damaged replica. A previous name may overlap an active current name while an
// operator repairs such a record: deploying the renamed app resolves that overlap, and admission
// keeps the name reserved meanwhile. A removal's aliases still block an active current name until
// teardown finishes because the removed service may answer either one.
func appsConnectionNamespaceError(a protocol.ClusterApps) error {
	owners := map[string]string{}
	for _, app := range a.Applications {
		name := protocol.AppDNSName(app.Settings.Name)
		if other, ok := owners[name]; ok && other != app.ID {
			return fmt.Errorf("more than one application uses connection name %s; rename one before applications can run", name)
		}
		owners[name] = app.ID
	}
	for _, removal := range a.Removals {
		for _, name := range []string{protocol.AppDNSName(removal.Application.Settings.Name), removal.Application.PreviousDNSName} {
			if other, ok := owners[name]; name != "" && ok && other != removal.Application.ID {
				return fmt.Errorf("more than one application uses connection name %s; wait for removal to finish or rename the installed application", name)
			}
		}
	}
	peers := appsConnectionPeers(a)
	for _, app := range a.Applications {
		if problems := appsSwarmAliasProblems(app, "", peers, a.SwarmNetworks); len(problems) > 0 {
			return errors.New(problems[0])
		}
	}
	return nil
}

func appsFinishSwarmNetworkRemovals(ctx context.Context, s *Store, clusterID string, removedIDs []string, markSwept bool) {
	err := changeClusterApps(ctx, s, clusterID, func(a *protocol.ClusterApps) error {
		before := len(a.SwarmNetworkRemovals)
		a.SwarmNetworkRemovals = slices.DeleteFunc(a.SwarmNetworkRemovals, func(r protocol.AppSwarmNetwork) bool {
			return slices.Contains(removedIDs, r.ID)
		})
		if len(a.SwarmNetworkRemovals) == before {
			return errAppsUnchanged
		}
		if markSwept && len(a.Applications) == 0 && len(a.Removals) == 0 && len(a.SwarmNetworks) == 0 && len(a.SwarmNetworkRemovals) == 0 {
			a.EmptySwarmSwept = true
		}
		return nil
	})
	if err == nil {
		appsWake()
	}
}

// appsAddresses is each host's management address, from the peer origin the master records for
// it. Swarm needs an address, so a name is resolved; a host without one is left out.
func appsAddresses(m protocol.ClusterMembership) map[string]string {
	out := map[string]string{}
	for _, member := range m.Members {
		u, err := url.Parse(member.PeerOrigin)
		if err != nil || u.Hostname() == "" {
			continue
		}
		if net.ParseIP(u.Hostname()) != nil {
			out[member.HostID] = u.Hostname()
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip", u.Hostname())
		cancel()
		if err == nil && len(ips) > 0 {
			slices.SortFunc(ips, func(a, b net.IP) int { return boolOrder(a.To4() == nil, b.To4() == nil) })
			out[member.HostID] = ips[0].String()
		}
	}
	return out
}

// appsLocalSwarm reads the master's own swarm state.
func appsLocalSwarm(ctx context.Context) (vmhost.SwarmInfo, error) {
	var i vmhost.SwarmInfo
	err := appsDockerJSON(ctx, &i, "info", "--format", "{{json .Swarm}}")
	return i, err
}

// appsProbePolicyMembers asks non-master members concurrently whether they answer. An unreachable
// member is left out, so it neither joins the swarm nor gains nex.policy=1 until it answers.
func appsProbePolicyMembers(ctx context.Context, s *Store, membership protocol.ClusterMembership) map[string]bool {
	ok := map[string]bool{s.State.HostID: true}
	var members []protocol.ClusterMember
	for _, m := range membership.Members {
		if m.Status != "ejected" && m.HostID != s.State.HostID {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		return ok
	}
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range members {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if appsMemberReachable(probeCtx, s, m) {
				mu.Lock()
				ok[m.HostID] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return ok
}

func appsSwarmEver(s *Store) bool {
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return true
	}
	return state.AppsSwarmEver
}

func appsMarkSwarmEver(s *Store) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.AppsSwarmEver {
		return err
	}
	state.AppsSwarmEver = true
	return saveClusterPeer(s, state)
}

func appsHasPriorDeploy(apps protocol.ClusterApps) bool {
	if len(apps.Removals) > 0 || len(apps.Kept) > 0 {
		return true
	}
	return slices.ContainsFunc(apps.Applications, func(app protocol.Application) bool {
		return app.DeployedRevision > 0
	})
}

// appsMasterSwarm makes the master's Docker a manager with control of the cluster's swarm and
// returns the swarm's ID. With no swarm anywhere it starts one; in a swarm it is promoted by a
// manager host; when no manager survives for appsNoControlPasses passes it rebuilds the swarm, and
// Core deploys every application into it again.
func appsMasterSwarm(ctx context.Context, s *Store, ensurer HostEnsurer, hosts []string, apps protocol.ClusterApps, requests map[string]protocol.AppsHostRequest, addresses map[string]string, seen *appsObservation) (string, error) {
	master := s.State.HostID
	address := addresses[master]
	if address == "" {
		return "", errors.New("The cluster master has no recorded management address.")
	}
	info, err := appsLocalSwarm(ctx)
	if err != nil {
		return "", errors.New("Starting Docker on the cluster master.")
	}
	// Docker calls any manager ControlAvailable, even one that lost its majority; only a swarm
	// with a leader can tell it the swarm's ID.
	if info.LocalNodeState == "active" && info.ControlAvailable && info.Cluster != nil && info.Cluster.ID != "" {
		appsNoControl = 0
		_ = appsMarkSwarmEver(s)
		seen.Managers[master] = true
		return info.Cluster.ID, nil
	}
	// Ask the other hosts that are on: one that manages may hand the master a manager token (when
	// the master is in no swarm) or promote it (when it is a worker).
	reached, others, inSwarm := 0, 0, false
	for _, h := range hosts {
		req, on := requests[h]
		if h == master || !on {
			continue
		}
		others++
		req.ManagerToken = info.LocalNodeState == "inactive"
		if info.LocalNodeState == "active" && info.NodeID != "" {
			req.Promote = []string{info.NodeID}
		}
		engine, err := ensurer.EnsureHost(ctx, s, h, req)
		if err != nil {
			continue
		}
		reached++
		inSwarm = inSwarm || engine.SwarmID != ""
		if !engine.Manager {
			continue
		}
		if engine.ManagerToken != "" && addresses[h] != "" {
			if err = appsMarkSwarmEver(s); err != nil {
				return "", err
			}
			if _, err = appsDocker(ctx, nil, "swarm", "join", "--token", engine.ManagerToken, "--advertise-addr", address, "--listen-addr", net.JoinHostPort(address, "2377"), net.JoinHostPort(addresses[h], "2377")); err != nil {
				return "", fmt.Errorf("could not join the applications swarm: %w", err)
			}
		}
		return "", errors.New("Making the cluster master a manager of the applications swarm.")
	}
	// No manager answered. A fresh cluster's first install initializes immediately even when a
	// member is offline; once a Swarm has existed, keep the silent-host recovery wait.
	freshFirstInstall := info.LocalNodeState == "inactive" && !inSwarm && !appsSwarmEver(s) && !appsHasPriorDeploy(apps)
	if !freshFirstInstall && (info.LocalNodeState != "inactive" || inSwarm || reached < others) {
		wait := appsNoControlPasses
		if reached < others {
			wait *= 5
		}
		if appsNoControl++; appsNoControl < wait {
			return "", errors.New("The applications control is not available: too few of its manager hosts answer. Running applications keep running.")
		}
	}
	appsNoControl = 0
	if err = appsMarkSwarmEver(s); err != nil {
		return "", err
	}
	if info.LocalNodeState == "active" {
		// A manager keeps the swarm's record and can restart it alone; a worker leaves and starts
		// a new one.
		if _, err = appsDocker(ctx, nil, "swarm", "init", "--force-new-cluster", "--advertise-addr", address, "--listen-addr", net.JoinHostPort(address, "2377")); err == nil {
			return "", errors.New("Restarting the applications control from the cluster master.")
		}
		if _, err = appsDocker(ctx, nil, "swarm", "leave", "--force"); err != nil {
			return "", err
		}
	} else if info.LocalNodeState != "inactive" {
		return "", fmt.Errorf("The cluster master's Docker is %s.", info.LocalNodeState)
	}
	if _, err = appsDocker(ctx, nil, "swarm", "init", "--advertise-addr", address, "--listen-addr", net.JoinHostPort(address, "2377"),
		"--data-path-port", vmhost.SwarmDataPathPort, "--default-addr-pool", vmhost.SwarmAddressPool); err != nil {
		return "", fmt.Errorf("could not start the applications control: %w", err)
	}
	return "", errors.New("Started the applications control.")
}

func boolOrder(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	}
	return -1
}

func mapValues[K comparable, V any](m map[K]V) []V {
	out := make([]V, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func appsMemberHosts(m protocol.ClusterMembership) []string {
	var hosts []string
	for _, member := range m.Members {
		if member.Status != "ejected" {
			hosts = append(hosts, member.HostID)
		}
	}
	slices.Sort(hosts)
	return hosts
}

// appsStorages lists an application's storage and extra folders.
func appsStorages(app protocol.Application) []protocol.AppStorage {
	out := append([]protocol.AppStorage{}, app.Settings.Storage...)
	for _, m := range app.Settings.Advanced.Mounts {
		out = append(out, m.Storage)
	}
	return out
}

// appsShareDirectories maps each cluster share to its registered directory. Application folders are
// paths beneath it: the folder Storage → Browse files lists, and where Nex keeps its own folders.
// A share missing from an incomplete read is not a removed share, so that is an error.
func appsShareDirectories(s *Store) (map[string]string, error) {
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil, errors.New("the cluster master's storage registrations are unavailable")
	}
	out := map[string]string{}
	for _, st := range storage {
		switch {
		case st.Source.NFS != nil:
			out[st.ID] = st.Source.NFS.Directory
		case st.Source.SMB != nil:
			out[st.ID] = st.Source.SMB.Directory
		}
	}
	return out, nil
}

// appsBindsFor lists the share folders hostID binds: every application folder on a share, for each
// application allowed on that host. A folder on a share the master does not know stays unbound, so
// its app does not start rather than write somewhere else.
func appsBindsFor(apps protocol.ClusterApps, directories map[string]string, hostID string) []protocol.AppsBind {
	var out []protocol.AppsBind
	for _, app := range apps.Applications {
		// A held application's folders are unbound until the hold ends: a restore swaps a share folder,
		// and a bind keeps the folder it was made on, so the swapped one is bound again only after.
		if len(app.Settings.HostIDs) > 0 && !slices.Contains(app.Settings.HostIDs, hostID) || app.BackupHold != nil {
			continue
		}
		for _, st := range appsStorages(app) {
			directory, known := directories[st.Target]
			if st.Target == protocol.AppStorageHost || !known {
				continue
			}
			out = append(out, protocol.AppsBind{Name: appspec.StorageBindName(app.ID, st), StorageID: st.Target, Directory: directory, Path: appsSharePath(app, st)})
		}
	}
	return out
}

// appsSharePath is the folder an application's storage uses on its share: the operator's own
// folder, or the one Core makes.
func appsSharePath(app protocol.Application, st protocol.AppStorage) string {
	if st.Path != "" {
		return st.Path
	}
	return protocol.NexShareAppsDir + "/" + app.Folder + "/" + st.Variable
}

type appsSwarmNode struct {
	ID            string
	Hostname      string
	Status        string
	Availability  string
	ManagerStatus string
}

func appsDockerJSON(ctx context.Context, out any, args ...string) error {
	b, err := appsDocker(ctx, nil, args...)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// appsDockerLines decodes a command that prints one JSON value per line.
func appsDockerLines[T any](ctx context.Context, args ...string) ([]T, error) {
	b, err := appsDocker(ctx, nil, args...)
	if err != nil {
		return nil, err
	}
	return appsJSONLines[T](b)
}

// appsJSONLines decodes docker output of one JSON value a line.
func appsJSONLines[T any](b []byte) ([]T, error) {
	var out []T
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// appsTendSwarm labels every host's node, keeps hosts that are on active and drains those that are
// off (the master included, which stays a manager), removes the old identity of a rebuilt host,
// keeps the manager rule and takes the manager role from switched-off hosts once a host that is on
// holds it. stoppable receives the switched-off hosts whose Docker may stop.
func appsTendSwarm(ctx context.Context, s *Store, hosts []string, apps protocol.ClusterApps, swarmID string, stoppable map[string]bool, seen *appsObservation) error {
	return appsTendSwarmPolicy(ctx, s, hosts, apps, swarmID, false, nil, stoppable, seen)
}

func appsTendSwarmPolicy(ctx context.Context, s *Store, hosts []string, apps protocol.ClusterApps, swarmID string, hasPolicy bool, policyOK map[string]bool, stoppable map[string]bool, seen *appsObservation) error {
	master := s.State.HostID
	current := map[string]string{} // swarm node ID to host ID, for hosts in this swarm now
	for h, e := range seen.Hosts {
		if e.NodeID != "" && e.SwarmID == swarmID {
			current[e.NodeID] = h
		}
	}
	nodes, err := appsDockerLines[appsSwarmNode](ctx, "node", "ls", "--format", "{{json .}}")
	if err != nil {
		return err
	}
	labels, policyLabels, memory := map[string]string{}, map[string]string{}, map[string]int64{}
	if ids := nodeIDs(nodes); len(ids) > 0 {
		inspected, err := appsDockerLines[struct {
			ID          string
			Spec        struct{ Labels map[string]string }
			Description struct{ Resources struct{ MemoryBytes int64 } }
		}](ctx, append([]string{"node", "inspect", "--format", "{{json .}}"}, ids...)...)
		if err != nil {
			return err
		}
		for _, n := range inspected {
			labels[n.ID] = n.Spec.Labels["nex.host"]
			policyLabels[n.ID] = n.Spec.Labels["nex.policy"]
			memory[n.ID] = n.Description.Resources.MemoryBytes
		}
	}
	seen.Memory = map[string]int64{}
	managers, onHosts := 0, 0
	total, reachable := 0, 0
	var offManagers, surplus []appsSwarmNode
	for _, node := range nodes {
		if node.ManagerStatus != "" {
			total++
			if node.ManagerStatus == "Leader" || node.ManagerStatus == "Reachable" {
				reachable++
			}
		}
	}
	inSwarm, available := map[string]bool{}, map[string]bool{}
	for _, node := range nodes {
		hostID, isCurrent := current[node.ID]
		if !isCurrent {
			hostID = labels[node.ID]
		}
		if hostID != "" {
			seen.Hostnames[node.Hostname] = hostID
		}
		if hostID != "" && !slices.Contains(hosts, hostID) {
			// The host left the cluster: it gives up any manager role and then its place.
			if node.ManagerStatus != "" {
				offManagers = append(offManagers, node)
			} else {
				_, _ = appsDocker(ctx, nil, "node", "rm", "--force", node.ID)
			}
			continue
		}
		on := hostID != "" && apps.HostEnabled(hostID)
		switch {
		case node.Status == "Down" && node.ManagerStatus == "" && !isCurrent && hostID != "" && slices.Contains(mapValues(current), hostID):
			// A host whose Docker was reset leaves its old identity behind. A node that is only
			// down, its host rebooting, keeps its place: its host has no newer node.
			_, _ = appsDocker(ctx, nil, "node", "rm", "--force", node.ID)
			continue
		case isCurrent && labels[node.ID] != hostID:
			if _, err := appsDocker(ctx, nil, "node", "update", "--label-add", "nex.host="+hostID, node.ID); err != nil {
				seen.noteHost(hostID, err)
			}
		}
		if node.Status == "Ready" {
			inSwarm[hostID] = true
			available[hostID] = on
			seen.Memory[hostID] = memory[node.ID]
		}
		switch {
		case on:
			if hasPolicy && policyOK[hostID] && node.Status == "Ready" && policyLabels[node.ID] != "1" {
				if _, err := appsDocker(ctx, nil, "node", "update", "--label-add", "nex.policy=1", node.ID); err != nil {
					seen.noteHost(hostID, err)
				}
			}
			if node.Availability != "Active" {
				_, _ = appsDocker(ctx, nil, "node", "update", "--availability", "active", node.ID)
			}
			if node.ManagerStatus != "" {
				managers++
				seen.Managers[hostID] = true
				if hostID != master {
					surplus = append(surplus, node)
				}
			}
			onHosts++
		case hostID == master:
			// The master holds the control even with its switch off; it only runs no copies.
			if node.Availability != "Drain" {
				_, _ = appsDocker(ctx, nil, "node", "update", "--availability", "drain", node.ID)
			}
			if node.ManagerStatus != "" {
				managers++
				seen.Managers[hostID] = true
			}
		case hostID != "":
			switch {
			case node.ManagerStatus != "":
				offManagers = append(offManagers, node)
			case node.Availability != "Drain":
				_, _ = appsDocker(ctx, nil, "node", "update", "--availability", "drain", node.ID)
			case node.Status == "Ready":
				// Drained in an earlier pass, so its copies have had a pass to move.
				stoppable[hostID] = true
			}
		}
	}
	seen.Available = available
	for _, h := range hosts {
		if h != master && !apps.HostEnabled(h) && !inSwarm[h] {
			stoppable[h] = true
		}
	}
	want := 1
	if onHosts >= 3 {
		want = 3
	}
	promoted := false
	for _, h := range hosts {
		if managers >= want {
			break
		}
		e := seen.Hosts[h]
		if !apps.HostEnabled(h) || seen.Managers[h] || e.State != protocol.AppNodeReady || e.Error != "" || e.NodeID == "" || e.SwarmID != swarmID || reachable < total/2+1 {
			continue
		}
		if _, err := appsDocker(ctx, nil, "node", "promote", e.NodeID); err != nil {
			seen.noteHost(h, err)
			continue
		}
		seen.Managers[h] = true
		managers++
		promoted = true
	}
	if promoted {
		// Observe the new managers' reachability on the next pass before removing any voter.
		return nil
	}
	// Demote off/departed hosts first, then enabled surplus, retaining the master. Both the
	// current and resulting sets need a majority; a silent manager is never proof of quorum.
	for _, node := range append(offManagers, surplus...) {
		h := current[node.ID]
		if h == "" {
			h = labels[node.ID]
		}
		if h == master || !seen.Managers[master] {
			continue
		}
		kept := seen.Managers[h]
		if kept && managers <= want || !kept && managers < want {
			continue
		}
		after := reachable
		if node.ManagerStatus == "Leader" || node.ManagerStatus == "Reachable" {
			after--
		}
		if total <= 1 || reachable < total/2+1 || after < (total-1)/2+1 {
			continue
		}
		if _, err := appsDocker(ctx, nil, "node", "demote", node.ID); err != nil {
			return err
		}
		total--
		reachable = after
		if kept {
			managers--
			delete(seen.Managers, h)
		}
	}
	return nil
}

func nodeIDs(nodes []appsSwarmNode) []string {
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}
	return ids
}

func (o *appsObservation) noteHost(hostID string, err error) {
	e := o.Hosts[hostID]
	if e.Error != "" {
		e.Error += " "
	}
	e.Error += err.Error()
	o.Hosts[hostID] = e
}

// appsPrepareServiceNames stops an application's services before a renamed replacement can
// mount the same data or answer a previous connection name. Keep the zero-replica
// services until deployment: they mark retries across a lost reply, process restart
// or master change.
func appsPrepareServiceNames(fence appsMoveFence, ensurer HostEnsurer, hosts []string, requests map[string]protocol.AppsHostRequest, app protocol.Application, seen appsObservation) error {
	if err := fence.check(); err != nil {
		return err
	}
	stack := app.StackName()
	out, err := appsDocker(fence.ctx, nil, "stack", "services", "--format", "{{.Name}}", stack)
	if err != nil {
		return err
	}
	services := strings.Fields(string(out))
	if app.PreviousDNSName == "" && len(app.PreviousSwarmNetworks) == 0 && (len(services) > 0 || app.DeployedRevision == 0) {
		return fence.check()
	}
	if len(services) > 0 {
		args := []string{"service", "scale", "--detach"}
		for _, service := range services {
			args = append(args, service+"=0")
		}
		if err := fence.check(); err != nil {
			return err
		}
		if _, err := appsDocker(fence.ctx, nil, args...); err != nil {
			return err
		}
	}
	// Empty service listings after an interrupted prune do not prove old containers
	// stopped. Ask every host, including ones outside the current placement; a disabled
	// member that freshly confirmed AppNodeStopped (or confirmed powered off) satisfies proof.
	for _, host := range hosts {
		if err := appsConfirmHostStopped(fence, ensurer, host, stack, requests, seen); err != nil {
			return err
		}
	}
	return fence.check()
}

// appsDeployFenced makes Swarm run one application as recorded, and records what it accepted.
func appsDeployFenced(fence appsMoveFence, clusterID string, registries []protocol.AppRegistry, app protocol.Application, in appspec.RenderInput) error {
	ctx, s := fence.ctx, fence.store
	stack := app.StackName()
	if app.Desired != protocol.AppRunning {
		if app.DeployedRevision == app.Revision {
			return nil
		}
		if err := appsStackRemoveFenced(fence, stack); err != nil {
			return err
		}
		delete(appsRendered, app.ID)
		delete(appsStaleStackNetworks, app.ID)
		return appsRecordDeploy(ctx, s, clusterID, app, nil)
	}
	rendered, err := appsRender(app, in)
	if err != nil {
		return err
	}
	if app.PreviousDNSName == "" && len(app.PreviousSwarmNetworks) == 0 && app.DeployedRevision == app.Revision && appsRendered[app.ID] == appsDigest(rendered) {
		if appsStaleStackNetworks[app.ID] {
			if !appsPruneStaleStackNetworks(fence, stack, rendered) {
				delete(appsStaleStackNetworks, app.ID)
			}
		}
		return nil
	}
	if fence.store != nil && fence.membership.ClusterID != "" {
		if err := fence.check(); err != nil {
			return err
		}
	}
	if err = appsStackDeploy(ctx, registries, rendered, stack); err != nil {
		return err
	}
	retryNextTick, err := appsVerifyStackNetworks(fence, stack, rendered)
	if err != nil {
		delete(appsRendered, app.ID)
		return err
	}
	if retryNextTick {
		appsStaleStackNetworks[app.ID] = true
	} else {
		delete(appsStaleStackNetworks, app.ID)
	}
	out, err := appsDocker(ctx, nil, "stack", "services", "--format", "{{.Name}}", stack)
	if err != nil {
		return err
	}
	services := strings.Fields(string(out))
	// A restart replaces every copy once per asked revision, even when recording the deploy
	// fails and the next pass deploys again.
	if app.RestartRevision > app.DeployedRevision && app.RestartRevision <= app.Revision && appsRestarted[app.ID] != app.RestartRevision {
		for _, svc := range services {
			if _, err = appsDocker(ctx, nil, "service", "update", "--force", "--detach", svc); err != nil {
				return err
			}
		}
		appsRestarted[app.ID] = app.RestartRevision
	}
	// The service's own image carries the digest Swarm resolved; listings trim it.
	digests := map[string]string{}
	if len(services) > 0 {
		images, err := appsDockerLines[struct{ Name, Image string }](ctx, append([]string{"service", "inspect", "--format", appsServiceImageFormat}, services...)...)
		if err != nil {
			return err
		}
		// A service whose image the file pins to a digest itself records nothing: there is no
		// newer image to offer under a tag it does not follow, and its digest is not another's.
		plain := app
		plain.Digests = nil
		unpinned, err := appsRender(plain, in)
		if err != nil {
			return err
		}
		filePinned := appsFilePinnedServices(unpinned)
		for _, svc := range images {
			if ref, d, ok := strings.Cut(svc.Image, "@"); ok && !filePinned[strings.TrimPrefix(svc.Name, stack+"_")] {
				digests[ref] = d
			}
		}
	}
	// What runs now is the file pinned to these digests; remember that one, so the next pass
	// does not deploy it again only to pin what Swarm already resolved.
	app.Digests = digests
	if pinned, err := appsRender(app, in); err == nil {
		appsRendered[app.ID] = appsDigest(pinned)
	}
	appsPrimaryDeployed[app.ID] = appsAddressOn(app, app.Settings.PrimaryNetwork)
	return appsRecordDeploy(ctx, s, clusterID, app, digests)
}

// appsRebalanceReturned spreads again, once, the uneven copies of applications that may use a host
// that has just become able to run copies: back in the swarm, or switched on.
func appsRebalanceReturned(ctx context.Context, s *Store, apps protocol.ClusterApps, previous appsObservation, seen *appsObservation) {
	if previous.Available == nil || previous.ClusterID != seen.ClusterID {
		return // a new master knows nothing of what changed
	}
	var returned []string
	for h, ok := range seen.Available {
		if ok && !previous.Available[h] {
			returned = append(returned, h)
		}
	}
	for _, app := range apps.Applications {
		v := seen.Apps[app.ID]
		hosts := appsCopyHosts(app, seen)
		// This pass's error, as appsRebalance reads only the previous pass's: a rollback first seen now.
		if v.Error != "" || !v.Rebalance || !slices.ContainsFunc(returned, func(h string) bool { return slices.Contains(hosts, h) }) {
			continue
		}
		if err := appsRebalance(ctx, s, "", protocol.AppsCommand{ClusterID: seen.ClusterID, AppID: app.ID}); err != nil {
			log.Printf("applications: rebalancing %s: %v", app.ID, err)
			continue
		}
		v.Rebalance = false
		seen.Apps[app.ID] = v
	}
}

type appsNetworkInfo struct {
	Driver  string            `json:"Driver"`
	Scope   string            `json:"Scope"`
	Options map[string]string `json:"Options"`
}

// appsEnsureSharedNetwork creates the one Core-owned network used for application-to-application
// DNS. A same-named network with weaker or different settings is refused rather than trusted.
func appsEnsureSharedNetwork(ctx context.Context) error {
	var network appsNetworkInfo
	err := appsDockerJSON(ctx, &network, "network", "inspect", "--format", "{{json .}}", appspec.SharedNetworkName)
	if err != nil {
		message := strings.ToLower(err.Error())
		missing := strings.Contains(message, "no such network") || strings.Contains(message, "network "+appspec.SharedNetworkName+" not found")
		if !missing {
			return fmt.Errorf("could not inspect the applications network: %w", err)
		}
		if _, err = appsDocker(ctx, nil, "network", "create", "--driver", "overlay", "--opt", "encrypted", appspec.SharedNetworkName); err != nil && !strings.Contains(strings.ToLower(err.Error()), "already exists") {
			return fmt.Errorf("could not create the applications network: %w", err)
		}
		if err = appsDockerJSON(ctx, &network, "network", "inspect", "--format", "{{json .}}", appspec.SharedNetworkName); err != nil {
			return fmt.Errorf("could not verify the applications network after creating it: %w", err)
		}
	}
	if _, encrypted := network.Options["encrypted"]; network.Driver != "overlay" || network.Scope != "swarm" || !encrypted {
		return fmt.Errorf("the Docker network %s exists but is not Core's encrypted swarm overlay", appspec.SharedNetworkName)
	}
	return nil
}

func appsDigest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// appsRecordDeploy records that Swarm accepted this revision, unless the application changed
// meanwhile, in which case the next pass deploys again.
func appsRecordDeploy(ctx context.Context, s *Store, clusterID string, app protocol.Application, digests map[string]string) error {
	err := changeClusterApps(ctx, s, clusterID, func(a *protocol.ClusterApps) error {
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == app.ID })
		if i < 0 || a.Applications[i].Revision != app.Revision {
			return errAppsUnchanged
		}
		current := &a.Applications[i]
		if current.DeployedRevision == app.Revision && (digests == nil || sameAppsJSON(current.Digests, digests)) {
			return errAppsUnchanged
		}
		current.DeployedRevision = app.Revision
		if digests != nil {
			current.Digests = digests
		}
		if current.Move != nil && current.Move.Phase == protocol.AppMoveStart {
			// A moving application has its time to start from when Swarm accepted it on the new host.
			current.Move.Since = time.Now().UTC()
		}
		return nil
	})
	if errors.Is(err, errAppsUnchanged) {
		return nil
	}
	return err
}

// appsRecordLastHosts saves the hosts each running application was seen on, so it stays listed
// under them once stopped. A pass that sees no change writes nothing.
func appsRecordLastHosts(ctx context.Context, s *Store, clusterID string, apps protocol.ClusterApps, seen appsObservation) {
	updates := map[string][]string{}
	for _, app := range apps.Applications {
		if app.Desired != protocol.AppRunning || app.Moving() {
			continue
		}
		hosts := slices.Clone(seen.Apps[app.ID].Hosts)
		slices.Sort(hosts)
		hosts = slices.Compact(hosts)
		if len(hosts) > 0 && !slices.Equal(app.LastHostIDs, hosts) {
			updates[app.ID] = hosts
		}
	}
	if len(updates) == 0 {
		return
	}
	err := changeClusterApps(ctx, s, clusterID, func(a *protocol.ClusterApps) error {
		changed := false
		for i := range a.Applications {
			app := &a.Applications[i]
			hosts, ok := updates[app.ID]
			if ok && app.Desired == protocol.AppRunning && !app.Moving() && !slices.Equal(app.LastHostIDs, hosts) {
				app.LastHostIDs, changed = hosts, true
			}
		}
		if !changed {
			return errAppsUnchanged
		}
		// Making room would forget kept applications; their last hosts are not worth that.
		check := *a
		check.Generation++
		if appsReplicaFits(s, check) != nil {
			return errAppsUnchanged
		}
		return nil
	})
	if err != nil && !errors.Is(err, errAppsUnchanged) {
		log.Printf("applications: recording last hosts: %v", err)
	}
}

// appsConfirmHostStopped confirms hostID runs no containers of stack during an alias drain,
// isolation cutover, or stopped-app reservation cleanup. A member with Applications switched off
// is accepted when this pass freshly confirmed its Docker engine is stopped (AppNodeStopped with
// no error) or the operator confirmed it powered off; an unknown/unreachable host still blocks.
func appsConfirmHostStopped(fence appsMoveFence, ensurer HostEnsurer, hostID, stack string, requests map[string]protocol.AppsHostRequest, seen appsObservation) error {
	if err := fence.check(); err != nil {
		return err
	}
	if _, on := requests[hostID]; !on && hostID != fence.store.State.HostID {
		if eng, ok := seen.Hosts[hostID]; ok && eng.State == protocol.AppNodeStopped && eng.Error == "" {
			return nil
		}
		if clusterHostPoweredOff(fence.store, hostID) {
			return nil
		}
		return fmt.Errorf("waiting for host %s (applications switched off) to confirm Docker is stopped", hostID)
	}
	_, err := appsConfirmStopped(fence, ensurer, hostID, stack, requests)
	return err
}

// appsDeployWithNames drains a pending rename before any deployment can prune old
// services. Host proof covers containers whose service has already disappeared. No
// proof is cached: a lost deployment reply or record write repeats the drain.
func appsDeployWithNames(fence appsMoveFence, ensurer HostEnsurer, hosts []string, requests map[string]protocol.AppsHostRequest, app protocol.Application, in appspec.RenderInput, seen appsObservation) error {
	if err := fence.check(); err != nil {
		return err
	}
	if app.Desired == protocol.AppRunning {
		if err := appsPrepareServiceNames(fence, ensurer, hosts, requests, app, seen); err != nil {
			return err
		}
		// StopPending requires host confirmation even after a master transfer or network deletion.
		// Before staging hardware or deploying an internal primary, tear down external stacks
		// so a paused update or rollback can't restore egress or invalidate new hardware service IDs.
		// Internal stacks keep rolling updates. Unchanged deployments need no probe.
		stopPending := appsIsStopPending(fence.store, app)
		forceTeardown := false
		if appsPrimarySwarmInternal(app, in.SwarmNetworks) && (app.DeployedRevision != app.Revision || appsRendered[app.ID] == "" || stopPending) {
			hasExt, hasServices, err := appsStackHasExternalNetwork(fence.ctx, app.StackName(), in.LAN)
			if err != nil {
				return err
			}
			if hasExt {
				forceTeardown = true
			} else if app.DeployedRevision != app.Revision && !hasServices && !stopPending {
				// Require fresh host stop confirmation when an unrecorded revision targeting an
				// internal primary Swarm network has zero live services (covers interrupted first
				// deploy + stack-rm retries even before StopPending was persisted).
				for _, host := range hosts {
					if err := appsConfirmHostStopped(fence, ensurer, host, app.StackName(), requests, seen); err != nil {
						return err
					}
				}
			}
		}
		if forceTeardown || stopPending {
			if err := appsTearDownStackForCutover(fence, ensurer, hosts, requests, app, seen); err != nil {
				return err
			}
		}
		if err := fence.check(); err != nil {
			return err
		}
		var err error
		in, err = appHardwareDeployFenced(fence, app, in, seen)
		if err != nil {
			return err
		}
	}
	if err := fence.check(); err != nil {
		return err
	}
	if err := appsDeployFenced(fence, fence.membership.ClusterID, appsRegistries(fence.membership), app, in); err != nil {
		return err
	}
	stopPendingClear := app.Desired != protocol.AppRunning && appsIsStopPending(fence.store, app)
	if app.PreviousDNSName == "" && len(app.PreviousSwarmNetworks) == 0 && !stopPendingClear {
		return nil
	}
	if app.Desired != protocol.AppRunning {
		out, err := appsDocker(fence.ctx, nil, "stack", "services", "--format", "{{.ID}}", app.StackName())
		if err != nil {
			return err
		}
		if len(strings.Fields(string(out))) != 0 {
			return errors.New("waiting for its services to be removed")
		}
		for _, host := range hosts {
			if err := appsConfirmHostStopped(fence, ensurer, host, app.StackName(), requests, seen); err != nil {
				return err
			}
		}
	}
	if err := fence.check(); err != nil {
		return err
	}
	err := changeClusterApps(fence.ctx, fence.store, fence.membership.ClusterID, func(a *protocol.ClusterApps) error {
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == app.ID })
		if i < 0 || a.Applications[i].Revision != app.Revision || a.Applications[i].DeployedRevision != app.Revision ||
			a.Applications[i].PreviousDNSName != app.PreviousDNSName || !sameAppsJSON(a.Applications[i].PreviousSwarmNetworks, app.PreviousSwarmNetworks) {
			return errAppsUnchanged
		}
		changed := a.Applications[i].PreviousDNSName != "" || len(a.Applications[i].PreviousSwarmNetworks) > 0 || (stopPendingClear && a.Applications[i].StopPending)
		if !changed {
			return errAppsUnchanged
		}
		a.Applications[i].PreviousDNSName = ""
		a.Applications[i].PreviousSwarmNetworks = nil
		if stopPendingClear {
			a.Applications[i].StopPending = false
		}
		return nil
	})
	if errors.Is(err, errAppsUnchanged) {
		if stopPendingClear {
			delete(appsCutoverStopPending, app.ID)
		}
		return nil
	}
	if err == nil && stopPendingClear {
		delete(appsCutoverStopPending, app.ID)
	}
	return err
}

// appsStackRemove takes a stack down. docker stack rm deletes the stack's own networks while its
// tasks are still stopping, and Docker then never frees those tasks' addresses on the networks
// that outlive the stack (nex-apps and the LAN networks): repeated removals exhaust them until no
// new task can start. So the services go first, and the rest of the stack only once Swarm keeps
// no task of it; until then it returns an error to wait for. A task on a node Swarm reports down,
// or no longer lists, cannot stop, so it is not waited for.
func appsStackRemove(ctx context.Context, stack string) error {
	return appsStackRemoveFenced(appsMoveFence{ctx: ctx}, stack)
}

func appsStackRemoveFenced(fence appsMoveFence, stack string) error {
	ctx := fence.ctx
	checkFence := func() error {
		if fence.store != nil && fence.membership.ClusterID != "" {
			return fence.check()
		}
		return ctx.Err()
	}
	services, err := appsDocker(ctx, nil, "stack", "services", "--format", "{{.ID}}", stack)
	if err != nil {
		return err
	}
	if ids := strings.Fields(string(services)); len(ids) > 0 {
		if err := checkFence(); err != nil {
			return err
		}
		if _, err := appsDocker(ctx, nil, append([]string{"service", "rm"}, ids...)...); err != nil {
			return err
		}
	}
	tasks, err := appsDockerLines[appsTask](ctx, "stack", "ps", "--no-trunc", "--no-resolve", "--format", "{{json .}}", stack)
	if err != nil && !strings.Contains(err.Error(), "nothing found") {
		return err
	}
	if len(tasks) > 0 {
		nodes, err := appsDockerLines[appsSwarmNode](ctx, "node", "ls", "--format", "{{json .}}")
		if err != nil {
			return err
		}
		for _, t := range tasks {
			if t.Node == "" || slices.ContainsFunc(nodes, func(n appsSwarmNode) bool { return n.ID == t.Node && n.Status != "Down" }) {
				return errors.New("waiting for its copies to stop")
			}
		}
	}
	if err := checkFence(); err != nil {
		return err
	}
	if _, err := appsDocker(ctx, nil, "stack", "rm", stack); err != nil && !strings.Contains(err.Error(), "Nothing found") {
		return err
	}
	return nil
}

// appsFinishRemoval removes a removed application's stack and, when asked, its data: its volumes
// on every host and the folders Core made on shares. Folders the operator chose are never
// deleted. It returns an error while there is still something to wait for.
func appsFinishRemoval(ctx context.Context, s *Store, ensurer HostEnsurer, hosts []string, requests map[string]protocol.AppsHostRequest, removal protocol.AppRemoval, seen *appsObservation) error {
	app := removal.Application
	stack := app.StackName()
	if err := appsStackRemove(ctx, stack); err != nil {
		return err
	}
	if seen.StacksRemoved == nil {
		seen.StacksRemoved = map[string]bool{}
	}
	seen.StacksRemoved[app.ID] = true
	present, err := appsLANPresent(ctx)
	if err == nil {
		err = appsRemoveLANNetworks(ctx, app, nil, present)
	}
	if err != nil {
		return fmt.Errorf("waiting for its networks to be removed: %w", err)
	}
	// Never use a missing, stale or stopped-engine observation as proof that containers have
	// stopped. Every member must confirm; the master is queried even with its own switch off.
	// A disabled member must stay off, including across crashes. The existing host request
	// persists Enabled before inspecting Docker, so it cannot temporarily start one safely.
	cleanup := map[string]protocol.AppsHostRequest{}
	for _, h := range hosts {
		req, on := requests[h]
		if !on && h != s.State.HostID {
			return fmt.Errorf("waiting for switched-off host %s to be enabled to confirm its copies stopped", h)
		}
		req.Enabled = true
		e, err := ensurer.EnsureHost(ctx, s, h, req)
		if err != nil {
			return err
		}
		seen.Hosts[h] = e
		if e.State != protocol.AppNodeReady || e.Error != "" {
			return fmt.Errorf("waiting for host %s to confirm its copies stopped: %s", h, e.Error)
		}
		if slices.Contains(e.Running, stack) {
			return errors.New("waiting for its copies to stop")
		}
		cleanup[h] = req
	}
	if !removal.DeleteData {
		return nil
	}
	prefix := "nex-" + strings.ReplaceAll(app.ID, "-", "")[:12] + "-"
	for _, h := range hosts {
		req := cleanup[h]
		req.RemoveVolumes = prefix
		e, err := ensurer.EnsureHost(ctx, s, h, req)
		if err != nil {
			return err
		}
		if e.State != protocol.AppNodeReady || e.Error != "" || slices.Contains(e.Running, stack) {
			return fmt.Errorf("waiting for host %s to finish data removal: %s", h, e.Error)
		}
	}
	directories, err := appsShareDirectories(s)
	if err != nil {
		return err
	}
	for _, st := range appsStorages(app) {
		if st.Target == protocol.AppStorageHost || st.Path != "" {
			continue
		}
		share := filepath.Join(storageMountRoot, st.Target)
		directory, known := directories[st.Target]
		if !known || !appsMounted(share) {
			return fmt.Errorf("storage %s is not mounted on the cluster master", st.Target)
		}
		if !protocol.StorageFolderOf(app.Folder, app.ID) {
			return fmt.Errorf("application %s has no valid folder on storage %s", app.ID, st.Target)
		}
		if err := os.RemoveAll(filepath.Join(share, directory, protocol.NexShareAppsDir, app.Folder)); err != nil {
			return err
		}
	}
	return nil
}

// appsMounted reports whether path is a mount point on this host.
func appsMounted(path string) bool {
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(mounts), "\n") {
		if f := strings.Fields(line); len(f) > 4 && f[4] == path {
			return true
		}
	}
	return false
}

// storageMountRoot is where this host mounts storage repositories (vmhost storageMountRoot).
var storageMountRoot = "/var/lib/nex/storage"

type appsTask struct {
	ID, Name, Node, DesiredState, CurrentState, Error string
}

// appsTaskFailed says a task ended by failing, not by being stopped on purpose.
func appsTaskFailed(t appsTask) bool {
	return strings.HasPrefix(t.CurrentState, "Failed") || strings.HasPrefix(t.CurrentState, "Rejected")
}

// appsTaskEvent is the event a task's failure is. Swarm stops a copy whose health check fails. It
// keeps no mark of an out-of-memory kill, so a copy killed outright (exit status 137) is taken as
// one: Swarm stops copies by asking, and on a Nex Core host the memory limit is what kills them.
func appsTaskEvent(t appsTask) string {
	switch {
	case strings.HasPrefix(t.CurrentState, "Rejected"):
		return protocol.AppEventRejected
	case !strings.HasPrefix(t.CurrentState, "Failed"):
		return ""
	case strings.Contains(t.Error, "unhealthy container"):
		return protocol.AppEventUnhealthy
	case strings.Contains(t.Error, "exit (137)"):
		return protocol.AppEventOOM
	}
	return protocol.AppEventExited
}

// appsRestarts is how many copies before history[i] failed in its place since it was last
// deployed. Swarm keeps only a few old tasks, so the count carries over from the last pass.
func appsRestarts(slot string, history []appsTask, i int) int {
	prev, known := appsSlots[slot]
	if known && prev.task == history[i].ID {
		return prev.restarts
	}
	n := 0
	for _, t := range history[i+1:] {
		if !appsTaskFailed(t) {
			break
		}
		n++
		if known && t.ID == prev.task {
			n += prev.restarts
			break
		}
	}
	return n
}

// appsCopyHosts are the hosts an application's copies may run on now.
func appsCopyHosts(app protocol.Application, seen *appsObservation) []string {
	var out []string
	for h, ok := range seen.Available {
		if ok && (len(app.Settings.HostIDs) == 0 || slices.Contains(app.Settings.HostIDs, h)) {
			out = append(out, h)
		}
	}
	return out
}

// appsWithdrawPublishedPorts removes stale or externally restored host publications on registered
// stacks that do not publish ports (appspec.PublishesPorts). Applications that publish keep their
// Swarm port mappings intact.
func appsWithdrawPublishedPorts(fence appsMoveFence, apps protocol.ClusterApps) error {
	stacks := map[string]bool{}
	for _, app := range apps.Applications {
		if !appspec.PublishesPorts(app.Settings, apps.SwarmNetworks) {
			stacks[app.StackName()] = true
		}
	}
	for _, removal := range apps.Removals {
		if !appspec.PublishesPorts(removal.Application.Settings, apps.SwarmNetworks) {
			stacks[removal.Application.StackName()] = true
		}
	}
	if len(stacks) == 0 {
		return nil
	}
	services, err := appsDockerLines[struct{ ID, Name string }](fence.ctx, "service", "ls", "--format", "{{json .}}")
	if err != nil {
		return err
	}
	var ids []string
	for _, service := range services {
		if stack, _, ok := strings.Cut(service.Name, "_"); ok && stacks[stack] {
			ids = append(ids, service.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	observed, err := appsDockerLines[struct {
		ID, Stack, UpdateState string
		PreviousPorts          bool
		Ports                  []struct {
			TargetPort            uint16
			Protocol, PublishMode string
		}
	}](fence.ctx, append([]string{"service", "inspect", "--format", appsPortPolicyInspectFormat}, ids...)...)
	if err != nil {
		return err
	}
	var failures []error
	for _, service := range observed {
		if !stacks[service.Stack] || len(service.Ports) == 0 && !service.PreviousPorts {
			continue
		}
		// Any update replaces the spec Swarm rolls back to, so a service in a rollout, or paused
		// in one, keeps its publication until that rollout ends.
		switch service.UpdateState {
		case "updating", "paused", "rollback_started", "rollback_paused":
			continue
		}
		if err := fence.check(); err != nil {
			return err
		}
		update := []string{"service", "update", "--detach=true", "--no-resolve-image"}
		args := slices.Clone(update)
		for _, port := range service.Ports {
			args = append(args, "--publish-rm", fmt.Sprintf("target=%d,protocol=%s,mode=%s", port.TargetPort, port.Protocol, port.PublishMode))
		}
		if _, err := appsDocker(fence.ctx, nil, append(args, service.ID)...); err != nil {
			failures = append(failures, err)
			continue
		}
		if len(service.Ports) > 0 {
			// Swarm keeps the pre-withdrawal spec for rollback. Advance it to the
			// unpublished spec without changing the service's task configuration.
			if err := fence.check(); err != nil {
				return err
			}
			if _, err := appsDocker(fence.ctx, nil, append(update, service.ID)...); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

const appsServiceImageFormat = `{"Name":{{json .Spec.Name}},"Image":{{json .Spec.TaskTemplate.ContainerSpec.Image}}}`

const appsPortPolicyInspectFormat = `{"ID":{{json .ID}},"UpdateState":{{if .UpdateStatus}}{{json .UpdateStatus.State}}{{else}}""{{end}},"Stack":{{json (index .Spec.Labels "com.docker.stack.namespace")}},"Ports":{{if .Spec.EndpointSpec}}{{json .Spec.EndpointSpec.Ports}}{{else}}null{{end}},"PreviousPorts":{{if .PreviousSpec}}{{if .PreviousSpec.EndpointSpec}}{{if .PreviousSpec.EndpointSpec.Ports}}true{{else}}false{{end}}{{else}}false{{end}}{{else}}false{{end}}}`

// appsReservedPorts are the ports conflict checks hold for a stack from Swarm's endpoints: every
// one Swarm publishes, a host-mode port on each host where a task of its service runs or starts
// (one Swarm is still stopping included) or that Swarm has assigned a task it wants running, and on
// every host when the tasks are unknown (nil), none accounts for it or one's host cannot be named.
func appsReservedPorts(stack string, endpoints []appsServiceInspect, tasks []appsTask, hostnames map[string]string) []protocol.AppPublishedPort {
	var out []protocol.AppPublishedPort
	for _, endpoint := range endpoints {
		if !strings.HasPrefix(endpoint.Spec.Name, stack+"_") {
			continue
		}
		service := appspec.PackageServiceName(stack, strings.TrimPrefix(endpoint.Spec.Name, stack+"_"))
		var hosts []string
		for _, t := range tasks {
			placed := strings.HasPrefix(t.CurrentState, "Running") || strings.HasPrefix(t.CurrentState, "Starting") || t.DesiredState == "Running" && t.Node != ""
			if !strings.HasPrefix(t.Name, endpoint.Spec.Name+".") || !placed {
				continue
			}
			host := hostnames[t.Node]
			if host == "" {
				hosts = nil
				break
			}
			if !slices.Contains(hosts, host) {
				hosts = append(hosts, host)
			}
		}
		for _, port := range endpoint.Endpoint.Ports {
			if port.PublishedPort < 1 || port.PublishedPort > 65535 {
				continue
			}
			p := protocol.AppPublishedPort{Service: service, Published: port.PublishedPort, Target: port.TargetPort, Protocol: port.Protocol, Mode: "ingress"}
			if port.PublishMode != "host" || len(hosts) == 0 {
				out = append(out, p)
				continue
			}
			for _, h := range hosts {
				p.HostID, p.Mode = h, "host"
				out = append(out, p)
			}
		}
	}
	return out
}

// appsObserve reads what Swarm runs for every application, and what happened to its copies.
func appsObserve(ctx context.Context, apps protocol.ClusterApps, seen *appsObservation) {
	services, err := appsDockerLines[struct{ ID, Name, Replicas string }](ctx, "service", "ls", "--format", "{{json .}}")
	if err != nil {
		seen.Detail = "Could not read what runs: " + err.Error()
		return
	}
	var ids []string
	byStack := map[string][]struct{ ID, Name, Replicas string }{}
	for _, svc := range services {
		stack, _, ok := strings.Cut(svc.Name, "_")
		if !ok || !strings.HasPrefix(stack, "nex-") {
			continue
		}
		ids = append(ids, svc.ID)
		byStack[stack] = append(byStack[stack], svc)
	}
	var tasks []appsTask
	var tasksErr error
	// When each task entered its state; without it, start times and events stay unknown.
	times := map[string]time.Time{}
	if len(ids) > 0 {
		// Every task, not only those Swarm wants running: a task it rejected is shut down with the reason.
		tasks, tasksErr = appsDockerLines[appsTask](ctx, append([]string{"service", "ps", "--no-trunc", "--format", "{{json .}}"}, ids...)...)
	}
	if seen.Observed = tasksErr == nil; !seen.Observed {
		seen.Detail = "Could not read where the applications run: " + tasksErr.Error()
	}
	if len(tasks) > 0 {
		var taskIDs []string
		for _, t := range tasks {
			taskIDs = append(taskIDs, t.ID)
		}
		// Swarm can trim an old task after ps listed it; docker then fails but still prints the others.
		b, _ := appsDocker(ctx, nil, append([]string{"inspect", "--type", "task", "--format", `{"ID":{{json .ID}},"Status":{"Timestamp":{{json .Status.Timestamp}}}}`}, taskIDs...)...)
		stamps, err := appsJSONLines[struct {
			ID     string
			Status struct{ Timestamp time.Time }
		}](b)
		if err == nil {
			for _, s := range stamps {
				if s.ID != "" {
					times[s.ID] = s.Status.Timestamp
				}
			}
		}
	}
	var endpoints []appsServiceInspect
	var endpointErr error
	if len(ids) > 0 {
		endpoints, endpointErr = appsDockerLines[appsServiceInspect](ctx, append([]string{"service", "inspect", "--format", appsServiceInspectFormat}, ids...)...)
		if endpointErr == nil && len(endpoints) != len(ids) {
			endpointErr = errors.New("incomplete service endpoint observation")
		}
	}
	// A removed application's stack Swarm still runs keeps the ports it publishes, which conflict
	// checks count until it is gone, whichever host holds them.
	if endpointErr == nil {
		for _, removal := range apps.Removals {
			seen.reserve(removal.Application.ID, appsReservedPorts(removal.Application.StackName(), endpoints, nil, nil))
		}
	}
	checked := map[string]bool{} // Swarm services with a health check
	for _, svc := range endpoints {
		if hc := svc.Spec.TaskTemplate.ContainerSpec.Healthcheck; hc != nil && len(hc.Test) > 0 && hc.Test[0] != "NONE" {
			checked[svc.Spec.Name] = true
		}
	}
	for _, app := range apps.Applications {
		stack := app.StackName()
		v := seen.Apps[app.ID]
		short := map[string]bool{} // services with fewer copies running than wanted
		for _, svc := range byStack[stack] {
			// "running/wanted", possibly followed by a note such as "(max 1 per node)".
			var running, wanted int
			if _, err := fmt.Sscanf(svc.Replicas, "%d/%d", &running, &wanted); err == nil {
				v.Running += running
				v.Wanted += wanted
				short[svc.Name] = running < wanted
			}
		}
		slotRunning := map[string]bool{}
		history := map[string][]appsTask{} // each copy's place (slot), its tasks newest first
		for _, t := range tasks {
			if !strings.HasPrefix(t.Name, stack+"_") {
				continue
			}
			history[t.Name] = append(history[t.Name], t)
			// A task is named <stack>_<service>.<slot or node ID>; Docker lists a slot's newest task first.
			service := strings.TrimPrefix(t.Name, stack+"_")
			if i := strings.LastIndex(service, "."); i > 0 {
				service = service[:i]
			}
			running := strings.HasPrefix(t.CurrentState, "Running")
			// A starting copy is one waiting for its health check to pass.
			starting := strings.HasPrefix(t.CurrentState, "Starting")
			if hostID := seen.Hostnames[t.Node]; hostID != "" && (running || starting) && t.DesiredState == "Running" {
				c := protocol.AppCopy{Task: t.ID, Service: appspec.PackageServiceName(stack, service), HostID: hostID, Network: appsCopyNetwork(seen.Hosts[hostID], t.ID), StartedAt: times[t.ID]}
				if starting {
					c.Health = protocol.AppHealthStarting
				} else if checked[stack+"_"+service] {
					c.Health = protocol.AppHealthHealthy
				}
				v.Copies = append(v.Copies, c)
				if !slices.Contains(v.Hosts, hostID) {
					v.Hosts = append(v.Hosts, hostID)
				}
			}
			if _, known := slotRunning[t.Name]; !known {
				slotRunning[t.Name] = running
			}
			// Why a service is short of copies: the newest error in a slot that runs nothing now. A
			// slot whose newest task runs has recovered, and its older errors are history.
			if v.Error == "" && t.Error != "" && short[stack+"_"+service] && !slotRunning[t.Name] {
				v.Error = appsPullRefusedHint(t.Error)
			}
		}
		var events []protocol.AppEvent
		for slot, h := range history {
			service := strings.TrimPrefix(slot, stack+"_")
			if i := strings.LastIndex(service, "."); i > 0 {
				service = service[:i]
			}
			service = appspec.PackageServiceName(stack, service)
			newest := true
			for i, t := range h {
				if c := slices.IndexFunc(v.Copies, func(c protocol.AppCopy) bool { return c.Task == t.ID }); c >= 0 {
					v.Copies[c].Restarts = appsRestarts(slot, h, i)
					if newest {
						appsSlots[slot] = appsSlot{t.ID, v.Copies[c].Restarts}
						newest = false
					}
				}
				kind := appsTaskEvent(t)
				if kind == "" && strings.HasPrefix(t.CurrentState, "Running") && i+1 < len(h) && appsTaskFailed(h[i+1]) {
					// A copy that replaced a failed one; after a failed health check, it passes again.
					kind = protocol.AppEventStarted
					if appsTaskEvent(h[i+1]) == protocol.AppEventUnhealthy {
						kind = protocol.AppEventHealthy
					}
				}
				at := times[t.ID]
				if kind == "" || at.IsZero() || appsNoted[t.ID+" "+kind] {
					continue
				}
				appsNoted[t.ID+" "+kind] = true
				e := protocol.AppEvent{At: at.UTC(), Kind: kind, Service: service, HostID: seen.Hostnames[t.Node], Task: t.ID}
				if appsTaskFailed(t) {
					e.Detail = t.Error
				}
				events = append(events, e)
			}
		}
		slices.Sort(v.Hosts)
		v.PublishedPortsKnown = endpointErr == nil
		if endpointErr != nil {
			v.PublishedPortsError = "Could not observe published ports: " + endpointErr.Error()
		}
		hosts := appsCopyHosts(app, seen)
		for _, endpoint := range endpoints {
			if !strings.HasPrefix(endpoint.Spec.Name, stack+"_") {
				continue
			}
			service := appspec.PackageServiceName(stack, strings.TrimPrefix(endpoint.Spec.Name, stack+"_"))
			v.Services = append(v.Services, service)
			if u := endpoint.UpdateStatus; u != nil && (u.State == "updating" || u.State == "rollback_started" || u.State == "paused" || u.State == "rollback_paused") {
				v.Updating = true
			}
			// An update Swarm rolled back or paused leaves some or all copies on the old version, so the
			// application would otherwise read as running the new one.
			if u := endpoint.UpdateStatus; v.Error == "" && u != nil {
				switch u.State {
				case "rollback_completed":
					v.Error = "Swarm rolled back the last update of " + service + ", which runs its previous version: " + u.Message
				case "paused", "rollback_paused":
					v.Error = "The update of " + service + " is paused: " + u.Message
				}
			}
			// A service of several copies that start before the old ones stop can have them spread
			// again without stopping, once Swarm runs them all and is not already replacing them.
			if r := endpoint.Spec.Mode.Replicated; endpointErr == nil && r != nil && r.Replicas > 1 && endpoint.Spec.UpdateConfig != nil && endpoint.Spec.UpdateConfig.Order == "start-first" {
				updating := endpoint.UpdateStatus != nil && (endpoint.UpdateStatus.State == "updating" || endpoint.UpdateStatus.State == "rollback_started")
				counts := map[string]int{}
				for _, h := range hosts {
					counts[h] = 0
				}
				for _, c := range v.Copies {
					if _, ok := counts[c.HostID]; ok && c.Service == service {
						counts[c.HostID]++
					}
				}
				if n := mapValues(counts); !updating && !short[endpoint.Spec.Name] && len(n) > 1 && slices.Max(n)-slices.Min(n) > 1 {
					v.Rebalance = true
				}
			}
			for _, port := range endpoint.Endpoint.Ports {
				if port.PublishedPort < 1 || port.PublishedPort > 65535 || port.TargetPort < 1 || port.TargetPort > 65535 || (port.Protocol != "tcp" && port.Protocol != "udp" && port.Protocol != "sctp") || (port.PublishMode != "host" && port.PublishMode != "ingress") {
					v.PublishedPortsKnown = false
					v.PublishedPortsError = "Docker reported an invalid published port."
					continue
				}
				attributed := false
				for hostID, engine := range seen.Hosts {
					if engine.State != protocol.AppNodeReady {
						continue
					}
					if port.PublishMode == "host" && !slices.ContainsFunc(v.Copies, func(c protocol.AppCopy) bool { return c.Service == service && c.HostID == hostID }) {
						continue
					}
					v.PublishedPorts = append(v.PublishedPorts, protocol.AppPublishedPort{Service: service, HostID: hostID, Published: port.PublishedPort, Target: port.TargetPort, Protocol: port.Protocol, Mode: port.PublishMode})
					attributed = true
				}
				if !attributed {
					v.PublishedPortsKnown = false
					v.PublishedPortsError = "Docker reports a published port, but its host could not be identified."
				}
			}
		}
		if !v.PublishedPortsKnown {
			v.PublishedPorts = nil
		}
		if endpointErr == nil {
			var known []appsTask
			if tasksErr == nil {
				known = tasks
			}
			seen.reserve(app.ID, appsReservedPorts(stack, endpoints, known, seen.Hostnames))
		}
		slices.SortFunc(v.PublishedPorts, func(a, b protocol.AppPublishedPort) int {
			if n := strings.Compare(a.Service, b.Service); n != 0 {
				return n
			}
			if n := strings.Compare(a.HostID, b.HostID); n != 0 {
				return n
			}
			return a.Published - b.Published
		})
		seen.Apps[app.ID] = v
		if len(events) > 0 {
			appsSeenMu.Lock()
			events = append(appsEvents[app.ID], events...)
			slices.SortStableFunc(events, func(a, b protocol.AppEvent) int { return a.At.Compare(b.At) })
			appsEvents[app.ID] = events[max(0, len(events)-protocol.AppMaxEvents):]
			appsSeenMu.Unlock()
		}
	}
	// Forget what Swarm no longer lists, and the events of removed applications.
	if tasksErr == nil {
		listed := map[string]bool{}
		for _, t := range tasks {
			listed[t.ID], listed[t.Name] = true, true
		}
		maps.DeleteFunc(appsSlots, func(slot string, _ appsSlot) bool { return !listed[slot] })
		maps.DeleteFunc(appsNoted, func(key string, _ bool) bool {
			task, _, _ := strings.Cut(key, " ")
			return !listed[task]
		})
	}
	appsSeenMu.Lock()
	maps.DeleteFunc(appsEvents, func(id string, _ []protocol.AppEvent) bool {
		_, ok := apps.Application(id)
		return !ok
	})
	appsSeenMu.Unlock()
}

// appsState is an application's state in plain terms.
func appsState(app protocol.Application, v appsSeenApp, observed bool) string {
	switch {
	case app.Moving():
		return protocol.AppStateMoving
	case app.Desired != protocol.AppRunning:
		return protocol.AppStateStopped
	case !observed:
		return protocol.AppStateUnknown
	case app.DeployedRevision != app.Revision:
		if v.Error != "" {
			return protocol.AppStateFailed
		}
		return protocol.AppStateStarting
	// Every copy of the deployed version runs but the pass found a problem, such as an update Swarm
	// rolled back or paused: degraded, with the error.
	case v.Wanted > 0 && v.Running >= v.Wanted && v.Error == "":
		return protocol.AppStateRunning
	case v.Running > 0:
		return protocol.AppStateDegraded
	case v.Error != "":
		return protocol.AppStateFailed
	}
	return protocol.AppStateStarting
}

// appsReportFor is the master's applications inventory.
func appsReportFor(s *Store, membership protocol.ClusterMembership) *protocol.AppsReport {
	apps := copyClusterApps(membership.Apps)
	seen := appsPrevious()
	unobserved := seen.ClusterID != membership.ClusterID
	if unobserved {
		seen = appsObservation{Detail: "Core has not looked at the applications yet."}
	}
	report := &protocol.AppsReport{Generation: apps.Generation, Unobserved: unobserved, Hosts: []protocol.AppsHostStatus{}, Applications: []protocol.AppStatus{},
		Fetches: appsFetches(apps), Orchestration: seen.Orchestration, SharedNetworkReady: seen.SharedNetworkReady, Detail: seen.Detail, Managers: len(seen.Managers)}
	addresses := appsAddresses(membership)
	facts := appsFacts(s, membership, apps, "")
	for _, hostID := range appsMemberHosts(membership) {
		e, ok := seen.Hosts[hostID]
		if !ok && !seen.Observed {
			e.State = protocol.AppNodeUnknown
		} else if !ok {
			e.State = protocol.AppNodeNone
		}
		report.Hosts = append(report.Hosts, protocol.AppsHostStatus{HostID: hostID, Enabled: apps.HostEnabled(hostID), Node: e.State, Address: addresses[hostID], Manager: seen.Managers[hostID], Error: e.Error})
	}
	for _, app := range apps.Applications {
		v := seen.Apps[app.ID]
		status := protocol.AppStatus{Application: appsRedacted(app), State: appsState(app, v, seen.Orchestration && seen.Observed), Running: v.Running, Wanted: v.Wanted, Hosts: v.Hosts, Copies: appsFreshCopyNetworks(v.Copies, seen.ObservedAt), Error: v.Error, Failover: appsFailover(app, facts),
			Networks: appsNetworkStates(app, facts, seen)}
		pkg, err := appsParseExisting(app.Compose)
		if err == nil {
			status.PrimaryService = pkg.PrimaryService
		}
		status.MoveProgress = appsMoveProgress(s, app.ID)
		status.PublishedPorts = slices.Clone(v.PublishedPorts)
		status.PublishedPortsError = v.PublishedPortsError
		status.PublishedPortsKnown = v.PublishedPortsKnown
		for i := range status.PublishedPorts {
			status.PublishedPorts[i].Address = addresses[status.PublishedPorts[i].HostID]
		}
		if time.Since(seen.ObservedAt) > 2*appsTick {
			status.PublishedPorts = nil
			status.PublishedPortsKnown = false
			status.PublishedPortsError = "Published port observation is stale."
		} else {
			status.Rebalance = v.Rebalance
			status.Web = appsWebAddresses(pkg.Web, app, status)
		}
		appsSeenMu.Lock()
		status.Events = slices.Clone(appsEvents[app.ID])
		appsSeenMu.Unlock()
		status.UpdateDigest, status.UpdateVersion, status.UpdateImages = appsUpdateFor(membership.ClusterID, app)
		report.Applications = append(report.Applications, status)
	}
	report.OperationApps = apps.OperationApps
	if images := appsImagesLast(); images.ClusterID == membership.ClusterID {
		report.ImagesCheckedAt, report.ImagesError = images.At, images.Error
	}
	for _, k := range apps.Kept {
		report.Kept = append(report.Kept, protocol.AppKept{Application: appsRedacted(k.Application), RemovedAt: k.RemovedAt})
	}
	report.Registries = appsRegistriesReported(apps.Registries)
	report.SwarmNetworks = appsSwarmNetworksReported(apps.SwarmNetworks, apps.SwarmNetworkRemovals, seen)
	return report
}

// appsWebAddresses resolves a package's web interface to the addresses it answers at while a copy
// of its service runs, as observed: each host that publishes its port (for an ingress port, every
// host in the swarm), and the application's own address on each network its service is attached to.
func appsWebAddresses(web *protocol.AppWebInterface, app protocol.Application, status protocol.AppStatus) []protocol.AppWebAddress {
	if web == nil || !slices.ContainsFunc(status.Copies, func(c protocol.AppCopy) bool { return c.Service == web.Service }) {
		return nil
	}
	link := func(host string, port int) string {
		u := url.URL{Scheme: web.Scheme, Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: cmp.Or(web.Path, "/")}
		return u.String()
	}
	var out []protocol.AppWebAddress
	for _, p := range status.PublishedPorts {
		if p.Service == web.Service && p.Target == web.Port && p.Protocol == "tcp" && p.Address != "" {
			out = append(out, protocol.AppWebAddress{HostID: p.HostID, URL: link(p.Address, p.Published)})
		}
	}
	for i, n := range app.Settings.Networks {
		if i < len(status.Networks) && n.Service == web.Service {
			if address, _, _ := strings.Cut(status.Networks[i].Address, "/"); address != "" {
				out = append(out, protocol.AppWebAddress{URL: link(address, web.Port)})
			}
		}
	}
	return out
}

// hostEnsurer is the production HostEnsurer: this host's engine, or a member's over the peer API.
type hostEnsurer struct{}

func (hostEnsurer) EnsureHost(ctx context.Context, s *Store, hostID string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
	if hostID == s.State.HostID {
		engine := vmhost.EnsureAppsHost(ctx, req)
		engine.Usage = s.localStackUsage()
		return engine, nil
	}
	var engine protocol.AppsHostEngine
	return engine, clusterAppsPeerCall(ctx, s, hostID, req, &engine)
}

// appsCopyNetwork joins only the answering host's observation of this exact task.
func appsCopyNetwork(engine protocol.AppsHostEngine, task string) *protocol.AppContainerNetwork {
	unknown := func(message string) *protocol.AppContainerNetwork {
		return &protocol.AppContainerNetwork{Addresses: []protocol.AppContainerAddress{}, Error: message}
	}
	if engine.State != protocol.AppNodeReady || engine.Error != "" {
		return unknown("The host could not confirm this copy's network addresses.")
	}
	if engine.ContainerNetworksError != "" {
		return unknown(engine.ContainerNetworksError)
	}
	if engine.ContainerNetworks == nil {
		return nil
	} // observation unavailable
	network, ok := engine.ContainerNetworks[task]
	if !ok {
		return unknown("The running container was not observed on this host.")
	}
	return &network
}

// Keep the last copy inventory, but never show old addresses or health as a fresh observation.
func appsFreshCopyNetworks(copies []protocol.AppCopy, observedAt time.Time) []protocol.AppCopy {
	if !observedAt.IsZero() && time.Since(observedAt) <= 3*appsTick {
		return copies
	}
	fresh := slices.Clone(copies)
	for i := range fresh {
		fresh[i].Health = ""
		if fresh[i].Network != nil {
			fresh[i].Network = &protocol.AppContainerNetwork{Addresses: []protocol.AppContainerAddress{}, Error: "Container network observation is stale."}
		}
	}
	return fresh
}

// appsSettingForController is the wire copy of the applications record: registries without
// their passwords, and no internal reconciler or rename metadata. Core's own record is untouched.
func appsSettingForController(apps *protocol.ClusterApps) *protocol.ClusterApps {
	if apps == nil {
		return nil
	}
	wire := *apps
	wire.Registries = nil
	wire.EmptySwarmSwept = false
	wire.Applications = slices.Clone(apps.Applications)
	for i := range wire.Applications {
		wire.Applications[i] = appsWithoutRenameMetadata(appsRedacted(wire.Applications[i]))
	}
	wire.Removals = slices.Clone(apps.Removals)
	for i := range wire.Removals {
		wire.Removals[i].Application = appsWithoutRenameMetadata(appsRedacted(wire.Removals[i].Application))
	}
	wire.Kept = appsKeptForController(apps.Kept)
	for i := range wire.Kept {
		wire.Kept[i].Application = appsRedacted(wire.Kept[i].Application)
	}
	return &wire
}

// appsWithoutRenameMetadata clears what only Core's reconciler uses.
func appsWithoutRenameMetadata(app protocol.Application) protocol.Application {
	app.PreviousDNSName = ""
	app.PreviousSwarmNetworks = nil
	app.StopPending = false
	return app
}

// appsKeptForController is the wire copy of the kept applications, without rename metadata.
func appsKeptForController(kept []protocol.AppKept) []protocol.AppKept {
	wire := slices.Clone(kept)
	for i := range wire {
		wire[i].Application = appsWithoutRenameMetadata(wire[i].Application)
	}
	return wire
}

// appsForController keeps internal rename metadata in Core; durable records and observations
// remain intact.
func appsForController(report *protocol.AppsReport) *protocol.AppsReport {
	if report == nil {
		return report
	}
	wire := *report
	wire.Kept = appsKeptForController(report.Kept)
	wire.Applications = slices.Clone(report.Applications)
	for i := range wire.Applications {
		wire.Applications[i].Application = appsWithoutRenameMetadata(wire.Applications[i].Application)
	}
	return &wire
}

// appsServiceImages returns the images a stack's services run, each once and only those pinned by
// digest, so the host an application moves to can pull exactly them ahead.
func appsServiceImages(ctx context.Context, stack string) ([]string, error) {
	out, err := appsDocker(ctx, nil, "stack", "services", "--format", "{{.Name}}", stack)
	if err != nil {
		return nil, err
	}
	names := strings.Fields(string(out))
	if len(names) == 0 {
		return nil, nil
	}
	if out, err = appsDocker(ctx, nil, append([]string{"service", "inspect", "--format", "{{.Spec.TaskTemplate.ContainerSpec.Image}}"}, names...)...); err != nil {
		return nil, err
	}
	var images []string
	for _, image := range strings.Fields(string(out)) {
		if strings.Contains(image, "@sha256:") && !slices.Contains(images, image) {
			images = append(images, image)
		}
	}
	return images, nil
}

// appsServiceInspectFormat has docker service inspect print an appsServiceInspect.
const appsServiceInspectFormat = `{"Spec":{"Name":{{json .Spec.Name}},"Mode":{{json .Spec.Mode}},"UpdateConfig":{{json .Spec.UpdateConfig}},"TaskTemplate":{"ContainerSpec":{"Healthcheck":{{json .Spec.TaskTemplate.ContainerSpec.Healthcheck}}}}},"UpdateStatus":{{json .UpdateStatus}},"Endpoint":{"Ports":{{json .Endpoint.Ports}}}}`

// appsServiceInspect is what appsObserve reads of a service, never its whole spec (which holds its
// secrets). Endpoint.Ports is the observed Swarm endpoint, including fixed Compose and dynamically
// allocated ports. Spec.EndpointSpec alone would only describe desired publication.
type appsServiceInspect struct {
	Spec struct {
		Name         string
		Mode         struct{ Replicated *struct{ Replicas int } }
		UpdateConfig *struct{ Order string }
		TaskTemplate struct {
			ContainerSpec struct{ Healthcheck *struct{ Test []string } }
		}
	}
	UpdateStatus *struct{ State, Message string }
	Endpoint     struct {
		Ports []struct {
			Protocol                  string
			TargetPort, PublishedPort int
			PublishMode               string
		}
	}
}
