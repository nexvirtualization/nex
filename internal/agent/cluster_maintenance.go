// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The master persists each host's drain flag in cluster/peer.json. A fresh Controller
// recovers it from Inventory.Managed.Membership without a separate database entry.
//
// Draining blocks new placements, definition transitions and starts. Admitted placements
// complete, running guests keep running, and stop, shutdown, force-stop, local recovery
// and member convergence remain available. Draining leaves execution ownership and the
// membership generation unchanged so in-flight placements and inventory stay valid.
//
// The master decides shared VM starts. Members can refuse early and decide local starts
// without contacting the master. Their join-time membership can be stale, so they check
// the signed replica. Flag changes update its contents without advancing the generation.
// While connected, members normally catch up within one probe interval. During outages,
// local power operations rely on the last successful push.

import (
	"context"
	"errors"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const clusterMaintenanceReplicaPushTimeout = 20 * time.Second

var pushClusterAuthorityReplicasAfterMaintenance = PushClusterAuthorityReplicas

// maintenanceRefused fits the placement error limit and lets the Controller match
// the same message in command results and placement preflights.
const maintenanceRefused = "the selected VM host is in maintenance mode; take it out of maintenance before placing or starting VMs on it"

// clusterMaintenanceRefusal answers from an already-loaded membership, so no caller has to take
// the peer lock while it holds the VM lock.
func clusterMaintenanceRefusal(membership protocol.ClusterMembership, hostID string) error {
	for _, member := range membership.Members {
		if member.HostID == hostID && member.Maintenance {
			return errors.New(maintenanceRefused)
		}
	}
	return nil
}

// clusterHostInMaintenance reads this host's freshest known membership. It is used where no
// membership is loaded yet, and never while the peer lock is held.
func clusterHostInMaintenance(s *Store, hostID string) error {
	membership, err := Membership(s)
	if err != nil {
		// Not a maintenance refusal: the caller's own membership requirement decides.
		return nil
	}
	return clusterMaintenanceRefusal(maintenanceMembershipFor(s, membership), hostID)
}

// maintenanceMembershipFor reads the verified replica on members because their local
// membership can be stale. It falls back to the local record without merging the two.
func maintenanceMembershipFor(s *Store, own protocol.ClusterMembership) protocol.ClusterMembership {
	if own.MasterHostID == s.State.HostID {
		return own
	}
	record, err := loadClusterReplica(s)
	if err != nil || record == nil || !record.Verified {
		return own
	}
	replica := record.Replica.Membership
	if replica.ClusterID != own.ClusterID || replica.MasterHostID != own.MasterHostID || replica.Valid() != nil {
		return own
	}
	return replica
}

// ExecuteClusterMaintenance records the desired drain state on the master.
// Setting the same state again succeeds, so retries after a lost reply are safe.
func ExecuteClusterMaintenance(s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if v == nil || v.Action != "maintenance" {
		result.Error = "maintenance command carries no maintenance request"
		return result
	}
	if err := v.Valid(); err != nil {
		result.Error = err.Error()
		return result
	}
	clusterPeerMu.Lock()
	unlock := func() { clusterPeerMu.Unlock() }
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Valid() != nil {
		unlock()
		result.Error = "cluster membership is unavailable"
		return result
	}
	if state.Membership.MasterHostID != s.State.HostID || v.Membership.MasterHostID != s.State.HostID {
		unlock()
		result.Error = "only the cluster master records maintenance mode"
		return result
	}
	// A drain is a durable membership write, so it waits for a master change in flight. The
	// refusal is checked against the bytes this call is about to rewrite, under the lock it
	// already holds.
	if err = clusterAuthorityWritable(state); err != nil {
		unlock()
		result.Error = err.Error()
		return result
	}
	if v.ExpectedVersion != 0 && v.ExpectedVersion != state.Membership.Generation {
		unlock()
		result.Error = "cluster membership changed since this request was composed; review the cluster and try again"
		return result
	}
	index := -1
	for i, member := range state.Membership.Members {
		if member.HostID == v.MemberHostID {
			index = i
		}
	}
	if index < 0 {
		unlock()
		result.Error = "no such member of this cluster"
		return result
	}
	if state.Membership.Members[index].Status == "ejected" {
		unlock()
		result.Error = "an ejected host has no maintenance state"
		return result
	}
	if p := state.Membership.Members[index].Power; !v.Enabled && p != nil && p.Active() && !p.Forced() {
		unlock()
		result.Error = "This host is shutting down or restarting. Wait for that to finish."
		return result
	}
	changed := false
	if state.Membership.Members[index].Maintenance != v.Enabled {
		state.Membership.Members[index].Maintenance = v.Enabled
		state.Membership.Members[index].MaintenanceSince = time.Time{}
		if v.Enabled {
			state.Membership.Members[index].MaintenanceSince = time.Now().UTC()
		}
		// The generation is deliberately not bumped: a drain is not a membership change,
		// and bumping it would invalidate every in-flight placement and published
		// inventory in the cluster for a flag no peer check depends on.
		if err = saveClusterPeer(s, state); err != nil {
			unlock()
			// The flag may or may not be on disk; the next inventory report states the
			// truth, and an exact retry is safe either way.
			result.Status, result.Error = "needs_attention", "maintenance mode could not be recorded durably"
			return result
		}
		changed = true
	}
	unlock()
	result.Status = "succeeded"
	if changed {
		// Push now so members can enforce the drain before the next probe. The master's
		// save determines success. Unreachable members catch up on later ticks, and
		// their replica and connection status show the lag.
		_ = pushClusterAuthorityReplicasAfterMaintenance(context.Background(), s, clusterMaintenanceReplicaPushTimeout)
	}
	return result
}
