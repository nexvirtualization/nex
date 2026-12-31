// SPDX-License-Identifier: AGPL-3.0-only
package agent

// What each host has. A watchdog is on the machine it would reset, so only that host can say
// what it has. NFS storage leases need every ready member's report. Detection is sysfs only
// and never opens the device (see vmhost.LocalWatchdog); a capability that has not changed is
// not reported at all, so a settled cluster does not re-sign and re-push its authority because a
// pass ran.

import (
	"context"
	"errors"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Tests replace localWatchdog to simulate each host's hardware.
var localWatchdog = func(*Store) protocol.ClusterHostWatchdog { return vmhost.LocalWatchdog() }

// ReportClusterWatchdog updates membership on each reconcile pass so existing hosts
// can report watchdog changes without rejoining. The master writes its own row directly.
func ReportClusterWatchdog(ctx context.Context, s *Store) error {
	report := localWatchdog(s)
	if err := report.Valid(); err != nil {
		return err
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	master, current := "", (*protocol.ClusterHostWatchdog)(nil)
	if err == nil && state.Membership.Valid() == nil {
		master = state.Membership.MasterHostID
		if member, ok := clusterMemberByID(state.Membership, s.State.HostID); ok {
			current = member.Watchdog
		}
		if master == s.State.HostID && !sameClusterWatchdogReport(current, report) {
			// Like a peer origin this is a recorded observation, not a membership
			// change, so it bumps no membership generation and waits out a handover
			// rather than writing into one.
			if err = clusterAuthorityWritable(state); err == nil {
				err = applyClusterWatchdogReport(s, &state, s.State.HostID, report)
			}
		}
	}
	clusterPeerMu.Unlock()
	if err != nil || master == "" || master == s.State.HostID || sameClusterWatchdogReport(current, report) {
		return err
	}
	return postClusterAdvertise(ctx, s, map[string]any{"watchdog": report})
}

// applyClusterWatchdogReport writes one host's capability into the master's membership. It is an
// observation about that host's own hardware and nothing more: it cannot change what the cluster
// decided about the host, and an unchanged report is not written at all.
func applyClusterWatchdogReport(s *Store, state *clusterPeerState, hostID string, report protocol.ClusterHostWatchdog) error {
	for i := range state.Membership.Members {
		member := &state.Membership.Members[i]
		if member.HostID != hostID {
			continue
		}
		if sameClusterWatchdogReport(member.Watchdog, report) {
			return nil
		}
		member.Watchdog = &report
		return saveClusterPeer(s, *state)
	}
	return errors.New("no such member of this cluster")
}

func sameClusterWatchdogReport(recorded *protocol.ClusterHostWatchdog, report protocol.ClusterHostWatchdog) bool {
	return recorded != nil && *recorded == report
}
