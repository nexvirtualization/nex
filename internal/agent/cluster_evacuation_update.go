// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The rollout's use of host evacuation (running_vms evacuate). The coordinator drains a host by
// asking the evacuation engine to empty it and returns the VMs after the host is back in service;
// the engine, not the coordinator, moves the VMs and keeps the per-VM return obligations.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// clusterUpdateEvacuationSettle is how long a host whose evacuation has finished may still list running
// guests (a move that has just cut over, a guest Core cannot move) before the rollout pauses.
var clusterUpdateEvacuationSettle = 2 * time.Minute

// clusterEvacuationDriver is how the rollout reaches the evacuation engine; a lab replaces it.
type clusterEvacuationDriver interface {
	// Plan is what evacuating hostID would do now.
	Plan(ctx context.Context, hostID string) (protocol.ClusterEvacuationPreview, error)
	// Evacuate puts hostID in maintenance mode and records its VMs' return obligations under id;
	// repeating it with the same id changes nothing.
	Evacuate(ctx context.Context, hostID, id string) error
	// Return arms the return of the VMs moved off hostID, which must be out of maintenance mode.
	Return(ctx context.Context, hostID, id string) error
	// Status is the evacuation of hostID, absent once no VM is owed back.
	Status(hostID string) (protocol.ClusterEvacuation, bool, error)
}

var clusterUpdateEvacuation = func(s *Store) clusterEvacuationDriver { return liveClusterEvacuation{s} }

type liveClusterEvacuation struct{ s *Store }

func (d liveClusterEvacuation) Plan(ctx context.Context, hostID string) (protocol.ClusterEvacuationPreview, error) {
	return clusterEvacuationPreview(ctx, d.s, hostID)
}

func (d liveClusterEvacuation) Evacuate(ctx context.Context, hostID, id string) error {
	return evacuateCluster(ctx, d.s, hostID, id)
}

func (d liveClusterEvacuation) Return(ctx context.Context, hostID, id string) error {
	return returnCluster(ctx, d.s, hostID, id, false)
}

func (d liveClusterEvacuation) Status(hostID string) (protocol.ClusterEvacuation, bool, error) {
	vms, err := loadClusterEvacuationVMs(d.s)
	if err != nil {
		return protocol.ClusterEvacuation{}, false, err
	}
	for _, evacuation := range clusterEvacuationStatus(vms) {
		if evacuation.HostID == hostID {
			return evacuation, true, nil
		}
	}
	return protocol.ClusterEvacuation{}, false, nil
}

// clusterUpdateEvacuationID names one direction of one host's evacuation in one rollout attempt, so
// a host sent through the step again (after an operator resumed a pause) arms its VMs afresh.
func clusterUpdateEvacuationID(rolloutID, hostID, direction string, attempt int) string {
	sum := sha256.Sum256([]byte(rolloutID + "\x00" + hostID + "\x00" + direction + "\x00" + strconv.Itoa(attempt)))
	return "ru-evac-" + hex.EncodeToString(sum[:12])
}

// evacuationStep is one pass of a rollout step that waits on the evacuation engine. The zero value
// asks again on the next pass.
type evacuationStep struct {
	done bool
	// wait is what the step is waiting for; it counts against the step's timeout.
	wait string
	// pause is Core's reason the rollout needs the operator.
	pause string
}

// drainByEvacuation is the drain of a host under running_vms evacuate. running is what the host
// reports running. The host is drained once its evacuation has no VM left to move and nothing runs.
func (c *clusterUpdateCoordinator) drainByEvacuation(ctx context.Context, r *protocol.ClusterUpdateRollout, host *protocol.ClusterUpdateHost, running []string, now time.Time) evacuationStep {
	if !host.EvacuatedByUpdate {
		// Recorded before the first VM is asked to move, as the guests a shutdown will stop are: the
		// record is saved and replicated first, so a crash never forgets the return the rollout owes.
		host.EvacuatedByUpdate = true
		return evacuationStep{}
	}
	if key := "evacuate|" + r.ID + "|" + host.HostID + "|" + strconv.Itoa(host.Attempt); c.replicatedFor != key {
		if err := c.replicate(ctx); err != nil {
			return evacuationStep{wait: "the rollout record is not yet on the cluster's members, so no VM is moved: " + err.Error()}
		}
		c.replicatedFor = key
	}
	driver := clusterUpdateEvacuation(c.s)
	if err := driver.Evacuate(ctx, host.HostID, clusterUpdateEvacuationID(r.ID, host.HostID, "evacuate", host.Attempt)); err != nil {
		return evacuationStep{pause: err.Error()}
	}
	evacuation, present, err := driver.Status(host.HostID)
	switch {
	case err != nil:
		return evacuationStep{wait: err.Error()}
	case present && evacuation.State == protocol.ClusterEvacuationNeedsAttention:
		return evacuationStep{pause: evacuation.Message + " Resume the rollout to try again, or abort it."}
	case present && evacuation.State == protocol.ClusterEvacuationMoving:
		return evacuationStep{wait: "VMs are still moving off the host"}
	case len(running) == 0:
		return evacuationStep{done: true}
	case host.DeadlineAt.IsZero():
		host.DeadlineAt = now.Add(clusterUpdateEvacuationSettle)
		return evacuationStep{}
	case now.Before(host.DeadlineAt):
		return evacuationStep{}
	}
	return evacuationStep{pause: "these guests still run on the host and Core cannot move them: " + strings.Join(running, ", ") + "; shut them down, then resume the rollout"}
}

// returnEvacuated puts the VMs the rollout moved off host back, once the host is out of
// maintenance mode. direction is the evacuation ID's suffix, so an abort's return is its own.
func (c *clusterUpdateCoordinator) returnEvacuated(ctx context.Context, r *protocol.ClusterUpdateRollout, host *protocol.ClusterUpdateHost, direction string) evacuationStep {
	driver := clusterUpdateEvacuation(c.s)
	if err := driver.Return(ctx, host.HostID, clusterUpdateEvacuationID(r.ID, host.HostID, direction, host.Attempt)); err != nil {
		return evacuationStep{pause: err.Error()}
	}
	evacuation, present, err := driver.Status(host.HostID)
	switch {
	case err != nil:
		return evacuationStep{wait: err.Error()}
	case !present:
		host.EvacuatedByUpdate = false
		return evacuationStep{done: true}
	case evacuation.State == protocol.ClusterEvacuationNeedsAttention:
		return evacuationStep{pause: evacuation.Message + " Resume the rollout to try again, or abort it."}
	}
	return evacuationStep{wait: "VMs are still moving back to the host"}
}

// evacuationPreflight refuses a rollout that cannot evacuate: fewer than two ready hosts, a host
// an earlier evacuation has not been returned to, or a VM no other host can take. order is the hosts
// the rollout will update.
func (c *clusterUpdateCoordinator) evacuationPreflight(ctx context.Context, ready int, order []string) error {
	if ready < 2 {
		return updateRefusal("evacuation_impossible", "evacuation needs at least two ready hosts to move VMs between; use running_vms refuse or shutdown")
	}
	driver := clusterUpdateEvacuation(c.s)
	for _, hostID := range order {
		if _, owed, err := driver.Status(hostID); err != nil {
			return updateRefusal("cluster_unavailable", "%s", err.Error())
		} else if owed {
			return updateRefusal("evacuation_pending", "host %s still has VMs an earlier evacuation moved; return them first", hostID)
		}
		plan, err := driver.Plan(ctx, hostID)
		if err != nil {
			return updateRefusal("evacuation_impossible", "host %s cannot be evacuated: %s", hostID, err.Error())
		}
		var blocked []string
		for _, vm := range plan.VMs {
			// A stopped VM is not touched by the host's restart: when it cannot move it stays, listed.
			if vm.State == protocol.ClusterEvacuationVMBlocked && vm.WasRunning {
				blocked = append(blocked, vm.Name+" ("+vm.Reason+")")
			}
		}
		if len(blocked) > 0 {
			return updateRefusal("evacuation_impossible", "host %s cannot be evacuated: VM %s cannot be moved; use running_vms shutdown, or fix that first", hostID, strings.Join(blocked, ", "))
		}
	}
	return nil
}
