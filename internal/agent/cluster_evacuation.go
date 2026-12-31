// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Host evacuation. The cluster master empties a host for maintenance by putting it in maintenance mode and
// moving every cluster VM off it through the same move engine an operator's move uses. What it
// owes afterwards is a return obligation (clusterVMEvacuation) on each VM's own record in
// cluster/vms.json: it is written before the VM's first move and travels in the authority replica
// with the VM, so a promoted master resumes the evacuation and a fresh Controller reads it back from the
// master's inventory (Managed.Evacuations, derived from those records). The Controller keeps
// nothing and drives nothing.
//
// The engine moves one VM per source host at a time. It tries targets in order until one accepts;
// a VM no host accepts is reported blocked with Core's own words and the evacuation waits for the
// operator. It never shuts a guest down. Moves have deterministic operation IDs (evacuation, VM,
// direction, attempt), so a restarted master drives the move it finds instead of starting another.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	// clusterEvacuationPassMu keeps two passes of the engine from working the same VMs.
	clusterEvacuationPassMu       sync.Mutex
	clusterEvacuationTickInterval = 5 * time.Second
	// pushClusterAuthorityReplicasAfterEvacuation is best effort: the probe loop pushes the
	// replica again on its own tick.
	pushClusterAuthorityReplicasAfterEvacuation = PushClusterAuthorityReplicas
	clusterEvacuationReplicaPushTO              = 10 * time.Second
)

// clusterEvacuationTextLimit bounds the Core wording kept on a VM record.
const clusterEvacuationTextLimit = 300

// evacuationRetryAfter is how long a VM waits before its move is asked for again after a refusal
// that was not about the target host.
var evacuationRetryAfter = 30 * time.Second

// clusterVMEvacuation is the master's return obligation for one VM it moves off OriginHostID. The
// VM is on its origin until its first move, away from it afterwards, and the obligation ends when
// a return move has cut over.
type clusterVMEvacuation struct {
	// ID names the request that armed the obligation; a request with another ID re-arms a blocked
	// VM. Operation IDs derive from it, the direction and Attempt.
	ID           string `json:"id"`
	OriginHostID string `json:"origin_host_id"`
	WasRunning   bool   `json:"was_running,omitempty"`
	PowerDrain   bool   `json:"power_drain,omitempty"`
	// Returning is the return direction: the VM moves back to OriginHostID.
	Returning bool `json:"returning,omitempty"`
	// Cancelled stops new moves of a VM whose move is still in flight; the move itself finishes
	// or is undone by the move engine.
	Cancelled bool `json:"cancelled,omitempty"`
	Attempt   int  `json:"attempt,omitempty"`
	// ToHostID is the host the VM was moved to, or is moving to.
	ToHostID string                     `json:"to_host_id,omitempty"`
	Refused  []clusterEvacuationRefusal `json:"refused,omitempty"`
	// Blocked is Core's reason no host took the VM (or the origin would not take it back); the
	// engine leaves the VM until the operator asks again. Stays is why the VM is not moved at all.
	// Waiting is why a move has not finished yet.
	Blocked string `json:"blocked,omitempty"`
	Stays   string `json:"stays,omitempty"`
	Waiting string `json:"waiting,omitempty"`
	// RetryAt holds back a new attempt after a refusal that was about the VM or the moment.
	RetryAt time.Time `json:"retry_at,omitzero"`
}

// clusterEvacuationRefusal is one host's refusal of a VM during this evacuation.
type clusterEvacuationRefusal struct {
	HostID string `json:"host_id"`
	Reason string `json:"reason"`
}

func clusterEvacuationText(text string) string {
	text = strings.ToValidUTF8(text, "�")
	if len(text) > clusterEvacuationTextLimit {
		text = strings.ToValidUTF8(text[:clusterEvacuationTextLimit], "")
	}
	return text
}

// evacuationOperationID is the move engine's operation ID for the obligation's current attempt.
func evacuationOperationID(ob *clusterVMEvacuation, vmID string) string {
	sum := sha256.Sum256([]byte(ob.ID + "\x00" + vmID + "\x00" + strconv.FormatBool(ob.Returning) + "\x00" + strconv.Itoa(ob.Attempt)))
	return "evac-" + hex.EncodeToString(sum[:16])
}

// changeClusterVMs applies change to the VM records under the VM lock and saves them when it
// reports a difference.
func changeClusterVMs(s *Store, change func(vms map[string]clusterVMRecord) bool) (wrote bool, err error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return false, errors.New("cluster VM ownership record is unavailable")
	}
	if !change(state.VMs) {
		return false, nil
	}
	if err = saveClusterVMs(s, state); err != nil {
		return false, errors.New("the evacuation could not be recorded durably")
	}
	return true, nil
}

// changeClusterEvacuation changes one VM's obligation. change reports whether it altered the
// record; it may drop the obligation by clearing r.Evacuation. A VM that has no obligation any
// more (it was cancelled, or the VM was deleted) is left alone.
func changeClusterEvacuation(s *Store, vmID string, change func(r *clusterVMRecord) bool) error {
	_, err := changeClusterVMs(s, func(vms map[string]clusterVMRecord) bool {
		record, ok := vms[vmID]
		if !ok || record.Evacuation == nil || !change(&record) {
			return false
		}
		vms[vmID] = record
		return true
	})
	return err
}

// clusterEvacuationMaster is this host's membership, when it is the master and may write it.
func clusterEvacuationMaster(s *Store) (protocol.ClusterMembership, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return membership, errors.New("a host evacuation is performed by the cluster master")
	}
	if err = requireClusterAuthorityWritable(s); err != nil {
		return membership, err
	}
	return membership, nil
}

// clusterEvacuationHost is the ready, non-ejected member an evacuation names.
func clusterEvacuationHost(membership protocol.ClusterMembership, hostID string) (protocol.ClusterMember, error) {
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || member.Status == "ejected" {
		return member, errors.New("no such member of this cluster")
	}
	if member.Status != "ready" {
		return member, errors.New("host " + hostID + " is not ready; a host that is not answering cannot be evacuated, because its VMs cannot be moved until it is confirmed powered off")
	}
	return member, nil
}

// evacuateCluster starts, or continues, the evacuation of hostID under request id: maintenance
// mode on, a return obligation on each of its VMs. It is idempotent per id; a request with a new id
// re-arms the VMs the engine gave up on.
func evacuateCluster(ctx context.Context, s *Store, hostID, id string) error {
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		return err
	}
	if _, err = clusterEvacuationHost(membership, hostID); err != nil {
		return err
	}
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		return err
	}
	if err = evacuationConflict(vms, hostID); err != nil {
		return err
	}
	planner, err := newEvacuationPlanner(s, membership, vms)
	if err != nil {
		return err
	}
	if err = clusterUpdateSetMaintenance(s, hostID, true); err != nil {
		return err
	}
	wrote, err := changeClusterVMs(s, func(vms map[string]clusterVMRecord) bool {
		if evacuationConflict(vms, hostID) != nil {
			return false
		}
		changed := false
		for vmID, record := range vms {
			if record.ClusterID != membership.ClusterID {
				continue
			}
			ob := record.Evacuation
			switch {
			case ob == nil && record.HostID == hostID:
				record.Evacuation = &clusterVMEvacuation{ID: id, OriginHostID: hostID, WasRunning: record.State == "running", Stays: planner.stays(record)}
			case ob != nil && ob.OriginHostID == hostID && ob.ID != id:
				// The operator asked again: what the engine gave up on is tried afresh.
				*ob = clusterVMEvacuation{ID: id, OriginHostID: hostID, WasRunning: ob.WasRunning, ToHostID: ob.ToHostID, Stays: ob.Stays}
				if record.HostID == hostID && record.PendingMigration == nil {
					ob.WasRunning, ob.Stays = record.State == "running", planner.stays(record)
					ob.ToHostID = ""
				}
			default:
				continue
			}
			vms[vmID] = record
			changed = true
		}
		return changed
	})
	if err != nil {
		return err
	}
	if wrote {
		_ = pushClusterAuthorityReplicasAfterEvacuation(ctx, s, clusterEvacuationReplicaPushTO)
	}
	return nil
}

// evacuationConflict refuses to evacuate a host that holds a VM another evacuation moved there: the
// VM's return obligation names its own origin, and only one is kept.
func evacuationConflict(vms map[string]clusterVMRecord, hostID string) error {
	for _, record := range vms {
		if ob := record.Evacuation; ob != nil && ob.OriginHostID != hostID && record.HostID == hostID {
			return errors.New("VM " + record.Spec.Name + " was moved to this host by the evacuation of host " + ob.OriginHostID + " and is not back yet; return those VMs first")
		}
	}
	return nil
}

// returnCluster arms the return of the VMs the evacuation of hostID moved. A VM that never left
// has nothing to return. With exitMaintenance the host's maintenance mode ends first; otherwise
// it must already be off, because a host in maintenance mode accepts no VM.
func returnCluster(ctx context.Context, s *Store, hostID, id string, exitMaintenance bool) error {
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		return err
	}
	member, err := clusterEvacuationHost(membership, hostID)
	if err != nil {
		return err
	}
	if member.Maintenance {
		if !exitMaintenance {
			return errors.New("host " + hostID + " is in maintenance mode; end maintenance mode first, or return the VMs together with ending it")
		}
		if err = clusterUpdateSetMaintenance(s, hostID, false); err != nil {
			return err
		}
	}
	wrote, err := changeClusterVMs(s, func(vms map[string]clusterVMRecord) bool {
		changed := false
		for vmID, record := range vms {
			ob := record.Evacuation
			if ob == nil || ob.OriginHostID != hostID {
				continue
			}
			switch {
			case record.HostID == hostID && record.PendingMigration == nil:
				// Never left, or its move was undone: nothing to return.
				record.Evacuation = nil
			case ob.Returning && ob.ID == id:
				continue
			default:
				ob.ID, ob.Returning, ob.Cancelled, ob.Attempt = id, true, false, 0
				ob.Refused, ob.Blocked, ob.Waiting = nil, "", ""
			}
			vms[vmID] = record
			changed = true
		}
		return changed
	})
	if err == nil && wrote {
		_ = pushClusterAuthorityReplicasAfterEvacuation(ctx, s, clusterEvacuationReplicaPushTO)
	}
	return err
}

// cancelClusterEvacuation stops new moves for hostID. VMs that have not moved are released; VMs
// that moved keep their obligation (return them later); a move in flight finishes or is undone by
// the move engine, and the engine settles its obligation then.
func cancelClusterEvacuation(ctx context.Context, s *Store, hostID string) error {
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		return err
	}
	if _, err = clusterEvacuationHost(membership, hostID); err != nil {
		return err
	}
	wrote, err := changeClusterVMs(s, func(vms map[string]clusterVMRecord) bool {
		changed := false
		for vmID, record := range vms {
			ob := record.Evacuation
			if ob == nil || ob.OriginHostID != hostID {
				continue
			}
			switch {
			case record.PendingMigration != nil:
				ob.Cancelled = true
			case record.HostID == hostID:
				// At its origin: nothing to move or to return, whichever way the obligation pointed.
				record.Evacuation = nil
			case ob.Returning:
				ob.Returning, ob.Attempt, ob.Refused, ob.Blocked, ob.Waiting = false, 0, nil, "", ""
			default:
				continue
			}
			vms[vmID] = record
			changed = true
		}
		return changed
	})
	if err == nil && wrote {
		_ = pushClusterAuthorityReplicasAfterEvacuation(ctx, s, clusterEvacuationReplicaPushTO)
	}
	return err
}

// loadClusterEvacuationVMs reads the master's VM records. The map is the caller's own copy.
func loadClusterEvacuationVMs(s *Store) (map[string]clusterVMRecord, error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return nil, errors.New("cluster VM ownership record is unavailable")
	}
	return state.VMs, nil
}

// RunClusterEvacuations advances the master's evacuations until ctx ends. It is cheap while none
// exists.
func RunClusterEvacuations(ctx context.Context, s *Store) {
	ticker := time.NewTicker(clusterEvacuationTickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			advanceClusterHostPower(ctx, s)
			AdvanceClusterEvacuations(ctx, s)
		}
	}
}

// evacuationPass is one pass of the engine over the master's obligations.
type evacuationPass struct {
	ctx        context.Context
	s          *Store
	membership protocol.ClusterMembership
	planner    *evacuationPlanner
}

// AdvanceClusterEvacuations takes every obligation one step: settle the move it finds, or begin
// the next one. It is safe to call after any restart; the records decide where it stands.
func AdvanceClusterEvacuations(ctx context.Context, s *Store) {
	clusterEvacuationPassMu.Lock()
	defer clusterEvacuationPassMu.Unlock()
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		return
	}
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		return
	}
	byOrigin := map[string][]clusterVMRecord{}
	for _, record := range vms {
		if ob := record.Evacuation; ob != nil && record.ClusterID == membership.ClusterID {
			byOrigin[ob.OriginHostID] = append(byOrigin[ob.OriginHostID], record)
		}
	}
	pass := &evacuationPass{ctx: ctx, s: s, membership: membership}
	for _, origin := range slices.Sorted(maps.Keys(byOrigin)) {
		// One move per source host at a time: a live move can take hours.
		busy := false
		for _, record := range evacuationOrder(byOrigin[origin]) {
			if ctx.Err() != nil {
				return
			}
			if pass.step(record.VMID, busy) {
				busy = true
			}
		}
	}
}

// step takes one VM's obligation forward and reports whether a move of it is still in flight, which
// takes its source host's one move slot.
func (e *evacuationPass) step(vmID string, slotTaken bool) bool {
	record, err := loadClusterVMMigration(e.s, vmID)
	ob := record.Evacuation
	if err != nil || ob == nil {
		return false
	}
	op := evacuationOperationID(ob, vmID)
	if p := record.PendingMigration; p != nil {
		if p.OperationID != op {
			e.note(vmID, "VM is being moved by another operation ("+p.OperationID+"); the evacuation continues when that ends")
			return false
		}
		return e.settle(record, driveClusterVMMigration(e.ctx, e.s, vmID, op, nil), p.TargetHostID)
	}
	if last := record.LastMigration; last != nil && last.OperationID == op {
		// The master's own tick finished this move before this pass looked at it.
		return e.settle(record, last, ob.ToHostID)
	}
	if ob.PowerDrain {
		origin, _ := clusterMemberByID(e.membership, ob.OriginHostID)
		if origin.Status != "ready" || origin.Power == nil || origin.Power.ID != ob.ID || !origin.Power.Active() {
			e.change(vmID, func(r *clusterVMRecord) bool {
				if r.PendingMigration != nil || r.Evacuation.ID != ob.ID {
					return false
				}
				r.Evacuation = nil
				return true
			})
			return false
		}
		if origin.Power.Stage != "move" {
			return false
		}
		if record.State != "running" {
			e.block(vmID, nil, "the VM is no longer running")
			return false
		}
	}
	switch {
	case ob.Stays != "" || ob.Blocked != "" || slotTaken || time.Now().Before(ob.RetryAt):
		return false
	case ob.Returning && record.HostID == ob.OriginHostID:
		e.change(vmID, func(r *clusterVMRecord) bool { r.Evacuation = nil; return true })
		return false
	// An HA obligation only waits to be armed to return; it never moves the VM off its origin.
	case !ob.Returning && (record.HostID != ob.OriginHostID || strings.HasPrefix(ob.ID, clusterHAPrefix)):
		return false
	}
	return e.issue(record)
}

// issue begins the VM's next move: back to its origin, or to the first host that accepts it.
func (e *evacuationPass) issue(record clusterVMRecord) bool {
	ob, vmID := *record.Evacuation, record.VMID
	var targets []string
	if ob.Returning {
		origin, ok := clusterMemberByID(e.membership, ob.OriginHostID)
		if !ok || origin.Status != "ready" || origin.Maintenance {
			e.note(vmID, "host "+ob.OriginHostID+" is not ready to take the VM back yet")
			return false
		}
		targets = []string{ob.OriginHostID}
	} else {
		var cover clusterHACover
		if ob.PowerDrain {
			var covered bool
			if cover, covered = hostPowerHAPolicy(e.membership.HA, record); !covered {
				e.block(vmID, nil, "no active HA policy covers the VM; it will be shut down")
				return false
			}
		}
		if e.planner == nil {
			vms, err := loadClusterEvacuationVMs(e.s)
			if err == nil {
				e.planner, err = newEvacuationPlanner(e.s, e.membership, vms)
			}
			if err != nil {
				e.note(vmID, err.Error())
				return false
			}
		}
		var why string
		var vmLevel bool
		targets, why, vmLevel = e.planner.candidates(record, ob.Refused)
		if ob.PowerDrain {
			pass := newClusterHAPass(e.ctx, e.s, e.membership, e.planner.vms)
			targets = pass.order(targets, vmID, cover.Policy)
		}
		if len(targets) == 0 {
			if vmLevel && !ob.PowerDrain {
				e.note(vmID, why)
				return false
			}
			e.block(vmID, ob.Refused, why)
			return false
		}
	}
	op := evacuationOperationID(&ob, vmID)
	for _, target := range targets {
		outcome, err := beginClusterVMMigration(e.ctx, e.s, op, protocol.ClusterVMMigrateRequest{VMID: vmID, TargetHostID: target})
		if err != nil {
			switch {
			case !errors.Is(err, errClusterVMMigrationTargetRefused):
				// A backup running, a pending snapshot, a move in flight: it passes, and the next pass asks again.
				e.note(vmID, err.Error())
				return false
			case ob.Returning:
				e.block(vmID, nil, "cannot move back to host "+ob.OriginHostID+": "+err.Error())
				return false
			}
			ob.Refused = append(ob.Refused, clusterEvacuationRefusal{HostID: target, Reason: clusterEvacuationText(err.Error())})
			continue
		}
		if outcome == nil {
			e.change(vmID, func(r *clusterVMRecord) bool {
				r.Evacuation.ToHostID, r.Evacuation.Refused = target, ob.Refused
				return true
			})
			outcome = driveClusterVMMigration(e.ctx, e.s, vmID, op, nil)
		}
		return e.settle(record, outcome, target)
	}
	e.block(vmID, ob.Refused, "")
	return false
}

// settle records what a move's outcome means for the obligation. It reports whether the move is
// still in flight.
func (e *evacuationPass) settle(record clusterVMRecord, outcome *clusterVMMigrationOutcome, target string) bool {
	switch outcome.Status {
	case "succeeded":
		e.change(record.VMID, func(r *clusterVMRecord) bool {
			ob := r.Evacuation
			if ob.PowerDrain {
				if cover, ok := hostPowerHAPolicy(e.membership.HA, *r); ok && cover.Policy.Return.Mode != protocol.HAReturnStay {
					r.Evacuation = &clusterVMEvacuation{ID: clusterHAPrefix + ob.ID, OriginHostID: ob.OriginHostID, WasRunning: true, ToHostID: r.HostID}
					return true
				}
				r.Evacuation = nil
				return true
			}
			if ob.Returning && r.HostID == ob.OriginHostID {
				r.Evacuation = nil
				return true
			}
			changed := ob.ToHostID != r.HostID || ob.Waiting != "" || ob.Cancelled || len(ob.Refused) != 0
			ob.ToHostID, ob.Waiting, ob.Cancelled, ob.Refused = r.HostID, "", false, nil
			return changed
		})
		return false
	case "failed":
		reason := clusterEvacuationText(outcome.Error)
		own := outcome.TargetRefused
		e.change(record.VMID, func(r *clusterVMRecord) bool {
			ob := r.Evacuation
			ob.Attempt++
			ob.ToHostID, ob.Waiting = "", ""
			switch {
			case ob.Cancelled && ob.Returning:
				ob.Returning, ob.Cancelled, ob.Attempt = false, false, 0
			case ob.Cancelled:
				r.Evacuation = nil
			case !own:
				// About the VM or the moment, not this host: nobody is blamed. The move is asked for
				// again, under a new operation, once the pause is over.
				ob.Waiting, ob.RetryAt = reason, time.Now().UTC().Add(evacuationRetryAfter)
			case ob.Returning:
				ob.Blocked = clusterEvacuationText("cannot move back to host " + ob.OriginHostID + ": " + reason)
			default:
				ob.Refused = append(ob.Refused, clusterEvacuationRefusal{HostID: target, Reason: reason})
			}
			return true
		})
		return false
	}
	e.change(record.VMID, func(r *clusterVMRecord) bool {
		ob := r.Evacuation
		// A running move reports nothing worth showing; a move that waits for the operator says why.
		waiting := ""
		if outcome.Status == "needs_attention" {
			waiting = clusterEvacuationText(outcome.Error)
		}
		changed := ob.Waiting != waiting || ob.ToHostID != target
		ob.Waiting, ob.ToHostID = waiting, target
		return changed
	})
	return true
}

// note records why a VM waits, and block why no host took it.
func (e *evacuationPass) note(vmID, reason string) {
	reason = clusterEvacuationText(reason)
	e.change(vmID, func(r *clusterVMRecord) bool {
		changed := r.Evacuation.Waiting != reason
		r.Evacuation.Waiting = reason
		return changed
	})
}

func (e *evacuationPass) block(vmID string, refused []clusterEvacuationRefusal, why string) {
	reason := clusterEvacuationText(evacuationBlockedReason(refused, why))
	e.change(vmID, func(r *clusterVMRecord) bool {
		ob := r.Evacuation
		if !ob.Returning && r.State != "running" && r.State != "starting" {
			// A stopped VM that no host takes is not touched by the host's restart: it stays and is
			// listed, and nothing waits for the operator on its account.
			ob.Stays, ob.Blocked, ob.Waiting, ob.Refused = "This stopped VM stays here: "+reason, "", "", nil
			return true
		}
		ob.Blocked, ob.Waiting, ob.Refused = reason, "", refused
		return true
	})
}

func (e *evacuationPass) change(vmID string, change func(r *clusterVMRecord) bool) {
	// A record that cannot be written is found again, unchanged, by the next pass.
	_ = changeClusterEvacuation(e.s, vmID, change)
}
