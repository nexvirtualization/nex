// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The cluster rollout coordinator. A rollout is one durable job on the cluster master
// (cluster/update.json beside cluster/peer.json, replicated as the authority section update_rollout):
// stage the release everywhere, then update one host at a time, members first and the master
// last. The Controller only asks (the cluster-update command) and reads the record back from
// inventory; the coordinator needs neither it nor a browser to finish. Each pass of Advance
// moves the record at most one step. The record is written before the first guest shutdown and
// when a pass ends, and may lag the last host step by one pass; crash safety rests on every host
// step being idempotent on its StepID (a replayed step is the same step, never a second action),
// so a coordinator that crashes or a master that reboots resumes from the file. Hosts' own
// progress lives in their state.json.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterUpdateStateFile = "cluster/update.json"

// Rollout step names, in the order a host passes through them.
const (
	stagePending    = "pending"
	stageStaged     = "staged"
	stageDrain      = "drain"
	stageActivate   = "activate"
	stageBoot       = "boot"
	stageConfirm    = "confirm"
	stageRelease    = "release"
	stageRestart    = "restart"
	stageSoak       = "soak"
	stageDone       = "done"
	stageRolledBack = "rolled_back"
)

// ClusterUpdateError is a refusal with a stable code and one literal message.
type ClusterUpdateError struct{ Code, Message string }

func (e *ClusterUpdateError) Error() string { return e.Code + ": " + e.Message }

func updateRefusal(code, format string, args ...any) *ClusterUpdateError {
	return &ClusterUpdateError{Code: code, Message: fmt.Sprintf(format, args...)}
}

var (
	// clusterUpdateMu serializes the coordinator and its writes to cluster/update.json.
	clusterUpdateMu sync.Mutex

	// There is no HA setting yet (HA is planned and unavailable); the seam is where its
	// maintenance capability will be read, and a rollout refuses while it is true.
	clusterUpdateHAEnabled = func(*Store) bool { return false }
	// The Controller's api_epoch arrives with ReportResponse.controller (controller-epoch-v1),
	// which does not exist yet: until it does the epoch is unknown.
	clusterUpdateControllerEpoch = func(*Store) (int, bool) { return 0, false }

	pushClusterAuthorityReplicasAfterUpdate = PushClusterAuthorityReplicas

	clusterUpdateStepTimeout  = 6 * time.Hour
	clusterUpdateBootDeadline = 30 * time.Minute
	clusterUpdateMinSoak      = 60 * time.Second
	clusterUpdateMaintenance  = clusterUpdateSetMaintenance
	clusterUpdateNow          = func() time.Time { return time.Now().UTC() }
	clusterUpdatePeerFactory  = func(s *Store) clusterUpdatePeers { return liveClusterUpdatePeers{s} }
	// Admission projection seam lets tests overlap competing authority writes.
	clusterUpdateAuthorityProjection = buildClusterAuthorityReplicaWithVMs
	clusterUpdateTickInterval        = 5 * time.Second
	clusterUpdateReplicaPushTO       = 10 * time.Second
	// clusterUpdateRetryPause is how long a guest step that the host reported as failed waits before
	// the coordinator asks again under a new step identity.
	clusterUpdateRetryPause = 15 * time.Second
	// clusterUpdateRetryWindow bounds how long a guest step that fails for a reason the host may get
	// over by itself (libvirt not up after a reboot, a mount not there yet) is asked again before
	// the rollout pauses needs_attention with the host's words.
	clusterUpdateRetryWindow = 5 * time.Minute
	// clusterUpdateAbortWindow bounds the coordinator's own retries of an abort's cleanup on one host
	// (a host that is still rebooting is the usual reason); afterwards only an operator's abort
	// tries again.
	clusterUpdateAbortWindow = 30 * time.Minute
	// clusterUpdatePassTimeout bounds one pass of Advance, which holds the lock a pause or an abort
	// waits for, so a cluster of unreachable hosts cannot hold it for long.
	clusterUpdatePassTimeout = 3 * time.Minute
)

// clusterUpdatePeers is how the coordinator reaches a host, itself included.
type clusterUpdatePeers interface {
	Status(ctx context.Context, member protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error)
	Step(ctx context.Context, member protocol.ClusterMember, step protocol.ClusterUpdateStep) (protocol.ClusterUpdateStepResult, error)
}

func clusterUpdatePath(s *Store) string { return filepath.Join(s.dir, clusterUpdateStateFile) }

// LoadClusterUpdate returns the master's rollout record, or nil when no rollout was ever started.
func LoadClusterUpdate(s *Store) (*protocol.ClusterUpdateRollout, error) {
	b, err := os.ReadFile(clusterUpdatePath(s))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r protocol.ClusterUpdateRollout
	if err = json.Unmarshal(b, &r); err != nil || r.Valid() != nil {
		return nil, errors.New("cluster update record is invalid")
	}
	// A record of another cluster (this host left one and started its own) is no rollout of this one.
	if s.State.ClusterID != "" && r.ClusterID != s.State.ClusterID {
		return nil, nil
	}
	return &r, nil
}

func saveClusterUpdate(s *Store, r *protocol.ClusterUpdateRollout) error {
	if err := r.Valid(); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterUpdatePath(s), b, 0600)
}

// clusterUpdateActive reports whether a rollout still owns the cluster.
func clusterUpdateActive(r *protocol.ClusterUpdateRollout) bool {
	return r != nil && (r.State == protocol.ClusterUpdateRunning || r.State == protocol.ClusterUpdatePaused)
}

// clusterUpdateInProgress reports whether this master's rollout still owns the cluster, so hosts
// may run different builds. An unreadable record counts as one.
func clusterUpdateInProgress(s *Store) bool {
	r, err := LoadClusterUpdate(s)
	return err != nil || clusterUpdateActive(r)
}

type clusterUpdateCoordinator struct {
	s     *Store
	peers clusterUpdatePeers
	// replicatedFor names the guest list the cluster's members last acknowledged; it is only an
	// optimisation (a fresh coordinator replicates once more), never a record.
	replicatedFor string
}

// NewClusterUpdateCoordinator is the coordinator of this host's store; it does work only while the
// host is the cluster master.
func NewClusterUpdateCoordinator(s *Store) *clusterUpdateCoordinator {
	return &clusterUpdateCoordinator{s: s, peers: clusterUpdatePeerFactory(s)}
}

// parseClusterUpdateStepTimeout accepts a Go duration of one second or more.
func parseClusterUpdateStepTimeout(v string) (time.Duration, bool) {
	d, err := time.ParseDuration(v)
	return d, err == nil && d >= time.Second
}

// RunClusterUpdateCoordinator advances the rollout until ctx ends. It is cheap while none exists.
func RunClusterUpdateCoordinator(ctx context.Context, s *Store) {
	// NEX_CLUSTER_UPDATE_STEP_TIMEOUT shortens the six-hour step timeout (a Go duration, one second or
	// more) so a lab can watch a refuse-policy pause; the unit's environment is root's to set.
	if v := os.Getenv("NEX_CLUSTER_UPDATE_STEP_TIMEOUT"); v != "" {
		if d, ok := parseClusterUpdateStepTimeout(v); ok {
			clusterUpdateStepTimeout = d
		} else {
			log.Printf("cluster update: ignoring NEX_CLUSTER_UPDATE_STEP_TIMEOUT=%q: want a Go duration of one second or more", v)
		}
	}
	c := NewClusterUpdateCoordinator(s)
	ticker := time.NewTicker(clusterUpdateTickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = c.Advance(ctx)
		}
	}
}

// masterMembership is the master's own writable membership, or a refusal.
func (c *clusterUpdateCoordinator) masterMembership() (protocol.ClusterMembership, error) {
	membership, err := Membership(c.s)
	if err != nil {
		return membership, updateRefusal("cluster_unavailable", "cluster membership is unavailable")
	}
	if membership.MasterHostID != c.s.State.HostID {
		return membership, updateRefusal("not_cluster_master", "only the cluster master runs a rollout")
	}
	if err = requireClusterAuthorityWritable(c.s); err != nil {
		return membership, updateRefusal("authority_unavailable", "%s", err.Error())
	}
	return membership, nil
}

// ClusterUpdatePlan is a successful preflight: the order the hosts would be updated in, and the
// hosts that already run and have committed the release, which the rollout leaves alone.
type ClusterUpdatePlan struct {
	Sequence uint64   `json:"sequence"`
	Order    []string `json:"order"`
	Current  []string `json:"current,omitempty"`
}

// Start validates the whole cluster, then (unless dryRun) records the rollout. The rollout ID is the
// request ID: an exact replay returns the rollout it already made, a different request while one
// is active is refused.
func (c *clusterUpdateCoordinator) Start(ctx context.Context, requestID string, req protocol.ClusterUpdateRequest) (*protocol.ClusterUpdateRollout, *ClusterUpdatePlan, error) {
	clusterUpdateMu.Lock()
	defer clusterUpdateMu.Unlock()
	if requestID == "" || len(requestID) > 128 {
		return nil, nil, updateRefusal("invalid_request", "a rollout needs a request_id")
	}
	if err := req.Valid("update-rollout"); err != nil {
		return nil, nil, updateRefusal("invalid_request", "%s", err.Error())
	}
	existing, err := LoadClusterUpdate(c.s)
	if err != nil {
		return nil, nil, updateRefusal("cluster_unavailable", "%s", err.Error())
	}
	if existing != nil && existing.ID == requestID && !req.DryRun {
		if existing.Sequence != req.Sequence || clusterUpdateVMsPolicy(protocol.ClusterUpdateRequest{RunningVMs: existing.RunningVMs}) != clusterUpdateVMsPolicy(req) {
			return nil, nil, updateRefusal("request_conflict", "this request_id started a different rollout")
		}
		return existing, nil, nil
	}
	if clusterUpdatePendingControl(existing) != nil {
		return nil, nil, updateRefusal("control_pending", "retry the pending rollout control before starting another rollout")
	}
	membership, err := c.masterMembership()
	if err != nil {
		return nil, nil, err
	}
	plan, err := c.preflight(ctx, membership, existing, req)
	if err != nil || req.DryRun {
		return nil, plan, err
	}
	now := clusterUpdateNow()
	r := &protocol.ClusterUpdateRollout{ID: requestID, ClusterID: membership.ClusterID, Sequence: req.Sequence,
		RunningVMs: clusterUpdateVMsPolicy(req), State: protocol.ClusterUpdateRunning, Phase: "staging",
		MembershipGeneration: membership.Generation, CreatedAt: now, UpdatedAt: now}
	// A host that already runs the release (a member that joined on it, a host an aborted rollout
	// had already updated) has nothing left to do; it stays in the record so finalize reads it.
	for _, id := range plan.Current {
		r.Hosts = append(r.Hosts, protocol.ClusterUpdateHost{HostID: id, Stage: stageDone})
	}
	for _, id := range plan.Order {
		r.Hosts = append(r.Hosts, protocol.ClusterUpdateHost{HostID: id, Stage: stagePending})
	}
	if err = saveClusterUpdateAdmitted(c.s, r); err != nil {
		return nil, nil, err
	}
	c.pushReplica(ctx)
	return r, plan, nil
}

func clusterUpdateVMsPolicy(req protocol.ClusterUpdateRequest) string {
	if req.RunningVMs == "" {
		return "refuse"
	}
	return req.RunningVMs
}

// preflight is every check that can refuse a rollout before anything changes. It asks each host
// to verify the release (a read of signed metadata) and records nothing.
func (c *clusterUpdateCoordinator) preflight(ctx context.Context, membership protocol.ClusterMembership, existing *protocol.ClusterUpdateRollout, req protocol.ClusterUpdateRequest) (*ClusterUpdatePlan, error) {
	if clusterUpdateActive(existing) {
		state := existing.State
		if clusterUpdateAborting(existing) {
			state = "being aborted (the abort has not yet put everything back)"
		}
		return nil, updateRefusal("rollout_in_progress", "rollout %s is still %s; finish or abort it first", existing.ID, state)
	}
	if clusterUpdateHAEnabled(c.s) {
		return nil, updateRefusal(protocol.ClusterUpdateHAEnabled, "HA is enabled and has no maintenance capability yet; turn HA off before updating the cluster")
	}
	policy := clusterUpdateVMsPolicy(req)
	type view struct {
		member  protocol.ClusterMember
		status  protocol.ClusterUpdateHostStatus
		current bool // already runs and has committed the release
	}
	var views []view
	var master protocol.ClusterUpdateHostStatus
	for _, member := range membership.Members {
		if member.Status == "ejected" {
			continue
		}
		if member.Power != nil && member.Power.Active() {
			return nil, updateRefusal(protocol.ClusterUpdateHostBusy, "host %s has an active power request", clusterMemberName(member))
		}
		if member.Status != "ready" {
			return nil, updateRefusal("member_not_ready", "host %s is %s; every member must be ready before a rollout", clusterMemberName(member), member.Status)
		}
		if member.Maintenance {
			return nil, updateRefusal(protocol.ClusterUpdateHostBusy, "host %s is in maintenance mode; take it out before a rollout", clusterMemberName(member))
		}
		check, err := c.peers.Step(ctx, member, protocol.ClusterUpdateStep{RolloutID: "preflight", StepID: clusterUpdateStepID("preflight", member.HostID, "check", 0), Action: "check", Sequence: req.Sequence})
		if err != nil {
			return nil, updateRefusal("host_unreachable", "host %s cannot be reached for the update check", clusterMemberName(member))
		}
		if check.Code != "" {
			return nil, updateRefusal(check.Code, "host %s: %s", clusterMemberName(member), check.Message)
		}
		status, err := c.peers.Status(ctx, member)
		if err != nil {
			return nil, updateRefusal("host_unreachable", "host %s did not report its update status", clusterMemberName(member))
		}
		views = append(views, view{member: member, status: status})
		if member.HostID == membership.MasterHostID {
			master = status
		}
	}
	if len(views) == 0 {
		return nil, updateRefusal("cluster_unavailable", "the cluster has no host to update")
	}
	epoch, known := clusterUpdateControllerEpoch(c.s)
	for i := range views {
		v := &views[i]
		st := v.status
		switch {
		case st.Channel != master.Channel:
			return nil, updateRefusal("channel_mismatch", "host %s follows channel %q, the master follows %q", clusterMemberName(v.member), st.Channel, master.Channel)
		case st.Busy:
			return nil, updateRefusal(protocol.ClusterUpdateHostBusy, "host %s is running another update operation", clusterMemberName(v.member))
		case st.RunningSequence == req.Sequence && clusterUpdateUnconfirmed(st.Phase):
			return nil, updateRefusal(protocol.ClusterUpdateUnconfirmedHost, "host %s runs release %d but has not committed it; let that update finish first", clusterMemberName(v.member), req.Sequence)
		case st.RunningSequence == req.Sequence:
			// The engine offers no release a host already runs, so there is nothing to check.
			v.current = true
			continue
		case st.Target == nil || st.Target.Sequence != req.Sequence:
			return nil, updateRefusal("release_unavailable", "host %s does not offer release %d", clusterMemberName(v.member), req.Sequence)
		case st.Target.StateFormat < st.StateFormat:
			return nil, updateRefusal("state_format_downgrade", "release %d writes state format %d; host %s already runs format %d", req.Sequence, st.Target.StateFormat, clusterMemberName(v.member), st.StateFormat)
		case st.FreeBytes < st.Target.RequiredBytes:
			return nil, updateRefusal("insufficient_space", "host %s has %d bytes free; the release needs %d", clusterMemberName(v.member), st.FreeBytes, st.Target.RequiredBytes)
		case !st.Target.MixedCluster && policy != "shutdown":
			return nil, updateRefusal("mixed_cluster_requires_shutdown", "release %d cannot run mixed with the current version; send running_vms shutdown to accept guest downtime", req.Sequence)
		case st.Target.MinControllerAPIEpoch > 0 && !known:
			return nil, updateRefusal("controller_unknown", "the Controller's api_epoch is unknown; release %d needs at least %d", req.Sequence, st.Target.MinControllerAPIEpoch)
		case st.Target.MinControllerAPIEpoch > 0 && epoch < st.Target.MinControllerAPIEpoch:
			return nil, updateRefusal("controller_too_old", "the Controller's api_epoch is %d; release %d needs at least %d", epoch, req.Sequence, st.Target.MinControllerAPIEpoch)
		}
	}
	// Members first, fewest running guests first, host ID as the tie break; the master last.
	order := make([]view, 0, len(views))
	var last *view
	for i := range views {
		if views[i].current {
			continue
		}
		if views[i].member.HostID == membership.MasterHostID {
			last = &views[i]
			continue
		}
		order = append(order, views[i])
	}
	sort.SliceStable(order, func(i, j int) bool {
		if a, b := len(order[i].status.RunningVMs), len(order[j].status.RunningVMs); a != b {
			return a < b
		}
		return order[i].member.HostID < order[j].member.HostID
	})
	if last != nil {
		order = append(order, *last)
	}
	plan := &ClusterUpdatePlan{Sequence: req.Sequence}
	for _, v := range order {
		plan.Order = append(plan.Order, v.member.HostID)
	}
	for _, v := range views {
		if v.current {
			plan.Current = append(plan.Current, v.member.HostID)
		}
	}
	if policy == "evacuate" {
		if err := c.evacuationPreflight(ctx, len(views), plan.Order); err != nil {
			return nil, err
		}
	}
	return plan, nil
}

// Control durably binds a request identity before applying pause, resume, abort or rollback_host.
// Its result is retained for the rest of the rollout and across promotion, and returned before inspecting live state.
func (c *clusterUpdateCoordinator) Control(ctx context.Context, requestID string, req protocol.ClusterUpdateRequest) (*protocol.ClusterUpdateRollout, error) {
	clusterUpdateMu.Lock()
	defer clusterUpdateMu.Unlock()
	if requestID == "" || len(requestID) > 128 {
		return nil, updateRefusal("invalid_request", "a rollout control needs a request_id of at most 128 characters")
	}
	if err := req.Valid("update-control"); err != nil {
		return nil, updateRefusal("invalid_request", "%s", err.Error())
	}
	req = clusterUpdateControlIntent(req)
	membership, err := c.masterMembership()
	if err != nil {
		return nil, err
	}
	r, err := LoadClusterUpdate(c.s)
	if err != nil {
		return nil, updateRefusal("cluster_unavailable", "%s", err.Error())
	}
	var receipt *protocol.ClusterUpdateControlResult
	if r != nil {
		for i := range r.Controls {
			if r.Controls[i].RequestID == requestID {
				receipt = &r.Controls[i]
				break
			}
		}
	}
	if receipt != nil {
		if receipt.Request != req {
			return nil, updateRefusal("request_conflict", "this request_id names a different rollout control")
		}
	} else {
		if r == nil || r.ID != req.RolloutID {
			return nil, updateRefusal("rollout_not_found", "no such rollout")
		}
		if clusterUpdatePendingControl(r) != nil {
			return nil, updateRefusal("control_pending", "retry the pending rollout control before sending another control")
		}
		if len(r.Controls) >= protocol.ClusterUpdateMaxControls {
			return nil, updateRefusal("control_limit", "this rollout has used all of its controls; abort it or start a new rollout")
		}
		r.Controls = append(r.Controls, protocol.ClusterUpdateControlResult{RequestID: requestID, Request: req})
		receipt = &r.Controls[len(r.Controls)-1]
		reserve, reserveErr := clusterUpdateResultReservation(r, membership, req)
		if reserveErr != nil {
			return nil, reserveErr
		}
		receipt.ReservedResultBytes = reserve
		if err = saveClusterUpdateAdmitted(c.s, r); err != nil {
			return nil, err
		}
		c.pushReplica(ctx)
	}
	return c.continueControl(ctx, r, membership, receipt)
}

func (c *clusterUpdateCoordinator) continueControl(ctx context.Context, r *protocol.ClusterUpdateRollout, membership protocol.ClusterMembership, receipt *protocol.ClusterUpdateControlResult) (*protocol.ClusterUpdateRollout, error) {
	if receipt.Rollout == nil && receipt.Code == "" {
		result, controlErr := c.control(ctx, r, membership, receipt)
		if controlErr != nil {
			var refusal *ClusterUpdateError
			if !errors.As(controlErr, &refusal) || refusal.Code == "replica_pending" || refusal.Code == "rollback_pending" {
				return nil, controlErr
			}
			receipt.Code, receipt.Message = resultError(refusal.Code), resultError(refusal.Message)
		} else {
			snapshot := *result
			snapshot.Controls = nil
			receipt.Rollout = &snapshot
		}
		receipt.ReservedResultBytes = 0
		receipt.RollbackStarted = false
		receipt.ReplicationPending = receipt.Request.Control == "abort" || receipt.Request.Control == "rollback_host"
		if err := saveClusterUpdate(c.s, r); err != nil {
			return nil, updateRefusal("record_failed", "the rollout control result could not be recorded durably")
		}
		if !receipt.ReplicationPending {
			c.pushReplica(ctx)
		}
	}
	if receipt.ReplicationPending {
		if err := c.replicate(ctx); err != nil {
			return nil, updateRefusal("replica_pending", "Core is waiting for acknowledgement of this rollout control result")
		}
		receipt.ReplicationPending = false
		if err := saveClusterUpdate(c.s, r); err != nil {
			return nil, updateRefusal("record_failed", "the rollout control acknowledgement could not be recorded durably")
		}
	}
	if receipt.Code != "" {
		return nil, updateRefusal(receipt.Code, "%s", receipt.Message)
	}
	return receipt.Rollout, nil
}

func clusterUpdateControlIntent(req protocol.ClusterUpdateRequest) protocol.ClusterUpdateRequest {
	intent := protocol.ClusterUpdateRequest{RolloutID: req.RolloutID, Control: req.Control, Force: req.Force}
	if req.Control == "rollback_host" {
		intent.HostID = req.HostID
	}
	return intent
}

func clusterUpdatePendingControl(r *protocol.ClusterUpdateRollout) *protocol.ClusterUpdateControlResult {
	if r != nil {
		for i := range r.Controls {
			control := &r.Controls[i]
			if control.Rollout == nil && control.Code == "" || control.ReplicationPending {
				return control
			}
		}
	}
	return nil
}

// Reserve the full terminal snapshot and the possible growth of the live record. Error text
// uses the same 4096-byte bound as managed results, with worst-case JSON escaping.
func clusterUpdateResultReservation(r *protocol.ClusterUpdateRollout, membership protocol.ClusterMembership, req protocol.ClusterUpdateRequest) (int, error) {
	snapshot := *r
	snapshot.Controls = nil
	before, err := json.Marshal(snapshot)
	if err != nil {
		return 0, updateRefusal("record_failed", "the rollout result reservation could not be encoded")
	}
	snapshot.Hosts = append([]protocol.ClusterUpdateHost(nil), r.Hosts...)
	maxTime := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	snapshot.UpdatedAt = maxTime
	maxAttempt := int(^uint(0) >> 1)
	var ids []string
	for i := range snapshot.Hosts {
		host := &snapshot.Hosts[i]
		ids = append(ids, host.HostID)
		host.StepStartedAt, host.DeadlineAt = maxTime, maxTime
		host.Attempt = maxAttempt
		switch req.Control {
		case "abort":
			member, ok := clusterMemberByID(membership, host.HostID)
			if clusterUpdateOwes(host, member, ok) {
				host.Error += strings.Join(host.StoppedByUpdate, ", ") + strings.Repeat("\x00", 4096) + strings.Repeat("x", 256)
			}
		case "rollback_host":
			if host.HostID == req.HostID {
				host.Stage = stageRolledBack
				host.Error += "rolled back by the operator"
			}
		}
	}
	snapshot.State = protocol.ClusterUpdateFinalized
	snapshot.Pause = &protocol.ClusterUpdatePause{Code: strings.Repeat("x", 64),
		Message: strings.Join(ids, ", ") + strings.Repeat("x", 512)}
	if r.Controller != nil {
		controller := *r.Controller
		controller.StartedAt, controller.Attempt = maxTime, maxAttempt
		snapshot.Controller = &controller
	}
	after, err := json.Marshal(snapshot)
	if err != nil {
		return 0, updateRefusal("record_failed", "the rollout result reservation could not be encoded")
	}
	if len(before) > protocol.ClusterReplicaLimit || len(after) > protocol.ClusterReplicaLimit {
		return 0, updateRefusal("authority_capacity", "the rollout control has no room for its durable terminal result")
	}
	reserved := len(after) + max(0, len(after)-len(before)) + 2*6*4096 + 512
	if reserved > protocol.ClusterReplicaLimit {
		return 0, updateRefusal("authority_capacity", "the rollout control has no room for its durable terminal result")
	}
	return reserved, nil
}

// saveClusterUpdateAdmitted publishes the reservation under the same VM authority lock
// used by snapshot admission and settlement. Callers already hold clusterUpdateMu;
// release clusterVMMu before any peer RPC or rollout effects.
func saveClusterUpdateAdmitted(s *Store, r *protocol.ClusterUpdateRollout) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return updateRefusal("cluster_unavailable", "the cluster VM authority cannot be read for update admission")
	}
	vmSection, err := clusterVMRecoverySettlementProjection(state)
	if err != nil {
		return updateRefusal("authority_capacity", "the cluster's accepted snapshot results cannot fit in the update authority")
	}
	if vmSection == nil {
		vmSection, err = json.Marshal(state.VMs)
		if err != nil {
			return updateRefusal("record_failed", "the cluster VM authority could not be encoded")
		}
	}
	replica, _, err := clusterUpdateAuthorityProjection(s, vmSection)
	if err != nil {
		return updateRefusal("cluster_unavailable", "the cluster authority cannot be read for update admission")
	}
	replica.UpdateRollout = r
	if replica.Sections, err = replica.SectionDigests(); err != nil {
		return updateRefusal("record_failed", "the rollout authority could not be encoded")
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return updateRefusal("cluster_unavailable", "the cluster authority is unavailable for update admission")
	}
	if err = clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM); err != nil {
		return updateRefusal("authority_capacity", "the rollout record and reserved terminal result exceed the cluster authority limit")
	}
	if err = saveClusterUpdate(s, r); err != nil {
		return updateRefusal("record_failed", "the rollout record could not be recorded durably")
	}
	return nil
}

func (c *clusterUpdateCoordinator) control(ctx context.Context, r *protocol.ClusterUpdateRollout, membership protocol.ClusterMembership, receipt *protocol.ClusterUpdateControlResult) (*protocol.ClusterUpdateRollout, error) {
	var err error
	req := receipt.Request
	now := clusterUpdateNow()
	switch req.Control {
	case "pause":
		if r.State != protocol.ClusterUpdateRunning {
			return r, nil
		}
		r.PauseRequested = true
		if clusterUpdateBetweenHosts(r) {
			clusterUpdatePause(r, protocol.ClusterUpdatePausedByOperator, "paused by the operator")
		}
	case "resume":
		if r.State == protocol.ClusterUpdateRunning {
			return r, nil
		}
		if clusterUpdateAborting(r) {
			return nil, updateRefusal(protocol.ClusterUpdateAbortCleanupPending, "the rollout is being aborted and cannot resume; abort again to retry the cleanup, or abort with force")
		}
		if r.State != protocol.ClusterUpdatePaused {
			return nil, updateRefusal("rollout_finished", "the rollout is %s", r.State)
		}
		if clusterUpdateHAEnabled(c.s) {
			return nil, updateRefusal(protocol.ClusterUpdateHAEnabled, "HA is enabled; turn it off before resuming")
		}
		for _, host := range r.Hosts {
			if member, ok := clusterMemberByID(membership, host.HostID); !ok || member.Status != "ready" && host.Stage != stageBoot {
				return nil, updateRefusal(protocol.ClusterUpdateMembershipChanged, "host %s is no longer a ready member; review the cluster first", c.hostName(host.HostID))
			}
		}
		clusterUpdateOrderHosts(r, membership.MasterHostID, membership.Members)
		// The gates a host passed before the pause are not remembered: the cluster may have changed
		// while it waited, so the host that is next is gated again as at its first entry.
		if next := clusterUpdateNextHost(r); next != nil && clusterUpdateBeforeReboot(next.Stage) {
			if err = c.gate(ctx, membership, next.HostID); err != nil {
				return nil, err
			}
		}
		r.State, r.Pause, r.PauseRequested = protocol.ClusterUpdateRunning, nil, false
		r.MembershipGeneration = membership.Generation
		for i := range r.Hosts {
			host := &r.Hosts[i]
			switch {
			case host.Stage == stageRolledBack:
				// The rollback gave up the staged slot and the engine remembers the earlier
				// attempt's request IDs, so the host is staged again under a new attempt.
				host.Stage, host.Error = stagePending, ""
				host.Attempt++
			case host.Error != "":
				// A step the host refused or failed is journaled by its engine under that step's
				// request ID and answered with the same failure on every repeat, so the retry the
				// operator asked for is a new attempt.
				host.Error = ""
				host.Attempt++
			}
			// A wait that ran out its deadline starts a fresh one: the operator looked.
			host.StepStartedAt = now
			if host.Stage == stageBoot {
				host.DeadlineAt = now.Add(clusterUpdateBootDeadline)
			}
		}
		if ctl := r.Controller; ctl != nil && ctl.Stage == protocol.ClusterUpdateControllerSwap {
			// A failed swap rolled the Controller back; resuming asks for a new swap, not a replay of the failed one.
			if ctl.Error != "" {
				ctl.Attempt++
			}
			ctl.Error, ctl.StartedAt = "", now
		}
	case "abort":
		if !clusterUpdateActive(r) {
			return nil, updateRefusal("rollout_finished", "the rollout is %s", r.State)
		}
		switch {
		case req.Force && !clusterUpdateAborting(r):
			return nil, updateRefusal("abort_not_pending", "force ends an abort that is still putting things back; abort the rollout first")
		case req.Force:
			// The operator takes over what is left: the hosts' errors and stopped_by_update stay in
			// the record as the list of what has to be done by hand.
			r.State, r.Pause, r.PauseRequested = protocol.ClusterUpdateAborted, nil, false
		default:
			// An abort that cannot confirm its cleanup stays open (and is retried) instead of ending
			// with guests nobody owes a restart.
			if err = c.replicate(ctx); err != nil {
				return nil, updateRefusal("replica_pending", "retry this request_id after the rollout control record is acknowledged by the cluster's members")
			}
			c.finishAbort(ctx, r, now, true)
		}
	case "rollback_host":
		if clusterUpdateAborting(r) {
			return nil, updateRefusal(protocol.ClusterUpdateAbortCleanupPending, "the rollout is being aborted; abort again to retry the cleanup, or abort with force")
		}
		if r.State != protocol.ClusterUpdatePaused {
			return nil, updateRefusal("rollout_running", "pause the rollout before rolling a host back")
		}
		host := clusterUpdateHostRecord(r, req.HostID)
		member, ok := clusterMemberByID(membership, req.HostID)
		if host == nil || !ok {
			return nil, updateRefusal("host_not_found", "host %s is not part of this rollout", c.hostName(req.HostID))
		}
		if host.Stage != stageBoot && host.Stage != stageConfirm && host.Stage != stageRelease && host.Stage != stageRestart && host.Stage != stageSoak && host.Stage != stageDone {
			return nil, updateRefusal("host_not_activated", "host %s has not activated the release", c.hostName(req.HostID))
		}
		// The rollback arms the earlier slot and reboots the host: that is a host leaving service
		// like any other, so the same gates apply.
		if err = c.gate(ctx, membership, req.HostID); err != nil {
			if receipt.RollbackStarted {
				return nil, updateRefusal("rollback_pending", "Core is waiting to reconcile the rollback of host %s safely", c.hostName(req.HostID))
			}
			return nil, err
		}
		if !receipt.RollbackStarted {
			receipt.RollbackStarted = true
			if err = saveClusterUpdate(c.s, r); err != nil {
				return nil, updateRefusal("record_failed", "the rollback intent could not be recorded durably")
			}
		}
		if err = c.replicate(ctx); err != nil {
			return nil, updateRefusal("replica_pending", "retry this request_id after the rollout control record is acknowledged by the cluster's members")
		}
		res, stepErr := c.peers.Step(ctx, member, protocol.ClusterUpdateStep{RolloutID: r.ID, StepID: clusterUpdateStepID(r.ID, req.HostID, stageRolledBack, host.Attempt), Action: "rollback", Sequence: r.Sequence})
		if stepErr != nil {
			return nil, updateRefusal("rollback_pending", "Core is reconciling the rollback of host %s", c.hostName(req.HostID))
		}
		if res.Code != "" {
			return nil, updateRefusal("rollback_failed", "host %s: %s: %s", c.hostName(req.HostID), res.Code, res.Message)
		}
		host.Stage, host.Error = stageRolledBack, "rolled back by the operator"
		clusterUpdatePause(r, protocol.ClusterUpdateRolledBack, "host "+c.hostName(req.HostID)+" was rolled back; resume to stage it again or abort")
	}
	r.UpdatedAt = now
	return r, nil
}

// clusterUpdateAborting is a rollout whose abort has not yet been confirmed: paused, with the cleanup
// the coordinator keeps retrying.
func clusterUpdateAborting(r *protocol.ClusterUpdateRollout) bool {
	return r != nil && r.State == protocol.ClusterUpdatePaused && r.Pause != nil && r.Pause.Code == protocol.ClusterUpdateAbortCleanupPending
}

// clusterUpdateUnconfirmed is whether a host that runs the target release still owes a commit: it
// booted into the release (or is armed for it) and the engine has not blessed it yet. Every other
// phase, a host that never updated (idle) included, has nothing left to confirm.
func clusterUpdateUnconfirmed(phase string) bool {
	return phase == nexupdate.PhaseArmed || phase == nexupdate.PhaseBooted
}

// clusterUpdateRetryStart is when the host's open retry window began. A record written before
// RetryStartedAt existed carries only StepStartedAt, which then stands in for it.
func clusterUpdateRetryStart(host *protocol.ClusterUpdateHost) time.Time {
	if host.RetryStartedAt.IsZero() {
		return host.StepStartedAt
	}
	return host.RetryStartedAt
}

// clusterUpdateOwes is whether an abort still owes this host something: it started on the host
// (a host the rollout never took out of service has nothing to put back), and the host is still in
// maintenance mode or still has guests the rollout stopped. A host that is gone or ejected owes
// nothing that can be done.
func clusterUpdateOwes(host *protocol.ClusterUpdateHost, member protocol.ClusterMember, ok bool) bool {
	switch host.Stage {
	case stageStaged, stageDrain, stageActivate, stageBoot, stageConfirm, stageRelease, stageRestart, stageRolledBack:
	default:
		return false
	}
	return ok && member.Status != "ejected" && (member.Maintenance || len(host.StoppedByUpdate) > 0 || host.EvacuatedByUpdate)
}

// abortCleanup is one try at putting back what the rollout took from every host it had started
// on: maintenance mode and the guests it stopped, then a check that those guests run. A host that
// cannot be put back yet (it is rebooting, a guest will not start) keeps its StoppedByUpdate list
// and an Error naming what is still owed. An operator's try (manual) goes at once and opens a new
// window; the coordinator's own tries wait out each host's retry pause and stop for a host once
// clusterUpdateAbortWindow has passed since the abort began on it.
func (c *clusterUpdateCoordinator) abortCleanup(ctx context.Context, r *protocol.ClusterUpdateRollout, now time.Time, manual bool) {
	for i := range r.Hosts {
		host := &r.Hosts[i]
		member, ok := c.member(host.HostID)
		if !clusterUpdateOwes(host, member, ok) {
			continue
		}
		switch {
		case manual:
			host.StepStartedAt, host.DeadlineAt = now, time.Time{}
		case now.Before(host.DeadlineAt) || now.Sub(host.StepStartedAt) >= clusterUpdateAbortWindow:
			continue
		}
		var owed []string
		if member.Maintenance && clusterUpdateMaintenance(c.s, host.HostID, false) != nil {
			owed = append(owed, "maintenance mode could not be cleared; clear it by hand")
		}
		if len(host.StoppedByUpdate) > 0 {
			reason, journaled := c.restartStopped(ctx, r, host, member)
			if reason == "" {
				host.StoppedByUpdate = nil
			} else {
				owed = append(owed, "guests "+strings.Join(host.StoppedByUpdate, ", ")+" were stopped by the rollout and are not running again ("+resultError(reason)+"); start them by hand")
				if journaled {
					// The engine replays a failed start under the same operation ID.
					host.Attempt++
				}
			}
		}
		if host.EvacuatedByUpdate {
			// The host is out of maintenance mode by now (its VMs cannot return before), and the
			// engine moves them back by itself; the record only learns when none is owed.
			if v := c.returnEvacuated(ctx, r, host, "abort"); !v.done {
				owed = append(owed, "VMs the rollout moved off this host are not back yet ("+resultError(v.wait+v.pause)+")")
			}
		}
		host.Error = strings.Join(owed, "; ")
		if len(owed) > 0 {
			host.DeadlineAt = now.Add(clusterUpdateRetryPause)
		}
	}
}

// finishAbort tries the cleanup, then settles the record: aborted when no host owes anything, or
// paused abort_cleanup_pending naming the hosts that do. The coordinator carries on with it
// until clusterUpdateAbortWindow has passed on every one of them; after that only an operator's
// abort (a new try, or Force) moves it.
func (c *clusterUpdateCoordinator) finishAbort(ctx context.Context, r *protocol.ClusterUpdateRollout, now time.Time, manual bool) {
	c.abortCleanup(ctx, r, now, manual)
	var owing []string
	retrying := false
	for i := range r.Hosts {
		host := &r.Hosts[i]
		member, ok := c.member(host.HostID)
		if clusterUpdateOwes(host, member, ok) {
			owing = append(owing, host.HostID)
			retrying = retrying || now.Sub(host.StepStartedAt) < clusterUpdateAbortWindow
		}
	}
	if len(owing) == 0 {
		r.State, r.Pause, r.PauseRequested = protocol.ClusterUpdateAborted, nil, false
		return
	}
	message := "the abort has not yet put back " + strings.Join(owing, ", ") + " (maintenance mode or stopped guests; see each host's error)"
	if retrying {
		message += "; the coordinator keeps retrying"
	} else {
		message += "; automatic retries stopped: fix the cause and abort again to retry, or abort with force to end the rollout and finish by hand"
	}
	clusterUpdatePause(r, protocol.ClusterUpdateAbortCleanupPending, message)
}

// restartStopped asks the host to start the guests the rollout stopped and reads back that they run.
// It returns why they do not, or "" when they all do; journaled says the host reported a failed
// start, which its engine will answer again under the same operation ID.
func (c *clusterUpdateCoordinator) restartStopped(ctx context.Context, r *protocol.ClusterUpdateRollout, host *protocol.ClusterUpdateHost, member protocol.ClusterMember) (reason string, journaled bool) {
	res, err := c.peers.Step(ctx, member, protocol.ClusterUpdateStep{RolloutID: r.ID, StepID: clusterUpdateStepID(r.ID, host.HostID, "abort", host.Attempt), Action: "undrain", Sequence: r.Sequence, VMIDs: host.StoppedByUpdate})
	switch {
	case err != nil:
		return "the host cannot be reached", false
	case res.Code != "":
		return res.Code + ": " + res.Message, false
	}
	status, err := c.peers.Status(ctx, member)
	if err != nil {
		return "the host cannot be reached to confirm", false
	}
	for _, id := range host.StoppedByUpdate {
		if !slices.Contains(status.RunningVMs, id) {
			if res.Message != "" {
				return res.Message, true
			}
			return "guest " + id + " is not running", false
		}
	}
	return "", false
}

func (c *clusterUpdateCoordinator) member(hostID string) (protocol.ClusterMember, bool) {
	membership, err := Membership(c.s)
	if err != nil {
		return protocol.ClusterMember{}, false
	}
	return clusterMemberByID(membership, hostID)
}

// hostName is how an operator-facing message names a member: its hostname, else its ID.
func (c *clusterUpdateCoordinator) hostName(hostID string) string {
	if member, ok := c.member(hostID); ok {
		return clusterMemberName(member)
	}
	return hostID
}

func clusterUpdateHostRecord(r *protocol.ClusterUpdateRollout, hostID string) *protocol.ClusterUpdateHost {
	for i := range r.Hosts {
		if r.Hosts[i].HostID == hostID {
			return &r.Hosts[i]
		}
	}
	return nil
}

// clusterUpdateStepID is the engine request ID of one step of one host: "ru-" and 40 hex digits of a
// SHA-256 over (rollout, host, stage, attempt). It is valid whatever the rollout and host IDs look
// like (the engine takes 8 to 64 letters, digits, - or _), bounded, the same on every repeat of a
// step, and different for each attempt, so a host sent through staging again is not answered with
// the operations of the attempt before.
func clusterUpdateStepID(rolloutID, hostID, stage string, attempt int) string {
	sum := sha256.Sum256([]byte(rolloutID + "\x00" + hostID + "\x00" + stage + "\x00" + strconv.Itoa(attempt)))
	return "ru-" + hex.EncodeToString(sum[:20])
}

// clusterUpdateNextHost is the first host whose update is not finished.
func clusterUpdateNextHost(r *protocol.ClusterUpdateRollout) *protocol.ClusterUpdateHost {
	for i := range r.Hosts {
		if r.Hosts[i].Stage != stageDone {
			return &r.Hosts[i]
		}
	}
	return nil
}

// Keep an in-flight host first until it is put back in service. Only untouched unfinished
// hosts can move around it; the current master's turn comes after all other such hosts.
func clusterUpdateOrderHosts(r *protocol.ClusterUpdateRollout, masterID string, members []protocol.ClusterMember) {
	start := 0
	for i := range r.Hosts {
		for _, member := range members {
			if member.HostID == r.Hosts[i].HostID && member.Maintenance {
				start = i + 1
			}
		}
		switch r.Hosts[i].Stage {
		case stagePending, stageStaged, stageDone:
		default:
			start = i + 1
		}
	}
	for i := start; i < len(r.Hosts); i++ {
		if r.Hosts[i].HostID == masterID && r.Hosts[i].Stage != stageDone {
			master := r.Hosts[i]
			copy(r.Hosts[i:], r.Hosts[i+1:])
			r.Hosts[len(r.Hosts)-1] = master
			return
		}
	}
}

// clusterUpdateBeforeReboot is true for the stages that have not yet armed the host's next boot,
// the ones that take a host out of service and so need the gates.
func clusterUpdateBeforeReboot(stage string) bool {
	switch stage {
	case stagePending, stageStaged, stageDrain, stageActivate, stageRolledBack:
		return true
	}
	return false
}

func clusterUpdateRefusalCode(err error) string {
	var refusal *ClusterUpdateError
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return protocol.ClusterUpdateNeedsAttention
}

func clusterUpdatePause(r *protocol.ClusterUpdateRollout, code, message string) {
	r.State, r.Pause, r.PauseRequested = protocol.ClusterUpdatePaused, &protocol.ClusterUpdatePause{Code: code, Message: message}, false
}

// clusterUpdateBetweenHosts is true when no host is partway through its own update.
func clusterUpdateBetweenHosts(r *protocol.ClusterUpdateRollout) bool {
	for _, host := range r.Hosts {
		switch host.Stage {
		case stagePending, stageStaged, stageDone:
		default:
			return false
		}
	}
	return true
}

// clusterUpdateProgress names where the phase and every host stand, so a pass that moved any of them
// is told to the members that could take the rollout over.
func clusterUpdateProgress(r *protocol.ClusterUpdateRollout) string {
	var b strings.Builder
	b.WriteString(r.Phase)
	if r.Controller != nil {
		b.WriteString("|")
		b.WriteString(r.Controller.Stage)
	}
	for _, host := range r.Hosts {
		fmt.Fprintf(&b, "|%s=%s", host.HostID, host.Stage)
	}
	return b.String()
}

// pushReplica puts the record on the members that could take the rollout over. It is best
// effort: the probe loop pushes the cluster's replica again on every tick and each member's
// acknowledgement or failure is part of the cluster's replica status, so a miss delays a promoted
// master's view and never blocks the rollout. It is not silent, though; the miss is logged.
func (c *clusterUpdateCoordinator) pushReplica(ctx context.Context) {
	if err := pushClusterAuthorityReplicasAfterUpdate(ctx, c.s, clusterUpdateReplicaPushTO); err != nil && !errors.Is(err, errClusterAuthorityReplicaBusy) && ctx.Err() == nil {
		log.Printf("cluster rollout record was not acknowledged by every member")
	}
}

// Advance moves the rollout at most one step. It is safe to call from any number of ticks and
// after any restart: the record decides where it stands, and a host's step is idempotent. A pass
// is bounded by clusterUpdatePassTimeout, so a cluster of unreachable hosts cannot hold the lock a
// pause or an abort is waiting for.
func (c *clusterUpdateCoordinator) Advance(ctx context.Context) error {
	clusterUpdateMu.Lock()
	defer clusterUpdateMu.Unlock()
	r, err := LoadClusterUpdate(c.s)
	aborting := clusterUpdateAborting(r)
	if err != nil || r == nil {
		return err
	}
	membership, err := c.masterMembership()
	if err != nil {
		// A host that is not (or cannot prove it is) the master changes nothing: the record
		// is left exactly as the authority that owns it last wrote it.
		return nil
	}
	pass, cancel := context.WithTimeout(ctx, clusterUpdatePassTimeout)
	defer cancel()
	if receipt := clusterUpdatePendingControl(r); receipt != nil {
		_, err = c.continueControl(pass, r, membership, receipt)
		return err
	}
	if r.State != protocol.ClusterUpdateRunning && !aborting {
		return nil
	}
	before, _ := json.Marshal(r)
	progress := clusterUpdateProgress(r)
	switch {
	case aborting:
		c.finishAbort(pass, r, clusterUpdateNow(), false)
	case membership.Generation != r.MembershipGeneration:
		clusterUpdatePause(r, protocol.ClusterUpdateMembershipChanged, "the cluster membership changed; review the cluster and resume")
	case clusterUpdateHAEnabled(c.s):
		clusterUpdatePause(r, protocol.ClusterUpdateHAEnabled, "HA was enabled during the rollout; turn it off and resume")
	default:
		c.step(pass, r, membership)
	}
	after, _ := json.Marshal(r)
	if bytes.Equal(before, after) {
		return nil
	}
	r.UpdatedAt = clusterUpdateNow()
	if err = saveClusterUpdate(c.s, r); err != nil {
		return err
	}
	if r.State != protocol.ClusterUpdateRunning || clusterUpdateProgress(r) != progress {
		c.pushReplica(ctx)
	}
	return nil
}

func (c *clusterUpdateCoordinator) needsAttention(r *protocol.ClusterUpdateRollout, host *protocol.ClusterUpdateHost, code, message string) {
	message = code + ": " + message
	if host != nil {
		host.Error = message
		message = c.hostName(host.HostID) + ": " + message
	}
	clusterUpdatePause(r, protocol.ClusterUpdateNeedsAttention, message)
	if code == protocol.ClusterUpdateRolledBack {
		r.Pause.Code = code
	}
}

// step does the next unit of work of a running rollout.
func (c *clusterUpdateCoordinator) step(ctx context.Context, r *protocol.ClusterUpdateRollout, membership protocol.ClusterMembership) {
	now := clusterUpdateNow()
	if r.PauseRequested && clusterUpdateBetweenHosts(r) {
		clusterUpdatePause(r, protocol.ClusterUpdatePausedByOperator, "paused by the operator")
		return
	}
	if r.Phase == "controller" {
		c.controllerFirst(ctx, r, membership)
		return
	}
	if r.Phase == "staging" {
		c.stageEverywhere(ctx, r, membership)
		return
	}
	clusterUpdateOrderHosts(r, membership.MasterHostID, membership.Members)
	host := clusterUpdateNextHost(r)
	if host == nil {
		c.finalize(ctx, r, membership)
		return
	}
	member, ok := clusterMemberByID(membership, host.HostID)
	if !ok {
		clusterUpdatePause(r, protocol.ClusterUpdateMembershipChanged, "host "+c.hostName(host.HostID)+" is no longer a member")
		return
	}
	if host.StepStartedAt.IsZero() {
		host.StepStartedAt = now
	}
	timedOut := func(code, message string) bool {
		if now.Sub(host.StepStartedAt) < clusterUpdateStepTimeout {
			return false
		}
		clusterUpdatePause(r, code, c.hostName(host.HostID)+": "+message)
		return true
	}
	next := func(stage string) {
		host.Stage, host.StepStartedAt, host.DeadlineAt, host.Error = stage, now, time.Time{}, ""
	}
	stepOn := func(stage, action string, vms []string) (protocol.ClusterUpdateStepResult, bool) {
		res, err := c.peers.Step(ctx, member, protocol.ClusterUpdateStep{RolloutID: r.ID, StepID: clusterUpdateStepID(r.ID, host.HostID, stage, host.Attempt),
			Action: action, Sequence: r.Sequence, RunningVMs: r.RunningVMs, VMIDs: vms})
		return res, err == nil
	}
	// A definite refusal of a guest step stops for an operator with the host's own words. A guest
	// inventory that cannot be listed yet is the one code the host may recover from by itself.
	refused := func(res protocol.ClusterUpdateStepResult) bool {
		if res.Code == "" || res.Code == "vm_inventory_unavailable" {
			return false
		}
		c.needsAttention(r, host, res.Code, res.Message)
		return true
	}
	// why is what the host said about a guest step that is not finished.
	why := func(res protocol.ClusterUpdateStepResult) string {
		switch {
		case res.Code != "" && res.Message != "":
			return ": " + res.Code + ": " + res.Message
		case res.Code != "":
			return ": " + res.Code
		case res.Message != "":
			return ": " + res.Message
		}
		return ""
	}
	// A guest step the host cannot finish yet (libvirt not up after a reboot, a mount that is not
	// there yet, admission refusing while the master reboots) is asked again, but bounded: the
	// first failure opens a window of clusterUpdateRetryWindow, and a failure still there when it
	// closes pauses the rollout needs_attention with the host's own words. A shutdown or start
	// the host reports as failed is journaled by its engine under its operation ID and replayed
	// unchanged, so each retry is a new step identity, and waits a moment instead of failing
	// again on every tick. An answer that is not a failure closes the window.
	retrying := func() bool { return now.Before(host.DeadlineAt) }
	lastWhy := func() string {
		if host.Error == "" {
			return ""
		}
		return ": " + host.Error
	}
	transient := func(what string, res protocol.ClusterUpdateStepResult) (paused bool) {
		inventory := res.Code == "vm_inventory_unavailable"
		failed := res.Code == "" && res.Message != ""
		if !inventory && !failed {
			host.Error = ""
			return false
		}
		text := res.Message
		if text == "" {
			text = "the running virtual machines cannot be listed"
		}
		if host.Error != "" && now.Sub(clusterUpdateRetryStart(host)) >= clusterUpdateRetryWindow {
			if inventory {
				what = res.Code
			}
			c.needsAttention(r, host, what, text)
			return true
		}
		if host.Error == "" {
			host.RetryStartedAt = now
		}
		host.Error = text
		if failed {
			host.Attempt++
			host.DeadlineAt = now.Add(clusterUpdateRetryPause)
		}
		return false
	}
	// evacuated applies one pass of a step that waits on the evacuation engine: a pause for the
	// operator, a wait that counts against the step's timeout, or done.
	evacuated := func(v evacuationStep, pauseCode, waitCode string) bool {
		switch {
		case v.pause != "":
			c.needsAttention(r, host, pauseCode, v.pause)
		case v.wait != "":
			timedOut(waitCode, v.wait)
		}
		return v.done
	}
	switch host.Stage {
	case stagePending:
		// stageEverywhere staged this host already. A host sent back here by a resume after a
		// rollback is staged again under its new attempt, and only then gated.
		res, ok := stepOn("stage", "stage", nil)
		switch {
		case !ok:
			timedOut(protocol.ClusterUpdateStepTimeout, "the host cannot be reached")
		case res.Code != "":
			c.needsAttention(r, host, res.Code, res.Message)
		case res.Done:
			next(stageStaged)
		}
	case stageStaged:
		// The gates, the host's own readiness and the maintenance flip are one decision: the cluster
		// is read again here, under the same lock, so nothing that changed since this pass began
		// can slip between the check and the flip.
		if err := c.regate(ctx, r, host.HostID); err != nil {
			clusterUpdatePause(r, clusterUpdateRefusalCode(err), err.Error())
			return
		}
		if status, err := c.peers.Status(ctx, member); err != nil || status.Busy {
			if err != nil {
				timedOut(protocol.ClusterUpdateStepTimeout, "the host cannot be reached: "+err.Error())
			} else {
				clusterUpdatePause(r, protocol.ClusterUpdateHostBusy, c.hostName(host.HostID)+" is running another update operation")
			}
			return
		}
		if err := clusterUpdateMaintenance(c.s, host.HostID, true); err != nil {
			c.needsAttention(r, host, "maintenance_failed", err.Error())
			return
		}
		next(stageDrain)
	case stageDrain:
		status, err := c.peers.Status(ctx, member)
		if err != nil {
			timedOut(protocol.ClusterUpdateStepTimeout, "the host cannot be reached")
			return
		}
		if r.RunningVMs == "evacuate" {
			if evacuated(c.drainByEvacuation(ctx, r, host, status.RunningVMs, now), protocol.ClusterUpdateRunningGuests, protocol.ClusterUpdateRunningGuests) {
				next(stageActivate)
			}
			return
		}
		if len(host.StoppedByUpdate) == 0 && len(status.RunningVMs) > 0 {
			if r.RunningVMs != "shutdown" {
				timedOut(protocol.ClusterUpdateRunningGuests, "running guests block the update: "+strings.Join(status.RunningVMs, ", "))
				return
			}
			// Recorded before the first shutdown is requested, so a crash between the two can
			// never forget which guests this rollout owes a restart.
			host.StoppedByUpdate = append([]string(nil), status.RunningVMs...)
			return
		}
		if len(host.StoppedByUpdate) > 0 {
			// The guest list is on the members that could take over before the first guest is
			// asked to stop: a master lost after that point must not leave guests nobody owes a
			// restart.
			if key := r.ID + "|" + host.HostID + "|" + strings.Join(host.StoppedByUpdate, ","); c.replicatedFor != key {
				if err := c.replicate(ctx); err != nil {
					timedOut(protocol.ClusterUpdateStepTimeout, "the rollout record is not yet on the cluster's members, so no guest is stopped: "+err.Error())
					return
				}
				c.replicatedFor = key
			}
			if retrying() {
				timedOut(protocol.ClusterUpdateStepTimeout, "guests did not shut down in time"+lastWhy())
				return
			}
			res, ok := stepOn(stageDrain, "drain", host.StoppedByUpdate)
			if ok && refused(res) {
				return
			}
			if !ok || !res.Done {
				if ok && transient("vm_shutdown_failed", res) {
					return
				}
				timedOut(protocol.ClusterUpdateStepTimeout, "guests did not shut down in time"+why(res))
				return
			}
			status, err = c.peers.Status(ctx, member)
			if err != nil || len(status.RunningVMs) > 0 {
				timedOut(protocol.ClusterUpdateStepTimeout, "guests did not shut down in time")
				return
			}
		}
		next(stageActivate)
	case stageActivate:
		// A host that already runs the release (the master after its own reboot) skips ahead.
		status, statusErr := c.peers.Status(ctx, member)
		if statusErr != nil {
			// Not knowing whether the host is armed or already runs the release is no licence to
			// reboot it: the gates below need that answer, so nothing is sent until it can be read.
			timedOut(protocol.ClusterUpdateStepTimeout, "the host's update status cannot be read: "+statusErr.Error())
			return
		}
		if status.RunningSequence == r.Sequence {
			next(stageConfirm)
			return
		}
		// Not yet armed: this is the last moment before the host goes down, so the gates are run
		// again on the cluster as it is now. An armed host's repeat of the step changes nothing.
		if status.Phase != "armed" {
			if err := c.regate(ctx, r, host.HostID); err != nil {
				clusterUpdatePause(r, clusterUpdateRefusalCode(err), err.Error())
				return
			}
		}
		res, ok := stepOn(stageActivate, "activate", nil)
		switch {
		case !ok:
			// The step may have armed and rebooted before its answer was lost: the boot stage
			// would be right, the activate stage repeats safely. Wait for the next pass.
			timedOut(protocol.ClusterUpdateStepTimeout, "the host cannot be reached")
		case res.Code != "":
			c.needsAttention(r, host, res.Code, res.Message)
		case res.Done:
			next(stageBoot)
			host.DeadlineAt = now.Add(clusterUpdateBootDeadline)
		}
	case stageBoot:
		status, err := c.peers.Status(ctx, member)
		if err == nil && status.Phase == "rolled_back" {
			c.needsAttention(r, host, protocol.ClusterUpdateRolledBack, "the host fell back to its previous release ("+status.Failure+")")
			host.Stage = stageRolledBack
			return
		}
		if err == nil && status.RunningSequence == r.Sequence {
			next(stageConfirm)
			return
		}
		if now.After(host.DeadlineAt) {
			c.needsAttention(r, host, protocol.ClusterUpdateNeedsAttention, "the host did not return on the new release in time; nothing was restarted elsewhere and no guest is assumed stopped")
		}
	case stageConfirm:
		res, ok := stepOn(stageConfirm, "confirm", nil)
		switch {
		case !ok:
			timedOut(protocol.ClusterUpdateUnconfirmedHost, "the host cannot be reached to confirm the release")
		case res.Code == protocol.ClusterUpdateRolledBack:
			c.needsAttention(r, host, res.Code, res.Message)
			host.Stage = stageRolledBack
		case res.Code != "":
			c.needsAttention(r, host, res.Code, res.Message)
		case res.Done && member.Status == "ready":
			next(stageRelease)
		default:
			timedOut(protocol.ClusterUpdateUnconfirmedHost, "the host has not confirmed the release")
		}
	case stageRelease:
		if err := clusterUpdateMaintenance(c.s, host.HostID, false); err != nil {
			c.needsAttention(r, host, "maintenance_failed", err.Error())
			return
		}
		next(stageRestart)
	case stageRestart:
		if host.EvacuatedByUpdate && !evacuated(c.returnEvacuated(ctx, r, host, "return"), protocol.ClusterUpdateNeedsAttention, protocol.ClusterUpdateStepTimeout) {
			return
		}
		if len(host.StoppedByUpdate) > 0 {
			if retrying() {
				timedOut(protocol.ClusterUpdateStepTimeout, "guests did not restart in time"+lastWhy())
				return
			}
			res, ok := stepOn(stageRestart, "undrain", host.StoppedByUpdate)
			if ok && refused(res) {
				return
			}
			if !ok || !res.Done {
				if ok && transient("vm_start_failed", res) {
					return
				}
				timedOut(protocol.ClusterUpdateStepTimeout, "guests did not restart in time"+why(res))
				return
			}
		}
		next(stageSoak)
		host.SoakUntil = now.Add(clusterUpdateMinSoak)
	case stageSoak:
		if now.Before(host.SoakUntil) {
			return
		}
		next(stageDone)
	case stageRolledBack:
		clusterUpdatePause(r, protocol.ClusterUpdateRolledBack, "host "+c.hostName(host.HostID)+" is rolled back; resume to stage it again or abort")
	}
}

// stageEverywhere asks every host to stage the release, in the same pass: staging disrupts
// nothing and never arms the next boot.
func (c *clusterUpdateCoordinator) stageEverywhere(ctx context.Context, r *protocol.ClusterUpdateRollout, membership protocol.ClusterMembership) {
	now := clusterUpdateNow()
	all := true
	for i := range r.Hosts {
		host := &r.Hosts[i]
		if host.Stage != stagePending {
			continue
		}
		member, ok := clusterMemberByID(membership, host.HostID)
		if !ok {
			clusterUpdatePause(r, protocol.ClusterUpdateMembershipChanged, "host "+c.hostName(host.HostID)+" is no longer a member")
			return
		}
		if host.StepStartedAt.IsZero() {
			host.StepStartedAt = now
		}
		res, err := c.peers.Step(ctx, member, protocol.ClusterUpdateStep{RolloutID: r.ID, StepID: clusterUpdateStepID(r.ID, host.HostID, "stage", host.Attempt), Action: "stage", Sequence: r.Sequence})
		switch {
		case err == nil && res.Code != "":
			c.needsAttention(r, host, res.Code, res.Message)
			return
		case err == nil && res.Done:
			host.Stage, host.StepStartedAt = stageStaged, time.Time{}
			continue
		}
		all = false
		if now.Sub(host.StepStartedAt) >= clusterUpdateStepTimeout {
			clusterUpdatePause(r, protocol.ClusterUpdateStepTimeout, c.hostName(host.HostID)+": the host did not finish staging the release in time")
			return
		}
	}
	if all {
		r.Phase = "controller"
	}
}

// controllerFirst is the controller_first step: before any host activates, the host that runs the
// Controller VM replaces its appliance image, so the Controller is upgraded before Core. A release
// without a Controller image, or a cluster with no Controller appliance on any host, goes straight on
// (a Controller outside the cluster is updated on its own host with scope "controller"). The swap itself
// is the host's journaled operation; this only asks and waits.
func (c *clusterUpdateCoordinator) controllerFirst(ctx context.Context, r *protocol.ClusterUpdateRollout, membership protocol.ClusterMembership) {
	now := clusterUpdateNow()
	if r.Controller == nil {
		r.Controller = &protocol.ClusterUpdateController{Stage: protocol.ClusterUpdateControllerScan, StartedAt: now}
	}
	ctl := r.Controller
	waiting := func(what string) {
		if now.Sub(ctl.StartedAt) >= clusterUpdateStepTimeout {
			clusterUpdatePause(r, protocol.ClusterUpdateStepTimeout, what)
		}
	}
	switch ctl.Stage {
	case protocol.ClusterUpdateControllerScan:
		for _, host := range r.Hosts {
			member, ok := clusterMemberByID(membership, host.HostID)
			if !ok {
				clusterUpdatePause(r, protocol.ClusterUpdateMembershipChanged, "host "+c.hostName(host.HostID)+" is no longer a member")
				return
			}
			status, err := c.peers.Status(ctx, member)
			if err == nil && status.RunningSequence == r.Sequence {
				continue // it runs the release already, so its Controller was swapped with it
			}
			if err != nil || status.ControllerVM && (status.Target == nil || status.Target.Sequence != r.Sequence) {
				waiting(c.hostName(host.HostID) + ": the host cannot be reached to look for the Controller")
				return
			}
			if status.ControllerVM && status.Target.ControllerImage {
				ctl.Stage, ctl.HostID, ctl.StartedAt = protocol.ClusterUpdateControllerSwap, host.HostID, now
				return
			}
		}
		ctl.Stage, r.Phase = protocol.ClusterUpdateControllerDone, "hosts"
	case protocol.ClusterUpdateControllerSwap:
		member, ok := clusterMemberByID(membership, ctl.HostID)
		if !ok {
			clusterUpdatePause(r, protocol.ClusterUpdateMembershipChanged, "host "+c.hostName(ctl.HostID)+" is no longer a member")
			return
		}
		res, err := c.peers.Step(ctx, member, protocol.ClusterUpdateStep{RolloutID: r.ID, StepID: clusterUpdateStepID(r.ID, ctl.HostID, "controller", ctl.Attempt),
			Action: "controller", Sequence: r.Sequence})
		switch {
		case err != nil:
			waiting(c.hostName(ctl.HostID) + ": the host cannot be reached")
		case res.Code != "":
			// controller_rolled_back (the old image and its data are back) or controller_needs_attention:
			// either way an operator decides; nothing else of the cluster has been touched yet.
			ctl.Error = res.Code + ": " + res.Message
			clusterUpdatePause(r, protocol.ClusterUpdateNeedsAttention, c.hostName(ctl.HostID)+": "+ctl.Error)
		case res.Done:
			ctl.Stage, r.Phase = protocol.ClusterUpdateControllerDone, "hosts"
		default:
			waiting(c.hostName(ctl.HostID) + ": the Controller swap did not finish in time")
		}
	}
}

// finalize runs once every host reports done: it re-reads each host, and only a cluster whose hosts
// all run and have committed the release records finalized_sequence.
func (c *clusterUpdateCoordinator) finalize(ctx context.Context, r *protocol.ClusterUpdateRollout, membership protocol.ClusterMembership) {
	for _, host := range r.Hosts {
		member, ok := clusterMemberByID(membership, host.HostID)
		if !ok {
			clusterUpdatePause(r, protocol.ClusterUpdateUnconfirmedHost, "host "+c.hostName(host.HostID)+" is no longer a member")
			return
		}
		status, err := c.peers.Status(ctx, member)
		if err != nil || status.RunningSequence != r.Sequence || clusterUpdateUnconfirmed(status.Phase) {
			clusterUpdatePause(r, protocol.ClusterUpdateUnconfirmedHost, "host "+c.hostName(host.HostID)+" is not confirmed on the release")
			return
		}
	}
	r.Phase, r.State, r.FinalizedSequence = "finalize", protocol.ClusterUpdateFinalized, r.Sequence
}

// replicate puts the rollout record on every member that could take the cluster over, and returns
// only once they have acknowledged it.
func (c *clusterUpdateCoordinator) replicate(ctx context.Context) error {
	return pushClusterAuthorityReplicasAfterUpdate(ctx, c.s, clusterUpdateReplicaPushTO)
}

// regate reads the cluster again and runs the gate on it, so a decision to take a host out of
// service is made on the cluster as it is at that moment and not as it was when the pass began.
func (c *clusterUpdateCoordinator) regate(ctx context.Context, r *protocol.ClusterUpdateRollout, hostID string) error {
	fresh, err := c.masterMembership()
	if err != nil {
		return err
	}
	if fresh.Generation != r.MembershipGeneration {
		return updateRefusal(protocol.ClusterUpdateMembershipChanged, "the cluster membership changed; review the cluster and resume")
	}
	return c.gate(ctx, fresh, hostID)
}

// gate is every condition that must hold before a host may be taken out of service: it is ready,
// and every other host is ready and out of maintenance.
func (c *clusterUpdateCoordinator) gate(_ context.Context, membership protocol.ClusterMembership, hostID string) error {
	self, ok := clusterMemberByID(membership, hostID)
	if !ok || self.Status != "ready" {
		return updateRefusal(protocol.ClusterUpdateHostBusy, "host %s is not a ready member of this cluster", c.hostName(hostID))
	}
	for _, member := range membership.Members {
		switch {
		case member.Status == "ejected" || member.HostID == hostID:
		case member.Status != "ready":
			return updateRefusal(protocol.ClusterUpdateHostBusy, "host %s is %s; every other host must stay ready while %s updates", clusterMemberName(member), member.Status, clusterMemberName(self))
		case member.Maintenance:
			return updateRefusal(protocol.ClusterUpdateHostBusy, "host %s is already in maintenance mode", clusterMemberName(member))
		}
	}
	return nil
}

// clusterUpdateSetMaintenance turns a host's maintenance flag through the existing cluster-maintenance
// command, so the drain intent is the same durable membership field an operator sets.
func clusterUpdateSetMaintenance(s *Store, hostID string, on bool) error {
	result := ExecuteClusterMaintenance(s, protocol.Command{OperationID: "cluster-update-maintenance-" + hostID, Kind: "cluster-maintenance",
		Cluster: &protocol.ClusterCommand{RequestID: "cluster-update-maintenance-" + hostID, Action: "maintenance", MemberHostID: hostID, Enabled: on,
			Membership: protocol.ClusterMembership{MasterHostID: s.State.HostID}}})
	if result.Status != "succeeded" {
		return errors.New(result.Error)
	}
	return nil
}

// ClusterUpdateForCluster is the rollout as the master reports it in inventory.
func ClusterUpdateForCluster(s *Store) *protocol.ClusterUpdateRollout {
	r, err := LoadClusterUpdate(s)
	if err != nil {
		return nil
	}
	return r
}

// AdoptClusterUpdateOnPromotion is the promoted master's side: a rollout it inherits is paused
// master_changed whatever it was doing, so an operator decides resume or abort; an abort whose
// cleanup is still pending stays as it is, and the new master carries on with it. It is written
// before the host is recorded as master, so a master that exists never lacks the record; the
// returned function puts the earlier file back should the promotion not complete.
//
// What the host inherits is the authority, so it also replaces, verbatim, a record this host kept
// from an earlier time as master: demotion does not clear the file, and a rollout that another
// master since finished or aborted must not come back as the cluster's rollout.
func AdoptClusterUpdateOnPromotion(s *Store, inherited *protocol.ClusterUpdateRollout) (undo func(), err error) {
	undo = func() {}
	local, _ := LoadClusterUpdate(s)
	var r protocol.ClusterUpdateRollout
	switch {
	case clusterUpdateActive(inherited):
		r = *inherited
		if !clusterUpdateAborting(&r) {
			clusterUpdatePause(&r, protocol.ClusterUpdateMasterChanged, "the cluster master changed during the rollout; resume or abort it")
		}
	case inherited != nil:
		r = *inherited
	case clusterUpdateActive(local):
		r = *local
		r.State, r.Pause, r.PauseRequested = protocol.ClusterUpdateAborted, nil, false
	default:
		return undo, nil
	}
	r.Hosts = append([]protocol.ClusterUpdateHost(nil), r.Hosts...)
	previous, readErr := os.ReadFile(clusterUpdatePath(s))
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return undo, readErr
	}
	r.UpdatedAt = clusterUpdateNow()
	if err = saveClusterUpdate(s, &r); err != nil {
		return undo, err
	}
	return func() {
		if readErr != nil {
			_ = os.Remove(clusterUpdatePath(s))
			return
		}
		_ = vmhost.AtomicWrite(clusterUpdatePath(s), previous, 0600)
	}, nil
}

// Live peer transport

type liveClusterUpdatePeers struct{ s *Store }

func (p liveClusterUpdatePeers) Status(ctx context.Context, member protocol.ClusterMember) (protocol.ClusterUpdateHostStatus, error) {
	var out protocol.ClusterUpdateHostStatus
	if member.HostID == p.s.State.HostID {
		return ClusterUpdateHostStatusFor(ctx, p.s)
	}
	client, err := clusterTransferClient(p.s, member.PeerOrigin, member.HostID)
	if err != nil {
		return out, err
	}
	defer client.CloseIdleConnections()
	work, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(work, http.MethodGet, strings.TrimRight(member.PeerOrigin, "/")+clusterUpdateStatusPath, nil)
	if err != nil {
		return out, err
	}
	err = doClusterUpdate(client, req, member.HostID, &out)
	return out, err
}

func (p liveClusterUpdatePeers) Step(ctx context.Context, member protocol.ClusterMember, step protocol.ClusterUpdateStep) (protocol.ClusterUpdateStepResult, error) {
	var out protocol.ClusterUpdateStepResult
	if member.HostID == p.s.State.HostID {
		return ClusterUpdateHostStep(ctx, p.s, step), nil
	}
	client, err := clusterTransferClient(p.s, member.PeerOrigin, member.HostID)
	if err != nil {
		return out, err
	}
	defer client.CloseIdleConnections()
	work, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	body, err := json.Marshal(step)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterUpdateStepPath, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	err = doClusterUpdate(client, req, member.HostID, &out)
	return out, err
}

func doClusterUpdate(client *http.Client, req *http.Request, hostID string, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("cluster peer " + hostID + " is unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("cluster peer " + hostID + " refused the update request")
	}
	return decodeClusterUpdateJSON(resp.Body, out)
}

func decodeClusterUpdateJSON(r io.Reader, out any) error {
	return json.NewDecoder(io.LimitReader(r, 1<<20)).Decode(out)
}

func writeClusterUpdateJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// ExecuteClusterUpdate runs a relayed cluster-update command (update-rollout or update-control) on
// the master. A refusal is a definite failed result carrying its stable code.
func ExecuteClusterUpdate(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if v == nil || v.Update == nil || v.Valid() != nil {
		result.Error = "cluster update command carries no valid request"
		return result
	}
	c := NewClusterUpdateCoordinator(s)
	var err error
	if v.Action == "update-rollout" {
		_, _, err = c.Start(ctx, v.RequestID, *v.Update)
	} else {
		_, err = c.Control(ctx, v.RequestID, *v.Update)
	}
	if err != nil {
		result.Error = err.Error()
		if v.Action == "update-control" {
			r, loadErr := LoadClusterUpdate(s)
			if loadErr == nil && r != nil {
				for _, receipt := range r.Controls {
					if receipt.RequestID == v.RequestID && receipt.Request == clusterUpdateControlIntent(*v.Update) &&
						(receipt.Rollout == nil && receipt.Code == "" || receipt.ReplicationPending) {
						result.Status = "needs_attention"
						break
					}
				}
			}
		}
		return result
	}
	result.Status = "succeeded"
	return result
}
