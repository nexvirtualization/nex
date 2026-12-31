// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Per-cluster HA continuity policies. The cluster master watches its VMs and acts under the
// policy that covers each (cluster_ha_engine.go). A host that stays silent has its VMs restarted
// elsewhere with the recovery job the operator's guided recovery already uses; the only difference
// is whose evidence stands in for the "powered off" confirmation: Core's own, namely the member's
// silence, the lease lockspaces reading its host dead or free, and every disk of the VM being lease
// protected. Everything else (the move, the start, the durable job, the restart after a master
// restart) is the recovery engine's. Nothing is kept outside the master's records:
//
//   - the setting, with its policies, is ClusterMembership.HA (cluster/peer.json), carried in the
//     authority replica;
//   - the actions waiting for an operator, the newest events, when each VM was last acted on and
//     the moves owing a return are cluster/ha.json (cluster_ha_state.go), reported in master
//     inventory; it is not replicated, so a promoted master starts it empty;
//   - a restart is a recovery job whose ID starts with clusterHAPrefix, its refusals the failed
//     entries of that job, reported with the rest of the recovery job in master inventory;
//   - a return obligation is the VM's evacuation record with the original host as origin and an ID
//     starting with clusterHAPrefix, which the evacuation engine runs.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// clusterHAPrefix starts the ID of every recovery job and evacuation record HA makes.
const clusterHAPrefix = "ha-"

// The reasons Core gives for a VM it cannot protect. They are shown beside the VM on the HA page;
// such a VM needs the manual recovery.
const clusterHADeviceRefusal = "Uses physical devices of its host, so it cannot run on another host."

const (
	clusterHALeaseMissing     = "Running without its disk lease, so Core cannot rule out a second copy. Shut the VM down and start it again so it takes the lease."
	clusterHALeaseUnconfirmed = "Core has not yet confirmed this VM holds its disk lease."
)

// clusterHALeaseEvery is how often the host of a running VM is asked again whether it holds its disk leases.
const clusterHALeaseEvery = 5 * time.Minute

var (
	clusterHATick   = 10 * time.Second
	clusterHAPassMu sync.Mutex
	// clusterHAApprovalWait is how long an operator's decision waits for a running pass before it
	// answers that HA is busy; the managed worker must not be held up for long.
	clusterHAApprovalWait = 30 * time.Second
	// clusterHAReadySince is, per origin host with a pending return, when the master first saw it
	// answering without a break. Like the silence it is process-local: a master that restarts
	// counts again, which only delays a return.
	clusterHAReadyMu    sync.Mutex
	clusterHAReadySince = map[string]map[string]time.Time{}
)

func ExecuteClusterHA(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if cmd.Kind != "cluster-ha" || cmd.ClusterHA == nil || !protocol.ValidSnapshotOperationID(cmd.OperationID) {
		result.Error = "invalid cluster HA command"
		return result
	}
	v := *cmd.ClusterHA
	if err := v.Valid(); err != nil {
		result.Error = err.Error()
		return result
	}
	for _, p := range v.HA.Policies {
		// The zone database is Core's: an unknown zone would leave quiet hours unable to hold actions back.
		if q := p.Limits.QuietHours; q != nil {
			if _, err := time.LoadLocation(q.TimeZone); err != nil {
				result.Error = "policy " + p.Name + ": the time zone " + q.TimeZone + " is not known to this host"
				return result
			}
		}
	}
	// Sizing takes the peer lock itself, so it runs between two looks at the setting, and only
	// when the setting would change: a refusal or a retry that already took effect is not sized.
	clusterPeerMu.Lock()
	_, changes, err := clusterHAChanges(s, v)
	clusterPeerMu.Unlock()
	if err == nil && changes {
		current, e := Membership(s)
		if e != nil {
			err = e
		} else {
			proposed := current
			proposed.HA = &v.HA
			err = appHardwareCheck(ctx, s, current, proposed)
		}
	}
	if err == nil && changes {
		err = clusterHAFitsReplica(s, v.HA)
	}
	if err == nil && changes {
		clusterPeerMu.Lock()
		var state clusterPeerState
		if state, changes, err = clusterHAChanges(s, v); err == nil && changes {
			if err = validateAppHardware(func() protocol.ClusterMembership { m := state.Membership; m.HA = &v.HA; return m }()); err != nil {
				clusterPeerMu.Unlock()
				result.Error = err.Error()
				return result
			}
			// Like a rename, the setting does not invalidate in-flight membership generations.
			state.Membership.HA = &v.HA
			if err = saveClusterPeer(s, state); err != nil {
				result.Status = "needs_attention"
			}
		}
		clusterPeerMu.Unlock()
	}
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.Status = "succeeded"
	_ = PushClusterAuthorityReplicas(ctx, s, clusterMaintenanceReplicaPushTimeout)
	return result
}

// sameClusterHA compares settings by their JSON, so one that went through the wire equals the
// stored one.
func sameClusterHA(a, b protocol.ClusterHA) bool {
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(x) == string(y)
}

// clusterHAChanges loads the peer state, which the caller locks, and refuses the command unless this
// host is the master and the setting is expected. It reports whether the setting would change: the
// same setting again is a retry that already took effect, whatever was expected.
func clusterHAChanges(s *Store, v protocol.ClusterHARequest) (clusterPeerState, bool, error) {
	state, err := loadClusterPeer(s)
	if err != nil {
		return state, false, err
	}
	if state.Membership.Valid() != nil || state.Membership.ClusterID != v.ClusterID || state.Membership.MasterHostID != s.State.HostID {
		return state, false, errors.New("only the cluster master may change this cluster's HA setting")
	}
	if err = clusterAuthorityWritable(state); err != nil {
		return state, false, err
	}
	current := protocol.ClusterHA{}
	if state.Membership.HA != nil {
		current = *state.Membership.HA
	}
	if sameClusterHA(current, v.HA) {
		return state, false, nil
	}
	if !sameClusterHA(current, v.Expected) {
		return state, false, errors.New("the HA setting changed since you loaded it; reload and try again")
	}
	return state, true, nil
}

// clusterHAFitsReplica refuses a setting that would make the authority replica too large to send
// to every member: it would save, then stop replicating.
func clusterHAFitsReplica(s *Store, ha protocol.ClusterHA) error {
	replica, _, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return err
	}
	replica.Membership.HA = &ha
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	if clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM) != nil {
		return errors.New("the HA setting is too large for the cluster's replicated record; remove policies or VMs from policies")
	}
	return nil
}

// ExecuteClusterHAApproval approves or dismisses one held action on the master. Approving does
// the action if it still applies. The approval is gone once it is dismissed, done or no longer
// applies; when the action was refused for a reason that may pass, it stays to be approved again.
// An event records each decision.
func ExecuteClusterHAApproval(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	if cmd.Kind != "cluster-ha-approval" || cmd.ClusterHAApproval == nil || !protocol.ValidSnapshotOperationID(cmd.OperationID) || cmd.ClusterHAApproval.Valid() != nil {
		result.Error = "invalid cluster HA approval command"
		return result
	}
	v := *cmd.ClusterHAApproval
	if !lockClusterHAPass(clusterHAApprovalWait) {
		result.Error = "HA is busy with another action; try again shortly"
		return result
	}
	defer clusterHAPassMu.Unlock()
	membership, err := clusterEvacuationMaster(s)
	if err != nil || membership.ClusterID != v.ClusterID {
		result.Error = "Only the cluster master can approve or dismiss HA suggestions."
		return result
	}
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	state, err := loadClusterHAState(s)
	i := slices.IndexFunc(state.Approvals, func(a protocol.HAApproval) bool { return a.ID == v.ApprovalID })
	if err != nil || i < 0 {
		result.Error = "This approval no longer exists."
		return result
	}
	approval := state.Approvals[i]
	e := protocol.HAEvent{VMID: approval.VMID, PolicyID: approval.PolicyID, TriggerID: approval.TriggerID, Action: approval.Action, Result: "dismissed", Detail: "dismissed by an operator"}
	settled := true
	if v.Approve {
		e.Result, e.Detail = "done", "approved by an operator"
		r, err := newClusterHAPass(ctx, s, membership, vms).approve(approval)
		e.HostID = r.Host
		if r.Result != "" {
			e.Result, e.Detail = r.Result, e.Detail+"; "+r.Detail
		}
		if err != nil {
			e.Result, e.Detail, result.Error = "failed", err.Error(), err.Error()
			var stale errHAStale
			settled = errors.As(err, &stale)
		}
	} else if approval.Action == "return" {
		// The VM stays where it is; the obligation stays too, so the return is not asked again.
		err := changeClusterEvacuation(s, approval.VMID, func(r *clusterVMRecord) bool {
			if !strings.HasPrefix(r.Evacuation.ID, clusterHAPrefix) {
				return false
			}
			r.Evacuation.Stays = "Left here by an operator; it does not return by itself."
			return true
		})
		if err == nil {
			_ = pushClusterAuthorityReplicasAfterEvacuation(ctx, s, clusterEvacuationReplicaPushTO)
		}
	}
	if err := changeClusterHAState(s, func(state *clusterHAState) {
		if i := slices.IndexFunc(state.Approvals, func(a protocol.HAApproval) bool { return a.ID == v.ApprovalID }); settled && i >= 0 {
			state.Approvals = slices.Delete(state.Approvals, i, i+1)
		}
		addClusterHAEvent(state, e)
	}); err != nil {
		log.Printf("HA could not record the decision on an approval for VM %s: %v", e.VMID, err)
	}
	if result.Error == "" {
		result.Status = "succeeded"
	}
	return result
}

// lockClusterHAPass takes the pass lock, giving up after wait.
func lockClusterHAPass(wait time.Duration) bool {
	for deadline := time.Now().Add(wait); !clusterHAPassMu.TryLock(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			return false
		}
	}
	return true
}

// errHAStale is why a held action no longer applies; unlike other refusals it does not pass.
type errHAStale string

func (e errHAStale) Error() string { return string(e) }

// approve does a held action if what it was held for still stands.
func (p *clusterHAPass) approve(a protocol.HAApproval) (haRun, error) {
	if reason := p.stale(a); reason != "" {
		return haRun{}, errHAStale(reason)
	}
	record := p.vms[a.VMID]
	triggerKind := ""
	if trig, ok := p.covers[a.VMID].trigger(a.TriggerID); ok {
		triggerKind = trig.Kind
	}
	if a.Action == "return" {
		err := changeClusterEvacuation(p.s, a.VMID, func(r *clusterVMRecord) bool { armClusterHAReturn(r.Evacuation); return true })
		if err == nil {
			_ = pushClusterAuthorityReplicasAfterEvacuation(p.ctx, p.s, clusterEvacuationReplicaPushTO)
		}
		return haRun{Host: record.Evacuation.OriginHostID}, err
	}
	// A crashed VM that is the reason for the approval is stopped by now.
	if record.State != "running" && !(triggerKind == protocol.HATriggerVMStopped && record.State == "stopped") || record.PendingMigration != nil {
		return haRun{}, errors.New("the VM is not running steadily")
	}
	if a.Action != protocol.HAActionRestartElsewhere {
		return p.run(record, triggerKind, a.Action, a.TargetHostID, a.PolicyID != "")
	}
	member, known := clusterMemberByID(p.membership, record.HostID)
	since, silent := clusterMemberSilentSince(p.s, record.HostID)
	if !known || member.Status != "ready" || !silent || time.Since(since) < clusterReplicaUnreachableGrace {
		return haRun{}, errHAStale("host " + record.HostID + " is answering again")
	}
	storage, ready := clusterHAStorage(p.s)
	if !ready || !clusterHARecoveryFree(p.s) {
		return haRun{}, errors.New("another recovery is running or storage is not observed; try again shortly")
	}
	started, refused := p.restartMemberVMs(storage, member, since, []clusterHARestart{{VMID: a.VMID, Hosts: p.restartHosts(record, p.covers[a.VMID].Policy)}})
	switch {
	case len(started) > 0:
		return haRun{}, nil
	case len(refused) > 0:
		return haRun{}, errors.New(refused[0].Error)
	}
	return haRun{}, errors.New("the restart could not begin; see the recovery")
}

// stale is why a held action no longer applies, "" while it does.
func (p *clusterHAPass) stale(a protocol.HAApproval) string {
	record, ok := p.vms[a.VMID]
	ob := record.Evacuation
	switch {
	case !ok || record.ClusterID != p.membership.ClusterID:
		return "the VM is no longer in this cluster"
	case !p.ha.Enabled:
		return "HA is off"
	case a.Action == "return":
		if ob == nil || ob.Returning || ob.Stays != "" || !strings.HasPrefix(ob.ID, clusterHAPrefix) || record.HostID == ob.OriginHostID {
			return "the VM is no longer waiting to return"
		}
	case a.PolicyID == "":
		if p.ha.Balancing == nil || p.ha.Balancing.Mode == protocol.HABalanceOff {
			return "balancing is off"
		}
		if record.State != "running" || p.covers[a.VMID].Policy.ExcludeFromBalancing {
			return "balancing no longer moves this VM"
		}
		if record.HostID == a.TargetHostID {
			return "the VM is already on that host"
		}
	default:
		trig, ok := p.covers[a.VMID].trigger(a.TriggerID)
		if !ok || trig.Action.Kind != a.Action || p.covers[a.VMID].Policy.ID != a.PolicyID {
			return "the policy no longer asks for this"
		}
		if p.withCheck(a.VMID, a.TriggerID, func(c *clusterHACheck) bool { return c.state == protocol.HACheckOK }) {
			return "the check passes again"
		}
	}
	return ""
}

// forgetStale drops held actions that no longer apply.
func (p *clusterHAPass) forgetStale() {
	state, _ := loadClusterHAState(p.s)
	for _, a := range state.Approvals {
		if reason := p.stale(a); reason != "" {
			_ = changeClusterHAState(p.s, func(state *clusterHAState) {
				if i := slices.IndexFunc(state.Approvals, func(x protocol.HAApproval) bool { return x.ID == a.ID }); i >= 0 {
					state.Approvals = slices.Delete(state.Approvals, i, i+1)
					addClusterHAEvent(state, protocol.HAEvent{VMID: a.VMID, PolicyID: a.PolicyID, TriggerID: a.TriggerID, Action: a.Action, Result: "dismissed", Detail: reason})
				}
			})
		}
	}
}

// RunClusterHA advances the master's HA until ctx ends. It does nothing unless this host is the
// master of a cluster with HA on, or still owes a return that HA recorded.
func RunClusterHA(ctx context.Context, s *Store) {
	ticker := time.NewTicker(clusterHATick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			advanceClusterHA(ctx, s)
		}
	}
}

func advanceClusterHA(ctx context.Context, s *Store) {
	clusterHAPassMu.Lock()
	defer clusterHAPassMu.Unlock()
	membership, err := clusterEvacuationMaster(s)
	if err != nil {
		return
	}
	vms, err := loadClusterEvacuationVMs(s)
	if err != nil {
		return
	}
	p := newClusterHAPass(ctx, s, membership, vms)
	p.advanceReturns()
	p.forgetChecks()
	p.forgetBalance()
	if p.ha.Enabled {
		p.confirmLeases()
		p.restartSilentMembers()
		p.runChecks()
		p.balance()
	}
	p.forgetStale()
}

// Restart

// clusterHARestart is one VM to start elsewhere. Hosts are the hosts its placement wishes name, in
// the order to try them (the recovery chooses when it has none left); HostID is the one that took it.
type clusterHARestart struct {
	VMID, HostID string
	Hosts        []string
}

func clusterHAStorage(s *Store) ([]protocol.StorageRegistration, bool) {
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	return storage, managedVMChecksReady(checks)
}

// clusterHARecoveryFree is whether no recovery is running: one runs at a time.
func clusterHARecoveryFree(s *Store) bool {
	job, err := LoadClusterRecovery(s)
	return err == nil && (job == nil || job.State != protocol.RecoveryJobRunning)
}

func hostDownTrigger(pol protocol.HAPolicy) (protocol.HATrigger, bool) {
	i := slices.IndexFunc(pol.Triggers, func(t protocol.HATrigger) bool { return t.Kind == protocol.HATriggerHostDown })
	if i < 0 {
		return protocol.HATrigger{}, false
	}
	return pol.Triggers[i], true
}

// restartSilentMembers acts on the host-down triggers. The VMs of a member silent for the whole
// threshold whose trigger restarts them elsewhere automatically start their recovery, the first
// silent member with VMs ready to restart first, and the others are recorded with Core's reason;
// a trigger that only notifies or asks is raised once. VMs of answering hosts have passed.
func (p *clusterHAPass) restartSilentMembers() {
	silent := map[string]time.Time{}
	for _, member := range p.membership.Members {
		since, isSilent := clusterMemberSilentSince(p.s, member.HostID)
		if member.HostID != p.s.State.HostID && member.Status == "ready" && isSilent && time.Since(since) >= clusterReplicaUnreachableGrace {
			silent[member.HostID] = since
		}
	}
	wanted := map[string][]clusterHARestart{}
	for _, id := range p.byPriority() {
		record, cover := p.vms[id], p.covers[id]
		trig, ok := hostDownTrigger(cover.Policy)
		if !ok {
			continue
		}
		if _, down := silent[record.HostID]; !down || record.State != "running" {
			p.withCheck(id, trig.ID, func(c *clusterHACheck) bool { return c.observe(p.now, false, "the host answers", 1, 0) })
			continue
		}
		mode, _ := p.decide(cover.Policy, trig, id)
		hold := time.Duration(cover.Policy.Limits.CooldownMinutes) * time.Minute
		fire := p.withCheck(id, trig.ID, func(c *clusterHACheck) bool { return c.observe(p.now, true, "the host is not answering", 1, hold) })
		switch {
		case mode == haModeAuto:
			// Not raised once: the restart is tried each pass until the leases allow it.
			wanted[record.HostID] = append(wanted[record.HostID], clusterHARestart{VMID: id, Hosts: p.restartHosts(record, cover.Policy)})
		case fire:
			p.act(record, cover.Policy, trig, "host "+record.HostID+" is not answering")
		}
	}
	if !clusterHARecoveryFree(p.s) {
		return
	}
	storage, ready := clusterHAStorage(p.s)
	if !ready {
		return
	}
	var refused []protocol.RecoveryJobVM
	for _, member := range p.membership.Members {
		since, isSilent := silent[member.HostID]
		if !isSilent {
			continue
		}
		started, notRestarted := p.restartMemberVMs(storage, member, since, wanted[member.HostID])
		for _, r := range started {
			cover := p.covers[r.VMID]
			trig, _ := hostDownTrigger(cover.Policy)
			recordClusterHAEvent(p.s, protocol.HAEvent{VMID: r.VMID, PolicyID: cover.Policy.ID, TriggerID: trig.ID, Action: protocol.HAActionRestartElsewhere, Result: "done", HostID: r.HostID, Detail: "host " + member.HostID + " is not answering; restart started"})
		}
		if len(started) > 0 {
			return
		}
		refused = append(refused, notRestarted...)
	}
	recordClusterHARefusals(p.s, p.membership.ClusterID, refused)
}

// restartMemberVMs asks for the recovery of the wanted VMs of a silent member, in order, and
// returns the ones whose restart began. The rest come back as failed job entries with Core's
// reason. The recovery re-proves everything (the member still silent, every lease dead or free,
// a host to take each VM) before it moves a VM, so a VM whose lease has not expired yet waits
// here, tick after tick, and is never started.
func (p *clusterHAPass) restartMemberVMs(storage []protocol.StorageRegistration, member protocol.ClusterMember, since time.Time, wanted []clusterHARestart) ([]clusterHARestart, []protocol.RecoveryJobVM) {
	plan := protocol.RecoveryPlan{Start: true}
	// tries are the hosts left to try for each VM; the last, "", leaves the choice to the recovery.
	tries := map[string][]string{}
	var refused []protocol.RecoveryJobVM
	refuse := func(id, name, reason string) {
		refused = append(refused, protocol.RecoveryJobVM{VMID: id, Name: name, Stage: protocol.RecoveryStageFailed, Error: resultError(reason)})
	}
	var choices []protocol.RecoveryVMChoice
	for _, want := range wanted {
		record := p.vms[want.VMID]
		if record.HostID != member.HostID || record.ClusterID != p.membership.ClusterID || record.State != "running" {
			continue
		}
		if record.PendingMigration != nil {
			refuse(want.VMID, record.Spec.Name, "the VM is being moved")
			continue
		}
		reason := clusterHARefusal(record, p.membership, storage)
		if reason == "" {
			reason = clusterHALeaseRefusal(p.s, record, p.membership)
		}
		if reason != "" {
			refuse(want.VMID, record.Spec.Name, reason)
			continue
		}
		tries[want.VMID] = append(slices.Clone(want.Hosts), "")
		choices = append(choices, protocol.RecoveryVMChoice{VMID: want.VMID, HostID: tries[want.VMID][0]})
	}
	// A host a wish names may refuse the VM; the next one is tried, and at last none.
	var started []clusterHARestart
	for len(choices) > 0 {
		plan.VMs = choices
		_, preflight, err := clusterRecoveryPreflight(p.ctx, p.s, plan)
		if err != nil {
			return nil, refused
		}
		choices = nil
		for _, vm := range preflight.VMs {
			hosts := tries[vm.VMID]
			switch {
			case vm.Ready:
				started = append(started, clusterHARestart{VMID: vm.VMID, HostID: hosts[0]})
			case len(hosts) > 1:
				tries[vm.VMID] = hosts[1:]
				choices = append(choices, protocol.RecoveryVMChoice{VMID: vm.VMID, HostID: hosts[1]})
			default:
				refuse(vm.VMID, vm.Name, strings.Join(vm.Blockers, " "))
			}
		}
	}
	// The rounds judged their VMs apart, but the recovery judges them together: preflight the whole
	// plan, and leave the VMs it does not take for a later pass.
	var poweredOff []string
	for dropped := true; dropped && len(started) > 0; {
		plan.VMs = nil
		for _, r := range started {
			plan.VMs = append(plan.VMs, protocol.RecoveryVMChoice{VMID: r.VMID, HostID: r.HostID})
		}
		_, preflight, err := clusterRecoveryPreflight(p.ctx, p.s, plan)
		if err != nil {
			return nil, refused
		}
		poweredOff = preflight.PoweredOffHosts
		n := len(started)
		started = slices.DeleteFunc(started, func(r clusterHARestart) bool {
			i := slices.IndexFunc(preflight.VMs, func(vm protocol.RecoveryPreflightVM) bool { return vm.VMID == r.VMID })
			if i < 0 || preflight.VMs[i].Ready {
				return false
			}
			refuse(r.VMID, preflight.VMs[i].Name, strings.Join(preflight.VMs[i].Blockers, " "))
			return true
		})
		dropped = len(started) < n
	}
	if len(started) == 0 {
		return nil, refused
	}
	id := clusterHAJobID(member.HostID, since, plan.VMs)
	if existing, err := LoadClusterRecovery(p.s); err != nil || existing != nil && existing.ID == id {
		// Already tried for this silence; what it could not do is on the job.
		return nil, nil
	}
	request := protocol.RecoveryExecuteRequest{RecoveryPlan: plan, HostsPoweredOff: true, PoweredOffHosts: poweredOff}
	if err := startClusterRecovery(p.ctx, p.s, id, request); err != nil {
		log.Printf("HA restart of the VMs of host %s did not start: %v", member.HostID, err)
		return nil, refused
	}
	if len(refused) != 0 {
		_, _ = changeClusterRecovery(p.s, func(job *protocol.RecoveryJob) error {
			if job.ID != id {
				return errClusterRecoveryChanged
			}
			job.VMs = append(job.VMs, refused...)
			return nil
		})
	}
	select {
	case clusterRecoveryKick <- struct{}{}:
	default:
	}
	return started, nil
}

func clusterHAJobID(host string, since time.Time, vms []protocol.RecoveryVMChoice) string {
	h := sha256.New()
	h.Write([]byte(host + "\x00" + strconv.FormatInt(since.Unix(), 10)))
	for _, vm := range vms {
		h.Write([]byte("\x00" + vm.VMID))
	}
	return clusterHAPrefix + hex.EncodeToString(h.Sum(nil)[:12])
}

// ClusterHARefusalsForCluster is, on the master, why each cluster VM that a host-down policy would
// restart elsewhere cannot be restarted, by VM ID; restartable VMs are absent. It reads only
// the VM records and applied storage, and leaves out transient conditions such as a move in
// progress. The membership has HA set.
func ClusterHARefusalsForCluster(s *Store, membership protocol.ClusterMembership, vms map[string]clusterVMRecord) map[string]string {
	storage, ready := clusterHAStorage(s)
	if !ready {
		return nil
	}
	var refusals map[string]string
	for id, record := range vms {
		cover, covered := effectiveClusterHAPolicy(*membership.HA, record)
		if trig, ok := hostDownTrigger(cover.Policy); !covered || !ok || trig.Action.Kind != protocol.HAActionRestartElsewhere || record.ClusterID != membership.ClusterID {
			continue
		}
		reason := clusterHARefusal(record, membership, storage)
		if reason == "" && record.State == "running" && clusterHALeaseRefusal(s, record, membership) == clusterHALeaseMissing {
			reason = clusterHALeaseMissing
		}
		if reason != "" {
			if refusals == nil {
				refusals = map[string]string{}
			}
			refusals[id] = reason
		}
	}
	return refusals
}

// clusterHARefusal is why Core will not restart the VM on its own from what its record says, "" if
// nothing stands in the way. A VM bound to its host by a device is refused like a move is. Every disk must be on storage whose lease the lockspaces can read:
// NFS with leases, or shared LVM. Local disks, SMB and NFS without leases have nothing that
// stops the old host still writing, so they stay with the manual recovery.
func clusterHARefusal(record clusterVMRecord, membership protocol.ClusterMembership, storage []protocol.StorageRegistration) string {
	if len(record.Spec.Devices) != 0 || len(record.Spec.USBDevices) != 0 {
		return clusterHADeviceRefusal
	}
	// A diskless VM holds no lease, so nothing would stop a second copy on a partial cut.
	if len(record.Spec.Disks) == 0 {
		return "Has no disk, so no disk lease can stop a second copy."
	}
	for _, disk := range record.Spec.Disks {
		if !clusterHALeased(membership, disk.StorageID) && !slices.ContainsFunc(storage, func(r protocol.StorageRegistration) bool {
			return r.ID == disk.StorageID && !r.Tombstone && protocol.IsSharedLVM(r)
		}) {
			return "Disk " + disk.Name + " is on storage without disk leases (local, SMB or NFS without leases)."
		}
	}
	return ""
}

// clusterHALeased is whether the repository's lease is prepared. Until then VMs may run without
// disk leases and the lockspaces can read a host free that never joined them.
func clusterHALeased(membership protocol.ClusterMembership, repositoryID string) bool {
	return membership.StorageLease != nil && membership.StorageLease.PreparedGeneration != 0 && slices.ContainsFunc(membership.StorageLease.Repositories, func(r protocol.ClusterStorageLeaseRepository) bool { return r.RepositoryID == repositoryID })
}

// clusterHALeaseKeys are the sanlock resource keys the running VM must hold: one for each leased NFS
// repository its disks are on. Shared LVM disks need none: Core activates their volumes exclusively
// (lvmlockd) before every start, so another host cannot run the VM at the same time.
func clusterHALeaseKeys(record clusterVMRecord, membership protocol.ClusterMembership) ([]string, error) {
	var keys []string
	for _, disk := range record.Spec.Disks {
		if !clusterHALeased(membership, disk.StorageID) {
			continue
		}
		key, err := vmhost.SanlockVMResourceKey(record.VMID, disk.StorageID)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// clusterHALeaseRefusal is why the master cannot rule out a second copy of the running VM: the host
// reported that it runs without a disk lease it needs (a VM started before the lease was prepared
// keeps running without it), or has not yet reported for this start. "" for a VM that needs none.
func clusterHALeaseRefusal(s *Store, record clusterVMRecord, membership protocol.ClusterMembership) string {
	keys, err := clusterHALeaseKeys(record, membership)
	if err == nil && len(keys) == 0 {
		return ""
	}
	clusterHAMemoryMu.Lock()
	lease, ok := clusterHAMemoryOf(s).leases[record.VMID]
	clusterHAMemoryMu.Unlock()
	switch {
	case err != nil || !ok || !lease.applies(record, keys):
		return clusterHALeaseUnconfirmed
	case !lease.held:
		return clusterHALeaseMissing
	}
	return ""
}

// confirmLeases asks the host of each running VM that a host-down policy restarts elsewhere
// whether the running VM holds its disk leases: when the master first sees this start of the VM,
// then every clusterHALeaseEvery. A host that does not answer is not asked, and its VMs keep what was
// last confirmed. A master that restarts asks again, until then the restart is refused.
func (p *clusterHAPass) confirmLeases() {
	start := time.Now()
	for _, id := range p.byPriority() {
		record := p.vms[id]
		trig, ok := hostDownTrigger(p.covers[id].Policy)
		if !ok || trig.Action.Kind != protocol.HAActionRestartElsewhere || record.State != "running" || record.PendingMigration != nil || !p.answers(record.HostID) {
			continue
		}
		keys, err := clusterHALeaseKeys(record, p.membership)
		if err != nil || len(keys) == 0 {
			continue
		}
		clusterHAMemoryMu.Lock()
		last, asked := clusterHAMemoryOf(p.s).leases[id]
		clusterHAMemoryMu.Unlock()
		if asked && last.applies(record, keys) && p.now.Sub(last.at) < clusterHALeaseEvery {
			continue
		}
		if time.Since(start) > clusterHAPassBudget || p.ctx.Err() != nil {
			return
		}
		res, err := clusterHAProbe(p.ctx, p.s, record.HostID, protocol.HAProbeRequest{Kind: protocol.HAProbeVM, VMID: id, LeaseKeys: keys, TimeoutSeconds: 10})
		if err != nil || res.VMState != "running" {
			continue
		}
		clusterHAMemoryMu.Lock()
		clusterHAMemoryOf(p.s).leases[id] = clusterHALease{hostID: record.HostID, epoch: record.Epoch, keys: keys, held: res.LeasesHeld, at: p.now}
		clusterHAMemoryMu.Unlock()
	}
}

// recordClusterHARefusals keeps the VMs HA did not restart as one finished job, unless the current
// job already says the same or a recovery is running. It never replaces a running job.
func recordClusterHARefusals(s *Store, clusterID string, refused []protocol.RecoveryJobVM) {
	if len(refused) == 0 {
		return
	}
	clusterRecoveryStartMu.Lock()
	defer clusterRecoveryStartMu.Unlock()
	existing, err := LoadClusterRecovery(s)
	// Only an empty slot or an earlier refusal-only HA job may be replaced: a finished restart is
	// the record its return obligation is armed from, and an operator's job is the operator's.
	if err != nil || existing != nil && (!strings.HasPrefix(existing.ID, clusterHAPrefix) || slices.ContainsFunc(existing.VMs, func(v protocol.RecoveryJobVM) bool {
		return v.Stage != protocol.RecoveryStageFailed
	})) {
		return
	}
	if existing != nil && !slices.ContainsFunc(refused, func(r protocol.RecoveryJobVM) bool {
		return !slices.ContainsFunc(existing.VMs, func(v protocol.RecoveryJobVM) bool {
			return v.VMID == r.VMID && v.Stage == r.Stage && v.Error == r.Error
		})
	}) {
		return
	}
	h := sha256.New()
	plan := protocol.RecoveryPlan{Start: true}
	for _, vm := range refused {
		h.Write([]byte(vm.VMID + "\x00" + vm.Error + "\x00"))
		plan.VMs = append(plan.VMs, protocol.RecoveryVMChoice{VMID: vm.VMID})
	}
	now := time.Now().UTC()
	job := protocol.RecoveryJob{ID: clusterHAPrefix + hex.EncodeToString(h.Sum(nil)[:12]), ClusterID: clusterID, State: protocol.RecoveryJobFinished, Plan: plan, VMs: refused, CreatedAt: now, UpdatedAt: now}
	clusterRecoveryMu.Lock()
	defer clusterRecoveryMu.Unlock()
	if err = saveClusterRecovery(s, &job); err != nil {
		log.Printf("HA could not record why VMs were not restarted: %v", err)
	}
}

// Return

func armClusterHAReturn(ob *clusterVMEvacuation) {
	ob.Returning, ob.Attempt, ob.Refused, ob.Blocked, ob.Waiting = true, 0, nil, "", ""
}

// advanceReturns keeps the return obligations HA made. A VM that HA restarted elsewhere, or moved
// by a move action, gets one with its original host as origin when its policy returns VMs and the
// move away has finished. Once the origin has answered without a break for the policy's delay, move-back
// arms the obligation, and the evacuation engine moves the VM back with its usual refusals; ask
// holds the return for an operator first. Obligations HA made are dropped when the VM's policy no
// longer returns VMs, and when the VM is back on its origin. With HA off only the last is done:
// turning HA off briefly keeps what is still owed.
func (p *clusterHAPass) advanceReturns() {
	ready := clusterHAReadyFor(p.s, p.membership, p.vms)
	job, _ := LoadClusterRecovery(p.s)
	state, _ := loadClusterHAState(p.s)
	var asks []protocol.HAApproval
	wrote, err := changeClusterVMs(p.s, func(records map[string]clusterVMRecord) bool {
		changed := false
		for id, record := range records {
			if record.ClusterID != p.membership.ClusterID {
				continue
			}
			mode, after := "", 0
			if cover, ok := p.covers[id]; ok {
				mode, after = cover.Policy.Return.Mode, cover.Policy.Return.AfterMinutes
			}
			returns := mode == protocol.HAReturnMoveBack || mode == protocol.HAReturnAsk
			ob := record.Evacuation
			switch {
			case ob == nil:
				if !returns || !p.ha.Enabled {
					continue
				}
				opID, origin := clusterHAReturnOrigin(job, state.Moves, record)
				if origin == "" {
					continue
				}
				record.Evacuation = &clusterVMEvacuation{ID: opID, OriginHostID: origin, WasRunning: true, ToHostID: record.HostID}
			case !strings.HasPrefix(ob.ID, clusterHAPrefix) || ob.Returning && record.PendingMigration != nil:
				continue
			case record.HostID == ob.OriginHostID:
				record.Evacuation = nil
			case !p.ha.Enabled:
				continue
			case !returns:
				record.Evacuation = nil
			case ob.Returning || ob.Stays != "" || ready[ob.OriginHostID] < time.Duration(after)*time.Minute:
				continue
			case mode == protocol.HAReturnMoveBack:
				armClusterHAReturn(ob)
			default:
				asks = append(asks, protocol.HAApproval{PolicyID: p.covers[id].Policy.ID, VMID: id, Action: "return", TargetHostID: ob.OriginHostID,
					Reason: "host " + ob.OriginHostID + " has been ready for " + strconv.Itoa(after) + " minutes; move the VM back?"})
				continue
			}
			records[id] = record
			changed = true
		}
		return changed
	})
	if err == nil && wrote {
		_ = pushClusterAuthorityReplicasAfterEvacuation(p.ctx, p.s, clusterEvacuationReplicaPushTO)
	}
	for _, a := range asks {
		holdClusterHAAction(p.s, a)
	}
	// A move that is no longer pending has been given its obligation or is not owed one.
	if len(state.Moves) > 0 && err == nil && p.ha.Enabled {
		_ = changeClusterHAState(p.s, func(state *clusterHAState) {
			state.Moves = slices.DeleteFunc(state.Moves, func(m clusterHAMove) bool {
				pending := p.vms[m.VMID].PendingMigration
				return pending == nil || pending.OperationID != m.OperationID
			})
		})
	}
}

// clusterHAReturnOrigin is the operation and the original host of a finished HA restart or HA
// move of the VM, "" when it has none to return.
func clusterHAReturnOrigin(job *protocol.RecoveryJob, moves []clusterHAMove, record clusterVMRecord) (opID, origin string) {
	last := record.LastMigration
	if last == nil || last.Status != "succeeded" {
		return "", ""
	}
	if i := slices.IndexFunc(moves, func(m clusterHAMove) bool { return m.VMID == record.VMID && m.OperationID == last.OperationID }); i >= 0 && record.HostID != moves[i].OriginHostID {
		return moves[i].OperationID, moves[i].OriginHostID
	}
	if job == nil || !strings.HasPrefix(job.ID, clusterHAPrefix) || last.OperationID != clusterRecoveryMoveOperation(job.ID, record.VMID) {
		return "", ""
	}
	if i := slices.IndexFunc(job.VMs, func(v protocol.RecoveryJobVM) bool { return v.VMID == record.VMID && v.OwnerHostID != "" }); i >= 0 && record.HostID == job.VMs[i].HostID {
		return job.ID, job.VMs[i].OwnerHostID
	}
	return "", ""
}

// clusterHAReadyFor is how long each origin host with a pending HA return has been answering and
// ready, without a break. A host that goes silent or leaves ready starts counting again.
func clusterHAReadyFor(s *Store, membership protocol.ClusterMembership, vms map[string]clusterVMRecord) map[string]time.Duration {
	clusterHAReadyMu.Lock()
	defer clusterHAReadyMu.Unlock()
	since := clusterHAReadySince[s.dir]
	if since == nil {
		since = map[string]time.Time{}
		clusterHAReadySince[s.dir] = since
	}
	now := clusterHANow()
	ready := map[string]time.Duration{}
	pending := map[string]bool{}
	for _, record := range vms {
		if ob := record.Evacuation; ob != nil && strings.HasPrefix(ob.ID, clusterHAPrefix) && !ob.Returning {
			pending[ob.OriginHostID] = true
		}
	}
	for origin := range since {
		if !pending[origin] {
			delete(since, origin)
		}
	}
	for origin := range pending {
		member, ok := clusterMemberByID(membership, origin)
		if _, silent := clusterMemberSilentSince(s, origin); !ok || member.Status != "ready" || member.Maintenance || silent {
			delete(since, origin)
			continue
		}
		if _, counting := since[origin]; !counting {
			since[origin] = now
		}
		ready[origin] = now.Sub(since[origin])
	}
	return ready
}
