// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The continuity policy engine of the cluster master: which policy covers a VM, the checks that
// trigger it, the actions it takes, the limits that hold actions back, where it places VMs and
// balancing. The master owns every schedule and count; hosts only answer probes.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var clusterHANow = time.Now

const (
	haModeAuto = "auto"
	haModeAsk  = "ask"
)

type clusterHACover struct {
	Policy protocol.HAPolicy
	Source string
}

// effectiveClusterHAPolicy is the VM's policy: assigned directly, else the first policy (in order)
// with one of the VM's tags, else the cluster's default.
func effectiveClusterHAPolicy(ha protocol.ClusterHA, record clusterVMRecord) (clusterHACover, bool) {
	for _, p := range ha.Policies {
		if slices.Contains(p.VMIDs, record.VMID) {
			return clusterHACover{p, protocol.HASourceDirect}, true
		}
	}
	for _, p := range ha.Policies {
		if slices.ContainsFunc(p.Tags, func(tag string) bool { return slices.Contains(record.Spec.Tags, tag) }) {
			return clusterHACover{p, protocol.HASourceTag}, true
		}
	}
	for _, p := range ha.Policies {
		if p.ID == ha.DefaultPolicyID {
			return clusterHACover{p, protocol.HASourceDefault}, true
		}
	}
	return clusterHACover{}, false
}

func (c clusterHACover) trigger(id string) (protocol.HATrigger, bool) {
	i := slices.IndexFunc(c.Policy.Triggers, func(t protocol.HATrigger) bool { return t.ID == id })
	if i < 0 {
		return protocol.HATrigger{}, false
	}
	return c.Policy.Triggers[i], true
}

// clusterHAQuiet says whether now is inside the quiet hours. A zone that does not load fails closed:
// it is quiet, so actions only notify.
func clusterHAQuiet(q *protocol.HAQuietHours, now time.Time) (bool, error) {
	if q == nil {
		return false, nil
	}
	loc, err := time.LoadLocation(q.TimeZone)
	if err != nil {
		return true, err
	}
	local := now.In(loc)
	minute, start, end := local.Hour()*60+local.Minute(), clockMinutes(q.Start), clockMinutes(q.End)
	if start < end {
		return minute >= start && minute < end, nil
	}
	return minute >= start || minute < end, nil // spans midnight
}

func clockMinutes(hhmm string) int {
	h, _ := strconv.Atoi(hhmm[:2])
	m, _ := strconv.Atoi(hhmm[3:])
	return h*60 + m
}

// clusterHAPass is one look of the master at its cluster: the VM records and the policy of each VM.
type clusterHAPass struct {
	ctx        context.Context
	s          *Store
	membership protocol.ClusterMembership
	ha         protocol.ClusterHA
	vms        map[string]clusterVMRecord
	covers     map[string]clusterHACover // by VM ID, only the VMs a policy covers
	now        time.Time
}

func newClusterHAPass(ctx context.Context, s *Store, membership protocol.ClusterMembership, vms map[string]clusterVMRecord) *clusterHAPass {
	p := &clusterHAPass{ctx: ctx, s: s, membership: membership, vms: vms, covers: map[string]clusterHACover{}, now: clusterHANow()}
	if membership.HA != nil {
		p.ha = *membership.HA
	}
	for id, record := range vms {
		if cover, ok := effectiveClusterHAPolicy(p.ha, record); ok && record.ClusterID == membership.ClusterID {
			p.covers[id] = cover
		}
	}
	return p
}

// byPriority lists the covered VMs, highest priority first.
func (p *clusterHAPass) byPriority() []string {
	return slices.SortedFunc(maps.Keys(p.covers), func(a, b string) int {
		return cmp.Or(cmp.Compare(p.covers[b].Policy.Limits.Priority, p.covers[a].Policy.Limits.Priority), cmp.Compare(a, b))
	})
}

// withCheck runs f on the VM's check for a trigger under the memory lock.
func (p *clusterHAPass) withCheck(vmID, triggerID string, f func(*clusterHACheck) bool) bool {
	clusterHAMemoryMu.Lock()
	defer clusterHAMemoryMu.Unlock()
	return f(clusterHAMemoryOf(p.s).check(vmID, triggerID))
}

// forgetChecks drops the checks of VMs and triggers that no policy has any more, all of them while HA is off.
func (p *clusterHAPass) forgetChecks() {
	clusterHAMemoryMu.Lock()
	defer clusterHAMemoryMu.Unlock()
	mem := clusterHAMemoryOf(p.s)
	for key := range mem.checks {
		vmID, triggerID, _ := strings.Cut(key, "/")
		if cover, ok := p.covers[vmID]; !p.ha.Enabled || !ok || !slices.ContainsFunc(cover.Policy.Triggers, func(t protocol.HATrigger) bool { return t.ID == triggerID }) {
			delete(mem.checks, key)
		}
	}
	maps.DeleteFunc(mem.leases, func(vmID string, _ clusterHALease) bool {
		_, ok := p.covers[vmID]
		return !p.ha.Enabled || !ok
	})
}

// Limits

// decide is what the trigger's action becomes: notify, ask (hold it for the operator) or auto.
// An automatic action turns into a notification in quiet hours, at the per-hour limit and in the
// cooldown; an action that keeps failing ends up there too, through the per-hour limit.
func (p *clusterHAPass) decide(pol protocol.HAPolicy, trig protocol.HATrigger, vmID string) (mode, why string) {
	switch {
	case trig.Action.Kind == protocol.HAActionNotify:
		return protocol.HAActionNotify, ""
	case trig.Action.Ask:
		return haModeAsk, ""
	}
	if quiet, _ := clusterHAQuiet(pol.Limits.QuietHours, p.now); quiet {
		return protocol.HAActionNotify, "quiet hours"
	}
	times, err := clusterHAActionTimes(p.s, vmID)
	if err != nil {
		return protocol.HAActionNotify, "the record of earlier actions cannot be read"
	}
	lastHour := 0
	for _, t := range times {
		if p.now.Sub(t) < time.Hour {
			lastHour++
		}
	}
	if lastHour >= pol.Limits.MaxActionsPerHour {
		return protocol.HAActionNotify, fmt.Sprintf("%d actions in the last hour", lastHour)
	}
	if cooldown := time.Duration(pol.Limits.CooldownMinutes) * time.Minute; len(times) > 0 && p.now.Sub(times[0]) < cooldown {
		return protocol.HAActionNotify, "cooling down"
	}
	return haModeAuto, ""
}

// Placement

// answers is whether the master can ask the host: it is the master, or a ready member whose pushes
// still get through.
func (p *clusterHAPass) answers(host string) bool {
	if host == "" || host == p.s.State.HostID {
		return true
	}
	m, ok := clusterMemberByID(p.membership, host)
	_, silent := clusterMemberSilentSince(p.s, host)
	return ok && m.Status == "ready" && !silent
}

// order puts the hosts that may take the VM in the order to try them: answering and ready, not in
// maintenance, not avoided; preferred first; with Spread, hosts that hold none of the policy's VMs first; then
// the fewest VMs.
func (p *clusterHAPass) order(hosts []string, vmID string, pol protocol.HAPolicy) []string {
	count, peers := map[string]int{}, map[string]bool{}
	for id, record := range p.vms {
		count[record.HostID]++
		if cover, ok := p.covers[id]; ok && id != vmID && cover.Policy.ID == pol.ID {
			peers[record.HostID] = true
		}
	}
	hosts = slices.DeleteFunc(slices.Clone(hosts), func(h string) bool {
		m, ok := clusterMemberByID(p.membership, h)
		return !ok || m.Status != "ready" || m.Maintenance || !p.answers(h) || slices.Contains(pol.Placement.AvoidHostIDs, h)
	})
	rank := func(h string) [3]int {
		return [3]int{boolRank(!slices.Contains(pol.Placement.PreferredHostIDs, h)), boolRank(pol.Placement.Spread && peers[h]), count[h]}
	}
	slices.SortFunc(hosts, func(a, b string) int {
		ra, rb := rank(a), rank(b)
		return cmp.Or(slices.Compare(ra[:], rb[:]), cmp.Compare(a, b))
	})
	return hosts
}

// restartHosts are the hosts a policy with placement wishes wants the VM restarted on, in the order
// to try them; none leaves the choice to the recovery.
func (p *clusterHAPass) restartHosts(record clusterVMRecord, pol protocol.HAPolicy) []string {
	if pl := pol.Placement; len(pl.PreferredHostIDs) == 0 && len(pl.AvoidHostIDs) == 0 && !pl.Spread {
		return nil
	}
	var hosts []string
	for _, m := range p.membership.Members {
		if m.HostID != record.HostID {
			hosts = append(hosts, m.HostID)
		}
	}
	return p.order(hosts, record.VMID, pol)
}

// Triggers

// clusterHAPassBudget is how long a pass keeps starting checks: a slow check delays the rest of
// the pass, and the host-down restarts come first in the next one.
var clusterHAPassBudget = 30 * time.Second

// checkHost is the host that runs the trigger's check: the VM's own for VM checks, else the chosen
// host, else the master.
func checkHost(record clusterVMRecord, trig protocol.HATrigger) string {
	if trig.Kind == protocol.HATriggerVMStopped || trig.Kind == protocol.HATriggerGuestAgent {
		return record.HostID
	}
	return trig.FromHostID
}

// runChecks asks for every due check of the running covered VMs, in priority order, and acts on
// the ones that fire. A stopped VM is looked at only for a vm-stopped trigger, because the master's
// record turns to stopped within seconds of a crash. Probes run one after the other; a check whose
// host is not answering reads unknown without asking.
func (p *clusterHAPass) runChecks() {
	start := time.Now()
	for _, id := range p.byPriority() {
		record, cover := p.vms[id], p.covers[id]
		if time.Since(start) > clusterHAPassBudget {
			return
		}
		if record.PendingMigration != nil || record.PendingUpdate != nil || record.PendingRecovery != nil || record.PendingStartOperationID != "" {
			continue
		}
		for _, trig := range cover.Policy.Triggers {
			if trig.Kind == protocol.HATriggerHostDown || record.State != "running" && !(trig.Kind == protocol.HATriggerVMStopped && record.State == "stopped") {
				continue
			}
			host := checkHost(record, trig)
			answering := p.answers(host)
			due := p.withCheck(id, trig.ID, func(c *clusterHACheck) bool {
				if !answering {
					c.unknown(p.now, "host "+host+" is not answering")
					return false
				}
				if p.now.Before(c.next) {
					return false
				}
				c.next = p.now.Add(time.Duration(trig.IntervalSeconds) * time.Second)
				return true
			})
			if due && p.ctx.Err() == nil {
				p.runCheck(record, cover.Policy, trig)
			}
		}
	}
}

func (p *clusterHAPass) runCheck(record clusterVMRecord, pol protocol.HAPolicy, trig protocol.HATrigger) {
	host := checkHost(record, trig)
	req := protocol.HAProbeRequest{Kind: trig.Kind, Target: trig.Target, ExpectStatus: trig.ExpectStatus, ExpectText: trig.ExpectText,
		MaxResponseMS: trig.MaxResponseMS, SkipTLSVerify: trig.SkipTLSVerify, TimeoutSeconds: trig.TimeoutSeconds}
	if trig.Kind == protocol.HATriggerVMStopped || trig.Kind == protocol.HATriggerGuestAgent {
		req = protocol.HAProbeRequest{Kind: protocol.HAProbeVM, VMID: record.VMID, TimeoutSeconds: trig.TimeoutSeconds}
	}
	res, err := clusterHAProbe(p.ctx, p.s, host, req)
	failed, detail := !res.OK, res.Detail
	switch {
	case err == nil && trig.Kind == protocol.HATriggerVMStopped:
		// Only a crash counts: libvirt cannot tell an operator's shutdown from a guest's own, so
		// every other stop, and a pause, is not a failure.
		failed = res.VMState == "crashed" || res.VMState == "shut off" && (res.VMReason == "crashed" || res.VMReason == "failed")
		detail = "the VM is " + res.VMState
		if res.VMReason != "" {
			detail += " (" + res.VMReason + ")"
		}
	case err == nil && trig.Kind == protocol.HATriggerGuestAgent && res.VMState != "running":
		err = errors.New("the VM is " + res.VMState)
	case err == nil && trig.Kind == protocol.HATriggerGuestAgent:
		failed, detail = !res.AgentOK, "the guest agent does not answer"
	}
	fire := p.withCheck(record.VMID, trig.ID, func(c *clusterHACheck) bool {
		if err != nil {
			c.unknown(p.now, err.Error())
			return false
		}
		return c.observe(p.now, failed, detail, trig.Failures, time.Duration(pol.Limits.CooldownMinutes)*time.Minute)
	})
	if fire {
		p.act(record, pol, trig, detail)
	}
}

// act takes a fired trigger's action: notify, hold it for the operator, or do it.
func (p *clusterHAPass) act(record clusterVMRecord, pol protocol.HAPolicy, trig protocol.HATrigger, detail string) {
	mode, why := p.decide(pol, trig, record.VMID)
	e := protocol.HAEvent{VMID: record.VMID, PolicyID: pol.ID, TriggerID: trig.ID, Action: trig.Action.Kind, Detail: detail}
	switch mode {
	case haModeAsk:
		holdClusterHAAction(p.s, protocol.HAApproval{PolicyID: pol.ID, TriggerID: trig.ID, VMID: record.VMID, Action: trig.Action.Kind, Reason: detail})
	case haModeAuto:
		p.perform(e, record, trig.Kind, "", true)
	default:
		e.Action, e.Result = protocol.HAActionNotify, "notified"
		if why != "" {
			e.Detail += "; held back (" + why + ")"
		}
		recordClusterHAEvent(p.s, e)
	}
}

// haRun is how an action went: the host the VM is on and, when it was not simply done, the
// result and what to add to the event's detail.
type haRun struct{ Host, Result, Detail string }

// perform does the event's action now and records how it went.
func (p *clusterHAPass) perform(e protocol.HAEvent, record clusterVMRecord, triggerKind, target string, track bool) {
	r, err := p.run(record, triggerKind, e.Action, target, track)
	e.HostID, e.Result = r.Host, cmp.Or(r.Result, "done")
	if r.Detail != "" {
		e.Detail = strings.TrimPrefix(e.Detail+"; "+r.Detail, "; ")
	}
	if err != nil {
		e.Result, e.Detail = "failed", err.Error()
	}
	recordClusterHAEvent(p.s, e)
}

// run restarts or moves the VM and says how it went. Restarting a stopped VM starts it;
// restarting a running one resets it.
func (p *clusterHAPass) run(record clusterVMRecord, triggerKind, action, target string, track bool) (haRun, error) {
	switch action {
	case protocol.HAActionRestart:
		vmAction := protocol.HAVMReset
		if triggerKind == protocol.HATriggerVMStopped {
			vmAction = protocol.HAVMStart
		}
		return haRun{Host: record.HostID}, clusterHAVMAction(p.ctx, p.s, record.HostID, protocol.HAVMActionRequest{VMID: record.VMID, Action: vmAction})
	case protocol.HAActionMove:
		return p.move(record, target, track)
	}
	return haRun{}, errors.New("this action cannot be done now")
}

// move live-moves the VM to the first host that accepts it, in placement order, or only to target
// when one is named. track makes the move owe a return once it has succeeded. A live transfer
// goes on in Core after this returns: that move is "started", and its outcome is the VM's last move.
func (p *clusterHAPass) move(record clusterVMRecord, target string, track bool) (haRun, error) {
	planner, err := newEvacuationPlanner(p.s, p.membership, p.vms)
	if err != nil {
		return haRun{}, err
	}
	candidates, why, _ := planner.candidates(record, nil)
	hosts := p.order(candidates, record.VMID, p.covers[record.VMID].Policy)
	if target != "" {
		hosts = slices.DeleteFunc(hosts, func(h string) bool { return h != target })
	}
	for _, host := range hosts {
		sum := sha256.Sum256([]byte(record.VMID + "\x00" + host + "\x00" + p.now.String()))
		op := clusterHAPrefix + "move-" + hex.EncodeToString(sum[:12])
		outcome, err := beginClusterVMMigration(p.ctx, p.s, op, protocol.ClusterVMMigrateRequest{VMID: record.VMID, TargetHostID: host})
		if errors.Is(err, errClusterVMMigrationTargetRefused) {
			why = err.Error()
			continue
		} else if err != nil {
			return haRun{}, err
		}
		if track {
			move := clusterHAMove{VMID: record.VMID, OperationID: op, OriginHostID: record.HostID}
			_ = changeClusterHAState(p.s, func(state *clusterHAState) { state.Moves = append(state.Moves, move) })
		}
		if outcome == nil {
			outcome = driveClusterVMMigration(p.ctx, p.s, record.VMID, op, nil)
		}
		switch outcome.Status {
		case "succeeded":
			return haRun{Host: host}, nil
		case "failed":
			return haRun{}, errors.New(outcome.Error)
		case "needs_attention":
			return haRun{Host: host, Result: "needs_attention", Detail: outcome.Error}, nil
		}
		return haRun{Host: host, Result: "started", Detail: "moving to host " + host}, nil
	}
	if why == "" {
		why = "no other host is ready"
	}
	return haRun{}, errors.New("no host can take the VM: " + why)
}

// Balancing

// clusterHAUsageEvery is how often a host is sampled for balancing: a sample takes the host a second.
const clusterHAUsageEvery = time.Minute

// hostUsage is the host's usage as sampled at most once a minute.
func (p *clusterHAPass) hostUsage(host string) (protocol.HAProbeResult, error) {
	clusterHAMemoryMu.Lock()
	u, sampled := clusterHAMemoryOf(p.s).usage[host]
	clusterHAMemoryMu.Unlock()
	if sampled && p.now.Sub(u.at) < clusterHAUsageEvery {
		return u.res, u.err
	}
	res, err := clusterHAProbe(p.ctx, p.s, host, protocol.HAProbeRequest{Kind: protocol.HAProbeHostUsage, TimeoutSeconds: 5})
	clusterHAMemoryMu.Lock()
	clusterHAMemoryOf(p.s).usage[host] = clusterHAUsage{p.now, res, err}
	clusterHAMemoryMu.Unlock()
	return res, err
}

// forgetBalance drops what balancing remembers of hosts that left the cluster, all of it while
// balancing or HA is off.
func (p *clusterHAPass) forgetBalance() {
	watching := p.ha.Enabled && p.ha.Balancing != nil && p.ha.Balancing.Mode != protocol.HABalanceOff
	gone := func(host string) bool {
		_, member := clusterMemberByID(p.membership, host)
		return !watching || !member
	}
	clusterHAMemoryMu.Lock()
	defer clusterHAMemoryMu.Unlock()
	mem := clusterHAMemoryOf(p.s)
	maps.DeleteFunc(mem.hotSince, func(h string, _ time.Time) bool { return gone(h) })
	maps.DeleteFunc(mem.balanced, func(h string, _ time.Time) bool { return gone(h) })
	maps.DeleteFunc(mem.usage, func(h string, _ clusterHAUsage) bool { return gone(h) })
}

// balance moves one VM off a host that stayed over the threshold, or suggests the move.
func (p *clusterHAPass) balance() {
	b := p.ha.Balancing
	if b == nil || b.Mode == protocol.HABalanceOff {
		return
	}
	sustain := time.Duration(b.SustainMinutes) * time.Minute
	var hosts []clusterBalanceHost
	var hot []string
	for _, m := range p.membership.Members {
		var res protocol.HAProbeResult
		err := errors.New("the host is not answering")
		if m.Status == "ready" && p.answers(m.HostID) {
			res, err = p.hostUsage(m.HostID)
		}
		percent := map[string]float64{protocol.HAMetricCPU: res.CPUPercent, protocol.HAMetricMemory: res.MemoryPercent, protocol.HAMetricNetwork: res.NetworkPercent}[b.Metric]
		clusterHAMemoryMu.Lock()
		mem := clusterHAMemoryOf(p.s)
		if err != nil || percent <= float64(b.ThresholdPercent) {
			delete(mem.hotSince, m.HostID)
		} else if mem.hotSince[m.HostID].IsZero() {
			mem.hotSince[m.HostID] = p.now
		}
		if err == nil {
			hosts = append(hosts, clusterBalanceHost{ID: m.HostID, Percent: percent})
			if since := mem.hotSince[m.HostID]; !since.IsZero() && p.now.Sub(since) >= sustain && p.now.Sub(mem.balanced[m.HostID]) >= sustain {
				hot = append(hot, m.HostID)
			}
		}
		clusterHAMemoryMu.Unlock()
	}
	if len(hot) == 0 {
		return
	}
	move, ok := planClusterBalance(hosts, p.balanceVMs(hosts, hot, b.Metric), hot, float64(b.ThresholdPercent))
	if !ok {
		return
	}
	clusterHAMemoryMu.Lock()
	clusterHAMemoryOf(p.s).balanced[move.FromHostID] = p.now
	clusterHAMemoryMu.Unlock()
	e := protocol.HAEvent{VMID: move.VMID, Action: protocol.HAActionMove, Detail: fmt.Sprintf("host %s is over %d%% %s", move.FromHostID, b.ThresholdPercent, b.Metric)}
	// The limits of a covered VM's policy hold an automatic move back as a suggestion.
	auto := b.Mode == protocol.HABalanceAuto
	if cover, covered := p.covers[move.VMID]; auto && covered {
		mode, _ := p.decide(cover.Policy, protocol.HATrigger{Action: protocol.HAAction{Kind: protocol.HAActionMove}}, move.VMID)
		auto = mode == haModeAuto
	}
	if auto {
		p.perform(e, p.vms[move.VMID], "", move.ToHostID, false)
		return
	}
	holdClusterHAAction(p.s, protocol.HAApproval{VMID: move.VMID, Action: protocol.HAActionMove, TargetHostID: move.ToHostID, Reason: e.Detail})
}

// balanceVMs are the running VMs on hot hosts that balancing may move, each with its share of its
// host's use of the metric: the host's percent split by VM size (vCPUs, memory, or equally for network).
func (p *clusterHAPass) balanceVMs(hosts []clusterBalanceHost, hot []string, metric string) []clusterBalanceVM {
	size := func(r clusterVMRecord) float64 {
		switch metric {
		case protocol.HAMetricCPU:
			return float64(r.Spec.CPU.Count)
		case protocol.HAMetricMemory:
			return float64(r.Spec.Memory.SizeMiB)
		}
		return 1
	}
	total := map[string]float64{}
	for _, r := range p.vms {
		if r.ClusterID == p.membership.ClusterID && r.State == "running" {
			total[r.HostID] += size(r)
		}
	}
	percent := map[string]float64{}
	for _, h := range hosts {
		percent[h.ID] = h.Percent
	}
	planner, err := newEvacuationPlanner(p.s, p.membership, p.vms)
	if err != nil {
		return nil
	}
	var out []clusterBalanceVM
	for _, id := range slices.Sorted(maps.Keys(p.vms)) {
		r, cover := p.vms[id], p.covers[id]
		if r.ClusterID != p.membership.ClusterID || r.State != "running" || r.PendingMigration != nil || !slices.Contains(hot, r.HostID) || cover.Policy.ExcludeFromBalancing || total[r.HostID] == 0 {
			continue
		}
		candidates, _, _ := planner.candidates(r, nil)
		out = append(out, clusterBalanceVM{ID: id, HostID: r.HostID, Weight: percent[r.HostID] * size(r) / total[r.HostID], Allowed: p.order(candidates, id, cover.Policy)})
	}
	return out
}
