// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func haTags(tags ...string) func(*protocol.HAPolicy) {
	return func(p *protocol.HAPolicy) { p.Tags = tags }
}

func haLimits(max, cooldown int, quiet *protocol.HAQuietHours) func(*protocol.HAPolicy) {
	return func(p *protocol.HAPolicy) {
		p.Limits.MaxActionsPerHour, p.Limits.CooldownMinutes, p.Limits.QuietHours = max, cooldown, quiet
	}
}

func haPlacement(placement protocol.HAPlacement) func(*protocol.HAPolicy) {
	return func(p *protocol.HAPolicy) { p.Placement = placement }
}

// A VM takes its policy by direct assignment, else the first policy with one of its tags, else the default.
func TestClusterHAEffectivePolicy(t *testing.T) {
	ha := protocol.ClusterHA{Policies: []protocol.HAPolicy{
		haPolicy("web", haTags("web")), haPolicy("db", haTags("db", "web")),
		haPolicy("direct", haDirect(labVMA)), haPolicy("fallback"),
	}, DefaultPolicyID: "fallback"}
	vm := func(id string, tags ...string) clusterVMRecord {
		r := clusterVMRecord{VMID: id}
		r.Spec.Tags = tags
		return r
	}
	for name, tc := range map[string]struct {
		record     clusterVMRecord
		ha         protocol.ClusterHA
		policy, by string
	}{
		"direct beats tags":      {vm(labVMA, "web"), ha, "direct", protocol.HASourceDirect},
		"first tagged policy":    {vm(labVMB, "db", "web"), ha, "web", protocol.HASourceTag},
		"a later policy's tag":   {vm(labVMB, "db"), ha, "db", protocol.HASourceTag},
		"default":                {vm(labVMB, "other"), ha, "fallback", protocol.HASourceDefault},
		"no default, no policy":  {vm(labVMB), protocol.ClusterHA{Policies: ha.Policies}, "", ""},
		"tag beats the default":  {vm(labVMB, "web"), ha, "web", protocol.HASourceTag},
		"unknown tag, no policy": {vm(labVMB, "nope"), protocol.ClusterHA{Policies: ha.Policies[:2]}, "", ""},
	} {
		cover, ok := effectiveClusterHAPolicy(tc.ha, tc.record)
		if ok != (tc.policy != "") || cover.Policy.ID != tc.policy || cover.Source != tc.by {
			t.Errorf("%s: %q %q %v", name, cover.Policy.ID, cover.Source, ok)
		}
	}
}

// A higher priority restarts first.
func TestClusterHAOrdersByPriority(t *testing.T) {
	high, low := haPolicy("high", haDirect(labVMB)), haPolicy("low", haDirect(labVMA))
	high.Limits.Priority = 80
	p := newClusterHAPass(context.Background(), &Store{}, protocol.ClusterMembership{ClusterID: "cluster-1", HA: &protocol.ClusterHA{Policies: []protocol.HAPolicy{low, high}}},
		map[string]clusterVMRecord{labVMA: {ClusterID: "cluster-1", VMID: labVMA}, labVMB: {ClusterID: "cluster-1", VMID: labVMB}})
	if got := p.byPriority(); !slices.Equal(got, []string{labVMB, labVMA}) {
		t.Fatalf("order = %v", got)
	}
}

// answerChecks serves the probes of a check kind from the two results the test flips between.
type haAnswer struct{ fail, ok protocol.HAProbeResult }

var haAnswers = map[string]haAnswer{
	protocol.HATriggerPing:       {protocol.HAProbeResult{Detail: "no answer"}, protocol.HAProbeResult{OK: true}},
	protocol.HATriggerTCP:        {protocol.HAProbeResult{Detail: "refused"}, protocol.HAProbeResult{OK: true}},
	protocol.HATriggerHTTP:       {protocol.HAProbeResult{Detail: "status 500"}, protocol.HAProbeResult{OK: true}},
	protocol.HATriggerDNS:        {protocol.HAProbeResult{Detail: "no such name"}, protocol.HAProbeResult{OK: true}},
	protocol.HATriggerVMStopped:  {protocol.HAProbeResult{VMState: "shut off", VMReason: "crashed"}, protocol.HAProbeResult{VMState: "running", OK: true}},
	protocol.HATriggerGuestAgent: {protocol.HAProbeResult{VMState: "running"}, protocol.HAProbeResult{VMState: "running", AgentOK: true, OK: true}},
}

// answerWith answers every probe of the trigger kind with the failing or the passing result.
func (l *haLab) answerWith(kind string, passing bool) {
	a := haAnswers[kind]
	result := a.fail
	if passing {
		result = a.ok
	}
	l.answers(func(host string, req protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
		vmKind := kind == protocol.HATriggerVMStopped || kind == protocol.HATriggerGuestAgent
		if vmKind && (req.Kind != protocol.HAProbeVM || req.VMID != labVMA || host != "member-1") || !vmKind && (req.Kind != kind || req.Target == "" || host != "") {
			l.t.Errorf("unexpected probe %+v on %q", req, host)
		}
		return result, nil
	})
}

// Every check kind fires after its failures in a row, once, and again only after it has passed.
func TestClusterHATriggersFireAfterTheirFailures(t *testing.T) {
	for kind := range haAnswers {
		t.Run(kind, func(t *testing.T) {
			l := newHALab(t, haDefault(haCheck("t", kind, protocol.HAActionNotify, 3, false)))
			l.answerWith(kind, false)
			l.ticks(2)
			if state := l.checkState("t"); state != protocol.HACheckFailing || len(l.state().Events) != 0 {
				t.Fatalf("after two failures: %q %v", state, l.results())
			}
			l.ticks(1)
			if state := l.checkState("t"); state != protocol.HACheckFired || !slices.Equal(l.results(), []string{"notify notified"}) {
				t.Fatalf("after three failures: %q %v", state, l.results())
			}
			l.ticks(3)
			if len(l.state().Events) != 1 {
				t.Fatalf("a failing check fired again: %v", l.results())
			}
			l.answerWith(kind, true)
			l.ticks(1)
			if l.checkState("t") != protocol.HACheckOK {
				t.Fatalf("state after a pass = %q", l.checkState("t"))
			}
			l.answerWith(kind, false)
			l.ticks(3)
			if len(l.state().Events) != 2 || l.state().Events[0].VMID != labVMA || l.state().Events[0].TriggerID != "t" {
				t.Fatalf("a check that passed did not fire again: %v", l.results())
			}
		})
	}
}

// A host that does not answer the probe makes the check unknown: it neither fires nor forgets its count.
func TestClusterHAUnansweredCheckIsUnknown(t *testing.T) {
	l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerPing, protocol.HAActionNotify, 2, false)))
	l.answerWith(protocol.HATriggerPing, false)
	l.ticks(1)
	l.answers(func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
		return protocol.HAProbeResult{}, errors.New("host not answering")
	})
	l.ticks(3)
	if l.checkState("t") != protocol.HACheckUnknown || len(l.state().Events) != 0 {
		t.Fatalf("unanswered: %q %v", l.checkState("t"), l.results())
	}
	l.answerWith(protocol.HATriggerPing, false)
	l.ticks(1)
	if l.checkState("t") != protocol.HACheckFired || len(l.state().Events) != 1 {
		t.Fatalf("the count was not held: %q %v", l.checkState("t"), l.results())
	}
}

// With HA off nothing is probed or done, whatever the policies say.
func TestClusterHAOffChecksNothing(t *testing.T) {
	ha := haDefault(haCheck("t", protocol.HATriggerPing, protocol.HAActionRestart, 1, false))
	ha.Enabled = false
	l := newHALab(t, ha)
	probes := 0
	l.answers(func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
		probes++
		return protocol.HAProbeResult{}, nil
	})
	l.ticks(3)
	if probes != 0 || len(l.state().Events) != 0 || len(l.acts()) != 0 {
		t.Fatalf("HA off probed %d times: %v %v", probes, l.results(), l.acts())
	}
}

// A restart resets a running VM and starts a stopped one, on the VM's own host.
func TestClusterHARestartActions(t *testing.T) {
	for kind, want := range map[string]string{
		protocol.HATriggerGuestAgent: "member-1 " + labVMA + " reset",
		protocol.HATriggerVMStopped:  "member-1 " + labVMA + " start",
	} {
		l := newHALab(t, haDefault(haCheck("t", kind, protocol.HAActionRestart, 1, false)))
		l.answerWith(kind, false)
		l.ticks(2)
		if got := l.acts(); !slices.Equal(got, []string{want}) || !slices.Equal(l.results(), []string{"restart done"}) {
			t.Fatalf("%s: %v %v", kind, got, l.results())
		}
	}
}

// A move live-moves the VM to a host Core chooses, and with move-back the VM then owes its return.
func TestClusterHAMoveActionAndItsReturn(t *testing.T) {
	l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerPing, protocol.HAActionMove, 1, false), haReturn(protocol.HAReturnMoveBack, 10)))
	l.answerWith(protocol.HATriggerPing, false)
	l.ticks(1)
	l.awaitTransfer()
	l.reconcile()
	moved := l.record()
	if moved.HostID == "member-1" || moved.State != "running" || !slices.Equal(l.results(), []string{"move started"}) || l.state().Events[0].HostID != moved.HostID {
		t.Fatalf("after the move: %+v %v", moved, l.results())
	}
	l.ticks(1)
	ob := l.record().Evacuation
	if ob == nil || ob.OriginHostID != "member-1" || ob.Returning || !strings.HasPrefix(ob.ID, clusterHAPrefix+"move-") || ob.ToHostID != moved.HostID || len(l.state().Moves) != 0 {
		t.Fatalf("obligation = %+v moves %v", ob, l.state().Moves)
	}
	l.ticks(1)
	clusterHAReadyMu.Lock()
	clusterHAReadySince[l.master.dir]["member-1"] = l.now.Add(-11 * time.Minute)
	clusterHAReadyMu.Unlock()
	l.ticks(1)
	if ob = l.record().Evacuation; ob == nil || !ob.Returning {
		t.Fatalf("the return did not arm: %+v", ob)
	}
}

// Ask first holds the action as one approval, however long the check keeps failing; approving does
// it once, dismissing records the decision and does not ask again until the check has passed.
func TestClusterHAAskApprovalFlow(t *testing.T) {
	ask := func() *haLab {
		l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerPing, protocol.HAActionRestart, 1, true)))
		l.answerWith(protocol.HATriggerPing, false)
		l.ticks(3)
		if a := l.state().Approvals; len(a) != 1 || a[0].VMID != labVMA || a[0].Action != protocol.HAActionRestart || a[0].TriggerID != "t" || len(l.acts()) != 0 || !slices.Equal(l.results(), []string{"restart held"}) {
			t.Fatalf("held: %+v %v %v", a, l.acts(), l.results())
		}
		return l
	}
	t.Run("approve", func(t *testing.T) {
		l := ask()
		id := l.state().Approvals[0].ID
		if result := ExecuteClusterHAApproval(context.Background(), l.member, protocol.Command{OperationID: "member-decides", Kind: "cluster-ha-approval", ClusterHAApproval: &protocol.ClusterHAApprovalRequest{ClusterID: "cluster-1", ApprovalID: id, Approve: true}}); result.Status != "failed" {
			t.Fatalf("a member decided: %+v", result)
		}
		if result := l.decide(id, true); result.Status != "succeeded" {
			t.Fatal(result)
		}
		if len(l.acts()) != 1 || len(l.state().Approvals) != 0 || !slices.Equal(l.results(), []string{"restart held", "restart done"}) {
			t.Fatalf("approved: %v %v %v", l.acts(), l.state().Approvals, l.results())
		}
		if result := l.decide(id, true); result.Status != "failed" || !strings.Contains(result.Error, "no longer exists") {
			t.Fatalf("an approval decided twice: %+v", result)
		}
	})
	t.Run("dismiss", func(t *testing.T) {
		l := ask()
		if result := l.decide(l.state().Approvals[0].ID, false); result.Status != "succeeded" {
			t.Fatal(result)
		}
		l.ticks(3)
		if len(l.acts()) != 0 || len(l.state().Approvals) != 0 || !slices.Equal(l.results(), []string{"restart held", "restart dismissed"}) {
			t.Fatalf("dismissed: %v %v %v", l.acts(), l.state().Approvals, l.results())
		}
		l.answerWith(protocol.HATriggerPing, true)
		l.ticks(1)
		l.answerWith(protocol.HATriggerPing, false)
		l.ticks(1)
		if len(l.state().Approvals) != 1 {
			t.Fatal("a check that passed and failed again was not asked about")
		}
	})
	t.Run("the check passes again", func(t *testing.T) {
		l := ask()
		id := l.state().Approvals[0].ID
		l.answerWith(protocol.HATriggerPing, true)
		l.ticks(1)
		if len(l.state().Approvals) != 0 || len(l.acts()) != 0 || l.decide(id, true).Status != "failed" {
			t.Fatalf("a stale approval stayed: %v", l.state().Approvals)
		}
	})
	t.Run("the policy changed", func(t *testing.T) {
		l := ask()
		id := l.state().Approvals[0].ID
		l.setHA(haDefault(haCheck("t", protocol.HATriggerPing, protocol.HAActionNotify, 1, false)))
		if result := l.decide(id, true); result.Status != "failed" || len(l.acts()) != 0 || !strings.Contains(result.Error, "no longer asks") {
			t.Fatalf("approved a changed policy: %+v", result)
		}
	})
}

// A host-down trigger that only notifies raises one event, and one that asks holds the restart
// until an operator approves it; the recovery then runs with all its own proofs.
func TestClusterHAHostDownNotifyAndAsk(t *testing.T) {
	t.Run("notify", func(t *testing.T) {
		l := newHALab(t, haDefault(haCheck("down", protocol.HATriggerHostDown, protocol.HAActionNotify, 0, false)))
		l.fail("member-1", time.Hour)
		l.ticks(3)
		if !slices.Equal(l.results(), []string{"notify notified"}) || l.job() != nil || len(l.started()) != 0 {
			t.Fatalf("notify: %v %+v", l.results(), l.job())
		}
	})
	t.Run("ask", func(t *testing.T) {
		l := newHALab(t, haDefault(haCheck("down", protocol.HATriggerHostDown, protocol.HAActionRestartElsewhere, 0, true)))
		l.fail("member-1", time.Hour)
		l.ticks(3)
		approvals := l.state().Approvals
		if len(approvals) != 1 || approvals[0].Action != protocol.HAActionRestartElsewhere || l.job() != nil {
			t.Fatalf("held: %+v %+v", approvals, l.job())
		}
		if result := l.decide(approvals[0].ID, true); result.Status != "succeeded" {
			t.Fatal(result)
		}
		if job := l.job(); job == nil || job.State != protocol.RecoveryJobRunning || len(job.VMs) != 1 {
			t.Fatalf("job = %+v", job)
		}
		if l.finish(); l.record().HostID == "member-1" || len(l.started()) != 1 {
			t.Fatalf("VM on %s", l.record().HostID)
		}
	})
	t.Run("ask while the host answers again", func(t *testing.T) {
		l := newHALab(t, haDefault(haCheck("down", protocol.HATriggerHostDown, protocol.HAActionRestartElsewhere, 0, true)))
		l.fail("member-1", time.Hour)
		l.ticks(1)
		id := l.state().Approvals[0].ID
		l.answer("member-1")
		if result := l.decide(id, true); result.Status != "failed" || l.job() != nil {
			t.Fatalf("restarted an answering host's VM: %+v", result)
		}
	})
}

// The wishes of the policy choose the host that restarts the VM, and the recovery still proves it.
func TestClusterHARestartsOnTheHostThePolicyChooses(t *testing.T) {
	for name, tc := range map[string]struct {
		placement protocol.HAPlacement
		want      string
	}{
		"preferred": {protocol.HAPlacement{PreferredHostIDs: []string{"master-1"}}, "master-1"},
		"avoided":   {protocol.HAPlacement{AvoidHostIDs: []string{"master-1"}}, "member-2"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newHALab(t, haDefault(haDown, haPlacement(tc.placement)))
			l.fail("member-1", time.Hour)
			l.tick()
			l.finish()
			if got := l.record().HostID; got != tc.want {
				t.Fatalf("restarted on %s, want %s", got, tc.want)
			}
		})
	}
}

func TestClusterHAPlacementOrder(t *testing.T) {
	l := newHALab(t, haDefault())
	// VM A is on member-1; VM B, of the same policy, on master-1.
	other := labOwnedVM(labVMB, "master-1")
	writeClusterVMRecord(t, l.master, other)
	membership, _ := Membership(l.master)
	hosts := []string{"member-1", "master-1", "member-2"}
	order := func(membership protocol.ClusterMembership, pl protocol.HAPlacement) []string {
		ha := haDefault(haPlacement(pl))
		membership.HA = &ha
		p := newClusterHAPass(context.Background(), l.master, membership, clusterVMRecords(t, l.master))
		return p.order(hosts, labVMA, ha.Policies[0])
	}
	for name, tc := range map[string]struct {
		placement protocol.HAPlacement
		want      []string
	}{
		"fewest VMs":               {protocol.HAPlacement{}, []string{"member-2", "master-1", "member-1"}},
		"preferred first":          {protocol.HAPlacement{PreferredHostIDs: []string{"member-1"}}, []string{"member-1", "member-2", "master-1"}},
		"avoided hosts are absent": {protocol.HAPlacement{AvoidHostIDs: []string{"member-2"}}, []string{"master-1", "member-1"}},
		"spread avoids a host with the policy's other VMs": {protocol.HAPlacement{Spread: true}, []string{"member-2", "member-1", "master-1"}},
	} {
		if got := order(membership, tc.placement); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// Hosts in maintenance mode and hosts that are not ready take nothing.
	for i := range membership.Members {
		switch membership.Members[i].HostID {
		case "member-2":
			membership.Members[i].Maintenance = true
		case "master-1":
			membership.Members[i].Status = "unreachable"
		}
	}
	if got := order(membership, protocol.HAPlacement{}); !slices.Equal(got, []string{"member-1"}) {
		t.Errorf("maintenance and unready: %v", got)
	}
}

// Quiet hours are a clock window in a time zone, which may span midnight; a zone that does not
// load fails closed: it is quiet.
func TestClusterHAQuietHours(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 11, 11, h, m, 0, 0, time.UTC) }
	night := &protocol.HAQuietHours{Start: "22:00", End: "06:00", TimeZone: "UTC"}
	day := &protocol.HAQuietHours{Start: "09:00", End: "17:00", TimeZone: "UTC"}
	for _, tc := range []struct {
		q    *protocol.HAQuietHours
		at   time.Time
		want bool
	}{
		{night, at(22, 0), true}, {night, at(23, 59), true}, {night, at(0, 0), true}, {night, at(5, 59), true},
		{night, at(6, 0), false}, {night, at(12, 0), false}, {night, at(21, 59), false},
		{day, at(8, 59), false}, {day, at(9, 0), true}, {day, at(16, 59), true}, {day, at(17, 0), false},
		{nil, at(12, 0), false},
	} {
		if got, err := clusterHAQuiet(tc.q, tc.at); got != tc.want || err != nil {
			t.Errorf("%+v at %s: %v %v", tc.q, tc.at.Format("15:04"), got, err)
		}
	}
	if quiet, err := clusterHAQuiet(&protocol.HAQuietHours{Start: "09:00", End: "17:00", TimeZone: "Nowhere/Land"}, at(12, 0)); !quiet || err == nil {
		t.Errorf("bad zone: %v %v", quiet, err)
	}
	// The zone moves the window: 12:00 UTC is 21:00 in Tokyo.
	if tokyo, err := clusterHAQuiet(&protocol.HAQuietHours{Start: "20:00", End: "23:00", TimeZone: "Asia/Tokyo"}, at(12, 0)); err == nil && !tokyo {
		t.Error("the time zone was ignored")
	}
}

func flap(l *haLab, kind string) {
	l.answerWith(kind, true)
	l.ticks(1)
	l.answerWith(kind, false)
	l.ticks(1)
}

// An automatic action becomes a notification in quiet hours, at the per-hour limit and in the
// cooldown, and is done again once the limit allows it.
func TestClusterHALimitsHoldAutomaticActionsBack(t *testing.T) {
	const kind = protocol.HATriggerGuestAgent
	restart := haCheck("t", kind, protocol.HAActionRestart, 1, false)
	t.Run("per hour", func(t *testing.T) {
		l := newHALab(t, haDefault(restart, haLimits(1, 0, nil)))
		l.answerWith(kind, false)
		l.ticks(1)
		flap(l, kind)
		if len(l.acts()) != 1 || l.state().Events[0].Result != "notified" || !strings.Contains(l.state().Events[0].Detail, "held back") {
			t.Fatalf("the limit did not hold: %v %v", l.acts(), l.results())
		}
		l.now = l.now.Add(time.Hour)
		flap(l, kind)
		if len(l.acts()) != 2 {
			t.Fatalf("not done again after the hour: %v", l.acts())
		}
	})
	t.Run("cooldown", func(t *testing.T) {
		l := newHALab(t, haDefault(restart, haLimits(6, 30, nil)))
		l.answerWith(kind, false)
		l.ticks(1)
		flap(l, kind)
		if len(l.acts()) != 1 || !strings.Contains(l.state().Events[0].Detail, "cooling down") {
			t.Fatalf("the cooldown did not hold: %v %v", l.acts(), l.results())
		}
		// A check that keeps failing fires again when the cooldown has passed.
		l.now = l.now.Add(31 * time.Minute)
		l.ticks(1)
		if len(l.acts()) != 2 {
			t.Fatalf("not done again after the cooldown: %v", l.acts())
		}
	})
	t.Run("quiet hours", func(t *testing.T) {
		l := newHALab(t, haDefault(restart, haLimits(6, 0, &protocol.HAQuietHours{Start: "11:00", End: "13:00", TimeZone: "UTC"})))
		l.answerWith(kind, false)
		l.ticks(1)
		if len(l.acts()) != 0 || !slices.Equal(l.results(), []string{"notify notified"}) || !strings.Contains(l.state().Events[0].Detail, "quiet hours") {
			t.Fatalf("quiet hours did not hold: %v %v", l.acts(), l.results())
		}
	})
	t.Run("a zone that does not load", func(t *testing.T) {
		l := newHALab(t, haDefault(restart, haLimits(6, 0, &protocol.HAQuietHours{Start: "11:00", End: "13:00", TimeZone: "Nowhere/Land"})))
		l.answerWith(kind, false)
		l.ticks(1)
		membership, _ := Membership(l.master)
		status, _, _ := ClusterHAReport(l.master, membership, haVMs(l.master))
		if len(l.acts()) != 0 || !slices.Equal(l.results(), []string{"notify notified"}) || len(status) != 1 || len(status[0].Checks) != 1 || !strings.Contains(status[0].Checks[0].Detail, "actions only notify") {
			t.Fatalf("bad zone: %v %v %+v", l.acts(), l.results(), status)
		}
	})
}

// An ask-first return holds the move back for an operator once the host has been ready long
// enough; approving arms it, dismissing leaves the VM where it is.
func TestClusterHAReturnAsk(t *testing.T) {
	restarted := func(t *testing.T) *haLab {
		l := newHALab(t, protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{haPolicy("p", haDirect(labVMA), haDown, haReturn(protocol.HAReturnAsk, 10))}})
		l.fail("member-1", time.Hour)
		l.tick()
		l.finish()
		l.tick()
		l.answer("member-1")
		l.reconcile()
		l.tick()
		clusterHAReadyMu.Lock()
		clusterHAReadySince[l.master.dir]["member-1"] = l.now.Add(-11 * time.Minute)
		clusterHAReadyMu.Unlock()
		l.tick()
		approvals := l.state().Approvals
		if ob := l.record().Evacuation; ob == nil || ob.Returning || len(approvals) != 1 || approvals[0].Action != "return" || approvals[0].TargetHostID != "member-1" {
			t.Fatalf("return held: %+v %+v", ob, approvals)
		}
		l.tick()
		if len(l.state().Approvals) != 1 {
			t.Fatal("the return was asked twice")
		}
		return l
	}
	t.Run("approve", func(t *testing.T) {
		l := restarted(t)
		if result := l.decide(l.state().Approvals[0].ID, true); result.Status != "succeeded" {
			t.Fatal(result)
		}
		if ob := l.record().Evacuation; ob == nil || !ob.Returning || len(l.state().Approvals) != 0 {
			t.Fatalf("after approval: %+v", ob)
		}
	})
	t.Run("dismiss", func(t *testing.T) {
		l := restarted(t)
		pushes, previous := 0, pushClusterAuthorityReplicasAfterEvacuation
		pushClusterAuthorityReplicasAfterEvacuation = func(ctx context.Context, s *Store, wait time.Duration) error {
			pushes++
			return previous(ctx, s, wait)
		}
		t.Cleanup(func() { pushClusterAuthorityReplicasAfterEvacuation = previous })
		if result := l.decide(l.state().Approvals[0].ID, false); result.Status != "succeeded" {
			t.Fatal(result)
		}
		if pushes == 0 {
			t.Fatal("the dismissal was not pushed to the members")
		}
		l.ticks(3)
		if ob := l.record().Evacuation; ob == nil || ob.Returning || ob.Stays == "" || len(l.state().Approvals) != 0 {
			t.Fatalf("after dismissal: %+v %v", ob, l.state().Approvals)
		}
	})
	t.Run("dismiss leaves an operator's evacuation alone", func(t *testing.T) {
		l := restarted(t)
		record := l.record()
		record.Evacuation = &clusterVMEvacuation{ID: "operator-request", OriginHostID: "member-1", ToHostID: record.HostID}
		writeClusterVMRecord(t, l.master, record)
		if result := l.decide(l.state().Approvals[0].ID, false); result.Status != "succeeded" {
			t.Fatal(result)
		}
		if ob := l.record().Evacuation; ob == nil || ob.ID != "operator-request" || ob.Stays != "" {
			t.Fatalf("a stale HA approval changed an operator's evacuation: %+v", ob)
		}
	})
}

// A held action is bound to its target: a suggestion for a new target replaces the old one, so
// approving never moves a VM somewhere it was not shown.
func TestClusterHAHeldActionIsBoundToItsTarget(t *testing.T) {
	l := newHALab(t, haOn)
	suggestion := protocol.HAApproval{VMID: labVMA, Action: protocol.HAActionMove, TargetHostID: "master-1", Reason: "busy"}
	holdClusterHAAction(l.master, suggestion)
	holdClusterHAAction(l.master, suggestion)
	first := l.state().Approvals
	if len(first) != 1 {
		t.Fatalf("approvals = %+v", first)
	}
	suggestion.TargetHostID = "member-2"
	holdClusterHAAction(l.master, suggestion)
	if now := l.state().Approvals; len(now) != 1 || now[0].TargetHostID != "member-2" || now[0].ID == first[0].ID {
		t.Fatalf("the new target did not replace the old: %+v", now)
	}
	if result := l.decide(first[0].ID, true); result.Status != "failed" {
		t.Fatalf("the replaced suggestion could still be approved: %+v", result)
	}
}

// The newest 100 events are kept, newest first, and survive a restart.
func TestClusterHAEventsAreBoundedAndDurable(t *testing.T) {
	l := newHALab(t, haOn)
	for i := range 130 {
		recordClusterHAEvent(l.master, protocol.HAEvent{VMID: labVMA, Action: protocol.HAActionNotify, Result: "notified", Detail: strconv.Itoa(i)})
	}
	reopened := &Store{dir: l.master.dir, State: l.master.State}
	membership, _ := Membership(reopened)
	_, _, events := ClusterHAReport(reopened, membership, haVMs(reopened))
	if len(events) != 100 || events[0].Detail != "129" || events[99].Detail != "30" || events[0].At.IsZero() {
		t.Fatalf("events = %d first %q last %q", len(events), events[0].Detail, events[len(events)-1].Detail)
	}
}

// The report names each covered VM's policy and why, and its checks.
func TestClusterHAReportsEffectivePolicyAndChecks(t *testing.T) {
	l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerPing, protocol.HAActionNotify, 2, false)))
	l.answerWith(protocol.HATriggerPing, false)
	l.ticks(1)
	membership, _ := Membership(l.master)
	status, approvals, events := ClusterHAReport(l.master, membership, haVMs(l.master))
	if len(status) != 1 || status[0].VMID != labVMA || status[0].PolicyID != "p" || status[0].Source != protocol.HASourceDefault || len(approvals) != 0 || len(events) != 0 {
		t.Fatalf("status = %+v", status)
	}
	if c := status[0].Checks; len(c) != 1 || c[0].TriggerID != "t" || c[0].State != protocol.HACheckFailing || c[0].Failures != 1 || c[0].Detail != "no answer" || c[0].Since.IsZero() {
		t.Fatalf("checks = %+v", c)
	}
}

// Balancing

func (l *haLab) addRunningVMB() {
	l.t.Helper()
	record := labOwnedVM(labVMB, "member-1")
	record.State = "running"
	writeClusterVMRecord(l.t, l.master, record)
	if err := l.libvirt.lock("member-1", labVMB, "ey"); err != nil {
		l.t.Fatal(err)
	}
	l.libvirt.set("member-1", labVMB, "running")
}

// usage answers host-usage probes: member-1 is at 90 percent, the others at 10.
func (l *haLab) usage(probes *int) {
	l.answers(func(host string, req protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
		if req.Kind != protocol.HAProbeHostUsage {
			return protocol.HAProbeResult{}, errors.New("unexpected probe")
		}
		*probes++
		percent := 10.0
		if host == "member-1" {
			percent = 90
		}
		return protocol.HAProbeResult{OK: true, CPUPercent: percent}, nil
	})
}

func balancing(mode string, with ...any) protocol.ClusterHA {
	ha := protocol.ClusterHA{Enabled: true, Balancing: &protocol.HABalancing{Mode: mode, Metric: protocol.HAMetricCPU, ThresholdPercent: 80, SustainMinutes: 5}}
	if len(with) > 0 {
		ha.Policies, ha.DefaultPolicyID = []protocol.HAPolicy{haPolicy("p", with...)}, "p"
	}
	return ha
}

// A host over the threshold for the sustain time has one VM moved, or suggested to be moved,
// to a less loaded host. Suggestions are asked once.
func TestClusterHABalancing(t *testing.T) {
	sustained := func(l *haLab) {
		l.ticks(1)
		if len(l.state().Approvals) != 0 || len(l.state().Events) != 0 {
			t.Fatal("balanced before the host stayed over the threshold")
		}
		l.now = l.now.Add(5 * time.Minute)
		l.ticks(1)
	}
	t.Run("suggest", func(t *testing.T) {
		l := newHALab(t, balancing(protocol.HABalanceSuggest))
		l.addRunningVMB()
		probes := 0
		l.usage(&probes)
		sustained(l)
		approvals := l.state().Approvals
		if len(approvals) != 1 || approvals[0].VMID != labVMA || approvals[0].Action != protocol.HAActionMove || approvals[0].TargetHostID != "master-1" || approvals[0].PolicyID != "" {
			t.Fatalf("suggestion = %+v", approvals)
		}
		l.now = l.now.Add(5 * time.Minute)
		l.ticks(1)
		if len(l.state().Approvals) != 1 {
			t.Fatal("the suggestion was made twice")
		}
		if result := l.decide(approvals[0].ID, true); result.Status != "succeeded" {
			t.Fatal(result)
		}
		l.awaitTransfer()
		l.reconcile()
		if got := l.record(); got.HostID != "master-1" || got.Evacuation != nil {
			t.Fatalf("after approval: %+v", got)
		}
	})
	t.Run("auto", func(t *testing.T) {
		l := newHALab(t, balancing(protocol.HABalanceAuto))
		l.addRunningVMB()
		probes := 0
		l.usage(&probes)
		sustained(l)
		l.awaitTransfer()
		l.reconcile()
		if got := l.record(); got.HostID != "master-1" || !slices.Equal(l.results(), []string{"move started"}) {
			t.Fatalf("auto: %+v %v", got, l.results())
		}
	})
	t.Run("excluded VMs stay", func(t *testing.T) {
		l := newHALab(t, balancing(protocol.HABalanceAuto, func(p *protocol.HAPolicy) { p.ExcludeFromBalancing = true }))
		l.addRunningVMB()
		probes := 0
		l.usage(&probes)
		sustained(l)
		if l.record().HostID != "member-1" || len(l.state().Events) != 0 || len(l.state().Approvals) != 0 {
			t.Fatalf("an excluded VM moved: %v", l.results())
		}
	})
	t.Run("off", func(t *testing.T) {
		l := newHALab(t, balancing(protocol.HABalanceOff))
		probes := 0
		l.usage(&probes)
		l.ticks(2)
		if probes != 0 {
			t.Fatalf("balancing off probed %d times", probes)
		}
	})
}

func TestClusterBalancePlan(t *testing.T) {
	hosts := []clusterBalanceHost{{"a", 90}, {"b", 40}, {"c", 20}, {"d", 95}}
	for name, tc := range map[string]struct {
		hosts     []clusterBalanceHost
		vms       []clusterBalanceVM
		hot       []string
		threshold float64
		want      clusterBalanceMove
		ok        bool
	}{
		"no hot host":    {hosts, []clusterBalanceVM{{"v1", "a", 10, []string{"b"}}}, nil, 80, clusterBalanceMove{}, false},
		"empty inputs":   {nil, nil, nil, 80, clusterBalanceMove{}, false},
		"hot but no VMs": {hosts, nil, []string{"a"}, 80, clusterBalanceMove{}, false},
		"single move": {hosts, []clusterBalanceVM{{"v1", "a", 15, []string{"b"}}},
			[]string{"a"}, 80, clusterBalanceMove{"v1", "a", "b"}, true},
		"target would go over": {hosts, []clusterBalanceVM{{"v1", "a", 45, []string{"b"}}},
			[]string{"a"}, 80, clusterBalanceMove{}, false},
		"target exactly at threshold": {hosts, []clusterBalanceVM{{"v1", "a", 40, []string{"b"}}},
			[]string{"a"}, 80, clusterBalanceMove{"v1", "a", "b"}, true},
		"allowed restricts": {hosts, []clusterBalanceVM{{"v1", "a", 10, []string{"b"}}},
			[]string{"a"}, 80, clusterBalanceMove{"v1", "a", "b"}, true},
		"allowed names an unknown host": {hosts, []clusterBalanceVM{{"v1", "a", 10, []string{"zz"}}},
			[]string{"a"}, 80, clusterBalanceMove{}, false},
		"allowed names only a hot host": {hosts, []clusterBalanceVM{{"v1", "a", 10, []string{"d"}}},
			[]string{"a", "d"}, 100, clusterBalanceMove{}, false},
		"no allowed hosts": {hosts, []clusterBalanceVM{{"v1", "a", 10, nil}},
			[]string{"a"}, 80, clusterBalanceMove{}, false},
		"hottest of several": {hosts, []clusterBalanceVM{{"v1", "a", 10, []string{"c"}}, {"v2", "d", 10, []string{"c"}}},
			[]string{"a", "d"}, 80, clusterBalanceMove{"v2", "d", "c"}, true},
		"VMs of other hosts are ignored": {hosts, []clusterBalanceVM{{"v1", "b", 10, []string{"c"}}},
			[]string{"a"}, 80, clusterBalanceMove{}, false},
		"closest to threshold wins": {hosts, []clusterBalanceVM{{"small", "a", 5, []string{"c"}}, {"fit", "a", 10, []string{"c"}}, {"big", "a", 60, []string{"c"}}},
			[]string{"a"}, 80, clusterBalanceMove{"fit", "a", "c"}, true},
		"least loaded target": {hosts, []clusterBalanceVM{{"v1", "a", 10, []string{"b", "c"}}},
			[]string{"a"}, 80, clusterBalanceMove{"v1", "a", "c"}, true},
		"tie on VM then target by ID": {[]clusterBalanceHost{{"a", 90}, {"b", 20}, {"c", 20}},
			[]clusterBalanceVM{{"v2", "a", 10, []string{"c", "b"}}, {"v1", "a", 10, []string{"c", "b"}}},
			[]string{"a"}, 80, clusterBalanceMove{"v1", "a", "b"}, true},
		"equal hot hosts tie by ID": {[]clusterBalanceHost{{"y", 90}, {"x", 90}, {"c", 20}},
			[]clusterBalanceVM{{"v1", "y", 10, []string{"c"}}, {"v2", "x", 10, []string{"c"}}},
			[]string{"y", "x"}, 80, clusterBalanceMove{"v2", "x", "c"}, true},
	} {
		got, ok := planClusterBalance(tc.hosts, tc.vms, tc.hot, tc.threshold)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s: got %+v, %v; want %+v, %v", name, got, ok, tc.want, tc.ok)
		}
	}
}
