// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// fakeEvacuation stands for the evacuation engine of the rollout lab: it moves the guests of an
// evacuated host to the first other host at once, and puts them back on return.
type fakeEvacuation struct {
	cluster *fakeUpdateCluster
	// blocked are the VMs no host accepts, with Core's reason.
	blocked map[string]string
	moved   map[string]map[string]string // host -> vm -> where it went
	ids     map[string]string            // host -> evacuation ID it was armed under
	moves   map[string]int               // vm -> moves made, both directions
}

func newFakeEvacuation(cluster *fakeUpdateCluster) *fakeEvacuation {
	return &fakeEvacuation{cluster: cluster, blocked: map[string]string{}, moved: map[string]map[string]string{}, ids: map[string]string{}, moves: map[string]int{}}
}

func (f *fakeEvacuation) other(host string) string {
	for _, id := range []string{"master-1", "member-2", "member-3"} {
		if h := f.cluster.hosts[id]; h != nil && id != host {
			return id
		}
	}
	return ""
}

func (f *fakeEvacuation) Plan(_ context.Context, hostID string) (protocol.ClusterEvacuationPreview, error) {
	out := protocol.ClusterEvacuationPreview{HostID: hostID}
	for vm, running := range f.cluster.hosts[hostID].guests {
		state, reason := protocol.ClusterEvacuationVMPending, ""
		if f.blocked[vm] != "" {
			// A stopped VM that cannot move stays; only a running one is blocked.
			state, reason = protocol.ClusterEvacuationVMBlocked, f.blocked[vm]
			if !running {
				state = protocol.ClusterEvacuationVMStays
			}
		}
		out.VMs = append(out.VMs, protocol.ClusterEvacuationVM{VMID: vm, Name: vm, State: state, WasRunning: running, Reason: reason, TargetHostID: f.other(hostID)})
	}
	return out, nil
}

func (f *fakeEvacuation) Evacuate(_ context.Context, hostID, id string) error {
	if m, _ := memberOf(f.cluster.master, hostID); !m.Maintenance {
		f.cluster.t.Fatalf("evacuation of %s began outside maintenance mode", hostID)
	}
	f.ids[hostID] = id
	host := f.cluster.hosts[hostID]
	for vm, running := range host.guests {
		if !running || f.blocked[vm] != "" || f.moved[hostID][vm] != "" {
			continue
		}
		target := f.other(hostID)
		host.guests[vm] = false
		f.cluster.hosts[target].guests[vm] = true
		if f.moved[hostID] == nil {
			f.moved[hostID] = map[string]string{}
		}
		f.moved[hostID][vm] = target
		f.moves[vm]++
	}
	return nil
}

func (f *fakeEvacuation) Return(_ context.Context, hostID, id string) error {
	if m, _ := memberOf(f.cluster.master, hostID); m.Maintenance {
		return errors.New("host is in maintenance mode")
	}
	for vm, target := range f.moved[hostID] {
		f.cluster.hosts[target].guests[vm] = false
		f.cluster.hosts[hostID].guests[vm] = true
		f.moves[vm]++
	}
	delete(f.moved, hostID)
	return nil
}

func (f *fakeEvacuation) Status(hostID string) (protocol.ClusterEvacuation, bool, error) {
	var vms []protocol.ClusterEvacuationVM
	for vm, reason := range f.blocked {
		if running, here := f.cluster.hosts[hostID].guests[vm]; here && running && f.ids[hostID] != "" {
			vms = append(vms, protocol.ClusterEvacuationVM{VMID: vm, Name: vm, State: protocol.ClusterEvacuationVMBlocked, Reason: reason})
		}
	}
	if len(vms) > 0 {
		return protocol.ClusterEvacuation{HostID: hostID, State: protocol.ClusterEvacuationNeedsAttention, Message: "Nothing was shut down. " + evacuationSummary(vms), VMs: vms}, true, nil
	}
	if len(f.moved[hostID]) > 0 {
		return protocol.ClusterEvacuation{HostID: hostID, State: protocol.ClusterEvacuationDone}, true, nil
	}
	return protocol.ClusterEvacuation{}, false, nil
}

func (l *updateLab) useFakeEvacuation() *fakeEvacuation {
	fake := newFakeEvacuation(l.cluster)
	previous := clusterUpdateEvacuation
	clusterUpdateEvacuation = func(*Store) clusterEvacuationDriver { return fake }
	l.Cleanup(func() { clusterUpdateEvacuation = previous })
	return fake
}

// A rollout with running_vms evacuate drains each host by moving its VMs away, updates it, and moves
// them back once it is out of maintenance mode: nothing is shut down and every VM ends where it began.
func TestRolloutEvacuatesUpdatesAndReturns(t *testing.T) {
	lab := newUpdateLab(t, 3)
	fake := lab.useFakeEvacuation()
	for host, vm := range map[string]string{"member-2": "vm-a", "member-3": "vm-b", "master-1": "vm-m"} {
		lab.cluster.host(host).guests[vm] = true
	}
	if err := lab.start("evacuate-1", "evacuate"); err != nil {
		t.Fatal(err)
	}
	r := lab.run(2000, ended)
	if r.State != protocol.ClusterUpdateFinalized {
		t.Fatalf("rollout = %+v", r)
	}
	for host, vm := range map[string]string{"member-2": "vm-a", "member-3": "vm-b", "master-1": "vm-m"} {
		if !lab.cluster.host(host).guests[vm] || fake.moves[vm] != 2 || lab.cluster.host(host).starts[vm] != 0 {
			t.Errorf("%s: guest %s running=%v moves=%d starts=%d", host, vm, lab.cluster.host(host).guests[vm], fake.moves[vm], lab.cluster.host(host).starts[vm])
		}
	}
	for _, host := range r.Hosts {
		if host.EvacuatedByUpdate {
			t.Errorf("host %s still owes a return", host.HostID)
		}
	}
}

// A VM no host accepts pauses the rollout with Core's reason; nothing is shut down, and resuming after
// the cause is fixed carries on.
func TestRolloutPausesForAVMNoHostAccepts(t *testing.T) {
	lab := newUpdateLab(t, 3)
	fake := lab.useFakeEvacuation()
	lab.cluster.host("member-2").guests["vm-a"] = true
	if err := lab.start("evacuate-2", "evacuate"); err != nil {
		t.Fatal(err)
	}
	fake.blocked["vm-a"] = "No other host can run this VM."
	r := lab.run(500, paused)
	if r.Pause.Code != protocol.ClusterUpdateNeedsAttention || !strings.Contains(r.Pause.Message, "No other host can run this VM.") {
		t.Fatalf("pause = %+v", r.Pause)
	}
	if !lab.cluster.host("member-2").guests["vm-a"] || lab.cluster.host("member-2").starts["vm-a"] != 0 || len(lab.cluster.host("member-2").activations) != 0 {
		t.Fatal("the blocked VM was stopped or the host updated")
	}
	delete(fake.blocked, "vm-a")
	if _, err := lab.control("evacuate-2", "resume", ""); err != nil {
		t.Fatal(err)
	}
	if r = lab.run(2000, ended); r.State != protocol.ClusterUpdateFinalized {
		t.Fatalf("rollout = %+v", r)
	}
}

// The preflight refuses an evacuation that cannot happen, with the VM's name and Core's reason, and
// a host that does not advertise evacuation.
func TestEvacuatePreflightRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(*updateLab, *fakeEvacuation)
		code  string
	}{
		"blocked VM": {func(l *updateLab, f *fakeEvacuation) {
			l.cluster.host("member-3").guests["vm-x"] = true
			f.blocked["vm-x"] = "No other host can run this VM."
		}, "evacuation_impossible"},
		"earlier evacuation owed": {func(l *updateLab, f *fakeEvacuation) {
			f.moved["member-2"] = map[string]string{"vm-a": "master-1"}
		}, "evacuation_pending"},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newUpdateLab(t, 3)
			fake := lab.useFakeEvacuation()
			tc.setup(lab, fake)
			if err := lab.start("evacuate-refused", "evacuate"); refusalCode(err) != tc.code {
				t.Fatalf("code = %q (%v), want %q", refusalCode(err), err, tc.code)
			}
		})
	}
	lab := newUpdateLab(t, 1)
	lab.useFakeEvacuation()
	if err := lab.start("one-host", "evacuate"); refusalCode(err) != "evacuation_impossible" {
		t.Fatalf("a one-host cluster: %v", err)
	}
}

// A stopped VM that cannot move does not hold a rollout back: the host's restart does not touch it, so
// it stays where it is. The same VM running is refused before anything starts.
func TestRolloutAcceptsAStoppedVMThatCannotMoveButNotARunningOne(t *testing.T) {
	lab := newUpdateLab(t, 3)
	fake := lab.useFakeEvacuation()
	lab.cluster.host("member-2").guests["vm-stopped"] = false
	fake.blocked["vm-stopped"] = "windows-test uses network nex2, which exists only on member-2"
	if err := lab.start("evacuate-stopped", "evacuate"); err != nil {
		t.Fatalf("a stopped VM that stays refused the rollout: %v", err)
	}
	r := lab.run(2000, ended)
	if r.State != protocol.ClusterUpdateFinalized {
		t.Fatalf("rollout = %+v", r)
	}
	if lab.cluster.host("member-2").guests["vm-stopped"] || lab.cluster.host("member-2").starts["vm-stopped"] != 0 || fake.moves["vm-stopped"] != 0 {
		t.Fatal("the stopped VM was started or moved")
	}

	running := newUpdateLab(t, 3)
	other := running.useFakeEvacuation()
	running.cluster.host("member-2").guests["vm-running"] = true
	other.blocked["vm-running"] = "windows-test uses network nex2, which exists only on member-2"
	err := running.start("evacuate-running", "evacuate")
	if refusalCode(err) != "evacuation_impossible" || !strings.Contains(err.Error(), "vm-running") {
		t.Fatalf("a running VM that cannot move: %v", err)
	}
}

func TestEvacuationStatusDerivesFromObligations(t *testing.T) {
	spec := func(name string) protocol.VMCreateSpec { return protocol.VMCreateSpec{Name: name} }
	vms := map[string]clusterVMRecord{
		"a": {VMID: "a", HostID: "member-2", Spec: spec("web"), Evacuation: &clusterVMEvacuation{OriginHostID: "member-1", WasRunning: true}},
		"b": {VMID: "b", HostID: "member-1", Spec: spec("db"), Evacuation: &clusterVMEvacuation{OriginHostID: "member-1", Blocked: "No other host can run this VM."}},
		"c": {VMID: "c", HostID: "member-1", Spec: spec("scratch"), Evacuation: &clusterVMEvacuation{OriginHostID: "member-1", Stays: "local"}},
		"d": {VMID: "d", HostID: "master-1", Spec: spec("cache"), Evacuation: &clusterVMEvacuation{OriginHostID: "master-1", Returning: true}},
	}
	got := clusterEvacuationStatus(vms)
	if len(got) != 2 || got[0].HostID != "master-1" || got[0].State != protocol.ClusterEvacuationReturning || got[1].HostID != "member-1" || got[1].State != protocol.ClusterEvacuationNeedsAttention {
		t.Fatalf("status = %+v", got)
	}
	if !strings.Contains(got[1].Message, "Nothing was shut down.") || !strings.Contains(got[1].Message, "db: No other host can run this VM.") {
		t.Fatalf("message = %q", got[1].Message)
	}
	states := map[string]string{}
	for _, vm := range got[1].VMs {
		states[vm.Name] = vm.State
	}
	if states["web"] != protocol.ClusterEvacuationVMMoved || states["db"] != protocol.ClusterEvacuationVMBlocked || states["scratch"] != protocol.ClusterEvacuationVMStays {
		t.Fatalf("states = %v", states)
	}
}

func TestEvacuationOperationIDsAreStablePerAttempt(t *testing.T) {
	ob := &clusterVMEvacuation{ID: "req-1"}
	first := evacuationOperationID(ob, "vm-1")
	if first != evacuationOperationID(ob, "vm-1") || !validClusterVMUpdateOperation(first) {
		t.Fatal("an operation ID is not deterministic or not valid")
	}
	ob.Attempt++
	second := evacuationOperationID(ob, "vm-1")
	ob.Returning = true
	if first == second || second == evacuationOperationID(ob, "vm-1") {
		t.Fatal("a new attempt or direction reused an operation ID")
	}
}

func TestEvacuationBlockedReasonWording(t *testing.T) {
	same := []clusterEvacuationRefusal{{HostID: "a", Reason: "no memory"}, {HostID: "b", Reason: "no memory"}}
	if got := evacuationBlockedReason(same, ""); got != "no memory" {
		t.Fatalf("one reason = %q", got)
	}
	different := []clusterEvacuationRefusal{{HostID: "a", Reason: "no memory"}, {HostID: "b", Reason: "no network"}}
	if got := evacuationBlockedReason(different, ""); got != "No host accepted this VM: a: no memory; b: no network" {
		t.Fatalf("two reasons = %q", got)
	}
	if got := evacuationBlockedReason(nil, "host b is in maintenance mode"); got != "host b is in maintenance mode" {
		t.Fatalf("no candidate = %q", got)
	}
}
