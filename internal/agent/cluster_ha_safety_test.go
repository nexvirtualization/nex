// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func (l *haLab) setVMState(state string) {
	l.t.Helper()
	record := l.record()
	record.State = state
	writeClusterVMRecord(l.t, l.master, record)
}

// A host that does not answer is not asked: its checks read unknown, balancing skips it, and a
// pass stops starting checks when it has used its budget.
func TestClusterHAAsksOnlyHostsThatAnswer(t *testing.T) {
	t.Run("checks of a silent host", func(t *testing.T) {
		l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerGuestAgent, protocol.HAActionNotify, 1, false)))
		probes := 0
		l.answers(func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			probes++
			return protocol.HAProbeResult{}, nil
		})
		l.silence("member-1", time.Hour)
		l.ticks(3)
		if probes != 0 || l.checkState("t") != protocol.HACheckUnknown {
			t.Fatalf("%d probes, check %q", probes, l.checkState("t"))
		}
	})
	t.Run("a check run from a silent host", func(t *testing.T) {
		trigger := haCheck("t", protocol.HATriggerPing, protocol.HAActionNotify, 1, false)
		trigger.FromHostID = "member-2"
		l := newHALab(t, haDefault(trigger))
		probes := 0
		l.answers(func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			probes++
			return protocol.HAProbeResult{}, nil
		})
		l.silence("member-2", time.Hour)
		l.ticks(2)
		if probes != 0 || l.checkState("t") != protocol.HACheckUnknown {
			t.Fatalf("%d probes, check %q", probes, l.checkState("t"))
		}
	})
	t.Run("pass budget", func(t *testing.T) {
		l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerGuestAgent, protocol.HAActionNotify, 1, false)))
		setAgentSeam(t, &clusterHAPassBudget, -1)
		probes := 0
		l.answers(func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			probes++
			return protocol.HAProbeResult{}, nil
		})
		l.ticks(2)
		if probes != 0 {
			t.Fatalf("a pass over its budget probed %d times", probes)
		}
	})
	t.Run("balancing samples each host once a minute", func(t *testing.T) {
		l := newHALab(t, balancing(protocol.HABalanceSuggest))
		l.silence("member-2", time.Hour)
		probes := map[string]int{}
		l.answers(func(host string, _ protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			probes[host]++
			return protocol.HAProbeResult{OK: true, CPUPercent: 10}, nil
		})
		l.ticks(3)
		l.now = l.now.Add(2 * time.Minute)
		l.ticks(1)
		if probes["member-2"] != 0 || probes["member-1"] != 2 || probes["master-1"] != 2 {
			t.Fatalf("probes = %v", probes)
		}
	})
}

// Only a crash is an unexpected stop: libvirt cannot tell an operator's shutdown from the guest's
// own, so those and a pause never fire. The master's record turns to stopped within seconds of a
// crash, so a stopped VM is looked at too, and an approval for it still applies.
func TestClusterHAVMStoppedFiresOnlyOnACrash(t *testing.T) {
	answer := func(l *haLab, state, reason string) {
		l.answers(func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			return protocol.HAProbeResult{VMState: state, VMReason: reason}, nil
		})
	}
	for _, tc := range []struct {
		state, reason string
		fires         bool
	}{
		{"shut off", "destroyed", false}, {"shut off", "shutdown", false}, {"shut off", "saved", false}, {"paused", "user", false}, {"in shutdown", "", false},
		{"crashed", "panicked", true}, {"shut off", "crashed", true}, {"shut off", "failed", true},
	} {
		for _, recorded := range []string{"running", "stopped"} {
			t.Run(tc.state+" ("+tc.reason+") recorded "+recorded, func(t *testing.T) {
				l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerVMStopped, protocol.HAActionRestart, 1, false)))
				l.setVMState(recorded)
				answer(l, tc.state, tc.reason)
				l.ticks(2)
				if got := l.acts(); tc.fires != (len(got) == 1 && got[0] == "member-1 "+labVMA+" start") || !tc.fires && len(got) != 0 {
					t.Fatalf("acts = %v", got)
				}
			})
		}
	}
	t.Run("a stopped VM is not probed for other triggers", func(t *testing.T) {
		l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerGuestAgent, protocol.HAActionRestart, 1, false)))
		l.setVMState("stopped")
		probes := 0
		l.answers(func(string, protocol.HAProbeRequest) (protocol.HAProbeResult, error) {
			probes++
			return protocol.HAProbeResult{}, nil
		})
		l.ticks(2)
		if probes != 0 {
			t.Fatalf("%d probes of a stopped VM", probes)
		}
	})
	t.Run("approving the start of a stopped VM", func(t *testing.T) {
		l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerVMStopped, protocol.HAActionRestart, 1, true)))
		l.setVMState("stopped")
		answer(l, "shut off", "crashed")
		l.ticks(2)
		approvals := l.state().Approvals
		if len(approvals) != 1 {
			t.Fatalf("approvals = %+v", approvals)
		}
		if result := l.decide(approvals[0].ID, true); result.Status != "succeeded" || !slices.Equal(l.acts(), []string{"member-1 " + labVMA + " start"}) {
			t.Fatalf("%+v %v", result, l.acts())
		}
	})
}

// The limits count the actions HA kept in its own record, however many events came after, and an
// unreadable record holds an automatic action back.
func TestClusterHALimitsDoNotDependOnTheEventLog(t *testing.T) {
	const kind = protocol.HATriggerGuestAgent
	l := newHALab(t, haDefault(haCheck("t", kind, protocol.HAActionRestart, 1, false), haLimits(1, 0, nil)))
	l.answerWith(kind, false)
	l.ticks(1)
	for range 150 {
		recordClusterHAEvent(l.master, protocol.HAEvent{VMID: labVMA, Action: protocol.HAActionNotify, Result: "notified"})
	}
	flap(l, kind)
	if len(l.acts()) != 1 {
		t.Fatalf("the limit was forgotten with the events: %v", l.acts())
	}
	if err := os.WriteFile(filepath.Join(l.master.dir, "cluster/ha.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	l.now = l.now.Add(2 * time.Hour) // the limit has passed, but nothing can say so
	flap(l, kind)
	if len(l.acts()) != 1 {
		t.Fatalf("acted with an unreadable record: %v", l.acts())
	}
}

// A refusal that may pass keeps the approval; one that cannot pass, or a decision that is done,
// removes it; a decision does not wait long for a running pass.
func TestClusterHAApprovalSurvivesATransientRefusal(t *testing.T) {
	ask := func(t *testing.T) (*haLab, string) {
		l := newHALab(t, haDefault(haCheck("t", protocol.HATriggerPing, protocol.HAActionRestart, 1, true)))
		l.answerWith(protocol.HATriggerPing, false)
		l.ticks(1)
		return l, l.state().Approvals[0].ID
	}
	t.Run("transient", func(t *testing.T) {
		l, id := ask(t)
		refuse := true
		clusterHAVMAction = func(_ context.Context, _ *Store, host string, req protocol.HAVMActionRequest) error {
			if refuse {
				return errors.New("the host is busy")
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			l.vmActs = append(l.vmActs, host+" "+req.VMID+" "+req.Action)
			return nil
		}
		if result := l.decide(id, true); result.Status != "failed" || len(l.state().Approvals) != 1 {
			t.Fatalf("a transient refusal lost the approval: %+v %v", result, l.state().Approvals)
		}
		refuse = false
		if result := l.decide(id, true); result.Status != "succeeded" || len(l.state().Approvals) != 0 || len(l.acts()) != 1 {
			t.Fatalf("approving again: %+v %v %v", result, l.state().Approvals, l.acts())
		}
	})
	t.Run("no longer applies", func(t *testing.T) {
		l, id := ask(t)
		l.setHA(haDefault(haCheck("t", protocol.HATriggerPing, protocol.HAActionNotify, 1, false)))
		if result := l.decide(id, true); result.Status != "failed" || len(l.state().Approvals) != 0 {
			t.Fatalf("a stale approval stayed: %+v %v", result, l.state().Approvals)
		}
	})
	t.Run("busy", func(t *testing.T) {
		l, id := ask(t)
		setAgentSeam(t, &clusterHAApprovalWait, 50*time.Millisecond)
		clusterHAPassMu.Lock()
		result := l.decide(id, true)
		clusterHAPassMu.Unlock()
		if result.Status != "failed" || !strings.Contains(result.Error, "busy") || len(l.state().Approvals) != 1 || len(l.acts()) != 0 {
			t.Fatalf("%+v %v %v", result, l.state().Approvals, l.acts())
		}
	})
}

// Held actions are dropped once their VM is excluded from balancing; what balancing remembers of
// removed hosts is pruned, and all of it, with the checks, goes when HA is turned off.
func TestClusterHAForgetsWhatNoLongerApplies(t *testing.T) {
	ping := haCheck("t", protocol.HATriggerPing, protocol.HAActionNotify, 5, false)
	l := newHALab(t, balancing(protocol.HABalanceSuggest, ping))
	l.addRunningVMB()
	probes := 0
	l.usage(&probes)
	l.ticks(1)
	l.now = l.now.Add(5 * time.Minute)
	l.ticks(1)
	if len(l.state().Approvals) != 1 {
		t.Fatalf("suggestion = %v", l.state().Approvals)
	}
	remembered := func() (hot, balanced, usage, checks int) {
		clusterHAMemoryMu.Lock()
		defer clusterHAMemoryMu.Unlock()
		m := clusterHAMemoryOf(l.master)
		return len(m.hotSince), len(m.balanced), len(m.usage), len(m.checks)
	}

	clusterHAMemoryMu.Lock()
	clusterHAMemoryOf(l.master).balanced["removed-host"] = l.now
	clusterHAMemoryMu.Unlock()
	l.setHA(balancing(protocol.HABalanceSuggest, ping, func(p *protocol.HAPolicy) { p.ExcludeFromBalancing = true }))
	l.ticks(1)
	clusterHAMemoryMu.Lock()
	_, removed := clusterHAMemoryOf(l.master).balanced["removed-host"]
	clusterHAMemoryMu.Unlock()
	if hot, _, _, _ := remembered(); len(l.state().Approvals) != 0 || hot == 0 || removed {
		t.Fatalf("approvals %v, hot hosts %d, removed host remembered %v", l.state().Approvals, hot, removed)
	}

	off := balancing(protocol.HABalanceSuggest, ping)
	off.Enabled = false
	l.setHA(off)
	l.ticks(1)
	if hot, balanced, usage, checks := remembered(); hot+balanced+usage+checks != 0 {
		t.Fatalf("HA off remembers hot %d balanced %d usage %d checks %d", hot, balanced, usage, checks)
	}
}

// A policy whose quiet-hours zone this host cannot load is refused, because quiet hours could not
// hold its actions back.
func TestClusterHARefusesAnUnknownQuietHoursZone(t *testing.T) {
	l := newHALab(t, haOn)
	zone := &protocol.HAQuietHours{Start: "11:00", End: "13:00", TimeZone: "Nowhere/Land"}
	result := ExecuteClusterHA(context.Background(), l.master, haCommand("ha-zone", "cluster-1", haDefault(haLimits(6, 0, zone))))
	if result.Status != "failed" || !strings.Contains(result.Error, "time zone") {
		t.Fatalf("%+v", result)
	}
}

// A VM whose preferred host is silent, or refuses it, is restarted on the next host, and at last
// where the recovery chooses, instead of staying down.
func TestClusterHARestartPlacementFallsBack(t *testing.T) {
	prefer := haPlacement(protocol.HAPlacement{PreferredHostIDs: []string{"member-2"}})
	for name, unfit := range map[string]func(*haLab){
		"silent": func(l *haLab) { l.silence("member-2", time.Hour) },
		"refusing": func(l *haLab) {
			editPeerState(l.t, l.master, func(state *clusterPeerState) {
				for i := range state.Membership.Members {
					if state.Membership.Members[i].HostID == "member-2" {
						state.Membership.Members[i].PeerOrigin = "" // the recovery cannot reach it
					}
				}
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := newHALab(t, haDefault(haDown, prefer))
			l.fail("member-1", time.Hour)
			unfit(l)
			l.tick()
			if job := l.job(); job == nil || len(job.Plan.VMs) != 1 || job.Plan.VMs[0].HostID != "master-1" {
				t.Fatalf("the restart was planned as %+v", job)
			}
		})
	}
}

// A ping that this host cannot send, or aimed at a name with no IPv4 address, is an error (the
// check reads unknown), never a failed ping.
func TestClusterHAPingFaultsAreErrors(t *testing.T) {
	if result, err := haPing(context.Background(), "::1", 1); err == nil || result.OK {
		t.Fatalf("an address with no IPv4: %+v %v", result, err)
	}
	// Without the privilege for a raw socket the send is refused here; with it the loopback answers.
	if result, err := haPing(context.Background(), "127.0.0.1", 1); err == nil && !result.OK {
		t.Fatalf("a local socket fault was a failed ping: %+v", result)
	}
}

// The rounds that pick each VM's host judge the VMs one at a time, but the recovery judges the whole
// plan again. A VM that no longer passes by then is refused with its reason; the others restart.
func TestClusterHARestartsTheVMsTheWholePlanStillTakes(t *testing.T) {
	l := newHALab(t, haDefault(haDown))
	l.addRunningVMB()
	b := clusterVMRecords(t, l.master)[labVMB]
	layout := *l.record().Layout
	layout.Disks = []string{"/lab/b/disk-0.qcow2"}
	b.Layout = &layout
	writeClusterVMRecord(t, l.master, b)
	// B's disk reads free in the first check and in use (its guest still runs) in every later one.
	probes := 0
	clusterRecoveryImageLocked = func(_ context.Context, disk string) (bool, error) {
		if disk != layout.Disks[0] {
			return false, nil
		}
		probes++
		return probes > 1, nil
	}
	l.fail("member-1", time.Hour)
	l.tick()
	if l.job() == nil {
		t.Fatal("no restart began: one VM that no longer passes held back the other")
	}
	l.finish()
	job := l.job()
	if got := l.started(); !slices.Equal(got, []string{labVMA}) {
		t.Fatalf("started %v, want only %s; job = %+v", got, labVMA, job)
	}
	for _, vm := range job.VMs {
		if vm.VMID == labVMB && (vm.Stage != protocol.RecoveryStageFailed || !strings.Contains(vm.Error, "still open by a running guest")) {
			t.Fatalf("the VM that no longer passed = %+v", vm)
		}
	}
	if clusterVMRecords(t, l.master)[labVMB].HostID != "member-1" {
		t.Fatal("the refused VM moved")
	}
}
