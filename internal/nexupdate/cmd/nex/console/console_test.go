// SPDX-License-Identifier: AGPL-3.0-only
package console

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func (h *harness) waitGone(text string) {
	h.t.Helper()
	h.eventually(func() bool { return !strings.Contains(h.text(), text) }, "screen to stop showing %q", text)
}

func (h *harness) waitCalls(f *fakeAPI, name string, n int) {
	h.t.Helper()
	h.eventually(func() bool { return len(f.called(name)) >= n }, "%d call(s) to "+name, n)
}

func (h *harness) noCalls(f *fakeAPI, names ...string) {
	h.t.Helper()
	time.Sleep(60 * time.Millisecond)
	for _, n := range names {
		if got := f.called(n); len(got) > 0 {
			h.t.Fatalf("unexpected %s calls: %v", n, got)
		}
	}
}

// bgAt is the background colour of the first cell of text on the screen.
func (h *harness) bgAt(text string) (bg tcell.Color) {
	h.t.Helper()
	found := false
	h.read(func(cells []tcell.SimCell, w int) {
		var runes []rune
		for _, c := range cells {
			r := ' '
			if len(c.Runes) > 0 {
				r = c.Runes[0]
			}
			runes = append(runes, r)
		}
		for i := 0; i+len(text) <= len(runes) && !found; i++ {
			if i/w == (i+len(text)-1)/w && string(runes[i:i+len(text)]) == text {
				_, bg, _ = cells[i].Style.Decompose()
				found = true
			}
		}
	})
	if !found {
		h.t.Fatalf("%q not on screen:\n%s", text, h.text())
	}
	return bg
}

func TestStatusShowsEverythingCoreReports(t *testing.T) {
	f := newFake()
	f.vms = vmFake().vms
	h := start(t, f, nil)
	for _, want := range []string{
		"nex │ Core", "lab1", "Nex Core 0.4.1", "Up 1d 2h", "Address", "192.0.2.10/24 (DHCP)", "https://192.0.2.10:9443",
		"+ Connected", "8 cores", "Example CPU", "38%", "6.0/16.0 GiB", "80%", "2 running", "1 stopped",
		"+ ok", "storage", "! warning", "drifting", "Virtual machines", "Health",
	} {
		h.waitFor(want)
	}
}

func TestStatusRefreshesOnItsOwn(t *testing.T) {
	f := newFake()
	h := start(t, f, func(o *Options) { o.Poll = 20 * time.Millisecond })
	h.waitFor("lab1")
	f.mu.Lock()
	f.host.Hostname = "lab2"
	f.mu.Unlock()
	// The refresh runs from the one-second tick.
	h.eventually(func() bool { return strings.Contains(h.text(), "lab2") }, "the new hostname")
}

func TestNotRunningScreenRetries(t *testing.T) {
	f := newFake()
	f.setErr("Host", ErrUnreachable)
	f.setErr("VMs", ErrUnreachable)
	h := start(t, f, nil)
	h.waitFor("Nex Core is not running")
	h.waitFor("/run/test.sock")
	f.setErr("Host", nil)
	f.setErr("VMs", nil)
	h.enter()
	h.waitFor("Health")
	h.waitGone("Nex Core is not running")
}

func TestLockScreenBlocksActionsUntilUnlocked(t *testing.T) {
	f := newFake()
	h := start(t, f, func(o *Options) { o.TTY1 = true })
	h.waitFor("Locked")
	h.waitFor("Press Enter to unlock")
	h.waitFor("Alt+F2")

	// Nothing but unlocking works while locked: no screen change, no action.
	h.typeText("6")
	h.down(2)
	h.noCalls(f, "SSH", "HostPower", "Updates")
	h.waitFor("Press Enter to unlock")
	h.notShown("Change the root password")

	h.enter()
	h.waitFor("Enter the root password")
	f.setErr("Unlock", &APIError{Status: 401, Message: "invalid credentials"})
	h.typeText("wrong")
	h.enter()
	h.waitFor("Wrong password. Try again.")
	h.enter() // OK

	h.waitGone("Wrong password")
	f.setErr("Unlock", &APIError{Status: 429, Message: "too many attempts", RetryAfter: 60})
	h.enter()
	h.waitFor("Enter the root password")
	h.typeText("again")
	h.enter()
	h.waitFor("Try again in 60 seconds")
	h.enter()

	h.waitGone("Try again in 60 seconds")
	h.waitFor("Press Enter to unlock") // still locked
	f.setErr("Unlock", nil)
	h.enter()
	h.waitFor("Enter the root password")
	h.typeText("right")
	h.enter()

	// Unlocking opens the dashboard, and actions work.
	h.waitFor("Unlocked")
	h.waitFor("Health")
	h.waitGone("Press Enter to unlock")
	h.screenNumber(6)
	h.waitFor("Reboot")
	h.enter()
	h.waitFor("Reboot this host")
	h.enter()
	h.waitCalls(f, "HostPower", 1)
	if got := f.called("Unlock"); len(got) != 3 || got[0] != "wrong" || got[2] != "right" {
		t.Fatalf("unlock calls %v", got)
	}
	if got := f.called("HostPower")[0].(HostPower); got.Action != "reboot" || got.RunningVMs != "refuse" || got.RequestID == "" {
		t.Fatalf("host power %+v", got)
	}
}

func TestLockScreenShowsTheHostAndKeepsUpdating(t *testing.T) {
	f := newFake()
	h := start(t, f, func(o *Options) { o.TTY1 = true; o.Poll = 20 * time.Millisecond })
	for _, want := range []string{
		"Locked", "lab1", "Nex Core 0.4.1", "192.0.2.10/24 (DHCP)", "Manage this host at https://192.0.2.10:9443",
		"+ Connected", "Press Enter to unlock", "▀", "█",
	} {
		h.waitFor(want)
	}
	h.notShown("Health") // the dashboard is not on the lock screen
	f.mu.Lock()
	f.host.Controller = Controller{State: "disconnected"}
	f.mu.Unlock()
	h.waitFor("! Not connected")
}

func TestSSHSessionStartsOnTheDashboard(t *testing.T) {
	h := start(t, newFake(), nil)
	h.waitFor("Health")
	h.notShown("Press Enter to unlock")
	h.notShown("Locked")
}

func TestLocksAfterIdleAndOnL(t *testing.T) {
	f := newFake()
	h := start(t, f, func(o *Options) { o.TTY1 = true; o.IdleLock = 600 * time.Millisecond })
	h.waitFor("Press Enter to unlock")
	h.typeText("u")
	h.waitFor("Enter the root password")
	h.typeText("pw")
	h.enter()
	h.waitFor("Unlocked")
	h.waitFor("Press Enter to unlock") // idle
	h.notShown("Enter the root password")

	h.enter()
	h.waitFor("Enter the root password")
	h.typeText("pw")
	h.enter()
	h.waitFor("Unlocked")
	h.typeText("L")
	h.waitFor("Press Enter to unlock")
}

func TestQuitOnlyOverSSH(t *testing.T) {
	t.Run("tty1 ignores q and Ctrl-C", func(t *testing.T) {
		h := start(t, newFake(), func(o *Options) { o.TTY1 = true })
		h.waitFor("Press Enter to unlock")
		h.typeText("q")
		h.key(tcell.KeyCtrlC, 1)
		select {
		case <-h.done:
			t.Fatal("the console quit on the host's own screen")
		case <-time.After(150 * time.Millisecond):
		}
		h.waitFor("Press Enter to unlock")
	})
	t.Run("tty1 unlocked ignores q", func(t *testing.T) {
		h := start(t, newFake(), func(o *Options) { o.TTY1 = true })
		h.waitFor("Press Enter to unlock")
		h.enter()
		h.waitFor("Enter the root password")
		h.typeText("pw")
		h.enter()
		h.waitFor("Unlocked")
		h.typeText("q")
		select {
		case <-h.done:
			t.Fatal("the console quit on the host's own screen")
		case <-time.After(150 * time.Millisecond):
		}
		h.notShown("Quit")
	})
	t.Run("ssh quits on q", func(t *testing.T) {
		h := start(t, newFake(), nil)
		h.waitFor("Quit")
		h.typeText("q")
		select {
		case <-h.done:
		case <-time.After(3 * time.Second):
			t.Fatal("q did not quit")
		}
	})
}

func vmFake() *fakeAPI {
	f := newFake()
	f.vms = []VM{
		{ID: "vm-appliance", Name: "controller", State: "running", Managed: true, PowerAllowed: true},
		{ID: "vm-cluster", Name: "webserver", State: "shut off", ClusterManaged: true},
		{ID: "vm-other", Name: "legacy", State: "running", BlockedReason: "not created by Nex Core"},
	}
	return f
}

func TestVMPowerUsesTheRouteThatOwnsTheVM(t *testing.T) {
	f := vmFake()
	h := start(t, f, nil)
	h.screenNumber(2)
	h.waitFor("Controller appliance")
	h.waitFor("webserver")

	// The Controller appliance: its own route, with a warning that central management stops.
	h.enter()
	h.waitFor("Force stop")
	h.enter() // Shut down
	h.waitFor("central management stops")
	h.enter()
	h.waitCalls(f, "ApplianceAction", 1)
	h.waitFor("Done.")
	h.enter()
	h.waitGone("Done.")
	if got := f.called("ApplianceAction")[0]; got != "vm-appliance shutdown" {
		t.Fatalf("appliance call %v", got)
	}

	// A cluster VM: Core's cluster command, followed until it succeeds.
	h.down(1)
	h.enter()
	h.waitFor("webserver is shut off")
	h.enter() // Start
	h.waitCalls(f, "ClusterVMPower", 1)
	h.waitFor("Done.")
	h.enter()
	h.waitGone("Done.")
	if got := f.called("ClusterVMPower")[0]; got != "vm-cluster start" {
		t.Fatalf("cluster call %v", got)
	}
	h.waitCalls(f, "ClusterOperation", 1)

	// Anything else: Core's reason, and no call.
	h.down(1)
	h.enter()
	h.waitFor("not created by Nex Core")
	time.Sleep(60 * time.Millisecond)
	if len(f.called("ApplianceAction")) != 1 || len(f.called("ClusterVMPower")) != 1 {
		t.Fatal("a VM Core does not control was sent an action")
	}
}

func TestForceStopIsTheDangerAction(t *testing.T) {
	f := vmFake()
	f.vms = []VM{{ID: "vm-cluster", Name: "webserver", State: "running", ClusterManaged: true}}
	h := start(t, f, nil)
	h.screenNumber(2)
	h.waitFor("webserver")
	h.enter()
	h.waitFor("Force stop")
	h.tab(1)
	h.enter()
	h.waitFor("pulling the plug")
	h.tab(1) // the button is checked unfocused
	danger := h.app.pal.color(h.app.pal.bad)
	h.eventually(func() bool { return h.bgAt("Force stop  ") == danger }, "the Force stop button to be in the danger colour")
	h.key(tcell.KeyBacktab, 1)
	h.noCalls(f, "ClusterVMPower")
	h.enter()
	h.waitCalls(f, "ClusterVMPower", 1)
	if got := f.called("ClusterVMPower")[0]; got != "vm-cluster force-stop" {
		t.Fatalf("call %v", got)
	}
}

func clusterFake() *fakeAPI {
	f := newFake()
	f.cluster = ClusterStatus{
		HostID: "h2", ClusterID: "p1", ClusterName: "lab", MasterHostID: "h1",
		Members: []ClusterMember{{HostID: "h1", Hostname: "node1", Status: "unreachable"}, {HostID: "h2", Hostname: "node2", Status: "online"}},
	}
	f.verdict = ClusterVerdict{ReadyToFence: true, FenceHostIDs: []string{"h1"}, Blocking: []string{"old-master-exclusion: Nex cannot prove the old master is excluded; power it off first"}}
	return f
}

func TestPromoteNeedsTheTypedClusterName(t *testing.T) {
	f := clusterFake()
	h := start(t, f, nil)
	h.screenNumber(3)
	h.waitFor("node1")
	h.down(4)
	h.enter()
	h.waitFor("powered off")
	h.waitFor("node1")
	h.typeText("wrong")
	h.enter()
	h.waitFor("did not match")
	h.noCalls(f, "ClusterSubmit")
	h.enter() // OK
	h.waitGone("did not match")
	h.key(tcell.KeyBackspace2, 5)
	h.typeText("lab")
	h.enter()
	h.waitCalls(f, "ClusterSubmit", 1)
	got := f.called("ClusterSubmit")[0].(string)
	if !strings.HasPrefix(got, "/cluster/promote ") || !strings.Contains(got, "confirmation:lab") || !strings.Contains(got, "fence_host_ids:[h1]") {
		t.Fatalf("promote request %q", got)
	}
	h.waitFor("Done.")
}

func TestPromoteRefusedByPreflightShowsWhy(t *testing.T) {
	f := clusterFake()
	f.verdict = ClusterVerdict{Blocking: []string{"the master is still reachable"}, FenceHostIDs: []string{"h1"}}
	h := start(t, f, nil)
	h.screenNumber(3)
	h.waitFor("node1")
	h.down(4)
	h.enter()
	h.waitFor("the master is still reachable")
	h.noCalls(f, "ClusterSubmit")
	h.notShown("powered off")
}

func TestResultArrivingAfterLockOpensNoDialog(t *testing.T) {
	f := newFake()
	h := start(t, f, func(o *Options) { o.TTY1 = true })
	h.waitFor("Press Enter to unlock")
	h.app.tv.QueueUpdateDraw(func() { h.app.setLocked(false) })
	h.waitFor("Health")
	release := make(chan struct{})
	delivered := make(chan struct{})
	h.app.tv.QueueUpdateDraw(func() {
		work(h.app, "Slow action", func(context.Context) (struct{}, error) {
			<-release
			return struct{}{}, errors.New("late refusal")
		}, func(struct{}) {})
		h.app.lock()
	})
	h.waitFor("Press Enter to unlock")
	close(release)
	h.app.pending.Wait()
	h.app.tv.QueueUpdate(func() { close(delivered) })
	<-delivered
	var dialog, focused bool
	h.read(func([]tcell.SimCell, int) {
		dialog = h.app.hasDialog()
		focused = h.app.tv.GetFocus() == h.app.splashMid
	})
	if dialog {
		t.Fatal("a dialog opened over the lock screen")
	}
	if !focused {
		t.Fatal("the lock screen lost the keyboard")
	}
	h.notShown("late refusal")
}

func TestEjectNeedsTheTypedHostName(t *testing.T) {
	f := clusterFake()
	f.cluster.MasterHostID, f.cluster.HostID = "h2", "h2"
	h := start(t, f, nil)
	h.screenNumber(3)
	h.waitFor("node1")
	h.down(2)
	h.enter()
	h.waitFor("Type its name")
	h.tab(1)
	h.typeText("nope")
	h.enter()
	h.waitFor("did not match")
	h.noCalls(f, "ClusterSubmit")
	h.enter()
	h.key(tcell.KeyBackspace2, 4)
	h.typeText("node1")
	h.enter()
	h.waitCalls(f, "ClusterSubmit", 1)
	if got := f.called("ClusterSubmit")[0].(string); !strings.HasPrefix(got, "/cluster/members/h1/eject ") || !strings.Contains(got, "confirmation:node1") {
		t.Fatalf("eject request %q", got)
	}
}

func TestAddHostCreatesTheOffer(t *testing.T) {
	f := clusterFake()
	h := start(t, f, nil)
	h.screenNumber(3)
	h.waitFor("node1")
	h.enter()
	h.waitFor("Add a host to this cluster")
	h.typeText("h9")
	h.enter()
	h.waitFor("Offer ready")
	h.waitFor("Show the line")
	if got := f.called("ClusterInvite"); len(got) != 1 || got[0] != "h9" {
		t.Fatalf("invite calls %v", got)
	}
}

func TestJoinSubmitsTheDecodedOffer(t *testing.T) {
	f := newFake()
	f.cluster = ClusterStatus{HostID: "h9"}
	h := start(t, f, nil)
	h.screenNumber(3)
	h.waitFor("not in a cluster")
	h.down(1)
	h.enter()
	h.waitFor("Paste the line")
	h.typeText("not an offer")
	h.enter()
	h.waitFor("not valid")
	h.noCalls(f, "ClusterSubmit")
	h.enter()
	h.key(tcell.KeyBackspace2, len("not an offer"))
	line := offerToken(ClusterOffer{MasterURL: "https://192.0.2.10:9443", ClusterCAPEM: "PEM", Invitation: "inv-1", ExpiresAt: time.Unix(0, 0).UTC()})
	h.typeText(line)
	h.enter()
	h.waitCalls(f, "ClusterSubmit", 1)
	got := f.called("ClusterSubmit")[0].(string)
	if !strings.HasPrefix(got, "/cluster/join-invitation ") || !strings.Contains(got, "invitation:inv-1") || !strings.Contains(got, "master_url:https://192.0.2.10:9443") {
		t.Fatalf("join request %q", got)
	}
}

func TestOfferLineRoundTrips(t *testing.T) {
	want := ClusterOffer{MasterURL: "https://192.0.2.10:9443", ClusterCAPEM: "-----BEGIN-----", Invitation: "inv", ExpiresAt: time.Date(2026, 10, 27, 1, 2, 3, 0, time.UTC)}
	line := offerToken(want)
	if !strings.HasPrefix(line, "nex-offer:") {
		t.Fatalf("line %q", line)
	}
	for _, text := range []string{line, "nex cluster join " + line} {
		got, err := decodeOffer(text)
		if err != nil || got.Invitation != want.Invitation || got.MasterURL != want.MasterURL || !got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Fatalf("decode %q: %+v %v", text, got, err)
		}
	}
	if _, err := decodeOffer("nex-offer:%%%"); err == nil {
		t.Fatal("garbage decoded")
	}
}

func updatesFake() *fakeAPI {
	f := newFake()
	f.updates = UpdateStatus{
		Channel: "stable", Phase: "staged", BaseURL: "https://updates.example.test",
		Slots: []Slot{{Role: "booted", Label: "0.4.1", Sequence: 1}, {Role: "staged", Label: "0.4.2", Sequence: 2}, {Role: "previous", Label: "0.4.0", Sequence: 0}},
	}
	f.vms = []VM{{ID: "a", Name: "a", State: "running"}, {ID: "b", Name: "b", State: "running"}, {ID: "c", Name: "c", State: "shut off"}}
	return f
}

func TestRebootIntoUpdateNeedsVMConsent(t *testing.T) {
	f := updatesFake()
	h := start(t, f, nil)
	h.screenNumber(4)
	h.waitFor("0.4.2 is downloaded")
	h.down(1)
	h.enter()
	h.waitFor("Shut down 2 running VMs first")
	h.tab(1)
	h.enter() // Reboot without ticking the box
	h.waitFor("Tick the box")
	h.noCalls(f, "UpdateStep")
	h.enter() // OK
	h.waitGone("Tick the box")
	// Focus is back on the Reboot button: go to the box, tick it, and go back.
	h.key(tcell.KeyBacktab, 1)
	h.typeText(" ")
	h.tab(1)
	h.enter()
	h.waitCalls(f, "UpdateStep", 1)
	if got := f.called("UpdateStep")[0]; got != "activate  vms=shutdown seq=2" {
		t.Fatalf("activate call %q", got)
	}
	h.waitFor("Rebooting")
}

func TestRebootIntoUpdateWithoutVMsAsksNothingMore(t *testing.T) {
	f := updatesFake()
	f.vms = nil
	h := start(t, f, nil)
	h.screenNumber(4)
	h.waitFor("0.4.2 is downloaded")
	h.down(1)
	h.enter()
	h.waitFor("No virtual machines are running")
	h.enter()
	h.waitCalls(f, "UpdateStep", 1)
	if got := f.called("UpdateStep")[0]; got != "activate  vms=refuse seq=2" {
		t.Fatalf("activate call %q", got)
	}
}

func TestStageAndCheckAndRollback(t *testing.T) {
	f := updatesFake()
	f.updates.Phase = "idle"
	f.updates.Slots = []Slot{{Role: "booted", Label: "0.4.1", Sequence: 1}, {Role: "previous", Label: "0.4.0"}}
	f.updates.Available = &Available{Label: "0.4.2"}
	f.vms = nil
	h := start(t, f, nil)
	h.screenNumber(4)
	h.waitFor("Update available")
	h.enter() // Check for updates
	h.waitCalls(f, "UpdateCheck", 1)
	h.waitGone("Waiting for Nex Core")
	h.down(1)
	h.enter() // Download and stage
	h.waitCalls(f, "UpdateStep", 1)
	h.waitFor("Done.")
	h.enter()
	if got := f.called("UpdateStep")[0]; got != "apply stage_only vms= seq=0" {
		t.Fatalf("stage call %q", got)
	}
	h.waitGone("Done.")
	h.down(1)
	h.enter() // Roll back
	h.waitFor("previous release, 0.4.0")
	h.enter()
	h.waitCalls(f, "UpdateStep", 2)
	if got := f.called("UpdateStep")[1]; got != "rollback  vms=refuse seq=0" {
		t.Fatalf("rollback call %q", got)
	}
}

func TestDevelopmentChannelAsksToConfirm(t *testing.T) {
	f := updatesFake()
	f.updates.Slots = []Slot{{Role: "booted", Label: "0.4.1"}}
	f.updates.Phase = "idle"
	h := start(t, f, nil)
	h.screenNumber(4)
	h.waitFor("Up to date")
	h.down(1)
	h.enter()
	h.waitFor("Stable gets tested releases")
	h.enter() // open the list
	h.waitFor("Development")
	h.down(1)
	h.enter()
	h.tab(1)
	h.enter() // Change
	h.waitFor("pre-releases")
	h.noCalls(f, "UpdateChannel")
	h.enter()
	h.waitCalls(f, "UpdateChannel", 1)
	if got := f.called("UpdateChannel")[0]; got != "dev https://updates.example.test" {
		t.Fatalf("channel call %q", got)
	}
}

func TestNetworkApplyShowsTheRollbackCountdown(t *testing.T) {
	f := newFake()
	f.netAfter["stage"] = NetStatus{Stage: "staged", OperationID: "chg", WindowSeconds: 600}
	f.netAfter["apply"] = NetStatus{Stage: "applied", OperationID: "chg", SecondsRemaining: 120, WindowSeconds: 600}
	h := start(t, f, nil)
	h.screenNumber(5)
	h.waitFor("Change management address")
	h.down(1)
	h.enter()
	h.waitFor("goes back to it by itself")
	h.tab(4)
	h.enter() // Review
	h.waitFor("You have 10:00 after applying")
	h.enter() // Apply now
	h.waitCalls(f, "NetworkStep", 2)
	h.waitFor("rolls back by itself in 2:00")
	h.waitFor("log in over SSH to the new address")
	h.notShown("web page")
	steps := f.called("NetworkStep")
	stage, apply := steps[0].(NetRequest), steps[1].(NetRequest)
	if stage.Action != "stage" || apply.Action != "apply" || stage.RequestID == "" || stage.RequestID != apply.RequestID || apply.ChangeID != stage.RequestID || apply.Confirmation != "lab1" {
		t.Fatalf("steps %+v %+v", stage, apply)
	}
	if stage.Spec == nil || stage.Spec.Mode != "dhcp" {
		t.Fatalf("stage spec %+v", stage.Spec)
	}
	h.enter() // close the notice to read the screen under it
	h.waitFor("Rolls back by itself in")
}

func TestNetworkConfirmShowsCoresRefusal(t *testing.T) {
	f := newFake()
	f.net = NetStatus{Stage: "applied", OperationID: "chg", SecondsRemaining: 300}
	f.setErr("NetworkStep confirm", &APIError{Status: 409, Message: "the new address has not been reached from another machine yet"})
	h := start(t, f, nil)
	h.screenNumber(5)
	h.waitFor("Confirm the change")
	h.down(2)
	h.enter()
	h.waitFor("from another machine")
	h.enter()
	h.waitFor("has not been reached from another machine yet")
	step := f.called("NetworkStep")[0].(NetRequest)
	if step.Action != "confirm" || step.RequestID != "chg" || step.ChangeID != "chg" {
		t.Fatalf("confirm step %+v", step)
	}
}

func TestStaticAddressNeedsAddressAndGateway(t *testing.T) {
	f := newFake()
	f.host.Management = Management{Mode: "dhcp"}
	h := start(t, f, nil)
	h.screenNumber(5)
	h.waitFor("Change management address")
	h.down(1)
	h.enter()
	h.waitFor("goes back to it by itself")
	h.enter() // open the mode list
	h.waitFor("Static")
	h.down(1)
	h.enter() // Static
	h.tab(4)
	h.enter()
	h.waitFor("needs the address")
	h.noCalls(f, "NetworkStep")
}

func TestManagementMovesToTheChosenInterface(t *testing.T) {
	f := newFake()
	f.net = NetStatus{Stage: "none",
		Current: &NetSpec{Interfaces: []NICSpec{{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true}}},
		NICs:    []NetNIC{{Name: "nex0", MAC: "52:54:00:00:00:01", State: "down"}, {Name: "enp3s0", MAC: "52:54:00:00:00:02", State: "up"}}}
	f.netAfter["stage"] = NetStatus{Stage: "staged", OperationID: "chg", WindowSeconds: 600}
	h := start(t, f, nil)
	h.screenNumber(5)
	h.waitFor("Change management address")
	h.down(1)
	h.enter()
	h.waitFor("Choosing another interface")
	h.waitFor("nex0  52:54:00:00:00:01  down")
	h.enter() // open the interface list
	h.waitFor("enp3s0  52:54:00:00:00:02  up")
	h.down(1)
	h.enter() // enp3s0
	h.tab(5)
	h.enter() // Review
	h.waitFor("This host will use DHCP on enp3s0")
	stage := f.called("NetworkStep")[0].(NetRequest)
	if stage.Action != "stage" || stage.Spec == nil || stage.Spec.Interface != "enp3s0" || stage.Spec.Mode != "dhcp" {
		t.Fatalf("stage %+v %+v", stage, stage.Spec)
	}
}

// A configured card the host no longer lists is kept by default, so an address-only edit never
// moves management to whichever card happens to be listed first.
func TestManagementKeepsAMissingCardUnlessOneIsChosen(t *testing.T) {
	f := newFake()
	f.net = NetStatus{Stage: "none",
		Current: &NetSpec{Interfaces: []NICSpec{{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true}}},
		NICs:    []NetNIC{{Name: "enp3s0", MAC: "52:54:00:00:00:01", State: "up"}}}
	f.netAfter["stage"] = NetStatus{Stage: "staged", OperationID: "chg", WindowSeconds: 600}
	h := start(t, f, nil)
	h.screenNumber(5)
	h.waitFor("Change management address")
	h.down(1)
	h.enter()
	h.waitFor("Keep nex0")
	h.tab(5)
	h.enter() // Review
	h.waitFor("This host will use DHCP.")
	if stage := f.called("NetworkStep")[0].(NetRequest); stage.Spec == nil || stage.Spec.Interface != "" {
		t.Fatalf("stage %+v", stage.Spec)
	}
}

func TestHostnameChange(t *testing.T) {
	f := newFake()
	f.setErr("SetHostname", &APIError{Status: 409, Message: "rename refused while a cluster has other hosts"})
	h := start(t, f, nil)
	h.screenNumber(5)
	h.waitFor("Change hostname")
	h.enter()
	h.waitFor("Lower-case letters")
	h.key(tcell.KeyBackspace2, 4)
	h.typeText("edge")
	h.enter()
	h.waitFor("rename refused while a cluster has other hosts")
	if got := f.called("SetHostname"); len(got) != 1 || got[0] != "edge" {
		t.Fatalf("hostname calls %v", got)
	}
}

func TestPasswordFieldsAreMaskedAndMustMatch(t *testing.T) {
	f := newFake()
	h := start(t, f, nil)
	h.screenNumber(6)
	h.waitFor("Change the root password")
	h.down(2)
	h.enter()
	h.waitFor("Current password")
	h.typeText("hunter2")
	h.tab(1)
	h.typeText("abc")
	h.tab(1)
	h.typeText("abd")
	h.waitFor("*******")
	h.notShown("hunter2")
	h.notShown("abc")
	h.enter()
	h.waitFor("do not match")
	h.noCalls(f, "ChangePassword")
	h.enter()
	h.key(tcell.KeyBackspace2, 1)
	h.typeText("c")
	h.enter()
	h.waitCalls(f, "ChangePassword", 1)
	if got := f.called("ChangePassword")[0]; got != "hunter2/abc" {
		t.Fatalf("password call %v", got)
	}
}

func TestSSHOffFromSSHAsksToConfirmDisconnect(t *testing.T) {
	f := newFake()
	h := start(t, f, func(o *Options) { o.ViaSSH = true })
	h.screenNumber(6)
	h.waitFor("Turn SSH off")
	h.down(3)
	h.enter()
	h.waitFor("ends this session")
	h.noCalls(f, "SetSSH")
	h.enter()
	h.waitCalls(f, "SetSSH", 1)
	if got := f.called("SetSSH")[0]; got != "enabled=false via=true confirm=true" {
		t.Fatalf("ssh call %v", got)
	}
}

func TestHostPowerRefusedWhenVMsRunWithoutConsent(t *testing.T) {
	f := updatesFake()
	h := start(t, f, nil)
	h.screenNumber(6)
	h.waitFor("Shut down")
	h.down(1)
	h.enter()
	h.waitFor("Shut down 2 running VMs first")
	h.tab(1)
	h.enter()
	h.waitFor("Tick the box")
	h.noCalls(f, "HostPower")
}

func TestHostPowerOffersToResumeInterruptedShutdown(t *testing.T) {
	f := newFake()
	f.setErr("HostPower", refusal(409, "", []byte(`{"error":"another host power request is already in progress","pending_request":{"request_id":"original-power","action":"poweroff","running_vms":"shutdown"}}`)))
	h := start(t, f, nil)
	h.screenNumber(6)
	h.waitFor("Reboot")
	h.enter()
	h.waitFor("Reboot this host")
	h.enter()
	h.waitFor("Resume shutdown")
	h.waitFor("gracefully shutting down running VMs")
	h.waitCalls(f, "HostPower", 1)
	if got := f.called("HostPower")[0].(HostPower); got.RequestID == "original-power" || got.Action != "reboot" {
		t.Fatalf("initial request = %+v", got)
	}
	f.setErr("HostPower", nil)
	h.enter()
	h.waitCalls(f, "HostPower", 2)
	if got := f.called("HostPower")[1]; got != (HostPower{RequestID: "original-power", Action: "poweroff", RunningVMs: "shutdown"}) {
		t.Fatalf("resumed request = %+v", got)
	}
}

func TestLogsOpenScrollableViewOfTheChosenUnit(t *testing.T) {
	f := newFake()
	h := start(t, f, nil)
	h.screenNumber(6)
	h.waitFor("View logs")
	h.down(4)
	h.enter()
	h.waitFor("Choose which part")
	h.tab(1)
	h.enter() // Show
	h.waitFor("line two of the log")
	if got := f.called("Logs"); len(got) != 1 || got[0] != "nex-core-local 200" {
		t.Fatalf("log calls %v", got)
	}
	h.waitFor("Esc to go back")
	h.esc()
	h.waitGone("line two of the log")
}

func TestClientSpeaksToCoreOverTheSocket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "core.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/local/v1/console/unlock", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Password string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Password != "ok" {
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"error":"slow down","retry_after_seconds":30}`))
			return
		}
		_, _ = w.Write([]byte(`{"unlocked":true}`))
	})
	mux.HandleFunc("POST /api/local/v1/host/power", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		_, _ = w.Write([]byte(`{"error":"running VMs","running_vms":[{"id":"a"},{"id":"b"}]}`))
	})
	mux.HandleFunc("POST /api/local/v1/root-password", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("GET /api/local/v1/logs", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"unit":"` + r.URL.Query().Get("unit") + `","lines":["x"]}`))
	})
	go func() { _ = http.Serve(l, mux) }()
	defer l.Close()

	c := NewClient(sock)
	ctx := context.Background()
	var apiErr *APIError
	if err := c.Unlock(ctx, "no"); !asAPIError(err, &apiErr) || apiErr.Status != 429 || apiErr.RetryAfter != 30 || apiErr.Message != "slow down" {
		t.Fatalf("unlock refusal %+v %v", apiErr, err)
	}
	if err := c.Unlock(ctx, "ok"); err != nil {
		t.Fatal(err)
	}
	if err := c.HostPower(ctx, HostPower{RequestID: "nex-1", Action: "reboot", RunningVMs: "refuse"}); !asAPIError(err, &apiErr) || apiErr.RunningVMs != 2 {
		t.Fatalf("power refusal %+v %v", apiErr, err)
	}
	if err := c.ChangePassword(ctx, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if lines, err := c.Logs(ctx, "libvirtd", 5); err != nil || len(lines) != 1 {
		t.Fatalf("logs %v %v", lines, err)
	}

	gone := NewClient(filepath.Join(t.TempDir(), "none.sock"))
	if _, err := gone.Host(ctx); err == nil || !strings.Contains(err.Error(), "Nex Core is not running") {
		t.Fatalf("unreachable error %v", err)
	}
}

func asAPIError(err error, target **APIError) bool {
	e, ok := err.(*APIError)
	if ok {
		*target = e
	}
	return ok
}

func TestNumberKeysSwitchScreensFromAnywhere(t *testing.T) {
	f := vmFake()
	h := start(t, f, nil)
	h.screenNumber(2)
	h.waitFor("Controller appliance") // the VM table has the keyboard
	h.typeText("4")
	h.waitFor("Check for updates")
	h.typeText("6")
	h.waitFor("Change the root password")
	h.typeText("3")
	h.waitFor("Add a host to this cluster")
}

func TestPausedVMCountsAsRunningForConsent(t *testing.T) {
	f := updatesFake()
	f.vms = []VM{{ID: "a", Name: "a", State: "paused"}, {ID: "b", Name: "b", State: "in shutdown"}, {ID: "c", Name: "c", State: "shut off"}}
	h := start(t, f, nil)
	h.screenNumber(6)
	h.waitFor("Shut down")
	h.down(1)
	h.enter()
	h.waitFor("Shut down 2 running VMs first")
	h.tab(1)
	h.enter()
	h.waitFor("Tick the box")
	h.noCalls(f, "HostPower")
}

func TestEjectWithDuplicateHostnamesSendsTheRecordedHostname(t *testing.T) {
	f := clusterFake()
	f.cluster.HostID, f.cluster.MasterHostID = "h1", "h1"
	f.cluster.Members = []ClusterMember{
		{HostID: "h1", Hostname: "node", Status: "online"},
		{HostID: "h2", Hostname: "twin", Status: "online"},
		{HostID: "h3", Hostname: "twin", Status: "online"},
	}
	h := start(t, f, nil)
	h.screenNumber(3)
	h.waitFor("twin")
	h.down(2)
	h.enter()
	h.waitFor("Type its name")
	h.tab(1)
	h.typeText("h2") // twins are told apart by host ID
	h.enter()
	h.waitCalls(f, "ClusterSubmit", 1)
	if got := f.called("ClusterSubmit")[0].(string); !strings.HasPrefix(got, "/cluster/members/h2/eject ") || !strings.Contains(got, "confirmation:twin") {
		t.Fatalf("eject request %q", got)
	}
}

func TestClusterScreenWithoutAnEnrolledHost(t *testing.T) {
	f := clusterFake()
	f.setErr("Cluster", &APIError{Status: 409, Message: "enroll this Core before reading its cluster"})
	h := start(t, f, nil)
	h.screenNumber(3)
	h.waitFor("not part of a cluster yet")
	h.notShown("Could not read")
	h.notShown("Add a host to this cluster")
	h.notShown("Join a cluster")

	// Once Core can answer, the cluster and its actions appear.
	f.setErr("Cluster", nil)
	h.typeText("2")
	h.typeText("3")
	h.waitFor("node1")
	h.waitFor("Promote this host")
}

func TestClusterScreenReadErrorKeepsOnlyActionsThatNeedNoClusterData(t *testing.T) {
	f := clusterFake()
	f.setErr("Cluster", &APIError{Status: 503, Message: "cluster state unavailable"})
	h := start(t, f, nil)
	h.screenNumber(3)
	h.waitFor("cluster state unavailable")
	h.waitFor("Join a cluster")
	h.waitFor("Add a host to this cluster")
	h.notShown("Eject a host")
	h.notShown("Change the cluster master")
	h.notShown("Promote this host")
}
func TestNetworkStatusPreservesBondAndIPv6ForReview(t *testing.T) {
	var status NetStatus
	raw := `{"stage":"staged","spec":{"interfaces":[{"name":"bond0","bond_id":"bond-1","bridge_mac":"52:54:00:00:00:01","mac":"02:00:00:00:00:01","mode":"dhcp","management":true,"ipv6_address":"2001:db8::10/64"}]}}`
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		t.Fatal(err)
	}
	nic := managementNIC(status.Spec)
	if nic == nil || nic.IPv6Address != "2001:db8::10/64" {
		t.Fatalf("missing identity/address: %+v", nic)
	}
	if text := describeSpec(status.Spec); !strings.Contains(text, "DHCP") || !strings.Contains(text, "2001:db8::10/64") {
		t.Fatalf("review omits address: %s", text)
	}
}

func TestClusterRecoveryActionRequiresPendingJoin(t *testing.T) {
	a := &App{}
	has := func() bool {
		for _, action := range a.clusterActions(true) {
			if action.label == "Refresh pending join invitation" {
				return true
			}
		}
		return false
	}
	if has() {
		t.Fatal("recovery shown without a pending join")
	}
	a.cluster.status.Join = &ClusterProgress{OperationID: "join-1", Stage: "joined", Status: "needs_attention"}
	if has() {
		t.Fatal("ordinary pending join offered retained-bond recovery")
	}
	a.cluster.status.JoinRetainedBonds = true
	if !has() {
		t.Fatal("pending recovery action is missing")
	}
	a.cluster.status.Join.Status = "succeeded"
	if has() {
		t.Fatal("completed join offered recovery")
	}
}

func TestClusterJoinNeedsAttentionShowsError(t *testing.T) {
	var status ClusterStatus
	raw := `{"host_id":"h1","cluster_id":"c1","cluster_name":"lab","master_host_id":"h1","members":[{"host_id":"h1","hostname":"node1","status":"online"}],"join":{"operation_id":"join-1","stage":"joined","status":"needs_attention","error":"cluster master did not answer"}}`
	if err := json.Unmarshal([]byte(raw), &status); err != nil {
		t.Fatal(err)
	}
	if status.Join == nil || status.Join.Error != "cluster master did not answer" {
		t.Fatalf("join error not plumbed: %+v", status.Join)
	}
	text := renderCluster(palette8, status)
	if !strings.Contains(text, "Join: ") || !strings.Contains(text, "needs_attention") || !strings.Contains(text, "joined") {
		t.Fatalf("join status omitted: %s", text)
	}
	if !strings.Contains(text, "cluster master did not answer") {
		t.Fatalf("join error omitted: %s", text)
	}
}

func TestKernelMessageVTRestore(t *testing.T) {
	var calls [][2]byte
	closed := false
	restore := setKernelMessageVT(func(arg *[2]byte) syscall.Errno {
		calls = append(calls, *arg)
		if arg[0] == 17 {
			arg[0] = 3
		}
		return 0
	}, func() { closed = true })
	if closed {
		t.Fatal("closed the VT before restoring the redirect")
	}
	restore()
	if !closed || !slices.Equal(calls, [][2]byte{{17, 0}, {11, 12}, {11, 3}}) {
		t.Fatalf("ioctl calls = %v, closed = %v", calls, closed)
	}
}

func TestKernelMessageVTAccessDenied(t *testing.T) {
	calls := 0
	closed := false
	restore := setKernelMessageVT(func(*[2]byte) syscall.Errno {
		calls++
		return syscall.EPERM
	}, func() { closed = true })
	restore()
	if !closed || calls != 1 {
		t.Fatalf("ioctl calls = %d, closed = %v", calls, closed)
	}
}

func (h *harness) dialogFocus(d *dialog, item, button int) {
	h.t.Helper()
	h.eventually(func() bool {
		var gotItem, gotButton int
		h.read(func(_ []tcell.SimCell, _ int) { gotItem, gotButton = d.form.GetFocusedItemIndex() })
		return gotItem == item && gotButton == button
	}, "dialog focus item %d button %d", item, button)
}

func TestDialogArrowButtonsWrapWithoutActivating(t *testing.T) {
	h := start(t, newFake(), nil)
	var d *dialog
	var pressed string
	h.read(func(_ []tcell.SimCell, _ int) {
		d = h.app.open(dialogSpec{title: "Actions", buttons: []buttonSpec{
			{label: "First", run: func(values) { pressed = "first" }},
			{label: "Second", run: func(values) { pressed = "second" }},
			cancelButton("Cancel"),
		}})
	})
	h.dialogFocus(d, -1, 0)
	h.key(tcell.KeyLeft, 1)
	h.dialogFocus(d, -1, 2)
	h.key(tcell.KeyRight, 1)
	h.dialogFocus(d, -1, 0)
	h.key(tcell.KeyRight, 1)
	h.dialogFocus(d, -1, 1)
	h.read(func(_ []tcell.SimCell, _ int) {
		if d.closed || pressed != "" {
			t.Error("arrow navigation activated a button")
		}
	})
	h.enter()
	h.eventually(func() bool {
		var done bool
		h.read(func(_ []tcell.SimCell, _ int) { done = d.closed && pressed == "second" })
		return done
	}, "second button to activate on Enter")
}

func TestDialogArrowsPreserveFieldsAndStackedFocus(t *testing.T) {
	h := start(t, newFake(), nil)
	var d *dialog
	h.read(func(_ []tcell.SimCell, _ int) {
		d = h.app.open(dialogSpec{title: "Fields", fields: []fieldSpec{
			{label: "Text", value: "ac"},
			{label: "Password", value: "ac", mask: true},
			{label: "Choice", options: []string{"One", "Two"}},
		}, buttons: []buttonSpec{{label: "Save"}, cancelButton("Cancel")}})
	})
	h.dialogFocus(d, 0, -1)
	h.key(tcell.KeyLeft, 1)
	h.typeText("b")
	h.eventually(func() bool {
		var text string
		h.read(func(_ []tcell.SimCell, _ int) { text = d.form.GetFormItem(0).(*tview.InputField).GetText() })
		return text == "abc"
	}, "text field cursor editing")
	h.tab(1)
	h.dialogFocus(d, 1, -1)
	h.key(tcell.KeyLeft, 1)
	h.typeText("b")
	h.eventually(func() bool {
		var text string
		h.read(func(_ []tcell.SimCell, _ int) { text = d.form.GetFormItem(1).(*tview.InputField).GetText() })
		return text == "abc"
	}, "password field cursor editing")
	h.tab(1)
	h.dialogFocus(d, 2, -1)
	h.enter()
	h.eventually(func() bool {
		var open bool
		h.read(func(_ []tcell.SimCell, _ int) { open = d.form.GetFormItem(2).(*tview.DropDown).IsOpen() })
		return open
	}, "dropdown to open")
	h.key(tcell.KeyRight, 1)
	h.esc()
	h.eventually(func() bool {
		var open, closed bool
		h.read(func(_ []tcell.SimCell, _ int) {
			open = d.form.GetFormItem(2).(*tview.DropDown).IsOpen()
			closed = d.closed
		})
		return !open && !closed
	}, "Escape to close only the dropdown")
	h.enter()
	h.eventually(func() bool {
		var open bool
		h.read(func(_ []tcell.SimCell, _ int) { open = d.form.GetFormItem(2).(*tview.DropDown).IsOpen() })
		return open
	}, "dropdown to reopen")
	h.down(1)
	h.enter()
	h.eventually(func() bool {
		var choice string
		h.read(func(_ []tcell.SimCell, _ int) { _, choice = d.form.GetFormItem(2).(*tview.DropDown).GetCurrentOption() })
		return choice == "Two"
	}, "dropdown selection after arrow navigation")
	h.tab(1)
	h.dialogFocus(d, -1, 0)
	h.key(tcell.KeyRight, 1)
	h.dialogFocus(d, -1, 1)
	var top *dialog
	h.read(func(_ []tcell.SimCell, _ int) { top = h.app.message("Above", "Nested dialog") })
	h.dialogFocus(top, -1, 0)
	h.esc()
	h.dialogFocus(d, -1, 1)
	h.key(tcell.KeyLeft, 1)
	h.dialogFocus(d, -1, 0)
	h.key(tcell.KeyBacktab, 1)
	h.dialogFocus(d, 2, -1)
	h.esc()
	h.eventually(func() bool {
		var closed bool
		h.read(func(_ []tcell.SimCell, _ int) { closed = d.closed })
		return closed
	}, "Escape to close the dialog")
}

func TestDialogClearsBackgroundBehindSpacer(t *testing.T) {
	h := start(t, vmFake(), nil)
	h.screenNumber(2)
	h.waitFor("webserver")
	var d *dialog
	h.read(func(_ []tcell.SimCell, _ int) { d = h.app.message("Overlay", "Overlay marker") })
	h.waitFor("Overlay marker")
	h.read(func(cells []tcell.SimCell, width int) {
		x, y, w, height := d.text.GetRect()
		for col := x; col < x+w; col++ {
			cell := cells[(y+height)*width+col]
			if len(cell.Runes) > 0 && cell.Runes[0] != ' ' {
				t.Errorf("background character %q visible through dialog spacer", cell.Runes[0])
			}
		}
	})
}

func TestBulkShutdownConfirmationAndCancellation(t *testing.T) {
	f := vmFake()
	f.vms = append(f.vms, VM{ID: "paused", Name: "paused", State: "paused", ClusterManaged: true})
	h := start(t, f, nil)
	h.screenNumber(2)
	h.waitFor("Shut down all")
	h.down(5)
	h.enter()
	h.waitFor("1 eligible virtual machines")
	h.waitFor("3 skipped")
	h.waitFor("Controller appliance is included")
	h.waitFor("management")
	h.key(tcell.KeyEscape, 1)
	h.noCalls(f, "BulkPower")
	h.enter()
	h.waitFor("controller: included")
	h.enter() // Review the last page before confirming.
	h.waitFor("paused: skipped")
	h.waitFor("Controller appliance is included")
	h.enter()
	h.waitCalls(f, "BulkPower", 1)
	req := f.called("BulkPower")[0].(BulkPowerRequest)
	if req.Action != "shutdown" || len(req.VMIDs) != 1 || req.VMIDs[0] != "vm-appliance" || req.RequestID == "" {
		t.Fatalf("bulk request = %+v", req)
	}
	h.waitFor("results 1-1 of 1")
}

func TestBulkEligibility(t *testing.T) {
	for _, tt := range []struct {
		vm       VM
		action   string
		eligible bool
	}{
		{VM{State: "shut off", ClusterManaged: true}, "start", true},
		{VM{State: "running", ClusterManaged: true}, "shutdown", true},
		{VM{State: "paused", ClusterManaged: true}, "start", false},
		{VM{State: "unknown", ClusterManaged: true}, "shutdown", false},
		{VM{State: "running", Managed: true}, "shutdown", false},
		{VM{State: "running"}, "shutdown", false},
	} {
		if got := bulkVMReason(tt.vm, tt.action) == ""; got != tt.eligible {
			t.Fatalf("%+v %s eligible = %v", tt.vm, tt.action, got)
		}
	}
}

func TestBulkDialogsKeepControlsVisibleAndScrollLongText(t *testing.T) {
	h := start(t, newFake(), nil)
	h.sim.SetSize(60, 16)
	long := strings.Repeat("long virtual machine name ", 8)
	vms := []VM{
		{ID: "a", Name: long + "first", State: "shut off", ClusterManaged: true},
		{ID: "b", Name: long + "second", State: "shut off", ClusterManaged: true},
		{ID: "c", Name: long + "review-end", State: "shut off", ClusterManaged: true},
		{ID: "d", Name: "next-page", State: "shut off", ClusterManaged: true},
	}
	h.read(func(_ []tcell.SimCell, _ int) {
		h.app.bulkVMReview("Start all", "start", vms, []string{"a", "b", "c", "d"}, false, 0, 0)
	})
	h.waitFor("Buttons: PgUp/PgDn scroll text")
	h.waitFor("Next")
	h.key(tcell.KeyPgDn, 20)
	h.waitFor("review-end")
	h.waitFor("Next")
	h.key(tcell.KeyPgUp, 20)
	h.waitFor("Only this host")
	h.enter()
	h.waitFor("next-page")
	h.esc()
	h.waitGone("next-page")

	op := BulkPower{RequestID: "request", Action: "start", Items: []BulkPowerItem{
		{Name: long + "first", Status: "failed", Error: strings.Repeat("error detail ", 12), OperationID: "op-first"},
		{Name: long + "second", Status: "failed", Error: strings.Repeat("error detail ", 12), OperationID: "op-second"},
		{Name: long + "result-end", Status: "failed", Error: strings.Repeat("error detail ", 12), OperationID: "op-last"},
		{Name: "result-next", Status: "succeeded"},
	}}
	h.read(func(_ []tcell.SimCell, _ int) { h.app.bulkPowerResults("Results", op, 0) })
	h.waitFor("Buttons: PgUp/PgDn scroll text")
	h.waitFor("Next")
	h.key(tcell.KeyPgDn, 30)
	h.waitFor("op-last")
	h.waitFor("Next")
	h.enter()
	h.waitFor("result-next")
}

func TestBulkProgressPollErrorRemainsScrollable(t *testing.T) {
	f := newFake()
	f.setErr("BulkPowerStatus", errors.New(strings.Repeat("poll error detail ", 20)+"poll-error-end"))
	h := start(t, f, nil)
	h.sim.SetSize(60, 16)
	h.read(func(_ []tcell.SimCell, _ int) {
		h.app.followBulkPower("Progress", BulkPower{RequestID: "request", Status: "running"})
	})
	h.waitCalls(f, "BulkPowerStatus", 1)
	h.waitFor("Buttons: PgUp/PgDn scroll text")
	h.waitFor("Could not read progress")
	h.waitFor("Hide")
	h.key(tcell.KeyPgDn, 30)
	h.waitFor("poll-error-end")
	h.waitFor("Retrying;")
	h.waitFor("Hide")
	h.enter()
	h.waitGone("Retrying;")
}
