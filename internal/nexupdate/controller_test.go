// SPDX-License-Identifier: AGPL-3.0-only
package nexupdate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/vmhost"
)

// fakeAppliance stands in for the vmhost engine: it records what the swap was asked and answers as told.
type fakeAppliance struct {
	mu       sync.Mutex
	requests []vmhost.SwapRequest
	err      error
	gate     chan struct{} // when set, a swap waits for it (or for its context) before answering
}

func (f *fakeAppliance) SwapAppliance(ctx context.Context, req vmhost.SwapRequest) (vmhost.Operation, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	gate, err := f.gate, f.err
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return vmhost.Operation{}, ctx.Err()
		}
	}
	return vmhost.Operation{ID: req.RequestID, Kind: "swap", Status: "completed"}, err
}

func controllerRig(t *testing.T) (*rig, *fakeAppliance, Component) {
	t.Helper()
	r, comp, _ := payloadRig(t)
	fake := &fakeAppliance{}
	r.cfg.Appliance = fake
	r.cfg.ControllerProbe = func(context.Context, string) error { return nil }
	r.restart()
	r.pub.release(2, "v2", true)
	return r, fake, comp
}

func (r *rig) applyController(id string) (Operation, bool, error) {
	return r.apply(id, func(q *ApplyRequest) { q.Scope = "controller" })
}

func TestControllerScopeHandsTheVerifiedImageToTheSwapAndLeavesTheHostAlone(t *testing.T) {
	r, fake, comp := controllerRig(t)
	if _, _, err := r.applyController("req-ctl-0001"); err != nil {
		t.Fatal(err)
	}
	op := r.wait()
	if op.Kind != "controller" || op.Phase != PhaseCommitted || op.Error != nil || op.Sequence != 2 {
		t.Fatalf("%+v", op)
	}
	if len(fake.requests) != 1 {
		t.Fatalf("swap calls: %d", len(fake.requests))
	}
	got := fake.requests[0]
	if got.RequestID != "req-ctl-0001" || got.Sequence != 2 || got.SHA256 != comp.SHA256 || got.Deadline != controllerDeadline {
		t.Fatalf("swap request: %+v", got)
	}
	if want := filepath.Join(r.cfg.PayloadDir, comp.SHA256, "controller.qcow2"); got.Source != want {
		t.Fatalf("component staged at %s, want %s", got.Source, want)
	}
	if _, err := os.Stat(got.Source); err != nil {
		t.Fatal(err)
	}
	if st := r.status(); st.Phase != PhaseIdle || st.Failure != nil {
		t.Fatalf("a Controller swap must not move the host's image lifecycle: %+v", st)
	}
	if _, replayed, err := r.applyController("req-ctl-0001"); err != nil || !replayed || len(fake.requests) != 1 {
		t.Fatalf("replay: %v %v %d", replayed, err, len(fake.requests))
	}
}

func TestControllerScopeReportsTheSwapsRefusalCode(t *testing.T) {
	r, fake, _ := controllerRig(t)
	fake.err = &vmhost.SwapError{Code: vmhost.SwapRolledBack, Message: "the new Controller image did not become ready"}
	if _, _, err := r.applyController("req-ctl-0002"); err != nil {
		t.Fatal(err)
	}
	op := r.wait()
	if op.Error == nil || op.Error.Code != "controller_rolled_back" || op.Phase != "failed" {
		t.Fatalf("%+v", op)
	}
	if st := r.status(); st.Phase != PhaseIdle {
		t.Fatalf("host phase %s", st.Phase)
	}
}

func TestControllerScopeRefusals(t *testing.T) {
	// No appliance engine on this host.
	r := newRig(t)
	r.pub.release(2, "v2", true)
	_, _, err := r.applyController("req-ctl-0003")
	wantCode(t, err, "scope_unavailable")

	// A swap has no activation step.
	r, _, _ = controllerRig(t)
	_, _, err = r.apply("req-ctl-0004", func(q *ApplyRequest) { q.Scope, q.Activate = "controller", "reboot" })
	wantCode(t, err, "invalid_request")

	// A release without a Controller image.
	r = newRig(t)
	r.cfg.Appliance, r.cfg.ControllerProbe = &fakeAppliance{}, func(context.Context, string) error { return nil }
	r.restart()
	r.pub.release(2, "v2", true)
	if _, _, err = r.applyController("req-ctl-0005"); err != nil {
		t.Fatal(err)
	}
	if op := r.wait(); op.Error == nil || op.Error.Code != "no_controller_image" {
		t.Fatalf("%+v", op)
	}
}

// An interrupted swap is resumed by repeating its request_id; the vmhost journal of that ID is keyed by the
// release it started with, so a channel that moved in between must not change the release it goes on with.
func TestControllerSwapResumesWithTheSequenceItStartedWith(t *testing.T) {
	r, fake, _ := controllerRig(t)
	fake.gate = make(chan struct{})
	if _, _, err := r.applyController("req-ctl-0006"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		fake.mu.Lock()
		n := len(fake.requests)
		fake.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the swap never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.restart() // the interrupted swap: the first engine is closed while the appliance is mid-swap
	fake.mu.Lock()
	fake.gate = nil
	fake.mu.Unlock()
	r.pub.serial++
	r.pub.release(3, "v3", true) // the channel moves on
	if _, _, err := r.applyController("req-ctl-0006"); err != nil {
		t.Fatal(err)
	}
	if op := r.wait(); op.Error != nil || op.Phase != PhaseCommitted || op.Sequence != 2 {
		t.Fatalf("%+v", op)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.requests) != 2 || fake.requests[1].Sequence != 2 || fake.requests[1].SHA256 != fake.requests[0].SHA256 {
		t.Fatalf("the resumed swap asked for %+v after %+v", fake.requests[1:], fake.requests[:1])
	}
}

func TestCheckReportsControllerWhenCoreAlreadyCurrent(t *testing.T) {
	r, comp, _ := payloadRig(t)
	r.cfg.ControllerImage = func() string { return strings.Repeat("a", 64) }
	r.restart()
	r.pub.release(1, "base", true)
	st, err := r.eng.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Available != nil {
		t.Fatal("Core should already be current")
	}
	if st.Controller == nil || st.Controller.Status != "update_available" || st.Controller.Available == nil || st.Controller.Available.SHA256 != comp.SHA256 || st.Controller.CheckedAt == nil {
		t.Fatalf("Controller metadata lost when Core is current: %+v", st.Controller)
	}
	r.restart()
	persisted, err := ReadStatus(r.cfg)
	if err != nil || persisted.Controller == nil || persisted.Controller.Status != "update_available" || persisted.Controller.Available.SHA256 != comp.SHA256 {
		t.Fatalf("replacement inventory: %+v, %v", persisted.Controller, err)
	}
	// The same Core record reflects a completed swap, and then a rollback, without another check.
	r.cfg.ControllerImage = func() string { return comp.SHA256 }
	r.restart()
	if got := r.status().Controller.Status; got != "up_to_date" {
		t.Fatal(got)
	}
	r.cfg.ControllerImage = func() string { return strings.Repeat("b", 64) }
	r.restart()
	if got := r.status().Controller.Status; got != "update_available" {
		t.Fatal(got)
	}
}

func TestControllerFreshnessChecksDigestInsteadOfReleaseSequence(t *testing.T) {
	r, comp, _ := payloadRig(t)
	r.cfg.ControllerImage = func() string { return comp.SHA256 }
	r.restart()
	r.pub.release(2, "v2", true)
	st, err := r.eng.Check(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Available == nil || st.Controller.Status != "up_to_date" || st.Controller.Available.Label != "v2" {
		t.Fatalf("same Controller component, newer Core: %+v", st.Controller)
	}
}

func TestControllerFreshnessFailureAndExpiryAreUnknown(t *testing.T) {
	r, comp, _ := payloadRig(t)
	r.cfg.ControllerImage = func() string { return comp.SHA256 }
	r.restart()
	r.pub.release(2, "v2", true)
	if _, err := r.eng.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.status().Controller.Status; got != "up_to_date" {
		t.Fatal(got)
	}
	r.advance(time.Minute)
	if err := os.Remove(filepath.Join(r.pub.dir, "stable", "channel.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.eng.Check(context.Background()); err == nil {
		t.Fatal("missing metadata accepted")
	}
	r.restart()
	if got := r.status().Controller; got.Status != "unknown" || got.Available != nil {
		t.Fatalf("failed check left current status: %+v", got)
	}
	r.pub.release(2, "v2", true)
	if _, err := r.eng.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.advance(15 * 24 * time.Hour)
	if got := r.status().Controller; got.Status != "unknown" || got.CheckedAt == nil {
		t.Fatalf("expired channel shown current: %+v", got)
	}
}

func TestControllerFreshnessUnknownIdentityAndMissingImage(t *testing.T) {
	r, comp, _ := payloadRig(t)
	current := ""
	r.cfg.ControllerImage = func() string { return current }
	r.restart()
	if got := r.status().Controller; got.Status != "unknown" || got.CheckedAt != nil {
		t.Fatalf("unchecked: %+v", got)
	}
	r.pub.release(2, "v2", true)
	if _, err := r.eng.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "not-a-digest"} {
		current = bad
		if got := r.status().Controller; got.Status != "unknown" || got.CurrentSHA256 != "" || got.Available.SHA256 != comp.SHA256 {
			t.Fatalf("unknown identity: %+v", got)
		}
	}
	r.advance(time.Minute)
	r.pub.serial++
	r.pub.manifest = nil
	r.pub.release(3, "v3", true)
	if _, err := r.eng.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.status().Controller; got.Status != "no_image" || got.Available.Label != "v3" || got.Available.SHA256 != "" {
		t.Fatalf("missing image: %+v", got)
	}
}

func TestControllerFreshnessBelongsToTheCheckedSource(t *testing.T) {
	r, base, _ := settingsRig(t)
	r.cfg.ControllerImage = func() string { return strings.Repeat("a", 64) }
	r.restart()
	r.pub.release(2, "v2", true)
	if _, err := r.eng.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.status().Controller.Status; got != "no_image" {
		t.Fatal(got)
	}
	// An externally edited source must not reuse the previous source's result either.
	*base = "https://another.example.test"
	if got := r.status().Controller; got.Status != "unknown" || got.Available != nil {
		t.Fatalf("another source: %+v", got)
	}
	if _, err := r.eng.UpdateSettings(context.Background(), Settings{BaseURL: *base, Channel: "dev"}); err != nil {
		t.Fatal(err)
	}
	r.restart()
	if got := r.status().Controller; got.Status != "unknown" || got.CheckedAt != nil {
		t.Fatalf("channel change: %+v", got)
	}
}

func TestOfflineImportDoesNotClaimTheOnlineChannelIsCurrent(t *testing.T) {
	r, comp, _ := payloadRig(t)
	r.cfg.ControllerImage = func() string { return comp.SHA256 }
	r.restart()
	r.pub.release(2, "v2", true)
	r.bundle("spring", t0.Add(180*24*time.Hour))
	r.src.down = true
	if _, _, err := r.importFrom("req-import-freshness", "inbox/spring", nil); err != nil {
		t.Fatal(err)
	}
	if op := r.wait(); op.Error != nil {
		t.Fatal(op.Error)
	}
	if got := r.status().Controller; got.Status != "unknown" || got.CheckedAt != nil {
		t.Fatalf("offline bundle claimed online freshness: %+v", got)
	}
}

type unreadableControllerBoot struct{ Platform }

func (unreadableControllerBoot) Booted(context.Context) (Booted, error) {
	return Booted{}, os.ErrNotExist
}

func TestFailedCheckReconciliationInvalidatesControllerFreshness(t *testing.T) {
	r, comp, _ := payloadRig(t)
	r.cfg.ControllerImage = func() string { return comp.SHA256 }
	r.restart()
	r.pub.release(2, "v2", true)
	if _, err := r.eng.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.cfg.Platform = unreadableControllerBoot{r.cfg.Platform}
	r.restart()
	if _, err := r.eng.Check(context.Background()); err == nil {
		t.Fatal("failed boot inspection accepted")
	}
	got, err := ReadStatus(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got.Controller.Status != "unknown" {
		t.Fatalf("failed check retained green: %+v", got.Controller)
	}
}
