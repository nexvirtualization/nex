// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// appsMoveLab installs one application on the master's simulated cluster, deployed and running.
func appsMoveLab(t *testing.T, settings *protocol.AppSettings) (*Store, *fakeCluster, protocol.Application) {
	t.Helper()
	master, f := appsLab(t)
	if settings.Storage[0].Target != protocol.AppStorageHost {
		writeAppliedClusterStorage(t, master, labSharedStorage(t))
	}
	if r := ExecuteApps(context.Background(), master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	return master, f, appsRecord(t, master).Applications[0]
}

// appsCopies replaces the volume copy between hosts; fail, when set, decides each copy's outcome.
func appsCopies(t *testing.T, fail func(n int) error) *[]string {
	t.Helper()
	var mu sync.Mutex
	copies := []string{}
	restore := appsCopyVolume
	appsCopyVolume = func(_ context.Context, _ *Store, from, to, volume string, _ *atomic.Int64) error {
		mu.Lock()
		copies = append(copies, from+">"+to+":"+volume)
		n := len(copies)
		mu.Unlock()
		if fail != nil {
			return fail(n)
		}
		return nil
	}
	t.Cleanup(func() { appsCopyVolume = restore })
	return &copies
}

func appsMoveCommand(id string, app protocol.Application, to string) protocol.Command {
	return appsCommand(id, protocol.AppMoveKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: app.Revision, HostID: to})
}

// appsPassUntil runs passes until the application's record satisfies done; copies run beside them.
func appsPassUntil(t *testing.T, s *Store, f *fakeCluster, done func(protocol.Application) bool) protocol.Application {
	t.Helper()
	const stallTimeout = 30 * time.Second
	const testBudget = 2 * time.Minute
	generation := appsRecord(t, s).Generation
	start := time.Now()
	deadline := start.Add(stallTimeout)
	for {
		appsPass(context.Background(), s, f)
		record := appsRecord(t, s)
		app := record.Applications[0]
		if done(app) {
			return app
		}
		now := time.Now()
		// Each recorded step can wait on durable writes and member replies.
		if record.Generation != generation {
			generation = record.Generation
			deadline = now.Add(stallTimeout)
		}
		if now.After(deadline) || now.Sub(start) >= testBudget {
			seen := appsPrevious()
			t.Fatalf("move did not finish at %+v: app error %q, cluster detail %q", app.Move, seen.Apps[app.ID].Error, seen.Detail)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func removedVolumes(f *fakeCluster, host string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, ask := range f.asks[host] {
		if ask.RemoveVolumes != "" {
			out = append(out, ask.RemoveVolumes)
		}
	}
	return out
}

func moved(a protocol.Application) bool { return a.Move == nil }

// Data on a share is not copied: the application stops, is pinned to the new host and starts there.
func TestAppsMoveShareOnlyRestartsOnTheNewHost(t *testing.T) {
	settings := appsSettings("Notes")
	settings.Storage[0].Target = "repo-1"
	master, f, app := appsMoveLab(t, settings)
	copies := appsCopies(t, nil)
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	got := appsPassUntil(t, master, f, moved)
	stack := app.StackName()
	if len(*copies) != 0 || !f.saw("stack rm "+stack) || !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) || !strings.Contains(f.deployed[stack], "node.labels.nex.host == member-1") {
		t.Fatalf("copies %v, hosts %v, deployed:\n%s", *copies, got.Settings.HostIDs, f.deployed[stack])
	}
	if removedVolumes(f, "master-1") != nil || removedVolumes(f, "member-1") != nil {
		t.Fatal("removed volumes of an application whose data is on a share")
	}
	membership, _ := Membership(master)
	if status := appsReportFor(master, membership).Applications[0]; status.State != protocol.AppStateRunning || !slices.Equal(status.Hosts, []string{"member-1"}) {
		t.Fatalf("report = %+v", status)
	}
}

// Data on the old host is copied once no copy of the application runs there, checked, then removed
// from the old host after the application runs on the new one.
func TestAppsMoveCopiesLocalDataAfterItStops(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	copies := appsCopies(t, nil)
	stack := app.StackName()
	f.running["master-1"] = []string{stack} // its container is still stopping
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 2 {
		appsPass(context.Background(), master, f)
	}
	membership, _ := Membership(master)
	status := appsReportFor(master, membership).Applications[0]
	if len(*copies) != 0 || status.Application.Move.Phase != protocol.AppMoveStop || status.State != protocol.AppStateMoving || !strings.Contains(status.Error, "confirm the application stopped") {
		t.Fatalf("copied while it ran on the old host: %v %+v", *copies, status)
	}
	f.running["master-1"] = nil
	got := appsPassUntil(t, master, f, moved)
	if want := []string{"master-1>member-1:" + appspec.VolumeName(app.ID, "CONFIG")}; !slices.Equal(*copies, want) {
		t.Fatalf("copies = %v, want %v", *copies, want)
	}
	if !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) || got.DeployedRevision != got.Revision || !strings.Contains(f.deployed[stack], "node.labels.nex.host == member-1") {
		t.Fatalf("not running on the new host: %+v", got)
	}
	if !slices.Equal(removedVolumes(f, "master-1"), []string{stack + "-"}) || removedVolumes(f, "member-1") != nil {
		t.Fatalf("removed master %v member %v", removedVolumes(f, "master-1"), removedVolumes(f, "member-1"))
	}
}

func TestAppsMoveWaitsForSilentUnpinnedHostPastTimeout(t *testing.T) {
	settings := appsSettings("Notes")
	settings.HostIDs = nil
	settings.Storage[0].Target = "repo-1"
	master, f, app := appsMoveLab(t, settings)
	appsCopies(t, nil)
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	f.silent["master-1"] = true
	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Move.Since = time.Now().Add(-2 * appsMoveWait)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	got := appsRecord(t, master).Applications[0]
	if got.Move.Phase != protocol.AppMoveStop || got.Revision != app.Revision+1 || f.deployed[app.StackName()] != "" {
		t.Fatalf("restored placement without stop confirmation: %+v, deployed %q", got.Move, f.deployed[app.StackName()])
	}
	membership, _ := Membership(master)
	if status := appsReportFor(master, membership).Applications[0]; status.State != protocol.AppStateMoving || !strings.Contains(status.Error, "confirm the application stopped") {
		t.Fatalf("silent host not reported honestly: %+v", status)
	}
	f.silent["master-1"] = false
	appsPassUntil(t, master, f, moved)
}

// A master restart during the copy loses only the copy in flight: the record says where the move
// stands, and the new process copies again and finishes it.
func TestAppsMoveResumesAfterMasterRestart(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, stopped := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	restore := appsCopyVolume
	appsCopyVolume = func(ctx context.Context, _ *Store, _, _, _ string, _ *atomic.Int64) error {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			close(stopped)
			return ctx.Err()
		}
		return nil
	}
	t.Cleanup(func() { appsCopyVolume = restore })
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app = appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase == protocol.AppMoveCopy })
	membership, _ := Membership(master)
	appsMoveCopy(ctx, master, membership, app, appsHostVolumes(app))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("copy did not start before shutdown")
	}
	// A shutdown cancels the old process's work; its durable phase is retried on restart.
	cancel()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not cancel its copy")
	}
	appsSeen = appsObservation{}
	clear(appsRendered)
	got := appsPassUntil(t, master, f, moved)
	if calls.Load() != 2 || !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) || !slices.Equal(removedVolumes(f, "master-1"), []string{app.StackName() + "-"}) {
		t.Fatalf("copies %d, record %+v", calls.Load(), got)
	}
}

func TestAppsMoveCancelsCopyOnAuthorityLossAndResumes(t *testing.T) {
	for _, loss := range []string{"demotion", "freeze"} {
		t.Run(loss, func(t *testing.T) {
			master, f, app := appsMoveLab(t, appsSettings("Notes"))
			started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			defer releaseOnce.Do(func() { close(release) })
			var calls atomic.Int32
			restore := appsCopyVolume
			appsCopyVolume = func(ctx context.Context, _ *Store, _, _, _ string, _ *atomic.Int64) error {
				if calls.Add(1) == 1 {
					close(started)
					<-ctx.Done()
					close(cancelled)
					<-release // target cleanup has not finished yet
					return ctx.Err()
				}
				return nil
			}
			t.Cleanup(func() { appsCopyVolume = restore })
			if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
				t.Fatal(r)
			}
			appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase == protocol.AppMoveCopy && calls.Load() == 1 })
			<-started
			moveLoseAuthority(t, master, loss)
			select {
			case <-cancelled:
			case <-time.After(2 * time.Second):
				t.Fatal("copy survived loss of master authority")
			}
			appsPass(context.Background(), master, f)
			if got := appsRecord(t, master).Applications[0]; got.Move.Phase != protocol.AppMoveCopy {
				t.Fatalf("lost durable progress: %+v", got.Move)
			}
			moveRegainAuthority(t, master)
			for range 3 {
				appsPass(context.Background(), master, f)
			}
			if calls.Load() != 1 || removedVolumes(f, "member-1") != nil {
				t.Fatal("resumed or cleaned the target before its old writer exited")
			}
			releaseOnce.Do(func() { close(release) })
			appsPassUntil(t, master, f, moved)
			if calls.Load() != 2 || removedVolumes(f, "member-1") != nil {
				t.Fatalf("copies %d, target cleanup %v", calls.Load(), removedVolumes(f, "member-1"))
			}
		})
	}
}

func TestAppsMoveBoundsCopiesAndResumesQueuedMoves(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	const count = appsMoveCopyLimit + 3
	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications = nil
		for i := range count {
			next := app
			next.ID = fmt.Sprintf("11111111-1111-4111-8111-%012d", i)
			next.Settings.Name = fmt.Sprintf("Application %d", i)
			next.Move = &protocol.AppMove{From: "master-1", To: "member-1", Phase: protocol.AppMoveCopy, Since: time.Now().UTC()}
			a.Applications = append(a.Applications, next)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{}, count)
	release := make(chan struct{}, count)
	var active, peak, total atomic.Int32
	restore := appsCopyVolume
	appsCopyVolume = func(ctx context.Context, _ *Store, _, _, _ string, _ *atomic.Int64) error {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old && !peak.CompareAndSwap(old, n); old = peak.Load() {
		}
		total.Add(1)
		started <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	t.Cleanup(func() { appsCopyVolume = restore })
	apps := appsRecord(t, master).Applications
	membership, _ := Membership(master)
	for _, app := range apps {
		appsMoveCopy(ctx, master, membership, app, appsHostVolumes(app))
	}
	for range appsMoveCopyLimit {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("copy slots were not filled")
		}
	}
	appsMoveMu.Lock()
	running := 0
	for _, app := range apps {
		if job := appsMoveJobs[appsMoveKey{master, app.ID}]; job != nil && job.running {
			running++
		}
	}
	appsMoveMu.Unlock()
	if running != appsMoveCopyLimit || total.Load() != appsMoveCopyLimit {
		t.Fatalf("started %d copies (running=%d), limit %d", total.Load(), running, appsMoveCopyLimit)
	}
	for _, app := range appsRecord(t, master).Applications {
		if app.Move.Phase != protocol.AppMoveCopy {
			t.Fatalf("queued move lost: %+v", app.Move)
		}
	}
	for range count {
		release <- struct{}{}
	}
	// Each move takes four recorded steps; under the race detector on a loaded runner the five
	// moves can exceed a flat 30s deadline while still advancing generations. Extend the stall
	// timeout on progress, matching appsPassUntil.
	const stallTimeout = 30 * time.Second
	const testBudget = 2 * time.Minute
	generation := appsRecord(t, master).Generation
	copiesSeen := total.Load()
	start := time.Now()
	deadline := start.Add(stallTimeout)
	for {
		appsPass(ctx, master, f)
		record := appsRecord(t, master)
		if !slices.ContainsFunc(record.Applications, func(a protocol.Application) bool { return a.Moving() }) {
			if total.Load() != count || peak.Load() > appsMoveCopyLimit {
				t.Fatalf("copies %d peak %d", total.Load(), peak.Load())
			}
			return
		}
		now := time.Now()
		if cur := total.Load(); record.Generation != generation || cur != copiesSeen {
			generation, copiesSeen = record.Generation, cur
			deadline = now.Add(stallTimeout)
		}
		if now.After(deadline) || now.Sub(start) >= testBudget {
			t.Fatalf("queued copies did not resume (copies %d/%d, peak %d, generation %d)", total.Load(), count, peak.Load(), record.Generation)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A failed copy rolls the move back: the new host drops its partial copy and the application starts
// again on the old host, whose data was never touched.
func TestAppsMoveCopyFailureRestartsOnTheOldHost(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	appsCopies(t, func(int) error { return errors.New("connection reset") })
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	got := appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase == protocol.AppMoveFailed })
	stack := app.StackName()
	if !slices.Equal(got.Settings.HostIDs, []string{"master-1"}) || !strings.Contains(got.Move.Error, "connection reset") {
		t.Fatalf("record = %+v %+v", got, got.Move)
	}
	if removedVolumes(f, "master-1") != nil || !slices.Equal(removedVolumes(f, "member-1"), []string{stack + "-"}) {
		t.Fatalf("removed master %v member %v", removedVolumes(f, "master-1"), removedVolumes(f, "member-1"))
	}
	appsPass(context.Background(), master, f)
	if !strings.Contains(f.deployed[stack], "node.labels.nex.host == master-1") {
		t.Fatalf("not started again on the old host:\n%s", f.deployed[stack])
	}
	membership, _ := Membership(master)
	if status := appsReportFor(master, membership).Applications[0]; status.State != protocol.AppStateRunning || status.Application.Move.Phase != protocol.AppMoveFailed {
		t.Fatalf("report = %+v", status)
	}
	// The next change clears what the record says about the failed move.
	if r := ExecuteApps(context.Background(), master, appsCommand("stop", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop})); r.Status != "succeeded" || appsRecord(t, master).Applications[0].Move != nil {
		t.Fatalf("stop = %+v, move %+v", r, appsRecord(t, master).Applications[0].Move)
	}
}

func TestAppsMoveRetriesWhileThePreviousTargetWriterUnwinds(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	copies := appsCopies(t, func(n int) error {
		if n == 1 {
			return vmhost.ErrAppVolumeBusy
		}
		return nil
	})
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPassUntil(t, master, f, moved)
	if len(*copies) != 2 || removedVolumes(f, "member-1") != nil {
		t.Fatalf("busy copy was not safely retried: %v, target cleanup %v", *copies, removedVolumes(f, "member-1"))
	}
}

// A start that does not succeed in time is undone the same way, once the new host confirms the
// application stopped there.
func TestAppsMoveUndoesAStartThatFails(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	appsCopies(t, nil)
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase == protocol.AppMoveStart })
	f.failing["member-1"] = true
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	if got := appsRecord(t, master).Applications[0]; got.Move.Phase != protocol.AppMoveStart || got.DeployedRevision != got.Revision {
		t.Fatalf("gave up on a start before its time: %+v", got.Move)
	}
	restoreWait := appsMoveWait
	appsMoveWait = 0
	t.Cleanup(func() { appsMoveWait = restoreWait })
	f.silent["member-1"] = true
	undo := appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase == protocol.AppMoveUndo })
	if !strings.Contains(undo.Move.Error, "no such image") {
		t.Fatalf("undo reason = %q", undo.Move.Error)
	}
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	if got := appsRecord(t, master).Applications[0]; got.Move.Phase != protocol.AppMoveUndo || f.deployed[app.StackName()] != "" {
		t.Fatalf("started again before the new host confirmed it stopped: %+v", got.Move)
	}
	f.silent["member-1"] = false
	got := appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase == protocol.AppMoveFailed })
	if !slices.Equal(got.Settings.HostIDs, []string{"master-1"}) || removedVolumes(f, "master-1") != nil {
		t.Fatalf("record = %+v", got)
	}
}

// Moves are idempotent by operation, guarded by revision, refused for several copies, and nothing
// else changes the application while it moves.
func TestAppsMoveIsGuarded(t *testing.T) {
	ctx := context.Background()
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	appsCopies(t, nil)
	for name, c := range map[string]struct {
		cmd  protocol.Command
		want string
	}{
		"same host":  {appsMoveCommand("m-1", app, "master-1"), "already runs on that host"},
		"stale":      {appsMoveCommand("m-2", protocol.Application{ID: app.ID, Revision: app.Revision - 1}, "member-1"), "changed since"},
		"not a host": {appsMoveCommand("m-3", app, "nobody"), "not in this cluster"},
		"no host":    {appsMoveCommand("m-4", app, ""), "needs the host"},
	} {
		if r := ExecuteApps(ctx, master, c.cmd); r.Status != "failed" || !strings.Contains(r.Error, c.want) {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	move := appsMoveCommand("move", app, "member-1")
	if r := ExecuteApps(ctx, master, move); r.Status != "succeeded" {
		t.Fatal(r)
	}
	accepted := appsRecord(t, master).Applications[0]
	if r := ExecuteApps(ctx, master, move); r.Status != "succeeded" || !sameAppsJSON(appsRecord(t, master).Applications[0], accepted) {
		t.Fatalf("a retried move was applied again: %+v", r)
	}
	for name, cmd := range map[string]protocol.Command{
		"move":   appsMoveCommand("move-2", accepted, "member-1"),
		"power":  appsCommand("stop", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop}),
		"update": appsCommand("edit", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: accepted.Revision, Settings: appsSettings("Renamed")}),
		"remove": appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID}),
	} {
		if r := ExecuteApps(ctx, master, cmd); r.Status != "failed" || !strings.Contains(r.Error, "moving") {
			t.Fatalf("%s during the move: %+v", name, r)
		}
	}
	appsPassUntil(t, master, f, moved)
	if r := ExecuteApps(ctx, master, move); r.Status != "succeeded" || appsRecord(t, master).Applications[0].Move != nil {
		t.Fatal("a late retry moved the application again")
	}
	// Its data can only be read from the host it runs on while that host runs applications.
	if r := ExecuteApps(ctx, master, appsCommand("off", protocol.AppsHostKind, protocol.AppsCommand{HostID: "member-1", ExpectedGeneration: appsRecord(t, master).Generation})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if r := ExecuteApps(ctx, master, appsMoveCommand("move-back", appsRecord(t, master).Applications[0], "master-1")); r.Status != "failed" || !strings.Contains(r.Error, "switched off") {
		t.Fatalf("moved away from a switched-off host: %+v", r)
	}

	// Several copies are refused with a plain reason.
	scalable := "x-nex:\n  name: Web\n  summary: Web\n  category: productivity\n  scalable: true\nservices:\n  web:\n    image: example/web:1.0.0\n    ports: [\"8091:80\"]\n"
	if r := ExecuteApps(ctx, master, appsCommand("install-web", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: scalable, Settings: &protocol.AppSettings{Name: "Web", Copies: 2}})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	web := appsRecord(t, master).Applications[1]
	if r := ExecuteApps(ctx, master, appsMoveCommand("move-web", web, "member-1")); r.Status != "failed" || !strings.Contains(r.Error, "runs one copy") {
		t.Fatalf("moved a scalable application: %+v", r)
	}
}

// The master relays a volume from a member and accepts it only when what arrived is what was sent.
func TestAppsCopyVolumeRelaysAndChecksTheStream(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	src, dst := filepath.Join(t.TempDir(), "_data"), filepath.Join(t.TempDir(), "_data")
	for _, dir := range []string{src, dst} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "notes.txt"), []byte("kept"), 0600); err != nil {
		t.Fatal(err)
	}
	// Both hosts share this process's Docker: the volume the copy creates is the new host's.
	var mu sync.Mutex
	created := map[string]bool{}
	restore := vmhost.Docker
	vmhost.Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		switch name := args[len(args)-1]; {
		case args[0] == "volume" && args[1] == "create":
			created[name] = true
			return []byte(name), nil
		case args[0] == "volume" && args[1] == "inspect" && created[name]:
			return []byte("local " + dst), nil
		case args[0] == "volume" && args[1] == "inspect":
			return []byte("local " + src), nil
		}
		return nil, errors.New("unexpected docker " + strings.Join(args, " "))
	}
	t.Cleanup(func() { vmhost.Docker = restore })
	const volume = "nex-111111111111-config"
	if err := appsCopyVolume(ctx, master, "member-1", "master-1", volume, nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "notes.txt")); err != nil || string(b) != "kept" {
		t.Fatalf("copied %q %v", b, err)
	}
	// A source that fails sends no sum: the copy is refused, whatever arrived.
	clear(created)
	if err := os.RemoveAll(src); err != nil {
		t.Fatal(err)
	}
	if err := appsCopyVolume(ctx, master, "member-1", "master-1", volume, nil); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("accepted an incomplete copy: %v", err)
	}
}

func TestAppsVolumeTargetReportsAnExistingWriterAsRetryable(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	dir := filepath.Join(t.TempDir(), "_data")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const volume = "nex-111111111111-config"
	started := make(chan struct{}, 1)
	restore := vmhost.Docker
	vmhost.Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "volume" && args[1] == "create" {
			return []byte(volume), nil
		}
		if args[0] == "volume" && args[1] == "inspect" {
			select {
			case started <- struct{}{}:
			default:
			}
			return []byte("local " + dir), nil
		}
		return nil, fmt.Errorf("unexpected docker %v", args)
	}
	t.Cleanup(func() { vmhost.Docker = restore })
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	finished := make(chan error, 1)
	go func() {
		_, err := vmhost.WriteAppVolume(context.Background(), volume, r)
		finished <- err
	}()
	<-started
	if _, err := appsVolumeTarget(context.Background(), master, "member-1", volume, false, bytes.NewReader(nil)); !errors.Is(err, vmhost.ErrAppVolumeBusy) {
		t.Fatalf("busy target did not return a retryable refusal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "partial"), []byte("old writer"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := appsVolumeTarget(context.Background(), master, "member-1", volume, false, bytes.NewReader(nil)); !errors.Is(err, vmhost.ErrAppVolumeBusy) {
		t.Fatalf("busy target changed its refusal: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "partial")); err != nil || string(data) != "old writer" {
		t.Fatalf("conflicting writer cleaned the target: %q %v", data, err)
	}
	_ = w.CloseWithError(context.Canceled)
	if err := <-finished; !errors.Is(err, context.Canceled) {
		t.Fatalf("old writer did not cancel: %v", err)
	}
	var stream bytes.Buffer
	tw := tar.NewWriter(&stream)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := appsVolumeTarget(context.Background(), master, "member-1", volume, false, &stream); err != nil {
		t.Fatalf("target did not resume after old writer exited: %v", err)
	}
}

func moveLoseAuthority(t *testing.T, s *Store, loss string) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err == nil {
		if loss == "demotion" {
			state.Membership.MasterHostID = "member-1"
			state.Membership.Generation++
			for i := range state.Membership.Members {
				state.Membership.Members[i].Generation = state.Membership.Generation
			}
		} else {
			state.Transfer = &clusterTransferRecord{Frozen: true}
		}
		err = saveClusterPeer(s, state)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// moveRegainAuthority makes s master again, in a new tenure.
func moveRegainAuthority(t *testing.T, s *Store) {
	t.Helper()
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err == nil {
		state.Membership.MasterHostID = "master-1"
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
		state.Transfer = nil
		err = saveClusterPeer(s, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := repointClusterMembership(t.Context(), s, nil, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestAppsMovePhaseStopsMutatingAfterAuthorityLoss(t *testing.T) {
	for _, loss := range []string{"demotion", "freeze"} {
		for _, phase := range []string{"pass-stop", protocol.AppMoveStop, protocol.AppMoveClean, protocol.AppMoveUndo} {
			t.Run(loss+"/"+phase, func(t *testing.T) {
				master, f, app := appsMoveLab(t, appsSettings("Notes"))
				if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
					t.Fatal(r)
				}
				if phase != "pass-stop" {
					if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
						a.Applications[0].Move.Phase = phase
						if phase == protocol.AppMoveUndo {
							a.Applications[0].Settings.HostIDs = []string{"member-1"}
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				}
				app = appsRecord(t, master).Applications[0]
				if phase == protocol.AppMoveStop {
					app.Settings.HostIDs = nil // both hosts must confirm, until authority is lost
				}
				membership, _ := Membership(master)
				started, release := make(chan struct{}), make(chan struct{})
				var blockOnce sync.Once
				var calls atomic.Int32
				blocked := hostEnsurerFunc(func(ctx context.Context, s *Store, host string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
					calls.Add(1)
					blockOnce.Do(func() {
						close(started)
						<-release
					})
					return f.EnsureHost(ctx, s, host, req)
				})
				finished := make(chan struct{})
				go func() {
					defer close(finished)
					if phase == "pass-stop" {
						appsPass(context.Background(), master, blocked)
						return
					}
					requests := map[string]protocol.AppsHostRequest{"master-1": {Enabled: true}, "member-1": {Enabled: true}}
					seen := appsObservation{Apps: map[string]appsSeenApp{}}
					appsAdvanceMove(context.Background(), master, blocked, membership, app, []string{"master-1", "member-1"}, requests, &seen)
				}()
				select {
				case <-started:
				case <-time.After(2 * time.Second):
					t.Fatal("move never reached its slow host call")
				}
				moveLoseAuthority(t, master, loss)
				close(release)
				select {
				case <-finished:
				case <-time.After(2 * time.Second):
					t.Fatal("move did not return after its host call")
				}
				if removedVolumes(f, "master-1") != nil || removedVolumes(f, "member-1") != nil {
					t.Fatal("stale move removed data after authority loss")
				}
				if phase == "pass-stop" && f.saw("stack rm "+app.StackName()) {
					t.Fatal("stale pass stopped the application after authority loss")
				}
				if phase == protocol.AppMoveStop && calls.Load() != 1 {
					t.Fatal("stale stop continued asking other hosts after authority loss")
				}
				if got := appsRecord(t, master).Applications[0]; got.Move.Phase != app.Move.Phase {
					t.Fatalf("stale move advanced its record: %+v", got.Move)
				}
			})
		}
	}
}

func TestAppsMoveBusyCopiesDoNotStarveQueuedMoves(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	apps := make([]protocol.Application, appsMoveCopyLimit+1)
	for i := range apps {
		apps[i] = app
		apps[i].ID = fmt.Sprintf("%08d-1111-4111-8111-111111111111", i)
		apps[i].Settings.Name = fmt.Sprintf("Application %d", i)
		apps[i].Move = &protocol.AppMove{From: "master-1", To: "member-1", Phase: protocol.AppMoveCopy, Since: time.Now().UTC()}
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications = apps
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	busy := make(chan struct{}, appsMoveCopyLimit)
	release := make(chan struct{}, appsMoveCopyLimit)
	healthy := make(chan struct{}, 1)
	restore := appsCopyVolume
	appsCopyVolume = func(ctx context.Context, _ *Store, _, _, volume string, _ *atomic.Int64) error {
		if volume == appsHostVolumes(apps[len(apps)-1])[0] {
			healthy <- struct{}{}
			return nil
		}
		busy <- struct{}{}
		select {
		case <-release:
			return vmhost.ErrAppVolumeBusy
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	t.Cleanup(func() { appsCopyVolume = restore })
	membership, _ := Membership(master)
	for _, app := range apps[:appsMoveCopyLimit] {
		appsMoveCopy(ctx, master, membership, app, appsHostVolumes(app))
	}
	// Register the third durable move while both slots are occupied.
	appsMoveCopy(ctx, master, membership, apps[len(apps)-1], appsHostVolumes(apps[len(apps)-1]))
	for range appsMoveCopyLimit {
		<-busy
		release <- struct{}{}
	}
	appsMoveEventually(t, "busy copies to finish", func() bool {
		appsMoveMu.Lock()
		defer appsMoveMu.Unlock()
		for _, app := range apps[:appsMoveCopyLimit] {
			if !appsMoveJobs[appsMoveKey{master, app.ID}].finished {
				return false
			}
		}
		return true
	})
	for _, app := range apps {
		appsMoveCopy(ctx, master, membership, app, appsHostVolumes(app))
	}
	select {
	case <-healthy:
	case <-time.After(time.Second):
		t.Fatal("busy early applications starved a healthy queued move")
	}
	appsPassUntil(t, master, f, func(a protocol.Application) bool {
		all := appsRecord(t, master).Applications
		return all[len(all)-1].Move == nil
	})
}

func TestAppsMovePrunesOnlyResultsWhoseCopyPhaseHasAdvanced(t *testing.T) {
	master, _ := appsLab(t)
	since := time.Now().UTC()
	app := protocol.Application{ID: "app-1", Move: &protocol.AppMove{Phase: protocol.AppMoveCopy, Since: since}}
	current := appsMoveKey{master, app.ID}
	removed := appsMoveKey{master, "removed"}
	running := appsMoveKey{master, "running"}
	queued := appsMoveKey{master, "queued"}
	foreign := appsMoveKey{&Store{}, "foreign"}
	appsMoveMu.Lock()
	appsMoveJobs[current] = &appsMoveJob{since: since, finished: true}
	appsMoveJobs[removed] = &appsMoveJob{since: since, finished: true}
	appsMoveJobs[running] = &appsMoveJob{since: since, running: true}
	appsMoveJobs[queued] = &appsMoveJob{since: since}
	appsMoveJobs[foreign] = &appsMoveJob{since: since, finished: true}
	appsMoveMu.Unlock()
	apps := protocol.ClusterApps{Applications: []protocol.Application{app}}
	appsMovePrune(master, apps)
	appsMoveMu.Lock()
	keptCurrent, keptRunning, keptForeign := appsMoveJobs[current] != nil, appsMoveJobs[running] != nil, appsMoveJobs[foreign] != nil
	keptRemoved, keptQueued := appsMoveJobs[removed] != nil, appsMoveJobs[queued] != nil
	appsMoveMu.Unlock()
	if !keptCurrent || !keptRunning || !keptForeign || keptRemoved || keptQueued {
		t.Fatalf("pruned wrong jobs: current %t running %t foreign %t removed %t queued %t", keptCurrent, keptRunning, keptForeign, keptRemoved, keptQueued)
	}
	apps.Applications[0].Move.Phase = protocol.AppMoveStart
	appsMovePrune(master, apps)
	appsMoveMu.Lock()
	keptCurrent = appsMoveJobs[current] != nil
	appsMoveMu.Unlock()
	if keptCurrent {
		t.Fatal("retained a result after its durable copy phase advanced")
	}
}

func TestAppsMoveCancelsInFlightDestructiveCallsOnAuthorityLoss(t *testing.T) {
	for _, loss := range []string{"demotion", "freeze"} {
		for _, phase := range []string{protocol.AppMoveStop, protocol.AppMoveClean, protocol.AppMoveUndo} {
			t.Run(loss+"/"+phase, func(t *testing.T) {
				master, f, app := appsMoveLab(t, appsSettings("Notes"))
				if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
					t.Fatal(r)
				}
				if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
					a.Applications[0].Move.Phase = phase
					if phase == protocol.AppMoveUndo {
						a.Applications[0].Settings.HostIDs = []string{"member-1"}
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				app = appsRecord(t, master).Applications[0]
				membership, _ := Membership(master)
				started, release := make(chan context.Context, 1), make(chan struct{})
				var releaseOnce sync.Once
				defer releaseOnce.Do(func() { close(release) })
				hosts := HostEnsurer(hostEnsurerFunc(func(ctx context.Context, s *Store, host string, req protocol.AppsHostRequest) (protocol.AppsHostEngine, error) {
					if req.RemoveVolumes != "" {
						started <- ctx
						<-release
						if err := ctx.Err(); err != nil {
							return protocol.AppsHostEngine{}, err
						}
					}
					return f.EnsureHost(ctx, s, host, req)
				}))
				if phase == protocol.AppMoveStop {
					restore := appsDocker
					appsDocker = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
						if len(args) > 1 && args[0] == "stack" && args[1] == "rm" {
							started <- ctx
							<-release
							if err := ctx.Err(); err != nil {
								return nil, err
							}
						}
						return restore(ctx, stdin, args...)
					}
					t.Cleanup(func() { appsDocker = restore })
				}
				finished := make(chan struct{})
				go func() {
					defer close(finished)
					requests := map[string]protocol.AppsHostRequest{"master-1": {Enabled: true}, "member-1": {Enabled: true}}
					seen := appsObservation{Apps: map[string]appsSeenApp{}}
					appsAdvanceMove(context.Background(), master, hosts, membership, app, []string{"master-1", "member-1"}, requests, &seen)
				}()
				var callCtx context.Context
				select {
				case callCtx = <-started:
				case <-time.After(2 * time.Second):
					t.Fatal("move never reached its destructive call")
				}
				moveLoseAuthority(t, master, loss)
				select {
				case <-callCtx.Done():
				case <-time.After(time.Second):
					t.Error("in-flight destructive call retained its authority context")
				}
				releaseOnce.Do(func() { close(release) })
				select {
				case <-finished:
				case <-time.After(2 * time.Second):
					t.Fatal("move did not return after its destructive call")
				}
				if removedVolumes(f, "master-1") != nil || removedVolumes(f, "member-1") != nil || phase == protocol.AppMoveStop && f.saw("stack rm "+app.StackName()) {
					t.Fatal("destructive call executed after its master lost authority")
				}
				if got := appsRecord(t, master).Applications[0]; got.Move.Phase != phase {
					t.Fatalf("interrupted move lost its phase: %+v", got.Move)
				}
			})
		}
	}
}

func TestAppsMoveCancelsMemberCleanupHTTPOnAuthorityLoss(t *testing.T) {
	for _, phase := range []string{protocol.AppMoveClean, protocol.AppMoveUndo} {
		t.Run(phase, func(t *testing.T) {
			master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
			joinPeerMember(t, master, member)
			f := newFakeCluster(t)
			started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
			defer close(release)
			serveAppsPeer(t, master, member, func(peer http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != clusterAppsPath+"host" {
						peer.ServeHTTP(w, r)
						return
					}
					if _, err := AuthenticateClusterMaster(member, r); err != nil {
						http.Error(w, err.Error(), http.StatusUnauthorized)
						return
					}
					var req protocol.AppsHostRequest
					if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
						http.Error(w, err.Error(), http.StatusBadRequest)
						return
					}
					if req.RemoveVolumes != "" {
						close(started)
						select {
						case <-r.Context().Done():
							close(cancelled)
							return
						case <-release:
						}
					}
					_ = json.NewEncoder(w).Encode(protocol.AppsHostEngine{State: protocol.AppNodeReady})
				})
			})
			if r := ExecuteApps(context.Background(), master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings("Notes")})); r.Status != "succeeded" {
				t.Fatal(r)
			}
			if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
				app := &a.Applications[0]
				app.Move = &protocol.AppMove{From: "member-1", To: "master-1", Phase: phase, Since: time.Now().UTC()}
				if phase == protocol.AppMoveUndo {
					app.Move.From, app.Move.To = "master-1", "member-1"
					app.Settings.HostIDs = []string{"member-1"}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			app := appsRecord(t, master).Applications[0]
			membership, _ := Membership(master)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				requests := map[string]protocol.AppsHostRequest{"master-1": {Enabled: true}, "member-1": {Enabled: true}}
				seen := appsObservation{Apps: map[string]appsSeenApp{}}
				appsAdvanceMove(context.Background(), master, hostEnsurer{}, membership, app, []string{"master-1", "member-1"}, requests, &seen)
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("move never reached the member's cleanup request")
			}
			moveLoseAuthority(t, master, "freeze")
			select {
			case <-cancelled:
			case <-time.After(2 * time.Second):
				t.Error("the member's destructive HTTP request was not cancelled")
			}
			select {
			case <-finished:
			case <-time.After(2 * time.Second):
				t.Error("the old master kept waiting on its cancelled HTTP request")
			}
			if got := appsRecord(t, master).Applications[0]; got.Move.Phase != phase || removedVolumes(f, "member-1") != nil {
				t.Fatalf("interrupted cleanup lost progress: %+v", got.Move)
			}
		})
	}
}

func TestAppsMoveHardwareDestinationAdmission(t *testing.T) {
	for _, mode := range []string{"unmapped", protocol.AppHardwareDisallow, protocol.AppHardwareNone, protocol.AppHardwareDevices, "avoided", "network"} {
		t.Run(mode, func(t *testing.T) {
			s, f, app := appsMoveLab(t, appsSettings("Notes"))
			clusterPeerMu.Lock()
			state, err := loadClusterPeer(s)
			if err != nil {
				clusterPeerMu.Unlock()
				t.Fatal(err)
			}
			// The application's own devices are on its current host; the policy chooses for the destination.
			state.Membership.Apps.Applications[0].Settings.Hardware = []protocol.AppHardware{{Service: "web", HostID: "master-1", Devices: []protocol.VMDevice{{Address: "0000:02:00.0", VendorID: "1234", DeviceID: "5678"}}}}
			var hosts []protocol.HAApplicationHardwareHost
			if mode != "unmapped" {
				h := protocol.HAApplicationHardwareHost{HostID: "member-1", Mode: mode}
				if mode == protocol.AppHardwareDevices {
					h.Devices = []protocol.VMDevice{{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "5678"}}
				}
				if mode == "network" || mode == "avoided" {
					h.Mode = protocol.AppHardwareNone
				}
				hosts = append(hosts, h)
			}
			state.Membership.HA = &protocol.ClusterHA{Policies: []protocol.HAPolicy{{ID: "hardware", Name: "Hardware", Return: protocol.HAReturn{Mode: protocol.HAReturnStay}, Limits: protocol.HALimits{MaxActionsPerHour: 1}, ApplicationHardware: []protocol.HAApplicationHardware{{ApplicationID: app.ID, Service: "web", Hosts: hosts}}}}}
			if mode == "avoided" {
				state.Membership.HA.Policies[0].Placement.AvoidHostIDs = []string{"member-1"}
			}
			if mode == "network" {
				state.Membership.Apps.Applications[0].Settings.Networks = []protocol.AppNetwork{{NetworkID: protocol.AppMainLAN, Service: "web", Mode: protocol.AppNetworkStatic, Address: "192.0.2.50/24", Gateway: "192.0.2.1"}}
			}
			err = saveClusterPeer(s, state)
			clusterPeerMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if mode == "network" {
				installLAN(t, f)
			}
			before := appsRecord(t, s)
			cmd := appsMoveCommand("hardware-move", before.Applications[0], "member-1")
			// A destination the policy does not name runs the application without hardware.
			rejected := mode == protocol.AppHardwareDisallow || mode == "avoided" || mode == "network"
			for range 2 {
				result := ExecuteApps(context.Background(), s, cmd)
				if rejected {
					if result.Status != "failed" {
						t.Fatalf("invalid destination accepted: %+v", result)
					}
					if !sameAppsJSON(before, appsRecord(t, s)) {
						t.Fatal("refusal changed source or move record")
					}
				} else {
					if result.Status != "succeeded" {
						t.Fatal(result)
					}
					moved := appsRecord(t, s).Applications[0]
					if moved.Move == nil || moved.Move.To != "member-1" || !sameAppsJSON(moved.Settings, before.Applications[0].Settings) {
						t.Fatalf("invalid accepted move: %+v", moved)
					}
				}
			}
			if !rejected {
				moved := appsRecord(t, s).Applications[0]
				if err := appsMoveStep(context.Background(), s, "cluster-1", moved, protocol.AppMoveStart, "", false, []string{"member-1"}); err != nil {
					t.Fatal("accepted destination cannot start:", err)
				}
				pinned := appsRecord(t, s).Applications[0]
				if !slices.Equal(pinned.Settings.HostIDs, []string{"member-1"}) {
					t.Fatal("destination was not pinned")
				}
			}
		})
	}
}

// appsPrecopyCalls records the pre-copy's peer calls: "list host volume hashes", "delta
// from>to:volume compare live=… list=…" and "pull host".
type appsPrecopyCalls struct {
	mu    sync.Mutex
	calls []string
	pulls []string
}

func (c *appsPrecopyCalls) get() ([]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.calls), slices.Clone(c.pulls)
}

// appsPrecopy switches the pre-copy on: every host advertises it except those lacking it. A list
// names whether it carries hashes in its one entry's path; delta, when set, decides each delta
// copy's outcome.
func appsPrecopy(t *testing.T, lacking []string, delta func(compare string) error) *appsPrecopyCalls {
	t.Helper()
	c := &appsPrecopyCalls{}
	ready, list, copyDelta, pull := appsMovePrecopyReady, appsListVolume, appsCopyVolumeDelta, appsPullImages
	t.Cleanup(func() {
		appsMovePrecopyReady, appsListVolume, appsCopyVolumeDelta, appsPullImages = ready, list, copyDelta, pull
	})
	appsMovePrecopyReady = func(_ context.Context, _ *Store, membership protocol.ClusterMembership, hosts ...string) bool {
		if len(hosts) == 0 {
			for _, m := range membership.Members {
				hosts = append(hosts, m.HostID)
			}
		}
		return !slices.ContainsFunc(hosts, func(h string) bool { return slices.Contains(lacking, h) })
	}
	appsListVolume = func(_ context.Context, _ *Store, host, volume string, hashes bool) ([]protocol.AppVolumeEntry, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.calls = append(c.calls, fmt.Sprintf("list %s %s %v", host, volume, hashes))
		return []protocol.AppVolumeEntry{{Path: map[bool]string{false: "plain", true: "hashed"}[hashes]}}, nil
	}
	appsCopyVolumeDelta = func(_ context.Context, _ *Store, from, to, volume, compare string, list []protocol.AppVolumeEntry, live bool, done *atomic.Int64) error {
		c.mu.Lock()
		c.calls = append(c.calls, fmt.Sprintf("delta %s>%s:%s %s live=%v list=%s", from, to, volume, compare, live, list[0].Path))
		c.mu.Unlock()
		done.Add(1000)
		if delta != nil {
			return delta(compare)
		}
		return nil
	}
	appsPullImages = func(_ context.Context, _ *Store, host string, images []string) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.pulls = append(c.pulls, host)
		return errors.New("registry unreachable")
	}
	return c
}

// A running application's folders are copied to the new host while it still runs there; once it
// stops, only what changed is copied, compared by contents against the list taken after the
// pre-copy.
func TestAppsMovePrecopiesWhileRunningThenCatchesUp(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	stack, volume := app.StackName(), appspec.VolumeName(app.ID, "CONFIG")
	f.mu.Lock()
	f.running["master-1"] = []string{stack}
	f.mu.Unlock()
	var whileRunning atomic.Bool
	calls := appsPrecopy(t, nil, func(compare string) error {
		if compare == protocol.AppVolumeCompareMetadata {
			f.mu.Lock()
			whileRunning.Store(slices.Contains(f.running["master-1"], stack) && f.deployed[stack] != "")
			f.mu.Unlock()
		}
		return nil
	})
	copies := appsCopies(t, nil)
	f.mu.Lock()
	before := len(f.calls)
	f.mu.Unlock()
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if phase := appsRecord(t, master).Applications[0].Move.Phase; phase != protocol.AppMovePrecopy {
		t.Fatalf("first phase %q", phase)
	}
	// The move's revision is deployed only once it starts on the new host.
	redeployed := false
	notStarted := func(a protocol.Application) {
		if a.Move != nil && a.Move.Phase != protocol.AppMoveStart && a.Move.Phase != protocol.AppMoveClean {
			redeployed = redeployed || a.DeployedRevision != app.DeployedRevision
		}
	}
	stopping := appsPassUntil(t, master, f, func(a protocol.Application) bool {
		notStarted(a)
		return a.Move.Phase == protocol.AppMoveStop
	})
	if !stopping.Move.Seeded || stopping.Move.Error != "" || !whileRunning.Load() || f.saw("stack rm "+stack) {
		t.Fatalf("pre-copy: %+v, copied while running %v, stack removed %v", stopping.Move, whileRunning.Load(), f.saw("stack rm "+stack))
	}
	f.mu.Lock()
	during := slices.Clone(f.calls[before:])
	f.running["master-1"] = nil
	f.mu.Unlock()
	if slices.ContainsFunc(during, func(c string) bool {
		return strings.HasPrefix(c, "stack deploy") || strings.HasPrefix(c, "service update")
	}) {
		t.Fatalf("changed the running application while it copied ahead: %q", during)
	}
	got := appsPassUntil(t, master, f, func(a protocol.Application) bool {
		notStarted(a)
		return moved(a)
	})
	if redeployed {
		t.Fatal("deployed a new revision before the move started on the new host")
	}
	want := []string{
		"list member-1 " + volume + " false",
		"delta master-1>member-1:" + volume + " metadata live=true list=plain",
		"list member-1 " + volume + " true",
		"delta master-1>member-1:" + volume + " content live=false list=hashed",
	}
	if seen, pulls := calls.get(); !slices.Equal(seen, want) || !slices.Equal(pulls, []string{"member-1"}) || len(*copies) != 0 {
		t.Fatalf("calls %q, pulls %q, full copies %v", seen, pulls, *copies)
	}
	if !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) || !strings.Contains(f.deployed[stack], "node.labels.nex.host == member-1") {
		t.Fatalf("not running on the new host: %+v", got)
	}
}

// A failed pre-copy only costs its head start: the move still stops, copies and starts.
func TestAppsMovePrecopyFailureStillMoves(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	volume := appspec.VolumeName(app.ID, "CONFIG")
	calls := appsPrecopy(t, nil, func(compare string) error {
		if compare == protocol.AppVolumeCompareMetadata {
			return errors.New("connection reset")
		}
		return nil
	})
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	stopping := appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase != protocol.AppMovePrecopy })
	if stopping.Move.Phase != protocol.AppMoveStop || stopping.Move.Seeded || !strings.Contains(stopping.Move.Error, "Copying ahead") || !strings.Contains(stopping.Move.Error, "connection reset") {
		t.Fatalf("after a failed pre-copy: %+v", stopping.Move)
	}
	got := appsPassUntil(t, master, f, moved)
	seen, _ := calls.get()
	if !slices.Contains(seen, "delta master-1>member-1:"+volume+" content live=false list=hashed") || !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) || removedVolumes(f, "member-1") != nil {
		t.Fatalf("calls %q, record %+v, target cleanup %v", seen, got, removedVolumes(f, "member-1"))
	}
}

// A catch-up that fails, or whose folders differ afterwards, undoes the move as a failed copy does.
func TestAppsMoveCatchUpMismatchUndoes(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	appsPrecopy(t, nil, func(compare string) error {
		if compare == protocol.AppVolumeCompareContent {
			return errors.New("the folders differ after the copy")
		}
		return nil
	})
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	got := appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase == protocol.AppMoveFailed })
	stack := app.StackName()
	if !slices.Equal(got.Settings.HostIDs, []string{"master-1"}) || !strings.Contains(got.Move.Error, "the folders differ") {
		t.Fatalf("record = %+v %+v", got, got.Move)
	}
	if removedVolumes(f, "master-1") != nil || !slices.Equal(removedVolumes(f, "member-1"), []string{stack + "-"}) {
		t.Fatalf("removed master %v member %v", removedVolumes(f, "master-1"), removedVolumes(f, "member-1"))
	}
}

// A folder with too many files to compare is copied whole once the application stops, as before
// pre-copies, and the move is never undone for it.
func TestAppsMoveTooManyFilesCopiesEverything(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	volume := appspec.VolumeName(app.ID, "CONFIG")
	calls := appsPrecopy(t, nil, nil)
	copies := appsCopies(t, nil)
	listed := appsListVolume
	appsListVolume = func(ctx context.Context, s *Store, host, volume string, hashes bool) ([]protocol.AppVolumeEntry, error) {
		listed(ctx, s, host, volume, hashes)
		return nil, vmhost.ErrAppVolumeTooManyFiles
	}
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	stopping := appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase != protocol.AppMovePrecopy })
	if stopping.Move.Phase != protocol.AppMoveStop || stopping.Move.Seeded || !strings.Contains(stopping.Move.Error, "too many files") || !strings.Contains(stopping.Move.Error, "It copies everything after it stops.") {
		t.Fatalf("after a pre-copy of too many files: %+v", stopping.Move)
	}
	got := appsPassUntil(t, master, f, moved)
	seen, _ := calls.get()
	want := []string{"list member-1 " + volume + " false", "list member-1 " + volume + " true"}
	if !slices.Equal(seen, want) || !slices.Equal(*copies, []string{"master-1>member-1:" + volume}) {
		t.Fatalf("calls %q, full copies %v", seen, *copies)
	}
	if !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) || removedVolumes(f, "member-1") != nil {
		t.Fatalf("record %+v, target cleanup %v", got, removedVolumes(f, "member-1"))
	}
}

// A catch-up tried again lists the new host again: the attempt before may have changed it, and the
// new host refuses a list older than its files.
func TestAppsMoveCatchUpRetryListsAgain(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	volume := appspec.VolumeName(app.ID, "CONFIG")
	var catchUps atomic.Int32
	calls := appsPrecopy(t, nil, func(compare string) error {
		if compare == protocol.AppVolumeCompareContent && catchUps.Add(1) == 1 {
			return vmhost.ErrAppVolumeBusy
		}
		return nil
	})
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	got := appsPassUntil(t, master, f, moved)
	seen, _ := calls.get()
	list, catchUp := "list member-1 "+volume+" true", "delta master-1>member-1:"+volume+" content live=false list=hashed"
	want := []string{"list member-1 " + volume + " false", "delta master-1>member-1:" + volume + " metadata live=true list=plain", list, catchUp, list, catchUp}
	if !slices.Equal(seen, want) || !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) {
		t.Fatalf("calls %q, record %+v", seen, got)
	}
}

// A cluster with a host that lacks the pre-copy moves as before: stop, then a full copy.
func TestAppsMoveWithoutCapabilityCopiesAsBefore(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	calls := appsPrecopy(t, []string{"member-1"}, nil)
	copies := appsCopies(t, nil)
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPass(context.Background(), master, f)
	if got := appsRecord(t, master).Applications[0].Move; got.Phase != protocol.AppMoveStop || got.Seeded || got.Error != "" {
		t.Fatalf("after the first pass: %+v", got)
	}
	appsPassUntil(t, master, f, moved)
	seen, _ := calls.get()
	if want := []string{"master-1>member-1:" + appspec.VolumeName(app.ID, "CONFIG")}; len(seen) != 0 || !slices.Equal(*copies, want) {
		t.Fatalf("delta calls %q, full copies %v", seen, *copies)
	}
}

// A stopped application has no downtime to save, so its move starts by stopping.
func TestAppsMoveStoppedAppSkipsPrecopy(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	appsPrecopy(t, nil, nil)
	if r := ExecuteApps(context.Background(), master, appsCommand("stop", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPass(context.Background(), master, f)
	app = appsRecord(t, master).Applications[0]
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if phase := appsRecord(t, master).Applications[0].Move.Phase; phase != protocol.AppMoveStop {
		t.Fatalf("first phase %q", phase)
	}
}

// Writing the new host's folders while the application runs is safe only when it is pinned to the
// old host; one placed by Swarm alone stops first, even when it is seen running on one host.
func TestAppsMoveUnpinnedAppSkipsPrecopy(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	appsPrecopy(t, nil, nil)
	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Settings.HostIDs = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	appsPass(context.Background(), master, f)
	app = appsRecord(t, master).Applications[0]
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if move := appsRecord(t, master).Applications[0].Move; move.Phase != protocol.AppMoveStop || move.From != "master-1" {
		t.Fatalf("move = %+v", move)
	}
}

// At most one pre-copy runs at a time, and a catch-up, whose application is down, never waits
// behind one.
func TestAppsMoveCatchUpNeverWaitsBehindPreCopy(t *testing.T) {
	master, _, app := appsMoveLab(t, appsSettings("Notes"))
	phases := []string{protocol.AppMovePrecopy, protocol.AppMoveCopy, protocol.AppMovePrecopy}
	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications = nil
		for i, phase := range phases {
			next := app
			next.ID = fmt.Sprintf("11111111-1111-4111-8111-%012d", i)
			next.Settings.Name = fmt.Sprintf("Application %d", i)
			next.Move = &protocol.AppMove{From: "master-1", To: "member-1", Phase: phase, Since: time.Now().UTC()}
			a.Applications = append(a.Applications, next)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan string, 4), make(chan struct{})
	var precopies atomic.Int32
	appsPrecopy(t, nil, func(compare string) error {
		if compare == protocol.AppVolumeCompareMetadata {
			precopies.Add(1)
			started <- compare
			<-release
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	apps := appsRecord(t, master).Applications
	membership, _ := Membership(master)
	copyOf := func(i int) (bool, error) {
		return appsMoveCopy(ctx, master, membership, apps[i], appsHostVolumes(apps[i]))
	}
	copyOf(0)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the first pre-copy did not start")
	}
	copyOf(2)
	appsMoveEventually(t, "the catch-up to finish without waiting behind a pre-copy", func() bool {
		done, err := copyOf(1)
		if done && err != nil {
			t.Fatal(err)
		}
		return done
	})
	copyOf(2)
	appsMoveMu.Lock()
	secondPrecopyRunning := appsMoveJobs[appsMoveKey{master, apps[2].ID}].running
	appsMoveMu.Unlock()
	if secondPrecopyRunning || precopies.Load() != 1 {
		t.Fatalf("%d pre-copies ran at once (second running=%v)", precopies.Load(), secondPrecopyRunning)
	}
	close(release)
	appsMoveEventually(t, "the first pre-copy to finish", func() bool {
		done, err := copyOf(0)
		return done && err == nil
	})
	appsMoveEventually(t, "the second pre-copy to run after the first", func() bool {
		done, err := copyOf(2)
		return done && err == nil
	})
}

// The application keeps running during the pre-copy, but nothing else changes it.
func TestAppsMovePrecopyKeepsTheAppLocked(t *testing.T) {
	ctx := context.Background()
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	appsPrecopy(t, nil, func(compare string) error {
		if compare == protocol.AppVolumeCompareMetadata {
			close(started)
			<-release
		}
		return nil
	})
	if r := ExecuteApps(ctx, master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPass(ctx, master, f)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the pre-copy did not start")
	}
	accepted := appsRecord(t, master).Applications[0]
	if accepted.Move.Phase != protocol.AppMovePrecopy || f.deployed[app.StackName()] == "" {
		t.Fatalf("not running while it copies ahead: %+v", accepted.Move)
	}
	for name, cmd := range map[string]protocol.Command{
		"move":    appsMoveCommand("move-2", accepted, "member-1"),
		"start":   appsCommand("start", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStart}),
		"stop":    appsCommand("stop", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop}),
		"restart": appsCommand("restart", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerRestart}),
		"update":  appsCommand("edit", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: accepted.Revision, Settings: appsSettings("Renamed")}),
		"remove":  appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID}),
	} {
		if r := ExecuteApps(ctx, master, cmd); r.Status != "failed" || !strings.Contains(r.Error, "moving") {
			t.Fatalf("%s during the pre-copy: %+v", name, r)
		}
	}
	once.Do(func() { close(release) })
	appsPassUntil(t, master, f, moved)
}

// A recorded step asks for the next pass at once; a step that changed nothing does not.
func TestAppsMoveStepWakesTheNextPass(t *testing.T) {
	master, _, app := appsMoveLab(t, appsSettings("Notes"))
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	drain := func() bool {
		select {
		case <-appsWakeCh:
			return true
		default:
			return false
		}
	}
	drain()
	moving := appsRecord(t, master).Applications[0]
	if err := appsMoveStep(context.Background(), master, "cluster-1", moving, protocol.AppMoveStop, "", false, nil); err != nil || !drain() {
		t.Fatalf("step %v did not wake the next pass", err)
	}
	if err := appsMoveStep(context.Background(), master, "cluster-1", moving, protocol.AppMoveStop, "", false, nil); err != nil || drain() {
		t.Fatalf("an unchanged step %v woke a pass", err)
	}
}

// A move with nothing to copy has the new host pull the images before the application stops; a
// failed pull changes nothing.
func TestAppsMovePrePullsBeforeStopping(t *testing.T) {
	settings := appsSettings("Notes")
	settings.Storage[0].Target = "repo-1"
	master, f, app := appsMoveLab(t, settings)
	appsCopies(t, nil)
	stack := app.StackName()
	var mu sync.Mutex
	var pulls []string
	restore := appsPullImages
	t.Cleanup(func() { appsPullImages = restore })
	appsPullImages = func(_ context.Context, _ *Store, host string, images []string) error {
		f.mu.Lock()
		deployed := f.deployed[stack] != ""
		f.mu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		pulls = append(pulls, fmt.Sprintf("%s deployed=%v images=%d", host, deployed, len(images)))
		return errors.New("registry unreachable")
	}
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	got := appsPassUntil(t, master, f, moved)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(pulls, []string{"member-1 deployed=true images=1"}) || !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) {
		t.Fatalf("pulls %q, record %+v", pulls, got)
	}
}

// The pre-copy's image pull has its own bound: a pre-copy that finishes first neither cancels it nor
// waits for it.
func TestAppsMovePrecopyOutlivesItsPull(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	appsPrecopy(t, nil, nil)
	pulling, release, pulled := make(chan context.Context, 1), make(chan struct{}), make(chan error, 1)
	var once sync.Once
	defer once.Do(func() { close(release) })
	appsPullImages = func(ctx context.Context, _ *Store, _ string, _ []string) error {
		pulling <- ctx
		select {
		case <-release:
			pulled <- nil
		case <-ctx.Done():
			pulled <- ctx.Err()
		}
		return nil
	}
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	stopping := appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase != protocol.AppMovePrecopy })
	if !stopping.Move.Seeded {
		t.Fatalf("pre-copy: %+v", stopping.Move)
	}
	var ctx context.Context
	select {
	case ctx = <-pulling:
	case <-time.After(5 * time.Second):
		t.Fatal("the pull did not start")
	}
	time.Sleep(300 * time.Millisecond) // past the authority fence's first checks
	if ctx.Err() != nil {
		t.Fatalf("the pre-copy's end cancelled its pull: %v", ctx.Err())
	}
	once.Do(func() { close(release) })
	if err := <-pulled; err != nil {
		t.Fatalf("pull = %v", err)
	}
	appsPassUntil(t, master, f, moved)
}

// A master restart or loss of master authority during the pre-copy cancels it and keeps the move
// in precopy; the pre-copy then runs again from the start, and the catch-up compares against the
// list taken by that new run, never one from the cancelled run.
func TestAppsMovePrecopyCancelsOnAuthorityLossAndRestarts(t *testing.T) {
	for _, loss := range []string{"restart", "demotion", "freeze"} {
		t.Run(loss, func(t *testing.T) {
			master, f, app := appsMoveLab(t, appsSettings("Notes"))
			volume := appspec.VolumeName(app.ID, "CONFIG")
			calls := appsPrecopy(t, nil, nil)
			list := appsListVolume
			t.Cleanup(func() { appsListVolume = list })
			started, cancelled := make(chan struct{}), make(chan struct{})
			var hashedCalls atomic.Int32
			appsListVolume = func(ctx context.Context, s *Store, host, volume string, hashes bool) ([]protocol.AppVolumeEntry, error) {
				entries, err := list(ctx, s, host, volume, hashes)
				if !hashes {
					return entries, err
				}
				n := hashedCalls.Add(1)
				if n == 1 {
					// The first run's list comes back just as it loses authority.
					close(started)
					<-ctx.Done()
					close(cancelled)
				}
				return []protocol.AppVolumeEntry{{Path: fmt.Sprintf("hashed-%d", n)}}, err
			}
			if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
				t.Fatal(r)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if loss == "restart" {
				membership, _ := Membership(master)
				appsMoveCopy(ctx, master, membership, appsRecord(t, master).Applications[0], appsHostVolumes(app))
			} else {
				appsPass(context.Background(), master, f)
			}
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("the pre-copy did not start")
			}
			if loss == "restart" {
				cancel() // a shutdown cancels the old process's work
			} else {
				moveLoseAuthority(t, master, loss)
			}
			select {
			case <-cancelled:
			case <-time.After(2 * time.Second):
				t.Fatal("the pre-copy survived")
			}
			if loss != "restart" {
				appsPass(context.Background(), master, f)
			}
			if got := appsRecord(t, master).Applications[0]; got.Move.Phase != protocol.AppMovePrecopy {
				t.Fatalf("lost durable progress: %+v", got.Move)
			}
			if loss == "restart" {
				appsSeen = appsObservation{}
				clear(appsRendered)
			} else {
				moveRegainAuthority(t, master)
			}
			got := appsPassUntil(t, master, f, moved)
			seen, _ := calls.get()
			precopies := slices.DeleteFunc(slices.Clone(seen), func(c string) bool { return !strings.Contains(c, " metadata ") })
			if len(precopies) != 2 || !slices.Contains(seen, "delta master-1>member-1:"+volume+" content live=false list=hashed-2") || !slices.Equal(got.Settings.HostIDs, []string{"member-1"}) {
				t.Fatalf("calls %q, record %+v", seen, got)
			}
		})
	}
}

// appsMoveProgressNow is the progress the applications report shows for the application.
func appsMoveProgressNow(t *testing.T, s *Store) *protocol.AppMoveProgress {
	t.Helper()
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	return appsReportFor(s, membership).Applications[0].MoveProgress
}

// appsMoveEventually polls until ok answers true.
func appsMoveEventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

// A running copy shows how many bytes it has relayed out of the measured total, and nothing once it ends.
func TestAppsMoveReportsCopyProgress(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	started, release := make(chan struct{}), make(chan struct{})
	appsPrecopy(t, nil, func(compare string) error {
		if compare == protocol.AppVolumeCompareMetadata {
			close(started)
			<-release
		}
		return nil
	})
	measure := appsMoveMeasure
	appsMoveMeasure = func(context.Context, *Store, string, []string) int64 { return 5000 }
	t.Cleanup(func() { appsMoveMeasure = measure })
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if got := appsMoveProgressNow(t, master); got != nil {
		t.Fatalf("progress before the copy started: %+v", got)
	}
	appsPass(context.Background(), master, f)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the pre-copy did not start")
	}
	want := protocol.AppMoveProgress{Pass: protocol.AppMovePrecopy, DoneBytes: 1000, TotalBytes: 5000}
	appsMoveEventually(t, "the total", func() bool { got := appsMoveProgressNow(t, master); return got != nil && got.TotalBytes == 5000 })
	if got := appsMoveProgressNow(t, master); *got != want {
		t.Fatalf("progress %+v, want %+v", *got, want)
	}
	close(release)
	appsPassUntil(t, master, f, moved)
	if got := appsMoveProgressNow(t, master); got != nil {
		t.Fatalf("progress after the move: %+v", got)
	}
}

// Measuring a large folder is slow, and the copy never waits for it: bytes are counted at once, and
// the total is left out until the measure ends.
func TestAppsMoveMeasuresWhileCopying(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	started, release := make(chan struct{}), make(chan struct{})
	appsPrecopy(t, nil, func(compare string) error {
		if compare == protocol.AppVolumeCompareMetadata {
			close(started)
			<-release
		}
		return nil
	})
	measured := make(chan struct{})
	measure := appsMoveMeasure
	appsMoveMeasure = func(ctx context.Context, _ *Store, _ string, _ []string) int64 {
		select {
		case <-measured:
			return 7000
		case <-ctx.Done():
			return 0
		}
	}
	t.Cleanup(func() { appsMoveMeasure = measure })
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	appsPass(context.Background(), master, f)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the copy waited for the measure")
	}
	if got := appsMoveProgressNow(t, master); got == nil || got.DoneBytes != 1000 || got.TotalBytes != 0 {
		t.Fatalf("progress before the measure ended: %+v", got)
	}
	close(measured)
	appsMoveEventually(t, "the measured total", func() bool { got := appsMoveProgressNow(t, master); return got != nil && got.TotalBytes == 7000 })
	close(release)
	appsPassUntil(t, master, f, moved)
}

// The full copy, used while a host cannot copy only changes, counts its bytes as the catch-up.
func TestAppsMoveCountsFullCopy(t *testing.T) {
	master, f, app := appsMoveLab(t, appsSettings("Notes"))
	started, release := make(chan struct{}), make(chan struct{})
	restore := appsCopyVolume
	appsCopyVolume = func(_ context.Context, _ *Store, _, _, _ string, done *atomic.Int64) error {
		done.Add(700)
		close(started)
		<-release
		return nil
	}
	measure := appsMoveMeasure
	appsMoveMeasure = func(context.Context, *Store, string, []string) int64 { return 900 }
	t.Cleanup(func() { appsCopyVolume, appsMoveMeasure = restore, measure })
	if r := ExecuteApps(context.Background(), master, appsMoveCommand("move", app, "member-1")); r.Status != "succeeded" {
		t.Fatal(r)
	}
	app = appsPassUntil(t, master, f, func(a protocol.Application) bool { return a.Move.Phase == protocol.AppMoveCopy })
	membership, _ := Membership(master)
	appsMoveCopy(context.Background(), master, membership, app, appsHostVolumes(app))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the copy did not start")
	}
	appsMoveEventually(t, "the total", func() bool { got := appsMoveProgressNow(t, master); return got != nil && got.TotalBytes == 900 })
	want := protocol.AppMoveProgress{Pass: appsMoveCatchUpPass, DoneBytes: 700, TotalBytes: 900}
	if got := appsMoveProgressNow(t, master); *got != want {
		t.Fatalf("progress %+v, want %+v", *got, want)
	}
	close(release)
	appsPassUntil(t, master, f, moved)
}
