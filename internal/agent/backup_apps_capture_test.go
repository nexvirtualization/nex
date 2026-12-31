// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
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

// appFolderFake stands in for an application's folders on the hosts: each volume reads as its
// content. A live read reports changed files; fail fails a stopped read; during sees each read.
type appFolderFake struct {
	mu      sync.Mutex
	content map[string]string
	reads   int
	changed int
	fail    error
	during  func(live bool)
}

func fakeAppFolders(t *testing.T, content map[string]string) *appFolderFake {
	t.Helper()
	fake := &appFolderFake{content: content}
	read, measure, poll := readAppFolder, measureAppFolder, appBackupStopPoll
	t.Cleanup(func() { readAppFolder, measureAppFolder, appBackupStopPoll = read, measure, poll })
	appBackupStopPoll = 5 * time.Millisecond
	measureAppFolder = func(context.Context, vmhost.AppFolderSource, time.Duration) (int64, error) { return 0, nil }
	readAppFolder = func(_ context.Context, src vmhost.AppFolderSource, live bool, w io.Writer) (vmhost.AppFolderCopy, error) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		fake.reads++
		if fake.during != nil {
			fake.during(live)
		}
		if fake.fail != nil && !live {
			return vmhost.AppFolderCopy{}, fake.fail
		}
		data := fake.content[src.Volume]
		if _, err := io.WriteString(w, data); err != nil {
			return vmhost.AppFolderCopy{}, err
		}
		sum := sha256.Sum256([]byte(data))
		copied := vmhost.AppFolderCopy{SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(data)), Files: 1}
		if live {
			copied.ChangedFiles = fake.changed
		}
		return copied, nil
	}
	return fake
}

func (f *appFolderFake) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// captureWithPasses executes an application backup while the master's applications passes run
// beside it, as the Run loop and the applications loop do.
func captureWithPasses(t *testing.T, s *Store, f *fakeCluster, cmd protocol.Command) protocol.Result {
	t.Helper()
	done := make(chan protocol.Result, 1)
	identity := copyState(s.State)
	go func() {
		result, err := executeBackupCommand(context.Background(), s.dir, identity, cmd)
		if err != nil {
			result.Error = err.Error()
		}
		done <- result
	}()
	for {
		select {
		case result := <-done:
			return result
		case <-time.After(10 * time.Millisecond):
			appsPass(context.Background(), s, f)
		}
	}
}

func appBackupNow(id, appID, mode string, folders map[string]bool) protocol.Command {
	return protocol.Command{OperationID: id, Kind: protocol.BackupKindAppBackupNow,
		AppBackup: &protocol.AppBackupNowRequest{AppID: appID, RepositoryID: "repo-1", Consistency: mode, Folders: folders}}
}

// runPoint is the point the backup run of operationID reserved.
func runPoint(t *testing.T, s *Store, operationID string) string {
	t.Helper()
	run, err := loadClusterBackupRun(s, operationID)
	if err != nil {
		t.Fatalf("backup run %s: %v", operationID, err)
	}
	return run.RecoveryPointID
}

// runPointPath is the repository folder the backup run of operationID reserved.
func runPointPath(t *testing.T, s *Store, operationID string) string {
	t.Helper()
	run, err := loadClusterBackupRun(s, operationID)
	if err != nil {
		t.Fatalf("backup run %s: %v", operationID, err)
	}
	return run.PointPath
}

// publishedAppPoint reads back what a run published: its manifest, which must be valid, and the
// repository folder it is in.
func publishedAppPoint(t *testing.T, s *Store, run protocol.BackupRun) (protocol.BackupManifest, string) {
	t.Helper()
	repo, err := GetClusterBackupRepository(s, run.RepositoryID)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(repo.MountPath, filepath.FromSlash(run.PointPath))
	manifest, _, err := vmhost.ReadBackupManifest(dir)
	if err != nil {
		t.Fatalf("published point: %v", err)
	}
	if err := manifest.Valid(); err != nil {
		t.Fatalf("published manifest: %v", err)
	}
	return manifest, dir
}

// appHeld reports the application's hold and whether it is deployed, as the master records them.
func appHeld(t *testing.T, s *Store, f *fakeCluster, app protocol.Application) (*protocol.AppBackupHold, bool) {
	t.Helper()
	held, _ := appsRecord(t, s).Application(app.ID)
	f.mu.Lock()
	defer f.mu.Unlock()
	return held.BackupHold, f.deployed[app.StackName()] != ""
}

// A stopped capture holds the application stopped, reads only the folders it ticks while every host
// has confirmed it stopped, and publishes a version 2 point whose files match its manifest, listing
// the undecided folder as skipped. The hold ends with the run, and a settled run is never captured again.
func TestAppBackupStoppedCaptureOnTheMasterPublishesAMatchingPoint(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	folders := fakeAppFolders(t, map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "settings", appspec.VolumeName(app.ID, "DATA"): "media"})
	var runningDuringRead bool
	folders.during = func(bool) {
		_, apps, _ := clusterApps(master)
		held, _ := apps.Application(app.ID)
		seen := appsPrevious().Apps[app.ID]
		runningDuringRead = runningDuringRead || held.BackupHold == nil || seen.HeldStopped != "stopped-1"
	}
	cmd := appBackupNow("stopped-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	// The hold began a while ago, so the run reports how long the application was stopped.
	if err := placeAppBackupHold(ctx, master, app.ID, "stopped-1"); err != nil {
		t.Fatal(err)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].BackupHold.Since = time.Now().UTC().Add(-90 * time.Second)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if result := captureWithPasses(t, master, f, cmd); result.Status != "succeeded" {
		t.Fatalf("capture = %+v", result)
	}
	if runningDuringRead || folders.readCount() != 1 {
		t.Fatalf("read while running %v, reads %d", runningDuringRead, folders.readCount())
	}
	run, err := loadClusterBackupRun(master, "stopped-1")
	if err != nil || run.Status != "succeeded" || !maps.Equal(run.AppSkipped, map[string]string{"DATA": protocol.BackupAppSkipUndecided}) ||
		run.AppStoppedSeconds < 90 || run.AppChangedFiles != 0 {
		t.Fatalf("run = %+v, %v", run, err)
	}
	manifest, dir := publishedAppPoint(t, master, run)
	sum := sha256.Sum256([]byte("settings"))
	if manifest.Version != protocol.BackupManifestAppVersion || manifest.Consistency != protocol.BackupCaptureStopped || manifest.SourceAppID != app.ID ||
		!slices.Equal(manifest.Volumes, []protocol.BackupAppVolume{{Variable: "CONFIG", Label: "Settings storage", ContainerPath: "/config", Storage: protocol.AppStorageHost,
			Filename: "volumes/config.tar", Size: 8, SHA256: hex.EncodeToString(sum[:]), Files: 1}}) ||
		!slices.Equal(manifest.Skipped, []protocol.BackupAppSkipped{{Variable: "DATA", ContainerPath: "/data", Storage: protocol.AppStorageHost, Reason: protocol.BackupAppSkipUndecided}}) {
		t.Fatalf("manifest = %+v", manifest)
	}
	if data, err := os.ReadFile(filepath.Join(dir, "volumes", "config.tar")); err != nil || string(data) != "settings" {
		t.Fatalf("published folder = %q, %v", data, err)
	}
	if record, err := manifest.Application(); err != nil || record.ID != app.ID || record.BackupHold != nil {
		t.Fatalf("application record = %+v, %v", record, err)
	}
	point, err := refreshedPoint(context.Background(), master, "repo-1", run.RecoveryPointID)
	if err != nil || point.SourceKind != protocol.BackupSourceApp || point.SourceAppID != app.ID || point.Path != run.PointPath || point.SizeBytes != 8 {
		t.Fatalf("catalogued point = %+v, %v", point, err)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the run: hold %+v, deployed %v", hold, deployed)
	}
	again, err := executeBackupCommand(ctx, master.dir, copyState(master.State), cmd)
	if err != nil || again.Status != "succeeded" || folders.readCount() != 1 {
		t.Fatalf("a settled run was driven again: %+v, %v, reads %d", again, err, folders.readCount())
	}
	if hold, _ := appHeld(t, master, f, app); hold != nil {
		t.Fatal("a settled run held the application again")
	}
}

// A live capture never stops the application; its point is crash-consistent and counts, per folder
// and for the run, the files that changed while they were read. An unticked folder is not selected.
func TestAppBackupLiveCaptureLeavesTheApplicationRunning(t *testing.T) {
	for _, mode := range []string{"", protocol.BackupCaptureAuto, protocol.BackupCaptureOnline, "scheduled"} {
		t.Run(mode, func(t *testing.T) {
			master, _, f, app := appBackupLab(t)
			folders := fakeAppFolders(t, map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "settings"})
			folders.changed = 3
			stoppedDuringRead := false
			folders.during = func(live bool) {
				_, apps, _ := clusterApps(master)
				held, _ := apps.Application(app.ID)
				stoppedDuringRead = stoppedDuringRead || !live || held.BackupHold != nil
			}
			selected := map[string]bool{"CONFIG": true, "DATA": false}
			cmd := appBackupNow("live-1", app.ID, mode, selected)
			if mode == "scheduled" {
				policy := appBackupPolicy(app, selected)
				policy.Apps[0].CaptureMode = "" // inherit Auto
				saved, err := UpsertClusterBackupPolicy(master, policy)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := ApplyBackupScheduleTick(master, saved.NextDispatchAt); err != nil {
					t.Fatal(err)
				}
				id := protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, saved.NextDispatchAt)
				cmd = *master.State.Journal[id].Command
			}
			if result := captureWithPasses(t, master, f, cmd); result.Status != "succeeded" {
				t.Fatalf("capture = %+v", result)
			}
			if stoppedDuringRead || f.saw("stack rm") {
				t.Fatal("a live capture stopped the application")
			}
			run, _ := loadClusterBackupRun(master, cmd.OperationID)
			if run.AppChangedFiles != 3 || run.AppStoppedSeconds != 0 || !maps.Equal(run.AppSkipped, map[string]string{"DATA": protocol.BackupAppSkipNotSelected}) {
				t.Fatalf("run = %+v", run)
			}
			manifest, _ := publishedAppPoint(t, master, run)
			if manifest.Consistency != protocol.BackupCaptureOnline || len(manifest.Volumes) != 1 || manifest.Volumes[0].ChangedFiles != 3 ||
				len(manifest.Skipped) != 1 || manifest.Skipped[0].Reason != protocol.BackupAppSkipNotSelected {
				t.Fatalf("manifest = %+v", manifest)
			}
			if point, err := refreshedPoint(context.Background(), master, "repo-1", run.RecoveryPointID); err != nil || point.Consistency != protocol.BackupCaptureOnline {
				t.Fatalf("point = %+v, %v", point, err)
			}
			if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
				t.Fatalf("hold %+v, deployed %v", hold, deployed)
			}
		})
	}
}

// A stopped capture that sees a file change fails, publishes nothing, and the application starts again.
func TestAppBackupStoppedCaptureFailsOnAChangedFile(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	folders := fakeAppFolders(t, nil)
	folders.fail = errors.New("db/app.sqlite changed while it was read")
	cmd := appBackupNow("changed-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	result := captureWithPasses(t, master, f, cmd)
	if result.Status != "failed" || !strings.Contains(result.Error, "changed while it was read") {
		t.Fatalf("capture = %+v", result)
	}
	run, _ := loadClusterBackupRun(master, "changed-1")
	if run.Status != "failed" || !strings.Contains(run.Error, "CONFIG") {
		t.Fatalf("run = %+v", run)
	}
	if _, err := refreshedPoint(context.Background(), master, "repo-1", runPoint(t, master, "changed-1")); err == nil {
		t.Fatal("a failed capture was catalogued")
	}
	repo, _ := GetClusterBackupRepository(master, "repo-1")
	if _, err := os.Stat(filepath.Join(repo.MountPath, filepath.FromSlash(run.PointPath))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed capture published: %v", err)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after a failed capture: hold %+v, deployed %v", hold, deployed)
	}

	// A capture whose hold ended while it read, as a master change ends it, is not a stopped copy.
	folders.fail = nil
	folders.during = func(bool) {
		if err := releaseAppBackupHold(ctx, master, app.ID, "lost-hold"); err != nil {
			t.Error(err)
		}
	}
	lost := captureWithPasses(t, master, f, appBackupNow("lost-hold", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true}))
	if lost.Status != "failed" || !strings.Contains(lost.Error, "no longer held stopped") {
		t.Fatalf("a capture that lost its hold = %+v", lost)
	}
	if _, err := refreshedPoint(context.Background(), master, "repo-1", runPoint(t, master, "lost-hold")); err == nil {
		t.Fatal("a capture that lost its hold was catalogued")
	}
}

// A run with no folder ticked keeps the application's record alone and leaves it running; a ticked
// folder the application no longer maps fails the run rather than being left out.
func TestAppBackupSettingsOnlyPointAndAMissingTickedFolder(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	folders := fakeAppFolders(t, nil)
	cmd := appBackupNow("settings-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": false, "DATA": false})
	if result := captureWithPasses(t, master, f, cmd); result.Status != "succeeded" {
		t.Fatalf("settings-only capture = %+v", result)
	}
	run, _ := loadClusterBackupRun(master, "settings-1")
	manifest, _ := publishedAppPoint(t, master, run)
	if len(manifest.Volumes) != 0 || len(manifest.Skipped) != 2 || folders.readCount() != 0 || len(run.AppSkipped) != 2 || run.AppStoppedSeconds != 0 {
		t.Fatalf("manifest = %+v, run = %+v, reads %d", manifest, run, folders.readCount())
	}
	if !f.saw("stack deploy") || f.saw("stack rm") {
		t.Fatalf("a settings-only backup stopped the application: %q", f.calls)
	}

	gone := appBackupNow("gone-1", app.ID, protocol.BackupCaptureOnline, map[string]bool{"CONFIG": true, "DATA": true})
	if err := ensureBackupRunReserved(master, gone); err != nil {
		t.Fatal(err)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Settings.Advanced.Mounts = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The run's own command still drives it; other ticks under its operation ID are refused, even
	// ones that read the same against the application as it now is.
	for _, ticks := range []map[string]bool{{"CONFIG": true}, {"CONFIG": true, "DATA": false}} {
		if err := ensureBackupRunReserved(master, appBackupNow("gone-1", app.ID, protocol.BackupCaptureOnline, ticks)); !errors.Is(err, ErrBackupConflict) {
			t.Fatalf("a retry with %v was taken as the reserved run: %v", ticks, err)
		}
	}
	if err := ensureBackupRunReserved(master, gone); err != nil {
		t.Fatalf("the run's own command after an edit: %v", err)
	}
	result := captureWithPasses(t, master, f, gone)
	if result.Status != "failed" || !strings.Contains(result.Error, "no longer has folder DATA") || folders.readCount() != 0 {
		t.Fatalf("a ticked folder that is gone: %+v, reads %d", result, folders.readCount())
	}
}

// A member captures its application only after the master holds it and every host confirmed it
// stopped, and the master catalogues the point only once it has found the point and its files in the repository itself.
func TestAppBackupOnAMemberIsCheckedByTheMasterBeforeItIsCatalogued(t *testing.T) {
	ctx := context.Background()
	master, member, f, app := appBackupLab(t)
	repo, err := GetClusterBackupRepository(master, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	prepare := prepareBackupRepositoryNative
	t.Cleanup(func() { prepareBackupRepositoryNative = prepare })
	prepareBackupRepositoryNative = func(_ context.Context, requested protocol.BackupRepository) (protocol.BackupRepository, error) {
		requested.MountPath, requested.Identity = repo.MountPath, repo.Identity
		return requested, nil
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Settings.HostIDs = []string{"member-1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	appsPass(ctx, master, f)
	fakeAppFolders(t, map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "settings"})
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	t.Cleanup(func() {
		peerBackupRequests.Delete(member)
		close(queue)
	})
	go func() {
		for request := range queue {
			request.Reply <- acceptBackupRequest(ctx, member, request)
		}
	}()

	cmd := appBackupNow("member-1-run", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(master, cmd.OperationID)
	if err != nil || run.HostID != "member-1" {
		t.Fatalf("run = %+v, %v", run, err)
	}
	work, err := peerBackupWorkForCommand(master, cmd, run)
	if err != nil {
		t.Fatal(err)
	}
	if first := callPeerBackup(ctx, work); first.err == nil || !strings.Contains(first.err.Error(), "confirm the application stopped") {
		t.Fatalf("the member was sent a stopped capture before the hosts confirmed the stop: %+v", first)
	}
	if hold, _ := appHeld(t, master, f, app); hold == nil || hold.OperationID != cmd.OperationID {
		t.Fatalf("hold = %+v", hold)
	}
	appsPass(ctx, master, f)
	if started := callPeerBackup(ctx, work); started.err != nil || started.reply.Result.Status != "pending" {
		t.Fatalf("member start = %+v, %v", started.reply, started.err)
	}
	entry, ok := member.State.Journal[cmd.OperationID]
	if !ok || !sameBackupRequest(entry.Command, &work.command) || !entry.PeerDispatched {
		t.Fatalf("member journal = %+v", entry)
	}
	result, err := executeBackupCommand(ctx, member.dir, copyState(member.State), *entry.Command)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("member capture = %+v, %v", result, err)
	}
	entry.Status, entry.ObservedAt = result.Status, result.ObservedAt
	member.State.Journal[cmd.OperationID] = entry

	folder := filepath.Join(repo.MountPath, filepath.FromSlash(run.PointPath), "volumes", "config.tar")
	if err := os.WriteFile(folder, []byte("cut"), 0600); err != nil {
		t.Fatal(err)
	}
	damaged := callPeerBackup(ctx, work)
	if damaged.err == nil {
		t.Fatalf("a point whose file does not match its manifest passed: %+v", damaged)
	}
	settlePeerBackupCompletion(ctx, master, damaged)
	if settled, err := loadClusterBackupRun(master, work.run.OperationID); err != nil || settled.Status == "succeeded" {
		t.Fatalf("the master settled a point whose file does not match its manifest: %+v, %v", settled, err)
	}
	if err := os.WriteFile(folder, []byte("settings"), 0600); err != nil {
		t.Fatal(err)
	}
	verified := callPeerBackup(ctx, work)
	if verified.err != nil {
		t.Fatalf("verified member point: %v", verified.err)
	}
	settlePeerBackupCompletion(ctx, master, verified)
	settled, _ := loadClusterBackupRun(master, cmd.OperationID)
	if settled.Status != "succeeded" || !maps.Equal(settled.AppSkipped, map[string]string{"DATA": protocol.BackupAppSkipUndecided}) {
		t.Fatalf("master run = %+v", settled)
	}
	if point, err := refreshedPoint(context.Background(), master, "repo-1", runPoint(t, master, cmd.OperationID)); err != nil || point.SourceAppID != app.ID {
		t.Fatalf("catalogued point = %+v, %v", point, err)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the member's run: hold %+v, deployed %v", hold, deployed)
	}
}

// A run interrupted by a restart never leaves its application stopped: a capture that stopped
// without an outcome fails, and a ticked run the master holds no journal of is settled; either way
// the next pass starts the application again. A ticked run of the master's own is queued to run.
func TestAppBackupInterruptedRunsSettleAndEndTheHold(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	fakeAppFolders(t, nil)
	cmd := appBackupNow("interrupted-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	if err := placeAppBackupHold(ctx, master, app.ID, cmd.OperationID); err != nil {
		t.Fatal(err)
	}
	appsPass(ctx, master, f)
	entry := JournalEntry{Status: "needs_attention", Error: "Core stopped", Command: &cmd}
	if !publishedLocalBackupNeedsReconcile(master, entry) {
		t.Fatal("an interrupted application capture is not reconciled")
	}
	if result := reconcileAppBackupNow(ctx, master, cmd, entry.Error, time.Now().UTC()); result.Status != "failed" || result.Error != "Core stopped" {
		t.Fatalf("reconciled = %+v", result)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the interrupted capture: hold %+v, deployed %v", hold, deployed)
	}

	saved, err := UpsertClusterBackupPolicy(master, appBackupPolicy(app, map[string]bool{"CONFIG": true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(master, saved.NextDispatchAt); err != nil {
		t.Fatal(err)
	}
	id := protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, saved.NextDispatchAt)
	ticked, _ := loadClusterBackupRun(master, id)
	if queued := master.State.Journal[id]; queued.Command == nil || !sameBackupRequest(queued.Command, ptr(appBackupCommand(ticked))) ||
		nextManagedCommand(master.State.Journal, "", nil) != id {
		t.Fatalf("the master's ticked capture was not queued: %+v", queued)
	}
	// Core stopped after it held the application, and the journal entry is lost.
	delete(master.State.Journal, id)
	if err := placeAppBackupHold(ctx, master, app.ID, id); err != nil {
		t.Fatal(err)
	}
	if _, ready := nextPendingPeerBackup(master, peerBackoff{}, time.Now()); ready {
		t.Fatal("a run without a capture was dispatched")
	}
	if run, _ := loadClusterBackupRun(master, id); run.Status != "needs_attention" {
		t.Fatalf("run = %+v", run)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the lost run: hold %+v, deployed %v", hold, deployed)
	}
}

// A capture whose published point cannot be read back needs attention, which ends the hold while
// the repository is away; once it answers, reconcile catalogues the point. Reconcile also removes
// what an interrupted capture staged.
func TestAppBackupUncertainPublicationEndsTheHoldUntilReconciled(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	fakeAppFolders(t, map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "settings"})
	var offline atomic.Bool
	read := verifyBackupRepositoryRead
	t.Cleanup(func() { verifyBackupRepositoryRead = read })
	verifyBackupRepositoryRead = func(ctx context.Context, repo protocol.BackupRepository) error {
		if offline.Load() {
			return errors.New("the repository does not answer")
		}
		return read(ctx, repo)
	}
	offline.Store(true)
	cmd := appBackupNow("uncertain-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if result := captureWithPasses(t, master, f, cmd); result.Status != "needs_attention" {
		t.Fatalf("capture = %+v", result)
	}
	if run, _ := loadClusterBackupRun(master, cmd.OperationID); run.Status != "needs_attention" || run.Stage != "publication" {
		t.Fatalf("run = %+v", run)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("while the repository is away: hold %+v, deployed %v", hold, deployed)
	}
	if result := reconcileAppBackupNow(ctx, master, cmd, "", time.Now().UTC()); result.Status != "needs_attention" {
		t.Fatalf("reconcile while the repository is away = %+v", result)
	}
	offline.Store(false)
	if result := reconcileAppBackupNow(ctx, master, cmd, "", time.Now().UTC()); result.Status != "succeeded" {
		t.Fatalf("reconcile = %+v", result)
	}
	if run, _ := loadClusterBackupRun(master, cmd.OperationID); run.Status != "succeeded" || !maps.Equal(run.AppSkipped, map[string]string{"DATA": protocol.BackupAppSkipUndecided}) {
		t.Fatalf("reconciled run = %+v", run)
	}
	if point, err := refreshedPoint(context.Background(), master, "repo-1", runPoint(t, master, cmd.OperationID)); err != nil || point.SourceAppID != app.ID {
		t.Fatalf("reconciled point = %+v, %v", point, err)
	}

	// Core stopped while it published, and the repository is away when it restarts: the run needs
	// attention and the application runs again; once the repository answers without the point, the
	// run fails.
	crashed := appBackupNow("crashed-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, crashed); err != nil {
		t.Fatal(err)
	}
	if err := placeAppBackupHold(ctx, master, app.ID, crashed.OperationID); err != nil {
		t.Fatal(err)
	}
	reserved, _ := loadClusterBackupRun(master, crashed.OperationID)
	if err := SettleClusterBackupRun(master, appBackupRunOutcome(reserved, "publication", "pending", "", time.Now().UTC()), nil); err != nil {
		t.Fatal(err)
	}
	offline.Store(true)
	if result := reconcileAppBackupNow(ctx, master, crashed, "Core stopped", time.Now().UTC()); result.Status != "needs_attention" {
		t.Fatalf("reconcile while the repository is away = %+v", result)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after a crash in publication: hold %+v, deployed %v", hold, deployed)
	}
	offline.Store(false)
	if result := reconcileAppBackupNow(ctx, master, crashed, "Core stopped", time.Now().UTC()); result.Status != "failed" {
		t.Fatalf("reconcile without the point = %+v", result)
	}
	repo, err := GetClusterBackupRepository(master, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(repo.MountPath, filepath.FromSlash(reserved.PointPath))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the settled run left its abort marker: %v", err)
	}

	// A capture interrupted while it staged its folders leaves them behind until it is reconciled.
	staged := appBackupNow("staged-1", app.ID, protocol.BackupCaptureOnline, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, staged); err != nil {
		t.Fatal(err)
	}
	staging := backupCaptureWorkDir(master, staged.OperationID)
	if err := os.MkdirAll(staging, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "config.tar"), []byte("settings"), 0600); err != nil {
		t.Fatal(err)
	}
	if result := reconcileAppBackupNow(ctx, master, staged, "Core stopped", time.Now().UTC()); result.Status != "failed" {
		t.Fatalf("reconcile = %+v", result)
	}
	if _, err := os.Stat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged folders left behind: %v", err)
	}
}

// After the outage grace period, an interrupted application backup must fail
// and remove local staging files even if a hung mount blocks repository access.
func TestAppBackupFailsOnceItsRepositoryStaysUnreachable(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	fakeAppFolders(t, map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "settings"})
	read := verifyBackupRepositoryRead
	t.Cleanup(func() { verifyBackupRepositoryRead = read })
	verifyBackupRepositoryRead = func(context.Context, protocol.BackupRepository) error {
		return errors.New("storage mount is unavailable")
	}
	cmd := appBackupNow("unreachable-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if result := captureWithPasses(t, master, f, cmd); result.Status != "needs_attention" {
		t.Fatalf("capture = %+v", result)
	}
	if run, err := loadClusterBackupRun(master, cmd.OperationID); err != nil || run.Status != "needs_attention" || run.Stage != "publication" {
		t.Fatalf("run = %+v, %v", run, err)
	}
	previous, timeout := backupMountProbe, backupMountProbeTimeout
	t.Cleanup(func() { backupMountProbe, backupMountProbeTimeout = previous, timeout })
	backupMountProbe = func(string) *exec.Cmd { return exec.Command("sleep", "60") }
	backupMountProbeTimeout = 50 * time.Millisecond
	now := time.Now()
	clock := backupClock
	t.Cleanup(func() { backupClock = clock })
	backupClock = func() time.Time { return now }
	if result := reconcileAppBackupNow(ctx, master, cmd, "", time.Now().UTC()); result.Status != "needs_attention" {
		t.Fatalf("reconcile soon after the outage began = %+v", result)
	}
	staging := backupCaptureWorkDir(master, cmd.OperationID)
	if err := os.MkdirAll(staging, 0750); err != nil {
		t.Fatal(err)
	}
	now = now.Add(backupUnreachableGrace)
	if result := reconcileAppBackupNow(ctx, master, cmd, "", time.Now().UTC()); result.Status != "failed" || result.Error != backupUnreachableMessage {
		t.Fatalf("reconcile once the outage lasted = %+v", result)
	}
	if run, _ := loadClusterBackupRun(master, cmd.OperationID); run.Status != "failed" {
		t.Fatalf("run = %+v", run)
	}
	if _, err := os.Stat(staging); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staged folders left behind:", err)
	}
}

// Point and run identity compare the application: a pending run of one application keeps only that
// application's points from being deleted, a run settles only with its own application's point, and
// the master refuses a member's point of another application.
func TestAppBackupIdentityComparesTheApplication(t *testing.T) {
	ctx := context.Background()
	master, _, _, app := appBackupLab(t)
	repo, _ := GetClusterBackupRepository(master, "repo-1")
	other := backupTestApplication("22222222-2222-4222-8222-222222222222", "Other")
	points := map[string]protocol.BackupRecoveryPoint{}
	for _, source := range []protocol.Application{app, other} {
		id := "point-" + source.Settings.Name
		pointPath := protocol.BackupPointPath(repo.SiteName, ClusterName(master), master.State.ClusterID, protocol.BackupLayoutApps, source.Settings.Name, source.ID, id)
		seedAppPointAt(t, repo.MountPath, pointPath, "repo-1", "cluster-1", source, map[string]string{"CONFIG": "x"})
		point, err := refreshedPoint(ctx, master, "repo-1", id)
		if err != nil {
			t.Fatal(err)
		}
		points[source.ID] = point
	}
	cmd := appBackupNow("pending-1", app.ID, protocol.BackupCaptureOnline, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	backend, err := openBackupRepositoryStorage(master, repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []protocol.Application{other, app} {
		if err := deleteListedPoint(ctx, master, backend, points[source.ID], false); err != nil && !errors.Is(err, errBackupPointBusy) {
			t.Fatal(err)
		}
	}
	if _, err := refreshedPoint(context.Background(), master, "repo-1", points[other.ID].ID); err == nil {
		t.Fatal("a pending run of another application kept a point from being deleted")
	}
	if _, err := refreshedPoint(context.Background(), master, "repo-1", points[app.ID].ID); err != nil {
		t.Fatalf("a point was deleted while its application has a pending run: %v", err)
	}

	run, _ := loadClusterBackupRun(master, "pending-1")
	foreign := points[other.ID]
	foreign.ID = run.RecoveryPointID
	if err := SettleClusterBackupRun(master, appBackupRunOutcome(run, "published", "succeeded", "", time.Now().UTC()), &foreign); err == nil {
		t.Fatal("a run settled with another application's point")
	}
	run.HostID = "member-1"
	work := pendingPeerBackup{store: master, run: run, command: appBackupCommand(run), localRepo: repo}
	if err := verifyPeerBackupPoint(ctx, work, clusterBackupPeerResponse{Result: protocol.Result{Status: "succeeded"}, Point: &foreign}); err == nil ||
		!strings.Contains(err.Error(), "does not match") {
		t.Fatalf("the master took a member's point of another application: %v", err)
	}
}
