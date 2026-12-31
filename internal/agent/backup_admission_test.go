// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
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

func measureLimit(t *testing.T, limit time.Duration) {
	t.Helper()
	previous := backupMeasureLimit
	backupMeasureLimit = limit
	t.Cleanup(func() { backupMeasureLimit = previous })
}

// tinyBackupFits reports whether another backup with a place in line now gets one byte beside the
// others on dir's host.
func tinyBackupFits(dir, id string) bool {
	return claimBackupSpace(backupOperationKey{dir, id}, backupSpaceClaim{needs: []backupSpaceNeed{{root: dir, bytes: 1}}, since: time.Now()})
}

// A measurement that never ends, even once it is cancelled, is not started again on every attempt.
func TestEndlessMeasurementIsUnknown(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	measureLimit(t, 50*time.Millisecond)
	previous, release := measureAppFolder, make(chan struct{})
	var started atomic.Int32
	measureAppFolder = func(context.Context, vmhost.AppFolderSource, time.Duration) (int64, error) {
		started.Add(1)
		<-release
		return 7, nil
	}
	cmd := appBackupNow("endless", app.ID, protocol.BackupCaptureOnline, map[string]bool{"CONFIG": true})
	t.Cleanup(func() {
		close(release)
		if needs, ok := awaitBackupMeasurement(context.Background(), master, cmd, 0); !ok || len(needs) != 1 || needs[0].unknown {
			t.Errorf("the size once it is read = %+v", needs)
		}
		measureAppFolder = previous
	})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if got := backupSpaceNeeds(t.Context(), master, cmd); len(got) != 1 || !got[0].unknown {
			t.Fatalf("a size that is never read = %+v", got)
		}
	}
	if started.Load() != 1 {
		t.Fatalf("%d measurements run at once", started.Load())
	}
}

// Core stops while it measures an application that is already down: its backup stays pending.
func TestCoreStopsWhileItMeasures(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	saved, err := UpsertClusterBackupPolicy(master, appBackupPolicy(app, map[string]bool{"CONFIG": true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(master, saved.NextDispatchAt); err != nil {
		t.Fatal(err)
	}
	run := backupRunOf(t, master, app.ID)
	if err := placeAppBackupHold(t.Context(), master, app.ID, run.OperationID); err != nil {
		t.Fatal(err)
	}
	fakeSpace(t, 1<<40)
	claimAllSpace(t, master.dir)
	ctx, cancel := context.WithCancel(t.Context())
	previous := measureAppFolder
	t.Cleanup(func() { measureAppFolder = previous })
	measureAppFolder = func(context.Context, vmhost.AppFolderSource, time.Duration) (int64, error) {
		cancel()
		return 0, context.Canceled
	}
	runLocalBackup(ctx, master, run, appBackupCommand(run), func(localBackupCompletion) {})
	if now := backupRunOf(t, master, app.ID); now.Status != "pending" || turnsHeld(master, saved.ID) != 0 {
		t.Fatalf("after Core stopped: %+v, %d turns", now, turnsHeld(master, saved.ID))
	}
}

// What the others wrote since is not held against an operation that already has its space.
func TestClaimedSpaceIsNotAskedForAgain(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	free := fakeSpace(t, 100)
	needs := []backupSpaceNeed{{root: s.dir, bytes: 60}}
	if !claimBackupSpace(backupOperationKey{s.dir, "own"}, backupSpaceClaim{needs: needs}) || !claimBackupSpace(backupOperationKey{s.dir, "other"},
		backupSpaceClaim{needs: []backupSpaceNeed{{root: s.dir, bytes: 40}}}) {
		t.Fatal("claims that fit were refused")
	}
	free.Store(70)
	giveBack, err := confirmBackupSpace(s, "own", needs)
	if err != nil {
		t.Fatal(err)
	}
	giveBack()
	if known, _ := knownBackupSpace(backupOperationKey{s.dir, "own"}); len(known) != 1 {
		t.Fatal("confirming a claim gave it back")
	}
}

// A master that takes over a restore whose application is down never queues it. Past writing it
// needs no space. Before that, without space it rolls back and the application starts again.
func TestHeldRestoreDoesNotQueueForSpace(t *testing.T) {
	for _, tc := range []struct {
		name    string
		crashAt int // the disk step the old master stops at: 1 stages the folder, 2 puts it in place
		status  string
		content string
	}{{"writing", 1, "failed", "config-2"}, {"defining", 2, "succeeded", "config-1"}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			lab, f, app, disk := appRecoveryLab(t, "member-1")
			master, volume := lab.host("master-1"), appspec.VolumeName(app.ID, "CONFIG")
			captureOnMember(t, lab, f, app, "point-1")
			disk.set(map[string]string{volume: "config-2"})
			cmd := appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))
			if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil {
				t.Fatal(response.Err)
			}
			cut, cancel := context.WithCancel(ctx)
			disk.arm(tc.crashAt, "after", cancel)
			restoreWithPasses(t, master, f, cut, cmd)
			appRestoreWork.Wait()
			disk.arm(0, "", nil)
			promoted := promoteMember(t, lab, f)
			fakeSpace(t, 1<<30)
			claimAllSpace(t, promoted.dir)
			run := settleWithPasses(t, promoted, f, cmd.OperationID, context.Background)
			if run.Status != tc.status || tc.status == "failed" && !strings.Contains(run.Error, "too little free space for the restore") {
				t.Fatalf("restore beside a backup = %+v", run)
			}
			live, stage, _, _ := disk.snapshot()
			if hold, deployed := appHeld(t, promoted, f, app); hold != nil || !deployed || live[volume] != tc.content || len(stage) != 0 {
				t.Fatalf("hold %+v, deployed %v, folder %q, staged %v", hold, deployed, live[volume], stage)
			}
		})
	}
}

// What a held restore already wrote is not needed again; what is left must still fit.
func TestHeldRestoreChecksTheSpaceItWrites(t *testing.T) {
	ctx := context.Background()
	lab, f, app, disk := appRecoveryLab(t, "member-1")
	master, volume := lab.host("master-1"), appspec.VolumeName(app.ID, "CONFIG")
	captureOnMember(t, lab, f, app, "point-1")
	disk.set(map[string]string{volume: "config-2"})
	cmd := appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil {
		t.Fatal(response.Err)
	}
	cut, cancel := context.WithCancel(ctx)
	disk.arm(1, "after", cancel)
	restoreWithPasses(t, master, f, cut, cmd)
	appRestoreWork.Wait()
	disk.arm(0, "", nil)
	disk.mu.Lock()
	disk.free = 0
	disk.mu.Unlock()
	run := settleWithPasses(t, master, f, cmd.OperationID, context.Background)
	live, stage, _, _ := disk.snapshot()
	if hold, deployed := appHeld(t, master, f, app); run.Status != "failed" || !strings.Contains(run.Error, "MiB free") || hold != nil || !deployed || live[volume] != "config-2" || len(stage) != 0 {
		t.Fatalf("restore without space on the folder's host = %+v, hold %+v, deployed %v, folder %q, staged %v", run, hold, deployed, live[volume], stage)
	}
}

// memberAppWork is a stopped backup of the lab's application, ready to be sent to its member.
func memberAppWork(t *testing.T, master *Store, app protocol.Application, id string) pendingPeerBackup {
	t.Helper()
	cmd := appBackupNow(id, app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(master, id)
	if err != nil {
		t.Fatal(err)
	}
	work, err := peerBackupWorkForCommand(master, cmd, run)
	if err != nil {
		t.Fatal(err)
	}
	return work
}

// A member gives back the space of a backup it is not sent after all.
func TestRefusedStartGivesTheMembersSpaceBack(t *testing.T) {
	lab, f, app, _ := appRecoveryLab(t, "member-1")
	master, member := lab.host("master-1"), lab.host("member-1")
	fakeSpace(t, 1<<30)
	previous := measureAppFolder
	t.Cleanup(func() { measureAppFolder = previous })
	measureAppFolder = func(context.Context, vmhost.AppFolderSource, time.Duration) (int64, error) {
		return 0, errors.New("slow")
	}
	work := memberAppWork(t, master, app, "refused-1")
	key := backupOperationKey{member.dir, "refused-1"}
	if got := callPeerBackup(t.Context(), work); got.err == nil || peerBackupNotStarted(got.err) {
		t.Fatalf("a stopping application = %+v", got)
	}
	if needs, waiting := knownBackupSpace(key); len(needs) != 1 || waiting {
		t.Fatal("the member keeps no space while the application stops")
	}
	appsPass(t.Context(), master, f)
	refuse := make(chan BackupRequest)
	peerBackupRequests.Store(member, refuse)
	go func() {
		for request := range refuse {
			if request.PeerStatus {
				request.Reply <- acceptBackupRequest(context.Background(), member, request)
				continue
			}
			request.Reply <- BackupResponse{Err: ErrBackupInvalid}
		}
	}()
	defer close(refuse)
	if got := callPeerBackup(t.Context(), work); !peerBackupNotStarted(got.err) {
		t.Fatalf("a refused start = %+v", got)
	}
	if needs, _ := knownBackupSpace(key); needs != nil {
		t.Fatalf("the member still holds %+v", needs)
	}

	// The space of one that runs is not the master's to give back.
	if !claimBackupSpace(key, backupSpaceClaim{needs: []backupSpaceNeed{{root: member.dir, bytes: 1}}}) {
		t.Fatal("the claim was refused")
	}
	releaseMemberSpace(t.Context(), work)
	if needs, _ := knownBackupSpace(key); len(needs) != 1 {
		t.Fatal("the master gave back the space of a running backup")
	}
}

// An application stopped for a backup its member was never sent starts again when the member stops
// answering. One whose member may have the backup stays stopped.
func TestSilentMemberReleasesOnlyAnUnsentApplication(t *testing.T) {
	for _, sent := range []bool{false, true} {
		t.Run(fmt.Sprintf("sent %v", sent), func(t *testing.T) {
			lab, f, app, _ := appRecoveryLab(t, "member-1")
			master := lab.host("master-1")
			work := memberAppWork(t, master, app, "silent-1")
			if got := callPeerBackup(t.Context(), work); got.err == nil {
				t.Fatalf("a stopping application = %+v", got)
			}
			if sent {
				awaitTest(t, t.Context(), "the member did not start the backup", func() bool {
					appsPass(t.Context(), master, f)
					got := callPeerBackup(t.Context(), work)
					return got.err == nil && got.reply.Result.Status == "pending"
				})
			}
			lab.powerOff("member-1")
			if got := callPeerBackup(t.Context(), work); got.err == nil {
				t.Fatalf("a member that is off = %+v", got)
			}
			if hold, _ := appHeld(t, master, f, app); (hold != nil) != sent {
				t.Fatalf("hold = %+v", hold)
			}
		})
	}
}

// A VM restore that is carried on waits for its scratch space, and says meanwhile why it stopped.
func TestRestoreCarriedOnWaitsForSpace(t *testing.T) {
	retry := backupSpaceRetry
	backupSpaceRetry = 20 * time.Millisecond
	t.Cleanup(func() { backupSpaceRetry = retry })
	h := newAsNewTestHost(t)
	stop, cancel := context.WithCancel(t.Context())
	write := restoreWrite
	var writes atomic.Int32
	restoreWrite = func(engine *vmhost.ManagedEngine, ctx context.Context, id string, spec protocol.VMCreateSpec, src vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		if writes.Add(1) == 1 {
			cancel()
			return vmhost.RestoreOutputs{}, context.Canceled
		}
		return write(engine, ctx, id, spec, src)
	}
	result, err := executeRestoreAsNew(stop, h.s, h.cmd, time.Now().UTC())
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("restore stopped while writing = %+v, %v", result, err)
	}
	h.s.State.Journal[h.cmd.OperationID] = JournalEntry{Status: "needs_attention", Error: "stopped", Order: 1, Command: &h.cmd}
	fakeSpace(t, 1<<40)
	release := claimAllSpace(t, h.s.dir)
	passes := make(chan SnapshotRequest)
	ctx := runCore(t, h.s, protocol.BackupPolicy{}, "", passes)
	awaitTest(t, ctx, "the restore did not get in line", func() bool {
		_, waiting := knownBackupSpace(backupOperationKey{h.s.dir, h.cmd.OperationID})
		return waiting || writes.Load() > 1
	})
	var entry JournalEntry
	for range 3 {
		corePass(t, ctx, passes, func() { entry = h.s.State.Journal[h.cmd.OperationID] })
	}
	if writes.Load() != 1 || entry.Status != "needs_attention" || entry.Error != "stopped" {
		t.Fatalf("%d writes without space, %s: %q", writes.Load(), entry.Status, entry.Error)
	}
	release()
	awaitTest(t, ctx, "the restore was not carried on", func() bool {
		run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
		return err == nil && run.Status == "succeeded"
	})
}

// One pass asks for every member application that is due, one after the other, and each once, even
// when the policy has no turn left. A member that does not answer is asked for one of its
// applications, and does not hold up those of the others.
func TestMemberApplicationsAreAskedInOnePass(t *testing.T) {
	for _, answers := range []bool{false, true} {
		t.Run(fmt.Sprintf("answers %v", answers), func(t *testing.T) {
			lab := newTransferLab(t, 2)
			master, member, other := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
			seedFlowRepository(t, master)
			policy := testPolicy()
			policy.Limits.MaxConcurrent = 10
			if answers {
				policy.Limits.MaxConcurrent = 1
				holdOnlyTurn(t, master, policy.ID)
			}
			saveTestPolicy(t, master, policy)
			const count = 6
			for i := range count {
				host := member
				if i == count-1 {
					host = other
				}
				run := boundsRun(master, fmt.Sprintf("due-%d", i), host.State.HostID, "pending")
				run.PolicyID, run.CreatedAt = policy.ID, time.Now().Add(time.Duration(i-count)*time.Second)
				if err := saveClusterBackupRun(master, run); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { endMemberAppTurn(master, run) })
			}
			for _, host := range []*Store{member, other} {
				queue := make(chan BackupRequest)
				peerBackupRequests.Store(host, queue)
				t.Cleanup(func() {
					peerBackupRequests.Delete(host)
					close(queue)
				})
				go func() {
					for request := range queue {
						request.Reply <- BackupResponse{Err: ErrBackupNotFound}
					}
				}()
			}
			var mu sync.Mutex
			asked := map[string]int{}
			lab.intercept.Store(func(hostID string, r *http.Request) {
				if id, ok := strings.CutPrefix(r.URL.Path, clusterBackupPeerPath+"/due-"); ok && hostID != "master-1" {
					mu.Lock()
					asked[id]++
					mu.Unlock()
					if !answers && hostID == "member-1" {
						panic(http.ErrAbortHandler)
					}
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			done, passes := make(chan error, 1), make(chan SnapshotRequest)
			go func() {
				done <- Run(ctx, master, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond, SnapshotRequests: passes})
			}()
			t.Cleanup(func() {
				cancel()
				if err := <-done; err != nil {
					t.Errorf("Run: %v", err)
				}
				waitBackupUpkeep(master)
			})
			awaitTest(t, ctx, "applications wait for another pass", func() bool {
				mu.Lock()
				defer mu.Unlock()
				return asked[fmt.Sprint(count-1)] > 0
			})
			for range 10 {
				corePass(t, ctx, passes, nil) // time for a loop to show
			}
			want := count
			if !answers {
				want = 2
				awaitTest(t, ctx, "an application whose member does not answer does not say so", func() bool {
					run, err := loadClusterBackupRun(master, "due-1")
					return err == nil && memberAppOf(master, run).silent
				})
			}
			mu.Lock()
			defer mu.Unlock()
			if len(asked) != want {
				t.Fatalf("asked for %v, want %d applications", asked, want)
			}
			for id, times := range asked {
				if times != 1 {
					t.Fatalf("due-%s was asked for %d times", id, times)
				}
			}
		})
	}
}

// While a member does not answer, an application stopped for a backup it was never sent is still
// asked for, so that it starts again. Its others wait and hold no turn.
func TestSilentMembersOtherRunsWait(t *testing.T) {
	lab, _, app, _ := appRecoveryLab(t, "member-1")
	master := lab.host("master-1")
	held := memberAppWork(t, master, app, "held-1").run
	if err := placeAppBackupHold(t.Context(), master, app.ID, held.OperationID); err != nil {
		t.Fatal(err)
	}
	noteMemberApp(master, held, func(app *memberApp) { app.unsent = true })
	asked, due := boundsRun(master, "asked", "member-1", "pending"), boundsRun(master, "due", "member-1", "pending")
	for _, run := range []protocol.BackupRun{asked, due} {
		if err := saveClusterBackupRun(master, run); err != nil {
			t.Fatal(err)
		}
	}
	for _, run := range []protocol.BackupRun{held, asked, due} {
		t.Cleanup(func() { endMemberAppTurn(master, run) })
	}
	next := peerBackoff{}
	notePeerBackupAnswer(master, next, peerBackupCompletion{run: asked, err: errors.New("busy")})
	if next.waiting("due", time.Now()) {
		t.Fatal("a member that answers has its other runs wait")
	}
	noteMemberApp(master, asked, func(app *memberApp) { app.silent = true })
	notePeerBackupAnswer(master, next, peerBackupCompletion{run: asked, err: errors.New("no answer")})
	if now := time.Now(); !next.waiting("due", now) || !memberAppOf(master, due).silent || next.waiting(held.OperationID, now) {
		t.Fatalf("after a member did not answer: %+v", next)
	}
}

// An application's backup waits only for work on that application.
func TestApplicationBackupRunsBesideOtherWork(t *testing.T) {
	backup := appBackupNow("backup", testPeerAppID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	other, own := appRestoreReplace("other", restoreOtherApp, "point"), appRestoreReplace("own", testPeerAppID, "point")
	s := seedBackupMaster(t)
	for _, tc := range []struct {
		active string
		cmd    *protocol.Command
		runs   bool
	}{{backupSnapshotLeftoverSlot, nil, true}, {"other", &other, true}, {"own", &own, false}} {
		s.State.Journal = map[string]JournalEntry{"backup": {Status: "pending", Order: 2, Command: &backup}}
		if tc.cmd != nil {
			s.State.Journal[tc.active] = JournalEntry{Status: "pending", Order: 1, Command: tc.cmd}
		}
		if got := nextManagedCommand(s.State.Journal, tc.active, nil); (got == "backup") != tc.runs {
			t.Errorf("beside %s the next command is %q", tc.active, got)
		}
		noteQueuedBackupBlockers(s, "", tc.active, nil)
		if reason := s.State.Journal["backup"].Error; (reason == "") != tc.runs {
			t.Errorf("beside %s the backup waits: %q", tc.active, reason)
		}
	}
	s.State.Journal["other"] = JournalEntry{Status: "pending", Order: 3, Command: &other}
	live := map[string]bool{"backup": true}
	if got := commandsOfLiveBackupVMs(s.State.Journal, live); !got["own"] || got["other"] {
		t.Errorf("beside the application's running backup, blocked = %v", got)
	}
	noteQueuedBackupBlockers(s, "", "", nil, live)
	if reason := s.State.Journal["own"].Error; !strings.Contains(reason, "this application") {
		t.Errorf("the application's restore waits: %q", reason)
	}
}

// Consolidating a chain needs room for the chain and a full base. Without it beside the running
// backups the merge is left for a later pass, and nothing is staged or removed.
func TestMergeWaitsForSpace(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	ctx := context.Background()
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, digest := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 1)
	child, _ := publishTestCBTPoint(t, s, backend, repo, "child", &root, digest, 1)
	run := *testCBTRun(repo.ID)
	run.RecoveryPointID, run.Retention = child.RecoveryPointID, &protocol.BackupRetention{KeepLatest: 1}
	prune := func() error {
		listing, err := s.listBackupRepository(ctx, backend, repo.ID)
		if err != nil {
			t.Fatal(err)
		}
		return pruneListedSource(ctx, s, backend, listing, run)
	}
	free := fakeSpace(t, 1<<40)
	release := claimAllSpace(t, s.dir)
	if err := prune(); !errors.Is(err, errBackupMergeSpace) {
		t.Fatalf("a merge beside a backup that has all the space = %v", err)
	}
	if _, _, err := backend.StatPoint(ctx, testCBTFolder+"/root"); err != nil || fileExists(filepath.Join(s.dir, backupMergeDir)) {
		t.Fatalf("the merge that waits left the parent at %v, or its scratch folder", err)
	}
	if !tinyBackupFits(t.TempDir(), "elsewhere") {
		t.Fatal("a merge that waits holds up others")
	}
	release()
	free.Store(1)
	if err := prune(); !errors.Is(err, errBackupMergeSpace) || fileExists(filepath.Join(s.dir, backupMergeDir)) {
		t.Fatalf("a merge without the space for its copies = %v", err)
	}
	free.Store(1 << 40)
	if err := prune(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backend.StatPoint(ctx, testCBTFolder+"/root"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the parent after its merge: %v", err)
	}
	if needs, _ := knownBackupSpace(backupOperationKey{s.dir, backupMergeDir}); needs != nil {
		t.Fatal("the merge kept its space")
	}

	// A long chain is flattened on the way, and each time takes one more full image.
	chain := make([]backupChainPoint, backupFlattenInterval+1)
	chain[0].CapturedSpec = []byte(`{"disks":[{"size_gib":16}]}`)
	want := []backupSpaceNeed{{root: "/scratch", bytes: 2 * 17 << 30}}
	if got := []backupSpaceNeed{mergeSpace("/scratch", chain)}; !slices.Equal(got, want) {
		t.Fatalf("a long chain needs %+v, want %+v", got, want)
	}
}

// A merge that waits for space is tried again without another backup of its VM, warns once, and
// takes the warning back when it is done.
func TestWaitingMergeIsTriedAgain(t *testing.T) {
	backupRequireTools(t, "qemu-img")
	retry := backupMergeRetry
	backupMergeRetry = 20 * time.Millisecond
	t.Cleanup(func() { backupMergeRetry = retry })
	s := seedBackupMaster(t)
	repo, backend := testNFSCBTBackend(t, s)
	root, digest := publishTestCBTPoint(t, s, backend, repo, "root", nil, "", 1)
	publishTestCBTPoint(t, s, backend, repo, "child", &root, digest, 1)
	run, err := loadClusterBackupRun(s, "op-child")
	if err != nil {
		t.Fatal(err)
	}
	run.Retention = &protocol.BackupRetention{KeepLatest: 1}
	fakeSpace(t, 1<<40)
	release := claimAllSpace(t, s.dir)
	requeueBackupRetention(s, "child", run)
	runBackupRetentionPass(t.Context(), s)
	warned, err := loadClusterBackupRun(s, run.OperationID)
	if err != nil || !strings.Contains(warned.Error, errBackupMergeSpace.Error()) {
		t.Fatalf("the merge that waits is not reported: %+v, %v", warned, err)
	}
	runBackupRetentionPass(t.Context(), s)
	if again, err := loadClusterBackupRun(s, run.OperationID); err != nil || !again.UpdatedAt.Equal(warned.UpdatedAt) {
		t.Fatalf("the merge that waits was reported again: %+v, %v", again, err)
	}
	newer := run
	newer.OperationID = "op-newer"
	requeueBackupRetention(s, "newer", newer)
	requeueBackupRetention(s, "newer", run)
	backupRetentionDue.Lock()
	kept := backupRetentionDue.runs[s.dir]["newer"].OperationID
	delete(backupRetentionDue.runs[s.dir], "newer")
	backupRetentionDue.Unlock()
	if kept != newer.OperationID {
		t.Fatal("a waiting merge replaced a newer backup's retention")
	}

	var reads atomic.Int32
	free := backupSpaceFree
	backupSpaceFree = func(root string) (uint64, error) { // fakeSpace restores it
		reads.Add(1)
		return free(root)
	}
	runBackupRetentionPass(t.Context(), s)
	perTry := reads.Swap(0)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunBackupRetention(ctx, s)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	awaitTest(t, ctx, "the merge that waits is not tried again", func() bool { return reads.Load() > perTry })
	release()
	awaitTest(t, ctx, "the merge did not run once there was room", func() bool {
		now, err := loadClusterBackupRun(s, run.OperationID)
		return err == nil && now.Error == ""
	})
	if _, _, err := backend.StatPoint(ctx, testCBTFolder+"/root"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the parent after its merge: %v", err)
	}
}
