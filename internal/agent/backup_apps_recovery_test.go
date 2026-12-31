// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Application backups' outage and recovery properties, proved through the host API: the command
// and journal paths a Controller uses, the real promotion of a member to master over the peer
// transport, and the real catalog rebuild. No Controller takes part in any run here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// appRecoveryLab is a master and a member over the real peer transport, as the promotion tests
// use, with Notes kept on host in two "This host" volumes, a backup repository the member can
// mount once promoted, and the member's backup peer requests answered as its Run loop does.
func appRecoveryLab(t *testing.T, host string) (lab *transferLab, f *fakeCluster, app protocol.Application, disk *restoreDisk) {
	t.Helper()
	return appRecoveryLabOf(t, host, 1)
}

// appRecoveryLabOf is appRecoveryLab with the given number of members.
func appRecoveryLabOf(t *testing.T, host string, members int) (lab *transferLab, f *fakeCluster, app protocol.Application, disk *restoreDisk) {
	t.Helper()
	ctx := context.Background()
	lab = promotionLab(t, members)
	master, member := lab.host("master-1"), lab.host("member-1")
	// This lab uses the default overlay and has never reserved custom Swarm network state.
	origReserved := localAppSwarmNetworksReserved
	localAppSwarmNetworksReserved = func() bool { return false }
	t.Cleanup(func() { localAppSwarmNetworksReserved = origReserved })
	f = newFakeCluster(t)
	settings := appsSettings("Notes")
	settings.HostIDs = []string{host}
	settings.Advanced.Mounts = []protocol.AppMount{{Service: "web", Path: "/data", Storage: protocol.AppStorage{Variable: "DATA", Target: protocol.AppStorageHost}}}
	if r := ExecuteApps(ctx, master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(ctx, master, f)
	}
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	app = appsRecord(t, master).Applications[0]
	disk = fakeRestoreDisk(t)
	disk.set(map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-1"})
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
	return lab, f, app, disk
}

// dispatchToMember admits cmd on the master as a Controller's request is, then dispatches the
// capture to the member that keeps the application as the master's Run loop does: over the peer
// API, once every host confirmed the application stopped. It returns the dispatch.
func dispatchToMember(t *testing.T, lab *transferLab, f *fakeCluster, cmd protocol.Command) pendingPeerBackup {
	t.Helper()
	ctx := context.Background()
	master := lab.host("master-1")
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("admission of %s = %+v", cmd.OperationID, response)
	}
	run, err := loadClusterBackupRun(master, cmd.OperationID)
	if err != nil || run.HostID != "member-1" {
		t.Fatalf("run = %+v, %v", run, err)
	}
	work, err := peerBackupWorkForCommand(master, cmd, run)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; {
		started := callPeerBackup(ctx, work)
		if started.err == nil && started.reply.Result.Status == "pending" {
			return work
		}
		if time.Now().After(deadline) {
			t.Fatalf("the member never started %s: %+v", cmd.OperationID, started)
		}
		appsPass(ctx, master, f)
		time.Sleep(5 * time.Millisecond)
	}
}

// executeOnMember executes the capture the member journaled, as its Run loop does, and records
// the outcome in its journal.
func executeOnMember(t *testing.T, member *Store, id string) protocol.Result {
	t.Helper()
	entry, ok := member.State.Journal[id]
	if !ok || !entry.PeerDispatched {
		t.Fatalf("member journal = %+v", entry)
	}
	result, err := executeBackupCommand(context.Background(), member.dir, copyState(member.State), *entry.Command)
	if err != nil {
		t.Fatal(err)
	}
	entry.Status, entry.Error, entry.ObservedAt = result.Status, result.Error, result.ObservedAt
	member.State.Journal[id] = entry
	return result
}

// captureOnMember takes a stopped point of the application on the member, all the way: admitted,
// dispatched, captured, and verified and catalogued by the master. The application runs again.
func captureOnMember(t *testing.T, lab *transferLab, f *fakeCluster, app protocol.Application, id string) protocol.BackupRun {
	t.Helper()
	ctx := context.Background()
	master := lab.host("master-1")
	work := dispatchToMember(t, lab, f, appBackupNow(id, app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true}))
	if result := executeOnMember(t, lab.host("member-1"), id); result.Status != "succeeded" {
		t.Fatalf("member capture = %+v", result)
	}
	settlePeerBackupCompletion(ctx, master, callPeerBackup(ctx, work))
	run, err := loadClusterBackupRun(master, id)
	if err != nil || run.Status != "succeeded" {
		t.Fatalf("run = %+v, %v", run, err)
	}
	appsPass(ctx, master, f)
	return run
}

// promoteMember powers the master off, as the operator does, with whatever it was doing cut off,
// and promotes the member through the real promotion path from the replica it last received.
func promoteMember(t *testing.T, lab *transferLab, f *fakeCluster) *Store {
	t.Helper()
	candidate := lab.host("member-1")
	before := peerState(t, lab.host("master-1")).Membership
	lab.powerOff("master-1")
	f.mu.Lock()
	f.silent["master-1"] = true
	f.mu.Unlock()
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("promote-member", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion = %+v", result)
	}
	requirePromoted(t, lab, candidate, before)
	return candidate
}

// A master change in the middle of a restore over an application: the member that becomes master
// takes the restore up from the replica of its run and the hold, which the old master had the
// members acknowledge before it changed a folder, before it put one in place and before it ended
// the hold, and finishes it. The application ends running on wholly restored data, with its record
// to match, nothing staged or kept, and the run settled.
func TestAppRestoreReplaceSurvivesAMasterChange(t *testing.T) {
	for _, tc := range []struct {
		name    string
		crashAt int // the disk step the old master stops at: 1 stages the folder, 2 puts it in place
		mode    string
		want    string
	}{
		{"after staging", 1, "after", "succeeded"},
		{"after the swap, unanswered", 2, "after", "succeeded"},
		{"before dropping the previous contents", 3, "before", "succeeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			lab, f, app, disk := appRecoveryLab(t, "member-1")
			master, volume := lab.host("master-1"), appspec.VolumeName(app.ID, "CONFIG")
			captureOnMember(t, lab, f, app, "point-1")
			disk.set(map[string]string{volume: "config-2"})
			before, _ := appsRecord(t, master).Application(app.ID)

			cmd := appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))
			if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
				t.Fatalf("admission = %+v", response)
			}
			cut, cancel := context.WithCancel(ctx)
			disk.arm(tc.crashAt, tc.mode, cancel)
			restoreWithPasses(t, master, f, cut, cmd)
			appRestoreWork.Wait()
			disk.arm(0, "", nil)

			promoted := promoteMember(t, lab, f)
			run := settleWithPasses(t, promoted, f, cmd.OperationID, context.Background)
			if run.Status != tc.want || tc.want == "succeeded" && run.Error != "" {
				t.Fatalf("restore after the master change = %+v", run)
			}
			live, stage, prev, _ := disk.snapshot()
			now, _ := appsRecord(t, promoted).Application(app.ID)
			want, revision := "config-2", before.Revision
			if tc.want == "succeeded" {
				want, revision = "config-1", before.Revision+1
			}
			if live[volume] != want || len(stage) != 0 || len(prev) != 0 || now.Revision != revision {
				t.Fatalf("folder %q (want %q), staged %v, kept %v, revision %d (want %d)", live[volume], want, stage, prev, now.Revision, revision)
			}
			if hold, deployed := appHeld(t, promoted, f, app); hold != nil || !deployed {
				t.Fatalf("after the master change: hold %+v, deployed %v", hold, deployed)
			}
		})
	}
}

// A member that does not take the master's replica pushes, yet answers its folder steps, is never
// left unable to take a restore up, even once the master recorded it behind. Cut off from the start,
// it is sent no folder change: the restore fails before staging, and the member, promoted from its
// older copy, finds the folders as they were. Cut off once the folder was swapped, the master keeps
// the application held and the previous contents in place, and the member, promoted from its copy,
// which knew the folders were being put in place, finishes the restore. Either way the application
// starts on folders and a record that match.
func TestAppRestoreReplaceChangesNoFolderAMemberCouldNotTakeUp(t *testing.T) {
	for _, tc := range []struct {
		cutAt  string
		behind bool // the master recorded the member behind, as it does once it has been silent past the grace
	}{{"", false}, {"swap", false}, {"", true}, {"swap", true}} {
		cutAt := tc.cutAt
		t.Run(map[string]string{"": "from the start", "swap": "after the swap"}[cutAt]+map[bool]string{false: "", true: ", recorded behind"}[tc.behind], func(t *testing.T) {
			ctx := context.Background()
			lab, f, app, disk := appRecoveryLab(t, "member-1")
			master, volume := lab.host("master-1"), appspec.VolumeName(app.ID, "CONFIG")
			captureOnMember(t, lab, f, app, "point-1")
			wait := appsMoveWait
			t.Cleanup(func() { appsMoveWait = wait })
			appsMoveWait = 5 * time.Second
			disk.set(map[string]string{volume: "config-2"})
			before, _ := appsRecord(t, master).Application(app.ID)
			if tc.behind {
				markMembersBehind(t, master, "member-1")
			}
			cut := func() { lab.drop("member-1", "!"+clusterReplicaPath) }
			if tc.behind {
				// It sends the replica pushes no answer at all, so it stays silent and recorded behind.
				cut = func() {
					lab.intercept.Store(func(host string, r *http.Request) {
						if host == "member-1" && strings.Contains(r.URL.Path, clusterReplicaPath) {
							panic(http.ErrAbortHandler)
						}
					})
				}
			}
			if cutAt == "" {
				cut()
			} else {
				disk.during = func(step string) {
					if step == cutAt {
						cut()
					}
				}
			}
			cmd := appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))
			if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
				t.Fatalf("admission = %+v", response)
			}
			result := restoreWithPasses(t, master, f, ctx, cmd)
			appRestoreWork.Wait()
			disk.during = nil
			if live, stage, prev, _ := disk.snapshot(); cutAt == "" && (result.Status != "failed" || live[volume] != "config-2" || len(stage) != 0) ||
				cutAt == "swap" && (result.Status != "needs_attention" || live[volume] != "config-1" || prev[volume] != "config-2") {
				t.Fatalf("restore without the member's acknowledgement = %+v, folder %q, staged %v, kept %v", result, live[volume], stage, prev)
			}

			promoted := promoteMember(t, lab, f)
			want, revision := "config-2", before.Revision
			if cutAt != "" { // the member's copy holds the restore from the swap on
				if run := settleWithPasses(t, promoted, f, cmd.OperationID, context.Background); run.Status != "succeeded" {
					t.Fatalf("restore on the promoted member = %+v", run)
				}
				want, revision = "config-1", before.Revision+1
			}
			runningAgain(t, promoted, f, app)
			live, stage, prev, _ := disk.snapshot()
			now, _ := appsRecord(t, promoted).Application(app.ID)
			if live[volume] != want || len(stage) != 0 || len(prev) != 0 || now.Revision != revision {
				t.Fatalf("after the master change: folder %q, staged %v, kept %v, revision %d of %d", live[volume], stage, prev, now.Revision, revision)
			}
		})
	}
}

// runningAgain runs the applications passes of s until the application is no longer held and is
// deployed again, as they run every few seconds on a master.
func runningAgain(t *testing.T, s *Store, f *fakeCluster, app protocol.Application) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		appsPass(context.Background(), s, f)
		if hold, deployed := appHeld(t, s, f, app); hold == nil && deployed {
			return
		}
		if time.Now().After(deadline) {
			hold, deployed := appHeld(t, s, f, app)
			t.Fatalf("the application never ran again: hold %+v, deployed %v, seen %+v", hold, deployed, appsPrevious().Apps[app.ID])
		}
	}
}

// A master change while a member captures its application stopped: the promoted member ends the
// hold of the run whose outcome the change left unknown, so the application starts again, and the
// capture, no longer a stopped copy, fails without publishing. A capture the member had finished
// and published before the master could learn of it is settled from the repository and catalogued.
func TestAppBackupSurvivesAMasterChangeMidCapture(t *testing.T) {
	t.Run("while reading", func(t *testing.T) {
		lab, f, app, _ := appRecoveryLab(t, "member-1")
		master, member := lab.host("master-1"), lab.host("member-1")
		read := readAppFolder
		t.Cleanup(func() { readAppFolder = read })
		reading, resume := make(chan struct{}, 1), make(chan struct{})
		readAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, live bool, w io.Writer) (vmhost.AppFolderCopy, error) {
			select {
			case reading <- struct{}{}:
			default:
			}
			<-resume
			return read(ctx, src, live, w)
		}
		dispatchToMember(t, lab, f, appBackupNow("capture-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true}))
		pushReplicas(t, master)
		done := make(chan protocol.Result, 1)
		go func() { done <- executeOnMember(t, member, "capture-1") }()
		<-reading

		promoted := promoteMember(t, lab, f)
		// The promoted master's tick leaves alone a capture its own journal still runs.
		reconcileAdoptedBackupRuns(context.Background(), promoted)
		if run, _ := loadClusterBackupRun(promoted, "capture-1"); run.Status != "needs_attention" {
			t.Fatalf("a capture still running here was settled: %+v", run)
		}
		runningAgain(t, promoted, f, app)
		close(resume)
		if result := <-done; result.Status != "failed" || !strings.Contains(result.Error, "no longer held stopped") {
			t.Fatalf("capture after the master change = %+v", result)
		}
		requireNoAppPoint(t, promoted, "capture-1", "failed")
	})
	t.Run("published, unobserved", func(t *testing.T) {
		ctx := context.Background()
		lab, f, app, _ := appRecoveryLab(t, "member-1")
		master, member := lab.host("master-1"), lab.host("member-1")
		dispatchToMember(t, lab, f, appBackupNow("capture-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true}))
		pushReplicas(t, master)
		if result := executeOnMember(t, member, "capture-1"); result.Status != "succeeded" {
			t.Fatalf("member capture = %+v", result)
		}
		promoted := promoteMember(t, lab, f)
		runningAgain(t, promoted, f, app)
		for range 2 { // as the promoted master's Run loop does on every tick; the second changes nothing
			reconcileAdoptedBackupRuns(ctx, promoted)
		}
		run, err := loadClusterBackupRun(promoted, "capture-1")
		if err != nil || run.Status != "succeeded" {
			t.Fatalf("published run after the master change = %+v, %v", run, err)
		}
		if point, err := refreshedPoint(context.Background(), promoted, "repo-1", runPoint(t, promoted, "capture-1")); err != nil || point.SourceAppID != app.ID {
			t.Fatalf("catalogued point = %+v, %v", point, err)
		}
	})
}

// A master change while the master itself captures: the promoted member settles the run from the
// repository once the operator confirmed the old master powered off, as for a VM: failed when it
// published nothing, succeeded and catalogued when it published the point before it stopped.
func TestAppBackupOfThePoweredOffMasterSettlesFromTheRepository(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(map[bool]string{false: "nothing published", true: "published"}[published], func(t *testing.T) {
			ctx := context.Background()
			lab, f, app, _ := appRecoveryLab(t, "master-1")
			master := lab.host("master-1")
			read := readAppFolder
			t.Cleanup(func() { readAppFolder = read })
			reading, resume := make(chan struct{}, 1), make(chan struct{})
			readAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, live bool, w io.Writer) (vmhost.AppFolderCopy, error) {
				select {
				case reading <- struct{}{}:
				default:
				}
				<-resume
				if err := ctx.Err(); err != nil {
					return vmhost.AppFolderCopy{}, err
				}
				return read(ctx, src, live, w)
			}
			cmd := appBackupNow("capture-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
			if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
				t.Fatalf("admission = %+v", response)
			}
			// The master captures, its applications passes holding the application, until it reads.
			cut, stop := context.WithCancel(ctx)
			done := make(chan protocol.Result, 1)
			go func() {
				result, _ := executeBackupCommand(cut, master.dir, copyState(master.State), cmd)
				done <- result
			}()
			for held := false; !held; {
				select {
				case <-reading:
					held = true
				case <-time.After(10 * time.Millisecond):
					appsPass(ctx, master, f)
				}
			}
			pushReplicas(t, master)
			if published {
				// The master publishes and settles the point, and stops before it replicates that.
				close(resume)
				if result := <-done; result.Status != "succeeded" {
					t.Fatalf("capture = %+v", result)
				}
			}
			promoted := promoteMember(t, lab, f)
			for range 2 { // as the promoted master's Run loop does on every tick; the second changes nothing
				reconcileAdoptedBackupRuns(ctx, promoted)
			}
			if published {
				if point, err := refreshedPoint(context.Background(), promoted, "repo-1", runPoint(t, promoted, "capture-1")); err != nil || point.SourceAppID != app.ID {
					t.Fatalf("catalogued point = %+v, %v", point, err)
				}
				if run, _ := loadClusterBackupRun(promoted, "capture-1"); run.Status != "succeeded" {
					t.Fatalf("run = %+v", run)
				}
			} else {
				requireNoAppPoint(t, promoted, "capture-1", "failed")
			}
			appsPass(ctx, promoted, f)
			if hold, _ := appHeld(t, promoted, f, app); hold != nil {
				t.Fatalf("the settled run still holds the application: %+v", hold)
			}
			stop()
			if !published {
				close(resume) // the powered-off master's capture never goes on
				<-done
			}
		})
	}
}

// requireNoAppPoint checks that run id settled as want with no point: none catalogued and none
// published in the repository.
func requireNoAppPoint(t *testing.T, s *Store, id, want string) {
	t.Helper()
	run, err := loadClusterBackupRun(s, id)
	if err != nil || run.Status != want {
		t.Fatalf("run = %+v, %v", run, err)
	}
	if _, err := refreshedPoint(context.Background(), s, run.RepositoryID, run.RecoveryPointID); !errors.Is(err, errBackupNotListed) {
		t.Fatalf("a point was catalogued: %v", err)
	}
	if _, _, err := testBackupRepositoryStorage(t, s, run.RepositoryID).StatPoint(context.Background(), run.PointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the repository holds a point: %v", err)
	}
}

// noControllerRuns is the backup lab after a scheduled backup of Notes and a restore over it ran
// with no Controller at all: Core's schedule ticks, its journal and its applications passes do
// everything. The restore was admitted as a Controller's request is, and never driven by it. A
// paused VM job, and a VM run and point recorded before application backups, are there too. It returns the point's ID.
func noControllerRuns(t *testing.T) (master *Store, f *fakeCluster, app protocol.Application, disk *restoreDisk, captureID string) {
	t.Helper()
	ctx := context.Background()
	master, _, f, app = appBackupLab(t)
	disk = fakeRestoreDisk(t)
	volume := appspec.VolumeName(app.ID, "CONFIG")
	disk.set(map[string]string{volume: "config-1", appspec.VolumeName(app.ID, "DATA"): "data-1"})
	seedPromotionBackupVM(t, master)
	vmPolicy := testPolicy()
	vmPolicy.Enabled = false // its VM captures are not this test's
	if _, err := UpsertClusterBackupPolicy(master, vmPolicy); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: "vm-run", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1",
		RepositoryID: "repo-1", RecoveryPointID: "vm-run", PointPath: "site/cluster-1/vms/guest/vm-run", Stage: "published", Status: "succeeded", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	saved, err := UpsertClusterBackupPolicy(master, appBackupPolicy(app, map[string]bool{"CONFIG": true, "DATA": true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(master, saved.NextDispatchAt); err != nil {
		t.Fatal(err)
	}
	captureID = protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, saved.NextDispatchAt)
	if next := nextManagedCommand(master.State.Journal, "", nil); next != captureID {
		t.Fatalf("the journal runs %q next, not the ticked capture", next)
	}
	result := captureWithPasses(t, master, f, *master.State.Journal[captureID].Command)
	if err := completeBackgroundManagedCommand(master, managedCompletion{result: result, background: true}, nil); err != nil || result.Status != "succeeded" {
		t.Fatalf("scheduled capture = %+v, %v", result, err)
	}
	if run, _ := loadClusterBackupRun(master, captureID); run.Kind != protocol.BackupKindScheduled || run.Status != "succeeded" || run.AppStoppedSeconds < 0 {
		t.Fatalf("scheduled run = %+v", run)
	}
	appsPass(ctx, master, f)

	disk.set(map[string]string{volume: "config-2"})
	before, _ := appsRecord(t, master).Application(app.ID)
	restore := protocol.Command{OperationID: "restore-1", Kind: protocol.BackupKindAppRestoreReplace,
		AppRestoreReplace: &protocol.AppRestoreReplaceRequest{AppID: app.ID, RepositoryID: "repo-1", RecoveryPointID: runPoint(t, master, captureID), ConfirmReplace: true}}
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &restore}); response.Err != nil || response.Result.Status != "pending" {
		t.Fatalf("admission = %+v", response)
	}
	// Nothing executes the journal entry: the applications passes take the reserved restore up.
	if run := settleWithPasses(t, master, f, restore.OperationID, context.Background); run.Status != "succeeded" {
		t.Fatalf("restore = %+v", run)
	}
	steps := disk.steps
	// The journal entry, executed late, reports the run's outcome and changes nothing.
	late, err := executeBackupCommand(ctx, master.dir, copyState(master.State), restore)
	if err != nil || late.Status != "succeeded" || disk.steps != steps {
		t.Fatalf("late journal execution = %+v, %v (%d more steps)", late, err, disk.steps-steps)
	}
	if err := completeBackgroundManagedCommand(master, managedCompletion{result: late, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	live, _, _, _ := disk.snapshot()
	now2, _ := appsRecord(t, master).Application(app.ID)
	if live[volume] != "config-1" || live[appspec.VolumeName(app.ID, "DATA")] != "data-1" || now2.Revision != before.Revision+1 {
		t.Fatalf("restored folders %v, revision %d of %d", live, now2.Revision, before.Revision)
	}
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the restore: hold %+v, deployed %v", hold, deployed)
	}
	for _, id := range []string{captureID, "restore-1"} {
		if entry := master.State.Journal[id]; entry.Status != "succeeded" {
			t.Fatalf("journal %s = %+v", id, entry)
		}
	}
	return master, f, app, disk, captureID
}

// A fresh Controller, keeping nothing of its own, adopts every application job, run, point and
// hold from the master's reports and from its inventory pages.
func TestFreshControllerAdoptsApplicationBackups(t *testing.T) {
	master, _, app, _, captureID := noControllerRuns(t)
	held := appBackupNow("held-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, held); err != nil {
		t.Fatal(err)
	}
	if err := placeAppBackupHold(context.Background(), master, app.ID, held.OperationID); err != nil {
		t.Fatal(err)
	}
	type seen struct {
		policies, runs, points []string
		hold                   bool
	}
	// session connects a Controller and returns what each of its reports carried and, after them,
	// what its inventory pages list.
	session := func() (reports []seen, pages seen) {
		t.Helper()
		var requests []protocol.ReportRequest
		_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var request protocol.ReportRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
			}
			requests = append(requests, request)
			json.NewEncoder(w).Encode(protocol.ReportResponse{})
		}))
		master.State.Controller, master.State.TrustPEM, master.State.CertificatePEM, master.State.KeyPEM = identity.Controller, identity.TrustPEM, identity.CertificatePEM, identity.KeyPEM
		for range 2 {
			if err := report(context.Background(), master, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
				t.Fatal(err)
			}
		}
		for _, request := range requests {
			var got seen
			managed := request.Inventory.Managed
			for _, policy := range managed.BackupPolicies {
				got.policies = append(got.policies, policy.ID)
			}
			slices.Sort(got.policies)
			for _, a := range managed.Apps.Applications {
				got.hold = got.hold || a.Application.BackupHold != nil
			}
			reports = append(reports, got)
		}
		handler := statsChannelHandler(http.NotFoundHandler(), master)
		get := func(path string, out any) {
			t.Helper()
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), out) != nil {
				t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
			}
		}
		var runs protocol.BackupRunPage
		get("/backup-runs", &runs)
		for _, run := range runs.Items {
			pages.runs = append(pages.runs, run.OperationID)
		}
		var points protocol.BackupCatalogPage
		get("/backup-catalog", &points)
		for _, point := range points.Items {
			pages.points = append(pages.points, point.ID)
		}
		slices.Sort(pages.runs)
		slices.Sort(pages.points)
		return reports, pages
	}

	fresh, freshPages := session()
	everything := seen{policies: []string{"pol-1", "pol-apps"}, hold: true}
	wantRuns := []string{"held-1", "restore-1", "vm-run", captureID}
	slices.Sort(wantRuns)
	if !reflect.DeepEqual(fresh, []seen{everything, everything}) ||
		!reflect.DeepEqual(freshPages, seen{runs: wantRuns, points: []string{runPoint(t, master, captureID)}}) {
		t.Fatalf("a fresh Controller saw reports %+v and pages %+v", fresh, freshPages)
	}
}

// A cluster is rebuilt: its host, reinstalled under the same name, makes a cluster with a fresh ID,
// registers the repository and rebuilds its catalog from the repository alone, then recreates the
// application from its point. The operator only confirms the old cluster no longer runs it; the
// application comes back with its ID, stack, name, answers (passwords included) and folders.
func TestAppRecreateOnARebuiltClusterFromTheRepositoryAlone(t *testing.T) {
	ctx := context.Background()
	old, _, f, app := appBackupLab(t)
	disk := fakeRestoreDisk(t)
	disk.set(map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-1", appspec.VolumeName(app.ID, "DATA"): "data-1"})
	if err := changeClusterApps(ctx, old, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Compose = backupTestApplication(app.ID, "Notes").Compose
		a.Applications[0].Settings.Answers = map[string]string{"PORT": "9090", "SECRET": "hunter2-long"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if result := captureWithPasses(t, old, f, appBackupNow("point-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true, "DATA": true})); result.Status != "succeeded" {
		t.Fatalf("capture = %+v", result)
	}
	original, _ := appsRecord(t, old).Application(app.ID)
	pointID := runPoint(t, old, "point-1")
	repo, err := GetClusterBackupRepository(old, "repo-1")
	if err != nil {
		t.Fatal(err)
	}

	// The old cluster and its hosts are gone; only the repository is left.
	rebuilt := peerStore(t, "master-1", "cluster-2")
	if err := EnsureClusterMembership(rebuilt); err != nil {
		t.Fatal(err)
	}
	setMemberPeerOrigin(t, rebuilt, "master-1", "https://192.0.2.20:7443")
	f = newFakeCluster(t)
	disk = fakeRestoreDisk(t) // the new host keeps no folder of the application
	if _, err := upsertTestBackupRepository(rebuilt, protocol.BackupRepository{ID: "repo-new", ClusterID: "cluster-2", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: repo.Source, MountPath: repo.MountPath}); err != nil {
		t.Fatal(err)
	}
	rebuild := protocol.Command{OperationID: "rebuild-1", Kind: "backup-repository-refresh", BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-new"}}
	if reserved := acceptBackupRequest(ctx, rebuilt, BackupRequest{Command: &rebuild, ReserveOnly: true}); reserved.Err != nil || reserved.Result.Status != "pending" {
		t.Fatalf("rebuild admission = %+v", reserved)
	}
	if response := acceptBackupRequestUnrecorded(ctx, rebuilt, BackupRequest{Command: &rebuild}); response.Err != nil || response.Result.Status != "succeeded" {
		t.Fatalf("rebuild = %+v", response)
	}
	point, err := refreshedPoint(context.Background(), rebuilt, "repo-new", pointID)
	if err != nil || point.SourceAppID != app.ID || point.ClusterID != "cluster-1" {
		t.Fatalf("rebuilt catalog point = %+v, %v", point, err)
	}

	choices := protocol.AppRestoreRecreateRequest{RepositoryID: "repo-new", RecoveryPointID: pointID}
	r := ExecuteAppsRequest(ctx, rebuilt, protocol.ClusterRequest{RequestID: "r-1", ClusterID: "cluster-2", HostID: "master-1", Action: protocol.AppsRequestBackupPoint,
		Apps: &protocol.AppsQuery{RepositoryID: "repo-new", RecoveryPointID: pointID, Recreate: &choices}})
	if r.Status != "succeeded" || r.Apps.BackupPoint == nil || !r.Apps.BackupPoint.ForeignCluster || r.Apps.BackupPoint.Refusal != "" ||
		!maps.Equal(previewActions(r.Apps.BackupPoint), map[string]string{"CONFIG": "new master-1", "DATA": "new master-1"}) {
		t.Fatalf("recreate preview = %+v", r)
	}
	cmd := protocol.Command{OperationID: "recreate-1", Kind: protocol.BackupKindAppRestoreRecreate, AppRestoreRecreate: &choices}
	if response := acceptBackupRequest(ctx, rebuilt, BackupRequest{Command: &cmd}); !errors.Is(response.Err, ErrBackupConflict) {
		t.Fatalf("an unconfirmed recreate of another cluster's point = %+v", response)
	}
	confirmed := choices
	confirmed.ConfirmForeignCluster = true
	cmd.AppRestoreRecreate = &confirmed
	if response := acceptBackupRequest(ctx, rebuilt, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
		t.Fatalf("admission = %+v", response)
	}
	if run := settleWithPasses(t, rebuilt, f, cmd.OperationID, context.Background); run.Status != "succeeded" {
		t.Fatalf("recreate = %+v", run)
	}
	live, _, _, _ := disk.snapshot()
	recreated, ok := appsRecord(t, rebuilt).Application(app.ID)
	if want := original.Settings; !ok || live[appspec.VolumeName(app.ID, "CONFIG")] != "config-1" || live[appspec.VolumeName(app.ID, "DATA")] != "data-1" ||
		!reflect.DeepEqual(recreated.Settings, want) || recreated.Compose != original.Compose || recreated.StackName() != original.StackName() {
		t.Fatalf("recreated %+v with folders %v; want %+v", recreated.Settings, live, want)
	}
	if hold, deployed := appHeld(t, rebuilt, f, app); hold != nil || !deployed {
		t.Fatalf("after the recreate: hold %+v, deployed %v", hold, deployed)
	}
}

// A Controller that lost an answer sends the same request again under its operation ID: before the
// run ends, it is the same run; after, it is the run's outcome, with nothing captured or restored
// again; with other input, it is refused. A master that holds no journal of the operation, as one
// that took over, answers from the run record without doing the work again.
func TestAppBackupRetriesWithTheSameOperationIDAreIdempotent(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	disk := fakeRestoreDisk(t)
	volume := appspec.VolumeName(app.ID, "CONFIG")
	disk.set(map[string]string{volume: "config-1"})
	submit := func(cmd protocol.Command) BackupResponse {
		t.Helper()
		return acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd})
	}
	runs := func() int {
		t.Helper()
		all, err := listClusterBackupRuns(master)
		if err != nil {
			t.Fatal(err)
		}
		return len(all)
	}
	execute := func(cmd protocol.Command) protocol.Result {
		t.Helper()
		result := restoreWithPasses(t, master, f, ctx, cmd)
		if err := completeBackgroundManagedCommand(master, managedCompletion{result: result, background: true}, nil); err != nil {
			t.Fatal(err)
		}
		return result
	}

	capture := appBackupNow("capture-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	restore := protocol.Command{OperationID: "restore-1", Kind: protocol.BackupKindAppRestoreReplace,
		AppRestoreReplace: &protocol.AppRestoreReplaceRequest{AppID: app.ID, RepositoryID: "repo-1", ConfirmReplace: true}}
	other := map[string]protocol.Command{"capture-1": appBackupNow("capture-1", app.ID, protocol.BackupCaptureOnline, map[string]bool{"CONFIG": true})}
	otherRestore := restore
	otherRestore.AppRestoreReplace = &protocol.AppRestoreReplaceRequest{AppID: app.ID, RepositoryID: "repo-1", RecoveryPointID: "capture-2", ConfirmReplace: true}
	other["restore-1"] = otherRestore
	for _, cmd := range []protocol.Command{capture, restore} {
		if cmd.AppRestoreReplace != nil {
			cmd.AppRestoreReplace.RecoveryPointID = runPoint(t, master, "capture-1")
		}
		appsPass(ctx, master, f) // the capture's hold ends on the pass after it settles
		before := runs()
		for range 2 {
			if response := submit(cmd); response.Err != nil || response.Result.Status != "pending" {
				t.Fatalf("%s submitted = %+v", cmd.OperationID, response)
			}
		}
		if runs() != before+1 {
			t.Fatalf("%s: two submissions made %d runs", cmd.OperationID, runs()-before)
		}
		if response := submit(other[cmd.OperationID]); !errors.Is(response.Err, ErrBackupConflict) {
			t.Fatalf("%s with other input = %+v", cmd.OperationID, response)
		}
		if result := execute(cmd); result.Status != "succeeded" {
			t.Fatalf("%s = %+v", cmd.OperationID, result)
		}
		if cmd.Kind == protocol.BackupKindAppBackupNow {
			disk.set(map[string]string{volume: "config-2"})
		}
		steps := disk.steps
		if response := submit(cmd); response.Err != nil || response.Result.Status != "succeeded" {
			t.Fatalf("%s submitted again after it ended = %+v", cmd.OperationID, response)
		}
		// A master with no journal of it, as one that took over, journals it again, and its execution
		// answers from the run record.
		delete(master.State.Journal, cmd.OperationID)
		if response := submit(cmd); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
			t.Fatalf("%s submitted to a master without its journal = %+v", cmd.OperationID, response)
		}
		if result := execute(cmd); result.Status != "succeeded" || runs() != before+1 || disk.steps != steps {
			t.Fatalf("%s executed again = %+v, %d runs, %d steps", cmd.OperationID, result, runs()-before, disk.steps-steps)
		}
	}
	live, _, _, _ := disk.snapshot()
	if live[volume] != "config-1" {
		t.Fatalf("folder = %q", live[volume])
	}
	if points, _ := listedTestPoints(master); len(points) != 1 {
		t.Fatalf("catalog = %+v", points)
	}
}

// The recreate preview asks each of the application's other hosts whether it keeps the application's
// "This host" data once per preview: a host that does not answer is named unknown for every folder
// without being asked again, and one the operator confirmed powered off is never asked.
func TestAppRecreatePreviewAsksEachOtherHostOnce(t *testing.T) {
	lab, f, app, disk := appRecoveryLab(t, "member-1")
	master := lab.host("master-1")
	disk.set(map[string]string{appspec.VolumeName(app.ID, "DATA"): "data-1"})
	captureOnMember(t, lab, f, app, "point-1")
	removeAppWithPasses(t, master, f, app.ID)
	exists := appFolderExists
	t.Cleanup(func() { appFolderExists = exists })
	var asked atomic.Int32
	var failing atomic.Bool
	appFolderExists = func(ctx context.Context, src vmhost.AppFolderSource) (bool, error) {
		if ctx.Value(http.ServerContextKey) == nil {
			return false, nil // the master keeps nothing of the application
		}
		asked.Add(1)
		if failing.Load() {
			return false, errors.New("docker is not answering")
		}
		return exists(ctx, src)
	}
	preview := func() map[string][2][]string {
		t.Helper()
		asked.Store(0)
		read := recreatePreview(t, master, &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: runPoint(t, master, "point-1"), HostID: "master-1"})
		out := map[string][2][]string{}
		for _, folder := range read.Restore {
			out[folder.Variable] = [2][]string{folder.KeptOn, folder.KeptOnUnknown}
		}
		return out
	}
	kept, unknown := [2][]string{{"member-1"}, nil}, [2][]string{nil, {"member-1"}}
	if got := preview(); !reflect.DeepEqual(got, map[string][2][]string{"CONFIG": kept, "DATA": kept}) || asked.Load() != 2 {
		t.Fatalf("kept on the member = %v after %d questions", got, asked.Load())
	}
	failing.Store(true)
	if got := preview(); !reflect.DeepEqual(got, map[string][2][]string{"CONFIG": unknown, "DATA": unknown}) || asked.Load() != 1 {
		t.Fatalf("with the member not answering = %v after %d questions", got, asked.Load())
	}
	failing.Store(false)
	lab.powerOff("member-1")
	clusterVMMu.Lock()
	err := recordClusterHostsPoweredOffLocked(master, []string{"member-1"})
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := preview(); !reflect.DeepEqual(got, map[string][2][]string{"CONFIG": unknown, "DATA": unknown}) || asked.Load() != 0 {
		t.Fatalf("with the member confirmed powered off = %v after %d questions", got, asked.Load())
	}
}

// A member's stopped capture asks the master, once it has read the folders, that the run still holds
// the application: the master may have ended the hold, here for a run it no longer counts as
// pending, before the member's copy of the record shows it.
func TestAppBackupOnAMemberFailsOnceTheMasterEndedTheHold(t *testing.T) {
	ctx := context.Background()
	lab, f, app, _ := appRecoveryLab(t, "member-1")
	master, member := lab.host("master-1"), lab.host("member-1")
	read := readAppFolder
	t.Cleanup(func() { readAppFolder = read })
	reading, resume := make(chan struct{}, 1), make(chan struct{})
	readAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, live bool, w io.Writer) (vmhost.AppFolderCopy, error) {
		select {
		case reading <- struct{}{}:
		default:
		}
		<-resume
		return read(ctx, src, live, w)
	}
	dispatchToMember(t, lab, f, appBackupNow("capture-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true}))
	pushReplicas(t, master)
	done := make(chan protocol.Result, 1)
	go func() { done <- executeOnMember(t, member, "capture-1") }()
	<-reading

	lab.drop("member-1", "!"+clusterReplicaPath)
	run, err := loadClusterBackupRun(master, "capture-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := SettleClusterBackupRun(master, appBackupRunOutcome(run, run.Stage, "needs_attention", "the run stalled", time.Now().UTC()), nil); err != nil {
		t.Fatal(err)
	}
	appsPass(ctx, master, f)
	if hold, _ := appHeld(t, master, f, app); hold != nil {
		t.Fatalf("the master kept the hold of a run that is not pending: %+v", hold)
	}
	close(resume)
	if result := <-done; result.Status != "failed" || !strings.Contains(result.Error, "no longer held stopped") {
		t.Fatalf("capture after the master ended the hold = %+v", result)
	}
	if _, _, err := testBackupRepositoryStorage(t, master, "repo-1").StatPoint(ctx, run.PointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the member published a point: %v", err)
	}
}

// silence cuts a member off: it answers no peer request and runs no applications pass.
func silence(lab *transferLab, f *fakeCluster, host string) {
	lab.drop(host, "!*")
	f.mu.Lock()
	f.silent[host] = true
	f.mu.Unlock()
}

// A member that falls silent once a restore's folders are in place keeps the application held: a
// member promoted from an older copy could not finish the restore. Ejecting it settles that. The
// eject is admitted while the restore waits for nothing else from it, and the next applications
// pass finishes the restore and starts the application on the restored data. It is still refused
// while the member owns a cluster VM.
func TestEjectingASilentMemberLetsAHeldRestoreFinish(t *testing.T) {
	for _, members := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d hosts", members+1), func(t *testing.T) {
			ctx := context.Background()
			lab, f, app, disk := appRecoveryLabOf(t, "master-1", members)
			master, volume, gone := lab.host("master-1"), appspec.VolumeName(app.ID, "CONFIG"), fmt.Sprintf("member-%d", members)
			if result := captureWithPasses(t, master, f, appBackupNow("point-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})); result.Status != "succeeded" {
				t.Fatalf("capture = %+v", result)
			}
			runningAgain(t, master, f, app)
			wait := appsMoveWait
			t.Cleanup(func() { appsMoveWait = wait })
			appsMoveWait = 5 * time.Second
			disk.set(map[string]string{volume: "config-2"})
			disk.during = func(step string) {
				if step == "swap" {
					silence(lab, f, gone)
				}
			}
			cmd := appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))
			if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
				t.Fatalf("admission = %+v", response)
			}
			result := restoreWithPasses(t, master, f, ctx, cmd)
			appRestoreWork.Wait()
			disk.during = nil
			if hold, _ := appHeld(t, master, f, app); result.Status != "needs_attention" || hold == nil {
				t.Fatalf("restore with a silent member = %+v, hold %+v", result, hold)
			}

			vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", gone)
			writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: vm.ID, HostID: gone, State: "running", Epoch: 1, Spec: *vm})
			if refused := ExecuteClusterTransfer(ctx, master, transferCommand("eject-vm", "eject", gone, "master-1")); refused.Status == "succeeded" || !strings.Contains(refused.Error, vm.ID) {
				t.Fatalf("eject of a member that owns a VM = %+v", refused)
			}
			clusterVMMu.Lock()
			state, err := loadClusterVMs(master)
			if err == nil {
				delete(state.VMs, vm.ID)
				err = saveClusterVMs(master, state)
			}
			clusterVMMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if ejected := ExecuteClusterTransfer(ctx, master, transferCommand("eject-1", "eject", gone, "master-1")); ejected.Status != "succeeded" {
				t.Fatalf("eject of the silent member = %+v", ejected)
			}
			if run := settleWithPasses(t, master, f, "restore-1", context.Background); run.Status != "succeeded" {
				t.Fatalf("restore after the eject = %+v", run)
			}
			runningAgain(t, master, f, app)
			if live, stage, prev, _ := disk.snapshot(); live[volume] != "config-1" || len(stage) != 0 || len(prev) != 0 {
				t.Fatalf("after the eject: folder %q, staged %v, kept %v", live[volume], stage, prev)
			}
		})
	}
}

// The eject that would let a restore finish is refused for the host that keeps the restored
// folders: the restore needs it to put them back or finish them.
func TestEjectIsRefusedForTheHostARestoreChanges(t *testing.T) {
	ctx := context.Background()
	lab, f, app, disk := appRecoveryLab(t, "member-1")
	master := lab.host("master-1")
	captureOnMember(t, lab, f, app, "point-1")
	entry := master.State.Journal["point-1"] // as the master's Run loop records the settled capture
	entry.Status = "succeeded"
	master.State.Journal["point-1"] = entry
	wait := appsMoveWait
	t.Cleanup(func() { appsMoveWait = wait })
	appsMoveWait = 5 * time.Second
	disk.set(map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-2"})
	disk.during = func(step string) {
		if step == "swap" {
			lab.drop("member-1", "!"+clusterReplicaPath)
		}
	}
	cmd := appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
		t.Fatalf("admission = %+v", response)
	}
	if result := restoreWithPasses(t, master, f, ctx, cmd); result.Status != "needs_attention" {
		t.Fatalf("restore = %+v", result)
	}
	appRestoreWork.Wait()
	disk.during = nil
	if refused := ExecuteClusterTransfer(ctx, master, transferCommand("eject-1", "eject", "member-1", "master-1")); refused.Status == "succeeded" ||
		!strings.Contains(refused.Error, "backup or restore restore-1 ("+protocol.BackupKindAppRestoreReplace+") has not finished") {
		t.Fatalf("eject of the restore's host = %+v", refused)
	}
}

// A stopped capture waiting for a silent member, where the application may run, to confirm it
// stopped goes on once the member is ejected, and settles, ending the hold.
func TestEjectingASilentMemberLetsAHeldCaptureFinish(t *testing.T) {
	ctx := context.Background()
	lab, f, app, _ := appRecoveryLab(t, "master-1")
	master := lab.host("master-1")
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Settings.HostIDs = nil // it may run on any host, so every host is asked
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	runningAgain(t, master, f, app)
	cmd := appBackupNow("capture-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
		t.Fatalf("admission = %+v", response)
	}
	silence(lab, f, "member-1")
	done := make(chan protocol.Result, 1)
	go func() {
		result, _ := executeBackupCommand(ctx, master.dir, copyState(master.State), cmd)
		done <- result
	}()
	deadline := time.Now().Add(10 * time.Second)
	for waiting := false; !waiting; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for stopped capture to await member-1: %q", appsPrevious().Apps[app.ID].Error)
		}
		appsPass(ctx, master, f)
		hold, _ := appHeld(t, master, f, app)
		_, awaiting := appBackupAwaitingHosts.Load(master.dir + "/capture-1")
		waiting = hold != nil && awaiting && strings.Contains(appsPrevious().Apps[app.ID].Error, "member-1")
	}
	if ejected := ExecuteClusterTransfer(ctx, master, transferCommand("eject-1", "eject", "member-1", "master-1")); ejected.Status != "succeeded" {
		t.Fatalf("eject of the silent member = %+v", ejected)
	}
	finishDeadline := time.After(10 * time.Second)
	for {
		select {
		case result := <-done:
			if result.Status != "succeeded" {
				t.Fatalf("capture after the eject = %+v", result)
			}
			appsPass(ctx, master, f)
			if hold, _ := appHeld(t, master, f, app); hold != nil {
				t.Fatalf("the settled capture still holds the application: %+v", hold)
			}
			return
		case <-finishDeadline:
			t.Fatal("timed out waiting for held capture to finish after eject")
		case <-time.After(10 * time.Millisecond):
			appsPass(ctx, master, f)
		}
	}
}
