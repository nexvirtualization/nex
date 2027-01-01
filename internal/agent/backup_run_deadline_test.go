// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// watchedSinceLongAgo makes this process an observer of runs older than the stall window, as a
// master that has been running for a day is.
func watchedSinceLongAgo(t *testing.T) {
	previous := backupRunsWatchedSince
	backupRunsWatchedSince = time.Time{}
	t.Cleanup(func() { backupRunsWatchedSince = previous })
}

// shortStallLimit lets a worker that moves no data reach its deadline within the test.
func shortStallLimit(t *testing.T) {
	previous := stalledRunLimit
	stalledRunLimit = 200 * time.Millisecond
	t.Cleanup(func() { stalledRunLimit = previous })
}

// A member run still pending past stalledRunLimit settles needs_attention with a reason
// and stays observable, so a later member result still lands on it.
func TestStalledMemberRunSettlesNeedsAttention(t *testing.T) {
	watchedSinceLongAgo(t)
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	old := boundsRun(master, "old", member.State.HostID, "pending")
	old.CreatedAt = time.Now().UTC().Add(-13 * time.Hour)
	if err := saveClusterBackupRun(master, old); err != nil {
		t.Fatal(err)
	}
	nextPendingPeerBackup(master, peerBackoff{}, time.Now())
	run, err := loadClusterBackupRun(master, "old")
	if err != nil || run.Status != "needs_attention" || run.Stage != "run_deadline" || !strings.Contains(run.Error, "Check that host") {
		t.Fatalf("stalled run = %+v, %v", run, err)
	}
	fresh := boundsRun(master, "fresh", member.State.HostID, "pending")
	fresh.CreatedAt = time.Now().UTC()
	if reason := stalledPeerBackupReason(fresh, time.Now()); reason != "" {
		t.Fatalf("a run within the limit was settled: %s", reason)
	}
}

// The direct wait settles its run at the deadline even when the member no longer answers,
// and when a responding member keeps returning non-terminal pending.
func TestWaitPeerBackupTerminalStopsAtDeadline(t *testing.T) {
	watchedSinceLongAgo(t)
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	work := pendingPeerBackup{run: protocol.BackupRun{OperationID: "wait", Status: "pending", CreatedAt: time.Now().UTC()}, client: down.Client(),
		member: protocol.ClusterMember{HostID: "member-1", PeerOrigin: down.URL}}
	if got := waitPeerBackupTerminal(context.Background(), work); got.err == nil {
		t.Fatalf("a run inside the limit was settled: %+v", got.reply.Result)
	}
	work.run.CreatedAt = time.Now().UTC().Add(-13 * time.Hour)
	got := waitPeerBackupTerminal(context.Background(), work)
	if got.err != nil || got.reply.Result.Status != "needs_attention" || got.reply.Result.Error == "" ||
		got.reply.Run == nil || got.reply.Run.Stage != "run_deadline" {
		t.Fatalf("stalled wait = %+v, %v", got.reply, got.err)
	}

	intent := strings.Repeat("a", 64)
	hungRun := protocol.BackupRun{OperationID: "hung", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", HostID: "member-1",
		RepositoryID: "repo-1", VMID: "vm-1", RecoveryPointID: "hung", IntentSHA256: intent, Status: "pending",
		Stage: "capturing", CreatedAt: time.Now().UTC().Add(-13 * time.Hour)}
	pending := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(clusterBackupPeerResponse{
			Result: protocol.Result{OperationID: hungRun.OperationID, Status: "pending"}, IntentSHA256: intent,
			Run: &protocol.BackupRun{OperationID: hungRun.OperationID, Kind: hungRun.Kind, ClusterID: hungRun.ClusterID, HostID: hungRun.HostID,
				RepositoryID: hungRun.RepositoryID, VMID: hungRun.VMID, RecoveryPointID: hungRun.RecoveryPointID,
				IntentSHA256: intent, Status: "pending", Stage: "capturing"},
		})
	}))
	defer pending.Close()
	hung := pendingPeerBackup{
		run: hungRun, client: pending.Client(), member: protocol.ClusterMember{HostID: hungRun.HostID, PeerOrigin: pending.URL},
		repo: protocol.BackupRepository{Kind: protocol.BackupRepoKindNFS},
	}
	hungGot := waitPeerBackupTerminal(context.Background(), hung)
	if hungGot.err != nil || hungGot.reply.Result.Status != "needs_attention" || hungGot.reply.Run == nil || hungGot.reply.Run.Stage != "run_deadline" {
		t.Fatalf("hung pending wait = %+v, %v", hungGot.reply, hungGot.err)
	}
}

func TestLocalRunDeadlinePreservesWorkerAndLateCompletion(t *testing.T) {
	watchedSinceLongAgo(t)
	shortStallLimit(t)
	master := seedBackupMaster(t)
	run := boundsRun(master, "local", master.State.HostID, "pending")
	run.CreatedAt = time.Now().UTC().Add(-13 * time.Hour)
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var once sync.Once
	stalled, finished := make(chan managedCompletion, 1), make(chan managedCompletion, 1)
	received := false
	t.Cleanup(func() {
		once.Do(func() { close(release) })
		if !received {
			<-finished
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		finished <- runLocalBackupWithDeadline(ctx, master, run, func() managedCompletion {
			<-release
			return managedCompletion{result: protocol.Result{OperationID: run.OperationID, Status: "succeeded"}}
		}, func(completion managedCompletion) { stalled <- completion })
	}()
	select {
	case got := <-stalled:
		if got.result.Status != "needs_attention" {
			t.Fatalf("deadline result = %+v", got.result)
		}
	case <-time.After(time.Minute):
		t.Fatal("deadline was not reported")
	}
	if saved, err := loadClusterBackupRun(master, run.OperationID); err != nil || saved.Status != "needs_attention" {
		t.Fatalf("deadline run = %+v, %v", saved, err)
	}
	cancel()
	select {
	case got := <-finished:
		received = true
		t.Fatalf("cancellation was mistaken for stopped work: %+v", got)
	case <-time.After(100 * time.Millisecond):
	}
	once.Do(func() { close(release) })
	select {
	case got := <-finished:
		received = true
		if got.result.Status != "succeeded" {
			t.Fatalf("late completion was lost: %+v", got.result)
		}
	case <-time.After(time.Minute):
		t.Fatal("stopped worker did not release ownership")
	}
}

func TestLocalRunFinishedBeforeDeadlineKeepsOutcome(t *testing.T) {
	master := seedBackupMaster(t)
	run := boundsRun(master, "finished", master.State.HostID, "pending")
	run.CreatedAt = time.Now().UTC()
	got := runLocalBackupWithDeadline(context.Background(), master, run, func() managedCompletion {
		return managedCompletion{result: protocol.Result{OperationID: run.OperationID, Status: "succeeded"}}
	}, func(completion managedCompletion) { t.Errorf("finished work reported stalled: %+v", completion.result) })
	if got.result.Status != "succeeded" {
		t.Fatalf("finished run = %+v", got.result)
	}
}

// However long a run takes, it is stalled only once it has moved no data for the whole window,
// counted from its last byte here or on its member, never from before this process observed it.
func TestRunStallsOnlyAfterMovingNoData(t *testing.T) {
	watchedSinceLongAgo(t)
	now := time.Now().UTC()
	run := protocol.BackupRun{OperationID: "long", Status: "pending", CreatedAt: now.Add(-13 * time.Hour)}
	settled := &clusterBackupPeerResponse{Result: protocol.Result{OperationID: run.OperationID, Status: "succeeded"}}
	t.Cleanup(func() { relayPeerBackupProgress(run.OperationID, settled) })
	relayPeerBackupProgress(run.OperationID, &clusterBackupPeerResponse{Result: protocol.Result{OperationID: run.OperationID, Status: "pending"},
		Progress: &protocol.BackupProgress{OperationID: run.OperationID, Phase: protocol.BackupProgressUpload, DoneBytes: 1, ObservedAt: now.Add(-time.Minute)}})
	if reason := stalledPeerBackupReason(run, now); reason != "" {
		t.Fatalf("a run still moving data was stalled: %s", reason)
	}
	// Between observations the sample leaves the page, but its last byte still counts.
	relayPeerBackupProgress(run.OperationID, nil)
	if reason := stalledPeerBackupReason(run, now); reason != "" {
		t.Fatalf("a gap between observations stalled the run: %s", reason)
	}
	if reason := stalledPeerBackupReason(run, now.Add(stalledRunLimit)); !strings.Contains(reason, "moved no data") {
		t.Fatalf("a run that moved nothing for the window = %q", reason)
	}
	// A restarted master knows nothing of earlier progress, so the run gets a full window.
	relayPeerBackupProgress(run.OperationID, settled)
	backupRunsWatchedSince = now
	if reason := stalledPeerBackupReason(run, now.Add(stalledRunLimit-time.Second)); reason != "" {
		t.Fatalf("a restart stalled the run at once: %s", reason)
	}
}

// A local run that keeps moving data for longer than the window is never reported stalled.
func TestLocalRunMovingDataOutlastsTheStallWindow(t *testing.T) {
	watchedSinceLongAgo(t)
	previous := stalledRunLimit
	stalledRunLimit = 100 * time.Millisecond
	t.Cleanup(func() { stalledRunLimit = previous })
	master := seedBackupMaster(t)
	run := boundsRun(master, "moving", master.State.HostID, "pending")
	run.CreatedAt = time.Now().UTC()
	got := runLocalBackupWithDeadline(context.Background(), master, run, func() managedCompletion {
		ctx, untrack := withBackupProgress(context.Background(), run.OperationID)
		defer untrack()
		progress := vmhost.TransferProgressFrom(ctx)
		progress.Begin(protocol.BackupProgressUpload, 0, 0)
		for range 10 {
			time.Sleep(20 * time.Millisecond)
			progress.Add(1)
		}
		return managedCompletion{result: protocol.Result{OperationID: run.OperationID, Status: "succeeded"}}
	}, func(completion managedCompletion) {
		t.Errorf("a run moving data was reported stalled: %+v", completion.result)
	})
	if got.result.Status != "succeeded" {
		t.Fatalf("moving run = %+v", got.result)
	}
}

// A backup whose disk copy hangs with no data moving is cancelled by the host running it and
// settles failed at stage "stalled", with the stall as its reason; one that keeps moving data
// past the same window is left to finish.
func TestHostCancelsAStalledBackupAndRecordsItAsStalled(t *testing.T) {
	previous := backupStallLimit
	backupStallLimit = 3 * time.Second
	t.Cleanup(func() { backupStallLimit = previous })
	backupRequireTools(t, "qemu-img", "qemu-nbd", "qemu-io")
	nbd, err := exec.LookPath("qemu-nbd")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, nbd string
		stalled   bool
	}{
		{"hung", `exec sleep 60`, true},
		// The source disk read at 2.7 MB/s, so its 16 MiB take two stall windows.
		{"moving", `exec ` + nbd + ` --object throttle-group,id=slow,x-bps-read=2700000 "$2" -k "$6" --pid-file "$8" -r --image-opts \
	driver=throttle,throttle-group=slow,file.driver=qcow2,file.file.driver=file,file.file.filename="$9"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := seedBackupMaster(t)
			repo, _ := sharedRunsRepository(t, s)
			vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
			disk := stoppedBackupSource(t, s, vm)
			backupRunCmd(t, "", "qemu-io", "-f", "qcow2", "-c", "write -P 7 0 16M", disk)
			backupStubTool(t, "qemu-nbd", tc.nbd)
			cmd := protocol.Command{OperationID: "stall-" + tc.name, Kind: protocol.BackupKindBackupNow,
				VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID}}
			started := time.Now()
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
				t.Fatal(err)
			}
			result, err := executeBackupCommand(context.Background(), s.dir, s.State, cmd)
			if err != nil || time.Since(started) > 40*time.Second {
				t.Fatalf("result %+v, %v after %v", result, err, time.Since(started))
			}
			run, loadErr := loadClusterBackupRun(s, cmd.OperationID)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if !tc.stalled {
				if result.Status != "succeeded" || run.Status != "succeeded" {
					t.Fatalf("a backup moving data was cut short: %+v, run %+v", result, run)
				}
				return
			}
			if result.Status != "failed" || !strings.HasPrefix(result.Error, "Stalled: no data moved for 3s") ||
				run.Status != "failed" || run.Stage != backupStalledStage || run.Error != result.Error {
				t.Fatalf("stalled backup: result %+v, run %+v", result, run)
			}
		})
	}
}

func TestRunDeadlineDoesNotReconcileLiveRestoreStaging(t *testing.T) {
	stubRestoreSettings(t)
	watchedSinceLongAgo(t)
	shortStallLimit(t)
	for _, shutdown := range []bool{false, true} {
		name := "late-completion"
		if shutdown {
			name = "shutdown"
		}
		t.Run(name, func(t *testing.T) {
			master := seedBackupMaster(t)
			seedFlowRepository(t, master, "point-1")
			writeTestManagedStorage(t, master, "storage-1")
			cmd := protocol.Command{OperationID: "live-restore", Kind: protocol.BackupKindRestoreNew,
				Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
					NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored",
					StorageID: "storage-1", HostID: master.State.HostID}}
			if err := applyResponse(master, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
				t.Fatal(err)
			}
			if err := ensureBackupRunReserved(master, cmd); err != nil {
				t.Fatal(err)
			}
			run, err := loadClusterBackupRun(master, cmd.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			run.CreatedAt = time.Now().UTC().Add(-13 * time.Hour)
			if err := saveClusterBackupRun(master, run); err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}, 1), make(chan struct{})
			var starts atomic.Int32
			previous := placeRestoredVM
			placeRestoredVM = func(context.Context, *Store, protocol.VMCreateSpec, string) error {
				starts.Add(1)
				select {
				case entered <- struct{}{}:
				default:
				}
				<-release
				return clusterVMPlacementRefusal("disposable placement refusal after staging")
			}
			t.Cleanup(func() { placeRestoredVM = previous })
			results := make(chan protocol.Result, 32)
			_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var report protocol.ReportRequest
				if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
					t.Error(err)
					return
				}
				for _, result := range report.Results {
					if result.OperationID == cmd.OperationID {
						select {
						case results <- result:
						default:
						}
					}
				}
				_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
			}))
			master.State.Controller, master.State.TrustPEM = identity.Controller, identity.TrustPEM
			master.State.CertificatePEM, master.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			done := make(chan error, 1)
			var once sync.Once
			runStopped := false
			defer func() {
				once.Do(func() { close(release) })
				cancel()
				if !runStopped {
					if err := <-done; err != nil {
						t.Errorf("Run stopped with error: %v", err)
					}
				}
			}()
			go func() {
				done <- Run(ctx, master, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 20 * time.Millisecond})
			}()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("restore never reached live staging")
			}
			for observations := 0; observations < 4; {
				select {
				case result := <-results:
					if result.Status != "needs_attention" {
						t.Fatalf("live restore was reconciled terminal: %+v", result)
					}
					observations++
				case <-ctx.Done():
					t.Fatal("deadline outcome was not reported while work remained live")
				}
			}
			artifact := filepath.Join(restoreStagingDir(master, cmd.OperationID), "point-1", "vda.qcow2")
			if bytes, err := os.ReadFile(artifact); err != nil || string(bytes) != string(seedDiskPayload) {
				t.Fatalf("live staging was removed or altered: %q, %v", bytes, err)
			}
			if starts.Load() != 1 {
				t.Fatalf("live restore was executed %d times", starts.Load())
			}
			if !runHoldsPoint(t, master, cmd.OperationID) {
				t.Fatal("live restore lost its recovery-point pin")
			}
			if shutdown {
				cancel()
				select {
				case err := <-done:
					runStopped = true
					t.Fatalf("Run returned while its worker still owned staging: %v", err)
				case <-time.After(100 * time.Millisecond):
				}
				if _, err := os.Stat(artifact); err != nil {
					t.Fatalf("shutdown removed live staging: %v", err)
				}
				once.Do(func() { close(release) })
				err := <-done
				runStopped = true
				if err != nil {
					t.Fatalf("Run shutdown failed: %v", err)
				}
				if saved, err := loadClusterBackupRun(master, cmd.OperationID); err != nil || saved.Status != "failed" {
					t.Fatalf("stopped worker did not persist its outcome before shutdown: %+v, %v", saved, err)
				}
				return
			}
			once.Do(func() { close(release) })
			for {
				select {
				case result := <-results:
					if result.Status == "failed" {
						if _, err := os.Stat(artifact); !os.IsNotExist(err) {
							t.Fatalf("stopped, refused restore retained staging: %v", err)
						}
						return
					}
				case <-ctx.Done():
					t.Fatal("late worker outcome never reached the owner journal")
				}
			}
		})
	}
}

// A member that stops answering is not re-observed later than the stalled-run deadline, however
// far its backoff has grown, so the run settles when due rather than on the next backoff.
func TestPeerBackoffNeverPassesStalledDeadline(t *testing.T) {
	s := &Store{dir: t.TempDir(), State: State{Journal: map[string]JournalEntry{"slow": backupEntry("slow", "vm-1", 1)}}}
	old := stalledRunLimit
	stalledRunLimit = 60 * time.Second
	t.Cleanup(func() { stalledRunLimit = old })
	run := protocol.BackupRun{OperationID: "slow", CreatedAt: time.Now().UTC()}
	next := peerBackoff{"slow": {delay: 2 * time.Minute, answer: peerBackupUnreachable, since: time.Now()}}
	notePeerBackupAnswer(s, next, peerBackupCompletion{run: run, err: errors.New("dial tcp: i/o timeout")})
	if got, deadline := next["slow"].next, run.CreatedAt.Add(stalledRunLimit); got.After(deadline) {
		t.Fatalf("next observation %v is after the deadline %v", got, deadline)
	}
}

func backupRunPageFor(t *testing.T, s *Store, query string) protocol.BackupRunPage {
	t.Helper()
	w := httptest.NewRecorder()
	statsChannelHandler(http.NotFoundHandler(), s).ServeHTTP(w, httptest.NewRequest("GET", "/backup-runs"+query, nil))
	var page protocol.BackupRunPage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil {
		t.Fatalf("page status=%d: %s", w.Code, w.Body.String())
	}
	return page
}

func TestBackupRunPageCarriesLiveProgressUntilTheWorkReturns(t *testing.T) {
	s := seedBackupMaster(t)
	now := time.Now().UTC()
	for _, run := range []protocol.BackupRun{
		{OperationID: "run-a", Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID, RepositoryID: "repo-1",
			Stage: "run_deadline", Status: "needs_attention", CreatedAt: now, UpdatedAt: now},
		{OperationID: "run-b", Kind: protocol.BackupKindRestoreNew, ClusterID: s.State.ClusterID, RepositoryID: "repo-1",
			RecoveryPointID: "point-1", Stage: "reserved", Status: "pending", CreatedAt: now.Add(time.Second), UpdatedAt: now},
	} {
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
	}
	before := backupRunPageFor(t, s, "")
	ctxB, untrackB := withBackupProgress(context.Background(), "run-b")
	vmhost.TransferProgressFrom(ctxB).Begin(protocol.BackupProgressDownload, 10, 100)
	// A run settled at its deadline may still be working.
	ctxA, untrackA := withBackupProgress(context.Background(), "run-a")
	vmhost.TransferProgressFrom(ctxA).Begin(protocol.BackupProgressUpload, 0, 0)
	ctxForeign, untrackForeign := withBackupProgress(context.Background(), "other-cluster-run")
	vmhost.TransferProgressFrom(ctxForeign).Begin(protocol.BackupProgressUpload, 0, 0)
	defer untrackForeign()

	// Every page of any walk carries all of it, whatever the filter.
	page := backupRunPageFor(t, s, "?recovery_point_id=point-none")
	if len(page.Items) != 0 || len(page.Progress) != 2 || page.Progress[0].OperationID != "run-a" || page.Progress[1].OperationID != "run-b" ||
		page.Progress[1].Phase != protocol.BackupProgressDownload || page.Progress[1].DoneBytes != 10 || page.Progress[1].TotalBytes != 100 {
		t.Fatalf("progress = %+v", page.Progress)
	}
	if page.Generation != before.Generation || page.AttentionCount != before.AttentionCount {
		t.Fatalf("progress changed the page: %+v, before %+v", page, before)
	}

	untrackA()
	untrackB()
	if page := backupRunPageFor(t, s, ""); page.Progress != nil {
		t.Fatalf("progress outlived its work: %+v", page.Progress)
	}
}

func TestRelayedProgressAgesWithoutAnotherObservation(t *testing.T) {
	s := seedBackupMaster(t)
	now := time.Now().UTC()
	run := protocol.BackupRun{OperationID: "member-run", Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID, RepositoryID: "repo-1",
		Stage: "reserved", Status: "pending", CreatedAt: now, UpdatedAt: now}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	clock := now
	backupProgressNow = func() time.Time { return clock }
	defer func() { backupProgressNow = time.Now }()
	sample := protocol.BackupProgress{OperationID: run.OperationID, Phase: protocol.BackupProgressUpload,
		DoneBytes: 1 << 20, TotalBytes: 4 << 20, BytesPerSecond: 1 << 20, ObservedAt: now}
	relayPeerBackupProgress(run.OperationID, &clusterBackupPeerResponse{Result: protocol.Result{OperationID: run.OperationID, Status: "pending"}, Progress: &sample})
	defer backupProgressSources.Delete(run.OperationID)
	defer backupLastRelayed.Delete(run.OperationID)

	// The run settles without the master observing the member again.
	for _, step := range []struct {
		after time.Duration
		rate  int64
	}{{0, 1 << 20}, {relayedProgressStale + time.Second, 0}} {
		clock = now.Add(step.after)
		page := backupRunPageFor(t, s, "")
		if len(page.Progress) != 1 || page.Progress[0].DoneBytes != sample.DoneBytes || page.Progress[0].BytesPerSecond != step.rate {
			t.Fatalf("after %v: progress = %+v", step.after, page.Progress)
		}
	}
	clock = now.Add(peerBackupRetryMax + time.Second)
	if page := backupRunPageFor(t, s, ""); page.Progress != nil {
		t.Fatalf("relayed progress outlived its observations: %+v", page.Progress)
	}
}

// A member backs up its own VM. While the backup moves, the member sends its live progress to
// the master on every probe tick, and only then; the master shows it only for that member's
// pending run, and drops it once the member's inventory reports the run settled.
func TestMemberProgressReachesTheMasterRunPage(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	now := time.Now().UTC()
	run := func(status string) protocol.BackupRun {
		return protocol.BackupRun{OperationID: "schedule-1", Kind: protocol.BackupKindScheduled, ClusterID: master.State.ClusterID, VMID: "vm-1", HostID: "member-1",
			RepositoryID: "repo-1", RecoveryPointID: "schedule-1", PointPath: testBackupPointPath(master.State.ClusterID, "schedule-1"), Stage: "reserved", Status: status, CreatedAt: now}
	}
	if err := saveClusterBackupRun(member, run("pending")); err != nil {
		t.Fatal(err)
	}
	// With the master away, a report succeeds only if it sends nothing.
	lab.powerOff("master-1")
	if err := ReportClusterBackupProgress(context.Background(), member); err != nil {
		t.Fatalf("a member with no moving backup sent a report: %v", err)
	}
	ctx, untrack := withBackupProgress(context.Background(), "schedule-1")
	transfer, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer registerBackupTransfer(member, "schedule-1", transfer, cancel)()
	vmhost.TransferProgressFrom(ctx).Begin(protocol.BackupProgressCapture, 4<<20, 8<<20)
	err := ReportClusterBackupProgress(context.Background(), member)
	samples := hostBackupProgress(member, protocol.ClusterMembership{ClusterID: master.State.ClusterID})
	untrack() // one process holds both hosts' progress; the master must see only what was sent
	if err == nil {
		t.Fatal("a member with a moving backup sent no report")
	}
	if len(samples) != 1 || samples[0].CancelHostID != "member-1" || samples[0].Phase != protocol.BackupProgressCapture || samples[0].DoneBytes != 4<<20 || samples[0].TotalBytes != 8<<20 {
		t.Fatalf("member progress = %+v", samples)
	}
	lab.powerOn("master-1")
	defer backupProgressSources.Delete("schedule-1")
	send := func() protocol.BackupRunPage {
		t.Helper()
		if err := postClusterAdvertise(context.Background(), member, map[string]any{"backup_progress": samples}); err != nil {
			t.Fatal(err)
		}
		return backupRunPageFor(t, master, "")
	}
	if page := send(); page.Progress != nil {
		t.Fatalf("progress of a run the master does not hold = %+v", page.Progress)
	}
	if err := saveClusterBackupRun(master, run("pending")); err != nil {
		t.Fatal(err)
	}
	relayHostBackupProgress(master, "member-2", nil, samples)
	if page := backupRunPageFor(t, master, ""); page.Progress != nil {
		t.Fatalf("another host showed progress for the member's run: %+v", page.Progress)
	}
	samples[0].CancelHostID = "member-2"
	if page := send(); page.Progress != nil {
		t.Fatal("member advertised a different stop target")
	}
	samples[0].CancelHostID = "member-1"
	if page := send(); len(page.Progress) != 1 || page.Progress[0].CancelHostID != "member-1" || page.Progress[0].OperationID != "schedule-1" || page.Progress[0].DoneBytes != samples[0].DoneBytes {
		t.Fatalf("relayed progress = %+v", page.Progress)
	}
	settled := run("succeeded")
	settled.Stage = "published"
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	_ = recordClusterVMInventory(master, membership, clusterVMInventory{HostID: "member-1", Generation: membership.Generation, BackupRuns: []protocol.BackupRun{settled}})
	if page := backupRunPageFor(t, master, ""); page.Progress != nil {
		t.Fatalf("progress kept after the run settled: %+v", page.Progress)
	}
}
