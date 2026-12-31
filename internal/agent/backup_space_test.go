// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// claimAllSpace has another operation hold all the free space of dir's host.
func claimAllSpace(t *testing.T, dir string) (release func()) {
	t.Helper()
	free, err := backupSpaceFree(dir)
	busy := backupOperationKey{dir, "busy"}
	if err != nil || !claimBackupSpace(busy, backupSpaceClaim{needs: []backupSpaceNeed{{root: dir, bytes: free}}}) {
		t.Fatalf("the free space was not claimed: %v", err)
	}
	return func() { releaseBackupSpace(busy) }
}

// A size that cannot be read is unknown, not zero.
func TestUnreadableBackupSizeIsUnknown(t *testing.T) {
	ctx := context.Background()
	master, _, _, app := appBackupLab(t)
	fakeAppFolders(t, nil)
	cmd := appBackupNow("app-1", app.ID, protocol.BackupCaptureOnline, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	if got := backupSpaceNeeds(ctx, master, cmd); len(got) != 1 || got[0].unknown || got[0].bytes == 0 {
		t.Fatalf("claim of a measured folder = %+v", got)
	}
	measureAppFolder = func(context.Context, vmhost.AppFolderSource, time.Duration) (int64, error) {
		return 0, context.DeadlineExceeded
	}
	if got := backupSpaceNeeds(ctx, master, cmd); len(got) != 1 || !got[0].unknown {
		t.Fatalf("claim of a folder that could not be measured = %+v", got)
	}
}

// A capture whose folders grew since they were measured stops before it writes into the space of
// the others.
func TestCaptureStopsAtTheSpaceItHolds(t *testing.T) {
	master, _, f, app := appBackupLab(t)
	fakeAppFolders(t, map[string]string{appspec.VolumeName(app.ID, "CONFIG"): strings.Repeat("x", backupSpaceStep+1)})
	fakeSpace(t, backupSpaceStep+100)
	if !claimBackupSpace(backupOperationKey{master.dir, "busy"}, backupSpaceClaim{needs: []backupSpaceNeed{{root: master.dir, bytes: 100}}}) {
		t.Fatal("the first claim was refused")
	}
	got := captureWithPasses(t, master, f, appBackupNow("grown", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true}))
	if got.Status != "failed" || !strings.Contains(got.Error, errBackupSpace.Error()) {
		t.Fatalf("a capture that outgrew its space = %+v", got)
	}
	appsPass(context.Background(), master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the failed capture: hold %+v, deployed %v", hold, deployed)
	}
	fakeSpace(t, 1<<40)
	if got := captureWithPasses(t, master, f, appBackupNow("grown-2", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})); got.Status != "succeeded" {
		t.Fatalf("a capture that outgrew its claim with space left = %+v", got)
	}
}

// A restore waiting for space leaves the slot it shares with snapshots free.
func TestRestoreWaitingForSpaceDoesNotBlockSnapshots(t *testing.T) {
	s, policy, held := seedHeldBackups(t, 2)
	fakeSpace(t, 1<<20)
	claimAllSpace(t, s.dir)
	drive, driven := driveSnapshot, make(chan struct{}, 1)
	driveSnapshot = func(_ context.Context, _ string, _ State, cmd protocol.Command) (protocol.Result, error) {
		select {
		case driven <- struct{}{}:
		default:
		}
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: "unresolved", ObservedAt: time.Now().UTC()}, nil
	}
	t.Cleanup(func() { driveSnapshot = drive })
	restore := protocol.Command{OperationID: "restore-1", Kind: protocol.BackupKindRestoreReplace,
		RestoreReplace: &protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", OriginalVMID: policy.VMIDs[0]}}
	intent, err := backupIntentSHA256(restore)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "restore-1", Kind: restore.Kind, IntentSHA256: intent, ClusterID: "cluster-1", HostID: "host-a",
		RepositoryID: "repo-1", RecoveryPointID: "point-1", VMID: policy.VMIDs[0], Status: "pending", Stage: "reserved", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	s.State.Journal["restore-1"] = JournalEntry{Status: "pending", Order: 1, Command: &restore}
	s.State.Journal["snap-1"] = JournalEntry{Status: "needs_attention", Order: 2, Command: &protocol.Command{OperationID: "snap-1", Kind: "snapshot-create",
		VM: &protocol.VMCreateSpec{ID: policy.VMIDs[1]}, Snapshot: &protocol.VMSnapshotRequest{Name: "manual"}}}
	ctx := runCore(t, s, policy, held, nil)
	awaitTest(t, ctx, "the restore does not say it waits for space", func() bool { return savedReason(s, "restore-1") == waitsForBackupSpace })
	select {
	case <-driven:
	default:
	}
	select {
	case <-driven:
	case <-ctx.Done():
		t.Fatal("a snapshot of another VM waited for the restore")
	}
	if got := savedReason(s, "restore-1"); got != waitsForBackupSpace {
		t.Fatalf("the restore stopped waiting: %q", got)
	}
}

// The master stops an application only once its member has room for the backup. Until then, and
// whenever the member cannot start the run, the run holds no turn, is not stalled and says why.
func TestMemberApplicationWaitsForSpace(t *testing.T) {
	watched := backupRunsWatchedSince
	backupRunsWatchedSince = time.Time{}
	t.Cleanup(func() { backupRunsWatchedSince = watched })
	ctx := context.Background()
	lab, f, app, _ := appRecoveryLab(t, "member-1")
	master, member := lab.host("master-1"), lab.host("member-1")
	saved, err := UpsertClusterBackupPolicy(master, appBackupPolicy(app, map[string]bool{"CONFIG": true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(master, saved.NextDispatchAt); err != nil {
		t.Fatal(err)
	}
	id := protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, saved.NextDispatchAt)
	attempt := func() peerBackupCompletion {
		t.Helper()
		work, ok := nextPendingPeerBackup(master, peerBackoff{}, time.Now())
		if !ok || work.run.OperationID != id {
			t.Fatalf("the application is not tried: %+v", work.run)
		}
		got := callPeerBackup(ctx, work)
		settlePeerBackupCompletion(ctx, master, got)
		return got
	}
	waits := func(when string) {
		t.Helper()
		run, err := loadClusterBackupRun(master, id)
		if err != nil {
			t.Fatal(err)
		}
		long := time.Now().Add(-24 * time.Hour)
		noteMemberApp(master, run, func(app *memberApp) { app.since = long })
		if got := attempt(); got.waiting != waitsForBackupSpace {
			t.Fatalf("%s = %+v, want waiting for space", when, got)
		}
		run, err = loadClusterBackupRun(master, id)
		if err != nil || run.Status != "pending" || run.Error != waitsForBackupSpace {
			t.Fatalf("%s: run = %+v, %v", when, run, err)
		}
		if turnsHeld(master, saved.ID) != 0 {
			t.Fatalf("%s: the application keeps its turn", when)
		}
		run.CreatedAt = long
		if reason := stalledPeerBackupReason(run, time.Now()); reason != "" {
			t.Fatalf("%s: reported stalled: %s", when, reason)
		}
	}

	space := fakeSpace(t, 100)
	release := claimAllSpace(t, member.dir)
	waits("without room on the member")
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("the application was stopped without room for its backup: hold %+v, deployed %v", hold, deployed)
	}
	if _, sent := member.State.Journal[id]; sent {
		t.Fatal("the member was sent a backup it has no room for")
	}

	release()
	space.Store(1 << 40)
	if got := attempt(); got.err == nil || !strings.Contains(got.err.Error(), "confirm the application stopped") {
		t.Fatalf("with room = %+v, want the application stopping", got)
	}
	if hold, _ := appHeld(t, master, f, app); hold == nil || turnsHeld(master, saved.ID) != 1 {
		t.Fatalf("a stopping application: hold %+v, %d turns", hold, turnsHeld(master, saved.ID))
	}
	key := backupOperationKey{member.dir, id}
	if needs, waiting := knownBackupSpace(key); len(needs) == 0 || waiting {
		t.Fatal("the member keeps no space for the application the master stops")
	}
	appsPass(ctx, master, f)
	if got := attempt(); got.err != nil || got.waiting != "" || got.reply.Result.Status != "pending" {
		t.Fatalf("start on the member = %+v", got)
	}
	if run, err := loadClusterBackupRun(master, id); err != nil || run.Error != "" {
		t.Fatalf("a started run still says it waits: %+v, %v", run, err)
	}

	// The member restarted and has the run queued.
	entry := member.State.Journal[id]
	entry.Error = waitsForBackupSpace
	member.State.Journal[id] = entry
	waits("queued on the member")
	entry.Error = ""
	member.State.Journal[id] = entry

	if result := executeOnMember(t, member, id); result.Status != "succeeded" {
		t.Fatalf("member capture = %+v", result)
	}
	if needs, _ := knownBackupSpace(key); needs != nil {
		t.Fatalf("the finished capture keeps its space: %+v", needs)
	}
	attempt()
	if run, err := loadClusterBackupRun(master, id); err != nil || run.Status != "succeeded" {
		t.Fatalf("run = %+v, %v", run, err)
	}
}

// Space kept for a master that never sends the backup is not kept for good, and only the cluster
// master may ask for it.
func TestMemberSpaceReservation(t *testing.T) {
	fakeSpace(t, 100)
	dir, now := t.TempDir(), time.Now()
	reserve := func(id string, until time.Time) bool {
		return claimBackupSpace(backupOperationKey{dir, id}, backupSpaceClaim{needs: []backupSpaceNeed{{root: dir, bytes: 60}}, since: now, until: until})
	}
	if !reserve("gone", now.Add(-time.Second)) || !reserve("next", now.Add(time.Minute)) {
		t.Fatal("a reservation nobody renewed kept its space")
	}
	if reserve("third", now.Add(time.Minute)) {
		t.Fatal("reserved space was given twice")
	}

	lab, _, app, _ := appRecoveryLab(t, "member-1")
	master, member := lab.host("master-1"), lab.host("member-1")
	cmd := appBackupNow("space-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(master, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	work, err := peerBackupWorkForCommand(master, cmd, run)
	if err != nil {
		t.Fatal(err)
	}
	var reply peerBackupSpaceReply
	if err := postPeerBackupSpace(t.Context(), work, &reply); err != nil || !reply.Reserved {
		t.Fatalf("reservation = %+v, %v", reply, err)
	}
	invalid := work
	invalid.command = protocol.Command{OperationID: "space-1", Kind: protocol.BackupKindBackupNow}
	if err := postPeerBackupSpace(t.Context(), invalid, &reply); err == nil {
		t.Fatal("space was reserved for a command that is no application backup")
	}
	response := httptest.NewRecorder()
	ClusterBackupPeerHandler(member).ServeHTTP(response, httptest.NewRequest(http.MethodPost, clusterBackupPeerPath+"/space", strings.NewReader("{}")))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("a caller without a certificate got %d", response.Code)
	}
}

// A member that finds the repository in use for a moment refuses in a way the master retries.
func TestPeerBackupWaitsForItsBusyRepository(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	repo, err := GetClusterBackupRepository(s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Lock()
	using, err := reserveBackupRepositoryMutation(s, repo.ID)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	defer using.release()
	ctx := runCore(t, s, protocol.BackupPolicy{}, "", nil)
	awaitTest(t, ctx, "Core takes no peer requests", func() bool { _, ok := peerBackupRequests.Load(s); return ok })
	cmd := appBackupNow("peer-1", testPeerAppID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	got, err := peerBackupRequest(ctx, s, BackupRequest{Command: &cmd, PeerRepository: &repo})
	if err != nil || !errors.Is(got.Err, ErrBackupUnavailable) {
		t.Fatalf("a peer request for a repository in use = %+v, %v", got, err)
	}
}

func TestMemberWaitsBeforeItRefusesABackup(t *testing.T) {
	wait, retry := peerBackupAdmitWait, backupRepositoryRetry
	if wait > clusterPeerClientTimeout/2 {
		t.Fatalf("a member answers after %v, but its master stops listening after %v", wait, clusterPeerClientTimeout)
	}
	backupRepositoryRetry = time.Millisecond
	t.Cleanup(func() { peerBackupAdmitWait, backupRepositoryRetry = wait, retry })
	lab, f, app, _ := appRecoveryLab(t, "member-1")
	master, member := lab.host("master-1"), lab.host("member-1")
	// The member's Run loop, whose repository is in use for its first answers.
	busy := 3
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	defer close(queue)
	go func() {
		for request := range queue {
			if !request.PeerStatus && busy > 0 {
				busy--
				request.Reply <- BackupResponse{Err: errBackupRepositoryBusy}
				continue
			}
			request.Reply <- acceptBackupRequest(context.Background(), member, request)
		}
	}()
	cmd := appBackupNow("busy-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(master, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	work, err := peerBackupWorkForCommand(master, cmd, run)
	if err != nil {
		t.Fatal(err)
	}
	if err := placeAppBackupHold(t.Context(), master, app.ID, cmd.OperationID); err != nil {
		t.Fatal(err)
	}
	appsPass(t.Context(), master, f)
	peerBackupAdmitWait = 0
	got := callPeerBackup(t.Context(), work)
	if got.err == nil || peerBackupNotStarted(got.err) {
		t.Fatalf("a repository in use = %+v, want an answer the master retries", got)
	}
	if hold, _ := appHeld(t, master, f, app); hold != nil {
		t.Fatal("the application stays stopped until the next try")
	}
	if err := placeAppBackupHold(t.Context(), master, app.ID, cmd.OperationID); err != nil {
		t.Fatal(err)
	}
	appsPass(t.Context(), master, f)
	peerBackupAdmitWait = time.Minute
	if got := callPeerBackup(t.Context(), work); got.err != nil || got.reply.Result.Status != "pending" {
		t.Fatalf("start once the repository is free = %+v", got)
	}
}

// A member that cannot be prepared for a backup does not keep the policy's turn until the next try.
func TestFailedPreparationGivesTheTurnBack(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := testPeerS3Repository(t, master)
	backupSaveRepos(t, master, repo)
	policy := testPolicy()
	if err := saveClusterBackupPolicies(master, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: "op-1", ClusterID: master.State.ClusterID, HostID: member.State.HostID, Status: "pending", PolicyID: policy.ID,
		RepositoryID: repo.ID, Kind: protocol.BackupKindAppBackupNow, AppID: testPeerAppID, CreatedAt: time.Now()}
	work, err := peerBackupWorkForCommand(master, appBackupCommand(run), run)
	if err != nil {
		t.Fatal(err)
	}
	lab.drop(member.State.HostID, "POST:"+clusterBackupPeerPath+"/capability/s3")
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	defer peerBackupRequests.Delete(member)
	defer close(queue)
	go func() {
		for request := range queue {
			request.Reply <- BackupResponse{Err: ErrBackupNotFound}
		}
	}()
	if !takeMemberAppTurn(master, run, time.Now()) {
		t.Fatal("no turn below the number")
	}
	if got := callPeerBackup(t.Context(), work); got.err == nil || peerBackupNotStarted(got.err) || turnsHeld(master, policy.ID) != 0 {
		t.Fatalf("a member that cannot be prepared = %v, %d turns held", got.err, turnsHeld(master, policy.ID))
	}
}

// Turns go to the applications of members in the order they were queued, and end with the run
// whatever it came to.
func TestMemberApplicationTurnsAreInOrderAndEnd(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	seedFlowRepository(t, master)
	policy := testPolicy()
	policy.Limits.MaxConcurrent = 1
	if err := saveClusterBackupPolicies(master, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var runs []protocol.BackupRun
	for i, id := range []string{"oldest", "newest"} {
		run := boundsRun(master, id, member.State.HostID, "pending")
		run.PolicyID, run.CreatedAt = policy.ID, now.Add(time.Duration(i-2)*time.Minute)
		if err := saveClusterBackupRun(master, run); err != nil {
			t.Fatal(err)
		}
		noteMemberApp(master, run, func(app *memberApp) { app.since, app.notStarted = now, true })
		runs = append(runs, run)
	}
	if work, ok := nextPendingPeerBackup(master, peerBackoff{}, now); !ok || work.run.OperationID != "oldest" {
		t.Fatalf("the turn went to %q", work.run.OperationID)
	}
	// The policy's one turn is taken, so the next waits while the member captures the first.
	if work, ok := nextPendingPeerBackup(master, peerBackoff{"oldest": {next: now.Add(time.Minute)}}, now); ok {
		t.Fatalf("%q was dispatched past the policy's number", work.run.OperationID)
	}
	for _, status := range []string{"needs_attention", "failed", "cancelled"} {
		noteMemberApp(master, runs[0], func(app *memberApp) { app.since = now })
		noteBackupTurn(master, memberAppTurn(runs[0], backupTurnHold), 0, now)
		runs[0].Status = status
		renewMemberAppTurns(master, runs, now)
		memberApps.Lock()
		_, kept := memberApps.runs[backupOperationKey{master.dir, "oldest"}]
		memberApps.Unlock()
		if kept || turnsHeld(master, policy.ID) != 0 {
			t.Fatalf("a run that is %s keeps its turn", status)
		}
	}
	if !takeMemberAppTurn(master, runs[1], now) {
		t.Fatal("the next application got no turn")
	}
	endMemberAppTurn(master, runs[1])
}

// A standalone backup goes ahead of its VM's policy backup while that one is queued, and never
// runs beside it.
func TestStandaloneBackupPassesAQueuedPolicyBackup(t *testing.T) {
	scheduled, standalone := backupEntry("scheduled", "vm-1", 1), backupEntry("standalone", "vm-1", 2)
	scheduled.Command.Backup = &protocol.BackupNowRequest{PolicyID: "pol-1"}
	journal := map[string]JournalEntry{"scheduled": scheduled, "standalone": standalone}
	queued := map[string]bool{"scheduled": true}
	if got := nextManagedCommand(journal, "", nil, queued); got != "standalone" {
		t.Fatalf("picked %q beside a queued policy backup, want the standalone one", got)
	}
	for _, running := range []string{"scheduled", "standalone"} {
		live := map[string]bool{running: true}
		if got := nextManagedCommand(journal, "", nil, live, commandsOfLiveBackupVMs(journal, live)); got != "" {
			t.Fatalf("picked %q while %s runs", got, running)
		}
	}
	// Two of a policy keep their order.
	standalone.Command.Backup = &protocol.BackupNowRequest{PolicyID: "pol-2"}
	if got := nextManagedCommand(journal, "", nil, queued); got != "" {
		t.Fatalf("picked %q ahead of the VM's earlier policy backup", got)
	}
}

// A backup claims what its capture may write, where it writes it.
func TestBackupClaimsWhatItsCaptureWrites(t *testing.T) {
	require := func(what string, got []backupSpaceNeed, want backupSpaceNeed) {
		t.Helper()
		if len(got) != 1 || got[0] != want {
			t.Fatalf("claim of %s = %+v, want %+v", what, got, want)
		}
	}
	s := seedBackupMaster(t)
	for _, mode := range []string{protocol.BackupCaptureAuto, protocol.BackupCaptureQuiesced, protocol.BackupCaptureStopped, protocol.BackupCaptureOnline} {
		cmd := protocol.Command{OperationID: "vm-1", Kind: protocol.BackupKindBackupNow, VM: clusterVMTestSpec(schedVM1, s.State.HostID),
			Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: mode}}
		if needs := backupSpaceNeeds(t.Context(), s, cmd); len(needs) != 0 {
			t.Fatalf("%s VM backup reserved local disk space: %+v", mode, needs)
		}
	}

	master, _, _, app := appBackupLab(t)
	fakeAppFolders(t, nil)
	measureAppFolder = func(_ context.Context, folder vmhost.AppFolderSource, _ time.Duration) (int64, error) {
		return map[string]int64{appspec.VolumeName(app.ID, "CONFIG"): 5 << 20, appspec.VolumeName(app.ID, "DATA"): 7 << 20}[folder.Volume], nil
	}
	for id, folders := range map[string]map[string]bool{"app-5": {"CONFIG": true, "DATA": false}, "app-12": {"CONFIG": true, "DATA": true}} {
		var size uint64
		if _, err := fmt.Sscanf(id, "app-%d", &size); err != nil {
			t.Fatal(err)
		}
		cmd := appBackupNow(id, app.ID, protocol.BackupCaptureStopped, folders)
		require("an application's folders", backupSpaceNeeds(t.Context(), master, cmd), backupSpaceNeed{root: backupCaptureWorkDir(master, ""), bytes: size<<20 + backupSpaceStep})
	}
}
