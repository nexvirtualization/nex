// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func cancelRequest(s *Store, id string) protocol.ClusterRequest {
	return protocol.ClusterRequest{RequestID: "stop", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Action: protocol.BackupCancelAction, BackupOperationID: id}
}

func TestCancelBackupTransferScope(t *testing.T) {
	s := seedBackupMaster(t)
	req := cancelRequest(s, "selected")
	parent, done := withBackupProgress(t.Context(), req.BackupOperationID)
	defer done()
	transfer, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	unregister := registerBackupTransfer(s, req.BackupOperationID, transfer, cancel)
	defer unregister()
	for _, change := range []func(*protocol.ClusterRequest){
		func(r *protocol.ClusterRequest) { r.Action = "invite" },
		func(r *protocol.ClusterRequest) { r.MemberHostID = "extra" },
		func(r *protocol.ClusterRequest) { r.BackupOperationID = "../bad" },
		func(r *protocol.ClusterRequest) { r.HostID = "other-host" },
		func(r *protocol.ClusterRequest) { r.ClusterID = "other-cluster" },
		func(r *protocol.ClusterRequest) { r.BackupOperationID = "other" },
	} {
		wrong := req
		change(&wrong)
		if got := executeBackupCancel(s, wrong); got.Status != "failed" || transfer.Err() != nil {
			t.Fatalf("request %+v: %+v", wrong, got)
		}
	}
	for range 2 {
		if got := executeBackupCancel(s, req); got.Status != "succeeded" || context.Cause(transfer) != errBackupCancelled || parent.Err() != nil {
			t.Fatalf("cancel: %+v, transfer %v, cleanup %v", got, context.Cause(transfer), parent.Err())
		}
	}
	unregister()
	if got := executeBackupCancel(s, req); got.Error != protocol.BackupCancelUnknown {
		t.Fatalf("expired transfer: %+v", got)
	}
}

func TestCancelScheduledBackupDuringUpload(t *testing.T) {
	r := newDriveTest(t)
	vm := newChainVM(t, r.s, r.backend)
	planned, err := buildOccurrenceRun(vm.policy, vm.vm.ID, vm.policy.NextDispatchAt, "reserved", "pending", "")
	if err != nil {
		t.Fatal(err)
	}
	req := cancelRequest(r.s, planned.OperationID)
	ctx, done := withBackupProgress(t.Context(), planned.OperationID)
	defer done()
	stopped := make(chan bool, 1)
	r.fake.inject(&fakeDriveFault{on: "chunk", times: 1, before: func() {
		sample, ok := backupProgressOf(planned.OperationID)
		res := executeBackupCancel(r.s, req)
		cancelling, _ := backupProgressOf(planned.OperationID)
		stopped <- ok && sample.CancelHostID == req.HostID && !sample.Cancelling && sample.Valid() == nil && res.Status == "succeeded" && cancelling.Cancelling
	}})
	_, run, result := vm.attemptWith(t, ctx)
	if result.Status != "failed" || run.Status != "failed" || run.Stage != "cancelled" || result.Error != protocol.BackupCancelledMessage || run.Error != result.Error {
		t.Fatalf("result %+v, run %+v", result, run)
	}
	select {
	case ok := <-stopped:
		if !ok {
			t.Fatal("wrong cancellation progress or response")
		}
	case <-time.After(time.Second):
		t.Fatal("no cancellation")
	}
	if _, _, err := r.backend.StatPoint(ctx, run.PointPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("point after cancellation: %v", err)
	}
	if got := executeBackupCancel(r.s, req); got.Status != "succeeded" {
		t.Fatalf("retry: %+v", got)
	}
	if page := backupRunPageFor(t, r.s, ""); page.AttentionCount != 0 || page.LastBackupRun == nil || page.LastBackupRun.Status != "cancelled" || len(page.Items) != 1 || page.Items[0].Stage != "cancelled" {
		t.Fatalf("unexpected attention after cancellation: %+v", page)
	}
	// The next run reaches its final manifest rename after committing its point.
	nextPlan, err := buildOccurrenceRun(vm.policy, vm.vm.ID, vm.policy.NextDispatchAt.AddDate(0, 0, 1), "reserved", "pending", "")
	if err != nil {
		t.Fatal(err)
	}
	nextCtx, finish := withBackupProgress(t.Context(), nextPlan.OperationID)
	defer finish()
	r.fake.inject(&fakeDriveFault{on: "rename", times: 1, before: func() {
		stopped <- executeBackupCancel(r.s, cancelRequest(r.s, nextPlan.OperationID)).Status == "succeeded"
	}})
	_, next, result := vm.attemptWith(t, nextCtx)
	select {
	case ok := <-stopped:
		if !ok {
			t.Fatal("stop at commit was not accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("no rename at commit")
	}
	if _, _, err := r.backend.StatPoint(ctx, next.PointPath); err != nil {
		t.Fatalf("committed point: %v", err)
	}
	if result.Status != "succeeded" || executeBackupCancel(r.s, cancelRequest(r.s, next.OperationID)).Status != "failed" {
		t.Fatalf("next run: %+v", result)
	}
}

func TestCancelApplicationBackupEndsHold(t *testing.T) {
	master, _, f, app := appBackupLab(t)
	folders := fakeAppFolders(t, nil)
	cmd := appBackupNow("stop-app", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
	req := cancelRequest(master, cmd.OperationID)
	folders.during = func(bool) {
		if got := executeBackupCancel(master, req); got.Status != "succeeded" {
			t.Errorf("stop: %+v", got)
		}
	}
	folders.fail = context.Canceled
	result := captureWithPasses(t, master, f, cmd)
	run, err := loadClusterBackupRun(master, cmd.OperationID)
	if err != nil || result.Status != "failed" || result.Error != protocol.BackupCancelledMessage || run.Stage != "cancelled" {
		t.Fatalf("result %+v, run %+v, err %v", result, run, err)
	}
	appsPass(t.Context(), master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("hold %+v, deployed %v", hold, deployed)
	}
}

func TestCancelBackupViaHostReport(t *testing.T) {
	s := testStore(t)
	requests := make(chan protocol.ClusterRequest, 1)
	results := make(chan protocol.ClusterResult, 1)
	_, s.State = testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var report protocol.ReportRequest
		_ = json.NewDecoder(r.Body).Decode(&report)
		for _, result := range report.ClusterResults {
			select {
			case results <- result:
			default:
			}
		}
		var response protocol.ReportResponse
		select {
		case req := <-requests:
			response.ClusterRequests = []protocol.ClusterRequest{req}
		default:
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	s.State.ClusterID = "cluster-1"
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	req := cancelRequest(s, "verifying")
	parent, release := withBackupProgress(t.Context(), req.BackupOperationID)
	defer release()
	vmhost.TransferProgressFrom(parent).Begin(protocol.BackupProgressVerify, 10, 20)
	transfer, stop := context.WithCancelCause(parent)
	defer stop(nil)
	defer registerBackupTransfer(s, req.BackupOperationID, transfer, stop)()
	requests <- req
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 20 * time.Millisecond})
	}()
	select {
	case got := <-results:
		if sample, ok := backupProgressOf(req.BackupOperationID); got.RequestID != req.RequestID || got.Status != "succeeded" || !ok || !sample.Cancelling || sample.Valid() != nil {
			t.Errorf("host report %+v, progress %+v", got, sample)
		}
	case <-ctx.Done():
		t.Error("no cancellation reply")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if context.Cause(transfer) != errBackupCancelled || parent.Err() != nil {
		t.Fatal("lost stop signal or interrupted cleanup")
	}
}

func TestCancelPeerDispatchedMemberBackup(t *testing.T) {
	t.Run("member_app_backup", func(t *testing.T) {
		ctx := t.Context()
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

		saved, err := UpsertClusterBackupPolicy(master, appBackupPolicy(app, map[string]bool{"CONFIG": true}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyBackupScheduleTick(master, saved.NextDispatchAt); err != nil {
			t.Fatal(err)
		}
		opID := protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, saved.NextDispatchAt)
		work, ok := nextPendingPeerBackup(master, peerBackoff{}, time.Now())
		if !ok || work.run.OperationID != opID || work.run.Kind != protocol.BackupKindScheduled {
			t.Fatalf("pending peer backup = %+v, ok=%v", work.run, ok)
		}
		// First call places the application hold and waits for the hosts to confirm it stopped.
		if first := callPeerBackup(ctx, work); first.err == nil {
			t.Fatalf("expected wait for application stop confirmation: %+v", first)
		}
		if hold, _ := appHeld(t, master, f, app); hold == nil || hold.OperationID != opID {
			t.Fatalf("hold = %+v", hold)
		}
		appsPass(ctx, master, f)
		if started := callPeerBackup(ctx, work); started.err != nil || started.reply.Result.Status != "pending" {
			t.Fatalf("member start = %+v, %v", started.reply, started.err)
		}
		entry, ok := member.State.Journal[opID]
		if !ok || !entry.PeerDispatched {
			t.Fatalf("member journal = %+v, ok=%v", entry, ok)
		}

		folders := fakeAppFolders(t, nil)
		cancelledOnMember := false
		folders.during = func(bool) {
			sample, hasProgress := backupProgressOf(opID)
			res := executeBackupCancel(member, cancelRequest(member, opID))
			cancelling, _ := backupProgressOf(opID)
			cancelledOnMember = hasProgress && sample.CancelHostID == member.State.HostID && !sample.Cancelling && res.Status == "succeeded" && cancelling.Cancelling
		}
		folders.fail = context.Canceled

		result, err := executeBackupCommand(ctx, member.dir, copyState(member.State), *entry.Command)
		if err != nil || !cancelledOnMember || result.Status != "failed" || result.Error != protocol.BackupCancelledMessage {
			t.Fatalf("member capture = %+v, err=%v, cancelledOnMember=%v", result, err, cancelledOnMember)
		}
		entry.Status, entry.Error, entry.ObservedAt = result.Status, result.Error, result.ObservedAt
		member.State.Journal[opID] = entry

		completion := callPeerBackup(ctx, work)
		if completion.err != nil || completion.reply.Result.Status != "failed" || completion.reply.Result.Error != protocol.BackupCancelledMessage ||
			completion.reply.Run == nil || completion.reply.Run.Stage != "cancelled" {
			t.Fatalf("peer observation = %+v", completion)
		}
		settlePeerBackupCompletion(ctx, master, completion)

		settled, err := loadClusterBackupRun(master, opID)
		if err != nil || settled.Status != "failed" || settled.Stage != "cancelled" || settled.Error != protocol.BackupCancelledMessage || settled.Kind != protocol.BackupKindScheduled {
			t.Fatalf("master run = %+v, err=%v", settled, err)
		}
		if page := backupRunPageFor(t, master, ""); page.AttentionCount != 0 || page.LastBackupRun == nil || page.LastBackupRun.Status != "cancelled" || len(page.Items) != 1 || page.Items[0].Stage != "cancelled" {
			t.Fatalf("master run page after peer cancellation = %+v", page)
		}
		appsPass(ctx, master, f)
		if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
			t.Fatalf("after peer cancellation: hold=%+v, deployed=%v", hold, deployed)
		}
	})

	t.Run("member_vm_host_run_report", func(t *testing.T) {
		master, member, _, _ := appBackupLab(t)
		membership, err := Membership(master)
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		run := protocol.BackupRun{
			OperationID:     "vm-member-cancel-1",
			Kind:            protocol.BackupKindScheduled,
			ClusterID:       membership.ClusterID,
			HostID:          member.State.HostID,
			VMID:            "vm-1",
			RepositoryID:    "repo-1",
			RecoveryPointID: "point-cancel-1",
			PointPath:       "site/cluster-1/vms/vm-1/point-cancel-1",
			Stage:           "reserved",
			Status:          "pending",
			CreatedAt:       now,
		}
		if err := saveClusterBackupRun(member, run); err != nil {
			t.Fatal(err)
		}
		// Settling a scheduled VM backup with BackupCancelledMessage normalizes Stage to "cancelled".
		run.Status, run.Stage, run.Error = "failed", "failed", protocol.BackupCancelledMessage
		if err := SettleClusterBackupRun(member, run, nil); err != nil {
			t.Fatal(err)
		}
		reported := unreportedBackupRuns(member, membership)
		if len(reported) != 1 || reported[0].Stage != "cancelled" {
			t.Fatalf("member reported runs = %+v", reported)
		}
		recordHostBackupRuns(master, membership, member.State.HostID, reported)
		settled, err := loadClusterBackupRun(master, run.OperationID)
		if err != nil || settled.Status != "failed" || settled.Stage != "cancelled" || settled.Error != protocol.BackupCancelledMessage {
			t.Fatalf("master run = %+v, err=%v", settled, err)
		}
		if page := backupRunPageFor(t, master, ""); page.AttentionCount != 0 || page.LastBackupRun == nil || page.LastBackupRun.Status != "cancelled" || len(page.Items) != 1 || page.Items[0].Stage != "cancelled" {
			t.Fatalf("master run page after host-run cancellation = %+v", page)
		}
	})
}
