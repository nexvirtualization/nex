// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Cross-site transfer limits and cancellation races.

// A copy's 410 or cancel's 409 already dropped the copy fields. Reserve room for
// cancellation so a full replica cannot leave the VM sealed.
func TestCrossSiteCancelAtTheReplicaLimitAfter410Or409(t *testing.T) {
	t.Run("after-copy-410", func(t *testing.T) {
		l := newCrossSiteLab(t, "stopped")
		addSizedMember(t, l.src, "src-2")
		l.plane.hold = true
		l.migrate("move-1", l.mustAccept("accept-1"))
		l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
		setAgentSeam(t, &crossSiteMembersEvery, 0)
		restoreCrossSiteIncoming(t, l.dst)
		fillToEdge(t, l.src)
		l.tick(l.src)
		job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
		if !job.Refused || job.AbortSend || job.Accept.Receiver.Origin != "" {
			t.Fatalf("after 410: refused=%v abortSend=%v receiver=%q", job.Refused, job.AbortSend, job.Accept.Receiver.Origin)
		}
		fillToEdge(t, l.src)
		cancelID := "cancel-after-410-" + strings.Repeat("x", 180)
		if result := l.cancel(cancelID); result.Status == "failed" {
			t.Fatalf("cancel at the replica limit after 410 = %+v", result)
		}
		job = l.run(l.src, crossSiteEnded)
		record, _ := l.srcRecord()
		if job.Outcome != "failed" || record.PendingCrossSite != nil || l.results[cancelID].Status != "succeeded" {
			t.Fatalf("cancelled move after 410: job=%+v seal=%+v cancel=%+v", job, record.PendingCrossSite, l.results[cancelID])
		}
		if !replicaFits(t, l.src) {
			t.Fatal("the replica no longer fits")
		}
	})

	t.Run("after-cancel-409", func(t *testing.T) {
		l := newCrossSiteLab(t, "stopped")
		addSizedMember(t, l.src, "src-2")
		l.plane.hold = true
		accept := l.mustAccept("accept-1")
		l.migrate("move-1", accept)
		l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
		if result := l.cancel("cancel-1"); result.Status == "failed" {
			t.Fatalf("first cancel = %+v", result)
		}
		setStage := func(stage string) {
			t.Helper()
			if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.Stage = stage; return nil }); err != nil {
				t.Fatal(err)
			}
		}
		setStage(crossSiteCommitting)
		l.tick(l.src)
		job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
		if job.Cancel || job.Stage != protocol.CrossSiteStageCommitting || job.Accept.Receiver.Origin != "" {
			t.Fatalf("after 409: cancel=%v stage=%q receiver=%q", job.Cancel, job.Stage, job.Accept.Receiver.Origin)
		}
		setStage(crossSiteReserved)
		fillToEdge(t, l.src)
		cancelID := "cancel-after-409-" + strings.Repeat("y", 150)
		if result := l.cancel(cancelID); result.Status == "failed" {
			t.Fatalf("cancel at the replica limit after 409 = %+v", result)
		}
		job = l.run(l.src, crossSiteEnded)
		record, _ := l.srcRecord()
		if job.Outcome != "failed" || record.PendingCrossSite != nil || l.results[cancelID].Status != "succeeded" {
			t.Fatalf("cancelled move after 409: job=%+v seal=%+v cancel=%+v", job, record.PendingCrossSite, l.results[cancelID])
		}
		if !replicaFits(t, l.src) {
			t.Fatal("the replica no longer fits")
		}
	})
}

// An accept delayed across a membership change checks its admitting term at the admission write
// and again before sending reserve to the target host, so it never reserves in a new term.
func TestCrossSiteAcceptAcrossMembershipChangeNeverReservesInNewTerm(t *testing.T) {
	bumpTerm := func(t *testing.T, s *Store) {
		t.Helper()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		state, err := loadClusterPeer(s)
		if err != nil {
			t.Fatal(err)
		}
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
		if err = saveClusterPeer(s, state); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("during-plan-before-admit", func(t *testing.T) {
		l := newCrossSiteLab(t, "stopped")
		source := l.sourceAnswer()
		var bumped atomic.Bool
		prevNative := crossSiteNative
		crossSiteNative = onTargetStorageCrossSiteHost{crossSiteHost: prevNative, fn: func() {
			if bumped.CompareAndSwap(false, true) {
				bumpTerm(t, l.dst)
			}
		}}
		t.Cleanup(func() { crossSiteNative = prevNative })
		if result := l.accept("accept-stale-admit", source); result.Status != "failed" || !strings.Contains(result.Error, "membership changed") {
			t.Fatalf("accept across membership change before admit = %+v", result)
		}
		clusterCrossSiteMu.Lock()
		state, _ := loadCrossSiteIncomingLocked(l.dst)
		clusterCrossSiteMu.Unlock()
		if len(state.Transfers) != 0 || len(l.plane.reserved) != 0 {
			t.Fatalf("stale accept saved %d records and sent %d reserves", len(state.Transfers), len(l.plane.reserved))
		}
	})

	t.Run("after-admit-before-reserve", func(t *testing.T) {
		l := newCrossSiteLab(t, "stopped")
		source := l.sourceAnswer()
		// Change membership between admission and the target's reserve call.
		member := peerStore(t, "dst-2", "solo-dst-2")
		joinPeerMember(t, l.dst, member)
		memberHandler := ClusterPeerHandler(member)
		var bumped atomic.Bool
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			memberHandler.ServeHTTP(w, r)
			if r.Method == http.MethodPost && r.URL.Path == "/api/v1/cluster/replica" && bumped.CompareAndSwap(false, true) {
				bumpTerm(t, l.dst)
			}
		}))
		tlsCfg, err := ClusterPeerTLSConfig(member)
		if err != nil {
			t.Fatal(err)
		}
		srv.TLS = tlsCfg
		srv.StartTLS()
		t.Cleanup(srv.Close)
		setMemberPeerOrigin(t, l.dst, "dst-2", srv.URL)
		if result := l.accept("accept-stale-reserve", source); result.Status != "failed" || !strings.Contains(result.Error, "membership changed") {
			t.Fatalf("accept across membership change before reserve = %+v", result)
		}
		if !bumped.Load() {
			t.Fatal("replica push hook did not fire")
		}
		if len(l.plane.reserved) != 0 {
			t.Fatalf("stale accept sent %d reserves in the new term", len(l.plane.reserved))
		}
	})
}

// A cancel that got a temporary 409 settles its operation as failed/retryable when the move
// returns to committing, so it does not stay running in the Controller after a later cancel finishes.
func TestCrossSiteTemporary409SettlesFirstCancelOperation(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	accept := l.mustAccept("accept-1")
	l.migrate("move-1", accept)
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("first cancel = %+v", result)
	}
	setStage := func(stage string) {
		t.Helper()
		if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error { r.Stage = stage; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	setStage(crossSiteCommitting)
	tickResults := l.tick(l.src)
	first, ok := tickResults["cancel-1"]
	if !ok || first.Status != "failed" || !strings.Contains(first.Error, "try cancelling again") {
		t.Fatalf("first cancel result after 409 = %+v (present=%v)", first, ok)
	}
	setStage(crossSiteReserved)
	if result := l.cancel("cancel-2"); result.Status != "running" {
		t.Fatalf("second cancel = %+v", result)
	}
	l.run(l.src, crossSiteEnded)
	if l.results["cancel-1"].Status != "failed" || l.results["cancel-2"].Status != "succeeded" {
		t.Fatalf("final cancel results: first=%+v second=%+v", l.results["cancel-1"], l.results["cancel-2"])
	}
}

// An accept whose caller leaves during the final addressed-replica size check saves nothing.
func TestCrossSiteAcceptCallerLeavingDuringFinalSizeCheckSavesNothing(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	addReadyMember(t, l.dst, "dst-2")
	at := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	in := crossSiteIncoming{RequestID: "accept-in", VMID: "55555555-5555-4555-8555-555555555555", TargetHostID: "dst-1",
		Stage: crossSiteReserved, CreatedAt: at, ExpiresAt: at.Add(time.Hour), SourceFiles: []protocol.CrossSiteFile{{Index: 0, Kind: "disk"}},
		Files: []protocol.CrossSiteFileTarget{{Index: 0, Target: "/srv/dst/in", Format: "qcow2"}}}
	ctx, cancel := context.WithCancel(context.Background())
	crossSiteSized = cancel
	t.Cleanup(func() { crossSiteSized = func() {} })
	if _, err := crossSiteAdmit(ctx, l.dst, &in, l.term()); !errors.Is(err, context.Canceled) {
		t.Fatalf("admit after caller left during final size check = %v", err)
	}
	clusterCrossSiteMu.Lock()
	state, _ := loadCrossSiteIncomingLocked(l.dst)
	clusterCrossSiteMu.Unlock()
	if len(state.Transfers) != 0 {
		t.Fatalf("records = %d, want 0", len(state.Transfers))
	}
}

// Recheck the move and stage under the write lock so cancellation cannot reopen a committed move.
// Commit clears a racing cancel flag so release needs no further destination contact.
func TestCrossSiteCancelRacingCommittedWriteNeverReopensCancelling(t *testing.T) {
	t.Run("commit-wins-write-lock", func(t *testing.T) {
		l := newCrossSiteLab(t, "stopped")
		l.plane.hold = true
		l.migrate("move-1", l.mustAccept("accept-1"))
		l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
		// Hold clusterVMMu to let the job commit on disk between cancellation's read and write.
		clusterVMMu.Lock()
		started, done := make(chan struct{}), make(chan protocol.Result, 1)
		go func() {
			close(started)
			done <- l.cancel("cancel-race")
		}()
		<-started
		time.Sleep(10 * time.Millisecond)
		job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
		job.Stage, job.Outcome, job.SourceCopy = protocol.CrossSiteStageCommitted, "succeeded", "kept"
		if err := saveCrossSiteOutgoing(l.src, job); err != nil {
			clusterVMMu.Unlock()
			t.Fatal(err)
		}
		clusterVMMu.Unlock()
		result := <-done
		if result.Status != "failed" || !strings.Contains(result.Error, "already moved") {
			t.Fatalf("cancel racing committed write = %+v", result)
		}
		after, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
		if after.Stage != protocol.CrossSiteStageCommitted || after.Cancel {
			t.Fatalf("job after racing cancel: stage=%q cancel=%v", after.Stage, after.Cancel)
		}
	})

	t.Run("mark-committed-clears-in-flight-cancel", func(t *testing.T) {
		l := newCrossSiteLab(t, "stopped")
		l.plane.hold = true
		l.migrate("move-1", l.mustAccept("accept-1"))
		l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
		if result := l.cancel("cancel-inflight"); result.Status != "running" {
			t.Fatalf("cancel = %+v", result)
		}
		job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
		crossSiteMarkCommitted(l.src, job)
		if job.Stage != protocol.CrossSiteStageCommitted || job.Cancel || job.CancelOperationID != "cancel-inflight" {
			t.Fatalf("after markCommitted: stage=%q cancel=%v cancelOp=%q", job.Stage, job.Cancel, job.CancelOperationID)
		}
		// Wipe destination incoming records so any destination contact would fail; release must still finish.
		restoreCrossSiteIncoming(t, l.dst)
		job = l.run(l.src, crossSiteEnded)
		if job.Outcome != "succeeded" || l.results["cancel-inflight"].Status != "failed" {
			t.Fatalf("finished move = %+v, cancel result = %+v", job, l.results["cancel-inflight"])
		}
	})
}

// Cap the reservation at diskTransferMaxLifetime (72h) without overflow so
// createDiskTransferReservation accepts a ~2 TiB copy.
func TestCrossSiteLargeCopyReservationCappedAtReceiverMaxLifetime(t *testing.T) {
	const twoTiB = 2 << 40
	if got := crossSiteReservationFor(twoTiB); got != diskTransferMaxLifetime {
		t.Fatalf("crossSiteReservationFor(2 TiB) = %v, want %v", got, diskTransferMaxLifetime)
	}
	if got := crossSiteReservationFor(math.MaxInt64); got != diskTransferMaxLifetime {
		t.Fatalf("crossSiteReservationFor(MaxInt64) = %v, want %v", got, diskTransferMaxLifetime)
	}
	stubDiskTransferHost(t)
	s := testStore(t)
	root := t.TempDir()
	journal := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, journal, "storage-1", protocol.Command{OperationID: "storage-1", Kind: "storage-register",
		Storage: &protocol.StorageRegistration{ID: "dst-store", ClusterID: "cluster-dst", HostID: "dst-1", Name: "Store", Path: root}})
	target := filepath.Join(root, protocol.NexShareVMsDir, crossSiteLabFolder, "disk-0.qcow2")
	var reply crossSiteReply
	step := crossSiteStep{
		Step: "reserve", OperationID: "op-2tib", TransferID: "xs-large2tib", VMID: crossSiteLabVM,
		ExpiresAt:   time.Now().UTC().Add(crossSiteReservationFor(twoTiB)),
		SourceFiles: []protocol.CrossSiteFile{{Index: 0, Kind: "disk", Disk: 0, Layer: 0, Format: "qcow2", Bytes: twoTiB}},
		Targets:     []protocol.CrossSiteFileTarget{{Index: 0, Target: target, Format: "qcow2", Size: twoTiB}},
	}
	if err := crossSiteReserveStep(context.Background(), s, step, &reply); err != nil {
		t.Fatalf("2 TiB reserve refused by real receiver: %v", err)
	}
}

// A returning VM cannot move out again until its earlier source copy is removed.
func TestCrossSiteRefusesNewMoveWhileEarlierSourceCopyIsKept(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	if result := l.migrate("move-1", l.mustAccept("accept-1")); result.Status != "running" {
		t.Fatalf("first migrate = %+v", result)
	}
	job := l.run(l.src, crossSiteEnded)
	if job.Outcome != "succeeded" || job.SourceCopy != "kept" {
		t.Fatalf("first move = %+v", job)
	}
	// The VM returns to cluster-src while move-1 still has a retained source copy.
	spec := l.host.specs[crossSiteLabVM]
	writeClusterVMRecord(t, l.src, clusterVMRecord{ClusterID: l.src.State.ClusterID, VMID: crossSiteLabVM, HostID: "src-1", State: "stopped", Epoch: 8, Spec: spec})
	l.libvirt.set("src-1", crossSiteLabVM, "shut off")
	// Remove the VM from dst so dst can accept a fresh transfer for the test.
	_ = changeCrossSiteRecord(l.dst, crossSiteLabVM, func(clusterVMRecord, bool) (*clusterVMRecord, error) { return nil, nil })

	source := l.sourceAnswer()
	if len(source.Blockers) == 0 || !strings.Contains(source.Blockers[0], "source copy") {
		t.Fatalf("preflight blockers while source copy kept = %v", source.Blockers)
	}
	// Build a valid accept (clearing blockers only in the synthetic request) to test beginClusterCrossSite
	// and ExecuteClusterCrossSite directly as well.
	source.Blockers = nil
	acceptRes := l.accept("accept-2", source)
	if acceptRes.Status != "succeeded" || acceptRes.CrossSite == nil || acceptRes.CrossSite.Accept == nil {
		t.Fatalf("accept-2 = %+v", acceptRes)
	}
	if result := l.migrate("move-2", *acceptRes.CrossSite.Accept); result.Status != "failed" || !strings.Contains(result.Error, "source copy") {
		t.Fatalf("second migrate while source copy kept = %+v", result)
	}
	// Earlier kept-copy job must remain intact so cleanup still works.
	kept, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if kept == nil || kept.OperationID != "move-1" || kept.SourceCopy != "kept" {
		t.Fatalf("kept copy job overwritten: %+v", kept)
	}
	if result := l.cleanup("cleanup-1"); result.Status != "succeeded" {
		t.Fatalf("cleanup = %+v", result)
	}
	if result := l.migrate("move-2", *acceptRes.CrossSite.Accept); result.Status != "running" {
		t.Fatalf("second migrate after cleanup = %+v", result)
	}
}

// Persist the sender's abort confirmation before unsealing so a crash before completion
// cannot force a second abort that requires the seal.
func TestCrossSiteCancelCrashAfterUnsealStillFinishes(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	l.plane.hold = true
	l.migrate("move-1", l.mustAccept("accept-1"))
	l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })
	if result := l.cancel("cancel-1"); result.Status != "running" {
		t.Fatalf("cancel = %+v", result)
	}
	// Fail the final Done=true write once (right after unsealing) to simulate a crash.
	prevWrite := crossSiteWriteOutgoing
	var failedDone atomic.Bool
	crossSiteWriteOutgoing = func(path string, data []byte, perm os.FileMode) error {
		if strings.Contains(string(data), `"done":true`) && failedDone.CompareAndSwap(false, true) {
			return errors.New("simulated crash after unseal")
		}
		return prevWrite(path, data, perm)
	}
	t.Cleanup(func() { crossSiteWriteOutgoing = prevWrite })

	l.tick(l.src)
	if !failedDone.Load() {
		t.Fatal("did not hit simulated crash on Done=true write")
	}
	record, _ := l.srcRecord()
	job, _ := loadCrossSiteOutgoing(l.src, crossSiteLabVM)
	if record.PendingCrossSite != nil || job.Done || !job.SenderAborted {
		t.Fatalf("after simulated crash: seal=%+v done=%v senderAborted=%v", record.PendingCrossSite, job.Done, job.SenderAborted)
	}
	// Next tick (after restart) must finish cleanly without hitting the replica-gate abort error.
	job = l.run(l.src, crossSiteEnded)
	if job.Outcome != "failed" || job.NeedsAttention || l.results["cancel-1"].Status != "succeeded" {
		t.Fatalf("after recovery tick: job=%+v cancel=%+v", job, l.results["cancel-1"])
	}
}

// Wait for discard before superseding a cancelled transfer to avoid two receiver reservations.
func TestCrossSiteSupersedeWaitsForCancelledTransferDiscard(t *testing.T) {
	l := newCrossSiteLab(t, "stopped")
	accept1 := l.mustAccept("accept-1")
	// Put accept1 into cancelled with SettledAt still zero (pending discard) and make its discard
	// fail on the target host.
	if _, err := updateCrossSiteIncoming(l.dst, accept1.TransferID, func(r *crossSiteIncoming) error {
		r.Stage = crossSiteCancelled
		r.SettledAt = time.Time{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	prevAbort := crossSiteAbortTransfer
	var blockDiscard atomic.Bool
	blockDiscard.Store(true)
	crossSiteAbortTransfer = func(ctx context.Context, s *Store, id string) error {
		if id == accept1.TransferID && blockDiscard.Load() {
			return errors.New("target host temporarily offline")
		}
		return prevAbort(ctx, s, id)
	}
	t.Cleanup(func() { crossSiteAbortTransfer = prevAbort })

	if result := l.accept("accept-2", l.sourceAnswer()); result.Status != "failed" || !strings.Contains(result.Error, "did not discard") {
		t.Fatalf("accept while cancelled transfer discard pending = %+v", result)
	}
	l.plane.mu.Lock()
	resCount := len(l.plane.reservations)
	l.plane.mu.Unlock()
	if resCount != 1 {
		t.Fatalf("reservations on target = %d, want 1", resCount)
	}
	// Once the target discards the earlier cancelled transfer, the new accept succeeds.
	blockDiscard.Store(false)
	accept2 := l.mustAccept("accept-2")
	in1, _, _ := readCrossSiteIncoming(l.dst, accept1.TransferID)
	if in1.SettledAt.IsZero() || accept2.TransferID == accept1.TransferID {
		t.Fatalf("after discard succeeded: in1.SettledAt=%v accept2=%q", in1.SettledAt, accept2.TransferID)
	}
}

// After certificate rotation, refresh the pin from the destination master's authenticated
// member list and replace the stale sender record without discarding exported firmware.
func TestCrossSiteCopyRefreshesRotatedReceiverPin(t *testing.T) {
	t.Run("source-refreshes-pin-on-mismatch", func(t *testing.T) {
		l := newCrossSiteLab(t, "stopped")
		l.plane.hold = true
		accept := l.mustAccept("accept-1")
		l.migrate("move-1", accept)
		l.run(l.src, func(j *crossSiteOutgoing) bool { return j.Stage == protocol.CrossSiteStageCopying })

		// Rotate dst-1's advertised leaf pin in dst's membership.
		newPin := strings.Repeat("b", 64)
		clusterPeerMu.Lock()
		peer, err := loadClusterPeer(l.dst)
		if err == nil {
			for i := range peer.Membership.Members {
				if peer.Membership.Members[i].HostID == "dst-1" {
					peer.Membership.Members[i].CertificateSHA256 = newPin
				}
			}
			err = saveClusterPeer(l.dst, peer)
		}
		clusterPeerMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}

		// Simulate the real data plane failing with permanent errDiskTransferPin while the sender
		// still uses the old pin, and succeeding once it uses the refreshed newPin.
		prevStatus := crossSiteSendStatus
		crossSiteSendStatus = func(s *Store, id string) (diskTransferProgress, error) {
			l.plane.mu.Lock()
			sendJob, ok := l.plane.sends[id]
			l.plane.mu.Unlock()
			if ok && sendJob.PinSHA256 != newPin {
				return diskTransferProgress{State: "failed", Total: 64 << 20, Error: errDiskTransferPin.Error(), Retryable: false}, nil
			}
			return prevStatus(s, id)
		}
		t.Cleanup(func() { crossSiteSendStatus = prevStatus })

		l.plane.hold = false
		job := l.run(l.src, crossSiteEnded)
		if job.Outcome != "succeeded" {
			t.Fatalf("copy after receiver pin rotation = %+v", job)
		}
		l.plane.mu.Lock()
		sentPin := l.plane.sends[accept.TransferID].PinSHA256
		l.plane.mu.Unlock()
		if sentPin != newPin {
			t.Fatalf("sender pin = %q, want %q", sentPin, newPin)
		}
	})

	t.Run("send-step-replaces-stale-pin-record-keeping-export", func(t *testing.T) {
		s := testStore(t)
		const id = "xs-pin-rotate"
		oldPin := strings.Repeat("a", 64)
		newPin := strings.Repeat("b", 64)
		exportFile := filepath.Join(crossSiteExportDir(s, id), "nvram")
		if err := os.MkdirAll(filepath.Dir(exportFile), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exportFile, []byte("vars"), 0600); err != nil {
			t.Fatal(err)
		}
		tok := strings.Repeat("t", 43)
		stale := diskTransferSendRecord{
			Job:         diskTransferSendJob{TransferID: id, Endpoint: "https://127.0.0.1:9444", PinSHA256: oldPin, Files: []diskTransferFile{{Index: 0, Source: exportFile, Target: "/tmp/nvram", Size: 4, Format: "raw"}}},
			TokenSHA256: diskTransferTokenHash(tok),
			Progress:    diskTransferProgress{State: "failed", Total: 4, Error: errDiskTransferPin.Error(), Retryable: false},
		}
		if err := mkdirDiskTransferState(s, diskTransferRoot(s)); err != nil {
			t.Fatal(err)
		}
		if err := writeDiskTransferJSON(diskTransferSendPath(s, id), stale); err != nil {
			t.Fatal(err)
		}
		prevStart, prevStatus := crossSiteStartSend, crossSiteSendStatus
		var startedWith diskTransferSendJob
		var recordRemovedBeforeStart bool
		crossSiteStartSend = func(st *Store, job diskTransferSendJob) error {
			startedWith = job
			_, statErr := os.Stat(diskTransferSendPath(st, id))
			recordRemovedBeforeStart = errors.Is(statErr, os.ErrNotExist)
			return nil
		}
		crossSiteSendStatus = func(*Store, string) (diskTransferProgress, error) {
			return diskTransferProgress{State: "running", Total: 4}, nil
		}
		t.Cleanup(func() { crossSiteStartSend, crossSiteSendStatus = prevStart, prevStatus })

		step := crossSiteStep{
			Step: "send", OperationID: "move-1", TransferID: id, VMID: crossSiteLabVM,
			Spec:     &protocol.VMCreateSpec{ID: crossSiteLabVM},
			Endpoint: &protocol.CrossSiteEndpoint{Origin: "https://127.0.0.1:9444", PinSHA256: newPin, Token: tok},
			Files:    []crossSiteSendFile{{Index: 0, Kind: "nvram", Source: exportFile, Target: "/tmp/nvram", Size: 4, Format: "raw"}},
		}
		if _, err := crossSiteSendStep(context.Background(), s, step); err != nil {
			t.Fatalf("crossSiteSendStep with refreshed pin = %v", err)
		}
		if startedWith.PinSHA256 != newPin || !recordRemovedBeforeStart {
			t.Fatalf("startedWith.Pin=%q recordRemoved=%v", startedWith.PinSHA256, recordRemovedBeforeStart)
		}
		if _, err := os.Stat(exportFile); err != nil {
			t.Fatalf("exported firmware was removed during pin refresh: %v", err)
		}
	})
}

// A freeze blocks late start failures even when the committed record still has the same attempt.
func TestCrossSiteStartFailureAfterAuthorityFreezeDoesNotUpdateRecord(t *testing.T) {
	l := newCrossSiteLab(t, "running")
	accept := l.mustAccept("accept-1")
	if _, err := updateCrossSiteIncoming(l.dst, accept.TransferID, func(r *crossSiteIncoming) error {
		r.Stage = crossSiteCommitted
		r.StartPending = true
		r.StartAttempts = 0
		r.StartError = ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	in, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	l.host.during = func(call string) {
		if call != "start" {
			return
		}
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		state, err := loadClusterPeer(l.dst)
		if err != nil {
			t.Error(err)
			return
		}
		state.Transfer = &clusterTransferRecord{Frozen: true, Stage: "freeze"}
		if err = saveClusterPeer(l.dst, state); err != nil {
			t.Error(err)
		}
	}
	// Make native start fail so the failure path runs after the freeze above.
	prevNative := crossSiteNative
	crossSiteNative = failingStartCrossSiteHost{crossSiteHost: prevNative, err: errors.New("guest start failed")}
	t.Cleanup(func() { crossSiteNative = prevNative })

	crossSiteStartIncoming(context.Background(), l.dst, in)
	after, _, _ := readCrossSiteIncoming(l.dst, accept.TransferID)
	if after.StartAttempts != 0 || after.StartError != "" || !after.StartPending {
		t.Fatalf("start failure after authority freeze updated record: attempts=%d err=%q pending=%v", after.StartAttempts, after.StartError, after.StartPending)
	}
}

type onTargetStorageCrossSiteHost struct {
	crossSiteHost
	fn func()
}

func (h onTargetStorageCrossSiteHost) targetStorage(ctx context.Context, s *Store) ([]vmhost.MigrationStorage, error) {
	h.fn()
	return h.crossSiteHost.targetStorage(ctx, s)
}

type failingStartCrossSiteHost struct {
	crossSiteHost
	err error
}

func (h failingStartCrossSiteHost) start(ctx context.Context, s *Store, op, vmID string) error {
	_ = h.crossSiteHost.start(ctx, s, op, vmID)
	return h.err
}

// Once the owner acknowledges the final abort, a delayed send cannot register its sender.
func TestCrossSiteSendPausedBeforeRegisterNeverStartsAfterAbort(t *testing.T) {
	s := testStore(t)
	const id = "xs-send-after-abort"
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	prevBefore := crossSiteBeforeSend
	crossSiteBeforeSend = func(transferID string) {
		if transferID == id {
			once.Do(func() {
				close(entered)
				<-release
			})
		}
	}
	t.Cleanup(func() { crossSiteBeforeSend = prevBefore })

	var startCalls atomic.Int32
	prevStart := crossSiteStartSend
	crossSiteStartSend = func(st *Store, job diskTransferSendJob) error {
		startCalls.Add(1)
		return prevStart(st, job)
	}
	t.Cleanup(func() { crossSiteStartSend = prevStart })

	sendStep := crossSiteStep{
		Step: "send", OperationID: "move-1", TransferID: id, VMID: crossSiteLabVM,
		Spec:     &protocol.VMCreateSpec{ID: crossSiteLabVM},
		Endpoint: &protocol.CrossSiteEndpoint{Origin: "https://127.0.0.1:9444", PinSHA256: strings.Repeat("a", 64), Token: strings.Repeat("t", 43)},
		Files:    []crossSiteSendFile{{Index: 0, Kind: "disk", Source: "/srv/src/disk-0.qcow2", Target: "/srv/dst/disk-0.qcow2", Size: 4096, Format: "qcow2"}},
	}
	sendDone := make(chan error, 1)
	go func() {
		_, err := crossSiteStepLocal(context.Background(), s, sendStep)
		sendDone <- err
	}()
	select {
	case <-entered:
	case err := <-sendDone:
		t.Fatalf("send exited before crossSiteBeforeSend: %v", err)
	}
	abortStep := crossSiteStep{Step: "abort", OperationID: "move-1", TransferID: id, VMID: crossSiteLabVM}
	if _, err := crossSiteStepLocal(context.Background(), s, abortStep); err != nil {
		close(release)
		t.Fatalf("abort = %v", err)
	}
	close(release)
	if err := <-sendDone; err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Fatalf("paused send after abort = %v, want aborted error", err)
	}
	if startCalls.Load() != 0 {
		t.Fatalf("paused send called startSend %d times after abort", startCalls.Load())
	}
	if _, err := diskTransferSendStatus(s, id); !errors.Is(err, errDiskTransferUnknown) {
		t.Fatalf("sender status after aborted paused send = %v, want unknown", err)
	}
}
