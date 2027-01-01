// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// backupProgressSources maps an operation ID to the live progress of a backup or restore run
// this host executes, or relays from the member executing it. Workers run on copied Stores,
// so the map is process-wide. It is an observation only and never persisted.
var backupProgressSources sync.Map // operation ID → *backupProgressSource

type backupProgressSource struct {
	transfer atomic.Pointer[backupTransfer]
	sample   func() (protocol.BackupProgress, bool)
	received time.Time // when this host received a member's sample; zero for its own work
}

var errBackupCancelled = errors.New(protocol.BackupCancelledMessage)

type backupTransfer struct {
	hostID, clusterID string
	ctx               context.Context
	cancel            context.CancelCauseFunc
}

// Only the local capture and publication can be interrupted. Snapshot cleanup,
// application holds and reconciliation continue on the worker's parent context.
func registerBackupTransfer(s *Store, id string, ctx context.Context, cancel context.CancelCauseFunc) func() {
	value, ok := backupProgressSources.Load(id)
	if !ok || !value.(*backupProgressSource).received.IsZero() {
		return func() {}
	}
	source := value.(*backupProgressSource)
	transfer := &backupTransfer{s.State.HostID, s.State.ClusterID, ctx, cancel}
	source.transfer.Store(transfer)
	return func() { source.transfer.CompareAndSwap(transfer, nil) }
}

func executeBackupCancel(s *Store, r protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: r.RequestID, HostID: r.HostID, ClusterID: r.ClusterID, ObservedAt: time.Now().UTC(), Status: "failed"}
	if r.Action != protocol.BackupCancelAction || r.Valid() != nil || r.ClusterID != s.State.ClusterID || r.HostID != s.State.HostID {
		result.Error = "Invalid backup cancellation target."
		return result
	}
	if source, ok := backupProgressSources.Load(r.BackupOperationID); ok {
		if transfer := source.(*backupProgressSource).transfer.Load(); transfer != nil && transfer.hostID == r.HostID && transfer.clusterID == r.ClusterID {
			transfer.cancel(errBackupCancelled)
			if context.Cause(transfer.ctx) == errBackupCancelled {
				result.Status = "succeeded"
				return result
			}
		}
	}
	run, err := loadClusterBackupRun(s, r.BackupOperationID)
	switch {
	case errors.Is(err, os.ErrNotExist), err == nil && (run.ClusterID != r.ClusterID || run.HostID != "" && run.HostID != r.HostID):
		result.Error = protocol.BackupCancelUnknown
	case err != nil:
		result.Error = "Could not read the backup run."
	case run.Status == "failed" && run.Stage == "cancelled":
		result.Status = "succeeded"
	default:
		result.Error = "This run is no longer transferring a backup."
	}
	return result
}

// backupProgressNow is the clock relayed samples age by.
var backupProgressNow = time.Now

// relayedProgressStale is vmhost.TransferProgress's bound for a rate with no new bytes, applied
// to a relayed sample with no newer one.
const relayedProgressStale = 10 * time.Second

// backupRunsWatchedSince is when this process began observing runs. Progress lives only in
// memory, so after a restart every run gets a full stall window before it can be stalled.
var backupRunsWatchedSince = time.Now()

// backupLastRelayed keeps when a member last moved bytes for a run, which outlives the relayed
// sample between observations, until the member reports the run settled.
var backupLastRelayed sync.Map // operation ID → time.Time

// backupRunQuietSince is when run last made progress: the latest of its start, this process's
// start and the last byte it moved, here or on the member executing it. The stall deadline
// counts from it, so a long transfer that keeps moving is never stalled.
func backupRunQuietSince(run protocol.BackupRun) time.Time {
	since := backupRunStartedAt(run)
	if backupRunsWatchedSince.After(since) {
		since = backupRunsWatchedSince
	}
	if sample, ok := backupProgressOf(run.OperationID); ok && sample.ObservedAt.After(since) {
		since = sample.ObservedAt
	}
	if at, ok := backupLastRelayed.Load(run.OperationID); ok && at.(time.Time).After(since) {
		since = at.(time.Time)
	}
	return since
}

// withBackupProgress gives ctx a tracker for the run id, published until the returned func is
// called when the work returns.
func withBackupProgress(ctx context.Context, id string) (context.Context, func()) {
	progress := vmhost.NewTransferProgress(id)
	source := &backupProgressSource{sample: progress.Snapshot}
	backupProgressSources.Store(id, source)
	return vmhost.WithTransferProgress(ctx, progress), func() { backupProgressSources.CompareAndDelete(id, source) }
}

// backupStallLimit is how long a backup or restore may move no data before the host running it
// cancels it as stalled. A run that keeps moving data is never cancelled, however long it takes.
var backupStallLimit = 30 * time.Minute

// backupStalledStage is the run stage of a run cancelled for stalling.
const backupStalledStage = "stalled"

// backupStalledRuns holds the runs this host cancelled for stalling until their worker returns,
// so the settlement they reach on the way out records the stall as the reason.
var backupStalledRuns sync.Map // operation ID → struct{}

// backupStalledError is the error of a run cancelled for stalling. A clean cancellation reads as
// the stall alone; otherwise what the cancellation left uncertain follows it.
func backupStalledError(status, err string) string {
	reason := fmt.Sprintf("Stalled: no data moved for %v, so Nex Core cancelled it", backupStallLimit)
	if strings.HasPrefix(err, reason) {
		return err
	}
	if status == "failed" || err == "" {
		return reason
	}
	return reason + "; " + err
}

// watchBackupStall cancels ctx once run id has moved no data on this host for backupStallLimit,
// counted from started or its last moved byte. stop ends the watch once the work has returned.
func watchBackupStall(ctx context.Context, id string, started time.Time) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	// Read once: stop does not wait for the goroutine, which may still be running after it returns.
	limit := backupStallLimit
	go func() {
		timer := time.NewTimer(time.Until(started.Add(limit)))
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-timer.C:
			}
			quiet := started
			if sample, ok := backupProgressOf(id); ok && sample.ObservedAt.After(quiet) {
				quiet = sample.ObservedAt
			}
			if wait := time.Until(quiet.Add(limit)); wait > 0 {
				timer.Reset(wait)
				continue
			}
			backupStalledRuns.Store(id, struct{}{})
			cancel()
			return
		}
	}()
	return ctx, func() {
		close(done)
		cancel()
		backupStalledRuns.Delete(id)
	}
}

func backupProgressOf(id string) (protocol.BackupProgress, bool) {
	source, ok := backupProgressSources.Load(id)
	if !ok {
		return protocol.BackupProgress{}, false
	}
	live := source.(*backupProgressSource)
	sample, ok := live.sample()
	if transfer := live.transfer.Load(); ok && transfer != nil {
		cause := context.Cause(transfer.ctx)
		if cause == nil || cause == errBackupCancelled {
			sample.CancelHostID = transfer.hostID
			sample.Cancelling = cause == errBackupCancelled
		}
	}
	return sample, ok
}

// relayPeerBackupProgress keeps the member's sample of id from its latest pending reply, or
// forgets the last one otherwise. Work this host executes itself is never replaced.
func relayPeerBackupProgress(id string, reply *clusterBackupPeerResponse) {
	current, found := backupProgressSources.Load(id)
	if found && current.(*backupProgressSource).received.IsZero() {
		return
	}
	if reply != nil && reply.Result.Status == "pending" && reply.Progress != nil && reply.Progress.OperationID == id && reply.Progress.Valid() == nil {
		keepRelayedBackupProgress(current, *reply.Progress)
		backupLastRelayed.Store(id, reply.Progress.ObservedAt)
		return
	}
	if found {
		backupProgressSources.CompareAndDelete(id, current)
	}
	if reply != nil && reply.Result.Status != "" && reply.Result.Status != "pending" {
		backupLastRelayed.Delete(id)
	}
}

// keepRelayedBackupProgress keeps sample, a member's latest progress of a run it executes, in
// place of current, the run's previous source here. A run that settles or stops being observed
// sends no newer sample, so the rate reads 0 once none has arrived for relayedProgressStale or
// three intervals between samples, whichever is longer, and the sample is forgotten once older
// than peerBackupRetryMax, the longest spacing between observations of a run.
func keepRelayedBackupProgress(current any, sample protocol.BackupProgress) {
	id, received, stale := sample.OperationID, backupProgressNow(), relayedProgressStale
	if previous, ok := current.(*backupProgressSource); ok && received.Sub(previous.received) <= peerBackupRetryMax {
		stale = max(stale, 3*received.Sub(previous.received))
	}
	source := &backupProgressSource{received: received}
	source.sample = func() (protocol.BackupProgress, bool) {
		age := backupProgressNow().Sub(received)
		if age > peerBackupRetryMax {
			backupProgressSources.CompareAndDelete(id, source)
			return protocol.BackupProgress{}, false
		}
		progress := sample
		if age > stale {
			progress.BytesPerSecond = 0
			progress.CancelHostID, progress.Cancelling = "", false
		}
		return progress, true
	}
	backupProgressSources.Store(id, source)
}

// backupRunPageProgress is the live progress of runs, sorted by operation ID and capped.
func backupRunPageProgress(runs []protocol.BackupRun) []protocol.BackupProgress {
	var progress []protocol.BackupProgress
	for _, run := range runs {
		if sample, ok := backupProgressOf(run.OperationID); ok && sample.Valid() == nil {
			if sample.CancelHostID != "" && (!backupRunPublishes(run) || run.HostID != "" && run.HostID != sample.CancelHostID) {
				sample.CancelHostID, sample.Cancelling = "", false
			}
			progress = append(progress, sample)
		}
	}
	sort.Slice(progress, func(i, j int) bool { return progress[i].OperationID < progress[j].OperationID })
	return progress[:min(len(progress), protocol.MaxBackupRunPageProgress)]
}
