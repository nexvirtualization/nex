// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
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

func TestStatePersistenceIdleHeartbeatsAndReplays(t *testing.T) {
	var mu sync.Mutex
	var sequences []uint64
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode report: %v", err)
			return
		}
		mu.Lock()
		sequences = append(sequences, req.Sequence)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))

	s := testStore(t)
	s.State = identity
	var saves atomic.Int32
	s.beforePublish = func() error {
		saves.Add(1)
		return nil
	}

	m := NewMonitor(50*time.Millisecond, nil)
	cfg := RunConfig{Heartbeat: time.Second, ProbeInterval: time.Second, ProbeTimeout: 50 * time.Millisecond}

	// Report 1 advances the sequence lease and persists the storage protocol preflight.
	if err := report(context.Background(), s, m, cfg); err != nil {
		t.Fatalf("first report failed: %v", err)
	}
	if saves.Load() == 0 {
		t.Fatal("first report should have persisted initial sequence lease and preflight")
	}
	if s.State.Sequence != sequenceLeaseStride {
		t.Fatalf("durable leased sequence = %d, want %d", s.State.Sequence, sequenceLeaseStride)
	}

	// Subsequent idle heartbeats must not rewrite state.json while incrementing ReportRequest.Sequence.
	saves.Store(0)
	for i := 0; i < 5; i++ {
		if err := report(context.Background(), s, m, cfg); err != nil {
			t.Fatalf("idle report %d failed: %v", i+2, err)
		}
	}
	if got := saves.Load(); got != 0 {
		t.Fatalf("idle heartbeats performed %d state.json saves, want 0", got)
	}
	mu.Lock()
	gotSeqs := append([]uint64(nil), sequences...)
	mu.Unlock()
	wantSeqs := []uint64{1, 2, 3, 4, 5, 6}
	if len(gotSeqs) != len(wantSeqs) {
		t.Fatalf("reported sequences = %v, want %v", gotSeqs, wantSeqs)
	}
	for i := range wantSeqs {
		if gotSeqs[i] != wantSeqs[i] {
			t.Fatalf("reported sequences = %v, want %v", gotSeqs, wantSeqs)
		}
	}

	// Duplicate acks and exact command replays must not trigger saves.
	cmd := protocol.Command{OperationID: "refresh-1", Kind: "refresh-inventory"}
	saves.Store(0)
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatalf("admit command: %v", err)
	}
	if saves.Load() != 1 {
		t.Fatalf("new command admission saves = %d, want 1", saves.Load())
	}

	saves.Store(0)
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatalf("exact replay: %v", err)
	}
	if saves.Load() != 0 {
		t.Fatalf("exact command replay saves = %d, want 0", saves.Load())
	}

	entry := s.State.Journal[cmd.OperationID]
	entry.Status = "succeeded"
	entry.ObservedAt = time.Now().UTC()
	s.State.Journal[cmd.OperationID] = entry

	saves.Store(0)
	if err := applyResponse(s, protocol.ReportResponse{AcknowledgedResults: []string{cmd.OperationID}}); err != nil {
		t.Fatalf("first ack: %v", err)
	}
	if saves.Load() != 1 {
		t.Fatalf("first ack saves = %d, want 1", saves.Load())
	}

	saves.Store(0)
	if err := applyResponse(s, protocol.ReportResponse{AcknowledgedResults: []string{cmd.OperationID}, Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatalf("duplicate ack + replay: %v", err)
	}
	if saves.Load() != 0 {
		t.Fatalf("duplicate ack + exact replay saves = %d, want 0", saves.Load())
	}

	// Peer replay flips PeerDispatched once, then does 0 saves on repeat.
	saves.Store(0)
	if err := applyResponseWithPeer(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}, true); err != nil {
		t.Fatalf("peer flip: %v", err)
	}
	if saves.Load() != 1 || !s.State.Journal[cmd.OperationID].PeerDispatched {
		t.Fatalf("peer flip saves=%d peer=%v, want 1/true", saves.Load(), s.State.Journal[cmd.OperationID].PeerDispatched)
	}
	saves.Store(0)
	if err := applyResponseWithPeer(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}, true); err != nil {
		t.Fatalf("repeat peer replay: %v", err)
	}
	if saves.Load() != 0 {
		t.Fatalf("repeat peer replay saves = %d, want 0", saves.Load())
	}

	// Unenrolled report saves only when completeJournal changes an entry.
	unenrolled := testStore(t)
	var uSaves atomic.Int32
	unenrolled.beforePublish = func() error { uSaves.Add(1); return nil }
	if err := report(context.Background(), unenrolled, m, cfg); err != nil {
		t.Fatalf("unenrolled idle report: %v", err)
	}
	if uSaves.Load() != 0 {
		t.Fatalf("unenrolled idle report saves = %d, want 0", uSaves.Load())
	}
	unenrolled.State.Journal["u-refresh"] = JournalEntry{
		Status:      "pending",
		RequestedAt: time.Now().Add(-time.Hour),
		Command:     &protocol.Command{OperationID: "u-refresh", Kind: "refresh-inventory"},
	}
	if err := report(context.Background(), unenrolled, m, cfg); err != nil {
		t.Fatalf("unenrolled completion report: %v", err)
	}
	if uSaves.Load() != 1 || unenrolled.State.Journal["u-refresh"].Status == "pending" {
		t.Fatalf("unenrolled completion saves=%d status=%q", uSaves.Load(), unenrolled.State.Journal["u-refresh"].Status)
	}
	uSaves.Store(0)
	if err := report(context.Background(), unenrolled, m, cfg); err != nil {
		t.Fatalf("unenrolled second report: %v", err)
	}
	if uSaves.Load() != 0 {
		t.Fatalf("unenrolled post-completion idle saves = %d, want 0", uSaves.Load())
	}
}

func TestSequenceLeaseCrashRestartAndRollback(t *testing.T) {
	var mu sync.Mutex
	var sequences []uint64
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode report: %v", err)
			return
		}
		mu.Lock()
		sequences = append(sequences, req.Sequence)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))

	dir := filepath.Join(t.TempDir(), "private")
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.State = identity
	var saves atomic.Int32
	s.beforePublish = func() error { saves.Add(1); return nil }

	m := NewMonitor(50*time.Millisecond, nil)
	cfg := RunConfig{Heartbeat: time.Second, ProbeInterval: time.Second, ProbeTimeout: 50 * time.Millisecond}

	for i := 0; i < 5; i++ {
		if err := report(context.Background(), s, m, cfg); err != nil {
			t.Fatalf("pre-crash report %d: %v", i+1, err)
		}
	}
	if saves.Load() != 1 {
		t.Fatalf("pre-crash saves = %d, want 1", saves.Load())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen simulates crash recovery: next report sequence must be strictly greater than pre-crash max.
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.State.Sequence != sequenceLeaseStride {
		t.Fatalf("reopened durable sequence = %d, want %d", reopened.State.Sequence, sequenceLeaseStride)
	}
	var reopenedSaves atomic.Int32
	reopened.beforePublish = func() error { reopenedSaves.Add(1); return nil }
	if err := report(context.Background(), reopened, m, cfg); err != nil {
		t.Fatalf("post-crash report: %v", err)
	}
	if reopenedSaves.Load() != 1 {
		t.Fatalf("post-crash lease rollover saves = %d, want 1", reopenedSaves.Load())
	}
	if reopened.State.Sequence != 2*sequenceLeaseStride {
		t.Fatalf("post-crash leased ceiling = %d, want %d", reopened.State.Sequence, 2*sequenceLeaseStride)
	}
	mu.Lock()
	lastBeforeRollover := sequences[len(sequences)-1]
	mu.Unlock()
	if lastBeforeRollover != sequenceLeaseStride+1 {
		t.Fatalf("post-crash ReportRequest.Sequence = %d, want %d", lastBeforeRollover, sequenceLeaseStride+1)
	}

	// Force rollover at ceiling and verify persistenceError rolls back all sequence state.
	reopened.reportSeq = reopened.State.Sequence
	reopened.leasedSeq = reopened.State.Sequence
	prevCount := len(sequences)
	reopened.beforePublish = func() error { return errors.New("injected disk full") }
	err = report(context.Background(), reopened, m, cfg)
	var diskErr persistenceError
	if !errors.As(err, &diskErr) {
		t.Fatalf("want persistenceError on rollover save failure, got %v", err)
	}
	if reopened.State.Sequence != 2*sequenceLeaseStride || reopened.reportSeq != 2*sequenceLeaseStride || reopened.leasedSeq != 2*sequenceLeaseStride {
		t.Fatalf("sequence state not rolled back: state=%d report=%d leased=%d", reopened.State.Sequence, reopened.reportSeq, reopened.leasedSeq)
	}
	mu.Lock()
	if len(sequences) != prevCount {
		mu.Unlock()
		t.Fatalf("HTTP report was sent despite save failure")
	}
	mu.Unlock()

	// Clearing the failure allows the rollover report to succeed with 2*stride+1.
	reopened.beforePublish = nil
	if err := report(context.Background(), reopened, m, cfg); err != nil {
		t.Fatalf("rollover retry failed: %v", err)
	}
	mu.Lock()
	afterRetry := sequences[len(sequences)-1]
	mu.Unlock()
	if afterRetry != 2*sequenceLeaseStride+1 || reopened.State.Sequence != 3*sequenceLeaseStride {
		t.Fatalf("after retry seq=%d ceiling=%d, want %d/%d", afterRetry, reopened.State.Sequence, 2*sequenceLeaseStride+1, 3*sequenceLeaseStride)
	}

	// Verify MaxInt64 clamping and exhaustion guard.
	maxStore := testStore(t)
	maxStore.State.Sequence = math.MaxInt64 - 2
	seq, needSave, _, err := maxStore.nextReportSequence()
	if err != nil || !needSave || seq != math.MaxInt64-1 || maxStore.State.Sequence != math.MaxInt64 {
		t.Fatalf("clamp near MaxInt64: seq=%d needSave=%v ceiling=%d err=%v", seq, needSave, maxStore.State.Sequence, err)
	}
	seq, needSave, _, err = maxStore.nextReportSequence()
	if err != nil || needSave || seq != math.MaxInt64 {
		t.Fatalf("at MaxInt64: seq=%d needSave=%v err=%v", seq, needSave, err)
	}
	if _, _, _, err := maxStore.nextReportSequence(); err == nil {
		t.Fatal("expected exhaustion error at MaxInt64")
	}
}

func TestJournalPruneCompactsAgedEntriesAndPreservesLastOrder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.State.HostID = "host-1"
	now := time.Now().UTC()
	aged := now.Add(-48 * time.Hour)

	for i := 1; i <= 6000; i++ {
		kind := "app-install"
		if i%2 == 0 {
			kind = "app-remove"
		}
		id := fmt.Sprintf("app-op-%05d", i)
		entry := JournalEntry{
			Order:        uint64(i),
			Status:       "succeeded",
			Acknowledged: true,
			RequestedAt:  aged.Add(time.Duration(i) * time.Millisecond),
			ObservedAt:   aged.Add(time.Duration(i) * time.Millisecond),
			Command:      &protocol.Command{OperationID: id, Kind: kind},
		}
		if i == 1 {
			// Put a high order + span on the oldest entry so it is guaranteed to be pruned.
			entry.Order = 9000
			entry.OrderSpan = 25
		}
		s.State.Journal[id] = entry
	}
	if !pruneJournal(s, now) {
		t.Fatal("expected pruneJournal to compact 6000 aged entries")
	}
	if got := len(s.State.Journal); got > journalPruneRetainCount {
		t.Fatalf("journal len after prune = %d, want <= %d", got, journalPruneRetainCount)
	}
	if s.State.LastOrder < 9025 {
		t.Fatalf("LastOrder = %d, want >= 9025", s.State.LastOrder)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.State.LastOrder < 9025 {
		t.Fatalf("reopened LastOrder = %d, want >= 9025", reopened.State.LastOrder)
	}

	// Next command admitted via applyResponseWithPeer must receive Order > LastOrder.
	nextCmd := protocol.Command{OperationID: "after-prune-1", Kind: "refresh-inventory"}
	if err := applyResponseWithPeer(reopened, protocol.ReportResponse{Commands: []protocol.Command{nextCmd}}, false); err != nil {
		t.Fatalf("applyResponseWithPeer after prune: %v", err)
	}
	if got := reopened.State.Journal[nextCmd.OperationID].Order; got <= 9025 {
		t.Fatalf("new command order = %d, want > 9025", got)
	}

	// queuePolicyRunNowBackup must also seed from LastOrder and advance it across OrderSpan.
	runNowOp := "policy-run-now-1"
	reopened.State.Journal[runNowOp] = JournalEntry{
		Order:  reopened.State.LastOrder + 1,
		Status: "pending",
		Command: &protocol.Command{
			OperationID:  runNowOp,
			Kind:         protocol.BackupKindPolicyRunNow,
			BackupPolicy: &protocol.BackupPolicy{ID: "pol-1"},
			VM:           &protocol.VMCreateSpec{ID: "vm-1", HostID: "host-1"},
		},
	}
	// Make LastOrder strictly higher than every entry in Journal to verify LastOrder seeding directly.
	reopened.State.LastOrder = 20000
	backupCmd := protocol.Command{
		OperationID: runNowOp,
		Kind:        protocol.BackupKindBackupNow,
		VM:          &protocol.VMCreateSpec{ID: "vm-1", HostID: "host-1"},
		Backup:      &protocol.BackupNowRequest{RepositoryID: "repo-1"},
	}
	if err := queuePolicyRunNowBackup(reopened, backupCmd, "pol-1", "vm-1"); err != nil {
		t.Fatalf("queuePolicyRunNowBackup: %v", err)
	}
	gotEntry := reopened.State.Journal[runNowOp]
	if gotEntry.Order != 20001 || gotEntry.OrderSpan != backupSnapshotStepOrders {
		t.Fatalf("upgraded backup order=%d span=%d, want 20001/%d", gotEntry.Order, gotEntry.OrderSpan, backupSnapshotStepOrders)
	}
	if reopened.State.LastOrder != 20001+backupSnapshotStepOrders {
		t.Fatalf("LastOrder after queuePolicyRunNowBackup = %d, want %d", reopened.State.LastOrder, 20001+backupSnapshotStepOrders)
	}
}

func TestJournalPruneSafetyMatrix(t *testing.T) {
	s := testStore(t)
	s.State.HostID = "host-1"
	s.State.ClusterID = "cluster-1"
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	aged := now.Add(-72 * time.Hour)
	recent := now.Add(-10 * time.Minute)

	// Fill > 500 aged settled entries so pruning is active.
	for i := 0; i < 650; i++ {
		id := fmt.Sprintf("aged-filler-%04d", i)
		s.State.Journal[id] = JournalEntry{
			Order:        uint64(i + 1),
			Status:       "succeeded",
			Acknowledged: true,
			RequestedAt:  aged.Add(time.Duration(i) * time.Second),
			ObservedAt:   aged.Add(time.Duration(i) * time.Second),
			Command:      &protocol.Command{OperationID: id, Kind: "app-install"},
		}
	}

	// Protected category 1: unsettled statuses (pending, running, needs_attention).
	for _, st := range []string{"pending", "running", "needs_attention"} {
		id := "keep-status-" + st
		s.State.Journal[id] = JournalEntry{
			Status:       st,
			Acknowledged: true,
			RequestedAt:  aged,
			ObservedAt:   aged,
			Command:      &protocol.Command{OperationID: id, Kind: "app-install"},
		}
	}

	// Protected category 2: unacknowledged non-peer terminal entry.
	s.State.Journal["keep-unacked"] = JournalEntry{
		Status:      "succeeded",
		RequestedAt: aged,
		ObservedAt:  aged,
		Command:     &protocol.Command{OperationID: "keep-unacked", Kind: "app-install"},
	}

	// Protected category 3: journal/<id>.json-backed VM create/update and private network-map entries.
	managedDir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	vmSpec := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	vmCmd := protocol.Command{OperationID: "keep-managed-vm", Kind: "vm-create", VM: vmSpec}
	vmJournalRaw, err := json.Marshal(struct {
		Command protocol.Command `json:"command"`
		Result  protocol.Result  `json:"result"`
		Stage   string           `json:"stage"`
	}{
		Command: vmCmd,
		Result:  protocol.Result{OperationID: vmCmd.OperationID, Status: "succeeded", ObservedAt: aged},
		Stage:   "done",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, vmCmd.OperationID+".json"), vmJournalRaw, 0600); err != nil {
		t.Fatal(err)
	}
	s.State.Journal[vmCmd.OperationID] = JournalEntry{
		Status:       "succeeded",
		Acknowledged: true,
		RequestedAt:  aged,
		ObservedAt:   aged,
		Command:      &vmCmd,
	}

	netCmd := protocol.Command{
		OperationID: "keep-managed-privnet",
		Kind:        "network-map",
		ResourceLifecycle: &protocol.ResourceLifecycleRequest{
			Resource:           "network",
			Action:             "map",
			ResourceID:         "net-priv-1",
			ClusterID:          s.State.ClusterID,
			HostID:             s.State.HostID,
			ExpectedGeneration: 1,
			PrivateBinding: &protocol.PrivateBinding{
				HostID:    s.State.HostID,
				Interface: "eth0",
				Address:   "192.0.2.2",
			},
		},
	}
	netJournalRaw, err := json.Marshal(struct {
		Command protocol.Command `json:"command"`
		Result  protocol.Result  `json:"result"`
		Stage   string           `json:"stage"`
	}{
		Command: netCmd,
		Result:  protocol.Result{OperationID: netCmd.OperationID, Status: "succeeded", ObservedAt: aged},
		Stage:   "done",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, netCmd.OperationID+".json"), netJournalRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := vmhost.NewManaged(managedDir).JournaledCommand(netCmd.OperationID); !ok {
		t.Fatal("native journal/ private network journal fixture did not load")
	}
	s.State.Journal[netCmd.OperationID] = JournalEntry{
		Status:       "succeeded",
		Acknowledged: true,
		RequestedAt:  aged,
		ObservedAt:   aged,
		Command:      &netCmd,
	}

	// Protected category 4: AfterOperationID predecessors of unsettled entries.
	s.State.Journal["keep-pred-entry"] = JournalEntry{
		Status:       "succeeded",
		Acknowledged: true,
		RequestedAt:  aged,
		ObservedAt:   aged,
		Command:      &protocol.Command{OperationID: "keep-pred-entry", Kind: "app-install"},
	}
	s.State.Journal["keep-pred-power"] = JournalEntry{
		Status:       "succeeded",
		Acknowledged: true,
		RequestedAt:  aged,
		ObservedAt:   aged,
		Command:      &protocol.Command{OperationID: "keep-pred-power", Kind: "app-install"},
	}
	s.State.Journal["unsettled-dependent"] = JournalEntry{
		Status:           "pending",
		AfterOperationID: "keep-pred-entry",
		RequestedAt:      recent,
		Command: &protocol.Command{
			OperationID: "unsettled-dependent",
			Kind:        "vm-power",
			Power:       &protocol.VMPowerRequest{VMID: "vm-1", Action: "start", AfterOperationID: "keep-pred-power"},
		},
	}

	// Protected category 5: recent JoinAbandoned (<24h), whereas aged JoinAbandoned (>=24h) can prune.
	s.State.Journal["keep-join-abandoned-recent"] = JournalEntry{
		Status:        "failed",
		Acknowledged:  true,
		JoinAbandoned: true,
		RequestedAt:   now.Add(-2 * time.Hour),
		ObservedAt:    now.Add(-2 * time.Hour),
		Command:       &protocol.Command{OperationID: "keep-join-abandoned-recent", Kind: "cluster-join"},
	}
	s.State.Journal["prune-join-abandoned-aged"] = JournalEntry{
		Status:        "failed",
		Acknowledged:  true,
		JoinAbandoned: true,
		RequestedAt:   aged,
		ObservedAt:    aged,
		Command:       &protocol.Command{OperationID: "prune-join-abandoned-aged", Kind: "cluster-join"},
	}

	// Protected category 6: active PowerExpiresAt vs expired PowerExpiresAt.
	s.State.Journal["keep-power-active"] = JournalEntry{
		Status:       "succeeded",
		Acknowledged: true,
		RequestedAt:  aged,
		ObservedAt:   aged,
		Command: &protocol.Command{
			OperationID: "keep-power-active",
			Kind:        "cluster-host-power",
			Cluster:     &protocol.ClusterCommand{PowerExpiresAt: now.Add(10 * time.Minute)},
		},
	}
	s.State.Journal["prune-power-expired"] = JournalEntry{
		Status:       "succeeded",
		Acknowledged: true,
		RequestedAt:  aged,
		ObservedAt:   aged,
		Command: &protocol.Command{
			OperationID: "prune-power-expired",
			Kind:        "cluster-host-power",
			Cluster:     &protocol.ClusterCommand{PowerExpiresAt: now.Add(-time.Minute)},
		},
	}

	// Protected category 7: backup entries with unsettled vs settled backup/runs record.
	unsettledBackup := protocol.BackupRun{
		OperationID:     "keep-backup-unsettled",
		Kind:            protocol.BackupKindBackupNow,
		ClusterID:       s.State.ClusterID,
		VMID:            "vm-1",
		HostID:          s.State.HostID,
		RepositoryID:    "repo-1",
		RecoveryPointID: "keep-backup-unsettled",
		IntentSHA256:    strings.Repeat("a", 64),
		Stage:           "reserved",
		Status:          "pending",
		CreatedAt:       aged,
	}
	if err := saveClusterBackupRun(s, unsettledBackup); err != nil {
		t.Fatal(err)
	}
	s.State.Journal[unsettledBackup.OperationID] = JournalEntry{
		Status:       "succeeded",
		Acknowledged: true,
		RequestedAt:  aged,
		ObservedAt:   aged,
		Command:      &protocol.Command{OperationID: unsettledBackup.OperationID, Kind: protocol.BackupKindBackupNow},
	}
	settledBackup := unsettledBackup
	settledBackup.OperationID = "prune-backup-settled"
	settledBackup.RecoveryPointID = "prune-backup-settled"
	settledBackup.Status = "succeeded"
	settledBackup.Stage = "published"
	if err := saveClusterBackupRun(s, settledBackup); err != nil {
		t.Fatal(err)
	}
	s.State.Journal[settledBackup.OperationID] = JournalEntry{
		Status:       "succeeded",
		Acknowledged: true,
		RequestedAt:  aged,
		ObservedAt:   aged,
		Command:      &protocol.Command{OperationID: settledBackup.OperationID, Kind: protocol.BackupKindBackupNow},
	}

	// Category 8: PeerDispatched terminal entries (non-backup aged pruned, recent retained;
	// PeerDispatched backup/restore entries on members are NEVER pruned even without backup/runs).
	s.State.Journal["prune-peer-aged"] = JournalEntry{
		Status:         "succeeded",
		PeerDispatched: true,
		RequestedAt:    aged,
		ObservedAt:     aged,
		Command:        &protocol.Command{OperationID: "prune-peer-aged", Kind: "app-install"},
	}
	s.State.Journal["keep-peer-recent"] = JournalEntry{
		Status:         "succeeded",
		PeerDispatched: true,
		RequestedAt:    recent,
		ObservedAt:     recent,
		Command:        &protocol.Command{OperationID: "keep-peer-recent", Kind: "app-install"},
	}
	s.State.Journal["keep-peer-backup-now"] = JournalEntry{
		Status:         "succeeded",
		PeerDispatched: true,
		RequestedAt:    aged,
		ObservedAt:     aged,
		Command:        &protocol.Command{OperationID: "keep-peer-backup-now", Kind: protocol.BackupKindBackupNow},
	}
	s.State.Journal["keep-peer-app-restore"] = JournalEntry{
		Status:         "succeeded",
		PeerDispatched: true,
		RequestedAt:    aged,
		ObservedAt:     aged,
		Command:        &protocol.Command{OperationID: "keep-peer-app-restore", Kind: protocol.BackupKindAppRestoreReplace},
	}

	if !pruneJournal(s, now) {
		t.Fatal("expected pruneJournal to prune eligible aged entries")
	}

	mustKeep := []string{
		"keep-status-pending",
		"keep-status-running",
		"keep-status-needs_attention",
		"keep-unacked",
		"keep-managed-vm",
		"keep-managed-privnet",
		"keep-pred-entry",
		"keep-pred-power",
		"unsettled-dependent",
		"keep-join-abandoned-recent",
		"keep-power-active",
		"keep-backup-unsettled",
		"keep-peer-recent",
		"keep-peer-backup-now",
		"keep-peer-app-restore",
	}
	for _, id := range mustKeep {
		if _, ok := s.State.Journal[id]; !ok {
			t.Errorf("protected journal entry %q was pruned", id)
		}
	}

	mustPrune := []string{
		"prune-join-abandoned-aged",
		"prune-power-expired",
		"prune-backup-settled",
		"prune-peer-aged",
	}
	for _, id := range mustPrune {
		if _, ok := s.State.Journal[id]; ok {
			t.Errorf("eligible aged journal entry %q was not pruned", id)
		}
	}

	// Verify confirmClusterVMUpdateOutcomes and guardPrivateNetworkOutcomes keep journal/ outcomes succeeded.
	sharedStorage := []protocol.StorageRegistration{{
		ID:   vmSpec.Disks[0].StorageID,
		Kind: protocol.StorageKindISCSI,
		Source: protocol.StorageSource{
			ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM},
		},
	}}
	vmOutcomes := confirmClusterVMUpdateOutcomes(
		context.Background(),
		s,
		commandOutcomes(s.State.Journal, []protocol.ManagedOutcome{{OperationID: vmCmd.OperationID, Kind: "vm-create", ID: vmSpec.ID, Status: "succeeded"}}),
		sharedStorage,
	)
	var vmFound bool
	for _, o := range vmOutcomes {
		if o.OperationID == vmCmd.OperationID {
			vmFound = true
			if o.Status != "succeeded" || o.Error != "" {
				t.Fatalf("journal/ vm-create outcome downgraded after prune: %+v", o)
			}
		}
	}
	if !vmFound {
		t.Fatal("journal/ vm-create outcome missing after prune")
	}

	netOutcomes := guardPrivateNetworkOutcomes(
		s,
		[]protocol.ManagedOutcome{{OperationID: netCmd.OperationID, Kind: "network-map", ID: "net-priv-1", Status: "succeeded"}},
	)
	if len(netOutcomes) != 1 || netOutcomes[0].Status != "succeeded" || netOutcomes[0].Error != "" {
		t.Fatalf("journal/ private network-map outcome downgraded after prune: %+v", netOutcomes)
	}
}

func TestJournalPrunePressureAndBurstThresholds(t *testing.T) {
	now := time.Now().UTC()

	// Pressure (> 2000): prunes >= 1h entries down to 2000, leaving < 24h entries once <= 2000,
	// and never prunes PeerDispatched member backup/restore entries.
	s := testStore(t)
	s.State.Journal["peer-backup-pressure"] = JournalEntry{
		Order:          1,
		Status:         "succeeded",
		PeerDispatched: true,
		RequestedAt:    now.Add(-48 * time.Hour),
		ObservedAt:     now.Add(-48 * time.Hour),
		Command:        &protocol.Command{OperationID: "peer-backup-pressure", Kind: protocol.BackupKindBackupNow},
	}
	for i := 0; i < 2300; i++ {
		id := fmt.Sprintf("p-%04d", i)
		ts := now.Add(-2 * time.Hour).Add(time.Duration(i) * time.Millisecond)
		s.State.Journal[id] = JournalEntry{
			Order:        uint64(i + 2),
			Status:       "succeeded",
			Acknowledged: true,
			RequestedAt:  ts,
			ObservedAt:   ts,
			Command:      &protocol.Command{OperationID: id, Kind: "app-install"},
		}
	}
	if !pruneJournal(s, now) {
		t.Fatal("expected pressure prune")
	}
	if got := len(s.State.Journal); got != journalPrunePressureCap {
		t.Fatalf("after pressure prune len = %d, want %d", got, journalPrunePressureCap)
	}
	if _, ok := s.State.Journal["peer-backup-pressure"]; !ok {
		t.Fatal("pressure prune deleted PeerDispatched backup-now entry")
	}

	// Burst (> 4000): prunes >= 5m succeeded !JoinAbandoned entries down to 4000 while sparing failed entries
	// and PeerDispatched member backup/restore entries.
	b := testStore(t)
	b.State.Journal["peer-restore-burst"] = JournalEntry{
		Order:          1,
		Status:         "succeeded",
		PeerDispatched: true,
		RequestedAt:    now.Add(-48 * time.Hour),
		ObservedAt:     now.Add(-48 * time.Hour),
		Command:        &protocol.Command{OperationID: "peer-restore-burst", Kind: protocol.BackupKindAppRestoreReplace},
	}
	for i := 0; i < 4200; i++ {
		id := fmt.Sprintf("b-%04d", i)
		ts := now.Add(-10 * time.Minute).Add(time.Duration(i) * time.Millisecond)
		status := "succeeded"
		if i < 50 {
			status = "failed"
		}
		b.State.Journal[id] = JournalEntry{
			Order:        uint64(i + 2),
			Status:       status,
			Acknowledged: true,
			RequestedAt:  ts,
			ObservedAt:   ts,
			Command:      &protocol.Command{OperationID: id, Kind: "app-install"},
		}
	}
	if !pruneJournal(b, now) {
		t.Fatal("expected burst prune")
	}
	if got := len(b.State.Journal); got != journalPruneBurstCap {
		t.Fatalf("after burst prune len = %d, want %d", got, journalPruneBurstCap)
	}
	if _, ok := b.State.Journal["peer-restore-burst"]; !ok {
		t.Fatal("burst prune deleted PeerDispatched app-restore-replace entry")
	}
	for i := 0; i < 50; i++ {
		id := fmt.Sprintf("b-%04d", i)
		if _, ok := b.State.Journal[id]; !ok {
			t.Fatalf("burst prune deleted failed entry %q (<1h old)", id)
		}
	}

	// Short-circuit when > 500 entries exist but none pass the active age cutoff:
	// returns false with zero journal/ and backup/runs I/O.
	young := testStore(t)
	for i := 0; i < journalPruneRetainCount+25; i++ {
		id := fmt.Sprintf("young-%04d", i)
		ts := now.Add(-2 * time.Hour).Add(time.Duration(i) * time.Millisecond)
		young.State.Journal[id] = JournalEntry{
			Order:        uint64(i + 1),
			Status:       "succeeded",
			Acknowledged: true,
			RequestedAt:  ts,
			ObservedAt:   ts,
			Command:      &protocol.Command{OperationID: id, Kind: protocol.BackupKindBackupNow},
		}
	}
	if pruneJournal(young, now) {
		t.Fatal("expected pruneJournal to short-circuit when no entry meets age cutoff")
	}
	if got := len(young.State.Journal); got != journalPruneRetainCount+25 {
		t.Fatalf("young journal len = %d, want %d", got, journalPruneRetainCount+25)
	}
}

func TestRunOnStoreDoesNotTriggerExtraReport(t *testing.T) {
	var reportCalls atomic.Int32
	firstReport := make(chan struct{}, 1)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reportCalls.Add(1) == 1 {
			select {
			case firstReport <- struct{}{}:
			default:
			}
		}
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))

	s := testStore(t)
	s.State = identity
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	// Configure an idle paused backup policy to ensure non-due ApplyBackupScheduleTick results
	// do not trigger extra heartbeats on every ProbeInterval tick.
	idlePolicy := testPolicy()
	idlePolicy.ClusterID = identity.ClusterID
	idlePolicy.Paused = true
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{
		Policies: map[string]protocol.BackupPolicy{idlePolicy.ID: idlePolicy},
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{
			Heartbeat:     time.Hour,
			ProbeInterval: 100 * time.Millisecond,
			ProbeTimeout:  20 * time.Millisecond,
		})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run exited with error: %v", err)
		}
	}()

	select {
	case <-firstReport:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for initial startup report")
	}

	for i := 0; i < 5; i++ {
		var gotHost string
		if err := RunOnStore(ctx, s, func(st *Store) {
			gotHost = st.State.HostID
		}); err != nil {
			t.Fatalf("RunOnStore %d failed: %v", i, err)
		}
		if gotHost != identity.HostID {
			t.Fatalf("RunOnStore saw host %q, want %q", gotHost, identity.HostID)
		}
	}

	// Wait across multiple idle ProbeInterval ticks to confirm neither RunOnStore nor idle backupTicks trigger reports.
	time.Sleep(350 * time.Millisecond)
	if got := reportCalls.Load(); got != 1 {
		t.Fatalf("report count = %d, want 1 (RunOnStore and idle backupTicks must not trigger extra reports)", got)
	}
}

func TestSaveClassifiesPostRenameFailureAndRetainsPublishedFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.State.Controller = "https://old.example"
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s.State.Controller = "https://replacement.example"
	s.afterPublish = func() error { return errors.New("injected directory sync failure") }
	err = s.Save()
	if !stateWasPublished(err) {
		t.Fatalf("post-rename failure was not classified as published: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.State.Controller != "https://replacement.example" {
		t.Fatal("post-rename failure did not retain the published state file")
	}
}

func TestExecChildDoesNotRetainStateLock(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	child := exec.Command("sleep", "30")
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	s.Close()
	again, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("child retained agent state lock: %v", err)
	}
	again.Close()
	_ = child.Process.Kill()
	_ = child.Wait()
	afterExit, err := OpenStore(dir)
	if err != nil {
		t.Fatalf("lock unavailable after helper exit: %v", err)
	}
	afterExit.Close()
}
