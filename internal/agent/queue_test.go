// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func queuedPower(id string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "guest", ClusterID: "cluster", HostID: "host", Action: "start"}}
}

func TestManagedQueueAdmissionReplayAndRestart(t *testing.T) {
	s := testStore(t)
	commands := []protocol.Command{queuedPower("z-first"), queuedPower("a-second"), queuedPower("m-third")}
	response := protocol.ReportResponse{Commands: commands}
	if err := applyResponse(s, response); err != nil {
		t.Fatal(err)
	}
	before := s.State.Journal["z-first"]
	if err := applyResponse(s, response); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, s.State.Journal["z-first"]) {
		t.Fatal("replay changed queue admission")
	}
	// Simulate a clock adjustment: durable admission order, not timestamps, decides FIFO.
	e := s.State.Journal["a-second"]
	e.RequestedAt = before.RequestedAt.Add(-time.Hour)
	s.State.Journal["a-second"] = e
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	dir := s.dir
	s.Close()
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	for _, cmd := range commands {
		for i := 0; i < 100; i++ {
			if got := nextManagedCommand(reopened.State.Journal, "", nil); got != cmd.OperationID {
				t.Fatalf("next %q, want %q", got, cmd.OperationID)
			}
		}
		e := reopened.State.Journal[cmd.OperationID]
		e.Status = "succeeded"
		reopened.State.Journal[cmd.OperationID] = e
	}
	if nextManagedCommand(reopened.State.Journal, "", nil) != "" {
		t.Fatal("terminal work dispatched")
	}
}

func TestManagedQueueStableOrderAndOverflow(t *testing.T) {
	now := time.Now()
	journal := map[string]JournalEntry{}
	for _, id := range []string{"a", "b", "c"} {
		cmd := queuedPower(id)
		journal[id] = JournalEntry{Command: &cmd, Status: "pending", RequestedAt: now}
	}
	e := journal["c"]
	e.Order = 1
	e.RequestedAt = now.Add(-time.Hour)
	journal["c"] = e
	if got := nextManagedCommand(journal, "", nil); got != "a" {
		t.Fatalf("stable tie-break: %q", got)
	}
	e = journal["b"]
	e.RequestedAt = now.Add(-time.Minute)
	journal["b"] = e
	if got := nextManagedCommand(journal, "", nil); got != "b" {
		t.Fatalf("receipt order: %q", got)
	}
	s := testStore(t)
	s.State.Journal["full"] = JournalEntry{Order: math.MaxUint64}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{queuedPower("new")}}); err == nil {
		t.Fatal("queue sequence wrapped")
	}
	if _, ok := s.State.Journal["new"]; ok {
		t.Fatal("overflow admitted command")
	}
}

func TestManagedQueueSurvivesControllerReplacement(t *testing.T) {
	first, firstTrust := issuingController(t, "")
	second, secondTrust := issuingController(t, "")
	s := testStore(t)
	if err := Enroll(context.Background(), s, first.URL, firstTrust, "token", "", ""); err != nil {
		t.Fatal(err)
	}
	cmds := []protocol.Command{queuedPower("pending"), queuedPower("done"), {OperationID: "refresh", Kind: "refresh-inventory"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: cmds}); err != nil {
		t.Fatal(err)
	}
	e := s.State.Journal["done"]
	e.Status = "succeeded"
	s.State.Journal["done"] = e
	before := s.State.Journal["pending"]
	if err := Enroll(context.Background(), s, second.URL, secondTrust, "token", "", ""); err != nil {
		t.Fatal(err)
	}
	if len(s.State.Journal) != 2 {
		t.Fatalf("retained entries: %+v", s.State.Journal)
	}
	pending := s.State.Journal["pending"]
	if pending.Order != before.Order || pending.Status != "pending" || !pending.Acknowledged || !s.State.Journal["done"].Acknowledged {
		t.Fatal("replacement lost queue or retained stale transport results")
	}
	if nextManagedCommand(s.State.Journal, "", nil) != "pending" {
		t.Fatal("replacement lost runnable work")
	}
	outcomes := commandOutcomes(s.State.Journal, nil)
	if len(outcomes) != 2 || outcomes[0].OperationID != "done" || outcomes[0].Status != "succeeded" || outcomes[1].Status != "queued" {
		t.Fatalf("adoption outcomes %+v", outcomes)
	}
}

func TestManagedQueueOutcomesPreferEngineAndRemainStable(t *testing.T) {
	journal := map[string]JournalEntry{}
	for _, id := range []string{"b", "a"} {
		cmd := queuedPower(id)
		journal[id] = JournalEntry{Command: &cmd, Status: "pending"}
	}
	first := commandOutcomes(journal, nil)
	for i := 0; i < 100; i++ {
		if !reflect.DeepEqual(first, commandOutcomes(journal, nil)) {
			t.Fatal("unstable queue inventory")
		}
	}
	engine := []protocol.ManagedOutcome{{OperationID: "b", Kind: "vm-power", ID: "guest", Status: "failed", Error: "refused"}}
	outcomes := commandOutcomes(journal, engine)
	if len(outcomes) != 2 || outcomes[0].Status != "failed" || outcomes[1].OperationID != "a" || outcomes[1].Status != "queued" {
		t.Fatalf("engine outcome replaced or duplicated: %+v", outcomes)
	}
	// Non-power completions also remain visible after a new Controller adopted their queue.
	cmd := protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &protocol.VMCreateSpec{ID: "guest", Name: "A guest"}}
	journal["edit"] = JournalEntry{Command: &cmd, Status: "succeeded", Acknowledged: true}
	outcomes = commandOutcomes(journal, nil)
	if len(outcomes) != 3 || outcomes[2].Kind != "vm-update" || outcomes[2].Status != "succeeded" || outcomes[2].Name != "A guest" {
		t.Fatalf("edit completion not recoverable: %+v", outcomes)
	}
}

func TestAcknowledgedBackupRestoreOutcomesRemainInDurableInventory(t *testing.T) {
	s := testStore(t)
	s.State.Journal = map[string]JournalEntry{}
	commands := []protocol.Command{
		{OperationID: "restore-new", Kind: protocol.BackupKindRestoreNew, Restore: &protocol.RestoreAsNewRequest{
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored"}},
		{OperationID: "restore-replace", Kind: protocol.BackupKindRestoreReplace, RestoreReplace: &protocol.RestoreReplaceRequest{
			OriginalVMID: "11111111-1111-4111-8111-111111111111"}},
	}
	for i := range commands {
		cmd := commands[i]
		s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "succeeded", Acknowledged: true}
	}
	peer := commands[0]
	peer.OperationID = "member-execution"
	s.State.Journal[peer.OperationID] = JournalEntry{Command: &peer, Status: "succeeded", PeerDispatched: true}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var durable State
	if err := json.Unmarshal(raw, &durable); err != nil {
		t.Fatal(err)
	}
	outcomes := commandOutcomes(durable.Journal, nil)
	if len(outcomes) != 2 || outcomes[0].OperationID != "restore-new" || outcomes[0].ID != commands[0].Restore.NewVMID ||
		outcomes[0].Name != "restored" || outcomes[0].Status != "succeeded" ||
		outcomes[1].OperationID != "restore-replace" || outcomes[1].ID != commands[1].RestoreReplace.OriginalVMID {
		t.Fatalf("acknowledged backup outcomes were not recoverable from durable Core state: %+v", outcomes)
	}
	native := []protocol.ManagedOutcome{
		{OperationID: "restore-new", Kind: "vm-create", ID: commands[0].Restore.NewVMID, Status: "succeeded"},
		{OperationID: "member-execution", Kind: "vm-create", ID: commands[0].Restore.NewVMID, Status: "succeeded"},
		{OperationID: "unrelated-native", Kind: "vm-create", ID: "44444444-4444-4444-8444-444444444444", Status: "succeeded"},
	}
	outcomes = commandOutcomes(durable.Journal, native)
	if len(outcomes) != 3 || outcomes[0].OperationID != "unrelated-native" ||
		outcomes[1].OperationID != "restore-new" || outcomes[1].Kind != protocol.BackupKindRestoreNew ||
		outcomes[2].OperationID != "restore-replace" {
		t.Fatalf("native same-ID outcome obscured backup authority or peer execution leaked: %+v", outcomes)
	}
}

func TestAcknowledgedBackupMetadataOutcomesRemainInDurableInventory(t *testing.T) {
	s := testStore(t)
	repo := &protocol.BackupRepository{ID: "repo-1", Name: "Primary"}
	policy := &protocol.BackupPolicy{ID: "policy-1", Name: "Nightly"}
	protect := &protocol.ProtectRecoveryPointRequest{RepositoryID: repo.ID, RecoveryPointID: "point-1"}
	refresh := &protocol.BackupRefreshRequest{RepositoryID: repo.ID}
	tests := []struct {
		command  protocol.Command
		id, name string
	}{
		{protocol.Command{Kind: "backup-repository-register", BackupRepository: repo}, repo.ID, repo.Name},
		{protocol.Command{Kind: "backup-repository-test", BackupRepository: repo}, repo.ID, repo.Name},
		{protocol.Command{Kind: "backup-policy-upsert", BackupPolicy: policy}, policy.ID, policy.Name},
		{protocol.Command{Kind: "backup-policy-pause", BackupPolicy: policy}, policy.ID, policy.Name},
		{protocol.Command{Kind: "backup-policy-delete", PolicyDelete: &protocol.DeleteBackupPolicyRequest{PolicyID: policy.ID}}, policy.ID, ""},
		{protocol.Command{Kind: "backup-policy-run-now", BackupPolicy: policy, VM: &protocol.VMCreateSpec{ID: "vm-1", Name: "web"}}, "vm-1", "web"},
		{protocol.Command{Kind: "backup-protect", BackupProtect: protect}, protect.RecoveryPointID, ""},
		{protocol.Command{Kind: "backup-repository-refresh", BackupRefresh: refresh}, repo.ID, ""},
	}
	s.State.Journal = map[string]JournalEntry{}
	want := make(map[string]struct{ id, name string }, len(tests))
	for _, tc := range tests {
		cmd := tc.command
		cmd.OperationID = "op-" + cmd.Kind
		s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "succeeded", Acknowledged: true}
		want[cmd.OperationID] = struct{ id, name string }{tc.id, tc.name}
	}
	memberImport := tests[len(tests)-1].command
	memberImport.OperationID = "member-import"
	s.State.Journal[memberImport.OperationID] = JournalEntry{Command: &memberImport, Status: "succeeded", PeerDispatched: true}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var durable State
	if err := json.Unmarshal(raw, &durable); err != nil {
		t.Fatal(err)
	}
	outcomes := commandOutcomes(durable.Journal, nil)
	if len(outcomes) != len(tests) {
		t.Fatalf("acknowledged backup metadata outcomes lost: %+v", outcomes)
	}
	for _, outcome := range outcomes {
		match, ok := want[outcome.OperationID]
		if !ok || outcome.ID != match.id || outcome.Name != match.name || outcome.Kind == "" || outcome.Status != "succeeded" {
			t.Fatalf("backup metadata outcome changed: %+v", outcome)
		}
	}
}

func TestManagedQueueLocalDependencyDoesNotChangeReplay(t *testing.T) {
	s := testStore(t)
	edit := protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &protocol.VMCreateSpec{ID: "guest"}}
	start := queuedPower("start")
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{edit, start}}); err != nil {
		t.Fatal(err)
	}
	entry := s.State.Journal["start"]
	if entry.AfterOperationID != "edit" || entry.Command.Power.AfterOperationID != "" {
		t.Fatal("local dependency missing or transport input mutated")
	}
	dispatched := dispatchCommand(entry)
	if dispatched.Power.AfterOperationID != "edit" || entry.Command.Power.AfterOperationID != "" || start.Power.AfterOperationID != "" {
		t.Fatal("dispatch lost dependency or mutated transport command")
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{start}}); err != nil {
		t.Fatal("replay refused:", err)
	}
	explicit := queuedPower("explicit")
	explicit.Power.AfterOperationID = "edit"
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{explicit}}); err != nil {
		t.Fatal(err)
	}
	if got := dispatchCommand(s.State.Journal["explicit"]).Power.AfterOperationID; got != "edit" {
		t.Fatalf("explicit prerequisite changed: %q", got)
	}
	other := queuedPower("other")
	other.Power.VMID = "other-guest"
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{other}}); err != nil {
		t.Fatal(err)
	}
	if s.State.Journal["other"].AfterOperationID != "" {
		t.Fatal("unrelated VM became a dependency")
	}
}

// Exercise the real engine's promotion of an interrupted creation with a durable
// successful start record. Only the read-only domain listing is simulated.
func TestManagedQueueOutcomesUsePromotedEngineResult(t *testing.T) {
	v := protocol.VMCreateSpec{ID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster", HostID: "host", Name: "Guest",
		CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "storage", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}},
		Boot:  protocol.VMBoot{Firmware: "bios"}, StartAfterCreate: true}
	cmd := protocol.Command{OperationID: "created", Kind: "vm-create", VM: &v}
	dir := t.TempDir()
	body, err := json.Marshal(map[string]any{"command": cmd, "result": protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: "interrupted", ObservedAt: time.Now().Add(-2 * time.Minute)}, "stage": "starting", "start": "started"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "created.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\ncase \" $* \" in *' list --all --uuid '*) printf '%s\\n' '"+v.ID+"';; *) exit 1;; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	engine := vmhost.NewManaged(dir)
	state, checks := engine.Applied(context.Background())
	for _, check := range checks {
		if check.Status != "healthy" {
			t.Fatalf("promotion check: %+v", check)
		}
	}
	if len(state.VMs) != 1 {
		t.Fatalf("engine did not promote interrupted creation: %+v", state)
	}
	journal := map[string]JournalEntry{cmd.OperationID: {Command: &cmd, Status: "needs_attention", Error: "stale transport failure", Acknowledged: true}}
	outcomes := commandOutcomes(journal, state.Outcomes)
	if len(outcomes) != 1 || outcomes[0].Status != "succeeded" || outcomes[0].Error != "" {
		t.Fatalf("stale agent result overrode engine promotion: %+v", outcomes)
	}
	// Missing engine evidence never turns an uncertain operation into success.
	if got := commandOutcomes(journal, nil); len(got) != 1 || got[0].Status != "needs_attention" {
		t.Fatalf("uncertainty discarded without engine evidence: %+v", got)
	}
}

func TestTransientResultQueueBoundsOrdersAndIsolatesStores(t *testing.T) {
	if transientClusterResults.limit != 32 || transientStorageDiscoveries.limit != 128 {
		t.Fatalf("queue limits = %d, %d", transientClusterResults.limit, transientStorageDiscoveries.limit)
	}
	q := newTransientResultQueue[int](2)
	first, second := &Store{}, &Store{}
	q.append(first, []int{1, 2, 3})
	q.append(second, []int{4})
	if got := q.drain(first); !reflect.DeepEqual(got, []int{1, 2}) {
		t.Fatalf("first drain = %v", got)
	}
	if got := q.drain(second); !reflect.DeepEqual(got, []int{4}) {
		t.Fatalf("second drain = %v", got)
	}
	if got := q.drain(first); len(got) != 0 {
		t.Fatalf("drain retained results: %v", got)
	}
}

func TestTransientResultQueueConcurrentAppend(t *testing.T) {
	q := newTransientResultQueue[int](128)
	s := &Store{}
	var wg sync.WaitGroup
	for i := 0; i < 128; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q.append(s, []int{i})
		}(i)
	}
	wg.Wait()
	if got := q.drain(s); len(got) != 128 {
		t.Fatalf("results = %d, want 128", len(got))
	}
}

func writeConsumerQueueFence(t *testing.T, s *Store) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"network-change","stage":"staged","storage_guard":"network-change","storage_scope":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestConsumerQueueFencedBackupDoesNotStarveManagementCancel(t *testing.T) {
	s := seedBackupMaster(t)
	backup := protocol.Command{OperationID: "queued-backup", Kind: protocol.BackupKindBackupNow}
	cancelCommand := protocol.Command{OperationID: "cancel-network", Kind: "management-network", ManagementNetwork: &protocol.ManagementNetworkRequest{OperationID: "cancel-network", ChangeID: "network-change", Action: "cancel"}}
	s.State.Journal[backup.OperationID] = JournalEntry{Order: 1, Status: "pending", Command: &backup}
	s.State.Journal[cancelCommand.OperationID] = JournalEntry{Order: 2, Status: "pending", Command: &cancelCommand}
	writeConsumerQueueFence(t, s)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(protocol.ReportResponse{}) }))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()
	cancelDispatched := false
	for {
		raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
		var state State
		if err == nil && json.Unmarshal(raw, &state) == nil {
			if !cancelDispatched && state.Journal[cancelCommand.OperationID].Status != "pending" {
				if state.Journal[backup.OperationID].Status != "pending" {
					t.Fatal("fenced backup did not remain pending")
				}
				cancelDispatched = true
				if err := vmhost.AtomicWrite(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"network-change","stage":"cancelled"}`), 0600); err != nil {
					t.Fatal(err)
				}
			} else if cancelDispatched && state.Journal[backup.OperationID].Status != "pending" {
				return
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("queued work did not progress through fence recovery; cancellation dispatched=%t", cancelDispatched)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func TestConsumerQueueFencedRestorePreservesNativeEffects(t *testing.T) {
	for _, kind := range []string{protocol.BackupKindRestoreNew, protocol.BackupKindRestoreReplace} {
		t.Run(kind, func(t *testing.T) {
			s := seedBackupMaster(t)
			seedFlowRepository(t, s, "point-1")
			cmd := replaceCommand("fenced-restore")
			if kind == protocol.BackupKindRestoreNew {
				cmd.Kind = kind
				cmd.RestoreReplace = nil
				cmd.Restore = &protocol.RestoreAsNewRequest{HostID: s.State.HostID, RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "Recovered", StorageID: "storage-1"}
			} else {
				// A replace is admitted only on the host that holds the VM.
				defineReplaceVM(t, s)
			}
			if err := ensureBackupRunReserved(s, cmd); err != nil {
				t.Fatal(err)
			}
			staging := restoreStagingDir(s, cmd.OperationID)
			if err := os.MkdirAll(staging, 0700); err != nil {
				t.Fatal(err)
			}
			// The restore had started writing: its run says so.
			run, err := loadClusterBackupRun(s, cmd.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			if err := noteRestoreStage(s, &run, restoreWriting); err != nil {
				t.Fatal(err)
			}
			writeConsumerQueueFence(t, s)
			result, err := executeBackupCommand(context.Background(), s.dir, s.State, cmd)
			if err != nil || result.Status != "needs_attention" {
				t.Fatalf("uncertain restore settled definitively: %+v %v", result, err)
			}
			if !runHoldsPoint(t, s, cmd.OperationID) {
				t.Fatal("recovery pin removed")
			}
			if _, err := os.Stat(staging); err != nil {
				t.Fatalf("staging removed: %v", err)
			}
			run, err = loadClusterBackupRun(s, cmd.OperationID)
			if err != nil || run.Status != "needs_attention" {
				t.Fatalf("run: %+v %v", run, err)
			}
		})
	}
}

func TestConsumerQueuePowerAndAutostartRespectFence(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	writeConsumerQueueFence(t, s)
	if err := (localClusterUpdateGuests{s}).Start(context.Background(), "start-fenced", "11111111-1111-4111-8111-111111111111"); err == nil || !strings.Contains(err.Error(), "fenced") {
		t.Fatalf("power did not refuse fence: %v", err)
	}
	if reason := ReconcileClusterVMAutostart(context.Background(), s); !strings.Contains(reason, "fenced") {
		t.Fatalf("autostart did not refuse fence: %q", reason)
	}
}

func TestConsumerQueueSchedulerWaitsForFenceWithoutAdvancing(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{"pol-1": testPolicy()}}); err != nil {
		t.Fatal(err)
	}
	before, err := ListClusterBackupPolicies(s)
	if err != nil {
		t.Fatal(err)
	}
	writeConsumerQueueFence(t, s)
	ticks, err := ApplyBackupScheduleTick(s, testPolicy().NextDispatchAt)
	if err != nil || len(ticks) != 0 {
		t.Fatalf("fenced scheduler dispatched: %+v %v", ticks, err)
	}
	after, err := ListClusterBackupPolicies(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) || !before[0].NextDispatchAt.Equal(after[0].NextDispatchAt) {
		t.Fatal("fenced scheduler advanced policy cursor")
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != 0 {
		t.Fatalf("fenced scheduler reserved work: %+v %v", runs, err)
	}
}

func TestConsumerQueueReserveWaitsForFenceButReplaysExisting(t *testing.T) {
	s := seedBackupMaster(t)
	run := protocol.BackupRun{OperationID: "existing-run", Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID, VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: "existing-run", IntentSHA256: strings.Repeat("a", 64), Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	if _, err := ReserveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	writeConsumerQueueFence(t, s)
	if _, err := ReserveClusterBackupRun(s, run); err != nil {
		t.Fatalf("exact reservation replay refused: %v", err)
	}
	run.OperationID, run.RecoveryPointID = "new-run", "new-run"
	if _, err := ReserveClusterBackupRun(s, run); err == nil {
		t.Fatal("new run reserved while fenced")
	}
}

func TestConsumerQueueAutostartPinsConsumerThroughMasterAdmission(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	maintenanceMembership(t, s, "host-a", maintenanceMember("host-a", false))
	local, shared := autostartFixture(t, s, false, true)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{shared.ID: {ClusterID: s.State.ClusterID, VMID: shared.ID, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: shared}}}); err != nil {
		t.Fatal(err)
	}
	autostartVirsh(t, local.ID, shared.ID)
	setClusterVMAutostartBootID(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"network-change","stage":"staged"}`), 0600); err != nil {
		t.Fatal(err)
	}
	previous := joinClusterVMStorageLease
	defer func() { joinClusterVMStorageLease = previous }()
	joined := make(chan struct{})
	joinClusterVMStorageLease = func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		clusterVMMu.Lock()
		close(joined)
		return ctx, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan string, 1)
	go func() { done <- ReconcileClusterVMAutostart(ctx, s) }()
	select {
	case <-joined:
	case reason := <-done:
		t.Fatalf("autostart did not reach storage admission: %s", reason)
	case <-ctx.Done():
		t.Fatal("autostart storage admission timed out")
	}
	guardCtx, guardCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err := vmhost.BeginBondStorageGuard(guardCtx, s.dir, "network-change")
	guardCancel()
	clusterVMMu.Unlock()
	<-done
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("guard drained while admitted autostart was waiting for the master: %v", err)
	}
	if err := vmhost.BeginBondStorageGuard(context.Background(), s.dir, "network-change"); err != nil {
		t.Fatalf("autostart did not release consumer after completion: %v", err)
	}
}

func TestConsumerQueueSnapshotPinsConsumerThroughNativeWork(t *testing.T) {
	s := seedBackupMaster(t)
	snapshot := protocol.Command{OperationID: "snapshot-pinned", Kind: "snapshot-create", VM: clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)}
	s.State.Journal[snapshot.OperationID] = JournalEntry{Order: 1, Status: "pending", Command: &snapshot}
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"network-change","stage":"staged"}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(protocol.ReportResponse{}) }))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	previous := driveSnapshot
	defer func() { driveSnapshot = previous }()
	started, finish := make(chan struct{}), make(chan struct{})
	driveSnapshot = func(ctx context.Context, _ string, _ State, cmd protocol.Command) (protocol.Result, error) {
		close(started)
		select {
		case <-finish:
		case <-ctx.Done():
		}
		return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("snapshot worker did not start")
	}
	guardCtx, guardCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err := vmhost.BeginBondStorageGuard(guardCtx, s.dir, "network-change")
	guardCancel()
	close(finish)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("guard drained while native snapshot was active: %v", err)
	}
	if err := vmhost.BeginBondStorageGuard(ctx, s.dir, "network-change"); err != nil {
		t.Fatalf("snapshot consumer did not release after native completion: %v", err)
	}
}
