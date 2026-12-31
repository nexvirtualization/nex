// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestCPUVendorPinParentRedispatchSurvivesRestartWithoutController(t *testing.T) {
	s, start, pin := cpuVendorPinFixture(t)
	admitCPUVendorPinReplay(t, s, pin)
	writeCPUVendorPinJournal(t, s, pin, "needs_attention", "defining")
	result := protocol.Result{OperationID: start.OperationID, Status: "needs_attention", Error: "waiting for exact pin receipt", ObservedAt: time.Now().Add(-2 * defaultsInterval)}
	if _, err := completeManagedCommand(s, start.OperationID, managedCompletion{result: result}, nil); err != nil {
		t.Fatal(err)
	}
	entry := s.State.Journal[start.OperationID]
	entry.Acknowledged = true
	s.State.Journal[start.OperationID] = entry
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	// The dispatcher relies on durable Core evidence, not the result wording,
	// an active Controller connection or an in-memory CPU baseline.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	restarted.State.Controller = ""
	clusterCPUCaches.Delete(s.dir)
	if got := nextManagedCommand(restarted.State.Journal, "", managedCommandRecoveryRetry(restarted)); got != start.OperationID {
		t.Fatalf("disconnected restarted Core did not resume the parent: %q", got)
	}
	// Native reconciliation can finish before the outer worker is dispatched.
	// The same parent remains resumable even after the exact receipt is saved.
	writeCPUVendorPinJournal(t, restarted, pin, "succeeded", "defined")
	if err := confirmClusterCPUVendorPin(context.Background(), restarted, *pin.VM); err != nil {
		t.Fatal(err)
	}
	if got := nextManagedCommand(restarted.State.Journal, "", managedCommandRecoveryRetry(restarted)); got != start.OperationID {
		t.Fatalf("confirmed pin stranded its original parent: %q", got)
	}
	// Once the native parent is entered, only its own outcome may settle it;
	// the pin's receipt never authorizes a second execution.
	writeManagedJournal(t, filepath.Join(restarted.dir, vmhost.JournalDir), start.OperationID, start)
	if got := nextManagedCommand(restarted.State.Journal, "", managedCommandRecoveryRetry(restarted)); got != "" {
		t.Fatalf("a native-attempted start was automatically repeated: %q", got)
	}
	result.Status, result.Error, result.ObservedAt = "succeeded", "", time.Now()
	if _, err := completeManagedCommand(restarted, start.OperationID, managedCompletion{result: result}, nil); err != nil {
		t.Fatal(err)
	}
	if restarted.State.Journal[start.OperationID].Acknowledged {
		t.Fatal("acknowledged waiting status hid the parent's new terminal success")
	}
	if got := nextManagedCommand(restarted.State.Journal, "", managedCommandRecoveryRetry(restarted)); got != "" {
		t.Fatalf("terminal parent was dispatched again: %q", got)
	}
}

func TestCPUVendorPinRedispatchIsScopedToExactUnstartedParents(t *testing.T) {
	s, start, pin := cpuVendorPinFixture(t)
	writeCPUVendorPinJournal(t, s, pin, "succeeded", "defined")
	fresh := start
	fresh.OperationID = "fresh-parent"
	unrelated := start
	unrelated.OperationID = "unrelated-parent"
	unrelatedPower := *start.Power
	unrelatedPower.VMID = manifestVMB
	unrelated.Power = &unrelatedPower
	for _, command := range []protocol.Command{start, fresh, unrelated} {
		copy := command
		s.State.Journal[command.OperationID] = JournalEntry{Command: &copy, Status: "needs_attention", ObservedAt: time.Now().Add(-2 * defaultsInterval)}
	}
	if got := nextManagedCommand(s.State.Journal, "", managedCommandRecoveryRetry(s), map[string]bool{start.OperationID: true}); got != fresh.OperationID {
		t.Fatalf("fresh parent did not inherit the exact pending pin: %q", got)
	}
	if got := nextManagedCommand(s.State.Journal, "", managedCommandRecoveryRetry(s), map[string]bool{start.OperationID: true, fresh.OperationID: true}); got != "" {
		t.Fatalf("unrelated needs-attention power command was retried: %q", got)
	}
	entry := s.State.Journal[fresh.OperationID]
	entry.ObservedAt = time.Now()
	s.State.Journal[fresh.OperationID] = entry
	if got := nextManagedCommand(s.State.Journal, "", managedCommandRecoveryRetry(s), map[string]bool{start.OperationID: true}); got != "" {
		t.Fatalf("pin recovery bypassed the retry interval: %q", got)
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if _, exists := engine.JournaledCommand(fresh.OperationID); exists {
		t.Fatal("dispatch selection executed the native start")
	}
}

func TestManagedDispatchSkipsBeforeRecoveryPredicate(t *testing.T) {
	command := protocol.Command{OperationID: "skip-start", Kind: "vm-power",
		Power: &protocol.VMPowerRequest{VMID: manifestVMA, Action: "start"}}
	journal := map[string]JournalEntry{command.OperationID: {Command: &command, Status: "needs_attention"}}
	called := false
	retry := func(string, JournalEntry) bool {
		called = true
		return true
	}
	if got := nextManagedCommand(journal, "", retry, map[string]bool{command.OperationID: true}); got != "" || called {
		t.Fatalf("skip precedence changed: next=%q predicate-called=%t", got, called)
	}
	if got := nextManagedCommand(journal, "", retry); got != command.OperationID || !called {
		t.Fatalf("eligible recovery was not selected: next=%q predicate-called=%t", got, called)
	}
}

func TestClusterVMMigrationJournalRestartReportsSettledReceipt(t *testing.T) {
	for _, status := range []string{"failed", "succeeded"} {
		t.Run(status, func(t *testing.T) {
			t.Setenv("PATH", t.TempDir())
			reports := make(chan protocol.ReportRequest, 2)
			disconnected := true
			_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request protocol.ReportRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
					return
				}
				reports <- request
				if disconnected {
					http.Error(w, "Controller unavailable", http.StatusServiceUnavailable)
					return
				}
				_ = json.NewEncoder(w).Encode(protocol.ReportResponse{AcknowledgedResults: []string{"move-1"}})
			}))
			l := newManifestLab(t)
			record := releasingManifestRecord(l.repo.ID)
			l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
			if status == "failed" {
				if got := failClusterVMMigration(l.s, record, errors.New("target preparation was refused")); got.Status != status {
					t.Fatalf("durable failure = %+v", got)
				}
			} else if got := ExecuteClusterVMMigrate(context.Background(), l.s, manifestMoveCommand(record), nil); got.Status != status {
				t.Fatalf("durable success = %+v", got)
			}
			record = l.records()[record.VMID]
			command := manifestMoveCommand(record)
			identity.HostID, identity.ClusterID = l.s.State.HostID, l.s.State.ClusterID
			identity.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "running", Error: "waiting for target", Acknowledged: true, ObservedAt: time.Now().Add(-time.Hour)}
			l.s.State = identity
			if err := l.s.Save(); err != nil {
				t.Fatal(err)
			}
			if err := l.s.Close(); err != nil {
				t.Fatal(err)
			}
			restarted, err := OpenStore(l.s.dir)
			if err != nil {
				t.Fatal(err)
			}
			defer restarted.Close()
			native := newFakeMigrateLibvirt(t, l.repo)
			cfg := RunConfig{ProbeInterval: time.Second, ProbeTimeout: 20 * time.Millisecond}
			monitor := NewMonitor(time.Second, nil)
			if err := report(context.Background(), restarted, monitor, cfg); err == nil {
				t.Fatal("disconnected report unexpectedly succeeded")
			}
			first := <-reports
			assertReceipt := func(request protocol.ReportRequest) {
				t.Helper()
				if len(request.Results) != 1 || request.Results[0].OperationID != command.OperationID || request.Results[0].Status != status || request.Results[0].Error != record.LastMigration.Error || request.Results[0].ObservedAt.IsZero() {
					t.Fatalf("settled receipt was not ready for transmission: %+v", request.Results)
				}
			}
			assertReceipt(first)
			entry := restarted.State.Journal[command.OperationID]
			if entry.Status != status || entry.Acknowledged {
				t.Fatalf("old running acknowledgement hid terminal receipt: %+v", entry)
			}
			disconnected = false
			if err := report(context.Background(), restarted, monitor, cfg); err != nil {
				t.Fatal(err)
			}
			assertReceipt(<-reports)
			settled := restarted.State.Journal[command.OperationID]
			if !settled.Acknowledged || !settled.ObservedAt.Equal(entry.ObservedAt) {
				t.Fatalf("terminal retry was rewritten or not acknowledged: %+v", settled)
			}
			completeJournal(restarted, nil, time.Second)
			if !reflect.DeepEqual(settled, restarted.State.Journal[command.OperationID]) {
				t.Fatal("acknowledged terminal command reopened")
			}
			if len(native.calls) != 0 {
				t.Fatalf("receipt recovery repeated native migration: %v", native.calls)
			}
		})
	}
}

func TestClusterVMMigrationJournalRecoversOnlyExactTerminalReceipts(t *testing.T) {
	cases := []struct {
		name   string
		change func(*clusterVMRecord, *JournalEntry)
		settle bool
	}{
		{name: "failed", settle: true},
		{name: "pending admission", change: func(_ *clusterVMRecord, e *JournalEntry) { e.Status = "pending" }, settle: true},
		{name: "attention", change: func(_ *clusterVMRecord, e *JournalEntry) { e.Status = "needs_attention" }, settle: true},
		{name: "abort cleanup", change: func(r *clusterVMRecord, _ *JournalEntry) { r.PendingMigration.Stage = clusterVMMigrateAbortTarget }, settle: true},
		{name: "retargeted", change: func(r *clusterVMRecord, _ *JournalEntry) { r.PendingMigration.OperationID = "move-new" }, settle: true},
		{name: "active transfer", change: func(r *clusterVMRecord, _ *JournalEntry) { r.PendingMigration.Stage = clusterVMMigrateMigrating }},
		{name: "pending activation", change: func(r *clusterVMRecord, _ *JournalEntry) {
			r.LastMigration.Status = "succeeded"
			r.PendingMigration.Activated = false
		}},
		{name: "pending manifest", change: func(r *clusterVMRecord, _ *JournalEntry) { r.LastMigration.Status = "succeeded" }},
		{name: "wrong VM", change: func(_ *clusterVMRecord, e *JournalEntry) { e.Command.Cluster.Migrate.VMID = manifestVMB }},
		{name: "wrong operation", change: func(r *clusterVMRecord, _ *JournalEntry) { r.LastMigration.OperationID = "move-other" }},
		{name: "wrong command operation", change: func(_ *clusterVMRecord, e *JournalEntry) { e.Command.OperationID = "move-other" }},
		{name: "wrong kind", change: func(_ *clusterVMRecord, e *JournalEntry) { e.Command.Kind = "cluster-rename" }},
		{name: "wrong action", change: func(_ *clusterVMRecord, e *JournalEntry) { e.Command.Cluster.Action = "rename" }},
		{name: "wrong cluster", change: func(r *clusterVMRecord, _ *JournalEntry) { r.ClusterID = "cluster-other" }},
		{name: "wrong master", change: func(_ *clusterVMRecord, e *JournalEntry) { e.Command.Cluster.Membership.MasterHostID = "master-other" }},
		{name: "incomplete receipt", change: func(r *clusterVMRecord, _ *JournalEntry) { r.LastMigration.Status = "running" }},
		{name: "terminal success immutable", change: func(_ *clusterVMRecord, e *JournalEntry) { e.Status = "succeeded" }},
		{name: "terminal failure immutable", change: func(r *clusterVMRecord, e *JournalEntry) { r.LastMigration.Status = "succeeded"; e.Status = "failed" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newManifestLab(t)
			record := releasingManifestRecord(l.repo.ID)
			record.LastMigration.Status, record.LastMigration.Error = "failed", "move refused"
			command := manifestMoveCommand(record)
			entry := JournalEntry{Command: &command, Status: "running", Acknowledged: true, Error: "previous observation"}
			if tc.name == "failed" || tc.name == "pending admission" || tc.name == "attention" {
				record.PendingMigration = nil
			}
			if tc.change != nil {
				tc.change(&record, &entry)
			}
			l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
			l.s.State.Journal["move-1"] = entry
			completeJournal(l.s, nil, time.Second)
			got := l.s.State.Journal["move-1"]
			if tc.settle {
				if got.Status != "failed" || got.Error != record.LastMigration.Error || got.Acknowledged || got.ObservedAt.IsZero() {
					t.Fatalf("exact terminal receipt not recovered: %+v", got)
				}
			} else if !reflect.DeepEqual(got, entry) {
				t.Fatalf("unsettled, mismatched or terminal command changed: before %+v; after %+v", entry, got)
			}
		})
	}
}

func TestManagedStoppedPowerRecovery(t *testing.T) {
	for _, action := range []string{"shutdown", "force-stop"} {
		for _, state := range []string{"shut off", "running", "unreadable", "native-completed"} {
			t.Run(action+"/"+state, func(t *testing.T) {
				store := testStore(t)
				command := queuedPower("interrupted-stop")
				command.Power.VMID = "11111111-2222-4333-a444-555555555555"
				command.Power.Action = action
				store.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "needs_attention", Order: 1,
					Acknowledged: true, ObservedAt: time.Now().Add(-2 * defaultsInterval)}
				next := queuedPower("next-stop")
				next.Power.VMID, next.Power.Action = command.Power.VMID, "force-stop"
				store.State.Journal[next.OperationID] = JournalEntry{Command: &next, Status: "pending", Order: 2}
				dir := filepath.Join(store.dir, vmhost.JournalDir)
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				nativeStatus := "needs_attention"
				if state == "native-completed" {
					nativeStatus = "succeeded"
				}
				body, err := json.Marshal(map[string]any{"command": command, "stage": "powering",
					"result": protocol.Result{OperationID: command.OperationID, Status: nativeStatus}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, command.OperationID+".json"), body, 0600); err != nil {
					t.Fatal(err)
				}
				if err := store.Save(); err != nil {
					t.Fatal(err)
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				restarted, err := OpenStore(store.dir)
				if err != nil {
					t.Fatal(err)
				}
				defer restarted.Close()
				restarted.State.Controller = ""
				selected := nextManagedCommand(restarted.State.Journal, "", managedCommandRecoveryRetry(restarted))
				if selected != command.OperationID {
					t.Fatalf("stopped receipt stranded after restart: %q", selected)
				}
				bin := t.TempDir()
				log := filepath.Join(bin, "calls")
				script := "#!/bin/sh\necho \"$*\" >> \"$POWER_LOG\"\ncase \" $* \" in *' domstate '*) [ \"$POWER_STATE\" = unreadable ] && exit 1; printf '%s\\n' \"$POWER_STATE\";; *) exit 99;; esac\n"
				if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
				t.Setenv("POWER_LOG", log)
				t.Setenv("POWER_STATE", state)
				result, err := vmhost.NewManaged(dir).Execute(context.Background(), dispatchCommand(restarted.State.Journal[selected]), nil)
				if err != nil {
					t.Fatal(err)
				}
				want := "needs_attention"
				if state == "shut off" || state == "native-completed" {
					want = "succeeded"
				}
				if result.Status != want {
					t.Fatalf("result %+v, want %s", result, want)
				}
				calls, err := os.ReadFile(log)
				if state == "native-completed" && !os.IsNotExist(err) {
					t.Fatalf("cached success queried libvirt: %q, %v", calls, err)
				} else if state != "native-completed" && err != nil {
					t.Fatal(err)
				}
				if state != "native-completed" && (strings.Count(string(calls), "\n") != 1 || !strings.Contains(string(calls), "domstate "+command.Power.VMID)) {
					t.Fatalf("recovery was not observation-only: %q", calls)
				}
				if _, err := completeManagedCommand(restarted, selected, managedCompletion{result: result}, nil); err != nil {
					t.Fatal(err)
				}
				if want == "succeeded" && restarted.State.Journal[selected].Acknowledged {
					t.Fatal("recovered outcome not republished")
				}
				selected = nextManagedCommand(restarted.State.Journal, "", managedCommandRecoveryRetry(restarted))
				if selected != next.OperationID {
					t.Fatalf("the next stop was not picked after this one's check: %q", selected)
				}
			})
		}
	}
}

func TestManagedPowerRecoveryEligibility(t *testing.T) {
	for _, scenario := range []string{"eligible", "recent", "slow-guest-recheck", "force-stop-recheck", "validating", "missing", "wrong-vm", "wrong-action", "wrong-predecessor", "start", "reboot", "force-reboot", "failed-native", "native-completed"} {
		t.Run(scenario, func(t *testing.T) {
			store := testStore(t)
			command := queuedPower("recover-stop")
			command.Power.VMID = "11111111-2222-4333-a444-555555555555"
			command.Power.Action = "shutdown"
			entry := JournalEntry{Command: &command, Status: "needs_attention", ObservedAt: time.Now().Add(-2 * defaultsInterval)}
			native := command
			power := *command.Power
			native.Power = &power
			stage, status := "powering", "needs_attention"
			switch scenario {
			case "recent":
				entry.ObservedAt = time.Now()
			case "slow-guest-recheck":
				// A shutdown waiting on its guest is looked at again within seconds, not a minute.
				entry.ObservedAt = time.Now().Add(-2 * shutdownRecheckInterval)
			case "force-stop-recheck":
				command.Power.Action, power.Action = "force-stop", "force-stop"
				entry.ObservedAt = time.Now().Add(-2 * shutdownRecheckInterval)
			case "validating":
				stage = "validating"
			case "wrong-vm":
				power.VMID = "different"
			case "wrong-action":
				power.Action = "force-stop"
			case "wrong-predecessor":
				power.AfterOperationID = "different"
			case "start", "reboot", "force-reboot":
				command.Power.Action, power.Action = scenario, scenario
			case "failed-native":
				status = "failed"
			case "native-completed":
				status = "succeeded"
			}
			store.State.Journal[command.OperationID] = entry
			dir := filepath.Join(store.dir, vmhost.JournalDir)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if scenario != "missing" {
				body, err := json.Marshal(map[string]any{"command": native, "stage": stage, "result": protocol.Result{OperationID: command.OperationID, Status: status}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, command.OperationID+".json"), body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			got := nextManagedCommand(store.State.Journal, "", managedCommandRecoveryRetry(store))
			eligible := scenario == "eligible" || scenario == "slow-guest-recheck" || scenario == "native-completed"
			if eligible && got != command.OperationID || !eligible && got != "" {
				t.Fatalf("selection %q for %s", got, scenario)
			}
		})
	}
}

func TestControllerCatalogCommandJoinsLocalRunAndSettles(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "rebuild-joined", Kind: "backup-repository-refresh",
		BackupRefresh: &protocol.BackupRefreshRequest{RepositoryID: "repo-1"}}
	var deliver atomic.Bool
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := protocol.ReportResponse{}
		if deliver.Load() {
			response.Commands = []protocol.Command{cmd}
		}
		json.NewEncoder(w).Encode(response)
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	// Hold the locally started rebuild until the Controller has issued the same command,
	// then end it without an outcome, so its receipt stays pending.
	release := make(chan struct{})
	original := verifyBackupRepositoryRead
	verifyBackupRepositoryRead = func(ctx context.Context, repo protocol.BackupRepository) error {
		select {
		case <-release:
			return errors.New("repository offline")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	t.Cleanup(func() { verifyBackupRepositoryRead = original })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	requests := make(chan BackupRequest)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond, BackupRequests: requests})
	}()
	reply := make(chan BackupResponse, 1)
	select {
	case requests <- BackupRequest{Command: &cmd, Reply: reply}:
	case err := <-done:
		t.Fatalf("Run stopped before request: %v", err)
	}
	// The scan is still held, so a reply proves it runs off the Run loop.
	select {
	case local := <-reply:
		if local.Result == nil || local.Result.Status != "pending" {
			t.Fatalf("local rebuild did not start: %+v", local)
		}
	case <-ctx.Done():
		t.Fatal("local rebuild reply waited for its repository scan")
	}
	deliver.Store(true)
	for {
		raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
		var observed State
		if err == nil && json.Unmarshal(raw, &observed) == nil && observed.Journal[cmd.OperationID].Command != nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Run stopped before the Controller command: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("Controller command never arrived")
		}
	}
	// The Run loop saved the command and then dispatched it, joining the active
	// rebuild, before it can answer another request.
	select {
	case requests <- BackupRequest{Reply: reply}:
		<-reply
	case err := <-done:
		t.Fatalf("Run stopped before joining the rebuild: %v", err)
	}
	close(release)
	for {
		raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
		var observed State
		if err == nil && json.Unmarshal(raw, &observed) == nil && observed.Journal[cmd.OperationID].Status == "needs_attention" {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Run stopped before settlement: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("Controller catalog command stayed pending after the joined rebuild finished")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run stopped with error: %v", err)
	}
}

func TestAttentionJournalAdoptsSettledMemberRun(t *testing.T) {
	s := seedBackupMaster(t)
	vm := *clusterVMTestSpec("vm-1", "member-1")
	cmd := protocol.Command{OperationID: "member-backup", Kind: protocol.BackupKindBackupNow, VM: &vm,
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: protocol.BackupCaptureStopped}}
	// Another master settled the run; this host's journal still needs attention.
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: cmd.OperationID, Kind: cmd.Kind, ClusterID: s.State.ClusterID,
		HostID: "member-1", VMID: vm.ID, RepositoryID: "repo-1", RecoveryPointID: cmd.OperationID,
		Stage: "published", Status: "succeeded", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s.State.Journal[cmd.OperationID] = JournalEntry{Status: "needs_attention", Command: &cmd, ObservedAt: time.Now().UTC()}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	for {
		raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
		var observed State
		if err == nil && json.Unmarshal(raw, &observed) == nil && observed.Journal[cmd.OperationID].Status == "succeeded" {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("Run stopped before adoption: %v", err)
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			t.Fatal("journal stayed needing attention after the cluster run settled")
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run stopped with error: %v", err)
	}
}
