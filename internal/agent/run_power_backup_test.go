// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const powerTestVM = "11111111-2222-4333-a444-555555555555"

func vmPower(id, action string) protocol.Command {
	command := queuedPower(id)
	command.Power.VMID, command.Power.Action = powerTestVM, action
	return command
}

func admitCommands(t *testing.T, s *Store, commands ...protocol.Command) {
	t.Helper()
	if err := applyResponse(s, protocol.ReportResponse{Commands: commands}); err != nil {
		t.Fatal(err)
	}
}

func setJournalStatus(s *Store, id, status string) {
	entry := s.State.Journal[id]
	entry.Status = status
	s.State.Journal[id] = entry
}

func vmBackup(id string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "backup-now", VM: &protocol.VMCreateSpec{ID: powerTestVM}, Backup: &protocol.BackupNowRequest{RepositoryID: "repo"}}
}

// powerVirsh is a libvirt whose test VM changes state on start and destroy. Its destroy waits
// for as long as the file POWER_FILE.hold exists.
func powerVirsh(t *testing.T, state string) (current func() string) {
	t.Helper()
	bin := t.TempDir()
	file := filepath.Join(bin, "state")
	if err := os.WriteFile(file, []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
case " $* " in
*' 99999999-2222-'*) echo 'shut off';; # another VM, off once asked
*' domstate '*) cat "$POWER_FILE";;
*' start '*) printf running > "$POWER_FILE";;
*' destroy '*|*' shutdown '*)
	echo >> "$POWER_FILE.entered"
	while [ -e "$POWER_FILE.hold" ]; do sleep 0.02; done
	printf 'shut off' > "$POWER_FILE";;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("POWER_FILE", file)
	return func() string {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
}

func executePower(t *testing.T, s *Store, id string) protocol.Result {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	result, err := vmhost.NewManaged(dir).Execute(context.Background(), dispatchCommand(s.State.Journal[id]), nil)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// A start waits for the backup to settle, but the engine cannot accept the backup
// as a power request's predecessor.
func TestStartDuringABackupRunsWhenTheBackupSettles(t *testing.T) {
	for _, settled := range []string{"succeeded", "failed"} {
		t.Run(settled, func(t *testing.T) {
			s := testStore(t)
			state := powerVirsh(t, "shut off")
			admitCommands(t, s, vmBackup("backup"))
			admitCommands(t, s, vmPower("start", "start"))
			admitCommands(t, s, vmPower("again", "start"))
			if got := nextManagedCommand(s.State.Journal, "backup", nil); got != "" {
				t.Fatalf("%q ran while the VM's backup was running", got)
			}
			noteHeldPower(s, "")
			for _, outcome := range commandOutcomes(s.State.Journal, nil) {
				if outcome.Kind == "vm-power" && (outcome.Status != "queued" || outcome.Error != "waiting for this VM's backup or restore to finish") {
					t.Fatalf("a held start does not say what it waits for: %+v", outcome)
				}
			}
			setJournalStatus(s, "backup", settled)
			for _, id := range []string{"start", "again"} {
				if got := nextManagedCommand(s.State.Journal, "", nil); got != id {
					t.Fatalf("picked %q, want %s", got, id)
				}
				if result := executePower(t, s, id); result.Status != "succeeded" {
					t.Fatalf("%s after the backup: %+v", id, result)
				}
				setJournalStatus(s, id, "succeeded")
			}
			if state() != "running" {
				t.Fatalf("the VM is %s", state())
			}
		})
	}
}

// A stop never waits for an edit that a backup or snapshot holds, that needs attention or that
// Core was killed in: each of them can last for hours. The edit that nothing holds still goes first.
func TestStopGoesAheadOfAnEditThatIsHeldOrStuck(t *testing.T) {
	edit := protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &protocol.VMCreateSpec{ID: powerTestVM}}
	snapshot := protocol.Command{OperationID: "hold", Kind: "snapshot-create", VM: &protocol.VMCreateSpec{ID: powerTestVM}, Snapshot: &protocol.VMSnapshotRequest{Name: "before"}}
	for _, tc := range []struct {
		name       string
		commands   []protocol.Command
		editStatus string
		held       string
	}{
		{"nothing holds the edit", []protocol.Command{edit, vmPower("stop", "force-stop")}, "pending", ""},
		{"snapshot admitted after the stop", []protocol.Command{edit, vmPower("stop", "force-stop"), snapshot}, "pending", "hold"},
		{"snapshot admitted before the stop", []protocol.Command{edit, snapshot, vmPower("stop", "shutdown")}, "pending", "hold"},
		{"backup admitted after the stop", []protocol.Command{edit, vmPower("stop", "force-stop"), vmBackup("hold")}, "pending", "hold"},
		{"backup admitted before the stop", []protocol.Command{edit, vmBackup("hold"), vmPower("stop", "force-stop")}, "pending", "hold"},
		{"edit needs attention", []protocol.Command{edit, vmPower("stop", "force-stop")}, "needs_attention", ""},
		{"edit needs attention, backup running", []protocol.Command{edit, vmPower("stop", "shutdown"), vmBackup("hold")}, "needs_attention", "hold"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			state := powerVirsh(t, "running")
			admitCommands(t, s, tc.commands...)
			setJournalStatus(s, "edit", tc.editStatus)
			if tc.held == "" && tc.editStatus == "pending" {
				if got := nextManagedCommand(s.State.Journal, "", nil); got != "edit" {
					t.Fatalf("picked %q, want the edit asked for first", got)
				}
				setJournalStatus(s, "edit", "failed")
			}
			if got := nextManagedCommand(s.State.Journal, tc.held, nil); got != "stop" {
				t.Fatalf("picked %q, want stop", got)
			}
			if result := executePower(t, s, "stop"); result.Status != "succeeded" || state() != "shut off" {
				t.Fatalf("%+v, VM %s", result, state())
			}
			setJournalStatus(s, "stop", "succeeded")
			if tc.held == "" {
				return
			}
			if got := nextManagedCommand(s.State.Journal, tc.held, nil); got != "" {
				t.Fatalf("%q ran during the %s", got, s.State.Journal[tc.held].Command.Kind)
			}
			setJournalStatus(s, tc.held, "succeeded")
			if got := nextManagedCommand(s.State.Journal, "", nil); tc.editStatus == "pending" && got != "edit" {
				t.Fatalf("picked %q afterwards, want edit", got)
			}
		})
	}
}

// A stop asked for while the VM is being created still waits for the VM to exist.
func TestStopWaitsForTheVMToBeCreated(t *testing.T) {
	s := testStore(t)
	create := protocol.Command{OperationID: "create", Kind: "vm-create", VM: &protocol.VMCreateSpec{ID: powerTestVM}}
	admitCommands(t, s, create, vmPower("stop", "force-stop"))
	if got := nextManagedCommand(s.State.Journal, "", nil, map[string]bool{"create": true}); got != "" {
		t.Fatalf("picked %q while the VM was being created", got)
	}
	setJournalStatus(s, "create", "succeeded")
	if got := nextManagedCommand(s.State.Journal, "", nil); got != "stop" {
		t.Fatalf("picked %q, want stop", got)
	}
}

// Core settles an interrupted task from the VM itself, for example after a stop went ahead of it. A
// start queued behind the task then runs, or is refused when the task failed.
func TestTaskSettledByTheEngineReleasesTheStartBehindIt(t *testing.T) {
	for _, kind := range []string{"vm-create", "vm-update"} {
		for _, status := range []string{"succeeded", "failed"} {
			t.Run(kind+" "+status, func(t *testing.T) {
				s := peerStore(t, "host", "cluster")
				if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
					t.Fatal(err)
				}
				vm := clusterVMTestSpec(powerTestVM, "host")
				if kind == "vm-update" {
					vm.Revision = 1
				}
				admitCommands(t, s, protocol.Command{OperationID: "task", Kind: kind, VM: vm}, vmPower("start", "start"))
				setJournalStatus(s, "task", "needs_attention")
				if got := nextManagedCommand(s.State.Journal, "", nil); got != "" {
					t.Fatalf("%q ran behind an unsettled task", got)
				}
				storage := []protocol.StorageRegistration{{ID: vm.Disks[0].StorageID, Kind: protocol.StorageKindLocal}}
				got, changed := confirmClusterVMUpdateOutcomesTracked(context.Background(), s, []protocol.ManagedOutcome{{OperationID: "task", Kind: kind, ID: powerTestVM, Status: status}}, storage)
				if !changed || got[0].Status != status || s.State.Journal["task"].Status != status {
					t.Fatalf("reported %+v, recorded %s", got, s.State.Journal["task"].Status)
				}
				if got := nextManagedCommand(s.State.Journal, "", nil); got != "start" {
					t.Fatalf("picked %q, want start", got)
				}
			})
		}
	}
}

// One worker runs every VM task, so a disk copy of one VM kept another VM from being stopped until
// it ended. The first stop stands for that long task: it holds the worker and the operations lock.
func TestForceStopRunsBesideAnotherVMsLongTask(t *testing.T) {
	s := testStore(t)
	s.State.Controller, s.State.ClusterID, s.State.HostID = "", "cluster", "host"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	other := vmPower("other", "force-stop")
	other.Power.VMID = "99999999-2222-4333-a444-555555555555"
	later := vmPower("later", "start")
	later.Power.VMID = "88888888-2222-4333-a444-555555555555"
	done, release := startHeldStop(t, ctx, s)
	entry := func(id string) (got JournalEntry) {
		waitFor(t, "Core to answer", func() bool {
			return RunOnStore(ctx, s, func(s *Store) { got = s.State.Journal[id] }) == nil
		})
		return got
	}
	if err := RunOnStore(ctx, s, func(s *Store) { admitCommands(t, s, other, later) }); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the other VM's stop", func() bool { return entry("other").Status == "succeeded" })
	if got := entry("stop").Status; got != "pending" {
		t.Fatalf("the long task was %s", got)
	}
	if got := entry("later").Status; got != "pending" {
		t.Fatalf("a start ran beside the long task: %s", got)
	}
	release()
	waitFor(t, "the queue to empty", func() bool { return entry("later").Status != "pending" })
	if got := entry("stop").Status; got != "succeeded" {
		t.Fatalf("the long task ended %s", got)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestUrgentStopKeepsTheQueueForWorkItCouldDisturb(t *testing.T) {
	busyVM := "99999999-2222-4333-a444-555555555555"
	busy := protocol.Command{OperationID: "busy", Kind: "vm-update", VM: &protocol.VMCreateSpec{ID: busyVM}}
	stop := vmPower("stop", "force-stop")
	stop.Power.HostID = "host"
	for _, tc := range []struct {
		name string
		edit func(s *Store, stop *protocol.Command)
		want string
	}{
		{"another VM", func(*Store, *protocol.Command) {}, "stop"},
		{"the busy VM itself", func(_ *Store, stop *protocol.Command) { stop.Power.VMID = busyVM }, ""},
		{"a Shut down", func(_ *Store, stop *protocol.Command) { stop.Power.Action = "shutdown" }, ""},
		{"a start", func(_ *Store, stop *protocol.Command) { stop.Power.Action = "start" }, ""},
		{"a VM with a backup", func(s *Store, _ *protocol.Command) {
			backup := vmBackup("backup")
			s.State.Journal["backup"] = JournalEntry{Command: &backup, Status: "pending", Order: 3}
		}, ""},
		{"another host's VM", func(_ *Store, stop *protocol.Command) { stop.Power.HostID = "other" }, ""},
		{"cluster-wide work", func(s *Store, _ *protocol.Command) {
			move := protocol.Command{OperationID: "busy", Kind: "cluster-migrate", Cluster: &protocol.ClusterCommand{}}
			s.State.Journal["busy"] = JournalEntry{Command: &move, Status: "pending", Order: 1}
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			command := stop
			power := *stop.Power
			command.Power = &power
			s.State.Journal["busy"] = JournalEntry{Command: &busy, Status: "pending", Order: 1}
			s.State.Journal["stop"] = JournalEntry{Command: &command, Status: "pending", Order: 2}
			tc.edit(s, &command)
			if got := nextUrgentStop(s.State.Journal, "busy", "host"); got != tc.want {
				t.Fatalf("picked %q, want %q", got, tc.want)
			}
		})
	}
}

// Core killed in a long disk copy settles the task itself a moment after it starts again. Until
// then it must not tell the operator to send the task again.
func TestInterruptedTaskStillQueuedIsNotReportedAsNeedingAttention(t *testing.T) {
	s := testStore(t)
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	move := protocol.Command{OperationID: "move", Kind: "vm-update", VM: clusterVMTestSpec(powerTestVM, "host")}
	move.VM.Revision = 1
	body, err := json.Marshal(map[string]any{"command": move, "stage": "allocating",
		"result": protocol.Result{OperationID: "move", Status: "pending", ObservedAt: time.Now().Add(-10 * time.Minute)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "move.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	native, _ := vmhost.NewManaged(dir).Applied(context.Background())
	if len(native.Outcomes) != 1 || native.Outcomes[0].Status != "needs_attention" {
		t.Fatalf("the interrupted task is not in the engine's report: %+v", native.Outcomes)
	}
	admitCommands(t, s, move)
	if got := commandOutcomes(s.State.Journal, native.Outcomes); len(got) != 1 || got[0].Status != "queued" || got[0].Error != "" {
		t.Fatalf("a task Core is about to settle was reported as %+v", got)
	}
	setJournalStatus(s, "move", "needs_attention")
	if got := commandOutcomes(s.State.Journal, native.Outcomes); len(got) != 1 || got[0].Status != "needs_attention" {
		t.Fatalf("a task that needs attention was reported as %+v", got)
	}
}

// Once the backup ends, a start still held by something else must not blame the backup, and
// another reason on it is kept.
func TestStartNoLongerHeldByABackupDropsThatReason(t *testing.T) {
	s := testStore(t)
	admitCommands(t, s, vmBackup("backup"))
	admitCommands(t, s, vmPower("start", "start"), vmPower("done", "start"))
	setJournalStatus(s, "done", "failed")
	for _, status := range []string{"pending", "needs_attention"} {
		setJournalStatus(s, "backup", status)
		noteHeldPower(s, "")
		if s.State.Journal["start"].Error == "" || s.State.Journal["done"].Error != "" {
			t.Fatalf("backup %s: start %q, settled start %q", status, s.State.Journal["start"].Error, s.State.Journal["done"].Error)
		}
		setJournalStatus(s, "backup", "succeeded")
		noteHeldPower(s, "")
		if got := s.State.Journal["start"].Error; got != "" {
			t.Fatalf("after the backup the start still says %q", got)
		}
	}
	setBlocker(s, "start", "another reason")
	noteHeldPower(s, "")
	if got := s.State.Journal["start"].Error; got != "another reason" {
		t.Fatalf("another reason became %q", got)
	}
}

// A run that needs attention may not end by itself, so a start it holds must say where to look.
func TestStartHeldByARunThatNeedsAttentionSaysSo(t *testing.T) {
	restore := protocol.Command{OperationID: "run", Kind: protocol.BackupKindRestoreReplace, RestoreReplace: &protocol.RestoreReplaceRequest{OriginalVMID: powerTestVM}}
	for _, tc := range []struct {
		run  protocol.Command
		want string
	}{
		{vmBackup("run"), "this VM's backup needs attention. Check it in Backups; this runs once it is settled"},
		{restore, "this VM's restore needs attention. Check it in Backups; this runs once it is settled"},
	} {
		s := testStore(t)
		start := vmPower("start", "start")
		s.State.Journal["run"] = JournalEntry{Command: &tc.run, Status: "pending", Order: 1}
		s.State.Journal["start"] = JournalEntry{Command: &start, Status: "pending", Order: 2}
		for _, step := range []struct{ status, want string }{
			{"pending", "waiting for this VM's backup or restore to finish"},
			{"needs_attention", tc.want},
		} {
			setJournalStatus(s, "run", step.status)
			if got := nextManagedCommand(s.State.Journal, "", nil); got == "start" {
				t.Fatalf("the VM was started while its %s was %s", tc.run.Kind, step.status)
			}
			noteHeldPower(s, "")
			if got := s.State.Journal["start"].Error; got != step.want {
				t.Fatalf("%s %s: %q, want %q", tc.run.Kind, step.status, got, step.want)
			}
		}
	}
}

// startHeldStop runs Core with one force stop and returns once libvirt is working on it.
func startHeldStop(t *testing.T, ctx context.Context, s *Store) (done chan error, release func()) {
	t.Helper()
	powerVirsh(t, "running")
	file := os.Getenv("POWER_FILE")
	if err := os.WriteFile(file+".hold", nil, 0600); err != nil {
		t.Fatal(err)
	}
	admitCommands(t, s, vmPower("stop", "force-stop"))
	done = make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	waitFor(t, "the stop to run", func() bool {
		select {
		case err := <-done:
			t.Fatalf("Core stopped: %v", err)
		default:
		}
		_, err := os.Stat(file + ".entered")
		return err == nil
	})
	return done, func() { _ = os.Remove(file + ".hold") }
}

// Repeat because the stop signal and task result can arrive in either order.
// Both must leave the task pending for Core to settle once on restart.
func TestTaskStoppedWithCoreStaysPending(t *testing.T) {
	for i := range 25 {
		s := testStore(t)
		s.State.Controller, s.State.ClusterID, s.State.HostID = "", "cluster", "host"
		ctx, cancel := context.WithCancel(context.Background())
		done, release := startHeldStop(t, ctx, s)
		if err := RunOnStore(context.Background(), s, func(*Store) {
			cancel()
			time.Sleep(100 * time.Millisecond) // the stopped task's answer is waiting by now
		}); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if entry := s.State.Journal["stop"]; entry.Status != "pending" || entry.Error != "" {
			t.Fatalf("a task stopped with Core became %s: %q", entry.Status, entry.Error)
		}
		if i > 0 {
			continue
		}
		// The stop took effect as Core went down.
		if err := os.WriteFile(os.Getenv("POWER_FILE"), []byte("shut off"), 0600); err != nil {
			t.Fatal(err)
		}
		release()
		ctx, cancel = context.WithCancel(context.Background())
		go func() {
			done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
		}()
		entry := func() (got JournalEntry) {
			t.Helper()
			waitFor(t, "Core to answer", func() bool {
				return RunOnStore(ctx, s, func(s *Store) { got = s.State.Journal["stop"] }) == nil
			})
			return got
		}
		waitFor(t, "the task to settle", func() bool { return entry().Status != "pending" })
		settled := entry()
		time.Sleep(500 * time.Millisecond)
		if again := entry(); settled.Status != "succeeded" || again.Status != "succeeded" || !again.ObservedAt.Equal(settled.ObservedAt) {
			t.Fatalf("after the restart the task was %s at %v, then %s at %v", settled.Status, settled.ObservedAt, again.Status, again.ObservedAt)
		}
		if asked, err := os.ReadFile(os.Getenv("POWER_FILE") + ".entered"); err != nil || len(asked) != 1 {
			t.Fatalf("libvirt was asked to stop the VM %d times, %v", len(asked), err)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// Leaving restarts the worker. Interrupting its current task can leave it needing
// attention or block all later tasks on the host.
func TestLeavingAClusterWaitsForTheRunningTask(t *testing.T) {
	s := peerStore(t, "host", "cluster")
	useClusterNetworkSysfs(t)
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done, release := startHeldStop(t, ctx, s)
	if err := saveClusterTransfer(s, &clusterTransferRecord{OperationID: "eject-1", Role: "ejected", Action: "eject", Stage: "leave", TargetHostID: "host"}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	stage := func() string { return peerState(t, s).Transfer.Stage }
	if got := stage(); got != "leave" {
		t.Errorf("the host left its cluster (%s) while a task was running", got)
	}
	release()
	waitFor(t, "the host to leave its cluster", func() bool { return stage() == "done" })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if entry := s.State.Journal["stop"]; entry.Status != "succeeded" {
		t.Fatalf("the running task became %s: %q", entry.Status, entry.Error)
	}
	if s.State.ClusterID == "cluster" {
		t.Fatal("the host kept its old cluster")
	}
}

// The master's record of a member's backup must say why it was a full.
func TestMemberBackupKeepsItsFullReasonOnTheMaster(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := testPeerS3Repository(t, master)
	backupSaveRepos(t, master, repo)
	cmd := protocol.Command{OperationID: "member-backup", Kind: protocol.BackupKindBackupNow, VM: clusterVMTestSpec("vm-1", member.State.HostID),
		Backup: &protocol.BackupNowRequest{RepositoryID: repo.ID, Consistency: protocol.BackupCaptureStopped}}
	intent, err := backupIntentSHA256(cmd)
	if err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: cmd.OperationID, Kind: cmd.Kind, ClusterID: master.State.ClusterID, HostID: member.State.HostID, VMID: "vm-1",
		RepositoryID: repo.ID, RecoveryPointID: cmd.OperationID, PointPath: testBackupPointPath(master.State.ClusterID, cmd.OperationID),
		IntentSHA256: intent, Stage: "capture", Status: "needs_attention", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	master.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "needs_attention", Order: 1, ObservedAt: time.Now()}
	run.Status, run.Error, run.FullReason = "failed", "not enough space", backupFullFirst
	if err := saveClusterBackupRun(member, run); err != nil {
		t.Fatal(err)
	}
	member.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "failed", Error: run.Error, Order: 1, ObservedAt: time.Now()}
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	defer peerBackupRequests.Delete(member)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for {
			select {
			case request := <-queue:
				request.Reply <- acceptBackupRequest(ctx, member, request)
			case <-ctx.Done():
				return
			}
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, master, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	var saved protocol.BackupRun
	waitFor(t, "the member's result on the master", func() bool {
		select {
		case err := <-done:
			t.Fatalf("Core stopped: %v", err)
		default:
		}
		saved, err = loadClusterBackupRun(master, cmd.OperationID)
		return err == nil && saved.Status == "failed"
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if saved.FullReason != backupFullFirst || saved.Error != "not enough space" {
		t.Fatalf("master's run: %+v", saved)
	}
}

func TestStopDuringABackupRunsAtOnce(t *testing.T) {
	for _, action := range []string{"shutdown", "force-stop"} {
		t.Run(action, func(t *testing.T) {
			s := testStore(t)
			state := powerVirsh(t, "running")
			edit := protocol.Command{OperationID: "edit", Kind: "vm-update", VM: &protocol.VMCreateSpec{ID: powerTestVM}}
			admitCommands(t, s, vmBackup("backup"))
			admitCommands(t, s, edit)
			admitCommands(t, s, vmPower("stop", action))
			if got := nextManagedCommand(s.State.Journal, "backup", nil); got != "stop" {
				t.Fatalf("the backup held the stop: %q", got)
			}
			if result := executePower(t, s, "stop"); result.Status != "succeeded" || state() != "shut off" {
				t.Fatalf("%+v, VM %s", result, state())
			}
			// The next stop does not depend on how the first one ended.
			setJournalStatus(s, "stop", "needs_attention")
			admitCommands(t, s, vmPower("again", "force-stop"))
			if got := nextManagedCommand(s.State.Journal, "backup", nil); got != "again" {
				t.Fatalf("the earlier stop held the next one: %q", got)
			}
			if result := executePower(t, s, "again"); result.Status != "succeeded" {
				t.Fatalf("%+v", result)
			}
		})
	}
}

func TestStartWaitsForChangesAndStopOnlyForTheCreate(t *testing.T) {
	vm := &protocol.VMCreateSpec{ID: powerTestVM}
	for _, tc := range []struct {
		before      protocol.Command
		start, stop bool
	}{
		{before: protocol.Command{Kind: "vm-create", VM: vm}, start: true, stop: true},
		{before: protocol.Command{Kind: "vm-update", VM: vm}, start: true},
		{before: protocol.Command{Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: vm.ID}}, start: true},
		{before: protocol.Command{Kind: "vm-disk-migrate", DiskDetach: &protocol.VMDiskDetachRequest{VMID: vm.ID}}, start: true},
		{before: protocol.Command{Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID}}},
		{before: vmBackup("")},
		{before: protocol.Command{Kind: "snapshot-create", VM: vm}, start: true},
		{before: protocol.Command{Kind: "snapshot-clone", VM: vm}},
		{before: vmPower("", "start")},
		{before: vmPower("", "shutdown"), start: true},
	} {
		tc.before.OperationID = "before"
		journal := map[string]JournalEntry{"before": {Command: &tc.before, Status: "pending"}}
		for action, want := range map[string]bool{"start": tc.start, "force-stop": tc.stop} {
			if got := powerPredecessor(journal, vmPower("", action).Power) != ""; got != want {
				t.Errorf("%s after %s %+v: predecessor %v, want %v", action, tc.before.Kind, tc.before.Power, got, want)
			}
		}
	}
}

// A stop overtakes a start that waits for the backup; that start must not turn the VM on later.
func TestStopDuringABackupCancelsTheWaitingStart(t *testing.T) {
	s := testStore(t)
	s.State.Controller, s.State.ClusterID, s.State.HostID = "", "cluster", "host"
	state := powerVirsh(t, "running")
	backup := vmBackup("backup")
	s.State.Journal["backup"] = JournalEntry{Command: &backup, Status: "needs_attention", Order: 1, ObservedAt: time.Now()}
	other := vmPower("other-vm", "start")
	other.Power.VMID = "22222222-2222-4333-a444-555555555555"
	admitCommands(t, s, vmPower("start", "start"), vmPower("reboot", "reboot"), vmPower("stop", "force-stop"), vmPower("later-start", "start"), other)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	for deadline := time.Now().Add(20 * time.Second); state() != "shut off" && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"start", "reboot"} {
		if entry := s.State.Journal[id]; entry.Status != "failed" || !strings.Contains(entry.Error, "asked to stop afterwards") {
			t.Errorf("%s is still %s: %q", id, entry.Status, entry.Error)
		}
	}
	if entry := s.State.Journal["stop"]; entry.Status != "succeeded" {
		t.Errorf("stop: %+v", entry)
	}
	if entry := s.State.Journal["later-start"]; entry.Status != "pending" || !strings.HasPrefix(entry.Error, "this VM's backup needs attention") {
		t.Errorf("a start requested after the stop: %+v", entry)
	}
	if entry := s.State.Journal["other-vm"]; strings.Contains(entry.Error, "asked to stop") {
		t.Errorf("another VM's start was cancelled: %+v", entry)
	}
}

// A later confirmed change or deletion can settle an unconfirmed task for the same VM.
func TestUnconfirmedVMTaskSettlesOnceTheVMChangedAgainOrWasDeleted(t *testing.T) {
	storage := []protocol.StorageRegistration{{ID: "repo-1", Kind: protocol.StorageKindNFS}}
	migration := func(id string, revision int) protocol.Command {
		return protocol.Command{OperationID: id, Kind: "vm-disk-migrate", DiskDetach: &protocol.VMDiskDetachRequest{VMID: powerTestVM, ClusterID: "cluster-1", HostID: "host-a", DiskName: "disk", DetachedID: "0123456789abcdef", DestinationStorageID: "repo-1", ExpectedRevision: &revision}}
	}
	remove := protocol.Command{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: powerTestVM}}
	for _, tc := range []struct {
		name, later, laterStatus, native, want string
		power                                  bool
	}{
		{name: "changed again", later: "migrate", laterStatus: "succeeded", native: "succeeded", want: "succeeded"},
		{name: "failed, then changed again", later: "migrate", laterStatus: "succeeded", native: "failed", want: "failed"},
		{name: "later change unconfirmed", later: "migrate", laterStatus: "needs_attention", native: "succeeded", want: "needs_attention"},
		{name: "deleted", later: "delete", laterStatus: "succeeded", native: "succeeded", want: "succeeded"},
		{name: "deleted while unfinished", later: "delete", laterStatus: "succeeded", native: "needs_attention", want: "failed"},
		{name: "delete unfinished", later: "delete", laterStatus: "needs_attention", native: "succeeded", want: "needs_attention"},
		{name: "shutdown, then deleted", later: "delete", laterStatus: "succeeded", native: "needs_attention", want: "failed", power: true},
		{name: "shutdown, then changed", later: "migrate", laterStatus: "succeeded", native: "needs_attention", want: "needs_attention", power: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := peerStore(t, "host-a", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(s.dir, vmhost.JournalDir)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			first, second := migration("first", 0), migration("second", 1)
			for i, command := range []protocol.Command{first, second} {
				spec := *clusterVMTestSpec(powerTestVM, "host-a")
				spec.Revision = i + 1
				update := protocol.Command{OperationID: command.OperationID, Kind: "vm-update", VM: &spec, DiskDetach: command.DiskDetach}
				if err := vmhost.ValidateManagedCommand(update); err != nil {
					t.Fatal(err)
				}
				writeManagedJournal(t, dir, command.OperationID, update)
			}
			kind := "vm-update"
			if tc.power {
				first, kind = vmPower("first", "shutdown"), "vm-power"
			}
			later := second
			if tc.later == "delete" {
				later = remove
			}
			s.State.Journal[first.OperationID] = JournalEntry{Command: &first, Order: 1, Status: "needs_attention", Error: "waiting", Acknowledged: true}
			s.State.Journal[later.OperationID] = JournalEntry{Command: &later, Order: 2, Status: tc.laterStatus}
			// The host's own journal keeps its answer, so every report must settle the same way.
			for range 2 {
				got := confirmClusterVMUpdateOutcomes(context.Background(), s, []protocol.ManagedOutcome{{OperationID: "first", Kind: kind, ID: powerTestVM, Status: tc.native, Error: "native"}}, storage)
				if got[0].Status != tc.want || got[0].Kind != first.Kind || s.State.Journal["first"].Status != tc.want {
					t.Fatalf("reported %+v, journal %+v, want %s", got[0], s.State.Journal["first"], tc.want)
				}
			}
			settled := slices.Contains([]string{"succeeded", "failed"}, tc.want)
			if entry := s.State.Journal["first"]; settled == entry.Acknowledged {
				t.Fatalf("settled result is not sent again: %+v", entry)
			}
		})
	}
}

// A stop cancels only a start libvirt cannot have: one Core was killed in did run, so it settles
// from the VM's state.
func TestStopLeavesAStartAlreadySentToItsJournal(t *testing.T) {
	for _, stage := range []string{"", "validating", "powering"} {
		t.Run("stage "+stage, func(t *testing.T) {
			s := testStore(t)
			s.State.Controller, s.State.ClusterID, s.State.HostID = "", "cluster", "host"
			start := vmPower("start", "start")
			admitCommands(t, s, start, vmPower("stop", "force-stop"))
			dir := filepath.Join(s.dir, vmhost.JournalDir)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if stage != "" {
				b, err := json.Marshal(map[string]any{"command": start, "stage": stage, "result": protocol.Result{OperationID: "start", Status: "pending", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)}})
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "start.json"), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := cancelOvertakenPower(s, "stop", nil); err != nil {
				t.Fatal(err)
			}
			want := "failed"
			if stage == "powering" {
				want = "pending"
			}
			if got := s.State.Journal["start"].Status; got != want {
				t.Fatalf("the start is %s, want %s", got, want)
			}
			native, _ := vmhost.NewManaged(dir).JournalInventory(context.Background())
			reported := commandOutcomes(s.State.Journal, native.Outcomes)
			i := slices.IndexFunc(reported, func(o protocol.ManagedOutcome) bool { return o.OperationID == "start" })
			if want == "pending" {
				want = "queued"
			}
			if i < 0 || reported[i].Status != want {
				t.Fatalf("reported %+v, want the start %s", reported, want)
			}
		})
	}
}

// Every task of a VM that a backup, restore or snapshot holds says what it waits for.
func TestHeldVMTasksSayWhy(t *testing.T) {
	vm := clusterVMTestSpec(powerTestVM, "host")
	held := []protocol.Command{
		{OperationID: "edit", Kind: "vm-update", VM: vm},
		{OperationID: "media", Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: powerTestVM}},
		{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: powerTestVM}},
		vmPower("start", "start"),
	}
	backup := vmBackup("holder")
	for _, tc := range []struct {
		holder protocol.Command
		status string
		want   string
	}{
		{backup, "pending", heldByBackup},
		{backup, "needs_attention", heldByUncertainBackup},
		{protocol.Command{OperationID: "holder", Kind: "snapshot-create", VM: vm}, "needs_attention", heldBySnapshot},
	} {
		t.Run(tc.holder.Kind+" "+tc.status, func(t *testing.T) {
			s := testStore(t)
			s.State.Journal["holder"] = JournalEntry{Command: &tc.holder, Status: tc.status, Order: 1, ObservedAt: time.Now()}
			for i := range held {
				s.State.Journal[held[i].OperationID] = JournalEntry{Command: &held[i], Status: "pending", Order: uint64(i + 2)}
			}
			s.State.Journal["stop"] = JournalEntry{Command: new(vmPower("stop", "shutdown")), Status: "pending", Order: 9}
			noteHeldPower(s, "stop")
			for _, cmd := range held {
				if got := s.State.Journal[cmd.OperationID].Error; got != tc.want {
					t.Errorf("%s says %q, want %q", cmd.OperationID, got, tc.want)
				}
			}
			if got := s.State.Journal["stop"].Error; got != "" {
				t.Errorf("the stop says %q", got)
			}
			delete(s.State.Journal, "holder")
			noteHeldPower(s, "edit")
			for _, cmd := range held[1:] {
				if got := s.State.Journal[cmd.OperationID].Error; got != "" {
					t.Errorf("%s still says %q", cmd.OperationID, got)
				}
			}
		})
	}
}
