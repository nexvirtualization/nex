// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type stepCall struct {
	kind, op string
	order    uint64
}

// stepLab is a cluster master that owns the VM, with the engine's snapshot drive replaced by a
// simulation that changes the master's catalog the way a settled operation does.
type stepLab struct {
	t       *testing.T
	s       *Store
	vm      protocol.VMCreateSpec
	engine  *vmhost.ManagedEngine
	calls   []stepCall
	clock   time.Time
	room    string
	respond func(cmd protocol.Command) (protocol.Result, bool) // overrides the simulation
	catalog *Store                                             // the master's store, where the catalog lives
}

func newStepLab(t *testing.T, master *Store) *stepLab {
	t.Helper()
	lab := &stepLab{t: t, s: master, catalog: master, clock: time.Date(2026, 10, 21, 3, 0, 0, 0, time.UTC)}
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	lab.vm = state.VMs[schedVM1].Spec
	lab.engine = vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	prevDrive, prevRoom, prevClock, prevJobs := backupSnapshotDrive, backupSnapshotRoom, snapshotNameClock, backupBlockJobsActive
	prevLimit, prevDelay := backupSnapshotResolveLimit, snapshotRedriveDelay
	t.Cleanup(func() {
		backupSnapshotDrive, backupSnapshotRoom, snapshotNameClock, backupBlockJobsActive = prevDrive, prevRoom, prevClock, prevJobs
		backupSnapshotResolveLimit, snapshotRedriveDelay = prevLimit, prevDelay
	})
	snapshotNameClock = func() time.Time { lab.clock = lab.clock.Add(time.Minute); return lab.clock }
	backupSnapshotRoom = func(context.Context, *Store, *vmhost.ManagedEngine, protocol.VMCreateSpec) string { return lab.room }
	backupSnapshotDrive = lab.drive
	backupBlockJobsActive = func(context.Context, *vmhost.ManagedEngine, protocol.VMCreateSpec) (bool, error) { return false, nil }
	return lab
}

func (l *stepLab) drive(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
	l.calls = append(l.calls, stepCall{cmd.Kind, cmd.OperationID, order})
	if l.respond != nil {
		if result, ok := l.respond(cmd); ok {
			result.OperationID = cmd.OperationID
			return result, nil
		}
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(l.catalog)
	if err != nil {
		l.t.Fatal(err)
	}
	record := state.VMs[schedVM1]
	switch cmd.Kind {
	case "snapshot-create":
		point := scheduledPoint(cmd.OperationID, schedVM1, "", snapshotNameClock())
		point.Name, point.Origin, point.OriginID = cmd.Snapshot.Name, cmd.Snapshot.Origin, cmd.Snapshot.OriginID
		record.Snapshots = append(record.Snapshots, point)
	case "snapshot-delete":
		record.Snapshots = slices.DeleteFunc(record.Snapshots, func(p protocol.ClusterVMSnapshot) bool { return p.ID == cmd.Snapshot.SnapshotID })
	}
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(l.catalog, state); err != nil {
		l.t.Fatal(err)
	}
	return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil
}

func (l *stepLab) points() []protocol.ClusterVMSnapshot {
	l.t.Helper()
	state, err := loadClusterVMs(l.catalog)
	if err != nil {
		l.t.Fatal(err)
	}
	return state.VMs[schedVM1].Snapshots
}

func (l *stepLab) backupPoints() []protocol.ClusterVMSnapshot {
	return slices.DeleteFunc(slices.Clone(l.points()), func(p protocol.ClusterVMSnapshot) bool { return p.Origin != protocol.SnapshotOriginBackup })
}

func (l *stepLab) seedPoints(points ...protocol.ClusterVMSnapshot) {
	l.t.Helper()
	state, err := loadClusterVMs(l.catalog)
	if err != nil {
		l.t.Fatal(err)
	}
	record := state.VMs[schedVM1]
	record.Snapshots = append(record.Snapshots, points...)
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(l.catalog, state); err != nil {
		l.t.Fatal(err)
	}
}

func (l *stepLab) creates() int {
	n := 0
	for _, call := range l.calls {
		if call.kind == "snapshot-create" {
			n++
		}
	}
	return n
}

// admit gives the run the journal entry, and so the order span, Core's queue gives a backup-now.
func (l *stepLab) admit(store *Store, runID string) protocol.Command {
	l.t.Helper()
	cmd := protocol.Command{OperationID: runID, Kind: protocol.BackupKindBackupNow, VM: &l.vm,
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	if err := applyResponse(store, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		l.t.Fatal(err)
	}
	return cmd
}

func (l *stepLab) run(store *Store, cmd protocol.Command) protocol.BackupRun {
	l.t.Helper()
	takeBackupSnapshot(context.Background(), store, l.engine, cmd, l.vm)
	pruneBackupSnapshots(context.Background(), store, l.engine, cmd, l.vm)
	run, err := loadClusterBackupRun(store, cmd.OperationID)
	if err != nil {
		l.t.Fatal(err)
	}
	return run
}

func newMasterStepLab(t *testing.T) *stepLab {
	s := snapshotScheduleMaster(t)
	seedFlowRepository(t, s)
	return newStepLab(t, s)
}

func (l *stepLab) reserve(cmd protocol.Command) {
	l.t.Helper()
	if err := ensureBackupRunReserved(l.s, cmd); err != nil {
		l.t.Fatal(err)
	}
}

func manualPoint(id string, at time.Time) protocol.ClusterVMSnapshot {
	return scheduledPoint(id, schedVM1, "", at)
}

// Each run leaves exactly one backup snapshot, the newest. Manual and scheduled points survive, the
// create and each delete carry an owner order from the run's own span, and a later operation's
// order is above the span.
func TestEveryBackupRunLeavesExactlyOneBackupSnapshot(t *testing.T) {
	lab := newMasterStepLab(t)
	day := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	lab.seedPoints(manualPoint("manual-1", day), scheduledPoint("sched-1", schedVM1, "pol-1", day.Add(time.Hour)))
	var runs []protocol.Command
	for _, id := range []string{"run-a", "run-b", "run-c"} {
		cmd := lab.admit(lab.s, id)
		lab.reserve(cmd)
		run := lab.run(lab.s, cmd)
		got := lab.backupPoints()
		if len(got) != 1 || got[0].ID != protocol.BackupSnapshotID(id) || got[0].OriginID != id || !strings.HasPrefix(got[0].Name, "Backup 2026-10-21 03:") || !strings.HasSuffix(got[0].Name, " UTC") {
			t.Fatalf("after %s the backup snapshots are %+v", id, got)
		}
		if run.SnapshotID != got[0].ID || run.SnapshotName != got[0].Name || run.SnapshotError != "" || run.Status != "pending" {
			t.Fatalf("run %s records %+v", id, run)
		}
		if all := lab.points(); len(all) != 3 || all[0].ID != "manual-1" || all[1].ID != "sched-1" {
			t.Fatalf("manual and scheduled points did not survive: %+v", all)
		}
		runs = append(runs, cmd)
	}
	// The create takes the first order after the run's own, each delete the ones after that, all
	// inside the span the run keeps.
	for _, cmd := range runs {
		entry := lab.s.State.Journal[cmd.OperationID]
		if entry.OrderSpan != backupSnapshotStepOrders {
			t.Fatalf("%s kept %d orders", cmd.OperationID, entry.OrderSpan)
		}
		for _, call := range lab.calls {
			if call.op == protocol.BackupSnapshotID(cmd.OperationID) && call.order != entry.Order+1 {
				t.Fatalf("create of %s used order %d, want %d", cmd.OperationID, call.order, entry.Order+1)
			}
			if call.kind == "snapshot-delete" && call.order > entry.Order && call.order <= entry.Order+entry.OrderSpan {
				if call.order != entry.Order+2 {
					t.Fatalf("first delete of %s used order %d, want %d", cmd.OperationID, call.order, entry.Order+2)
				}
			}
		}
	}
	for i := 1; i < len(lab.calls); i++ {
		if lab.calls[i].order <= lab.calls[i-1].order {
			t.Fatalf("owner orders did not rise: %+v", lab.calls)
		}
	}
	manual := protocol.Command{OperationID: "manual-snap", Kind: "snapshot-create", VM: &lab.vm, Snapshot: &protocol.VMSnapshotRequest{Name: "later"}}
	if err := applyResponse(lab.s, protocol.ReportResponse{Commands: []protocol.Command{manual}}); err != nil {
		t.Fatal(err)
	}
	last := lab.s.State.Journal["run-c"]
	if got := lab.s.State.Journal["manual-snap"].Order; got != last.Order+last.OrderSpan+1 {
		t.Fatalf("an operation admitted after the last run got order %d, want %d", got, last.Order+last.OrderSpan+1)
	}
}

// An exact retry, a resumed run and a run resumed by a restarted Core (a Store read again from
// disk) never take a second snapshot, and never repeat a settled delete.
func TestResumedBackupRunTakesNoSecondSnapshot(t *testing.T) {
	lab := newMasterStepLab(t)
	first := lab.admit(lab.s, "run-a")
	lab.reserve(first)
	lab.run(lab.s, first)
	second := lab.admit(lab.s, "run-b")
	lab.reserve(second)
	lab.run(lab.s, second)
	before := len(lab.calls)
	restarted := &Store{dir: lab.s.dir, State: copyState(lab.s.State)}
	for _, store := range []*Store{lab.s, restarted} {
		run := lab.run(store, second)
		if run.SnapshotID != protocol.BackupSnapshotID("run-b") || run.SnapshotError != "" {
			t.Fatalf("resumed run = %+v", run)
		}
	}
	if len(lab.calls) != before {
		t.Fatalf("the resumed run drove %d more operations: %+v", len(lab.calls)-before, lab.calls[before:])
	}
	if got := lab.backupPoints(); len(got) != 1 || got[0].OriginID != "run-b" {
		t.Fatalf("backup snapshots = %+v", got)
	}
}

// A refused snapshot fails the run and leaves the earlier backup snapshot intact.
func TestRefusedBackupSnapshotKeepsTheEarlierOne(t *testing.T) {
	cases := map[string]struct {
		setup func(*stepLab)
		want  string
	}{
		"shared LVM room": {func(l *stepLab) { l.room = "the shared volume group has 1 GiB free, but the snapshot needs 4 GiB" }, "1 GiB free"},
		"master refuses": {func(l *stepLab) {
			l.respond = func(cmd protocol.Command) (protocol.Result, bool) {
				return protocol.Result{Status: "failed", Error: "another snapshot recovery operation is pending"}, true
			}
		}, "another snapshot recovery operation is pending"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			lab := newMasterStepLab(t)
			lab.seedPoints(scheduledPoint("bsn-earlier", schedVM1, "", time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)))
			state, _ := loadClusterVMs(lab.catalog)
			record := state.VMs[schedVM1]
			record.Snapshots[0].Origin, record.Snapshots[0].OriginID = protocol.SnapshotOriginBackup, "run-0"
			state.VMs[schedVM1] = record
			if err := saveClusterVMs(lab.catalog, state); err != nil {
				t.Fatal(err)
			}
			tc.setup(lab)
			cmd := lab.admit(lab.s, "run-a")
			lab.reserve(cmd)
			run := lab.run(lab.s, cmd)
			if run.SnapshotID != "" || !strings.Contains(run.SnapshotError, tc.want) || run.Status != "pending" {
				t.Fatalf("run = %+v, want a warning containing %q", run, tc.want)
			}
			if got := lab.backupPoints(); len(got) != 1 || got[0].ID != "bsn-earlier" {
				t.Fatalf("the earlier backup snapshot was not kept: %+v", got)
			}
			for _, call := range lab.calls {
				if call.kind == "snapshot-delete" {
					t.Fatalf("a refused snapshot deleted a point: %+v", lab.calls)
				}
			}
		})
	}
}

// A delete that fails is recorded on the run next to the new snapshot, and the next run of the VM
// deletes it again together with the run's own predecessor.
func TestFailedBackupSnapshotDeleteIsRetriedAtTheNextBackup(t *testing.T) {
	lab := newMasterStepLab(t)
	lab.seedPoints(scheduledPoint("bsn-old", schedVM1, "", time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)))
	state, _ := loadClusterVMs(lab.catalog)
	record := state.VMs[schedVM1]
	record.Snapshots[0].Origin, record.Snapshots[0].OriginID, record.Snapshots[0].Name = protocol.SnapshotOriginBackup, "run-0", "Backup old"
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(lab.catalog, state); err != nil {
		t.Fatal(err)
	}
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		if cmd.Kind == "snapshot-delete" {
			return protocol.Result{Status: "failed", Error: "the live merge was refused"}, true
		}
		return protocol.Result{}, false
	}
	first := lab.admit(lab.s, "run-a")
	lab.reserve(first)
	run := lab.run(lab.s, first)
	if run.SnapshotID != protocol.BackupSnapshotID("run-a") || !strings.Contains(run.SnapshotError, "Backup old") || !strings.Contains(run.SnapshotError, "the live merge was refused") {
		t.Fatalf("run after a failed delete = %+v", run)
	}
	if got := lab.backupPoints(); len(got) != 2 {
		t.Fatalf("backup snapshots = %+v", got)
	}
	lab.respond = nil
	second := lab.admit(lab.s, "run-b")
	lab.reserve(second)
	run = lab.run(lab.s, second)
	if got := lab.backupPoints(); len(got) != 1 || got[0].OriginID != "run-b" || run.SnapshotError != "" {
		t.Fatalf("after the retry: points %+v run %+v", got, run)
	}
	var deletes []stepCall
	for _, call := range lab.calls {
		if call.kind == "snapshot-delete" && call.order > lab.s.State.Journal["run-b"].Order {
			deletes = append(deletes, call)
		}
	}
	if len(deletes) != 2 || deletes[0].order >= deletes[1].order {
		t.Fatalf("the retry's deletes %+v", deletes)
	}
}

// Unconfirmed operations stay journaled after timeout. A retry or the next run
// must finish the operation and retain only one backup snapshot.
func TestUnresolvedBackupSnapshotIsDrivenAgain(t *testing.T) {
	lab := newMasterStepLab(t)
	backupSnapshotResolveLimit, snapshotRedriveDelay = 30*time.Millisecond, 5*time.Millisecond
	settled := false
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		if !settled {
			return protocol.Result{Status: "needs_attention", Error: "the cluster master did not confirm"}, true
		}
		return protocol.Result{}, false
	}
	first := lab.admit(lab.s, "run-a")
	lab.reserve(first)
	run := lab.run(lab.s, first)
	if run.SnapshotID != "" || !strings.Contains(run.SnapshotError, "not confirmed") || len(lab.backupPoints()) != 0 {
		t.Fatalf("unresolved run = %+v", run)
	}
	// Only an unconfirmed drive needs the short bound; a settling one must not race it on a slow runner.
	settled, backupSnapshotResolveLimit = true, time.Minute
	settledAt := len(lab.calls)
	second := lab.admit(lab.s, "run-b")
	lab.reserve(second)
	run = lab.run(lab.s, second)
	got := lab.backupPoints()
	if run.SnapshotID != protocol.BackupSnapshotID("run-b") || len(got) != 1 || got[0].OriginID != "run-b" {
		t.Fatalf("run %+v points %+v", run, got)
	}
	// The earlier create must settle under its original order before the new run prunes it.
	redriven := false
	for _, call := range lab.calls[settledAt:] {
		redriven = redriven || call.op == protocol.BackupSnapshotID("run-a") && call.order == lab.s.State.Journal["run-a"].Order+1
	}
	if !redriven {
		t.Fatalf("calls = %+v", lab.calls)
	}
	third := lab.admit(lab.s, "run-c")
	lab.reserve(third)
	lab.run(lab.s, third)
	if got := lab.backupPoints(); len(got) != 1 || got[0].OriginID != "run-c" {
		t.Fatalf("backup snapshots after the third run: %+v", got)
	}
}

// Without a journal entry or a reserved order span, skip the snapshot and record why.
func TestBackupAdmittedWithoutOrderSpanTakesNoSnapshot(t *testing.T) {
	lab := newMasterStepLab(t)
	cmd := lab.admit(lab.s, "run-old")
	entry := lab.s.State.Journal[cmd.OperationID]
	entry.OrderSpan = 0
	lab.s.State.Journal[cmd.OperationID] = entry
	lab.reserve(cmd)
	run := lab.run(lab.s, cmd)
	if run.SnapshotID != "" || !strings.Contains(run.SnapshotError, "reserve") || len(lab.calls) != 0 {
		t.Fatalf("run = %+v calls %+v", run, lab.calls)
	}
}

func TestBackupSnapshotNamesAreUniquePerVM(t *testing.T) {
	previous := snapshotNameClock
	t.Cleanup(func() { snapshotNameClock = previous })
	snapshotNameClock = func() time.Time { return time.Date(2026, 10, 21, 3, 4, 5, 0, time.UTC) }
	first := uniqueSnapshotName("Backup ", nil)
	if first != "Backup 2026-10-21 03:04:05 UTC" {
		t.Fatalf("name = %q", first)
	}
	second := uniqueSnapshotName("Backup ", []protocol.ClusterVMSnapshot{{Name: first}})
	if second != first+" (2)" {
		t.Fatalf("second name = %q", second)
	}
	if plain := uniqueSnapshotName("", nil); plain != "2026-10-21 03:04:05 UTC" {
		t.Fatalf("unprefixed name = %q", plain)
	}
	if protocol.ValidSnapshotOperationID(second) {
		t.Fatal("a name is not an operation ID")
	}
}

func TestBackupOriginIsNeverAdmittedAsACommand(t *testing.T) {
	cmd := protocol.Command{OperationID: "x", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{Name: "n", Origin: protocol.SnapshotOriginBackup, OriginID: "run-1"}}
	if validSnapshotAdmissionRequest(&cmd) {
		t.Fatal("a snapshot-create with origin backup was admitted")
	}
	cmd.Snapshot.Origin, cmd.Snapshot.OriginID = "", ""
	if !validSnapshotAdmissionRequest(&cmd) {
		t.Fatal("a manual create was refused")
	}
}

// A member's run: the member reserves it and holds the journal, the run record and the step; the
// catalog is the master's, read and changed over the peer channel. The member reports the run with
// its inventory and the master's history takes its snapshot record.
func TestMemberOwnedBackupRunSnapshotReachesTheMastersRun(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	seedFlowRepository(t, master)
	vm := *clusterVMTestSpec(schedVM1, member.State.HostID)
	vms := clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "running", Epoch: 1, Spec: vm}}}
	for _, s := range []*Store{master, member} {
		if err := saveClusterVMs(s, vms); err != nil {
			t.Fatal(err)
		}
	}
	pushReplicas(t, master)
	sim := newStepLab(t, master)
	sim.vm = vm
	cmd := protocol.Command{OperationID: "run-member", Kind: protocol.BackupKindBackupNow, VM: &vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	if err := ensureBackupRunReserved(member, cmd); err != nil {
		t.Fatal(err)
	}
	if err := applyResponse(member, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	if member.State.Journal[cmd.OperationID].OrderSpan != backupSnapshotStepOrders {
		t.Fatal("the member's journal entry has no order span")
	}
	takeBackupSnapshot(context.Background(), member, sim.engine, cmd, vm)
	got, err := loadClusterBackupRun(member, cmd.OperationID)
	if err != nil || got.HostID != member.State.HostID || got.SnapshotID != protocol.BackupSnapshotID("run-member") || got.SnapshotError != "" {
		t.Fatalf("member run = %+v, %v", got, err)
	}
	if points := sim.backupPoints(); len(points) != 1 || points[0].OriginID != "run-member" {
		t.Fatalf("the master's catalog = %+v", points)
	}
	if len(sim.calls) != 1 || sim.calls[0].order != member.State.Journal[cmd.OperationID].Order+1 {
		t.Fatalf("calls = %+v", sim.calls)
	}
	// The member settles its run as failed (the capture failed): the snapshot record survives that,
	// and the master's history takes it from the member's report.
	failed := got
	failed.Status, failed.Stage, failed.Error = "failed", "failed", "capture failed"
	failed.SnapshotID, failed.SnapshotName, failed.SnapshotError = "", "", ""
	if err := SettleClusterBackupRun(member, failed, nil); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	reported := unreportedBackupRuns(member, membership)
	if len(reported) != 1 || reported[0].SnapshotID != got.SnapshotID || reported[0].SnapshotName != got.SnapshotName {
		t.Fatalf("settlement dropped the snapshot record from the report: %+v", reported)
	}
	recordHostBackupRuns(master, membership, member.State.HostID, reported)
	settledMaster, err := loadClusterBackupRun(master, cmd.OperationID)
	if err != nil || settledMaster.Status != "failed" || settledMaster.HostID != member.State.HostID ||
		settledMaster.SnapshotID != got.SnapshotID || settledMaster.SnapshotName != got.SnapshotName {
		t.Fatalf("the master's run = %+v, %v", settledMaster, err)
	}
}

func TestBackupSnapshotStepJournalSurvivesAndIsBounded(t *testing.T) {
	s := testStore(t)
	step := backupSnapshotStep{RunID: "run-1", VMID: schedVM1, Mode: protocol.BackupCaptureStopped, Ops: []backupSnapshotOp{{Kind: "snapshot-create", OperationID: protocol.BackupSnapshotID("run-1"), Order: 5, SnapshotID: protocol.BackupSnapshotID("run-1"), Name: "n"}}}
	if err := saveBackupSnapshotStep(s, step); err != nil {
		t.Fatal(err)
	}
	got, err := loadBackupSnapshotStep(s, "run-1")
	if err != nil || got.Ops[0].Order != 5 {
		t.Fatalf("step = %+v, %v", got, err)
	}
	if err := os.WriteFile(backupSnapshotStepPath(s, "run-2"), []byte(`{"run_id":"other","ops":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadBackupSnapshotStep(s, "run-2"); err == nil {
		t.Fatal("a journal of another run was accepted")
	}
}

// endToEndBackup runs executeBackupNow for a stopped VM on a filesystem repository with the
// engine's snapshot drive simulated and virsh replaced by a script.
func endToEndBackup(t *testing.T, setup func(*stepLab)) (*stepLab, protocol.Command, protocol.Result) {
	t.Helper()
	lab, cmd := endToEndFixture(t, setup)
	result, err := executeBackupNow(context.Background(), lab.s, cmd, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return lab, cmd, result
}

func endToEndFixture(t *testing.T, setup func(*stepLab)) (*stepLab, protocol.Command) {
	t.Helper()
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	vm := clusterVMTestSpec(schedVM1, s.State.HostID)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Epoch: 1, Spec: *vm}}}); err != nil {
		t.Fatal(err)
	}
	stoppedBackupSource(t, s, vm)
	lab := newStepLab(t, s)
	if setup != nil {
		setup(lab)
	}
	return lab, lab.admit(s, "backup-snap-e2e")
}

func TestBackupRunSnapshotBesideTheCapture(t *testing.T) {
	t.Run("taken", func(t *testing.T) {
		lab, cmd, result := endToEndBackup(t, nil)
		run, err := loadClusterBackupRun(lab.s, cmd.OperationID)
		if result.Status != "succeeded" || err != nil || run.Status != "succeeded" || run.SnapshotID != protocol.BackupSnapshotID(cmd.OperationID) || run.SnapshotError != "" || len(lab.backupPoints()) != 1 {
			t.Fatalf("result %+v run %+v err %v", result, run, err)
		}
	})
	t.Run("refused", func(t *testing.T) {
		lab, cmd, result := endToEndBackup(t, func(l *stepLab) { l.room = "the shared volume group has 0 GiB free, but the snapshot needs 4 GiB" })
		run, err := loadClusterBackupRun(lab.s, cmd.OperationID)
		if result.Status != "failed" || err != nil || run.Status != "failed" || !strings.Contains(result.Error, "0 GiB free") || run.SnapshotID != "" || !strings.Contains(run.SnapshotError, "0 GiB free") || len(lab.backupPoints()) != 0 {
			t.Fatalf("result %+v run %+v err %v", result, run, err)
		}
		if _, err := refreshedPoint(context.Background(), lab.s, "repo-1", runPoint(t, lab.s, cmd.OperationID)); err == nil {
			t.Fatal("published without a snapshot")
		}
	})
	t.Run("capture fails after the snapshot", func(t *testing.T) {
		lab, cmd, result := endToEndBackup(t, func(*stepLab) { backupStubTool(t, "qemu-img", "exit 1") })
		run, err := loadClusterBackupRun(lab.s, cmd.OperationID)
		if result.Status != "failed" || err != nil || run.Status != "failed" || run.SnapshotID != protocol.BackupSnapshotID(cmd.OperationID) || len(lab.backupPoints()) != 1 {
			t.Fatalf("result %+v run %+v err %v points %+v", result, run, err, lab.backupPoints())
		}
	})
}

// Core stopping during the step leaves the run pending, not settled, so the restarted Core runs it
// again under the same step journal: one snapshot, and the backup then completes.
func TestBackupRunInterruptedAfterItsSnapshotResumesWithoutASecondOne(t *testing.T) {
	lab, cmd := endToEndFixture(t, nil)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	inner := backupSnapshotDrive
	backupSnapshotDrive = func(c context.Context, s *Store, e *vmhost.ManagedEngine, command protocol.Command, order uint64) (protocol.Result, error) {
		result, err := inner(c, s, e, command, order)
		stop() // Core is stopped just after the snapshot settled
		return result, err
	}
	result, err := executeBackupNow(ctx, lab.s, cmd, time.Now().UTC())
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("interrupted step result = %+v, %v", result, err)
	}
	run, err := loadClusterBackupRun(lab.s, cmd.OperationID)
	if err != nil || run.Status != "pending" || run.Stage != "reserved" {
		t.Fatalf("the interrupted run was settled: %+v, %v", run, err)
	}
	backupSnapshotDrive = inner
	result, err = executeBackupNow(context.Background(), &Store{dir: lab.s.dir, State: copyState(lab.s.State)}, cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("resumed run = %+v, %v", result, err)
	}
	if lab.creates() != 1 || len(lab.backupPoints()) != 1 {
		t.Fatalf("creates %d, backup snapshots %+v", lab.creates(), lab.backupPoints())
	}
	if run, err = loadClusterBackupRun(lab.s, cmd.OperationID); err != nil || run.SnapshotID != protocol.BackupSnapshotID(cmd.OperationID) || run.Status != "succeeded" {
		t.Fatalf("resumed run record = %+v, %v", run, err)
	}
}

// A policy Run now is a backup too: whether Core journals it as a backup straight away or a Controller
// journaled it as the run-now command first and Core then turned it into the backup, it keeps the
// orders the snapshot step uses, and the step takes its snapshot.
func TestPolicyRunNowTakesItsBackupSnapshot(t *testing.T) {
	for _, name := range []string{"core-accepted", "controller-journaled"} {
		t.Run(name, func(t *testing.T) {
			lab := newMasterStepLab(t)
			policy := testPolicy()
			policy.VMIDs = []string{schedVM1}
			if err := saveClusterBackupPolicies(lab.s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
				t.Fatal(err)
			}
			cmd := protocol.Command{OperationID: "run-now-snap", Kind: protocol.BackupKindPolicyRunNow,
				BackupPolicy: &protocol.BackupPolicy{ID: policy.ID}, VM: &protocol.VMCreateSpec{ID: schedVM1}}
			if name == "controller-journaled" {
				if err := applyResponse(lab.s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
					t.Fatal(err)
				}
				other := protocol.Command{OperationID: "other-op", Kind: "snapshot-create", VM: &lab.vm, Snapshot: &protocol.VMSnapshotRequest{Name: "x"}}
				if err := applyResponse(lab.s, protocol.ReportResponse{Commands: []protocol.Command{other}}); err != nil {
					t.Fatal(err)
				}
			}
			if response := acceptBackupRequest(context.Background(), lab.s, BackupRequest{Command: &cmd}); response.Err != nil {
				t.Fatal(response.Err)
			}
			entry := lab.s.State.Journal[cmd.OperationID]
			if entry.Command == nil || entry.Command.Kind != protocol.BackupKindBackupNow || entry.OrderSpan != backupSnapshotStepOrders {
				t.Fatalf("journal entry = %+v", entry)
			}
			for id, other := range lab.s.State.Journal {
				if id != cmd.OperationID && other.Order >= entry.Order && other.Order <= entry.Order+entry.OrderSpan {
					t.Fatalf("%s has order %d inside the run's span %d..%d", id, other.Order, entry.Order, entry.Order+entry.OrderSpan)
				}
			}
			backup := *entry.Command
			run := lab.run(lab.s, backup)
			if run.SnapshotID != protocol.BackupSnapshotID(cmd.OperationID) || run.SnapshotError != "" || len(lab.backupPoints()) != 1 {
				t.Fatalf("run = %+v", run)
			}
		})
	}
}

func (l *stepLab) seedEarlierBackupPoint(id string) {
	l.t.Helper()
	point := scheduledPoint(id, schedVM1, "", time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC))
	point.Name, point.Origin, point.OriginID = "Backup earlier", protocol.SnapshotOriginBackup, "run-0"
	l.seedPoints(point)
}

func TestHungBackupSnapshotCreateFailsTheBackup(t *testing.T) {
	lab, cmd := endToEndFixture(t, nil)
	backupSnapshotResolveLimit = 50 * time.Millisecond
	lab.respond = func(protocol.Command) (protocol.Result, bool) { return protocol.Result{}, false }
	backupSnapshotDrive = func(ctx context.Context, s *Store, e *vmhost.ManagedEngine, c protocol.Command, order uint64) (protocol.Result, error) {
		<-ctx.Done() // a hung libvirt call, ended only by the step's own bound
		return protocol.Result{}, ctx.Err()
	}
	result, err := executeBackupNow(context.Background(), lab.s, cmd, time.Now().UTC())
	run, loadErr := loadClusterBackupRun(lab.s, cmd.OperationID)
	if err != nil || result.Status != "failed" || loadErr != nil || run.Status != "failed" || run.SnapshotID != "" || !strings.Contains(run.SnapshotError, "not confirmed") {
		t.Fatalf("result %+v run %+v err %v %v", result, run, err, loadErr)
	}
}

// Retention runs after the capture, and a delete that never returns neither holds the capture nor
// fails the backup: the run succeeds with the new snapshot and a warning, and the earlier snapshot stays.
func TestHungBackupSnapshotDeleteRunsAfterTheCaptureAndDoesNotFailTheBackup(t *testing.T) {
	log := filepath.Join(t.TempDir(), "calls.log")
	lab, cmd := endToEndFixture(t, func(l *stepLab) { l.seedEarlierBackupPoint("bsn-earlier") })
	qemu, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Fatal(err)
	}
	backupStubTool(t, "qemu-img", `echo "$1" >> `+log+`; exec `+qemu+` "$@"`)
	// The bound also covers listing and journaling before the delete starts, so leave a slow runner room.
	backupSnapshotResolveLimit = 5 * time.Second
	inner := backupSnapshotDrive
	capturedBeforeDelete := false
	backupSnapshotDrive = func(ctx context.Context, s *Store, e *vmhost.ManagedEngine, c protocol.Command, order uint64) (protocol.Result, error) {
		if c.Kind == "snapshot-delete" {
			raw, _ := os.ReadFile(log)
			capturedBeforeDelete = strings.Contains(string(raw), "check") // the capture's last step
			<-ctx.Done()
			return protocol.Result{}, ctx.Err()
		}
		return inner(ctx, s, e, c, order)
	}
	result, err := executeBackupNow(context.Background(), lab.s, cmd, time.Now().UTC())
	run, loadErr := loadClusterBackupRun(lab.s, cmd.OperationID)
	if err != nil || result.Status != "succeeded" || loadErr != nil || run.Status != "succeeded" || run.SnapshotID != protocol.BackupSnapshotID(cmd.OperationID) ||
		!strings.Contains(run.SnapshotError, "Backup earlier") {
		t.Fatalf("result %+v run %+v err %v %v", result, run, err, loadErr)
	}
	if !capturedBeforeDelete {
		t.Fatal("the retention delete ran before the capture")
	}
	if got := lab.backupPoints(); len(got) != 2 {
		t.Fatalf("backup snapshots = %+v", got)
	}
	// The next backup of the VM finishes it. Its deletes settle, so they must not race the short
	// bound on a slow runner.
	lab.respond = nil
	backupSnapshotDrive, backupSnapshotResolveLimit = inner, time.Minute
	next := lab.admit(lab.s, "backup-snap-next")
	lab.reserve(next)
	lab.run(lab.s, next)
	if got := lab.backupPoints(); len(got) != 1 || got[0].OriginID != "backup-snap-next" {
		t.Fatalf("after the next backup: %+v", got)
	}
}

func (l *stepLab) seedScheduledPoints(n int) {
	l.t.Helper()
	points := make([]protocol.ClusterVMSnapshot, 0, n)
	for i := range n {
		points = append(points, scheduledPoint("sched-"+strconv.Itoa(i), schedVM1, "pol-1", time.Date(2026, 9, 1, 0, i, 0, 0, time.UTC)))
	}
	l.seedPoints(points...)
}

// A VM whose catalog is full (31 scheduled points and its own backup snapshot) has its earlier backup
// snapshot deleted first, then takes the new one under the next owner order; no other point is touched.
func TestFullCatalogDeletesTheEarlierBackupSnapshotFirst(t *testing.T) {
	lab := newMasterStepLab(t)
	lab.seedScheduledPoints(31)
	lab.seedEarlierBackupPoint("bsn-earlier")
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	run := lab.run(lab.s, cmd)
	entry := lab.s.State.Journal["run-a"]
	if run.SnapshotID != protocol.BackupSnapshotID("run-a") || run.SnapshotError != "" {
		t.Fatalf("run = %+v", run)
	}
	if got := lab.backupPoints(); len(got) != 1 || got[0].OriginID != "run-a" || len(lab.points()) != 32 {
		t.Fatalf("backup snapshots %+v of %d points", got, len(lab.points()))
	}
	if len(lab.calls) != 2 || lab.calls[0].kind != "snapshot-delete" || lab.calls[0].order != entry.Order+1 ||
		lab.calls[1].kind != "snapshot-create" || lab.calls[1].order != entry.Order+2 {
		t.Fatalf("calls = %+v, want the delete (order %d) before the create (order %d)", lab.calls, entry.Order+1, entry.Order+2)
	}
	// The step journal resumes in that order and settles: nothing is driven twice.
	step, err := loadBackupSnapshotStep(lab.s, "run-a")
	if err != nil || !step.Done || len(step.Ops) != 2 || step.createIndex() != 1 {
		t.Fatalf("step = %+v, %v", step, err)
	}
	lab.run(lab.s, cmd)
	if len(lab.calls) != 2 {
		t.Fatalf("the resumed run drove %+v", lab.calls[2:])
	}
}

// A delete that cannot make room means no snapshot is attempted: the run fails, the earlier backup
// snapshot stays, and nothing re-drives a create the run did not take.
func TestFullCatalogWithAFailedMakeRoomDeleteTakesNoSnapshot(t *testing.T) {
	lab := newMasterStepLab(t)
	lab.seedScheduledPoints(31)
	lab.seedEarlierBackupPoint("bsn-earlier")
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		if cmd.Kind == "snapshot-delete" {
			return protocol.Result{Status: "failed", Error: "the live merge was refused"}, true
		}
		return protocol.Result{}, false
	}
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	run := lab.run(lab.s, cmd)
	if run.SnapshotID != "" || !strings.Contains(run.SnapshotError, "to make room") || !strings.Contains(run.SnapshotError, "the live merge was refused") {
		t.Fatalf("run = %+v", run)
	}
	if lab.creates() != 0 || len(lab.backupPoints()) != 1 || len(lab.points()) != 32 {
		t.Fatalf("creates %d, points %+v", lab.creates(), lab.points())
	}
	if _, ok := nextBackupSnapshotLeftover(lab.s, lab.engine, time.Now(), nil); ok {
		t.Fatal("Core would drive a create the run did not take")
	}
}

// A make-room delete the step could not finish never leaves its create to be driven later: the create
// was not attempted, so when the delete settles Core takes no out-of-band snapshot under the old run.
func TestUnresolvedMakeRoomDeleteLeavesNoCreateToRedrive(t *testing.T) {
	lab := newMasterStepLab(t)
	backupSnapshotResolveLimit, snapshotRedriveDelay = 30*time.Millisecond, 5*time.Millisecond
	lab.seedScheduledPoints(31)
	lab.seedEarlierBackupPoint("bsn-earlier")
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		if cmd.Kind == "snapshot-delete" {
			return protocol.Result{Status: "needs_attention", Error: "the cluster master did not confirm"}, true
		}
		return protocol.Result{}, false
	}
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	run := lab.run(lab.s, cmd)
	if run.SnapshotID != "" || !strings.HasPrefix(run.SnapshotError, "no snapshot was taken: ") || !strings.Contains(run.SnapshotError, "to make room") ||
		strings.Contains(run.SnapshotError, "not confirmed") {
		t.Fatalf("run = %+v", run)
	}
	lab.respond = nil // the delete settles later
	backupSnapshotResolveLimit = time.Minute
	if resolveBackupSnapshotLeftovers(context.Background(), lab.s, lab.engine, lab.vm, "run-b") {
		t.Fatal("the leftover is still unresolved")
	}
	if lab.creates() != 0 || len(lab.backupPoints()) != 0 || len(lab.points()) != 31 {
		t.Fatalf("a snapshot was taken outside its run: creates %d, points %+v", lab.creates(), lab.points())
	}
	if after, err := loadClusterBackupRun(lab.s, "run-a"); err != nil || after.SnapshotError != run.SnapshotError {
		t.Fatalf("the refreshed run = %+v, %v; want the warning %q", after, err, run.SnapshotError)
	}
}

// A run's context that ends while a make-room delete is driven (the stall limit) still leaves the
// create not attempted, so the leftover drive that settles the delete takes no snapshot either.
func TestMakeRoomDeleteCutShortByTheRunLeavesNoCreate(t *testing.T) {
	lab := newMasterStepLab(t)
	lab.seedScheduledPoints(31)
	lab.seedEarlierBackupPoint("bsn-earlier")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		if cmd.Kind != "snapshot-delete" {
			return protocol.Result{}, false
		}
		cancel()
		return protocol.Result{Status: "needs_attention", Error: "the cluster master did not confirm"}, true
	}
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	takeBackupSnapshot(ctx, lab.s, lab.engine, cmd, lab.vm)
	step, err := loadBackupSnapshotStep(lab.s, "run-a")
	if err != nil || step.Ops[step.createIndex()].Status != "failed" {
		t.Fatalf("step = %+v, %v", step, err)
	}
	lab.respond = nil
	if resolveBackupSnapshotLeftovers(context.Background(), lab.s, lab.engine, lab.vm, "run-b") {
		t.Fatal("the leftover is still unresolved")
	}
	if lab.creates() != 0 || len(lab.backupPoints()) != 0 {
		t.Fatalf("a snapshot was taken outside its run: creates %d, points %+v", lab.creates(), lab.backupPoints())
	}
}

// A settlement that carries the snapshot fields of a run loaded before the step recorded its point
// (the stall settlement of a resumed run) does not rewind them.
func TestStaleRunSettlementKeepsTheStepsSnapshotRecord(t *testing.T) {
	lab := newMasterStepLab(t)
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	stale, err := loadClusterBackupRun(lab.s, cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	stale.SnapshotError = "the snapshot is not confirmed yet (an earlier attempt)"
	run := lab.run(lab.s, cmd)
	if run.SnapshotID == "" {
		t.Fatalf("run = %+v", run)
	}
	stale.Status, stale.Stage, stale.Error = "needs_attention", "run_deadline", "stalled"
	if err := SettleClusterBackupRun(lab.s, stale, nil); err != nil {
		t.Fatal(err)
	}
	settled, err := loadClusterBackupRun(lab.s, cmd.OperationID)
	if err != nil || settled.Status != "needs_attention" || settled.SnapshotID != run.SnapshotID || settled.SnapshotName != run.SnapshotName || settled.SnapshotError != "" {
		t.Fatalf("settled run = %+v, %v", settled, err)
	}
}

// Re-drive the live commit to pivot it before returning the make-room failure.
func TestBackupWaitsForTheMakeRoomCommitBeforeTheCapture(t *testing.T) {
	lab := newMasterStepLab(t)
	backupSnapshotResolveLimit, snapshotRedriveDelay = 30*time.Millisecond, 5*time.Millisecond
	lab.seedScheduledPoints(31)
	lab.seedEarlierBackupPoint("bsn-earlier")
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		return protocol.Result{Status: "needs_attention", Error: "the commit is still running"}, cmd.Kind == "snapshot-delete"
	}
	// The fake commit runs for the first observations and is gone at the fourth.
	checks := 0
	backupBlockJobsActive = func(context.Context, *vmhost.ManagedEngine, protocol.VMCreateSpec) (bool, error) {
		checks++
		return checks <= 3, nil
	}
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	takeBackupSnapshot(context.Background(), lab.s, lab.engine, cmd, lab.vm)
	if checks != 4 {
		t.Fatalf("the step returned after %d observations, with the commit running", checks)
	}
	run, err := loadClusterBackupRun(lab.s, "run-a")
	if err != nil || run.SnapshotID != "" || run.SnapshotError == "" || lab.creates() != 0 {
		t.Fatalf("run = %+v, %v, creates %d", run, err, lab.creates())
	}
}

// The wait for a running commit is bounded by the run's own context and never aborts the job.
func TestBackupWaitForACommitEndsWithTheRun(t *testing.T) {
	lab := newMasterStepLab(t)
	backupSnapshotResolveLimit, snapshotRedriveDelay = 30*time.Millisecond, 5*time.Millisecond
	lab.seedScheduledPoints(31)
	lab.seedEarlierBackupPoint("bsn-earlier")
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		return protocol.Result{Status: "needs_attention", Error: "the commit is still running"}, cmd.Kind == "snapshot-delete"
	}
	backupBlockJobsActive = func(context.Context, *vmhost.ManagedEngine, protocol.VMCreateSpec) (bool, error) { return true, nil }
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() { takeBackupSnapshot(ctx, lab.s, lab.engine, cmd, lab.vm); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the wait for the commit outlived the run's context")
	}
}

// A leftover delete of an earlier run that is still unresolved holds a live commit too: the next
// backup waits for the job before it goes on to its capture.
func TestBackupWaitsForALeftoverCommitBeforeTheCapture(t *testing.T) {
	lab := newMasterStepLab(t)
	backupSnapshotResolveLimit, snapshotRedriveDelay = 30*time.Millisecond, 5*time.Millisecond
	lab.seedEarlierBackupPoint("bsn-earlier")
	old := lab.admit(lab.s, "run-old")
	lab.reserve(old)
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		return protocol.Result{Status: "needs_attention", Error: "the commit is still running"}, cmd.Kind == "snapshot-delete"
	}
	if err := saveBackupSnapshotStep(lab.s, backupSnapshotStep{RunID: "run-old", VMID: schedVM1, Mode: protocol.BackupCaptureStopped, Ops: []backupSnapshotOp{
		{Kind: "snapshot-create", OperationID: protocol.BackupSnapshotID("run-old"), Order: 2, SnapshotID: protocol.BackupSnapshotID("run-old"), Status: "succeeded"},
		{Kind: "snapshot-delete", OperationID: protocol.BackupSnapshotPruneID("run-old", "bsn-earlier"), Order: 3, SnapshotID: "bsn-earlier", Status: "needs_attention"},
	}}); err != nil {
		t.Fatal(err)
	}
	checks := 0
	backupBlockJobsActive = func(context.Context, *vmhost.ManagedEngine, protocol.VMCreateSpec) (bool, error) {
		checks++
		return checks <= 3, nil
	}
	next := lab.admit(lab.s, "run-new")
	lab.reserve(next)
	takeBackupSnapshot(context.Background(), lab.s, lab.engine, next, lab.vm)
	if checks != 4 {
		t.Fatalf("the step returned after %d observations, with the leftover commit running", checks)
	}
}

// A delete whose point is gone from the catalog is done only when no journal of this host still
// waits on it: the master removes the point as it settles, and the owner's journal settles after
// the reply, which a lost reply leaves undone. That delete is driven again so the journal settles.
func TestVanishedPointDeleteIsDrivenWhileThisHostJournaledIt(t *testing.T) {
	for _, journaled := range []bool{true, false} {
		t.Run(strconv.FormatBool(journaled), func(t *testing.T) {
			lab := newMasterStepLab(t)
			target := manualPoint("bsn-gone", time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC))
			deleteID := protocol.BackupSnapshotPruneID("run-old", target.ID)
			if err := saveBackupSnapshotStep(lab.s, backupSnapshotStep{RunID: "run-old", VMID: schedVM1, Mode: protocol.BackupCaptureStopped, Ops: []backupSnapshotOp{
				{Kind: "snapshot-create", OperationID: protocol.BackupSnapshotID("run-old"), Order: 2, SnapshotID: protocol.BackupSnapshotID("run-old"), Status: "succeeded"},
				{Kind: "snapshot-delete", OperationID: deleteID, Order: 3, SnapshotID: target.ID, Status: "needs_attention"},
			}}); err != nil {
				t.Fatal(err)
			}
			if journaled {
				spec := lab.vm
				cmd := protocol.Command{OperationID: deleteID, Kind: "snapshot-delete", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
				data, err := json.Marshal(map[string]any{
					"command": cmd, "result": protocol.Result{OperationID: deleteID, Status: "pending"},
					"stage": "snapshot-delete-preflight", "recovery_stage": "preflight",
					"snapshot_delete": map[string]any{"target_snapshot_id": target.ID, "created_at": target.CreatedAt},
				})
				if err != nil {
					t.Fatal(err)
				}
				dir := filepath.Join(lab.s.dir, vmhost.JournalDir)
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, deleteID+".json"), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if resolveBackupSnapshotLeftovers(context.Background(), lab.s, lab.engine, lab.vm, "run-new") {
				t.Fatal("the leftover is still unresolved")
			}
			deletes := 0
			for _, call := range lab.calls {
				if call.kind == "snapshot-delete" && call.op == deleteID {
					deletes++
				}
			}
			if want := map[bool]int{true: 1, false: 0}[journaled]; deletes != want {
				t.Fatalf("delete drives = %d, want %d (calls %+v)", deletes, want, lab.calls)
			}
		})
	}
}

// A full catalog with no backup snapshot of its own is still refused before any effect.
func TestFullCatalogWithoutABackupSnapshotIsRefused(t *testing.T) {
	lab := newMasterStepLab(t)
	lab.seedScheduledPoints(32)
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	run := lab.run(lab.s, cmd)
	if run.SnapshotID != "" || !strings.Contains(run.SnapshotError, "32 snapshots") || len(lab.calls) != 0 {
		t.Fatalf("run = %+v calls %+v", run, lab.calls)
	}
}

func TestBackupClosesReaderBeforePruning(t *testing.T) {
	lab, cmd := endToEndFixture(t, func(l *stepLab) { l.seedEarlierBackupPoint("bsn-earlier") })
	old := openBackupSnapshot
	closed, pruned := false, false
	openBackupSnapshot = func(e *vmhost.ManagedEngine, ctx context.Context, id, run, mode, dir string) (vmhost.BackupSnapshot, error) {
		snap, err := old(e, ctx, id, run, mode, dir)
		snap.Close = func() { closed = true }
		return snap, err
	}
	lab.respond = func(c protocol.Command) (protocol.Result, bool) {
		if c.Kind == "snapshot-delete" {
			if !closed {
				t.Fatal("started a merge with an open reader")
			}
			pruned = true
		}
		return protocol.Result{}, false
	}
	result, err := executeBackupNow(t.Context(), lab.s, cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" || !pruned {
		t.Fatalf("result %+v err %v pruned %v", result, err, pruned)
	}
}

func TestUnresolvedBackupSnapshotLeftoverIsDrivenWithoutABackup(t *testing.T) {
	lab := newMasterStepLab(t)
	disk := filepath.Join(t.TempDir(), "source.qcow2")
	if err := os.WriteFile(disk, []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	writeSnapshotTestVMJournalWithDisk(t, lab.s, &lab.vm, disk)
	backupSnapshotResolveLimit, snapshotRedriveDelay = 30*time.Millisecond, 5*time.Millisecond
	settled := false
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		if !settled {
			return protocol.Result{Status: "needs_attention", Error: "the cluster master did not confirm"}, true
		}
		return protocol.Result{}, false
	}
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	run := lab.run(lab.s, cmd)
	if run.SnapshotID != "" || !strings.Contains(run.SnapshotError, "not confirmed") || len(lab.backupPoints()) != 0 {
		t.Fatalf("unresolved run = %+v", run)
	}
	now := time.Now()
	if _, ok := nextBackupSnapshotLeftover(lab.s, lab.engine, now, nil); ok {
		t.Fatal("a VM whose backup is still unsettled in the journal was driven")
	}
	entry := lab.s.State.Journal["run-a"]
	entry.Status = "succeeded" // the run ended; only its snapshot operation is unresolved
	lab.s.State.Journal["run-a"] = entry
	if _, ok := nextBackupSnapshotLeftover(lab.s, lab.engine, now, map[string]time.Time{schedVM1: now.Add(time.Minute)}); ok {
		t.Fatal("a VM was driven before its retry time")
	}
	other := lab.s.State.Journal["run-a"]
	other.Command = &protocol.Command{OperationID: "snap-x", Kind: "snapshot-create", VM: &lab.vm, Snapshot: &protocol.VMSnapshotRequest{Name: "x"}}
	other.Status = "pending"
	lab.s.State.Journal["snap-x"] = other
	if _, ok := nextBackupSnapshotLeftover(lab.s, lab.engine, now, nil); ok {
		t.Fatal("a VM with a queued snapshot was driven")
	}
	delete(lab.s.State.Journal, "snap-x")
	settled, backupSnapshotResolveLimit = true, time.Minute
	vm, ok := nextBackupSnapshotLeftover(lab.s, lab.engine, now, nil)
	if !ok || vm.ID != schedVM1 {
		t.Fatalf("leftover VM = %+v, %v", vm, ok)
	}
	before := len(lab.calls)
	if resolveBackupSnapshotLeftovers(context.Background(), lab.s, lab.engine, vm, "") {
		t.Fatal("the leftover is still unresolved")
	}
	if len(lab.calls) != before+1 || lab.calls[before].op != protocol.BackupSnapshotID("run-a") || lab.calls[before].order != entry.Order+1 {
		t.Fatalf("calls = %+v", lab.calls[before:])
	}
	if got := lab.backupPoints(); len(got) != 1 || got[0].OriginID != "run-a" {
		t.Fatalf("backup snapshots = %+v", got)
	}
	run, err := loadClusterBackupRun(lab.s, "run-a")
	if err != nil || run.SnapshotID != protocol.BackupSnapshotID("run-a") || run.SnapshotError != "" {
		t.Fatalf("run after the redrive = %+v, %v", run, err)
	}
	if _, ok := nextBackupSnapshotLeftover(lab.s, lab.engine, now, nil); ok {
		t.Fatal("a resolved leftover is selected again")
	}
}

// Run drives the leftover on its tick, in the snapshot slot, with no backup of the VM queued.
func TestRunDrivesAnUnresolvedBackupSnapshotWithoutABackup(t *testing.T) {
	lab := newMasterStepLab(t)
	disk := filepath.Join(t.TempDir(), "source.qcow2")
	if err := os.WriteFile(disk, []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	writeSnapshotTestVMJournalWithDisk(t, lab.s, &lab.vm, disk)
	backupSnapshotResolveLimit, snapshotRedriveDelay = 30*time.Millisecond, 5*time.Millisecond
	settled := false
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		if !settled {
			return protocol.Result{Status: "needs_attention", Error: "the cluster master did not confirm"}, true
		}
		return protocol.Result{}, false
	}
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	lab.run(lab.s, cmd)
	entry := lab.s.State.Journal["run-a"]
	entry.Status = "succeeded"
	lab.s.State.Journal["run-a"] = entry
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	lab.s.State.Controller, lab.s.State.TrustPEM = identity.Controller, identity.TrustPEM
	lab.s.State.CertificatePEM, lab.s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := lab.s.Save(); err != nil {
		t.Fatal(err)
	}
	settled, backupSnapshotResolveLimit = true, time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := Run(ctx, lab.s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if got := lab.backupPoints(); len(got) != 1 || got[0].OriginID != "run-a" {
		t.Fatalf("Core did not drive the leftover on its own: backup snapshots %+v, calls %+v", got, lab.calls)
	}
}

// Core's tick drives an unresolved leftover once and gives the snapshot slot back: a VM whose
// reservation the master keeps refusing must not hold every other backup and restore behind it
// for the resolve limit. A backup of the VM itself still waits for its leftover.
func TestTickDrivesAnUnresolvedBackupSnapshotLeftoverOnce(t *testing.T) {
	lab := newMasterStepLab(t)
	disk := filepath.Join(t.TempDir(), "source.qcow2")
	if err := os.WriteFile(disk, []byte("source"), 0600); err != nil {
		t.Fatal(err)
	}
	writeSnapshotTestVMJournalWithDisk(t, lab.s, &lab.vm, disk)
	backupSnapshotResolveLimit, snapshotRedriveDelay = 30*time.Millisecond, 5*time.Millisecond
	lab.respond = func(cmd protocol.Command) (protocol.Result, bool) {
		return protocol.Result{Status: "needs_attention", Error: "the cluster master did not confirm"}, true
	}
	cmd := lab.admit(lab.s, "run-a")
	lab.reserve(cmd)
	lab.run(lab.s, cmd)
	entry := lab.s.State.Journal["run-a"]
	entry.Status = "succeeded"
	lab.s.State.Journal["run-a"] = entry

	backupSnapshotResolveLimit = 2 * time.Second
	before, began := len(lab.calls), time.Now()
	if !resolveBackupSnapshotLeftovers(context.Background(), lab.s, lab.engine, lab.vm, "") {
		t.Fatal("a refused leftover was reported resolved")
	}
	if drives := len(lab.calls) - before; drives != 1 || time.Since(began) >= backupSnapshotResolveLimit {
		t.Fatalf("the tick drove the leftover %d times over %v, holding the snapshot slot", drives, time.Since(began))
	}
	backupSnapshotResolveLimit = 500 * time.Millisecond
	before = len(lab.calls)
	if !resolveBackupSnapshotLeftovers(context.Background(), lab.s, lab.engine, lab.vm, "run-b") || len(lab.calls)-before < 2 {
		t.Fatalf("a backup of the VM drove its leftover %d times before giving up", len(lab.calls)-before)
	}
}

func TestBackupLowSpaceCancelsOnlyTransfer(t *testing.T) {
	const disk = "/images/active.qcow2"
	low := func(string) (uint64, error) { return 1 << 30, nil }
	if err := checkBackupDiskRoom(disk, low); err == nil {
		t.Fatal("low space admitted")
	}
	if err := checkBackupDiskRoom("/dev/vg/volume", low); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := watchBackupDiskRoom(t.Context(), []string{disk}, time.Millisecond, low)
	defer cancel(nil)
	select {
	case <-ctx.Done():
		if !strings.Contains(context.Cause(ctx).Error(), "1 GiB") || t.Context().Err() != nil {
			t.Fatal(context.Cause(ctx))
		}
	case <-time.After(time.Second):
		t.Fatal("transfer did not stop")
	}
}
