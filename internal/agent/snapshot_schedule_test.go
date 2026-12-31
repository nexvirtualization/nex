// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	schedVM1 = "11111111-1111-4111-8111-111111111111"
	schedVM2 = "22222222-2222-4222-8222-222222222222"
)

func schedClock(t *testing.T, now time.Time) {
	t.Helper()
	previous := snapshotPolicyClock
	snapshotPolicyClock = func() time.Time { return now }
	t.Cleanup(func() { snapshotPolicyClock = previous })
}

func testSnapshotPolicy(id string, keep int, vmIDs ...string) protocol.SnapshotPolicy {
	return protocol.SnapshotPolicy{
		ID: id, Name: "Nightly " + id, Enabled: true, TimeZone: "UTC", Revision: 1, Keep: keep, VMIDs: vmIDs,
		Rule: protocol.BackupScheduleRule{Frequency: protocol.BackupScheduleDaily, Hour: 3},
	}
}

// snapshotScheduleMaster is a cluster master whose cluster VMs are owned by this host.
func snapshotScheduleMaster(t *testing.T) *Store {
	t.Helper()
	s := seedBackupMaster(t)
	vms := map[string]clusterVMRecord{}
	for _, id := range []string{schedVM1, schedVM2} {
		vm := clusterVMTestSpec(id, "host-a")
		if id == schedVM1 {
			writeSnapshotTestVMJournal(t, s, vm) // the test journal is one fixed operation, so one VM
		}
		vms[id] = clusterVMRecord{ClusterID: vm.ClusterID, VMID: id, HostID: "host-a", State: "stopped", Epoch: 1, Spec: *vm}
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: vms}); err != nil {
		t.Fatal(err)
	}
	return s
}

func scheduleDay(day, hour, minute, second int) time.Time {
	return time.Date(2026, 10, day, hour, minute, second, 0, time.UTC)
}

func scheduledPoint(id, vmID, policyID string, at time.Time) protocol.ClusterVMSnapshot {
	origin := ""
	if policyID != "" {
		origin = protocol.SnapshotOriginSchedule
	}
	return protocol.ClusterVMSnapshot{
		ID: id, VMID: vmID, Name: at.Format("2006-01-02 15:04:05") + " UTC", CreatedAt: at,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
		Capture: protocol.SnapshotCaptureStopped, Origin: origin, OriginID: policyID,
	}
}

func mustPolicy(t *testing.T, s *Store, id string) protocol.SnapshotPolicy {
	t.Helper()
	state, err := loadClusterSnapshotPolicies(s)
	if err != nil || state.Policies[id].ID != id {
		t.Fatalf("policy %s: %v", id, err)
	}
	return state.Policies[id]
}

// A due slot is taken by Core alone, with no Controller: the owner admits one create keyed by
// policy, VM and slot, marked as the schedule's, and a second pass for the slot adds nothing.
func TestScheduledSnapshotRunsWithoutControllerAndNeverTwicePerSlot(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 59, 0))
	saved, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 3, schedVM1))
	if err != nil || !saved.NextDispatchAt.Equal(scheduleDay(21, 3, 0, 0)) {
		t.Fatalf("saved = %+v, %v", saved, err)
	}
	if remote, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 2, 59, 30)); err != nil || len(remote) != 0 || len(s.State.Journal) != 0 {
		t.Fatalf("a tick before the slot did work: %v %v %v", remote, err, s.State.Journal)
	}
	slot := scheduleDay(21, 3, 0, 0)
	opID := protocol.SnapshotOccurrenceID("pol-a", schedVM1, slot)
	for range 2 {
		if remote, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 3, 0, 5)); err != nil || len(remote) != 0 {
			t.Fatalf("tick: %v %v", remote, err)
		}
	}
	entry, ok := s.State.Journal[opID]
	if !ok || len(s.State.Journal) != 1 || entry.Command == nil || entry.Command.Kind != "snapshot-create" ||
		entry.Command.Snapshot.Origin != protocol.SnapshotOriginSchedule || entry.Command.Snapshot.OriginID != "pol-a" || entry.Command.Snapshot.Name != "" {
		t.Fatalf("journal = %+v", s.State.Journal)
	}
	policy := mustPolicy(t, s, "pol-a")
	if !policy.LastDispatchAt.Equal(slot) || !policy.NextDispatchAt.Equal(scheduleDay(22, 3, 0, 0)) ||
		len(policy.Runs) != 1 || policy.Runs[0].Status != protocol.SnapshotRunDispatched || policy.Runs[0].OperationID != opID {
		t.Fatalf("policy after the slot = %+v", policy)
	}
}

// Occurrences Core slept through are counted, never caught up: one point for the latest slot.
func TestScheduledSnapshotMissedSlotsAreNotCaughtUp(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(14, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 3, schedVM1)); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(18, 3, 0, 10)); err != nil {
		t.Fatal(err)
	}
	policy := mustPolicy(t, s, "pol-a")
	slot := scheduleDay(18, 3, 0, 0)
	if len(s.State.Journal) != 1 || s.State.Journal[protocol.SnapshotOccurrenceID("pol-a", schedVM1, slot)].Command == nil ||
		len(policy.Runs) != 1 || policy.Runs[0].Missed != 4 || !policy.LastDispatchAt.Equal(slot) {
		t.Fatalf("one point for the latest slot expected: journal=%v policy=%+v", s.State.Journal, policy)
	}
}

func TestScheduledSnapshotPausedAndDisabledPoliciesDoNothing(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	disabled := testSnapshotPolicy("pol-off", 2, schedVM1)
	disabled.Enabled = false
	if _, err := UpsertClusterSnapshotPolicy(s, disabled); err != nil {
		t.Fatal(err)
	}
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM2)); err != nil {
		t.Fatal(err)
	}
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-a", true); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 3, 1, 0)); err != nil || len(s.State.Journal) != 0 {
		t.Fatalf("journal = %v, %v", s.State.Journal, err)
	}
	schedClock(t, scheduleDay(21, 3, 30, 0))
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-a", false); err != nil {
		t.Fatal(err)
	}
	if next := mustPolicy(t, s, "pol-a").NextDispatchAt; !next.Equal(scheduleDay(22, 3, 0, 0)) {
		t.Fatalf("resume does not run the slot it slept through: next = %v", next)
	}
}

// ownerSim applies the scheduler's work the way owners and the master catalog would.
func ownerSim(records map[string]clusterVMRecord, work []SnapshotScheduleWork, at time.Time) {
	for _, w := range work {
		record := records[w.VMID]
		switch w.Command.Kind {
		case "snapshot-create":
			record.Snapshots = append(record.Snapshots, scheduledPoint(w.OperationID, w.VMID, w.PolicyID, at))
		case "snapshot-delete":
			kept := record.Snapshots[:0:0]
			for _, snapshot := range record.Snapshots {
				if snapshot.ID != w.Command.Snapshot.SnapshotID {
					kept = append(kept, snapshot)
				}
			}
			record.Snapshots = kept
		}
		records[w.VMID] = record
	}
}

// Retention keeps exactly the policy's newest points; manual points and another policy's
// points are never pruned.
func TestScheduledRetentionKeepsExactlyTheNewestOwnPoints(t *testing.T) {
	old := scheduleDay(1, 1, 0, 0)
	records := map[string]clusterVMRecord{schedVM1: {VMID: schedVM1, HostID: "host-a", Spec: *clusterVMTestSpec(schedVM1, "host-a"), Snapshots: []protocol.ClusterVMSnapshot{
		scheduledPoint("manual-1", schedVM1, "", old),
		scheduledPoint("other-1", schedVM1, "pol-other", old.Add(time.Minute)),
		scheduledPoint("other-2", schedVM1, "pol-other", old.Add(2*time.Minute)),
	}}}
	policy := testSnapshotPolicy("pol-a", 2, schedVM1)
	policy.NextDispatchAt = scheduleDay(10, 3, 0, 0)
	var created []string
	for day := 10; day <= 15; day++ {
		now := scheduleDay(day, 3, 0, 5)
		var work []SnapshotScheduleWork
		var err error
		policy, work, err = planSnapshotPolicy(policy, records, now, nil)
		if err != nil || len(work) != 1 || work[0].Command.Kind != "snapshot-create" || work[0].Command.Snapshot.Origin != protocol.SnapshotOriginSchedule {
			t.Fatalf("day %d: work = %+v, %v", day, work, err)
		}
		created = append(created, work[0].OperationID)
		ownerSim(records, work, now)
		now = now.Add(time.Minute)
		for range 4 { // one delete per pass, until nothing is over the keep count
			var deletes []SnapshotScheduleWork
			policy, deletes, _ = planSnapshotPolicy(policy, records, now, nil)
			for _, w := range deletes {
				if w.Command.Kind != "snapshot-delete" {
					t.Fatalf("day %d: unexpected work %+v", day, w)
				}
			}
			ownerSim(records, deletes, now)
		}
	}
	var own, others []string
	for _, snapshot := range records[schedVM1].Snapshots {
		if snapshot.OriginID == "pol-a" {
			own = append(own, snapshot.ID)
		} else {
			others = append(others, snapshot.ID)
		}
	}
	if len(own) != 2 || own[0] != created[4] || own[1] != created[5] || len(others) != 3 {
		t.Fatalf("own = %v (created %v), others = %v", own, created, others)
	}
	if policy.PruneError != "" || len(policy.Prunes) != 0 {
		t.Fatalf("settled policy keeps prune bookkeeping: %+v", policy)
	}
}

// A retention delete that never finishes is recorded, and the next scheduled run retries it
// under a new operation.
func TestScheduledRetentionFailedPruneIsRecordedAndRetriedNextRun(t *testing.T) {
	records := map[string]clusterVMRecord{schedVM1: {VMID: schedVM1, HostID: "host-a", Spec: *clusterVMTestSpec(schedVM1, "host-a"), Snapshots: []protocol.ClusterVMSnapshot{
		scheduledPoint("old-1", schedVM1, "pol-a", scheduleDay(8, 3, 0, 1)),
		scheduledPoint("old-2", schedVM1, "pol-a", scheduleDay(9, 3, 0, 1)),
	}}}
	policy := testSnapshotPolicy("pol-a", 1, schedVM1)
	policy.NextDispatchAt = scheduleDay(10, 3, 0, 0)
	policy, work, err := planSnapshotPolicy(policy, records, scheduleDay(10, 3, 0, 5), nil)
	if err != nil || len(work) != 1 || work[0].Command.Kind != "snapshot-delete" || work[0].Command.Snapshot.SnapshotID != "old-1" {
		t.Fatalf("a due create at a catalog over the keep count prunes the oldest first: %+v, %v", work, err)
	}
	first := work[0].OperationID
	policy.Prunes = []protocol.SnapshotPolicyPrune{{VMID: schedVM1, SnapshotID: "old-1", OperationID: first, DispatchedAt: scheduleDay(10, 3, 0, 6)}}
	// Within the grace the accepted delete is not sent again.
	policy, work, _ = planSnapshotPolicy(policy, records, scheduleDay(10, 3, 10, 0), nil)
	if len(work) != 1 || work[0].Command.Kind != "snapshot-create" || policy.PruneError != "" {
		t.Fatalf("within grace: %+v %q", work, policy.PruneError)
	}
	// Past the grace the point is still there: recorded, not re-sent in the same slot.
	policy, work, _ = planSnapshotPolicy(policy, records, scheduleDay(10, 4, 0, 0), nil)
	if policy.PruneError == "" || !strings.Contains(policy.PruneError, first) {
		t.Fatalf("prune error = %q", policy.PruneError)
	}
	for _, w := range work {
		if w.Command.Kind == "snapshot-delete" {
			t.Fatalf("same-slot delete re-sent: %+v", w)
		}
	}
	// The next run retries under a new operation ID, and a finished delete clears the error.
	policy, work, _ = planSnapshotPolicy(policy, records, scheduleDay(11, 3, 0, 5), nil)
	var retry string
	for _, w := range work {
		if w.Command.Kind == "snapshot-delete" {
			retry = w.OperationID
		}
	}
	if retry == "" || retry == first {
		t.Fatalf("retry = %q (first %q) work %+v", retry, first, work)
	}
	ownerSim(records, work, scheduleDay(11, 3, 0, 6))
	for range 3 {
		var more []SnapshotScheduleWork
		policy, more, _ = planSnapshotPolicy(policy, records, scheduleDay(11, 3, 5, 0), nil)
		ownerSim(records, more, scheduleDay(11, 3, 5, 0))
	}
	if policy.PruneError != "" || len(snapshotOwnPoints(records[schedVM1], "pol-a")) != 1 {
		t.Fatalf("after the retry: %q, %v", policy.PruneError, records[schedVM1].Snapshots)
	}
}

// A busy owner leaves the run pending and retried with the same operation ID; a slot the owner
// never accepts ends failed and does not block the next one.
func TestScheduledSnapshotBusyOwnerRetriesThenFails(t *testing.T) {
	s := snapshotScheduleMaster(t)
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	record.HostID = "member-9"
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	var sent []string
	var answer error
	previous := snapshotPeerSend
	snapshotPeerSend = func(_ context.Context, _ *Store, w SnapshotScheduleWork) (string, *protocol.Result, error) {
		sent = append(sent, w.OperationID+"@"+w.HostID)
		if answer != nil {
			return "", nil, answer
		}
		return "pending", &protocol.Result{OperationID: w.OperationID, Status: "pending"}, nil
	}
	t.Cleanup(func() { snapshotPeerSend = previous })
	dispatch := func(now time.Time) {
		remote, err := ApplySnapshotScheduleTick(context.Background(), s, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := DispatchSnapshotScheduleWork(context.Background(), s, now, remote); err != nil {
			t.Fatal(err)
		}
	}
	answer = ErrSnapshotConflict
	dispatch(scheduleDay(21, 3, 0, 5))
	if run := mustPolicy(t, s, "pol-a").Runs[0]; run.Status != protocol.SnapshotRunPending || !strings.Contains(run.Error, "busy") {
		t.Fatalf("busy owner: %+v", run)
	}
	dispatch(scheduleDay(21, 3, 1, 0))
	answer = nil
	dispatch(scheduleDay(21, 3, 2, 0))
	slot := protocol.SnapshotOccurrenceID("pol-a", schedVM1, scheduleDay(21, 3, 0, 0))
	if len(sent) != 3 || sent[0] != slot+"@member-9" || sent[1] != sent[0] || sent[2] != sent[0] {
		t.Fatalf("every retry carries the same operation: %v", sent)
	}
	if run := mustPolicy(t, s, "pol-a").Runs[0]; run.Status != protocol.SnapshotRunDispatched || run.Error != "" {
		t.Fatalf("accepted run: %+v", run)
	}
	dispatch(scheduleDay(21, 3, 3, 0))
	if len(sent) != 3 {
		t.Fatalf("an accepted run was sent again: %v", sent)
	}
	// The point appears in the catalog: the run is taken.
	state = mustLoadClusterVMs(t, s)
	record = state.VMs[schedVM1]
	record.Snapshots = append(record.Snapshots, scheduledPoint(slot, schedVM1, "pol-a", scheduleDay(21, 3, 0, 9)))
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	dispatch(scheduleDay(21, 3, 4, 0))
	if run := mustPolicy(t, s, "pol-a").Runs[0]; run.Status != protocol.SnapshotRunTaken {
		t.Fatalf("run with its point in the catalog: %+v", run)
	}
	// A slot the owner never accepts fails at the grace and the next day starts clean.
	answer = ErrSnapshotUnavailable
	dispatch(scheduleDay(22, 3, 0, 5))
	dispatch(scheduleDay(22, 3, 20, 0))
	if run := mustPolicy(t, s, "pol-a").Runs[0]; run.Status != protocol.SnapshotRunFailed || run.Error == "" {
		t.Fatalf("unaccepted slot: %+v", run)
	}
	answer = nil
	dispatch(scheduleDay(23, 3, 0, 5))
	if run := mustPolicy(t, s, "pol-a").Runs[0]; run.Status != protocol.SnapshotRunDispatched || !run.Slot.Equal(scheduleDay(23, 3, 0, 0)) {
		t.Fatalf("next day: %+v", run)
	}
}

func TestSnapshotPolicyRefusals(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	var refusal backupRefusal
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 32, schedVM1)); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("keep 32: %v", err)
	}
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 0, schedVM1)); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("keep 0: %v", err)
	}
	bad := testSnapshotPolicy("pol-a", 2, schedVM1)
	bad.TimeZone = "Not/AZone"
	if _, err := UpsertClusterSnapshotPolicy(s, bad); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("time zone: %v", err)
	}
	bad = testSnapshotPolicy("pol-a", 2, schedVM1)
	bad.Rule.Hour = 24
	if _, err := UpsertClusterSnapshotPolicy(s, bad); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("rule: %v", err)
	}
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, "33333333-3333-4333-8333-333333333333")); !errors.As(err, &refusal) {
		t.Fatalf("unknown VM: %v", err)
	}
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	stale := testSnapshotPolicy("pol-a", 3, schedVM1)
	if _, err := UpsertClusterSnapshotPolicy(s, stale); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("update without revision: %v", err)
	}
	current := uint64(7)
	stale.ExpectedRevision = &current
	if _, err := UpsertClusterSnapshotPolicy(s, stale); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("update with a stale revision: %v", err)
	}
	current = 1
	if updated, err := UpsertClusterSnapshotPolicy(s, stale); err != nil || updated.Revision != 2 || updated.Keep != 3 {
		t.Fatalf("update: %+v, %v", updated, err)
	}
	if _, err := SetClusterSnapshotPolicyPaused(s, "missing", true); !errors.Is(err, ErrSnapshotPolicyNotFound) {
		t.Fatalf("pause of a missing policy: %v", err)
	}
	if err := DeleteClusterSnapshotPolicy(s, protocol.DeleteSnapshotPolicyRequest{PolicyID: "pol-a", Confirmation: "wrong"}); !errors.As(err, &refusal) {
		t.Fatalf("delete without the name: %v", err)
	}
	if err := DeleteClusterSnapshotPolicy(s, protocol.DeleteSnapshotPolicyRequest{PolicyID: "pol-a", Confirmation: "Nightly pol-a"}); err != nil {
		t.Fatal(err)
	}
	if policies, err := ListClusterSnapshotPolicies(s); err != nil || len(policies) != 0 {
		t.Fatalf("policies after delete: %v %v", policies, err)
	}
}

// sharedLVMTestStorage applies shared LVM storage repo-1 on the master with this much observed free space.
func sharedLVMTestStorage(t *testing.T, s *Store, availableGiB uint64) {
	t.Helper()
	available := availableGiB << 30
	const vg = "nex_0123456789abcdef0123456789abcdef"
	writeAppliedClusterStorage(t, s, protocol.StorageRegistration{
		ID: "repo-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1, Path: "/dev/" + vg,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.test:shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-10.test:shared", LUN: 1, WWID: "3600508b400105e210000900000490000", VolumeGroupUUID: "Xy3abc-1234"}},
		Access:   protocol.StorageAccess{AvailableBytes: &available},
	})
}

// The free space a policy is checked against is the storage monitor's last observation of the
// applied storage: storage it has not observed yet has no known free space, so the policy is
// refused until it has, whatever the applied record says.
func TestSnapshotPolicyFreeSpaceIsTheMonitorsObservation(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	sharedLVMTestStorage(t, s, 100)
	s.storageMonitor.Store(vmhost.NewStorageMonitor(time.Second, filepath.Join(s.dir, vmhost.JournalDir)))
	t.Cleanup(func() { s.storageMonitor.Store(nil) })
	var refusal backupRefusal
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 1, schedVM1)); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "free space of shared storage SAN is not known yet") {
		t.Fatalf("a policy on storage the monitor has not observed = %v, want it refused", err)
	}
}

// Every point on shared LVM is a full-size volume per disk: saving or enabling a policy is
// refused when the points it keeps, plus the one taken before the oldest is pruned, do not fit.
func TestSnapshotPolicySharedLVMCapacityRefusal(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	sharedLVMTestStorage(t, s, 3)
	var refusal backupRefusal
	// keep 3 + 1 transient point = 4 GiB of 1 GiB disks; 3 GiB are free.
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 3, schedVM1)); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "SAN") {
		t.Fatalf("keep 3 on 3 GiB free: %v", err)
	}
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatalf("keep 2 needs 3 GiB: %v", err)
	}
	// A second policy on another VM adds its own points to the same volume group.
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-b", 1, schedVM2)); !errors.As(err, &refusal) {
		t.Fatalf("second policy over the shared free space: %v", err)
	}
	// A disabled policy takes no room; enabling it later is the refused step.
	off := testSnapshotPolicy("pol-b", 1, schedVM2)
	off.Enabled = false
	if _, err := UpsertClusterSnapshotPolicy(s, off); err != nil {
		t.Fatalf("disabled policy: %v", err)
	}
	enable := off
	enable.Enabled = true
	one := uint64(1)
	enable.ExpectedRevision = &one
	if _, err := UpsertClusterSnapshotPolicy(s, enable); !errors.As(err, &refusal) {
		t.Fatalf("enabling over the free space: %v", err)
	}
	sharedLVMTestStorage(t, s, 5)
	if _, err := UpsertClusterSnapshotPolicy(s, enable); err != nil {
		t.Fatalf("enabling with room: %v", err)
	}
	// Resuming a paused policy is an enabling save too.
	sharedLVMTestStorage(t, s, 5)
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-b", true); err != nil {
		t.Fatal(err)
	}
	sharedLVMTestStorage(t, s, 3)
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-b", false); !errors.As(err, &refusal) {
		t.Fatalf("resume over the free space: %v", err)
	}
}

// The VM catalog is replicated whole and bounded by ClusterReplicaLimit: a policy whose points
// would not fit is refused when saved.
func TestSnapshotPolicyReplicaLimitRefusal(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	state := mustLoadClusterVMs(t, s)
	filler := state.VMs[schedVM2]
	body := protocol.ClusterReplicaLimit - 25000
	filler.Spec.Name = strings.Repeat("x", body)
	state.VMs[schedVM2] = filler
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatalf("the store refuses an oversized VM record itself: %v", err)
	}
	var refusal backupRefusal
	_, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 31, schedVM1))
	if !errors.As(err, &refusal) || !strings.Contains(err.Error(), "authority") {
		t.Fatalf("keep 31 at the replica limit: %v", err)
	}
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 1, schedVM1)); err != nil {
		t.Fatalf("keep 1 fits: %v", err)
	}
}

func TestSnapshotPolicyCommandsReplayAndReportRefusals(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	policy := testSnapshotPolicy("pol-a", 2, schedVM1)
	upsert := protocol.Command{OperationID: "sp-op-1", Kind: "snapshot-policy-upsert", SnapshotPolicy: &policy}
	first := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &upsert})
	if first.Err != nil || first.Result == nil || first.Result.Status != "succeeded" || first.SnapshotPolicy == nil || first.SnapshotPolicy.Revision != 1 {
		t.Fatalf("upsert: %+v", first)
	}
	if replay := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &upsert}); replay.Err != nil || replay.Result == nil || replay.Result.Status != "succeeded" {
		t.Fatalf("replay: %+v", replay)
	}
	pause := protocol.Command{OperationID: "sp-op-2", Kind: "snapshot-policy-pause", SnapshotPolicy: &protocol.SnapshotPolicy{ID: "pol-a", Paused: true}}
	if got := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &pause}); got.Err != nil || got.SnapshotPolicy == nil || !got.SnapshotPolicy.Paused {
		t.Fatalf("pause: %+v", got)
	}
	unknown := testSnapshotPolicy("pol-b", 2, "33333333-3333-4333-8333-333333333333")
	refused := protocol.Command{OperationID: "sp-op-3", Kind: "snapshot-policy-upsert", SnapshotPolicy: &unknown}
	if got := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &refused}); got.Err != nil || got.Result == nil || got.Result.Status != "failed" || !strings.Contains(got.Result.Error, "not in this cluster") {
		t.Fatalf("refusal reaches the operation as a failed result: %+v", got)
	}
	del := protocol.Command{OperationID: "sp-op-4", Kind: "snapshot-policy-delete", DeleteSnapPolicy: &protocol.DeleteSnapshotPolicyRequest{PolicyID: "pol-a", Confirmation: "Nightly pol-a"}}
	if got := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &del}); got.Err != nil || got.Result == nil || got.Result.Status != "succeeded" {
		t.Fatalf("delete: %+v", got)
	}
	gone := protocol.Command{OperationID: "sp-op-5", Kind: "snapshot-policy-delete", DeleteSnapPolicy: &protocol.DeleteSnapshotPolicyRequest{PolicyID: "pol-a", Confirmation: "Nightly pol-a"}}
	if got := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &gone}); !errors.Is(got.Err, ErrSnapshotPolicyNotFound) {
		t.Fatalf("delete of a missing policy: %+v", got)
	}
	if list := acceptBackupRequest(context.Background(), s, BackupRequest{List: "snapshot-policies"}); list.Err != nil || len(list.SnapshotPolicies) != 0 {
		t.Fatalf("list: %+v", list)
	}
}

// The policy is part of the replicated authority: a promoted master finds it, with its cursor,
// and continues the same slots under the same operation IDs.
func TestSnapshotPolicyFollowsTheAuthorityToANewMaster(t *testing.T) {
	master := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(master, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySnapshotScheduleTick(context.Background(), master, scheduleDay(21, 3, 0, 5)); err != nil {
		t.Fatal(err)
	}
	want := mustPolicy(t, master, "pol-a")
	manifest, err := stageClusterBackupAuthorityFromStore(master)
	if err != nil || manifest == nil || manifest.SnapshotPolicies != 1 {
		t.Fatalf("manifest = %+v, %v", manifest, err)
	}
	if err := walkClusterBackupAuthorityPages(master, manifest, nil); err != nil {
		t.Fatal(err)
	}
	wrong := *manifest
	wrong.SnapshotPolicies++
	if err := walkClusterBackupAuthorityPages(master, &wrong, nil); err == nil {
		t.Fatal("a manifest with another snapshot policy count was accepted")
	}
	root, _, release, err := stageClusterBackupAuthorityActivationPages(master, manifest, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	successor := &Store{dir: filepath.Join(master.dir, root)}
	got, err := loadClusterSnapshotPolicies(successor)
	if err != nil || got.Policies["pol-a"].ID != "pol-a" {
		t.Fatalf("policies on the new master: %+v, %v", got, err)
	}
	have := got.Policies["pol-a"]
	if !have.LastDispatchAt.Equal(want.LastDispatchAt) || !have.NextDispatchAt.Equal(want.NextDispatchAt) || len(have.Runs) != 1 || have.Runs[0].OperationID != want.Runs[0].OperationID {
		t.Fatalf("cursor and runs travel with the policy: %+v vs %+v", have, want)
	}
	// The old master died before it knew the owner had the create: the new one re-sends the same
	// operation, which the owner's journal makes a no-op, and takes no second slot.
	have.Runs = []protocol.SnapshotPolicyVMRun{have.Runs[0]}
	have.Runs[0].Status = protocol.SnapshotRunPending
	records := map[string]clusterVMRecord{schedVM1: {VMID: schedVM1, HostID: "host-a"}}
	next, work, err := planSnapshotPolicy(have, records, scheduleDay(21, 3, 1, 0), nil)
	if err != nil || len(work) != 1 || work[0].OperationID != want.Runs[0].OperationID || !next.LastDispatchAt.Equal(want.LastDispatchAt) {
		t.Fatalf("new master work = %+v, %v", work, err)
	}
}

func TestScheduledSnapshotPeerRouteAdmitsOnlySchedulerWork(t *testing.T) {
	s := snapshotScheduleMaster(t)
	request := httptest.NewRequest(http.MethodPost, snapshotSchedulePeerPath, strings.NewReader(`{}`))
	recorder := httptest.NewRecorder()
	ClusterSnapshotScheduleHandler(s).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated peer call = %d", recorder.Code)
	}
	create := protocol.Command{OperationID: "sso-1", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{Origin: protocol.SnapshotOriginSchedule, OriginID: "pol-a"}}
	if !validScheduledSnapshotCommand(create) {
		t.Fatal("the scheduler's create was refused")
	}
	for name, cmd := range map[string]protocol.Command{
		"manual create":           {OperationID: "sso-1", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{}},
		"named create":            {OperationID: "sso-1", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{Name: "x", Origin: protocol.SnapshotOriginSchedule, OriginID: "pol-a"}},
		"revert":                  {OperationID: "sso-1", Kind: "snapshot-revert", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snap-1"}},
		"delete without ID":       {OperationID: "sso-1", Kind: "snapshot-delete", Snapshot: &protocol.VMSnapshotRequest{}},
		"create with a VM":        {OperationID: "sso-1", Kind: "snapshot-create", VM: clusterVMTestSpec(schedVM1, "host-a"), Snapshot: create.Snapshot},
		"bad operation ID":        {OperationID: "../x", Kind: "snapshot-create", Snapshot: create.Snapshot},
		"origin without a policy": {OperationID: "sso-1", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{Origin: protocol.SnapshotOriginSchedule}},
	} {
		if validScheduledSnapshotCommand(cmd) {
			t.Errorf("%s was admitted", name)
		}
	}
	if !validScheduledSnapshotCommand(protocol.Command{OperationID: "ssp-1", Kind: "snapshot-delete", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snap-1"}}) {
		t.Fatal("the scheduler's delete was refused")
	}
}

// A tick that comes late (a restart, a stalled loop) still takes the due slot: the owner's grace
// runs from Core's first request, not from the slot.
func TestScheduledSnapshotDelayedTickStillTakesTheSlot(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 3, 40, 0)); err != nil {
		t.Fatal(err)
	}
	opID := protocol.SnapshotOccurrenceID("pol-a", schedVM1, scheduleDay(21, 3, 0, 0))
	if _, ok := s.State.Journal[opID]; !ok {
		t.Fatalf("a 40 minutes late tick took no snapshot: %v", s.State.Journal)
	}
	run := mustPolicy(t, s, "pol-a").Runs[0]
	if run.Status != protocol.SnapshotRunDispatched || run.FirstAttemptAt.IsZero() {
		t.Fatalf("late slot = %+v", run)
	}
}

// The owner runs one snapshot or restore at a time and none beside a backup of the same VM, so an
// accepted create can wait behind a long one. While its journal entry is still unsettled the run stays in progress however
// long it waits and is not sent again; once the owner has settled it without a point, the
// grace applies, and a point in the catalog makes the run taken.
func TestScheduledSnapshotQueuedBehindALongOperationStaysInProgress(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	opID := protocol.SnapshotOccurrenceID("pol-a", schedVM1, scheduleDay(21, 3, 0, 0))
	tick := func(at time.Time) protocol.SnapshotPolicyVMRun {
		t.Helper()
		if _, err := ApplySnapshotScheduleTick(context.Background(), s, at); err != nil {
			t.Fatal(err)
		}
		return mustPolicy(t, s, "pol-a").Runs[0]
	}
	tick(scheduleDay(21, 3, 0, 5))
	if entry := s.State.Journal[opID]; entry.Status != "pending" {
		t.Fatalf("the create is not queued: %+v", s.State.Journal)
	}
	for _, at := range []time.Time{scheduleDay(21, 3, 31, 0), scheduleDay(21, 6, 0, 0), scheduleDay(21, 23, 0, 0)} {
		if run := tick(at); run.Status != protocol.SnapshotRunDispatched || run.Error != "" || len(s.State.Journal) != 1 {
			t.Fatalf("queued create at %s: %+v, journal %v", at.Format("15:04"), run, s.State.Journal)
		}
	}
	// The owner settled it without a point: nothing is waiting any more, so the grace fails it.
	entry := s.State.Journal[opID]
	entry.Status = "failed"
	s.State.Journal[opID] = entry
	if run := tick(scheduleDay(21, 23, 30, 0)); run.Status != protocol.SnapshotRunFailed || run.Error == "" {
		t.Fatalf("settled create without a point: %+v", run)
	}
	// The point appears after all (for instance a member's late settlement): the slot was taken.
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	record.Snapshots = append(record.Snapshots, scheduledPoint(opID, schedVM1, "pol-a", scheduleDay(21, 23, 40, 0)))
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	if run := tick(scheduleDay(21, 23, 45, 0)); run.Status != protocol.SnapshotRunTaken || run.Error != "" {
		t.Fatalf("a failed run whose point appeared: %+v", run)
	}
}

// A member owner's journal is not Core's to read, so a create queued behind a long backup there
// is recorded failed at the grace; the point it takes later turns the run taken.
func TestScheduledSnapshotFailedRunTurnsTakenWhenItsPointAppears(t *testing.T) {
	slot := scheduleDay(21, 3, 0, 0)
	policy := testSnapshotPolicy("pol-a", 2, schedVM1)
	policy.LastDispatchAt, policy.NextDispatchAt = slot, scheduleDay(22, 3, 0, 0)
	opID := protocol.SnapshotOccurrenceID("pol-a", schedVM1, slot)
	policy.Runs = []protocol.SnapshotPolicyVMRun{{VMID: schedVM1, Slot: slot, OperationID: opID,
		Status: protocol.SnapshotRunDispatched, FirstAttemptAt: scheduleDay(21, 3, 0, 5), UpdatedAt: scheduleDay(21, 3, 0, 5)}}
	records := map[string]clusterVMRecord{schedVM1: {VMID: schedVM1, HostID: "member-9", Spec: *clusterVMTestSpec(schedVM1, "member-9")}}
	policy, work, err := planSnapshotPolicy(policy, records, scheduleDay(21, 3, 29, 0), nil)
	if err != nil || len(work) != 0 || policy.Runs[0].Status != protocol.SnapshotRunDispatched {
		t.Fatalf("inside the grace: %+v %+v, %v", policy.Runs[0], work, err)
	}
	policy, work, err = planSnapshotPolicy(policy, records, scheduleDay(21, 3, 31, 0), nil)
	if err != nil || len(work) != 0 || policy.Runs[0].Status != protocol.SnapshotRunFailed {
		t.Fatalf("past the grace: %+v %+v, %v", policy.Runs[0], work, err)
	}
	failedAt := policy.Runs[0].UpdatedAt
	policy, _, _ = planSnapshotPolicy(policy, records, scheduleDay(21, 4, 0, 0), nil)
	if !policy.Runs[0].UpdatedAt.Equal(failedAt) {
		t.Fatalf("a failed run was rewritten without news: %+v", policy.Runs[0])
	}
	records[schedVM1] = clusterVMRecord{VMID: schedVM1, HostID: "member-9", Spec: *clusterVMTestSpec(schedVM1, "member-9"),
		Snapshots: []protocol.ClusterVMSnapshot{scheduledPoint(opID, schedVM1, "pol-a", scheduleDay(21, 5, 0, 0))}}
	policy, work, err = planSnapshotPolicy(policy, records, scheduleDay(21, 5, 1, 0), nil)
	if err != nil || len(work) != 0 || policy.Runs[0].Status != protocol.SnapshotRunTaken || policy.Runs[0].Error != "" {
		t.Fatalf("with its point in the catalog: %+v %+v, %v", policy.Runs[0], work, err)
	}
}

// Resuming or enabling a policy that has run before starts it like a new one: the slot that
// fell while it was paused is not run hours late and not recorded as a failure.
func TestResumedPolicyDoesNotRunOrFailTheSlotItSleptThrough(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 3, 0, 5)); err != nil {
		t.Fatal(err)
	}
	if len(s.State.Journal) != 1 {
		t.Fatalf("first slot: %v", s.State.Journal)
	}
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	record.Snapshots = append(record.Snapshots, scheduledPoint(protocol.SnapshotOccurrenceID("pol-a", schedVM1, scheduleDay(21, 3, 0, 0)), schedVM1, "pol-a", scheduleDay(21, 3, 0, 9)))
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(21, 10, 0, 0))
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-a", true); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(25, 12, 0, 0))
	resumed, err := SetClusterSnapshotPolicyPaused(s, "pol-a", false)
	if err != nil || !resumed.LastDispatchAt.IsZero() || !resumed.NextDispatchAt.Equal(scheduleDay(26, 3, 0, 0)) {
		t.Fatalf("resumed = %+v, %v", resumed, err)
	}
	if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(25, 12, 1, 0)); err != nil {
		t.Fatal(err)
	}
	policy := mustPolicy(t, s, "pol-a")
	if len(s.State.Journal) != 1 || policy.Runs[0].Slot != scheduleDay(21, 3, 0, 0) || policy.Runs[0].Status == protocol.SnapshotRunFailed {
		t.Fatalf("resume ran or failed a stale slot: journal=%v run=%+v", s.State.Journal, policy.Runs[0])
	}
	// An edit of an active policy restarts it the same way.
	edit := testSnapshotPolicy("pol-a", 3, schedVM1)
	edit.ExpectedRevision = &resumed.Revision
	schedClock(t, scheduleDay(26, 9, 0, 0))
	if edited, err := UpsertClusterSnapshotPolicy(s, edit); err != nil || !edited.LastDispatchAt.IsZero() || !edited.NextDispatchAt.Equal(scheduleDay(27, 3, 0, 0)) {
		t.Fatalf("edited = %+v, %v", edited, err)
	}
}

// A VM deleted from the cluster but still named by an active policy takes no room: it must not
// block saving or resuming other policies, only the policy that names it.
func TestSnapshotPolicyRoomIgnoresVMsThatLeftTheClusterForOtherPolicies(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-gone", 2, schedVM2)); err != nil {
		t.Fatal(err)
	}
	state := mustLoadClusterVMs(t, s)
	delete(state.VMs, schedVM2)
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatalf("another policy's save blocked by the deleted VM: %v", err)
	}
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-a", true); err != nil {
		t.Fatal(err)
	}
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-a", false); err != nil {
		t.Fatalf("another policy's resume blocked by the deleted VM: %v", err)
	}
	var refusal backupRefusal
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-gone", true); err != nil {
		t.Fatal(err)
	}
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-gone", false); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "not in this cluster") {
		t.Fatalf("resuming the policy that names the deleted VM: %v", err)
	}
}

// One retention delete per VM is outstanding: an owner that accepts the delete of a point but
// never finishes it gets a new delete at every slot, and each replaces the earlier record. A
// record per slot would grow past what a policy may hold, after which every save of the cluster's
// policies fails and scheduling stops for the whole cluster.
func TestScheduledRetentionKeepsOneOutstandingPrunePerVM(t *testing.T) {
	s := snapshotScheduleMaster(t)
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	record.HostID = "member-9"
	record.Snapshots = []protocol.ClusterVMSnapshot{
		scheduledPoint("old-1", schedVM1, "pol-a", scheduleDay(8, 3, 0, 1)),
		scheduledPoint("old-2", schedVM1, "pol-a", scheduleDay(9, 3, 0, 1)),
	}
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 1, schedVM1)); err != nil {
		t.Fatal(err)
	}
	previous := snapshotPeerSend
	snapshotPeerSend = func(_ context.Context, _ *Store, w SnapshotScheduleWork) (string, *protocol.Result, error) {
		return "pending", &protocol.Result{OperationID: w.OperationID, Status: "pending"}, nil
	}
	t.Cleanup(func() { snapshotPeerSend = previous })
	for day := 21; day < 61; day++ {
		for _, at := range []time.Time{scheduleDay(day, 3, 0, 5), scheduleDay(day, 3, 1, 0), scheduleDay(day, 4, 0, 0)} {
			remote, err := ApplySnapshotScheduleTick(context.Background(), s, at)
			if err != nil {
				t.Fatalf("day %d: %v", day, err)
			}
			if err := DispatchSnapshotScheduleWork(context.Background(), s, at, remote); err != nil {
				t.Fatalf("day %d: %v", day, err)
			}
		}
		policy := mustPolicy(t, s, "pol-a")
		want := protocol.SnapshotPruneID("pol-a", schedVM1, "old-1", scheduleDay(day, 3, 0, 0))
		if len(policy.Prunes) != 1 || policy.Prunes[0].OperationID != want || policy.PruneError == "" {
			t.Fatalf("day %d: prunes = %+v, error %q", day, policy.Prunes, policy.PruneError)
		}
	}
	if err := mustPolicy(t, s, "pol-a").Valid(); err != nil {
		t.Fatalf("policy after 40 stuck deletes: %v", err)
	}
}

// A VM's owner is busy with a backup or another snapshot of the VM, often for hours. Its busy
// answers do not start the slot's grace: the run waits, and the next slot replaces it.
func TestScheduledSnapshotBehindAPendingBackupOfTheSameVMWaitsPastTheGrace(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	s.State.Journal["backup-1"] = JournalEntry{Order: 1, Status: "pending", RequestedAt: scheduleDay(21, 3, 0, 0),
		Command: &protocol.Command{OperationID: "backup-1", Kind: "backup-now", VM: clusterVMTestSpec(schedVM1, "host-a")}}
	tick := func(at time.Time) protocol.SnapshotPolicyVMRun {
		t.Helper()
		if _, err := ApplySnapshotScheduleTick(context.Background(), s, at); err != nil {
			t.Fatal(err)
		}
		return mustPolicy(t, s, "pol-a").Runs[0]
	}
	for _, at := range []time.Time{scheduleDay(21, 3, 0, 5), scheduleDay(21, 3, 20, 0), scheduleDay(21, 6, 0, 0)} {
		run := tick(at)
		if run.Status != protocol.SnapshotRunPending || !strings.Contains(run.Error, "busy") || !run.FirstAttemptAt.IsZero() {
			t.Fatalf("at %s the busy owner has started the grace: %+v", at.Format("15:04"), run)
		}
	}
	// The next slot, with the backup still running, is a fresh run rather than a failure of this one.
	if run := tick(scheduleDay(22, 3, 0, 5)); !run.Slot.Equal(scheduleDay(22, 3, 0, 0)) || run.Status != protocol.SnapshotRunPending {
		t.Fatalf("next slot behind the backup: %+v", run)
	}
	entry := s.State.Journal["backup-1"]
	entry.Status = "succeeded"
	s.State.Journal["backup-1"] = entry
	if run := tick(scheduleDay(22, 3, 10, 0)); run.Status != protocol.SnapshotRunDispatched || run.FirstAttemptAt.IsZero() {
		t.Fatalf("the backup finished: %+v", run)
	}
}

// A failure to persist the owner's own journal is a storage failure, not an answer to retry: it
// reaches Run so it stops, as for every other admission on Run's goroutine.
func TestScheduledSnapshotLocalPersistenceFailureStopsTheTick(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	s.beforePublish = func() error {
		if len(s.State.Journal) > 0 {
			return errors.New("injected journal write failure")
		}
		return nil
	}
	_, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 3, 0, 5))
	var persistence persistenceError
	if !errors.As(err, &persistence) {
		t.Fatalf("a failed journal write was swallowed: %v", err)
	}
}

// The scheduler is an automatic producer of journal entries and nothing retires them, so it
// stops short of the 10000-entry caps of the local command journal and the engine's journal. The
// refusal is a recorded failure of the slot, never an error that stops Core; the next slot
// takes the point once entries are retired.
func TestScheduledSnapshotsPauseWhileAJournalIsNearlyFull(t *testing.T) {
	const filled = commandJournalCap - scheduledJournalMargin
	for name, fill := range map[string]func(t *testing.T, s *Store) (retire func()){
		"local command journal": func(t *testing.T, s *Store) func() {
			for i := range filled {
				s.State.Journal[fmt.Sprintf("filler-%d", i)] = JournalEntry{Status: "succeeded"}
			}
			return func() {
				for i := range filled {
					delete(s.State.Journal, fmt.Sprintf("filler-%d", i))
				}
			}
		},
		"engine journal": func(t *testing.T, s *Store) func() {
			path := func(i int) string { return filepath.Join(s.dir, vmhost.JournalDir, fmt.Sprintf("filler-%d.json", i)) }
			for i := range filled {
				if err := os.WriteFile(path(i), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			return func() {
				for i := range filled {
					if err := os.Remove(path(i)); err != nil {
						t.Fatal(err)
					}
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := snapshotScheduleMaster(t)
			schedClock(t, scheduleDay(21, 2, 0, 0))
			if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
				t.Fatal(err)
			}
			retire := fill(t, s)
			held := len(s.State.Journal)
			for _, at := range []time.Time{scheduleDay(21, 3, 0, 5), scheduleDay(21, 3, 0, 10)} {
				if _, err := ApplySnapshotScheduleTick(context.Background(), s, at); err != nil {
					t.Fatalf("a nearly full journal stopped the tick: %v", err)
				}
			}
			run := mustPolicy(t, s, "pol-a").Runs[0]
			if len(s.State.Journal) != held || run.Status != protocol.SnapshotRunFailed || !strings.Contains(run.Error, "too many actions are waiting") {
				t.Fatalf("slot with a nearly full journal: %+v, journal %d -> %d", run, held, len(s.State.Journal))
			}
			retire()
			if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(22, 3, 0, 5)); err != nil {
				t.Fatal(err)
			}
			run = mustPolicy(t, s, "pol-a").Runs[0]
			if _, ok := s.State.Journal[run.OperationID]; !ok || run.Status != protocol.SnapshotRunDispatched {
				t.Fatalf("next slot after retirement: %+v", run)
			}
		})
	}
}

// A retention delete is scheduler work too: it is refused the same way and recorded as the
// policy's prune error, once rather than by a save on every tick.
func TestScheduledRetentionPausesWhileAJournalIsNearlyFull(t *testing.T) {
	s := snapshotScheduleMaster(t)
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	record.Snapshots = []protocol.ClusterVMSnapshot{
		scheduledPoint("old-1", schedVM1, "pol-a", scheduleDay(8, 3, 0, 1)),
		scheduledPoint("old-2", schedVM1, "pol-a", scheduleDay(9, 3, 0, 1)),
	}
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 1, schedVM1)); err != nil {
		t.Fatal(err)
	}
	for i := range commandJournalCap - scheduledJournalMargin {
		s.State.Journal[fmt.Sprintf("filler-%d", i)] = JournalEntry{Status: "succeeded"}
	}
	held := len(s.State.Journal)
	if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 3, 0, 5)); err != nil {
		t.Fatalf("a nearly full journal stopped the tick: %v", err)
	}
	first := mustPolicy(t, s, "pol-a")
	if len(s.State.Journal) != held || !strings.Contains(first.PruneError, "too many actions are waiting") {
		t.Fatalf("retention with a nearly full journal: %q, journal %d -> %d", first.PruneError, held, len(s.State.Journal))
	}
	if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 3, 0, 10)); err != nil {
		t.Fatal(err)
	}
	if again := mustPolicy(t, s, "pol-a"); !again.UpdatedAt.Equal(first.UpdatedAt) {
		t.Fatalf("the same refusal was saved again: %v -> %v", first.UpdatedAt, again.UpdatedAt)
	}
}

// A member refuses new scheduled work the same way, but an operation it already holds is still
// answered, so the master's retry of an accepted create does not read as a refusal.
func TestScheduledAdmissionRefusesNewWorkAndStillReplaysHeldWork(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySnapshotScheduleTick(context.Background(), s, scheduleDay(21, 3, 0, 5)); err != nil {
		t.Fatal(err)
	}
	held := protocol.SnapshotOccurrenceID("pol-a", schedVM1, scheduleDay(21, 3, 0, 0))
	create := func(id string) SnapshotRequest {
		return SnapshotRequest{VMID: schedVM1, Command: &protocol.Command{OperationID: id, Kind: "snapshot-create",
			Snapshot: &protocol.VMSnapshotRequest{Origin: protocol.SnapshotOriginSchedule, OriginID: "pol-a"}}}
	}
	for i := range commandJournalCap - scheduledJournalMargin {
		s.State.Journal[fmt.Sprintf("filler-%d", i)] = JournalEntry{Status: "succeeded"}
	}
	if response := acceptScheduledSnapshot(context.Background(), s, create(held)); response.Err != nil || response.Result == nil {
		t.Fatalf("replay of a held create: %+v", response)
	}
	if response := acceptScheduledSnapshot(context.Background(), s, create("sso-new")); !errors.Is(response.Err, ErrSnapshotJournalFull) {
		t.Fatalf("a new create with a nearly full journal: %+v", response)
	}
}

// An owner that was unreachable and then answers busy with a backup of the VM is not a slot the
// grace has been running on: the busy answer restarts the wait, so the run is not failed 15
// minutes after the first unavailable answer.
func TestScheduledSnapshotBusyAnswerEndsTheGraceAnEarlierUnavailableAnswerStarted(t *testing.T) {
	s := snapshotScheduleMaster(t)
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	record.HostID = "member-9"
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	var answer error
	previous := snapshotPeerSend
	snapshotPeerSend = func(context.Context, *Store, SnapshotScheduleWork) (string, *protocol.Result, error) {
		return "", nil, answer
	}
	t.Cleanup(func() { snapshotPeerSend = previous })
	dispatch := func(at time.Time) protocol.SnapshotPolicyVMRun {
		t.Helper()
		remote, err := ApplySnapshotScheduleTick(context.Background(), s, at)
		if err != nil {
			t.Fatal(err)
		}
		if err := DispatchSnapshotScheduleWork(context.Background(), s, at, remote); err != nil {
			t.Fatal(err)
		}
		return mustPolicy(t, s, "pol-a").Runs[0]
	}
	answer = ErrSnapshotUnavailable
	if run := dispatch(scheduleDay(21, 3, 0, 5)); run.FirstAttemptAt.IsZero() {
		t.Fatalf("an unavailable owner did not start the grace: %+v", run)
	}
	answer = ErrSnapshotConflict
	for _, at := range []time.Time{scheduleDay(21, 3, 10, 0), scheduleDay(21, 3, 20, 0), scheduleDay(21, 6, 0, 0)} {
		run := dispatch(at)
		if run.Status != protocol.SnapshotRunPending || !strings.Contains(run.Error, "busy") || !run.FirstAttemptAt.IsZero() {
			t.Fatalf("at %s the busy owner left the earlier grace running: %+v", at.Format("15:04"), run)
		}
	}
}

// A run a busy owner left pending when the policy was paused is for a slot that has passed: the
// resumed policy records it failed and never sends its create late.
func TestResumedPolicyDoesNotSendAPendingRunFromBeforeThePause(t *testing.T) {
	s := snapshotScheduleMaster(t)
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	record.HostID = "member-9"
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	var sent []string
	var answer error = ErrSnapshotConflict
	previous := snapshotPeerSend
	snapshotPeerSend = func(_ context.Context, _ *Store, w SnapshotScheduleWork) (string, *protocol.Result, error) {
		sent = append(sent, w.OperationID)
		if answer != nil {
			return "", nil, answer
		}
		return "pending", &protocol.Result{OperationID: w.OperationID, Status: "pending"}, nil
	}
	t.Cleanup(func() { snapshotPeerSend = previous })
	dispatch := func(at time.Time) protocol.SnapshotPolicyVMRun {
		t.Helper()
		remote, err := ApplySnapshotScheduleTick(context.Background(), s, at)
		if err != nil {
			t.Fatal(err)
		}
		if err := DispatchSnapshotScheduleWork(context.Background(), s, at, remote); err != nil {
			t.Fatal(err)
		}
		return mustPolicy(t, s, "pol-a").Runs[0]
	}
	if run := dispatch(scheduleDay(21, 3, 0, 5)); run.Status != protocol.SnapshotRunPending || !strings.Contains(run.Error, "busy") {
		t.Fatalf("busy owner: %+v", run)
	}
	schedClock(t, scheduleDay(21, 10, 0, 0))
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-a", true); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(25, 12, 0, 0))
	if _, err := SetClusterSnapshotPolicyPaused(s, "pol-a", false); err != nil {
		t.Fatal(err)
	}
	answer, sent = nil, nil
	if run := dispatch(scheduleDay(25, 12, 1, 0)); len(sent) != 0 || run.Status != protocol.SnapshotRunFailed || !run.Slot.Equal(scheduleDay(21, 3, 0, 0)) {
		t.Fatalf("resume sent a stale slot: sent=%v run=%+v", sent, run)
	}
	if run := dispatch(scheduleDay(26, 3, 0, 5)); len(sent) != 1 || run.Status != protocol.SnapshotRunDispatched || !run.Slot.Equal(scheduleDay(26, 3, 0, 0)) {
		t.Fatalf("next slot after the resume: sent=%v run=%+v", sent, run)
	}
}

// A retention delete is sent again every tick while its owner cannot take it. A busy answer is
// not saved each time; an unavailable one is recorded as the prune error, once.
func TestScheduledRetentionDeleteAnswersAreSavedOnlyWhenTheyChange(t *testing.T) {
	s := snapshotScheduleMaster(t)
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	record.HostID = "member-9"
	record.Snapshots = []protocol.ClusterVMSnapshot{
		scheduledPoint("old-1", schedVM1, "pol-a", scheduleDay(8, 3, 0, 1)),
		scheduledPoint("old-2", schedVM1, "pol-a", scheduleDay(9, 3, 0, 1)),
	}
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	schedClock(t, scheduleDay(21, 2, 0, 0))
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 1, schedVM1)); err != nil {
		t.Fatal(err)
	}
	deletes := 0
	var answer error = ErrSnapshotConflict
	previous := snapshotPeerSend
	snapshotPeerSend = func(_ context.Context, _ *Store, w SnapshotScheduleWork) (string, *protocol.Result, error) {
		if !w.create() {
			deletes++
		}
		return "", nil, answer
	}
	t.Cleanup(func() { snapshotPeerSend = previous })
	dispatch := func(at time.Time) protocol.SnapshotPolicy {
		t.Helper()
		remote, err := ApplySnapshotScheduleTick(context.Background(), s, at)
		if err != nil {
			t.Fatal(err)
		}
		if err := DispatchSnapshotScheduleWork(context.Background(), s, at, remote); err != nil {
			t.Fatal(err)
		}
		return mustPolicy(t, s, "pol-a")
	}
	first := dispatch(scheduleDay(21, 3, 0, 5))
	if again := dispatch(scheduleDay(21, 3, 1, 0)); deletes != 2 || !again.UpdatedAt.Equal(first.UpdatedAt) || again.PruneError != "" {
		t.Fatalf("busy delete answers: %d sent, updated %v -> %v, error %q", deletes, first.UpdatedAt, again.UpdatedAt, again.PruneError)
	}
	answer = ErrSnapshotUnavailable
	unavailable := dispatch(scheduleDay(21, 3, 2, 0))
	if !strings.Contains(unavailable.PruneError, "could not take the request") {
		t.Fatalf("an unavailable owner left no prune error: %q", unavailable.PruneError)
	}
	if again := dispatch(scheduleDay(21, 3, 3, 0)); deletes != 4 || !again.UpdatedAt.Equal(unavailable.UpdatedAt) {
		t.Fatalf("the same unavailable answer was saved again: %d sent, %v -> %v", deletes, unavailable.UpdatedAt, again.UpdatedAt)
	}
}

// The master's own refusal of scheduler work as invalid is final, as a member's "invalid" answer is.
func TestScheduledWorkRefusedAsInvalidFailsLocallyAsOnAMember(t *testing.T) {
	w := SnapshotScheduleWork{PolicyID: "pol-a", VMID: schedVM1, OperationID: "ssp-1",
		Command: protocol.Command{OperationID: "ssp-1", Kind: "snapshot-delete", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "old-1"}}}
	local := snapshotOutcomeOf(w, "", nil, ErrSnapshotInvalid)
	peer := snapshotOutcomeOf(w, "failed", &protocol.Result{OperationID: "ssp-1", Status: "failed", Error: "the VM's host refused the request as not valid"}, nil)
	if !local.failed || !peer.failed || local.busy || local.message != peer.message {
		t.Fatalf("local %+v, member %+v", local, peer)
	}
}

// A stored message is bounded by its JSON-encoded size, which is what an authority page holds.
func TestScheduledRunErrorsAreBoundedByTheirEncodedSize(t *testing.T) {
	for _, message := range []string{strings.Repeat("<", 1000), strings.Repeat(`"é`, 400), strings.Repeat("r", 1000)} {
		got := truncateSnapshotMessage(message, protocol.SnapshotRunErrorMax)
		run := protocol.SnapshotPolicyVMRun{VMID: schedVM1, OperationID: "sso-1", Status: protocol.SnapshotRunFailed, Slot: scheduleDay(21, 3, 0, 0), Error: got}
		policy := testSnapshotPolicy("pol-a", 1, schedVM1)
		policy.Runs = []protocol.SnapshotPolicyVMRun{run}
		if got == "" || protocol.SnapshotMessageLen(got) > protocol.SnapshotRunErrorMax || !strings.HasPrefix(message, got) || policy.Valid() != nil {
			t.Fatalf("%.10q... truncated to %q (%d encoded bytes): %v", message, got, protocol.SnapshotMessageLen(got), policy.Valid())
		}
	}
}

// Points of a deleted or paused policy are never pruned again, so they hold their room like
// manual points: they are not room an active policy reuses.
func TestSnapshotPolicyRoomCountsOnlyPointsAnActivePolicyPrunes(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[schedVM1]
	for i := range 20 {
		record.Snapshots = append(record.Snapshots, scheduledPoint(fmt.Sprintf("orphan-%d", i), schedVM1, "pol-gone", scheduleDay(1, 3, i, 0)))
	}
	state.VMs[schedVM1] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	sharedLVMTestStorage(t, s, 10)
	var refusal backupRefusal
	// keep 10 + 1 transient point = 11 GiB of 1 GiB disks, whatever the deleted policy left.
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-b", 10, schedVM1)); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "SAN") {
		t.Fatalf("keep 10 over another policy's leftover points on 10 GiB free: %v", err)
	}
	sharedLVMTestStorage(t, s, 11)
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-b", 10, schedVM1)); err != nil {
		t.Fatalf("keep 10 on 11 GiB free: %v", err)
	}
}

// Disabling a policy takes room away: it is never refused because another policy's points no
// longer fit.
func TestDisablingASnapshotPolicyIsNotRefusedForRoom(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	sharedLVMTestStorage(t, s, 5)
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 2, schedVM1)); err != nil {
		t.Fatal(err)
	}
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-b", 1, schedVM2)); err != nil {
		t.Fatal(err)
	}
	sharedLVMTestStorage(t, s, 0)
	off := testSnapshotPolicy("pol-a", 2, schedVM1)
	off.Enabled = false
	one := uint64(1)
	off.ExpectedRevision = &one
	if _, err := UpsertClusterSnapshotPolicy(s, off); err != nil {
		t.Fatalf("disabling refused for another policy's room: %v", err)
	}
}

// A future scheduled point can be larger than every point the VM holds now (a crash capture's
// note, its origin), so the replica projection sizes each added point at least as the worst case.
func TestSnapshotPolicyReplicaProjectionSizesPointsAsTheWorstCase(t *testing.T) {
	s := snapshotScheduleMaster(t)
	schedClock(t, scheduleDay(21, 2, 0, 0))
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	state := mustLoadClusterVMs(t, s)
	small := scheduledPoint("manual-1", schedVM1, "", scheduleDay(20, 1, 0, 0))
	record := state.VMs[schedVM1]
	record.Snapshots = []protocol.ClusterVMSnapshot{small}
	state.VMs[schedVM1] = record
	// keep 31 next to one manual point adds 31 points to the catalog.
	withPoints := func(fillerSize int, point protocol.ClusterVMSnapshot) map[string]clusterVMRecord {
		vms := maps.Clone(state.VMs)
		filler := vms[schedVM2]
		filler.Spec.Name = strings.Repeat("x", fillerSize)
		vms[schedVM2] = filler
		grown := vms[schedVM1]
		grown.Snapshots = slices.Clone(grown.Snapshots)
		for i := range 31 {
			added := point
			added.ID = fmt.Sprintf("sso-%028d", i%10)
			added.Origin, added.OriginID = protocol.SnapshotOriginSchedule, strings.Repeat("p", 64)
			grown.Snapshots = append(grown.Snapshots, added)
		}
		vms[schedVM1] = grown
		return vms
	}
	// The largest filler with which 31 copies of the small point still fit.
	lo, hi := 0, protocol.ClusterReplicaLimit
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if clusterVMReplicaFits(s, membership, withPoints(mid, small)) == nil {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	worst, _ := json.Marshal(snapshotWorstCase(record))
	smallSize, _ := json.Marshal(small)
	fillerSize := lo - 31*(len(worst)-len(smallSize))/2
	if lo == 0 || fillerSize <= 0 || clusterVMReplicaFits(s, membership, withPoints(fillerSize, snapshotWorstCase(record))) == nil {
		t.Fatalf("setup: small-point threshold %d, filler %d", lo, fillerSize)
	}
	filler := state.VMs[schedVM2]
	filler.Spec.Name = strings.Repeat("x", fillerSize)
	state.VMs[schedVM2] = filler
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatalf("the store refuses an oversized VM record itself: %v", err)
	}
	var refusal backupRefusal
	if _, err := UpsertClusterSnapshotPolicy(s, testSnapshotPolicy("pol-a", 31, schedVM1)); !errors.As(err, &refusal) || !strings.Contains(err.Error(), "authority") {
		t.Fatalf("keep 31 sized by the small existing point: %v", err)
	}
}
