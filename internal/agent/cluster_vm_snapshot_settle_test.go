// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const settleRefusal = "snapshot delete of VM merged a layer its running VM wrote into; use Settle interrupted snapshot delete"

// pendingLiveDelete leaves labVMA, owned by member-1, with a pending delete of point-a whose intent
// the master holds and whose plan merges the layer its running VM wrote into, and a relocation
// to the master that the target refuses until the operator settles it.
func (l *migrateLab) pendingLiveDelete() protocol.ClusterVMRecoveryEvidence {
	l.t.Helper()
	l.reportLayout("member-1")
	l.recordPoints(l.member, "point-a")
	evidence := l.reservePending("snapshot-delete", "snap-orphan", "point-a")
	intent, err := json.Marshal(map[string]any{
		"stage":   "local-intent",
		"command": map[string]any{"kind": "snapshot-delete", "vm": map[string]any{"id": labVMA}},
		"snapshot_delete": map[string]any{
			"before":          map[string]any{"domain_state": "running"},
			"target_overlays": []map[string]any{{"target": "vda", "path": "/a/top.qcow2", "parent": "/a/base.qcow2", "merge": "active"}},
		},
	})
	if err != nil {
		l.t.Fatal(err)
	}
	if err := admitClusterVMSnapshotHistory(l.master, clusterVMRequest{IntentJournal: intent}); err != nil {
		l.t.Fatal(err)
	}
	record := l.record()
	record.PendingSnapshotIntent = clusterBackupHash(intent)
	writeClusterVMRecord(l.t, l.master, record)
	l.libvirt.fail["master-1:resolve"] = errors.New(settleRefusal)
	return evidence
}

func (l *migrateLab) settle(request, outcome string) (string, error) {
	return SettleInterruptedSnapshotDelete(context.Background(), l.master, request, protocol.ClusterVMSnapshotSettleRequest{VMID: labVMA, Outcome: outcome})
}

// A relocation whose target refuses a live active-merge delete until the operator answers shows
// "needed"; the operator's answer is recorded on the master before anything acts on it, answered
// the same way when repeated, and handed to the target's resolve step, which then finishes the move.
func TestClusterVMSnapshotSettlementIsRecordedThenConsumedByTheResolveStep(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	evidence := l.pendingLiveDelete()
	l.powerOff("member-1")

	if _, err := l.settle("settle-0", protocol.SnapshotSettlePivoted); !errors.Is(err, ErrSnapshotConflict) || !strings.Contains(err.Error(), "not waiting") {
		t.Fatalf("a settlement before any move reached the refusal: %v", err)
	}
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "needs_attention" || !strings.Contains(result.Error, "Settle interrupted snapshot delete") {
		t.Fatalf("the refused resolution = %+v", result)
	}
	if _, moves, _, err := ClusterVMOwnerInventory(l.master); err != nil || len(moves) != 1 || moves[0].SnapshotSettlement != "needed" {
		t.Fatalf("the master reports %+v, %v", moves, err)
	}

	for name, call := range map[string]func() error{
		"an unknown outcome": func() error { _, err := l.settle("settle-1", "maybe"); return err },
		"an unknown VM": func() error {
			_, err := SettleInterruptedSnapshotDelete(context.Background(), l.master, "settle-1", protocol.ClusterVMSnapshotSettleRequest{VMID: "33333333-3333-4333-8333-333333333333", Outcome: "pivoted"})
			return err
		},
		"a member": func() error {
			_, err := SettleInterruptedSnapshotDelete(context.Background(), l.member, "settle-1", protocol.ClusterVMSnapshotSettleRequest{VMID: labVMA, Outcome: "pivoted"})
			return err
		},
	} {
		if err := call(); err == nil {
			t.Fatalf("%s was admitted", name)
		}
	}
	if l.record().SnapshotSettlement != nil {
		t.Fatalf("a refused settlement was recorded: %+v", l.record().SnapshotSettlement)
	}

	if op, err := l.settle("settle-1", protocol.SnapshotSettlePivoted); err != nil || op != evidence.Reservation.OperationID {
		t.Fatalf("settlement = %q, %v", op, err)
	}
	want := clusterVMSnapshotSettlement{RequestID: "settle-1", SnapshotOperationID: evidence.Reservation.OperationID, Outcome: "pivoted"}
	if got := l.record().SnapshotSettlement; got == nil || *got != want {
		t.Fatalf("recorded settlement = %+v", got)
	}
	if _, moves, _, err := ClusterVMOwnerInventory(l.master); err != nil || moves[0].SnapshotSettlement != "pivoted" {
		t.Fatalf("the master reports %+v, %v", moves, err)
	}
	// The exact request again and another request with the same outcome answer the same; another
	// outcome never changes what was recorded.
	for _, request := range []string{"settle-1", "settle-2"} {
		if op, err := l.settle(request, protocol.SnapshotSettlePivoted); err != nil || op != evidence.Reservation.OperationID {
			t.Fatalf("repeat by %s = %q, %v", request, op, err)
		}
	}
	for _, request := range []string{"settle-1", "settle-3"} {
		if _, err := l.settle(request, protocol.SnapshotSettleNotPivoted); !errors.Is(err, ErrSnapshotConflict) {
			t.Fatalf("another outcome by %s = %v", request, err)
		}
	}
	if got := l.record().SnapshotSettlement; got == nil || *got != want {
		t.Fatalf("a repeat changed the settlement: %+v", got)
	}

	// A target that refuses the settlement leaves the move recoverable and the delete unresolved.
	l.libvirt.fail["master-1:resolve"] = errors.New("resolve unavailable")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status == "succeeded" {
		t.Fatalf("a refused settlement: %+v", result)
	}
	if got := l.record(); got.PendingRecovery == nil || got.PendingMigration == nil || got.PendingMigration.Resolved {
		t.Fatalf("the delete was resolved without the target applying the outcome: %+v", got.PendingMigration)
	}

	var seen, seenStep string
	l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
		seen, seenStep = step.SnapshotSettlement, step.Step
		resolution := vmhost.OrphanSnapshotResolution{Outcome: "completed", Journal: labJournal("snap-orphan"), Layout: *step.Layout, Evidence: evidence}
		resolution.Evidence.Outcome = "completed"
		return resolution
	}
	delete(l.libvirt.fail, "master-1:resolve")
	l.reconcile()
	if got := l.record(); seen != "pivoted" || seenStep != "resolve-settled" || got.HostID != "master-1" || got.PendingRecovery != nil || got.PendingMigration == nil || !got.PendingMigration.Resolved ||
		got.SnapshotSettlement == nil {
		t.Fatalf("the resolve step was given %q; move %+v", seen, got.PendingMigration)
	}
	if _, moves, _, err := ClusterVMOwnerInventory(l.master); err != nil || len(moves) != 1 || moves[0].SnapshotSettlement != "" {
		t.Fatalf("the master still reports %+v, %v", moves, err)
	}
	// The record stays as the receipt of its request, which replays once the delete is resolved.
	if op, err := l.settle("settle-1", protocol.SnapshotSettlePivoted); err != nil || op != evidence.Reservation.OperationID {
		t.Fatalf("replay after the resolution = %q, %v", op, err)
	}
	if _, err := l.settle("settle-4", protocol.SnapshotSettlePivoted); !errors.Is(err, ErrSnapshotConflict) {
		t.Fatalf("a new settlement after the resolution = %v", err)
	}
}

// Only a delete the target refuses without the operator is settled: a capture the target
// resolves from shared storage alone, and a delete whose plan merged nothing live, are not.
func TestClusterVMSnapshotSettlementRefusesWhatNeedsNoOperator(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingOrphanCreate()
	l.powerOff("member-1")
	l.libvirt.fail["master-1:resolve"] = errors.New("target busy")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "running" {
		t.Fatalf("the move = %+v", result)
	}
	if _, err := l.settle("settle-1", protocol.SnapshotSettlePivoted); !errors.Is(err, ErrSnapshotConflict) {
		t.Fatalf("a settlement of a capture = %v", err)
	}
	if _, moves, _, err := ClusterVMOwnerInventory(l.master); err != nil || len(moves) != 1 || moves[0].SnapshotSettlement != "" {
		t.Fatalf("the master reports %+v, %v", moves, err)
	}
	if l.record().SnapshotSettlement != nil {
		t.Fatal("a settlement of a capture was recorded")
	}
}

// The Controller's command answers with Core's own reason when it is refused, and succeeds once
// the outcome is recorded.
func TestExecuteClusterSnapshotSettleAnswersWithCoresReason(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingLiveDelete()
	l.powerOff("member-1")
	command := func(op, outcome string) protocol.Command {
		return protocol.Command{OperationID: op, Kind: "cluster-snapshot-settle", Cluster: &protocol.ClusterCommand{
			RequestID: "request-" + op, Action: "snapshot-settle", Membership: protocol.ClusterMembership{MasterHostID: "master-1"},
			SnapshotSettle: &protocol.ClusterVMSnapshotSettleRequest{VMID: labVMA, Outcome: outcome}}}
	}
	if result := ExecuteClusterSnapshotSettle(context.Background(), l.master, command("op-1", "pivoted")); result.Status != "failed" || !strings.Contains(result.Error, "not waiting") {
		t.Fatalf("before the refusal: %+v", result)
	}
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "needs_attention" {
		t.Fatalf("the move = %+v", result)
	}
	if result := ExecuteClusterSnapshotSettle(context.Background(), l.master, command("op-2", "not_pivoted")); result.Status != "succeeded" {
		t.Fatalf("settlement = %+v", result)
	}
	if got := l.record().SnapshotSettlement; got == nil || got.Outcome != "not_pivoted" || got.RequestID != "request-op-2" {
		t.Fatalf("recorded settlement = %+v", got)
	}
	bad := command("op-3", "pivoted")
	bad.Cluster.SnapshotSettle = nil
	if result := ExecuteClusterSnapshotSettle(context.Background(), l.master, bad); result.Status != "failed" {
		t.Fatalf("a command without a request = %+v", result)
	}
}

// A settlement is never ignored: the plain resolve step takes none, and the step that carries one
// takes nothing else, so an outcome cannot be dropped on its way to the target.
func TestClusterVMMigrateLocalPairsTheSettlementWithItsStep(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	layout, reservation := l.overlayLayout("snap-orphan"), protocol.ClusterVMRecoveryReservation{}
	for _, step := range []clusterVMMigrateStep{
		{Step: "resolve", SnapshotSettlement: "pivoted"},
		{Step: "resolve-settled"},
	} {
		step.OperationID, step.VMID, step.Spec, step.Layout, step.Reservation, step.Intent = "move-1", labVMA, &layout.Spec, layout, &reservation, []byte("{}")
		if _, err := clusterVMMigrateLocal(context.Background(), l.master, step); err == nil || err.Error() != "invalid VM move step" {
			t.Errorf("%s with settlement %q: %v", step.Step, step.SnapshotSettlement, err)
		}
	}
}

// importStepNames is a target whose import takes only the step names known accepts, as one
// that predates a step rejects it, and records each name it was sent.
type importStepNames struct {
	clusterVMMigrateHost
	known map[string]bool
	seen  []string
}

func (h *importStepNames) importVM(ctx context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, []byte, string, error) {
	h.seen = append(h.seen, step.Step)
	if !h.known[step.Step] {
		return nil, nil, "", errors.New("invalid VM move step")
	}
	return h.clusterVMMigrateHost.importVM(ctx, s, step)
}

// A pivoted delete leaves its unmerged layer in the layout as a retained file, Core's only record
// of it. The import carrying one names its own step, and the step's plain form never carries
// retained files.
func TestClusterVMRetainedLayoutIsImportedOnlyByATargetThatKeepsIt(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	evidence := l.pendingLiveDelete()
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "needs_attention" {
		t.Fatalf("the refused resolution = %+v", result)
	}
	if _, err := l.settle("settle-1", protocol.SnapshotSettlePivoted); err != nil {
		t.Fatal(err)
	}
	retained := []vmhost.MigrationRetained{{Path: l.libvirt.storage.Path + "/nex/vms/" + labVMAFolder + "/snapshot-snap-orphan-vda.qcow2", StorageID: l.libvirt.storage.ID}}
	l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
		resolution := vmhost.OrphanSnapshotResolution{Outcome: "completed", Journal: labJournal("snap-orphan"), Layout: *step.Layout, Evidence: evidence}
		resolution.Layout.Retained = retained
		resolution.Evidence.Outcome = "completed"
		return resolution
	}
	delete(l.libvirt.fail, "master-1:resolve")
	current := &importStepNames{clusterVMMigrateHost: l.libvirt, known: map[string]bool{"import": true, "import-retained": true}}
	clusterVMMigrateNative = current
	t.Cleanup(func() { clusterVMMigrateNative = l.libvirt })
	l.moveConfirmedOff("move-1", "master-1")
	l.reconcile()
	if got := l.record(); got.HostID != "master-1" || len(current.seen) != 1 || current.seen[0] != "import-retained" || got.Layout == nil || len(got.Layout.Retained) != 1 {
		t.Fatalf("steps %v; owner %s layout %+v", current.seen, got.HostID, got.Layout)
	}

	layout := l.overlayLayout("snap-orphan")
	for _, step := range []clusterVMMigrateStep{
		{Step: "import", Layout: &vmhost.MigrationLayout{Spec: layout.Spec, Disks: layout.Disks, DiskChains: layout.DiskChains, Targets: layout.Targets, Retained: retained}},
		{Step: "import-retained", Layout: layout},
	} {
		spec := layout.Spec
		spec.HostID = "master-1"
		step.OperationID, step.VMID, step.Spec = "move-2", labVMA, &spec
		if _, err := clusterVMMigrateLocal(context.Background(), l.master, step); err == nil || err.Error() != "invalid VM move step" {
			t.Errorf("%s with %d retained files: %v", step.Step, len(step.Layout.Retained), err)
		}
	}
}

// A recorded outcome is final, so one whose replication fails says it is recorded and waiting,
// not merely that the request failed; the same request then confirms it once members acknowledge.
func TestClusterVMSnapshotSettlementReportsARecordedOutcomeAwaitingReplication(t *testing.T) {
	l := newMigrateLabOf(t, 2, "member-1", "stopped")
	l.pendingLiveDelete()
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "needs_attention" {
		t.Fatalf("the move = %+v", result)
	}
	command := protocol.Command{OperationID: "op-1", Kind: "cluster-snapshot-settle", Cluster: &protocol.ClusterCommand{
		RequestID: "request-1", Action: "snapshot-settle", Membership: protocol.ClusterMembership{MasterHostID: "master-1"},
		SnapshotSettle: &protocol.ClusterVMSnapshotSettleRequest{VMID: labVMA, Outcome: "not_pivoted"}}}
	l.drop("member-2", clusterReplicaPath)
	if result := ExecuteClusterSnapshotSettle(context.Background(), l.master, command); result.Status != "failed" ||
		!strings.Contains(result.Error, "the outcome not_pivoted is recorded on the cluster master and waits to replicate") {
		t.Fatalf("an unreplicated settlement = %+v", result)
	}
	if got := l.record().SnapshotSettlement; got == nil || got.Outcome != "not_pivoted" {
		t.Fatalf("recorded settlement = %+v", got)
	}
	l.drop("member-2", "")
	if result := ExecuteClusterSnapshotSettle(context.Background(), l.master, command); result.Status != "succeeded" {
		t.Fatalf("the replay once members acknowledge = %+v", result)
	}
}

// A dead owner's live delete that merged the active layers of several disks pivoted them one at a
// time, so only pivoted describes it safely: not_pivoted is refused before anything is recorded.
func TestClusterVMSnapshotSettlementOfSeveralLiveDisksAcceptsOnlyPivoted(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingLiveDelete()
	intent, err := json.Marshal(map[string]any{
		"stage":   "local-intent",
		"command": map[string]any{"kind": "snapshot-delete", "vm": map[string]any{"id": labVMA}},
		"snapshot_delete": map[string]any{
			"before": map[string]any{"domain_state": "running"},
			"target_overlays": []map[string]any{
				{"target": "vda", "path": "/a/top.qcow2", "parent": "/a/base.qcow2", "merge": "active"},
				{"target": "vdb", "path": "/b/top.qcow2", "parent": "/b/base.qcow2", "merge": "active"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := admitClusterVMSnapshotHistory(l.master, clusterVMRequest{IntentJournal: intent}); err != nil {
		t.Fatal(err)
	}
	record := l.record()
	record.PendingSnapshotIntent = clusterBackupHash(intent)
	writeClusterVMRecord(t, l.master, record)
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "needs_attention" {
		t.Fatalf("the move = %+v", result)
	}
	if _, err := l.settle("settle-1", protocol.SnapshotSettleNotPivoted); !errors.Is(err, ErrSnapshotConflict) || !strings.Contains(err.Error(), "on 2 disks") {
		t.Fatalf("not_pivoted of two live disks = %v", err)
	}
	if got := l.record().SnapshotSettlement; got != nil {
		t.Fatalf("a refused outcome was recorded: %+v", got)
	}
	if _, err := l.settle("settle-2", protocol.SnapshotSettlePivoted); err != nil {
		t.Fatalf("pivoted of two live disks = %v", err)
	}
}

// A member's local disks need not appear in the master's managed journal.
// Requiring them there would block snapshot settlement during recovery manifest checks.
func TestClusterVMSnapshotSettlesForMemberLocalStorage(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	record := l.record()
	for i := range record.Spec.Disks {
		record.Spec.Disks[i].StorageID = "member-1-local"
	}
	writeClusterVMRecord(t, l.master, record)
	writeAppliedClusterVMSpec(t, l.member, record.Spec)
	evidence := l.reserveSnapshot("snap-1")
	if err := clusterVMSnapshotSettlementPeer(context.Background(), l.member, evidence, nil, nil); err != nil {
		t.Fatalf("settlement for a VM on member-local storage = %v", err)
	}
	if got := l.record(); got.PendingRecovery != nil || got.LastSettledRecovery == nil {
		t.Fatalf("master record not settled: %+v", got)
	}
}

// The master's storage read for the owner seed (managed journal and libvirt) stalls with a
// hung mount; it must not run under the cluster locks every peer handler needs.
func TestRecordClusterVMInventoryReadsMasterStorageWithoutClusterLocks(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	previous := clusterMasterSharedStorage
	t.Cleanup(func() { clusterMasterSharedStorage = previous })
	read := false
	clusterMasterSharedStorage = func(*Store) map[string]protocol.StorageRegistration {
		read = true
		for name, mu := range map[string]*sync.Mutex{"clusterPeerMu": &clusterPeerMu, "clusterVMMu": &clusterVMMu} {
			if !mu.TryLock() {
				t.Errorf("master storage was read while %s was held", name)
				continue
			}
			mu.Unlock()
		}
		return map[string]protocol.StorageRegistration{}
	}
	inv := clusterVMInventory{HostID: "host-a", Generation: membership.Generation, Observed: map[string]string{}}
	if err := recordClusterVMInventory(s, membership, inv); err != nil || !read {
		t.Fatalf("record inventory = %v, storage read = %t", err, read)
	}
}
