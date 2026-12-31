// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func labPointXML(id string) []byte {
	return []byte("<domainsnapshot><name>nex-" + id + "</name></domainsnapshot>")
}

func labJournal(id string) []byte {
	return []byte(`{"command":{"operation_id":"` + id + `","kind":"snapshot-create"}}`)
}

// labHistory is the history an owner's libvirt and journals hold for points, each with its
// create journal; the last point is current.
func labHistory(vmID string, points ...string) (protocol.ClusterVMSnapshotHistory, map[string][]byte) {
	history := protocol.ClusterVMSnapshotHistory{VMID: vmID, Points: []protocol.ClusterVMSnapshotHistoryItem{}, Journals: []protocol.ClusterVMSnapshotHistoryItem{}}
	items := map[string][]byte{}
	for _, id := range points {
		xml, journal := labPointXML(id), labJournal(id)
		items[clusterBackupHash(xml)], items[clusterBackupHash(journal)] = xml, journal
		history.Points = append(history.Points, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: clusterBackupHash(xml)})
		history.Journals = append(history.Journals, protocol.ClusterVMSnapshotHistoryItem{ID: id, SHA256: clusterBackupHash(journal)})
		history.Current = id
	}
	byID := func(a, b protocol.ClusterVMSnapshotHistoryItem) int { return strings.Compare(a.ID, b.ID) }
	slices.SortFunc(history.Points, byID)
	slices.SortFunc(history.Journals, byID)
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	return history, items
}

func labSnapshotDescriptor(t *testing.T, record clusterVMRecord, id string) protocol.ClusterVMSnapshot {
	t.Helper()
	specSHA, diskSHA, err := clusterVMRecoveryDigests(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.ClusterVMSnapshot{ID: id, VMID: record.VMID, Name: "point " + id, CreatedAt: time.Date(2026, 10, 16, 1, 0, 0, 0, time.UTC),
		SpecRevision: record.Spec.Revision, SpecSHA256: specSHA, DiskIdentitySHA256: diskSHA, Dependencies: &dependencies}
}

// recordPoints gives labVMA the catalog points ids and has owner bind their history, as its
// inventory pass does for points the master does not hold yet.
func (l *migrateLab) recordPoints(owner *Store, ids ...string) protocol.ClusterVMSnapshotHistoryBinding {
	l.t.Helper()
	record := l.record()
	for _, id := range ids {
		record.Snapshots = append(record.Snapshots, labSnapshotDescriptor(l.t, record, id))
	}
	writeClusterVMRecord(l.t, l.master, record)
	history, items := labHistory(labVMA, ids...)
	if bound, err := uploadClusterVMSnapshotHistory(context.Background(), owner, history, items, true); err != nil || !bound {
		l.t.Fatalf("history upload = %t, %v", bound, err)
	}
	binding := l.record().SnapshotHistory
	if binding == nil || binding.NativeSHA256 != history.NativeSHA256 {
		l.t.Fatalf("history was not bound: %+v", l.record())
	}
	return *binding
}

// reserveSnapshot records the master's reservation of a stopped snapshot-create of labVMA, and
// returns the evidence of its completed capture.
func (l *migrateLab) reserveSnapshot(op string) protocol.ClusterVMRecoveryEvidence {
	l.t.Helper()
	record := l.record()
	reservation, err := clusterVMRecoveryReservationFor(record, op, "snapshot-create", strings.Repeat("a", 64), uint64(len(record.Snapshots)+1))
	if err != nil {
		l.t.Fatal(err)
	}
	descriptor := labSnapshotDescriptor(l.t, record, op)
	record.PendingRecovery, record.PendingSnapshot, record.LastSettledRecovery = &reservation, &descriptor, nil
	writeClusterVMRecord(l.t, l.master, record)
	return protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: clusterBackupHash(labJournal(op)), Snapshot: &descriptor}
}

// reservePending records the master's reservation of the snapshot operation kind of labVMA, op,
// on the point target for a revert or a delete, and returns the evidence of its completion.
func (l *migrateLab) reservePending(kind, op, target string) protocol.ClusterVMRecoveryEvidence {
	l.t.Helper()
	if kind == "snapshot-create" {
		return l.reserveSnapshot(op)
	}
	record := l.record()
	point := record.Snapshots[slices.IndexFunc(record.Snapshots, func(s protocol.ClusterVMSnapshot) bool { return s.ID == target })]
	evidence := protocol.ClusterVMRecoveryEvidence{Outcome: "completed", JournalSHA256: clusterBackupHash(labJournal(op))}
	var err error
	if kind == "snapshot-revert" {
		var result protocol.VMCreateSpec
		evidence.Reservation, result, err = clusterVMRevertReservationFor(record, op, strings.Repeat("a", 64), 2, point, record.Spec)
		record.PendingRecoveryResultSpec, evidence.ResultSpec = &result, &result
	} else {
		evidence.Reservation, err = clusterVMDeleteReservationFor(record, op, strings.Repeat("a", 64), 2, point)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	record.PendingRecovery, record.LastSettledRecovery = &evidence.Reservation, nil
	writeClusterVMRecord(l.t, l.master, record)
	return evidence
}

// overlayLayout is labVMA's layout once a snapshot op put an overlay on its disk.
func (l *migrateLab) overlayLayout(op string) *vmhost.MigrationLayout {
	disk := l.libvirt.storage.Path + "/nex/vms/" + labVMAFolder + "/disk-0.qcow2"
	overlay := l.libvirt.storage.Path + "/nex/vms/" + labVMAFolder + "/snapshot-" + op + "-vda.qcow2"
	return &vmhost.MigrationLayout{Spec: l.record().Spec, Disks: []string{overlay}, DiskChains: [][]string{{overlay, disk}}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
}

// Settlement must replace or clear the old layout. Otherwise relocation after owner
// failure could use the pre-snapshot head, which is now a backing file.
func TestClusterVMRelocationAfterASnapshotUsesTheHeadTheSnapshotLeft(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	keepNoFileRecoveryRecords(t)
	l.reportLayout("member-1")
	staleHead := l.record().Layout.Disks[0]

	first := l.reserveSnapshot("snap-1")
	history, items := labHistory(labVMA, "snap-1")
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.member, history, items, false); err != nil {
		t.Fatal(err)
	}
	binding, _ := history.Binding()
	// An owner that settles without its layout (as an inventory settlement does) leaves none.
	if err := clusterVMSnapshotSettlementPeer(context.Background(), l.member, first, &binding, nil); err != nil {
		t.Fatal(err)
	}
	if got := l.record(); got.Layout != nil || got.SnapshotHistory == nil || *got.SnapshotHistory != binding {
		t.Fatalf("settled record keeps the pre-snapshot layout or lost its history: %+v", got)
	}
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-stale", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "has no disk layout recorded") {
		t.Fatalf("relocation without the post-snapshot layout = %+v", result)
	}

	l.powerOn("member-1")
	second := l.reserveSnapshot("snap-2")
	history, items = labHistory(labVMA, "snap-1", "snap-2")
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.member, history, items, false); err != nil {
		t.Fatal(err)
	}
	binding, _ = history.Binding()
	layout := l.overlayLayout("snap-2")
	if err := clusterVMSnapshotSettlementPeer(context.Background(), l.member, second, &binding, layout); err != nil {
		t.Fatal(err)
	}
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "succeeded" {
		t.Fatalf("relocation = %+v", result)
	}
	got := l.record()
	if got.HostID != "master-1" || got.Layout == nil || got.Layout.Disks[0] == staleHead || got.Layout.Disks[0] != layout.Disks[0] {
		t.Fatalf("relocated onto head %+v, want %s", got.Layout, layout.Disks[0])
	}
	if l.libvirt.native["master-1:"+labVMA] != binding.NativeSHA256 || len(got.Snapshots) != 2 {
		t.Fatalf("the target did not adopt the history: %v, %+v", l.libvirt.native, got.Snapshots)
	}
}

func TestClusterVMMigrateRelocatesAStoppedVMWithItsSnapshots(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	binding := l.recordPoints(l.master, "point-a", "point-b")
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("move = %+v", result)
	}
	got := l.record()
	if got.HostID != "member-1" || got.PendingMigration != nil || len(got.Snapshots) != 2 || got.SnapshotHistory == nil || *got.SnapshotHistory != binding {
		t.Fatalf("relocated record = %+v", got)
	}
	if l.libvirt.native["member-1:"+labVMA] != binding.NativeSHA256 || len(l.libvirt.staged["member-1"]) != 4 {
		t.Fatalf("target history = %v, staged %d items", l.libvirt.native, len(l.libvirt.staged["member-1"]))
	}
}

func TestClusterVMMigrateRefusesAVMWhoseSnapshotHistoryIsNotRecorded(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "point-a")}
	writeClusterVMRecord(t, l.master, record)
	if result := l.move("move-1", "member-1"); result.Status != "failed" || !strings.Contains(result.Error, "has no snapshot history recorded") {
		t.Fatalf("move = %+v", result)
	}
	if l.libvirt.called("member-1:import") != 0 {
		t.Fatal("an unrecorded history reached the target")
	}
}

// A live move detaches the source's snapshot metadata only while its libvirt shows the history
// the master holds, and the target adopts that history before the move is finished; until
// then snapshot operations stay refused.
func TestClusterVMMigrateMovesARunningVMWithItsSnapshotsLive(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	binding := l.recordPoints(l.master, "point-a")
	l.libvirt.native = map[string]string{"master-1:" + labVMA: "other"}
	if result := l.move("move-stale", "member-1"); result.Status != "failed" || l.record().HostID != "master-1" {
		t.Fatalf("live move of a VM whose points differ from the master's history = %+v", result)
	}
	l.libvirt.native["master-1:"+labVMA] = binding.NativeSHA256
	l.libvirt.during = func(host, step string) {
		if step == "adopt" {
			if err := clusterVMMigrationBusy(l.record()); err == nil {
				t.Error("snapshot operations were admitted before the target adopted the history")
			}
		}
	}
	if result := l.move("move-1", "member-1"); result.Status != "succeeded" {
		t.Fatalf("live move = %+v", result)
	}
	if got := l.record(); got.HostID != "member-1" || got.PendingMigration != nil || l.libvirt.native["member-1:"+labVMA] != binding.NativeSHA256 {
		t.Fatalf("after the live move: %+v, %v", got, l.libvirt.native)
	}
}

func TestClusterVMMigrationBusyUntilTheTargetAdoptsTheHistory(t *testing.T) {
	record := labOwnedVM(labVMA, "member-1")
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "master-1", TargetHostID: "member-1", Live: true, Stage: clusterVMMigrateReleaseSource}
	if clusterVMMigrationBusy(record) == nil {
		t.Fatal("a live move released snapshot operations before the target adopted the VM's history")
	}
	record.PendingMigration.Adopted = true
	if clusterVMMigrationBusy(record) == nil {
		t.Fatal("adoption released snapshot operations before the target activated the VM")
	}
	record.PendingMigration.Activated = true
	if err := clusterVMMigrationBusy(record); err != nil {
		t.Fatalf("an adopted move still refuses: %v", err)
	}
}

// The owner died during a snapshot operation. The relocation's target resolves it from shared
// storage, and the master settles it with the history and layout after it before importing.
func TestClusterVMMigrateResolvesADeadOwnersPendingSnapshot(t *testing.T) {
	for _, tc := range []struct{ kind, outcome string }{
		{"snapshot-create", "completed"}, {"snapshot-create", "failed-before-effects"},
		{"snapshot-revert", "completed"}, {"snapshot-revert", "failed-before-effects"},
		{"snapshot-delete", "completed"},
	} {
		t.Run(tc.kind+" "+tc.outcome, func(t *testing.T) {
			l := newMigrateLab(t, "member-1", "stopped")
			l.reportLayout("member-1")
			l.recordPoints(l.member, "point-a")
			before := l.record()
			evidence := l.reservePending(tc.kind, "snap-orphan", "point-a")
			intent := []byte(`{"stage":"local-intent"}`)
			if err := admitClusterVMSnapshotHistory(l.master, clusterVMRequest{IntentJournal: intent}); err != nil {
				t.Fatal(err)
			}
			record := l.record()
			record.PendingSnapshotIntent = clusterBackupHash(intent)
			writeClusterVMRecord(t, l.master, record)
			layout := *l.overlayLayout("snap-orphan")
			var want protocol.ClusterVMSnapshotHistory
			l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
				if !bytes.Equal(step.Intent, intent) || step.History == nil || step.History.Current != "point-a" || *step.Reservation != evidence.Reservation ||
					len(l.libvirt.staged["master-1"]) != 2 {
					t.Errorf("resolve step = %+v, staged %d items", step, len(l.libvirt.staged["master-1"]))
				}
				resolution := vmhost.OrphanSnapshotResolution{Outcome: tc.outcome, Journal: labJournal("snap-orphan"), Layout: *step.Layout, History: step.History, Evidence: evidence}
				resolution.Evidence.Outcome = tc.outcome
				if tc.outcome != "completed" {
					resolution.Evidence.Snapshot, resolution.Evidence.ResultSpec = nil, nil
					return resolution
				}
				layout.Spec = before.Spec
				if evidence.ResultSpec != nil {
					layout.Spec = *evidence.ResultSpec
				}
				resolution.Layout = layout
				var items map[string][]byte
				switch tc.kind {
				case "snapshot-create":
					want, items = labHistory(labVMA, "point-a", "snap-orphan")
				case "snapshot-revert":
					want, items = labHistory(labVMA, "point-a")
					reverted := labPointXML("point-a-reverted")
					want.Points[0].SHA256, items[clusterBackupHash(reverted)] = clusterBackupHash(reverted), reverted
					want.Journals = append(want.Journals, protocol.ClusterVMSnapshotHistoryItem{ID: "snap-orphan", SHA256: clusterBackupHash(labJournal("snap-orphan"))})
					items[clusterBackupHash(labJournal("snap-orphan"))] = labJournal("snap-orphan")
					want.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(want.Current, want.Points)
				case "snapshot-delete":
					resolution.History = nil
					return resolution
				}
				resolution.History = &want
				for _, item := range slices.Concat(want.Points, want.Journals) {
					if !slices.Contains(slices.Concat(step.History.Points, step.History.Journals), item) {
						resolution.Items = append(resolution.Items, protocol.ClusterVMSnapshotHistoryBlob{SHA256: item.SHA256, Data: items[item.SHA256]})
					}
				}
				return resolution
			}
			l.powerOff("member-1")
			if result := l.move("move-unconfirmed", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "pending snapshot") {
				t.Fatalf("relocation of a VM with a pending snapshot operation, owner not confirmed off = %+v", result)
			}
			if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "succeeded" {
				t.Fatalf("relocation = %+v", result)
			}
			got := l.record()
			if got.HostID != "master-1" || got.PendingRecovery != nil || got.PendingRecoveryResultSpec != nil || got.PendingSnapshotIntent != "" ||
				got.Spec.HostID != "master-1" {
				t.Fatalf("relocated record = %+v", got)
			}
			adopted := l.libvirt.native["master-1:"+labVMA]
			switch {
			case tc.outcome != "completed":
				if !reflect.DeepEqual(got.Snapshots, before.Snapshots) || got.Layout.Disks[0] == layout.Disks[0] || got.Spec.Revision != before.Spec.Revision+1 ||
					got.SnapshotHistory == nil || *got.SnapshotHistory != *before.SnapshotHistory || adopted != got.SnapshotHistory.NativeSHA256 {
					t.Fatalf("operation that did not take effect: snapshots %+v, layout %+v, spec revision %d", got.Snapshots, got.Layout, got.Spec.Revision)
				}
			case tc.kind == "snapshot-delete":
				if len(got.Snapshots) != 0 || got.SnapshotHistory != nil || got.Layout.Disks[0] != layout.Disks[0] || adopted != "" {
					t.Fatalf("finished delete: snapshots %+v, history %+v, layout %+v, adopted %q", got.Snapshots, got.SnapshotHistory, got.Layout, adopted)
				}
			default:
				revision := before.Spec.Revision + 1
				if tc.kind == "snapshot-revert" {
					revision++ // the revert's definition, then the move's
				}
				if len(got.Snapshots) != len(want.Points) || got.Layout.Disks[0] != layout.Disks[0] || got.Spec.Revision != revision ||
					adopted != want.NativeSHA256 || got.SnapshotHistory.NativeSHA256 != want.NativeSHA256 {
					t.Fatalf("operation that took effect: snapshots %+v, layout %+v, spec revision %d, adopted %s", got.Snapshots, got.Layout, got.Spec.Revision, adopted)
				}
			}
		})
	}
}

// A dead master's VM with points is relocated by the promoted member from the history the
// paged authority replicated to it.
func TestClusterVMMigratePromotedMasterRelocatesWithTheReplicatedHistory(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	ConvergeClusterAuthority(context.Background(), l.member, 5*time.Second)
	l.reportLayout("master-1")
	binding := l.recordPoints(l.master, "point-a", "point-b")
	pushReplicas(t, l.master)
	l.powerOff("master-1")
	if result := ExecuteClusterPromotion(context.Background(), l.member, promoteCommand("promote-1", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	writeAppliedClusterStorage(t, l.member, l.libvirt.storage)
	cmd := l.command("move-1", "member-1")
	cmd.Cluster.Membership.MasterHostID = "member-1"
	if result := ExecuteClusterVMMigrate(context.Background(), l.member, cmd, nil); result.Status != "succeeded" {
		t.Fatalf("relocation = %+v", result)
	}
	if got := clusterVMRecords(t, l.member)[labVMA]; got.HostID != "member-1" || got.SnapshotHistory == nil || *got.SnapshotHistory != binding ||
		l.libvirt.native["member-1:"+labVMA] != binding.NativeSHA256 {
		t.Fatalf("relocated record = %+v, adopted %v", got, l.libvirt.native)
	}
}

type fakeSnapshotHistoryHost struct {
	history protocol.ClusterVMSnapshotHistory
	items   map[string][]byte
	err     error
}

func (f fakeSnapshotHistoryHost) native(context.Context, *Store, string) (string, error) {
	return f.history.NativeSHA256, nil
}

func (f fakeSnapshotHistoryHost) export(context.Context, *Store, string, string) (protocol.ClusterVMSnapshotHistory, map[string][]byte, error) {
	return f.history, f.items, f.err
}

// The owner's next inventory pass binds points created before history binding was available.
func TestClusterVMSnapshotHistoryIsBackfilledByTheOwner(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	ConvergeClusterAuthority(context.Background(), l.member, 5*time.Second)
	record := l.record()
	record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "point-a")}
	writeClusterVMRecord(t, l.master, record)
	pushReplicas(t, l.master)
	history, items := labHistory(labVMA, "point-a")
	previousHost := clusterVMSnapshotHistoryHost
	clusterVMSnapshotHistoryHost = fakeSnapshotHistoryHost{history: history, items: items}
	t.Cleanup(func() { clusterVMSnapshotHistoryHost = previousHost })
	backfillClusterVMSnapshotHistories(context.Background(), l.member)
	binding, _ := history.Binding()
	if got := l.record().SnapshotHistory; got == nil || *got != binding {
		t.Fatalf("backfilled binding = %+v", got)
	}
}

// countingSnapshotHistoryHost counts the histories it exports for upload.
type countingSnapshotHistoryHost struct {
	fakeSnapshotHistoryHost
	exports *atomic.Int32
}

func (c countingSnapshotHistoryHost) export(ctx context.Context, s *Store, vmID, operationID string) (protocol.ClusterVMSnapshotHistory, map[string][]byte, error) {
	c.exports.Add(1)
	return c.fakeSnapshotHistoryHost.export(ctx, s, vmID, operationID)
}

// Report the first unanswered upload to the inventory loop so it marks the master
// unreachable immediately. Waiting for a timeout per VM keeps the worker polling it.
func TestSnapshotHistoryBackfillStopsAtAMasterThatDoesNotAnswer(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	ConvergeClusterAuthority(context.Background(), l.member, 5*time.Second)
	for _, id := range []string{labVMA, "22222222-2222-4222-8222-222222222222"} {
		record := l.record()
		record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "point-a")}
		record.VMID = id // the pass reads only the owner, the points and the binding
		writeClusterVMRecord(t, l.master, record)
	}
	pushReplicas(t, l.master)
	history, items := labHistory(labVMA, "point-a")
	var exports atomic.Int32
	previousHost := clusterVMSnapshotHistoryHost
	clusterVMSnapshotHistoryHost = countingSnapshotHistoryHost{fakeSnapshotHistoryHost{history: history, items: items}, &exports}
	t.Cleanup(func() { clusterVMSnapshotHistoryHost = previousHost })
	silent := silentMasterURL(t)
	peer, err := loadClusterPeer(l.member)
	if err != nil {
		t.Fatal(err)
	}
	peer.MasterURL = silent
	if err := saveClusterPeer(l.member, peer); err != nil {
		t.Fatal(err)
	}
	if err := backfillClusterVMSnapshotHistories(context.Background(), l.member); !clusterMasterUnreachable(err) || exports.Load() != 1 {
		t.Fatalf("backfill = %v after %d uploads; want the silent master's failure after the first", err, exports.Load())
	}
}

func settleOnMaster(t *testing.T, s *Store, evidence protocol.ClusterVMRecoveryEvidence, binding *protocol.ClusterVMSnapshotHistoryBinding, layout *vmhost.MigrationLayout) error {
	t.Helper()
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	return settleClusterVMSnapshotStateLocked(s, &state, membership, evidence.Reservation.OwnerHostID, evidence, binding, layout)
}

// An upload interrupted before its items arrived binds nothing; the owner's retry completes it,
// and the settlement and its replay bind the same history. Unbound uploads are collected.
func TestClusterVMSnapshotHistoryUploadAndSettlementReplay(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	evidence := l.reserveSnapshot("snap-1")
	history, items := labHistory(labVMA, "snap-1")
	binding, _ := history.Binding()
	reply, err := storeClusterVMSnapshotHistoryUpload(l.master, "master-1", labVMA, protocol.ClusterVMSnapshotHistoryRequest{History: history})
	if err != nil || len(reply.Missing) != 2 {
		t.Fatalf("manifest-only upload = %+v, %v", reply, err)
	}
	if err := settleOnMaster(t, l.master, evidence, &binding, nil); err == nil || !strings.Contains(err.Error(), "not completely stored") {
		t.Fatalf("settlement with an incomplete history = %v", err)
	}
	if got := l.record(); got.PendingRecovery == nil || got.SnapshotHistory != nil {
		t.Fatalf("a refused settlement changed the record: %+v", got)
	}
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.master, history, items, false); err != nil {
		t.Fatal(err)
	}
	layout := l.overlayLayout("snap-1")
	for range 2 {
		if err := settleOnMaster(t, l.master, evidence, &binding, layout); err != nil {
			t.Fatalf("settlement or its replay: %v", err)
		}
	}
	if got := l.record(); got.PendingRecovery != nil || got.SnapshotHistory == nil || *got.SnapshotHistory != binding || got.Layout.Disks[0] != layout.Disks[0] {
		t.Fatalf("settled record = %+v", got)
	}
	wrongJournal := evidence
	wrongJournal.JournalSHA256 = strings.Repeat("f", 64)
	record := l.record()
	if err := bindClusterVMSnapshotSettlement(l.master, &record, wrongJournal, &binding, nil); err == nil || !strings.Contains(err.Error(), "settled operation's journal") {
		t.Fatalf("a history without the settled journal = %v", err)
	}

	stale, staleItems := labHistory(labVMA, "snap-other")
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.master, stale, staleItems, false); err != nil {
		t.Fatal(err)
	}
	staleBinding, _ := stale.Binding()
	setAgentSeam(t, &clusterVMSnapshotHistoryGrace, 0)
	clusterBackupAuthorityMu.Lock()
	err = gcClusterVMSnapshotHistories(l.master)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadClusterVMSnapshotHistory(l.master, staleBinding.SHA256); !os.IsNotExist(err) {
		t.Fatalf("an unbound upload was kept: %v", err)
	}
	if _, items, err := clusterVMSnapshotHistoryBundle(l.master, binding); err != nil || len(items) != 2 {
		t.Fatalf("the bound history was collected: %v", err)
	}
}

// History items larger than a frame are split into chunks and reassembled on a member and on
// promotion.
func TestClusterVMSnapshotHistoryRidesThePagedAuthority(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	large := bytes.Repeat([]byte("<disk/>"), 100<<10)
	history := protocol.ClusterVMSnapshotHistory{VMID: labVMA, Current: "point-a",
		Points: []protocol.ClusterVMSnapshotHistoryItem{{ID: "point-a", SHA256: clusterBackupHash(large)}}, Journals: []protocol.ClusterVMSnapshotHistoryItem{}}
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	if err := writeClusterVMSnapshotHistory(s, history); err != nil {
		t.Fatal(err)
	}
	if err := writeClusterVMSnapshotHistoryItem(s, protocol.ClusterVMSnapshotHistoryBlob{SHA256: clusterBackupHash(large), Data: large}); err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Lock()
	manifest, err := stageClusterBackupAuthorityFromStore(s)
	clusterBackupAuthorityMu.Unlock()
	if err != nil || manifest == nil || manifest.SnapshotHistories != 1 || manifest.SnapshotHistoryItems != 1 {
		t.Fatalf("manifest = %+v, %v", manifest, err)
	}
	auth, err := loadClusterBackupAuthorityPages(s, manifest)
	if err != nil || len(auth.SnapshotHistoryItems) != 1 || !bytes.Equal(auth.SnapshotHistoryItems[0].Data, large) {
		t.Fatalf("decoded authority lost the item: %v", err)
	}
	root, _, release, err := stageClusterBackupAuthorityActivationPages(s, manifest, 2)
	if err != nil {
		t.Fatal(err)
	}
	release()
	binding, _ := history.Binding()
	adopted := filepath.Join(s.dir, root, clusterVMSnapshotHistoryDir)
	if data, err := os.ReadFile(filepath.Join(adopted, "items", clusterBackupHash(large))); err != nil || !bytes.Equal(data, large) {
		t.Fatalf("promotion did not adopt the item: %v", err)
	}
	if _, err := os.Stat(filepath.Join(adopted, "manifests", binding.SHA256+".json")); err != nil {
		t.Fatalf("promotion did not adopt the manifest: %v", err)
	}
}

// R5/R6: a VM that moved reverts on its current host to a point captured on its old one.
func TestSnapshotRevertReservationAcceptsAPointCapturedOnAnotherHost(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	current := *clusterVMTestSpec(vmID, "host-a")
	if err := clusterVMLocal(s, current.ID, "define", nil, true, &current, nil); err != nil {
		t.Fatal(err)
	}
	captured := current
	captured.HostID = "host-0"
	captured.CPU.Count = 2
	specSHA, diskSHA, err := clusterVMRecoveryDigests(captured)
	if err != nil {
		t.Fatal(err)
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
	if err != nil {
		t.Fatal(err)
	}
	target := protocol.ClusterVMSnapshot{ID: "point-old-host", VMID: vmID, Name: "before the move", CreatedAt: time.Date(2026, 10, 16, 2, 0, 0, 0, time.UTC),
		SpecRevision: captured.Revision, SpecSHA256: specSHA, DiskIdentitySHA256: diskSHA, Dependencies: &dependencies}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	if err == nil {
		record := state.VMs[vmID]
		record.State, record.Snapshots = "stopped", []protocol.ClusterVMSnapshot{target}
		state.VMs[vmID] = record
		err = saveClusterVMs(s, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "revert-1", Kind: "snapshot-revert", VM: &current,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
	expected, err := protocol.ClusterVMSnapshotRevertSpec(captured, current)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := json.Marshal(map[string]any{"stage": "local-intent", "snapshot_revert": map[string]any{"result_spec": expected}})
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := ReserveClusterVMSnapshotRevert(context.Background(), s, command, 2, strings.Repeat("b", 64), captured, intent)
	if err != nil {
		t.Fatalf("revert to a point captured on another host: %v", err)
	}
	record := clusterVMRecords(t, s)[vmID]
	result := record.PendingRecoveryResultSpec
	if reservation.OwnerHostID != "host-a" || result == nil || result.HostID != "host-a" || result.CPU.Count != current.CPU.Count {
		t.Fatalf("revert result = %+v (reservation %+v)", result, reservation)
	}
	// The intent travels with the reservation, so a relocation can resolve the revert if this
	// owner dies before settling it.
	if stored, err := loadClusterVMSnapshotHistoryItem(s, record.PendingSnapshotIntent); err != nil || !bytes.Equal(stored, intent) {
		t.Fatalf("revert intent on the master = %q, %v", stored, err)
	}
	if !clusterVMOrphanSnapshot(record) {
		t.Fatal("a revert whose intent the master holds is not resolvable after its owner dies")
	}
}

// pendingOrphanCreate leaves labVMA, owned by member-1 with the point point-a, with a pending
// capture whose intent the master holds, which a relocation's target resolves as completed.
func (l *migrateLab) pendingOrphanCreate() {
	l.t.Helper()
	l.reportLayout("member-1")
	l.recordPoints(l.member, "point-a")
	evidence := l.reserveSnapshot("snap-orphan")
	intent := []byte(`{"stage":"local-intent"}`)
	if err := admitClusterVMSnapshotHistory(l.master, clusterVMRequest{IntentJournal: intent}); err != nil {
		l.t.Fatal(err)
	}
	record := l.record()
	record.PendingSnapshotIntent = clusterBackupHash(intent)
	writeClusterVMRecord(l.t, l.master, record)
	layout := *l.overlayLayout("snap-orphan")
	l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
		want, items := labHistory(labVMA, "point-a", "snap-orphan")
		resolution := vmhost.OrphanSnapshotResolution{Outcome: "completed", Journal: labJournal("snap-orphan"), Layout: layout, History: &want, Evidence: evidence}
		for _, item := range slices.Concat(want.Points, want.Journals) {
			if !slices.Contains(slices.Concat(step.History.Points, step.History.Journals), item) {
				resolution.Items = append(resolution.Items, protocol.ClusterVMSnapshotHistoryBlob{SHA256: item.SHA256, Data: items[item.SHA256]})
			}
		}
		return resolution
	}
}

// The owner answers again after the relocation was recorded and before its pending snapshot was
// resolved: the operator's confirmation no longer holds, so the target must not resolve it.
func TestClusterVMMigrateDoesNotResolveTheSnapshotOfAnOwnerThatAnswersAgain(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingOrphanCreate()
	record := l.record()
	next := record.Spec
	next.HostID, next.Revision = "master-1", next.Revision+1
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "member-1", TargetHostID: "master-1",
		Stage: clusterVMMigrateTargetDefined, Next: next, SourcePoweredOff: true, Layout: record.Layout}
	writeClusterVMRecord(t, l.master, record)
	l.reconcile()
	got := l.record()
	if l.libvirt.called("master-1:resolve") != 0 || got.HostID != "member-1" || got.PendingRecovery == nil || got.PendingMigration != nil ||
		got.LastMigration == nil || got.LastMigration.Status != "failed" || !strings.Contains(got.LastMigration.Error, "pending snapshot") {
		t.Fatalf("resolved %d times; record %+v, last move %+v", l.libvirt.called("master-1:resolve"), got, got.LastMigration)
	}
}

// Once the move settled the dead owner's snapshot from the target's evidence, a failed import
// keeps the move recorded and is retried; failing it back would leave the owner's own journal
// of the operation conflicting with the record when it returns.
func TestClusterVMMigrateIsNotFailedBackAfterItResolvedTheOwnersSnapshot(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingOrphanCreate()
	l.powerOff("member-1")
	l.libvirt.fail["master-1:import"] = errors.New("target placement refused: network missing")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "needs_attention" || !strings.Contains(result.Error, "network missing") {
		t.Fatalf("failed import after the resolution = %+v", result)
	}
	if got := l.record(); got.HostID != "member-1" || got.PendingRecovery != nil || got.PendingMigration == nil || !got.PendingMigration.Resolved {
		t.Fatalf("record after the failed import = %+v", got)
	}
	delete(l.libvirt.fail, "master-1:import")
	l.reconcile()
	if got := l.record(); got.HostID != "master-1" || got.LastMigration == nil || got.LastMigration.Status != "succeeded" || len(got.Snapshots) != 2 {
		t.Fatalf("retried move = %+v", got)
	}
}

// Check the target before settling the dead owner's snapshot. A refusal must leave
// the snapshot untouched so the move can safely return to the owner.
func TestClusterVMMigrateChecksTheTargetBeforeResolvingTheOwnersSnapshot(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingOrphanCreate()
	l.powerOff("member-1")
	l.libvirt.fail["master-1:admit"] = errors.New("target placement refused: network missing")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "network missing") {
		t.Fatalf("relocation to a target that refuses the VM = %+v", result)
	}
	if got := l.record(); l.libvirt.called("master-1:resolve") != 0 || got.HostID != "member-1" || got.PendingRecovery == nil || got.PendingMigration != nil {
		t.Fatalf("resolved %d times; record %+v", l.libvirt.called("master-1:resolve"), got)
	}
}

// A move that settled the dead owner's snapshot is never failed back, so a target that keeps
// refusing the import would hold the VM for good: a new move request hands it to another target
// once the old one undid its part. The old operation ends failed, reported from the background as
// a live transfer's result is, since the command answers only the new one.
func TestClusterVMMigrateResolvedMoveIsHandedToAnotherTarget(t *testing.T) {
	l := newMigrateLabOf(t, 2, "member-1", "stopped")
	l.pendingOrphanCreate()
	l.powerOff("member-1")
	l.libvirt.fail["master-1:import"] = errors.New("target placement refused: network missing")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "needs_attention" {
		t.Fatalf("failed import after the resolution = %+v", result)
	}
	if result := l.move("move-1", "member-2"); result.Status != "needs_attention" {
		t.Fatalf("a redelivered move took a new target = %+v", result)
	}
	if result := l.move("move-2", "master-1"); result.Status != "failed" || !strings.Contains(result.Error, "already being moved to host master-1") {
		t.Fatalf("a new move to the same target = %+v", result)
	}
	transferred := make(chan protocol.Result, 2)
	if result := ExecuteClusterVMMigrate(context.Background(), l.master, l.command("move-2", "member-2"), func(r protocol.Result) { transferred <- r }); result.Status != "succeeded" {
		t.Fatalf("move handed to another target = %+v", result)
	}
	select {
	case old := <-transferred:
		if old.OperationID != "move-1" || old.Status != "failed" || old.Error != "Replaced by a new move to host member-2 (operation move-2)." {
			t.Fatalf("the handed-over operation reported %+v", old)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the handed-over operation reported no result")
	}
	if got := l.record(); got.HostID != "member-2" || got.Spec.HostID != "member-2" || len(got.Snapshots) != 2 || l.libvirt.called("master-1:abort") != 1 ||
		l.libvirt.called("member-2:resolve") != 0 || l.libvirt.state("member-2", labVMA) != "shut off" {
		t.Fatalf("record %+v; aborted %d, resolved again %d", got, l.libvirt.called("master-1:abort"), l.libvirt.called("member-2:resolve"))
	}
}

// The resolve step's work outlasts the master's request: a delete's commit can take longer than
// any request. The move asked the target to resolve the operation, which may change shared
// storage from then on, so an unfinished or failed answer is retried, never failed back to the
// owner, even once the owner answers again.
func TestClusterVMMigrateResolveIsRetriedOnceItBegan(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingOrphanCreate()
	resolve, release := l.libvirt.onResolve, make(chan struct{})
	runs := 0
	l.libvirt.onResolve = func(step clusterVMMigrateStep) vmhost.OrphanSnapshotResolution {
		runs++
		<-release
		return resolve(step)
	}
	setAgentSeam(t, &clusterVMResolveWait, 50*time.Millisecond)
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "running" || !strings.Contains(result.Error, "still resolving") {
		t.Fatalf("relocation while the resolve works = %+v", result)
	}
	if got := l.record(); got.PendingMigration == nil || !got.PendingMigration.Resolving || got.PendingRecovery == nil || l.libvirt.called("master-1:abort") != 0 {
		t.Fatalf("record while the resolve works = %+v", got)
	}
	l.powerOn("member-1")
	close(release)
	l.reconcile()
	if got := l.record(); got.HostID != "master-1" || got.LastMigration == nil || got.LastMigration.Status != "succeeded" || len(got.Snapshots) != 2 || runs != 1 {
		t.Fatalf("move after the resolve finished = %+v, resolve ran %d times", got, runs)
	}
}

// A layout the owner took before a snapshot settled may reach the master after the settlement
// recorded the snapshot's layout; it must not turn the record back to the pre-snapshot head.
func TestClusterVMLayoutTakenBeforeASnapshotDoesNotReplaceItsLayout(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	spec := l.record().Spec
	inventory := func(layout vmhost.MigrationLayout, history string) clusterVMInventory {
		return clusterVMInventory{HostID: "member-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{spec},
			Storage: map[string]protocol.StorageIdentity{l.libvirt.storage.ID: l.libvirt.storage.Identity}, Observed: map[string]string{labVMA: "shut off"},
			Layouts: map[string]vmhost.MigrationLayout{labVMA: layout}, LayoutHistories: map[string]string{labVMA: history}}
	}
	disk := l.libvirt.storage.Path + "/nex/vms/" + labVMAFolder + "/disk-0.qcow2"
	stale := inventory(vmhost.MigrationLayout{Spec: spec, Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}, "")
	evidence := l.reserveSnapshot("snap-1")
	history, items := labHistory(labVMA, "snap-1")
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.member, history, items, false); err != nil {
		t.Fatal(err)
	}
	binding, _ := history.Binding()
	layout := l.overlayLayout("snap-1")
	if err := clusterVMSnapshotSettlementPeer(context.Background(), l.member, evidence, &binding, layout); err != nil {
		t.Fatal(err)
	}
	if err := recordClusterVMInventory(l.master, membership, stale); err != nil {
		t.Fatal(err)
	}
	if got := l.record().Layout; got == nil || got.Disks[0] != layout.Disks[0] {
		t.Fatalf("a layout taken before the snapshot replaced its layout: %+v", got)
	}
	later := *l.overlayLayout("snap-1-later")
	if err := recordClusterVMInventory(l.master, membership, inventory(later, binding.NativeSHA256)); err != nil {
		t.Fatal(err)
	}
	if got := l.record().Layout; got == nil || got.Disks[0] != later.Disks[0] {
		t.Fatalf("a layout taken after the snapshot was not recorded: %+v", got)
	}
}

// A backfill exported before a revert settled must not replace the revert's history: the
// catalog is the same, but the current point and the revert's journal are not.
func TestClusterVMSnapshotHistoryBackfillDoesNotUndoARevert(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.recordPoints(l.member, "point-a", "point-b")
	before, beforeItems := labHistory(labVMA, "point-a", "point-b")
	evidence := l.reservePending("snapshot-revert", "revert-1", "point-a")
	after, afterItems := labHistory(labVMA, "point-a", "point-b")
	after.Current = "point-a"
	after.Journals = append(after.Journals, protocol.ClusterVMSnapshotHistoryItem{ID: "revert-1", SHA256: evidence.JournalSHA256})
	afterItems[evidence.JournalSHA256] = labJournal("revert-1")
	after.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(after.Current, after.Points)
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.member, after, afterItems, false); err != nil {
		t.Fatal(err)
	}
	binding, _ := after.Binding()
	if err := settleOnMaster(t, l.master, evidence, &binding, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.member, before, beforeItems, true); err == nil {
		t.Fatal("a history exported before the revert was bound after it")
	}
	if got := l.record().SnapshotHistory; got == nil || *got != binding {
		t.Fatalf("binding after the stale backfill = %+v, want %+v", got, binding)
	}
}

// While a member is down the master's publication is incomplete; its own VMs' histories are
// still backfilled.
func TestClusterVMSnapshotHistoryIsBackfilledWhileAMemberIsDown(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "point-a")}
	writeClusterVMRecord(t, l.master, record)
	history, items := labHistory(labVMA, "point-a")
	previousHost := clusterVMSnapshotHistoryHost
	clusterVMSnapshotHistoryHost = fakeSnapshotHistoryHost{history: history, items: items}
	t.Cleanup(func() { clusterVMSnapshotHistoryHost = previousHost })
	// member-1 died before reporting at the current generation.
	l.powerOff("member-1")
	clusterVMMu.Lock()
	state, err := loadClusterVMs(l.master)
	if err == nil {
		delete(state.Inventory, "member-1")
		err = saveClusterVMs(l.master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterVMInventory(context.Background(), l.master); !errors.Is(err, errClusterVMInventoryIncomplete) {
		t.Fatalf("publication with a member down = %v", err)
	}
	binding, _ := history.Binding()
	if got := l.record().SnapshotHistory; got == nil || *got != binding {
		t.Fatalf("backfilled binding = %+v", got)
	}
}

// Oversized optional layout must not discard the exact history binding that still fits.
func TestClusterVMSnapshotSettlesWithHistoryWhenItsLayoutDoesNotFit(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	evidence := l.reserveSnapshot("snap-1")
	history, items := labHistory(labVMA, "snap-1")
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.master, history, items, false); err != nil {
		t.Fatal(err)
	}
	binding, _ := history.Binding()
	layout := l.overlayLayout("snap-1")
	layout.Disks[0] = strings.Repeat("x", protocol.ClusterReplicaLimit)
	if err := settleOnMaster(t, l.master, evidence, &binding, layout); err != nil {
		t.Fatalf("settlement whose layout does not fit = %v", err)
	}
	if got := l.record(); got.PendingRecovery != nil || got.LastSettledRecovery == nil || len(got.Snapshots) != 1 || got.Layout != nil || got.SnapshotHistory == nil || *got.SnapshotHistory != binding {
		t.Fatalf("settled record = %+v", got)
	}
}

// A history no retry can export, or that is not valid, settles the operation unbound instead of
// holding its settlement up on every redrive. A failure a retry can clear (libvirt restarting,
// the engine lock taken) is returned: settling unbound would drop the layout a relocation needs.
func TestClusterVMSnapshotSettlesUnboundWhenItsHistoryCannotBeExported(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	previous := clusterVMSnapshotHistoryHost
	t.Cleanup(func() { clusterVMSnapshotHistoryHost = previous })
	invalid, items := labHistory(labVMA, "snap-1")
	invalid.Journals = nil
	unportable := errors.Join(vmhost.ErrSnapshotHistoryUnportable, errors.New("snapshot history item exceeds its size limit"))
	for _, host := range []fakeSnapshotHistoryHost{{err: unportable}, {history: invalid, items: items}} {
		clusterVMSnapshotHistoryHost = host
		if binding, err := uploadClusterVMSettlementHistory(context.Background(), l.member, labVMA, "snap-1"); err != nil || binding != nil {
			t.Fatalf("settlement history = %+v, %v", binding, err)
		}
	}
	for _, transient := range []error{vmhost.ErrOwnershipUnconfirmed, context.Canceled} {
		clusterVMSnapshotHistoryHost = fakeSnapshotHistoryHost{err: transient}
		if binding, err := uploadClusterVMSettlementHistory(context.Background(), l.member, labVMA, "snap-1"); !errors.Is(err, transient) || binding != nil {
			t.Fatalf("settlement history after a transient export failure = %+v, %v", binding, err)
		}
	}
}

func TestClusterVMSnapshotPeerSettlementOmitsOnlyOversizedLayout(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	keepNoFileRecoveryRecords(t)
	evidence := l.reserveSnapshot("snap-large")
	history, items := labHistory(labVMA, "snap-large")
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.member, history, items, false); err != nil {
		t.Fatal(err)
	}
	binding, _ := history.Binding()
	layout := l.overlayLayout("snap-large")
	layout.Disks[0] = strings.Repeat("x", protocol.ClusterReplicaLimit)
	for range 2 {
		if err := clusterVMSnapshotSettlementPeer(context.Background(), l.member, evidence, &binding, layout); err != nil {
			t.Fatalf("oversized settlement or replay: %v", err)
		}
	}
	if got := l.record(); got.PendingRecovery != nil || got.LastSettledRecovery == nil ||
		!reflect.DeepEqual(*got.LastSettledRecovery, evidence) || got.SnapshotHistory == nil ||
		*got.SnapshotHistory != binding || got.Layout != nil {
		t.Fatalf("peer settlement lost exact evidence/history: %+v", got)
	}
}

func TestClusterVMSnapshotHistoryBackfillDoesNotOverfillVMReplica(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	record := l.record()
	record.Snapshots = []protocol.ClusterVMSnapshot{labSnapshotDescriptor(t, record, "point-a")}
	writeClusterVMRecord(t, l.master, record)
	history, items := labHistory(labVMA, "point-a")
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.master, history, items, false); err != nil {
		t.Fatal(err)
	}
	record.Layout = l.overlayLayout("point-a")
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(l.master)
	if err != nil {
		t.Fatal(err)
	}
	// Fill the signed, addressed replica, rather than just the raw VM JSON.
	low, high := 0, protocol.ClusterReplicaLimit
	for low < high {
		mid := low + (high-low+1)/2
		record.Layout.Disks[0] = strings.Repeat("x", mid)
		state.VMs[labVMA] = record
		err := clusterVMReplicaFits(l.master, membership, state.VMs)
		if err == nil {
			low = mid
		} else if errors.Is(err, errClusterVMReplicaFull) {
			high = mid - 1
		} else {
			t.Fatal(err)
		}
	}
	record.Layout.Disks[0] = strings.Repeat("x", low-32)
	writeClusterVMRecord(t, l.master, record)
	binding, _ := history.Binding()
	tooLarge := record
	tooLarge.SnapshotHistory = &binding
	state.VMs[labVMA] = tooLarge
	if !errors.Is(clusterVMReplicaFits(l.master, membership, state.VMs), errClusterVMReplicaFull) {
		t.Fatal("fixture left room for the binding")
	}
	if _, err := uploadClusterVMSnapshotHistory(context.Background(), l.master, history, items, true); !errors.Is(err, errClusterVMReplicaFull) {
		t.Fatalf("oversized backfill was admitted: %v", err)
	}
	if got := l.record(); got.SnapshotHistory != nil || got.Layout == nil || got.Layout.Disks[0] != record.Layout.Disks[0] {
		t.Fatal("refused optional binding changed durable VM authority")
	}
	state.VMs[labVMA] = l.record()
	if err := clusterVMReplicaFits(l.master, membership, state.VMs); err != nil {
		t.Fatalf("refused backfill made the existing authority unreplicable: %v", err)
	}
}

func TestClusterVMSnapshotHistoryGCSerializesWithSettlementBinding(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	initial := l.record()
	setAgentSeam(t, &clusterVMSnapshotHistoryGrace, 0)
	for range 20 {
		writeClusterVMRecord(t, l.master, initial)
		evidence := l.reserveSnapshot("snap-gc")
		history, items := labHistory(labVMA, "snap-gc")
		// Store a complete, unbound history, old enough to be collected.
		for digest, data := range items {
			if err := writeClusterVMSnapshotHistoryItem(l.master, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: data}); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeClusterVMSnapshotHistory(l.master, history); err != nil {
			t.Fatal(err)
		}
		binding, _ := history.Binding()
		start := make(chan struct{})
		settled, collected := make(chan error, 1), make(chan error, 1)
		go func() {
			<-start
			settled <- clusterVMSnapshotSettlementPeer(context.Background(), l.member, evidence, &binding, nil)
		}()
		go func() {
			<-start
			clusterBackupAuthorityMu.Lock()
			err := gcClusterVMSnapshotHistories(l.master)
			clusterBackupAuthorityMu.Unlock()
			collected <- err
		}()
		close(start)
		settleErr, gcErr := <-settled, <-collected
		if gcErr != nil {
			t.Fatal(gcErr)
		}
		got := l.record()
		if got.SnapshotHistory != nil {
			if _, _, err := clusterVMSnapshotHistoryBundle(l.master, *got.SnapshotHistory); err != nil {
				t.Fatalf("durable binding references GC-deleted history: %v", err)
			}
		} else if settleErr == nil || got.PendingRecovery == nil {
			t.Fatalf("GC/settlement failed without retaining the reservation: %v", settleErr)
		}
	}
}

// While a failed move's source has not confirmed stopping the copy, its sender may still
// read the VM's disks, so a snapshot delete is refused; once the source confirms, it is admitted.
func TestClusterVMSnapshotDeleteWaitsForTheSourceToStopTheCopy(t *testing.T) {
	l := newCopyLab(t, "master-1", "stopped")
	l.libvirt.fail["member-1:import"] = errors.New("target refused the VM")
	l.libvirt.fail["master-1:disk-abort"] = errors.New("the sender of disk transfer has not stopped yet; ask again")
	if result := l.move("move-1", "member-1"); result.Status != "failed" {
		t.Fatalf("move = %+v", result)
	}
	record := l.record()
	reservation, err := clusterVMRecoveryReservationFor(record, "point-1", "snapshot-create", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	target := snapshotDescriptorForTest(reservation, "point", "")
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	writeClusterVMRecord(t, l.master, record)
	spec := record.Spec
	spec.ID, spec.ClusterID, spec.HostID = labVMA, record.ClusterID, record.HostID
	deleteSnapshot := func(operationID string) error {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		_, err := reserveClusterVMSnapshotLocked(l.master, "master-1", clusterVMRequest{VMID: labVMA, Action: "snapshot-reserve", RecoveryKind: "snapshot-delete",
			OperationID: operationID, VM: &spec, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target},
			IntentSHA256: strings.Repeat("c", 64), OwnerOperationOrder: 2})
		return err
	}
	if err := deleteSnapshot("point-delete-1"); err == nil || !strings.Contains(err.Error(), "still being undone on host master-1") {
		t.Fatalf("snapshot delete beside the draining sender = %v", err)
	}
	l.libvirt.mu.Lock()
	delete(l.libvirt.fail, "master-1:disk-abort")
	l.libvirt.mu.Unlock()
	l.reconcile()
	if p := l.record().PendingMigration; p != nil {
		t.Fatalf("the undo after the source's abort: %+v", p)
	}
	if err := deleteSnapshot("point-delete-2"); err != nil {
		t.Fatalf("snapshot delete after the source stopped the copy = %v", err)
	}
}
