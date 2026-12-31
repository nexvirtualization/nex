// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func snapshotImportHash(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return sha256Hex(raw)
}

func snapshotImportReservation(t *testing.T, j managedJournal, epoch, order uint64) protocol.ClusterVMRecoveryReservation {
	t.Helper()
	r := protocol.ClusterVMRecoveryReservation{
		OperationID: j.Command.OperationID, Kind: j.Command.Kind, OwnerOperationOrder: order,
		ClusterID: j.Command.VM.ClusterID, VMID: j.Command.VM.ID, OwnerHostID: j.Command.VM.HostID,
		Epoch: epoch, SpecRevision: j.Command.VM.Revision, SpecSHA256: snapshotImportHash(t, j.Command.VM),
		DiskIdentitySHA256: snapshotImportHash(t, j.Command.VM.Disks),
		TargetSnapshotID:   j.Command.Snapshot.SnapshotID, TargetSnapshotSHA256: managedSnapshotDescriptorDigest(*j.Command.Snapshot.Target),
	}
	var err error
	if j.SnapshotRevert != nil {
		r.IntentSHA256, err = managedSnapshotRevertIntentDigest(j.Command, *j.SnapshotRevert)
		r.ResultSpecSHA256 = snapshotImportHash(t, j.SnapshotRevert.ResultSpec)
	} else {
		r.IntentSHA256, err = managedSnapshotDeleteIntentDigest(j.Command, *j.SnapshotDelete)
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func snapshotImportEpochFixture(t *testing.T, epoch uint64) movingSnapshotVM {
	t.Helper()
	m := newMovingSnapshotVM(t)
	for _, it := range m.history.Journals {
		j, err := m.source.readJournal(it.ID + ".json")
		if err != nil {
			t.Fatal(err)
		}
		j.RecoveryReservation.Epoch = epoch
		if j.SnapshotRevert != nil {
			j.RecoveryReservation.OwnerOperationOrder = 900
			m.revert = j
		}
		if err := m.source.saveSnapshotJournal(j); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	targetRaw, err := m.source.SnapshotJournal(m.descriptor.ID)
	if err != nil {
		t.Fatal(err)
	}
	m.revert.SnapshotRevert.TargetJournalSHA256 = sha256Hex(targetRaw)
	m.revert.RecoveryReservation.IntentSHA256, err = managedSnapshotRevertIntentDigest(m.revert.Command, *m.revert.SnapshotRevert)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.source.saveSnapshotJournal(m.revert); err != nil {
		t.Fatal(err)
	}
	m.history, m.items, err = m.source.SnapshotHistory(context.Background(), m.moved.ID, m.revert.Command.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestImportedSnapshotReceiptsOutrankCarriedOwnerHistory(t *testing.T) {
	ctx := context.Background()
	m := snapshotImportEpochFixture(t, 4)
	manifest := SharedLVMManifestVM{Spec: m.revert.SnapshotRevert.ResultSpec, SnapshotHistory: &m.history, SnapshotHistoryItems: rebindBlobs(m.items)}
	epoch, revision, err := SnapshotImportState(manifest)
	if err != nil || epoch != 5 || revision != manifest.Spec.Revision+1 {
		t.Fatalf("import state epoch=%d revision=%d err=%v", epoch, revision, err)
	}
	history, blobs, captured, err := RebindSnapshotHistory(m.history, manifest.SnapshotHistoryItems, SnapshotRebind{ClusterID: "new-cluster"})
	if err != nil {
		t.Fatal(err)
	}
	items := map[string][]byte{}
	for _, blob := range blobs {
		items[blob.SHA256] = blob.Data
	}
	vm := manifest.Spec
	vm.ClusterID, vm.HostID, vm.Revision = "new-cluster", "new-host", revision
	target, lab := newSnapshotTarget(t, vm.ID, "shut off")
	if err := target.StageSnapshotHistory("import-receipts", items); err != nil {
		t.Fatal(err)
	}
	if _, err := target.AdoptMigratedVM(ctx, "import-receipts", vm, m.layout, m.domain, &history); err != nil {
		t.Fatal(err)
	}
	arrival, err := target.readJournal(MigrationJournalID("import-receipts") + ".json")
	if err != nil || arrival.SnapshotAdoption == nil || arrival.SnapshotAdoption.Epoch != epoch {
		t.Fatalf("arrival adoption=%+v err=%v", arrival.SnapshotAdoption, err)
	}
	child, err := target.readJournal("snapshot-child.json")
	if err != nil {
		t.Fatal(err)
	}
	childPoint, err := managedSnapshotDescriptor(child.Command, *child.RecoveryReservation, *child.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	// The native metadata delete rewrites its retained parent, just as libvirt does.
	if _, err := managedVirsh(ctx, "snapshot-delete", vm.ID, "nex-snapshot-child", "--metadata"); err != nil {
		t.Fatal(err)
	}
	before := child.Snapshot.Before
	deleteRecord := managedSnapshotDeleteRecord{
		TargetSnapshotID: childPoint.ID, TargetSnapshotSHA256: managedSnapshotDescriptorDigest(childPoint), TargetNativeXMLSHA256: sha256Hex([]byte(m.childXML)),
		CreatedAt: child.Snapshot.CreatedAt, BeforeDomain: child.Snapshot.BeforeDomain, Before: before,
		TargetOverlays:  []managedSnapshotDeleteOverlay{{Target: before.Disks[0].Target, Path: child.Snapshot.ExpectedAfter.Disks[0].Source, Parent: before.Disks[0].Source, Merge: "none"}},
		RewrittenPoints: []string{"snapshot-target"}, RewrittenNative: map[string]string{"snapshot-target": sha256Hex([]byte(lab.read(t, "points/nex-snapshot-target")))},
		MetadataDeleted: true, ObservedAfter: cloneSnapshotObservation(&before), ObservedDomain: child.Snapshot.BeforeDomain,
	}
	deleted := managedJournal{
		Command:        protocol.Command{OperationID: "delete-imported-child", Kind: "snapshot-delete", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: childPoint.ID, Target: &childPoint}},
		SnapshotDelete: &deleteRecord, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Result: protocol.Result{OperationID: "delete-imported-child", Status: "succeeded"}, Stage: "snapshot-delete-completed",
	}
	reservation := snapshotImportReservation(t, deleted, epoch, 1)
	deleted.RecoveryReservation = &reservation
	if err := target.saveSnapshotJournal(deleted); err != nil {
		t.Fatal(err)
	}
	js, err := target.journals()
	if err != nil {
		t.Fatal(err)
	}
	root, err := target.readJournal("snapshot-target.json")
	if err != nil {
		t.Fatal(err)
	}
	rootPoint, err := managedSnapshotDescriptor(root.Command, *root.RecoveryReservation, *root.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	source, err := target.snapshotRevertSource(js, rootPoint)
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := target.verifiedSnapshotRevertTargetDigest(ctx, js, source); err != nil || digest != deleteRecord.RewrittenNative[rootPoint.ID] {
		t.Fatalf("post-import delete receipt ignored: digest=%q err=%v", digest, err)
	}
	// A subsequent complete, validated revert is later than the carried epoch-4 receipt even
	// though its new owner's order is only 2 and the old owner's was 900.
	raw, err := json.Marshal(m.revert)
	if err != nil {
		t.Fatal(err)
	}
	var later managedJournal
	if err := json.Unmarshal(raw, &later); err != nil {
		t.Fatal(err)
	}
	later.Command.OperationID, later.Result.OperationID = "restore-imported-parent", "restore-imported-parent"
	later.Command.VM, later.Command.Snapshot.Target = &vm, &rootPoint
	later.SnapshotRevert.CapturedSpec = captured[rootPoint.ID]
	later.SnapshotRevert.ResultSpec, err = protocol.ClusterVMSnapshotRevertSpec(later.SnapshotRevert.CapturedSpec, vm)
	if err != nil {
		t.Fatal(err)
	}
	later.SnapshotRevert.TargetSnapshotSHA256 = managedSnapshotDescriptorDigest(rootPoint)
	later.SnapshotRevert.TargetJournalSHA256 = snapshotImportHash(t, root)
	lab.write(t, "points/nex-snapshot-target", lab.read(t, "points/nex-snapshot-target")+"\n<!-- restored locally -->")
	later.SnapshotRevert.ObservedTargetNativeXMLSHA256 = sha256Hex([]byte(lab.read(t, "points/nex-snapshot-target")))
	later.CurrentProjection.Spec = later.SnapshotRevert.ResultSpec
	reservation = snapshotImportReservation(t, later, epoch, 2)
	later.RecoveryReservation = &reservation
	markSnapshotSettled(&later)
	if err := target.saveSnapshotJournal(later); err != nil {
		t.Fatal(err)
	}
	js, err = target.journals()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := target.verifiedSnapshotRevertTargetDigest(ctx, js, source); err != nil {
		t.Fatalf("post-import restore receipt ignored: %v", err)
	}
	exported, exportedItems, err := target.SnapshotHistory(ctx, vm.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(exported.Journals, func(it protocol.ClusterVMSnapshotHistoryItem) bool { return it.ID == m.revert.Command.OperationID }) ||
		!slices.ContainsFunc(exported.Journals, func(it protocol.ClusterVMSnapshotHistoryItem) bool {
			return it.ID == later.Command.OperationID && bytes.Equal(exportedItems[it.SHA256], mustSnapshotImportJSON(t, later))
		}) {
		t.Fatalf("export chose carried revert instead of the local restore: %+v", exported.Journals)
	}
}

func mustSnapshotImportJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSnapshotImportStateIncludesPendingResultAndRejectsExhaustion(t *testing.T) {
	m := snapshotImportEpochFixture(t, 4)
	manifest := SharedLVMManifestVM{Spec: *m.revert.Command.VM, SnapshotHistory: &m.history, SnapshotHistoryItems: rebindBlobs(m.items)}
	pending := *m.revert.RecoveryReservation
	pending.Epoch = 9
	result := m.revert.SnapshotRevert.ResultSpec
	manifest.PendingOperation = &SharedLVMManifestPending{Reservation: pending, ResultSpec: &result}
	if epoch, revision, err := SnapshotImportState(manifest); err != nil || epoch != 10 || revision != result.Revision+1 {
		t.Fatalf("pending state epoch=%d revision=%d err=%v", epoch, revision, err)
	}
	for _, bad := range []string{"pending epoch", "revision", "missing journal", "invalid journal"} {
		t.Run(bad, func(t *testing.T) {
			vm := manifest
			p := *manifest.PendingOperation
			vm.PendingOperation = &p
			switch bad {
			case "pending epoch":
				p.Reservation.Epoch = math.MaxUint64
			case "revision":
				vm.Spec.Revision = math.MaxInt
			case "missing journal":
				vm.SnapshotHistoryItems = nil
			case "invalid journal":
				history := *vm.SnapshotHistory
				history.Journals = slices.Clone(history.Journals)
				history.Journals[0].SHA256 = sha256Hex([]byte("{}"))
				vm.SnapshotHistory = &history
				vm.SnapshotHistoryItems = append(slices.Clone(vm.SnapshotHistoryItems), protocol.ClusterVMSnapshotHistoryBlob{SHA256: sha256Hex([]byte("{}")), Data: []byte("{}")})
			}
			if _, _, err := SnapshotImportState(vm); err == nil {
				t.Fatal("accepted an invalid or exhausted import state")
			}
		})
	}
}

func TestSnapshotHistoryAdoptionRejectsEpochOverflowBeforeInstallingAnything(t *testing.T) {
	m := snapshotImportEpochFixture(t, math.MaxUint64)
	vm := SharedLVMManifestVM{Spec: m.moved, SnapshotHistory: &m.history, SnapshotHistoryItems: rebindBlobs(m.items)}
	if _, _, err := SnapshotImportState(vm); err == nil {
		t.Fatal("import owner epoch wrapped")
	}
	target, lab := newSnapshotTarget(t, m.moved.ID, "shut off")
	if err := target.StageSnapshotHistory("overflow", m.items); err != nil {
		t.Fatal(err)
	}
	if _, err := target.AdoptMigratedVM(context.Background(), "overflow", m.moved, m.layout, m.domain, &m.history); err == nil || !strings.Contains(err.Error(), "exhausted") {
		t.Fatalf("native adoption did not refuse epoch overflow: %v", err)
	}
	if _, err := os.Stat(filepath.Join(target.stateDir, "snapshot-target.json")); !os.IsNotExist(err) || lab.read(t, "log") != "" {
		t.Fatalf("overflow installed carried history or changed native metadata: %v, %q", err, lab.read(t, "log"))
	}
}

func TestImportedSnapshotDefinitionOutranksResolvedRevertProjection(t *testing.T) {
	ctx := context.Background()
	l := newRebindLab(t)
	journals, points := stageReboundHistory(t, l.history, l.items)
	root, child := journals["snapshot-p"], journals["snapshot-c"]
	for _, j := range []managedJournal{root, child} {
		if j.Snapshot == nil || j.RecoveryReservation == nil {
			t.Fatal("fixture did not produce full native capture journals")
		}
	}
	_, resolved, _ := managedSnapshotRevertFixture(t)
	before := l.vm
	before.Revision++
	resolved.Command = protocol.Command{OperationID: "0123456789abcdef", Kind: "snapshot-revert", VM: &before}
	point, err := managedSnapshotDescriptor(root.Command, *root.RecoveryReservation, *root.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	resolved.Command.Snapshot = &protocol.VMSnapshotRequest{SnapshotID: point.ID, Target: &point}
	r := resolved.SnapshotRevert
	r.TargetSnapshotID, r.TargetSnapshotSHA256, r.TargetJournalSHA256 = point.ID, managedSnapshotDescriptorDigest(point), snapshotImportHash(t, root)
	r.TargetNativeXMLSHA256, r.CurrentSnapshotBefore = sha256Hex(points[point.ID]), managedSnapshotNativeName("snapshot-c")
	r.CapturedSpec = l.vm
	r.ResultSpec, err = protocol.ClusterVMSnapshotRevertSpec(l.vm, before)
	if err != nil {
		t.Fatal(err)
	}
	r.BeforeDomain, r.Before = child.Snapshot.BeforeDomain, child.Snapshot.Before
	r.TargetDomain, r.TargetBefore, r.Target = root.Snapshot.BeforeDomain, root.Snapshot.Before, root.Snapshot.Before
	nets := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br-old"}, {Kind: "network", Source: "old-net"}}
	targets, media, drivers := managedTargets(r.ResultSpec)
	r.ObservedDomain, err = managedDomainXML(r.ResultSpec, nets, resolved.Disks, targets, media, "/srv/iso/install.iso", drivers, "", "")
	if err != nil {
		t.Fatal(err)
	}
	r.ObservedAfter = cloneSnapshotObservation(&r.Target)
	r.ObservedAfter.DefinitionSHA256 = mustSnapshotDefinitionDigest(t, r.ObservedDomain)
	r.ObservedAfter.Disks[0].Source = resolved.Disks[0]
	r.ObservedAfter.Disks[0].Layers = append([]string{resolved.Disks[0]}, r.Target.Disks[0].Layers...)
	r.ObservedTargetNativeXMLSHA256 = sha256Hex(points[point.ID])
	resolved.Disks, resolved.DiskChains = snapshotObservationProjection(*r.ObservedAfter)
	resolved.Domain, resolved.Result.OperationID = r.ObservedDomain, resolved.Command.OperationID
	resolved.CurrentProjection = &managedSnapshotCurrentProjection{Spec: r.ResultSpec, Disks: resolved.Disks, DiskChains: resolved.DiskChains, Domain: resolved.Domain, Targets: targets, MediaTarget: media, DriversTarget: drivers}
	reservation := snapshotImportReservation(t, resolved, 4, 900)
	resolved.RecoveryReservation = &reservation
	data := map[string][]byte{}
	for _, blob := range l.items {
		data[blob.SHA256] = blob.Data
	}
	raw := mustSnapshotImportJSON(t, resolved)
	data[sha256Hex(raw)] = raw
	history := l.history
	history.Current = point.ID
	history.Journals = append(slices.Clone(history.Journals), protocol.ClusterVMSnapshotHistoryItem{ID: resolved.Command.OperationID, SHA256: sha256Hex(raw)})
	slices.SortFunc(history.Journals, func(a, b protocol.ClusterVMSnapshotHistoryItem) int { return strings.Compare(a.ID, b.ID) })
	history.NativeSHA256 = protocol.ClusterVMSnapshotHistoryNativeSHA256(history.Current, history.Points)
	manifest := SharedLVMManifestVM{Spec: r.ResultSpec, SnapshotHistory: &history, SnapshotHistoryItems: rebindBlobs(data)}
	epoch, revision, err := SnapshotImportState(manifest)
	if err != nil || epoch != 5 || revision != r.ResultSpec.Revision+1 {
		t.Fatalf("resolved state epoch=%d revision=%d err=%v", epoch, revision, err)
	}
	rebound, blobs, captured, err := RebindSnapshotHistory(history, manifest.SnapshotHistoryItems, l.rebind)
	if err != nil {
		t.Fatal(err)
	}
	// Read the actual terminal pending journal through the native validator before adopting it.
	stageReboundHistory(t, rebound, blobs)
	vm := r.ResultSpec
	vm.ClusterID, vm.HostID, vm.Revision, vm.MediaID, vm.DriversMediaID = l.rebind.ClusterID, "new-host", revision, "", ""
	vm.NICs = slices.Clone(captured[point.ID].NICs)
	layout := MigrationLayout{Spec: vm, Disks: resolved.Disks, DiskChains: resolved.DiskChains, Targets: targets, MediaTarget: media, DriversTarget: drivers}
	newNets := []protocol.NetworkRegistration{l.rebind.Networks[vm.NICs[0].NetworkID], l.rebind.Networks[vm.NICs[1].NetworkID]}
	domain, err := managedDomainXML(vm, newNets, layout.Disks, targets, media, "", drivers, "", "")
	if err != nil {
		t.Fatal(err)
	}
	target, _ := newSnapshotTarget(t, vm.ID, "shut off")
	for range 2 {
		items := map[string][]byte{}
		for _, blob := range blobs {
			items[blob.SHA256] = blob.Data
		}
		if err := target.StageSnapshotHistory("import-resolved-revert", items); err != nil {
			t.Fatal(err)
		}
		if _, err := target.AdoptMigratedVM(ctx, "import-resolved-revert", vm, layout, domain, &rebound); err != nil {
			t.Fatal(err)
		}
		if current, err := target.VMDefinition(vm.ID); err != nil || !reflect.DeepEqual(current, vm) {
			t.Fatalf("old-cluster resolved projection became current: %+v, err=%v", current, err)
		}
		applied, _ := target.Applied(ctx)
		if len(applied.VMs) != 1 || !reflect.DeepEqual(applied.VMs[0], vm) {
			t.Fatalf("old-cluster projection leaked through inventory: %+v", applied.VMs)
		}
	}
	old, err := target.readJournal(resolved.Command.OperationID + ".json")
	if err != nil || old.CurrentProjection == nil || old.CurrentProjection.Spec.ClusterID != l.vm.ClusterID || !old.RecoverySettled {
		t.Fatalf("historical receipt was lost or rewritten to fake new-cluster evidence: %+v, err=%v", old.CurrentProjection, err)
	}
}

// A VM imported from another cluster keeps the points it had there, whose capture journals record
// that cluster. Reverting to such a point is refused before anything changes; deleting it works.
func TestImportedSnapshotPointRefusesRevertAndDeletes(t *testing.T) {
	lab := newSimDeleteLab(t, 1, false)
	captured := lab.vm
	captured.ClusterID = "old-cluster"
	settledCaptureForTest(t, lab.e, captured, "p1")
	capture, err := lab.e.readJournal("p1.json")
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := managedSnapshotDescriptor(capture.Command, *capture.RecoveryReservation, *capture.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	revert := protocol.Command{OperationID: "revert-p1", Kind: "snapshot-revert", VM: &lab.vm,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "p1", Target: &descriptor}}
	before := lab.host.load()
	result, err := lab.e.RevertStoppedSnapshot(context.Background(), revert,
		func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
			t.Fatal("an imported point's revert asked the master for a reservation")
			return protocol.ClusterVMRecoveryReservation{}, nil
		},
		func(context.Context, protocol.ClusterVMRecoveryEvidence) error {
			t.Fatal("an imported point's revert settled")
			return nil
		})
	if err != nil || result.Status != "failed" || result.Error != protocol.ImportedSnapshotRevertRefusal {
		t.Fatalf("revert to an imported point = %+v, %v", result, err)
	}
	after := lab.host.load()
	if !slices.Equal(after.Mutations, before.Mutations) || after.Current != before.Current || after.Persistent != before.Persistent {
		t.Fatalf("the refused revert changed the host: %q", after.Mutations[len(before.Mutations):])
	}
	if _, err := os.Stat(filepath.Join(lab.e.stateDir, revert.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatalf("the refused revert left its journal: %v", err)
	}
	lab.mustDelete("p1")
	lab.check("p1")
}
