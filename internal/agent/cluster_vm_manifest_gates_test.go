// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// releasingManifestRecord is a VM a move has cut over to master-1, whose source has left the
// cluster, so only the move's completion remains.
func releasingManifestRecord(storageID string) clusterVMRecord {
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	spec.Disks[0].StorageID = storageID
	record := settledManifestRecord(spec)
	previous := *record.Layout
	previous.Spec.HostID = "host-gone"
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "host-gone", TargetHostID: "master-1",
		Stage: clusterVMMigrateReleaseSource, Next: spec, Layout: &previous, Adopted: true, Activated: true}
	record.LastMigration = &clusterVMMigrationOutcome{OperationID: "move-1", Status: "succeeded"}
	return record
}

func TestClusterVMMoveSucceedsOnlyOnceItsRecoveryManifestHoldsIt(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	record := releasingManifestRecord("repo-lvm")
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	l.volumes.failWrite = 1
	if got := driveClusterVMMigration(ctx, l.s, record.VMID, "move-1", nil); got.Status != "running" {
		t.Fatalf("move without its manifest receipt = %+v", got)
	}
	if got := l.records()[record.VMID]; got.PendingMigration == nil {
		t.Fatal("a move without its manifest receipt is no longer retried")
	}
	results := ReconcileClusterVMMigrations(ctx, l.s, nil)
	if len(results) != 1 || results[0].OperationID != "move-1" || results[0].Status != "succeeded" {
		t.Fatalf("retried move = %+v", results)
	}
	if got := l.records()[record.VMID]; got.PendingMigration != nil {
		t.Fatalf("a confirmed move stays recorded: %+v", got.PendingMigration)
	}
	if got := l.stored(); len(got.VMs) != 1 || got.VMs[0].Spec.HostID != "master-1" {
		t.Fatalf("the manifest does not hold the moved VM: %+v", got.VMs)
	}
	_, writes := l.volumes.count()
	cmd := protocol.Command{OperationID: "move-1", Kind: "cluster-migrate", Cluster: &protocol.ClusterCommand{RequestID: "request-move-1", Action: "migrate",
		Membership: protocol.ClusterMembership{MasterHostID: "master-1"}, Migrate: &protocol.ClusterVMMigrateRequest{VMID: record.VMID, TargetHostID: "master-1"}}}
	if got := ExecuteClusterVMMigrate(ctx, l.s, cmd, nil); got.Status != "succeeded" {
		t.Fatalf("redelivered move = %+v", got)
	}
	if got := driveClusterVMMigration(ctx, l.s, record.VMID, "move-1", nil); got.Status != "succeeded" {
		t.Fatalf("replayed move = %+v", got)
	}
	if _, again := l.volumes.count(); again != writes {
		t.Fatalf("a replayed move wrote the manifest again (%d writes, then %d)", writes, again)
	}
}

func TestClusterVMMoveOfAVMNoManifestKeepsIsNotGated(t *testing.T) {
	l := newManifestLab(t)
	record := releasingManifestRecord("repo-nfs")
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	l.volumes.failWrite = 1
	if got := driveClusterVMMigration(context.Background(), l.s, record.VMID, "move-1", nil); got.Status != "succeeded" {
		t.Fatalf("move = %+v", got)
	}
	if _, writes := l.volumes.count(); writes != 0 {
		t.Fatalf("a VM no manifest keeps was written %d times", writes)
	}
}

func TestSharedLVMSnapshotReservationWaitsForItsIntentOnTheLUN(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	command := protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: &record.Spec, Snapshot: &protocol.VMSnapshotRequest{Name: "point"}}
	intent := []byte(`{"stage":"local-intent"}`)
	createdAt := time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)
	l.volumes.failWrite = 1
	_, err := ReserveClusterVMSnapshot(ctx, l.s, command, 1, strings.Repeat("a", 64), createdAt, intent)
	if !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) || !strings.Contains(err.Error(), "the manifest volume could not be written") {
		t.Fatalf("reservation without its manifest receipt = %v", err)
	}
	if got := l.records()[record.VMID]; got.PendingRecovery == nil {
		t.Fatal("the master dropped the reservation its owner retries")
	}
	// A transient journal read failure on retry must not tell the owner to discard its intent.
	bad := filepath.Join(l.s.dir, vmhost.JournalDir, "broken.json")
	if err := os.WriteFile(bad, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReserveClusterVMSnapshot(ctx, l.s, command, 1, strings.Repeat("a", 64), createdAt, intent); !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		t.Fatalf("reservation retry with unavailable storage = %v", err)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	reservation, err := ReserveClusterVMSnapshot(ctx, l.s, command, 1, strings.Repeat("a", 64), createdAt, intent)
	if err != nil {
		t.Fatal(err)
	}
	got := l.stored()
	if len(got.VMs) != 1 || got.VMs[0].PendingOperation == nil || got.VMs[0].PendingOperation.Reservation != reservation ||
		!bytes.Equal(got.VMs[0].PendingOperation.Intent, intent) {
		t.Fatalf("the LUN does not hold the reserved intent: %+v", got.VMs)
	}
}

func TestSnapshotReservationOfAVMNoManifestKeepsIsNotGated(t *testing.T) {
	l := newManifestLab(t)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	spec.Disks[0].StorageID = "repo-nfs"
	record := settledManifestRecord(spec)
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	command := protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "point"}}
	l.volumes.failWrite = 1
	if _, err := ReserveClusterVMSnapshot(context.Background(), l.s, command, 1, strings.Repeat("a", 64), time.Now().UTC(), []byte(`{"stage":"local-intent"}`)); err != nil {
		t.Fatal(err)
	}
	if _, writes := l.volumes.count(); writes != 0 {
		t.Fatalf("a VM no manifest keeps was written %d times", writes)
	}
}

// A reservation without the exact manifest receipt is never accepted; a retry proceeds once it arrives.
func TestSharedLVMSnapshotReservationRequiresManifestReceiptFromPeer(t *testing.T) {
	_, member, server, _ := cpuPeerPair(t)
	repo := sharedClusterStorage()
	repo.ClusterID, repo.HostID = member.State.ClusterID, member.State.HostID
	writeAppliedClusterStorage(t, member, repo)
	receipt := ""
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req clusterVMRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.VM == nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		record := clusterVMRecord{ClusterID: req.VM.ClusterID, VMID: req.VMID, HostID: req.VM.HostID, Epoch: 1, Spec: *req.VM}
		reservation, err := clusterVMRecoveryReservationFor(record, req.OperationID, "snapshot-create", req.IntentSHA256, req.OwnerOperationOrder)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if receipt != "" {
			w.Header().Set(clusterVMRecoveryManifestHeader, receipt)
		}
		_ = json.NewEncoder(w).Encode(snapshotReservationAck(req, reservation))
	})
	reserve := func(spec protocol.VMCreateSpec) error {
		command := protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "point"}}
		_, err := ReserveClusterVMSnapshot(context.Background(), member, command, 1, strings.Repeat("a", 64), time.Now().UTC(), []byte(`{"stage":"local-intent"}`))
		return err
	}
	spec := manifestSpec(manifestVMA, member.State.ClusterID, member.State.HostID, "net-lan")
	for _, candidate := range []string{"", manifestVMB, clusterVMRecoveryNotApplicable + manifestVMB, spec.ID, clusterVMRecoveryNotApplicable + spec.ID} {
		receipt = candidate
		err := reserve(spec)
		wantAccepted := candidate == spec.ID || candidate == clusterVMRecoveryNotApplicable+spec.ID
		if wantAccepted && err != nil || !wantAccepted && !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
			t.Fatalf("receipt=%q: reservation = %v", candidate, err)
		}
		if !wantAccepted {
			// A retry of the exact operation may proceed once the master's receipt arrives.
			receipt = spec.ID
			if err := reserve(spec); err != nil {
				t.Fatalf("retried reservation after receipt %q: %v", candidate, err)
			}
		}
	}
}

func sharedLVMCPUVendorPinFixture(t *testing.T) (*manifestLab, protocol.Command, protocol.Command, func() []string) {
	t.Helper()
	l := newManifestLab(t)
	spec := manifestSpec(manifestVMA, l.s.State.ClusterID, l.s.State.HostID, "net-lan")
	spec.CPU.Model, spec.Autostart = "qemu64-v1", true
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: settledManifestRecord(spec)}})
	writeCPUVendorPinJournal(t, l.s, protocol.Command{OperationID: "create-cpu", Kind: "vm-create", VM: &spec}, "succeeded", "defined")
	calls := autostartVirsh(t, spec.ID)
	previous := joinClusterVMStorageLease
	joinClusterVMStorageLease = func(ctx context.Context, _ *Store, _ protocol.VMCreateSpec, _ []protocol.StorageRegistration, _ bool) (context.Context, error) {
		return ctx, nil
	}
	t.Cleanup(func() { joinClusterVMStorageLease = previous })
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	cache := clusterCPUCacheOf(l.s)
	cache.mu.Lock()
	cache.membership = membership
	cache.baseline = protocol.CPUBaseline{Model: "qemu64-v1", VendorID: protocol.GuestCPUVendorIntel, ObservedAt: time.Now()}
	cache.mu.Unlock()
	t.Cleanup(func() { clusterCPUCaches.Delete(l.s.dir) })
	start := protocol.Command{OperationID: "start-cpu", Kind: "vm-power", Power: &protocol.VMPowerRequest{
		VMID: spec.ID, ClusterID: spec.ClusterID, HostID: spec.HostID, Action: "start",
	}}
	pin, ok := ClusterVMCPUPin(context.Background(), l.s, start)
	if !ok {
		t.Fatal("shared-LVM VM did not produce a vendor pin")
	}
	l.s.State.Journal[start.OperationID] = JournalEntry{Command: &start, Status: "pending"}
	return l, start, pin, calls
}

func failNextCPUPinManifestWrite(l *manifestLab) {
	l.volumes.mu.Lock()
	l.volumes.failWrite = l.volumes.writes + 1
	l.volumes.mu.Unlock()
}

func TestSharedLVMCPUVendorPinReceiptFailureFencesEveryStartAndSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	l, start, pin, calls := sharedLVMCPUVendorPinFixture(t)
	finish := admitCPUVendorPinReplay(t, l.s, pin)
	writeCPUVendorPinJournal(t, l.s, pin, "succeeded", "defined")
	failNextCPUPinManifestWrite(l)
	if err := finish(protocol.Result{OperationID: pin.OperationID, Status: "succeeded"}, nil); err == nil ||
		!strings.Contains(err.Error(), "the manifest volume could not be written") {
		t.Fatalf("valid shared-LVM postcommit receipt failure = %v", err)
	}
	record := l.records()[pin.VM.ID]
	if record.PendingUpdate != nil || !reflect.DeepEqual(record.Spec, *pin.VM) {
		t.Fatalf("fixture did not reach the already-committed revision boundary: %+v", record)
	}
	if layout := record.Layout; layout == nil || !reflect.DeepEqual(*layout, manifestLayout(*pin.VM)) {
		t.Fatalf("fixture did not retain the valid canonical shared-LVM layout: %+v", layout)
	}
	// Only disk-backed owner/native records remain; no baseline cache or old
	// ManagedEngine may stand in for a restart-safe receipt.
	clusterCPUCaches.Delete(l.s.dir)
	clusterStorageManifestRuntimes.Delete(l.s.dir)
	l.s = &Store{dir: l.s.dir, State: copyState(l.s.State)}
	engine := vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir))
	if confirmed, err := engine.VMUpdateClusterConfirmed(pin); err != nil || confirmed {
		t.Fatalf("failed receipt became a durable confirmation: %t, %v", confirmed, err)
	}
	fresh := start
	fresh.OperationID = "fresh-start-cpu"
	for _, command := range []protocol.Command{start, fresh} {
		if retry, ok := ClusterVMCPUPin(ctx, l.s, command); !ok || !reflect.DeepEqual(retry, pin) {
			t.Fatalf("restart/fresh parent lost the exact applied pin: %+v, %t", retry, ok)
		}
		failNextCPUPinManifestWrite(l)
		if _, err := AdmitClusterVMExecution(ctx, l.s, command); err == nil ||
			!strings.Contains(err.Error(), "the manifest volume could not be written") {
			t.Fatalf("start %s bypassed its pin receipt: %v", command.OperationID, err)
		}
	}
	setClusterVMAutostartBootID(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
	failNextCPUPinManifestWrite(l)
	if reason := ReconcileClusterVMAutostart(ctx, l.s); reason != "" {
		t.Fatalf("autostart did not exercise the pending receipt: %s", reason)
	}
	if autostartAttempted(t, l.s, pin.VM.ID, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
		t.Fatal("a failed pin receipt spent the guest's boot attempt")
	}
	failNextCPUPinManifestWrite(l)
	result, err := runManagedVMCommand(ctx, engine, l.s, start)
	if err != nil || result.OperationID != start.OperationID || result.Status != "needs_attention" ||
		!strings.Contains(result.Error, "the manifest volume could not be written") {
		t.Fatalf("parent did not retain its receipt failure: %+v, %v", result, err)
	}
	if _, started := engine.JournaledCommand(start.OperationID); started {
		t.Fatal("unconfirmed pin entered the native parent start")
	}
	for _, call := range calls() {
		if strings.HasPrefix(call, "start ") || strings.HasPrefix(call, "define ") {
			t.Fatalf("unconfirmed pin caused a native mutation: %s", call)
		}
	}
	if err := confirmClusterVMCreation(ctx, l.s, *pin.VM); err != nil {
		t.Fatalf("receipt before the local-marker crash boundary: %v", err)
	}
	if confirmed, err := engine.VMUpdateClusterConfirmed(pin); err != nil || confirmed {
		t.Fatalf("manifest receipt alone fabricated the local marker: %t, %v", confirmed, err)
	}
	engine = vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir))
	// Replaying a committed native command returns its cached success and only
	// retries the owner/manifest receipt; it never creates another revision.
	result, err = runManagedCommand(ctx, engine, l.s, pin)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("committed CPU pin receipt retry = %+v, %v", result, err)
	}
	if confirmed, err := vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir)).VMUpdateClusterConfirmed(pin); err != nil || !confirmed {
		t.Fatalf("successful receipt was not durable: %t, %v", confirmed, err)
	}
	stored := l.stored()
	if len(stored.VMs) != 1 || !reflect.DeepEqual(stored.VMs[0].Spec, *pin.VM) {
		t.Fatalf("receipt did not cover the exact pinned revision: %+v", stored.VMs)
	}
	if got := l.records()[pin.VM.ID]; got.PendingUpdate != nil || !reflect.DeepEqual(got.Spec, *pin.VM) {
		t.Fatalf("receipt retry changed the committed revision: %+v", got)
	}
	// The persisted receipt is local completion evidence, not a new requirement
	// to reach the LUN during each later start.
	_, writes := l.volumes.count()
	failNextCPUPinManifestWrite(l)
	if err := confirmClusterCPUVendorPin(ctx, l.s, *pin.VM); err != nil {
		t.Fatalf("confirmed pin required another receipt: %v", err)
	}
	if retry, ok := ClusterVMCPUPin(ctx, l.s, start); ok || !reflect.DeepEqual(retry, start) {
		t.Fatalf("confirmed pin retried its definition during a later outage start: %+v, %t", retry, ok)
	}
	if _, again := l.volumes.count(); again != writes {
		t.Fatalf("confirmed pin rewrote its manifest: %d -> %d", writes, again)
	}
	if _, err := os.Stat(filepath.Join(l.s.dir, vmhost.JournalDir, start.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatalf("receipt-only recovery created a parent native task: %v", err)
	}
}

func TestSnapshotReservationRefusesUnsettledLayoutBeforeSavingPendingRecovery(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.Layout = nil // Missing layout: manifest entry cannot be settled.
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})
	command := protocol.Command{OperationID: "snapshot-unsettled-1", Kind: "snapshot-create", VM: &record.Spec, Snapshot: &protocol.VMSnapshotRequest{Name: "point"}}
	intent := []byte(`{"stage":"local-intent"}`)
	_, err := ReserveClusterVMSnapshot(ctx, l.s, command, 1, strings.Repeat("a", 64), time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC), intent)
	if err == nil || !errors.Is(err, errClusterStorageManifestUnsettled) {
		t.Fatalf("reservation with missing layout = %v, want unsettled manifest refusal", err)
	}
	if errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		t.Fatalf("precheck refusal should be definite, not unconfirmed: %v", err)
	}
	if got := l.records()[record.VMID]; got.PendingRecovery != nil || got.PendingSnapshot != nil {
		t.Fatalf("master saved PendingRecovery despite unsettled layout: %+v", got)
	}
}

// reserveClusterVMSnapshotLocked is a test helper for legacy unit tests that exercise
// reservation locking without setting up master storage manifests.
func reserveClusterVMSnapshotLocked(s *Store, owner string, req clusterVMRequest) (clusterVMRequest, error) {
	return reserveClusterVMSnapshotWithReposLocked(s, owner, req, nil)
}

func writeTestLocalIntentSnapshotJournal(t *testing.T, s *Store, spec protocol.VMCreateSpec, opID string) (string, string, []byte) {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	storageID := spec.Disks[0].StorageID
	source := filepath.Join("/srv/nex/vms", spec.Folder, "disk-0.qcow2")
	copyPath := filepath.Join("/srv/nex/vms", spec.Folder, "snapshots", opID+"-0.qcow2")
	storageIdentity := clusterBackupHash([]byte("storage:" + storageID))
	beforeDomain := []byte(`<domain type="kvm"><uuid>` + spec.ID + `</uuid><devices><disk type="file" device="disk"><driver name="qemu" type="qcow2"/><source file="` + source + `"/><target dev="vda"/></disk></devices></domain>`)
	defDigest := testSnapshotDefDigest(spec.ID)
	raw, err := json.Marshal(map[string]any{
		"command": map[string]any{
			"operation_id": opID,
			"kind":         "snapshot-create",
			"vm":           spec,
			"snapshot":     map[string]any{"name": "Backup"},
		},
		"result":         map[string]any{"operation_id": opID, "status": "needs_attention", "error": "unconfirmed"},
		"stage":          "snapshot-local-intent",
		"recovery_stage": "local-intent",
		"snapshot": map[string]any{
			"snapshot_id":   opID,
			"name":          "Backup",
			"created_at":    time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC),
			"before_domain": beforeDomain,
			"before": map[string]any{
				"domain_state":      "shut off",
				"definition_sha256": defDigest,
				"disks": []map[string]any{{
					"target": "vda", "storage_id": storageID, "storage_generation": 1,
					"storage_identity_sha256": storageIdentity, "source": source, "layers": []string{source},
				}},
			},
			"expected_after": map[string]any{
				"domain_state":      "shut off",
				"definition_sha256": defDigest,
				"disks": []map[string]any{{
					"target": "vda", "storage_id": storageID, "storage_generation": 1,
					"storage_identity_sha256": storageIdentity, "source": copyPath, "layers": []string{copyPath, source},
				}},
			},
			"storage_dependencies": []map[string]any{{
				"storage_id": storageID, "generation": 1, "identity_sha256": storageIdentity,
				"snapshot_artifact_path": filepath.Join("/srv/nex/vms", spec.Folder, "snapshots", opID+"-"+storageID+".qcow2"),
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, opID+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	pre, ok, err := vmhost.NewManaged(dir).PreReservationSnapshot(spec.ID)
	if err != nil || !ok {
		t.Fatalf("PreReservationSnapshot setup = ok=%t err=%v", ok, err)
	}
	return pre.IntentSHA256, pre.JournalSHA256, raw
}

func testSnapshotDefDigest(vmID string) string {
	canonical := `<domain type="kvm"><name></name><uuid>` + vmID + `</uuid><memory unit="">0</memory><vcpu>0</vcpu><os><type arch="" machine=""></type></os><features><acpi></acpi><apic></apic></features><cpu mode=""></cpu><pm><suspend-to-mem enabled=""></suspend-to-mem><suspend-to-disk enabled=""></suspend-to-disk></pm><devices><disk type="file" device="disk"><driver name="qemu" type="qcow2"></driver><source></source><target dev="vda"></target></disk><memballoon model=""></memballoon></devices></domain>`
	return clusterBackupHash([]byte(canonical))
}

func TestStuckUnconfirmedSnapshotReservationAutoCancelsWhenManifestRemainsUnsettled(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.Layout = nil
	const opID = "bsn-stuck001"
	intentSHA, _, intentRaw := writeTestLocalIntentSnapshotJournal(t, l.s, record.Spec, opID)
	createdAt := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	res, err := clusterVMRecoveryReservationFor(record, opID, "snapshot-create", intentSHA, 1)
	if err != nil {
		t.Fatal(err)
	}
	deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	desc := protocol.ClusterVMSnapshot{
		ID: opID, VMID: record.VMID, Name: "Backup", CreatedAt: createdAt,
		SpecRevision: res.SpecRevision, SpecSHA256: res.SpecSHA256, DiskIdentitySHA256: res.DiskIdentitySHA256, Dependencies: &deps,
	}
	record.PendingRecovery = &res
	record.PendingSnapshot = &desc
	record.PendingSnapshotIntent = clusterBackupHash(intentRaw)
	if err := writeClusterVMSnapshotHistoryItem(l.s, protocol.ClusterVMSnapshotHistoryBlob{SHA256: record.PendingSnapshotIntent, Data: intentRaw}); err != nil {
		t.Fatal(err)
	}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})

	// First check fail-closed: if the repository manifest already holds PendingOperation for opID,
	// cancellation must refuse and keep PendingRecovery intact.
	settled := settledManifestRecord(record.Spec)
	manifestWithPending := vmhost.SharedLVMManifest{
		ClusterID:  "cluster-1",
		Repository: clusterStorageManifestRepository(l.repo),
		VMs: []vmhost.SharedLVMManifestVM{{
			Spec:   settled.Spec,
			Layout: *settled.Layout,
			PendingOperation: &vmhost.SharedLVMManifestPending{
				Reservation: res,
				Snapshot:    &desc,
				Intent:      intentRaw,
			},
		}},
	}
	manifestBytes, err := json.Marshal(manifestWithPending)
	if err != nil {
		t.Fatal(err)
	}
	l.volumes.mu.Lock()
	l.volumes.byVG[l.repo.Source.ISCSI.VolumeGroup] = manifestBytes
	l.volumes.mu.Unlock()
	command := protocol.Command{OperationID: opID, Kind: "snapshot-create", VM: &record.Spec, Snapshot: &protocol.VMSnapshotRequest{Name: "Backup"}}
	_, err = ReserveClusterVMSnapshot(ctx, l.s, command, 1, intentSHA, createdAt, intentRaw)
	if !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		t.Fatalf("manifest holding PendingOperation should keep reservation unconfirmed, got %v", err)
	}
	if got := l.records()[record.VMID]; got.PendingRecovery == nil {
		t.Fatal("master cleared PendingRecovery even though the repository manifest still held PendingOperation")
	}

	// An empty manifest models a repository that never recorded the VM. Retry must cancel
	// PendingRecovery and return a definite refusal so abortSnapshotLocalIntent can clean up.
	l.volumes.mu.Lock()
	delete(l.volumes.byVG, l.repo.Source.ISCSI.VolumeGroup)
	l.volumes.mu.Unlock()
	clusterStorageManifestRuntimeFor(l.s).forgetCopy(clusterRecoveryKey(l.repo))
	_, err = ReserveClusterVMSnapshot(ctx, l.s, command, 1, intentSHA, createdAt, intentRaw)
	if err == nil || !errors.Is(err, errClusterStorageManifestUnsettled) {
		t.Fatalf("auto-cancelled reservation = %v, want unsettled manifest error", err)
	}
	if errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		t.Fatalf("auto-cancelled reservation must return definite refusal, got unconfirmed: %v", err)
	}
	got := l.records()[record.VMID]
	if got.PendingRecovery != nil || got.PendingSnapshot != nil {
		t.Fatalf("master did not clear stuck PendingRecovery: %+v", got)
	}
	if got.LastSettledRecovery == nil || got.LastSettledRecovery.Outcome != "failed-before-effects" || got.LastSettledRecovery.Reservation.OperationID != opID {
		t.Fatalf("unexpected LastSettledRecovery after auto-cancel: %+v", got.LastSettledRecovery)
	}
}

func TestDeleteVMAbortsPreReservationSnapshotOnMasterAndLocalJournal(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	record.Layout = nil
	opID := protocol.BackupSnapshotID("bso-stuck-run")
	intentSHA, _, intentRaw := writeTestLocalIntentSnapshotJournal(t, l.s, record.Spec, opID)
	res, err := clusterVMRecoveryReservationFor(record, opID, "snapshot-create", intentSHA, 1)
	if err != nil {
		t.Fatal(err)
	}
	deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	desc := protocol.ClusterVMSnapshot{
		ID: opID, VMID: record.VMID, Name: "Backup", CreatedAt: time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC),
		SpecRevision: res.SpecRevision, SpecSHA256: res.SpecSHA256, DiskIdentitySHA256: res.DiskIdentitySHA256, Dependencies: &deps,
	}
	record.PendingRecovery = &res
	record.PendingSnapshot = &desc
	record.PendingSnapshotIntent = clusterBackupHash(intentRaw)
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})

	// Also seed a leftover backup snapshot step file referencing opID.
	step := backupSnapshotStep{RunID: "bso-stuck-run", VMID: record.VMID, Mode: protocol.BackupCaptureAuto, Ops: []backupSnapshotOp{{
		Kind: "snapshot-create", OperationID: opID, Order: 1, SnapshotID: opID, Name: "Backup", Status: "needs_attention",
	}}}
	if err := saveBackupSnapshotStep(l.s, step); err != nil {
		t.Fatal(err)
	}

	// Stub virsh so abortPreReservationSnapshotForDelete confirms the VM is shut off and
	// AbortPreReservationSnapshot confirms the native snapshot is absent.
	bin := t.TempDir()
	virsh := filepath.Join(bin, "virsh")
	if err := os.WriteFile(virsh, []byte("#!/bin/sh\nif [ \"$3\" = \"domstate\" ]; then echo \"shut off\"; fi\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	if err := abortPreReservationSnapshotForDelete(ctx, l.s, record.VMID); err != nil {
		t.Fatalf("abortPreReservationSnapshotForDelete = %v", err)
	}
	if got := l.records()[record.VMID]; got.PendingRecovery != nil || got.PendingSnapshot != nil {
		t.Fatalf("master kept PendingRecovery after delete cancel: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(l.s.dir, vmhost.JournalDir, opID+".json")); !os.IsNotExist(err) {
		t.Fatalf("local-intent journal was not removed: %v", err)
	}
	if _, err := os.Stat(backupSnapshotStepPath(l.s, step.RunID)); !os.IsNotExist(err) {
		t.Fatalf("backup snapshot step file was not cleaned up: %v", err)
	}
	if err := clusterVMRequestPeerCounted(ctx, l.s, record.VMID, "delete-check", "", 0, 0, nil, false, &record.Spec, nil); err != nil {
		t.Fatalf("delete-check after pre-reservation snapshot cancel = %v", err)
	}
}

func TestCancelUnconfirmedClusterVMSnapshotViaPeerHTTP(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	spec := *clusterVMTestSpec(manifestVMA, member.State.HostID)
	record := clusterVMRecord{ClusterID: master.State.ClusterID, VMID: spec.ID, HostID: member.State.HostID, State: "stopped", Epoch: 1, Spec: spec}
	const opID = "bsn-peer001"
	intentSHA, journalSHA, _ := writeTestLocalIntentSnapshotJournal(t, member, spec, opID)
	res, err := clusterVMRecoveryReservationFor(record, opID, "snapshot-create", intentSHA, 1)
	if err != nil {
		t.Fatal(err)
	}
	deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	desc := protocol.ClusterVMSnapshot{
		ID: opID, VMID: spec.ID, Name: "Backup", CreatedAt: time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC),
		SpecRevision: res.SpecRevision, SpecSHA256: res.SpecSHA256, DiskIdentitySHA256: res.DiskIdentitySHA256, Dependencies: &deps,
	}
	record.PendingRecovery = &res
	record.PendingSnapshot = &desc
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}); err != nil {
		t.Fatal(err)
	}
	if err := CancelUnconfirmedClusterVMSnapshot(ctx, member, spec.ID, opID, "snapshot-create", intentSHA, 1, journalSHA); err != nil {
		t.Fatalf("CancelUnconfirmedClusterVMSnapshot via peer = %v", err)
	}
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	got := state.VMs[spec.ID]
	if got.PendingRecovery != nil || got.PendingSnapshot != nil {
		t.Fatalf("master kept PendingRecovery after peer cancel: %+v", got)
	}
	if got.LastSettledRecovery == nil || got.LastSettledRecovery.Outcome != "failed-before-effects" {
		t.Fatalf("master LastSettledRecovery = %+v", got.LastSettledRecovery)
	}
}

func TestCancelUnconfirmedClusterVMSnapshotRetryStillConfirmsReplicaAndManifest(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	record := settledManifestRecord(manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))
	const opID = "bsn-retry001"
	intentRaw := []byte(`{"stage":"local-intent"}`)
	intentSHA := strings.Repeat("a", 64)
	journalSHA := clusterBackupHash(intentRaw)
	createdAt := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	res, err := clusterVMRecoveryReservationFor(record, opID, "snapshot-create", intentSHA, 1)
	if err != nil {
		t.Fatal(err)
	}
	deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	if err != nil {
		t.Fatal(err)
	}
	desc := protocol.ClusterVMSnapshot{
		ID: opID, VMID: record.VMID, Name: "Backup", CreatedAt: createdAt,
		SpecRevision: res.SpecRevision, SpecSHA256: res.SpecSHA256, DiskIdentitySHA256: res.DiskIdentitySHA256, Dependencies: &deps,
	}
	record.PendingRecovery = &res
	record.PendingSnapshot = &desc
	record.PendingSnapshotIntent = clusterBackupHash(intentRaw)
	if err := writeClusterVMSnapshotHistoryItem(l.s, protocol.ClusterVMSnapshotHistoryBlob{SHA256: record.PendingSnapshotIntent, Data: intentRaw}); err != nil {
		t.Fatal(err)
	}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})

	// Seed the LUN manifest with PendingOperation for opID, then fail the first manifest write
	// so attempt 1 settles cluster/vms.json but fails confirmClusterVMSnapshotCancelReplica.
	manifestWithPending := vmhost.SharedLVMManifest{
		ClusterID:  "cluster-1",
		Repository: clusterStorageManifestRepository(l.repo),
		VMs: []vmhost.SharedLVMManifestVM{{
			Spec:         record.Spec,
			Layout:       *record.Layout,
			Repositories: []vmhost.SharedLVMManifestRepository{clusterStorageManifestRepository(l.repo)},
			PendingOperation: &vmhost.SharedLVMManifestPending{
				Reservation: res,
				Snapshot:    &desc,
				Intent:      intentRaw,
			},
		}},
	}
	manifestBytes, err := json.Marshal(manifestWithPending)
	if err != nil {
		t.Fatal(err)
	}
	l.volumes.mu.Lock()
	l.volumes.byVG[l.repo.Source.ISCSI.VolumeGroup] = manifestBytes
	l.volumes.failWrite = 1
	l.volumes.mu.Unlock()

	if err := CancelUnconfirmedClusterVMSnapshot(ctx, l.s, record.VMID, opID, "snapshot-create", intentSHA, 1, journalSHA); err == nil ||
		!strings.Contains(err.Error(), "the manifest volume could not be written") {
		t.Fatalf("attempt 1 = %v, want manifest write failure", err)
	}
	got := l.records()[record.VMID]
	if got.PendingRecovery != nil || got.LastSettledRecovery == nil || got.LastSettledRecovery.Outcome != "failed-before-effects" {
		t.Fatalf("attempt 1 did not settle master state as expected: %+v", got)
	}
	if stored := l.stored(); len(stored.VMs) != 1 || stored.VMs[0].PendingOperation == nil {
		t.Fatalf("LUN manifest lost PendingOperation before retry: %+v", stored.VMs)
	}

	// Attempt 2 retries with a different journalSHA (as if local-intent result text was rewritten):
	// PendingRecovery is already nil, so retry must match LastSettledRecovery and still execute
	// confirmClusterVMSnapshotCancelReplica to clear PendingOperation on the LUN manifest.
	otherJournalSHA := strings.Repeat("b", 64)
	if err := CancelUnconfirmedClusterVMSnapshot(ctx, l.s, record.VMID, opID, "snapshot-create", intentSHA, 1, otherJournalSHA); err != nil {
		t.Fatalf("attempt 2 retry failed: %v", err)
	}
	if stored := l.stored(); len(stored.VMs) != 1 || stored.VMs[0].PendingOperation != nil {
		t.Fatalf("retry skipped manifest confirmation; LUN still holds PendingOperation: %+v", stored.VMs)
	}
}

func TestAbortPreReservationSnapshotForDeleteFailsClosedOnLocalRecordError(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	spec.Disks[0].StorageID = "repo-local"
	localRepo := protocol.StorageRegistration{
		ID: "repo-local", ClusterID: "cluster-1", HostID: "master-1", Name: "local",
		Kind: "local", Path: t.TempDir(),
	}
	writeAppliedClusterStorage(t, l.s, localRepo)
	writeCPUVendorPinJournal(t, l.s, protocol.Command{OperationID: "create-local", Kind: "vm-create", VM: &spec}, "succeeded", "defined")
	const opID = "bsn-localerr1"
	writeTestLocalIntentSnapshotJournal(t, l.s, spec, opID)
	journalPath := filepath.Join(l.s.dir, vmhost.JournalDir, opID+".json")

	autostartVirsh(t, spec.ID)
	t.Setenv("NEX_TEST_STATE", "shut off")

	prevRead := localSnapshotJournal.read
	localSnapshotJournal.read = func(*vmhost.ManagedEngine) (vmhost.LocalVMJournal, error) {
		return vmhost.LocalVMJournal{}, errors.New("injected local snapshot journal error")
	}
	t.Cleanup(func() { localSnapshotJournal.read = prevRead })

	err := abortPreReservationSnapshotForDelete(ctx, l.s, spec.ID)
	if err == nil || !strings.Contains(err.Error(), "injected local snapshot journal error") {
		t.Fatalf("abortPreReservationSnapshotForDelete = %v, want injected local error", err)
	}
	if _, statErr := os.Stat(journalPath); statErr != nil {
		t.Fatalf("local-intent journal was removed despite localClusterVMSnapshotRecord error: %v", statErr)
	}
}

func TestSnapshotCancelUnconfirmedRejectsNonOwnerWith409BeforeManifestRead(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)

	spec := *clusterVMTestSpec(manifestVMA, master.State.HostID) // Owned by master-1, NOT member-1.
	record := clusterVMRecord{ClusterID: master.State.ClusterID, VMID: spec.ID, HostID: master.State.HostID, State: "stopped", Epoch: 1, Spec: spec}
	const opID = "bsn-nonown1"
	intentSHA, journalSHA, _ := writeTestLocalIntentSnapshotJournal(t, master, spec, opID)
	res, err := clusterVMRecoveryReservationFor(record, opID, "snapshot-create", intentSHA, 1)
	if err != nil {
		t.Fatal(err)
	}
	deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	desc := protocol.ClusterVMSnapshot{
		ID: opID, VMID: spec.ID, Name: "Backup", CreatedAt: time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC),
		SpecRevision: res.SpecRevision, SpecSHA256: res.SpecSHA256, DiskIdentitySHA256: res.DiskIdentitySHA256, Dependencies: &deps,
	}
	record.PendingRecovery = &res
	record.PendingSnapshot = &desc
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}}); err != nil {
		t.Fatal(err)
	}

	manifestReads := 0
	prevRead := readClusterStorageManifest
	readClusterStorageManifest = func(ctx context.Context, vg string) (*vmhost.SharedLVMManifest, error) {
		manifestReads++
		return prevRead(ctx, vg)
	}
	t.Cleanup(func() { readClusterStorageManifest = prevRead })

	masterURL, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ClusterPeerClient(member, masterURL)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	for _, vmID := range []string{spec.ID, manifestVMB} {
		payload, _ := json.Marshal(clusterVMRequest{
			VMID: vmID, Action: "snapshot-cancel-unconfirmed", RecoveryKind: "snapshot-create",
			OperationID: opID, IntentSHA256: intentSHA, OwnerOperationOrder: 1, JournalSHA256: journalSHA,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(masterURL, "/")+clusterVMPath+vmID, strings.NewReader(string(payload)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Fatalf("vmID=%s non-owner snapshot-cancel-unconfirmed status = %d, want 409", vmID, resp.StatusCode)
		}
	}
	if manifestReads != 0 {
		t.Fatalf("non-owner snapshot-cancel-unconfirmed triggered %d manifest reads, want 0", manifestReads)
	}
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	if state.VMs[spec.ID].PendingRecovery == nil {
		t.Fatal("non-owner request cleared master PendingRecovery")
	}
}

func TestReserveClusterVMSnapshotWithHealingRefreshesLayoutAndSucceeds(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	record := settledManifestRecord(spec)
	record.Layout = nil // Missing layout forces attempt 1 to fail unsettled.
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}})

	// Seed the host's vm-create journal (with disk path matching l.repo's VG) and a pre-reservation
	// local-intent journal so PublishClusterVMInventory uses InventoryLayout and heals record.Layout.
	diskPath := manifestLayout(spec).Disks[0]
	createCmd := protocol.Command{OperationID: "create-heal", Kind: "vm-create", VM: &spec}
	createJournal, err := json.Marshal(map[string]any{
		"command":        createCmd,
		"result":         protocol.Result{OperationID: "create-heal", Status: "succeeded"},
		"stage":          "defined",
		"disks":          []string{diskPath},
		"disk_chains":    [][]string{{diskPath}},
		"targets":        []string{"vda"},
		"media_target":   "sda",
		"drivers_target": "sdb",
	})
	if err != nil {
		t.Fatal(err)
	}
	journalDir := filepath.Join(l.s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journalDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(journalDir, "create-heal.json"), createJournal, 0600); err != nil {
		t.Fatal(err)
	}
	const opID = "bsn-heal001"
	intentSHA, _, _ := writeTestLocalIntentSnapshotJournal(t, l.s, spec, opID)
	intentRaw := []byte(`{"stage":"local-intent"}`)

	bin := t.TempDir()
	virsh := filepath.Join(bin, "virsh")
	domainXML := `<domain type="kvm"><uuid>` + spec.ID + `</uuid><devices><disk type="block" device="disk"><driver name="qemu" type="qcow2"/><source dev="` + diskPath + `"/><target dev="vda"/></disk></devices></domain>`
	script := "#!/bin/sh\nshift 2\ncase \"$1\" in\nlist) echo \"" + spec.ID + "\" ;;\ndomstate) echo \"shut off\" ;;\ndominfo) echo \"Autostart: disable\" ;;\ndumpxml) echo '" + domainXML + "' ;;\nsnapshot-list|checkpoint-list) exit 0 ;;\n*) exit 0 ;;\nesac\n"
	if err := os.WriteFile(virsh, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

	createdAt := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	command := protocol.Command{OperationID: opID, Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "Backup"}}
	reservation, err := ReserveClusterVMSnapshot(ctx, l.s, command, 1, intentSHA, createdAt, intentRaw)
	if err != nil {
		t.Fatalf("ReserveClusterVMSnapshot healing retry = %v", err)
	}
	if reservation.OperationID != opID {
		t.Fatalf("unexpected healed reservation: %+v", reservation)
	}
	got := l.records()[spec.ID]
	if got.Layout == nil || got.PendingRecovery == nil || got.PendingRecovery.OperationID != opID {
		t.Fatalf("master did not heal layout and reserve: %+v", got)
	}
	if stored := l.stored(); len(stored.VMs) != 1 || stored.VMs[0].PendingOperation == nil || stored.VMs[0].PendingOperation.Reservation.OperationID != opID {
		t.Fatalf("LUN manifest does not hold healed reservation: %+v", stored.VMs)
	}
}

func TestDeleteVMOnRunningOrRestrictedHostDoesNotAbortPreReservationSnapshot(t *testing.T) {
	ctx := context.Background()
	l := newManifestLab(t)
	spec := manifestSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	record := settledManifestRecord(spec)
	record.Layout = nil
	opID := protocol.BackupSnapshotID("bso-running-del")
	writeCPUVendorPinJournal(t, l.s, protocol.Command{OperationID: "create-run", Kind: "vm-create", VM: &spec}, "succeeded", "defined")
	intentSHA, _, intentRaw := writeTestLocalIntentSnapshotJournal(t, l.s, spec, opID)
	res, err := clusterVMRecoveryReservationFor(record, opID, "snapshot-create", intentSHA, 1)
	if err != nil {
		t.Fatal(err)
	}
	deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	desc := protocol.ClusterVMSnapshot{
		ID: opID, VMID: spec.ID, Name: "Backup", CreatedAt: time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC),
		SpecRevision: res.SpecRevision, SpecSHA256: res.SpecSHA256, DiskIdentitySHA256: res.DiskIdentitySHA256, Dependencies: &deps,
	}
	record.PendingRecovery = &res
	record.PendingSnapshot = &desc
	record.PendingSnapshotIntent = clusterBackupHash(intentRaw)
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}})

	step := backupSnapshotStep{RunID: "bso-running-del", VMID: spec.ID, Mode: protocol.BackupCaptureAuto, Ops: []backupSnapshotOp{{
		Kind: "snapshot-create", OperationID: opID, Order: 1, SnapshotID: opID, Name: "Backup", Status: "needs_attention",
	}}}
	if err := saveBackupSnapshotStep(l.s, step); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(l.s.dir, vmhost.JournalDir, opID+".json")

	// Running VM: vm-delete must refuse without touching master PendingRecovery, local-intent, or step file.
	autostartVirsh(t, spec.ID)
	t.Setenv("NEX_TEST_STATE", "running")

	delCmd := protocol.Command{
		OperationID: "del-running-1", Kind: "vm-delete",
		Delete: &protocol.VMDeleteRequest{VMID: spec.ID, ClusterID: spec.ClusterID, HostID: spec.HostID},
	}
	if _, err := AdmitClusterVMExecution(ctx, l.s, delCmd); err == nil || !strings.Contains(err.Error(), "stop the VM before deleting it") {
		t.Fatalf("vm-delete on running VM = %v, want running refusal", err)
	}
	if got := l.records()[spec.ID]; got.PendingRecovery == nil {
		t.Fatal("vm-delete on running VM cleared master PendingRecovery")
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("vm-delete on running VM removed local-intent journal: %v", err)
	}
	if _, err := os.Stat(backupSnapshotStepPath(l.s, step.RunID)); err != nil {
		t.Fatalf("vm-delete on running VM removed backup snapshot step: %v", err)
	}

	// Restricted host: requireClusterStartPath must refuse shared vm-delete before aborting snapshot state.
	t.Setenv("NEX_TEST_STATE", "shut off")
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(l.s)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	peer.Restricted = &clusterRestrictedRecord{Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason}
	if err := saveClusterPeer(l.s, peer); err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()

	if _, err := AdmitClusterVMExecution(ctx, l.s, delCmd); err == nil {
		t.Fatal("vm-delete on restricted host succeeded")
	}
	if got := l.records()[spec.ID]; got.PendingRecovery == nil {
		t.Fatal("vm-delete on restricted host cleared master PendingRecovery")
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("vm-delete on restricted host removed local-intent journal: %v", err)
	}
}

func TestSnapshotHealingRetryPreservesUnconfirmedReservation(t *testing.T) {
	l := newManifestLab(t)
	attempts := 0
	refusal := errors.New("authority unavailable")
	_, err := reserveClusterVMSnapshotWithHealing(t.Context(), l.s, clusterVMRequest{}, func(context.Context) (protocol.ClusterVMRecoveryReservation, error) {
		attempts++
		if attempts == 1 {
			return protocol.ClusterVMRecoveryReservation{}, reservationUnconfirmed{errClusterStorageManifestUnsettled}
		}
		return protocol.ClusterVMRecoveryReservation{}, refusal
	})
	if attempts != 2 || !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) || !errors.Is(err, refusal) {
		t.Fatalf("after %d attempts, expected retry refusal with reservation still unconfirmed, got %v", attempts, err)
	}
}
