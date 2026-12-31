// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func managedRecoveryFixture(t *testing.T) (*ManagedEngine, protocol.VMCreateSpec, protocol.ClusterVMRecoveryReservation) {
	t.Helper()
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.Mkdir(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	v := managedTestVM()
	create := protocol.Command{OperationID: "create-seed", Kind: "vm-create", VM: &v}
	if err := e.save(managedJournal{Command: create, Result: protocol.Result{OperationID: create.OperationID, Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	command, snapshot, reservation := managedRecoveryEntryForTest(v, "snapshot-op")
	// Recovery reservations bind to the exact locally journaled VM definition.
	// Native completion remains needs_attention until the master durably settles it.
	if err := e.save(managedJournal{
		Command: command, Snapshot: &snapshot,
		Result: protocol.Result{OperationID: reservation.OperationID, Status: "needs_attention"}, Stage: "defined",
		RecoveryReservation: &reservation, RecoveryStage: "completed", RecoveryOutcome: "completed",
	}); err != nil {
		t.Fatal(err)
	}
	return e, v, reservation
}

func managedRecoveryEntryForTest(v protocol.VMCreateSpec, operationID string) (protocol.Command, managedSnapshotRecord, protocol.ClusterVMRecoveryReservation) {
	spec, _ := json.Marshal(v)
	disks, _ := json.Marshal(v.Disks)
	specHash, diskHash := sha256.Sum256(spec), sha256.Sum256(disks)
	command := protocol.Command{
		OperationID: operationID, Kind: "snapshot-create", VM: &v,
		Snapshot: &protocol.VMSnapshotRequest{Name: "recovery test"},
	}
	targets, _, _ := managedTargets(v)
	beforeDisks := make([]managedSnapshotDiskObservation, len(v.Disks))
	afterDisks := make([]managedSnapshotDiskObservation, len(v.Disks))
	dependencies := map[string]managedSnapshotStorageDependency{}
	for i, disk := range v.Disks {
		source := filepath.Join("/srv/nex/vms", v.Folder, "disk-"+strconv.Itoa(i)+".qcow2")
		copyPath := filepath.Join("/srv/nex/vms", v.Folder, "snapshots", operationID+"-"+strconv.Itoa(i)+".qcow2")
		storageHash := sha256.Sum256([]byte("storage:" + disk.StorageID))
		identity := hex.EncodeToString(storageHash[:])
		beforeDisks[i] = managedSnapshotDiskObservation{
			Target: targets[i], StorageID: disk.StorageID, StorageGeneration: 1, StorageIdentitySHA256: identity,
			Source: source, Layers: []string{source},
		}
		afterDisks[i] = managedSnapshotDiskObservation{
			Target: targets[i], StorageID: disk.StorageID, StorageGeneration: 1, StorageIdentitySHA256: identity,
			Source: copyPath, Layers: []string{copyPath, source},
		}
		if _, exists := dependencies[disk.StorageID]; !exists {
			dependencies[disk.StorageID] = managedSnapshotStorageDependency{
				StorageID: disk.StorageID, Generation: 1, IdentitySHA256: identity,
				SnapshotArtifactPath: filepath.Join("/srv/nex/vms", v.Folder, "snapshots", operationID+"-"+disk.StorageID+".qcow2"),
			}
		}
	}
	depList := make([]managedSnapshotStorageDependency, 0, len(dependencies))
	for _, dependency := range dependencies {
		depList = append(depList, dependency)
	}
	record := managedSnapshotRecord{
		SnapshotID: operationID, Name: command.Snapshot.Name, Description: command.Snapshot.Description, CreatedAt: time.Now().UTC(),
		Before:              managedSnapshotObservation{DomainState: "shut off", Disks: beforeDisks},
		ExpectedAfter:       managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: strings.Repeat("c", 64), Disks: afterDisks},
		StorageDependencies: depList,
	}
	domain := managedDomain{Type: "kvm", UUID: v.ID}
	for _, disk := range beforeDisks {
		domain.Devices.Disks = append(domain.Devices.Disks, managedDisk{
			Type: "file", Device: "disk", Driver: driverXML{Type: "qcow2"},
			Source: &sourceXML{File: disk.Source}, Target: targetXML{Dev: disk.Target},
		})
	}
	record.BeforeDomain, _ = xml.Marshal(domain)
	record.Before.DefinitionSHA256, _ = snapshotDefinitionDigest(record.BeforeDomain)
	record.ExpectedAfter.DefinitionSHA256 = record.Before.DefinitionSHA256
	record.NativeXMLSHA256 = strings.Repeat("d", 64)
	intentHashHex, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		panic(err)
	}
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: operationID, Kind: "snapshot-create", OwnerOperationOrder: 1, ClusterID: v.ClusterID, VMID: v.ID, OwnerHostID: v.HostID,
		Epoch: 1, SpecRevision: v.Revision, SpecSHA256: hex.EncodeToString(specHash[:]),
		DiskIdentitySHA256: hex.EncodeToString(diskHash[:]), IntentSHA256: intentHashHex,
	}
	return command, record, reservation
}

func TestManagedRecoveryReservationFencesVMCommands(t *testing.T) {
	e, vm, _ := managedRecoveryFixture(t)
	updated := vm
	updated.Revision++
	commands := []protocol.Command{
		{OperationID: "start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}},
		{OperationID: "reboot", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "reboot"}},
		{OperationID: "edit", Kind: "vm-update", VM: &updated},
		{OperationID: "media", Kind: "vm-media", VMMedia: &protocol.VMMediaRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "eject"}},
		{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}},
	}
	for _, command := range commands {
		t.Run(command.OperationID, func(t *testing.T) {
			result, err := e.Execute(context.Background(), command, nil)
			if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "snapshot task for this VM is unfinished") {
				t.Fatalf("command crossed unresolved recovery fence: result=%+v err=%v", result, err)
			}
		})
	}
}

func TestFailedBeforeEffectsSnapshotDoesNotRetainDeleteGate(t *testing.T) {
	e, vm, reservation := managedRecoveryFixture(t)
	command, snapshot, reservation := managedRecoveryEntryForTest(vm, reservation.OperationID)
	if err := e.save(managedJournal{
		Command: command, Snapshot: &snapshot,
		Result: protocol.Result{OperationID: reservation.OperationID, Status: "failed"}, Stage: "preflight",
		RecoveryReservation: &reservation, RecoveryStage: "failed-before-effects", RecoveryOutcome: "failed-before-effects", RecoverySettled: true,
	}); err != nil {
		t.Fatal(err)
	}
	js := mustManagedJournals(t, e)
	if err := retainedSnapshotDeleteRefusal(js, vm.ID); err != nil {
		t.Fatalf("failed-before-effects operation retained snapshot delete gate: %v", err)
	}
}

func TestManagedRecoveryReservationDoesNotReplayCreateAutostart(t *testing.T) {
	e, vm, reservation := managedRecoveryFixture(t)
	vm.StartAfterCreate = true
	command, snapshot, reservation := managedRecoveryEntryForTest(vm, reservation.OperationID)
	if !recoverySpecMatches(vm, reservation) {
		t.Fatal("reservation does not bind to the start-after-create VM spec")
	}
	if err := e.save(managedJournal{
		Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"}, Stage: "defined",
		Snapshot: &snapshot, RecoveryReservation: &reservation, RecoveryStage: "native",
	}); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "virsh.log")
	fakeCommand(t, "virsh", `echo "$*" >> "$VMHOST_LOG"`)
	t.Setenv("VMHOST_LOG", log)

	result, err := e.Execute(context.Background(), command, nil)
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("reserved exact replay result=%+v err=%v", result, err)
	}
	journal, err := e.readJournal(command.OperationID + ".json")
	if err != nil || journal.Result.Status != "pending" {
		t.Fatalf("exact replay changed durable native-operation state: journal=%+v err=%v", journal.Result, err)
	}
	if calls, _ := os.ReadFile(log); len(calls) != 0 {
		t.Fatalf("reserved create replay issued native/autostart commands: %q", calls)
	}
}

func TestManagedRecoveryReservationFencesPromotionOfOtherVMJournal(t *testing.T) {
	e, vm, _ := managedRecoveryFixture(t)
	updated := vm
	updated.Revision++
	command := protocol.Command{OperationID: "interrupted-edit", Kind: "vm-update", VM: &updated}
	if err := e.save(managedJournal{
		Command: command,
		Result:  protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: time.Now().Add(-2 * time.Minute)},
		Stage:   "defined",
	}); err != nil {
		t.Fatal(err)
	}
	observed := false
	e.observe = func(context.Context, managedJournal, string) error {
		observed = true
		return nil
	}

	js := mustManagedJournals(t, e)
	_ = e.promote(context.Background(), js, nil)
	journal, err := e.readJournal(command.OperationID + ".json")
	if err != nil || observed || journal.Result.Status != "pending" {
		t.Fatalf("reserved VM's unrelated journal was promoted: observed=%v journal=%+v err=%v", observed, journal.Result, err)
	}
}

func TestVMDefinitionReturnsCurrentJournaledSpecWithoutNativeObservation(t *testing.T) {
	e, vm, _ := managedRecoveryFixture(t)
	vm.Revision++
	vm.Description = "current journaled revision"
	if err := e.save(managedJournal{
		Command: protocol.Command{OperationID: "current-edit", Kind: "vm-update", VM: &vm},
		Result:  protocol.Result{OperationID: "current-edit", Status: "succeeded"}, Stage: "defined",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := e.VMDefinition(vm.ID)
	if err != nil || !reflect.DeepEqual(got, vm) {
		t.Fatalf("current definition=%+v err=%v", got, err)
	}
	deleted := protocol.Command{OperationID: "delete-current", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}}
	if err := e.save(managedJournal{Command: deleted, Result: protocol.Result{OperationID: deleted.OperationID, Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.VMDefinition(vm.ID); err == nil {
		t.Fatal("deleted VM definition was returned")
	}
}

func TestManagedRecoveryReservationAllowsEmergencyStopAndUnrelatedVM(t *testing.T) {
	e, vm, _ := managedRecoveryFixture(t)
	other := managedTestVM()
	other.ID = "87654321-1234-4234-8234-123456789012"
	other.Folder = testVMFolder(other)
	other.Name = "other"
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "other-create", Kind: "vm-create", VM: &other}, Result: protocol.Result{OperationID: "other-create", Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	// The fake guest never stops, so a shutdown is left waiting for it rather than succeeded.
	for _, action := range []string{"shutdown", "force-stop"} {
		command := protocol.Command{OperationID: "stop-" + action, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: action}}
		if err := recoveryReservationRefusal(mustManagedJournals(t, e), command); err != nil {
			t.Fatalf("emergency %s was fenced: %v", action, err)
		}
		log := filepath.Join(t.TempDir(), "virsh.log")
		fakeCommand(t, "virsh", `case "$3" in
domstate) echo running;;
shutdown|destroy) echo "$3" >> "$VMHOST_LOG";;
*) exit 2;; esac`)
		t.Setenv("VMHOST_LOG", log)
		result, err := e.Execute(context.Background(), command, nil)
		if want := map[string]string{"shutdown": "needs_attention", "force-stop": "succeeded"}[action]; err != nil || result.Status != want {
			t.Fatalf("emergency %s command result=%+v err=%v", action, result, err)
		}
		calls, _ := os.ReadFile(log)
		want := action
		if action == "force-stop" {
			want = "destroy"
		}
		if !strings.Contains(string(calls), want) {
			t.Fatalf("emergency %s did not reach libvirt: %q", action, calls)
		}
	}
	if err := recoveryReservationRefusal(mustManagedJournals(t, e), protocol.Command{OperationID: "other-start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: other.ID, ClusterID: other.ClusterID, HostID: other.HostID, Action: "start"}}); err != nil {
		t.Fatalf("unrelated VM was fenced: %v", err)
	}
}

func TestManagedRecoveryReservationFencesStorageDetach(t *testing.T) {
	e, vm, _ := managedRecoveryFixture(t)
	storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Path: t.TempDir(), Kind: protocol.StorageKindLocal}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage", Kind: "storage-register", Storage: &storage}, Result: protocol.Result{OperationID: "storage", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	// A later tombstone removes the live definition reference; the retained recovery
	// reservation must independently keep its disk repository attached.
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "vm-delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}}, Result: protocol.Result{OperationID: "vm-delete", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "detach", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: storage.ID, ClusterID: storage.ClusterID, HostID: storage.HostID, ExpectedGeneration: 1}}
	result, err := e.Execute(context.Background(), command, nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "unfinished snapshot task") {
		t.Fatalf("detach crossed unresolved recovery fence: result=%+v err=%v", result, err)
	}
}

func mustManagedJournals(t *testing.T, e *ManagedEngine) []managedJournal {
	t.Helper()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	return js
}

// A local VM's catalogue is its journal: settled captures its settled deletes have not removed,
// under the name a rename last recorded on the capture's own entry.
func TestSnapshotCatalogFollowsTheJournalAndItsRenames(t *testing.T) {
	vm := managedTestVM()
	settled := func(operationID string) managedJournal {
		command, snapshot, reservation := managedRecoveryEntryForTest(vm, operationID)
		return managedJournal{Command: command, Snapshot: &snapshot, RecoveryReservation: &reservation, Result: protocol.Result{OperationID: operationID, Status: "succeeded"},
			Stage: "snapshot-settled", RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true}
	}
	kept, gone := settled("snapshot-kept"), settled("snapshot-gone")
	deletion := managedJournal{Command: protocol.Command{OperationID: "snapshot-delete-1", Kind: "snapshot-delete", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: gone.Command.OperationID}},
		Result: protocol.Result{Status: "succeeded"}, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true}
	catalog, renamed, err := snapshotCatalog([]managedJournal{kept, gone, deletion}, vm.ID)
	if err != nil || len(catalog) != 1 || catalog[0].ID != kept.Command.OperationID || catalog[0].Name != "recovery test" || len(renamed) != 0 {
		t.Fatalf("catalog = %+v %v (%v)", catalog, renamed, err)
	}

	e := NewManaged(filepath.Join(t.TempDir(), JournalDir))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.save(kept); err != nil {
		t.Fatal(err)
	}
	rename := protocol.VMSnapshotRequest{SnapshotID: kept.Command.OperationID, Name: "before upgrade", Description: "kept"}
	if err := e.RenameSnapshot(t.Context(), vm.ID, rename); err != nil {
		t.Fatal(err)
	}
	journal, err := e.LocalVMJournal()
	if catalog = journal.Catalogs[vm.ID]; err != nil || len(journal.Catalogs) != 1 || len(catalog) != 1 || catalog[0].Name != rename.Name || catalog[0].Description != rename.Description || !journal.Renamed[rename.SnapshotID] {
		t.Fatalf("renamed journal = %+v (%v)", journal, err)
	}
	// One VM's point that cannot be described does not hide another VM's catalogue.
	other := vm
	other.ID = "22222222-2222-4222-8222-222222222222"
	other.Folder = testVMFolder(other)
	broken := settled("snapshot-other")
	broken.Command.VM, broken.RecoveryReservation = &other, nil
	if journal = localVMJournal([]managedJournal{kept, broken}); len(journal.Catalogs[vm.ID]) != 1 || journal.Failed[other.ID] == nil {
		t.Fatalf("a bad point of one VM spoiled the journal: %+v", journal)
	}
	// The caller's admission fence is checked under the same locks.
	fenced := WithAdmissionFence(t.Context(), func() error { return errors.New("VM is being moved") })
	if err := e.RenameSnapshot(fenced, vm.ID, rename); err == nil || err.Error() != "VM is being moved" {
		t.Fatalf("rename past a failing admission fence = %v", err)
	}
	// An unresolved snapshot of the VM may bind the entry, so the rename waits for it.
	if err := e.save(snapshotGuardJournal(vm.ID, "snapshot-open", false)); err != nil {
		t.Fatal(err)
	}
	if err := e.RenameSnapshot(t.Context(), vm.ID, rename); err == nil || !strings.Contains(err.Error(), "unfinished") {
		t.Fatalf("rename during an unresolved snapshot = %v", err)
	}
}
