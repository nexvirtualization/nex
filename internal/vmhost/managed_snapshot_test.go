// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func snapshotObservationFixture() managedSnapshotObservation {
	observation := managedSnapshotObservation{
		DomainState:      "shut off",
		AutostartEnabled: false,
		Disks: []managedSnapshotDiskObservation{{
			Target: "vda", StorageID: "s", StorageGeneration: 2,
			StorageIdentitySHA256: strings.Repeat("b", 64), Source: "/srv/vm/disk.qcow2",
			Layers: []string{"/srv/vm/disk.qcow2", "/srv/vm/base.qcow2"},
		}},
	}
	raw := snapshotBeforeDomainFixture()
	observation.DefinitionSHA256, _ = snapshotDefinitionDigest(raw)
	return observation
}

func snapshotBeforeDomainFixture() []byte {
	domain := managedDomain{Type: "kvm", UUID: "00000000-0000-4000-8000-000000000001"}
	domain.Devices.Disks = []managedDisk{{Type: "file", Device: "disk", Driver: driverXML{Type: "qcow2"}, Source: &sourceXML{File: "/srv/vm/disk.qcow2"}, Target: targetXML{Dev: "vda"}}}
	raw, _ := xml.Marshal(domain)
	return raw
}

func TestValidateManagedDefinitionAcceptsIdenticalKiBMemory(t *testing.T) {
	vm := managedTestVM()
	vm.Memory.SizeMiB = 512
	wanted, err := testDomainXML(vm, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/disk"}, "")
	if err != nil {
		t.Fatal(err)
	}
	var domain managedDomain
	if err := xml.Unmarshal(wanted, &domain); err != nil {
		t.Fatal(err)
	}
	domain.Memory.Unit = "KiB"
	domain.Memory.Value *= 1024
	if domain.CurrentMemory != nil {
		domain.CurrentMemory.Unit = "KiB"
		domain.CurrentMemory.Value *= 1024
	}
	raw, err := xml.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateManagedDefinition(raw, raw); err != nil {
		t.Fatalf("identical native XML with KiB memory was rejected: %v", err)
	}
	if err := validateManagedDefinition(raw, wanted); err != nil {
		t.Fatalf("native KiB memory did not match the requested MiB memory: %v", err)
	}
	for _, delta := range []int{-1, 1} {
		changedDomain := domain
		changedCurrent := *domain.CurrentMemory
		changedCurrent.Value += delta
		changedDomain.CurrentMemory = &changedCurrent
		changed, err := xml.Marshal(changedDomain)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateManagedDefinition(changed, raw); err == nil {
			t.Fatalf("accepted native currentMemory change of %d KiB", delta)
		}
	}
	omittedCurrent := domain
	omittedValue := memoryXML{Value: vm.Memory.SizeMiB}
	omittedCurrent.CurrentMemory = &omittedValue
	omittedRaw, err := xml.Marshal(omittedCurrent)
	if err != nil {
		t.Fatal(err)
	}
	explicitCurrent := domain
	explicitValue := memoryXML{Unit: "KiB", Value: vm.Memory.SizeMiB}
	explicitCurrent.CurrentMemory = &explicitValue
	explicitRaw, err := xml.Marshal(explicitCurrent)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateManagedDefinition(omittedRaw, explicitRaw); err != nil {
		t.Fatalf("omitted currentMemory unit did not default to KiB: %v", err)
	}
	domain.Memory.Value = vm.Memory.SizeMiB
	domain.Memory.Unit = ""
	omittedUnit, err := xml.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	domain.Memory.Unit = "KiB"
	explicitKiB, err := xml.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateManagedDefinition(omittedUnit, explicitKiB); err != nil {
		t.Fatalf("omitted native memory unit did not default to KiB: %v", err)
	}
	domain.Memory.Unit = "MiB"
	explicitMiB, err := xml.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateManagedDefinition(omittedUnit, explicitMiB); err == nil {
		t.Fatal("interpreted omitted native memory unit as MiB")
	}
	for _, delta := range []int{-1, 1} {
		domain.Memory.Unit = "KiB"
		domain.Memory.Value = vm.Memory.SizeMiB*1024 + delta
		changed, err := xml.Marshal(domain)
		if err != nil {
			t.Fatal(err)
		}
		if err := validateManagedDefinition(changed, raw); err == nil {
			t.Fatalf("accepted a native memory change of %d KiB", delta)
		}
	}
	domain.Memory.Unit = "unsupported"
	unsupported, err := xml.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateManagedDefinition(unsupported, raw); err == nil {
		t.Fatal("accepted unsupported native memory unit")
	}
}

func snapshotExpectedObservationFixture() managedSnapshotObservation {
	observation := snapshotObservationFixture()
	observation.Disks[0].Source = "/srv/vm/snapshot-snap-001-vda.qcow2"
	observation.Disks[0].Layers = append([]string{observation.Disks[0].Source}, observation.Disks[0].Layers...)
	return observation
}

func TestSnapshotStorageIdentityDigestUsesStableLocalAndNetworkIdentity(t *testing.T) {
	localPath := filepath.Join(t.TempDir(), "local")
	local := protocol.StorageRegistration{Path: localPath, Kind: protocol.StorageKindLocal}
	localAccess := storageAccess{
		Path: localPath, Identity: "local:" + localPath + ":fsid=fsid-a", FilesystemID: "fsid-a",
	}
	localDigest, err := snapshotStorageIdentityDigest(local, localAccess)
	if err != nil {
		t.Fatalf("empty typed local identity should use observed path/fsid: %v", err)
	}
	local.Identity = protocol.StorageIdentity{Local: &protocol.LocalStorageIdentity{FilesystemUUID: "unobserved"}}
	if _, err := snapshotStorageIdentityDigest(local, localAccess); err == nil {
		t.Fatal("accepted an unverified typed identity on a local registration")
	}
	local.Identity = protocol.StorageIdentity{}
	changedFSID := localAccess
	changedFSID.FilesystemID = "fsid-b"
	changedFSID.Identity = "local:" + localPath + ":fsid=fsid-b"
	changedDigest, err := snapshotStorageIdentityDigest(local, changedFSID)
	if err != nil || changedDigest == localDigest {
		t.Fatalf("local filesystem replacement was not bound: digest=%q err=%v", changedDigest, err)
	}
	otherPath := filepath.Join(t.TempDir(), "local")
	changedPath := storageAccess{Path: otherPath, Identity: "local:" + otherPath + ":fsid=fsid-a", FilesystemID: "fsid-a"}
	changedDigest, err = snapshotStorageIdentityDigest(protocol.StorageRegistration{Path: otherPath, Kind: protocol.StorageKindLocal}, changedPath)
	if err != nil || changedDigest == localDigest {
		t.Fatalf("local path replacement was not bound: digest=%q err=%v", changedDigest, err)
	}

	nfs := protocol.StorageRegistration{Kind: protocol.StorageKindNFS,
		Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/vms", FilesystemID: "nfs-a"}}}
	nfsAccess := storageAccess{Observed: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/vms", FilesystemID: "nfs-b"}}}
	if _, err := snapshotStorageIdentityDigest(nfs, nfsAccess); err == nil {
		t.Fatal("accepted a changed typed network storage identity")
	}

	smb := protocol.StorageRegistration{Kind: protocol.StorageKindSMB,
		Identity: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "vms", FilesystemID: "diagnostic-old", MarkerID: "marker-1"}}}
	smbAccess := storageAccess{Observed: protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "vms", FilesystemID: "diagnostic-new", MarkerID: "marker-1"}}}
	smbDigest, err := snapshotStorageIdentityDigest(smb, smbAccess)
	if err != nil {
		t.Fatalf("stable SMB marker identity rejected diagnostic drift: %v", err)
	}
	smbAccess.Observed.SMB.FilesystemID = "diagnostic-third"
	if got, err := snapshotStorageIdentityDigest(smb, smbAccess); err != nil || got != smbDigest {
		t.Fatalf("SMB diagnostic filesystem ID changed stable digest: digest=%q err=%v", got, err)
	}
}

func TestValidateManagedSnapshotRequestBindsStableOperationIDAndDescription(t *testing.T) {
	vm := managedTestVM()
	command := protocol.Command{
		Kind: "snapshot-create", OperationID: "snap-001",
		VM:       &vm,
		Snapshot: &protocol.VMSnapshotRequest{Name: "before-upgrade", Description: "checkpoint"},
	}
	if err := validateManagedSnapshotRequest(command); err != nil {
		t.Fatal(err)
	}
	before, expected := snapshotObservationFixture(), snapshotExpectedObservationFixture()
	record := managedSnapshotRecord{SnapshotID: command.OperationID, Name: command.Snapshot.Name,
		Description: command.Snapshot.Description, CreatedAt: time.Now().UTC(), BeforeDomain: snapshotBeforeDomainFixture(), Before: before, ExpectedAfter: expected,
		StorageDependencies: []managedSnapshotStorageDependency{{StorageID: "s", Generation: 2,
			IdentitySHA256: strings.Repeat("b", 64), SnapshotArtifactPath: "/srv/vm/recovery/snap-001"}},
		Firmware: []managedSnapshotFirmwareArtifact{{Kind: "nvram", SourcePath: "/var/lib/libvirt/qemu/nvram/vm_VARS.fd",
			SnapshotPath: "/srv/vm/recovery/snap-001/nvram.fd"}}}
	first, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	command.Snapshot.Description = "different intent"
	record.Description = command.Snapshot.Description
	second, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("snapshot description was not bound to the intent digest")
	}
	command.Snapshot.Description = "checkpoint"
	record.Description = command.Snapshot.Description
	record.Before.Disks[0].Layers[1] = "/srv/vm/other-base.qcow2"
	record.ExpectedAfter.Disks[0].Layers[2] = "/srv/vm/other-base.qcow2"
	changedChain, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	if first == changedChain {
		t.Fatal("observed pre-create backing chain was not bound to the intent digest")
	}

	command.Snapshot.Name = ""
	if err := validateManagedSnapshotRequest(command); err == nil {
		t.Fatal("accepted an empty snapshot name")
	}
}

func TestRetainedSnapshotKeepsHistoricalResourceDependencies(t *testing.T) {
	vm := managedTestVM()
	vm.DriversMediaID = "drivers-1"
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := managedJournal{
		Command:       protocol.Command{OperationID: "snap-1", Kind: "snapshot-create", VM: &vm},
		Result:        protocol.Result{OperationID: "snap-1", Status: "succeeded"},
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Snapshot: &managedSnapshotRecord{SnapshotID: "snap-1", Dependencies: &dependencies},
	}
	current := vm
	current.Revision++
	current.Disks = nil
	current.NICs = nil
	current.MediaID = ""
	current.DriversMediaID = ""
	js := []managedJournal{snapshot, {Command: protocol.Command{OperationID: "update-1", Kind: "vm-update", VM: &current}, Result: protocol.Result{OperationID: "update-1", Status: "succeeded"}}}
	if got := storageDependencies(js, "s"); !slices.Contains(got, vm.ID) {
		t.Fatalf("retained snapshot disk repository was omitted: %v", got)
	}
	if got := networkDependencies(js, "n"); len(got) != 0 {
		t.Fatalf("historical network was retained as an executable dependency: %v", got)
	}
	if got := mediaDependencies(js, "m"); len(got) != 0 {
		t.Fatalf("historical media was retained as an executable dependency: %v", got)
	}
	if got := mediaDependencies(js, "drivers-1"); len(got) != 0 {
		t.Fatalf("historical driver media was retained as an executable dependency: %v", got)
	}
	if got := storageDependencies(js, "unrelated"); len(got) != 0 {
		t.Fatalf("unrelated storage was blocked by a known snapshot: %v", got)
	}
	if err := mediaRemovalRefusal(js, "m"); err != nil {
		t.Fatalf("historical attachment blocked journal-only removal check: %v", err)
	}
}

func TestSnapshotWithoutDependencyRecordFailsClosed(t *testing.T) {
	vm := managedTestVM()
	undeclared := managedJournal{
		Command:       protocol.Command{OperationID: "snap-undeclared", Kind: "snapshot-create", VM: &vm},
		Result:        protocol.Result{OperationID: "snap-undeclared", Status: "succeeded"},
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Snapshot: &managedSnapshotRecord{SnapshotID: "snap-undeclared"},
	}
	if len(storageDependencies([]managedJournal{undeclared}, "unrelated")) == 0 {
		t.Fatal("unknown retained storage dependency did not fail closed")
	}
	if len(networkDependencies([]managedJournal{undeclared}, "unrelated")) != 0 || len(mediaDependencies([]managedJournal{undeclared}, "unrelated")) != 0 {
		t.Fatal("unknown historical attachment provenance reserved unrelated resources")
	}
}

func TestUnresolvedSnapshotIntentBlocksItsCapturedResources(t *testing.T) {
	vm := managedTestVM()
	intent := managedJournal{
		Command:       protocol.Command{OperationID: "snap-pending", Kind: "snapshot-create", VM: &vm},
		Result:        protocol.Result{OperationID: "snap-pending", Status: "pending"},
		RecoveryStage: "local-intent", Snapshot: &managedSnapshotRecord{SnapshotID: "snap-pending"},
	}
	if got := networkDependencies([]managedJournal{intent}, "n"); !slices.Contains(got, vm.ID) {
		t.Fatalf("unresolved snapshot did not reserve its captured network: %v", got)
	}
}

func TestUnresolvedRevertKeepsFrozenResultResources(t *testing.T) {
	current := managedTestVM()
	current.MediaID, current.NICs = "", nil
	result := current
	result.MediaID = "old-media"
	result.NICs = []protocol.VMNIC{{NetworkID: "old-network", Model: "virtio"}}
	j := managedJournal{Command: protocol.Command{OperationID: "pending-revert", Kind: "snapshot-revert", VM: &current},
		Result: protocol.Result{Status: "pending"}, RecoveryStage: "native",
		SnapshotRevert: &managedSnapshotRevertRecord{ResultSpec: result}}
	if !slices.Contains(mediaDependencies([]managedJournal{j}, "old-media"), current.ID) || !slices.Contains(networkDependencies([]managedJournal{j}, "old-network"), current.ID) {
		t.Fatal("unresolved recorded revert released its result attachments")
	}
}

func TestSnapshotIntentDependenciesAreBound(t *testing.T) {
	vm := managedTestVM()
	command := protocol.Command{Kind: "snapshot-create", OperationID: "snap-deps", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "before-upgrade"}}
	record := managedSnapshotRecord{SnapshotID: command.OperationID, Name: command.Snapshot.Name, CreatedAt: time.Now().UTC(),
		BeforeDomain: snapshotBeforeDomainFixture(), Before: snapshotObservationFixture(), ExpectedAfter: snapshotExpectedObservationFixture(),
		StorageDependencies: []managedSnapshotStorageDependency{{StorageID: "s", Generation: 2, IdentitySHA256: strings.Repeat("b", 64), SnapshotArtifactPath: "/srv/vm/recovery/snap-deps"}}}
	undeclared, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(*command.VM)
	if err != nil {
		t.Fatal(err)
	}
	record.Dependencies = &dependencies
	withDependencies, err := managedSnapshotIntentDigest(command, record)
	if err != nil || undeclared == withDependencies {
		t.Fatalf("intent dependencies were not bound: undeclared=%q declared=%q err=%v", undeclared, withDependencies, err)
	}
	dependencies.NetworkIDs[0] = "different-network"
	record.Dependencies = &dependencies
	if _, err := managedSnapshotIntentDigest(command, record); err == nil {
		t.Fatal("snapshot intent accepted dependencies different from its exact VM spec")
	}
}

func TestCompletedSnapshotDescriptorCarriesExactDependencies(t *testing.T) {
	vm := managedTestVM()
	command, record, reservation := managedRecoveryEntryForTest(vm, "snap-descriptor")
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	record.Dependencies = &dependencies
	reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := managedSnapshotDescriptor(command, reservation, record)
	if err != nil || descriptor.Dependencies == nil || !reflect.DeepEqual(*descriptor.Dependencies, dependencies) {
		t.Fatalf("snapshot descriptor lost its exact dependency set: %+v, %v", descriptor, err)
	}
	wrong := record
	wrongDependencies := *cloneSnapshotDependencies(record.Dependencies)
	wrongDependencies.NetworkIDs[0] = "different-network"
	wrong.Dependencies = &wrongDependencies
	if _, err := managedSnapshotDescriptor(command, reservation, wrong); err == nil {
		t.Fatal("snapshot descriptor accepted dependencies different from the reserved intent")
	}
	undeclared := record
	undeclared.Dependencies = nil
	undeclaredReservation := reservation
	undeclaredReservation.IntentSHA256, err = managedSnapshotIntentDigest(command, undeclared)
	if err != nil {
		t.Fatal(err)
	}
	if descriptor, err := managedSnapshotDescriptor(command, undeclaredReservation, undeclared); err != nil || descriptor.Dependencies != nil {
		t.Fatalf("snapshot descriptor without dependencies must keep them nil: %+v, %v", descriptor, err)
	}
	if _, err := managedSnapshotDescriptor(command, reservation, func() managedSnapshotRecord {
		undeclared := record
		undeclared.Dependencies = nil
		return undeclared
	}()); err == nil {
		t.Fatal("completed snapshot descriptor accepted an unknown dependency set")
	}
}

func TestCompletedSnapshotJournalWithoutDependenciesReplays(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), JournalDir))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	command, record, reservation := managedRecoveryEntryForTest(vm, "plain-snapshot")
	if record.Dependencies != nil {
		t.Fatal("fixture unexpectedly has dependency metadata")
	}
	result := protocol.Result{OperationID: command.OperationID, Status: "succeeded", ObservedAt: time.Unix(123, 0).UTC()}
	if err := e.save(managedJournal{Command: command, Snapshot: &record, Result: result, Stage: "defined",
		RecoveryReservation: &reservation, RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true}); err != nil {
		t.Fatal(err)
	}
	loaded, err := e.readJournal(command.OperationID + ".json")
	if err != nil || loaded.Snapshot.Dependencies != nil {
		t.Fatalf("completed journal did not load unchanged: %+v, %v", loaded.Snapshot, err)
	}
	descriptor, err := managedSnapshotDescriptor(command, reservation, *loaded.Snapshot)
	if err != nil || descriptor.Dependencies != nil {
		t.Fatalf("completed descriptor did not preserve nil dependencies: %+v, %v", descriptor, err)
	}
	replayed, err := e.Execute(context.Background(), command, nil)
	if err != nil || !reflect.DeepEqual(replayed, result) {
		t.Fatalf("terminal replay changed: got %+v err=%v want %+v", replayed, err, result)
	}
}

func TestManagedSnapshotObservationRejectsRunningAndIncompleteDiskSets(t *testing.T) {
	observation := snapshotObservationFixture()
	if err := validateManagedSnapshotObservation(observation); err != nil {
		t.Fatal(err)
	}
	observation.DomainState = "running"
	if err := validateManagedSnapshotObservation(observation); err != nil {
		t.Fatalf("running observation should be valid for crash/quiesced capture: %v", err)
	}
	observation.DomainState = "paused"
	if err := validateManagedSnapshotObservation(observation); err == nil {
		t.Fatal("accepted a paused VM snapshot observation")
	}
	observation = snapshotObservationFixture()
	observation.Disks = append(observation.Disks, observation.Disks[0])
	if err := validateManagedSnapshotObservation(observation); err == nil {
		t.Fatal("accepted duplicate writable disk targets")
	}
	observation = snapshotObservationFixture()
	observation.Disks[0].Layers = observation.Disks[0].Layers[:1]
	if err := validateManagedSnapshotObservation(observation); err != nil {
		t.Fatalf("standalone observed chain should be valid: %v", err)
	}
}

func TestManagedSnapshotFirmwareCopyPreservesManifestAndRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	source := filepath.Join(root, "source")
	destination := filepath.Join(root, "snapshot", "state")
	if err := os.MkdirAll(filepath.Join(source, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(source, "nested", "state.bin")
	if err := os.WriteFile(file, []byte("firmware-state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(source, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	manifest, err := copyManagedSnapshotFirmware(context.Background(), source, destination)
	if err != nil {
		t.Fatal(err)
	}
	copyManifest, err := managedSnapshotManifest(context.Background(), destination)
	if err != nil {
		t.Fatal(err)
	}
	if !snapshotManifestsEqual(manifest, copyManifest) || !manifest.Exists || len(manifest.Files) != 3 {
		t.Fatalf("firmware copy manifest mismatch: source copy=%+v destination=%+v", manifest, copyManifest)
	}
	for _, entry := range manifest.Files {
		if entry.Directory && entry.Size != 0 {
			t.Fatalf("directory size was not normalized: %+v", entry)
		}
	}
	if _, err = copyManagedSnapshotFirmware(context.Background(), source, destination); err == nil {
		t.Fatal("overwrote an existing firmware snapshot artifact")
	}

	badSource := filepath.Join(root, "bad-source")
	if err = os.Mkdir(badSource, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(file, filepath.Join(badSource, "linked-state")); err != nil {
		t.Fatal(err)
	}
	if _, err = copyManagedSnapshotFirmware(context.Background(), badSource, filepath.Join(root, "bad-copy")); err == nil {
		t.Fatal("copied a symlink from firmware state")
	}
	linkedSource := filepath.Join(root, "linked-source")
	if err = os.Mkdir(linkedSource, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(linkedSource, "state"), []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(filepath.Join(linkedSource, "state"), filepath.Join(linkedSource, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err = managedSnapshotManifest(context.Background(), linkedSource); err == nil {
		t.Fatal("accepted hard-linked TPM state")
	}
}

func TestManagedSnapshotRecordRequiresExpectedPostCreateProjection(t *testing.T) {
	observation := snapshotObservationFixture()
	record := managedSnapshotRecord{
		SnapshotID: "snap-001", Name: "before-upgrade", CreatedAt: time.Now().UTC(), BeforeDomain: snapshotBeforeDomainFixture(),
		Before: observation, ExpectedAfter: snapshotExpectedObservationFixture(),
		StorageDependencies: []managedSnapshotStorageDependency{{
			StorageID: "s", Generation: 2, IdentitySHA256: strings.Repeat("b", 64),
			SnapshotArtifactPath: "/srv/vm/recovery/snap-001",
		}},
	}
	if err := validateManagedSnapshotRecord("snap-001", record); err != nil {
		t.Fatal(err)
	}
	bad := record
	bad.ExpectedAfter.Disks = nil
	if err := validateManagedSnapshotRecord("snap-001", bad); err == nil {
		t.Fatal("accepted a snapshot journal without its expected head projection")
	}
}

func TestManagedSnapshotResumeNeverRepeatsAnUncertainNativeRequest(t *testing.T) {
	cases := []struct {
		name          string
		stage         string
		before        bool
		after         bool
		present       bool
		absent        bool
		outputsAbsent bool
		want          string
	}{
		{"first reserved attempt", "reserved", true, false, false, true, true, "create"},
		{"interrupted native exact before state", "native", true, false, false, true, true, "failed-before-effects"},
		{"interrupted native left output file", "native", true, false, false, true, false, "needs-attention"},
		{"completed native state", "native", false, true, true, false, false, "complete"},
		{"heads changed without metadata", "native", false, true, false, true, false, "needs-attention"},
		{"mixed projection", "reserved", false, false, false, true, true, "needs-attention"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := managedSnapshotResumeAction(tc.stage, tc.before, tc.after, tc.present, tc.absent, tc.outputsAbsent)
			if got != tc.want {
				t.Fatalf("resume action=%q want %q", got, tc.want)
			}
		})
	}
}

func TestBlockedSnapshotCaptureAllowsUnrelatedVMStart(t *testing.T) {
	e, vm, command, reserve, settle, disk, domainXML := stoppedSnapshotTestFixture(t, "snapshot-blocked")

	other := vm
	other.ID = "87654321-1234-4234-8234-123456789012"
	other.Folder = testVMFolder(other)
	other.Name = "other"
	otherCreate := protocol.Command{OperationID: "other-create", Kind: "vm-create", VM: &other}
	if err := e.save(managedJournal{Command: otherCreate, Result: protocol.Result{OperationID: otherCreate.OperationID, Status: "succeeded"}, Stage: "defined", Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: []string{"vda"}, Domain: domainXML}); err != nil {
		t.Fatal(err)
	}

	started := filepath.Join(t.TempDir(), "snapshot-started")
	release := filepath.Join(t.TempDir(), "release-snapshot")
	log := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("VMHOST_SNAPSHOT_STARTED", started)
	t.Setenv("VMHOST_SNAPSHOT_RELEASE", release)
	t.Setenv("VMHOST_SNAPSHOT_LOG", log)
	t.Setenv("VMHOST_SNAPSHOT_DOMAIN", string(domainXML))
	t.Setenv("VMHOST_SNAPSHOT_DISK", disk)
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml) printf '%s' "$VMHOST_SNAPSHOT_DOMAIN";;
snapshot-list) ;;
checkpoint-list) echo;;
snapshot-create-as) touch "$VMHOST_SNAPSHOT_STARTED"; while [ ! -e "$VMHOST_SNAPSHOT_RELEASE" ]; do sleep 0.01; done; exit 1;;
start) echo "start $4" >> "$VMHOST_SNAPSHOT_LOG";;
*) echo "unexpected $*" >> "$VMHOST_SNAPSHOT_LOG"; exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `case "$*" in
*--backing-chain*) printf '[{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_SNAPSHOT_DISK";;
*) exit 2;;
esac`)

	snapshotDone := make(chan struct {
		result protocol.Result
		err    error
	}, 1)
	go func() {
		result, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
		snapshotDone <- struct {
			result protocol.Result
			err    error
		}{result, err}
	}()
	snapshotReceived := false
	defer func() {
		_ = os.WriteFile(release, nil, 0600)
		if !snapshotReceived {
			<-snapshotDone
		}
	}()
	select {
	case <-testFileSignal(started):
	case completed := <-snapshotDone:
		snapshotReceived = true
		t.Fatalf("snapshot did not reach native capture: result=%+v err=%v", completed.result, completed.err)
	case <-time.After(time.Minute):
		t.Fatal("timed out waiting for the native snapshot command")
	}

	start := protocol.Command{OperationID: "other-start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: other.ID, ClusterID: other.ClusterID, HostID: other.HostID, Action: "start"}}
	startDone := make(chan struct {
		result protocol.Result
		err    error
	}, 1)
	go func() {
		result, err := e.Execute(context.Background(), start, nil)
		startDone <- struct {
			result protocol.Result
			err    error
		}{result, err}
	}()
	select {
	case completed := <-startDone:
		if completed.err != nil || completed.result.Status != "succeeded" {
			t.Fatalf("unrelated VM start did not complete during snapshot capture: result=%+v err=%v", completed.result, completed.err)
		}
	case <-time.After(time.Minute):
		_ = os.WriteFile(release, nil, 0600)
		t.Fatal("unrelated VM start waited for the blocked native snapshot command")
	}

	_ = os.WriteFile(release, nil, 0600)
	completed := <-snapshotDone
	snapshotReceived = true
	if completed.err != nil || completed.result.Status != "failed" {
		t.Fatalf("controlled no-effect snapshot failure did not settle cleanly: result=%+v err=%v", completed.result, completed.err)
	}
	if calls, err := os.ReadFile(log); err != nil || !strings.Contains(string(calls), "start "+other.ID) {
		t.Fatalf("unrelated VM start did not reach libvirt: calls=%q err=%v", calls, err)
	}
}

func TestPersistedNativeSnapshotRetryReconcilesWithoutRepeatingCreate(t *testing.T) {
	e, vm, command, _, _, disk, _ := stoppedSnapshotTestFixture(t, "snapshot-restart")
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, _, err := e.snapshotIntent(context.Background(), command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	intent, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	_, _, reservation := managedRecoveryEntryForTest(vm, command.OperationID)
	reservation.IntentSHA256 = intent
	beforeDisks, beforeChains := snapshotProjection(record, false)
	pending := managedJournal{
		Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"},
		Stage: "snapshot-native", RecoveryStage: "native", Snapshot: &record,
		RecoveryReservation: &reservation, Disks: beforeDisks, DiskChains: beforeChains, Targets: []string{"vda"}, Domain: record.BeforeDomain,
	}
	if err := e.saveSnapshotJournal(pending); err != nil {
		t.Fatal(err)
	}

	started := filepath.Join(t.TempDir(), "snapshot-create-called")
	log := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("VMHOST_RESTART_CREATE_MARKER", started)
	t.Setenv("VMHOST_RESTART_LOG", log)
	t.Setenv("VMHOST_RESTART_DOMAIN", string(record.BeforeDomain))
	t.Setenv("VMHOST_RESTART_DISK", disk)
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml) printf '%s' "$VMHOST_RESTART_DOMAIN";;
snapshot-list) ;;
snapshot-create-as) touch "$VMHOST_RESTART_CREATE_MARKER"; exit 99;;
*) echo "$*" >> "$VMHOST_RESTART_LOG";;
esac`)
	fakeCommand(t, "qemu-img", `case "$*" in
*--backing-chain*) printf '[{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_RESTART_DISK";;
info\ *) printf '{"format":"qcow2"}\n';;
*) exit 2;;
esac`)

	// A new engine instance and the exact original command model a Core process restart.
	restarted := NewManaged(e.stateDir)
	result, err := restarted.CreateStoppedSnapshot(context.Background(), command,
		func(context.Context, protocol.Command, string, time.Time) (protocol.ClusterVMRecoveryReservation, error) {
			return protocol.ClusterVMRecoveryReservation{}, errors.New("recovery unexpectedly requested a new reservation")
		},
		func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
			if evidence.Reservation != reservation || evidence.Outcome != "failed-before-effects" {
				return errors.New("recovery did not settle the exact failed-before-effects evidence")
			}
			return nil
		})
	if err != nil || result.Status != "failed" {
		t.Fatalf("same-operation post-restart reconciliation result=%+v err=%v", result, err)
	}
	if _, err := os.Stat(started); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("same-operation recovery repeated native snapshot creation: %v", err)
	}
	journal, err := restarted.readJournal(command.OperationID + ".json")
	if err != nil || !journal.RecoverySettled || journal.RecoveryStage != "failed-before-effects" || journal.Result.Status != "failed" {
		t.Fatalf("persisted uncertain operation did not settle after observation: journal=%+v err=%v", journal, err)
	}
}

func stoppedSnapshotTestFixture(t *testing.T, operationID string) (*ManagedEngine, protocol.VMCreateSpec, protocol.Command,
	func(context.Context, protocol.Command, string, time.Time) (protocol.ClusterVMRecoveryReservation, error),
	func(context.Context, protocol.ClusterVMRecoveryEvidence) error, string, []byte) {
	t.Helper()
	e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &trustedManagedPathFn, func(string) error { return nil })
	fixtureRoot := t.TempDir()
	storageRoot := filepath.Join(fixtureRoot, "storage")
	vmDir := filepath.Join(storageRoot, protocol.NexShareVMsDir, vm.Folder)
	for _, path := range []string{storageRoot, filepath.Join(storageRoot, protocol.NexShareDir), filepath.Dir(vmDir), vmDir} {
		if _, _, err := managedDirectory(path); err != nil {
			t.Fatal(err)
		}
	}
	disk := filepath.Join(vmDir, "disk-0.qcow2")
	if err := os.WriteFile(disk, []byte("source marker"), 0600); err != nil {
		t.Fatal(err)
	}
	domainXML, err := testDomainXML(vm, nil, []string{disk}, "")
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := managedTargets(vm)
	create := protocol.Command{OperationID: operationID + "-seed", Kind: "vm-create", VM: &vm}
	if err := e.save(managedJournal{Command: create, Result: protocol.Result{OperationID: create.OperationID, Status: "succeeded"}, Stage: "defined",
		Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: targets, Domain: domainXML}); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Generation: 1, Path: storageRoot, Kind: protocol.StorageKindLocal}
	access := storageAccess{Path: storageRoot, Identity: "local:" + storageRoot + ":fsid=test-fsid", FilesystemID: "test-fsid", Total: 1 << 30, Available: 1 << 30, Health: "healthy"}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: operationID + "-storage", Kind: "storage-register", Storage: &storage}, AppliedStorage: &storage,
		Result: protocol.Result{OperationID: operationID + "-storage", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: operationID, Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "before restart"}}
	t.Setenv("VMHOST_SNAPSHOT_DOMAIN", string(domainXML))
	t.Setenv("VMHOST_SNAPSHOT_DISK", disk)
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml) printf '%s' "$VMHOST_SNAPSHOT_DOMAIN";;
snapshot-list) ;;
*) exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `case "$*" in
*--backing-chain*) printf '[{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_SNAPSHOT_DISK";;
*) exit 2;;
esac`)
	previousReady := managedStorageReadyFn
	managedStorageReadyFn = func(_ context.Context, got protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		if got.ID != storage.ID || got.Path != storage.Path {
			return storageAccess{}, errors.New("unexpected storage registration")
		}
		return access, nil
	}
	t.Cleanup(func() { managedStorageReadyFn = previousReady })
	e.observeChains = func(_ context.Context, _ []managedJournal, candidate managedJournal) ([][]string, error) {
		chains := make([][]string, len(candidate.DiskChains))
		for i := range candidate.DiskChains {
			chains[i] = append([]string(nil), candidate.DiskChains[i]...)
		}
		return chains, nil
	}
	reserve := func(_ context.Context, got protocol.Command, intent string, _ time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		if !reflect.DeepEqual(got, command) {
			return protocol.ClusterVMRecoveryReservation{}, errors.New("reservation callback received a different command")
		}
		_, _, reservation := managedRecoveryEntryForTest(vm, command.OperationID)
		reservation.IntentSHA256 = intent
		return reservation, nil
	}
	settle := func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		if evidence.Reservation.OperationID != command.OperationID || evidence.Outcome != "failed-before-effects" {
			return errors.New("unexpected snapshot settlement evidence")
		}
		return nil
	}
	return e, vm, command, reserve, settle, disk, domainXML
}

func TestBackupSnapshotFullAllocationPlanSurvivesPolicyChange(t *testing.T) {
	ctx := context.Background()
	_, volumes, _ := manifestTestLVM(t)
	storage := authoritySharedLVMStorage()
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	ready := func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return storageAccess{Path: storage.Path, Observed: storage.Identity, Health: "healthy"}, nil
	}
	setForTest(t, &managedStorageReadyFn, ready)
	setForTest(t, &storagePrepareAtFn, func(ctx context.Context, s protocol.StorageRegistration, _ string) (storageAccess, error) {
		return ready(ctx, s, 0)
	})
	if err := e.ImportClusterSharedLVMStorage(ctx, "import-san", storage); err != nil {
		t.Fatal(err)
	}
	manifest := manifestTestManifest(time.Now().UTC())
	manifest.Format, manifest.VMs = SharedLVMManifestFormatCompact, nil
	manifest.Repository = SharedLVMManifestRepository{ID: storage.ID, Name: storage.Name, Generation: storage.Generation,
		VolumeGroup: lvmTestVG, VolumeGroupUUID: storage.Identity.ISCSI.VolumeGroupUUID}
	if err := WriteSharedLVMManifest(ctx, lvmTestVG, manifest); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.ClusterID, vm.HostID = storage.ClusterID, storage.HostID
	vm.Disks[0].StorageID = storage.ID
	vm.Boot, vm.MediaID, vm.NICs = protocol.VMBoot{Firmware: "bios"}, "", nil
	name := lvmDiskName(vm.ID, 0)
	disk := lvmVolumePath(lvmTestVG, name)
	volumes[name] = true
	seed := protocol.Command{OperationID: "create-guest", Kind: "vm-create", VM: &vm}
	if err := e.save(managedJournal{Command: seed, Stage: "defined", Result: protocol.Result{OperationID: seed.OperationID, Status: "succeeded"},
		Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: []string{"vda"}}); err != nil {
		t.Fatal(err)
	}
	e.observeChains = func(_ context.Context, _ []managedJournal, current managedJournal) ([][]string, error) {
		return cloneDiskChains(current.DiskChains), nil
	}
	t.Setenv("VMHOST_SNAPSHOT_VM", vm.ID)
	t.Setenv("VMHOST_SNAPSHOT_DISK", disk)
	t.Setenv("VMHOST_SNAPSHOT_FIRMWARE", "efi")
	t.Setenv("VMHOST_SNAPSHOT_STATE", "running")
	t.Setenv("VMHOST_SNAPSHOT_POLICY", "report")
	fakeCommand(t, "virsh", `case "$3" in
domstate) if [ "$VMHOST_SNAPSHOT_STATE" = unreachable ]; then echo 'failed to connect' >&2; exit 1; fi
          echo running;;
dominfo) echo 'Autostart: disable';;
dumpxml) printf '<domain><uuid>%s</uuid><os firmware="%s"/><devices><disk type="block" device="disk"><driver type="qcow2" error_policy="%s"/><source dev="%s"/><target dev="vda"/></disk></devices></domain>' "$VMHOST_SNAPSHOT_VM" "$VMHOST_SNAPSHOT_FIRMWARE" "$VMHOST_SNAPSHOT_POLICY" "$VMHOST_SNAPSHOT_DISK";;
*) exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `case "$*" in
*--backing-chain*) printf '[{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_SNAPSHOT_DISK";;
*) exit 2;;
esac`)

	var logs bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(previous) })
	const runID = "backup-interrupted"
	command := protocol.Command{OperationID: protocol.BackupSnapshotID(runID), Kind: "snapshot-create", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{Name: "Backup point", Origin: protocol.SnapshotOriginBackup, OriginID: runID}}
	receiptPath := command.OperationID + ".json"
	var intents []string
	reserve := func(_ context.Context, _ protocol.Command, digest string, _ time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		intents = append(intents, digest)
		receipt, err := e.readJournal(receiptPath)
		if err != nil || receipt.RecoveryStage != "local-intent" || receipt.Snapshot == nil ||
			receipt.Snapshot.GrowableVolumes || receipt.Snapshot.Origin != protocol.SnapshotOriginBackup || receipt.Snapshot.OriginID != runID {
			t.Fatalf("durable full-size backup plan = %+v, %v", receipt.Snapshot, err)
		}
		return protocol.ClusterVMRecoveryReservation{}, ErrSnapshotReservationUnconfirmed
	}
	settle := func(context.Context, protocol.ClusterVMRecoveryEvidence) error {
		t.Fatal("an unconfirmed reservation reached settlement")
		return nil
	}
	drive := func(ctx context.Context) protocol.Result {
		t.Helper()
		result, err := e.CreateStoppedSnapshot(ctx, command, reserve, settle)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if got := drive(ctx); got.Status != "failed" || !strings.Contains(got.Error, "no inspectable NVRAM state") {
		t.Fatalf("invalid preflight = %+v", got)
	}
	if len(intents) != 0 || strings.Contains(logs.String(), "allocation=full") {
		t.Fatalf("invalid preflight published an allocation plan: %s", &logs)
	}

	t.Setenv("VMHOST_SNAPSHOT_FIRMWARE", "bios")
	t.Setenv("VMHOST_SNAPSHOT_STATE", "unreachable")
	if got := drive(ctx); got.Status != "needs_attention" || !strings.Contains(got.Error, "Core cannot confirm the VM's state yet") {
		t.Fatalf("interrupted preflight = %+v", got)
	}
	if len(intents) != 0 || strings.Contains(logs.String(), "allocation=full") {
		t.Fatalf("interrupted preflight published an allocation plan: %s", &logs)
	}
	t.Setenv("VMHOST_SNAPSHOT_STATE", "running")
	if got := drive(ctx); got.Status != "needs_attention" || len(intents) != 1 {
		t.Fatalf("resumed preflight = %+v, intents = %v", got, intents)
	}
	const allocation = "shared-LVM snapshot allocation=full planned=true"
	wantLog := fmt.Sprintf("%s operation=%s origin=%q reason=%q", allocation, command.OperationID, protocol.SnapshotOriginBackup, "domain requires unleased qcow2 block disks with error_policy=stop")
	if !strings.Contains(logs.String(), wantLog) {
		t.Fatalf("missing planned allocation log %q in %s", wantLog, &logs)
	}

	// With the stop policy now in place, a new intent would be compact.
	t.Setenv("VMHOST_SNAPSHOT_POLICY", "stop")
	if got := drive(ctx); got.Status != "needs_attention" || len(intents) != 2 || intents[0] != intents[1] {
		t.Fatalf("same-ID retry = %+v, intents = %v", got, intents)
	}
	if count := strings.Count(logs.String(), "shared-LVM snapshot allocation="); count != 1 {
		t.Fatalf("logged %d allocation decisions across the retry: %s", count, &logs)
	}
}

func testFileSignal(path string) <-chan struct{} {
	ready := make(chan struct{})
	go func() {
		deadline := time.Now().Add(time.Minute)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(path); err == nil {
				close(ready)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	return ready
}

func TestManagedSnapshotSettlementLostReplyReusesImmutableReceipt(t *testing.T) {
	e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	command, record, reservation := managedRecoveryEntryForTest(vm, "snapshot-lost-ack")
	reservation.OwnerOperationOrder = 1
	record.NativeXMLSHA256 = ""
	j := managedJournal{
		Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"},
		Stage: "snapshot-failed-before-effects", Snapshot: &record,
		RecoveryReservation: &reservation, RecoveryStage: "failed-before-effects", RecoveryOutcome: "failed-before-effects",
	}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	rawBefore, err := readSmall(filepath.Join(e.stateDir, command.OperationID+".json"), managedSnapshotJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(rawBefore)
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "failed-before-effects", JournalSHA256: hex.EncodeToString(digest[:])}
	var firstReceipt protocol.ClusterVMRecoveryEvidence
	first, err := e.settleSnapshotEvidence(context.Background(), j, evidence, func(_ context.Context, got protocol.ClusterVMRecoveryEvidence) error {
		firstReceipt = got
		return errors.New("simulated lost settlement reply")
	})
	if err != nil || first.Status != "needs_attention" {
		t.Fatalf("lost acknowledgement result=%+v err=%v", first, err)
	}
	rawAfter, err := readSmall(filepath.Join(e.stateDir, command.OperationID+".json"), managedSnapshotJournalLimit)
	if err != nil || !bytes.Equal(rawBefore, rawAfter) {
		t.Fatalf("terminal journal changed after lost acknowledgement: err=%v", err)
	}
	second, err := e.settleSnapshotEvidence(context.Background(), j, evidence, func(_ context.Context, got protocol.ClusterVMRecoveryEvidence) error {
		if got != firstReceipt {
			return errors.New("retry changed the previously submitted receipt")
		}
		return nil
	})
	if err != nil || second.Status != "failed" {
		t.Fatalf("receipt replay result=%+v err=%v", second, err)
	}
	settled, err := e.readJournal(command.OperationID + ".json")
	if err != nil || !settled.RecoverySettled || settled.Result.Status != "failed" {
		t.Fatalf("settlement acknowledgement was not journaled: %+v err=%v", settled, err)
	}
}

func TestManagedSnapshotPreflightCleanupIsDurableAndRefusesReservedIntent(t *testing.T) {
	e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	command, record, reservation := managedRecoveryEntryForTest(vm, "snapshot-preflight-cleanup")
	reservation.OwnerOperationOrder = 1
	path := filepath.Join(e.stateDir, command.OperationID+".json")
	preflight := managedJournal{
		Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"},
		Stage: "snapshot-preflight", RecoveryStage: "preflight",
		Snapshot: &managedSnapshotRecord{SnapshotID: record.SnapshotID, Name: record.Name, Description: record.Description, CreatedAt: record.CreatedAt},
	}
	if err := e.saveSnapshotJournal(preflight); err != nil {
		t.Fatal(err)
	}
	if err := e.removePreflightSnapshot(context.Background(), command.OperationID); err != nil {
		t.Fatalf("remove preflight fence: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preflight fence remains: %v", err)
	}
	if err := e.removePreflightSnapshot(context.Background(), command.OperationID); err != nil {
		t.Fatalf("sync already-absent preflight fence: %v", err)
	}

	reserved := managedJournal{
		Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"},
		Stage: "snapshot-reserved", RecoveryStage: "reserved", Snapshot: &record, RecoveryReservation: &reservation,
	}
	if err := e.saveSnapshotJournal(reserved); err != nil {
		t.Fatal(err)
	}
	if err := e.removePreflightSnapshot(context.Background(), command.OperationID); err == nil {
		t.Fatal("removed an acknowledged master reservation as a preflight fence")
	}
	if _, err := e.readJournal(command.OperationID + ".json"); err != nil {
		t.Fatalf("reserved snapshot journal was not preserved: %v", err)
	}
}

func TestManagedSnapshotPreflightCleanupFailureNeedsAttention(t *testing.T) {
	e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	command, record, reservation := managedRecoveryEntryForTest(vm, "snapshot-preflight-cleanup-failure")
	reservation.OwnerOperationOrder = 1
	j := managedJournal{
		Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"},
		Stage: "snapshot-reserved", RecoveryStage: "reserved", Snapshot: &record, RecoveryReservation: &reservation,
	}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	cause := errors.New("snapshot recovery journal exceeds its durable record limit")
	result, err := e.failSnapshotPreflight(context.Background(), protocol.Result{OperationID: command.OperationID, Status: "failed"}, command.OperationID, cause)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, cause.Error()) || !strings.Contains(result.Error, "no longer safely removable") {
		t.Fatalf("cleanup refusal result=%+v err=%v", result, err)
	}
	if _, err := e.readJournal(command.OperationID + ".json"); err != nil {
		t.Fatalf("reserved journal was lost after cleanup refusal: %v", err)
	}
}

func TestManagedSnapshotAdmissionDenialNeverRunsNativeAndReplaysSettlement(t *testing.T) {
	e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
	vm.Boot.Firmware = "bios"
	vm.NICs, vm.MediaID = nil, ""
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	storageRoot := filepath.Join(t.TempDir(), "storage")
	vmDir := filepath.Join(storageRoot, "nex/vms", vm.Folder)
	if err := os.MkdirAll(vmDir, 0700); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(vmDir, "disk-0.qcow2")
	if err := os.WriteFile(disk, []byte("stopped snapshot marker"), 0600); err != nil {
		t.Fatal(err)
	}
	domainXML, err := testDomainXML(vm, nil, []string{disk}, "")
	if err != nil {
		t.Fatal(err)
	}
	targets, mediaTarget, driversTarget := managedTargets(vm)
	createdAt := time.Now().UTC()
	storageRequest := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Generation: 1, Path: storageRoot, Kind: protocol.StorageKindLocal}
	storage := storageRequest
	localAccess := storageAccess{Path: storageRoot, Identity: "local:" + storageRoot + ":fsid=fixture-fsid", FilesystemID: "fixture-fsid", Total: 1 << 30, Available: 1 << 30}
	identityHash, err := snapshotStorageIdentityDigest(storage, localAccess)
	if err != nil {
		t.Fatal(err)
	}
	create := protocol.Command{OperationID: "snapshot-denial-seed", Kind: "vm-create", VM: &vm}
	if err := e.save(managedJournal{
		Command: create, Result: protocol.Result{OperationID: create.OperationID, Status: "succeeded"}, Stage: "defined",
		Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: targets, MediaTarget: mediaTarget,
		DriversTarget: driversTarget, Domain: domainXML,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.readJournal(create.OperationID + ".json"); err != nil {
		t.Fatalf("read VM seed: %v", err)
	}
	storageCommand := protocol.Command{OperationID: "storage-seed", Kind: "storage-register", Storage: &storageRequest}
	if err := e.save(managedJournal{
		Command:        storageCommand,
		AppliedStorage: &storage, Result: protocol.Result{OperationID: "storage-seed", Status: "succeeded"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.readJournal(storageCommand.OperationID + ".json"); err != nil {
		t.Fatalf("read storage seed: %v", err)
	}
	command, record, reservation := managedRecoveryEntryForTest(vm, "snapshot-denial-op")
	command.Snapshot.Name = "existing-name"
	record.Name = command.Snapshot.Name
	record.CreatedAt = createdAt
	record.BeforeDomain = append([]byte(nil), domainXML...)
	record.Before.Disks[0].Source = disk
	record.Before.Disks[0].Layers = []string{disk}
	record.Before.Disks[0].StorageGeneration = 1
	record.Before.Disks[0].StorageIdentitySHA256 = identityHash
	record.Before.DefinitionSHA256, err = snapshotDefinitionDigest(domainXML)
	if err != nil {
		t.Fatal(err)
	}
	newHead, err := managedSnapshotExternalPath(vmDir, command.OperationID, targets[0])
	if err != nil {
		t.Fatal(err)
	}
	record.ExpectedAfter = managedSnapshotObservation{
		DomainState: "shut off", DefinitionSHA256: record.Before.DefinitionSHA256,
		Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: "s", StorageGeneration: 1,
			StorageIdentitySHA256: identityHash, Source: newHead, Layers: []string{newHead, disk}}},
	}
	record.StorageDependencies = []managedSnapshotStorageDependency{{StorageID: "s", Generation: 1,
		IdentitySHA256: identityHash, SnapshotArtifactPath: vmDir}}
	record.NativeXMLSHA256 = ""
	reservation.AdmissionRefusal = "name-in-use"
	reservation.OwnerOperationOrder = 1
	intent, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	reservation.IntentSHA256 = intent
	j := managedJournal{
		Command: command, Snapshot: &record,
		RecoveryStage: "local-intent", Stage: "snapshot-local-intent",
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: createdAt},
	}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	previousReady := managedStorageReadyFn
	managedStorageReadyFn = func(context.Context, protocol.StorageRegistration, uint64) (storageAccess, error) {
		return localAccess, nil
	}
	t.Cleanup(func() { managedStorageReadyFn = previousReady })
	e.observeChains = func(_ context.Context, _ []managedJournal, candidate managedJournal) ([][]string, error) {
		chains := make([][]string, len(candidate.DiskChains))
		for i := range candidate.DiskChains {
			chains[i] = append([]string(nil), candidate.DiskChains[i]...)
		}
		return chains, nil
	}
	log := filepath.Join(t.TempDir(), "virsh.log")
	domainPath := filepath.Join(t.TempDir(), "domain.xml")
	if err := os.WriteFile(domainPath, domainXML, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_DENIAL_LOG", log)
	t.Setenv("VMHOST_DENIAL_DOMAIN", domainPath)
	t.Setenv("VMHOST_DENIAL_DISK", disk)
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml) cat "$VMHOST_DENIAL_DOMAIN";;
snapshot-list) ;;
*) echo "$3" >> "$VMHOST_DENIAL_LOG"; exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `case "$*" in
*--backing-chain*) printf '[{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_DENIAL_DISK";;
*) exit 2;;
esac`)
	reserveCalls, settleCalls := 0, 0
	reserve := func(_ context.Context, got protocol.Command, gotIntent string, _ time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		reserveCalls++
		if got.OperationID != command.OperationID || gotIntent != intent {
			return protocol.ClusterVMRecoveryReservation{}, errors.New("reservation callback received a different snapshot intent")
		}
		return reservation, nil
	}
	settle := func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		settleCalls++
		if evidence.Reservation != reservation || evidence.Outcome != "failed-before-effects" {
			return errors.New("denial settlement did not carry the exact failed-before-effects receipt")
		}
		if settleCalls == 1 {
			return errors.New("simulated lost settlement acknowledgement")
		}
		return nil
	}
	first, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
	if err != nil || first.Status != "needs_attention" {
		t.Fatalf("denied reservation with lost ACK result=%+v err=%v", first, err)
	}
	journalBeforeReplay, err := readSmall(filepath.Join(e.stateDir, command.OperationID+".json"), managedSnapshotJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
	if err != nil || second.Status != "failed" || !strings.Contains(second.Error, "already in use") {
		t.Fatalf("denied reservation replay result=%+v err=%v", second, err)
	}
	journal, err := e.readJournal(command.OperationID + ".json")
	if err != nil || !journal.RecoverySettled || journal.RecoveryOutcome != "failed-before-effects" || journal.RecoveryReservation == nil || journal.RecoveryReservation.AdmissionRefusal != "name-in-use" {
		t.Fatalf("denied reservation did not settle its exact journal: %+v err=%v", journal, err)
	}
	if reserveCalls != 1 || settleCalls != 2 {
		t.Fatalf("reservation/settlement callbacks called reserve=%d settle=%d", reserveCalls, settleCalls)
	}
	if calls, _ := os.ReadFile(log); strings.Contains(string(calls), "snapshot-create-as") {
		t.Fatalf("native snapshot creation ran despite master denial: %q", calls)
	}
	if _, err := os.Lstat(newHead); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("denied snapshot left an external output head: %v", err)
	}
	if !strings.Contains(string(journalBeforeReplay), "name-in-use") {
		t.Fatal("exact denial disposition was not persisted before failed-before-effects settlement")
	}
}

func TestSnapshotReserveRefusalClearsLocalIntentFence(t *testing.T) {
	e, _, command, _, settle, _, _ := stoppedSnapshotTestFixture(t, "snapshot-reserve-refuse")
	reserve := func(context.Context, protocol.Command, string, time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("cluster master refused snapshot reservation")
	}
	first, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
	if err != nil || first.Status != "failed" || !strings.Contains(first.Error, "refused snapshot reservation") {
		t.Fatalf("reserve refusal result=%+v err=%v", first, err)
	}
	if _, err := e.readJournal(command.OperationID + ".json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local intent remained after reserve refusal: %v", err)
	}
	// A later create for the same VM must not be fenced by the refused intent.
	command.OperationID = "snapshot-reserve-refuse-retry"
	command.Snapshot = &protocol.VMSnapshotRequest{Name: "after refusal"}
	reserveOK := func(_ context.Context, got protocol.Command, intent string, created time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		return protocol.ClusterVMRecoveryReservation{
			OperationID: got.OperationID, Kind: "snapshot-create", OwnerOperationOrder: 1,
			ClusterID: got.VM.ClusterID, VMID: got.VM.ID, OwnerHostID: got.VM.HostID, Epoch: 1,
			SpecRevision: got.VM.Revision, SpecSHA256: strings.Repeat("a", 64),
			DiskIdentitySHA256: strings.Repeat("b", 64), IntentSHA256: intent,
		}, nil
	}
	// Native create will fail in this fixture (virsh exits 2); the point is admission past the fence.
	second, err := e.CreateStoppedSnapshot(context.Background(), command, reserveOK, settle)
	if err != nil {
		t.Fatal(err)
	}
	if second.Status == "failed" && strings.Contains(second.Error, "snapshot task for this VM is unfinished") {
		t.Fatalf("refused intent still fenced the VM: %+v", second)
	}
}

func TestAbortSnapshotLocalIntentRemovesUnreservedJournal(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	command := protocol.Command{OperationID: "snapAbort01deadbeef", Kind: "snapshot-create", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{Name: "refused"}}
	record := managedSnapshotRecord{
		SnapshotID: command.OperationID, Name: "refused", CreatedAt: time.Now().UTC(),
		BeforeDomain: snapshotBeforeDomainFixture(), Before: snapshotObservationFixture(),
		ExpectedAfter: snapshotExpectedObservationFixture(),
		StorageDependencies: []managedSnapshotStorageDependency{{
			StorageID: "s", Generation: 2, IdentitySHA256: strings.Repeat("b", 64),
			SnapshotArtifactPath: "/srv/vm/recovery/" + command.OperationID,
		}},
	}
	j := managedJournal{Command: command, Snapshot: &record, RecoveryStage: "local-intent", Stage: "snapshot-local-intent",
		Result: protocol.Result{OperationID: command.OperationID, Status: "needs_attention", Error: "cluster master refused snapshot reservation", ObservedAt: time.Now().UTC()}}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `case "$3" in
snapshot-list) ;;
*) exit 2;;
esac`)
	result, err := e.abortSnapshotLocalIntent(context.Background(), j, errors.New("cluster master refused snapshot reservation"))
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "refused snapshot reservation") {
		t.Fatalf("abort result=%+v err=%v", result, err)
	}
	if _, err := e.readJournal(command.OperationID + ".json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local intent journal remained: %v", err)
	}
	if err := recoveryVMReservationRefusal([]managedJournal{}, vm.ID, "other-op"); err != nil {
		t.Fatalf("cleared intent still refused other work: %v", err)
	}
}

// The master may have saved a reservation it could not confirm. Dropping the local
// intent then strands the master's copy (and, for a fresh VM, makes it undeletable).
func TestAbortSnapshotLocalIntentKeepsIntentWhenMasterReservationUnconfirmed(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	command := protocol.Command{OperationID: "snapKeep01deadbeef", Kind: "snapshot-create", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{Name: "unconfirmed"}}
	record := managedSnapshotRecord{
		SnapshotID: command.OperationID, Name: "unconfirmed", CreatedAt: time.Now().UTC(),
		BeforeDomain: snapshotBeforeDomainFixture(), Before: snapshotObservationFixture(),
		ExpectedAfter: snapshotExpectedObservationFixture(),
		StorageDependencies: []managedSnapshotStorageDependency{{
			StorageID: "s", Generation: 2, IdentitySHA256: strings.Repeat("b", 64),
			SnapshotArtifactPath: "/srv/vm/recovery/" + command.OperationID,
		}},
	}
	j := managedJournal{Command: command, Snapshot: &record, RecoveryStage: "local-intent", Stage: "snapshot-local-intent",
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: time.Now().UTC()}}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	cause := errors.Join(ErrSnapshotReservationUnconfirmed, errors.New("cluster master refused snapshot reservation"))
	result, err := e.abortSnapshotLocalIntent(context.Background(), j, cause)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "retries it") {
		t.Fatalf("unconfirmed reservation result=%+v err=%v", result, err)
	}
	kept, err := e.readJournal(command.OperationID + ".json")
	if err != nil || kept.RecoveryStage != "local-intent" || kept.RecoveryReservation != nil || kept.Result.Status != "needs_attention" {
		t.Fatalf("local intent was not kept for a re-drive: %+v err=%v", kept, err)
	}
}

func TestSnapshotReserveValidationFailureKeepsJournal(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	command, record, good := managedRecoveryEntryForTest(vm, "snapReserveMismatch01")
	record.NativeXMLSHA256 = ""
	intent, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	good.IntentSHA256 = intent
	j := managedJournal{
		Command: command, Snapshot: &record,
		RecoveryStage: "local-intent", Stage: "snapshot-local-intent",
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: record.CreatedAt},
	}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	reserve := func(_ context.Context, got protocol.Command, gotIntent string, _ time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		if got.OperationID != command.OperationID || gotIntent != intent {
			return protocol.ClusterVMRecoveryReservation{}, errors.New("unexpected reservation callback")
		}
		bad := good
		bad.IntentSHA256 = strings.Repeat("f", 64)
		return bad, nil
	}
	settle := func(context.Context, protocol.ClusterVMRecoveryEvidence) error {
		return errors.New("settlement must not run after reservation mismatch")
	}
	result, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "does not match the local snapshot intent") {
		t.Fatalf("mismatched reservation result=%+v err=%v", result, err)
	}
	journal, err := e.readJournal(command.OperationID + ".json")
	if err != nil {
		t.Fatalf("journal must remain after reserve validation failure: %v", err)
	}
	if journal.RecoveryStage != "local-intent" || journal.RecoveryReservation != nil {
		t.Fatalf("mismatched reservation must not bind or delete the local intent: stage=%q reservation=%v", journal.RecoveryStage, journal.RecoveryReservation != nil)
	}
	if journal.Result.Status != "needs_attention" {
		t.Fatalf("expected needs_attention on retained local intent: %+v", journal.Result)
	}
}

func TestSnapshotReserveSaveFailureNeedsAttention(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	command, record, reservation := managedRecoveryEntryForTest(vm, "snapReserveSaveFail01")
	record.NativeXMLSHA256 = ""
	intent, err := managedSnapshotIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	reservation.IntentSHA256 = intent
	j := managedJournal{
		Command: command, Snapshot: &record,
		RecoveryStage: "local-intent", Stage: "snapshot-local-intent",
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: record.CreatedAt},
	}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	vmLock, err := managedSnapshotOperationLock(context.Background(), e.stateDir, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	managedSnapshotUnlock(vmLock)
	global, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	unlock(global)
	if err := os.Chmod(e.stateDir, 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.stateDir, 0700) })
	reserve := func(_ context.Context, got protocol.Command, gotIntent string, _ time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		if got.OperationID != command.OperationID || gotIntent != intent {
			return protocol.ClusterVMRecoveryReservation{}, errors.New("unexpected reservation callback")
		}
		return reservation, nil
	}
	settle := func(context.Context, protocol.ClusterVMRecoveryEvidence) error {
		return errors.New("settlement must not run after save failure")
	}
	result, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
	if result.Status != "needs_attention" {
		t.Fatalf("post-reserve save failure must not return disposable failed: result=%+v err=%v", result, err)
	}
	_ = os.Chmod(e.stateDir, 0700)
	journal, readErr := e.readJournal(command.OperationID + ".json")
	if readErr != nil {
		t.Fatalf("local intent journal was deleted after reserve succeeded: %v", readErr)
	}
	if journal.RecoveryStage != "local-intent" && journal.RecoveryReservation == nil {
		t.Fatalf("journal was cleared after reserve: %+v", journal)
	}
}

func TestSnapshotObservationDigestFailClosed(t *testing.T) {
	valid := snapshotObservationFixture()
	invalid := valid
	invalid.DomainState = "paused"
	if _, err := snapshotObservationDigest(invalid); err == nil {
		t.Fatal("invalid observation digest should error")
	}
	match, err := snapshotObservationDigestsMatch(invalid, invalid)
	if err == nil {
		t.Fatal("expected digest error for invalid observations")
	}
	if match {
		t.Fatal("invalid observations must not match when digests fail")
	}
	match, err = snapshotObservationDigestsMatch(valid, invalid)
	if match {
		t.Fatalf("valid observation matched invalid: err=%v", err)
	}
	ok, err := snapshotObservationMatchesHash(invalid, strings.Repeat("a", 64))
	if err == nil || ok {
		t.Fatalf("invalid observation must not match a hash: ok=%v err=%v", ok, err)
	}
	want, err := snapshotObservationDigest(valid)
	if err != nil {
		t.Fatal(err)
	}
	ok, err = snapshotObservationMatchesHash(valid, want)
	if err != nil || !ok {
		t.Fatalf("valid observation should match its digest: ok=%v err=%v", ok, err)
	}
}

func TestSnapshotReadonlyDiskTargetsForceSnapshotNo(t *testing.T) {
	domain := managedDomain{Type: "kvm", UUID: "00000000-0000-4000-8000-000000000001"}
	domain.Devices.Disks = []managedDisk{
		{Type: "file", Device: "disk", Source: &sourceXML{File: "/srv/vm/disk.qcow2"}, Target: targetXML{Dev: "vda"}},
		{Type: "file", Device: "cdrom", Source: &sourceXML{File: "/media/install.iso"}, Target: targetXML{Dev: "sda"}, Readonly: &struct{}{}},
		{Type: "file", Device: "disk", Source: &sourceXML{File: "/srv/vm/data.qcow2"}, Target: targetXML{Dev: "vdb"}, Readonly: &struct{}{}},
	}
	raw, err := xml.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	got := snapshotReadonlyDiskTargets(raw, map[string]bool{"vda": true})
	if !reflect.DeepEqual(got, []string{"sda", "vdb"}) {
		t.Fatalf("readonly diskspec targets=%v want [sda vdb]", got)
	}
	if got := snapshotReadonlyDiskTargets(raw, map[string]bool{"vda": true, "vdb": true}); !reflect.DeepEqual(got, []string{"sda"}) {
		t.Fatalf("writable readonly disk must be excluded: %v", got)
	}
}

// Every libvirt query on the snapshot preflight and execution paths proves nothing when libvirt
// never answered it (daemon or socket unreachable, killed on timeout), so each must classify as
// ErrOwnershipUnconfirmed, not a refusal. libvirt's own answer, such as a missing domain or
// snapshot, is final: retrying it would fence the VM forever.
func TestSnapshotProbeFailureIsUnconfirmedNotRefusal(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	vm := managedTestVM()
	current := managedJournal{
		Command: protocol.Command{OperationID: "seed", Kind: "vm-create", VM: &vm},
		Result:  protocol.Result{OperationID: "seed", Status: "succeeded"},
		Disks:   []string{"/srv/vm/disk.qcow2"}, Targets: []string{"vda"},
	}
	revert := managedJournal{Command: protocol.Command{VM: &vm}, SnapshotRevert: &managedSnapshotRevertRecord{}}
	ctx := context.Background()
	checks := map[string]func() error{
		"domstate": func() error { _, _, _, err := e.observeManagedSnapshot(ctx, nil, current, false); return err },
		"dominfo":  func() error { _, _, _, err := e.observeManagedSnapshot(ctx, nil, current, false); return err },
		"dumpxml":  func() error { _, _, _, err := e.observeManagedSnapshot(ctx, nil, current, false); return err },
		"snapshot-list": func() error {
			_, err := managedSnapshotAbsent(ctx, vm.ID, "n")
			return err
		},
		"snapshot-dumpxml": func() error {
			_, _, err := readManagedNativeSnapshotXML(ctx, vm.ID, "n")
			return err
		},
		"snapshot-current":     func() error { _, err := snapshotRevertCurrentName(ctx, vm.ID); return err },
		"revert-domstate":      func() error { _, _, err := e.observeSnapshotRevert(ctx, nil, revert); return err },
		"revert-dominfo":       func() error { _, _, err := e.observeSnapshotRevert(ctx, nil, revert); return err },
		"revert-dumpxml":       func() error { _, _, err := e.observeSnapshotRevert(ctx, nil, revert); return err },
		"revert-snapshot-list": func() error { _, err := readNativeSnapshotPoints(ctx, vm.ID, "n"); return err },
	}
	for name, check := range checks {
		for _, reason := range []struct {
			name, stderr string
			unconfirmed  bool
		}{
			{"daemon unreachable", "Failed to connect socket to '/run/libvirt/libvirt-sock': No such file or directory", true},
			{"connection lost", "Cannot recv data: Connection reset by peer", true},
			{"timeout", "Timed out during operation: cannot acquire state change lock", true},
			{"domain missing", "Domain not found: no domain with matching name 'gone'", false},
			{"snapshot missing", "Domain snapshot not found: no domain snapshot with matching name 'gone'", false},
		} {
			t.Run(name+"/"+reason.name, func(t *testing.T) {
				fail := strings.TrimPrefix(name, "revert-")
				t.Setenv("FAIL_VIRSH", fail)
				t.Setenv("VIRSH_REASON", reason.stderr)
				fakeCommand(t, "virsh", `[ "$3" = "$FAIL_VIRSH" ] && { echo "error: $VIRSH_REASON" >&2; exit 1; }
case "$3" in domstate) echo "shut off";; dominfo) echo "Autostart: disable";; esac`)
				err := check()
				if err == nil || errors.Is(err, ErrOwnershipUnconfirmed) != reason.unconfirmed {
					t.Fatalf("%s failure %q: unconfirmed=%t want %t (%v)", name, reason.name, errors.Is(err, ErrOwnershipUnconfirmed), reason.unconfirmed, err)
				}
			})
		}
	}
	t.Run("killed client", func(t *testing.T) {
		fakeCommand(t, "virsh", `kill -9 $$`)
		if _, err := managedSnapshotAbsent(ctx, vm.ID, "n"); !errors.Is(err, ErrOwnershipUnconfirmed) {
			t.Fatalf("a killed virsh is not unconfirmed: %v", err)
		}
	})
}

// Firmware sources that fail local validation are refusals, not an unconfirmed query: no retry
// can change a NVRAM path outside libvirt's directory or a TPM source it does not own.
func TestSnapshotFirmwareSourceValidationIsARefusal(t *testing.T) {
	vm := managedTestVM()
	uefi := managedDomain{}
	uefi.OS.Firmware = "efi"
	uefi.OS.NVRAM = &nvramXML{Path: "/tmp/outside-libvirt/OVMF_VARS.fd"}
	if _, err := snapshotFirmwareSources(context.Background(), uefi, vm.ID, t.TempDir(), "op-1", ""); err == nil || errors.Is(err, ErrOwnershipUnconfirmed) {
		t.Fatalf("NVRAM outside libvirt's directory = %v, want a definite refusal", err)
	}
}

// A preflight that keeps failing to reach libvirt holds its journal only for the retry window.
func TestSnapshotPreflightUnconfirmedExpires(t *testing.T) {
	e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "snapshot-preflight-stale", Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "point"}}
	record := managedSnapshotRecord{SnapshotID: command.OperationID, Name: "point", CreatedAt: time.Now().UTC()}
	started := time.Now().UTC().Add(-snapshotPreflightRetryWindow - time.Minute)
	j := managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending", ObservedAt: started},
		Stage: "snapshot-preflight", RecoveryStage: "preflight", Snapshot: &record}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	result, err := e.failSnapshotPreflight(context.Background(), protocol.Result{OperationID: command.OperationID, Status: "failed"}, command.OperationID, ErrOwnershipUnconfirmed)
	if err != nil || result.Status != "failed" {
		t.Fatalf("expired preflight result = %+v, %v", result, err)
	}
	if _, err := e.readJournal(command.OperationID + ".json"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired preflight journal kept: %v", err)
	}
}

func TestManagedNativeSnapshotXMLParsesLibvirtRevertDisksTip(t *testing.T) {
	const tip = "/var/lib/libvirt/images/nex/vms/vm/disk-0.qcow2.aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	good := []byte(`<domainsnapshot>
  <name>point-a</name>
  <state>shutoff</state>
  <creationTime>1690000000</creationTime>
  <memory snapshot="no"/>
  <disks>
    <disk name="vda" snapshot="external" type="file">
      <driver type="qcow2"/>
      <source file="/var/lib/libvirt/images/nex/vms/vm/disk-0.qcow2"/>
    </disk>
  </disks>
  <revertDisks>
    <disk name="vda" snapshot="external" type="file">
      <driver type="qcow2"/>
      <source file="` + tip + `"/>
    </disk>
  </revertDisks>
</domainsnapshot>`)
	var snapshot managedNativeSnapshotXML
	if err := xml.Unmarshal(good, &snapshot); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.RevertDisks) != 1 || snapshot.RevertDisks[0].Name != "vda" || snapshot.RevertDisks[0].Source.File != tip {
		t.Fatalf("libvirt revertDisks tip was not parsed: %#v", snapshot.RevertDisks)
	}
	wrongCase := []byte(strings.ReplaceAll(string(good), "revertDisks", "revertdisks"))
	var ignored managedNativeSnapshotXML
	if err := xml.Unmarshal(wrongCase, &ignored); err != nil {
		t.Fatal(err)
	}
	if len(ignored.RevertDisks) != 0 {
		t.Fatalf("lowercase revertdisks must not populate RevertDisks on Go's XML decoder: %#v", ignored.RevertDisks)
	}
}

// A libvirt restart makes the other-domain ownership probe fail; that is transient, so the
// preflight journal is kept and the result is not a terminal failure.
func TestManagedSnapshotPreflightKeepsOperationWhenOwnershipUnconfirmed(t *testing.T) {
	e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "snapshot-ownership-restart", Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "point"}}
	record := managedSnapshotRecord{SnapshotID: command.OperationID, Name: "point", CreatedAt: time.Now().UTC()}
	j := managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"},
		Stage: "snapshot-preflight", RecoveryStage: "preflight", Snapshot: &record}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	result, err := e.failSnapshotPreflight(context.Background(), protocol.Result{OperationID: command.OperationID, Status: "failed"}, command.OperationID, ErrOwnershipUnconfirmed)
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if _, err := e.readJournal(command.OperationID + ".json"); err != nil {
		t.Fatalf("preflight journal dropped: %v", err)
	}
}

// A running capture recorded the guest's live definition, where libvirt expands the CPU
// (host-model becomes a custom model), as the VM's definition. The next stopped snapshot, revert
// or delete compared the unchanged persistent definition with it: "VM CPU or machine changed".
func TestRunningSnapshotRecordsThePersistentDefinition(t *testing.T) {
	e, _, command, _, _, disk, persistent := stoppedSnapshotTestFixture(t, "snapshot-running")
	live := strings.Replace(string(persistent), `<cpu mode="host-passthrough"`, `<cpu mode="custom" match="exact" check="full"`, 1)
	if live == string(persistent) {
		t.Fatalf("fixture CPU element changed: %s", persistent)
	}
	state := filepath.Join(t.TempDir(), "state")
	setState := func(value string) {
		t.Helper()
		if err := os.WriteFile(state, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setState("running")
	t.Setenv("VMHOST_SNAPSHOT_STATE", state)
	t.Setenv("VMHOST_SNAPSHOT_LIVE", live)
	fakeCommand(t, "virsh", `case "$3" in
domstate) cat "$VMHOST_SNAPSHOT_STATE";;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ "$5" = --inactive ]; then printf '%s' "$VMHOST_SNAPSHOT_DOMAIN"; else printf '%s' "$VMHOST_SNAPSHOT_LIVE"; fi;;
snapshot-list) ;;
*) exit 2;;
esac`)
	ctx := context.Background()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, raw, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, persistent) || !bytes.Equal(record.BeforeDomain, persistent) {
		t.Fatalf("running capture recorded the live definition:\n%s", raw)
	}
	_, currentRaw, _, _, err := e.reconcileSnapshotHeads(ctx, managedJournal{Command: command, Snapshot: &record})
	if err != nil || !bytes.Equal(currentRaw, persistent) {
		t.Fatalf("running capture publishes %s as the VM definition (%v)", currentRaw, err)
	}
	// The guest is shut down and stopped snapshot, revert and delete observe it.
	setState("shut off")
	current.Domain = currentRaw
	if _, _, _, err := e.observeManagedSnapshot(ctx, js, current, false); err != nil {
		t.Fatalf("stopped observation after a running capture: %v", err)
	}
	// The guest writes through its live definition, so a running capture still checks its heads.
	setState("running")
	t.Setenv("VMHOST_SNAPSHOT_LIVE", strings.Replace(live, disk, disk+".elsewhere", 1))
	if _, _, _, err := e.observeManagedSnapshot(ctx, js, current, true); err == nil {
		t.Fatal("running capture accepted a live disk head that differs from the recorded one")
	}
}

// runningUEFISnapshotFixture is stoppedSnapshotTestFixture for a running crash capture of a UEFI
// VM with its variable store in libvirt's NVRAM directory. It returns the store, the path of
// Core's copy of it, and a marker the fake libvirt creates on a native snapshot create. The fake
// guest writes a variable at the first state query after Core copied the store.
func runningUEFISnapshotFixture(t *testing.T, operationID string) (*ManagedEngine, protocol.Command,
	func(context.Context, protocol.Command, string, time.Time) (protocol.ClusterVMRecoveryReservation, error),
	func(context.Context, protocol.ClusterVMRecoveryEvidence) error, string, string, string) {
	t.Helper()
	e, vm, command, _, settle, disk, _ := stoppedSnapshotTestFixture(t, operationID)
	previousDir := firmwareVariablesDir
	firmwareVariablesDir = t.TempDir()
	t.Cleanup(func() { firmwareVariablesDir = previousDir })
	vm.Boot.Firmware = "uefi"
	domain, err := testDomainXML(vm, nil, []string{disk}, "")
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := managedTargets(vm)
	create := protocol.Command{OperationID: operationID + "-seed", Kind: "vm-create", VM: &vm}
	if err := e.save(managedJournal{Command: create, Result: protocol.Result{OperationID: create.OperationID, Status: "succeeded"}, Stage: "defined",
		Disks: []string{disk}, DiskChains: [][]string{{disk}}, Targets: targets, Domain: domain}); err != nil {
		t.Fatal(err)
	}
	nvram := firmwareVariablesPath(vm.ID)
	if err := os.WriteFile(nvram, []byte("guest boot entries"), 0600); err != nil {
		t.Fatal(err)
	}
	command.VM = &vm
	reserve := func(_ context.Context, _ protocol.Command, intent string, _ time.Time) (protocol.ClusterVMRecoveryReservation, error) {
		_, _, reservation := managedRecoveryEntryForTest(vm, command.OperationID)
		reservation.IntentSHA256 = intent
		return reservation, nil
	}
	copied := filepath.Join(filepath.Dir(disk), "snapshot-"+operationID+"-nvram")
	created := filepath.Join(t.TempDir(), "created")
	t.Setenv("VMHOST_SNAPSHOT_DOMAIN", string(domain))
	t.Setenv("VMHOST_SNAPSHOT_NVRAM", nvram)
	t.Setenv("VMHOST_SNAPSHOT_COPY", copied)
	t.Setenv("VMHOST_SNAPSHOT_CREATED", created)
	fakeCommand(t, "virsh", `case "$3" in
domstate) if [ -e "$VMHOST_SNAPSHOT_COPY" ] && [ ! -e "$VMHOST_SNAPSHOT_NVRAM.written" ]; then echo BootNext >> "$VMHOST_SNAPSHOT_NVRAM"; touch "$VMHOST_SNAPSHOT_NVRAM.written"; fi; echo running;;
dominfo) echo 'Autostart: disable';;
dumpxml) printf '%s' "$VMHOST_SNAPSHOT_DOMAIN";;
snapshot-list) ;;
snapshot-create-as) touch "$VMHOST_SNAPSHOT_CREATED"; exit 1;;
*) exit 2;;
esac`)
	return e, command, reserve, settle, nvram, copied, created
}

// A running capture of a UEFI VM was refused outright. It captures the VM's variable store with
// its disks, as a stopped capture does, so a revert restores the boot entries and Secure Boot
// variables of the point. The guest goes on writing them after the capture, and the point still
// settles: its copy, not the guest's current store, is what the point binds.
func TestRunningSnapshotOfAUEFIVMCapturesItsVariableStore(t *testing.T) {
	e, command, _, _, nvram, _, _ := runningUEFISnapshotFixture(t, "snapshot-running-uefi")
	ctx := context.Background()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, _, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatalf("running capture of a UEFI VM: %v", err)
	}
	if len(record.Firmware) != 1 || record.Firmware[0].Kind != "nvram" || record.Firmware[0].SourcePath != nvram || !record.Firmware[0].SourceManifest.Exists {
		t.Fatalf("running capture of a UEFI VM does not capture its variable store: %+v", record.Firmware)
	}
	artifact := &record.Firmware[0]
	if artifact.SnapshotManifest, err = copyManagedSnapshotFirmware(ctx, artifact.SourcePath, artifact.SnapshotPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nvram, []byte("guest boot entries after the capture"), 0600); err != nil {
		t.Fatal(err)
	}
	completed := managedJournal{Command: command, Snapshot: &record, RecoveryOutcome: "completed"}
	if err := e.verifySnapshotRecoveryObservation(ctx, js, completed, record.Before); err != nil {
		t.Fatalf("a running UEFI capture cannot settle once its guest wrote a variable: %v", err)
	}
}

// A running guest that writes a UEFI variable while Core captures its store, before Core copies
// it (during the master reservation) or after, fails the capture before any native effect, and
// the copy goes: it is not the guest's state at the capture.
func TestRunningUEFISnapshotFailsCleanlyWhenTheGuestWritesItsVariablesDuringCapture(t *testing.T) {
	for _, beforeCopy := range []bool{true, false} {
		t.Run(fmt.Sprintf("before the copy %t", beforeCopy), func(t *testing.T) {
			e, command, reserve, settle, nvram, copied, created := runningUEFISnapshotFixture(t, "snapshot-running-uefi-drift")
			if beforeCopy {
				reserved := reserve
				reserve = func(ctx context.Context, got protocol.Command, intent string, at time.Time) (protocol.ClusterVMRecoveryReservation, error) {
					if err := os.WriteFile(nvram, []byte("guest boot entries and BootNext"), 0600); err != nil {
						return protocol.ClusterVMRecoveryReservation{}, err
					}
					return reserved(ctx, got, intent, at)
				}
				if err := os.WriteFile(nvram+".written", nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := e.CreateStoppedSnapshot(context.Background(), command, reserve, settle)
			if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "changed while the snapshot was taken") {
				t.Fatalf("capture whose variable store changed = %+v, %v", result, err)
			}
			if _, err := os.Stat(nvram + ".written"); err != nil {
				t.Fatal("the fake guest never wrote its variable store during the capture")
			}
			if _, err := os.Stat(created); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("native snapshot create ran after the variable store changed")
			}
			if _, err := os.Stat(copied); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the stale variable store copy was kept: %v", err)
			}
		})
	}
}

// A running capture records the persistent definition's digest, but the
// settlement evidence re-read a running guest's live definition, whose expanded CPU never matched,
// so the master was never told and the point stayed unresolved.
func TestRunningSnapshotSettlementEvidenceReadsThePersistentDefinition(t *testing.T) {
	e, _, command, _, _, _, persistent := stoppedSnapshotTestFixture(t, "snapshot-running-evidence")
	live := strings.Replace(string(persistent), `<cpu mode="host-passthrough"`, `<cpu mode="custom" match="exact" check="full"`, 1)
	if live == string(persistent) {
		t.Fatalf("fixture CPU element changed: %s", persistent)
	}
	t.Setenv("VMHOST_SNAPSHOT_LIVE", live)
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo running;;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ "$5" = --inactive ]; then printf '%s' "$VMHOST_SNAPSHOT_DOMAIN"; else printf '%s' "$VMHOST_SNAPSHOT_LIVE"; fi;;
snapshot-list) ;;
*) exit 2;;
esac`)
	ctx := context.Background()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, _, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	j := managedJournal{Command: command, Snapshot: &record}
	_, _, _, observed, err := e.reconcileSnapshotHeads(ctx, j)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.verifySnapshotRecoveryObservation(ctx, js, j, observed); err != nil {
		t.Fatalf("settlement evidence of a running capture: %v", err)
	}
	t.Setenv("VMHOST_SNAPSHOT_DOMAIN", strings.Replace(string(persistent), `<cpu mode="host-passthrough"`, `<cpu mode="host-model"`, 1))
	if err := e.verifySnapshotRecoveryObservation(ctx, js, j, observed); err == nil || !strings.Contains(err.Error(), "definition differs") {
		t.Fatalf("a changed persistent definition was accepted as settlement evidence: %v", err)
	}
}

// An earlier Core recorded a running capture's live definition. Once the evidence read
// only the persistent definition, such a capture left unsettled across the upgrade
// could never settle.
func TestRunningSnapshotEvidenceAcceptsTheLiveDefinitionAnEarlierCoreRecorded(t *testing.T) {
	e, _, command, _, _, _, persistent := stoppedSnapshotTestFixture(t, "snapshot-running-legacy-evidence")
	live := strings.Replace(string(persistent), `<cpu mode="host-passthrough"`, `<cpu mode="custom" match="exact" check="full"`, 1)
	if live == string(persistent) {
		t.Fatalf("fixture CPU element changed: %s", persistent)
	}
	state := filepath.Join(t.TempDir(), "state")
	setState := func(value string) {
		t.Helper()
		if err := os.WriteFile(state, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setState("running")
	t.Setenv("VMHOST_SNAPSHOT_STATE", state)
	t.Setenv("VMHOST_SNAPSHOT_LIVE", live)
	fakeCommand(t, "virsh", `case "$3" in
domstate) cat "$VMHOST_SNAPSHOT_STATE";;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ "$5" = --inactive ]; then printf '%s' "$VMHOST_SNAPSHOT_DOMAIN"; else printf '%s' "$VMHOST_SNAPSHOT_LIVE"; fi;;
snapshot-list) ;;
*) exit 2;;
esac`)
	ctx := context.Background()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, _, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	j := managedJournal{Command: command, Snapshot: &record}
	_, _, _, observed, err := e.reconcileSnapshotHeads(ctx, j)
	if err != nil {
		t.Fatal(err)
	}
	observed.DefinitionSHA256 = mustSnapshotDefinitionDigest(t, []byte(live))
	if err := e.verifySnapshotRecoveryObservation(ctx, js, j, observed); err != nil {
		t.Fatalf("settlement evidence of a running capture journaled with its live definition: %v", err)
	}
	t.Setenv("VMHOST_SNAPSHOT_LIVE", strings.Replace(live, `<cpu mode="custom"`, `<cpu mode="host-model"`, 1))
	if err := e.verifySnapshotRecoveryObservation(ctx, js, j, observed); err == nil || !strings.Contains(err.Error(), "definition differs") {
		t.Fatalf("a changed live definition was accepted as settlement evidence: %v", err)
	}
	// Only the running guest shows its live definition; a shut-off VM's is its persistent one.
	t.Setenv("VMHOST_SNAPSHOT_LIVE", live)
	setState("shut off")
	if err := e.verifySnapshotRecoveryObservation(ctx, js, j, observed); err == nil || !strings.Contains(err.Error(), "definition differs") {
		t.Fatalf("a live definition digest was accepted for a guest that is not running: %v", err)
	}
}

// A running capture that completed but was not settled before its guest shut down could
// never settle. The re-drive re-observed it as a running capture, and the settlement evidence
// required the captured domain state.
func TestRunningSnapshotSettlesAfterItsGuestShutDown(t *testing.T) {
	e, _, command, reserve, _, disk, persistent := stoppedSnapshotTestFixture(t, "snapshot-running-shutdown")
	state, native := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "native.xml")
	setState := func(value string) {
		t.Helper()
		if err := os.WriteFile(state, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setState("running")
	t.Setenv("VMHOST_SNAPSHOT_STATE", state)
	t.Setenv("VMHOST_SNAPSHOT_LIVE", string(persistent))
	t.Setenv("VMHOST_SNAPSHOT_NATIVE", native)
	fakeCommand(t, "virsh", `case "$3" in
domstate) cat "$VMHOST_SNAPSHOT_STATE";;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ "$5" = --inactive ]; then printf '%s' "$VMHOST_SNAPSHOT_DOMAIN"; else printf '%s' "$VMHOST_SNAPSHOT_LIVE"; fi;;
snapshot-dumpxml) cat "$VMHOST_SNAPSHOT_NATIVE";;
snapshot-list) ;;
*) exit 2;;
esac`)
	ctx := context.Background()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, _, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// libvirt completed the capture: the guest writes to the new layer.
	overlay := record.ExpectedAfter.Disks[0].Source
	after := strings.Replace(string(persistent), disk, overlay, 1)
	t.Setenv("VMHOST_SNAPSHOT_DOMAIN", after)
	t.Setenv("VMHOST_SNAPSHOT_LIVE", after)
	if err := os.WriteFile(native, []byte(`<domainsnapshot><name>`+managedSnapshotNativeName(command.OperationID)+`</name><state>disk-snapshot</state>`+
		`<creationTime>1792087507</creationTime><memory snapshot='no'/><disks><disk name='`+record.ExpectedAfter.Disks[0].Target+`' snapshot='external' type='file'>`+
		`<source file='`+overlay+`'/></disk></disks>`+string(persistent)+`</domainsnapshot>`), 0600); err != nil {
		t.Fatal(err)
	}
	if record.NativeXMLSHA256, err = managedSnapshotXMLDigest(ctx, command.VM.ID, managedSnapshotNativeName(command.OperationID), record); err != nil {
		t.Fatal(err)
	}
	record.ObservedAfter = cloneSnapshotObservation(&record.ExpectedAfter)
	_, _, reservation := managedRecoveryEntryForTest(*command.VM, command.OperationID)
	if reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, record); err != nil {
		t.Fatal(err)
	}
	j := managedJournal{Command: command, Snapshot: &record, RecoveryReservation: &reservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", Stage: "snapshot-completed",
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending"}, Domain: []byte(after)}
	j.Disks, j.DiskChains = snapshotProjection(record, true)
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	// The master did not acknowledge the settlement before the guest shut itself down.
	setState("shut off")
	settled := 0
	settle := func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		if evidence.Reservation != reservation || evidence.Outcome != "completed" {
			return errors.New("unexpected snapshot settlement evidence")
		}
		settled++
		return nil
	}
	result, err := e.CreateStoppedSnapshot(ctx, command, reserve, settle)
	if err != nil || result.Status != "succeeded" || settled != 1 {
		t.Fatalf("re-drive of a running capture whose guest shut down: %+v, %v (settled %d)", result, err, settled)
	}
	// Nex starts no VM whose snapshot is unsettled, so a stopped capture's VM still runs no guest.
	setState("running")
	stopped := *record.ObservedAfter
	stopped.DomainState = "shut off"
	if err := e.verifySnapshotRecoveryObservation(ctx, js, j, stopped); err == nil {
		t.Fatal("a stopped capture whose VM runs was accepted as settlement evidence")
	}
}

// A running capture whose host lost power after the master reservation but before the native
// call came back with its guest shut off, matched neither projection and kept the VM
// unstartable. Nothing native ran, so the re-drive settles it as failed without creating anything.
func TestRunningSnapshotReservedBeforeHostRestartFailsBeforeEffects(t *testing.T) {
	e, _, command, reserve, _, _, persistent := stoppedSnapshotTestFixture(t, "snapshot-running-host-restart")
	state := filepath.Join(t.TempDir(), "state")
	setState := func(value string) {
		t.Helper()
		if err := os.WriteFile(state, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	setState("running")
	t.Setenv("VMHOST_SNAPSHOT_STATE", state)
	t.Setenv("VMHOST_SNAPSHOT_LIVE", string(persistent))
	fakeCommand(t, "virsh", `case "$3" in
domstate) cat "$VMHOST_SNAPSHOT_STATE";;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ "$5" = --inactive ]; then printf '%s' "$VMHOST_SNAPSHOT_DOMAIN"; else printf '%s' "$VMHOST_SNAPSHOT_LIVE"; fi;;
snapshot-list) ;;
*) exit 2;;
esac`)
	ctx := context.Background()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, _, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if record.Before.DomainState != "running" {
		t.Fatalf("fixture capture is not a running one: %q", record.Before.DomainState)
	}
	_, _, reservation := managedRecoveryEntryForTest(*command.VM, command.OperationID)
	if reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, record); err != nil {
		t.Fatal(err)
	}
	j := managedJournal{Command: command, Snapshot: &record, RecoveryReservation: &reservation,
		RecoveryStage: "reserved", Stage: "snapshot-reserved", Disks: current.Disks, DiskChains: current.DiskChains,
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending"}}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	setState("shut off")
	var outcome string
	settle := func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		outcome = evidence.Outcome
		return nil
	}
	result, err := e.CreateStoppedSnapshot(ctx, command, reserve, settle)
	if err != nil || result.Status != "failed" || outcome == "completed" || outcome == "" {
		t.Fatalf("running capture re-driven after a host restart: %+v, %v (settled %q)", result, err, outcome)
	}
}

// The same power loss after libvirt completed the capture leaves the guest shut off on the after
// heads with the native snapshot present: it is a completed capture, settled as taken.
func TestRunningSnapshotCompletedBeforeHostRestartSettlesCompleted(t *testing.T) {
	e, _, command, reserve, _, disk, persistent := stoppedSnapshotTestFixture(t, "snapshot-running-host-restart-done")
	native := filepath.Join(t.TempDir(), "native.xml")
	t.Setenv("VMHOST_SNAPSHOT_NATIVE", native)
	t.Setenv("VMHOST_SNAPSHOT_LIVE", string(persistent))
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo running;;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ "$5" = --inactive ]; then printf '%s' "$VMHOST_SNAPSHOT_DOMAIN"; else printf '%s' "$VMHOST_SNAPSHOT_LIVE"; fi;;
snapshot-dumpxml) cat "$VMHOST_SNAPSHOT_NATIVE";;
snapshot-list) ;;
*) exit 2;;
esac`)
	ctx := context.Background()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	record, _, _, err := e.snapshotIntent(ctx, command, js, current, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	overlay := record.ExpectedAfter.Disks[0].Source
	after := strings.Replace(string(persistent), disk, overlay, 1)
	t.Setenv("VMHOST_SNAPSHOT_DOMAIN", after)
	t.Setenv("VMHOST_SNAPSHOT_LIVE", after)
	if err := os.WriteFile(native, []byte(`<domainsnapshot><name>`+managedSnapshotNativeName(command.OperationID)+`</name><state>disk-snapshot</state>`+
		`<creationTime>1792087507</creationTime><memory snapshot='no'/><disks><disk name='`+record.ExpectedAfter.Disks[0].Target+`' snapshot='external' type='file'>`+
		`<source file='`+overlay+`'/></disk></disks>`+string(persistent)+`</domainsnapshot>`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(overlay, []byte("overlay"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_SNAPSHOT_OVERLAY", overlay)
	fakeCommand(t, "qemu-img", `case "$*" in
*--backing-chain*) printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s","full-backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_SNAPSHOT_OVERLAY" "$VMHOST_SNAPSHOT_DISK" "$VMHOST_SNAPSHOT_DISK" "$VMHOST_SNAPSHOT_DISK";;
*) exit 2;;
esac`)
	_, _, reservation := managedRecoveryEntryForTest(*command.VM, command.OperationID)
	if reservation.IntentSHA256, err = managedSnapshotIntentDigest(command, record); err != nil {
		t.Fatal(err)
	}
	j := managedJournal{Command: command, Snapshot: &record, RecoveryReservation: &reservation,
		RecoveryStage: "reserved", Stage: "snapshot-reserved", Disks: current.Disks, DiskChains: current.DiskChains,
		Result: protocol.Result{OperationID: command.OperationID, Status: "pending"}}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	// The guest was cut after the capture and is shut off when the host returns.
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml) printf '%s' "$VMHOST_SNAPSHOT_DOMAIN";;
snapshot-dumpxml) cat "$VMHOST_SNAPSHOT_NATIVE";;
snapshot-list) ;;
*) exit 2;;
esac`)
	var outcome string
	settle := func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		outcome = evidence.Outcome
		return nil
	}
	result, err := e.CreateStoppedSnapshot(ctx, command, reserve, settle)
	if err != nil || result.Status != "succeeded" || outcome != "completed" {
		t.Fatalf("completed running capture re-driven after a host restart: %+v, %v (settled %q)", result, err, outcome)
	}
}

// A stopped snapshot of a UEFI VM on shared LVM failed "native snapshot saved VM
// definition differs from the captured before-state". libvirt nests the saved domain in its
// snapshot metadata two spaces deeper, and the block NVRAM store's layout whitespace was hashed.
func TestStoppedSnapshotOfABlockNVRAMVMMatchesItsSavedDefinition(t *testing.T) {
	vm := managedTestVM()
	vg := "/dev/nex_0123456789abcdef0123456789abcdef/nex-" + vm.ID
	domain := `<domain type='kvm'>
  <name>lvm-uefi</name>
  <uuid>` + vm.ID + `</uuid>
  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-10.0'>hvm</type>
    <loader format='raw'/>
    <nvram template='/usr/share/OVMF/OVMF_VARS_4M.fd' templateFormat='raw' type='block' format='qcow2'>
      <source dev='` + vg + `-nvram'/>
    </nvram>
    <boot dev='hd'/>
  </os>
  <devices>
    <disk type='block' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source dev='` + vg + `-disk0'/>
      <target dev='vda' bus='virtio'/>
    </disk>
  </devices>
</domain>`
	overlay := vg + "-snap-0123456789ab-vda"
	native := `<domainsnapshot>
  <name>nex-snap-uefi</name>
  <state>shutoff</state>
  <creationTime>1792087541</creationTime>
  <memory snapshot='no'/>
  <disks>
    <disk name='vda' snapshot='external' type='block'>
      <driver type='qcow2'/>
      <source dev='` + overlay + `'/>
    </disk>
  </disks>
  ` + strings.ReplaceAll(domain, "\n", "\n  ") + `
</domainsnapshot>`
	t.Setenv("VMHOST_NATIVE", native)
	fakeCommand(t, "virsh", `case "$3" in
snapshot-dumpxml) printf '%s' "$VMHOST_NATIVE";;
*) exit 2;;
esac`)
	record := managedSnapshotRecord{
		Before:        managedSnapshotObservation{DefinitionSHA256: mustSnapshotDefinitionDigest(t, []byte(domain)), Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: vg + "-disk0"}}},
		ExpectedAfter: managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: overlay}}},
	}
	if _, err := managedSnapshotXMLDigest(context.Background(), vm.ID, "nex-snap-uefi", record); err != nil {
		t.Fatalf("the saved definition of a block NVRAM VM: %v", err)
	}
	record.Before.DefinitionSHA256 = mustSnapshotDefinitionDigest(t, []byte(strings.Replace(domain, "-nvram'", "-other'", 1)))
	if _, err := managedSnapshotXMLDigest(context.Background(), vm.ID, "nex-snap-uefi", record); err == nil {
		t.Fatal("a saved definition naming another NVRAM store was accepted")
	}
}

// legacyDigestUEFIDomain is libvirt's definition of a UEFI VM with a file NVRAM store
// (a few controllers dropped).
const legacyDigestUEFIDomain = `<domain type='kvm'>
  <name>managed-vm-qa-uefi-ypotasv6</name>
  <uuid>private-id-034</uuid>
  <memory unit='KiB'>1048576</memory>
  <currentMemory unit='KiB'>1048576</currentMemory>
  <vcpu placement='static'>2</vcpu>
  <os firmware='efi'>
    <type arch='x86_64' machine='pc-q35-10.0'>hvm</type>
    <firmware>
      <feature enabled='yes' name='enrolled-keys'/>
      <feature enabled='yes' name='secure-boot'/>
    </firmware>
    <loader readonly='yes' secure='yes' type='pflash' format='raw'>/usr/share/OVMF/OVMF_CODE_4M.ms.fd</loader>
    <nvram template='/usr/share/OVMF/OVMF_VARS_4M.ms.fd' templateFormat='raw' format='raw'>/var/lib/libvirt/qemu/nvram/managed-vm-qa-uefi-ypotasv6_VARS.fd</nvram>
    <boot dev='cdrom'/>
    <boot dev='hd'/>
  </os>
  <features>
    <acpi/>
    <apic/>
    <smm state='on'/>
  </features>
  <cpu mode='host-passthrough' check='none' migratable='on'/>
  <clock offset='utc'/>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/nex-managed-qa-ypotasv6/nex-vms/private-id-034/disk.qcow2'/>
      <target dev='vda' bus='virtio'/>
      <address type='pci' domain='0x0000' bus='0x04' slot='0x00' function='0x0'/>
    </disk>
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='/var/lib/libvirt/images/nex-managed-qa-ypotasv6/nex-media/1aed45d53bc7e6d3fafb2acbeef2e505864ed5421cc8b6142ee6638035ae70fe.iso'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
      <address type='drive' controller='0' bus='0' target='0' unit='0'/>
    </disk>
    <controller type='usb' index='0' model='qemu-xhci'>
      <address type='pci' domain='0x0000' bus='0x02' slot='0x00' function='0x0'/>
    </controller>
    <controller type='sata' index='0'>
      <address type='pci' domain='0x0000' bus='0x00' slot='0x1f' function='0x2'/>
    </controller>
    <controller type='pci' index='0' model='pcie-root'/>
    <controller type='virtio-serial' index='0'>
      <address type='pci' domain='0x0000' bus='0x03' slot='0x00' function='0x0'/>
    </controller>
    <interface type='network'>
      <mac address='52:54:00:8e:0e:6a'/>
      <source network='default'/>
      <model type='virtio'/>
      <address type='pci' domain='0x0000' bus='0x01' slot='0x00' function='0x0'/>
    </interface>
    <channel type='unix'>
      <target type='virtio' name='org.qemu.guest_agent.0'/>
      <address type='virtio-serial' controller='0' bus='0' port='1'/>
    </channel>
    <graphics type='vnc'>
      <listen type='socket'/>
    </graphics>
    <video>
      <model type='cirrus' vram='16384' heads='1' primary='yes'/>
      <address type='pci' domain='0x0000' bus='0x00' slot='0x01' function='0x0'/>
    </video>
    <watchdog model='itco' action='reset'/>
    <memballoon model='virtio'>
      <address type='pci' domain='0x0000' bus='0x05' slot='0x00' function='0x0'/>
    </memballoon>
  </devices>
</domain>
`

// The shared LVM work taught managedDomain the <loader> format and the <nvram> store's
// attributes, and the definition digest started hashing them for file stores too. Every snapshot
// journal an earlier Core wrote for a UEFI VM then failed validation, and with it every managed
// journal on the host. The pinned digests are those that earlier Core computed for these definitions.
func TestSnapshotDefinitionDigestKeepsTheEarlierCoresDigest(t *testing.T) {
	start := strings.Index(legacyDigestUEFIDomain, "    <firmware>")
	end := strings.Index(legacyDigestUEFIDomain, "    <boot dev='cdrom'/>")
	bios := strings.Replace(legacyDigestUEFIDomain[:start]+legacyDigestUEFIDomain[end:], "<os firmware='efi'>", "<os>", 1)
	for name, tc := range map[string]struct{ domain, digest string }{
		"file NVRAM UEFI": {legacyDigestUEFIDomain, "89be99cebe8e83a956d515f4168b19478400c0ed07a389cd5dae5270e1cdc09b"},
		"BIOS":            {bios, "11b05b81980ae95a3df86a3b6b61b3981dca57bde04dcb965be330f07897b764"},
	} {
		if got := mustSnapshotDefinitionDigest(t, []byte(tc.domain)); got != tc.digest {
			t.Errorf("%s definition digest %s, earlier Core journaled %s", name, got, tc.digest)
		}
	}
	// A block store's digest still binds the loader and the store's format.
	block := strings.Replace(strings.Replace(legacyDigestUEFIDomain,
		"<loader readonly='yes' secure='yes' type='pflash' format='raw'>/usr/share/OVMF/OVMF_CODE_4M.ms.fd</loader>", "<loader format='raw'/>", 1),
		"format='raw'>/var/lib/libvirt/qemu/nvram/managed-vm-qa-uefi-ypotasv6_VARS.fd</nvram>",
		"type='block' format='qcow2'>\n      <source dev='/dev/nex_0123456789abcdef0123456789abcdef/nex-private-id-034-nvram'/>\n    </nvram>", 1)
	digest := mustSnapshotDefinitionDigest(t, []byte(block))
	for _, changed := range []string{
		strings.Replace(block, "<loader format='raw'/>", "<loader format='qcow2'/>", 1),
		strings.Replace(block, "type='block' format='qcow2'", "type='block' format='raw'", 1),
		strings.Replace(block, "-nvram'", "-other'", 1),
	} {
		if changed == block || mustSnapshotDefinitionDigest(t, []byte(changed)) == digest {
			t.Errorf("block NVRAM definition digest ignores a change:\n%s", changed)
		}
	}
}

func TestSnapshotDefinitionDigestBindsOwnedNICIdentityAndPlacement(t *testing.T) {
	old := mustSnapshotDefinitionDigest(t, []byte(legacyDigestUEFIDomain))
	owned := strings.Replace(legacyDigestUEFIDomain, "<interface type='network'>", "<interface type='network'><alias name='ua-nex-nic-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'/>", 1)
	if owned == legacyDigestUEFIDomain {
		t.Fatal("fixture has no native NIC alias")
	}
	legacyAlias := strings.Replace(legacyDigestUEFIDomain, "<interface type='network'>", "<interface type='network'><alias name='net0'/>", 1)
	if mustSnapshotDefinitionDigest(t, []byte(legacyAlias)) != old {
		t.Fatal("legacy automatic NIC alias changed a historical capture digest")
	}
	malformed := strings.Replace(owned, "ua-nex-nic-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "ua-nex-nic-invalid", 1)
	if _, err := snapshotDefinitionDigest([]byte(malformed)); err == nil {
		t.Fatal("accepted malformed owned NIC identity")
	}
	digest := mustSnapshotDefinitionDigest(t, []byte(owned))
	if digest == old {
		t.Fatal("owned NIC identity was omitted from capture")
	}
	changed := strings.Replace(owned, "ua-nex-nic-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "ua-nex-nic-bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 1)
	if mustSnapshotDefinitionDigest(t, []byte(changed)) == digest {
		t.Fatal("owned NIC alias change did not change capture digest")
	}
	start := strings.Index(owned, "<interface ")
	if start < 0 {
		t.Fatal("fixture has no native NIC")
	}
	end := start + strings.Index(owned[start:], "</interface>")
	if start < 0 || end < start {
		t.Fatal("fixture has no native NIC")
	}
	part := owned[start:end]
	changedPart := strings.Replace(part, "slot='0x00'", "slot='0x01'", 1)
	if part == changedPart {
		t.Fatal("fixture has no expected native NIC slot")
	}
	changed = owned[:start] + changedPart + owned[end:]
	if mustSnapshotDefinitionDigest(t, []byte(changed)) == digest {
		t.Fatal("owned NIC slot change did not change capture digest")
	}
}

// A point a snapshot policy takes carries the schedule as its origin into the catalog entry the
// owner settles; a manual one carries none.
func TestSnapshotCreateRecordsItsOrigin(t *testing.T) {
	for _, tc := range []struct{ name, origin, originID string }{
		{"manual", "", ""},
		{"scheduled", protocol.SnapshotOriginSchedule, "policy-nightly"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newCaptureRig(t, "snapshot-origin-"+tc.name, "shut off", "down", "ok", "ok")
			rig.command.Snapshot.Origin, rig.command.Snapshot.OriginID = tc.origin, tc.originID
			result, evidence := rig.create(t)
			if result.Status != "succeeded" || evidence.Snapshot == nil {
				t.Fatalf("result=%+v evidence=%+v", result, evidence)
			}
			if got := evidence.Snapshot; got.Origin != tc.origin || got.OriginID != tc.originID {
				t.Fatalf("origin = %q/%q, want %q/%q", got.Origin, got.OriginID, tc.origin, tc.originID)
			}
		})
	}
}

// A settled snapshot journal still gives its outcome and created point for a read; one that
// awaits settlement, or holds another reservation, gives none.
func TestSettledSnapshotEvidenceReadsTheSettledJournal(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), JournalDir))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	command, record, reservation := managedRecoveryEntryForTest(managedTestVM(), "settled-snapshot")
	j := managedJournal{Command: command, Snapshot: &record, Stage: "defined",
		Result:              protocol.Result{OperationID: command.OperationID, Status: "pending"},
		RecoveryReservation: &reservation, RecoveryStage: "completed", RecoveryOutcome: "completed"}
	if err := e.save(j); err != nil {
		t.Fatal(err)
	}
	if _, err := e.SettledSnapshotEvidence(reservation); err == nil {
		t.Fatal("a journal awaiting settlement gave a settled outcome")
	}
	markSnapshotSettled(&j)
	if err := e.save(j); err != nil {
		t.Fatal(err)
	}
	want, err := managedSnapshotDescriptor(command, reservation, record)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := e.SettledSnapshotEvidence(reservation)
	if err != nil || evidence.Outcome != "completed" || evidence.Snapshot == nil || !reflect.DeepEqual(*evidence.Snapshot, want) {
		t.Fatalf("settled create: %+v, %v", evidence, err)
	}
	other := reservation
	other.Epoch++
	if _, err := e.SettledSnapshotEvidence(other); err == nil {
		t.Fatal("another reservation read this journal's outcome")
	}
}

// A paused or crashed VM is a definite refusal of a stopped create, delete or revert, not an
// unconfirmed read: a plain revert of one fails instead of waiting as needs_attention.
func TestSnapshotOfAPausedVMIsRefusedNotUnconfirmed(t *testing.T) {
	fakeCommand(t, "virsh", `case "$3" in domstate) echo paused;; esac`)
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	vm := managedTestVM()
	current := managedJournal{
		Command: protocol.Command{OperationID: "seed", Kind: "vm-create", VM: &vm},
		Result:  protocol.Result{OperationID: "seed", Status: "succeeded"},
		Disks:   []string{"/srv/vm/disk.qcow2"}, Targets: []string{"vda"},
	}
	_, _, _, err := e.observeManagedSnapshot(context.Background(), nil, current, false)
	if err == nil || err.Error() != "the VM must be shut off first" || errors.Is(err, ErrOwnershipUnconfirmed) {
		t.Fatalf("paused VM = %v", err)
	}
}
