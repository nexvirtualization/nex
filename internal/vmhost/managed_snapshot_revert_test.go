// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func managedSnapshotRevertFixture(t *testing.T) (*ManagedEngine, managedJournal, protocol.ClusterVMSnapshot) {
	t.Helper()
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	targetID := "snapshot-target"
	createCommand, capture, createReservation := managedRecoveryEntryForTest(vm, targetID)
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	capture.Dependencies = &dependencies
	createReservation.IntentSHA256, err = managedSnapshotIntentDigest(createCommand, capture)
	if err != nil {
		t.Fatal(err)
	}
	capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
	createJournal := managedJournal{
		Command: createCommand, Snapshot: &capture, RecoveryReservation: &createReservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Result: protocol.Result{OperationID: targetID, Status: "succeeded"}, Stage: "snapshot-completed",
		Disks:      []string{capture.ExpectedAfter.Disks[0].Source},
		DiskChains: [][]string{append([]string(nil), capture.ExpectedAfter.Disks[0].Layers...)},
		Targets:    []string{capture.ExpectedAfter.Disks[0].Target}, Domain: append([]byte(nil), capture.BeforeDomain...),
	}
	if err := e.saveSnapshotJournal(createJournal); err != nil {
		t.Fatal(err)
	}
	descriptor, err := managedSnapshotDescriptor(createCommand, createReservation, capture)
	if err != nil {
		t.Fatal(err)
	}
	commandVM := vm
	commandVM.Name = "current-display-name"
	commandVM.Tags = append(commandVM.Tags, "keep-current-tag")
	commandVM.Revision++
	command := protocol.Command{
		OperationID: "snapshot-revert-op", Kind: "snapshot-revert", VM: &commandVM,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: targetID, Target: &descriptor},
	}
	resultSpec, err := protocol.ClusterVMSnapshotRevertSpec(vm, commandVM)
	if err != nil {
		t.Fatal(err)
	}
	targetSHA, err := protocol.ClusterVMSnapshotDescriptorSHA256(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	targetJournal, err := readSmall(filepath.Join(e.stateDir, targetID+".json"), managedSnapshotJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	targetJournalHash := sha256.Sum256(targetJournal)
	currentXML := append([]byte(nil), capture.BeforeDomain...)
	var currentDomain managedDomain
	if err := xml.Unmarshal(currentXML, &currentDomain); err != nil {
		t.Fatal(err)
	}
	currentDomain.Name = commandVM.Name
	currentDomain.Devices.Disks[0].Source.File = capture.ExpectedAfter.Disks[0].Source
	currentXML, err = xml.Marshal(currentDomain)
	if err != nil {
		t.Fatal(err)
	}
	currentObservation := *cloneSnapshotObservation(&capture.ExpectedAfter)
	currentObservation.DefinitionSHA256, err = snapshotDefinitionDigest(currentXML)
	if err != nil {
		t.Fatal(err)
	}
	currentTargets, currentMediaTarget, currentDriversTarget := managedTargets(commandVM)
	currentCommand := protocol.Command{OperationID: "snapshot-current-vm", Kind: "vm-update", VM: &commandVM}
	if err := e.save(managedJournal{
		Command: currentCommand, Result: protocol.Result{OperationID: currentCommand.OperationID, Status: "succeeded"}, Stage: "defined",
		Disks:      []string{capture.ExpectedAfter.Disks[0].Source},
		DiskChains: [][]string{append([]string(nil), capture.ExpectedAfter.Disks[0].Layers...)},
		Targets:    currentTargets, MediaTarget: currentMediaTarget, DriversTarget: currentDriversTarget, Domain: currentXML,
	}); err != nil {
		t.Fatal(err)
	}
	record := managedSnapshotRevertRecord{
		TargetSnapshotID: targetID, TargetSnapshotSHA256: targetSHA,
		TargetJournalSHA256:   hex.EncodeToString(targetJournalHash[:]),
		TargetNativeXMLSHA256: strings.Repeat("e", 64), CurrentSnapshotBefore: managedSnapshotNativeName(targetID),
		CreatedAt: time.Now().UTC(), CapturedSpec: vm, ResultSpec: resultSpec,
		BeforeDomain: currentXML, TargetDomain: append([]byte(nil), capture.BeforeDomain...),
		Before: currentObservation, TargetBefore: *cloneSnapshotObservation(&capture.Before),
		Target: *cloneSnapshotObservation(&capture.Before),
	}
	intent, err := managedSnapshotRevertIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	specJSON, _ := json.Marshal(&commandVM)
	diskJSON, _ := json.Marshal(commandVM.Disks)
	resultJSON, _ := json.Marshal(resultSpec)
	specHash, diskHash, resultHash := sha256.Sum256(specJSON), sha256.Sum256(diskJSON), sha256.Sum256(resultJSON)
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: command.OperationID, Kind: "snapshot-revert", OwnerOperationOrder: createReservation.OwnerOperationOrder + 1,
		ClusterID: commandVM.ClusterID, VMID: commandVM.ID, OwnerHostID: commandVM.HostID, Epoch: createReservation.Epoch,
		SpecRevision: commandVM.Revision, SpecSHA256: hex.EncodeToString(specHash[:]),
		DiskIdentitySHA256: hex.EncodeToString(diskHash[:]), IntentSHA256: intent,
		TargetSnapshotID: targetID, TargetSnapshotSHA256: targetSHA, ResultSpecSHA256: hex.EncodeToString(resultHash[:]),
	}
	if err := validateManagedSnapshotRevertReservation(command, record, reservation); err != nil {
		t.Fatal(err)
	}
	revertHead := filepath.Join(filepath.Dir(capture.Before.Disks[0].Source), "revert-head.qcow2")
	postXML := append([]byte(nil), capture.BeforeDomain...)
	var postDomain managedDomain
	if err := xml.Unmarshal(postXML, &postDomain); err != nil {
		t.Fatal(err)
	}
	postDomain.Name = resultSpec.Name
	postDomain.Devices.Disks[0].Source.File = revertHead
	postXML, err = xml.Marshal(postDomain)
	if err != nil {
		t.Fatal(err)
	}
	targets, mediaTarget, driversTarget := managedTargets(resultSpec)
	observed := *cloneSnapshotObservation(&capture.Before)
	observed.DefinitionSHA256, err = snapshotDefinitionDigest(postXML)
	if err != nil {
		t.Fatal(err)
	}
	observed.Disks[0].Source = revertHead
	observed.Disks[0].Layers = append([]string{revertHead}, observed.Disks[0].Layers...)
	record.ObservedAfter = &observed
	record.ObservedDomain = append([]byte(nil), postXML...)
	observedDisks, observedChains := snapshotObservationProjection(observed)
	return e, managedJournal{
		Command: command, SnapshotRevert: &record, RecoveryReservation: &reservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", Stage: "snapshot-revert-completed",
		Result:     protocol.Result{OperationID: command.OperationID, Status: "pending"},
		Disks:      observedDisks,
		DiskChains: observedChains,
		Targets:    targets, Domain: postXML,
		CurrentProjection: &managedSnapshotCurrentProjection{
			Spec: resultSpec, Disks: observedDisks,
			DiskChains: observedChains,
			Domain:     postXML, Targets: targets, MediaTarget: mediaTarget, DriversTarget: driversTarget,
		},
	}, descriptor
}

func TestSnapshotRevertFirmwareStagesMissingTargetAndResumesRename(t *testing.T) {
	root := t.TempDir()
	engine := &ManagedEngine{stateDir: filepath.Join(root, "state")}
	if err := os.Mkdir(engine.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	source := filepath.Join(root, "nvram.fd")
	target := filepath.Join(root, "saved-nvram.fd")
	temporary := source + ".revert.tmp"
	previous := source + ".revert.previous"
	if err := os.WriteFile(source, []byte("current firmware"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("saved firmware"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := managedSnapshotManifest(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	targetManifest, err := managedSnapshotManifest(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	record := managedSnapshotRevertRecord{Firmware: []managedSnapshotRevertFirmware{{
		Kind: "nvram", SourcePath: source, TargetPath: target, TemporaryPath: temporary, PreviousPath: previous,
		BeforeManifest: before, TargetManifest: targetManifest,
	}}}
	if err := engine.stageSnapshotRevertFirmware(ctx, &record); err != nil {
		t.Fatalf("stage target from an absent temp path: %v", err)
	}
	if err := os.Rename(source, previous); err != nil {
		t.Fatal(err)
	}
	if err := engine.applySnapshotRevertFirmware(ctx, &record); err != nil {
		t.Fatalf("resume after source-to-previous rename: %v", err)
	}
	got, err := managedSnapshotManifest(ctx, source)
	if err != nil || !snapshotManifestsEqual(got, targetManifest) {
		t.Fatalf("restored firmware manifest=%+v err=%v", got, err)
	}
	old, err := managedSnapshotManifest(ctx, previous)
	if err != nil || !snapshotManifestsEqual(old, before) {
		t.Fatalf("preserved previous firmware manifest=%+v err=%v", old, err)
	}
}

func TestSnapshotRevertFirmwareAcceptsAlreadyInstalledTarget(t *testing.T) {
	root := t.TempDir()
	engine := &ManagedEngine{stateDir: filepath.Join(root, "state")}
	ctx := context.Background()
	source := filepath.Join(root, "nvram.fd")
	target := filepath.Join(root, "saved-nvram.fd")
	if err := os.WriteFile(source, []byte("saved firmware"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("saved firmware"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest, err := managedSnapshotManifest(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	record := managedSnapshotRevertRecord{Firmware: []managedSnapshotRevertFirmware{{
		Kind: "nvram", SourcePath: source, TargetPath: target,
		TemporaryPath: source + ".revert.tmp", PreviousPath: source + ".revert.previous",
		BeforeManifest: manifest, TargetManifest: manifest,
	}}}
	if err := engine.applySnapshotRevertFirmware(ctx, &record); err != nil {
		t.Fatalf("verify target already installed by native revert: %v", err)
	}
}

func TestSnapshotRevertCompletedJournalRequiresObservedProjection(t *testing.T) {
	e, completed, _ := managedSnapshotRevertFixture(t)
	t.Setenv("VMHOST_REVERT_VM_ID", completed.Command.VM.ID)
	fakeCommand(t, "virsh", `echo "$VMHOST_REVERT_VM_ID"`)
	path := filepath.Join(e.stateDir, completed.Command.OperationID+".json")
	if err := e.saveSnapshotJournal(completed); err != nil {
		t.Fatal(err)
	}
	_, err := e.readJournal(filepath.Base(path))
	if err != nil {
		t.Fatalf("read complete revert journal: %v", err)
	}
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, completed.Command.VM.ID)
	wantDisks, wantChains := snapshotObservationProjection(*completed.SnapshotRevert.ObservedAfter)
	if err != nil || current.Command.VM == nil || current.Command.VM.Revision != completed.Command.VM.Revision ||
		!reflect.DeepEqual(current.Disks, []string{completed.SnapshotRevert.Before.Disks[0].Source}) {
		t.Fatalf("unsettled revert leaked its result projection: current=%+v err=%v", current, err)
	}
	state, _ := e.Applied(context.Background())
	if len(state.VMs) != 1 || state.VMs[0].Revision != completed.Command.VM.Revision {
		t.Fatalf("unsettled revert leaked into owner inventory: %+v", state.VMs)
	}

	completed.RecoverySettled = true
	completed.Result.Status = "succeeded"
	if err := e.saveSnapshotJournal(completed); err != nil {
		t.Fatal(err)
	}
	js, err = e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err = managedCurrent(js, completed.Command.VM.ID)
	if err != nil || current.Command.VM == nil || !reflect.DeepEqual(*current.Command.VM, completed.SnapshotRevert.ResultSpec) ||
		!reflect.DeepEqual(current.Disks, wantDisks) || !reflect.DeepEqual(current.DiskChains, wantChains) {
		t.Fatalf("settled revert projection differs from observed result: current=%+v err=%v", current, err)
	}
	state, _ = e.Applied(context.Background())
	if len(state.VMs) != 1 || state.VMs[0].Revision != completed.SnapshotRevert.ResultSpec.Revision || state.VMs[0].Name != completed.SnapshotRevert.ResultSpec.Name {
		t.Fatalf("settled revert result was not published in owner inventory: %+v", state.VMs)
	}

	invalid := completed
	invalid.CurrentProjection = nil
	if err := e.saveSnapshotJournal(invalid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.readJournal(filepath.Base(path)); err == nil {
		t.Fatal("accepted completed revert without an atomic current projection")
	}

	invalid = completed
	record := *invalid.SnapshotRevert
	invalid.SnapshotRevert = &record
	invalid.SnapshotRevert.ObservedAfter = nil
	if err := e.saveSnapshotJournal(invalid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.readJournal(filepath.Base(path)); err == nil {
		t.Fatal("accepted completed revert without a native observation")
	}

	invalid = completed
	invalid.CurrentProjection = &managedSnapshotCurrentProjection{}
	if err := e.saveSnapshotJournal(invalid); err != nil {
		t.Fatal(err)
	}
	if _, err := e.readJournal(filepath.Base(path)); err == nil {
		t.Fatal("accepted an incomplete current projection")
	}
}

// snapshotRevertStage selects the state snapshotRevertStageFixture journals and fakes.
type snapshotRevertStage struct {
	editedMetadata bool
	nativeAlready  bool // the revert is journaled native, with libvirt's revert already done
	alreadyCurrent bool // the selected point is libvirt's current point before the revert
	volumes        bool // the VM's disk is on shared LVM, so Core runs the native step itself
	migratedTPM    bool // the current VM has a migration-renamed TPM container
	movedDisk      bool // the disk moved to another bus before the capture, so its name is not a new VM's
	// firmware gives the firmware state the revert swaps, the point's copies under vmDir.
	firmware func(vmDir string) []managedSnapshotRevertFirmware
}

// snapshotRevertStageFixture journals a reserved (or native) snapshot revert over a fake virsh
// that logs each native snapshot-revert and fails it when VMHOST_REVERT_FAIL is set.
func snapshotRevertStageFixture(t *testing.T, variant snapshotRevertStage) (e *ManagedEngine, revertCommand protocol.Command, resultSpec protocol.VMCreateSpec, reservation protocol.ClusterVMRecoveryReservation, logPath string) {
	nativeAlready := variant.nativeAlready
	root := t.TempDir()
	e = NewManaged(filepath.Join(root, "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	if variant.migratedTPM {
		vm.Boot.TPM = protocol.TPM20
	}
	vm.Name = "captured-name"
	names, domainXML := managedTargets, testDomainXML
	if variant.movedDisk {
		vm.Disks[0].Bus = "sata"
		names = func(protocol.VMCreateSpec) ([]string, string, string) { return []string{"sdc"}, "sda", "sdb" }
		domainXML = func(v protocol.VMCreateSpec, nets []protocol.NetworkRegistration, disks []string, iso string) ([]byte, error) {
			return managedDomainXML(v, nets, disks, []string{"sdc"}, "sda", iso, "sdb", "", firmwareVariablesPath(v.ID))
		}
	}
	vmDir := filepath.Join(root, "storage", "nex/vms", vm.Folder)
	snapshotDir := filepath.Join(vmDir, "snapshots")
	if err := os.MkdirAll(snapshotDir, 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(vmDir, "base.qcow2")
	capturedHead := filepath.Join(snapshotDir, "snapshot-target-vda.qcow2")
	revertHead := filepath.Join(snapshotDir, "reverted-vda.qcow2")
	storageRoot := filepath.Join(root, "storage")
	storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Name: "disk", Path: storageRoot, Kind: protocol.StorageKindLocal, Generation: 1}
	access := storageAccess{Path: storageRoot, Identity: "local:" + storageRoot + ":fsid=test-fsid", FilesystemID: "test-fsid", Total: 1 << 30, Available: 1 << 30, Health: "healthy"}
	if variant.volumes {
		var err error
		base = lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
		if capturedHead, err = snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "snapshot-target", "vda"); err != nil {
			t.Fatal(err)
		}
		if revertHead, err = snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "snapshot-revert-op", "vda"); err != nil {
			t.Fatal(err)
		}
		lvm := sharedLVMTestRegistration()
		lvm.ID, lvm.ClusterID, lvm.HostID, lvm.Name, lvm.Path = storage.ID, vm.ClusterID, vm.HostID, storage.Name, "/dev/"+lvmTestVG
		lvm.Identity = protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: lvm.Source.ISCSI.TargetIQN, LUN: lvm.Source.ISCSI.LUN,
			WWID: lvm.Source.ISCSI.WWID, VolumeGroupUUID: testVolumeGroupUUID}}
		storage = lvm
		access = storageAccess{Path: storage.Path, Observed: storage.Identity, Total: 1 << 30, Available: 1 << 30, Health: "healthy"}
		fakeLVM(t, map[string]bool{filepath.Base(base): false, filepath.Base(capturedHead): false})
		// The test host has no device nodes for the volumes; the chains come from qemu-img.
		stubManagedDiskChains(e)
	} else {
		for _, path := range []string{base, capturedHead, revertHead} {
			if err := os.WriteFile(path, []byte("fixture image"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	previousReady := managedStorageReadyFn
	managedStorageReadyFn = func(_ context.Context, got protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		if got.ID != storage.ID || got.Path != storage.Path {
			return storageAccess{}, errors.New("unexpected storage registration")
		}
		return access, nil
	}
	t.Cleanup(func() { managedStorageReadyFn = previousReady })
	identity, err := snapshotStorageIdentityDigest(storage, access)
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := names(vm)
	baseXML, err := domainXML(vm, nil, []string{base}, "")
	if err != nil {
		t.Fatal(err)
	}
	definitionHash, err := snapshotDefinitionDigest(baseXML)
	if err != nil {
		t.Fatal(err)
	}
	captureCommand := protocol.Command{OperationID: "snapshot-target", Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "captured point"}}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	storageDependencies := []managedSnapshotStorageDependency{{StorageID: storage.ID, Generation: 1, IdentitySHA256: identity, SnapshotArtifactPath: snapshotDir}}
	capture := managedSnapshotRecord{
		SnapshotID: captureCommand.OperationID, Name: captureCommand.Snapshot.Name, CreatedAt: time.Now().UTC(),
		BeforeDomain: baseXML, Before: managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: definitionHash,
			Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: base, Layers: []string{base}}}},
		ExpectedAfter: managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: definitionHash,
			Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: capturedHead, Layers: []string{capturedHead, base}}}},
		StorageDependencies: storageDependencies, Dependencies: &dependencies,
	}
	capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
	creationTime := strconv.FormatInt(capture.CreatedAt.Unix(), 10)
	domainInner := string(baseXML[len(`<domain type="kvm">`) : len(baseXML)-len(`</domain>`)])
	_, mediaTargetName, driversTargetName := names(vm)
	snapshotDiskXML := func(head string) string {
		return `<disk name="` + targets[0] + `" snapshot="external"><driver type="qcow2"/><source file="` + head + `"/></disk>` +
			`<disk name="` + mediaTargetName + `" snapshot="no"/>` +
			`<disk name="` + driversTargetName + `" snapshot="no"/>`
	}
	targetXML := []byte(`<domainsnapshot><name>nex-snapshot-target</name><state>shutoff</state><creationTime>` + creationTime + `</creationTime><memory snapshot="no"/><disks>` + snapshotDiskXML(capturedHead) + `</disks><domain type="kvm">` + domainInner + `</domain></domainsnapshot>`)
	targetAfterXML := []byte(`<domainsnapshot><name>nex-snapshot-target</name><state>shutoff</state><creationTime>` + creationTime + `</creationTime><memory snapshot="no"/><disks>` + snapshotDiskXML(revertHead) + `</disks><domain type="kvm">` + domainInner + `</domain></domainsnapshot>`)
	targetXMLPath := filepath.Join(root, "target-snapshot.xml")
	targetAfterXMLPath := filepath.Join(root, "target-snapshot-after.xml")
	if err := os.WriteFile(targetXMLPath, targetXML, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetAfterXMLPath, targetAfterXML, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_REVERT_TARGET_XML", targetXMLPath)
	t.Setenv("VMHOST_REVERT_TARGET_XML_AFTER", targetAfterXMLPath)
	currentBefore := "nex-prior-point"
	if variant.alreadyCurrent {
		currentBefore = "nex-snapshot-target"
	}
	t.Setenv("VMHOST_REVERT_CURRENT_SNAPSHOT", currentBefore)
	t.Setenv("VMHOST_REVERT_TARGET_SNAPSHOT", "nex-snapshot-target")
	statePath := filepath.Join(root, "native-reverted")
	t.Setenv("VMHOST_REVERT_STATE", statePath)
	t.Setenv("VMHOST_REVERT_BASE", base)
	t.Setenv("VMHOST_REVERT_CURRENT_HEAD", capturedHead)
	t.Setenv("VMHOST_REVERT_HEAD", revertHead)
	logPath = filepath.Join(root, "virsh.log")
	t.Setenv("VMHOST_REVERT_LOG", logPath)
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ -f "$VMHOST_REVERT_STATE" ]; then printf '%s' "$VMHOST_REVERT_XML"; else printf '%s' "$VMHOST_REVERT_BEFORE_XML"; fi;;
snapshot-current) if [ -f "$VMHOST_REVERT_STATE" ]; then echo "$VMHOST_REVERT_TARGET_SNAPSHOT"; else echo "$VMHOST_REVERT_CURRENT_SNAPSHOT"; fi;;
snapshot-dumpxml) if [ -f "$VMHOST_REVERT_STATE" ]; then cat "$VMHOST_REVERT_TARGET_XML_AFTER"; else cat "$VMHOST_REVERT_TARGET_XML"; fi;;
list) ;;
start) echo start >> "$VMHOST_REVERT_LOG";;
snapshot-revert) echo snapshot-revert >> "$VMHOST_REVERT_LOG"; if [ -n "$VMHOST_REVERT_FAIL" ]; then echo 'error: no space left on device' >&2; exit 1; fi; touch "$VMHOST_REVERT_STATE";;
*) exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `if [ "$1" = check ]; then exit 0; fi
if [ "$1" = info ] && [ "$3" = --backing-chain ]; then
  head="$VMHOST_REVERT_CURRENT_HEAD"
  if [ -f "$VMHOST_REVERT_STATE" ]; then head="$VMHOST_REVERT_HEAD"; fi
  printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s","full-backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]\n' "$head" "$VMHOST_REVERT_BASE" "$VMHOST_REVERT_BASE" "$VMHOST_REVERT_BASE"
  exit 0
fi
if [ "$1" = info ]; then printf '{"format":"qcow2"}\n'; exit 0; fi
if [ "$1" = measure ]; then printf '{"fully-allocated": 21474836480}\n'; exit 0; fi
exit 2`)
	capture.NativeXMLSHA256, err = managedSnapshotXMLDigest(context.Background(), vm.ID, managedSnapshotNativeName(captureCommand.OperationID), capture)
	if err != nil {
		t.Fatal(err)
	}
	createIntent, err := managedSnapshotIntentDigest(captureCommand, capture)
	if err != nil {
		t.Fatal(err)
	}
	_, _, createReservation := managedRecoveryEntryForTest(vm, captureCommand.OperationID)
	createReservation.IntentSHA256 = createIntent
	createReservation.SpecRevision = vm.Revision
	if err := validateManagedSnapshotReservation(captureCommand, capture, createReservation); err != nil {
		t.Fatal(err)
	}
	descriptor, err := managedSnapshotDescriptor(captureCommand, createReservation, capture)
	if err != nil {
		t.Fatal(err)
	}
	if variant.editedMetadata {
		descriptor.Name = "renamed point"
		descriptor.Description = "edited description"
	}
	requested := storage // Core observes the identity and resolves a volume group's path
	requested.Identity = protocol.StorageIdentity{}
	if variant.volumes {
		requested.Path = ""
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage-seed", Kind: "storage-register", Storage: &requested}, AppliedStorage: &storage,
		Result: protocol.Result{OperationID: "storage-seed", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.saveSnapshotJournal(managedJournal{Command: captureCommand, Snapshot: &capture, RecoveryReservation: &createReservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Result: protocol.Result{OperationID: captureCommand.OperationID, Status: "succeeded"}, Stage: "snapshot-completed",
		Disks: []string{capturedHead}, DiskChains: [][]string{{capturedHead, base}}, Targets: targets, Domain: baseXML}); err != nil {
		t.Fatal(err)
	}
	currentVM := vm
	currentVM.Name = "renamed-after-capture"
	currentVM.Tags = []string{"preserve-current-tag"}
	currentVM.Revision++
	currentXML, err := domainXML(currentVM, nil, []string{capturedHead}, "")
	if err != nil {
		t.Fatal(err)
	}
	postXML := mustRevertDomainXML(t, currentXML, currentVM.Name, revertHead)
	t.Setenv("VMHOST_REVERT_BEFORE_XML", string(currentXML))
	t.Setenv("VMHOST_REVERT_XML", string(postXML))
	if nativeAlready {
		if err := os.WriteFile(statePath, []byte("reverted"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	currentTargets, mediaTarget, driversTarget := names(currentVM)
	currentRaw := currentXML
	currentObservation := managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: mustSnapshotDefinitionDigest(t, currentRaw),
		Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: capturedHead, Layers: []string{capturedHead, base}}}}
	revertCommandVM := currentVM
	revertCommandVM.NICs, revertCommandVM.MediaID = nil, ""
	revertCommand = protocol.Command{OperationID: "snapshot-revert-op", Kind: "snapshot-revert", VM: &revertCommandVM,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: descriptor.ID, Target: &descriptor}}
	resultSpec, err = protocol.ClusterVMSnapshotRevertSpec(vm, revertCommandVM)
	if err != nil {
		t.Fatal(err)
	}
	container := ""
	if variant.migratedTPM {
		container = MigrationTPMContainer(filepath.Join(vmDir, "tpm.img"), "move-1")
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "current-update", Kind: "vm-update", VM: &currentVM},
		Result: protocol.Result{OperationID: "current-update", Status: "succeeded"}, Stage: "defined", Disks: []string{capturedHead},
		DiskChains: [][]string{{capturedHead, base}}, Targets: currentTargets, MediaTarget: mediaTarget, DriversTarget: driversTarget, Domain: currentXML, TPMContainer: container}); err != nil {
		t.Fatal(err)
	}
	targetDescriptorHash, err := protocol.ClusterVMSnapshotDescriptorSHA256(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	targetJournalBytes, err := readSmall(filepath.Join(e.stateDir, descriptor.ID+".json"), managedSnapshotJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	targetJournalHash := sha256.Sum256(targetJournalBytes)
	targetDomain := append([]byte(nil), capture.BeforeDomain...)
	resultSpec, err = protocol.ClusterVMSnapshotRevertSpec(*captureCommand.VM, currentVM)
	if err != nil {
		t.Fatal(err)
	}
	revertRecord := managedSnapshotRevertRecord{
		TargetSnapshotID: descriptor.ID, TargetSnapshotSHA256: targetDescriptorHash,
		TargetJournalSHA256: hex.EncodeToString(targetJournalHash[:]), TargetNativeXMLSHA256: capture.NativeXMLSHA256,
		CurrentSnapshotBefore: currentBefore, CreatedAt: time.Now().UTC(), CapturedSpec: vm, ResultSpec: resultSpec,
		BeforeDomain: currentRaw, TargetDomain: targetDomain, Before: currentObservation,
		TargetBefore: capture.Before, Target: capture.Before,
	}
	if variant.editedMetadata {
		revertRecord.TargetNativeIdentity = &managedSnapshotNativeIdentity{CreationTime: creationTime}
	}
	if variant.firmware != nil {
		revertRecord.Firmware = variant.firmware(vmDir)
	}
	intent, err := managedSnapshotRevertIntentDigest(revertCommand, revertRecord)
	if err != nil {
		t.Fatal(err)
	}
	currentSpecJSON, _ := json.Marshal(revertCommand.VM)
	currentDiskJSON, _ := json.Marshal(revertCommand.VM.Disks)
	resultSpecJSON, _ := json.Marshal(resultSpec)
	currentSpecHash, currentDiskHash, resultHash := sha256.Sum256(currentSpecJSON), sha256.Sum256(currentDiskJSON), sha256.Sum256(resultSpecJSON)
	reservation = protocol.ClusterVMRecoveryReservation{
		OperationID: revertCommand.OperationID, Kind: "snapshot-revert", OwnerOperationOrder: createReservation.OwnerOperationOrder + 1,
		ClusterID: currentVM.ClusterID, VMID: currentVM.ID, OwnerHostID: currentVM.HostID, Epoch: createReservation.Epoch,
		SpecRevision: currentVM.Revision, SpecSHA256: hex.EncodeToString(currentSpecHash[:]),
		DiskIdentitySHA256: hex.EncodeToString(currentDiskHash[:]), IntentSHA256: intent,
		TargetSnapshotID: descriptor.ID, TargetSnapshotSHA256: targetDescriptorHash, ResultSpecSHA256: hex.EncodeToString(resultHash[:]),
	}
	if err := validateManagedSnapshotRevertReservation(revertCommand, revertRecord, reservation); err != nil {
		t.Fatal(err)
	}
	stage := "reserved"
	if nativeAlready {
		stage = "native"
	}
	if err := e.saveSnapshotJournal(managedJournal{
		Command: revertCommand, SnapshotRevert: &revertRecord, RecoveryReservation: &reservation,
		RecoveryStage: stage, Stage: "snapshot-revert-" + stage, Result: protocol.Result{OperationID: revertCommand.OperationID, Status: "pending"},
		Disks: []string{capturedHead}, DiskChains: [][]string{{capturedHead, base}}, Targets: currentTargets, Domain: currentRaw,
	}); err != nil {
		t.Fatal(err)
	}
	return e, revertCommand, resultSpec, reservation, logPath
}

func runSnapshotRevertExecutorStageTest(t *testing.T, nativeAlready bool) (*ManagedEngine, protocol.Command, protocol.VMCreateSpec, string) {
	e, revertCommand, resultSpec, reservation, logPath := snapshotRevertStageFixture(t, snapshotRevertStage{nativeAlready: nativeAlready, editedMetadata: true})
	reserveCalls, settleCalls := 0, 0
	reserve := func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
		reserveCalls++
		return protocol.ClusterVMRecoveryReservation{}, errors.New("native-stage replay must not reserve again")
	}
	settle := func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		settleCalls++
		if evidence.Outcome != "completed" || evidence.Reservation != reservation || evidence.ResultSpec == nil ||
			!reflect.DeepEqual(*evidence.ResultSpec, resultSpec) {
			return errors.New("revert evidence differs from the selected target")
		}
		return nil
	}
	result, err := e.RevertStoppedSnapshot(context.Background(), revertCommand, reserve, settle)
	if err != nil || result.Status != "succeeded" || reserveCalls != 0 || settleCalls != 1 {
		t.Fatalf("native-stage reconciliation result=%+v reserve=%d settle=%d err=%v", result, reserveCalls, settleCalls, err)
	}
	replay, err := e.RevertStoppedSnapshot(context.Background(), revertCommand, reserve, settle)
	if err != nil || replay.Status != "succeeded" || reserveCalls != 0 || settleCalls != 1 {
		t.Fatalf("settled snapshot-revert replay=%+v reserve=%d settle=%d err=%v", replay, reserveCalls, settleCalls, err)
	}
	raw, readErr := os.ReadFile(logPath)
	wantNativeCalls := 0
	if !nativeAlready {
		wantNativeCalls = 1
	}
	if got := strings.Count(string(raw), "snapshot-revert"); got != wantNativeCalls || readErr != nil && wantNativeCalls != 0 {
		t.Fatalf("native snapshot-revert calls=%d, want %d; output=%q err=%v", got, wantNativeCalls, raw, readErr)
	}
	settledXML, err := os.ReadFile(filepath.Join(e.stateDir, revertCommand.OperationID+".json"))
	if err != nil || !strings.Contains(string(settledXML), resultSpec.Name) {
		t.Fatalf("current display name was not retained in settled projection: err=%v", err)
	}
	return e, revertCommand, resultSpec, logPath
}

func TestSnapshotRevertNativeStageReconcilesWithoutRepeatingAndKeepsCurrentName(t *testing.T) {
	runSnapshotRevertExecutorStageTest(t, true)
}

func TestSnapshotRevertNativeStageRejectsChangedNativeDescription(t *testing.T) {
	e, command, _, _, _ := snapshotRevertStageFixture(t, snapshotRevertStage{nativeAlready: true, editedMetadata: true})
	path := os.Getenv("VMHOST_REVERT_TARGET_XML_AFTER")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(string(raw), "<state>", "<description>"+command.Snapshot.Target.Description+"</description><state>", 1)
	if err := os.WriteFile(path, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	j, err := e.readJournal(command.OperationID + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.verifyRevertedNativeSnapshot(context.Background(), js, j); err == nil || err.Error() != "revert changed immutable native snapshot metadata" {
		t.Fatalf("changed native description: %v", err)
	}
}

func TestSnapshotRevertReservedStageRunsNativeOnceAndSettles(t *testing.T) {
	runSnapshotRevertExecutorStageTest(t, false)
}

// A disk moved to another bus or added later is not named as a new VM's would be. The record of the
// reverted VM must hold the names its definition has, or the VM's next change works on the wrong drives.
func TestSnapshotRevertKeepsTheDefinitionsDriveNames(t *testing.T) {
	e, command, _, _, _ := snapshotRevertStageFixture(t, snapshotRevertStage{movedDisk: true})
	reserve := func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("the revert is already reserved")
	}
	settle := func(context.Context, protocol.ClusterVMRecoveryEvidence) error { return nil }
	if result, err := e.RevertStoppedSnapshot(context.Background(), command, reserve, settle); err != nil || result.Status != "succeeded" {
		t.Fatalf("revert = %+v, %v", result, err)
	}
	for _, projected := range []bool{true, false} {
		js, err := e.journals()
		if err != nil {
			t.Fatal(err)
		}
		if !projected {
			for i := range js {
				js[i].CurrentProjection = nil // read from the observation instead
			}
		}
		cur, err := managedCurrent(js, command.VM.ID)
		if err != nil || !slices.Equal(cur.Targets, []string{"sdc"}) || cur.MediaTarget != "sda" || cur.DriversTarget != "sdb" {
			t.Fatalf("drives after the revert (projection %v) = %v, %q and %q, %v", projected, cur.Targets, cur.MediaTarget, cur.DriversTarget, err)
		}
	}
}

// snapshotRevertFirmwareFixture journals the revert of snapshotRevertStageFixture for a UEFI+TPM
// VM on NFS: its NVRAM file and TPM container swap with the point's copies.
func snapshotRevertFirmwareFixture(t *testing.T, variant snapshotRevertStage) (*ManagedEngine, protocol.Command, []managedSnapshotRevertFirmware) {
	t.Helper()
	newFakeTPMHost(t)
	ctx := context.Background()
	var firmware []managedSnapshotRevertFirmware
	variant.firmware = func(vmDir string) []managedSnapshotRevertFirmware {
		nvram, container := filepath.Join(vmDir, "nvram.fd"), filepath.Join(vmDir, "tpm.img")
		pointNVRAM, pointTPM := filepath.Join(vmDir, "snapshot-snapshot-target-nvram"), filepath.Join(vmDir, "snapshot-snapshot-target-swtpm")
		for path, content := range map[string]string{nvram: "variables now", pointNVRAM: "variables at the point"} {
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		writeTPMState(t, pointTPM, "at the point")
		if err := createTPMContainer(ctx, container, false); err != nil {
			t.Fatal(err)
		}
		if err := withTPMContainerMounted(ctx, container, false, func(root string) error {
			writeTPMState(t, root, "now")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		for _, paths := range [][3]string{{"nvram", nvram, pointNVRAM}, {"swtpm", container, pointTPM}} {
			before, err := managedSnapshotManifest(ctx, paths[1])
			if err != nil {
				t.Fatal(err)
			}
			point, err := managedSnapshotManifest(ctx, paths[2])
			if err != nil {
				t.Fatal(err)
			}
			firmware = append(firmware, managedSnapshotRevertFirmware{Kind: paths[0], SourcePath: paths[1], TargetPath: paths[2],
				TemporaryPath: paths[1] + ".nex-revert-snapshot-revert-op.tmp", PreviousPath: paths[1] + ".nex-revert-snapshot-revert-op.previous",
				BeforeManifest: before, TargetManifest: point})
		}
		return firmware
	}
	e, revertCommand, _, _, _ := snapshotRevertStageFixture(t, variant)
	return e, revertCommand, firmware
}

// requireSnapshotRevertFirmwareCopiesGone fails unless the revert left neither the state it set
// aside nor the point's copy it staged, the VM holds the point's state when reverted and its own
// otherwise, and the point keeps its own copies.
func requireSnapshotRevertFirmwareCopiesGone(t *testing.T, when string, firmware []managedSnapshotRevertFirmware, reverted bool) {
	t.Helper()
	ctx := context.Background()
	for _, artifact := range firmware {
		for _, path := range []string{artifact.PreviousPath, artifact.TemporaryPath} {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s: %s is still there: %v", when, path, err)
			}
		}
		want := artifact.BeforeManifest
		if reverted {
			want = artifact.TargetManifest
		}
		if source, err := managedSnapshotManifest(ctx, artifact.SourcePath); err != nil || !snapshotManifestsEqual(source, want) {
			t.Errorf("%s: %s is not the state it should hold (reverted %t): %v", when, artifact.SourcePath, reverted, err)
		}
		if point, err := managedSnapshotManifest(ctx, artifact.TargetPath); err != nil || !snapshotManifestsEqual(point, artifact.TargetManifest) {
			t.Errorf("%s: the point's copy %s changed: %v", when, artifact.TargetPath, err)
		}
	}
}

func noSnapshotRevertReserve(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
	return protocol.ClusterVMRecoveryReservation{}, errors.New("the reserved revert must not reserve again")
}

// A stopped revert of a UEFI/TPM VM on NFS kept the state it set aside,
// nvram.fd.nex-revert-<op>.previous and the 16 MiB tpm.img.nex-revert-<op>.previous, one set per
// revert, until the VM was deleted. Only a rollback uses that state, and a completed revert never
// rolls back: it now goes before the revert settles, and again when a replay finds it, while the
// point keeps its own copies.
func TestSnapshotRevertRemovesTheFirmwareStateItSetAside(t *testing.T) {
	e, revertCommand, firmware := snapshotRevertFirmwareFixture(t, snapshotRevertStage{})
	settleFails := true
	settle := func(context.Context, protocol.ClusterVMRecoveryEvidence) error {
		if settleFails {
			settleFails = false
			return errors.New("cluster master unreachable")
		}
		return nil
	}
	result, err := e.RevertStoppedSnapshot(context.Background(), revertCommand, noSnapshotRevertReserve, settle)
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("revert with its settlement unacknowledged = %+v, %v", result, err)
	}
	requireSnapshotRevertFirmwareCopiesGone(t, "completed revert", firmware, true)
	// A host that stopped after the revert completed but before the removal finds the state again.
	for _, artifact := range firmware {
		if err := os.WriteFile(artifact.PreviousPath, []byte("set aside"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err = e.RevertStoppedSnapshot(context.Background(), revertCommand, noSnapshotRevertReserve, settle)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("replayed revert = %+v, %v", result, err)
	}
	requireSnapshotRevertFirmwareCopiesGone(t, "replayed revert", firmware, true)
}

// A host that stopped after the firmware swap but before journaling the revert completed
// stages the point's copy again on the replay, which then finds the point's state already in place
// and never consumes the copy. The completed revert now removes it with the state it set aside.
func TestSnapshotRevertReplayedAfterItsFirmwareSwapRemovesTheStagedCopy(t *testing.T) {
	e, revertCommand, firmware := snapshotRevertFirmwareFixture(t, snapshotRevertStage{nativeAlready: true})
	ctx := context.Background()
	swapped := managedSnapshotRevertRecord{Firmware: firmware}
	if err := e.stageSnapshotRevertFirmware(ctx, &swapped); err != nil {
		t.Fatal(err)
	}
	if err := e.applySnapshotRevertFirmware(ctx, &swapped); err != nil {
		t.Fatal(err)
	}
	result, err := e.RevertStoppedSnapshot(ctx, revertCommand, noSnapshotRevertReserve, func(context.Context, protocol.ClusterVMRecoveryEvidence) error { return nil })
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("revert replayed after its firmware swap = %+v, %v", result, err)
	}
	requireSnapshotRevertFirmwareCopiesGone(t, "revert replayed after its firmware swap", firmware, true)
}

// A revert whose native step failed before any effect settled failed-before-effects
// with the point's copies it had staged for the swap still beside the VM's state. They now go, as
// a dead owner's revert that did not take effect removes them, and the VM keeps its own state.
func TestSnapshotRevertFailingBeforeEffectsRemovesTheStagedCopy(t *testing.T) {
	e, revertCommand, firmware := snapshotRevertFirmwareFixture(t, snapshotRevertStage{})
	t.Setenv("VMHOST_REVERT_FAIL", "1")
	var settled []protocol.ClusterVMRecoveryEvidence
	result, err := e.RevertStoppedSnapshot(context.Background(), revertCommand, noSnapshotRevertReserve,
		func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
			settled = append(settled, evidence)
			return nil
		})
	if err != nil || result.Status != "failed" {
		t.Fatalf("revert that failed before effects = %+v, %v; want failed", result, err)
	}
	if len(settled) != 1 || settled[0].Outcome != "failed-before-effects" {
		t.Fatalf("master settlement %+v, want one failed-before-effects receipt", settled)
	}
	requireSnapshotRevertFirmwareCopiesGone(t, "revert failed before effects", firmware, false)
}

// A revert to the point already current whose native step fails before any effect
// leaves libvirt's current point name as it was, so the name cannot show whether the step did
// anything. On shared LVM (lvcreate out of space) the revert ended needs_attention; with files
// (libvirt's revert refused) it ended succeeded with the guest's later writes kept. Both are
// failed: the disks still match the before-state.
func TestSnapshotRevertToTheCurrentPointFailingBeforeEffectsFails(t *testing.T) {
	for _, tc := range []struct {
		name    string
		volumes bool
	}{{"files", false}, {"shared LVM", true}} {
		t.Run(tc.name, func(t *testing.T) {
			e, revertCommand, _, reservation, logPath := snapshotRevertStageFixture(t, snapshotRevertStage{alreadyCurrent: true, volumes: tc.volumes})
			t.Setenv("VMHOST_REVERT_FAIL", "1")
			if tc.volumes {
				lvm := nativeRun
				setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
					if name == "lvcreate" {
						return nil, errors.New("Volume group has insufficient free space")
					}
					return lvm(ctx, name, args...)
				})
			}
			var settled []protocol.ClusterVMRecoveryEvidence
			result, err := e.RevertStoppedSnapshot(context.Background(), revertCommand,
				func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
					return protocol.ClusterVMRecoveryReservation{}, errors.New("the reserved revert must not reserve again")
				},
				func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
					settled = append(settled, evidence)
					return nil
				})
			if err != nil || result.Status != "failed" {
				t.Fatalf("revert to the current point that failed before effects = %+v, %v; want failed", result, err)
			}
			if len(settled) != 1 || settled[0].Outcome != "failed-before-effects" || settled[0].Reservation != reservation || settled[0].ResultSpec != nil {
				t.Fatalf("master settlement %+v, want one failed-before-effects receipt", settled)
			}
			if raw, _ := os.ReadFile(logPath); !tc.volumes && strings.Count(string(raw), "snapshot-revert") != 1 {
				t.Fatalf("native snapshot-revert calls %q, want one", raw)
			}
		})
	}
}

// libvirt's revert to a file-backed point with no children rewrites the point's disks
// to the layer it starts over it. A later revert to that point binds the rewritten metadata at its
// intent (the latest settled revert observed it); the check before the native step must accept it
// while unchanged, and still refuse metadata that changed after the intent.
func TestSnapshotRevertAgainToAPointLibvirtRewroteIsAccepted(t *testing.T) {
	e, revertCommand, _, _, _ := snapshotRevertStageFixture(t, snapshotRevertStage{nativeAlready: true})
	j, err := e.readJournal(revertCommand.OperationID + ".json")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	rewritten, err := snapshotRevertNativeXMLDigest(ctx, revertCommand.VM.ID, managedSnapshotNativeName(j.SnapshotRevert.TargetSnapshotID))
	if err != nil || rewritten == j.SnapshotRevert.TargetNativeXMLSHA256 {
		t.Fatalf("the fixture's reverted point metadata %q: %v", rewritten, err)
	}
	record := *j.SnapshotRevert
	record.TargetNativeXMLSHA256 = rewritten
	if err := e.verifySnapshotRevertTargetJournal(ctx, revertCommand, record); err != nil {
		t.Fatalf("the point's metadata as its latest revert left it was refused: %v", err)
	}
	if err := e.verifySnapshotRevertTargetJournal(ctx, revertCommand, *j.SnapshotRevert); err == nil {
		t.Fatal("metadata that changed after the revert intent was accepted")
	}
}

// A host that died during a reserved revert returns after a move of its VM settled the revert
// without it. Its journal is reported unfinished with the master's reservation, and setting it
// aside drives nothing on storage: later drives find no journal to resume.
func TestSnapshotRevertSettledElsewhereIsArchivedWithoutEffects(t *testing.T) {
	e, revertCommand, _, reservation, logPath := snapshotRevertStageFixture(t, snapshotRevertStage{})
	got, unfinished := e.SnapshotRedrive(revertCommand.OperationID)
	if !unfinished || got == nil || *got != reservation {
		t.Fatalf("reserved revert redrive = %+v, %t", got, unfinished)
	}
	if err := e.ArchiveSnapshotSettledElsewhere(context.Background(), revertCommand.OperationID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.stateDir, revertCommand.OperationID+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("archived journal is still driven: %v", err)
	}
	if _, err := os.Stat(filepath.Join(migrationArchiveDir(e.stateDir, revertCommand.OperationID), revertCommand.OperationID+".json")); err != nil {
		t.Fatalf("journal was not kept in the archive: %v", err)
	}
	if _, unfinished = e.SnapshotRedrive(revertCommand.OperationID); unfinished {
		t.Fatal("an archived revert is still reported unfinished")
	}
	if raw, err := os.ReadFile(logPath); err == nil && strings.Contains(string(raw), "snapshot-revert") {
		t.Fatalf("archiving ran a native revert: %q", raw)
	}
}

// Only an unfinished reservation is archived: a settled or terminal journal still belongs to
// this host's own settlement.
func TestSnapshotRevertArchiveRefusesAFinishedJournal(t *testing.T) {
	e, revertCommand, _, _ := runSnapshotRevertExecutorStageTest(t, true)
	if _, unfinished := e.SnapshotRedrive(revertCommand.OperationID); unfinished {
		t.Fatal("a settled revert is reported unfinished")
	}
	if err := e.ArchiveSnapshotSettledElsewhere(context.Background(), revertCommand.OperationID); err == nil {
		t.Fatal("a settled revert journal was archived")
	}
}

func TestSnapshotRevertNativeStageEffectAbsentRerunsOnce(t *testing.T) {
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	vm.Name = "captured-name"
	vmDir := filepath.Join(root, "storage", "nex/vms", vm.Folder)
	snapshotDir := filepath.Join(vmDir, "snapshots")
	if err := os.MkdirAll(snapshotDir, 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(vmDir, "base.qcow2")
	capturedHead := filepath.Join(snapshotDir, "snapshot-target-vda.qcow2")
	revertHead := filepath.Join(snapshotDir, "reverted-vda.qcow2")
	for _, path := range []string{base, capturedHead, revertHead} {
		if err := os.WriteFile(path, []byte("fixture image"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	storageRoot := filepath.Join(root, "storage")
	storage := protocol.StorageRegistration{ID: "s", ClusterID: vm.ClusterID, HostID: vm.HostID, Name: "disk", Path: storageRoot, Kind: protocol.StorageKindLocal, Generation: 1}
	access := storageAccess{Path: storageRoot, Identity: "local:" + storageRoot + ":fsid=test-fsid", FilesystemID: "test-fsid", Total: 1 << 30, Available: 1 << 30, Health: "healthy"}
	previousReady := managedStorageReadyFn
	managedStorageReadyFn = func(_ context.Context, got protocol.StorageRegistration, _ uint64) (storageAccess, error) {
		if got.ID != storage.ID || got.Path != storage.Path {
			return storageAccess{}, errors.New("unexpected storage registration")
		}
		return access, nil
	}
	t.Cleanup(func() { managedStorageReadyFn = previousReady })
	identity, err := snapshotStorageIdentityDigest(storage, access)
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := managedTargets(vm)
	baseXML, err := testDomainXML(vm, nil, []string{base}, "")
	if err != nil {
		t.Fatal(err)
	}
	definitionHash, err := snapshotDefinitionDigest(baseXML)
	if err != nil {
		t.Fatal(err)
	}
	captureCommand := protocol.Command{OperationID: "snapshot-target", Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "captured point"}}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	storageDependencies := []managedSnapshotStorageDependency{{StorageID: storage.ID, Generation: 1, IdentitySHA256: identity, SnapshotArtifactPath: snapshotDir}}
	capture := managedSnapshotRecord{
		SnapshotID: captureCommand.OperationID, Name: captureCommand.Snapshot.Name, CreatedAt: time.Now().UTC(),
		BeforeDomain: baseXML, Before: managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: definitionHash,
			Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: base, Layers: []string{base}}}},
		ExpectedAfter: managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: definitionHash,
			Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: capturedHead, Layers: []string{capturedHead, base}}}},
		StorageDependencies: storageDependencies, Dependencies: &dependencies,
	}
	capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
	creationTime := strconv.FormatInt(capture.CreatedAt.Unix(), 10)
	domainInner := string(baseXML[len(`<domain type="kvm">`) : len(baseXML)-len(`</domain>`)])
	_, mediaTargetName, driversTargetName := managedTargets(vm)
	snapshotDiskXML := func(head string) string {
		return `<disk name="` + targets[0] + `" snapshot="external"><driver type="qcow2"/><source file="` + head + `"/></disk>` +
			`<disk name="` + mediaTargetName + `" snapshot="no"/>` +
			`<disk name="` + driversTargetName + `" snapshot="no"/>`
	}
	targetXML := []byte(`<domainsnapshot><name>nex-snapshot-target</name><state>shutoff</state><creationTime>` + creationTime + `</creationTime><memory snapshot="no"/><disks>` + snapshotDiskXML(capturedHead) + `</disks><domain type="kvm">` + domainInner + `</domain></domainsnapshot>`)
	targetAfterXML := []byte(`<domainsnapshot><name>nex-snapshot-target</name><state>shutoff</state><creationTime>` + creationTime + `</creationTime><memory snapshot="no"/><disks>` + snapshotDiskXML(revertHead) + `</disks><domain type="kvm">` + domainInner + `</domain></domainsnapshot>`)
	targetXMLPath := filepath.Join(root, "target-snapshot.xml")
	targetAfterXMLPath := filepath.Join(root, "target-snapshot-after.xml")
	if err := os.WriteFile(targetXMLPath, targetXML, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetAfterXMLPath, targetAfterXML, 0600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "native-reverted")
	logPath := filepath.Join(root, "virsh.log")
	t.Setenv("VMHOST_REVERT_TARGET_XML", targetXMLPath)
	t.Setenv("VMHOST_REVERT_TARGET_XML_AFTER", targetAfterXMLPath)
	t.Setenv("VMHOST_REVERT_CURRENT_SNAPSHOT", "nex-prior-point")
	t.Setenv("VMHOST_REVERT_TARGET_SNAPSHOT", "nex-snapshot-target")
	t.Setenv("VMHOST_REVERT_STATE", statePath)
	t.Setenv("VMHOST_REVERT_BASE", base)
	t.Setenv("VMHOST_REVERT_CURRENT_HEAD", capturedHead)
	t.Setenv("VMHOST_REVERT_HEAD", revertHead)
	t.Setenv("VMHOST_REVERT_LOG", logPath)
	// stage=native, effect absent: no state file, current still prior.
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml) if [ -f "$VMHOST_REVERT_STATE" ]; then printf '%s' "$VMHOST_REVERT_XML"; else printf '%s' "$VMHOST_REVERT_BEFORE_XML"; fi;;
snapshot-current) if [ -f "$VMHOST_REVERT_STATE" ]; then echo "$VMHOST_REVERT_TARGET_SNAPSHOT"; else echo "$VMHOST_REVERT_CURRENT_SNAPSHOT"; fi;;
snapshot-dumpxml) if [ -f "$VMHOST_REVERT_STATE" ]; then cat "$VMHOST_REVERT_TARGET_XML_AFTER"; else cat "$VMHOST_REVERT_TARGET_XML"; fi;;
list) ;;
start) echo start >> "$VMHOST_REVERT_LOG";;
snapshot-revert) echo snapshot-revert >> "$VMHOST_REVERT_LOG"; touch "$VMHOST_REVERT_STATE";;
*) exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `if [ "$1" = check ]; then exit 0; fi
if [ "$1" = info ] && [ "$3" = --backing-chain ]; then
  head="$VMHOST_REVERT_CURRENT_HEAD"
  if [ -f "$VMHOST_REVERT_STATE" ]; then head="$VMHOST_REVERT_HEAD"; fi
  printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s","full-backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]\n' "$head" "$VMHOST_REVERT_BASE" "$VMHOST_REVERT_BASE" "$VMHOST_REVERT_BASE"
  exit 0
fi
if [ "$1" = info ]; then printf '{"format":"qcow2"}\n'; exit 0; fi
exit 2`)
	capture.NativeXMLSHA256, err = managedSnapshotXMLDigest(context.Background(), vm.ID, managedSnapshotNativeName(captureCommand.OperationID), capture)
	if err != nil {
		t.Fatal(err)
	}
	createIntent, err := managedSnapshotIntentDigest(captureCommand, capture)
	if err != nil {
		t.Fatal(err)
	}
	_, _, createReservation := managedRecoveryEntryForTest(vm, captureCommand.OperationID)
	createReservation.IntentSHA256 = createIntent
	createReservation.SpecRevision = vm.Revision
	descriptor, err := managedSnapshotDescriptor(captureCommand, createReservation, capture)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage-seed", Kind: "storage-register", Storage: &storage}, AppliedStorage: &storage,
		Result: protocol.Result{OperationID: "storage-seed", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.saveSnapshotJournal(managedJournal{Command: captureCommand, Snapshot: &capture, RecoveryReservation: &createReservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Result: protocol.Result{OperationID: captureCommand.OperationID, Status: "succeeded"}, Stage: "snapshot-completed",
		Disks: []string{capturedHead}, DiskChains: [][]string{{capturedHead, base}}, Targets: targets, Domain: baseXML}); err != nil {
		t.Fatal(err)
	}
	currentVM := vm
	currentVM.Name = "renamed-after-capture"
	currentVM.Tags = []string{"preserve-current-tag"}
	currentVM.Revision++
	currentXML, err := testDomainXML(currentVM, nil, []string{capturedHead}, "")
	if err != nil {
		t.Fatal(err)
	}
	postXML := mustRevertDomainXML(t, currentXML, currentVM.Name, revertHead)
	t.Setenv("VMHOST_REVERT_BEFORE_XML", string(currentXML))
	t.Setenv("VMHOST_REVERT_XML", string(postXML))
	currentTargets, mediaTarget, driversTarget := managedTargets(currentVM)
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "current-update", Kind: "vm-update", VM: &currentVM},
		Result: protocol.Result{OperationID: "current-update", Status: "succeeded"}, Stage: "defined", Disks: []string{capturedHead},
		DiskChains: [][]string{{capturedHead, base}}, Targets: currentTargets, MediaTarget: mediaTarget, DriversTarget: driversTarget, Domain: currentXML}); err != nil {
		t.Fatal(err)
	}
	targetDescriptorHash, err := protocol.ClusterVMSnapshotDescriptorSHA256(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	targetJournalBytes, err := readSmall(filepath.Join(e.stateDir, descriptor.ID+".json"), managedSnapshotJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	targetJournalHash := sha256.Sum256(targetJournalBytes)
	resultSpec, err := protocol.ClusterVMSnapshotRevertSpec(*captureCommand.VM, currentVM)
	if err != nil {
		t.Fatal(err)
	}
	currentObservation := managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: mustSnapshotDefinitionDigest(t, currentXML),
		Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: capturedHead, Layers: []string{capturedHead, base}}}}
	revertCommand := protocol.Command{OperationID: "snapshot-revert-effect-absent", Kind: "snapshot-revert", VM: &currentVM,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: descriptor.ID, Target: &descriptor}}
	revertRecord := managedSnapshotRevertRecord{
		TargetSnapshotID: descriptor.ID, TargetSnapshotSHA256: targetDescriptorHash,
		TargetJournalSHA256: hex.EncodeToString(targetJournalHash[:]), TargetNativeXMLSHA256: capture.NativeXMLSHA256,
		CurrentSnapshotBefore: "nex-prior-point", CreatedAt: time.Now().UTC(), CapturedSpec: vm, ResultSpec: resultSpec,
		BeforeDomain: currentXML, TargetDomain: append([]byte(nil), capture.BeforeDomain...), Before: currentObservation,
		TargetBefore: capture.Before, Target: capture.Before,
	}
	intent, err := managedSnapshotRevertIntentDigest(revertCommand, revertRecord)
	if err != nil {
		t.Fatal(err)
	}
	currentSpecJSON, _ := json.Marshal(revertCommand.VM)
	currentDiskJSON, _ := json.Marshal(revertCommand.VM.Disks)
	resultSpecJSON, _ := json.Marshal(resultSpec)
	currentSpecHash, currentDiskHash, resultHash := sha256.Sum256(currentSpecJSON), sha256.Sum256(currentDiskJSON), sha256.Sum256(resultSpecJSON)
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: revertCommand.OperationID, Kind: "snapshot-revert", OwnerOperationOrder: createReservation.OwnerOperationOrder + 1,
		ClusterID: currentVM.ClusterID, VMID: currentVM.ID, OwnerHostID: currentVM.HostID, Epoch: createReservation.Epoch,
		SpecRevision: currentVM.Revision, SpecSHA256: hex.EncodeToString(currentSpecHash[:]),
		DiskIdentitySHA256: hex.EncodeToString(currentDiskHash[:]), IntentSHA256: intent,
		TargetSnapshotID: descriptor.ID, TargetSnapshotSHA256: targetDescriptorHash, ResultSpecSHA256: hex.EncodeToString(resultHash[:]),
	}
	if err := e.saveSnapshotJournal(managedJournal{
		Command: revertCommand, SnapshotRevert: &revertRecord, RecoveryReservation: &reservation,
		RecoveryStage: "native", Stage: "snapshot-revert-native", Result: protocol.Result{OperationID: revertCommand.OperationID, Status: "pending"},
		Disks: []string{capturedHead}, DiskChains: [][]string{{capturedHead, base}}, Targets: currentTargets, Domain: currentXML,
	}); err != nil {
		t.Fatal(err)
	}
	settleCalls := 0
	result, err := e.RevertStoppedSnapshot(context.Background(), revertCommand,
		func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
			t.Fatal("effect-absent resume must not reserve again")
			return protocol.ClusterVMRecoveryReservation{}, errors.New("unexpected reserve")
		},
		func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
			settleCalls++
			if evidence.Outcome != "completed" {
				return errors.New("unexpected outcome")
			}
			return nil
		})
	if err != nil || result.Status != "succeeded" || settleCalls != 1 {
		t.Fatalf("effect-absent resume result=%+v settle=%d err=%v", result, settleCalls, err)
	}
	raw, readErr := os.ReadFile(logPath)
	if readErr != nil || strings.Count(string(raw), "snapshot-revert") != 1 {
		t.Fatalf("effect-absent resume must re-run snapshot-revert once: calls=%q err=%v", raw, readErr)
	}
	replay, err := e.RevertStoppedSnapshot(context.Background(), revertCommand,
		func(context.Context, protocol.Command, string, protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
			return protocol.ClusterVMRecoveryReservation{}, errors.New("unexpected reserve")
		},
		func(context.Context, protocol.ClusterVMRecoveryEvidence) error {
			t.Fatal("settled replay must not settle again")
			return errors.New("unexpected settle")
		})
	if err != nil || replay.Status != "succeeded" {
		t.Fatalf("settled replay=%+v err=%v", replay, err)
	}
	raw, _ = os.ReadFile(logPath)
	if strings.Count(string(raw), "snapshot-revert") != 1 {
		t.Fatalf("settled replay repeated native revert: %q", raw)
	}
}

func TestSnapshotRevertSettleFailedBeforeEffectsSetsFailedStatus(t *testing.T) {
	e, completed, _ := managedSnapshotRevertFixture(t)
	completed.RecoveryStage = "failed-before-effects"
	completed.RecoveryOutcome = "failed-before-effects"
	completed.Stage = "snapshot-revert-failed-before-effects"
	completed.CurrentProjection = nil
	completed.SnapshotRevert.ObservedAfter = nil
	completed.SnapshotRevert.ObservedDomain = nil
	completed.SnapshotRevert.ObservedTargetNativeXMLSHA256 = ""
	completed.Result.Status = "pending"
	if err := e.saveSnapshotJournal(completed); err != nil {
		t.Fatal(err)
	}
	settleCalls := 0
	result, err := e.settleSnapshotRevert(context.Background(), completed, func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		settleCalls++
		if evidence.Outcome != "failed-before-effects" || evidence.Reservation != *completed.RecoveryReservation {
			t.Fatalf("settle evidence=%#v", evidence)
		}
		return nil
	})
	if err != nil || result.Status != "failed" || settleCalls != 1 {
		t.Fatalf("failed-before-effects settle result=%+v settle=%d err=%v", result, settleCalls, err)
	}
	settled, err := e.readJournal(completed.Command.OperationID + ".json")
	if err != nil || !settled.RecoverySettled || settled.Result.Status != "failed" {
		t.Fatalf("settled journal status=%q settled=%v err=%v", settled.Result.Status, settled.RecoverySettled, err)
	}
}

func TestManagedPowerAfterSettledSnapshotPredecessorExecutes(t *testing.T) {
	e, vm, reservation := managedRecoveryFixture(t)
	registerPowerTestNetworks(t, e, vm)
	seed, err := e.readJournal("create-seed.json")
	if err != nil {
		t.Fatal(err)
	}
	_, capture, _ := managedRecoveryEntryForTest(vm, "snapshot-chain-seed")
	seed.Disks, seed.DiskChains = snapshotObservationProjection(capture.Before)
	seed.Targets = managedSnapshotTargets(capture.Before)
	seed.Domain = append([]byte(nil), capture.BeforeDomain...)
	if err := e.save(seed); err != nil {
		t.Fatal(err)
	}
	point, err := e.readJournal(reservation.OperationID + ".json")
	if err != nil {
		t.Fatal(err)
	}
	point.RecoverySettled = true
	point.Result.Status = "succeeded"
	if err := e.saveSnapshotJournal(point); err != nil {
		t.Fatal(err)
	}
	e.observeChains = func(_ context.Context, _ []managedJournal, current managedJournal) ([][]string, error) {
		return cloneDiskChains(current.DiskChains), nil
	}
	log := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("VMHOST_REVERT_POWER_LOG", log)
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
start) echo start >> "$VMHOST_REVERT_POWER_LOG";;
*) exit 2;; esac`)
	command := protocol.Command{OperationID: "start-after-snapshot", Kind: "vm-power", Power: &protocol.VMPowerRequest{
		VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start", AfterOperationID: reservation.OperationID,
	}}
	result, err := e.Execute(context.Background(), command, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("start after settled snapshot predecessor=%+v err=%v", result, err)
	}
	calls, err := os.ReadFile(log)
	if err != nil || string(calls) != "start\n" {
		t.Fatalf("settled snapshot predecessor did not permit one start: calls=%q err=%v", calls, err)
	}
}

func TestManagedPowerAfterSettledSnapshotRevertPredecessorExecutes(t *testing.T) {
	e, revertCommand, resultSpec, log := runSnapshotRevertExecutorStageTest(t, true)
	e.observeChains = func(_ context.Context, _ []managedJournal, current managedJournal) ([][]string, error) {
		return cloneDiskChains(current.DiskChains), nil
	}
	command := protocol.Command{OperationID: "start-after-settled-revert", Kind: "vm-power", Power: &protocol.VMPowerRequest{
		VMID: resultSpec.ID, ClusterID: resultSpec.ClusterID, HostID: resultSpec.HostID, Action: "start", AfterOperationID: revertCommand.OperationID,
	}}
	result, err := e.Execute(context.Background(), command, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("start after settled snapshot-revert predecessor=%+v err=%v", result, err)
	}
	calls, err := os.ReadFile(log)
	if err != nil || strings.Count(string(calls), "start") != 1 || strings.Contains(string(calls), "snapshot-revert") {
		t.Fatalf("settled snapshot-revert predecessor did not permit one start: calls=%q err=%v", calls, err)
	}
}

func TestManagedPowerAfterFailedExplicitPredecessorRefusesBeforeEffects(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		wrongVM      bool
	}{
		{name: "failed", status: "failed"},
		{name: "pending", status: "pending"},
		{name: "needs-attention", status: "needs_attention"},
		{name: "wrong-vm", status: "succeeded", wrongVM: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := managedTestEngine(filepath.Join(t.TempDir(), "managed"))
			if err := os.MkdirAll(e.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			vm := managedTestVM()
			predecessorVM := vm
			predecessorVM.Revision++
			if tc.wrongVM {
				predecessorVM.ID = "11111111-2222-4333-a444-555555555555"
				predecessorVM.Folder = testVMFolder(predecessorVM)
			}
			predecessor := protocol.Command{OperationID: "older-update-" + tc.name, Kind: "vm-update", VM: &predecessorVM}
			if err := e.save(managedJournal{
				Command: predecessor,
				Result:  protocol.Result{OperationID: predecessor.OperationID, Status: tc.status, Error: "definition unavailable"}, Stage: "update-interrupted",
			}); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(t.TempDir(), "virsh.log")
			t.Setenv("VMHOST_REVERT_POWER_LOG", log)
			fakeCommand(t, "virsh", `echo called >> "$VMHOST_REVERT_POWER_LOG"; exit 2`)
			command := protocol.Command{OperationID: "start-after-" + tc.name, Kind: "vm-power", Power: &protocol.VMPowerRequest{
				VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start", AfterOperationID: predecessor.OperationID,
			}}
			result, err := e.Execute(context.Background(), command, nil)
			if err != nil || result.Status != "failed" || result.Error == "" {
				t.Fatalf("start after explicit %s predecessor=%+v err=%v", tc.name, result, err)
			}
			if _, err := os.Stat(log); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("power command reached native host despite %s predecessor: %v", tc.name, err)
			}
		})
	}
}

func mustRevertDomainXML(t *testing.T, raw []byte, name, source string) []byte {
	t.Helper()
	var domain managedDomain
	if err := xml.Unmarshal(raw, &domain); err != nil {
		t.Fatal(err)
	}
	domain.Name = name
	for i := range domain.Devices.Disks {
		if domain.Devices.Disks[i].Readonly == nil && domain.Devices.Disks[i].Device != "cdrom" && domain.Devices.Disks[i].Source != nil {
			if domain.Devices.Disks[i].Type == "block" {
				domain.Devices.Disks[i].Source.Dev = source
			} else {
				domain.Devices.Disks[i].Source.File = source
			}
		}
	}
	b, err := xml.Marshal(domain)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustSnapshotDefinitionDigest(t *testing.T, raw []byte) string {
	t.Helper()
	digest, err := snapshotDefinitionDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestValidateManagedSnapshotRevertRecordAllowsEmptyDescription(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	captured := vm
	current := vm
	current.Revision = vm.Revision + 1
	current.Name = "after-edit"
	result, err := protocol.ClusterVMSnapshotRevertSpec(captured, current)
	if err != nil {
		t.Fatal(err)
	}
	target := protocol.ClusterVMSnapshot{
		ID: "snap-empty-desc", VMID: vm.ID, Name: "point",
		CreatedAt: time.Now().UTC().Truncate(time.Second), SpecRevision: captured.Revision,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
	}
	command := protocol.Command{OperationID: "revert-empty-desc", Kind: "snapshot-revert", VM: &current,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
	before := snapshotObservationFixture()
	raw := snapshotBeforeDomainFixture()
	record := managedSnapshotRevertRecord{
		TargetSnapshotID: target.ID, TargetSnapshotSHA256: managedSnapshotDescriptorDigest(target),
		TargetJournalSHA256: strings.Repeat("c", 64), TargetNativeXMLSHA256: strings.Repeat("d", 64),
		TargetNativeIdentity: &managedSnapshotNativeIdentity{Description: "", CreationTime: "1790407671"},
		CreatedAt:            time.Now().UTC(), BeforeDomain: raw, Before: before, TargetDomain: raw, TargetBefore: before, Target: before,
		CapturedSpec: captured, ResultSpec: result,
	}
	if err := validateManagedSnapshotRevertRecord(command, record); err != nil {
		t.Fatalf("empty native description rejected: %v", err)
	}
	record.TargetNativeIdentity.CreationTime = ""
	if err := validateManagedSnapshotRevertRecord(command, record); err == nil {
		t.Fatal("accepted missing creation time")
	}
}

// A running capture's metadata saves the guest's live definition as domain (its CPU
// expanded by libvirt) and the persistent one as inactiveDomain. Core's revert of volumes defined
// the live one, pinning the expanded CPU and differing from the definition the capture recorded.
func TestVolumeRevertOfARunningCaptureRestoresThePersistentDefinition(t *testing.T) {
	vm := managedTestVM()
	dir := t.TempDir()
	base := filepath.Join(dir, "disk-0.qcow2")
	defined := filepath.Join(dir, "defined.xml")
	body := func(cpu string) string {
		return `<name>guest</name><uuid>` + vm.ID + `</uuid>` + cpu + `<devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='` + base + `'/><target dev='vda' bus='virtio'/></disk></devices>`
	}
	native := `<domainsnapshot><name>nex-snap-running-1</name><state>disk-snapshot</state><creationTime>1792074880</creationTime><memory snapshot='no'/>` +
		`<disks><disk name='vda' snapshot='external' type='file'><source file='` + base + `.overlay'/></disk></disks>` +
		`<domain type='kvm'>` + body(`<cpu mode='custom' match='exact' check='full'><model fallback='forbid'>Skylake-Client-IBRS</model></cpu>`) + `</domain>` +
		`<inactiveDomain type='kvm'>` + body(`<cpu mode='host-model' check='none'/>`) + `</inactiveDomain></domainsnapshot>`
	t.Setenv("VMHOST_NATIVE", native)
	t.Setenv("VMHOST_DEFINED", defined)
	fakeCommand(t, "virsh", `case "$3" in
snapshot-dumpxml) printf '%s' "$VMHOST_NATIVE";;
define) cp "$4" "$VMHOST_DEFINED";;
snapshot-current) ;;
*) exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `[ "$1" = create ] && : > "$9"`)
	command := protocol.Command{OperationID: "revert-running-1", Kind: "snapshot-revert", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snap-running-1"}}
	captured := vm
	captured.Name = "guest"
	record := managedSnapshotRevertRecord{CapturedSpec: captured, ResultSpec: captured,
		Target: managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: base}}}}
	if err := runVolumeSnapshotRevert(context.Background(), command, record); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(defined)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(b); !strings.Contains(got, `<cpu mode='host-model' check='none'/>`) || strings.Contains(got, "Skylake") {
		t.Fatalf("revert defined the running guest's live definition:\n%s", got)
	}
}

// The definition a point saved can carry libvirt's <backingStore> record of the point's
// disk chain. Core's revert of volumes put its new layer in that disk's source and kept the
// record, so the reverted VM ran on the new layer over the point disk's own backing: the point's
// disk was left out of the chain the guest saw.
func TestVolumeRevertDefinitionKeepsThePointsDiskUnderTheNewLayer(t *testing.T) {
	vm := managedTestVM()
	dir := t.TempDir()
	base, point := filepath.Join(dir, "disk-0.qcow2"), filepath.Join(dir, "running-2-vda.qcow2")
	defined := filepath.Join(dir, "defined.xml")
	native := `<domainsnapshot><name>nex-snap-stopped-1</name><state>shutoff</state><creationTime>1792092510</creationTime><memory snapshot='no'/>` +
		`<disks><disk name='vda' snapshot='external' type='file'><source file='` + point + `.overlay'/></disk></disks>` +
		`<domain type='kvm'><name>guest</name><uuid>` + vm.ID + `</uuid><devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/>` +
		`<source file='` + point + `'/><backingStore type='file'><format type='qcow2'/><source file='` + base + `'/><backingStore/></backingStore>` +
		`<target dev='vda' bus='virtio'/></disk></devices></domain></domainsnapshot>`
	t.Setenv("VMHOST_NATIVE", native)
	t.Setenv("VMHOST_DEFINED", defined)
	fakeCommand(t, "virsh", `case "$3" in
snapshot-dumpxml) printf '%s' "$VMHOST_NATIVE";;
define) cp "$4" "$VMHOST_DEFINED";;
snapshot-current) ;;
*) exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `[ "$1" = create ] && : > "$9"`)
	command := protocol.Command{OperationID: "revert-223099435", Kind: "snapshot-revert", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snap-stopped-1"}}
	captured := vm
	captured.Name = "guest"
	record := managedSnapshotRevertRecord{CapturedSpec: captured, ResultSpec: captured,
		Target: managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: point}}}}
	if err := runVolumeSnapshotRevert(context.Background(), command, record); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(defined)
	if err != nil {
		t.Fatal(err)
	}
	tip, err := snapshotRevertTip(command, record.Target.Disks[0])
	if err != nil {
		t.Fatal(err)
	}
	if chain := diskChainNames(t, string(b)); chain[0] != tip || len(chain) > 1 && chain[1] != point {
		t.Fatalf("reverted definition names chain %v; want %s, then %s if any backing is named:\n%s", chain, tip, point, b)
	}
}

// volumeRevertLab fakes a VM on shared LVM for the reference scan and LVM: lvs
// lists the VM's volumes, qemu-img answers each layer's backing chain, and virsh answers the
// persistent definition's disk head and each point's metadata.
type volumeRevertLab struct {
	vm      protocol.VMCreateSpec
	dir     string
	base    string
	parents map[string]string
	volumes map[string]bool
	calls   *[]string
}

// newVolumeRevertLab starts the lab with the VM's disk and NVRAM volumes.
func newVolumeRevertLab(t *testing.T) *volumeRevertLab {
	t.Helper()
	vm := managedTestVM()
	lab := &volumeRevertLab{vm: vm, dir: t.TempDir(), base: lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0)), parents: map[string]string{},
		volumes: map[string]bool{lvmDiskName(vm.ID, 0): true, lvmNVRAMName(vm.ID): true}}
	for _, dir := range []string{"points", "chains"} {
		if err := os.Mkdir(filepath.Join(lab.dir, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	lab.writeChain(t, lab.base)
	t.Setenv("VMHOST_LAB", lab.dir)
	fakeCommand(t, "qemu-img", `[ "$1" = info ] && cat "$VMHOST_LAB/chains/${5##*/}"`)
	fakeCommand(t, "virsh", `case "$3" in
dumpxml) cat "$VMHOST_LAB/domain.xml";;
snapshot-list) ls "$VMHOST_LAB/points";;
snapshot-dumpxml) cat "$VMHOST_LAB/points/$5";;
*) exit 2;;
esac`)
	lab.calls = fakeLVM(t, lab.volumes)
	return lab
}

func (lab *volumeRevertLab) writeChain(t *testing.T, layer string) {
	t.Helper()
	var chain []map[string]string
	for path := layer; path != ""; path = lab.parents[path] {
		image := map[string]string{"filename": path, "format": "qcow2"}
		if lab.parents[path] != "" {
			image["backing-filename"] = lab.parents[path]
		}
		chain = append(chain, image)
	}
	b, err := json.Marshal(chain)
	if err == nil {
		err = os.WriteFile(filepath.Join(lab.dir, "chains", filepath.Base(layer)), b, 0600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// layer is the volume operationID puts over vda.
func (lab *volumeRevertLab) layer(t *testing.T, operationID string) string {
	t.Helper()
	path, err := snapshotOverlayPath("/dev/"+lvmTestVG, lab.vm.ID, operationID, "vda")
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// add creates the volume operationID puts over parent.
func (lab *volumeRevertLab) add(t *testing.T, operationID, parent string) string {
	t.Helper()
	path := lab.layer(t, operationID)
	lab.parents[path], lab.volumes[filepath.Base(path)] = parent, true
	lab.writeChain(t, path)
	return path
}

func (lab *volumeRevertLab) domain(head string) string {
	return `<domain type='kvm'><name>guest</name><uuid>` + lab.vm.ID + `</uuid><devices><disk type='block' device='disk'>` +
		`<driver name='qemu' type='qcow2'/><source dev='` + head + `'/><target dev='vda' bus='virtio'/></disk></devices></domain>`
}

// head sets the disk head of the VM's definition.
func (lab *volumeRevertLab) head(t *testing.T, head string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(lab.dir, "domain.xml"), []byte(lab.domain(head)), 0600); err != nil {
		t.Fatal(err)
	}
}

// point records the metadata of a point captured on saved, whose capture created overlay.
func (lab *volumeRevertLab) point(t *testing.T, snapshotID, overlay, saved string) {
	t.Helper()
	name := managedSnapshotNativeName(snapshotID)
	if err := os.WriteFile(filepath.Join(lab.dir, "points", name), []byte(`<domainsnapshot><name>`+name+`</name><state>shutoff</state>`+
		`<memory snapshot='no'/><disks><disk name='vda' snapshot='external' type='block'><driver type='qcow2'/><source dev='`+overlay+`'/></disk></disks>`+
		lab.domain(saved)+`</domainsnapshot>`), 0600); err != nil {
		t.Fatal(err)
	}
}

// completedVolumeRevert is the journal of a completed revert to the point snapshotID on disk.
func completedVolumeRevert(vm protocol.VMCreateSpec, operationID, snapshotID, disk string) managedJournal {
	return managedJournal{Command: protocol.Command{OperationID: operationID, Kind: "snapshot-revert", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: snapshotID}},
		RecoveryStage: "completed", SnapshotRevert: &managedSnapshotRevertRecord{Target: managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: disk}}}}}
}

// labAfterReverts creates running-1, running-2 and stopped-1, then reverts to
// running-1 and stopped-1. It returns both journals and the corresponding layers t1 and t2.
func labAfterReverts(t *testing.T) (lab *volumeRevertLab, js []managedJournal, t1, t2 string) {
	lab = newVolumeRevertLab(t)
	o1 := lab.add(t, "snap-running-1", lab.base)
	o2 := lab.add(t, "snap-running-2", o1)
	s1 := lab.add(t, "snap-stopped-1", o2)
	t1, t2 = lab.add(t, "revert-to-running-1", lab.base), lab.add(t, "revert-to-stopped-1", o2)
	lab.point(t, "snap-running-1", o1, lab.base)
	lab.point(t, "snap-running-2", o2, o1)
	lab.point(t, "snap-stopped-1", s1, o2)
	lab.head(t, t2)
	js = []managedJournal{completedVolumeRevert(lab.vm, "revert-to-running-1", "snap-running-1", lab.base),
		completedVolumeRevert(lab.vm, "revert-to-stopped-1", "snap-stopped-1", o2)}
	return lab, js, t1, t2
}

// deleteEveryLabPoint deletes the current point each time. The fake consolidates
// the head into its parent and drops metadata before the real cleanup runs.
func deleteEveryLabPoint(t *testing.T, lab *volumeRevertLab, js []managedJournal) {
	t.Helper()
	ctx := context.Background()
	e := NewManaged(t.TempDir())
	o1, o2, s1, t2 := lab.layer(t, "snap-running-1"), lab.layer(t, "snap-running-2"), lab.layer(t, "snap-stopped-1"), lab.layer(t, "revert-to-stopped-1")
	for _, step := range []struct{ snapshotID, head, discarded string }{
		{"snap-stopped-1", t2, s1}, {"snap-running-2", o2, ""}, {"snap-running-1", o1, ""},
	} {
		lab.head(t, lab.parents[step.head])
		if err := os.Remove(filepath.Join(lab.dir, "points", managedSnapshotNativeName(step.snapshotID))); err != nil {
			t.Fatal(err)
		}
		left, err := revertLayersLeft(ctx, js, lab.vm.ID)
		if err != nil {
			t.Fatal(err)
		}
		record := managedSnapshotDeleteRecord{DiscardedOverlays: left,
			TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: step.head, Parent: lab.parents[step.head]}}}
		if step.discarded != "" {
			record.DiscardedOverlays = append(record.DiscardedOverlays, managedSnapshotDeleteOverlay{Target: "vda", Path: step.discarded})
		}
		if err := e.unlinkUnreferencedSnapshotOverlays(ctx, lab.vm.ID, &record); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{lvmDiskName(lab.vm.ID, 0), lvmNVRAMName(lab.vm.ID)}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(lab.volumes)); !slices.Equal(got, want) {
		t.Fatalf("volumes after deleting every point %v, want only the disk and NVRAM %v", got, want)
	}
}

// Shared LVM must match libvirt's revert behavior and remove the replaced
// <revertDisks> layer when reverting away from a point.
func TestVolumeRevertRemovesTheHeadItReplaced(t *testing.T) {
	ctx := context.Background()
	lab, js, t1, _ := labAfterReverts(t)
	// The revert to stopped-1 replaces t1, the layer over running-1, then the current point.
	before := managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: t1}}}
	heads := snapshotRevertReplacedHeads(js[:1], lab.vm.ID, managedSnapshotNativeName("snap-running-1"), before)
	if !slices.Equal(heads, []string{t1}) {
		t.Fatalf("revert to stopped-1 plans to replace %v, want %s", heads, t1)
	}
	if heads := snapshotRevertReplacedHeads(js[:1], lab.vm.ID, managedSnapshotNativeName("snap-stopped-1"), before); heads != nil {
		t.Fatalf("planned to remove %v, a layer over a point other than the current one", heads)
	}
	// Interrupted after the journal holds the new head but before the removal: the replay finishes it.
	lvm := nativeRun
	nativeRun = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "lvremove" {
			return nil, errors.New("host lost power")
		}
		return lvm(ctx, name, args...)
	}
	if err := removeReplacedRevertHeads(ctx, lab.vm.ID, heads, js); err == nil || !lab.volumes[filepath.Base(t1)] {
		t.Fatalf("interrupted removal: err=%v volumes=%v", err, lab.volumes)
	}
	nativeRun = lvm
	if err := removeReplacedRevertHeads(ctx, lab.vm.ID, heads, js); err != nil || lab.volumes[filepath.Base(t1)] {
		t.Fatalf("replayed removal: err=%v volumes=%v", err, lab.volumes)
	}
	if !slices.ContainsFunc(*lab.calls, func(call string) bool { return strings.HasPrefix(call, "lvchange --activate ey ") }) {
		t.Fatalf("removed without proving this host holds the VM's volumes: %q", *lab.calls)
	}
	deleteEveryLabPoint(t, lab, js)
}

// A replaced head a point still uses stays. Here a point was captured after the revert
// to running-1, so its saved definition names that revert's layer.
func TestVolumeRevertKeepsAReplacedHeadAPointUses(t *testing.T) {
	lab, js, t1, _ := labAfterReverts(t)
	lab.point(t, "snap-after-revert", lab.add(t, "snap-after-revert", t1), t1)
	if err := removeReplacedRevertHeads(context.Background(), lab.vm.ID, []string{t1}, js); err != nil {
		t.Fatal(err)
	}
	if !lab.volumes[filepath.Base(t1)] || slices.ContainsFunc(*lab.calls, func(call string) bool { return strings.HasPrefix(call, "lvremove") }) {
		t.Fatalf("removed a layer a point uses: volumes=%v calls=%q", lab.volumes, *lab.calls)
	}
}

func TestMixedStorageRevertCleansOnlyItsUnreferencedPreviousTips(t *testing.T) {
	for _, referenced := range []bool{false, true} {
		t.Run(strconv.FormatBool(referenced), func(t *testing.T) {
			l, record, _ := mixedOrphanRevert(t)
			prior := managedJournal{Command: protocol.Command{OperationID: "revert-0", Kind: "snapshot-revert", VM: &l.vm,
				Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snapshot-p"}}, RecoveryStage: "completed",
				SnapshotRevert: &managedSnapshotRevertRecord{Target: record.Target}}
			js := []managedJournal{prior}
			heads := snapshotRevertReplacedHeads(js, l.vm.ID, "nex-snapshot-p", record.Before)
			if len(heads) != 2 {
				t.Fatalf("mixed revert omitted a replaced head: %v", heads)
			}
			domain := record.TargetDomain
			if referenced {
				domain = record.BeforeDomain
			}
			t.Setenv("VMHOST_CLEANUP_DOMAIN", string(domain))
			t.Setenv("VMHOST_CLEANUP_POINT", string(l.points["snapshot-p"]))
			fakeCommand(t, "virsh", `case "$3" in
dumpxml) printf '%s' "$VMHOST_CLEANUP_DOMAIN";;
snapshot-list) echo nex-snapshot-p;;
snapshot-dumpxml) printf '%s' "$VMHOST_CLEANUP_POINT";;
*) exit 2;;
esac`)
			// A recorded path alone cannot authorize deleting a file from another operation.
			if err := removeReplacedRevertHeads(context.Background(), l.vm.ID, heads[1:], nil); err == nil || !l.exists(heads[1]) {
				t.Fatalf("unproven file cleanup was accepted: %v", err)
			}
			for range 2 {
				if err := removeReplacedRevertHeads(context.Background(), l.vm.ID, heads, js); err != nil {
					t.Fatal(err)
				}
			}
			for _, head := range heads {
				if l.exists(head) != referenced {
					t.Fatalf("referenced=%v left head %s present=%v", referenced, head, l.exists(head))
				}
			}
			for _, disk := range record.Target.Disks {
				if !l.exists(disk.Source) {
					t.Fatalf("cleanup removed a retained disk: %s", disk.Source)
				}
			}
		})
	}
}

func TestSnapshotRevertPreservesMigrationTPMContainer(t *testing.T) {
	e, command, _, _, _ := snapshotRevertStageFixture(t, snapshotRevertStage{migratedTPM: true})
	before, err := e.readJournal("current-update.json")
	if err != nil || before.TPMContainer == "" || filepath.Base(before.TPMContainer) == "tpm.img" {
		t.Fatalf("migration override fixture: %q, %v", before.TPMContainer, err)
	}
	result, err := e.RevertStoppedSnapshot(context.Background(), command, noSnapshotRevertReserve,
		func(context.Context, protocol.ClusterVMRecoveryEvidence) error { return nil })
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("revert failed: %+v, %v", result, err)
	}
	completed, err := e.readJournal(command.OperationID + ".json")
	if err != nil || completed.TPMContainer != before.TPMContainer {
		t.Fatalf("revert lost durable TPM override: %q, %v", completed.TPMContainer, err)
	}
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	if got := vmTPMContainer(js, command.VM.ID); got != before.TPMContainer {
		t.Fatalf("current TPM after revert = %q, want migration container %q", got, before.TPMContainer)
	}
}

func TestVolumeSnapshotRevertValidatesAndReallocatesNativeRuntimeState(t *testing.T) {
	for _, unsafe := range []bool{false, true} {
		t.Run(strconv.FormatBool(unsafe), func(t *testing.T) {
			vm := managedTestVM()
			dir := t.TempDir()
			base, defined, effects := filepath.Join(dir, "base.qcow2"), filepath.Join(dir, "defined.xml"), filepath.Join(dir, "effects")
			body := `<name>guest</name><uuid>` + vm.ID + `</uuid><devices><disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='` + base + `'/><target dev='vda' bus='virtio'/></disk>` +
				`<interface type='bridge'><mac address='52:54:00:aa:bb:cc'/><source bridge='br-guest'/><target dev='vnet-old'/><model type='virtio'/></interface>` +
				`<channel type='unix'><source mode='bind' path='/var/lib/libvirt/qemu/channel/target/domain-7-old/org.qemu.guest_agent.0'/><target type='virtio' name='org.qemu.guest_agent.0'/></channel>` +
				`<graphics type='vnc' socket='/var/lib/libvirt/qemu/domain-7-old/vnc.sock'><listen type='socket' socket='/var/lib/libvirt/qemu/domain-7-old/vnc.sock'/></graphics></devices>` +
				`<seclabel type='dynamic' model='dac' relabel='yes'><label>+64055:+64055</label></seclabel><metadata><app:state xmlns:app='urn:example:metadata'>preserved</app:state></metadata>`
			body = `<!-- <name>guest</name> -->` + strings.Replace(body, "<source file='"+base+"'/>", `<!-- <source file='`+base+`'/> --><source file="`+base+`"/>`, 1)
			if unsafe {
				body = strings.Replace(body, "</devices>", `<filesystem type='mount'><source dir='/etc'/><target dir='host'/></filesystem></devices>`, 1)
			}
			native := `<domainsnapshot><name>` + managedSnapshotNativeName("safe") + `</name><state>shutoff</state><creationTime>1792092510</creationTime><memory snapshot='no'/>` +
				`<disks><disk name='vda' snapshot='external' type='file'><driver type='qcow2'/><source file='` + base + `.overlay'/></disk></disks>` +
				`<domain type='kvm'>` + body + `</domain></domainsnapshot>`
			t.Setenv("VMHOST_NATIVE", native)
			t.Setenv("VMHOST_DEFINED", defined)
			t.Setenv("VMHOST_EFFECTS", effects)
			fakeCommand(t, "virsh", `case "$3" in
snapshot-dumpxml) printf '%s' "$VMHOST_NATIVE";;
define) cp "$4" "$VMHOST_DEFINED";;
snapshot-current) ;;
*) exit 2;;
esac`)
			fakeCommand(t, "qemu-img", `echo effect >> "$VMHOST_EFFECTS"; [ "$1" = create ] && : > "$9"`)
			command := protocol.Command{OperationID: "revert-runtime", Kind: "snapshot-revert", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "safe"}}
			captured := vm
			captured.Name = "guest"
			result := captured
			result.Name = "renamed"
			record := managedSnapshotRevertRecord{CapturedSpec: captured, ResultSpec: result,
				Target: managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: base}}}}
			err := runVolumeSnapshotRevert(context.Background(), command, record)
			if unsafe {
				if err == nil {
					t.Fatal("defined an unvalidated filesystem device")
				}
				if !strings.Contains(err.Error(), "unsupported effects") {
					t.Fatalf("unsafe fixture did not reach executable XML validation: %v", err)
				}
				if _, err := os.Stat(effects); !os.IsNotExist(err) {
					t.Fatal("unsafe saved definition reached disk effects")
				}
				if _, err := os.Stat(defined); !os.IsNotExist(err) {
					t.Fatal("unsafe saved definition reached virsh define")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(defined)
			if err != nil {
				t.Fatal(err)
			}
			domain := parseDomain(t, raw)
			tip, err := snapshotRevertTip(command, record.Target.Disks[0])
			if err != nil {
				t.Fatal(err)
			}
			if domain.Name != result.Name || domain.Devices.Disks[0].Source.File != tip {
				t.Fatalf("comments diverted the actual name/source edits: %+v", domain)
			}
			for _, old := range []string{"domain-7-old", "vnet-old", "seclabel", "64055"} {
				if strings.Contains(string(raw), old) {
					t.Fatalf("reused host-local runtime state %q: %s", old, raw)
				}
			}
			if !strings.Contains(string(raw), "preserved") || !strings.Contains(string(raw), "br-guest") || !strings.Contains(string(raw), "org.qemu.guest_agent.0") {
				t.Fatalf("lost guest configuration or metadata: %s", raw)
			}
		})
	}
}

func TestCompletedSnapshotRevertReopensSharedLVMBeforeReading(t *testing.T) {
	for _, outcome := range []string{"foreign-lock", "foreign-backing", "retained-chain"} {
		t.Run(outcome, func(t *testing.T) {
			e, cmd, resultSpec, reservation, nativeLog := snapshotRevertStageFixture(t, snapshotRevertStage{nativeAlready: true, volumes: true})
			ctx := context.Background()
			j, err := e.readJournal(cmd.OperationID + ".json")
			if err != nil {
				t.Fatal(err)
			}
			record := j.SnapshotRevert
			record.ObservedDomain = []byte(os.Getenv("VMHOST_REVERT_XML"))
			record.ObservedTargetNativeXMLSHA256, err = snapshotRevertNativeXMLDigest(ctx, cmd.VM.ID, managedSnapshotNativeName(cmd.Snapshot.SnapshotID))
			if err != nil {
				t.Fatal(err)
			}
			disk := record.Target.Disks[0]
			base := disk.Source
			disk.Source = os.Getenv("VMHOST_REVERT_HEAD")
			disk.Layers = append([]string{disk.Source}, disk.Layers...)
			record.ObservedAfter = &managedSnapshotObservation{DomainState: "shut off",
				DefinitionSHA256: mustSnapshotDefinitionDigest(t, record.ObservedDomain), Disks: []managedSnapshotDiskObservation{disk}}
			j.RecoveryStage, j.RecoveryOutcome, j.Stage = "completed", "completed", "snapshot-revert-completed"
			j.Disks, j.DiskChains = snapshotObservationProjection(*record.ObservedAfter)
			j.Domain = record.ObservedDomain
			j.CurrentProjection = &managedSnapshotCurrentProjection{Spec: resultSpec, Domain: j.Domain,
				Disks: j.Disks, DiskChains: j.DiskChains, Targets: j.Targets}
			if err := e.saveSnapshotJournal(j); err != nil {
				t.Fatal(err)
			}
			receiptPath := filepath.Join(e.stateDir, cmd.OperationID+".json")
			receipt, err := os.ReadFile(receiptPath)
			if err != nil {
				t.Fatal(err)
			}

			foreign := lvmVolumePath(lvmTestVG, lvmDiskName("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", 0))
			volumes := map[string]bool{filepath.Base(base): false, filepath.Base(disk.Source): false, filepath.Base(foreign): false}
			fakeLVM(t, volumes)
			volumeRun := nativeRun
			active := filepath.Join(t.TempDir(), "active")
			probes := filepath.Join(t.TempDir(), "probes")
			t.Setenv("VMHOST_REVERT_ACTIVE", active)
			t.Setenv("VMHOST_REVERT_PROBES", probes)
			t.Setenv("VMHOST_REVERT_BACKING", base)
			if outcome == "foreign-backing" {
				t.Setenv("VMHOST_REVERT_BACKING", foreign)
			}
			nativeRun = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name != "lvchange" {
					return volumeRun(ctx, name, args...)
				}
				if probe, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, cmd.VM.ID); err == nil {
					managedSnapshotUnlock(probe)
					t.Fatal("volume access ran without the VM snapshot lock")
				}
				if slices.Contains(args, lvmTestVG+"/"+filepath.Base(foreign)) {
					t.Fatal("attempted to activate a foreign VM volume")
				}
				if args[1] == "ey" {
					if outcome == "foreign-lock" {
						return nil, errors.New("exclusive sanlock lease denied")
					}
					if err := os.WriteFile(active, nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return volumeRun(ctx, name, args...)
			}
			fakeCommand(t, "qemu-img", `[ "$1" = info ] && [ -f "$VMHOST_REVERT_ACTIVE" ] || exit 2
printf '%s\n' "$6" >> "$VMHOST_REVERT_PROBES"
if [ "$6" = "$VMHOST_REVERT_HEAD" ]; then
  printf '{"filename":"%s","format":"qcow2","backing-filename":"%s"}\n' "$6" "$VMHOST_REVERT_BACKING"
else
  printf '{"filename":"%s","format":"qcow2"}\n' "$6"
fi`)
			wantError := map[string]string{
				"foreign-lock":    "exclusive sanlock lease denied",
				"foreign-backing": "outside its registered shared LVM volumes",
				// The fake has no udev device nodes. Reaching this check proves that
				// both authorized headers were opened and matched the retained chain.
				"retained-chain": "VM volume is missing or not active on this host",
			}[outcome]
			held, err := managedSnapshotOperationLock(ctx, e.stateDir, cmd.VM.ID)
			if err != nil {
				t.Fatal(err)
			}
			_, busy := e.ClusterVMRecoveryEvidence(ctx, reservation)
			managedSnapshotUnlock(held)
			if busy == nil || !strings.Contains(busy.Error(), "snapshot operation of the VM is in progress") {
				t.Fatalf("inventory evidence during another snapshot operation: %v", busy)
			}
			if _, err := e.ClusterVMRecoveryEvidence(ctx, reservation); err == nil || !strings.Contains(err.Error(), wantError) {
				got, _ := os.ReadFile(probes)
				t.Fatalf("settlement probe got %v, want %q, probes %q, head %q", err, wantError, got, disk.Source)
			}
			for lv, enabled := range volumes {
				if enabled {
					t.Fatalf("settlement probe left %s active", lv)
				}
			}
			if outcome != "foreign-lock" {
				if err := os.Remove(active); err != nil {
					t.Fatal(err)
				}
			}
			result, err := e.RevertStoppedSnapshot(ctx, cmd, noSnapshotRevertReserve,
				func(context.Context, protocol.ClusterVMRecoveryEvidence) error {
					t.Fatal("unverified revert reached settlement")
					return nil
				})
			if err != nil || result.Status != "needs_attention" || result.OperationID != cmd.OperationID || !strings.Contains(result.Error, wantError) {
				t.Fatalf("replay got %+v, %v, want %q", result, err, wantError)
			}
			for lv, enabled := range volumes {
				if enabled {
					t.Fatalf("replay left %s active", lv)
				}
			}
			if got, err := os.ReadFile(probes); outcome == "foreign-lock" && !errors.Is(err, os.ErrNotExist) ||
				outcome == "foreign-backing" && (err != nil || string(got) != strings.Repeat(disk.Source+"\n", 2)) ||
				outcome == "retained-chain" && (err != nil || string(got) != strings.Repeat(disk.Source+"\n"+base+"\n", 2)) {
				t.Fatalf("unexpected disk reads %q, %v", got, err)
			}
			if got, err := os.ReadFile(receiptPath); err != nil || string(got) != string(receipt) {
				t.Fatalf("terminal receipt changed: %v", err)
			}
			if got, err := os.ReadFile(nativeLog); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected native action %q, %v", got, err)
			}
		})
	}
}

// A revert of a VM that is not shut off names it: a paused one needs Force stop, a running one
// can be stopped or reverted with Stop first.
func TestSnapshotRevertOfAPausedVMNamesTheVM(t *testing.T) {
	e, command, _, _, _ := snapshotRevertStageFixture(t, snapshotRevertStage{})
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	current, err := managedCurrent(js, command.VM.ID)
	if err != nil {
		t.Fatal(err)
	}
	target, err := e.snapshotRevertSource(js, *command.Snapshot.Target)
	if err != nil {
		t.Fatal(err)
	}
	for state, want := range map[string]string{
		"paused":  "Force stop " + command.VM.Name + " before reverting it.",
		"running": "Stop " + command.VM.Name + " before reverting it, or choose Stop first.",
	} {
		fakeCommand(t, "virsh", `case "$3" in domstate) echo `+state+`;; esac`)
		if _, err = e.snapshotRevertIntent(context.Background(), command, js, current, target); err == nil || err.Error() != want {
			t.Fatalf("%s VM revert = %v, want %q", state, err, want)
		}
	}
}
