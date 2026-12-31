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
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// runSnapshotDeleteExecutorStageTest deletes the VM's only point; firmware, when set, gives the
// firmware copies the point's capture recorded.
func runSnapshotDeleteExecutorStageTest(t *testing.T, nativeAlready bool, firmware func(vm protocol.VMCreateSpec, vmDir string) []managedSnapshotFirmwareArtifact) (*ManagedEngine, protocol.Command, string) {
	t.Helper()
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	vmDir := filepath.Join(root, "storage", "nex/vms", vm.Folder)
	snapshotDir := filepath.Join(vmDir, "snapshots")
	if err := os.MkdirAll(snapshotDir, 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(vmDir, "base.qcow2")
	overlay := filepath.Join(snapshotDir, "snapshot-target-vda.qcow2")
	for _, path := range []string{base, overlay} {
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
	domainXML, err := testDomainXML(vm, nil, []string{overlay}, "")
	if err != nil {
		t.Fatal(err)
	}
	afterXML, err := testDomainXML(vm, nil, []string{base}, "")
	if err != nil {
		t.Fatal(err)
	}
	definitionHash, err := snapshotDefinitionDigest(domainXML)
	if err != nil {
		t.Fatal(err)
	}
	captureCommand := protocol.Command{OperationID: "snapshot-target", Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "leaf point"}}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	capture := managedSnapshotRecord{
		SnapshotID: captureCommand.OperationID, Name: captureCommand.Snapshot.Name, CreatedAt: time.Now().UTC(),
		BeforeDomain: afterXML, Before: managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: mustSnapshotDefinitionDigest(t, afterXML),
			Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: base, Layers: []string{base}}}},
		ExpectedAfter: managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: definitionHash,
			Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: overlay, Layers: []string{overlay, base}}}},
		StorageDependencies: []managedSnapshotStorageDependency{{StorageID: storage.ID, Generation: 1, IdentitySHA256: identity, SnapshotArtifactPath: snapshotDir}},
		Dependencies:        &dependencies,
	}
	capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
	if firmware != nil {
		capture.Firmware = firmware(vm, vmDir)
	}
	creationTime := strconv.FormatInt(capture.CreatedAt.Unix(), 10)
	domainInner := string(afterXML[len(`<domain type="kvm">`) : len(afterXML)-len(`</domain>`)])
	_, mediaTargetName, driversTargetName := managedTargets(vm)
	snapshotXML := []byte(`<domainsnapshot><name>nex-snapshot-target</name><description>leaf</description><state>shutoff</state><creationTime>` + creationTime + `</creationTime><memory snapshot="no"/><disks>` +
		`<disk name="` + targets[0] + `" snapshot="external"><driver type="qcow2"/><source file="` + overlay + `"/></disk>` +
		`<disk name="` + mediaTargetName + `" snapshot="no"/>` +
		`<disk name="` + driversTargetName + `" snapshot="no"/>` +
		`</disks><domain type="kvm">` + domainInner + `</domain></domainsnapshot>`)
	snapshotXMLPath := filepath.Join(root, "target-snapshot.xml")
	if err := os.WriteFile(snapshotXMLPath, snapshotXML, 0600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "native-deleted")
	logPath := filepath.Join(root, "virsh.log")
	t.Setenv("VMHOST_DELETE_STATE", statePath)
	t.Setenv("VMHOST_DELETE_LOG", logPath)
	t.Setenv("VMHOST_DELETE_SNAPSHOT_XML", snapshotXMLPath)
	t.Setenv("VMHOST_DELETE_BEFORE_XML", string(domainXML))
	t.Setenv("VMHOST_DELETE_AFTER_XML", string(afterXML))
	t.Setenv("VMHOST_DELETE_BASE", base)
	t.Setenv("VMHOST_DELETE_OVERLAY", overlay)
	t.Setenv("VMHOST_DELETE_TARGET", "nex-snapshot-target")
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml)
  if [ -f "$VMHOST_DELETE_STATE" ] || [ -f "$VMHOST_DELETE_COMMITTED" ]; then
    printf '%s' "$VMHOST_DELETE_AFTER_XML"
  else
    printf '%s' "$VMHOST_DELETE_BEFORE_XML"
  fi;;
define)
  echo define >> "$VMHOST_DELETE_LOG"
  touch "$VMHOST_DELETE_COMMITTED"
  ;;
snapshot-current) if [ -f "$VMHOST_DELETE_STATE" ]; then echo ''; else echo "$VMHOST_DELETE_TARGET"; fi;;
snapshot-list) if [ -f "$VMHOST_DELETE_STATE" ]; then exit 0; else echo "$VMHOST_DELETE_TARGET"; fi;;
snapshot-dumpxml) if [ -f "$VMHOST_DELETE_STATE" ]; then exit 1; else cat "$VMHOST_DELETE_SNAPSHOT_XML"; fi;;
snapshot-delete)
  echo snapshot-delete >> "$VMHOST_DELETE_LOG"
  echo "$*" >> "$VMHOST_DELETE_LOG"
  case "$*" in *--metadata*) ;; *) exit 2;; esac
  touch "$VMHOST_DELETE_STATE"
  ;;
list) ;;
*) exit 2;;
esac`)
	t.Setenv("VMHOST_DELETE_COMMITTED", filepath.Join(root, "native-committed"))
	fakeCommand(t, "qemu-img", `if [ "$1" = commit ]; then
  echo commit >> "$VMHOST_DELETE_LOG"
  echo "$*" >> "$VMHOST_DELETE_LOG"
  touch "$VMHOST_DELETE_QEMU_COMMIT"
  exit 0
fi
if [ "$1" = check ]; then exit 0; fi
if [ "$1" = info ] && [ "$3" = --backing-chain ]; then
  head="$VMHOST_DELETE_OVERLAY"
  if [ -f "$VMHOST_DELETE_STATE" ] || [ -f "$VMHOST_DELETE_COMMITTED" ]; then head="$VMHOST_DELETE_BASE"; fi
  if [ "$2" = "$VMHOST_DELETE_BASE" ] || [ "$head" = "$VMHOST_DELETE_BASE" ]; then
    printf '[{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_DELETE_BASE"
  else
    printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s","full-backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_DELETE_OVERLAY" "$VMHOST_DELETE_BASE" "$VMHOST_DELETE_BASE" "$VMHOST_DELETE_BASE"
  fi
  exit 0
fi
if [ "$1" = info ]; then printf '{"format":"qcow2"}\n'; exit 0; fi
exit 2`)
	t.Setenv("VMHOST_DELETE_QEMU_COMMIT", filepath.Join(root, "native-qemu-commit"))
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
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage-seed", Kind: "storage-register", Storage: &storage}, AppliedStorage: &storage,
		Result: protocol.Result{OperationID: "storage-seed", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.saveSnapshotJournal(managedJournal{Command: captureCommand, Snapshot: &capture, RecoveryReservation: &createReservation,
		RecoveryStage: "completed", RecoveryOutcome: "completed", RecoverySettled: true,
		Result: protocol.Result{OperationID: captureCommand.OperationID, Status: "succeeded"}, Stage: "snapshot-completed",
		Disks: []string{overlay}, DiskChains: [][]string{{overlay, base}}, Targets: targets, Domain: domainXML}); err != nil {
		t.Fatal(err)
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "current-create", Kind: "vm-create", VM: &vm},
		Result: protocol.Result{OperationID: "current-create", Status: "succeeded"}, Stage: "defined", Disks: []string{overlay},
		DiskChains: [][]string{{overlay, base}}, Targets: targets, Domain: domainXML}); err != nil {
		t.Fatal(err)
	}
	if nativeAlready {
		if err := os.WriteFile(statePath, []byte("deleted"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "native-committed"), []byte("committed"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(overlay); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	deleteCommand := protocol.Command{OperationID: "snapshot-delete-op", Kind: "snapshot-delete", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: descriptor.ID, Target: &descriptor}}
	targetDigest, err := protocol.ClusterVMSnapshotDescriptorSHA256(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	deleteRecord := managedSnapshotDeleteRecord{
		TargetSnapshotID: descriptor.ID, TargetSnapshotSHA256: targetDigest,
		TargetNativeXMLSHA256: capture.NativeXMLSHA256,
		TargetNativeIdentity:  &managedSnapshotNativeIdentity{Description: "leaf", CreationTime: creationTime},
		CurrentSnapshotBefore: "nex-snapshot-target", WasCurrent: true, CreatedAt: time.Now().UTC(),
		BeforeDomain: domainXML, Before: *capture.ObservedAfter,
		TargetOverlays: []managedSnapshotDeleteOverlay{{Target: targets[0], Path: overlay, Parent: base}},
		ParentSources:  []managedSnapshotDeleteOverlay{{Target: targets[0], Path: base}},
	}
	if nativeAlready {
		deleteRecord.MetadataDeleted = true
		deleteRecord.UnlinkedPaths = []string{overlay}
	}
	intent, err := managedSnapshotDeleteIntentDigest(deleteCommand, deleteRecord)
	if err != nil {
		t.Fatal(err)
	}
	specJSON, _ := json.Marshal(deleteCommand.VM)
	diskJSON, _ := json.Marshal(deleteCommand.VM.Disks)
	specHash, diskHash := sha256.Sum256(specJSON), sha256.Sum256(diskJSON)
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: deleteCommand.OperationID, Kind: "snapshot-delete", OwnerOperationOrder: createReservation.OwnerOperationOrder + 1,
		ClusterID: vm.ClusterID, VMID: vm.ID, OwnerHostID: vm.HostID, Epoch: 1, SpecRevision: vm.Revision,
		SpecSHA256: hex.EncodeToString(specHash[:]), DiskIdentitySHA256: hex.EncodeToString(diskHash[:]), IntentSHA256: intent,
		TargetSnapshotID: descriptor.ID, TargetSnapshotSHA256: targetDigest,
	}
	if err := validateManagedSnapshotDeleteReservation(deleteCommand, deleteRecord, reservation); err != nil {
		t.Fatal(err)
	}
	stage := "reserved"
	if nativeAlready {
		stage = "native"
	}
	seed := managedJournal{
		Command: deleteCommand, SnapshotDelete: &deleteRecord, RecoveryReservation: &reservation,
		RecoveryStage: stage, Stage: "snapshot-delete-" + stage, Result: protocol.Result{OperationID: deleteCommand.OperationID, Status: "pending"},
		Disks: []string{overlay}, DiskChains: [][]string{{overlay, base}}, Targets: targets, Domain: domainXML,
	}
	if nativeAlready {
		seed.Disks, seed.DiskChains, seed.Domain = []string{base}, [][]string{{base}}, afterXML
	}
	if err := e.saveSnapshotJournal(seed); err != nil {
		t.Fatal(err)
	}
	reserveCalls, settleCalls := 0, 0
	reserve := func(ctx context.Context, command protocol.Command, intentDigest string) (protocol.ClusterVMRecoveryReservation, error) {
		reserveCalls++
		if intentDigest != intent {
			t.Fatalf("reserve intent=%s want %s", intentDigest, intent)
		}
		return reservation, nil
	}
	settle := func(ctx context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		settleCalls++
		if evidence.Reservation != reservation || evidence.Outcome != "completed" || evidence.Snapshot != nil || evidence.ResultSpec != nil {
			t.Fatalf("settle evidence=%#v", evidence)
		}
		return nil
	}
	result, err := e.DeleteSnapshot(context.Background(), deleteCommand, reserve, settle)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("delete=%+v err=%v", result, err)
	}
	replay, err := e.DeleteSnapshot(context.Background(), deleteCommand, reserve, settle)
	if err != nil || replay.Status != "succeeded" || settleCalls != 1 || reserveCalls != 0 {
		t.Fatalf("settled snapshot-delete replay=%+v reserve=%d settle=%d err=%v", replay, reserveCalls, settleCalls, err)
	}
	raw, readErr := os.ReadFile(logPath)
	wantNative := 1
	if nativeAlready {
		wantNative = 0
	}
	gotDelete := 0
	gotCommit := 0
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "snapshot-delete" {
			gotDelete++
		}
		if line == "commit" {
			gotCommit++
		}
	}
	if gotDelete != wantNative || readErr != nil && wantNative != 0 {
		t.Fatalf("native snapshot-delete calls=%d, want %d; output=%q err=%v", gotDelete, wantNative, raw, readErr)
	}
	if !nativeAlready {
		if gotCommit != 1 {
			t.Fatalf("native qemu-img commit calls=%d, want 1; output=%q", gotCommit, raw)
		}
		if strings.Contains(string(raw), "--delete") {
			t.Fatalf("consolidation used --delete: %q", raw)
		}
	}
	if _, err := os.Lstat(overlay); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("overlay still present after leaf delete: %v", err)
	}
	return e, deleteCommand, logPath
}

func TestSnapshotDeleteNativeStageReconcilesWithoutRepeating(t *testing.T) {
	runSnapshotDeleteExecutorStageTest(t, true, nil)
}

func TestSnapshotDeleteReservedStageRunsNativeOnceAndSettles(t *testing.T) {
	runSnapshotDeleteExecutorStageTest(t, false, nil)
}

// A delete removed the point's layers but never the firmware copies its capture made,
// which stayed on shared storage until the VM was deleted: -nvram and -swtpm volumes on shared
// LVM, the snapshot-…-nvram file and -swtpm tree on NFS. The delete now removes them, run through
// or resumed after its native step, and leaves the VM's own NVRAM and TPM container and another
// point's copy alone.
func TestSnapshotDeleteRemovesThePointsFirmwareCopies(t *testing.T) {
	for _, tc := range []struct {
		name               string
		lvm, nativeAlready bool
	}{{"nfs", false, false}, {"nfs resumed", false, true}, {"shared LVM", true, false}, {"shared LVM resumed", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			volumes := map[string]bool{}
			if tc.lvm {
				fakeLVM(t, volumes)
			}
			exists := func(path string) bool {
				if _, name, ok := lvmVolumeOf(path); ok {
					_, found := volumes[name]
					return found
				}
				_, err := os.Stat(path)
				return err == nil
			}
			var copies, kept []string
			runSnapshotDeleteExecutorStageTest(t, tc.nativeAlready, func(vm protocol.VMCreateSpec, vmDir string) []managedSnapshotFirmwareArtifact {
				nvram, tpm := filepath.Join(vmDir, "nvram.fd"), filepath.Join(vmDir, "tpm.img")
				copies = []string{filepath.Join(vmDir, "snapshot-snapshot-target-nvram"), filepath.Join(vmDir, "snapshot-snapshot-target-swtpm")}
				other := filepath.Join(vmDir, "snapshot-snapshot-other-nvram")
				if tc.lvm {
					nvram, tpm = lvmVolumePath(lvmTestVG, lvmNVRAMName(vm.ID)), lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, "tpm"))
					copies = []string{snapshotNVRAMVolume(lvmTestVG, vm.ID, "snapshot-target", ""), snapshotTPMVolume(lvmTestVG, vm.ID, "snapshot-target", "")}
					other = snapshotNVRAMVolume(lvmTestVG, vm.ID, "snapshot-other", "")
				}
				kept = []string{nvram, tpm, other}
				for _, path := range slices.Concat(copies, kept) {
					if _, name, ok := lvmVolumeOf(path); ok {
						volumes[name] = false
					} else if path == copies[1] {
						writeTPMState(t, path, "at-snapshot")
					} else if err := os.WriteFile(path, []byte("state"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				manifest := managedSnapshotFileManifest{Exists: true, SHA256: strings.Repeat("a", 64),
					Files: []managedSnapshotFileMetadata{{RelativePath: "root", SHA256: strings.Repeat("b", 64), Size: 5}}}
				return []managedSnapshotFirmwareArtifact{
					{Kind: "nvram", SourcePath: nvram, SnapshotPath: copies[0], SourceManifest: manifest, SnapshotManifest: manifest},
					{Kind: "swtpm", SourcePath: tpm, SnapshotPath: copies[1], SourceManifest: manifest, SnapshotManifest: manifest},
				}
			})
			for _, path := range copies {
				if exists(path) {
					t.Errorf("the deleted point's firmware copy %s is still there", path)
				}
			}
			for _, path := range kept {
				if !exists(path) {
					t.Errorf("%s, not the deleted point's, was removed", path)
				}
			}
		})
	}
}

// After a shared LVM revert, native metadata still names the discarded layer.
// Deletion must commit the new live head into the point's disk and remove
// only the discarded layer.
func TestSnapshotDeleteAfterVolumeRevertConsolidatesTheLiveHead(t *testing.T) {
	ctx := context.Background()
	vm := managedTestVM()
	base := lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
	discarded, err := snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "snap-stopped-1-904325421", "vda")
	if err != nil {
		t.Fatal(err)
	}
	tip, err := snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "revert-94669875", "vda")
	if err != nil {
		t.Fatal(err)
	}
	native := "nex-snap-stopped-1-904325421"
	xmlPath := filepath.Join(t.TempDir(), "snapshot.xml")
	if err := os.WriteFile(xmlPath, []byte(`<domainsnapshot><name>`+native+`</name><state>shutoff</state><memory snapshot="no"/><disks>`+
		`<disk name="vda" snapshot="external" type="block"><driver type="qcow2"/><source dev="`+discarded+`"/></disk><disk name="sda" snapshot="no"/></disks>`+
		`<domain type="kvm"><uuid>`+vm.ID+`</uuid><devices><disk type="block" device="disk"><driver type="qcow2"/><source dev="`+base+`"/><target dev="vda"/></disk></devices></domain>`+
		`</domainsnapshot>`), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_SNAPSHOT_XML", xmlPath)
	fakeCommand(t, "virsh", `cat "$VMHOST_SNAPSHOT_XML"`)
	snapshot, _, err := readManagedNativeSnapshotXML(ctx, vm.ID, native)
	if err != nil {
		t.Fatal(err)
	}
	lab, volumes := newSimLabHost(t, vm.ID), map[string]bool{}
	fakeLVM(t, volumes)
	for _, image := range [][2]string{{base, ""}, {discarded, base}, {tip, base}} {
		lab.addImage(image[0], image[1], map[int]int{1: 0x11})
		_, name, _ := lvmVolumeOf(image[0])
		volumes[name] = true
	}
	current := managedJournal{Command: protocol.Command{VM: &vm}}
	observed := managedSnapshotObservation{DomainState: "shut off", Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: tip, Layers: []string{tip, base}}}}
	record, err := snapshotDeleteLayers(ctx, nil, current, observed, managedDomain{}, snapshot, true, nil)
	if err != nil {
		t.Fatalf("delete of the reverted current point refused: %v", err)
	}
	want := managedSnapshotDeleteRecord{
		TargetOverlays:    []managedSnapshotDeleteOverlay{{Target: "vda", Path: tip, Parent: base, Merge: "active"}},
		ParentSources:     []managedSnapshotDeleteOverlay{{Target: "vda", Path: base}},
		MediaOverlays:     []managedSnapshotDeleteOverlay{},
		DiscardedOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: discarded}},
	}
	if !reflect.DeepEqual(record, want) {
		t.Fatalf("delete plan %+v, want %+v", record, want)
	}
	// A head that does not sit on the disk the point saved is not that revert's layer.
	observed.Disks[0].Layers = []string{tip, lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 1))}
	if _, err := snapshotDeleteLayers(ctx, nil, current, observed, managedDomain{}, snapshot, true, nil); err == nil || !strings.Contains(err.Error(), "differs from native metadata") {
		t.Fatalf("a foreign head was consolidated: %v", err)
	}
}

// A revert by an earlier Core left the head it replaced, the layer over
// running-1, in the volume group. Deleting every point now removes it with them.
func TestSnapshotDeleteRemovesTheLayerAnOlderRevertLeft(t *testing.T) {
	lab, js, _, _ := labAfterReverts(t)
	deleteEveryLabPoint(t, lab, js)
}

// diskChainNames lists the writable disk's source, then each <backingStore> source below it, in order.
func diskChainNames(t *testing.T, domain string) []string {
	t.Helper()
	chain, err := domainDiskSourceFiles([]byte(domain))
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) == 0 {
		t.Fatalf("no writable disk sources in:\n%s", domain)
	}
	return chain
}

// An external snapshot of a running guest makes libvirt record the overlay's backing
// chain as <backingStore> in the persistent definition. Consolidating the current point swapped
// only the source to the parent and kept that chain, whose first entry is the parent itself:
// qemu then opened the parent twice ("Operation not permitted") and the next delete was refused
// "persistent VM definition does not name the snapshot overlay exactly once".
func TestSnapshotDeleteRedefineDropsTheOverlaysBackingChain(t *testing.T) {
	vm := managedTestVM()
	base := lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
	parent, err := snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "snap-running-1-393393758", "vda")
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "snap-running-2-211779939", "vda")
	if err != nil {
		t.Fatal(err)
	}
	disk := func(source, backing string) string {
		return `<domain type='kvm'><name>guest</name><uuid>` + vm.ID + `</uuid><devices>` +
			`<disk type='block' device='disk'><driver name='qemu' type='qcow2'/><source dev='` + source + `'/>` + backing +
			`<target dev='vda' bus='virtio'/></disk></devices></domain>`
	}
	persistent := disk(overlay, `<backingStore type='block'><format type='qcow2'/><source dev='`+parent+`'/>`+
		`<backingStore type='block'><format type='qcow2'/><source dev='`+base+`'/><backingStore/></backingStore></backingStore>`)
	dir := t.TempDir()
	current, defined := filepath.Join(dir, "current.xml"), filepath.Join(dir, "defined.xml")
	if err := os.WriteFile(current, []byte(persistent), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_CURRENT", current)
	t.Setenv("VMHOST_DEFINED", defined)
	fakeCommand(t, "virsh", `case "$3" in
dumpxml) cat "$VMHOST_CURRENT";;
define) cp "$4" "$VMHOST_DEFINED"; cp "$4" "$VMHOST_CURRENT";;
*) exit 2;;
esac`)
	record := managedSnapshotDeleteRecord{
		TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: overlay, Parent: parent, Merge: "active"}},
		ParentSources:  []managedSnapshotDeleteOverlay{{Target: "vda", Path: parent}},
	}
	if err := syncSnapshotDeleteDefinition(context.Background(), vm.ID, &record); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(defined)
	if err != nil {
		t.Fatal(err)
	}
	if chain := diskChainNames(t, string(b)); chain[0] != parent || slices.Contains(chain[1:], parent) {
		t.Fatalf("consolidated definition names chain %v, want %s first and only once:\n%s", chain, parent, b)
	}
}

func TestSnapshotDeleteRedefineAlreadyDoneResumesWithoutCommit(t *testing.T) {
	root := t.TempDir()
	e := NewManaged(filepath.Join(root, "state"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	vmDir := filepath.Join(root, "storage", "nex/vms", vm.Folder)
	snapshotDir := filepath.Join(vmDir, "snapshots")
	if err := os.MkdirAll(snapshotDir, 0700); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(vmDir, "base.qcow2")
	overlay := filepath.Join(snapshotDir, "snapshot-target-vda.qcow2")
	for _, path := range []string{base, overlay} {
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
	domainXML, err := testDomainXML(vm, nil, []string{overlay}, "")
	if err != nil {
		t.Fatal(err)
	}
	afterXML, err := testDomainXML(vm, nil, []string{base}, "")
	if err != nil {
		t.Fatal(err)
	}
	definitionHash, err := snapshotDefinitionDigest(domainXML)
	if err != nil {
		t.Fatal(err)
	}
	captureCommand := protocol.Command{OperationID: "snapshot-target", Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "leaf point"}}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm)
	if err != nil {
		t.Fatal(err)
	}
	capture := managedSnapshotRecord{
		SnapshotID: captureCommand.OperationID, Name: captureCommand.Snapshot.Name, CreatedAt: time.Now().UTC(),
		BeforeDomain: afterXML, Before: managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: mustSnapshotDefinitionDigest(t, afterXML),
			Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: base, Layers: []string{base}}}},
		ExpectedAfter: managedSnapshotObservation{DomainState: "shut off", DefinitionSHA256: definitionHash,
			Disks: []managedSnapshotDiskObservation{{Target: targets[0], StorageID: storage.ID, StorageGeneration: 1, StorageIdentitySHA256: identity, Source: overlay, Layers: []string{overlay, base}}}},
		StorageDependencies: []managedSnapshotStorageDependency{{StorageID: storage.ID, Generation: 1, IdentitySHA256: identity, SnapshotArtifactPath: snapshotDir}},
		Dependencies:        &dependencies,
	}
	capture.ObservedAfter = cloneSnapshotObservation(&capture.ExpectedAfter)
	creationTime := strconv.FormatInt(capture.CreatedAt.Unix(), 10)
	domainInner := string(afterXML[len(`<domain type="kvm">`) : len(afterXML)-len(`</domain>`)])
	_, mediaTargetName, driversTargetName := managedTargets(vm)
	snapshotXML := []byte(`<domainsnapshot><name>nex-snapshot-target</name><description>leaf</description><state>shutoff</state><creationTime>` + creationTime + `</creationTime><memory snapshot="no"/><disks>` +
		`<disk name="` + targets[0] + `" snapshot="external"><driver type="qcow2"/><source file="` + overlay + `"/></disk>` +
		`<disk name="` + mediaTargetName + `" snapshot="no"/>` +
		`<disk name="` + driversTargetName + `" snapshot="no"/>` +
		`</disks><domain type="kvm">` + domainInner + `</domain></domainsnapshot>`)
	snapshotXMLPath := filepath.Join(root, "target-snapshot.xml")
	if err := os.WriteFile(snapshotXMLPath, snapshotXML, 0600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "native-deleted")
	logPath := filepath.Join(root, "virsh.log")
	committedPath := filepath.Join(root, "native-committed")
	t.Setenv("VMHOST_DELETE_STATE", statePath)
	t.Setenv("VMHOST_DELETE_LOG", logPath)
	t.Setenv("VMHOST_DELETE_SNAPSHOT_XML", snapshotXMLPath)
	t.Setenv("VMHOST_DELETE_BEFORE_XML", string(domainXML))
	t.Setenv("VMHOST_DELETE_AFTER_XML", string(afterXML))
	t.Setenv("VMHOST_DELETE_BASE", base)
	t.Setenv("VMHOST_DELETE_OVERLAY", overlay)
	t.Setenv("VMHOST_DELETE_TARGET", "nex-snapshot-target")
	t.Setenv("VMHOST_DELETE_COMMITTED", committedPath)
	// Redefine already applied: inactive XML is on parents, metadata still present.
	if err := os.WriteFile(committedPath, []byte("committed"), 0600); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `case "$3" in
domstate) echo 'shut off';;
dominfo) echo 'Autostart: disable';;
dumpxml)
  if [ -f "$VMHOST_DELETE_STATE" ] || [ -f "$VMHOST_DELETE_COMMITTED" ]; then
    printf '%s' "$VMHOST_DELETE_AFTER_XML"
  else
    printf '%s' "$VMHOST_DELETE_BEFORE_XML"
  fi;;
define)
  echo define >> "$VMHOST_DELETE_LOG"
  touch "$VMHOST_DELETE_COMMITTED"
  ;;
snapshot-current) if [ -f "$VMHOST_DELETE_STATE" ]; then echo ''; else echo "$VMHOST_DELETE_TARGET"; fi;;
snapshot-list) if [ -f "$VMHOST_DELETE_STATE" ]; then exit 0; else echo "$VMHOST_DELETE_TARGET"; fi;;
snapshot-dumpxml) if [ -f "$VMHOST_DELETE_STATE" ]; then exit 1; else cat "$VMHOST_DELETE_SNAPSHOT_XML"; fi;;
snapshot-delete)
  echo snapshot-delete >> "$VMHOST_DELETE_LOG"
  echo "$*" >> "$VMHOST_DELETE_LOG"
  case "$*" in *--metadata*) ;; *) exit 2;; esac
  touch "$VMHOST_DELETE_STATE"
  ;;
list) ;;
*) exit 2;;
esac`)
	t.Setenv("VMHOST_DELETE_QEMU_COMMIT", filepath.Join(root, "native-qemu-commit"))
	fakeCommand(t, "qemu-img", `if [ "$1" = commit ]; then
  echo commit >> "$VMHOST_DELETE_LOG"
  echo "$*" >> "$VMHOST_DELETE_LOG"
  touch "$VMHOST_DELETE_QEMU_COMMIT"
  exit 0
fi
if [ "$1" = check ]; then exit 0; fi
if [ "$1" = info ] && [ "$3" = --backing-chain ]; then
  head="$VMHOST_DELETE_OVERLAY"
  if [ -f "$VMHOST_DELETE_STATE" ] || [ -f "$VMHOST_DELETE_COMMITTED" ]; then head="$VMHOST_DELETE_BASE"; fi
  if [ "$2" = "$VMHOST_DELETE_BASE" ] || [ "$head" = "$VMHOST_DELETE_BASE" ]; then
    printf '[{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_DELETE_BASE"
  else
    printf '[{"filename":"%s","format":"qcow2","backing-filename":"%s","full-backing-filename":"%s"},{"filename":"%s","format":"qcow2"}]\n' "$VMHOST_DELETE_OVERLAY" "$VMHOST_DELETE_BASE" "$VMHOST_DELETE_BASE" "$VMHOST_DELETE_BASE"
  fi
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
	if err := validateManagedSnapshotReservation(captureCommand, capture, createReservation); err != nil {
		t.Fatal(err)
	}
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
		Disks: []string{overlay}, DiskChains: [][]string{{overlay, base}}, Targets: targets, Domain: domainXML}); err != nil {
		t.Fatal(err)
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "current-create", Kind: "vm-create", VM: &vm},
		Result: protocol.Result{OperationID: "current-create", Status: "succeeded"}, Stage: "defined", Disks: []string{base},
		DiskChains: [][]string{{base}}, Targets: targets, Domain: afterXML}); err != nil {
		t.Fatal(err)
	}
	deleteCommand := protocol.Command{OperationID: "snapshot-delete-redefine-done", Kind: "snapshot-delete", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: descriptor.ID, Target: &descriptor}}
	targetDigest, err := protocol.ClusterVMSnapshotDescriptorSHA256(descriptor)
	if err != nil {
		t.Fatal(err)
	}
	deleteRecord := managedSnapshotDeleteRecord{
		TargetSnapshotID: descriptor.ID, TargetSnapshotSHA256: targetDigest,
		TargetNativeXMLSHA256: capture.NativeXMLSHA256,
		TargetNativeIdentity:  &managedSnapshotNativeIdentity{Description: "leaf", CreationTime: creationTime},
		CurrentSnapshotBefore: "nex-snapshot-target", WasCurrent: true, CreatedAt: time.Now().UTC(),
		BeforeDomain: domainXML, Before: *capture.ObservedAfter,
		TargetOverlays: []managedSnapshotDeleteOverlay{{Target: targets[0], Path: overlay, Parent: base}},
		ParentSources:  []managedSnapshotDeleteOverlay{{Target: targets[0], Path: base}},
	}
	intent, err := managedSnapshotDeleteIntentDigest(deleteCommand, deleteRecord)
	if err != nil {
		t.Fatal(err)
	}
	specJSON, _ := json.Marshal(deleteCommand.VM)
	diskJSON, _ := json.Marshal(deleteCommand.VM.Disks)
	specHash, diskHash := sha256.Sum256(specJSON), sha256.Sum256(diskJSON)
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: deleteCommand.OperationID, Kind: "snapshot-delete", OwnerOperationOrder: createReservation.OwnerOperationOrder + 1,
		ClusterID: vm.ClusterID, VMID: vm.ID, OwnerHostID: vm.HostID, Epoch: 1, SpecRevision: vm.Revision,
		SpecSHA256: hex.EncodeToString(specHash[:]), DiskIdentitySHA256: hex.EncodeToString(diskHash[:]), IntentSHA256: intent,
		TargetSnapshotID: descriptor.ID, TargetSnapshotSHA256: targetDigest,
	}
	if err := e.saveSnapshotJournal(managedJournal{
		Command: deleteCommand, SnapshotDelete: &deleteRecord, RecoveryReservation: &reservation,
		RecoveryStage: "native", Stage: "snapshot-delete-native", Result: protocol.Result{OperationID: deleteCommand.OperationID, Status: "pending"},
		Disks: []string{base}, DiskChains: [][]string{{base}}, Targets: targets, Domain: afterXML,
	}); err != nil {
		t.Fatal(err)
	}
	settleCalls := 0
	result, err := e.DeleteSnapshot(context.Background(), deleteCommand,
		func(context.Context, protocol.Command, string) (protocol.ClusterVMRecoveryReservation, error) {
			t.Fatal("redefine-done resume must not reserve again")
			return protocol.ClusterVMRecoveryReservation{}, errors.New("unexpected reserve")
		},
		func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
			settleCalls++
			if evidence.Outcome != "completed" {
				t.Fatalf("settle evidence=%#v", evidence)
			}
			return nil
		})
	if err != nil || result.Status != "succeeded" || settleCalls != 1 {
		t.Fatalf("redefine-done resume result=%+v settle=%d err=%v", result, settleCalls, err)
	}
	raw, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	gotCommit, gotDefine, gotDelete := 0, 0, 0
	for _, line := range strings.Split(string(raw), "\n") {
		switch line {
		case "commit":
			gotCommit++
		case "define":
			gotDefine++
		case "snapshot-delete":
			gotDelete++
		}
	}
	if gotCommit != 0 {
		t.Fatalf("redefine-done resume repeated qemu-img commit: %q", raw)
	}
	if gotDefine != 0 {
		t.Fatalf("redefine-done resume repeated define: %q", raw)
	}
	if gotDelete != 1 {
		t.Fatalf("redefine-done resume snapshot-delete calls=%d; output=%q", gotDelete, raw)
	}
	if _, err := os.Lstat(overlay); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("overlay still present after redefine-done resume: %v", err)
	}
}

func TestSnapshotDeleteSettleFailedBeforeEffectsSetsFailedStatus(t *testing.T) {
	e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	target := protocol.ClusterVMSnapshot{
		ID: "snap-delete-failed", VMID: vm.ID, Name: "point",
		CreatedAt: time.Now().UTC().Truncate(time.Second), SpecRevision: vm.Revision,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
	}
	command := protocol.Command{OperationID: "delete-failed-before", Kind: "snapshot-delete", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
	before := snapshotObservationFixture()
	rawDomain := snapshotBeforeDomainFixture()
	digest, err := protocol.ClusterVMSnapshotDescriptorSHA256(target)
	if err != nil {
		t.Fatal(err)
	}
	record := managedSnapshotDeleteRecord{
		TargetSnapshotID: target.ID, TargetSnapshotSHA256: digest,
		TargetNativeXMLSHA256: strings.Repeat("d", 64),
		TargetNativeIdentity:  &managedSnapshotNativeIdentity{Description: "point", CreationTime: "1790407677"},
		CreatedAt:             time.Now().UTC(), BeforeDomain: rawDomain, Before: before,
		TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: "/srv/vm/snap.qcow2", Parent: "/srv/vm/disk.qcow2"}},
	}
	intent, err := managedSnapshotDeleteIntentDigest(command, record)
	if err != nil {
		t.Fatal(err)
	}
	specJSON, _ := json.Marshal(command.VM)
	diskJSON, _ := json.Marshal(command.VM.Disks)
	specHash, diskHash := sha256.Sum256(specJSON), sha256.Sum256(diskJSON)
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: command.OperationID, Kind: "snapshot-delete", OwnerOperationOrder: 1,
		ClusterID: vm.ClusterID, VMID: vm.ID, OwnerHostID: vm.HostID, Epoch: 1, SpecRevision: vm.Revision,
		SpecSHA256: hex.EncodeToString(specHash[:]), DiskIdentitySHA256: hex.EncodeToString(diskHash[:]), IntentSHA256: intent,
		TargetSnapshotID: target.ID, TargetSnapshotSHA256: digest,
	}
	if err := validateManagedSnapshotDeleteReservation(command, record, reservation); err != nil {
		t.Fatal(err)
	}
	j := managedJournal{
		Command: command, SnapshotDelete: &record, RecoveryReservation: &reservation,
		RecoveryStage: "failed-before-effects", RecoveryOutcome: "failed-before-effects",
		Stage: "snapshot-delete-failed-before-effects", Result: protocol.Result{OperationID: command.OperationID, Status: "pending"},
	}
	if err := e.saveSnapshotJournal(j); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_DELETE_TARGET", managedSnapshotNativeName(target.ID))
	fakeCommand(t, "virsh", `case "$3" in
snapshot-list) echo "$VMHOST_DELETE_TARGET";;
snapshot-dumpxml) printf '<domainsnapshot><name>%s</name><creationTime>1</creationTime></domainsnapshot>' "$VMHOST_DELETE_TARGET";;
*) exit 2;;
esac`)
	settleCalls := 0
	result, err := e.settleSnapshotDelete(context.Background(), j, func(_ context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		settleCalls++
		if evidence.Outcome != "failed-before-effects" || evidence.Reservation != reservation {
			t.Fatalf("settle evidence=%#v", evidence)
		}
		return nil
	})
	if err != nil || result.Status != "failed" || settleCalls != 1 {
		t.Fatalf("failed-before-effects settle result=%+v settle=%d err=%v", result, settleCalls, err)
	}
	settled, err := e.readJournal(command.OperationID + ".json")
	if err != nil || !settled.RecoverySettled || settled.Result.Status != "failed" {
		t.Fatalf("settled journal=%+v err=%v", settled, err)
	}
}

func TestValidateManagedSnapshotDeleteRecordAllowsEmptyDescription(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
	target := protocol.ClusterVMSnapshot{
		ID: "snap-empty-desc", VMID: vm.ID, Name: "point",
		CreatedAt: time.Now().UTC().Truncate(time.Second), SpecRevision: vm.Revision,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
	}
	command := protocol.Command{OperationID: "delete-empty-desc", Kind: "snapshot-delete", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
	before := snapshotObservationFixture()
	raw := snapshotBeforeDomainFixture()
	digest, err := protocol.ClusterVMSnapshotDescriptorSHA256(target)
	if err != nil {
		t.Fatal(err)
	}
	record := managedSnapshotDeleteRecord{
		TargetSnapshotID: target.ID, TargetSnapshotSHA256: digest,
		TargetNativeXMLSHA256: strings.Repeat("d", 64),
		TargetNativeIdentity:  &managedSnapshotNativeIdentity{Description: "", CreationTime: "1790407677"},
		CreatedAt:             time.Now().UTC(), BeforeDomain: raw, Before: before,
		TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: "/srv/vm/snap.qcow2", Parent: "/srv/vm/disk.qcow2"}},
	}
	if err := validateManagedSnapshotDeleteRecord(command, record); err != nil {
		t.Fatalf("empty native description rejected: %v", err)
	}
	record.TargetNativeIdentity.CreationTime = ""
	if err := validateManagedSnapshotDeleteRecord(command, record); err == nil {
		t.Fatal("accepted missing creation time")
	}
}

func TestMixedStorageRevertThenDeleteConsolidatesBothLiveTips(t *testing.T) {
	ctx := context.Background()
	l, revert, layout := mixedOrphanRevert(t)
	intent, reservation, command := l.operation("snapshot-revert", "snapshot-p", revert, &revert.ResultSpec)
	for _, disk := range revert.Target.Disks {
		tip, err := snapshotRevertTip(command, disk)
		if err != nil {
			t.Fatal(err)
		}
		l.image(tip, disk.Source)
	}
	out := l.resolve(layout, reservation, intent, l.stage())
	if out.Outcome != "completed" {
		t.Fatalf("revert did not complete: %s", out.Outcome)
	}
	var completed managedJournal
	if err := json.Unmarshal(out.Journal, &completed); err != nil {
		t.Fatal(err)
	}
	nativePath, domainPath := filepath.Join(l.images, "point.xml"), filepath.Join(l.images, "domain.xml")
	if err := os.WriteFile(nativePath, l.points["snapshot-p"], 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(domainPath, completed.Domain, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMHOST_DELETE_NATIVE", nativePath)
	t.Setenv("VMHOST_DELETE_DOMAIN", domainPath)
	fakeCommand(t, "virsh", `case "$3" in
snapshot-list) [ ! -f "$VMHOST_DELETE_NATIVE" ] || echo nex-snapshot-p;;
snapshot-dumpxml) cat "$VMHOST_DELETE_NATIVE";;
dumpxml) cat "$VMHOST_DELETE_DOMAIN";;
define) cp "$4" "$VMHOST_DELETE_DOMAIN";;
domstate) echo "shut off";;
snapshot-delete) rm "$VMHOST_DELETE_NATIVE";;
*) exit 2;;
esac`)
	point, _, err := readManagedNativeSnapshotXML(ctx, l.vm.ID, "nex-snapshot-p")
	if err != nil {
		t.Fatal(err)
	}
	var domain managedDomain
	if err := xml.Unmarshal(completed.Domain, &domain); err != nil {
		t.Fatal(err)
	}
	observed := *completed.SnapshotRevert.ObservedAfter
	js := []managedJournal{completed}
	plan, err := snapshotDeleteLayers(ctx, js, completed, observed, domain, point, true, nil)
	if err != nil {
		t.Fatalf("current mixed-storage point could not be deleted after revert: %v", err)
	}
	if len(plan.TargetOverlays) != 2 || len(plan.DiscardedOverlays) != 2 {
		t.Fatalf("delete omitted a disk: %+v", plan)
	}
	for i, disk := range plan.TargetOverlays {
		if disk.Path != out.Layout.Disks[i] || disk.Parent != revert.Target.Disks[i].Source || plan.ParentSources[i].Path != disk.Parent {
			t.Fatalf("delete would commit a discarded layer rather than the live tip: %+v", plan)
		}
	}
	// Neither a correctly named sibling without the operation's journal nor an arbitrary
	// sibling over the right parent is a Core-owned file tip.
	if _, err := snapshotDeleteLayers(ctx, nil, completed, observed, domain, point, true, nil); err == nil {
		t.Fatal("accepted a file tip without its completed revert")
	}
	foreign := cloneSnapshotObservation(&observed)
	foreign.Disks[1].Source = filepath.Join(l.dir, "unowned.qcow2")
	foreign.Disks[1].Layers[0] = foreign.Disks[1].Source
	if _, err := snapshotDeleteLayers(ctx, js, completed, *foreign, domain, point, true, nil); err == nil {
		t.Fatal("accepted an arbitrary file tip over the retained disk")
	}
	foreign = cloneSnapshotObservation(&observed)
	foreign.Disks[1].Layers[1] = revert.Before.Disks[1].Source
	if _, err := snapshotDeleteLayers(ctx, js, completed, *foreign, domain, point, true, nil); err == nil {
		t.Fatal("accepted an operation-named file tip over the wrong parent")
	}
	plan.WasCurrent = true
	deleteCommand := protocol.Command{OperationID: "delete-1", VM: &l.vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snapshot-p"}}
	l.write("written", strings.Join(out.Layout.Disks, "\n")+"\n")
	for range 2 {
		if err := l.target.runNativeSnapshotDelete(ctx, deleteCommand, &plan); err != nil {
			t.Fatal(err)
		}
		if err := l.target.unlinkUnreferencedSnapshotOverlays(ctx, l.vm.ID, &plan); err != nil {
			t.Fatal(err)
		}
	}
	commits, err := os.ReadFile(filepath.Join(l.images, "log"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(string(commits)); !slices.Equal(got, []string{"commit", out.Layout.Disks[0], "commit", out.Layout.Disks[1]}) {
		t.Fatalf("replayed delete committed the wrong layers: %s", commits)
	}
	for i, disk := range plan.TargetOverlays {
		if l.exists(disk.Path) || l.exists(plan.DiscardedOverlays[i].Path) || !l.exists(disk.Parent) {
			t.Fatalf("delete retained overlays or removed the point's data: %+v", plan)
		}
	}
	if err := ensureInactiveSourcesAreParents(ctx, l.vm.ID, plan.ParentSources); err != nil {
		t.Fatal(err)
	}
}

// A current-point delete of a two-disk VM merges disk A's layer into its parent while disk B,
// whose parent another layer still needs, is skipped. The skipped disk must never be read back as
// an active merge (committing it would change a layer other layers sit on); only the journal of an
// earlier Core, which wrote no Merge on any overlay, means "active" by its absence.
func TestSnapshotDeleteMergeKindNeverReadsASkippedDiskAsActive(t *testing.T) {
	a := managedSnapshotDeleteOverlay{Target: "vda", Path: "/s/a-x.qcow2", Parent: "/s/a-below.qcow2", Merge: "active"}
	b := managedSnapshotDeleteOverlay{Target: "vdb", Path: "/s/b-x.qcow2", Parent: "/s/b-below.qcow2", Merge: snapshotMergeNone}
	record := &managedSnapshotDeleteRecord{WasCurrent: true, ParentSources: []managedSnapshotDeleteOverlay{{Target: "vda", Path: a.Parent}},
		TargetOverlays: []managedSnapshotDeleteOverlay{a, b}}
	if got := snapshotDeleteMergeKind(record, a); got != "active" {
		t.Fatalf("disk A merge kind %q", got)
	}
	if got := snapshotDeleteMergeKind(record, b); got != "" {
		t.Fatalf("a skipped disk is read as %q merge", got)
	}
	// A plan journaled before the marker existed: its skipped disk has no Merge beside A's.
	b.Merge = ""
	record.TargetOverlays = []managedSnapshotDeleteOverlay{a, b}
	if got := snapshotDeleteMergeKind(record, b); got != "" {
		t.Fatalf("an unmarked skipped disk beside an active merge is read as %q merge", got)
	}
	if snapshotDeletePlansEffects(&managedSnapshotDeleteRecord{WasCurrent: true, ParentSources: record.ParentSources,
		TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vdb", Path: b.Path, Parent: b.Parent, Merge: snapshotMergeNone}}}) {
		t.Fatal("a plan that merges nothing claims effects")
	}
	// The earlier Core's journal: no overlay has a Merge, and each is an active merge.
	legacy := &managedSnapshotDeleteRecord{WasCurrent: true, ParentSources: record.ParentSources,
		TargetOverlays: []managedSnapshotDeleteOverlay{{Target: "vda", Path: a.Path, Parent: a.Parent}}}
	if got := snapshotDeleteMergeKind(legacy, legacy.TargetOverlays[0]); got != "active" {
		t.Fatalf("an earlier Core's current-point journal reads as %q merge", got)
	}
}

// A re-drive of a native-stage delete enters after the earlier drive's deferred release
// deactivated a stopped VM's shared LVM volumes; the offline merge must take them back first, and
// so must the layer cleanup when the point's metadata is already gone, whether libvirt or the
// journal shows it. A running guest's volumes are left as they are.
func TestSnapshotDeleteRedriveReactivatesAStoppedVMsSharedVolumes(t *testing.T) {
	for _, state := range []string{"shut off", "running"} {
		for _, metadata := range []string{"present", "gone in libvirt", "gone in the journal"} {
			t.Run(state+" metadata "+metadata, func(t *testing.T) {
				e, vm := NewManaged(filepath.Join(t.TempDir(), "managed")), managedTestVM()
				if err := os.MkdirAll(e.stateDir, 0700); err != nil {
					t.Fatal(err)
				}
				vm.Boot.Firmware, vm.NICs, vm.MediaID = "bios", nil, ""
				storage := lvmTestStorage()
				storage.ID, storage.ClusterID, storage.HostID, storage.Generation = "s", vm.ClusterID, vm.HostID, 1
				wwid := "3600508b400105e210000900000490000"
				registration := protocol.StorageRegistration{ClusterID: vm.ClusterID, HostID: vm.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI,
					Source: protocol.StorageSource{ISCSI: sharedInitializationSource(wwid)}}
				for _, j := range []managedJournal{
					{Command: protocol.Command{OperationID: "storage-seed", Kind: "storage-register", Storage: &registration,
						StorageInitialization: &protocol.StorageInitializationRequest{ExpectedSizeBytes: 1 << 40, Confirmation: "INITIALIZE " + wwid}},
						AppliedStorage: &storage, Stage: "applied", Result: protocol.Result{OperationID: "storage-seed", Status: "succeeded"}},
					{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Stage: "defined",
						Disks: []string{lvmVolumePath(lvmTestVG, "nex-"+vm.ID+"-disk0")}, DiskChains: [][]string{{lvmVolumePath(lvmTestVG, "nex-"+vm.ID+"-disk0")}}, Targets: []string{"vda"}},
				} {
					if err := e.save(j); err != nil {
						t.Fatal(err)
					}
				}
				disk := "nex-" + vm.ID + "-disk0"
				volumes := map[string]bool{disk: false}
				fakeLVM(t, volumes)
				t.Setenv("VMHOST_VM_ID", vm.ID)
				point := ""
				if metadata == "present" {
					point = managedSnapshotNativeName("p1")
				}
				t.Setenv("VMHOST_POINT", point)
				t.Setenv("VMHOST_STATE", state)
				fakeCommand(t, "virsh", `case "$3" in
snapshot-list) echo "$VMHOST_POINT";;
domstate) echo "$VMHOST_STATE";;
dumpxml) echo "<domain><uuid>$VMHOST_VM_ID</uuid></domain>";;
list) echo "$VMHOST_VM_ID";;
esac`)
				command := protocol.Command{OperationID: "delete-p1", Kind: "snapshot-delete", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "p1"}}
				record := &managedSnapshotDeleteRecord{MetadataDeleted: metadata == "gone in the journal"}
				if err := e.runNativeSnapshotDelete(context.Background(), command, record); err != nil || !record.MetadataDeleted {
					t.Fatalf("native step: %v, metadata deleted %v", err, record.MetadataDeleted)
				}
				if want := state == "shut off"; volumes[disk] != want {
					t.Fatalf("%s VM: volume active=%v after the re-drive, want %v", state, volumes[disk], want)
				}
			})
		}
	}
}
