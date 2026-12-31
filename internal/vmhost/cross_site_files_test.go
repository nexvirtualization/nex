// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// lvmMigrationEngine is an engine whose host registers the shared LVM repository of vm, as the
// other shared LVM tests seed one.
func lvmMigrationEngine(t *testing.T, vm protocol.VMCreateSpec) *ManagedEngine {
	t.Helper()
	e := migrationEngine(t)
	s := sharedLVMTestRegistration()
	applied := s
	applied.Path = "/dev/" + testVolumeGroup
	saveMigrationJournal(t, e, managedJournal{Command: protocol.Command{OperationID: "storage-lvm", Kind: "storage-register", Storage: &s}, AppliedStorage: &applied})
	return e
}

// fakeLVMWithSizes is fakeLVM that also answers the size listing of a volume group.
func fakeLVMWithSizes(t *testing.T, volumes map[string]bool, sizes map[string]int64) *[]string {
	t.Helper()
	calls := fakeLVM(t, volumes)
	inner := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "lvs" && slices.Contains(args, "lv_name,lv_size") {
			*calls = append(*calls, name+" "+strings.Join(args, " "))
			var out strings.Builder
			for volume, size := range sizes {
				fmt.Fprintf(&out, "  %s|%d\n", volume, size)
			}
			return []byte(out.String()), nil
		}
		return inner(ctx, name, args...)
	})
	return calls
}

func lvmCrossSiteVM() protocol.VMCreateSpec {
	s := sharedLVMTestRegistration()
	vm := managedTestVM()
	vm.ClusterID, vm.HostID = s.ClusterID, s.HostID
	vm.Disks = []protocol.VMDisk{{StorageID: s.ID, Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}
	return vm
}

func TestCrossSiteDiskSourcesSizesVolumesWithoutActivatingThem(t *testing.T) {
	ctx := context.Background()
	vm := lvmCrossSiteVM()
	e := lvmMigrationEngine(t, vm)
	headName, layerName := lvmDiskName(vm.ID, 0), lvmVolumeName(vm.ID, "snap-0123456789ab")
	head, layer := lvmVolumePath(lvmTestVG, headName), lvmVolumePath(lvmTestVG, layerName)
	calls := fakeLVMWithSizes(t, map[string]bool{headName: false, layerName: false}, map[string]int64{headName: 21474836480, layerName: 4194304})
	layout := MigrationLayout{Spec: vm, Disks: []string{head}, DiskChains: [][]string{{head, layer}}}

	got, err := e.CrossSiteDiskSources(ctx, vm, layout, []int{0})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Index != 0 || got[0].Storage.ID != sharedLVMTestRegistration().ID || got[0].VirtualBytes != 20<<30 ||
		!slices.Equal(got[0].Layers, []MigrationDiskLayer{{Path: head, Bytes: 21474836480}, {Path: layer, Bytes: 4194304}}) {
		t.Fatalf("sources = %+v", got)
	}
	if slices.ContainsFunc(*calls, func(call string) bool { return strings.HasPrefix(call, "lvchange") }) {
		t.Fatalf("sizing a volume activated it: %q", *calls)
	}

	foreignVM, otherGroup := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "nex_fedcba9876543210fedcba9876543210"
	for name, chain := range map[string][]string{
		"a volume of another VM":    {head, lvmVolumePath(lvmTestVG, lvmDiskName(foreignVM, 0))},
		"a volume of another group": {head, lvmVolumePath(otherGroup, headName)},
		"a volume that is gone":     {head, lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, "gone"))},
		"an image file":             {head, "/srv/s/nex/vms/" + vm.Folder + "/disk-0.layer-1.qcow2"},
		"no chain":                  nil,
	} {
		t.Run(name, func(t *testing.T) {
			bad := layout
			bad.DiskChains = [][]string{chain}
			if sources, err := e.CrossSiteDiskSources(ctx, vm, bad, []int{0}); err == nil {
				t.Fatalf("sources = %+v", sources)
			}
		})
	}
	// A disk on storage this host does not register is still refused the way a local move refuses it.
	elsewhere := vm
	elsewhere.Disks = []protocol.VMDisk{{StorageID: "nowhere", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}
	if _, err := e.CrossSiteDiskSources(ctx, elsewhere, layout, []int{0}); err == nil || !strings.Contains(err.Error(), "not on file storage") {
		t.Fatalf("a disk on unknown storage = %v", err)
	}
	if _, err := e.CrossSiteDiskSources(ctx, vm, layout, []int{1}); err == nil {
		t.Fatal("a disk the VM does not have was described")
	}
}

func TestActivateCrossSiteVolumesActivatesExclusivelyOnlyForAStoppedVM(t *testing.T) {
	ctx := context.Background()
	domains := migrationVirsh(t)
	vm := lvmCrossSiteVM()
	e := lvmMigrationEngine(t, vm)
	diskName, tpmName := lvmDiskName(vm.ID, 0), lvmVolumeName(vm.ID, "tpm")
	volumes := map[string]bool{diskName: false, tpmName: false}
	calls := fakeLVM(t, volumes)

	writeMigrationFile(t, filepath.Join(domains, vm.ID), "running")
	if err := e.ActivateCrossSiteVolumes(ctx, vm); err == nil || volumes[diskName] || volumes[tpmName] {
		t.Fatalf("a running VM's volumes were activated: err=%v %v", err, volumes)
	}
	writeMigrationFile(t, filepath.Join(domains, vm.ID), "shut off")
	if err := e.ActivateCrossSiteVolumes(ctx, vm); err != nil {
		t.Fatal(err)
	}
	if !volumes[diskName] || !volumes[tpmName] {
		t.Fatalf("volumes = %v", volumes)
	}
	// Exclusive, so another host holding a volume refuses it; and no TPM container is mounted.
	want := "lvchange --activate ey " + lvmTestVG + "/" + diskName + " " + lvmTestVG + "/" + tpmName
	if !slices.Contains(*calls, want) && !slices.Contains(*calls, "lvchange --activate ey "+lvmTestVG+"/"+tpmName+" "+lvmTestVG+"/"+diskName) {
		t.Fatalf("calls = %q", *calls)
	}
	if slices.ContainsFunc(*calls, func(call string) bool { return strings.HasPrefix(call, "mount") }) {
		t.Fatalf("the TPM container was mounted: %q", *calls)
	}
}

func TestExportCrossSiteFirmwareCarriesFirmwareKeptOnSharedStorage(t *testing.T) {
	e, vm, layout := firmwareMigrationFixture(t)
	ctx := context.Background()
	layout.NVRAM = lvmVolumePath(lvmTestVG, lvmNVRAMName(vm.ID))
	layout.TPM = lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, "tpm"))
	dir := filepath.Join(t.TempDir(), "export")

	// A local move leaves the VM's shared state where it is; a cross-site move cannot.
	if artifacts, err := e.ExportMigrationFirmware(ctx, vm.ID, layout, dir, false); err != nil || len(artifacts) != 0 {
		t.Fatalf("a local move's export = %+v, %v", artifacts, err)
	}
	artifacts, err := e.ExportCrossSiteFirmware(ctx, vm.ID, layout, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 2 || artifacts[0].Kind != "nvram" || artifacts[1].Kind != "swtpm" || artifacts[1].Filename != "swtpm.tar" {
		t.Fatalf("cross-site export = %+v", artifacts)
	}
	if got := readMigrationFile(t, filepath.Join(dir, "nvram")); got != "guest boot entries" {
		t.Fatalf("exported NVRAM = %q", got)
	}
	if layout.NVRAM == "" || layout.TPM == "" {
		t.Fatal("the caller's layout was changed")
	}
}

// Firmware kept in the VM folder of a copied share (nvram.fd, tpm.img) travels with a cross-site move
// whether or not the layout is marked as carrying its firmware, and the kept source copy lists it
// for removal in both cases.
func TestCrossSiteFirmwareInTheVMFolderOfAShareTravelsAndIsListedForRemoval(t *testing.T) {
	e, vm, layout := firmwareMigrationFixture(t)
	ctx := context.Background()
	folder := "/srv/nex/s/nex/vms/" + vm.Folder
	layout.NVRAM, layout.TPM = folder+"/nvram.fd", folder+"/tpm.img"
	for _, marked := range []bool{false, true} {
		layout.LocalFirmware = marked
		artifacts, err := e.ExportCrossSiteFirmware(ctx, vm.ID, layout, filepath.Join(t.TempDir(), "export"))
		if err != nil || len(artifacts) != 2 || artifacts[0].Kind != "nvram" || artifacts[1].Kind != "swtpm" {
			t.Fatalf("marked=%t: export = %+v, %v", marked, artifacts, err)
		}
		if got := MigrationStorageFirmware(vm, layout); !slices.Equal(got, []string{layout.NVRAM, layout.TPM}) {
			t.Fatalf("marked=%t: files to remove with the source copy = %q", marked, got)
		}
	}
}

func TestMigrationStorageFirmware(t *testing.T) {
	vm := managedTestVM()
	local := firmwareVariablesPath(vm.ID)
	volume := func(suffix string) string { return lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, suffix)) }
	for _, tc := range []struct {
		name     string
		firmware string
		tpm      string
		nvram    string
		tpmPath  string
		want     []string
	}{
		{"BIOS without TPM", "bios", protocol.TPMNone, "", "", nil},
		{"UEFI on the host", "uefi", protocol.TPMNone, local, "", nil},
		{"UEFI the owner did not observe", "uefi", protocol.TPMNone, "", "", nil},
		{"UEFI in a volume", "uefi", protocol.TPMNone, volume("nvram"), "", []string{volume("nvram")}},
		{"UEFI in the VM directory", "uefi", protocol.TPMNone, "/srv/nex/s/nex/vms/" + vm.Folder + "/nvram.fd", "", []string{"/srv/nex/s/nex/vms/" + vm.Folder + "/nvram.fd"}},
		{"TPM in a container", "bios", protocol.TPM20, "", volume("tpm"), []string{volume("tpm")}},
		{"TPM on the host", "bios", protocol.TPM20, "", "", nil},
		{"both in volumes", "uefi", protocol.TPM20, volume("nvram"), volume("tpm"), []string{volume("nvram"), volume("tpm")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := vm
			spec.Boot.Firmware, spec.Boot.TPM = tc.firmware, tc.tpm
			if got := MigrationStorageFirmware(spec, MigrationLayout{NVRAM: tc.nvram, TPM: tc.tpmPath}); !slices.Equal(got, tc.want) {
				t.Fatalf("shared firmware = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRemoveMigrationVolumesRemovesOnlyTheVMsOwnVolumesOfAStoppedVM(t *testing.T) {
	ctx := context.Background()
	setForTest(t, &tpmMountSource, func(string) (string, error) { return "", nil })
	domains := migrationVirsh(t)
	vm := lvmCrossSiteVM()
	e := lvmMigrationEngine(t, vm)
	headName, layerName, nvramName := lvmDiskName(vm.ID, 0), lvmVolumeName(vm.ID, "snap-0123456789ab"), lvmNVRAMName(vm.ID)
	otherName := lvmDiskName("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 0)
	volumes := map[string]bool{headName: true, layerName: true, nvramName: true, otherName: true}
	fakeLVM(t, volumes)
	head, layer, nvram := lvmVolumePath(lvmTestVG, headName), lvmVolumePath(lvmTestVG, layerName), lvmVolumePath(lvmTestVG, nvramName)

	// Nothing goes while any path is not the VM's own volume of a registered shared group.
	for name, bad := range map[string]string{
		"a volume of another VM":    lvmVolumePath(lvmTestVG, otherName),
		"a volume of another group": lvmVolumePath("nex_fedcba9876543210fedcba9876543210", headName),
		"an image file":             "/srv/s/nex/vms/" + vm.Folder + "/disk-0.qcow2",
	} {
		if err := e.RemoveMigrationVolumes(ctx, vm.ID, []string{head, bad}); err == nil || len(volumes) != 4 {
			t.Fatalf("%s: err=%v volumes=%v", name, err, volumes)
		}
	}
	// A VM that still runs here keeps its volumes.
	writeMigrationFile(t, filepath.Join(domains, vm.ID), "running")
	if err := e.RemoveMigrationVolumes(ctx, vm.ID, []string{head, layer}); err == nil || !strings.Contains(err.Error(), "running") || len(volumes) != 4 {
		t.Fatalf("running VM: err=%v volumes=%v", err, volumes)
	}
	// So does one whose TPM container is mounted.
	writeMigrationFile(t, filepath.Join(domains, vm.ID), "shut off")
	setForTest(t, &tpmMountSource, func(string) (string, error) { return "dm:tpm", nil })
	if err := e.RemoveMigrationVolumes(ctx, vm.ID, []string{head, layer}); err == nil || len(volumes) != 4 {
		t.Fatalf("mounted TPM container: err=%v volumes=%v", err, volumes)
	}
	setForTest(t, &tpmMountSource, func(string) (string, error) { return "", nil })

	for range 2 { // the second pass finds them already removed
		if err := e.RemoveMigrationVolumes(ctx, vm.ID, []string{head, layer, nvram}); err != nil {
			t.Fatal(err)
		}
	}
	if len(volumes) != 1 || !volumes[otherName] {
		t.Fatalf("volumes = %v, want only the other VM's", volumes)
	}
	if err := e.RemoveMigrationVolumes(ctx, vm.ID, nil); err != nil {
		t.Fatal(err)
	}
}

// The stop pass releases a stopped VM's volumes with DeactivateVMVolumes. While a cross-site send
// holds the volumes it is refused and they stay active, an activation again (the safety net after a
// restart) keeps the hold, and only ReleaseCrossSiteVolumes gives them back.
func TestCrossSiteVolumesStayActiveWhileTheSendHoldsThem(t *testing.T) {
	ctx := context.Background()
	setForTest(t, &tpmMountSource, func(string) (string, error) { return "", nil })
	domains := migrationVirsh(t)
	vm := lvmCrossSiteVM()
	e := lvmMigrationEngine(t, vm)
	diskName := lvmDiskName(vm.ID, 0)
	volumes := map[string]bool{diskName: false}
	calls := fakeLVM(t, volumes)
	writeMigrationFile(t, filepath.Join(domains, vm.ID), "shut off")
	deactivations := func() int {
		n := 0
		for _, call := range *calls {
			if strings.HasPrefix(call, "lvchange --activate n") {
				n++
			}
		}
		return n
	}

	if err := e.ActivateCrossSiteVolumes(ctx, vm); err != nil || !volumes[diskName] {
		t.Fatalf("activation: err=%v volumes=%v", err, volumes)
	}
	t.Cleanup(func() { e.releaseCrossSiteHold(vm.ID) })
	for range 2 { // every pass of the stop reconcile
		if err := e.DeactivateVMVolumes(ctx, vm); err == nil || !volumes[diskName] || deactivations() != 0 {
			t.Fatalf("a release went through a send's hold: err=%v volumes=%v calls=%q", err, volumes, *calls)
		}
	}
	if err := e.ActivateCrossSiteVolumes(ctx, vm); err != nil {
		t.Fatalf("activating again under the hold: %v", err)
	}
	if err := e.DeactivateVMVolumes(ctx, vm); err == nil || !volumes[diskName] {
		t.Fatalf("the repeated activation dropped the hold: err=%v volumes=%v", err, volumes)
	}
	if err := e.ReleaseCrossSiteVolumes(ctx, vm); err != nil || volumes[diskName] {
		t.Fatalf("release: err=%v volumes=%v", err, volumes)
	}
	// Nothing holds them any more, so the stop pass releases as for any stopped VM.
	if err := e.ActivateCrossSiteVolumes(ctx, vm); err != nil {
		t.Fatal(err)
	}
	e.releaseCrossSiteHold(vm.ID)
	if err := e.DeactivateVMVolumes(ctx, vm); err != nil || volumes[diskName] {
		t.Fatalf("release after the hold ended: err=%v volumes=%v", err, volumes)
	}

	// A snapshot operation of the VM that runs keeps the send from taking the volumes.
	snapshot, err := tryManagedSnapshotOperationLock(ctx, e.stateDir, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer managedSnapshotUnlock(snapshot)
	if err := e.ActivateCrossSiteVolumes(ctx, vm); err == nil || volumes[diskName] {
		t.Fatalf("activated under a snapshot operation: err=%v volumes=%v", err, volumes)
	}
}

// A copy that stops before its end abandons its hold; for a VM nothing holds, it touches no volume.
func TestAbandonCrossSiteVolumesEndsAHoldAndOtherwiseDoesNothing(t *testing.T) {
	ctx := context.Background()
	setForTest(t, &tpmMountSource, func(string) (string, error) { return "", nil })
	domains := migrationVirsh(t)
	vm := lvmCrossSiteVM()
	e := lvmMigrationEngine(t, vm)
	diskName := lvmDiskName(vm.ID, 0)
	volumes := map[string]bool{diskName: true}
	calls := fakeLVM(t, volumes)
	writeMigrationFile(t, filepath.Join(domains, vm.ID), "shut off")

	// Nothing held: no volume is looked at, so a VM whose volumes another operation keeps is not
	// disturbed.
	before := len(*calls)
	if err := e.AbandonCrossSiteVolumes(ctx, vm); err != nil || len(*calls) != before || !volumes[diskName] {
		t.Fatalf("without a hold: err=%v volumes=%v new calls=%q", err, volumes, (*calls)[before:])
	}
	volumes[diskName] = false
	if err := e.ActivateCrossSiteVolumes(ctx, vm); err != nil || !volumes[diskName] {
		t.Fatalf("activation: err=%v volumes=%v", err, volumes)
	}
	if err := e.AbandonCrossSiteVolumes(ctx, vm); err != nil || volumes[diskName] {
		t.Fatalf("with a hold: err=%v volumes=%v", err, volumes)
	}
	// The hold is gone, so the stop pass releases again and a second abandon is a no-op.
	if held, _ := e.holdCrossSiteVolumes(ctx, vm.ID); !held {
		t.Fatal("the hold was not ended")
	}
	e.releaseCrossSiteHold(vm.ID)
}

// The arriving VM's own variable store and TPM container are where InstallMigrationFirmware puts
// them: beside its first disk, in its VM folder on host-local storage too, and nothing for state
// the VM does not have.
func TestCrossSiteLiveFirmwareIsWhereTheTargetKeepsTheArrivingVMsState(t *testing.T) {
	setForTest(t, &backupTPMStateRoot, t.TempDir())
	setForTest(t, &firmwareVariablesDir, t.TempDir())
	vm := managedTestVM()
	e, root := migrationStorageEngine(t, vm)
	disks := []string{filepath.Join(root, "nex/vms", vm.Folder, "disk-0.qcow2")}

	vm.Boot.Firmware, vm.Boot.TPM = "uefi", protocol.TPM20
	nvram, tpm, err := e.CrossSiteLiveFirmware(context.Background(), vm, disks)
	if dir := filepath.Dir(disks[0]); err != nil || nvram != filepath.Join(dir, "nvram.fd") || tpm != filepath.Join(dir, "tpm.img") {
		t.Fatalf("live firmware = %q, %q, %v", nvram, tpm, err)
	}
	vm.Boot.Firmware, vm.Boot.TPM = "bios", protocol.TPMNone
	if nvram, tpm, err = e.CrossSiteLiveFirmware(context.Background(), vm, disks); err != nil || nvram != "" || tpm != "" {
		t.Fatalf("a VM without firmware state = %q, %q, %v", nvram, tpm, err)
	}
}
