// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const lvmTestVG = "nex_0123456789abcdef0123456789abcdef"

func lvmTestStorage() protocol.StorageRegistration {
	return protocol.StorageRegistration{ID: "lvm", Kind: protocol.StorageKindISCSI, Path: "/dev/" + lvmTestVG,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: lvmTestVG}}}
}

func lvmTestJournals(s protocol.StorageRegistration) []managedJournal {
	return []managedJournal{{Command: protocol.Command{Kind: "storage-register", Storage: &s}, Result: protocol.Result{Status: "succeeded"}, AppliedStorage: &s}}
}

// fakeLVM records every LVM command and answers lvs from a volume table: name → active.
// fakeLVMUUIDs is each fake volume's lv_uuid by name: lvcreate gives a new one, and a test changes
// one to stand for a volume made again under the same name.
var fakeLVMUUIDs = map[string]string{}

func fakeLVM(t *testing.T, volumes map[string]bool) *[]string {
	t.Helper()
	var calls []string
	clear(fakeLVMUUIDs)
	for name := range volumes {
		fakeLVMUUIDs[name] = "found-" + name
	}
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch name {
		case "vgs":
			return []byte("  4194304\n"), nil
		case "lvs":
			if slices.Contains(args, "lv_uuid") {
				volume := strings.TrimPrefix(args[len(args)-1], lvmTestVG+"/")
				if _, ok := volumes[volume]; !ok {
					return nil, errors.New("Failed to find logical volume")
				}
				return []byte("  " + fakeLVMUUIDs[volume] + "\n"), nil
			}
			var out strings.Builder
			for volume, active := range volumes {
				flag := "0"
				if active {
					flag = "1"
				}
				fmt.Fprintf(&out, "  %s|%s\n", volume, flag)
			}
			return []byte(out.String()), nil
		case "lvcreate":
			volume := args[slices.Index(args, "--name")+1]
			if _, taken := volumes[volume]; taken {
				return nil, errors.New("Logical Volume " + volume + " already exists")
			}
			volumes[volume] = true
			fakeLVMUUIDs[volume] = fmt.Sprintf("made-%s-%d", volume, len(calls))
		case "lvremove":
			delete(volumes, strings.TrimPrefix(args[len(args)-1], lvmTestVG+"/"))
		case "lvchange":
			for _, arg := range args[2:] {
				volumes[strings.TrimPrefix(arg, lvmTestVG+"/")] = args[1] != "n"
			}
		}
		return nil, nil
	})
	return &calls
}

func TestDiskPlansValidateEveryNewDisksProvisioning(t *testing.T) {
	for _, tc := range []struct {
		name       string
		storage    protocol.StorageRegistration
		firstThin  bool
		secondThin bool
		refused    bool
	}{
		{"shared-lvm", lvmTestStorage(), false, true, true},
		{"nfs-mixed", protocol.StorageRegistration{ID: "nfs", Kind: protocol.StorageKindNFS}, false, true, false},
		{"smb-thin", protocol.StorageRegistration{ID: "smb", Kind: protocol.StorageKindSMB}, true, true, false},
		{"thin-only", protocol.StorageRegistration{ID: "thin-only", Capabilities: protocol.StorageCapabilities{VMDisk: true, Thin: true}}, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := tc.storage
			if !protocol.IsSharedLVM(storage) {
				storage.Path = t.TempDir()
			}
			js := lvmTestJournals(storage)
			vm := managedTestVM()
			vm.Disks = []protocol.VMDisk{
				{StorageID: storage.ID, Name: "system", SizeGiB: 1, Bus: "virtio", Thin: tc.firstThin},
				{StorageID: storage.ID, Name: "data", SizeGiB: 1, Bus: "virtio", Thin: tc.secondThin},
			}
			previous := vm
			previous.Disks = vm.Disks[:1]
			oldPath := filepath.Join(storage.Path, "nex/vms", vm.Folder, "disk-0.qcow2")
			if protocol.IsSharedLVM(storage) {
				oldPath = lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
			}
			cur := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &previous}, Disks: []string{oldPath}, Targets: []string{"vda"}}
			fakeLVM(t, map[string]bool{lvmDiskName(vm.ID, 0): true})
			for name, plan := range map[string]func() error{
				"create-or-restore-new": func() error {
					_, _, err := managedDiskPlan(js, vm)
					return err
				},
				"add-disk": func() error {
					_, err := managedUpdateLayout(context.Background(), js, cur, vm)
					return err
				},
			} {
				t.Run(name, func(t *testing.T) {
					err := plan()
					if tc.refused {
						if err == nil || !strings.Contains(err.Error(), "storage does not support the selected disk provisioning mode") {
							t.Fatalf("unsupported provisioning admitted: %v", err)
						}
					} else if err != nil {
						t.Fatalf("supported mixed provisioning refused: %v", err)
					}
				})
			}
		})
	}
}

func TestLVMVolumeSizeRoundsMeasuredImageToExtents(t *testing.T) {
	calls := fakeLVM(t, map[string]bool{})
	fakeCommand(t, "qemu-img", `echo '{"required": 393216, "fully-allocated": 10739318784}'`)
	if err := lvmCreateImage(context.Background(), lvmTestVG, "nex-vm-disk0", 10<<30); err != nil {
		t.Fatal(err)
	}
	// 10739318784 bytes need 2561 extents of 4 MiB.
	want := "lvcreate --yes --activate ey --size 10741612544b --name nex-vm-disk0 " + lvmTestVG
	if !slices.Contains(*calls, want) {
		t.Fatalf("lvcreate = %v, want %q", *calls, want)
	}
}

// Without an explicit raw <loader>, libvirt 11.3 infers qcow2 from the NVRAM
// and rejects Debian's raw OVMF descriptors. The variables must stay qcow2.
func TestSharedLVMPlanAndDomainUseBlockVolumes(t *testing.T) {
	for _, secureBoot := range []string{protocol.SecureBootOn, protocol.SecureBootOff} {
		vm := managedTestVM()
		vm.Boot.Firmware, vm.Boot.TPM, vm.Boot.SecureBoot = "uefi", "", secureBoot
		vm.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}
		js := lvmTestJournals(lvmTestStorage())
		targets, disks, err := managedDiskPlan(js, vm)
		if err != nil {
			t.Fatal(err)
		}
		wantDisk := "/dev/" + lvmTestVG + "/nex-" + vm.ID + "-disk0"
		if len(targets) != 1 || targets[0].VolumeGroup != lvmTestVG || targets[0].Dir != "" || disks[0] != wantDisk {
			t.Fatalf("plan targets=%+v disks=%v", targets, disks)
		}
		nvram := managedNVRAMPath(vm, disks)
		if nvram != "/dev/"+lvmTestVG+"/nex-"+vm.ID+"-nvram" {
			t.Fatalf("NVRAM placement %q", nvram)
		}
		vm.NICs = nil
		targetNames, media, drivers := managedTargets(vm)
		b, err := managedDomainXML(vm, nil, disks, targetNames, media, "", drivers, "", nvram)
		if err != nil {
			t.Fatal(err)
		}
		var d managedDomain
		if err = xml.Unmarshal(b, &d); err != nil {
			t.Fatal(err)
		}
		disk := d.Devices.Disks[0]
		if disk.Type != "block" || disk.Source.Dev != wantDisk || disk.Source.File != "" || disk.Driver.Type != "qcow2" || disk.Driver.Discard != "unmap" {
			t.Fatalf("disk XML %+v %+v", disk, disk.Source)
		}
		if n := d.OS.NVRAM; n == nil || n.Type != "block" || n.Format != "qcow2" || n.location() != nvram {
			t.Fatalf("NVRAM XML %+v", n)
		}
		on := secureBoot == protocol.SecureBootOn
		sb, sbStated := firmwareFeature(d.OS, "secure-boot")
		keys, keysStated := firmwareFeature(d.OS, "enrolled-keys")
		if d.OS.Firmware != "efi" || d.OS.Loader == nil || d.OS.Loader.Format != "raw" || !sbStated || !keysStated || sb != on || keys != on || (d.Features.SMM != nil) != on {
			t.Fatalf("Secure Boot %s: firmware %q loader %+v features %+v SMM %+v", secureBoot, d.OS.Firmware, d.OS.Loader, d.OS.FirmwareFeatures, d.Features.SMM)
		}
		if err = validateManagedDefinition(b, b); err != nil {
			t.Fatalf("block definition does not validate against itself: %v", err)
		}
		// libvirt fills in the build it selected; that observed definition still matches the request.
		code, vars := "/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"
		if on {
			code, vars = "/usr/share/OVMF/OVMF_CODE_4M.ms.fd", "/usr/share/OVMF/OVMF_VARS_4M.ms.fd"
		}
		observed := strings.Replace(string(b), `<loader format="raw"></loader>`, `<loader readonly="yes" secure="`+yesNo(on)+`" type="pflash" format="raw">`+code+`</loader>`, 1)
		observed = strings.Replace(observed, `<nvram type="block" format="qcow2">`, `<nvram type="block" format="qcow2" template="`+vars+`" templateFormat="raw">`, 1)
		if observed == string(b) || !strings.Contains(observed, vars) {
			t.Fatalf("observed definition not derived from %s", b)
		}
		if err = validateManagedDefinition([]byte(observed), b); err != nil {
			t.Fatalf("observed selected firmware does not validate: %v", err)
		}
		flipped := strings.Replace(observed, `<feature enabled="`+yesNo(on)+`" name="secure-boot">`, `<feature enabled="`+yesNo(!on)+`" name="secure-boot">`, 1)
		if err = validateManagedDefinition([]byte(flipped), b); err == nil || !strings.Contains(err.Error(), "Secure Boot") {
			t.Fatalf("observed opposite Secure Boot accepted: %v", err)
		}
	}
}

// A file store keeps libvirt's selection untouched; carrying a volume store onto an edit
// carries the raw loader with it.
func TestFileNVRAMKeepsAutoselectionAndVolumeCarriesRawLoader(t *testing.T) {
	var file, volume managedOS
	file.setNVRAM(firmwareVariablesPath("vm"))
	volume.setNVRAM(lvmVolumePath(lvmTestVG, "nex-"+managedTestVM().ID+"-nvram"))
	if file.Loader != nil || file.NVRAM.Type != "" || file.NVRAM.Format != "" {
		t.Fatalf("file store %+v %+v", file.Loader, file.NVRAM)
	}
	if volume.Loader == nil || volume.Loader.Format != "raw" || volume.NVRAM.Format != "qcow2" {
		t.Fatalf("volume store %+v %+v", volume.Loader, volume.NVRAM)
	}
	want, err := xml.Marshal(managedDomain{OS: managedOS{Firmware: "efi", NVRAM: file.NVRAM}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := xml.Marshal(managedDomain{OS: managedOS{Firmware: "efi", Loader: volume.Loader, NVRAM: volume.NVRAM}})
	if err != nil {
		t.Fatal(err)
	}
	carried, err := carryFirmwareVariables(want, got)
	if err != nil {
		t.Fatal(err)
	}
	var d managedDomain
	if err = xml.Unmarshal(carried, &d); err != nil || d.OS.Loader == nil || d.OS.Loader.Format != "raw" || d.OS.NVRAM.location() != volume.NVRAM.location() {
		t.Fatalf("carried %s (%v)", carried, err)
	}
}

func TestStoppedVMVolumesDeactivateOnlyWhenShutOff(t *testing.T) {
	vm := managedTestVM()
	vm.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio"}}
	js := lvmTestJournals(lvmTestStorage())
	disk := "nex-" + vm.ID + "-disk0"
	volumes := map[string]bool{disk: true, "nex-" + vm.ID + "-nvram": true, "nex-00000000-0000-0000-0000-000000000000-disk0": true}
	calls := fakeLVM(t, volumes)
	t.Setenv("VMHOST_VM_ID", vm.ID)
	t.Setenv("VMHOST_STATE", "running")
	fakeCommand(t, "virsh", `case "$3" in list) printf '%s\n' "$VMHOST_VM_ID";; domstate) echo "$VMHOST_STATE";; *) exit 2;; esac`)
	if err := deactivateStoppedVMVolumes(context.Background(), js, vm); err == nil || !volumes[disk] {
		t.Fatalf("a running VM's volumes were released: %v %v", err, *calls)
	}
	t.Setenv("VMHOST_STATE", "shut off")
	if err := deactivateStoppedVMVolumes(context.Background(), js, vm); err != nil {
		t.Fatal(err)
	}
	if volumes[disk] || volumes["nex-"+vm.ID+"-nvram"] || !volumes["nex-00000000-0000-0000-0000-000000000000-disk0"] {
		t.Fatalf("deactivation touched the wrong volumes: %v", volumes)
	}
	if err := activateVMVolumes(context.Background(), js, vm, "ey"); err != nil || !volumes[disk] {
		t.Fatalf("exclusive activation: %v %v", err, volumes)
	}
	setForTest(t, &nativeRun, func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "lvchange" {
			return nil, errors.New("lock held by another host")
		}
		return []byte("  " + disk + "|0\n"), nil
	})
	if err := activateVMVolumes(context.Background(), js, vm, "ey"); err == nil {
		t.Fatal("activation held by another host was accepted")
	}
}

// Activation includes volume groups used only by snapshots. The source must
// release those volumes too so a stopped move can activate them exclusively on the target.
func TestStoppedVMVolumesDeactivateEveryRevisionsVolumeGroups(t *testing.T) {
	vm := managedTestVM()
	vm.Disks = []protocol.VMDisk{{StorageID: "local", Name: "system", SizeGiB: 8, Bus: "virtio"}}
	captured := vm
	captured.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio"}}
	js := append(lvmTestJournals(lvmTestStorage()), managedJournal{Command: protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: &captured}})
	disk := "nex-" + vm.ID + "-disk0"
	volumes := map[string]bool{disk: false}
	fakeLVM(t, volumes)
	t.Setenv("VMHOST_VM_ID", vm.ID)
	t.Setenv("VMHOST_STATE", "shut off")
	fakeCommand(t, "virsh", `case "$3" in list) printf '%s\n' "$VMHOST_VM_ID";; domstate) echo "$VMHOST_STATE";; *) exit 2;; esac`)
	if err := activateVMVolumes(context.Background(), js, vm, "ey"); err != nil || !volumes[disk] {
		t.Fatalf("activation of the point's volume group: %v %v", err, volumes)
	}
	if err := deactivateStoppedVMVolumes(context.Background(), js, vm); err != nil || volumes[disk] {
		t.Fatalf("deactivation left the point's volumes active: %v %v", err, volumes)
	}
}

func TestSharedLVMRemovalBeforeRuntimeSetup(t *testing.T) {
	setForTest(t, &sanlockRuntimeRoot, t.TempDir())
	path := lvmLocalConfPath()
	// A 0.11.0-pre1 host already has the correct host ID but no discard policy.
	const previous = "# Written by Nex Core for shared LVM on iSCSI; local changes are replaced.\nglobal {\n\tuse_lvmlockd = 1\n}\nlocal {\n\thost_id = 3\n}\n"
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(previous), 0644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	vmID := managedTestVM().ID
	name := lvmDiskName(vmID, 0)
	fakeLVM(t, map[string]bool{name: false})
	run := nativeRun
	failure := errors.New("device busy")
	setForTest(t, &nativeRun, func(ctx context.Context, cmd string, args ...string) ([]byte, error) {
		if cmd != "lvremove" {
			return run(ctx, cmd, args...)
		}
		want := []string{"--yes", "--config", "devices { issue_discards = 1 }", lvmTestVG + "/" + name}
		if !slices.Equal(args, want) {
			t.Errorf("lvremove %q, want %q", args, want)
		}
		return nil, failure
	})
	if err := lvmRemoveVolume(ctx, lvmVolumePath(lvmTestVG, name)); !errors.Is(err, failure) {
		t.Errorf("single volume removal = %v", err)
	}
	if err := removeDeletedVMVolumes(ctx, lvmTestVG, vmID, "", true); !errors.Is(err, failure) {
		t.Errorf("VM deletion = %v", err)
	}
	if _, err := RemoveSharedLVMVolume(ctx, lvmTestStorage(), name); !errors.Is(err, failure) {
		t.Errorf("repository cleanup = %v", err)
	}
	if conf, err := os.ReadFile(path); err != nil || string(conf) != previous {
		t.Fatalf("lvmlocal.conf = %q, %v", conf, err)
	}
}

func TestDeletedVMVolumesRemovedOrReleased(t *testing.T) {
	vmID := managedTestVM().ID
	other := "nex-00000000-0000-0000-0000-000000000000-disk0"
	volumes := map[string]bool{"nex-" + vmID + "-disk0": true, "nex-" + vmID + "-snap-op-vda": false, "nex-" + vmID + "-nvram": true, other: true}
	fakeLVM(t, volumes)
	if err := removeDeletedVMVolumes(context.Background(), lvmTestVG, vmID, lvmVolumePath(lvmTestVG, "nex-"+vmID+"-nvram"), false); err != nil {
		t.Fatal(err)
	}
	if _, ok := volumes["nex-"+vmID+"-nvram"]; ok || volumes["nex-"+vmID+"-disk0"] {
		t.Fatalf("retain delete must remove NVRAM and release disks: %v", volumes)
	}
	if err := removeDeletedVMVolumes(context.Background(), lvmTestVG, vmID, "", true); err != nil {
		t.Fatal(err)
	}
	if len(volumes) != 1 || !volumes[other] {
		t.Fatalf("delete left or removed the wrong volumes: %v", volumes)
	}
}

// A keep-disks delete removes the variable store the definition used. After a restore replace
// that is the restore's volume; the VM's original store is a retained volume and stays.
func TestKeepDisksDeleteRemovesTheDomainNVRAMVolume(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware = "uefi"
	vm.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}
	disk := "nex-" + vm.ID + "-disk0"
	original, restored := "nex-"+vm.ID+"-nvram", "nex-"+vm.ID+"-restore-replace-1-nvram"
	volumes := map[string]bool{disk: true, original: false, restored: true}
	fakeLVM(t, volumes)
	virshLog := filepath.Join(t.TempDir(), "virsh.log")
	t.Setenv("VIRSH_LOG", virshLog)
	t.Setenv("VIRSH_XML", `<domain><os><nvram type="block" format="qcow2"><source dev="`+lvmVolumePath(lvmTestVG, restored)+`"/></nvram></os></domain>`)
	fakeCommand(t, "virsh", `echo "$@" >> "$VIRSH_LOG"; case "$3" in dumpxml) printf '%s' "$VIRSH_XML";; esac`)
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	js := append(lvmTestJournals(lvmTestStorage()), managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{Status: "succeeded"}})
	j := managedJournal{Command: protocol.Command{OperationID: "delete-1", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID}}, Retained: []string{lvmVolumePath(lvmTestVG, disk)}}
	if err := e.finishDelete(context.Background(), &j, js, true, false); err != nil {
		t.Fatal(err)
	}
	if _, kept := volumes[original]; !kept || volumes[disk] {
		t.Fatalf("delete removed the retained NVRAM volume or kept a disk active: %v", volumes)
	}
	if _, ok := volumes[restored]; ok {
		t.Fatalf("delete removed the wrong NVRAM volume: %v", volumes)
	}
	if got := readTestFile(t, virshLog); !strings.Contains(got, "undefine "+vm.ID+" --keep-nvram") {
		t.Fatalf("undefine arguments: %s", got)
	}
	if j.NVRAMPath != lvmVolumePath(lvmTestVG, restored) {
		t.Fatalf("the store was not recorded before undefine: %q", j.NVRAMPath)
	}
}

// A running UEFI guest holds its NVRAM volume's write lock; the image check shares it.
func TestQcow2ImageEndSharesTheImageLock(t *testing.T) {
	fakeCommand(t, "qemu-img", `case " $* " in *" -U "*) echo '{"image-end-offset": 540672}';; *) echo 'Failed to get shared "write" lock' >&2; exit 1;; esac`)
	if end, err := qcow2ImageEnd(context.Background(), lvmVolumePath(lvmTestVG, lvmNVRAMName(managedTestVM().ID))); err != nil || end != 540672 {
		t.Fatalf("image end of a locked volume = %d, %v", end, err)
	}
}

// qemu-img convert follows a backing file, so the artifact itself is checked before any volume
// is created or written: a header pointing at another VM's volume must not be restored.
func TestRestoreVolumeImageRefusesAnArtifactWithABackingFile(t *testing.T) {
	vm := managedTestVM()
	calls := fakeLVM(t, map[string]bool{})
	log := filepath.Join(t.TempDir(), "qemu-img.log")
	t.Setenv("QEMU_LOG", log)
	fakeCommand(t, "qemu-img", `echo "$@" >> "$QEMU_LOG"; case "$1" in info) echo '{"format":"qcow2","virtual-size":8589934592,"backing-filename":"/dev/`+lvmTestVG+`/nex-00000000-0000-0000-0000-000000000000-disk0"}';; measure) echo '{"fully-allocated": 8590000000}';; esac`)
	err := restoreVolumeImage(context.Background(), filepath.Join(t.TempDir(), "disk0.qcow2"), "qcow2", lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0)), 8<<30)
	if err == nil {
		t.Fatal("restored an artifact with a backing file")
	}
	if got := readTestFile(t, log); strings.Contains(got, "convert") || slices.ContainsFunc(*calls, func(c string) bool { return strings.HasPrefix(c, "lvcreate") }) {
		t.Fatalf("the artifact was written before it was checked: %s %q", got, *calls)
	}
}

// libvirt reports a qcow2 variable template as templateFormat; reading it as raw would write
// the qcow2 container as variable content.
func TestInitNVRAMVolumeReadsTheTemplateFormat(t *testing.T) {
	vm := managedTestVM()
	path := lvmVolumePath(lvmTestVG, lvmNVRAMName(vm.ID))
	for attribute, format := range map[string]string{` templateFormat="qcow2"`: "qcow2", "": "raw"} {
		log := filepath.Join(t.TempDir(), "qemu-img.log")
		t.Setenv("QEMU_LOG", log)
		fakeCommand(t, "qemu-img", `echo "$@" >> "$QEMU_LOG"`)
		t.Setenv("VIRSH_XML", `<domain><os><nvram template="/usr/share/OVMF/OVMF_VARS_4M.fd"`+attribute+` format="qcow2"/></os></domain>`)
		fakeCommand(t, "virsh", `printf '%s' "$VIRSH_XML"`)
		if err := initNVRAMVolume(context.Background(), vm.ID, path); err != nil {
			t.Fatal(err)
		}
		got := readTestFile(t, log)
		if !strings.Contains(got, "convert -f "+format+" -O qcow2 /usr/share/OVMF/OVMF_VARS_4M.fd "+path) || !strings.Contains(got, "compare -f "+format+" -F qcow2 ") {
			t.Fatalf("template format %q: %s", format, got)
		}
	}
}

// A new NVRAM copy is written under a partial name and takes its own name only once verified,
// so an interrupted copy leaves the copy absent, which every retry and cleanup understands.
func TestInterruptedNVRAMCopyLeavesTheCopyAbsent(t *testing.T) {
	vmID := managedTestVM().ID
	source := lvmVolumePath(lvmTestVG, lvmNVRAMName(vmID))
	copyPath := lvmVolumePath(lvmTestVG, lvmVolumeName(vmID, "snap-op-nvram"))
	root := t.TempDir()
	file := func(path string) string { return filepath.Join(root, filepath.Base(path)) }
	if err := os.WriteFile(file(source), []byte(strings.Repeat("v", 4096)), 0600); err != nil {
		t.Fatal(err)
	}
	volumes := map[string]bool{filepath.Base(source): true}
	fakeLVM(t, volumes)
	lvm := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := lvm(ctx, name, args...)
		switch name {
		case "lvcreate":
			err = os.WriteFile(filepath.Join(root, args[len(args)-2]), nil, 0600)
		case "lvremove":
			err = os.Remove(file(args[len(args)-1]))
		case "lvrename":
			delete(volumes, args[1])
			volumes[args[2]] = true
			err = os.Rename(filepath.Join(root, args[1]), filepath.Join(root, args[2]))
		}
		return out, err
	})
	interrupted := true
	setForTest(t, &openVolume, func(path string, flag int) (*os.File, error) {
		if flag&os.O_WRONLY != 0 && interrupted {
			return nil, errors.New("power lost")
		}
		return os.OpenFile(file(path), flag, 0)
	})
	t.Setenv("NVRAM_ROOT", root)
	fakeCommand(t, "qemu-img", `for f; do :; done; if [ -s "$NVRAM_ROOT/$(basename "$f")" ]; then echo '{"image-end-offset": 4096}'; else exit 1; fi`)
	ctx := context.Background()
	if _, err := copyNVRAMVolume(ctx, source, copyPath, true); err == nil {
		t.Fatal("interrupted copy succeeded")
	}
	if manifest, err := nvramVolumeManifest(ctx, copyPath); err != nil || manifest.Exists {
		t.Fatalf("an interrupted copy must leave the copy absent: %+v, %v", manifest, err)
	}
	interrupted = false
	manifest, err := copyNVRAMVolume(ctx, source, copyPath, true)
	if err != nil || !manifest.Exists {
		t.Fatalf("retried copy = %+v, %v", manifest, err)
	}
	if _, partial := volumes[filepath.Base(nvramCopyPartial(copyPath))]; partial || !volumes[filepath.Base(copyPath)] {
		t.Fatalf("volumes after the retry: %v", volumes)
	}
}

// An inactive volume has no device node, so a retained disk volume must not look free to the
// next edit; lvcreate would refuse its name on every retry.
func TestManagedUpdateLayoutSkipsInactiveVolumeNames(t *testing.T) {
	cur := managedTestVM()
	cur.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 2}}
	curJ := managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &cur}, Disks: []string{lvmVolumePath(lvmTestVG, lvmDiskName(cur.ID, 0))}, Targets: []string{"vda"}, MediaTarget: "sda"}
	fakeLVM(t, map[string]bool{lvmDiskName(cur.ID, 0): true, lvmDiskName(cur.ID, 1): false})
	next := cur
	next.Disks = append(append([]protocol.VMDisk{}, cur.Disks...), protocol.VMDisk{StorageID: "lvm", Name: "data", SizeGiB: 4, Bus: "virtio"})
	l, err := managedUpdateLayout(context.Background(), lvmTestJournals(lvmTestStorage()), curJ, next)
	if err != nil {
		t.Fatal(err)
	}
	if want := lvmVolumePath(lvmTestVG, lvmDiskName(cur.ID, 2)); l.Disks[1] != want {
		t.Fatalf("new disk volume %q, want %q", l.Disks[1], want)
	}
}

// The detach precheck reads a stopped VM's chains through exclusive activation and gives the
// volumes back, so a start or move on another host is not refused afterwards. A stopped snapshot
// operation of the VM, which holds only its snapshot lock while it works on the volumes, keeps
// them: the release waits for a later probe.
func TestCheckStorageDetachReleasesTheVolumesItsProbeActivated(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	s := sharedLVMTestRegistration()
	s.Name = "SAN"
	applied := s
	applied.Path = "/dev/" + testVolumeGroup
	vm := managedTestVM()
	vm.ClusterID, vm.HostID = s.ClusterID, s.HostID
	vm.Disks = []protocol.VMDisk{{StorageID: s.ID, Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 2}}
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "reg", Status: "succeeded"}, AppliedStorage: &applied},
		{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Stage: "defined",
			Disks: []string{lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))}, Targets: []string{"vda"}},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	disk := lvmDiskName(vm.ID, 0)
	volumes := map[string]bool{disk: false}
	calls := fakeLVM(t, volumes)
	t.Setenv("VMHOST_VM_ID", vm.ID)
	fakeCommand(t, "virsh", `case "$3" in list) printf '%s\n' "$VMHOST_VM_ID";; domstate) echo "shut off";; *) exit 2;; esac`)
	probed := false
	e.observeChains = func(ctx context.Context, js []managedJournal, j managedJournal) ([][]string, error) {
		probed = true
		return nil, activateVMVolumes(ctx, js, *j.Command.VM, "ey")
	}
	deactivate := "lvchange --activate n " + lvmTestVG + "/" + disk
	snapshot, err := managedSnapshotOperationLock(context.Background(), e.stateDir, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.CheckStorageDetach(context.Background(), s.ID); err == nil || !probed || !volumes[disk] || slices.Contains(*calls, deactivate) {
		t.Fatalf("the probe released volumes under a snapshot operation: err=%v probed=%v %v %q", err, probed, volumes, *calls)
	}
	managedSnapshotUnlock(snapshot)
	probed, *calls = false, nil
	err = e.CheckStorageDetach(context.Background(), s.ID)
	if err == nil || !strings.Contains(err.Error(), "storage cannot detach while used by") {
		t.Fatalf("detach of a repository a VM uses = %v", err)
	}
	if !probed || volumes[disk] || !slices.Contains(*calls, deactivate) {
		t.Fatalf("the probe left a stopped VM's volume active: probed=%v %v %q", probed, volumes, *calls)
	}
}

// A revert to a stopped point failed "VM volume is missing or not active on this host".
// The revert holds only the VM's snapshot lock while it works on the volumes; the managed worker's
// stop pass (ReconcileClusterVMStopped) released them between two of its steps through
// DeactivateVMVolumes, which took only the managed operations lock.
func TestDeactivateVMVolumesLeavesASnapshotOperationsVolumes(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	s := sharedLVMTestRegistration()
	applied := s
	applied.Path = "/dev/" + testVolumeGroup
	vm := managedTestVM()
	vm.ClusterID, vm.HostID = s.ClusterID, s.HostID
	vm.Disks = []protocol.VMDisk{{StorageID: s.ID, Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 2}}
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "reg", Status: "succeeded"}, AppliedStorage: &applied},
		{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Stage: "defined",
			Disks: []string{lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))}, Targets: []string{"vda"}},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	disk := lvmDiskName(vm.ID, 0)
	volumes := map[string]bool{disk: true}
	calls := fakeLVM(t, volumes)
	t.Setenv("VMHOST_VM_ID", vm.ID)
	fakeCommand(t, "virsh", `case "$3" in list) printf '%s\n' "$VMHOST_VM_ID";; domstate) echo "shut off";; *) exit 2;; esac`)
	revert, err := managedSnapshotOperationLock(context.Background(), e.stateDir, vm.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.DeactivateVMVolumes(context.Background(), vm); err == nil || !volumes[disk] {
		t.Fatalf("the stop pass released the volumes of a running revert: err=%v %v %q", err, volumes, *calls)
	}
	managedSnapshotUnlock(revert)
	if err := e.DeactivateVMVolumes(context.Background(), vm); err != nil || volumes[disk] {
		t.Fatalf("the stop pass after the revert: err=%v %v %q", err, volumes, *calls)
	}
}

func TestStorageGuardAcceptsOnlyRecordedVolumeGroupBlockDisks(t *testing.T) {
	vm := managedTestVM()
	// The VM's journal makes the guard treat every disk as managed, as it does for a real VM.
	js := append(lvmTestJournals(lvmTestStorage()), managedJournal{Command: protocol.Command{Kind: "vm-create", VM: &vm}})
	verify := func(context.Context, protocol.StorageRegistration) error { return nil }
	domain := func(dev string) domainXML {
		var d domainXML
		d.UUID = vm.ID
		d.Devices.Disks = []diskXML{{Type: "block", Device: "disk", Source: sourceXML{Dev: dev}}}
		return d
	}
	if err := checkStorageStartup(context.Background(), domain("/dev/"+lvmTestVG+"/nex-"+vm.ID+"-disk0"), js, verify); err != nil {
		t.Fatalf("recorded VM volume refused: %v", err)
	}
	for _, dev := range []string{
		"/dev/" + lvmTestVG + "/nex-00000000-0000-0000-0000-000000000000-disk0", // another VM's volume
		"/dev/other_vg/nex-" + vm.ID + "-disk0",                                 // unrecorded volume group
		"/dev/sdb",                                                              // raw device
	} {
		if err := checkStorageStartup(context.Background(), domain(dev), js, verify); err == nil {
			t.Fatalf("guard accepted %s", dev)
		}
	}
}

// libvirt stores /dev/mapper/<vg>-<lv> with doubled hyphens in a 128-byte field.
// Even with a 64-character operation ID, all guest volumes must fit, including
// snapshot and revert NVRAM volumes and their partial copies.
func TestSharedLVMGuestVolumeNamesFitLibvirtMapperLimit(t *testing.T) {
	vm := managedTestVM()
	vm.Boot.Firmware = "uefi"
	vm.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 1}}
	fakeLVM(t, map[string]bool{})
	var domain managedDomain
	domain.OS.Firmware = "efi"
	domain.OS.setNVRAM(lvmVolumePath(lvmTestVG, lvmNVRAMName(vm.ID)))
	for _, operationID := range []string{"snap-running-1-798364730", "snap-" + strings.Repeat("a-", 29) + "b", strings.Repeat("o", 64)} {
		head, err := snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, operationID, "vda")
		if err != nil {
			t.Fatalf("overlay path for %q: %v", operationID, err)
		}
		nvram := managedNVRAMPath(vm, []string{lvmVolumePath(lvmTestVG, lvmVolumeName(vm.ID, restoreTag(operationID)+"-disk0"))})
		firmware, err := snapshotFirmwareSources(context.Background(), domain, vm.ID, "", operationID, "")
		if err != nil || len(firmware) != 1 {
			t.Fatalf("snapshot firmware for %q: %+v %v", operationID, firmware, err)
		}
		copied := firmware[0].SnapshotPath
		staged, previous := snapshotNVRAMVolume(lvmTestVG, vm.ID, operationID, ""), snapshotNVRAMVolume(lvmTestVG, vm.ID, operationID, "prev-")
		if !nvramVolume(copied) || !nvramVolume(staged) || !nvramVolume(previous) {
			t.Fatalf("snapshot NVRAM volumes %s, %s, %s are not variable stores", copied, staged, previous)
		}
		for _, path := range []string{head, nvram} {
			vg, name, ok := lvmVolumeOf(path)
			if !ok || !lvmGuestVolumeNameFits(vg, name) {
				t.Fatalf("libvirt cannot open %s: mapper path too long or not a Nex volume", path)
			}
		}
		// lvcreate -aey activates these too; libdevmapper refuses a name of 128 bytes or more.
		for _, path := range []string{copied, nvramCopyPartial(copied), staged, nvramCopyPartial(staged), previous} {
			vg, name, ok := lvmVolumeOf(path)
			if dm := strings.ReplaceAll(vg, "-", "--") + "-" + strings.ReplaceAll(name, "-", "--"); !ok || len(dm) >= 128 {
				t.Fatalf("device-mapper cannot activate %s: name %q has %d bytes", path, dm, len(dm))
			}
		}
	}
}

func TestLVMSnapshotOverlayCommandSequence(t *testing.T) {
	vm := managedTestVM()
	vm.Disks = []protocol.VMDisk{{StorageID: "lvm", Name: "system", SizeGiB: 8, Bus: "virtio"}}
	base := "/dev/" + lvmTestVG + "/nex-" + vm.ID + "-disk0"
	overlay := "nex-" + vm.ID + "-snap-" + lvmOperationTag("snap-1") + "-vda"
	head, err := snapshotOverlayPath("/dev/"+lvmTestVG, vm.ID, "snap-1", "vda")
	if err != nil || head != "/dev/"+lvmTestVG+"/"+overlay {
		t.Fatalf("overlay path %q %v", head, err)
	}
	record := managedSnapshotRecord{ExpectedAfter: managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: "vda", Source: head, Layers: []string{head, base}}}}}
	if !snapshotPrecreatesOverlays(record) || snapshotOutputHeadsAbsent(record) != nil {
		t.Fatal("LVM overlays must be pre-created and their presence is not evidence")
	}
	volumes := map[string]bool{"nex-" + vm.ID + "-disk0": true}
	calls := fakeLVM(t, volumes)
	log := t.TempDir() + "/qemu-img.log"
	t.Setenv("QEMU_LOG", log)
	fakeCommand(t, "qemu-img", `echo "$@" >> "$QEMU_LOG"; case "$1" in measure) echo '{"fully-allocated": 8590000000}';; esac`)
	command := protocol.Command{OperationID: "snap-1", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "s"}}
	j := managedJournal{Command: command, Snapshot: &record}
	if err = ensureSnapshotOverlays(context.Background(), j); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(*calls, func(c string) bool { return strings.HasPrefix(c, "lvcreate") && strings.Contains(c, overlay) }) {
		t.Fatalf("overlay volume not created: %v", *calls)
	}
	qemu := readTestFile(t, log)
	if !strings.Contains(qemu, "create -f qcow2 -u -b "+base+" -F qcow2 "+head+" 8G") {
		t.Fatalf("overlay not written over its parent: %s", qemu)
	}
	virshLog := t.TempDir() + "/virsh.log"
	t.Setenv("VIRSH_LOG", virshLog)
	fakeCommand(t, "virsh", `echo "$@" >> "$VIRSH_LOG"`)
	j.Snapshot.BeforeDomain = []byte("<domain/>")
	if err = (&ManagedEngine{}).runNativeSnapshot(context.Background(), j); err != nil {
		t.Fatal(err)
	}
	if got := readTestFile(t, virshLog); !strings.Contains(got, "--reuse-external") || !strings.Contains(got, "vda,snapshot=external,driver=qcow2,stype=block,file="+head) {
		t.Fatalf("snapshot-create-as arguments: %s", got)
	}
	if err = (&ManagedEngine{}).removeSnapshotPreparedOutputs(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if _, ok := volumes[overlay]; ok {
		t.Fatal("unreferenced overlay volume was not removed")
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// lvmlockd refuses exclusive activation while the running source holds shared
// locks. Live migration needs shared activation. Stopped relocation needs exclusive activation.
func TestMigrationDomainActivatesSharedLVMSharedForLiveMove(t *testing.T) {
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.MkdirAll(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	s := sharedLVMTestRegistration()
	applied := s
	applied.Path = "/dev/" + testVolumeGroup
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "reg", Kind: "storage-register", Storage: &s},
		Result: protocol.Result{OperationID: "reg", Status: "succeeded"}, AppliedStorage: &applied}); err != nil {
		t.Fatal(err)
	}
	stubStorageReady(t, storageAccess{})
	vm := managedTestVM()
	vm.ClusterID, vm.HostID = s.ClusterID, s.HostID
	vm.Disks = []protocol.VMDisk{{StorageID: s.ID, Name: "system", SizeGiB: 8, Bus: "virtio", BootOrder: 2}}
	disk := lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))
	layout := MigrationLayout{Spec: vm, Disks: []string{disk}, Targets: []string{"vda"}, DiskChains: [][]string{{disk}}, MediaTarget: "sda", DriversTarget: "sdb"}
	volumes := map[string]bool{lvmDiskName(vm.ID, 0): true, "nex-" + vm.ID + "-nvram": true}
	calls := fakeLVM(t, volumes)
	lvm := nativeRun
	setForTest(t, &nativeRun, func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "lvchange" && slices.Equal(args[:2], []string{"--activate", "ey"}) {
			// The source still holds the volumes shared.
			*calls = append(*calls, name+" "+strings.Join(args, " "))
			return nil, errors.New("exit status 5: Failed to lock logical volume")
		}
		return lvm(ctx, name, args...)
	})
	// The chain probe ends the build after activation; only the activation is under test.
	fakeCommand(t, "qemu-img", "exit 2")
	_, err := e.MigrationDomainXML(context.Background(), vm, layout)
	if err == nil || strings.Contains(err.Error(), "cannot activate") || !strings.Contains(strings.Join(*calls, "\n"), "lvchange --activate sy ") {
		t.Fatalf("live move activation = %v, calls %q", err, *calls)
	}
	*calls = nil
	if _, err = e.AdoptMigratedVM(context.Background(), "op", vm, layout, nil, nil); err == nil || !strings.Contains(strings.Join(*calls, "\n"), "lvchange --activate ey ") {
		t.Fatalf("stopped relocation activation = %v, calls %q", err, *calls)
	}
}

func TestUncertainStartKeepsVolumesUntilTheDomainJobEnds(t *testing.T) {
	for _, kind := range []string{"vm-create", "vm-power"} {
		t.Run(kind, func(t *testing.T) {
			vm := managedTestVM()
			vm.Disks[0].StorageID = "lvm"
			disk := lvmDiskName(vm.ID, 0)
			volumes := map[string]bool{disk: true}
			fakeLVM(t, volumes)
			j := managedJournal{Command: protocol.Command{Kind: kind, VM: &vm}, Stage: "starting", Result: protocol.Result{Status: "needs_attention"}}
			if kind == "vm-create" {
				j.Result.Status, j.StartOutcome = "succeeded", startOutcomeUncertainRequest
			} else {
				j.Command.VM = nil
				j.Command.Power = &protocol.VMPowerRequest{VMID: vm.ID, Action: "start"}
			}
			js := append(lvmTestJournals(lvmTestStorage()), j)
			// Historical volume discovery can use a snapshot's VM projection without its
			// optional request metadata; only actual start commands need start identity.
			js = append(js, managedJournal{Command: protocol.Command{Kind: "snapshot-create", VM: &vm}})
			t.Setenv("VMHOST_VM_ID", vm.ID)
			t.Setenv("VMHOST_JOB", "job-held")
			fakeCommand(t, "virsh", fakeStartVirshStderr(t)+`case "$3" in list) echo "$VMHOST_VM_ID";; domstate) echo "shut off";; domjobinfo) say "$VMHOST_JOB"; exit 1;; *) exit 2;; esac`)
			if err := deactivateStoppedVMVolumes(context.Background(), js, vm); err == nil || !volumes[disk] {
				t.Fatalf("uncertain start released its volume: %v %v", err, volumes)
			}
			t.Setenv("VMHOST_JOB", "job-ended")
			if err := deactivateStoppedVMVolumes(context.Background(), js, vm); err != nil || volumes[disk] {
				t.Fatalf("settled start did not release: %v %v", err, volumes)
			}
		})
	}
}

func TestFirmwareArtifactsAreReservedBeforeAllocation(t *testing.T) {
	for _, storage := range []protocol.StorageRegistration{lvmTestStorage(), nfsTestStorage(t.TempDir()), {ID: "local", Kind: protocol.StorageKindLocal, Path: t.TempDir()}} {
		t.Run(storage.ID, func(t *testing.T) {
			vm := managedTestVM()
			vm.Boot.Firmware, vm.Boot.TPM = "uefi", protocol.TPM20
			vm.Disks[0].StorageID = storage.ID
			js := lvmTestJournals(storage)
			targets, _, err := managedDiskPlan(js, vm)
			want := (uint64(vm.Disks[0].SizeGiB+4) << 30) + tpmContainerBytes + nvramVolumeBytes
			if err != nil || len(targets) != 1 || targets[0].Bytes != want {
				t.Fatalf("create capacity %+v, %v; want %d", targets, err, want)
			}
		})
	}
}

func TestNVRAMInitializationResumesBeforeCreateAndUpdateSettlement(t *testing.T) {
	for _, kind := range []string{"vm-create", "vm-update"} {
		for _, interruption := range []string{"after-define", "partial-convert", "compare-failure"} {
			t.Run(kind+"/"+interruption, func(t *testing.T) {
				e := managedTestEngine(t.TempDir())
				vm := managedTestVM()
				vm.NICs, vm.MediaID, vm.Boot.MediaBootOrder = nil, "", 0
				vm.Disks[0].StorageID, vm.Disks[0].BootOrder = "lvm", 1
				path := lvmVolumePath(lvmTestVG, lvmNVRAMName(vm.ID))
				disks := []string{lvmVolumePath(lvmTestVG, lvmDiskName(vm.ID, 0))}
				targets, media, drivers := managedTargets(vm)
				if kind == "vm-update" {
					previous := vm
					previous.Boot.Firmware = "bios"
					domain, err := managedDomainXML(previous, nil, disks, targets, media, "", drivers, "", "")
					if err != nil {
						t.Fatal(err)
					}
					if err := e.save(managedJournal{Command: protocol.Command{OperationID: "previous", Kind: "vm-create", VM: &previous},
						Result: protocol.Result{OperationID: "previous", Status: "succeeded"}, Domain: domain, Disks: disks, Targets: targets, MediaTarget: media, DriversTarget: drivers}); err != nil {
						t.Fatal(err)
					}
					vm.Revision++
				}
				domain, err := managedDomainXML(vm, nil, disks, targets, media, "", drivers, "", path)
				if err != nil {
					t.Fatal(err)
				}
				template := filepath.Join(t.TempDir(), "template.fd")
				if err := os.WriteFile(template, []byte("verified-firmware-template"), 0600); err != nil {
					t.Fatal(err)
				}
				native := strings.Replace(string(domain), `<nvram `, `<nvram template="`+template+`" templateFormat="raw" `, 1)
				t.Setenv("VMHOST_XML", native)
				t.Setenv("NVRAM_DATA", filepath.Join(t.TempDir(), "volume-data"))
				t.Setenv("NVRAM_LOG", filepath.Join(t.TempDir(), "qemu.log"))
				t.Setenv("NVRAM_FAILURE", interruption)
				fakeCommand(t, "virsh", `case "$3" in
domstate) echo "shut off";;
dumpxml) printf '%s' "$VMHOST_XML";;
dominfo) echo "Autostart: disable";;
autostart) exit 0;;
*) exit 2;;
esac`)
				fakeCommand(t, "qemu-img", `echo "$1" >> "$NVRAM_LOG"
case "$1" in
convert) if [ "$NVRAM_FAILURE" = partial-convert ]; then printf partial > "$NVRAM_DATA"; exit 1; fi; cp "$6" "$NVRAM_DATA";;
compare) [ "$NVRAM_FAILURE" = compare-failure ] && exit 1; cmp -s "$6" "$NVRAM_DATA";;
*) exit 2;;
esac`)
				command := protocol.Command{OperationID: "initialize-nvram", Kind: kind, VM: &vm}
				j := managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "pending"},
					Stage: "defining", Domain: domain, Disks: disks, Targets: targets, MediaTarget: media, DriversTarget: drivers,
					NVRAMInitializationPath: path}
				if kind == "vm-update" && interruption == "after-define" {
					name := lvmNVRAMName(vm.ID)
					fakeLVM(t, map[string]bool{name: true})
					a, err := ArtifactIdentity(context.Background(), path)
					if err != nil {
						t.Fatal(err)
					}
					j.EditArtifacts = []OwnedArtifact{a}
					fakeLVMUUIDs[name] = "replacement"
					if err := e.finishNVRAMInitialization(context.Background(), &j); err == nil || fileExists(os.Getenv("NVRAM_LOG")) {
						t.Fatal("wrote the firmware template to a replacement volume")
					}
					fakeLVMUUIDs[name] = a.VolumeUUID
				}
				if err := e.save(j); err != nil {
					t.Fatal(err)
				}
				if err := e.observeDefinition(context.Background(), j, "shut off"); err == nil {
					t.Fatal("uninitialized firmware was accepted as a complete definition")
				}
				if kind == "vm-create" {
					if err := e.startCreated(context.Background(), &j); err == nil {
						t.Fatal("uninitialized firmware reached the automatic start")
					}
				}
				observations := 0
				e.observe = func(_ context.Context, got managedJournal, _ string) error {
					observations++
					if !got.NVRAMInitialized || readTestFile(t, os.Getenv("NVRAM_DATA")) != "verified-firmware-template" {
						t.Fatal("VM settlement observed incomplete NVRAM")
					}
					return nil
				}
				result, err := e.Execute(context.Background(), command, nil)
				if interruption != "after-define" {
					if err != nil || result.Status != "needs_attention" || observations != 0 {
						t.Fatalf("initialization failure settled the VM: %+v (%v), observations %d", result, err, observations)
					}
					pending, readErr := e.readJournal(command.OperationID + ".json")
					if readErr != nil || pending.Stage != nvramInitializationStage || pending.NVRAMInitialized {
						t.Fatalf("initialization failure lost its durable checkpoint: %+v (%v)", pending, readErr)
					}
					t.Setenv("NVRAM_FAILURE", "")
					result, err = e.Execute(context.Background(), command, nil)
				}
				if err != nil || result.Status != "succeeded" || observations != 1 {
					t.Fatalf("initialization recovery %+v (%v), observations %d", result, err, observations)
				}
				settled, err := e.readJournal(command.OperationID + ".json")
				if err != nil || !settled.NVRAMInitialized {
					t.Fatalf("initialization completion was not durable: %+v (%v)", settled, err)
				}
				log := readTestFile(t, os.Getenv("NVRAM_LOG"))
				wantConversions := 1
				if interruption != "after-define" {
					wantConversions = 2
				}
				if strings.Count(log, "convert\n") != wantConversions {
					t.Fatalf("unexpected initialization retries: %s", log)
				}
				if err := os.WriteFile(os.Getenv("NVRAM_DATA"), []byte("guest-firmware-state"), 0600); err != nil {
					t.Fatal(err)
				}
				if replay, err := e.Execute(context.Background(), command, nil); err != nil || replay.Status != "succeeded" ||
					readTestFile(t, os.Getenv("NVRAM_DATA")) != "guest-firmware-state" || readTestFile(t, os.Getenv("NVRAM_LOG")) != log {
					t.Fatalf("completed replay reinitialized guest firmware: %+v (%v)", replay, err)
				}
			})
		}
	}
}

// A file belongs to a VM only below a folder made for that VM's ID: not a folder named by the ID,
// another VM's folder (even one whose ID shares all but its last digit), a short-ID folder, a
// crafted name or a folder of another repository.
func TestManagedVMOwnsOnlyFilesInTheVMsFolder(t *testing.T) {
	const vmID = "12345678-1234-4234-8234-123456789012"
	const other = "12345678-1234-4234-8234-123456789013"
	s := protocol.StorageRegistration{ID: "s", Kind: protocol.StorageKindLocal, Path: "/srv/s"}
	for path, want := range map[string]bool{
		"/srv/s/nex/vms/guest-" + vmID + "/disk-0.qcow2":        true,
		"/srv/s/nex/vms/renamed-later-" + vmID + "/snapshots/a": true,
		"/srv/s/nex/vms/" + vmID + "/disk-0.qcow2":              false,
		"/srv/s/nex/vms/guest-" + other + "/disk-0.qcow2":       false,
		"/srv/s/nex/vms/guest-12345678/disk-0.qcow2":            false,
		"/srv/s/nex/vms/guest-" + vmID:                          false,
		"/srv/s/nex/vms/../vms/guest-" + vmID + "/disk-0.qcow2": false,
		"/srv/other/nex/vms/guest-" + vmID + "/disk-0.qcow2":    false,
		"/srv/s/nex/vms/guest " + vmID + "/disk-0.qcow2":        false,
		"/srv/s/nex/detached/guest-" + vmID + "/disk-0.qcow2":   false,
	} {
		if got := managedVMOwns(s, s.Path, vmID, path); got != want {
			t.Errorf("managedVMOwns(%q) = %v, want %v", path, got, want)
		}
	}
	if !tpmContainerOf("/srv/s/nex/vms/guest-"+vmID+"/tpm.img", vmID) || tpmContainerOf("/srv/s/nex/vms/guest-"+other+"/tpm.img", vmID) {
		t.Error("a TPM container was bound to the wrong VM")
	}
}

// Releasing a replace's retained originals activates exactly the volumes its record lists; another
// volume of the VM in the same group and paths that are not volumes are left alone.
func TestRetainedReleaseActivatesOnlyTheRecordedVolumes(t *testing.T) {
	vmID := "12345678-1234-4234-8234-123456789012"
	disk, store, leftover := lvmDiskName(vmID, 0), lvmVolumeName(vmID, "nvram"), lvmDiskName(vmID, 1)
	calls := fakeLVM(t, map[string]bool{disk: false, store: false, leftover: false})
	paths := []string{lvmVolumePath(lvmTestVG, disk), "", "/srv/repo/nex/vms/guest/disk-0.qcow2", lvmVolumePath(lvmTestVG, store), lvmVolumePath(lvmTestVG, disk)}
	if err := lvmActivateVolumes(context.Background(), paths); err != nil {
		t.Fatal(err)
	}
	if want := []string{"lvchange --activate ey " + lvmTestVG + "/" + disk + " " + lvmTestVG + "/" + store}; !slices.Equal(*calls, want) {
		t.Fatalf("calls %q, want %q", *calls, want)
	}
}

const cleanupVM = "11111111-2222-3333-4444-555555555555"

// cleanupLVS is the lvs answer in --binary form: without it LVM prints lv_active_locally as text.
const cleanupLVS = "  nex-" + cleanupVM + "-disk0|214748364800|1\n  old_data|1073741824|0\n  nex_manifest|33554432|0\n  lvmlock|1048576|0\n  scratch|1048576|1\n"

// fakeCleanupLVM answers both lvs listings and vgs and records every command line; lvremove fails with removeErr.
func fakeCleanupLVM(t *testing.T, removeErr error) *[]string {
	t.Helper()
	var calls []string
	setForTest(t, &nativeRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		calls = append(calls, call)
		switch name {
		case "lvs":
			if call == "lvs --noheadings --binary --separator | -o lv_name,lv_active_locally "+testVolumeGroup {
				var names []string
				for _, line := range strings.Split(strings.TrimSpace(cleanupLVS), "\n") {
					f := strings.Split(strings.TrimSpace(line), "|")
					names = append(names, f[0]+"|"+f[2])
				}
				return []byte(strings.Join(names, "\n")), nil
			}
			if want := "lvs --noheadings --binary --units b --nosuffix --separator | -o lv_name,lv_size,lv_active_locally " + testVolumeGroup; call != want {
				t.Fatalf("ran %q, want %q", call, want)
			}
			return []byte(cleanupLVS), nil
		case "vgs":
			if want := "vgs --noheadings --units b --nosuffix --separator | -o vg_size,vg_free " + testVolumeGroup; call != want {
				t.Fatalf("ran %q, want %q", call, want)
			}
			return []byte("  2199023255552|88046829568\n"), nil
		case "lvremove":
			return nil, removeErr
		}
		return nil, nil
	})
	return &calls
}

func removeCalled(calls *[]string) bool {
	for _, c := range *calls {
		if strings.HasPrefix(c, "lvremove ") {
			return true
		}
	}
	return false
}

func TestListSharedLVMVolumeDetails(t *testing.T) {
	calls := fakeCleanupLVM(t, nil)
	volumes, group, err := ListSharedLVMVolumeDetails(context.Background(), sharedLVMTestRegistration())
	if err != nil {
		t.Fatal(err)
	}
	if len(volumes) != 5 || volumes[0].Size != 214748364800 || !volumes[0].ActiveLocal || volumes[0].VMID != cleanupVM {
		t.Fatalf("volumes = %+v", volumes)
	}
	if volumes[1].Name != "old_data" || volumes[1].ActiveLocal || volumes[1].VMID != "" || volumes[2].VMID != "" {
		t.Fatalf("volumes = %+v", volumes)
	}
	if group.Size != 2199023255552 || group.Free != 88046829568 {
		t.Fatalf("group = %+v", group)
	}
	if !volumes[4].ActiveLocal || len(*calls) != 2 {
		t.Fatalf("volumes = %+v, calls = %v", volumes, *calls)
	}
	for i, kind := range []string{"disk", "other", "recovery_record", "lock_leases", "other"} {
		if volumes[i].Kind != kind {
			t.Errorf("%s kind = %q, want %q", volumes[i].Name, volumes[i].Kind, kind)
		}
	}
}

func TestSharedLVMVolumeKind(t *testing.T) {
	vm := "nex-" + cleanupVM + "-"
	for name, want := range map[string]string{
		vm + "disk0": "disk", vm + "disk12": "disk", vm + "disk1-layer2": "disk_layer",
		vm + "snap-0123456789ab-vda": "snapshot", vm + "snap-0123456789ab-nvram": "snapshot",
		vm + "restore-0123456789ab-nvram": "restore", vm + "nvram": "nvram", vm + "tpm": "tpm", vm + "tpm-0123456789ab": "tpm",
		vm + "diskx": "vm_other", vm + "disk0-partial": "vm_other",
		"nex_manifest": "recovery_record", "lvmlock": "lock_leases", "old_data": "other", "nex-not-a-uuid-disk0": "other",
	} {
		if got := SharedLVMVolumeKind(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestListSharedLVMVolumeDetailsRefusesOtherRepositories(t *testing.T) {
	fakeCleanupLVM(t, nil)
	s := sharedLVMTestRegistration()
	s.Source.ISCSI.VolumeGroup = ""
	if _, _, err := ListSharedLVMVolumeDetails(context.Background(), s); err == nil {
		t.Fatal("repository without a shared volume group accepted")
	}
}

func TestRemoveSharedLVMVolume(t *testing.T) {
	s := sharedLVMTestRegistration()
	ctx := context.Background()

	calls := fakeCleanupLVM(t, nil)
	if absent, err := RemoveSharedLVMVolume(ctx, s, "old_data"); err != nil || absent {
		t.Fatalf("remove = %v, %v", absent, err)
	}
	if want := "lvremove --yes --config devices { issue_discards = 1 } " + testVolumeGroup + "/old_data"; (*calls)[len(*calls)-1] != want {
		t.Fatalf("last call = %q, want %q", (*calls)[len(*calls)-1], want)
	}

	calls = fakeCleanupLVM(t, nil)
	if absent, err := RemoveSharedLVMVolume(ctx, s, "gone"); err != nil || !absent || removeCalled(calls) {
		t.Fatalf("absent remove = %v, %v, %v", absent, err, *calls)
	}

	// A volume active on this host is refused whoever owns it.
	for _, name := range []string{"nex-" + cleanupVM + "-disk0", "scratch", SharedLVMManifestVolume, "lvmlock"} {
		calls = fakeCleanupLVM(t, nil)
		if _, err := RemoveSharedLVMVolume(ctx, s, name); err == nil || removeCalled(calls) {
			t.Fatalf("%s removed or accepted: %v", name, err)
		}
	}

	for _, msg := range []string{"LV locked by other host: nex_x/old_data", "lock failed: lock is held by host 2"} {
		fakeCleanupLVM(t, errors.New("cannot remove: "+msg))
		if _, err := RemoveSharedLVMVolume(ctx, s, "old_data"); !errors.Is(err, ErrSharedLVMVolumeActiveElsewhere) {
			t.Fatalf("%q = %v", msg, err)
		}
	}
	// The message carries only the last stderr line; the lock text is earlier in stderr.
	fakeCleanupLVM(t, &commandError{message: "lvremove failed: exit status 5: Failed to lock logical volume.",
		stderr: "  LV locked by other host: vg/old_data\n  Failed to lock logical volume.\n"})
	if _, err := RemoveSharedLVMVolume(ctx, s, "old_data"); !errors.Is(err, ErrSharedLVMVolumeActiveElsewhere) {
		t.Fatalf("multi-line stderr = %v", err)
	}
	fakeCleanupLVM(t, errors.New("device busy"))
	if _, err := RemoveSharedLVMVolume(ctx, s, "old_data"); err == nil || errors.Is(err, ErrSharedLVMVolumeActiveElsewhere) {
		t.Fatalf("generic failure = %v", err)
	}
}
