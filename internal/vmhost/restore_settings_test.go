// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestRestoreSettingsKeepUnstartableVMStopped(t *testing.T) {
	l := newRestoreLab(t)
	virsh, err := exec.LookPath("virsh")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("RESTORE_VIRSH", virsh)
	fakeCommand(t, "virsh", `if test "$3" = domcapabilities; then
 echo '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/></domainCapabilities>'
 else exec "$RESTORE_VIRSH" "$@"; fi`)
	v := l.vm
	v.Memory.SizeMiB = 70000
	v.CPU.Model, v.CPU.Count = "Skylake-Server", runtime.NumCPU()+1
	v.Boot.TPM = protocol.TPM20
	v.Devices = []protocol.VMDevice{deviceGraphics, deviceAudio}
	v.USBDevices = []protocol.VMUSBDevice{{ID: "usb", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "1234"}}}
	original := v
	notes, err := l.e.RestoreSettings(t.Context(), &v)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, a := range notes {
		counts[a.Code]++
	}
	if counts["memory_mode_changed"] != 1 || counts["device_missing"] != 3 || counts["cpu_unavailable"] != 1 || counts["too_large"] != 2 || counts["tpm_unsupported"] != 1 || v.Memory.Mode != "maximum" || v.Memory.SizeMiB != original.Memory.SizeMiB || v.CPU.Model != original.CPU.Model || v.CPU.Count != original.CPU.Count || v.Boot != original.Boot || len(v.Devices)+len(v.USBDevices) != 0 {
		t.Fatalf("restore %+v, notes %+v", v, notes)
	}
	if err := l.e.managedCapacity(t.Context(), v, nil); err == nil {
		t.Fatal("a normal VM create accepted the unsupported CPU")
	}
	// The restore's create placement, write and define can all keep the stopped settings.
	ctx := WithRestorePlacement(t.Context())
	if _, err = l.e.CheckVMPlacement(ctx, protocol.Command{Kind: "vm-create", OperationID: "restore-settings", VM: &v}); err != nil {
		t.Fatal(err)
	}
	newFakeTPMHost(t)
	plan, err := l.e.RestorePlan("restore-settings", v)
	if err != nil {
		t.Fatal(err)
	}
	out, err := l.e.RestoreWrite(ctx, "restore-settings", plan.Spec, l.src)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.e.RestoreDefine(ctx, "restore-settings", out, false); err != nil {
		t.Fatal(err)
	}
	if state, err := ManagedVMState(ctx, v.ID); err != nil || state != "shut off" {
		t.Fatalf("restored state %s, %v", state, err)
	}
}

func TestRestoreSettingsCheckCPUFeaturesAndFirmware(t *testing.T) {
	e, v, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	fakeCommand(t, "virsh", `case "$*" in *domcapabilities*) echo '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch><os supported="yes"/></domainCapabilities>';; *) exit 1;; esac`)
	v.CPU.Model = "Skylake-Server"
	v.CPU.Features = []protocol.CPUFeature{{Name: "avx", Policy: "require"}}
	notes, err := e.RestoreSettings(t.Context(), &v)
	if err != nil || !slices.ContainsFunc(notes, func(a protocol.BackupAdvisory) bool { return a.Code == "cpu_unavailable" }) || len(v.CPU.Features) != 1 {
		t.Fatalf("features: %+v %v", notes, err)
	}
	v.Boot.Firmware = "uefi"
	for _, tc := range []struct{ caps, reason string }{
		{"", "machine type"},
		{`<os supported="yes"/>`, "UEFI"},
		{`<os supported="yes"><enum name="firmware"><value>efi</value></enum><firmwareFeatures supported="yes"><enum name="enrolledKeys"><value>no</value></enum></firmwareFeatures></os>`, "Secure Boot"},
	} {
		fakeCommand(t, "virsh", `echo '<domainCapabilities><domain>kvm</domain><arch>x86_64</arch>`+tc.caps+`</domainCapabilities>'`)
		if _, err := e.RestoreSettings(t.Context(), &v); err == nil || !strings.Contains(err.Error(), tc.reason) {
			t.Fatalf("expected %s refusal, got %v", tc.reason, err)
		}
	}
}

func TestRestoreSettingsSelectFreeDevices(t *testing.T) {
	e, v, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	f := newPCIFixture(t)
	setForTest(t, &managedPCIRoot, f.root)
	f.gpuPair(14)
	f.device("0000:02:00.0", "0403", "0fab", 15)
	pair := []protocol.VMDevice{{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "1c82"}, {Address: "0000:01:00.1", VendorID: "10de", DeviceID: "0fb9"}}
	held := protocol.VMDevice{Address: "0000:02:00.0", VendorID: "10de", DeviceID: "0fab"}
	other := v
	other.ID = "22222222-2222-4222-8222-222222222222"
	other.Name = "holder"
	other.Folder = testVMFolder(other)
	other.Devices = []protocol.VMDevice{held}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create-holder", Kind: "vm-create", VM: &other}, Result: protocol.Result{OperationID: "create-holder", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	v.Devices = append(pair, held)
	notes, err := e.RestoreSettings(t.Context(), &v)
	if err != nil || !slices.Equal(v.Devices, pair) || len(notes) != 1 || notes[0].Code != "device_missing" || notes[0].Recorded != held.Address {
		t.Fatalf("PCI %+v %+v %v", v.Devices, notes, err)
	}
	v.Devices = nil
	_, _, radio := usbFixture(t)
	v.USBDevices = []protocol.VMUSBDevice{radio, {ID: "gone", Name: "Other", Device: &protocol.USBDeviceSelector{VendorID: "ffff", ProductID: "ffff"}}}
	notes, err = e.RestoreSettings(t.Context(), &v)
	if err != nil || len(v.USBDevices) != 1 || v.USBDevices[0].ID != "radio" || len(notes) != 1 || notes[0].Code != "device_missing" {
		t.Fatalf("USB %+v %+v %v", v.USBDevices, notes, err)
	}
}

func TestRestoreFreshFirmwareAndRecordedMedia(t *testing.T) {
	for _, secure := range []string{"on", "off"} {
		t.Run(secure, func(t *testing.T) {
			l := newRestoreLab(t)
			newFakeTPMHost(t)
			setForTest(t, &backupNVRAMOwner, func(context.Context) (int, int, error) { return os.Getuid(), os.Getgid(), nil })
			setForTest(t, &restoreOVMFDir, t.TempDir())
			template := "OVMF_VARS_4M.fd"
			if secure == "on" {
				template = "OVMF_VARS_4M.ms.fd"
			}
			if err := os.WriteFile(filepath.Join(restoreOVMFDir, template), []byte("firmware template"), 0600); err != nil {
				t.Fatal(err)
			}
			v := l.vm
			v.Boot = protocol.VMBoot{Firmware: "uefi", TPM: protocol.TPM20, SecureBoot: secure, MediaBootOrder: 1}
			for _, name := range []string{"disc.iso", "drivers.iso"} {
				writeTestISO(t, filepath.Join(l.storage.Path, "nex/iso", name), 32774)
			}
			v.MediaID = protocol.MediaIDForFile(l.storage.ID, "nex/iso/disc.iso")
			v.DriversMediaID = protocol.MediaIDForFile(l.storage.ID, "nex/iso/drivers.iso")
			out, err := l.restore("fresh", v)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(out.NVRAM)
			if err != nil || string(raw) != "firmware template" || !fileExists(out.TPM) {
				t.Fatalf("fresh state %q %s %v", raw, out.TPM, err)
			}
			xml, err := os.ReadFile(filepath.Join(l.state, v.ID+".xml"))
			if err != nil || !strings.Contains(string(xml), "disc.iso") || !strings.Contains(string(xml), "drivers.iso") || out.Spec.Boot != v.Boot {
				t.Fatalf("restored XML %s %v", xml, err)
			}
		})
	}
}

func TestRestoreSettingsOmitDiscThatDisappeared(t *testing.T) {
	e, v, s := placementEngine(t)
	placementNative(t, s, func(uint64) error { return nil })
	v.MediaID = protocol.MediaIDForFile(s.ID, "nex/iso/missing.iso")
	v.Boot.MediaBootOrder, v.Disks[0].BootOrder = 1, 0
	notes, err := e.RestoreSettings(t.Context(), &v)
	if err != nil || len(notes) != 1 || notes[0].Code != "media_missing" || v.MediaID != "" || v.Boot.MediaBootOrder != 0 || v.Disks[0].BootOrder != 1 {
		t.Fatalf("missing disc: %+v %+v %v", v, notes, err)
	}
}

func TestRestoreDedicatedMemoryClaimedAfterAdmission(t *testing.T) {
	l := newRestoreLab(t)
	ctx := WithRestorePlacement(t.Context())
	const op = "restore-capacity-race"
	vm := l.vm
	if notes, err := l.e.RestoreSettings(ctx, &vm); err != nil || len(notes) != 0 || vm.Memory.Mode != "dedicated" {
		t.Fatalf("initial admission: %+v, %v", notes, err)
	}
	// A stopped VM reserves the rest of the dedicated capacity after admission.
	other := vm
	other.ID, other.Name = "22222222-2222-4222-8222-222222222222", "holder"
	other.Folder = testVMFolder(other)
	other.Memory.SizeMiB = 65536 - 2048
	if err := l.e.save(managedJournal{Command: protocol.Command{OperationID: "other-vm", Kind: "vm-create", VM: &other}, Result: protocol.Result{OperationID: "other-vm", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.e.CheckVMPlacement(ctx, protocol.Command{Kind: "vm-create", OperationID: op, VM: &vm}); err != nil {
		t.Fatal(err)
	}
	plan, err := l.e.RestorePlan(op, vm)
	if err != nil {
		t.Fatal(err)
	}
	out, err := l.e.RestoreWrite(ctx, op, plan.Spec, l.src)
	if err != nil {
		t.Fatal(err)
	}
	// The final check under the definition lock must refuse the stale settings.
	if err := l.e.RestoreDefine(ctx, op, out, false); err == nil || !strings.Contains(err.Error(), "dedicated") {
		t.Fatalf("stale dedicated reservation: %v", err)
	}
	if _, started := l.e.JournaledCommand(op); started {
		t.Fatal("a definition with overcommitted memory was journaled")
	}
	notes, err := l.e.RestoreSettings(ctx, &out.Spec)
	if err != nil || len(notes) != 1 || notes[0].Code != "memory_mode_changed" || out.Spec.Memory.Mode != "maximum" {
		t.Fatalf("second admission: %+v, %v", notes, err)
	}
	if err := l.e.RestoreDefine(ctx, op, out, false); err != nil {
		t.Fatal(err)
	}
}
