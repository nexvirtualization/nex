// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func hostdevTestVM() protocol.VMCreateSpec {
	v := managedTestVM()
	v.Devices = []protocol.VMDevice{
		{Address: "0000:0a:00.1", VendorID: "10de", DeviceID: "10f0", Name: "audio"},
		{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204", Name: "graphics"},
	}
	return v
}

func hostdevTestXML(t *testing.T, v protocol.VMCreateSpec) string {
	t.Helper()
	b, err := testDomainXML(v, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/disk-0.qcow2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestManagedDomainXMLPassesDevicesThroughSortedWithRootPortsToSpare(t *testing.T) {
	v := hostdevTestVM()
	b := hostdevTestXML(t, v)
	var d managedDomain
	if err := xml.Unmarshal([]byte(b), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Devices.Hostdev) != 2 || d.Devices.Hostdev[0].address() != "0000:0a:00.0" || d.Devices.Hostdev[1].address() != "0000:0a:00.1" {
		t.Fatalf("hostdevs not sorted by address: %+v", d.Devices.Hostdev)
	}
	if h := d.Devices.Hostdev[0]; h.Mode != "subsystem" || h.Type != "pci" || h.Managed != "yes" || h.Source.Address.Bus != "0x0a" || h.Source.Address.Function != "0x0" {
		t.Fatalf("hostdev %+v", h)
	}
	v.Devices[0], v.Devices[1] = v.Devices[1], v.Devices[0]
	if hostdevTestXML(t, v) != b {
		t.Fatal("the order the devices were listed in changed the definition")
	}
	v.Devices = nil
	plain := hostdevTestXML(t, v)
	if strings.Contains(plain, "hostdev") {
		t.Fatal("a VM without devices carries a hostdev")
	}
	if got, want := strings.Count(b, `model="pcie-root-port"`), strings.Count(plain, `model="pcie-root-port"`)+2; got != want {
		t.Fatalf("root ports with two devices = %d, want %d", got, want)
	}
}

func TestManagedDefinitionMustHoldExactlyTheExpectedDevices(t *testing.T) {
	v := hostdevTestVM()
	want := hostdevTestXML(t, v)
	// libvirt writes the guest address and the VFIO driver once it defines the domain.
	defined := strings.ReplaceAll(want, "</hostdev>", `<address type="pci" domain="0x0000" bus="0x05" slot="0x00" function="0x0"/></hostdev>`)
	defined = strings.Replace(defined, "<source>", `<driver name="vfio"></driver><source>`, 1)
	if err := validateManagedDefinition([]byte(defined), []byte(want)); err != nil {
		t.Fatalf("libvirt's form of the expected devices rejected: %v", err)
	}
	if err := validateManagedLiveDevices([]byte(defined), []byte(want)); err != nil {
		t.Fatalf("running VM with the expected devices rejected: %v", err)
	}
	first := strings.Index(want, "<hostdev")
	end := strings.Index(want, "</hostdev>") + len("</hostdev>")
	missing := want[:first] + want[end:]
	extra := strings.Replace(want, "</devices>", `<hostdev mode="subsystem" type="pci" managed="yes"><source><address domain="0x0000" bus="0x0b" slot="0x00" function="0x0"></address></source></hostdev></devices>`, 1)
	usb := strings.Replace(want, "</devices>", `<hostdev mode="subsystem" type="usb" managed="yes"><source><vendor id="0x1234"></vendor></source></hostdev></devices>`, 1)
	unmanaged := strings.Replace(want, `managed="yes"`, `managed="no"`, 1)
	for name, got := range map[string]string{"missing": missing, "extra": extra, "other kind": usb, "unmanaged": unmanaged} {
		if validateManagedDefinition([]byte(got), []byte(want)) == nil {
			t.Fatalf("%s device accepted in the persistent definition", name)
		}
		if name != "unmanaged" && name != "other kind" && validateManagedLiveDevices([]byte(got), []byte(want)) == nil {
			t.Fatalf("%s device accepted in the running definition", name)
		}
	}
	// A VM without devices still refuses every hostdev.
	v.Devices = nil
	if validateManagedDefinition([]byte(want), []byte(hostdevTestXML(t, v))) == nil {
		t.Fatal("a device the VM does not hold was accepted")
	}
}

func TestManagedStartRefusesDevicesTheHostNoLongerHas(t *testing.T) {
	calls := startLibvirt(t)
	lowMemoryHost(t, 16384)
	t.Setenv("VMHOST_STATE", "shut off")
	old := managedPCIRoot
	managedPCIRoot = t.TempDir() // a host with no PCI devices at all
	t.Cleanup(func() { managedPCIRoot = old })
	v := hostdevTestVM()
	if err := powerVM(context.Background(), protocol.VMPowerRequest{VMID: v.ID, Action: "start"}, &v); err == nil {
		t.Fatal("start accepted devices the host does not have")
	}
	if got := calls(); strings.Contains(got, "\nstart ") {
		t.Fatalf("refused start reached libvirt: %s", got)
	}
	v.Devices = nil
	if err := powerVM(context.Background(), protocol.VMPowerRequest{VMID: v.ID, Action: "start"}, &v); err != nil {
		t.Fatalf("start without devices: %v", err)
	}
}

func TestManagedDevicesBelongToOneVMOfTheHost(t *testing.T) {
	v := hostdevTestVM()
	other := managedTestVM()
	other.ID, other.Name = "22222222-2222-4222-8222-222222222222", "holder"
	other.Folder = testVMFolder(other)
	other.Devices = []protocol.VMDevice{{Address: "0000:0a:00.1", VendorID: "10de", DeviceID: "10f0"}}
	js := []managedJournal{{Command: protocol.Command{OperationID: "create-other", Kind: "vm-create", VM: &other}, Result: protocol.Result{Status: "succeeded"}}}
	if err := checkVMDevices(v, js); err == nil || !strings.Contains(err.Error(), "holder") || !strings.Contains(err.Error(), "0000:0a:00.1") {
		t.Fatalf("a device held by another VM was not refused by name: %v", err)
	}
	// The holder keeps its own devices when it is edited.
	if err := checkVMDevices(other, js); err != nil && strings.Contains(err.Error(), "already used") {
		t.Fatalf("a VM was refused its own device: %v", err)
	}
}

func TestManagedDevicesRoundTripThroughTheJournal(t *testing.T) {
	e := startEngine(t)
	v := hostdevTestVM()
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: &v}, Result: protocol.Result{OperationID: "create-1", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	got := currentDefinitions(journalsOf(t, e))[v.ID]
	if len(got.Devices) != 2 || got.Devices[0] != v.Devices[0] || got.Devices[1] != v.Devices[1] {
		t.Fatalf("journaled devices = %+v", got.Devices)
	}
}

func TestVMWithDevicesCannotArriveByMigration(t *testing.T) {
	_, err := managedTestEngine(t.TempDir()).CheckVMMigratePlacement(context.Background(), "move-1", hostdevTestVM(), nil, nil)
	if err == nil || err.Error() != protocol.VMHostBoundRefusal {
		t.Fatalf("migration admission = %v", err)
	}
}

func TestRestoreBuildLeavesHardwareForPlacement(t *testing.T) {
	captured := hostdevTestVM()
	captured.Boot.Firmware, captured.MediaID, captured.Boot.MediaBootOrder, captured.Disks[0].BootOrder = "bios", "", 0, 1
	req := protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1"}
	copied, err := BuildRestoreAsNewSpec(captured, req, "cluster-x", "host-y")
	if err != nil || len(copied.Devices) != 0 {
		t.Fatalf("restore as new kept devices: %+v %v", copied.Devices, err)
	}
	current := managedTestVM()
	current.Devices = []protocol.VMDevice{{Address: "0000:03:00.0", VendorID: "8086", DeviceID: "1521"}}
	replaced, err := BuildRestoreReplaceSpec(current, captured, protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", OriginalVMID: current.ID, StorageID: "storage-1", ConfirmReplace: true})
	if err != nil || len(replaced.Devices) != 0 {
		t.Fatalf("restore replace assigned devices before placement: %+v %v", replaced.Devices, err)
	}
}
