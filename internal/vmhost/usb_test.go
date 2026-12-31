// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func usbFixture(t *testing.T) (string, string, protocol.VMUSBDevice) {
	t.Helper()
	root := t.TempDir()
	usbFixtureWrite(t, filepath.Join(root, "proc/self"), "mountinfo", "")
	usbFixtureWrite(t, filepath.Join(root, "proc"), "swaps", "Filename Type Size Used Priority")
	if err := os.MkdirAll(filepath.Join(root, "sys/block"), 0700); err != nil {
		t.Fatal(err)
	}
	controller := filepath.Join(root, "sys/devices/pci0000:00/0000:00:14.0")
	hub := filepath.Join(controller, "usb1")
	device := filepath.Join(hub, "1-2")
	usbFixtureWrite(t, controller, "vendor", "0x8086")
	usbFixtureWrite(t, controller, "device", "0x1234")
	usbFixtureWrite(t, controller, "class", "0x0c0330")
	usbFixtureWrite(t, hub, "version", "2.00")
	usbFixtureWrite(t, hub, "bDeviceProtocol", "00")
	for name, value := range map[string]string{"idVendor": "1234", "idProduct": "abcd", "serial": "radio-serial", "product": "Radio", "busnum": "1", "devnum": "7", "devpath": "2", "authorized": "1", "bConfigurationValue": "1"} {
		usbFixtureWrite(t, device, name, value)
	}
	descriptors := []byte{18, 1, 0, 2, 0, 0, 0, 64, 0x34, 0x12, 0xcd, 0xab, 0, 1, 0, 0, 0, 1, 9, 2, 18, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 0, 0xff, 0, 0, 0}
	usbFixtureWrite(t, device, "descriptors", string(descriptors))
	for link, target := range map[string]string{"sys/bus/pci/devices/0000:00:14.0": controller, "sys/bus/usb/devices/usb1": hub, "sys/bus/usb/devices/1-2": device} {
		path := filepath.Join(root, link)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	old := managedPCIRoot
	managedPCIRoot = root
	t.Cleanup(func() { managedPCIRoot = old })
	return root, device, protocol.VMUSBDevice{ID: "radio", Name: "Radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd", Serial: "radio-serial"}}
}

func usbFixtureWrite(t *testing.T, dir, name, value string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestUSBResolutionRenumberingAndDuplicateSerial(t *testing.T) {
	root, dir, assignment := usbFixture(t)
	devices, err := observeUSB(root)
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := resolveUSB(assignment, devices)
	if err != nil || first.Port.RootHub != "usb2:00" || first.Port.Controller != "0000:00:14.0" {
		t.Fatalf("resolution: %+v %v", first, err)
	}
	usbFixtureWrite(t, dir, "devnum", "11")
	devices, _ = observeUSB(root)
	next, _, err := resolveUSB(assignment, devices)
	if err != nil || next.Address != 11 || sameUSBObservation(first, next) {
		t.Fatalf("renumbering: %+v %v", next, err)
	}
	port := protocol.VMUSBDevice{ID: "port", Name: "Port", Port: &first.Port}
	if got, _, err := resolveUSB(port, devices); err != nil || got.Address != 11 {
		t.Fatalf("port renumbering: %v", err)
	}
	devices = append(devices, next)
	if _, status, err := resolveUSB(assignment, devices); err == nil || status != "ambiguous" {
		t.Fatal("duplicate serial was selected")
	}
	port.Port = &protocol.USBPortSelector{Controller: first.Port.Controller, VendorID: first.Port.VendorID, DeviceID: first.Port.DeviceID, RootHub: "usb3:00", Ports: first.Port.Ports}
	if _, status, err := resolveUSB(port, devices); err == nil || status != "missing" {
		t.Fatal("USB2/USB3 route was conflated")
	}
}

func TestUSBEligibilityRejectsIncompleteObservations(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, string){
		"partial": func(t *testing.T, dir string) { usbFixtureWrite(t, dir, "descriptors", "partial") },
		"missing interface": func(t *testing.T, dir string) {
			raw, _ := os.ReadFile(filepath.Join(dir, "descriptors"))
			raw[22] = 2
			usbFixtureWrite(t, dir, "descriptors", string(raw))
		},
		"unauthorized": func(t *testing.T, dir string) { usbFixtureWrite(t, dir, "authorized", "0") },
	} {
		t.Run(name, func(t *testing.T) {
			root, dir, assignment := usbFixture(t)
			mutate(t, dir)
			devices, err := observeUSB(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, status, err := resolveUSB(assignment, devices); err == nil || status != "blocked" {
				t.Fatalf("unsafe device accepted: %s %v", status, err)
			}
		})
	}
}

func TestUSBEligibilityAllowsDeviceClasses(t *testing.T) {
	for _, class := range []byte{0, 2, 3, 8, 9, 10, 0xe0, 0xff} {
		t.Run(fmt.Sprintf("class-%02x", class), func(t *testing.T) {
			root, dir, assignment := usbFixture(t)
			raw, err := os.ReadFile(filepath.Join(dir, "descriptors"))
			if err != nil {
				t.Fatal(err)
			}
			raw[4], raw[32] = class, class
			usbFixtureWrite(t, dir, "descriptors", string(raw))
			for _, name := range []string{"block", "input", "hidraw"} {
				if err := os.MkdirAll(filepath.Join(dir, "1-2:1.0", name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			devices, err := observeUSB(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, status, err := resolveUSB(assignment, devices); err != nil {
				t.Fatalf("device class rejected: %s %v", status, err)
			}
		})
	}
}

func TestUSBEligibilityChecksHostUse(t *testing.T) {
	for _, use := range []string{"idle storage", "mounted", "holder", "swap", "idle network", "active network", "unknown network", "other device mounted", "missing signature", "unreadable signature", "malformed signature", "host signature"} {
		t.Run(use, func(t *testing.T) {
			root, dir, assignment := usbFixture(t)
			disk := filepath.Join(dir, "1-2:1.0/block/sdz")
			usbFixtureWrite(t, disk, "dev", "8:240")
			usbFixtureWrite(t, filepath.Join(root, "run/udev/data"), "b8:240", "E:DEVTYPE=disk")
			usbFixtureWrite(t, filepath.Join(root, "run/udev/data"), "b8:241", "E:DEVTYPE=partition")
			usbFixtureWrite(t, filepath.Join(disk, "sdz1"), "partition", "1")
			usbFixtureWrite(t, filepath.Join(disk, "sdz1"), "dev", "8:241")
			for _, part := range []string{disk, filepath.Join(disk, "sdz1")} {
				if err := os.MkdirAll(filepath.Join(part, "holders"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(filepath.Join(root, "sys/block"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(disk, filepath.Join(root, "sys/block/sdz")); err != nil {
				t.Fatal(err)
			}
			blocked := false
			switch use {
			case "missing signature":
				if err := os.Remove(filepath.Join(root, "run/udev/data/b8:241")); err != nil {
					t.Fatal(err)
				}
				blocked = true
			case "unreadable signature":
				path := filepath.Join(root, "run/udev/data/b8:241")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				blocked = true
			case "malformed signature":
				usbFixtureWrite(t, filepath.Join(root, "run/udev/data"), "b8:241", "E:ID_FS_TYPE")
				blocked = true
			case "host signature":
				usbFixtureWrite(t, filepath.Join(root, "run/udev/data"), "b8:241", "E:ID_FS_TYPE=zfs_member")
				blocked = true
			case "mounted":
				usbFixtureWrite(t, filepath.Join(root, "proc/self"), "mountinfo", "36 35 8:241 / /media/test rw - ext4 /dev/sdz1 rw")
				blocked = true
			case "holder":
				usbFixtureWrite(t, filepath.Join(disk, "sdz1/holders/dm-0"), "dev", "253:0")
				blocked = true
			case "swap":
				usbFixtureWrite(t, filepath.Join(root, "sys/class/block/sdz1"), "dev", "8:241")
				if err := os.MkdirAll(filepath.Join(root, "sys/class/block/sdz1/slaves"), 0700); err != nil {
					t.Fatal(err)
				}
				usbFixtureWrite(t, filepath.Join(root, "proc"), "swaps", "Filename Type Size Used Priority\n/dev/sdz1 partition 1024 0 -2")
				blocked = true
			case "idle network", "active network", "unknown network":
				net := filepath.Join(dir, "1-2:1.0/net/eth9")
				flags := "0x1002"
				if use == "active network" {
					flags = "0x1003"
					blocked = true
				}
				if use == "unknown network" {
					flags = "invalid"
					blocked = true
				}
				usbFixtureWrite(t, net, "flags", flags)
				usbFixtureWrite(t, net, "operstate", "down")
				usbFixtureWrite(t, net, "carrier", "0")
			case "other device mounted":
				usbFixtureWrite(t, filepath.Join(root, "proc/self"), "mountinfo", "36 35 8:17 / /media/other rw - ext4 /dev/sdb1 rw")
			}
			devices, err := observeUSB(root)
			if err != nil {
				t.Fatal(err)
			}
			_, status, err := resolveUSB(assignment, devices)
			if blocked && (err == nil || status != "blocked") || !blocked && err != nil {
				t.Fatalf("blocked=%v status=%s err=%v", blocked, status, err)
			}
		})
	}
}

func TestUSBHubAndChildReservationsOverlap(t *testing.T) {
	root, _, hub := usbFixture(t)
	devices, err := observeUSB(root)
	if err != nil {
		t.Fatal(err)
	}
	child := devices[0]
	child.Port.Ports += ".1"
	child.Device.ProductID = "dcba"
	devices = append(devices, child)
	childDevice := protocol.VMUSBDevice{ID: "child", Name: "Child", Device: &child.Device}
	childPort := protocol.VMUSBDevice{ID: "child", Name: "Child", Port: &child.Port}
	hubPort := protocol.VMUSBDevice{ID: "hub", Name: "Hub", Port: &devices[0].Port}
	for _, a := range []protocol.VMUSBDevice{hub, hubPort} {
		for _, b := range []protocol.VMUSBDevice{childDevice, childPort} {
			if !usbOverlap(a, b, devices) || !usbOverlap(b, a, devices) {
				t.Fatal("hub and child were independently reservable")
			}
		}
	}
	unrelated := child.Port
	unrelated.Ports = "20"
	if usbOverlap(hubPort, protocol.VMUSBDevice{ID: "other", Name: "Other", Port: &unrelated}, devices) {
		t.Fatal("port prefix confused with descendant")
	}
}

func TestUSBReservationsAndMissingEdits(t *testing.T) {
	root, _, assignment := usbFixture(t)
	devices, _ := observeUSB(root)
	port := protocol.VMUSBDevice{ID: "port", Name: "Port", Port: &devices[0].Port}
	owner := managedTestVM()
	owner.USBDevices = []protocol.VMUSBDevice{assignment}
	js := []managedJournal{{Command: protocol.Command{OperationID: "owner", Kind: "vm-create", VM: &owner}, Result: protocol.Result{Status: "succeeded"}}}
	other := owner
	other.ID, other.Name, other.USBDevices = "22222222-2222-4222-8222-222222222222", "Other", []protocol.VMUSBDevice{port}
	other.Folder = testVMFolder(other)
	if checkUSBClaims(context.Background(), other, js, true) == nil {
		t.Fatal("stopped device/port overlap accepted")
	}
	js[0].Result.Status = "pending"
	if checkUSBClaims(context.Background(), other, js, true) == nil {
		t.Fatal("pending USB reservation was ignored")
	}
	js[0].Result.Status = "succeeded"
	other.USBDevices = []protocol.VMUSBDevice{assignment, port}
	if checkUSBClaims(context.Background(), other, nil, true) == nil {
		t.Fatal("same VM overlap accepted")
	}
	other.USBDevices = nil
	other.Devices = []protocol.VMDevice{{Address: "0000:00:14.0", VendorID: "8086", DeviceID: "1234"}}
	if checkUSBClaims(context.Background(), other, js, true) == nil {
		t.Fatal("USB versus PCI controller overlap accepted")
	}
	if checkUSBClaims(context.Background(), owner, []managedJournal{{Command: protocol.Command{Kind: "vm-create", VM: &other}, Result: protocol.Result{Status: "succeeded"}}}, true) == nil {
		t.Fatal("PCI versus USB overlap accepted")
	}
	if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-2")); err != nil {
		t.Fatal(err)
	}
	if err := checkUSBClaims(context.Background(), owner, js, false); err != nil {
		t.Fatalf("unchanged missing selector: %v", err)
	}
	if checkUSBClaims(context.Background(), owner, js, true) == nil {
		t.Fatal("missing cold start accepted")
	}
	owner.USBDevices = nil
	if err := checkUSBClaims(context.Background(), owner, js, false); err != nil {
		t.Fatalf("missing removal: %v", err)
	}
	owner.USBDevices = []protocol.VMUSBDevice{port}
	js[0].Command.VM = &owner
	if checkUSBClaims(context.Background(), other, js, true) == nil {
		t.Fatal("empty reserved port allowed controller passthrough")
	}
}

func TestUSBProjectionAndStrictRecovery(t *testing.T) {
	root, dir, assignment := usbFixture(t)
	devices, _ := observeUSB(root)
	hostdev := newUSBHostdev(assignment.ID, devices[0])
	if !validUSBHostdev(hostdev) || pciHostdevCount([]managedHostdev{hostdev}) != 0 {
		t.Fatal("USB inherited PCI handling")
	}
	vm := managedTestVM()
	vm.USBDevices = []protocol.VMUSBDevice{assignment}
	vm.Memory.Mode = "maximum"
	raw, err := testDomainXML(vm, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/disk.qcow2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateRecoveryDefinition(raw, nil); err != nil {
		t.Fatalf("USB recovery allowlist: %v", err)
	}
	if validateRecoveryDefinition([]byte(strings.Replace(string(raw), `startupPolicy="mandatory"`, `startupPolicy="optional"`, 1)), nil) == nil {
		t.Fatal("optional startup recovery accepted")
	}
	usbFixtureWrite(t, dir, "devnum", "12")
	newDevices, _ := observeUSB(root)
	renumbered := newUSBHostdev(assignment.ID, newDevices[0])
	if sameHostdevs([]managedHostdev{hostdev}, []managedHostdev{renumbered}) {
		t.Fatal("exact native comparison ignored address")
	}
	if !sameProjectedHostdevs([]managedHostdev{renumbered}, []managedHostdev{hostdev}, vm.USBDevices) {
		t.Fatal("stable desired projection rejected renumbering")
	}
	if !sameProjectedHostdevs(nil, []managedHostdev{hostdev}, vm.USBDevices) {
		t.Fatal("missing live USB blocked unrelated edit")
	}
	projected, err := withHostdevs(string(raw), []managedHostdev{renumbered})
	if err != nil || !strings.Contains(projected, `device="12"`) || strings.Contains(projected, `type="pci" managed="yes"`) {
		t.Fatalf("USB converted to PCI: %v", err)
	}
	var parsed managedDomain
	if xml.Unmarshal([]byte(projected), &parsed) != nil || !reflect.DeepEqual(parsed.Devices.Hostdev, []managedHostdev{renumbered}) {
		t.Fatal("USB XML roundtrip changed identity")
	}
}

func TestUSBMissingStartDoesNotCallNativeStart(t *testing.T) {
	calls := startLibvirt(t)
	lowMemoryHost(t, 16384)
	t.Setenv("VMHOST_STATE", "shut off")
	root, _, assignment := usbFixture(t)
	if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-2")); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	vm.USBDevices = []protocol.VMUSBDevice{assignment}
	if powerVM(context.Background(), protocol.VMPowerRequest{VMID: vm.ID, Action: "start"}, &vm) == nil {
		t.Fatal("missing USB start accepted")
	}
	if strings.Contains(calls(), "\nstart ") {
		t.Fatal("missing USB reached native start")
	}
}

func TestUSBRestoreDefersDevicesAndRevertRetainsCurrent(t *testing.T) {
	_, _, assignment := usbFixture(t)
	captured := managedTestVM()
	captured.USBDevices = []protocol.VMUSBDevice{assignment}
	captured.Boot.Firmware, captured.MediaID, captured.Boot.MediaBootOrder, captured.Disks[0].BootOrder = "bios", "", 0, 1
	copyRequest := protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1"}
	copied, err := BuildRestoreAsNewSpec(captured, copyRequest, "cluster-x", "host-y")
	if err != nil || len(copied.USBDevices) != 0 {
		t.Fatalf("copy acquired USB: %v", err)
	}
	current := managedTestVM()
	current.Memory.Mode = "maximum"
	current.USBDevices = []protocol.VMUSBDevice{assignment}
	current.USBDevices[0].ID = "current-radio"
	replaced, err := BuildRestoreReplaceSpec(current, captured, protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", OriginalVMID: current.ID, StorageID: "storage-1", ConfirmReplace: true})
	if err != nil || len(replaced.USBDevices) != 0 || replaced.Memory.Mode != captured.Memory.Mode {
		t.Fatalf("replace kept selectors before checking the recorded devices: %v %+v", err, replaced)
	}
	result, err := protocol.ClusterVMSnapshotRevertSpec(captured, current)
	if err != nil || !reflect.DeepEqual(result.USBDevices, current.USBDevices) || result.Memory.Mode != "maximum" {
		t.Fatalf("revert changed current USB/memory: %v", err)
	}
}

func TestUSBRootRouteAmbiguityFailsClosed(t *testing.T) {
	root, device, assignment := usbFixture(t)
	second := filepath.Join(filepath.Dir(filepath.Dir(device)), "usb8")
	usbFixtureWrite(t, second, "version", "2.00")
	usbFixtureWrite(t, second, "bDeviceProtocol", "00")
	if err := os.Symlink(second, filepath.Join(root, "sys/bus/usb/devices/usb8")); err != nil {
		t.Fatal(err)
	}
	devices, err := observeUSB(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, status, err := resolveUSB(assignment, devices); err == nil || status != "blocked" {
		t.Fatal("ambiguous root route selected")
	}
}

func TestUSBSerialMatchIsExact(t *testing.T) {
	root, dir, assignment := usbFixture(t)
	usbFixtureWrite(t, dir, "serial", " padded serial \n")
	assignment.Device.Serial = " padded serial "
	devices, err := observeUSB(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveUSB(assignment, devices); err != nil {
		t.Fatal(err)
	}
	assignment.Device.Serial = "padded serial"
	if _, _, err := resolveUSB(assignment, devices); err == nil {
		t.Fatal("serial whitespace was normalized")
	}
}
