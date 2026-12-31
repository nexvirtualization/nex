// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func usbUpdateFixture(t *testing.T, assigned bool) (*ManagedEngine, managedJournal, protocol.VMUSBDevice, string) {
	t.Helper()
	root, device, assignment := usbFixture(t)
	e := NewManaged(t.TempDir())
	vm := managedTestVM()
	vm.Boot.Firmware = "bios"
	if assigned {
		vm.USBDevices = []protocol.VMUSBDevice{assignment}
	}
	raw, err := testDomainXML(vm, []protocol.NetworkRegistration{{ID: "n", Kind: "bridge", Source: "br-test"}}, []string{"/example/guest.qcow2"}, "/example/install.iso")
	if err != nil {
		t.Fatal(err)
	}
	base, err := usbUpdateXML(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("USB_UPDATE_DIR", dir)
	t.Setenv("USB_DEVNUM", filepath.Join(device, "devnum"))
	t.Setenv("USB_VM", vm.ID)
	for name, data := range map[string][]byte{"persistent": raw, "prefix": []byte(strings.SplitN(string(base), "</devices>", 2)[0]), "suffix": []byte("</devices>" + strings.SplitN(string(base), "</devices>", 2)[1])} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "live"), 0700); err != nil {
		t.Fatal(err)
	}
	if assigned {
		observed, err := observeUSB(root)
		if err != nil {
			t.Fatal(err)
		}
		usbUpdateWriteHostdev(t, newUSBHostdev(assignment.ID, observed[0]))
	}
	cur := managedJournal{Command: protocol.Command{OperationID: "usb-old", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "usb-old", Status: "succeeded"}, Stage: "defined", Domain: raw, Disks: []string{"/example/guest.qcow2"}, DiskChains: [][]string{{"/example/guest.qcow2"}}, TPMContainer: "/example/tpm"}
	if err := e.save(cur); err != nil {
		t.Fatal(err)
	}
	fakeCommand(t, "virsh", `case "$3" in
domstate) printf '%s\n' "${USB_UPDATE_STATE:-running}";;
list) printf '%s\n' "$USB_VM";;
dumpxml) if [ "$5" = "--inactive" ]; then cat "$USB_UPDATE_DIR/persistent"; else cat "$USB_UPDATE_DIR/prefix"; for f in "$USB_UPDATE_DIR"/live/*; do [ ! -f "$f" ] || cat "$f"; done; cat "$USB_UPDATE_DIR/suffix"; fi;;
define) grep -q updating-usb "$USB_UPDATE_JOURNAL" || exit 91; echo define >> "$USB_UPDATE_DIR/calls"; [ "$USB_UPDATE_DEFINE_NOOP" = 1 ] || cp "$4" "$USB_UPDATE_DIR/persistent";;
attach-device|detach-device)
grep -q updating-usb "$USB_UPDATE_JOURNAL" || exit 92
alias=$(sed -n 's/.*<alias name="\([^"]*\)".*/\1/p' "$5")
echo "$3 $alias" >> "$USB_UPDATE_DIR/calls"
if [ "$3" = attach-device ]; then
 [ "$USB_UPDATE_DROP_ATTACH" = 1 ] || cp "$5" "$USB_UPDATE_DIR/live/$alias"
 [ "$USB_UPDATE_WRONG_ALIAS" != 1 ] || sed 's/ua-nex-usb-radio/ua-nex-usb-foreign/g' "$5" > "$USB_UPDATE_DIR/live/$alias"
 [ "$USB_UPDATE_SWAP" != 1 ] || printf 19 > "$USB_DEVNUM"
 [ "$USB_UPDATE_TIMEOUT" != 1 ] || exit 1
else
 [ "$USB_UPDATE_DETACH_FAIL" != 1 ] || exit 1
 [ "$USB_UPDATE_DETACH_TIMEOUT" != 1 ] || exec sleep 5
 if [ -f "$USB_UPDATE_DIR/delay" ]; then rm "$USB_UPDATE_DIR/delay"; exit 0; fi
 rm -f "$USB_UPDATE_DIR/live/$alias"
fi;;
*) echo "unexpected $*" >> "$USB_UPDATE_DIR/calls"; exit 93;;
esac`)
	return e, cur, assignment, root
}

func usbUpdateWriteHostdev(t *testing.T, device managedHostdev) {
	t.Helper()
	raw, err := xml.Marshal(struct {
		XMLName xml.Name `xml:"hostdev"`
		managedHostdev
	}{managedHostdev: device})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("USB_UPDATE_DIR"), "live", device.Alias.Name), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func usbUpdateIntent(t *testing.T, e *ManagedEngine, cur managedJournal, assignments []protocol.VMUSBDevice) managedJournal {
	t.Helper()
	vm := *cur.Command.VM
	vm.Revision++
	vm.USBDevices = assignments
	j := managedJournal{Command: protocol.Command{OperationID: "usb-edit", Kind: "vm-update", VM: &vm}, Result: protocol.Result{OperationID: "usb-edit", Status: "pending"}, Stage: "validating"}
	t.Setenv("USB_UPDATE_JOURNAL", filepath.Join(e.stateDir, "usb-edit.json"))
	if err := e.save(j); err != nil {
		t.Fatal(err)
	}
	return j
}

func usbUpdateJournals(t *testing.T, e *ManagedEngine) []managedJournal {
	t.Helper()
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	return js
}

func usbUpdateCalls(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(os.Getenv("USB_UPDATE_DIR"), "calls"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(raw)
}

func TestUSBUpdateAddAndLastRemoval(t *testing.T) {
	for _, remove := range []bool{false, true} {
		t.Run(map[bool]string{false: "add", true: "last removal"}[remove], func(t *testing.T) {
			e, cur, assignment, _ := usbUpdateFixture(t, remove)
			var next []protocol.VMUSBDevice
			if !remove {
				next = []protocol.VMUSBDevice{assignment}
			}
			j := usbUpdateIntent(t, e, cur, next)
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err != nil {
				t.Fatal(err)
			}
			if j.Stage != "defined" || j.Result.Status != "pending" || !reflect.DeepEqual(j.DiskChains, cur.DiskChains) || j.TPMContainer != cur.TPMContainer {
				t.Fatalf("definition/layout transaction: %+v", j)
			}
			saved, err := e.readJournal("usb-edit.json")
			if err != nil || saved.Stage != usbUpdateStage || saved.Result.Status != "pending" {
				t.Fatalf("premature terminal journal: %+v %v", saved, err)
			}
			for _, live := range []bool{true, false} {
				domain, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, live)
				if err != nil || len(domain.Devices.Hostdev) != len(next) {
					t.Fatalf("native projection: %+v %v", domain.Devices.Hostdev, err)
				}
			}
			base, _ := usbUpdateXML(j.Domain, nil)
			oldBase, _ := usbUpdateXML(cur.Domain, nil)
			if string(base) != string(oldBase) {
				t.Fatal("non-USB native XML changed")
			}
		})
	}
}

func TestUSBUpdateTimeoutRestartRequiresDetach(t *testing.T) {
	e, cur, assignment, _ := usbUpdateFixture(t, false)
	j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
	t.Setenv("USB_UPDATE_TIMEOUT", "1")
	if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil || j.Stage != usbUpdateStage {
		t.Fatalf("timeout settled: %v %s", err, j.Stage)
	}
	j, _ = e.readJournal("usb-edit.json")
	t.Setenv("USB_UPDATE_TIMEOUT", "0")
	restarted := NewManaged(e.stateDir)
	if err := restarted.finishUSBUpdate(context.Background(), &j, usbUpdateJournals(t, restarted)); err != nil {
		t.Fatal(err)
	}
	if calls := usbUpdateCalls(t); calls != "define\nattach-device ua-nex-usb-radio\ndetach-device ua-nex-usb-radio\ndefine\nattach-device ua-nex-usb-radio\n" {
		t.Fatalf("restart trusted saved bus/address: %q", calls)
	}
	if j.Stage != usbUpdateStage || j.Result.Status != "pending" {
		t.Fatal("finisher published terminal state")
	}
}

func TestUSBUpdateDelayedAndFailedDetach(t *testing.T) {
	for _, failure := range []string{"delayed", "failed"} {
		t.Run(failure, func(t *testing.T) {
			e, cur, _, _ := usbUpdateFixture(t, true)
			j := usbUpdateIntent(t, e, cur, nil)
			if failure == "failed" {
				t.Setenv("USB_UPDATE_DETACH_FAIL", "1")
			} else if err := os.WriteFile(filepath.Join(os.Getenv("USB_UPDATE_DIR"), "delay"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil || j.Stage != usbUpdateStage {
				t.Fatalf("unconfirmed detach settled: %v", err)
			}
			if strings.Contains(usbUpdateCalls(t), "define") {
				t.Fatal("persistent claim released before live detach")
			}
			t.Setenv("USB_UPDATE_DETACH_FAIL", "0")
			if err := e.finishUSBUpdate(context.Background(), &j, usbUpdateJournals(t, e)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUSBUpdateIdentityRaceCleanup(t *testing.T) {
	for _, cleanupFails := range []bool{false, true} {
		t.Run(map[bool]string{false: "cleaned", true: "cleanup failed"}[cleanupFails], func(t *testing.T) {
			e, cur, assignment, _ := usbUpdateFixture(t, false)
			j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
			t.Setenv("USB_UPDATE_SWAP", "1")
			if cleanupFails {
				t.Setenv("USB_UPDATE_DETACH_FAIL", "1")
			}
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil || !strings.Contains(err.Error(), "USB device changed") || j.Stage != usbUpdateStage {
				t.Fatalf("address reuse accepted: %v", err)
			}
			if len(e.usbConnected) != 0 {
				t.Fatal("identity race cached as connected")
			}
			domain, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, true)
			if err != nil || (len(domain.Devices.Hostdev) > 0) != cleanupFails {
				t.Fatalf("cleanup confirmation: %+v %v", domain.Devices.Hostdev, err)
			}
			persistent, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, false)
			if err != nil || len(persistent.Devices.Hostdev) != 0 {
				t.Fatalf("identity race left a cold-start address: %+v %v", persistent.Devices.Hostdev, err)
			}
		})
	}
}

func TestUSBUpdateMissingRetainedAndDuplicateClaims(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		t.Run(map[bool]string{false: "missing retained", true: "duplicate claim"}[duplicate], func(t *testing.T) {
			e, cur, assignment, root := usbUpdateFixture(t, true)
			missing := assignment
			missing.ID, missing.Name = "missing", "Missing"
			missing.Device = &protocol.USBDeviceSelector{VendorID: "9999", ProductID: "8888", Serial: "absent"}
			cur.Command.VM.USBDevices = append(cur.Command.VM.USBDevices, missing)
			if err := e.save(cur); err != nil {
				t.Fatal(err)
			}
			next := []protocol.VMUSBDevice{assignment}
			if !duplicate {
				next = []protocol.VMUSBDevice{missing}
				if err := os.Remove(filepath.Join(root, "sys/bus/usb/devices/1-2")); err != nil {
					t.Fatal(err)
				}
			} else {
				other := *cur.Command.VM
				other.ID, other.Name = "22222222-2222-4222-8222-222222222222", "other"
				other.Folder = testVMFolder(other)
				if err := e.save(managedJournal{Command: protocol.Command{OperationID: "other", Kind: "vm-create", VM: &other}, Result: protocol.Result{OperationID: "other", Status: "succeeded"}}); err != nil {
					t.Fatal(err)
				}
			}
			j := usbUpdateIntent(t, e, cur, next)
			err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e))
			if duplicate && (err == nil || usbUpdateCalls(t) != "") {
				t.Fatalf("duplicate ownership reached native effects: %v", err)
			}
			if !duplicate && err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUSBUpdateXMLPreservesUnknownNativeConfiguration(t *testing.T) {
	before := `<domain><clock offset="utc"><timer name="rtc" tickpolicy="catchup"/></clock><os><loader readonly="yes">/example/firmware</loader><nvram>/example/vars</nvram></os><devices><hostdev mode="subsystem" type="pci" managed="yes"><source><address domain="0x0000" bus="0x03" slot="0x00" function="0x0"/></source><alias name="pci-native"/><rom bar="off"/><address type="pci" bus="0x09" slot="0x01" function="0x0"/></hostdev><lease><key>exclusive</key><target path="/example/lease" offset="0"/></lease><disk><unknown preserve="yes"/></disk></devices></domain>`
	_, _, assignment := usbFixture(t)
	observed, err := observeUSB(managedPCIRoot)
	if err != nil {
		t.Fatal(err)
	}
	after, err := usbUpdateXML([]byte(before), []managedHostdev{newUSBHostdev(assignment.ID, observed[0])})
	if err != nil {
		t.Fatal(err)
	}
	stripped, err := usbUpdateXML(after, nil)
	if err != nil || string(stripped) != before {
		t.Fatalf("native configuration changed: %s %v", stripped, err)
	}
}

func usbUpdateSecondDevice(t *testing.T, root string) protocol.VMUSBDevice {
	t.Helper()
	first, err := filepath.EvalSymlinks(filepath.Join(root, "sys/bus/usb/devices/1-2"))
	if err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(filepath.Dir(first), "1-3")
	entries, err := os.ReadDir(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(first, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		usbFixtureWrite(t, second, entry.Name(), string(data))
	}
	usbFixtureWrite(t, second, "serial", "second-radio")
	usbFixtureWrite(t, second, "devnum", "8")
	usbFixtureWrite(t, second, "devpath", "3")
	if err := os.Symlink(second, filepath.Join(root, "sys/bus/usb/devices/1-3")); err != nil {
		t.Fatal(err)
	}
	return protocol.VMUSBDevice{ID: "second", Name: "Second radio", Device: &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "abcd", Serial: "second-radio"}}
}

func TestUSBUpdateMultipleAndReplacement(t *testing.T) {
	for _, replacement := range []bool{false, true} {
		t.Run(map[bool]string{false: "multiple", true: "replacement"}[replacement], func(t *testing.T) {
			e, cur, first, root := usbUpdateFixture(t, replacement)
			second := usbUpdateSecondDevice(t, root)
			next := []protocol.VMUSBDevice{first, second}
			if replacement {
				second.ID = first.ID
				next = []protocol.VMUSBDevice{second}
			}
			j := usbUpdateIntent(t, e, cur, next)
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err != nil {
				t.Fatal(err)
			}
			for _, live := range []bool{true, false} {
				domain, err := dumpManagedDomain(context.Background(), cur.Command.VM.ID, live)
				if err != nil || len(domain.Devices.Hostdev) != len(next) {
					t.Fatalf("multiple USB projection: %+v %v", domain.Devices.Hostdev, err)
				}
			}
			if replacement && !strings.HasPrefix(usbUpdateCalls(t), "detach-device ua-nex-usb-radio\ndefine\nattach-device ua-nex-usb-radio\n") {
				t.Fatalf("replacement skipped predecessor detach: %q", usbUpdateCalls(t))
			}
		})
	}
}

func TestUSBUpdateRequiresExactNativeAliasAndPersistentRemoval(t *testing.T) {
	for _, remove := range []bool{false, true} {
		t.Run(map[bool]string{false: "wrong live alias", true: "persistent removal refused"}[remove], func(t *testing.T) {
			e, cur, assignment, _ := usbUpdateFixture(t, remove)
			var next []protocol.VMUSBDevice
			if remove {
				t.Setenv("USB_UPDATE_DEFINE_NOOP", "1")
			} else {
				next = []protocol.VMUSBDevice{assignment}
				t.Setenv("USB_UPDATE_WRONG_ALIAS", "1")
			}
			j := usbUpdateIntent(t, e, cur, next)
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil || j.Stage != usbUpdateStage {
				t.Fatalf("inexact native proof settled: %v", err)
			}
		})
	}
}

func TestUSBUpdateStoppedRetryFinishesWithoutPoweringGuest(t *testing.T) {
	e, cur, assignment, _ := usbUpdateFixture(t, false)
	j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
	t.Setenv("USB_UPDATE_TIMEOUT", "1")
	if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil {
		t.Fatal("timeout settled")
	}
	before := usbUpdateCalls(t)
	t.Setenv("USB_UPDATE_STATE", "shut off")
	if err := e.finishUSBUpdate(context.Background(), &j, usbUpdateJournals(t, e)); err != nil {
		t.Fatalf("stopped retry did not settle its persistent USB configuration: %v", err)
	}
	after := usbUpdateCalls(t)
	if j.Stage != usbUpdateStage || strings.Count(after, "attach-device") != strings.Count(before, "attach-device") || strings.Count(after, "detach-device") != strings.Count(before, "detach-device") || strings.Contains(after, "start") {
		t.Fatal("stopped retry mutated live devices or powered the guest")
	}
}

func TestUSBUpdateMissingNativeAttachmentIsNotSuccess(t *testing.T) {
	e, cur, assignment, _ := usbUpdateFixture(t, false)
	j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
	t.Setenv("USB_UPDATE_DROP_ATTACH", "1")
	if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err == nil || j.Stage != usbUpdateStage {
		t.Fatalf("missing assignment accepted by a partial projection proof: %v", err)
	}
}

func TestUSBUpdateKeepsRetainedResourcesWithOriginalProducer(t *testing.T) {
	for _, released := range []bool{false, true} {
		t.Run(map[bool]string{false: "unreleased", true: "released"}[released], func(t *testing.T) {
			e, cur, assignment, _ := usbUpdateFixture(t, false)
			cur.Command.Kind = "vm-update"
			cur.Command.VM.Revision = 1
			// A real folder the storage monitor has scanned: a repository it has not fails closed for
			// a VM's ISO.
			retired := t.TempDir()
			cur.Retained = []string{filepath.Join(retired, "original.qcow2")}
			cur.RetainedStorage = map[string]string{cur.Retained[0]: "retired-storage"}
			if err := e.save(cur); err != nil {
				t.Fatal(err)
			}
			storage := protocol.StorageRegistration{ID: "retired-storage", ClusterID: cur.Command.VM.ClusterID, HostID: cur.Command.VM.HostID, Name: "Retired storage", Kind: protocol.StorageKindLocal, Path: retired}
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "retired-storage", Kind: "storage-register", Storage: &storage}, AppliedStorage: &storage, Result: protocol.Result{OperationID: "retired-storage", Status: "succeeded"}}); err != nil {
				t.Fatal(err)
			}
			scannedStorageMonitor(t, storageProjection(usbUpdateJournals(t, e))[storage.ID])
			if released {
				receipt := managedJournal{
					Command: protocol.Command{OperationID: "release-original", Kind: "vm-release-retained", ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: cur.Command.VM.ID, ClusterID: cur.Command.VM.ClusterID, HostID: cur.Command.VM.HostID, Confirmation: cur.Command.VM.Name}},
					Result:  protocol.Result{OperationID: "release-original", Status: "succeeded"}, Retained: cur.Retained, RetainedReleaseProducers: []string{cur.Command.OperationID},
				}
				if err := e.save(receipt); err != nil {
					t.Fatal(err)
				}
			}
			assertRetention := func() {
				t.Helper()
				js := usbUpdateJournals(t, e)
				if hasRetainedOriginals(js, cur.Command.VM.ID) == released {
					t.Errorf("retained-original report lost producer-keyed release state (released=%v)", released)
				}
				if dependencies := storageContentDependencies(js, storage.ID); (len(dependencies) == 0) != released {
					t.Errorf("retained storage dependencies changed release state (released=%v): %v", released, dependencies)
				}
			}
			assertRetention()
			j := usbUpdateIntent(t, e, cur, []protocol.VMUSBDevice{assignment})
			if err := e.updateUSB(context.Background(), &j, cur, usbUpdateJournals(t, e)); err != nil {
				t.Fatal(err)
			}
			j.Result.Status = "succeeded"
			if err := e.save(j); err != nil {
				t.Fatal(err)
			}
			assertRetention()
			if len(j.Retained) != 0 || len(j.RetainedStorage) != 0 {
				t.Error("USB edit became a second producer of historical retained resources")
			}
			original, err := e.readJournal(cur.Command.OperationID + ".json")
			if err != nil || !reflect.DeepEqual(original.Retained, cur.Retained) || !reflect.DeepEqual(original.RetainedStorage, cur.RetainedStorage) {
				t.Fatalf("USB edit changed original producer ownership: %+v, %v", original, err)
			}
		})
	}
}
