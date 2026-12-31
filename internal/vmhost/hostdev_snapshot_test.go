// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var (
	deviceGraphics = protocol.VMDevice{Address: "0000:0a:00.0", VendorID: "10de", DeviceID: "2204"}
	deviceAudio    = protocol.VMDevice{Address: "0000:0a:00.1", VendorID: "10de", DeviceID: "10f0"}
	deviceNIC      = protocol.VMDevice{Address: "0000:03:00.0", VendorID: "8086", DeviceID: "1521"}
	hostdevBlock   = regexp.MustCompile(`(?s)<hostdev.*?</hostdev>`)
)

// libvirtDevices writes a definition's hostdevs the way libvirt reads them back: with the driver
// it chose and a guest address of its own.
var hostdevSource = regexp.MustCompile(`(<hostdev[^>]*>)<source>`)

func libvirtDevices(raw []byte, bus, slot string) []byte {
	s := hostdevSource.ReplaceAllString(string(raw), `$1<driver name="vfio"></driver><source>`)
	return []byte(strings.ReplaceAll(s, "</hostdev>", `<address type="pci" domain="0x0000" bus="`+bus+`" slot="`+slot+`" function="0x0"/></hostdev>`))
}

// devicesRevertRecord is the revert of a VM that holds current over a point that held captured.
// Both definitions are as Core writes them; a test adds what libvirt would.
func devicesRevertRecord(t *testing.T, captured, current []protocol.VMDevice) (record managedSnapshotRevertRecord, root string) {
	t.Helper()
	root = t.TempDir()
	was, now := managedTestVM(), managedTestVM()
	was.Boot.Firmware, now.Boot.Firmware = "bios", "bios"
	was.Devices, now.Devices = captured, current
	was.NICs[0].MAC, now.NICs[0].MAC = "52:54:00:aa:bb:cc", "52:54:00:aa:bb:cc"
	now.Revision = was.Revision + 1
	networks := []protocol.NetworkRegistration{{ID: was.NICs[0].NetworkID, Kind: "bridge", Source: "br0"}}
	disk := filepath.Join(root, "disk.qcow2")
	capturedXML, err := testDomainXML(was, networks, []string{disk}, "")
	if err != nil {
		t.Fatal(err)
	}
	currentXML, err := testDomainXML(now, networks, []string{disk}, "")
	if err != nil {
		t.Fatal(err)
	}
	result, err := protocol.ClusterVMSnapshotRevertSpec(was, now)
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := managedTargets(was)
	observation := managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: targets[0], Source: disk, Layers: []string{disk}}}}
	return managedSnapshotRevertRecord{CapturedSpec: was, ResultSpec: result, Before: observation, TargetBefore: observation, Target: observation,
		BeforeDomain: currentXML, TargetDomain: capturedXML}, root
}

func hostdevAddresses(d managedDomain) []string {
	var out []string
	for _, h := range d.Devices.Hostdev {
		out = append(out, h.address())
	}
	slices.Sort(out)
	return out
}

func deviceAddresses(devices []protocol.VMDevice) []string {
	var out []string
	for _, d := range devices {
		out = append(out, d.Address)
	}
	slices.Sort(out)
	return out
}

func TestSnapshotRevertGrowsOnlyMissingDeviceRootPorts(t *testing.T) {
	devices := make([]protocol.VMDevice, 8)
	for index := range devices {
		devices[index] = deviceNIC
		devices[index].Address = fmt.Sprintf("0000:%02x:00.0", index+3)
	}
	for _, capturedCount := range []int{0, 4, 8} {
		t.Run(fmt.Sprint(capturedCount), func(t *testing.T) {
			record, _ := devicesRevertRecord(t, devices[:capturedCount], devices)
			record.ResultSpec.NICs[0].ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			slot := `<address type="pci" domain="0x0000" bus="0x03" slot="0x00" function="0x0"/>`
			current, err := editElements(string(record.BeforeDomain), "interface", func(element string) (string, error) {
				return editElements(element, "alias", func(string) (string, error) { return "", nil })
			})
			if err != nil {
				t.Fatal(err)
			}
			alias := `<alias name="ua-nex-nic-` + record.ResultSpec.NICs[0].ID + `"/>`
			record.BeforeDomain = []byte(strings.Replace(current, "</interface>", alias+slot+"</interface>", 1))
			controllerXML := func(raw []byte) []string {
				t.Helper()
				var elements []string
				_, err := editElements(string(raw), "controller", func(element string) (string, error) {
					elements = append(elements, element)
					return element, nil
				})
				if err != nil {
					t.Fatal(err)
				}
				return elements
			}
			controllers := controllerXML(record.TargetDomain)
			for index, element := range controllers {
				if !strings.Contains(element, `type="pci"`) {
					continue
				}
				indexed := strings.Replace(element, ">", fmt.Sprintf(` index="%d">`, 20+index), 1)
				indexed = strings.Replace(indexed, "</controller>", fmt.Sprintf(`<address type="pci" domain="0x0000" bus="0x00" slot="0x%02x" function="0x0"/></controller>`, index+1), 1)
				record.TargetDomain = []byte(strings.Replace(string(record.TargetDomain), element, indexed, 1))
			}
			controllers = controllerXML(record.TargetDomain)
			result, err := snapshotRevertResultDomain(record)
			if err != nil {
				t.Fatal(err)
			}
			got := controllerXML(result)
			if len(got) != len(controllers)+8-capturedCount || !slices.Equal(got[:len(controllers)], controllers) {
				t.Fatalf("captured controllers changed or insufficient ports: %v", got)
			}
			if !strings.Contains(string(result), slot) || !slices.Equal(hostdevAddresses(parseDomain(t, result)), deviceAddresses(devices)) {
				t.Fatal("NIC slot or current devices changed")
			}
			for _, element := range got[len(controllers):] {
				if !strings.Contains(element, `model="pcie-root-port"`) {
					t.Fatalf("unexpected added controller: %s", element)
				}
			}
			record.ResultDomain = result
			if again, err := snapshotRevertResultDomain(record); err != nil || !bytes.Equal(again, result) {
				t.Fatalf("admitted replay changed: %v", err)
			}
			legacy := string(result)
			for _, element := range got[len(controllers):] {
				legacy = strings.Replace(legacy, element, "", 1)
			}
			record.ResultDomain = []byte(legacy)
			if again, err := snapshotRevertResultDomain(record); err != nil || !bytes.Equal(again, record.ResultDomain) {
				t.Fatalf("older admitted topology changed: %v", err)
			}
		})
	}
}

// Devices are host hardware, not guest state: whatever the point held, the reverted definition
// holds exactly the devices the VM holds now, each once and without the guest address libvirt
// gave it in either definition.
func TestSnapshotRevertDefinesExactlyTheCurrentDevices(t *testing.T) {
	for name, test := range map[string]struct{ captured, current []protocol.VMDevice }{
		"none to some":   {nil, []protocol.VMDevice{deviceGraphics, deviceAudio}},
		"some to none":   {[]protocol.VMDevice{deviceGraphics, deviceAudio}, nil},
		"one to another": {[]protocol.VMDevice{deviceNIC}, []protocol.VMDevice{deviceGraphics, deviceAudio}},
		"same":           {[]protocol.VMDevice{deviceGraphics}, []protocol.VMDevice{deviceGraphics}},
		"fewer":          {[]protocol.VMDevice{deviceGraphics, deviceAudio}, []protocol.VMDevice{deviceAudio}},
	} {
		t.Run(name, func(t *testing.T) {
			record, _ := devicesRevertRecord(t, test.captured, test.current)
			record.TargetDomain = libvirtDevices(record.TargetDomain, "0x6b", "0x00")
			record.BeforeDomain = libvirtDevices(record.BeforeDomain, "0x6c", "0x00")
			if !slices.Equal(record.ResultSpec.Devices, test.current) {
				t.Fatalf("result spec holds %+v, want the current devices", record.ResultSpec.Devices)
			}
			result, err := snapshotRevertResultDomain(record)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := hostdevAddresses(parseDomain(t, result)), deviceAddresses(test.current); !slices.Equal(got, want) {
				t.Fatalf("reverted definition holds %v, want %v:\n%s", got, want, result)
			}
			blocks := hostdevBlock.FindAllString(string(result), -1)
			if len(blocks) != len(test.current) {
				t.Fatalf("%d hostdev elements, want %d:\n%s", len(blocks), len(test.current), result)
			}
			for _, block := range blocks {
				if strings.Count(block, "<address") != 1 || strings.Contains(block, "<driver") {
					t.Fatalf("hostdev carries more than its host source: %s", block)
				}
			}
			if strings.Contains(string(result), `bus="0x6b"`) || strings.Contains(string(result), `bus="0x6c"`) {
				t.Fatalf("a guest address libvirt assigned survived the revert:\n%s", result)
			}
			if err := validateRecoveryDefinition(result, nil); err != nil {
				t.Fatalf("the definition Core defines fails its own recovery check: %v", err)
			}
			// The reverted definition is verified against this one once libvirt has defined it.
			if err := validateManagedDefinition(libvirtDevices(result, "0x6d", "0x00"), result); err != nil {
				t.Fatalf("the reverted definition is not accepted as libvirt reads it back: %v", err)
			}
			if again, err := snapshotRevertResultDomain(record); err != nil || !bytes.Equal(again, result) {
				t.Fatalf("a re-drive composed a different definition: %v", err)
			}
		})
	}
}

// A point taken while the VM held a device may have put its guest address where a current NIC
// sits. The device is dropped, so that is no conflict.
func TestSnapshotRevertIgnoresACapturedDeviceInACurrentNICSlot(t *testing.T) {
	was, now := managedTestVM(), managedTestVM()
	was.Boot.Firmware, now.Boot.Firmware = "bios", "bios"
	was.Devices = []protocol.VMDevice{deviceNIC}
	was.NICs[0].MAC, now.NICs[0].MAC = "52:54:00:aa:bb:cc", "52:54:00:aa:bb:cc"
	now.NICs[0].ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	networks := []protocol.NetworkRegistration{{ID: was.NICs[0].NetworkID, Kind: "bridge", Source: "br0"}}
	disk := filepath.Join(t.TempDir(), "disk.qcow2")
	capturedXML, err := testDomainXML(was, networks, []string{disk}, "")
	if err != nil {
		t.Fatal(err)
	}
	currentXML, err := testDomainXML(now, networks, []string{disk}, "")
	if err != nil {
		t.Fatal(err)
	}
	slot := `<address type="pci" domain="0x0000" bus="0x03" slot="0x01" function="0x0"/>`
	currentXML = []byte(strings.Replace(string(currentXML), "</interface>", slot+"</interface>", 1))
	result, err := protocol.ClusterVMSnapshotRevertSpec(was, now)
	if err != nil {
		t.Fatal(err)
	}
	targets, _, _ := managedTargets(was)
	observation := managedSnapshotObservation{Disks: []managedSnapshotDiskObservation{{Target: targets[0], Source: disk, Layers: []string{disk}}}}
	record := managedSnapshotRevertRecord{CapturedSpec: was, ResultSpec: result, TargetBefore: observation, Target: observation,
		BeforeDomain: currentXML, TargetDomain: libvirtDevices(capturedXML, "0x03", "0x01")}
	reverted, err := snapshotRevertResultDomain(record)
	if err != nil {
		t.Fatalf("a captured device's guest address blocked the revert: %v", err)
	}
	if !strings.Contains(string(reverted), slot) || len(hostdevAddresses(parseDomain(t, reverted))) != 0 {
		t.Fatalf("the current NIC lost its slot or the point's device came back:\n%s", reverted)
	}
}

// A revert that is driven again after an interruption defines the same thing, and the VM ends with
// the devices it held before the revert, not those of the point.
func TestSnapshotRevertWithDevicesDefinesTheSameDefinitionWhenDrivenAgain(t *testing.T) {
	record, root := devicesRevertRecord(t, []protocol.VMDevice{deviceNIC}, []protocol.VMDevice{deviceGraphics, deviceAudio})
	record.TargetDomain = libvirtDevices(record.TargetDomain, "0x6b", "0x00")
	record.BeforeDomain = libvirtDevices(record.BeforeDomain, "0x6c", "0x00")
	var err error
	if record.ResultDomain, err = snapshotRevertResultDomain(record); err != nil {
		t.Fatal(err)
	}
	vm := record.ResultSpec
	vm.Revision--
	command := protocol.Command{OperationID: "devices-revert", Kind: "snapshot-revert", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "devices-point"}}
	native := orphanSnapshotNativeXML(managedSnapshotRecord{SnapshotID: "devices-point", BeforeDomain: record.TargetDomain, Before: record.Target, ExpectedAfter: record.Target}, "")
	defined := filepath.Join(root, "defined.xml")
	t.Setenv("DEVICES_NATIVE", string(native))
	t.Setenv("DEVICES_DEFINED", defined)
	fakeCommand(t, "virsh", `case "$3" in
snapshot-dumpxml) printf '%s' "$DEVICES_NATIVE";;
define) cp "$4" "$DEVICES_DEFINED";;
snapshot-current) ;;
*) exit 2;;
esac`)
	fakeCommand(t, "qemu-img", `if [ "$1" = measure ]; then printf '{"fully-allocated":21474836480}'; exit 0; fi
[ "$1" = create ] || exit 2
case "$9" in /dev/*) ;; *) : > "$9";; esac`)
	var first []byte
	for drive := range 2 {
		if err := runNativeSnapshotRevert(context.Background(), command, record); err != nil {
			t.Fatalf("drive %d: %v", drive, err)
		}
		raw, err := os.ReadFile(defined)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := hostdevAddresses(parseDomain(t, raw)), deviceAddresses(vm.Devices); !slices.Equal(got, want) {
			t.Fatalf("drive %d defined devices %v, want %v:\n%s", drive, got, want, raw)
		}
		if drive == 0 {
			first = raw
		} else if !bytes.Equal(first, raw) {
			t.Fatalf("the second drive defined something else:\n%s\n%s", first, raw)
		}
	}
}

// A point taken of a VM that held devices has them in its saved definition, and libvirt adds a
// guest address, an alias and the driver; the recovery check accepts that and nothing else new.
func TestRecoveryDefinitionAcceptsPassedThroughDevicesAsLibvirtWritesThem(t *testing.T) {
	v := hostdevTestVM()
	v.Boot.Firmware = "bios"
	raw, err := testDomainXML(v, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/disk-0.qcow2"}, "")
	if err != nil {
		t.Fatal(err)
	}
	defined := strings.ReplaceAll(string(libvirtDevices(raw, "0x05", "0x00")), "</hostdev>", `<alias name="hostdev0"/></hostdev>`)
	if err := validateRecoveryDefinition([]byte(defined), nil); err != nil {
		t.Fatalf("a definition with passed-through devices fails the recovery check: %v", err)
	}
	for name, extra := range map[string]string{
		"script":   `<script path="/x"/>`,
		"rom file": `<rom file="/x.rom"/>`,
		"usb":      `<source><vendor id="0x1234"/></source>`,
	} {
		if err := validateRecoveryDefinition([]byte(strings.ReplaceAll(defined, "</hostdev>", extra+"</hostdev>")), nil); err == nil {
			t.Errorf("recovery check accepted a hostdev %s", name)
		}
	}
}

// Snapshot history may retain source-host devices as recovery provenance.
func TestSharedLVMManifestImportKeepsHistoryThatHeldDevices(t *testing.T) {
	m, journal := manifestImportFixture("snapshot-create")
	held := *journal.Command.VM
	held.Devices = []protocol.VMDevice{deviceGraphics}
	journal.Command.VM = &held
	manifestImportHistory(t, &m, journal)
	if err := ValidateSharedLVMManifestImport(m.VMs[0]); err != nil {
		t.Fatalf("history of a point that held devices refused: %v", err)
	}
}
