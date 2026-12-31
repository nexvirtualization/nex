// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestRestoreReplaceKeepsRecordedMemory(t *testing.T) {
	current, captured := managedTestVM(), managedTestVM()
	current.Devices = []protocol.VMDevice{deviceGraphics, deviceAudio}
	captured.Memory.Mode, captured.Memory.SizeMiB = "maximum", 4096
	result, err := BuildRestoreReplaceSpec(current, captured, protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", OriginalVMID: current.ID, StorageID: "storage-restore", ConfirmReplace: true})
	if err != nil || result.Memory != captured.Memory || len(result.Devices) != 0 {
		t.Fatalf("restore changed recorded memory to keep current hardware: %+v, %v", result, err)
	}
}

func TestSnapshotRevertComposesWindowForResultFirmwareAndRetainedDevices(t *testing.T) {
	for _, test := range []struct {
		name, capturedFirmware, currentFirmware string
		capturedDevices, currentDevices         []protocol.VMDevice
		wantWindow                              string
	}{
		{"UEFI to BIOS", "bios", "uefi", nil, []protocol.VMDevice{deviceGraphics, deviceAudio}, ""},
		{"UEFI retains large GPU", "uefi", "uefi", []protocol.VMDevice{deviceNIC}, []protocol.VMDevice{deviceGraphics, deviceAudio}, "65536"},
		{"BIOS to UEFI", "uefi", "bios", nil, []protocol.VMDevice{deviceGraphics, deviceAudio}, "65536"},
		{"drops captured GPU window", "uefi", "uefi", []protocol.VMDevice{deviceGraphics}, []protocol.VMDevice{deviceNIC}, ""},
		{"drops window without current devices", "uefi", "bios", []protocol.VMDevice{deviceGraphics}, nil, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			bars(t, root, 24<<30)
			old := managedPCIRoot
			managedPCIRoot = root
			t.Cleanup(func() { managedPCIRoot = old })
			captured, current := managedTestVM(), managedTestVM()
			captured.Boot.Firmware, current.Boot.Firmware = test.capturedFirmware, test.currentFirmware
			captured.Devices, current.Devices = test.capturedDevices, test.currentDevices
			current.Revision++
			result, err := protocol.ClusterVMSnapshotRevertSpec(captured, current)
			if err != nil {
				t.Fatal(err)
			}
			networks := []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}
			disks := []string{filepath.Join(root, "disk.qcow2")}
			targetXML, err := testDomainXML(captured, networks, disks, "")
			if err != nil {
				t.Fatal(err)
			}
			currentXML, err := testDomainXML(current, networks, disks, "")
			if err != nil {
				t.Fatal(err)
			}
			record := managedSnapshotRevertRecord{CapturedSpec: captured, ResultSpec: result, TargetDomain: targetXML, BeforeDomain: currentXML}
			reverted, err := snapshotRevertResultDomain(record)
			if err != nil {
				t.Fatal(err)
			}
			domain := parseDomain(t, reverted)
			if test.wantWindow == "" {
				if len(domain.SysInfo) != 0 {
					t.Fatalf("result retained stale firmware metadata: %+v", domain.SysInfo)
				}
			} else if len(domain.SysInfo) != 1 || len(domain.SysInfo[0].Entries) != 1 || domain.SysInfo[0].Entries[0].Name != mmio64Key || domain.SysInfo[0].Entries[0].Value != test.wantWindow {
				t.Fatalf("result has the wrong UEFI window: %+v", domain.SysInfo)
			}
			if !slices.Equal(hostdevAddresses(domain), deviceAddresses(current.Devices)) {
				t.Fatalf("result changed current device assignments: %+v", domain.Devices.Hostdev)
			}
			expected, err := testDomainXML(result, networks, disks, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := validateManagedDefinition(libvirtDevices(reverted, "0x6d", "0x00"), expected); err != nil {
				t.Fatalf("native definition observation would refuse the result: %v\n%s", err, reverted)
			}
			record.ResultDomain = reverted
			bars(t, root, 128<<30)
			if again, err := snapshotRevertResultDomain(record); err != nil || !bytes.Equal(again, reverted) {
				t.Fatalf("recorded recovery definition changed after the host BARs changed: %v", err)
			}
			if test.wantWindow != "" {
				window := "<sysinfo type='fwcfg'>\n  <entry name='" + mmio64Key + "'>\n    " + test.wantWindow + "\n  </entry>\n</sysinfo>"
				formatted, err := editElements(string(reverted), "sysinfo", func(string) (string, error) { return window, nil })
				if err != nil {
					t.Fatal(err)
				}
				record.ResultDomain = []byte(formatted)
				if again, err := snapshotRevertResultDomain(record); err != nil || !bytes.Equal(again, record.ResultDomain) {
					t.Fatalf("replay rewrote the recorded window's quoting or whitespace: %v", err)
				}
			}
			invalid := record
			invalid.ResultDomain = []byte(strings.Replace(string(reverted), "</domain>", `<sysinfo type="fwcfg"><entry name="opt/example/other">65536</entry></sysinfo></domain>`, 1))
			if _, err := snapshotRevertResultDomain(invalid); err == nil {
				t.Fatal("revalidation accepted an unsupported recorded firmware window")
			}
			if !bytes.Equal(record.TargetDomain, targetXML) || !bytes.Equal(record.BeforeDomain, currentXML) {
				t.Fatal("composition modified immutable capture or current-state evidence")
			}
		})
	}
}
