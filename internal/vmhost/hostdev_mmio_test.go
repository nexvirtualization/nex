// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// bars writes a sysfs resource file: one 64-bit prefetchable BAR of size bytes, the empty slot
// that follows it, a 32-bit BAR, then the ROM line the sum must ignore.
func bars(t *testing.T, root string, size uint64) {
	t.Helper()
	dir := pciDir(root, "0000:0a:00.0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	zero := "0x0000000000000000 0x0000000000000000 0x0000000000000000\n"
	file := fmt.Sprintf("0x0000000800000000 0x%016x 0x000000000014220c\n", 0x800000000+size-1) + zero +
		"0x00000000f6000000 0x00000000f6ffffff 0x0000000000040200\n" + zero + zero + zero +
		"0x00000000f7000000 0x00000000f8ffffff 0x0000000000046200\n"
	if err := os.WriteFile(filepath.Join(dir, "resource"), []byte(file), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mmioTestXML(t *testing.T, v protocol.VMCreateSpec, size uint64) string {
	t.Helper()
	root := t.TempDir()
	bars(t, root, size)
	old := managedPCIRoot
	managedPCIRoot = root
	t.Cleanup(func() { managedPCIRoot = old })
	return hostdevTestXML(t, v)
}

func TestMMIO64WindowFollowsTheDevicesBARs(t *testing.T) {
	devices := []protocol.VMDevice{{Address: "0000:0a:00.0"}}
	for size, want := range map[uint64]int{256 << 20: 0, 16 << 30: 0, 24 << 30: 64 << 10, 128 << 30: 256 << 10, 1 << 40: 256 << 10} {
		root := t.TempDir()
		bars(t, root, size)
		if got := mmio64WindowMiB(root, devices); got != want {
			t.Errorf("BAR of %d bytes: window %d MiB, want %d", size, got, want)
		}
	}
	if got := mmio64WindowMiB(t.TempDir(), devices); got != 0 {
		t.Errorf("device without a resource file: window %d MiB", got)
	}
}

func TestManagedDomainXMLEnlargesTheMMIOWindowOnlyWhenNeeded(t *testing.T) {
	v := hostdevTestVM()
	big := mmioTestXML(t, v, 24<<30)
	if !strings.Contains(big, `<sysinfo type="fwcfg">`) || !strings.Contains(big, `<entry name="opt/ovmf/X-PciMmio64Mb">65536</entry>`) {
		t.Fatalf("24 GiB BAR without the window entry:\n%s", big)
	}
	if small := mmioTestXML(t, v, 256<<20); strings.Contains(small, "sysinfo") {
		t.Fatal("a 256 MiB BAR enlarged the window")
	}
	v.Boot.Firmware = "bios"
	if bios := mmioTestXML(t, v, 24<<30); strings.Contains(bios, "sysinfo") {
		t.Fatal("BIOS firmware carries an OVMF entry")
	}
	v.Boot.Firmware = "uefi"
	v.Devices = nil
	if plain := mmioTestXML(t, v, 24<<30); strings.Contains(plain, "sysinfo") {
		t.Fatal("a VM without devices carries the entry")
	}
}

func TestManagedDefinitionAcceptsOnlyTheMMIOWindowEntry(t *testing.T) {
	v := hostdevTestVM()
	want := mmioTestXML(t, v, 24<<30)
	const entry = `<entry name="opt/ovmf/X-PciMmio64Mb">65536</entry>`
	for name, got := range map[string]string{
		"same":           want,
		"libvirt spaces": strings.Replace(want, entry, "<entry name=\"opt/ovmf/X-PciMmio64Mb\">\n 65536 </entry>", 1),
		"older size":     strings.Replace(want, ">65536<", ">32768<", 1),
	} {
		if err := validateManagedDefinition([]byte(got), []byte(want)); err != nil {
			t.Errorf("%s rejected: %v", name, err)
		}
	}
	other := strings.Replace(want, entry, `<entry name="opt/example/other">1</entry>`, 1)
	second := strings.Replace(want, entry, entry+`<entry name="opt/example/other">1</entry>`, 1)
	file := strings.Replace(want, entry, `<entry name="opt/ovmf/X-PciMmio64Mb" file="/etc/shadow"></entry>`, 1)
	notPower := strings.Replace(want, ">65536<", ">65535<", 1)
	smbios := strings.Replace(want, "<sysinfo ", `<sysinfo type="smbios"><system><entry name="serial">1</entry></system></sysinfo><sysinfo `, 1)
	for name, got := range map[string]string{"other key": other, "second entry": second, "file blob": file, "not a power of two": notPower, "extra sysinfo": smbios} {
		if validateManagedDefinition([]byte(got), []byte(want)) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// BAR sizes can move after a VM is defined, so neither a missing nor an extra window entry
	// against today's expectation fails a defined VM.
	plain := mmioTestXML(t, hostdevTestVM(), 256<<20)
	if err := validateManagedDefinition([]byte(want), []byte(plain)); err != nil {
		t.Errorf("a defined window entry was refused after the BARs shrank: %v", err)
	}
	if err := validateManagedDefinition([]byte(plain), []byte(want)); err != nil {
		t.Errorf("a VM defined without the entry was refused after the BARs grew: %v", err)
	}
}
