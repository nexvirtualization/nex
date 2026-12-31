// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"math/bits"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// OVMF gives a guest a 32 GiB window for 64-bit PCI BARs. A graphics card whose BARs outgrow it
// (24 GiB or more of VRAM with Resizable BAR, or several large devices) shows "BAR0 is 0M" in the
// guest. The firmware config key below, which libvirt writes from a <sysinfo type="fwcfg"> entry,
// enlarges the window. Linux's include/linux/ioport.h gives the flags of a line of a device's
// sysfs "resource" file.
const (
	mmio64Key        = "opt/ovmf/X-PciMmio64Mb"
	mmio64DefaultMiB = 32 << 10
	mmio64MaxMiB     = 256 << 10
	resourceMem      = 0x200    // IORESOURCE_MEM
	resourceMem64    = 0x100000 // IORESOURCE_MEM_64
	pciBARs          = 6        // the BAR lines come first; the ROM and SR-IOV lines follow
)

type managedSysInfo struct {
	Type    string               `xml:"type,attr"`
	Entries []managedSysInfoItem `xml:"entry"`
}

type managedSysInfoItem struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

// mmio64WindowMiB is the size in MiB the guest's 64-bit window needs for these devices, or 0 when
// OVMF's default fits with room to spare. It is read from the host's BARs each time a definition is
// built, so a changed BAR size (Resizable BAR toggled in the host firmware) only reaches a VM when
// its definition is next regenerated; validateManagedDefinition accepts the older value meanwhile.
func mmio64WindowMiB(root string, devices []protocol.VMDevice) int {
	if root == "" {
		root = "/"
	}
	var total uint64
	for _, device := range devices {
		b, _ := os.ReadFile(filepath.Join(pciDir(root, device.Address), "resource"))
		for i, line := range strings.Split(string(b), "\n") {
			fields := strings.Fields(line)
			if i == pciBARs || len(fields) != 3 {
				break
			}
			var n [3]uint64
			for j, field := range fields {
				n[j], _ = strconv.ParseUint(strings.TrimPrefix(field, "0x"), 16, 64)
			}
			if n[2]&(resourceMem|resourceMem64) == resourceMem|resourceMem64 && n[1] > n[0] {
				total += n[1] - n[0] + 1
			}
		}
	}
	totalMiB := int(min(total>>20, mmio64MaxMiB))
	if totalMiB <= mmio64DefaultMiB/2 {
		return 0
	}
	return min(1<<bits.Len(uint(2*totalMiB-1)), mmio64MaxMiB)
}

// mmio64SysInfo is the window entry a UEFI VM with large devices carries; BIOS VMs have no OVMF.
func mmio64SysInfo(v protocol.VMCreateSpec) []managedSysInfo {
	if v.Boot.Firmware != "uefi" {
		return nil
	}
	mib := mmio64WindowMiB(managedPCIRoot, v.Devices)
	if mib == 0 {
		return nil
	}
	return []managedSysInfo{{Type: "fwcfg", Entries: []managedSysInfoItem{{Name: mmio64Key, Value: strconv.Itoa(mib)}}}}
}

// sameSysInfo accepts no firmware config, or the one window entry with any valid size, whatever the
// expected definition says: the host's BAR sizes can change after a VM is defined (Resizable BAR
// toggled in the firmware), and that must not make a defined VM fail verification. A redefine
// from the saved specification brings the window back in line.
func sameSysInfo(got []managedSysInfo, uefiWithDevices bool) bool {
	if len(got) == 0 {
		return true
	}
	if !uefiWithDevices || len(got) != 1 || got[0].Type != "fwcfg" || len(got[0].Entries) != 1 || got[0].Entries[0].Name != mmio64Key {
		return false
	}
	mib, err := strconv.Atoi(strings.TrimSpace(got[0].Entries[0].Value))
	return err == nil && mib > 0 && mib <= mmio64MaxMiB && mib&(mib-1) == 0
}
