// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

// Which PCI functions of this host can be given to a VM, read straight from sysfs. libvirt
// rebinds an assigned device to vfio-pci at VM start and returns it at stop, so Core prepares
// nothing: it only decides, and says why not, so the operator never offers a device the host
// is using.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// IOMMUActive reports whether the kernel registered an IOMMU unit or built IOMMU groups, which
// is what an active Intel VT-d or AMD-Vi looks like from userspace.
func IOMMUActive(root string) bool {
	for _, dir := range []string{"sys/class/iommu", "sys/kernel/iommu_groups"} {
		if entries, err := os.ReadDir(filepath.Join(root, dir)); err == nil && len(entries) > 0 {
			return true
		}
	}
	return false
}

// PCIDevicesFromSysfs reads every PCI function under root ("" means "/") and fills the
// passthrough fields of protocol.PCIDevice: Address, ClassID, VendorID, DeviceID, IOMMUGroup,
// Driver, Bundle, Assignable and Blocker. Names come from lspci and are added by the caller.
// It is read-only and never binds a driver.
func PCIDevicesFromSysfs(root string) []protocol.PCIDevice {
	if root == "" {
		root = "/"
	}
	entries, _ := os.ReadDir(filepath.Join(root, "sys/bus/pci/devices"))
	iommu, mounted, swapped := IOMMUActive(root), mountedDevices(root), swapDevices(root)
	devices := []protocol.PCIDevice{}
	hostNeeds := map[string]string{} // address -> why the host keeps this function
	groups := map[int][]int{}        // IOMMU group -> indexes of its endpoint functions
	for _, entry := range entries {
		address := entry.Name()
		dir := pciDir(root, address)
		class := strings.TrimPrefix(mdSysfs(dir, "class"), "0x") // 0x030000: class, subclass, interface
		d := protocol.PCIDevice{
			Address:  address,
			ClassID:  class[:min(len(class), 4)],
			VendorID: strings.TrimPrefix(mdSysfs(dir, "vendor"), "0x"),
			DeviceID: strings.TrimPrefix(mdSysfs(dir, "device"), "0x"),
			Driver:   linkName(filepath.Join(dir, "driver")),
		}
		if needsGPUReset(protocol.VMDevice{VendorID: d.VendorID, DeviceID: d.DeviceID}) {
			d.ResetHelper = gpuResetHelper
		}
		if group, err := strconv.Atoi(linkName(filepath.Join(dir, "iommu_group"))); err == nil && group >= 0 {
			d.IOMMUGroup = &group
		}
		hostNeeds[address] = pciHostNeeds(root, d, iommu, mounted, swapped)
		if d.IOMMUGroup != nil && !isPCIBridge(d) {
			groups[*d.IOMMUGroup] = append(groups[*d.IOMMUGroup], len(devices))
		}
		devices = append(devices, d)
	}
	// Read group membership independently: a disappearing or unreadable PCI function
	// must not turn the remaining functions into an apparently complete group.
	present := map[string]protocol.PCIDevice{}
	for _, d := range devices {
		present[d.Address] = d
	}
	groupNeeds := map[int]string{}
	for group, members := range groups {
		entries, err := os.ReadDir(filepath.Join(root, "sys/kernel/iommu_groups", strconv.Itoa(group), "devices"))
		names := map[string]bool{}
		for _, entry := range entries {
			names[entry.Name()] = true
			d, ok := present[entry.Name()]
			if !ok || d.IOMMUGroup == nil || *d.IOMMUGroup != group {
				groupNeeds[group] = "the isolation group could not be fully inspected"
			} else if isPCIBridge(d) && hostNeeds[d.Address] != "bridges stay with the host" {
				groupNeeds[group] = fmt.Sprintf("shares an isolation group with %s: %s", d.Address, hostNeeds[d.Address])
			}
		}
		for _, member := range members {
			if !names[devices[member].Address] {
				groupNeeds[group] = "the isolation group could not be fully inspected"
			}
		}
		if err != nil {
			groupNeeds[group] = "the isolation group could not be fully inspected"
		}
	}
	for i := range devices {
		d := &devices[i]
		if hostNeeds[d.Address] != "" {
			d.Blocker = hostNeeds[d.Address]
			continue
		}
		bundle := groups[*d.IOMMUGroup]
		d.Blocker = groupNeeds[*d.IOMMUGroup]
		for _, member := range bundle {
			if other := devices[member].Address; hostNeeds[other] != "" {
				d.Blocker = fmt.Sprintf("shares an isolation group with %s: %s", other, hostNeeds[other])
				break
			}
		}
		switch {
		case d.Blocker != "":
		case len(bundle) > protocol.HardwareMaxPCIBundle:
			d.Blocker = "the isolation group has too many devices to give away together"
		case bundle[len(bundle)-1] >= protocol.HardwareMaxPCIDevices:
			d.Blocker = "the isolation group is not fully reported: the host has too many PCI devices"
		default:
			d.Assignable = true
			for _, member := range bundle {
				d.Bundle = append(d.Bundle, devices[member].Address)
			}
		}
	}
	return devices[:min(len(devices), protocol.HardwareMaxPCIDevices)]
}

// CheckPCIAssignment confirms every wanted device is still present with the same vendor and
// device ID, is assignable, and that the list covers each device's whole Bundle. The error is
// worded for an operator. It does not look at other VMs: the caller checks exclusivity.
func CheckPCIAssignment(root string, want []protocol.VMDevice) error {
	if len(want) == 0 {
		return nil
	}
	present := map[string]protocol.PCIDevice{}
	for _, d := range PCIDevicesFromSysfs(root) {
		present[d.Address] = d
	}
	listed := map[string]bool{}
	for _, w := range want {
		listed[w.Address] = true
	}
	for _, w := range want {
		d, ok := present[w.Address]
		switch {
		case !ok:
			return fmt.Errorf("the physical device at %s is no longer in this host", w.Address)
		case d.VendorID != w.VendorID || d.DeviceID != w.DeviceID:
			return fmt.Errorf("a different part (%s:%s) now sits at %s, not the one this VM was given (%s:%s)",
				d.VendorID, d.DeviceID, w.Address, w.VendorID, w.DeviceID)
		case !d.Assignable:
			return fmt.Errorf("%s cannot be given to a VM: %s", w.Address, d.Blocker)
		}
		for _, member := range d.Bundle {
			if !listed[member] {
				return fmt.Errorf("also add %s, which shares its isolation group with %s", member, w.Address)
			}
		}
	}
	return nil
}

// PCIAssignments maps each PCI address held by a VM on this host to that VM's ID, from the
// current journaled definitions.
func (e *ManagedEngine) PCIAssignments() (map[string]string, error) {
	js, err := e.journalsShared()
	if err != nil {
		return nil, err
	}
	deleted := managedDeletedVMsShared(js)
	seen := map[string]bool{}
	held := map[string]string{}
	for _, j := range js {
		if j.Command.VM == nil || deleted[j.Command.VM.ID] || seen[j.Command.VM.ID] {
			continue
		}
		seen[j.Command.VM.ID] = true
		if cur, err := managedCurrentShared(js, j.Command.VM.ID); err == nil {
			for _, d := range cur.Command.VM.Devices {
				held[d.Address] = cur.Command.VM.ID
			}
		}
	}
	return held, nil
}

func pciDir(root, address string) string {
	return filepath.Join(root, "sys/bus/pci/devices", address)
}

func isPCIBridge(d protocol.PCIDevice) bool { return strings.HasPrefix(d.ClassID, "06") }

var blockIdentity = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

var pciIdentity = regexp.MustCompile(`^[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]$`)

func pciHex(value string, digits int) bool {
	if len(value) != digits {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// pciHostNeeds says why this function cannot be given to a VM, or "" when it can.
func pciHostNeeds(root string, d protocol.PCIDevice, iommu bool, mounted, swapped map[string]bool) string {
	dir := pciDir(root, d.Address)
	if !pciIdentity.MatchString(d.Address) || !pciHex(d.VendorID, 4) || !pciHex(d.DeviceID, 4) ||
		!pciHex(strings.TrimPrefix(mdSysfs(dir, "class"), "0x"), 6) {
		return "the PCI device identity could not be read reliably"
	}
	switch {
	case !iommu || d.IOMMUGroup == nil:
		return "IOMMU is not active: turn on VT-d or AMD-Vi in the firmware"
	case isPCIBridge(d):
		return "bridges stay with the host"
	case strings.HasPrefix(d.ClassID, "02"):
		inUse, err := networkInUse(dir)
		if err != nil {
			return "the host use of this network adapter could not be determined"
		}
		if inUse {
			return "the host uses this network adapter"
		}
	case strings.HasPrefix(d.ClassID, "01"):
		if reason := disksInUse(root, d.Address, mounted, swapped); reason != "" {
			return reason
		}
	case d.ClassID == "0c03":
		entries, err := os.ReadDir(filepath.Join(root, "sys/bus/usb/devices"))
		if err != nil || len(entries) > 4096 {
			return "USB devices connected to this controller could not be inspected"
		}
		for _, entry := range entries {
			if strings.Contains(entry.Name(), ":") {
				continue
			}
			real, err := filepath.EvalSymlinks(filepath.Join(root, "sys/bus/usb/devices", entry.Name()))
			if err != nil {
				return "USB devices connected to this controller could not be inspected"
			}
			if slices.Contains(strings.Split(filepath.ToSlash(real), "/"), d.Address) {
				if reason := peripheralHostUse(context.Background(), root, real); reason != "" {
					return reason
				}
			}
		}
	}
	return ""
}

// networkInUse reports whether any interface of the adapter is up, which covers carrier,
// addresses and the default route, or is a member of a bridge or bond.
func networkInUse(dir string) (bool, error) {
	interfaces, err := os.ReadDir(filepath.Join(dir, "net"))
	if os.IsNotExist(err) {
		// An unbound or VFIO-bound function has no registered network interfaces.
		if _, statErr := os.Stat(dir); statErr != nil {
			return false, statErr
		}
		driver, driverErr := os.Readlink(filepath.Join(dir, "driver"))
		if os.IsNotExist(driverErr) || driverErr == nil && filepath.Base(driver) == "vfio-pci" {
			return false, nil
		}
	}
	if err != nil {
		return false, err
	}
	for _, iface := range interfaces {
		ifDir := filepath.Join(dir, "net", iface.Name())
		if _, err := os.Lstat(filepath.Join(ifDir, "master")); err == nil {
			return true, nil
		} else if !os.IsNotExist(err) {
			return false, err
		}
		flags, err := strconv.ParseUint(strings.TrimPrefix(mdSysfs(ifDir, "flags"), "0x"), 16, 32)
		if err != nil {
			return false, err
		}
		if flags&1 != 0 {
			return true, nil
		}
		state := mdSysfs(ifDir, "operstate")
		if state == "up" {
			return true, nil
		}
		if !slices.Contains([]string{"unknown", "notpresent", "down", "lowerlayerdown", "testing", "dormant"}, state) {
			return false, fmt.Errorf("invalid network operational state")
		}
		carrier, err := os.ReadFile(filepath.Join(ifDir, "carrier"))
		// Linux returns EINVAL for carrier on administratively down interfaces.
		if errors.Is(err, syscall.EINVAL) {
			continue
		}
		if err != nil {
			return false, err
		}
		switch strings.TrimSpace(string(carrier)) {
		case "1":
			return true, nil
		case "0":
		default:
			return false, fmt.Errorf("invalid network carrier state")
		}
	}
	return false, nil
}

// hostStorageSignatures are filesystem types that mark a disk as belonging to host storage
// software even while nothing is mounted or held yet (an imported ZFS pool has neither).
var hostStorageSignatures = []string{"zfs_member", "LVM2_member", "linux_raid_member", "crypto_LUKS", "swap"}

// disksInUse says why the host keeps a disk behind the controller or one of its partitions:
// mounted or held by md, LVM or dm-crypt, in swap, or carrying a host storage signature.
// It returns "" when the disks are free.
func disksInUse(root, address string, mounted, swapped map[string]bool) string {
	if mounted == nil || swapped == nil {
		return "host storage use could not be completely inspected"
	}
	disks, err := os.ReadDir(filepath.Join(root, "sys/block"))
	if err != nil {
		return "host block devices could not be completely inspected"
	}
	for _, disk := range disks {
		diskDir := filepath.Join(root, "sys/block", disk.Name())
		real, err := filepath.EvalSymlinks(diskDir)
		if err != nil {
			return "host block device topology could not be completely inspected"
		}
		if !slices.Contains(strings.Split(filepath.ToSlash(real), "/"), address) {
			continue
		}
		parts := []string{diskDir}
		children, err := os.ReadDir(diskDir)
		if err != nil {
			return "host disk partitions could not be completely inspected"
		}
		for _, child := range children {
			if !child.IsDir() {
				continue
			}
			if _, err := os.Stat(filepath.Join(diskDir, child.Name(), "partition")); err == nil {
				parts = append(parts, filepath.Join(diskDir, child.Name()))
			} else if !os.IsNotExist(err) {
				return "host disk partitions could not be completely inspected"
			}
		}
		for _, part := range parts {
			dev := mdSysfs(part, "dev")
			holders, err := os.ReadDir(filepath.Join(part, "holders"))
			if err != nil || !blockIdentity.MatchString(dev) {
				return "host disk consumers could not be completely inspected"
			}
			if len(holders) > 0 || mounted[dev] {
				return "the host uses disks behind this controller"
			}
			signature, err := udevFSType(root, dev)
			if err != nil {
				return "host disk signatures could not be completely inspected"
			}
			if swapped[dev] || slices.Contains(hostStorageSignatures, signature) {
				return "disks behind this controller belong to host storage (ZFS, LVM, RAID, encryption or swap)"
			}
		}
	}
	return ""
}

// udevFSType reads a block device's observed signature. A valid record without ID_FS_TYPE
// describes an unformatted device; a missing, unreadable or malformed record is unknown.
func udevFSType(root, dev string) (string, error) {
	text, err := os.ReadFile(filepath.Join(root, "run/udev/data/b"+dev))
	if err != nil {
		return "", err
	}
	if len(strings.TrimSpace(string(text))) == 0 {
		return "", fmt.Errorf("empty udev record")
	}
	signature := ""
	for _, line := range strings.Split(string(text), "\n") {
		if line == "" {
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			return "", fmt.Errorf("invalid udev record")
		}
		if property, ok := strings.CutPrefix(line, "E:"); ok {
			key, value, valid := strings.Cut(property, "=")
			if !valid || key == "" {
				return "", fmt.Errorf("invalid udev property")
			}
			if key == "ID_FS_TYPE" {
				if signature != "" || value == "" || strings.ContainsAny(value, " \t\r\x00") {
					return "", fmt.Errorf("invalid udev filesystem signature")
				}
				signature = value
			}
		}
	}
	return signature, nil
}

// swapDevices returns the major:minor of every block device in swap, plus the devices
// beneath one that is stacked (a swap on dm-1 over a partition counts that partition).
// Swap files sit on a mounted filesystem and need no entry here.
func swapDevices(root string) map[string]bool {
	text, err := os.ReadFile(filepath.Join(root, "proc/swaps"))
	if err != nil {
		return nil
	}
	swapped := map[string]bool{}
	seen := map[string]bool{}
	var add func(string) bool
	add = func(name string) bool {
		if seen[name] {
			return true
		}
		seen[name] = true
		dir := filepath.Join(root, "sys/class/block", name)
		dev := mdSysfs(dir, "dev")
		if !blockIdentity.MatchString(dev) {
			return false
		}
		swapped[dev] = true
		if _, err := os.Stat(filepath.Join(dir, "partition")); err == nil {
			return true
		} else if !os.IsNotExist(err) {
			return false
		}
		below, err := os.ReadDir(filepath.Join(dir, "slaves"))
		if err != nil {
			return false
		}
		for _, slave := range below {
			if !add(slave.Name()) {
				return false
			}
		}
		return true
	}
	for _, line := range strings.Split(string(text), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "Filename" {
			continue
		}
		if len(fields) < 5 {
			return nil
		}
		if fields[1] == "file" {
			continue
		}
		name := filepath.Base(fields[0])
		if real, err := filepath.EvalSymlinks(filepath.Join(root, fields[0])); err == nil {
			name = filepath.Base(real)
		}
		if !add(name) {
			return nil
		}
	}
	return swapped
}

// mountedDevices returns the major:minor of every mounted filesystem.
func mountedDevices(root string) map[string]bool {
	text, err := os.ReadFile(filepath.Join(root, "proc/self/mountinfo"))
	if err != nil {
		return nil
	}
	mounted := map[string]bool{}
	for _, line := range strings.Split(string(text), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) < 6 || !blockIdentity.MatchString(fields[2]) {
			return nil
		}
		mounted[fields[2]] = true
	}
	return mounted
}

// linkName is the last element of a symlink's target, or "" when the link is absent.
func linkName(path string) string {
	target, err := os.Readlink(path)
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}
