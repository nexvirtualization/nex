// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Every device below is fictional and the tree is a fixture: these tests prove how Core reads
// sysfs and decides, not what a real machine reports.
type pciFixture struct {
	t    *testing.T
	root string
}

func newPCIFixture(t *testing.T) *pciFixture {
	t.Helper()
	root := t.TempDir()
	if err := os.Symlink("probe", filepath.Join(root, "probe")); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	f := &pciFixture{t: t, root: root}
	f.write("proc/self/mountinfo", "")
	f.write("proc/swaps", "Filename Type Size Used Priority")
	if err := os.MkdirAll(filepath.Join(root, "sys/block"), 0700); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *pciFixture) write(path, content string) {
	f.t.Helper()
	path = filepath.Join(f.root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content+"\n"), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *pciFixture) link(target, path string) {
	f.t.Helper()
	path = filepath.Join(f.root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		f.t.Fatal(err)
	}
}

// device adds one function. group < 0 gives it no IOMMU group; the group directory is created
// for the others, which is what an active IOMMU looks like.
func (f *pciFixture) device(address, class, device string, group int) string {
	f.t.Helper()
	dir := "sys/bus/pci/devices/" + address
	f.write(dir+"/class", "0x"+class+"00")
	f.write(dir+"/vendor", "0x10de")
	f.write(dir+"/device", "0x"+device)
	if class == "0300" {
		f.write(dir+"/boot_vga", "0")
	}
	if strings.HasPrefix(class, "02") {
		if err := os.MkdirAll(filepath.Join(f.root, dir, "net"), 0o755); err != nil {
			f.t.Fatal(err)
		}
	}
	if group >= 0 {
		f.write(fmt.Sprintf("sys/kernel/iommu_groups/%d/devices/%s/class", group, address), "")
		f.link(fmt.Sprintf("../../../kernel/iommu_groups/%d", group), dir+"/iommu_group")
	}
	return dir
}

func (f *pciFixture) gpuPair(group int) {
	f.device("0000:01:00.0", "0300", "1c82", group)
	f.device("0000:01:00.1", "0403", "0fb9", group)
}

func (f *pciFixture) nic(address, flags, operstate string) string {
	dir := f.device(address, "0200", "1533", 20)
	f.write(dir+"/net/eth9/flags", flags)
	f.write(dir+"/net/eth9/operstate", operstate)
	f.write(dir+"/net/eth9/carrier", "0")
	return dir + "/net/eth9"
}

// disk puts a block device behind a controller, with one partition numbered after it.
func (f *pciFixture) disk(address, name string, minor int) string {
	real := "sys/devices/pci0000:00/" + address + "/block/" + name
	f.write(real+"/dev", fmt.Sprintf("259:%d", minor))
	f.write(fmt.Sprintf("run/udev/data/b259:%d", minor), "E:DEVTYPE=disk")
	f.write(fmt.Sprintf("run/udev/data/b259:%d", minor+1), "E:DEVTYPE=partition")
	f.write(real+"/"+name+"p1/partition", "1")
	f.write(real+"/"+name+"p1/dev", fmt.Sprintf("259:%d", minor+1))
	for _, part := range []string{real, real + "/" + name + "p1"} {
		if err := os.MkdirAll(filepath.Join(f.root, part, "holders"), 0700); err != nil {
			f.t.Fatal(err)
		}
	}
	f.link("../devices/pci0000:00/"+address+"/block/"+name, "sys/block/"+name)
	return real
}

// usb hangs a USB device below a controller the way sysfs does; class "09" is a hub.
func (f *pciFixture) usb(address, name, class string) {
	real := "sys/devices/pci0000:00/" + address + "/usb1/" + name
	f.write(real+"/bDeviceClass", class)
	f.link("../../../devices/pci0000:00/"+address+"/usb1/"+name, "sys/bus/usb/devices/"+name)
}

// udevType records the filesystem signature udev read from a block device.
func (f *pciFixture) udevType(dev, fsType string) {
	f.write("run/udev/data/b"+dev, "S:disk/by-uuid/x\nE:ID_FS_TYPE="+fsType+"\nE:ID_FS_USAGE=raid")
}

func (f *pciFixture) find(address string) protocol.PCIDevice {
	f.t.Helper()
	for _, d := range PCIDevicesFromSysfs(f.root) {
		if d.Address == address {
			return d
		}
	}
	f.t.Fatalf("%s is not reported", address)
	return protocol.PCIDevice{}
}

func TestPCIDevicesReportsAssignablePair(t *testing.T) {
	f := newPCIFixture(t)
	f.gpuPair(14)
	f.link("../../../../bus/pci/drivers/vfio-pci", "sys/bus/pci/devices/0000:01:00.1/driver")

	devices := PCIDevicesFromSysfs(f.root)
	if len(devices) != 2 {
		t.Fatalf("devices %+v", devices)
	}
	gpu := devices[0]
	if gpu.Address != "0000:01:00.0" || gpu.ClassID != "0300" || gpu.VendorID != "10de" || gpu.DeviceID != "1c82" ||
		gpu.IOMMUGroup == nil || *gpu.IOMMUGroup != 14 || gpu.Driver != "" {
		t.Fatalf("gpu %+v", gpu)
	}
	want := []string{"0000:01:00.0", "0000:01:00.1"}
	for _, d := range devices {
		if !d.Assignable || d.Blocker != "" || !slices.Equal(d.Bundle, want) {
			t.Fatalf("%s: assignable %v, blocker %q, bundle %v", d.Address, d.Assignable, d.Blocker, d.Bundle)
		}
	}
	// Being bound to vfio-pci already is not a reason to refuse.
	if devices[1].Driver != "vfio-pci" {
		t.Fatalf("driver %q", devices[1].Driver)
	}
}

func TestPCIDevicesNamesTheResetHelperOfCoveredAMDCards(t *testing.T) {
	f := newPCIFixture(t)
	f.gpuPair(14)
	f.write("sys/bus/pci/devices/0000:01:00.0/vendor", "0x1002")
	f.write("sys/bus/pci/devices/0000:01:00.0/device", "0x67df")
	devices := PCIDevicesFromSysfs(f.root)
	if devices[0].ResetHelper != "vendor-reset" || devices[1].ResetHelper != "" {
		t.Fatalf("helpers %q and %q", devices[0].ResetHelper, devices[1].ResetHelper)
	}
}

func TestPCIDevicesBlockers(t *testing.T) {
	cases := []struct {
		name    string
		build   func(f *pciFixture)
		address string
		blocker string // "" means assignable
	}{{
		name:    "no IOMMU",
		build:   func(f *pciFixture) { f.gpuPair(-1) },
		address: "0000:01:00.0",
		blocker: "IOMMU is not active",
	}, {
		name:    "bridge",
		build:   func(f *pciFixture) { f.device("0000:00:01.0", "0604", "1901", 1) },
		address: "0000:00:01.0",
		blocker: "bridges stay with the host",
	}, {
		name: "boot display",
		build: func(f *pciFixture) {
			f.gpuPair(14)
			f.write("sys/bus/pci/devices/0000:01:00.0/boot_vga", "1")
		},
		address: "0000:01:00.0",
	}, {
		name: "group mate of the boot display",
		build: func(f *pciFixture) {
			f.gpuPair(14)
			f.write("sys/bus/pci/devices/0000:01:00.0/boot_vga", "1")
		},
		address: "0000:01:00.1",
	}, {
		name:    "network adapter in use",
		build:   func(f *pciFixture) { f.nic("0000:03:00.0", "0x1003", "up") },
		address: "0000:03:00.0",
		blocker: "the host uses this network adapter",
	}, {
		name: "network adapter in a bond",
		build: func(f *pciFixture) {
			iface := f.nic("0000:03:00.0", "0x1002", "down")
			f.link("../../../../../../virtual/net/bond0", iface+"/master")
		},
		address: "0000:03:00.0",
		blocker: "the host uses this network adapter",
	}, {
		name:    "idle network adapter",
		build:   func(f *pciFixture) { f.nic("0000:03:00.0", "0x1002", "down") },
		address: "0000:03:00.0",
	}, {
		name: "controller with a mounted partition",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0108", "a80a", 7)
			f.disk("0000:02:00.0", "nvme0n1", 0)
			f.write("proc/self/mountinfo", "36 35 259:1 / /boot rw - ext4 /dev/nvme0n1p1 rw")
		},
		address: "0000:02:00.0",
		blocker: "the host uses disks behind this controller",
	}, {
		name: "controller whose partition is held by LVM",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0106", "a80a", 7)
			real := f.disk("0000:02:00.0", "sda", 0)
			f.write(real+"/sdap1/holders/dm-0/dev", "253:0")
		},
		address: "0000:02:00.0",
		blocker: "the host uses disks behind this controller",
	}, {
		name: "controller whose partition is in swap",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0108", "a80a", 7)
			f.disk("0000:02:00.0", "nvme0n1", 0)
			f.write("sys/class/block/nvme0n1p1/dev", "259:1")
			f.write("sys/class/block/nvme0n1p1/partition", "1")
			f.write("proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/nvme0n1p1\tpartition\t8388604\t0\t-2")
		},
		address: "0000:02:00.0",
		blocker: "belong to host storage",
	}, {
		name: "controller whose partition sits under a swap device",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0108", "a80a", 7)
			f.disk("0000:02:00.0", "nvme0n1", 0)
			f.write("sys/class/block/nvme0n1p1/dev", "259:1")
			f.write("sys/class/block/nvme0n1p1/partition", "1")
			f.write("sys/class/block/dm-1/dev", "253:1")
			f.link("../../nvme0n1p1", "sys/class/block/dm-1/slaves/nvme0n1p1")
			f.write("proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/dm-1\tpartition\t8388604\t0\t-2")
		},
		address: "0000:02:00.0",
		blocker: "belong to host storage",
	}, {
		name: "controller whose partition belongs to a ZFS pool",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0108", "a80a", 7)
			f.disk("0000:02:00.0", "nvme0n1", 0)
			f.udevType("259:1", "zfs_member")
		},
		address: "0000:02:00.0",
		blocker: "belong to host storage",
	}, {
		name: "controller whose whole disk is an LVM physical volume",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0106", "a80a", 7)
			f.disk("0000:02:00.0", "sda", 0)
			f.udevType("259:0", "LVM2_member")
		},
		address: "0000:02:00.0",
		blocker: "belong to host storage",
	}, {
		name: "controller whose partition is a RAID member",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0106", "a80a", 7)
			f.disk("0000:02:00.0", "sda", 0)
			f.udevType("259:1", "linux_raid_member")
		},
		address: "0000:02:00.0",
		blocker: "belong to host storage",
	}, {
		name: "controller whose partition is encrypted",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0106", "a80a", 7)
			f.disk("0000:02:00.0", "sda", 0)
			f.udevType("259:1", "crypto_LUKS")
		},
		address: "0000:02:00.0",
		blocker: "belong to host storage",
	}, {
		name: "idle disk with an ordinary filesystem",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0108", "a80a", 7)
			f.disk("0000:02:00.0", "nvme0n1", 0)
			f.udevType("259:1", "ext4")
		},
		address: "0000:02:00.0",
	}, {
		name: "idle NVMe next to another host disk",
		build: func(f *pciFixture) {
			f.device("0000:02:00.0", "0108", "a80a", 7)
			f.device("0000:05:00.0", "0108", "a80a", 8)
			f.disk("0000:02:00.0", "nvme0n1", 4)
			f.disk("0000:05:00.0", "nvme1n1", 0)
			f.write("proc/self/mountinfo", "36 35 259:1 / /boot rw - ext4 /dev/nvme1n1p1 rw")
		},
		address: "0000:02:00.0",
	}, {
		name: "USB controller with a device plugged in",
		build: func(f *pciFixture) {
			f.device("0000:00:14.0", "0c03", "a0ed", 3)
			f.usb("0000:00:14.0", "usb1", "09")
			f.usb("0000:00:14.0", "1-1", "00")
			f.write("sys/devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0/bInterfaceClass", "03")
			f.link("../../../devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0", "sys/bus/usb/devices/1-1:1.0")
		},
		address: "0000:00:14.0",
	}, {
		name: "USB controller with only its root hub and an empty hub",
		build: func(f *pciFixture) {
			f.device("0000:00:14.0", "0c03", "a0ed", 3)
			f.usb("0000:00:14.0", "usb1", "09")
			f.usb("0000:00:14.0", "1-1", "09")
		},
		address: "0000:00:14.0",
	}, {
		name: "USB controller next to one that has a device",
		build: func(f *pciFixture) {
			f.device("0000:00:14.0", "0c03", "a0ed", 3)
			f.device("0000:00:1d.0", "0c03", "a0ee", 4)
			f.usb("0000:00:1d.0", "1-1", "00")
		},
		address: "0000:00:14.0",
	}, {
		name: "a group with too many devices",
		build: func(f *pciFixture) {
			for i := range 8 {
				f.device(fmt.Sprintf("0000:04:00.%d", i), "0200", "1533", 30)
			}
			f.device("0000:04:01.0", "0200", "1533", 30) // the ninth, one over HardwareMaxPCIBundle
		},
		address: "0000:04:00.0",
		blocker: "too many devices",
	}}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newPCIFixture(t)
			c.build(f)
			d := f.find(c.address)
			if c.blocker == "" {
				if !d.Assignable || d.Blocker != "" || len(d.Bundle) == 0 {
					t.Fatalf("not assignable: %+v", d)
				}
				return
			}
			if d.Assignable || !strings.Contains(d.Blocker, c.blocker) || d.Bundle != nil {
				t.Fatalf("blocker %q, assignable %v, bundle %v; want %q", d.Blocker, d.Assignable, d.Bundle, c.blocker)
			}
			err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID}})
			if err == nil || !strings.Contains(err.Error(), c.blocker) {
				t.Fatalf("assignment got %v, want %q", err, c.blocker)
			}
		})
	}
}

func TestCheckPCIAssignmentAllowsIdleStorageControllers(t *testing.T) {
	for _, class := range []string{"0100", "0101", "0104", "0106", "0107", "0108", "0180"} {
		t.Run(class, func(t *testing.T) {
			f := newPCIFixture(t)
			f.device("0000:02:00.0", class, "a80a", 7)
			d := f.find("0000:02:00.0")
			if !d.Assignable || d.Blocker != "" || len(d.Bundle) != 1 {
				t.Fatalf("idle storage controller refused: %+v", d)
			}
			err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID}})
			if err != nil {
				t.Fatalf("storage assignment got %v, want %q", err, d.Blocker)
			}
		})
	}
}

func TestPCIStorageControllerWithUnrelatedSwap(t *testing.T) {
	for _, stacked := range []bool{false, true} {
		t.Run(fmt.Sprintf("stacked=%t", stacked), func(t *testing.T) {
			f := newPCIFixture(t)
			address := "0000:02:00.0"
			f.device(address, "0108", "a80a", 7)
			f.disk(address, "nvme0n1", 0)
			f.write("sys/class/block/sda2/dev", "8:2")
			f.write("sys/class/block/sda2/partition", "2")
			name := "sda2"
			if stacked {
				name = "dm-1"
				f.write("sys/class/block/dm-1/dev", "253:1")
				f.link("../../sda2", "sys/class/block/dm-1/slaves/sda2")
			}
			f.write("proc/swaps", "/dev/"+name+" partition 1024 0 -2")
			device := f.find(address)
			if !device.Assignable || device.Blocker != "" {
				t.Fatalf("unrelated swap blocked idle controller: %+v", device)
			}
			if err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: device.Address, VendorID: device.VendorID, DeviceID: device.DeviceID}}); err != nil {
				t.Fatalf("idle controller assignment: %v", err)
			}
		})
	}
}

func TestPCIStorageControllerBlocksIsolationGroup(t *testing.T) {
	f := newPCIFixture(t)
	f.gpuPair(14)
	f.device("0000:02:00.0", "0108", "a80a", 14)
	f.disk("0000:02:00.0", "nvme0n1", 0)
	f.write("proc/self/mountinfo", "36 35 259:1 / /boot rw - ext4 /dev/nvme0n1p1 rw")
	f.nic("0000:03:00.0", "0x1002", "down")
	var bundle []protocol.VMDevice
	for _, address := range []string{"0000:01:00.0", "0000:01:00.1", "0000:02:00.0"} {
		d := f.find(address)
		if d.Assignable || !strings.Contains(d.Blocker, "the host uses disks behind this controller") || d.Bundle != nil {
			t.Fatalf("storage group member offered: %+v", d)
		}
		device := protocol.VMDevice{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID}
		if err := CheckPCIAssignment(f.root, []protocol.VMDevice{device}); err == nil || !strings.Contains(err.Error(), d.Blocker) {
			t.Fatalf("group member assignment got %v, want %q", err, d.Blocker)
		}
		bundle = append(bundle, device)
	}
	if err := CheckPCIAssignment(f.root, bundle); err == nil || !strings.Contains(err.Error(), "the host uses disks behind this controller") {
		t.Fatalf("whole storage group assignment got %v", err)
	}
	nic := f.find("0000:03:00.0")
	if !nic.Assignable || nic.Blocker != "" || !slices.Equal(nic.Bundle, []string{nic.Address}) {
		t.Fatalf("unrelated idle NIC blocked: %+v", nic)
	}
	if err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: nic.Address, VendorID: nic.VendorID, DeviceID: nic.DeviceID}}); err != nil {
		t.Fatalf("unrelated idle NIC assignment: %v", err)
	}
}

// Bridges in the same group are not endpoints: they stay out of the bundle and do not block it.
func TestPCIBundleLeavesOutBridges(t *testing.T) {
	f := newPCIFixture(t)
	f.gpuPair(14)
	f.device("0000:00:01.0", "0604", "1901", 14)

	d := f.find("0000:01:00.1")
	if !d.Assignable || !slices.Equal(d.Bundle, []string{"0000:01:00.0", "0000:01:00.1"}) {
		t.Fatalf("%+v", d)
	}
}

func TestCheckPCIAssignment(t *testing.T) {
	gpu := protocol.VMDevice{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "1c82"}
	audio := protocol.VMDevice{Address: "0000:01:00.1", VendorID: "10de", DeviceID: "0fb9"}
	cases := []struct {
		name  string
		want  []protocol.VMDevice
		fault string // "" means accepted
	}{
		{"nothing wanted", nil, ""},
		{"the whole bundle", []protocol.VMDevice{gpu, audio}, ""},
		{"a different part at the address", []protocol.VMDevice{{Address: gpu.Address, VendorID: "8086", DeviceID: "1c82"}, audio},
			"a different part (10de:1c82) now sits at 0000:01:00.0"},
		{"part of the bundle", []protocol.VMDevice{gpu}, "also add 0000:01:00.1, which shares its isolation group"},
		{"missing device", []protocol.VMDevice{{Address: "0000:09:00.0", VendorID: "10de", DeviceID: "1c82"}},
			"0000:09:00.0 is no longer in this host"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newPCIFixture(t)
			f.gpuPair(14)
			err := CheckPCIAssignment(f.root, c.want)
			if c.fault == "" && err != nil || c.fault != "" && (err == nil || !strings.Contains(err.Error(), c.fault)) {
				t.Fatalf("got %v, want %q", err, c.fault)
			}
		})
	}

	t.Run("boot display", func(t *testing.T) {
		f := newPCIFixture(t)
		f.gpuPair(14)
		f.write("sys/bus/pci/devices/0000:01:00.0/boot_vga", "1")
		err := CheckPCIAssignment(f.root, []protocol.VMDevice{gpu, audio})
		if err != nil {
			t.Fatalf("got %v", err)
		}
	})
}

// Only the newest succeeded definition counts: a device an edit dropped is free again.
func TestPCIAssignmentsFollowTheCurrentDefinition(t *testing.T) {
	e := NewManaged(t.TempDir())
	vm := managedTestVM()
	for i, devices := range [][]protocol.VMDevice{
		{{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "1c82"}},
		{{Address: "0000:01:00.1", VendorID: "10de", DeviceID: "0fb9"}},
	} {
		vm.Revision, vm.Devices = i, devices
		spec, id, kind := vm, fmt.Sprintf("op-%d", i), []string{"vm-create", "vm-update"}[i]
		err := e.save(managedJournal{Command: protocol.Command{OperationID: id, Kind: kind, VM: &spec},
			Result: protocol.Result{OperationID: id, Status: "succeeded"}})
		if err != nil {
			t.Fatal(err)
		}
	}
	held, err := e.PCIAssignments()
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 1 || held["0000:01:00.1"] != vm.ID {
		t.Fatalf("held %v", held)
	}
}

func TestPCIInventoryLimitKeepsGroupsSafe(t *testing.T) {
	for _, class := range []string{"0108", "0403"} {
		t.Run(class, func(t *testing.T) {
			f := newPCIFixture(t)
			f.device("0000:00:00.0", "0403", "1234", 1)
			for i := 1; i < protocol.HardwareMaxPCIDevices; i++ {
				f.device(fmt.Sprintf("0000:%02x:%02x.0", i/32, i%32), "0403", "1234", i+1)
			}
			f.device("0000:ff:00.0", class, "1234", 1)
			devices := PCIDevicesFromSysfs(f.root)
			if len(devices) != protocol.HardwareMaxPCIDevices {
				t.Fatalf("inventory size %d", len(devices))
			}
			d := devices[0]
			reason := "not fully reported"
			if d.Assignable || d.Bundle != nil || !strings.Contains(d.Blocker, reason) {
				t.Fatalf("unsafe partial group: %+v", d)
			}
			if err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID}}); err == nil {
				t.Fatal("partial group accepted")
			}
		})
	}
}

func TestPCISafetyObservationsFailClosed(t *testing.T) {
	for _, tc := range []struct{ name, class, path, value, reason string }{
		{"vendor", "0403", "vendor", "0xzzzz", "identity"},
		{"device", "0403", "device", "0x1", "identity"},
		{"class", "0403", "class", "0x03zz00", "identity"},
		{"network directory", "0200", "net", "", "network adapter"},
		{"network flags", "0200", "net/eth9/flags", "invalid", "network adapter"},
		{"network state", "0200", "net/eth9/operstate", "invalid", "network adapter"},
		{"network carrier", "0200", "net/eth9/carrier", "", "network adapter"},
		{"USB enumeration", "0c03", "", "", "USB devices"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPCIFixture(t)
			dir := f.device("0000:03:00.0", tc.class, "1234", 20)
			if tc.class == "0200" {
				f.link("../../drivers/example-net", dir+"/driver")
			}
			if tc.class == "0200" {
				f.write(dir+"/net/eth9/flags", "0x1002")
				f.write(dir+"/net/eth9/operstate", "down")
				f.write(dir+"/net/eth9/carrier", "0")
			}
			if tc.path != "" {
				path := filepath.Join(f.root, dir, tc.path)
				if tc.value == "" {
					if err := os.RemoveAll(path); err != nil {
						t.Fatal(err)
					}
					if err := os.MkdirAll(path, 0o755); err != nil {
						t.Fatal(err)
					}
					// A non-directory net path makes enumeration fail even when tests run as root.
					if tc.path == "net" {
						if err := os.Remove(path); err != nil {
							t.Fatal(err)
						}
						f.write(dir+"/net", "unreadable")
					}
				} else {
					f.write(dir+"/"+tc.path, tc.value)
				}
			}
			d := f.find("0000:03:00.0")
			if d.Assignable || d.Bundle != nil || !strings.Contains(d.Blocker, tc.reason) {
				t.Fatalf("failed open: %+v", d)
			}
			if err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID}}); err == nil {
				t.Fatal("uninspected device accepted")
			}
		})
	}
	for _, fault := range []string{"missing member", "unreadable group", "USB link", "address", "malformed bridge"} {
		t.Run(fault, func(t *testing.T) {
			f := newPCIFixture(t)
			address := "0000:03:00.0"
			if fault == "address" {
				address = "invalid"
			}
			class := "0403"
			if strings.HasPrefix(fault, "USB") {
				class = "0c03"
			}
			f.device(address, class, "1234", 20)
			switch fault {
			case "malformed bridge":
				bridge := f.device("0000:04:00.0", "0604", "1234", 20)
				f.write(bridge+"/vendor", "invalid")
			case "missing member":
				f.write("sys/kernel/iommu_groups/20/devices/0000:04:00.0/class", "")
			case "unreadable group":
				path := filepath.Join(f.root, "sys/kernel/iommu_groups/20/devices")
				if err := os.RemoveAll(path); err != nil {
					t.Fatal(err)
				}
				f.write("sys/kernel/iommu_groups/20/devices", "unreadable")
			case "USB link":
				f.link("missing", "sys/bus/usb/devices/1-1")
			}
			d := f.find(address)
			if d.Assignable || d.Blocker == "" || d.Bundle != nil {
				t.Fatalf("failed open: %+v", d)
			}
			if err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID}}); err == nil {
				t.Fatal("unsafe device accepted")
			}
		})
	}
}

func TestPCIStorageObservationsFailClosed(t *testing.T) {
	for _, fault := range []string{"mountinfo", "swaps", "sys/block", "disk link", "disk directory", "partition holders", "partition dev", "invalid mounts", "invalid swaps", "missing swap device", "missing swap slaves", "missing signature record", "unreadable signature record", "malformed signature record", "empty signature record", "conflicting signatures"} {
		t.Run(fault, func(t *testing.T) {
			f := newPCIFixture(t)
			address := "0000:02:00.0"
			f.device(address, "0108", "a80a", 7)
			disk := f.disk(address, "nvme0n1", 0)
			if !f.find(address).Assignable {
				t.Fatal("fixture was not idle")
			}
			path := ""
			switch fault {
			case "missing signature record":
				path = "run/udev/data/b259:1"
			case "unreadable signature record":
				path := filepath.Join(f.root, "run/udev/data/b259:1")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "malformed signature record":
				f.write("run/udev/data/b259:1", "E:ID_FS_TYPE")
			case "empty signature record":
				f.write("run/udev/data/b259:1", "")
			case "conflicting signatures":
				f.write("run/udev/data/b259:1", "E:ID_FS_TYPE=ext4\nE:ID_FS_TYPE=zfs_member")
			case "mountinfo":
				path = "proc/self/mountinfo"
			case "swaps":
				path = "proc/swaps"
			case "sys/block":
				path = "sys/block"
			case "disk link":
				f.link("missing", "sys/block/broken")
			case "disk directory":
				path = disk
			case "partition holders":
				path = disk + "/nvme0n1p1/holders"
			case "partition dev":
				path = disk + "/nvme0n1p1/dev"
			case "invalid mounts":
				f.write("proc/self/mountinfo", "unreadable")
			case "invalid swaps":
				f.write("proc/swaps", "unreadable")
			case "missing swap device":
				f.write("proc/swaps", "/dev/missing partition 1024 0 -2")
			case "missing swap slaves":
				f.write("sys/class/block/dm-1/dev", "253:1")
				f.write("proc/swaps", "/dev/dm-1 partition 1024 0 -2")
			}
			if path != "" {
				if err := os.RemoveAll(filepath.Join(f.root, path)); err != nil {
					t.Fatal(err)
				}
			}
			d := f.find(address)
			if d.Assignable || !strings.Contains(d.Blocker, "could not be completely inspected") {
				t.Fatalf("incomplete storage accepted: %+v", d)
			}
			if err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID}}); err == nil {
				t.Fatal("incomplete storage assignment accepted")
			}
			if reason := peripheralHostUse(context.Background(), f.root, filepath.Join(f.root, "sys/devices/pci0000:00", address)); reason == "" {
				t.Fatal("peripheral storage inspection failed open")
			}
		})
	}
}

func TestPCIVirtualFunctionAndDisplayWithoutBootFlag(t *testing.T) {
	for _, class := range []string{"0300", "0403"} {
		t.Run(class, func(t *testing.T) {
			f := newPCIFixture(t)
			dir := f.device("0000:03:00.0", class, "1234", 20)
			f.link("../0000:04:00.0", dir+"/physfn")
			if class == "0300" {
				if err := os.Remove(filepath.Join(f.root, dir, "boot_vga")); err != nil {
					t.Fatal(err)
				}
			}
			d := f.find("0000:03:00.0")
			if !d.Assignable || d.Blocker != "" {
				t.Fatalf("device refused: %+v", d)
			}
			if err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: d.Address, VendorID: d.VendorID, DeviceID: d.DeviceID}}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPCIUSBControllerChecksHostConsumers(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprint(active), func(t *testing.T) {
			f := newPCIFixture(t)
			f.device("0000:00:14.0", "0c03", "a0ed", 3)
			f.usb("0000:00:14.0", "1-1", "00")
			net := "sys/devices/pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0/net/eth9"
			flags := "0x1002"
			if active {
				flags = "0x1003"
			}
			f.write(net+"/flags", flags)
			f.write(net+"/operstate", "down")
			f.write(net+"/carrier", "0")
			d := f.find("0000:00:14.0")
			if d.Assignable == active {
				t.Fatalf("active=%v device=%+v", active, d)
			}
		})
	}
}

func TestPCINetworkWithoutRegisteredInterfaces(t *testing.T) {
	for _, driver := range []string{"", "vfio-pci", "example-net"} {
		t.Run("driver="+driver, func(t *testing.T) {
			f := newPCIFixture(t)
			address := "0000:03:00.0"
			dir := f.device(address, "0200", "1234", 20)
			if err := os.Remove(filepath.Join(f.root, dir, "net")); err != nil {
				t.Fatal(err)
			}
			if driver != "" {
				f.link("../../drivers/"+driver, dir+"/driver")
			}
			want := driver != "example-net"
			if d := f.find(address); d.Assignable != want {
				t.Fatalf("device: %+v", d)
			}
			err := CheckPCIAssignment(f.root, []protocol.VMDevice{{Address: address, VendorID: "10de", DeviceID: "1234"}})
			if (err == nil) != want {
				t.Fatalf("assignment: %v", err)
			}
		})
	}
}
