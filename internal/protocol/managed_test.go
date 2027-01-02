// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func validSpec() VMCreateSpec {
	return VMCreateSpec{
		ID: "12345678-1234-4234-8234-123456789012", ClusterID: "p", HostID: "h", Name: "guest", GuestOS: "linux",
		CPU:     VMCPU{Count: 4, Model: "host-passthrough"},
		Memory:  VMMemory{Mode: "dedicated", SizeMiB: 2048},
		Disks:   []VMDisk{{StorageID: "s", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}},
		NICs:    []VMNIC{{NetworkID: "n", Model: "virtio"}},
		Boot:    VMBoot{Firmware: "uefi", Machine: "q35", MediaBootOrder: 1},
		MediaID: "m",
	}
}

func specDisks(n int) []VMDisk {
	out := make([]VMDisk, n)
	for i := range out {
		out[i] = VMDisk{StorageID: "s", Name: fmt.Sprintf("disk%d", i), SizeGiB: 10, Bus: "virtio", BootOrder: i + 1}
	}
	return out
}

func specNICs(n int) []VMNIC {
	out := make([]VMNIC, n)
	for i := range out {
		out[i] = VMNIC{NetworkID: "n", Model: "virtio"}
	}
	return out
}

func TestValidateVMSpec(t *testing.T) {
	cases := []struct {
		name  string
		edit  func(*VMCreateSpec)
		valid bool
	}{
		{"unchanged", func(v *VMCreateSpec) {}, true},
		{"display name", func(v *VMCreateSpec) { v.Name = " QA Web.example – 東京 & <test> " }, true},
		{"name byte limit", func(v *VMCreateSpec) { v.Name = strings.Repeat("é", 100) }, true},
		{"name too long", func(v *VMCreateSpec) { v.Name = strings.Repeat("é", 101) }, false},
		{"blank name", func(v *VMCreateSpec) { v.Name = "   " }, false},
		{"slash in name", func(v *VMCreateSpec) { v.Name = "guest/one" }, false},
		{"control in name", func(v *VMCreateSpec) { v.Name = "guest\nnew" }, false},
		{"invalid UTF8 name", func(v *VMCreateSpec) { v.Name = string([]byte{0xff}) }, false},
		{"invalid XML name", func(v *VMCreateSpec) { v.Name = "guest\uffff" }, false},
		{"guest OS optional", func(v *VMCreateSpec) { v.GuestOS = "" }, true},
		{"guest OS windows", func(v *VMCreateSpec) { v.GuestOS = "windows" }, true},
		{"guest OS unknown", func(v *VMCreateSpec) { v.GuestOS = "plan9" }, false},
		{"description bounded", func(v *VMCreateSpec) { v.Description = strings.Repeat("a", 4096) }, true},
		{"description too long", func(v *VMCreateSpec) { v.Description = strings.Repeat("a", 4097) }, false},
		{"recorded folder", func(v *VMCreateSpec) { v.Folder = "old-name-" + v.ID }, true},
		{"folder of another VM", func(v *VMCreateSpec) { v.Folder = "guest-87654321-1234-4234-8234-123456789012" }, false},
		{"folder of a VM with the same prefix", func(v *VMCreateSpec) { v.Folder = "guest-" + v.ID[:35] + "0" }, false},
		{"short ID folder", func(v *VMCreateSpec) { v.Folder = "guest-" + v.ID[:8] }, false},
		{"folder escaping", func(v *VMCreateSpec) { v.Folder = "../guest-" + v.ID }, false},
		{"folder with a slash", func(v *VMCreateSpec) { v.Folder = "a/guest-" + v.ID }, false},
		{"folder without ID", func(v *VMCreateSpec) { v.Folder = "guest" }, false},

		{"no vCPU", func(v *VMCreateSpec) { v.CPU.Count = 0 }, false},
		{"negative vCPU", func(v *VMCreateSpec) { v.CPU.Count = -1 }, false},
		{"topology matches", func(v *VMCreateSpec) { v.CPU.Sockets, v.CPU.Cores, v.CPU.Threads = 2, 2, 1 }, true},
		{"topology mismatch", func(v *VMCreateSpec) { v.CPU.Sockets, v.CPU.Cores, v.CPU.Threads = 2, 2, 2 }, false},
		{"topology partly set", func(v *VMCreateSpec) { v.CPU.Sockets = 4 }, false},
		{"topology zero factor", func(v *VMCreateSpec) { v.CPU.Sockets, v.CPU.Cores, v.CPU.Threads = 4, 1, 0 }, false},
		{"CPU model host-model", func(v *VMCreateSpec) { v.CPU.Model = "host-model" }, true},
		{"CPU model named", func(v *VMCreateSpec) { v.CPU.Model = "Skylake-Server" }, true},
		{"CPU model unsafe", func(v *VMCreateSpec) { v.CPU.Model = "Skylake Server" }, false},
		{"CPU model empty", func(v *VMCreateSpec) { v.CPU.Model = "" }, false},
		{"CPU vendor fixed on named model", func(v *VMCreateSpec) { v.CPU.Model, v.CPU.VendorID = "qemu64", GuestCPUVendorIntel }, true},
		{"CPU vendor fixed on host CPU", func(v *VMCreateSpec) { v.CPU.Model, v.CPU.VendorID = "host-passthrough", GuestCPUVendorIntel }, false},
		{"CPU vendor other than Intel", func(v *VMCreateSpec) { v.CPU.Model, v.CPU.VendorID = "qemu64", "AuthenticAMD" }, false},

		{"memory maximum", func(v *VMCreateSpec) { v.Memory.Mode = "maximum" }, true},
		{"memory mode unknown", func(v *VMCreateSpec) { v.Memory.Mode = "ballooned" }, false},
		{"memory mode empty", func(v *VMCreateSpec) { v.Memory.Mode = "" }, false},
		{"memory floor", func(v *VMCreateSpec) { v.Memory.SizeMiB = 512 }, true},
		{"memory below floor", func(v *VMCreateSpec) { v.Memory.SizeMiB = 511 }, false},

		{"firmware bios", func(v *VMCreateSpec) { v.Boot.Firmware = "bios" }, true},
		{"firmware unknown", func(v *VMCreateSpec) { v.Boot.Firmware = "coreboot" }, false},
		{"machine optional", func(v *VMCreateSpec) { v.Boot.Machine = "" }, true},
		{"machine unsafe", func(v *VMCreateSpec) { v.Boot.Machine = "q35 --enable-kvm" }, false},

		{"one disk", func(v *VMCreateSpec) { v.Disks, v.Boot.MediaBootOrder = specDisks(1), 2 }, true},
		{"eight disks", func(v *VMCreateSpec) { v.Disks, v.Boot.MediaBootOrder = specDisks(8), 0 }, true},
		{"no disks with media boot order", func(v *VMCreateSpec) { v.Disks = []VMDisk{} }, true},
		{"nil disks with media boot order", func(v *VMCreateSpec) { v.Disks = nil }, true},
		{"no disks without media boot order", func(v *VMCreateSpec) { v.Disks, v.Boot.MediaBootOrder = []VMDisk{}, 0 }, false},
		{"nine disks", func(v *VMCreateSpec) { v.Disks, v.Boot.MediaBootOrder = specDisks(9), 0 }, false},
		{"disk without storage", func(v *VMCreateSpec) { v.Disks[0].StorageID = "" }, false},
		{"disk smallest", func(v *VMCreateSpec) { v.Disks[0].SizeGiB = 1 }, true},
		{"disk largest", func(v *VMCreateSpec) { v.Disks[0].SizeGiB = 2048 }, true},
		{"disk too small", func(v *VMCreateSpec) { v.Disks[0].SizeGiB = 0 }, false},
		{"disk too large", func(v *VMCreateSpec) { v.Disks[0].SizeGiB = 2049 }, false},
		{"disk thick", func(v *VMCreateSpec) { v.Disks[0].Thin = false }, true},
		{"disk thin", func(v *VMCreateSpec) { v.Disks[0].Thin = true }, true},
		{"disk bus sata", func(v *VMCreateSpec) { v.Disks[0].Bus = "sata" }, true},
		{"disk bus scsi", func(v *VMCreateSpec) { v.Disks[0].Bus = "scsi" }, true},
		{"disk bus unknown", func(v *VMCreateSpec) { v.Disks[0].Bus = "ide" }, false},
		{"disk name empty", func(v *VMCreateSpec) { v.Disks[0].Name = "" }, false},
		{"disk name path", func(v *VMCreateSpec) { v.Disks[0].Name = "sub/system" }, false},
		{"disk name traversal", func(v *VMCreateSpec) { v.Disks[0].Name = ".." }, false},
		{"disk name hidden", func(v *VMCreateSpec) { v.Disks[0].Name = ".system" }, false},
		{"disk name flag", func(v *VMCreateSpec) { v.Disks[0].Name = "-o" }, false},
		{"disk name space", func(v *VMCreateSpec) { v.Disks[0].Name = "system disk" }, false},
		{"disk name long", func(v *VMCreateSpec) { v.Disks[0].Name = strings.Repeat("d", 64) }, false},
		{"disk names duplicated", func(v *VMCreateSpec) {
			v.Disks = specDisks(2)
			v.Disks[1].Name, v.Boot.MediaBootOrder = v.Disks[0].Name, 3
		}, false},

		{"no NICs", func(v *VMCreateSpec) { v.NICs = nil }, true},
		{"eight NICs", func(v *VMCreateSpec) { v.NICs = specNICs(8) }, true},
		{"nine NICs", func(v *VMCreateSpec) { v.NICs = specNICs(9) }, false},
		{"NIC without network", func(v *VMCreateSpec) { v.NICs[0].NetworkID = "" }, false},
		{"NIC model e1000e", func(v *VMCreateSpec) { v.NICs[0].Model = "e1000e" }, true},
		// pcnet is a real QEMU model Nex deliberately does not offer: the list is an allowlist,
		// not a spell check.
		{"NIC model unsupported", func(v *VMCreateSpec) { v.NICs[0].Model = "pcnet" }, false},
		{"NIC model e1000", func(v *VMCreateSpec) { v.NICs[0].Model = "e1000" }, true},
		{"NIC model rtl8139", func(v *VMCreateSpec) { v.NICs[0].Model = "rtl8139" }, true},
		{"NIC model vmxnet3", func(v *VMCreateSpec) { v.NICs[0].Model = "vmxnet3" }, true},
		{"MTU on virtio", func(v *VMCreateSpec) { v.NICs[0].Model, v.NICs[0].MTU = "virtio", 9000 }, true},
		{"MTU on emulated model", func(v *VMCreateSpec) { v.NICs[0].Model, v.NICs[0].MTU = "e1000", 9000 }, false},
		{"MTU below IPv6 minimum", func(v *VMCreateSpec) { v.NICs[0].MTU = 1279 }, false},
		{"MTU above jumbo maximum", func(v *VMCreateSpec) { v.NICs[0].MTU = 9217 }, false},
		{"MTU unset", func(v *VMCreateSpec) { v.NICs[0].MTU = 0 }, true},
		{"NIC model empty", func(v *VMCreateSpec) { v.NICs[0].Model = "" }, false},

		{"MAC manual", func(v *VMCreateSpec) { v.NICs[0].MAC = "52:54:00:12:34:56" }, true},
		{"MAC derived", func(v *VMCreateSpec) { v.NICs[0].MAC = DerivedMAC(v.ID, 0) }, true},
		{"MAC multicast", func(v *VMCreateSpec) { v.NICs[0].MAC = "01:00:5e:00:00:01" }, false},
		{"MAC multicast odd octet", func(v *VMCreateSpec) { v.NICs[0].MAC = "53:54:00:12:34:56" }, false},
		{"MAC zero", func(v *VMCreateSpec) { v.NICs[0].MAC = "00:00:00:00:00:00" }, false},
		{"MAC upper case", func(v *VMCreateSpec) { v.NICs[0].MAC = "52:54:00:AB:CD:EF" }, false},
		{"MAC dashed", func(v *VMCreateSpec) { v.NICs[0].MAC = "52-54-00-12-34-56" }, false},
		{"MAC eight octets", func(v *VMCreateSpec) { v.NICs[0].MAC = "52:54:00:12:34:56:78:9a" }, false},
		{"MAC short", func(v *VMCreateSpec) { v.NICs[0].MAC = "52:54:00:12:34" }, false},
		{"MAC nonsense", func(v *VMCreateSpec) { v.NICs[0].MAC = "not-a-mac" }, false},
		{"MACs duplicated", func(v *VMCreateSpec) {
			v.NICs = specNICs(2)
			v.NICs[0].MAC, v.NICs[1].MAC = "52:54:00:12:34:56", "52:54:00:12:34:56"
		}, false},

		{"boot order from disk only", func(v *VMCreateSpec) { v.Disks[0].BootOrder, v.Boot.MediaBootOrder = 1, 0 }, true},
		{"boot order media only", func(v *VMCreateSpec) { v.Disks[0].BootOrder = 0 }, true},
		{"boot order duplicated", func(v *VMCreateSpec) { v.Disks[0].BootOrder = 1 }, false},
		{"boot order duplicated across disks", func(v *VMCreateSpec) {
			v.Disks, v.Boot.MediaBootOrder = specDisks(2), 0
			v.Disks[1].BootOrder = 1
		}, false},
		// Gaps are accepted: libvirt orders devices by bootindex without requiring contiguity,
		// and ejecting media leaves the disks holding the numbers the domain still has.
		{"boot order gap", func(v *VMCreateSpec) { v.Disks[0].BootOrder = 3 }, true},
		{"boot order not from one", func(v *VMCreateSpec) { v.Disks[0].BootOrder, v.Boot.MediaBootOrder = 3, 2 }, true},
		{"boot order after eject", func(v *VMCreateSpec) {
			v.MediaID, v.Boot.MediaBootOrder = "", 0
		}, true},
		{"boot order negative", func(v *VMCreateSpec) { v.Disks[0].BootOrder = -1 }, false},
		{"boot order absent", func(v *VMCreateSpec) { v.Disks[0].BootOrder, v.Boot.MediaBootOrder = 0, 0 }, false},
		{"empty CD drive keeps its boot order", func(v *VMCreateSpec) { v.MediaID = "" }, true},
		{"no media without media boot order", func(v *VMCreateSpec) {
			v.MediaID, v.Boot.MediaBootOrder, v.Disks[0].BootOrder = "", 0, 1
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := validSpec()
			c.edit(&v)
			err := ValidateVMSpec(v)
			if c.valid && err != nil {
				t.Fatalf("rejected a valid specification: %v", err)
			}
			if !c.valid && err == nil {
				t.Fatal("accepted an invalid specification")
			}
		})
	}
}

func TestValidateVMSpecMemoryModes(t *testing.T) {
	for _, mode := range []string{"dedicated", "maximum"} {
		v := validSpec()
		v.Memory = VMMemory{Mode: mode, SizeMiB: 8192}
		v.CPU = VMCPU{Count: 8, Sockets: 2, Cores: 2, Threads: 2, Model: "host-model"}
		v.Disks = specDisks(3)
		v.Disks[1].Bus, v.Disks[1].Thin, v.Disks[2].Bus = "sata", true, "scsi"
		v.NICs = specNICs(3)
		v.NICs[1].Model, v.NICs[1].MAC = "e1000e", "52:54:00:aa:bb:cc"
		v.NICs[2].MAC = DerivedMAC(v.ID, 2)
		v.Boot.MediaBootOrder = 4
		if err := ValidateVMSpec(v); err != nil {
			t.Fatalf("%s: rejected a valid multi-disk multi-NIC specification: %v", mode, err)
		}
	}
}

func TestVMCPUTopology(t *testing.T) {
	cases := []struct {
		cpu      VMCPU
		s, c, th int
	}{
		{VMCPU{Count: 4}, 1, 4, 1},
		{VMCPU{Count: 1}, 1, 1, 1},
		{VMCPU{Count: 8, Sockets: 2, Cores: 2, Threads: 2}, 2, 2, 2},
		{VMCPU{Count: 6, Sockets: 1, Cores: 3, Threads: 2}, 1, 3, 2},
	}
	for _, c := range cases {
		s, co, th := c.cpu.Topology()
		if s != c.s || co != c.c || th != c.th {
			t.Fatalf("%+v: topology %d×%d×%d, want %d×%d×%d", c.cpu, s, co, th, c.s, c.c, c.th)
		}
		if s*co*th != c.cpu.Count {
			t.Fatalf("%+v: topology %d×%d×%d does not multiply to %d", c.cpu, s, co, th, c.cpu.Count)
		}
	}
}

func TestDerivedMAC(t *testing.T) {
	const id = "12345678-1234-4234-8234-123456789012"
	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		m := DerivedMAC(id, i)
		if m != DerivedMAC(id, i) {
			t.Fatalf("index %d: derivation is not stable", i)
		}
		if seen[m] {
			t.Fatalf("index %d: %s repeats an earlier interface", i, m)
		}
		seen[m] = true
		hw, err := net.ParseMAC(m)
		if err != nil || len(hw) != 6 {
			t.Fatalf("index %d: %s is not a six-octet MAC: %v", i, m, err)
		}
		if hw[0]&1 != 0 {
			t.Fatalf("index %d: %s is multicast", i, m)
		}
		if hw[0]&2 == 0 {
			t.Fatalf("index %d: %s is not locally administered", i, m)
		}
		v := validSpec()
		v.NICs[0].MAC = m
		if err := ValidateVMSpec(v); err != nil {
			t.Fatalf("index %d: %s rejected by validation: %v", i, m, err)
		}
	}
	if DerivedMAC(id, 0) == DerivedMAC("87654321-1234-4234-8234-123456789012", 0) {
		t.Fatal("different VMs derive the same MAC")
	}
}

// Removing a TPM can cost the guest its BitLocker key. Without <tpm> in the
// persistent definition, undefine --tpm leaves the endorsement key and sealed
// state in /var/lib/libvirt/swtpm/<uuid>. A stopped VM can still add a TPM.
func TestNeedsStopRefusesRemovingATPM(t *testing.T) {
	with := func(tpm string) VMCreateSpec {
		v := validSpec()
		v.Boot.TPM = tpm
		return v
	}
	if _, err := NeedsStop(with(TPM20), with(TPMNone)); err == nil {
		t.Fatal("removing a TPM must be refused: its swtpm state would be orphaned and sealed secrets lost")
	}
	if _, err := NeedsStop(with(TPM20), with("")); err == nil {
		t.Fatal("clearing the TPM field must be refused for the same reason as an explicit none")
	}
	stops, err := NeedsStop(with(TPMNone), with(TPM20))
	if err != nil {
		t.Fatalf("adding a TPM is an ordinary stopped-VM edit: %v", err)
	}
	if !slices.Contains(stops, VMChange("the TPM")) {
		t.Fatalf("adding a TPM must require a stop: %v", stops)
	}
	if stops, err := NeedsStop(with(TPM20), with(TPM20)); err != nil || slices.Contains(stops, VMChange("the TPM")) {
		t.Fatalf("an unchanged TPM is not a change: %v %v", stops, err)
	}
}

func TestExplicitCPUFeaturesAreGenericBoundedAndRequireStop(t *testing.T) {
	v := validSpec()
	v.CPU.Model = "FutureCPU-v7"
	v.CPU.Features = []CPUFeature{{Name: "future-feature", Policy: "require"}, {Name: "obsolete-feature", Policy: "disable"}}
	for _, guest := range []string{"linux", "windows", "other", ""} {
		v.GuestOS = guest
		if err := ValidateVMSpec(v); err != nil {
			t.Fatalf("guest %q: %v", guest, err)
		}
	}
	old := v
	old.CPU.Features = nil
	if changes, err := NeedsStop(old, v); err != nil || len(changes) == 0 {
		t.Fatalf("feature change did not require stop: %v %v", changes, err)
	}
	pinned := v
	pinned.CPU.VendorID = GuestCPUVendorIntel
	if changes, err := NeedsStop(v, pinned); err != nil || len(changes) == 0 {
		t.Fatalf("fixed CPU vendor change did not require stop: %v %v", changes, err)
	}
	for _, features := range [][]CPUFeature{{{Name: "bad/feature", Policy: "require"}}, {{Name: "f", Policy: "optional"}}, {{Name: "f", Policy: "require"}, {Name: "f", Policy: "disable"}}, make([]CPUFeature, 513)} {
		if ValidateCPUFeatures("FutureCPU-v7", features) == nil {
			t.Fatalf("invalid features accepted: %+v", features)
		}
	}
	for _, model := range []string{"host-model", "host-passthrough", "max"} {
		if ValidateCPUFeatures(model, v.CPU.Features) == nil {
			t.Fatalf("host-derived mode %s accepted frozen features", model)
		}
	}
}

func TestNeedsStopCountsACPUKeepChange(t *testing.T) {
	with := func(keep bool) VMCreateSpec {
		v := validSpec()
		v.CPU.Model = "Skylake-Client-v2"
		v.CPU.Features = []CPUFeature{{Name: "sse2", Policy: "require"}}
		v.CPU.Keep = keep
		return v
	}
	for _, tc := range []struct {
		name      string
		cur, next bool
		wantStop  bool
	}{
		{"enable keep", false, true, true},
		{"disable keep", true, false, true},
		{"keep unchanged false", false, false, false},
		{"keep unchanged true", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stops, err := NeedsStop(with(tc.cur), with(tc.next))
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantStop && !slices.Equal(stops, []VMChange{"the CPU configuration"}) {
				t.Fatalf("got %v, want [the CPU configuration]", stops)
			}
			if !tc.wantStop && len(stops) != 0 {
				t.Fatalf("unchanged keep required stop: %v", stops)
			}
		})
	}
}

func TestValidateResourceLifecycle(t *testing.T) {
	good := ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: "net-1", ClusterID: "p", HostID: "h", ExpectedGeneration: 1}
	rename := ResourceLifecycleRequest{Resource: "network", Action: "update", ResourceID: "net-1", ClusterID: "p", HostID: "h", ExpectedGeneration: 2, Name: "Servers"}
	media := ResourceLifecycleRequest{Resource: "media", Action: "remove", ResourceID: "iso-1", ClusterID: "p", HostID: "h", ExpectedGeneration: 1}
	for _, v := range []ResourceLifecycleRequest{good, rename, media} {
		if err := ValidateResourceLifecycle(v); err != nil {
			t.Fatalf("%+v: %v", v, err)
		}
	}
	bad := map[string]ResourceLifecycleRequest{
		"unknown resource":     {Resource: "storage", Action: "remove", ResourceID: "s", ClusterID: "p", HostID: "h", ExpectedGeneration: 1},
		"unknown action":       {Resource: "network", Action: "detach", ResourceID: "n", ClusterID: "p", HostID: "h", ExpectedGeneration: 1},
		"no resource ID":       {Resource: "network", Action: "remove", ClusterID: "p", HostID: "h", ExpectedGeneration: 1},
		"no cluster":           {Resource: "network", Action: "remove", ResourceID: "n", HostID: "h", ExpectedGeneration: 1},
		"no host":              {Resource: "network", Action: "remove", ResourceID: "n", ClusterID: "p", ExpectedGeneration: 1},
		"no generation":        {Resource: "network", Action: "remove", ResourceID: "n", ClusterID: "p", HostID: "h"},
		"remove with a name":   {Resource: "network", Action: "remove", ResourceID: "n", ClusterID: "p", HostID: "h", ExpectedGeneration: 1, Name: "x"},
		"rename without name":  {Resource: "network", Action: "update", ResourceID: "n", ClusterID: "p", HostID: "h", ExpectedGeneration: 1},
		"rename blank name":    {Resource: "network", Action: "update", ResourceID: "n", ClusterID: "p", HostID: "h", ExpectedGeneration: 1, Name: "  "},
		"rename slash in name": {Resource: "network", Action: "update", ResourceID: "n", ClusterID: "p", HostID: "h", ExpectedGeneration: 1, Name: "a/b"},
		"rename control name":  {Resource: "network", Action: "update", ResourceID: "n", ClusterID: "p", HostID: "h", ExpectedGeneration: 1, Name: "a\nb"},
		"rename long name":     {Resource: "network", Action: "update", ResourceID: "n", ClusterID: "p", HostID: "h", ExpectedGeneration: 1, Name: strings.Repeat("x", 201)},
		"media rename":         {Resource: "media", Action: "update", ResourceID: "iso", ClusterID: "p", HostID: "h", ExpectedGeneration: 1, Name: "x"},
	}
	for name, v := range bad {
		if err := ValidateResourceLifecycle(v); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Zero generations are the pre-field records every reader treats as 1.
	if NetworkGeneration(NetworkRegistration{}) != 1 {
		t.Fatal("zero generation must read as 1")
	}
}

func TestMediaIDForFileAndValidISORelPath(t *testing.T) {
	a := MediaIDForFile("stor-1", "linux/debian.iso")
	b := MediaIDForFile("stor-1", "linux/debian.iso")
	c := MediaIDForFile("stor-2", "linux/debian.iso")
	d := MediaIDForFile("stor-1", "nex/iso/debian.iso")
	if len(a) != 64 || a != b || a == c || a == d {
		t.Fatalf("unexpected deterministic media IDs: a=%q b=%q c=%q d=%q", a, b, c, d)
	}
	for _, good := range []string{
		"debian.iso",
		"Debian-13.ISO",
		"linux/debian.iso",
		"os/windows/win11.iso",
		"nex/iso/debian.iso",
		"nex/iso/sub/debian.iso",
	} {
		if !ValidISORelPath(good) {
			t.Errorf("expected valid ISO rel path %q", good)
		}
	}
	for _, bad := range []string{
		"",
		"/debian.iso",
		"debian.img",
		"../debian.iso",
		"linux/../debian.iso",
		".hidden.iso",
		".nex-recovery/foo.iso",
		"linux/.tmp.iso",
		"nex/vms/vm1/seed.iso",
		"nex/apps/app1/data.iso",
		"nex/controller/c1/seed.iso",
		"nex/detached/d1.iso",
		"NEX/VMS/vm1/seed.iso",
		"nex/other.iso",
		"a\\b.iso",
		strings.Repeat("a", 197) + ".iso",
		"bad-\xff.iso",
	} {
		if ValidISORelPath(bad) {
			t.Errorf("expected invalid ISO rel path %q", bad)
		}
	}
}

func TestPhysicalDevicesAreValidatedAndRequireStop(t *testing.T) {
	gpu := VMDevice{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "2204", Name: "Example GPU"}
	audio := VMDevice{Address: "0000:01:00.1", VendorID: "10de", DeviceID: "1aef"}
	with := func(d ...VMDevice) VMCreateSpec {
		v := validSpec()
		v.Devices = d
		return v
	}
	if err := ValidateVMSpec(with(gpu, audio)); err != nil {
		t.Fatalf("a GPU with its audio function is valid: %v", err)
	}
	tooMany := make([]VMDevice, MaxVMDevices+1)
	for i := range tooMany {
		tooMany[i] = VMDevice{Address: fmt.Sprintf("0000:%02x:00.0", i+1), VendorID: "10de", DeviceID: "2204"}
	}
	for name, spec := range map[string]VMCreateSpec{
		"duplicate":     with(gpu, gpu),
		"upper case":    with(VMDevice{Address: "0000:0A:00.0", VendorID: "10de", DeviceID: "2204"}),
		"short address": with(VMDevice{Address: "01:00.0", VendorID: "10de", DeviceID: "2204"}),
		"bad vendor":    with(VMDevice{Address: "0000:01:00.0", VendorID: "10", DeviceID: "2204"}),
		"too many":      with(tooMany...),
	} {
		if ValidateVMSpec(spec) == nil {
			t.Errorf("%s: an invalid device list was accepted", name)
		}
	}
	balloon := with(gpu)
	balloon.Memory.Mode = "maximum"
	if ValidateVMSpec(balloon) == nil {
		t.Error("a VM with physical devices must use dedicated memory: a balloon cannot coexist with a pinned device")
	}
	stops, err := NeedsStop(with(), with(gpu))
	if err != nil || !slices.Contains(stops, VMChange("the physical devices")) {
		t.Fatalf("adding a device must require a stop: %v %v", stops, err)
	}
	if stops, _ := NeedsStop(with(gpu, audio), with(audio, gpu)); slices.Contains(stops, VMChange("the physical devices")) {
		t.Fatal("reordering the same devices is not a change")
	}
	renamed := gpu
	renamed.Name = "Another label"
	if stops, _ := NeedsStop(with(gpu), with(renamed)); slices.Contains(stops, VMChange("the physical devices")) {
		t.Fatal("a display label is not a change")
	}
}

func TestZeroDiskValidationAndNeedsStop(t *testing.T) {
	zero := validSpec()
	zero.Disks = []VMDisk{}
	zero.Boot.MediaBootOrder = 1
	if err := ValidateVMSpec(zero); err != nil {
		t.Fatalf("0-disk VM with media boot order rejected: %v", err)
	}

	noBoot := zero
	noBoot.Boot.MediaBootOrder = 0
	if err := ValidateVMSpec(noBoot); err == nil || !strings.Contains(err.Error(), "boot order") {
		t.Fatalf("0-disk VM without media boot order: got %v, want boot order error", err)
	}

	tooMany := validSpec()
	tooMany.Disks = specDisks(9)
	tooMany.Boot.MediaBootOrder = 0
	if err := ValidateVMSpec(tooMany); err == nil || !strings.Contains(err.Error(), "a VM allows at most 8 disks") {
		t.Fatalf("9-disk VM: got %v, want 'a VM allows at most 8 disks'", err)
	}

	makeSpec := func(firmware, tpm string, disks []VMDisk) VMCreateSpec {
		v := validSpec()
		v.Boot.Firmware = firmware
		v.Boot.TPM = tpm
		v.Boot.MediaBootOrder = 1
		v.Disks = disks
		return v
	}
	oneVirtIO := []VMDisk{{StorageID: "s", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}}

	// UEFI or TPM VMs relocate NVRAM/TPM state between host-local and disk-adjacent storage
	// when crossing 0 <-> >=1 disks, so those transitions must require a stop.
	for _, tc := range []struct {
		name     string
		firmware string
		tpm      string
	}{
		{"uefi without tpm", "uefi", TPMNone},
		{"bios with tpm", "bios", TPM20},
		{"uefi with tpm", "uefi", TPM20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zeroSpec := makeSpec(tc.firmware, tc.tpm, []VMDisk{})
			oneSpec := makeSpec(tc.firmware, tc.tpm, oneVirtIO)

			stops, err := NeedsStop(zeroSpec, oneSpec)
			if err != nil || !slices.Contains(stops, VMChange("firmware and TPM storage")) {
				t.Fatalf("0 -> 1 disk on %s must require stop for firmware and TPM storage: stops=%v err=%v", tc.name, stops, err)
			}
			stops, err = NeedsStop(oneSpec, zeroSpec)
			if err != nil || !slices.Contains(stops, VMChange("firmware and TPM storage")) {
				t.Fatalf("1 -> 0 disk on %s must require stop for firmware and TPM storage: stops=%v err=%v", tc.name, stops, err)
			}
			editedZero := zeroSpec
			editedZero.Description = "updated"
			stops, err = NeedsStop(zeroSpec, editedZero)
			if err != nil || len(stops) != 0 {
				t.Fatalf("0 -> 0 edit on %s should not require stop: stops=%v err=%v", tc.name, stops, err)
			}
		})
	}

	// BIOS without TPM has no NVRAM or TPM state to relocate, so adding a VirtIO disk to a
	// 0-disk VM (or removing it while keeping MediaBootOrder) does not require a stop.
	biosZero := makeSpec("bios", TPMNone, []VMDisk{})
	biosOne := makeSpec("bios", TPMNone, oneVirtIO)
	if stops, err := NeedsStop(biosZero, biosOne); err != nil || len(stops) != 0 {
		t.Fatalf("BIOS non-TPM 0 -> 1 VirtIO disk should not require stop: stops=%v err=%v", stops, err)
	}
	if stops, err := NeedsStop(biosOne, biosZero); err != nil || len(stops) != 0 {
		t.Fatalf("BIOS non-TPM 1 -> 0 disk should not require stop: stops=%v err=%v", stops, err)
	}
}

func diskCaches(v VMCreateSpec) map[string]string {
	out := map[string]string{}
	for _, d := range v.Disks {
		out[d.Name] = d.Cache
	}
	return out
}

func TestNestedVirtualization(t *testing.T) {
	const message = "Nested virtualization needs the Host passthrough CPU model."
	cur := validSpec()
	cur.CPU.Nested = ptr(true)
	for _, model := range []string{"host-passthrough", "host-model", "max", "qemu64", "Skylake-Client"} {
		next := cur
		next.CPU.Model = model
		next.CPU.Nested = nil
		if err := ValidateVMSpec(next); err != nil {
			t.Fatalf("%s omitted: %v", model, err)
		}
		KeepUnsentSettings(&cur, &next)
		if next.CPU.Nested == nil || !*next.CPU.Nested {
			t.Fatal("an older client cleared nested virtualization")
		}
		if next.CPU.Nested == cur.CPU.Nested {
			t.Fatal("KeepUnsentSettings aliased cur.CPU.Nested")
		}
		*next.CPU.Nested = false
		if !*cur.CPU.Nested {
			t.Fatal("mutating next.CPU.Nested mutated cur.CPU.Nested")
		}
		*next.CPU.Nested = true
		err := ValidateVMSpec(next)
		if model == "host-passthrough" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || err.Error() != message {
			t.Fatalf("%s with nesting: %v", model, err)
		}
		next.CPU.Nested = ptr(false)
		KeepUnsentSettings(&cur, &next)
		if *next.CPU.Nested || ValidateVMSpec(next) != nil {
			t.Fatalf("%s refused explicit off", model)
		}
	}

	// Pre-existing VMs with nil Nested stay nil on edits when omitted.
	legacy := validSpec()
	legacyEdit := legacy
	KeepUnsentSettings(&legacy, &legacyEdit)
	if legacyEdit.CPU.Nested != nil {
		t.Fatalf("pre-existing VM with nil Nested became %v on edit", *legacyEdit.CPU.Nested)
	}

	// New VMs default omitted Nested to false while preserving explicit true or false.
	createdDefault := validSpec()
	KeepUnsentSettings(nil, &createdDefault)
	if createdDefault.CPU.Nested == nil || *createdDefault.CPU.Nested {
		t.Fatalf("new VM omitted Nested = %v, want false", createdDefault.CPU.Nested)
	}
	createdTrue := validSpec()
	createdTrue.CPU.Nested = ptr(true)
	KeepUnsentSettings(nil, &createdTrue)
	if createdTrue.CPU.Nested == nil || !*createdTrue.CPU.Nested {
		t.Fatalf("new VM explicit true Nested = %v, want true", createdTrue.CPU.Nested)
	}
	createdFalse := validSpec()
	createdFalse.CPU.Nested = ptr(false)
	KeepUnsentSettings(nil, &createdFalse)
	if createdFalse.CPU.Nested == nil || *createdFalse.CPU.Nested {
		t.Fatalf("new VM explicit false Nested = %v, want false", createdFalse.CPU.Nested)
	}
}

func TestNestedVirtualizationNeedsStop(t *testing.T) {
	var old VMCreateSpec
	if err := json.Unmarshal([]byte(`{"cpu":{"count":4,"model":"host-passthrough"}}`), &old); err != nil || old.CPU.Nested != nil {
		t.Fatalf("old CPU = %+v, %v", old.CPU, err)
	}
	off, on := old, old
	off.CPU.Nested, on.CPU.Nested = ptr(false), ptr(true)
	for _, pair := range [][2]VMCreateSpec{{old, off}, {off, old}, {old, on}, {on, old}, {off, on}, {on, off}} {
		if got, err := NeedsStop(pair[0], pair[1]); err != nil || !slices.Equal(got, []VMChange{"the CPU configuration"}) {
			t.Fatalf("nested change = %v, %v", got, err)
		}
	}
	sameOff, sameOn := old, old
	sameOff.CPU.Nested, sameOn.CPU.Nested = ptr(false), ptr(true)
	for _, pair := range [][2]VMCreateSpec{{old, old}, {off, sameOff}, {on, sameOn}} {
		if got, err := NeedsStop(pair[0], pair[1]); err != nil || len(got) != 0 {
			t.Fatalf("same value = %v, %v", got, err)
		}
	}
}

func TestKeepUnsentSettingsKeepsStoredAndDefaultsNewDisks(t *testing.T) {
	cur := validSpec()
	cur.Disks = []VMDisk{{Name: "a", Cache: "writethrough"}, {Name: "legacy"}}
	next := cur
	next.Disks = []VMDisk{{Name: "a"}, {Name: "legacy"}, {Name: "new"}}
	original := next.Disks
	KeepUnsentSettings(&cur, &next)
	want := map[string]string{"a": "writethrough", "legacy": "", "new": "none"}
	if got := diskCaches(next); !maps.Equal(got, want) {
		t.Fatalf("caches = %v, want %v", got, want)
	}
	if original[0].Cache != "" || original[2].Cache != "" {
		t.Fatalf("the caller's disks were modified: %v", original)
	}
	again := next
	KeepUnsentSettings(&cur, &again)
	if got := diskCaches(again); !maps.Equal(got, want) {
		t.Fatalf("a second apply changed the result: %v", got)
	}
	explicit := cur
	explicit.Disks = []VMDisk{{Name: "a", Cache: "writeback"}, {Name: "new", Cache: "unsafe"}}
	KeepUnsentSettings(&cur, &explicit)
	if got := diskCaches(explicit); got["a"] != "writeback" || got["new"] != "unsafe" {
		t.Fatalf("an explicit value must win: %v", got)
	}
	created := cur
	created.Disks = []VMDisk{{Name: "first"}, {Name: "second", Cache: "directsync"}}
	KeepUnsentSettings(nil, &created)
	if got := diskCaches(created); got["first"] != "none" || got["second"] != "directsync" {
		t.Fatalf("a new VM's disks default to none unless set: %v", got)
	}
}

func TestValidateVMSpecRejectsUnknownDiskCache(t *testing.T) {
	const message = "Disk cache must be No cache, Direct sync, Write through, Write back or Write back (unsafe)."
	for _, mode := range append([]string{""}, DiskCacheModes...) {
		v := validSpec()
		v.Disks[0].Cache = mode
		if err := ValidateVMSpec(v); err != nil {
			t.Fatalf("cache %q must be accepted: %v", mode, err)
		}
	}
	v := validSpec()
	v.Disks[0].Cache = "bogus"
	if err := ValidateVMSpec(v); err == nil || err.Error() != message {
		t.Fatalf("error = %v, want %q", err, message)
	}
}

func TestNeedsStopCountsADiskCacheChange(t *testing.T) {
	with := func(cache string) VMCreateSpec {
		v := validSpec()
		v.Disks[0].Name = "a"
		v.Disks[0].Cache = cache
		return v
	}
	stops, err := NeedsStop(with("none"), with("writeback"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(stops, VMChange("disk a's cache mode")) {
		t.Fatalf("a cache change must require a stop: %v", stops)
	}
	stops, err = NeedsStop(with("none"), with("none"))
	if err != nil || len(stops) != 0 {
		t.Fatalf("an unchanged cache is not a change: %v %v", stops, err)
	}
}

func TestAppConsoleValidAndArgv(t *testing.T) {
	const app, task = "0b5f3c1e-6a2d-4f0e-9c1b-2d3e4f5a6b7c", "x1y2z3a4b5c6d7e8f9g0h1i2j"
	for _, c := range []struct {
		console AppConsole
		refusal string
	}{
		{AppConsole{AppID: app, Task: task}, ""},
		{AppConsole{AppID: app, Task: task, Command: "/usr/bin/psql -U postgres", User: "999:999"}, ""},
		{AppConsole{AppID: app, Task: task, User: "www-data"}, ""},
		{AppConsole{AppID: "nex-0b5f3c1e6a2d", Task: task}, "invalid application ID"},
		{AppConsole{AppID: app, Task: ""}, "choose a container"},
		{AppConsole{AppID: app, Task: "../../containers"}, "choose a container"},
		{AppConsole{AppID: app, Task: task, Command: "sh\x00-c"}, "printable ASCII"},
		{AppConsole{AppID: app, Task: task, Command: "sh\n"}, "printable ASCII"},
		{AppConsole{AppID: app, Task: task, Command: "/bin/sh é"}, "printable ASCII"},
		{AppConsole{AppID: app, Task: task, Command: "   "}, "the command is empty"},
		{AppConsole{AppID: app, Task: task, Command: strings.Repeat("a", 257)}, "longer than 256"},
		{AppConsole{AppID: app, Task: task, User: "root; id"}, "name or number"},
		{AppConsole{AppID: app, Task: task, User: "-u"}, "name or number"},
		{AppConsole{AppID: app, Task: task, User: strings.Repeat("a", 33)}, "name or number"},
	} {
		err := c.console.Valid()
		if (c.refusal == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.refusal) {
			t.Errorf("%+v: %v, want %q", c.console, err, c.refusal)
		}
	}
	// A custom command is split on spaces and never handed to a shell; Auto is the only shell.
	if argv := (AppConsole{Command: "  ls  -la /data; rm x "}).Argv(); !slices.Equal(argv, []string{"ls", "-la", "/data;", "rm", "x"}) {
		t.Fatalf("argv %q", argv)
	}
	if argv := (AppConsole{}).Argv(); argv[0] != "/bin/sh" || !strings.Contains(argv[2], "exec /bin/bash") {
		t.Fatalf("auto argv %q", argv)
	}
}

// The Controller refuses a request_id the host engine would always refuse (8 to 64 letters,
// digits, - or _), so the key is never consumed by a relay that cannot succeed.
func TestImageUpdateRequestIDMatchesHostRule(t *testing.T) {
	for id, ok := range map[string]bool{
		"": false, "short-1": false, "eight-ok": true, "req_0001-x": true, "-leading1": false,
		strings.Repeat("a", 64): true, strings.Repeat("a", 65): false, "has space1": false,
	} {
		err := ImageUpdateRequest{HostID: "host-1", Action: "check", RequestID: id}.Valid()
		if (err == nil) != ok {
			t.Errorf("request_id %q: accepted=%v want %v (%v)", id, err == nil, ok, err)
		}
	}
	err := ImageUpdateRequest{HostID: "host-1", Action: "fetch", RequestID: "req-00001", RunningVMs: "refuse", Component: "c"}.Valid()
	if err == nil || err.Error() != "check, settings, media and fetch take no running_vms policy" {
		t.Errorf("running_vms refusal text: %v", err)
	}
}

// scope:"controller" is an apply-only option, so a relay can never ask another action to touch the appliance.
func TestImageUpdateScopeIsControllerApplyOnly(t *testing.T) {
	for _, c := range []struct {
		action, scope string
		ok            bool
	}{{"apply", "", true}, {"apply", "controller", true}, {"apply", "host", false}, {"import", "controller", false}, {"activate", "controller", false}} {
		err := ImageUpdateRequest{HostID: "host-1", Action: c.action, RequestID: "req-00001", Scope: c.scope}.Valid()
		if (err == nil) != c.ok {
			t.Errorf("%s with scope %q: accepted=%v want %v (%v)", c.action, c.scope, err == nil, c.ok, err)
		}
	}
}

func TestValidateISOURL(t *testing.T) {
	for _, raw := range []string{"https://example.org/disc.iso?token=example", "http://8.8.8.8/disc.iso", "https://[2606:4700:4700::1111]/disc.iso"} {
		if err := ValidateISOURL(raw); err != nil {
			t.Errorf("valid URL rejected: %v", err)
		}
	}
	for _, raw := range []string{"", "file:///disc.iso", "ftp://example.org/disc.iso", "https://user:secret@example.org/disc.iso", "https://example.org/disc.iso#fragment", "http://127.0.0.1/disc.iso", "http://[::ffff:127.0.0.1]/disc.iso", "http://[fe80::1%25eth0]/disc.iso", "https://example.org:65536/disc.iso"} {
		if ValidateISOURL(raw) == nil {
			t.Errorf("unsafe URL accepted: %s", raw)
		}
	}
	for _, addr := range []string{"0.0.0.0", "10.1.2.3", "100.100.100.200", "127.0.0.1", "169.254.169.254", "172.16.1.1", "192.168.1.1", "192.0.0.8", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "::", "::1", "::ffff:10.0.0.1", "fc00::1", "fe80::1", "ff00::1", "64:ff9b::7f00:1", "2001::1", "2001:db8::1", "2002:7f00:1::1", "3fff::1"} {
		if PublicISOAddress(netip.MustParseAddr(addr)) {
			t.Errorf("non-public IP accepted: %s", addr)
		}
	}
}

// An ISO keeps its imported name on storage, made valid on SMB and ending .iso.
func TestISOFileName(t *testing.T) {
	for name, want := range map[string]string{
		"debian-13.iso":   "debian-13.iso",
		"Win:11?.ISO":     "Win_11_.ISO",
		"installer":       "installer.iso",
		"..hidden.iso":    "hidden.iso",
		"CON.iso":         "media-1.iso",
		"":                "media-1.iso",
		"über server.iso": "_ber server.iso",
	} {
		got := ISOFileName(name, "media-1")
		if got != want || !ValidISOFile(got) {
			t.Errorf("ISOFileName(%q) = %q (valid %v), want %q", name, got, ValidISOFile(got), want)
		}
	}
	for _, file := range []string{"", "a.img", "a/b.iso", "../a.iso", ".a.iso", "a\\b.iso", "CON.iso", "nul.ISO"} {
		if ValidISOFile(file) {
			t.Errorf("ValidISOFile(%q) = true", file)
		}
	}
}

// Nex reserves its one nex folder and hidden .nex files on a share, and no other nex-* name.
func TestNexSharePath(t *testing.T) {
	for p, want := range map[string]bool{
		"nex": true, "NEX/vms/x": true, "nex/apps/a/b": true, ".nex-recovery": true,
		"nex-vms": false, "nex-photos/2026": false, "films/nex": false, "nexus": false,
	} {
		if NexSharePath(p) != want {
			t.Errorf("NexSharePath(%q) = %v, want %v", p, !want, want)
		}
	}
}

// A VM or application folder is its name, valid on SMB and at most 64 bytes, then its full ID; a
// name the rule leaves empty or reserved falls back to "unnamed". Only the exact ID matches.
func TestStorageFolder(t *testing.T) {
	const id = "1a2b3c4d-1234-4234-8234-123456789012"
	long := strings.Repeat("x", 300)
	for name, want := range map[string]string{
		"web":               "web-" + id,
		"Web  server\tone ": "Web-server-one-" + id,
		"a/b:c?":            "a_b_c_-" + id,
		"..hidden.":         "hidden-" + id,
		"Café":              "Caf_-" + id,
		long:                long[:64] + "-" + id,
		"":                  "unnamed-" + id,
		"   ":               "unnamed-" + id,
		"...":               "unnamed-" + id,
		"aux.files":         "unnamed-" + id,
	} {
		got := StorageFolder(name, id)
		if got != want || !StorageFolderOf(got, id) || len(got) > 101 {
			t.Errorf("StorageFolder(%q) = %q (of the ID: %v), want %q", name, got, StorageFolderOf(got, id), want)
		}
	}
	if StorageFolder("web", "1A2B3C4D-1234-4234-8234-123456789012") != "" || StorageFolder("web", "1a2b3c4d") != "" {
		t.Error("a folder was made for an ID that is not a lowercase UUID")
	}
	for _, folder := range []string{"", id, "-" + id, "web-1a2b3c4d", "web-1A2B3C4D-1234-4234-8234-123456789012",
		"web-" + id[:35], "web_" + id, "web 1-" + id, "../web-" + id, "a/web-" + id, "..-" + id, "aux.x-" + id,
		long[:65] + "-" + id, "web-" + id + "-" + id[:8]} {
		if ValidStorageFolder(folder) {
			t.Errorf("ValidStorageFolder(%q) = true", folder)
		}
	}
	// IDs that share a prefix, even all but the last digit, never accept each other's folder.
	for _, other := range []string{"1a2b3c4d-0000-4000-8000-000000000000", "1a2b3c4d-1234-4234-8234-123456789013", "1a2b"} {
		if StorageFolderOf("web-"+id, other) {
			t.Errorf("the folder of %s was accepted for %s", id, other)
		}
	}
}

// A numbered folder keeps the full ID last, so it is still the VM's own folder, and stays within
// the name rule's 64 bytes however long the name.
func TestNumberedStorageFolder(t *testing.T) {
	const id = "3f9c2a1e-6b1d-4c3e-9a7f-2d8e1b0c4a55"
	long := StorageFolder(strings.Repeat("a", 70), id)
	for _, tc := range []struct {
		folder string
		n      int
		want   string
	}{
		{"testvm-" + id, 1, "testvm-1-" + id},
		{"testvm-" + id, 99, "testvm-99-" + id},
		{long, 12, strings.Repeat("a", 61) + "-12-" + id},
		{"testvm-" + id, 0, ""},
		{"testvm-" + id, 100, ""},
		{"no-id", 1, ""},
	} {
		got := NumberedStorageFolder(tc.folder, tc.n)
		if got != tc.want || got != "" && !StorageFolderOf(got, id) {
			t.Errorf("NumberedStorageFolder(%q, %d) = %q, want %q", tc.folder, tc.n, got, tc.want)
		}
	}
}

// What a copy's health check or process list prints reaches the Controller as one line of text
// that cannot hide or reorder what follows it.
func TestAppPlainText(t *testing.T) {
	for in, want := range map[string]string{
		"curl: (7) Failed\r\n\x07to port 80": "curl: (7) Failed to port 80",
		"sh -c \u202eexe.tset":               "sh -c exe.tset", // right-to-left override
		"a\u200bb\ufeffc\u2066d":             "abcd",           // zero-width space, byte order mark, isolate
		"bad \xff\xfe utf-8":                 "bad utf-8",
		"  café\t\tnoir  ":                   "café noir",
	} {
		if got := AppPlainText(in, 64); got != want {
			t.Errorf("AppPlainText(%q) = %q, want %q", in, got, want)
		}
	}
	// The cut falls on a character boundary and leaves no space at the end.
	if got := AppPlainText("ab é", 4); got != "ab" {
		t.Errorf("cut = %q", got)
	}
}

func testUSBAssignment() VMUSBDevice {
	return VMUSBDevice{ID: "radio-1", Name: "Radio", Device: &USBDeviceSelector{VendorID: "1234", ProductID: "abcd", Serial: "exact-serial"}}
}

func TestUSBOnlyUpdateDoesNotRequireShutdown(t *testing.T) {
	before := validSpec()
	after := before
	after.Revision++
	after.USBDevices = []VMUSBDevice{testUSBAssignment()}
	stops, err := NeedsStop(before, after)
	if err != nil || len(stops) != 0 {
		t.Fatalf("individual USB attachment requires shutdown: %v, %v", stops, err)
	}
	stops, err = NeedsStop(after, before)
	if err != nil || len(stops) != 0 {
		t.Fatalf("individual USB removal requires shutdown: %v, %v", stops, err)
	}
	if !USBOnlyUpdate(before, after) || !USBOnlyUpdate(after, before) {
		t.Fatal("USB-only change classification lost attachment/removal")
	}
	emptyCollections := after
	emptyCollections.Devices, emptyCollections.Tags = []VMDevice{}, []string{}
	emptyCollections.CPU.Features = []CPUFeature{}
	if !USBOnlyUpdate(before, emptyCollections) {
		t.Fatal("wire-equivalent empty collections became unrelated guest changes")
	}
	mixed := after
	mixed.Description = "Another setting"
	stops, err = NeedsStop(before, mixed)
	if err != nil || len(stops) == 0 || USBOnlyUpdate(before, mixed) {
		t.Fatalf("mixed USB edits must not bypass the stopped update path: %v, %v", stops, err)
	}
	after.Devices = []VMDevice{{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "abcd"}}
	stops, err = NeedsStop(before, after)
	if err != nil || len(stops) == 0 {
		t.Fatalf("PCI controller/device changes must still require shutdown: %v, %v", stops, err)
	}
}

func TestUSBDefinitionContract(t *testing.T) {
	spec := validSpec()
	spec.Memory.Mode = "maximum"
	spec.USBDevices = []VMUSBDevice{testUSBAssignment()}
	if err := ValidateVMSpec(spec); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	var decoded VMCreateSpec
	if err := json.Unmarshal(encoded, &decoded); err != nil || !reflect.DeepEqual(spec, decoded) {
		t.Fatalf("roundtrip: %v %+v", err, decoded)
	}
	before := spec
	before.USBDevices = nil
	changes, err := NeedsStop(before, spec)
	if err != nil || len(changes) != 0 {
		t.Fatalf("USB-only change must allow live attachment: %v %v", changes, err)
	}
	renamed := spec
	renamed.USBDevices = []VMUSBDevice{testUSBAssignment()}
	renamed.USBDevices[0].Name = "Renamed"
	if !SameUSBDevices(spec.USBDevices, renamed.USBDevices) {
		t.Fatal("display name changed selector identity")
	}
	result, err := ClusterVMSnapshotRevertSpec(before, spec)
	if err != nil || !reflect.DeepEqual(result.USBDevices, spec.USBDevices) {
		t.Fatalf("revert lost current selectors: %v", err)
	}
}

func TestUSBSelectorValidation(t *testing.T) {
	port := USBPortSelector{Controller: "0000:00:14.0", VendorID: "8086", DeviceID: "1234", RootHub: "usb2:00", Ports: "2.3"}
	for name, edit := range map[string]func(*VMUSBDevice){
		"no selector":   func(assignment *VMUSBDevice) { assignment.Device = nil },
		"two selectors": func(assignment *VMUSBDevice) { assignment.Port = &port },
		"transient route": func(assignment *VMUSBDevice) {
			copy := port
			copy.RootHub = "usb7"
			assignment.Device, assignment.Port = nil, &copy
		},
		"bad product": func(assignment *VMUSBDevice) { assignment.Device.ProductID = "ABCD" },
		"bad alias":   func(assignment *VMUSBDevice) { assignment.ID = "../radio" },
		"empty name":  func(assignment *VMUSBDevice) { assignment.Name = "" },
	} {
		t.Run(name, func(t *testing.T) {
			assignment := testUSBAssignment()
			edit(&assignment)
			if ValidateUSBDevices([]VMUSBDevice{assignment}) == nil {
				t.Fatal("invalid selector accepted")
			}
		})
	}
	assignment := testUSBAssignment()
	if ValidateUSBDevices([]VMUSBDevice{assignment, assignment}) == nil {
		t.Fatal("duplicate ID accepted")
	}
	assignment.Device, assignment.Port = nil, &port
	if err := ValidateUSBDevices([]VMUSBDevice{assignment}); err != nil {
		t.Fatal(err)
	}
	if ValidateUSBDevices(make([]VMUSBDevice, 9)) == nil {
		t.Fatal("unbounded assignments accepted")
	}
}

func TestValidDetachedDiskID(t *testing.T) {
	if !ValidDetachedDiskID("0123456789abcdef") {
		t.Fatal("valid 16-hex ID rejected")
	}
	for _, bad := range []string{"", "0123456789abcde", "0123456789abcdef0", "0123456789ABCDEF", "0123456789abcdeg", "../0123456789abc"} {
		if ValidDetachedDiskID(bad) {
			t.Errorf("invalid ID accepted: %q", bad)
		}
	}
}

func TestVMDiskDetachAndAttachRequestValid(t *testing.T) {
	rev0 := 0
	neg := -1
	detach := VMDiskDetachRequest{
		VMID:             "11111111-1111-4111-8111-111111111111",
		ClusterID:        "cluster-1",
		HostID:           "host-1",
		DiskName:         "data",
		DetachedID:       "0123456789abcdef",
		ExpectedRevision: &rev0,
	}
	if err := detach.Valid(); err != nil {
		t.Fatalf("valid detach rejected: %v", err)
	}
	badDetach := detach
	badDetach.ExpectedRevision = &neg
	if err := badDetach.Valid(); err == nil {
		t.Fatal("negative expected revision accepted on detach")
	}
	badDetach = detach
	badDetach.DetachedID = "NOTHEX"
	if err := badDetach.Valid(); err == nil {
		t.Fatal("invalid detached ID accepted on detach")
	}
	badDetach = detach
	badDetach.DiskName = "../bad"
	if err := badDetach.Valid(); err == nil {
		t.Fatal("invalid disk name accepted on detach")
	}

	attach := VMDiskAttachRequest{
		VMID:             "22222222-2222-4222-8222-222222222222",
		ClusterID:        "cluster-1",
		HostID:           "host-1",
		StorageID:        "storage-1",
		DetachedID:       "0123456789abcdef",
		SourceIdentity:   "abc123",
		Name:             "extra",
		Bus:              "virtio",
		BootOrder:        2,
		ExpectedRevision: &rev0,
	}
	if err := attach.Valid(); err != nil {
		t.Fatalf("valid attach rejected: %v", err)
	}
	for name, mutate := range map[string]func(*VMDiskAttachRequest){
		"missing storage":     func(r *VMDiskAttachRequest) { r.StorageID = "" },
		"bad bus":             func(r *VMDiskAttachRequest) { r.Bus = "ide" },
		"negative boot order": func(r *VMDiskAttachRequest) { r.BootOrder = -1 },
		"negative revision":   func(r *VMDiskAttachRequest) { r.ExpectedRevision = &neg },
		"newline in identity": func(r *VMDiskAttachRequest) { r.SourceIdentity = "a\nb" },
		"too long identity":   func(r *VMDiskAttachRequest) { r.SourceIdentity = strings.Repeat("a", 257) },
		"invalid detached id": func(r *VMDiskAttachRequest) { r.DetachedID = "short" },
		"invalid disk name":   func(r *VMDiskAttachRequest) { r.Name = "" },
	} {
		r := attach
		mutate(&r)
		if err := r.Valid(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestStorageFilesRequestDetachedDisksValid(t *testing.T) {
	req := StorageFilesRequest{StorageID: "repo-1", Action: "detached-disks"}
	if err := req.Valid(); err != nil {
		t.Fatalf("valid detached-disks request rejected: %v", err)
	}
	for name, bad := range map[string]StorageFilesRequest{
		"missing storage": {Action: "detached-disks"},
		"with path":       {StorageID: "repo-1", Action: "detached-disks", Path: "nex/detached"},
		"with confirm":    {StorageID: "repo-1", Action: "detached-disks", Confirm: "x"},
		"with identity":   {StorageID: "repo-1", Action: "detached-disks", Identity: "id"},
	} {
		if err := bad.Valid(); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}

// A media change never renumbers boot order, because virsh change-media does not: it swaps the
// drive's source and leaves every bootindex alone, the drive's own included. The record must
// describe the values the domain still holds, so only media_id changes.
func TestApplyVMMediaKeepsBootOrder(t *testing.T) {
	v := validSpec() // disk boot order 2, media boot order 1
	got := ApplyVMMedia(v, "eject", InstallDrive, "")
	if got.MediaID != "" || got.Boot.MediaBootOrder != 1 || got.Disks[0].BootOrder != 2 {
		t.Fatalf("eject: %+v %+v", got.Boot, got.Disks)
	}
	if err := ValidateVMSpec(got); err != nil {
		t.Fatalf("ejected spec must stay adoptable: %v", err)
	}
	back := ApplyVMMedia(got, "insert", InstallDrive, "m2")
	if back.MediaID != "m2" || back.Boot.MediaBootOrder != 1 || back.Disks[0].BootOrder != 2 {
		t.Fatalf("insert: %+v %+v", back.Boot, back.Disks)
	}
	v.MediaID, v.Boot.MediaBootOrder, v.Disks[0].BootOrder = "", 0, 1
	if ins := ApplyVMMedia(v, "insert", InstallDrive, "m"); ins.Boot.MediaBootOrder != 0 || ins.Disks[0].BootOrder != 1 {
		t.Fatalf("insert into a VM created without media must not invent a boot device: %+v", ins.Boot)
	}
}

// An eject is not a boot order change, so a running guest takes it. A cluster-shared VM
// applies its media change as a vm-update, where NeedsStop decides whether the VM
// must be stopped first; recording the empty drive out of the boot order made every eject of a
// running install-media-first VM fail with "stop the VM first to change the boot order".
func TestApplyVMMediaNeedsNoStop(t *testing.T) {
	v := validSpec() // disk boot order 2, media boot order 1
	for _, c := range []struct {
		name, action, media string
	}{{"eject", "eject", ""}, {"swap", "insert", "m2"}} {
		t.Run(c.name, func(t *testing.T) {
			stops, err := NeedsStop(v, ApplyVMMedia(v, c.action, InstallDrive, c.media))
			if err != nil || len(stops) != 0 {
				t.Fatalf("media change classified stop-first: %v %v", stops, err)
			}
		})
	}
}
