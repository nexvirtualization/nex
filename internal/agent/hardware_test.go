// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Every value below is fictional. No hardware was read: these fixtures prove the parsing,
// the bounds and the per-section failure behaviour, not what a real machine reports.
const (
	fixtureCPUInfo = `processor	: 0
model name	: Example CPU E-16
physical id	: 0
cpu cores	: 2

processor	: 1
model name	: Example CPU E-16
physical id	: 0
cpu cores	: 2

processor	: 2
model name	: Example CPU E-16
physical id	: 1
cpu cores	: 2

processor	: 3
model name	: Example CPU E-16
physical id	: 1
cpu cores	: 2
`
	fixtureMemInfo = "MemTotal:       16384 kB\nMemFree:         1024 kB\n"

	fixtureDmidecode = `# dmidecode 3.5
Handle 0x1100, DMI type 17, 92 bytes
Memory Device
	Locator: DIMM_A1
	Size: 32 GB
	Type: DDR5
	Speed: 4800 MT/s
	Manufacturer: Example Memory
	Part Number: EXM-32G-4800

Handle 0x1101, DMI type 17, 92 bytes
Memory Device
	Locator: DIMM_A2
	Size: No Module Installed
	Type: Unknown
`
	// Older util-linux quotes every value; the current one emits numbers. Both are read.
	// zram, loop and optical devices are top-level block devices lsblk -d lists as disks;
	// none of them is installed hardware.
	fixtureLsblk = `{"blockdevices":[
   {"name":"nvme0n1","model":"EXAMPLE NVMe 1TB","serial":"EXNVME0000001","size":1024209543168,"rota":false,"tran":"nvme"},
   {"name":"zram0","model":null,"serial":null,"size":67138224128,"rota":false,"tran":null},
   {"name":"sr0","model":"EXAMPLE DVD","serial":null,"size":1073741312,"rota":true,"tran":"sata"},
   {"name":"loop0","model":null,"serial":null,"size":134217728,"rota":false,"tran":null},
   {"name":"sda","model":"EXAMPLE HDD","serial":"EXHDD0000001","size":"2000398934016","rota":"1","tran":"sata"}
]}`
	fixtureLspci = `0000:00:1f.2 "SATA controller [0106]" "Example Chipsets [8086]" "EX-AHCI [2922]" -r02 "Example Chipsets [8086]" "Device [7270]"
0000:01:00.0 "VGA compatible controller [0300]" "Example Graphics [10de]" "EX-GPU 2000 [1c82]" -ra1 "Example Graphics [10de]" "Device [1234]"
`
)

// fixtureHost builds a sysfs/procfs tree and puts stub inventory tools on PATH. A tool
// whose output is empty exits 1, standing in for one that fails on this machine.
func fixtureHost(t *testing.T, tools map[string]string) string {
	t.Helper()
	root := t.TempDir()
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for address, ids := range map[string][]string{
		"0000:00:1f.2": {"010600", "8086", "2922"},
		"0000:01:00.0": {"030000", "10de", "1c82"},
	} {
		for i, name := range []string{"class", "vendor", "device"} {
			write(filepath.Join(root, "sys/bus/pci/devices", address, name), "0x"+ids[i])
		}
	}
	write(filepath.Join(root, "sys/bus/pci/devices/0000:01:00.0/boot_vga"), "0")
	dmi := filepath.Join(root, "sys/class/dmi/id")
	for name, value := range map[string]string{
		"sys_vendor": "Example Systems", "product_name": "EX-2200", "product_version": "R2",
		"product_serial": "EXAMPLE0000001", "board_vendor": "Example Systems",
		"board_name": "EX-MB-1", "board_serial": "EXAMPLEBOARD01", "chassis_type": "23",
		"bios_vendor": "Example BIOS", "bios_version": "2.1.4", "bios_date": "2026-01-15",
	} {
		write(filepath.Join(dmi, name), value+"\n")
	}
	write(filepath.Join(root, "proc/cpuinfo"), fixtureCPUInfo)
	write(filepath.Join(root, "proc/meminfo"), fixtureMemInfo)
	hwmonChip(t, filepath.Join(root, "sys"), 0, "coretemp", "devices/pci0000:00/0000:00:18.3",
		map[string]string{"temp1_input": "42000", "temp1_label": "Package id 0", "temp1_max": "95000", "temp1_crit": "105000"})

	// PATH holds only the stubs, so a tool with no stub is genuinely missing and nothing
	// reads this machine. The stubs print a file, because /bin is not on that PATH.
	bin := t.TempDir()
	for name, output := range tools {
		script := "#!/bin/sh\nexit 1\n"
		if output != "" {
			write(filepath.Join(bin, name+".out"), output)
			script = "#!/bin/sh\nexec /bin/cat " + filepath.Join(bin, name+".out") + "\n"
		}
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	return root
}

// writeMDFixture builds the same /sys/block tree vmhost's md tests use, so the agent
// wiring of ReadMDArrays is checked against a real fixture rather than a stubbed return.
func writeMDFixture(t *testing.T, root, name string, array map[string]string, members map[string]map[string]string) {
	t.Helper()
	dir := filepath.Join(root, "sys/block", name, "md")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sys/block", "sda"), 0o755); err != nil {
		t.Fatal(err)
	}
	for file, value := range array {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for member, files := range members {
		if err := os.MkdirAll(filepath.Join(dir, "dev-"+member), 0o755); err != nil {
			t.Fatal(err)
		}
		for file, value := range files {
			if err := os.WriteFile(filepath.Join(dir, "dev-"+member, file), []byte(value+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestReadHardwareReportsEverySection(t *testing.T) {
	root := fixtureHost(t, map[string]string{
		"dmidecode": fixtureDmidecode, "lsblk": fixtureLsblk, "lspci": fixtureLspci})
	writeMDFixture(t, root, "md0",
		map[string]string{"level": "raid1", "raid_disks": "2", "degraded": "0", "sync_action": "idle", "sync_completed": "none"},
		map[string]map[string]string{
			"sda2": {"state": "in_sync", "slot": "0"},
			"sdb2": {"state": "in_sync", "slot": "1"},
		})
	hw := readHardware(context.Background(), root)

	if hw.ObservedAt.IsZero() {
		t.Fatal("no observation time")
	}
	if hw.System.Model != "EX-2200" || hw.System.Serial != "EXAMPLE0000001" ||
		hw.System.ChassisType != "Rack Mount Chassis" || hw.System.BIOSVersion != "2.1.4" {
		t.Fatalf("system %+v", hw.System)
	}
	if hw.CPU.Model != "Example CPU E-16" || hw.CPU.Sockets != 2 || hw.CPU.Cores != 4 || hw.CPU.Threads != 4 {
		t.Fatalf("cpu %+v", hw.CPU)
	}
	if hw.Memory.TotalBytes != 16384*1024 || len(hw.Memory.Modules) != 2 {
		t.Fatalf("memory %+v", hw.Memory)
	}
	if first := hw.Memory.Modules[0]; first.Slot != "DIMM_A1" || first.SizeBytes != 32<<30 ||
		first.Type != "DDR5" || first.SpeedMTS != 4800 || first.Part != "EXM-32G-4800" {
		t.Fatalf("module %+v", first)
	}
	if empty := hw.Memory.Modules[1]; empty.Slot != "DIMM_A2" || empty.SizeBytes != 0 || empty.Type != "" {
		t.Fatalf("empty slot %+v", empty)
	}
	// The zram, optical and loop devices lsblk also returned are not installed disks.
	if len(hw.Disks.Devices) != 2 {
		t.Fatalf("disks %+v", hw.Disks)
	}
	if nvme := hw.Disks.Devices[0]; nvme.Name != "/dev/nvme0n1" || nvme.SizeBytes != 1024209543168 ||
		nvme.Rotational || nvme.Transport != "nvme" || nvme.Serial != "EXNVME0000001" {
		t.Fatalf("nvme %+v", nvme)
	}
	// The quoted size and rotational flag of an older lsblk read the same as the numbers.
	if sda := hw.Disks.Devices[1]; sda.SizeBytes != 2000398934016 || !sda.Rotational {
		t.Fatalf("sata %+v", sda)
	}
	if len(hw.PCI.Devices) != 2 {
		t.Fatalf("pci %+v", hw.PCI)
	}
	gpu := hw.PCI.Devices[1]
	if gpu.Address != "0000:01:00.0" || gpu.ClassID != "0300" || gpu.Vendor != "Example Graphics" ||
		gpu.VendorID != "10de" || gpu.Device != "EX-GPU 2000" || gpu.DeviceID != "1c82" {
		t.Fatalf("gpu %+v", gpu)
	}
	if len(hw.Sensors.Temperatures) != 1 {
		t.Fatalf("sensors %+v", hw.Sensors)
	}
	sensor := hw.Sensors.Temperatures[0]
	if sensor.Key != "temp.coretemp-0000:00:18.3.1" || sensor.Label != "CPU 0 package" ||
		sensor.MaxCelsius == nil || *sensor.MaxCelsius != 95 || sensor.CritCelsius == nil || *sensor.CritCelsius != 105 {
		t.Fatalf("sensor %+v", sensor)
	}
	if hw.MDArrays.Unavailable || len(hw.MDArrays.Arrays) != 1 || hw.MDArrays.Arrays[0].Name != "md0" {
		t.Fatalf("md_arrays %+v", hw.MDArrays)
	}
}

// An active IOMMU is reported from either sysfs source; without one the report says so
// explicitly rather than leaving the field out.
func TestReadHardwareReportsIOMMU(t *testing.T) {
	for name, dir := range map[string]string{"unit": "sys/class/iommu/dmar0", "groups": "sys/kernel/iommu_groups/0", "none": ""} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if dir != "" {
				if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if hw := readHardware(context.Background(), root); hw.CPU.IOMMU == nil || *hw.CPU.IOMMU != (dir != "") {
				t.Fatalf("iommu %v, want %v", hw.CPU.IOMMU, dir != "")
			}
		})
	}
}

// sysfs supplies identity and eligibility; matching lspci rows supply names only.
func TestReadHardwarePCIMergesPassthroughFields(t *testing.T) {
	root := fixtureHost(t, map[string]string{"lspci": strings.NewReplacer("[10de]", "[1002]", "[1c82]", "[67df]").Replace(fixtureLspci)})
	dir := filepath.Join(root, "sys/bus/pci/devices/0000:01:00.0")
	if err := os.MkdirAll(filepath.Join(root, "sys/kernel/iommu_groups/14/devices/0000:01:00.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../kernel/iommu_groups/14", filepath.Join(dir, "iommu_group")); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	for name, value := range map[string]string{"class": "0x030000", "vendor": "0x1002", "device": "0x67df"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	hw := readHardware(context.Background(), root)

	gpu := hw.PCI.Devices[1]
	if gpu.Vendor != "Example Graphics" || gpu.IOMMUGroup == nil || *gpu.IOMMUGroup != 14 ||
		gpu.ResetHelper != "vendor-reset" || !gpu.Assignable || gpu.Blocker != "" || len(gpu.Bundle) != 1 || gpu.Bundle[0] != "0000:01:00.0" {
		t.Fatalf("gpu %+v", gpu)
	}
	if sata := hw.PCI.Devices[0]; sata.Assignable || sata.Blocker == "" || sata.IOMMUGroup != nil || sata.Bundle != nil {
		t.Fatalf("sata %+v", sata)
	}
}

// A missing or failing tool leaves its own section unavailable with a reason; every other
// section, including the memory total the kernel reports, still returns.
func TestReadHardwareSurvivesMissingAndFailingTools(t *testing.T) {
	root := fixtureHost(t, map[string]string{"lspci": ""}) // lspci exits 1; the rest are absent
	hw := readHardware(context.Background(), root)

	for name, reason := range map[string]string{
		"memory": hw.Memory.Reason, "disks": hw.Disks.Reason,
	} {
		if reason == "" {
			t.Fatalf("%s section failed with no reason", name)
		}
	}
	if !hw.Memory.Unavailable || !hw.Disks.Unavailable || hw.PCI.Unavailable || len(hw.PCI.Devices) != 2 {
		t.Fatalf("a failed section is not marked unavailable: %+v", hw)
	}
	if hw.Memory.Reason != "dmidecode is not installed" || hw.PCI.Reason != "" {
		t.Fatalf("reasons %q %q", hw.Memory.Reason, hw.PCI.Reason)
	}
	if hw.Memory.TotalBytes != 16384*1024 || hw.System.Model != "EX-2200" ||
		hw.CPU.Threads != 4 || len(hw.Sensors.Temperatures) != 1 {
		t.Fatalf("a working section was lost: %+v", hw)
	}
	if hw.System.Unavailable || hw.CPU.Unavailable || hw.Sensors.Unavailable {
		t.Fatal("a section with no tool to fail was marked unavailable")
	}
}

// A machine with no DMI table and no /proc/cpuinfo still answers, section by section.
func TestReadHardwareWithoutSysfsOrProc(t *testing.T) {
	hw := readHardware(context.Background(), t.TempDir())
	if !hw.System.Unavailable || !hw.CPU.Unavailable {
		t.Fatalf("missing sources reported as present: %+v", hw)
	}
	if hw.Memory.TotalBytes != 0 || len(hw.Sensors.Temperatures) != 0 {
		t.Fatalf("invented values: %+v", hw)
	}
	if !hw.MDArrays.Unavailable || hw.MDArrays.Reason == "" {
		t.Fatalf("missing md sysfs reported as present: %+v", hw.MDArrays)
	}
}

// The stats channel carries both queries: usage history stays on /stats and the hardware
// report answers on /hardware, which is read on request and kept nowhere.
func TestStatsChannelServesHistoryAndHardware(t *testing.T) {
	h := newUsageHistory(t.TempDir(), "host-1")
	h.record("host", time.Now(), []historyPoint{point("cpu.total", 1)})
	handler := statsChannelHandler(h, nil)
	for path, want := range map[string]int{"/stats?object=host&range=10m": 200, "/hardware": 200, "/nope": 404} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://host"+path, nil))
		if w.Code != want {
			t.Fatalf("%s = %d, want %d", path, w.Code, want)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://host/hardware", nil))
	var hw protocol.HostHardware
	if err := json.Unmarshal(w.Body.Bytes(), &hw); err != nil || hw.ObservedAt.IsZero() {
		t.Fatalf("hardware reply %v: %s", err, w.Body)
	}
}

func TestReadPCISysfsInventorySurvivesNamingFailures(t *testing.T) {
	for name, output := range map[string]string{
		"missing": "", "failed": "", "malformed": `0000:01:00.0 "broken`,
		"omitted":        `0000:00:1f.2 "SATA controller [0106]" "Example Chipsets [8086]" "EX-AHCI [2922]"`,
		"wrong identity": `0000:01:00.0 "VGA [0300]" "Wrong vendor [ffff]" "Wrong device [ffff]"`,
		"ghost":          `0000:ff:00.0 "Audio [0403]" "Example [1234]" "Absent [5678]"`,
	} {
		t.Run(name, func(t *testing.T) {
			tool := map[string]string{}
			if name != "missing" {
				tool["lspci"] = output
			}
			root := fixtureHost(t, tool)
			pci := readPCI(context.Background(), root)
			if pci.Unavailable || len(pci.Devices) != 2 {
				t.Fatalf("lost sysfs inventory: %+v", pci)
			}
			gpu := pci.Devices[1]
			if gpu.Address != "0000:01:00.0" || gpu.VendorID != "10de" || gpu.DeviceID != "1c82" || gpu.Vendor != "10de" || gpu.Device != "1c82" || gpu.Class != "0300" {
				t.Fatalf("unreliable naming changed inventory: %+v", gpu)
			}
		})
	}
	t.Run("sysfs unavailable", func(t *testing.T) {
		fixtureHost(t, map[string]string{"lspci": fixtureLspci})
		pci := readPCI(context.Background(), t.TempDir())
		if !pci.Unavailable || pci.Reason == "" || len(pci.Devices) != 0 {
			t.Fatalf("invented inventory: %+v", pci)
		}
	})
}

func holdHardwareOperationsLock(t *testing.T, dir string) {
	t.Helper()
	managed := filepath.Join(dir, vmhost.JournalDir)
	if err := os.MkdirAll(managed, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(managed, "operations.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
}

func TestHardwareClaimsCancellationPreservesInventory(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		name := "deadline"
		if canceled {
			name = "canceled"
		}
		t.Run(name, func(t *testing.T) {
			root := fixtureHost(t, nil)
			dir := t.TempDir()
			holdHardwareOperationsLock(t, dir)
			hw := readHardware(context.Background(), root)
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
			defer cancel()
			if canceled {
				cancel()
			}
			done := make(chan struct{})
			go func() {
				markAssignedPCI(ctx, &hw.PCI, dir)
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("hardware claims outlived request while operations lock was held")
			}
			if len(hw.PCI.Devices) != 2 || hw.System.Vendor != "Example Systems" {
				t.Fatalf("remaining inventory lost: %+v", hw)
			}
			for _, d := range hw.PCI.Devices {
				if d.AssignedApplicationID != "" || d.AssignedApplicationService != "" {
					t.Fatalf("unavailable claims invented an assignment: %+v", d)
				}
			}
		})
	}
}

func TestStatsHardwareRequestBoundedWhileOperationsLocked(t *testing.T) {
	for _, mode := range []string{"canceled", "deadline", "report-budget"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("PATH", t.TempDir())
			dir := t.TempDir()
			holdHardwareOperationsLock(t, dir)
			ctx := context.Background()
			cancel := func() {}
			if mode != "report-budget" {
				ctx, cancel = context.WithTimeout(ctx, 40*time.Millisecond)
				if mode == "canceled" {
					cancel()
				}
			}
			defer cancel()
			r := httptest.NewRequest(http.MethodGet, "http://host/hardware", nil).WithContext(ctx)
			w := httptest.NewRecorder()
			handler := statsChannelHandler(http.NotFoundHandler(), &Store{dir: dir})
			done := make(chan struct{})
			go func() {
				handler.ServeHTTP(w, r)
				close(done)
			}()
			wait := 2 * time.Second
			if mode == "report-budget" {
				wait = hardwareReportWait + 2*time.Second
			}
			select {
			case <-done:
			case <-time.After(wait):
				t.Fatal("hardware handler outlived its request/report budget")
			}
			var hw protocol.HostHardware
			if err := json.Unmarshal(w.Body.Bytes(), &hw); err != nil || w.Code != http.StatusOK || hw.ObservedAt.IsZero() {
				t.Fatalf("remaining hardware report unavailable: status=%d body=%s error=%v", w.Code, w.Body, err)
			}
		})
	}
}

func TestHardwareClaimsMarkAssignmentsWhenLockAvailable(t *testing.T) {
	dir := t.TempDir()
	managed := filepath.Join(dir, vmhost.JournalDir)
	if err := os.MkdirAll(managed, 0700); err != nil {
		t.Fatal(err)
	}
	p := vmhost.AppHardwareProjection{
		Version: vmhost.AppHardwareVersion{Revision: 1},
		Claims:  []vmhost.AppHardwareClaim{{ApplicationID: "app-example", Service: "worker", Device: protocol.VMDevice{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "1c82"}}},
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	p.Version.Digest = hex.EncodeToString(sum[:])
	b, err = json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managed, "apps-hardware.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	pci := protocol.HardwarePCI{Devices: []protocol.PCIDevice{{Address: "0000:01:00.0"}, {Address: "0000:02:00.0"}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	markAssignedPCI(ctx, &pci, dir)
	if pci.Devices[0].AssignedApplicationID != "app-example" || pci.Devices[0].AssignedApplicationService != "worker" || pci.Devices[1].AssignedApplicationID != "" {
		t.Fatalf("incorrect application assignments: %+v", pci.Devices)
	}
}
