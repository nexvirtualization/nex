// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Filesystem simulation: no mknod, host devices or hardware are accessed. Stat facts
// are injected because an unprivileged test cannot create root-owned character nodes.
type appTestInfo struct {
	os.FileInfo
	mode   os.FileMode
	native syscall.Stat_t
}

func (i appTestInfo) Mode() os.FileMode { return i.mode }
func (i appTestInfo) Sys() any          { return &i.native }
func appFixture(t *testing.T) (*pciFixture, protocol.VMDevice, func(string) (os.FileInfo, error)) {
	t.Helper()
	f := newPCIFixture(t)
	if err := os.Chmod(f.root, 0700); err != nil {
		t.Fatal(err)
	}
	a := "0000:01:00.0"
	real := "sys/devices/pci0000:00/" + a
	f.write(real+"/vendor", "0x1234")
	f.write(real+"/device", "0x5678")
	f.write(real+"/class", "0x030000")
	f.link("../../../devices/pci0000:00/"+a, "sys/bus/pci/devices/"+a)
	f.write("sys/bus/pci/drivers/native/uevent", "")
	f.link("../../../bus/pci/drivers/native", real+"/driver")
	f.write(real+"/drm/renderD128/dev", "226:128")
	f.link("../../devices/pci0000:00/"+a+"/drm/renderD128", "sys/class/drm/renderD128")
	f.link("../../devices/pci0000:00/"+a+"/drm/renderD128", "sys/dev/char/226:128")
	f.write("dev/dri/renderD128", "")
	stat := func(path string) (os.FileInfo, error) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		s := *info.Sys().(*syscall.Stat_t)
		s.Uid = 0
		mode := info.Mode()
		if path == filepath.Join(f.root, "dev/dri/renderD128") && info.Mode().IsRegular() {
			mode = os.ModeDevice | os.ModeCharDevice | 0660
			s.Rdev = 226<<8 | 128
			s.Gid = 44
		}
		return appTestInfo{info, mode, s}, nil
	}
	return f, protocol.VMDevice{Address: a, VendorID: "1234", DeviceID: "5678"}, stat
}
func TestAppHardwareNativeRenderWithoutVMBundle(t *testing.T) {
	f, d, stat := appFixture(t)
	nodes, err := resolveAppPCIDevice(f.root, d, stat)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Path != "/dev/dri/renderD128" || nodes[0].Major != 226 || nodes[0].Minor != 128 || nodes[0].GID != 44 || nodes[0].Driver != "native" {
		t.Fatalf("nodes %+v", nodes)
	}
	if f.find(d.Address).Assignable {
		t.Fatal("fixture unexpectedly VM assignable without IOMMU")
	}
}
func TestAppHardwareRejectsUnsafeInterfaces(t *testing.T) {
	for _, kind := range []string{"vfio", "unbound", "identity", "missing", "regular", "major", "minor", "node-symlink", "parent-symlink", "ancestry", "char-ancestry", "untrusted", "writable-sysfs", "critical", "unsupported"} {
		t.Run(kind, func(t *testing.T) {
			f, d, stat := appFixture(t)
			dir := "sys/devices/pci0000:00/" + d.Address
			node := filepath.Join(f.root, "dev/dri/renderD128")
			switch kind {
			case "vfio":
				os.Remove(filepath.Join(f.root, dir, "driver"))
				f.write("sys/bus/pci/drivers/vfio-pci/uevent", "")
				f.link("../../../bus/pci/drivers/vfio-pci", dir+"/driver")
			case "unbound":
				os.Remove(filepath.Join(f.root, dir, "driver"))
			case "identity":
				d.DeviceID = "9999"
			case "missing":
				os.Remove(node)
			case "node-symlink":
				os.Remove(node)
				f.link("other", "dev/dri/renderD128")
			case "parent-symlink":
				os.Rename(filepath.Join(f.root, "dev/dri"), filepath.Join(f.root, "dev/other"))
				f.link("other", "dev/dri")
			case "ancestry":
				os.Remove(filepath.Join(f.root, "sys/class/drm/renderD128"))
				f.link("../../bus/pci/drivers/native", "sys/class/drm/renderD128")
			case "char-ancestry":
				os.Remove(filepath.Join(f.root, "sys/dev/char/226:128"))
				f.link("../../bus/pci/drivers/native", "sys/dev/char/226:128")
			case "writable-sysfs":
				os.Chmod(filepath.Join(f.root, dir, "vendor"), 0666)
			case "critical":
				f.write(dir+"/class", "0x060000")
			case "unsupported":
				f.write(dir+"/class", "0x040300")
			}
			wrapped := func(path string) (os.FileInfo, error) {
				info, err := stat(path)
				if err != nil {
					return nil, err
				}
				v := info.(appTestInfo)
				if path == node {
					switch kind {
					case "regular":
						v.mode = 0600
					case "major":
						v.native.Rdev = 1<<8 | 128
					case "minor":
						v.native.Rdev = 226<<8 | 129
					case "untrusted":
						v.native.Uid = 1000
					}
				}
				return v, nil
			}
			if nodes, err := resolveAppPCIDevice(f.root, d, wrapped); err == nil {
				t.Fatalf("unsafe interface accepted: %+v", nodes)
			}
		})
	}
}
func saveAppTestClaims(t *testing.T, dir string, claims []AppHardwareClaim) AppHardwareProjection {
	t.Helper()
	p := AppHardwareProjection{Version: AppHardwareVersion{Revision: 1}, Claims: claims}
	p.Version.Digest = appHardwareDigest(p)
	b, _ := json.Marshal(p)
	if err := atomicWrite(filepath.Join(dir, "apps-hardware.json"), b); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestAppHardwareClaimsRetainAndReleaseCAS(t *testing.T) {
	dir := t.TempDir()
	e := NewManaged(dir)
	ctx := context.Background()
	c := AppHardwareClaim{ApplicationID: "app", Service: "service", Device: protocol.VMDevice{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "5678"}}
	old := saveAppTestClaims(t, dir, []AppHardwareClaim{c})
	p, err := e.InstallAppHardwareClaims(ctx, t.TempDir(), old.Version, 2, nil, nil)
	if err != nil || len(p.Claims) != 1 {
		t.Fatalf("retention %+v %v", p, err)
	}
	if _, err = e.InstallAppHardwareClaims(ctx, "", old.Version, 3, nil, []AppHardwareClaim{c}); err == nil {
		t.Fatal("stale version accepted")
	}
	p, err = e.InstallAppHardwareClaims(ctx, "", p.Version, 3, nil, []AppHardwareClaim{c})
	if err != nil || len(p.Claims) != 0 {
		t.Fatalf("release %+v %v", p, err)
	}
	if _, err = e.journals(); err != nil {
		t.Fatalf("claim file treated as VM journal: %v", err)
	}
	if _, bad := e.readable(); len(bad) != 0 {
		t.Fatal(bad)
	}
}
func TestAppHardwareStoppedPendingVMConflictsSymmetric(t *testing.T) {
	f := newPCIFixture(t)
	f.gpuPair(14)
	d := protocol.VMDevice{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "1c82"}
	c := AppHardwareClaim{ApplicationID: "app", Service: "service", Device: d}
	vm := protocol.VMCreateSpec{ID: "vm", Name: "stopped", Revision: 1, Devices: []protocol.VMDevice{d}}
	for _, status := range []string{"succeeded", "pending", "uncertain"} {
		js := []managedJournal{{Command: protocol.Command{Kind: "vm-create", VM: &vm}, Result: protocol.Result{Status: status}}}
		if err := checkAppClaimVMs(f.root, c, js, nil); err == nil {
			t.Fatalf("accepted %s VM reservation", status)
		}
	}
	// A pending edit removing PCI cannot release the last settled reservation.
	next := vm
	next.Revision = 2
	next.Devices = nil
	js := []managedJournal{{Command: protocol.Command{Kind: "vm-create", VM: &vm}, Result: protocol.Result{Status: "succeeded"}}, {Command: protocol.Command{Kind: "vm-update", VM: &next}, Result: protocol.Result{Status: "pending"}}}
	if err := checkAppClaimVMs(f.root, c, js, nil); err == nil {
		t.Fatal("pending edit released settled reservation")
	}
	dir := t.TempDir()
	saveAppTestClaims(t, dir, []AppHardwareClaim{c})
	oldRoot := managedPCIRoot
	managedPCIRoot = f.root
	t.Cleanup(func() { managedPCIRoot = oldRoot })
	sibling := vm
	sibling.Devices = []protocol.VMDevice{{Address: "0000:01:00.1", VendorID: "10de", DeviceID: "0fb9"}}
	if err := checkVMDevices(sibling, nil, dir); err == nil || !strings.Contains(err.Error(), "application") {
		t.Fatalf("VM sibling conflict: %v", err)
	}
}
func TestAppHardwareClaimSafetyAndRuntimeFence(t *testing.T) {
	dir := t.TempDir()
	e := NewManaged(dir)
	ctx := context.Background()
	vm := protocol.VMCreateSpec{Devices: []protocol.VMDevice{{Address: "0000:01:00.0"}}}
	if err := checkVMAppClaims(dir, "", vm); err != nil {
		t.Fatal("baseline absence changed", err)
	}
	p := saveAppTestClaims(t, dir, nil)
	err := e.WithAppHardwareClaims(ctx, p.Version, func(AppHardwareProjection) error {
		blocked, cancel := context.WithTimeout(ctx, 70*time.Millisecond)
		defer cancel()
		if _, err := e.InstallAppHardwareClaims(blocked, "", p.Version, 2, nil, nil); err == nil {
			t.Fatal("runtime creation was not fenced")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "apps-hardware.json"), []byte("{"), 0600)
	if err := checkVMAppClaims(dir, "", vm); err == nil {
		t.Fatal("corrupt claims accepted")
	}
	os.Remove(filepath.Join(dir, "apps-hardware.json"))
	os.WriteFile(filepath.Join(dir, "apps-hardware.active"), []byte("1"), 0600)
	if err := checkVMAppClaims(dir, "", vm); err == nil {
		t.Fatal("missing activated claims accepted")
	}
	vm.Devices = nil
	if err := checkVMAppClaims(dir, "", vm); err != nil {
		t.Fatal("non-PCI VM blocked", err)
	}
}

func TestAppHardwareRuntimeRecordsAreNotVMJournals(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"apps-runtime.json", "apps-runtime-containers.json", "apps-runtime-releasing.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	e := NewManaged(dir)
	if _, err := e.journals(); err != nil {
		t.Fatal("runtime state blocked VM admission:", err)
	}
	if _, bad := e.readable(); len(bad) != 0 {
		t.Fatal("runtime state reported as corrupt VM journals:", bad)
	}
	if _, err := e.InstallAppHardwareClaims(context.Background(), "", AppHardwareVersion{}, 1, nil, nil); err != nil {
		t.Fatal("runtime state blocked first hardware activation:", err)
	}
}

func TestAppHardwareInstallReservesBeforeRuntime(t *testing.T) {
	f, d, stat := appFixture(t)
	e := NewManaged(t.TempDir())
	c := AppHardwareClaim{ApplicationID: "app", Service: "worker", Device: d}
	resolve := func(root string, c AppHardwareClaim) ([]AppCharDevice, error) {
		return resolveAppPCIDevice(root, c.Device, stat)
	}
	p, err := e.installAppHardwareClaims(context.Background(), f.root, AppHardwareVersion{}, 1, []AppHardwareClaim{c}, nil, resolve)
	if err != nil || len(p.Claims) != 1 {
		t.Fatalf("install %+v %v", p, err)
	}
	got, err := e.AppHardwareClaims(context.Background())
	if err != nil || got.Version != p.Version {
		t.Fatalf("durable projection %+v %v", got, err)
	}
	if err := checkVMAppClaims(e.stateDir, f.root, protocol.VMCreateSpec{Devices: []protocol.VMDevice{d}}); err == nil {
		t.Fatal("committed destination unreserved")
	}
	// Loss of the node cannot turn a retry into release or alter durable ownership.
	os.Remove(filepath.Join(f.root, "dev/dri/renderD128"))
	if _, err = e.installAppHardwareClaims(context.Background(), f.root, p.Version, 2, []AppHardwareClaim{c}, nil, resolve); err == nil {
		t.Fatal("missing node admitted")
	}
	got, err = e.AppHardwareClaims(context.Background())
	if err != nil || got.Version != p.Version {
		t.Fatalf("failed update mutated claims %+v %v", got, err)
	}
	// Exact service ownership cannot be overwritten without confirmed prior removal.
	replacement := c
	replacement.Service = "other"
	if _, err = e.installAppHardwareClaims(context.Background(), f.root, p.Version, 2, []AppHardwareClaim{replacement}, nil, resolve); err == nil {
		t.Fatal("claim stolen")
	}
}

func TestAppHardwarePowerFailsClosedAfterActivation(t *testing.T) {
	e := NewManaged(t.TempDir())
	os.WriteFile(filepath.Join(e.stateDir, "apps-hardware.active"), []byte("1"), 0600)
	spec := protocol.VMCreateSpec{Devices: []protocol.VMDevice{{Address: "0000:01:00.0"}}}
	// The admission error must occur before any native command or device access.
	err := e.powerVM(context.Background(), protocol.VMPowerRequest{Action: "start"}, &spec)
	if err == nil || !strings.Contains(err.Error(), "missing after activation") {
		t.Fatalf("unsafe start %v", err)
	}
}

func TestAppHardwareMalformedClaimsFailClosed(t *testing.T) {
	for _, kind := range []string{"digest", "version", "unknown", "trailing", "permissions", "symlink", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			c := AppHardwareClaim{ApplicationID: "app", Service: "service", Device: protocol.VMDevice{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "5678"}}
			p := saveAppTestClaims(t, dir, []AppHardwareClaim{c})
			path := filepath.Join(dir, "apps-hardware.json")
			switch kind {
			case "digest":
				p.Version.Digest = "incorrect"
			case "version":
				p.Version.Revision = 0
				p.Version.Digest = appHardwareDigest(p)
			case "duplicate":
				p.Claims = append(p.Claims, c)
				p.Version.Digest = appHardwareDigest(p)
			}
			b, _ := json.Marshal(p)
			if kind == "unknown" {
				b = append(b[:len(b)-1], []byte(",\"unknown\":true}")...)
			}
			if kind == "trailing" {
				b = append(b, []byte(" {}")...)
			}
			os.WriteFile(path, b, 0600)
			if kind == "permissions" {
				os.Chmod(path, 0644)
			}
			if kind == "symlink" {
				os.Rename(path, path+".other")
				os.Symlink("apps-hardware.json.other", path)
			}
			if _, err := readAppHardwareClaims(dir); err == nil {
				t.Fatal("unsafe claim file accepted")
			}
		})
	}
}

func TestAppHardwareConflictGraph(t *testing.T) {
	f := newPCIFixture(t)
	f.device("0000:01:00.0", "0300", "1111", 1)
	f.device("0000:02:00.0", "0300", "2222", 2)
	if appPCIConflict(f.root, "0000:01:00.0", "0000:02:00.0") {
		t.Fatal("unrelated isolation groups conflict")
	}
	if !appPCIConflict(f.root, "0000:01:00.0", "0000:03:00.0") {
		t.Fatal("missing topology accepted")
	}
	// A bridge/controller cannot be given away while its child has a native claim.
	f.write("sys/devices/pci0000:00/0000:04:00.0/0000:05:00.0/class", "0x030000")
	f.link("../../../devices/pci0000:00/0000:04:00.0", "sys/bus/pci/devices/0000:04:00.0")
	f.link("../../../devices/pci0000:00/0000:04:00.0/0000:05:00.0", "sys/bus/pci/devices/0000:05:00.0")
	if !appPCIConflict(f.root, "0000:04:00.0", "0000:05:00.0") {
		t.Fatal("controller/descendant conflict missed")
	}
}

func TestAppHardwarePreflightRetainsVMReservations(t *testing.T) {
	for _, scenario := range []string{"stopped", "pending", "uncertain", "pending removal", "sibling"} {
		t.Run(scenario, func(t *testing.T) {
			f := newPCIFixture(t)
			f.gpuPair(14)
			d := protocol.VMDevice{Address: "0000:01:00.0", VendorID: "10de", DeviceID: "1c82"}
			claim := AppHardwareClaim{ApplicationID: "app", Service: "web", Device: d}
			vm := managedTestVM()
			vm.Devices = []protocol.VMDevice{d}
			j := managedJournal{Command: protocol.Command{OperationID: "create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}}
			switch scenario {
			case "pending":
				j.Result.Status = "pending"
			case "uncertain":
				j.Result.Status = "needs_attention"
			case "sibling":
				claim.Device.Address = "0000:01:00.1"
			}
			dir := t.TempDir()
			raw, _ := json.Marshal(j)
			if err := atomicWrite(filepath.Join(dir, "create.json"), raw); err != nil {
				t.Fatal(err)
			}
			if scenario == "pending removal" {
				next := vm
				next.Devices = nil
				next.Revision++
				j.Command = protocol.Command{OperationID: "update", Kind: "vm-update", VM: &next}
				j.Result.OperationID = "update"
				j.Result.Status = "pending"
				raw, _ = json.Marshal(j)
				if err := atomicWrite(filepath.Join(dir, "update.json"), raw); err != nil {
					t.Fatal(err)
				}
			}
			e := NewManaged(dir)
			for range 2 {
				if err := e.CheckAppHardwareClaims(context.Background(), f.root, []AppHardwareClaim{claim}); err == nil || !strings.Contains(err.Error(), "reserved VM") {
					t.Fatalf("preflight lost %s reservation: %v", scenario, err)
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "apps-hardware.json")); !os.IsNotExist(err) {
				t.Fatalf("preflight installed claims: %v", err)
			}
		})
	}
}

func TestAppHardwarePreflightUsesAdmissionLock(t *testing.T) {
	e := NewManaged(t.TempDir())
	ctx := context.Background()
	p := saveAppTestClaims(t, e.stateDir, nil)
	if err := e.WithAppHardwareClaims(ctx, p.Version, func(AppHardwareProjection) error {
		blocked, cancel := context.WithTimeout(ctx, 70*time.Millisecond)
		defer cancel()
		if err := e.CheckAppHardwareClaims(blocked, "", nil); err == nil {
			t.Fatal("preflight bypassed admission lock")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.CheckAppHardwareClaims(ctx, "", nil); err != nil {
		t.Fatal("retry after lock release:", err)
	}
}

// appUSBFixture is the VM USB fixture with its usbfs node and root-owned trust facts.
func appUSBFixture(t *testing.T) (string, protocol.VMUSBDevice, func(string) (os.FileInfo, error)) {
	t.Helper()
	root, dir, assignment := usbFixture(t)
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	usbFixtureWrite(t, dir, "dev", "189:6")
	if err := os.MkdirAll(filepath.Join(root, "sys/dev/char"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(root, "sys/dev/char/189:6")); err != nil {
		t.Fatal(err)
	}
	usbFixtureWrite(t, filepath.Join(root, "dev/bus/usb/001"), "007", "")
	node := filepath.Join(root, "dev/bus/usb/001/007")
	stat := func(path string) (os.FileInfo, error) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		s := *info.Sys().(*syscall.Stat_t)
		s.Uid = 0
		mode := info.Mode()
		if path == node && mode.IsRegular() {
			mode = os.ModeDevice | os.ModeCharDevice | 0664
			s.Rdev = 189<<8 | 6
		}
		return appTestInfo{info, mode, s}, nil
	}
	return root, assignment, stat
}

func TestAppUSBResolvesExactUsbfsNode(t *testing.T) {
	root, assignment, stat := appUSBFixture(t)
	got, err := resolveAppUSBDevice(root, assignment, stat)
	if err != nil || got.Path != "/dev/bus/usb/001/007" || got.Major != 189 || got.Minor != 6 || got.Driver != "usb" || got.PCIAddress != "" {
		t.Fatalf("resolve %+v %v", got, err)
	}
	port := protocol.VMUSBDevice{ID: "port", Name: "Port", Port: &protocol.USBPortSelector{Controller: "0000:00:14.0", VendorID: "8086", DeviceID: "1234", RootHub: "usb2:00", Ports: "2"}}
	if got, err := resolveAppUSBDevice(root, port, stat); err != nil || got.Minor != 6 {
		t.Fatalf("port selector %+v %v", got, err)
	}
	missing := assignment
	missing.Device = &protocol.USBDeviceSelector{VendorID: "1234", ProductID: "ffff"}
	if _, err := resolveAppUSBDevice(root, missing, stat); err == nil {
		t.Fatal("missing device resolved")
	}
}

func TestAppUSBRejectsMismatchedIdentity(t *testing.T) {
	for name, change := range map[string]func(root string){
		"minor": func(root string) {
			os.WriteFile(filepath.Join(root, "sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/dev"), []byte("189:9"), 0600)
		},
		"major": func(root string) {
			os.WriteFile(filepath.Join(root, "sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/dev"), []byte("226:6"), 0600)
		},
		"node":     func(root string) { os.Remove(filepath.Join(root, "dev/bus/usb/001/007")) },
		"ancestry": func(root string) { os.Remove(filepath.Join(root, "sys/dev/char/189:6")) },
		"host-use": func(root string) {
			os.WriteFile(filepath.Join(root, "sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/authorized"), []byte("0"), 0600)
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, assignment, stat := appUSBFixture(t)
			change(root)
			if _, err := resolveAppUSBDevice(root, assignment, stat); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestAppUSBClaimsConflictWithVMsAndOtherServices(t *testing.T) {
	root, assignment, _ := appUSBFixture(t)
	c := AppHardwareClaim{ApplicationID: "app", Service: "radio", USB: NewAppUSBClaim(assignment)}
	if err := validAppClaims([]AppHardwareClaim{c}); err != nil {
		t.Fatal(err)
	}
	if c.USB.Assignment().Device == nil || c.USB.Assignment().Port != nil {
		t.Fatalf("assignment %+v", c.USB.Assignment())
	}
	usb, err := observeUSB(root)
	if err != nil {
		t.Fatal(err)
	}
	// A VM holding the device by port, and one holding its controller, both conflict.
	byPort := protocol.VMCreateSpec{ID: "vm", Revision: 1, USBDevices: []protocol.VMUSBDevice{{ID: "p", Name: "Port", Port: &usb[0].Port}}}
	controller := protocol.VMCreateSpec{ID: "vm2", Revision: 1, Devices: []protocol.VMDevice{{Address: "0000:00:14.0", VendorID: "8086", DeviceID: "1234"}}}
	for _, vm := range []protocol.VMCreateSpec{byPort, controller} {
		js := []managedJournal{{Command: protocol.Command{Kind: "vm-create", VM: &vm}, Result: protocol.Result{Status: "succeeded"}}}
		if err := checkAppClaimVMs(root, c, js, usb); err == nil {
			t.Fatalf("app claim accepted beside VM %s", vm.ID)
		}
	}
	other := c
	other.Service = "other"
	if err := checkAppClaims(root, []AppHardwareClaim{other}, []AppHardwareClaim{c, other}, nil); err == nil {
		t.Fatal("two services claimed one USB device")
	}
	dir := t.TempDir()
	saveAppTestClaims(t, dir, []AppHardwareClaim{c})
	if err := checkVMAppClaims(dir, root, byPort); err == nil || !strings.Contains(err.Error(), "application app") {
		t.Fatalf("VM admitted beside application USB claim: %v", err)
	}
	// A PCI-only claim keeps its earlier encoding, so retained claim digests stay valid.
	b, _ := json.Marshal(AppHardwareClaim{ApplicationID: "app", Service: "s", Device: protocol.VMDevice{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "5678"}})
	if strings.Contains(string(b), "usb") {
		t.Fatalf("PCI claim encoding changed: %s", b)
	}
}
