// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func vlanNet(uplink string, tag int) protocol.NetworkRegistration {
	return protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster", HostID: "host", Name: "Servers", Kind: "vlan", Uplink: uplink, VLAN: tag, Source: protocol.GuestBridge(uplink, tag)}
}

func TestVLANShapeAndRendering(t *testing.T) {
	good := vlanNet("nex1", 100)
	if err := protocol.ValidateVLAN(good); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]protocol.NetworkRegistration{
		"tag too high":     vlanNet("nex1", 4095),
		"negative tag":     vlanNet("nex1", -1),
		"long uplink":      vlanNet("enx001122334455", 10),
		"dotted uplink":    vlanNet("nex1.5", 10),
		"wrong source":     {Kind: "vlan", Uplink: "nex1", VLAN: 100, Source: "br0"},
		"path-like uplink": vlanNet("../x", 1),
	} {
		if protocol.ValidateVLAN(bad) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if protocol.GuestBridge("nex0", 4094) != "nex0v4094" || len(protocol.GuestBridge("abcdefghij", 4094)) > 15 {
		t.Fatal("bridge naming must stay within IFNAMSIZ")
	}
	if guestPort(good) != "nex1.100" || guestPort(vlanNet("nex1", 0)) != "nex1" {
		t.Fatal("port derivation")
	}
	text := interfacesFile(good)
	for _, want := range []string{"auto nex1v100\n", "iface nex1v100 inet manual\n", "ip link add link nex1 name nex1.100 type vlan id 100\n", "    bridge_ports nex1.100\n", "    bridge_stp off\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("stanza missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(interfacesFile(vlanNet("nex1", 0)), "type vlan") {
		t.Fatal("untagged bridge must not create a VLAN device")
	}
	installer := "auto lo\niface lo inet loopback\n\niface nex0 inet manual\nauto br0\niface br0 inet dhcp\n    bridge_ports nex0\n\nauto nex1\niface nex1 inet static\n    address 192.0.2.2/24\n\niface nex2 inet manual\n"
	if !hostOwnsUplink(installer, "nex1") || hostOwnsUplink(installer, "nex0") || hostOwnsUplink(installer, "nex2") || hostOwnsUplink(installer, "nex") {
		t.Fatal("host address ownership detection")
	}
	// Domain XML attaches VLAN networks as plain bridges.
	b, err := testDomainXML(protocol.VMCreateSpec{ID: "12345678-1234-4234-8234-123456789012", Name: "g", CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512}, Disks: []protocol.VMDisk{{StorageID: "st-1", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}, NICs: []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}, Boot: protocol.VMBoot{Firmware: "bios"}}, []protocol.NetworkRegistration{good}, []string{"/d"}, "")
	if err != nil || !strings.Contains(string(b), `<interface type="bridge">`) || !strings.Contains(string(b), `<source bridge="nex1v100">`) {
		t.Fatalf("VLAN domain interface: %v\n%s", err, b)
	}
	// The engine rejects mixed or malformed network kinds before touching the host.
	for _, n := range []protocol.NetworkRegistration{{ID: "n", ClusterID: "p", HostID: "h", Kind: "bridge", Source: "br0", VLAN: 5}, {ID: "n", ClusterID: "p", HostID: "h", Kind: "vlan", Uplink: "nex0", VLAN: 5, Source: "other"}} {
		n := n
		if validateManaged(protocol.Command{OperationID: "op", Kind: "network-register", Network: &n}) == nil {
			t.Errorf("accepted %+v", n)
		}
	}
}

func TestEnsureSourceLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "interfaces")
	for _, existing := range []string{"auto lo\niface lo inet loopback\n\nsource /etc/network/interfaces.d/*\n", "source-directory /etc/network/interfaces.d\nauto lo\n"} {
		os.WriteFile(path, []byte(existing), 0644)
		if err := ensureSourceLine(path); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); string(b) != existing {
			t.Fatalf("existing source line must be left alone:\n%s", b)
		}
	}
	os.WriteFile(path, []byte("auto lo\niface lo inet loopback"), 0644)
	if err := ensureSourceLine(path); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "auto lo\niface lo inet loopback\n\n# Nex guest networks\nsource /etc/network/interfaces.d/*\n" {
		t.Fatalf("appended source line:\n%s", b)
	}
}

// TestGuestVLANNetns exercises real bridge creation. Run it inside a disposable network
// namespace with sysfs remounted, for example:
//
//	go test -c -o /tmp/vmhost.test ./internal/vmhost
//	unshare -Urnm sh -c 'mount -t sysfs none /sys && NEX_NETNS_TEST=1 /tmp/vmhost.test -test.run TestGuestVLANNetns -test.v'
func TestGuestVLANNetns(t *testing.T) {
	if os.Getenv("NEX_NETNS_TEST") == "" {
		t.Skip("set NEX_NETNS_TEST=1 inside a disposable network namespace")
	}
	ctx := context.Background()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	ip("link", "add", "d0", "type", "dummy")
	ip("link", "add", "d1", "type", "dummy")
	ip("link", "add", "d2", "type", "dummy")
	ip("addr", "add", "192.0.2.10/24", "dev", "d1")
	ip("link", "add", "other", "type", "bridge")
	ip("link", "add", "link", "d0", "name", "d0.200", "type", "vlan", "id", "200")
	ip("link", "set", "d0.200", "master", "other")
	dir := t.TempDir()
	installer := "# Nex Core\nauto lo\niface lo inet loopback\n\niface d0 inet manual\nauto br0\niface br0 inet dhcp\n    bridge_ports d0\n\niface d2 inet dhcp\n"
	os.WriteFile(filepath.Join(dir, "interfaces"), []byte(installer), 0644)

	n := vlanNet("d0", 100)
	e := &ManagedEngine{stateDir: filepath.Join(dir, "state"), networkDir: dir}
	result, err := e.Execute(ctx, protocol.Command{OperationID: "op-vlan", Kind: "network-register", Network: &n}, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("register VLAN: %v %+v", err, result)
	}
	for _, path := range []string{"/sys/class/net/d0v100/bridge", "/sys/class/net/d0v100/brif/d0.100"} {
		if !exists(path) {
			t.Fatalf("%s missing after registration", path)
		}
	}
	stanza, _ := os.ReadFile(filepath.Join(dir, "interfaces.d", "nex-d0v100"))
	if string(stanza) != interfacesFile(n) {
		t.Fatalf("persisted stanza:\n%s", stanza)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "interfaces")); !strings.Contains(string(b), "source /etc/network/interfaces.d/*") || !strings.HasPrefix(string(b), installer) {
		t.Fatalf("interfaces file must keep installer content and gain the source line:\n%s", b)
	}
	// Applying again is idempotent, and a VM create reverifies the same bridge.
	if err := ensureGuestBridge(ctx, n, dir); err != nil {
		t.Fatal("second apply:", err)
	}
	if err := verifyNetwork(ctx, n); err != nil {
		t.Fatal("verify:", err)
	}
	// Conflicts are refused without touching the existing configuration.
	for name, bad := range map[string]protocol.NetworkRegistration{
		"VLAN owned by host bridge": vlanNet("d0", 200),
		"untagged NIC with address": vlanNet("d1", 0),
		"untagged NIC in ifupdown":  vlanNet("d2", 0),
		"missing uplink":            vlanNet("d9", 10),
		"bridge as uplink":          vlanNet("other", 10),
		"vlan device as uplink":     {Kind: "vlan", Uplink: "d0.200", VLAN: 3, Source: "d0.200v3"},
	} {
		if err := ensureGuestBridge(ctx, bad, dir); err == nil {
			t.Errorf("%s accepted", name)
		} else {
			t.Logf("%s: %v", name, err)
		}
	}
	if master("d0.200") != "other" || exists("/sys/class/net/d1v0") || exists("/sys/class/net/d2v0") {
		t.Fatal("refused registrations must leave host devices alone")
	}
	if info, _ := os.Stat(filepath.Join(dir, "interfaces")); info.Mode().Perm() != 0644 {
		t.Fatalf("interfaces mode changed to %v", info.Mode().Perm())
	}
	// An unused NIC that is up (so it has a link-local IPv6 address) may carry an untagged guest bridge.
	ip("link", "add", "d3", "type", "dummy")
	ip("link", "set", "d3", "up")
	if err := ensureGuestBridge(ctx, vlanNet("d3", 0), dir); err != nil || !exists("/sys/class/net/d3v0/brif/d3") {
		t.Fatal("untagged guest bridge:", err)
	}
	// Removal tears down exactly what registration built, and nothing else.
	ip("link", "add", "d5", "type", "dummy")
	second := vlanNet("d0", 100)
	second.ID, second.Name, second.ClusterID, second.HostID = "net-2", "Second", "cluster", "host"
	if err := ensureGuestBridge(ctx, vlanNet("d5", 100), dir); err != nil {
		t.Fatal("bystander bridge:", err)
	}
	// A bridge with a port Nex did not attach is refused: it could be a live VM's tap.
	ip("link", "add", "extra", "type", "dummy")
	ip("link", "set", "extra", "master", "d0v100")
	if err := removeGuestBridge(ctx, n, dir); err == nil || !strings.Contains(err.Error(), "still has attached interfaces") {
		t.Fatal("bridge with an extra port accepted:", err)
	}
	ip("link", "set", "extra", "nomaster")
	// A second Nex stanza on the same VLAN device keeps that device alive.
	os.WriteFile(filepath.Join(dir, "interfaces.d", "nex-other"), []byte(interfacesFile(second)), 0644)
	if err := removeGuestBridge(ctx, n, dir); err != nil {
		t.Fatal("remove:", err)
	}
	if exists("/sys/class/net/d0v100") || exists(filepath.Join(dir, "interfaces.d", "nex-d0v100")) {
		t.Fatal("bridge or stanza survived removal")
	}
	if !exists("/sys/class/net/d0.100") {
		t.Fatal("VLAN device named by another Nex stanza must survive")
	}
	os.Remove(filepath.Join(dir, "interfaces.d", "nex-other"))
	// Removing again is a no-op, and now nothing keeps the VLAN device.
	if err := removeGuestBridge(ctx, n, dir); err != nil {
		t.Fatal("second removal:", err)
	}
	if exists("/sys/class/net/d0.100") {
		t.Fatal("unused VLAN device survived")
	}
	// A bridge with no Nex stanza is never touched, even when it carries the name Nex
	// would derive for that uplink and VLAN.
	ip("link", "add", "d0v300", "type", "bridge")
	if err := removeGuestBridge(ctx, vlanNet("d0", 300), dir); err == nil || !strings.Contains(err.Error(), "was not created by Nex") {
		t.Fatal("foreign bridge accepted:", err)
	}
	if !exists("/sys/class/net/d0v300") || !exists("/sys/class/net/other") || master("d0.200") != "other" {
		t.Fatal("refused removal disturbed an operator's bridge")
	}
	// The uplink, the bystander guest bridge and the interfaces file are all untouched.
	if !exists("/sys/class/net/d0") {
		t.Fatal("uplink disturbed")
	}
	if !exists("/sys/class/net/d5v100/brif/d5.100") {
		t.Fatal("another host's guest bridge was torn down")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "interfaces")); !strings.HasPrefix(string(b), installer) || !strings.Contains(string(b), "source /etc/network/interfaces.d/*") {
		t.Fatalf("interfaces file changed by removal:\n%s", b)
	}
	// A bond member is refused; the bond itself must be the uplink.
	if out, err := exec.Command("ip", "link", "add", "bond0", "type", "bond").CombinedOutput(); err != nil {
		t.Logf("bonding unavailable in this namespace, member check not exercised: %s", out)
	} else {
		ip("link", "add", "d4", "type", "dummy")
		ip("link", "set", "d4", "master", "bond0")
		if err := ensureGuestBridge(ctx, vlanNet("d4", 10), dir); err == nil || !strings.Contains(err.Error(), "bond") {
			t.Fatal("bond member accepted:", err)
		}
		if err := ensureGuestBridge(ctx, vlanNet("bond0", 10), dir); err != nil || !exists("/sys/class/net/bond0v10/brif/bond0.10") {
			t.Fatal("bond uplink:", err)
		}
	}
}

func TestAppliedFromJournal(t *testing.T) {
	e := &ManagedEngine{stateDir: t.TempDir(), networkDir: t.TempDir()}
	if got, _ := e.Applied(context.Background()); got == nil || len(got.Networks) != 0 {
		t.Fatalf("empty journal must yield an empty state, got %+v", got)
	}
	n := vlanNet("nex0", 15)
	n.OperationID, n.Status = "op-net", "applied"
	repoDir := t.TempDir()
	s := protocol.StorageRegistration{ID: "st-1", ClusterID: "cluster", HostID: "host", Name: "Local", Path: repoDir, OperationID: "op-st", Status: "applied"}
	writeTestISO(t, filepath.Join(repoDir, protocol.NexShareISODir, "debian.iso"), 40000)
	isoID := protocol.MediaIDForFile("st-1", "nex/iso/debian.iso")
	v := protocol.VMCreateSpec{ID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster", HostID: "host", Name: "guest", MediaID: isoID, CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512}, Disks: []protocol.VMDisk{{StorageID: "st-1", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}, NICs: []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}, Boot: protocol.VMBoot{Firmware: "bios"}}
	for _, j := range []managedJournal{
		{Command: protocol.Command{OperationID: "op-st", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "op-st", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "op-net", Kind: "network-register", Network: &n}, Result: protocol.Result{OperationID: "op-net", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "op-vm", Kind: "vm-create", VM: &v}, Result: protocol.Result{OperationID: "op-vm", Status: "succeeded"}},
		{Command: protocol.Command{OperationID: "op-failed", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-2", ClusterID: "cluster", HostID: "host", Kind: "bridge", Source: "br9"}}, Result: protocol.Result{OperationID: "op-failed", Status: "failed"}},
	} {
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := e.Applied(context.Background())
	if len(got.Storage) != 1 || len(got.Networks) != 1 || len(got.Media) != 0 || len(got.VMs) != 1 {
		t.Fatalf("applied state %+v", got)
	}
	if !reflect.DeepEqual(got.Storage[0], protocol.StorageRegistration{ID: "st-1", ClusterID: "cluster", HostID: "host", Name: "Local", Path: repoDir, Generation: 1}) {
		t.Fatalf("storage %+v", got.Storage[0])
	}
	if !reflect.DeepEqual(got.Networks[0], protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster", HostID: "host", Name: "Servers", Kind: "vlan", Source: "nex0v15", Uplink: "nex0", VLAN: 15}) {
		t.Fatalf("network %+v", got.Networks[0])
	}
	if !reflect.DeepEqual(got.VMs[0], v) {
		t.Fatalf("vm %+v", got.VMs[0])
	}
	isos, err := e.AppliedMedia(context.Background())
	if err != nil || len(isos) != 1 || isos[0].ID != isoID || isos[0].File != "nex/iso/debian.iso" {
		t.Fatalf("applied media %+v (%v)", isos, err)
	}
}

// The cluster convergence precheck and the native apply must refuse the same host conditions
// in the same words: they are one function, and this proves that for every condition it
// covers. A divergence here would mean a member that refuses locally with
// a sentence the apply would never have produced, or applies something the check allowed.
func TestCheckNetworkApplyAndTheNativeApplyRefuseAlike(t *testing.T) {
	sys, proc := t.TempDir()+"/", t.TempDir()+"/"
	t.Cleanup(NetworkSysfsRootsForTests(sys, proc))
	mk := func(elem ...string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(elem...), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(from, to string) {
		t.Helper()
		if err := os.Symlink(filepath.Join(sys, to), filepath.Join(sys, from, "master")); err != nil {
			t.Fatal(err)
		}
	}
	// Every uplink below is a separate scratch NIC, so one case never sets up the next.
	mk(sys, "nexa")             // a plain NIC: only its VLAN port is in the way
	mk(sys, "nexb", "bridge")   // a bridge offered as an uplink
	mk(sys, "nexc")             // a bonded NIC
	mk(sys, "bond0", "bonding") //
	link("nexc", "bond0")       //
	mk(sys, "nexd")             // its VLAN port belongs to another bridge
	mk(sys, "nexd.100")         //
	mk(sys, "otherbr")          //
	link("nexd.100", "otherbr") //
	mk(sys, "nexe")             // its guest bridge name is taken by a non-bridge
	mk(sys, protocol.GuestBridge("nexe", 100))
	mk(proc, "nexf") // a VLAN device offered as an uplink
	mk(sys, "nexf")  //
	mk(sys, "nexg")  // valid so far: only the registration itself is wrong
	for _, c := range []struct {
		name string
		n    protocol.NetworkRegistration
		want string
	}{
		{"invalid registration", vlanNet("nexg", 4095), "VLAN"},
		{"missing uplink", vlanNet("nexz", 100), "does not exist on this host"},
		{"bridge as uplink", vlanNet("nexb", 100), "must be a physical NIC or bond"},
		{"VLAN device as uplink", vlanNet("nexf", 100), "must be a physical NIC or bond"},
		{"bond member as uplink", vlanNet("nexc", 100), "is a member of bond bond0"},
		{"VLAN port in use", vlanNet("nexd", 100), "already used by otherbr"},
		{"bridge name is not a bridge", vlanNet("nexe", 100), "is not a bridge"},
	} {
		precheck := CheckNetworkApply(c.n)
		apply := ensureGuestBridge(context.Background(), c.n, t.TempDir())
		switch {
		case precheck == nil || apply == nil:
			t.Fatalf("%s: precheck = %v, native apply = %v", c.name, precheck, apply)
		case precheck.Error() != apply.Error():
			t.Fatalf("%s: precheck %q and native apply %q disagree", c.name, precheck, apply)
		case !strings.Contains(precheck.Error(), c.want):
			t.Fatalf("%s: refusal = %q, want it to name %q", c.name, precheck, c.want)
		}
	}
	// The check never approves an apply on its own: a registration it passes is still
	// subject to everything only the native apply can see.
	mk(sys, "nexa.100")
	if err := CheckNetworkApply(vlanNet("nexa", 100)); err != nil {
		t.Fatalf("a registration with nothing in its way was refused: %v", err)
	}
}

func TestVLANMTU(t *testing.T) {
	n := vlanNet("nex1", 100)
	n.MTU = 9000
	if err := protocol.ValidateVLAN(n); err != nil {
		t.Fatalf("valid MTU 9000 rejected: %v", err)
	}
	for _, badMTU := range []int{-1, 576, 1279, 9217} {
		bad := n
		bad.MTU = badMTU
		if protocol.ValidateVLAN(bad) == nil {
			t.Errorf("invalid MTU %d accepted", badMTU)
		}
	}
	text := interfacesFile(n)
	for _, want := range []string{
		"    pre-up ip link set dev nex1.100 mtu 9000\n",
		"    mtu 9000\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("stanza missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "ethtool") {
		t.Errorf("stanza must not invoke ethtool:\n%s", text)
	}
	// Untagged VLAN 0 sets MTU on the guest bridge without modifying the physical uplink.
	untagged := vlanNet("nex1", 0)
	untagged.MTU = 1450
	untaggedText := interfacesFile(untagged)
	if !strings.Contains(untaggedText, "    mtu 1450\n") {
		t.Errorf("untagged stanza missing bridge MTU:\n%s", untaggedText)
	}
	if strings.Contains(untaggedText, "ip link set dev nex1 mtu") || strings.Contains(untaggedText, "ethtool") {
		t.Errorf("untagged stanza must not modify physical uplink or invoke ethtool:\n%s", untaggedText)
	}

	// Sysfs uplink MTU check refuses an MTU larger than the host uplink's MTU.
	sys, proc := t.TempDir()+"/", t.TempDir()+"/"
	t.Cleanup(NetworkSysfsRootsForTests(sys, proc))
	if err := os.MkdirAll(filepath.Join(sys, "nex1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "nex1", "mtu"), []byte("1500\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckNetworkApply(n); err == nil || !strings.Contains(err.Error(), "exceeds uplink nex1 MTU 1500") {
		t.Fatalf("MTU exceeding uplink MTU should be refused, got: %v", err)
	}
	n.MTU = 1500
	if err := CheckNetworkApply(n); err != nil {
		t.Fatalf("MTU equal to uplink MTU should pass: %v", err)
	}
}

func TestApplyGuestBridgeMTULiveAndRollback(t *testing.T) {
	sys, proc := t.TempDir()+"/", t.TempDir()+"/"
	t.Cleanup(NetworkSysfsRootsForTests(sys, proc))
	for _, dir := range []string{"nex1", "nex1.100", "nex1v100/brif/nex1.100"} {
		if err := os.MkdirAll(filepath.Join(sys, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(sys, "nex1", "mtu"), []byte("9000\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sys, "nex1.100", "mtu"), []byte("1500\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sys, "nex1v100", "mtu"), []byte("1500\n"), 0o644)

	prevRun := runNetworkCmd
	t.Cleanup(func() { runNetworkCmd = prevRun })

	// A live MTU change must preserve checksum offload on the VLAN and bridge.
	var calls []string
	runNetworkCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	n := vlanNet("nex1", 100)
	n.MTU = 9000
	if err := applyGuestBridgeMTU(context.Background(), n); err != nil {
		t.Fatalf("live MTU apply failed: %v", err)
	}
	for _, want := range []string{
		"ip link set dev nex1.100 mtu 9000",
		"ip link set dev nex1v100 mtu 9000",
	} {
		if !strings.Contains(strings.Join(calls, "\n"), want) {
			t.Errorf("missing command %q in %v", want, calls)
		}
	}
	if strings.Contains(strings.Join(calls, "\n"), "ethtool") {
		t.Errorf("must not invoke ethtool: %v", calls)
	}

	// Zero inherits the uplink's current MTU (9000 here).
	calls = nil
	n.MTU = 0
	if err := applyGuestBridgeMTU(context.Background(), n); err != nil {
		t.Fatalf("reset MTU 0 failed: %v", err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "ip link set dev nex1v100 mtu 9000") {
		t.Fatalf("MTU 0 should inherit uplink MTU 9000, got %v", calls)
	}

	// If the bridge update fails, restore the VLAN's original MTU.
	calls = nil
	runNetworkCmd = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		calls = append(calls, cmd)
		if strings.Contains(cmd, "nex1v100 mtu 4000") {
			return nil, os.ErrPermission
		}
		return nil, nil
	}
	n.MTU = 4000
	err := applyGuestBridgeMTU(context.Background(), n)
	if err == nil || !strings.Contains(err.Error(), "set MTU 4000 on nex1v100") {
		t.Fatalf("expected bridge MTU failure, got %v", err)
	}
	if !strings.Contains(strings.Join(calls, "\n"), "ip link set dev nex1.100 mtu 1500") {
		t.Fatalf("expected live port MTU rollback on failure, got %v", calls)
	}

	if err := verifyGuestBridge(n); err == nil || !strings.Contains(err.Error(), "MTU is 1500, expected 4000") {
		t.Fatalf("verifyGuestBridge should catch MTU mismatch, got %v", err)
	}
}

func checksumDomain(t *testing.T, disabled bool, cpus int) []byte {
	t.Helper()
	v := managedTestVM()
	v.CPU.Count = cpus
	v.NICs[0].DisableRXChecksumOffload = disabled
	b, err := testDomainXML(v, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br0"}}, []string{"/vm/disk.qcow2"}, "/iso/install.iso")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNICChecksumXMLAndPreservedQueues(t *testing.T) {
	for _, cpus := range []int{1, 8} {
		for _, disabled := range []bool{false, true} {
			raw := checksumDomain(t, disabled, cpus)
			if strings.Contains(string(raw), "<host ") || strings.Contains(string(raw), `<driver csum=`) {
				t.Fatalf("host policy changed: %s", raw)
			}
			if strings.Contains(string(raw), `<guest csum="off" tso4="off" tso6="off" ecn="off" ufo="off">`) != disabled {
				t.Fatalf("guest policy missing: %s", raw)
			}
			var got managedDomain
			if err := xml.Unmarshal(raw, &got); err != nil {
				t.Fatal(err)
			}
			if nicQueues(got.Devices.Interfaces[0]) != min(cpus, 4) {
				t.Fatal("multiqueue changed")
			}
			next := checksumDomain(t, !disabled, cpus)
			preserved, err := preserveLiveTuning(next, got)
			if err != nil {
				t.Fatal(err)
			}
			var want managedDomain
			if err := xml.Unmarshal(preserved, &want); err != nil {
				t.Fatal(err)
			}
			if sameNICGuest(got.Devices.Interfaces[0], want.Devices.Interfaces[0]) {
				t.Fatal("old Driver overwrote requested guest policy")
			}
			if nicQueues(want.Devices.Interfaces[0]) != min(cpus, 4) {
				t.Fatal("preservation lost queues")
			}
			if err := validateManagedDefinition(raw, preserved); err == nil {
				t.Fatal("persistent comparison accepted changed guest offload")
			}
			if err := validateManagedLiveDevices(raw, preserved); err == nil {
				t.Fatal("live comparison accepted changed guest offload")
			}
		}
	}
	defaultNIC := managedNIC{}
	explicit := managedNIC{Driver: &managedNICDriver{Guest: &managedNICGuest{Checksum: "on", TSO4: "on", TSO6: "on", ECN: "on", UFO: "on"}}}
	if !sameNICGuest(defaultNIC, explicit) {
		t.Fatal("explicit defaults are not backwards compatible")
	}
}

func TestNICChecksumCoreFreshRunningRefusal(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		cur := managedTestVM()
		cur.NICs[0].DisableRXChecksumOffload = disabled
		next := cur
		next.Revision++
		next.NICs = append([]protocol.VMNIC(nil), cur.NICs...)
		next.NICs[0].DisableRXChecksumOffload = !disabled
		fakeCommand(t, "virsh", `if [ "$3" = domstate ]; then echo running; else exit 97; fi`)
		e := managedTestEngine(t.TempDir())
		j := managedJournal{Command: protocol.Command{OperationID: "checksum-update", Kind: "vm-update", VM: &next}}
		js := []managedJournal{{Command: protocol.Command{OperationID: "checksum-create", Kind: "vm-create", VM: &cur}, Result: protocol.Result{Status: "succeeded"}}}
		if err := e.update(context.Background(), &j, js); err == nil || !strings.Contains(err.Error(), "stop the VM first") {
			t.Fatalf("fresh running state: %v", err)
		}
		if !updateKeepsGuestTiming(cur, next) {
			t.Fatal("checksum-only edit resets runtime defaults")
		}
		if len(j.Domain) != 0 {
			t.Fatal("running refusal generated a target definition")
		}
	}
}

func TestNICChecksumJournalReplayAndAdoption(t *testing.T) {
	v := managedTestVM()
	v.NICs[0].DisableRXChecksumOffload = true
	cmd := protocol.Command{OperationID: "checksum-create", Kind: "vm-create", VM: &v}
	e := managedTestEngine(t.TempDir())
	if err := e.save(managedJournal{Command: cmd, Result: protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	restarted := managedTestEngine(e.stateDir)
	saved, ok := restarted.JournaledCommand(cmd.OperationID)
	if !ok || saved.VM == nil || !saved.VM.NICs[0].DisableRXChecksumOffload {
		t.Fatal("restart lost policy")
	}
	result, err := restarted.Execute(context.Background(), cmd, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("exact retry: %+v %v", result, err)
	}
	js, err := restarted.journals()
	if err != nil {
		t.Fatal(err)
	}
	adopted, err := managedVM(js, v.ID)
	if err != nil || !adopted.NICs[0].DisableRXChecksumOffload {
		t.Fatalf("adoption lost policy: %+v %v", adopted, err)
	}
}

func TestUntaggedEnslavedUplinkPrecheckMatchesNativeRefusal(t *testing.T) {
	sys := t.TempDir() + "/"
	t.Cleanup(NetworkSysfsRootsForTests(sys, t.TempDir()+"/"))
	if err := os.MkdirAll(sys+"nexqa", 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sys, "nexqa", "master")
	if err := os.Symlink(sys+"otherbr", link); err != nil {
		t.Fatal(err)
	}
	networkDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(networkDir, "interfaces"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	n := vlanNet("nexqa", 0)
	want := "uplink nexqa already belongs to otherbr; choose a VLAN ID or register that bridge"
	for name, err := range map[string]error{"precheck": CheckNetworkApply(n), "native": ensureGuestBridge(context.Background(), n, networkDir)} {
		if err == nil || err.Error() != want {
			t.Fatalf("%s = %v, want %q", name, err, want)
		}
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := CheckNetworkApply(n); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sys+n.Source, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckNetworkApply(n); err != nil {
		t.Fatalf("own bridge refused: %v", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sys+"otherbr", link); err != nil {
		t.Fatal(err)
	}
	if err := CheckNetworkApply(vlanNet("nexqa", 100)); err != nil {
		t.Fatalf("tagged uplink refused: %v", err)
	}
}
