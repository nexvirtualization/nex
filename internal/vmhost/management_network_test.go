// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// fakeBootID and fakeUptime are the injected kernel boot identity: the rollback triggers read
// them instead of the wall clock, so a test can reboot the host, drift its RTC or spend its
// window without touching time.Now.
var (
	fakeBootID string
	fakeUptime time.Duration
)

func TestObservedManagementGateway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "route")
	routes := "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
		"eth0 00000000 010200C0 0003 0 0 100 00000000 0 0 0\n" +
		"br0 00000000 020200C0 0003 0 0 100 00000080 0 0 0\n" +
		"br0 00000000 010200C0 0001 0 0 100 00000000 0 0 0\n" +
		"br0 00000000 010200C0 0003 0 0 100 00000000 0 0 0\n"
	if err := os.WriteFile(path, []byte(routes), 0600); err != nil {
		t.Fatal(err)
	}
	if got := observedManagementGateway(path); got != "192.0.2.1" {
		t.Fatalf("gateway = %q", got)
	}
	if got := observedManagementGateway(path + "-missing"); got != "" {
		t.Fatalf("missing route = %q", got)
	}
}

// recordCommands installs command stubs on PATH and returns a log reader so
// tests can also check that the engine never tears down the management bridge.
func recordCommands(t *testing.T, names ...string) func() []string {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "commands.log")
	for _, name := range names {
		script := "#!/bin/sh\nprintf '%s\\n' \"" + name + " $*\" >> " + log + "\nexit 0\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return func() []string {
		b, err := os.ReadFile(log)
		if err != nil {
			return nil
		}
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
}

func overrideRecordedIP(t *testing.T, body string) {
	t.Helper()
	bin := strings.Split(os.Getenv("PATH"), string(os.PathListSeparator))[0]
	script := "#!/bin/sh\n" + body + "\nprintf '%s\\n' \"ip $*\" >> " + filepath.Join(bin, "commands.log") + "\n"
	if err := os.WriteFile(filepath.Join(bin, "ip"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
}

// managementSysfs models three MAC-bound NICs and br0 with nex0 as its uplink.
// Additional ports represent guest taps attached to br0.
func managementSysfs(t *testing.T, ports ...string) {
	t.Helper()
	sys := t.TempDir() + "/"
	t.Cleanup(NetworkSysfsRootsForTests(sys, t.TempDir()+"/"))
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for name, mac := range map[string]string{"nex0": "52:54:00:12:34:56", "nex1": "52:54:00:12:34:57", "nex2": "52:54:00:12:34:58", managementBridge: "52:54:00:12:34:56"} {
		write(sys+name+"/address", mac+"\n")
		write(sys+name+"/flags", "0x1\n")
	}
	if err := os.MkdirAll(sys+managementBridge+"/bridge", 0755); err != nil {
		t.Fatal(err)
	}
	for _, port := range append([]string{"nex0"}, ports...) {
		write(sys+managementBridge+"/brif/"+port, "")
		if err := os.MkdirAll(sys+port, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../"+managementBridge, sys+port+"/master"); err != nil && !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
	}
}

// managementRoot points the package's /etc targets at a scratch tree and installs the files a
// freshly installed host has, so no test can read or write the developer's real /etc. Every
// command the engine may run is faked and logged through PATH.
func managementRoot(t *testing.T) (root, dir string, commands func() []string) {
	t.Helper()
	root, dir = t.TempDir(), t.TempDir()
	previous := etcRoot
	etcRoot = root
	t.Cleanup(func() { etcRoot = previous })
	fakeBootID, fakeUptime = "boot-1111", time.Hour
	previousBoot := bootIdentity
	bootIdentity = func() (string, time.Duration, bool) { return fakeBootID, fakeUptime, true }
	t.Cleanup(func() { bootIdentity = previousBoot })
	previousAddrs := bridgeAddrs
	bridgeAddrs = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.77")} }
	t.Cleanup(func() { bridgeAddrs = previousAddrs })
	previousHost := hostAddrs
	hostAddrs = func() []netip.Addr { return nil }
	t.Cleanup(func() { hostAddrs = previousHost })
	managementSysfs(t)
	commands = recordCommands(t, "ifup", "ifdown", "ip", "dhcpcd", "brctl")
	if err := os.MkdirAll(filepath.Join(root, "etc/network/interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	// What installer/gui/nex-network.c writes for a DHCP management bridge.
	installer := managementHeader + "\n# Nex Core agent adds guest VLAN bridges under interfaces.d.\n" +
		"source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\n# enp1s0 (52:54:00:12:34:56) -> nex0\n" +
		"iface nex0 inet manual\nauto br0\niface br0 inet dhcp\n    bridge_ports nex0\n    bridge_stp off\n    bridge_fd 0\n    bridge_hw 52:54:00:12:34:56\n"
	write := func(rel, content string) {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/network/interfaces", installer)
	write("etc/dhcpcd.conf", dhcpcdHeader+"\n")
	write("etc/resolv.conf", "# Nex Core installer DNS\nnameserver 192.0.2.53\n")
	write("etc/network/interfaces.d/nex-nex0v100", "# a guest bridge that must never be touched\n")
	return root, dir, commands
}

// managementConnectivity is the observation the applied static spec makes count: a connection
// that terminated on the address that spec puts on the management bridge, from somewhere else.
func managementConnectivity(t *testing.T, dir, kind string, at time.Time) error {
	t.Helper()
	return RecordManagementConnectivity(dir, kind, at, netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.200"))
}

func staticSpec() ManagementNetworkSpec {
	return ManagementNetworkSpec{
		Interfaces: []ManagementNIC{
			{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "static", VLAN: 10, Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true},
			{Name: "nex1", MAC: "52:54:00:12:34:57", Mode: "dhcp"},
			{Name: "nex2", MAC: "52:54:00:12:34:58", Mode: "disabled"},
		},
		DNS: []string{"192.0.2.53"},
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestManagementNetworkRender(t *testing.T) {
	files, err := RenderManagementNetwork(staticSpec())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		managementHeader + "\n",
		"source /etc/network/interfaces.d/*\n",
		"auto lo\niface lo inet loopback\n",
		"iface nex0 inet manual\n",
		"iface nex0.10 inet manual\n    vlan-raw-device nex0\n",
		"auto br0\niface br0 inet static\n    address 192.0.2.10/24\n    gateway 192.0.2.1\n",
		"    bridge_ports nex0.10\n    bridge_stp off\n    bridge_fd 0\n    bridge_hw 52:54:00:12:34:56\n",
		"auto nex1\niface nex1 inet dhcp\n",
		"iface nex2 inet manual\n",
	} {
		if !strings.Contains(*files.Interfaces, want) {
			t.Errorf("interfaces missing %q:\n%s", want, *files.Interfaces)
		}
	}
	if strings.Contains(*files.Interfaces, "auto nex2") {
		t.Error("a disabled interface must not be brought up")
	}
	if want := "\ninterface nex1\n    nogateway\n    nohook resolv.conf\n"; !strings.Contains(*files.DHCPCD, want) {
		t.Errorf("dhcpcd must deny a secondary NIC routes and DNS:\n%s", *files.DHCPCD)
	}
	if *files.Resolv != resolvHeader+"\nnameserver 192.0.2.53\n" {
		t.Errorf("resolv.conf: %q", *files.Resolv)
	}

	// Round-trip: the inventory projection must recover the rendered Spec so the Controller
	// can prefill the edit form before any network/management-network.json exists.
	parsed, ok := ParseManagementNetworkSpec(*files.Interfaces, files.Resolv)
	if !ok {
		t.Fatal("ParseManagementNetworkSpec rejected a rendered file")
	}
	if !reflect.DeepEqual(parsed, staticSpec()) {
		t.Fatalf("parse round-trip:\ngot  %+v\nwant %+v", parsed, staticSpec())
	}

	// A DHCP management bridge lets DHCP own resolv.conf unless DNS is overridden.
	dhcp := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "dhcp", Management: true}}}
	files, err = RenderManagementNetwork(dhcp)
	if err != nil {
		t.Fatal(err)
	}
	if files.Resolv != nil {
		t.Errorf("DHCP management owns DNS, but a resolv.conf was rendered: %q", *files.Resolv)
	}
	// dhcpcd asks the server for DNS only when told to: its built-in request list has no
	// option 6, and this file replaces the package's dhcpcd.conf that carries the line.
	if want := dhcpcdHeader + "\noption domain_name_servers, domain_name, domain_search\n"; *files.DHCPCD != want {
		t.Errorf("dhcpcd.conf for single-NIC DHCP blank-DNS must be exactly:\n%q\ngot:\n%q", want, *files.DHCPCD)
	}
	if want := "auto br0\niface br0 inet dhcp\n    bridge_ports nex0\n"; !strings.Contains(*files.Interfaces, want) {
		t.Errorf("interfaces missing %q:\n%s", want, *files.Interfaces)
	}
	dhcp.DNS = []string{"192.0.2.53"}
	files, err = RenderManagementNetwork(dhcp)
	if err != nil {
		t.Fatal(err)
	}
	if files.Resolv == nil || !strings.Contains(*files.DHCPCD, "\ninterface br0\n    nohook resolv.conf\n") {
		t.Errorf("a DNS override must take resolv.conf away from dhcpcd:\n%s", *files.DHCPCD)
	}
}

// TestManagementNetworkParseDHCPBlankDNSIgnoresDHCPcdResolvConf verifies that ParseManagementNetworkSpec
// only takes nameservers from Nex-written resolv.conf, not dhcpcd-written ones. This is a round-trip test
// for DHCP blank DNS: the spec should parse to empty DNS when given a dhcpcd-written resolver config.
func TestManagementNetworkParseDHCPBlankDNSIgnoresDHCPcdResolvConf(t *testing.T) {
	// Start with a DHCP blank-DNS spec and render it.
	dhcp := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "dhcp", Management: true}}}
	files, err := RenderManagementNetwork(dhcp)
	if err != nil {
		t.Fatal(err)
	}
	// For DHCP blank DNS, Nex does not render resolv.conf. Simulate dhcpcd writing one with lease DNS.
	dhcpcdResolv := "nameserver 8.8.8.8\nnameserver 8.8.4.4\n"
	parsed, ok := ParseManagementNetworkSpec(*files.Interfaces, &dhcpcdResolv)
	if !ok {
		t.Fatal("ParseManagementNetworkSpec rejected rendered interfaces")
	}
	// The parsed spec must have empty DNS because the resolv.conf has no Nex marker.
	if len(parsed.DNS) != 0 {
		t.Errorf("DHCP blank DNS with dhcpcd-written resolv.conf should parse to empty DNS, got %v", parsed.DNS)
	}
	// Verify other fields parsed correctly.
	if len(parsed.Interfaces) != 1 || parsed.Interfaces[0].Name != "nex0" || parsed.Interfaces[0].Mode != "dhcp" {
		t.Errorf("unexpected parsed interfaces: %+v", parsed.Interfaces)
	}
}

// A freshly installed host has no network/management-network.json, but its /etc files are still the
// live configuration. Inventory must project them as Current with stage "none" so the
// Controller prefills the edit form instead of showing every interface as not configured.
func TestReadManagementNetworkStatusReportsCurrentWithoutRecord(t *testing.T) {
	_, dir, _ := managementRoot(t)
	status, err := ReadManagementNetworkStatus(dir)
	if err != nil || status == nil {
		t.Fatalf("status: %+v %v", status, err)
	}
	if status.Stage != protocol.ManagementNetworkNone || status.Revision != 0 || status.Spec != nil || status.Current == nil {
		t.Fatalf("expected stage none with Current only: %+v", status)
	}
	if len(status.Current.Interfaces) != 1 || !status.Current.Interfaces[0].Management || status.Current.Interfaces[0].Mode != "dhcp" || status.Current.Interfaces[0].Name != "nex0" {
		t.Fatalf("installer current: %+v", status.Current)
	}
	if len(status.Current.DNS) != 1 || status.Current.DNS[0] != "192.0.2.53" {
		t.Fatalf("installer DNS: %+v", status.Current.DNS)
	}

	// Foreign interfaces must not invent a Current or a none-stage status.
	root, dir, _ := managementRoot(t)
	if err := os.WriteFile(filepath.Join(root, "etc/network/interfaces"), []byte("# hand written\nauto lo\niface lo inet loopback\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if status, err = ReadManagementNetworkStatus(dir); err != nil || status != nil {
		t.Fatalf("foreign interfaces must stay silent: %+v %v", status, err)
	}
}

func TestManagementNetworkDHCPKeepsExistingResolvConf(t *testing.T) {
	ctx := context.Background()
	root, dir, _ := managementRoot(t)
	before := readFile(t, filepath.Join(root, "etc/resolv.conf"))
	spec := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "dhcp", Management: true}}}
	if _, err := StageManagementNetwork(dir, spec, "op-1", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(root, "etc/resolv.conf")); got != before {
		t.Fatalf("DHCP without a DNS override removed the existing resolver configuration: %q", got)
	}
}

func TestManagementNetworkValidation(t *testing.T) {
	if err := ValidateManagementNetworkSpec(staticSpec()); err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(*ManagementNetworkSpec)) ManagementNetworkSpec {
		spec := staticSpec()
		spec.Interfaces = append([]ManagementNIC(nil), spec.Interfaces...)
		f(&spec)
		return spec
	}
	for name, spec := range map[string]ManagementNetworkSpec{
		"no management":        mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Management = false }),
		"two management":       mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].Management = true }),
		"dhcp with address":    mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].Address = "192.0.2.20/24" }),
		"static without CIDR":  mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Address = "192.0.2.10" }),
		"network address":      mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Address = "192.0.2.0/24" }),
		"broadcast address":    mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Address = "192.0.2.255/24" }),
		"loopback address":     mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Address = "127.0.0.1/8" }),
		"multicast address":    mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Address = "239.0.0.5/24" }),
		"IPv6 address":         mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Address = "2001:db8::1/64" }),
		"gateway elsewhere":    mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Gateway = "198.51.100.1" }),
		"gateway is broadcast": mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Gateway = "192.0.2.255" }),
		"gateway equals host":  mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].Gateway = "192.0.2.10" }),
		"gateway not on mgmt": mutate(func(s *ManagementNetworkSpec) {
			s.Interfaces[1].Mode, s.Interfaces[1].Address, s.Interfaces[1].Gateway = "static", "198.51.100.5/24", "198.51.100.1"
		}),
		"duplicate address": mutate(func(s *ManagementNetworkSpec) {
			s.Interfaces[1].Mode, s.Interfaces[1].Address = "static", "192.0.2.10/24"
		}),
		"duplicate MAC":       mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].MAC = "52:54:00:12:34:56" }),
		"multicast MAC":       mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].MAC = "53:54:00:12:34:57" }),
		"zero MAC":            mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].MAC = "00:00:00:00:00:00" }),
		"malformed MAC":       mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].MAC = "52-54-00-12-34-57" }),
		"VLAN too high":       mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].VLAN = 4095 }),
		"negative VLAN":       mutate(func(s *ManagementNetworkSpec) { s.Interfaces[0].VLAN = -1 }),
		"disabled with VLAN":  mutate(func(s *ManagementNetworkSpec) { s.Interfaces[2].VLAN = 5 }),
		"loopback name":       mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].Name = "lo" }),
		"path-like name":      mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].Name = "../etc" }),
		"long name":           mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].Name = "enx0011223344556" }),
		"duplicate name":      mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].Name = "nex0" }),
		"unknown mode":        mutate(func(s *ManagementNetworkSpec) { s.Interfaces[1].Mode = "auto" }),
		"bad DNS":             mutate(func(s *ManagementNetworkSpec) { s.DNS = []string{"not-an-address"} }),
		"disabled management": mutate(func(s *ManagementNetworkSpec) { s.Interfaces = s.Interfaces[2:] }),
	} {
		if err := ValidateManagementNetworkSpec(spec); err == nil {
			t.Errorf("%s accepted", name)
		} else if _, err := RenderManagementNetwork(spec); err == nil {
			t.Errorf("%s rendered", name)
		}
	}
}

func TestManagementNetworkStageApplyConfirm(t *testing.T) {
	ctx, root, dir := context.Background(), "", ""
	root, dir, _ = managementRoot(t)
	before := readFile(t, filepath.Join(root, "etc/network/interfaces"))

	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 7, 0); err == nil {
		t.Fatal("stale expected_revision accepted")
	}
	rec, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Stage != protocol.ManagementNetworkStaged || rec.WindowSeconds != int(DefaultManagementWindow/time.Second) {
		t.Fatalf("staged record: %+v", rec)
	}
	if readFile(t, filepath.Join(root, "etc/network/interfaces")) != before {
		t.Fatal("staging must not touch /etc")
	}
	if again, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil || again.Stage != protocol.ManagementNetworkStaged {
		t.Fatalf("re-staging the same operation must be idempotent: %v", err)
	}
	for _, window := range []time.Duration{time.Minute, time.Hour} {
		if _, err := StageManagementNetwork(dir, staticSpec(), "op-window", 0, window); err == nil {
			t.Fatalf("window %v accepted", window)
		}
	}

	if _, err := ApplyManagementNetwork(ctx, dir, "op-other"); err == nil {
		t.Fatal("applying an unknown operation accepted")
	}
	if _, err := ConfirmManagementNetwork(dir, "op-1"); err == nil {
		t.Fatal("confirming a staged change accepted")
	}
	if _, err = ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
		t.Fatal(err)
	}
	applied := readFile(t, filepath.Join(root, "etc/network/interfaces"))
	if !strings.Contains(applied, "address 192.0.2.10/24") {
		t.Fatalf("apply did not write the new configuration:\n%s", applied)
	}
	if readFile(t, filepath.Join(root, "etc/network/interfaces.d/nex-nex0v100")) != "# a guest bridge that must never be touched\n" {
		t.Fatal("guest bridges under interfaces.d must never be rewritten")
	}
	// A repeated apply is the same apply: the deadline does not move.
	rec, _ = loadManagementRecord(dir)
	repeat, err := ApplyManagementNetwork(ctx, dir, "op-1")
	if err != nil || !repeat.Deadline.Equal(rec.Deadline) {
		t.Fatalf("double apply must be idempotent: %v %v", err, repeat)
	}
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-2", 0, 0); err == nil {
		t.Fatal("staging over an applied, unconfirmed change accepted")
	}

	// Confirmation is refused until the host has been reached over the new configuration.
	if _, err := ConfirmManagementNetwork(dir, "op-1"); err == nil {
		t.Fatal("confirmed without a connectivity observation")
	}
	if err := managementConnectivity(t, dir, "carrier-pigeon", time.Now()); err == nil {
		t.Fatal("unknown observation accepted")
	}
	if err := managementConnectivity(t, dir, "local-api", rec.AppliedAt.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfirmManagementNetwork(dir, "op-1"); err == nil {
		t.Fatal("an observation from before the apply is not evidence")
	}
	if err := managementConnectivity(t, dir, "controller-report", time.Now()); err != nil {
		t.Fatal(err)
	}
	confirmed, err := ConfirmManagementNetwork(dir, "op-1")
	if err != nil {
		t.Fatal(err)
	}
	if confirmed.Revision != 1 || confirmed.Previous != nil || confirmed.ConfirmedAt.IsZero() {
		t.Fatalf("confirmed record: %+v", confirmed)
	}
	if again, err := ConfirmManagementNetwork(dir, "op-1"); err != nil || again.Revision != 1 {
		t.Fatalf("confirm must be idempotent: %v", err)
	}
	// A confirmed change leaves nothing to recover and the next edit is revision 1.
	if _, err := RecoverManagementNetwork(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if readFile(t, filepath.Join(root, "etc/network/interfaces")) != applied {
		t.Fatal("a confirmed configuration must survive recovery")
	}
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-3", 0, 5*time.Minute); err != nil {
		t.Fatalf("an omitted revision must allow a new stage: %v", err)
	}
	status, err := ReadManagementNetworkStatus(dir)
	// The window the operator chose is reported, not only the deadline an apply would set:
	// a staged change must still be able to say how long it will give after a page reload.
	if err != nil || status.Revision != 1 || status.Stage != protocol.ManagementNetworkStaged || status.WindowSeconds != 300 {
		t.Fatalf("status: %+v %v", status, err)
	}
	if cancelled, err := CancelManagementNetwork(ctx, dir, "op-3"); err != nil || cancelled.Stage != managementCancelled {
		t.Fatalf("cancel a staged change: %v", err)
	}
	if again, err := CancelManagementNetwork(ctx, dir, "op-3"); err != nil || again.Stage != managementCancelled {
		t.Fatalf("cancel must be idempotent: %v", err)
	}
}

// An operator who can still reach a host whose new configuration is wrong undoes it at once:
// cancelling an applied, unconfirmed change restores the previous files byte for byte, exactly
// as the deadline would have, and records that they asked for it rather than that anything
// failed. A change that is already undone has nothing left to cancel.
func TestManagementNetworkOperatorRollback(t *testing.T) {
	ctx := context.Background()
	root, dir, _ := managementRoot(t)
	before := map[string]string{}
	for _, rel := range []string{"etc/network/interfaces", "etc/dhcpcd.conf", "etc/resolv.conf"} {
		before[rel] = readFile(t, filepath.Join(root, rel))
	}
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
		t.Fatal(err)
	}
	if applied := readFile(t, filepath.Join(root, "etc/network/interfaces")); applied == before["etc/network/interfaces"] {
		t.Fatal("apply changed nothing, so the rollback below would prove nothing")
	}
	rolled, err := CancelManagementNetwork(ctx, dir, "op-1")
	if err != nil {
		t.Fatal(err)
	}
	if rolled.Stage != managementRolledBack || !rolled.RequestedRollback || rolled.Error != ManagementRollbackRequested {
		t.Fatalf("the operator's rollback was not recorded as one: %+v", rolled)
	}
	if !rolled.Deadline.IsZero() {
		t.Fatalf("a rolled-back change must carry no deadline: %+v", rolled)
	}
	for rel, content := range before {
		if got := readFile(t, filepath.Join(root, rel)); got != content {
			t.Fatalf("%s was not restored byte for byte:\n%s", rel, got)
		}
	}
	status, err := ReadManagementNetworkStatus(dir)
	if err != nil || !status.RequestedRollback || status.Stage != managementRolledBack || status.LastError != ManagementRollbackRequested {
		t.Fatalf("status: %+v %v", status, err)
	}
	// Nothing is left to undo, and recovery has nothing to retry either.
	if _, err := CancelManagementNetwork(ctx, dir, "op-1"); !errors.Is(err, ErrManagementNetworkConflict) {
		t.Fatalf("cancelling an already rolled-back change: %v", err)
	}
	if _, err := RecoverManagementNetwork(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != before["etc/network/interfaces"] {
		t.Fatal("recovery must leave a rolled-back configuration alone")
	}
	// The revision did not move, so the operator can stage the next attempt straight away.
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-2", 0, 0); err != nil {
		t.Fatal(err)
	}
}

// expire spends the whole rollback window. The boot-relative clock is what the triggers
// actually read; the wall-clock deadline is moved with it only because it is what an operator
// is shown and what a record written before boot identity existed falls back to.
func expire(t *testing.T, dir string) *ManagementNetworkRecord {
	t.Helper()
	rec, err := loadManagementRecord(dir)
	if err != nil || rec == nil {
		t.Fatal("no record", err)
	}
	fakeUptime += time.Duration(rec.WindowSeconds)*time.Second + time.Second
	rec.Deadline = time.Now().Add(-time.Second)
	if err := saveManagementRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestManagementNetworkRollbackOnDeadline(t *testing.T) {
	ctx := context.Background()
	root, dir, _ := managementRoot(t)
	before := map[string]string{}
	for _, rel := range []string{"etc/network/interfaces", "etc/dhcpcd.conf", "etc/resolv.conf"} {
		before[rel] = readFile(t, filepath.Join(root, rel))
	}
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
		t.Fatal(err)
	}
	// Inside the window, with no reboot, recovery leaves the change alone.
	if _, err := RecoverManagementNetwork(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if readFile(t, filepath.Join(root, "etc/network/interfaces")) == before["etc/network/interfaces"] {
		t.Fatal("recovery rolled back inside the window")
	}
	expire(t, dir)
	if _, err := ConfirmManagementNetwork(dir, "op-1"); err == nil {
		t.Fatal("confirmed after the deadline")
	}
	rec, err := RecoverManagementNetwork(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Stage != managementRolledBack || rec.Error == "" {
		t.Fatalf("rolled back record: %+v", rec)
	}
	for rel, want := range before {
		if got := readFile(t, filepath.Join(root, rel)); got != want {
			t.Errorf("%s was not restored byte for byte:\n%s", rel, got)
		}
	}
	// Re-running after a completed rollback changes nothing, and a late confirm is refused.
	if _, err := RecoverManagementNetwork(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfirmManagementNetwork(dir, "op-1"); err == nil {
		t.Fatal("confirmed a rolled-back change")
	}
	// The rolled-back attempt did not consume a revision, so the next edit stages at 0.
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-2", 0, 0); err != nil {
		t.Fatal(err)
	}
}

func TestManagementNetworkRollbackRetriedAfterFailure(t *testing.T) {
	ctx := context.Background()
	root, dir, _ := managementRoot(t)
	before := readFile(t, filepath.Join(root, "etc/network/interfaces"))
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
		t.Fatal(err)
	}
	expire(t, dir)
	fakeCommand(t, "ip", "exit 1") // the bridge will not take the previous configuration
	if _, err := RecoverManagementNetwork(ctx, dir); err == nil {
		t.Fatal("a failed rollback must be reported")
	}
	rec, _ := loadManagementRecord(dir)
	if rec.Stage != protocol.ManagementNetworkApplied || rec.Previous == nil {
		t.Fatalf("a half-finished rollback must stay retryable: %+v", rec)
	}
	if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != before {
		t.Fatalf("the previous files must already be back:\n%s", got)
	}
	fakeCommand(t, "ip", "exit 0")
	rec, err := RecoverManagementNetwork(ctx, dir)
	if err != nil || rec.Stage != managementRolledBack {
		t.Fatalf("rollback must be re-runnable: %v %+v", err, rec)
	}
	if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != before {
		t.Fatalf("the previous files must be byte-identical:\n%s", got)
	}
}

// TestManagementNetworkCrashWindows covers the two crashes that can happen around the file swap.
// The record is written before /etc is touched, so a crash before the swap leaves a record that
// promises a rollback of files that never changed, and a crash after the swap but before the
// interface bounce leaves new files that the same rollback undoes.
func TestManagementNetworkCrashWindows(t *testing.T) {
	ctx := context.Background()
	for name, crash := range map[string]func(root string){
		"before the file swap": func(string) {},
		"after the file swap": func(root string) {
			files, err := RenderManagementNetwork(staticSpec())
			if err != nil {
				t.Fatal(err)
			}
			if err := writeManagementFiles(files); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, dir, _ := managementRoot(t)
			before := readFile(t, filepath.Join(root, "etc/network/interfaces"))
			if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
				t.Fatal(err)
			}
			// Simulate a crash inside ApplyManagementNetwork: the record is already applied.
			rec, _ := loadManagementRecord(dir)
			now := time.Now().UTC()
			rec.Stage, rec.AppliedAt, rec.Deadline = protocol.ManagementNetworkApplied, now, now.Add(-time.Second)
			if err := saveManagementRecord(dir, rec); err != nil {
				t.Fatal(err)
			}
			crash(root)
			rec, err := RecoverManagementNetwork(ctx, dir)
			if err != nil || rec.Stage != managementRolledBack {
				t.Fatalf("recovery: %v %+v", err, rec)
			}
			if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != before {
				t.Fatalf("recovery must end on the previous files:\n%s", got)
			}
		})
	}
}

// A host that is power-cycled while an unconfirmed change is live comes back on the previous
// configuration even if the deadline has not passed: a reboot is not evidence that the new
// configuration works, and nobody was there to confirm it.
func TestManagementNetworkRollbackAfterReboot(t *testing.T) {
	ctx := context.Background()
	root, dir, _ := managementRoot(t)
	before := readFile(t, filepath.Join(root, "etc/network/interfaces"))
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
		t.Fatal(err)
	}
	fakeBootID = "boot-2222" // the machine restarted since the apply
	rec, err := RecoverManagementNetwork(ctx, dir)
	if err != nil || rec.Stage != managementRolledBack || !strings.Contains(rec.Error, "restarted") {
		t.Fatalf("a reboot must roll the change back: %v %+v", err, rec)
	}
	if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != before {
		t.Fatalf("previous configuration:\n%s", got)
	}
}

func TestManagementNetworkRefusesForeignFiles(t *testing.T) {
	interfaces := "etc/network/interfaces"
	for name, damage := range map[string]func(root string){
		"foreign interfaces file": func(root string) {
			os.WriteFile(filepath.Join(root, interfaces), []byte("# hand written\nauto br0\n"), 0644)
		},
		"missing interfaces file": func(root string) { os.Remove(filepath.Join(root, interfaces)) },
		"foreign dhcpcd.conf": func(root string) {
			os.WriteFile(filepath.Join(root, "etc/dhcpcd.conf"), []byte("# hand written\n"), 0644)
		},
		"interfaces is a symlink": func(root string) {
			os.Remove(filepath.Join(root, interfaces))
			os.Symlink("/dev/null", filepath.Join(root, interfaces))
		},
		"resolv.conf is a symlink": func(root string) {
			os.Remove(filepath.Join(root, "etc/resolv.conf"))
			os.Symlink("../run/resolv.conf", filepath.Join(root, "etc/resolv.conf"))
		},
		"resolv.conf is a directory": func(root string) {
			os.Remove(filepath.Join(root, "etc/resolv.conf"))
			os.Mkdir(filepath.Join(root, "etc/resolv.conf"), 0755)
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, dir, _ := managementRoot(t)
			damage(root)
			if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err == nil {
				t.Fatal("staged against a file Nex cannot prove it rendered")
			} else if strings.Contains(err.Error(), "conflict") {
				t.Fatalf("expected a refusal naming the file, got %v", err)
			}
		})
	}
	// A configuration Nex Core itself rendered is recognized on the next edit.
	_, dir, _ := managementRoot(t)
	files, err := RenderManagementNetwork(staticSpec())
	if err != nil {
		t.Fatal(err)
	}
	if err := writeManagementFiles(files); err != nil {
		t.Fatal(err)
	}
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
		t.Fatalf("Core must recognize its own render: %v", err)
	}
}

// A change staged against one configuration must not be applied onto another.
func TestManagementNetworkApplyRefusesChangedFiles(t *testing.T) {
	ctx := context.Background()
	root, dir, _ := managementRoot(t)
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "etc/resolv.conf"), []byte("nameserver 192.0.2.54\n"), 0644)
	if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err == nil {
		t.Fatal("applied against a configuration that changed after staging")
	}
}

// TestManagementNetworkNetns exercises apply and rollback with dummy interfaces.
// Without a real uplink it cannot verify reachability after rollback.
//
// Run as root with ifupdown and iproute2. Copy /etc outside the disposable
// namespace to preserve ownership because unshare -U maps only root here.
// Remount sysfs inside so /sys/class/net/nex0/address belongs to the namespace.
// The namespace forbids mounting /proc, so omit --mount-proc.
//
//	go test -c -o /tmp/vmhost.test ./internal/vmhost
//	rm -rf /tmp/nex-etc && mkdir -p /tmp/nex-etc && tar -C /etc -cf - . | tar -C /tmp/nex-etc -xf -
//	cat > /tmp/netns.sh <<'EOS'
//	set -e
//	mount --bind /tmp/nex-etc /etc
//	mount -t sysfs none /sys
//	NEX_NETNS_TEST=1 /tmp/vmhost.test -test.run TestManagementNetworkNetns -test.v
//	EOS
//	unshare -Urnm sh /tmp/netns.sh
//
// The test skips unless the private /etc contains network/interfaces and
// dhcpcd.conf with Nex headers. resolv.conf may be absent.
func TestManagementNetworkNetns(t *testing.T) {
	if os.Getenv("NEX_NETNS_TEST") == "" {
		t.Skip("set NEX_NETNS_TEST=1 inside a disposable network namespace with a private /etc")
	}
	for _, tool := range []string{"ip", "ifup", "ifdown"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed; ifupdown and iproute2 are required for a real apply", tool)
		}
	}
	ctx, dir := context.Background(), t.TempDir()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	ip("link", "add", "nex0", "type", "dummy")
	mac := strings.TrimSpace(readFile(t, "/sys/class/net/nex0/address"))
	// The real /etc of the namespace: the caller mounted a private copy over it.
	previous := etcRoot
	etcRoot = "/"
	t.Cleanup(func() { etcRoot = previous })
	before, err := snapshotManagementFiles()
	if err != nil {
		t.Skipf("this namespace has no Nex-rendered /etc to edit: %v", err)
	}
	spec := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex0", MAC: mac, Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true}}}
	if _, err = StageManagementNetwork(dir, spec, "op-netns", 0, 0); err != nil {
		t.Fatal("stage:", err)
	}
	if _, err = ApplyManagementNetwork(ctx, dir, "op-netns"); err != nil {
		t.Fatal("apply:", err)
	}
	if out, err := exec.Command("ip", "-o", "addr", "show", "dev", managementBridge).CombinedOutput(); err != nil || !strings.Contains(string(out), "192.0.2.10/24") {
		t.Fatalf("%s did not come up on the new address: %v %s", managementBridge, err, out)
	}
	// Expire both clocks. Recovery uses uptime within a boot and falls back
	// to the deadline if the kernel cannot report boot identity.
	rec, err := loadManagementRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec.AppliedUptime -= time.Duration(rec.WindowSeconds+1) * time.Second
	rec.Deadline = time.Now().Add(-time.Second)
	if err = saveManagementRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	if rec, err = RecoverManagementNetwork(ctx, dir); err != nil || rec.Stage != managementRolledBack {
		t.Fatalf("recovery: %v %+v", err, rec)
	}
	after, err := snapshotManagementFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !sameManagementFiles(before, after) {
		t.Fatal("the rollback did not restore the previous configuration byte for byte")
	}
	if out, _ := exec.Command("ip", "-o", "addr", "show", "dev", managementBridge).CombinedOutput(); strings.Contains(string(out), "192.0.2.10/24") {
		t.Fatalf("the rolled-back address is still live: %s", out)
	}
}

// Bridge preservation

// inspectBridgeCommands rejects bridge teardown and returns the detached ports.
// The command log records changes that the fake sysfs cannot reflect.
func inspectBridgeCommands(t *testing.T, log []string) (nomaster []string) {
	t.Helper()
	for _, line := range log {
		fields := strings.Fields(line)
		switch {
		case fields[0] == "ifdown", fields[0] == "brctl",
			strings.Contains(line, "link del"),
			strings.Contains(line, "link set "+managementBridge+" down"):
			t.Fatalf("a command that destroys %s ran: %q\nlog:\n%s", managementBridge, line, strings.Join(log, "\n"))
		}
		if len(fields) == 5 && fields[0] == "ip" && fields[4] == "nomaster" {
			nomaster = append(nomaster, fields[3])
		}
	}
	return nomaster
}

// Guests on the untagged default network have their taps enslaved to br0 itself. Apply, the
// deadline rollback and the operator's own rollback must all leave that bridge standing: what
// changes is its layer 3 configuration and, only when the management uplink moves, which single
// port uplinks it.
func TestManagementNetworkNeverDestroysTheBridge(t *testing.T) {
	ctx := context.Background()
	for name, finish := range map[string]func(t *testing.T, dir string){
		"confirm": func(t *testing.T, dir string) {
			if err := managementConnectivity(t, dir, "controller-report", time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := ConfirmManagementNetwork(dir, "op-1"); err != nil {
				t.Fatal(err)
			}
		},
		"deadline rollback": func(t *testing.T, dir string) {
			expire(t, dir)
			if rec, err := RecoverManagementNetwork(ctx, dir); err != nil || rec.Stage != managementRolledBack {
				t.Fatalf("recovery: %v %+v", err, rec)
			}
		},
		"operator rollback": func(t *testing.T, dir string) {
			if rec, err := CancelManagementNetwork(ctx, dir, "op-1"); err != nil || rec.Stage != managementRolledBack {
				t.Fatalf("cancel: %v %+v", err, rec)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, dir, commands := managementRoot(t)
			managementSysfs(t, "vnet0", "vnet1") // two running guests share the management bridge
			if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
				t.Fatal(err)
			}
			if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
				t.Fatal(err)
			}
			finish(t, dir)
			log := commands()
			if len(log) == 0 {
				t.Fatal("the apply ran no commands at all, so this proves nothing")
			}
			// The uplink moved nex0 -> nex0.10 and back; no guest tap may ever be detached.
			for _, detached := range inspectBridgeCommands(t, log) {
				if strings.HasPrefix(detached, "vnet") {
					t.Fatalf("a guest port was detached from %s: %q\nlog:\n%s", managementBridge, detached, strings.Join(log, "\n"))
				}
			}
			if !strings.Contains(strings.Join(log, "\n"), "ip link set nex0.10 master "+managementBridge) {
				t.Fatalf("the new uplink was never enslaved:\n%s", strings.Join(log, "\n"))
			}
		})
	}
}

// A change that touches only layer 3 must not move any port at all.
func TestManagementNetworkKeepsTheUplinkWhenOnlyAddressingChanges(t *testing.T) {
	ctx := context.Background()
	_, dir, commands := managementRoot(t)
	managementSysfs(t, "vnet0")
	spec := ManagementNetworkSpec{
		Interfaces: []ManagementNIC{{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true}},
		DNS:        []string{"192.0.2.53"},
	}
	if _, err := StageManagementNetwork(dir, spec, "op-1", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
		t.Fatal(err)
	}
	log := commands()
	if detached := inspectBridgeCommands(t, log); len(detached) != 0 {
		t.Fatalf("the uplink did not change, yet %v was detached:\n%s", detached, strings.Join(log, "\n"))
	}
	for _, unwanted := range []string{"master " + managementBridge, "link add"} {
		if strings.Contains(strings.Join(log, "\n"), unwanted) {
			t.Fatalf("an unchanged uplink must not be re-enslaved or re-created (%q):\n%s", unwanted, strings.Join(log, "\n"))
		}
	}
	for _, want := range []string{"dhcpcd -k " + managementBridge, "ip -4 addr add 192.0.2.10/24 dev " + managementBridge, "ip -4 route replace default via 192.0.2.1 dev " + managementBridge} {
		if !strings.Contains(strings.Join(log, "\n"), want) {
			t.Fatalf("the layer 3 reconfiguration is missing %q:\n%s", want, strings.Join(log, "\n"))
		}
	}
}

// Rollback timing

// The host this feature exists for is one its own new configuration cut off, which reboots with
// whatever its RTC says. Every trigger must therefore work with a wrong, jumped or frozen clock.
func TestManagementNetworkRollbackIsClockIndependent(t *testing.T) {
	ctx := context.Background()
	// apply returns the scratch /etc, the state dir and the configuration a rollback must
	// restore, captured before the apply replaced it.
	apply := func(t *testing.T) (root, dir, before string) {
		root, dir, _ = managementRoot(t)
		before = readFile(t, filepath.Join(root, "etc/network/interfaces"))
		if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 30*time.Minute); err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
			t.Fatal(err)
		}
		rec, err := loadManagementRecord(dir)
		if err != nil || rec.BootID == "" {
			t.Fatalf("the apply recorded no boot identity: %v %+v", err, rec)
		}
		return root, dir, before
	}

	t.Run("a reboot with a wrong RTC still rolls back", func(t *testing.T) {
		root, dir, before := apply(t)
		// The host came back on a clock an hour behind the apply, so every wall-clock
		// comparison says the window has not even started, and barely any uptime has passed.
		rec, _ := loadManagementRecord(dir)
		rec.AppliedAt, rec.Deadline = time.Now().Add(time.Hour), time.Now().Add(90*time.Minute)
		if err := saveManagementRecord(dir, rec); err != nil {
			t.Fatal(err)
		}
		fakeBootID, fakeUptime = "boot-2222", 30*time.Second
		if rec, err := RecoverManagementNetwork(ctx, dir); err != nil || rec.Stage != managementRolledBack || rec.Error != managementRebootReason {
			t.Fatalf("a wrong RTC after a reboot disabled the rollback: %v %+v", err, rec)
		}
		if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != before {
			t.Fatalf("the previous configuration is not back:\n%s", got)
		}
	})

	t.Run("a clock that jumps forward does not roll back early", func(t *testing.T) {
		root, dir, _ := apply(t)
		applied := readFile(t, filepath.Join(root, "etc/network/interfaces"))
		rec, _ := loadManagementRecord(dir)
		rec.Deadline = time.Now().Add(-time.Hour) // as an NTP step forward would leave it
		if err := saveManagementRecord(dir, rec); err != nil {
			t.Fatal(err)
		}
		if rec, err := RecoverManagementNetwork(ctx, dir); err != nil || rec.Stage != protocol.ManagementNetworkApplied {
			t.Fatalf("a clock step rolled a live change back: %v %+v", err, rec)
		}
		if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != applied {
			t.Fatal("a clock step must not restore anything")
		}
		// And confirming is still allowed, because nothing has actually timed out.
		if err := managementConnectivity(t, dir, "local-api", time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := ConfirmManagementNetwork(dir, "op-1"); err != nil {
			t.Fatalf("a clock step refused a confirm inside the window: %v", err)
		}
	})

	t.Run("a clock that jumps backwards does not postpone the rollback", func(t *testing.T) {
		root, dir, before := apply(t)
		rec, _ := loadManagementRecord(dir)
		rec.Deadline = time.Now().Add(time.Hour) // the clock went back; the deadline looks far off
		if err := saveManagementRecord(dir, rec); err != nil {
			t.Fatal(err)
		}
		fakeUptime += 31 * time.Minute // but the window is spent inside this boot
		if rec, err := RecoverManagementNetwork(ctx, dir); err != nil || rec.Stage != managementRolledBack || rec.Error != managementDeadlineReason {
			t.Fatalf("the window was spent and nothing rolled back: %v %+v", err, rec)
		}
		if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != before {
			t.Fatalf("the previous configuration is not back:\n%s", got)
		}
	})

	// A record written before boot identity existed still rolls back on the comparisons it was
	// written with: an upgrade must not leave an in-flight change with no trigger at all.
	t.Run("a record from the previous format still rolls back", func(t *testing.T) {
		root, dir, before := apply(t)
		rec, _ := loadManagementRecord(dir)
		rec.BootID, rec.AppliedUptime = "", 0
		rec.AppliedAt, rec.Deadline = time.Now().Add(-time.Hour), time.Now().Add(-30*time.Minute)
		if err := saveManagementRecord(dir, rec); err != nil {
			t.Fatal(err)
		}
		fakeBootID = "" // a kernel that reports no boot id either
		if rec, err := RecoverManagementNetwork(ctx, dir); err != nil || rec.Stage != managementRolledBack {
			t.Fatalf("an old record lost its rollback: %v %+v", err, rec)
		}
		if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != before {
			t.Fatalf("the previous configuration is not back:\n%s", got)
		}
	})
}

// Connectivity checks

// Confirmation drops the rollback, so the observation it depends on must be a connection that
// actually terminated on the management bridge under the applied configuration. A loopback call
// from the host console and a report that left over a second, unchanged NIC are exactly the two
// paths that prove nothing.
func TestManagementNetworkConnectivityMustTerminateOnTheBridge(t *testing.T) {
	ctx := context.Background()
	addr := netip.MustParseAddr
	for name, tc := range map[string]struct {
		spec          ManagementNetworkSpec
		local, peer   netip.Addr
		shouldConfirm bool
	}{
		"loopback local api":         {staticSpec(), addr("127.0.0.1"), addr("127.0.0.1"), false},
		"another NIC to controller":  {staticSpec(), addr("198.51.100.5"), addr("192.0.2.200"), false},
		"the host talking to itself": {staticSpec(), addr("192.0.2.10"), addr("127.0.0.1"), false},
		"no address at all":          {staticSpec(), netip.Addr{}, addr("192.0.2.200"), false},
		"the management address":     {staticSpec(), addr("192.0.2.10"), addr("192.0.2.200"), true},
		// On DHCP the spec names no address, so what counts is what br0 actually holds.
		"a lease br0 does not hold": {dhcpManagementSpec(), addr("192.0.2.78"), addr("192.0.2.200"), false},
		"the lease br0 holds":       {dhcpManagementSpec(), addr("192.0.2.77"), addr("192.0.2.200"), true},
	} {
		t.Run(name, func(t *testing.T) {
			_, dir, _ := managementRoot(t)
			if _, err := StageManagementNetwork(dir, tc.spec, "op-1", 0, 0); err != nil {
				t.Fatal(err)
			}
			if _, err := ApplyManagementNetwork(ctx, dir, "op-1"); err != nil {
				t.Fatal(err)
			}
			if err := RecordManagementConnectivity(dir, "controller-report", time.Now(), tc.local, tc.peer); err != nil {
				t.Fatal(err)
			}
			_, err := ConfirmManagementNetwork(dir, "op-1")
			if tc.shouldConfirm {
				if err != nil {
					t.Fatalf("a genuine observation was refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("an observation that proves nothing confirmed the change")
			}
			if !strings.Contains(err.Error(), managementBridge) {
				t.Fatalf("the refusal must say which path counts: %v", err)
			}
			if rec, _ := loadManagementRecord(dir); !rec.ConnectivityAt.IsZero() {
				t.Fatalf("the observation was recorded anyway: %+v", rec)
			}
		})
	}
}

// procNetLine is one row of /proc/net/tcp or tcp6 as the kernel prints it: addresses as
// native-endian words, so the sample is the same bytes a host of this architecture would show.
func procNetLine(local, peer netip.AddrPort, state string, inode int, v6 bool) string {
	encode := func(ap netip.AddrPort) string {
		var raw []byte
		if v6 {
			a := ap.Addr().As16()
			raw = a[:]
		} else {
			a := ap.Addr().As4()
			raw = a[:]
		}
		host := ""
		for i := 0; i < len(raw); i += 4 {
			host += fmt.Sprintf("%08X", binary.NativeEndian.Uint32(raw[i:]))
		}
		return fmt.Sprintf("%s:%04X", host, ap.Port())
	}
	return fmt.Sprintf("   0: %s %s %s 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n", encode(local), encode(peer), state, inode)
}

// sshTables points the kernel socket tables at scratch files and returns the writer for them:
// rows go to tcp, or to tcp6 for a dual-stack row.
func sshTables(t *testing.T) func(tcp, tcp6 string) {
	t.Helper()
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tables := []string{filepath.Join(t.TempDir(), "tcp"), filepath.Join(t.TempDir(), "tcp6")}
	previous := procNetTCP
	procNetTCP = tables
	t.Cleanup(func() { procNetTCP = previous })
	write := func(tcp, tcp6 string) {
		t.Helper()
		for i, content := range []string{tcp, tcp6} {
			if err := os.WriteFile(tables[i], []byte(header+content), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("", "")
	return write
}

// applySSHChange applies the static spec with whatever the socket tables hold at that moment.
func applySSHChange(t *testing.T, dir string) {
	t.Helper()
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(context.Background(), dir, "op-1"); err != nil {
		t.Fatal(err)
	}
}

func observedKind(t *testing.T, dir string) string {
	t.Helper()
	if err := ObserveManagementSSH(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	rec, err := loadManagementRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	return rec.ConnectivityKind
}

// An established SSH connection, made after the change, to the address the applied spec gives
// the bridge, from another machine, is the evidence an operator with only the host console can
// produce: they reconnect over SSH. Everything else in the socket table says nothing about the
// new configuration.
func TestManagementNetworkSSHEvidence(t *testing.T) {
	ap := netip.MustParseAddrPort
	for name, tc := range map[string]struct {
		row    string
		v6     bool
		counts bool
	}{
		"from the network":                 {procNetLine(ap("192.0.2.10:22"), ap("192.0.2.200:50000"), "01", 7001, false), false, true},
		"from the network, dual stack":     {procNetLine(ap("[::ffff:192.0.2.10]:22"), ap("[::ffff:192.0.2.200]:50000"), "01", 7001, true), true, true},
		"from the host itself":             {procNetLine(ap("192.0.2.10:22"), ap("127.0.0.1:50000"), "01", 7001, false), false, false},
		"from the host's own new address":  {procNetLine(ap("192.0.2.10:22"), ap("192.0.2.10:50000"), "01", 7001, false), false, false},
		"from another address of the host": {procNetLine(ap("192.0.2.10:22"), ap("192.0.2.150:50000"), "01", 7001, false), false, false},
		"a connection still opening":       {procNetLine(ap("192.0.2.10:22"), ap("192.0.2.200:50000"), "02", 7001, false), false, false},
		"another port":                     {procNetLine(ap("192.0.2.10:443"), ap("192.0.2.200:50000"), "01", 7001, false), false, false},
		"an address the bridge lacks":      {procNetLine(ap("198.51.100.5:22"), ap("192.0.2.200:50000"), "01", 7001, false), false, false},
		"the old address after a change":   {procNetLine(ap("192.0.2.99:22"), ap("192.0.2.200:50000"), "01", 7001, false), false, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, dir, _ := managementRoot(t)
			hostAddrs = func() []netip.Addr {
				return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.150")}
			}
			write := sshTables(t)
			applySSHChange(t, dir)
			if tc.v6 {
				write("", tc.row)
			} else {
				write(tc.row, "")
			}
			kind := observedKind(t, dir)
			if !tc.counts {
				if kind != "" {
					t.Fatalf("a connection that proves nothing was recorded as %q", kind)
				}
				return
			}
			if kind != "local-ssh" {
				t.Fatalf("the SSH connection was not recorded: %q", kind)
			}
			if _, err := ConfirmManagementNetwork(dir, "op-1"); err != nil {
				t.Fatalf("SSH evidence did not allow the confirm: %v", err)
			}
		})
	}
}

// A session that was already open when the change was applied, or a stale one, says nothing
// about the new address; only a socket that appeared afterwards counts.
func TestManagementNetworkSSHEvidenceIgnoresSessionsOpenAtApply(t *testing.T) {
	ap := netip.MustParseAddrPort
	_, dir, _ := managementRoot(t)
	write := sshTables(t)
	old := procNetLine(ap("192.0.2.10:22"), ap("192.0.2.200:50000"), "01", 7001, false)
	write(old, "")
	applySSHChange(t, dir)
	if kind := observedKind(t, dir); kind != "" {
		t.Fatalf("a session open before the apply was recorded as %q", kind)
	}
	write(old+procNetLine(ap("192.0.2.10:22"), ap("192.0.2.200:50001"), "01", 7002, false), "")
	if kind := observedKind(t, dir); kind != "local-ssh" {
		t.Fatalf("a session opened after the apply was not recorded: %q", kind)
	}
}

func TestManagementAddressIsTheBridgesIPv4(t *testing.T) {
	previous := bridgeAddrs
	t.Cleanup(func() { bridgeAddrs = previous })
	addr := netip.MustParseAddr
	bridgeAddrs = func() []netip.Addr { return []netip.Addr{addr("fe80::1"), addr("169.254.3.4"), addr("192.0.2.77")} }
	if got := ManagementAddress(); got != addr("192.0.2.77") {
		t.Fatalf("management address = %v", got)
	}
	bridgeAddrs = func() []netip.Addr { return []netip.Addr{addr("fe80::1")} }
	if ManagementAddress().IsValid() {
		t.Fatal("a bridge with no IPv4 address reported one")
	}
}

func dhcpManagementSpec() ManagementNetworkSpec {
	return ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex1", MAC: "52:54:00:12:34:57", Mode: "dhcp", Management: true}}}
}

// Staging errors

// Staging is where a spec meets the actual host, and the only point at which nothing has been
// touched yet. A spec that names a card this machine does not have, that would take a
// registered guest network dark, or that cannot move the management uplink without rebuilding a
// bridge guests are attached to, is refused here rather than applied and self-rolled-back.
func TestManagementNetworkStageChecksTheHost(t *testing.T) {
	guestStanza := "# Nex guest network \"Servers\" (net-1): VLAN 100 on nex1. Managed by Nex Core; do not edit.\nauto nex1v100\niface nex1v100 inet manual\n    bridge_ports nex1.100\n"
	nic := func(name, mac, mode string) ManagementNIC {
		return ManagementNIC{Name: name, MAC: mac, Mode: mode}
	}
	management := func(name, mac string, vlan int) ManagementNIC {
		return ManagementNIC{Name: name, MAC: mac, Mode: "static", VLAN: vlan, Address: "192.0.2.10/24", Management: true}
	}
	for name, tc := range map[string]struct {
		setup    func(t *testing.T, root string)
		spec     ManagementNetworkSpec
		contains string
	}{
		"an interface this host does not have": {
			spec:     ManagementNetworkSpec{Interfaces: []ManagementNIC{management("nex9", "52:54:00:12:34:99", 0)}},
			contains: "nex9 does not exist on this host",
		},
		"the right name on the wrong card": {
			spec:     ManagementNetworkSpec{Interfaces: []ManagementNIC{management("nex0", "52:54:00:aa:bb:cc", 0)}},
			contains: "names a different card",
		},
		"disabling an uplink a guest network needs": {
			setup: func(t *testing.T, root string) {
				writeGuest(t, root, "nex-nex1v100", guestStanza)
			},
			spec:     ManagementNetworkSpec{Interfaces: []ManagementNIC{management("nex0", "52:54:00:12:34:56", 0), nic("nex1", "52:54:00:12:34:57", "disabled")}},
			contains: "carries registered guest networks (nex1.100) and cannot be disabled",
		},
		"taking the port a guest network is built on": {
			setup: func(t *testing.T, root string) {
				writeGuest(t, root, "nex-nex1v100", guestStanza)
			},
			spec:     ManagementNetworkSpec{Interfaces: []ManagementNIC{management("nex1", "52:54:00:12:34:57", 100)}},
			contains: "already the port of a registered guest network",
		},
		"a new uplink that belongs to another bridge": {
			setup: func(t *testing.T, root string) {
				if err := os.Symlink("../nex1v100", sysNet+"nex1/master"); err != nil {
					t.Fatal(err)
				}
			},
			spec:     ManagementNetworkSpec{Interfaces: []ManagementNIC{management("nex1", "52:54:00:12:34:57", 0)}},
			contains: "already a port of bridge nex1v100",
		},
		"moving an uplink the host cannot identify, under attached guests": {
			setup: func(t *testing.T, root string) {
				managementSysfs(t, "vnet0")
				// A Nex-rendered file that names no bridge_ports: the engine has no record of
				// which port to detach, and a guest tap is on the bridge.
				current := readFile(t, filepath.Join(root, "etc/network/interfaces"))
				if err := os.WriteFile(filepath.Join(root, "etc/network/interfaces"),
					[]byte(strings.ReplaceAll(current, "    bridge_ports nex0\n", "")), 0644); err != nil {
					t.Fatal(err)
				}
			},
			spec:     ManagementNetworkSpec{Interfaces: []ManagementNIC{management("nex0", "52:54:00:12:34:56", 10)}},
			contains: "guests are attached to it (nex0, vnet0)",
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, dir, _ := managementRoot(t)
			if tc.setup != nil {
				tc.setup(t, root)
			}
			_, err := StageManagementNetwork(dir, tc.spec, "op-1", 0, 0)
			if err == nil {
				t.Fatal("the spec was staged")
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Fatalf("refusal %q does not contain %q", err, tc.contains)
			}
			if _, statErr := os.Stat(managementRecordPath(dir)); statErr == nil {
				t.Fatal("a refused stage must leave no record")
			}
		})
	}
	// The same guest network does not block an edit that leaves its uplink alone.
	root, dir, _ := managementRoot(t)
	writeGuest(t, root, "nex-nex1v100", guestStanza)
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
		t.Fatalf("an unrelated edit was refused: %v", err)
	}
}

func writeGuest(t *testing.T, root, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "etc/network/interfaces.d", name), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

// Re-sending the same operation id with a different spec is not a retry: answering "succeeded"
// would report on the recorded change while the operator is looking at the one they just sent.
func TestManagementNetworkStageReplayWithADifferentSpecIsAConflict(t *testing.T) {
	_, dir, _ := managementRoot(t)
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil {
		t.Fatal(err)
	}
	changed := staticSpec()
	changed.Interfaces[0].Address = "192.0.2.11/24"
	if _, err := StageManagementNetwork(dir, changed, "op-1", 0, 0); !errors.Is(err, ErrManagementNetworkConflict) {
		t.Fatalf("a replay carrying a different spec must be a conflict: %v", err)
	}
	rec, err := loadManagementRecord(dir)
	if err != nil || rec.Spec.Interfaces[0].Address != "192.0.2.10/24" {
		t.Fatalf("the staged change was overwritten: %v %+v", err, rec)
	}
	if again, err := StageManagementNetwork(dir, staticSpec(), "op-1", 0, 0); err != nil || again.Stage != protocol.ManagementNetworkStaged {
		t.Fatalf("an exact retry must still replay: %v", err)
	}
}
func TestManagementNetworkIPv6RoundTrip(t *testing.T) {
	spec := ManagementNetworkSpec{Interfaces: []ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:00:00:01", Mode: "dhcp", Management: true, IPv6Address: "2001:db8::1/64"},
		{Name: "nex1", MAC: "52:54:00:00:00:02", Mode: "disabled", VLAN: 12, IPv6Address: "2001:db8:1::1/64"},
	}}
	files, err := RenderManagementNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ParseManagementNetworkSpec(*files.Interfaces, files.Resolv)
	if !ok {
		t.Fatalf("cannot parse rendered configuration: %s", *files.Interfaces)
	}
	if len(got.Interfaces) != 2 || got.Interfaces[0].IPv6Address != spec.Interfaces[0].IPv6Address || got.Interfaces[1].IPv6Address != spec.Interfaces[1].IPv6Address || got.Interfaces[1].VLAN != 12 {
		t.Fatalf("IPv6 lost in round trip: %+v", got)
	}
	spec.Interfaces[1].IPv6Address = "fe80::1/64"
	if ValidateManagementNetworkSpec(spec) == nil {
		t.Fatal("link-local address accepted")
	}
	spec.Interfaces[1].IPv6Address = "2001:db8::1/96"
	if ValidateManagementNetworkSpec(spec) == nil {
		t.Fatal("duplicate address accepted")
	}
}
func TestManagementIPv6ApplyAndRollback(t *testing.T) {
	root, dir, commands := managementRoot(t)
	spec := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "dhcp", Management: true, IPv6Address: "2001:db8::1/64"}}}
	if _, err := StageManagementNetwork(dir, spec, "ipv6-op", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(context.Background(), dir, "ipv6-op"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(commands(), "\n"), "ip -6 addr replace 2001:db8::1/64 dev br0") {
		t.Fatalf("missing apply: %v", commands())
	}
	overrideRecordedIP(t, `case "$*" in *'addr show'*) echo '[{"addr_info":[{"local":"2001:db8::1","prefixlen":64}]}]' ;; esac`)
	if _, err := RollbackManagementNetwork(context.Background(), dir, "test"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(commands(), "\n"), "ip -6 addr del 2001:db8::1/64 dev br0") {
		t.Fatalf("missing rollback: %v", commands())
	}
	if strings.Contains(readFile(t, filepath.Join(root, "etc/network/interfaces")), "2001:db8::1") {
		t.Fatal("rollback retained address")
	}
}
func TestManagementIPv6VLANRollbackOwnership(t *testing.T) {
	managementSysfs(t)
	commands := recordCommands(t, "ip")
	overrideRecordedIP(t, `case "$*" in *'addr show'*) echo '[{"addr_info":[]}]' ;; esac`)
	device := "nex1.12"
	if err := os.MkdirAll(sysNet+device, 0755); err != nil {
		t.Fatal(err)
	}
	rec := &ManagementNetworkRecord{OperationID: "op-1", IPv6CreatedVLANs: []string{device}}
	if err := cleanupManagementIPv6VLANs(context.Background(), rec); err == nil {
		t.Fatal("foreign VLAN removed")
	}
	if len(commands()) != 0 {
		t.Fatalf("foreign VLAN touched: %v", commands())
	}
	if err := os.WriteFile(sysNet+device+"/ifalias", []byte(managementIPv6VLANAlias(rec)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sysNet+device+"/upper_vnet0", nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := cleanupManagementIPv6VLANs(context.Background(), rec); err == nil {
		t.Fatal("VLAN with dependent port removed")
	}
	if err := os.Remove(sysNet + device + "/upper_vnet0"); err != nil {
		t.Fatal(err)
	}
	if err := cleanupManagementIPv6VLANs(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(commands(), "\n"), "ip link del dev nex1.12") {
		t.Fatalf("owned empty VLAN not removed: %v", commands())
	}
}
func TestManagementIPv6VLANRollbackAfterRestart(t *testing.T) {
	managementSysfs(t)
	commands := recordCommands(t, "ip")
	overrideRecordedIP(t, `case "$*" in *'addr show'*) echo '[{"addr_info":[]}]' ;; esac`)
	rec := &ManagementNetworkRecord{OperationID: "op-restart", IPv6CreatedVLANs: []string{"nex1.12"}}
	dir := t.TempDir()
	if err := saveManagementRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	restored, err := loadManagementRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sysNet+"nex1.12", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sysNet+"nex1.12/ifalias", []byte(managementIPv6VLANAlias(restored)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := cleanupManagementIPv6VLANs(context.Background(), restored); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(commands(), "\n"), "ip link del dev nex1.12") {
		t.Fatal("restart lost VLAN ownership")
	}
}
func TestManagementNetworkRefusesBondAndMemberConfiguration(t *testing.T) {
	_, dir, _ := managementRoot(t)
	if err := os.MkdirAll(sysNet+"nex1/bonding", 0755); err != nil {
		t.Fatal(err)
	}
	spec := staticSpec()
	if _, err := StageManagementNetwork(dir, spec, "bond-stage", 0, 0); err == nil || !strings.Contains(err.Error(), "bond") {
		t.Fatalf("bond accepted: %v", err)
	}
	if err := os.Remove(sysNet + "nex1/bonding"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sysNet+"bond0/bonding", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../bond0", sysNet+"nex1/master"); err != nil {
		t.Fatal(err)
	}
	if _, err := StageManagementNetwork(dir, spec, "bond-member-stage", 0, 0); err == nil || !strings.Contains(err.Error(), "belongs to bond") {
		t.Fatalf("bond member accepted: %v", err)
	}
}
func TestManagementBondRenderPreservesOwnedStanza(t *testing.T) {
	spec := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "bond0", BondID: "bond-1", MAC: "02:00:00:00:00:01", Mode: "dhcp", Management: true}}}
	files, err := RenderManagementNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(*files.Interfaces, "iface bond0 inet manual") || !strings.Contains(*files.Interfaces, "bridge_ports bond0") {
		t.Fatalf("competing bond stanza: %s", *files.Interfaces)
	}
	got, ok := ParseManagementNetworkSpec(*files.Interfaces, files.Resolv)
	if !ok || len(got.Interfaces) != 1 || got.Interfaces[0].BondID != "bond-1" {
		t.Fatalf("bond identity lost: %+v", got)
	}
	spec.Bond = &protocol.BondRequest{}
	if _, err = RenderManagementNetwork(spec); err == nil {
		t.Fatal("unprepared bond mutation accepted")
	}
}
func TestManagementEditPreservesPrivateTransport(t *testing.T) {
	spec := staticSpec()
	files, err := RenderManagementNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	network := protocol.NetworkRegistration{HostID: "host-1", Private: &protocol.PrivateNetwork{Bindings: []protocol.PrivateBinding{{HostID: "host-1", Interface: "br0", Address: "192.0.2.10"}}}}
	if err := validateManagementPrivateChanges([]protocol.NetworkRegistration{network}, *files.Interfaces, spec); err != nil {
		t.Fatal(err)
	}
	changed := staticSpec()
	changed.Interfaces[0].Address = "192.0.2.20/24"
	if err := validateManagementPrivateChanges([]protocol.NetworkRegistration{network}, *files.Interfaces, changed); err == nil {
		t.Fatal("changed private transport accepted")
	}
	changed = staticSpec()
	changed.Interfaces = changed.Interfaces[1:]
	if err := validateManagementPrivateChanges([]protocol.NetworkRegistration{network}, *files.Interfaces, changed); err == nil {
		t.Fatal("removed private transport accepted")
	}
	if err := validateManagementPrivateChanges([]protocol.NetworkRegistration{network}, "foreign", spec); err == nil {
		t.Fatal("unknown prior configuration accepted")
	}
}

// A secondary NIC with an IPv4-only VLAN must keep its VLAN across render and parse, or a
// private transport bound to its VLAN device looks like it vanished on every later edit.
func TestManagementParseKeepsIPv4VLANOnSecondaryNIC(t *testing.T) {
	spec := staticSpec()
	spec.Interfaces[1] = ManagementNIC{Name: "nex1", MAC: "52:54:00:12:34:57", Mode: "static", VLAN: 20, Address: "198.51.100.5/24"}
	files, err := RenderManagementNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ParseManagementNetworkSpec(*files.Interfaces, files.Resolv)
	if !ok || !reflect.DeepEqual(got.Interfaces[1], spec.Interfaces[1]) {
		t.Fatalf("secondary VLAN NIC lost in parse: %+v\n%s", got.Interfaces, *files.Interfaces)
	}
	network := protocol.NetworkRegistration{HostID: "host-1", Private: &protocol.PrivateNetwork{Bindings: []protocol.PrivateBinding{{HostID: "host-1", Interface: "nex1.20", Address: "198.51.100.5"}}}}
	if err := validateManagementPrivateChanges([]protocol.NetworkRegistration{network}, *files.Interfaces, spec); err != nil {
		t.Fatalf("unchanged VLAN transport refused: %v", err)
	}
}

// A spec that lists a bond NIC with no address is not a bond change, so apply must not demand
// bond authority for it.
func TestManagementApplyAcceptsUnaddressedBondNIC(t *testing.T) {
	_, dir, _ := managementRoot(t)
	spec := staticSpec()
	spec.Interfaces[2].BondID = "bond-1"
	if err := os.MkdirAll(sysNet+"nex2/bonding", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sysNet+"nex2/ifalias", []byte("nex-bond:bond-1"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := StageManagementNetwork(dir, spec, "op-unaddressed", 0, 0); err != nil {
		t.Fatal(err)
	}
	if rec, err := ApplyManagementNetwork(context.Background(), dir, "op-unaddressed"); err != nil || rec.Stage != protocol.ManagementNetworkApplied {
		t.Fatalf("apply refused: %v %+v", err, rec)
	}
}

// Rollback of an ordinary address change must not wait behind a long managed operation.
func TestManagementRecoverIgnoresManagedLockForPlainChange(t *testing.T) {
	_, dir, _ := managementRoot(t)
	ctx := context.Background()
	if _, err := StageManagementNetwork(dir, staticSpec(), "op-plain", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(ctx, dir, "op-plain"); err != nil {
		t.Fatal(err)
	}
	held, err := (&Engine{config: Config{StateDir: filepath.Join(dir, JournalDir)}}).lock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock(held)
	fakeUptime += 31 * time.Minute
	timed, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if rec, err := RecoverManagementNetwork(timed, dir); err != nil || rec.Stage != managementRolledBack {
		t.Fatalf("rollback blocked on the managed lock: %v %+v", err, rec)
	}
}

// A record that cannot be read must fail the call without leaving the management mutex held,
// or every later probe-tick recovery would block forever.
func TestManagementRecoverUnreadableRecordReleasesLocks(t *testing.T) {
	_, dir, _ := managementRoot(t)
	os.MkdirAll(filepath.Dir(managementRecordPath(dir)), 0700)
	if err := os.WriteFile(managementRecordPath(dir), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		done := make(chan error, 1)
		go func() { _, err := RecoverManagementNetwork(context.Background(), dir); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("unreadable record accepted")
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("call %d blocked: a lock leaked", i+1)
		}
	}
}

// A crash between creating an owned IPv6 VLAN and naming it leaves it unaliased; rollback
// must still be able to remove it, but never a same-named VLAN sitting on another NIC.
func TestManagementIPv6VLANCrashBeforeAliasIsCleaned(t *testing.T) {
	managementSysfs(t)
	commands := recordCommands(t, "ip")
	overrideRecordedIP(t, `case "$*" in '-d -j link show dev nex1.12') echo '[{"linkinfo":{"info_kind":"vlan","info_data":{"id":12}}}]' ;; *'addr show'*) echo '[{"addr_info":[]}]' ;; esac`)
	rec := &ManagementNetworkRecord{OperationID: "op-crash", IPv6CreatedVLANs: []string{"nex1.12"}, Spec: ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex1", MAC: "52:54:00:12:34:57", Mode: "disabled", VLAN: 12, IPv6Address: "2001:db8::2/64"}}}}
	if err := os.MkdirAll(sysNet+"nex1.12", 0755); err != nil {
		t.Fatal(err)
	}
	if err := cleanupManagementIPv6VLANs(context.Background(), rec); err == nil {
		t.Fatal("unaliased VLAN not on the recorded NIC was removed")
	}
	if err := os.WriteFile(sysNet+"nex1.12/lower_nex1", nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := cleanupManagementIPv6VLANs(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(commands(), "\n"), "ip link del dev nex1.12") {
		t.Fatalf("crash-window VLAN not removed: %v", commands())
	}
}

// Cancelling a staged bond change must discard the never-applied child identity. Finalizing it
// would write a terminal receipt and poison a later Apply that reuses the same OperationID.
func TestCancelStagedBondDoesNotFinalizeChild(t *testing.T) {
	ctx := context.Background()
	_, dir, _ := managementRoot(t)
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := protocol.BondRequest{OperationID: "bond-child-1", HostID: "host-1", Action: "create", Bond: bond}
	mutation := &managementBondMutation{
		Request:       request,
		Binding:       binding,
		CandidatePort: "bond0",
		Bridge:        managementBridgeConfig{Port: "nex0", MAC: "52:54:00:12:34:56"},
		Config:        bondConfig(bond, binding),
		Members: []bondMemberBefore{
			{Name: "nex0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500},
			{Name: "nex1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500},
		},
	}
	previous, err := snapshotManagementFiles()
	if err != nil {
		t.Fatal(err)
	}
	if err := saveManagementRecord(dir, &ManagementNetworkRecord{
		OperationID:   "op-stage-bond",
		Stage:         protocol.ManagementNetworkStaged,
		Spec:          staticSpec(),
		Previous:      previous,
		BondMutation:  mutation,
		WindowSeconds: 300,
	}); err != nil {
		t.Fatal(err)
	}
	cancelled, err := CancelManagementNetwork(ctx, dir, "op-stage-bond")
	if err != nil || cancelled.Stage != managementCancelled || cancelled.BondMutation != nil || len(cancelled.BondFiles) != 0 {
		t.Fatalf("staged cancel must drop never-applied bond work: %v %+v", err, cancelled)
	}
	child := filepath.Join(dir, JournalDir, request.OperationID+".json")
	if _, err := os.Stat(child); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("staged cancel wrote a bond child receipt")
	}
	if _, err := RecoverManagementNetwork(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(child); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recovery finalized a never-applied bond child")
	}
}

// When bond undo fails after /etc is restored, the previous IPv6 addresses and any VLANs this
// operation created must still be cleaned up; otherwise the host keeps the new live IPv6 path.
func TestRollbackRestoresIPv6WhenBondUndoFails(t *testing.T) {
	ctx := context.Background()
	root, dir, commands := managementRoot(t)
	overrideRecordedIP(t, `case "$*" in *-6*'addr show'*) echo '[{"addr_info":[{"local":"2001:db8::1","prefixlen":64},{"local":"2001:db8:1::1","prefixlen":64}]}]' ;; *'addr show'*) echo '[{"addr_info":[]}]' ;; esac`)
	previous := readFile(t, filepath.Join(root, "etc/network/interfaces"))
	spec := ManagementNetworkSpec{Interfaces: []ManagementNIC{
		{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "dhcp", Management: true, IPv6Address: "2001:db8::1/64"},
		{Name: "nex1", MAC: "52:54:00:12:34:57", Mode: "disabled", VLAN: 12, IPv6Address: "2001:db8:1::1/64"},
	}}
	files, err := RenderManagementNetwork(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeManagementFiles(files); err != nil {
		t.Fatal(err)
	}
	snap, err := snapshotManagementFiles()
	if err != nil {
		t.Fatal(err)
	}
	// Snapshot currently points at the new files; rebuild Previous as the pre-change installer config.
	prevCopy := *snap
	prevInterfaces := previous
	prevCopy.Interfaces = &prevInterfaces
	device := "nex1.12"
	if err := os.MkdirAll(sysNet+device, 0755); err != nil {
		t.Fatal(err)
	}
	rec := &ManagementNetworkRecord{
		OperationID:      "ipv6-bond-op",
		Stage:            protocol.ManagementNetworkApplied,
		Spec:             spec,
		Previous:         &prevCopy,
		IPv6CreatedVLANs: []string{device},
		WindowSeconds:    60,
		AppliedAt:        time.Now().UTC(),
		Deadline:         time.Now().UTC().Add(time.Hour),
	}
	if err := os.WriteFile(sysNet+device+"/ifalias", []byte(managementIPv6VLANAlias(rec)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sysNet+"bond0/bonding", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sysNet+"bond0/ifalias", []byte("nex-bond:bond-1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sysNet+"bond0/bonding/slaves", []byte("nex0 nex1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{"nex0", "nex1"} {
		_ = os.Remove(sysNet + member + "/master")
		if err := os.Symlink("../bond0", sysNet+member+"/master"); err != nil {
			t.Fatal(err)
		}
	}
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:12:34:56"}, {Name: "nex1", PermanentMAC: "52:54:00:12:34:57"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := protocol.BondRequest{OperationID: "bond-child-ipv6", HostID: "host-1", Action: "create", Bond: bond}
	rec.BondMutation = &managementBondMutation{
		Request:       request,
		Binding:       binding,
		CandidatePort: "bond0",
		Bridge:        managementBridgeConfig{Port: "nex0", MAC: "52:54:00:12:34:56"},
		Config:        bondConfig(bond, binding),
		Members: []bondMemberBefore{
			{Name: "nex0", PermanentMAC: binding.Members[0].PermanentMAC, MAC: binding.Members[0].PermanentMAC, MTU: 1500, Up: true},
			{Name: "nex1", PermanentMAC: binding.Members[1].PermanentMAC, MAC: binding.Members[1].PermanentMAC, MTU: 1500, Up: true},
		},
	}
	if err := saveManagementRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	setForTest(t, &managementBondRun, func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "ethtool" && len(args) >= 2 {
			mac := map[string]string{"nex0": "52:54:00:12:34:56", "nex1": "52:54:00:12:34:57"}[args[1]]
			return []byte("Permanent address: " + mac), nil
		}
		return nil, errors.New("bond undo failed")
	})
	if _, err := RollbackManagementNetwork(ctx, dir, "test"); err == nil {
		t.Fatal("bond undo failure was not reported")
	} else if !strings.Contains(err.Error(), "bond undo failed") {
		t.Fatalf("expected bond undo failure, got %v", err)
	}
	if got := readFile(t, filepath.Join(root, "etc/network/interfaces")); got != previous {
		t.Fatalf("files must already be restored:\n%s", got)
	}
	log := strings.Join(commands(), "\n")
	if !strings.Contains(log, "ip -6 addr del 2001:db8::1/64 dev br0") {
		t.Fatalf("previous IPv6 path was not restored: %s", log)
	}
	if !strings.Contains(log, "ip link del dev nex1.12") {
		t.Fatalf("created IPv6 VLAN was not cleaned up: %s", log)
	}
	stayed, err := loadManagementRecord(dir)
	if err != nil || stayed.Stage != protocol.ManagementNetworkApplied {
		t.Fatalf("failed bond undo must stay retryable: %v %+v", err, stayed)
	}
}

func TestManagementBondEmptyIPv4Inventory(t *testing.T) {
	for _, input := range []string{"[]", "null", "{}", "[{}]", "not json"} {
		present, err := managementAddressPresent([]byte(input), "198.51.100.5/24")
		if input == "[]" {
			if err != nil || present {
				t.Fatalf("empty inventory: %v %v", present, err)
			}
		} else if err == nil {
			t.Fatalf("invalid inventory accepted: %s", input)
		}
	}
}

func TestManagementTerminalRecordDoesNotWaitForNativeOperation(t *testing.T) {
	for _, stage := range []string{protocol.ManagementNetworkConfirmed, protocol.ManagementNetworkRolledBack} {
		t.Run(stage, func(t *testing.T) {
			_, dir, _ := managementRoot(t)
			engine := NewManaged(filepath.Join(dir, JournalDir))
			if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			lock, err := (&Engine{config: Config{StateDir: engine.stateDir}}).lock(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer unlock(lock)
			rec := &ManagementNetworkRecord{Stage: stage, BondFiles: []managementBondFile{{Device: "bond0"}}}
			if err := saveManagementRecord(dir, rec); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if _, err := RecoverManagementNetwork(ctx, dir); err != nil {
				t.Fatalf("terminal recovery waited for native lock: %v", err)
			}
		})
	}
}

func TestManagementAddressStageDoesNotWaitForNativeOperation(t *testing.T) {
	_, dir, _ := managementRoot(t)
	engine := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := (&Engine{config: Config{StateDir: engine.stateDir}}).lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := StageManagementNetwork(dir, staticSpec(), "stage-unblocked", 0, 0); done <- err }()
	select {
	case err := <-done:
		unlock(lock)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(100 * time.Millisecond):
		unlock(lock)
		<-done
		t.Fatal("address staging waited for native lock")
	}
}

func TestManagementRollbackDoesNotRestartRestoredBridge(t *testing.T) {
	_, dir, commands := managementRoot(t)
	if _, err := StageManagementNetwork(dir, staticSpec(), "rollback-retry", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(context.Background(), dir, "rollback-retry"); err != nil {
		t.Fatal(err)
	}
	rec, err := loadManagementRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec.IPv6CreatedVLANs = []string{"nex1.12"}
	if err := os.MkdirAll(sysNet+"nex1.12", 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveManagementRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := RollbackManagementNetwork(context.Background(), dir, "test retry"); err == nil {
		t.Fatal("foreign VLAN cleanup unexpectedly succeeded")
	}
	before := len(commands())
	if _, err := RecoverManagementNetwork(context.Background(), dir); err == nil {
		t.Fatal("foreign VLAN cleanup unexpectedly succeeded")
	}
	for _, cmd := range commands()[before:] {
		if strings.Contains(cmd, "addr flush dev br0") || strings.Contains(cmd, "dhcpcd -n br0") {
			t.Fatalf("restored bridge disturbed on retry: %s", cmd)
		}
	}
}

func TestManagementFailedApplyUsesFreshRollbackContext(t *testing.T) {
	_, dir, _ := managementRoot(t)
	if _, err := StageManagementNetwork(dir, staticSpec(), "cancelled-apply", 0, 0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := ApplyManagementNetwork(ctx, dir, "cancelled-apply")
	if err == nil {
		t.Fatal("cancelled apply succeeded")
	}
	rec, readErr := loadManagementRecord(dir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	// Native lock admission may reject an already-cancelled request before applying.
	if rec.Stage == protocol.ManagementNetworkApplied {
		t.Fatalf("cancelled apply left rollback outstanding: %v", err)
	}
	if !strings.Contains(err.Error(), context.Canceled.Error()) {
		t.Fatalf("missing cancellation: %v", err)
	}
}

func TestManagementInterruptedApplyRecoversBeforeDeadline(t *testing.T) {
	_, dir, _ := managementRoot(t)
	if _, err := StageManagementNetwork(dir, staticSpec(), "interrupted-apply", 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyManagementNetwork(context.Background(), dir, "interrupted-apply"); err != nil {
		t.Fatal(err)
	}
	rec, err := loadManagementRecord(dir)
	if err != nil {
		t.Fatal(err)
	}
	rec.ApplyIncomplete = true
	if err := saveManagementRecord(dir, rec); err != nil {
		t.Fatal(err)
	}
	if err := ManagementConnectivityForTests(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := ConfirmManagementNetwork(dir, "interrupted-apply"); err == nil {
		t.Fatal("interrupted apply was confirmed")
	}
	rec, err = RecoverManagementNetwork(context.Background(), dir)
	if err != nil || rec.Stage != protocol.ManagementNetworkRolledBack {
		t.Fatalf("interrupted apply was not restored immediately: %+v %v", rec, err)
	}
}

func TestManagementIPv6OwnedVLANWithBootAndRAAddresses(t *testing.T) {
	for _, alias := range []bool{true, false} {
		t.Run(map[bool]string{true: "router-advertisement", false: "reboot-ipv4"}[alias], func(t *testing.T) {
			managementSysfs(t)
			commands := recordCommands(t, "ip")
			overrideRecordedIP(t, `case "$*" in '-d -j link show dev nex1.12') echo '[{"linkinfo":{"info_kind":"vlan","info_data":{"id":12}}}]' ;; *'addr show'*) echo '[{"addr_info":[{"scope":"global","local":"198.51.100.5"},{"scope":"global","local":"2001:db8::abcd"}]}]' ;; esac`)
			rec := &ManagementNetworkRecord{OperationID: "owned-vlan", IPv6CreatedVLANs: []string{"nex1.12"}, Spec: ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex1", VLAN: 12, Mode: "static", Address: "198.51.100.5/24", IPv6Address: "2001:db8::5/64"}}}}
			if err := os.MkdirAll(sysNet+"nex1.12", 0700); err != nil {
				t.Fatal(err)
			}
			if alias {
				if err := os.WriteFile(sysNet+"nex1.12/ifalias", []byte(managementIPv6VLANAlias(rec)), 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(sysNet+"nex1.12/lower_nex1", nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := cleanupManagementIPv6VLANs(context.Background(), rec); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(commands(), "\n"), "ip link del dev nex1.12") {
				t.Fatal("owned VLAN retained global addresses")
			}
		})
	}
}

func TestManagementIPv6VLANRaisesAndRestoresDisabledLower(t *testing.T) {
	_, dir, commands := managementRoot(t)
	if err := os.WriteFile(sysNet+"nex1/flags", []byte("0x0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	bin := strings.Split(os.Getenv("PATH"), ":")[0]
	script := `#!/bin/sh
printf '%s\n' "ip $*" >> "$FAKE_LOG"
case "$*" in
  'link set nex1 up') touch "$FAKE_SYS/nex1/raised" ;;
  'link add link nex1 name nex1.12 type vlan id 12')
    test -f "$FAKE_SYS/nex1/raised" || exit 1
    mkdir "$FAKE_SYS/nex1.12"
    touch "$FAKE_SYS/nex1.12/lower_nex1" ;;
  'link set dev nex1.12 alias '*) printf '%s' "$6" > "$FAKE_SYS/nex1.12/ifalias" ;;
  'link set nex1.12 up') test -f "$FAKE_SYS/nex1/raised" || exit 1 ;;
  *'addr show'*) echo '[{"addr_info":[]}]' ;;
  'link del dev nex1.12') rm -rf "$FAKE_SYS/nex1.12" ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "ip"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FAKE_LOG", filepath.Join(bin, "commands.log"))
	t.Setenv("FAKE_SYS", sysNet)
	spec := ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex0", MAC: "52:54:00:12:34:56", Mode: "dhcp", Management: true}, {Name: "nex1", MAC: "52:54:00:12:34:57", Mode: "disabled", VLAN: 12, IPv6Address: "2001:db8:12::5/64"}}}
	if _, err := StageManagementNetwork(dir, spec, "disabled-lower", 0, 0); err != nil {
		t.Fatal(err)
	}
	rec, err := ApplyManagementNetwork(context.Background(), dir, "disabled-lower")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.IPv6RaisedLinks) != 1 || rec.IPv6RaisedLinks[0] != "nex1" {
		t.Fatalf("prior down state not persisted: %+v", rec.IPv6RaisedLinks)
	}
	if _, err := RollbackManagementNetwork(context.Background(), dir, "restore disabled link"); err != nil {
		t.Fatal(err)
	}
	log := strings.Join(commands(), "\n")
	if !strings.Contains(log, "ip link set nex1 down") {
		t.Fatalf("prior link state not restored: %s", log)
	}
}

func TestManagementBondStageHonorsCancellation(t *testing.T) {
	_, dir, _ := managementRoot(t)
	engine := NewManaged(filepath.Join(dir, JournalDir))
	if err := os.MkdirAll(engine.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := (&Engine{config: Config{StateDir: engine.stateDir}}).lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock(lock)
	spec := staticSpec()
	spec.Interfaces[0].BondID = "bond-1"
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = StageManagementNetworkAdmitted(ctx, dir, spec, "cancel-stage", 0, 0, nil)
	if err != context.DeadlineExceeded {
		t.Fatalf("native staging ignored cancellation: %v", err)
	}
}

func TestManagementIPv6VLANRefusesChangedNativeIdentity(t *testing.T) {
	for _, test := range []struct{ name, alias, inventory string }{
		{"wrong-tag", "", `[{"linkinfo":{"info_kind":"vlan","info_data":{"id":13}}}]`},
		{"wrong-type", "", `[{"linkinfo":{"info_kind":"dummy","info_data":{"id":12}}}]`},
		{"foreign-alias", "foreign", `[{"linkinfo":{"info_kind":"vlan","info_data":{"id":12}}}]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			managementSysfs(t)
			commands := recordCommands(t, "ip")
			overrideRecordedIP(t, `printf '%s' "$FAKE_INVENTORY"`)
			t.Setenv("FAKE_INVENTORY", test.inventory)
			if err := os.MkdirAll(sysNet+"nex1.12", 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sysNet+"nex1.12/lower_nex1", nil, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(sysNet+"nex1.12/ifalias", []byte(test.alias), 0600); err != nil {
				t.Fatal(err)
			}
			rec := &ManagementNetworkRecord{OperationID: "native-drift", IPv6CreatedVLANs: []string{"nex1.12"}, Spec: ManagementNetworkSpec{Interfaces: []ManagementNIC{{Name: "nex1", VLAN: 12, Mode: "disabled"}}}}
			if err := cleanupManagementIPv6VLANs(context.Background(), rec); err == nil {
				t.Fatal("changed native identity accepted")
			}
			for _, command := range commands() {
				if strings.Contains(command, "link del") {
					t.Fatalf("foreign device deleted: %s", command)
				}
			}
		})
	}
}
