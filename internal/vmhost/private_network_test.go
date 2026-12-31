// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func stubPrivateFirewallVerification(t *testing.T) {
	t.Helper()
	old := privateFirewallVerify
	privateFirewallVerify = func(context.Context, []byte, []protocol.NetworkRegistration, string) error { return nil }
	t.Cleanup(func() { privateFirewallVerify = old })
}

func TestPrivateTransportAddressAndMTU(t *testing.T) {
	for _, tc := range []struct {
		name, address, present string
		pathMTU, mtu           int
		wantError              bool
	}{
		{"IPv4 fits", "192.0.2.1", "192.0.2.1/24", 1500, 1450, false},
		{"IPv4 too small", "192.0.2.1", "192.0.2.1/24", 1499, 1450, true},
		{"IPv6 fits", "2001:db8::1", "2001:db8::1/64", 1520, 1450, false},
		{"IPv6 too small", "2001:db8::1", "2001:db8::1/64", 1500, 1450, true},
		{"address changed", "192.0.2.1", "192.0.2.2/24", 1500, 1450, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, network, err := net.ParseCIDR(tc.present)
			if err != nil {
				t.Fatal(err)
			}
			ip, _, _ := net.ParseCIDR(tc.present)
			network.IP = ip
			err = checkPrivateTransportAddress(tc.mtu, protocol.PrivateBinding{Address: tc.address}, tc.pathMTU, []net.Addr{network})
			if (err != nil) != tc.wantError {
				t.Fatalf("got %v, want error %v", err, tc.wantError)
			}
		})
	}
}

func TestPrivateFirewallCoversAllVNIsBeforeDrops(t *testing.T) {
	networks := []protocol.NetworkRegistration{
		{ID: "net-a", Private: &protocol.PrivateNetwork{VNI: 101, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth0", Address: "192.0.2.2"}}}},
		{ID: "net-b", Private: &protocol.PrivateNetwork{VNI: 102, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "c", Interface: "eth1", Address: "192.0.2.3"}}}},
	}
	rules, err := privateFirewallRuleset(networks, "a")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"iifname \"eth0\" ip saddr 192.0.2.2 ip daddr 192.0.2.1", "@th,96,24 101", "ip saddr 192.0.2.3", "@th,96,24 102", "udp length >= 16", "@th,64,32 0x08000000", "meta l4proto udp udp dport 4789 drop"} {
		if !strings.Contains(rules, want) {
			t.Fatalf("rules missing %q: %s", want, rules)
		}
	}
	if strings.Index(rules, "@th,96,24 102") > strings.Index(rules, "udp dport 4789 drop") {
		t.Fatal("default drop precedes another network's allow")
	}
	networks[1].Private.VNI = 101
	if _, err := privateFirewallRuleset(networks, "a"); err == nil {
		t.Fatal("duplicate VNI accepted")
	}
}

func TestPrivateFirewallReportsInstallFailure(t *testing.T) {
	previous, previousRun := privateFirewallRun, privateNetworkRun
	privateNetworkRun = func(context.Context, string, ...string) ([]byte, error) { return []byte(`{"nftables":[]}`), nil }
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) {
		return []byte("failure"), errors.New("exit status")
	}
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun = previous, previousRun })
	if err := applyPrivateFirewall(context.Background(), nil, "host-a"); err == nil {
		t.Fatal("firewall failure was ignored")
	}
}

func TestPrivateFirewallFailureClosesExistingOwnedTunnel(t *testing.T) {
	oldFirewall, oldRun := privateFirewallRun, privateNetworkRun
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun = oldFirewall, oldRun })
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(root+string(os.PathSeparator), root+string(os.PathSeparator))
	t.Cleanup(restore)
	_, tunnel := PrivateNetworkDevices("net-1")
	if err := os.MkdirAll(filepath.Join(root, tunnel), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, tunnel, "ifalias"), []byte("nex-private:net-1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, tunnel, "flags"), []byte("0x1"), 0644); err != nil {
		t.Fatal(err)
	}
	closed := false
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) {
		return nil, errors.New("policy failed")
	}
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if name == "ip" && strings.Join(args, " ") == "link set dev "+tunnel+" down" {
			closed = true
			return nil, os.WriteFile(filepath.Join(root, tunnel, "flags"), []byte("0x0"), 0644)
		}
		return nil, errors.New("unexpected command")
	}
	network := protocol.NetworkRegistration{ID: "net-1", Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}}
	if err := applyPrivateFirewall(context.Background(), []protocol.NetworkRegistration{network}, "a"); err == nil || !closed {
		t.Fatalf("firewall failure did not close the tunnel: %v", err)
	}
}

func TestPrivateFirewallRefusesForeignTable(t *testing.T) {
	oldFirewall, oldRun := privateFirewallRun, privateNetworkRun
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun = oldFirewall, oldRun })
	privateNetworkRun = func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`{"nftables":[{"table":{"family":"inet","name":"nex_private","comment":"other owner"}}]}`), nil
	}
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) {
		t.Fatal("foreign firewall table was changed")
		return nil, nil
	}
	if err := applyPrivateFirewall(context.Background(), nil, "a"); err == nil {
		t.Fatal("foreign table accepted")
	}
}

func TestPrivateFirewallRecognizesOwnedTable(t *testing.T) {
	old := privateNetworkRun
	t.Cleanup(func() { privateNetworkRun = old })
	privateNetworkRun = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "-j list tables" {
			return []byte(`{"nftables":[{"table":{"family":"inet","name":"nex_private"}}]}`), nil
		}
		return []byte(`{"nftables":[{"rule":{"family":"inet","table":"nex_private","chain":"owner","comment":"Nex Core private networks"}}]}`), nil
	}
	if err := checkPrivateFirewallOwnership(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateFirewallReadbackRejectsChangedRules(t *testing.T) {
	old := privateNetworkRun
	t.Cleanup(func() { privateNetworkRun = old })
	const rule = `{"family":"inet","table":"nex_private","chain":"input","expr":[{"drop":null}]}`
	echo := []byte(`{"nftables":[{"add":{"rule":` + rule + `}}]}`)
	readback := `{"nftables":[{"chain":{"family":"inet","table":"nex_private","name":"input","type":"filter","hook":"input","policy":"accept","prio":0}},{"rule":{"family":"inet","table":"nex_private","chain":"owner","comment":"Nex Core private networks","expr":[{"counter":null}]}},{"rule":` + rule + `}]}`
	privateNetworkRun = func(context.Context, string, ...string) ([]byte, error) { return []byte(readback), nil }
	networks := []protocol.NetworkRegistration{{Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}}}
	if err := verifyPrivateFirewall(context.Background(), echo, networks, "a"); err != nil {
		t.Fatal(err)
	}
	readback = strings.Replace(readback, `"drop":null`, `"accept":null`, 1)
	if err := verifyPrivateFirewall(context.Background(), echo, networks, "a"); err == nil {
		t.Fatal("changed rule accepted")
	}
}

func TestPrivateFirewallIPv6AndNoPeers(t *testing.T) {
	network := protocol.NetworkRegistration{ID: "net-1", Private: &protocol.PrivateNetwork{VNI: 9, MTU: 1430, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "2001:db8::1"}}}}
	rules, err := privateFirewallRuleset([]protocol.NetworkRegistration{network}, "a")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules, "meta l4proto udp udp dport 4789 drop") || strings.Contains(rules, " accept\n") {
		t.Fatalf("single-host firewall is not closed: %s", rules)
	}
}

func TestPrivateNetworkInstallsFirewallBeforeTunnelAndRollsBack(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldFirewall, oldRun, oldCheck := privateFirewallRun, privateNetworkRun, privateTransportCheck
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun, privateTransportCheck = oldFirewall, oldRun, oldCheck })
	var calls []string
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	privateFirewallRun = func(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		calls = append(calls, call)
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if call == "ip -j -d link show" {
			return []byte("[]"), nil
		}
		if strings.HasPrefix(call, "bridge fdb append") {
			return nil, errors.New("injected FDB failure")
		}
		return nil, nil
	}
	bridge, tunnel := PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth0", Address: "192.0.2.2"}}}}
	if err := ApplyPrivateNetwork(context.Background(), network, nil, "a"); err == nil {
		t.Fatal("FDB failure was ignored")
	}
	firewall, tunnelCreate := slices.Index(calls, "nft -j -e -f -"), slices.Index(calls, "ip link add "+tunnel+" type vxlan id 7 dev eth0 local 192.0.2.1 dstport 4789")
	if firewall < 0 || tunnelCreate < 0 || firewall > tunnelCreate {
		t.Fatalf("tunnel was created before firewall: %v", calls)
	}
	if !slices.Contains(calls, "ip link del "+tunnel) || !slices.Contains(calls, "ip link del "+bridge) {
		t.Fatalf("created devices were not rolled back: %v", calls)
	}
}

func TestPrivateNetworkRetainsFirewallAfterUncertainTunnelCreate(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldFirewall, oldRun, oldCheck := privateFirewallRun, privateNetworkRun, privateTransportCheck
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun, privateTransportCheck = oldFirewall, oldRun, oldCheck })
	var firewallCalls int
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) { firewallCalls++; return nil, nil }
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if call == "ip -j -d link show" {
			return []byte("[]"), nil
		}
		if strings.Contains(call, "type vxlan") {
			return nil, errors.New("interrupted")
		}
		return nil, nil
	}
	bridge, _ := PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}}
	if err := ApplyPrivateNetwork(context.Background(), network, nil, "a"); err == nil {
		t.Fatal("interrupted create was ignored")
	}
	if firewallCalls != 1 {
		t.Fatalf("firewall removed after uncertain create: %d calls", firewallCalls)
	}
}

func TestPrivateNetworkRefusesConflictingNativeVNI(t *testing.T) {
	oldFirewall, oldRun, oldCheck := privateFirewallRun, privateNetworkRun, privateTransportCheck
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun, privateTransportCheck = oldFirewall, oldRun, oldCheck })
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) {
		t.Fatal("firewall changed despite conflicting VNI")
		return nil, nil
	}
	privateNetworkRun = func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`[{"ifname":"foreign0","linkinfo":{"info_kind":"vxlan","info_data":{"id":7}}}]`), nil
	}
	bridge, _ := PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}}
	if err := ApplyPrivateNetwork(context.Background(), network, nil, "a"); err == nil {
		t.Fatal("foreign VNI was accepted")
	}
}

func TestPrivateNetworkDoesNotCreateDevicesWhenFirewallFails(t *testing.T) {
	oldFirewall, oldRun, oldCheck := privateFirewallRun, privateNetworkRun, privateTransportCheck
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun, privateTransportCheck = oldFirewall, oldRun, oldCheck })
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, errors.New("rejected") }
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if name != "ip" || strings.Join(args, " ") != "-j -d link show" {
			t.Fatalf("native mutation after firewall failure: %s %v", name, args)
		}
		return []byte("[]"), nil
	}
	bridge, _ := PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}}
	if err := ApplyPrivateNetwork(context.Background(), network, nil, "a"); err == nil {
		t.Fatal("firewall failure was ignored")
	}
}

func TestPrivateNetworkCreatesUnicastMesh(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldVerify := privateNewTopologyVerify
	privateNewTopologyVerify = func(context.Context, protocol.NetworkRegistration, string) error { return nil }
	t.Cleanup(func() { privateNewTopologyVerify = oldVerify })
	oldFirewall, oldRun, oldCheck := privateFirewallRun, privateNetworkRun, privateTransportCheck
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun, privateTransportCheck = oldFirewall, oldRun, oldCheck })
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	var calls []string
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) {
		calls = append(calls, "firewall")
		return nil, nil
	}
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if name == "ip" && len(args) == 5 && args[0] == "-j" && args[1] == "addr" {
			return []byte(`[{"ifname":"` + args[4] + `","addr_info":[]}]`), nil
		}
		if name == "ip" && len(args) > 0 && args[0] == "-j" {
			return []byte("[]"), nil
		}
		return nil, nil
	}
	bridge, tunnel := PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth0", Address: "192.0.2.2"}, {HostID: "c", Interface: "eth0", Address: "192.0.2.3"}}}}
	if err := ApplyPrivateNetwork(context.Background(), network, nil, "a"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"bridge fdb append 00:00:00:00:00:00 dev " + tunnel + " dst 192.0.2.2",
		"bridge fdb append 00:00:00:00:00:00 dev " + tunnel + " dst 192.0.2.3",
		"bridge link set dev " + tunnel + " hairpin off",
		"ip link set dev " + tunnel + " addrgenmode none",
	} {
		if !slices.Contains(calls, want) {
			t.Fatalf("missing %q: %v", want, calls)
		}
	}
}

func TestPrivateNetworkRemovalKeepsFirewallUntilDevicesClose(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldFirewall, oldRun := privateFirewallRun, privateNetworkRun
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun = oldFirewall, oldRun })
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(root+string(os.PathSeparator), root+string(os.PathSeparator))
	t.Cleanup(restore)
	bridge, tunnel := PrivateNetworkDevices("net-1")
	for _, dev := range []string{bridge, tunnel} {
		if err := os.MkdirAll(filepath.Join(root, dev), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dev, "ifalias"), []byte("nex-private:net-1"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{"bridge", "brif"} {
		if err := os.MkdirAll(filepath.Join(root, bridge, dir), 0755); err != nil {
			t.Fatal(err)
		}
	}
	var calls []string
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, os.RemoveAll(filepath.Join(root, args[len(args)-1]))
	}
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) {
		calls = append(calls, "firewall")
		return nil, nil
	}
	network := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450}}
	if err := os.WriteFile(filepath.Join(root, bridge, "brif", "tap0"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := RemovePrivateNetwork(context.Background(), network, nil, "a"); err == nil || len(calls) != 0 {
		t.Fatalf("attached guest was not protected: %v %v", err, calls)
	}
	if err := os.Remove(filepath.Join(root, bridge, "brif", "tap0")); err != nil {
		t.Fatal(err)
	}
	if err := RemovePrivateNetwork(context.Background(), network, nil, "a"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"ip link del " + tunnel, "ip link del " + bridge, "firewall"}) {
		t.Fatalf("wrong removal order: %v", calls)
	}
}

func TestPrivatePeerRetirementRestrictsPolicyBeforeFDBWithoutRemovingBridge(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldFirewall, oldRun := privateFirewallRun, privateNetworkRun
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun = oldFirewall, oldRun })
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(root+string(os.PathSeparator), root+string(os.PathSeparator))
	t.Cleanup(restore)
	bridge, tunnel := PrivateNetworkDevices("net-1")
	if err := os.MkdirAll(filepath.Join(root, tunnel), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, tunnel, "ifalias"), []byte("nex-private:net-1"), 0644); err != nil {
		t.Fatal(err)
	}
	current := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth0", Address: "192.0.2.2"}}}}
	desired, err := mappedPrivateNetwork(current, protocol.PrivateBinding{HostID: "b"})
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) {
		calls = append(calls, "firewall")
		return nil, nil
	}
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		calls = append(calls, name+" "+strings.Join(args, " "))
		if name == "bridge" && len(args) > 0 && args[0] == "-j" {
			return []byte("[]"), nil
		}
		return nil, nil
	}
	if err := RetirePrivatePeer(context.Background(), current, desired, []protocol.NetworkRegistration{current}, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 || calls[0] != "firewall" || calls[1] != "bridge fdb flush dev "+tunnel+" dst 192.0.2.2 self" {
		t.Fatalf("unsafe retirement sequence: %v", calls)
	}
}

func TestPrivatePeerJoinAndMoveUpdateForwardingInPlace(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldFirewall, oldRun := privateFirewallRun, privateNetworkRun
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun = oldFirewall, oldRun })
	root := t.TempDir()
	restore := NetworkSysfsRootsForTests(root+string(os.PathSeparator), root+string(os.PathSeparator))
	t.Cleanup(restore)
	bridge, tunnel := PrivateNetworkDevices("net-1")
	if err := os.MkdirAll(filepath.Join(root, tunnel), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, tunnel, "ifalias"), []byte("nex-private:net-1"), 0644); err != nil {
		t.Fatal(err)
	}
	current := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth0", Address: "192.0.2.2"}}}}
	joined, err := mappedPrivateNetwork(current, protocol.PrivateBinding{HostID: "c", Interface: "eth1", Address: "192.0.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	moved, err := mappedPrivateNetwork(joined, protocol.PrivateBinding{HostID: "b", Interface: "eth1", Address: "192.0.2.4"})
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	fdb := "[]"
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) {
		calls = append(calls, "firewall")
		return nil, nil
	}
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if name == "bridge" && len(args) > 0 && args[0] == "-j" {
			return []byte(fdb), nil
		}
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}
	fdb = `[{"mac":"00:00:00:00:00:00","dst":"192.0.2.2"},{"mac":"00:00:00:00:00:00","dst":"192.0.2.3"}]`
	if err := updatePrivatePeers(context.Background(), current, joined, []protocol.NetworkRegistration{current}, "a"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"firewall", "bridge fdb append 00:00:00:00:00:00 dev " + tunnel + " dst 192.0.2.3"}) {
		t.Fatalf("joining peer was not added in place: %v", calls)
	}
	calls = nil
	fdb = `[{"mac":"00:00:00:00:00:00","dst":"192.0.2.3"},{"mac":"00:00:00:00:00:00","dst":"192.0.2.4"}]`
	if err := updatePrivatePeers(context.Background(), joined, moved, []protocol.NetworkRegistration{joined}, "a"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(calls, []string{"firewall", "bridge fdb flush dev " + tunnel + " dst 192.0.2.2 self", "bridge fdb append 00:00:00:00:00:00 dev " + tunnel + " dst 192.0.2.4"}) {
		t.Fatalf("moved peer was not replaced in place: %v", calls)
	}
	fdb = `[{"mac":"00:00:00:00:00:00","dst":"192.0.2.3"}]`
	if err := updatePrivatePeers(context.Background(), joined, moved, []protocol.NetworkRegistration{joined}, "a"); err == nil {
		t.Fatal("a missing new peer passed verification")
	}
}

func TestPrivateNetworksForReconcileFailsClosedOnUnreadableJournal(t *testing.T) {
	root := t.TempDir()
	missing := NewManaged(filepath.Join(root, "missing"))
	if _, err := missing.PrivateNetworksForReconcile(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bad.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManaged(root).PrivateNetworksForReconcile(); !errors.Is(err, ErrManagedJournalIncomplete) {
		t.Fatalf("unreadable journal did not block boot: %v", err)
	}
}

func TestEnsurePrivateNetworkRefusesInterruptedCreate(t *testing.T) {
	root := t.TempDir()
	engine := NewManaged(root)
	bridge, _ := PrivateNetworkDevices("net-1")
	n := protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450}}
	j := managedJournal{Command: protocol.Command{OperationID: "operation-1", Kind: "network-register", Network: &n}, Result: protocol.Result{OperationID: "operation-1", Status: "pending"}}
	if err := engine.save(j); err != nil {
		t.Fatal(err)
	}
	if err := engine.EnsurePrivateNetwork(context.Background(), n.ID); err == nil || !strings.Contains(err.Error(), "requires recovery") {
		t.Fatalf("interrupted create allowed: %v", err)
	}
}

func TestPrivateNetworkCancelledAdmissionCanBeRemoved(t *testing.T) {
	stubPrivateFirewallVerification(t)
	previousRun, previousFirewall := privateNetworkRun, privateFirewallRun
	t.Cleanup(func() { privateNetworkRun, privateFirewallRun = previousRun, previousFirewall })
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }
	root := t.TempDir()
	privateNetworkRun = func(_ context.Context, command string, args ...string) ([]byte, error) {
		if command == "ip" && len(args) == 3 && args[0] == "link" && args[1] == "del" {
			_, tunnel := PrivateNetworkDevices("net-cancel")
			if args[2] != tunnel {
				return nil, errors.New("unexpected cleanup target")
			}
			return nil, os.RemoveAll(filepath.Join(root, tunnel))
		}
		return []byte(`{"nftables":[]}`), nil
	}
	restore := NetworkSysfsRootsForTests(root+string(os.PathSeparator), root+string(os.PathSeparator))
	t.Cleanup(restore)
	for _, status := range []string{"", "pending", "needs_attention", "failed"} {
		t.Run(status, func(t *testing.T) {
			engine := newRemovalEngine(t)
			original := protocol.Command{OperationID: "private-create", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-cancel", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
			normalized := original
			network := *original.Network
			private := *network.Private
			private.VNI = 7
			network.Private = &private
			network.Source, _ = PrivateNetworkDevices(network.ID)
			normalized.Network = &network
			if status == "needs_attention" {
				_, tunnel := PrivateNetworkDevices(network.ID)
				if err := os.MkdirAll(filepath.Join(root, tunnel), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, tunnel, "ifalias"), []byte("nex-private:"+network.ID), 0644); err != nil {
					t.Fatal(err)
				}
			}
			if status != "" {
				if err := engine.save(managedJournal{Command: normalized, OriginalCommand: &original, Result: protocol.Result{OperationID: original.OperationID, Status: status}, Stage: "private-applying"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := engine.CancelUnappliedPrivateNetwork(context.Background(), original, normalized, 1); err != nil {
				t.Fatal(err)
			}
			if err := engine.CancelUnappliedPrivateNetwork(context.Background(), original, normalized, 1); err != nil {
				t.Fatalf("cancellation replay: %v", err)
			}
			request, ok := engine.JournaledRequest(original.OperationID)
			if !ok || !reflect.DeepEqual(request, original) {
				t.Fatal("cancellation lost the immutable request")
			}
			journal, bad := engine.readable()
			if len(bad) != 0 {
				t.Fatal(bad)
			}
			remove := removeNetwork("private-remove", network, 1)
			if _, err := privateNetworkForRemoval(journal, *remove.ResourceLifecycle); err != nil {
				t.Fatalf("unapplied registration cannot be removed: %v", err)
			}
			result, err := engine.ExecuteNormalized(context.Background(), original, normalized, nil)
			if err != nil || result.Status != "failed" {
				t.Fatalf("cancelled registration executed again: %+v %v", result, err)
			}
			if networks, err := engine.PrivateNetworksForReconcile(); err != nil || len(networks) != 0 {
				t.Fatalf("cancelled creation remains eligible for native reconciliation: %+v %v", networks, err)
			}
			result, err = engine.Execute(context.Background(), remove, nil)
			if err != nil || result.Status != "succeeded" {
				t.Fatalf("cancelled network cleanup: %+v %v", result, err)
			}
			if removed, err := engine.NetworkRemoved(network.ID); err != nil || !removed {
				t.Fatalf("cleanup lost its durable tombstone: %v %v", removed, err)
			}
			if result, err := engine.Execute(context.Background(), remove, nil); err != nil || result.Status != "succeeded" {
				t.Fatalf("removal replay: %+v %v", result, err)
			}
		})
	}
}

func TestAbsentPrivateNetworkRemovalRecordsCoreTombstone(t *testing.T) {
	engine := newRemovalEngine(t)
	network := protocol.NetworkRegistration{ID: "rejected-private", ClusterID: "cluster-1", HostID: "host-1"}
	command := removeNetwork("remove-rejected-private", network, 1)
	if err := engine.RecordAbsentNetworkRemoval(context.Background(), command); err != nil {
		t.Fatal(err)
	}
	if removed, err := engine.NetworkRemoved(network.ID); err != nil || !removed {
		t.Fatalf("absent network has no durable host removal proof: %v %v", removed, err)
	}
	if err := engine.RecordAbsentNetworkRemoval(context.Background(), command); err != nil {
		t.Fatalf("absent removal replay: %v", err)
	}
	changed := command
	request := *command.ResourceLifecycle
	request.ResourceID = "different-network"
	changed.ResourceLifecycle = &request
	if err := engine.RecordAbsentNetworkRemoval(context.Background(), changed); err == nil {
		t.Fatal("changed intent reused a removal operation ID")
	}
	registration := protocol.Command{OperationID: "delayed-create", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: network.ID, ClusterID: network.ClusterID, HostID: network.HostID, Kind: "private", Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450}}}
	registration.Network.Source, _ = PrivateNetworkDevices(network.ID)
	result, err := engine.Execute(context.Background(), registration, nil)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "identity was removed") {
		t.Fatalf("delayed creation escaped its absence tombstone: %+v %v", result, err)
	}
}

func TestAbsentPrivateNetworkRemovalRefusesIncompleteJournal(t *testing.T) {
	engine := newRemovalEngine(t)
	if err := os.WriteFile(filepath.Join(engine.stateDir, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	command := removeNetwork("remove-private", protocol.NetworkRegistration{ID: "private-1", ClusterID: "cluster-1", HostID: "host-1"}, 1)
	if err := engine.RecordAbsentNetworkRemoval(context.Background(), command); !errors.Is(err, ErrManagedJournalIncomplete) {
		t.Fatalf("incomplete journal accepted as absence: %v", err)
	}
}

func TestAbsentPrivateNetworkRemovalRefusesVMReference(t *testing.T) {
	for _, status := range []string{"succeeded", "pending", "needs_attention"} {
		t.Run(status, func(t *testing.T) {
			engine := newRemovalEngine(t)
			network := protocol.NetworkRegistration{ID: "rejected-private", ClusterID: "cluster-1", HostID: "host-1"}
			vm := protocol.VMCreateSpec{ID: "guest-1", NICs: []protocol.VMNIC{{NetworkID: network.ID}}}
			if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "guest-create", Kind: "vm-create", VM: &vm}, Result: protocol.Result{Status: status}}); err != nil {
				t.Fatal(err)
			}
			if err := engine.RecordAbsentNetworkRemoval(context.Background(), removeNetwork("remove-private", network, 1)); err == nil {
				t.Fatal("referenced absent network was tombstoned")
			}
		})
	}
}

func TestPrivateNetworkNormalizationBindsOriginalRequest(t *testing.T) {
	original := protocol.Command{OperationID: "op-1", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	n := *original.Network
	private := *n.Private
	private.VNI = 7
	n.Private = &private
	n.Source, _ = PrivateNetworkDevices(n.ID)
	normalized := original
	normalized.Network = &n
	if err := validateNormalizedVMCommand(original, normalized); err != nil {
		t.Fatal(err)
	}
	private.MTU = 1400
	if err := validateNormalizedVMCommand(original, normalized); err == nil {
		t.Fatal("normalization changed requested MTU")
	}
}

func TestPrivateNetworkExecutionProofRequiresCurrentCompleteEvidence(t *testing.T) {
	network := protocol.NetworkRegistration{ID: "net-1", HostID: "host-1", Kind: "private", Generation: 3, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "host-1", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "host-2", Interface: "eth0", Address: "192.0.2.2"}}}}
	digest, err := protocol.PrivateNetworkDigest(*network.Private, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	now, expires := time.Now().UTC(), time.Now().UTC().Add(time.Minute)
	proof := protocol.ClusterNetworkAccess{NetworkID: "net-1", HostID: "host-1", Generation: 3, MembershipGeneration: 4, EndpointDigest: digest, State: "ready", EffectiveMTU: 1450, PolicyVerified: true, ObservedAt: now, ExpiresAt: &expires, Peers: []protocol.PrivateNetworkPeerAccess{{HostID: "host-2", Forward: true, Reverse: true, ObservedAt: now}}}
	if err := CheckPrivateNetworkProof(network, proof); err != nil {
		t.Fatal(err)
	}
	bad := proof
	bad.Peers = []protocol.PrivateNetworkPeerAccess{{HostID: "host-2", Forward: true, ObservedAt: now}}
	if CheckPrivateNetworkProof(network, bad) == nil {
		t.Fatal("missing reverse direction accepted")
	}
	bad = proof
	bad.EndpointDigest = strings.Repeat("0", 64)
	if CheckPrivateNetworkProof(network, bad) == nil {
		t.Fatal("different endpoint authority accepted")
	}
	expired := now.Add(-time.Second)
	bad = proof
	bad.ExpiresAt = &expired
	if CheckPrivateNetworkProof(network, bad) == nil {
		t.Fatal("expired evidence accepted")
	}
}

func TestPrivateNetworkMappingChangesOnlySelectedHost(t *testing.T) {
	original := protocol.NetworkRegistration{Kind: "private", Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth1", Address: "192.0.2.2"}}}}
	next, err := mappedPrivateNetwork(original, protocol.PrivateBinding{HostID: "a", Interface: "eth2", Address: "192.0.2.3"})
	if err != nil || next.Private.Bindings[0].Address != "192.0.2.3" || original.Private.Bindings[0].Address != "192.0.2.1" {
		t.Fatalf("bad mapping: %+v %v", next.Private, err)
	}
	if _, err := mappedPrivateNetwork(original, protocol.PrivateBinding{HostID: "a", Interface: "eth0", Address: "192.0.2.2"}); err == nil {
		t.Fatal("duplicate endpoint accepted")
	}
	next, err = mappedPrivateNetwork(original, protocol.PrivateBinding{HostID: "a"})
	if err != nil || len(next.Private.Bindings) != 1 || next.Private.Bindings[0].HostID != "b" {
		t.Fatalf("bad clear: %+v %v", next.Private, err)
	}
}

func TestPrivateNetworkJournalBindsAllocatedResult(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldVerify := privateNewTopologyVerify
	privateNewTopologyVerify = func(context.Context, protocol.NetworkRegistration, string) error { return nil }
	t.Cleanup(func() { privateNewTopologyVerify = oldVerify })
	oldFirewall, oldRun, oldCheck := privateFirewallRun, privateNetworkRun, privateTransportCheck
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun, privateTransportCheck = oldFirewall, oldRun, oldCheck })
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if name == "ip" && len(args) == 5 && args[0] == "-j" && args[1] == "addr" {
			return []byte(`[{"ifname":"` + args[4] + `","addr_info":[]}]`), nil
		}
		if name == "ip" && len(args) > 0 && args[0] == "-j" {
			return []byte("[]"), nil
		}
		return nil, nil
	}
	original := protocol.Command{OperationID: "op-1", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "host-1", Interface: "eth0", Address: "192.0.2.1"}}}}}
	n := *original.Network
	private := *n.Private
	private.VNI = 7
	n.Private = &private
	n.Source, _ = PrivateNetworkDevices(n.ID)
	normalized := original
	normalized.Network = &n
	engine := NewManaged(t.TempDir())
	ctx := WithPrivateNetworkBondGuard(context.Background(), engine, func() (PrivateNetworkAuthoritySnapshot, func(), error) {
		return PrivateNetworkAuthoritySnapshot{MembershipGeneration: 1}, func() {}, nil
	})
	result, err := engine.ExecuteNormalized(ctx, original, normalized, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("apply: %+v %v", result, err)
	}
	journaled, ok := engine.JournaledRequest(original.OperationID)
	if !ok || journaled.Network.Private.VNI != 0 || journaled.Network.Source != "" {
		t.Fatalf("original request not retained: %+v", journaled)
	}
	result, err = engine.ExecuteNormalized(ctx, original, normalized, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("replay: %+v %v", result, err)
	}
	mapCommand := protocol.Command{OperationID: "op-2", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: "net-1", ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1, PrivateBinding: &protocol.PrivateBinding{HostID: "host-2", Interface: "eth1", Address: "192.0.2.2"}}}
	result, err = engine.Execute(ctx, mapCommand, nil)
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("map: %+v %v", result, err)
	}
	applied, err := engine.AppliedNetworks()
	if err != nil || len(applied) != 1 || applied[0].Generation != 2 || len(applied[0].Private.Bindings) != 2 {
		t.Fatalf("map projection: %+v %v", applied, err)
	}
}
func TestPrivateBondIdentityAllowsExternalBond(t *testing.T) {
	if err := validatePrivateBondIdentity(true, "external", ""); err != nil {
		t.Fatal(err)
	}
	if err := validatePrivateBondIdentity(true, "nex-bond:bond-1", ""); err == nil {
		t.Fatal("owned bond identity bypassed")
	}
	if err := validatePrivateBondIdentity(false, "", "bond-1"); err == nil {
		t.Fatal("nonbond accepted as managed bond")
	}
}
func TestPrivateBondCheckAcceptsMemberLocalJournalWithoutMasterProjection(t *testing.T) {
	root := t.TempDir()
	sys := filepath.Join(root, "sys")
	if err := os.MkdirAll(filepath.Join(sys, "bond0"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "bond0", "ifalias"), []byte("nex-bond:bond-1"), 0644); err != nil {
		t.Fatal(err)
	}
	restore := NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir())
	defer restore()
	b := protocol.BondBinding{HostID: "member-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{b}}
	request := &protocol.BondRequest{OperationID: "local-1", HostID: "member-1", Action: "create", Bond: bond}
	config := bondConfig(bond, b)
	networkDir := filepath.Join(root, "network")
	if err := os.MkdirAll(filepath.Join(networkDir, "interfaces.d"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(networkDir, "interfaces.d", "nex-bond-bond0"), []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: "bond-local-create", Bond: request}, Result: protocol.Result{Status: "succeeded"}, BondRecord: &managedBondRecord{Local: true, Binding: b, Stage: "applied", Config: config}}
	old := observeBond
	observeBond = func(_ context.Context, bond protocol.Bond, b protocol.BondBinding) (protocol.BondStatus, error) {
		return protocol.BondStatus{BondID: bond.ID, HostID: b.HostID, Device: b.Device, Usable: true, Health: "degraded"}, nil
	}
	defer func() { observeBond = old }()
	engine := &ManagedEngine{networkDir: networkDir}
	n := protocol.PrivateNetwork{Bindings: []protocol.PrivateBinding{{HostID: "member-1", Interface: "bond0", BondID: "bond-1"}}}
	health, err := engine.checkPrivateBondBindingLocked(context.Background(), []managedJournal{j}, n, "member-1")
	if err != nil || health != "degraded" {
		t.Fatalf("member bond rejected: %s %v", health, err)
	}
	j.Result.Bond = &protocol.BondRegistration{MemberAccess: []protocol.BondStatus{{BondID: bond.ID, HostID: b.HostID, Device: b.Device, Generation: bond.Generation, AppliedRevision: bond.Generation, Status: "succeeded"}}}
	released := false
	admit := func() (PrivateNetworkAuthoritySnapshot, func(), error) {
		return PrivateNetworkAuthoritySnapshot{MembershipGeneration: 1, Bonds: map[string]protocol.Bond{bond.ID: bond}}, func() { released = true }, nil
	}
	health, release, err := engine.privateBondCurrentLocked(context.Background(), []managedJournal{j}, n, "member-1", admit)
	if err != nil || health != "degraded" {
		t.Fatalf("current bond refused: %s %v", health, err)
	}
	release()
	if !released {
		t.Fatal("authority guard not released")
	}
	changed := bond
	changed.Generation++
	if _, _, err = engine.privateBondCurrentLocked(context.Background(), []managedJournal{j}, n, "member-1", func() (PrivateNetworkAuthoritySnapshot, func(), error) {
		return PrivateNetworkAuthoritySnapshot{MembershipGeneration: 1, Bonds: map[string]protocol.Bond{changed.ID: changed}}, func() {}, nil
	}); err == nil {
		t.Fatal("unsettled desired revision accepted")
	}
	n.Bindings[0].Interface = "bond1"
	if _, err = engine.checkPrivateBondBindingLocked(context.Background(), []managedJournal{j}, n, "member-1"); err == nil {
		t.Fatal("mismatched member bond accepted")
	}
}
func TestPrivateVMFinalBondGuardRequiresCurrentAuthority(t *testing.T) {
	network := protocol.NetworkRegistration{HostID: "host-1", Kind: "private", Private: &protocol.PrivateNetwork{Bindings: []protocol.PrivateBinding{{HostID: "host-1", Interface: "bond0", BondID: "bond-1"}}}}
	if err := verifyPrivateVMNetworkGuard(context.Background(), network); err == nil {
		t.Fatal("bond-backed VM admission succeeded without current authority")
	}
	network.Private.Bindings[0].BondID = ""
	if err := verifyPrivateNetworkBondGuard(context.Background(), network); err == nil {
		t.Fatal("unbonded private network accepted without current membership authority")
	}
}
func TestPrivateAuthorityScopeSharesOneLease(t *testing.T) {
	calls, releases := 0, 0
	admit := func() (PrivateNetworkAuthoritySnapshot, func(), error) {
		calls++
		return PrivateNetworkAuthoritySnapshot{MembershipGeneration: 1, Bonds: map[string]protocol.Bond{"bond-1": {ID: "bond-1"}, "bond-2": {ID: "bond-2"}}}, func() { releases++ }, nil
	}
	scope := &privateNetworkAuthorityScope{}
	if _, err := scope.authority(admit); err != nil {
		t.Fatal(err)
	}
	if _, err := scope.authority(admit); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || releases != 0 {
		t.Fatalf("lease reacquired or released during operation: %d %d", calls, releases)
	}
	snapshot, err := scope.authority(admit)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snapshot.Bonds["bond-unknown"]; ok {
		t.Fatal("unknown bond admitted")
	}
	scope.release()
	scope.release = nil
	if releases != 1 {
		t.Fatalf("lease release count %d", releases)
	}
}
func TestPrivateRetargetPreservesImmutableRequest(t *testing.T) {
	original := protocol.Command{OperationID: "retarget-op", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "old-master", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "old-master", Interface: "eth0", Address: "192.0.2.1"}}}}}
	n := *original.Network
	private := *n.Private
	private.VNI = 7
	n.Private = &private
	n.Source, _ = PrivateNetworkDevices(n.ID)
	n.HostID = "new-master"
	effective := original
	effective.Network = &n
	evidence := PrivateNetworkRetargetEvidence{ClusterID: "cluster-1", OriginalHostID: "old-master", ExecutorHostID: "new-master", MembershipGeneration: 2, AuthorityGeneration: 3, AuthorityDigest: strings.Repeat("01", 32)}
	e := NewManaged(t.TempDir())
	if result, err := e.ExecuteNormalized(context.Background(), original, effective, nil); err != nil || result.Status != "failed" {
		t.Fatalf("generic retarget accepted: %+v %v", result, err)
	}
	if result, err := e.ExecuteRetargetedPrivateNetwork(context.Background(), original, effective, evidence, nil); err != nil || result.Status != "failed" {
		t.Fatalf("unadmitted retarget accepted: %+v %v", result, err)
	}
	changed := effective
	netCopy := *effective.Network
	netCopy.Name = "changed"
	changed.Network = &netCopy
	if result, err := e.ExecuteRetargetedPrivateNetwork(context.Background(), original, changed, evidence, func() (func(), error) { return func() {}, nil }); err != nil || result.Status != "failed" {
		t.Fatalf("changed request accepted: %+v %v", result, err)
	}
	refused, err := e.ExecuteRetargetedPrivateNetwork(context.Background(), original, effective, evidence, func() (func(), error) { return nil, errors.New("authority changed") })
	if err == nil || refused.Status != "needs_attention" {
		t.Fatalf("transient authority refusal was finalized: %+v %v", refused, err)
	}
	if _, ok := e.JournaledRequest(original.OperationID); ok {
		t.Fatal("authority refusal created a journal")
	}
	calls := 0
	admit := func() (func(), error) { calls++; return func() {}, nil }
	for i := 0; i < 2; i++ {
		result, err := e.ExecuteRetargetedPrivateNetwork(context.Background(), original, effective, evidence, admit)
		if err != nil || result.Status != "succeeded" {
			t.Fatalf("retarget: %+v %v", result, err)
		}
	}
	if calls != 2 {
		t.Fatalf("replay did not recheck authority: %d", calls)
	}
	raw, ok := e.JournaledRequest(original.OperationID)
	if !ok || !reflect.DeepEqual(raw, original) {
		t.Fatalf("original request changed: %+v", raw)
	}
	command, result, ok, err := e.PrivateNetworkRegistrationResult(original.OperationID)
	if err != nil || !ok || result.Status != "succeeded" || !reflect.DeepEqual(command, effective) {
		t.Fatalf("effective journal: %+v %+v %v", command, result, err)
	}
	path := filepath.Join(e.stateDir, original.OperationID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err = json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	saved["private_retarget"].(map[string]any)["authority_digest"] = "invalid"
	data, err = json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = e.AppliedNetworks(); err == nil {
		t.Fatal("invalid retarget evidence accepted after reload")
	}
}
func TestPrivateNetworkRejectsNoopNativeCreation(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldFirewall, oldRun, oldCheck, oldVerify := privateFirewallRun, privateNetworkRun, privateTransportCheck, privateNewTopologyVerify
	t.Cleanup(func() {
		privateFirewallRun, privateNetworkRun, privateTransportCheck, privateNewTopologyVerify = oldFirewall, oldRun, oldCheck, oldVerify
	})
	privateNewTopologyVerify = verifyPrivateNewTopology
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }
	var calls []string
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		call := name + " " + strings.Join(args, " ")
		calls = append(calls, call)
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if name == "ip" && len(args) == 5 && args[0] == "-j" && args[1] == "addr" {
			return []byte(`[{"ifname":"` + args[4] + `","addr_info":[]}]`), nil
		}
		if name == "ip" && len(args) > 0 && args[0] == "-j" {
			return []byte(`[]`), nil
		}
		return nil, nil
	}
	bridge, tunnel := PrivateNetworkDevices("net-noop")
	network := protocol.NetworkRegistration{ID: "net-noop", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}}
	if err := ApplyPrivateNetwork(context.Background(), network, nil, "a"); err == nil {
		t.Fatal("no-op native creation reported success")
	}
	if !slices.Contains(calls, "ip link del "+tunnel) || !slices.Contains(calls, "ip link del "+bridge) {
		t.Fatalf("created devices not rolled back: %v", calls)
	}
}

func TestPrivateNetworkRejectsForeignSharedVXLANSocket(t *testing.T) {
	oldRun, oldCheck, oldFirewall := privateNetworkRun, privateTransportCheck, privateFirewallRun
	t.Cleanup(func() { privateNetworkRun, privateTransportCheck, privateFirewallRun = oldRun, oldCheck, oldFirewall })
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	privateNetworkRun = func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`[{"ifindex":9,"ifname":"foreign0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1450,"linkinfo":{"info_kind":"vxlan","info_data":{"id":8,"link":"eth0","local":"192.0.2.1","port":4789,"limit":0}}}]`), nil
	}
	touched := false
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) { touched = true; return nil, nil }
	bridge, _ := PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}}
	if err := ApplyPrivateNetwork(context.Background(), network, nil, "a"); err == nil {
		t.Fatal("foreign VXLAN socket accepted")
	}
	if touched {
		t.Fatal("firewall changed before foreign socket refusal")
	}
}
func TestPrivateVMMembershipChangeRefusedUnderLease(t *testing.T) {
	e := NewManaged(t.TempDir())
	bridge, _ := PrivateNetworkDevices("net-lease")
	network := protocol.NetworkRegistration{ID: "net-lease", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "host-1", Interface: "eth0", Address: "192.0.2.1"}}}}
	command := protocol.Command{OperationID: "op-lease", Kind: "network-register", Network: &network}
	if err := e.save(managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, Stage: "applied"}); err != nil {
		t.Fatal(err)
	}
	releases := 0
	ctx := WithPrivateNetworkBondGuard(context.Background(), e, func() (PrivateNetworkAuthoritySnapshot, func(), error) {
		return PrivateNetworkAuthoritySnapshot{MembershipGeneration: 2}, func() { releases++ }, nil
	})
	ctx = WithPrivateNetworkProof(ctx, []protocol.ClusterNetworkAccess{{NetworkID: network.ID, HostID: network.HostID, MembershipGeneration: 1}})
	ctx, done := beginPrivateNetworkAuthorityScope(ctx)
	if err := verifyPrivateVMNetworkGuard(ctx, network); err == nil || !strings.Contains(err.Error(), "membership changed") {
		done()
		t.Fatalf("stale membership accepted: %v", err)
	}
	done()
	if releases != 1 {
		t.Fatalf("authority released %d times", releases)
	}
}

func TestPrivateLocalStartRechecksMembershipAndNativePolicy(t *testing.T) {
	e := NewManaged(t.TempDir())
	network := protocol.NetworkRegistration{ID: "net-local", Name: "Private", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450}}
	network.Source, _ = PrivateNetworkDevices(network.ID)
	command := protocol.Command{OperationID: "register-local", Kind: "network-register", Network: &network}
	if err := e.save(managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	vm := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", HostID: "host-1", ClusterID: "cluster-1"}
	ctx := WithPrivateNetworkLocalVM(context.Background(), vm, []protocol.NetworkRegistration{network}, 1)
	ctx = WithPrivateNetworkBondGuard(ctx, e, func() (PrivateNetworkAuthoritySnapshot, func(), error) {
		return PrivateNetworkAuthoritySnapshot{MembershipGeneration: 2}, func() {}, nil
	})
	ctx, release := beginPrivateNetworkAuthorityScope(ctx)
	defer release()
	if err := verifyPrivateVMNetwork(ctx, network, vm); err == nil || !strings.Contains(err.Error(), "membership changed") {
		t.Fatalf("local start skipped current membership: %v", err)
	}
	if err := verifyNetwork(ctx, network); err == nil {
		t.Fatal("local-only evidence admitted a new attachment")
	}
	if err := verifyPrivateVMNetwork(WithPrivateNetworkLocalVM(context.Background(), vm, []protocol.NetworkRegistration{network}, 1), network, vm); err == nil || !strings.Contains(err.Error(), "native authority") {
		t.Fatalf("local start skipped native policy guard: %v", err)
	}
}

func TestPrivateTunnelDetailsUseIproute2Keys(t *testing.T) {
	v4 := []byte(`[{"ifindex":9,"ifname":"nxpt0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1450,"linkinfo":{"info_kind":"vxlan","info_data":{"id":7,"link":"eth0","local":"192.0.2.1","port":4789,"limit":0,"ageing":300}}}]`)
	v6 := []byte(`[{"ifindex":9,"ifname":"nxpt0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1430,"linkinfo":{"info_kind":"vxlan","info_data":{"id":7,"link":"eth0","local6":"2001:db8::1","port":4789,"limit":0,"ageing":300}}}]`)
	if !privateTunnelDetailsMatch(v4, "nxpt0", 7, "192.0.2.1", "eth0") || !privateTunnelDetailsMatch(v6, "nxpt0", 7, "2001:db8::1", "eth0") {
		t.Fatal("real iproute2 VXLAN output was rejected")
	}
	if privateTunnelDetailsMatch(v4, "nxpt0", 7, "192.0.2.2", "eth0") || privateTunnelDetailsMatch(bytes.Replace(v4, []byte(`"port":4789`), []byte(`"port":4790`), 1), "nxpt0", 7, "192.0.2.1", "eth0") {
		t.Fatal("changed tunnel accepted")
	}
}

func TestPrivateNetworkBootNeededIgnoresUnrelatedUnreadableJournal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "broken.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	e := NewManaged(root)
	if needed, err := e.PrivateNetworkBootNeeded(); err != nil || needed {
		t.Fatalf("host without private networks: needed=%v err=%v", needed, err)
	}
	bridge, _ := PrivateNetworkDevices("net-boot")
	network := protocol.NetworkRegistration{ID: "net-boot", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450}}
	command := protocol.Command{OperationID: "op-boot", Kind: "network-register", Network: &network}
	if err := e.save(managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, Stage: "applied"}); err != nil {
		t.Fatal(err)
	}
	if needed, err := e.PrivateNetworkBootNeeded(); err != nil || !needed {
		t.Fatalf("host with private network: needed=%v err=%v", needed, err)
	}
}

// nft --check parses and validates the transaction without changing host rules.
func TestPrivateFirewallNativeSyntax(t *testing.T) {
	if os.Getenv("NEX_TEST_NFT_CHECK") != "1" {
		t.Skip("requires nft and permission for read-only kernel validation")
	}
	for _, bindings := range [][]protocol.PrivateBinding{
		{{HostID: "a", Interface: "lo", Address: "192.0.2.1"}, {HostID: "b", Interface: "lo", Address: "192.0.2.2"}},
		{{HostID: "a", Interface: "lo", Address: "2001:db8::1"}, {HostID: "b", Interface: "lo", Address: "2001:db8::2"}},
		{{HostID: "a", Interface: "lo", Address: "192.0.2.1"}},
		nil,
	} {
		var networks []protocol.NetworkRegistration
		if bindings != nil {
			networks = []protocol.NetworkRegistration{{ID: "syntax-test", Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: bindings}}}
		}
		rules, err := privateFirewallRuleset(networks, "a")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, "nft", "--check", "-j", "-e", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("nft rejected generated policy: %v: %s", err, out)
		}
	}
}

func TestRemoteVMReconcilePrivateValidationUsesOwnedLock(t *testing.T) {
	for _, kind := range []string{"vm-create", "vm-update"} {
		t.Run(kind, func(t *testing.T) {
			e, _, v, _, domain := remoteUpdateEngine(t, "defining", 2*time.Minute)
			operation := "remote-update"
			if kind == "vm-create" {
				e = startEngine(t)
				v = managedTestVM()
				storage := protocol.StorageRegistration{ID: v.Disks[0].StorageID, ClusterID: v.ClusterID, HostID: v.HostID, Name: "shared", Kind: protocol.StorageKindNFS, Path: "/remote", Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}}}
				request := storage
				request.Path, request.Generation = "", 0
				if err := e.save(managedJournal{Command: protocol.Command{OperationID: "storage", Kind: "storage-register", Storage: &request}, AppliedStorage: &storage, Result: protocol.Result{OperationID: "storage", Status: "succeeded"}}); err != nil {
					t.Fatal(err)
				}
				operation = "remote-create"
				if err := e.save(managedJournal{Command: protocol.Command{OperationID: operation, Kind: kind, VM: &v}, Result: protocol.Result{OperationID: operation, Status: "needs_attention", ObservedAt: time.Now().Add(-2 * time.Minute)}, Stage: "defining", Domain: domain}); err != nil {
					t.Fatal(err)
				}
			}
			network := protocol.NetworkRegistration{ID: v.NICs[0].NetworkID, ClusterID: v.ClusterID, HostID: v.HostID, Kind: "private", Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: v.HostID, Interface: "eth0", Address: "192.0.2.1"}}}}
			network.Source, _ = PrivateNetworkDevices(network.ID)
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "private-network", Kind: "network-register", Network: &network}, Result: protocol.Result{OperationID: "private-network", Status: "succeeded"}}); err != nil {
				t.Fatal(err)
			}
			e.observe = func(context.Context, managedJournal, string) error {
				t.Fatal("native observation ran after private authority refusal")
				return nil
			}
			refused := errors.New("private authority changed")
			checked := false
			var ownedContext context.Context
			other := startEngine(t)
			otherLock, err := (&Engine{config: Config{StateDir: other.stateDir}}).lock(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer unlock(otherLock)
			validate := func(ctx context.Context, got protocol.VMCreateSpec) error {
				ownedContext = ctx
				otherProbe, otherCancel := context.WithTimeout(ctx, 50*time.Millisecond)
				_, otherErr := other.VerifyPrivateNetworkCurrent(otherProbe, network.ID, got.HostID, nil)
				otherCancel()
				if !errors.Is(otherErr, context.DeadlineExceeded) {
					t.Fatalf("reconcile scope bypassed another engine's lock: %v", otherErr)
				}
				probe, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
				_, err := NewManaged(e.stateDir).VerifyPrivateNetworkCurrent(probe, network.ID, got.HostID, func() (PrivateNetworkAuthoritySnapshot, func(), error) {
					checked = true
					return PrivateNetworkAuthoritySnapshot{}, nil, refused
				})
				if !errors.Is(err, refused) {
					t.Errorf("private validation did not reach current authority under the owned lock: %v", err)
				}
				return err
			}
			if kind == "vm-create" {
				err = e.ReconcileRemoteVMCreateStopped(context.Background(), validate, nil)
			} else {
				err = e.ReconcileRemoteVMUpdate(context.Background(), validate)
			}
			if err != nil {
				t.Fatal(err)
			}
			j, err := e.readJournal(operation + ".json")
			if err != nil || !checked || j.Result.Status != "needs_attention" || j.Result.Error != refused.Error() {
				t.Fatalf("private authority refusal was not preserved: checked=%v status=%s message=%q error=%v", checked, j.Result.Status, j.Result.Error, err)
			}
			// Retaining the callback context must not retain lock ownership after return.
			lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer unlock(lock)
			probe, cancel := context.WithTimeout(ownedContext, 100*time.Millisecond)
			defer cancel()
			if _, err = e.VerifyPrivateNetworkCurrent(probe, network.ID, v.HostID, nil); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expired reconcile scope bypassed another native lock: %v", err)
			}
		})
	}
}

func TestPrivatePeerRetirementPreservesDeferral(t *testing.T) {
	for _, cause := range []string{"admission", "pending", "needs_attention"} {
		t.Run(cause, func(t *testing.T) {
			e := managedTestEngine(t.TempDir())
			bridge, _ := PrivateNetworkDevices("private-1")
			n := protocol.NetworkRegistration{ID: "private-1", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}}}}
			if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create", Kind: "network-register", Network: &n}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}}); err != nil {
				t.Fatal(err)
			}
			if cause != "admission" {
				prior := protocol.Command{OperationID: "interrupted", Kind: "network-update", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", ResourceID: n.ID, Action: "update", Name: "Renamed", HostID: n.HostID, ClusterID: n.ClusterID, ExpectedGeneration: 1}}
				if err := e.save(managedJournal{Command: prior, Result: protocol.Result{OperationID: prior.OperationID, Status: cause}}); err != nil {
					t.Fatal(err)
				}
			}
			cmd := PrivatePeerRetirementCommand(n, "member-1", 1)
			admitted := false
			result, err := e.ExecutePrivatePeerRetirement(context.Background(), cmd, func() (func(), error) {
				admitted = true
				return nil, ErrHostUplinkRetirementDeferred
			})
			if !errors.Is(err, ErrHostUplinkRetirementDeferred) || result.Status == "succeeded" {
				t.Fatalf("deferral lost: result=%+v err=%v", result, err)
			}
			if admitted != (cause == "admission") {
				t.Fatal("unresolved lifecycle did not defer before cluster admission")
			}
			if _, err := os.Stat(filepath.Join(e.stateDir, cmd.OperationID+".json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("deferral poisoned retry receipt: %v", err)
			}
		})
	}
}

func TestP06PrivateRecoveryScopesUnresolvedNetworks(t *testing.T) {
	engine := NewManaged(t.TempDir())
	for i, id := range []string{"net-a", "net-b"} {
		bridge, _ := PrivateNetworkDevices(id)
		network := protocol.NetworkRegistration{ID: id, Name: id, ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: uint32(i + 1), MTU: 1450}}
		if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "create-" + id, Kind: "network-register", Network: &network}, Result: protocol.Result{OperationID: "create-" + id, Status: "pending"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"net-a", "net-b"} {
		if err := engine.ReconcilePrivateNetwork(context.Background(), id); err != nil {
			t.Fatalf("recover %s: %v", id, err)
		}
		if err := engine.EnsurePrivateNetwork(context.Background(), id); err != nil {
			t.Fatalf("ensure %s: %v", id, err)
		}
	}
}

func TestP06PrivateRecoveryPreservesPartialFailure(t *testing.T) {
	engine := NewManaged(t.TempDir())
	bridge, _ := PrivateNetworkDevices("net-a")
	network := protocol.NetworkRegistration{ID: "net-a", Name: "net-a", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "host-1", Interface: "eth0", Address: "192.0.2.1"}}}}
	if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "create-a", Kind: "network-register", Network: &network}, Result: protocol.Result{OperationID: "create-a", Status: "pending"}, Stage: "private-applying"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReconcilePrivateNetwork(context.Background(), network.ID); err == nil {
		t.Fatal("missing current authority allowed native recovery")
	}
	_, result, _, err := engine.PrivateNetworkRegistrationResult("create-a")
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("ambiguous work became definite: %+v %v", result, err)
	}
}

func TestP06PrivateApplyScopeRetainsFullFirewallAndOwnPendingFence(t *testing.T) {
	a := protocol.NetworkRegistration{ID: "net-a", Kind: "private", Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450}}
	b := a
	b.ID = "net-b"
	p := *a.Private
	p.VNI = 2
	b.Private = &p
	js := []managedJournal{{Command: protocol.Command{OperationID: "create-a", Kind: "network-register", Network: &a}, Result: protocol.Result{Status: "succeeded"}}, {Command: protocol.Command{OperationID: "create-b", Kind: "network-register", Network: &b}, Result: protocol.Result{Status: "succeeded"}}, {Command: protocol.Command{OperationID: "map-b", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", ResourceID: b.ID}}, Result: protocol.Result{Status: "pending"}}}
	all, err := privateNetworksForApply(js, a.ID)
	if err != nil || len(all) != 2 {
		t.Fatalf("healthy scope lost complete firewall: %+v %v", all, err)
	}
	if _, err := privateNetworksForApply(js, b.ID); err == nil || !strings.Contains(err.Error(), "requires recovery") {
		t.Fatal("own pending mutation did not remain fenced")
	}
}

func TestP06PrivateRecoveryIncludesDesiredMapAndFinishesRemoval(t *testing.T) {
	engine := NewManaged(t.TempDir())
	stubPrivateFirewallVerification(t)
	old, oldRun := privateFirewallRun, privateNetworkRun
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }
	privateNetworkRun = func(context.Context, string, ...string) ([]byte, error) { return []byte(`{"nftables":[]}`), nil }
	t.Cleanup(func() { privateFirewallRun, privateNetworkRun = old, oldRun })
	bridge, _ := PrivateNetworkDevices("net-a")
	n := protocol.NetworkRegistration{ID: "net-a", Name: "net-a", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "revoked-1", Interface: "eth0", Address: "192.0.2.2"}}}}
	if err := engine.save(managedJournal{Command: protocol.Command{OperationID: "create-a", Kind: "network-register", Network: &n}, Result: protocol.Result{OperationID: "create-a", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	mapCommand := protocol.Command{OperationID: "map-a", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: n.ID, ClusterID: n.ClusterID, HostID: n.HostID, ExpectedGeneration: 1, PrivateBinding: &protocol.PrivateBinding{HostID: "revoked-1"}}}
	if err := engine.save(managedJournal{Command: mapCommand, Result: protocol.Result{OperationID: mapCommand.OperationID, Status: "pending"}}); err != nil {
		t.Fatal(err)
	}
	candidates, err := engine.PrivateNetworksForReconcile()
	if err != nil || len(candidates) != 1 || len(candidates[0].Private.Bindings) != 0 {
		t.Fatalf("pending map desired endpoints ignored: %+v %v", candidates, err)
	}
	if err := engine.ReconcilePrivateNetwork(context.Background(), n.ID); err != nil {
		t.Fatal(err)
	}
	removed := mapCommand
	removed.OperationID = "remove-a"
	removed.Kind = "network-remove"
	request := *mapCommand.ResourceLifecycle
	request.Action = "remove"
	request.PrivateBinding = nil
	request.ExpectedGeneration = 2
	removed.ResourceLifecycle = &request
	if err := engine.save(managedJournal{Command: removed, Result: protocol.Result{OperationID: removed.OperationID, Status: "needs_attention"}, Stage: "removing"}); err != nil {
		t.Fatal(err)
	}
	candidates, err = engine.PrivateNetworksForReconcile()
	if err != nil || len(candidates) != 1 || candidates[0].Status != "removing" {
		t.Fatalf("pending removal not identified: %+v %v", candidates, err)
	}
	if err := engine.ReconcilePrivateNetwork(context.Background(), n.ID); err != nil {
		t.Fatal(err)
	}
	if removed, err := engine.NetworkRemoved(n.ID); err != nil || !removed {
		t.Fatalf("interrupted removal not recovered: %t %v", removed, err)
	}
}

func TestScopedPrivateFirewallKeepsInterruptedRetirementRestrictive(t *testing.T) {
	for _, status := range []string{"pending", "needs_attention"} {
		t.Run(status, func(t *testing.T) {
			local := protocol.PrivateBinding{HostID: "host-1", Interface: "eth0", Address: "192.0.2.1"}
			peer := protocol.PrivateBinding{HostID: "retired-host", Interface: "eth0", Address: "192.0.2.2"}
			a := protocol.NetworkRegistration{ID: "healthy-a", HostID: local.HostID, Kind: "private", Private: &protocol.PrivateNetwork{VNI: 1, MTU: 1450, Bindings: []protocol.PrivateBinding{local}}}
			b := protocol.NetworkRegistration{ID: "retiring-b", HostID: local.HostID, Kind: "private", Private: &protocol.PrivateNetwork{VNI: 2, MTU: 1450, Bindings: []protocol.PrivateBinding{local, peer}}}
			js := []managedJournal{
				{Command: protocol.Command{OperationID: "create-a", Kind: "network-register", Network: &a}, Result: protocol.Result{Status: "succeeded"}},
				{Command: protocol.Command{OperationID: "create-b", Kind: "network-register", Network: &b}, Result: protocol.Result{Status: "succeeded"}},
				{Command: PrivatePeerRetirementCommand(b, peer.HostID, 1), Result: protocol.Result{Status: status}, Stage: "private-applying"},
			}
			networks, err := privateNetworksForApply(js, a.ID)
			if err != nil || len(networks) != 2 {
				t.Fatalf("scoped verification lost complete firewall: %+v %v", networks, err)
			}
			rules, err := privateFirewallRuleset(networks, local.HostID)
			if err != nil || strings.Contains(rules, "saddr 192.0.2.2") || !strings.Contains(rules, "udp dport 4789 drop") {
				t.Fatalf("interrupted retirement restored peer permission: %v\n%s", err, rules)
			}
			if _, err := privateNetworksForApply(js, b.ID); err == nil {
				t.Fatal("retiring network lost its own recovery fence")
			}
			if len(b.Private.Bindings) != 2 {
				t.Fatal("policy projection mutated the succeeded journal")
			}
		})
	}
}

func TestPrivateMapSettlementTracksClearedAndReplacedBindings(t *testing.T) {
	master := protocol.PrivateBinding{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}
	member := protocol.PrivateBinding{HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}
	replacement := protocol.PrivateBinding{HostID: "member-1", Interface: "eth1", Address: "192.0.2.3"}
	clearMember := protocol.PrivateBinding{HostID: member.HostID}
	for _, tc := range []struct {
		name       string
		initial    []protocol.PrivateBinding
		binding    protocol.PrivateBinding
		later      *protocol.PrivateBinding
		expected   uint64
		generation uint64
		status     string
		settled    bool
	}{
		{name: "clear member while master remains", initial: []protocol.PrivateBinding{master, member}, binding: clearMember, expected: 1, generation: 2, status: "succeeded", settled: true},
		{name: "clear final binding", initial: []protocol.PrivateBinding{member}, binding: clearMember, expected: 1, generation: 2, status: "succeeded", settled: true},
		{name: "clear remains after another host changes", initial: []protocol.PrivateBinding{member}, binding: clearMember, later: &master, expected: 1, generation: 2, status: "succeeded", settled: true},
		{name: "cleared host mapped again", initial: []protocol.PrivateBinding{master, member}, binding: clearMember, later: &replacement, expected: 1, generation: 2, status: "succeeded"},
		{name: "exact nonempty map retained", initial: []protocol.PrivateBinding{master}, binding: member, later: &master, expected: 1, generation: 2, status: "succeeded", settled: true},
		{name: "nonempty map replaced", initial: []protocol.PrivateBinding{master}, binding: member, later: &replacement, expected: 1, generation: 2, status: "succeeded"},
		{name: "nonempty map cleared", initial: []protocol.PrivateBinding{master}, binding: member, later: &clearMember, expected: 1, generation: 2, status: "succeeded"},
		{name: "clear generation not reached", initial: []protocol.PrivateBinding{master}, binding: clearMember, expected: 4, generation: 5, status: "succeeded"},
		{name: "failed clear is not evidence", initial: []protocol.PrivateBinding{master}, binding: clearMember, expected: 1, generation: 2, status: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := NewManaged(t.TempDir())
			network := protocol.NetworkRegistration{ID: "net-settlement", HostID: master.HostID, ClusterID: "cluster-1", Kind: "private", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: tc.initial}}
			network.Source, _ = PrivateNetworkDevices(network.ID)
			save := func(command protocol.Command, status string) {
				t.Helper()
				if err := e.save(managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: status}}); err != nil {
					t.Fatal(err)
				}
			}
			save(protocol.Command{OperationID: "register-settlement", Kind: "network-register", Network: &network}, "succeeded")
			mapCommand := func(operation string, binding *protocol.PrivateBinding, generation uint64) protocol.Command {
				return protocol.Command{OperationID: operation, Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", ResourceID: network.ID, ClusterID: network.ClusterID, HostID: network.HostID, Action: "map", ExpectedGeneration: generation, PrivateBinding: binding}}
			}
			save(mapCommand("map-settlement", &tc.binding, tc.expected), tc.status)
			if tc.later != nil {
				save(mapCommand("later-settlement", tc.later, 2), "succeeded")
			}
			settled, err := e.PrivateNetworkMapSettled(network.ID, "map-settlement", tc.generation)
			if err != nil || settled != tc.settled {
				t.Fatalf("settled=%v, want %v, err=%v", settled, tc.settled, err)
			}
			outcomes, err := e.PrivateNetworkMapOutcomes()
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, outcome := range outcomes {
				found = found || outcome.OperationID == "map-settlement"
			}
			if found != tc.settled {
				t.Fatalf("map outcome present=%v, want %v: %+v", found, tc.settled, outcomes)
			}
			for _, query := range []struct {
				operation  string
				generation uint64
			}{{"missing-settlement", tc.generation}, {"map-settlement", tc.generation + 1}} {
				if settled, err := e.PrivateNetworkMapSettled(network.ID, query.operation, query.generation); err != nil || settled {
					t.Fatalf("unproven operation/generation settled: %+v, settled=%v err=%v", query, settled, err)
				}
			}
		})
	}
}

func TestPrivateFirewallClosesWildcardSocket(t *testing.T) {
	network := protocol.NetworkRegistration{Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth0", Address: "192.0.2.2"}}}}
	rules, err := privateFirewallRuleset([]protocol.NetworkRegistration{network}, "a")
	if err != nil {
		t.Fatal(err)
	}
	// A family-neutral final drop also covers alternate local IPv4, broadcast and IPv6 destinations.
	if !strings.Contains(rules, "\n    meta l4proto udp udp dport 4789 drop\n") {
		t.Fatalf("wildcard VXLAN socket remains reachable: %s", rules)
	}
	if strings.Index(rules, "@th,96,24 7") > strings.Index(rules, "udp dport 4789 drop") {
		t.Fatal("authorized peer is dropped before its allow rule")
	}
	for _, networks := range [][]protocol.NetworkRegistration{nil, {network}} {
		host := "a"
		if networks != nil {
			host = "unbound"
		}
		rules, err := privateFirewallRuleset(networks, host)
		if err != nil || strings.Contains(rules, "udp dport 4789 drop") {
			t.Fatalf("unbound authority retained port reservation: %v %s", err, rules)
		}
	}
}

func TestPrivateFirewallReadbackUsesOneWildcardDrop(t *testing.T) {
	old := privateNetworkRun
	t.Cleanup(func() { privateNetworkRun = old })
	networks := []protocol.NetworkRegistration{
		{Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth0", Address: "192.0.2.2"}}}},
		{Private: &protocol.PrivateNetwork{VNI: 8, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "c", Interface: "eth0", Address: "192.0.2.3"}}}},
	}
	const allow = `{"family":"inet","table":"nex_private","chain":"input","expr":[{"accept":null}]}`
	const drop = `{"family":"inet","table":"nex_private","chain":"input","expr":[{"drop":null}]}`
	echo := []byte(`{"nftables":[{"add":{"rule":` + allow + `}},{"add":{"rule":` + allow + `}},{"add":{"rule":` + drop + `}}]}`)
	readback := []byte(`{"nftables":[{"chain":{"family":"inet","table":"nex_private","name":"input","type":"filter","hook":"input","policy":"accept","prio":0}},{"rule":{"family":"inet","table":"nex_private","chain":"owner","comment":"Nex Core private networks","expr":[{"counter":null}]}},{"rule":` + allow + `},{"rule":` + allow + `},{"rule":` + drop + `}]}`)
	privateNetworkRun = func(context.Context, string, ...string) ([]byte, error) { return readback, nil }
	if err := verifyPrivateFirewall(context.Background(), echo, networks, "a"); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateNoHostNetworkAllowsOnlyKernelIPv6Multicast(t *testing.T) {
	old := privateNetworkRun
	t.Cleanup(func() { privateNetworkRun = old })
	for _, tc := range []struct {
		name, route string
		wantError   bool
	}{
		{"device-scoped kernel multicast", `{"type":"multicast","dst":"ff00::/8","table":"local","protocol":"kernel","metric":256,"flags":[],"pref":"medium"}`, false},
		{"wrong device", `{"type":"multicast","dst":"ff00::/8","dev":"other0","table":"local","protocol":"kernel"}`, true},
		{"device-scoped default", `{"dst":"default"}`, true},
		{"kernel multicast", `{"type":"multicast","dst":"ff00::/8","dev":"nxpt0","table":"local","protocol":"kernel","metric":256,"flags":[],"pref":"medium"}`, false},
		{"unicast", `{"dst":"2001:db8::/64","dev":"nxpt0","protocol":"kernel"}`, true},
		{"default", `{"dst":"default","dev":"nxpt0"}`, true},
		{"nonkernel multicast", `{"type":"multicast","dst":"ff00::/8","dev":"nxpt0","table":"local","protocol":"static"}`, true},
		{"routed multicast", `{"type":"multicast","dst":"ff00::/8","dev":"nxpt0","table":"local","protocol":"kernel","gateway":"2001:db8::1"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			privateNetworkRun = func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if strings.Contains(strings.Join(args, " "), "addr show") {
					return []byte(`[{"ifname":"nxpt0","addr_info":[]}]`), nil
				}
				if len(args) > 1 && args[1] == "-6" {
					return []byte("[" + tc.route + "]"), nil
				}
				return []byte("[]"), nil
			}
			if err := verifyPrivateNoHostNetwork(context.Background(), "nxpt0"); (err != nil) != tc.wantError {
				t.Fatalf("got %v, want error %v", err, tc.wantError)
			}
		})
	}
}

func TestPrivateTransportOptionsDoesNotWaitForNativeOperation(t *testing.T) {
	state := filepath.Join(t.TempDir(), JournalDir)
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	e := NewManaged(state)
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	request := &protocol.BondRequest{OperationID: "local-1", HostID: "host-1", Action: "create", Bond: protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}}
	j := managedJournal{Command: protocol.Command{OperationID: request.OperationID, Kind: "bond-local-create", Bond: request}, Result: protocol.Result{OperationID: request.OperationID, Status: "succeeded"}}
	if err := e.save(j); err != nil {
		t.Fatal(err)
	}
	lock, err := (&Engine{config: Config{StateDir: state}}).lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		done := make(chan error, 1)
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			_, err := e.PrivateTransportOptions("host-1")
			done <- err
		}()
		defer func() {
			unlock(lock)
			<-exited
		}()
		time.Sleep(time.Second)
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("transport observation failed: %v", err)
			}
		default:
			t.Fatal("heartbeat observation waited for the running native operation")
		}
	})
}

func TestPrivateDomainTapsIgnoresSlowStoppedInventory(t *testing.T) {
	fakeCommand(t, "virsh", `shift 2
case "$*" in
"list --uuid") echo running ;;
"list --all --uuid") printf 'stopped\nrunning\n' ;;
"dumpxml running") echo '<domain><devices><interface><source bridge="private0"/><target dev="vnet1"/></interface></devices></domain>' ;;
*) exec sleep 1 ;;
esac`)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	taps, err := privateDomainTaps(ctx, "private0")
	if err != nil || !taps["vnet1"] {
		t.Fatalf("stopped VM inventory blocked active taps: %v %v", taps, err)
	}
}

func TestPrivateIPv6ReadbackUsesAddressIdentity(t *testing.T) {
	details := []byte(`[{"ifname":"nxpt0","linkinfo":{"info_kind":"vxlan","info_data":{"id":7,"link":"eth0","local6":"2001:db8::10","port":4789}}}]`)
	if !privateTunnelDetailsMatch(details, "nxpt0", 7, "2001:DB8:0:0::0010", "eth0") {
		t.Fatal("canonical native local address rejected")
	}
	bindings := []protocol.PrivateBinding{{HostID: "a", Address: "2001:db8::10"}, {HostID: "b", Address: "2001:DB8:0:0::0011"}}
	if err := verifyPrivateFloodDestinations([]byte(`[{"mac":"00:00:00:00:00:00","dst":"2001:db8::11"}]`), bindings, "a"); err != nil {
		t.Fatal(err)
	}
	if err := verifyPrivateFloodDestinations([]byte(`[{"mac":"00:00:00:00:00:00","dst":"invalid"}]`), bindings, "a"); err == nil {
		t.Fatal("invalid forwarding address accepted")
	}
}

func TestPrivateTunnelUnderlayUsesVXLANKernelLink(t *testing.T) {
	// VXLAN iflink equals its own ifindex; its underlay is info_data.link.
	details := []byte(`[{"ifindex":9,"ifname":"nxpt0","linkinfo":{"info_kind":"vxlan","info_data":{"id":7,"link":"eth0","local":"192.0.2.1","port":4789}}}]`)
	if !privateTunnelDetailsMatch(details, "nxpt0", 7, "192.0.2.1", "eth0") {
		t.Fatal("real VXLAN underlay rejected")
	}
	if privateTunnelDetailsMatch(details, "nxpt0", 7, "192.0.2.1", "eth1") {
		t.Fatal("changed VXLAN underlay accepted")
	}
	if privateTunnelDetailsMatch([]byte(strings.Replace(string(details), `"link":"eth0",`, "", 1)), "nxpt0", 7, "192.0.2.1", "eth0") {
		t.Fatal("missing VXLAN underlay accepted")
	}
}

func TestPrivatePeerRetirementRejectsCanonicalIPv6Remainder(t *testing.T) {
	stubPrivateFirewallVerification(t)
	oldRun, oldFirewall := privateNetworkRun, privateFirewallRun
	t.Cleanup(func() { privateNetworkRun, privateFirewallRun = oldRun, oldFirewall })
	root := t.TempDir()
	t.Cleanup(NetworkSysfsRootsForTests(root+string(os.PathSeparator), root+string(os.PathSeparator)))
	bridge, tunnel := PrivateNetworkDevices("net-ipv6")
	if err := os.MkdirAll(filepath.Join(root, tunnel), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, tunnel, "ifalias"), []byte("nex-private:net-ipv6"), 0644); err != nil {
		t.Fatal(err)
	}
	current := protocol.NetworkRegistration{ID: "net-ipv6", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1430, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "2001:db8::10"}, {HostID: "b", Interface: "eth0", Address: "2001:DB8:0:0::0011"}}}}
	desired, err := mappedPrivateNetwork(current, protocol.PrivateBinding{HostID: "b"})
	if err != nil {
		t.Fatal(err)
	}
	privateFirewallRun = func(context.Context, []byte, string, ...string) ([]byte, error) { return nil, nil }
	privateNetworkRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "nft" {
			return []byte(`{"nftables":[]}`), nil
		}
		if name == "bridge" && len(args) > 0 && args[0] == "-j" {
			return []byte(`[{"mac":"52:54:00:00:00:01","dst":"2001:db8::11"}]`), nil
		}
		return nil, nil
	}
	if err := RetirePrivatePeer(context.Background(), current, desired, []protocol.NetworkRegistration{current}, "a", "b"); err == nil || !strings.Contains(err.Error(), "revoked private peer remains") {
		t.Fatalf("canonical revoked peer was not detected: %v", err)
	}
}

func TestPrivateNetworkRefusesForeignWildcardPortAcrossAddresses(t *testing.T) {
	oldRun, oldCheck := privateNetworkRun, privateTransportCheck
	t.Cleanup(func() { privateNetworkRun, privateTransportCheck = oldRun, oldCheck })
	privateTransportCheck = func(protocol.PrivateNetwork, string) error { return nil }
	privateNetworkRun = func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`[{"ifname":"foreign0","linkinfo":{"info_kind":"vxlan","info_data":{"id":8,"local":"198.51.100.10","port":4789}}}]`), nil
	}
	bridge, _ := PrivateNetworkDevices("net-port")
	network := protocol.NetworkRegistration{ID: "net-port", Kind: "private", Source: bridge, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}}}}
	if err := ApplyPrivateNetwork(context.Background(), network, nil, "a"); err == nil || !strings.Contains(err.Error(), "foreign VXLAN shares") {
		t.Fatalf("other-address foreign VXLAN was not refused: %v", err)
	}
}

func TestPrivateNetworkNativeLifecycle(t *testing.T) {
	if os.Getenv("NEX_TEST_PRIVATE_NETNS") != "1" {
		t.Skip("requires root, network namespaces, iproute2 and nftables")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if os.Getenv("NEX_TEST_PRIVATE_NETNS_CHILD") != "1" {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, "unshare", "--net", "--mount", "--fork", binary, "-test.run", "^TestPrivateNetworkNativeLifecycle$", "-test.v")
		cmd.Env = append(os.Environ(), "NEX_TEST_PRIVATE_NETNS_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated native lifecycle: %v: %s", err, out)
		}
		return
	}
	for _, kind := range []string{"net", "mnt"} {
		self, err := os.Readlink("/proc/self/ns/" + kind)
		initial, initialErr := os.Readlink("/proc/1/ns/" + kind)
		if err != nil || initialErr != nil || self == initial {
			t.Fatal("native test requires isolated network and mount namespaces")
		}
	}
	call := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v: %s", name, args, err, out)
		}
	}
	call("mount", "-t", "sysfs", "sysfs", "/sys")
	call("ip", "link", "add", "transport0", "type", "bridge")
	call("ip", "addr", "add", "192.0.2.1/24", "dev", "transport0")
	call("ip", "link", "set", "dev", "transport0", "up")
	network := protocol.NetworkRegistration{ID: "native-private", Kind: "private", HostID: "a", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "a", Interface: "transport0", Address: "192.0.2.1"}, {HostID: "b", Interface: "transport0", Address: "192.0.2.2"}, {HostID: "c", Interface: "transport0", Address: "192.0.2.3"}}}}
	network.Source, _ = PrivateNetworkDevices(network.ID)
	if err := ApplyPrivateNetwork(ctx, network, nil, "a"); err != nil {
		t.Fatalf("create: %v", err)
	}

	oldAppsDir := AppsDir
	AppsDir = t.TempDir()
	t.Cleanup(func() { AppsDir = oldAppsDir })
	fakeCommand(t, "virsh", `exit 0`)
	link := protocol.AppsLink{Name: "0123456789", Bridge: network.Source, MAC: "06:11:22:33:44:55", MTU: 1450}
	if err := saveAppsHost(AppsHostRecord{Enabled: true, Links: []protocol.AppsLink{link}}); err != nil {
		t.Fatal(err)
	}
	if err := applyLink(ctx, link); err != nil {
		t.Fatal(err)
	}
	if err := verifyPrivateTopology(ctx, network, "a"); err != nil {
		t.Fatalf("recorded application peer: %v", err)
	}
	call("ip", "addr", "add", "192.0.2.99/32", "dev", "nxa"+link.Name)
	if err := verifyPrivateTopology(ctx, network, "a"); err == nil {
		t.Fatal("host-addressed application peer admitted")
	}
	call("ip", "addr", "del", "192.0.2.99/32", "dev", "nxa"+link.Name)
	call("ip", "link", "add", "foreign0", "type", "veth", "peer", "name", "foreign1")
	call("ip", "link", "set", "dev", "foreign0", "master", network.Source)
	if err := verifyPrivateTopology(ctx, network, "a"); err == nil {
		t.Fatal("foreign bridge port admitted")
	}
	call("ip", "link", "del", "dev", "foreign0")
	// Both remote endpoints are absent. An unchanged local VM still has a usable
	// path, while new attachments and migration retain complete peer-proof admission.
	network.ClusterID, network.Name = "cluster-1", "Private"
	e := NewManaged(t.TempDir())
	command := protocol.Command{OperationID: "native-register", Kind: "network-register", Network: &network}
	if err := e.save(managedJournal{Command: command, Result: protocol.Result{OperationID: command.OperationID, Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	vm := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", ClusterID: "cluster-1", HostID: "a", NICs: []protocol.VMNIC{{NetworkID: network.ID, Model: "virtio"}}}
	start := WithPrivateNetworkLocalVM(ctx, vm, []protocol.NetworkRegistration{network}, 1)
	start = WithPrivateNetworkBondGuard(start, e, func() (PrivateNetworkAuthoritySnapshot, func(), error) {
		return PrivateNetworkAuthoritySnapshot{MembershipGeneration: 1}, func() {}, nil
	})
	start, release := beginPrivateNetworkAuthorityScope(start)
	if err := verifyPrivateVMNetwork(start, network, vm); err != nil {
		release()
		t.Fatalf("local start with offline peer: %v", err)
	}
	if err := verifyNetwork(start, network); err == nil {
		release()
		t.Fatal("local start evidence admitted a new attachment")
	}
	changed := vm
	changed.Revision++
	if err := verifyPrivateVMNetwork(start, network, changed); err == nil {
		release()
		t.Fatal("changed VM definition admitted as an existing start")
	}
	release()
	// A fresh checksum edit carries its exact requested definition through both
	// placement and native update network validation, without remote peer proofs.
	next := vm
	next.Revision++
	next.NICs = append([]protocol.VMNIC(nil), vm.NICs...)
	next.NICs[0].DisableRXChecksumOffload = true
	edit := WithPrivateNetworkLocalVM(ctx, next, []protocol.NetworkRegistration{network}, 1)
	edit = WithPrivateNetworkBondGuard(edit, e, func() (PrivateNetworkAuthoritySnapshot, func(), error) {
		return PrivateNetworkAuthoritySnapshot{MembershipGeneration: 1}, func() {}, nil
	})
	edit, releaseEdit := beginPrivateNetworkAuthorityScope(edit)
	journals, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	if err := placementNetworks(edit, journals, next); err != nil {
		t.Fatalf("fresh checksum edit placement with offline peers: %v", err)
	}
	if err := verifyPrivateVMNetwork(edit, network, next); err != nil {
		t.Fatalf("checksum update network validation with offline peers: %v", err)
	}
	changed = next
	changed.NICs = append([]protocol.VMNIC(nil), next.NICs...)
	changed.NICs[0].MAC = "52:54:00:00:00:99"
	if err := placementNetworks(edit, journals, changed); err == nil {
		t.Fatal("checksum edit context admitted a different NIC claim")
	}
	if err := placementNetworks(ctx, journals, next); err == nil {
		t.Fatal("fresh checksum edit admitted without local authority or remote proof")
	}
	releaseEdit()
	call("ip", "link", "del", "dev", "nxa"+link.Name)
	if err := RemovePrivateNetwork(ctx, network, nil, "a"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	bridge, tunnel := PrivateNetworkDevices(network.ID)
	if exists(sysNet+bridge) || exists(sysNet+tunnel) {
		t.Fatal("removed private devices remain")
	}
	if err := ApplyPrivateNetwork(ctx, network, nil, "a"); err != nil {
		t.Fatalf("recreate after removal: %v", err)
	}
	if err := RemovePrivateNetwork(ctx, network, nil, "a"); err != nil {
		t.Fatalf("second removal: %v", err)
	}
}

func TestPrivateTopologySerializesApplicationReconciliation(t *testing.T) {
	appsHostMu.Lock()
	done := make(chan error, 1)
	go func() {
		done <- verifyPrivateTopologyPorts(context.Background(), protocol.NetworkRegistration{}, "a", true)
	}()
	select {
	case <-done:
		appsHostMu.Unlock()
		t.Fatal("topology inspection raced application reconciliation")
	case <-time.After(50 * time.Millisecond):
	}
	appsHostMu.Unlock()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("invalid topology accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("topology inspection did not resume")
	}
}

func TestRetiredPrivateNetworkRequiresAbsentNativeDevices(t *testing.T) {
	previous := sysNet
	sysNet = t.TempDir() + string(os.PathSeparator)
	t.Cleanup(func() { sysNet = previous })
	e := managedTestEngine(t.TempDir())
	request := protocol.Command{OperationID: "create", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "network-1", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	network := *request.Network
	private := *network.Private
	private.VNI = 7
	network.Private = &private
	network.Source, _ = PrivateNetworkDevices(network.ID)
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "create", Kind: "network-register", Network: &network}, Result: protocol.Result{OperationID: "create", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	remove := protocol.Command{OperationID: "remove", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: network.ID, ClusterID: network.ClusterID, HostID: network.HostID, ExpectedGeneration: 1}}
	if err := e.save(managedJournal{Command: remove, Result: protocol.Result{OperationID: "remove", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	reservations := []protocol.PrivateVNIReservation{{NetworkID: network.ID, OperationID: request.OperationID, VNI: 7, Request: &request}}
	if err := e.VerifyRetiredPrivateNetworks("cluster-1", reservations); err != nil {
		t.Fatal(err)
	}
	if err := e.save(managedJournal{Command: remove, Result: protocol.Result{OperationID: "remove", Status: "succeeded"}, EjectCleanup: &ejectCleanup{ClusterID: network.ClusterID, HostID: network.HostID, Resource: "network", ResourceID: network.ID, MembershipGeneration: 2}}); err != nil {
		t.Fatal(err)
	}
	if err := e.VerifyRetiredPrivateNetworks("cluster-1", reservations); err == nil {
		t.Fatal("member ejection cleanup was treated as terminal network removal")
	}
	if err := e.VerifyEjectedPrivateNetworks("cluster-1", "host-1", 2, reservations); err != nil {
		t.Fatalf("authenticated local leave: %v", err)
	}
	if err := e.VerifyEjectedPrivateNetworks("cluster-1", "other-host", 2, reservations); err == nil {
		t.Fatal("another host's cleanup allowed ejection retirement")
	}
	if err := e.VerifyEjectedPrivateNetworks("cluster-1", "host-1", 1, reservations); err == nil {
		t.Fatal("future eject cleanup allowed retirement")
	}
	if err := e.VerifyEjectedPrivateNetworks("cluster-1", "host-1", 3, reservations); err != nil {
		t.Fatalf("historical local cleanup blocked later leave: %v", err)
	}
	if err := RehomeLeavingClusterScope(e.stateDir, "cluster-2", "host-1"); err != nil {
		t.Fatal(err)
	}
	command, ok := e.JournaledCommand("create")
	if !ok || command.Network.ClusterID != "cluster-1" {
		t.Fatal("leave rewrote private registration history")
	}
	if err := e.VerifyRetiredPrivateNetworks("cluster-2", nil); err != nil {
		t.Fatalf("later join at new scope: %v", err)
	}
	if err := e.save(managedJournal{Command: remove, Result: protocol.Result{OperationID: "remove", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	bridge, _ := PrivateNetworkDevices(network.ID)
	if err := os.Mkdir(filepath.Join(sysNet, bridge), 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.VerifyRetiredPrivateNetworks("cluster-1", reservations); err == nil {
		t.Fatal("existing native bridge allowed join")
	}
}

func TestRetiredPrivateNetworkIgnoresNativelyFailedAllocation(t *testing.T) {
	previous := sysNet
	sysNet = t.TempDir() + string(os.PathSeparator)
	t.Cleanup(func() { sysNet = previous })
	e := managedTestEngine(t.TempDir())
	request := protocol.Command{OperationID: "create", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "network-2", ClusterID: "cluster-1", HostID: "host-1", Kind: "private", Private: &protocol.PrivateNetwork{VNI: 9, MTU: 1450}}}
	bridge, _ := PrivateNetworkDevices("network-2")
	applied := *request.Network
	applied.Source = bridge
	failed := request
	failed.Network = &applied
	if err := e.save(managedJournal{Command: failed, Result: protocol.Result{OperationID: "create", Status: "failed", Error: "native apply failed"}}); err != nil {
		t.Fatal(err)
	}
	reservations := []protocol.PrivateVNIReservation{{NetworkID: "network-2", OperationID: request.OperationID, VNI: 9, Request: &request}}
	if err := e.VerifyRetiredPrivateNetworks("cluster-1", reservations); err != nil {
		t.Fatalf("failed allocation blocked retirement: %v", err)
	}
	if err := os.Mkdir(filepath.Join(sysNet, bridge), 0700); err != nil {
		t.Fatal(err)
	}
	if err := e.VerifyRetiredPrivateNetworks("cluster-1", reservations); err == nil {
		t.Fatal("leftover native bridge of a failed allocation allowed retirement")
	}
}

func TestPrivateNetworkNICMTU(t *testing.T) {
	v := protocol.VMCreateSpec{ID: "12345678-1234-4234-8234-123456789012", Name: "guest", CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512}, Disks: []protocol.VMDisk{{Name: "system", Bus: "virtio"}}, NICs: []protocol.VMNIC{{NetworkID: "net", Model: "e1000"}}, Boot: protocol.VMBoot{Firmware: "bios"}}
	nets := []protocol.NetworkRegistration{{Kind: "private", Source: "br-private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	b, err := testDomainXML(v, nets, []string{"/disk"}, "")
	if err != nil || !strings.Contains(string(b), `<mtu size="1450"></mtu>`) {
		t.Fatalf("private network MTU not applied to tap: %v\n%s", err, b)
	}
	v.NICs[0].Model, v.NICs[0].MTU = "virtio", 1500
	if _, err = testDomainXML(v, nets, []string{"/disk"}, ""); err == nil {
		t.Fatal("accepted a NIC MTU above the private network MTU")
	}
}

func TestPreserveNICAddressesByAlias(t *testing.T) {
	var native managedDomain
	if err := xml.Unmarshal([]byte(`<domain><devices><interface type="bridge"><mac address="52:54:00:aa:bb:cc"/><alias name="ua-nex-nic-one"/><address type="pci" domain="0x0000" bus="0x02" slot="0x01" function="0x0"/></interface></devices></domain>`), &native); err != nil {
		t.Fatal(err)
	}
	expected := []byte(`<domain><devices><interface type="bridge"><alias name="ua-nex-nic-one"/></interface></devices></domain>`)
	current := protocol.VMCreateSpec{NICs: []protocol.VMNIC{{ID: "one", MAC: "52:54:00:aa:bb:cc"}}}
	result, err := preserveNICAddresses(expected, native, current)
	if err != nil || !strings.Contains(string(result), `bus="0x02"`) {
		t.Fatalf("native address lost: %v\n%s", err, result)
	}
	native.Devices.Interfaces[0].Alias.Name = "ua-nex-nic-other"
	if _, err = preserveNICAddresses(expected, native, current); err == nil {
		t.Fatal("accepted a missing native NIC identity")
	}
	if sameNICAddress(nil, native.Devices.Interfaces[0].Address) {
		t.Fatal("accepted a missing native address after definition")
	}
}

func TestLegacyNICNormalizationRequiresUnchangedExactMACs(t *testing.T) {
	current := managedTestVM()
	current.NICs = []protocol.VMNIC{{NetworkID: "n", Model: "virtio"}}
	next := current
	next.Revision++
	next.StartAfterCreate = false
	next.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "n", Model: "virtio", MAC: protocol.DerivedMAC(current.ID, 0)}}
	if ok, err := legacyNICNormalization(current, next); err != nil || !ok {
		t.Fatalf("normalization refused: %v", err)
	}
	next.NICs[0].Model = "e1000"
	if _, err := legacyNICNormalization(current, next); err == nil {
		t.Fatal("accepted a combined normalization and adapter edit")
	}
}

func TestLegacyNICNormalizationPreservesNativeSlot(t *testing.T) {
	var native managedDomain
	if err := xml.Unmarshal([]byte(`<domain><devices><interface type="bridge"><mac address="52:54:00:aa:bb:cc"/><address type="pci" bus="0x03" slot="0x01"/></interface></devices></domain>`), &native); err != nil {
		t.Fatal(err)
	}
	expected := []byte(`<domain><devices><interface type="bridge"><mac address="52:54:00:aa:bb:cc"/><alias name="ua-nex-nic-one"/></interface></devices></domain>`)
	got, err := preserveLegacyNICAddresses(expected, native, protocol.VMCreateSpec{NICs: []protocol.VMNIC{{MAC: "52:54:00:aa:bb:cc"}}})
	if err != nil || !strings.Contains(string(got), `bus="0x03"`) || !strings.Contains(string(got), `ua-nex-nic-one`) {
		t.Fatalf("normalization lost slot or alias: %v\n%s", err, got)
	}
	native.Devices.Interfaces = append(native.Devices.Interfaces, native.Devices.Interfaces[0])
	if _, err = preserveLegacyNICAddresses(expected, native, protocol.VMCreateSpec{NICs: []protocol.VMNIC{{MAC: "52:54:00:aa:bb:cc"}}}); err == nil {
		t.Fatal("accepted ambiguous native MAC")
	}
}

func TestNICPlacementsTransferByStableIdentity(t *testing.T) {
	spec := managedTestVM()
	spec.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	var native managedDomain
	if err := xml.Unmarshal([]byte(`<domain><devices><interface type="bridge"><mac address="52:54:00:aa:bb:cc"/><alias name="ua-nex-nic-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"/><address type="pci" domain="0x0000" bus="0x04" slot="0x01" function="0x0"/></interface></devices></domain>`), &native); err != nil {
		t.Fatal(err)
	}
	placements, err := observeNICPlacements(spec, native)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := testDomainXML(spec, []protocol.NetworkRegistration{{Kind: "bridge", Source: "br-target"}}, []string{"/disk"}, "")
	if err != nil {
		t.Fatal(err)
	}
	result, err := attachNICPlacements(raw, spec, placements)
	if err != nil || !strings.Contains(string(result), `bus="0x04"`) || !strings.Contains(string(result), `bridge="br-target"`) {
		t.Fatalf("target lost the slot or network mapping: %v\n%s", err, result)
	}
	if err := ValidateNICPlacements(spec, nil); err == nil {
		t.Fatal("accepted missing source NIC placement")
	}
}
