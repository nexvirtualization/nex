// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestAppGatewayAddress(t *testing.T) {
	routes := `[{"dst":"default","gateway":"192.0.2.1","dev":"eth2"}]`
	addresses := `[{"ifname":"eth1","addr_info":[{"family":"inet","local":"198.51.100.10","scope":"global"}]},{"ifname":"eth2","addr_info":[{"family":"inet","local":"192.0.2.20","scope":"global"}]}]`
	for _, tc := range []struct {
		name, routes, addresses, address, gateway string
		bad                                       bool
	}{
		{"dedicated primary", routes, addresses, "192.0.2.20", "192.0.2.1", false},
		{"host mediated primary", strings.ReplaceAll(routes, "192.0.2.1", "172.30.1.1"), strings.ReplaceAll(addresses, "192.0.2.20", "172.30.1.3"), "172.30.1.3", "172.30.1.1", false},
		{"no default", `[]`, addresses, "", "", false},
		{"unknown routes", `null`, addresses, "", "", true},
		{"multiple defaults", `[{"dst":"default","gateway":"192.0.2.1","dev":"eth2"},{"dst":"default","gateway":"198.51.100.1","dev":"eth1"}]`, addresses, "", "", true},
		{"blackhole", `[{"dst":"default","type":"blackhole"}]`, addresses, "", "", true},
		{"wrong device", strings.ReplaceAll(routes, "eth2", "eth3"), addresses, "", "", true},
		{"missing addresses", routes, `null`, "", "", true},
		{"invalid gateway", strings.ReplaceAll(routes, "192.0.2.1", "not-an-ip"), addresses, "", "", true},
		{"invalid source", routes, strings.ReplaceAll(addresses, "192.0.2.20", "not-an-ip"), "", "", true},
		{"ambiguous source", routes, strings.ReplaceAll(addresses, `"local":"192.0.2.20","scope":"global"}`, `"local":"192.0.2.20","scope":"global"},{"family":"inet","local":"192.0.2.21","scope":"global"}`), "", "", true},
		{"preferred source", `[{"dst":"default","gateway":"192.0.2.1","dev":"eth2","prefsrc":"192.0.2.20"}]`, addresses, "192.0.2.20", "192.0.2.1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address, gateway, err := appGatewayAddress([]byte(tc.routes), []byte(tc.addresses))
			if (err != nil) != tc.bad || address != tc.address || gateway != tc.gateway {
				t.Fatalf("address=%q gateway=%q error=%v", address, gateway, err)
			}
		})
	}
}

// Run inside disposable namespaces; never change a host's networking.
func TestAppGatewayNativeNamespace(t *testing.T) {
	if os.Getenv("NEX_TEST_APP_GATEWAY_NATIVE") != "1" {
		t.Skip("opt-in isolated native namespace check")
	}
	for _, kind := range []string{"net", "mnt"} {
		self, err := os.Readlink("/proc/self/ns/" + kind)
		if err != nil {
			t.Fatal(err)
		}
		init, err := os.Readlink("/proc/1/ns/" + kind)
		if err != nil || self == init || os.Geteuid() != 0 {
			t.Fatal("requires root inside separate disposable mount and network namespaces")
		}
	}
	ctx := context.Background()
	native := func(name string, args ...string) {
		t.Helper()
		if out, err := run(ctx, name, args...); err != nil {
			t.Fatalf("%s %v: %s %v", name, args, out, err)
		}
	}
	native("mount", "--make-rprivate", "/")
	native("mount", "-t", "tmpfs", "-o", "size=1m,nodev,nosuid", "tmpfs", "/run")
	const sandbox = "/run/docker/netns/012345abcdef"
	if err := os.MkdirAll("/run/docker/netns", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sandbox, nil, 0600); err != nil {
		t.Fatal(err)
	}
	native("mount", "--bind", "/proc/self/ns/net", sandbox)
	native("ip", "link", "add", "primary0", "type", "dummy")
	native("ip", "address", "add", "192.0.2.20/24", "dev", "primary0")
	native("ip", "link", "set", "primary0", "up")
	native("ip", "link", "add", "secondary0", "type", "dummy")
	native("ip", "address", "add", "198.51.100.20/24", "dev", "secondary0")
	native("ip", "link", "set", "secondary0", "up")
	native("ip", "route", "add", "default", "via", "192.0.2.1", "dev", "primary0")
	address, gateway, err := appContainerGateway(ctx, sandbox)
	if err != nil || address != "192.0.2.20" || gateway != "192.0.2.1" {
		t.Fatal(address, gateway, err)
	}
	native("ip", "route", "del", "default")
	address, gateway, err = appContainerGateway(ctx, sandbox)
	if err != nil || address != "" || gateway != "" {
		t.Fatal("invented fallback when no default route exists", address, gateway, err)
	}
}

func TestAppGatewayNamespaceCommands(t *testing.T) {
	old := appGatewayRun
	t.Cleanup(func() { appGatewayRun = old })
	calls := 0
	appGatewayRun = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls++
		if name != "nsenter" || args[0] != "--net=/run/docker/netns/012345abcdef" || args[1] != "--" || args[2] != "ip" {
			t.Fatal(name, args)
		}
		if strings.Join(args[3:], " ") == "-j -4 route show default" {
			return []byte(`[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"}]`), nil
		}
		if strings.Join(args[3:], " ") != "-j -4 address show" {
			t.Fatal(args)
		}
		return []byte(`[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.20","scope":"global"}]}]`), nil
	}
	for _, path := range []string{"", "/proc/1/ns/net", "/run/docker/netns/../../host", "/run/docker/netns/012345abcdef;reboot"} {
		if _, _, err := appContainerGateway(context.Background(), path); err == nil || calls != 0 {
			t.Fatal("untrusted namespace executed", path, err)
		}
	}
	address, gateway, err := appContainerGateway(context.Background(), "/run/docker/netns/012345abcdef")
	if err != nil || address != "192.0.2.20" || gateway != "192.0.2.1" || calls != 2 {
		t.Fatal(address, gateway, err, calls)
	}
	appGatewayRun = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("native failure") }
	if address, gateway, err := appContainerGateway(context.Background(), "/run/docker/netns/012345abcdef"); err == nil || address != "" || gateway != "" {
		t.Fatal(address, gateway, err)
	}
}
