// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestAppContainerNetworks(t *testing.T) {
	old := Docker
	t.Cleanup(func() { Docker = old })
	const task = "aaaaaaaaaaaaaaaaaaaaaaaaa"
	const node = "bbbbbbbbbbbbbbbbbbbbbbbbb"
	id := strings.Repeat("c", 64)
	const stack = "nex-0123456789ab"
	base := `{"ID":"` + id + `","Running":true,"Stack":"` + stack + `","Task":"` + task + `","Node":"` + node + `","Networks":{"ingress":{"IPAddress":"10.0.0.2"},"default":{"IPAddress":"172.18.0.3","GlobalIPv6Address":"2001:0db8::3"},"shared":{"IPAddress":"10.1.0.4"},"lan":{"IPAddress":"192.0.2.20","GlobalIPv6Address":"2001:db8:1::20"}}}`
	for _, tc := range []struct {
		name, inspection string
		inspectErr       bool
		wantErr          bool
	}{
		{"all attachments", base, false, false},
		{"disappeared", "", true, true},
		{"stopped", strings.Replace(base, `"Running":true`, `"Running":false`, 1), false, true},
		{"wrong task", strings.Replace(base, task, strings.Repeat("d", 25), 1), false, true},
		{"wrong node", strings.Replace(base, node, strings.Repeat("d", 25), 1), false, true},
		{"wrong stack", strings.Replace(base, stack, "nex-aaaaaaaaaaaa", 1), false, true},
		{"wrong container", strings.Replace(base, id, strings.Repeat("e", 64), 1), false, true},
		{"invalid IP", strings.Replace(base, "10.0.0.2", "not-an-ip", 1), false, true},
		{"missing networks", strings.Replace(base, `"Networks":{`, `"other":{`, 1), false, true},
		{"empty networks", `{"ID":"` + id + `","Running":true,"Stack":"` + stack + `","Task":"` + task + `","Node":"` + node + `","Networks":{}}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				if args[0] == "ps" {
					joined := strings.Join(args, " ")
					if !strings.Contains(joined, "label=com.docker.swarm.task.id") || !strings.Contains(joined, "--no-trunc") {
						t.Fatal(args)
					}
					return []byte(id + " " + stack + " " + task + "\n" + strings.Repeat("f", 64) + " unrelated " + task), nil
				}
				if len(args) != 5 || args[0] != "container" || args[4] != id || strings.Contains(args[3], "json .Config}}") {
					t.Fatal(args)
				}
				if tc.inspectErr {
					return nil, errors.New("secret error details")
				}
				return []byte(tc.inspection), nil
			}
			got, err := observeAppContainerNetworks(context.Background(), node)
			if err != "" || len(got) != 1 {
				t.Fatalf("%+v %s", got, err)
			}
			network := got[task]
			if (network.Error != "") != tc.wantErr || network.Addresses == nil {
				t.Fatalf("%+v", network)
			}
			if tc.wantErr && len(network.Addresses) != 0 {
				t.Fatal("published stale or partial addresses", network)
			}
			if tc.name == "all attachments" {
				want := []protocol.AppContainerAddress{{Network: "default", Address: "172.18.0.3"}, {Network: "default", Address: "2001:db8::3"}, {Network: "ingress", Address: "10.0.0.2"}, {Network: "lan", Address: "192.0.2.20"}, {Network: "lan", Address: "2001:db8:1::20"}, {Network: "shared", Address: "10.1.0.4"}}
				if !reflect.DeepEqual(network.Addresses, want) {
					t.Fatalf("%+v", network)
				}
			}
		})
	}
}

func TestAppContainerNetworksBoundsAndFailure(t *testing.T) {
	old := Docker
	t.Cleanup(func() { Docker = old })
	for _, tc := range []struct {
		name, output string
		fail         bool
	}{
		{"failed", "", true}, {"too many", strings.Repeat("container\n", 65), false}, {"malformed", "unexpected", false}, {"large", strings.Repeat("x", 65537), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			Docker = func(context.Context, []byte, ...string) ([]byte, error) {
				if tc.fail {
					return nil, errors.New("failed")
				}
				return []byte(tc.output), nil
			}
			got, err := observeAppContainerNetworks(context.Background(), "node")
			if got != nil || err == "" {
				t.Fatalf("%+v %q", got, err)
			}
		})
	}
	var inspected appNetworkInspection
	raw := `{"Networks":{}}`
	if err := json.Unmarshal([]byte(raw), &inspected); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 65; i++ {
		inspected.Networks[strings.Repeat("n", i+1)] = struct{ IPAddress, GlobalIPv6Address string }{IPAddress: "192.0.2.1"}
	}
	if got, err := appContainerAddresses(inspected); err == nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}

func TestAppNetworkInspectionFailureKeepsStopProof(t *testing.T) {
	f := &fakeHostDocker{swarm: "swarm-1"}
	f.install(t)
	old := Docker
	Docker = func(ctx context.Context, in []byte, args ...string) ([]byte, error) {
		if args[0] == "ps" && len(args) > 2 && args[1] == "--no-trunc" {
			return nil, errors.New("network listing failed")
		}
		return old(ctx, in, args...)
	}
	got := EnsureAppsHost(context.Background(), protocol.AppsHostRequest{Enabled: true, Advertise: "192.0.2.11", SwarmID: "swarm-1"})
	if got.State != protocol.AppNodeReady || got.Error != "" || len(got.Running) != 1 || got.ContainerNetworksError == "" {
		t.Fatalf("%+v", got)
	}
}

func TestAppContainerNetworksDuplicateAndNextPass(t *testing.T) {
	old := Docker
	t.Cleanup(func() { Docker = old })
	const task = "aaaaaaaaaaaaaaaaaaaaaaaaa"
	id := strings.Repeat("c", 64)
	calls := 0
	Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
		if args[0] == "ps" {
			calls++
			if calls == 1 {
				return []byte(strings.Repeat(id+" nex-0123456789ab "+task+"\n", 2)), nil
			}
			return nil, errors.New("offline")
		}
		return []byte(`{"ID":"` + id + `","Running":true,"Stack":"nex-0123456789ab","Task":"` + task + `","Node":"node","Networks":{"lan":{"IPAddress":"192.0.2.1"}}}`), nil
	}
	first, err := observeAppContainerNetworks(context.Background(), "node")
	if err != "" || first[task].Error == "" || len(first[task].Addresses) != 0 {
		t.Fatal(first, err)
	}
	next, err := observeAppContainerNetworks(context.Background(), "node")
	if next != nil || err == "" {
		t.Fatal("retained old observation", next, err)
	}
}

func TestAppContainerGatewayObservationChecksCurrentIdentity(t *testing.T) {
	oldDocker, oldGateway := Docker, appGatewayRun
	t.Cleanup(func() { Docker, appGatewayRun = oldDocker, oldGateway })
	id, task, node := strings.Repeat("c", 64), strings.Repeat("a", 25), strings.Repeat("b", 25)
	base := `{"ID":"` + id + `","Running":true,"Stack":"nex-0123456789ab","Task":"` + task + `","Node":"` + node + `","Sandbox":"/run/docker/netns/012345abcdef","Networks":{"lan":{"IPAddress":"192.0.2.20"}}}`
	for _, tc := range []struct {
		name, current string
		gatewayFails  bool
		changed       bool
	}{
		{"stable", base, false, false},
		{"routing unavailable preserves addresses", base, true, false},
		{"task replaced", strings.ReplaceAll(base, task, strings.Repeat("d", 25)), false, true},
		{"namespace replaced", strings.ReplaceAll(base, "012345abcdef", "012345abcdee"), false, true},
		{"addresses changed", strings.ReplaceAll(base, "192.0.2.20", "192.0.2.21"), false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inspections := 0
			Docker = func(_ context.Context, _ []byte, args ...string) ([]byte, error) {
				if args[0] == "ps" {
					return []byte(id + " nex-0123456789ab " + task), nil
				}
				inspections++
				if inspections == 1 {
					return []byte(base), nil
				}
				return []byte(tc.current), nil
			}
			appGatewayRun = func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if tc.gatewayFails {
					return nil, errors.New("unavailable")
				}
				if args[5] == "route" {
					return []byte(`[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"}]`), nil
				}
				return []byte(`[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.20","scope":"global"}]}]`), nil
			}
			got, err := observeAppContainerNetworks(context.Background(), node)
			network := got[task]
			if err != "" || inspections != 2 || (network.Error != "") != tc.changed {
				t.Fatal(got, err, inspections)
			}
			if tc.changed {
				if len(network.Addresses) != 0 || network.PrimaryAddress != "" || network.DefaultGateway != "" {
					t.Fatal("reported stale route or addresses", network)
				}
			} else if tc.gatewayFails {
				if len(network.Addresses) != 1 || network.GatewayError == "" || network.PrimaryAddress != "" || network.DefaultGateway != "" {
					t.Fatal("routing failure lost known addresses or invented route", network)
				}
			} else if network.PrimaryAddress != "192.0.2.20" || network.DefaultGateway != "192.0.2.1" || network.GatewayError != "" {
				t.Fatal(network)
			}
		})
	}
}
