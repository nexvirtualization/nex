// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// An attachment joins its service to the network Core named, keeps the service on the stack's
// default network it used implicitly, replaces the old copy before starting the new one, and
// keeps the application on the hosts its networks reach.
func TestRenderNetworkAttachments(t *testing.T) {
	s := protocol.AppSettings{Name: "IT Tools", Copies: 1, Answers: map[string]string{"PORT": "8080"}, Networks: []protocol.AppNetwork{
		{NetworkID: "vlan-1", Service: "it-tools", Mode: protocol.AppNetworkStatic, Address: "192.0.2.10/24", Gateway: "192.0.2.1"},
		{NetworkID: "lan", Service: "it-tools", Mode: protocol.AppNetworkDHCP},
	}}
	got, err := Render(RenderInput{Compose: itTools, AppID: id, Settings: s, Hosts: []string{"h1", "h2", "h3"},
		LAN: []string{"nex-0123abcd4567-0-aaaaaaaa", ""}, Reach: []string{"h1", "h2"}})
	if err != nil {
		t.Fatal(err)
	}
	want := `services:
  nex-0123abcd4567_it-tools:
    image: corentinth/it-tools:1.2.3
    ports: ["8080:80"]
    deploy:
      replicas: 1
      placement:
        constraints:
          - node.labels.nex.host != h3
      update_config:
        order: stop-first
      rollback_config:
        order: stop-first
    networks:
      default:
        aliases:
          - it-tools
      nex_apps:
        aliases:
          - it-tools
      nex_lan0: {}
networks:
  default:
    driver_opts:
      encrypted: "true"
  nex_apps:
    external: true
    name: nex-apps
  nex_lan0:
    external: true
    name: nex-0123abcd4567-0-aaaaaaaa
`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	// A service that names its networks keeps them and gains the attachment.
	compose := "services:\n  web:\n    image: nginx:1.2.3\n    networks: {front: {aliases: [www]}}\nnetworks:\n  front: {}\n"
	got, err = Render(RenderInput{Compose: compose, AppID: id, Settings: protocol.AppSettings{Copies: 1, Networks: []protocol.AppNetwork{{NetworkID: "p1", Service: "web", Mode: protocol.AppNetworkDHCP}}},
		LAN: []string{"nex-0123abcd4567-0-bbbbbbbb"}, Reach: []string{"h1"}})
	if err != nil || !strings.Contains(got, "networks: {front: {aliases: [www, web]}, nex_apps: {aliases: [app]}, nex_lan0: {}}") || !strings.Contains(got, "node.labels.nex.host == h1") {
		t.Fatalf("%v\n%s", err, got)
	}
	// Copies and hosts no network reaches are refused.
	if _, err := Render(RenderInput{Compose: itTools, AppID: id, Settings: protocol.AppSettings{Copies: 2, Networks: s.Networks[:1]}, LAN: []string{"x"}, Reach: []string{"h1"}}); err == nil {
		t.Fatal("rendered two copies with their own address")
	}
	if _, err := Render(RenderInput{Compose: itTools, AppID: id, Settings: protocol.AppSettings{Copies: 1, HostIDs: []string{"h3"}, Networks: s.Networks[:1]}, LAN: []string{"x"}, Reach: []string{"h1"}}); err == nil {
		t.Fatal("rendered on a host its network does not reach")
	}
}

func TestCheckNetworkAttachments(t *testing.T) {
	p, err := Parse(itTools)
	if err != nil {
		t.Fatal(err)
	}
	facts := ClusterFacts{
		StorageTargets: []protocol.AppStorageTarget{{ID: "host"}},
		Hosts:          []protocol.AppFormHost{{ID: "h1", Name: "one", Enabled: true}, {ID: "h2", Name: "two", Enabled: true}},
		Networks: []LANFacts{
			{AppFormNetwork: protocol.AppFormNetwork{ID: "lan", Name: "Main network", Kind: "lan", Hosts: []string{"h1", "h2"}, Prefix: "192.0.2.0/24"}, Avoid: []string{"192.0.2.2", "192.0.2.3"}, Used: []string{"192.0.2.20/24"}},
			{AppFormNetwork: protocol.AppFormNetwork{ID: "vlan-1", Name: "Cameras", Kind: "vlan", Hosts: []string{"h1"}}, Used: []string{"198.51.100.5/24"}},
		},
	}
	attach := func(n ...protocol.AppNetwork) protocol.AppSettings {
		return protocol.AppSettings{Copies: 1, Answers: map[string]string{"PORT": "8080"}, Networks: n}
	}
	static := func(network, address string) protocol.AppNetwork {
		return protocol.AppNetwork{NetworkID: network, Service: "it-tools", Mode: protocol.AppNetworkStatic, Address: address, NoGateway: true}
	}
	if got := Check(p, attach(static("lan", "192.0.2.10/24"), static("vlan-1", "198.51.100.6/24")), facts); len(got) != 0 {
		t.Fatal(got)
	}
	if got := Reach(attach(static("vlan-1", "198.51.100.6/24")), facts); !reflect.DeepEqual(got, []string{"h1"}) {
		t.Fatalf("reach %v", got)
	}
	if got := Failover(p, attach(static("vlan-1", "198.51.100.6/24")), facts); got != "Runs on one only; no automatic failover." {
		t.Fatal(got)
	}
	for name, c := range map[string]struct {
		s    protocol.AppSettings
		want string
	}{
		"copies":          {func() protocol.AppSettings { s := attach(static("lan", "192.0.2.10/24")); s.Copies = 2; return s }(), "runs as one copy"},
		"unknown network": {attach(static("vlan-9", "198.51.100.6/24")), "not in this cluster"},
		"service":         {attach(protocol.AppNetwork{NetworkID: "lan", Service: "db", Mode: protocol.AppNetworkDHCP}), "not a service"},
		"main range":      {attach(static("lan", "198.51.100.6/24")), "must be an address in 192.0.2.0/24"},
		"main prefix":     {attach(static("lan", "192.0.2.10/25")), "must be an address in 192.0.2.0/24"},
		"host address":    {attach(static("lan", "192.0.2.3/24")), "a host's own address"},
		"clash":           {attach(static("lan", "192.0.2.20/24")), "already used by another application"},
		"other prefix":    {attach(static("vlan-1", "198.51.100.6/25")), "use 198.51.100.0/24"},
		"host not reached": {func() protocol.AppSettings {
			s := attach(static("vlan-1", "198.51.100.6/24"))
			s.HostIDs = []string{"h2"}
			return s
		}(), "Cameras does not reach two"},
	} {
		got := Check(p, c.s, facts)
		if !strings.Contains(strings.Join(got, " "), c.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
	facts.Networks[1].Hosts = nil
	if got := Check(p, attach(static("vlan-1", "198.51.100.6/24")), facts); !strings.Contains(strings.Join(got, " "), "No host that runs applications reaches") {
		t.Errorf("unreached network: %v", got)
	}
}
