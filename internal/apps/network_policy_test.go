// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestRenderPublishPortsPolicy(t *testing.T) {
	const compose = `services:
  fixed:
    image: nginx:1
    ports: ["8089:89"]
  web:
    image: nginx:1
    ports: ["${PORT:-8081}:81"]
    environment: ["ANSWER=${PORT:-8081}"]
  extra:
    image: nginx:1
  host:
    image: nginx:1
    ports: [{target: 82, published: 8082, mode: host}]
`
	on, off := true, false
	// PublishPorts=false strips package, advanced, and override ports while keeping answers and overlays.
	disabled := protocol.AppSettings{
		Name: "Reader", Copies: 1, PublishPorts: &off,
		Answers:   map[string]string{"PORT": "8181"},
		Advanced:  protocol.AppAdvanced{Ports: []protocol.AppPort{{Service: "extra", Published: 8083, Target: 83}}},
		Overrides: "services:\n  override:\n    image: nginx:1\n    ports: [\"8084:84\"]\n",
	}
	rendered := render(t, compose, disabled)
	if strings.Contains(rendered, "ports:") {
		t.Fatalf("publication survived PublishPorts=false:\n%s", rendered)
	}
	if !strings.Contains(rendered, "ANSWER=8181") || !strings.Contains(rendered, "name: nex-apps") {
		t.Fatalf("answer or overlay lost:\n%s", rendered)
	}

	// PublishPorts=nil or true preserves package, advanced, and override ports.
	for _, pub := range []*bool{nil, &on} {
		settings := protocol.AppSettings{
			Name: "Reader", Copies: 1, PublishPorts: pub,
			Answers:   map[string]string{"PORT": "8181"},
			Advanced:  protocol.AppAdvanced{Ports: []protocol.AppPort{{Service: "extra", Published: 8083, Target: 83}}},
			Overrides: "services:\n  override:\n    image: nginx:1\n    ports: [\"8084:84\"]\n",
		}
		got := render(t, compose, settings)
		for _, want := range []string{"8089:89", "8181:81", "published: 8083", "8084:84", "published: 8082"} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %q with PublishPorts=%v:\n%s", want, pub, got)
			}
		}
	}

	// Dedicated cluster primary refuses host-mode ports unless PublishPorts is false.
	lanSettings := protocol.AppSettings{
		Name: "Reader", Copies: 1, PrimaryNetwork: "vlan4", PublishPorts: &on,
		Networks: []protocol.AppNetwork{{NetworkID: "vlan4", Service: "fixed", Mode: protocol.AppNetworkDHCP}},
	}
	if _, err := Render(RenderInput{Compose: compose, AppID: id, Settings: lanSettings, LAN: []string{"nex-lan"}, Reach: []string{"h1"}}); err == nil || !strings.Contains(err.Error(), "host-mode published ports") {
		t.Fatalf("expected host-mode refusal on dedicated cluster primary, got %v", err)
	}

	// A record from before the publish choice existed follows the install default of its network.
	lanSettings.PublishPorts = nil
	got, err := Render(RenderInput{Compose: compose, AppID: id, Settings: lanSettings, LAN: []string{"nex-lan"}, Reach: []string{"h1"}})
	if err != nil || strings.Contains(got, "ports:") {
		t.Fatalf("unset publish on a dedicated cluster primary: %v\n%s", err, got)
	}
	swarm := []protocol.AppSwarmNetwork{{ID: "overlay", Name: "media"}}
	unset := protocol.AppSettings{Name: "Reader", Copies: 1, PrimaryNetwork: "overlay", SwarmNetworks: []protocol.AppSwarmAttachment{{NetworkID: "overlay"}}}
	for _, internal := range []bool{false, true} {
		swarm[0].Internal = internal
		if got := PublishesPorts(unset, swarm); got == internal {
			t.Fatalf("internal=%v: unset publish on a Swarm primary publishes %v", internal, got)
		}
	}
}

func TestCheckPrimaryServiceWithHistoricalPublication(t *testing.T) {
	p, err := Parse("services:\n  web:\n    image: nginx:1\n    ports: [\"8080:80\"]\n  db:\n    image: postgres:16\n")
	if err != nil {
		t.Fatal(err)
	}
	facts := ClusterFacts{
		Hosts:    []protocol.AppFormHost{{ID: "h1", Name: "one", Enabled: true}},
		Networks: []LANFacts{{AppFormNetwork: protocol.AppFormNetwork{ID: "lan", Name: "Main network", Kind: "lan", Hosts: []string{"h1"}}}},
	}
	settings := protocol.AppSettings{Copies: 1, PrimaryNetwork: "lan", Networks: []protocol.AppNetwork{{NetworkID: "lan", Service: "db", Mode: protocol.AppNetworkDHCP}}}
	got := strings.Join(Check(p, settings, facts), " ")
	if !strings.Contains(got, "must attach to the primary service web") {
		t.Fatalf("problems: %s", got)
	}
	settings.Networks[0].Service = "web"
	if got := Check(p, settings, facts); len(got) != 0 {
		t.Fatalf("unpublished primary-service attachment refused: %v", got)
	}
}

func TestPortConflictsProtocolAndHostModeScope(t *testing.T) {
	used := []UsedPort{
		{Published: 443, Protocol: "tcp", AppID: "other-1", AppName: "Proxy", Ingress: true},
		{Published: 8080, Protocol: "tcp", AppID: "other-2", AppName: "Pinned", Ingress: false, HostIDs: []string{"h1"}},
	}
	conflicts := func(compose string, hostIDs []string) []protocol.AppPortConflict {
		t.Helper()
		mine, err := PublishedPorts(compose, "self", "Self", hostIDs)
		if err != nil {
			t.Fatal(err)
		}
		return PortConflicts(mine, used)
	}
	// TCP and UDP on the same port do not conflict.
	if got := conflicts("services:\n  quic:\n    image: quic:1\n    ports: [\"443:443/udp\"]\n", nil); len(got) != 0 {
		t.Fatalf("UDP 443 blocked by TCP 443: %+v", got)
	}
	// A protocol written in capitals is the same protocol.
	if got := conflicts("services:\n  web:\n    image: nginx:1\n    ports: [{target: 80, published: 443, protocol: TCP}]\n", nil); len(got) != 1 || got[0].Protocol != "tcp" {
		t.Fatalf("443/TCP missed TCP 443: %+v", got)
	}
	// Disjoint host-mode ports on h1 vs h2 are allowed; overlapping host h1 is refused.
	hostMode := "services:\n  web:\n    image: nginx:1\n    ports: [{target: 80, published: 8080, mode: host}]\n"
	if got := conflicts(hostMode, []string{"h2"}); len(got) != 0 {
		t.Fatalf("disjoint host-mode port refused: %+v", got)
	}
	if got := conflicts(hostMode, []string{"h1"}); len(got) != 1 {
		t.Fatalf("overlapping host-mode port allowed: %+v", got)
	}
	// PortConflicts preserves the pinned host set when one side is unpinned.
	c1 := PortConflicts(
		[]UsedPort{{Published: 8080, Protocol: "tcp", AppID: "a", Ingress: false}},
		[]UsedPort{{Published: 8080, Protocol: "tcp", AppID: "b", AppName: "B", Ingress: false, HostIDs: []string{"h1"}}},
	)
	if len(c1) != 1 || len(c1[0].HostIDs) != 1 || c1[0].HostIDs[0] != "h1" {
		t.Fatalf("expected conflict on h1 when other is pinned, got %+v", c1)
	}
	c2 := PortConflicts(
		[]UsedPort{{Published: 8080, Protocol: "tcp", AppID: "a", Ingress: false, HostIDs: []string{"h2"}}},
		[]UsedPort{{Published: 8080, Protocol: "tcp", AppID: "b", AppName: "B", Ingress: false}},
	)
	if len(c2) != 1 || len(c2[0].HostIDs) != 1 || c2[0].HostIDs[0] != "h2" {
		t.Fatalf("expected conflict on h2 when mine is pinned, got %+v", c2)
	}
}

// Ports Swarm cannot publish as written are refused before a revision is saved, fixed host port or
// not: a bind address it would drop (publishing on every address instead) and a container port
// Docker would reject.
func TestPortProblemRefusesWhatSwarmCannotHonour(t *testing.T) {
	compose := func(ports string) string { return "services:\n  web:\n    image: nginx:1\n    ports: " + ports + "\n" }
	for _, ports := range []string{
		`["127.0.0.1:8080:8080"]`,
		`["[::1]:8080:8080/udp"]`,
		`["127.0.0.1::80"]`,
		`[{target: 80, published: 8080, host_ip: 127.0.0.1}]`,
		`[{target: 80, host_ip: 127.0.0.1}]`,
		`[{target: eight, published: 8080}]`,
		`[{target: eight}]`,
		`[{published: 8080}]`,
		`["8080:http"]`,
		`["eight"]`,
		`["::1:8080:80"]`,
		`["8000-8001:80-83"]`,
		`["8080:80/bogus"]`,
		`[{target: 80, published: 8080, protocol: bogus}]`,
		`[{target: 80, published: 8080, mode: bogus}]`,
		`[{target: 80, published: "8000-8001"}]`,
	} {
		if err := PortProblem(compose(ports)); err == nil {
			t.Errorf("ports %s accepted", ports)
		}
	}
	valid := compose(`["8080:80/tcp", {target: 81, published: 8081, protocol: UDP, mode: host}, "9000-9001:9000-9001", "9100-9101:91", "80", "80/udp", ":82", {target: 83}, "0:84", "85/sctp"]`)
	if err := PortProblem(valid); err != nil {
		t.Fatalf("valid ports refused: %v", err)
	}
	// Docker picks a free host port for 0, so it is no fixed port to account for.
	if ports, err := PublishedPorts(compose(`["0:80"]`), "self", "Self", nil); err != nil || len(ports) != 0 {
		t.Fatalf("published port 0: %+v %v", ports, err)
	}
	root, err := load(compose(`[{target: 80, published: 0, mode: host}]`))
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range services(root) {
		if hostPort(svc) {
			t.Fatal("a host-mode port published as 0 counted as a fixed host port")
		}
	}
	// Conflict accounting still lists the valid ports of a file holding one PortProblem refuses.
	if ports, err := PublishedPorts(compose(`["127.0.0.1:8080:80", "9090:90"]`), "self", "Self", nil); err != nil || len(ports) != 2 {
		t.Fatalf("published ports of a refused file: %+v %v", ports, err)
	}
}

// A protocol written in capitals is still TCP to the web address lookup, as it is to Docker.
func TestWebPublishedReadsTCPInCapitals(t *testing.T) {
	web := protocol.AppWebInterface{Service: "web", Port: 80, Scheme: "http"}
	rendered := "services:\n  " + RenderedServiceName(id, "web") + ":\n    image: nginx:1\n    ports: [\"8080:80/TCP\"]\n"
	if port, _ := webPublished(web, id, rendered); port != 8080 {
		t.Fatalf("web port published as 8080/TCP not found: %d", port)
	}
}
