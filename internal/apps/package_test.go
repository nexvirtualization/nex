// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const lidarr = `x-nex:
  name: Lidarr
  summary: Music collection manager
  category: media
  version: 3.1.6
  publisher: Example maintainers
  docs: https://docs.example.com/lidarr
  release_notes: https://example.com/lidarr/releases
  web: {port: 8686, path: /home}
  architectures: [amd64, arm64]
  memory_mib: 512
  works_with: [prowlarr, sabnzbd]
  post_install: Add a root folder under Settings, Media Management.
  first_sign_in: There is no password until you set one under Settings, General.
  scale: [lidarr, worker]
  options:
    PORT: Web port
    CONFIG: Settings storage
services:
  lidarr:
    image: lscr.io/linuxserver/lidarr:latest
    ports: ["${PORT:-8686}:8686", "6881:6881/udp"]
    volumes: ["${CONFIG}:/config", "music:/music", "/cache"]
  worker:
    image: registry.example.com/worker:2.0
  db:
    image: postgres:latest
volumes:
  music: {}
`

func TestParseMetadata(t *testing.T) {
	p := mustParse(t, lidarr)
	if err := p.ValidateCatalogue(); err != nil {
		t.Fatal(err)
	}
	if p.Version != "3.1.6" || p.Publisher != "Example maintainers" || p.Docs != "https://docs.example.com/lidarr" ||
		p.ReleaseNotes != "https://example.com/lidarr/releases" || p.MemoryMiB != 512 ||
		!reflect.DeepEqual(p.WorksWith, []string{"prowlarr", "sabnzbd"}) || !strings.HasPrefix(p.PostInstall, "Add a root") || !strings.HasPrefix(p.FirstSignIn, "There is") {
		t.Fatalf("%+v", p)
	}
	if want := (protocol.AppWebInterface{Service: "lidarr", Port: 8686, Scheme: "http", Path: "/home"}); p.Web == nil || *p.Web != want {
		t.Fatalf("web %+v", p.Web)
	}
	if !p.Scalable || !reflect.DeepEqual(p.Scale, []string{"lidarr", "worker"}) {
		t.Fatalf("scale %v scalable %v", p.Scale, p.Scalable)
	}
	if !p.RunsOn("arm64") || p.RunsOn("riscv64") || !(Package{}).RunsOn("riscv64") {
		t.Fatal("architectures")
	}
	wantRuns := []protocol.AppServiceInfo{
		{Service: "lidarr", Image: "lscr.io/linuxserver/lidarr:latest", Version: "3.1.6", Scales: true,
			Ports:   []protocol.AppPort{{Service: "lidarr", Published: 8686, Target: 8686, Protocol: "tcp", Variable: "PORT"}, {Service: "lidarr", Published: 6881, Target: 6881, Protocol: "udp"}},
			Folders: []protocol.AppServiceFolder{{Path: "/config", Variable: "CONFIG"}, {Path: "/music", Variable: "MUSIC"}}},
		{Service: "worker", Image: "registry.example.com/worker:2.0", Version: "2.0", Scales: true},
		{Service: "db", Image: "postgres:latest"},
	}
	if !reflect.DeepEqual(p.Runs, wantRuns) {
		t.Fatalf("runs\n got %+v\nwant %+v", p.Runs, wantRuns)
	}
	if want := []protocol.CataloguePort{{Port: 8686, Protocol: "tcp", Label: "Web port"}, {Port: 6881, Protocol: "udp"}}; !reflect.DeepEqual(p.Ports, want) {
		t.Fatalf("ports %+v", p.Ports)
	}
}

func TestParseLongFormPortProtocolMetadata(t *testing.T) {
	compose := `services:
  dns:
    image: dns:1
    ports:
      - target: 53
        published: "${DNS_PORT:-8080}"
        protocol: udp
      - target: 53
        published: 8080
        protocol: tcp
      - target: 80
        published: "${WEB_PORT:-8081}"
        protocol: tcp
`
	p := mustParse(t, compose)
	byVar := map[string]protocol.AppField{}
	for _, f := range p.Fields {
		byVar[f.Variable] = f
	}
	if got := byVar["DNS_PORT"]; got.Kind != protocol.AppFieldPort || got.Service != "dns" || got.Path != "53/udp" || got.Default != "8080" {
		t.Fatalf("DNS_PORT field = %+v, want kind=port service=dns path=53/udp default=8080", got)
	}
	if got := byVar["WEB_PORT"]; got.Kind != protocol.AppFieldPort || got.Service != "dns" || got.Path != "80" || got.Default != "8081" {
		t.Fatalf("WEB_PORT field = %+v, want kind=port service=dns path=80 default=8081", got)
	}
	wantPorts := []protocol.AppPort{
		{Service: "dns", Published: 8080, Target: 53, Protocol: "udp", Variable: "DNS_PORT"},
		{Service: "dns", Published: 8080, Target: 53, Protocol: "tcp"},
		{Service: "dns", Published: 8081, Target: 80, Protocol: "tcp", Variable: "WEB_PORT"},
	}
	if len(p.Runs) != 1 || !reflect.DeepEqual(p.Runs[0].Ports, wantPorts) {
		t.Fatalf("Runs[0].Ports = %+v, want %+v", p.Runs, wantPorts)
	}
}

func TestParseVersionAndScale(t *testing.T) {
	cases := []struct{ name, compose, version string }{
		{"primary tag", "services: {db: {image: postgres:17}, web: {image: web:1.4, ports: ['80:80']}}\n", "1.4"},
		{"latest says nothing", "services: {web: {image: web:latest}}\n", ""},
		{"declared wins", "x-nex: {version: 2.0.0}\nservices: {web: {image: web:2}}\n", "2.0.0"},
	}
	for _, c := range cases {
		if p := mustParse(t, c.compose); p.Version != c.version {
			t.Errorf("%s: version %q, want %q", c.name, p.Version, c.version)
		}
	}
	if p := mustParse(t, itTools); !reflect.DeepEqual(p.Scale, []string{"it-tools"}) {
		t.Fatalf("scalable: true scales the primary service, got %v", p.Scale)
	}
	if p := mustParse(t, radarr); p.Scalable || p.Scale != nil {
		t.Fatalf("one-copy package scales %v", p.Scale)
	}
	// A catalogue package that says no version is still listed, with its version unknown.
	if p := mustParse(t, "x-nex: {name: A, summary: B, category: tools}\nservices: {a: {image: a:latest}}\n"); p.ValidateCatalogue() != nil || p.Version != "" {
		t.Fatalf("bare latest catalogue package: %v, version %q", p.ValidateCatalogue(), p.Version)
	}
	if p := mustParse(t, "x-nex: {name: A, summary: B, category: tools}\nservices: {a: {image: \"a@sha256:"+strings.Repeat("0", 64)+"\"}}\n"); p.ValidateCatalogue() != nil || p.Version != "" {
		t.Fatalf("digest-only catalogue package: %v, version %q", p.ValidateCatalogue(), p.Version)
	}
}

func TestParseWebInterface(t *testing.T) {
	if p := mustParse(t, custom); p.Web == nil || *p.Web != (protocol.AppWebInterface{Service: "web", Port: 80, Scheme: "http"}) {
		t.Fatalf("custom file web %+v", p.Web)
	}
	if p := mustParse(t, "services: {dns: {image: dns:1, ports: ['53:53/udp']}}\n"); p.Web != nil {
		t.Fatalf("a UDP port is not a web interface: %+v", p.Web)
	}
	if p := mustParse(t, radarr); p.Web != nil {
		t.Fatalf("a package without web declares none, got %+v", p.Web)
	}
	https := mustParse(t, "x-nex: {web: {service: ui, port: 8443, scheme: https}}\nservices: {ui: {image: ui:1}, api: {image: api:1, ports: ['80:80']}}\n")
	if https.Web == nil || *https.Web != (protocol.AppWebInterface{Service: "ui", Port: 8443, Scheme: "https"}) {
		t.Fatalf("declared web %+v", https.Web)
	}
}

func TestParseMetadataRefusals(t *testing.T) {
	for want, xnex := range map[string]string{
		"not a service in the file":      "web: {service: other, port: 80}",
		"listens on, from 1 to 65535":    "web: {port: 0}",
		"scheme must be http or https":   "web: {port: 80, scheme: ftp}",
		"path must start with /":         "web: {port: 80, path: admin}",
		"without spaces, ? or #":         "web: {port: 80, path: \"/a?b=1\"}",
		"unknown architecture":           "architectures: [x86_64]",
		"memory_mib must be 0":           "memory_mib: -1",
		"is not a catalogue app ID":      "works_with: [Bad_ID]",
		"the application's own version":  "version: latest",
		"first_sign_in are at most 2048": "first_sign_in: " + strings.Repeat("a", protocol.AppTextLimit+1),
		"scale: db is not a service":     "scale: [db]",
	} {
		t.Run(want, func(t *testing.T) {
			_, err := Parse("x-nex: {" + xnex + "}\nservices: {web: {image: web:1}}\n")
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got %v, want %q", err, want)
			}
		})
	}
}

func TestWebAddresses(t *testing.T) {
	compose := "x-nex: {name: A, summary: B, category: tools, web: {port: 8686, path: /home}}\nservices:\n  app:\n    image: a:1\n    ports: ['${PORT:-8686}:8686', '9000:9000']\n"
	// Read ingress publication from a historical stack.
	rendered := "services:\n  " + RenderedServiceName(id, "app") + ":\n    image: a:1\n    ports: ['18686:8686']\n"
	p := mustParse(t, compose)
	// A host with no name, and one with applications off, have no address.
	facts := ClusterFacts{Hosts: []protocol.AppFormHost{{ID: "h1", Name: "node1", Enabled: true}, {ID: "h2", Name: "h2", Enabled: true}, {ID: "h3", Name: "node3"}, {ID: "h4", Name: "node4", Enabled: true}}}
	settings := protocol.AppSettings{Name: "A", Copies: 1, HostIDs: []string{"h1"}}
	got := WebAddresses(*p.Web, id, rendered, settings, facts, []string{"192.0.2.20/24", "2001:db8::5"})
	want := []protocol.AppWebAddress{
		{HostID: "h1", URL: "http://node1:18686/home"},
		{HostID: "h4", URL: "http://node4:18686/home"},
		{URL: "http://192.0.2.20:8686/home"},
		{URL: "http://[2001:db8::5]:8686/home"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	// A host-mode port answers only on the hosts the application may run on.
	hostMode := "services:\n  " + RenderedServiceName(id, "app") + ":\n    image: a:1\n    ports: [{target: 8686, published: 18686, mode: host}]\n"
	if got := WebAddresses(*p.Web, id, hostMode, settings, facts, nil); !reflect.DeepEqual(got, want[:1]) {
		t.Fatalf("host-mode port addresses %+v", got)
	}
	off := false
	unpublished, err := Render(RenderInput{Compose: compose, AppID: id, Settings: protocol.AppSettings{Name: "A", Copies: 1, PublishPorts: &off}})
	if err != nil {
		t.Fatal(err)
	}
	if got := WebAddresses(*p.Web, id, unpublished, settings, facts, nil); got != nil {
		t.Fatalf("unpublished web interface has host addresses: %+v", got)
	}
}
