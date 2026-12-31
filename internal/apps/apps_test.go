// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const radarr = `x-nex:
  name: Radarr
  summary: Movie collection manager
  category: media
  options:
    CONFIG: Settings storage
    MOVIES: Movie library
    PORT: Web port
services:
  radarr:
    image: lscr.io/linuxserver/radarr:1.2.3
    ports: ["${PORT:-7878}:7878"]
    volumes: ["${CONFIG}:/config", "${MOVIES}:/movies"]
`

const miniflux = `x-nex:
  name: Miniflux
  summary: Minimal feed reader
  category: reading
  options:
    DATA: Database storage
    PORT: Web port
    DB_PASSWORD: {label: Database password, type: password}
services:
  miniflux:
    image: miniflux/miniflux:1.2.3
    ports: ["${PORT:-8080}:8080"]
    environment:
      DATABASE_URL: postgres://miniflux:${DB_PASSWORD}@db/miniflux?sslmode=disable
      RUN_MIGRATIONS: 1
  db:
    image: postgres:17.0
    environment:
      POSTGRES_USER: miniflux
      POSTGRES_PASSWORD: ${DB_PASSWORD}
    volumes: ["${DATA}:/var/lib/postgresql/data"]
`

const itTools = `x-nex:
  name: IT Tools
  summary: Handy utilities for developers
  category: tools
  scalable: true
  options:
    PORT: Web port
services:
  it-tools:
    image: corentinth/it-tools:1.2.3
    ports: ["${PORT:-8080}:80"]
`

const custom = `version: "3.8"
services:
  web:
    image: nginx
    ports:
      - target: 80
        published: ${HTTP}
    volumes:
      - type: bind
        source: ${SITE}
        target: /usr/share/nginx/html
        read_only: true
    environment:
      - GREETING=${GREETING:-hello}
`

const id = "0123abcd-4567-89ef-0123-456789abcdef"

func mustParse(t *testing.T, compose string) Package {
	t.Helper()
	p, err := Parse(compose)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseExamples(t *testing.T) {
	cases := []struct {
		name     string
		compose  string
		services []string
		scalable bool
		fields   []protocol.AppField
	}{
		{"radarr", radarr, []string{"radarr"}, false, []protocol.AppField{
			{Variable: "PORT", Label: "Web port", Kind: "port", Default: "7878", Service: "radarr", Path: "7878"},
			{Variable: "CONFIG", Label: "Settings storage", Kind: "storage", Default: "host", Service: "radarr", Path: "/config"},
			{Variable: "MOVIES", Label: "Movie library", Kind: "storage", Default: "host", Service: "radarr", Path: "/movies"},
		}},
		{"miniflux", miniflux, []string{"db", "miniflux"}, false, []protocol.AppField{
			{Variable: "PORT", Label: "Web port", Kind: "port", Default: "8080", Service: "miniflux", Path: "8080"},
			{Variable: "DB_PASSWORD", Label: "Database password", Kind: "password", Required: true},
			{Variable: "DATA", Label: "Database storage", Kind: "storage", Default: "host", Service: "db", Path: "/var/lib/postgresql/data"},
		}},
		{"it-tools", itTools, []string{"it-tools"}, true, []protocol.AppField{
			{Variable: "PORT", Label: "Web port", Kind: "port", Default: "8080", Service: "it-tools", Path: "80"},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := mustParse(t, c.compose)
			if err := p.ValidateCatalogue(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(p.Services, c.services) || p.Scalable != c.scalable || p.Version != "1.2.3" {
				t.Fatalf("services %v scalable %v version %q", p.Services, p.Scalable, p.Version)
			}
			if !reflect.DeepEqual(p.Fields, c.fields) {
				t.Fatalf("fields\n got %+v\nwant %+v", p.Fields, c.fields)
			}
		})
	}
	if p := mustParse(t, miniflux); !reflect.DeepEqual(p.Images, []string{"miniflux/miniflux:1.2.3", "postgres:17.0"}) {
		t.Fatalf("images %v", p.Images)
	}
}

// minifluxVolume is the Miniflux example with the database in a named volume.
var minifluxVolume = strings.NewReplacer(
	"DATA: Database storage", "pg-data.v2: Database storage",
	`["${DATA}:/var/lib/postgresql/data"]`, "\n      - type: volume\n        source: pg-data.v2\n        target: /var/lib/postgresql/data\n        volume: {nocopy: true}",
).Replace(miniflux) + "volumes:\n  pg-data.v2: {}\n  unused: {name: other}\n"

func TestNamedVolumes(t *testing.T) {
	p := mustParse(t, minifluxVolume)
	want := protocol.AppField{Variable: "PG_DATA_V2", Label: "Database storage", Kind: "storage", Default: "host", Service: "db", Path: "/var/lib/postgresql/data"}
	if len(p.Fields) != 3 || p.Fields[2] != want {
		t.Fatalf("fields %+v", p.Fields)
	}
	s := protocol.AppSettings{
		Copies:  1,
		HostIDs: []string{"h1"},
		Answers: map[string]string{"DB_PASSWORD": "x"},
		Storage: []protocol.AppStorage{{Variable: "PG_DATA_V2", Target: "host"}},
	}
	if got := Check(p, protocol.AppSettings{Copies: 1, Answers: s.Answers}, ClusterFacts{Hosts: []protocol.AppFormHost{{ID: "h1", Enabled: true}}}); !slices.Contains(got, "Choose where Database storage is stored.") {
		t.Fatalf("problems %q", got)
	}
	got := render(t, minifluxVolume, s, "h1")
	for _, want := range []string{
		"- type: volume\n        source: nex_pg_data_v2\n        target: /var/lib/postgresql/data\n        volume: {nocopy: true}\n",
		"volumes:\n  nex_pg_data_v2:\n    name: nex-0123abcd4567-pg_data_v2\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "pg-data.v2") || strings.Contains(got, "unused") {
		t.Fatalf("package volume declarations kept:\n%s", got)
	}
	s.HostIDs, s.Storage = nil, []protocol.AppStorage{{Variable: "PG_DATA_V2", Target: "nas1"}}
	got = render(t, minifluxVolume, s, "h1")
	if !strings.Contains(got, "- type: bind\n        source: /var/lib/nex/apps/binds/"+StorageBindName(id, s.Storage[0])+"\n        target: /var/lib/postgresql/data\n") || strings.Contains(got, "\nvolumes:") {
		t.Fatalf("share:\n%s", got)
	}
}

func TestParseCustom(t *testing.T) {
	p := mustParse(t, custom)
	want := []protocol.AppField{
		{Variable: "HTTP", Label: "HTTP", Kind: "port", Required: true, Service: "web", Path: "80"},
		{Variable: "SITE", Label: "SITE", Kind: "storage", Default: "host", Service: "web", Path: "/usr/share/nginx/html"},
		{Variable: "GREETING", Label: "GREETING", Kind: "text", Default: "hello"},
	}
	if p.Name != "" || p.Version != "" || !reflect.DeepEqual(p.Fields, want) {
		t.Fatalf("got %q %q %+v", p.Name, p.Version, p.Fields)
	}
	if err := p.ValidateCatalogue(); err == nil {
		t.Fatal("a file without x-nex passed as a catalogue package")
	}
}

// Docker refuses a long-form port number written as a string, which interpolation leaves; the
// rendered file writes it as an integer.
func TestRenderWritesLongFormPortsAsIntegers(t *testing.T) {
	compose := "services:\n  web:\n    image: nginx:1\n    ports:\n      - target: \"80\"\n        published: ${HTTP}\n"
	got := render(t, compose, protocol.AppSettings{Name: "Web", Copies: 1, Answers: map[string]string{"HTTP": "8080"}})
	if !strings.Contains(got, "target: 80\n") || !strings.Contains(got, "published: 8080\n") {
		t.Fatalf("long-form port numbers were not written as integers:\n%s", got)
	}
	// A leading zero is written away, so Docker cannot read the number as octal.
	got = render(t, compose, protocol.AppSettings{Name: "Web", Copies: 1, Answers: map[string]string{"HTTP": "0100"}})
	if !strings.Contains(got, "published: 100\n") {
		t.Fatalf("a leading-zero port was not written as its decimal value:\n%s", got)
	}
	// An operator's edited file is merged first, so its quoted numbers are written as integers too.
	got = render(t, compose, protocol.AppSettings{Name: "Web", Copies: 1, Answers: map[string]string{"HTTP": "8080"},
		Overrides: "services:\n  web:\n    ports:\n      - target: \"81\"\n        published: \"9090\"\n"})
	if !strings.Contains(got, "target: 81\n") || !strings.Contains(got, "published: 9090\n") {
		t.Fatalf("an override's long-form port numbers were not written as integers:\n%s", got)
	}
}

func TestPrimaryServiceUsesApplicationDNSName(t *testing.T) {
	compose := `x-nex:
  primary_service: web
services:
  db:
    image: example/db:1
  web:
    image: example/web:1
    ports: ["8080:80"]
`
	p := mustParse(t, compose)
	if p.PrimaryService != "web" {
		t.Fatalf("primary service = %q", p.PrimaryService)
	}
	got := render(t, compose, protocol.AppSettings{Name: "My Web", Copies: 1})
	if !strings.Contains(got, "web:\n") || !strings.Contains(got, "aliases:\n          - my-web") {
		t.Fatalf("primary service has no application alias:\n%s", got)
	}
	if db, _, _ := strings.Cut(got, "  "+RenderedServiceName(id, "web")+":\n"); strings.Contains(db, "nex_apps") {
		t.Fatalf("companion service joined the shared network:\n%s", got)
	}
	if _, err := Parse(strings.Replace(compose, "primary_service: web", "primary_service: missing", 1)); err == nil {
		t.Fatal("accepted a missing primary service")
	}
}

func TestParseOptionsAndAliases(t *testing.T) {
	p := mustParse(t, `x-nex:
  options:
    DEBUG: {label: Debug logging, type: bool, help: More detail in the logs}
    cache: {label: Cache, help: Safe to lose}
    TOKEN: {label: Token}
x-common: &common
  image: example/app:2.0@sha256:0000000000000000000000000000000000000000000000000000000000000000
  environment:
    DEBUG: ${DEBUG:-false}
services:
  app:
    <<: *common
    volumes: ["cache:/cache", "/scratch", {type: tmpfs, target: /run}]
    command: ["run", "--token=${TOKEN:?the API token}", "$$HOME"]
`)
	want := []protocol.AppField{
		{Variable: "DEBUG", Label: "Debug logging", Kind: "bool", Default: "false", Help: "More detail in the logs"},
		{Variable: "TOKEN", Label: "Token", Kind: "text", Help: "the API token", Required: true},
		{Variable: "CACHE", Label: "Cache", Kind: "storage", Default: "host", Help: "Safe to lose", Service: "app", Path: "/cache"},
	}
	if !reflect.DeepEqual(p.Fields, want) || p.Version != "2.0" {
		t.Fatalf("got %q %+v", p.Version, p.Fields)
	}
}

func TestParseRefusals(t *testing.T) {
	svc := func(extra string) string {
		return "services:\n  app:\n    image: example/app:1.0\n" + extra
	}
	cases := []struct{ name, compose, want string }{
		{"not yaml", "services: [", "not valid YAML"},
		{"not a mapping", "- a", "not a Compose file"},
		{"no services", "x-nex: {name: A}\n", "no services"},
		{"no image", "services:\n  app:\n    command: run\n", "has no image"},
		{"build", svc("    build: .\n"), "building images"},
		{"privileged", svc("    privileged: true\n"), "privileged"},
		{"network_mode", svc("    network_mode: host\n"), "network_mode"},
		{"devices", svc("    devices: [/dev/dri:/dev/dri]\n"), "device access"},
		{"global", svc("    deploy: {mode: global}\n"), "global mode"},
		{"env_file", svc("    env_file: .env\n"), "env_file"},
		{"host file", svc("secrets:\n  key: {file: /etc/shadow}\n"), "files cannot be used"},
		{"vm", "x-nex: {kind: vm}\n" + svc(""), "VM applications are not supported yet"},
		{"unknown kind", "x-nex: {kind: lxc}\n" + svc(""), "unknown application kind"},
		{"unused option", "x-nex: {options: {X: Thing}}\n" + svc(""), "option X is not used"},
		{"bad type", "x-nex: {options: {X: {type: colour}}}\n" + svc("    command: ${X}\n"), "unknown type"},
		{"storage not a source", "x-nex: {options: {X: {type: storage}}}\n" + svc("    command: ${X}\n"), "not a volume source"},
		{"storage used elsewhere", svc("    volumes: [\"${D}:/d\"]\n    command: ls ${D}\n"), "also used elsewhere"},
		{"bad dollar", svc("    command: echo $1\n"), "write $$"},
		{"unclosed", svc("    command: echo ${A\n"), "unclosed"},
		{"unsupported form", svc("    command: echo ${A:+x}\n"), "unsupported variable form"},
		{"bad port", svc("    ports: [\"99999:80\"]\n"), "invalid published port"},
		{"docker socket", svc("    volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"]\n"),
			"folders are chosen when installing; use a ${VARIABLE} for /var/run/docker.sock instead of the host path /var/run/docker.sock"},
		{"relative path", svc("    volumes: [\"./config:/config\"]\n"), "for /config instead of the host path ./config"},
		{"home path", svc("    volumes: [\"~/x:/x:ro\"]\n"), "host path ~/x"},
		{"path from variables", svc("    volumes: [\"${BASE}/c:/c\"]\n"), "host path ${BASE}/c"},
		{"long bind", svc("    volumes: [{type: bind, source: /srv, target: /data}]\n"), "host path /srv"},
		{"typed volume source", "x-nex: {options: {D: {type: text}}}\n" + svc("    volumes: [\"${D}:/d\"]\n"), "remove its type"},
		{"volume driver", svc("    volumes: [\"db:/d\"]\nvolumes:\n  db: {driver: local}\n"), "remove the volume driver settings"},
		{"volume options", svc("volumes:\n  db: {driver_opts: {type: nfs}}\n"), "remove the volume driver settings"},
		{"external volume", svc("volumes:\n  db: {external: true}\n"), "remove the volume driver settings"},
		{"volume and variable", svc("    volumes: [\"data:/a\", \"${DATA}:/b\"]\n"), "volume data and ${DATA} would be the same setting"},
		{"two volumes", svc("    volumes: [\"a-b:/a\", \"a_b:/b\"]\n"), "volumes a-b and a_b would be the same setting"},
		{"volume name", svc("    volumes: [\"1data:/a\"]\n"), "starts with a letter"},
	}
	many := svc("    environment:\n")
	for i := range 65 {
		many += fmt.Sprintf("      V%d: ${V%d:-1}\n", i, i)
	}
	cases = append(cases, struct{ name, compose, want string }{"too many", many, "at most 64"})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(c.compose)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestValidateCatalogue(t *testing.T) {
	cases := []struct{ name, compose, want string }{
		{"no summary", "x-nex: {name: A, category: tools}\nservices: {a: {image: a:1}}\n", "name, a summary and a category"},
		{"category", "x-nex: {name: A, summary: B, category: toys}\nservices: {a: {image: a:1}}\n", "unknown category"},
		{"no tag", "x-nex: {name: A, summary: B, category: tools}\nservices: {a: {image: registry:5000/a}}\n", "tag or digest"},
		{"variable", "x-nex: {name: A, summary: B, category: tools}\nservices: {a: {image: \"a:${V:-1}\"}}\n", "tag or digest"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := mustParse(t, c.compose).ValidateCatalogue()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestValidateCatalogueLatest(t *testing.T) {
	p := mustParse(t, "x-nex: {name: A, summary: B, category: tools, version: 2.4.1}\nservices: {a: {image: a:latest}}\n")
	if err := p.ValidateCatalogue(); err != nil {
		t.Fatalf("latest catalogue image refused: %v", err)
	}
	got, err := Render(RenderInput{Compose: "services: {a: {image: a:latest}}\n", AppID: id, Settings: protocol.AppSettings{Name: "A", Copies: 1}})
	if err != nil {
		t.Fatal(err)
	}
	root, err := load(got)
	if err != nil {
		t.Fatal(err)
	}
	if image := value(get(get(get(root, "services"), RenderedServiceName(id, "a")), "image")); image != "a:latest" {
		t.Fatalf("rendered image = %q, want a:latest", image)
	}
}

func TestInterpolate(t *testing.T) {
	vars := map[string]string{"SET": "v", "EMPTY": ""}
	lookup := func(n string) (string, bool) { v, ok := vars[n]; return v, ok }
	cases := []struct{ in, want, err string }{
		{"${SET}", "v", ""},
		{"$SET/x", "v/x", ""},
		{"a$${SET}b", "a${SET}b", ""},
		{"$$", "$", ""},
		{"${UNSET:-d}", "d", ""},
		{"${EMPTY:-d}", "d", ""},
		{"${EMPTY-d}", "", ""},
		{"${UNSET-d}", "d", ""},
		{"${UNSET:-${SET}x}", "vx", ""},
		{"${SET:?gone}", "v", ""},
		{"${EMPTY?gone}", "", ""},
		{"${EMPTY:?gone}", "", "EMPTY: gone"},
		{"${UNSET?}", "", "UNSET: needs a value"},
		{"${UNSET}", "", "UNSET needs a value"},
		{"$UNSET", "", "UNSET needs a value"},
	}
	for _, c := range cases {
		got, err := interpolate(c.in, lookup)
		if c.err != "" {
			if err == nil || err.Error() != c.err {
				t.Errorf("%s: got %v, want error %q", c.in, err, c.err)
			}
		} else if err != nil || got != c.want {
			t.Errorf("%s: got %q %v, want %q", c.in, got, err, c.want)
		}
	}
}

func render(t *testing.T, compose string, s protocol.AppSettings, hosts ...string) string {
	t.Helper()
	out, err := Render(RenderInput{Compose: compose, AppID: id, Settings: s, Hosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRenderHostStorage(t *testing.T) {
	got := render(t, radarr, protocol.AppSettings{
		Name:    "Radarr",
		Copies:  1,
		HostIDs: []string{"h1"},
		Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: "host"}, {Variable: "MOVIES", Target: "nas1"}},
	}, "h1", "h2")
	want := `services:
  nex-0123abcd4567_radarr:
    image: lscr.io/linuxserver/radarr:1.2.3
    ports: ["7878:7878"]
    volumes: ["nex_config:/config", "/var/lib/nex/apps/binds/<MOVIES>:/movies"]
    deploy:
      replicas: 1
      placement:
        constraints:
          - node.labels.nex.host == h1
    networks:
      default:
        aliases:
          - radarr
      nex_apps:
        aliases:
          - radarr
volumes:
  nex_config:
    name: nex-0123abcd4567-config
networks:
  default:
    driver_opts:
      encrypted: "true"
  nex_apps:
    external: true
    name: nex-apps
`
	want = strings.ReplaceAll(want, "<MOVIES>", StorageBindName(id, protocol.AppStorage{Variable: "MOVIES", Target: "nas1"}))
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestRenderSharesAndAdvanced(t *testing.T) {
	got := render(t, custom, protocol.AppSettings{
		Name:    "My Web",
		Copies:  1,
		Answers: map[string]string{"HTTP": "8081", "GREETING": "pa$s"},
		Storage: []protocol.AppStorage{{Variable: "SITE", Target: "nas1", Path: "www"}},
		Advanced: protocol.AppAdvanced{
			Mounts: []protocol.AppMount{{Service: "web", Path: "/logs", ReadOnly: true, Storage: protocol.AppStorage{Variable: "LOGS", Target: "nas1"}}},
			Ports:  []protocol.AppPort{{Service: "web", Published: 8443, Target: 443}},
			Env:    []protocol.AppEnv{{Service: "web", Name: "GREETING", Value: "hi $x"}, {Service: "web", Name: "TZ", Value: "UTC"}},
		},
	})
	want := `services:
  nex-0123abcd4567_web:
    image: nginx
    ports:
      - target: 80
        published: 8081
      - target: 443
        published: 8443
        protocol: tcp
        mode: ingress
    volumes:
      - type: bind
        source: /var/lib/nex/apps/binds/<SITE>
        target: /usr/share/nginx/html
        read_only: true
      - /var/lib/nex/apps/binds/<LOGS>:/logs:ro
    environment:
      - GREETING=hi $$x
      - TZ=UTC
    deploy:
      replicas: 1
    networks:
      default:
        aliases:
          - web
      nex_apps:
        aliases:
          - my-web
networks:
  default:
    driver_opts:
      encrypted: "true"
  nex_apps:
    external: true
    name: nex-apps
`
	want = strings.NewReplacer(
		"<SITE>", StorageBindName(id, protocol.AppStorage{Variable: "SITE", Target: "nas1", Path: "www"}),
		"<LOGS>", StorageBindName(id, protocol.AppStorage{Variable: "LOGS", Target: "nas1"}),
	).Replace(want)
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(got, "version") {
		t.Fatal("version kept")
	}
}

func TestRenderLongHostVolumeAndEnvMap(t *testing.T) {
	got := render(t, `services:
  app:
    image: a:1
    environment: {PASSWORD: "${PW}"}
    volumes:
      - {type: bind, source: "${D}", target: /d, read_only: true, bind: {propagation: rprivate}}
`, protocol.AppSettings{
		Copies:   1,
		HostIDs:  []string{"h2"},
		Answers:  map[string]string{"PW": "a$b"},
		Storage:  []protocol.AppStorage{{Variable: "D", Target: "host"}},
		Advanced: protocol.AppAdvanced{Env: []protocol.AppEnv{{Service: "app", Name: "TZ", Value: "UTC"}}},
	}, "h1", "h2")
	var doc struct {
		Services map[string]struct {
			Environment map[string]string
			Volumes     []map[string]any
		}
		Volumes map[string]map[string]string
	}
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatal(err)
	}
	app := doc.Services[RenderedServiceName(id, "app")]
	wantVolume := map[string]any{"type": "volume", "source": "nex_d", "target": "/d", "read_only": true}
	if !reflect.DeepEqual(app.Volumes[0], wantVolume) || doc.Volumes["nex_d"]["name"] != "nex-0123abcd4567-d" {
		t.Fatalf("volumes: %s", got)
	}
	if !reflect.DeepEqual(app.Environment, map[string]string{"PASSWORD": "a$$b", "TZ": "UTC"}) {
		t.Fatalf("environment: %v", app.Environment)
	}
}

func TestRenderPlacementAndCopies(t *testing.T) {
	got := render(t, itTools, protocol.AppSettings{Copies: 3, HostIDs: []string{"h1", "h3"}}, "h1", "h2", "h3", "h4")
	for _, want := range []string{"replicas: 3", "node.labels.nex.host != h2", "node.labels.nex.host != h4"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "x-nex") || strings.Contains(got, "!= h1") || strings.Contains(got, "!= h3") {
		t.Fatalf("got\n%s", got)
	}
	if got := render(t, itTools, protocol.AppSettings{Copies: 2}, "h1", "h2"); strings.Contains(got, "placement") {
		t.Fatalf("any host got constraints:\n%s", got)
	}
}

func TestRenderRefusals(t *testing.T) {
	share := []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}
	pw := map[string]string{"DB_PASSWORD": "x"}
	cases := []struct {
		name    string
		compose string
		s       protocol.AppSettings
		want    string
	}{
		{"copies", radarr, protocol.AppSettings{Copies: 2}, "one copy only"},
		{"missing storage", radarr, protocol.AppSettings{Copies: 1}, "choose where Settings storage is stored"},
		{"host storage, no host", miniflux, protocol.AppSettings{Copies: 1, Answers: pw, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "host"}}}, "choose exactly one host"},
		{"host storage, two hosts", miniflux, protocol.AppSettings{Copies: 1, Answers: pw, HostIDs: []string{"h1", "h2"}, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "host"}}}, "choose exactly one host"},
		{"missing password", miniflux, protocol.AppSettings{Copies: 1, Storage: share}, "DB_PASSWORD needs a value"},
		{"override privileged", itTools, protocol.AppSettings{Copies: 1, Overrides: "services:\n  it-tools:\n    privileged: true\n"}, "privileged"},
		{"override network_mode", itTools, protocol.AppSettings{Copies: 1, Overrides: "services: {it-tools: {network_mode: host}}"}, "network_mode"},
		{"override global", itTools, protocol.AppSettings{Copies: 1, Overrides: "services: {it-tools: {deploy: {mode: global}}}"}, "global"},
		{"override variable", itTools, protocol.AppSettings{Copies: 1, Overrides: "services: {it-tools: {environment: {A: \"${HOME}\"}}}"}, "uses ${HOME}"},
		{"override bind", itTools, protocol.AppSettings{Copies: 1, Overrides: "services: {it-tools: {volumes: [\"/etc:/host-etc\"]}}"}, "instead of the host path /etc"},
		{"override volume", itTools, protocol.AppSettings{Copies: 1, Overrides: "services: {it-tools: {volumes: [\"stray:/data\"]}}"}, "volume stray is not one of this application's folders"},
		{"override driver", itTools, protocol.AppSettings{Copies: 1, Overrides: "volumes: {x: {driver: nfs}}"}, "remove the volume driver settings"},
		{"mount service", itTools, protocol.AppSettings{Copies: 1, Advanced: protocol.AppAdvanced{Mounts: []protocol.AppMount{{Service: "nope", Path: "/x", Storage: protocol.AppStorage{Variable: "X", Target: "nas1"}}}}}, "no service nope"},
		{"mount reuses a setting", itTools, protocol.AppSettings{Copies: 1, Advanced: protocol.AppAdvanced{Mounts: []protocol.AppMount{{Service: "it-tools", Path: "/x", Storage: protocol.AppStorage{Variable: "PORT", Target: "nas1"}}}}}, "already a setting"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Render(RenderInput{Compose: c.compose, AppID: id, Settings: c.s, Hosts: []string{"h1", "h2"}})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	if _, err := Render(RenderInput{Compose: itTools, AppID: "nope", Settings: protocol.AppSettings{Copies: 1}}); err == nil {
		t.Fatal("bad application ID accepted")
	}
}

func TestRenderOverrides(t *testing.T) {
	got := render(t, miniflux, protocol.AppSettings{
		Copies:  1,
		HostIDs: []string{"h1"},
		Answers: map[string]string{"DB_PASSWORD": "secret"},
		Storage: []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}},
		Overrides: `services:
  miniflux:
    environment:
      RUN_MIGRATIONS: 0
      LOG_LEVEL: debug
    ports: ["9090:8080"]
    deploy:
      replicas: 5
      placement: {constraints: []}
  db:
    image: postgres:17.1
`,
	}, "h1", "h2")
	var doc struct {
		Services map[string]struct {
			Image       string
			Ports       []string
			Environment map[string]string
			Deploy      struct {
				Replicas  int
				Placement struct{ Constraints []string }
			}
		}
	}
	if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
		t.Fatal(err)
	}
	m, db := doc.Services[RenderedServiceName(id, "miniflux")], doc.Services[RenderedServiceName(id, "db")]
	wantEnv := map[string]string{
		"DATABASE_URL":   "postgres://miniflux:secret@db/miniflux?sslmode=disable",
		"RUN_MIGRATIONS": "0", "LOG_LEVEL": "debug",
	}
	if !reflect.DeepEqual(m.Environment, wantEnv) || !reflect.DeepEqual(m.Ports, []string{"9090:8080"}) || db.Image != "postgres:17.1" {
		t.Fatalf("merge:\n%s", got)
	}
	if m.Deploy.Replicas != 1 || !reflect.DeepEqual(m.Deploy.Placement.Constraints, []string{"node.labels.nex.host == h1"}) {
		t.Fatalf("an edit changed copies or hosts:\n%s", got)
	}
}

func TestCheck(t *testing.T) {
	facts := ClusterFacts{
		StorageTargets: []protocol.AppStorageTarget{{ID: "host", Name: "This host", Kind: "host"}, {ID: "nas1", Name: "NAS", Kind: "nfs"}},
		Hosts:          []protocol.AppFormHost{{ID: "h1", Name: "alpha", Enabled: true}, {ID: "h2", Name: "beta", Enabled: false}},
	}
	mf := mustParse(t, miniflux)
	ok := protocol.AppSettings{
		Copies:  1,
		Answers: map[string]string{"DB_PASSWORD": "x", "PORT": "8090"},
		Storage: []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}},
	}
	if got := Check(mf, ok, facts); got != nil {
		t.Fatalf("problems for good settings: %v", got)
	}

	// Storage on a host with no host chosen: Core keeps the application on the first host that
	// runs applications, so the default settings install without a host being picked.
	onHost := ok
	onHost.Storage = []protocol.AppStorage{{Variable: "DATA", Target: "host"}}
	pinned := PinHostStorage(mf, onHost, ClusterFacts{Hosts: []protocol.AppFormHost{{ID: "h0", Name: "off"}, {ID: "h1", Name: "alpha", Enabled: true}}})
	if !reflect.DeepEqual(pinned.HostIDs, []string{"h1"}) || Check(mf, pinned, facts) != nil || onHost.HostIDs != nil {
		t.Fatalf("pinned = %+v, problems %v", pinned.HostIDs, Check(mf, pinned, facts))
	}
	onlinePinned := PinHostStorage(mf, onHost, ClusterFacts{
		Hosts:  []protocol.AppFormHost{{ID: "h0", Name: "offline", Enabled: true}, {ID: "h1", Name: "online", Enabled: true}},
		Online: map[string]bool{"h1": true},
	})
	if !reflect.DeepEqual(onlinePinned.HostIDs, []string{"h1"}) {
		t.Fatalf("pinned to offline host instead of online host: %+v", onlinePinned.HostIDs)
	}
	if chosen := PinHostStorage(mf, ok, facts); chosen.HostIDs != nil {
		t.Fatalf("share storage was pinned: %v", chosen.HostIDs)
	}

	cases := []struct {
		name  string
		pkg   Package
		s     protocol.AppSettings
		facts ClusterFacts
		want  []string
	}{
		{"defaults", mf, protocol.AppSettings{Copies: 1}, facts, []string{
			"Database password needs a value.",
			"Choose where Database storage is stored.",
		}},
		{"bad values", mf, protocol.AppSettings{
			Copies:   2,
			HostIDs:  []string{"h2", "h9"},
			Answers:  map[string]string{"DB_PASSWORD": "x", "PORT": "http"},
			Storage:  []protocol.AppStorage{{Variable: "DATA", Target: "host"}},
			Advanced: protocol.AppAdvanced{Ports: []protocol.AppPort{{Service: "web", Published: 9000, Target: 80}, {Service: "db", Published: 9000, Target: 81}}},
		}, facts, []string{
			"Web port must be a port from 1 to 65535.",
			"Extra port 9000: web is not a service of this application.",
			"beta has applications switched off.",
			"Host h9 is not in this cluster.",
			"This application runs one copy only.",
			"Storage on a host keeps the application on that one host; choose exactly one host.",
		}},
		{"folders Nex keeps", mf, protocol.AppSettings{
			Copies:   1,
			Answers:  map[string]string{"DB_PASSWORD": "x", "PORT": "8090"},
			Storage:  []protocol.AppStorage{{Variable: "DATA", Target: "nas1", Path: "Nex/VMs/disk"}},
			Advanced: protocol.AppAdvanced{Mounts: []protocol.AppMount{{Service: "db", Path: "/x", Storage: protocol.AppStorage{Variable: "X", Target: "nas1", Path: ".nex-recovery"}}}},
		}, facts, []string{
			"Database storage: Nex/VMs/disk is a folder Nex keeps for itself; choose another folder.",
			"Extra folder /x: .nex-recovery is a folder Nex keeps for itself; choose another folder.",
		}},
		{"unknown storage, no hosts on", mf, protocol.AppSettings{
			Copies:   1,
			Answers:  map[string]string{"DB_PASSWORD": "x", "PORT": "8090"},
			Storage:  []protocol.AppStorage{{Variable: "DATA", Target: "gone"}},
			Advanced: protocol.AppAdvanced{Mounts: []protocol.AppMount{{Service: "db", Path: "/x", Storage: protocol.AppStorage{Variable: "X", Target: "gone"}}}},
		}, ClusterFacts{StorageTargets: facts.StorageTargets, Hosts: []protocol.AppFormHost{{ID: "h1", Name: "alpha"}}}, []string{
			"Database storage is on storage this cluster does not have.",
			"Extra folder /x is on storage this cluster does not have.",
			"No host has applications switched on.",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Check(c.pkg, c.s, c.facts); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

func TestFailover(t *testing.T) {
	facts := ClusterFacts{Hosts: []protocol.AppFormHost{{ID: "h1", Name: "alpha", Enabled: true}}}
	rd := mustParse(t, radarr)
	shares := []protocol.AppStorage{{Variable: "CONFIG", Target: "nas1"}, {Variable: "MOVIES", Target: "nas1"}}
	cases := []struct {
		name string
		s    protocol.AppSettings
		want string
	}{
		{"shares", protocol.AppSettings{Storage: shares}, "Starts on another host if its host fails."},
		{"no storage", protocol.AppSettings{}, "Starts on another host if its host fails."},
		{"host", protocol.AppSettings{HostIDs: []string{"h1"}, Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: "host"}, shares[1]}}, "Runs on alpha only; no automatic failover."},
		{"host, no host chosen", protocol.AppSettings{Storage: []protocol.AppStorage{{Variable: "CONFIG", Target: "host"}}}, "Runs on one host only; no automatic failover."},
		{"shares on one host", protocol.AppSettings{HostIDs: []string{"h1"}, Storage: shares}, "Runs on alpha only; no automatic failover."},
		{"extra folder on host", protocol.AppSettings{HostIDs: []string{"h7"}, Storage: shares, Advanced: protocol.AppAdvanced{Mounts: []protocol.AppMount{{Storage: protocol.AppStorage{Target: "host"}}}}}, "Runs on h7 only; no automatic failover."},
	}
	for _, c := range cases {
		if got := Failover(rd, c.s, facts); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAliasBomb(t *testing.T) {
	bomb := "a: &a [x, x, x, x, x, x, x, x, x, x]\n"
	prev := "a"
	for _, n := range []string{"b", "c", "d", "e", "f", "g"} {
		bomb += n + ": &" + n + " [" + strings.Repeat("*"+prev+", ", 9) + "*" + prev + "]\n"
		prev = n
	}
	if _, err := Parse(bomb + "services: {app: {image: a:1}}\n"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("got %v", err)
	}
}

// Every overlay network the stack makes is encrypted.
func TestRenderEncryptsNetworks(t *testing.T) {
	compose := "services:\n  web:\n    image: nginx:1.2.3\n    networks: [front]\nnetworks:\n  front: {}\n"
	got := render(t, compose, protocol.AppSettings{Copies: 1})
	if !strings.Contains(got, `front: {driver_opts: {encrypted: "true"}}`) || strings.Count(got, "encrypted") != 2 {
		t.Fatalf("got\n%s", got)
	}
}

// A file, or the operator's edit of it, makes only encrypted overlays of its own: it never joins,
// names or configures another network, nor takes the names of Core's network attachments.
func TestForeignNetworksRefused(t *testing.T) {
	base := "services:\n  web:\n    image: example/web:1\n"
	for declaration, want := range map[string]string{
		"lan: {external: true}":                                     "cannot join",
		"lan: {external: {name: shared}}":                           "cannot join",
		"lan: {name: shared}":                                       "cannot join",
		"lan: {ipam: {config: [{subnet: 192.0.2.0/24}]}}":           "cannot join",
		"lan: {driver: macvlan}":                                    "default network driver",
		"lan: {driver: ipvlan, driver_opts: {parent: eth0}}":        "default network driver",
		"lan: {driver: bridge}":                                     "default network driver",
		"lan: {driver_opts: {com.docker.network.driver.mtu: 9000}}": "remove com.docker.network.driver.mtu",
		"nex_lan0: {}":                                              "kept for the networks Nex attaches",
		"nex_apps: {}":                                              "kept for communication between applications",
	} {
		name := strings.Split(declaration, ":")[0]
		attachment := "    networks: [" + name + "]\nnetworks:\n  " + declaration + "\n"
		if _, err := Parse(base + attachment); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse %s: %v", declaration, err)
		}
		if _, err := Render(RenderInput{Compose: base, AppID: id, Settings: protocol.AppSettings{Copies: 1, Overrides: "services:\n  web:\n" + attachment}}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Render override %s: %v", declaration, err)
		}
	}
	// A service cannot reach for an attachment's name without declaring it either.
	if _, err := Parse(base + "    networks: {nex_lan1: {}}\n"); err == nil || !strings.Contains(err.Error(), "kept for") {
		t.Errorf("Parse accepted a service on nex_lan1: %v", err)
	}
	if _, err := Parse(base + "    networks: [nex_apps]\n"); err == nil || !strings.Contains(err.Error(), "communication between applications") {
		t.Errorf("Parse accepted a service on nex_apps: %v", err)
	}
	// A driver the operator's answer would choose is refused before it is interpolated.
	if _, err := Parse(base + "    networks: [front]\nnetworks:\n  front: {driver: '${DRIVER:-overlay}'}\n"); err == nil {
		t.Fatal("Parse accepted an interpolated driver")
	}
}

func TestHostNetworksRefused(t *testing.T) {
	base := "services:\n  web:\n    image: example/web:1\n"
	for _, declaration := range []string{
		"hostnet: {external: true, name: host}",
		"host: {external: true}",
		"hostnet: {external: {name: host}}",
		"hostnet: {driver: host}",
		"hostnet: {name: host}",
		"hostnet: &hostnet {external: true, name: host}",
	} {
		t.Run(declaration, func(t *testing.T) {
			name := strings.Split(declaration, ":")[0]
			attachment := "    networks: [" + name + "]\nnetworks:\n  " + declaration + "\n"
			compose := base + attachment
			if _, err := Parse(compose); err == nil || !strings.Contains(err.Error(), "host networking") {
				t.Errorf("Parse accepted host network: %v", err)
			}
			for _, in := range []RenderInput{
				{Compose: compose, Settings: protocol.AppSettings{Copies: 1}},
				{Compose: base, Settings: protocol.AppSettings{Copies: 1, Overrides: "services:\n  web:\n" + attachment}},
			} {
				in.AppID = "01234567-89ab-cdef-0123-456789abcdef"
				if _, err := Render(in); err == nil || !strings.Contains(err.Error(), "host networking") {
					t.Errorf("Render accepted host network: %v", err)
				}
			}
		})
	}
	// Editing only a declaration must not bypass validation of an existing attachment.
	if _, err := Render(RenderInput{
		Compose:  base + "    networks: {hostnet: {}}\nnetworks:\n  hostnet: {}\n",
		AppID:    "01234567-89ab-cdef-0123-456789abcdef",
		Settings: protocol.AppSettings{Copies: 1, Overrides: "networks: {hostnet: {name: host}}"},
	}); err == nil || !strings.Contains(err.Error(), "host networking") {
		t.Fatalf("Render accepted retargeted host network: %v", err)
	}
}

func TestOverlayNetworksAccepted(t *testing.T) {
	base := "services:\n  web:\n    image: example/web:1\n    networks: [private]\nnetworks:\n  private: {driver: overlay, driver_opts: {encrypted: 'true'}}\n"
	if _, err := Parse(base); err != nil {
		t.Fatal(err)
	}
	for _, overrides := range []string{"", "networks: {private: {driver: overlay, driver_opts: {encrypted: 'true'}}}"} {
		got := render(t, base, protocol.AppSettings{Copies: 1, Overrides: overrides})
		if !strings.Contains(got, "encrypted") {
			t.Fatalf("unencrypted overlay: %s", got)
		}
	}
}

func TestRenderPolicyConstraint(t *testing.T) {
	compose := "services:\n  web:\n    image: example/web:1\n"
	policyOnly, err := Render(RenderInput{
		Compose:  compose,
		AppID:    id,
		Settings: protocol.AppSettings{Name: "Web", Copies: 1, PrimaryNetwork: "host"},
		Hosts:    []string{"h1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(policyOnly, "node.labels.nex.policy == 1") {
		t.Fatalf("policy render missing constraint:\n%s", policyOnly)
	}
	noPolicy, err := Render(RenderInput{
		Compose:  compose,
		AppID:    id,
		Settings: protocol.AppSettings{Name: "Web", Copies: 1},
		Hosts:    []string{"h1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(noPolicy, "nex.policy") {
		t.Fatalf("non-policy render unexpectedly emitted policy constraint:\n%s", noPolicy)
	}
}
