// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// webAndDB is a scalable web service with a database companion that keeps one copy.
const webAndDB = `x-nex:
  name: Notes
  summary: Shared notes
  category: productivity
  scalable: true
  primary_service: web
  options:
    DATA: Database storage
services:
  web:
    image: example/notes:1.2.3
    ports: ["8080:80"]
  db:
    image: postgres:17.0
    volumes: ["${DATA}:/var/lib/postgresql/data"]
`

// at reads the scalar at a path of mapping keys in a rendered service, "" when it is absent.
func at(t *testing.T, rendered, service string, path ...string) string {
	t.Helper()
	root, err := load(rendered)
	if err != nil {
		t.Fatal(err)
	}
	n := get(get(root, "services"), RenderedServiceName(id, service))
	for _, key := range path {
		n = get(n, key)
	}
	if n == nil {
		return ""
	}
	if n.Kind != yaml.ScalarNode {
		out, _ := yaml.Marshal(n)
		return strings.TrimSpace(string(out))
	}
	return n.Value
}

func TestRenderRedundancy(t *testing.T) {
	share := []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}
	four := []string{"h1", "h2", "h3", "h4"}
	type want map[string]string // "service:key.key" → value; "" means absent
	cases := []struct {
		name  string
		s     protocol.AppSettings
		hosts []string
		want  want
	}{
		{"before redundancy every service runs the copies", protocol.AppSettings{Copies: 3, Storage: share}, four, want{
			"web:deploy.replicas": "3", "db:deploy.replicas": "3",
			"web:deploy.placement": "", "web:deploy.update_config": "", "web:deploy.restart_policy": "",
		}},
		{"defaults", protocol.AppSettings{Copies: 3, Storage: share, Redundancy: &protocol.AppRedundancy{}}, four, want{
			"web:deploy.replicas":                        "3",
			"db:deploy.replicas":                         "1",
			"web:deploy.placement.preferences":           "- spread: node.labels.nex.host",
			"web:deploy.placement.max_replicas_per_node": "1",
			"web:deploy.update_config.order":             "start-first",
			"web:deploy.update_config.parallelism":       "1",
			"web:deploy.update_config.delay":             "10s",
			"web:deploy.update_config.monitor":           "30s",
			"web:deploy.update_config.failure_action":    "rollback",
			"web:deploy.rollback_config.order":           "start-first",
			"web:deploy.rollback_config.failure_action":  "",
			"web:deploy.restart_policy.condition":        "any",
			"web:deploy.restart_policy.delay":            "5s",
			"web:deploy.restart_policy.max_attempts":     "",
			"db:deploy.update_config":                    "",
			"db:deploy.placement":                        "",
			"db:deploy.restart_policy.condition":         "any",
			"web:healthcheck":                            "",
			"web:deploy.resources":                       "",
		}},
		{"no room beside a start-first update leaves copies uncapped", protocol.AppSettings{Copies: 3, Storage: share, Redundancy: &protocol.AppRedundancy{}}, four[:3], want{
			"web:deploy.placement.preferences":           "- spread: node.labels.nex.host",
			"web:deploy.placement.max_replicas_per_node": "",
		}},
		{"stop-first needs no room", protocol.AppSettings{Copies: 3, Storage: share, Redundancy: &protocol.AppRedundancy{Update: protocol.AppUpdatePolicy{Order: protocol.AppUpdateStopFirst}}}, four[:3], want{
			"web:deploy.placement.max_replicas_per_node": "1",
			"web:deploy.update_config.order":             "stop-first",
		}},
		{"chosen hosts count, not the cluster's", protocol.AppSettings{Copies: 2, Storage: share, HostIDs: []string{"h1", "h2"}, Redundancy: &protocol.AppRedundancy{}}, four, want{
			"web:deploy.placement.max_replicas_per_node": "",
		}},
		{"one copy does not spread and updates stop-first", protocol.AppSettings{Copies: 1, Storage: share, Redundancy: &protocol.AppRedundancy{}}, four, want{
			"web:deploy.replicas":            "1",
			"web:deploy.placement":           "",
			"web:deploy.update_config.order": "stop-first",
		}},
		{"folders on this host update stop-first", protocol.AppSettings{Copies: 2, HostIDs: []string{"h1"}, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "host"}}, Redundancy: &protocol.AppRedundancy{}}, four, want{
			"web:deploy.update_config.order":             "stop-first",
			"web:deploy.placement.max_replicas_per_node": "",
		}},
		{"operator's choices", protocol.AppSettings{Copies: 4, Storage: share, Redundancy: &protocol.AppRedundancy{
			MaxPerHost: 2,
			Update:     protocol.AppUpdatePolicy{Order: protocol.AppUpdateStopFirst, Parallelism: 2, DelaySeconds: 20, MonitorSeconds: 60, FailureAction: protocol.AppUpdatePause},
			Restart:    protocol.AppRestartPolicy{Condition: protocol.AppRestartAny, DelaySeconds: 1, MaxAttempts: 3, WindowSeconds: 120},
			Health:     []protocol.AppHealthCheck{{Service: "web", Command: "check --home $HOME", IntervalSeconds: 15, TimeoutSeconds: 3, Retries: 4, StartPeriodSeconds: 60}},
			Resources:  []protocol.AppResources{{Service: "web", CPUMillis: 1500, MemoryMiB: 512, ReserveCPUMillis: 250, ReserveMemoryMiB: 128}, {Service: "db", MemoryMiB: 1024}},
		}}, four, want{
			"web:deploy.replicas":                        "4",
			"web:deploy.placement.max_replicas_per_node": "2",
			"web:deploy.update_config.order":             "stop-first",
			"web:deploy.update_config.parallelism":       "2",
			"web:deploy.update_config.delay":             "20s",
			"web:deploy.update_config.monitor":           "60s",
			"web:deploy.update_config.failure_action":    "pause",
			"web:deploy.rollback_config.parallelism":     "2",
			"web:deploy.restart_policy.condition":        "any",
			"web:deploy.restart_policy.delay":            "1s",
			"web:deploy.restart_policy.max_attempts":     "3",
			"web:deploy.restart_policy.window":           "120s",
			"db:deploy.restart_policy.condition":         "any",
			"web:healthcheck.test":                       "- CMD-SHELL\n- check --home $$HOME",
			"web:healthcheck.interval":                   "15s",
			"web:healthcheck.timeout":                    "3s",
			"web:healthcheck.retries":                    "4",
			"web:healthcheck.start_period":               "60s",
			"db:healthcheck":                             "",
			"web:deploy.resources.limits.cpus":           "1.5",
			"web:deploy.resources.limits.memory":         "512M",
			"web:deploy.resources.reservations.cpus":     "0.25",
			"web:deploy.resources.reservations.memory":   "128M",
			"db:deploy.resources.limits.memory":          "1024M",
			"db:deploy.resources.limits.cpus":            "",
			"db:deploy.resources.reservations":           "",
		}},
		{"web health check", protocol.AppSettings{Copies: 1, Storage: share, Redundancy: &protocol.AppRedundancy{Health: []protocol.AppHealthCheck{{Service: "web", HTTPPath: "/it's/ok", Port: 80}}}}, four, want{
			"web:healthcheck.test":     `- CMD-SHELL` + "\n" + `- wget -q -O /dev/null 'http://127.0.0.1:80/it'\''s/ok' || curl -fsS -o /dev/null 'http://127.0.0.1:80/it'\''s/ok'`,
			"web:healthcheck.interval": "",
		}},
		{"health check off", protocol.AppSettings{Copies: 1, Storage: share, Redundancy: &protocol.AppRedundancy{Health: []protocol.AppHealthCheck{{Service: "db", Disable: true}}}}, four, want{
			"db:healthcheck": "disable: true",
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := render(t, webAndDB, c.s, c.hosts...)
			for key, value := range c.want {
				service, path, _ := strings.Cut(key, ":")
				if v := at(t, got, service, strings.Split(path, ".")...); v != value {
					t.Errorf("%s = %q, want %q", key, v, value)
				}
			}
			if again := render(t, webAndDB, c.s, c.hosts...); again != got {
				t.Error("rendering twice gave two files")
			}
		})
	}
}

func TestRenderRedundancyKeepsThePackagesChoices(t *testing.T) {
	compose := strings.Replace(webAndDB, "    ports: [\"8080:80\"]\n", `    ports: ["8080:80"]
    healthcheck: {test: ["CMD", "probe"], disable: true, interval: 1m}
    deploy:
      update_config: {delay: 5s, order: stop-first}
      restart_policy: {condition: any}
`, 1)
	s := protocol.AppSettings{Copies: 2, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}, Redundancy: &protocol.AppRedundancy{
		Update: protocol.AppUpdatePolicy{MonitorSeconds: 90},
		Health: []protocol.AppHealthCheck{{Service: "web", Command: "probe --deep"}},
	}}
	got := render(t, compose, s, "h1", "h2", "h3")
	for path, want := range map[string]string{
		"deploy.update_config.delay":      "5s",
		"deploy.update_config.order":      "stop-first",
		"deploy.update_config.monitor":    "90s",
		"deploy.restart_policy.condition": "any",
		"deploy.restart_policy.delay":     "5s",
		"healthcheck.test":                "[CMD-SHELL, probe --deep]", // the package wrote it in flow style
		"healthcheck.disable":             "",
		"healthcheck.interval":            "1m",
	} {
		if v := at(t, got, "web", strings.Split(path, ".")...); v != want {
			t.Errorf("%s = %q, want %q", path, v, want)
		}
	}
}

func TestRenderRedundancyStopFirstForAttachments(t *testing.T) {
	s := protocol.AppSettings{Copies: 1, Networks: []protocol.AppNetwork{{NetworkID: "p1", Service: "it-tools", Mode: protocol.AppNetworkDHCP}}, Redundancy: &protocol.AppRedundancy{}}
	got, err := Render(RenderInput{Compose: itTools, AppID: id, Settings: s, LAN: []string{"nex-lan"}, Reach: []string{"h1"}})
	if err != nil {
		t.Fatal(err)
	}
	if v := at(t, got, "it-tools", "deploy", "update_config", "order"); v != "stop-first" {
		t.Fatalf("order %q", v)
	}
}

func TestRedundancyHostModePorts(t *testing.T) {
	compose := strings.Replace(webAndDB, `    ports: ["8080:80"]`, `    ports: [{target: 80, published: 8080, mode: host}]`, 1)
	share := []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}
	got := render(t, compose, protocol.AppSettings{Copies: 2, Storage: share, Redundancy: &protocol.AppRedundancy{}}, "h1", "h2")
	if v := at(t, got, "web", "deploy", "update_config", "order"); v != "stop-first" {
		t.Fatalf("order %q, want stop-first for host-mode port", v)
	}
	overridden := render(t, webAndDB, protocol.AppSettings{Copies: 2, Storage: share, Redundancy: &protocol.AppRedundancy{},
		Overrides: "services:\n  web:\n    ports: [{target: 80, published: 8081, mode: host}]\n"}, "h1", "h2")
	if v := at(t, overridden, "web", "deploy", "update_config", "order"); v != "stop-first" {
		t.Fatalf("order %q, want stop-first for a host-mode port the edited file adds", v)
	}
	facts := ClusterFacts{
		StorageTargets: []protocol.AppStorageTarget{{ID: "nas1"}},
		Hosts:          []protocol.AppFormHost{{ID: "h1", Name: "one", Enabled: true}, {ID: "h2", Name: "two", Enabled: true}, {ID: "h3", Name: "three", Enabled: true}},
	}
	startFirst := protocol.AppSettings{Copies: 2, HostIDs: []string{"h1", "h2"}, Storage: share, Redundancy: &protocol.AppRedundancy{Update: protocol.AppUpdatePolicy{Order: protocol.AppUpdateStartFirst}}}
	problem := func(compose string, s protocol.AppSettings) string {
		t.Helper()
		if problems := Check(mustParse(t, compose), s, facts); problems != nil {
			t.Fatalf("problems %q", problems)
		}
		return HostPortProblem(render(t, compose, s, "h1", "h2", "h3"), s, facts)
	}
	if got := problem(compose, startFirst); !strings.Contains(got, "each copy takes its port on its own host") {
		t.Fatalf("problem %q", got)
	}
	// The edited file's host-mode port counts as much as the package's.
	edited := startFirst
	edited.Overrides = "services:\n  web:\n    ports: [{target: 80, published: 8081, mode: host}]\n"
	if got := problem(webAndDB, edited); !strings.Contains(got, "each copy takes its port on its own host") {
		t.Fatalf("edited file problem %q", got)
	}
	// A start-first rollback written in the edited file needs the same spare host as an update.
	rollback := startFirst
	rollback.Redundancy = &protocol.AppRedundancy{}
	rollback.Overrides = "services:\n  web:\n    deploy:\n      rollback_config: {order: start-first}\n"
	if got := problem(compose, rollback); !strings.Contains(got, "each copy takes its port on its own host") {
		t.Fatalf("start-first rollback problem %q", got)
	}
	// parallelism 0 replaces every copy at once, so it needs as many spare hosts as copies.
	allAtOnce := startFirst
	allAtOnce.HostIDs, allAtOnce.Copies, allAtOnce.Redundancy = nil, 2, &protocol.AppRedundancy{}
	allAtOnce.Overrides = "services:\n  web:\n    deploy:\n      update_config: {order: start-first, parallelism: 0}\n"
	if got := problem(compose, allAtOnce); !strings.Contains(got, "each copy takes its port on its own host") {
		t.Fatalf("parallelism 0 problem %q", got)
	}
	// A parallelism above the copy count starts no more than every copy.
	wide := startFirst
	wide.HostIDs, wide.Copies, wide.Redundancy = nil, 1, &protocol.AppRedundancy{}
	wide.Overrides = "services:\n  web:\n    deploy:\n      update_config: {order: start-first, parallelism: 3}\n"
	if got := problem(compose, wide); got != "" {
		t.Fatalf("wide parallelism problem %q", got)
	}
	// A host-mode port Docker numbers per task binds nothing fixed.
	dynamic := strings.Replace(webAndDB, `    ports: ["8080:80"]`, `    ports: [{target: 80, mode: host}]`, 1)
	if got := problem(dynamic, startFirst); got != "" {
		t.Fatalf("dynamic host-mode port problem %q", got)
	}
	// More copies than hosts cannot all take the port, whatever the update order.
	crowded := startFirst
	crowded.Copies, crowded.Redundancy = 3, &protocol.AppRedundancy{}
	if got := problem(compose, crowded); !strings.Contains(got, "3 copies need 3 hosts") {
		t.Fatalf("crowded host-mode port problem %q", got)
	}
	startFirst.HostIDs = nil
	if got := problem(compose, startFirst); got != "" {
		t.Fatalf("free host problem %q", got)
	}
	off := false
	startFirst.HostIDs, startFirst.PublishPorts = []string{"h1", "h2"}, &off
	if got := problem(compose, startFirst); got != "" {
		t.Fatalf("unpublished host-mode port problem %q", got)
	}
}

func TestRenderRedundancyRefusals(t *testing.T) {
	share := []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}
	for name, c := range map[string]struct {
		s    protocol.AppSettings
		want string
	}{
		"health service":   {protocol.AppSettings{Copies: 1, Storage: share, Redundancy: &protocol.AppRedundancy{Health: []protocol.AppHealthCheck{{Service: "cache", Command: "true"}}}}, "health check: no service cache"},
		"resource service": {protocol.AppSettings{Copies: 1, Storage: share, Redundancy: &protocol.AppRedundancy{Resources: []protocol.AppResources{{Service: "cache", MemoryMiB: 64}}}}, "resources: no service cache"},
		"start-first on this host": {protocol.AppSettings{Copies: 1, HostIDs: []string{"h1"}, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "host"}},
			Redundancy: &protocol.AppRedundancy{Update: protocol.AppUpdatePolicy{Order: protocol.AppUpdateStartFirst}}}, "choose stop-first"},
	} {
		if _, err := Render(RenderInput{Compose: webAndDB, AppID: id, Settings: c.s}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCopiesBlockers(t *testing.T) {
	two := ClusterFacts{Hosts: []protocol.AppFormHost{{ID: "h1", Name: "one", Enabled: true}, {ID: "h2", Name: "two", Enabled: true}}}
	share := []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}
	codes := func(b []protocol.AppCopiesBlocker) []string {
		var out []string
		for _, x := range b {
			out = append(out, x.Code)
		}
		return out
	}
	cases := []struct {
		name  string
		pkg   string
		s     protocol.AppSettings
		facts ClusterFacts
		want  []string
	}{
		{"ready", webAndDB, protocol.AppSettings{Copies: 2, Storage: share}, two, nil},
		{"not scalable says only that", miniflux, protocol.AppSettings{Copies: 2, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "host"}}}, two, []string{protocol.AppCopiesNotScalable}},
		{"folder on this host", webAndDB, protocol.AppSettings{Copies: 2, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "host"}}}, two, []string{protocol.AppCopiesHostStorage}},
		{"extra folder on this host", webAndDB, protocol.AppSettings{Copies: 2, Storage: share, Advanced: protocol.AppAdvanced{Mounts: []protocol.AppMount{{Service: "web", Path: "/cache", Storage: protocol.AppStorage{Variable: "CACHE", Target: "host"}}}}}, two, []string{protocol.AppCopiesHostStorage}},
		{"networks", webAndDB, protocol.AppSettings{Copies: 2, Storage: share, Networks: []protocol.AppNetwork{{NetworkID: "p1", Service: "web"}}}, two, []string{protocol.AppCopiesNetworks, protocol.AppCopiesHosts}},
		{"hardware", webAndDB, protocol.AppSettings{Copies: 2, Storage: share, Hardware: []protocol.AppHardware{{Service: "web"}}}, two, []string{protocol.AppCopiesHardware}},
		{"one host chosen", webAndDB, protocol.AppSettings{Copies: 2, Storage: share, HostIDs: []string{"h1"}}, two, []string{protocol.AppCopiesHosts}},
		{"one host switched on", webAndDB, protocol.AppSettings{Copies: 2, Storage: share}, ClusterFacts{Hosts: []protocol.AppFormHost{{ID: "h1", Enabled: true}, {ID: "h2"}}}, []string{protocol.AppCopiesHosts}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := CopiesBlockers(mustParse(t, c.pkg), c.s, c.facts)
			if !reflect.DeepEqual(codes(got), c.want) {
				t.Fatalf("got %+v, want %v", got, c.want)
			}
			for _, b := range got {
				if b.Detail == "" {
					t.Fatalf("%s has no words", b.Code)
				}
			}
		})
	}
	got := CopiesBlockers(mustParse(t, webAndDB), protocol.AppSettings{Storage: []protocol.AppStorage{{Variable: "DATA", Target: "host"}}}, two)
	if want := `Database storage on "This host" keeps every copy on one host; store it on a cluster share to run several copies.`; got[0].Detail != want {
		t.Fatalf("detail %q", got[0].Detail)
	}
}

func TestCheckRedundancy(t *testing.T) {
	p := mustParse(t, webAndDB)
	facts := ClusterFacts{
		StorageTargets: []protocol.AppStorageTarget{{ID: "host"}, {ID: "nas1"}},
		Hosts:          []protocol.AppFormHost{{ID: "h1", Name: "one", Enabled: true}, {ID: "h2", Name: "two", Enabled: true}},
	}
	share := []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}
	onHost := []protocol.AppStorage{{Variable: "DATA", Target: "host"}}
	r := func(f func(*protocol.AppRedundancy)) *protocol.AppRedundancy {
		var out protocol.AppRedundancy
		f(&out)
		return &out
	}
	cases := []struct {
		name string
		s    protocol.AppSettings
		want []string
	}{
		{"defaults", protocol.AppSettings{Copies: 4, Storage: share, Redundancy: &protocol.AppRedundancy{}}, nil},
		{"one copy per host has room for stop-first", protocol.AppSettings{Copies: 2, Storage: share, Redundancy: r(func(r *protocol.AppRedundancy) {
			r.MaxPerHost, r.Update.Order = 1, protocol.AppUpdateStopFirst
		})}, nil},
		{"too many copies", protocol.AppSettings{Copies: 5, Storage: share, Redundancy: r(func(r *protocol.AppRedundancy) { r.MaxPerHost = 2 })}, []string{
			"With at most 2 per host, 2 hosts hold 4 copies, not 5; allow more copies per host.",
		}},
		{"unknown services", protocol.AppSettings{Copies: 1, Storage: share, Redundancy: r(func(r *protocol.AppRedundancy) {
			r.Health = []protocol.AppHealthCheck{{Service: "cache", Command: "true"}}
			r.Resources = []protocol.AppResources{{Service: "cache", MemoryMiB: 64}}
		})}, []string{
			"Health check: cache is not a service of this application.",
			"Resources: cache is not a service of this application.",
		}},
		{"start-first on this host", protocol.AppSettings{Copies: 1, HostIDs: []string{"h1"}, Storage: onHost, Redundancy: r(func(r *protocol.AppRedundancy) { r.Update.Order = protocol.AppUpdateStartFirst })}, []string{
			`A start-first update would run two copies on the same folder on "This host"; choose stop-first.`,
		}},
		{"start-first with hardware", protocol.AppSettings{Copies: 1, Storage: share, Hardware: []protocol.AppHardware{{Service: "web"}}, Redundancy: r(func(r *protocol.AppRedundancy) { r.Update.Order = protocol.AppUpdateStartFirst })}, []string{
			"A start-first update would need its devices twice; choose stop-first.",
		}},
		{"several copies on this host", protocol.AppSettings{Copies: 2, HostIDs: []string{"h1"}, Storage: onHost}, []string{
			`Database storage on "This host" keeps every copy on one host; store it on a cluster share to run several copies.`,
		}},
		{"several copies with devices", protocol.AppSettings{Copies: 2, Storage: share, Hardware: []protocol.AppHardware{{Service: "web"}}}, []string{
			"An application that uses host devices runs as one copy; remove its devices to run several.",
		}},
		{"several copies on one chosen host still run", protocol.AppSettings{Copies: 2, HostIDs: []string{"h1"}, Storage: share}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Check(p, c.s, facts); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got\n%q\nwant\n%q", got, c.want)
			}
		})
	}
}

// The room a start-first update needs is judged on the rendered file, whose order an override's
// host-mode port can turn to stop-first.
func TestRoomProblemReadsTheRenderedOrder(t *testing.T) {
	share := []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}
	facts := ClusterFacts{
		StorageTargets: []protocol.AppStorageTarget{{ID: "nas1"}},
		Hosts:          []protocol.AppFormHost{{ID: "h1", Name: "one", Enabled: true}, {ID: "h2", Name: "two", Enabled: true}},
	}
	s := protocol.AppSettings{Copies: 2, Storage: share, Redundancy: &protocol.AppRedundancy{MaxPerHost: 1}}
	if got := RoomProblem(render(t, webAndDB, s, "h1", "h2"), s, facts); !strings.Contains(got, "no room for its new copies") {
		t.Fatalf("one copy per host with start-first: %q", got)
	}
	s.Overrides = "services:\n  web:\n    ports: [{target: 80, published: 8081, mode: host}]\n"
	if got := RoomProblem(render(t, webAndDB, s, "h1", "h2"), s, facts); got != "" {
		t.Fatalf("an override's host-mode port makes the update stop-first, yet: %q", got)
	}
	// A start-first rollback needs the same room.
	s.Overrides = "services:\n  web:\n    deploy:\n      update_config: {order: stop-first}\n      rollback_config: {order: start-first}\n"
	if got := RoomProblem(render(t, webAndDB, s, "h1", "h2"), s, facts); !strings.Contains(got, "no room for its new copies") {
		t.Fatalf("a start-first rollback with one copy per host: %q", got)
	}
}

func TestRenderRedundancyScalesTheListedServices(t *testing.T) {
	compose := strings.Replace(webAndDB, "  scalable: true\n", "  scale: [web, worker]\n", 1) + "  worker:\n    image: example/notes-worker:1.2.3\n"
	got := render(t, compose, protocol.AppSettings{Copies: 2, Storage: []protocol.AppStorage{{Variable: "DATA", Target: "nas1"}}, Redundancy: &protocol.AppRedundancy{}}, "h1", "h2", "h3")
	for service, want := range map[string]string{"web": "2", "worker": "2", "db": "1"} {
		if v := at(t, got, service, "deploy", "replicas"); v != want {
			t.Errorf("%s runs %s copies, want %s", service, v, want)
		}
	}
	if v := at(t, got, "worker", "deploy", "update_config", "order"); v != "start-first" {
		t.Errorf("worker order %q", v)
	}
}
