// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/appruntime"
	"github.com/nexvirtualization/nex/internal/protocol"
	"go.yaml.in/yaml/v3"
)

func TestRenderPreviewMasksPasswordSubstitutions(t *testing.T) {
	const compose = `x-nex:
  options:
    PASSWORD: {type: password}
    OPTIONAL: {type: password}
services:
  web:
    image: example/web:1
    environment:
      PASSWORD: ${PASSWORD}
      EMBEDDED: 'prefix-${PASSWORD}-${PASSWORD}-suffix'
      VISIBLE: ${VISIBLE}
      FALLBACK: ${OPTIONAL:-public}
      LITERAL: '$$${PASSWORD}'
`
	for name, password := range map[string]string{
		"short": "pw", "plain": "sample-answer", "special": "test$\"quote\nback\\slash",
	} {
		t.Run(name, func(t *testing.T) {
			visible := "keep-" + password
			in := RenderInput{Compose: compose, AppID: id, Settings: protocol.AppSettings{Name: "web", Copies: 1,
				Answers: map[string]string{"PASSWORD": password, "VISIBLE": visible, "OPTIONAL": ""}}}
			for _, c := range []struct {
				name   string
				render func(RenderInput) (string, error)
				answer string
			}{
				{"preview", RenderPreview, "********"},
				{"deploy", Render, escape(password)},
			} {
				out, err := c.render(in)
				if err != nil {
					t.Fatalf("%s: render failed", c.name)
				}
				root, err := load(out)
				if err != nil {
					t.Fatalf("%s: invalid YAML", c.name)
				}
				env := get(get(get(root, "services"), RenderedServiceName(id, "web")), "environment")
				for key, want := range map[string]string{
					"PASSWORD": c.answer, "EMBEDDED": "prefix-" + c.answer + "-" + c.answer + "-suffix",
					"VISIBLE": escape(visible), "FALLBACK": "public", "LITERAL": "$$" + c.answer,
				} {
					if value(get(env, key)) != want {
						t.Errorf("%s: unexpected %s value", c.name, key)
					}
				}
			}
			if in.Settings.Answers["PASSWORD"] != password {
				t.Fatal("render changed the password answer")
			}
		})
	}
	if out, err := RenderPreview(RenderInput{Compose: compose, AppID: id}); out != "" || err == nil || err.Error() != "PASSWORD needs a value" {
		t.Fatal("preview accepted settings missing a required password")
	}
}

func TestRenderPreviewValidatesBeforeMasking(t *testing.T) {
	in := RenderInput{Compose: `x-nex:
  options:
    PASSWORD: {type: password}
services:
  web:
    image: example/web:1
    networks: ["${PASSWORD}"]
  worker:
    image: example/worker:1
    networks: ["${PASSWORD}"]
`, AppID: id, Settings: protocol.AppSettings{Name: "web", Copies: 1, Answers: map[string]string{"PASSWORD": "default"}}}
	preview, err := RenderPreview(in)
	if err != nil {
		t.Fatal("preview rejected a valid network")
	}
	root, err := load(preview)
	if err != nil {
		t.Fatal("invalid preview YAML")
	}
	for _, name := range []string{"web", "worker"} {
		svc := get(get(root, "services"), RenderedServiceName(id, name))
		networks := get(svc, "networks")
		if get(networks, "********") == nil || get(networks, "default") != nil {
			t.Fatalf("%s: network attachment lost its preview mask", name)
		}
	}
	const invalid = "nex_lan_sample"
	in.Settings.Answers["PASSWORD"] = invalid
	if out, err := Render(in); out != "" || err == nil || !strings.Contains(err.Error(), invalid) {
		t.Fatal("deploy render did not validate the real network")
	}
	if out, err := RenderPreview(in); out != "" || err == nil || !strings.Contains(err.Error(), "service web: network names reserved") || strings.Contains(err.Error(), invalid) {
		t.Fatal("preview failed to refuse an invalid network without exposing its value")
	}
}

func TestRenderPreviewKeepsDistinctMappingEntries(t *testing.T) {
	in := RenderInput{Compose: `x-nex:
  options:
    FIRST: {type: password}
    SECOND: {type: password}
services:
  web:
    image: example/web:1
    networks: ["${FIRST}", "${SECOND}", "********"]
    labels: ["${FIRST}=first", "${SECOND}=second", "********=literal", "public=prefix-${FIRST}"]
    environment:
      BOTH: "prefix-${FIRST}-${SECOND}"
`, AppID: id, Settings: protocol.AppSettings{Name: "web", Copies: 1,
		Answers: map[string]string{"FIRST": "sample-first", "SECOND": "sample-second"}},
		Hardware: map[string]HardwareService{"web": {}}}
	for _, c := range []struct {
		name, first, second string
		render              func(RenderInput) (string, error)
	}{
		{"preview", "********-2", "********-3", RenderPreview},
		{"deploy", "sample-first", "sample-second", Render},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, err := c.render(in)
			if err != nil {
				t.Fatal("render failed")
			}
			var doc struct {
				Services map[string]struct {
					Networks    map[string]any
					Labels      map[string]string
					Environment map[string]string
				}
			}
			if yaml.Unmarshal([]byte(out), &doc) != nil {
				t.Fatal("rendered YAML did not decode to distinct mapping keys")
			}
			web := doc.Services[RenderedServiceName(id, "web")]
			for _, key := range []string{c.first, c.second, "********", sharedNetworkKey} {
				if _, ok := web.Networks[key]; !ok {
					t.Fatal("network attachment missing from the rendered mapping")
				}
			}
			if web.Labels[c.first] != "first" || web.Labels[c.second] != "second" || web.Labels["********"] != "literal" {
				t.Fatal("label entries changed or were lost")
			}
			first, second := c.first, c.second
			if c.name == "preview" {
				first, second = "********", "********"
				for _, password := range in.Settings.Answers {
					if strings.Contains(out, password) {
						t.Fatal("preview exposed a password")
					}
				}
			}
			if web.Labels["public"] != "prefix-"+first || web.Environment["BOTH"] != "prefix-"+first+"-"+second {
				t.Fatal("secret-containing mapping values were not rendered as expected")
			}
		})
	}
}

func TestRenderPreviewKeepsValidationDiagnostics(t *testing.T) {
	const compose = `x-nex:
  options:
    PASSWORD: {type: password}
services:
  web:
    image: example/web:1
    environment: {PASSWORD: "${PASSWORD}"}
`
	for _, c := range []struct {
		name, extra, override, password, want string
	}{
		{"unsupported network", "", "networks: {private: {driver: bridge}}", "sample-answer", "network private: only the default network driver is supported"},
		{"unsafe override", "", "services: {web: {privileged: true}}", "sample-answer", "service web: privileged containers cannot run as Swarm services"},
		{"public memory limit", "    deploy: {resources: {limits: {memory: 128M}}}\n", "", "sample-answer", "resources: shared memory for web is more than its memory limit of 128M"},
		{"password memory limit", "    deploy: {resources: {limits: {memory: \"${PASSWORD}\"}}}\n", "", "128M", "resources: shared memory for web is more than its memory limit"},
		{"password volume path", "    volumes: [\"${PASSWORD}\"]\n", "", "/sample-host-path:/container", "service web: volumes cannot use a host path"},
		{"password volume name", "    volumes: [\"${PASSWORD}\"]\n", "", "sample-volume:/container", "service web: volumes must use one of this application's folders"},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := RenderInput{Compose: compose + c.extra, AppID: id, Settings: protocol.AppSettings{
				Name: "web", Copies: 1, Overrides: c.override, Answers: map[string]string{"PASSWORD": c.password},
				Redundancy: &protocol.AppRedundancy{Resources: []protocol.AppResources{{Service: "web", SharedMemoryMiB: 256}}},
			}}
			if out, err := Render(in); out != "" || err == nil {
				t.Fatal("deploy render accepted invalid settings")
			}
			if out, err := RenderPreview(in); out != "" || err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatal("preview omitted the validation rule")
			} else if value, _, _ := strings.Cut(c.password, ":"); strings.Contains(err.Error(), value) {
				t.Fatal("preview diagnostic exposed a password")
			}
		})
	}
}

func TestRenderHardwarePreservesApplicationLabels(t *testing.T) {
	for _, labels := range []string{`[owner=operator, expression=a=b, bare]`, `{owner: operator, expression: "a=b", bare: ""}`} {
		t.Run(labels, func(t *testing.T) {
			in := RenderInput{Compose: "services:\n  web:\n    image: example/web:1\n    labels: " + labels + "\n", AppID: id, Settings: protocol.AppSettings{Name: "web", Copies: 1}, Hardware: map[string]HardwareService{"web": {Label: "nex.hardware.service", Digest: "policy", Revision: "1", Token: "token"}}}
			out, err := Render(in)
			if err != nil {
				t.Fatal(err)
			}
			root, err := load(out)
			if err != nil {
				t.Fatal(err)
			}
			got := get(get(get(root, "services"), RenderedServiceName(id, "web")), "labels")
			for key, want := range map[string]string{"owner": "operator", "expression": "a=b", "bare": "", appruntime.LabelService: "web", appruntime.LabelToken: "token"} {
				if n := get(got, key); n == nil || n.Value != want {
					t.Fatalf("label %s: got %v, want %q", key, n, want)
				}
			}
			for range 10 {
				retry, err := Render(in)
				if err != nil || retry != out {
					t.Fatalf("retry changed rendered file: %v", err)
				}
			}
		})
	}
}

func TestRenderDisplayedServiceOverrideIdentity(t *testing.T) {
	in := RenderInput{Compose: "services:\n  web:\n    image: example/web:1\n    environment: {MODE: original}\n  worker:\n    image: example/worker:1\n    environment: {MODE: worker}\n", AppID: id, Settings: protocol.AppSettings{Name: "web", Copies: 1}, Hardware: map[string]HardwareService{"web": {Label: "nex.hardware.service", Digest: "policy", Revision: "1", Token: "token"}}}
	shown, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	root, err := load(shown)
	if err != nil {
		t.Fatal(err)
	}
	var displayed string
	for name, svc := range services(root) {
		if value(get(svc, "image")) == "example/web:1" {
			displayed = name
		}
	}
	if displayed == "" {
		t.Fatal("review omitted web service")
	}
	in.Settings.Overrides = fmt.Sprintf("services:\n  %s:\n    environment: {MODE: edited}\n", displayed)
	out, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	root, err = load(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(get(root, "services").Content) != 4 {
		t.Fatal("override created another service")
	}
	for name, want := range map[string]string{"web": "edited", "worker": "worker"} {
		svc := get(get(root, "services"), RenderedServiceName(id, name))
		if value(get(get(svc, "environment"), "MODE")) != want {
			t.Fatalf("override changed wrong service: %s", name)
		}
		if name == "web" && value(get(get(svc, "labels"), appruntime.LabelService)) != "web" {
			t.Fatal("hardware identity changed to runtime name")
		}
	}
	for range 10 {
		retry, err := Render(in)
		if err != nil || retry != out {
			t.Fatalf("override retry changed output: %v", err)
		}
	}
	for _, labels := range []string{`[io.nex.hardware.grant=forged]`, `{io.nex.hardware.grant: forged}`} {
		in.Settings.Overrides = fmt.Sprintf("services:\n  %s:\n    labels: %s\n", displayed, labels)
		if _, err := Render(in); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("accepted reserved labels %s: %v", labels, err)
		}
	}
	in.Settings.Overrides = fmt.Sprintf("services:\n  web: {environment: {MODE: first}}\n  %s: {environment: {MODE: second}}\n", displayed)
	if _, err := Render(in); err == nil {
		t.Fatal("accepted ambiguous original and displayed service overrides")
	}
	in.Settings.Overrides = fmt.Sprintf("services:\n  %s:\n    privileged: true\n", displayed)
	if _, err := Render(in); err == nil {
		t.Fatal("displayed identity bypassed service validation")
	}
	otherID := "22222222-2222-4222-8222-222222222222"
	in.Settings.Overrides = fmt.Sprintf("services:\n  %s:\n    environment: {MODE: foreign}\n", RenderedServiceName(otherID, "web"))
	if _, err := Render(in); err == nil {
		t.Fatal("another application's displayed identity modified this application")
	}
}

func TestHardwareRenderPositivePlacementAndMarkers(t *testing.T) {
	in := RenderInput{Compose: "services:\n  web:\n    image: example/web:1\n", AppID: id, Settings: protocol.AppSettings{Name: "web", Copies: 1}, Hosts: []string{"h1", "h2"}, Reach: []string{"h1"}, Hardware: map[string]HardwareService{"web": {Label: "nex.hardware.service", Digest: "policy", Revision: "1", Token: "token", Stage: true}}}
	got, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"replicas: 0", "node.labels.nex.hardware.service == policy", "node.labels.nex.host == h1", "stop-first", "io.nex.hardware.grant: token"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in %s", want, got)
		}
	}
	in.Settings.Copies = 2
	if _, err = Render(in); err == nil {
		t.Fatal("scaled exclusive hardware")
	}
	in.Settings.Copies = 1
	for _, override := range []string{"labels: {io.nex.hardware.grant: forged}", "environment: [NEX_HARDWARE_TOKEN=forged]", "labels: {com.docker.swarm.service.id: forged}", "deploy: {placement: {constraints: [node.labels.nex.hardware.forged == true]}}"} {
		in.Settings.Overrides = "services: {web: {" + override + "}}"
		if _, err = Render(in); err == nil {
			t.Fatalf("accepted marker %s", override)
		}
	}
	in.Settings.Overrides = ""
	in.Settings.Advanced.Env = []protocol.AppEnv{{Service: "web", Name: "NEX_HARDWARE_TOKEN", Value: "forged"}}
	if _, err = Render(in); err == nil {
		t.Fatal("advanced marker injection")
	}
}
