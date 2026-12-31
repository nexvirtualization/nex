// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"slices"
	"testing"

	"github.com/nexvirtualization/nex/internal/appruntime"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// Model Docker CLI v26.1.5 convertServiceNetworks: every user-defined network gets
// the rendered Compose service key appended to its explicit aliases, including external ones.
// This is a converter simulation, not native DNS/TCP acceptance.
func TestRenderDockerAutomaticAliases(t *testing.T) {
	compose := "services:\n  radarr:\n    image: example/radarr:1\n    ports: ['8787:7878']\n    networks: {private: {aliases: [movies]}}\n  db:\n    image: example/db:1\n    networks: [private]\nnetworks:\n  private: {}\n"
	ids := []string{id, "11111111-1111-4111-8111-111111111111"}
	renderApp := func(appID, name string) (string, map[string][]string) {
		t.Helper()
		out, err := Render(RenderInput{Compose: compose, AppID: appID, Settings: protocol.AppSettings{Name: name, Copies: 1, Overrides: "services:\n  radarr:\n    environment: {DB_HOST: db}\n", Networks: []protocol.AppNetwork{{Service: "radarr"}}}, LAN: []string{"nex-lan-test"}, Hardware: map[string]HardwareService{"radarr": {Label: "nex.hardware.example", Digest: "policy", Revision: "1", Token: "token"}}})
		if err != nil {
			t.Fatal(err)
		}
		root, err := load(out)
		if err != nil {
			t.Fatal(err)
		}
		shared := map[string][]string{}
		var primary string
		for service, svc := range services(root) {
			for network, opts := range pairs(get(svc, "networks")) {
				var aliases []string
				for _, alias := range items(get(opts, "aliases")) {
					aliases = append(aliases, alias.Value)
				}
				aliases = append(aliases, service)
				if network == sharedNetworkKey {
					shared[service] = aliases
					primary = service
				}
				if network == "private" {
					original := "db"
					if service == RenderedServiceName(appID, "radarr") {
						original = "radarr"
					}
					if !slices.Contains(aliases, original) {
						t.Fatalf("lost private alias %s: %s", original, out)
					}
					if original == "radarr" && !slices.Contains(aliases, "movies") {
						t.Fatal("lost package alias")
					}
				}
			}
		}
		if primary == "" || len(shared) != 1 {
			t.Fatalf("primary/companion attachment: %s", out)
		}
		svc := get(get(root, "services"), primary)
		if get(get(svc, "networks"), "nex_lan0") == nil || get(svc, "ports") == nil || value(get(get(svc, "environment"), "DB_HOST")) != "db" {
			t.Fatalf("LAN, publication or override mismatch: %s", out)
		}
		if value(get(get(svc, "labels"), appruntime.LabelService)) != "radarr" {
			t.Fatalf("hardware mapping lost package service identity: %s", out)
		}
		return primary, shared
	}
	first, a := renderApp(ids[0], "Radarr")
	second, b := renderApp(ids[1], "Radarr Test")
	if first == second {
		t.Fatal("duplicate packages share rendered key")
	}
	for _, aliases := range b {
		if slices.Contains(aliases, "radarr") {
			t.Fatalf("second package hijacks radarr: %v", b)
		}
	}
	for _, x := range a {
		for _, y := range b {
			for _, alias := range x {
				if slices.Contains(y, alias) {
					t.Fatalf("shared automatic alias %s", alias)
				}
			}
		}
	}
	renamed, c := renderApp(ids[0], "Movies")
	if renamed != first || !slices.Contains(c[renamed], "movies") || slices.Contains(c[renamed], "radarr") {
		t.Fatalf("rename retained old alias or changed service identity: %v", c)
	}
	retry, d := renderApp(ids[0], "Movies")
	if retry != renamed || !slices.Equal(c[renamed], d[retry]) {
		t.Fatal("retry/recovery changed derived identity")
	}
}

func TestRenderPrivateNetworkForms(t *testing.T) {
	for _, attached := range []string{"", "    networks: {}\n", "    networks: []\n", "    networks: {default: null}\n", "    networks: [default]\n"} {
		out := render(t, "services:\n  web:\n    image: example/web:1\n"+attached+"  db:\n    image: example/db:1\n"+attached, protocol.AppSettings{Name: "Web", Copies: 1})
		root, err := load(out)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"web", "db"} {
			svc := get(get(root, "services"), RenderedServiceName(id, name))
			aliases := items(get(get(get(svc, "networks"), "default"), "aliases"))
			if len(aliases) != 1 || aliases[0].Value != name {
				t.Fatalf("private default alias for %s lost for %q: %s", name, attached, out)
			}
		}
	}
}
