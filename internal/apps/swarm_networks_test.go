// SPDX-License-Identifier: AGPL-3.0-only
package apps

import (
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestRenderCustomSwarmPrimaryAndAdditional(t *testing.T) {
	id := "11111111-1111-4111-8111-111111111111"
	netIsolated := protocol.AppSwarmNetwork{
		ID:       "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Name:     "backend-iso",
		Internal: true,
		MTU:      1400,
	}
	netIsolated2 := protocol.AppSwarmNetwork{
		ID:       "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
		Name:     "db-iso",
		Internal: true,
	}
	netProxy := protocol.AppSwarmNetwork{
		ID:         "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		Name:       "proxy-net",
		Attachable: true,
		Subnet:     "10.50.0.0/24",
	}
	compose := `
x-nex:
  scalable: true
services:
  web:
    image: nginx:1.27
  worker:
    image: busybox:1.36
`
	// Case 1: Custom internal Swarm network as Primary replaces nex-apps, renames stack-private
	// networks to distinct internal keys with internal: true, and supports multiple copies.
	s := protocol.AppSettings{
		Name:           "My App",
		Copies:         3,
		PrimaryNetwork: netIsolated.ID,
		SwarmNetworks: []protocol.AppSwarmAttachment{
			{NetworkID: netIsolated.ID, Aliases: []string{"api"}},
			{NetworkID: netIsolated2.ID, Service: "worker", Aliases: []string{"bg-worker"}},
		},
	}
	if err := s.Valid(); err != nil {
		t.Fatalf("settings valid: %v", err)
	}
	pkg, err := Parse(compose)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	facts := ClusterFacts{
		Hosts:         []protocol.AppFormHost{{ID: "h1", Name: "host-1", Enabled: true}},
		SwarmNetworks: []protocol.AppSwarmNetwork{netIsolated, netIsolated2, netProxy},
	}
	if problems := Check(pkg, s, facts); len(problems) != 0 {
		t.Fatalf("unexpected check problems: %v", problems)
	}
	rendered, err := Render(RenderInput{
		Compose:       compose,
		AppID:         id,
		Settings:      s,
		Hosts:         []string{"h1"},
		SwarmNetworks: facts.SwarmNetworks,
	})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if strings.Contains(rendered, "nex-apps") || strings.Contains(rendered, "nex_apps") {
		t.Fatalf("custom Swarm primary should replace nex-apps, got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "name: backend-iso") || !strings.Contains(rendered, "name: db-iso") {
		t.Fatalf("expected custom Swarm external networks in rendered compose:\n%s", rendered)
	}
	if !strings.Contains(rendered, "default_internal:") || !strings.Contains(rendered, "internal: true") {
		t.Fatalf("expected implicit default network to use a distinct internal network key:\n%s", rendered)
	}
	if !strings.Contains(rendered, "my-app") || !strings.Contains(rendered, "api") || !strings.Contains(rendered, "bg-worker") {
		t.Fatalf("expected app DNS name and custom aliases in rendered compose:\n%s", rendered)
	}
	if !strings.Contains(rendered, "replicas: 3") {
		t.Fatalf("expected scalable copies on Swarm network:\n%s", rendered)
	}
	stack := protocol.Application{ID: id}.StackName()
	stackNets, err := RenderedStackNetworks(rendered, stack)
	if err != nil {
		t.Fatalf("RenderedStackNetworks: %v", err)
	}
	if len(stackNets) != 1 || stackNets[0].Name != stack+"_default_internal" || !stackNets[0].Internal {
		t.Fatalf("unexpected internal stack networks: %+v", stackNets)
	}

	// Case 2: Switching back to default primary ("host") + additional non-internal custom Swarm
	// network uses the standard non-internal default network name, keeping nex-apps and proxy-net.
	s2 := protocol.AppSettings{
		Name:           "My App",
		Copies:         1,
		PrimaryNetwork: "host",
		SwarmNetworks:  []protocol.AppSwarmAttachment{{NetworkID: netProxy.ID}},
	}
	rendered2, err := Render(RenderInput{
		Compose:       compose,
		AppID:         id,
		Settings:      s2,
		Hosts:         []string{"h1"},
		SwarmNetworks: facts.SwarmNetworks,
	})
	if err != nil {
		t.Fatalf("render default+additional: %v", err)
	}
	if !strings.Contains(rendered2, "name: nex-apps") || !strings.Contains(rendered2, "name: proxy-net") {
		t.Fatalf("expected both nex-apps and proxy-net:\n%s", rendered2)
	}
	// Case 3: Live Render binds verified Docker network IDs when supplied, while RenderPreview
	// keeps human-readable display names.
	renderedByID, err := Render(RenderInput{
		Compose:               compose,
		AppID:                 id,
		Settings:              s2,
		Hosts:                 []string{"h1"},
		SwarmNetworks:         facts.SwarmNetworks,
		SwarmNetworkDockerIDs: map[string]string{netProxy.ID: "docker-id-proxy-123456"},
	})
	if err != nil {
		t.Fatalf("render by docker id: %v", err)
	}
	if !strings.Contains(renderedByID, "name: docker-id-proxy-123456") {
		t.Fatalf("expected live render to use verified Docker network ID, got:\n%s", renderedByID)
	}
	previewByID, err := RenderPreview(RenderInput{
		Compose:               compose,
		AppID:                 id,
		Settings:              s2,
		Hosts:                 []string{"h1"},
		SwarmNetworks:         facts.SwarmNetworks,
		SwarmNetworkDockerIDs: map[string]string{netProxy.ID: "docker-id-proxy-123456"},
	})
	if err != nil {
		t.Fatalf("preview render: %v", err)
	}
	if !strings.Contains(previewByID, "name: proxy-net") || strings.Contains(previewByID, "docker-id-proxy-123456") {
		t.Fatalf("expected preview render to keep display name, got:\n%s", previewByID)
	}
	stackNets2, err := RenderedStackNetworks(rendered2, stack)
	if err != nil {
		t.Fatalf("RenderedStackNetworks(2): %v", err)
	}
	if len(stackNets2) != 1 || stackNets2[0].Name != stack+"_default" || stackNets2[0].Internal {
		t.Fatalf("unexpected non-internal stack networks: %+v", stackNets2)
	}
}

func TestCheckSwarmNetworksIsolationNullEntriesAndCollisionFreeKeys(t *testing.T) {
	compose := `
services:
  web:
    image: nginx:1.27
  db:
    image: postgres:16
`
	pkg, err := Parse(compose)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	netID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	netIsoID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	facts := ClusterFacts{
		Hosts: []protocol.AppFormHost{{ID: "h1", Name: "host-1", Enabled: true}},
		SwarmNetworks: []protocol.AppSwarmNetwork{
			{ID: netID, Name: "db-net"},
			{ID: netIsoID, Name: "iso-net", Internal: true},
		},
	}
	// Primary Swarm network attached only to non-primary service is refused.
	problems := Check(pkg, protocol.AppSettings{
		Name:           "App",
		Copies:         1,
		PrimaryNetwork: netID,
		SwarmNetworks:  []protocol.AppSwarmAttachment{{NetworkID: netID, Service: "db"}},
	}, facts)
	if !strings.Contains(strings.Join(problems, " "), "primary service web") {
		t.Fatalf("expected primary service error, got %v", problems)
	}

	// Primary Swarm network with empty SwarmNetworks is refused (cannot leave dangling primary).
	problems = Check(pkg, protocol.AppSettings{
		Name:           "App",
		Copies:         1,
		PrimaryNetwork: netID,
	}, facts)
	if !strings.Contains(strings.Join(problems, " "), "primary service web") {
		t.Fatalf("expected primary service error when SwarmNetworks empty, got %v", problems)
	}

	// Internal primary cannot be combined with a non-internal Swarm attachment (would leak egress).
	problems = Check(pkg, protocol.AppSettings{
		Name:           "App",
		Copies:         1,
		PrimaryNetwork: netIsoID,
		SwarmNetworks: []protocol.AppSwarmAttachment{
			{NetworkID: netIsoID},
			{NetworkID: netID, Service: "db"},
		},
	}, facts)
	if !strings.Contains(strings.Join(problems, " "), "is not internal") {
		t.Fatalf("expected internal isolation refusal, got %v", problems)
	}

	// Unknown network ID is refused.
	problems = Check(pkg, protocol.AppSettings{
		Name:          "App",
		Copies:        1,
		SwarmNetworks: []protocol.AppSwarmAttachment{{NetworkID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc"}},
	}, facts)
	if !strings.Contains(strings.Join(problems, " "), "not in this cluster") {
		t.Fatalf("expected missing network error, got %v", problems)
	}

	// Existing package declaring a private network named nex_swarm_0 remains valid and Render
	// picks a collision-free key for Core's custom Swarm attachment.
	existingKeyCompose := `
services:
  web:
    image: nginx:1.27
    networks: [nex_swarm_0]
networks:
  nex_swarm_0: {}
`
	if _, err := Parse(existingKeyCompose); err != nil {
		t.Fatalf("existing package with nex_swarm_0 should remain valid, got %v", err)
	}
	renderedExisting, err := Render(RenderInput{
		Compose:       existingKeyCompose,
		AppID:         "11111111-1111-4111-8111-111111111111",
		Settings:      protocol.AppSettings{Name: "Legacy", Copies: 1, PrimaryNetwork: "host", SwarmNetworks: []protocol.AppSwarmAttachment{{NetworkID: netID}}},
		Hosts:         []string{"h1"},
		SwarmNetworks: facts.SwarmNetworks,
	})
	if err != nil {
		t.Fatalf("render with existing nex_swarm_0: %v", err)
	}
	if !strings.Contains(renderedExisting, "nex_swarm_1:") || !strings.Contains(renderedExisting, "name: db-net") {
		t.Fatalf("expected collision-free nex_swarm_1 key, got:\n%s", renderedExisting)
	}
	// Docker CLI 26.1.5 creates only networks referenced by services.
	// Omit the implicit default when every service uses an explicit network.
	existingStack := protocol.Application{ID: "11111111-1111-4111-8111-111111111111"}.StackName()
	existingStackNets, err := RenderedStackNetworks(renderedExisting, existingStack)
	if err != nil {
		t.Fatalf("RenderedStackNetworks(existingKeyCompose): %v", err)
	}
	if len(existingStackNets) != 1 || existingStackNets[0].Name != existingStack+"_nex_swarm_0" || existingStackNets[0].Internal {
		t.Fatalf("expected only referenced nex_swarm_0 stack network (no unreferenced default), got %+v", existingStackNets)
	}

	// YAML null network entries (`backend:` without `{}`) must be normalized so they receive BOTH
	// driver_opts.encrypted: "true" and internal: true (with a distinct internal network key).
	nullNetworkCompose := `
services:
  web:
    image: nginx:1.27
    networks: [default, backend]
networks:
  default:
    internal: false
  backend:
`
	rendered, err := Render(RenderInput{
		Compose:       nullNetworkCompose,
		AppID:         "11111111-1111-4111-8111-111111111111",
		Settings:      protocol.AppSettings{Name: "IsoApp", Copies: 1, PrimaryNetwork: netIsoID, SwarmNetworks: []protocol.AppSwarmAttachment{{NetworkID: netIsoID}}},
		Hosts:         []string{"h1"},
		SwarmNetworks: facts.SwarmNetworks,
	})
	if err != nil {
		t.Fatalf("render null network internal override: %v", err)
	}
	if strings.Contains(rendered, "internal: false") || strings.Count(rendered, "internal: true") < 2 {
		t.Fatalf("expected all stack-created networks (including YAML null entries) to be forced internal: true, got:\n%s", rendered)
	}
	if strings.Count(rendered, `encrypted: "true"`) < 2 {
		t.Fatalf("expected YAML null network entry to be encrypted, got:\n%s", rendered)
	}
	if !strings.Contains(rendered, "default_internal:") || !strings.Contains(rendered, "backend_internal:") {
		t.Fatalf("expected distinct internal network keys for default and backend, got:\n%s", rendered)
	}

	// Non-mapping, non-null network declaration is rejected.
	if _, err := Parse("services:\n  web:\n    image: nginx:1.27\nnetworks:\n  bad: 123\n"); err == nil {
		t.Fatal("expected non-mapping network entry to be rejected")
	}

	// Reserved Nex / stack network labels are rejected in both package Parse and override Render
	// (mapping and sequence label syntaxes).
	for _, badLabelCompose := range []string{
		"services:\n  web:\n    image: nginx:1.27\nnetworks:\n  priv:\n    labels:\n      nex.swarm_network: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n",
		"services:\n  web:\n    image: nginx:1.27\nnetworks:\n  priv:\n    labels:\n      - nex.swarm_network=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n",
		"services:\n  web:\n    image: nginx:1.27\nnetworks:\n  priv:\n    labels:\n      com.docker.stack.namespace: spoof\n",
	} {
		if _, err := Parse(badLabelCompose); err == nil || !strings.Contains(err.Error(), "reserved for Nex") {
			t.Fatalf("expected reserved network label refusal on Parse, got %v", err)
		}
	}
	if _, err := Render(RenderInput{
		Compose: "services:\n  web:\n    image: nginx:1.27\n",
		AppID:   "11111111-1111-4111-8111-111111111111",
		Settings: protocol.AppSettings{
			Name:      "SpoofApp",
			Copies:    1,
			Overrides: "networks:\n  priv:\n    labels:\n      nex.swarm_network: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n",
		},
		Hosts: []string{"h1"},
	}); err == nil || !strings.Contains(err.Error(), "reserved for Nex") {
		t.Fatalf("expected reserved network label refusal on override Render, got %v", err)
	}

	// ParseExisting and AllowLegacyNetworkLabels accept stored Compose files with
	// nex.* labels. Strip only reserved labels before sending networks to Docker.
	legacyCompose := "services:\n  web:\n    image: nginx:1.27\n    networks: [priv]\nnetworks:\n  priv:\n    labels:\n      nex.team: ops\n      nex.swarm_network: aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n      env: prod\n"
	if _, err := ParseExisting(legacyCompose); err != nil {
		t.Fatalf("expected ParseExisting to accept legacy nex.* network labels: %v", err)
	}
	renderedLegacy, err := Render(RenderInput{
		Compose:                  legacyCompose,
		AppID:                    "11111111-1111-4111-8111-111111111111",
		Settings:                 protocol.AppSettings{Name: "LegacyApp", Copies: 1},
		Hosts:                    []string{"h1"},
		AllowLegacyNetworkLabels: true,
	})
	if err != nil {
		t.Fatalf("expected Render with AllowLegacyNetworkLabels to succeed: %v", err)
	}
	if strings.Contains(renderedLegacy, "nex.team") || strings.Contains(renderedLegacy, "nex.swarm_network") || !strings.Contains(renderedLegacy, "env: prod") {
		t.Fatalf("expected reserved labels stripped and non-reserved labels preserved, got:\n%s", renderedLegacy)
	}
}
