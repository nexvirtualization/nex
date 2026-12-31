// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestPermissionCatalogueIsValid(t *testing.T) {
	if len(permissions) == 0 {
		t.Fatal("permission catalogue is empty")
	}
	seen := map[string]bool{}
	for i, p := range permissions {
		if seen[p.ID] {
			t.Errorf("%s: duplicate catalogue entry", p.ID)
		}
		seen[p.ID] = true
		if p.Group == "" || p.Label == "" || p.Description == "" || len(p.Scopes) == 0 {
			t.Errorf("%s: incomplete entry %+v", p.ID, p)
		}
		for _, scope := range p.Scopes {
			if scope != "global" && scope != "site" && scope != "cluster" {
				t.Errorf("%s: unknown scope %q", p.ID, scope)
			}
		}
		for _, required := range p.Requires {
			j := slices.IndexFunc(permissions, func(q permission) bool { return q.ID == required })
			if j < 0 || j >= i {
				t.Errorf("%s requires %s, which is missing or listed later", p.ID, required)
				continue
			}
			if !slices.ContainsFunc(p.Scopes, func(s string) bool { return slices.Contains(permissions[j].Scopes, s) }) {
				t.Errorf("%s requires %s, which shares no scope level", p.ID, required)
			}
		}
		if found, ok := lookupPermission(p.ID); !ok || found.ID != p.ID {
			t.Errorf("lookupPermission(%s) = %v, %v", p.ID, found.ID, ok)
		}
	}
	for _, id := range []string{"controller.update", "controller.appliance"} {
		if p, _ := lookupPermission(id); !slices.Equal(p.Scopes, []string{"global"}) {
			t.Errorf("%s scopes = %v, want global only", id, p.Scopes)
		}
	}
	if _, ok := lookupPermission(fullAccessOnly); ok {
		t.Error("full_access must not be a grantable catalogue permission")
	}
}

func TestEveryRouteHasPermissionRule(t *testing.T) {
	route := regexp.MustCompile(`HandleFunc\("((?:GET|POST|PUT|PATCH|DELETE) /api/v1/[^"]+)"`)
	registered := map[string]bool{}
	for _, file := range []string{"controller.go", "operations_relay.go"} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range route.FindAllStringSubmatch(string(source), -1) {
			if !strings.Contains(match[1], " /api/v1/agent/") {
				registered[match[1]] = true
			}
		}
	}
	if len(registered) < 150 {
		t.Fatalf("parsed only %d routes; the route pattern no longer matches registration", len(registered))
	}
	known := func(id string) bool {
		_, ok := lookupPermission(id)
		return ok || id == fullAccessOnly
	}
	for pattern := range registered {
		if _, ok := routeRules[pattern]; !ok {
			t.Errorf("route %s has no permission rule", pattern)
		}
	}
	for pattern, rule := range routeRules {
		if !registered[pattern] {
			t.Errorf("rule %s names no registered route", pattern)
		}
		if rule.resolve == resolveNone {
			if rule.permission != "" || rule.operation != nil || len(rule.extra) > 0 {
				t.Errorf("%s: a route open to every account names no permission", pattern)
			}
			continue
		}
		for _, id := range append([]string{rule.permission}, rule.extra...) {
			if !known(id) {
				t.Errorf("%s: unknown permission %q", pattern, id)
			}
		}
		for _, id := range routePermissions(pattern) {
			if !known(id) {
				t.Errorf("%s: operation yields unknown permission %q", pattern, id)
			}
		}
	}
	for pattern := range routeOperations {
		if _, ok := routeRules[pattern]; !ok || routeRules[pattern].operation == nil {
			t.Errorf("operation %s is not attached to a rule", pattern)
		}
	}
}

func TestRouteOperationsChooseThePermission(t *testing.T) {
	for _, tc := range []struct {
		pattern, body, action, want string
		ok                          bool
	}{
		{"POST /api/v1/vms/{id}/power", `{"action":"reboot"}`, "", "vm.power", true},
		{"POST /api/v1/vms/{id}/power", `{"action":"force-stop"}`, "", "vm.power.force", true},
		{"POST /api/v1/vms/{id}/power", `{"action":"force-reboot"}`, "", "vm.power.force", true},
		{"POST /api/v1/vms/{id}/power", `{"action":"destroy"}`, "", "", false},
		{"POST /api/v1/vms/{id}/power", `{}`, "", "", false},
		{"POST /api/v1/vms/{id}/power", `not json`, "", "", false},
		{"POST /api/v1/vms/{id}/power", `{"action":"start","Action":"force-stop"}`, "", "", false},
		{"POST /api/v1/vms/{id}/power", `{"Action":"force-stop"}`, "", "vm.power.force", true},
		{"POST /api/v1/vms/{id}/power", `{"action":true}`, "", "", false},
		{"POST /api/v1/clusters/{id}/apps/{app_id}/files", `{"operation":"download"}`, "", "app.files.read", true},
		{"POST /api/v1/clusters/{id}/apps/{app_id}/files", `{"operation":"move"}`, "", "app.files.write", true},
		{"POST /api/v1/storage/{id}/files", `{"action":"inspect"}`, "", "storage.manage", true},
		{"POST /api/v1/storage/{id}/files", `{"action":"delete-volume"}`, "", "storage.delete", true},
		{"POST /api/v1/hosts/{id}/updates/{action}", "", "apply", "updates.apply", true},
		{"POST /api/v1/hosts/{id}/updates/{action}", "", "fetch", "updates.source", true},
		{"POST /api/v1/hosts/{id}/updates/{action}", "", "erase", "", false},
		{"POST /api/v1/clusters/{id}/updates/rollouts/{rollout_id}/control", `{"action":"abort"}`, "", "updates.apply", true},
		{"POST /api/v1/clusters/{id}/updates/rollouts/{rollout_id}/control", `{"action":"skip"}`, "", "", false},
		{"POST /api/v1/clusters/{id}/backup-protect", `{"protected":true}`, "", "backup.configure", true},
		{"POST /api/v1/clusters/{id}/backup-protect", `{"protected":false}`, "", "backup.delete", true},
		{"POST /api/v1/clusters/{id}/backup-protect", `{"protected":"true"}`, "", "", false},
		{"POST /api/v1/clusters/{id}/backup-protect", `{"protected":null}`, "", "", false},
	} {
		r := httptest.NewRequest("POST", "/", nil)
		r.SetPathValue("action", tc.action)
		got, ok := routeRules[tc.pattern].operation(r, []byte(tc.body))
		if got != tc.want || ok != tc.ok {
			t.Errorf("%s %s%s = %q, %v; want %q, %v", tc.pattern, tc.body, tc.action, got, ok, tc.want, tc.ok)
		}
	}
	if got := routePermissions("POST /api/v1/vms/{id}/power"); !slices.Equal(got, []string{"vm.power", "vm.power.force"}) {
		t.Errorf("power route permissions = %v", got)
	}
	if got := routePermissions("POST /api/v1/clusters/{id}/apps/{app_id}/backup"); !slices.Equal(got, []string{"backup.run", "app.read"}) {
		t.Errorf("app backup route permissions = %v", got)
	}
	if rule := routeRules["POST /api/v1/hosts/probe"]; rule.permission != "host.enroll" || rule.resolve != resolveAnyEntry {
		t.Errorf("host probe rule = %+v; a site-scoped host.enroll entry must be able to probe", rule)
	}
	if got := routePermissions("GET /api/v1/hosts/{id}/updates"); !slices.Equal(got, []string{"config.read"}) {
		t.Errorf("host update status permissions = %v", got)
	}
	if got := routePermissions("GET /api/v1/session"); len(got) != 0 {
		t.Errorf("session route permissions = %v", got)
	}
}

func TestPermissionCatalogueRoute(t *testing.T) {
	admin := newClient(t)
	viewer := scopedAccessClient(t, admin, "example-operator", false)
	var catalogue []permission
	read(t, viewer.call("GET", "/api/v1/permissions", nil, nil, 200), &catalogue)
	if len(catalogue) != len(permissions) || catalogue[0].ID != "inventory.read" {
		t.Fatalf("catalogue = %+v", catalogue)
	}
	if p := catalogue[slices.IndexFunc(catalogue, func(p permission) bool { return p.ID == "vm.power.force" })]; !p.Dangerous || !slices.Equal(p.Requires, []string{"vm.power"}) {
		t.Fatalf("vm.power.force = %+v", p)
	}
}

// Every client operation in the OpenAPI contract lists exactly the permissions its route rule can require.
func TestOpenAPIPermissionsMatchRules(t *testing.T) {
	raw, err := os.ReadFile("../../docs/api/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var api struct {
		Paths map[string]map[string]struct {
			Audience    string                `json:"x-audience"`
			Permissions []string              `json:"x-permissions"`
			Security    []map[string][]string `json:"security"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &api); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for path, methods := range api.Paths {
		for method, op := range methods {
			if op.Audience != "client" {
				continue
			}
			checked++
			pattern := strings.ToUpper(method) + " " + path
			want := routePermissions(pattern)
			got := slices.Clone(op.Permissions)
			slices.Sort(want)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("%s: x-permissions %v, route rules %v", pattern, got, want)
			}
			// Tokens work on every account route except consoles, log streams, login and logout.
			scheme := func(name string) bool {
				return slices.ContainsFunc(op.Security, func(s map[string][]string) bool { _, ok := s[name]; return ok })
			}
			bearer := scheme("BearerToken")
			refused := slices.Contains(streamRoutes, pattern) || slices.Contains(consoleTicketRoutes, pattern) || path == "/api/v1/session" && method != "get"
			if scheme("AdminSession") && bearer == refused {
				t.Errorf("%s: BearerToken security %v, tokens refused %v", pattern, bearer, refused)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no client operations parsed from the OpenAPI contract")
	}
}
