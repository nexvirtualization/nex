// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// serve sends one request through the real handler without asserting its status.
func serve(client *testClient, method, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, "https://nex.test"+path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(client.cookie)
	request.Header.Set("X-CSRF-Token", client.csrf)
	response := httptest.NewRecorder()
	client.c.Handler().ServeHTTP(response, request)
	return response
}

// stubbed serves one request through admin to a stub handler registered at pattern.
func stubbed(client *testClient, pattern, path, body string, handler func(http.ResponseWriter)) *httptest.ResponseRecorder {
	method, _, _ := strings.Cut(pattern, " ")
	mux := http.NewServeMux()
	mux.HandleFunc(pattern, client.c.admin(func(w http.ResponseWriter, r *http.Request, user, csrf string) { handler(w) }))
	request := httptest.NewRequest(method, "https://nex.test"+path, strings.NewReader(body))
	request.AddCookie(client.cookie)
	request.Header.Set("X-CSRF-Token", client.csrf)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	return response
}

// TestEveryAuthorizedReadHasView calls every read route as an account holding exactly the route's
// permission in scope: the handler may refuse for want of Core state, but the projection must not.
func TestEveryAuthorizedReadHasView(t *testing.T) {
	// No host answers in the fixture: relayed reads and stats would wait out their full budgets.
	oldBudget, oldWait := operationsRelayTimeout, statsAgentWait
	operationsRelayTimeout, statsAgentWait = 300*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { operationsRelayTimeout, statsAgentWait = oldBudget, oldWait })
	l := newEnforcementLab(t)
	reads := map[string]string{ // read-only POST routes and the body that selects the read
		"POST /api/v1/clusters/{id}/apps/describe":                                 `{}`,
		"POST /api/v1/clusters/{id}/apps/backup-point":                             `{}`,
		"POST /api/v1/clusters/{id}/apps/{app_id}/files":                           `{"operation":"list"}`,
		"POST /api/v1/clusters/{id}/members/{host_id}/evacuation/preview":          `{}`,
		"POST /api/v1/clusters/{id}/master/promote/preflight":                      `{}`,
		"POST /api/v1/clusters/{id}/recovery/preflight":                            `{}`,
		"POST /api/v1/vms/{id}/migrate-preview":                                    `{"target_host_id":"{host}"}`,
		"POST /api/v1/vms/{id}/cross-site/preflight":                               `{"destination_host_id":"{host}"}`,
		"POST /api/v1/storage/{id}/files":                                          `{"action":"list"}`,
		"POST /api/v1/storage/discover":                                            `{"cluster_id":"{cluster}"}`,
		"POST /api/v1/hosts/probe":                                                 `{}`,
		"POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/orphan-cleanups": `{}`,
	}
	operation := queryString(t, l.a, "SELECT operation_id FROM managed_resources WHERE id=?", l.vm)
	i := 0
	for pattern, rule := range routeRules {
		method, route, _ := strings.Cut(pattern, " ")
		body, read := reads[pattern]
		if (method != "GET" && !read) || rule.resolve == resolveNone || rule.permission == fullAccessOnly || strings.Contains(pattern, "{ticket}") || pattern == "GET /api/v1/events" {
			continue
		}
		p, _ := lookupPermission(rule.permission)
		scope := accessScope{ClusterID: l.cluster}
		if rule.resolve == resolveGlobal || !slices.Contains(p.Scopes, "cluster") {
			scope = accessScope{Global: true}
		}
		i++
		name := fmt.Sprintf("view-%d", i)
		path := strings.NewReplacer("{username}", name, "/api/v1/vms/{id}", "/api/v1/vms/{vm}", "/api/v1/hosts/{id}", "/api/v1/hosts/{host}",
			"/api/v1/storage/{id}", "/api/v1/storage/{storage}", "/api/v1/sites/{id}", "/api/v1/sites/{site}",
			"{id}", "{cluster}", "{host_id}", "{host}").Replace(route)
		path = l.place(path, false)
		for strings.Contains(path, "{") {
			start, end := strings.Index(path, "{"), strings.Index(path, "}")
			path = path[:start] + "x" + path[end+1:]
		}
		if rule.resolve == resolveBody && method == "GET" {
			path += "?cluster_id=" + l.cluster
		}
		holder := scopedAccessClient(t, l.a, name, false, accessEntry{Scope: scope, Permissions: withRequirements(append([]string{rule.permission}, rule.extra...)...)})
		response := serve(holder, method, path, l.place(body, false))
		if response.Code == 403 || response.Code == 404 && strings.Contains(response.Body.String(), "resource not found") {
			t.Errorf("%s: holder refused %d %s", pattern, response.Code, response.Body)
		}
		if strings.Contains(response.Body.String(), "the Controller could not prepare this response") {
			t.Errorf("%s: no view for an authorized read: %d %s", pattern, response.Code, response.Body)
		}
		if method != "GET" {
			continue
		}
		// The fixture lacks Core state for most reads, so a stub answers in the handler's shape with
		// one row in scope: the view must keep it rather than fail or fall back to an empty list.
		id := map[string]string{"GET /api/v1/sites": l.site, "GET /api/v1/clusters": l.cluster, "GET /api/v1/operations": operation}[pattern]
		var answer any = []any{map[string]any{"id": cmp.Or(id, "row"), "cluster_id": l.cluster, "host_id": l.host.HostID,
			"resource_id": l.vm, "action": "vm-power", "bond": map[string]any{"cluster_id": l.cluster}}}
		if strings.HasSuffix(pattern, "/hardware") || strings.HasSuffix(pattern, "/stats") || strings.HasSuffix(pattern, "/backup-runs") {
			answer = map[string]any{"host_id": l.host.HostID}
		}
		if pattern == "GET /api/v1/state" {
			answer = map[string]any{
				"sites": []any{map[string]any{"id": l.site}}, "clusters": []any{map[string]any{"id": l.cluster}},
				"hosts": []any{}, "vms": []any{}, "storage": []any{}, "networks": []any{}, "media": []any{}, "operations": []any{},
			}
		}
		response = stubbed(holder, pattern, path, "", func(w http.ResponseWriter) { write(w, 200, answer) })
		if body := strings.TrimSpace(response.Body.String()); response.Code != 200 || body == "[]" {
			t.Errorf("%s: stub answer not viewed: %d %s", pattern, response.Code, body)
		}
	}
}

// setInventory rewrites a host's stored inventory through edit.
func setInventory(t *testing.T, a *testClient, host string, edit func(*protocol.Inventory)) {
	t.Helper()
	var inventory protocol.Inventory
	if err := json.Unmarshal([]byte(queryString(t, a, "SELECT inventory FROM hosts WHERE id=?", host)), &inventory); err != nil {
		t.Fatal(err)
	}
	edit(&inventory)
	encoded, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, a, "UPDATE hosts SET inventory=? WHERE id=?", string(encoded), host)
}

// listed decodes a JSON list response into objects keyed by id.
func listed(t *testing.T, response *httptest.ResponseRecorder) map[string]map[string]any {
	t.Helper()
	var items []map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &items); err != nil {
		t.Fatalf("%v: %s", err, response.Body)
	}
	out := map[string]map[string]any{}
	for _, item := range items {
		out[accessString(item, "id")] = item
	}
	return out
}

// TestSummaryViewUnchanged: an inventory.read-only account keeps the summary allowlists, with no
// configuration fields added by the configuration view.
func TestSummaryViewUnchanged(t *testing.T) {
	lab, vm := accessVMFixture(t)
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	allowed := map[string]string{
		"vms":        "id cluster_id host_id name role protected state freshness operation_id status usage detected_os spec",
		"hosts":      "id cluster_id hostname revoked last_seen connection capabilities inventory",
		"storage":    "id cluster_id host_id name operation_id status kind tombstone vlan mtu size_bytes",
		"networks":   "id cluster_id host_id name operation_id status kind tombstone vlan mtu size_bytes",
		"operations": "id host_id kind request_id status created_at updated_at vm_id action error",
	}
	for endpoint, fields := range allowed {
		items := listed(t, viewer.call("GET", "/api/v1/"+endpoint, nil, nil, 200))
		if len(items) == 0 {
			t.Fatalf("%s: nothing listed", endpoint)
		}
		for _, item := range items {
			for key := range item {
				if !slices.Contains(strings.Fields(fields), key) {
					t.Errorf("%s: summary row has %q: %v", endpoint, key, item)
				}
			}
		}
	}
	spec, _ := listed(t, viewer.call("GET", "/api/v1/vms", nil, nil, 200))[vm.ID]["spec"].(map[string]any)
	for key := range spec {
		if !slices.Contains(strings.Fields("name description guest_os cpu memory boot autostart tags revision"), key) {
			t.Errorf("summary VM spec has %q", key)
		}
	}
}

// TestFullViewWithConfigRead: config.read on cluster A shows A's VMs in full; a VM in cluster B,
// covered by inventory.read alone, keeps the summary.
func TestFullViewWithConfigRead(t *testing.T) {
	lab, vm := accessVMFixture(t)
	site := queryString(t, lab.a, "SELECT site_id FROM clusters WHERE id=?", lab.cluster)
	other := lab.a.enroll(lab.a.token(site, ""), csr(t)).HostID
	otherCluster := lab.a.clusterOf(other)
	otherVM := vm
	otherVM.ID, otherVM.ClusterID, otherVM.HostID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd", otherCluster, other
	tx, err := lab.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = lab.a.c.saveResource(tx, "root", "", "other-vm", otherCluster, other, "other-vm", otherVM.ID, protocol.Command{OperationID: "other-vm-op", Kind: "vm-create", VM: &otherVM}, otherVM); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	reader := scopedAccessClient(t, lab.a, "reader", false,
		accessEntry{Scope: accessScope{ClusterID: lab.cluster}, Permissions: []string{"inventory.read", "config.read"}},
		viewerAt(accessScope{ClusterID: otherCluster}))
	vms := listed(t, reader.call("GET", "/api/v1/vms", nil, nil, 200))
	full, _ := vms[vm.ID]["spec"].(map[string]any)
	if full["disks"] == nil || full["nics"] == nil {
		t.Fatalf("config.read VM spec lacks disks or NICs: %v", vms[vm.ID])
	}
	summary, _ := vms[otherVM.ID]["spec"].(map[string]any)
	if summary == nil || summary["disks"] != nil || summary["nics"] != nil {
		t.Fatalf("inventory.read VM is not the summary: %v", vms[otherVM.ID])
	}
	hosts := listed(t, reader.call("GET", "/api/v1/hosts", nil, nil, 200))
	inventory, _ := hosts[lab.host.HostID]["inventory"].(map[string]any)
	if inventory["nics"] == nil {
		t.Fatalf("config.read host lacks its NICs: %v", hosts[lab.host.HostID])
	}
	if inventory, _ := hosts[other]["inventory"].(map[string]any); inventory["nics"] != nil {
		t.Fatalf("inventory.read host shows NICs: %v", hosts[other])
	}
	// The actor is audit information: config.read alone shows no actor in any embedded operation.
	operator := scopedAccessClient(t, lab.a, "operator", false, accessEntry{Scope: accessScope{ClusterID: lab.cluster}, Permissions: []string{"inventory.read", "config.read", "vm.power"}})
	body := operator.call("POST", "/api/v1/vms/"+vm.ID+"/power", map[string]string{"request_id": "view-start", "action": "start"}, nil, 202).Body.String()
	if !strings.Contains(body, `"operation"`) || strings.Contains(body, `"actor"`) {
		t.Fatalf("power response without audit.read: %s", body)
	}
	if body = operator.call("GET", "/api/v1/operations", nil, nil, 200).Body.String(); !strings.Contains(body, "view-start") || strings.Contains(body, `"actor"`) {
		t.Fatalf("operations without audit.read: %s", body)
	}
	auditor := scopedAccessClient(t, lab.a, "auditor", false, accessEntry{Scope: accessScope{ClusterID: lab.cluster}, Permissions: []string{"inventory.read", "config.read", "audit.read"}})
	if body = auditor.call("GET", "/api/v1/operations", nil, nil, 200).Body.String(); !strings.Contains(body, `"actor"`) {
		t.Fatalf("operations with audit.read lost the actor: %s", body)
	}
}

// TestScopedErrorsNeedConfigReadAtEveryPlace: a route naming two places shows real error text only
// with config.read at both, and the add-host conflict is masked for every account without full access.
func TestScopedErrorsNeedConfigReadAtEveryPlace(t *testing.T) {
	lab, vm := accessVMFixture(t)
	site := queryString(t, lab.a, "SELECT site_id FROM clusters WHERE id=?", lab.cluster)
	other := lab.a.enroll(lab.a.token(site, ""), csr(t)).HostID
	otherCluster := lab.a.clusterOf(other)
	migrator := []string{"inventory.read", "config.read", "vm.migrate"}
	both := scopedAccessClient(t, lab.a, "both", false, accessEntry{Scope: accessScope{ClusterID: lab.cluster}, Permissions: migrator},
		accessEntry{Scope: accessScope{ClusterID: otherCluster}, Permissions: migrator})
	one := scopedAccessClient(t, lab.a, "one", false, accessEntry{Scope: accessScope{ClusterID: lab.cluster}, Permissions: migrator},
		accessEntry{Scope: accessScope{ClusterID: otherCluster}, Permissions: []string{"inventory.read", "vm.migrate"}})
	path, body := "/api/v1/vms/"+vm.ID+"/migrate-preview", `{"target_host_id":"`+other+`"}`
	masked := "Request could not be completed"
	real := serve(both, "POST", path, body)
	if real.Code < 400 || strings.Contains(real.Body.String(), masked) {
		t.Fatalf("config.read at both places: %d %s", real.Code, real.Body)
	}
	if response := serve(one, "POST", path, body); response.Code != real.Code || !strings.Contains(response.Body.String(), masked) {
		t.Fatalf("config.read at one place: %d %s", response.Code, response.Body)
	}
	enroller := scopedAccessClient(t, lab.a, "enroller", false, accessEntry{Scope: accessScope{Global: true}, Permissions: []string{"inventory.read", "config.read", "host.enroll"}})
	response := stubbed(enroller, "POST /api/v1/sites/{id}/hosts", "/api/v1/sites/"+site+"/hosts", "{}", func(w http.ResponseWriter) {
		write(w, 409, map[string]string{"error": "already enrolled", "site_name": "site-b", "hostname": "lab-2"})
	})
	if response.Code != 409 || strings.Contains(response.Body.String(), "site-b") || !strings.Contains(response.Body.String(), masked) {
		t.Fatalf("add-host conflict: %d %s", response.Code, response.Body)
	}
}

// TestNonJSONResponsesStreamPastTheProjection: a file or log the route grants reaches the account
// whole, however large; JSON past the buffer limit still fails closed.
func TestNonJSONResponsesStreamPastTheProjection(t *testing.T) {
	lab, _ := accessVMFixture(t)
	defer func(limit int) { scopedResponseLimit = limit }(scopedResponseLimit)
	scopedResponseLimit = 1024
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	pattern, path := "GET /api/v1/hosts/{id}/hardware", "/api/v1/hosts/"+lab.host.HostID+"/hardware"
	file := strings.Repeat("x", 4096)
	response := stubbed(viewer, pattern, path, "", func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write([]byte(file[:2048]))
		w.Write([]byte(file[2048:]))
	})
	if response.Code != 200 || response.Body.String() != file || response.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("file response: %d %d bytes", response.Code, response.Body.Len())
	}
	response = stubbed(viewer, pattern, path, "", func(w http.ResponseWriter) { write(w, 200, map[string]string{"model": file}) })
	if response.Code != 500 {
		t.Fatalf("oversized JSON: %d", response.Code)
	}
}

// TestFullViewStripsSecretsAndForeignRefs: the configuration view drops credential references, the
// managed journal and IDs of resources in clusters the account does not cover.
func TestFullViewStripsSecretsAndForeignRefs(t *testing.T) {
	l := newEnforcementLab(t)
	raw := queryString(t, l.a, "SELECT command FROM managed_resources WHERE id=?", l.vm)
	var command protocol.Command
	if err := json.Unmarshal([]byte(raw), &command); err != nil || command.VM == nil {
		t.Fatalf("VM command unavailable: %v", err)
	}
	command.VM.Disks[0].StorageID = l.otherStorage
	encoded, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	execSQL(t, l.a, "UPDATE managed_resources SET command=? WHERE id=?", string(encoded), l.vm)
	setInventory(t, l.a, l.host.HostID, func(inventory *protocol.Inventory) {
		inventory.Managed = &protocol.ManagedState{
			BackupRepositoriesReported: true,
			BackupRepositories:         []protocol.BackupRepository{{ID: "repo-local", ClusterID: l.cluster, Name: "Backups", Kind: "nfs", CredentialRef: "fixture-credential-secret", MountPath: "/srv/fixture-mount"}},
		}
	})
	reader := scopedAccessClient(t, l.a, "reader", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: []string{"inventory.read", "config.read"}})
	vms := reader.call("GET", "/api/v1/vms", nil, nil, 200).Body.String()
	if strings.Contains(vms, l.otherStorage) || !strings.Contains(vms, `"disks"`) {
		t.Fatalf("VM view kept a foreign storage ID or lost its disks: %s", vms)
	}
	for _, endpoint := range []string{"hosts", "clusters/" + l.cluster + "/backup-repositories"} {
		body := reader.call("GET", "/api/v1/"+endpoint, nil, nil, 200).Body.String()
		for _, hidden := range []string{"fixture-credential-secret", "credential_ref", `"managed"`} {
			if strings.Contains(body, hidden) {
				t.Fatalf("%s leaked %s: %s", endpoint, hidden, body)
			}
		}
	}
	if body := reader.call("GET", "/api/v1/clusters/"+l.cluster+"/backup-repositories", nil, nil, 200).Body.String(); !strings.Contains(body, "fixture-mount") {
		t.Fatalf("configuration view lost the repository detail: %s", body)
	}
}

// TestAppReadView: app.read alone shows the cluster's applications.
func TestAppReadView(t *testing.T) {
	lab, _ := accessVMFixture(t)
	setInventory(t, lab.a, lab.host.HostID, func(inventory *protocol.Inventory) {
		inventory.Managed = &protocol.ManagedState{Apps: &protocol.AppsReport{
			Hosts:        []protocol.AppsHostStatus{{HostID: lab.host.HostID, Enabled: true}},
			Applications: []protocol.AppStatus{{Application: protocol.Application{ID: "app-web", Settings: protocol.AppSettings{Name: "web"}}, State: "running"}},
		}}
	})
	reader := scopedAccessClient(t, lab.a, "apps", false, accessEntry{Scope: accessScope{ClusterID: lab.cluster}, Permissions: withRequirements("app.read")})
	body := reader.call("GET", "/api/v1/clusters/"+lab.cluster+"/apps", nil, nil, 200).Body.String()
	if !strings.Contains(body, "app-web") {
		t.Fatalf("applications missing: %s", body)
	}
	for _, hidden := range secretFields {
		if strings.Contains(body, `"`+hidden+`"`) {
			t.Fatalf("applications view has %s: %s", hidden, body)
		}
	}
}

// TestAuditVisibility: actor and detail need audit.read; account events need full access.
func TestAuditVisibility(t *testing.T) {
	lab, vm := accessVMFixture(t)
	execSQL(t, lab.a, "INSERT INTO audit(actor,action,resource_id,created_at,detail) VALUES('example-operator','vm-power',?,?,'fixture-detail'),('example-operator','account.update',?,?,'')", vm.ID, stamp(), lab.cluster, stamp())
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	auditor := scopedAccessClient(t, lab.a, "auditor", false, accessEntry{Scope: accessScope{Global: true}, Permissions: []string{"inventory.read", "audit.read"}})
	body := viewer.call("GET", "/api/v1/audit", nil, nil, 200).Body.String()
	if !strings.Contains(body, "vm-power") || strings.Contains(body, "example-operator") || strings.Contains(body, "fixture-detail") {
		t.Fatalf("audit without audit.read: %s", body)
	}
	body = auditor.call("GET", "/api/v1/audit", nil, nil, 200).Body.String()
	if !strings.Contains(body, "example-operator") || !strings.Contains(body, "fixture-detail") || strings.Contains(body, "account.update") {
		t.Fatalf("audit with global audit.read: %s", body)
	}
	if body = lab.a.call("GET", "/api/v1/audit", nil, nil, 200).Body.String(); !strings.Contains(body, "account.update") {
		t.Fatalf("full access lost account events: %s", body)
	}
	// audit.read rows still lose references to places outside the account's entries.
	foreign := lab.a.enroll(lab.a.token(lab.a.site(), ""), csr(t)).HostID
	execSQL(t, lab.a, "INSERT INTO audit(actor,action,resource_id,created_at,detail) VALUES('example-operator','vm-migrate',?,?,?)", vm.ID, stamp(), foreign)
	scoped := scopedAccessClient(t, lab.a, "scoped-auditor", false, accessEntry{Scope: accessScope{ClusterID: lab.cluster}, Permissions: []string{"inventory.read", "audit.read"}})
	if body = scoped.call("GET", "/api/v1/audit", nil, nil, 200).Body.String(); !strings.Contains(body, "vm-migrate") || strings.Contains(body, foreign) {
		t.Fatalf("audit.read row kept a foreign reference: %s", body)
	}
}

// TestGlobalEntryCoversEmptySiteAndPendingHost: a global entry reaches a site with no clusters and a
// host outside its cluster's active membership; a cluster entry reaches neither.
func TestGlobalEntryCoversEmptySiteAndPendingHost(t *testing.T) {
	l := newEnforcementLab(t)
	empty := l.a.site()
	execSQL(t, l.a, "UPDATE clusters SET membership=? WHERE id=?", `{"cluster_id":"`+l.otherCluster+`","members":[{"host_id":"`+l.otherHost+`","status":"ejected"}]}`, l.otherCluster)
	global := scopedAccessClient(t, l.a, "global", false, viewerAt(accessScope{Global: true}))
	scoped := scopedAccessClient(t, l.a, "scoped", false, viewerAt(accessScope{ClusterID: l.otherCluster}))
	if sites := listed(t, global.call("GET", "/api/v1/sites", nil, nil, 200)); sites[empty] == nil {
		t.Fatalf("global entry misses the empty site: %v", sites)
	}
	if sites := listed(t, scoped.call("GET", "/api/v1/sites", nil, nil, 200)); sites[empty] != nil {
		t.Fatal("cluster entry reaches the empty site")
	}
	path := "/api/v1/hosts/" + l.otherHost + "/stats"
	if ok, response := authorized(t, global, "GET /api/v1/hosts/{id}/stats", path, ""); !ok {
		t.Fatalf("global entry refused the unassigned host: %d %s", response.Code, response.Body)
	}
	if ok, response := authorized(t, scoped, "GET /api/v1/hosts/{id}/stats", path, ""); ok || response.Code != 404 {
		t.Fatalf("cluster entry reached the unassigned host: %d", response.Code)
	}
}

// TestContentRoutesPassUnprojected: a route whose permission grants raw content passes its JSON
// whole and uncapped; its errors keep the masking rules.
func TestContentRoutesPassUnprojected(t *testing.T) {
	lab, _ := accessVMFixture(t)
	defer func(limit int) { scopedResponseLimit = limit }(scopedResponseLimit)
	scopedResponseLimit = 1024
	reader := scopedAccessClient(t, lab.a, "logs", false, accessEntry{Scope: accessScope{ClusterID: lab.cluster}, Permissions: withRequirements("app.read")})
	pattern, path := "GET /api/v1/clusters/{id}/apps/{app_id}/logs", "/api/v1/clusters/"+lab.cluster+"/apps/app-web/logs"
	logs := strings.Repeat("line\n", 1000)
	response := stubbed(reader, pattern, path, "", func(w http.ResponseWriter) { write(w, 200, map[string]string{"logs": logs, "token": "kept"}) })
	var got map[string]string
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &got) != nil || got["logs"] != logs || got["token"] != "kept" {
		t.Fatalf("content response: %d %d bytes", response.Code, response.Body.Len())
	}
	response = stubbed(reader, pattern, path, "", func(w http.ResponseWriter) { fail(w, 409, "fixture host error") })
	if response.Code != 409 || strings.Contains(response.Body.String(), "fixture host error") {
		t.Fatalf("content error without config.read: %d %s", response.Code, response.Body)
	}
}

// TestNonGETActionsGetActionView: PATCH and DELETE actions answer with an object, as POST actions do,
// so the reduced action view applies to them rather than failing after the action was queued.
func TestNonGETActionsGetActionView(t *testing.T) {
	l := newEnforcementLab(t)
	operator := scopedAccessClient(t, l.a, "example-operator", false, accessEntry{Scope: accessScope{SiteID: l.site},
		Permissions: withRequirements("vm.power", "vm.console", "snapshot.create", "backup.run", "media.manage")})
	for pattern, path := range map[string]string{
		"PATCH /api/v1/vms/{id}/snapshots/{snapshot_id}": "/api/v1/vms/" + l.vm + "/snapshots/snap-1",
		"DELETE /api/v1/media/{id}":                      "/api/v1/media/" + l.storage,
	} {
		response := stubbed(operator, pattern, path, "", func(w http.ResponseWriter) {
			write(w, 202, map[string]any{"vm_id": l.vm, "snapshot_id": "snap-1", "secret": "x", "operation": map[string]any{"id": "op-1", "status": "queued"}})
		})
		var out map[string]any
		if response.Code != 202 || json.Unmarshal(response.Body.Bytes(), &out) != nil || out["snapshot_id"] != "snap-1" || out["operation"] == nil || out["secret"] != nil {
			t.Errorf("%s: %d %s", pattern, response.Code, response.Body)
		}
	}
}

// TestStateSummaryScopeAndMaskingParity verifies GET /api/v1/state returns empty lists for an
// account with no scope access, drops out-of-scope resources from other clusters/sites, and masks
// fields identically to the individual list routes.
func TestStateSummaryScopeAndMaskingParity(t *testing.T) {
	l := newEnforcementLab(t)
	noScope := scopedAccessClient(t, l.a, "state-noscope", false)
	var emptyState map[string][]map[string]any
	read(t, noScope.call("GET", "/api/v1/state?operations_limit=50", nil, nil, http.StatusOK), &emptyState)
	for _, key := range []string{"sites", "clusters", "hosts", "vms", "storage", "networks", "media", "operations"} {
		if len(emptyState[key]) != 0 {
			t.Fatalf("unscoped account saw %d %s in /state: %+v", len(emptyState[key]), key, emptyState[key])
		}
	}

	viewer := scopedAccessClient(t, l.a, "state-viewer", false, viewerAt(accessScope{ClusterID: l.cluster}))
	var state map[string][]map[string]any
	read(t, viewer.call("GET", "/api/v1/state?operations_limit=50", nil, nil, http.StatusOK), &state)

	if len(state["clusters"]) != 1 || accessString(state["clusters"][0], "id") != l.cluster {
		t.Fatalf("state leaked foreign clusters: %+v", state["clusters"])
	}
	for _, h := range state["hosts"] {
		if accessString(h, "id") == l.otherHost || accessString(h, "cluster_id") != l.cluster {
			t.Fatalf("state leaked foreign host: %+v", h)
		}
	}
	for _, vm := range state["vms"] {
		if accessString(vm, "cluster_id") != l.cluster {
			t.Fatalf("state leaked foreign VM: %+v", vm)
		}
	}
	for _, op := range state["operations"] {
		if accessString(op, "host_id") == l.otherHost {
			t.Fatalf("state leaked foreign operation: %+v", op)
		}
		if _, hasActor := op["actor"]; hasActor {
			t.Fatalf("state leaked actor without audit.read: %+v", op)
		}
	}
}
