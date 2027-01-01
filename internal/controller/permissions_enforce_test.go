// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// enforcementLab is a managed lab (cluster A) plus a second site with cluster B and its host,
// VM and storage, so a route can be called on a covered and an uncovered place.
type enforcementLab struct {
	*managedLab
	vm, site                                                  string
	otherSite, otherCluster, otherHost, otherVM, otherStorage string
}

func newEnforcementLab(t *testing.T) *enforcementLab {
	t.Helper()
	lab, vm := accessVMFixture(t)
	l := &enforcementLab{managedLab: lab, vm: vm.ID, otherVM: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", otherStorage: "other-storage"}
	if err := lab.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", lab.cluster).Scan(&l.site); err != nil {
		t.Fatal(err)
	}
	l.otherSite = lab.a.site()
	l.otherHost = lab.a.enroll(lab.a.token(l.otherSite, ""), csr(t)).HostID
	l.otherCluster = lab.a.clusterOf(l.otherHost)
	execSQL(t, lab.a, "INSERT INTO appliances VALUES(?,?,?,?,?)", l.otherVM, l.otherCluster, l.otherHost, "other-guest", "other-guest-request")
	execSQL(t, lab.a, "INSERT INTO operations(id,host_id,kind,request_id,status,created_at,updated_at,actor) VALUES('other-storage-op',?,'storage-register','other-storage-request','succeeded','','','root')", l.otherHost)
	execSQL(t, lab.a, "INSERT INTO managed_resources VALUES(?,'storage-register',?,?,'Other','other-storage-resource','{}','{}','other-storage-op')", l.otherStorage, l.otherCluster, l.otherHost)
	return l
}

// place fills {vm} {cluster} {host} {storage} {site} with cluster A's values, or cluster B's when other.
func (l *enforcementLab) place(text string, other bool) string {
	values := []string{"{vm}", l.vm, "{cluster}", l.cluster, "{host}", l.host.HostID, "{storage}", l.storage, "{site}", l.site}
	if other {
		values = []string{"{vm}", l.otherVM, "{cluster}", l.otherCluster, "{host}", l.otherHost, "{storage}", l.otherStorage, "{site}", l.otherSite}
	}
	return strings.NewReplacer(values...).Replace(text)
}

// withRequirements returns ids with everything they require, plus inventory.read.
func withRequirements(ids ...string) []string {
	out := []string{"inventory.read"}
	var add func(string)
	add = func(id string) {
		if slices.Contains(out, id) {
			return
		}
		p, _ := lookupPermission(id)
		for _, required := range p.Requires {
			add(required)
		}
		out = append(out, id)
	}
	for _, id := range ids {
		add(id)
	}
	return out
}

// authorized serves one request through admin with a stub handler registered at pattern and
// reports whether authorization let it reach the handler.
func authorized(t *testing.T, client *testClient, pattern, path, body string) (bool, *httptest.ResponseRecorder) {
	t.Helper()
	method, _, _ := strings.Cut(pattern, " ")
	reached := false
	mux := http.NewServeMux()
	mux.HandleFunc(pattern, client.c.admin(func(w http.ResponseWriter, r *http.Request, user, csrf string) {
		reached = true
		write(w, 200, []any{})
	}))
	request := httptest.NewRequest(method, "https://nex.test"+path, strings.NewReader(body))
	request.AddCookie(client.cookie)
	request.Header.Set("X-CSRF-Token", client.csrf)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	return reached, response
}

func TestPermissionEnforcement(t *testing.T) {
	l := newEnforcementLab(t)
	rows := []struct{ permission, pattern, path, body string }{
		{"inventory.read", "GET /api/v1/vms/{id}/stats", "/api/v1/vms/{vm}/stats", ""},
		{"inventory.read", backupCapacityRoute, "/api/v1/vms/{vm}/backup-capacity", ""},
		{"config.read", "GET /api/v1/clusters/{id}/ha", "/api/v1/clusters/{cluster}/ha", ""},
		{"vm.power", "POST /api/v1/vms/{id}/power", "/api/v1/vms/{vm}/power", `{"action":"start"}`},
		{"vm.power.force", "POST /api/v1/vms/{id}/power", "/api/v1/vms/{vm}/power", `{"action":"force-stop"}`},
		{"vm.console", "POST /api/v1/vms/{id}/console", "/api/v1/vms/{vm}/console", `{}`},
		{"vm.media", "POST /api/v1/vms/{id}/media", "/api/v1/vms/{vm}/media", `{}`},
		{"vm.create", "POST /api/v1/vms", "/api/v1/vms", `{"cluster_id":"{cluster}"}`},
		{"vm.edit", "PUT /api/v1/vms/{id}", "/api/v1/vms/{vm}", `{}`},
		{"vm.clone", "POST /api/v1/vms/{id}/clone", "/api/v1/vms/{vm}/clone", `{}`},
		{"vm.migrate", "POST /api/v1/vms/{id}/migrate", "/api/v1/vms/{vm}/migrate", `{"target_host_id":"{host}"}`},
		{"vm.delete", "DELETE /api/v1/vms/{id}", "/api/v1/vms/{vm}", `{}`},
		{"snapshot.create", "POST /api/v1/vms/{id}/snapshots", "/api/v1/vms/{vm}/snapshots", `{}`},
		{"snapshot.revert", "POST /api/v1/vms/{id}/snapshots/{snapshot_id}/revert", "/api/v1/vms/{vm}/snapshots/point/revert", `{}`},
		{"snapshot.delete", "POST /api/v1/vms/{id}/snapshots/{snapshot_id}/delete", "/api/v1/vms/{vm}/snapshots/point/delete", `{}`},
		{"snapshot.delete", "POST /api/v1/vms/{id}/snapshots/delete", "/api/v1/vms/{vm}/snapshots/delete", `{}`},
		{"snapshot.policy", "POST /api/v1/clusters/{id}/snapshot-policies", "/api/v1/clusters/{cluster}/snapshot-policies", `{}`},
		{"backup.run", "POST /api/v1/vms/{id}/backup", "/api/v1/vms/{vm}/backup", `{"repository_id":"repository"}`},
		{"backup.cancel", "POST /api/v1/hosts/{id}/backup-runs/{operation_id}/cancel", "/api/v1/hosts/{host}/backup-runs/run-1/cancel", `{}`},
		{"inventory.read", "GET /api/v1/clusters/{id}/backup-workloads", "/api/v1/clusters/{cluster}/backup-workloads", ""},
		{"inventory.read", "GET /api/v1/clusters/{id}/backup-activity", "/api/v1/clusters/{cluster}/backup-activity", ""},
		{"backup.configure", "GET /api/v1/clusters/{id}/backup-catalog", "/api/v1/clusters/{cluster}/backup-catalog", ""},
		{"backup.configure", "POST /api/v1/clusters/{id}/backup-repositories", "/api/v1/clusters/{cluster}/backup-repositories", `{}`},
		{"backup.delete", "POST /api/v1/clusters/{id}/backup-repositories/{repo_id}/forget", "/api/v1/clusters/{cluster}/backup-repositories/repository/forget", `{}`},
		{"restore.new", "POST /api/v1/clusters/{id}/backup-restore", "/api/v1/clusters/{cluster}/backup-restore", `{}`},
		{"restore.overwrite", "POST /api/v1/clusters/{id}/backup-restore-replace", "/api/v1/clusters/{cluster}/backup-restore-replace", `{}`},
		{"app.read", "GET /api/v1/clusters/{id}/apps", "/api/v1/clusters/{cluster}/apps", ""},
		{"app.operate", "POST /api/v1/clusters/{id}/apps/{app_id}/power", "/api/v1/clusters/{cluster}/apps/app/power", `{}`},
		{"app.manage", "POST /api/v1/clusters/{id}/apps", "/api/v1/clusters/{cluster}/apps", `{}`},
		{"app.delete", "DELETE /api/v1/clusters/{id}/apps/{app_id}", "/api/v1/clusters/{cluster}/apps/app", `{}`},
		{"app.console", "POST /api/v1/clusters/{id}/apps/{app_id}/console", "/api/v1/clusters/{cluster}/apps/app/console", `{}`},
		{"app.files.read", "POST /api/v1/clusters/{id}/apps/{app_id}/files", "/api/v1/clusters/{cluster}/apps/app/files", `{"operation":"list"}`},
		{"app.files.write", "POST /api/v1/clusters/{id}/apps/{app_id}/files", "/api/v1/clusters/{cluster}/apps/app/files", `{"operation":"delete"}`},
		{"storage.manage", "POST /api/v1/storage/{id}/recheck", "/api/v1/storage/{storage}/recheck", `{}`},
		{"storage.delete", "POST /api/v1/storage/{id}/detach", "/api/v1/storage/{storage}/detach", `{}`},
		{"storage.erase", "POST /api/v1/storage/zfs/provision", "/api/v1/storage/zfs/provision", `{"cluster_id":"{cluster}"}`},
		{"storage.credentials", "GET /api/v1/storage/credentials", "/api/v1/storage/credentials?cluster_id={cluster}", ""},
		{"network.manage", "POST /api/v1/networks", "/api/v1/networks", `{"cluster_id":"{cluster}"}`},
		{"network.delete", "DELETE /api/v1/bonds/{id}", "/api/v1/bonds/bond", `{"cluster_id":"{cluster}"}`},
		{"media.manage", "POST /api/v1/media/download", "/api/v1/media/download", `{"storage_id":"{storage}"}`},
		{"host.maintenance", "POST /api/v1/clusters/{id}/members/{host_id}/maintenance", "/api/v1/clusters/{cluster}/members/{host}/maintenance", `{}`},
		{"host.power", "POST /api/v1/clusters/{id}/members/{host_id}/power", "/api/v1/clusters/{cluster}/members/{host}/power", `{}`},
		{"host.network", "POST /api/v1/hosts/{id}/network", "/api/v1/hosts/{host}/network", `{}`},
		{"host.console", "POST /api/v1/hosts/{id}/console", "/api/v1/hosts/{host}/console", `{}`},
		{"host.diagnostics", "POST /api/v1/hosts/{id}/diagnostics", "/api/v1/hosts/{host}/diagnostics", `{}`},
		{"host.enroll", "POST /api/v1/sites/{id}/hosts", "/api/v1/sites/{site}/hosts", `{}`},
		{"host.remove", "POST /api/v1/hosts/{id}/revoke", "/api/v1/hosts/{host}/revoke", `{}`},
		{"cluster.configure", "PUT /api/v1/clusters/{id}/name", "/api/v1/clusters/{cluster}/name", `{}`},
		{"tag.colour", "PUT /api/v1/clusters/{id}/tag-colours/{tag}", "/api/v1/clusters/{cluster}/tag-colours/arr", `{}`},
		{"cluster.membership", "POST /api/v1/clusters/{id}/members", "/api/v1/clusters/{cluster}/members", `{"host_id":"{host}"}`},
		{"cluster.recovery", "POST /api/v1/clusters/{id}/recovery/discover", "/api/v1/clusters/{cluster}/recovery/discover", `{}`},
		{"cluster.handover", "POST /api/v1/clusters/{id}/controller-handover", "/api/v1/clusters/{cluster}/controller-handover", `{}`},
		{"cluster.delete", "DELETE /api/v1/clusters/{id}", "/api/v1/clusters/{cluster}", `{}`},
		{"ha.approve", "POST /api/v1/clusters/{id}/ha/approvals/{approval_id}", "/api/v1/clusters/{cluster}/ha/approvals/approval", `{}`},
		{"updates.apply", "POST /api/v1/hosts/{id}/updates/{action}", "/api/v1/hosts/{host}/updates/check", `{}`},
		{"updates.source", "POST /api/v1/hosts/{id}/updates/{action}", "/api/v1/hosts/{host}/updates/settings", `{}`},
		{"site.manage", "DELETE /api/v1/sites/{id}", "/api/v1/sites/{site}", ""},
		{"controller.update", "GET /api/v1/controller/updates", "/api/v1/controller/updates", ""},
		{"controller.appliance", "POST /api/v1/appliances/adopt", "/api/v1/appliances/adopt", `{}`},
	}
	// No route is gated on these: audit.read chooses the audit projection and api.tokens guards own tokens.
	unrouted := []string{"audit.read", "api.tokens"}
	for _, p := range permissions {
		if !slices.Contains(unrouted, p.ID) && !slices.ContainsFunc(rows, func(row struct{ permission, pattern, path, body string }) bool { return row.permission == p.ID }) {
			t.Errorf("permission %s has no enforcement row", p.ID)
		}
	}
	for i, row := range rows {
		p, _ := lookupPermission(row.permission)
		scope := accessScope{ClusterID: l.cluster}
		switch {
		case !slices.Contains(p.Scopes, "cluster") && slices.Contains(p.Scopes, "site"):
			scope = accessScope{SiteID: l.site}
		case !slices.Contains(p.Scopes, "cluster"):
			scope = accessScope{Global: true}
		}
		lacking := []string{"inventory.read"}
		if row.permission == "inventory.read" {
			lacking = []string{"config.read"}
		}
		holder := scopedAccessClient(t, l.a, fmt.Sprintf("holder-%d", i), false, accessEntry{Scope: scope, Permissions: withRequirements(append([]string{row.permission}, routeRules[row.pattern].extra...)...)})
		without := scopedAccessClient(t, l.a, fmt.Sprintf("lacking-%d", i), false, accessEntry{Scope: scope, Permissions: lacking})
		path, body := l.place(row.path, false), l.place(row.body, false)
		if ok, response := authorized(t, holder, row.pattern, path, body); !ok && (response.Code == 403 || response.Code == 404) {
			t.Errorf("%s: holder refused %d %s", row.permission, response.Code, response.Body)
		}
		if ok, response := authorized(t, without, row.pattern, path, body); ok || response.Code != 403 {
			t.Errorf("%s: account without it got %d (reached %v)", row.permission, response.Code, ok)
		}
		if scope.Global {
			continue
		}
		if ok, response := authorized(t, holder, row.pattern, l.place(row.path, true), l.place(row.body, true)); ok || response.Code != 404 {
			t.Errorf("%s: uncovered place got %d (reached %v)", row.permission, response.Code, ok)
		}
	}
}

func TestPowerSubOperation(t *testing.T) {
	l := newEnforcementLab(t)
	operator := scopedAccessClient(t, l.a, "power", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("vm.power")})
	path := "/api/v1/vms/" + l.vm + "/power"
	operator.call("POST", path, map[string]string{"request_id": "power-start", "action": "start"}, nil, 202)
	operator.call("POST", path, map[string]string{"request_id": "power-force", "action": "force-stop"}, nil, 403)
	operator.call("POST", path, map[string]string{"request_id": "power-smuggle", "action": "start", "Action": "force-stop"}, nil, 403)
	operator.call("POST", path, map[string]string{"request_id": "power-unknown", "action": "explode"}, nil, 403)
}

func TestHostUpdateSourceSubOperation(t *testing.T) {
	l := newEnforcementLab(t)
	client := scopedAccessClient(t, l.a, "updater", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("updates.apply")})
	pattern := "POST /api/v1/hosts/{id}/updates/{action}"
	if ok, response := authorized(t, client, pattern, "/api/v1/hosts/"+l.host.HostID+"/updates/check", `{}`); !ok {
		t.Fatalf("check refused %d %s", response.Code, response.Body)
	}
	if ok, response := authorized(t, client, pattern, "/api/v1/hosts/"+l.host.HostID+"/updates/settings", `{}`); ok || response.Code != 403 {
		t.Fatalf("settings got %d (reached %v)", response.Code, ok)
	}
}

func TestAppFilesSubOperation(t *testing.T) {
	l := newEnforcementLab(t)
	client := scopedAccessClient(t, l.a, "files", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("app.files.read")})
	pattern, path := "POST /api/v1/clusters/{id}/apps/{app_id}/files", "/api/v1/clusters/"+l.cluster+"/apps/app/files"
	if ok, response := authorized(t, client, pattern, path, `{"operation":"list"}`); !ok {
		t.Fatalf("list refused %d %s", response.Code, response.Body)
	}
	for _, body := range []string{`{"operation":"delete"}`, `{"operation":"list","OPERATION":"delete"}`, `{}`} {
		if ok, response := authorized(t, client, pattern, path, body); ok || response.Code != 403 {
			t.Fatalf("%s got %d (reached %v)", body, response.Code, ok)
		}
	}
}

func TestBodyScopedCreateOutOfScope(t *testing.T) {
	l := newEnforcementLab(t)
	creator := scopedAccessClient(t, l.a, "creator", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("vm.create")})
	count := func() (n int) {
		if err := l.a.c.db.QueryRow("SELECT count(*) FROM operations").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	spec := vmSpec(l.otherCluster, l.otherHost, "out-of-scope", l.otherStorage, l.network, "")
	creator.call("POST", "/api/v1/vms", createVMRequest{RequestID: "out-of-scope", VMCreateSpec: spec}, nil, 404)
	// A second key differing only in case must not steer the handler to another cluster.
	creator.call("POST", "/api/v1/vms", fmt.Sprintf(`{"request_id":"smuggled","cluster_id":%q,"CLUSTER_ID":%q}`, l.cluster, l.otherCluster), nil, 404)
	if after := count(); after != before {
		t.Fatalf("operations %d -> %d after refused creates", before, after)
	}
	if ok, response := authorized(t, creator, "POST /api/v1/vms", "/api/v1/vms", `{"cluster_id":"`+l.cluster+`"}`); !ok {
		t.Fatalf("in-scope create refused %d %s", response.Code, response.Body)
	}
}

func TestDualScopeCrossSite(t *testing.T) {
	l := newEnforcementLab(t)
	migrate := withRequirements("vm.migrate")
	pattern, path := "POST /api/v1/vms/{id}/cross-site/migrate", "/api/v1/vms/"+l.vm+"/cross-site/migrate"
	body := `{"destination_host_id":"` + l.otherHost + `"}`
	source := scopedAccessClient(t, l.a, "source-only", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: migrate})
	readsTarget := scopedAccessClient(t, l.a, "reads-target", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: migrate}, viewerAt(accessScope{ClusterID: l.otherCluster}))
	both := scopedAccessClient(t, l.a, "both", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: migrate}, accessEntry{Scope: accessScope{SiteID: l.otherSite}, Permissions: migrate})
	if ok, response := authorized(t, source, pattern, path, body); ok || response.Code != 404 {
		t.Fatalf("source only got %d (reached %v)", response.Code, ok)
	}
	if ok, response := authorized(t, readsTarget, pattern, path, body); ok || response.Code != 403 {
		t.Fatalf("read-only target got %d (reached %v)", response.Code, ok)
	}
	if ok, response := authorized(t, both, pattern, path, body); !ok {
		t.Fatalf("both refused %d %s", response.Code, response.Body)
	}
	cancel := `{"source_cluster_id":"` + l.otherCluster + `"}`
	if ok, response := authorized(t, source, "POST /api/v1/vms/{id}/cross-site/cancel", "/api/v1/vms/"+l.vm+"/cross-site/cancel", cancel); ok || response.Code != 404 {
		t.Fatalf("cancel with an uncovered source got %d (reached %v)", response.Code, ok)
	}
	if ok, response := authorized(t, both, "POST /api/v1/vms/{id}/cross-site/cancel", "/api/v1/vms/"+l.vm+"/cross-site/cancel", cancel); !ok {
		t.Fatalf("cancel on both refused %d %s", response.Code, response.Body)
	}
}

func TestGlobalOnlyNeedsGlobalEntry(t *testing.T) {
	l := newEnforcementLab(t)
	l.a.call("POST", "/api/v1/accounts", accountRequest{Username: "site-updater", Password: "long-enough-password", Access: []accessEntry{{Scope: accessScope{SiteID: l.site}, Permissions: []string{"controller.update"}}}}, nil, 400)
	pattern, path := "GET /api/v1/controller/updates", "/api/v1/controller/updates"
	// Stored grants that bypass validation still count only from a global entry.
	site := scopedAccessClient(t, l.a, "raw-site", false, accessEntry{Scope: accessScope{SiteID: l.site}, Permissions: []string{"inventory.read", "controller.update"}})
	if ok, response := authorized(t, site, pattern, path, ""); ok || response.Code != 403 {
		t.Fatalf("site entry got %d (reached %v)", response.Code, ok)
	}
	global := scopedAccessClient(t, l.a, "global-updater", false, accessEntry{Scope: accessScope{Global: true}, Permissions: []string{"inventory.read", "controller.update"}})
	if ok, response := authorized(t, global, pattern, path, ""); !ok {
		t.Fatalf("global entry refused %d %s", response.Code, response.Body)
	}
}

func TestProtectedControllerVMNeedsAppliance(t *testing.T) {
	l := newEnforcementLab(t)
	protected := "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	execSQL(t, l.a, "INSERT INTO appliances VALUES(?,?,?,?,?)", protected, l.cluster, l.host.HostID, "controller", "protected-controller")
	pattern, path, body := "POST /api/v1/vms/{id}/power", "/api/v1/vms/"+protected+"/power", `{"action":"start"}`
	power := accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("vm.power")}
	alone := scopedAccessClient(t, l.a, "power-alone", false, power)
	if ok, response := authorized(t, alone, pattern, path, body); ok || response.Code != 403 {
		t.Fatalf("vm.power alone got %d (reached %v)", response.Code, ok)
	}
	appliance := scopedAccessClient(t, l.a, "power-appliance", false, power, accessEntry{Scope: accessScope{Global: true}, Permissions: []string{"inventory.read", "controller.appliance"}})
	if ok, response := authorized(t, appliance, pattern, path, body); !ok {
		t.Fatalf("vm.power with controller.appliance refused %d %s", response.Code, response.Body)
	}
}

func TestRequireAccessTxPermission(t *testing.T) {
	l := newEnforcementLab(t)
	scopedAccessClient(t, l.a, "snapshotter", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("snapshot.create")})
	response := httptest.NewRecorder()
	l.a.c.enqueueVMSnapshot(response, l.vm, "snapshotter", "", "revert-request", "revert-request", "snapshot-revert", nil, map[string]string{"request_id": "revert-request"})
	if response.Code != 403 {
		t.Fatalf("snapshot.create holder reverted: %d %s", response.Code, response.Body)
	}
}

func TestExtraPermissionInTheSameScope(t *testing.T) {
	l := newEnforcementLab(t)
	pattern, path := "POST /api/v1/clusters/{id}/apps/{app_id}/backup", "/api/v1/clusters/"+l.cluster+"/apps/app/backup"
	backup := scopedAccessClient(t, l.a, "backup-only", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("backup.run")})
	if ok, response := authorized(t, backup, pattern, path, `{}`); ok || response.Code != 403 {
		t.Fatalf("app backup without app.read got %d (reached %v)", response.Code, ok)
	}
	both := scopedAccessClient(t, l.a, "backup-apps", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("backup.run", "app.read")})
	if ok, response := authorized(t, both, pattern, path, `{}`); !ok {
		t.Fatalf("app backup with app.read refused %d %s", response.Code, response.Body)
	}
}

// TestSecondIDMustBeCovered: a route acting on a second host, cluster or VM taken from the path
// or body is refused unless that id's place is covered and allowed too, before the handler runs.
func TestSecondIDMustBeCovered(t *testing.T) {
	l := newEnforcementLab(t)
	// A cluster in cluster A's own site, which a cluster-A entry does not cover.
	sameSiteHost := l.a.enroll(l.a.token(l.site, ""), csr(t)).HostID
	sameSiteCluster := l.a.clusterOf(sameSiteHost)
	network := fmt.Sprintf(`{"cluster_id":%q}`, l.cluster)
	rows := []struct{ permission, pattern, path, body, inA, outside string }{
		{"cluster.membership", "POST /api/v1/clusters/{id}/members", "/api/v1/clusters/" + l.cluster + "/members", `{"host_id":"{host}"}`, l.host.HostID, sameSiteHost},
		{"cluster.membership", "POST /api/v1/clusters/{id}/master", "/api/v1/clusters/" + l.cluster + "/master", `{"host_id":"{host}"}`, l.host.HostID, sameSiteHost},
		{"cluster.membership", "POST /api/v1/clusters/{id}/master/cancel", "/api/v1/clusters/" + l.cluster + "/master/cancel", `{"host_id":"{host}"}`, l.host.HostID, sameSiteHost},
		{"cluster.membership", "DELETE /api/v1/clusters/{id}/members/{host_id}", "/api/v1/clusters/" + l.cluster + "/members/{host}", `{}`, l.host.HostID, sameSiteHost},
		{"host.maintenance", "POST /api/v1/clusters/{id}/members/{host_id}/maintenance", "/api/v1/clusters/" + l.cluster + "/members/{host}/maintenance", `{}`, l.host.HostID, sameSiteHost},
		{"host.maintenance", "POST /api/v1/clusters/{id}/members/{host_id}/evacuation", "/api/v1/clusters/" + l.cluster + "/members/{host}/evacuation", `{}`, l.host.HostID, sameSiteHost},
		{"host.maintenance", "POST /api/v1/clusters/{id}/members/{host_id}/evacuation/preview", "/api/v1/clusters/" + l.cluster + "/members/{host}/evacuation/preview", ``, l.host.HostID, sameSiteHost},
		{"vm.migrate", "POST /api/v1/vms/{id}/migrate", "/api/v1/vms/" + l.vm + "/migrate", `{"target_host_id":"{host}"}`, l.host.HostID, l.otherHost},
		{"vm.migrate", "POST /api/v1/vms/{id}/migrate-preview", "/api/v1/vms/" + l.vm + "/migrate-preview", `{"target_host_id":"{host}"}`, l.host.HostID, l.otherHost},
		{"network.manage", "PUT /api/v1/networks/{id}/host-uplinks/{host_id}", "/api/v1/networks/" + l.network + "/host-uplinks/{host}", network, l.host.HostID, sameSiteHost},
		{"network.manage", "PUT /api/v1/networks/{id}/host-transports/{host_id}", "/api/v1/networks/" + l.network + "/host-transports/{host}", network, l.host.HostID, sameSiteHost},
		{"network.manage", "PUT /api/v1/networks/{id}/host-uplinks/{host_id}", "/api/v1/networks/" + l.network + "/host-uplinks/" + l.host.HostID, fmt.Sprintf(`{"cluster_id":%q}`, sameSiteCluster), "", ""},
	}
	for i, row := range rows {
		entry := accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements(row.permission)}
		holder := scopedAccessClient(t, l.a, fmt.Sprintf("second-%d", i), false, entry)
		readsOutside := scopedAccessClient(t, l.a, fmt.Sprintf("second-read-%d", i), false, entry, viewerAt(accessScope{SiteID: l.site}), viewerAt(accessScope{SiteID: l.otherSite}))
		both := scopedAccessClient(t, l.a, fmt.Sprintf("second-both-%d", i), false, entry, accessEntry{Scope: accessScope{SiteID: l.site}, Permissions: withRequirements(row.permission)}, accessEntry{Scope: accessScope{SiteID: l.otherSite}, Permissions: withRequirements(row.permission)})
		replace := func(id string) (string, string) {
			return strings.ReplaceAll(row.path, "{host}", id), strings.ReplaceAll(row.body, "{host}", id)
		}
		outPath, outBody := replace(row.outside)
		if row.inA == "" { // the second id is the body cluster
			outPath, outBody = row.path, row.body
		} else {
			inPath, inBody := replace(row.inA)
			if ok, response := authorized(t, holder, row.pattern, inPath, inBody); !ok {
				t.Errorf("%s inside cluster A refused %d %s", row.pattern, response.Code, response.Body)
			}
		}
		if ok, response := authorized(t, holder, row.pattern, outPath, outBody); ok || response.Code != 404 {
			t.Errorf("%s with an uncovered second id got %d (reached %v)", row.pattern, response.Code, ok)
		}
		if ok, response := authorized(t, readsOutside, row.pattern, outPath, outBody); ok || response.Code != 403 {
			t.Errorf("%s with a read-only second place got %d (reached %v)", row.pattern, response.Code, ok)
		}
		if ok, response := authorized(t, both, row.pattern, outPath, outBody); !ok {
			t.Errorf("%s allowed at both places refused %d %s", row.pattern, response.Code, response.Body)
		}
	}
}

func TestJoinCandidatesListOnlyCoveredHosts(t *testing.T) {
	l := newEnforcementLab(t)
	sameSiteHost := l.a.enroll(l.a.token(l.site, ""), csr(t)).HostID
	candidates := func(user string) string {
		request := httptest.NewRequest("GET", "https://nex.test/api/v1/clusters/"+l.cluster+"/join-candidates", nil)
		request.SetPathValue("id", l.cluster)
		response := httptest.NewRecorder()
		l.a.c.clusterJoinCandidates(response, request, user, "")
		if response.Code != 200 {
			t.Fatalf("%s: %d %s", user, response.Code, response.Body)
		}
		return response.Body.String()
	}
	scopedAccessClient(t, l.a, "cluster-member", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("cluster.membership")})
	scopedAccessClient(t, l.a, "site-member", false, accessEntry{Scope: accessScope{SiteID: l.site}, Permissions: withRequirements("cluster.membership")})
	scopedAccessClient(t, l.a, "reads-site", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("cluster.membership")}, viewerAt(accessScope{SiteID: l.site}))
	for _, user := range []string{"cluster-member", "reads-site"} {
		if body := candidates(user); strings.Contains(body, sameSiteHost) {
			t.Fatalf("%s lists a host it may not join: %s", user, body)
		}
	}
	for _, user := range []string{"site-member", "root"} {
		if body := candidates(user); !strings.Contains(body, sameSiteHost) {
			t.Fatalf("%s does not list the covered same-site host: %s", user, body)
		}
	}
}

func TestManagedHostAnswersUnknownAndForeignAlike(t *testing.T) {
	l := newEnforcementLab(t)
	tx, err := l.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	unknown, foreign := l.a.c.managedHost(tx, l.cluster, "no-such-host"), l.a.c.managedHost(tx, l.cluster, l.otherHost)
	if unknown == nil || foreign == nil || unknown.Error() != foreign.Error() {
		t.Fatalf("unknown host %v, host of another cluster %v", unknown, foreign)
	}
}

// TestBodyNamedControllerVMNeedsAppliance: a restore over, a restore under the ID of, or a policy naming a
// protected Controller VM also needs controller.appliance, refused before anything is queued.
func TestBodyNamedControllerVMNeedsAppliance(t *testing.T) {
	l := newEnforcementLab(t)
	protected := "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	execSQL(t, l.a, "INSERT INTO appliances VALUES(?,?,?,?,?)", protected, l.cluster, l.host.HostID, "controller", "controller-request")
	permissions := withRequirements("restore.overwrite", "backup.configure", "snapshot.policy")
	operator := scopedAccessClient(t, l.a, "example-operator", false, accessEntry{Scope: accessScope{SiteID: l.site}, Permissions: permissions})
	appliance := scopedAccessClient(t, l.a, "example-appliance", false, accessEntry{Scope: accessScope{Global: true}, Permissions: withRequirements(append(permissions, "controller.appliance")...)})
	cluster := "/api/v1/clusters/" + l.cluster
	routes := map[string]string{
		cluster + "/backup-restore-replace":           `{"request_id":"restore-1","host_id":"{host}","repository_id":"repo","recovery_point_id":"point","original_vm_id":"{target}","storage_id":"{storage}","confirm_replace":true}`,
		cluster + "/backup-restore":                   `{"request_id":"restore-2","host_id":"{host}","repository_id":"repo","recovery_point_id":"point","new_vm_id":"{target}","new_vm_name":"copy","storage_id":"{storage}"}`,
		cluster + "/backup-policies":                  `{"request_id":"policy-1","name":"Nightly","repository_id":"repo","vm_ids":["{target}"]}`,
		cluster + "/backup-policies/policy-1/run-now": `{"request_id":"run-1","vm_id":"{target}"}`,
		cluster + "/snapshot-policies":                `{"request_id":"policy-2","name":"Hourly","vm_ids":["{target}"],"keep":3}`,
	}
	queued := func() string { return queryString(t, l.a, "SELECT count(*) FROM operations") }
	for path, body := range routes {
		for _, target := range []string{protected, l.vm} {
			for client, name := range map[*testClient]string{operator: "operator", appliance: "appliance"} {
				response := serve(client, "POST", path, strings.NewReplacer("{target}", target, "{host}", l.host.HostID, "{storage}", l.storage).Replace(body))
				refused := strings.Contains(response.Body.String(), "controller.appliance")
				if want := target == protected && client == operator; refused != want || want && response.Code != 403 {
					t.Errorf("%s %s naming %s: %d %s", name, path, target, response.Code, response.Body)
				}
			}
		}
	}
	for path, body := range routes {
		before := queued()
		serve(operator, "POST", path, strings.NewReplacer("{target}", protected, "{host}", l.host.HostID, "{storage}", l.storage).Replace(body))
		if queued() != before {
			t.Errorf("%s queued work for the protected Controller VM", path)
		}
	}
	update := `{"request_id":"policy-3","name":"Nightly","expected_revision":1,"vm_ids":["` + protected + `"]}`
	for _, path := range []string{cluster + "/backup-policies/policy-1", cluster + "/snapshot-policies/policy-2"} {
		if response := serve(operator, "PUT", path, update); response.Code != 403 || !strings.Contains(response.Body.String(), "controller.appliance") {
			t.Errorf("PUT %s: %d %s", path, response.Code, response.Body)
		}
	}
}

// HEAD is served by the GET handler; it must stay a read and never reach a registration write.
func TestHeadIsARead(t *testing.T) {
	l := newEnforcementLab(t)
	reader := scopedAccessClient(t, l.a, "reader", false, viewerAt(accessScope{ClusterID: l.cluster}))
	var before, after int
	l.a.c.db.QueryRow("SELECT count(*) FROM operations").Scan(&before)
	for _, path := range []string{"/api/v1/storage", "/api/v1/networks", "/api/v1/media"} {
		reader.call("HEAD", path, map[string]string{"cluster_id": l.cluster, "host_id": l.host.HostID, "name": "smuggled"}, nil, 200)
	}
	l.a.c.db.QueryRow("SELECT count(*) FROM operations").Scan(&after)
	if after != before {
		t.Fatalf("HEAD requests queued %d operations", after-before)
	}
}

// Initializing an iSCSI LUN while registering it erases the LUN, so it needs storage.erase.
func TestStorageInitializationNeedsErase(t *testing.T) {
	l := newEnforcementLab(t)
	scope := accessScope{ClusterID: l.cluster}
	manage := scopedAccessClient(t, l.a, "storage-manager", false, accessEntry{Scope: scope, Permissions: withRequirements("storage.manage")})
	erase := scopedAccessClient(t, l.a, "storage-eraser", false, accessEntry{Scope: scope, Permissions: withRequirements("storage.erase")})
	pattern, register := "POST /api/v1/storage", `{"cluster_id":"`+l.cluster+`"`
	for _, body := range []string{register + `}`, register + `,"initialization":null}`} {
		if ok, response := authorized(t, manage, pattern, "/api/v1/storage", body); !ok {
			t.Fatalf("%s refused %d %s", body, response.Code, response.Body)
		}
	}
	body := register + `,"initialization":{"expected_size_bytes":1}}`
	if ok, response := authorized(t, manage, pattern, "/api/v1/storage", body); ok || response.Code != 403 {
		t.Fatalf("%s got %d (reached %v)", body, response.Code, ok)
	}
	if ok, response := authorized(t, erase, pattern, "/api/v1/storage", body); !ok {
		t.Fatalf("%s refused for storage.erase %d %s", body, response.Code, response.Body)
	}
	// A field named twice, in any case, is refused whatever the account holds.
	for _, client := range []*testClient{manage, erase} {
		if ok, response := authorized(t, client, pattern, "/api/v1/storage", register+`,"initialization":null,"Initialization":{"expected_size_bytes":1}}`); ok || response.Code != 403 {
			t.Fatalf("a repeated initialization got %d (reached %v)", response.Code, ok)
		}
	}
}

// Deleting a site removes its clusters, so it needs cluster.delete there as well as site.manage.
func TestSiteDeleteNeedsClusterDelete(t *testing.T) {
	l := newEnforcementLab(t)
	scope := accessScope{SiteID: l.site}
	pattern, path := "DELETE /api/v1/sites/{id}", "/api/v1/sites/"+l.site
	sites := scopedAccessClient(t, l.a, "site-manager", false, accessEntry{Scope: scope, Permissions: withRequirements("site.manage")})
	if ok, response := authorized(t, sites, pattern, path, ""); ok || response.Code != 403 {
		t.Fatalf("site delete without cluster.delete got %d (reached %v)", response.Code, ok)
	}
	both := scopedAccessClient(t, l.a, "site-remover", false, accessEntry{Scope: scope, Permissions: withRequirements("site.manage", "cluster.delete")})
	if ok, response := authorized(t, both, pattern, path, ""); !ok {
		t.Fatalf("site delete with cluster.delete refused %d %s", response.Code, response.Body)
	}
}

// A global auditor sees events of resources that no longer exist; account events stay full-access only.
func TestGlobalAuditorSeesEventsOfRemovedResources(t *testing.T) {
	l := newEnforcementLab(t)
	execSQL(t, l.a, "INSERT INTO audit(actor,action,resource_id,created_at) VALUES('root','cluster.remove','removed-cluster','2026-11-19T00:00:00Z'),('root','account.update','someone','2026-11-19T00:00:00Z')")
	actions := func(client *testClient) (out []string) {
		var events []struct{ Action string }
		read(t, client.call("GET", "/api/v1/audit", nil, nil, 200), &events)
		for _, event := range events {
			out = append(out, event.Action)
		}
		return out
	}
	global := scopedAccessClient(t, l.a, "global-auditor", false, accessEntry{Scope: accessScope{Global: true}, Permissions: withRequirements("audit.read")})
	scoped := scopedAccessClient(t, l.a, "cluster-auditor", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("audit.read")})
	if got := actions(global); !slices.Contains(got, "cluster.remove") || slices.Contains(got, "account.update") {
		t.Fatalf("global auditor saw %v", got)
	}
	if got := actions(scoped); slices.Contains(got, "cluster.remove") || slices.Contains(got, "account.update") {
		t.Fatalf("cluster auditor saw %v", got)
	}
}

// An operation ID chosen by a client cannot take a cluster's place in the scope map, so naming
// another cluster's ID as a request_id reveals nothing of that cluster.
func TestOperationIDCannotTakeAClustersPlace(t *testing.T) {
	l := newEnforcementLab(t)
	execSQL(t, l.a, "INSERT INTO operations(id,host_id,kind,request_id,status,created_at,updated_at,actor) VALUES(?,?,'storage-register','collision-request','succeeded','','','root')", l.otherCluster, l.host.HostID)
	execSQL(t, l.a, "INSERT INTO managed_resources VALUES('collision-storage','storage-register',?,?,'Collision','collision-resource','{}','{}',?)", l.cluster, l.host.HostID, l.otherCluster)
	// The same for another cluster's Controller VM.
	execSQL(t, l.a, "INSERT INTO operations(id,host_id,kind,request_id,status,created_at,updated_at,actor) VALUES(?,?,'storage-register','collision-vm-request','succeeded','','','root')", l.otherVM, l.host.HostID)
	execSQL(t, l.a, "INSERT INTO managed_resources VALUES('collision-vm-storage','storage-register',?,?,'Collision VM','collision-vm-resource','{}','{}',?)", l.cluster, l.host.HostID, l.otherVM)
	viewer := scopedAccessClient(t, l.a, "collision-viewer", false, viewerAt(accessScope{ClusterID: l.cluster}))
	execSQL(t, l.a, "INSERT INTO audit(actor,action,resource_id,created_at) VALUES('root','vm-power',?,'2026-11-19T00:00:00Z')", l.otherVM)
	auditor := scopedAccessClient(t, l.a, "collision-auditor", false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements("audit.read")})
	if body := auditor.call("GET", "/api/v1/audit", nil, nil, 200).Body.String(); strings.Contains(body, l.otherVM) {
		t.Fatalf("an audit event of the other cluster's VM was shown: %s", body)
	}
	for _, path := range []string{"/api/v1/clusters", "/api/v1/hosts"} {
		if body := viewer.call("GET", path, nil, nil, 200).Body.String(); strings.Contains(body, l.otherCluster) || strings.Contains(body, l.otherHost) {
			t.Fatalf("%s revealed the other cluster: %s", path, body)
		}
	}
	// Nor can the task take that cluster's permissions: its view follows its host in cluster A.
	mixed := scopedAccessClient(t, l.a, "collision-mixed", false, viewerAt(accessScope{ClusterID: l.cluster}),
		accessEntry{Scope: accessScope{ClusterID: l.otherCluster}, Permissions: withRequirements("config.read", "audit.read")})
	var tasks []map[string]any
	read(t, mixed.call("GET", "/api/v1/operations", nil, nil, 200), &tasks)
	for _, task := range tasks {
		if task["id"] == l.otherCluster && task["actor"] != nil {
			t.Fatalf("the colliding task took the other cluster's view: %v", task)
		}
	}
}

// Recreating an application over the data kept at its removal overwrites that data.
func TestAppRecreateOverKeptDataNeedsOverwrite(t *testing.T) {
	l := newEnforcementLab(t)
	scope := accessScope{ClusterID: l.cluster}
	pattern, path := "POST /api/v1/clusters/{id}/app-restore-recreate", "/api/v1/clusters/"+l.cluster+"/app-restore-recreate"
	recreate := scopedAccessClient(t, l.a, "recreator", false, accessEntry{Scope: scope, Permissions: withRequirements("restore.new")})
	overwrite := scopedAccessClient(t, l.a, "overwriter", false, accessEntry{Scope: scope, Permissions: withRequirements("restore.overwrite")})
	for _, body := range []string{`{}`, `{"confirm_replace_data":false}`} {
		if ok, response := authorized(t, recreate, pattern, path, body); !ok {
			t.Fatalf("%s refused %d %s", body, response.Code, response.Body)
		}
	}
	body := `{"confirm_replace_data":true}`
	if ok, response := authorized(t, recreate, pattern, path, body); ok || response.Code != 403 {
		t.Fatalf("%s got %d (reached %v)", body, response.Code, ok)
	}
	if ok, response := authorized(t, overwrite, pattern, path, body); !ok {
		t.Fatalf("%s refused for restore.overwrite %d %s", body, response.Code, response.Body)
	}
	// The handler's bool keeps true past a later null, so a field named twice is refused outright.
	for _, repeated := range []string{`{"confirm_replace_data":true,"confirm_replace_data":null}`, `{"confirm_replace_data":false,"Confirm_Replace_Data":true}`} {
		for _, client := range []*testClient{recreate, overwrite} {
			if ok, response := authorized(t, client, pattern, path, repeated); ok || response.Code != 403 {
				t.Fatalf("%s got %d (reached %v)", repeated, response.Code, ok)
			}
		}
	}
}

// Replacing the Controller's own image needs Update Controller as well as Apply updates.
func TestControllerSwapNeedsControllerUpdate(t *testing.T) {
	l := newEnforcementLab(t)
	apply := withRequirements("updates.apply")
	updater := scopedAccessClient(t, l.a, "host-updater", false, accessEntry{Scope: accessScope{SiteID: l.otherSite}, Permissions: apply})
	both := scopedAccessClient(t, l.a, "controller-updater", false, accessEntry{Scope: accessScope{Global: true}, Permissions: withRequirements("updates.apply", "controller.update")})
	hostPattern, hostPath := "POST /api/v1/hosts/{id}/updates/{action}", "/api/v1/hosts/"+l.otherHost+"/updates/apply"
	if ok, response := authorized(t, updater, hostPattern, hostPath, `{}`); !ok {
		t.Fatalf("host apply refused %d %s", response.Code, response.Body)
	}
	// otherCluster runs a Controller VM (newEnforcementLab records otherVM as an appliance there).
	rollout, control := "POST /api/v1/clusters/{id}/updates/rollouts", "POST /api/v1/clusters/{id}/updates/rollouts/{rollout_id}/control"
	controlPath := "/api/v1/clusters/" + l.otherCluster + "/updates/rollouts/rollout/control"
	if ok, response := authorized(t, updater, control, controlPath, `{"action":"pause"}`); !ok {
		t.Fatalf("pause refused %d %s", response.Code, response.Body)
	}
	// Resuming retries a Controller swap that paused.
	for _, call := range [][3]string{{hostPattern, hostPath, `{"scope":"controller"}`}, {rollout, "/api/v1/clusters/" + l.otherCluster + "/updates/rollouts", `{}`}, {control, controlPath, `{"action":"resume"}`}} {
		if ok, response := authorized(t, updater, call[0], call[1], call[2]); ok || response.Code != 403 {
			t.Fatalf("%s %s without controller.update got %d (reached %v)", call[1], call[2], response.Code, ok)
		}
		if ok, response := authorized(t, both, call[0], call[1], call[2]); !ok {
			t.Fatalf("%s %s with controller.update refused %d %s", call[1], call[2], response.Code, response.Body)
		}
	}
}

// A snapshot policy can still name a VM that moved to another cluster; its summary strips that ID.
func TestSnapshotPolicySummaryStripsForeignVMs(t *testing.T) {
	l := newEnforcementLab(t)
	policies := fmt.Sprintf(`[{"id":"nightly","cluster_id":%q,"name":"Nightly","vm_ids":[%q,%q]}]`, l.cluster, l.vm, l.otherVM)
	execSQL(t, l.a, "UPDATE hosts SET inventory=json_set(coalesce(inventory,'{}'),'$.managed',json_object('snapshot_policies_reported',json('true'),'snapshot_policies',json(?))) WHERE id=?", policies, l.host.HostID)
	viewer := scopedAccessClient(t, l.a, "policy-viewer", false, viewerAt(accessScope{ClusterID: l.cluster}))
	body := viewer.call("GET", "/api/v1/clusters/"+l.cluster+"/snapshot-policies", nil, nil, 200).Body.String()
	if !strings.Contains(body, l.vm) || strings.Contains(body, l.otherVM) {
		t.Fatalf("policy summary: %s", body)
	}
}

// Settling an interrupted snapshot delete while importing VMs needs Revert snapshots as well.
func TestImportSettlementNeedsSnapshotRevert(t *testing.T) {
	l := newEnforcementLab(t)
	scope := accessScope{ClusterID: l.cluster}
	pattern, path := "POST /api/v1/storage/{id}/import-vms", "/api/v1/storage/"+l.storage+"/import-vms"
	manage := scopedAccessClient(t, l.a, "importer", false, accessEntry{Scope: scope, Permissions: withRequirements("storage.manage")})
	both := scopedAccessClient(t, l.a, "settler", false, accessEntry{Scope: scope, Permissions: withRequirements("storage.manage", "snapshot.revert")})
	if ok, response := authorized(t, manage, pattern, path, `{}`); !ok {
		t.Fatalf("plain import refused %d %s", response.Code, response.Body)
	}
	settle := `{"snapshot_settlements":{"` + l.vm + `":"pivoted"}}`
	if ok, response := authorized(t, manage, pattern, path, settle); ok || response.Code != 403 {
		t.Fatalf("settling without snapshot.revert got %d (reached %v)", response.Code, ok)
	}
	if ok, response := authorized(t, both, pattern, path, settle); !ok {
		t.Fatalf("settling with snapshot.revert refused %d %s", response.Code, response.Body)
	}
}

// Restore point counts, sizes and tests on the Backups page summaries need backup.configure, as the
// backup catalog does; config.read alone adds only error text and the repository.
func TestBackupSummariesHidePointsWithoutBackupConfigure(t *testing.T) {
	l := newEnforcementLab(t)
	answers := map[string]string{
		"/backup-workloads": `{"items":[{"kind":"vm","id":"vm-1","name":"web-01","policy":null,"repository_id":"repo-1","last_run":{"status":"failed","at":"2026-12-19T00:00:00Z","error":"write timed out"},"points":3,"tested":1,"restore_tested_at":"2026-12-18T00:00:00Z","size_bytes":4096}],"counts":{"never_tested":0},"cluster":{"workloads":1,"points":3}}`,
		"/backup-activity":  `{"slots":[{"total":1,"items":[{"workload":{"kind":"vm","id":"vm-1","name":"web-01"},"event":"full","at":"2026-12-19T00:00:00Z","size_bytes":4096,"tested":true,"restore_failed":true,"workload_tested":true}]}]}`,
	}
	scope := accessScope{ClusterID: l.cluster}
	for _, view := range []struct {
		name        string
		permissions []string
		hidden      []string
		shown       []string
	}{
		{"summary-reader", []string{"inventory.read"}, []string{"points", "tested", "size_bytes", "never_tested", "restore_tested_at", "restore_failed", "workload_tested", "error", "repository_id"}, nil},
		{"config-reader", withRequirements("config.read"), []string{"points", "tested", "size_bytes", "never_tested", "restore_tested_at", "restore_failed", "workload_tested"}, []string{"error", "repository_id"}},
		{"backup-configurer", withRequirements("backup.configure"), nil, []string{"points", "tested", "size_bytes", "never_tested", "restore_tested_at", "restore_failed", "workload_tested", "error", "repository_id"}},
	} {
		client := scopedAccessClient(t, l.a, view.name, false, accessEntry{Scope: scope, Permissions: view.permissions})
		for suffix, answer := range answers {
			pattern := "GET /api/v1/clusters/{id}" + suffix
			mux := http.NewServeMux()
			mux.HandleFunc(pattern, client.c.admin(func(w http.ResponseWriter, r *http.Request, user, csrf string) {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(answer))
			}))
			request := httptest.NewRequest("GET", "https://nex.test/api/v1/clusters/"+l.cluster+suffix, nil)
			request.AddCookie(client.cookie)
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != 200 || !strings.Contains(body, "web-01") {
				t.Fatalf("%s %s: %d %s", view.name, suffix, response.Code, body)
			}
			for _, field := range view.hidden {
				if strings.Contains(body, `"`+field+`"`) {
					t.Errorf("%s %s shows %s: %s", view.name, suffix, field, body)
				}
			}
			for _, field := range view.shown {
				if strings.Contains(answer, `"`+field+`"`) && !strings.Contains(body, `"`+field+`"`) {
					t.Errorf("%s %s hides %s: %s", view.name, suffix, field, body)
				}
			}
		}
		// Filtering by restore tests needs backup.configure too; with it the request passes the gate.
		request := httptest.NewRequest("GET", "https://nex.test/api/v1/clusters/"+l.cluster+"/backup-workloads?filter=never_tested", nil)
		request.AddCookie(client.cookie)
		response := httptest.NewRecorder()
		client.c.Handler().ServeHTTP(response, request)
		if refused := view.name != "backup-configurer"; (response.Code == 403) != refused {
			t.Errorf("%s filter=never_tested: %d %s", view.name, response.Code, response.Body)
		}
	}
}
