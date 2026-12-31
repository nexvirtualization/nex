// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The permission sets schema 2 operators and viewers migrate to.
var (
	operatorPermissions = []string{"inventory.read", "vm.power", "vm.console", "snapshot.create", "backup.run"}
	viewerPermissions   = []string{"inventory.read"}
)

func operatorAt(scope accessScope) accessEntry {
	return accessEntry{Scope: scope, Permissions: operatorPermissions}
}

func viewerAt(scope accessScope) accessEntry {
	return accessEntry{Scope: scope, Permissions: viewerPermissions}
}

func scopedAccessClient(t *testing.T, admin *testClient, name string, fullAccess bool, entries ...accessEntry) *testClient {
	t.Helper()
	credential, err := testAdminCredentials()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.c.db.Exec("INSERT INTO admins(username,salt,password) VALUES(?,?,?); INSERT INTO account_access(username,role,full_access) VALUES(?,'viewer',?)", name, credential.salt, credential.hash, name, fullAccess); err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		kind, id := entry.Scope.kind()
		for _, permission := range entry.Permissions {
			if _, err = admin.c.db.Exec("INSERT INTO account_grants(username,scope_kind,scope_id,permission) VALUES(?,?,?,?)", name, kind, id, permission); err != nil {
				t.Fatal(err)
			}
		}
	}
	token, csrf := random(), random()
	if _, err = admin.c.db.Exec("INSERT INTO sessions(token,username,csrf,expires,idle_expires) VALUES(?,?,?,?,?)", digest(token), name, csrf, time.Now().Add(time.Hour).Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	return &testClient{t: t, c: admin.c, cookie: &http.Cookie{Name: "__Host-nex_session", Value: token}, csrf: csrf}
}

func accessVMFixture(t *testing.T) (*managedLab, protocol.VMCreateSpec) {
	t.Helper()
	lab := newManagedLab(t)
	var created createdVM
	read(t, lab.create("access-create", lab.spec("scoped-guest"), 202), &created)
	commands := lab.report().Commands
	if len(commands) != 1 || commands[0].VM == nil {
		t.Fatal("VM was not queued")
	}
	vm := *commands[0].VM
	lab.reportState("running", &protocol.ManagedState{VMs: []protocol.VMCreateSpec{vm}}, protocol.Result{OperationID: commands[0].OperationID, Status: "succeeded"})
	return lab, vm
}

func TestAccessRoleMatrixAndDefaultDeny(t *testing.T) {
	lab, vm := accessVMFixture(t)
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	path := "/api/v1/vms/" + vm.ID
	for _, client := range []*testClient{viewer, operator} {
		for _, endpoint := range []string{"/api/v1/accounts", "/api/v1/storage/credentials?cluster_id=" + lab.cluster, "/api/v1/clusters/" + lab.cluster + "/recovery", "/api/v1/clusters/" + lab.cluster + "/backup-catalog", "/api/v1/clusters/" + lab.cluster + "/backup-repositories/repository/files"} {
			client.call("GET", endpoint, nil, nil, 403)
		}
		for _, endpoint := range []string{path + "/media", path + "/snapshots/point/revert", path + "/snapshots/point/delete", "/api/v1/hosts/" + lab.host.HostID + "/console", "/api/v1/clusters/" + lab.cluster + "/backup-restore", "/api/v1/hosts/" + lab.host.HostID + "/operations", "/api/v1/storage/" + lab.storage + "/files"} {
			client.call("POST", endpoint, map[string]any{}, nil, 403)
		}
		// A request naming no place in reach is not found rather than refused.
		client.call("GET", "/api/v1/storage/credentials", nil, nil, 404)
		client.call("POST", "/api/v1/enrollment-tokens", map[string]any{}, nil, 404)
		client.call("POST", path+"/cross-site/migrate", map[string]any{}, nil, 404)
		client.call("POST", path+"/migrate", map[string]any{}, nil, 404)
		client.call("POST", path+"/migrate", map[string]any{"target_host_id": lab.host.HostID}, nil, 403)
		client.call("PUT", path, map[string]any{}, nil, 403)
		client.call("DELETE", path, map[string]any{}, nil, 403)
	}
	for _, endpoint := range []string{path + "/power", path + "/console", path + "/snapshots", path + "/backup"} {
		viewer.call("POST", endpoint, map[string]any{}, nil, 403)
	}
	viewer.call("GET", path+"/console/unknown", nil, nil, 403)
	operator.call("POST", path+"/power", map[string]string{"request_id": "access-force", "action": "force-stop"}, nil, 403)
	operator.call("POST", path+"/power", map[string]string{"request_id": "access-start", "action": "start"}, nil, 202)
	operator.call("POST", path+"/power", map[string]string{"request_id": "access-start", "action": "start"}, nil, 200)
	operator.call("POST", path+"/power", map[string]string{"request_id": "access-start", "action": "reboot"}, nil, 409)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/future-operation", lab.a.c.admin(func(w http.ResponseWriter, r *http.Request, user, csrf string) {
		t.Error("unknown operation reached handler")
	}))
	request := httptest.NewRequest("GET", "https://nex.test/api/v1/future-operation", nil)
	request.AddCookie(operator.cookie)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != 403 {
		t.Fatalf("unknown operation status %d", response.Code)
	}
}

func TestAccessScopesFilterInventoryHistoryAndReferences(t *testing.T) {
	lab, vm := accessVMFixture(t)
	foreignSite := lab.a.site()
	foreign := lab.a.enroll(lab.a.token(foreignSite, ""), csr(t))
	foreignCluster := lab.a.clusterOf(foreign.HostID)
	foreignVM := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	lab.a.report(certificate(t, foreign.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "restricted-host", Managed: hostDefaults(foreign.HostID)}})
	if _, err := lab.a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", foreignVM, foreignCluster, foreign.HostID, "restricted-guest", "access-foreign"); err != nil {
		t.Fatal(err)
	}
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	for _, endpoint := range []string{"sites", "clusters", "hosts", "vms", "storage", "networks", "media", "operations", "audit"} {
		response := viewer.call("GET", "/api/v1/"+endpoint, nil, nil, 200)
		for _, hidden := range []string{foreignSite, foreignCluster, foreign.HostID, foreignVM, "restricted-host", "restricted-guest"} {
			if strings.Contains(response.Body.String(), hidden) {
				t.Fatalf("%s leaked %s", endpoint, hidden)
			}
		}
	}
	for _, endpoint := range []string{"/api/v1/vms/" + foreignVM + "/stats", "/api/v1/vms/" + foreignVM + "/snapshots", "/api/v1/hosts/" + foreign.HostID + "/stats", "/api/v1/clusters/" + foreignCluster + "/backup-runs", "/api/v1/clusters/" + foreignCluster + "/backup-repositories"} {
		viewer.call("GET", endpoint, nil, nil, 404)
	}
	for _, suffix := range []string{"power", "console", "snapshots", "backup"} {
		operator.call("POST", "/api/v1/vms/"+foreignVM+"/"+suffix, map[string]string{"request_id": "foreign-request", "action": "start", "repository_id": "foreign-repository"}, nil, 404)
	}
	tx, err := lab.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	foreignSpec := vm
	foreignSpec.ID = foreignVM
	foreignSpec.ClusterID = foreignCluster
	foreignSpec.HostID = foreign.HostID
	payload := createSnapshotRequest{RequestID: "foreign-snapshot"}
	_, err = lab.a.c.saveResource(tx, "root", "", payload.RequestID, foreignCluster, foreign.HostID, foreignVM, "snapshot:"+payload.RequestID, protocol.Command{OperationID: payload.RequestID, Kind: "snapshot-create", VM: &foreignSpec, Snapshot: &protocol.VMSnapshotRequest{}}, payload)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	operator.call("POST", "/api/v1/vms/"+vm.ID+"/snapshots", payload, nil, 409)
	operator.call("POST", "/api/v1/vms/"+vm.ID+"/backup", map[string]string{"request_id": "foreign-backup", "repository_id": "foreign-repository"}, nil, 503)
	var site string
	if err := lab.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", lab.cluster).Scan(&site); err != nil {
		t.Fatal(err)
	}
	siteViewer := scopedAccessClient(t, lab.a, "site-viewer", false, viewerAt(accessScope{SiteID: site}))
	var clusters []protocol.Cluster
	read(t, siteViewer.call("GET", "/api/v1/clusters", nil, nil, 200), &clusters)
	if len(clusters) != 1 || clusters[0].ID != lab.cluster {
		t.Fatalf("site scope: %#v", clusters)
	}
	sibling := lab.a.enroll(lab.a.token(site, ""), csr(t))
	read(t, siteViewer.call("GET", "/api/v1/clusters", nil, nil, 200), &clusters)
	if len(clusters) != 2 {
		t.Fatal("site grant did not include a newly enrolled cluster")
	}
	read(t, viewer.call("GET", "/api/v1/clusters", nil, nil, 200), &clusters)
	if len(clusters) != 1 || clusters[0].ID == lab.a.clusterOf(sibling.HostID) {
		t.Fatal("cluster grant disclosed a sibling cluster")
	}
	empty := scopedAccessClient(t, lab.a, "no-grants", false)
	for _, endpoint := range []string{"sites", "clusters", "hosts", "vms", "storage", "networks", "media", "operations", "audit"} {
		if body := strings.TrimSpace(empty.call("GET", "/api/v1/"+endpoint, nil, nil, 200).Body.String()); body != "[]" {
			t.Fatalf("ungranted %s: %s", endpoint, body)
		}
	}
}

func TestAccessNoCredentialOrCrossSiteJournalLeaks(t *testing.T) {
	lab, vm := accessVMFixture(t)
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	var raw string
	if err := lab.a.c.db.QueryRow("SELECT inventory FROM hosts WHERE id=?", lab.host.HostID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var inventory protocol.Inventory
	if err := json.Unmarshal([]byte(raw), &inventory); err != nil {
		t.Fatal(err)
	}
	inventory.Managed = &protocol.ManagedState{
		BackupRepositoriesReported: true,
		BackupRepositories:         []protocol.BackupRepository{{ID: "repo-local", ClusterID: lab.cluster, Name: "Backups", Kind: "nfs", CredentialRef: "fixture-credential-secret", MountPath: "/private/fixture-path"}},
	}
	inventory.Checks = []protocol.Check{{Name: "storage", Status: "failed", Error: "fixture-credential-secret"}}
	encoded, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lab.a.c.db.Exec("UPDATE hosts SET inventory=? WHERE id=?", string(encoded), lab.host.HostID); err != nil {
		t.Fatal(err)
	}
	if _, err := lab.a.c.db.Exec("UPDATE operations SET error='fixture-credential-secret' WHERE kind='vm-create'; INSERT INTO audit(actor,action,resource_id,created_at,detail) VALUES('administrator','vm-power',?,?,'fixture-credential-secret')", vm.ID, stamp()); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"hosts", "vms", "storage", "operations", "audit", "clusters/" + lab.cluster + "/backup-repositories"} {
		body := viewer.call("GET", "/api/v1/"+endpoint, nil, nil, 200).Body.String()
		for _, hidden := range []string{"fixture-credential-secret", "fixture-path", "credential_ref", "credential_receipt", "\"managed\"", "\"detail\"", "\"actor\"", "pending_migration", "cross_site"} {
			if strings.Contains(body, hidden) {
				t.Fatalf("%s leaked %s: %s", endpoint, hidden, body)
			}
		}
	}
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	operator.call("POST", "/api/v1/vms/"+vm.ID+"/backup", map[string]string{"request_id": "wrong-repository", "repository_id": "repo-other"}, nil, 404)
	operator.call("POST", "/api/v1/vms/"+vm.ID+"/backup", map[string]string{"request_id": "local-backup", "repository_id": "repo-local"}, nil, 202)
}

func TestAccessInventoryOmitsForeignReferences(t *testing.T) {
	lab, vm := accessVMFixture(t)
	foreign := lab.a.enroll(lab.a.token(lab.a.site(), ""), csr(t))
	var raw string
	if err := lab.a.c.db.QueryRow("SELECT command FROM managed_resources WHERE id=?", vm.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var command protocol.Command
	if err := json.Unmarshal([]byte(raw), &command); err != nil || command.VM == nil {
		t.Fatalf("VM command unavailable: %v", err)
	}
	command.VM.HostID = foreign.HostID
	command.VM.Disks[0].StorageID = "foreign-storage"
	command.VM.NICs[0].NetworkID = "foreign-network"
	command.OperationID = "foreign-operation"
	encoded, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lab.a.c.db.Exec("UPDATE managed_resources SET command=? WHERE id=?", string(encoded), vm.ID); err != nil {
		t.Fatal(err)
	}
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	body := viewer.call("GET", "/api/v1/vms", nil, nil, 200).Body.String()
	if !strings.Contains(body, vm.ID) {
		t.Fatal("authorized VM missing")
	}
	for _, hidden := range []string{foreign.HostID, "foreign-storage", "foreign-network", "foreign-operation"} {
		if strings.Contains(body, hidden) {
			t.Fatalf("VM inventory leaked reference %s: %s", hidden, body)
		}
	}
}

func TestAccessSnapshotCreationCSRFAndProtectedVM(t *testing.T) {
	lab, vm := accessVMFixture(t)
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	path := "/api/v1/vms/" + vm.ID + "/snapshots"
	(&testClient{t: t, c: lab.a.c, cookie: operator.cookie}).call("POST", path, map[string]string{"request_id": "snapshot-access"}, nil, 403)
	request := httptest.NewRequest("POST", "https://nex.test"+path, strings.NewReader(`{"request_id":"snapshot-access"}`))
	request.AddCookie(operator.cookie)
	request.Header.Set("X-CSRF-Token", operator.csrf)
	request.Header.Set("Origin", "https://evil.test")
	response := httptest.NewRecorder()
	lab.a.c.Handler().ServeHTTP(response, request)
	if response.Code != 403 {
		t.Fatal("cross-origin request accepted")
	}
	operator.call("POST", path, map[string]string{"request_id": "snapshot-access", "unexpected": "field"}, nil, 400)
	operator.call("POST", path, map[string]string{"request_id": "snapshot-access", "name": "Before maintenance"}, nil, 202)
	operator.call("POST", path, map[string]string{"request_id": "snapshot-access", "name": "Before maintenance"}, nil, 200)
	protected := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	if _, err := lab.a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", protected, lab.cluster, lab.host.HostID, "controller", "protected-controller"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"power", "console", "snapshots", "backup"} {
		operator.call("POST", "/api/v1/vms/"+protected+"/"+suffix, map[string]string{"request_id": "protected", "action": "start"}, nil, 403)
	}
}

func TestAccessAccountManagementLastAdminRevocationAndLogin(t *testing.T) {
	admin := newClient(t)
	(&testClient{t: t, c: admin.c, cookie: admin.cookie}).call("POST", "/api/v1/accounts", accountRequest{Username: "rejected", Password: "long-enough-password", FullAccess: true}, nil, 403)
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('lab','Lab')")
	access := []accessEntry{viewerAt(accessScope{SiteID: "lab"})}
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "viewer", Password: "viewer-password", Access: access}, nil, 201)
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "viewer", Password: "viewer-password", Access: access}, nil, 409)
	client := &testClient{t: t, c: admin.c}
	login := client.call("POST", "/api/v1/session", map[string]string{"username": "viewer", "password": "viewer-password"}, nil, 200)
	client.cookie = login.Result().Cookies()[0]
	var credentials map[string]string
	read(t, login, &credentials)
	client.csrf = credentials["csrf_token"]
	admin.call("PUT", "/api/v1/accounts/viewer", accountRequest{Access: access, Disabled: true}, nil, 200)
	client.call("GET", "/api/v1/session", nil, nil, 401)
	client.cookie = nil
	client.call("POST", "/api/v1/session", map[string]string{"username": "viewer", "password": "viewer-password"}, nil, 401)
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "second-admin", Password: "second-password", FullAccess: true}, nil, 201)
	admin.call("PUT", "/api/v1/accounts/root", accountRequest{Access: access}, nil, 200)
	admin.call("GET", "/api/v1/accounts", nil, nil, 401)
}

func TestLastFullAccessProtected(t *testing.T) {
	admin := newClient(t)
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('lab','Lab')")
	access := []accessEntry{viewerAt(accessScope{SiteID: "lab"})}
	// A disabled full-access account does not count as the one that must remain.
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "disabled-admin", Password: "long-enough-password", FullAccess: true, Disabled: true}, nil, 201)
	for name, body := range map[string]accountRequest{
		"demote":             {Access: access},
		"demote and disable": {Disabled: true},
		"disable":            {FullAccess: true, Disabled: true},
	} {
		admin.call("PUT", "/api/v1/accounts/root", body, nil, 409)
		if root, err := admin.c.accountAccess("root"); err != nil || !root.FullAccess || root.Disabled || len(root.Access) != 0 {
			t.Fatalf("%s changed the last full-access account: %#v %v", name, root, err)
		}
	}
	admin.call("DELETE", "/api/v1/accounts/root", nil, nil, 409)
}

func TestAccountWritesNeedFullAccess(t *testing.T) {
	admin := newClient(t)
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('lab','Lab')")
	every := accessEntry{Scope: accessScope{Global: true}}
	for _, p := range permissions {
		every.Permissions = append(every.Permissions, p.ID)
	}
	holder := scopedAccessClient(t, admin, "example-operator", false, every)
	holder.call("POST", "/api/v1/accounts", accountRequest{Username: "escalated", Password: "long-enough-password", FullAccess: true}, nil, 403)
	holder.call("PUT", "/api/v1/accounts/example-operator", accountRequest{FullAccess: true}, nil, 403)
	holder.call("DELETE", "/api/v1/accounts/root", nil, nil, 403)
	if access, err := admin.c.accountAccess("example-operator"); err != nil || access.FullAccess {
		t.Fatalf("account write without full access applied: %#v %v", access, err)
	}
}

func TestAccountValidation(t *testing.T) {
	admin := newClient(t)
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('lab','Lab'); INSERT INTO clusters(id,site_id,name) VALUES('lab-1','lab','Lab 1')")
	site := accessScope{SiteID: "lab"}
	tooMany := []accessEntry{}
	for i := range 257 {
		tooMany = append(tooMany, viewerAt(accessScope{ClusterID: fmt.Sprintf("cluster-%d", i)}))
	}
	for name, access := range map[string][]accessEntry{
		"unknown permission":                {{Scope: site, Permissions: []string{"inventory.read", "vm.teleport"}}},
		"full_access as a permission":       {{Scope: accessScope{Global: true}, Permissions: []string{"full_access"}}},
		"global-only in a site entry":       {{Scope: site, Permissions: []string{"inventory.read", "controller.update"}}},
		"missing requirement":               {{Scope: site, Permissions: []string{"inventory.read", "vm.power.force"}}},
		"duplicate scope":                   {viewerAt(site), operatorAt(site)},
		"257 entries":                       tooMany,
		"missing cluster":                   {viewerAt(accessScope{ClusterID: "missing"})},
		"missing site":                      {viewerAt(accessScope{SiteID: "missing"})},
		"no scope":                          {{Permissions: []string{"inventory.read"}}},
		"two scopes":                        {{Scope: accessScope{Global: true, SiteID: "lab"}, Permissions: []string{"inventory.read"}}},
		"site-only permission in a cluster": {{Scope: accessScope{ClusterID: "lab-1"}, Permissions: []string{"inventory.read", "host.enroll"}}},
	} {
		var failure struct{ Error string }
		read(t, admin.call("POST", "/api/v1/accounts", accountRequest{Username: "invalid", Password: "long-enough-password", Access: access}, nil, 400), &failure)
		if failure.Error == "" {
			t.Fatalf("%s: no error message", name)
		}
	}
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "invalid", Password: "long-enough-password", FullAccess: true, Access: []accessEntry{viewerAt(site)}}, nil, 400)
	if _, err := admin.c.accountAccess("invalid"); err != sql.ErrNoRows {
		t.Fatalf("an invalid account was stored: %v", err)
	}
	var created accountAccess
	read(t, admin.call("POST", "/api/v1/accounts", accountRequest{Username: "example-operator", Password: "long-enough-password", Access: []accessEntry{{Scope: site, Permissions: []string{"vm.power"}}}}, nil, 201), &created)
	want := []accessEntry{{Scope: site, Permissions: []string{"inventory.read", "vm.power"}}}
	if stored, err := admin.c.accountAccess("example-operator"); err != nil || !reflect.DeepEqual(stored.Access, want) || !reflect.DeepEqual(created.Access, want) {
		t.Fatalf("inventory.read not stored with the entry: %#v %#v %v", created.Access, stored.Access, err)
	}
	var global accountAccess
	read(t, admin.call("POST", "/api/v1/accounts", accountRequest{Username: "example-auditor", Password: "long-enough-password", Access: []accessEntry{{Scope: accessScope{Global: true}, Permissions: []string{"controller.update"}}}}, nil, 201), &global)
	if len(global.Access) != 1 || !global.Access[0].Scope.Global {
		t.Fatalf("global entry: %#v", global)
	}
}

func TestSessionShape(t *testing.T) {
	admin := newClient(t)
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('lab','Lab')")
	client := scopedAccessClient(t, admin, "example-operator", false, operatorAt(accessScope{SiteID: "lab"}))
	for _, c := range []*testClient{admin, client} {
		var session map[string]any
		read(t, c.call("GET", "/api/v1/session", nil, nil, 200), &session)
		for _, key := range []string{"username", "csrf_token", "credential", "full_access", "access"} {
			if _, ok := session[key]; !ok {
				t.Fatalf("session lacks %s: %v", key, session)
			}
		}
		for _, key := range []string{"role", "scopes", "capabilities"} {
			if _, ok := session[key]; ok {
				t.Fatalf("session still has %s: %v", key, session)
			}
		}
		if session["credential"] != "session" || session["csrf_token"] != c.csrf {
			t.Fatalf("session credential: %v", session)
		}
	}
	var session struct {
		FullAccess bool          `json:"full_access"`
		Access     []accessEntry `json:"access"`
	}
	read(t, client.call("GET", "/api/v1/session", nil, nil, 200), &session)
	if session.FullAccess || len(session.Access) != 1 || session.Access[0].Scope.SiteID != "lab" || len(session.Access[0].Permissions) != len(operatorPermissions) {
		t.Fatalf("scoped session: %#v", session)
	}
	read(t, admin.call("GET", "/api/v1/session", nil, nil, 200), &session)
	if !session.FullAccess || session.Access == nil || len(session.Access) != 0 {
		t.Fatalf("full-access session: %#v", session)
	}
}

// Create and password change enforce the account rules; short existing passwords still sign in.
func TestAccountCreateRules(t *testing.T) {
	admin := newClient(t)
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('lab','Lab')")
	access := []accessEntry{viewerAt(accessScope{SiteID: "lab"})}
	for name, body := range map[string]accountRequest{
		"one-character password": {Username: "short", Password: "a", Access: access},
		"eleven characters":      {Username: "short", Password: "elevenchars", Access: access},
		"space in username":      {Username: "has space", Password: "long-enough-password", Access: access},
		"punctuation":            {Username: "bad!", Password: "long-enough-password", Access: access},
	} {
		var failure struct{ Error string }
		read(t, admin.call("POST", "/api/v1/accounts", body, nil, 400), &failure)
		if failure.Error == "" {
			t.Fatalf("%s: no error message", name)
		}
	}
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "ok.user_1-a", Password: "twelve-chars", Access: access}, nil, 201)
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "admin2", Password: "twelve-chars", FullAccess: true}, nil, 201)
	admin.call("PUT", "/api/v1/accounts/ok.user_1-a", accountRequest{Access: access, Password: "short"}, nil, 400)
	admin.call("PUT", "/api/v1/accounts/ok.user_1-a", accountRequest{Access: access, Password: "another-long-one"}, nil, 200)
	admin.call("PUT", "/api/v1/accounts/ok.user_1-a", accountRequest{Access: access}, nil, 200)
	admin.call("PUT", "/api/v1/accounts/ok.user_1-a", accountRequest{Access: access, Disabled: true}, nil, 200)
}

func TestAccessConsoleIssueConsumeRecheckAndRevocation(t *testing.T) {
	lab, vm := accessVMFixture(t)
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	var ticket struct {
		Ticket    string
		Websocket string
	}
	read(t, operator.call("POST", "/api/v1/vms/"+vm.ID+"/console", map[string]any{}, nil, 201), &ticket)
	if ticket.Ticket == "" || ticket.Websocket == "" {
		t.Fatal("console ticket missing")
	}
	(&testClient{t: t, c: lab.a.c}).call("GET", ticket.Websocket, nil, nil, 401)
	operator.call("GET", ticket.Websocket, nil, nil, 403)
	lab.a.call("PUT", "/api/v1/accounts/operator", accountRequest{Access: []accessEntry{viewerAt(accessScope{ClusterID: lab.cluster})}}, nil, 200)
	operator.call("GET", ticket.Websocket, nil, nil, 401)
	lab.a.c.consoles.mu.Lock()
	pending := lab.a.c.consoles.sessions[ticket.Ticket]
	lab.a.c.consoles.mu.Unlock()
	if pending != nil {
		t.Fatal("revocation retained a ticket")
	}
	access, err := lab.a.c.accountAccess("operator")
	if err != nil || len(access.Access) != 1 || !slices.Equal(access.Access[0].Permissions, viewerPermissions) {
		t.Fatal("grant change not visible")
	}
	left, right := net.Pipe()
	defer right.Close()
	session := &consoleSession{user: "operator", vmID: vm.ID, hostID: lab.host.HostID, agent: make(chan net.Conn, 1), done: make(chan struct{}), tunnel: left, claimed: true, expires: time.Now().Add(time.Minute)}
	lab.a.c.consoles.mu.Lock()
	lab.a.c.consoles.sessions["active"] = session
	lab.a.c.consoles.mu.Unlock()
	lab.a.c.revokeAccountConsoles("operator")
	select {
	case <-session.done:
	default:
		t.Fatal("waiting console not cancelled")
	}
	if _, err := right.Write([]byte("input")); err == nil {
		t.Fatal("active tunnel survived revocation")
	}
}

func TestAccessPersistsRootAndScopesAcrossReopen(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	seedTestAdmin(t, directory)
	config := Config{DataDir: directory}
	controller, err := Open(config)
	if err != nil {
		t.Fatal(err)
	}
	root, err := controller.accountAccess("root")
	if err != nil || !root.FullAccess || root.Disabled {
		controller.Close()
		t.Fatalf("root lacks full access: %#v %v", root, err)
	}
	var schema int
	if err = controller.db.QueryRow("SELECT version FROM schema_version").Scan(&schema); err != nil || schema != 3 {
		controller.Close()
		t.Fatalf("schema version = %d, %v", schema, err)
	}
	credential, _ := testAdminCredentials()
	_, err = controller.db.Exec("INSERT INTO admins VALUES('viewer',?,?); INSERT INTO account_access(username,role) VALUES('viewer','viewer'); INSERT INTO sites VALUES('site-example','Example'); INSERT INTO account_grants VALUES('viewer','site','site-example','inventory.read')", credential.salt, credential.hash)
	if err != nil {
		controller.Close()
		t.Fatal(err)
	}
	if err = controller.Close(); err != nil {
		t.Fatal(err)
	}
	controller, err = Open(config)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	viewer, err := controller.accountAccess("viewer")
	if err != nil || viewer.FullAccess || !reflect.DeepEqual(viewer.Access, []accessEntry{viewerAt(accessScope{SiteID: "site-example"})}) {
		t.Fatalf("reopen lost access state: %#v %v", viewer, err)
	}
	var hash string
	if err = controller.db.QueryRow("SELECT password FROM admins WHERE username='root'").Scan(&hash); err != nil || hash != credential.hash {
		t.Fatal("upgrade replaced root credentials")
	}
}

func TestAccessSchemaReopenDoesNotPromoteMissingRoleMetadata(t *testing.T) {
	admin := newClient(t)
	viewer := scopedAccessClient(t, admin, "viewer", false)
	if _, err := admin.c.db.Exec("DELETE FROM account_access WHERE username='viewer'"); err != nil {
		t.Fatal(err)
	}
	viewer.call("GET", "/api/v1/session", nil, nil, 401)
	config := admin.c.cfg
	if err := admin.c.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(config)
	if err != nil {
		t.Fatal(err)
	}
	admin.c, viewer.c = reopened, reopened
	if _, err := reopened.accountAccess("viewer"); err != sql.ErrNoRows {
		t.Fatalf("missing role metadata was recreated: %v", err)
	}
	viewer.call("GET", "/api/v1/session", nil, nil, 401)
	(&testClient{t: t, c: reopened}).call("POST", "/api/v1/session", map[string]string{"username": "viewer", "password": "a-long-test-password"}, nil, 401)
	admin.call("GET", "/api/v1/accounts", nil, nil, 200)
}

func TestAccessTransactionRechecksCurrentSiteGrant(t *testing.T) {
	lab, _ := accessVMFixture(t)
	var site string
	if err := lab.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", lab.cluster).Scan(&site); err != nil {
		t.Fatal(err)
	}
	scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{SiteID: site}))
	otherSite := lab.a.site()
	if _, err := lab.a.c.db.Exec("UPDATE clusters SET site_id=? WHERE id=?", otherSite, lab.cluster); err != nil {
		t.Fatal(err)
	}
	tx, err := lab.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	response := httptest.NewRecorder()
	if lab.a.c.requireAccessTx(response, tx, "operator", lab.cluster, "vm.power") || response.Code != 403 {
		t.Fatal("old site grant survived a cluster move")
	}
}

func TestAccessSiteMoveRevokesExistingConsole(t *testing.T) {
	lab, vm := accessVMFixture(t)
	var site string
	if err := lab.a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", lab.cluster).Scan(&site); err != nil {
		t.Fatal(err)
	}
	scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{SiteID: site}))
	left, right := net.Pipe()
	defer right.Close()
	lab.a.c.consoles.mu.Lock()
	lab.a.c.consoles.sessions = map[string]*consoleSession{"site-console": {user: "operator", hostID: lab.host.HostID, vmID: vm.ID, tunnel: left, done: make(chan struct{}), agent: make(chan net.Conn, 1)}}
	lab.a.c.consoles.mu.Unlock()
	other := lab.a.site()
	lab.a.call("POST", "/api/v1/clusters/"+lab.cluster+"/site", map[string]string{"site_id": other}, nil, 200)
	if _, err := right.Write([]byte("input")); err == nil {
		t.Fatal("console retained access after losing the site's cluster")
	}
}

func TestAccessOperatorConsoleSingleUseAndLiveRevocation(t *testing.T) {
	lab, vm := accessVMFixture(t)
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	var ticket struct{ Ticket, Websocket string }
	read(t, operator.call("POST", "/api/v1/vms/"+vm.ID+"/console", map[string]any{}, nil, 201), &ticket)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/vms/{id}/console/{ticket}", lab.a.c.admin(lab.a.c.browserConsole))
	mux.HandleFunc("POST /tunnel/{token}", func(w http.ResponseWriter, r *http.Request) { lab.a.c.agentConsole(w, r, lab.host.HostID) })
	server := httptest.NewServer(mux)
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "http://")
	dial := func(request string) (net.Conn, *http.Response) {
		t.Helper()
		connection, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		connection.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = connection.Write([]byte(request)); err != nil {
			connection.Close()
			t.Fatal(err)
		}
		response, err := http.ReadResponse(bufio.NewReader(connection), nil)
		if err != nil {
			connection.Close()
			t.Fatal(err)
		}
		return connection, response
	}
	tunnel, agentResponse := dial("POST /tunnel/" + ticket.Ticket + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: Upgrade\r\nUpgrade: nex-console\r\nContent-Length: 0\r\n\r\n")
	defer tunnel.Close()
	if agentResponse.StatusCode != 101 {
		t.Fatalf("agent tunnel %d", agentResponse.StatusCode)
	}
	request := "GET " + ticket.Websocket + " HTTP/1.1\r\nHost: " + host + "\r\nOrigin: https://" + host + "\r\nCookie: " + operator.cookie.Name + "=" + operator.cookie.Value + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	browser, response := dial(request)
	defer browser.Close()
	if response.StatusCode != 101 {
		t.Fatalf("browser console %d", response.StatusCode)
	}
	replay, replayed := dial(request)
	replay.Close()
	if replayed.StatusCode != 409 {
		t.Fatalf("ticket reuse %d", replayed.StatusCode)
	}
	lab.a.call("PUT", "/api/v1/accounts/operator", accountRequest{Access: []accessEntry{viewerAt(accessScope{ClusterID: lab.cluster})}}, nil, 200)
	if _, err := tunnel.Read(make([]byte, 1)); err == nil {
		t.Fatal("revoked console still relays")
	}
	operator.call("GET", "/api/v1/session", nil, nil, 401)
}

func TestAccessLastFullAccessConcurrentDeletion(t *testing.T) {
	admin := newClient(t)
	first := scopedAccessClient(t, admin, "first-admin", true)
	second := scopedAccessClient(t, admin, "second-admin", true)
	first.call("DELETE", "/api/v1/accounts/root", nil, nil, 200)
	results := make(chan int, 2)
	for _, client := range []*testClient{first, second} {
		go func(client *testClient) {
			var name string
			if err := client.c.db.QueryRow("SELECT username FROM sessions WHERE token=?", digest(client.cookie.Value)).Scan(&name); err != nil {
				results <- 500
				return
			}
			request := httptest.NewRequest("DELETE", "https://nex.test/api/v1/accounts/"+name, nil)
			request.AddCookie(client.cookie)
			request.Header.Set("X-CSRF-Token", client.csrf)
			response := httptest.NewRecorder()
			client.c.Handler().ServeHTTP(response, request)
			results <- response.Code
		}(client)
	}
	statuses := map[int]int{}
	for range 2 {
		select {
		case status := <-results:
			statuses[status]++
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent account deletion deadlocked")
		}
	}
	if statuses[200] != 1 || statuses[409] != 1 {
		t.Fatalf("concurrent last-admin deletion: %#v", statuses)
	}
}

func TestAccessSlowScopedRequestCannotHoldRevocationLock(t *testing.T) {
	client := newClient(t)
	host := client.enroll(client.token(client.site(), ""), csr(t))
	certificate := certificate(t, host.CertificatePEM)
	now := time.Now().UTC()
	client.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: []string{protocol.OperationsCapability}, Inventory: &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30}}, certificate, 200)
	controllerConn, hostConn := net.Pipe()
	defer hostConn.Close()
	channel, _ := client.c.stats.open(host.HostID)
	client.c.stats.mu.Lock()
	channel.conn, channel.reader = controllerConn, bufio.NewReader(controllerConn)
	channel.idle = time.AfterFunc(time.Hour, func() {})
	channel.readyOnce.Do(func() { close(channel.ready) })
	client.c.stats.mu.Unlock()
	client.c.stats.done(host.HostID, channel)
	defer client.c.stats.close(host.HostID, channel)
	operator := scopedAccessClient(t, client, "operator", false)
	reached := make(chan struct{})
	hold := make(chan struct{})
	defer close(hold)
	go func() {
		if _, err := http.ReadRequest(bufio.NewReader(hostConn)); err != nil {
			return
		}
		close(reached)
		<-hold
	}()
	relayDone := make(chan int, 1)
	go func() {
		request := httptest.NewRequest("GET", "https://nex.test/api/v1/hosts/"+host.HostID+"/operations", nil)
		request.AddCookie(client.cookie)
		response := httptest.NewRecorder()
		client.c.Handler().ServeHTTP(response, request)
		relayDone <- response.Code
	}()
	select {
	case <-reached:
	case <-time.After(3 * time.Second):
		t.Fatal("operations relay did not reach Core")
	}
	revoked := make(chan int, 1)
	go func() {
		body := `{"access":[],"disabled":true}`
		request := httptest.NewRequest("PUT", "https://nex.test/api/v1/accounts/operator", strings.NewReader(body))
		request.AddCookie(client.cookie)
		request.Header.Set("X-CSRF-Token", client.csrf)
		response := httptest.NewRecorder()
		client.c.Handler().ServeHTTP(response, request)
		revoked <- response.Code
	}()
	select {
	case status := <-revoked:
		if status != 200 {
			t.Fatalf("revoke status %d", status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight operations relay blocked grant revocation")
	}
	loggedIn := make(chan int, 1)
	go func() {
		body := `{"username":"root","password":"a-long-test-password"}`
		request := httptest.NewRequest("POST", "https://nex.test/api/v1/session", strings.NewReader(body))
		response := httptest.NewRecorder()
		client.c.Handler().ServeHTTP(response, request)
		loggedIn <- response.Code
	}()
	select {
	case status := <-loggedIn:
		if status != 200 {
			t.Fatalf("login status %d", status)
		}
	// Login runs 600k PBKDF2 iterations, which a loaded race runner can take seconds over.
	case <-time.After(30 * time.Second):
		t.Fatal("in-flight operations relay starved session login")
	}
	operator.call("GET", "/api/v1/session", nil, nil, 401)
	hostConn.Close()
	select {
	case <-relayDone:
	case <-time.After(3 * time.Second):
		t.Fatal("operations relay did not finish after Core disconnect")
	}
}

func TestAccessTaskHistoryDoesNotFollowAReassignedHost(t *testing.T) {
	lab, vm := accessVMFixture(t)
	foreignSite := lab.a.site()
	foreign := lab.a.enroll(lab.a.token(foreignSite, ""), csr(t))
	foreignCluster := lab.a.clusterOf(foreign.HostID)
	tx, err := lab.a.c.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	_, err = lab.a.c.saveResource(tx, "root", "", "old-cluster-request", foreignCluster, lab.host.HostID, vm.ID, "old-cluster-row", protocol.Command{OperationID: "old-cluster-task", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: foreignCluster, HostID: lab.host.HostID, Action: "start"}}, map[string]string{"action": "start"})
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	response := viewer.call("GET", "/api/v1/operations", nil, nil, 200)
	if strings.Contains(response.Body.String(), "old-cluster-task") || strings.Contains(response.Body.String(), "old-cluster-request") {
		t.Fatal("historical foreign task followed a host into the authorized cluster")
	}
}

// The console loads the same reads for every role; a non-administrator gets them scoped to its grants, and
// everything the console keeps behind administration stays refused.
func TestAccessConsoleReadsAreScopedAndAdministrationStaysRefused(t *testing.T) {
	lab, vm := accessVMFixture(t)
	foreignSite := lab.a.site()
	foreign := lab.a.enroll(lab.a.token(foreignSite, ""), csr(t))
	lab.a.report(certificate(t, foreign.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "restricted-host", Managed: hostDefaults(foreign.HostID)}})
	cluster := "/api/v1/clusters/" + lab.cluster
	for role, entry := range map[string]accessEntry{"viewer": viewerAt(accessScope{ClusterID: lab.cluster}), "operator": operatorAt(accessScope{ClusterID: lab.cluster})} {
		client := scopedAccessClient(t, lab.a, "console-"+role, false, entry)
		var session struct {
			FullAccess bool          `json:"full_access"`
			Access     []accessEntry `json:"access"`
		}
		read(t, client.call("GET", "/api/v1/session", nil, nil, 200), &session)
		if session.FullAccess || len(session.Access) != 1 {
			t.Fatalf("%s session: %#v", role, session)
		}
		var vms []map[string]any
		read(t, client.call("GET", "/api/v1/vms", nil, nil, 200), &vms)
		if len(vms) != 1 || vms[0]["id"] != vm.ID {
			t.Fatalf("%s sees %v", role, vms)
		}
		for _, endpoint := range []string{"controller/version", "sites", "clusters", "hosts", "storage", "networks", "media", "operations", "audit"} {
			client.call("GET", "/api/v1/"+endpoint, nil, nil, 200)
		}
		if body := client.call("GET", "/api/v1/hosts", nil, nil, 200).Body.String(); strings.Contains(body, foreign.HostID) || strings.Contains(body, "restricted-host") {
			t.Fatalf("%s sees a host outside its grants: %s", role, body)
		}
		for _, endpoint := range []string{"/api/v1/accounts", "/api/v1/controller/updates", "/api/v1/hosts/" + lab.host.HostID + "/network", "/api/v1/hosts/" + lab.host.HostID + "/updates", cluster + "/members", cluster + "/ha", cluster + "/updates", cluster + "/backup-catalog", cluster + "/recovery"} {
			client.call("GET", endpoint, nil, nil, 403)
		}
		for _, endpoint := range []string{"/api/v1/sites", "/api/v1/accounts"} {
			client.call("POST", endpoint, map[string]any{"name": "x"}, nil, 403)
		}
		client.call("POST", "/api/v1/vms", map[string]any{"name": "x"}, nil, 404)
		if body := client.call("GET", "/api/v1/bonds", nil, nil, 200).Body.String(); body != "[]\n" && body != "[]" {
			t.Fatalf("%s reads bonds: %s", role, body)
		}
	}
}

func TestAccessOperationsListCarriesVMAndActionInScope(t *testing.T) {
	lab, vm := accessVMFixture(t)
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	operator.call("POST", "/api/v1/vms/"+vm.ID+"/power", map[string]string{"request_id": "access-ops-start", "action": "start"}, nil, 202)
	for _, client := range []*testClient{operator, viewer} {
		var operations []struct {
			Kind   string `json:"kind"`
			VMID   string `json:"vm_id"`
			Action string `json:"action"`
		}
		read(t, client.call("GET", "/api/v1/operations", nil, nil, 200), &operations)
		found := false
		for _, operation := range operations {
			if operation.Kind == "vm-power" {
				found = true
				if operation.VMID != vm.ID || operation.Action != "start" {
					t.Fatalf("scoped power task lost its VM or action: %+v", operation)
				}
			}
		}
		if !found {
			t.Fatal("scoped operations list has no power task")
		}
	}
}

// An account with no entries signs in and sees nothing; a password reset or re-enable keeps it that way.
func TestAccessAccountWithoutEntries(t *testing.T) {
	admin := newClient(t)
	execSQL(t, admin, "INSERT INTO sites(id,name) VALUES('lab','Lab')")
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "legacy", Password: "legacy-password", Access: []accessEntry{viewerAt(accessScope{SiteID: "lab"})}}, nil, 201)
	execSQL(t, admin, "DELETE FROM account_grants WHERE username='legacy'")
	admin.call("PUT", "/api/v1/accounts/legacy", accountRequest{Password: "new-legacy-password"}, nil, 200)
	admin.call("PUT", "/api/v1/accounts/legacy", accountRequest{Disabled: true}, nil, 200)
	admin.call("PUT", "/api/v1/accounts/legacy", accountRequest{}, nil, 200)
	admin.call("POST", "/api/v1/accounts", accountRequest{Username: "fresh", Password: "fresh-password"}, nil, 201)
	client := &testClient{t: t, c: admin.c}
	login := client.call("POST", "/api/v1/session", map[string]string{"username": "fresh", "password": "fresh-password"}, nil, 200)
	client.cookie = login.Result().Cookies()[0]
	if body := strings.TrimSpace(client.call("GET", "/api/v1/sites", nil, nil, 200).Body.String()); body != "[]" {
		t.Fatalf("account without entries sees %s", body)
	}
}
