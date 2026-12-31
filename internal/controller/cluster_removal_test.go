// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// removalTables are the tables a removal can reach, apart from the audit trail.
var removalTables = []string{"sites", "clusters", "hosts", "tokens", "certificates", "operations", "managed_resources", "appliances", "appliance_bootstraps", "host_capabilities", "health_states"}

func execSQL(t *testing.T, a *testClient, q string, args ...any) {
	t.Helper()
	if _, err := a.c.db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func queryString(t *testing.T, a *testClient, q string, args ...any) string {
	t.Helper()
	var s string
	if err := a.c.db.QueryRow(q, args...).Scan(&s); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return s
}

func tableCounts(t *testing.T, a *testClient) map[string]int {
	t.Helper()
	counts := map[string]int{}
	for _, table := range removalTables {
		var n int
		if err := a.c.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		counts[table] = n
	}
	return counts
}

// removalAudit lists the audit entries that removals write.
func removalAudit(t *testing.T, a *testClient) []protocol.Audit {
	t.Helper()
	var all, removals []protocol.Audit
	read(t, a.call("GET", "/api/v1/audit", nil, nil, 200), &all)
	for _, entry := range all {
		if entry.Action == "cluster.remove" || entry.Action == "site.delete" || entry.Action == "host.remove" {
			removals = append(removals, entry)
		}
	}
	return removals
}

// seedRemovalLab fills two sites. Lab holds cluster one (hosts a and b) and cluster two (host c);
// Branch holds cluster three (host d) and kept (host e). Every host has a row in each table a
// removal deletes from, and every site an unused enrollment token and a bootstrap record. Three
// empty clusters are the former clusters of hosts that joined another: spare (Lab, led by b),
// former (Branch, led by a) and old-d (Branch, led by d). Three more are led by a but stay, each
// because it still holds one thing of host e: kept the host, kept-res its managed resource and
// kept-app its appliance.
func seedRemovalLab(t *testing.T, a *testClient) {
	t.Helper()
	later := time.Now().Add(time.Hour).Unix()
	execSQL(t, a, "INSERT INTO sites(id,name) VALUES('lab','Lab'),('branch','Branch')")
	execSQL(t, a, "INSERT INTO clusters(id,site_id,name,master_host_id) VALUES('one','lab','Cluster One','a'),('two','lab','Cluster Two','c'),('three','branch','Cluster Three','d'),('kept','branch','Kept','a'),('kept-res','branch','Kept Resource','a'),('kept-app','branch','Kept Appliance','a'),('spare','lab','Spare','b'),('former','branch','Former','a'),('old-d','branch','Old D','d')")
	execSQL(t, a, "INSERT INTO hosts(id,cluster_id,hostname) VALUES('a','one','host-a'),('b','one','host-b'),('c','two','host-c'),('d','three','host-d'),('e','kept','host-e')")
	// Each host, its site, and the clusters its managed resource and its appliance are filed under.
	for _, h := range [][4]string{
		{"a", "lab", "one", "one"}, {"b", "lab", "one", "one"}, {"c", "lab", "two", "two"},
		{"d", "branch", "three", "three"}, {"e", "branch", "kept-res", "kept-app"},
	} {
		host, site, resourceCluster, applianceCluster := h[0], h[1], h[2], h[3]
		execSQL(t, a, "INSERT INTO certificates VALUES(?,?,'csr','pem',?)", "cert-"+host, host, later)
		execSQL(t, a, "INSERT INTO operations(id,host_id,kind,request_id,status,created_at,updated_at,actor) VALUES(?,?,'refresh-inventory',?,'succeeded','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','root')", "op-"+host, host, "request-"+host)
		execSQL(t, a, "INSERT INTO managed_resources VALUES(?,'vm-create',?,?,?,?,'{}','{}',?)", "resource-"+host, resourceCluster, host, "vm-"+host, "resource-request-"+host, "op-"+host)
		execSQL(t, a, "INSERT INTO appliances VALUES(?,?,?,?,?)", "appliance-"+host, applianceCluster, host, "appliance-"+host, "appliance-request-"+host)
		execSQL(t, a, "INSERT INTO host_capabilities VALUES(?,'[]')", host)
		execSQL(t, a, "INSERT INTO tokens(hash,site_id,host_id,expires,csr) VALUES(?,?,?,?,'csr')", "token-"+host, site, host, later)
		execSQL(t, a, "INSERT INTO health_states VALUES(?,'healthy',''),(?,'failed','disk full')", host+"/connection", host+"/disk")
	}
	execSQL(t, a, "INSERT INTO tokens(hash,site_id,host_id,expires) VALUES('token-lab','lab','',?),('token-branch','branch','',?)", later, later)
	execSQL(t, a, "INSERT INTO appliance_bootstraps VALUES('bootstrap-lab','Lab','bootstrap-hash-lab','lab'),('bootstrap-branch','Branch','bootstrap-hash-branch','branch')")
}

// The removal routes are admin-only Controller routes: without a session, without the CSRF
// token, or from another origin they must delete nothing.
func TestRemovalRoutesRequireAdminSession(t *testing.T) {
	a := newClient(t)
	seedRemovalLab(t, a)
	before := tableCounts(t, a)
	cookie, csrf := a.cookie, a.csrf
	for _, path := range []string{"/api/v1/clusters/one", "/api/v1/sites/lab"} {
		a.cookie = nil
		a.call("DELETE", path, nil, nil, 401)
		a.cookie, a.csrf = cookie, ""
		a.call("DELETE", path, nil, nil, 403)
		a.csrf = csrf
		r := httptest.NewRequest("DELETE", "https://nex.test"+path, nil)
		r.AddCookie(cookie)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Origin", "https://evil.test")
		w := httptest.NewRecorder()
		a.c.Handler().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatalf("cross-origin DELETE %s: %d", path, w.Code)
		}
	}
	if after := tableCounts(t, a); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused request changed the stored rows: %v -> %v", before, after)
	}
	if len(removalAudit(t, a)) != 0 {
		t.Fatal("a refused request was audited as a removal")
	}
}

// A removal deletes exactly its target: the rows of the forgotten hosts in every table, the empty
// former clusters those hosts led (in any site) and nothing that belongs to anything else. The
// audit entry names what went, because the rows that held the names are gone with it.
func TestRemovalForgetsOnlyTheTarget(t *testing.T) {
	for _, tc := range []struct {
		name, setup, path, action, resource string
		removed                             map[string]int
		clusters, hosts                     string // what is left, by ID
		detail                              []string
	}{
		{
			name: "cluster", path: "/api/v1/clusters/one", action: "cluster.remove", resource: "one",
			removed:  map[string]int{"clusters": 3, "hosts": 2, "tokens": 2, "certificates": 2, "operations": 2, "managed_resources": 2, "appliances": 2, "host_capabilities": 2, "health_states": 4},
			clusters: "kept,kept-app,kept-res,old-d,three,two", hosts: "c,d,e",
			detail: []string{`cluster "Cluster One" (one), hosts: host-a (a), host-b (b)`, `empty former cluster "Spare" (spare)`, `empty former cluster "Former" (former)`},
		},
		{
			name: "site", path: "/api/v1/sites/lab", action: "site.delete", resource: "lab",
			removed:  map[string]int{"sites": 1, "clusters": 4, "hosts": 3, "tokens": 4, "certificates": 3, "operations": 3, "managed_resources": 3, "appliances": 3, "appliance_bootstraps": 1, "host_capabilities": 3, "health_states": 6},
			clusters: "kept,kept-app,kept-res,old-d,three", hosts: "d,e",
			detail: []string{`site "Lab"`, `cluster "Cluster One" (one), hosts: host-a (a), host-b (b)`, `empty former cluster "Spare" (spare)`, `empty former cluster "Former" (former)`, `cluster "Cluster Two" (two), hosts: host-c (c)`},
		},
		{
			name: "host", setup: "UPDATE hosts SET revoked=1 WHERE id='d'", path: "/api/v1/hosts/d", action: "host.remove", resource: "d",
			removed:  map[string]int{"clusters": 2, "hosts": 1, "tokens": 1, "certificates": 1, "operations": 1, "managed_resources": 1, "appliances": 1, "host_capabilities": 1, "health_states": 2},
			clusters: "former,kept,kept-app,kept-res,one,spare,two", hosts: "a,b,c,e",
			detail: []string{`cluster "Cluster Three" (three), hosts: host-d (d)`, `empty former cluster "Old D" (old-d)`},
		},
		{
			name: "empty cluster", path: "/api/v1/clusters/spare", action: "cluster.remove", resource: "spare",
			removed:  map[string]int{"clusters": 1},
			clusters: "former,kept,kept-app,kept-res,old-d,one,three,two", hosts: "a,b,c,d,e",
			detail: []string{`cluster "Spare" (spare), hosts: none`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newClient(t)
			seedRemovalLab(t, a)
			if tc.setup != "" {
				execSQL(t, a, tc.setup)
			}
			before := tableCounts(t, a)
			a.call("DELETE", tc.path, nil, nil, 200)
			after := tableCounts(t, a)
			for _, table := range removalTables {
				if want := before[table] - tc.removed[table]; after[table] != want {
					t.Errorf("%s holds %d rows, want %d", table, after[table], want)
				}
			}
			if got := queryString(t, a, "SELECT coalesce(group_concat(id ORDER BY id),'') FROM clusters"); got != tc.clusters {
				t.Errorf("clusters left %q, want %q", got, tc.clusters)
			}
			if got := queryString(t, a, "SELECT coalesce(group_concat(id ORDER BY id),'') FROM hosts"); got != tc.hosts {
				t.Errorf("hosts left %q, want %q", got, tc.hosts)
			}
			entries := removalAudit(t, a)
			if len(entries) != 1 || entries[0].Actor != "root" || entries[0].Action != tc.action || entries[0].ResourceID != tc.resource {
				t.Fatalf("want one %s entry for %s by root: %+v", tc.action, tc.resource, entries)
			}
			for _, want := range tc.detail {
				if !strings.Contains(entries[0].Detail, want) {
					t.Errorf("audit detail %q lacks %q", entries[0].Detail, want)
				}
			}
			if strings.Contains(entries[0].Detail, "host-e") || strings.Contains(entries[0].Detail, "Kept") {
				t.Errorf("audit detail names a cluster and host that stay: %q", entries[0].Detail)
			}
			a.call("DELETE", tc.path, nil, nil, 404)
			if len(removalAudit(t, a)) != 1 {
				t.Error("a removal that found nothing was audited")
			}
		})
	}
}

// Removing a host forgets its whole cluster, so it is refused for a host that is not revoked and
// for one that shares its cluster with other hosts, and the refusal changes and audits nothing.
func TestRemoveHostRefusedChangesNothing(t *testing.T) {
	a := newClient(t)
	seedRemovalLab(t, a)
	execSQL(t, a, "UPDATE hosts SET revoked=1 WHERE id='b'") // revoked, but host a shares its cluster
	before := tableCounts(t, a)
	a.call("DELETE", "/api/v1/hosts/b", nil, nil, 409)
	a.call("DELETE", "/api/v1/hosts/d", nil, nil, 409) // alone in its cluster, but not revoked
	if after := tableCounts(t, a); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused removal changed the stored rows: %v -> %v", before, after)
	}
	if len(removalAudit(t, a)) != 0 {
		t.Fatal("a refused removal was audited")
	}
}

// Deleting a site is refused as a whole while any of its clusters is awaiting a host, even after
// an earlier cluster has been forgotten inside the request: nothing is left half deleted. Every
// cluster is checked before the first is forgotten, because forgetting one deletes the rows filed
// under it, which can be the only trace of a host awaiting another.
func TestDeleteSiteRefusedChangesNothing(t *testing.T) {
	a := newClient(t)
	seedRemovalLab(t, a)
	// Host c is revoked and has an unused token awaiting its replacement, in the cluster that follows cluster one.
	execSQL(t, a, "UPDATE hosts SET revoked=1 WHERE id='c'")
	execSQL(t, a, "UPDATE tokens SET csr=NULL WHERE hash='token-c'")
	// Site Order holds clusters A, B and Z, checked in that order. Host hz is in Z, and its queued join into
	// B is filed under A, which awaits nothing itself: forgetting A first would delete the row that makes B and Z await hz.
	execSQL(t, a, "INSERT INTO sites(id,name) VALUES('order','Order')")
	execSQL(t, a, "INSERT INTO clusters(id,site_id,name) VALUES('oa','order','A'),('ob','order','B'),('oz','order','Z')")
	execSQL(t, a, "INSERT INTO hosts(id,cluster_id,hostname) VALUES('hz','oz','host-z')")
	execSQL(t, a, "INSERT INTO operations(id,host_id,kind,request_id,status,created_at,updated_at,actor) VALUES('op-join','hz','cluster-join','request-join','queued','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','root')")
	execSQL(t, a, `INSERT INTO managed_resources VALUES('resource-join','cluster-join','oa','hz','hz','request-join','{"cluster_id":"ob"}','{}','op-join')`)
	before := tableCounts(t, a)
	a.call("DELETE", "/api/v1/sites/lab", nil, nil, 409)
	a.call("DELETE", "/api/v1/clusters/two", nil, nil, 409)
	a.call("DELETE", "/api/v1/sites/order", nil, nil, 409)
	a.call("DELETE", "/api/v1/clusters/ob", nil, nil, 409)
	if after := tableCounts(t, a); !reflect.DeepEqual(before, after) {
		t.Fatalf("a refused removal changed the stored rows: %v -> %v", before, after)
	}
	if len(removalAudit(t, a)) != 0 {
		t.Fatal("a refused removal was audited")
	}
	execSQL(t, a, "UPDATE tokens SET expires=? WHERE hash='token-c'", time.Now().Add(-time.Minute).Unix())
	a.call("DELETE", "/api/v1/sites/lab", nil, nil, 200)
	execSQL(t, a, "UPDATE operations SET status='failed' WHERE id='op-join'")
	a.call("DELETE", "/api/v1/sites/order", nil, nil, 200)
}

// A join this Controller has accepted names its destination only in the stored request, and
// neither master reports anything about it yet. Removing or moving the destination, or the cluster
// the joining host still belongs to, meanwhile would strand the host: adoption needs both clusters
// in one site, and the command would reach a cluster this Controller no longer knows.
func TestRemovalRefusedWhileAcceptedJoinIsPending(t *testing.T) {
	for _, tc := range []struct {
		name    string
		finish  func(l *joinLab, command protocol.Command)
		blocked bool
	}{
		{"join failed", func(l *joinLab, command protocol.Command) {
			l.send(&l.member, func(r *protocol.ReportRequest) {
				r.Results = []protocol.Result{{OperationID: command.OperationID, Status: "failed", Error: "refused by Core", ObservedAt: time.Now().UTC()}}
			})
		}, false},
		{"joining host revoked", func(l *joinLab, _ protocol.Command) {
			l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/revoke", nil, nil, 200)
		}, true},
		{"join needs attention", func(l *joinLab, command protocol.Command) {
			l.send(&l.member, func(r *protocol.ReportRequest) {
				r.Results = []protocol.Result{{OperationID: command.OperationID, Status: "needs_attention", Error: "Core is still retrying the join", ObservedAt: time.Now().UTC()}}
			})
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newJoinLab(t)
			site := queryString(t, l.a, "SELECT site_id FROM clusters WHERE id=?", l.master.cluster)
			var branch protocol.Site
			read(t, l.a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
			bystander := l.a.clusterOf(l.a.enroll(l.a.token(site, ""), csr(t)).HostID)
			if w := l.addMember(l.joinRequest("join-1"), labInvitation); w.Code != http.StatusAccepted {
				t.Fatalf("join: %d %s", w.Code, w.Body.String())
			}
			refused := func(stage string) {
				t.Helper()
				for _, cluster := range []string{l.master.cluster, l.member.cluster} { // the destination and the joining host's own
					l.a.call("DELETE", "/api/v1/clusters/"+cluster, nil, nil, 409)
					l.a.call("POST", "/api/v1/clusters/"+cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 409)
				}
				l.a.call("DELETE", "/api/v1/sites/"+site, nil, nil, 409)
				if got := l.a.clusterOf(l.master.id); got != l.master.cluster {
					t.Fatalf("%s: the destination cluster changed: %s", stage, got)
				}
				if got := l.a.clusterOf(l.member.id); got != l.member.cluster {
					t.Fatalf("%s: the joining host's cluster changed: %s", stage, got)
				}
			}
			refused("queued")
			l.a.call("DELETE", "/api/v1/clusters/"+bystander, nil, nil, 200) // not part of the join
			commands := l.send(&l.member, nil).Commands
			if len(commands) != 1 {
				t.Fatalf("the joining host was sent %d commands", len(commands))
			}
			refused("dispatched")
			tc.finish(l, commands[0])
			if tc.blocked {
				refused(tc.name)
				if tc.name == "joining host revoked" {
					l.a.call("DELETE", "/api/v1/hosts/"+l.member.id, nil, nil, 409)
				}
			} else {
				l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 200)
				l.a.call("DELETE", "/api/v1/clusters/"+l.member.cluster, nil, nil, 200)
			}
		})
	}
}

func TestJoinGuardSettlesOnlyOnMatchingCoreTerminalObservation(t *testing.T) {
	for _, tc := range []struct {
		name, method, status, stage string
	}{
		{"result success", "result", "succeeded", ""},
		{"result failure", "result", "failed", ""},
		{"inventory success", "inventory", "succeeded", "ready"},
		{"inventory failure", "inventory", "failed", "csr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newJoinLab(t)
			site := queryString(t, l.a, "SELECT site_id FROM clusters WHERE id=?", l.master.cluster)
			var branch protocol.Site
			read(t, l.a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
			w := l.addMember(l.joinRequest("join-settle"), labInvitation)
			var accepted struct {
				Operation protocol.Operation `json:"operation"`
			}
			read(t, w, &accepted)
			if w.Code != http.StatusAccepted {
				t.Fatalf("join: %d %s", w.Code, w.Body.String())
			}
			id := accepted.Operation.ID
			// Even an exact observation cannot settle an undelivered command.
			l.member.inv.Managed.Join = &protocol.ClusterJoinStatus{OperationID: id, Stage: "ready", Status: "succeeded", ObservedAt: time.Now().UTC()}
			commands := l.send(&l.member, nil).Commands
			if len(commands) != 1 || commands[0].OperationID != id {
				t.Fatalf("queued join was not delivered: %+v", commands)
			}
			if got := queryString(t, l.a, "SELECT status FROM operations WHERE id=?", id); got != "dispatched" {
				t.Fatalf("queued observation settled operation: %s", got)
			}
			l.member.inv.Managed.Join = nil
			l.send(&l.member, func(r *protocol.ReportRequest) {
				r.Results = []protocol.Result{{OperationID: id, Status: "needs_attention", Error: "still retrying"}}
			})
			for _, cluster := range []string{l.master.cluster, l.member.cluster} {
				l.a.call("POST", "/api/v1/clusters/"+cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 409)
			}
			l.a.call("DELETE", "/api/v1/sites/"+site, nil, nil, 409)
			l.master.inv.Managed.Join = &protocol.ClusterJoinStatus{OperationID: id, Stage: "ready", Status: "succeeded", ObservedAt: time.Now().UTC()}
			l.send(&l.master, nil)
			l.master.inv.Managed.Join = nil
			// Another operation, or an inconsistent terminal stage, is not evidence.
			l.member.inv.Managed.Join = &protocol.ClusterJoinStatus{OperationID: "other", Stage: "ready", Status: "succeeded", ObservedAt: time.Now().UTC()}
			l.send(&l.member, nil)
			l.member.inv.Managed.Join = &protocol.ClusterJoinStatus{OperationID: id, Stage: "joined", Status: "failed", ObservedAt: time.Now().UTC()}
			l.send(&l.member, nil)
			if got := queryString(t, l.a, "SELECT status FROM operations WHERE id=?", id); got != "needs_attention" {
				t.Fatalf("unrelated observation settled operation: %s", got)
			}
			l.member.inv.Managed.Join = nil
			if tc.method == "result" {
				l.send(&l.member, func(r *protocol.ReportRequest) {
					r.Results = []protocol.Result{{OperationID: id, Status: tc.status}}
				})
			} else {
				l.member.inv.Managed.Join = &protocol.ClusterJoinStatus{OperationID: id, Stage: tc.stage, Status: tc.status, ObservedAt: time.Now().UTC()}
				l.send(&l.member, nil)
			}
			if got := queryString(t, l.a, "SELECT status FROM operations WHERE id=?", id); got != tc.status {
				t.Fatalf("terminal observation left status %s", got)
			}
			if tc.status == "succeeded" {
				// Success alone does not prove the Controller has adopted Core membership.
				for _, cluster := range []string{l.master.cluster, l.member.cluster} {
					l.a.call("POST", "/api/v1/clusters/"+cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 409)
					l.a.call("DELETE", "/api/v1/clusters/"+cluster, nil, nil, 409)
				}
				l.a.call("DELETE", "/api/v1/sites/"+site, nil, nil, 409)
				joined := l.joinedMembership(false, time.Time{})
				l.master.inv.Managed.Membership = joined
				l.send(&l.master, nil)
				l.member.inv.Managed.Membership = joined
				l.send(&l.member, nil)
				if got := l.a.clusterOf(l.member.id); got != l.master.cluster {
					t.Fatalf("joined host not adopted: %s", got)
				}
				l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
			} else {
				for _, cluster := range []string{l.master.cluster, l.member.cluster} {
					l.a.call("POST", "/api/v1/clusters/"+cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
				}
			}
		})
	}
}

func TestRevokedQueuedJoinRemainsGuardedUntilInvitationExpires(t *testing.T) {
	l := newJoinLab(t)
	if w := l.addMember(l.joinRequest("join-queued-revoke"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/revoke", nil, nil, 200)
	for _, cluster := range []string{l.master.cluster, l.member.cluster} {
		l.a.call("DELETE", "/api/v1/clusters/"+cluster, nil, nil, 409)
	}
	l.a.call("DELETE", "/api/v1/hosts/"+l.member.id, nil, nil, 409)
	execSQL(t, l.a, "UPDATE operations SET created_at=? WHERE kind='cluster-join'", time.Now().Add(-2*clusterJoinInvitationTTL).UTC().Format(time.RFC3339Nano))
	l.a.c.scrubClusterJoinInvitations()
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 200)
	l.a.call("DELETE", "/api/v1/hosts/"+l.member.id, nil, nil, 200)
}

func TestJoinGuardTracksMembershipTransitions(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "active", true: "revoked"}[revoke], func(t *testing.T) {
			l := newJoinLab(t)
			var branch protocol.Site
			read(t, l.a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
			w := l.addMember(l.joinRequest("join-membership"), labInvitation)
			if w.Code != http.StatusAccepted {
				t.Fatalf("join: %d %s", w.Code, w.Body.String())
			}
			commands := l.send(&l.member, nil).Commands
			if len(commands) != 1 {
				t.Fatalf("commands: %+v", commands)
			}
			joined := l.joinedMembership(false, time.Time{})
			l.member.inv.Managed.Membership = joined
			l.send(&l.member, func(r *protocol.ReportRequest) {
				r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "succeeded"}}
			})
			if revoke {
				l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/revoke", nil, nil, 200)
			}
			for _, cluster := range []string{l.master.cluster, l.member.cluster} {
				l.a.call("POST", "/api/v1/clusters/"+cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 409)
				l.a.call("DELETE", "/api/v1/clusters/"+cluster, nil, nil, 409)
			}
			if revoke {
				l.a.call("DELETE", "/api/v1/hosts/"+l.member.id, nil, nil, 409)
				return
			}
			l.master.inv.Managed.Membership = joined
			l.send(&l.master, nil)
			l.send(&l.member, nil)
			if got := l.a.clusterOf(l.member.id); got != l.master.cluster {
				t.Fatalf("member was not adopted: %s", got)
			}
			l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
		})
	}
}

// An ejected member leaves its succeeded cluster-join behind. That record described a join into the
// cluster it has since left, so it must not hold either cluster's site, removal or deletion forever.
func TestJoinGuardIgnoresSucceededJoinOfEjectedMember(t *testing.T) {
	l := newJoinLab(t)
	var branch protocol.Site
	read(t, l.a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
	if w := l.addMember(l.joinRequest("join-then-eject"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 {
		t.Fatalf("commands: %+v", commands)
	}
	l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "succeeded"}}
	})
	// Core succeeded but has not yet reported the new membership: still pending.
	l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 409)
	joined := l.joinedMembership(false, time.Time{})
	l.master.inv.Managed.Membership = joined
	l.send(&l.master, nil)
	l.member.inv.Managed.Membership = joined
	l.send(&l.member, nil)
	if got := l.a.clusterOf(l.member.id); got != l.master.cluster {
		t.Fatalf("member was not adopted: %s", got)
	}
	ejected := l.joinedMembership(false, time.Time{})
	ejected.Generation = 3
	for i := range ejected.Members {
		ejected.Members[i].Generation = 3
	}
	ejected.Members[1].Status = "ejected"
	l.master.inv.Managed.Membership = ejected
	l.send(&l.master, nil)
	fresh := "cluster-after-join-eject"
	l.member.inv.Managed.Membership = selfMembership(l.member.id, fresh)
	l.send(&l.member, nil)
	if got := l.a.clusterOf(l.member.id); got != fresh {
		t.Fatalf("ejected host's new cluster was not adopted: %s", got)
	}
	for _, cluster := range []string{l.master.cluster, fresh} {
		l.a.call("POST", "/api/v1/clusters/"+cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
	}
}

func TestJoinGuardRetainsSourceAfterMembershipAdoption(t *testing.T) {
	l := newJoinLab(t)
	var branch protocol.Site
	read(t, l.a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)
	if w := l.addMember(l.joinRequest("join-adoption"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 {
		t.Fatalf("commands: %+v", commands)
	}
	joined := l.joinedMembership(false, time.Time{})
	l.master.inv.Managed.Membership = joined
	l.send(&l.master, nil)
	l.member.inv.Managed.Membership = joined
	l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "needs_attention"}}
	})
	if got := l.a.clusterOf(l.member.id); got != l.master.cluster {
		t.Fatalf("member was not adopted: %s", got)
	}
	for _, cluster := range []string{l.master.cluster, l.member.cluster} {
		l.a.call("POST", "/api/v1/clusters/"+cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 409)
		l.a.call("DELETE", "/api/v1/clusters/"+cluster, nil, nil, 409)
	}
	l.member.inv.Managed.Join = &protocol.ClusterJoinStatus{OperationID: commands[0].OperationID, Stage: "ready", Status: "succeeded", ObservedAt: time.Now().UTC()}
	l.send(&l.member, nil)
	l.a.call("POST", "/api/v1/clusters/"+l.master.cluster+"/site", map[string]string{"site_id": branch.ID}, nil, 200)
}

func TestJoinGuardStaysClosedWhenCoreResumes(t *testing.T) {
	l := newJoinLab(t)
	if w := l.addMember(l.joinRequest("join-resume"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 {
		t.Fatalf("commands: %+v", commands)
	}
	for _, status := range []string{"needs_attention", "running"} {
		l.send(&l.member, func(r *protocol.ReportRequest) {
			r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: status}}
		})
		if got := queryString(t, l.a, "SELECT status FROM operations WHERE id=?", commands[0].OperationID); got != status {
			t.Fatalf("operation is %s, want %s", got, status)
		}
		for _, cluster := range []string{l.master.cluster, l.member.cluster} {
			l.a.call("DELETE", "/api/v1/clusters/"+cluster, nil, nil, 409)
		}
	}
	l.send(&l.member, func(r *protocol.ReportRequest) {
		r.Results = []protocol.Result{{OperationID: commands[0].OperationID, Status: "failed"}}
	})
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 200)
}

func TestExpiredDispatchedJoinRequiresCoreFence(t *testing.T) {
	l := newJoinLab(t)
	if w := l.addMember(l.joinRequest("join-lost-response"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 {
		t.Fatalf("commands: %+v", commands)
	}
	id := commands[0].OperationID
	expired := time.Now().Add(-2 * clusterJoinInvitationTTL).UTC().Format(time.RFC3339Nano)
	execSQL(t, l.a, "UPDATE operations SET created_at=?,updated_at=? WHERE id=?", expired, expired, id)
	response := l.send(&l.member, nil)
	if len(response.Commands) != 0 || len(response.ClusterRequests) != 1 {
		t.Fatalf("expired response: %+v", response)
	}
	request := response.ClusterRequests[0]
	if request.Action != "join-abandon" || request.RequestID != id || request.HostID != l.member.id || request.ClusterID != l.member.cluster {
		t.Fatalf("incorrect fence request: %+v", request)
	}
	result := protocol.ClusterResult{RequestID: id, ClusterID: l.member.cluster, HostID: l.member.id, Status: "failed", Error: "join already started", ObservedAt: time.Now().UTC()}
	refused := l.send(&l.member, func(r *protocol.ReportRequest) { r.ClusterResults = []protocol.ClusterResult{result} })
	if len(refused.ClusterRequests) != 0 || len(l.send(&l.member, nil).ClusterRequests) != 0 {
		t.Fatal("a refused fence was immediately reissued")
	}
	restartEjectionEvidenceController(t, l.a)
	if requests := l.send(&l.member, nil).ClusterRequests; len(requests) != 0 {
		t.Fatalf("restart forgot the fence retry interval: %+v", requests)
	}
	execSQL(t, l.a, "UPDATE operations SET updated_at=? WHERE id=?", expired, id)
	if requests := l.send(&l.member, nil).ClusterRequests; len(requests) != 1 || requests[0].RequestID != id {
		t.Fatalf("fence was not retried after its interval: %+v", requests)
	}
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 409)
	result.Status, result.Error = "succeeded", ""
	l.send(&l.master, func(r *protocol.ReportRequest) { r.ClusterResults = []protocol.ClusterResult{result} })
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 409)
	result.ClusterID = l.master.cluster
	l.send(&l.member, func(r *protocol.ReportRequest) { r.ClusterResults = []protocol.ClusterResult{result} })
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 409)
	result.ClusterID = l.member.cluster
	l.send(&l.member, func(r *protocol.ReportRequest) { r.ClusterResults = []protocol.ClusterResult{result} })
	if got := queryString(t, l.a, "SELECT status FROM operations WHERE id=?", id); got != "failed" {
		t.Fatalf("Core fence did not settle operation: %s", got)
	}
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 200)
	l.a.call("DELETE", "/api/v1/clusters/"+l.member.cluster, nil, nil, 200)
}

func TestRevokedJoinReenrollmentRequiresMasterEvidence(t *testing.T) {
	l := newJoinLab(t)
	site := queryString(t, l.a, "SELECT site_id FROM clusters WHERE id=?", l.master.cluster)
	if w := l.addMember(l.joinRequest("join-reenroll"), labInvitation); w.Code != http.StatusAccepted {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	commands := l.send(&l.member, nil).Commands
	if len(commands) != 1 {
		t.Fatalf("commands: %+v", commands)
	}
	l.a.call("POST", "/api/v1/hosts/"+l.member.id+"/revoke", nil, nil, 200)
	request := protocol.EnrollRequest{Token: l.a.token(site, l.member.id), CSRPEM: csr(t), HostID: l.member.id, ClusterID: l.master.cluster}
	l.a.enrollWith(request, 409)
	joined := l.joinedMembership(false, time.Time{})
	l.master.inv.Managed.Membership = joined
	l.send(&l.master, nil)
	l.a.call("POST", "/api/v1/hosts/"+l.master.id+"/revoke", nil, nil, 200)
	l.a.enrollWith(request, 409)
	master := l.a.enroll(l.a.token(site, l.master.id), csr(t))
	l.master.cert, l.master.seq = certificate(t, master.CertificatePEM), 0
	l.send(&l.master, nil)
	l.a.c.mu.Lock()
	l.a.c.seen[l.master.id] = time.Now().Add(-2 * l.a.c.cfg.StaleAfter)
	l.a.c.membershipSeen[l.master.id] = time.Now().Add(-2 * l.a.c.cfg.StaleAfter)
	l.a.c.mu.Unlock()
	l.a.enrollWith(request, 409)
	l.send(&l.master, func(r *protocol.ReportRequest) { r.Inventory = nil })
	l.a.enrollWith(request, 409) // A heartbeat cannot refresh the old membership evidence.
	l.send(&l.master, nil)
	wrong := request
	wrong.HostID = testUUID()
	l.a.enrollWith(wrong, 409)
	replaced := l.a.enrollWith(request, 200)
	if replaced.HostID != l.member.id || replaced.ClusterID != l.master.cluster || l.a.clusterOf(l.member.id) != l.master.cluster {
		t.Fatalf("re-enrollment identity: %+v", replaced)
	}
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 409)
	l.member.cert, l.member.seq = certificate(t, replaced.CertificatePEM), 0
	l.member.inv.Managed.Membership = joined
	l.member.inv.Managed.Join = &protocol.ClusterJoinStatus{OperationID: commands[0].OperationID, Stage: "ready", Status: "succeeded", ObservedAt: time.Now().UTC()}
	l.send(&l.member, nil)
	if got := queryString(t, l.a, "SELECT status FROM operations WHERE id=?", commands[0].OperationID); got != "succeeded" {
		t.Fatalf("re-enrolled Core did not settle join: %s", got)
	}
	l.a.call("DELETE", "/api/v1/clusters/"+l.master.cluster, nil, nil, 200)
}

// A handover token only blocks removal while its member can still come across by itself. A
// handover that failed, or that the master gave up on for a member, leaves tokens nobody holds.
func TestRemovalIgnoresHandoverTokensNoMemberCanUse(t *testing.T) {
	for _, tc := range []struct {
		name, status, detail string
		want                 int
	}{
		{"failed", "failed", "", 200},
		{"member for the operator to reconnect", "needs_attention", controllerHandoverManualPrefix + handoverMember, 200},
		{"member being brought across", "succeeded", "", 409},
		{"command with the master", "", "", 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newHandoverLab(t)
			l.reportMaster()
			var accepted struct {
				Operation protocol.Operation `json:"operation"`
			}
			read(t, l.a.call("POST", "/api/v1/clusters/"+handoverCluster+"/controller-handover", map[string]string{"request_id": "handover-1"}, nil, http.StatusAccepted), &accepted)
			l.reportMaster() // the master collects the command
			if tc.status != "" {
				l.reportMaster(protocol.Result{OperationID: accepted.Operation.ID, Status: tc.status, Error: tc.detail, ObservedAt: time.Now().UTC()})
			}
			l.a.call("DELETE", "/api/v1/clusters/"+handoverCluster, nil, nil, tc.want)
		})
	}
}

// Each member's token counts on its own. The master leaving one member to the operator does not
// release the token of another it is still bringing across; once it has left every member, none counts.
func TestRemovalHandoverTokensCountPerMember(t *testing.T) {
	const otherMember = "2f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
	for _, tc := range []struct {
		name   string
		manual []string
		want   int
	}{
		{"first member for the operator to reconnect", []string{handoverMember}, 409},
		{"second member for the operator to reconnect", []string{otherMember}, 409},
		{"both members for the operator to reconnect", []string{handoverMember, otherMember}, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newHandoverLab(t)
			report := func(results ...protocol.Result) {
				l.seq++
				membership := protocol.ClusterMembership{ClusterID: handoverCluster, MasterHostID: handoverMaster, Generation: 1, Members: []protocol.ClusterMember{
					{HostID: handoverMaster, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
					{HostID: handoverMember, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
					{HostID: otherMember, Hostname: "other", CertificateSHA256: strings.Repeat("c", 64), Generation: 1, Status: "ready"},
				}}
				l.a.report(certificate(t, l.masterCert.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: l.seq, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: &membership}}, Results: results})
			}
			report()
			var accepted struct {
				HostIDs   []string           `json:"host_ids"`
				Operation protocol.Operation `json:"operation"`
			}
			read(t, l.a.call("POST", "/api/v1/clusters/"+handoverCluster+"/controller-handover", map[string]string{"request_id": "handover-1"}, nil, http.StatusAccepted), &accepted)
			if !reflect.DeepEqual(accepted.HostIDs, []string{handoverMember, otherMember}) {
				t.Fatalf("the handover names %v, want both members", accepted.HostIDs)
			}
			report() // the master collects the command
			report(protocol.Result{OperationID: accepted.Operation.ID, Status: "needs_attention", Error: controllerHandoverManualPrefix + strings.Join(tc.manual, ","), ObservedAt: time.Now().UTC()})
			l.a.call("DELETE", "/api/v1/clusters/"+handoverCluster, nil, nil, tc.want)
		})
	}
}

// A handover token is bound to a member this Controller does not hold yet. Once that member is
// added again with Add host the token can bring nothing in, so its leftover must not block removal
// for the day it stays unused, whatever became of the handover.
func TestRemovalIgnoresHandoverTokenOfMemberAddedAgain(t *testing.T) {
	for _, tc := range []struct{ name, status, detail string }{
		{"failed", "failed", ""},
		{"member for the operator to reconnect", "needs_attention", controllerHandoverManualPrefix + handoverMember},
		{"member already converged", "succeeded", ""},
		{"command with the master", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newHandoverLab(t)
			l.reportMaster()
			var accepted struct {
				Operation protocol.Operation `json:"operation"`
			}
			read(t, l.a.call("POST", "/api/v1/clusters/"+handoverCluster+"/controller-handover", map[string]string{"request_id": "handover-1"}, nil, http.StatusAccepted), &accepted)
			commands := l.reportMaster().Commands // the master collects the command
			if len(commands) != 1 {
				t.Fatalf("the master was sent %d commands", len(commands))
			}
			if tc.status != "" {
				l.reportMaster(protocol.Result{OperationID: accepted.Operation.ID, Status: tc.status, Error: tc.detail, ObservedAt: time.Now().UTC()})
			}
			member := protocol.EnrollRequest{CSRPEM: csr(t), Hostname: "member", HostID: handoverMember, ClusterID: handoverCluster, ClusterName: "Core cluster"}
			member.Token = l.a.token(l.site, "")
			l.a.enrollWith(member, http.StatusOK)
			var unused int
			if err := l.a.c.db.QueryRow("SELECT count(*) FROM tokens WHERE host_id=? AND csr IS NULL AND expires>?", handoverMember, time.Now().Unix()).Scan(&unused); err != nil || unused != 1 {
				t.Fatalf("the handover token should be left unused: %d (%v)", unused, err)
			}
			// The leftover token enrolls nothing now: this Controller holds the member, and only a revoked host is replaced.
			member.Token = commands[0].ControllerHandover.Members[0].Token
			l.a.enrollWith(member, http.StatusConflict)
			l.a.call("DELETE", "/api/v1/clusters/"+handoverCluster, nil, nil, 200)
		})
	}
}

// Removing a cluster only makes this Controller forget it; its hosts keep their own state, so each
// is added again with Add host once its master reports it. Simulated: the fake local hosts really
// enroll with this Controller, but the master's reports are made by hand and no real Core runs.
func TestRemovedClusterIsAddedBackHostByHost(t *testing.T) {
	a := newClient(t)
	controller := controllerTLSServer(t, a.c)
	defer controller.Close()
	lab := a.site()
	var branch protocol.Site
	read(t, a.call("POST", "/api/v1/sites", map[string]string{"name": "Branch"}, nil, 201), &branch)

	type core struct {
		fake  *fakeLocalHost
		url   string
		probe probeResponse
	}
	newCore := func() *core {
		fake := newFakeLocalHost(t, "correct horse battery staple")
		host := httptest.NewTLSServer(fake)
		t.Cleanup(host.Close)
		c := &core{fake: fake, url: addr(host)}
		read(t, a.call("POST", "/api/v1/hosts/probe", map[string]string{"address": c.url}, nil, 200), &c.probe)
		return c
	}
	master, member := newCore(), newCore()
	add := func(c *core, site string, status int) map[string]any {
		t.Helper()
		var body map[string]any
		read(t, a.call("POST", "/api/v1/sites/"+site+"/hosts", addHostRequest{
			Address: c.url, Fingerprint: c.probe.Fingerprint, RootPassword: c.fake.password, ControllerURL: controller.URL,
		}, nil, status), &body)
		return body
	}
	certOf := func(c *core) *x509.Certificate {
		t.Helper()
		store, err := agent.OpenStore(c.fake.dir)
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		return certificate(t, store.State.CertificatePEM)
	}
	siteOf := func(cluster string) string {
		var site string
		a.c.db.QueryRow("SELECT site_id FROM clusters WHERE id=?", cluster).Scan(&site)
		return site
	}

	first := add(master, lab, 200)
	cluster, masterID := first["cluster_id"].(string), first["host_id"].(string)
	const memberID = "1f1c2a3e-9b7d-4c5e-8a1b-0d2e3f4a5b6c"
	// The member is a Core that joined the master's cluster: it carries the cluster's identity.
	store, err := agent.OpenStore(member.fake.dir)
	if err != nil {
		t.Fatal(err)
	}
	store.State.PendingHostID, store.State.ClusterID, store.State.ClusterName = memberID, cluster, "Core cluster"
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	store.Close()
	var sequence uint64
	masterReports := func() {
		t.Helper()
		sequence++
		membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: masterID, Generation: 1, Members: []protocol.ClusterMember{
			{HostID: masterID, Hostname: "master", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
			{HostID: memberID, Hostname: "member", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
		}}
		a.report(certOf(master), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Inventory: &protocol.Inventory{Managed: &protocol.ManagedState{Membership: membership}}})
	}
	masterReports()
	if got := add(member, lab, 200); got["host_id"] != memberID || got["cluster_id"] != cluster {
		t.Fatalf("member not enrolled into its master's cluster: %v", got)
	}
	memberCert := certOf(member)

	a.call("DELETE", "/api/v1/clusters/"+cluster, nil, nil, 200)
	if len(a.hosts()) != 0 {
		t.Fatal("removal left a host recorded")
	}
	// Both Cores still hold their own state and keep calling, but this Controller no longer knows them.
	a.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 100}, memberCert, 401)

	if got := add(master, lab, 200); got["host_id"] != masterID || got["cluster_id"] != cluster {
		t.Fatalf("master not re-added under its own identity: %v", got)
	}
	// The master owns the membership record: until it reports the member, adding the member waits.
	if held := add(member, lab, 409); held["retryable"] != true {
		t.Fatalf("a member added before its master reported it was not told to retry: %v", held)
	}
	masterReports()
	if got := add(member, lab, 200); got["host_id"] != memberID || got["cluster_id"] != cluster {
		t.Fatalf("member not re-added into its cluster: %v", got)
	}

	// The same way back works into another site, but each member goes where its master is.
	a.call("DELETE", "/api/v1/clusters/"+cluster, nil, nil, 200)
	if got := add(master, branch.ID, 200); got["cluster_id"] != cluster || siteOf(cluster) != branch.ID {
		t.Fatalf("master not re-added into the other site: %v", got)
	}
	masterReports()
	add(member, lab, 409)
	if got := add(member, branch.ID, 200); got["host_id"] != memberID || a.clusterOf(memberID) != cluster {
		t.Fatalf("member not re-added beside its master: %v", got)
	}
}
