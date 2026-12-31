// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestRestorePreviewPermissions(t *testing.T) {
	l := newEnforcementLab(t)
	client := func(name, p string) *testClient {
		return scopedAccessClient(t, l.a, name, false, accessEntry{Scope: accessScope{ClusterID: l.cluster}, Permissions: withRequirements(p)})
	}
	restorer, overwriter, reader := client("restorer", "restore.new"), client("overwriter", "restore.overwrite"), client("reader", "config.read")
	const pattern = "POST /api/v1/clusters/{id}/backup-restore/preview"
	base := "/api/v1/clusters/" + l.cluster
	for _, tc := range []struct {
		client *testClient
		body   string
		code   int
	}{
		{restorer, `{"host_id":"{host}"}`, 200}, {reader, `{"host_id":"{host}"}`, 403},
		{restorer, `{"host_id":"{host}","original_vm_id":"{vm}"}`, 403},
		{overwriter, `{"host_id":"{host}","original_vm_id":"{vm}"}`, 200},
		{overwriter, `{"host_id":"` + l.otherHost + `"}`, 404},
	} {
		if _, w := authorized(t, tc.client, pattern, base+"/backup-restore/preview", l.place(tc.body, false)); w.Code != tc.code {
			t.Errorf("%s: got %d %s, want %d", tc.body, w.Code, w.Body, tc.code)
		}
	}
	for query, want := range map[string]int{"": 200, "?restore_test=passed": 403} {
		if _, w := authorized(t, restorer, "GET /api/v1/clusters/{id}/backup-catalog", base+"/backup-catalog"+query, ""); w.Code != want {
			t.Errorf("catalog %s: got %d %s", query, w.Code, w.Body)
		}
	}
}

func TestRestorePreviewRelaysTargetAndNetworkChoices(t *testing.T) {
	l := newEvacuationLab(t)
	user := scopedAccessClient(t, l.a, "restore", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("restore.new")}, accessEntry{Scope: accessScope{Global: true}, Permissions: withRequirements("controller.appliance")})
	other := l.a.enroll(l.a.token(l.a.site(), ""), csr(t)).HostID
	const vm = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	execSQL(t, l.a, "INSERT INTO appliances VALUES(?,?,?,?,?)", vm, l.a.clusterOf(other), other, "controller", "appliance-request")
	body := protocol.RestorePreviewRequest{NewVMID: vm, RequestID: "preview-1", HostID: l.member.id, RepositoryID: "repo-1", RecoveryPointID: "point-1", NetworkMap: protocol.RestoreNetworkMap{"old": {NetworkID: "lan"}}}
	path := "/api/v1/clusters/" + l.master.cluster + "/backup-restore/preview"
	w := l.broker(user, &l.member, "POST", path, body, func(r protocol.ClusterRequest) protocol.ClusterResult {
		if r.Valid() != nil || r.Action != protocol.RestorePreviewAction || r.HostID != l.member.id || r.RestorePreview.HeldVMID != vm || !r.RestorePreview.ControllerIDChecked || r.RestorePreview.Request.NetworkMap["old"].NetworkID != "lan" || r.RestorePreview.PolicyGrants != (protocol.RestorePolicyGrants{}) {
			t.Errorf("unexpected relay: %+v", r)
		}
		return protocol.ClusterResult{RequestID: r.RequestID, ClusterID: r.ClusterID, HostID: r.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(), RestorePreview: &protocol.RestorePreview{VMID: "vm-1", Name: "Database", Mode: "foreign", SourceClusterID: "other-cluster", Advisories: []protocol.BackupAdvisory{{Code: "autostart_off", Message: "Autostart is off."}}}}
	})
	var got protocol.RestorePreview
	read(t, w, &got)
	if w.Code != 200 || got.VMID != "vm-1" || got.SourceClusterID != "other-cluster" || len(got.Advisories) != 1 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	body.NetworkMap["old"] = protocol.RestoreNetworkMapping{NetworkID: "lan", Skip: true}
	user.call("POST", path, body, nil, 400)
}

func TestRestorePreviewHostRefusal(t *testing.T) {
	l := newEvacuationLab(t)
	user := scopedAccessClient(t, l.a, "restore", false, accessEntry{Scope: accessScope{ClusterID: l.master.cluster}, Permissions: withRequirements("restore.new")})
	body := protocol.RestorePreviewRequest{NewVMID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", RequestID: "preview-1", HostID: l.member.id, RepositoryID: "repo-1", RecoveryPointID: "point-1"}
	path := "/api/v1/clusters/" + l.master.cluster + "/backup-restore/preview"
	const refusal = "The repository does not answer."
	w := l.broker(user, &l.member, "POST", path, body, func(r protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{RequestID: r.RequestID, ClusterID: r.ClusterID, HostID: r.HostID, Status: "failed", ObservedAt: time.Now().UTC(), Error: refusal}
	})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), refusal) {
		t.Fatalf("preview refusal: %d %s", w.Code, w.Body)
	}
	body.NewVMID = ""
	user.call("POST", path, body, nil, 400)
}

func TestRestorePreviewBackupProjection(t *testing.T) {
	l := newEnforcementLab(t)
	project := func(client *testClient, suffix, body string) string {
		mux := http.NewServeMux()
		mux.HandleFunc("GET /api/v1/clusters/{id}/"+suffix, client.c.admin(func(w http.ResponseWriter, r *http.Request, user, csrf string) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(body))
		}))
		req := httptest.NewRequest("GET", "https://nex.test/api/v1/clusters/"+l.cluster+"/"+suffix, nil)
		req.AddCookie(client.cookie)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", suffix, w.Code, w.Body)
		}
		return w.Body.String()
	}
	scope := accessScope{ClusterID: l.cluster}
	restorer := scopedAccessClient(t, l.a, "restore-reader", false, accessEntry{Scope: scope, Permissions: withRequirements("restore.new")})
	reader := scopedAccessClient(t, l.a, "config-reader", false, accessEntry{Scope: scope, Permissions: withRequirements("config.read")})
	catalog := project(restorer, "backup-catalog", `{"items":[{"cluster_id":"`+l.otherCluster+`","source_vm_id":"`+l.otherVM+`","size_bytes":128,"restore_test":{"status":"passed"},"restore_tested_at":"2026-12-20T00:00:00Z"}],"own_total":3,"total":5}`)
	if strings.Contains(catalog, "size_bytes") || strings.Contains(catalog, "restore_test") || strings.Contains(catalog, "own_total") || !strings.Contains(catalog, l.otherCluster) || !strings.Contains(catalog, l.otherVM) {
		t.Errorf("catalog: %s", catalog)
	}
	run := `{"items":[{"cluster_id":"` + l.cluster + `","advisories":[{"code":"network_missing"}],"new_vm_id":"` + l.vm + `"}]}`
	if got := project(restorer, "backup-runs", run); !strings.Contains(got, "network_missing") || !strings.Contains(got, l.vm) {
		t.Errorf("restore: %s", got)
	}
	if got := project(reader, "backup-runs", run); strings.Contains(got, "network_missing") {
		t.Errorf("config: %s", got)
	}
}
