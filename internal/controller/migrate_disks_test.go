// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func previewPath(vm string) string { return "/api/v1/vms/" + vm + "/migrate-preview" }

func TestMigrateRelaysStorageMapAndRefusesInvalidOne(t *testing.T) {
	l := newMigrateLab(t)
	storageMap := map[string]string{"local-a": "target-a"}
	body := map[string]any{"request_id": "move-1", "target_host_id": l.master.id, "storage_map": storageMap}
	l.a.call("POST", migratePath(migrateVMID), map[string]any{"request_id": "move-bad", "target_host_id": l.master.id, "storage_map": map[string]string{"local-a": ""}}, nil, http.StatusBadRequest)
	l.a.call("POST", migratePath(migrateVMID), body, nil, http.StatusAccepted)
	l.a.call("POST", migratePath(migrateVMID), body, nil, http.StatusOK)
	// The same request_id with another storage choice is a changed payload.
	l.a.call("POST", migratePath(migrateVMID), map[string]any{"request_id": "move-1", "target_host_id": l.master.id, "storage_map": map[string]string{"local-a": "target-b"}}, nil, http.StatusConflict)
	l.a.call("POST", migratePath(migrateVMID), map[string]any{"request_id": "move-1", "target_host_id": l.master.id}, nil, http.StatusConflict)

	commands := l.send(&l.master, nil).Commands
	if len(commands) != 1 || commands[0].Cluster == nil || commands[0].Cluster.Migrate == nil || !reflect.DeepEqual(commands[0].Cluster.Migrate.StorageMap, storageMap) {
		t.Fatalf("storage map was not relayed unchanged: %+v", commands)
	}
	if err := commands[0].Cluster.Valid(); err != nil {
		t.Fatal(err)
	}
}

func (l *joinLab) preview(body any, answer func(protocol.ClusterRequest) protocol.ClusterResult) *httptest.ResponseRecorder {
	l.t.Helper()
	return l.broker(l.a, &l.master, "POST", previewPath(migrateVMID), body, answer)
}

func TestMigratePreviewRelaysToTheMasterAndStoresNothing(t *testing.T) {
	l := newMigrateLab(t)
	body := map[string]string{"target_host_id": l.master.id}
	(&testClient{t: t, c: l.a.c}).call("POST", previewPath(migrateVMID), body, nil, http.StatusUnauthorized)
	(&testClient{t: t, c: l.a.c, cookie: l.a.cookie, csrf: "not-the-token"}).call("POST", previewPath(migrateVMID), body, nil, http.StatusForbidden)
	l.a.call("POST", previewPath(migrateVMID), map[string]string{}, nil, http.StatusBadRequest)
	l.a.call("POST", previewPath(migrateVMID), map[string]string{"target_host_id": "no-such-host"}, nil, http.StatusNotFound)

	want := protocol.ClusterVMMovePreview{VMID: migrateVMID, TargetHostID: l.master.id, Notices: []string{"Firmware settings stay on this host."}, Copies: []protocol.ClusterVMMoveCopy{{
		SourceStorageID: "local-a", SourceStorageName: "Local A", Disks: []string{"disk0"}, Bytes: 1 << 30,
		Target:  protocol.ClusterVMMoveStorage{ID: "target-a", Name: "Fast"},
		Choices: []protocol.ClusterVMMoveStorage{{ID: "target-a", Name: "Fast"}, {ID: "target-b", Name: "Slow"}},
	}}}
	w := l.preview(body, func(request protocol.ClusterRequest) protocol.ClusterResult {
		if request.Action != protocol.ClusterVMMovePreviewAction || request.HostID != l.master.id || request.ClusterID != l.master.cluster || request.VMMove == nil || request.VMMove.VMID != migrateVMID || request.VMMove.TargetHostID != l.master.id {
			t.Errorf("unexpected cluster request: %+v", request)
		}
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(), VMMove: &want}
	})
	var got protocol.ClusterVMMovePreview
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	read(t, w, &got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Core's answer was not returned verbatim: %+v", got)
	}
	var rows int
	if err := l.a.c.db.QueryRow("SELECT count(*) FROM managed_resources WHERE kind='cluster-migrate'").Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("a preview stored %d move rows (%v)", rows, err)
	}

	w = l.preview(body, func(request protocol.ClusterRequest) protocol.ClusterResult {
		return protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", Error: "the target host has no storage the disks fit on", ObservedAt: time.Now().UTC()}
	})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the target host has no storage the disks fit on") {
		t.Fatalf("Core's refusal was not shown: %d %s", w.Code, w.Body.String())
	}
}

func TestMigrationPreflightScope(t *testing.T) {
	l := newEnforcementLab(t)
	for _, test := range []struct {
		name, cluster, permission string
		code                      int
	}{
		{"allowed", l.cluster, "vm.migrate", 200}, {"forbidden", l.cluster, "inventory.read", 403}, {"outside", l.a.clusterOf(l.otherHost), "vm.migrate", 404},
	} {
		client := scopedAccessClient(t, l.a, test.name, false, accessEntry{Scope: accessScope{ClusterID: test.cluster}, Permissions: withRequirements(test.permission)})
		ok, w := authorized(t, client, "POST /api/v1/vms/{id}/migrate-preflight", "/api/v1/vms/"+l.vm+"/migrate-preflight", "{}")
		if ok != (test.code == 200) || !ok && w.Code != test.code {
			t.Fatalf("%s: allowed %v, HTTP %d", test.name, ok, w.Code)
		}
	}
}

func TestMigrationPreflightDisconnectedRetry(t *testing.T) {
	l := newMigrateLab(t)
	path := "/api/v1/vms/" + migrateVMID + "/migrate-preflight"
	l.a.call("POST", path, "null", nil, http.StatusBadRequest)
	l.send(&l.master, nil)
	l.a.call("POST", path, map[string]string{"target_host_id": "other"}, nil, http.StatusBadRequest)
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}")).WithContext(ctx)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", l.a.csrf)
		req.AddCookie(l.a.cookie)
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { l.a.c.Handler().ServeHTTP(w, req); close(done) }()
		var command protocol.ClusterRequest
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			report := l.send(&l.master, nil)
			if len(report.ClusterRequests) == 1 {
				command = report.ClusterRequests[0]
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if command.VMMove == nil || !command.VMMove.AllHosts || command.VMMove.VMID != migrateVMID {
			cancel()
			<-done
			t.Fatalf("wrong request: %+v HTTP %d %s", command, w.Code, w.Body)
		}
		if attempt == 0 {
			cancel()
			<-done
			if w.Code != statusClientClosedRequest {
				t.Fatal(w.Code)
			}
		}
		l.send(&l.master, func(r *protocol.ReportRequest) {
			r.ClusterResults = []protocol.ClusterResult{{RequestID: command.RequestID, HostID: command.HostID, ClusterID: command.ClusterID, Status: "succeeded", ObservedAt: time.Now().UTC(), VMMove: &protocol.ClusterVMMovePreview{VMID: migrateVMID, Targets: []protocol.ClusterVMMovePreview{{VMID: migrateVMID, TargetHostID: l.master.id, Unchecked: true, Blocker: "deadline"}}}}}
		})
		if attempt == 1 {
			<-done
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"unchecked":true`) {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
		}
	}
}
