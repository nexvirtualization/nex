// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestBackupMetadataReceiptReplay(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	for _, tc := range []struct {
		kind string
		path string
		body map[string]any
	}{
		{"backup-repository-register", "/api/local/v1/cluster/backup-repositories", map[string]any{"repository": map[string]any{"id": "repo-1", "name": "Primary", "site_name": "Site", "kind": "nfs", "source": map[string]string{"server": "nfs.example.test", "export": "/export/backups"}}}},
		{"backup-repository-test", "/api/local/v1/cluster/backup-repositories/repo-1/test", nil},
		{"backup-policy-upsert", "/api/local/v1/cluster/backup-policies", map[string]any{"policy": map[string]any{"id": "pol-1", "schedule_id": "sch-1", "name": "Daily", "enabled": true, "paused": true, "repository_id": "repo-1", "capture_mode": "stopped", "time_zone": "UTC", "rule": map[string]any{"frequency": "daily", "hour": 3, "minute": 15}, "vm_ids": []string{"6199dc4e-dd2a-45c2-a5d6-9c9f76304b43"}, "retention": map[string]any{"keep_latest": 3}, "revision": 1}}},
		{"backup-policy-pause", "/api/local/v1/cluster/backup-policies/pol-1/pause", map[string]any{"paused": true}},
		{"backup-policy-delete", "/api/local/v1/cluster/backup-policies/pol-1/delete", map[string]any{"confirmation": "Daily"}},
		{"backup-protect", "/api/local/v1/cluster/backup-protect", map[string]any{"repository_id": "repo-1", "recovery_point_id": "point-1", "protected": true}},
		{"backup-repository-refresh", "/api/local/v1/cluster/backup-repositories/repo-1/refresh", nil},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			operationID := "receipt-" + tc.kind
			body := map[string]any{"operation_id": operationID}
			for key, value := range tc.body {
				body[key] = value
			}
			seen := make(chan string, 1)
			go func() {
				request := <-requests
				seen <- request.Command.Kind
				request.Reply <- agent.BackupResponse{Result: &protocol.Result{OperationID: operationID, Status: "succeeded"}}
			}()
			w := callLocal(s, http.MethodPost, tc.path, body, cookie, csrf, "https://core.test")
			if w.Code != http.StatusOK {
				t.Fatalf("receipt replay: %d %s", w.Code, w.Body.String())
			}
			if kind := <-seen; kind != tc.kind {
				t.Fatalf("command kind = %q", kind)
			}
			var result protocol.Result
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.OperationID != operationID || result.Status != "succeeded" {
				t.Fatalf("receipt replay response: %s: %v", w.Body.String(), err)
			}
		})
	}
}

func TestBackupRepositoryRefreshPendingResponseAccepted(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	go func() {
		request := <-requests
		if request.Command.BackupRefresh == nil || request.Command.BackupRefresh.RepositoryID != "repo-1" {
			request.Reply <- agent.BackupResponse{Err: agent.ErrBackupInvalid}
			return
		}
		request.Reply <- agent.BackupResponse{Result: &protocol.Result{OperationID: request.Command.OperationID, Status: "pending"}}
	}()
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/backup-repositories/repo-1/refresh", map[string]any{"operation_id": "refresh-pending"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("pending refresh response: %d %s", w.Code, w.Body.String())
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/backup-catalog/import", map[string]any{"operation_id": "import-1", "repository_id": "repo-1"}, cookie, csrf, "https://core.test"); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("removed catalog import route: %d", w.Code)
	}
}

func backupIngressChannel(t *testing.T, s *Service) <-chan agent.BackupRequest {
	t.Helper()
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err != nil {
		handoffAgents.Unlock()
		t.Fatal(err)
	}
	a.hostID, a.started, a.done = "host-0001", true, make(chan struct{})
	a.backupRequests = make(chan agent.BackupRequest)
	requests := a.backupRequests
	handoffAgents.Unlock()
	t.Cleanup(func() {
		handoffAgents.Lock()
		a.started = false
		handoffAgents.Unlock()
	})
	return requests
}

func TestBackupRoutesRequireSessionAndCSRF(t *testing.T) {
	s, _ := testService(t)
	if w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/backup-repositories", nil, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list = %d", w.Code)
	}
	cookie, csrf := loginLocal(t, s)
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/backup-repositories", map[string]any{
		"operation_id": "repo-op-1",
		"repository": map[string]any{
			"id": "repo-1", "name": "Primary", "site_name": "Site", "kind": "nfs",
			"source": map[string]string{"server": "nfs.example.test", "export": "/export/backups"},
		},
	}, cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("register without csrf = %d", w.Code)
	}
	_ = csrf
}

func TestBackupNowRouteAcceptsExactShape(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	seen := make(chan string, 1)
	go func() {
		req := <-requests
		seen <- req.Command.VM.HostID
		req.Reply <- agent.BackupResponse{Result: &protocol.Result{OperationID: "backup-1", Status: "pending"}}
	}()
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/backup", map[string]string{
		"operation_id": "backup-1", "repository_id": "repo-1",
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("backup-now: %d %s", w.Code, w.Body.String())
	}
	if host := <-seen; host != "host-0001" {
		t.Fatalf("backup target host = %q", host)
	}
}

func TestLocalRestoreRoutesTargetSelectedHost(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	for _, tc := range []struct {
		path string
		body map[string]any
		kind string
		host string
	}{
		{"/api/local/v1/cluster/backup-restore", map[string]any{"operation_id": "restore-new", "repository_id": "repo-1", "recovery_point_id": "point-1", "new_vm_id": "11111111-1111-4111-8111-111111111111", "new_vm_name": "Restored", "storage_id": "storage-1"}, "backup-restore-as-new", "host-0001"},
		{"/api/local/v1/cluster/backup-restore-replace", map[string]any{"operation_id": "restore-replace", "host_id": "host-0002", "repository_id": "repo-1", "recovery_point_id": "point-1", "original_vm_id": "11111111-1111-4111-8111-111111111111", "storage_id": "storage-1", "confirm_replace": true}, protocol.BackupKindRestoreReplace, ""},
	} {
		seen := make(chan protocol.Command, 1)
		go func() {
			req := <-requests
			seen <- *req.Command
			req.Reply <- agent.BackupResponse{Result: &protocol.Result{OperationID: req.Command.OperationID, Status: "pending"}}
		}()
		w := callLocal(s, http.MethodPost, tc.path, tc.body, cookie, csrf, "https://core.test")
		if w.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", tc.kind, w.Code, w.Body.String())
		}
		command := <-seen
		// A replace names no host: it runs on this host, the VM's own; an older client's host_id is ignored.
		var host string
		if tc.kind == "backup-restore-as-new" {
			host = command.Restore.HostID
		}
		if host != tc.host {
			t.Fatalf("%s target host = %q", tc.kind, host)
		}
	}
}

func TestLocalManualBackupTestRoutesUnavailable(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	for _, route := range []string{"backup-test-restore", "backup-test-verify", "backup-test-cleanup"} {
		w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/"+route, map[string]any{}, cookie, csrf, "https://core.test")
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s remains available: %d %s", route, w.Code, w.Body.String())
		}
	}
}

func TestBackupPolicyUpsertAcceptsOmittedClusterID(t *testing.T) {
	// Core-local upsert without cluster_id returned 400 invalid
	// policy shape. cluster_id is derived from enrollment like backup repositories.
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	seen := make(chan protocol.BackupPolicy, 1)
	go func() {
		req := <-requests
		pol := protocol.BackupPolicy{}
		if req.Command != nil && req.Command.BackupPolicy != nil {
			pol = *req.Command.BackupPolicy
		}
		seen <- pol
		if pol.ID == "" {
			req.Reply <- agent.BackupResponse{Err: agent.ErrBackupInvalid}
			return
		}
		pol.ClusterID = "cluster-from-enrollment"
		req.Reply <- agent.BackupResponse{
			Result: &protocol.Result{OperationID: "polu-lab1", Status: "succeeded"},
			Policy: &pol,
		}
	}()
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/backup-policies", map[string]any{
		"operation_id": "polu-lab1",
		"policy": map[string]any{
			"id": "pol-lab1", "schedule_id": "sch-lab1", "name": "phase6-lab-policy",
			"enabled": true, "paused": true, "repository_id": "repo-lab1",
			"capture_mode": "stopped", "time_zone": "UTC",
			"rule":      map[string]any{"frequency": "daily", "hour": 3, "minute": 15},
			"vm_ids":    []string{"6199dc4e-dd2a-45c2-a5d6-9c9f76304b43"},
			"retention": map[string]any{"keep_latest": 3}, "revision": 1,
		},
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("policy upsert without cluster_id: %d %s", w.Code, w.Body.String())
	}
	pol := <-seen
	if pol.ClusterID != "" {
		t.Fatalf("request must omit cluster_id; got %q", pol.ClusterID)
	}
	if err := pol.Valid(); err != nil {
		t.Fatalf("lab policy shape must validate: %v", err)
	}
}

// The previous release's name for the number of backups at once still works for one release; any
// other unknown limit is refused.
func TestBackupPolicyUpsertLimitNames(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	upsert := func(limits map[string]any) int {
		return callLocal(s, http.MethodPost, "/api/local/v1/cluster/backup-policies", map[string]any{
			"operation_id": "polu-limit",
			"policy": map[string]any{
				"id": "pol-1", "schedule_id": "sch-1", "name": "Nightly", "enabled": true, "repository_id": "repo-1",
				"capture_mode": "stopped", "time_zone": "UTC", "rule": map[string]any{"frequency": "daily", "hour": 3},
				"vm_ids": []string{"6199dc4e-dd2a-45c2-a5d6-9c9f76304b43"}, "retention": map[string]any{"keep_latest": 3},
				"limits": limits, "revision": 1,
			},
		}, cookie, csrf, "https://core.test").Code
	}
	seen := make(chan int, 4)
	go func() {
		for request := range requests {
			seen <- request.Command.BackupPolicy.Limits.MaxConcurrent
			request.Reply <- agent.BackupResponse{Result: &protocol.Result{OperationID: "polu-limit", Status: "succeeded"}, Policy: request.Command.BackupPolicy}
		}
	}()
	for _, name := range []string{"max_concurrent", "max_concurrent_per_host"} {
		if code := upsert(map[string]any{name: 5}); code != http.StatusOK {
			t.Fatalf("%s: %d", name, code)
		}
		if got := <-seen; got != 5 {
			t.Fatalf("%s reached Core as %d", name, got)
		}
	}
	for _, limits := range []map[string]any{{"max_concurent": 5}, {"max_concurrent": 33}} {
		if code := upsert(limits); code != http.StatusBadRequest {
			t.Fatalf("%v: %d, want 400", limits, code)
		}
	}
}

func TestBackupRestoreRejectsUnsafeVMID(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/backup-restore", map[string]string{
		"operation_id": "restore-unsafe", "repository_id": "repo-1", "recovery_point_id": "point-1",
		"new_vm_id": "../../outside", "new_vm_name": "Restored", "storage_id": "storage-1",
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("unsafe restore ID: %d %s", w.Code, w.Body.String())
	}
}

func TestOrphanedBackupRoutes(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	base := "/api/local/v1/cluster/backup-repositories/repo-1/"
	body := map[string]any{"operation_id": "orphans-1", "vm_ids": []string{"vm-gone"}, "confirmation": "delete 2 backups", "recovery_points": 2}
	for _, path := range []string{base + "orphans", "/api/local/v1/cluster/backup-orphan-cleanups/orphans-1"} {
		if w := callLocal(s, http.MethodGet, path, nil, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s = %d", path, w.Code)
		}
	}
	cookie, csrf := loginLocal(t, s)
	if w := callLocal(s, http.MethodPost, base+"orphan-cleanups", body, cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("cleanup without csrf = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, base+"orphan-cleanups", map[string]any{"operation_id": "orphans-1", "recovery_points": 2}, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("cleanup without VMs = %d", w.Code)
	}
	seen := make(chan agent.BackupRequest, 3)
	go func() {
		for i := 0; i < 3; i++ {
			request := <-requests
			seen <- request
			request.Reply <- agent.BackupResponse{Result: &protocol.Result{OperationID: "orphans-1", Status: "succeeded"},
				Orphans: &protocol.BackupOrphanQuery{RepositoryID: "repo-1"}, Cleanup: &protocol.BackupOrphanCleanup{OperationID: "orphans-1", Status: "succeeded"}}
		}
	}()
	if w := callLocal(s, http.MethodPost, base+"orphan-cleanups", body, cookie, csrf, "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("cleanup = %d %s", w.Code, w.Body.String())
	}
	if request := <-seen; request.Command.Kind != "backup-orphan-cleanup" || request.Command.OrphanCleanup.RepositoryID != "repo-1" || request.Command.OrphanCleanup.VMIDs[0] != "vm-gone" {
		t.Fatalf("cleanup command %+v", request.Command)
	}
	if w := callLocal(s, http.MethodGet, base+"orphans", nil, cookie, "", "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("orphans = %d %s", w.Code, w.Body.String())
	}
	if request := <-seen; request.List != "orphans" || request.RepositoryID != "repo-1" {
		t.Fatalf("orphans request %+v", request)
	}
	if w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/backup-orphan-cleanups/orphans-1", nil, cookie, "", "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("cleanup result = %d %s", w.Code, w.Body.String())
	}
	if request := <-seen; request.List != "orphan-cleanup" || request.OperationID != "orphans-1" {
		t.Fatalf("result request %+v", request)
	}
}

// A reply that carries no result must not be served as a 200 "null".
func TestBackupDestructiveRoutesRefuseEmptyReply(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	go func() {
		for request := range requests {
			request.Reply <- agent.BackupResponse{}
		}
	}()
	cookie, csrf := loginLocal(t, s)
	for name, route := range map[string]struct {
		path string
		body map[string]any
	}{
		"forget": {"/api/local/v1/cluster/backup-repositories/repo-1/forget", map[string]any{"operation_id": "forget-1", "confirmation": "Primary"}},
		"orphan-cleanup": {"/api/local/v1/cluster/backup-repositories/repo-1/orphan-cleanups",
			map[string]any{"operation_id": "orphans-1", "vm_ids": []string{"vm-gone"}, "confirmation": "delete 2 backups", "recovery_points": 2}},
		"policy-delete": {"/api/local/v1/cluster/backup-policies/pol-1/delete", map[string]any{"operation_id": "policy-del-1", "confirmation": "Nightly"}},
	} {
		if w := callLocal(s, http.MethodPost, route.path, route.body, cookie, csrf, "https://core.test"); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s with an empty reply = %d %s", name, w.Code, w.Body.String())
		}
	}
}

func TestRestorePreview(t *testing.T) {
	s, a, _ := openParityMaster(t)
	const path = "/api/local/v1/cluster/backup-restore/preview"
	body := protocol.RestorePreviewRequest{HostID: a.store.State.HostID, RepositoryID: "repo-1", RecoveryPointID: "point-1", NetworkMap: protocol.RestoreNetworkMap{"lan": {Skip: true}}}
	if w := doJSON(t, s, rootReq(http.MethodPost, path, body)); w.Code != 400 {
		t.Fatalf("missing request_id: %d %s", w.Code, w.Body)
	}
	body.RequestID = "preview-1"
	if w := callLocal(s, http.MethodPost, path, body, "", "", "https://core.test"); w.Code != 401 {
		t.Fatalf("unauthenticated: %d %s", w.Code, w.Body)
	}
	if w := doJSON(t, s, rootReq(http.MethodPost, path, body)); w.Code != 409 || !strings.Contains(w.Body.String(), "repository") {
		t.Fatalf("missing repository: %d %s", w.Code, w.Body)
	}
	body.HostID = "another-host"
	if w := doJSON(t, s, rootReq(http.MethodPost, path, body)); w.Code != 409 || !strings.Contains(w.Body.String(), "selected host") {
		t.Fatalf("wrong host: %d %s", w.Code, w.Body)
	}
}
