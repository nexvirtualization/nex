// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestBackupsParityMemberReads(t *testing.T) {
	svc, a, _ := openParityMaster(t)

	// Unauthenticated -> 401.
	unauth := httptest.NewRequest(http.MethodGet, "https://core.example:9443/api/local/v1/cluster/protection-summary", nil)
	unauth.TLS = &tls.ConnectionState{}
	if w := doJSON(t, svc, unauth); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated protection-summary = %d, want 401", w.Code)
	}

	// As a member, this host still answers the backup reads from its own records.
	peerPath := filepath.Join(svc.cfg.AgentStateDir, "cluster/peer.json")
	raw, err := os.ReadFile(peerPath)
	if err != nil {
		t.Fatal(err)
	}
	var peer map[string]any
	if err := json.Unmarshal(raw, &peer); err != nil {
		t.Fatal(err)
	}
	mem, ok := peer["Membership"].(map[string]any)
	if !ok {
		mem = peer["membership"].(map[string]any)
	}
	self := mem["members"].([]any)[0].(map[string]any)
	other := map[string]any{}
	for k, v := range self {
		other[k] = v
	}
	other["host_id"], other["hostname"], other["certificate_sha256"] = "host-other-master", "master-01", strings.Repeat("ab", 32)
	if id, ok := self["sanlock_host_id"].(float64); ok {
		other["sanlock_host_id"], mem["next_sanlock_host_id"] = id+1, id+2
	}
	mem["master_host_id"] = "host-other-master"
	mem["members"] = []any{other, self}
	writeJSONFile(t, peerPath, peer)
	if m, err := agent.Membership(a.store); err != nil || m.MasterHostID != "host-other-master" {
		t.Fatalf("member membership: %+v, %v", m, err)
	}

	for _, path := range []string{
		"/api/local/v1/cluster/protection-summary",
		"/api/local/v1/cluster/backup-catalog/page",
		"/api/local/v1/cluster/backup-runs/page",
	} {
		w := doJSON(t, svc, rootReq(http.MethodGet, path, nil))
		var page struct {
			AnsweredBy string `json:"answered_by"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil ||
			strings.HasSuffix(path, "/page") && page.AnsweredBy != a.store.State.HostID {
			t.Errorf("member GET %s = %d (%s), want 200 answered by this host", path, w.Code, w.Body.String())
		}
	}
	if w := doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-repositories/repo-1/files", nil)); w.Code != http.StatusNotFound {
		t.Errorf("member GET of an unknown repository's files = %d (%s), want 404", w.Code, w.Body.String())
	}
}

func TestBackupsParityProtectionSummaryFilesAndPaging(t *testing.T) {
	svc, _, _ := openParityMaster(t)

	// Protection summary returns 200 JSON and rejects unexpected query params.
	w := doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/protection-summary?extra=1", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("protection-summary with query = %d, want 400", w.Code)
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/protection-summary", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("protection-summary = %d (%s), want 200", w.Code, w.Body.String())
	}
	var summary map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatalf("invalid protection-summary JSON: %v", err)
	}
	if _, ok := summary["vms"]; !ok {
		t.Fatalf("protection-summary missing vms key: %s", w.Body.String())
	}

	// Backups page summaries: validation + 200 answered by this host.
	window := "from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z"
	for path, status := range map[string]int{
		"/api/local/v1/cluster/backup-workloads?sort=attention&limit=5": http.StatusOK,
		"/api/local/v1/cluster/backup-activity?slots=24&" + window:      http.StatusOK,
		"/api/local/v1/cluster/backup-workloads?sort=owner":             http.StatusBadRequest,
		"/api/local/v1/cluster/backup-workloads?member_fallback=1":      http.StatusBadRequest,
		"/api/local/v1/cluster/backup-activity":                         http.StatusBadRequest,
	} {
		w = doJSON(t, svc, rootReq(http.MethodGet, path, nil))
		var answer struct {
			AnsweredBy string `json:"answered_by"`
		}
		if w.Code != status || status == http.StatusOK && (json.Unmarshal(w.Body.Bytes(), &answer) != nil || answer.AnsweredBy == "") {
			t.Fatalf("GET %s = %d (%s), want %d", path, w.Code, w.Body.String(), status)
		}
	}

	// Backup catalog page: validation + 200 + stale generation 409.
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-catalog/page?unknown=1", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("catalog page unknown param = %d, want 400", w.Code)
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-catalog/page?cursor=-1", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("catalog page negative cursor = %d, want 400", w.Code)
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-catalog/page?generation="+strings.Repeat("a", 64), nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("catalog page generation without cursor = %d, want 400", w.Code)
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-catalog/page", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("catalog page = %d (%s), want 200", w.Code, w.Body.String())
	}
	var catPage protocol.BackupCatalogPage
	if err := json.Unmarshal(w.Body.Bytes(), &catPage); err != nil {
		t.Fatal(err)
	}
	if catPage.Generation == "" {
		t.Fatalf("expected non-empty generation in catalog page: %+v", catPage)
	}
	// Stale generation with cursor -> 409 JSON.
	badGen := strings.Repeat("0", 64)
	if badGen == catPage.Generation {
		badGen = strings.Repeat("1", 64)
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-catalog/page?cursor=0&generation="+badGen, nil))
	if w.Code != http.StatusConflict {
		t.Fatalf("catalog page stale generation = %d (%s), want 409", w.Code, w.Body.String())
	}

	// Backup runs page: validation + 200 + stale generation 409.
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-runs/page?bad=1", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("runs page unknown param = %d, want 400", w.Code)
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-runs/page", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("runs page = %d (%s), want 200", w.Code, w.Body.String())
	}
	var runPage protocol.BackupRunPage
	if err := json.Unmarshal(w.Body.Bytes(), &runPage); err != nil {
		t.Fatal(err)
	}
	if runPage.Generation == "" {
		t.Fatalf("expected non-empty generation in runs page: %+v", runPage)
	}

	// Backup repository files: query validation + JSON 404 for unknown repo.
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-repositories/repo-1/files?path=../escape", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("files traversal = %d (%s), want 400", w.Code, w.Body.String())
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-repositories/repo-1/files?read=2", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("files read=2 = %d (%s), want 400", w.Code, w.Body.String())
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/backup-repositories/repo-missing/files", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("files missing repo = %d (%s), want 404", w.Code, w.Body.String())
	}
	var errBody map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &errBody); err != nil || errBody["error"] == "" {
		t.Fatalf("expected JSON error body for missing repo files, got: %s", w.Body.String())
	}
}

func TestBackupsParityRepoCredentialsBackupOwnerRestoreTargetAndReadiness(t *testing.T) {
	svc, a, m := openParityMaster(t)

	// Intercept backup requests via mock channel while keeping a.store initialized on disk.
	received := make(chan agent.BackupRequest, 8)
	startMockHandoffAgent(t, svc.cfg.AgentStateDir, func(ra *runningAgent) {
		ra.hostID = ra.store.State.HostID
	}, func(ra *runningAgent, stop <-chan struct{}) {
		for {
			select {
			case <-stop:
				return
			case req := <-ra.backupRequests:
				received <- req
				res := &protocol.Result{OperationID: req.Command.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}
				var repo *protocol.BackupRepository
				if req.Command.BackupRepository != nil {
					cp := *req.Command.BackupRepository
					repo = &cp
				}
				req.Reply <- agent.BackupResponse{Result: res, Repository: repo}
			}
		}
	})

	// Non-NFS repositories require a credential reference.
	s3NoCred := map[string]any{
		"operation_id": "op-s3-nocred",
		"repository": map[string]any{
			"id":        "repo-s3-1",
			"name":      "S3 Lab",
			"site_name": "Home",
			"kind":      "s3",
			"s3_source": map[string]any{"endpoint": "https://objects.example.test", "bucket": "nex"},
		},
	}
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/backup-repositories", s3NoCred)); w.Code != http.StatusBadRequest {
		t.Fatalf("S3 repo without credential_ref = %d (%s), want 400", w.Code, w.Body.String())
	}
	s3WithCred := map[string]any{
		"operation_id": "op-s3-cred",
		"repository": map[string]any{
			"id":             "repo-s3-1",
			"name":           "S3 Lab",
			"site_name":      "Home",
			"kind":           "s3",
			"credential_ref": "rcpt-s3-01",
			"s3_source":      map[string]any{"endpoint": "https://objects.example.test", "bucket": "nex"},
		},
	}
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/backup-repositories", s3WithCred)); w.Code != http.StatusOK {
		t.Fatalf("S3 repo with credential_ref = %d (%s), want 200", w.Code, w.Body.String())
	}
	got := <-received
	if got.Command.BackupRepository.CredentialRef != "rcpt-s3-01" || got.Command.BackupRepository.Kind != "s3" {
		t.Fatalf("unexpected S3 command: %+v", got.Command.BackupRepository)
	}

	// A demoted master can have stale VM records. Let Core refuse a nonlocal
	// VM and identify its owner.
	memberHostID := "host-member-02"
	vmID := "11111111-1111-4111-8111-111111111111"
	writeJSONFile(t, filepath.Join(svc.cfg.AgentStateDir, "cluster/vms.json"), map[string]any{
		"vms": map[string]any{
			vmID: map[string]any{
				"cluster_id": m.ClusterID,
				"vm_id":      vmID,
				"host_id":    memberHostID,
				"state":      "running",
				"spec":       map[string]any{"id": vmID, "cluster_id": m.ClusterID, "host_id": memberHostID, "name": "member-vm"},
			},
		},
	})
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/vms/"+vmID+"/backup", map[string]any{
		"operation_id": "op-bkp-member", "repository_id": "repo-s3-1",
	})); w.Code != http.StatusAccepted {
		t.Fatalf("member VM backup-now = %d (%s), want 202", w.Code, w.Body.String())
	}
	got = <-received
	if got.Command.VM.HostID != a.store.State.HostID {
		t.Fatalf("backup-now VM.HostID = %q, want this host %q", got.Command.VM.HostID, a.store.State.HostID)
	}

	// Restore as new keeps the target host and requires distinct operation and recovery point IDs.
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/backup-restore", map[string]any{
		"operation_id": "rp-same", "repository_id": "repo-s3-1", "recovery_point_id": "rp-same",
		"new_vm_id": "22222222-2222-4222-8222-222222222222", "new_vm_name": "restored", "storage_id": "sr-1", "host_id": memberHostID,
	})); w.Code != http.StatusBadRequest {
		t.Fatalf("restore-as-new op==rp = %d, want 400", w.Code)
	}
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/backup-restore", map[string]any{
		"operation_id": "op-restore-member", "repository_id": "repo-s3-1", "recovery_point_id": "rp-1",
		"new_vm_id": "22222222-2222-4222-8222-222222222222", "new_vm_name": "restored", "storage_id": "sr-1", "host_id": memberHostID,
	})); w.Code != http.StatusAccepted {
		t.Fatalf("restore-as-new target host = %d (%s), want 202", w.Code, w.Body.String())
	}
	got = <-received
	if got.Command.Restore.HostID != memberHostID {
		t.Fatalf("restore-as-new Restore.HostID = %q, want %q", got.Command.Restore.HostID, memberHostID)
	}

	// Both restore modes check readiness up front when applied storage exists.
	seedLocalStorage(t, svc.cfg.AgentStateDir, m.ClusterID, a.store.State.HostID, "sr-local-master", "Local Master", filepath.Join(t.TempDir(), "local-sr"))
	// A replace runs on this host, where sr-local-master is ready.
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/backup-restore-replace", map[string]any{
		"operation_id": "op-replace-ready", "host_id": a.store.State.HostID,
		"repository_id": "repo-s3-1", "recovery_point_id": "rp-1",
		"original_vm_id": vmID, "storage_id": "sr-local-master", "confirm_replace": true,
	})); w.Code != http.StatusAccepted {
		t.Fatalf("restore-replace on ready storage = %d (%s), want 202", w.Code, w.Body.String())
	}
	<-received
}

func TestBackupsParitySnapshotsBulkDeleteCloneNetworksAndOwnerRouting(t *testing.T) {
	svc, _, m := openParityMaster(t)
	received := make(chan agent.SnapshotRequest, 8)
	startMockHandoffAgent(t, svc.cfg.AgentStateDir, func(ra *runningAgent) {
		ra.hostID = ra.store.State.HostID
	}, func(ra *runningAgent, stop <-chan struct{}) {
		for {
			select {
			case <-stop:
				return
			case req := <-ra.snapshotRequests:
				received <- req
				req.Reply <- agent.SnapshotResponse{
					Result: &protocol.Result{OperationID: req.Command.OperationID, Status: "pending", ObservedAt: time.Now().UTC()},
				}
			}
		}
	})

	localVM := "33333333-3333-4333-8333-333333333333"

	// Bulk delete validation: empty list -> 400, op collides with snapshot_id -> 400, valid -> 202.
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/vms/"+localVM+"/snapshots/delete", map[string]any{
		"operation_id": "op-bulk-empty", "snapshot_ids": []string{},
	})); w.Code != http.StatusBadRequest {
		t.Fatalf("bulk delete empty = %d, want 400", w.Code)
	}
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/vms/"+localVM+"/snapshots/delete", map[string]any{
		"operation_id": "snap-1", "snapshot_ids": []string{"snap-1", "snap-2"},
	})); w.Code != http.StatusBadRequest {
		t.Fatalf("bulk delete op==snap = %d, want 400", w.Code)
	}
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/vms/"+localVM+"/snapshots/delete", map[string]any{
		"operation_id": "op-bulk-ok", "snapshot_ids": []string{"snap-1", "snap-2"},
	})); w.Code != http.StatusAccepted {
		t.Fatalf("bulk delete valid = %d (%s), want 202", w.Code, w.Body.String())
	}
	got := <-received
	if got.Command.Kind != "snapshot-delete" || !slices.Equal(got.Command.Snapshot.SnapshotIDs, []string{"snap-1", "snap-2"}) {
		t.Fatalf("unexpected bulk delete command: %+v", got.Command)
	}

	// Snapshot clone passes network_ids through (including empty string to leave a NIC detached).
	if w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/vms/"+localVM+"/snapshots/snap-1/clone", map[string]any{
		"operation_id": "op-clone-nets",
		"new_vm_id":    "44444444-4444-4444-8444-444444444444",
		"new_vm_name":  "cloned-vm",
		"storage_id":   "sr-1",
		"network_ids":  []string{"net-1", ""},
	})); w.Code != http.StatusAccepted {
		t.Fatalf("clone with network_ids = %d (%s), want 202", w.Code, w.Body.String())
	}
	got = <-received
	if got.Command.Kind != "snapshot-clone" || !slices.Equal(got.Command.Snapshot.Clone.NetworkIDs, []string{"net-1", ""}) {
		t.Fatalf("unexpected clone command: %+v", got.Command.Snapshot.Clone)
	}

	// Member VM owner routing: when a VM is owned by a member whose peer is unreachable,
	// snapshot commands & release-retained attempt peer forwarding instead of local snapshotRequests.
	memberVM := "55555555-5555-4555-8555-555555555555"
	memberHostID := "host-member-remote"
	writeJSONFile(t, filepath.Join(svc.cfg.AgentStateDir, "cluster/vms.json"), map[string]any{
		"vms": map[string]any{
			memberVM: map[string]any{
				"cluster_id": m.ClusterID,
				"vm_id":      memberVM,
				"host_id":    memberHostID,
				"state":      "stopped",
				"spec":       map[string]any{"id": memberVM, "cluster_id": m.ClusterID, "host_id": memberHostID, "name": "remote-vm"},
			},
		},
	})
	// The target is absent from membership, so a 409 distinguishes peer forwarding
	// from local snapshot handling.
	for _, tc := range []struct {
		name string
		path string
		body map[string]any
	}{
		{"create", "/api/local/v1/cluster/vms/" + memberVM + "/snapshots", map[string]any{"operation_id": "op-m-create", "name": "s1"}},
		{"revert", "/api/local/v1/cluster/vms/" + memberVM + "/snapshots/snap-1/revert", map[string]any{"operation_id": "op-m-revert"}},
		{"delete", "/api/local/v1/cluster/vms/" + memberVM + "/snapshots/snap-1/delete", map[string]any{"operation_id": "op-m-delete"}},
		{"bulk-delete", "/api/local/v1/cluster/vms/" + memberVM + "/snapshots/delete", map[string]any{"operation_id": "op-m-bulk", "snapshot_ids": []string{"snap-1"}}},
		{"clone", "/api/local/v1/cluster/vms/" + memberVM + "/snapshots/snap-1/clone", map[string]any{"operation_id": "op-m-clone", "new_vm_id": "66666666-6666-4666-8666-666666666666", "new_vm_name": "c", "storage_id": "sr-1"}},
		{"release-retained", "/api/local/v1/cluster/vms/" + memberVM + "/release-retained", map[string]any{"operation_id": "op-m-release", "confirmation": "remote-vm"}},
	} {
		w := doJSON(t, svc, rootReq(http.MethodPost, tc.path, tc.body))
		if w.Code != http.StatusConflict {
			t.Errorf("member owner routing %s = %d (%s), want 409 from peer lookup", tc.name, w.Code, w.Body.String())
		}
	}
	// Confirm nothing leaked to local snapshotRequests.
	select {
	case leaked := <-received:
		t.Fatalf("member VM snapshot leaked to local snapshotRequests: %+v", leaked)
	default:
	}
}
