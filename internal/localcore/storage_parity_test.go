// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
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
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type storageParityCluster struct {
	t            *testing.T
	masterSvc    *Service
	masterCfg    Config
	masterCookie string
	masterCSRF   string
	masterHostID string
	clusterID    string

	memberSvc    *Service
	memberCfg    Config
	memberCookie string
	memberCSRF   string
	memberHostID string
	memberPeer   *httptest.Server
}

func newStorageParityCluster(t *testing.T) *storageParityCluster {
	t.Helper()
	c := setupParityCluster(t)
	handoffAgents.Lock()
	masterAgent, err := getHandoffAgent(c.masterCfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Start mock command journal loop on master so submitClusterCommand works without starting full agent.Run.
	startTestJournalLoop(t, c.masterCfg.AgentStateDir, masterAgent.store)

	masterCookie, masterCSRF := loginLocal(t, c.master)
	memberCookie, memberCSRF := loginLocal(t, c.member)

	return &storageParityCluster{
		t:            t,
		masterSvc:    c.master,
		masterCfg:    c.masterCfg,
		masterCookie: masterCookie,
		masterCSRF:   masterCSRF,
		masterHostID: c.masterHostID,
		clusterID:    c.clusterID,
		memberSvc:    c.member,
		memberCfg:    c.memberCfg,
		memberCookie: memberCookie,
		memberCSRF:   memberCSRF,
		memberHostID: c.memberHostID,
		memberPeer:   c.memberPeer,
	}
}

func startTestJournalLoop(t *testing.T, stateDir string, st *agent.Store) {
	t.Helper()
	t.Cleanup(agent.AllowDirectPeerCommandsForTests(stateDir))
	startMockHandoffAgent(t, stateDir, nil, func(a *runningAgent, stop <-chan struct{}) {
		for {
			select {
			case <-stop:
				return
			case req := <-a.clusterCommands:
				if req.Command == nil {
					op, found, _ := agent.GetJournal(context.Background(), st, req.OperationID)
					if !found {
						req.Reply <- agent.ClusterCommandResponse{Err: agent.ErrClusterCommandNotFound}
					} else {
						req.Reply <- agent.ClusterCommandResponse{
							Operation: agent.ClusterOperation{
								OperationID: op.OperationID,
								Kind:        op.Kind,
								Status:      op.Status,
								Error:       op.Error,
							},
						}
					}
					continue
				}
				op, replayed, admitErr := agent.AdmitLocalHostCommand(context.Background(), st, *req.Command)
				req.Reply <- agent.ClusterCommandResponse{Operation: op, Replayed: replayed, Err: admitErr}
			}
		}
	})
}

func seedLocalStorage(t *testing.T, agentStateDir, clusterID, hostID, repoID, name, dir string) protocol.StorageRegistration {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(agentStateDir, vmhost.JournalDir)
	if err := os.MkdirAll(managedDir, 0700); err != nil {
		t.Fatal(err)
	}
	opID := "seed-storage-" + repoID
	reg := protocol.StorageRegistration{
		ID:           repoID,
		ClusterID:    clusterID,
		HostID:       hostID,
		Name:         name,
		Path:         dir,
		Kind:         protocol.StorageKindLocal,
		OperationID:  opID,
		Status:       "succeeded",
		Capabilities: protocol.StorageCapabilities{ISO: true},
		Access: protocol.StorageAccess{
			Status:     "healthy",
			Readable:   true,
			Writable:   true,
			ObservedAt: time.Now().UTC(),
		},
	}
	cmd := protocol.Command{
		OperationID: opID,
		Kind:        "storage-register",
		Storage:     &reg,
	}
	raw, err := json.Marshal(map[string]any{
		"command":         cmd,
		"applied_storage": reg,
		"result": protocol.Result{
			OperationID: opID,
			Status:      "succeeded",
			ObservedAt:  time.Now().UTC(),
		},
		"stage": "complete",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDir, opID+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(managedDir)
	repos, _ := engine.AppliedStorage()
	for _, r := range repos {
		if r.ID == repoID {
			return r
		}
	}
	t.Fatalf("seeded storage %s not found in AppliedStorage", repoID)
	return protocol.StorageRegistration{}
}

func TestStorageParityAuthAndMemberRefusal(t *testing.T) {
	pc := newStorageParityCluster(t)

	if w := callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/storage", nil, "", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET storage: got %d want 401", w.Code)
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", map[string]any{}, pc.masterCookie, pc.masterCSRF, "https://evil.test"); w.Code != http.StatusForbidden {
		t.Fatalf("bad origin POST storage: got %d want 403", w.Code)
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", map[string]any{}, pc.masterCookie, "wrong-csrf", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("bad csrf POST storage: got %d want 403", w.Code)
	}

	// A member rejects master-only routes with 409.
	memberCalls := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/local/v1/cluster/storage", nil},
		{http.MethodPost, "/api/local/v1/cluster/storage", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/storage/repo-1/recheck", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/storage/repo-1/import-vms", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/storage/repo-1/files", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/storage/abandon-initialization", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/hosts/" + pc.memberHostID + "/storage/discover", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/storage/zfs/provision", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/storage/zfs/replace", map[string]any{}},
	}
	for _, tc := range memberCalls {
		w := callLocal(pc.memberSvc, tc.method, tc.path, tc.body, pc.memberCookie, pc.memberCSRF, "https://core.test")
		if w.Code != http.StatusConflict {
			t.Fatalf("member %s %s: got %d want 409 (%s)", tc.method, tc.path, w.Code, w.Body)
		}
	}
}

func TestStorageParityListRegisterLifecycleAndForwarding(t *testing.T) {
	pc := newStorageParityCluster(t)

	masterDir := filepath.Join(t.TempDir(), "master-repo")
	memberDir := filepath.Join(t.TempDir(), "member-repo")
	masterRepo := seedLocalStorage(t, pc.masterCfg.AgentStateDir, pc.clusterID, pc.masterHostID, "repo-master-1", "master-local", masterDir)
	memberRepo := seedLocalStorage(t, pc.memberCfg.AgentStateDir, pc.clusterID, pc.memberHostID, "repo-member-1", "member-local", memberDir)

	// GET /api/local/v1/cluster/storage merges master + member-local storage over mTLS.
	w := callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/storage", nil, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("GET cluster/storage: %d %s", w.Code, w.Body)
	}
	var view clusterStorageView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if !view.MemberLocalReported || len(view.MemberErrors) != 0 {
		t.Fatalf("expected member_local_reported=true and no member_errors: %+v", view)
	}
	if !slices.ContainsFunc(view.Repositories, func(r protocol.StorageRegistration) bool { return r.ID == masterRepo.ID && r.HostID == pc.masterHostID }) {
		t.Fatalf("master repo missing from list: %+v", view.Repositories)
	}
	if !slices.ContainsFunc(view.Repositories, func(r protocol.StorageRegistration) bool { return r.ID == memberRepo.ID && r.HostID == pc.memberHostID }) {
		t.Fatalf("member repo missing from list: %+v", view.Repositories)
	}

	// Validation 400s on POST /api/local/v1/cluster/storage.
	badCases := []map[string]any{
		{"request_id": "bad id!", "cluster_id": pc.clusterID, "host_id": pc.masterHostID, "name": "x", "kind": "local", "path": "/srv/a"},
		{"request_id": "req-wrong-cluster", "cluster_id": "other-cluster", "host_id": pc.masterHostID, "name": "x", "kind": "local", "path": "/srv/a"},
		{"request_id": "req-shared-member", "cluster_id": pc.clusterID, "host_id": pc.memberHostID, "name": "nfs-bad", "kind": "nfs", "source": map[string]any{"nfs": map[string]any{"server": "nas.example.test", "export": "/vms"}}},
		{"request_id": "req-shared-import-member", "cluster_id": pc.clusterID, "host_id": pc.memberHostID, "name": "nfs-bad", "kind": "nfs", "source": map[string]any{"nfs": map[string]any{"server": "nas.example.test", "export": "/vms"}}, "import": map[string]any{"confirmation": "IMPORT nas.example.test:/vms"}},
		{"request_id": "req-zfs-import-unconfirmed", "cluster_id": pc.clusterID, "host_id": pc.memberHostID, "name": "tank", "kind": "zfs", "source": map[string]any{"zfs": map[string]any{"pool": "tank"}}, "import": map[string]any{"confirmation": "IMPORT other"}},
		{"request_id": "req-smb-no-cred", "cluster_id": pc.clusterID, "host_id": pc.masterHostID, "name": "smb-bad", "kind": "smb", "source": map[string]any{"smb": map[string]any{"server": "nas.example.test", "share": "vms"}}},
		{"request_id": "req-unknown-field", "cluster_id": pc.clusterID, "host_id": pc.masterHostID, "name": "x", "extra": 1},
	}
	for i, bc := range badCases {
		w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", bc, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad register case %d: got %d want 400 (%s)", i, w.Code, w.Body)
		}
	}

	// Register NFS on master (202 -> exact replay 200 -> changed input 409).
	nfsBody := map[string]any{
		"request_id": "req-reg-nfs-01",
		"cluster_id": pc.clusterID,
		"host_id":    pc.masterHostID,
		"name":       "lab-nfs",
		"kind":       "nfs",
		"source":     map[string]any{"nfs": map[string]any{"server": "nas.example.test", "export": "/export/vms"}},
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", nfsBody, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("register NFS: got %d want 202 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", nfsBody, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("register NFS replay: got %d want 200 (%s)", w.Code, w.Body)
	}
	nfsChanged := map[string]any{
		"request_id": "req-reg-nfs-01",
		"cluster_id": pc.clusterID,
		"host_id":    pc.masterHostID,
		"name":       "other-name",
		"kind":       "nfs",
		"source":     map[string]any{"nfs": map[string]any{"server": "nas.example.test", "export": "/export/vms"}},
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", nfsChanged, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("register NFS conflict: got %d want 409 (%s)", w.Code, w.Body)
	}

	// Register local storage on member -> forwarded over mTLS to member's journal (202 -> replay 200).
	memberReg := map[string]any{
		"request_id": "req-reg-member-local-01",
		"cluster_id": pc.clusterID,
		"host_id":    pc.memberHostID,
		"name":       "member-extra",
		"kind":       "local",
		"path":       "/srv/extra",
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", memberReg, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("register member local: got %d want 202 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", memberReg, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("register member local replay: got %d want 200 (%s)", w.Code, w.Body)
	}
	// Existing data on a member's own disks is imported on that member.
	for _, imp := range []map[string]any{
		{"request_id": "req-import-member-pool", "cluster_id": pc.clusterID, "host_id": pc.memberHostID, "name": "member-tank", "kind": "zfs",
			"source": map[string]any{"zfs": map[string]any{"pool": "tank"}}, "import": map[string]any{"confirmation": "IMPORT tank", "former_host_powered_off": true}},
		{"request_id": "req-import-member-disk", "cluster_id": pc.clusterID, "host_id": pc.memberHostID, "name": "member-disk", "kind": "local",
			"import": map[string]any{"confirmation": "IMPORT 3f1c2b4a-8d7e-4f6a-9b5c-1e2d3c4b5a69", "filesystem_uuid": "3f1c2b4a-8d7e-4f6a-9b5c-1e2d3c4b5a69"}},
	} {
		if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage", imp, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
			t.Fatalf("import %s on member: got %d want 202 (%s)", imp["request_id"], w.Code, w.Body)
		}
	}

	// Lifecycle: wrong generation -> 409, unknown repo -> 404, valid recheck/update/detach on master & member.
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+masterRepo.ID+"/recheck", map[string]any{
		"request_id":          "req-recheck-bad-gen",
		"cluster_id":          pc.clusterID,
		"host_id":             pc.masterHostID,
		"expected_generation": masterRepo.Generation + 9,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("wrong gen recheck: got %d want 409 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/no-such-repo/detach", map[string]any{
		"request_id":          "req-detach-missing",
		"cluster_id":          pc.clusterID,
		"host_id":             pc.masterHostID,
		"expected_generation": 1,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing repo detach: got %d want 404 (%s)", w.Code, w.Body)
	}
	updBody := map[string]any{
		"request_id":          "req-update-master-01",
		"cluster_id":          pc.clusterID,
		"host_id":             pc.masterHostID,
		"expected_generation": masterRepo.Generation,
		"registration": map[string]any{
			"name": "master-renamed",
			"kind": "local",
			"path": masterDir,
		},
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+masterRepo.ID+"/update", updBody, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("update master repo: got %d want 202 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+masterRepo.ID+"/update", updBody, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("update master repo replay: got %d want 200 (%s)", w.Code, w.Body)
	}
	// Member lifecycle recheck forwarded to member.
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+memberRepo.ID+"/recheck", map[string]any{
		"request_id":          "req-recheck-member-01",
		"cluster_id":          pc.clusterID,
		"host_id":             pc.memberHostID,
		"expected_generation": memberRepo.Generation,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("member recheck: got %d want 202 (%s)", w.Code, w.Body)
	}

	// Import VMs from a local repo is queued to the master, which keeps or refuses its record.
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+masterRepo.ID+"/import-vms", map[string]any{
		"request_id": "req-import-local",
		"cluster_id": pc.clusterID,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("import-vms on local: got %d want 202 (%s)", w.Code, w.Body)
	}
	// So is an import from a member's own repository, whose record that member keeps.
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+memberRepo.ID+"/import-vms", map[string]any{
		"request_id": "req-import-member-local",
		"cluster_id": pc.clusterID,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("import-vms on a member's local repo: got %d want 202 (%s)", w.Code, w.Body)
	}

	// Abandon initialization returns 200 ClusterResult (status=failed when init not found).
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/abandon-initialization", map[string]any{
		"request_id": "init-missing-01",
		"cluster_id": pc.clusterID,
		"host_id":    pc.masterHostID,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("abandon-initialization: got %d want 200 (%s)", w.Code, w.Body)
	}
	var abRes protocol.ClusterResult
	if err := json.Unmarshal(w.Body.Bytes(), &abRes); err != nil || abRes.Status != "failed" {
		t.Fatalf("unexpected abandon result: %+v err=%v", abRes, err)
	}
}

func TestStorageParityFilesDiscoveryZFSAndCredentials(t *testing.T) {
	t.Cleanup(vmhost.StorageFilesAccessForTests())
	pc := newStorageParityCluster(t)

	masterDir := filepath.Join(t.TempDir(), "master-files")
	memberDir := filepath.Join(t.TempDir(), "member-files")
	masterRepo := seedLocalStorage(t, pc.masterCfg.AgentStateDir, pc.clusterID, pc.masterHostID, "repo-files-m", "files-master", masterDir)
	memberRepo := seedLocalStorage(t, pc.memberCfg.AgentStateDir, pc.clusterID, pc.memberHostID, "repo-files-w", "files-member", memberDir)

	// The same file operations must work locally and over mTLS to a member.
	for _, tc := range []struct {
		label  string
		repoID string
		hostID string
	}{
		{"master", masterRepo.ID, pc.masterHostID},
		{"member", memberRepo.ID, pc.memberHostID},
	} {
		// Invalid path -> 400
		w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+tc.repoID+"/files", map[string]any{
			"host_id": tc.hostID,
			"action":  "list",
			"path":    "../escape",
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s invalid path: got %d want 400 (%s)", tc.label, w.Code, w.Body)
		}
		// mkdir
		w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+tc.repoID+"/files", map[string]any{
			"host_id": tc.hostID,
			"action":  "mkdir",
			"path":    "sub-folder",
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusOK {
			t.Fatalf("%s mkdir: got %d want 200 (%s)", tc.label, w.Code, w.Body)
		}
		// list
		w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+tc.repoID+"/files", map[string]any{
			"host_id": tc.hostID,
			"action":  "list",
			"path":    "",
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusOK {
			t.Fatalf("%s list: got %d want 200 (%s)", tc.label, w.Code, w.Body)
		}
		var listRes protocol.StorageFilesResult
		if err := json.Unmarshal(w.Body.Bytes(), &listRes); err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(listRes.Entries, func(e protocol.StorageFileEntry) bool { return e.Name == "sub-folder" }) {
			t.Fatalf("%s list missing sub-folder: %+v", tc.label, listRes.Entries)
		}
		// inspect
		w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+tc.repoID+"/files", map[string]any{
			"host_id": tc.hostID,
			"action":  "inspect",
			"path":    "sub-folder",
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusOK {
			t.Fatalf("%s inspect: got %d want 200 (%s)", tc.label, w.Code, w.Body)
		}
		var inspRes protocol.StorageFilesResult
		if err := json.Unmarshal(w.Body.Bytes(), &inspRes); err != nil || len(inspRes.Entries) != 1 || inspRes.Entries[0].Identity == "" {
			t.Fatalf("%s inspect unexpected: %+v err=%v", tc.label, inspRes, err)
		}
		// delete without confirm -> 400
		w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+tc.repoID+"/files", map[string]any{
			"host_id":  tc.hostID,
			"action":   "delete",
			"path":     "sub-folder",
			"identity": inspRes.Entries[0].Identity,
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s delete missing confirm: got %d want 400", tc.label, w.Code)
		}
		// the confirmation for a VM waiting to be recovered is only for its folder -> 400
		w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+tc.repoID+"/files", map[string]any{
			"host_id":            tc.hostID,
			"action":             "delete",
			"path":               "sub-folder",
			"confirm":            "sub-folder",
			"identity":           inspRes.Entries[0].Identity,
			"discard_waiting_vm": true,
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "choose the whole folder of the VM that is waiting to be recovered") {
			t.Fatalf("%s delete with a misplaced confirmation: got %d (%s)", tc.label, w.Code, w.Body)
		}
		// delete with confirm + identity -> 200
		w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/"+tc.repoID+"/files", map[string]any{
			"host_id":  tc.hostID,
			"action":   "delete",
			"path":     "sub-folder",
			"confirm":  "sub-folder",
			"identity": inspRes.Entries[0].Identity,
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusOK {
			t.Fatalf("%s delete: got %d want 200 (%s)", tc.label, w.Code, w.Body)
		}
	}

	// Only the cluster route forwards discovery. Members reject iSCSI discovery.
	w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/discover", map[string]any{
		"request_id": "disc-wrong-host",
		"cluster_id": pc.clusterID,
		"host_id":    pc.memberHostID,
		"kind":       "local",
		"path":       memberDir,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("self discover for member: got %d want 400 (%s)", w.Code, w.Body)
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/discover", map[string]any{
		"request_id": "disc-self-01",
		"cluster_id": pc.clusterID,
		"host_id":    pc.masterHostID,
		"kind":       "local",
		"path":       masterDir,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("self discover: got %d want 200 (%s)", w.Code, w.Body)
	}
	var discRes protocol.StorageDiscoveryResult
	if err := json.Unmarshal(w.Body.Bytes(), &discRes); err != nil || discRes.RequestID != "disc-self-01" || discRes.HostID != pc.masterHostID {
		t.Fatalf("unexpected self discover result: %+v err=%v", discRes, err)
	}
	// Cluster host discover forwarded to member.
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/hosts/"+pc.memberHostID+"/storage/discover", map[string]any{
		"request_id": "disc-member-01",
		"cluster_id": pc.clusterID,
		"host_id":    pc.memberHostID,
		"kind":       "local",
		"path":       memberDir,
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("member discover: got %d want 200 (%s)", w.Code, w.Body)
	}
	discRes = protocol.StorageDiscoveryResult{}
	if err := json.Unmarshal(w.Body.Bytes(), &discRes); err != nil || discRes.RequestID != "disc-member-01" || discRes.HostID != pc.memberHostID {
		t.Fatalf("unexpected member discover result: %+v err=%v", discRes, err)
	}
	// A scan for existing data applies to Local and ZFS storage on either route.
	for _, route := range []string{"/api/local/v1/storage/discover", "/api/local/v1/cluster/hosts/" + pc.memberHostID + "/storage/discover"} {
		host := pc.masterHostID
		if strings.Contains(route, "/hosts/") {
			host = pc.memberHostID
		}
		w = callLocal(pc.masterSvc, http.MethodPost, route, map[string]any{
			"request_id": "disc-import-nfs",
			"cluster_id": pc.clusterID,
			"host_id":    host,
			"kind":       "nfs",
			"server":     "nas.example.test",
			"import":     true,
		}, pc.masterCookie, pc.masterCSRF, "https://core.test")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Local and ZFS") {
			t.Fatalf("NFS import scan on %s: got %d want 400 (%s)", route, w.Code, w.Body)
		}
	}
	// iSCSI discovery on member -> 409.
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/hosts/"+pc.memberHostID+"/storage/discover", map[string]any{
		"request_id": "disc-member-iscsi",
		"cluster_id": pc.clusterID,
		"host_id":    pc.memberHostID,
		"kind":       "iscsi",
		"server":     "san01.example.test:3260",
	}, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("member iscsi discover: got %d want 409 (%s)", w.Code, w.Body)
	}

	fp1 := strings.Repeat("a", 64)
	fp2 := strings.Repeat("b", 64)
	badZFS := map[string]any{
		"request_id": "zfs-prov-bad",
		"name":       "fast",
		"cluster_id": pc.clusterID,
		"scope":      "host",
		"hosts": []map[string]any{{
			"host_id": pc.masterHostID,
			"layout":  "raidz1",
			"devices": []map[string]any{
				{"by_id": "/dev/disk/by-id/nvme-disk1", "serial": "S1", "size_bytes": 1000000, "fingerprint": fp1},
			},
		}},
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/zfs/provision", badZFS, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad zfs layout: got %d want 400 (%s)", w.Code, w.Body)
	}
	goodZFS := map[string]any{
		"request_id": "zfs-prov-01",
		"name":       "fast-mirror",
		"cluster_id": pc.clusterID,
		"scope":      "host",
		"hosts": []map[string]any{{
			"host_id": pc.masterHostID,
			"layout":  "mirror",
			"devices": []map[string]any{
				{"by_id": "/dev/disk/by-id/nvme-disk1", "serial": "S1", "size_bytes": 1000000, "fingerprint": fp1},
				{"by_id": "/dev/disk/by-id/nvme-disk2", "serial": "S2", "size_bytes": 1000000, "fingerprint": fp2},
			},
		}},
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/zfs/provision", goodZFS, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("zfs provision: got %d want 202 (%s)", w.Code, w.Body)
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/zfs/provision", goodZFS, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("zfs provision replay: got %d want 200 (%s)", w.Code, w.Body)
	}
	replaceReq := map[string]any{
		"request_id":    "zfs-rep-01",
		"repository_id": "repo-zfs-1",
		"cluster_id":    pc.clusterID,
		"host_id":       pc.memberHostID,
		"old_device":    "/dev/disk/by-id/nvme-disk1-part1",
		"device":        map[string]any{"by_id": "/dev/disk/by-id/nvme-disk3", "serial": "S3", "size_bytes": 1000000, "fingerprint": fp2},
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/zfs/replace", replaceReq, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("zfs replace: got %d want 202 (%s)", w.Code, w.Body)
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/cluster/storage/zfs/replace", replaceReq, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("zfs replace replay: got %d want 200 (%s)", w.Code, w.Body)
	}

	credReq := map[string]any{
		"request_id":              "cred-master-01",
		"registration_request_id": "reg-smb-01",
		"cluster_id":              pc.clusterID,
		"host_id":                 pc.masterHostID,
		"credentials": map[string]any{
			"username": "nex-smb",
			"secret":   "super-secret-1",
		},
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials", credReq, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusCreated {
		t.Fatalf("deliver master cred: got %d want 201 (%s)", w.Code, w.Body)
	}
	var receipt protocol.StorageCredentialReceipt
	if err := json.Unmarshal(w.Body.Bytes(), &receipt); err != nil || receipt.Receipt == "" || receipt.Status != "ready" {
		t.Fatalf("unexpected master receipt: %+v err=%v", receipt, err)
	}
	// Exact replay returns same receipt (201).
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials", credReq, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusCreated {
		t.Fatalf("deliver master cred replay: got %d want 201 (%s)", w.Code, w.Body)
	}
	var replayReceipt protocol.StorageCredentialReceipt
	if err := json.Unmarshal(w.Body.Bytes(), &replayReceipt); err != nil || replayReceipt.Receipt != receipt.Receipt {
		t.Fatalf("replay receipt mismatch: %+v vs %+v", replayReceipt, receipt)
	}
	// Only a sign-in makes a Google Drive credential.
	driveReq := map[string]any{
		"request_id":              "cred-drive-01",
		"registration_request_id": "backup-credential:gdrive:reg-drive-01",
		"cluster_id":              pc.clusterID,
		"host_id":                 pc.masterHostID,
		"repository_id":           "repo-drive",
		"credentials":             map[string]any{"username": "account-1", "secret": "private-example-secret"},
		"repository":              map[string]any{"name": "Drive"},
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials", driveReq, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "signing in") || strings.Contains(w.Body.String(), "account-1") {
		t.Fatalf("google drive credential: got %d want 400 (%s)", w.Code, w.Body)
	}
	// Different secret with same request_id -> 409.
	credConflict := map[string]any{
		"request_id":              "cred-master-01",
		"registration_request_id": "reg-smb-01",
		"cluster_id":              pc.clusterID,
		"host_id":                 pc.masterHostID,
		"credentials": map[string]any{
			"username": "nex-smb",
			"secret":   "different-secret",
		},
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials", credConflict, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusConflict {
		t.Fatalf("cred conflict: got %d want 409 (%s)", w.Code, w.Body)
	}
	// The master forwards member credentials over mTLS.
	memberCredReq := map[string]any{
		"request_id":              "cred-member-01",
		"registration_request_id": "reg-smb-01",
		"cluster_id":              pc.clusterID,
		"host_id":                 pc.memberHostID,
		"credentials": map[string]any{
			"username": "nex-smb",
			"secret":   "member-secret",
		},
	}
	w = callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials", memberCredReq, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusCreated {
		t.Fatalf("deliver member cred: got %d want 201 (%s)", w.Code, w.Body)
	}
	var memberReceipt protocol.StorageCredentialReceipt
	if err := json.Unmarshal(w.Body.Bytes(), &memberReceipt); err != nil || memberReceipt.Receipt == "" || memberReceipt.HostID != pc.memberHostID {
		t.Fatalf("unexpected member receipt: %+v err=%v", memberReceipt, err)
	}
	// Backup credential addressed to member -> 409.
	memberBackupCred := map[string]any{
		"request_id":              "cred-backup-member",
		"registration_request_id": "backup-credential:s3:op-s3-1",
		"cluster_id":              pc.clusterID,
		"host_id":                 pc.memberHostID,
		"repository_id":           "bk-s3-1",
		"credentials":             map[string]any{"username": "AKIAEXAMPLE", "secret": "s3-secret"},
		"repository": map[string]any{
			"name":      "offsite",
			"s3_source": map[string]any{"endpoint": "https://s3.example.test", "bucket": "nex"},
		},
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials", memberBackupCred, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusConflict {
		t.Fatalf("backup cred on member: got %d want 409 (%s)", w.Code, w.Body)
	}

	// List receipts on master and on member (?host_id=).
	w = callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/storage/credentials", nil, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("list master receipts: %d %s", w.Code, w.Body)
	}
	var masterReceipts []protocol.StorageCredentialReceipt
	if err := json.Unmarshal(w.Body.Bytes(), &masterReceipts); err != nil || !slices.ContainsFunc(masterReceipts, func(r protocol.StorageCredentialReceipt) bool {
		return r.Receipt == receipt.Receipt && r.RetireEligible
	}) {
		t.Fatalf("master receipts missing %s: %+v", receipt.Receipt, masterReceipts)
	}
	w = callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/storage/credentials?host_id="+pc.memberHostID, nil, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("list member receipts: %d %s", w.Code, w.Body)
	}
	var memberReceipts []protocol.StorageCredentialReceipt
	if err := json.Unmarshal(w.Body.Bytes(), &memberReceipts); err != nil || !slices.ContainsFunc(memberReceipts, func(r protocol.StorageCredentialReceipt) bool {
		return r.Receipt == memberReceipt.Receipt && r.HostID == pc.memberHostID
	}) {
		t.Fatalf("member receipts missing %s: %+v", memberReceipt.Receipt, memberReceipts)
	}
	// Unknown host_id -> 409, unknown query param -> 400.
	if w := callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/storage/credentials?host_id=stranger", nil, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusConflict {
		t.Fatalf("unknown host_id receipts: got %d want 409", w.Code)
	}
	if w := callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/storage/credentials?bogus=1", nil, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown query param receipts: got %d want 400", w.Code)
	}

	// Retire receipts on master and forwarded to member.
	retireMaster := map[string]any{
		"request_id": "retire-master-01",
		"cluster_id": pc.clusterID,
		"host_id":    pc.masterHostID,
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials/"+receipt.Receipt+"/retire", retireMaster, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("retire master receipt: got %d want 202 (%s)", w.Code, w.Body)
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials/"+receipt.Receipt+"/retire", retireMaster, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("retire master receipt replay: got %d want 200 (%s)", w.Code, w.Body)
	}
	retireMember := map[string]any{
		"request_id": "retire-member-01",
		"cluster_id": pc.clusterID,
		"host_id":    pc.memberHostID,
	}
	if w := callLocal(pc.masterSvc, http.MethodPost, "/api/local/v1/storage/credentials/"+memberReceipt.Receipt+"/retire", retireMember, pc.masterCookie, pc.masterCSRF, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("retire member receipt: got %d want 202 (%s)", w.Code, w.Body)
	}

	// Verify unreachable member is honestly reported in GET /api/local/v1/cluster/storage.
	pc.memberPeer.Close()
	w = callLocal(pc.masterSvc, http.MethodGet, "/api/local/v1/cluster/storage", nil, pc.masterCookie, pc.masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("storage list with member down: %d %s", w.Code, w.Body)
	}
	var degraded clusterStorageView
	if err := json.Unmarshal(w.Body.Bytes(), &degraded); err != nil {
		t.Fatal(err)
	}
	if degraded.MemberLocalReported || len(degraded.MemberErrors) != 1 || degraded.MemberErrors[0].HostID != pc.memberHostID {
		t.Fatalf("expected honest member error when member unreachable: %+v", degraded)
	}
	_ = time.Second
}
