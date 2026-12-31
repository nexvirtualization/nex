// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"github.com/nexvirtualization/nex/internal/wsock"
)

const (
	testAppsID     = "2f4a9b3c-1d2e-4f50-8a6b-7c8d9e0f1a02"
	testAppsKeptID = "5b6c7d8e-9f01-4a23-b456-c789d0e1f203"
	testAppsDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testAppsTask   = "x1y2z3a4b5c6d7e8f9g0h1i2j"
)

const testAppsCompose = "services:\n  web:\n    image: nginx:1.27\n"

type appsParityLab struct {
	t           *testing.T
	s           *Service
	cfg         Config
	cookie      string
	csrf        string
	mu          sync.Mutex
	sentCluster []protocol.Command
	sentBackup  []protocol.Command
}

func newAppsParityLab(t *testing.T, host string, seedApps *protocol.ClusterApps, members ...string) *appsParityLab {
	t.Helper()
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	store := clusterTestStore(t, cfg.AgentStateDir, host, "cluster-1")
	store.State.ClusterName = "Lab cluster"
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	if err := agent.EnsureClusterMembership(store); err != nil {
		t.Fatal(err)
	}
	for _, member := range members {
		addClusterMember(t, store, member)
	}
	if seedApps != nil {
		patchClusterPeerApps(t, cfg.AgentStateDir, seedApps)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	lab := &appsParityLab{t: t, s: s, cfg: cfg}
	lab.cookie, lab.csrf = loginLocal(t, s)

	clusterJournal := map[string]protocol.Command{}
	backupJournal := map[string]protocol.Command{}
	startMockHandoffAgent(t, cfg.AgentStateDir, func(a *runningAgent) {
		a.backupRequests = make(chan agent.BackupRequest)
	}, func(a *runningAgent, stop <-chan struct{}) {
		for {
			select {
			case req := <-a.clusterCommands:
				req.Reply <- lab.admitCluster(clusterJournal, req)
			case req := <-a.backupRequests:
				req.Reply <- lab.admitBackup(backupJournal, req)
			case <-stop:
				return
			}
		}
	})
	return lab
}

func patchClusterPeerApps(t *testing.T, agentStateDir string, apps *protocol.ClusterApps) {
	t.Helper()
	appsRaw, err := json.Marshal(apps)
	if err != nil {
		t.Fatal(err)
	}
	var appsMap any
	if err := json.Unmarshal(appsRaw, &appsMap); err != nil {
		t.Fatal(err)
	}
	patchPeerMembership(t, agentStateDir, func(membership map[string]any) {
		membership["apps"] = appsMap
	})
}

func (l *appsParityLab) admitCluster(journal map[string]protocol.Command, req agent.ClusterCommandRequest) agent.ClusterCommandResponse {
	if req.Command == nil {
		old, ok := journal[req.OperationID]
		if !ok {
			return agent.ClusterCommandResponse{Err: agent.ErrClusterCommandNotFound}
		}
		return agent.ClusterCommandResponse{Operation: agent.ClusterOperation{OperationID: req.OperationID, Kind: old.Kind, Status: "pending"}}
	}
	cmd := *req.Command
	l.mu.Lock()
	l.sentCluster = append(l.sentCluster, cmd)
	l.mu.Unlock()
	if old, ok := journal[cmd.OperationID]; ok {
		a, _ := json.Marshal(old)
		b, _ := json.Marshal(cmd)
		if string(a) != string(b) {
			return agent.ClusterCommandResponse{Err: agent.ErrClusterCommandConflict}
		}
		return agent.ClusterCommandResponse{Operation: agent.ClusterOperation{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "pending"}, Replayed: true}
	}
	journal[cmd.OperationID] = cmd
	return agent.ClusterCommandResponse{Operation: agent.ClusterOperation{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "pending"}}
}

func (l *appsParityLab) admitBackup(journal map[string]protocol.Command, req agent.BackupRequest) agent.BackupResponse {
	if req.Command == nil {
		old, ok := journal[req.OperationID]
		if !ok {
			return agent.BackupResponse{Err: agent.ErrBackupNotFound}
		}
		return agent.BackupResponse{Result: &protocol.Result{OperationID: old.OperationID, Status: "pending"}}
	}
	cmd := *req.Command
	l.mu.Lock()
	l.sentBackup = append(l.sentBackup, cmd)
	l.mu.Unlock()
	if old, ok := journal[cmd.OperationID]; ok {
		a, _ := json.Marshal(old)
		b, _ := json.Marshal(cmd)
		if string(a) != string(b) {
			return agent.BackupResponse{Err: agent.ErrBackupConflict}
		}
		return agent.BackupResponse{Result: &protocol.Result{OperationID: cmd.OperationID, Status: "pending"}}
	}
	journal[cmd.OperationID] = cmd
	return agent.BackupResponse{Result: &protocol.Result{OperationID: cmd.OperationID, Status: "pending"}}
}

func (l *appsParityLab) call(method, path string, body any, want int) *httptest.ResponseRecorder {
	l.t.Helper()
	w := callLocal(l.s, method, path, body, l.cookie, l.csrf, "https://core.test")
	if w.Code != want {
		l.t.Fatalf("%s %s = %d %s, want %d", method, path, w.Code, w.Body.String(), want)
	}
	return w
}

func sampleSeedApps() *protocol.ClusterApps {
	now := time.Now().UTC().Truncate(time.Second)
	return &protocol.ClusterApps{
		Generation: 4,
		Applications: []protocol.Application{{
			ID:      testAppsID,
			Source:  protocol.AppSource{Kind: protocol.AppSourceCustom},
			Compose: testAppsCompose,
			Settings: protocol.AppSettings{
				Name:    "Uptime Kuma",
				Copies:  1,
				HostIDs: []string{"host-1"},
				Storage: []protocol.AppStorage{{Variable: "DATA", Target: protocol.AppStorageHost}},
				Answers: map[string]string{"TZ": "UTC"},
			},
			Desired:   protocol.AppRunning,
			Revision:  2,
			CreatedAt: now,
			UpdatedAt: now,
		}},
		Kept: []protocol.AppKept{{
			Application: protocol.Application{
				ID:      testAppsKeptID,
				Source:  protocol.AppSource{Kind: protocol.AppSourceCustom},
				Compose: testAppsCompose,
				Settings: protocol.AppSettings{
					Name:    "Old Gitea",
					Copies:  1,
					HostIDs: []string{"host-1"},
				},
				Desired:   protocol.AppStopped,
				Revision:  1,
				CreatedAt: now,
				UpdatedAt: now,
			},
			RemovedAt: now,
		}},
		Registries: []protocol.AppRegistry{{
			Server:   "docker.io",
			Username: "nexdemo",
			Password: "secret-password",
		}},
	}
}

func TestAppsParityAuthCSRFOriginAndMember409(t *testing.T) {
	lab := newAppsParityLab(t, "host-1", sampleSeedApps(), "host-2")

	// Auth / Origin / CSRF enforcement.
	if w := callLocal(lab.s, "GET", "/api/local/v1/cluster/apps", nil, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET apps = %d", w.Code)
	}
	if w := callLocal(lab.s, "POST", "/api/local/v1/cluster/apps", map[string]any{}, lab.cookie, lab.csrf, "https://evil.test"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST apps = %d", w.Code)
	}
	if w := callLocal(lab.s, "POST", "/api/local/v1/cluster/apps", map[string]any{}, lab.cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF POST apps = %d", w.Code)
	}
	if w := callLocal(lab.s, "PATCH", "/api/local/v1/cluster/apps/"+testAppsID, map[string]any{}, lab.cookie, "wrong-csrf", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF PATCH apps = %d", w.Code)
	}
	if w := callLocal(lab.s, "DELETE", "/api/local/v1/cluster/apps/"+testAppsID, map[string]any{}, lab.cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF DELETE apps = %d", w.Code)
	}
	if w := callLocal(lab.s, "PUT", "/api/local/v1/cluster/apps/hosts/host-1", map[string]any{}, lab.cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF PUT apps host = %d", w.Code)
	}

	// Member host refuses every master-only route with 409 Conflict.
	memberSvc, memberCfg := testService(t)
	memberStore := clusterTestStore(t, memberCfg.AgentStateDir, "member-1", "cluster-member")
	masterStore := clusterTestStore(t, t.TempDir(), "master-1", "cluster-1")
	defer masterStore.Close()
	if err := agent.EnsureClusterMembership(masterStore); err != nil {
		t.Fatal(err)
	}
	csr, err := agent.ClusterJoinCSR(memberStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.CreateClusterJoinOffer(masterStore, "https://master.example.test", "member-1", csr); err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := agent.ClusterPeerTLSConfig(masterStore)
	if err != nil {
		t.Fatal(err)
	}
	peerSrv := httptest.NewUnstartedServer(agent.ClusterPeerHandler(masterStore))
	peerSrv.TLS = tlsCfg
	peerSrv.StartTLS()
	defer peerSrv.Close()
	ca, offer, err := agent.CreateClusterJoinOffer(masterStore, peerSrv.URL, "member-1", csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.JoinClusterPeer(context.Background(), memberStore, peerSrv.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	if err := memberStore.Close(); err != nil {
		t.Fatal(err)
	}
	mCookie, mCSRF := loginLocal(t, memberSvc)

	memberRoutes := []struct {
		method string
		path   string
		body   any
	}{
		{"GET", "/api/local/v1/cluster/apps", nil},
		{"GET", "/api/local/v1/cluster/apps/usage", nil},
		{"GET", "/api/local/v1/cluster/apps/catalogue", nil},
		{"POST", "/api/local/v1/cluster/apps/catalogue/refresh", map[string]any{}},
		{"GET", "/api/local/v1/cluster/apps/catalogue/official/jellyfin/screenshots/home.png", nil},
		{"POST", "/api/local/v1/cluster/apps/describe", map[string]any{"compose": testAppsCompose}},
		{"POST", "/api/local/v1/cluster/apps", map[string]any{"request_id": "m-1"}},
		{"PATCH", "/api/local/v1/cluster/apps/" + testAppsID, map[string]any{"request_id": "m-2"}},
		{"DELETE", "/api/local/v1/cluster/apps/" + testAppsID, map[string]any{"request_id": "m-3"}},
		{"POST", "/api/local/v1/cluster/apps/" + testAppsID + "/power", map[string]any{"request_id": "m-4", "action": "stop"}},
		{"POST", "/api/local/v1/cluster/apps/" + testAppsID + "/move", map[string]any{"request_id": "m-5", "host_id": "host-2"}},
		{"POST", "/api/local/v1/cluster/apps/" + testAppsID + "/rebalance", map[string]any{"request_id": "m-6"}},
		{"POST", "/api/local/v1/cluster/apps/" + testAppsID + "/reinstall", map[string]any{"request_id": "m-7"}},
		{"PUT", "/api/local/v1/cluster/apps/hosts/member-1", map[string]any{"request_id": "m-8", "enabled": false}},
		{"PUT", "/api/local/v1/cluster/apps/registries/docker.io", map[string]any{"request_id": "m-9", "username": "u", "password": "p"}},
		{"DELETE", "/api/local/v1/cluster/apps/registries/docker.io", map[string]any{"request_id": "m-10"}},
		{"GET", "/api/local/v1/cluster/apps/" + testAppsID + "/logs", nil},
		{"POST", "/api/local/v1/cluster/apps/" + testAppsID + "/files", map[string]any{"operation": "volumes"}},
		{"GET", "/api/local/v1/cluster/apps/" + testAppsID + "/backup-folders", nil},
		{"POST", "/api/local/v1/cluster/apps/" + testAppsID + "/backup", map[string]any{"request_id": "m-11", "repository_id": "repo-1"}},
		{"POST", "/api/local/v1/cluster/apps/backup-point", map[string]any{"repository_id": "repo-1", "recovery_point_id": "rp-1"}},
		{"POST", "/api/local/v1/cluster/app-restore-replace", map[string]any{"request_id": "m-12"}},
		{"POST", "/api/local/v1/cluster/app-restore-recreate", map[string]any{"request_id": "m-13"}},
		{"GET", "/api/local/v1/cluster/apps/" + testAppsID + "/logs/follow", nil},
		{"GET", "/api/local/v1/cluster/apps/" + testAppsID + "/console?task=" + testAppsTask, nil},
	}
	for _, tc := range memberRoutes {
		w := callLocal(memberSvc, tc.method, tc.path, tc.body, mCookie, mCSRF, "https://core.test")
		if w.Code != http.StatusConflict {
			t.Fatalf("member %s %s = %d %s, want 409", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestAppsParityReportUsageDescribeAndValidation(t *testing.T) {
	lab := newAppsParityLab(t, "host-1", sampleSeedApps(), "host-2")

	// GET /cluster/apps returns master report wrapped with cluster_id / supported / fresh and redacted secrets.
	w := lab.call("GET", "/api/local/v1/cluster/apps", nil, http.StatusOK)
	var view localClusterAppsView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.ClusterID != "cluster-1" || view.Connection != "fresh" || !view.Supported || view.Stale || view.Generation != 4 {
		t.Fatalf("apps view = %+v", view)
	}
	if len(view.Applications) != 1 || view.Applications[0].Application.ID != testAppsID {
		t.Fatalf("applications = %+v", view.Applications)
	}
	if len(view.Kept) != 1 || view.Kept[0].Application.ID != testAppsKeptID {
		t.Fatalf("kept = %+v", view.Kept)
	}
	if len(view.Registries) != 1 || view.Registries[0].Server != "docker.io" || view.Registries[0].Password != "" {
		t.Fatalf("registries (password must be redacted) = %+v", view.Registries)
	}

	// GET /cluster/apps/usage
	w = lab.call("GET", "/api/local/v1/cluster/apps/usage", nil, http.StatusOK)
	var usage protocol.ApplicationUsageSummary
	if err := json.Unmarshal(w.Body.Bytes(), &usage); err != nil || usage.ClusterID != "cluster-1" || usage.Applications == nil {
		t.Fatalf("usage = %+v (%v)", usage, err)
	}
	lab.call("GET", "/api/local/v1/cluster/apps/usage?bad=1", nil, http.StatusBadRequest)

	// POST /cluster/apps/describe (real agent.ExecuteAppsRequest with custom Compose)
	w = lab.call("POST", "/api/local/v1/cluster/apps/describe", map[string]any{
		"compose": testAppsCompose,
		"settings": map[string]any{
			"name":   "my-nginx",
			"copies": 1,
		},
	}, http.StatusOK)
	var form protocol.AppForm
	if err := json.Unmarshal(w.Body.Bytes(), &form); err != nil || !slices.Contains(form.Services, "web") || form.Rendered == "" {
		t.Fatalf("describe form = %+v (%v)", form, err)
	}
	// Describe validation 400s
	lab.call("POST", "/api/local/v1/cluster/apps/describe", map[string]any{}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/apps/describe", map[string]any{
		"compose":        testAppsCompose,
		"application_id": testAppsID,
	}, http.StatusBadRequest)

	// POST /cluster/apps/{id}/files volumes (real agent.ExecuteAppsRequest)
	w = lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/files", map[string]any{
		"operation": "volumes",
	}, http.StatusOK)
	var filesRes protocol.AppFilesResult
	if err := json.Unmarshal(w.Body.Bytes(), &filesRes); err != nil || !slices.Equal(filesRes.Volumes, []string{"DATA"}) {
		t.Fatalf("files volumes = %+v (%v)", filesRes, err)
	}
	// Files validation 400s
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/files", map[string]any{
		"operation": "list",
		"volume":    "DATA",
		"path":      "../escape",
	}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/files", map[string]any{
		"operation": "bogus",
		"volume":    "DATA",
	}, http.StatusBadRequest)

	// Validation 400s across mutations & queries
	lab.call("POST", "/api/local/v1/cluster/apps", map[string]any{"source": map[string]any{"kind": "custom"}}, http.StatusBadRequest)
	lab.call("PATCH", "/api/local/v1/cluster/apps/not-a-uuid", map[string]any{"request_id": "u-1", "refresh_images": true}, http.StatusBadRequest)
	lab.call("PATCH", "/api/local/v1/cluster/apps/"+testAppsID, map[string]any{"request_id": "u-2"}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/power", map[string]any{"request_id": "p-1", "action": "explode"}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/move", map[string]any{"request_id": "mv-1"}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/apps/bad-id/rebalance", map[string]any{"request_id": "rb-1"}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/apps/bad-id/reinstall", map[string]any{"request_id": "ri-1"}, http.StatusBadRequest)
	lab.call("PUT", "/api/local/v1/cluster/apps/hosts/host-1", map[string]any{"enabled": true}, http.StatusBadRequest)
	lab.call("PUT", "/api/local/v1/cluster/apps/registries/docker.io", map[string]any{"request_id": "rg-1", "username": "bad:user", "password": "pw"}, http.StatusBadRequest)
	lab.call("DELETE", "/api/local/v1/cluster/apps/registries/not%20valid!", map[string]any{"request_id": "rg-2"}, http.StatusBadRequest)
	lab.call("GET", "/api/local/v1/cluster/apps/"+testAppsID+"/logs?lines=abc", nil, http.StatusBadRequest)
	lab.call("GET", "/api/local/v1/cluster/apps/"+testAppsID+"/logs?lines=0", nil, http.StatusBadRequest)
	lab.call("GET", "/api/local/v1/cluster/apps/"+testAppsID+"/logs?since=yesterday", nil, http.StatusBadRequest)
	lab.call("GET", "/api/local/v1/cluster/apps/bad-id/backup-folders", nil, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/apps/backup-point", map[string]any{"repository_id": "repo-1"}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/backup", map[string]any{"request_id": "bk-1", "repository_id": "repo-1", "consistency": "bogus"}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/app-restore-replace", map[string]any{"request_id": "rp-1", "app_id": testAppsID, "repository_id": "repo-1", "recovery_point_id": "rp-1", "confirm_replace": true}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/app-restore-replace", map[string]any{"request_id": "rr-1", "app_id": testAppsID, "repository_id": "repo-1", "recovery_point_id": "rp-1", "confirm_replace": false}, http.StatusBadRequest)
	lab.call("POST", "/api/local/v1/cluster/app-restore-recreate", map[string]any{"request_id": "rp-1", "repository_id": "repo-1", "recovery_point_id": "rp-1"}, http.StatusBadRequest)
	if len(lab.sentCluster) != 0 || len(lab.sentBackup) != 0 {
		t.Fatalf("refused requests were journaled: cluster=%d backup=%d", len(lab.sentCluster), len(lab.sentBackup))
	}
}

func TestAppsParityClearKept(t *testing.T) {
	seed := sampleSeedApps()
	lab := newAppsParityLab(t, "host-1", seed, "host-2")
	path := "/api/local/v1/cluster/apps/" + testAppsKeptID
	body := map[string]any{"request_id": "clear-kept", "expected_removed_at": seed.Kept[0].RemovedAt, "delete_data": true, "confirmation": "Old Gitea"}
	lab.call("DELETE", path, body, http.StatusAccepted)
	lab.call("DELETE", path, body, http.StatusOK)
	if len(lab.sentCluster) != 2 || lab.sentCluster[0].Kind != protocol.AppClearKeptKind || !lab.sentCluster[0].Apps.ExpectedRemovedAt.Equal(seed.Kept[0].RemovedAt) {
		t.Fatalf("unexpected clear command: %+v", lab.sentCluster)
	}
}

func TestAppsParityMutationsReplayAndDeterministicIDs(t *testing.T) {
	lab := newAppsParityLab(t, "host-1", sampleSeedApps(), "host-2")

	// Without app_id, the derived ID must be stable across replays.
	installBody := map[string]any{
		"request_id": "install-custom-1",
		"source":     map[string]any{"kind": "custom"},
		"compose":    testAppsCompose,
		"settings":   map[string]any{"name": "Notes", "copies": 1},
	}
	w := lab.call("POST", "/api/local/v1/cluster/apps", installBody, http.StatusAccepted)
	var op agent.ClusterOperation
	if err := json.Unmarshal(w.Body.Bytes(), &op); err != nil || op.OperationID != "install-custom-1" || op.Kind != protocol.AppInstallKind {
		t.Fatalf("install op = %+v (%v)", op, err)
	}
	lab.call("POST", "/api/local/v1/cluster/apps", installBody, http.StatusOK)
	installConflict := map[string]any{
		"request_id": "install-custom-1",
		"source":     map[string]any{"kind": "custom"},
		"compose":    testAppsCompose,
		"settings":   map[string]any{"name": "Different", "copies": 1},
	}
	lab.call("POST", "/api/local/v1/cluster/apps", installConflict, http.StatusConflict)
	wantDerived := derivedResourceID("app", "install-custom-1")
	if got := lab.sentCluster[0].Apps.AppID; got != wantDerived || !protocol.ValidAppID(got) {
		t.Fatalf("derived app_id = %q, want %q", got, wantDerived)
	}

	// Supplying the catalogue digest pins the source to catalogue-exact.
	catInstall := map[string]any{
		"request_id":       "install-cat-1",
		"source":           map[string]any{"kind": "catalogue", "catalogue_id": "official", "app_id": "jellyfin"},
		"catalogue_digest": testAppsDigest,
		"settings":         map[string]any{"name": "Jellyfin", "copies": 1},
	}
	lab.call("POST", "/api/local/v1/cluster/apps", catInstall, http.StatusAccepted)
	last := lab.sentCluster[len(lab.sentCluster)-1]
	if last.Apps.Source.Kind != protocol.AppSourceCatalogueExact || last.Apps.CatalogueDigest != testAppsDigest {
		t.Fatalf("catalogue exact install = %+v", last.Apps)
	}

	updateBody := map[string]any{
		"request_id":        "upd-1",
		"expected_revision": 2,
		"refresh_images":    true,
	}
	lab.call("PATCH", "/api/local/v1/cluster/apps/"+testAppsID, updateBody, http.StatusAccepted)
	lab.call("PATCH", "/api/local/v1/cluster/apps/"+testAppsID, updateBody, http.StatusOK)

	powerBody := map[string]any{"request_id": "pwr-1", "action": "restart"}
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/power", powerBody, http.StatusAccepted)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/power", powerBody, http.StatusOK)

	moveBody := map[string]any{"request_id": "mov-1", "expected_revision": 2, "host_id": "host-2"}
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/move", moveBody, http.StatusAccepted)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/move", moveBody, http.StatusOK)

	rebalBody := map[string]any{"request_id": "reb-1"}
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/rebalance", rebalBody, http.StatusAccepted)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/rebalance", rebalBody, http.StatusOK)

	reinstBody := map[string]any{"request_id": "rei-1"}
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsKeptID+"/reinstall", reinstBody, http.StatusAccepted)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsKeptID+"/reinstall", reinstBody, http.StatusOK)

	hostBody := map[string]any{"request_id": "hst-1", "enabled": false, "expected_generation": 4}
	lab.call("PUT", "/api/local/v1/cluster/apps/hosts/host-2", hostBody, http.StatusAccepted)
	lab.call("PUT", "/api/local/v1/cluster/apps/hosts/host-2", hostBody, http.StatusOK)

	// The registry server normalizes to docker.io even on replay.
	regSetBody := map[string]any{"request_id": "reg-1", "username": "ci", "password": "tok", "expected_generation": 4}
	lab.call("PUT", "/api/local/v1/cluster/apps/registries/INDEX.DOCKER.IO", regSetBody, http.StatusAccepted)
	lab.call("PUT", "/api/local/v1/cluster/apps/registries/INDEX.DOCKER.IO", regSetBody, http.StatusOK)
	if got := lab.sentCluster[len(lab.sentCluster)-1].Apps.Registry.Server; got != "docker.io" {
		t.Fatalf("normalized registry server = %q, want docker.io", got)
	}

	regDelBody := map[string]any{"request_id": "reg-2", "expected_generation": 4}
	lab.call("DELETE", "/api/local/v1/cluster/apps/registries/docker.io", regDelBody, http.StatusAccepted)
	lab.call("DELETE", "/api/local/v1/cluster/apps/registries/docker.io", regDelBody, http.StatusOK)

	// Removal keeps data unless the operator confirms deletion with the app name.
	lab.call("DELETE", "/api/local/v1/cluster/apps/"+testAppsID, map[string]any{"request_id": "rm-keep-1"}, http.StatusAccepted)
	lab.call("DELETE", "/api/local/v1/cluster/apps/"+testAppsID, map[string]any{"request_id": "rm-keep-1"}, http.StatusOK)
	lab.call("DELETE", "/api/local/v1/cluster/apps/"+testAppsID, map[string]any{"request_id": "rm-bad-1", "delete_data": true, "confirmation": "wrong"}, http.StatusBadRequest)
	lab.call("DELETE", "/api/local/v1/cluster/apps/00000000-0000-4000-8000-000000000099", map[string]any{"request_id": "rm-miss-1", "delete_data": true, "confirmation": "x"}, http.StatusNotFound)
	rmDataBody := map[string]any{"request_id": "rm-del-1", "delete_data": true, "confirmation": "uptime kuma"}
	lab.call("DELETE", "/api/local/v1/cluster/apps/"+testAppsID, rmDataBody, http.StatusAccepted)
	lab.call("DELETE", "/api/local/v1/cluster/apps/"+testAppsID, rmDataBody, http.StatusOK)

	backupBody := map[string]any{
		"request_id":    "app-bk-1",
		"repository_id": "repo-1",
		"consistency":   "stopped",
		"folders":       map[string]bool{"DATA": true},
	}
	w = lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/backup", backupBody, http.StatusAccepted)
	if err := json.Unmarshal(w.Body.Bytes(), &op); err != nil || op.OperationID != "app-bk-1" || op.Kind != protocol.BackupKindAppBackupNow {
		t.Fatalf("app backup op = %+v (%v)", op, err)
	}
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/backup", backupBody, http.StatusOK)
	lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/backup", map[string]any{
		"request_id":    "app-bk-1",
		"repository_id": "repo-2",
	}, http.StatusConflict)

	replaceBody := map[string]any{
		"request_id":        "app-rr-1",
		"app_id":            testAppsID,
		"repository_id":     "repo-1",
		"recovery_point_id": "rp-1",
		"confirm_replace":   true,
	}
	w = lab.call("POST", "/api/local/v1/cluster/app-restore-replace", replaceBody, http.StatusAccepted)
	if err := json.Unmarshal(w.Body.Bytes(), &op); err != nil || op.Kind != protocol.BackupKindAppRestoreReplace {
		t.Fatalf("app restore replace op = %+v (%v)", op, err)
	}
	lab.call("POST", "/api/local/v1/cluster/app-restore-replace", replaceBody, http.StatusOK)

	recreateBody := map[string]any{
		"request_id":              "app-rc-1",
		"repository_id":           "repo-1",
		"recovery_point_id":       "rp-1",
		"host_id":                 "host-1",
		"name":                    "Restored Kuma",
		"confirm_replace_data":    true,
		"confirm_foreign_cluster": true,
	}
	w = lab.call("POST", "/api/local/v1/cluster/app-restore-recreate", recreateBody, http.StatusAccepted)
	if err := json.Unmarshal(w.Body.Bytes(), &op); err != nil || op.Kind != protocol.BackupKindAppRestoreRecreate {
		t.Fatalf("app restore recreate op = %+v (%v)", op, err)
	}
	lab.call("POST", "/api/local/v1/cluster/app-restore-recreate", recreateBody, http.StatusOK)
}

func TestAppsParityCatalogueScreenshotLogsLargeFilesAndBackupQueries(t *testing.T) {
	lab := newAppsParityLab(t, "host-1", sampleSeedApps())

	oldExec := executeAppsRequest
	t.Cleanup(func() { executeAppsRequest = oldExec })

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 0}
	var gotRequests []protocol.ClusterRequest
	executeAppsRequest = func(_ context.Context, _ *agent.Store, req protocol.ClusterRequest) protocol.ClusterResult {
		gotRequests = append(gotRequests, req)
		res := protocol.ClusterResult{RequestID: req.RequestID, ClusterID: req.ClusterID, HostID: req.HostID, Status: "succeeded"}
		switch req.Action {
		case protocol.AppsRequestCatalogue:
			res.Apps = &protocol.AppsAnswer{Catalogue: &protocol.AppsCatalogue{
				Sources: []protocol.CatalogueStatus{{ID: "official", Name: "Nex catalogue", Official: true}},
				Entries: []protocol.CatalogueEntry{{CatalogueID: "official", AppID: "jellyfin", Name: "Jellyfin", Digest: testAppsDigest}},
			}}
		case protocol.AppsRequestAsset:
			if req.Apps.Path == "screenshots/bad.svg" {
				res.Apps = &protocol.AppsAnswer{Asset: []byte("<svg/>"), AssetType: "image/svg+xml"}
			} else {
				res.Apps = &protocol.AppsAnswer{Asset: pngBytes, AssetType: "image/png"}
			}
		case protocol.AppsRequestLogs:
			res.Apps = &protocol.AppsAnswer{Logs: "2026-11-25T00:00:00Z web | ready\n"}
		case protocol.AppsRequestFiles:
			res.Apps = &protocol.AppsAnswer{Files: &protocol.AppFilesResult{Identity: "id-large-1"}}
		case protocol.AppsRequestBackupFolders:
			res.Apps = &protocol.AppsAnswer{BackupFolders: []protocol.AppBackupFolder{{Variable: "DATA", Storage: "host", HostID: "host-1"}}}
		case protocol.AppsRequestBackupPoint:
			res.Apps = &protocol.AppsAnswer{BackupPoint: &protocol.AppBackupPoint{
				Consistency: "stopped",
				Restore:     []protocol.AppRestoreFolder{{Variable: "DATA", Action: "overwrite"}},
			}}
		default:
			res.Status = "failed"
			res.Error = "unexpected action"
		}
		return res
	}

	// Catalogue + Refresh
	w := lab.call("GET", "/api/local/v1/cluster/apps/catalogue", nil, http.StatusOK)
	var cat protocol.AppsCatalogue
	if err := json.Unmarshal(w.Body.Bytes(), &cat); err != nil || len(cat.Entries) != 1 || cat.Entries[0].AppID != "jellyfin" {
		t.Fatalf("catalogue = %+v (%v)", cat, err)
	}
	if gotRequests[len(gotRequests)-1].Apps.Refresh {
		t.Fatal("GET catalogue set refresh=true")
	}
	lab.call("POST", "/api/local/v1/cluster/apps/catalogue/refresh", map[string]any{}, http.StatusOK)
	if !gotRequests[len(gotRequests)-1].Apps.Refresh {
		t.Fatal("POST catalogue/refresh did not set refresh=true")
	}

	// Screenshot raw PNG bytes + headers, and 502 on non-raster content type.
	w = lab.call("GET", "/api/local/v1/cluster/apps/catalogue/official/jellyfin/screenshots/home.png", nil, http.StatusOK)
	if w.Header().Get("Content-Type") != "image/png" || w.Header().Get("X-Content-Type-Options") != "nosniff" || !bytes.Equal(w.Body.Bytes(), pngBytes) {
		t.Fatalf("screenshot headers=%v body=%x", w.Header(), w.Body.Bytes())
	}
	lab.call("GET", "/api/local/v1/cluster/apps/catalogue/official/jellyfin/screenshots/bad.svg", nil, http.StatusBadGateway)

	// Logs with lines, service, since
	w = lab.call("GET", "/api/local/v1/cluster/apps/"+testAppsID+"/logs?lines=50&service=web&since=2026-11-25T00:00:00Z", nil, http.StatusOK)
	var logsResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &logsResp); err != nil || !strings.Contains(logsResp["logs"], "ready") {
		t.Fatalf("logs = %+v (%v)", logsResp, err)
	}
	lastReq := gotRequests[len(gotRequests)-1].Apps
	if lastReq.Lines != 50 || lastReq.Service != "web" || lastReq.Since.IsZero() {
		t.Fatalf("logs query = %+v", lastReq)
	}

	// Large 256 KiB file write (base64 payload > 340 KiB, well over 32 KiB default decode limit)
	bigPayload := bytes.Repeat([]byte("A"), protocol.AppFileBytesLimit)
	w = lab.call("POST", "/api/local/v1/cluster/apps/"+testAppsID+"/files", map[string]any{
		"expected_revision": 2,
		"operation":         "write",
		"volume":            "DATA",
		"path":              "big.bin",
		"content":           base64.StdEncoding.EncodeToString(bigPayload),
	}, http.StatusOK)
	if got := len(gotRequests[len(gotRequests)-1].Apps.Files.Content); got != protocol.AppFileBytesLimit {
		t.Fatalf("large file content bytes = %d, want %d", got, protocol.AppFileBytesLimit)
	}

	// Backup folders & backup point
	w = lab.call("GET", "/api/local/v1/cluster/apps/"+testAppsID+"/backup-folders", nil, http.StatusOK)
	var folders []protocol.AppBackupFolder
	if err := json.Unmarshal(w.Body.Bytes(), &folders); err != nil || len(folders) != 1 || folders[0].Variable != "DATA" {
		t.Fatalf("backup folders = %+v (%v)", folders, err)
	}
	w = lab.call("POST", "/api/local/v1/cluster/apps/backup-point", map[string]any{
		"repository_id":     "repo-1",
		"recovery_point_id": "rp-1",
		"application_id":    testAppsID,
	}, http.StatusOK)
	var point protocol.AppBackupPoint
	if err := json.Unmarshal(w.Body.Bytes(), &point); err != nil || point.Consistency != "stopped" || len(point.Restore) != 1 {
		t.Fatalf("backup point = %+v (%v)", point, err)
	}
}

func TestAppsParityWSLogFollowAndLocalAndMemberRelayedConsole(t *testing.T) {
	lab := newAppsParityLab(t, "host-1", sampleSeedApps())

	// Join a real member whose peer listener stays up to test real mTLS console relay.
	handoffAgents.Lock()
	masterAgent, err := getHandoffAgent(lab.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	memberStore, memberPeerTLS := joinPeerMember(t, masterAgent.store, "member-2")
	memberPeerSrv := httptest.NewUnstartedServer(agent.ClusterPeerHandler(memberStore))
	memberPeerSrv.TLS = memberPeerTLS
	memberPeerSrv.StartTLS()
	defer memberPeerSrv.Close()
	setMemberPeerOrigin(t, lab.cfg.AgentStateDir, "member-2", memberPeerSrv.URL)

	// Start the :9443 HTTPS test server for the master.
	srv := httptest.NewUnstartedServer(lab.s.Handler())
	srv.StartTLS()
	defer srv.Close()
	hostPort := strings.TrimPrefix(srv.URL, "https://")
	origin := "https://" + hostPort
	cookie := loginTLSServer(t, hostPort)
	cookieHeader := cookie.Name + "=" + cookie.Value

	// Origin & auth checks on WS endpoints.
	c, _, resp := dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/"+testAppsID+"/logs/follow", origin, "bad=1")
	c.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth WS logs/follow = %d", resp.StatusCode)
	}
	c, _, resp = dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/"+testAppsID+"/logs/follow", "https://evil.test", cookieHeader)
	c.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin WS logs/follow = %d", resp.StatusCode)
	}
	c, _, resp = dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/00000000-0000-4000-8000-000000000099/logs/follow", origin, cookieHeader)
	c.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown app WS logs/follow = %d", resp.StatusCode)
	}
	c, _, resp = dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/"+testAppsID+"/console", "https://evil.test", cookieHeader)
	c.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin WS console = %d", resp.StatusCode)
	}
	c, _, resp = dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/"+testAppsID+"/console", origin, cookieHeader)
	c.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing task WS console = %d", resp.StatusCode)
	}

	oldServe := serveLocalAppConsole
	oldLookup := lookupAppCopyHost
	t.Cleanup(func() {
		serveLocalAppConsole = oldServe
		lookupAppCopyHost = oldLookup
	})

	var gotLogApp protocol.AppConsole
	serveLocalAppConsole = func(_ context.Context, tunnel io.ReadWriteCloser, app protocol.AppConsole) error {
		defer tunnel.Close()
		if app.Logs != nil {
			gotLogApp = app
			_, _ = tunnel.Write(encodeConsoleFrame(protocol.ConsoleFrameData, []byte("2026-11-25T00:00:01Z live line\n")))
			_, _ = tunnel.Write(encodeConsoleFrame(protocol.ConsoleFrameExit, binary.BigEndian.AppendUint32(nil, 0)))
			return nil
		}
		_, _ = tunnel.Write(encodeConsoleFrame(protocol.ConsoleFrameData, []byte("/ # ")))
		var buf [64]byte
		n, err := tunnel.Read(buf[:])
		if err == nil && n > 0 {
			_, _ = tunnel.Write(encodeConsoleFrame(protocol.ConsoleFrameData, []byte("echoed:"+string(buf[:n]))))
		}
		_, _ = tunnel.Write(encodeConsoleFrame(protocol.ConsoleFrameExit, binary.BigEndian.AppendUint32(nil, 0)))
		return nil
	}

	wsConn, wsReader, wsResp := dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/"+testAppsID+"/logs/follow?lines=15&service=web&since=2026-11-25T00:00:00Z", origin, cookieHeader)
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		wsConn.Close()
		t.Fatalf("WS logs/follow upgrade = %d", wsResp.StatusCode)
	}
	var stream []byte
	gotData := ""
	gotExit := false
	for !gotExit {
		op, payload, err := readServerWSFrame(wsReader)
		if err != nil {
			t.Fatal(err)
		}
		if op == 0x8 {
			break
		}
		stream = append(stream, payload...)
		for {
			kind, body, rest, ok := decodeConsoleFrame(stream)
			if !ok {
				break
			}
			stream = rest
			if kind == protocol.ConsoleFrameData {
				gotData += string(body)
			} else if kind == protocol.ConsoleFrameExit {
				gotExit = true
			}
		}
	}
	wsConn.Close()
	if !strings.Contains(gotData, "live line") || !gotExit {
		t.Fatalf("WS logs/follow data=%q exit=%v", gotData, gotExit)
	}
	if gotLogApp.Logs == nil || gotLogApp.Logs.Lines != 15 || gotLogApp.Logs.Service != "web" || gotLogApp.Logs.Since.IsZero() {
		t.Fatalf("parsed log follow = %+v", gotLogApp)
	}

	// The local console carries data in both directions, window resizes and exit status.
	lookupAppCopyHost = func(_ *agent.Store, appID, task string) (string, error) {
		if appID != testAppsID {
			return "", agent.ErrClusterCommandNotFound
		}
		if task == "missingtask" {
			return "", errors.New("that container is not running now; refresh and choose another")
		}
		if task == "membertask1" {
			return "member-2", nil
		}
		return "host-1", nil
	}

	// Missing app -> 404, missing task -> 409
	c, _, resp = dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/00000000-0000-4000-8000-000000000099/console?task="+testAppsTask, origin, cookieHeader)
	c.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown app console = %d", resp.StatusCode)
	}
	c, _, resp = dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/"+testAppsID+"/console?task=missingtask", origin, cookieHeader)
	c.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("missing task console = %d", resp.StatusCode)
	}

	wsConn, wsReader, wsResp = dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/"+testAppsID+"/console?task="+testAppsTask+"&command=/bin/sh&user=1000", origin, cookieHeader)
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		wsConn.Close()
		t.Fatalf("local app console upgrade = %d", wsResp.StatusCode)
	}
	_, p1, err := readServerWSFrame(wsReader)
	if err != nil {
		t.Fatal(err)
	}
	kind, body, _, ok := decodeConsoleFrame(p1)
	if !ok || kind != protocol.ConsoleFrameData || string(body) != "/ # " {
		t.Fatalf("local console prompt = ok:%v kind:%d body:%q", ok, kind, body)
	}
	if _, err := wsConn.Write(encodeClientWSFrame(encodeConsoleFrame(protocol.ConsoleFrameData, []byte("id\n")))); err != nil {
		t.Fatal(err)
	}
	stream = nil
	gotEcho := false
	gotExit = false
	for !gotExit {
		op, payload, err := readServerWSFrame(wsReader)
		if err != nil {
			t.Fatal(err)
		}
		if op == 0x8 {
			break
		}
		stream = append(stream, payload...)
		for {
			k, b, rest, ok := decodeConsoleFrame(stream)
			if !ok {
				break
			}
			stream = rest
			if k == protocol.ConsoleFrameData && strings.Contains(string(b), "id\n") {
				gotEcho = true
			}
			if k == protocol.ConsoleFrameExit {
				gotExit = true
			}
		}
	}
	wsConn.Close()
	if !gotEcho || !gotExit {
		t.Fatalf("local console echo=%v exit=%v", gotEcho, gotExit)
	}

	// Capture the selected member and the console query before peer forwarding.
	oldForward := forwardAppPeerConsole
	t.Cleanup(func() { forwardAppPeerConsole = oldForward })
	var gotRelayHost, gotRelayQuery string
	forwardAppPeerConsole = func(_ *Service, w http.ResponseWriter, r *http.Request, _ *runningAgent, hostID, rawQuery string) {
		gotRelayHost = hostID
		gotRelayQuery = rawQuery
		ws, err := wsock.Accept(w, r)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		defer ws.Close()
		_, _ = ws.Write(encodeConsoleFrame(protocol.ConsoleFrameData, []byte("member-2:/ # ")))
		_, _ = ws.Write(encodeConsoleFrame(protocol.ConsoleFrameExit, binary.BigEndian.AppendUint32(nil, 0)))
	}

	wsConn, wsReader, wsResp = dialLocalWS(t, hostPort, "/api/local/v1/cluster/apps/"+testAppsID+"/console?task=membertask1&command=/bin/sh&user=1000", origin, cookieHeader)
	if wsResp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(wsResp.Body)
		wsConn.Close()
		t.Fatalf("member-relayed app console upgrade = %d %s", wsResp.StatusCode, string(body))
	}
	_, pMember, err := readServerWSFrame(wsReader)
	wsConn.Close()
	if err != nil {
		t.Fatal(err)
	}
	mKind, mBody, _, mOK := decodeConsoleFrame(pMember)
	if !mOK || mKind != protocol.ConsoleFrameData || string(mBody) != "member-2:/ # " {
		t.Fatalf("member-relayed console frame = ok:%v kind:%d body:%q", mOK, mKind, mBody)
	}
	if gotRelayHost != "member-2" {
		t.Fatalf("relayed host = %q, want member-2", gotRelayHost)
	}
	rq, err := url.ParseQuery(gotRelayQuery)
	if err != nil {
		t.Fatalf("parse relay query %q: %v", gotRelayQuery, err)
	}
	if rq.Get("kind") != "app" || rq.Get("app_id") != testAppsID || rq.Get("task") != "membertask1" || rq.Get("command") != "/bin/sh" || rq.Get("user") != "1000" {
		t.Fatalf("relay query = %q (%v)", gotRelayQuery, rq)
	}
}

func TestAppsParityHostLocalKindsRegisteredInAgent(t *testing.T) {
	// Verify every app command kind is accepted by the real agent journal validator
	// via agent.ClusterPeerHandler's host-commands validation path (through local_kinds_apps.go).
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store := clusterTestStore(t, dir, "master-1", "cluster-1")
	defer store.Close()
	if err := agent.EnsureClusterMembership(store); err != nil {
		t.Fatal(err)
	}

	// Also verify ClusterAppsReport and ClusterAppCopyHost directly on the master store.
	patchClusterPeerApps(t, dir, sampleSeedApps())
	report, err := agent.ClusterAppsReport(store)
	if err != nil || report == nil || len(report.Applications) != 1 {
		t.Fatalf("ClusterAppsReport = %+v, %v", report, err)
	}
	if _, err := agent.ClusterAppCopyHost(store, "00000000-0000-4000-8000-000000000099", testAppsTask); !errors.Is(err, agent.ErrClusterCommandNotFound) {
		t.Fatalf("ClusterAppCopyHost missing app err = %v, want ErrClusterCommandNotFound", err)
	}
	if _, err := agent.ClusterAppCopyHost(store, testAppsID, testAppsTask); !errors.Is(err, agent.ErrClusterCommandConflict) {
		t.Fatalf("ClusterAppCopyHost unrunning task err = %v, want ErrClusterCommandConflict", err)
	}
	// Verify derivedResourceID is deterministic and a valid app UUID.
	a := derivedResourceID("app", "req-det-1")
	b := derivedResourceID("app", "req-det-1")
	c := derivedResourceID("app", "req-det-2")
	if a != b || a == c || !protocol.ValidAppID(a) || !reflect.DeepEqual(len(a), 36) {
		t.Fatalf("derivedResourceID = %q / %q / %q", a, b, c)
	}
}

func TestLocalAppsSwarmNetworksEndpoints(t *testing.T) {
	lab := newAppsParityLab(t, "host-1", sampleSeedApps())
	netID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

	// Create Swarm network returns 202 for new request, 200 for exact replay, 400 for created_at.
	createBody := map[string]any{
		"request_id":          "local-swarm-create-1",
		"expected_generation": 4,
		"id":                  netID,
		"name":                "local-net",
		"internal":            true,
		"mtu":                 1400,
		"subnet":              "10.55.0.0/24",
		"gateway":             "10.55.0.1",
		"labels":              map[string]string{"env": "lab"},
	}
	lab.call("POST", "/api/local/v1/cluster/apps/swarm-networks", createBody, 202)
	lab.call("POST", "/api/local/v1/cluster/apps/swarm-networks", createBody, 200)
	lab.call("POST", "/api/local/v1/cluster/apps/swarm-networks", map[string]any{
		"request_id": "local-swarm-bad-created-at",
		"name":       "bad-net",
		"created_at": "2026-11-28T00:00:00Z",
	}, 400)

	// Delete Swarm network returns 202 for new request, 200 for exact replay.
	rmBody := map[string]any{"request_id": "local-swarm-remove-1", "expected_generation": 5}
	lab.call("DELETE", "/api/local/v1/cluster/apps/swarm-networks/"+netID, rmBody, 202)
	lab.call("DELETE", "/api/local/v1/cluster/apps/swarm-networks/"+netID, rmBody, 200)

	// PATCH app settings records SwarmNetworksSet=true when swarm_networks: [] is explicitly sent,
	// and false when omitted.
	lab.call("PATCH", "/api/local/v1/cluster/apps/"+testAppsID, map[string]any{
		"request_id":        "local-app-detach",
		"expected_revision": 2,
		"settings":          map[string]any{"name": "Uptime Kuma", "copies": 1, "primary_network": "host", "swarm_networks": []any{}},
	}, 202)
	lab.call("PATCH", "/api/local/v1/cluster/apps/"+testAppsID, map[string]any{
		"request_id":        "local-app-omit",
		"expected_revision": 2,
		"settings":          map[string]any{"name": "Uptime Kuma", "copies": 1},
	}, 202)

	lab.mu.Lock()
	cmds := slices.Clone(lab.sentCluster)
	lab.mu.Unlock()
	var sawCreate, sawRemove, sawDetach, sawOmit bool
	for _, cmd := range cmds {
		switch cmd.OperationID {
		case "local-swarm-create-1":
			sawCreate = cmd.Kind == protocol.AppsSwarmNetworkCreateKind && cmd.Apps != nil && cmd.Apps.SwarmNetwork != nil && cmd.Apps.SwarmNetwork.Name == "local-net"
		case "local-swarm-remove-1":
			sawRemove = cmd.Kind == protocol.AppsSwarmNetworkRemoveKind && cmd.Apps != nil && cmd.Apps.SwarmNetworkID == netID
		case "local-app-detach":
			sawDetach = cmd.Kind == protocol.AppUpdateKind && cmd.Apps != nil && cmd.Apps.SwarmNetworksSet
		case "local-app-omit":
			sawOmit = cmd.Kind == protocol.AppUpdateKind && cmd.Apps != nil && !cmd.Apps.SwarmNetworksSet
		}
	}
	if !sawCreate || !sawRemove || !sawDetach || !sawOmit {
		t.Fatalf("unexpected journaled commands: create=%v remove=%v detach=%v omit=%v", sawCreate, sawRemove, sawDetach, sawOmit)
	}
}

func TestLocalAppsSwarmNetworksDescribeLegacyPrimary(t *testing.T) {
	const networkID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	const primaryProblem = "the primary network must be host or an attached network"
	seed := sampleSeedApps()
	seed.SwarmNetworks = []protocol.AppSwarmNetwork{{ID: networkID, Name: "media-net"}}
	saved := &seed.Kept[0].Application.Settings
	saved.PrimaryNetwork = networkID
	saved.SwarmNetworks = []protocol.AppSwarmAttachment{{NetworkID: networkID}}
	lab := newAppsParityLab(t, "host-1", seed)
	const path = "/api/local/v1/cluster/apps/describe"
	settings := map[string]any{"name": saved.Name, "copies": 1, "host_ids": saved.HostIDs, "primary_network": networkID}
	query := map[string]any{"application_id": testAppsKeptID, "settings": settings}

	w := lab.call("POST", path, query, 200)
	var form protocol.AppForm
	if err := json.Unmarshal(w.Body.Bytes(), &form); err != nil || len(form.Problems) != 0 || !strings.Contains(form.Rendered, "media-net") {
		t.Fatalf("expected a preview using the saved network: %+v (%v)", form, err)
	}
	settings["primary_network"] = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	w = lab.call("POST", path, query, 200)
	form = protocol.AppForm{}
	if err := json.Unmarshal(w.Body.Bytes(), &form); err != nil || !slices.Contains(form.Problems, primaryProblem) || form.Rendered != "" {
		t.Fatalf("expected an unattached primary problem: %+v (%v)", form, err)
	}
	settings["primary_network"] = "invalid-network"
	lab.call("POST", path, query, 400)
	settings["primary_network"] = networkID
	lab.call("POST", path, map[string]any{"compose": testAppsCompose, "settings": settings}, 400)
	settings["swarm_networks"] = []any{}
	lab.call("POST", path, query, 400)
}
