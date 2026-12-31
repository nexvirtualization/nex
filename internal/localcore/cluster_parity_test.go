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
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestClusterParityAuthAndCSRF(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1")
	getRoutes := []string{
		"/api/local/v1/cluster/members",
		"/api/local/v1/cluster/join-requirements",
		"/api/local/v1/cluster/evacuations",
		"/api/local/v1/cluster/stats?range=10m",
		"/api/local/v1/cluster/ha",
		"/api/local/v1/cluster/ha/app-hardware",
		"/api/local/v1/cluster/recovery",
		"/api/local/v1/cluster/operations",
		"/api/local/v1/cluster/hosts/host-1/operations",
		"/api/local/v1/cluster/hosts/host-1/operations/op-1",
	}
	for _, p := range getRoutes {
		if w := callLocal(lab.s, http.MethodGet, p, nil, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without session = %d, want 401", p, w.Code)
		}
	}

	mutRoutes := []struct{ method, path string }{
		{http.MethodPost, "/api/local/v1/cluster/initialize"},
		{http.MethodPost, "/api/local/v1/cluster/join-check"},
		{http.MethodPut, "/api/local/v1/cluster/name"},
		{http.MethodPost, "/api/local/v1/cluster/master/cancel"},
		{http.MethodPost, "/api/local/v1/cluster/members/host-1/maintenance"},
		{http.MethodPost, "/api/local/v1/cluster/members/host-1/power"},
		{http.MethodPost, "/api/local/v1/cluster/members/host-1/evacuation"},
		{http.MethodPost, "/api/local/v1/cluster/members/host-1/evacuation/preview"},
		{http.MethodPut, "/api/local/v1/cluster/ha"},
		{http.MethodPost, "/api/local/v1/cluster/ha/approvals/ap-1"},
		{http.MethodPost, "/api/local/v1/cluster/recovery"},
		{http.MethodPost, "/api/local/v1/cluster/recovery/discover"},
		{http.MethodPost, "/api/local/v1/cluster/recovery/preflight"},
		{http.MethodPost, "/api/local/v1/cluster/recovery/cancel"},
	}
	for _, rt := range mutRoutes {
		if w := callLocal(lab.s, rt.method, rt.path, map[string]any{}, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without session = %d, want 401", rt.method, rt.path, w.Code)
		}
		if w := callLocal(lab.s, rt.method, rt.path, map[string]any{}, lab.cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
			t.Errorf("%s %s without CSRF = %d, want 403", rt.method, rt.path, w.Code)
		}
		if w := callLocal(lab.s, rt.method, rt.path, map[string]any{}, lab.cookie, lab.csrf, "https://evil.example"); w.Code != http.StatusForbidden {
			t.Errorf("%s %s with bad origin = %d, want 403", rt.method, rt.path, w.Code)
		}
	}
}

// setupJoinedMemberService creates a localcore Service whose store is a joined cluster member
// (not the cluster master), paired with a real master store.
func setupJoinedMemberService(t *testing.T) (*Service, string, string) {
	t.Helper()
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	member := clusterTestStore(t, cfg.AgentStateDir, "member-1", "member-default")
	csr, err := agent.ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}

	masterDir := t.TempDir()
	master := clusterTestStore(t, masterDir, "master-1", "cluster-1")
	master.State.ClusterName = "Lab Cluster"
	if err := master.Save(); err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	if _, _, err := agent.CreateClusterJoinOffer(master, "https://master.example.test:9444", "member-1", csr); err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := agent.ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(agent.ClusterPeerHandler(master))
	srv.TLS = tlsCfg
	srv.StartTLS()
	defer srv.Close()

	ca, offer, err := agent.CreateClusterJoinOffer(master, srv.URL, "member-1", csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.JoinClusterPeer(context.Background(), member, srv.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	if err := member.Close(); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := loginLocal(t, s)
	return s, cookie, csrf
}

func TestClusterParityMemberHostReturns409(t *testing.T) {
	s, cookie, csrf := setupJoinedMemberService(t)

	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/local/v1/cluster/members", nil},
		{http.MethodGet, "/api/local/v1/cluster/join-requirements", nil},
		{http.MethodPut, "/api/local/v1/cluster/name", map[string]any{"request_id": "req-1", "name": "New", "expected_name": "Old"}},
		{http.MethodPost, "/api/local/v1/cluster/master/cancel", map[string]any{"request_id": "req-2", "host_id": "member-1"}},
		{http.MethodPost, "/api/local/v1/cluster/members/member-1/maintenance", map[string]any{"request_id": "req-3", "enabled": true}},
		{http.MethodPost, "/api/local/v1/cluster/members/member-1/power", map[string]any{"request_id": "req-power-1", "action": "reboot", "confirmed_host_id": "member-1"}},
		{http.MethodPost, "/api/local/v1/cluster/members/member-1/evacuation", map[string]any{"request_id": "req-4", "action": "evacuate"}},
		{http.MethodPost, "/api/local/v1/cluster/members/member-1/evacuation/preview", map[string]any{}},
		{http.MethodGet, "/api/local/v1/cluster/evacuations", nil},
		{http.MethodGet, "/api/local/v1/cluster/stats?range=10m", nil},
		{http.MethodGet, "/api/local/v1/cluster/ha", nil},
		{http.MethodPut, "/api/local/v1/cluster/ha", map[string]any{"request_id": "req-5", "ha": map[string]any{"enabled": false}, "expected": map[string]any{"enabled": false}}},
		{http.MethodPost, "/api/local/v1/cluster/ha/approvals/ap-1", map[string]any{"request_id": "req-6", "approve": true}},
		{http.MethodGet, "/api/local/v1/cluster/ha/app-hardware", nil},
		{http.MethodGet, "/api/local/v1/cluster/recovery", nil},
		{http.MethodPost, "/api/local/v1/cluster/recovery", map[string]any{"request_id": "req-7", "confirmation": "Lab Cluster", "vms": []map[string]any{{"vm_id": "vm-1"}}}},
		{http.MethodPost, "/api/local/v1/cluster/recovery/discover", map[string]any{}},
		{http.MethodPost, "/api/local/v1/cluster/recovery/preflight", map[string]any{"vms": []map[string]any{{"vm_id": "vm-1"}}}},
		{http.MethodPost, "/api/local/v1/cluster/recovery/cancel", map[string]any{"request_id": "req-8", "recovery_id": "rec-1"}},
		{http.MethodGet, "/api/local/v1/cluster/operations", nil},
		{http.MethodGet, "/api/local/v1/cluster/hosts/master-1/operations", nil},
		{http.MethodGet, "/api/local/v1/cluster/hosts/master-1/operations/op-1", nil},
	}

	for _, tc := range cases {
		w := callLocal(s, tc.method, tc.path, tc.body, cookie, csrf, "https://core.test")
		if w.Code != http.StatusConflict {
			t.Errorf("%s %s on member = %d %s, want 409", tc.method, tc.path, w.Code, w.Body.String())
			continue
		}
		var body map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Errorf("%s %s invalid JSON: %v", tc.method, tc.path, err)
			continue
		}
		if !strings.Contains(body["error"], "this host is not the cluster master") || body["master_host_id"] != "master-1" {
			t.Errorf("%s %s 409 payload = %+v", tc.method, tc.path, body)
		}
	}
}

func TestClusterParityBootstrapAndJoinCheck(t *testing.T) {
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := loginLocal(t, s)

	// Invalid initialize requests return 400.
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/initialize", map[string]any{"request_id": "bad id!"}, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad request_id init = %d %s, want 400", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/initialize", map[string]any{"request_id": "init-bad", "cluster_name": "bad\nname"}, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad cluster_name init = %d %s, want 400", w.Code, w.Body)
	}

	// Join-check validation 400.
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/join-check", map[string]any{"cluster_id": ""}, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad join-check = %d %s, want 400", w.Code, w.Body)
	}

	// Join-check on bare unenrolled host returns eligible=true with unknown uplink/cpu rows.
	reqs := map[string]any{
		"cluster_id":         "remote-cluster",
		"cluster_name":       "Remote",
		"master_host_id":     "remote-master",
		"core_version":       version.Version,
		"uplink_detection":   true,
		"cpu_baseline_model": "EPYC-Milan",
		"networks":           []map[string]any{{"id": "net-1", "name": "Prod", "vlan": 100, "uplink": "eth0"}},
	}
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/join-check", reqs, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("unenrolled join-check = %d %s, want 200", w.Code, w.Body)
	}
	var chk joinCheckResponse
	if err := json.Unmarshal(w.Body.Bytes(), &chk); err != nil {
		t.Fatal(err)
	}
	if !chk.Eligible || chk.HostID != "" || len(chk.Rows) < 5 {
		t.Fatalf("unexpected unenrolled join-check = %+v", chk)
	}

	// Versions are shown in the release form.
	reqs["core_version"] = "0.10.9~~dev.166"
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/join-check", reqs, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "runs Nex Core 0.10.9-dev.166;") {
		t.Fatalf("join-check of another version = %d %s", w.Code, w.Body)
	}

	// Initialize standalone cluster.
	initReq := map[string]any{"request_id": "init-1", "cluster_name": "Lab Standalone"}
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/initialize", initReq, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("initialize = %d %s, want 200", w.Code, w.Body)
	}
	var initResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp["host_id"] == "" || initResp["cluster_id"] == "" || initResp["cluster_name"] != "Lab Standalone" || initResp["role"] != "master" {
		t.Fatalf("unexpected init response: %+v", initResp)
	}

	// Exact retry replays 200 with identical identity.
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/initialize", initReq, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("initialize replay = %d %s, want 200", w.Code, w.Body)
	}
	var replayResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &replayResp); err != nil {
		t.Fatal(err)
	}
	if replayResp["host_id"] != initResp["host_id"] || replayResp["cluster_id"] != initResp["cluster_id"] {
		t.Fatalf("replay mismatch: got %+v want %+v", replayResp, initResp)
	}

	// Different request_id on already-initialized host returns 409.
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/initialize", map[string]any{"request_id": "init-2", "cluster_name": "Other"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("second initialize = %d %s, want 409", w.Code, w.Body)
	}

	w = callLocal(s, http.MethodGet, "/api/local/v1/capabilities", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("capabilities = %d %s", w.Code, w.Body)
	}
	var caps capabilitiesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &caps); err != nil {
		t.Fatal(err)
	}
	if caps.Role != "master" || caps.HostID != initResp["host_id"] || caps.ClusterID != initResp["cluster_id"] {
		t.Fatalf("capabilities after init = %+v", caps)
	}

	// Join requirements on the new master returns its cluster identity and version.
	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/join-requirements", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("join-requirements = %d %s", w.Code, w.Body)
	}
	var gotReqs joinRequirementsPayload
	if err := json.Unmarshal(w.Body.Bytes(), &gotReqs); err != nil {
		t.Fatal(err)
	}
	if gotReqs.ClusterID != initResp["cluster_id"] || gotReqs.ClusterName != "Lab Standalone" || gotReqs.MasterHostID != initResp["host_id"] || gotReqs.CoreVersion != version.Version || !gotReqs.UplinkDetection {
		t.Fatalf("unexpected join-requirements: %+v", gotReqs)
	}

	// Checking join against ourselves refuses join.
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/join-check", gotReqs, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("self join-check = %d %s", w.Code, w.Body)
	}
	chk = joinCheckResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &chk); err != nil {
		t.Fatal(err)
	}
	if chk.Eligible {
		t.Fatalf("master reported eligible to join itself: %+v", chk)
	}

	// Simulate a crash/failed final receipt write after membership was persisted:
	// an incomplete intent with the same request_id resumes cleanly and returns 200.
	pendingIntent := clusterInitReceipt{RequestID: "init-1", RequestedName: "Lab Standalone", Completed: false}
	if err := savePrivate(s.clusterInitReceiptPath(), pendingIntent); err != nil {
		t.Fatal(err)
	}
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/initialize", initReq, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("initialize resume after crash = %d %s, want 200", w.Code, w.Body)
	}
	var resumedResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &resumedResp); err != nil {
		t.Fatal(err)
	}
	if resumedResp["host_id"] != initResp["host_id"] || resumedResp["cluster_id"] != initResp["cluster_id"] {
		t.Fatalf("resumed init mismatch: got %+v want %+v", resumedResp, initResp)
	}
}

func TestClusterParityUnenrolledJoinInvitation(t *testing.T) {
	// A standalone master accepts joins over mTLS without a Controller.
	masterSvc, masterCfg := testService(t)
	if err := os.MkdirAll(filepath.Join(masterCfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	masterCookie, masterCSRF := loginLocal(t, masterSvc)
	w := callLocal(masterSvc, http.MethodPost, "/api/local/v1/cluster/initialize", map[string]string{
		"request_id":   "init-master-1",
		"cluster_name": "Standalone Lab",
	}, masterCookie, masterCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("master initialize = %d %s", w.Code, w.Body)
	}
	var masterInit map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &masterInit); err != nil {
		t.Fatal(err)
	}
	masterPeer := httptest.NewUnstartedServer(masterSvc.ClusterPeerHandler())
	var err error
	masterPeer.TLS, err = masterSvc.ClusterPeerTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	masterPeer.StartTLS()
	defer masterPeer.Close()

	// The joiner has no host ID or Controller enrollment yet.
	joinerSvc, joinerCfg := testService(t)
	if err := os.MkdirAll(filepath.Join(joinerCfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	joinerCookie, joinerCSRF := loginLocal(t, joinerSvc)

	// Calling join-csr on a fresh host assigns its durable HostID before minting an invitation.
	w = callLocal(joinerSvc, http.MethodPost, "/api/local/v1/cluster/join-csr", map[string]any{}, joinerCookie, joinerCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("fresh join-csr = %d %s, want 200", w.Code, w.Body)
	}
	var csrResp map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &csrResp); err != nil || csrResp["host_id"] == "" || csrResp["csr_pem"] == "" {
		t.Fatalf("unexpected join-csr response: %+v err=%v", csrResp, err)
	}
	joinerHostID := csrResp["host_id"]

	// The invitation binds the exact joiner identity.
	invW := callLocal(masterSvc, http.MethodPost, "/api/local/v1/cluster/invitations", map[string]string{
		"member_host_id": joinerHostID,
		"master_url":     masterPeer.URL,
	}, masterCookie, masterCSRF, "https://core.test")
	if invW.Code != http.StatusOK {
		t.Fatalf("master invitation = %d %s", invW.Code, invW.Body)
	}
	var invitation protocol.ClusterJoinInvitation
	if err := json.Unmarshal(invW.Body.Bytes(), &invitation); err != nil {
		t.Fatal(err)
	}

	// Run redeems the invitation against the master's peer listener.
	joinBody := map[string]string{
		"request_id":     "unenrolled-join-1",
		"master_url":     invitation.MasterURL,
		"cluster_ca_pem": invitation.ClusterCAPEM,
		"invitation":     invitation.Invitation,
		"peer_origin":    "https://fresh.example.test:9444",
	}
	w = callLocal(joinerSvc, http.MethodPost, "/api/local/v1/cluster/join-invitation", joinBody, joinerCookie, joinerCSRF, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("unenrolled join-invitation = %d %s, want 202", w.Code, w.Body)
	}
	var op agent.ClusterOperation
	if err := json.Unmarshal(w.Body.Bytes(), &op); err != nil || op.OperationID != "unenrolled-join-1" || op.Kind != "cluster-join" {
		t.Fatalf("unexpected join op = %+v: %v", op, err)
	}

	// Exact retry replays 200; mutated retry returns 409.
	w = callLocal(joinerSvc, http.MethodPost, "/api/local/v1/cluster/join-invitation", joinBody, joinerCookie, joinerCSRF, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("unenrolled join-invitation replay = %d %s, want 200", w.Code, w.Body)
	}
	mutated := map[string]string{
		"request_id":     "unenrolled-join-1",
		"master_url":     invitation.MasterURL,
		"cluster_ca_pem": invitation.ClusterCAPEM,
		"invitation":     invitation.Invitation,
		"peer_origin":    "https://other.example.test:9444",
	}
	w = callLocal(joinerSvc, http.MethodPost, "/api/local/v1/cluster/join-invitation", mutated, joinerCookie, joinerCSRF, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("mutated join-invitation replay = %d %s, want 409", w.Code, w.Body)
	}

	// Both hosts must reach ready membership without Controller enrollment.
	handoffAgents.Lock()
	masterAgent, _ := getHandoffAgent(masterCfg.AgentStateDir)
	joinerAgent, _ := getHandoffAgent(joinerCfg.AgentStateDir)
	handoffAgents.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for {
		mm, mErr := agent.Membership(masterAgent.store)
		jm, jErr := agent.Membership(joinerAgent.store)
		masterReady := mErr == nil && slices.ContainsFunc(mm.Members, func(m protocol.ClusterMember) bool {
			return m.HostID == joinerHostID && m.Status == "ready"
		})
		joinerReady := jErr == nil && jm.ClusterID == masterInit["cluster_id"] && jm.MasterHostID == masterInit["host_id"] &&
			slices.ContainsFunc(jm.Members, func(m protocol.ClusterMember) bool {
				return m.HostID == joinerHostID && m.Status == "ready"
			})
		if masterReady && joinerReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Controller-free join did not converge to ready membership: master=%+v (%v) joiner=%+v (%v)", mm, mErr, jm, jErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestClusterParityClusterOpsAndReplay(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1", "host-2")

	// Read current generation from /cluster/members.
	w := lab.call(http.MethodGet, "/api/local/v1/cluster/members", nil, http.StatusOK)
	var members membersReportResponse
	if err := json.Unmarshal(w.Body.Bytes(), &members); err != nil {
		t.Fatal(err)
	}
	if members.ClusterName != lab.name || members.MasterHostID != "host-1" || len(members.Members) != 2 {
		t.Fatalf("members report = %+v", members)
	}
	var host2Name string
	for _, m := range members.Members {
		if m.HostID == "host-2" {
			host2Name = m.Name
			if m.Role != "member" || m.Replica == nil {
				t.Fatalf("unexpected member row: %+v", m)
			}
		}
	}

	lab.call(http.MethodPut, "/api/local/v1/cluster/name", map[string]any{"request_id": "bad id!", "name": "New", "expected_name": lab.name}, http.StatusBadRequest)
	lab.call(http.MethodPut, "/api/local/v1/cluster/name", map[string]any{"request_id": "ren-1", "name": "New", "expected_name": "Wrong"}, http.StatusConflict)
	rename := map[string]any{"request_id": "ren-1", "name": "Renamed Lab", "expected_name": lab.name}
	lab.call(http.MethodPut, "/api/local/v1/cluster/name", rename, http.StatusAccepted)
	lab.call(http.MethodPut, "/api/local/v1/cluster/name", rename, http.StatusOK)
	rename["name"] = "Different Name"
	lab.call(http.MethodPut, "/api/local/v1/cluster/name", rename, http.StatusConflict)

	lab.call(http.MethodPost, "/api/local/v1/cluster/master/cancel", map[string]any{"request_id": "can-bad", "host_id": "host-2", "fence_confirmed": true}, http.StatusBadRequest)
	lab.call(http.MethodPost, "/api/local/v1/cluster/master/cancel", map[string]any{"request_id": "can-bad2", "host_id": "host-2", "fence_confirmed": true, "fence_host_ids": []string{"unknown"}}, http.StatusBadRequest)
	lab.call(http.MethodPost, "/api/local/v1/cluster/master/cancel", map[string]any{"request_id": "can-gen", "host_id": "host-2", "expected_version": members.Generation + 99}, http.StatusConflict)
	cancelReq := map[string]any{"request_id": "can-1", "host_id": "host-2", "expected_version": members.Generation, "fence_confirmed": true, "fence_host_ids": []string{"host-2"}}
	lab.call(http.MethodPost, "/api/local/v1/cluster/master/cancel", cancelReq, http.StatusAccepted)
	lab.call(http.MethodPost, "/api/local/v1/cluster/master/cancel", cancelReq, http.StatusOK)
	cancelReq["fence_confirmed"] = false
	cancelReq["fence_host_ids"] = nil
	lab.call(http.MethodPost, "/api/local/v1/cluster/master/cancel", cancelReq, http.StatusConflict)

	// A stale expected_version must block both master changes and ejections.
	lab.call(http.MethodPost, "/api/local/v1/cluster/master", map[string]any{"request_id": "m-gen", "host_id": "host-2", "confirmation": lab.name, "expected_version": members.Generation + 99}, http.StatusConflict)
	lab.call(http.MethodPost, "/api/local/v1/cluster/master", map[string]any{"request_id": "m-gen-ok", "host_id": "host-2", "confirmation": lab.name, "expected_version": members.Generation}, http.StatusAccepted)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/eject", map[string]any{"request_id": "ej-gen", "confirmation": host2Name, "expected_version": members.Generation + 99}, http.StatusConflict)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/eject", map[string]any{"request_id": "ej-gen-ok", "confirmation": host2Name, "expected_version": members.Generation}, http.StatusAccepted)

	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/maintenance", map[string]any{"request_id": "bad id!", "enabled": true}, http.StatusBadRequest)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-9/maintenance", map[string]any{"request_id": "mnt-1", "enabled": true}, http.StatusConflict)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/maintenance", map[string]any{"request_id": "mnt-gen", "enabled": true, "expected_version": members.Generation + 99}, http.StatusConflict)
	maint := map[string]any{"request_id": "mnt-1", "enabled": true, "expected_version": members.Generation}
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/maintenance", maint, http.StatusAccepted)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/maintenance", maint, http.StatusOK)
	maint["enabled"] = false
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/maintenance", maint, http.StatusConflict)

	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/power", map[string]any{"request_id": "short", "action": "reboot", "confirmed_host_id": "host-2"}, http.StatusBadRequest)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/power", map[string]any{"request_id": "power-req-001", "action": "explode", "confirmed_host_id": "host-2"}, http.StatusBadRequest)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/power", map[string]any{"request_id": "power-req-001", "action": "reboot", "confirmed_host_id": "host-1"}, http.StatusBadRequest)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-9/power", map[string]any{"request_id": "power-req-001", "action": "reboot", "confirmed_host_id": "host-9"}, http.StatusConflict)
	power := map[string]any{"request_id": "power-req-001", "action": "reboot", "confirmed_host_id": "host-2"}
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/power", power, http.StatusAccepted)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/power", power, http.StatusOK)
	power["action"] = "shutdown"
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/power", power, http.StatusConflict)

	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/evacuation", map[string]any{"request_id": "ev-bad", "action": "fly"}, http.StatusBadRequest)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/evacuation", map[string]any{"request_id": "ev-bad2", "action": "evacuate", "exit_maintenance": true}, http.StatusBadRequest)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-9/evacuation", map[string]any{"request_id": "ev-1", "action": "evacuate"}, http.StatusConflict)
	evac := map[string]any{"request_id": "ev-1", "action": "evacuate"}
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/evacuation", evac, http.StatusAccepted)
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/evacuation", evac, http.StatusOK)
	evac["action"] = "cancel"
	lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-2/evacuation", evac, http.StatusConflict)

	w = lab.call(http.MethodPost, "/api/local/v1/cluster/members/host-1/evacuation/preview", map[string]any{}, http.StatusOK)
	var plan protocol.ClusterEvacuation
	if err := json.Unmarshal(w.Body.Bytes(), &plan); err != nil || plan.HostID != "host-1" {
		t.Fatalf("evacuation preview = %+v: %v", plan, err)
	}
	w = lab.call(http.MethodGet, "/api/local/v1/cluster/evacuations", nil, http.StatusOK)
	var evList struct {
		Evacuations []protocol.ClusterEvacuation `json:"evacuations"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &evList); err != nil {
		t.Fatal(err)
	}

	lab.call(http.MethodGet, "/api/local/v1/cluster/stats?range=bogus", nil, http.StatusBadRequest)
	lab.call(http.MethodGet, "/api/local/v1/cluster/stats?range=10m&extra=1", nil, http.StatusBadRequest)
	w = lab.call(http.MethodGet, "/api/local/v1/cluster/stats?range=10m", nil, http.StatusOK)
	var stats clusterUsageResponse
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.Object != "cluster" || stats.Range != "10m" || len(stats.Series) != 5 || len(stats.Hosts) != 2 {
		t.Fatalf("unexpected cluster stats = %+v", stats)
	}
}

func TestClusterParityHA(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1")

	// GET /cluster/ha
	w := lab.call(http.MethodGet, "/api/local/v1/cluster/ha", nil, http.StatusOK)
	var view struct {
		ClusterID     string                `json:"cluster_id"`
		Authoritative bool                  `json:"authoritative"`
		Connection    string                `json:"connection"`
		HA            protocol.ClusterHA    `json:"ha"`
		Approvals     []protocol.HAApproval `json:"approvals"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if !view.Authoritative || view.Connection != "fresh" || view.ClusterID != "cluster-1" {
		t.Fatalf("unexpected HA view = %+v", view)
	}

	// PUT /cluster/ha validation and replay
	lab.call(http.MethodPut, "/api/local/v1/cluster/ha", map[string]any{"request_id": "bad id!", "ha": map[string]any{}, "expected": map[string]any{}}, http.StatusBadRequest)
	lab.call(http.MethodPut, "/api/local/v1/cluster/ha", map[string]any{
		"request_id": "ha-bad-tz",
		"ha": map[string]any{
			"enabled": true,
			"policies": []map[string]any{{
				"id": "pol-1", "name": "Prod",
				"return": map[string]any{"mode": "stay"},
				"limits": map[string]any{
					"max_actions_per_hour": 3,
					"quiet_hours":          map[string]any{"start": "22:00", "end": "06:00", "time_zone": "Mars/Olympus"},
				},
			}},
		},
		"expected": map[string]any{},
	}, http.StatusBadRequest)

	haPut := map[string]any{
		"request_id": "ha-put-1",
		"ha": map[string]any{
			"enabled": true,
			"policies": []map[string]any{{
				"id": "pol-1", "name": "Prod",
				"return": map[string]any{"mode": "stay"},
				"limits": map[string]any{
					"priority":             50,
					"max_actions_per_hour": 3,
					"quiet_hours":          map[string]any{"start": "22:00", "end": "06:00", "time_zone": "UTC"},
				},
			}},
		},
		"expected": map[string]any{},
	}
	lab.call(http.MethodPut, "/api/local/v1/cluster/ha", haPut, http.StatusAccepted)
	lab.call(http.MethodPut, "/api/local/v1/cluster/ha", haPut, http.StatusOK)
	haPut["ha"].(map[string]any)["enabled"] = false
	lab.call(http.MethodPut, "/api/local/v1/cluster/ha", haPut, http.StatusConflict)

	// POST /cluster/ha/approvals/{id}: unknown approval returns 404.
	lab.call(http.MethodPost, "/api/local/v1/cluster/ha/approvals/missing-ap", map[string]any{"request_id": "ap-req-1", "approve": true}, http.StatusNotFound)

	// Seed a pending approval in cluster/ha.json on the master store.
	haStatePath := filepath.Join(lab.s.cfg.AgentStateDir, "cluster/ha.json")
	rawHA, _ := json.Marshal(map[string]any{
		"approvals": []protocol.HAApproval{{
			ID:           "ap-1",
			PolicyID:     "pol-1",
			VMID:         "vm-1",
			Action:       protocol.HAActionMove,
			TargetHostID: "host-2",
			Reason:       "balance",
			CreatedAt:    time.Now().UTC(),
		}},
	})
	if err := os.WriteFile(haStatePath, rawHA, 0600); err != nil {
		t.Fatal(err)
	}

	apReq := map[string]any{"request_id": "ap-req-2", "approve": true}
	lab.call(http.MethodPost, "/api/local/v1/cluster/ha/approvals/ap-1", apReq, http.StatusAccepted)
	lab.call(http.MethodPost, "/api/local/v1/cluster/ha/approvals/ap-1", apReq, http.StatusOK)
	apReq["approve"] = false
	lab.call(http.MethodPost, "/api/local/v1/cluster/ha/approvals/ap-1", apReq, http.StatusConflict)

	// GET /cluster/ha/app-hardware
	w = lab.call(http.MethodGet, "/api/local/v1/cluster/ha/app-hardware", nil, http.StatusOK)
	var hw map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &hw); err != nil {
		t.Fatal(err)
	}
	if _, ok := hw["available"]; !ok {
		t.Fatalf("missing available field in app-hardware response: %+v", hw)
	}
}

func TestClusterParityRecovery(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1", "host-2")

	// GET /cluster/recovery
	w := lab.call(http.MethodGet, "/api/local/v1/cluster/recovery", nil, http.StatusOK)
	var view struct {
		ClusterID  string `json:"cluster_id"`
		Connection string `json:"connection"`
		Supported  bool   `json:"supported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil || !view.Supported || view.Connection != "fresh" {
		t.Fatalf("recovery view = %+v: %v", view, err)
	}

	// POST /cluster/recovery/discover
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery/discover", map[string]any{"start": true}, http.StatusBadRequest)
	w = lab.call(http.MethodPost, "/api/local/v1/cluster/recovery/discover", map[string]any{}, http.StatusOK)
	var disc struct {
		ClusterID string                      `json:"cluster_id"`
		Discovery *protocol.RecoveryDiscovery `json:"discovery"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &disc); err != nil || disc.Discovery == nil {
		t.Fatalf("recovery discover = %+v: %v", disc, err)
	}

	// POST /cluster/recovery/preflight
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery/preflight", map[string]any{}, http.StatusBadRequest)
	w = lab.call(http.MethodPost, "/api/local/v1/cluster/recovery/preflight", map[string]any{
		"vms": []map[string]any{{"vm_id": "vm-1", "host_id": "host-1"}},
	}, http.StatusOK)
	var pre struct {
		ClusterID string                      `json:"cluster_id"`
		Preflight *protocol.RecoveryPreflight `json:"preflight"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &pre); err != nil || pre.Preflight == nil {
		t.Fatalf("recovery preflight = %+v: %v", pre, err)
	}

	// POST /cluster/recovery: validation, confirmation, normalized replay & conflict.
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery", map[string]any{
		"request_id":   "rec-1",
		"confirmation": "wrong-name",
		"vms":          []map[string]any{{"vm_id": "vm-1"}},
	}, http.StatusBadRequest)

	recReq := map[string]any{
		"request_id":        "rec-1",
		"confirmation":      "  lab cluster  ",
		"storage_ids":       []string{"st-b", "st-a"},
		"hosts_powered_off": true,
		"powered_off_hosts": []string{"host-2", "host-2"},
		"vms": []map[string]any{
			{"vm_id": "vm-b"},
			{"vm_id": "vm-a", "host_id": "host-1"},
		},
		"start": true,
	}
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery", recReq, http.StatusAccepted)
	// Reordered slices still replay 200 identically.
	recReplay := map[string]any{
		"request_id":        "rec-1",
		"confirmation":      "Lab cluster",
		"storage_ids":       []string{"st-a", "st-b"},
		"hosts_powered_off": true,
		"powered_off_hosts": []string{"host-2"},
		"vms": []map[string]any{
			{"vm_id": "vm-a", "host_id": "host-1"},
			{"vm_id": "vm-b"},
		},
		"start": true,
	}
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery", recReplay, http.StatusOK)
	recReplay["start"] = false
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery", recReplay, http.StatusConflict)

	// POST /cluster/recovery/cancel
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery/cancel", map[string]any{"request_id": "bad id!", "recovery_id": "rec-1"}, http.StatusBadRequest)
	cancelReq := map[string]any{"request_id": "rec-cancel-1", "recovery_id": "rec-1"}
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery/cancel", cancelReq, http.StatusAccepted)
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery/cancel", cancelReq, http.StatusOK)
	cancelReq["recovery_id"] = "rec-2"
	lab.call(http.MethodPost, "/api/local/v1/cluster/recovery/cancel", cancelReq, http.StatusConflict)
}

func TestClusterParityJournalAndPeerForwarding(t *testing.T) {
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	master := clusterTestStore(t, cfg.AgentStateDir, "master-1", "cluster-1")
	master.State.ClusterName = "Lab Cluster"
	if err := agent.EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}

	// Create and join a real member with a live mTLS peer server.
	memberDir := t.TempDir()
	t.Cleanup(agent.AllowDirectPeerCommandsForTests(cfg.AgentStateDir))
	t.Cleanup(agent.AllowDirectPeerCommandsForTests(memberDir))
	member := clusterTestStore(t, memberDir, "member-1", "member-default")
	defer member.Close()
	csr, err := agent.ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.CreateClusterJoinOffer(master, "https://master.example.test:9444", "member-1", csr); err != nil {
		t.Fatal(err)
	}
	masterTLS, err := agent.ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	masterSrv := httptest.NewUnstartedServer(agent.ClusterPeerHandler(master))
	masterSrv.TLS = masterTLS
	masterSrv.StartTLS()
	defer masterSrv.Close()

	ca, offer, err := agent.CreateClusterJoinOffer(master, masterSrv.URL, "member-1", csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.JoinClusterPeer(context.Background(), member, masterSrv.URL, ca, offer); err != nil {
		t.Fatal(err)
	}

	// Start the member's mTLS peer handler and advertise its origin to the master.
	memberTLS, err := agent.ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	memberSrv := httptest.NewUnstartedServer(agent.ClusterPeerHandler(member))
	memberSrv.TLS = memberTLS
	memberSrv.StartTLS()
	defer memberSrv.Close()
	if err := agent.AdvertiseClusterPeerOrigin(context.Background(), member, memberSrv.URL); err != nil {
		t.Fatal(err)
	}

	// Seed journal entries on master and member.
	t1 := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	master.State.Journal["op-master-1"] = agent.JournalEntry{
		Command: &protocol.Command{
			OperationID: "op-master-1",
			Kind:        "cluster-maintenance",
			Cluster:     &protocol.ClusterCommand{Action: "maintenance", MemberHostID: "member-1", Enabled: true},
		},
		Status:      "succeeded",
		RequestedAt: t1,
		ObservedAt:  t1,
	}
	if err := master.Save(); err != nil {
		t.Fatal(err)
	}
	if err := master.Close(); err != nil {
		t.Fatal(err)
	}

	member.State.Journal["op-member-1"] = agent.JournalEntry{
		Command: &protocol.Command{
			OperationID: "op-member-1",
			Kind:        "vm-power",
			Power:       &protocol.VMPowerRequest{VMID: "vm-42", Action: "start"},
		},
		Status:      "succeeded",
		RequestedAt: t2,
		ObservedAt:  t2,
	}
	if err := member.Save(); err != nil {
		t.Fatal(err)
	}

	cookie, csrf := loginLocal(t, s)

	// Cluster operations from all hosts share one newest-first ordering.
	w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/operations", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("cluster operations = %d %s", w.Code, w.Body)
	}
	var list journalListResponse
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Hosts) != 2 || len(list.Operations) != 2 {
		t.Fatalf("expected 2 hosts and 2 ops, got %+v", list)
	}
	if list.Operations[0].OperationID != "op-member-1" || list.Operations[1].OperationID != "op-master-1" {
		t.Fatalf("unexpected operation order: %+v", list.Operations)
	}
	if list.Operations[1].Target != "member-1" || list.Operations[1].Action != "enter" {
		t.Fatalf("master journal detail missing target/action: %+v", list.Operations[1])
	}

	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/operations?host=member-1", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("filtered operations = %d %s", w.Code, w.Body)
	}
	list = journalListResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Hosts) != 1 || len(list.Operations) != 1 || list.Operations[0].OperationID != "op-member-1" {
		t.Fatalf("filtered operations = %+v", list)
	}
	if w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/operations?host=unknown", nil, cookie, csrf, "https://core.test"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host filter = %d, want 404", w.Code)
	}

	// Per-host listings cover both local and forwarded requests.
	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/hosts/master-1/operations", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("master host operations = %d %s", w.Code, w.Body)
	}
	var hostList hostJournalResponse
	if err := json.Unmarshal(w.Body.Bytes(), &hostList); err != nil || hostList.HostID != "master-1" || len(hostList.Operations) != 1 {
		t.Fatalf("master host operations = %+v: %v", hostList, err)
	}

	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/hosts/member-1/operations", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("member host operations = %d %s", w.Code, w.Body)
	}
	hostList = hostJournalResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &hostList); err != nil || hostList.HostID != "member-1" || len(hostList.Operations) != 1 || hostList.Operations[0].OperationID != "op-member-1" {
		t.Fatalf("member host operations = %+v: %v", hostList, err)
	}

	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/hosts/master-1/operations/op-master-1", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("master op = %d %s", w.Code, w.Body)
	}
	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/hosts/member-1/operations/op-member-1", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("member op = %d %s", w.Code, w.Body)
	}
	var op agent.ClusterOperation
	if err := json.Unmarshal(w.Body.Bytes(), &op); err != nil || op.OperationID != "op-member-1" || op.Kind != "vm-power" || op.Status != "succeeded" {
		t.Fatalf("member op = %+v: %v", op, err)
	}
	if w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/hosts/member-1/operations/missing", nil, cookie, csrf, "https://core.test"); w.Code != http.StatusNotFound {
		t.Fatalf("missing member op = %d %s, want 404", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/hosts/unknown/operations/op-1", nil, cookie, csrf, "https://core.test"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown host op = %d %s, want 404", w.Code, w.Body)
	}

	// An unreachable member must leave the other hosts' results available.
	memberSrv.Close()
	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/operations", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("partial cluster operations = %d %s", w.Code, w.Body)
	}
	list = journalListResponse{}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Operations) != 1 || list.Operations[0].OperationID != "op-master-1" {
		t.Fatalf("expected master op only on partial failure: %+v", list)
	}
	foundErr := false
	for _, h := range list.Hosts {
		if h.HostID == "member-1" && h.Error != "" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatalf("expected member error in partial response: %+v", list.Hosts)
	}
}

func TestClusterParityAgentHelpers(t *testing.T) {
	dir := t.TempDir()
	store := clusterTestStore(t, dir, "host-1", "cluster-1")
	defer store.Close()
	t.Cleanup(agent.AllowDirectPeerCommandsForTests(dir))
	if err := agent.EnsureClusterMembership(store); err != nil {
		t.Fatal(err)
	}

	exp := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	store.State.Journal["power-req-99"] = agent.JournalEntry{
		Command: &protocol.Command{
			OperationID: "power-req-99",
			Kind:        "cluster-host-power",
			Cluster: &protocol.ClusterCommand{
				RequestID:      "power-req-99",
				Action:         "host-power",
				MemberHostID:   "host-2",
				Power:          &protocol.HostPowerRequest{Action: "reboot", ConfirmedHostID: "host-2"},
				PowerExpiresAt: exp,
			},
		},
		Status:      "pending",
		RequestedAt: exp.Add(-time.Minute),
	}
	store.State.Journal["ren-99"] = agent.JournalEntry{
		Command: &protocol.Command{
			OperationID:   "ren-99",
			Kind:          "cluster-rename",
			ClusterRename: &protocol.ClusterRenameRequest{ClusterID: "cluster-1", Name: "New", ExpectedName: "Old"},
		},
		Status:      "succeeded",
		RequestedAt: exp,
	}
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}

	if got := agent.HostPowerExpiryFor(context.Background(), store, "power-req-99"); !got.Equal(exp) {
		t.Fatalf("HostPowerExpiryFor = %v, want %v", got, exp)
	}
	if got := agent.HostPowerExpiryFor(context.Background(), store, "missing-req"); !got.IsZero() {
		t.Fatalf("HostPowerExpiryFor(missing) = %v, want zero", got)
	}

	details, err := agent.ListJournalDetails(context.Background(), store)
	if err != nil {
		t.Fatal(err)
	}
	if len(details) != 2 {
		t.Fatalf("ListJournalDetails count = %d, want 2", len(details))
	}
	if details[0].OperationID != "ren-99" || details[0].Target != "cluster-1" || details[0].Action != "rename" {
		t.Fatalf("unexpected first detail: %+v", details[0])
	}
	if details[1].OperationID != "power-req-99" || details[1].Target != "host-2" || details[1].Action != "reboot" {
		t.Fatalf("unexpected second detail: %+v", details[1])
	}
}
