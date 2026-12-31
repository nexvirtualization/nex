// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type parityCluster struct {
	master       *Service
	masterCfg    Config
	masterHostID string
	member       *Service
	memberCfg    Config
	memberHostID string
	clusterID    string
	masterPeer   *httptest.Server
	memberPeer   *httptest.Server
}

func setupParityCluster(t *testing.T) *parityCluster {
	t.Helper()
	root := t.TempDir()
	masterAgentDir := filepath.Join(root, "master-agent")
	memberAgentDir := filepath.Join(root, "member-agent")
	if err := os.MkdirAll(filepath.Join(masterAgentDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(memberAgentDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}

	// Initialize master store before opening Service so handoffAgents loads its HostID.
	masterStore, err := agent.OpenStore(masterAgentDir)
	if err != nil {
		t.Fatal(err)
	}
	membership, err := agent.InitializeStandaloneCluster(masterStore, "parity-cluster")
	if err != nil {
		masterStore.Close()
		t.Fatal(err)
	}
	masterHostID := masterStore.State.HostID
	clusterID := membership.ClusterID
	masterStore.Close()

	memberStore, err := agent.OpenStore(memberAgentDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.PrepareUnenrolledJoin(memberStore); err != nil {
		memberStore.Close()
		t.Fatal(err)
	}
	memberHostID := memberStore.State.HostID
	memberCSR, err := agent.ClusterJoinCSR(memberStore)
	if err != nil {
		memberStore.Close()
		t.Fatal(err)
	}
	memberStore.Close()

	masterCfg := Config{
		DataDir:       filepath.Join(root, "master-state"),
		AgentStateDir: masterAgentDir,
		Authenticate:  testRootAuth,
		Engine:        vmhost.Config{StateDir: filepath.Join(root, "master-vmstate"), StorageDir: filepath.Join(root, "master-storage"), Bridge: "br0"},
		ImageUpdate:   idleUpdateEngine(t, filepath.Join(root, "master-upd")),
		Journal: func(_ context.Context, args ...string) ([]byte, error) {
			return []byte("2026-11-25T10:00:00Z master-node log line\n"), nil
		},
	}
	masterSvc, err := Open(masterCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { masterSvc.Close() })

	masterPeer := httptest.NewUnstartedServer(masterSvc.ClusterPeerHandler())
	masterPeer.TLS, err = masterSvc.ClusterPeerTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	masterPeer.StartTLS()
	t.Cleanup(masterPeer.Close)

	// Issue join offer on master and join member over real mTLS.
	handoffAgents.Lock()
	ma, err := getHandoffAgent(masterAgentDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	caPEM, offer, err := agent.CreateClusterJoinOffer(ma.store, masterPeer.URL, memberHostID, memberCSR)
	if err != nil {
		t.Fatal(err)
	}

	memberStore2, err := agent.OpenStore(memberAgentDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.JoinClusterPeer(context.Background(), memberStore2, masterPeer.URL, caPEM, offer); err != nil {
		memberStore2.Close()
		t.Fatalf("JoinClusterPeer: %v", err)
	}
	memberStore2.Close()

	memberCfg := Config{
		DataDir:       filepath.Join(root, "member-state"),
		AgentStateDir: memberAgentDir,
		Authenticate:  testRootAuth,
		Engine:        vmhost.Config{StateDir: filepath.Join(root, "member-vmstate"), StorageDir: filepath.Join(root, "member-storage"), Bridge: "br0"},
		ImageUpdate:   idleUpdateEngine(t, filepath.Join(root, "member-upd")),
		Journal: func(_ context.Context, args ...string) ([]byte, error) {
			return []byte("2026-11-25T10:00:00Z member-node line1\n2026-11-25T10:00:01Z member-node line2\n"), nil
		},
	}
	memberSvc, err := Open(memberCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { memberSvc.Close() })

	memberPeer := httptest.NewUnstartedServer(memberSvc.ClusterPeerHandler())
	memberPeer.TLS, err = memberSvc.ClusterPeerTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	memberPeer.StartTLS()
	t.Cleanup(memberPeer.Close)
	t.Cleanup(agent.AllowDirectPeerCommandsForTests(memberAgentDir))

	// Record memberPeer.URL in master's cluster/peer.json so master can dial member over mTLS.
	setMemberPeerOrigin(t, masterAgentDir, memberHostID, memberPeer.URL)

	return &parityCluster{
		master:       masterSvc,
		masterCfg:    masterCfg,
		masterHostID: masterHostID,
		member:       memberSvc,
		memberCfg:    memberCfg,
		memberHostID: memberHostID,
		clusterID:    clusterID,
		masterPeer:   masterPeer,
		memberPeer:   memberPeer,
	}
}

func joinPeerMember(t *testing.T, masterStore *agent.Store, memberHostID string) (*agent.Store, *tls.Config) {
	t.Helper()
	memberDir := t.TempDir()
	if err := os.Chmod(memberDir, 0700); err != nil {
		t.Fatal(err)
	}
	memberStore := clusterTestStore(t, memberDir, memberHostID, memberHostID+"-cluster")
	t.Cleanup(func() { memberStore.Close() })
	csr, err := agent.ClusterJoinCSR(memberStore)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.CreateClusterJoinOffer(masterStore, "https://master.example.test", memberHostID, csr); err != nil {
		t.Fatal(err)
	}
	masterTLS, err := agent.ClusterPeerTLSConfig(masterStore)
	if err != nil {
		t.Fatal(err)
	}
	masterSrv := httptest.NewUnstartedServer(agent.ClusterPeerHandler(masterStore))
	masterSrv.TLS = masterTLS
	masterSrv.StartTLS()
	defer masterSrv.Close()
	ca, offer, err := agent.CreateClusterJoinOffer(masterStore, masterSrv.URL, memberHostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.JoinClusterPeer(context.Background(), memberStore, masterSrv.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	memberTLS, err := agent.ClusterPeerTLSConfig(memberStore)
	if err != nil {
		t.Fatal(err)
	}
	return memberStore, memberTLS
}

func patchPeerMembership(t *testing.T, agentStateDir string, mutate func(membership map[string]any)) {
	t.Helper()
	path := filepath.Join(agentStateDir, "cluster/peer.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	membership, ok := doc["Membership"].(map[string]any)
	if !ok {
		membership, ok = doc["membership"].(map[string]any)
	}
	if !ok {
		t.Fatalf("cluster/peer.json missing Membership: %s", string(raw))
	}
	mutate(membership)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0600); err != nil {
		t.Fatal(err)
	}
}

func setMemberPeerOrigin(t *testing.T, masterAgentDir, memberHostID, peerOrigin string) {
	t.Helper()
	patchPeerMembership(t, masterAgentDir, func(membership map[string]any) {
		members := membership["members"].([]any)
		found := false
		for _, m := range members {
			mm := m.(map[string]any)
			if mm["host_id"] == memberHostID {
				mm["peer_origin"] = peerOrigin
				mm["status"] = "ready"
				found = true
			}
		}
		if !found {
			t.Fatalf("member %s not found in cluster/peer.json", memberHostID)
		}
	})
}

func TestHostsParityAuthAndMemberRefusal(t *testing.T) {
	c := setupParityCluster(t)
	mCookie, mCSRF := loginLocal(t, c.master)
	memCookie, memCSRF := loginLocal(t, c.member)

	// Missing authentication yields 401. Origin and CSRF failures yield 403.
	for _, path := range []string{
		"/api/local/v1/cluster/hosts",
		"/api/local/v1/host/inventory",
		"/api/local/v1/host/hardware",
		"/api/local/v1/host/stats?range=10m",
		"/api/local/v1/host/app-usage",
		"/api/local/v1/host/app-processes?task=abc",
		"/api/local/v1/vms/vm-1/stats?range=10m",
		"/api/local/v1/host/terminal",
		"/api/local/v1/cluster/hosts/" + c.memberHostID + "/inventory",
		"/api/local/v1/cluster/vms/vm-1/console",
	} {
		if w := callLocal(c.master, "GET", path, nil, "", "", ""); w.Code != 401 {
			t.Fatalf("GET %s without cookie: got %d, want 401", path, w.Code)
		}
	}
	if w := callLocal(c.master, "POST", "/api/local/v1/host/system-disk", map[string]any{}, mCookie, mCSRF, "https://evil.test"); w.Code != 403 {
		t.Fatalf("cross-origin POST system-disk: got %d, want 403", w.Code)
	}
	if w := callLocal(c.master, "POST", "/api/local/v1/host/system-disk", map[string]any{}, mCookie, "", "https://core.test"); w.Code != 403 {
		t.Fatalf("missing CSRF POST system-disk: got %d, want 403", w.Code)
	}

	// Members reject master-only routes with 409.
	memberRefused := []struct{ method, path string }{
		{"GET", "/api/local/v1/cluster/hosts"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/inventory"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/hardware"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/stats?range=10m"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/app-usage"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/app-processes?task=abc123"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/host"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/logs?unit=libvirtd"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/ssh"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/updates"},
		{"POST", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/system-disk"},
		{"GET", "/api/local/v1/cluster/hosts/" + c.masterHostID + "/terminal"},
		{"GET", "/api/local/v1/cluster/vms/11111111-2222-4333-a444-555555555555/console"},
	}
	for _, tc := range memberRefused {
		body := any(nil)
		if tc.method == "POST" {
			body = map[string]any{"request_id": "req-member-01", "device": map[string]any{}}
		}
		w := callLocal(c.member, tc.method, tc.path, body, memCookie, memCSRF, "https://core.test")
		if w.Code != 409 {
			t.Fatalf("member %s %s: got %d (%s), want 409", tc.method, tc.path, w.Code, w.Body.String())
		}
	}

	if w := callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/no-such-host/inventory", nil, mCookie, "", ""); w.Code != 404 {
		t.Fatalf("unknown host inventory: got %d, want 404", w.Code)
	}
	if w := callLocal(c.master, "GET", "/api/local/v1/host/stats?range=7d", nil, mCookie, "", ""); w.Code != 400 {
		t.Fatalf("bad host stats range: got %d, want 400", w.Code)
	}
	if w := callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/stats?range=7d", nil, mCookie, "", ""); w.Code != 400 {
		t.Fatalf("bad member stats range: got %d, want 400", w.Code)
	}
	if w := callLocal(c.master, "GET", "/api/local/v1/host/app-processes?task=", nil, mCookie, "", ""); w.Code != 400 {
		t.Fatalf("empty task app-processes: got %d, want 400", w.Code)
	}
	if w := callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/apps/not-a-uuid/stats?range=10m", nil, mCookie, "", ""); w.Code != 404 {
		t.Fatalf("invalid app id stats: got %d, want 404", w.Code)
	}
	if w := callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/apps/11111111-2222-4333-a444-555555555555/stats?range=live", nil, mCookie, "", ""); w.Code != 400 {
		t.Fatalf("live app stats: got %d, want 400", w.Code)
	}
	if w := callLocal(c.master, "GET", "/api/local/v1/vms/vm-none/stats?range=10m", nil, mCookie, "", ""); w.Code != 404 {
		t.Fatalf("unknown vm stats: got %d, want 404", w.Code)
	}
}

func TestHostsParityObservationAndMemberForwarding(t *testing.T) {
	c := setupParityCluster(t)
	cookie, csrf := loginLocal(t, c.master)

	// Stub systemctl and hostname so relayed SSH / hostname calls never touch the host.
	prevSystemctl := systemctl
	sshEnabled := true
	systemctl = func(_ context.Context, args ...string) (string, error) {
		switch args[0] {
		case "is-enabled":
			if sshEnabled {
				return "enabled", nil
			}
			return "disabled", nil
		case "is-active":
			if sshEnabled {
				return "active", nil
			}
			return "inactive", nil
		case "enable":
			sshEnabled = true
			return "", nil
		case "disable":
			sshEnabled = false
			return "", nil
		}
		return "", nil
	}
	t.Cleanup(func() { systemctl = prevSystemctl })

	// Neither inventory nor cluster host responses may expose Managed.
	agent.RecordLastInventory(c.masterCfg.AgentStateDir, &protocol.Inventory{
		ObservedAt:  time.Now().UTC(),
		Hostname:    "node-master",
		CPUModel:    "Test EPYC Master",
		CPUCount:    16,
		MemoryBytes: 64 << 30,
		Managed:     &protocol.ManagedState{ClusterName: "should-be-stripped"},
		NICs:        []protocol.NIC{{Name: "br0", MAC: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, State: "up"}},
	})
	agent.RecordLastInventory(c.memberCfg.AgentStateDir, &protocol.Inventory{
		ObservedAt:  time.Now().UTC(),
		Hostname:    "node-member",
		CPUModel:    "Test EPYC Member",
		CPUCount:    8,
		MemoryBytes: 32 << 30,
		Managed:     &protocol.ManagedState{ClusterName: "should-be-stripped"},
		NICs:        []protocol.NIC{{Name: "br0", MAC: "52:54:00:00:00:02", Addresses: []string{"192.0.2.11/24"}, State: "up"}},
	})

	// The master appears first, followed by live member inventory fetched over mTLS.
	w := callLocal(c.master, "GET", "/api/local/v1/cluster/hosts", nil, cookie, "", "")
	if w.Code != 200 {
		t.Fatalf("cluster/hosts: %d %s", w.Code, w.Body)
	}
	var rows []clusterHostRow
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 hosts, got %d: %+v", len(rows), rows)
	}
	if rows[0].Role != "master" || rows[0].ID != c.masterHostID || rows[0].Connection != "fresh" {
		t.Fatalf("first row should be master: %+v", rows[0])
	}
	if rows[1].Role != "member" || rows[1].ID != c.memberHostID || rows[1].Connection != "fresh" {
		t.Fatalf("second row should be fresh member: %+v", rows[1])
	}
	if rows[1].Inventory == nil || rows[1].Inventory.CPUCount != 8 || rows[1].Inventory.Managed != nil {
		t.Fatalf("unexpected member inventory: %+v", rows[1].Inventory)
	}

	w = callLocal(c.master, "GET", "/api/local/v1/host/inventory", nil, cookie, "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "should-be-stripped") {
		t.Fatalf("self inventory: %d %s", w.Code, w.Body)
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/inventory", nil, cookie, "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "node-member") || strings.Contains(w.Body.String(), "should-be-stripped") {
		t.Fatalf("member inventory: %d %s", w.Code, w.Body)
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/hardware", nil, cookie, "", "")
	if w.Code != 200 {
		t.Fatalf("member hardware: %d %s", w.Code, w.Body)
	}
	var hw protocol.HostHardware
	if err := json.Unmarshal(w.Body.Bytes(), &hw); err != nil || hw.HostID != c.memberHostID {
		t.Fatalf("member hardware host_id=%q err=%v", hw.HostID, err)
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/app-usage", nil, cookie, "", "")
	if w.Code != 200 {
		t.Fatalf("member app-usage: %d %s", w.Code, w.Body)
	}
	var usage protocol.AppsUsage
	if err := json.Unmarshal(w.Body.Bytes(), &usage); err != nil || usage.HostID != c.memberHostID {
		t.Fatalf("member app-usage: %+v err=%v", usage, err)
	}

	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/host", nil, cookie, "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "host_id") {
		t.Fatalf("member host summary: %d %s", w.Code, w.Body)
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/logs?unit=libvirtd&lines=10", nil, cookie, "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "member-node line1") {
		t.Fatalf("member logs: %d %s", w.Code, w.Body)
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/ssh", nil, cookie, "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":true`) {
		t.Fatalf("member GET ssh: %d %s", w.Code, w.Body)
	}
	w = callLocal(c.master, "PUT", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/ssh", map[string]any{"enabled": false}, cookie, csrf, "https://core.test")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatalf("member PUT ssh: %d %s", w.Code, w.Body)
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/updates", nil, cookie, "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"slots"`) {
		t.Fatalf("member GET updates: %d %s", w.Code, w.Body)
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/updates/media", nil, cookie, "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"media"`) {
		t.Fatalf("member GET updates/media: %d %s", w.Code, w.Body)
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/updates/operations/missing-op", nil, cookie, "", "")
	if w.Code != 404 {
		t.Fatalf("member GET missing update op: %d %s", w.Code, w.Body)
	}
	// Diagnostics relay on both /operations/diagnostics and /diagnostics alias (returns 503 before first observation, proving relay reached member OperationsHandler).
	for _, diagPath := range []string{
		"/api/local/v1/cluster/hosts/" + c.memberHostID + "/operations/diagnostics",
		"/api/local/v1/cluster/hosts/" + c.memberHostID + "/diagnostics",
	} {
		w = callLocal(c.master, "POST", diagPath, map[string]any{"request_id": "diag-01"}, cookie, csrf, "https://core.test")
		if w.Code != 503 && w.Code != 201 && w.Code != 200 {
			t.Fatalf("POST %s: unexpected %d %s", diagPath, w.Code, w.Body)
		}
		// The operator's unknown field is refused on the member, before its operations engine.
		w = callLocal(c.master, "POST", diagPath, map[string]any{"request_id": "diag-01", "extra": true}, cookie, csrf, "https://core.test")
		if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid operations request") {
			t.Fatalf("POST %s with an unknown field: %d %s", diagPath, w.Code, w.Body)
		}
	}
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/diagnostics/missing", nil, cookie, "", "")
	if w.Code != 404 && w.Code != 503 {
		t.Fatalf("GET missing member diagnostics: got %d, want 404 or 503", w.Code)
	}

	// System disk replacement validates locally and forwards member commands over mTLS.
	validDisk := map[string]any{
		"request_id": "sysdisk-req-0001",
		"device": map[string]any{
			"by_id":       "/dev/disk/by-id/ata-TestDisk_S12345",
			"serial":      "S12345",
			"size_bytes":  1000204886016,
			"fingerprint": strings.Repeat("a", 64),
		},
	}
	badDisk := map[string]any{"request_id": "short", "device": validDisk["device"]}
	if w := callLocal(c.master, "POST", "/api/local/v1/host/system-disk", badDisk, cookie, csrf, "https://core.test"); w.Code != 400 {
		t.Fatalf("bad self system-disk: got %d, want 400", w.Code)
	}
	if w := callLocal(c.master, "POST", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/system-disk", badDisk, cookie, csrf, "https://core.test"); w.Code != 400 {
		t.Fatalf("bad member system-disk: got %d, want 400", w.Code)
	}
	w = callLocal(c.master, "POST", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/system-disk", validDisk, cookie, csrf, "https://core.test")
	if w.Code != 202 {
		t.Fatalf("member system-disk first submit: got %d (%s), want 202", w.Code, w.Body)
	}
	var op agent.ClusterOperation
	if err := json.Unmarshal(w.Body.Bytes(), &op); err != nil || op.OperationID != "sysdisk-req-0001" || op.Kind != protocol.SystemDiskReplaceCommandKind {
		t.Fatalf("unexpected system-disk op: %+v err=%v", op, err)
	}
	// Exact replay returns 200.
	w = callLocal(c.master, "POST", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/system-disk", validDisk, cookie, csrf, "https://core.test")
	if w.Code != 200 {
		t.Fatalf("member system-disk replay: got %d (%s), want 200", w.Code, w.Body)
	}
	// Conflicting body under same request_id returns 409.
	conflictDisk := map[string]any{
		"request_id": "sysdisk-req-0001",
		"device": map[string]any{
			"by_id":       "/dev/disk/by-id/ata-OtherDisk_S99999",
			"serial":      "S99999",
			"size_bytes":  1000204886016,
			"fingerprint": strings.Repeat("b", 64),
		},
	}
	if w := callLocal(c.master, "POST", "/api/local/v1/cluster/hosts/"+c.memberHostID+"/system-disk", conflictDisk, cookie, csrf, "https://core.test"); w.Code != 409 {
		t.Fatalf("member system-disk conflict: got %d (%s), want 409", w.Code, w.Body)
	}

	// An unreachable member must not block the host list.
	c.memberPeer.Close()
	w = callLocal(c.master, "GET", "/api/local/v1/cluster/hosts", nil, cookie, "", "")
	if w.Code != 200 {
		t.Fatalf("cluster/hosts with closed member: %d %s", w.Code, w.Body)
	}
	rows = nil
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 2 {
		t.Fatalf("cluster/hosts decode: %v %+v", err, rows)
	}
	if rows[1].Connection != "unreachable" || rows[1].ObservationError == "" {
		t.Fatalf("expected unreachable member, got %+v", rows[1])
	}
}

func TestHostsParityManagementNetworkV2(t *testing.T) {
	sys := t.TempDir() + "/"
	t.Cleanup(vmhost.NetworkSysfsRootsForTests(sys, t.TempDir()+"/"))
	for name, mac := range map[string]string{
		"eno1": "52:54:00:10:00:01",
		"eno2": "52:54:00:10:00:02",
		"br0":  "52:54:00:10:00:01",
	} {
		if err := os.MkdirAll(sys+name, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sys+name+"/address", []byte(mac+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sys+name+"/flags", []byte("0x1\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(sys+"br0/bridge", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sys+"br0/brif", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sys+"br0/brif/eno1", nil, 0644); err != nil {
		t.Fatal(err)
	}
	mgmtSpec := protocol.ManagementNetworkSpec{
		Interfaces: []protocol.ManagementNIC{
			{Name: "eno1", MAC: "52:54:00:10:00:01", Mode: "static", Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true},
			{Name: "eno2", MAC: "52:54:00:10:00:02", Mode: "disabled"},
		},
		DNS: []string{"192.0.2.53"},
	}
	etcRoot := t.TempDir()
	t.Cleanup(vmhost.ManagementEtcRootForTests(etcRoot))
	rendered, err := vmhost.RenderManagementNetwork(mgmtSpec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(etcRoot, "etc/network"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etcRoot, "etc/network/interfaces"), []byte(*rendered.Interfaces), 0644); err != nil {
		t.Fatal(err)
	}
	if rendered.DHCPCD != nil {
		if err := os.WriteFile(filepath.Join(etcRoot, "etc/dhcpcd.conf"), []byte(*rendered.DHCPCD), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if rendered.Resolv != nil {
		if err := os.WriteFile(filepath.Join(etcRoot, "etc/resolv.conf"), []byte(*rendered.Resolv), 0644); err != nil {
			t.Fatal(err)
		}
	}
	stubHostNICs(t,
		protocol.NIC{Name: "br0", MAC: "52:54:00:10:00:01", Kind: "bridge", State: "up", Addresses: []string{"192.0.2.10/24"}},
		protocol.NIC{Name: "eno1", MAC: "52:54:00:10:00:01", Kind: "physical", Master: "br0", State: "up"},
		protocol.NIC{Name: "eno2", MAC: "52:54:00:10:00:02", Kind: "physical", State: "down"},
	)
	prevHostname := managementHostname
	managementHostname = func() (string, error) { return "node-v2", nil }
	t.Cleanup(func() { managementHostname = prevHostname })

	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)

	// GET returns full management-network-v2 view.
	w := callLocal(s, "GET", "/api/local/v1/management-network", nil, cookie, "", "")
	if w.Code != 200 {
		t.Fatalf("GET management-network: %d %s", w.Code, w.Body)
	}
	var view struct {
		Revision          uint64                            `json:"revision"`
		Stage             string                            `json:"stage"`
		Hostname          string                            `json:"hostname"`
		NICs              []protocol.NIC                    `json:"nics"`
		HostNICs          []protocol.NIC                    `json:"host_nics"`
		PrivateTransports []protocol.PrivateTransportOption `json:"private_transports"`
		BondChanges       []protocol.BondRequest            `json:"bond_changes"`
		BondInterfaces    []agent.HostBondInterface         `json:"bond_interfaces"`
		Check             *managementNetworkCheckView       `json:"check"`
		Current           *protocol.ManagementNetworkSpec   `json:"current"`
		Spec              *protocol.ManagementNetworkSpec   `json:"spec"`
		LastOperation     *managementLastStep               `json:"last_operation"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.Hostname != "node-v2" || len(view.HostNICs) != 3 || len(view.NICs) != 2 || view.Check == nil || view.Check.Status != "healthy" {
		t.Fatalf("unexpected v2 GET view: %+v", view)
	}

	// Mixed whole + card fields refused with 400.
	mixedBody := map[string]any{
		"request_id": "mgmt-mix-00001",
		"action":     "stage",
		"spec": map[string]any{
			"interfaces": view.Current.Interfaces,
			"mode":       "dhcp",
		},
	}
	if w := callLocal(s, "POST", "/api/local/v1/management-network", mixedBody, cookie, csrf, "https://core.test"); w.Code != 400 {
		t.Fatalf("mixed spec: got %d, want 400", w.Code)
	}

	// Stage whole multi-interface configuration (VLAN + second interface static IPv4 + IPv6).
	wholeSpec := []protocol.ManagementNIC{
		{Name: "eno1", MAC: "52:54:00:10:00:01", Mode: "static", VLAN: 20, Address: "192.0.2.10/24", Gateway: "192.0.2.1", Management: true},
		{Name: "eno2", MAC: "52:54:00:10:00:02", Mode: "static", Address: "198.51.100.13/24", IPv6Address: "2001:db8::13/64"},
	}
	stageReq := map[string]any{
		"request_id":     "mgmt-stage-0001",
		"action":         "stage",
		"window_seconds": 300,
		"spec": map[string]any{
			"interfaces": wholeSpec,
			"dns":        []string{"192.0.2.53"},
		},
	}
	w = callLocal(s, "POST", "/api/local/v1/management-network", stageReq, cookie, csrf, "https://core.test")
	if w.Code != 200 {
		t.Fatalf("v2 stage: %d %s", w.Code, w.Body)
	}
	view = struct {
		Revision          uint64                            `json:"revision"`
		Stage             string                            `json:"stage"`
		Hostname          string                            `json:"hostname"`
		NICs              []protocol.NIC                    `json:"nics"`
		HostNICs          []protocol.NIC                    `json:"host_nics"`
		PrivateTransports []protocol.PrivateTransportOption `json:"private_transports"`
		BondChanges       []protocol.BondRequest            `json:"bond_changes"`
		BondInterfaces    []agent.HostBondInterface         `json:"bond_interfaces"`
		Check             *managementNetworkCheckView       `json:"check"`
		Current           *protocol.ManagementNetworkSpec   `json:"current"`
		Spec              *protocol.ManagementNetworkSpec   `json:"spec"`
		LastOperation     *managementLastStep               `json:"last_operation"`
	}{}
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.Stage != "staged" || view.Spec == nil || len(view.Spec.Interfaces) != 2 || view.Spec.Interfaces[0].VLAN != 20 || view.LastOperation == nil || view.LastOperation.OperationID != "mgmt-stage-0001" {
		t.Fatalf("unexpected staged v2 state: %+v", view)
	}

	// Exact retry replays 200; same request_id with changed body returns 409.
	if w := callLocal(s, "POST", "/api/local/v1/management-network", stageReq, cookie, csrf, "https://core.test"); w.Code != 200 {
		t.Fatalf("v2 stage replay: got %d, want 200", w.Code)
	}
	stageReqDiff := map[string]any{
		"request_id":     "mgmt-stage-0001",
		"action":         "stage",
		"window_seconds": 600,
		"spec":           stageReq["spec"],
	}
	if w := callLocal(s, "POST", "/api/local/v1/management-network", stageReqDiff, cookie, csrf, "https://core.test"); w.Code != 409 {
		t.Fatalf("v2 stage conflict: got %d, want 409", w.Code)
	}

	// Apply with change_id requires hostname confirmation.
	applyNoConfirm := map[string]any{
		"request_id": "mgmt-apply-0001",
		"action":     "apply",
		"change_id":  "mgmt-stage-0001",
	}
	if w := callLocal(s, "POST", "/api/local/v1/management-network", applyNoConfirm, cookie, csrf, "https://core.test"); w.Code != 400 {
		t.Fatalf("v2 apply without hostname confirmation: got %d, want 400", w.Code)
	}

	// Cancel by change_id under a distinct request_id succeeds and records last_operation.
	cancelReq := map[string]any{
		"request_id":        "mgmt-cancel-0001",
		"action":            "cancel",
		"change_id":         "mgmt-stage-0001",
		"expected_revision": view.Revision,
	}
	w = callLocal(s, "POST", "/api/local/v1/management-network", cancelReq, cookie, csrf, "https://core.test")
	if w.Code != 200 {
		t.Fatalf("v2 cancel: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"stage":"cancelled"`) {
		t.Fatalf("expected cancelled stage: %s", w.Body.String())
	}

	// Cancelling again returns 409 and records conflict in last_operation.
	cancelAgain := map[string]any{
		"request_id": "mgmt-cancel-0002",
		"action":     "cancel",
		"change_id":  "mgmt-stage-0001",
	}
	if w := callLocal(s, "POST", "/api/local/v1/management-network", cancelAgain, cookie, csrf, "https://core.test"); w.Code != 409 {
		t.Fatalf("cancel already-cancelled: got %d, want 409", w.Code)
	}
	w = callLocal(s, "GET", "/api/local/v1/management-network", nil, cookie, "", "")
	if !strings.Contains(w.Body.String(), `"conflict":true`) {
		t.Fatalf("expected conflict:true in last_operation: %s", w.Body.String())
	}
}

func dialTLSRequest(t *testing.T, hostPort, rawReq string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := tls.Dial("tcp", hostPort, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return conn, br, resp
}

func dialLocalWS(t *testing.T, hostPort, path, origin, cookieHeader string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	req := "GET " + path + " HTTP/1.1\r\nHost: " + hostPort + "\r\n"
	if origin != "" {
		req += "Origin: " + origin + "\r\n"
	}
	if cookieHeader != "" {
		req += "Cookie: " + cookieHeader + "\r\n"
	}
	req += "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	return dialTLSRequest(t, hostPort, req)
}

func loginTLSServer(t *testing.T, hostPort string) *http.Cookie {
	t.Helper()
	origin := "https://" + hostPort
	creds := `{"username":"root","password":"local-admin-password"}`
	conn, _, resp := dialTLSRequest(t, hostPort,
		"POST /api/local/v1/session HTTP/1.1\r\nHost: "+hostPort+"\r\nOrigin: "+origin+
			"\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(creds))+"\r\n\r\n"+creds)
	conn.Close()
	if resp.StatusCode != 200 || len(resp.Cookies()) != 1 {
		t.Fatalf("TLS login failed: %d", resp.StatusCode)
	}
	return resp.Cookies()[0]
}

func encodeClientWSFrame(payload []byte) []byte {
	mask := [4]byte{1, 2, 3, 4}
	out := []byte{0x82}
	if len(payload) < 126 {
		out = append(out, byte(0x80|len(payload)))
	} else {
		out = append(out, 0x80|126)
		out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	}
	out = append(out, mask[:]...)
	for i, b := range payload {
		out = append(out, b^mask[i%4])
	}
	return out
}

func readServerWSFrame(r io.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	opcode := hdr[0] & 0x0f
	size := uint64(hdr[1] & 0x7f)
	if size == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		size = uint64(binary.BigEndian.Uint16(ext[:]))
	} else if size == 127 {
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		size = binary.BigEndian.Uint64(ext[:])
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return opcode, payload, nil
}

func encodeConsoleFrame(kind byte, payload []byte) []byte {
	out := make([]byte, 3+len(payload))
	out[0] = kind
	binary.BigEndian.PutUint16(out[1:3], uint16(len(payload)))
	copy(out[3:], payload)
	return out
}

func decodeConsoleFrame(stream []byte) (byte, []byte, []byte, bool) {
	if len(stream) < 3 {
		return 0, nil, stream, false
	}
	n := int(binary.BigEndian.Uint16(stream[1:3]))
	if len(stream) < 3+n {
		return 0, nil, stream, false
	}
	return stream[0], stream[3 : 3+n], stream[3+n:], true
}

func TestHostsParityHostTerminalWebSocket(t *testing.T) {
	prevTerm := serveHostTerminal
	serveHostTerminal = func(_ context.Context, tunnel io.ReadWriteCloser) error {
		defer tunnel.Close()
		// Send greeting frame, read one input frame, echo it back, and send exit 0.
		_, _ = tunnel.Write(encodeConsoleFrame(protocol.ConsoleFrameData, []byte("hello-term\r\n")))
		var head [3]byte
		if _, err := io.ReadFull(tunnel, head[:]); err != nil {
			return err
		}
		n := binary.BigEndian.Uint16(head[1:3])
		buf := make([]byte, n)
		if _, err := io.ReadFull(tunnel, buf); err != nil {
			return err
		}
		_, _ = tunnel.Write(encodeConsoleFrame(protocol.ConsoleFrameData, buf))
		var exitCode [4]byte
		binary.BigEndian.PutUint32(exitCode[:], 0)
		_, _ = tunnel.Write(encodeConsoleFrame(protocol.ConsoleFrameExit, exitCode[:]))
		return nil
	}
	t.Cleanup(func() { serveHostTerminal = prevTerm })

	s, _ := testService(t)
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.StartTLS()
	defer srv.Close()
	hostPort := strings.TrimPrefix(srv.URL, "https://")
	origin := "https://" + hostPort
	cookie := loginTLSServer(t, hostPort)
	cookieHeader := cookie.Name + "=" + cookie.Value

	// Cross-origin rejected 403.
	if conn, _, resp := dialLocalWS(t, hostPort, "/api/local/v1/host/terminal", "https://evil.test", cookieHeader); resp.StatusCode != 403 {
		conn.Close()
		t.Fatalf("cross-origin terminal: got %d, want 403", resp.StatusCode)
	} else {
		conn.Close()
	}

	// Valid WS upgrade receives framed greeting, echoes input, and exits cleanly.
	conn, br, resp := dialLocalWS(t, hostPort, "/api/local/v1/host/terminal", origin, cookieHeader)
	defer conn.Close()
	if resp.StatusCode != 101 {
		t.Fatalf("terminal upgrade: got %d, want 101", resp.StatusCode)
	}
	_, payload, err := readServerWSFrame(br)
	if err != nil || len(payload) < 3 || payload[0] != protocol.ConsoleFrameData || string(payload[3:]) != "hello-term\r\n" {
		t.Fatalf("greeting frame: err=%v payload=%q", err, payload)
	}
	if _, err := conn.Write(encodeClientWSFrame(encodeConsoleFrame(protocol.ConsoleFrameData, []byte("ping")))); err != nil {
		t.Fatal(err)
	}
	_, echo, err := readServerWSFrame(br)
	if err != nil || len(echo) < 3 || echo[0] != protocol.ConsoleFrameData || string(echo[3:]) != "ping" {
		t.Fatalf("echo frame: err=%v payload=%q", err, echo)
	}
	_, exitFrame, err := readServerWSFrame(br)
	if err != nil || len(exitFrame) != 7 || exitFrame[0] != protocol.ConsoleFrameExit {
		t.Fatalf("exit frame: err=%v payload=%x", err, exitFrame)
	}
}

func TestHostsParityMemberConsoleAndTerminalRelay(t *testing.T) {
	c := setupParityCluster(t)

	// Set up a mock VNC unix socket and a virsh stub that serves the member's VM console socket.
	// Use a short directory under /tmp so long TMPDIR values do not exceed Linux's 108-byte sun_path limit.
	vmID := "22222222-3333-4444-a555-666666666666"
	sockDir, err := os.MkdirTemp("/tmp", "nex-vnc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	socket := filepath.Join(sockDir, "m.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = c.Write([]byte("RFB 003.008\n"))
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	// Record vmID as owned by memberHostID in master's cluster/vms.json.
	clusterVMsJSON := map[string]any{
		"vms": map[string]any{
			vmID: map[string]any{
				"cluster_id": c.clusterID,
				"vm_id":      vmID,
				"host_id":    c.memberHostID,
				"state":      "running",
				"epoch":      1,
			},
		},
		"inventory": map[string]any{},
	}
	rawVMs, err := json.Marshal(clusterVMsJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.masterCfg.AgentStateDir, "cluster/vms.json"), rawVMs, 0600); err != nil {
		t.Fatal(err)
	}

	// Both hosts share this virsh stub. ClusterVMOwnerHostID routes the
	// console request to the member that owns the VM.
	bin := t.TempDir()
	xml := `<domain type='kvm'><name>member-vm</name><uuid>` + vmID + `</uuid><devices><graphics type='vnc' autoport='no'><listen type='socket' socket='` + socket + `'/></graphics></devices></domain>`
	script := "#!/bin/sh\ncase \"$3\" in domstate) printf 'running\\n';; dumpxml) printf '%s\\n' \"$MEMBER_VM_XML\";; *) exit 2;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("MEMBER_VM_XML", xml)

	masterSrv := httptest.NewUnstartedServer(c.master.Handler())
	masterSrv.StartTLS()
	defer masterSrv.Close()
	hostPort := strings.TrimPrefix(masterSrv.URL, "https://")
	origin := "https://" + hostPort
	cookie := loginTLSServer(t, hostPort)
	cookieHeader := cookie.Name + "=" + cookie.Value

	// The master relays the VM's VNC console over mTLS to the member.
	conn, br, resp := dialLocalWS(t, hostPort, "/api/local/v1/cluster/vms/"+vmID+"/console", origin, cookieHeader)
	if resp.StatusCode != 101 {
		conn.Close()
		t.Fatalf("member VM console relay upgrade: got %d, want 101", resp.StatusCode)
	}
	_, greeting, err := readServerWSFrame(br)
	if err != nil || string(greeting) != "RFB 003.008\n" {
		conn.Close()
		t.Fatalf("member VNC greeting: err=%v got=%q", err, greeting)
	}
	if _, err := conn.Write(encodeClientWSFrame([]byte("xyz"))); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	_, echo, err := readServerWSFrame(br)
	conn.Close()
	if err != nil || string(echo) != "xyz" {
		t.Fatalf("member VNC echo: err=%v got=%q", err, echo)
	}

	// Host terminals use the same mTLS relay.
	termConn, termBR, termResp := dialLocalWS(t, hostPort, "/api/local/v1/cluster/hosts/"+c.memberHostID+"/terminal", origin, cookieHeader)
	defer termConn.Close()
	if termResp.StatusCode != 101 {
		t.Fatalf("member terminal relay upgrade: got %d, want 101", termResp.StatusCode)
	}
	// Send a simple command and exit to verify live PTY relay through mTLS.
	cmdBytes := []byte("echo MEMBER_OK; exit 0\n")
	if _, err := termConn.Write(encodeClientWSFrame(encodeConsoleFrame(protocol.ConsoleFrameData, cmdBytes))); err != nil {
		t.Fatal(err)
	}
	var gotOut strings.Builder
	gotExit := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !gotExit {
		_ = termConn.SetReadDeadline(deadline)
		_, frame, err := readServerWSFrame(termBR)
		if err != nil {
			break
		}
		for {
			kind, body, rest, ok := decodeConsoleFrame(frame)
			if !ok {
				break
			}
			frame = rest
			if kind == protocol.ConsoleFrameData {
				gotOut.Write(body)
			} else if kind == protocol.ConsoleFrameExit {
				gotExit = true
			}
		}
	}
	if !strings.Contains(gotOut.String(), "MEMBER_OK") {
		t.Fatalf("member terminal output did not contain MEMBER_OK: %q", gotOut.String())
	}
}

func TestLocalConsoleBridgesRunningVM(t *testing.T) {
	s, _ := testService(t)
	socket := filepath.Join(t.TempDir(), "vnc.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		conn.Write([]byte("RFB 003.008\n"))
		io.Copy(conn, conn)
		conn.Close()
	}()
	bin := t.TempDir()
	id := "11111111-2222-4333-a444-555555555555"
	xml := `<domain type='kvm'><name>g</name><uuid>` + id + `</uuid><devices><graphics type='vnc' autoport='no'><listen type='socket' socket='` + socket + `'/></graphics></devices></domain>`
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\ncase \"$3\" in domstate) printf '%s\\n' \"$VMHOST_STATE\";; dumpxml) printf '%s\\n' \"$VMHOST_XML\";; *) exit 2;; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VMHOST_XML", xml)
	t.Setenv("VMHOST_STATE", "running")
	server := httptest.NewUnstartedServer(s.Handler())
	server.StartTLS()
	defer server.Close()
	hostPort := strings.TrimPrefix(server.URL, "https://")
	origin := "https://" + hostPort
	cookie := loginTLSServer(t, hostPort)
	path := "/api/local/v1/vms/" + id + "/console"
	for _, tc := range []struct {
		name   string
		state  string
		origin string
		cookie string
		want   int
	}{
		{"no session", "running", origin, cookie.Name + "=wrong", 401},
		{"cross-origin", "running", "https://evil.test", cookie.Name + "=" + cookie.Value, 403},
		{"stopped VM", "shut off", origin, cookie.Name + "=" + cookie.Value, 409},
	} {
		t.Setenv("VMHOST_STATE", tc.state)
		conn, _, resp := dialLocalWS(t, hostPort, path, tc.origin, tc.cookie)
		conn.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s: %d", tc.name, resp.StatusCode)
		}
	}
	t.Setenv("VMHOST_STATE", "running")
	conn, br, resp := dialLocalWS(t, hostPort, path, origin, cookie.Name+"="+cookie.Value)
	defer conn.Close()
	if resp.StatusCode != 101 {
		t.Fatalf("upgrade %d", resp.StatusCode)
	}
	if op, payload, err := readServerWSFrame(br); err != nil || op != 0x2 || string(payload) != "RFB 003.008\n" {
		t.Fatalf("VNC greeting not relayed: %v %x %q", err, op, payload)
	}
	conn.Write(encodeClientWSFrame([]byte("abc")))
	if _, payload, err := readServerWSFrame(br); err != nil || string(payload) != "abc" {
		t.Fatalf("echo through VNC socket: %v %q", err, payload)
	}
}
