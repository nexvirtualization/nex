// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func openParityMaster(t *testing.T) (*Service, *runningAgent, protocol.ClusterMembership) {
	t.Helper()
	svc, cfg := testService(t)
	handoffAgents.Lock()
	a, err := getHandoffAgent(cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	m, err := agent.InitializeStandaloneCluster(a.store, "lab-cluster")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(agent.AllowDirectPeerCommandsForTests(cfg.AgentStateDir))
	return svc, a, m
}

func startLocalClusterCommandLoop(t *testing.T, stateDir string) {
	t.Helper()
	journal := map[string]protocol.Command{}
	startMockHandoffAgent(t, stateDir, func(ra *runningAgent) {
		ra.hostID = ra.store.State.HostID
	}, func(ra *runningAgent, stop <-chan struct{}) {
		for {
			select {
			case <-stop:
				return
			case req := <-ra.clusterCommands:
				if req.Command == nil {
					if cmd, ok := journal[req.OperationID]; ok {
						req.Reply <- agent.ClusterCommandResponse{
							Operation: agent.ClusterOperation{OperationID: req.OperationID, Kind: cmd.Kind, Status: "pending"},
						}
					} else {
						req.Reply <- agent.ClusterCommandResponse{Err: agent.ErrClusterCommandNotFound}
					}
					continue
				}
				cmd := *req.Command
				if old, ok := journal[cmd.OperationID]; ok {
					ab, _ := json.Marshal(old)
					bb, _ := json.Marshal(cmd)
					if string(ab) != string(bb) {
						req.Reply <- agent.ClusterCommandResponse{Err: agent.ErrClusterCommandConflict}
					} else {
						req.Reply <- agent.ClusterCommandResponse{
							Operation: agent.ClusterOperation{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "pending"},
							Replayed:  true,
						}
					}
					continue
				}
				journal[cmd.OperationID] = cmd
				if ra.store.State.Journal == nil {
					ra.store.State.Journal = map[string]agent.JournalEntry{}
				}
				cp := cmd
				ra.store.State.Journal[cmd.OperationID] = agent.JournalEntry{
					Command:     &cp,
					Status:      "pending",
					RequestedAt: time.Now().UTC(),
				}
				_ = ra.store.Save()
				req.Reply <- agent.ClusterCommandResponse{
					Operation: agent.ClusterOperation{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "pending"},
				}
			}
		}
	})
}

func rootReq(method, path string, body any) *http.Request {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, "http://unix"+path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req.WithContext(context.WithValue(req.Context(), rootSocketKey{}, true))
}

func doJSON(t *testing.T, svc *Service, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	svc.Handler().ServeHTTP(w, req)
	return w
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestNetworksParityAuth(t *testing.T) {
	svc, _, _ := openParityMaster(t)

	// Unauthenticated HTTPS request -> 401.
	unauth := httptest.NewRequest(http.MethodGet, "https://core.example:9443/api/local/v1/cluster/networks", nil)
	unauth.TLS = &tls.ConnectionState{}
	w := doJSON(t, svc, unauth)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /cluster/networks = %d, want 401", w.Code)
	}

	// Cross-origin POST -> 403.
	cross := httptest.NewRequest(http.MethodPost, "https://core.example:9443/api/local/v1/cluster/networks", bytes.NewBufferString("{}"))
	cross.TLS = &tls.ConnectionState{}
	cross.Header.Set("Origin", "https://evil.example")
	cross.Header.Set("Content-Type", "application/json")
	w = doJSON(t, svc, cross)
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST /cluster/networks = %d, want 403", w.Code)
	}
}

func TestNetworksParityMemberRefusal(t *testing.T) {
	svc, a, m := openParityMaster(t)
	// Rewrite cluster/peer.json so another host is master (this host is a member).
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
	mem["master_host_id"] = "host-other-master"
	mem["members"] = []map[string]any{
		{"host_id": "host-other-master", "hostname": "master-01", "status": "ready"},
		{"host_id": a.store.State.HostID, "hostname": "member-02", "status": "ready"},
	}
	writeJSONFile(t, peerPath, peer)
	_ = m

	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/local/v1/cluster/networks", nil},
		{http.MethodGet, "/api/local/v1/cluster/host-networks", nil},
		{http.MethodGet, "/api/local/v1/cluster/network-interfaces", nil},
		{http.MethodGet, "/api/local/v1/cluster/bonds", nil},
		{http.MethodPost, "/api/local/v1/cluster/networks", map[string]any{"request_id": "req-1", "cluster_id": m.ClusterID, "host_id": a.store.State.HostID, "name": "VLAN 10", "kind": "vlan", "uplink": "eth0", "vlan": 10}},
		{http.MethodPatch, "/api/local/v1/cluster/networks/net-1", map[string]any{"request_id": "req-2", "cluster_id": m.ClusterID, "expected_generation": 1, "name": "Renamed"}},
		{http.MethodDelete, "/api/local/v1/cluster/networks/net-1", map[string]any{"request_id": "req-3", "cluster_id": m.ClusterID, "expected_generation": 1}},
		{http.MethodPut, "/api/local/v1/cluster/networks/net-1/host-uplinks/host-2", map[string]any{"request_id": "req-4", "cluster_id": m.ClusterID, "expected_generation": 1, "uplink": "eth0"}},
		{http.MethodPut, "/api/local/v1/cluster/networks/net-1/host-transports/host-2", map[string]any{"request_id": "req-5", "cluster_id": m.ClusterID, "expected_generation": 1, "private_binding": map[string]any{"host_id": "host-2", "interface": "eth0", "address": "198.51.100.10"}}},
		{http.MethodPost, "/api/local/v1/cluster/bonds", map[string]any{"request_id": "req-6", "cluster_id": m.ClusterID, "name": "Bond A", "mode": "active-backup", "bindings": []map[string]any{{"host_id": a.store.State.HostID, "mtu": 1500, "members": []map[string]any{{"name": "eth0", "permanent_mac": "00:11:22:33:44:55"}, {"name": "eth1", "permanent_mac": "00:11:22:33:44:56"}}}}}},
		{http.MethodPatch, "/api/local/v1/cluster/bonds/bond-1", map[string]any{"request_id": "req-7", "cluster_id": m.ClusterID, "expected_generation": 1, "name": "Bond B", "mode": "active-backup", "bindings": []map[string]any{{"host_id": a.store.State.HostID, "mtu": 1500, "members": []map[string]any{{"name": "eth0", "permanent_mac": "00:11:22:33:44:55"}, {"name": "eth1", "permanent_mac": "00:11:22:33:44:56"}}}}}},
		{http.MethodDelete, "/api/local/v1/cluster/bonds/bond-1", map[string]any{"request_id": "req-8", "cluster_id": m.ClusterID, "expected_generation": 1}},
		{http.MethodPost, "/api/local/v1/cluster/network-operations/op-1/transport", map[string]any{"request_id": "req-9", "cluster_id": m.ClusterID, "expected_revision": 1, "bindings": []map[string]any{{"host_id": a.store.State.HostID, "interface": "bond0", "address": "198.51.100.10", "bond_id": "bond-1"}}}},
		{http.MethodPost, "/api/local/v1/cluster/network-operations/op-1/cancel", map[string]any{"request_id": "req-10", "cluster_id": m.ClusterID, "expected_revision": 1}},
	} {
		w := doJSON(t, svc, rootReq(tc.method, tc.path, tc.body))
		if w.Code != http.StatusConflict {
			t.Errorf("member %s %s = %d (%s), want 409", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestNetworksParityVLANUplinkValidationReplayAndDiscard(t *testing.T) {
	svc, a, m := openParityMaster(t)
	startLocalClusterCommandLoop(t, svc.cfg.AgentStateDir)
	masterID := a.store.State.HostID

	agent.SetLastInventoryForTest(svc.cfg.AgentStateDir, &protocol.Inventory{
		Hostname: "master-01",
		NICs: []protocol.NIC{
			{Name: "eth0", Kind: "physical", State: "up", MAC: "00:11:22:33:44:01"},
			{Name: "eth1", Kind: "physical", State: "up", MAC: "00:11:22:33:44:02"},
			{Name: "br0", Kind: "bridge", State: "up", MAC: "00:11:22:33:44:03"},
		},
		Managed: &protocol.ManagedState{
			BondMemberChoices: []protocol.BondMemberChoice{
				{Name: "eth0", PermanentMAC: "00:11:22:33:44:01", Eligible: true, MTU: 1500},
				{Name: "eth1", PermanentMAC: "00:11:22:33:44:02", Eligible: true, MTU: 1500},
			},
			PrivateTransports: []protocol.PrivateTransportOption{
				{Interface: "eth0", Address: "198.51.100.10", MTU: 1500, MaxGuestMTU: 1450, Eligible: true},
			},
		},
	})

	// GET network-interfaces (all and filtered).
	w := doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/network-interfaces", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET network-interfaces = %d: %s", w.Code, w.Body.String())
	}
	var ifaces agent.NetworkInterfacesView
	if err := json.Unmarshal(w.Body.Bytes(), &ifaces); err != nil {
		t.Fatal(err)
	}
	if len(ifaces.Hosts) != 1 || len(ifaces.Hosts[0].NICs) != 3 || len(ifaces.Hosts[0].BondMemberChoices) != 2 {
		t.Fatalf("unexpected network-interfaces: %+v", ifaces)
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/network-interfaces?host_id=host-missing", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown host_id on network-interfaces = %d, want 404", w.Code)
	}

	// Unobserved uplink -> 409.
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", map[string]any{
		"request_id": "req-vlan-missing", "cluster_id": m.ClusterID, "host_id": masterID,
		"name": "Missing", "kind": "vlan", "uplink": "eth9", "vlan": 120,
	}))
	if w.Code != http.StatusConflict {
		t.Fatalf("unobserved uplink = %d (%s), want 409", w.Code, w.Body.String())
	}

	// Bridge as uplink -> 409.
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", map[string]any{
		"request_id": "req-vlan-bridge", "cluster_id": m.ClusterID, "host_id": masterID,
		"name": "BridgeUplink", "kind": "vlan", "uplink": "br0", "vlan": 120,
	}))
	if w.Code != http.StatusConflict {
		t.Fatalf("bridge uplink = %d (%s), want 409", w.Code, w.Body.String())
	}

	// Valid VLAN -> 202, exact replay -> 200, changed body -> 409.
	vlanBody := map[string]any{
		"request_id": "req-vlan-ok", "cluster_id": m.ClusterID, "host_id": masterID,
		"name": "Corp VLAN", "kind": "vlan", "uplink": "eth0", "vlan": 120,
	}
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", vlanBody))
	if w.Code != http.StatusAccepted {
		t.Fatalf("create VLAN = %d (%s), want 202", w.Code, w.Body.String())
	}
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", vlanBody))
	if w.Code != http.StatusOK {
		t.Fatalf("replay VLAN = %d (%s), want 200", w.Code, w.Body.String())
	}
	vlanBody["name"] = "Different Name"
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", vlanBody))
	if w.Code != http.StatusConflict {
		t.Fatalf("conflict VLAN = %d (%s), want 409", w.Code, w.Body.String())
	}

	// Failed registration appears in GET /cluster/networks and can be discarded with bodyless DELETE.
	failedNetID := "net-failed-vlan"
	a.store.State.Journal["op-failed-vlan"] = agent.JournalEntry{
		Command: &protocol.Command{
			OperationID: "op-failed-vlan",
			Kind:        "network-register",
			Network: &protocol.NetworkRegistration{
				ID: failedNetID, ClusterID: m.ClusterID, HostID: masterID,
				Name: "Failed VLAN", Kind: "vlan", Source: "eth0v200", Uplink: "eth0", VLAN: 200,
			},
		},
		Status: "failed",
		Error:  "bridge creation failed",
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/networks", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET networks = %d: %s", w.Code, w.Body.String())
	}
	var netsView agent.ClusterNetworksView
	if err := json.Unmarshal(w.Body.Bytes(), &netsView); err != nil {
		t.Fatal(err)
	}
	foundFailed := false
	for _, n := range netsView.Networks {
		if n.ID == failedNetID && n.Status == "failed" && n.Error == "bridge creation failed" {
			foundFailed = true
		}
	}
	if !foundFailed {
		t.Fatalf("expected failed VLAN in GET /cluster/networks, got %+v", netsView.Networks)
	}

	// Bodyless DELETE discards the failed registration.
	w = doJSON(t, svc, rootReq(http.MethodDelete, "/api/local/v1/cluster/networks/"+failedNetID, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("discard failed VLAN = %d (%s), want 200", w.Code, w.Body.String())
	}
	// Second DELETE on already-discarded ID -> 404.
	w = doJSON(t, svc, rootReq(http.MethodDelete, "/api/local/v1/cluster/networks/"+failedNetID, nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second discard = %d (%s), want 404", w.Code, w.Body.String())
	}

	// Seed an applied VLAN network journal entry in journal/ and test PATCH / PUT / DELETE.
	appliedID := "net-applied-vlan"
	netReg := protocol.NetworkRegistration{
		ID: appliedID, ClusterID: m.ClusterID, HostID: masterID,
		Name: "Prod VLAN", Kind: "vlan", Source: "eth0v100", Uplink: "eth0", VLAN: 100,
		Generation: 2, OperationID: "op-applied-1", Status: "succeeded",
	}
	writeJSONFile(t, filepath.Join(svc.cfg.AgentStateDir, vmhost.JournalDir, "op-applied-1.json"), map[string]any{
		"command": protocol.Command{OperationID: "op-applied-1", Kind: "network-register", Network: &netReg},
		"result":  protocol.Result{OperationID: "op-applied-1", Status: "succeeded", ObservedAt: time.Now().UTC()},
		"stage":   "complete",
	})
	// Stale generation -> 409.
	w = doJSON(t, svc, rootReq(http.MethodPatch, "/api/local/v1/cluster/networks/"+appliedID, map[string]any{
		"request_id": "req-rename-stale", "cluster_id": m.ClusterID, "expected_generation": 1, "name": "Prod Renamed",
	}))
	if w.Code != http.StatusConflict {
		t.Fatalf("stale generation PATCH = %d (%s), want 409", w.Code, w.Body.String())
	}
	// Matching generation -> 202.
	w = doJSON(t, svc, rootReq(http.MethodPatch, "/api/local/v1/cluster/networks/"+appliedID, map[string]any{
		"request_id": "req-rename-ok", "cluster_id": m.ClusterID, "expected_generation": 2, "name": "Prod Renamed",
	}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("valid PATCH = %d (%s), want 202", w.Code, w.Body.String())
	}
	// Mapping master's own uplink -> 409.
	w = doJSON(t, svc, rootReq(http.MethodPut, "/api/local/v1/cluster/networks/"+appliedID+"/host-uplinks/"+masterID, map[string]any{
		"request_id": "req-map-master", "cluster_id": m.ClusterID, "expected_generation": 2, "uplink": "eth1",
	}))
	if w.Code != http.StatusConflict {
		t.Fatalf("map master uplink = %d (%s), want 409", w.Code, w.Body.String())
	}
	// Private transport on VLAN -> 400.
	w = doJSON(t, svc, rootReq(http.MethodPut, "/api/local/v1/cluster/networks/"+appliedID+"/host-transports/"+masterID, map[string]any{
		"request_id": "req-bad-transport", "cluster_id": m.ClusterID, "expected_generation": 2,
		"private_binding": map[string]any{"host_id": masterID, "interface": "eth0", "address": "198.51.100.10"},
	}))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("transport on VLAN = %d (%s), want 400", w.Code, w.Body.String())
	}
	// Lifecycle DELETE on applied VLAN -> 202.
	w = doJSON(t, svc, rootReq(http.MethodDelete, "/api/local/v1/cluster/networks/"+appliedID, map[string]any{
		"request_id": "req-remove-ok", "cluster_id": m.ClusterID, "expected_generation": 2,
	}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("DELETE applied VLAN = %d (%s), want 202", w.Code, w.Body.String())
	}
}

func TestNetworksParityPrivateHostNetworksBondsAndOperations(t *testing.T) {
	svc, a, m := openParityMaster(t)
	startLocalClusterCommandLoop(t, svc.cfg.AgentStateDir)
	masterID := a.store.State.HostID

	// Private network creation -> 202.
	w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", map[string]any{
		"request_id": "req-priv-1", "cluster_id": m.ClusterID, "host_id": masterID,
		"name": "App Overlay", "kind": "private",
		"private": map[string]any{
			"mtu":      1450,
			"bindings": []map[string]any{{"host_id": masterID, "interface": "eth0", "address": "198.51.100.10"}},
		},
	}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("create private network = %d (%s), want 202", w.Code, w.Body.String())
	}

	// Host-local bridge creation -> 202, and GET /cluster/host-networks lists it.
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", map[string]any{
		"request_id": "req-bridge-1", "cluster_id": m.ClusterID, "host_id": masterID,
		"name": "Existing Bridge", "kind": "bridge", "source": "vmbr0",
	}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("create host bridge = %d (%s), want 202", w.Code, w.Body.String())
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/host-networks?host_id="+masterID, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET host-networks = %d (%s), want 200", w.Code, w.Body.String())
	}
	var hostView agent.HostNetworksView
	if err := json.Unmarshal(w.Body.Bytes(), &hostView); err != nil {
		t.Fatal(err)
	}
	if len(hostView.Hosts) != 1 || len(hostView.Networks) != 1 || hostView.Networks[0].Source != "vmbr0" {
		t.Fatalf("unexpected host-networks view: %+v", hostView)
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/host-networks?host_id=host-unknown", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown host_id on host-networks = %d, want 404", w.Code)
	}

	// Bond create -> 202 + replay 200, and appears in GET /cluster/bonds while pending/failed.
	bondBody := map[string]any{
		"request_id": "req-bond-1",
		"cluster_id": m.ClusterID,
		"name":       "Uplink Bond",
		"mode":       "802.3ad",
		"bindings": []map[string]any{
			{
				"host_id": masterID,
				"mtu":     1500,
				"members": []map[string]any{
					{"name": "eth0", "permanent_mac": "00:11:22:33:44:01"},
					{"name": "eth1", "permanent_mac": "00:11:22:33:44:02"},
				},
			},
		},
	}
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/bonds", bondBody))
	if w.Code != http.StatusAccepted {
		t.Fatalf("POST /cluster/bonds = %d (%s), want 202", w.Code, w.Body.String())
	}
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/bonds", bondBody))
	if w.Code != http.StatusOK {
		t.Fatalf("replay POST /cluster/bonds = %d (%s), want 200", w.Code, w.Body.String())
	}
	w = doJSON(t, svc, rootReq(http.MethodGet, "/api/local/v1/cluster/bonds", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /cluster/bonds = %d (%s), want 200", w.Code, w.Body.String())
	}
	var bondsView agent.ClusterBondsView
	if err := json.Unmarshal(w.Body.Bytes(), &bondsView); err != nil {
		t.Fatal(err)
	}
	if len(bondsView.Bonds) != 1 || bondsView.Bonds[0].OperationID != "req-bond-1" {
		t.Fatalf("expected pending bond create in GET /cluster/bonds, got %+v", bondsView)
	}

	// Inline bond + VLAN network creation -> 202.
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", map[string]any{
		"request_id": "req-inline-bond-vlan",
		"cluster_id": m.ClusterID,
		"host_id":    masterID,
		"name":       "Bonded VLAN",
		"kind":       "vlan",
		"vlan":       300,
		"bond": map[string]any{
			"name": "Inline Bond",
			"mode": "active-backup",
			"bindings": []map[string]any{
				{
					"host_id": masterID,
					"mtu":     1500,
					"members": []map[string]any{
						{"name": "eth0", "permanent_mac": "00:11:22:33:44:01"},
						{"name": "eth1", "permanent_mac": "00:11:22:33:44:02"},
					},
				},
			},
		},
	}))
	if w.Code != http.StatusAccepted {
		t.Fatalf("inline bond+VLAN = %d (%s), want 202", w.Code, w.Body.String())
	}

	// Cancel rejects unknown fields (bindings) with 400 and missing parent with 409.
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/network-operations/op-parent-1/cancel", map[string]any{
		"request_id": "req-cancel-bad", "cluster_id": m.ClusterID, "expected_revision": 1, "bindings": []any{},
	}))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("cancel with bindings = %d (%s), want 400", w.Code, w.Body.String())
	}
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/network-operations/op-parent-1/cancel", map[string]any{
		"request_id": "req-cancel-missing", "cluster_id": m.ClusterID, "expected_revision": 1,
	}))
	if w.Code != http.StatusConflict {
		t.Fatalf("cancel missing parent = %d (%s), want 409", w.Code, w.Body.String())
	}
	w = doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/network-operations/op-parent-1/transport", map[string]any{
		"request_id": "req-resume-missing", "cluster_id": m.ClusterID, "expected_revision": 1,
		"bindings": []map[string]any{{"host_id": masterID, "interface": "bond0", "address": "198.51.100.10", "bond_id": "bond-1"}},
	}))
	if w.Code != http.StatusConflict {
		t.Fatalf("resume missing parent = %d (%s), want 409", w.Code, w.Body.String())
	}
}
