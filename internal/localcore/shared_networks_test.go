// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var sharedTestNICs = []protocol.NIC{
	{Name: "eth0", Kind: "physical", Master: "br0"}, {Name: "br0", Kind: "bridge"},
	{Name: "eth1", Kind: "physical", Master: "br1"}, {Name: "br1", Kind: "bridge"},
	{Name: "empty0", Kind: "bridge"},
	{Name: "eth2", Kind: "physical", Master: "docker_gwbridge"}, {Name: "docker_gwbridge", Kind: "bridge"},
}

func seedSharedNetwork(t *testing.T, svc *Service, n protocol.NetworkRegistration) {
	t.Helper()
	op := "seed-" + n.ID
	writeJSONFile(t, filepath.Join(svc.cfg.AgentStateDir, vmhost.JournalDir, op+".json"), map[string]any{
		"command": protocol.Command{OperationID: op, Kind: "network-register", Network: &n},
		"result":  protocol.Result{OperationID: op, Status: "succeeded", ObservedAt: time.Now().UTC()},
		"stage":   "complete",
	})
}

func TestSharedBridgeChecksOverlap(t *testing.T) {
	svc, a, _ := openParityMaster(t)
	second := make(chan struct{})
	rows := []protocol.HostBridge{{HostID: "host-2", Bridge: "br0"}, {HostID: "host-3", Bridge: "br1"}}
	for i, row := range rows {
		_, config := joinPeerMember(t, a.store, row.HostID)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if i == 0 {
				select {
				case <-second:
				case <-r.Context().Done():
					return
				}
			} else {
				close(second)
			}
			json.NewEncoder(w).Encode(protocol.Inventory{NICs: sharedTestNICs})
		}))
		server.TLS = config
		server.StartTLS()
		t.Cleanup(server.Close)
		setMemberPeerOrigin(t, svc.cfg.AgentStateDir, row.HostID, server.URL)
	}
	m, err := agent.Membership(a.store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if why := svc.sharedBridgesRefusal(ctx, a, m, rows); why != "" {
		t.Fatal(why)
	}
	cancel()
	if why := svc.sharedBridgesRefusal(ctx, a, m, rows); why == "" {
		t.Fatal("cancelled check admitted a bridge change")
	}
}

func TestSharedNetworkCreate(t *testing.T) {
	svc, a, m := openParityMaster(t)
	startLocalClusterCommandLoop(t, svc.cfg.AgentStateDir)
	master := a.store.State.HostID
	agent.SetLastInventoryForTest(svc.cfg.AgentStateDir, &protocol.Inventory{Hostname: "node1", NICs: sharedTestNICs})
	post := func(request string, change map[string]any) (int, string) {
		body := map[string]any{
			"request_id": request, "cluster_id": m.ClusterID, "host_id": master, "name": "VLAN1", "kind": "shared",
			"bridges": []map[string]any{{"host_id": master, "bridge": "br0"}},
		}
		maps.Copy(body, change)
		w := doJSON(t, svc, rootReq(http.MethodPost, "/api/local/v1/cluster/networks", body))
		return w.Code, w.Body.String()
	}
	row := func(pairs ...string) map[string]any {
		rows := []map[string]any{}
		for i := 0; i < len(pairs); i += 2 {
			rows = append(rows, map[string]any{"host_id": pairs[i], "bridge": pairs[i+1]})
		}
		return map[string]any{"bridges": rows}
	}
	for name, tc := range map[string]struct {
		change map[string]any
		status int
		want   string
	}{
		"no bridges":       {row(), http.StatusBadRequest, "a shared network needs a bridge on at least one host"},
		"host twice":       {row(master, "br0", master, "br1"), http.StatusBadRequest, "a shared network uses one bridge on each host"},
		"bad bridge name":  {row(master, "../br0"), http.StatusBadRequest, "bridge name of up to 15 characters"},
		"with a VLAN":      {map[string]any{"vlan": 20}, http.StatusBadRequest, "a shared network carries only a name and its host bridges"},
		"with a source":    {map[string]any{"source": "br0"}, http.StatusBadRequest, "a shared network carries only a name and its host bridges"},
		"bridges on VLAN":  {map[string]any{"kind": "vlan", "uplink": "eth0", "vlan": 20}, http.StatusBadRequest, "host bridges apply only to a shared network"},
		"unknown host":     {row("stranger", "br0"), http.StatusConflict, "stranger isn't a ready member of this cluster"},
		"missing bridge":   {row(master, "br9"), http.StatusConflict, "has no bridge named br9; choose a bridge it reports"},
		"not a bridge":     {row(master, "eth0"), http.StatusConflict, "has no bridge named eth0; choose a bridge it reports"},
		"Docker bridge":    {row(master, "docker_gwbridge"), http.StatusConflict, "belongs to Docker; choose another bridge"},
		"bridge with none": {row(master, "empty0"), http.StatusConflict, "has no network card in it; choose another bridge"},
	} {
		if code, body := post("bad-"+strings.ReplaceAll(name, " ", "-"), tc.change); code != tc.status || !strings.Contains(body, tc.want) {
			t.Errorf("%s = %d %s, want %d %q", name, code, body, tc.status, tc.want)
		}
	}

	if code, body := post("create-1", nil); code != http.StatusAccepted {
		t.Fatalf("create = %d %s", code, body)
	}
	sent := a.store.State.Journal["create-1"].Command.Network
	if sent.Kind != "shared" || sent.Source != "br0" || sent.HostID != master || !slices.Equal(sent.Bridges, []protocol.HostBridge{{HostID: master, Bridge: "br0"}}) {
		t.Fatalf("registration = %+v", sent)
	}
	// The same request still answers once the bridge is gone; another body does not reuse it.
	agent.SetLastInventoryForTest(svc.cfg.AgentStateDir, &protocol.Inventory{Hostname: "node1", NICs: sharedTestNICs[:1]})
	if code, body := post("create-1", nil); code != http.StatusOK {
		t.Errorf("replay = %d %s", code, body)
	}
	if code, body := post("create-1", row(master, "br1")); code != http.StatusConflict {
		t.Errorf("reused request = %d %s", code, body)
	}
}

func TestSharedNetworkEditAndRemove(t *testing.T) {
	svc, a, m := openParityMaster(t)
	startLocalClusterCommandLoop(t, svc.cfg.AgentStateDir)
	master := a.store.State.HostID
	agent.SetLastInventoryForTest(svc.cfg.AgentStateDir, &protocol.Inventory{Hostname: "node1", NICs: sharedTestNICs})
	// "away" stays listed though it cannot be asked.
	seedSharedNetwork(t, svc, protocol.NetworkRegistration{
		ID: "shared-1", ClusterID: m.ClusterID, HostID: master, Name: "VLAN1", Kind: "shared", Source: "br0", Generation: 3,
		Bridges: []protocol.HostBridge{{HostID: master, Bridge: "br0"}, {HostID: "away", Bridge: "br0"}},
	})
	seedSharedNetwork(t, svc, protocol.NetworkRegistration{
		ID: "vlan-1", ClusterID: m.ClusterID, HostID: master, Name: "VLAN 20", Kind: "vlan", Source: "eth0v20", Uplink: "eth0", VLAN: 20, Generation: 3,
	})
	send := func(method, path, request string, change map[string]any) (int, string) {
		body := map[string]any{"request_id": request, "cluster_id": m.ClusterID, "expected_generation": 3}
		maps.Copy(body, change)
		w := doJSON(t, svc, rootReq(method, "/api/local/v1/cluster/networks/"+path, body))
		return w.Code, w.Body.String()
	}
	bridges := func(pairs ...string) map[string]any {
		rows := []map[string]any{}
		for i := 0; i < len(pairs); i += 2 {
			rows = append(rows, map[string]any{"host_id": pairs[i], "bridge": pairs[i+1]})
		}
		return map[string]any{"bridges": rows}
	}
	for name, tc := range map[string]struct {
		method, path string
		change       map[string]any
		status       int
		want         string
	}{
		"empty list":      {http.MethodPatch, "shared-1", bridges(), http.StatusBadRequest, "a shared network needs a bridge on at least one host"},
		"nothing to do":   {http.MethodPatch, "shared-1", nil, http.StatusBadRequest, "a network update needs a name, MTU or host bridges"},
		"MTU":             {http.MethodPatch, "shared-1", map[string]any{"mtu": 9000}, http.StatusBadRequest, "MTU updates apply only to cluster VLAN networks"},
		"bridges on VLAN": {http.MethodPatch, "vlan-1", bridges(master, "br0"), http.StatusBadRequest, "host bridges apply only to a shared network"},
		"uplink map": {http.MethodPut, "shared-1/host-uplinks/" + master, map[string]any{"uplink": "eth1"}, http.StatusBadRequest,
			"a shared network has no uplinks or transports; edit the network to change its bridges"},
		"new host not ready": {http.MethodPatch, "shared-1", bridges(master, "br0", "stranger", "br0"), http.StatusConflict, "stranger isn't a ready member of this cluster"},
		"missing bridge":     {http.MethodPatch, "shared-1", bridges(master, "br9", "away", "br0"), http.StatusConflict, "has no bridge named br9; choose a bridge it reports"},
		"stale":              {http.MethodPatch, "shared-1", map[string]any{"name": "Office", "expected_generation": 2}, http.StatusConflict, "refresh and try again"},
	} {
		if code, body := send(tc.method, tc.path, "bad-"+strings.ReplaceAll(name, " ", "-"), tc.change); code != tc.status || !strings.Contains(body, tc.want) {
			t.Errorf("%s = %d %s, want %d %q", name, code, body, tc.status, tc.want)
		}
	}

	if code, body := send(http.MethodPatch, "shared-1", "rename", map[string]any{"name": "Office"}); code != http.StatusAccepted {
		t.Fatalf("rename = %d %s", code, body)
	}
	edit := bridges(master, "br1", "away", "br0")
	if code, body := send(http.MethodPatch, "shared-1", "edit", edit); code != http.StatusAccepted {
		t.Fatalf("edit = %d %s", code, body)
	}
	if v := a.store.State.Journal["rename"].Command.ResourceLifecycle; v.Bridges != nil {
		t.Errorf("a rename sent bridges %+v", v.Bridges)
	}
	if v := a.store.State.Journal["edit"].Command.ResourceLifecycle; v.Action != "update" || !slices.Equal(v.Bridges, []protocol.HostBridge{{HostID: master, Bridge: "br1"}, {HostID: "away", Bridge: "br0"}}) {
		t.Errorf("edit sent %+v", v)
	}
	agent.SetLastInventoryForTest(svc.cfg.AgentStateDir, &protocol.Inventory{Hostname: "node1", NICs: sharedTestNICs[:1]})
	if code, body := send(http.MethodPatch, "shared-1", "edit", edit); code != http.StatusOK {
		t.Errorf("replay = %d %s", code, body)
	}
	if code, body := send(http.MethodDelete, "shared-1", "remove", nil); code != http.StatusAccepted {
		t.Errorf("remove = %d %s", code, body)
	}
}

func TestSharedNetworkNeedsReadyHost(t *testing.T) {
	svc, a, m := openParityMaster(t)
	m.Members = append(m.Members, protocol.ClusterMember{HostID: "joining-1", Hostname: "node2", Status: "joining"}, protocol.ClusterMember{HostID: "ready-1", Hostname: "node3", Status: "ready"})
	for host, want := range map[string]string{
		"joining-1": "node2 isn't a ready member of this cluster",
		"ready-1":   "node3's network card list is unavailable; try again once it answers",
	} {
		if got := svc.sharedBridgesRefusal(t.Context(), a, m, []protocol.HostBridge{{HostID: host, Bridge: "br0"}}); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
}

// Every host holds a shared network, so holding it does not make a host ready for its VMs.
func TestSharedNetworkPlacementHosts(t *testing.T) {
	svc, a, m := openParityMaster(t)
	master := a.store.State.HostID
	seedSharedNetwork(t, svc, protocol.NetworkRegistration{
		ID: "shared-1", ClusterID: m.ClusterID, HostID: master, Name: "VLAN1", Kind: "shared", Generation: 1, Status: "ready",
		Bridges: []protocol.HostBridge{{HostID: "other", Bridge: "br0"}},
	})
	view := svc.buildPlacement(t.Context(), a, m)
	i := slices.IndexFunc(view.Networks, func(n vmPlacementNetwork) bool { return n.ID == "shared-1" })
	if i < 0 || len(view.Networks[i].ReadyHostIDs) != 0 {
		t.Fatalf("placement networks = %+v", view.Networks)
	}
}

func TestSharedNetworkMemberAccess(t *testing.T) {
	now := time.Now()
	n := protocol.NetworkRegistration{
		ID: "shared-1", Name: "VLAN1", Kind: "shared",
		Bridges: []protocol.HostBridge{{HostID: "a", Bridge: "br0"}, {HostID: "b", Bridge: "br0"}},
		MemberAccess: []protocol.ClusterNetworkAccess{
			{HostID: "a", UplinkPresent: true, ObservedAt: now},
			{HostID: "b", Error: "br0 is missing", ObservedAt: now},
		},
	}
	for host, want := range map[string]memberAccessCounts{"a": {Healthy: 1}, "b": {Failed: 1}, "c": {}} {
		if got, _ := computeMemberAccess(nil, []protocol.NetworkRegistration{n}, host, now, time.Minute); got != want {
			t.Errorf("%s = %+v, want %+v", host, got, want)
		}
	}
}
