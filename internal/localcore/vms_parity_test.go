// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func seedClusterVMsFile(t *testing.T, stateDir string, vms map[string]map[string]any) {
	t.Helper()
	payload := map[string]any{"vms": vms}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "cluster/vms.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func seedManagedState(t *testing.T, stateDir string, storage []protocol.StorageRegistration, networks []protocol.NetworkRegistration, media []protocol.Media) {
	t.Helper()
	dir := filepath.Join(stateDir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeEntry := func(opID string, cmd protocol.Command) {
		b, err := json.Marshal(map[string]any{
			"command": cmd,
			"result":  protocol.Result{OperationID: opID, Status: "succeeded", ObservedAt: time.Now().UTC()},
			"stage":   "complete",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, opID+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	storagePaths := map[string]string{}
	for i := range storage {
		sr := storage[i]
		if sr.OperationID == "" {
			sr.OperationID = "seed-sr-" + sr.ID
		}
		if sr.Kind == "" {
			sr.Kind = "local"
		}
		if sr.Kind == "local" && sr.Path == "" {
			sr.Path = t.TempDir()
		}
		storagePaths[sr.ID] = sr.Path
		sr.Status = "succeeded"
		writeEntry(sr.OperationID, protocol.Command{OperationID: sr.OperationID, Kind: "storage-register", Storage: &sr})
	}
	for i := range networks {
		nr := networks[i]
		if nr.OperationID == "" {
			nr.OperationID = "seed-net-" + nr.ID
		}
		if nr.Kind == "" {
			nr.Kind = "bridge"
		}
		if nr.Source == "" {
			nr.Source = nr.Name
		}
		nr.Status = "succeeded"
		writeEntry(nr.OperationID, protocol.Command{OperationID: nr.OperationID, Kind: "network-register", Network: &nr})
	}
	for i := range media {
		m := media[i]
		root := storagePaths[m.StorageID]
		if root == "" {
			root = t.TempDir()
			sr := protocol.StorageRegistration{
				ID: m.StorageID, ClusterID: m.ClusterID, HostID: m.HostID,
				Name: m.StorageID, Kind: "local", Path: root, Status: "succeeded",
			}
			storagePaths[sr.ID] = root
			writeEntry("seed-sr-"+sr.ID, protocol.Command{OperationID: "seed-sr-" + sr.ID, Kind: "storage-register", Storage: &sr})
		}
		rel := m.File
		if rel == "" {
			rel = "nex/iso/" + m.Name
		}
		dest := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			t.Fatal(err)
		}
		isoBytes := make([]byte, 40<<10)
		copy(isoBytes[32769:], "CD001")
		if err := os.WriteFile(dest, isoBytes, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func sampleVMSpec(clusterID, hostID, name string) protocol.VMCreateSpec {
	return protocol.VMCreateSpec{
		ClusterID: clusterID,
		HostID:    hostID,
		Name:      name,
		CPU:       protocol.VMCPU{Count: 2, Model: "host-model"},
		Memory:    protocol.VMMemory{Mode: "dedicated", SizeMiB: 2048},
		Boot:      protocol.VMBoot{Firmware: "uefi", Machine: "q35"},
		Disks: []protocol.VMDisk{
			{StorageID: "sto-1", Name: "root", SizeGiB: 20, Bus: "virtio", Thin: true, BootOrder: 1},
		},
		NICs: []protocol.VMNIC{
			{NetworkID: "net-1", Model: "virtio"},
		},
	}
}

func makeMemberLab(t *testing.T) (*Service, string, string) {
	t.Helper()
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0o700); err != nil {
		t.Fatal(err)
	}
	masterDir := t.TempDir()
	master := clusterTestStore(t, masterDir, "host-1", "cluster-1")
	defer master.Close()
	if err := agent.EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	member := clusterTestStore(t, cfg.AgentStateDir, "host-2", "host-2-cluster")
	csr, err := agent.ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.CreateClusterJoinOffer(master, "https://master.example.test", "host-2", csr); err != nil {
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
	ca, offer, err := agent.CreateClusterJoinOffer(master, srv.URL, "host-2", csr)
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

func TestVMsParityAuthAndMasterGuard(t *testing.T) {
	s, cookie, csrf := makeMemberLab(t)
	// Unauthenticated -> 401
	if w := callLocal(s, "GET", "/api/local/v1/cluster/vms", nil, "", "", ""); w.Code != 401 {
		t.Fatalf("unauth list = %d", w.Code)
	}
	// Missing CSRF on POST -> 403
	if w := callLocal(s, "POST", "/api/local/v1/cluster/vms", map[string]any{}, cookie, "", "https://core.test"); w.Code != 403 {
		t.Fatalf("missing csrf = %d %s", w.Code, w.Body)
	}
	// Non-master member -> 409 on master-only routes
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/local/v1/cluster/vms", nil},
		{"GET", "/api/local/v1/cluster/vms/vm-1", nil},
		{"GET", "/api/local/v1/cluster/vm-placement", nil},
		{"POST", "/api/local/v1/cluster/vms", map[string]any{"request_id": "req-1"}},
		{"PUT", "/api/local/v1/cluster/vms/vm-1", map[string]any{"request_id": "req-2"}},
		{"POST", "/api/local/v1/cluster/vms/vm-1/edit-check", map[string]any{}},
		{"DELETE", "/api/local/v1/cluster/vms/vm-1", map[string]any{"request_id": "req-3"}},
		{"POST", "/api/local/v1/cluster/vms/vm-1/media", map[string]any{"request_id": "req-4", "action": "eject"}},
		{"POST", "/api/local/v1/cluster/vms/vm-1/migrate", map[string]any{"request_id": "req-5", "target_host_id": "host-1"}},
		{"POST", "/api/local/v1/cluster/vms/vm-1/migrate-preview", map[string]any{"target_host_id": "host-1"}},
		{"POST", "/api/local/v1/cluster/vms/vm-1/migrate-preflight", map[string]any{}},
	} {
		w := callLocal(s, tc.method, tc.path, tc.body, cookie, csrf, "https://core.test")
		if w.Code != 409 {
			t.Errorf("member %s %s = %d %s, want 409", tc.method, tc.path, w.Code, w.Body)
		}
	}
}

func TestSharedNetworkPlacementIgnoresMemberCopies(t *testing.T) {
	c := setupParityCluster(t)
	n := protocol.NetworkRegistration{ID: "shared-1", Name: "LAN", Kind: "shared", ClusterID: c.clusterID,
		HostID: c.masterHostID, Generation: 2, Bridges: []protocol.HostBridge{{HostID: c.memberHostID, Bridge: "br1"}}}
	seedSharedNetwork(t, c.master, n)
	// A previous master may still report the old bridge as ready until it refreshes its inventory.
	n.HostID, n.Generation, n.Source = c.memberHostID, 1, "br0"
	n.Bridges[0].Bridge = "br0"
	n.MemberAccess = []protocol.ClusterNetworkAccess{{HostID: c.memberHostID, NetworkID: n.ID, Generation: 1, Bridge: "br0", UplinkPresent: true, ObservedAt: time.Now()}}
	agent.RecordLastInventory(c.memberCfg.AgentStateDir, &protocol.Inventory{
		ObservedAt: time.Now(), Managed: &protocol.ManagedState{Networks: []protocol.NetworkRegistration{
			n, {ID: "local", Kind: "bridge", HostID: c.memberHostID, Source: "br0"},
		}},
	})
	w := doJSON(t, c.master, rootReq(http.MethodGet, "/api/local/v1/cluster/vm-placement", nil))
	var view vmPlacementView
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &view) != nil || len(view.Networks) != 2 {
		t.Fatalf("placement = %d %s", w.Code, w.Body)
	}
	for _, row := range view.Networks {
		if row.ID == n.ID && len(row.ReadyHostIDs) != 0 || row.ID == "local" && !slices.Equal(row.ReadyHostIDs, []string{c.memberHostID}) {
			t.Errorf("placement network = %+v", row)
		}
	}
}

func TestVMsParityListDetailAndPlacement(t *testing.T) {
	fakeVirsh(t, "shut off")
	lab := newClusterCommandLab(t, "host-1", "host-2")
	specA := sampleVMSpec("cluster-1", "host-1", "alpha")
	specA.ID = "11111111-1111-4111-8111-111111111111"
	specB := sampleVMSpec("cluster-1", "host-2", "beta")
	specB.ID = "22222222-2222-4222-8222-222222222222"
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{
		specB.ID: {
			"cluster_id":          "cluster-1",
			"vm_id":               specB.ID,
			"host_id":             "host-2",
			"state":               "running",
			"spec":                specB,
			"create_operation_id": "op-b",
			"source_cluster_id":   "cluster-old",
		},
		specA.ID: {
			"cluster_id":          "cluster-1",
			"vm_id":               specA.ID,
			"host_id":             "host-1",
			"state":               "stopped",
			"spec":                specA,
			"create_operation_id": "op-a",
		},
	})
	avail := uint64(50 << 30)
	seedManagedState(t, lab.s.cfg.AgentStateDir,
		[]protocol.StorageRegistration{{
			ID: "sto-1", ClusterID: "cluster-1", HostID: "host-1", Name: "local-ssd", Kind: "local", Status: "ready",
			Access: protocol.StorageAccess{TotalBytes: 100 << 30, AvailableBytes: &avail},
		}},
		[]protocol.NetworkRegistration{{
			ID: "net-1", ClusterID: "cluster-1", HostID: "host-1", Name: "br0", Kind: "bridge", Status: "ready",
		}},
		[]protocol.Media{{
			ID: "iso-1", ClusterID: "cluster-1", HostID: "host-1", StorageID: "sto-1", Name: "debian.iso", SizeBytes: 1024, Status: "ready",
		}},
	)

	w := lab.call("GET", "/api/local/v1/cluster/vms", nil, 200)
	var list []clusterVMView
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].Name != "alpha" || list[1].Name != "beta" {
		t.Fatalf("list = %+v", list)
	}
	if list[0].Spec.NICs[0].MAC == "" {
		t.Fatalf("expected derived MAC on NIC: %+v", list[0].Spec.NICs)
	}
	if list[1].SourceClusterID != "cluster-old" {
		t.Fatalf("source_cluster_id = %q", list[1].SourceClusterID)
	}

	w = lab.call("GET", "/api/local/v1/cluster/vms/"+specA.ID, nil, 200)
	var detail clusterVMView
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil || detail.ID != specA.ID {
		t.Fatalf("detail = %+v %v", detail, err)
	}
	lab.call("GET", "/api/local/v1/cluster/vms/33333333-3333-4333-8333-333333333333", nil, 404)

	w = lab.call("GET", "/api/local/v1/cluster/vm-placement", nil, 200)
	var p vmPlacementView
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.ClusterID != "cluster-1" || p.MasterHostID != "host-1" || len(p.Hosts) != 2 {
		t.Fatalf("placement hosts = %+v", p)
	}
	if len(p.Storage) != 1 || !slices.Contains(p.Storage[0].ReadyHostIDs, "host-1") {
		t.Fatalf("placement storage = %+v", p.Storage)
	}
	if len(p.Networks) != 1 || len(p.Media) != 1 {
		t.Fatalf("placement networks=%+v media=%+v", p.Networks, p.Media)
	}
}

func TestVMsParityCreateEditCheckUpdateDelete(t *testing.T) {
	fakeVirsh(t, "shut off")
	lab := newClusterCommandLab(t, "host-1")
	spec := sampleVMSpec("cluster-1", "host-1", "web-01")

	// Validation errors
	lab.call("POST", "/api/local/v1/cluster/vms", map[string]any{"request_id": "bad id!", "host_id": "host-1"}, 400)
	badCreate := vmChangeRequest{RequestID: "create-bad", VMCreateSpec: spec}
	badCreate.CPU.Count = 65
	lab.call("POST", "/api/local/v1/cluster/vms", badCreate, 400)

	// Unknown host -> 409
	otherHost := vmChangeRequest{RequestID: "create-other", VMCreateSpec: sampleVMSpec("cluster-1", "host-99", "web-01")}
	lab.call("POST", "/api/local/v1/cluster/vms", otherHost, 409)

	// Valid create -> 202, replay -> 200, changed input -> 409
	req := vmChangeRequest{RequestID: "create-1", VMCreateSpec: spec}
	w := lab.call("POST", "/api/local/v1/cluster/vms", req, 202)
	var ans vmChangeAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	wantID := derivedResourceID("vm/cluster-1", "create-1")
	if ans.VMID != wantID || ans.HostID != "host-1" || ans.Kind != "vm-create" || len(ans.Warnings) == 0 {
		t.Fatalf("create answer = %+v", ans)
	}
	lab.call("POST", "/api/local/v1/cluster/vms", req, 200)
	changed := req
	changed.Name = "web-02"
	lab.call("POST", "/api/local/v1/cluster/vms", changed, 409)

	// Seed the created VM in master's cluster/vms.json so edit-check / PUT / DELETE can find it.
	created := spec
	created.ID = "11111111-1111-4111-8111-111111111111"
	created.Revision = 1
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{
		created.ID: {
			"cluster_id": "cluster-1",
			"vm_id":      created.ID,
			"host_id":    "host-1",
			"state":      "stopped",
			"spec":       created,
			"snapshots":  []map[string]any{{"id": "snap-1"}},
		},
	})

	// Duplicate name on new create -> 409
	dup := vmChangeRequest{RequestID: "create-dup", VMCreateSpec: spec}
	lab.call("POST", "/api/local/v1/cluster/vms", dup, 409)

	// Edit-check while running -> needs_stop and refusal
	fakeVirsh(t, "running")
	editSpec := created
	editSpec.CPU.Count = 4
	w = lab.call("POST", "/api/local/v1/cluster/vms/"+created.ID+"/edit-check", vmChangeRequest{VMCreateSpec: editSpec}, 200)
	var ec vmEditCheckAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &ec); err != nil {
		t.Fatal(err)
	}
	if !ec.Running || len(ec.NeedsStop) == 0 || ec.Refusal == "" {
		t.Fatalf("edit-check running = %+v", ec)
	}
	// PUT while running with needs_stop -> 409
	lab.call("PUT", "/api/local/v1/cluster/vms/"+created.ID, vmChangeRequest{RequestID: "edit-1", VMCreateSpec: editSpec}, 409)
	// DELETE while running -> 409
	lab.call("DELETE", "/api/local/v1/cluster/vms/"+created.ID, map[string]any{"request_id": "del-1", "delete_disks": true, "snapshot_count": 1}, 409)

	// Shut off -> edit-check has no refusal, PUT succeeds + replays, DELETE takes the snapshots
	fakeVirsh(t, "shut off")
	w = lab.call("POST", "/api/local/v1/cluster/vms/"+created.ID+"/edit-check", vmChangeRequest{VMCreateSpec: editSpec}, 200)
	ec = vmEditCheckAnswer{}
	if err := json.Unmarshal(w.Body.Bytes(), &ec); err != nil || ec.Running || ec.Refusal != "" || len(ec.NeedsStop) == 0 {
		t.Fatalf("edit-check stopped = %+v %v", ec, err)
	}
	w = lab.call("PUT", "/api/local/v1/cluster/vms/"+created.ID, vmChangeRequest{RequestID: "edit-1", VMCreateSpec: editSpec}, 202)
	ans = vmChangeAnswer{}
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil || ans.VMID != created.ID || ans.Kind != "vm-update" {
		t.Fatalf("put answer = %+v %v", ans, err)
	}
	lab.call("PUT", "/api/local/v1/cluster/vms/"+created.ID, vmChangeRequest{RequestID: "edit-1", VMCreateSpec: editSpec}, 200)
	editSpec2 := editSpec
	editSpec2.CPU.Count = 6
	lab.call("PUT", "/api/local/v1/cluster/vms/"+created.ID, vmChangeRequest{RequestID: "edit-1", VMCreateSpec: editSpec2}, 409)

	// DELETE without the snapshot count of a VM with one snapshot -> 202 + replay 200
	lab.call("DELETE", "/api/local/v1/cluster/vms/"+created.ID, map[string]any{"request_id": "del-1", "delete_disks": true}, 202)
	lab.call("DELETE", "/api/local/v1/cluster/vms/"+created.ID, map[string]any{"request_id": "del-1", "delete_disks": true}, 200)
	lab.call("DELETE", "/api/local/v1/cluster/vms/"+created.ID, map[string]any{"request_id": "del-1", "delete_disks": false}, 409)
}

func TestVMsParityMedia(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1")
	vmID := "11111111-1111-4111-8111-111111111111"
	installID := protocol.MediaIDForFile("sto-1", "nex/iso/install.iso")
	driversID := protocol.MediaIDForFile("sto-1", "nex/iso/drivers.iso")
	spec := sampleVMSpec("cluster-1", "host-1", "app-01")
	spec.ID = vmID
	spec.MediaID = installID
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-1", "state": "stopped", "spec": spec},
	})
	seedManagedState(t, lab.s.cfg.AgentStateDir, nil, nil, []protocol.Media{
		{ID: installID, ClusterID: "cluster-1", HostID: "host-1", StorageID: "sto-1", Name: "install.iso", File: "nex/iso/install.iso", Status: "succeeded"},
		{ID: driversID, ClusterID: "cluster-1", HostID: "host-1", StorageID: "sto-1", Name: "drivers.iso", File: "nex/iso/drivers.iso", Status: "succeeded"},
	})

	// Media validation & insert/eject
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/media", map[string]any{"request_id": "m-1", "action": "insert"}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/media", map[string]any{"request_id": "m-1", "action": "eject", "media_id": installID}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/media", map[string]any{"request_id": "m-1", "action": "insert", "drive": "drivers", "media_id": installID}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/media", map[string]any{"request_id": "m-1", "action": "insert", "drive": "drivers", "media_id": "iso-missing"}, 404)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/media", map[string]any{"request_id": "m-1", "action": "insert", "drive": "drivers", "media_id": driversID}, 202)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/media", map[string]any{"request_id": "m-1", "action": "insert", "drive": "drivers", "media_id": driversID}, 200)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/media", map[string]any{"request_id": "m-2", "action": "eject", "drive": "install"}, 202)

}

func TestVMsParityMigrateRoutes(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1", "host-2")
	vmID := "11111111-1111-4111-8111-111111111111"
	spec := sampleVMSpec("cluster-1", "host-1", "mig-01")
	spec.ID = vmID
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-1", "state": "stopped", "spec": spec},
	})

	// Preview validation & same-host blocker
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate-preview", map[string]any{"target_host_id": ""}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/missing/migrate-preview", map[string]any{"target_host_id": "host-2"}, 404)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate-preview", map[string]any{"target_host_id": "host-99"}, 404)
	w := lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate-preview", map[string]any{"target_host_id": "host-1"}, 200)
	var prev protocol.ClusterVMMovePreview
	if err := json.Unmarshal(w.Body.Bytes(), &prev); err != nil || prev.Blocker == "" {
		t.Fatalf("same-host preview = %+v %v", prev, err)
	}

	// Preflight validation & response
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate-preflight", map[string]any{"extra": 1}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/missing/migrate-preflight", map[string]any{}, 404)
	w = lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate-preflight", map[string]any{}, 200)
	var pf protocol.ClusterVMMovePreview
	if err := json.Unmarshal(w.Body.Bytes(), &pf); err != nil {
		t.Fatalf("preflight = %v %s", err, w.Body)
	}

	// Migrate admission, replay & conflict
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate", map[string]any{"request_id": "bad id!", "target_host_id": "host-2"}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/missing/migrate", map[string]any{"request_id": "mig-1", "target_host_id": "host-2"}, 404)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate", map[string]any{"request_id": "mig-1", "target_host_id": "host-99"}, 404)
	migBody := map[string]any{
		"request_id":         "mig-1",
		"target_host_id":     "host-2",
		"source_powered_off": true,
		"storage_map":        map[string]string{"sto-1": "sto-2"},
	}
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate", migBody, 202)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate", migBody, 200)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/migrate", map[string]any{"request_id": "mig-1", "target_host_id": "host-1"}, 409)
	cmd := lab.sent[0]
	if cmd.Kind != "cluster-migrate" || cmd.Cluster == nil || cmd.Cluster.Migrate == nil ||
		cmd.Cluster.Migrate.TargetHostID != "host-2" || !cmd.Cluster.Migrate.SourcePoweredOff ||
		cmd.Cluster.Migrate.StorageMap["sto-1"] != "sto-2" {
		t.Fatalf("migrate command = %+v", cmd)
	}
}

func TestVMsParityMigrateConfirmationBetweenMembers(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1", "host-2", "host-3")
	vmID := "11111111-1111-4111-8111-111111111111"
	spec := sampleVMSpec("cluster-1", "host-2", "mig-01")
	spec.ID = vmID
	record := map[string]any{
		"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-2", "state": "running", "spec": spec,
		"pending_migration": protocol.ClusterVMMigration{
			VMID: vmID, OperationID: "move-1", Stage: "migrating", SourceHostID: "host-2", TargetHostID: "host-3", Live: true,
		},
	}
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{vmID: record})
	path := "/api/local/v1/cluster/vms/" + vmID
	w := lab.call("GET", path, nil, http.StatusOK)
	var vm clusterVMView
	if err := json.Unmarshal(w.Body.Bytes(), &vm); err != nil || vm.PendingMigration == nil || vm.PendingMigration.OperationID != "move-1" || vm.PendingMigration.TargetHostID != "host-3" {
		t.Fatalf("the host-local VM detail did not expose the active move: %+v, %v", vm.PendingMigration, err)
	}
	move := vm.PendingMigration
	attestation := protocol.ClusterVMMigrateAttestation{OperationID: move.OperationID, HostIDs: []string{"host-2"}}
	body := map[string]any{"request_id": "confirm-1", "target_host_id": move.TargetHostID}
	for _, invalid := range []any{nil, map[string]any{"operation_id": move.OperationID, "host_ids": []string{"host-2", "host-2"}}, map[string]any{"operation_id": move.OperationID, "host_ids": []string{"host-2"}, "extra": true}} {
		body["confirm_powered_off"] = invalid
		lab.call("POST", path+"/migrate", body, http.StatusBadRequest)
	}
	body["confirm_powered_off"], body["source_powered_off"] = attestation, true
	lab.call("POST", path+"/migrate", body, http.StatusBadRequest)
	delete(body, "source_powered_off")
	if len(lab.sent) != 0 {
		t.Fatalf("invalid requests reached the journal: %+v", lab.sent)
	}
	accepted := lab.call("POST", path+"/migrate", body, http.StatusAccepted)
	delete(record, "pending_migration")
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{vmID: record})
	replayed := lab.call("POST", path+"/migrate", body, http.StatusOK)
	if accepted.Body.String() != replayed.Body.String() {
		t.Fatalf("confirmation replay returned another operation: %s then %s", accepted.Body, replayed.Body)
	}
	body["confirm_powered_off"] = protocol.ClusterVMMigrateAttestation{OperationID: move.OperationID, HostIDs: []string{"host-3"}}
	lab.call("POST", path+"/migrate", body, http.StatusConflict)
	cmd := lab.sent[0]
	if cmd.Kind != "cluster-migrate" || cmd.OperationID != "confirm-1" || cmd.Cluster == nil || cmd.Cluster.Valid() != nil ||
		cmd.Cluster.Action != protocol.ClusterVMMigrateConfirmAction || cmd.Cluster.Migrate.VMID != vmID ||
		cmd.Cluster.Migrate.TargetHostID != move.TargetHostID || !reflect.DeepEqual(cmd.Cluster.Migrate.ConfirmPoweredOff, attestation) {
		t.Fatalf("confirmation command did not bind the exact move and hosts: %+v", cmd)
	}
}

// A confirmation names the move it is for, and Core matches its target, which may have been
// ejected since; a new move to a host that is not an active member is still refused.
func TestVMsParityMigrateConfirmationForAnInactiveTarget(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1", "host-2")
	vmID := "11111111-1111-4111-8111-111111111111"
	spec := sampleVMSpec("cluster-1", "host-2", "mig-01")
	spec.ID = vmID
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-2", "state": "stopped", "spec": spec},
	})
	path := "/api/local/v1/cluster/vms/" + vmID + "/migrate"
	lab.call("POST", path, map[string]any{"request_id": "move-2", "target_host_id": "host-3"}, http.StatusNotFound)
	attestation := protocol.ClusterVMMigrateAttestation{OperationID: "move-1", HostIDs: []string{"host-2"}}
	lab.call("POST", path, map[string]any{"request_id": "confirm-1", "target_host_id": "host-3", "confirm_powered_off": attestation}, http.StatusAccepted)
	if len(lab.sent) != 1 || lab.sent[0].Cluster.Action != protocol.ClusterVMMigrateConfirmAction || lab.sent[0].Cluster.Migrate.TargetHostID != "host-3" {
		t.Fatalf("confirmation command = %+v", lab.sent)
	}
}

func TestVMsParityMemberOwnerRoutingAndBackupCapacity(t *testing.T) {
	// Set up master with a live mTLS member peer server so we exercise real master->member forwarding.
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0o700); err != nil {
		t.Fatal(err)
	}
	master := clusterTestStore(t, cfg.AgentStateDir, "host-1", "cluster-1")
	if err := agent.EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}

	_, memberTLS := joinPeerMember(t, master, "host-2")
	var mu sync.Mutex
	memberJournal := map[string]protocol.Command{}
	var memberSent []protocol.Command
	memberMux := http.NewServeMux()
	memberMux.HandleFunc("/api/v1/cluster/host-commands", func(w http.ResponseWriter, r *http.Request) {
		var cmd protocol.Command
		if err := json.NewDecoder(r.Body).Decode(&cmd); err != nil {
			http.Error(w, "bad command", 400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if old, ok := memberJournal[cmd.OperationID]; ok {
			a, _ := json.Marshal(old)
			b, _ := json.Marshal(cmd)
			if string(a) != string(b) {
				http.Error(w, "conflict", 409)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(agent.ClusterOperation{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "pending"})
			return
		}
		memberJournal[cmd.OperationID] = cmd
		memberSent = append(memberSent, cmd)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(202)
		_ = json.NewEncoder(w).Encode(agent.ClusterOperation{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "pending"})
	})
	memberMux.HandleFunc("/api/v1/cluster/host-commands/", func(w http.ResponseWriter, r *http.Request) {
		opID := strings.TrimPrefix(r.URL.Path, "/api/v1/cluster/host-commands/")
		mu.Lock()
		cmd, ok := memberJournal[opID]
		mu.Unlock()
		if !ok {
			http.Error(w, "not found", 404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(agent.JournalOperation{OperationID: opID, HostID: "host-2", Kind: cmd.Kind, Status: "pending"})
	})
	memberMux.HandleFunc("/api/v1/cluster/host-observation/inventory", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.Inventory{
			ObservedAt: time.Now().UTC(),
			Hostname:   "member-node",
			VMs: []protocol.VM{
				{ID: "22222222-2222-4222-8222-222222222222", Name: "member-vm", State: "shut off"},
			},
		})
	})
	memberMux.HandleFunc("/api/v1/cluster/host-observation/backup-capacity", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("vm_id") != "22222222-2222-4222-8222-222222222222" {
			http.Error(w, "wrong vm_id", 400)
			return
		}
		avail := uint64(40 << 30)
		req := uint64(10 << 30)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.VMBackupCapacity{
			Staging:  protocol.BackupStagingCapacity{AvailableBytes: &avail, RequiredBytes: &req},
			Snapshot: protocol.BackupSnapshotCapacity{Volumes: []protocol.BackupCapacityBytes{}},
		})
	})
	memberSrv := httptest.NewUnstartedServer(memberMux)
	memberSrv.TLS = memberTLS
	memberSrv.StartTLS()
	defer memberSrv.Close()

	// PeerMemberInfo reads the member's dial address from the master's cluster/peer.json.
	setMemberPeerOrigin(t, cfg.AgentStateDir, "host-2", memberSrv.URL)
	if err := master.Close(); err != nil {
		t.Fatal(err)
	}

	vmID := "22222222-2222-4222-8222-222222222222"
	spec := sampleVMSpec("cluster-1", "host-2", "member-vm")
	spec.ID = vmID
	seedClusterVMsFile(t, cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-2", "state": "stopped", "spec": spec},
	})

	cookie, csrf := loginLocal(t, s)
	// VM details include the member's live observation.
	w := callLocal(s, "GET", "/api/local/v1/cluster/vms/"+vmID, nil, cookie, "", "")
	var view clusterVMView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Freshness != "fresh" || view.State != "shut off" {
		t.Fatalf("member detail = %d %s", w.Code, w.Body)
	}

	// Owner-routed power (reboot + force-reboot) forwards to host-2
	for _, action := range []string{"reboot", "force-reboot"} {
		body := map[string]string{"request_id": "pwr-" + action, "action": action}
		if w := callLocal(s, "POST", "/api/local/v1/cluster/vms/"+vmID+"/power", body, cookie, csrf, "https://core.test"); w.Code != 202 {
			t.Fatalf("member power %s = %d %s", action, w.Code, w.Body)
		}
		if w := callLocal(s, "POST", "/api/local/v1/cluster/vms/"+vmID+"/power", body, cookie, csrf, "https://core.test"); w.Code != 200 {
			t.Fatalf("member power replay %s = %d %s", action, w.Code, w.Body)
		}
	}

	// Owner-routed media eject forwards to host-2
	if w := callLocal(s, "POST", "/api/local/v1/cluster/vms/"+vmID+"/media", map[string]string{"request_id": "med-1", "action": "eject"}, cookie, csrf, "https://core.test"); w.Code != 202 {
		t.Fatalf("member media = %d %s", w.Code, w.Body)
	}

	// Owner-routed clone forwards to host-2
	if w := callLocal(s, "POST", "/api/local/v1/cluster/vms/"+vmID+"/clone", map[string]any{
		"operation_id": "cln-1",
		"new_vm_id":    "33333333-3333-4333-8333-333333333333",
		"new_vm_name":  "member-copy",
		"storage_id":   "sto-1",
	}, cookie, csrf, "https://core.test"); w.Code != 202 {
		t.Fatalf("member clone = %d %s", w.Code, w.Body)
	}

	// Owner-routed delete forwards to host-2
	if w := callLocal(s, "DELETE", "/api/local/v1/cluster/vms/"+vmID, map[string]any{"request_id": "del-m-1", "delete_disks": true, "snapshot_count": 0}, cookie, csrf, "https://core.test"); w.Code != 202 {
		t.Fatalf("member delete = %d %s", w.Code, w.Body)
	}

	mu.Lock()
	gotCount := len(memberSent)
	mu.Unlock()
	if gotCount != 5 {
		t.Fatalf("member received %d commands, want 5", gotCount)
	}

	// Backup-capacity: query param refused (400), missing VM (404), member VM forwarded over mTLS (200)
	if w := callLocal(s, "GET", "/api/local/v1/vms/"+vmID+"/backup-capacity?extra=1", nil, cookie, "", ""); w.Code != 400 {
		t.Fatalf("backup-capacity extra query = %d", w.Code)
	}
	if w := callLocal(s, "GET", "/api/local/v1/vms/missing/backup-capacity", nil, cookie, "", ""); w.Code != 404 {
		t.Fatalf("backup-capacity missing = %d", w.Code)
	}
	w = callLocal(s, "GET", "/api/local/v1/vms/"+vmID+"/backup-capacity", nil, cookie, "", "")
	var cap protocol.VMBackupCapacity
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cap) != nil || cap.Staging.AvailableBytes == nil || *cap.Staging.AvailableBytes != 40<<30 {
		t.Fatalf("member backup-capacity = %d %s", w.Code, w.Body)
	}
}

func TestVMsParityMemberUpdateReplayAfterRevisionBump(t *testing.T) {
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	master := clusterTestStore(t, cfg.AgentStateDir, "host-1", "cluster-1")
	memberDir := filepath.Join(t.TempDir(), "member-agent")
	if err := os.MkdirAll(filepath.Join(memberDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	member := clusterTestStore(t, memberDir, "host-2", "member-default")
	defer member.Close()

	csr, err := agent.ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := agent.CreateClusterJoinOffer(master, "https://master.example.test", "host-2", csr); err != nil {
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

	// Join an unaddressable member (host-3, PeerOrigin == "") BEFORE host-2 so it precedes
	// host-2 in membership.Members throughout replay verification.
	member3 := clusterTestStore(t, t.TempDir(), "host-3", "member-3-default")
	defer member3.Close()
	csr3, err := agent.ClusterJoinCSR(member3)
	if err != nil {
		t.Fatal(err)
	}
	ca3, offer3, err := agent.CreateClusterJoinOffer(master, masterSrv.URL, "host-3", csr3)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.JoinClusterPeer(context.Background(), member3, masterSrv.URL, ca3, offer3); err != nil {
		t.Fatal(err)
	}

	ca, offer, err := agent.CreateClusterJoinOffer(master, masterSrv.URL, "host-2", csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.JoinClusterPeer(context.Background(), member, masterSrv.URL, ca, offer); err != nil {
		t.Fatal(err)
	}

	// Serve the REAL agent.ClusterPeerHandler on member with direct test admission.
	t.Cleanup(agent.AllowDirectPeerCommandsForTests(memberDir))
	memberTLS, err := agent.ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	memberSrv := httptest.NewUnstartedServer(agent.ClusterPeerHandler(member))
	memberSrv.TLS = memberTLS
	memberSrv.StartTLS()
	defer memberSrv.Close()
	setMemberPeerOrigin(t, cfg.AgentStateDir, "host-2", memberSrv.URL)
	if err := master.Close(); err != nil {
		t.Fatal(err)
	}

	vmID := "33333333-3333-4333-8333-333333333333"
	spec := sampleVMSpec("cluster-1", "host-2", "member-vm")
	spec.ID = vmID
	spec.Revision = 1
	seedClusterVMsFile(t, cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-2", "state": "stopped", "spec": spec},
	})

	cookie, csrf := loginLocal(t, s)
	// When the master's Run loop is not active, a post-prune DELETE must return 503 (never a false 404).
	w := callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/99999999-9999-4999-8999-999999999999", map[string]any{
		"request_id":     "del-master-stopped",
		"delete_disks":   true,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("post-prune delete with master Run stopped = %d %s, want 503", w.Code, w.Body)
	}
	t.Cleanup(agent.AllowDirectPeerCommandsForTests(cfg.AgentStateDir))

	updated := spec
	updated.Name = "member-vm-renamed"
	reqBody := vmChangeRequest{RequestID: "edit-member-1", VMCreateSpec: updated}

	// First PUT admits revision 2 on member.
	w = callLocal(s, http.MethodPut, "/api/local/v1/cluster/vms/"+vmID, reqBody, cookie, csrf, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("first member edit = %d %s, want 202", w.Code, w.Body)
	}

	// Simulate member applying revision 2 and master observing the updated VM record.
	applied := updated
	applied.Revision = 2
	seedClusterVMsFile(t, cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-2", "state": "stopped", "spec": applied},
	})

	// Exact retry after revision bump must replay 200 (never 409).
	w = callLocal(s, http.MethodPut, "/api/local/v1/cluster/vms/"+vmID, reqBody, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("member edit exact retry after revision bump = %d %s, want 200", w.Code, w.Body)
	}

	// A later edit enabled nesting. Only a new request inherits it.
	applied.Revision++
	applied.CPU.Model, applied.CPU.Nested = "host-passthrough", new(true)
	seedClusterVMsFile(t, cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-2", "state": "stopped", "spec": applied},
	})
	w = callLocal(s, http.MethodPut, "/api/local/v1/cluster/vms/"+vmID, reqBody, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("retry after nesting changed = %d %s", w.Code, w.Body)
	}
	fresh := reqBody
	fresh.RequestID = "edit-member-2"
	w = callLocal(s, http.MethodPut, "/api/local/v1/cluster/vms/"+vmID, fresh, cookie, csrf, "https://core.test")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Nested virtualization needs") {
		t.Fatalf("new edit kept nesting on a different CPU = %d %s", w.Code, w.Body)
	}

	// Mutated retry with the same request_id must still return 409 Conflict.
	mutated := reqBody
	mutated.Name = "member-vm-different"
	w = callLocal(s, http.MethodPut, "/api/local/v1/cluster/vms/"+vmID, mutated, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("member edit mutated retry = %d %s, want 409", w.Code, w.Body)
	}

	// Member VM delete replay after master prunes cluster/vms.json must verify target VM ID,
	// delete_disks, and snapshot_count on the member journal (200 exact match, 409 conflict).
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/"+vmID, map[string]any{
		"request_id":     "del-member-1",
		"delete_disks":   true,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusAccepted {
		t.Fatalf("first member delete = %d %s, want 202", w.Code, w.Body)
	}
	// Prune the VM from master's cluster/vms.json to exercise the post-delete member journal lookup.
	seedClusterVMsFile(t, cfg.AgentStateDir, map[string]map[string]any{})

	// Exact retry returns 200.
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/"+vmID, map[string]any{
		"request_id":     "del-member-1",
		"delete_disks":   true,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("member delete exact replay after prune = %d %s, want 200", w.Code, w.Body)
	}
	// Changed delete_disks with same request_id must return 409 Conflict.
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/"+vmID, map[string]any{
		"request_id":     "del-member-1",
		"delete_disks":   false,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("member delete mutated delete_disks = %d %s, want 409", w.Code, w.Body)
	}
	// Changed snapshot_count with same request_id must return 409 Conflict.
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/"+vmID, map[string]any{
		"request_id":     "del-member-1",
		"delete_disks":   true,
		"snapshot_count": 1,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("member delete mutated snapshot_count = %d %s, want 409", w.Code, w.Body)
	}
	// Different VM ID reusing the same request_id must return 409 Conflict.
	otherVM := "44444444-4444-4444-8444-444444444444"
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/"+otherVM, map[string]any{
		"request_id":     "del-member-1",
		"delete_disks":   true,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("member delete different VM ID = %d %s, want 409", w.Code, w.Body)
	}

	// A fallback inventory with zero ObservedAt provides no fresh VM observation.
	seedClusterVMsFile(t, cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-2", "state": "running", "spec": applied},
	})
	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/vms", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("GET cluster/vms = %d %s", w.Code, w.Body)
	}
	var listed []clusterVMView
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil || len(listed) != 1 {
		t.Fatalf("listed VMs = %+v err=%v", listed, err)
	}
	if listed[0].Freshness == "fresh" || listed[0].State != "unknown" {
		t.Fatalf("member fallback without ObservedAt marked fresh: freshness=%q state=%q", listed[0].Freshness, listed[0].State)
	}
	// Also verify isFreshInventory rejects expired observations.
	staleInv := &protocol.Inventory{ObservedAt: time.Now().UTC().Add(-2 * localObservationFreshWindow)}
	if isFreshInventory(staleInv) {
		t.Fatal("expired inventory must not be treated as fresh")
	}
	if !isFreshInventory(&protocol.Inventory{ObservedAt: time.Now().UTC()}) {
		t.Fatal("current inventory must be treated as fresh")
	}

	// Post-prune delete retry when a joining/unaddressable member (host-3, PeerOrigin == "")
	// precedes the healthy member holding the receipt must return 200 OK (never 409),
	// and an unknown VM must return 503 Service Unavailable (never 409 or 404).
	seedClusterVMsFile(t, cfg.AgentStateDir, map[string]map[string]any{})
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/"+vmID, map[string]any{
		"request_id":     "del-member-1",
		"delete_disks":   true,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("post-prune delete replay with unaddressable peer first = %d %s, want 200", w.Code, w.Body)
	}
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/55555555-5555-4555-8555-555555555555", map[string]any{
		"request_id":     "del-unknown-1",
		"delete_disks":   true,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("post-prune delete unknown VM with unaddressable peer = %d %s, want 503", w.Code, w.Body)
	}

	// Older peer returning a route-level 404 without X-Nex-Replay-Checked: 1 must yield 503, not 404.
	legacyPeer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	legacyPeer.TLS = memberTLS
	legacyPeer.StartTLS()
	defer legacyPeer.Close()
	setMemberPeerOrigin(t, cfg.AgentStateDir, "host-2", legacyPeer.URL)
	setMemberPeerOrigin(t, cfg.AgentStateDir, "host-3", legacyPeer.URL)
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/"+vmID, map[string]any{
		"request_id":     "del-legacy-404",
		"delete_disks":   true,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("post-prune delete retry against legacy route-level 404 peer = %d %s, want 503", w.Code, w.Body)
	}

	// Post-prune delete retry when the member holding the receipt is unreachable must return
	// 503 Service Unavailable (retryable), never a false 404 Not Found.
	legacyPeer.Close()
	memberSrv.Close()
	w = callLocal(s, http.MethodDelete, "/api/local/v1/cluster/vms/"+vmID, map[string]any{
		"request_id":     "del-member-1",
		"delete_disks":   true,
		"snapshot_count": 0,
	}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("post-prune delete retry with unreachable member = %d %s, want 503", w.Code, w.Body)
	}
}

func TestVMEditCheckKeepsStoredDiskCacheForOlderClients(t *testing.T) {
	cur := sampleVMSpec("cluster-1", "host-1", "web-01")
	cur.ID = "11111111-1111-4111-8111-111111111111"
	cur.Revision = 1
	cur.Disks[0].Cache = "none"
	edit := cur
	edit.Disks = slices.Clone(cur.Disks)
	edit.Disks[0].Cache = "" // an older client does not send the field
	edit.Description = "web front end"
	spec, settled, stops, err := validateVMEditSpec(cur.ID, cur, vmChangeRequest{VMCreateSpec: edit})
	if err != nil || len(stops) != 0 {
		t.Fatalf("an edit without the cache field reads as a change: %v %v", stops, err)
	}
	if spec.Disks[0].Cache != "" || settled.Disks[0].Cache != "none" {
		t.Fatalf("the forwarded request was rewritten or settled cache was lost: spec=%+v settled=%+v", spec.Disks[0], settled.Disks[0])
	}
}

func TestVMsParityInvalidMemberEditSkipsPeerRPC(t *testing.T) {
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0o700); err != nil {
		t.Fatal(err)
	}
	master := clusterTestStore(t, cfg.AgentStateDir, "host-1", "cluster-1")
	if err := agent.EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	_, memberTLS := joinPeerMember(t, master, "host-2")
	var peerCalls atomic.Int32
	memberSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerCalls.Add(1)
		http.Error(w, "unexpected peer RPC", http.StatusInternalServerError)
	}))
	memberSrv.TLS = memberTLS
	memberSrv.StartTLS()
	defer memberSrv.Close()
	setMemberPeerOrigin(t, cfg.AgentStateDir, "host-2", memberSrv.URL)
	if err := master.Close(); err != nil {
		t.Fatal(err)
	}

	vmID := "22222222-2222-4222-8222-222222222222"
	base := sampleVMSpec("cluster-1", "host-2", "member-vm")
	base.ID = vmID
	base.Revision = 1
	seedClusterVMsFile(t, cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-2", "state": "stopped", "spec": base},
	})

	cookie, csrf := loginLocal(t, s)
	cases := []struct {
		name   string
		mutate func(*protocol.VMCreateSpec)
	}{
		{"id mismatch", func(v *protocol.VMCreateSpec) { v.ID = "44444444-4444-4444-8444-444444444444" }},
		{"host move", func(v *protocol.VMCreateSpec) { v.HostID = "host-1" }},
		{"start_after_create", func(v *protocol.VMCreateSpec) { v.StartAfterCreate = true }},
		{"nested without passthrough", func(v *protocol.VMCreateSpec) { v.CPU.Model = "host-model"; v.CPU.Nested = new(true) }},
		{"vcpu limit", func(v *protocol.VMCreateSpec) { v.CPU.Count = 65 }},
	}
	for i, tc := range cases {
		edit := base
		tc.mutate(&edit)
		req := vmChangeRequest{RequestID: "invalid-edit-" + string(rune('a'+i)), VMCreateSpec: edit}
		w := callLocal(s, http.MethodPut, "/api/local/v1/cluster/vms/"+vmID, req, cookie, csrf, "https://core.test")
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d %s, want 400", tc.name, w.Code, w.Body)
		}
	}
	if got := peerCalls.Load(); got != 0 {
		t.Fatalf("invalid member edits made %d peer RPCs, want 0", got)
	}
}
