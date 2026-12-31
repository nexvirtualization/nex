// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func sampleCrossSiteSource(clusterID, hostID, vmID string) *protocol.CrossSiteSourceAnswer {
	spec := sampleVMSpec(clusterID, hostID, "cross-vm")
	spec.ID = vmID
	return &protocol.CrossSiteSourceAnswer{
		ClusterID:  clusterID,
		HostID:     hostID,
		VM:         spec,
		Running:    false,
		TotalBytes: 1024,
		SpecSHA256: strings.Repeat("a", 64),
		Disks: []protocol.CrossSiteSourceDisk{
			{Name: "root", SizeGiB: 20, StorageID: "sto-src", StorageName: "src-local", Bytes: 1024},
		},
		NICs: []protocol.CrossSiteSourceNIC{
			{NetworkID: "net-src", NetworkName: "br0", MAC: "52:54:00:00:00:01", Model: "virtio"},
		},
		Files: []protocol.CrossSiteFile{
			{Index: 0, Kind: "disk", Disk: 0, Layer: 0, Bytes: 1024, Format: "qcow2"},
		},
	}
}

func sampleCrossSiteAccept(t *testing.T, dstCluster, dstHost string, expiresAt time.Time) *protocol.CrossSiteAccept {
	t.Helper()
	ep := protocol.CrossSiteEndpoint{
		Origin:    "https://dest.example.test:8443",
		PinSHA256: strings.Repeat("b", 64),
		Token:     "secret-transfer-token-0123456789abcdef",
	}
	return &protocol.CrossSiteAccept{
		TransferID:           "xfer-0001",
		DestinationClusterID: dstCluster,
		DestinationHostID:    dstHost,
		Control:              ep,
		Receiver:             ep,
		SpecSHA256:           strings.Repeat("a", 64),
		ExpiresAt:            expiresAt.UTC(),
		StorageMap:           map[string]string{"sto-src": "sto-dst"},
		NetworkMap:           map[string]string{"net-src": "net-dst"},
		Files: []protocol.CrossSiteFileTarget{
			{Index: 0, Target: "/var/lib/nex/images/root.qcow2", Size: 1024, Format: "qcow2"},
		},
	}
}

func TestCrossSiteParityMasterGuard(t *testing.T) {
	// Non-master member -> 409 on all cross-site routes
	ms, mcookie, mcsrf := makeMemberLab(t)
	if w := callLocal(ms, "GET", "/api/local/v1/cluster/cross-site", nil, "", "", ""); w.Code != 401 {
		t.Fatalf("unauth cross-site = %d", w.Code)
	}
	if w := callLocal(ms, "POST", "/api/local/v1/cluster/vms/vm-1/cross-site/preflight", map[string]any{"destination_host_id": "dst-1"}, mcookie, "", "https://core.test"); w.Code != 403 {
		t.Fatalf("missing csrf cross-site = %d", w.Code)
	}
	src := sampleCrossSiteSource("cluster-other", "host-other", "11111111-1111-4111-8111-111111111111")
	acc := sampleCrossSiteAccept(t, "cluster-other", "host-other", time.Now().Add(time.Hour))
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/local/v1/cluster/cross-site", nil},
		{"POST", "/api/local/v1/cluster/vms/vm-1/cross-site/preflight", map[string]any{"destination_host_id": "host-other"}},
		{"POST", "/api/local/v1/cluster/vms/vm-1/cross-site/migrate", map[string]any{"request_id": "req-1", "destination_host_id": "host-other", "accept": acc}},
		{"POST", "/api/local/v1/cluster/vms/vm-1/cross-site/cancel", map[string]any{"request_id": "req-2", "source_cluster_id": "cluster-1", "operation_id": "op-1"}},
		{"POST", "/api/local/v1/cluster/vms/vm-1/cross-site/remove-source-copy", map[string]any{"request_id": "req-3", "source_cluster_id": "cluster-1", "operation_id": "op-1"}},
		{"POST", "/api/local/v1/cluster/cross-site/destination/preflight", map[string]any{"destination_host_id": "host-2", "source": src}},
		{"POST", "/api/local/v1/cluster/cross-site/destination/reserve", map[string]any{"request_id": "req-4", "destination_host_id": "host-2", "source": src}},
	} {
		w := callLocal(ms, tc.method, tc.path, tc.body, mcookie, mcsrf, "https://core.test")
		if w.Code != 409 {
			t.Errorf("member %s %s = %d %s, want 409", tc.method, tc.path, w.Code, w.Body)
		}
	}
}

func TestCrossSiteParityListPreflightAndReserve(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1")
	vmID := "11111111-1111-4111-8111-111111111111"
	spec := sampleVMSpec("cluster-1", "host-1", "cs-vm")
	spec.ID = vmID
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{
		vmID: {"cluster_id": "cluster-1", "vm_id": vmID, "host_id": "host-1", "state": "stopped", "spec": spec},
	})

	// GET /cluster/cross-site -> empty non-null moves slice
	w := lab.call("GET", "/api/local/v1/cluster/cross-site", nil, 200)
	var list struct {
		ClusterID string                        `json:"cluster_id"`
		Moves     []protocol.ClusterVMCrossSite `json:"moves"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || list.ClusterID != "cluster-1" || list.Moves == nil {
		t.Fatalf("cross-site list = %d %s (%v)", w.Code, w.Body, err)
	}

	// Source preflight validation, missing VM (404), same-cluster host (409)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/preflight", map[string]any{"destination_host_id": ""}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/missing/cross-site/preflight", map[string]any{"destination_host_id": "host-remote"}, 404)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/preflight", map[string]any{"destination_host_id": "host-1"}, 409)

	// Destination preflight validation: request_id forbidden (400), unknown host (404), same cluster (409)
	src := sampleCrossSiteSource("cluster-remote", "host-remote", vmID)
	lab.call("POST", "/api/local/v1/cluster/cross-site/destination/preflight", map[string]any{
		"request_id": "must-not-be-set", "destination_host_id": "host-1", "source": src,
	}, 400)
	lab.call("POST", "/api/local/v1/cluster/cross-site/destination/preflight", map[string]any{
		"destination_host_id": "host-99", "source": src,
	}, 404)
	sameClusterSrc := sampleCrossSiteSource("cluster-1", "host-remote", vmID)
	lab.call("POST", "/api/local/v1/cluster/cross-site/destination/preflight", map[string]any{
		"destination_host_id": "host-1", "source": sameClusterSrc,
	}, 409)

	// Valid destination preflight returns 200 with {"destination": {...}}
	w = lab.call("POST", "/api/local/v1/cluster/cross-site/destination/preflight", map[string]any{
		"destination_host_id": "host-1", "source": src,
	}, 200)
	var destResp struct {
		Destination *protocol.CrossSitePlan `json:"destination"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &destResp); err != nil || destResp.Destination == nil || destResp.Destination.ClusterID != "cluster-1" {
		t.Fatalf("destination preflight = %d %s (%v)", w.Code, w.Body, err)
	}

	// Destination reserve validation: request_id required (400), unknown host (404), same cluster (409), source blockers (409)
	lab.call("POST", "/api/local/v1/cluster/cross-site/destination/reserve", map[string]any{
		"destination_host_id": "host-1", "source": src,
	}, 400)
	lab.call("POST", "/api/local/v1/cluster/cross-site/destination/reserve", map[string]any{
		"request_id": "res-1", "destination_host_id": "host-99", "source": src,
	}, 404)
	lab.call("POST", "/api/local/v1/cluster/cross-site/destination/reserve", map[string]any{
		"request_id": "res-1", "destination_host_id": "host-1", "source": sameClusterSrc,
	}, 409)
	blockedSrc := sampleCrossSiteSource("cluster-remote", "host-remote", vmID)
	blockedSrc.Blockers = []string{"source VM has physical device"}
	lab.call("POST", "/api/local/v1/cluster/cross-site/destination/reserve", map[string]any{
		"request_id": "res-1", "destination_host_id": "host-1", "source": blockedSrc,
	}, 409)
}

func TestCrossSiteParityMigrateCancelAndCleanup(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1")
	vmID := "11111111-1111-4111-8111-111111111111"
	spec := sampleVMSpec("cluster-1", "host-1", "cs-vm")
	spec.ID = vmID
	seedClusterVMsFile(t, lab.s.cfg.AgentStateDir, map[string]map[string]any{
		vmID: {
			"cluster_id": "cluster-1",
			"vm_id":      vmID,
			"host_id":    "host-1",
			"state":      "stopped",
			"spec":       spec,
		},
	})
	outDir := filepath.Join(lab.s.cfg.AgentStateDir, "cluster/cross-site-out")
	if err := os.MkdirAll(outDir, 0700); err != nil {
		t.Fatal(err)
	}
	rawJob, err := json.Marshal(map[string]any{
		"vm_id":         vmID,
		"name":          "cs-vm",
		"operation_id":  "cs-op-1",
		"owner_host_id": "host-1",
		"stage":         protocol.CrossSiteStageCopying,
		"accept": map[string]any{
			"transfer_id":            "xfer-0001",
			"destination_cluster_id": "cluster-dst",
			"destination_host_id":    "host-dst",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, vmID+".json"), rawJob, 0600); err != nil {
		t.Fatal(err)
	}

	w := lab.call("GET", "/api/local/v1/cluster/cross-site", nil, 200)
	var list struct {
		ClusterID string                        `json:"cluster_id"`
		Moves     []protocol.ClusterVMCrossSite `json:"moves"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list.Moves) != 1 || list.Moves[0].OperationID != "cs-op-1" || list.Moves[0].Direction != "outgoing" {
		t.Fatalf("cross-site list with active move = %d %s (%v)", w.Code, w.Body, err)
	}

	// Migrate validation, expired/same-cluster 409, missing VM 404, valid 202 + replay 200 + conflict 409
	validAcc := sampleCrossSiteAccept(t, "cluster-dst", "host-dst", time.Now().Add(time.Hour))
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/migrate", map[string]any{
		"request_id": "csm-1", "destination_host_id": "host-other", "accept": validAcc,
	}, 400)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/migrate", map[string]any{
		"request_id": "csm-1", "destination_host_id": "host-dst",
		"storage_map": map[string]string{"sto-src": "sto-wrong"}, "accept": validAcc,
	}, 400)
	sameAcc := sampleCrossSiteAccept(t, "cluster-1", "host-dst", time.Now().Add(time.Hour))
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/migrate", map[string]any{
		"request_id": "csm-1", "destination_host_id": "host-dst", "accept": sameAcc,
	}, 409)
	expiredAcc := sampleCrossSiteAccept(t, "cluster-dst", "host-dst", time.Now().Add(-time.Minute))
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/migrate", map[string]any{
		"request_id": "csm-1", "destination_host_id": "host-dst", "accept": expiredAcc,
	}, 409)
	lab.call("POST", "/api/local/v1/cluster/vms/missing/cross-site/migrate", map[string]any{
		"request_id": "csm-1", "destination_host_id": "host-dst", "accept": validAcc,
	}, 404)

	migBody := map[string]any{
		"request_id":          "csm-1",
		"destination_host_id": "host-dst",
		"storage_map":         map[string]string{"sto-src": "sto-dst"},
		"network_map":         map[string]string{"net-src": "net-dst"},
		"accept":              validAcc,
	}
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/migrate", migBody, 202)
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/migrate", migBody, 200)
	otherAcc := sampleCrossSiteAccept(t, "cluster-dst", "host-dst-2", time.Now().Add(time.Hour))
	lab.call("POST", "/api/local/v1/cluster/vms/"+vmID+"/cross-site/migrate", map[string]any{
		"request_id": "csm-1", "destination_host_id": "host-dst-2", "accept": otherAcc,
	}, 409)

	// Cancel & remove-source-copy
	for _, tc := range []struct {
		suffix, reqID, wantKind, wantAction string
	}{
		{"cancel", "csc-1", protocol.CrossSiteKindCancel, protocol.CrossSiteActionCancel},
		{"remove-source-copy", "csr-1", protocol.CrossSiteKindCleanup, protocol.CrossSiteActionCleanup},
	} {
		path := "/api/local/v1/cluster/vms/" + vmID + "/cross-site/" + tc.suffix
		lab.call("POST", path, map[string]any{"request_id": "", "source_cluster_id": "cluster-1", "operation_id": "cs-op-1"}, 400)
		lab.call("POST", path, map[string]any{"request_id": tc.reqID, "source_cluster_id": "cluster-other", "operation_id": "cs-op-1"}, 409)
		lab.call("POST", path, map[string]any{"request_id": tc.reqID, "source_cluster_id": "cluster-1", "operation_id": "cs-op-missing"}, 409)
		body := map[string]any{"request_id": tc.reqID, "source_cluster_id": "cluster-1", "operation_id": "cs-op-1"}
		lab.call("POST", path, body, 202)
		lab.call("POST", path, body, 200)
		last := lab.sent[len(lab.sent)-1]
		if last.Kind != tc.wantKind || last.Cluster == nil || last.Cluster.Action != tc.wantAction || last.Cluster.CrossSite.OperationID != "cs-op-1" {
			t.Fatalf("%s command = %+v", tc.suffix, last)
		}
	}
}
