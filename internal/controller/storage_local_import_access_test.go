// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Importing existing local or ZFS data, scanning for it and importing its VMs need storage.manage
// in the storage's cluster: allowed with it, refused (403) without it, and not found (404) in a
// cluster the account cannot see.
func TestLocalAndZFSImportNeedStorageManageInTheirCluster(t *testing.T) {
	const uuid = "3f1c2b4a-8d7e-4f6a-9b5c-1e2d3c4b5a69"
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	cert := certificate(t, host.CertificatePEM)
	other := a.enroll(a.token(a.site(), ""), csr(t))
	otherCluster := a.clusterOf(other.HostID)
	local := protocol.StorageRegistration{ID: "repo-local", ClusterID: cluster, HostID: host.HostID, Name: "Data disk", Kind: protocol.StorageKindLocal, Generation: 1,
		Path: "/var/lib/nex/storage/repo-local", RecoveryManifest: &protocol.StorageRecoveryManifest{VMs: 1}}
	report := func(sequence uint64, results ...protocol.StorageDiscoveryResult) protocol.ReportResponse {
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, StorageDiscoveries: results,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Storage: []protocol.StorageRegistration{local}}}})
	}
	report(1)

	manager := scopedAccessClient(t, a, "storage-manager", false, accessEntry{Scope: accessScope{ClusterID: cluster}, Permissions: []string{"inventory.read", "storage.manage"}})
	viewer := scopedAccessClient(t, a, "storage-viewer", false, viewerAt(accessScope{ClusterID: cluster}))
	outsider := scopedAccessClient(t, a, "storage-outsider", false, accessEntry{Scope: accessScope{ClusterID: otherCluster}, Permissions: []string{"inventory.read", "storage.manage"}})

	imports := []storageRegisterRequest{
		{ClusterID: cluster, HostID: host.HostID, Name: "Tank", Kind: protocol.StorageKindZFS,
			Source: protocol.StorageSource{ZFS: &protocol.ZFSStorageSource{Pool: "tank"}},
			Import: &protocol.StorageImportRequest{Confirmation: "IMPORT tank", FormerHostPoweredOff: true}},
		{ClusterID: cluster, HostID: host.HostID, Name: "Data disk", Kind: protocol.StorageKindLocal,
			Import: &protocol.StorageImportRequest{Confirmation: "IMPORT " + uuid, FilesystemUUID: uuid}},
		{ClusterID: cluster, HostID: host.HostID, Name: "Data", Kind: protocol.StorageKindLocal, Path: "/srv/vms",
			Import: &protocol.StorageImportRequest{Confirmation: "IMPORT /srv/vms"}},
	}
	for i, req := range imports {
		req.RequestID = "refused-" + string(rune('a'+i))
		viewer.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusForbidden)
		req.RequestID = "outside-" + string(rune('a'+i))
		outsider.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusNotFound)
		req.RequestID = "allowed-" + string(rune('a'+i))
		manager.call(http.MethodPost, "/api/v1/storage", req, nil, http.StatusCreated)
	}
	if commands := report(2).Commands; len(commands) != len(imports) {
		t.Fatalf("only the permitted imports reach the host: %d commands", len(commands))
	}

	importVMs := storageImportVMsAPIRequest{RequestID: "import-local-vms", ClusterID: cluster}
	viewer.call(http.MethodPost, "/api/v1/storage/"+local.ID+"/import-vms", importVMs, nil, http.StatusForbidden)
	outsider.call(http.MethodPost, "/api/v1/storage/"+local.ID+"/import-vms", importVMs, nil, http.StatusNotFound)
	manager.call(http.MethodPost, "/api/v1/storage/"+local.ID+"/import-vms", importVMs, nil, http.StatusAccepted)

	for _, kind := range []string{protocol.StorageKindLocal, protocol.StorageKindZFS} {
		scan := protocol.StorageDiscoveryRequest{RequestID: "scan-" + kind, ClusterID: cluster, HostID: host.HostID, Kind: kind, Import: true}
		viewer.call(http.MethodPost, "/api/v1/storage/discover", scan, nil, http.StatusForbidden)
		outsider.call(http.MethodPost, "/api/v1/storage/discover", scan, nil, http.StatusNotFound)
		if dispatched := a.c.takeStorageDiscoveries(host.HostID); len(dispatched) != 0 {
			t.Fatalf("a refused scan reached the host: %+v", dispatched)
		}
		raw, _ := json.Marshal(scan)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		r := httptest.NewRequest(http.MethodPost, "https://nex.test/api/v1/storage/discover", bytes.NewReader(raw)).WithContext(ctx)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", manager.csrf)
		r.AddCookie(manager.cookie)
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { w := httptest.NewRecorder(); a.c.Handler().ServeHTTP(w, r); done <- w }()
		var dispatched []protocol.StorageDiscoveryRequest
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline) && len(dispatched) == 0; time.Sleep(time.Millisecond) {
			dispatched = a.c.takeStorageDiscoveries(host.HostID)
		}
		if len(dispatched) != 1 || !dispatched[0].Import || dispatched[0].Kind != kind {
			cancel()
			t.Fatalf("the permitted %s import scan did not reach the host: %+v", kind, dispatched)
		}
		report(3, protocol.StorageDiscoveryResult{RequestID: scan.RequestID, ClusterID: cluster, HostID: host.HostID, Status: "succeeded", ObservedAt: time.Now().UTC()})
		w := <-done
		cancel()
		if w.Code != http.StatusOK {
			t.Fatalf("permitted %s import scan: %d %s", kind, w.Code, w.Body.String())
		}
	}
}
