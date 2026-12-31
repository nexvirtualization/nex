// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// waitClusterRequest polls until the Controller queues one brokered cluster request for host.
func waitClusterRequest(t *testing.T, c *Controller, host string) protocol.ClusterRequest {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if requests := c.takeClusterRequests(host, protocol.ReportResponse{}); len(requests) > 0 {
			if len(requests) != 1 {
				t.Fatalf("expected 1 cluster request for %s, got %d: %+v", host, len(requests), requests)
			}
			return requests[0]
		}
	}
	t.Fatalf("no cluster request relayed to %s", host)
	return protocol.ClusterRequest{}
}

func TestStorageFilesAuthorizationAndRelay(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	caps := []string{}
	a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: caps})
	if _, err := a.c.db.Exec(`INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)`, "files-op", host.HostID, "storage-register", "files-registration", "succeeded", "", stamp(), stamp(), "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec(`INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)`, "files-repo", "storage-register", cluster, host.HostID, "Files", "files-registration", "{}", "{}", "files-op"); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/storage/files-repo/files"
	body := storageFilesAPIRequest{HostID: host.HostID, Action: "delete", Path: "nex/vms/web-11111111-1111-4111-8111-111111111111", Confirm: "nex/vms/web-11111111-1111-4111-8111-111111111111", Identity: "123:456"}
	body.DiscardWaitingVM = true
	cookie, csrf := a.cookie, a.csrf
	a.cookie = nil
	a.call(http.MethodPost, path, body, nil, http.StatusUnauthorized)
	a.cookie, a.csrf = cookie, ""
	a.call(http.MethodPost, path, body, nil, http.StatusForbidden)
	a.csrf = csrf
	bad := body
	bad.Confirm = "disk.raw"
	a.call(http.MethodPost, path, bad, nil, http.StatusBadRequest)
	bad = body
	bad.Path, bad.Confirm = "../disk.raw", "../disk.raw"
	a.call(http.MethodPost, path, bad, nil, http.StatusBadRequest)
	a.call(http.MethodPost, "/api/v1/storage/missing/files", body, nil, http.StatusNotFound)
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, "https://nex.test"+path, bytes.NewReader(raw))
	r.AddCookie(cookie)
	r.Header.Set("X-CSRF-Token", csrf)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { w := httptest.NewRecorder(); a.c.Handler().ServeHTTP(w, r); done <- w }()
	request := waitClusterRequest(t, a.c, host.HostID)
	if request.Action != "storage-files" || request.StorageFiles == nil || request.StorageFiles.Path != body.Path || request.StorageFiles.Confirm != body.Confirm || request.StorageFiles.Identity != body.Identity || !request.StorageFiles.DiscardWaitingVM {
		t.Fatal("delete was not relayed to selected Core")
	}
	if again := a.c.takeClusterRequests(host.HostID, protocol.ReportResponse{}); len(again) != 0 {
		t.Fatal("delete was dispatched more than once")
	}
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: cluster, HostID: host.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(), StorageFiles: &protocol.StorageFilesResult{}}
	a.c.completeClusterResults("another-host", []protocol.ClusterResult{result})
	select {
	case <-done:
		t.Fatal("accepted another host's result")
	default:
	}
	a.c.completeClusterResults(host.HostID, []protocol.ClusterResult{result})
	w := <-done
	if w.Code != http.StatusOK {
		t.Fatalf("relay response %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(clusterRequestDeadline("storage-files"), "unknown") || strings.Contains(clusterRequestDeadline("storage-files"), "retry") {
		t.Fatal("delete timeout must report an unknown outcome without suggesting a retry")
	}
}

func TestStorageVolumesRouting(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(host.HostID)
	caps := []string{protocol.ISCSISharedLVMCapability}
	sequence := uint64(0)
	report := func(caps []string) {
		sequence++
		a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: caps})
	}
	report(caps)
	if _, err := a.c.db.Exec(`INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)`, "vol-op", host.HostID, "storage-register", "vol-registration", "succeeded", "", stamp(), stamp(), "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.c.db.Exec(`INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)`, "vol-repo", "storage-register", cluster, host.HostID, "Volumes", "vol-registration", "{}", "{}", "vol-op"); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/storage/vol-repo/files"
	list := storageFilesAPIRequest{HostID: host.HostID, Action: "volumes"}
	cookie, csrf := a.cookie, a.csrf
	a.cookie = nil
	a.call(http.MethodPost, path, list, nil, http.StatusUnauthorized)
	a.cookie, a.csrf = cookie, ""
	a.call(http.MethodPost, path, list, nil, http.StatusForbidden)
	a.csrf = csrf
	a.call(http.MethodPost, path, storageFilesAPIRequest{HostID: host.HostID, Action: "delete-volume", Path: "vm-disk", Confirm: "other"}, nil, http.StatusBadRequest)

	if _, err := a.c.db.Exec(`UPDATE clusters SET master_host_id='someone-else' WHERE id=?`, cluster); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(callRaw(a, http.MethodPost, path, list).Body.String(), "iSCSI operations require the cluster master") {
		t.Fatal("a member must be refused with the master message")
	}
	if _, err := a.c.db.Exec(`UPDATE clusters SET master_host_id=? WHERE id=?`, host.HostID, cluster); err != nil {
		t.Fatal(err)
	}

	report(caps)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- callRaw(a, http.MethodPost, path, list) }()
	req := waitClusterRequest(t, a.c, host.HostID)
	if req.Action != "storage-files" || req.StorageFiles == nil || req.StorageFiles.Action != "volumes" {
		t.Fatal("volumes request was not relayed to the master")
	}
	result := protocol.ClusterResult{RequestID: req.RequestID, ClusterID: cluster, HostID: host.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(), StorageFiles: &protocol.StorageFilesResult{Volumes: []protocol.StorageVolume{{Name: "vm-disk"}}}}
	a.c.completeClusterResults(host.HostID, []protocol.ClusterResult{result})
	w := <-done
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "vm-disk") {
		t.Fatalf("relay response %d: %s", w.Code, w.Body.String())
	}

	remove := storageFilesAPIRequest{HostID: host.HostID, Action: "delete-volume", Path: "old_data", Confirm: "old_data"}
	answer := func(reply func(protocol.ClusterRequest) *protocol.ClusterResult) *httptest.ResponseRecorder {
		t.Helper()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- callRaw(a, http.MethodPost, path, remove) }()
		req := waitClusterRequest(t, a.c, host.HostID)
		if req.StorageFiles == nil || req.StorageFiles.Action != "delete-volume" || req.StorageFiles.Path != "old_data" {
			t.Fatalf("delete was not relayed: %+v", req)
		}
		if result := reply(req); result != nil {
			a.c.completeClusterResults(host.HostID, []protocol.ClusterResult{*result})
		}
		return <-done
	}
	task := func(request string) (status, failure string) {
		t.Helper()
		if err := a.c.db.QueryRow("SELECT status,error FROM operations WHERE kind='storage-volume-delete' AND request_id=? AND actor='root'", request).Scan(&status, &failure); err != nil {
			t.Fatalf("no task for %s: %v", request, err)
		}
		return status, failure
	}
	var relayed string
	reply := func(status, failure string, files *protocol.StorageFilesResult) func(protocol.ClusterRequest) *protocol.ClusterResult {
		return func(q protocol.ClusterRequest) *protocol.ClusterResult {
			relayed = q.RequestID
			return &protocol.ClusterResult{RequestID: q.RequestID, ClusterID: cluster, HostID: host.HostID, Status: status, Error: failure, ObservedAt: time.Now().UTC(), StorageFiles: files}
		}
	}

	w = answer(reply("succeeded", "", &protocol.StorageFilesResult{Status: "succeeded"}))
	var deleted struct {
		Status      string `json:"status"`
		OperationID string `json:"operation_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &deleted); err != nil || w.Code != http.StatusOK || deleted.Status != "succeeded" || deleted.OperationID == "" {
		t.Fatalf("delete response %d: %s", w.Code, w.Body.String())
	}
	if status, _ := task(relayed); status != "succeeded" {
		t.Fatalf("delete task %s", status)
	}
	var detail string
	if err := a.c.db.QueryRow("SELECT detail FROM audit WHERE action='storage.volume.delete' AND resource_id='vol-repo' ORDER BY rowid DESC LIMIT 1").Scan(&detail); err != nil || detail != "volume old_data deleted" {
		t.Fatalf("audit %q %v", detail, err)
	}

	// A retry of a volume already gone succeeds.
	if w = answer(reply("succeeded", "", &protocol.StorageFilesResult{Status: "absent"})); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"absent"`) {
		t.Fatalf("absent response %d: %s", w.Code, w.Body.String())
	}

	// Core's refusal is the answer and a failed task, never a deletion.
	w = answer(reply("failed", "cannot delete old_data: owned by VM web", nil))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "owned by VM web") {
		t.Fatalf("refusal response %d: %s", w.Code, w.Body.String())
	}
	if status, failure := task(relayed); status != "failed" || failure != "volume old_data: cannot delete old_data: owned by VM web" {
		t.Fatalf("refusal task %s %q", status, failure)
	}

	// No answer leaves the outcome unknown, which the task says.
	previous := clusterJoinWait
	clusterJoinWait = 300 * time.Millisecond
	t.Cleanup(func() { clusterJoinWait = previous })
	w = answer(func(q protocol.ClusterRequest) *protocol.ClusterResult { relayed = q.RequestID; return nil })
	if w.Code != http.StatusGatewayTimeout {
		t.Fatalf("timeout response %d: %s", w.Code, w.Body.String())
	}
	if status, failure := task(relayed); status != "needs_attention" || !strings.Contains(failure, "unknown") {
		t.Fatalf("timeout task %s %q", status, failure)
	}
}
