// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func snapshotIngressChannel(t *testing.T, s *Service) <-chan agent.SnapshotRequest {
	t.Helper()
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err != nil {
		handoffAgents.Unlock()
		t.Fatal(err)
	}
	a.hostID, a.started, a.done = "host-0001", true, make(chan struct{})
	a.snapshotRequests = make(chan agent.SnapshotRequest)
	requests := a.snapshotRequests
	handoffAgents.Unlock()
	t.Cleanup(func() {
		handoffAgents.Lock()
		a.started = false
		handoffAgents.Unlock()
	})
	return requests
}

func TestClusterSnapshotRoutesRequireSessionAndCSRF(t *testing.T) {
	s, _ := testService(t)
	if w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/vms/vm-12345/snapshots", nil, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated catalog = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/vm-12345/snapshots/snapshot-001/revert", map[string]string{"operation_id": "revert-001"}, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated revert = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/vm-12345/snapshots/snapshot-001/delete", map[string]string{"operation_id": "delete-001"}, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated delete = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPatch, "/api/local/v1/cluster/vms/vm-12345/snapshots/snapshot-001", map[string]string{"name": "renamed"}, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated metadata = %d", w.Code)
	}
	cookie, csrf := loginLocal(t, s)
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/vm-12345/snapshots", map[string]string{"operation_id": "snapshot-001", "name": "before-upgrade"}, cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF token = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/vm-12345/snapshots/snapshot-001/revert", map[string]string{"operation_id": "revert-001"}, cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("revert missing CSRF token = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/vm-12345/snapshots/snapshot-001/delete", map[string]string{"operation_id": "delete-001"}, cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("delete missing CSRF token = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPatch, "/api/local/v1/cluster/vms/vm-12345/snapshots/snapshot-001", map[string]string{"name": "renamed"}, cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("metadata missing CSRF token = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/vm-12345/snapshots", map[string]string{"operation_id": "snapshot-001", "name": "before-upgrade"}, cookie, csrf, "https://evil.test"); w.Code != http.StatusForbidden {
		t.Fatalf("cross-origin create = %d", w.Code)
	}
}

func TestClusterSnapshotRoutesRejectInvalidIDsAndUnknownInput(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	if w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/vms/bad/snapshots", nil, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid VM ID = %d", w.Code)
	}
	if w := callLocal(s, http.MethodGet, "/api/local/v1/cluster/vms/vm-12345/snapshot-operations/bad$id", nil, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid operation ID = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/vm-12345/snapshots", map[string]string{"operation_id": "snapshot-001", "name": "before-upgrade", "host_id": "caller-selected"}, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("caller supplied ownership input = %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/vm-12345/snapshots", map[string]string{"operation_id": "bad/id", "name": "before-upgrade"}, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid operation ID = %d", w.Code)
	}
	base := "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-001/revert"
	for _, body := range []map[string]string{
		{"operation_id": "bad/id"},
		{"operation_id": "revert-001", "host_id": "caller-selected"},
	} {
		if w := callLocal(s, http.MethodPost, base, body, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
			t.Fatalf("invalid revert input %v = %d %s", body, w.Code, w.Body)
		}
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/bad$id/revert", map[string]string{"operation_id": "revert-001"}, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid target snapshot ID = %d", w.Code)
	}
	deleteBase := "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-001/delete"
	for _, body := range []map[string]string{
		{"operation_id": "bad/id"},
		{"operation_id": "delete-001", "host_id": "caller-selected"},
	} {
		if w := callLocal(s, http.MethodPost, deleteBase, body, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
			t.Fatalf("invalid delete input %v = %d %s", body, w.Code, w.Body)
		}
	}
}

func TestClusterSnapshotRevertUsesDistinctOperationAndTargetIDs(t *testing.T) {
	s, _ := testService(t)
	requests := snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	done := make(chan struct{})
	go func() {
		defer close(done)
		request := <-requests
		if request.VMID != "11111111-1111-4111-8111-111111111111" || request.Command == nil ||
			request.Command.Kind != "snapshot-revert" || request.Command.OperationID != "revert-001" ||
			request.Command.Snapshot == nil || request.Command.Snapshot.SnapshotID != "snapshot-001" || request.Command.Snapshot.Target != nil {
			t.Errorf("revert request = %#v", request)
		}
		request.Reply <- agent.SnapshotResponse{Result: &protocol.Result{OperationID: "revert-001", Status: "pending"}}
	}()
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-001/revert", map[string]string{"operation_id": "revert-001"}, cookie, csrf, "https://core.test")
	<-done
	if w.Code != http.StatusAccepted {
		t.Fatalf("revert = %d %s", w.Code, w.Body)
	}
}

// The operator chooses nothing about the capture and may omit the name: the owner Core decides
// both, so the request carries no mode, and a client still sending one is refused.
func TestClusterSnapshotCreateCarriesNoModeAndAllowsAnOmittedName(t *testing.T) {
	s, _ := testService(t)
	requests := snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	const path = "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots"
	done := make(chan struct{})
	go func() {
		defer close(done)
		request := <-requests
		if request.Command == nil || request.Command.Kind != "snapshot-create" || request.Command.OperationID != "snapshot-001" ||
			request.Command.Snapshot == nil || request.Command.Snapshot.Name != "" || request.Command.Snapshot.Description != "" {
			t.Errorf("create request = %#v", request)
		}
		request.Reply <- agent.SnapshotResponse{Result: &protocol.Result{OperationID: "snapshot-001", Status: "pending"}}
	}()
	if w := callLocal(s, http.MethodPost, path, map[string]string{"operation_id": "snapshot-001"}, cookie, csrf, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("create without a name = %d %s", w.Code, w.Body)
	}
	<-done
	for name, body := range map[string]map[string]string{
		"mode":        {"operation_id": "snapshot-002", "mode": "crash"},
		"named mode":  {"operation_id": "snapshot-002", "name": "before-upgrade", "mode": "quiesced"},
		"padded name": {"operation_id": "snapshot-002", "name": " padded"},
		"long name":   {"operation_id": "snapshot-002", "name": strings.Repeat("x", 65)},
		"long note":   {"operation_id": "snapshot-002", "description": strings.Repeat("x", 513)},
	} {
		if w := callLocal(s, http.MethodPost, path, body, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body)
		}
	}
}

func TestClusterSnapshotDeleteUsesDistinctOperationAndTargetIDs(t *testing.T) {
	s, _ := testService(t)
	requests := snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	done := make(chan struct{})
	go func() {
		defer close(done)
		request := <-requests
		if request.VMID != "11111111-1111-4111-8111-111111111111" || request.Command == nil ||
			request.Command.Kind != "snapshot-delete" || request.Command.OperationID != "delete-001" ||
			request.Command.Snapshot == nil || request.Command.Snapshot.SnapshotID != "snapshot-001" || request.Command.Snapshot.Target != nil {
			t.Errorf("delete request = %#v", request)
		}
		request.Reply <- agent.SnapshotResponse{Result: &protocol.Result{OperationID: "delete-001", Status: "pending"}}
	}()
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-001/delete", map[string]string{"operation_id": "delete-001"}, cookie, csrf, "https://core.test")
	<-done
	if w.Code != http.StatusAccepted {
		t.Fatalf("delete = %d %s", w.Code, w.Body)
	}
}

func TestClusterSnapshotCreateRequiresEnrollment(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots", map[string]string{"operation_id": "snapshot-001", "name": "before-upgrade"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("un-enrolled Core create = %d %s", w.Code, w.Body)
	}
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-001/revert", map[string]string{"operation_id": "revert-001"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("un-enrolled Core revert = %d %s", w.Code, w.Body)
	}
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-001/delete", map[string]string{"operation_id": "delete-001"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("un-enrolled Core delete = %d %s", w.Code, w.Body)
	}
}

func TestClusterSnapshotRoutesUseScopedRunRequests(t *testing.T) {
	s, _ := testService(t)
	requests := snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	go func() {
		for range 3 {
			request := <-requests
			if request.VMID != "11111111-1111-4111-8111-111111111111" {
				t.Errorf("request VM scope = %q", request.VMID)
			}
			switch {
			case request.Command != nil:
				if request.Command.Kind != "snapshot-create" || request.Command.OperationID != "snapshot-001" || request.Command.Snapshot == nil || request.Command.Snapshot.Name != "before-upgrade" || request.Command.VM != nil {
					t.Errorf("create request = %#v", request.Command)
				}
			case request.OperationID != "":
				if request.OperationID != "snapshot-001" {
					t.Errorf("operation scope = %q", request.OperationID)
				}
			default:
				if request.Command != nil {
					t.Errorf("catalog request carried a command: %#v", request.Command)
				}
			}
			response := agent.SnapshotResponse{Result: &protocol.Result{OperationID: "snapshot-001", Status: "pending"}}
			if request.Command == nil && request.OperationID == "" {
				response.Result = nil
			}
			request.Reply <- response
		}
	}()
	base := "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111"
	if w := callLocal(s, http.MethodPost, base+"/snapshots", map[string]string{"operation_id": "snapshot-001", "name": "before-upgrade"}, cookie, csrf, "https://core.test"); w.Code != http.StatusAccepted {
		t.Fatalf("create = %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodGet, base+"/snapshot-operations/snapshot-001", nil, cookie, csrf, "https://core.test"); w.Code != http.StatusOK {
		t.Fatalf("operation lookup = %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodGet, base+"/snapshots", nil, cookie, csrf, "https://core.test"); w.Code != http.StatusOK || w.Body.String() != "[]\n" {
		t.Fatalf("empty catalog = %d %s", w.Code, w.Body)
	}
}

func TestClusterSnapshotRoutesMapConflictsAndBoundDisconnectedReplies(t *testing.T) {
	s, _ := testService(t)
	requests := snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	go func() {
		for _, err := range []error{agent.ErrSnapshotConflict, agent.ErrSnapshotNotFound, agent.ErrSnapshotTargetNotFound} {
			request := <-requests
			request.Reply <- agent.SnapshotResponse{Err: err}
		}
	}()
	w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots", map[string]string{"operation_id": "snapshot-001", "name": "before-upgrade"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("conflict = %d %s", w.Code, w.Body)
	}
	w = callLocal(s, http.MethodGet, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshot-operations/snapshot-001", nil, cookie, csrf, "https://core.test")
	if w.Code != http.StatusNotFound {
		t.Fatalf("scoped missing operation = %d %s", w.Code, w.Body)
	}
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-missing/revert", map[string]string{"operation_id": "revert-001"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing revert target = %d %s", w.Code, w.Body)
	}
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-001/revert", map[string]string{"operation_id": "snapshot-001"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("operation_id equal to snapshot_id = %d %s", w.Code, w.Body)
	}
	w = callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/11111111-1111-4111-8111-111111111111/snapshots/snapshot-001/delete", map[string]string{"operation_id": "snapshot-001"}, cookie, csrf, "https://core.test")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("delete operation_id equal to snapshot_id = %d %s", w.Code, w.Body)
	}

	ctx, cancel := context.WithCancel(context.Background())
	requestDone := make(chan agent.SnapshotRequest, 1)
	go func() {
		requestDone <- <-requests
	}()
	done := make(chan error, 1)
	go func() {
		_, err := s.requestSnapshot(ctx, agent.SnapshotRequest{VMID: "11111111-1111-4111-8111-111111111111"})
		done <- err
	}()
	request := <-requestDone
	cancel()
	if err := <-done; err != context.Canceled {
		t.Fatalf("disconnected request = %v", err)
	}
	select {
	case request.Reply <- agent.SnapshotResponse{}:
	default:
		t.Fatal("Run reply channel would block after the caller disconnected")
	}
}

const (
	cloneTestVM    = "11111111-1111-4111-8111-111111111111"
	cloneTestNewVM = "22222222-2222-4222-8222-222222222222"
	cloneTestPath  = "/api/local/v1/cluster/vms/" + cloneTestVM + "/snapshots/snapshot-001/clone"
)

func cloneBody() map[string]string {
	return map[string]string{"operation_id": "clone-001", "new_vm_id": cloneTestNewVM, "new_vm_name": " Copy of guest ", "storage_id": "storage-1"}
}

func TestClusterSnapshotCloneCarriesTheNewVMAndTheDistinctPointID(t *testing.T) {
	s, _ := testService(t)
	requests := snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	done := make(chan struct{})
	go func() {
		defer close(done)
		request := <-requests
		if request.VMID != cloneTestVM || request.Command == nil || request.Command.Kind != "snapshot-clone" || request.Command.OperationID != "clone-001" ||
			request.Command.Snapshot == nil || request.Command.Snapshot.SnapshotID != "snapshot-001" || request.Command.Snapshot.Target != nil ||
			request.Command.Snapshot.Name != "" || request.Command.Snapshot.Clone == nil ||
			!reflect.DeepEqual(*request.Command.Snapshot.Clone, protocol.SnapshotCloneRequest{NewVMID: cloneTestNewVM, NewVMName: "Copy of guest", StorageID: "storage-1"}) {
			t.Errorf("clone request = %#v", request)
		}
		request.Reply <- agent.SnapshotResponse{Result: &protocol.Result{OperationID: "clone-001", Status: "pending"}}
	}()
	w := callLocal(s, http.MethodPost, cloneTestPath, cloneBody(), cookie, csrf, "https://core.test")
	<-done
	if w.Code != http.StatusAccepted {
		t.Fatalf("clone = %d %s", w.Code, w.Body)
	}
}

// A clone of a VM's current state goes to the Core that owns the VM, as a clone of a snapshot
// does: it needs no cluster master, so it works on a member too.
func TestClusterVMCloneOfTheCurrentStateGoesToTheVMsOwnCore(t *testing.T) {
	s, _ := testService(t)
	requests := snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	path := "/api/local/v1/cluster/vms/" + cloneTestVM + "/clone"
	for _, body := range []map[string]any{
		{"operation_id": "c-1", "new_vm_id": "not-a-uuid", "new_vm_name": "copy", "storage_id": "sto-1"},
		{"operation_id": "c-1", "new_vm_id": cloneTestVM, "new_vm_name": "copy", "storage_id": "sto-1"},
		{"operation_id": "clone-" + cloneTestNewVM, "new_vm_id": cloneTestNewVM, "new_vm_name": "copy", "storage_id": "sto-1"},
	} {
		if w := callLocal(s, http.MethodPost, path, body, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
			t.Fatalf("clone %v = %d %s", body, w.Code, w.Body)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		request := <-requests
		want := protocol.SnapshotCloneRequest{NewVMID: cloneTestNewVM, NewVMName: "copy", StorageID: "sto-1", NetworkIDs: []string{"net-2"}, FromCurrent: true}
		if request.VMID != cloneTestVM || request.Command == nil || request.Command.Kind != "snapshot-clone" || request.Command.OperationID != "clone-op-1" ||
			request.Command.Snapshot == nil || request.Command.Snapshot.SnapshotID != "clone-"+cloneTestNewVM || request.Command.Snapshot.Clone == nil ||
			!reflect.DeepEqual(*request.Command.Snapshot.Clone, want) {
			t.Errorf("clone request = %#v", request)
		}
		request.Reply <- agent.SnapshotResponse{Result: &protocol.Result{OperationID: "clone-op-1", Status: "pending"}}
	}()
	w := callLocal(s, http.MethodPost, path, map[string]any{"operation_id": "clone-op-1", "new_vm_id": cloneTestNewVM, "new_vm_name": "copy",
		"storage_id": "sto-1", "network_ids": []string{"net-2"}}, cookie, csrf, "https://core.test")
	<-done
	if w.Code != http.StatusAccepted {
		t.Fatalf("clone = %d %s", w.Code, w.Body)
	}
}

func TestClusterSnapshotCloneRefusesBadInputAndNeedsAuthCSRFAndEnrollment(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	with := func(key, value string) map[string]string {
		body := cloneBody()
		if value == "" {
			delete(body, key)
		} else {
			body[key] = value
		}
		return body
	}
	for name, body := range map[string]map[string]string{
		"unknown field":      {"operation_id": "clone-001", "new_vm_id": cloneTestNewVM, "new_vm_name": "copy", "storage_id": "storage-1", "mode": "crash"},
		"no operation":       with("operation_id", ""),
		"operation is point": with("operation_id", "snapshot-001"),
		"no new VM id":       with("new_vm_id", ""),
		"not a UUID":         with("new_vm_id", "not-a-uuid"),
		"upper-case UUID":    with("new_vm_id", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"),
		"same VM":            with("new_vm_id", cloneTestVM),
		"no name":            with("new_vm_name", ""),
		"blank name":         with("new_vm_name", "   "),
		"slash in name":      with("new_vm_name", "a/b"),
		"no storage":         with("storage_id", ""),
		"long storage":       with("storage_id", strings.Repeat("s", 129)),
	} {
		if w := callLocal(s, http.MethodPost, cloneTestPath, body, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body)
		}
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/"+cloneTestVM+"/snapshots/bad%20id/clone", cloneBody(), cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid snapshot id = %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodPost, cloneTestPath, cloneBody(), "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session = %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodPost, cloneTestPath, cloneBody(), cookie, "wrong", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF token = %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodPost, cloneTestPath, cloneBody(), cookie, csrf, "https://core.test"); w.Code != http.StatusConflict {
		t.Fatalf("un-enrolled Core clone = %d %s", w.Code, w.Body)
	}
}

func localSnapshotPolicy() map[string]any {
	return map[string]any{
		"id": "pol-snap1", "name": "Nightly", "enabled": true, "time_zone": "UTC",
		"rule": map[string]any{"frequency": "daily", "hour": 2}, "vm_ids": []string{"vm-1"}, "keep": 7, "revision": 1,
	}
}

func TestSnapshotPolicyRoutesRequireSessionAndCSRF(t *testing.T) {
	s, _ := testService(t)
	base := "/api/local/v1/cluster/snapshot-policies"
	if w := callLocal(s, http.MethodGet, base, nil, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list = %d", w.Code)
	}
	cookie, _ := loginLocal(t, s)
	for _, path := range []string{base, base + "/pol-snap1/pause", base + "/pol-snap1/delete"} {
		if w := callLocal(s, http.MethodPost, path, map[string]any{"operation_id": "snap-op-1"}, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without session = %d", path, w.Code)
		}
		if w := callLocal(s, http.MethodPost, path, map[string]any{"operation_id": "snap-op-1"}, cookie, "", "https://core.test"); w.Code != http.StatusForbidden {
			t.Fatalf("%s without csrf = %d", path, w.Code)
		}
	}
}

func TestSnapshotPolicyRoutesRefuseInvalidInput(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	go func() {
		for request := range requests {
			t.Errorf("invalid request reached Core: %+v", request.Command)
			request.Reply <- agent.BackupResponse{}
		}
	}()
	cookie, csrf := loginLocal(t, s)
	base := "/api/local/v1/cluster/snapshot-policies"
	badKeep := localSnapshotPolicy()
	badKeep["keep"] = 32
	badZone := localSnapshotPolicy()
	badZone["time_zone"] = "Mars/Base"
	noRevision := localSnapshotPolicy()
	delete(noRevision, "revision")
	for name, tc := range map[string]struct {
		path string
		body map[string]any
	}{
		"keep 32":        {base, map[string]any{"operation_id": "snap-op-1", "policy": badKeep}},
		"bad zone":       {base, map[string]any{"operation_id": "snap-op-1", "policy": badZone}},
		"no revision":    {base, map[string]any{"operation_id": "snap-op-1", "policy": noRevision}},
		"no operation":   {base, map[string]any{"policy": localSnapshotPolicy()}},
		"unknown field":  {base, map[string]any{"operation_id": "snap-op-1", "policy": localSnapshotPolicy(), "extra": 1}},
		"pause no op":    {base + "/pol-snap1/pause", map[string]any{"paused": true}},
		"delete no name": {base + "/pol-snap1/delete", map[string]any{"operation_id": "snap-op-1"}},
		"delete unknown": {base + "/pol-snap1/delete", map[string]any{"operation_id": "snap-op-1", "confirmation": "Nightly", "extra": 1}},
		"delete bad id":  {base + "/bad%20id/delete", map[string]any{"operation_id": "snap-op-1", "confirmation": "Nightly"}},
		"pause unknown":  {base + "/pol-snap1/pause", map[string]any{"operation_id": "snap-op-1", "paused": true, "extra": 1}},
	} {
		if w := callLocal(s, http.MethodPost, tc.path, tc.body, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body.String())
		}
	}
}

func TestSnapshotPolicyRoutesPassCommandsToCore(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	base := "/api/local/v1/cluster/snapshot-policies"

	seen := make(chan agent.BackupRequest, 1)
	answer := func(response agent.BackupResponse) {
		go func() {
			request := <-requests
			seen <- request
			request.Reply <- response
		}()
	}

	answer(agent.BackupResponse{SnapshotPolicies: []protocol.SnapshotPolicy{{ID: "pol-snap1", Name: "Nightly", Revision: 2}}})
	w := callLocal(s, http.MethodGet, base, nil, cookie, csrf, "https://core.test")
	if request := <-seen; request.List != "snapshot-policies" || w.Code != http.StatusOK {
		t.Fatalf("list: %d %s %+v", w.Code, w.Body.String(), request)
	}
	var listed []protocol.SnapshotPolicy
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil || len(listed) != 1 || listed[0].Revision != 2 {
		t.Fatalf("listed %s %v", w.Body.String(), err)
	}

	stored := protocol.SnapshotPolicy{ID: "pol-snap1", ClusterID: "cluster-from-enrollment", Name: "Nightly", Revision: 2}
	answer(agent.BackupResponse{SnapshotPolicy: &stored})
	w = callLocal(s, http.MethodPost, base, map[string]any{"operation_id": "snap-op-1", "policy": localSnapshotPolicy()}, cookie, csrf, "https://core.test")
	request := <-seen
	if w.Code != http.StatusOK || request.Command == nil || request.Command.Kind != "snapshot-policy-upsert" || request.Command.OperationID != "snap-op-1" ||
		request.Command.SnapshotPolicy == nil || request.Command.SnapshotPolicy.ID != "pol-snap1" || request.Command.SnapshotPolicy.Keep != 7 {
		t.Fatalf("upsert: %d %s %+v", w.Code, w.Body.String(), request.Command)
	}
	var got protocol.SnapshotPolicy
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.ClusterID != "cluster-from-enrollment" {
		t.Fatalf("upsert body %s %v", w.Body.String(), err)
	}

	answer(agent.BackupResponse{SnapshotPolicy: &stored})
	w = callLocal(s, http.MethodPost, base+"/pol-snap1/pause", map[string]any{"operation_id": "snap-op-2", "paused": true}, cookie, csrf, "https://core.test")
	request = <-seen
	if w.Code != http.StatusOK || request.Command.Kind != "snapshot-policy-pause" || request.Command.SnapshotPolicy == nil ||
		request.Command.SnapshotPolicy.ID != "pol-snap1" || !request.Command.SnapshotPolicy.Paused {
		t.Fatalf("pause: %d %s %+v", w.Code, w.Body.String(), request.Command)
	}

	answer(agent.BackupResponse{Result: &protocol.Result{OperationID: "snap-op-3", Status: "succeeded"}})
	w = callLocal(s, http.MethodPost, base+"/pol-snap1/delete", map[string]any{"operation_id": "snap-op-3", "confirmation": "Nightly"}, cookie, csrf, "https://core.test")
	request = <-seen
	if w.Code != http.StatusOK || request.Command.Kind != "snapshot-policy-delete" || request.Command.DeleteSnapPolicy == nil ||
		request.Command.DeleteSnapPolicy.PolicyID != "pol-snap1" || request.Command.DeleteSnapPolicy.Confirmation != "Nightly" {
		t.Fatalf("delete: %d %s %+v", w.Code, w.Body.String(), request.Command)
	}
}

func TestSnapshotPolicyRoutesMapCoreRefusals(t *testing.T) {
	s, _ := testService(t)
	requests := backupIngressChannel(t, s)
	var next agent.BackupResponse
	go func() {
		for request := range requests {
			request.Reply <- next
		}
	}()
	cookie, csrf := loginLocal(t, s)
	base := "/api/local/v1/cluster/snapshot-policies"
	for name, tc := range map[string]struct {
		response agent.BackupResponse
		want     int
	}{
		"not found":   {agent.BackupResponse{Err: agent.ErrSnapshotPolicyNotFound}, http.StatusNotFound},
		"conflict":    {agent.BackupResponse{Err: agent.ErrBackupConflict}, http.StatusConflict},
		"invalid":     {agent.BackupResponse{Err: agent.ErrBackupInvalid}, http.StatusBadRequest},
		"unavailable": {agent.BackupResponse{Err: agent.ErrBackupUnavailable}, http.StatusServiceUnavailable},
		"failed":      {agent.BackupResponse{Result: &protocol.Result{OperationID: "snap-op-1", Status: "failed", Error: "shared LVM capacity"}}, http.StatusOK},
		"empty":       {agent.BackupResponse{}, http.StatusServiceUnavailable},
	} {
		next = tc.response
		for _, route := range []struct {
			method, path string
			body         map[string]any
		}{
			{http.MethodGet, base, nil},
			{http.MethodPost, base, map[string]any{"operation_id": "snap-op-1", "policy": localSnapshotPolicy()}},
			{http.MethodPost, base + "/pol-snap1/pause", map[string]any{"operation_id": "snap-op-1", "paused": true}},
			{http.MethodPost, base + "/pol-snap1/delete", map[string]any{"operation_id": "snap-op-1", "confirmation": "Nightly"}},
		} {
			want := tc.want
			if route.method == http.MethodGet && (name == "failed" || name == "empty") {
				want = http.StatusOK // a list ignores Result and an empty reply is an empty list
			}
			w := callLocal(s, route.method, route.path, route.body, cookie, csrf, "https://core.test")
			if w.Code != want {
				t.Fatalf("%s %s %s = %d %s, want %d", name, route.method, route.path, w.Code, w.Body.String(), want)
			}
			if name == "failed" && route.method == http.MethodPost {
				var result protocol.Result
				if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Status != "failed" || result.Error != "shared LVM capacity" {
					t.Fatalf("failed result not relayed: %s", w.Body.String())
				}
			}
		}
	}
}

const (
	settleTestVM   = "11111111-1111-4111-8111-111111111111"
	settleTestPath = "/api/local/v1/cluster/vms/" + settleTestVM + "/snapshot-recovery/settle"
)

func settleBody() map[string]string {
	return map[string]string{"operation_id": "settle-001", "outcome": protocol.SnapshotSettlePivoted}
}

func fakeSettle(t *testing.T, fn func(ctx context.Context, store *agent.Store, requestID string, req protocol.ClusterVMSnapshotSettleRequest) (string, error)) {
	t.Helper()
	previous := settleClusterVMSnapshotAgent
	settleClusterVMSnapshotAgent = fn
	t.Cleanup(func() { settleClusterVMSnapshotAgent = previous })
}

func TestClusterSnapshotSettleRelaysTheRequestAndReplies(t *testing.T) {
	s, _ := testService(t)
	snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	calls := 0
	fakeSettle(t, func(_ context.Context, _ *agent.Store, requestID string, req protocol.ClusterVMSnapshotSettleRequest) (string, error) {
		calls++
		if requestID != "settle-001" || req != (protocol.ClusterVMSnapshotSettleRequest{VMID: settleTestVM, Outcome: protocol.SnapshotSettleNotPivoted}) {
			t.Errorf("relayed %q %#v", requestID, req)
		}
		return "delete-op-1", nil
	})
	body := settleBody()
	body["outcome"] = protocol.SnapshotSettleNotPivoted
	w := callLocal(s, http.MethodPost, settleTestPath, body, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK || calls != 1 {
		t.Fatalf("settle = %d %s calls=%d", w.Code, w.Body, calls)
	}
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"vm_id": settleTestVM, "operation_id": "settle-001", "outcome": protocol.SnapshotSettleNotPivoted, "snapshot_operation_id": "delete-op-1"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("body = %v", got)
	}
}

func TestClusterSnapshotSettleMapsAgentErrors(t *testing.T) {
	s, _ := testService(t)
	snapshotIngressChannel(t, s)
	cookie, csrf := loginLocal(t, s)
	for name, tc := range map[string]struct {
		err  error
		code int
	}{
		"invalid":  {fmt.Errorf("x: %w", agent.ErrSnapshotInvalid), http.StatusBadRequest},
		"conflict": {fmt.Errorf("x: %w", agent.ErrSnapshotConflict), http.StatusConflict},
		"notfound": {fmt.Errorf("x: %w", agent.ErrSnapshotNotFound), http.StatusNotFound},
		"other":    {errors.New("boom"), http.StatusServiceUnavailable},
	} {
		fakeSettle(t, func(context.Context, *agent.Store, string, protocol.ClusterVMSnapshotSettleRequest) (string, error) {
			return "", tc.err
		})
		if w := callLocal(s, http.MethodPost, settleTestPath, settleBody(), cookie, csrf, "https://core.test"); w.Code != tc.code {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body)
		}
	}
}

func TestClusterSnapshotSettleRefusesBadInputAndNeedsAuthCSRFAndEnrollment(t *testing.T) {
	s, _ := testService(t)
	cookie, csrf := loginLocal(t, s)
	fakeSettle(t, func(context.Context, *agent.Store, string, protocol.ClusterVMSnapshotSettleRequest) (string, error) {
		t.Error("agent called for refused input")
		return "", nil
	})
	for name, body := range map[string]map[string]string{
		"unknown field":    {"operation_id": "settle-001", "outcome": "pivoted", "host_id": "x"},
		"no operation":     {"outcome": "pivoted"},
		"bad operation":    {"operation_id": "bad/id", "outcome": "pivoted"},
		"no outcome":       {"operation_id": "settle-001"},
		"unknown outcome":  {"operation_id": "settle-001", "outcome": "maybe"},
		"upper-case value": {"operation_id": "settle-001", "outcome": "Pivoted"},
	} {
		if w := callLocal(s, http.MethodPost, settleTestPath, body, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s", name, w.Code, w.Body)
		}
	}
	if w := callLocal(s, http.MethodPost, "/api/local/v1/cluster/vms/bad%20id/snapshot-recovery/settle", settleBody(), cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("bad VM id = %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodPost, settleTestPath, settleBody(), "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session = %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodPost, settleTestPath, settleBody(), cookie, "wrong", "https://core.test"); w.Code != http.StatusForbidden {
		t.Fatalf("wrong CSRF = %d %s", w.Code, w.Body)
	}
	if w := callLocal(s, http.MethodPost, settleTestPath, settleBody(), cookie, csrf, "https://core.test"); w.Code != http.StatusConflict {
		t.Fatalf("un-enrolled Core = %d %s", w.Code, w.Body)
	}
}
