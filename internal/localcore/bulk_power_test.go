// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestBulkPowerEligibility(t *testing.T) {
	for _, tt := range []struct {
		vm     consoleVM
		action string
		want   bool
	}{
		{consoleVM{VM: vmhost.VM{State: "shut off"}, ClusterManaged: true}, "start", true},
		{consoleVM{VM: vmhost.VM{State: "running"}, ClusterManaged: true}, "shutdown", true},
		{consoleVM{VM: vmhost.VM{State: "paused"}, ClusterManaged: true}, "shutdown", false},
		{consoleVM{VM: vmhost.VM{State: "unknown"}, ClusterManaged: true}, "start", false},
		{consoleVM{VM: vmhost.VM{State: "running", Managed: true}}, "shutdown", false},
		{consoleVM{VM: vmhost.VM{State: "running"}}, "shutdown", false},
	} {
		if got := bulkEligible(tt.vm, tt.action); got != tt.want {
			t.Fatalf("%+v %s: %v", tt.vm, tt.action, got)
		}
	}
}

func TestBulkPowerAuthorizationValidationAndReplay(t *testing.T) {
	fakeVirsh(t, "running")
	s, _ := testService(t)
	path := "/api/local/v1/vms/power-all"
	body := bulkPowerRequest{RequestID: "bulk-test-1", Action: "shutdown", VMIDs: []string{"11111111-1111-4111-8111-111111111111"}}
	if w := callLocal(s, http.MethodPost, path, body, "", "", "https://core.test"); w.Code != 401 {
		t.Fatalf("unauthenticated: %d", w.Code)
	}
	cookie, csrf := loginLocal(t, s)
	if w := callLocal(s, http.MethodPost, path, body, cookie, "", "https://core.test"); w.Code != 403 {
		t.Fatalf("no CSRF: %d", w.Code)
	}
	if w := callLocal(s, http.MethodPost, path, body, cookie, csrf, "https://evil.test"); w.Code != 403 {
		t.Fatalf("wrong origin: %d", w.Code)
	}
	if w := callRootSocket(s, http.MethodPost, path, body); w.Code != 409 {
		t.Fatalf("unmanaged VM accepted: %d %s", w.Code, w.Body)
	}
	bad := body
	bad.Action = "force-stop"
	if w := callRootSocket(s, http.MethodPost, path, bad); w.Code != 400 {
		t.Fatalf("force-stop accepted: %d", w.Code)
	}
	bad = body
	bad.VMIDs = append(bad.VMIDs, bad.VMIDs[0])
	if w := callRootSocket(s, http.MethodPost, path, bad); w.Code != 400 {
		t.Fatalf("duplicate accepted: %d", w.Code)
	}

	s.mu.Lock()
	s.bulk[body.RequestID] = bulkPower{RequestID: body.RequestID, Action: body.Action, Status: "completed", Items: []bulkPowerItem{{ID: body.VMIDs[0], Name: "guest", Status: "skipped", Error: "state changed"}}}
	s.mu.Unlock()
	if w := callRootSocket(s, http.MethodPost, path, body); w.Code != 200 {
		t.Fatalf("replay: %d %s", w.Code, w.Body)
	}
	bad = body
	bad.Action = "start"
	if w := callRootSocket(s, http.MethodPost, path, bad); w.Code != 409 {
		t.Fatalf("changed replay: %d", w.Code)
	}
	w := callRootSocket(s, http.MethodGet, path+"/"+body.RequestID+"/status", nil)
	var got bulkPower
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Items) != 1 || got.Items[0].Error != "state changed" {
		t.Fatalf("result: %d %s", w.Code, w.Body)
	}
}

func TestBulkPowerResumesPendingAndSkipsChangedTarget(t *testing.T) {
	fakeVirsh(t, "running")
	s, _ := testService(t)
	op := bulkPower{RequestID: "bulk-test-2", Action: "shutdown", Status: "running", Items: []bulkPowerItem{{ID: "11111111-1111-4111-8111-111111111111", Name: "guest", Appliance: true, Status: "pending"}}}
	s.mu.Lock()
	s.bulk[op.RequestID] = op
	if err := savePrivate(s.bulkPath(), s.bulk); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()
	// Reload the on-disk record as Open does, then resume without a console request.
	if err := s.openBulkPower(); err != nil {
		t.Fatal(err)
	}
	s.resumeBulkPower()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		result := s.bulk[op.RequestID]
		s.mu.Unlock()
		if result.Status == "completed" {
			if result.Items[0].Status != "skipped" {
				t.Fatalf("result: %+v", result)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("resumed operation did not finish")
}

func TestBulkPowerResumesIssuingAfterTargetStateChanges(t *testing.T) {
	fakeVirsh(t, "running")
	lab := newClusterCommandLab(t, "host-1")
	s := lab.s
	id := "bulk-restart-1"
	vmID := "11111111-1111-4111-8111-111111111111"
	seedBulkManagedVM(t, s, vmID)
	op := bulkPower{RequestID: id, Action: "start", Status: "running", ClusterID: "cluster-1", HostID: "host-1",
		Items: []bulkPowerItem{{ID: vmID, OperationID: bulkItemID(id, vmID), Status: "issuing"}}}
	s.mu.Lock()
	s.bulk[id] = op
	if err := savePrivate(s.bulkPath(), s.bulk); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()
	s.resumeBulkPower()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		result := s.bulk[id]
		s.mu.Unlock()
		if result.Status == "completed" {
			if result.Items[0].Status != "skipped" || len(lab.sent) != 0 {
				t.Fatalf("result = %+v; commands = %+v", result, lab.sent)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("resumed operation did not skip the changed target")
}

func TestBulkPowerAcceptedAndReplayed(t *testing.T) {
	fakeVirsh(t, "running")
	lab := newClusterCommandLab(t, "host-1")
	vmID := "11111111-1111-4111-8111-111111111111"
	seedBulkManagedVM(t, lab.s, vmID)
	req := bulkPowerRequest{RequestID: "bulk-accept-1", Action: "shutdown", VMIDs: []string{vmID}}
	url := "/api/local/v1/vms/power-all"
	w := callRootSocket(lab.s, http.MethodPost, url, req)
	if w.Code != http.StatusAccepted {
		t.Fatalf("new request: %d %s", w.Code, w.Body)
	}
	w = callRootSocket(lab.s, http.MethodPost, url, req)
	if w.Code != http.StatusOK {
		t.Fatalf("replay: %d %s", w.Code, w.Body)
	}
	w = callRootSocket(lab.s, http.MethodGet, url, nil)
	var ops []bulkPower
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &ops) != nil || len(ops) != 1 || len(ops[0].Items) != 1 || ops[0].Items[0].OperationID != bulkItemID(req.RequestID, vmID) {
		t.Fatalf("history: %d %s", w.Code, w.Body)
	}
}

func seedBulkManagedVM(t *testing.T, s *Service, vmID string) {
	t.Helper()
	vm := protocol.VMCreateSpec{ID: vmID, ClusterID: "cluster-1", HostID: "host-1", Name: "guest", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 2, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 2048},
		Disks: []protocol.VMDisk{{StorageID: "s", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 2}},
		NICs:  []protocol.VMNIC{{NetworkID: "n", Model: "virtio"}},
		Boot:  protocol.VMBoot{Firmware: "uefi", MediaBootOrder: 1}, MediaID: "m"}
	cmd := protocol.Command{OperationID: "create-test-1", Kind: "vm-create", VM: &vm}
	record := struct {
		Command protocol.Command `json:"command"`
		Result  protocol.Result  `json:"result"`
	}{cmd, protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}}
	path := filepath.Join(s.cfg.AgentStateDir, vmhost.JournalDir, cmd.OperationID+".json")
	if err := savePrivate(path, record); err != nil {
		t.Fatal(err)
	}
}

func TestBulkPowerReconcilesAcceptedCommandAfterLostReply(t *testing.T) {
	fakeVirsh(t, "running")
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	store := clusterTestStore(t, cfg.AgentStateDir, "host-1", "cluster-1")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 2)
	startMockHandoffAgent(t, cfg.AgentStateDir, nil, func(a *runningAgent, stop <-chan struct{}) {
		known := false
		for {
			select {
			case req := <-a.clusterCommands:
				if req.Command != nil {
					known = true
					accepted <- struct{}{}
					// The agent persisted the command, but the submission reply was lost.
					continue
				}
				if !known {
					req.Reply <- agent.ClusterCommandResponse{Err: agent.ErrClusterCommandNotFound}
				} else {
					req.Reply <- agent.ClusterCommandResponse{Operation: agent.ClusterOperation{OperationID: req.OperationID, Kind: "vm-power", Status: "succeeded"}}
				}
			case <-stop:
				return
			}
		}
	})
	vmID := "11111111-1111-4111-8111-111111111111"
	seedBulkManagedVM(t, s, vmID)
	id := "bulk-lost-reply"
	item := bulkPowerItem{ID: vmID, Name: "guest", OperationID: bulkItemID(id, vmID), Status: "issuing"}
	op := bulkPower{RequestID: id, Action: "shutdown", Status: "running", ClusterID: "cluster-1", HostID: "host-1", Items: []bulkPowerItem{item}}
	s.mu.Lock()
	s.bulk[id] = op
	s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	resolved := make(chan bool, 1)
	go func() { resolved <- s.resolveBulkItem(ctx, op, 0, item) }()
	select {
	case <-accepted:
		cancel()
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("command was not submitted")
	}
	if !<-resolved {
		t.Fatal("lost reply did not remain reconcilable")
	}
	s.resumeBulkPower()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		result := s.bulk[id]
		s.mu.Unlock()
		if result.Status == "completed" {
			if result.Items[0].Status != "succeeded" {
				t.Fatalf("result = %+v", result)
			}
			select {
			case <-accepted:
				t.Fatal("command was submitted twice")
			default:
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("accepted command was not reconciled")
}

// A shutdown whose guest takes a while is needs_attention ("waiting") in Core's journal. The bulk
// item follows it to the real outcome instead of stopping at the first needs_attention.
func TestBulkShutdownFollowsTaskToFinalOutcome(t *testing.T) {
	fakeVirsh(t, "running")
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	store := clusterTestStore(t, cfg.AgentStateDir, "host-1", "cluster-1")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	stopsLater, neverStops := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	id, staleID := "bulk-slow-guests", "bulk-stuck-guest"
	polls := 0
	startMockHandoffAgent(t, cfg.AgentStateDir, nil, func(a *runningAgent, stop <-chan struct{}) {
		for {
			select {
			case req := <-a.clusterCommands:
				op := agent.ClusterOperation{OperationID: req.OperationID, Kind: "vm-power", Status: "needs_attention", Error: "Waiting for the guest to shut down: the request was sent."}
				// Past two minutes Core words a guest it still watches as "did not shut down".
				op.Error = "The guest did not shut down within 2m0s: it is not responding to the shutdown request (ACPI). Use Force stop to power it off now."
				if req.OperationID == bulkItemID(id, stopsLater) {
					if polls++; polls > 1 {
						op.Status, op.Error = "succeeded", ""
					}
				}
				req.Reply <- agent.ClusterCommandResponse{Operation: op}
			case <-stop:
				return
			}
		}
	})
	seedBulkManagedVM(t, s, stopsLater)
	seedBulkManagedVM(t, s, neverStops)
	// A guest that stops after the two-minute message is followed to success. A run that has
	// followed a guest for longer than bulkShutdownFollow gives up and leaves it needing attention.
	s.mu.Lock()
	s.bulk[id] = bulkPower{RequestID: id, Action: "shutdown", Status: "running", CreatedAt: time.Now(), ClusterID: "cluster-1", HostID: "host-1", Items: []bulkPowerItem{
		{ID: stopsLater, Name: "slow", OperationID: bulkItemID(id, stopsLater), Status: "submitted"},
	}}
	s.bulk[staleID] = bulkPower{RequestID: staleID, Action: "shutdown", Status: "running", CreatedAt: time.Now().Add(-bulkShutdownFollow - time.Minute), ClusterID: "cluster-1", HostID: "host-1", Items: []bulkPowerItem{
		{ID: neverStops, Name: "stuck", OperationID: bulkItemID(staleID, neverStops), Status: "submitted"},
	}}
	s.mu.Unlock()
	s.resumeBulkPower()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		result, stale := s.bulk[id], s.bulk[staleID]
		s.mu.Unlock()
		if result.Status == "completed" && stale.Status == "completed" {
			if result.Items[0].Status != "succeeded" || stale.Items[0].Status != "needs_attention" || !strings.Contains(stale.Items[0].Error, "did not shut down") {
				t.Fatalf("result = %+v, stale = %+v", result.Items, stale.Items)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("bulk shutdown did not follow the task to its outcome")
}

func TestBulkPowerHistoryNewestFirst(t *testing.T) {
	s, _ := testService(t)
	now := time.Now().UTC()
	s.mu.Lock()
	s.bulk["older"] = bulkPower{RequestID: "older", CreatedAt: now.Add(-time.Minute), Items: []bulkPowerItem{}}
	s.bulk["newer"] = bulkPower{RequestID: "newer", CreatedAt: now, Items: []bulkPowerItem{}}
	s.mu.Unlock()
	w := callRootSocket(s, http.MethodGet, "/api/local/v1/vms/power-all", nil)
	var got []bulkPower
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got) != 2 || got[0].RequestID != "newer" || got[1].RequestID != "older" {
		t.Fatalf("history: %d %s", w.Code, w.Body)
	}
}

func TestBulkPowerPersistenceFailureKeepsPreviousProgress(t *testing.T) {
	s, cfg := testService(t)
	id := "bulk-error-1"
	s.mu.Lock()
	s.bulk[id] = bulkPower{RequestID: id, Status: "running", Items: []bulkPowerItem{{ID: "guest", Status: "issuing"}}}
	s.mu.Unlock()
	s.cfg.DataDir = filepath.Join(cfg.DataDir, "missing")
	if s.setBulkItem(id, 0, "succeeded", "") {
		t.Fatal("persistence failure reported success")
	}
	s.cfg.DataDir = cfg.DataDir
	s.mu.Lock()
	status, message := s.bulk[id].Items[0].Status, s.bulkErrors[id]
	s.mu.Unlock()
	if status != "issuing" || message == "" {
		t.Fatalf("status=%q error=%q", status, message)
	}
	w := callRootSocket(s, http.MethodGet, "/api/local/v1/vms/power-all/"+id+"/status", nil)
	var got bulkPower
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Status != "needs_attention" || got.Error == "" {
		t.Fatalf("error result: %d %s", w.Code, w.Body)
	}
}
