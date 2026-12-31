// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// serveMasterPeer starts an mTLS peer server using master's cluster TLS config (defaulting to
// ClusterPeerHandler(master) when handler is nil) and, when member is non-nil, updates member's
// recorded MasterURL.
func serveMasterPeer(t *testing.T, master, member *Store, handler http.Handler) *httptest.Server {
	t.Helper()
	if handler == nil {
		handler = ClusterPeerHandler(master)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	if member != nil {
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(member)
		if err == nil {
			state.MasterURL = server.URL
			err = saveClusterPeer(member, state)
		}
		clusterPeerMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	return server
}

// Every capability the agent can advertise, on a host where every optional one applies, must fit
// in one report (a Controller refuses the whole report above the limit and the host goes stale)
// and include the expected VM zero-disk and applications overhaul capabilities.
func TestReportedCapabilities(t *testing.T) {
	var offered []string
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if json.NewDecoder(r.Body).Decode(&request) == nil {
			offered = request.Capabilities
		}
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := testStore(t)
	s.State = identity
	stopOps, err := startOperations(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopOps)
	resetISCSIInspectionProbe(t, func(context.Context) bool { return true })
	setAgentSeam(t, &sharedLVMAvailable, func() bool { return true })
	setAgentSeam(t, &multipathAvailable, func() bool { return true })
	setAgentSeam(t, &appHardwareAvailable, func() bool { return true })
	SetImageUpdater(&fakeUpdater{})
	t.Cleanup(func() { SetImageUpdater(nil) })

	if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	// Only the host's own runtime and tools are advertised, never a version.
	want := []string{
		protocol.OperationsCapability, protocol.ISCSIInspectCapability, protocol.ISCSIInitializeCapability,
		protocol.ISCSISharedLVMCapability, protocol.ISCSIMultipathCapability, protocol.AppHardwareCapability,
		protocol.ImageUpdateCapability,
	}
	if !slices.Equal(offered, want) {
		t.Fatalf("report capabilities = %v, want %v", offered, want)
	}
}

// A backup-now keeps the orders after its own for its snapshot step, so admission refuses it
// when those orders would wrap, and a kept span at the top never hands out a wrapped order.
func TestAdmissionOrderNeverWrapsThroughAnOrderSpan(t *testing.T) {
	backup := protocol.Command{OperationID: "run-top", Kind: protocol.BackupKindBackupNow}
	s := testStore(t)
	s.State.Journal["near-top"] = JournalEntry{Order: math.MaxUint64 - backupSnapshotStepOrders}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{backup}}); err == nil {
		t.Fatal("a backup-now took orders past the top of the admission order")
	}
	if _, ok := s.State.Journal[backup.OperationID]; ok {
		t.Fatal("the refused backup-now was journaled")
	}
	s = testStore(t)
	s.State.Journal["span-top"] = JournalEntry{Order: math.MaxUint64 - 1, OrderSpan: backupSnapshotStepOrders}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{queuedPower("after-span")}}); err == nil {
		t.Fatalf("an operation after a span at the top got order %d", s.State.Journal["after-span"].Order)
	}
}

// A probe that worked must say so. The Controller keeps the last report of any check a
// host stops sending, so a failure that is never replaced by a healthy report lingers,
// goes stale and comes back as unknown on the next failure.
func TestReportSendsProbeChecksHealthyOnSuccess(t *testing.T) {
	var checks []protocol.Check
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		checks = request.Inventory.Checks
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := testStore(t)
	s.State = identity
	s.State.ClusterID, s.State.ClusterName = "cluster-1", "Cluster"
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	// The bond-members probe needs the host's native lock, which a unit test lacks.
	for _, name := range []string{"private-transport", "guest-os-history"} {
		found := false
		for _, c := range checks {
			if c.Name == name {
				found = true
				if c.Status != "healthy" || c.Error != "" {
					t.Fatalf("%s check = %#v", name, c)
				}
			}
		}
		if !found {
			t.Fatalf("no %s check reported: %#v", name, checks)
		}
	}
}

// With an hour-long heartbeat, only the wake and the early turn after a new command can explain
// the reports that follow the first one.
func TestRunReportsWhenWokenAndAgainOnceACommandIsAdmitted(t *testing.T) {
	reports := make(chan protocol.ReportRequest, 16)
	wake := make(chan struct{}, 1)
	var served atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agent/report", func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		response := protocol.ReportResponse{Commands: []protocol.Command{}, AcknowledgedResults: []string{}}
		if served.Add(1) == 2 {
			response.Commands = []protocol.Command{{OperationID: "refresh-1", Kind: "refresh-inventory"}}
		}
		reports <- request
		json.NewEncoder(w).Encode(response)
	})
	mux.HandleFunc("GET /api/v1/agent/wake", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-wake:
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
			w.WriteHeader(http.StatusNoContent)
		}
	})
	_, identity := testManagedIdentity(t, mux)
	s := testStore(t)
	s.State = identity
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: time.Hour, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	defer func() {
		cancel()
		<-done
	}()
	next := func(what string) protocol.ReportRequest {
		t.Helper()
		select {
		case request := <-reports:
			return request
		case <-time.After(5 * time.Second):
			t.Fatalf("no report %s", what)
		}
		return protocol.ReportRequest{}
	}
	next("at startup")
	wake <- struct{}{}
	next("after the Controller answered the wake request")
	next("after the report admitted a new command")
}

// Every report carries the host's retained originals, with no acknowledgement from the Controller.
func TestReportAlwaysCarriesRetainedOriginals(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	reports := 0
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		if managed := request.Inventory.Managed; managed == nil || !slices.Equal(managed.RetainedOriginals, []string{vmID}) {
			t.Error("a report left out the retained originals")
		}
		reports++
		json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := testStore(t)
	s.State = identity
	s.State.ClusterID = "cluster-1"
	vm := *clusterVMTestSpec(vmID, s.State.HostID)
	vm.Revision = 1
	autostartVirsh(t, vmID) // Simulated libvirt inventory, not a real VM.
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := json.Marshal(map[string]any{
		"command":  protocol.Command{OperationID: "retain-original", Kind: "vm-update", VM: &vm},
		"result":   protocol.Result{OperationID: "retain-original", Status: "succeeded"},
		"stage":    "defined",
		"retained": []string{"/example/original.qcow2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "retain-original.json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
			t.Fatal(err)
		}
	}
	if reports != 2 {
		t.Fatalf("reports = %d", reports)
	}
}
