// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestReportedMediaCutsAnOversizedLibrary(t *testing.T) {
	managed := &protocol.ManagedState{Media: []protocol.Media{{ID: "iso", Name: "a.iso"}}, MediaScannedStorages: []string{"stor"}}
	if current := reportedMedia(managed); current != managed {
		t.Fatal("a library that fits was changed")
	}
	// A library larger than one report may carry is cut short and prunes nothing.
	managed.Media = make([]protocol.Media, maxReportedMedia+1)
	if got := reportedMedia(managed); len(got.Media) != maxReportedMedia || len(got.MediaScannedStorages) != 0 {
		t.Fatalf("an oversized library reported %d ISOs and scanned %v", len(got.Media), got.MediaScannedStorages)
	}
}

func TestReportRedeemsCredentialOfferBeforeCommandAdmission(t *testing.T) {
	offer := protocol.StorageCredentialOffer{Handle: "offer-1", RequestID: "credential-1", RegistrationRequestID: "register-1", ClusterID: "cluster-1", HostID: "host-1", ExpiresAt: time.Now().Add(time.Minute).UTC()}
	acknowledged := false
	reports := 0
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/report":
			var request protocol.ReportRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Error(err)
				return
			}
			if request.Version != protocol.Version {
				t.Errorf("report has the wrong protocol version: %+v", request)
			}
			reports++
			if reports == 2 && (request.Inventory.Managed == nil || len(request.Inventory.Managed.CredentialReceipts) != 1 || !request.Inventory.Managed.CredentialReceipts[0].RetireEligible) {
				t.Errorf("Core cleanup projection was lost in report: %+v", request.Inventory.Managed)
			}
			response := protocol.ReportResponse{}
			if reports == 1 {
				response.CredentialOffers = []protocol.StorageCredentialOffer{offer}
			}
			json.NewEncoder(w).Encode(response)
		case "/api/v1/agent/storage/credentials/offer-1":
			json.NewEncoder(w).Encode(protocol.StorageCredentialHandoff{Offer: offer, Credentials: protocol.StorageCredentials{Username: "operator", Secret: "test-secret"}})
		case "/api/v1/agent/storage/credentials/offer-1/ack":
			var receipt protocol.StorageCredentialReceipt
			if err := json.NewDecoder(r.Body).Decode(&receipt); err != nil || receipt.RequestID != offer.RequestID || receipt.Receipt == "" {
				t.Errorf("invalid credential acknowledgement: %+v %v", receipt, err)
				return
			}
			acknowledged = true
			json.NewEncoder(w).Encode(receipt)
		default:
			http.NotFound(w, r)
		}
	}))
	s := testStore(t)
	s.State = identity
	s.State.ClusterID = offer.ClusterID
	if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	receipts, err := vmhost.StorageCredentialReceipts(s.dir)
	if err != nil || !acknowledged || len(receipts) != 1 || receipts[0].RequestID != offer.RequestID {
		t.Fatalf("credential handoff did not persist then acknowledge: receipts=%+v ack=%v err=%v", receipts, acknowledged, err)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// A refused credential offer (already redeemed, expired at the Controller, or conflicting with a
// retained receipt) is a problem for that one request, not a Core persistence failure: the report
// must finish and the remaining offers must still be redeemed.
func TestReportSkipsRejectedCredentialOffersWithoutStopping(t *testing.T) {
	expires := time.Now().Add(time.Minute).UTC()
	gone := protocol.StorageCredentialOffer{Handle: "offer-gone", RequestID: "credential-gone", RegistrationRequestID: "register-gone", ClusterID: "cluster-1", HostID: "host-1", ExpiresAt: expires}
	conflict := protocol.StorageCredentialOffer{Handle: "offer-conflict", RequestID: "credential-conflict", RegistrationRequestID: "register-conflict", ClusterID: "cluster-1", HostID: "host-1", ExpiresAt: expires}
	good := protocol.StorageCredentialOffer{Handle: "offer-good", RequestID: "credential-good", RegistrationRequestID: "register-good", ClusterID: "cluster-1", HostID: "host-1", ExpiresAt: expires}
	command := protocol.Command{OperationID: "storage-after-refused-offer", Kind: "storage-register", Storage: &protocol.StorageRegistration{
		ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "nfs", Kind: protocol.StorageKindNFS,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example", Export: "/images"}},
	}}
	var mu sync.Mutex
	acknowledged := map[string]bool{}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/agent/report":
			json.NewEncoder(w).Encode(protocol.ReportResponse{CredentialOffers: []protocol.StorageCredentialOffer{gone, conflict, good}, Commands: []protocol.Command{command}})
		case "/api/v1/agent/storage/credentials/offer-gone":
			http.Error(w, `{"error":"credential offer unavailable"}`, http.StatusNotFound)
		case "/api/v1/agent/storage/credentials/offer-conflict":
			json.NewEncoder(w).Encode(protocol.StorageCredentialHandoff{Offer: conflict, Credentials: protocol.StorageCredentials{Username: "operator", Secret: "replacement-secret"}})
		case "/api/v1/agent/storage/credentials/offer-good":
			json.NewEncoder(w).Encode(protocol.StorageCredentialHandoff{Offer: good, Credentials: protocol.StorageCredentials{Username: "operator", Secret: "test-secret"}})
		case "/api/v1/agent/storage/credentials/offer-gone/ack", "/api/v1/agent/storage/credentials/offer-conflict/ack", "/api/v1/agent/storage/credentials/offer-good/ack":
			var receipt protocol.StorageCredentialReceipt
			if err := json.NewDecoder(r.Body).Decode(&receipt); err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			acknowledged[r.URL.Path] = receipt.Status == "ready"
			if receipt.Status == "failed" && receipt.Error == "" {
				t.Error("refusal sent without a reason")
			}
			mu.Unlock()
			json.NewEncoder(w).Encode(receipt)
		default:
			http.NotFound(w, r)
		}
	}))
	s := testStore(t)
	s.State = identity
	s.State.ClusterID = good.ClusterID
	if _, err := vmhost.SaveStorageCredential(s.dir, protocol.StorageCredentialHandoff{Offer: conflict, Credentials: protocol.StorageCredentials{Username: "operator", Secret: "original-secret"}}); err != nil {
		t.Fatal(err)
	}
	if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
		t.Fatalf("a refused credential offer stopped the report: %v", err)
	}
	if _, ok := s.State.Journal[command.OperationID]; !ok {
		t.Fatal("a command delivered with a refused credential offer was not applied")
	}
	mu.Lock()
	defer mu.Unlock()
	// The conflicting offer is answered with a failed receipt so the operator sees why.
	if !acknowledged["/api/v1/agent/storage/credentials/offer-good/ack"] || acknowledged["/api/v1/agent/storage/credentials/offer-conflict/ack"] || len(acknowledged) != 2 {
		t.Fatalf("only the valid offer should be acknowledged ready, the conflict refused: %v", acknowledged)
	}
	receipts, err := vmhost.StorageCredentialReceipts(s.dir)
	if err != nil || len(receipts) != 2 {
		t.Fatalf("expected the retained and the new receipt only: %+v %v", receipts, err)
	}
}

func TestISCSIInspectionCapabilityRequiresNativeRuntime(t *testing.T) {
	available := true
	resetISCSIInspectionProbe(t, func(context.Context) bool { return available })
	now := time.Unix(1000, 0)
	iscsiInspectionNow = func() time.Time { return now }
	reports := make(chan protocol.ReportRequest, 3)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		reports <- request
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := testStore(t)
	s.State = identity
	cfg := RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}
	for _, runtime := range []bool{false, true} {
		available = runtime
		now = now.Add(iscsiInspectionProbeTTL)
		if err := report(context.Background(), s, NewMonitor(time.Second, nil), cfg); err != nil {
			t.Fatal(err)
		}
		got := <-reports
		if hasCapability(got.Capabilities, protocol.ISCSIInspectCapability) != runtime {
			t.Fatalf("runtime=%v capabilities=%v", runtime, got.Capabilities)
		}
	}
}

func resetISCSIInspectionProbe(t *testing.T, probe func(context.Context) bool) {
	t.Helper()
	oldProbe, oldNow := iscsiInspectionProbe, iscsiInspectionNow
	iscsiInspectionProbe = probe
	iscsiInspectionMu.Lock()
	iscsiInspectionAt, iscsiInspectionOK = time.Time{}, false
	iscsiInspectionMu.Unlock()
	t.Cleanup(func() {
		iscsiInspectionProbe, iscsiInspectionNow = oldProbe, oldNow
		iscsiInspectionMu.Lock()
		iscsiInspectionAt, iscsiInspectionOK = time.Time{}, false
		iscsiInspectionMu.Unlock()
	})
}

func TestISCSIInspectionProbeIsCachedUntilItsTTLAndTracksTransitions(t *testing.T) {
	available, calls := true, 0
	resetISCSIInspectionProbe(t, func(context.Context) bool { calls++; return available })
	now := time.Unix(1000, 0)
	iscsiInspectionNow = func() time.Time { return now }
	ctx := context.Background()
	if !storageISCSIInspectionAvailable(ctx) || calls != 1 {
		t.Fatal("first report did not probe")
	}
	available = false
	now = now.Add(iscsiInspectionProbeTTL - time.Nanosecond)
	if !storageISCSIInspectionAvailable(ctx) || calls != 1 {
		t.Fatal("probe was forked again inside its TTL")
	}
	now = now.Add(time.Nanosecond)
	if storageISCSIInspectionAvailable(ctx) || calls != 2 {
		t.Fatal("lost runtime was not noticed after the TTL")
	}
	available = true
	now = now.Add(iscsiInspectionProbeTTL)
	if !storageISCSIInspectionAvailable(ctx) || calls != 3 {
		t.Fatal("restored runtime was not noticed after the TTL")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	available = false
	now = now.Add(iscsiInspectionProbeTTL)
	if !storageISCSIInspectionAvailable(cancelled) {
		t.Fatal("a cancelled probe overwrote the cached answer")
	}
	if storageISCSIInspectionAvailable(ctx) {
		t.Fatal("cancelled probe was cached as fresh")
	}
}

func TestSelectedISCSIInspectionRequiresThisCoreScope(t *testing.T) {
	state := State{HostID: "host-1", ClusterID: "cluster-1"}
	request := protocol.StorageDiscoveryRequest{HostID: state.HostID, ClusterID: state.ClusterID, Kind: protocol.StorageKindISCSI, TargetIQN: "iqn.2026-09.test:chosen"}
	if !storageDiscoveryScopeMatches(state, request) {
		t.Fatal("Core rejected its own scope")
	}
	request.HostID = "other-host"
	if storageDiscoveryScopeMatches(state, request) {
		t.Fatal("Core admitted another initiator's observation")
	}
	request.HostID, request.ClusterID = state.HostID, "other-cluster"
	if storageDiscoveryScopeMatches(state, request) {
		t.Fatal("Core admitted another cluster's observation")
	}
}

// The host's media list discovers valid ISO files directly from registered storage directories,
// reporting each file's slash-separated relative path beside its display name.
func TestLocalMediaSnapshotNamesThePublishedFile(t *testing.T) {
	s := peerStore(t, "host-1", "cluster-1")
	repoDir := t.TempDir()
	writeAppliedClusterStorage(t, s, protocol.StorageRegistration{
		ID: "repo-1", ClusterID: "cluster-1", HostID: "host-1", Name: "local", Path: repoDir, Kind: protocol.StorageKindLocal, Generation: 1,
	})
	body := make([]byte, 40<<10)
	copy(body[32769:], "CD001")
	for _, rel := range []string{"nex/iso/debian-13.iso", "linux/ubuntu.iso"} {
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	snap := LocalMediaSnapshot(context.Background(), s)
	if len(snap.Media) != 2 {
		t.Fatalf("media = %+v", snap.Media)
	}
	if snap.Media[0].File != "nex/iso/debian-13.iso" || snap.Media[0].Name != "debian-13.iso" || snap.Media[1].File != "linux/ubuntu.iso" || snap.Media[1].Name != "ubuntu.iso" {
		t.Fatalf("media = %+v", snap.Media)
	}
}
