// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func peerStore(t *testing.T, host, cluster string) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		waitBackupUpkeep(s)
		_ = s.Close()
	})
	s.State.HostID, s.State.ClusterID = host, cluster
	return s
}

// waitBackupUpkeep waits for any background repository upkeep started for s to finish.
func waitBackupUpkeep(s *Store) {
	backupUpkeepActive.Range(func(k, v any) bool {
		if key, ok := k.(backupRepoKey); ok && key.dir == s.dir {
			<-v.(chan struct{})
		}
		return true
	})
}

func TestClusterPeerJoinRecoversLostResponse(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	// Every enrolled Core starts as the master of its own cluster; a single-host master may join another.
	for _, s := range []*Store{master, member} {
		if err := EnsureClusterMembership(s); err != nil {
			t.Fatal(err)
		}
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	var lost atomic.Bool
	joinHandler := ClusterPeerHandler(master)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !lost.Swap(true) {
			var request peerJoinRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode first join: %v", err)
				return
			}
			if _, err := acceptPeerJoin(master, request); err != nil {
				t.Errorf("first join: %v", err)
			}
			return // The master committed membership, but the response was lost.
		}
		joinHandler.ServeHTTP(w, r)
	}))
	_, _, err = CreateClusterJoinOffer(master, "https://master.example.test", member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	// The offer is made only after its endpoint is known; TLS config creation does not alter it.
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err == nil {
		t.Fatal("lost response unexpectedly completed")
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatalf("lost-response retry: %v", err)
	}
	if gotURL, err := ClusterMasterURL(member); err != nil || gotURL != server.URL {
		t.Fatalf("master endpoint = %q, %v", gotURL, err)
	}
	got, err := Membership(member)
	if err != nil || got.ClusterID != "cluster-1" || len(got.Members) != 2 || got.Members[1].HostID != "member-1" || member.State.ClusterID != "cluster-1" {
		t.Fatalf("membership = %#v, %v", got, err)
	}
	if _, err = ClusterJoinCSR(member); err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err == nil {
		t.Fatal("offer accepted with a replacement key")
	}
	authServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterPeer(master, r); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	authServer.TLS, err = ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	authServer.StartTLS()
	defer authServer.Close()
	peerClient, err := ClusterPeerClient(member, authServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	response, err := peerClient.Get(authServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("authenticated peer = %d %q", response.StatusCode, body)
	}
}

// An ejected row is historical membership, not a permanent ban on the host identity. Once
// that Core has become the master of its own cluster, a new invitation must replace the old
// certificate with a ready row instead of making the host unrejoinable.
func TestEjectedMemberCanRejoinWithANewCertificate(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
		state.Membership.Members = append(state.Membership.Members, protocol.ClusterMember{HostID: "member-1", Hostname: "member-1", CertificateSHA256: strings.Repeat("a", 64), Generation: state.Membership.Generation, Status: "ejected"})
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	member := peerStore(t, "member-1", "new-cluster")
	if err := EnsureClusterMembership(member); err != nil {
		t.Fatal(err)
	}
	invitation, err := CreateClusterJoinInvitation(master, "https://master.example.test", member.State.HostID)
	if err != nil {
		t.Fatalf("invitation for ejected member: %v", err)
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	offer, err := decodePeerOffer(invitation.Invitation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = acceptPeerJoin(master, peerJoinRequest{Offer: offer.Token, HostID: member.State.HostID, Hostname: "member.example.test", CSRPEM: csr}); err != nil {
		t.Fatalf("rejoin after eject: %v", err)
	}
	state, err = loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	var matches []protocol.ClusterMember
	for _, candidate := range state.Membership.Members {
		if candidate.HostID == member.State.HostID {
			matches = append(matches, candidate)
		}
	}
	if len(matches) != 1 || matches[0].Status != "ready" || matches[0].CertificateSHA256 == strings.Repeat("a", 64) {
		t.Fatalf("rejoined membership row = %#v", matches)
	}
}

func TestClusterPeerJoinPinsMasterCA(t *testing.T) {
	master, impostor, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "master-1", "cluster-2"), peerStore(t, "member-1", "cluster-3")
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(impostor))
	_, _, err = CreateClusterJoinOffer(impostor, "https://master.example.test", member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(impostor)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err == nil {
		t.Fatal("wrong master CA was accepted")
	}
}

func joinPeerMember(t *testing.T, master, member *Store) {
	t.Helper()
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	// Establish the master's CA before configuring the temporary join listener.
	if _, _, err = CreateClusterJoinOffer(master, "https://master.example.test", member.State.HostID, csr); err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
}

func advertiseTestPeer(t *testing.T, master, member *Store) *httptest.Server {
	t.Helper()
	config, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == member.State.HostID {
				state.Membership.Members[i].PeerOrigin = server.URL
			}
		}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func TestClusterMemberPeerClientPinsCurrentMemberOriginAndCertificate(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	member := peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	server := advertiseTestPeer(t, master, member)

	client, err := ClusterMemberPeerClient(master, server.URL, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("master-to-member mTLS: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("member response = %d", response.StatusCode)
	}

	other := peerStore(t, "member-2", "other-cluster")
	joinPeerMember(t, master, other)
	otherServer := advertiseTestPeer(t, master, other)
	// The endpoint can be current while its certificate is not: pinning must
	// reject this CA-signed, but wrong, member identity during TLS verification.
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == member.State.HostID {
				state.Membership.Members[i].PeerOrigin = otherServer.URL
			}
		}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	client, err = ClusterMemberPeerClient(master, otherServer.URL, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	if response, err = client.Get(otherServer.URL); err == nil {
		response.Body.Close()
		t.Fatal("mismatched member certificate was accepted")
	}

	clusterPeerMu.Lock()
	state, err = loadClusterPeer(master)
	if err == nil {
		for i := range state.Membership.Members {
			if state.Membership.Members[i].HostID == member.State.HostID {
				state.Membership.Members[i].PeerOrigin = server.URL
				state.Membership.Members[i].Status = "pending"
			}
		}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ClusterMemberPeerClient(master, server.URL, member.State.HostID); err == nil {
		t.Fatal("stale member was accepted")
	}
	if _, err = ClusterMemberPeerClient(master, server.URL, "not-a-member"); err == nil {
		t.Fatal("out-of-scope member was accepted")
	}
}

// rehomeMember is a member of a reachable master's cluster whose local cluster identity
// is reset, so a test can mark a rehome pending and resume it.
func rehomeMember(t *testing.T) *Store {
	t.Helper()
	master, s := peerStore(t, "master-1", "new-cluster"), peerStore(t, "member-1", "old-cluster")
	master.State.ClusterName = "New Cluster"
	for _, store := range []*Store{master, s} {
		if err := EnsureClusterMembership(store); err != nil {
			t.Fatal(err)
		}
	}
	joinPeerMember(t, master, s)
	s.State.ClusterID, s.State.ClusterName = "old-cluster", ""
	return s
}

func markRehomePending(t *testing.T, s *Store) {
	t.Helper()
	state := peerState(t, s)
	state.PendingRehome = &clusterRehome{ClusterID: "new-cluster", ClusterName: "New Cluster"}
	if err := saveClusterPeer(s, state); err != nil {
		t.Fatal(err)
	}
}

func TestClusterRehomeResumes(t *testing.T) {
	s := rehomeMember(t)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: "old-cluster", VMID: vm.ID, HostID: s.State.HostID, Spec: *vm}}, Inventory: map[string]clusterVMInventory{s.State.HostID: {HostID: s.State.HostID, Generation: 1, VMs: []protocol.VMCreateSpec{*vm}}}}); err != nil {
		t.Fatal(err)
	}
	markRehomePending(t, s)
	if err := ResumeClusterRehome(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if s.State.ClusterID != "new-cluster" || s.State.ClusterName != "New Cluster" {
		t.Fatalf("state = %#v", s.State)
	}
	state, err := loadClusterPeer(s)
	if err != nil || state.PendingRehome != nil {
		t.Fatalf("pending rehome = %#v, %v", state.PendingRehome, err)
	}
	vms, err := loadClusterVMs(s)
	if err != nil || len(vms.VMs) != 0 || len(vms.Inventory) != 0 {
		t.Fatalf("former cluster VM authority survived rehome: %#v, %v", vms, err)
	}
}

func TestClusterRehomeRefusesUnsettledSnapshot(t *testing.T) {
	for _, status := range []string{"pending", "needs_attention"} {
		t.Run(status, func(t *testing.T) {
			s := peerStore(t, "member-1", "old-cluster")
			vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
			s.State.Journal["snapshot-1"] = JournalEntry{
				Command: &protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: vm, Snapshot: &protocol.VMSnapshotRequest{Name: "Before update"}},
				Status:  status,
			}
			if err := s.Save(); err != nil {
				t.Fatal(err)
			}
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: "old-cluster", VMID: vm.ID, HostID: s.State.HostID, Spec: *vm}}, Inventory: map[string]clusterVMInventory{s.State.HostID: {HostID: s.State.HostID, Generation: 1, VMs: []protocol.VMCreateSpec{*vm}}}}); err != nil {
				t.Fatal(err)
			}
			if err := saveClusterPeer(s, clusterPeerState{PendingRehome: &clusterRehome{ClusterID: "new-cluster", ClusterName: "New Cluster"}}); err != nil {
				t.Fatal(err)
			}

			err := ResumeClusterRehome(context.Background(), s)
			if err == nil || !strings.Contains(err.Error(), "snapshot recovery") {
				t.Fatalf("rehome with %s snapshot = %v, want snapshot recovery refusal", status, err)
			}
			if s.State.ClusterID != "old-cluster" || s.State.ClusterName == "New Cluster" {
				t.Fatalf("refused rehome changed Core identity: %#v", s.State)
			}
			state, err := loadClusterPeer(s)
			if err != nil || state.PendingRehome == nil || state.PendingRehome.ClusterID != "new-cluster" {
				t.Fatalf("refused rehome cleared retry marker: %#v, %v", state.PendingRehome, err)
			}
			vms, err := loadClusterVMs(s)
			if err != nil || vms.VMs[vm.ID].ClusterID != "old-cluster" || len(vms.Inventory) != 1 {
				t.Fatalf("refused rehome cleared old cluster ownership: %#v, %v", vms, err)
			}
		})
	}
}

// A deleted VM can leave an old solo cluster's owner projection behind.  Joining another
// cluster must discard that projection before it can be copied into a signed replica and
// later adopted by a promoted member.
func TestClusterRehomeDoesNotResurrectDeletedSoloVMOnPromotion(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "solo-1")
	for _, store := range []*Store{master, member} {
		if err := EnsureClusterMembership(store); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(member.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	stale := *clusterVMTestSpec(vmID, member.State.HostID)
	stale.ClusterID, stale.Revision = member.State.ClusterID, 1
	creation := stale
	creation.Revision = 0
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "create", protocol.Command{OperationID: "create", Kind: "vm-create", VM: &creation})
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "delete", protocol.Command{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: stale.ID, ClusterID: stale.ClusterID, HostID: stale.HostID}})
	if err := saveClusterVMs(member, clusterVMState{VMs: map[string]clusterVMRecord{vmID: {ClusterID: stale.ClusterID, VMID: vmID, HostID: member.State.HostID, State: "stopped", Epoch: 2, Spec: stale}}, Inventory: map[string]clusterVMInventory{member.State.HostID: {HostID: member.State.HostID, Generation: 1, Deleted: []string{vmID}}}}); err != nil {
		t.Fatal(err)
	}

	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = CreateClusterJoinOffer(master, "https://master.example.test", member.State.HostID, csr); err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	masterServer := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	masterServer.TLS = config
	masterServer.StartTLS()
	t.Cleanup(masterServer.Close)
	ca, offer, err := CreateClusterJoinOffer(master, masterServer.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = JoinClusterPeer(context.Background(), member, masterServer.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	if got, err := loadClusterVMs(member); err != nil || len(got.VMs) != 0 || len(got.Inventory) != 0 {
		t.Fatalf("solo VM authority survived join: %#v, %v", got, err)
	}
	// The completed rehome is safe to repeat after a lost caller response.
	if err = ResumeClusterRehome(context.Background(), member); err != nil {
		t.Fatalf("resumed join = %v", err)
	}

	serveMemberPeer(t, master, member)
	setMemberPeerOrigin(t, master, master.State.HostID, masterServer.URL)
	destination := labOwnedVM(vmID, master.State.HostID)
	writeClusterVMRecord(t, master, destination)
	if err = PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatalf("signed replica = %v", err)
	}
	if replica := storedReplica(t, member); replica == nil || !strings.Contains(string(replica.Replica.VMs), vmID) || strings.Contains(string(replica.Replica.VMs), `"host_id":"member-1"`) {
		t.Fatalf("replica did not preserve only destination authority: %#v", replica)
	}

	masterServer.Close() // The operator confirms the old master powered off; it answers nothing.
	if result := ExecuteClusterPromotion(context.Background(), member, promoteCommand("rehome-promotion", member.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	adopted := clusterVMRecords(t, member)
	gotJSON, _ := json.Marshal(adopted[vmID])
	wantJSON, _ := json.Marshal(destination)
	if len(adopted) != 1 || string(gotJSON) != string(wantJSON) {
		t.Fatalf("promotion resurrected solo authority instead of destination authority: %#v", adopted)
	}
}

func TestClusterRehomeCancellationKeepsMarkerForRetry(t *testing.T) {
	s := rehomeMember(t)
	markRehomePending(t, s)
	if err := os.WriteFile(clusterVMFile(s), []byte("not JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ResumeClusterRehome(ctx, s); err != context.Canceled {
		t.Fatalf("cancelled rehome = %v, want context cancellation", err)
	}
	if state := peerState(t, s); state.PendingRehome == nil {
		t.Fatal("failed rehome cleared its retry marker")
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	if err := ResumeClusterRehome(context.Background(), s); err != nil {
		t.Fatalf("rehome retry = %v", err)
	}
	if state := peerState(t, s); state.PendingRehome != nil {
		t.Fatalf("rehome marker after successful retry = %#v", state.PendingRehome)
	}
}

func TestClusterPeerExactRoutesRejectWrongMethodWith405(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	member := peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	client, err := ClusterPeerClient(member, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/cluster/advertise", clusterJoinPath} {
		response, err := client.Get(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusMethodNotAllowed || response.Header.Get("Allow") != http.MethodPost {
			t.Fatalf("GET %s = %d Allow=%q, want 405 Allow=POST", path, response.StatusCode, response.Header.Get("Allow"))
		}
	}
}

// A joiner that predates hostname reporting is told why it was refused, rather than an
// opaque "join refused" that gives neither operator nor joiner log a cause.
func TestClusterPeerJoinWithoutHostnameStatesTheRefusal(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(peerJoinRequest{Offer: "x", HostID: "member-1"})
	w := httptest.NewRecorder()
	ClusterPeerHandler(master).ServeHTTP(w, httptest.NewRequest(http.MethodPost, clusterJoinPath, strings.NewReader(string(body))))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "did not report a valid hostname") {
		t.Fatalf("hostname-less join: %d %q", w.Code, w.Body.String())
	}
	body, _ = json.Marshal(peerJoinRequest{Offer: "x", HostID: "member-1", Hostname: "member.example.test"})
	w = httptest.NewRecorder()
	ClusterPeerHandler(master).ServeHTTP(w, httptest.NewRequest(http.MethodPost, clusterJoinPath, strings.NewReader(string(body))))
	if w.Code != http.StatusConflict || strings.TrimSpace(w.Body.String()) != "join refused" {
		t.Fatalf("other refusal must stay opaque: %d %q", w.Code, w.Body.String())
	}
}
