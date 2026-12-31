// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// clusterCommandLab is a cluster master enrolled in the embedded agent's state directory whose
// Run goroutine is replaced by a journal that admits, replays and refuses like the real one.
type clusterCommandLab struct {
	s      *Service
	cookie string
	csrf   string
	name   string
	sent   []protocol.Command
	t      *testing.T
	ca     string
}

// addClusterMember joins memberID to master through a real one-use offer.
func addClusterMember(t *testing.T, master *agent.Store, memberID string) {
	t.Helper()
	member := clusterTestStore(t, t.TempDir(), memberID, memberID+"-cluster")
	defer member.Close()
	csr, err := agent.ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	// The peer TLS configuration needs the master CA created before the listener starts.
	if _, _, err = agent.CreateClusterJoinOffer(master, "https://master.example.test", memberID, csr); err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := agent.ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(agent.ClusterPeerHandler(master))
	server.TLS = tlsConfig
	server.StartTLS()
	defer server.Close()
	ca, offer, err := agent.CreateClusterJoinOffer(master, server.URL, memberID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = agent.JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
}

func newClusterCommandLab(t *testing.T, host string, members ...string) *clusterCommandLab {
	t.Helper()
	s, cfg := testService(t)
	if err := os.MkdirAll(filepath.Join(cfg.AgentStateDir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	store := clusterTestStore(t, cfg.AgentStateDir, host, "cluster-1")
	store.State.ClusterName = "Lab cluster"
	if err := store.Save(); err != nil {
		t.Fatal(err)
	}
	if err := agent.EnsureClusterMembership(store); err != nil {
		t.Fatal(err)
	}
	for _, member := range members {
		addClusterMember(t, store, member)
	}
	invitation, err := agent.CreateClusterJoinInvitation(store, "https://master.example.test", "invitee")
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	lab := &clusterCommandLab{t: t, s: s, name: "Lab cluster", ca: invitation.ClusterCAPEM}
	lab.cookie, lab.csrf = loginLocal(t, s)
	journal := map[string]protocol.Command{}
	startMockHandoffAgent(t, cfg.AgentStateDir, nil, func(a *runningAgent, stop <-chan struct{}) {
		for {
			select {
			case request := <-a.clusterCommands:
				request.Reply <- lab.admit(journal, request)
			case <-stop:
				return
			}
		}
	})
	return lab
}

func (l *clusterCommandLab) admit(journal map[string]protocol.Command, request agent.ClusterCommandRequest) agent.ClusterCommandResponse {
	if request.Command == nil {
		old, ok := journal[request.OperationID]
		if !ok {
			return agent.ClusterCommandResponse{Err: agent.ErrClusterCommandNotFound}
		}
		return agent.ClusterCommandResponse{Operation: agent.ClusterOperation{OperationID: request.OperationID, Kind: old.Kind, Status: "pending"}}
	}
	cmd := *request.Command
	l.sent = append(l.sent, cmd)
	if old, ok := journal[cmd.OperationID]; ok {
		if !reflect.DeepEqual(old, cmd) {
			return agent.ClusterCommandResponse{Err: agent.ErrClusterCommandConflict}
		}
		return agent.ClusterCommandResponse{Operation: agent.ClusterOperation{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "pending"}, Replayed: true}
	}
	journal[cmd.OperationID] = cmd
	return agent.ClusterCommandResponse{Operation: agent.ClusterOperation{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "pending"}}
}

func (l *clusterCommandLab) call(method, path string, body any, want int) *httptest.ResponseRecorder {
	w := callLocal(l.s, method, path, body, l.cookie, l.csrf, "https://core.test")
	if w.Code != want {
		l.t.Fatalf("%s %s = %d %s, want %d", method, path, w.Code, w.Body, want)
	}
	return w
}

func TestClusterPromoteMasterAndEjectJournalExactCommands(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1")
	// Wrong confirmations and bad input are refused before anything is journaled.
	lab.call("POST", "/api/local/v1/cluster/promote", map[string]any{"request_id": "promote-1", "confirmation": "wrong", "fence_host_ids": []string{"old"}}, 400)
	lab.call("POST", "/api/local/v1/cluster/promote", map[string]any{"request_id": "promote-1", "confirmation": lab.name, "fence_host_ids": []string{}}, 400)
	lab.call("POST", "/api/local/v1/cluster/promote", map[string]any{"request_id": "bad id!", "confirmation": lab.name, "fence_host_ids": []string{"old"}}, 400)
	lab.call("POST", "/api/local/v1/cluster/master", map[string]any{"request_id": "master-1", "host_id": "host-2", "confirmation": "wrong"}, 400)
	lab.call("POST", "/api/local/v1/cluster/members/host-2/eject", map[string]any{"request_id": "eject-1", "confirmation": "host-2"}, 409)
	if len(lab.sent) != 0 {
		t.Fatalf("refused requests were journaled: %+v", lab.sent)
	}

	promote := map[string]any{"request_id": "promote-1", "confirmation": lab.name, "fence_host_ids": []string{"old-b", "old-a", "old-b"}}
	lab.call("POST", "/api/local/v1/cluster/promote", promote, 202)
	lab.call("POST", "/api/local/v1/cluster/promote", promote, 200)
	lab.call("POST", "/api/local/v1/cluster/promote", map[string]any{"request_id": "promote-1", "confirmation": lab.name, "fence_host_ids": []string{"other"}}, 409)
	want := protocol.Command{OperationID: "promote-1", Kind: "cluster-promote", Cluster: &protocol.ClusterCommand{RequestID: "promote-1", Action: "promote", MemberHostID: "host-1", FenceConfirmed: true, FenceHostIDs: []string{"old-a", "old-b"}}}
	if !reflect.DeepEqual(lab.sent[0], want) {
		t.Fatalf("promote command = %+v", lab.sent[0])
	}

	master := map[string]any{"request_id": "master-1", "host_id": "host-2", "confirmation": lab.name}
	lab.call("POST", "/api/local/v1/cluster/master", master, 202)
	lab.call("POST", "/api/local/v1/cluster/master", master, 200)
	master["host_id"] = "host-3"
	lab.call("POST", "/api/local/v1/cluster/master", master, 409)
	want = protocol.Command{OperationID: "master-1", Kind: "cluster-transfer", Cluster: &protocol.ClusterCommand{RequestID: "master-1", Action: "master-change", Membership: protocol.ClusterMembership{MasterHostID: "host-1"}, MemberHostID: "host-2"}}
	if got := lab.sent[3]; !reflect.DeepEqual(got, want) {
		t.Fatalf("master command = %+v", got)
	}

	var op agent.ClusterOperation
	if err := json.Unmarshal(lab.call("GET", "/api/local/v1/cluster/operations/master-1", nil, 200).Body.Bytes(), &op); err != nil || op.Kind != "cluster-transfer" || op.Status != "pending" {
		t.Fatalf("operation = %+v: %v", op, err)
	}
	lab.call("GET", "/api/local/v1/cluster/operations/unknown-1", nil, 404)
}

func TestClusterEjectConfirmsMemberHostname(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1", "host-2")
	var view struct {
		Members []protocol.ClusterMember `json:"members"`
	}
	if err := json.Unmarshal(lab.call("GET", "/api/local/v1/cluster", nil, 200).Body.Bytes(), &view); err != nil || len(view.Members) != 2 {
		t.Fatalf("members = %+v: %v", view.Members, err)
	}
	hostname := ""
	for _, member := range view.Members {
		if member.HostID == "host-2" {
			hostname = member.Hostname
		}
	}
	if hostname == "" {
		t.Fatal("joined member reported no hostname")
	}
	path := "/api/local/v1/cluster/members/host-2/eject"
	lab.call("POST", path, map[string]string{"request_id": "eject-1", "confirmation": "host-2"}, 400)
	lab.call("POST", "/api/local/v1/cluster/members/host-9/eject", map[string]string{"request_id": "eject-1", "confirmation": "host-9"}, 409)
	lab.call("POST", path, map[string]string{"request_id": "eject-1", "confirmation": hostname}, 202)
	lab.call("POST", path, map[string]string{"request_id": "eject-1", "confirmation": hostname}, 200)
	want := protocol.Command{OperationID: "eject-1", Kind: "cluster-transfer", Cluster: &protocol.ClusterCommand{RequestID: "eject-1", Action: "eject", Membership: protocol.ClusterMembership{MasterHostID: "host-1"}, MemberHostID: "host-2"}}
	if len(lab.sent) != 2 || !reflect.DeepEqual(lab.sent[0], want) {
		t.Fatalf("eject commands = %+v", lab.sent)
	}
	lab.call("POST", "/api/local/v1/cluster/members/host-1/eject", map[string]string{"request_id": "eject-2", "confirmation": "x"}, 400)
}

func TestClusterInvitationAndJoinInvitation(t *testing.T) {
	master := newClusterCommandLab(t, "master-1")
	w := master.call("POST", "/api/local/v1/cluster/invitations", map[string]string{"member_host_id": "member-1", "master_url": "https://master.example.test"}, 200)
	var invitation protocol.ClusterJoinInvitation
	if err := json.Unmarshal(w.Body.Bytes(), &invitation); err != nil || invitation.MasterURL == "" || invitation.ClusterCAPEM == "" || invitation.Invitation == "" || invitation.ExpiresAt.IsZero() {
		t.Fatalf("invitation = %+v: %v", invitation, err)
	}
	master.call("POST", "/api/local/v1/cluster/invitations", map[string]string{"member_host_id": "member-2", "master_url": "http://insecure.example.test"}, 400)

	member := newClusterCommandLab(t, "member-1")
	join := map[string]string{"request_id": "join-1", "master_url": invitation.MasterURL, "cluster_ca_pem": invitation.ClusterCAPEM, "invitation": invitation.Invitation, "peer_origin": "https://member.example.test"}
	member.call("POST", "/api/local/v1/cluster/join-invitation", map[string]string{"request_id": "join-1", "master_url": invitation.MasterURL, "cluster_ca_pem": "not a CA", "invitation": invitation.Invitation}, 400)
	member.call("POST", "/api/local/v1/cluster/join-invitation", join, 202)
	member.call("POST", "/api/local/v1/cluster/join-invitation", join, 200)
	want := protocol.Command{OperationID: "join-1", Kind: "cluster-join", Cluster: &protocol.ClusterCommand{RequestID: "join-1", Action: "join", MemberHostID: "member-1",
		MasterURL: invitation.MasterURL, ClusterCAPEM: invitation.ClusterCAPEM, Invitation: invitation.Invitation, PeerOrigin: "https://member.example.test"}}
	if !reflect.DeepEqual(member.sent[0], want) {
		t.Fatalf("join command = %+v", member.sent[0])
	}
	// An omitted peer_origin is the origin this host reports for itself, as on the Controller path.
	omitted := map[string]string{"request_id": "join-2", "master_url": invitation.MasterURL, "cluster_ca_pem": invitation.ClusterCAPEM, "invitation": invitation.Invitation}
	if own, err := agent.OwnPeerOrigin(); err != nil {
		member.call("POST", "/api/local/v1/cluster/join-invitation", omitted, 409)
	} else {
		member.call("POST", "/api/local/v1/cluster/join-invitation", omitted, 202)
		if got := member.sent[len(member.sent)-1].Cluster.PeerOrigin; got != own {
			t.Fatalf("defaulted peer origin = %q, want %q", got, own)
		}
		// Its retry replays the journaled join instead of working the address out again.
		sent := len(member.sent)
		member.call("POST", "/api/local/v1/cluster/join-invitation", omitted, 200)
		if len(member.sent) != sent {
			t.Fatal("a retried defaulted join journaled a second command")
		}
	}
}

func TestClusterJoinInvitationRefusedByCorePrecheck(t *testing.T) {
	// A live second member means this host can no longer join another cluster.
	lab := newClusterCommandLab(t, "host-1", "host-2")
	w := lab.call("POST", "/api/local/v1/cluster/join-invitation", map[string]string{"request_id": "join-1", "master_url": "https://master.example.test", "cluster_ca_pem": lab.ca, "invitation": "token"}, 409)
	if !bytes.Contains(w.Body.Bytes(), []byte("only the master of its own single-host cluster can join another cluster")) || len(lab.sent) != 0 {
		t.Fatalf("precheck refusal = %s, journaled %+v", w.Body, lab.sent)
	}
}

func TestRootSocketSkipsSessionAndHTTPSKeepsIt(t *testing.T) {
	lab := newClusterCommandLab(t, "host-1")
	dir, err := os.MkdirTemp("", "nex-sock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "core-local.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- lab.s.ServeRootSocket(ctx, path) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}}}
	var response *http.Response
	for range 100 {
		if response, err = client.Get("http://nex/api/local/v1/cluster"); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("cluster view over socket = %v %v", response, err)
	}
	response.Body.Close()
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("socket mode = %v: %v", st, err)
	}
	body, _ := json.Marshal(map[string]any{"request_id": "master-1", "host_id": "host-2", "confirmation": lab.name})
	response, err = client.Post("http://nex/api/local/v1/cluster/master", "application/json", bytes.NewReader(body))
	if err != nil || response.StatusCode != 202 {
		t.Fatalf("mutation over socket = %v %v", response, err)
	}
	response.Body.Close()
	response, err = client.Get("http://nex/api/local/v1/session")
	if err != nil || response.StatusCode != 404 {
		t.Fatalf("session route over socket = %v %v", response, err)
	}
	response.Body.Close()
	if w := callLocal(lab.s, "GET", "/api/local/v1/cluster", nil, "", "", "https://core.test"); w.Code != 401 {
		t.Fatalf("HTTPS without session = %d", w.Code)
	}
}

func TestJoinRecoveryEndpointRequiresAuthenticationAndValidRequest(t *testing.T) {
	s, _ := testService(t)
	path := "/api/local/v1/cluster/join-recovery"
	if w := callLocal(s, "POST", path, map[string]string{}, "", "", "https://core.test"); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated recovery: %d", w.Code)
	}
	cookie, csrf := loginLocal(t, s)
	if w := callLocal(s, "POST", path, map[string]string{}, cookie, csrf, "https://core.test"); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid recovery: %d %s", w.Code, w.Body)
	}
}

func TestJoinRecoveryEndpointPreservesPendingOperation(t *testing.T) {
	previous := replacePendingJoinInvitation
	t.Cleanup(func() { replacePendingJoinInvitation = previous })
	replacePendingJoinInvitation = func(_ *agent.Store, operation, invitation, masterURL, ca string) error {
		if operation != "join-1" || invitation == "" || masterURL == "" || ca == "" {
			return errors.New("wrong recovery request")
		}
		return nil
	}
	s, cfg := testService(t)
	handoffAgents.Lock()
	a, err := getHandoffAgent(cfg.AgentStateDir)
	if err == nil {
		a.store.State.HostID = "join-1"
		a.store.State.ClusterID = "source-1"
		a.hostID = "join-1"
		err = a.store.Save()
	}
	handoffAgents.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := agent.EnsureClusterMembership(a.store); err != nil {
		t.Fatal(err)
	}
	masterDir := t.TempDir()
	if err := os.Chmod(masterDir, 0700); err != nil {
		t.Fatal(err)
	}
	master, err := agent.OpenStore(masterDir)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	master.State.HostID = "master-1"
	master.State.ClusterID = "cluster-1"
	if err := agent.EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	invite, err := agent.CreateClusterJoinInvitation(master, "https://master.example.test", "join-1")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.AgentStateDir, "cluster/peer.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err = json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	state["SourceBondJoin"] = map[string]any{"OfferHash": "original", "SourceClusterID": "source-1", "DestinationClusterID": "cluster-1"}
	state["PendingJoin"] = map[string]any{"OperationID": "join-1", "MasterURL": "https://old.example.test", "CAPEM": invite.ClusterCAPEM, "Invitation": invite.Invitation, "Stage": "joined", "Status": "needs_attention"}
	writeState := func() {
		t.Helper()
		data, err := json.Marshal(state)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeState()
	cookie, csrf := loginLocal(t, s)
	// Only a join that handed bonds to its master can be resumed with a replacement invitation.
	retained := func(want bool) {
		t.Helper()
		w := callLocal(s, "GET", "/api/local/v1/cluster", nil, cookie, csrf, "https://core.test")
		var view struct {
			JoinRetainedBonds bool `json:"join_retained_bonds"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.JoinRetainedBonds != want {
			t.Fatalf("join_retained_bonds want %v: %d %s", want, w.Code, w.Body)
		}
	}
	retained(false)
	source := state["SourceBondJoin"].(map[string]any)
	source["Bonds"] = []any{map[string]any{"Bond": map[string]any{"id": "bond-1"}}}
	writeState()
	retained(true)
	delete(source, "Bonds")
	writeState()
	body := map[string]string{"operation_id": "wrong-op", "master_url": invite.MasterURL, "cluster_ca_pem": invite.ClusterCAPEM, "invitation": invite.Invitation}
	w := callLocal(s, "POST", "/api/local/v1/cluster/join-recovery", body, cookie, csrf, "https://core.test")
	if w.Code != http.StatusConflict {
		t.Fatalf("wrong operation: %d %s", w.Code, w.Body)
	}
	body["operation_id"] = "join-1"
	w = callLocal(s, "POST", "/api/local/v1/cluster/join-recovery", body, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("recovery: %d %s", w.Code, w.Body)
	}
	var status protocol.ClusterJoinStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || status.OperationID != "join-1" {
		t.Fatalf("recovery status: %+v %v", status, err)
	}
	w = callLocal(s, "POST", "/api/local/v1/cluster/join-recovery", body, cookie, csrf, "https://core.test")
	if w.Code != http.StatusOK {
		t.Fatalf("recovery replay: %d %s", w.Code, w.Body)
	}
}
