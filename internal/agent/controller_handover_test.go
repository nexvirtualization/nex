// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// handoverLab is a cluster master and one ready member whose Cores were enrolled with an old
// Controller, plus a fresh replacement Controller the master is already enrolled with.
type handoverLab struct {
	master, member *Store
	memberServer   *httptest.Server
	oldURL, oldCA  string
	newURL, newCA  string
}

func newHandoverLab(t *testing.T) *handoverLab {
	t.Helper()
	master, member, _, memberServer := cpuPeerPair(t)
	oldController, oldTrust := issuingController(t, "")
	newController, newTrust := issuingController(t, "")
	for _, s := range []*Store{master, member} {
		if err := Enroll(context.Background(), s, oldController.URL, oldTrust, "old-token", "", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := Enroll(context.Background(), master, newController.URL, newTrust, "new-token", "", ""); err != nil {
		t.Fatal(err)
	}
	return &handoverLab{master, member, memberServer, oldController.URL, oldTrust, newController.URL, newTrust}
}

func (l *handoverLab) command(requestID string, expires time.Duration) protocol.Command {
	return protocol.Command{OperationID: "op-" + requestID, Kind: protocol.ControllerHandoverCommandKind, ControllerHandover: &protocol.ControllerHandoverRequest{
		RequestID: requestID, ClusterID: l.master.State.ClusterID, MasterHostID: l.master.State.HostID,
		Members: []protocol.ControllerHandoverMember{{HostID: l.member.State.HostID, Token: "member-token", ExpiresAt: time.Now().Add(expires)}},
	}}
}

func (l *handoverLab) post(t *testing.T, client *http.Client, d protocol.ControllerHandoverDelivery) int {
	t.Helper()
	body, _ := json.Marshal(d)
	resp, err := client.Post(l.memberServer.URL+controllerHandoverPeerPath, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (l *handoverLab) delivery() protocol.ControllerHandoverDelivery {
	return protocol.ControllerHandoverDelivery{RequestID: "r1", ClusterID: l.member.State.ClusterID, HostID: l.member.State.HostID, ControllerURL: l.newURL, ControllerCAPEM: l.newCA, Token: "member-token", ExpiresAt: time.Now().Add(time.Hour)}
}

func TestControllerHandoverConvergesReadyMemberKeepingIdentity(t *testing.T) {
	l := newHandoverLab(t)
	host, cluster := l.member.State.HostID, l.member.State.ClusterID
	result := ExecuteControllerHandover(context.Background(), l.master, l.command("r1", time.Hour))
	if result.Status != "succeeded" || !ControllerHandoverPending(l.member) {
		t.Fatalf("handover: %+v pending=%v", result, ControllerHandoverPending(l.member))
	}
	if f, _ := loadControllerHandover(l.master); len(f.Members) != 0 {
		t.Fatalf("master kept finished work and tokens: %+v", f)
	}
	if err := ApplyControllerHandover(context.Background(), l.member); err != nil {
		t.Fatal(err)
	}
	if s := l.member.State; s.Controller != l.newURL || s.TrustPEM != l.newCA || s.HostID != host || s.ClusterID != cluster || ControllerHandoverPending(l.member) {
		t.Fatalf("member did not converge with its identity: %+v", s)
	}
	// An exact retry after convergence is a success that changes nothing.
	key := l.member.State.KeyPEM
	if result = ExecuteControllerHandover(context.Background(), l.master, l.command("r1", time.Hour)); result.Status != "succeeded" || ControllerHandoverPending(l.member) || l.member.State.KeyPEM != key {
		t.Fatalf("retry: %+v", result)
	}
}

func TestControllerHandoverOldControllerNoLongerTrusted(t *testing.T) {
	l := newHandoverLab(t)
	ExecuteControllerHandover(context.Background(), l.master, l.command("r1", time.Hour))
	if err := ApplyControllerHandover(context.Background(), l.member); err != nil {
		t.Fatal(err)
	}
	c, err := client(l.member.State, true)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	var out protocol.ReportResponse
	if err = post(context.Background(), c, l.oldURL, "/api/v1/agent/report", protocol.ReportRequest{}, &out); err == nil {
		t.Fatal("the converged member still trusts the old Controller")
	}
}

func TestControllerHandoverOfflineMemberConvergesOnReturn(t *testing.T) {
	l := newHandoverLab(t)
	clusterPeerMu.Lock()
	state, _ := loadClusterPeer(l.master)
	for i := range state.Membership.Members {
		if state.Membership.Members[i].HostID == l.member.State.HostID {
			state.Membership.Members[i].PeerOrigin = ""
		}
	}
	err := saveClusterPeer(l.master, state)
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if result := ExecuteControllerHandover(context.Background(), l.master, l.command("r1", time.Hour)); result.Status != "succeeded" || ControllerHandoverPending(l.member) {
		t.Fatalf("offline member: %+v", result)
	}
	if f, _ := loadControllerHandover(l.master); f.Members[l.member.State.HostID].Status != "pending" {
		t.Fatalf("offline member is not retained as pending: %+v", f)
	}
	if err = AdvertiseClusterPeerOrigin(context.Background(), l.member, l.memberServer.URL); err != nil {
		t.Fatal(err)
	}
	RetryControllerHandover(context.Background(), l.master)
	if !ControllerHandoverPending(l.member) {
		t.Fatal("returning member was not handed the Controller")
	}
	if f, _ := loadControllerHandover(l.master); len(f.Members) != 0 {
		t.Fatalf("finished work was kept: %+v", f)
	}
}

func TestControllerHandoverExpiredTokenNeedsManualReconnect(t *testing.T) {
	l := newHandoverLab(t)
	result := ExecuteControllerHandover(context.Background(), l.master, l.command("r1", -time.Minute))
	if result.Status != "needs_attention" || !strings.Contains(result.Error, "manual reconnect: "+l.member.State.HostID) || ControllerHandoverPending(l.member) {
		t.Fatalf("expired token: %+v", result)
	}
}

func TestControllerHandoverMemberRefusesAnythingButItsMasterForItself(t *testing.T) {
	l := newHandoverLab(t)
	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer anonymous.CloseIdleConnections()
	if status := l.post(t, anonymous, l.delivery()); status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", status)
	}
	master, err := ClusterMemberPeerClient(l.master, l.memberServer.URL, l.member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	defer master.CloseIdleConnections()
	for name, edit := range map[string]func(*protocol.ControllerHandoverDelivery){
		"another host":    func(d *protocol.ControllerHandoverDelivery) { d.HostID = "someone-else" },
		"another cluster": func(d *protocol.ControllerHandoverDelivery) { d.ClusterID = "another-cluster" },
		"expired":         func(d *protocol.ControllerHandoverDelivery) { d.ExpiresAt = time.Now().Add(-time.Minute) },
	} {
		d := l.delivery()
		edit(&d)
		if status := l.post(t, master, d); status != http.StatusConflict || ControllerHandoverPending(l.member) {
			t.Fatalf("%s: status=%d pending=%v", name, status, ControllerHandoverPending(l.member))
		}
	}
	d := l.delivery()
	d.ControllerURL = "http://plain.example.test"
	if status := l.post(t, master, d); status != http.StatusBadRequest {
		t.Fatalf("non-HTTPS Controller status=%d", status)
	}
	if status := l.post(t, master, l.delivery()); status != http.StatusNoContent || !ControllerHandoverPending(l.member) {
		t.Fatalf("valid delivery status=%d", status)
	}
}

func TestControllerHandoverOnlyTheClusterMasterAcceptsTheCommand(t *testing.T) {
	l := newHandoverLab(t)
	cmd := l.command("r1", time.Hour)
	if result := ExecuteControllerHandover(context.Background(), l.member, cmd); result.Status != "failed" {
		t.Fatalf("member accepted the master command: %+v", result)
	}
	cmd.ControllerHandover.ClusterID = "another-cluster"
	if result := ExecuteControllerHandover(context.Background(), l.master, cmd); result.Status != "failed" {
		t.Fatalf("master accepted another cluster: %+v", result)
	}
}

// pendingMemberLab leaves the master holding recorded work for a member it cannot reach.
func pendingMemberLab(t *testing.T) *handoverLab {
	t.Helper()
	l := newHandoverLab(t)
	clusterPeerMu.Lock()
	state, _ := loadClusterPeer(l.master)
	for i := range state.Membership.Members {
		if state.Membership.Members[i].HostID == l.member.State.HostID {
			state.Membership.Members[i].PeerOrigin = ""
		}
	}
	err := saveClusterPeer(l.master, state)
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if result := ExecuteControllerHandover(context.Background(), l.master, l.command("r1", time.Hour)); result.Status != "succeeded" {
		t.Fatalf("offline member: %+v", result)
	}
	return l
}

func TestControllerHandoverTokensLeaveTheJournalWithTheResult(t *testing.T) {
	l := pendingMemberLab(t)
	cmd := l.command("r1", time.Hour)
	l.master.State.Journal = map[string]JournalEntry{cmd.OperationID: {Status: "pending", Command: &cmd}}
	if ControllerHandoverPending(l.master); cmd.ControllerHandover.Members[0].Token == "" || l.master.State.Journal[cmd.OperationID].Command.ControllerHandover.Members[0].Token == "" {
		t.Fatal("tokens were dropped before the command had a result")
	}
	e := l.master.State.Journal[cmd.OperationID]
	e.Status = "succeeded"
	l.master.State.Journal[cmd.OperationID] = e
	ControllerHandoverPending(l.master)
	if got := l.master.State.Journal[cmd.OperationID].Command.ControllerHandover.Members[0].Token; got != "" {
		t.Fatalf("journal still holds the token: %q", got)
	}
	if cmd.ControllerHandover.Members[0].Token == "" {
		t.Fatal("the worker's own copy of the command was mutated")
	}
	b, err := os.ReadFile(filepath.Join(l.master.dir, "state.json"))
	if err != nil || strings.Contains(string(b), "member-token") {
		t.Fatalf("persisted state holds the token (err %v)", err)
	}
}

func TestControllerHandoverWorkIsDroppedWhenNoLongerMaster(t *testing.T) {
	l := pendingMemberLab(t)
	if f, _ := loadControllerHandover(l.master); f.Members[l.member.State.HostID].Token == "" {
		t.Fatalf("setup: no recorded token: %+v", f)
	}
	clusterPeerMu.Lock()
	state, _ := loadClusterPeer(l.master)
	state.Membership.MasterHostID = l.member.State.HostID
	err := saveClusterPeer(l.master, state)
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	RetryControllerHandover(context.Background(), l.master)
	if f, _ := loadControllerHandover(l.master); len(f.Members) != 0 || f.RequestID != "" {
		t.Fatalf("a non-master kept handover tokens: %+v", f)
	}
}

func TestControllerHandoverUnreachableControllerIsRetriedOncePerMinute(t *testing.T) {
	l := newHandoverLab(t)
	d := l.delivery()
	d.ControllerURL = "https://127.0.0.1:1" // refuses connections at once
	if err := saveControllerHandover(l.member, controllerHandoverFile{Pending: &d}); err != nil {
		t.Fatal(err)
	}
	if !ControllerHandoverPending(l.member) {
		t.Fatal("a fresh item is not due")
	}
	if err := ApplyControllerHandover(context.Background(), l.member); err == nil {
		t.Fatal("an unreachable Controller enrolled")
	}
	if ControllerHandoverPending(l.member) {
		t.Fatal("the failed attempt is due again at once")
	}
	handoverRetryAt[l.member.dir] = time.Time{}
	if !ControllerHandoverPending(l.member) {
		t.Fatal("the item is never retried")
	}
}

func TestControllerHandoverTellsTheCallerWhenTheControllerChanged(t *testing.T) {
	l := newHandoverLab(t)
	var told *Store
	ControllerHandoverApplied = func(s *Store) { told = s }
	defer func() { ControllerHandoverApplied = nil }()
	d := l.delivery()
	if err := saveControllerHandover(l.member, controllerHandoverFile{Pending: &d}); err != nil {
		t.Fatal(err)
	}
	if err := ApplyControllerHandover(context.Background(), l.member); err != nil || told != l.member {
		t.Fatalf("err %v, told %v", err, told)
	}
}

func TestControllerHandoverMixedExpiredAndDeliverableMembers(t *testing.T) {
	l := newHandoverLab(t)
	for range 10 {
		members := map[string]controllerHandoverMember{l.member.State.HostID: {Token: "member-token", ExpiresAt: time.Now().Add(time.Hour), Status: "pending"}}
		for i := range 1000 {
			members[fmt.Sprintf("expired-%d", i)] = controllerHandoverMember{Token: "expired-token", ExpiresAt: time.Now().Add(-time.Hour), Status: "pending"}
		}
		if err := saveControllerHandover(l.master, controllerHandoverFile{RequestID: "mixed-expiry", ClusterID: l.master.State.ClusterID, Members: members}); err != nil {
			t.Fatal(err)
		}
		result := deliverControllerHandover(context.Background(), l.master)
		if result.Members[l.member.State.HostID].Status != "acknowledged" {
			t.Fatal("deliverable member was lost among expired outcomes")
		}
		for id, outcome := range result.Members {
			if id != l.member.State.HostID && outcome.Status != "refused" {
				t.Fatalf("expired member %s: %+v", id, outcome)
			}
		}
	}
}

func TestControllerHandoverLostResponseReplaysAfterExpiryAndRestart(t *testing.T) {
	old, oldTrust := issuingController(t, "")
	issuer, _ := issuingController(t, "")
	s := testStore(t)
	if err := Enroll(context.Background(), s, old.URL, oldTrust, "old-token", "", ""); err != nil {
		t.Fatal(err)
	}
	oldKey, host, cluster := s.State.KeyPEM, s.State.HostID, s.State.ClusterID
	var committed protocol.EnrollRequest
	var response []byte
	calls := 0
	replacement := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			// The fake Controller commits the identity, then loses the response.
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				return
			}
			if err := json.Unmarshal(body, &committed); err != nil {
				t.Error(err)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			capture := httptest.NewRecorder()
			issuer.Config.Handler.ServeHTTP(capture, r)
			response = capture.Body.Bytes()
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
			return
		}
		var req protocol.EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if req != committed {
			t.Error("retry changed committed enrollment")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(response)
	}))
	defer replacement.Close()
	trust := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: replacement.Certificate().Raw}))
	d := protocol.ControllerHandoverDelivery{RequestID: "expiry-replay", HostID: host, ClusterID: cluster, ControllerURL: replacement.URL, ControllerCAPEM: trust, Token: "handover-token", ExpiresAt: time.Now().Add(time.Hour)}
	if err := saveControllerHandover(s, controllerHandoverFile{Pending: &d}); err != nil {
		t.Fatal(err)
	}
	if err := ApplyControllerHandover(context.Background(), s); err == nil {
		t.Fatal("lost response reported success")
	}
	d.ExpiresAt = time.Now().Add(-time.Minute)
	if err := saveControllerHandover(s, controllerHandoverFile{Pending: &d}); err != nil {
		t.Fatal(err)
	}
	dir := s.dir
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if err := ApplyControllerHandover(context.Background(), restarted); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || restarted.State.Controller != replacement.URL || restarted.State.KeyPEM == oldKey || restarted.State.HostID != host || restarted.State.ClusterID != cluster {
		t.Fatal("expired committed handover did not converge after restart")
	}
	if f, err := loadControllerHandover(restarted); err != nil || f.Pending != nil {
		t.Fatal("converged handover remains pending")
	}
}

func TestControllerHandoverExpiredUnresolvedItemIsRetained(t *testing.T) {
	l := newHandoverLab(t)
	d := l.delivery()
	d.ExpiresAt = time.Now().Add(-time.Minute)
	refused := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "expired unused token", http.StatusUnauthorized)
	}))
	defer refused.Close()
	d.ControllerURL = refused.URL
	d.ControllerCAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: refused.Certificate().Raw}))
	if err := saveControllerHandover(l.member, controllerHandoverFile{Pending: &d}); err != nil {
		t.Fatal(err)
	}
	if err := ApplyControllerHandover(context.Background(), l.member); err == nil {
		t.Fatal("unresolved enrollment reported success")
	}
	f, err := loadControllerHandover(l.member)
	if err != nil || f.Pending == nil || f.Pending.Token != d.Token || l.member.State.Controller != l.oldURL {
		t.Fatal("unresolved handover or active identity was discarded")
	}
	if ControllerHandoverPending(l.member) {
		t.Fatal("failed replay bypassed retry delay")
	}
}
