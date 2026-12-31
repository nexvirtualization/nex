// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func openPeerTestStore(t *testing.T) *Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestInitializeStandaloneClusterAndUnenrolledJoin(t *testing.T) {
	store := openPeerTestStore(t)

	if store.State.HostID != "" {
		t.Fatalf("expected empty HostID on fresh store, got %q", store.State.HostID)
	}
	m, err := InitializeStandaloneCluster(store, "home-lab")
	if err != nil {
		t.Fatalf("InitializeStandaloneCluster: %v", err)
	}
	if store.State.HostID == "" || store.State.ClusterID == "" || store.State.ClusterName != "home-lab" {
		t.Fatalf("unexpected state after initialize: %+v", store.State)
	}
	if m.MasterHostID != store.State.HostID || m.ClusterID != store.State.ClusterID {
		t.Fatalf("unexpected membership: %+v", m)
	}
	// Idempotent second call succeeds with same cluster ID.
	m2, err := InitializeStandaloneCluster(store, "home-lab")
	if err != nil {
		t.Fatalf("second InitializeStandaloneCluster: %v", err)
	}
	if m2.ClusterID != m.ClusterID || m2.MasterHostID != m.MasterHostID {
		t.Fatalf("second initialize changed membership: %+v vs %+v", m2, m)
	}

	// PrepareUnenrolledJoin promotes a fresh host identity without Controller enrollment.
	joiner := openPeerTestStore(t)
	if err := PrepareUnenrolledJoin(joiner); err != nil {
		t.Fatalf("PrepareUnenrolledJoin: %v", err)
	}
	if joiner.State.HostID == "" {
		t.Fatal("expected HostID after PrepareUnenrolledJoin")
	}
}

func TestPeerForwardObservationCommandAndProxy(t *testing.T) {
	master := openPeerTestStore(t)
	if _, err := InitializeStandaloneCluster(master, "peer-lab"); err != nil {
		t.Fatal(err)
	}

	member := openPeerTestStore(t)
	if err := PrepareUnenrolledJoin(member); err != nil {
		t.Fatal(err)
	}

	// Wire mTLS peer server on member by sharing cluster CA and issuing a member cert.
	masterTLS, err := clusterTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	_ = masterTLS
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	masterPeer := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	masterPeer.TLS, err = ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	masterPeer.StartTLS()
	defer masterPeer.Close()

	caPEM, offer, err := CreateClusterJoinOffer(master, masterPeer.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := JoinClusterPeer(context.Background(), member, masterPeer.URL, caPEM, offer); err != nil {
		t.Fatalf("JoinClusterPeer: %v", err)
	}

	// Start member peer listener and record its PeerOrigin on master.
	memberPeer := httptest.NewUnstartedServer(ClusterPeerHandler(member))
	memberPeer.TLS, err = ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	memberPeer.StartTLS()
	defer memberPeer.Close()

	clusterPeerMu.Lock()
	ms, err := loadClusterPeer(master)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	for i := range ms.Membership.Members {
		if ms.Membership.Members[i].HostID == member.State.HostID {
			ms.Membership.Members[i].PeerOrigin = memberPeer.URL
		}
	}
	err = saveClusterPeer(master, ms)
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	// Seed inventory on member and read it over PeerHostObservation.
	storeLastInventory(member.dir, &protocol.Inventory{
		Hostname:    "member-node-1",
		CPUCount:    8,
		MemoryBytes: 16 << 30,
	})
	status, _, body, err := PeerHostObservation(context.Background(), master, member.State.HostID, "inventory", "")
	if err != nil || status != http.StatusOK {
		t.Fatalf("PeerHostObservation inventory: status=%d err=%v body=%s", status, err, string(body))
	}
	var inv protocol.Inventory
	if err := json.Unmarshal(body, &inv); err != nil || inv.Hostname != "member-node-1" || inv.CPUCount != 8 {
		t.Fatalf("unexpected member inventory: %+v err=%v", inv, err)
	}

	// Without Run active, peer command admission fails closed with 503 Service Unavailable.
	cmd := protocol.Command{
		OperationID: "peer-op-0001",
		Kind:        "vm-power",
		Power: &protocol.VMPowerRequest{
			VMID:      "vm-1",
			ClusterID: member.State.ClusterID,
			HostID:    member.State.HostID,
			Action:    "start",
		},
	}
	if _, _, code, err := PeerForwardHostCommand(context.Background(), master, member.State.HostID, cmd); err == nil || code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when member Run is stopped, got code=%d err=%v", code, err)
	}

	// Enable direct test admission to verify 202 then 200 replay + journal listing.
	t.Cleanup(AllowDirectPeerCommandsForTests(member.dir))
	op, replayed, code, err := PeerForwardHostCommand(context.Background(), master, member.State.HostID, cmd)
	if err != nil || code != http.StatusAccepted || replayed || op.OperationID != "peer-op-0001" {
		t.Fatalf("first forward: op=%+v replayed=%v code=%d err=%v", op, replayed, code, err)
	}
	op2, replayed2, code2, err := PeerForwardHostCommand(context.Background(), master, member.State.HostID, cmd)
	if err != nil || code2 != http.StatusOK || !replayed2 || op2.OperationID != "peer-op-0001" {
		t.Fatalf("replay forward: op=%+v replayed=%v code=%d err=%v", op2, replayed2, code2, err)
	}
	journal, err := PeerListHostJournal(context.Background(), master, member.State.HostID)
	if err != nil || len(journal) != 1 || journal[0].OperationID != "peer-op-0001" {
		t.Fatalf("PeerListHostJournal: %+v err=%v", journal, err)
	}

	// Register a proxy handler on member and verify PeerHostProxy.
	RegisterHostLocalProxy(member.dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"path":"` + r.URL.Path + `"}`))
	}))
	defer UnregisterHostLocalProxy(member.dir)
	resp, err := PeerHostProxy(context.Background(), master, member.State.HostID, http.MethodGet, "ping", "", nil, nil, 10*time.Second)
	if err != nil {
		t.Fatalf("PeerHostProxy: %v", err)
	}
	defer resp.Body.Close()
	proxyBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(proxyBody) != `{"path":"/ping"}` {
		t.Fatalf("unexpected proxy reply: status=%d body=%s", resp.StatusCode, string(proxyBody))
	}
}

func TestPeerForwardCommandFailsClosedWhenAgentStopped(t *testing.T) {
	master := openPeerTestStore(t)
	if _, err := InitializeStandaloneCluster(master, "fc-cluster"); err != nil {
		t.Fatal(err)
	}

	member := openPeerTestStore(t)
	if err := PrepareUnenrolledJoin(member); err != nil {
		t.Fatal(err)
	}
	csr, err := ClusterJoinCSR(member)
	if err != nil {
		t.Fatal(err)
	}
	masterTLS, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	masterSrv := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	masterSrv.TLS = masterTLS
	masterSrv.StartTLS()
	defer masterSrv.Close()
	ca, offer, err := CreateClusterJoinOffer(master, masterSrv.URL, member.State.HostID, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err := JoinClusterPeer(context.Background(), member, masterSrv.URL, ca, offer); err != nil {
		t.Fatal(err)
	}
	memberTLS, err := ClusterPeerTLSConfig(member)
	if err != nil {
		t.Fatal(err)
	}
	memberSrv := httptest.NewUnstartedServer(ClusterPeerHandler(member))
	memberSrv.TLS = memberTLS
	memberSrv.StartTLS()
	defer memberSrv.Close()

	clusterPeerMu.Lock()
	ms, err := loadClusterPeer(master)
	if err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	for i := range ms.Membership.Members {
		if ms.Membership.Members[i].HostID == member.State.HostID {
			ms.Membership.Members[i].PeerOrigin = memberSrv.URL
		}
	}
	err = saveClusterPeer(master, ms)
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	// Without Run, local calls and peer commands and consoles must fail closed.
	if err := RunOnStore(context.Background(), member, func(*Store) {}); !errors.Is(err, ErrPeerAgentUnavailable) {
		t.Fatalf("RunOnStore without Run = %v, want ErrPeerAgentUnavailable", err)
	}
	cmd := protocol.Command{
		OperationID: "fc-op-1",
		Kind:        "vm-power",
		Power: &protocol.VMPowerRequest{
			VMID: "vm-fc-1", ClusterID: member.State.ClusterID, HostID: member.State.HostID, Action: "start",
		},
	}
	if _, _, code, err := PeerForwardHostCommand(context.Background(), master, member.State.HostID, cmd); err == nil || code != http.StatusServiceUnavailable {
		t.Fatalf("PeerForwardHostCommand without Run: code=%d err=%v, want 503", code, err)
	}
	// Prepare a valid unix socket so the console check reaches the pre-hijack Run check.
	sockDir, err := os.MkdirTemp("/tmp", "nex-fc-vnc-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "v.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	origSockFn := consoleSocket
	consoleSocket = func(_ context.Context, _ string) (string, error) { return sockPath, nil }
	defer func() { consoleSocket = origSockFn }()

	if _, code, err := PeerDialConsole(context.Background(), master, member.State.HostID, "kind=vm&vm_id=11111111-1111-4111-8111-111111111111"); err == nil || code != http.StatusServiceUnavailable {
		t.Fatalf("PeerDialConsole without Run: code=%d err=%v, want 503", code, err)
	}

	// Caller cancellation must still wait for an accepted callback to avoid a race.
	// An open peer console closes when Run exits.
	runDone := make(chan struct{})
	peerCmdCh := make(chan ClusterCommandRequest)
	peerCmdReg := &peerCommandRegistration{ch: peerCmdCh, done: runDone}
	peerClusterCommands.Store(member.dir, peerCmdReg)
	defer peerClusterCommands.CompareAndDelete(member.dir, peerCmdReg)
	storeCh := make(chan storeRunRequest)
	storeReg := &storeRunnerRegistration{ch: storeCh, done: runDone}
	storeRunners.Store(member.dir, storeReg)
	defer storeRunners.CompareAndDelete(member.dir, storeReg)

	started := make(chan struct{})
	release := make(chan struct{})
	var runnerWG sync.WaitGroup
	runnerWG.Add(1)
	go func() {
		defer runnerWG.Done()
		for {
			select {
			case req := <-storeCh:
				req.fn(member)
				close(req.done)
			case <-runDone:
				return
			}
		}
	}()

	callCtx, cancelCall := context.WithCancel(context.Background())
	outMap := map[string]string{}
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunOnStore(callCtx, member, func(st *Store) {
			close(started)
			<-release
			outMap["host"] = st.State.HostID
		})
	}()
	<-started
	cancelCall()
	// Give cancel a moment to verify RunOnStore does NOT return while callback is still writing outMap.
	select {
	case err := <-errCh:
		t.Fatalf("RunOnStore returned early before accepted callback finished: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	if err := <-errCh; err != nil {
		t.Fatalf("RunOnStore after accepted callback: %v", err)
	}
	if outMap["host"] != member.State.HostID {
		t.Fatalf("outMap = %+v", outMap)
	}

	// Open a peer VM console while Run is active, then stop Run (close runDone) and verify the console closes.
	stream, code, err := PeerDialConsole(context.Background(), master, member.State.HostID, "kind=vm&vm_id=11111111-1111-4111-8111-111111111111")
	if err != nil || code != http.StatusSwitchingProtocols {
		t.Fatalf("PeerDialConsole with active Run: code=%d err=%v", code, err)
	}
	defer stream.Close()

	close(runDone)
	runnerWG.Wait()
	peerClusterCommands.CompareAndDelete(member.dir, peerCmdReg)
	storeRunners.CompareAndDelete(member.dir, storeReg)

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 16)
		_, rerr := stream.Read(buf)
		readDone <- rerr
	}()
	select {
	case rerr := <-readDone:
		if rerr == nil {
			t.Fatal("expected peer console stream to close when Run stopped")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for peer console to close after Run stopped")
	}

	// After runDone closes, peer commands fail closed with 503 again.
	if _, _, code, err := PeerForwardHostCommand(context.Background(), master, member.State.HostID, cmd); err == nil || code != http.StatusServiceUnavailable {
		t.Fatalf("PeerForwardHostCommand after Run stopped: code=%d err=%v, want 503", code, err)
	}
}
