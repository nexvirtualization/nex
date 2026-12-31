// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func attachChannelConn(hub *statsHub, hostID string, ch *statsChannel, conn net.Conn, onIdle func()) {
	if onIdle == nil {
		onIdle = func() {}
	}
	hub.mu.Lock()
	ch.conn, ch.reader = conn, bufio.NewReader(conn)
	ch.idle = time.AfterFunc(time.Hour, onIdle)
	ch.readyOnce.Do(func() { close(ch.ready) })
	hub.mu.Unlock()
	hub.done(hostID, ch)
}

func openPipedStatsChannel(t *testing.T, hub *statsHub, hostID string, onIdle func()) (*statsChannel, net.Conn) {
	t.Helper()
	controllerConn, hostConn := net.Pipe()
	t.Cleanup(func() { hostConn.Close() })
	ch, _ := hub.open(hostID)
	attachChannelConn(hub, hostID, ch, controllerConn, onIdle)
	t.Cleanup(func() { hub.close(hostID, ch) })
	return ch, hostConn
}

func TestOperationsRelayAuthenticationCompatibilityAndCoreResult(t *testing.T) {
	client := newClient(t)
	host := client.enroll(client.token(client.site(), ""), csr(t))
	certificate := certificate(t, host.CertificatePEM)
	mux := http.NewServeMux()
	client.c.registerOperations(mux)
	path := "/api/v1/hosts/" + host.HostID + "/operations"
	call := func(authenticated bool, method, path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, "https://controller.test"+path, strings.NewReader(body))
		if authenticated {
			request.AddCookie(client.cookie)
			request.Header.Set("Origin", "https://controller.test")
			request.Header.Set("X-CSRF-Token", client.csrf)
		}
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		return response
	}
	if response := call(true, http.MethodPut, "/api/v1/clusters/cluster-example/operations/policy", `{}`); response.Code != http.StatusNotFound {
		t.Fatal("removed notification policy route remains", response.Code)
	}
	if response := call(false, http.MethodGet, path, ""); response.Code != 401 {
		t.Fatal("anonymous operations accepted", response.Code)
	}
	if _, err := client.c.db.Exec("UPDATE account_access SET full_access=0 WHERE username='root'"); err != nil {
		t.Fatal(err)
	}
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, path},
		{http.MethodGet, "/api/v1/clusters/cluster-example/operations"},
		{http.MethodPost, "/api/v1/hosts/" + host.HostID + "/diagnostics"},
		{http.MethodGet, "/api/v1/hosts/" + host.HostID + "/diagnostics/absent"},
	} {
		if response := call(true, route.method, route.path, `{}`); response.Code != 404 {
			t.Fatalf("account without full access accepted %s %s: %d", route.method, route.path, response.Code)
		}
	}
	if _, err := client.c.db.Exec("UPDATE account_access SET full_access=1 WHERE username='root'"); err != nil {
		t.Fatal(err)
	}
	if response := call(true, http.MethodGet, path, ""); response.Code != 409 {
		t.Fatal("old Core lacked an explicit capability refusal", response.Code, response.Body.String())
	}
	now := time.Now().UTC()
	client.call("POST", "/api/v1/agent/report", protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Capabilities: []string{protocol.OperationsCapability}, Inventory: &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30, Checks: []protocol.Check{{Name: "disk", Status: "healthy", ObservedAt: now}}}}, certificate, 200)
	_, hostConn := openPipedStatsChannel(t, &client.c.stats, host.HostID, nil)
	done := make(chan error, 1)
	go func() {
		request, err := http.ReadRequest(bufio.NewReader(hostConn))
		if err != nil {
			done <- err
			return
		}
		if request.Method != http.MethodGet || request.URL.Path != "/operations" {
			done <- fmt.Errorf("wrong Core relay target: %s %s", request.Method, request.URL.Path)
			return
		}
		body, _ := json.Marshal(protocol.OperationsView{HostID: host.HostID, ClusterID: "cluster-example", Freshness: "fresh", ObservedAt: now, Signals: []protocol.OperationalSignal{{ID: "signal-example", Code: "task-failed"}}})
		_, err = fmt.Fprintf(hostConn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		done <- err
	}()
	response := call(true, http.MethodGet, path, "")
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"code":"task-failed"`) {
		t.Fatal("relay did not display the Core result", response.Code, response.Body.String())
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Cancellation while queued must leave another browser's in-flight request alone;
// cancellation after sending must retire the stream before another reply can use it.
func TestOperationsRelayCancellation(t *testing.T) {
	for _, queued := range []bool{true, false} {
		name := "wire"
		if queued {
			name = "queue"
		}
		t.Run(name, func(t *testing.T) {
			client := newClient(t)
			host := client.enroll(client.token(client.site(), ""), csr(t))
			cert := certificate(t, host.CertificatePEM)
			client.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1,
				Capabilities: []string{protocol.OperationsCapability},
				Inventory:    &protocol.Inventory{ObservedAt: time.Now().UTC(), Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30}})
			var entered chan struct{}
			var onIdle func()
			if queued {
				oldIdle := statsIdle
				statsIdle = time.Nanosecond
				t.Cleanup(func() { statsIdle = oldIdle })
				entered = make(chan struct{})
				var once sync.Once
				onIdle = func() { once.Do(func() { close(entered) }) }
			}
			channel, hostConn := openPipedStatsChannel(t, &client.c.stats, host.HostID, onIdle)
			hostConn.SetDeadline(time.Now().Add(5 * time.Second))
			if queued {
				<-channel.query
				defer func() { channel.query <- struct{}{} }()
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			request := httptest.NewRequest(http.MethodGet, "https://controller.test/operations", nil).WithContext(ctx)
			response := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				client.c.relayOperations(response, request, host.HostID, "/operations")
				close(done)
			}()
			if queued {
				// channel.idle.Reset fires right before operationsRequest blocks on channel.query.
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("queued operations relay never reached the channel queue")
				}
			}
			if !queued {
				// Confirm the request actually reached Core before cancelling its response wait.
				if _, err := http.ReadRequest(bufio.NewReader(hostConn)); err != nil {
					t.Fatal(err)
				}
			}
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				hostConn.Close()
				t.Fatal("cancelled operations relay remained blocked")
			}
			if response.Code != http.StatusServiceUnavailable {
				t.Fatalf("cancelled relay status = %d", response.Code)
			}
			client.c.stats.mu.Lock()
			dead := channel.dead
			client.c.stats.mu.Unlock()
			if queued && dead {
				t.Fatal("queued cancellation closed another request's channel")
			}
			if !queued && !dead {
				t.Fatal("interrupted response channel remained reusable")
			}
		})
	}
}

func TestOperationsQueueAndWireShareDeadline(t *testing.T) {
	hub := &statsHub{}
	channel, _ := hub.open("core-example")
	controllerConn, hostConn := net.Pipe()
	channel.conn, channel.reader = controllerConn, bufio.NewReader(controllerConn)
	defer controllerConn.Close()
	defer hostConn.Close()
	hostConn.SetDeadline(time.Now().Add(5 * time.Second))
	<-channel.query
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := channel.operationsRequest(ctx, http.MethodGet, "/operations", nil)
		done <- err
	}()
	// Spend some of the same budget in the queue before Core receives the request.
	time.Sleep(80 * time.Millisecond)
	channel.query <- struct{}{}
	if _, err := http.ReadRequest(bufio.NewReader(hostConn)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("missing timeout for unanswered Core request")
		}
		if elapsed := time.Since(started); elapsed < 100*time.Millisecond || elapsed > 800*time.Millisecond {
			t.Fatal("wire did not retain the queue's deadline", elapsed, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("wire wait started a new budget after queueing")
	}
}

func TestOperationsDoesNotReuseFailedStatsConnection(t *testing.T) {
	oldWait := statsQueryWait
	statsQueryWait = 50 * time.Millisecond
	defer func() { statsQueryWait = oldWait }()
	hub := &statsHub{}
	channel, _ := hub.open("core-example")
	controllerConn, hostConn := net.Pipe()
	channel.conn, channel.reader = controllerConn, bufio.NewReader(controllerConn)
	defer controllerConn.Close()
	defer hostConn.Close()
	hostConn.SetDeadline(time.Now().Add(3 * time.Second))
	statsDone := make(chan error, 1)
	go func() { _, _, _, err := channel.ask("/stats", nil); statsDone <- err }()
	reader := bufio.NewReader(hostConn)
	if _, err := http.ReadRequest(reader); err != nil {
		t.Fatal(err)
	}
	operationDone := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	go func() {
		_, _, err := channel.operationsRequest(ctx, http.MethodPost, "/operations/diagnostics", []byte(`{}`))
		operationDone <- err
	}()
	// Delay hub cleanup deliberately: the query itself must retire the failed stream.
	if request, err := http.ReadRequest(reader); err == nil {
		io.Copy(io.Discard, request.Body)
		late := `{"series":[]}`
		fmt.Fprintf(hostConn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(late), late)
	}
	if err := <-statsDone; err == nil {
		t.Fatal("expected the first stats request to time out")
	}
	if err := <-operationDone; err == nil {
		t.Fatal("policy request consumed a late stats response as success")
	}
}

func TestOperationsBodyAdmissionAndWireShareBudget(t *testing.T) {
	oldBudget, oldWait := operationsRelayTimeout, statsAgentWait
	operationsRelayTimeout, statsAgentWait = 450*time.Millisecond, 500*time.Millisecond
	defer func() { operationsRelayTimeout, statsAgentWait = oldBudget, oldWait }()
	client := newClient(t)
	host := client.enroll(client.token(client.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	client.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1,
		Capabilities: []string{protocol.OperationsCapability},
		Inventory:    &protocol.Inventory{ObservedAt: time.Now().UTC(), Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30}})
	channel, _ := client.c.stats.open(host.HostID)
	defer client.c.stats.close(host.HostID, channel)
	controllerConn, hostConn := net.Pipe()
	defer hostConn.Close()
	hostConn.SetDeadline(time.Now().Add(3 * time.Second))
	body, upload := io.Pipe()
	defer body.Close()
	defer upload.Close()
	request := httptest.NewRequest(http.MethodPost, "https://controller.test/operations/diagnostics", body)
	response := httptest.NewRecorder()
	start := time.Now()
	uploaded := make(chan struct{})
	go func() {
		time.Sleep(350 * time.Millisecond)
		io.WriteString(upload, `{}`)
		upload.Close()
		close(uploaded)
	}()
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		<-uploaded
		attachChannelConn(&client.c.stats, host.HostID, channel, controllerConn, nil)
		if inbound, err := http.ReadRequest(bufio.NewReader(hostConn)); err == nil {
			io.Copy(io.Discard, inbound.Body)
		}
	}()
	client.c.relayOperations(response, request, host.HostID, "/operations/diagnostics")
	elapsed := time.Since(start)
	<-peerDone
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unanswered Core result = %d", response.Code)
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("upload was excluded from total request budget: %s", elapsed)
	}
}
