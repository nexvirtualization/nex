// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bufio"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type blockedConsoleHijacker struct {
	http.ResponseWriter
	entered chan struct{}
	release chan struct{}
}

func (w blockedConsoleHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	close(w.entered)
	<-w.release
	return w.ResponseWriter.(http.Hijacker).Hijack()
}

func consoleTestController(t *testing.T, host string) *Controller {
	t.Helper()
	c := newClient(t).c
	if _, err := c.db.Exec("INSERT INTO sites VALUES('site','Site'); INSERT INTO clusters(id,site_id,name,master_host_id) VALUES('cluster','site','Cluster',''); INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,'cluster','Host')", host); err != nil {
		t.Fatal(err)
	}
	return c
}

type consoleTestServer struct {
	t       *testing.T
	address string
}

func startConsoleServer(t *testing.T, register func(*http.ServeMux)) *consoleTestServer {
	t.Helper()
	mux := http.NewServeMux()
	register(mux)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return &consoleTestServer{t: t, address: strings.TrimPrefix(server.URL, "http://")}
}

func (s *consoleTestServer) dial(request string) (net.Conn, *http.Response) {
	s.t.Helper()
	conn, err := net.Dial("tcp", s.address)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(time.Minute))
	if _, err = io.WriteString(conn, request); err != nil {
		s.t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		s.t.Fatal(err)
	}
	return conn, resp
}

func (s *consoleTestServer) wsRequest(path, origin string) string {
	if origin == "" {
		origin = "https://" + s.address
	}
	return "GET " + path + " HTTP/1.1\r\nHost: " + s.address + "\r\nOrigin: " + origin + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
}

func (s *consoleTestServer) agentRequest(path string) string {
	return "POST " + path + " HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: nex-console\r\nContent-Length: 0\r\n\r\n"
}

func TestConsoleAuthorizationPairingAndRelay(t *testing.T) {
	a := newClient(t)
	site := a.site()
	host := a.enroll(a.token(site, ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	cluster := a.clusterOf(host.HostID)
	vm := "0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b90"
	a.call("POST", "/api/v1/vms/"+vm+"/console", map[string]any{}, nil, 404)
	a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", vm, cluster, host.HostID, "controller", "adopt-1")
	// Host never reported: not fresh.
	read := func(w *httptest.ResponseRecorder) string { return w.Body.String() }
	if body := read(a.call("POST", "/api/v1/vms/"+vm+"/console", map[string]any{}, nil, 409)); !strings.Contains(body, "offline or not reporting") {
		t.Fatal(body)
	}
	sequence := uint64(0)
	report := func(caps []string, state string) protocol.ReportResponse {
		sequence++
		now := time.Now().UTC()
		inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}, VMs: []protocol.VM{{ID: vm, Name: "controller", State: state}}}
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: caps, Inventory: inv})
	}
	report([]string{}, "shut off")
	if body := read(a.call("POST", "/api/v1/vms/"+vm+"/console", map[string]any{}, nil, 409)); !strings.Contains(body, "the VM is not running") {
		t.Fatal(body)
	}
	report([]string{}, "running")
	a.call("POST", "/api/v1/vms/"+vm+"/console", `{"extra":1}`, nil, 400)
	var ticket struct{ Ticket, WebSocket string }
	var raw map[string]any
	read2 := a.call("POST", "/api/v1/vms/"+vm+"/console", map[string]any{}, nil, 201)
	readJSON(t, read2, &raw)
	ticket.Ticket, _ = raw["ticket"].(string)
	ticket.WebSocket, _ = raw["websocket"].(string)
	if ticket.Ticket == "" || ticket.WebSocket != "/api/v1/vms/"+vm+"/console/"+ticket.Ticket || raw["host_id"] != host.HostID {
		t.Fatalf("ticket response %v", raw)
	}
	var audit []protocol.Audit
	readJSON(t, a.call("GET", "/api/v1/audit", nil, nil, 200), &audit)
	if audit[0].Action != "console.open" || audit[0].ResourceID != vm || audit[0].Actor != "root" {
		t.Fatalf("audit %+v", audit[0])
	}
	// The host learns about the request exactly once, on its next report.
	first := report([]string{}, "running")
	if len(first.Consoles) != 1 || first.Consoles[0].Token != ticket.Ticket || first.Consoles[0].VMID != vm {
		t.Fatalf("console request %+v", first.Consoles)
	}
	if again := report([]string{}, "running"); len(again.Consoles) != 0 {
		t.Fatal("console request delivered twice")
	}
	// Hijacking needs a real server: identity is injected the way the middleware would.
	hijackEntered, hijackRelease := make(chan struct{}), make(chan struct{})
	srv := startConsoleServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("GET /api/v1/vms/{id}/console/{ticket}", func(w http.ResponseWriter, r *http.Request) {
			a.c.browserConsole(blockedConsoleHijacker{w, hijackEntered, hijackRelease}, r, "root", "")
		})
		mux.HandleFunc("POST /api/v1/agent/console/{token}", func(w http.ResponseWriter, r *http.Request) { a.c.agentConsole(w, r, host.HostID) })
		mux.HandleFunc("POST /api/v1/other/console/{token}", func(w http.ResponseWriter, r *http.Request) { a.c.agentConsole(w, r, "other-host") })
	})
	defer func() {
		select {
		case <-hijackRelease:
		default:
			close(hijackRelease)
		}
	}()
	if _, resp := srv.dial(srv.wsRequest(ticket.WebSocket, "https://evil.test")); resp.StatusCode != 403 {
		t.Fatalf("cross-origin websocket accepted: %d", resp.StatusCode)
	}
	if _, resp := srv.dial(srv.wsRequest("/api/v1/vms/"+vm+"/console/wrong-ticket", "")); resp.StatusCode != 404 {
		t.Fatalf("unknown ticket accepted: %d", resp.StatusCode)
	}
	if _, resp := srv.dial(srv.agentRequest("/api/v1/other/console/" + ticket.Ticket)); resp.StatusCode != 404 {
		t.Fatalf("another host attached the tunnel: %d", resp.StatusCode)
	}
	// sameOrigin compares against https://host; the plain test server mimics it via Origin.
	browserDone := make(chan *http.Response, 1)
	var browser net.Conn
	go func() {
		conn, resp := srv.dial(srv.wsRequest(ticket.WebSocket, ""))
		browser = conn
		browserDone <- resp
	}()
	tunnel, resp := srv.dial(srv.agentRequest("/api/v1/agent/console/" + ticket.Ticket))
	if resp.StatusCode != 101 {
		t.Fatalf("host tunnel %d", resp.StatusCode)
	}
	select {
	case <-hijackEntered:
	case <-time.After(time.Minute):
		t.Fatal("browser never consumed the host tunnel")
	}
	if _, resp := srv.dial(srv.agentRequest("/api/v1/agent/console/" + ticket.Ticket)); resp.StatusCode != 404 {
		t.Fatalf("second tunnel accepted: %d", resp.StatusCode)
	}
	close(hijackRelease)
	select {
	case resp := <-browserDone:
		if resp.StatusCode != 101 {
			t.Fatalf("browser upgrade %d", resp.StatusCode)
		}
	case <-time.After(time.Minute):
		t.Fatal("browser never paired")
	}
	// Host → browser: raw bytes become one binary frame.
	tunnel.Write([]byte("RFB 003.008\n"))
	frame := make([]byte, 2+12)
	if _, err := io.ReadFull(browser, frame); err != nil || frame[0] != 0x82 || frame[1] != 12 || string(frame[2:]) != "RFB 003.008\n" {
		t.Fatalf("host→browser frame %v %q", err, frame)
	}
	// Browser → host: masked frame payload reaches the tunnel unmasked.
	payload := []byte("RFB 003.008\n")
	mask := []byte{9, 8, 7, 6}
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	browser.Write(append(append([]byte{0x82, 0x80 | byte(len(payload))}, mask...), masked...))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(tunnel, got); err != nil || string(got) != string(payload) {
		t.Fatalf("browser→host relay %v %q", err, got)
	}
	if _, resp := srv.dial(srv.wsRequest(ticket.WebSocket, "")); resp.StatusCode != http.StatusConflict {
		t.Fatalf("consumed ticket reused: %d", resp.StatusCode)
	}
	tunnel.Close()
	if _, err := io.ReadFull(browser, frame[:2]); err != nil || frame[0] != 0x88 {
		t.Fatalf("browser not closed after host tunnel ended: %v %x", err, frame[0])
	}
	browser.Close()
}

func TestConsoleRejectsConcurrentHostTunnelBeforeUpgrade(t *testing.T) {
	c := consoleTestController(t, "host")
	c.consoles.sessions = map[string]*consoleSession{
		"ticket": {hostID: "host", user: "root", expires: time.Now().Add(time.Minute), agent: make(chan net.Conn, 1)},
	}
	entered, release := make(chan struct{}), make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("POST /console/{token}", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test-Block-Hijack") == "1" {
			w = blockedConsoleHijacker{w, entered, release}
		}
		c.agentConsole(w, r, "host")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		c.consoles.mu.Lock()
		c.consoles.sweep(time.Now().Add(2 * time.Minute))
		c.consoles.mu.Unlock()
	}()
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	if _, err := io.WriteString(conn, "POST /console/ticket HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: nex-console\r\nX-Test-Block-Hijack: 1\r\nContent-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(time.Minute):
		t.Fatal("first host tunnel did not reach its upgrade")
	}
	request, err := http.NewRequest(http.MethodPost, server.URL+"/console/ticket", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "nex-console")
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("second host tunnel admitted before the first upgrade: %d", response.StatusCode)
	}
	close(release)
	first, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || first.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("first host tunnel upgrade: response=%v error=%v", first, err)
	}
}

type failingHijacker struct{ http.ResponseWriter }

func (failingHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, errors.New("hijack failed")
}

func TestConsoleHostTunnelRetriesAfterFailedHijack(t *testing.T) {
	c := consoleTestController(t, "host")
	c.consoles.sessions = map[string]*consoleSession{
		"ticket": {hostID: "host", user: "root", expires: time.Now().Add(time.Minute), agent: make(chan net.Conn, 1)},
	}
	req := httptest.NewRequest(http.MethodPost, "/console/ticket", nil)
	req.SetPathValue("token", "ticket")
	w := httptest.NewRecorder()
	c.agentConsole(failingHijacker{w}, req, "host")
	if w.Code != 500 {
		t.Fatalf("failed hijack answered %d", w.Code)
	}
	c.consoles.mu.Lock()
	claimed := c.consoles.sessions["ticket"].agentClaimed
	c.consoles.mu.Unlock()
	if claimed {
		t.Fatal("a failed hijack left the session unclaimable")
	}
}

func readJSON(t *testing.T, w *httptest.ResponseRecorder, out any) { t.Helper(); read(t, w, out) }

func TestConsoleBrowserTimesOutWithoutHost(t *testing.T) {
	c := consoleTestController(t, "h")
	c.consoles.sessions = map[string]*consoleSession{}
	c.consoles.sessions["t"] = &consoleSession{vmID: "vm", hostID: "h", user: "root", expires: time.Now().Add(time.Minute), agent: make(chan net.Conn, 1)}
	old := consoleAgentWait
	consoleAgentWait = 50 * time.Millisecond
	defer func() { consoleAgentWait = old }()
	r := httptest.NewRequest("GET", "https://nex.test/api/v1/vms/vm/console/t", nil)
	r.Header.Set("Origin", "https://nex.test")
	r.SetPathValue("id", "vm")
	r.SetPathValue("ticket", "t")
	w := httptest.NewRecorder()
	c.browserConsole(w, r, "root", "")
	if w.Code != 504 || c.consoles.sessions["t"] != nil {
		t.Fatalf("timeout %d %v", w.Code, c.consoles.sessions)
	}
	// A late tunnel for the abandoned session is refused.
	r = httptest.NewRequest("POST", "https://nex.test/api/v1/agent/console/t", nil)
	r.SetPathValue("token", "t")
	w = httptest.NewRecorder()
	c.agentConsole(w, r, "h")
	if w.Code != 404 {
		t.Fatalf("late tunnel %d", w.Code)
	}
}

func TestHostConsoleTicket(t *testing.T) {
	a := newClient(t)
	site := a.site()
	host := a.enroll(a.token(site, ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	read := func(w *httptest.ResponseRecorder) string { return w.Body.String() }
	if body := read(a.call("POST", "/api/v1/hosts/"+host.HostID+"/console", map[string]any{}, nil, 409)); !strings.Contains(body, "offline or not reporting") {
		t.Fatal(body)
	}
	sequence := uint64(0)
	report := func(caps []string) protocol.ReportResponse {
		sequence++
		now := time.Now().UTC()
		inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}}
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: caps, Inventory: inv})
	}
	report([]string{})
	path := "/api/v1/hosts/" + host.HostID + "/console"
	a.call("POST", path, map[string]any{"terminal": "true"}, nil, 400)
	var raw map[string]any
	readJSON(t, a.call("POST", path, map[string]any{}, nil, 201), &raw)
	ticket, _ := raw["ticket"].(string)
	ws, _ := raw["websocket"].(string)
	if ticket == "" || ws != "/api/v1/hosts/"+host.HostID+"/console/"+ticket || raw["host_id"] != host.HostID {
		t.Fatalf("ticket response %v", raw)
	}
	var audit []protocol.Audit
	readJSON(t, a.call("GET", "/api/v1/audit", nil, nil, 200), &audit)
	if audit[0].Action != "host.console.open" || audit[0].ResourceID != host.HostID {
		t.Fatalf("audit %+v", audit[0])
	}
	if unclaimed := report([]string{}); len(unclaimed.Consoles) != 0 {
		t.Fatalf("unclaimed terminal was delivered: %+v", unclaimed.Consoles)
	}
	claimHostTerminal(a.c, ticket)
	first := report([]string{})
	if len(first.Consoles) != 1 || first.Consoles[0].Token != ticket || first.Consoles[0].VMID != "" || !first.Consoles[0].Terminal {
		t.Fatalf("console request %+v", first.Consoles)
	}
}

func TestHostTerminalDeliverOnlyAfterBrowserClaim(t *testing.T) {
	lab := newManagedLab(t)
	id := lab.host.HostID
	path := "/api/v1/hosts/" + id + "/console"
	otherSite := lab.a.site()
	outside := scopedAccessClient(t, lab.a, "outside", false, accessEntry{
		Scope: accessScope{SiteID: otherSite}, Permissions: []string{"inventory.read", "host.console"},
	})
	terminal := map[string]any{}
	outside.call("POST", path, terminal, nil, 404)
	viewer := scopedAccessClient(t, lab.a, "viewer", false, viewerAt(accessScope{ClusterID: lab.cluster}))
	viewer.call("POST", path, terminal, nil, 403)
	holder := scopedAccessClient(t, lab.a, "holder", false, accessEntry{
		Scope: accessScope{ClusterID: lab.cluster}, Permissions: []string{"inventory.read", "host.console"},
	})

	var issued struct{ Ticket, WebSocket string }
	read(t, holder.call("POST", path, terminal, nil, 201), &issued)
	if got := lab.a.c.consoles.pending(id); len(got) != 0 {
		t.Fatalf("unclaimed terminal was delivered: %+v", got)
	}
	agent := httptest.NewRequest("POST", "/api/v1/agent/console/"+issued.Ticket, nil)
	agent.SetPathValue("token", issued.Ticket)
	w := httptest.NewRecorder()
	lab.a.c.agentConsole(w, agent, id)
	if w.Code != 404 {
		t.Fatalf("unclaimed terminal admitted an agent tunnel: %d", w.Code)
	}

	server := httptest.NewServer(lab.a.c.Handler())
	defer server.Close()
	anotherLogin := lab.a.call("POST", "/api/v1/session", map[string]string{"username": "holder", "password": "a-long-test-password"}, nil, 200).Result().Cookies()[0]
	expectHostTerminalStatus(t, server, issued.WebSocket, anotherLogin, 404)
	browser := dialHostTerminalBrowser(t, server, issued.WebSocket, holder.cookie)
	defer browser.Close()
	// Claim accepts the request headers and leaves HTTP open until Core attaches.
	waitHostTerminalClaim(t, lab, issued.Ticket)
	if got := lab.a.c.consoles.pending(id); len(got) != 0 {
		t.Fatalf("terminal delivered twice: %+v", got)
	}
	expectHostTerminalStatus(t, server, issued.WebSocket, holder.cookie, 409)
	coreSide, controllerSide := net.Pipe()
	defer coreSide.Close()
	lab.a.c.consoles.mu.Lock()
	lab.a.c.consoles.sessions[issued.Ticket].agent <- controllerSide
	lab.a.c.consoles.mu.Unlock()
	coreSide.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(browser)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("browser upgrade: %v %v", resp, err)
	}
	output := []byte{protocol.ConsoleFrameData, 0, 2, 'o', 'k'}
	if _, err := coreSide.Write(output); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2+len(output))
	if _, err := io.ReadFull(reader, got); err != nil || got[0] != 0x82 || int(got[1]) != len(output) || string(got[2:]) != string(output) {
		t.Fatalf("terminal output %v: %v", got, err)
	}
	var pairing, unclaimed struct{ Ticket, WebSocket string }
	read(t, holder.call("POST", path, terminal, nil, 201), &pairing)
	pairingBrowser := dialHostTerminalBrowser(t, server, pairing.WebSocket, holder.cookie)
	defer pairingBrowser.Close()
	waitHostTerminalClaim(t, lab, pairing.Ticket)
	read(t, holder.call("POST", path, terminal, nil, 201), &unclaimed)
	if _, err := lab.a.c.db.Exec("DELETE FROM account_grants WHERE username='holder' AND permission='host.console'"); err != nil {
		t.Fatal(err)
	}
	expectHostTerminalStatus(t, server, unclaimed.WebSocket, holder.cookie, 403)
	lateCore, lateController := net.Pipe()
	defer lateCore.Close()
	lateCore.SetDeadline(time.Now().Add(5 * time.Second))
	lab.a.c.consoles.mu.Lock()
	lab.a.c.consoles.sessions[pairing.Ticket].agent <- lateController
	lab.a.c.consoles.mu.Unlock()
	resp, err = http.ReadResponse(bufio.NewReader(pairingBrowser), nil)
	if err != nil || resp.StatusCode != 403 {
		t.Fatalf("pending terminal not refused after permission was revoked: %v %v", resp, err)
	}
	if _, err := lateCore.Read(got); err != io.EOF {
		t.Fatalf("unpaired terminal tunnel open after permission was revoked: %v", err)
	}
	lab.a.c.recheckConsoles()
	if _, err := coreSide.Read(got); err != io.EOF {
		t.Fatalf("terminal tunnel open after permission was revoked: %v", err)
	}
}

func TestHostTerminalBrowserDisconnectBeforePairing(t *testing.T) {
	lab := newManagedLab(t)
	id := lab.host.HostID
	path := "/api/v1/hosts/" + id + "/console"
	var issued struct{ Ticket, WebSocket string }
	read(t, lab.a.call("POST", path, map[string]any{}, nil, 201), &issued)

	handlerDone := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/hosts/{id}/console/{ticket}", func(w http.ResponseWriter, r *http.Request) {
		defer close(handlerDone)
		lab.a.c.browserConsole(w, r, "root", "")
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	browser := dialHostTerminalBrowser(t, server, issued.WebSocket, lab.a.cookie)
	defer browser.Close()
	waitHostTerminalClaim(t, lab, issued.Ticket)
	browser.Close()
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("browser disconnect did not interrupt tunnel pairing")
	}
	if consoleOpen(lab.a.c, issued.Ticket) {
		t.Fatal("disconnected terminal ticket still open")
	}
}

func waitHostTerminalClaim(t *testing.T, lab *managedLab, ticket string) {
	t.Helper()
	want := []protocol.ConsoleRequest{{Token: ticket, Terminal: true}}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if got := lab.a.c.consoles.pending(lab.host.HostID); len(got) != 0 {
			if !slices.Equal(got, want) {
				t.Fatalf("terminal request %+v, want %+v", got, want)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("browser never claimed terminal")
}

func dialHostTerminalBrowser(t *testing.T, server *httptest.Server, path string, cookie *http.Cookie) net.Conn {
	t.Helper()
	host := strings.TrimPrefix(server.URL, "http://")
	browser, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { browser.Close() })
	browser.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(browser, "GET %s HTTP/1.1\r\nHost: %s\r\nOrigin: https://%s\r\nCookie: %s=%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", path, host, host, cookie.Name, cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	return browser
}

func expectHostTerminalStatus(t *testing.T, server *httptest.Server, path string, cookie *http.Cookie, status int) {
	t.Helper()
	browser := dialHostTerminalBrowser(t, server, path, cookie)
	defer browser.Close()
	resp, err := http.ReadResponse(bufio.NewReader(browser), nil)
	if err != nil || resp.StatusCode != status {
		t.Fatalf("browser handshake: %v %v, want HTTP %d", resp, err, status)
	}
}

func TestConsoleOpenRechecksScopeBeforeAdmit(t *testing.T) {
	lab, vm := accessVMFixture(t)
	scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	if _, err := lab.a.c.db.Exec("DELETE FROM account_grants WHERE username=?", "operator"); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "https://nex.test/api/v1/vms/"+vm.ID+"/console", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	request.SetPathValue("id", vm.ID)
	response := httptest.NewRecorder()
	lab.a.c.openConsole(response, request, "operator", "")
	if response.Code != 403 {
		t.Fatalf("issue without scope: %d %s", response.Code, response.Body.String())
	}
	lab.a.c.consoles.mu.Lock()
	defer lab.a.c.consoles.mu.Unlock()
	for ticket, session := range lab.a.c.consoles.sessions {
		if session.user == "operator" {
			t.Fatalf("scope loss still admitted %s", ticket)
		}
	}
}

func TestConsoleOpenFailsClosedOnConcurrentScopeLoss(t *testing.T) {
	lab, vm := accessVMFixture(t)
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	const workers = 24
	start := make(chan struct{})
	codes := make(chan int, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			request := httptest.NewRequest("POST", "https://nex.test/api/v1/vms/"+vm.ID+"/console", strings.NewReader("{}"))
			request.AddCookie(operator.cookie)
			request.Header.Set("X-CSRF-Token", operator.csrf)
			request.Header.Set("Origin", "https://nex.test")
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			lab.a.c.Handler().ServeHTTP(response, request)
			codes <- response.Code
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		if _, err := lab.a.c.db.Exec("DELETE FROM account_grants WHERE username=?", "operator"); err != nil {
			t.Error(err)
		}
	}()
	close(start)
	wg.Wait()
	close(codes)
	for code := range codes {
		switch code {
		case http.StatusCreated, http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests:
		default:
			t.Fatalf("unexpected console issue status %d", code)
		}
	}
	request := httptest.NewRequest("POST", "https://nex.test/api/v1/vms/"+vm.ID+"/console", strings.NewReader("{}"))
	request.AddCookie(operator.cookie)
	request.Header.Set("X-CSRF-Token", operator.csrf)
	request.Header.Set("Origin", "https://nex.test")
	request.Header.Set("Content-Type", "application/json")
	final := httptest.NewRecorder()
	lab.a.c.Handler().ServeHTTP(final, request)
	if final.Code == http.StatusCreated {
		t.Fatal("console ticket issued after the operator lost cluster scope")
	}
	if final.Code != http.StatusForbidden && final.Code != http.StatusNotFound {
		t.Fatalf("final console issue status %d %s", final.Code, final.Body.String())
	}
}

func TestConsoleAdmitRefusalFairness(t *testing.T) {
	expires := time.Now().Add(time.Minute)
	hub := &consoleHub{sessions: map[string]*consoleSession{}}
	for i := 0; i < consoleAccountLimit; i++ {
		hub.sessions[fmt.Sprintf("owned-%d", i)] = &consoleSession{user: "operator", expires: expires}
	}
	if msg := hub.admitRefusal("operator", false); !strings.Contains(msg, "this account") {
		t.Fatalf("account cap: %q", msg)
	}
	if msg := hub.admitRefusal("other-operator", false); msg != "" {
		t.Fatalf("other account blocked early: %q", msg)
	}
	hub.sessions = map[string]*consoleSession{}
	for i := 0; i < consoleSessionLimit-consoleAdminReserve; i++ {
		hub.sessions[fmt.Sprintf("shared-%d", i)] = &consoleSession{user: fmt.Sprintf("op-%d", i), expires: expires}
	}
	if msg := hub.admitRefusal("late-operator", false); msg == "" || strings.Contains(msg, "this account") {
		t.Fatalf("operator ignored admin reserve: %q", msg)
	}
	if msg := hub.admitRefusal("root", true); msg != "" {
		t.Fatalf("administrator could not use reserved headroom: %q", msg)
	}
	for i := 0; i < consoleAdminReserve; i++ {
		hub.sessions[fmt.Sprintf("admin-%d", i)] = &consoleSession{user: "root", expires: expires}
	}
	if msg := hub.admitRefusal("root", true); !strings.Contains(msg, "too many open console sessions") {
		t.Fatalf("global cap: %q", msg)
	}
}

func TestConsoleSessionFairnessBlocksOperatorAndKeepsRevoke(t *testing.T) {
	lab, vm := accessVMFixture(t)
	operator := scopedAccessClient(t, lab.a, "operator", false, operatorAt(accessScope{ClusterID: lab.cluster}))
	expires := time.Now().Add(time.Minute)
	lab.a.c.consoles.mu.Lock()
	lab.a.c.consoles.sessions = map[string]*consoleSession{}
	for i := 0; i < consoleAccountLimit; i++ {
		lab.a.c.consoles.sessions[fmt.Sprintf("held-%d", i)] = &consoleSession{
			user: "operator", hostID: lab.host.HostID, vmID: vm.ID, expires: expires,
			agent: make(chan net.Conn, 1), done: make(chan struct{}),
		}
	}
	lab.a.c.consoles.mu.Unlock()
	body := operator.call("POST", "/api/v1/vms/"+vm.ID+"/console", map[string]any{}, nil, 429).Body.String()
	if !strings.Contains(body, "Request could not be completed") {
		t.Fatalf("scoped account refusal: %s", body)
	}
	left, right := net.Pipe()
	defer right.Close()
	lab.a.c.consoles.mu.Lock()
	lab.a.c.consoles.sessions["live"] = &consoleSession{
		user: "operator", hostID: lab.host.HostID, vmID: vm.ID, expires: expires,
		tunnel: left, claimed: true, agent: make(chan net.Conn, 1), done: make(chan struct{}),
	}
	lab.a.c.consoles.mu.Unlock()
	lab.a.c.revokeAccountConsoles("operator")
	if _, err := right.Write([]byte("x")); err == nil {
		t.Fatal("revoked live console still writable")
	}
	lab.a.c.consoles.mu.Lock()
	remaining := len(lab.a.c.consoles.sessions)
	lab.a.c.consoles.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("revoke left %d sessions", remaining)
	}
	operator.call("POST", "/api/v1/vms/"+vm.ID+"/console", map[string]any{}, nil, 201)
}

func TestConsoleEndsAtLoginSessionExpiry(t *testing.T) {
	a := newClient(t)
	now := time.Now().Unix()
	if _, err := a.c.db.Exec("INSERT INTO sessions(token,username,csrf,expires,idle_expires) VALUES(?,'root','csrf',?,?)", digest("session"), now+1, now+600); err != nil {
		t.Fatal(err)
	}
	browser, tunnel := net.Pipe()
	defer a.c.closeAtSessionExpiry("session:"+digest("session"), tunnel)()
	browser.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := browser.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("tunnel still open after session expiry: %v", err)
	}
}

func TestForgettingClusterOrSiteClosesItsConsoles(t *testing.T) {
	for _, target := range []string{"cluster", "site"} {
		t.Run(target, func(t *testing.T) {
			a := newClient(t)
			site := a.site()
			host := a.enroll(a.token(site, ""), csr(t))
			browser, tunnel := net.Pipe()
			defer browser.Close()
			a.c.consoles.mu.Lock()
			a.c.consoles.sessions = map[string]*consoleSession{"ticket": {hostID: host.HostID, user: "root", expires: time.Now().Add(time.Minute), agent: make(chan net.Conn, 1), done: make(chan struct{}), tunnel: tunnel}}
			a.c.consoles.mu.Unlock()
			path := "/api/v1/sites/" + site
			if target == "cluster" {
				path = "/api/v1/clusters/" + a.clusterOf(host.HostID)
			}
			a.call("DELETE", path, nil, nil, 200)
			browser.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := browser.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("console left open: %v", err)
			}
		})
	}
}

// credentialOf names a test client's login session as console tickets record it.
func credentialOf(client *testClient) string { return "session:" + digest(client.cookie.Value) }

// claimHostTerminal stands in for the browser that claims a host terminal before delivery.
func claimHostTerminal(c *Controller, ticket string) {
	c.consoles.mu.Lock()
	c.consoles.sessions[ticket].claimed = true
	c.consoles.mu.Unlock()
}

// liveConsole puts an attached console in the hub.
func liveConsole(t *testing.T, c *Controller, ticket string, s *consoleSession) {
	t.Helper()
	browser, tunnel := net.Pipe()
	t.Cleanup(func() { browser.Close() })
	s.expires, s.claimed, s.tunnel, s.agent, s.done = time.Now().Add(time.Minute), true, tunnel, make(chan net.Conn, 1), make(chan struct{})
	c.consoles.mu.Lock()
	if c.consoles.sessions == nil {
		c.consoles.sessions = map[string]*consoleSession{}
	}
	c.consoles.sessions[ticket] = s
	c.consoles.mu.Unlock()
}

func consoleOpen(c *Controller, ticket string) bool {
	c.consoles.mu.Lock()
	defer c.consoles.mu.Unlock()
	return c.consoles.sessions[ticket] != nil
}

func TestConsoleRecheckByPermission(t *testing.T) {
	lab, vm := accessVMFixture(t)
	scope := accessScope{ClusterID: lab.cluster}
	keeper := scopedAccessClient(t, lab.a, "keeper", false, operatorAt(scope))
	loser := scopedAccessClient(t, lab.a, "loser", false, accessEntry{Scope: scope, Permissions: append(slices.Clone(operatorPermissions), "host.console")})
	liveConsole(t, lab.a.c, "keeper-vm", &consoleSession{user: "keeper", credential: credentialOf(keeper), vmID: vm.ID, hostID: lab.host.HostID})
	liveConsole(t, lab.a.c, "loser-vm", &consoleSession{user: "loser", credential: credentialOf(loser), vmID: vm.ID, hostID: lab.host.HostID})
	liveConsole(t, lab.a.c, "loser-host", &consoleSession{user: "loser", credential: credentialOf(loser), hostID: lab.host.HostID})
	lab.a.c.recheckConsoles()
	for _, ticket := range []string{"keeper-vm", "loser-vm", "loser-host"} {
		if !consoleOpen(lab.a.c, ticket) {
			t.Fatalf("%s closed while its permission holds", ticket)
		}
	}
	if _, err := lab.a.c.db.Exec("DELETE FROM account_grants WHERE username='loser' AND permission='vm.console'"); err != nil {
		t.Fatal(err)
	}
	lab.a.c.recheckConsoles()
	if consoleOpen(lab.a.c, "loser-vm") {
		t.Fatal("VM console stayed open without vm.console")
	}
	if !consoleOpen(lab.a.c, "keeper-vm") || !consoleOpen(lab.a.c, "loser-host") {
		t.Fatal("a console whose own permission holds was closed")
	}
	// A log stream needs app.read; an application shell needs app.console.
	reader := scopedAccessClient(t, lab.a, "reader", false, accessEntry{Scope: scope, Permissions: []string{"inventory.read", "app.read"}})
	app := protocol.AppConsole{AppID: "0b5f3c1e-6a2d-4f0e-9c1b-000000000001"}
	logs := app
	logs.Logs = &protocol.AppLogFollow{}
	liveConsole(t, lab.a.c, "reader-logs", &consoleSession{user: "reader", credential: credentialOf(reader), hostID: lab.host.HostID, app: &logs})
	liveConsole(t, lab.a.c, "reader-shell", &consoleSession{user: "reader", credential: credentialOf(reader), hostID: lab.host.HostID, app: &app})
	lab.a.c.recheckConsoles()
	if !consoleOpen(lab.a.c, "reader-logs") || consoleOpen(lab.a.c, "reader-shell") {
		t.Fatalf("log stream open %v, shell open %v", consoleOpen(lab.a.c, "reader-logs"), consoleOpen(lab.a.c, "reader-shell"))
	}
}

func TestHostConsoleNeedsHostConsolePermission(t *testing.T) {
	lab := newManagedLab(t)
	scope := accessScope{ClusterID: lab.cluster}
	path := "/api/v1/hosts/" + lab.host.HostID + "/console"
	scopedAccessClient(t, lab.a, "viewer", false, viewerAt(scope)).call("POST", path, map[string]any{}, nil, 403)
	scopedAccessClient(t, lab.a, "vm-operator", false, operatorAt(scope)).call("POST", path, map[string]any{}, nil, 403)
	holder := scopedAccessClient(t, lab.a, "holder", false, accessEntry{Scope: scope, Permissions: []string{"inventory.read", "host.console"}})
	var ticket struct{ Ticket string }
	read(t, holder.call("POST", path, map[string]any{}, nil, 201), &ticket)
	lab.a.c.consoles.mu.Lock()
	s := lab.a.c.consoles.sessions[ticket.Ticket]
	lab.a.c.consoles.mu.Unlock()
	if s == nil || s.credential != credentialOf(holder) {
		t.Fatalf("ticket not bound to the issuing session: %+v", s)
	}
	// The host connects first; a valid pairing then fails only at the WebSocket upgrade.
	browser, tunnel := net.Pipe()
	defer browser.Close()
	s.agent <- tunnel
	r := httptest.NewRequest("GET", "https://nex.test"+path+"/"+ticket.Ticket, nil)
	r.Header.Set("Origin", "https://nex.test")
	r.AddCookie(holder.cookie)
	r.SetPathValue("id", lab.host.HostID)
	r.SetPathValue("ticket", ticket.Ticket)
	w := httptest.NewRecorder()
	lab.a.c.browserConsole(w, r, "holder", "")
	if w.Code != 400 {
		t.Fatalf("host.console holder could not pair: %d %s", w.Code, w.Body.String())
	}
	liveConsole(t, lab.a.c, "held", &consoleSession{user: "holder", credential: credentialOf(holder), hostID: lab.host.HostID})
	lab.a.c.recheckConsoles()
	if !consoleOpen(lab.a.c, "held") {
		t.Fatal("host console closed while host.console holds")
	}
	if _, err := lab.a.c.db.Exec("DELETE FROM account_grants WHERE username='holder' AND permission='host.console'"); err != nil {
		t.Fatal(err)
	}
	lab.a.c.recheckConsoles()
	if consoleOpen(lab.a.c, "held") {
		t.Fatal("host console stayed open without host.console")
	}
}

func TestLogoutRevokesOnlyThatSessionsConsoles(t *testing.T) {
	a := newClient(t)
	site := a.site()
	host := a.enroll(a.token(site, ""), csr(t))
	other := &testClient{t: t, c: a.c, cookie: &http.Cookie{Name: "__Host-nex_session", Value: random()}, csrf: random()}
	if _, err := a.c.db.Exec("INSERT INTO sessions(token,username,csrf,expires,idle_expires) VALUES(?,'root',?,?,?)", digest(other.cookie.Value), other.csrf, time.Now().Add(time.Hour).Unix(), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	liveConsole(t, a.c, "this", &consoleSession{user: "root", credential: credentialOf(a), hostID: host.HostID})
	liveConsole(t, a.c, "other", &consoleSession{user: "root", credential: credentialOf(other), hostID: host.HostID})
	a.call("DELETE", "/api/v1/session", nil, nil, 200)
	if consoleOpen(a.c, "this") {
		t.Fatal("logout left its own console open")
	}
	if !consoleOpen(a.c, "other") {
		t.Fatal("logout closed another session's console")
	}
}
