// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// An application console goes to the host the master reports the chosen copy on, for
// administrators only, and pairs through the console hub like the VM and host consoles.
func TestAppConsoleRoutesToTheCopysHostAndPairs(t *testing.T) {
	l := newAppsLab(t)
	const task = "x1y2z3a4b5c6d7e8f9g0h1i2j"
	l.master.inv.Managed.Apps.Applications[0].Copies = []protocol.AppCopy{{Task: task, Service: "web", HostID: l.member.id}}
	l.send(&l.master, nil)
	path := l.appsPath("/" + labAppID + "/console")
	refusal := func(body any, want int, text string) {
		t.Helper()
		if got := l.a.call("POST", path, body, nil, want).Body.String(); !strings.Contains(got, text) {
			t.Fatalf("refusal %q, want %q", got, text)
		}
	}
	refusal(map[string]any{"task": task, "command": "sh\x00"}, 400, "printable ASCII")
	refusal(map[string]any{"task": task, "user": "root; id"}, 400, "name or number")
	refusal(map[string]any{"task": "../etc"}, 400, "choose a container")
	refusal(map[string]any{"task": task, "extra": 1}, 400, "")
	l.a.call("POST", l.appsPath("/0b5f3c1e-6a2d-4f0e-9c1b-000000000000/console"), map[string]any{"task": task}, nil, 404)
	refusal(map[string]any{"task": "othertask"}, 409, "not running now")
	// Just after Core restarts, or while Docker does not answer it, no copy is known.
	observed := l.master.inv.Managed.Apps
	for _, unknown := range []func(*protocol.AppsReport){
		func(r *protocol.AppsReport) { r.Unobserved = true },
		func(r *protocol.AppsReport) { r.Applications[0].State = protocol.AppStateUnknown },
	} {
		report := *observed
		report.Applications = slices.Clone(observed.Applications)
		report.Applications[0].Copies = nil
		unknown(&report)
		l.master.inv.Managed.Apps = &report
		l.send(&l.master, nil)
		refusal(map[string]any{"task": task}, 409, "has not seen what this application runs yet")
	}
	l.master.inv.Managed.Apps = observed
	l.send(&l.master, nil)
	l.send(&l.member, nil)
	l.a.c.mu.Lock()
	delete(l.a.c.seen, l.member.id)
	l.a.c.mu.Unlock()
	refusal(map[string]any{"task": task}, 409, "offline or not reporting")
	l.send(&l.member, nil)
	if _, err := l.a.c.db.Exec("UPDATE account_access SET full_access=0 WHERE username='root'"); err != nil {
		t.Fatal(err)
	}
	refusal(map[string]any{"task": task}, 404, "resource not found")
	if _, err := l.a.c.db.Exec("UPDATE account_access SET full_access=1 WHERE username='root'"); err != nil {
		t.Fatal(err)
	}

	var ticket struct{ Ticket, WebSocket string }
	read(t, l.a.call("POST", path, map[string]any{"task": task, "command": "/bin/sh", "user": "1000"}, nil, 201), &ticket)
	var raw map[string]any
	read(t, l.a.call("POST", path, map[string]any{"task": task, "command": "/bin/sh -c 'echo command-secret'", "user": "private-user"}, nil, 201), &raw)
	if raw["host_id"] != l.member.id || raw["app_id"] != labAppID || ticket.WebSocket != path+"/"+ticket.Ticket {
		t.Fatalf("ticket %+v %v", ticket, raw)
	}
	var audit []protocol.Audit
	read(t, l.a.call("GET", "/api/v1/audit", nil, nil, 200), &audit)
	if audit[1].Action != "app.console.open" || audit[1].ResourceID != labAppID || !strings.Contains(audit[1].Detail, task) || !strings.Contains(audit[1].Detail, "web") || !strings.Contains(audit[1].Detail, l.member.id) {
		t.Fatalf("audit %+v", audit[1])
	}
	for _, entry := range audit {
		if entry.Action == "app.console.open" && (strings.Contains(entry.Detail, "command") || strings.Contains(entry.Detail, "/bin/sh") || strings.Contains(entry.Detail, "private-user") || strings.Contains(entry.Detail, "1000")) {
			t.Fatalf("audit retained command or entered user: %+v", entry)
		}
	}
	// An issued ticket cannot run its command until a browser claims it.
	if response := l.send(&l.master, nil); len(response.Consoles) != 0 {
		t.Fatalf("the master was asked: %+v", response.Consoles)
	}
	if response := l.send(&l.member, nil); len(response.Consoles) != 0 {
		t.Fatalf("unclaimed commands delivered: %+v", response.Consoles)
	}

	srv := startConsoleServer(t, func(mux *http.ServeMux) {
		browse := func(w http.ResponseWriter, r *http.Request) { l.a.c.browserConsole(w, r, "root", "") }
		mux.HandleFunc("GET /api/v1/clusters/{id}/apps/{app_id}/console/{ticket}", browse)
		mux.HandleFunc("GET /api/v1/hosts/{id}/console/{ticket}", browse)
		mux.HandleFunc("POST /api/v1/agent/console/{token}", func(w http.ResponseWriter, r *http.Request) { l.a.c.agentConsole(w, r, l.member.id) })
	})
	// The ticket opens only this application's console.
	if _, resp := srv.dial(srv.wsRequest("/api/v1/hosts/"+l.member.id+"/console/"+ticket.Ticket, "")); resp.StatusCode != 404 {
		t.Fatalf("app ticket opened the host console: %d", resp.StatusCode)
	}
	if _, resp := srv.dial(srv.wsRequest(l.appsPath("/0b5f3c1e-6a2d-4f0e-9c1b-000000000000/console/"+ticket.Ticket), "")); resp.StatusCode != 404 {
		t.Fatalf("app ticket opened another application: %d", resp.StatusCode)
	}
	if _, resp := srv.dial(srv.agentRequest("/api/v1/agent/console/" + ticket.Ticket)); resp.StatusCode != 404 {
		t.Fatalf("unclaimed host tunnel %d", resp.StatusCode)
	}
	browser, resp := srv.dial(srv.wsRequest(ticket.WebSocket, ""))
	if resp.StatusCode != 101 {
		t.Fatalf("browser upgrade %d", resp.StatusCode)
	}
	// Only the claimed ticket goes to the member that runs this copy, once.
	response := l.send(&l.member, nil)
	if len(response.Consoles) != 1 {
		t.Fatalf("member consoles %+v", response.Consoles)
	}
	request := response.Consoles[0]
	if request.Token != ticket.Ticket || request.VMID != "" || request.App == nil || request.App.AppID != labAppID || request.App.Task != task || request.App.Command != "/bin/sh" || request.App.User != "1000" {
		t.Fatalf("console request %+v", request)
	}
	if again := l.send(&l.member, nil); len(again.Consoles) != 0 {
		t.Fatal("console request delivered twice")
	}
	tunnel, resp := srv.dial(srv.agentRequest("/api/v1/agent/console/" + ticket.Ticket))
	if resp.StatusCode != 101 {
		t.Fatalf("host tunnel %d", resp.StatusCode)
	}
	// Console frames pass through unchanged: an output frame to the browser...
	output := []byte{protocol.ConsoleFrameData, 0, 3, 'o', 'k', '\n'}
	tunnel.Write(output)
	got := make([]byte, 2+len(output))
	if _, err := io.ReadFull(browser, got); err != nil || got[0] != 0x82 || int(got[1]) != len(output) || string(got[2:]) != string(output) {
		t.Fatalf("host→browser %v %v", err, got)
	}
	// ...and a resize frame to the host.
	resize := []byte{protocol.ConsoleFrameResize, 0, 4, 0, 120, 0, 40}
	mask := []byte{1, 2, 3, 4}
	masked := make([]byte, len(resize))
	for i := range resize {
		masked[i] = resize[i] ^ mask[i%4]
	}
	browser.Write(append(append([]byte{0x82, 0x80 | byte(len(resize))}, mask...), masked...))
	got = make([]byte, len(resize))
	if _, err := io.ReadFull(tunnel, got); err != nil || string(got) != string(resize) {
		t.Fatalf("browser→host %v %v", err, got)
	}
	tunnel.Close()
	if _, err := io.ReadFull(browser, got[:2]); err != nil || got[0] != 0x88 {
		t.Fatalf("browser not closed after the host ended the console: %v %x", err, got[0])
	}
	browser.Close()
}

func TestAppConsoleRefusedBrowsersNeverDeliverCommands(t *testing.T) {
	l := newAppsLab(t)
	oldWait := consoleAgentWait
	consoleAgentWait = 10 * time.Millisecond
	t.Cleanup(func() { consoleAgentWait = oldWait })
	for _, scenario := range []struct {
		name   string
		status int
	}{
		{"unclaimed", 0}, {"disabled account", 403}, {"downgraded account", 403},
		{"revoked session", 403}, {"revoked ticket", 404}, {"revoked host", 404},
		{"wrong user", 404}, {"bad origin", 403}, {"missing upgrade", 400}, {"bad websocket key", 400},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			if _, err := l.a.c.db.Exec("UPDATE account_access SET disabled=0,full_access=1 WHERE username='root'"); err != nil {
				t.Fatal(err)
			}
			if _, err := l.a.c.db.Exec("UPDATE hosts SET revoked=0 WHERE id=?", l.member.id); err != nil {
				t.Fatal(err)
			}
			l.a.c.revokeAccountConsoles("root")
			s := &consoleSession{hostID: l.member.id, user: "root", credential: credentialOf(l.a), app: &protocol.AppConsole{AppID: labAppID, Task: "x1y2z3a4b5c6d7e8f9g0h1i2j", Command: "/bin/sh -c 'echo command-secret'"}}
			ticket, ok := l.a.c.issueConsole(httptest.NewRecorder(), true, s)
			if !ok {
				t.Fatal("ticket refused")
			}
			r := httptest.NewRequest("GET", "https://controller.example.test/console", nil)
			r.SetPathValue("id", l.master.cluster)
			r.SetPathValue("app_id", labAppID)
			r.SetPathValue("ticket", ticket)
			r.Header.Set("Origin", "https://controller.example.test")
			r.Header.Set("Upgrade", "websocket")
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Sec-WebSocket-Version", "13")
			r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			user := "root"
			var err error
			switch scenario.name {
			case "disabled account":
				_, err = l.a.c.db.Exec("UPDATE account_access SET disabled=1 WHERE username='root'")
			case "downgraded account":
				_, err = l.a.c.db.Exec("UPDATE account_access SET full_access=0 WHERE username='root'")
			case "revoked session":
				s.credential = "session:" + digest("revoked-login")
			case "revoked ticket":
				l.a.c.revokeAccountConsoles("root")
			case "revoked host":
				_, err = l.a.c.db.Exec("UPDATE hosts SET revoked=1 WHERE id=?", l.member.id)
			case "wrong user":
				user = "someone-else"
			case "bad origin":
				r.Header.Set("Origin", "https://other.example.test")
			case "missing upgrade":
				r.Header.Del("Upgrade")
			case "bad websocket key":
				r.Header.Set("Sec-WebSocket-Key", "invalid")
			}
			if err != nil {
				t.Fatal(err)
			}
			if scenario.status != 0 {
				w := httptest.NewRecorder()
				l.a.c.browserConsole(w, r, user, "")
				if w.Code != scenario.status {
					t.Fatalf("browser status %d: %s", w.Code, w.Body.String())
				}
			}
			if pending := l.a.c.consoles.pending(l.member.id); len(pending) != 0 {
				t.Fatalf("refused browser delivered commands: %+v", pending)
			}
			w := httptest.NewRecorder()
			r = httptest.NewRequest("POST", "/console", nil)
			r.SetPathValue("token", ticket)
			l.a.c.agentConsole(w, r, l.member.id)
			if w.Code != 404 {
				t.Fatalf("host connected a refused browser's ticket: %d", w.Code)
			}
		})
	}
}

// A log stream pairs like an application console, on its own route only, reaches the master only
// after the browser connects, and ends the host's tunnel when the browser leaves.
func TestAppLogStreamPairsOnItsRouteAndEndsWithTheBrowser(t *testing.T) {
	l := newAppsLab(t)
	l.send(&l.master, nil)
	var ticket struct{ Ticket, WebSocket string }
	read(t, l.a.call("POST", l.appsPath("/"+labAppID+"/logs/follow"), map[string]any{"service": "web", "lines": 100}, nil, 201), &ticket)
	terminal, ok := l.a.c.issueConsole(httptest.NewRecorder(), true, &consoleSession{hostID: l.master.id, user: "root", credential: credentialOf(l.a), app: &protocol.AppConsole{AppID: labAppID, Task: "x1y2z3a4b5c6d7e8f9g0h1i2j"}})
	if !ok {
		t.Fatal("terminal ticket refused")
	}

	srv := startConsoleServer(t, func(mux *http.ServeMux) {
		browse := func(w http.ResponseWriter, r *http.Request) { l.a.c.browserConsole(w, r, "root", "") }
		mux.HandleFunc("GET /api/v1/clusters/{id}/apps/{app_id}/console/{ticket}", browse)
		mux.HandleFunc("GET /api/v1/clusters/{id}/apps/{app_id}/logs/follow/{ticket}", browse)
		mux.HandleFunc("POST /api/v1/agent/console/{token}", func(w http.ResponseWriter, r *http.Request) { l.a.c.agentConsole(w, r, l.master.id) })
	})
	if _, resp := srv.dial(srv.wsRequest(l.appsPath("/"+labAppID+"/console/"+ticket.Ticket), "")); resp.StatusCode != 404 {
		t.Fatalf("log ticket opened a terminal: %d", resp.StatusCode)
	}
	if _, resp := srv.dial(srv.wsRequest(l.appsPath("/"+labAppID+"/logs/follow/"+terminal), "")); resp.StatusCode != 404 {
		t.Fatalf("terminal ticket opened a log stream: %d", resp.StatusCode)
	}
	if _, resp := srv.dial(srv.wsRequest(l.appsPath("/0b5f3c1e-6a2d-4f0e-9c1b-000000000000/logs/follow/"+ticket.Ticket), "")); resp.StatusCode != 404 {
		t.Fatalf("log ticket opened another application: %d", resp.StatusCode)
	}
	if response := l.send(&l.master, nil); len(response.Consoles) != 0 {
		t.Fatalf("refused browsers delivered: %+v", response.Consoles)
	}
	browser, resp := srv.dial(srv.wsRequest(ticket.WebSocket, ""))
	if resp.StatusCode != 101 {
		t.Fatalf("browser upgrade %d", resp.StatusCode)
	}
	response := l.send(&l.master, nil)
	if len(response.Consoles) != 1 {
		t.Fatalf("master consoles %+v", response.Consoles)
	}
	request := response.Consoles[0]
	if request.Token != ticket.Ticket || request.App == nil || request.App.AppID != labAppID || request.App.Task != "" || request.App.Logs == nil || request.App.Logs.Service != "web" || request.App.Logs.Lines != 100 {
		t.Fatalf("log request %+v", request)
	}
	if _, resp := srv.dial(srv.wsRequest(ticket.WebSocket, "")); resp.StatusCode != 409 {
		t.Fatalf("log ticket reused: %d", resp.StatusCode)
	}
	tunnel, resp := srv.dial(srv.agentRequest("/api/v1/agent/console/" + ticket.Ticket))
	if resp.StatusCode != 101 {
		t.Fatalf("host tunnel %d", resp.StatusCode)
	}
	output := []byte{protocol.ConsoleFrameData, 0, 3, 'o', 'k', '\n'}
	tunnel.Write(output)
	got := make([]byte, 2+len(output))
	if _, err := io.ReadFull(browser, got); err != nil || got[0] != 0x82 || string(got[2:]) != string(output) {
		t.Fatalf("host→browser %v %v", err, got)
	}
	// The browser leaving closes the host's tunnel, which stops its log readers.
	browser.Close()
	if _, err := io.ReadAll(tunnel); err != nil {
		t.Fatalf("tunnel left open: %v", err)
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		l.a.c.consoles.mu.Lock()
		_, open := l.a.c.consoles.sessions[ticket.Ticket]
		l.a.c.consoles.mu.Unlock()
		if !open {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("log session kept after the browser left")
		}
	}
}
