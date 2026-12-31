// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"encoding/json"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestStatsRelay(t *testing.T) {
	oldWait, oldQuery := statsAgentWait, statsQueryWait
	defer func() { statsAgentWait, statsQueryWait = oldWait, oldQuery }()
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	cluster := a.clusterOf(host.HostID)
	vm := "0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b90"
	path := "/api/v1/vms/" + vm + "/stats?range=24h"

	cookie := a.cookie
	a.cookie = nil
	a.call("GET", path, nil, nil, 401)
	a.cookie = cookie
	a.call("GET", path, nil, nil, 404)
	a.c.db.Exec("INSERT INTO appliances VALUES(?,?,?,?,?)", vm, cluster, host.HostID, "controller", "adopt-1")
	a.call("GET", path, nil, nil, 409) // never reported: stale
	sequence := uint64(0)
	report := func(caps ...string) protocol.ReportResponse {
		sequence++
		now := time.Now().UTC()
		inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}}
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: append([]string{}, caps...), Inventory: inv})
	}
	report()
	if body := a.call("GET", "/api/v1/vms/"+vm+"/stats?range=2d", nil, nil, 400).Body.String(); !strings.Contains(body, "live") {
		t.Fatal(body)
	}
	a.call("GET", "/api/v1/hosts/nope/stats?range=10m", nil, nil, 404)

	s := newStatsRelay(t, a, host.HostID, func() protocol.ReportResponse { return report() })

	// The host never dials.
	statsAgentWait = 100 * time.Millisecond
	done := s.query(path)
	s.token()
	if again := report().StatsChannels; len(again) != 0 {
		t.Fatal("stats channel delivered twice")
	}
	s.result(done, 503)
	statsAgentWait = 5 * time.Second

	// answer serves one query the way a Core agent would.
	answer := func(status int) {
		req, err := http.ReadRequest(s.reader)
		if err != nil {
			t.Error(err)
			return
		}
		q := req.URL.Query()
		body := `{"error":"not found"}`
		if status == 200 {
			b, _ := json.Marshal(protocol.StatsHistory{Object: q.Get("object"), ID: q.Get("id"), Range: q.Get("range"), StepSeconds: 60, Start: time.Now().UTC(), Series: []protocol.StatsSeries{{Key: "cpu.total", Group: "cpu", Label: "CPU", Unit: "percent", Values: make([]*float64, 1440)}}})
			body = string(b)
		}
		fmt.Fprintf(s.conn, "HTTP/1.1 %d X\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
	}

	done = s.query(path)
	tok := s.token()
	if _, _, code := s.dial("/api/v1/other/stats/" + tok); code != 404 {
		t.Fatalf("another host attached the channel: %d", code)
	}
	if _, _, code := s.dial("/api/v1/agent/stats/wrong"); code != 404 {
		t.Fatalf("unknown token attached: %d", code)
	}
	s.connect(tok)
	answer(200)
	var history protocol.StatsHistory
	read(t, s.result(done, 200), &history)
	if history.ID != vm || history.HostID != host.HostID || history.Range != "24h" || len(history.Series) != 1 {
		t.Fatalf("history %+v", history)
	}
	// A second query reuses the open channel: no new request reaches the host.
	done = s.query(path)
	answer(404)
	s.result(done, 404)
	if got := report().StatsChannels; len(got) != 0 {
		t.Fatalf("open channel requested again: %+v", got)
	}
	if _, _, code := s.dial("/api/v1/agent/stats/" + tok); code != 404 {
		t.Fatalf("second connection attached: %d", code)
	}

	// A host that stops answering times out, and the next query opens a new channel.
	statsQueryWait = 100 * time.Millisecond
	s.result(s.query(path), 504)
	statsQueryWait = 5 * time.Second
	done = s.query("/api/v1/hosts/" + host.HostID + "/stats?range=10m")
	next := s.token()
	if next == tok {
		t.Fatal("closed channel token reused")
	}
	s.connect(next)
	req := s.answer(200, `{"object":"host","range":"10m","step_seconds":5,"start":"2026-09-16T00:00:00Z","series":[]}`)
	if req.URL.Query().Get("object") != "host" || req.URL.Query().Has("id") {
		t.Fatalf("host query %v", req)
	}
	read(t, s.result(done, 200), &history)
	if history.Object != "host" || history.ID != host.HostID || history.HostID != host.HostID {
		t.Fatalf("host history %+v", history)
	}
	// A reused channel the agent closed is replaced transparently, not reported as 502.
	done = s.reconnect(path)
	answer(200)
	s.result(done, 200)

	// Live queries ride the same channel: step 1, exactly 120 points.
	livePath := "/api/v1/vms/" + vm + "/stats?range=live"
	points := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("1,", n), ",") + "]" }
	live := func(n int) string {
		return `{"object":"vm","id":"` + vm + `","range":"live","step_seconds":1,"start":"2026-09-16T00:00:00Z","series":[{"key":"cpu.total","group":"cpu","label":"CPU","unit":"percent","values":` + points(n) + `}]}`
	}
	done = s.query(livePath)
	s.answer(200, live(120))
	read(t, s.result(done, 200), &history)
	if history.Range != "live" || history.StepSeconds != 1 || len(history.Series[0].Values) != 120 {
		t.Fatalf("live history %+v", history)
	}
	done = s.query(livePath)
	s.answer(429, `{"error":"live sampling limit reached (8 objects)"}`)
	if body := s.result(done, 429).Body.String(); !strings.Contains(body, "live sampling limit reached (8 objects)") {
		t.Fatal(body)
	}
	// A host message too long or unprintable to show an operator is replaced.
	for _, message := range []string{strings.Repeat("x", 201), "limit\u001b[31m reached"} {
		done = s.query(livePath)
		s.answerJSON(429, map[string]string{"error": message})
		if body := s.result(done, 429).Body.String(); !strings.Contains(body, "already sampling its maximum number of objects") {
			t.Fatal(body)
		}
	}
	done = s.query(livePath)
	s.answer(200, live(121))
	s.result(done, 502)
	// A short series breaks the one-value-per-step contract as well.
	done = s.query(livePath)
	s.answer(200, live(3))
	s.result(done, 502)
	// The channel survives the refusals: the next query needs no new channel request.
	done = s.query(livePath)
	s.answer(200, live(120))
	s.result(done, 200)

	// A reply that breaks the contract is refused, not relayed.
	done = s.query(path)
	s.answer(200, `{"object":"vm","id":"someone-else","range":"24h","step_seconds":60,"series":[]}`)
	s.result(done, 502)

	// A fresh channel's endless header is cut off at the byte bound: 502, not memory growth.
	done = s.reconnect(path)
	go func() {
		http.ReadRequest(s.reader)
		fmt.Fprint(s.conn, "HTTP/1.1 200 OK\r\n")
		line := "X-Filler: " + strings.Repeat("a", 1000) + "\r\n"
		for i := 0; i < 5000; i++ {
			if _, err := fmt.Fprint(s.conn, line); err != nil {
				return
			}
		}
	}()
	s.result(done, 502)
}

// An earlier waiter's timeout must not end a later waiter's own wait on the same channel.
func TestStatsWaitersKeepTheirOwnDeadline(t *testing.T) {
	c := &Controller{}
	first, _ := c.stats.open("h")
	second, _ := c.stats.open("h")
	if first != second {
		t.Fatal("waiters did not share the pending channel")
	}
	if c.stats.done("h", first) {
		t.Fatal("unattached channel reported attached")
	}
	select {
	case <-second.ready:
		t.Fatal("later waiter woken by an earlier timeout")
	default:
	}
	if got := c.stats.pending("h"); len(got) != 1 {
		t.Fatalf("pending channel lost: %+v", got)
	}
	// The last waiter closes it once the full wait has passed since it was opened.
	second.opened = time.Now().Add(-statsAgentWait)
	if c.stats.done("h", second) {
		t.Fatal("unattached channel reported attached")
	}
	select {
	case <-second.ready:
	default:
		t.Fatal("last waiter did not close the unattached channel")
	}
	if c.stats.channels["h"] != nil {
		t.Fatal("closed channel still registered")
	}

	// A waiter that gives up early leaves the channel for a late dial, and it goes once the full
	// wait has passed with no dial.
	oldWait := statsAgentWait
	statsAgentWait = 50 * time.Millisecond
	t.Cleanup(func() { statsAgentWait = oldWait })
	early, _ := c.stats.open("h")
	c.stats.done("h", early)
	c.stats.mu.Lock()
	kept := c.stats.channels["h"] == early
	c.stats.mu.Unlock()
	if !kept {
		t.Fatal("an early give-up closed the channel")
	}
	select {
	case <-early.ready:
	case <-time.After(time.Second):
		t.Fatal("a never-dialled channel was kept")
	}
	c.stats.mu.Lock()
	registered := c.stats.channels["h"] != nil
	c.stats.mu.Unlock()
	if registered {
		t.Fatal("a never-dialled channel is still registered")
	}
}

// Application usage rides the same stats channel: the latest sample and each host's part of an
// application's history, both read from the host and kept by no one.
func TestAppUsageRelay(t *testing.T) {
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	app := "0f3f7a86-1d0e-4e3c-a1a4-7c5d3f1e2b90"
	usagePath := "/api/v1/hosts/" + host.HostID + "/apps/usage"
	statsPath := "/api/v1/hosts/" + host.HostID + "/apps/" + app + "/stats?range=24h"
	sequence := uint64(0)
	report := func(caps ...string) protocol.ReportResponse {
		sequence++
		now := time.Now().UTC()
		inv := &protocol.Inventory{ObservedAt: now, Hostname: "core", CPUCount: 4, MemoryBytes: 8 << 30, Checks: []protocol.Check{{Name: "libvirt", Status: "healthy", ObservedAt: now}}}
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: append([]string{}, caps...), Inventory: inv})
	}
	a.call("GET", "/api/v1/hosts/nope/apps/usage", nil, nil, 404)
	report()
	a.call("GET", "/api/v1/hosts/"+host.HostID+"/apps/not-an-app/stats?range=24h", nil, nil, 404)
	if body := a.call("GET", "/api/v1/hosts/"+host.HostID+"/apps/"+app+"/stats?range=live", nil, nil, 400).Body.String(); !strings.Contains(body, "realtime") {
		t.Fatal(body)
	}

	s, done := startStatsRelay(t, a, host.HostID, func() protocol.ReportResponse { return report() }, usagePath)

	cpu := 37.5
	if req := s.answerJSON(200, protocol.AppsUsage{ObservedAt: time.Now().UTC(), Containers: []protocol.AppContainerUsage{{Stack: "nex-0f3f7a861d0e", Service: "web", Slot: 1, CPUPercent: &cpu}}}); req.URL.Path != "/app-usage" {
		t.Fatalf("asked %s", req.URL)
	}
	var usage protocol.AppsUsage
	read(t, s.result(done, 200), &usage)
	if usage.HostID != host.HostID || len(usage.Containers) != 1 || *usage.Containers[0].CPUPercent != cpu || usage.Volumes == nil {
		t.Fatalf("usage %+v", usage)
	}
	// More copies than a host may report is refused, not relayed.
	done = s.query(usagePath)
	s.answerJSON(200, protocol.AppsUsage{Containers: make([]protocol.AppContainerUsage, protocol.AppsUsageMaxContainers+1)})
	s.result(done, 502)

	// The host is asked for the application by its stack; the reply names the application.
	history := func(id string) string {
		return `{"object":"app","id":"` + id + `","range":"24h","step_seconds":60,"start":"2026-11-14T00:00:00Z","series":[]}`
	}
	done = s.query(statsPath)
	req := s.answer(200, history("nex-0f3f7a861d0e"))
	if q := req.URL.Query(); q.Get("object") != "app" || q.Get("id") != "nex-0f3f7a861d0e" || q.Get("range") != "24h" {
		t.Fatalf("asked %s", req.URL)
	}
	var got protocol.StatsHistory
	read(t, s.result(done, 200), &got)
	if got.ID != app || got.HostID != host.HostID || got.Object != "app" {
		t.Fatalf("history %+v", got)
	}
	done = s.query(statsPath)
	s.answer(200, history("nex-ffffffffffff"))
	s.result(done, 502)
}
