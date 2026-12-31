// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestAgentWakeAnswersWhenWorkIsQueued(t *testing.T) {
	previous := agentWakeWait
	t.Cleanup(func() { agentWakeWait = previous })
	agentWakeWait = 5 * time.Second
	a := newClient(t)
	host := a.enroll(a.token(a.site(), ""), csr(t))
	cert := certificate(t, host.CertificatePEM)
	a.call("GET", "/api/v1/agent/wake", nil, nil, 401)

	// An open request is answered as soon as a command is queued for its host.
	answered := make(chan int, 1)
	go func() {
		r := httptest.NewRequest("GET", "https://nex.test/api/v1/agent/wake", nil)
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		w := httptest.NewRecorder()
		a.c.Handler().ServeHTTP(w, r)
		answered <- w.Code
	}()
	var first struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(a.call("POST", "/api/v1/hosts/"+host.HostID+"/operations", map[string]string{"kind": "refresh-inventory", "request_id": "wake-refresh"}, nil, 202).Body.Bytes(), &first); err != nil || first.ID == "" {
		t.Fatalf("refresh operation %q: %v", first.ID, err)
	}
	select {
	case code := <-answered:
		if code != 200 {
			t.Fatalf("queued work answered %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("queued work did not answer the open wake request")
	}

	// That notice is used up: with nothing new queued the next request waits out its time.
	agentWakeWait = 50 * time.Millisecond
	a.call("GET", "/api/v1/agent/wake", nil, cert, 204)

	// Work queued while no request is open answers the next request at once, and the report
	// still delivers it.
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1})
	execSQL(t, a, "UPDATE operations SET status='succeeded' WHERE id=?", first.ID)
	a.call("POST", "/api/v1/hosts/"+host.HostID+"/operations", map[string]string{"kind": "refresh-inventory", "request_id": "wake-refresh-2"}, nil, 202)
	agentWakeWait = 5 * time.Second
	started := time.Now()
	a.call("GET", "/api/v1/agent/wake", nil, cert, 200)
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("a notice kept for the next request still waited %v", waited)
	}
	if response := a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 2}); !slices.ContainsFunc(response.Commands, func(c protocol.Command) bool { return c.Kind == "refresh-inventory" }) {
		t.Fatalf("report did not deliver the queued operation: %+v", response.Commands)
	}
}
