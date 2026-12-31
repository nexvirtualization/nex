// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func probeLocal(t *testing.T, req protocol.HAProbeRequest) protocol.HAProbeResult {
	t.Helper()
	result, err := runHAProbe(context.Background(), nil, req)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestClusterHAProbeTCP(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if result := probeLocal(t, protocol.HAProbeRequest{Kind: protocol.HAProbeTCP, Target: listener.Addr().String()}); !result.OK {
		t.Fatalf("open port: %+v", result)
	}
	listener.Close()
	if result := probeLocal(t, protocol.HAProbeRequest{Kind: protocol.HAProbeTCP, Target: listener.Addr().String()}); result.OK || result.Detail != "connection refused" {
		t.Fatalf("closed port: %+v", result)
	}
}

func TestClusterHAProbeHTTP(t *testing.T) {
	slow := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/down":
			http.Error(w, "maintenance", http.StatusServiceUnavailable)
		default:
			if slow {
				time.Sleep(130 * time.Millisecond)
			}
			_, _ = w.Write([]byte("all systems nominal"))
		}
	})
	plain, secure := httptest.NewServer(handler), httptest.NewTLSServer(handler)
	defer plain.Close()
	defer secure.Close()
	for name, tc := range map[string]struct {
		req    protocol.HAProbeRequest
		ok     bool
		detail string
	}{
		"2xx":                 {protocol.HAProbeRequest{Target: plain.URL + "/ok"}, true, ""},
		"follows redirects":   {protocol.HAProbeRequest{Target: plain.URL + "/redirect"}, true, ""},
		"503":                 {protocol.HAProbeRequest{Target: plain.URL + "/down"}, false, "HTTP 503 from " + plain.URL + "/down"},
		"expected status":     {protocol.HAProbeRequest{Target: plain.URL + "/down", ExpectStatus: 503}, true, ""},
		"wrong status":        {protocol.HAProbeRequest{Target: plain.URL + "/ok", ExpectStatus: 204}, false, "expected 204"},
		"text present":        {protocol.HAProbeRequest{Target: plain.URL + "/ok", ExpectText: "nominal"}, true, ""},
		"text missing":        {protocol.HAProbeRequest{Target: plain.URL + "/ok", ExpectText: "degraded"}, false, "expected text"},
		"self-signed refused": {protocol.HAProbeRequest{Target: secure.URL + "/ok"}, false, "certificate"},
		"self-signed skipped": {protocol.HAProbeRequest{Target: secure.URL + "/ok", SkipTLSVerify: true}, true, ""},
	} {
		tc.req.Kind = protocol.HAProbeHTTP
		if result := probeLocal(t, tc.req); result.OK != tc.ok || !strings.Contains(result.Detail, tc.detail) {
			t.Errorf("%s: %+v", name, result)
		}
	}
	slow = true
	req := protocol.HAProbeRequest{Kind: protocol.HAProbeHTTP, Target: plain.URL + "/ok", MaxResponseMS: 100}
	if result := probeLocal(t, req); result.OK || result.ResponseMS < 130 || !strings.Contains(result.Detail, "limit") {
		t.Fatalf("slow answer: %+v", result)
	}
	req = protocol.HAProbeRequest{Kind: protocol.HAProbeHTTP, Target: plain.URL + "/ok", TimeoutSeconds: 1}
	slow = false
	if result := probeLocal(t, req); !result.OK {
		t.Fatalf("fast answer: %+v", result)
	}
}

func TestClusterHAProbeTimesOut(t *testing.T) {
	block := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	defer server.Close()
	defer close(block)
	start := time.Now()
	result := probeLocal(t, protocol.HAProbeRequest{Kind: protocol.HAProbeHTTP, Target: server.URL, TimeoutSeconds: 1})
	if result.OK || result.Detail != "timed out after 1 s" || time.Since(start) > 3*time.Second {
		t.Fatalf("%+v after %s", result, time.Since(start))
	}
}

func TestClusterHAProbeDNS(t *testing.T) {
	if result := probeLocal(t, protocol.HAProbeRequest{Kind: protocol.HAProbeDNS, Target: "localhost"}); !result.OK {
		t.Fatalf("localhost: %+v", result)
	}
	if result := probeLocal(t, protocol.HAProbeRequest{Kind: protocol.HAProbeDNS, Target: "no-such-name.invalid"}); result.OK || result.Detail == "" {
		t.Fatalf("missing name: %+v", result)
	}
}

func TestClusterHAProbeRejectsBadRequests(t *testing.T) {
	for name, req := range map[string]protocol.HAProbeRequest{
		"unknown kind": {Kind: "shell", Target: "x"},
		"bad tcp":      {Kind: protocol.HAProbeTCP, Target: "no-port"},
		"bad url":      {Kind: protocol.HAProbeHTTP, Target: "file:///etc/passwd"},
		"bad ping":     {Kind: protocol.HAProbePing, Target: "-c 100 host"},
		"bad vm":       {Kind: protocol.HAProbeVM, VMID: "../x"},
	} {
		if _, err := runHAProbe(context.Background(), nil, req); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	for _, req := range []protocol.HAVMActionRequest{{VMID: labVMA, Action: "destroy"}, {VMID: "../x", Action: protocol.HAVMReset}} {
		if err := runHAVMAction(context.Background(), nil, req); err == nil {
			t.Errorf("%+v was accepted", req)
		}
	}
}

func TestClusterHAPingChecksum(t *testing.T) {
	echo := []byte{8, 0, 0, 0, 0x12, 0x34, 0, 1, 'a', 'b', 'c', 'd'}
	sum := icmpChecksum(echo)
	echo[2], echo[3] = byte(sum>>8), byte(sum)
	if icmpChecksum(echo) != 0 {
		t.Fatal("a packet with its checksum filled in must sum to zero")
	}
}

// The loopback probe needs permission to open a raw socket.
func TestClusterHAProbePingLoopback(t *testing.T) {
	result, err := runHAProbe(context.Background(), nil, protocol.HAProbeRequest{Kind: protocol.HAProbePing, Target: "127.0.0.1"})
	if errors.Is(err, os.ErrPermission) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !result.OK {
		t.Fatalf("%+v", result)
	}
}

func TestClusterHAProbeHostUsage(t *testing.T) {
	result := probeLocal(t, protocol.HAProbeRequest{Kind: protocol.HAProbeHostUsage, TimeoutSeconds: 5})
	meminfo, _ := os.ReadFile("/proc/meminfo")
	memoryKnown := bytes.Contains(meminfo, []byte("MemAvailable")) // some minimal kernels omit it
	if !result.OK || memoryKnown && result.MemoryPercent <= 0 || result.MemoryPercent > 100 || result.CPUPercent < 0 || result.CPUPercent > 100 {
		t.Fatalf("%+v", result)
	}
}

// Only the current master, over the cluster peer channel, may ask a member to run a check; the
// master reaches it through the same client the move steps use, and an unreachable member is an
// error, never a result.
func TestClusterHAProbeRunsOnMemberForMasterOnly(t *testing.T) {
	ctx := context.Background()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	server := serveMemberPeer(t, master, member)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	req := protocol.HAProbeRequest{Kind: protocol.HAProbeTCP, Target: listener.Addr().String()}

	if result, err := clusterHAProbe(ctx, master, "member-1", req); err != nil || !result.OK {
		t.Fatalf("member probe: %+v %v", result, err)
	}
	if _, err := clusterHAProbe(ctx, master, "member-1", protocol.HAProbeRequest{Kind: "shell"}); err == nil {
		t.Fatal("the member ran an invalid probe")
	}
	if err := clusterHAVMAction(ctx, master, "member-1", protocol.HAVMActionRequest{VMID: labVMA, Action: "destroy"}); err == nil {
		t.Fatal("the member accepted an invalid VM action")
	}
	if _, err := clusterHAProbe(ctx, master, "member-9", req); err == nil {
		t.Fatal("an unknown host answered")
	}
	// Anyone without the master's certificate is refused, including a request with no TLS identity.
	for _, route := range []string{"probe", "vm-action"} {
		w := httptest.NewRecorder()
		ClusterPeerHandler(member).ServeHTTP(w, httptest.NewRequest(http.MethodPost, clusterHAPath+route, strings.NewReader("{}")))
		if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden && w.Code != http.StatusNotFound {
			t.Errorf("%s without a master certificate: %d", route, w.Code)
		}
	}
	server.Close()
	if _, err := clusterHAProbe(ctx, master, "member-1", req); err == nil {
		t.Fatal("an unreachable member produced a result")
	}
}
