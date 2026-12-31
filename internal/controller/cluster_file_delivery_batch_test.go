// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestAppFileUploadsBatchWithinCoreReportLimit(t *testing.T) {
	l := newAppsLab(t)
	l.send(&l.master, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan *httptest.ResponseRecorder, 8)
	startFiles := func(files protocol.AppFilesRequest) {
		t.Helper()
		if err := files.Valid(); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(files)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://nex.test"+l.appsPath("/"+labAppID+"/files"), bytes.NewReader(raw))
		r.AddCookie(l.a.cookie)
		r.Header.Set("X-CSRF-Token", l.a.csrf)
		go func() {
			w := httptest.NewRecorder()
			l.a.c.Handler().ServeHTTP(w, r)
			done <- w
		}()
	}

	payloads := make(map[string][]byte)
	for i := range 6 {
		content := bytes.Repeat([]byte{byte(i + 1)}, protocol.AppFileBytesLimit)
		path := fmt.Sprintf("upload-%d.bin", i)
		payloads[path] = content
		startFiles(protocol.AppFilesRequest{Operation: "upload", Volume: "CONFIG", Path: path, Content: content})
	}
	startFiles(protocol.AppFilesRequest{Operation: "list", Volume: "CONFIG"})
	preflight := protocol.ClusterRequest{RequestID: "batch-preflight", ClusterID: l.master.cluster, HostID: l.master.id, Action: "promotion-preflight"}
	if err := preflight.Valid(); err != nil {
		t.Fatal(err)
	}
	go func() {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", nil)
		if result, ok := l.a.c.relayClusterRequest(w, r, preflight); ok {
			write(w, http.StatusOK, result)
		}
		done <- w
	}()

	// All eight callers must be waiting before the first report can collect a batch.
	broker := l.a.c.joinBroker()
	for deadline := time.Now().Add(5 * time.Second); ; {
		broker.mu.Lock()
		pending := len(broker.pending)
		broker.mu.Unlock()
		if pending == 8 {
			break
		}
		select {
		case w := <-done:
			t.Fatalf("caller returned before dispatch: %d %s", w.Code, w.Body.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d callers reached the broker", pending)
		}
		time.Sleep(time.Millisecond)
	}

	report := func(results []protocol.ClusterResult) protocol.ReportResponse {
		t.Helper()
		l.master.seq++
		r := protocol.ReportRequest{Version: protocol.Version, Sequence: l.master.seq, Capabilities: l.master.caps, Inventory: &l.master.inv, ClusterResults: results}
		w := l.a.call(http.MethodPost, "/api/v1/agent/report", r, l.master.cert, http.StatusOK)
		if w.Body.Len() > 2<<20 {
			t.Fatalf("report response exceeds Core's 2 MiB decoder: %d bytes", w.Body.Len())
		}
		var out protocol.ReportResponse
		decoder := json.NewDecoder(io.LimitReader(w.Body, 2<<20))
		if err := decoder.Decode(&out); err != nil {
			t.Fatalf("Core cannot decode report response: %v", err)
		}
		return out
	}

	seen := make(map[string]bool)
	var results []protocol.ClusterResult
	uploads, lists, preflights := 0, 0, 0
	for round := 0; len(seen) < 8 && round < 8; round++ {
		batch := report(nil).ClusterRequests
		if len(batch) == 0 {
			t.Fatalf("pending requests were lost after %d deliveries", len(seen))
		}
		for _, request := range batch {
			if seen[request.RequestID] {
				t.Fatalf("dispatched request %s was resent without an answer", request.RequestID)
			}
			seen[request.RequestID] = true
			if err := request.Valid(); err != nil {
				t.Fatal(err)
			}
			if request.Action == "promotion-preflight" {
				preflights++
				results = append(results, protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "succeeded", ObservedAt: time.Now().UTC(), Promotion: &protocol.ClusterPromotionVerdict{CandidateHostID: request.HostID}})
				continue
			}
			if request.Action != protocol.AppsRequestFiles || request.Apps == nil || request.Apps.Files == nil {
				t.Fatalf("unexpected broker delivery: %+v", request)
			}
			files := request.Apps.Files
			switch files.Operation {
			case "upload":
				if expected, ok := payloads[files.Path]; !ok || !bytes.Equal(files.Content, expected) {
					t.Fatalf("upload content changed for %q", files.Path)
				}
				delete(payloads, files.Path)
				uploads++
			case "list":
				lists++
			default:
				t.Fatalf("unexpected file operation %q", files.Operation)
			}
			results = append(results, appsAnswer(request, protocol.AppsAnswer{Files: &protocol.AppFilesResult{}}))
		}
		if round == 0 && uploads == 6 {
			t.Fatal("all full-sized uploads were dispatched in one response")
		}
	}
	if uploads != 6 || lists != 1 || preflights != 1 || len(payloads) != 0 {
		t.Fatalf("delivered uploads=%d lists=%d preflights=%d missing=%d", uploads, lists, preflights, len(payloads))
	}
	if batch := report(nil).ClusterRequests; len(batch) != 0 {
		t.Fatal("dispatched requests were resent while their outcomes remained unknown")
	}
	if batch := report(results).ClusterRequests; len(batch) != 0 {
		t.Fatal("completed requests were resent")
	}
	for range 8 {
		select {
		case w := <-done:
			if w.Code != http.StatusOK {
				t.Fatalf("caller received %d: %s", w.Code, w.Body.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a delivered request did not return its Core result")
		}
	}
}

func TestAppFileRequestBudgetIncludesResponseEnvelope(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprint(existing), func(t *testing.T) {
			c := &Controller{}
			broker := c.joinBroker()
			const host = "host-example"
			for i := range 5 {
				id := fmt.Sprintf("upload-%d", i)
				request := protocol.ClusterRequest{RequestID: id, HostID: host, ClusterID: "cluster-example", Action: protocol.AppsRequestFiles,
					Apps: &protocol.AppsQuery{ApplicationID: "11111111-1111-4111-8111-111111111111", Files: &protocol.AppFilesRequest{Operation: "upload", Volume: "CONFIG", Path: id, Content: bytes.Repeat([]byte("x"), protocol.AppFileBytesLimit)}}}
				broker.pending[id] = clusterJoinPending{request: request}
			}
			response := protocol.ReportResponse{}
			for i := range 3 {
				response.Commands = append(response.Commands, protocol.Command{OperationID: fmt.Sprintf("install-%d", i), Kind: "app-install",
					Apps: &protocol.AppsCommand{Compose: "services: {web: {image: example/web:1}}\n#" + strings.Repeat("x", 200<<10)}})
			}
			if existing {
				response.ClusterRequests = []protocol.ClusterRequest{{RequestID: "existing-fence", HostID: host, Action: "join-abandon"}}
			}
			batch := c.takeClusterRequests(host, response)
			if len(batch) != 4 {
				t.Fatalf("large command envelope should leave one upload pending, delivered %d", len(batch))
			}
			response.ClusterRequests = append(response.ClusterRequests, batch...)
			encoded, err := json.Marshal(response)
			if err != nil {
				t.Fatal(err)
			}
			if len(encoded)+1 > clusterReportResponseBytes {
				t.Fatalf("encoded report exceeds Core limit: %d", len(encoded)+1)
			}
			var decoded protocol.ReportResponse
			if err := json.NewDecoder(io.LimitReader(bytes.NewReader(append(encoded, '\n')), clusterReportResponseBytes)).Decode(&decoded); err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, request := range batch {
				seen[request.RequestID] = true
				if len(request.Apps.Files.Content) != protocol.AppFileBytesLimit {
					t.Fatal("upload content was truncated")
				}
			}
			remaining := c.takeClusterRequests(host, protocol.ReportResponse{})
			if len(remaining) != 1 || seen[remaining[0].RequestID] {
				t.Fatal("undelivered upload was lost or an uncertain upload was replayed")
			}
			if again := c.takeClusterRequests(host, protocol.ReportResponse{}); len(again) != 0 {
				t.Fatal("dispatched uploads were replayed")
			}
		})
	}
}

func TestClusterRequestDeliveryPreservesResultCapacity(t *testing.T) {
	for _, existing := range []int{31, 32} {
		t.Run(fmt.Sprint(existing), func(t *testing.T) {
			c := &Controller{}
			broker := c.joinBroker()
			const host = "host-example"
			for i := range 3 {
				id := fmt.Sprintf("files-%d", i)
				broker.pending[id] = clusterJoinPending{request: protocol.ClusterRequest{RequestID: id, HostID: host, Action: protocol.AppsRequestFiles}}
			}
			response := protocol.ReportResponse{ClusterRequests: make([]protocol.ClusterRequest, existing)}
			batch := c.takeClusterRequests(host, response)
			if len(batch) != 32-existing || existing+len(batch) > 32 {
				t.Fatalf("mixed response has %d existing and %d new requests", existing, len(batch))
			}
			seen := map[string]bool{}
			for _, request := range batch {
				seen[request.RequestID] = true
			}
			remaining := c.takeClusterRequests(host, protocol.ReportResponse{})
			for _, request := range remaining {
				if seen[request.RequestID] {
					t.Fatal("an uncertain file request was redelivered")
				}
				seen[request.RequestID] = true
			}
			if len(seen) != 3 {
				t.Fatal("a request omitted by the count budget was lost")
			}
		})
	}
}
