// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func operationsTestEngine(t *testing.T) (*operationsEngine, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operations.json")
	engine, err := newOperationsEngine(path, func(data []byte) error { return os.WriteFile(path, data, 0600) })
	if err != nil {
		t.Fatal(err)
	}
	engine.observe(operationsObservation{HostID: "host-example", ClusterID: "cluster-example", Master: true, At: time.Now().UTC(), Facts: []operationsFact{{Code: "task-failed", ResourceID: "task-example", Status: "failed"}}})
	return engine, path
}

func operationsCall(engine *operationsEngine, method, path string, body any) *httptest.ResponseRecorder {
	data, _ := json.Marshal(body)
	request := httptest.NewRequest(method, path, bytes.NewReader(data))
	response := httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	return response
}

func TestOperationsSignalsAndBounds(t *testing.T) {
	now := time.Now().UTC()
	observation := operationsObservation{At: now, Facts: []operationsFact{
		{Code: "task-failed", ResourceID: "task", Status: "needs_attention"},
		{Code: "backup-old", ResourceID: "vm", At: now.Add(-72 * time.Hour)},
		{Code: "capacity-low", ResourceID: "/private-system-path", Status: "fresh", Total: 1000, Available: 1},
		{Code: "storage-degraded", ResourceID: "storage", Status: "unknown"},
		{Code: "host-unreachable", ResourceID: "member", Status: "unknown"},
		{Code: "certificate-expiring", ResourceID: "host", At: now.Add(24 * time.Hour)},
		{Code: "observation-unknown", ResourceID: "source"},
	}}
	signals, truncated := operationsSignals(observation, now)
	if len(signals) != 7 || truncated {
		t.Fatalf("required signals = %v, truncated %v", signals, truncated)
	}
	for _, signal := range signals {
		if signal.ResourceID == "" || signal.ResourceID == "/private-system-path" || strings.Contains(signal.ResourceID, "/private-system-path") {
			t.Fatal("signals retained cleartext resource ids", signal)
		}
		if signal.Code == "capacity-low" && signal.ResourceID != operationsHash("/private-system-path") {
			t.Fatal("capacity signal was not redacted like diagnostics", signal)
		}
	}
	for index := range 1000 {
		observation.Facts = append(observation.Facts, operationsFact{Code: "task-failed", ResourceID: fmt.Sprintf("task-%04d", index), Status: "failed"})
	}
	signals, truncated = operationsSignals(observation, now)
	if len(signals) != protocol.OperationsMaxSignals || !truncated {
		t.Fatal("signals were not bounded")
	}
	classes := map[string]bool{}
	for _, signal := range signals {
		classes[signal.Code] = true
	}
	if len(classes) != 7 {
		t.Fatal("task flood hid another actionable signal class", classes)
	}
	facts, factsTruncated := operationsBoundedFacts(observation)
	if len(facts) != protocol.OperationsMaxFacts || !factsTruncated {
		t.Fatal("diagnostic facts were not bounded", len(facts), factsTruncated)
	}
	observation.Facts = []operationsFact{{Code: "capacity-low", ResourceID: "old", Status: "stale", Total: 1000, Available: 1}, {Code: "task-failed", ResourceID: "done", Status: "succeeded"}, {Code: "certificate-expiring", ResourceID: "valid", At: now.Add(90 * 24 * time.Hour)}}
	if signals, _ := operationsSignals(observation, now); len(signals) != 0 {
		t.Fatal("healthy or stale values generated actionable failure", signals)
	}
	observation.Facts = []operationsFact{{Code: "capacity-low", ResourceID: "old-member", Status: "fresh", Total: 1000, Available: 1, ObservedAt: now.Add(-3 * time.Minute)}}
	if signals, _ := operationsSignals(observation, now); len(signals) != 1 || signals[0].Code != "observation-unknown" {
		t.Fatal("repeated old source was presented as a current measurement", signals)
	}
}

func TestOperationsDiagnosticsAllowlistReplayAndRetention(t *testing.T) {
	engine, _ := operationsTestEngine(t)
	engine.observation.Facts = []operationsFact{{Code: "task-failed", ResourceID: "workload-secret-and-private-key", Status: "failed"}, {Code: "arbitrary-token", ResourceID: "never-include-this", Status: "failed"}}
	request := protocol.DiagnosticsRequest{RequestID: "diagnostic-request-1"}
	first := operationsCall(engine, http.MethodPost, "/operations/diagnostics", request)
	if first.Code != 201 {
		t.Fatal(first.Code, first.Body.String())
	}
	second := operationsCall(engine, http.MethodPost, "/operations/diagnostics", request)
	if second.Code != 200 || first.Body.String() != second.Body.String() || len(engine.record.Bundles) != 1 {
		t.Fatal("bundle replay changed the original snapshot")
	}
	for _, secret := range []string{"workload-secret", "private-key", "private-path", "never-include-this"} {
		if strings.Contains(first.Body.String(), secret) {
			t.Fatalf("diagnostics leaked %q", secret)
		}
	}
	if len(first.Body.Bytes()) > protocol.OperationsBundleBytes {
		t.Fatal("bundle exceeds its limit")
	}
	engine.observation.Facts = nil
	for index := range 400 {
		engine.observation.Facts = append(engine.observation.Facts, operationsFact{Code: "task-failed", ResourceID: fmt.Sprintf("%s-%d", strings.Repeat("private-path-", 40), index), Status: "failed"})
	}
	large := operationsCall(engine, http.MethodPost, "/operations/diagnostics", protocol.DiagnosticsRequest{RequestID: "diagnostic-large-1"})
	var bounded protocol.DiagnosticsBundle
	if large.Code != 201 || json.Unmarshal(large.Body.Bytes(), &bounded) != nil || !bounded.Truncated || len(bounded.Facts) != protocol.OperationsMaxFacts || len(large.Body.Bytes()) > protocol.OperationsBundleBytes || strings.Contains(large.Body.String(), "private-path-") {
		t.Fatal("large sanitized bundle violated its bounds", large.Code, len(large.Body.Bytes()))
	}
	for index := range protocol.OperationsMaxBundles + 2 {
		request.RequestID = fmt.Sprintf("diagnostic-request-%d", index+2)
		if response := operationsCall(engine, http.MethodPost, "/operations/diagnostics", request); response.Code != 201 {
			t.Fatal(response.Code, response.Body.String())
		}
	}
	if len(engine.record.Bundles) != protocol.OperationsMaxBundles {
		t.Fatal("bundle retention is unbounded")
	}
	var old protocol.DiagnosticsBundle
	_ = json.Unmarshal(first.Body.Bytes(), &old)
	if response := operationsCall(engine, http.MethodGet, "/operations/diagnostics/"+old.ID, nil); response.Code != 404 {
		t.Fatal("evicted bundle remained visible")
	}
}

func TestOperationsPolicyRemovedAndDiagnosticsPreserved(t *testing.T) {
	engine, path := operationsTestEngine(t)
	engine.observe(operationsObservation{})
	if response := operationsCall(engine, http.MethodPut, "/operations/policy", map[string]bool{"enabled": true}); response.Code != http.StatusNotFound {
		t.Fatal("removed policy endpoint accepted", response.Code)
	}
	engine.observe(operationsObservation{HostID: "host-example", At: time.Now().UTC()})
	response := operationsCall(engine, http.MethodGet, "/operations", nil)
	var view map[string]json.RawMessage
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &view) != nil {
		t.Fatal(response.Code, response.Body.String())
	}
	for _, field := range []string{"policy", "deliveries", "delivery_state"} {
		if _, exists := view[field]; exists {
			t.Fatal("removed notification field remains", field)
		}
	}
	capture := operationsCall(engine, http.MethodPost, "/operations/diagnostics", protocol.DiagnosticsRequest{RequestID: "capture-preserved"})
	if capture.Code != http.StatusCreated {
		t.Fatal(capture.Code, capture.Body.String())
	}
	restored, err := newOperationsEngine(path, engine.save)
	if err != nil || len(restored.record.Bundles) != 1 {
		t.Fatal("diagnostic capture did not survive restart", err)
	}
	response = operationsCall(restored, http.MethodGet, "/operations/diagnostics/"+restored.record.Bundles[0].ID, nil)
	if response.Code != http.StatusOK || response.Body.String() != capture.Body.String() {
		t.Fatal("retained diagnostic changed", response.Code)
	}
}
