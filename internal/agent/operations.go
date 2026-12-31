// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const operationsRecordBytes = 2 << 20

type operationsFact = protocol.OperationsFact

type operationsObservation = protocol.OperationsObservation

func operationsBoundedFacts(observation operationsObservation) ([]operationsFact, bool) {
	facts := make([]operationsFact, 0, min(len(observation.Facts), protocol.OperationsMaxFacts))
	seen, classes := map[string]bool{}, map[string]bool{}
	appendFact := func(fact operationsFact) {
		if len(fact.ResourceID) > 256 {
			fact.ResourceID = operationsHash(fact.ResourceID)
		}
		switch fact.Status {
		case "", "healthy", "failed", "needs_attention", "unknown", "fresh", "stale":
		default:
			fact.Status = "unknown"
		}
		facts = append(facts, fact)
	}
	allowed := func(code string) bool {
		switch code {
		case "task-failed", "backup-old", "capacity-low", "storage-degraded", "host-unreachable", "certificate-expiring", "observation-unknown":
			return true
		}
		return false
	}
	for _, fact := range observation.Facts {
		if allowed(fact.Code) && !classes[fact.Code] {
			appendFact(fact)
			seen[fact.Code+"/"+fact.ResourceID], classes[fact.Code] = true, true
		}
	}
	truncated := observation.Truncated
	for _, fact := range observation.Facts {
		if !allowed(fact.Code) || seen[fact.Code+"/"+fact.ResourceID] {
			continue
		}
		if len(facts) == protocol.OperationsMaxFacts {
			truncated = true
			break
		}
		appendFact(fact)
		seen[fact.Code+"/"+fact.ResourceID] = true
	}
	return facts, truncated
}

type operationsRecord struct {
	Bundles []protocol.DiagnosticsBundle `json:"bundles"`
}

type operationsEngine struct {
	mu          sync.Mutex
	record      operationsRecord
	observation operationsObservation
	save        func([]byte) error
	fault       bool
}

func operationsHash(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:16])
}

func newOperationsEngine(path string, save func([]byte) error) (*operationsEngine, error) {
	engine := &operationsEngine{save: save}
	var err error
	engine.record, err = loadOperationsRecord(path)
	if err != nil {
		return nil, err
	}
	return engine, nil
}

func loadOperationsRecord(path string) (operationsRecord, error) {
	record := operationsRecord{}
	file, err := os.Open(path)
	if err == nil {
		defer file.Close()
		data, readErr := io.ReadAll(io.LimitReader(file, operationsRecordBytes+1))
		if readErr != nil || len(data) > operationsRecordBytes || json.Unmarshal(data, &record) != nil {
			return record, errors.New("operations record is unavailable")
		}
	} else if !os.IsNotExist(err) {
		return record, errors.New("operations record is unavailable")
	}
	if err := validateOperationsRecord(record); err != nil {
		return record, err
	}
	return record, nil
}

func validateOperationsRecord(record operationsRecord) error {
	if len(record.Bundles) > protocol.OperationsMaxBundles {
		return errors.New("operations record exceeds its bounds")
	}
	return nil
}

func (engine *operationsEngine) persistLocked() error {
	data, err := json.Marshal(engine.record)
	if err == nil && len(data) > operationsRecordBytes {
		err = errors.New("operations record exceeds its bounds")
	}
	if err == nil {
		err = engine.save(data)
	}
	engine.fault = err != nil
	if err != nil {
		return errors.New("operations persistence failed; retry after Core storage recovery")
	}
	return nil
}

func (engine *operationsEngine) observe(observation operationsObservation) {
	engine.mu.Lock()
	defer engine.mu.Unlock()
	engine.observation = observation
}

func (engine *operationsEngine) freshLocked(now time.Time) bool {
	return !engine.observation.At.IsZero() && !engine.observation.At.After(now.Add(time.Minute)) && now.Sub(engine.observation.At) <= 2*time.Minute
}

func (engine *operationsEngine) viewLocked(now time.Time) protocol.OperationsView {
	view := protocol.OperationsView{HostID: engine.observation.HostID, ClusterID: engine.observation.ClusterID, Master: engine.observation.Master, ObservedAt: engine.observation.At, Freshness: "stale", Truncated: engine.observation.Truncated}
	var truncated bool
	view.Signals, truncated = operationsSignals(engine.observation, now)
	view.Truncated = view.Truncated || truncated
	if engine.freshLocked(now) {
		view.Freshness = "fresh"
	}
	view.Diagnostics = append([]protocol.DiagnosticsBundle{}, engine.record.Bundles...)
	return view
}

func operationsSignals(observation operationsObservation, now time.Time) ([]protocol.OperationalSignal, bool) {
	signals := make([]protocol.OperationalSignal, 0)
	for _, fact := range observation.Facts {
		if !fact.ObservedAt.IsZero() && (now.Sub(fact.ObservedAt) > 2*time.Minute || fact.ObservedAt.After(now.Add(time.Minute))) {
			fact.Code = "observation-unknown"
		}
		severity, action := "warning", ""
		switch fact.Code {
		case "task-failed":
			if fact.Status == "failed" || fact.Status == "needs_attention" {
				action = "Inspect the task outcome and reconcile its resource before retrying."
			}
		case "backup-old":
			if fact.At.IsZero() || now.Sub(fact.At) > 48*time.Hour {
				action = "Check the backup policy and repository; run and verify an independent backup."
			}
		case "capacity-low":
			if fact.Status == "fresh" && fact.Total > 0 && float64(fact.Available)/float64(fact.Total)*100 < 10 {
				action = "Inspect capacity and safely free space or extend the selected storage."
			}
		case "storage-degraded":
			if fact.Status != "healthy" {
				action = "Inspect storage connectivity, access and device health before changing workloads."
			}
		case "host-unreachable":
			if fact.Status != "healthy" {
				severity = "critical"
				action = "Check the member's power, management network and trust; unreachable does not mean stopped."
			}
		case "certificate-expiring":
			if fact.At.IsZero() || fact.At.Before(now.Add(30*24*time.Hour)) {
				action = "Inspect enrolled certificate renewal and trust; never bypass certificate validation."
			}
		case "observation-unknown":
			action = "Core could not read a required source; restore observation before treating the cluster as healthy."
		}
		if action == "" {
			continue
		}
		signals = append(signals, protocol.OperationalSignal{ID: operationsHash(fact.Code + "/" + fact.ResourceID), Code: fact.Code, ResourceID: operationsHash(fact.ResourceID), Severity: severity, Action: action, ObservedAt: observation.At})
	}
	sort.Slice(signals, func(first, second int) bool { return signals[first].ID < signals[second].ID })
	out := make([]protocol.OperationalSignal, 0, min(len(signals), protocol.OperationsMaxSignals))
	seen := map[string]bool{}
	classes := map[string]bool{}
	for _, signal := range signals {
		if !classes[signal.Code] {
			out = append(out, signal)
			seen[signal.ID], classes[signal.Code] = true, true
		}
	}
	truncated := false
	for _, signal := range signals {
		if seen[signal.ID] {
			continue
		}
		if len(out) == protocol.OperationsMaxSignals {
			truncated = true
			break
		}
		out = append(out, signal)
		seen[signal.ID] = true
	}
	sort.Slice(out, func(first, second int) bool { return out[first].ID < out[second].ID })
	return out, truncated
}

func (engine *operationsEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	engine.mu.Lock()
	defer engine.mu.Unlock()
	now := time.Now().UTC()
	fail := func(status int, message string) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	if engine.fault {
		if engine.persistLocked() != nil {
			fail(503, "Core operations storage is unavailable")
			return
		}
	}
	if r.Method == http.MethodGet && r.URL.Path == "/operations" {
		_ = json.NewEncoder(w).Encode(engine.viewLocked(now))
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/operations/diagnostics/") {
		id := strings.TrimPrefix(r.URL.Path, "/operations/diagnostics/")
		for _, bundle := range engine.record.Bundles {
			if bundle.ID == id {
				_ = json.NewEncoder(w).Encode(bundle)
				return
			}
		}
		fail(404, "diagnostic bundle is absent or no longer retained")
		return
	}
	if r.Method != http.MethodPost || r.URL.Path != "/operations/diagnostics" {
		fail(404, "unsupported operations route or method")
		return
	}
	if !engine.freshLocked(now) {
		fail(503, "a fresh Core observation is required")
		return
	}
	decode := func(value any) bool {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, protocol.OperationsRequestBytes))
		if decoder.Decode(value) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			fail(400, "invalid operations request")
			return false
		}
		return true
	}
	if r.Method == http.MethodPost && r.URL.Path == "/operations/diagnostics" {
		var request protocol.DiagnosticsRequest
		if !decode(&request) {
			return
		}
		if !protocol.ValidSnapshotOperationID(request.RequestID) {
			fail(400, "invalid diagnostics request identity")
			return
		}
		id := operationsHash(engine.observation.HostID + "/" + request.RequestID)
		for _, bundle := range engine.record.Bundles {
			if bundle.ID == id {
				_ = json.NewEncoder(w).Encode(bundle)
				return
			}
		}
		signals, truncated := operationsSignals(engine.observation, now)
		bundle := protocol.DiagnosticsBundle{ID: id, Schema: protocol.OperationsCapability, Status: "succeeded", CreatedAt: now, ObservedAt: engine.observation.At, Truncated: engine.observation.Truncated || truncated, Signals: signals}
		bundle.Facts, truncated = operationsBoundedFacts(engine.observation)
		bundle.Truncated = bundle.Truncated || truncated
		for index := range bundle.Facts {
			bundle.Facts[index].ResourceID = operationsHash(bundle.Facts[index].ResourceID)
		}
		for index := range bundle.Signals {
			bundle.Signals[index].ResourceID = operationsHash(bundle.Signals[index].ResourceID)
		}
		data, _ := json.Marshal(bundle)
		if len(data) > protocol.OperationsBundleBytes {
			fail(503, "diagnostics exceed the safe bundle size")
			return
		}
		engine.record.Bundles = append(engine.record.Bundles, bundle)
		if len(engine.record.Bundles) > protocol.OperationsMaxBundles {
			engine.record.Bundles = engine.record.Bundles[1:]
		}
		if err := engine.persistLocked(); err != nil {
			fail(503, err.Error())
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(bundle)
		return
	}
	fail(404, "unsupported operations route or method")
}
