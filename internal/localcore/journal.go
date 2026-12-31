// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

const (
	maxHostJournalOps    = 200
	maxClusterJournalOps = 500
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("GET /api/local/v1/cluster/operations", s.auth(s.listClusterOperations))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/operations", s.auth(s.listHostOperations))
		m.HandleFunc("GET /api/local/v1/cluster/hosts/{host_id}/operations/{operation_id}", s.auth(s.getHostOperation))
	})
}

type journalHostEntry struct {
	HostID   string `json:"host_id"`
	Hostname string `json:"hostname"`
	Error    string `json:"error,omitempty"`
}

type journalListResponse struct {
	Operations []agent.DetailedJournalOperation `json:"operations"`
	Hosts      []journalHostEntry               `json:"hosts"`
	Truncated  bool                             `json:"truncated"`
}

type hostJournalResponse struct {
	HostID     string                           `json:"host_id"`
	Operations []agent.DetailedJournalOperation `json:"operations"`
	Truncated  bool                             `json:"truncated"`
}

func toDetailedJournalOps(hostID string, ops []agent.JournalOperation) []agent.DetailedJournalOperation {
	out := make([]agent.DetailedJournalOperation, 0, len(ops))
	for _, op := range ops {
		h := op.HostID
		if h == "" {
			h = hostID
		}
		var reqAt, obsAt *time.Time
		if !op.RequestedAt.IsZero() {
			t := op.RequestedAt.UTC()
			reqAt = &t
		}
		if !op.ObservedAt.IsZero() {
			t := op.ObservedAt.UTC()
			obsAt = &t
		}
		out = append(out, agent.DetailedJournalOperation{
			HostID:      h,
			OperationID: op.OperationID,
			Kind:        op.Kind,
			Status:      op.Status,
			Error:       op.Error,
			RequestedAt: reqAt,
			ObservedAt:  obsAt,
		})
	}
	return out
}

func sortJournalDetails(ops []agent.DetailedJournalOperation) {
	sort.Slice(ops, func(i, j int) bool {
		ti := time.Time{}
		if ops[i].RequestedAt != nil {
			ti = *ops[i].RequestedAt
		}
		tj := time.Time{}
		if ops[j].RequestedAt != nil {
			tj = *ops[j].RequestedAt
		}
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return ops[i].OperationID > ops[j].OperationID
	})
}

// listClusterOperations implements GET /api/local/v1/cluster/operations[?host=].
func (s *Service) listClusterOperations(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	onlyHost := r.URL.Query().Get("host")
	if onlyHost != "" {
		if _, exists := nonEjectedMember(membership, onlyHost); !exists {
			fail(w, http.StatusNotFound, "host not found")
			return
		}
	}
	extendDeadlines(w, 0, 45*time.Second)
	selfID := a.store.State.HostID

	targets := make([]protocol.ClusterMember, 0, len(membership.Members))
	for _, m := range membership.Members {
		if m.Status == "ejected" {
			continue
		}
		if onlyHost != "" && m.HostID != onlyHost {
			continue
		}
		targets = append(targets, m)
	}

	type hostResult struct {
		host      journalHostEntry
		ops       []agent.DetailedJournalOperation
		truncated bool
	}
	results := make([]hostResult, len(targets))
	var wg sync.WaitGroup
	for i, m := range targets {
		idx := i
		member := m
		wg.Add(1)
		go func() {
			defer wg.Done()
			entry := journalHostEntry{HostID: member.HostID, Hostname: member.Hostname}
			if entry.Hostname == "" {
				entry.Hostname = member.HostID
			}
			var ops []agent.DetailedJournalOperation
			var err error
			if member.HostID == selfID {
				ops, err = agent.ListJournalDetails(r.Context(), a.store)
			} else {
				pCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
				defer cancel()
				var raw []agent.JournalOperation
				raw, err = agent.PeerListHostJournal(pCtx, a.store, member.HostID)
				if err == nil {
					ops = toDetailedJournalOps(member.HostID, raw)
				}
			}
			if err != nil {
				entry.Error = err.Error()
				results[idx] = hostResult{host: entry}
				return
			}
			sortJournalDetails(ops)
			trunc := false
			if len(ops) > maxHostJournalOps {
				ops = ops[:maxHostJournalOps]
				trunc = true
			}
			results[idx] = hostResult{host: entry, ops: ops, truncated: trunc}
		}()
	}
	wg.Wait()

	hosts := make([]journalHostEntry, 0, len(results))
	allOps := []agent.DetailedJournalOperation{}
	truncated := false
	for _, res := range results {
		hosts = append(hosts, res.host)
		allOps = append(allOps, res.ops...)
		truncated = truncated || res.truncated
	}
	sortJournalDetails(allOps)
	if len(allOps) > maxClusterJournalOps {
		allOps = allOps[:maxClusterJournalOps]
		truncated = true
	}
	reply(w, http.StatusOK, journalListResponse{
		Operations: allOps,
		Hosts:      hosts,
		Truncated:  truncated,
	})
}

// listHostOperations implements GET /api/local/v1/cluster/hosts/{host_id}/operations.
func (s *Service) listHostOperations(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	hostID := r.PathValue("host_id")
	if _, exists := nonEjectedMember(membership, hostID); !exists {
		fail(w, http.StatusNotFound, "host not found")
		return
	}
	var ops []agent.DetailedJournalOperation
	var err error
	if hostID == a.store.State.HostID {
		ops, err = agent.ListJournalDetails(r.Context(), a.store)
		if err != nil {
			fail(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	} else {
		extendDeadlines(w, 0, 30*time.Second)
		raw, peerErr := agent.PeerListHostJournal(r.Context(), a.store, hostID)
		if peerErr != nil {
			fail(w, http.StatusBadGateway, peerErr.Error())
			return
		}
		ops = toDetailedJournalOps(hostID, raw)
	}
	sortJournalDetails(ops)
	truncated := false
	if len(ops) > maxHostJournalOps {
		ops = ops[:maxHostJournalOps]
		truncated = true
	}
	if ops == nil {
		ops = []agent.DetailedJournalOperation{}
	}
	reply(w, http.StatusOK, hostJournalResponse{
		HostID:     hostID,
		Operations: ops,
		Truncated:  truncated,
	})
}

// getHostOperation implements GET /api/local/v1/cluster/hosts/{host_id}/operations/{operation_id}.
func (s *Service) getHostOperation(w http.ResponseWriter, r *http.Request) {
	a, membership, ok := s.requireClusterMaster(w)
	if !ok {
		return
	}
	hostID := r.PathValue("host_id")
	opID := r.PathValue("operation_id")
	if _, exists := nonEjectedMember(membership, hostID); !exists {
		fail(w, http.StatusNotFound, "host not found")
		return
	}
	if hostID == a.store.State.HostID {
		op, found, err := agent.GetJournal(r.Context(), a.store, opID)
		if err == nil && found {
			reply(w, http.StatusOK, agent.ClusterOperation{
				OperationID: op.OperationID,
				Kind:        op.Kind,
				Status:      op.Status,
				Error:       op.Error,
			})
			return
		}
		// Fall back to the embedded agent's cluster command queue if active.
		if resp, reqErr := s.requestCluster(r.Context(), agent.ClusterCommandRequest{OperationID: opID}); reqErr == nil {
			reply(w, http.StatusOK, resp.Operation)
			return
		}
		fail(w, http.StatusNotFound, "cluster operation not found")
		return
	}
	extendDeadlines(w, 0, 30*time.Second)
	op, status, err := agent.PeerGetHostCommand(r.Context(), a.store, hostID, opID)
	if err != nil {
		if status == http.StatusNotFound {
			fail(w, http.StatusNotFound, "cluster operation not found")
			return
		}
		if status < 400 || status >= 600 {
			status = http.StatusBadGateway
		}
		fail(w, status, err.Error())
		return
	}
	reply(w, http.StatusOK, agent.ClusterOperation{
		OperationID: op.OperationID,
		Kind:        op.Kind,
		Status:      op.Status,
		Error:       op.Error,
	})
}
