// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const operationsPeerPath = "/api/v1/cluster/operations-observation"

type operationsPeerSample struct {
	Facts     []operationsFact
	Truncated bool
}

func operationsPeerHandler(store *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(store, r); err != nil {
			http.Error(w, "current authenticated cluster master required", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "observation is read-only", http.StatusMethodNotAllowed)
			return
		}
		value, ok := operationsEngines.Load(store.dir)
		if !ok {
			http.Error(w, "operations observations unavailable", http.StatusServiceUnavailable)
			return
		}
		engine := value.(*operationsEngine)
		engine.mu.Lock()
		observation := engine.observation
		fresh := engine.freshLocked(time.Now().UTC())
		engine.mu.Unlock()
		if !fresh {
			http.Error(w, "operations observations stale", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		observation.Facts, observation.Truncated = operationsBoundedFacts(observation)
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(observation)
	})
}

// operationsMemberFanoutBudgets reserves one shared cutoff strictly inside the outer probe
// deadline and computes a per-member request timeout across concurrency batches so stalled
// members do not expire the master's operations-members probe or starve queued peers.
// shortened is true when the per-member timeout had to be shrunk below a single-batch budget.
func operationsMemberFanoutBudgets(ctx context.Context, memberCount, concurrency int) (context.Context, context.CancelFunc, time.Duration, bool) {
	perMember := 2 * time.Second
	deadline, ok := ctx.Deadline()
	if !ok {
		fanoutCtx, cancel := context.WithCancel(ctx)
		return fanoutCtx, cancel, perMember, false
	}
	remaining := time.Until(deadline)
	headroom := min(500*time.Millisecond, remaining/4)
	fanoutBudget := remaining - headroom
	if fanoutBudget <= 0 {
		expired, cancel := context.WithCancel(ctx)
		cancel()
		return expired, cancel, 0, true
	}
	fanoutCtx, cancel := context.WithTimeout(ctx, fanoutBudget)
	batches := (memberCount + concurrency - 1) / concurrency
	if batches < 1 {
		batches = 1
	}
	usable := fanoutBudget * 9 / 10
	singleBatch := min(perMember, usable)
	slot := usable / time.Duration(batches)
	if slot < 10*time.Millisecond {
		slot = min(usable, 10*time.Millisecond)
	}
	if slot < perMember {
		perMember = slot
	}
	return fanoutCtx, cancel, perMember, perMember < singleBatch
}

func operationsMemberProbe(store *Store) Probe {
	return func(ctx context.Context) (any, error) {
		membership, err := Membership(store)
		if err != nil {
			return operationsPeerSample{Facts: []operationsFact{{Code: "observation-unknown", ResourceID: "member-operations"}}}, nil
		}
		value, ok := operationsEngines.Load(store.dir)
		if !ok {
			return operationsPeerSample{}, nil
		}
		engine := value.(*operationsEngine)
		engine.mu.Lock()
		master := membership.MasterHostID == engine.observation.HostID
		engine.mu.Unlock()
		if !master {
			return operationsPeerSample{}, nil
		}
		targets := make([]protocol.ClusterMember, 0, len(membership.Members))
		for _, member := range membership.Members {
			if member.HostID == membership.MasterHostID || member.Status == "ejected" {
				continue
			}
			targets = append(targets, member)
		}
		if len(targets) == 0 {
			return operationsPeerSample{}, nil
		}
		const maxConcurrent = 8
		fanoutCtx, cancelFanout, perMember, shortened := operationsMemberFanoutBudgets(ctx, len(targets), maxConcurrent)
		defer cancelFanout()
		var workers sync.WaitGroup
		var mu sync.Mutex
		results := map[string][]operationsFact{}
		truncated := false
		permits := make(chan struct{}, maxConcurrent)
		for _, member := range targets {
			select {
			case permits <- struct{}{}:
			case <-fanoutCtx.Done():
				mu.Lock()
				results[member.HostID] = []operationsFact{{Code: "observation-unknown", ResourceID: member.HostID}}
				mu.Unlock()
				continue
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-permits }()
				facts := []operationsFact{{Code: "observation-unknown", ResourceID: member.HostID}}
				defer func() { mu.Lock(); results[member.HostID] = facts; mu.Unlock() }()
				if fanoutCtx.Err() != nil {
					return
				}
				client, err := ClusterMemberPeerClient(store, member.PeerOrigin, member.HostID)
				if err != nil {
					return
				}
				defer client.CloseIdleConnections()
				reqCtx, cancel := context.WithTimeout(fanoutCtx, perMember)
				defer cancel()
				request, err := http.NewRequestWithContext(reqCtx, http.MethodGet, member.PeerOrigin+operationsPeerPath, nil)
				if err != nil {
					return
				}
				response, err := client.Do(request)
				if err != nil {
					// A direct transport failure always reports host-unreachable. A deadline
					// expiry reports host-unreachable only when this peer had a full
					// single-batch attempt; a shortened batch slice stays observation-unknown
					// so a slow reachable peer is not falsely marked unreachable.
					if fanoutCtx.Err() == nil && (reqCtx.Err() == nil || !shortened) {
						facts = []operationsFact{{Code: "host-unreachable", ResourceID: member.HostID, Status: "unknown"}}
					}
					return
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusOK {
					return
				}
				data, err := io.ReadAll(io.LimitReader(response.Body, (128<<10)+1))
				var observation operationsObservation
				if err != nil || len(data) > 128<<10 || json.Unmarshal(data, &observation) != nil || len(observation.Facts) > 256 || observation.HostID != member.HostID || observation.ClusterID != membership.ClusterID || observation.At.IsZero() || time.Since(observation.At) > 2*time.Minute || observation.At.After(time.Now().Add(time.Minute)) {
					return
				}
				facts = observation.Facts
				for index := range facts {
					if facts[index].ObservedAt.IsZero() {
						facts[index].ObservedAt = observation.At
					}
					facts[index].ResourceID = member.HostID + "/" + facts[index].ResourceID
				}
				if observation.Truncated {
					mu.Lock()
					truncated = true
					mu.Unlock()
				}
			}()
		}
		workers.Wait()
		ids := make([]string, 0, len(results))
		for id := range results {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		sample := operationsPeerSample{Truncated: truncated}
		for _, id := range ids {
			for _, fact := range results[id] {
				if len(sample.Facts) == 4096 {
					sample.Truncated = true
					break
				}
				sample.Facts = append(sample.Facts, fact)
			}
		}
		return sample, nil
	}
}
