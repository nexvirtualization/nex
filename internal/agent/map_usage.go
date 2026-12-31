// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func zeroUsage() protocol.CurrentUsage {
	return protocol.CurrentUsage{CPUPercent: new(float64), MemoryUsedBytes: new(uint64)}
}

func addUsage(total *protocol.CurrentUsage, cpu *float64, memory *uint64) {
	if total.CPUPercent != nil && cpu != nil && *cpu >= 0 && !math.IsInf(*total.CPUPercent+*cpu, 0) {
		*total.CPUPercent += *cpu
	} else {
		total.CPUPercent = nil
	}
	if total.MemoryUsedBytes != nil && memory != nil && *memory <= math.MaxUint64-*total.MemoryUsedBytes {
		*total.MemoryUsedBytes += *memory
	} else {
		total.MemoryUsedBytes = nil
	}
}

func stackUsage(sample protocol.AppsUsage, tasks map[string][]string) *protocol.StackUsageSample {
	if sample.ObservedAt.IsZero() || sample.Error != "" || sample.Omitted != 0 {
		return nil
	}
	result := &protocol.StackUsageSample{ObservedAt: sample.ObservedAt, Tasks: tasks, Stacks: map[string]protocol.CurrentUsage{}}
	for _, copy := range sample.Containers {
		u, ok := result.Stacks[copy.Stack]
		if !ok {
			u = zeroUsage()
		}
		addUsage(&u, copy.CPUPercent, copy.MemoryUsedBytes)
		result.Stacks[copy.Stack] = u
	}
	return result
}

func (s *Store) localStackUsage() *protocol.StackUsageSample {
	a := s.mapApps.Load()
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return stackUsage(a.latest, a.tasks)
}

func coversUsageTasks(expected, sampled []string) bool {
	for _, task := range expected {
		if task == "" || !slices.Contains(sampled, task) {
			return false
		}
	}
	return len(sampled) >= len(expected)
}

func clusterUsage(m protocol.ClusterMembership, seen appsObservation, now time.Time) protocol.ApplicationUsageSummary {
	out := protocol.ApplicationUsageSummary{ClusterID: m.ClusterID, Applications: map[string]protocol.CurrentUsage{}}
	if m.Apps == nil {
		return out
	}
	hosts := appsMemberHosts(m)
	for _, app := range m.Apps.Applications {
		u := zeroUsage()
		u.ObservedAt = now
		observed, observedApp := seen.Apps[app.ID]
		expected := map[string][]string{}
		for _, c := range observed.Copies {
			expected[c.HostID] = append(expected[c.HostID], c.Task)
		}
		if observed.Running > len(observed.Copies) {
			out.Applications[app.ID] = protocol.CurrentUsage{}
			continue
		}
		for _, h := range hosts {
			tasks := expected[h]
			delete(expected, h)
			engine := seen.Hosts[h]
			if len(tasks) == 0 && seen.ClusterID == m.ClusterID && !m.Apps.HostEnabled(h) && (engine.State == protocol.AppNodeStopped || engine.State == protocol.AppNodeNone) && !seen.ObservedAt.IsZero() && !seen.ObservedAt.After(now) {
				if seen.ObservedAt.Before(u.ObservedAt) {
					u.ObservedAt = seen.ObservedAt
				}
				continue
			}
			sample := seen.Hosts[h].Usage
			if seen.ClusterID != m.ClusterID || sample == nil || sample.Stacks == nil || sample.ObservedAt.IsZero() || sample.ObservedAt.After(now) {
				u = protocol.CurrentUsage{}
				break
			}
			stack := app.StackName()
			sampled := sample.Tasks[stack]
			v, hasStack := sample.Stacks[stack]
			if (observedApp && len(sampled) != len(tasks)) || (len(sampled) > 0 && !hasStack) || (slices.Contains(engine.Running, stack) && len(sampled) == 0) || !coversUsageTasks(tasks, sampled) {
				u = protocol.CurrentUsage{}
				break
			}
			if sample.ObservedAt.Before(u.ObservedAt) {
				u.ObservedAt = sample.ObservedAt
			}
			if hasStack {
				addUsage(&u, v.CPUPercent, v.MemoryUsedBytes)
			}
		}
		if len(expected) > 0 {
			u = protocol.CurrentUsage{}
		}
		if !u.ObservedAt.IsZero() {
			u.ValidUntil = u.ObservedAt.Add(time.Minute)
		}
		out.Applications[app.ID] = u
	}
	return out
}

func serveClusterUsage(w http.ResponseWriter, r *http.Request, s *Store) {
	m, err := Membership(s)
	if err != nil || m.MasterHostID != s.State.HostID || r.URL.Query().Get("cluster") != m.ClusterID {
		http.Error(w, "cluster master unavailable", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(clusterUsage(m, appsPrevious(), time.Now().UTC()))
}
