// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"math"
	"slices"
)

// clusterBalanceHost is one ready host's use of the balancing metric, in percent of capacity.
type clusterBalanceHost struct {
	ID      string
	Percent float64
}

// clusterBalanceVM is one running VM balancing may move. Weight is its share of its host's
// metric in percent of that host's capacity; Allowed lists the hosts it may move to.
type clusterBalanceVM struct {
	ID      string
	HostID  string
	Weight  float64
	Allowed []string
}

type clusterBalanceMove struct {
	VMID, FromHostID, ToHostID string
}

// planClusterBalance picks at most one move that takes a host over threshold back towards it
// without pushing the target over. hot are the hosts that stayed over long enough.
func planClusterBalance(hosts []clusterBalanceHost, vms []clusterBalanceVM, hot []string, threshold float64) (clusterBalanceMove, bool) {
	percent := map[string]float64{}
	for _, h := range hosts {
		percent[h.ID] = h.Percent
	}
	source := ""
	for _, id := range hot {
		if _, known := percent[id]; known && (source == "" || percent[id] > percent[source] || percent[id] == percent[source] && id < source) {
			source = id
		}
	}
	if source == "" {
		return clusterBalanceMove{}, false
	}
	var best clusterBalanceMove
	var bestGap, bestTarget float64
	found := false
	for _, vm := range vms {
		if vm.HostID != source {
			continue
		}
		gap := math.Abs(percent[source] - vm.Weight - threshold)
		for _, to := range vm.Allowed {
			load, known := percent[to]
			if !known || to == source || slices.Contains(hot, to) || load+vm.Weight > threshold {
				continue
			}
			better := !found || gap != bestGap && gap < bestGap || gap == bestGap && load != bestTarget && load < bestTarget ||
				gap == bestGap && load == bestTarget && (vm.ID < best.VMID || vm.ID == best.VMID && to < best.ToHostID)
			if better {
				best, bestGap, bestTarget, found = clusterBalanceMove{vm.ID, source, to}, gap, load, true
			}
		}
	}
	return best, found
}
