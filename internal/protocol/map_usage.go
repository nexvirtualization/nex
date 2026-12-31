// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "time"

// ValidUntil bounds freshness even if the reporting host disconnects.
type CurrentUsage struct {
	ObservedAt      time.Time `json:"observed_at"`
	ValidUntil      time.Time `json:"valid_until"`
	CPUPercent      *float64  `json:"cpu_percent,omitempty"`
	MemoryUsedBytes *uint64   `json:"memory_used_bytes,omitempty"`
}

type ApplicationUsageSummary struct {
	ClusterID    string                  `json:"cluster_id"`
	Applications map[string]CurrentUsage `json:"applications"`
}

type StackUsageSample struct {
	Tasks      map[string][]string     `json:"tasks,omitempty"`
	ObservedAt time.Time               `json:"observed_at"`
	Stacks     map[string]CurrentUsage `json:"stacks"`
}
