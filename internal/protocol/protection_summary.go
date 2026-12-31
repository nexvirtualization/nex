// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "time"

// Missing workload IDs have no recorded backup outcome.
type ProtectionSummary struct {
	ClusterID string                      `json:"cluster_id"`
	VMs       map[string]ProtectionResult `json:"vms"`
	Apps      map[string]ProtectionResult `json:"apps"`
	// AnsweredBy is the host that built the summary.
	AnsweredBy string `json:"answered_by,omitempty"`
}

type ProtectionResult struct {
	Result string     `json:"result"`
	Time   *time.Time `json:"time,omitempty"`
}

func (s ProtectionSummary) ValidFor(cluster string) bool {
	if s.ClusterID != cluster || s.VMs == nil || s.Apps == nil {
		return false
	}
	for _, group := range []map[string]ProtectionResult{s.VMs, s.Apps} {
		for id, row := range group {
			if !ValidSnapshotOperationID(id) || (row.Time != nil && row.Time.IsZero()) {
				return false
			}
			switch row.Result {
			case "succeeded", "failed", "missed", "skipped_overlap", "unknown":
			default:
				return false
			}
		}
	}
	for id := range s.Apps {
		if !ValidAppID(id) {
			return false
		}
	}
	return true
}
