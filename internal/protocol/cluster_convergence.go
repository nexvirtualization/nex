// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"time"
)

// ClusterConvergence is the member Core's own convergence observation. Counts are phase-local
// resource work, not bytes transferred.
type ClusterConvergence struct {
	OperationID    string    `json:"operation_id"`
	Status         string    `json:"status"`
	Phase          string    `json:"phase"`
	CompletedItems int       `json:"completed_items"`
	TotalItems     int       `json:"total_items"`
	CurrentItem    string    `json:"current_item,omitempty"`
	StartedAt      time.Time `json:"started_at"`
	ObservedAt     time.Time `json:"observed_at"`
	Error          string    `json:"error,omitempty"`
}

func (v ClusterConvergence) Valid() error {
	if !ValidSnapshotOperationID(v.OperationID) || v.StartedAt.IsZero() || v.ObservedAt.Before(v.StartedAt) ||
		v.CompletedItems < 0 || v.TotalItems < v.CompletedItems || v.TotalItems > 20000 || len(v.CurrentItem) > 200 || len(v.Error) > 4096 {
		return errors.New("invalid cluster convergence observation")
	}
	switch v.Phase {
	// "media" is the phase an older member still reports while it converges.
	case "storage", "networks", "media":
	case "complete":
		if v.Status != "succeeded" || v.CurrentItem != "" {
			return errors.New("invalid completed cluster convergence")
		}
	default:
		return errors.New("invalid cluster convergence phase")
	}
	switch v.Status {
	case "running":
		if v.Error != "" {
			return errors.New("running cluster convergence has an error")
		}
	case "succeeded":
		if v.Phase != "complete" || v.CompletedItems != v.TotalItems || v.Error != "" {
			return errors.New("invalid succeeded cluster convergence")
		}
	case "failed":
		if v.Error == "" {
			return errors.New("failed cluster convergence has no error")
		}
	default:
		return errors.New("invalid cluster convergence status")
	}
	return nil
}
