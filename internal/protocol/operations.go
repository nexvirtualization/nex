// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"time"
)

const (
	OperationsCapability   = "operations-v1"
	OperationsMaxSignals   = 128
	OperationsMaxBundles   = 8
	OperationsBundleBytes  = 128 << 10
	OperationsRequestBytes = 8 << 10
	OperationsMaxFacts     = 256
)

type OperationsFact struct {
	Code       string    `json:"code"`
	ResourceID string    `json:"resource_id"`
	Status     string    `json:"status,omitempty"`
	At         time.Time `json:"at,omitempty"`
	ObservedAt time.Time `json:"observed_at,omitempty"`
	Total      uint64    `json:"total,omitempty"`
	Available  uint64    `json:"available,omitempty"`
}

type OperationsObservation struct {
	HostID    string           `json:"host_id"`
	ClusterID string           `json:"cluster_id"`
	Master    bool             `json:"master"`
	At        time.Time        `json:"observed_at"`
	Facts     []OperationsFact `json:"facts"`
	Truncated bool             `json:"truncated"`
}

type OperationalSignal struct {
	ID         string    `json:"id"`
	Code       string    `json:"code"`
	ResourceID string    `json:"resource_id"`
	Severity   string    `json:"severity"`
	Action     string    `json:"action"`
	ObservedAt time.Time `json:"observed_at"`
}

type DiagnosticsRequest struct {
	RequestID string `json:"request_id"`
}

type DiagnosticsBundle struct {
	ID         string              `json:"id"`
	Status     string              `json:"status"`
	CreatedAt  time.Time           `json:"created_at"`
	ObservedAt time.Time           `json:"observed_at"`
	Schema     string              `json:"schema"`
	Signals    []OperationalSignal `json:"signals"`
	Facts      []OperationsFact    `json:"facts"`
	Truncated  bool                `json:"truncated"`
}

type OperationsView struct {
	HostID      string              `json:"host_id"`
	ClusterID   string              `json:"cluster_id"`
	Master      bool                `json:"master"`
	ObservedAt  time.Time           `json:"observed_at"`
	Freshness   string              `json:"freshness"`
	Signals     []OperationalSignal `json:"signals"`
	Truncated   bool                `json:"truncated"`
	Diagnostics []DiagnosticsBundle `json:"diagnostics"`
}
