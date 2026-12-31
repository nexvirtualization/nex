// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"strings"
)

const ClusterNICRefusalHistoryVersion = 1

// ClusterNICRefusal permanently fences a rejected operation, including an already-sent RPC.
// Its original request binds the operation ID even after the owner journals the refusal.
type ClusterNICRefusal struct {
	OperationID string       `json:"operation_id"`
	OwnerHostID string       `json:"owner_host_id"`
	Kind        string       `json:"kind"`
	Request     VMCreateSpec `json:"request"`
	Reason      string       `json:"reason"`
}

func (r ClusterNICRefusal) Valid() error {
	if len(r.OperationID) == 0 || len(r.OperationID) > 200 || strings.TrimSpace(r.OperationID) != r.OperationID || strings.ContainsAny(r.OperationID, "/\\\x00") ||
		(r.Kind != "vm-create" && r.Kind != "vm-update") || r.OwnerHostID == "" || r.Request.ID == "" || r.Request.HostID != r.OwnerHostID || r.Request.ClusterID == "" || len(r.Reason) == 0 || len(r.Reason) > 512 {
		return errors.New("invalid VM NIC refusal receipt")
	}
	return nil
}

// ClusterNICRefusalHistory binds the complete, canonical operation-to-receipt map in
// authority pages without growing the signed root with retained requests.
type ClusterNICRefusalHistory struct {
	Version int    `json:"version"`
	SHA256  string `json:"sha256"`
	Count   int    `json:"count"`
}

func (h ClusterNICRefusalHistory) Valid() error {
	if h.Version != ClusterNICRefusalHistoryVersion || !lowerSHA256(h.SHA256) || h.Count <= 0 {
		return errors.New("invalid VM NIC refusal history binding")
	}
	return nil
}
