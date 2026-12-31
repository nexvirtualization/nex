// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

type settleClusterVMSnapshotRequest struct {
	OperationID string `json:"operation_id"`
	Outcome     string `json:"outcome"`
}

type settleClusterVMSnapshotResponse struct {
	VMID                string `json:"vm_id"`
	OperationID         string `json:"operation_id"`
	Outcome             string `json:"outcome"`
	SnapshotOperationID string `json:"snapshot_operation_id"`
}

// settleClusterVMSnapshotAgent is the agent call, replaceable in tests.
var settleClusterVMSnapshotAgent = agent.SettleInterruptedSnapshotDelete

func (s *Service) settleClusterVMSnapshot(w http.ResponseWriter, r *http.Request) {
	vmID := r.PathValue("id")
	var body settleClusterVMSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	request := protocol.ClusterVMSnapshotSettleRequest{VMID: vmID, Outcome: body.Outcome}
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(body.OperationID) || request.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid VM, operation or outcome")
		return
	}
	store, err := s.snapshotAgentStore()
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	snapshotOperationID, err := settleClusterVMSnapshotAgent(r.Context(), store, body.OperationID, request)
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	reply(w, http.StatusOK, settleClusterVMSnapshotResponse{VMID: vmID, OperationID: body.OperationID, Outcome: body.Outcome, SnapshotOperationID: snapshotOperationID})
}
