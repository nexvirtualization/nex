// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

type upsertSnapshotPolicyLocalRequest struct {
	OperationID string                  `json:"operation_id"`
	Policy      protocol.SnapshotPolicy `json:"policy"`
}

func (s *Service) listSnapshotPolicies(w http.ResponseWriter, r *http.Request) {
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "snapshot-policies"})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	reply(w, http.StatusOK, append([]protocol.SnapshotPolicy{}, response.SnapshotPolicies...))
}

func (s *Service) upsertSnapshotPolicy(w http.ResponseWriter, r *http.Request) {
	var body upsertSnapshotPolicyLocalRequest
	if !decode(w, r, &body) {
		return
	}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || body.Policy.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid snapshot policy request")
		return
	}
	s.snapshotPolicyCommand(w, r, protocol.Command{
		OperationID: body.OperationID, Kind: "snapshot-policy-upsert", SnapshotPolicy: &body.Policy,
	})
}

func (s *Service) pauseSnapshotPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OperationID string `json:"operation_id"`
		Paused      bool   `json:"paused"`
	}
	if !decode(w, r, &body) {
		return
	}
	id := r.PathValue("id")
	if !protocol.ValidSnapshotOperationID(id) || !protocol.ValidSnapshotOperationID(body.OperationID) {
		fail(w, http.StatusBadRequest, "invalid snapshot policy or operation ID")
		return
	}
	s.snapshotPolicyCommand(w, r, protocol.Command{
		OperationID: body.OperationID, Kind: "snapshot-policy-pause",
		SnapshotPolicy: &protocol.SnapshotPolicy{ID: id, Paused: body.Paused},
	})
}

func (s *Service) deleteSnapshotPolicy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		OperationID  string `json:"operation_id"`
		Confirmation string `json:"confirmation"`
	}
	if !decode(w, r, &body) {
		return
	}
	req := protocol.DeleteSnapshotPolicyRequest{PolicyID: r.PathValue("id"), Confirmation: body.Confirmation}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || req.Valid() != nil || body.Confirmation == "" {
		fail(w, http.StatusBadRequest, "invalid delete snapshot policy request")
		return
	}
	s.snapshotPolicyCommand(w, r, protocol.Command{
		OperationID: body.OperationID, Kind: "snapshot-policy-delete", DeleteSnapPolicy: &req,
	})
}

// snapshotPolicyCommand sends a snapshot policy command to Core and writes the policy it
// returns, or the Result when Core refuses or answers without one.
func (s *Service) snapshotPolicyCommand(w http.ResponseWriter, r *http.Request, command protocol.Command) {
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &command})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.SnapshotPolicy != nil {
		reply(w, http.StatusOK, response.SnapshotPolicy)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "snapshot policy result unavailable")
		return
	}
	reply(w, http.StatusOK, response.Result)
}
