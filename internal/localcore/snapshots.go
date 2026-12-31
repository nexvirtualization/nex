// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

func init() {
	registerRoutes(func(s *Service, m *http.ServeMux) {
		m.HandleFunc("POST /api/local/v1/cluster/vms/{id}/snapshots/delete", s.auth(s.bulkDeleteClusterSnapshots))
	})
}

type bulkDeleteClusterSnapshotsRequest struct {
	OperationID string   `json:"operation_id"`
	SnapshotIDs []string `json:"snapshot_ids"`
}

type createClusterSnapshotRequest struct {
	OperationID string `json:"operation_id"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
}

type revertClusterSnapshotRequest struct {
	OperationID    string `json:"operation_id"`
	StopFirst      bool   `json:"stop_first,omitempty"`
	SafetySnapshot bool   `json:"safety_snapshot,omitempty"`
}

type deleteClusterSnapshotRequest struct {
	OperationID string `json:"operation_id"`
}

type updateClusterSnapshotRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

var errSnapshotNotEnrolled = errors.New("Core is not enrolled")

func (s *Service) createClusterSnapshot(w http.ResponseWriter, r *http.Request) {
	var body createClusterSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	vmID := r.PathValue("id")
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(body.OperationID) ||
		(protocol.VMSnapshotRequest{Name: body.Name, Description: body.Description}).ValidFor("snapshot-create") != nil {
		fail(w, http.StatusBadRequest, "invalid VM or operation ID")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID,
		Kind:        "snapshot-create",
		Snapshot:    &protocol.VMSnapshotRequest{Name: body.Name, Description: body.Description},
	}
	s.submitSnapshotCommand(w, r, vmID, request, "snapshot operation result unavailable")
}

func (s *Service) clusterSnapshots(w http.ResponseWriter, r *http.Request) {
	vmID := r.PathValue("id")
	if !validID.MatchString(vmID) {
		fail(w, http.StatusBadRequest, "invalid VM ID")
		return
	}
	response, err := s.requestSnapshot(r.Context(), agent.SnapshotRequest{VMID: vmID})
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	if response.Err != nil {
		writeSnapshotError(w, response.Err)
		return
	}
	reply(w, http.StatusOK, append([]protocol.ClusterVMSnapshot{}, response.Snapshots...))
}

func (s *Service) clusterSnapshotOperation(w http.ResponseWriter, r *http.Request) {
	vmID, operationID := r.PathValue("id"), r.PathValue("operation_id")
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(operationID) {
		fail(w, http.StatusBadRequest, "invalid VM or operation ID")
		return
	}
	if owner, _, _, remote := s.memberVMOwner(vmID); remote {
		a := s.clusterAgent(w)
		if a == nil {
			return
		}
		op, status, err := agent.PeerGetHostCommand(r.Context(), a.store, owner, operationID)
		if err != nil {
			if status < 400 || status >= 600 {
				status = http.StatusBadGateway
			}
			fail(w, status, err.Error())
			return
		}
		reply(w, http.StatusOK, protocol.Result{
			OperationID: op.OperationID,
			Status:      op.Status,
			Error:       op.Error,
			ObservedAt:  op.ObservedAt,
		})
		return
	}
	response, err := s.requestSnapshot(r.Context(), agent.SnapshotRequest{VMID: vmID, OperationID: operationID})
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	if response.Err != nil {
		writeSnapshotError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusNotFound, "snapshot operation not found")
		return
	}
	reply(w, http.StatusOK, response.Result)
}

func (s *Service) revertClusterSnapshot(w http.ResponseWriter, r *http.Request) {
	vmID, snapshotID := r.PathValue("id"), r.PathValue("snapshot_id")
	var body revertClusterSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(snapshotID) ||
		!protocol.ValidSnapshotOperationID(body.OperationID) || body.OperationID == snapshotID {
		fail(w, http.StatusBadRequest, "invalid VM, snapshot, or operation ID")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID,
		Kind:        "snapshot-revert",
		Snapshot:    &protocol.VMSnapshotRequest{SnapshotID: snapshotID, StopFirst: body.StopFirst, SafetySnapshot: body.SafetySnapshot},
	}
	s.submitSnapshotCommand(w, r, vmID, request, "snapshot revert operation result unavailable")
}

func (s *Service) deleteClusterSnapshot(w http.ResponseWriter, r *http.Request) {
	vmID, snapshotID := r.PathValue("id"), r.PathValue("snapshot_id")
	var body deleteClusterSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(snapshotID) ||
		!protocol.ValidSnapshotOperationID(body.OperationID) || body.OperationID == snapshotID {
		fail(w, http.StatusBadRequest, "invalid VM, snapshot, or operation ID")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID,
		Kind:        "snapshot-delete",
		Snapshot:    &protocol.VMSnapshotRequest{SnapshotID: snapshotID},
	}
	s.submitSnapshotCommand(w, r, vmID, request, "snapshot delete operation result unavailable")
}

func (s *Service) bulkDeleteClusterSnapshots(w http.ResponseWriter, r *http.Request) {
	vmID := r.PathValue("id")
	var body bulkDeleteClusterSnapshotsRequest
	if !decode(w, r, &body) {
		return
	}
	snap := protocol.VMSnapshotRequest{SnapshotIDs: body.SnapshotIDs}
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(body.OperationID) ||
		snap.ValidBulkDelete() != nil || slices.Contains(body.SnapshotIDs, body.OperationID) {
		fail(w, http.StatusBadRequest, "invalid VM, operation, or snapshot IDs")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID,
		Kind:        "snapshot-delete",
		Snapshot:    &snap,
	}
	s.submitSnapshotCommand(w, r, vmID, request, "snapshot bulk delete operation result unavailable")
}

// memberVMOwner reports whether this host is the cluster master and vmID is owned by a different
// cluster member. When true, commands targeting the VM's owner must be forwarded to ownerHostID.
func (s *Service) memberVMOwner(vmID string) (ownerHostID, clusterID string, spec *protocol.VMCreateSpec, remote bool) {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	handoffAgents.Unlock()
	if err != nil || a == nil || a.store == nil || a.store.State.HostID == "" {
		return "", "", nil, false
	}
	membership, err := agent.Membership(a.store)
	if err != nil || membership.MasterHostID != a.store.State.HostID {
		return "", "", nil, false
	}
	owner, vmSpec, found := agent.ClusterVMOwner(a.store, vmID)
	if !found || owner == "" || owner == a.store.State.HostID {
		return "", "", nil, false
	}
	return owner, membership.ClusterID, vmSpec, true
}

func (s *Service) submitSnapshotCommand(w http.ResponseWriter, r *http.Request, vmID string, request protocol.Command, missingMsg string) {
	if owner, clusterID, vmSpec, remote := s.memberVMOwner(vmID); remote {
		if vmSpec == nil {
			vmSpec = &protocol.VMCreateSpec{ID: vmID}
		}
		cp := *vmSpec
		cp.ID = vmID
		cp.ClusterID = clusterID
		cp.HostID = owner
		request.VM = &cp
		s.queueHostCommand(w, r, owner, request)
		return
	}
	response, err := s.requestSnapshot(r.Context(), agent.SnapshotRequest{VMID: vmID, Command: &request})
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	if response.Err != nil {
		writeSnapshotError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, missingMsg)
		return
	}
	reply(w, http.StatusAccepted, response.Result)
}

func (s *Service) updateClusterSnapshot(w http.ResponseWriter, r *http.Request) {
	vmID, snapshotID := r.PathValue("id"), r.PathValue("snapshot_id")
	var body updateClusterSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(snapshotID) ||
		(protocol.VMSnapshotRequest{SnapshotID: snapshotID, Name: body.Name, Description: body.Description}).ValidFor("snapshot-metadata") != nil {
		fail(w, http.StatusBadRequest, "invalid VM, snapshot, or metadata")
		return
	}
	store, err := s.snapshotAgentStore()
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	updated, err := agent.UpdateClusterVMSnapshotMetadata(r.Context(), store, vmID, snapshotID, body.Name, body.Description)
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	reply(w, http.StatusOK, updated)
}

// snapshotAgentStore starts the enrolled handoff agent if needed and returns
// its store; errSnapshotNotEnrolled when this Core has no host identity.
func (s *Service) snapshotAgentStore() (*agent.Store, error) {
	handoffAgents.Lock()
	defer handoffAgents.Unlock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err != nil {
		return nil, err
	}
	if a.hostID == "" {
		return nil, errSnapshotNotEnrolled
	}
	startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
	return a.store, nil
}

func (s *Service) requestSnapshot(ctx context.Context, request agent.SnapshotRequest) (agent.SnapshotResponse, error) {
	handoffAgents.Lock()
	a, err := getHandoffAgent(s.cfg.AgentStateDir)
	if err == nil && a.hostID != "" {
		startHandoffAgent(s.ctx, s.cfg.AgentStateDir, a)
	}
	if err == nil && a.hostID == "" {
		err = errSnapshotNotEnrolled
	}
	if err != nil {
		handoffAgents.Unlock()
		return agent.SnapshotResponse{}, err
	}
	done, requests := a.done, a.snapshotRequests
	handoffAgents.Unlock()

	request.Reply = make(chan agent.SnapshotResponse, 1)
	select {
	case requests <- request:
	case <-done:
		return agent.SnapshotResponse{}, errors.New("Core agent stopped")
	case <-ctx.Done():
		return agent.SnapshotResponse{}, ctx.Err()
	}
	select {
	case response := <-request.Reply:
		return response, nil
	case <-done:
		return agent.SnapshotResponse{}, errors.New("Core agent stopped")
	case <-ctx.Done():
		return agent.SnapshotResponse{}, ctx.Err()
	}
}

func writeSnapshotError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errSnapshotNotEnrolled):
		fail(w, http.StatusConflict, "enroll this Core before using managed VM snapshots")
	case errors.Is(err, agent.ErrSnapshotInvalid):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, agent.ErrSnapshotConflict), errors.Is(err, agent.ErrSnapshotElsewhere):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, agent.ErrSnapshotNotFound):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, agent.ErrSnapshotTargetNotFound):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, agent.ErrSnapshotMetadataNotFound):
		fail(w, http.StatusNotFound, err.Error())
	case errors.Is(err, agent.ErrSnapshotMetadataConflict), errors.Is(err, agent.ErrSnapshotMetadataPending):
		fail(w, http.StatusConflict, err.Error())
	default:
		fail(w, http.StatusServiceUnavailable, "snapshot operation unavailable")
	}
}
