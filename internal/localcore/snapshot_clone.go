// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type cloneClusterSnapshotRequest struct {
	OperationID string   `json:"operation_id"`
	NewVMID     string   `json:"new_vm_id"`
	NewVMName   string   `json:"new_vm_name"`
	StorageID   string   `json:"storage_id"`
	NetworkIDs  []string `json:"network_ids,omitempty"`
	HostID      string   `json:"host_id,omitempty"`
}

// cloneClusterSnapshot creates a new stopped VM from one snapshot point of a VM in this cluster.
// The owner's Core copies the point and registers the VM on host_id, by default the owner; the
// answer is the operation, which
// the caller follows like any other snapshot operation.
func (s *Service) cloneClusterSnapshot(w http.ResponseWriter, r *http.Request) {
	vmID, snapshotID := r.PathValue("id"), r.PathValue("snapshot_id")
	var body cloneClusterSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	clone := protocol.SnapshotCloneRequest{
		NewVMID:    body.NewVMID,
		NewVMName:  strings.TrimSpace(body.NewVMName),
		StorageID:  body.StorageID,
		NetworkIDs: body.NetworkIDs,
		HostID:     body.HostID,
	}
	if !validID.MatchString(vmID) || !protocol.ValidSnapshotOperationID(snapshotID) ||
		!protocol.ValidSnapshotOperationID(body.OperationID) || body.OperationID == snapshotID || clone.Valid() != nil || clone.NewVMID == vmID {
		fail(w, http.StatusBadRequest, "invalid VM, snapshot, operation, new VM or storage")
		return
	}
	request := protocol.Command{
		OperationID: body.OperationID,
		Kind:        "snapshot-clone",
		Snapshot:    &protocol.VMSnapshotRequest{SnapshotID: snapshotID, Clone: &clone},
	}
	s.submitSnapshotCommand(w, r, vmID, request, "snapshot clone operation result unavailable")
}
