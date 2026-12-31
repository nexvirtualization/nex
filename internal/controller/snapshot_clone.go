// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type cloneSnapshotRequest struct {
	RequestID string `json:"request_id"`
	NewVMName string `json:"new_vm_name"`
	StorageID string `json:"storage_id"`
	// NetworkIDs is one entry per adapter of the source VM, "" leaving it out; absent keeps them all.
	NetworkIDs []string `json:"network_ids,omitempty"`
	// HostID is the host the copy goes to, StorageID one of its storages; absent is the VM's host.
	HostID string `json:"host_id,omitempty"`
}

// cloneSnapshotPayload is the replay record: the same request_id for another VM or snapshot is a
// changed payload.
type cloneSnapshotPayload struct {
	VMID       string `json:"vm_id"`
	SnapshotID string `json:"snapshot_id"`
	cloneSnapshotRequest
}

// cloneVMSnapshot asks the source VM's owner Core to create a new stopped VM from one snapshot
// point, on the host body.HostID names. The new VM's identity is derived from request_id, so an
// exact retry names the same VM without the Controller keeping anything: Core holds the operation
// and its outcome.
func (c *Controller) cloneVMSnapshot(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body cloneSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	vmID, snapshotID := r.PathValue("id"), r.PathValue("snapshot_id")
	clone := protocol.SnapshotCloneRequest{NewVMID: cloneVMID(body.RequestID), NewVMName: strings.TrimSpace(body.NewVMName), StorageID: body.StorageID, NetworkIDs: body.NetworkIDs, HostID: body.HostID}
	req := protocol.VMSnapshotRequest{SnapshotID: snapshotID, Clone: &clone}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == snapshotID ||
		!protocol.ValidSnapshotOperationID(snapshotID) || clone.Valid() != nil || clone.NewVMID == vmID {
		fail(w, 400, "stable request_id distinct from snapshot_id, new_vm_name and storage_id required")
		return
	}
	payload := cloneSnapshotPayload{VMID: vmID, SnapshotID: snapshotID, cloneSnapshotRequest: body}
	c.enqueueVMSnapshot(w, vmID, user, requestCredential(r), body.RequestID, body.RequestID, "snapshot-clone", &req, payload)
}

// cloneVMID is the new VM's UUID for one clone request: stable for a request_id, unrelated to
// any other.
func cloneVMID(requestID string) string {
	sum := sha256.Sum256([]byte("nex-snapshot-clone\x00" + requestID))
	sum[6] = sum[6]&0x0f | 0x40
	sum[8] = sum[8]&0x3f | 0x80
	h := hex.EncodeToString(sum[:16])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// cloneVM asks the VM's owner Core to create a new stopped VM from the VM's current state. Core
// takes a temporary snapshot, clones from it and removes it; the Controller only submits the
// request. The temporary point's ID is derived from request_id like the new VM's.
func (c *Controller) cloneVM(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body cloneSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	vmID := r.PathValue("id")
	pointID := "clone-" + cloneVMID(body.RequestID)
	clone := protocol.SnapshotCloneRequest{NewVMID: cloneVMID(body.RequestID), NewVMName: strings.TrimSpace(body.NewVMName), StorageID: body.StorageID, NetworkIDs: body.NetworkIDs, HostID: body.HostID, FromCurrent: true}
	req := protocol.VMSnapshotRequest{SnapshotID: pointID, Clone: &clone}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == pointID || clone.Valid() != nil || clone.NewVMID == vmID {
		fail(w, 400, "stable request_id, new_vm_name and storage_id required")
		return
	}
	payload := cloneSnapshotPayload{VMID: vmID, SnapshotID: pointID, cloneSnapshotRequest: body}
	c.enqueueVMSnapshot(w, vmID, user, requestCredential(r), body.RequestID, body.RequestID, "snapshot-clone", &req, payload)
}
