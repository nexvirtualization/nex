// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A snapshot delete interrupted by the death of a VM's owner host can leave the cluster master's
// move of that VM refused until the operator says whether the VM had already switched to the
// parent layer. Core decides whether the refusal exists and records the answer; the Controller
// only relays the operator's statement to the cluster master and keeps no state of its own.

type snapshotSettleRequest struct {
	RequestID string `json:"request_id"`
	Outcome   string `json:"outcome"`
}

// snapshotSettlePayload is the replay record: the same request_id for another VM is a changed payload.
type snapshotSettlePayload struct {
	VMID string `json:"vm_id"`
	snapshotSettleRequest
}

// settleSnapshotRecovery implements POST /api/v1/vms/{id}/snapshot-recovery/settle.
func (c *Controller) settleSnapshotRecovery(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body snapshotSettleRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(body.RequestID) || (body.Outcome != protocol.SnapshotSettlePivoted && body.Outcome != protocol.SnapshotSettleNotPivoted) {
		fail(w, http.StatusBadRequest, "stable request_id and an outcome of pivoted or not_pivoted required")
		return
	}
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	payload := snapshotSettlePayload{VMID: id, snapshotSettleRequest: body}
	if c.replayResource(w, tx, body.RequestID, "cluster-snapshot-settle", payload) {
		return
	}
	var appliance int
	if err = tx.QueryRow("SELECT count(*) FROM appliances WHERE id=?", id).Scan(&appliance); err != nil {
		fail(w, http.StatusInternalServerError, "resource lookup failed")
		return
	}
	if appliance > 0 {
		fail(w, http.StatusConflict, "the Controller appliance is managed from its host's local page, not here")
		return
	}
	var cluster string
	if err = tx.QueryRow("SELECT r.cluster_id FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.id=? AND o.status='succeeded'", id).Scan(&cluster); err != nil {
		if err == sql.ErrNoRows {
			c.failMissingVM(w, id)
		} else {
			fail(w, http.StatusInternalServerError, "resource lookup failed")
		}
		return
	}
	master, status, err := c.freshClusterMaster(tx, cluster, "settle an interrupted snapshot delete")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-snapshot-settle", Cluster: &protocol.ClusterCommand{
		RequestID:      body.RequestID,
		Action:         "snapshot-settle",
		Membership:     protocol.ClusterMembership{MasterHostID: master},
		SnapshotSettle: &protocol.ClusterVMSnapshotSettleRequest{VMID: id, Outcome: body.Outcome},
	}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, master, id, "cluster-snapshot-settle:"+id+":"+opID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the snapshot cleanup request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}
