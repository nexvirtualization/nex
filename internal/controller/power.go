// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"github.com/nexvirtualization/nex/internal/protocol"
	"net/http"
)

type powerRequest struct {
	RequestID string `json:"request_id"`
	Action    string `json:"action"`
}

// powerVM queues a durable start/shutdown/reboot/force-stop request for the VM's assigned
// host. Shutdown and reboot are ACPI requests the guest may ignore; the observed state,
// not the task result, establishes what happened.
func (c *Controller) powerVM(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v powerRequest
	if !decode(w, r, &v) {
		return
	}
	if !nameValid(v.RequestID) || !protocol.ValidPowerAction(v.Action) {
		fail(w, 400, "stable request_id and action start, shutdown, reboot or force-stop required")
		return
	}
	id := r.PathValue("id")
	host, cluster, _, _, err := c.vmPlacement(id)
	if err != nil {
		c.failMissingVM(w, id)
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if !c.requireAccessTx(w, tx, user, cluster, routeOperations["POST /api/v1/vms/{id}/power"].perms[v.Action]) {
		return
	}
	payload := map[string]string{"vm_id": id, "request_id": v.RequestID, "action": v.Action}
	if c.replayResource(w, tx, v.RequestID, "vm-power", payload, cluster) {
		return
	}
	if err = c.managedHost(tx, cluster, host); err != nil {
		fail(w, 409, err.Error())
		return
	}
	// Core queues the request and decides what it must wait for.
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: id, ClusterID: cluster, HostID: host, Action: v.Action}}
	op, err := c.saveResource(tx, user, requestCredential(r), v.RequestID, cluster, host, id, opID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the power request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}
