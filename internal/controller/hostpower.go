// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type hostPowerAPIRequest struct {
	RequestID string `json:"request_id"`
	protocol.HostPowerRequest
}

func (c *Controller) powerClusterHost(w http.ResponseWriter, r *http.Request, user, csrf string) {
	expiresAt := time.Now().UTC().Add(protocol.HostPowerAdmissionWindow)
	cluster, host := r.PathValue("id"), r.PathValue("host_id")
	var body hostPowerAPIRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(cluster) || !nameValid(host) || !nameValid(body.RequestID) || body.Valid(host) != nil {
		fail(w, http.StatusBadRequest, "a stable request_id, valid action and confirmed_host_id matching the route are required")
		return
	}
	payload := struct {
		ClusterID string `json:"cluster_id"`
		HostID    string `json:"host_id"`
		hostPowerAPIRequest
	}{cluster, host, body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-host-power", payload) {
		return
	}
	if status, err := hostKnown(tx, host); err != nil {
		fail(w, status, err.Error())
		return
	}
	master, status, err := c.freshClusterMaster(tx, cluster, "power a host")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	inv, err := hostInventory(tx, master)
	if err != nil {
		fail(w, http.StatusInternalServerError, "inventory unavailable")
		return
	}
	membership := reportedMembership(inv)
	member := maintenanceMember(membership, host)
	if member == nil || member.Status != "ready" {
		fail(w, http.StatusConflict, "the target is not a ready member of the selected cluster")
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-host-power", Cluster: &protocol.ClusterCommand{
		RequestID: body.RequestID, Action: "host-power", MemberHostID: host, Power: &body.HostPowerRequest,
		Membership: protocol.ClusterMembership{MasterHostID: master}, PowerExpiresAt: expiresAt,
	}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, master, host, "cluster-host-power:"+host+":"+opID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the host power request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}
