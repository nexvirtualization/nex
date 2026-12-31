// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"fmt"
	"net/http"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A cluster rollout is a durable job the cluster master's Core runs (cluster/update.json, replicated as the
// authority section update_rollout): it stages everywhere, then updates one host at a time. The
// Controller asks, through one cluster-update command per request, and reads the master's record back
// from inventory. It schedules nothing, polls nothing and keeps no rollout state: delete this
// Controller and a fresh one reads the same rollout from the master.

type clusterUpdateAPIRequest struct {
	RequestID  string `json:"request_id"`
	Sequence   uint64 `json:"sequence,omitempty"`
	RunningVMs string `json:"running_vms,omitempty"`
}

type clusterUpdateControlAPIRequest struct {
	RequestID string `json:"request_id"`
	Action    string `json:"action"`
	HostID    string `json:"host_id,omitempty"`
}

type clusterUpdatePayload struct {
	ClusterID string `json:"cluster_id"`
	Kind      string `json:"kind"`
	RolloutID string `json:"rollout_id,omitempty"`
	clusterUpdateAPIRequest
	Action string `json:"action,omitempty"`
	HostID string `json:"host_id,omitempty"`
}

// clusterUpdateView is GET /api/v1/clusters/{id}/updates: the master's own rollout record, unchanged.
type clusterUpdateView struct {
	ClusterID  string                         `json:"cluster_id"`
	Connection string                         `json:"connection"`
	Supported  bool                           `json:"supported"`
	Rollout    *protocol.ClusterUpdateRollout `json:"rollout,omitempty"`
}

// clusterUpdateSupported is true only when the master and every host its membership lists can
// update their images.
func clusterUpdateSupported(tx *sql.Tx, master string, membership *protocol.ClusterMembership) (bool, string) {
	if !hostSupportsCapability(tx, master, protocol.ImageUpdateCapability) {
		return false, master
	}
	if membership == nil {
		return false, master
	}
	for _, member := range membership.Members {
		if member.Status != "ejected" && !hostSupportsCapability(tx, member.HostID, protocol.ImageUpdateCapability) {
			return false, member.HostID
		}
	}
	return true, ""
}

// clusterUpdates implements GET /api/v1/clusters/{id}/updates.
func (c *Controller) clusterUpdates(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	if !nameValid(cluster) {
		fail(w, http.StatusBadRequest, "cluster is required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	master, status, err := clusterMasterOf(tx, cluster)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	inv, err := hostInventory(tx, master)
	if err != nil {
		fail(w, http.StatusInternalServerError, "inventory unavailable")
		return
	}
	row, err := c.loadHostRow(tx, master)
	if err != nil {
		fail(w, http.StatusNotFound, "host not found")
		return
	}
	view := clusterUpdateView{ClusterID: cluster, Connection: row.connection}
	view.Supported, _ = clusterUpdateSupported(tx, master, reportedMembership(inv))
	if inv.Managed != nil && slices.Contains(row.capabilities, protocol.ImageUpdateCapability) {
		view.Rollout = inv.Managed.UpdateRollout
	}
	write(w, http.StatusOK, view)
}

// relayClusterUpdate implements the three POST routes: check (a dry run), rollouts and a control.
func (c *Controller) relayClusterUpdate(kind string) func(http.ResponseWriter, *http.Request, string, string) {
	return func(w http.ResponseWriter, r *http.Request, user, csrf string) {
		cluster, rollout := r.PathValue("id"), r.PathValue("rollout_id")
		var request protocol.ClusterUpdateRequest
		var requestID string
		payload := clusterUpdatePayload{ClusterID: cluster, Kind: kind, RolloutID: rollout}
		action := "update-rollout"
		if kind == "control" {
			var body clusterUpdateControlAPIRequest
			if !decode(w, r, &body) {
				return
			}
			requestID, action = body.RequestID, "update-control"
			request = protocol.ClusterUpdateRequest{RolloutID: rollout, Control: body.Action, HostID: body.HostID}
			payload.Action, payload.HostID = body.Action, body.HostID
		} else {
			var body clusterUpdateAPIRequest
			if !decode(w, r, &body) {
				return
			}
			requestID, payload.clusterUpdateAPIRequest = body.RequestID, body
			request = protocol.ClusterUpdateRequest{Sequence: body.Sequence, RunningVMs: body.RunningVMs, DryRun: kind == "check"}
		}
		if !nameValid(cluster) || !nameValid(requestID) || (rollout != "" && !nameValid(rollout)) {
			fail(w, http.StatusBadRequest, "cluster and a stable request_id are required")
			return
		}
		if err := request.Valid(action); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		tx, err := c.db.Begin()
		if err != nil {
			fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
			return
		}
		defer tx.Rollback()
		if c.replayResource(w, tx, requestID, "cluster-update", payload) {
			return
		}
		master, status, err := c.freshClusterMaster(tx, cluster, "update the cluster")
		if err != nil {
			fail(w, status, err.Error())
			return
		}
		inv, err := hostInventory(tx, master)
		if err != nil {
			fail(w, http.StatusInternalServerError, "inventory unavailable")
			return
		}
		if ok, host := clusterUpdateSupported(tx, master, reportedMembership(inv)); !ok {
			fail(w, http.StatusConflict, fmt.Sprintf("%s cannot update its image; updating the whole cluster needs image updates on every host", host))
			return
		}
		opID := random()
		cmd := protocol.Command{OperationID: opID, Kind: "cluster-update", Cluster: &protocol.ClusterCommand{
			RequestID: requestID, Action: action, Membership: protocol.ClusterMembership{MasterHostID: master}, Update: &request}}
		op, err := c.saveResource(tx, user, requestCredential(r), requestID, cluster, master, master, "cluster-update:"+cluster+":"+opID, cmd, payload)
		if err != nil || c.audit(tx, user, requestCredential(r), "cluster.update."+kind, cluster) != nil || tx.Commit() != nil {
			fail(w, http.StatusInternalServerError, "the Controller could not save the cluster update request")
			return
		}
		write(w, http.StatusAccepted, resourceResponse(cmd, op))
	}
}
