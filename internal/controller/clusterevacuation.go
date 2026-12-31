// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"fmt"
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Host evacuation is a durable operation the cluster master's Core runs: it puts the host in
// maintenance mode and moves the host's VMs to other hosts, one move at a time, and keeps a
// return obligation on each VM record (replicated with the authority). The Controller relays one
// cluster-evacuate command to the master, asks the master for its plan in one brokered round trip,
// and shows what the master reports in Managed.Evacuations; it chooses no target, drives no move
// and keeps nothing: a fresh Controller reads every evacuation, including one in progress, from
// the master.

type clusterEvacuationAPIRequest struct {
	RequestID       string `json:"request_id"`
	Action          string `json:"action"`
	ExitMaintenance bool   `json:"exit_maintenance,omitempty"`
}

// clusterEvacuationPayload is the replay record: the client request plus the cluster and host it
// addressed, so the same request_id aimed elsewhere is a changed payload.
type clusterEvacuationPayload struct {
	ClusterID string `json:"cluster_id"`
	HostID    string `json:"host_id"`
	clusterEvacuationAPIRequest
}

// evacuateClusterHost implements POST /api/v1/clusters/{id}/members/{host_id}/evacuation: one
// durable cluster-evacuate command (action evacuate, return or cancel) addressed to the master.
func (c *Controller) evacuateClusterHost(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, host := r.PathValue("id"), r.PathValue("host_id")
	var body clusterEvacuationAPIRequest
	if !decode(w, r, &body) {
		return
	}
	request := protocol.ClusterEvacuationRequest{Action: body.Action, ExitMaintenance: body.ExitMaintenance}
	if !nameValid(cluster) || !nameValid(host) || !nameValid(body.RequestID) || request.Valid() != nil {
		fail(w, http.StatusBadRequest, "cluster, host, a stable request_id and an action of evacuate, return or cancel are required")
		return
	}
	payload := clusterEvacuationPayload{ClusterID: cluster, HostID: host, clusterEvacuationAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-evacuate", payload) {
		return
	}
	master, status, err := c.clusterEvacuationTarget(tx, cluster, host)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-evacuate", Cluster: &protocol.ClusterCommand{
		RequestID:    body.RequestID,
		Action:       "evacuate",
		Membership:   protocol.ClusterMembership{MasterHostID: master},
		MemberHostID: host,
		Evacuation:   &request,
	}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, master, host, "cluster-evacuate:"+host+":"+opID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the evacuation request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

// previewClusterEvacuation implements POST /api/v1/clusters/{id}/members/{host_id}/evacuation/preview:
// the master's plan for the host, answered in one report round trip. Nothing is stored, so it is
// safe to repeat.
func (c *Controller) previewClusterEvacuation(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, host := r.PathValue("id"), r.PathValue("host_id")
	if !nameValid(cluster) || !nameValid(host) {
		fail(w, http.StatusBadRequest, "cluster and host are required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	master, status, err := c.clusterEvacuationTarget(tx, cluster, host)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: random(), ClusterID: cluster, HostID: master, Action: protocol.ClusterEvacuationPreviewAction, MemberHostID: host})
	if !ok {
		return
	}
	if result.Status != "succeeded" || result.Evacuation == nil {
		refusal := result.Error
		if refusal == "" {
			refusal = "the cluster master could not plan this evacuation"
		}
		fail(w, http.StatusConflict, refusal)
		return
	}
	write(w, http.StatusOK, result.Evacuation)
}

// clusterEvacuationTarget returns the master an evacuation request must be addressed to. Every
// refusal here is what the Controller can already see from host reports; Core refuses again.
func (c *Controller) clusterEvacuationTarget(tx *sql.Tx, cluster, host string) (string, int, error) {
	if status, err := hostKnown(tx, host); err != nil {
		return "", status, err
	}
	master, status, err := c.freshClusterMaster(tx, cluster, "evacuate a host")
	if err != nil {
		return "", status, err
	}
	inv, err := hostInventory(tx, master)
	if err != nil {
		return "", http.StatusInternalServerError, fmt.Errorf("inventory unavailable")
	}
	if maintenanceMember(reportedMembership(inv), host) == nil {
		return "", http.StatusConflict, fmt.Errorf("this host is not a member of the selected cluster")
	}
	return master, 0, nil
}

// lastEvacuationOperations returns the newest cluster-evacuate operation per host in one cluster,
// so an asynchronous Core refusal is visible where the operator acted. managed_resources.name is
// the member the command named.
func lastEvacuationOperations(tx *sql.Tx, cluster string) (map[string]memberOperation, error) {
	rows, err := tx.Query("SELECT r.name,o.id,o.status,o.error FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='cluster-evacuate' AND r.cluster_id=? AND json_extract(r.payload,'$.cluster_id')=r.cluster_id ORDER BY o.rowid", cluster)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]memberOperation{}
	for rows.Next() {
		var name string
		var v memberOperation
		if err = rows.Scan(&name, &v.OperationID, &v.Status, &v.Error); err != nil {
			return nil, err
		}
		out[name] = v
	}
	return out, rows.Err()
}

// reportedEvacuation is the master's own report of one host's evacuation, or nil.
func reportedEvacuation(master hostRow, host string) *protocol.ClusterEvacuation {
	if master.inventory.Managed == nil {
		return nil
	}
	for i, evacuation := range master.inventory.Managed.Evacuations {
		if evacuation.HostID == host {
			return &master.inventory.Managed.Evacuations[i]
		}
	}
	return nil
}
