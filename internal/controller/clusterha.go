// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// setClusterHA relays PUT /api/v1/clusters/{id}/ha. The cluster master keeps the setting
// and reports it in its membership; the Controller keeps no copy.
func (c *Controller) setClusterHA(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID string             `json:"request_id"`
		HA        protocol.ClusterHA `json:"ha"`
		Expected  protocol.ClusterHA `json:"expected"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.ClusterHARequest{ClusterID: r.PathValue("id"), HA: body.HA, Expected: body.Expected}
	if !nameValid(body.RequestID) || request.Valid() != nil {
		fail(w, 400, "a stable request_id, cluster and a valid HA setting are required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-ha", request, request.ClusterID) {
		return
	}
	master, status, err := c.freshClusterMaster(tx, request.ClusterID, "change high availability")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	for _, policy := range append(slices.Clone(request.HA.Policies), request.Expected.Policies...) {
		if len(policy.ApplicationHardware) > 0 && !hostSupportsCapability(tx, master, protocol.AppHardwareCapability) {
			fail(w, 409, "the cluster master needs application hardware runtime support")
			return
		}
	}
	id := random()
	cmd := protocol.Command{OperationID: id, Kind: "cluster-ha", ClusterHA: &request}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, request.ClusterID, master, request.ClusterID, "cluster-ha:"+id, cmd, request)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the high availability setting")
		return
	}
	write(w, 202, op)
}

// clusterHAView is the master's last report of the cluster's HA. Nothing here is stored.
type clusterHAView struct {
	ClusterID     string                `json:"cluster_id"`
	Authoritative bool                  `json:"authoritative"`
	Connection    string                `json:"connection"`
	HA            *protocol.ClusterHA   `json:"ha"`
	Refusals      map[string]string     `json:"refusals"`
	Status        []protocol.HAVMStatus `json:"status"`
	Approvals     []protocol.HAApproval `json:"approvals"`
	Events        []protocol.HAEvent    `json:"events"`
}

// reportedHA returns the master's reported HA state, empty unless the master is fresh.
func (c *Controller) reportedHA(tx *sql.Tx, cluster string) (clusterHAView, int, error) {
	out := clusterHAView{ClusterID: cluster, Connection: "unknown", Refusals: map[string]string{}, Status: []protocol.HAVMStatus{}, Approvals: []protocol.HAApproval{}, Events: []protocol.HAEvent{}}
	masterID, status, err := clusterMasterOf(tx, cluster)
	if err != nil {
		return out, status, err
	}
	hosts, err := c.clusterHosts(tx)
	if err != nil {
		return out, http.StatusInternalServerError, errors.New("host lookup failed")
	}
	master := hosts[masterID]
	if master.id != "" {
		out.Connection = master.connection
	}
	if m := master.inventory.Managed; out.Connection == "fresh" && m != nil {
		out.Authoritative = true
		if m.Membership != nil {
			out.HA = m.Membership.HA
		}
		if m.HARefusals != nil {
			out.Refusals = m.HARefusals
		}
		if m.HAStatus != nil {
			out.Status = m.HAStatus
		}
		if m.HAApprovals != nil {
			out.Approvals = m.HAApprovals
		}
		if m.HAEvents != nil {
			out.Events = m.HAEvents
		}
	}
	return out, 0, nil
}

// clusterHA serves GET /api/v1/clusters/{id}/ha.
func (c *Controller) clusterHA(w http.ResponseWriter, r *http.Request, user, csrf string) {
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	view, status, err := c.reportedHA(tx, r.PathValue("id"))
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	write(w, 200, view)
}

// decideClusterHAApproval relays POST /api/v1/clusters/{id}/ha/approvals/{approval_id}. The master
// keeps the approval and does or dismisses the held action.
func (c *Controller) decideClusterHAApproval(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID string `json:"request_id"`
		Approve   bool   `json:"approve"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.ClusterHAApprovalRequest{ClusterID: r.PathValue("id"), ApprovalID: r.PathValue("approval_id"), Approve: body.Approve}
	if !nameValid(body.RequestID) || request.Valid() != nil {
		fail(w, 400, "a stable request_id, cluster and approval are required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-ha-approval", request, request.ClusterID) {
		return
	}
	master, status, err := c.freshClusterMaster(tx, request.ClusterID, "decide a high availability action")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	view, status, err := c.reportedHA(tx, request.ClusterID)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if !slices.ContainsFunc(view.Approvals, func(a protocol.HAApproval) bool { return a.ID == request.ApprovalID }) {
		fail(w, 404, "the master holds no such approval")
		return
	}
	id := random()
	cmd := protocol.Command{OperationID: id, Kind: "cluster-ha-approval", ClusterHAApproval: &request}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, request.ClusterID, master, request.ClusterID, "cluster-ha-approval:"+id, cmd, request)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the high availability setting")
		return
	}
	write(w, 202, op)
}
