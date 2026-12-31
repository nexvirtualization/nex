// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"fmt"
	"net/http"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Maintenance mode is a durable flag inside the membership record the cluster master already
// owns. The Controller relays one command to the master and projects what the master
// reports; it never records a drain of its own, and the refusal that makes the flag mean
// anything is the master's.

// clusterMaintenanceConflicts are the master's membership-conflict refusals. They arrive as a
// failed operation, not as an HTTP status, so the projection marks them for the UI.
var clusterMaintenanceConflicts = []string{
	"cluster membership changed since this request was composed; review the cluster and try again",
	"cluster membership is unavailable",
}

type clusterMaintenanceAPIRequest struct {
	RequestID       string `json:"request_id"`
	Enabled         bool   `json:"enabled"`
	ExpectedVersion uint64 `json:"expected_version,omitempty"`
}

// clusterMaintenancePayload is the replay record: the client request plus the cluster and host it
// addressed, so the same request_id aimed elsewhere is a changed payload.
type clusterMaintenancePayload struct {
	ClusterID string `json:"cluster_id"`
	HostID    string `json:"host_id"`
	clusterMaintenanceAPIRequest
}

// setClusterMaintenance implements POST /api/v1/clusters/{id}/members/{host_id}/maintenance.
func (c *Controller) setClusterMaintenance(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, host := r.PathValue("id"), r.PathValue("host_id")
	var body clusterMaintenanceAPIRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(cluster) || !nameValid(host) || !nameValid(body.RequestID) {
		fail(w, http.StatusBadRequest, "cluster, host and a stable request_id are required")
		return
	}
	payload := clusterMaintenancePayload{ClusterID: cluster, HostID: host, clusterMaintenanceAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-maintenance", payload) {
		return
	}
	master, status, err := c.clusterMaintenanceTarget(tx, cluster, host, body.ExpectedVersion)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-maintenance", Cluster: &protocol.ClusterCommand{
		RequestID:       body.RequestID,
		Action:          "maintenance",
		Membership:      protocol.ClusterMembership{MasterHostID: master},
		MemberHostID:    host,
		Enabled:         body.Enabled,
		ExpectedVersion: body.ExpectedVersion,
	}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, master, host, "cluster-maintenance:"+host+":"+opID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the maintenance request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

// clusterMaintenanceTarget returns the master the command must be addressed to. Every refusal
// here is what the Controller can already see from host reports; Core refuses again.
func (c *Controller) clusterMaintenanceTarget(tx *sql.Tx, cluster, host string, expected uint64) (string, int, error) {
	if status, err := hostKnown(tx, host); err != nil {
		return "", status, err
	}
	master, status, err := c.freshClusterMaster(tx, cluster, "record maintenance")
	if err != nil {
		return "", status, err
	}
	inv, err := hostInventory(tx, master)
	if err != nil {
		return "", http.StatusInternalServerError, fmt.Errorf("inventory unavailable")
	}
	membership := reportedMembership(inv)
	if membership == nil {
		return "", http.StatusConflict, fmt.Errorf("the cluster master has not reported its membership; maintenance cannot be recorded yet")
	}
	if maintenanceMember(membership, host) == nil {
		return "", http.StatusConflict, fmt.Errorf("this host is not a member of the selected cluster")
	}
	if expected != 0 && expected != membership.Generation {
		return "", http.StatusConflict, fmt.Errorf("the cluster's members changed since you loaded this page; reload and try again")
	}
	return master, 0, nil
}

func maintenanceMember(membership *protocol.ClusterMembership, host string) *protocol.ClusterMember {
	if membership == nil {
		return nil
	}
	for i, member := range membership.Members {
		if member.HostID == host && member.Status != "ejected" {
			return &membership.Members[i]
		}
	}
	return nil
}

// clusterMemberGuests is the drained host's own reported guest list, for the confirmation
// dialog. A host that is not reporting has no guest list: that is unknown, not none.
type clusterMemberGuests struct {
	Known   bool     `json:"known"`
	Total   int      `json:"total"`
	Running int      `json:"running"`
	Names   []string `json:"names"`
}

// memberGuests projects one host's mirrored inventory.vms.
func memberGuests(host hostRow) clusterMemberGuests {
	out := clusterMemberGuests{Names: []string{}}
	if host.id == "" || host.connection != "fresh" {
		return out
	}
	out.Known = true
	for _, vm := range host.inventory.VMs {
		out.Total++
		if vm.State == "running" {
			out.Running++
		}
		if len(out.Names) < 50 {
			out.Names = append(out.Names, vm.Name)
		}
	}
	return out
}

// memberOperation is the latest command of one kind this Controller holds for a host, so an
// asynchronous Core refusal is visible where the operator acted. Conflict marks the refusals
// the synchronous routes would have answered with 409.
type memberOperation struct {
	OperationID string `json:"operation_id"`
	Action      string `json:"action,omitempty"`
	Status      string `json:"status"`
	Error       string `json:"error"`
	Conflict    bool   `json:"conflict"`
}

// lastMaintenanceOperations returns the newest cluster-maintenance operation per drained host
// in one cluster. managed_resources.name is the member the command named.
func lastMaintenanceOperations(tx *sql.Tx, cluster string) (map[string]memberOperation, error) {
	rows, err := tx.Query("SELECT r.name,o.id,o.status,o.error FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='cluster-maintenance' AND r.cluster_id=? AND json_extract(r.payload,'$.cluster_id')=r.cluster_id ORDER BY o.rowid", cluster)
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
		v.Conflict = isClusterMaintenanceConflict(v.Status, v.Error)
		out[name] = v
	}
	return out, rows.Err()
}

func isClusterMaintenanceConflict(status, err string) bool {
	if status != "failed" {
		return false
	}
	for _, text := range clusterMaintenanceConflicts {
		if err == text {
			return true
		}
	}
	return false
}

// maintenanceSince renders the master's record; the zero time means "not drained".
func maintenanceSince(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

// maintenanceRefusal reports the mirrored membership's drain flag for a placement target, so
// the operator is not offered a host the master will refuse. Only a fresh master's record is
// used: a stale mirror is unknown, and Core decides either way.
func (c *Controller) maintenanceRefusal(tx *sql.Tx, cluster, master, host string) error {
	if c.managedHost(tx, cluster, master) != nil {
		return nil
	}
	inv, err := hostInventory(tx, master)
	if err != nil {
		return nil
	}
	if member := maintenanceMember(reportedMembership(inv), host); member != nil && member.Maintenance {
		return fmt.Errorf("the selected host is in maintenance mode; take it out of maintenance before placing or starting VMs on it")
	}
	return nil
}
