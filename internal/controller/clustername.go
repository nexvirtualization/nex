// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func (c *Controller) renameCluster(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body struct {
		RequestID    string `json:"request_id"`
		Name         string `json:"name"`
		ExpectedName string `json:"expected_name"`
	}
	if !decode(w, r, &body) {
		return
	}
	request := protocol.ClusterRenameRequest{ClusterID: r.PathValue("id"), Name: body.Name, ExpectedName: body.ExpectedName}
	if !nameValid(body.RequestID) || request.Valid() != nil {
		fail(w, 400, "a stable request_id, cluster, name and expected_name are required")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, "cluster-rename", request, request.ClusterID) {
		return
	}
	master, status, err := c.freshClusterMaster(tx, request.ClusterID, "rename the cluster")
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	var name string
	if tx.QueryRow("SELECT name FROM clusters WHERE id=?", request.ClusterID).Scan(&name) != nil {
		fail(w, 500, "cluster lookup failed")
		return
	}
	if name != request.ExpectedName {
		fail(w, 409, "cluster name changed; refresh and try again")
		return
	}
	id := random()
	cmd := protocol.Command{OperationID: id, Kind: "cluster-rename", ClusterRename: &request}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, request.ClusterID, master, request.ClusterID, "cluster-rename:"+id, cmd, request)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the new name")
		return
	}
	write(w, 202, op)
}

var errClusterNameMismatch = errors.New("cluster name must match the reporting master's durable membership")

// Names are projections of fresh reports from the cluster's recorded master.
func (c *Controller) adoptClusterName(tx *sql.Tx, host string, inv *protocol.Inventory) error {
	if inv == nil || inv.Managed == nil || inv.Managed.ClusterName == "" {
		return nil
	}
	m := inv.Managed
	var cluster, master string
	if err := tx.QueryRow("SELECT p.id,p.master_host_id FROM hosts h JOIN clusters p ON p.id=h.cluster_id WHERE h.id=?", host).Scan(&cluster, &master); err != nil {
		return err
	}
	if master != host || m.Membership == nil || m.Membership.Valid() != nil || m.Membership.ClusterID != cluster || m.Membership.MasterHostID != host {
		return nil
	}
	if !nameValid(m.ClusterName) || (m.Membership.Name != "" && m.Membership.Name != m.ClusterName) {
		return errClusterNameMismatch
	}
	if _, err := tx.Exec("UPDATE clusters SET name=? WHERE id=? AND master_host_id=?", m.ClusterName, cluster, host); err != nil {
		return err
	}
	for id, receipt := range m.Membership.Renames {
		var raw string
		var cmd protocol.Command
		err := tx.QueryRow("SELECT command FROM managed_resources WHERE operation_id=? AND cluster_id=? AND kind='cluster-rename'", id, cluster).Scan(&raw)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return err
		}
		if json.Unmarshal([]byte(raw), &cmd) != nil || cmd.ClusterRename == nil || *cmd.ClusterRename != receipt {
			continue
		}
		if _, err := tx.Exec("UPDATE operations SET status='succeeded',error='',updated_at=? WHERE id=? AND status IN ('queued','dispatched','needs_attention')", stamp(), id); err != nil {
			return err
		}
	}
	return nil
}
