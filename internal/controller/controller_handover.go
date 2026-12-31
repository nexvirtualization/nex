// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Controller trust handover. After a replacement Controller has enrolled a cluster's master, the
// operator authorizes the master to bring the rest of the cluster across. This Controller only
// mints one enrollment token per member, bound to that member's host ID, and asks the master
// to deliver them; the master records and retries the work in Core, and each member re-enrolls
// itself through the ordinary replacement path. Nothing about the handover is kept here beyond
// the operation the master reports on.

// controllerHandoverTTL bounds how long a minted token is good for, so an offline member can
// still converge when it returns. Each token is single-use and bound to one host.
const controllerHandoverTTL = 24 * time.Hour

const controllerHandoverManualPrefix = "manual reconnect: "

type controllerHandoverAPIRequest struct {
	RequestID string `json:"request_id"`
}

type controllerHandoverPayload struct {
	ClusterID string `json:"cluster_id"`
	controllerHandoverAPIRequest
}

// handoverClusterMembers implements POST /api/v1/clusters/{id}/controller-handover.
func (c *Controller) handoverClusterMembers(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body controllerHandoverAPIRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(cluster) || !nameValid(body.RequestID) {
		fail(w, http.StatusBadRequest, "cluster and a stable request_id are required")
		return
	}
	payload := controllerHandoverPayload{ClusterID: cluster, controllerHandoverAPIRequest: body}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, body.RequestID, protocol.ControllerHandoverCommandKind, payload) {
		return
	}
	master, status, err := c.freshClusterMaster(tx, cluster, "hand its members to this Controller")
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
	if membership == nil || membership.Valid() != nil || membership.ClusterID != cluster || membership.MasterHostID != master {
		fail(w, http.StatusConflict, "the cluster master has not reported its membership yet; try again shortly")
		return
	}
	var site string
	if tx.QueryRow("SELECT site_id FROM clusters WHERE id=?", cluster).Scan(&site) != nil {
		fail(w, http.StatusNotFound, "cluster not found")
		return
	}
	cmd, op, err := c.queueControllerHandover(tx, user, requestCredential(r), body.RequestID, cluster, master, site, membership)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the handover request")
		return
	}
	if cmd.ControllerHandover == nil {
		write(w, http.StatusOK, map[string]any{"cluster_id": cluster, "host_ids": []string{}})
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

func (c *Controller) queueControllerHandover(tx *sql.Tx, user, credential, requestID, cluster, master, site string, membership *protocol.ClusterMembership) (protocol.Command, protocol.Operation, error) {
	expires := time.Now().Add(controllerHandoverTTL)
	request := protocol.ControllerHandoverRequest{RequestID: requestID, ClusterID: cluster, MasterHostID: master}
	for _, member := range membership.Members {
		if member.HostID == master || member.Status != "ready" {
			continue
		}
		var known int
		err := tx.QueryRow("SELECT 1 FROM hosts h WHERE id=? AND (revoked=1 OR EXISTS (SELECT 1 FROM certificates c WHERE c.host_id=h.id))", member.HostID).Scan(&known)
		if err == nil {
			continue // credential issued, including revoked hosts left to explicit re-enrollment
		}
		if err != sql.ErrNoRows {
			return protocol.Command{}, protocol.Operation{}, fmt.Errorf("host lookup failed: %w", err)
		}
		// A new click replaces this host's earlier unused handover tokens: none of them
		// belongs to a host row, so none is an operator-minted replacement token.
		if _, err = tx.Exec("DELETE FROM tokens WHERE host_id=? AND csr IS NULL", member.HostID); err != nil {
			return protocol.Command{}, protocol.Operation{}, fmt.Errorf("token storage failed: %w", err)
		}
		token := random()
		if _, err = tx.Exec("INSERT INTO tokens(hash,site_id,host_id,expires) VALUES(?,?,?,?)", digest(token), site, member.HostID, expires.Unix()); err != nil {
			return protocol.Command{}, protocol.Operation{}, fmt.Errorf("token storage failed: %w", err)
		}
		request.Members = append(request.Members, protocol.ControllerHandoverMember{HostID: member.HostID, Token: token, ExpiresAt: expires.UTC()})
	}
	if len(request.Members) == 0 {
		return protocol.Command{}, protocol.Operation{}, nil
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: protocol.ControllerHandoverCommandKind, ControllerHandover: &request}
	payload := controllerHandoverPayload{ClusterID: cluster, controllerHandoverAPIRequest: controllerHandoverAPIRequest{RequestID: requestID}}
	op, err := c.saveResource(tx, user, credential, requestID, cluster, master, "controller-handover", protocol.ControllerHandoverCommandKind+":"+opID, cmd, payload)
	return cmd, op, err
}

// handoverMemberIDs lists the members a stored handover command names, for its response.
func handoverMemberIDs(request *protocol.ControllerHandoverRequest) []string {
	ids := make([]string, 0, len(request.Members))
	for _, m := range request.Members {
		ids = append(ids, m.HostID)
	}
	return ids
}

// controllerHandoverOperation is the newest handover operation of a cluster.
type controllerHandoverOperation struct {
	Status, Error string
	CreatedAt     time.Time
	Named         []string // the members the command names
}

func lastControllerHandover(tx *sql.Tx, cluster string) (*controllerHandoverOperation, error) {
	var op controllerHandoverOperation
	var created, raw string
	err := tx.QueryRow("SELECT o.status,o.error,o.created_at,r.command FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind=? AND r.cluster_id=? AND json_extract(r.payload,'$.cluster_id')=r.cluster_id ORDER BY o.rowid DESC LIMIT 1", protocol.ControllerHandoverCommandKind, cluster).Scan(&op.Status, &op.Error, &created, &raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	op.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	var cmd protocol.Command
	if json.Unmarshal([]byte(raw), &cmd) == nil && cmd.ControllerHandover != nil {
		op.Named = handoverMemberIDs(cmd.ControllerHandover)
	}
	return &op, err
}

// controllerLink says how a member relates to this Controller: connected (it reports here),
// converging (its master is still handing it across), manual (it needs the operator to
// reconnect it) or "" when the newest handover never named it.
func controllerLink(connected bool, host string, op *controllerHandoverOperation) string {
	switch {
	case op == nil || !slices.Contains(op.Named, host):
		return ""
	case connected:
		return "connected"
	case op.Status == "failed" || time.Since(op.CreatedAt) > controllerHandoverTTL:
		return "manual"
	case op.Status == "needs_attention" && strings.HasPrefix(op.Error, controllerHandoverManualPrefix) &&
		strings.Contains(","+strings.TrimPrefix(op.Error, controllerHandoverManualPrefix)+",", ","+host+","):
		return "manual"
	}
	return "converging"
}

// scrubControllerHandoverTokens blanks enrollment tokens after Core reports an outcome or
// the tokens expire. Dispatch alone is not receipt: a lost report response must redeliver
// the same credential until Core acknowledges its durable work through the existing result.
// It runs with the cluster-join invitation sweep, including at startup and on the health tick.
func (c *Controller) scrubControllerHandoverTokens() {
	rows, err := c.db.Query("SELECT r.operation_id,r.command,o.status,o.created_at FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind=?", protocol.ControllerHandoverCommandKind)
	if err != nil {
		return
	}
	scrub, expired := map[string]string{}, []string{}
	for rows.Next() {
		var opID, raw, status, created string
		var cmd protocol.Command
		if rows.Scan(&opID, &raw, &status, &created) != nil || json.Unmarshal([]byte(raw), &cmd) != nil || cmd.ControllerHandover == nil {
			continue
		}
		at, parseErr := time.Parse(time.RFC3339Nano, created)
		pending := status == "queued" || status == "dispatched"
		if pending && parseErr == nil && time.Since(at) < controllerHandoverTTL {
			continue
		}
		if pending {
			expired = append(expired, opID)
		}
		found := false
		for i := range cmd.ControllerHandover.Members {
			found = found || cmd.ControllerHandover.Members[i].Token != ""
			cmd.ControllerHandover.Members[i].Token = ""
		}
		if b, e := json.Marshal(cmd); found && e == nil {
			scrub[opID] = string(b)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return
	}
	for opID, command := range scrub {
		c.db.Exec("UPDATE managed_resources SET command=? WHERE operation_id=?", command, opID)
	}
	for _, opID := range expired {
		c.db.Exec("UPDATE operations SET status='failed',error=?,updated_at=? WHERE id=? AND status IN ('queued','dispatched')", "the master did not acknowledge the handover before its tokens expired; start it again", stamp(), opID)
	}
}

// truncateWAL drops the stale page copies a scrub leaves in the write-ahead log. A busy
// checkpoint only delays that to the next sweep, so it is not an error.
func (c *Controller) truncateWAL() {
	if _, err := c.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		log.Printf("controller: wal checkpoint after token scrub: %v", err)
	}
}

// Importing a master authorizes its members to reconnect. Core owns delivery and
// retries; a fresh master report can renew expired Controller-owned credentials.
func (c *Controller) importClusterMembers(tx *sql.Tx, host string, inv *protocol.Inventory, firstMembership bool) error {
	if inv == nil || inv.Managed == nil || inv.Managed.Membership == nil {
		return nil
	}
	membership := inv.Managed.Membership
	if membership.Valid() != nil || membership.MasterHostID != host {
		return nil
	}
	var master, site string
	if err := tx.QueryRow("SELECT p.master_host_id,p.site_id FROM clusters p JOIN hosts h ON h.cluster_id=p.id WHERE p.id=? AND h.id=?", membership.ClusterID, host).Scan(&master, &site); err != nil {
		// Adoption can defer a self-reinitialized member until its former master
		// confirms the eject. That report is valid, but its new identity is not
		// accepted yet and must not authorize a handover.
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if master != host {
		return nil
	}
	accepted, err := clusterMembershipProjection(tx, membership.ClusterID)
	if err != nil {
		return err
	}
	if accepted == nil || accepted.MasterHostID != host || accepted.Generation != membership.Generation {
		return nil
	}
	membership = accepted
	previous, err := lastControllerHandover(tx, membership.ClusterID)
	if err != nil {
		return err
	}
	requestID := "import-cluster:" + host
	if previous == nil {
		if !firstMembership {
			return nil
		}
	} else {
		if time.Since(previous.CreatedAt) < controllerHandoverTTL {
			return nil
		}
		requestID += ":" + previous.CreatedAt.Format(time.RFC3339Nano)
	}
	_, _, err = c.queueControllerHandover(tx, "host:"+host, "", requestID, membership.ClusterID, host, site, membership)
	return err
}
