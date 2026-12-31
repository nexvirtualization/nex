// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Moving a VM between hosts is the cluster master's operation: it checks the target, drives the
// source and target hosts and records the new owner in cluster/vms.json. The Controller relays one
// command to the master, and its VM mirror follows the owner the master reports.

type migrateRequest struct {
	RequestID    string `json:"request_id"`
	TargetHostID string `json:"target_host_id"`
	// SourcePoweredOff is the operator's confirmation that the VM's host is powered off; the
	// cluster master checks it before relying on it.
	SourcePoweredOff  bool                                 `json:"source_powered_off,omitempty"`
	ConfirmPoweredOff protocol.ClusterVMMigrateAttestation `json:"confirm_powered_off,omitzero"`
	// StorageMap is the operator's choice of target storage for copied disks; absent, Core chooses.
	StorageMap map[string]string `json:"storage_map,omitempty"`
}

// migratePayload is the replay record: the same request_id for another VM is a changed payload.
type migratePayload struct {
	VMID string `json:"vm_id"`
	migrateRequest
}

// migrateVM implements POST /api/v1/vms/{id}/migrate. A running VM migrates live; a stopped VM,
// or one whose host the operator confirmed powered off, is relocated without starting.
func (c *Controller) migrateVM(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body migrateRequest
	if !decode(w, r, &body) {
		return
	}
	if !nameValid(body.RequestID) || !nameValid(body.TargetHostID) {
		fail(w, http.StatusBadRequest, "stable request_id and target_host_id required")
		return
	}
	if err := protocol.ValidClusterVMStorageMap(body.StorageMap); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := body.ConfirmPoweredOff.Valid(body.SourcePoweredOff); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	payload := migratePayload{VMID: id, migrateRequest: body}
	if c.replayResource(w, tx, body.RequestID, "cluster-migrate", payload) {
		return
	}
	// A confirmation names the move it is for, whose target Core matches and may since have been
	// ejected; only a new move needs an active target.
	target := body.TargetHostID
	if !body.ConfirmPoweredOff.IsZero() {
		target = ""
	}
	cluster, master, status, err := c.moveEndpoints(tx, id, target)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	action := "migrate"
	if !body.ConfirmPoweredOff.IsZero() {
		action = protocol.ClusterVMMigrateConfirmAction
	}
	opID := random()
	cmd := protocol.Command{OperationID: opID, Kind: "cluster-migrate", Cluster: &protocol.ClusterCommand{
		RequestID:  body.RequestID,
		Action:     action,
		Membership: protocol.ClusterMembership{MasterHostID: master},
		Migrate: &protocol.ClusterVMMigrateRequest{
			VMID: id, TargetHostID: body.TargetHostID, SourcePoweredOff: body.SourcePoweredOff,
			ConfirmPoweredOff: body.ConfirmPoweredOff, StorageMap: body.StorageMap,
		},
	}}
	op, err := c.saveResource(tx, user, requestCredential(r), body.RequestID, cluster, master, id, "cluster-migrate:"+id+":"+opID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the migration request")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

// moveEndpoints resolves what a move or its preview needs: the VM's cluster, that cluster's fresh
// master and the master's capabilities. The error carries the HTTP status to answer with.
func (c *Controller) moveEndpoints(tx *sql.Tx, id, targetHostID string) (cluster, master string, status int, err error) {
	var appliance int
	if err = tx.QueryRow("SELECT count(*) FROM appliances WHERE id=?", id).Scan(&appliance); err != nil {
		return "", "", http.StatusInternalServerError, errors.New("resource lookup failed")
	}
	if appliance > 0 {
		return "", "", http.StatusConflict, errors.New("the Controller appliance is managed from its host's local page, not moved here")
	}
	if err = tx.QueryRow("SELECT r.cluster_id FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.id=? AND o.status='succeeded'", id).Scan(&cluster); err != nil {
		if err == sql.ErrNoRows {
			status, message := c.missingVM(id)
			return "", "", status, errors.New(message)
		}
		return "", "", http.StatusInternalServerError, errors.New("resource lookup failed")
	}
	if targetHostID != "" {
		var targetCluster string
		if tx.QueryRow("SELECT cluster_id FROM active_cluster_hosts WHERE id=?", targetHostID).Scan(&targetCluster) != nil {
			return "", "", http.StatusNotFound, errors.New("target host not found")
		}
		if targetCluster != cluster {
			return "", "", http.StatusConflict, errors.New("the target host is not in the VM's cluster")
		}
	}
	master, status, err = c.freshClusterMaster(tx, cluster, "move a VM")
	if err != nil {
		return "", "", status, err
	}
	return cluster, master, 0, nil
}

type migratePreviewRequest struct {
	TargetHostID string `json:"target_host_id"`
}

// migratePreview implements POST /api/v1/vms/{id}/migrate-preview: one brokered round trip to the
// cluster master, which says what the move would copy or why it is refused. Nothing is stored.
func (c *Controller) migratePreview(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.previewMove(w, r, false)
}

func (c *Controller) migratePreflight(w http.ResponseWriter, r *http.Request, user, csrf string) {
	c.previewMove(w, r, true)
}

func (c *Controller) previewMove(w http.ResponseWriter, r *http.Request, all bool) {
	var body migratePreviewRequest
	if !all {
		if !decode(w, r, &body) {
			return
		}
		if !nameValid(body.TargetHostID) {
			fail(w, http.StatusBadRequest, "target_host_id required")
			return
		}
	} else {
		var empty *struct{}
		if !decode(w, r, &empty) {
			return
		}
		if empty == nil {
			fail(w, http.StatusBadRequest, "expected an empty object")
			return
		}
	}
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	cluster, master, status, err := c.moveEndpoints(tx, id, body.TargetHostID)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	result, ok := c.relayClusterRequest(w, r, protocol.ClusterRequest{RequestID: random(), ClusterID: cluster, HostID: master, Action: protocol.ClusterVMMovePreviewAction, VMMove: &protocol.ClusterVMMovePreviewRequest{AllHosts: all, VMID: id, TargetHostID: body.TargetHostID}})
	if !ok {
		return
	}
	if result.Status != "succeeded" || result.VMMove == nil {
		refusal := result.Error
		if refusal == "" {
			refusal = "the cluster master could not preview the move"
		}
		fail(w, http.StatusConflict, refusal)
		return
	}
	write(w, http.StatusOK, result.VMMove)
}

// rehomeVMs points the Controller's mirror of each held cluster VM at the host the cluster master
// records as its owner, so later commands follow a VM the master moved. Complete master
// definitions also restore offline owners; their placeholders carry no credentials or observations.
func rehomeVMs(tx *sql.Tx, cluster string, owners []protocol.ClusterVMOwnership) error {
	membership, err := clusterMembershipProjection(tx, cluster)
	if err != nil {
		return err
	}
	for _, owner := range owners {
		if owner.ClusterID != cluster || owner.Deleted {
			continue
		}
		if owner.Spec != nil && membership != nil && membership.Valid() == nil {
			if err := adoptClusterOwnerVM(tx, cluster, membership, owner); err != nil {
				return err
			}
		}
		var raw, current string
		err := tx.QueryRow("SELECT r.command,r.host_id FROM managed_resources r JOIN operations o ON o.id=r.operation_id JOIN hosts h ON h.id=? AND h.cluster_id=r.cluster_id WHERE r.id=? AND r.kind='vm-create' AND r.cluster_id=? AND o.status='succeeded'", owner.HostID, owner.VMID, cluster).Scan(&raw, &current)
		if err == sql.ErrNoRows || err == nil && current == owner.HostID {
			continue
		}
		if err != nil {
			return err
		}
		var cmd protocol.Command
		if json.Unmarshal([]byte(raw), &cmd) != nil || cmd.VM == nil {
			continue
		}
		cmd.VM.HostID = owner.HostID
		command, err := json.Marshal(cmd)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE managed_resources SET host_id=?,command=? WHERE id=? AND kind='vm-create'", owner.HostID, string(command), owner.VMID); err != nil {
			return err
		}
	}
	return nil
}

// adoptClusterOwnerVM is called only behind adoptManaged's authenticated recorded-master gate.
// Registration/access observations are irrelevant to recovering an existing definition;
// command paths still require fresh admission from Core before changing or starting it.
func adoptClusterOwnerVM(tx *sql.Tx, cluster string, membership *protocol.ClusterMembership, owner protocol.ClusterVMOwnership) error {
	spec := *owner.Spec
	if !identifierValid(owner.VMID) || spec.ID != owner.VMID || spec.HostID != owner.HostID || spec.ClusterID != cluster || spec.Revision != owner.Revision ||
		protocol.ValidateVMSpec(spec) != nil || spec.CPU.Count > 64 || spec.Memory.SizeMiB > 262144 {
		return nil
	}
	member := maintenanceMember(membership, owner.HostID)
	if member == nil || member.Status != "ready" {
		return nil
	}
	var hostCluster string
	err := tx.QueryRow("SELECT cluster_id FROM hosts WHERE id=?", owner.HostID).Scan(&hostCluster)
	if err != nil && err != sql.ErrNoRows {
		return err
	}
	if err == nil && hostCluster != cluster {
		return nil
	}
	if err := moveFailedVMCreateRecord(tx, owner.VMID); err != nil {
		return err
	}
	var raw, kind, heldCluster, status string
	var cmd protocol.Command
	heldErr := tx.QueryRow("SELECT r.command,r.kind,r.cluster_id,o.status FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id=?", owner.VMID).Scan(&raw, &kind, &heldCluster, &status)
	if heldErr != nil && heldErr != sql.ErrNoRows {
		return heldErr
	}
	// An executable command must keep its original payload until Core settles it.
	if heldErr == nil && (status != "succeeded" || kind != "vm-create" || heldCluster != cluster || json.Unmarshal([]byte(raw), &cmd) != nil || cmd.VM == nil || cmd.VM.Revision > spec.Revision) {
		return nil
	}
	// Preserve other resource identities and cluster-wide VM name uniqueness.
	var conflicts int
	if err := tx.QueryRow("SELECT count(*) FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.id!=? AND r.kind='vm-create' AND r.cluster_id=? AND r.name=? AND o.status!='failed'", owner.VMID, cluster, spec.Name).Scan(&conflicts); err != nil {
		return err
	}
	if conflicts != 0 {
		return nil
	}
	if err == sql.ErrNoRows {
		// This passive projection has no certificate and grants no Controller access.
		if _, err = tx.Exec("INSERT INTO hosts(id,cluster_id,hostname) VALUES(?,?,?)", owner.HostID, cluster, member.Hostname); err != nil {
			return err
		}
	}
	spec.StartAfterCreate = false
	if heldErr == nil {
		cmd.VM = &spec
		command, err := json.Marshal(cmd)
		if err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE managed_resources SET host_id=?,name=?,command=? WHERE id=? AND kind='vm-create'", owner.HostID, spec.Name, string(command), owner.VMID)
		return err
	}
	payload := spec
	payload.ID = ""
	request := "adopt-vm:" + owner.HostID + ":" + owner.VMID
	cmd = protocol.Command{OperationID: random(), Kind: "vm-create", VM: &spec}
	command, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	body, err := json.Marshal(createVMRequest{RequestID: request, VMCreateSpec: payload})
	if err != nil {
		return err
	}
	now := stamp()
	if _, err = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?)", cmd.OperationID, owner.HostID, cmd.Kind, request, "succeeded", "", now, now, "system"); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO managed_resources VALUES(?,?,?,?,?,?,?,?,?)", owner.VMID, cmd.Kind, cluster, owner.HostID, spec.Name, request, string(body), string(command), cmd.OperationID); err != nil {
		return err
	}
	return auditDetail(tx, "adopt.vm", owner.VMID, "definition recovered from cluster master")
}

// lastMigrations returns this Controller's newest move request per VM, so an asynchronous
// refusal by the cluster master is shown on the VM it was asked for.
func (c *Controller) lastMigrations() (map[string]protocol.Operation, error) {
	return c.lastMigrationsQ(c.readDB)
}

func (c *Controller) lastMigrationsQ(q sqlQuerier) (map[string]protocol.Operation, error) {
	rows, err := q.Query("SELECT r.name,r.payload,o.id FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='cluster-migrate' ORDER BY o.rowid")
	if err != nil {
		return nil, err
	}
	newest := map[string]string{}
	for rows.Next() {
		var vm, raw, op string
		var payload migratePayload
		if err = rows.Scan(&vm, &raw, &op); err == nil {
			err = json.Unmarshal([]byte(raw), &payload)
		}
		if err != nil {
			rows.Close()
			return nil, err
		}
		// A powered-off confirmation has its own task result and never starts a move.
		if !payload.ConfirmPoweredOff.IsZero() {
			continue
		}
		newest[vm] = op
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	out := map[string]protocol.Operation{}
	for vm, op := range newest {
		if out[vm], err = scanOperation(q.QueryRow("SELECT * FROM operations WHERE id=?", op)); err != nil {
			return nil, err
		}
	}
	return out, nil
}
