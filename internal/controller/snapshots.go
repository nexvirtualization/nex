// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type createSnapshotRequest struct {
	RequestID   string `json:"request_id"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
}

type snapshotOperationRequest struct {
	RequestID string `json:"request_id"`
}

type bulkDeleteSnapshotsRequest struct {
	RequestID   string   `json:"request_id"`
	SnapshotIDs []string `json:"snapshot_ids"`
}

type revertSnapshotRequest struct {
	RequestID      string `json:"request_id"`
	StopFirst      bool   `json:"stop_first,omitempty"`
	SafetySnapshot bool   `json:"safety_snapshot,omitempty"`
}

type updateSnapshotMetadataRequest struct {
	RequestID   string `json:"request_id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// listVMSnapshots returns the cluster master's compact catalog for one VM.
func (c *Controller) listVMSnapshots(w http.ResponseWriter, r *http.Request, user, csrf string) {
	vmID := r.PathValue("id")
	host, cluster, revoked, _, err := c.vmPlacement(vmID)
	if err != nil {
		c.failMissingVM(w, vmID)
		return
	}
	var master string
	var masterRevoked bool
	if c.readDB.QueryRow("SELECT p.master_host_id,coalesce(h.revoked,1) FROM clusters p LEFT JOIN hosts h ON h.id=p.master_host_id WHERE p.id=?", cluster).Scan(&master, &masterRevoked) != nil || master == "" {
		fail(w, 503, "cluster master is unavailable")
		return
	}
	// A stale master's list can still hold snapshots a host has deleted since; the VM's own host
	// keeps the list of a VM on its own storage.
	if !c.hostFresh(master, masterRevoked) {
		c.relayVMSnapshots(w, r, vmID, host, revoked, false)
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	inv, err := hostInventory(tx, master)
	if err != nil {
		fail(w, 500, "inventory lookup failed")
		return
	}
	if inv.Managed == nil || !inv.Managed.ClusterVMSnapshotsReported {
		// A master that has just started leaves its list out until its members have reported.
		tx.Rollback()
		c.relayVMSnapshots(w, r, vmID, host, revoked, true)
		return
	}
	out := make([]protocol.ClusterVMSnapshot, 0)
	for _, snapshot := range inv.Managed.ClusterVMSnapshots {
		if snapshot.VMID == vmID {
			out = append(out, snapshot)
		}
	}
	write(w, 200, out)
}

// relayVMSnapshots asks the VM's own host for the VM's snapshots while the cluster master is
// offline or catching up with its members.
func (c *Controller) relayVMSnapshots(w http.ResponseWriter, r *http.Request, vmID, host string, revoked, catchingUp bool) {
	var hostname string
	c.readDB.QueryRow("SELECT hostname FROM hosts WHERE id=?", host).Scan(&hostname)
	refuse := func(status int, message string) {
		if catchingUp {
			status, message = 503, "the cluster master is catching up; try again shortly"
		}
		fail(w, status, message)
	}
	if !c.hostFresh(host, revoked) {
		refuse(503, "the cluster master and the VM's host "+hostname+" are offline or not reporting")
		return
	}
	status, body, refusal, ok := c.askAgent(w, r, host, "/vm-snapshots", url.Values{"vm_id": {vmID}}, "snapshot list")
	if !ok {
		return
	}
	switch status {
	case 200:
	default:
		refuse(status, "the cluster master is offline and "+hostname+" cannot list this VM's snapshots: "+refusal)
		return
	}
	var out []protocol.ClusterVMSnapshot
	if json.Unmarshal(body, &out) != nil || out == nil || slices.ContainsFunc(out, func(s protocol.ClusterVMSnapshot) bool { return s.VMID != vmID }) {
		fail(w, 502, "the VM's host returned an invalid snapshot list")
		return
	}
	write(w, 200, out)
}

func (c *Controller) createVMSnapshot(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body createSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.VMSnapshotRequest{Name: body.Name, Description: body.Description}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if req.ValidFor("snapshot-create") != nil {
		fail(w, 400, "stable request_id and a valid snapshot name or description required")
		return
	}
	c.enqueueVMSnapshot(w, r.PathValue("id"), user, requestCredential(r), body.RequestID, body.RequestID, "snapshot-create", &req, body)
}

func (c *Controller) revertVMSnapshot(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body revertSnapshotRequest
	if !decode(w, r, &body) {
		return
	}
	snapshotID := r.PathValue("snapshot_id")
	req := protocol.VMSnapshotRequest{SnapshotID: snapshotID, StopFirst: body.StopFirst, SafetySnapshot: body.SafetySnapshot}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == snapshotID ||
		!protocol.ValidSnapshotOperationID(snapshotID) {
		fail(w, 400, "stable request_id distinct from snapshot_id required")
		return
	}
	c.enqueueVMSnapshot(w, r.PathValue("id"), user, requestCredential(r), body.RequestID, body.RequestID, "snapshot-revert", &req, body)
}

func (c *Controller) deleteVMSnapshot(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body snapshotOperationRequest
	if !decode(w, r, &body) {
		return
	}
	snapshotID := r.PathValue("snapshot_id")
	req := protocol.VMSnapshotRequest{SnapshotID: snapshotID}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == snapshotID ||
		!protocol.ValidSnapshotOperationID(snapshotID) {
		fail(w, 400, "stable request_id distinct from snapshot_id required")
		return
	}
	c.enqueueVMSnapshot(w, r.PathValue("id"), user, requestCredential(r), body.RequestID, body.RequestID, "snapshot-delete", &req, body)
}

func (c *Controller) deleteVMSnapshots(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body bulkDeleteSnapshotsRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.VMSnapshotRequest{SnapshotIDs: body.SnapshotIDs}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if req.ValidBulkDelete() != nil || slices.Contains(body.SnapshotIDs, body.RequestID) {
		fail(w, 400, "stable request_id distinct from 1 to 32 distinct valid snapshot_ids required")
		return
	}
	c.enqueueVMSnapshot(w, r.PathValue("id"), user, requestCredential(r), body.RequestID, body.RequestID, "snapshot-delete", &req, body)
}

func (c *Controller) updateVMSnapshotMetadata(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body updateSnapshotMetadataRequest
	if !decode(w, r, &body) {
		return
	}
	vmID, snapshotID := r.PathValue("id"), r.PathValue("snapshot_id")
	req := protocol.VMSnapshotRequest{SnapshotID: snapshotID, Name: body.Name, Description: body.Description}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !protocol.ValidSnapshotOperationID(snapshotID) ||
		req.ValidFor("snapshot-metadata") != nil {
		fail(w, 400, "stable request_id, snapshot_id and name required")
		return
	}
	c.enqueueVMSnapshot(w, vmID, user, requestCredential(r), body.RequestID, body.RequestID, "snapshot-metadata", &req, body)
}

func (c *Controller) enqueueVMSnapshot(w http.ResponseWriter, vmID, user, credential, requestID, operationID, kind string, snapshot *protocol.VMSnapshotRequest, payload any) {
	host, cluster, _, _, err := c.vmPlacement(vmID)
	if err != nil {
		c.failMissingVM(w, vmID)
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	permission := map[string]string{"snapshot-create": "snapshot.create", "snapshot-metadata": "snapshot.create",
		"snapshot-revert": "snapshot.revert", "snapshot-delete": "snapshot.delete", "snapshot-clone": "vm.clone"}[kind]
	if !c.requireAccessTx(w, tx, user, cluster, permission) {
		return
	}
	if c.replayResource(w, tx, requestID, kind, payload, cluster, vmID) {
		return
	}
	if err = c.managedHost(tx, cluster, host); err != nil {
		fail(w, 409, err.Error())
		return
	}
	if snapshot != nil && snapshot.Clone != nil {
		// The copy goes to the host the request names, on one of that host's storages.
		target := cmp.Or(snapshot.Clone.HostID, host)
		if err = c.managedHost(tx, cluster, target); err != nil {
			fail(w, 409, "the clone's target host: "+err.Error())
			return
		}
		if _, err = c.readyStorageForHost(tx, snapshot.Clone.StorageID, cluster, target); err != nil {
			fail(w, 409, err.Error())
			return
		}
		if reason, err := newVMHeld(tx, cluster, snapshot.Clone.NewVMID, snapshot.Clone.NewVMName); err != nil {
			fail(w, 500, "new VM identity lookup failed")
			return
		} else if reason != "" {
			fail(w, 409, reason)
			return
		}
	}
	var pending int
	if err = tx.QueryRow("SELECT count(*) FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=? AND r.name=? AND o.status IN ('queued','dispatched') AND r.kind IN ('vm-update','vm-power','vm-media','vm-delete','vm-disk-detach','vm-disk-migrate','vm-disk-attach','snapshot-create','snapshot-revert','snapshot-delete','snapshot-metadata','snapshot-clone')", cluster, vmID).Scan(&pending); err != nil {
		fail(w, 500, "pending request lookup failed")
		return
	}
	if pending > 0 {
		fail(w, 409, "a change, power, media, delete or snapshot request for this VM is still pending; wait for its task")
		return
	}
	// Client request_id is the Core operation id; keep a distinct managed_resources row id so
	// it cannot collide with a VM or other resource primary key that shares the same string.
	var held int
	if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? OR operation_id=?", operationID, operationID).Scan(&held); err != nil {
		fail(w, 500, "snapshot identity lookup failed")
		return
	}
	if held > 0 {
		fail(w, 409, "request_id already used for another operation")
		return
	}
	vm, err := c.currentManagedVMSpec(tx, host, vmID)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	if vm.HostID != host || vm.ClusterID != cluster || vm.ID != vmID {
		fail(w, 409, "the VM is not on the selected host")
		return
	}
	if len(vm.Disks) == 0 {
		if kind == "snapshot-create" {
			fail(w, 409, "cannot take a snapshot of a VM with no disks")
			return
		}
		if kind == "snapshot-clone" && snapshot != nil && snapshot.Clone != nil && snapshot.Clone.FromCurrent {
			fail(w, 409, "cannot clone a VM with no disks")
			return
		}
	}
	rowID := "snapshot:" + requestID
	cmd := protocol.Command{OperationID: operationID, Kind: kind, VM: &vm, Snapshot: snapshot}
	op, err := c.saveResource(tx, user, credential, requestID, cluster, host, vmID, rowID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the snapshot request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}

func (c *Controller) currentManagedVMSpec(tx *sql.Tx, host, vmID string) (protocol.VMCreateSpec, error) {
	inv, err := hostInventory(tx, host)
	if err == nil && inv.Managed != nil {
		for _, vm := range inv.Managed.VMs {
			if vm.ID == vmID {
				return vm, nil
			}
		}
	}
	var command string
	err = tx.QueryRow("SELECT r.command FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.id=? AND o.status='succeeded'", vmID).Scan(&command)
	if err == sql.ErrNoRows {
		return protocol.VMCreateSpec{}, errors.New("current VM definition is unavailable")
	}
	if err != nil {
		return protocol.VMCreateSpec{}, err
	}
	var cmd protocol.Command
	if json.Unmarshal([]byte(command), &cmd) != nil || cmd.VM == nil || cmd.VM.ID != vmID {
		return protocol.VMCreateSpec{}, errors.New("current VM definition is unavailable")
	}
	return *cmd.VM, nil
}

// newVMHeld says why a new VM's ID or name is not free, or "" when both are. Any VM, restore as new
// or clone that has not failed holds its ID, so no second request can define the same VM on
// another host. A VM in the cluster, or a restore or clone still running, holds its name: adoption
// refuses a name the cluster already holds, and a finished one is adopted at its host's next report.
func newVMHeld(tx *sql.Tx, cluster, vmID, name string) (string, error) {
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM managed_resources r LEFT JOIN operations o ON o.id=r.operation_id WHERE r.id=?1 OR r.operation_id=?1 OR (o.status!='failed' AND (
		(r.kind='backup-restore-as-new' AND r.name=?1) OR (r.kind='snapshot-clone' AND json_extract(r.command,'$.snapshot.clone.new_vm_id')=?1)))`, vmID).Scan(&n); err != nil || n > 0 {
		return "new_vm_id is already used by another VM or operation", err
	}
	if err := tx.QueryRow(`SELECT count(*) FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=?1 AND o.status!='failed' AND (
		(r.kind='vm-create' AND r.name=?2) OR (o.status IN ('queued','dispatched','running','needs_attention') AND (
		(r.kind='backup-restore-as-new' AND json_extract(r.command,'$.restore.new_vm_name')=?2) OR
		(r.kind='snapshot-clone' AND json_extract(r.command,'$.snapshot.clone.new_vm_name')=?2))))`, cluster, name).Scan(&n); err != nil || n > 0 {
		return "new_vm_name is already used in the cluster by a VM or a restore or clone in progress", err
	}
	return "", nil
}
