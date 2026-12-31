// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type vmDiskDetachAPIRequest struct {
	RequestID        string `json:"request_id"`
	DiskName         string `json:"disk_name"`
	ExpectedRevision *int   `json:"expected_revision,omitempty"`
}

type vmDiskMigrateAPIRequest struct {
	vmDiskDetachAPIRequest
	StorageID string `json:"storage_id,omitempty"`
}

type vmDiskAttachAPIRequest struct {
	RequestID        string `json:"request_id"`
	StorageID        string `json:"storage_id"`
	DetachedID       string `json:"detached_id"`
	SourceIdentity   string `json:"source_identity,omitempty"`
	Name             string `json:"name"`
	Bus              string `json:"bus"`
	BootOrder        int    `json:"boot_order"`
	ExpectedRevision *int   `json:"expected_revision,omitempty"`
}

func (c *Controller) vmDiskOpReady(w http.ResponseWriter, tx *sql.Tx, cur protocol.VMCreateSpec) bool {
	if err := c.placementHost(tx, cur.ClusterID, cur.HostID); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return false
	}
	var pending int
	if err := tx.QueryRow("SELECT count(*) FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=? AND r.name=? AND o.status IN ('queued','dispatched') AND r.kind IN ('vm-update','vm-power','vm-media','vm-delete','vm-release-retained','vm-disk-detach','vm-disk-migrate','vm-disk-attach','snapshot-create','snapshot-revert','snapshot-delete','snapshot-metadata','snapshot-clone','backup-now','backup-restore-as-new','backup-restore-replace')", cur.ClusterID, cur.ID).Scan(&pending); err != nil {
		fail(w, http.StatusInternalServerError, "pending request lookup failed")
		return false
	}
	if pending > 0 {
		fail(w, http.StatusConflict, "another VM, snapshot or backup request for this VM is still pending; wait for its task")
		return false
	}
	var revoked bool
	var inventory sql.NullString
	if tx.QueryRow("SELECT revoked,inventory FROM hosts WHERE id=?", cur.HostID).Scan(&revoked, &inventory) == nil {
		state, _, _, _ := c.observeVM(cur.HostID, cur.ID, revoked, inventory)
		if state == "running" {
			fail(w, http.StatusConflict, "stop the VM before detaching, attaching or migrating a disk")
			return false
		}
	}
	return true
}

func (c *Controller) detachVMDisk(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v vmDiskDetachAPIRequest
	if !decode(w, r, &v) {
		return
	}
	c.queueDiskDetach(w, r, user, vmDiskMigrateAPIRequest{vmDiskDetachAPIRequest: v})
}

func (c *Controller) migrateVMDisk(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v vmDiskMigrateAPIRequest
	if !decode(w, r, &v) {
		return
	}
	if v.StorageID == "" || v.ExpectedRevision == nil {
		fail(w, http.StatusBadRequest, "storage_id and expected_revision are required to migrate a disk")
		return
	}
	c.queueDiskDetach(w, r, user, v)
}

func (c *Controller) queueDiskDetach(w http.ResponseWriter, r *http.Request, user string, v vmDiskMigrateAPIRequest) {
	kind := "vm-disk-detach"
	destination := v.StorageID
	if destination != "" {
		kind = "vm-disk-migrate"
	}
	id := r.PathValue("id")
	if !nameValid(v.RequestID) {
		fail(w, http.StatusBadRequest, "stable request_id required")
		return
	}
	_, cluster, _, _, err := c.vmPlacement(id)
	if err != nil {
		c.failMissingVM(w, id)
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, v.RequestID, kind, v, cluster, id) {
		return
	}
	var appliance int
	if tx.QueryRow("SELECT count(*) FROM appliances WHERE id=?", id).Scan(&appliance) == nil && appliance > 0 {
		fail(w, http.StatusConflict, "the Controller appliance is managed from its host's local page, not edited here")
		return
	}
	cur, err := vmDefinition(tx, id)
	if err != nil {
		fail(w, http.StatusNotFound, "VM not found")
		return
	}
	req := protocol.VMDiskDetachRequest{
		VMID:                 id,
		ClusterID:            cur.ClusterID,
		HostID:               cur.HostID,
		DiskName:             v.DiskName,
		DetachedID:           random()[:16],
		DestinationStorageID: destination,
		ExpectedRevision:     v.ExpectedRevision,
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if v.ExpectedRevision != nil && cur.Revision != *v.ExpectedRevision {
		fail(w, http.StatusConflict, "the VM definition changed; reload and try again")
		return
	}
	diskIdx := -1
	for i, d := range cur.Disks {
		if d.Name == v.DiskName {
			diskIdx = i
			break
		}
	}
	if diskIdx < 0 {
		fail(w, http.StatusNotFound, "disk not found on VM")
		return
	}
	if destination != "" {
		if destination == cur.Disks[diskIdx].StorageID {
			fail(w, http.StatusConflict, "choose a different storage repository")
			return
		}
		if _, err = c.readyStorageForHost(tx, destination, cur.ClusterID, cur.HostID); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
	} else if len(cur.Disks) > 1 {
		hasBoot := cur.Boot.MediaBootOrder > 0
		for i, d := range cur.Disks {
			if i != diskIdx && d.BootOrder > 0 {
				hasBoot = true
				break
			}
		}
		if !hasBoot {
			fail(w, http.StatusConflict, "assign a boot order to another disk or the install media before detaching this disk")
			return
		}
	}
	if !c.vmDiskOpReady(w, tx, cur) {
		return
	}
	cmd := protocol.Command{OperationID: random(), Kind: kind, DiskDetach: &req}
	op, err := c.saveResource(tx, user, requestCredential(r), v.RequestID, cur.ClusterID, cur.HostID, id, random(), cmd, v)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the VM task")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}

func (c *Controller) attachVMDisk(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v vmDiskAttachAPIRequest
	if !decode(w, r, &v) {
		return
	}
	id := r.PathValue("id")
	if !nameValid(v.RequestID) {
		fail(w, http.StatusBadRequest, "stable request_id required")
		return
	}
	_, cluster, _, _, err := c.vmPlacement(id)
	if err != nil {
		c.failMissingVM(w, id)
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, http.StatusInternalServerError, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	if c.replayResource(w, tx, v.RequestID, "vm-disk-attach", v, cluster, id) {
		return
	}
	var appliance int
	if tx.QueryRow("SELECT count(*) FROM appliances WHERE id=?", id).Scan(&appliance) == nil && appliance > 0 {
		fail(w, http.StatusConflict, "the Controller appliance is managed from its host's local page, not edited here")
		return
	}
	cur, err := vmDefinition(tx, id)
	if err != nil {
		fail(w, http.StatusNotFound, "VM not found")
		return
	}
	req := protocol.VMDiskAttachRequest{
		VMID:             id,
		ClusterID:        cur.ClusterID,
		HostID:           cur.HostID,
		StorageID:        v.StorageID,
		DetachedID:       v.DetachedID,
		SourceIdentity:   v.SourceIdentity,
		Name:             v.Name,
		Bus:              v.Bus,
		BootOrder:        v.BootOrder,
		ExpectedRevision: v.ExpectedRevision,
	}
	if err := req.Valid(); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if v.ExpectedRevision != nil && cur.Revision != *v.ExpectedRevision {
		fail(w, http.StatusConflict, "the VM definition changed; reload and try again")
		return
	}
	if len(cur.Disks) >= 8 {
		fail(w, http.StatusConflict, "a VM allows at most 8 disks")
		return
	}
	if v.BootOrder > 0 && cur.Boot.MediaBootOrder == v.BootOrder {
		fail(w, http.StatusConflict, "boot order is already used by the install media")
		return
	}
	for _, d := range cur.Disks {
		if d.Name == v.Name {
			fail(w, http.StatusConflict, "disk name is already used on this VM")
			return
		}
		if v.BootOrder > 0 && d.BootOrder == v.BootOrder {
			fail(w, http.StatusConflict, "boot order is already used by another disk")
			return
		}
	}
	if _, err = c.readyStorageForHost(tx, v.StorageID, cur.ClusterID, cur.HostID); err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if !c.vmDiskOpReady(w, tx, cur) {
		return
	}
	cmd := protocol.Command{OperationID: random(), Kind: "vm-disk-attach", DiskAttach: &req}
	op, err := c.saveResource(tx, user, requestCredential(r), v.RequestID, cur.ClusterID, cur.HostID, id, random(), cmd, v)
	if err != nil || tx.Commit() != nil {
		fail(w, http.StatusInternalServerError, "the Controller could not save the VM task")
		return
	}
	write(w, http.StatusAccepted, resourceResponse(cmd, op))
}
