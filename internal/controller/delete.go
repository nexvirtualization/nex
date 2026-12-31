// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/nexvirtualization/nex/internal/protocol"
	"net/http"
	"slices"
	"time"
)

type deleteVMRequest struct {
	RequestID   string `json:"request_id"`
	DeleteDisks bool   `json:"delete_disks"`
	// SnapshotCount is how many snapshots the client showed. Only a Core on the previous
	// release checks it; the VM's snapshots are always deleted with it.
	SnapshotCount int `json:"snapshot_count,omitempty"`
}

// deleteVM queues removal of a guest VM on its assigned host, whose Core refuses it unless the VM
// is stopped. A VM whose creation needs attention can be deleted too. Disk files are kept unless
// delete_disks is true. The Controller appliance cannot be deleted here.
func (c *Controller) deleteVM(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var v deleteVMRequest
	if !decode(w, r, &v) {
		return
	}
	if !nameValid(v.RequestID) || v.SnapshotCount < 0 || v.SnapshotCount > 32 {
		fail(w, 400, "stable request_id and a snapshot_count from 0 to 32 required")
		return
	}
	id := r.PathValue("id")
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	payload := v
	if c.replayResource(w, tx, v.RequestID, "vm-delete", payload) {
		return
	}
	host, cluster, _, _, err := c.vmPlacement(id)
	if err != nil {
		// Core removes what a creation that needs attention left; one still running must end first.
		var status string
		if host, cluster, status, err = c.unfinishedVM(id); err != nil || status != "needs_attention" {
			c.failMissingVM(w, id)
			return
		}
	}
	var appliance int
	if tx.QueryRow("SELECT count(*) FROM appliances WHERE id=?", id).Scan(&appliance) == nil && appliance > 0 {
		fail(w, 409, "the Controller appliance is managed from its host's local page, not deleted here")
		return
	}
	if err = c.managedHost(tx, cluster, host); err != nil {
		fail(w, 409, err.Error())
		return
	}
	var pending int
	if err = tx.QueryRow("SELECT count(*) FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=? AND r.kind IN ('vm-update','vm-power','vm-media','vm-delete','vm-disk-detach','vm-disk-migrate','vm-disk-attach') AND r.name=? AND o.status IN ('queued','dispatched')", cluster, id).Scan(&pending); err != nil {
		fail(w, 500, "pending request lookup failed")
		return
	}
	if pending > 0 {
		fail(w, 409, "a change, power, media or delete request for this VM is still pending; wait for its task")
		return
	}
	cmd := protocol.Command{OperationID: random(), Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: id, ClusterID: cluster, HostID: host, DeleteDisks: v.DeleteDisks, SnapshotCount: v.SnapshotCount}}
	op, err := c.saveResource(tx, user, requestCredential(r), v.RequestID, cluster, host, id, cmd.OperationID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the delete request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}

// dropUnreportedVMs removes the mirror of a VM that neither the cluster master's owner list nor
// its host names: no Core holds it, so the Controller keeps no copy. The master records a VM it
// admits before its host defines it and lists a member-local VM only once every member has
// reported, so another host's absence counts only from a healthy libvirt observation it took after
// the row settled. A create still in flight and a VM the master is moving keep their rows.
func dropUnreportedVMs(tx *sql.Tx, cluster, master string, reported *protocol.ManagedState, changed *bool) error {
	listed := map[string]bool{}
	for _, owner := range reported.ClusterVMOwners {
		listed[owner.VMID] = !owner.Deleted
	}
	for _, move := range reported.ClusterVMMigrations {
		listed[move.VMID] = true
	}
	for _, move := range reported.ClusterVMCrossSite {
		listed[move.VMID] = true
	}
	rows, err := tx.Query("SELECT r.id,r.host_id,r.operation_id,o.updated_at FROM managed_resources r JOIN operations o ON o.id=r.operation_id WHERE r.kind='vm-create' AND r.cluster_id=? AND o.status='succeeded'", cluster)
	if err != nil {
		return err
	}
	type mirror struct{ host, operation, settled string }
	unlisted := map[string]mirror{}
	for rows.Next() {
		var id string
		var row mirror
		if err = rows.Scan(&id, &row.host, &row.operation, &row.settled); err != nil {
			rows.Close()
			return err
		}
		if !listed[id] {
			unlisted[id] = row
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for id, row := range unlisted {
		if row.host == master {
			if slices.ContainsFunc(reported.VMs, func(vm protocol.VMCreateSpec) bool { return vm.ID == id }) {
				continue
			}
		} else if reports, err := hostReportsVM(tx, row.host, id, row.settled); err != nil {
			return err
		} else if reports {
			continue
		}
		// An adoption's operation is only this projection's; dropping it lets the VM be adopted again.
		if _, err = tx.Exec("DELETE FROM managed_resources WHERE id=? AND kind='vm-create' AND cluster_id=?", id, cluster); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM operations WHERE id=? AND request_id LIKE 'adopt-vm:%'", row.operation); err != nil {
			return err
		}
		if err = auditDetail(tx, "vm.unreported", id, "no host reports this VM"); err != nil {
			return err
		}
		*changed = true
	}
	return nil
}

// hostReportsVM answers whether a host other than the master may still hold a VM: true unless the
// trusted host's stored libvirt observation is healthy, was taken after settled, and lacks the VM.
// The Controller keeps another host's libvirt observation, not its Core definitions.
func hostReportsVM(tx *sql.Tx, host, id, settled string) (bool, error) {
	var revoked bool
	var raw sql.NullString
	if err := tx.QueryRow("SELECT revoked,inventory FROM hosts WHERE id=?", host).Scan(&revoked, &raw); errors.Is(err, sql.ErrNoRows) {
		return true, nil
	} else if err != nil {
		return false, err
	}
	after, err := time.Parse(time.RFC3339Nano, settled)
	var inv protocol.Inventory
	if revoked || err != nil || !raw.Valid || json.Unmarshal([]byte(raw.String), &inv) != nil {
		return true, nil
	}
	observed := slices.ContainsFunc(inv.Checks, func(check protocol.Check) bool {
		return check.Name == "libvirt" && check.Status == "healthy" && check.ObservedAt.After(after)
	})
	return !observed || slices.ContainsFunc(inv.VMs, func(vm protocol.VM) bool { return vm.ID == id }), nil
}

// mirrorVMTombstone drops the Controller mirror when Core reports an intentional delete.
func (c *Controller) mirrorVMTombstone(tx *sql.Tx, cluster, host string, tomb protocol.VMTombstone) error {
	if !tomb.Tombstone || tomb.ID == "" {
		return nil
	}
	_, err := tx.Exec("DELETE FROM managed_resources WHERE id=? AND kind='vm-create' AND cluster_id=? AND host_id=?", tomb.ID, cluster, host)
	return err
}
