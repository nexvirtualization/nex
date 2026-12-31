// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const backupCapacityRoute = "GET /api/v1/vms/{id}/backup-capacity"

func (c *Controller) vmBackupCapacity(w http.ResponseWriter, r *http.Request, user, _ string) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	if !protocol.ValidSnapshotOperationID(id) || r.URL.RawQuery != "" {
		fail(w, 400, "invalid backup capacity query")
		return
	}
	host, cluster, revoked, _, err := c.vmPlacement(id)
	if err == sql.ErrNoRows {
		c.failMissingVM(w, id)
		return
	}
	if err != nil {
		fail(w, 500, "the Controller could not read which host runs the VM")
		return
	}
	if !c.authorizeBackupCapacity(w, user, cluster) {
		return
	}
	if !c.hostFresh(host, revoked) {
		fail(w, 503, "the VM's host is offline or not reporting")
		return
	}
	status, body, _, ok := c.askAgent(w, r, host, "/backup-capacity", url.Values{"vm_id": {id}}, "backup capacity query")
	if !ok {
		return
	}

	currentHost, currentCluster, currentRevoked, _, err := c.vmPlacement(id)
	if err == sql.ErrNoRows {
		fail(w, 404, "VM not found")
		return
	}
	if err != nil {
		fail(w, 500, "the Controller could not read which host runs the VM")
		return
	}
	if !c.authorizeBackupCapacity(w, user, currentCluster) {
		return
	}
	if currentHost != host || currentCluster != cluster || currentRevoked {
		fail(w, 409, "the VM moved to another host; try again")
		return
	}

	switch status {
	case http.StatusConflict:
		fail(w, status, "the VM is not on its assigned host right now; try again shortly")
	case http.StatusServiceUnavailable:
		fail(w, status, "the VM's host cannot verify its ownership")
	case http.StatusGatewayTimeout:
		fail(w, status, "the host did not answer the backup capacity query in time; retry")
	case http.StatusOK:
		var capacity protocol.VMBackupCapacity
		if json.Unmarshal(body, &capacity) != nil || capacity.Snapshot.Volumes == nil ||
			capacity.Staging.AvailableBytes == nil && capacity.Staging.RequiredBytes == nil && capacity.Staging.Error == "" {
			fail(w, 502, "the host returned invalid backup capacity")
			return
		}
		// Send only the typed capacity fields and fixed messages to every authorized reader.
		if capacity.Staging.Error != "" {
			capacity.Staging.Error = protocol.BackupStagingCapacityUnavailable
		}
		if capacity.Snapshot.Error != "" {
			capacity.Snapshot.Error = protocol.BackupSnapshotCapacityUnavailable
		}
		write(w, 200, capacity)
	default:
		fail(w, 502, "the host could not read backup capacity")
	}
}

// The scope resolved by admin can change before the host is selected or while it answers.
func (c *Controller) authorizeBackupCapacity(w http.ResponseWriter, user, cluster string) bool {
	access, err := c.accountAccess(user)
	if err != nil || access.Disabled {
		fail(w, 401, "account disabled or unavailable")
		return false
	}
	site, _, found := c.accessPlace(accessTarget{"cluster", cluster})
	if !found || !access.covers(site, cluster) {
		fail(w, 404, "VM not found")
		return false
	}
	if !access.allows("inventory.read", site, cluster) {
		fail(w, 403, "inventory.read permission required")
		return false
	}
	return true
}
