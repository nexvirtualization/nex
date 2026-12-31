// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func serveBackupCapacity(w http.ResponseWriter, r *http.Request, store *Store) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	ids := query["vm_id"]
	if err != nil || len(query) != 1 || len(ids) != 1 || !protocol.ValidSnapshotOperationID(ids[0]) {
		http.Error(w, "invalid VM identity", http.StatusBadRequest)
		return
	}
	if store == nil {
		http.Error(w, "VM ownership is unavailable", http.StatusServiceUnavailable)
		return
	}
	id := ids[0]
	engine := vmhost.NewManaged(filepath.Join(store.dir, vmhost.JournalDir))
	vm, err := engine.VMDefinition(id)
	if err != nil || vm.HostID != store.State.HostID || vm.ClusterID != store.State.ClusterID {
		http.Error(w, "VM is unavailable on this host", http.StatusConflict)
		return
	}
	epoch, status := backupCapacityOwner(store, id)
	if status != http.StatusOK {
		http.Error(w, "VM ownership is unavailable", status)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	result := protocol.VMBackupCapacity{
		Staging:  readBackupStagingCapacity(store),
		Snapshot: engine.SharedSnapshotCapacity(ctx, vm),
	}
	if ctx.Err() != nil {
		http.Error(w, "backup capacity query timed out", http.StatusGatewayTimeout)
		return
	}
	currentEpoch, status := backupCapacityOwner(store, id)
	if status != http.StatusOK {
		http.Error(w, "VM ownership is unavailable", status)
		return
	}
	current, err := engine.VMDefinition(id)
	if err != nil || current.HostID != store.State.HostID || current.ClusterID != store.State.ClusterID ||
		current.HostID != vm.HostID || current.ClusterID != vm.ClusterID ||
		current.Revision != vm.Revision || currentEpoch != epoch {
		http.Error(w, "VM placement or definition changed", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func backupCapacityOwner(store *Store, id string) (uint64, int) {
	records, conflicts, available, err := localClusterVMRecords(store)
	if err != nil || !available {
		return 0, http.StatusServiceUnavailable
	}
	if admitted, err := localClusterVMAdmitted(store, records, conflicts, available, id, ""); err != nil || !admitted {
		return 0, http.StatusConflict
	}
	return records[id].Epoch, http.StatusOK
}

func readBackupStagingCapacity(store *Store) protocol.BackupStagingCapacity {
	capacity := protocol.BackupStagingCapacity{RequiredBytes: new(uint64)}
	if free, err := vmhost.BackupStagingAvailableBytes(store.dir); err == nil {
		capacity.AvailableBytes = &free
	} else {
		capacity.Error = protocol.BackupStagingCapacityUnavailable
	}
	return capacity
}
