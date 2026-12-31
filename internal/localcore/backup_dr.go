// SPDX-License-Identifier: AGPL-3.0-only
package localcore

import (
	"net/http"
	"time"

	"github.com/nexvirtualization/nex/internal/agent"
	"github.com/nexvirtualization/nex/internal/protocol"
)

type restoreReplaceLocalRequest struct {
	OperationID string `json:"operation_id"`
	// HostID is accepted and ignored for one rollout: a replace runs on the VM's own host.
	HostID          string                     `json:"host_id,omitempty"`
	RepositoryID    string                     `json:"repository_id"`
	RecoveryPointID string                     `json:"recovery_point_id"`
	OriginalVMID    string                     `json:"original_vm_id"`
	StorageID       string                     `json:"storage_id"`
	ConfirmReplace  bool                       `json:"confirm_replace"`
	SnapshotIDs     []string                   `json:"snapshot_ids,omitempty"`
	NetworkMap      protocol.RestoreNetworkMap `json:"network_map,omitempty"`
}

type protectPointLocalRequest struct {
	OperationID     string `json:"operation_id"`
	RepositoryID    string `json:"repository_id"`
	RecoveryPointID string `json:"recovery_point_id"`
	Protected       bool   `json:"protected"`
}

type refreshBackupRepositoryLocalRequest struct {
	OperationID string `json:"operation_id"`
}

func (s *Service) restoreBackupReplace(w http.ResponseWriter, r *http.Request) {
	var body restoreReplaceLocalRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.RestoreReplaceRequest{
		PolicyGrants: localRestorePolicyGrants(),
		RepositoryID: body.RepositoryID, RecoveryPointID: body.RecoveryPointID,
		OriginalVMID: body.OriginalVMID, StorageID: body.StorageID, ConfirmReplace: body.ConfirmReplace, SnapshotIDs: body.SnapshotIDs,
		NetworkMap: body.NetworkMap,
	}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || req.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid restore-replace request")
		return
	}
	if !s.checkBackupRestoreStorageReady(w, "", req.StorageID) {
		return
	}
	request := protocol.Command{OperationID: body.OperationID, Kind: protocol.BackupKindRestoreReplace, RestoreReplace: &req}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Result == nil {
		fail(w, http.StatusServiceUnavailable, "restore-replace result unavailable")
		return
	}
	reply(w, http.StatusAccepted, response.Result)
}

func (s *Service) protectBackupPoint(w http.ResponseWriter, r *http.Request) {
	var body protectPointLocalRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.ProtectRecoveryPointRequest{
		RepositoryID: body.RepositoryID, RecoveryPointID: body.RecoveryPointID, Protected: body.Protected,
	}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || req.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid protect request")
		return
	}
	// Core can spend a minute writing a marker and waiting for Drive to list it.
	extendDeadlines(w, 0, 75*time.Second)
	request := protocol.Command{OperationID: body.OperationID, Kind: "backup-protect", BackupProtect: &req}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if len(response.Catalog) == 0 {
		if response.Result != nil {
			reply(w, http.StatusOK, response.Result)
			return
		}
		fail(w, http.StatusServiceUnavailable, "protect result unavailable")
		return
	}
	reply(w, http.StatusOK, response.Catalog[0])
}

// refreshBackupRepository lists a repository again on this cluster master.
func (s *Service) refreshBackupRepository(w http.ResponseWriter, r *http.Request) {
	var body refreshBackupRepositoryLocalRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.BackupRefreshRequest{RepositoryID: r.PathValue("id")}
	if !protocol.ValidSnapshotOperationID(body.OperationID) || req.Valid() != nil {
		fail(w, http.StatusBadRequest, "invalid backup repository refresh request")
		return
	}
	request := protocol.Command{OperationID: body.OperationID, Kind: "backup-repository-refresh", BackupRefresh: &req}
	response, err := s.requestBackup(r.Context(), agent.BackupRequest{Command: &request})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if response.Err != nil {
		writeBackupError(w, response.Err)
		return
	}
	if response.Catalog == nil && response.Result != nil {
		status := http.StatusOK
		if response.Result.Status == "pending" {
			status = http.StatusAccepted
		}
		reply(w, status, response.Result)
		return
	}
	reply(w, http.StatusOK, append([]protocol.BackupRecoveryPoint{}, response.Catalog...))
}

func (s *Service) backupStatus(w http.ResponseWriter, r *http.Request) {
	repos, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "repositories"})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if repos.Err != nil {
		writeBackupError(w, repos.Err)
		return
	}
	catalog, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "catalog"})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if catalog.Err != nil {
		writeBackupError(w, catalog.Err)
		return
	}
	runs, err := s.requestBackup(r.Context(), agent.BackupRequest{List: "runs"})
	if err != nil {
		writeBackupError(w, err)
		return
	}
	if runs.Err != nil {
		writeBackupError(w, runs.Err)
		return
	}
	reply(w, http.StatusOK, map[string]any{
		"repositories": append([]protocol.BackupRepository{}, repos.Repositories...),
		"catalog":      append([]protocol.BackupRecoveryPoint{}, catalog.Catalog...),
		"runs":         append([]protocol.BackupRun{}, runs.Runs...),
	})
}
