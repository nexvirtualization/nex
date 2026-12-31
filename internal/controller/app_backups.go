// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// Application backups and restores are the cluster master's: Core reserves each run, holds the
// application, captures or restores its folders, and keeps the run, the recovery point and the
// job. The Controller journals one command per request, with the request ID as the operation ID
// so Core's run record makes a retry idempotent, and relays the two reads. It keeps no copy.

type appBackupNowAPIRequest struct {
	RequestID    string          `json:"request_id"`
	RepositoryID string          `json:"repository_id"`
	Consistency  string          `json:"consistency,omitempty"`
	Folders      map[string]bool `json:"folders,omitempty"`
}

type appRestoreReplaceAPIRequest struct {
	RequestID string `json:"request_id"`
	protocol.AppRestoreReplaceRequest
}

type appRestoreRecreateAPIRequest struct {
	RequestID string `json:"request_id"`
	protocol.AppRestoreRecreateRequest
}

// backupAppNow relays POST /api/v1/clusters/{id}/apps/{app_id}/backup.
func (c *Controller) backupAppNow(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body appBackupNowAPIRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.AppBackupNowRequest{AppID: r.PathValue("app_id"), RepositoryID: body.RepositoryID, Consistency: body.Consistency, Folders: body.Folders}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if err := req.Valid(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	c.enqueueBackupMasterSync(w, r.PathValue("id"), user, requestCredential(r), body.RequestID, protocol.BackupKindAppBackupNow, protocol.Command{
		OperationID: body.RequestID, Kind: protocol.BackupKindAppBackupNow, AppBackup: &req,
	}, req, req.AppID)
}

// restoreAppReplace relays POST /api/v1/clusters/{id}/app-restore-replace.
func (c *Controller) restoreAppReplace(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body appRestoreReplaceAPIRequest
	if !decode(w, r, &body) {
		return
	}
	req := body.AppRestoreReplaceRequest
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == req.RecoveryPointID {
		fail(w, 400, "a stable request_id distinct from the recovery point is required")
		return
	}
	if err := req.Valid(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	c.enqueueBackupMasterSync(w, r.PathValue("id"), user, requestCredential(r), body.RequestID, protocol.BackupKindAppRestoreReplace, protocol.Command{
		OperationID: body.RequestID, Kind: protocol.BackupKindAppRestoreReplace, AppRestoreReplace: &req,
	}, req, req.AppID)
}

// restoreAppRecreate relays POST /api/v1/clusters/{id}/app-restore-recreate. The point names the
// application, so the request names none.
func (c *Controller) restoreAppRecreate(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var body appRestoreRecreateAPIRequest
	if !decode(w, r, &body) {
		return
	}
	req := body.AppRestoreRecreateRequest
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == req.RecoveryPointID {
		fail(w, 400, "a stable request_id distinct from the recovery point is required")
		return
	}
	if err := req.Valid(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	c.enqueueBackupMasterSync(w, r.PathValue("id"), user, requestCredential(r), body.RequestID, protocol.BackupKindAppRestoreRecreate, protocol.Command{
		OperationID: body.RequestID, Kind: protocol.BackupKindAppRestoreRecreate, AppRestoreRecreate: &req,
	}, req, req.RecoveryPointID)
}

// appBackupFolders serves GET /api/v1/clusters/{id}/apps/{app_id}/backup-folders.
func (c *Controller) appBackupFolders(w http.ResponseWriter, r *http.Request, user, csrf string) {
	if answer, ok := c.askApps(w, r, protocol.AppsRequestBackupFolders, protocol.AppsQuery{ApplicationID: r.PathValue("app_id")}); ok {
		folders := answer.BackupFolders
		if folders == nil {
			folders = []protocol.AppBackupFolder{}
		}
		write(w, http.StatusOK, folders)
	}
}

// appBackupPoint serves POST /api/v1/clusters/{id}/apps/backup-point (body AppsQuery: repository_id,
// recovery_point_id, and application_id for a replace or recreate for a recreate).
func (c *Controller) appBackupPoint(w http.ResponseWriter, r *http.Request, user, csrf string) {
	var query protocol.AppsQuery
	if !decode(w, r, &query) {
		return
	}
	if answer, ok := c.askApps(w, r, protocol.AppsRequestBackupPoint, query); ok {
		write(w, http.StatusOK, answer.BackupPoint)
	}
}
