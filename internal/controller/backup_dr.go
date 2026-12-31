// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"net/http"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type restoreReplaceAPIRequest struct {
	RequestID string `json:"request_id"`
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

type protectPointAPIRequest struct {
	RequestID       string `json:"request_id"`
	RepositoryID    string `json:"repository_id"`
	RecoveryPointID string `json:"recovery_point_id"`
	Protected       bool   `json:"protected"`
}

type refreshBackupRepositoryRequest struct {
	RequestID string `json:"request_id"`
}

// refreshBackupRepositoryIntent is what a retried refresh must repeat: the body and the
// repository named by the path.
type refreshBackupRepositoryIntent struct {
	RequestID    string `json:"request_id"`
	RepositoryID string `json:"repository_id"`
}

func (c *Controller) restoreBackupReplace(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body restoreReplaceAPIRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.RestoreReplaceRequest{
		RepositoryID: body.RepositoryID, RecoveryPointID: body.RecoveryPointID,
		OriginalVMID: body.OriginalVMID, StorageID: body.StorageID, ConfirmReplace: body.ConfirmReplace, SnapshotIDs: body.SnapshotIDs,
		NetworkMap: body.NetworkMap,
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !nameValid(cluster) || req.Valid() != nil || body.RequestID == body.RecoveryPointID {
		fail(w, 400, "stable request_id and restore-replace fields required")
		return
	}
	c.enqueueRestoreReplace(w, cluster, user, requestCredential(r), body.RequestID, &req, body)
}

func (c *Controller) enqueueRestoreReplace(w http.ResponseWriter, cluster, user, credential, requestID string, restore *protocol.RestoreReplaceRequest, payload any) {
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	// A retry answers with the original request's result, even once the VM is gone.
	if c.replayResource(w, tx, requestID, protocol.BackupKindRestoreReplace, payload, cluster) {
		return
	}
	// The VM's own host runs its replace, master or member, so it never waits for the master.
	if _, vmCluster, _ := c.accessPlace(accessTarget{"vm", restore.OriginalVMID}); vmCluster != cluster {
		fail(w, 404, "VM not found")
		return
	}
	host, _, _, _, err := c.vmPlacement(restore.OriginalVMID)
	if err != nil {
		c.failMissingVM(w, restore.OriginalVMID)
		return
	}
	if err = c.managedHost(tx, cluster, host); err != nil {
		fail(w, 409, err.Error())
		return
	}
	var pending int
	if err = tx.QueryRow("SELECT count(*) FROM active_cluster_resources r JOIN operations o ON o.id=r.operation_id WHERE r.cluster_id=? AND r.name=? AND o.status IN ('queued','dispatched') AND r.kind IN ('vm-create','vm-update','vm-power','vm-media','vm-delete','vm-disk-detach','vm-disk-migrate','vm-disk-attach','snapshot-create','snapshot-revert','snapshot-delete','snapshot-metadata','snapshot-clone','backup-now','backup-restore-as-new','backup-restore-replace')", cluster, restore.OriginalVMID).Scan(&pending); err != nil {
		fail(w, 500, "pending request lookup failed")
		return
	}
	if pending > 0 {
		fail(w, 409, "a change or recovery request for this VM is still pending; wait for its task")
		return
	}
	var held int
	if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? OR operation_id=?", requestID, requestID).Scan(&held); err != nil {
		fail(w, 500, "backup identity lookup failed")
		return
	}
	if held > 0 {
		fail(w, 409, "request_id already used for another operation")
		return
	}
	if _, err = registeredStorageForHost(tx, restore.StorageID, cluster, host); err != nil {
		fail(w, 409, err.Error())
		return
	}
	rowID := "backup:" + requestID
	restore.PolicyGrants, err = restorePolicyGrantsTx(tx, user, cluster)
	if err != nil {
		fail(w, 500, "the Controller could not check policy permissions")
		return
	}
	cmd := protocol.Command{OperationID: requestID, Kind: protocol.BackupKindRestoreReplace, RestoreReplace: restore}
	op, err := c.saveResource(tx, user, credential, requestID, cluster, host, restore.OriginalVMID, rowID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the restore request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}

func (c *Controller) protectBackupPoint(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster := r.PathValue("id")
	var body protectPointAPIRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.ProtectRecoveryPointRequest{
		RepositoryID: body.RepositoryID, RecoveryPointID: body.RecoveryPointID, Protected: body.Protected,
	}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if !nameValid(cluster) || req.Valid() != nil {
		fail(w, 400, "stable request_id and protect fields required")
		return
	}
	c.enqueueBackupMasterSync(w, cluster, user, requestCredential(r), body.RequestID, "backup-protect", protocol.Command{
		OperationID: body.RequestID, Kind: "backup-protect", BackupProtect: &req,
	}, body, body.RecoveryPointID)
}

// refreshBackupRepository asks the cluster master to list a repository again.
func (c *Controller) refreshBackupRepository(w http.ResponseWriter, r *http.Request, user, csrf string) {
	cluster, repoID := r.PathValue("id"), r.PathValue("repo_id")
	var body refreshBackupRepositoryRequest
	if !decode(w, r, &body) {
		return
	}
	req := protocol.BackupRefreshRequest{RepositoryID: repoID}
	if !stableRequestID(w, body.RequestID) {
		return
	}
	if body.RequestID == repoID || req.Valid() != nil {
		fail(w, 400, "stable request_id distinct from the repository id required")
		return
	}
	c.enqueueBackupMasterSync(w, cluster, user, requestCredential(r), body.RequestID, "backup-repository-refresh", protocol.Command{
		OperationID: body.RequestID, Kind: "backup-repository-refresh", BackupRefresh: &req,
	}, refreshBackupRepositoryIntent{RequestID: body.RequestID, RepositoryID: repoID}, repoID)
}

func (c *Controller) enqueueBackupMasterSync(w http.ResponseWriter, cluster, user, credential, requestID, kind string, cmd protocol.Command, payload any, name string) {
	if !nameValid(cluster) {
		fail(w, 404, "cluster not found")
		return
	}
	tx, err := c.db.Begin()
	if err != nil {
		fail(w, 500, "the Controller database is unavailable")
		return
	}
	defer tx.Rollback()
	scope := []string{cluster}
	switch {
	case cmd.ForgetRepository != nil:
		scope = append(scope, cmd.ForgetRepository.RepositoryID)
	case cmd.BackupRefresh != nil:
		scope = append(scope, cmd.BackupRefresh.RepositoryID)
	case cmd.OrphanCleanup != nil:
		scope = append(scope, cmd.OrphanCleanup.RepositoryID)
	case cmd.PolicyDelete != nil:
		scope = append(scope, cmd.PolicyDelete.PolicyID)
	}
	if c.replayResource(w, tx, requestID, kind, payload, scope...) {
		return
	}
	var master string
	if err = tx.QueryRow("SELECT master_host_id FROM clusters WHERE id=?", cluster).Scan(&master); err != nil || master == "" {
		failClusterMaster(w, err)
		return
	}
	if err = c.backupHost(tx, cluster, master); err != nil {
		fail(w, 409, err.Error())
		return
	}
	var held int
	if err = tx.QueryRow("SELECT count(*) FROM managed_resources WHERE id=? OR operation_id=?", requestID, requestID).Scan(&held); err != nil {
		fail(w, 500, "backup identity lookup failed")
		return
	}
	if held > 0 {
		fail(w, 409, "request_id already used for another operation")
		return
	}
	if name == "" {
		name = requestID
	}
	rowID := "backup:" + requestID
	op, err := c.saveResource(tx, user, credential, requestID, cluster, master, name, rowID, cmd, payload)
	if err != nil || tx.Commit() != nil {
		fail(w, 500, "the Controller could not save the backup request")
		return
	}
	write(w, 202, resourceResponse(cmd, op))
}
