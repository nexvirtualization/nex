// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

const BackupKindRestoreReplace = "backup-restore-replace"

// RestoreReplaceRequest restores a recovery point over an existing VM identity. Distinct from
// restore-as-new: it requires explicit ConfirmReplace, deletes the VM's snapshots and keeps the
// VM's original files as a retained set until they are released. It runs on the VM's own host.
type RestoreReplaceRequest struct {
	PolicyGrants    RestorePolicyGrants `json:"policy_grants,omitzero"`
	RepositoryID    string              `json:"repository_id"`
	RecoveryPointID string              `json:"recovery_point_id"`
	OriginalVMID    string              `json:"original_vm_id"`
	StorageID       string              `json:"storage_id"`
	ConfirmReplace  bool                `json:"confirm_replace"`
	// SnapshotIDs are the VM's snapshots the operator confirmed the replace deletes, at most 32;
	// the replace refuses when the VM's snapshots differ.
	SnapshotIDs []string          `json:"snapshot_ids,omitempty"`
	NetworkMap  RestoreNetworkMap `json:"network_map,omitempty"`
}

func (r RestoreReplaceRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RepositoryID) || !ValidSnapshotOperationID(r.RecoveryPointID) ||
		r.OriginalVMID == "" || len(r.OriginalVMID) > 128 || r.StorageID == "" || len(r.StorageID) > 128 || !r.NetworkMap.Valid() {
		return errors.New("restore-replace request is invalid")
	}
	if !r.ConfirmReplace {
		return errors.New("restore-replace requires confirm_replace")
	}
	if len(r.SnapshotIDs) > 32 {
		return errors.New("restore-replace snapshot_ids are invalid")
	}
	for i, id := range r.SnapshotIDs {
		if !ValidSnapshotOperationID(id) || slices.Contains(r.SnapshotIDs[:i], id) {
			return errors.New("restore-replace snapshot_ids are invalid")
		}
	}
	return nil
}

// ProtectRecoveryPointRequest sets or clears the protection marker in a listed point's folder.
type ProtectRecoveryPointRequest struct {
	RepositoryID    string `json:"repository_id"`
	RecoveryPointID string `json:"recovery_point_id"`
	Protected       bool   `json:"protected"`
}

func (r ProtectRecoveryPointRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RepositoryID) || !ValidSnapshotOperationID(r.RecoveryPointID) {
		return errors.New("protect recovery point request is invalid")
	}
	return nil
}

// ForgetRepositoryRequest drops a repository and its recovery-point and run records from the
// cluster; the destination's data is never touched. Confirmation is the repository name and the
// counts are what the operator was shown, so a catalog that changed since is refused.
type ForgetRepositoryRequest struct {
	RepositoryID    string `json:"repository_id"`
	Confirmation    string `json:"confirmation"`
	RecoveryPoints  int    `json:"recovery_points"`
	ProtectedPoints int    `json:"protected_points"`
}

func (r ForgetRepositoryRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RepositoryID) || len(r.Confirmation) > 256 ||
		r.RecoveryPoints < 0 || r.ProtectedPoints < 0 || r.ProtectedPoints > r.RecoveryPoints {
		return errors.New("forget backup repository request is invalid")
	}
	return nil
}

// OrphanCleanupRequest deletes backups from a registered repository's destination and catalog:
// every own-cluster point of the chosen VMs missing from the cluster inventory (VMIDs), or exactly
// the chosen catalogued points of this cluster (RecoveryPointIDs). Exactly one selection
// is set. Counts are the totals the operator was shown; Core refuses if they changed.
// Confirmation is OrphanCleanupConfirmation. Protected points require IncludeProtected.
type OrphanCleanupRequest struct {
	RepositoryID     string   `json:"repository_id"`
	VMIDs            []string `json:"vm_ids,omitempty"`
	RecoveryPointIDs []string `json:"recovery_point_ids,omitempty"`
	IncludeProtected bool     `json:"include_protected,omitempty"`
	Confirmation     string   `json:"confirmation"`
	RecoveryPoints   int      `json:"recovery_points"`
	ProtectedPoints  int      `json:"protected_points"`
}

func (r OrphanCleanupRequest) Valid() error {
	invalid := errors.New("orphaned backup cleanup request is invalid")
	seen := map[string]bool{}
	for _, id := range r.VMIDs {
		if id == "" || len(id) > 128 || seen[id] {
			return invalid
		}
		seen[id] = true
	}
	for _, id := range r.RecoveryPointIDs {
		if !ValidSnapshotOperationID(id) || seen[id] {
			return invalid
		}
		seen[id] = true
	}
	if !ValidSnapshotOperationID(r.RepositoryID) || (len(r.VMIDs) == 0) == (len(r.RecoveryPointIDs) == 0) ||
		len(seen) > 1000 || len(r.Confirmation) > 256 || r.RecoveryPoints < 1 ||
		len(r.RecoveryPointIDs) > 0 && r.RecoveryPoints != len(r.RecoveryPointIDs) ||
		r.ProtectedPoints < 0 || r.ProtectedPoints > r.RecoveryPoints {
		return invalid
	}
	return nil
}

// OrphanCleanupConfirmation is the text the operator types; with protected points included it
// states how many.
func OrphanCleanupConfirmation(points, protected int, includeProtected bool) string {
	text := fmt.Sprintf("delete %d backups", points)
	if points == 1 {
		text = "delete 1 backup"
	}
	if includeProtected {
		text += fmt.Sprintf(" including %d protected", protected)
	}
	return text
}

// BackupOrphanGroup is one missing VM's or application's recovery points in a repository. An
// application's group names it in AppID and AppName and leaves VMID empty.
type BackupOrphanGroup struct {
	VMID              string    `json:"vm_id"`
	VMName            string    `json:"vm_name,omitempty"`
	AppID             string    `json:"app_id,omitempty"`
	AppName           string    `json:"app_name,omitempty"`
	RecoveryPoints    int       `json:"recovery_points"`
	ProtectedPoints   int       `json:"protected_points"`
	SizeBytes         int64     `json:"size_bytes"`
	SizeUnknownPoints int       `json:"size_unknown_points,omitempty"`
	Oldest            time.Time `json:"oldest"`
	Newest            time.Time `json:"newest"`
	// InUse: an unfinished restore pins a point, or a backup run on the
	// repository names the VM or application. Cleanup always skips those points.
	InUse bool `json:"in_use,omitempty"`
}

// BackupOrphanQuery lists a repository's recovery points whose VM or application the master's
// inventory no longer holds.
type BackupOrphanQuery struct {
	RepositoryID string              `json:"repository_id"`
	Groups       []BackupOrphanGroup `json:"groups"`
	Warnings     []string            `json:"warnings,omitempty"`
}

// BackupOrphanPointResult is one recovery point's outcome: pending, deleted, skipped or failed.
// It names a VM point's VM in VMID, or an application point's application in AppID.
type BackupOrphanPointResult struct {
	RecoveryPointID string `json:"recovery_point_id"`
	// Path is the point's repository path recorded at plan time.
	Path           string `json:"path"`
	ClusterID      string `json:"cluster_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Protected      bool   `json:"protected"`
	VMID           string `json:"vm_id"`
	AppID          string `json:"app_id,omitempty"`
	Status         string `json:"status"`
	Reason         string `json:"reason,omitempty"`
}

// BackupOrphanCleanup is the master's durable record of one cleanup: the planned points and what
// happened to each. Status is running, succeeded or failed.
type BackupOrphanCleanup struct {
	OperationID string                    `json:"operation_id"`
	Request     OrphanCleanupRequest      `json:"request"`
	Repository  *BackupRepository         `json:"repository"`
	Status      string                    `json:"status"`
	Error       string                    `json:"error,omitempty"`
	Points      []BackupOrphanPointResult `json:"points"`
	UpdatedAt   time.Time                 `json:"updated_at"`
}

// Valid accepts readable history; destructive continuation also requires target bindings.
func (c BackupOrphanCleanup) Valid() error {
	bound := c.Repository != nil
	if !ValidSnapshotOperationID(c.OperationID) || c.Request.Valid() != nil ||
		bound && (c.Repository.Valid() != nil || c.Repository.ID != c.Request.RepositoryID) ||
		!orphanCleanupStatusOK(c.Status) || len(c.Error) > 4096 || c.UpdatedAt.IsZero() {
		return errors.New("orphaned backup cleanup is invalid")
	}
	for _, point := range c.Points {
		if point.Valid() != nil || bound && point.ClusterID == "" || !bound && point.ClusterID != "" {
			return errors.New("orphaned backup cleanup is invalid")
		}
	}
	return nil
}

func orphanCleanupStatusOK(status string) bool {
	switch status {
	case "running", "succeeded", "failed":
		return true
	default:
		return false
	}
}

func (p BackupOrphanPointResult) Valid() error {
	hasBinding := p.ClusterID != "" || p.ManifestSHA256 != ""
	if !ValidSnapshotOperationID(p.RecoveryPointID) ||
		hasBinding && (p.ClusterID == "" || !lowerSHA256(p.ManifestSHA256)) || len(p.VMID) > 128 ||
		(p.VMID == "") == (p.AppID == "") || p.AppID != "" && !ValidAppID(p.AppID) ||
		!orphanCleanupPointStatusOK(p.Status) || len(p.Reason) > 4096 ||
		!ValidBackupPointPath(p.Path, p.RecoveryPointID) {
		return errors.New("orphaned backup cleanup point is invalid")
	}
	return nil
}

func orphanCleanupPointStatusOK(status string) bool {
	switch status {
	case "pending", "deleted", "skipped", "failed":
		return true
	default:
		return false
	}
}

// BackupRefreshRequest lists one repository again on the cluster master.
type BackupRefreshRequest struct {
	RepositoryID string `json:"repository_id"`
}

func (r BackupRefreshRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RepositoryID) {
		return errors.New("backup refresh repository is invalid")
	}
	return nil
}

// PreflightRestoreReplaceReason returns why a restore replace cannot start on the VM's host, or
// empty when it may.
func PreflightRestoreReplaceReason(originalPowerState string, originalExists bool) string {
	if !originalExists {
		return "original VM is not defined on this host; use restore as new"
	}
	if originalPowerState != "shut off" {
		return "Shut down the original VM before replacing it."
	}
	return ""
}
