// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"strings"
	"time"
)

const RestorePreviewAction = "backup-restore-preview"

// RestorePreviewQuery keeps facts supplied by the authenticated caller's
// API separate from fields the operator can choose.
type RestorePreviewQuery struct {
	ControllerIDChecked bool                  `json:"controller_id_checked,omitempty"`
	HeldVMID            string                `json:"held_vm_id,omitempty"`
	Request             RestorePreviewRequest `json:"request"`
	PolicyGrants        RestorePolicyGrants   `json:"policy_grants"`
}

func (r RestorePreviewRequest) Valid() error {
	if !ValidSnapshotOperationID(r.RequestID) || r.RequestID == r.RecoveryPointID ||
		!ValidSnapshotOperationID(r.RepositoryID) || !ValidSnapshotOperationID(r.RecoveryPointID) ||
		r.HostID == "" || len(r.HostID) > 128 || strings.ContainsAny(r.HostID, "/ \r\n\x00") || len(r.StorageID) > 128 ||
		len(r.OriginalVMID) > 128 || r.OriginalVMID != "" && (r.NewVMID != "" || r.NewVMName != "") ||
		r.NewVMID != "" && (!storageUUID.MatchString(r.NewVMID) || r.NewVMID != strings.ToLower(r.NewVMID)) ||
		r.NewVMName != "" && !ValidResourceName(r.NewVMName) || !r.NetworkMap.Valid() {
		return errors.New("Check the restore request, host, backup and network choices.")
	}
	return nil
}

// RestorePreviewRequest uses the eventual operation ID for deterministic
// copy identities. OriginalVMID selects a preview of a replacement.
type RestorePreviewRequest struct {
	RequestID       string            `json:"request_id"`
	HostID          string            `json:"host_id"`
	RepositoryID    string            `json:"repository_id"`
	RecoveryPointID string            `json:"recovery_point_id"`
	StorageID       string            `json:"storage_id,omitempty"`
	NewVMID         string            `json:"new_vm_id,omitempty"`
	NewVMName       string            `json:"new_vm_name,omitempty"`
	OriginalVMID    string            `json:"original_vm_id,omitempty"`
	NetworkMap      RestoreNetworkMap `json:"network_map,omitempty"`
}

// RestorePreview contains only the details needed to review the restore.
type RestorePreview struct {
	VMID               string           `json:"vm_id"`
	Name               string           `json:"name"`
	OriginalID         bool             `json:"original_id"`
	OriginalName       bool             `json:"original_name"`
	Mode               string           `json:"mode"`
	SourceClusterID    string           `json:"source_cluster_id"`
	LatestBackupAt     *time.Time       `json:"latest_backup_at,omitempty"`
	SuggestedStorageID string           `json:"suggested_storage_id,omitempty"`
	Adapters           []RestoreAdapter `json:"adapters"`
	Autostart          bool             `json:"autostart"`
	MediaID            string           `json:"media_id,omitempty"`
	DriversMediaID     string           `json:"drivers_media_id,omitempty"`
	Devices            []string         `json:"devices,omitempty"`
	Policies           []string         `json:"policies,omitempty"`
	Advisories         []BackupAdvisory `json:"advisories"`
}
