// SPDX-License-Identifier: AGPL-3.0-only
package protocol

const (
	BackupStagingCapacityUnavailable  = "Some staging capacity figures are unavailable"
	BackupSnapshotCapacityUnavailable = "Some shared-LVM snapshot capacity figures are unavailable"
)

type BackupCapacityBytes struct {
	AvailableBytes *uint64 `json:"available_bytes,omitempty"`
	RequiredBytes  *uint64 `json:"required_bytes,omitempty"`
}

type BackupStagingCapacity struct {
	AvailableBytes *uint64 `json:"available_bytes,omitempty"`
	RequiredBytes  *uint64 `json:"required_bytes,omitempty"`
	Error          string  `json:"error,omitempty"`
}

type BackupSnapshotCapacity struct {
	Volumes []BackupCapacityBytes `json:"volumes"`
	Error   string                `json:"error,omitempty"`
}

// VMBackupCapacity is a point-in-time observation on the VM's Core host.
type VMBackupCapacity struct {
	Staging  BackupStagingCapacity  `json:"staging"`
	Snapshot BackupSnapshotCapacity `json:"snapshot"`
}
