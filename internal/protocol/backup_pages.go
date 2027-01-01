// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"slices"
	"time"
)

type BackupRunPage struct {
	Items          []BackupRun       `json:"items"`
	NextCursor     string            `json:"next_cursor,omitempty"`
	Generation     string            `json:"generation"`
	Total          int               `json:"total"`
	AttentionCount int               `json:"attention_count"`
	LastBackupRun  *BackupRunSummary `json:"last_backup_run,omitempty"`
	// Progress is every live sample of this cluster's unfinished runs, whatever the
	// cursor or filter, sorted by operation ID.
	Progress []BackupProgress `json:"progress,omitempty"`
	// AnsweredBy is the host that built the page: the cluster master, or a member answering
	// from its replica of the master's history and its own runs.
	AnsweredBy string `json:"answered_by,omitempty"`
}

// BackupMemberFallbackQuery marks a stats-channel backup read the Controller can also ask a
// member for, so a master still catching up with its members may refuse it.
const BackupMemberFallbackQuery = "member_fallback"

// MaxBackupRunPageProgress bounds BackupRunPage.Progress.
const MaxBackupRunPageProgress = 64

// Backup progress phases. Capture reads VM disks into the work copy, verify is a hashing or
// compare pass over artifacts, upload writes artifacts to the repository, download copies them
// from the repository for a restore, and restore writes restored disks onto VM storage.
const (
	BackupProgressCapture  = "capture"
	BackupProgressVerify   = "verify"
	BackupProgressUpload   = "upload"
	BackupProgressDownload = "download"
	BackupProgressRestore  = "restore"
)

var BackupProgressPhases = []string{BackupProgressCapture, BackupProgressVerify, BackupProgressUpload, BackupProgressDownload, BackupProgressRestore}

// S3 stages refine the upload and download phases.
const (
	BackupProgressS3Finalize = "s3-finalize-multipart"
	BackupProgressS3Readback = "s3-readback"
)

// BackupProgress is the executing host's live stage and byte sample for an unfinished backup or restore run.
// It is an observation only; it is never part of the durable run record.
type BackupProgress struct {
	OperationID    string    `json:"operation_id"`
	Phase          string    `json:"phase"`
	Stage          string    `json:"stage,omitempty"`
	Percent        int       `json:"percent,omitempty"` // of the whole run; 0 = not measured
	DoneBytes      int64     `json:"done_bytes"`
	TotalBytes     int64     `json:"total_bytes,omitempty"`      // 0 = unknown
	BytesPerSecond int64     `json:"bytes_per_second,omitempty"` // 0 = stalled or not yet measured
	CaptureSeconds int64     `json:"capture_seconds,omitempty"`
	VerifySeconds  int64     `json:"verify_seconds,omitempty"`
	UploadSeconds  int64     `json:"upload_seconds,omitempty"`
	CancelHostID   string    `json:"cancel_host_id,omitempty"`
	Cancelling     bool      `json:"cancelling,omitempty"`
	Verifying      bool      `json:"verifying,omitempty"`
	ObservedAt     time.Time `json:"observed_at"` // last activity or start of the phase or stage
}

// backupProgressMaxBytes bounds every byte count of a sample (1 PiB).
const backupProgressMaxBytes = 1 << 50

func (p BackupProgress) Valid() error {
	if p.Cancelling && p.CancelHostID == "" || p.CancelHostID != "" && (!ValidSnapshotOperationID(p.CancelHostID) ||
		p.Phase != BackupProgressCapture && p.Phase != BackupProgressUpload && p.Phase != BackupProgressVerify) {
		return errors.New("invalid backup cancellation target")
	}
	validStage := p.Stage == "" ||
		(p.Stage == BackupProgressS3Finalize && p.Phase == BackupProgressUpload &&
			p.DoneBytes == 0 && p.TotalBytes == 0 && p.BytesPerSecond == 0) ||
		(p.Stage == BackupProgressS3Readback && p.Phase == BackupProgressVerify)
	if !ValidSnapshotOperationID(p.OperationID) || !slices.Contains(BackupProgressPhases, p.Phase) ||
		!validStage || p.Verifying && (p.Phase != BackupProgressUpload || p.Stage != "") ||
		p.CaptureSeconds < 0 || p.VerifySeconds < 0 || p.UploadSeconds < 0 ||
		p.Percent < 0 || p.Percent > 99 ||
		p.DoneBytes < 0 || p.DoneBytes > backupProgressMaxBytes || p.TotalBytes < 0 || p.TotalBytes > backupProgressMaxBytes ||
		p.TotalBytes != 0 && p.DoneBytes > p.TotalBytes ||
		p.BytesPerSecond < 0 || p.BytesPerSecond > backupProgressMaxBytes || p.ObservedAt.IsZero() {
		return errors.New("invalid backup progress")
	}
	return nil
}

type BackupRunSummary struct {
	Status    string    `json:"status"`
	UpdatedAt time.Time `json:"updated_at"`
}

// BackupListingStatus is when the answering host last listed a repository, and whether that
// walk read every folder. Retention and deletion never act on an incomplete listing.
type BackupListingStatus struct {
	RepositoryID string    `json:"repository_id"`
	ListedAt     time.Time `json:"listed_at"`
	Incomplete   bool      `json:"incomplete,omitempty"`
}

type BackupCatalogPage struct {
	// Listings are the answering host's listings of the registered repositories the items come from.
	Listings   []BackupListingStatus `json:"listings"`
	Items      []BackupRecoveryPoint `json:"items"`
	NextCursor string                `json:"next_cursor,omitempty"`
	Generation string                `json:"generation"`
	Total      int                   `json:"total"`
	// The own_* fields summarize only the reporting cluster's points; a shared repository also lists
	// other clusters' points in Items and Total.
	OwnTotal            int         `json:"own_total"`
	OwnLatestCapturedAt *time.Time  `json:"own_latest_captured_at,omitempty"`
	OwnBackupTimes      []time.Time `json:"own_backup_times"`
	// AnsweredBy is the host that built the page.
	AnsweredBy string `json:"answered_by,omitempty"`
}
