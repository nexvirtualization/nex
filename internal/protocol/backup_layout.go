// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// BackupManifestMaxBytes bounds a recovery-point manifest on every repository kind.
const BackupManifestMaxBytes = 1 << 20

// BackupS3PrefixMaxBytes keeps a full point key under the S3 1024-byte key limit.
const BackupS3PrefixMaxBytes = 512

// BackupProtectMarkerName is a point's deletion-protection marker, inside the point folder.
// Every kind writes NewBackupProtectMarker and treats any marker file of at most
// BackupProtectMarkerMaxBytes as protection, so markers earlier builds wrote still protect.
const BackupProtectMarkerName = ".nex-protected"

// BackupProtectMarkerMaxBytes bounds a marker read: NewBackupProtectMarker of a 64-character
// point ID is 75 bytes; markers earlier builds wrote are at most 102.
const BackupProtectMarkerMaxBytes = 128

// NewBackupProtectMarker is the protection marker of a point.
func NewBackupProtectMarker(pointID string) []byte {
	return []byte("protected\n" + pointID + "\n")
}

const backupNameSegmentMaxBytes = 64

// BackupNameSegment maps a site, cluster or VM name to a repository folder name that is
// valid on every repository kind (the strictest is SMB3). An empty or reserved result
// uses id instead.
func BackupNameSegment(name, id string) string {
	if segment := backupNameRule(name); validBackupNameResult(segment) {
		return segment
	}
	return id
}

// backupNameRule replaces characters outside printable ASCII and the SMB-forbidden
// set with '_', truncates to 64 bytes and trims leading and trailing dots and spaces.
func backupNameRule(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r > 0x7e || strings.ContainsRune(`<>:"/\|?*`, r) {
			r = '_'
		}
		b.WriteRune(r)
	}
	segment := b.String()
	if len(segment) > backupNameSegmentMaxBytes {
		segment = segment[:backupNameSegmentMaxBytes]
	}
	return strings.Trim(segment, ". ")
}

func validBackupNameResult(segment string) bool {
	if segment == "" {
		return false
	}
	stem, _, _ := strings.Cut(segment, ".")
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return false
	}
	return true
}

// ValidBackupNameSegment reports whether segment is a folder name the name rule leaves
// unchanged, so a tree written through one repository kind reads through any other.
func ValidBackupNameSegment(segment string) bool {
	return validBackupNameResult(segment) && backupNameRule(segment) == segment
}

// Type folders of the repository layout.
const (
	BackupLayoutVMs  = "vms"
	BackupLayoutApps = "apps"
)

// BackupPointPath is the repository-relative folder of a new recovery point:
// <site>/<cluster>/<kind>/<name>/<point id>, where kind is BackupLayoutVMs or BackupLayoutApps.
// Each name passes the name rule, falling back to its ID.
func BackupPointPath(siteName, clusterName, clusterID, kind, name, id, pointID string) string {
	return BackupNameSegment(siteName, "site") + "/" + BackupNameSegment(clusterName, clusterID) + "/" + kind + "/" +
		BackupNameSegment(name, id) + "/" + pointID
}

// BackupPointID is a new point's ID and folder name: its UTC time, then a short digest of the
// operation that creates it, so a retry of the operation at the same time names the same point.
func BackupPointID(at time.Time, operationID string) string {
	sum := sha256.Sum256([]byte(operationID))
	return at.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(sum[:6])
}

// BackupPointIDOf reports whether id is a point ID BackupPointID made for operationID.
func BackupPointIDOf(id, operationID string) bool {
	stamp, _, ok := strings.Cut(id, "-")
	at, err := time.Parse("20060102T150405Z", stamp)
	return ok && err == nil && BackupPointID(at, operationID) == id
}

// ValidBackupPointPath accepts five name-rule segments whose third is a type folder and whose
// last is the point ID. Paths come from other clusters' data and are untrusted.
func ValidBackupPointPath(path, pointID string) bool {
	if !ValidSnapshotOperationID(pointID) {
		return false
	}
	segments := strings.Split(path, "/")
	if len(segments) != 5 || segments[2] != BackupLayoutVMs && segments[2] != BackupLayoutApps || segments[4] != pointID {
		return false
	}
	for _, segment := range segments {
		if !ValidBackupNameSegment(segment) {
			return false
		}
	}
	return true
}

// ValidBackupStoragePath also admits a merged baseline inside its VM point,
// keyed by the original manifest digest. Only the outer point is selectable.
func ValidBackupStoragePath(path, pointID string) bool {
	if ValidBackupPointPath(path, pointID) {
		return true
	}
	segments := strings.Split(path, "/")
	return len(segments) == 7 && segments[2] == BackupLayoutVMs &&
		segments[6] == pointID && lowerSHA256(segments[5]) &&
		ValidBackupPointPath(strings.Join(segments[:5], "/"), pointID)
}

// Repository explorer limits.
const (
	BackupExplorerPageSize    = 500
	BackupExplorerReadLimit   = 256 << 10
	BackupExplorerMaxSegments = 8
	BackupExplorerMaxPath     = 1024
)

const (
	BackupFileDir   = "dir"
	BackupFileFile  = "file"
	BackupFileOther = "other"
)

// BackupFileEntry is one entry of a repository folder exactly as stored. Symlinks and
// special files are "other" and are never followed. S3 folders carry no modified time.
type BackupFileEntry struct {
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified,omitzero"`
}

// BackupFilesPage is one page of the read-only repository explorer. Content is set only
// for a read of a Nex file (manifest.json, owner.json, .nex-*) of at most 256 KiB, with
// application passwords blanked; Withheld says why such a file's content is not shown.
type BackupFilesPage struct {
	RepositoryID string            `json:"repository_id"`
	Path         string            `json:"path"`
	Kind         string            `json:"kind"`
	Entries      []BackupFileEntry `json:"entries"`
	Next         string            `json:"next,omitempty"`
	Content      *string           `json:"content,omitempty"`
	Withheld     string            `json:"withheld,omitempty"`
}

// ValidBackupExplorerPath accepts the root ("") or a relative path of at most 8 segments
// and 1024 bytes. Unlike the name rule it admits hidden and hand-made names.
func ValidBackupExplorerPath(path string) bool {
	if path == "" {
		return true
	}
	if len(path) > BackupExplorerMaxPath {
		return false
	}
	segments := strings.Split(path, "/")
	if len(segments) > BackupExplorerMaxSegments {
		return false
	}
	for _, segment := range segments {
		if !ValidBackupExplorerName(segment) {
			return false
		}
	}
	return true
}

// ValidBackupExplorerName is one explorer path segment or entry name.
func ValidBackupExplorerName(name string) bool {
	return name != "" && name != "." && name != ".." && validBackupText(name, 255) && !strings.ContainsAny(name, `/\`)
}

// BackupExplorerNexFile reports whether the explorer may return a file's content.
func BackupExplorerNexFile(name string) bool {
	return name == "manifest.json" || name == "owner.json" || strings.HasPrefix(name, ".nex-")
}
