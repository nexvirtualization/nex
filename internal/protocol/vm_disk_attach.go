// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"regexp"
	"strings"
	"time"
)

// DetachedDiskIDPattern matches the 16 lowercase hexadecimal characters naming a detached disk.
var DetachedDiskIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ValidDetachedDiskID reports whether id is a valid detached disk identifier.
func ValidDetachedDiskID(id string) bool {
	return DetachedDiskIDPattern.MatchString(id)
}

// VMDiskDetachRequest moves a stopped VM's standalone disk into the repository's detached area.
type VMDiskDetachRequest struct {
	DestinationStorageID string `json:"destination_storage_id,omitempty"`
	VMID                 string `json:"vm_id"`
	ClusterID            string `json:"cluster_id"`
	HostID               string `json:"host_id"`
	DiskName             string `json:"disk_name"`
	DetachedID           string `json:"detached_id"`
	ExpectedRevision     *int   `json:"expected_revision,omitempty"`
}

func (r VMDiskDetachRequest) Valid() error {
	if r.VMID == "" || r.ClusterID == "" || r.HostID == "" {
		return errors.New("disk detach requires VM, cluster and host IDs")
	}
	if !diskName.MatchString(r.DiskName) {
		return errors.New("disk detach requires a valid disk name")
	}
	if !ValidDetachedDiskID(r.DetachedID) {
		return errors.New("detached disk ID must be 16 lowercase hexadecimal characters")
	}
	if r.DestinationStorageID != "" && r.ExpectedRevision == nil {
		return errors.New("disk migration requires the current VM revision")
	}
	if r.ExpectedRevision != nil && *r.ExpectedRevision < 0 {
		return errors.New("expected revision must not be negative")
	}
	return nil
}

// VMDiskAttachRequest moves a detached disk from a registered storage repository into a stopped VM.
type VMDiskAttachRequest struct {
	VMID             string `json:"vm_id"`
	ClusterID        string `json:"cluster_id"`
	HostID           string `json:"host_id"`
	StorageID        string `json:"storage_id"`
	DetachedID       string `json:"detached_id"`
	SourceIdentity   string `json:"source_identity,omitempty"`
	Name             string `json:"name"`
	Bus              string `json:"bus"`
	BootOrder        int    `json:"boot_order"`
	ExpectedRevision *int   `json:"expected_revision,omitempty"`
}

func (r VMDiskAttachRequest) Valid() error {
	if r.VMID == "" || r.ClusterID == "" || r.HostID == "" || r.StorageID == "" {
		return errors.New("disk attach requires VM, cluster, host and storage IDs")
	}
	if !ValidDetachedDiskID(r.DetachedID) {
		return errors.New("detached disk ID must be 16 lowercase hexadecimal characters")
	}
	if len(r.SourceIdentity) > 256 || strings.ContainsAny(r.SourceIdentity, "\r\n\x00") {
		return errors.New("invalid detached disk source identity")
	}
	if !diskName.MatchString(r.Name) {
		return errors.New("each disk needs a name of letters, digits, dot, dash or underscore starting with a letter or digit")
	}
	if r.Bus != "virtio" && r.Bus != "sata" && r.Bus != "scsi" {
		return errors.New("disk bus must be VirtIO, SATA or SCSI")
	}
	if r.BootOrder < 0 {
		return errors.New("boot order must not be negative")
	}
	if r.ExpectedRevision != nil && *r.ExpectedRevision < 0 {
		return errors.New("expected revision must not be negative")
	}
	return nil
}

// StorageDetachedDisk describes one detached VM disk discovered live on a registered repository.
type StorageDetachedDisk struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Format     string    `json:"format"`
	SizeBytes  uint64    `json:"size_bytes"`
	SizeGiB    int       `json:"size_gib"`
	Thin       bool      `json:"thin"`
	Modified   time.Time `json:"modified,omitzero"`
	Identity   string    `json:"identity"`
	Attachable bool      `json:"attachable"`
	Reason     string    `json:"reason,omitempty"`
}
