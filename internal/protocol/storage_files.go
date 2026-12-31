// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"path"
	"regexp"
	"strings"
	"time"
)

var volumeNamePattern = regexp.MustCompile(`^[A-Za-z0-9+_.][A-Za-z0-9+_.-]{0,127}$`)

// StorageVolumeAction reports whether action addresses logical volumes of a shared
// LVM storage rather than files, so Path names a volume, not a relative path.
func StorageVolumeAction(action string) bool {
	return action == "volumes" || action == "delete-volume"
}

// StorageFilesRequest addresses a path relative to one registered repository. The
// empty path selects its root only for listing and activity inspection.
type StorageFilesRequest struct {
	StorageID string `json:"storage_id"`
	Action    string `json:"action"`
	Path      string `json:"path"`
	Confirm   string `json:"confirm,omitempty"`
	Identity  string `json:"identity,omitempty"`
	// DiscardWaitingVM confirms deleting the folder of a VM that is waiting to be recovered: it
	// leaves the storage's recovery record first, and can then never be recovered from here.
	DiscardWaitingVM bool `json:"discard_waiting_vm,omitempty"`
}

func (r StorageFilesRequest) Valid() error {
	if r.DiscardWaitingVM && (r.Action != "delete" || !strings.HasPrefix(strings.ToLower(r.Path), NexShareVMsDir+"/") || strings.Count(r.Path, "/") != strings.Count(NexShareVMsDir, "/")+1) {
		return errors.New("choose the whole folder of the VM that is waiting to be recovered")
	}
	if StorageVolumeAction(r.Action) {
		return r.validVolume()
	}
	if r.StorageID == "" || strings.ContainsAny(r.Path, "\\\x00") || strings.HasPrefix(r.Path, "/") || (r.Path != "" && (path.Clean(r.Path) != r.Path || r.Path == "." || r.Path == ".." || strings.HasPrefix(r.Path, "../"))) {
		return errors.New("choose a storage repository and a path inside it")
	}
	switch r.Action {
	case "list", "inspect":
		if r.Confirm != "" || r.Identity != "" {
			return errors.New("unexpected delete confirmation")
		}
	case "detached-disks":
		if r.Path != "" || r.Confirm != "" || r.Identity != "" {
			return errors.New("listing detached disks takes no path, confirmation or identity")
		}
	case "mkdir":
		if r.Path == "" || r.Confirm != "" || r.Identity != "" {
			return errors.New("enter a name for the new folder")
		}
	case "delete":
		if r.Path == "" || r.Confirm != r.Path || r.Identity == "" {
			return errors.New("to delete, type the exact path of the item shown")
		}
	default:
		return errors.New("unknown storage files action")
	}
	return nil
}

func (r StorageFilesRequest) validVolume() error {
	if r.StorageID == "" || r.Identity != "" {
		return errors.New("invalid volume request")
	}
	if r.Action == "volumes" {
		if r.Path != "" || r.Confirm != "" {
			return errors.New("listing volumes takes no volume name")
		}
		return nil
	}
	if !volumeNamePattern.MatchString(r.Path) || r.Path == "." || r.Path == ".." || r.Confirm != r.Path {
		return errors.New("to delete a volume, type its exact name")
	}
	return nil
}

type StorageFileEntry struct {
	Name     string    `json:"name"`
	Type     string    `json:"type"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	Identity string    `json:"identity,omitempty"`
	// UID and GID are the entry's numeric owner and group.
	UID *uint32 `json:"uid,omitempty"`
	GID *uint32 `json:"gid,omitempty"`
	// WaitingVM is the VM waiting to be recovered whose folder this is; deleting it takes
	// StorageFilesRequest.DiscardWaitingVM.
	WaitingVM *StorageFilesWaitingVM `json:"waiting_vm,omitempty"`
	// DeletesWith names the files beside this detached disk that deleting it also removes: the UEFI
	// settings and TPM state kept with it.
	DeletesWith []string `json:"deletes_with,omitempty"`
}

// StorageFilesWaitingVM names a VM the storage's recovery record holds for the operator to recover.
type StorageFilesWaitingVM struct {
	VMID string `json:"vm_id"`
	Name string `json:"name"`
}

type StorageFilesActivity struct {
	Local  string `json:"local"`
	Remote string `json:"remote"`
	Detail string `json:"detail,omitempty"`
}

// StorageVolume is one logical volume of a shared LVM volume group. Kind says what its
// name shows it holds, Owner why it exists (or that nothing claims it); Deletable is Core's verdict.
type StorageVolume struct {
	Name        string `json:"name"`
	Size        uint64 `json:"size"`
	ActiveLocal bool   `json:"active_local"`
	Kind        string `json:"kind,omitempty"`
	Owner       string `json:"owner"`
	VMID        string `json:"vm_id,omitempty"`
	VMName      string `json:"vm_name,omitempty"`
	HostID      string `json:"host_id,omitempty"`
	Deletable   bool   `json:"deletable"`
	Reason      string `json:"reason,omitempty"`
}

type StorageVolumeGroup struct {
	Size uint64 `json:"size"`
	Free uint64 `json:"free"`
}

type StorageFilesResult struct {
	Entries       []StorageFileEntry    `json:"entries,omitempty"`
	Activity      *StorageFilesActivity `json:"activity,omitempty"`
	Volumes       []StorageVolume       `json:"volumes,omitempty"`
	VolumeGroup   *StorageVolumeGroup   `json:"volume_group,omitempty"`
	DetachedDisks []StorageDetachedDisk `json:"detached_disks,omitempty"`
	Status        string                `json:"status,omitempty"`
	Detail        string                `json:"detail,omitempty"`
}
