// SPDX-License-Identifier: AGPL-3.0-only
package protocol

// VMMediaRequest asks the assigned host to insert or eject one VM's CDROM media.
// Insert requires media_id of an ISO already imported on that host.
type VMMediaRequest struct {
	VMID      string `json:"vm_id"`
	ClusterID string `json:"cluster_id"`
	HostID    string `json:"host_id"`
	Action    string `json:"action"`
	// Drive names which of the VM's two CD drives the request applies to: "install" (or "",
	// the value every Controller sent before the second drive existed) or "drivers".
	Drive   string `json:"drive,omitempty"`
	MediaID string `json:"media_id,omitempty"`
}

// CD drives a VM carries, named in VMMediaRequest.Drive.
const (
	InstallDrive = "install"
	DriversDrive = "drivers"
)

// ValidMediaAction reports whether a is insert or eject.
func ValidMediaAction(a string) bool {
	switch a {
	case "insert", "eject":
		return true
	}
	return false
}

// ValidMediaDrive reports whether d names a CD drive. "" means the install drive.
func ValidMediaDrive(d string) bool {
	switch d {
	case "", InstallDrive, DriversDrive:
		return true
	}
	return false
}

// ApplyVMMedia keeps Core and Controller in sync with libvirt's change-media.
// Only the drive's media ID changes. Even an empty drive keeps its boot index.
// Changing boot order would make NeedsStop block a live eject when a shared VM
// boots from installation media first and the cluster applies the edit as a vm-update.
func ApplyVMMedia(v VMCreateSpec, action, drive, mediaID string) VMCreateSpec {
	if action == "eject" {
		mediaID = ""
	}
	if drive == DriversDrive {
		v.DriversMediaID = mediaID
		return v
	}
	v.MediaID = mediaID
	return v
}
