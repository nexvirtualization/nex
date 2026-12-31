// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "errors"

// VMReleaseRetainedRequest asks a VM's host to delete originals kept by restore replace,
// VM edits or snapshot reverts. Confirmation is the VM's current name.
type VMReleaseRetainedRequest struct {
	VMID         string `json:"vm_id"`
	ClusterID    string `json:"cluster_id"`
	HostID       string `json:"host_id"`
	Confirmation string `json:"confirmation"`
}

func (r VMReleaseRetainedRequest) Valid() error {
	if r.VMID == "" || r.ClusterID == "" || r.HostID == "" || r.Confirmation == "" || len(r.Confirmation) > 256 {
		return errors.New("release retained originals request is invalid")
	}
	return nil
}
