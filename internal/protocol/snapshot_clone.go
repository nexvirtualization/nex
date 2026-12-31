// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"slices"
	"strings"
)

// SnapshotCloneRequest creates a new stopped VM from the content of one snapshot point.
// The operation ID, the source VM and the point travel with the command and its
// VMSnapshotRequest; this carries what the new VM is. NewVMID is chosen by the caller so an
// exact retry names the same VM.
type SnapshotCloneRequest struct {
	NewVMID   string `json:"new_vm_id"`
	NewVMName string `json:"new_vm_name"`
	StorageID string `json:"storage_id"`
	// FromCurrent makes Core take the point first: SnapshotID is then the ID Core gives a
	// temporary snapshot of the VM's current state, removed once the clone settles.
	FromCurrent bool `json:"from_current,omitempty"`
	// NetworkIDs, when present, has one entry per network adapter of the source VM, in order, naming
	// the network the copy's adapter joins; an empty entry leaves that adapter out. Absent, the copy
	// keeps every adapter's network its host has. Every adapter gets a new MAC address either way.
	NetworkIDs []string `json:"network_ids,omitempty"`
	// HostID is the host the copy is registered on, with StorageID one of its storages; empty is the
	// source VM's host.
	HostID string `json:"host_id,omitempty"`
}

func (r SnapshotCloneRequest) Valid() error {
	if !storageUUID.MatchString(r.NewVMID) || r.NewVMID != strings.ToLower(r.NewVMID) || !ValidResourceName(r.NewVMName) ||
		r.StorageID == "" || len(r.StorageID) > 128 || len(r.HostID) > 128 || len(r.NetworkIDs) > 8 || slices.ContainsFunc(r.NetworkIDs, func(id string) bool { return len(id) > 128 }) {
		return errors.New("snapshot clone request is invalid")
	}
	return nil
}
