// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "errors"

// A VM whose disks sit on storage the target host cannot reach moves by copying those disks
// host to host. Core chooses the target storage; the browser only shows the choice and offers
// another one where Core reports more than one candidate.

// ClusterVMMovePreviewAction is the brokered ClusterRequest action, addressed to the cluster
// master, that answers what a move of one VM to one host would do, without changing anything.
const ClusterVMMovePreviewAction = "vm-move-preview"

// ClusterVMMovePreviewRequest is the body of the vm-move-preview request.
type ClusterVMMovePreviewRequest struct {
	AllHosts     bool   `json:"all_hosts,omitempty"`
	VMID         string `json:"vm_id"`
	TargetHostID string `json:"target_host_id,omitempty"`
}

func (r ClusterVMMovePreviewRequest) Valid() error {
	if err := requireNonEmptyBoundedID(r.VMID, "a move preview requires the VM"); err != nil {
		return err
	}
	if r.AllHosts && r.TargetHostID == "" {
		return nil
	}
	if r.AllHosts {
		return errors.New("all-host preview cannot select a target")
	}
	return requireNonEmptyBoundedID(r.TargetHostID, "a move preview requires a target host")
}

// ClusterVMMovePreview is the master's answer: whether the move is possible and what it copies.
// Blocker is Core's own refusal wording; with a blocker nothing else is meaningful. Copies is
// empty when every disk stays where it is. Notices are plain sentences about what else the move
// carries, such as host-local firmware state.
type ClusterVMMovePreview struct {
	Targets      []ClusterVMMovePreview `json:"targets,omitempty"`
	Unchecked    bool                   `json:"unchecked,omitempty"`
	VMID         string                 `json:"vm_id"`
	TargetHostID string                 `json:"target_host_id"`
	Live         bool                   `json:"live"`
	Blocker      string                 `json:"blocker,omitempty"`
	Copies       []ClusterVMMoveCopy    `json:"copies,omitempty"`
	Notices      []string               `json:"notices,omitempty"`
}

// ClusterVMMoveCopy is the disks of one source storage that the move copies, and where. Target is
// Core's choice, or the operator's StorageMap entry in a recorded move. Choices lists every
// storage on the target host the disks fit on, Target included; the browser offers a selection
// only when it holds more than one.
type ClusterVMMoveCopy struct {
	SourceStorageID   string                 `json:"source_storage_id"`
	SourceStorageName string                 `json:"source_storage_name,omitempty"`
	Disks             []string               `json:"disks"`
	Bytes             int64                  `json:"bytes"`
	Target            ClusterVMMoveStorage   `json:"target"`
	Choices           []ClusterVMMoveStorage `json:"choices,omitempty"`
}

// ClusterVMMoveStorage is a storage registration on the target host.
type ClusterVMMoveStorage struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind,omitempty"`
	FreeBytes int64  `json:"free_bytes,omitempty"`
}

// ValidClusterVMStorageMap bounds the operator's storage choices of a move: source storage ID to
// target storage registration ID.
func ValidClusterVMStorageMap(m map[string]string) error {
	if len(m) > 64 {
		return errors.New("a storage map names at most 64 storages")
	}
	for from, to := range m {
		if from == "" || to == "" || len(from) > maxClusterWireID || len(to) > maxClusterWireID {
			return errors.New("a storage map needs a source and a target storage ID")
		}
	}
	return nil
}
