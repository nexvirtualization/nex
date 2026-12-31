// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import "errors"

// The actions of a cluster-evacuate command. evacuate puts the host in maintenance mode and moves its
// VMs to other hosts; return moves the VMs it moved back (after maintenance mode ends); cancel stops
// issuing new moves. Each is a desired state: repeating one is a success.
const (
	ClusterEvacuationEvacuate = "evacuate"
	ClusterEvacuationReturn   = "return"
	ClusterEvacuationCancel   = "cancel"
)

// ClusterEvacuationPreviewAction is the brokered ClusterRequest action that asks the master for the
// plan an evacuation of ClusterRequest.MemberHostID would follow. It changes and stores nothing.
const ClusterEvacuationPreviewAction = "evacuation-preview"

// Host states of a reported evacuation.
const (
	// ClusterEvacuationMoving: VMs are still being moved off the host.
	ClusterEvacuationMoving = "evacuating"
	// ClusterEvacuationNeedsAttention: Core cannot move at least one VM and waits for the operator;
	// nothing was shut down.
	ClusterEvacuationNeedsAttention = "needs_attention"
	// ClusterEvacuationDone: every VM that can move has moved; the host is empty of them.
	ClusterEvacuationDone = "evacuated"
	// ClusterEvacuationReturning: the VMs the evacuation moved are moving back.
	ClusterEvacuationReturning = "returning"
)

// States of one VM of an evacuation or its preview. In a preview, pending means "will move to
// TargetHostID".
const (
	ClusterEvacuationVMPending = "pending"
	ClusterEvacuationVMMoving  = "moving"
	ClusterEvacuationVMMoved   = "moved"
	ClusterEvacuationVMBlocked = "blocked"
	ClusterEvacuationVMStays   = "stays"
)

// ClusterEvacuationMaxVMs bounds the VMs one reported evacuation lists.
const ClusterEvacuationMaxVMs = 1024

// ClusterEvacuationRequest is the body of a cluster-evacuate command. Action is evacuate, return or
// cancel. ExitMaintenance applies to return: the master ends the host's maintenance mode first, so
// the host can receive its VMs back.
type ClusterEvacuationRequest struct {
	Action          string `json:"action"`
	ExitMaintenance bool   `json:"exit_maintenance,omitempty"`
}

func (r ClusterEvacuationRequest) Valid() error {
	switch r.Action {
	case ClusterEvacuationEvacuate, ClusterEvacuationCancel:
		if r.ExitMaintenance {
			return errors.New("exit_maintenance applies to return only")
		}
	case ClusterEvacuationReturn:
	default:
		return errors.New("evacuation action must be evacuate, return or cancel")
	}
	return nil
}

// ClusterEvacuationVM is one VM of an evacuation, as the master reports it.
type ClusterEvacuationVM struct {
	VMID       string `json:"vm_id"`
	Name       string `json:"name"`
	State      string `json:"state"`
	WasRunning bool   `json:"was_running"`
	// TargetHostID is the host the VM is moving to, went to, or (in a preview) will move to.
	TargetHostID string `json:"target_host_id,omitempty"`
	// Reason is Core's own wording for a blocked or staying VM, or for a move that waits.
	Reason string `json:"reason,omitempty"`
}

// ClusterEvacuation is the master's durable evacuation of one host, derived from the return
// obligations it keeps on the VM records (replicated with them) and reported in inventory. It is
// absent once every VM is back, or when the host had no VM to move.
type ClusterEvacuation struct {
	HostID  string `json:"host_id"`
	State   string `json:"state"`
	Message string `json:"message,omitempty"`
	// Returning is true while the moved VMs are going back, or Core could not move one back, so a
	// client offers Return, not Evacuate, to try again.
	Returning bool                  `json:"returning,omitempty"`
	VMs       []ClusterEvacuationVM `json:"vms"`
}

// ClusterEvacuationPreview is the master's answer to an evacuation-preview request: what an evacuation
// of HostID would do now. VMs lists each VM with its planned target (pending), or why it stays or is
// blocked; Guests lists running guests that are not cluster VMs, which an evacuation leaves running.
type ClusterEvacuationPreview struct {
	HostID string                `json:"host_id"`
	VMs    []ClusterEvacuationVM `json:"vms"`
	Guests []ClusterEvacuationVM `json:"guests,omitempty"`
}
