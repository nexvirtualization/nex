// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"errors"
	"time"
)

const HostPowerAdmissionWindow = 2 * time.Minute

type HostPowerRequest struct {
	Action             string `json:"action"`
	ConfirmedHostID    string `json:"confirmed_host_id"`
	AllowSwarmDowntime bool   `json:"allow_swarm_downtime,omitempty"`
}

func (r HostPowerRequest) Forced() bool {
	return r.Action == "force-reboot" || r.Action == "force-shutdown"
}

func (r HostPowerRequest) Valid(host string) error {
	if host == "" || r.ConfirmedHostID != host {
		return errors.New("type the host name to confirm")
	}
	switch r.Action {
	case "reboot", "shutdown", "force-reboot", "force-shutdown":
		return nil
	default:
		return errors.New("invalid host power action")
	}
}

// HostPower is the master's last request for a member and its observed progress.
type HostPower struct {
	ID        string           `json:"id"`
	RequestID string           `json:"request_id"`
	Request   HostPowerRequest `json:"request"`
	Stage     string           `json:"stage"`
	Message   string           `json:"message,omitempty"`
	// BootID binds a power dispatch to the host boot that was drained.
	BootID string `json:"boot_id,omitempty"`
	// InventoryFence identifies the latest observed reboot from this power path.
	InventoryFence string `json:"inventory_fence,omitempty"`
	// HeldMaintenance records whether Core took the host into maintenance for this operation.
	HeldMaintenance bool      `json:"held_maintenance,omitempty"`
	DrainDeadline   time.Time `json:"drain_deadline,omitzero"`
}

func (p HostPower) Active() bool {
	return p.Stage != "complete" && p.Stage != "failed"
}

func (p HostPower) Forced() bool { return p.Request.Forced() }

func (p HostPower) Valid(host string) error {
	if p.ID == "" || p.RequestID == "" || p.BootID == "" || p.Request.Valid(host) != nil {
		return errors.New("invalid host power record identity")
	}
	switch p.Stage {
	case "plan", "move", "drain", "dispatch", "waiting", "uncertain", "failed", "complete":
		return nil
	default:
		return errors.New("invalid host power record phase")
	}
}
