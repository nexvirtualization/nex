// SPDX-License-Identifier: AGPL-3.0-only
package protocol

// AppHardwarePeerRequest is accepted only from the authenticated current master.
// PolicyDigest binds publication to the member's replicated HA and application records.
type AppHardwarePeerRequest struct {
	ClusterID    string                 `json:"cluster_id"`
	MasterHostID string                 `json:"master_host_id"`
	Generation   uint64                 `json:"generation"`
	PolicyDigest string                 `json:"policy_digest"`
	Check        bool                   `json:"check,omitempty"`
	NodeID       string                 `json:"node_id,omitempty"`
	Grants       []AppHardwarePeerGrant `json:"grants"`
}
type AppHardwarePeerGrant struct {
	Digest         string        `json:"digest"`
	ApplicationID  string        `json:"application_id"`
	Service        string        `json:"service"`
	Revision       string        `json:"revision"`
	Token          string        `json:"token"`
	SwarmServiceID string        `json:"swarm_service_id"`
	Devices        []VMDevice    `json:"devices,omitempty"`
	USBDevices     []VMUSBDevice `json:"usb_devices,omitempty"`
}
type AppHardwarePeerResult struct {
	Capability string `json:"capability"`
	Digest     string `json:"digest"`
	// Refused are publication grants left out because their devices could not be resolved;
	// the rest are published. A check request fails instead.
	Refused []AppHardwareRefusal `json:"refused,omitempty"`
}

type AppHardwareRefusal struct {
	ApplicationID string `json:"application_id"`
	Service       string `json:"service"`
	Error         string `json:"error"`
}
