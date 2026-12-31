// SPDX-License-Identifier: AGPL-3.0-only
package protocol

// VMPowerRequest asks the assigned host to change one VM's execution state. Shutdown and
// reboot are ACPI requests the guest may ignore; force-stop cuts power immediately;
// force-reboot resets a running guest (virsh reset).
type VMPowerRequest struct {
	VMID             string `json:"vm_id"`
	ClusterID        string `json:"cluster_id"`
	HostID           string `json:"host_id"`
	Action           string `json:"action"`
	AfterOperationID string `json:"after_operation_id,omitempty"`
}

// ValidPowerAction reports whether a is a supported power action.
func ValidPowerAction(a string) bool {
	switch a {
	case "start", "shutdown", "reboot", "force-stop", "force-reboot":
		return true
	}
	return false
}
