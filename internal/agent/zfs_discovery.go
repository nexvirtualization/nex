// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var discoverZFSDeviceList = vmhost.DiscoverZFSDevices

func sanitizeDiscoveryError(err error) string {
	// Raw lsblk/zpool stderr goes to the Core log only; the API answers a fixed category.
	log.Printf("zfs device discovery failed: %v", err)
	lower := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "ZFS device discovery timed out"
	case errors.Is(err, context.Canceled):
		return "ZFS device discovery was cancelled"
	case errors.Is(err, os.ErrPermission), strings.Contains(lower, "permission denied"):
		return "ZFS device discovery failed: permission denied"
	case errors.Is(err, exec.ErrNotFound), strings.Contains(lower, "executable file not found"):
		return "ZFS device discovery failed: required disk tools are unavailable"
	default:
		return "ZFS device discovery failed on this host; inspect host logs for details"
	}
}

func discoverZFSDevices(ctx context.Context, request protocol.StorageDiscoveryRequest) protocol.StorageDiscoveryResult {
	result := protocol.StorageDiscoveryResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if err := protocol.ValidateStorageDiscovery(request); err != nil {
		result.Error = err.Error()
		return result
	}
	devices, err := discoverZFSDeviceList(ctx)
	if err != nil {
		result.Error = sanitizeDiscoveryError(err)
		return result
	}
	for _, device := range devices {
		eligibility := device.Reason
		if device.Eligible && device.RequiresErase {
			eligibility = "erase_required"
		}
		if device.Eligible && !device.RequiresErase {
			eligibility = "blank"
		}
		result.Candidates = append(result.Candidates, protocol.StorageDiscoveryCandidate{Kind: request.Kind, Path: device.Path, Device: &protocol.ZFSDevice{ByID: device.ByID, Model: device.Model, Serial: device.Serial, SizeBytes: device.SizeBytes, Rotational: device.Rotational, Eligibility: eligibility, Fingerprint: device.Fingerprint}})
	}
	result.Status = "succeeded"
	return result
}
