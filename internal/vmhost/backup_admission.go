// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// BackupStagingAvailableBytes reads available space on the filesystem holding root
// without creating root.
func BackupStagingAvailableBytes(root string) (uint64, error) {
	info, err := os.Lstat(root)
	switch {
	case errors.Is(err, os.ErrNotExist):
		root = filepath.Dir(root)
	case err != nil:
		return 0, err
	case !info.IsDir():
		return 0, errors.New("backup storage path is not a directory")
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(root, &stat); err != nil {
		return 0, err
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}

// RefuseOnlineBackupAdmission returns a durable refusal reason, or empty when admitted.
// An online or quiesced request for a shut-off VM is admitted: Core takes a stopped capture instead.
func RefuseOnlineBackupAdmission(consistency string, domainState string) string {
	switch consistency {
	case protocol.BackupCaptureStopped:
		if domainState != "shut off" {
			return "stopped backup requires a shut-off VM"
		}
		return ""
	case protocol.BackupCaptureQuiesced:
		if domainState != "running" && domainState != "shut off" {
			return "quiesced backup requires a running or shut-off VM"
		}
		return ""
	case protocol.BackupCaptureAuto, protocol.BackupCaptureOnline:
		if domainState != "running" && domainState != "shut off" {
			return "online backup requires a running or shut-off VM"
		}
		return ""
	default:
		return "backup consistency is invalid"
	}
}
