// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

type backupCaptureKey struct{}

// WithBackupCapture tells snapshot creation which consistency this backup requested.
func WithBackupCapture(ctx context.Context, mode string) context.Context {
	return context.WithValue(ctx, backupCaptureKey{}, mode)
}

// BackupSnapshot holds the VM's snapshot lock and volumes until Close. Disks and Layers
// start at the frozen heads. Heads are the writable overlays, for tracking the next point.
type BackupSnapshot struct {
	VM          protocol.VMCreateSpec
	Consistency string
	CreatedAt   time.Time
	Disks       []BackupDiskSource
	Layers      [][]string
	Heads       []string
	Firmware    []protocol.BackupFirmwareArtifact
	Close       func()
}

// OpenBackupSnapshot binds a backup to its own settled snapshot. Native snapshot deletion,
// including recovery after a restart, takes this same lock before starting a merge.
func (e *ManagedEngine) OpenBackupSnapshot(ctx context.Context, vmID, runID, mode, stagingRoot string) (BackupSnapshot, error) {
	if runID == "" || !protocol.ValidBackupCaptureMode(mode) || !filepath.IsAbs(stagingRoot) {
		return BackupSnapshot{}, errors.New("invalid backup snapshot request")
	}
	lock, err := managedSnapshotLock(ctx, e.stateDir, vmID, syscall.LOCK_SH)
	if err != nil {
		return BackupSnapshot{}, err
	}
	backup, err := e.readBackupSnapshot(ctx, vmID, runID, mode, stagingRoot)
	close := sync.OnceFunc(func() {
		release, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		e.releaseVMVolumes(release, vmID)
		// A child reader inherits this descriptor. Release the flock on the last close.
		_ = lock.Close()
	})
	if err != nil {
		close()
		return BackupSnapshot{}, err
	}
	for i := range backup.Disks {
		backup.Disks[i].lock = lock
	}
	backup.Close = close
	return backup, nil
}

func (e *ManagedEngine) readBackupSnapshot(ctx context.Context, vmID, runID, mode, dir string) (BackupSnapshot, error) {
	js, err := e.journals()
	if err != nil {
		return BackupSnapshot{}, err
	}
	if err = recoveryVMReservationRefusal(js, vmID, ""); err != nil {
		return BackupSnapshot{}, err
	}
	id := protocol.BackupSnapshotID(runID)
	source, ok := managedSnapshotPoints(js, id)
	if !ok || source.Command.VM == nil || source.Snapshot == nil || source.RecoveryReservation == nil ||
		!slices.Contains(retainedSnapshotIDs(js, vmID), id) || source.Snapshot.Origin != protocol.SnapshotOriginBackup || source.Snapshot.OriginID != runID {
		return BackupSnapshot{}, errors.New("this backup has no confirmed snapshot on this host")
	}
	point, err := managedSnapshotDescriptor(source.Command, *source.RecoveryReservation, *source.Snapshot)
	if err != nil {
		return BackupSnapshot{}, err
	}
	if !protocol.ValidBackupConsistency(point.Capture) || point.Capture != protocol.SnapshotCaptureStopped && mode != protocol.BackupCaptureAuto && mode != point.Capture {
		return BackupSnapshot{}, errors.New("the snapshot does not match the requested backup consistency")
	}
	if point.Capture != protocol.SnapshotCaptureStopped && len(source.Snapshot.Firmware) != 0 && !source.Snapshot.BackupFirmwareVerified {
		return BackupSnapshot{}, errors.New("the VM's firmware or TPM state changed or could not be checked during the snapshot. Run the backup again")
	}
	current, err := managedCurrent(js, vmID)
	if err != nil {
		return BackupSnapshot{}, err
	}
	// Verify the writable heads and every backing file against the current VM, activating
	// the VM's volumes first on shared LVM. The snapshot must sit directly beneath them.
	chains, err := e.diskChains(ctx, js, current)
	if err != nil {
		return BackupSnapshot{}, err
	}
	frozen, err := e.frozenSnapshotDisks(ctx, js, source)
	if err != nil {
		return BackupSnapshot{}, err
	}
	if len(chains) != len(frozen) || len(current.Targets) != len(frozen) {
		return BackupSnapshot{}, errors.New("the VM's disks changed since the backup snapshot")
	}
	backup := BackupSnapshot{VM: *source.Command.VM, Consistency: point.Capture, CreatedAt: point.CreatedAt, Heads: current.Disks}
	for i, disk := range frozen {
		if len(chains[i]) < 2 || current.Targets[i] != disk.Target || chains[i][0] != source.Snapshot.ExpectedAfter.Disks[i].Source ||
			chains[i][1] != disk.Source || slices.Contains(current.Disks, disk.Source) {
			return BackupSnapshot{}, errors.New("the backup snapshot is no longer beneath the VM's writable disks")
		}
		backup.Layers = append(backup.Layers, chains[i][1:])
		backup.Disks = append(backup.Disks, BackupDiskSource{Target: disk.Target, Source: disk.Source, Bytes: int64(backup.VM.Disks[i].SizeGiB) << 30})
	}
	backup.Firmware, err = stageFirmware(ctx, dir, source.Snapshot.Firmware, true)
	return backup, err
}
