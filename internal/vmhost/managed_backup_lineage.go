// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// DiskGeneration counts the disk-changing tasks Core admitted for a VM on this host, and each
// time the VM arrived here or a restore wrote its disks. A backup point records it; a parent from
// an earlier generation is never reused. 0 means Core never counted the VM here.
func (e *ManagedEngine) DiskGeneration(vmID string) (uint64, error) {
	raw, err := os.ReadFile(e.diskGenerationPath(vmID))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
}

func (e *ManagedEngine) diskGenerationPath(vmID string) string {
	return filepath.Join(e.stateDir, vmID+".disk-generation")
}

// bumpDiskGeneration runs before the change it counts, under the operations lock or, for a
// restore, the VM's own operation lock.
func (e *ManagedEngine) bumpDiskGeneration(vmID string) error {
	generation, err := e.DiskGeneration(vmID)
	if err != nil {
		return err
	}
	return AtomicWrite(e.diskGenerationPath(vmID), []byte(strconv.FormatUint(generation+1, 10)+"\n"), 0600)
}

// BackupDiskGeneration returns the VM's disk generation for a backup, first counting a VM
// Core never counted on this host (one recovered from shared storage, say) as generation 1, so
// this capture is a full and later ones can be incremental.
func (e *ManagedEngine) BackupDiskGeneration(ctx context.Context, vmID string) (uint64, error) {
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock(lock)
	generation, err := e.DiskGeneration(vmID)
	if err != nil || generation != 0 {
		return generation, err
	}
	return 1, e.bumpDiskGeneration(vmID)
}

type backupRunKey struct{}

// WithBackupRun marks the snapshot operations backup run runID drives.
func WithBackupRun(ctx context.Context, runID string) context.Context {
	return context.WithValue(ctx, backupRunKey{}, runID)
}

// countDiskChange bumps the disk generation of the VM whose disks c may change, before the
// change and under the operations lock.
func (e *ManagedEngine) countDiskChange(ctx context.Context, js []managedJournal, c protocol.Command) error {
	runID, _ := ctx.Value(backupRunKey{}).(string)
	if vmID := diskGenerationVM(js, c, runID); vmID != "" {
		return e.bumpDiskGeneration(vmID)
	}
	return nil
}

// diskGenerationVM names the VM whose disks c may change, or "" when it changes none. Backup
// runs track their own snapshot creates and merges separately from other disk changes.
func diskGenerationVM(js []managedJournal, c protocol.Command, runID string) string {
	switch c.Kind {
	case "vm-create", "vm-update", "vm-disk-attach", "vm-disk-detach", "vm-disk-migrate", "vm-delete", "snapshot-revert":
	case "snapshot-create":
		if backupSnapshotCreate(c) {
			return ""
		}
	case "snapshot-delete":
		if c.Snapshot != nil && runID != "" && c.OperationID == protocol.BackupSnapshotPruneID(runID, c.Snapshot.SnapshotID) &&
			slices.ContainsFunc(js, func(j managedJournal) bool {
				return j.Command.OperationID == c.Snapshot.SnapshotID && backupSnapshotCreate(j.Command)
			}) {
			return ""
		}
	default:
		return ""
	}
	id, _ := managedIdentity(c)
	return id
}

// Only Core sets a snapshot's backup origin.
func backupSnapshotCreate(c protocol.Command) bool {
	return c.Kind == "snapshot-create" && c.Snapshot != nil && c.Snapshot.Origin == protocol.SnapshotOriginBackup &&
		c.OperationID == protocol.BackupSnapshotID(c.Snapshot.OriginID)
}
