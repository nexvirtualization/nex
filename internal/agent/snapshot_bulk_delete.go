// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A bulk snapshot delete is one durable Core operation. Core deletes each named snapshot point in
// order under a deterministic sub-operation ID and reserved owner order, so a re-drive after a
// host restart or Controller outage skips points already gone and finishes the rest without ever
// starting a duplicate delete.

// bulkDeleteStepDrive runs one single-target snapshot-delete step; init sets it because
// runSnapshotOperation calls this file. Tests replace it.
var bulkDeleteStepDrive func(context.Context, *Store, *vmhost.ManagedEngine, protocol.Command, uint64) (protocol.Result, error)

func init() { bulkDeleteStepDrive = runSnapshotOperation }

func isBulkSnapshotDelete(cmd protocol.Command) bool {
	return cmd.Kind == "snapshot-delete" && cmd.Snapshot != nil && cmd.Snapshot.SnapshotID == "" && len(cmd.Snapshot.SnapshotIDs) > 0
}

// bulkSnapshotDeleteID is the deterministic sub-operation ID for deleting snapID as part of bulk
// delete opID.
func bulkSnapshotDeleteID(opID, snapID string) string {
	sum := sha256.Sum256([]byte("snapshot-bulk-delete\x00" + opID + "\x00" + snapID))
	return "sdel-" + hex.EncodeToString(sum[:14])
}

// runBulkSnapshotDelete sequentially drives one snapshot-delete per snapshot ID in cmd.Snapshot.SnapshotIDs.
// Already-deleted snapshots (ErrSnapshotTargetNotFound) are treated as complete so Core re-drive
// is idempotent across restarts and outages.
func runBulkSnapshotDelete(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
	if cmd.Snapshot == nil || cmd.Snapshot.ValidBulkDelete() != nil || slices.Contains(cmd.Snapshot.SnapshotIDs, cmd.OperationID) {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "invalid bulk snapshot delete request", ObservedAt: time.Now().UTC()}, nil
	}
	ids := cmd.Snapshot.SnapshotIDs
	deleted := 0
	for i, snapID := range ids {
		subCmd := protocol.Command{
			OperationID: bulkSnapshotDeleteID(cmd.OperationID, snapID),
			Kind:        "snapshot-delete",
			VM:          cmd.VM,
			Snapshot:    &protocol.VMSnapshotRequest{SnapshotID: snapID},
		}
		res, err := bulkDeleteStepDrive(ctx, store, engine, subCmd, order+uint64(i+1))
		switch {
		case err == nil && res.Status == "succeeded",
			err == nil && res.Status == "failed" && res.Error == ErrSnapshotTargetNotFound.Error():
			deleted++
		case err != nil || res.Status != "failed":
			reason := res.Error
			if err != nil {
				reason = err.Error()
			}
			if reason == "" {
				reason = "snapshot delete is not confirmed yet"
			}
			// runSnapshotOperation already waits for snapshotRedriveDelay when returning needs_attention with err == nil.
			if err != nil || res.Status != "needs_attention" {
				awaitSnapshotRedrive(ctx)
			}
			return protocol.Result{
				OperationID: cmd.OperationID,
				Status:      "needs_attention",
				Error:       fmt.Sprintf("deleted %d of %d snapshots; snapshot %s needs attention: %s", deleted, len(ids), snapID, reason),
				ObservedAt:  time.Now().UTC(),
			}, nil
		default:
			return protocol.Result{
				OperationID: cmd.OperationID,
				Status:      "failed",
				Error:       fmt.Sprintf("deleted %d of %d snapshots; snapshot %s failed: %s", deleted, len(ids), snapID, res.Error),
				ObservedAt:  time.Now().UTC(),
			}, nil
		}
	}
	return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}, nil
}
