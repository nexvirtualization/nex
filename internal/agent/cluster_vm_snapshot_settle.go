// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// clusterVMSnapshotSettlement is the operator's outcome (protocol.SnapshotSettle*) for the
// interrupted snapshot delete SnapshotOperationID, recorded on the master by the request
// RequestID before the VM's move acts on it.
type clusterVMSnapshotSettlement struct {
	RequestID           string `json:"request_id"`
	SnapshotOperationID string `json:"snapshot_operation_id"`
	Outcome             string `json:"outcome"`
}

// clusterVMSnapshotSettlementState is "needed" while the VM's move is resolving a dead owner's
// snapshot delete that Core refuses until the operator settles it, the operator's recorded
// outcome once there is one, and "" when the move waits for nothing of the kind.
func clusterVMSnapshotSettlementState(s *Store, record clusterVMRecord) string {
	p, r := record.PendingMigration, record.PendingRecovery
	if p == nil || !p.Resolving || p.Resolved || !clusterVMOrphanSnapshot(record) || r.Kind != "snapshot-delete" {
		return ""
	}
	if outcome := clusterVMSnapshotSettled(record); outcome != "" {
		return outcome
	}
	clusterBackupAuthorityMu.Lock()
	intent, err := loadClusterVMSnapshotHistoryItem(s, record.PendingSnapshotIntent)
	clusterBackupAuthorityMu.Unlock()
	if err == nil && vmhost.OrphanDeleteNeedsSettlement(intent) {
		return "needed"
	}
	return ""
}

// clusterVMSnapshotSettled is the operator's recorded outcome for the snapshot operation the VM
// has reserved, "" without one.
func clusterVMSnapshotSettled(record clusterVMRecord) string {
	if settled, r := record.SnapshotSettlement, record.PendingRecovery; settled != nil && r != nil && settled.SnapshotOperationID == r.OperationID {
		return settled.Outcome
	}
	return ""
}

// SettleInterruptedSnapshotDelete records, on the cluster master, what the operator found an interrupted
// snapshot delete of the VM did, and returns the delete's operation ID. It is admitted only
// while the VM's move is resolving that delete and Core refuses to without the answer. The
// record replicates with the cluster authority before this returns, and the move's resolve step
// then finishes the delete by it. The same outcome again is the same answer; another one is a
// conflict.
func SettleInterruptedSnapshotDelete(ctx context.Context, s *Store, requestID string, req protocol.ClusterVMSnapshotSettleRequest) (string, error) {
	if requestID == "" || len(requestID) > 128 || req.Valid() != nil || !uuidLike(req.VMID) {
		return "", fmt.Errorf("%w: a snapshot settlement needs a request, a VM and the outcome pivoted or not_pivoted", ErrSnapshotInvalid)
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return "", ErrSnapshotUnavailable
	}
	if membership.MasterHostID != s.State.HostID {
		return "", fmt.Errorf("%w: settle the interrupted snapshot delete on the cluster master", ErrSnapshotConflict)
	}
	record, err := loadClusterVMMigration(s, req.VMID)
	if err != nil {
		return "", ErrSnapshotUnavailable
	}
	if record.VMID == "" || record.ClusterID != membership.ClusterID {
		return "", fmt.Errorf("%w: unknown VM", ErrSnapshotNotFound)
	}
	// The record is replicated before any answer, even a replay's: an earlier request may have
	// recorded it and lost the acknowledgement. Recorded, it is final, so a replication that
	// fails says so: the move acts on it once it replicates, and repeating the request confirms it.
	confirm := func(r clusterVMRecord) error {
		p := r.PendingMigration
		if p == nil {
			return nil
		}
		if err := confirmClusterVMMigrationReplica(ctx, s, r.VMID, p.OperationID); err != nil {
			return fmt.Errorf("the outcome %s is recorded on the cluster master and waits to replicate to every required cluster member before the move acts on it; repeat this request to confirm it: %w", r.SnapshotSettlement.Outcome, err)
		}
		return nil
	}
	if settled := record.SnapshotSettlement; settled != nil && settled.RequestID == requestID {
		if settled.Outcome != req.Outcome {
			return "", fmt.Errorf("%w: this request already recorded the outcome %s", ErrSnapshotConflict, settled.Outcome)
		}
		return settled.SnapshotOperationID, confirm(record)
	}
	switch state := clusterVMSnapshotSettlementState(s, record); state {
	case "":
		return "", fmt.Errorf("%w: the VM's move is not waiting for an interrupted snapshot delete to be settled", ErrSnapshotConflict)
	case "needed":
		clusterBackupAuthorityMu.Lock()
		intent, err := loadClusterVMSnapshotHistoryItem(s, record.PendingSnapshotIntent)
		clusterBackupAuthorityMu.Unlock()
		if err != nil {
			return "", ErrSnapshotUnavailable
		}
		if err := vmhost.OrphanDeleteSettlementRefusal(intent, req.Outcome); err != nil {
			return "", fmt.Errorf("%w: %v", ErrSnapshotConflict, err)
		}
	default:
		if state != req.Outcome {
			return "", fmt.Errorf("%w: this interrupted snapshot delete is already settled as %s", ErrSnapshotConflict, state)
		}
		return record.PendingRecovery.OperationID, confirm(record)
	}
	settled, err := func() (clusterVMRecord, error) {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		if err := requireClusterAuthorityWritable(s); err != nil {
			return clusterVMRecord{}, err
		}
		state, err := loadClusterVMs(s)
		if err != nil {
			return clusterVMRecord{}, ErrSnapshotUnavailable
		}
		current := state.VMs[req.VMID]
		p, was := current.PendingMigration, record.PendingMigration
		if p == nil || p.OperationID != was.OperationID || !p.Resolving || p.Resolved || !reflect.DeepEqual(current.PendingRecovery, record.PendingRecovery) ||
			current.PendingSnapshotIntent != record.PendingSnapshotIntent || !reflect.DeepEqual(current.SnapshotSettlement, record.SnapshotSettlement) {
			return clusterVMRecord{}, fmt.Errorf("%w: the VM's move changed meanwhile; check it and try again", ErrSnapshotConflict)
		}
		current.SnapshotSettlement = &clusterVMSnapshotSettlement{RequestID: requestID, SnapshotOperationID: current.PendingRecovery.OperationID, Outcome: req.Outcome}
		state.VMs[req.VMID] = current
		if err := saveClusterVMs(s, state); err != nil {
			return clusterVMRecord{}, errors.New("the snapshot settlement could not be recorded durably")
		}
		return current, nil
	}()
	if err != nil {
		return "", err
	}
	return settled.SnapshotSettlement.SnapshotOperationID, confirm(settled)
}

// ExecuteClusterSnapshotSettle runs the Controller's cluster-snapshot-settle command on the cluster
// master. Its answer is final: succeeded once the outcome is recorded on every member that must
// have it, failed with Core's own reason otherwise.
func ExecuteClusterSnapshotSettle(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if v == nil || v.Valid() != nil || v.Action != "snapshot-settle" {
		result.Error = "cluster snapshot settlement command carries no settlement"
		return result
	}
	if _, err := SettleInterruptedSnapshotDelete(ctx, s, v.RequestID, *v.SnapshotSettle); err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	result.Status = "succeeded"
	return result
}
