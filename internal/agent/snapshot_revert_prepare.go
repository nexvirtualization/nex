// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A revert that asks for it first shuts the VM down and keeps its current state as a snapshot, so a
// running guest needs no separate stop by the operator and no work is lost to a mis-click. Both
// steps are Core's: each has a fixed operation ID derived from the revert's, so a re-drive after a
// restart repeats the same journaled operation and never starts a second one. The revert's own
// journal exists only once these steps are done, which is how a re-drive knows to skip them.

// revertShutdownWait is how long a graceful shutdown may take before Core forces the VM off.
var revertShutdownWait = 2 * time.Minute

// revertPowerWait is how often the VM's state is observed while waiting for it to shut off.
var revertPowerWait = time.Second

// revertSafetyDrive runs the safety snapshot; init sets it because runSnapshotOperation calls this
// file. revertVMState and revertPower are the native observation and power request. Tests replace all three.
var revertSafetyDrive func(context.Context, *Store, *vmhost.ManagedEngine, protocol.Command, uint64) (protocol.Result, error)

func init() { revertSafetyDrive = runSnapshotOperation }

var (
	revertVMState = vmhost.ManagedVMState
	revertPower   = func(ctx context.Context, s *Store, opID, vmID, action string) error {
		return localClusterUpdateGuests{s}.power(ctx, opID, vmID, action)
	}
)

// revertStepID is the operation ID of one step of the revert opID.
func revertStepID(opID, step string) string {
	sum := sha256.Sum256([]byte("snapshot-revert-" + step + "\x00" + opID))
	return "rev-" + hex.EncodeToString(sum[:14])
}

// prepareSnapshotRevert runs the steps before a revert and sets revertOrder to the order for
// the revert itself. A non-nil result ends this drive before anything is reverted.
func prepareSnapshotRevert(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, revertOrder *uint64) *protocol.Result {
	safetyOrder := *revertOrder
	if cmd.Snapshot.SafetySnapshot {
		*revertOrder = safetyOrder + 1
	}
	if _, begun := engine.JournaledCommand(cmd.OperationID); begun {
		return nil
	}
	stop := func(status, reason string) *protocol.Result {
		return &protocol.Result{OperationID: cmd.OperationID, Status: status, Error: reason, ObservedAt: time.Now().UTC()}
	}
	state, err := revertVMState(ctx, cmd.VM.ID)
	if errors.Is(err, vmhost.ErrVMForceStopOnly) {
		return stop("failed", "Force stop "+cmd.VM.Name+" before reverting it.")
	}
	if err != nil && !cmd.Snapshot.StopFirst && !cmd.Snapshot.SafetySnapshot {
		return nil // nothing to do first: the revert's own checks refuse a VM that is not shut off
	}
	if err != nil {
		return stop("needs_attention", "the VM's power state could not be read, so nothing was changed: "+err.Error())
	}
	if state != "shut off" {
		if !cmd.Snapshot.StopFirst {
			return stop("failed", "Stop "+cmd.VM.Name+" before reverting it, or choose Stop first.")
		}
		if err := shutDownForRevert(ctx, store, cmd); err != nil {
			status := "failed"
			if ctx.Err() != nil {
				status = "needs_attention" // Core is stopping; the re-drive shuts the VM down
			}
			return stop(status, "the VM could not be shut down, so nothing was reverted: "+err.Error())
		}
	}
	if !cmd.Snapshot.SafetySnapshot {
		return nil
	}
	id := revertStepID(cmd.OperationID, "safety")
	safety := protocol.Command{OperationID: id, Kind: "snapshot-create", VM: cmd.VM, Snapshot: &protocol.VMSnapshotRequest{
		Description: "Kept automatically before reverting to " + cmd.Snapshot.Target.Name + ".",
	}}
	result, err := revertSafetyDrive(ctx, store, engine, safety, safetyOrder)
	switch {
	case err != nil:
		return stop("needs_attention", "the safety snapshot is not confirmed yet, so nothing was reverted: "+err.Error())
	case result.Status == "failed":
		return stop("failed", "the VM was shut down, but the snapshot of its current state could not be taken, so nothing was reverted: "+result.Error)
	case result.Status != "succeeded":
		return stop("needs_attention", "the safety snapshot is not confirmed yet, so nothing was reverted: "+result.Error)
	}
	return nil
}

// shutDownForRevert asks the guest to shut down and forces it off when it has not within
// revertShutdownWait. Both requests are journaled under fixed IDs, so a re-drive repeats them.
func shutDownForRevert(ctx context.Context, store *Store, cmd protocol.Command) error {
	vmID := cmd.VM.ID
	if err := revertPower(ctx, store, revertStepID(cmd.OperationID, "shutdown"), vmID, "shutdown"); err != nil {
		return err
	}
	deadline := time.Now().Add(revertShutdownWait)
	for {
		state, err := revertVMState(ctx, vmID)
		if err != nil {
			return err
		}
		if state == "shut off" {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(revertPowerWait):
		}
	}
	return revertPower(ctx, store, revertStepID(cmd.OperationID, "force"), vmID, "force-stop")
}
