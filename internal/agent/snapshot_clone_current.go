// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A clone of the VM's current state is one Core operation. Core takes a temporary snapshot of the
// VM (its ID is the clone's SnapshotID, which the caller derived from the request), clones from it
// like any other point, and deletes it again once the copy has been read (removeClonePoint). Each
// step is journaled under a fixed ID, so a re-drive repeats the same step and never starts a
// second one.

// cloneStepDrive runs one snapshot step; init sets it because runSnapshotOperation calls this file.
// Tests replace it.
var cloneStepDrive func(context.Context, *Store, *vmhost.ManagedEngine, protocol.Command, uint64) (protocol.Result, error)

func init() { cloneStepDrive = runSnapshotOperation }

func cloneCurrent(cmd protocol.Command) bool {
	return cmd.Kind == "snapshot-clone" && cmd.Snapshot != nil && cmd.Snapshot.Clone != nil && cmd.Snapshot.Clone.FromCurrent
}

// cloneCleanupID is the operation ID of the delete that removes clone opID's temporary snapshot.
func cloneCleanupID(opID string) string {
	sum := sha256.Sum256([]byte("snapshot-clone-cleanup\x00" + opID))
	return "clone-" + hex.EncodeToString(sum[:14])
}

// prepareCloneFromCurrent takes the temporary snapshot. It returns nil when the clone may go on,
// and otherwise the result that ends this drive: nothing has been cloned then. A clone that is
// already registered needs no point any more, only its cleanup.
func prepareCloneFromCurrent(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, order uint64) *protocol.Result {
	if _, registered := journaledClone(engine, cmd.OperationID); registered {
		return nil
	}
	vm := cmd.VM
	if local, err := engine.VMDefinition(vm.ID); err == nil && local.HostID == store.State.HostID && local.ClusterID == store.State.ClusterID {
		vm = &local
	}
	point := protocol.Command{OperationID: cmd.Snapshot.SnapshotID, Kind: "snapshot-create", VM: vm, Snapshot: &protocol.VMSnapshotRequest{
		Description: "Taken automatically to clone " + vm.Name + "; removed when the clone finishes.",
	}}
	result, err := cloneStepDrive(ctx, store, engine, point, order+1)
	stop := func(status, reason string) *protocol.Result {
		return &protocol.Result{OperationID: cmd.OperationID, Status: status, Error: reason, ObservedAt: time.Now().UTC()}
	}
	switch {
	case err != nil:
		return stop("needs_attention", "the snapshot of the VM's current state is not confirmed yet, so nothing was cloned: "+err.Error())
	case result.Status == "failed":
		return stop("failed", "the snapshot of the VM's current state could not be taken, so nothing was cloned: "+result.Error)
	case result.Status != "succeeded":
		return stop("needs_attention", "the snapshot of the VM's current state is not confirmed yet, so nothing was cloned: "+result.Error)
	}
	return nil
}
