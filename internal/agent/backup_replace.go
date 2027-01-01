// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// listReplaceSnapshots lists, on the VM's host and without the master, the VM's snapshots a
// replace deletes; tests replace it.
var listReplaceSnapshots = hostVMSnapshotCatalog

// admitRestoreReplace admits a replace of vmID on this host the way an edit of the VM is admitted
// (localClusterVMAdmitted), from the records ReserveClusterBackupRun read under its lock, so a
// move this host acknowledges either refuses the replace or finds its run: this host's records
// name it as the VM's host, with no move, update or recovery pending, and the VM is defined here.
// The master records a local VM from this host's report however many revisions it moved, but any
// other VM one change at a time, from the definition before it: a further replace waits until the
// master has recorded the last change.
func admitRestoreReplace(s *Store, records map[string]clusterVMRecord, conflicts []string, available bool, vmID string) error {
	admitted, err := localClusterVMAdmitted(s, records, conflicts, available, vmID, "vm-update")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBackupConflict, err)
	}
	if !admitted {
		return ErrBackupUnavailable
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	vm, err := engine.VMDefinition(vmID)
	if err != nil {
		return fmt.Errorf("%w: VM %s is not on this host; replace it from its own host", ErrBackupConflict, vmID)
	}
	if record, found := records[vmID]; found && record.Spec.Revision != vm.Revision {
		storage, _ := engine.AppliedStorage()
		networks, err := engine.AppliedNetworks()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBackupConflict, err)
		}
		local, refused, err := localClusterVMSnapshotRecords(context.Background(), s, &protocol.ManagedState{VMs: []protocol.VMCreateSpec{vm}, Storage: storage, Networks: networks}, vmID)
		if err == nil {
			err = refused[vmID]
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBackupConflict, err)
		}
		if local[vmID] == nil {
			return backupBusy("Wait for the cluster master to record the previous change to this VM.")
		}
	}
	return nil
}

// executeRestoreReplace replaces a VM from a backup on the VM's own host.
func executeRestoreReplace(ctx context.Context, store *Store, cmd protocol.Command, observed time.Time) (protocol.Result, error) {
	if cmd.RestoreReplace == nil || cmd.RestoreReplace.Valid() != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "invalid restore-replace command", ObservedAt: observed}, nil
	}
	if err := ensureBackupRunReserved(store, cmd); err != nil {
		return unreservedBackupResult(store, cmd, observed, err), nil
	}
	run, err := loadClusterBackupRun(store, cmd.OperationID)
	if err != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: err.Error(), ObservedAt: observed}, nil
	}
	return driveRestoreReplace(ctx, store, cmd, run), nil
}

// reconcileRestoreReplaceAttention drives an unfinished restore replace again from where it stopped.
func reconcileRestoreReplaceAttention(ctx context.Context, dir string, identity State, cmd protocol.Command) (protocol.Result, error) {
	observed := time.Now().UTC()
	if cmd.Kind != protocol.BackupKindRestoreReplace || cmd.RestoreReplace == nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: "This restore check request is not valid.", ObservedAt: observed}, nil
	}
	store := &Store{dir: dir, State: identity}
	run, err := loadClusterBackupRun(store, cmd.OperationID)
	intent, intentErr := backupIntentSHA256(cmd)
	if err != nil || intentErr != nil || run.Kind != cmd.Kind || run.IntentSHA256 != intent || run.Status != "pending" && run.Status != "needs_attention" {
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: "There is no unfinished restore to continue.", ObservedAt: observed}, nil
	}
	return driveRestoreReplace(ctx, store, cmd, run), nil
}

func restoreReplaceTarget(ctx context.Context, engine *vmhost.ManagedEngine, id string) (protocol.VMCreateSpec, error) {
	vm, err := engine.VMDefinition(id)
	exists := err == nil && vm.ID == id
	state := ""
	if exists {
		if state, err = vmhost.ManagedVMState(ctx, id); err != nil {
			return vm, errors.New("the VM's state cannot be read on this host")
		}
	}
	if reason := protocol.PreflightRestoreReplaceReason(state, exists); reason != "" {
		return vm, errors.New(reason)
	}
	// A checkpoint Core cannot prove its own would block the definition step.
	return vm, engine.CheckStoppedVMCheckpoints(ctx, id)
}

func prepareRestoreReplace(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, current, captured protocol.VMCreateSpec, manifest protocol.BackupManifest, req protocol.RestoreReplaceRequest) (protocol.VMCreateSpec, []protocol.RestoreAdapter, []protocol.BackupAdvisory, error) {
	next, err := vmhost.BuildRestoreReplaceSpec(current, captured, req)
	if err != nil {
		return next, nil, nil, err
	}
	nics, adapters, notes, err := restoreNetworks(ctx, store, engine, captured, manifest.References, req.NetworkMap, current.NICs...)
	next.NICs = nics
	return next, adapters, notes, err
}

// The stopped VM keeps its identity. Only the restored adapters can take
// addresses other hosts may have assigned since the backup was made.
func admitReplacement(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, run *protocol.BackupRun, next protocol.VMCreateSpec) (protocol.VMCreateSpec, error) {
	restoreAdmissionMu.Lock()
	defer restoreAdmissionMu.Unlock()
	admitted, err := planRestoredVM(ctx, store, engine, run.OperationID, next, next.ID)
	if err != nil {
		return protocol.VMCreateSpec{}, err
	}
	run.Advisories = append(run.Advisories, restorePlanAdvisories(next, admitted)...)
	run.AdmittedSpec, err = json.Marshal(admitted)
	if err != nil {
		return protocol.VMCreateSpec{}, err
	}
	return admitted, noteRestoreStage(store, run, restoreStaging)
}

func confirmVMRestore(ctx context.Context, store *Store, run *protocol.BackupRun, spec *protocol.VMCreateSpec) error {
	taken, err := agreeRestoreClaim(ctx, store, *spec, run.OperationID)
	if err != nil {
		return err
	}
	return saveConfirmedRestore(store, run, spec, taken, nil)
}

func confirmReplacement(ctx context.Context, store *Store, run *protocol.BackupRun, spec *protocol.VMCreateSpec, current protocol.VMCreateSpec) error {
	kept := make(map[string]bool, len(current.NICs))
	for i, nic := range current.NICs {
		kept[strings.ToLower(protocol.NICMAC(current.ID, i, nic))] = true
	}
	claim := protocol.RestoreClaim{OperationID: run.OperationID}
	for i, nic := range spec.NICs {
		if mac := strings.ToLower(protocol.NICMAC(spec.ID, i, nic)); !kept[mac] {
			claim.MACs = append(claim.MACs, mac)
		}
	}
	if len(claim.MACs) == 0 {
		return noteRestoreStage(store, run, restoreWriting)
	}
	// The stopped VM holds its ID, name and current addresses. Use a temporary
	// identity to reserve only new addresses with the existing peer contract.
	for i := range 16 {
		claim.VMID = restoreCopyID(fmt.Sprintf("replacement\x00%s\x00%d", run.OperationID, i))
		claim.Name = "Replacement " + claim.VMID
		taken, err := askRestorePeers(ctx, store, claim)
		if err == nil {
			return saveConfirmedRestore(store, run, spec, taken, kept)
		}
		// A peer refusal names a collision with the temporary identity. Reuse
		// the operation ID so a new claim replaces the previously accepted one.
		if !errors.As(err, new(clusterVMPlacementRefusal)) {
			return err
		}
	}
	withdrawRestoreClaim(ctx, store, *spec, run.OperationID)
	return clusterVMPlacementRefusal("Core could not reserve the restored MAC addresses. Start a new restore.")
}

func saveConfirmedRestore(store *Store, run *protocol.BackupRun, spec *protocol.VMCreateSpec, taken, kept map[string]bool) error {
	return confirmRestoreMACs(store, run.OperationID, spec, taken, kept, func(next protocol.VMCreateSpec) error {
		confirmed := *run
		var err error
		confirmed.AdmittedSpec, err = json.Marshal(next)
		if err != nil {
			return err
		}
		confirmed.Advisories = append(confirmed.Advisories, restorePlanAdvisories(*spec, next)...)
		if err := noteRestoreStage(store, &confirmed, restoreWriting); err != nil {
			return err
		}
		*run = confirmed
		return nil
	})
}

// driveRestoreReplace replaces a stopped VM on this host from the stage its run reached: it
// binds the point, writes the backup as outputs named after the operation, deletes the VM's
// snapshots, then defines the VM on the new outputs with its originals set aside as a retained
// set (vmhost RestoreDefine). The definition is journaled as an update of the VM, which the
// master settles from this host's inventory (settleClusterVMInventoryDefinition). Until the
// definition step begins the VM itself is unchanged except for its deleted snapshots.
func driveRestoreReplace(ctx context.Context, store *Store, cmd protocol.Command, run protocol.BackupRun) protocol.Result {
	ctx = vmhost.WithRestorePlacement(ctx)
	req := *cmd.RestoreReplace
	engine := vmhost.NewManaged(filepath.Join(store.dir, vmhost.JournalDir))
	out, defined, err := restoredOutputs(engine, cmd.OperationID)
	if err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	var current protocol.VMCreateSpec
	if !defined {
		var spec protocol.VMCreateSpec
		if run.AdmittedSpec != nil && json.Unmarshal(run.AdmittedSpec, &spec) != nil {
			return settleRestoreRun(store, run, "needs_attention", "the restore's saved VM settings cannot be read")
		}
		// Once the outputs are written whole a refusal waits for attention; before that it removes
		// what this restore wrote.
		written := restoreWritten(run)
		fail := func(message string) protocol.Result {
			if written || restoreInterrupted(ctx, cmd.OperationID) {
				return settleRestoreRun(store, run, "needs_attention", message)
			}
			if spec.ID != "" {
				if err := engine.RestoreDiscard(ctx, cmd.OperationID, spec); err != nil {
					return settleRestoreRun(store, run, "needs_attention", message+"; the restore's own files are not removed yet: "+err.Error())
				}
			}
			return settleRestoreRun(store, run, "failed", message)
		}
		if run.PointPath == "" {
			if err := bindRestorePoint(ctx, store, cmd, &run); err != nil {
				return fail(err.Error())
			}
		}
		current, err = restoreReplaceTarget(ctx, engine, req.OriginalVMID)
		if err != nil {
			return fail(err.Error())
		}
		backend, manifest, captured, err := restorePoint(ctx, store, req.RepositoryID, run)
		if err != nil {
			return fail(err.Error())
		}
		if run.AdmittedSpec == nil {
			next, _, notes, err := prepareRestoreReplace(ctx, store, engine, current, captured, manifest, req)
			if err != nil {
				return fail(err.Error())
			}
			_, settings, err := restoreRecordedSettings(ctx, store, engine, manifest, captured, &next)
			if err != nil {
				return fail(err.Error())
			}
			snapshots, err := listReplaceSnapshots(ctx, store, current.ID)
			if err != nil {
				return fail("the VM's snapshots cannot be listed: " + err.Error())
			}
			deleted := replaceSnapshotIDs(snapshots)
			if !slices.Equal(slices.Sorted(slices.Values(deleted)), slices.Sorted(slices.Values(req.SnapshotIDs))) {
				return fail("the VM's snapshots changed since the replace was confirmed; review them and confirm again")
			}
			run.DeletedSnapshots, run.Advisories = deleted, append(notes, settings...)
			queueRestorePolicies(&run, manifest.References, req.PolicyGrants)
			spec, err = admitReplacement(ctx, store, engine, &run, next)
			if errors.As(err, new(clusterVMPlacementRefusal)) {
				return fail(err.Error())
			}
			if err != nil {
				return settleRestoreRun(store, run, "needs_attention", err.Error())
			}
		}
		if written {
			if out, err = restorePlan(engine, cmd.OperationID, spec); err != nil {
				return settleRestoreRun(store, run, "needs_attention", err.Error())
			}
		} else {
			src, err := stageRestorePoint(ctx, backend, run.PointPath, restoreStagingDir(store, run.OperationID), manifest)
			if err != nil {
				return fail(restorePointError(run.PointPath, err).Error())
			}
			if !restoreConfirmed(run) {
				if err := confirmReplacement(ctx, store, &run, &spec, current); err != nil {
					if errors.As(err, new(clusterVMPlacementRefusal)) {
						return fail(err.Error())
					}
					return settleRestoreRun(store, run, "needs_attention", err.Error())
				}
			}
			if out, err = restoreWrite(engine, ctx, cmd.OperationID, spec, src); err != nil {
				return fail(err.Error())
			}
			if err := noteRestoreStage(store, &run, restoreDefining); err != nil {
				return settleRestoreRun(store, run, "needs_attention", err.Error())
			}
		}
		if ctx, err = restoreDefinitionContext(ctx, store, engine, &run, &out, current.NICs); err != nil {
			return settleRestoreRun(store, run, "needs_attention", err.Error())
		}
	} else {
		if ctx, err = privateNetworkExecutionContext(ctx, store, out.Spec); err != nil {
			return settleRestoreRun(store, run, "needs_attention", err.Error())
		}
	}
	if err := suppressRestoreAutostart(store, out.Spec); err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	if !defined && len(run.DeletedSnapshots) != 0 {
		if err := deleteReplaceSnapshots(ctx, store, engine, cmd, current, run.DeletedSnapshots); err != nil {
			return settleRestoreRun(store, run, "needs_attention", err.Error())
		}
		if ctx, err = recheckRestoreNetworks(ctx, store, engine, &run, &out.Spec, current.NICs); err != nil {
			return settleRestoreRun(store, run, "needs_attention", err.Error())
		}
	}
	if err := restoreDefine(engine, ctx, cmd.OperationID, out, true); err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	if err := noteRestoreStage(store, &run, restoreCommitting); err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	// The master records the new definition and lists the VM's snapshots from this host's
	// inventory: send it before the replace reports success.
	publishReplacedVM(ctx, store)
	return settleRestoreRun(store, run, "succeeded", "")
}

// publishReplacedVM sends this host's VM inventory to the master; a failure, such as a master
// that is down, is left to the next publication. Tests replace it.
var publishReplacedVM = func(ctx context.Context, s *Store) {
	publish, cancel := context.WithTimeout(ctx, clusterPeerClientTimeout)
	defer cancel()
	if err := publishClusterVMInventory(publish, s, false, ""); err != nil {
		log.Printf("the VM inventory was not sent after a restore replace: %v", err)
	}
}

// replaceSnapshotIDs is the order a restore replace deletes the VM's snapshots in: oldest first.
func replaceSnapshotIDs(snapshots []protocol.ClusterVMSnapshot) []string {
	snapshots = slices.Clone(snapshots)
	slices.SortFunc(snapshots, func(a, b protocol.ClusterVMSnapshot) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	ids := make([]string, len(snapshots))
	for i, snapshot := range snapshots {
		ids[i] = snapshot.ID
	}
	return ids
}

// deleteReplaceSnapshots deletes, through the snapshot delete path, the snapshots a restore
// replace listed when it started, each with an owner order its admission kept for it. A snapshot
// already gone counts as deleted.
func deleteReplaceSnapshots(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, vm protocol.VMCreateSpec, ids []string) error {
	entry, admitted := store.State.Journal[cmd.OperationID]
	if !admitted || entry.Order == 0 || uint64(len(ids)) > entry.OrderSpan {
		return errors.New("delete the VM's snapshots, then replace it again")
	}
	for i, id := range ids {
		remove := protocol.Command{OperationID: protocol.BackupSnapshotPruneID(cmd.OperationID, id), Kind: "snapshot-delete", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{SnapshotID: id}}
		result, err := backupSnapshotDrive(ctx, store, engine, remove, entry.Order+1+uint64(i))
		switch {
		case err != nil:
			return err
		case result.Status == "succeeded", result.Status == "failed" && result.Error == ErrSnapshotTargetNotFound.Error():
		default:
			return errors.New("snapshot " + id + " is not deleted yet: " + result.Error)
		}
	}
	return nil
}
