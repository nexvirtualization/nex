// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// A VM restore is one run with four stages: staging copies the point into
// backup-restore/<op>/, writing creates the outputs named after the operation, defining saves and
// registers the VM's definition, and committing waits for the cluster's recovery record of a VM on
// shared storage. Every stage is safe to repeat, so a retry or a re-drive of the same operation
// resumes where it stopped.
const (
	restoreStaging    = "staging"
	restoreWriting    = "writing"
	restoreDefining   = "defining"
	restoreCommitting = "committing"
)

// The restore steps on the host's engine; tests replace them.
var (
	restoreSettings      = (*vmhost.ManagedEngine).RestoreSettings
	restoreWrite         = (*vmhost.ManagedEngine).RestoreWrite
	restoreDefine        = (*vmhost.ManagedEngine).RestoreDefine
	restorePlan          = (*vmhost.ManagedEngine).RestorePlan
	restoredOutputs      = (*vmhost.ManagedEngine).RestoredOutputs
	restoreDiscardUnused = (*vmhost.ManagedEngine).RestoreDiscardUnused
)

// restoreAdmissionMu holds one restore's admission or confirmation on this host until its run keeps
// the result, or one answer to another host's restore claim.
var restoreAdmissionMu sync.Mutex

// noteRestoreStage records the stage a pending restore run reached.
func noteRestoreStage(store *Store, run *protocol.BackupRun, stage string) error {
	run.Stage, run.Status, run.Error = stage, "pending", ""
	return SettleClusterBackupRun(store, *run, nil)
}

// settleRestoreRun records a restore run's outcome and returns it as the command's result. A
// settled run's staging copy is no longer needed.
func settleRestoreRun(store *Store, run protocol.BackupRun, status, message string) protocol.Result {
	run.Status, run.Error = status, message
	result := protocol.Result{OperationID: run.OperationID, Status: status, Error: message, ObservedAt: time.Now().UTC()}
	if err := SettleClusterBackupRun(store, run, nil); err != nil {
		result.Status, result.Error = "needs_attention", err.Error()
		return result
	}
	if status != "needs_attention" {
		removeRestoreStaging(store, run.OperationID)
		forgetRestoreClaim(store, run.OperationID)
	}
	return result
}

// restorePoint reads the point a restore run was bound to at admission: its manifest, checked
// against the bound digest, and the VM settings it captured, checked against today's rules.
func restorePoint(ctx context.Context, store *Store, repositoryID string, run protocol.BackupRun) (backupRepositoryStorage, protocol.BackupManifest, protocol.VMCreateSpec, error) {
	repo, err := GetClusterBackupRepository(store, repositoryID)
	if err != nil {
		return nil, protocol.BackupManifest{}, protocol.VMCreateSpec{}, err
	}
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		return nil, protocol.BackupManifest{}, protocol.VMCreateSpec{}, err
	}
	manifest, captured, err := readRestorePoint(ctx, backend, run)
	return backend, manifest, captured, err
}

func readRestorePoint(ctx context.Context, backend backupRepositoryStorage, run protocol.BackupRun) (protocol.BackupManifest, protocol.VMCreateSpec, error) {
	manifest, _, err := readBoundBackupManifest(ctx, backend, run.PointPath, run.ManifestSHA256)
	if err != nil {
		return manifest, protocol.VMCreateSpec{}, restorePointError(run.PointPath, err)
	}
	captured, err := admitRestoreSpec(manifest)
	return manifest, captured, err
}

func executeRestoreAsNew(ctx context.Context, store *Store, cmd protocol.Command, observed time.Time) (protocol.Result, error) {
	if cmd.Restore == nil || cmd.Restore.Valid() != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "invalid restore-as-new command", ObservedAt: observed}, nil
	}
	if err := ensureBackupRunReserved(store, cmd); err != nil {
		return unreservedBackupResult(store, cmd, observed, err), nil
	}
	run, err := loadClusterBackupRun(store, cmd.OperationID)
	if err != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: err.Error(), ObservedAt: observed}, nil
	}
	return driveRestoreAsNew(ctx, store, cmd, run), nil
}

// reconcileRestoreAsNewAttention drives an unfinished restore as new again from where it stopped.
func reconcileRestoreAsNewAttention(ctx context.Context, dir string, identity State, cmd protocol.Command) (protocol.Result, error) {
	ctx, untrack := withBackupProgress(ctx, cmd.OperationID)
	defer untrack()
	store := &Store{dir: dir, State: identity}
	run, err := loadClusterBackupRun(store, cmd.OperationID)
	intent, intentErr := backupIntentSHA256(cmd)
	if err != nil || intentErr != nil || cmd.Restore == nil || run.Kind != cmd.Kind || run.IntentSHA256 != intent ||
		run.Status != "pending" && run.Status != "needs_attention" {
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: "There is no unfinished restore to continue.", ObservedAt: time.Now().UTC()}, nil
	}
	return driveRestoreAsNew(ctx, store, cmd, run), nil
}

// restoreInterrupted reports a drive cut short because Core is stopping, which never refused the
// restore: the next drive continues it. A run cancelled for stalling still fails.
func restoreInterrupted(ctx context.Context, operationID string) bool {
	_, stalled := backupStalledRuns.Load(operationID)
	return ctx.Err() != nil && !stalled
}

// restoreWritten reports a run whose outputs were written whole: its stage moved past writing.
func restoreWritten(run protocol.BackupRun) bool {
	return run.Stage == restoreDefining || run.Stage == restoreCommitting
}

// restoreConfirmed reports a restore as new whose claim the other hosts agreed: it reached writing.
// It keeps its VM and never asks again.
func restoreConfirmed(run protocol.BackupRun) bool {
	return run.Stage == restoreWriting || restoreWritten(run)
}

// The caller holds restoreAdmissionMu through saving the run.
func reserveRestoreIdentity(ctx context.Context, s *Store, run *protocol.BackupRun, point protocol.BackupRecoveryPoint, heldVMID string, controllerIDChecked bool) error {
	state, err := restoreHolders(ctx, s, protocol.VMCreateSpec{}, run.OperationID)
	if err != nil {
		return err
	}
	id := run.NewVMID
	if protocol.ValidAppID(point.SourceVMID) && (!controllerIDChecked || !protocol.ValidAppID(id)) {
		id = point.SourceVMID
	}
	held := func(candidate string) bool {
		_, local := state.VMs[candidate]
		return local || heldVMID != "" && heldVMID == candidate
	}
	if held(id) {
		id = restoreCopyID(run.OperationID)
	}
	if held(id) {
		return ErrBackupConflict
	}
	run.ForeignSource, run.SourceVMID, run.NewVMID = point.ClusterID != "" && !point.Own, point.SourceVMID, id
	run.PointPath, run.ManifestSHA256 = point.Path, point.ManifestSHA256
	return nil
}

// bindRestorePoint binds a restore run to the point it names, from this host's listing of the
// repository; a point not listed here yet lists the repository first, adopting the replica's
// registration on a member that has not used it. The run then restores that point, checked
// against its manifest digest, whatever happens in the repository later.
func bindRestorePoint(ctx context.Context, s *Store, cmd protocol.Command, run *protocol.BackupRun) error {
	point, err := listedRestorePoint(s, run.RepositoryID, run.RecoveryPointID)
	if errors.Is(err, errBackupNotListed) {
		if _, _, err = answeringBackupRepository(ctx, s, run.RepositoryID); err == nil {
			_, err = s.refreshBackupListing(ctx, run.RepositoryID)
		}
		if err == nil {
			point, err = listedRestorePoint(s, run.RepositoryID, run.RecoveryPointID)
		}
	}
	if err != nil {
		return err
	}
	if cmd.RestoreReplace != nil && point.SourceVMID != cmd.RestoreReplace.OriginalVMID {
		return ErrBackupConflict
	}
	if run.Kind == protocol.BackupKindRestoreNew {
		restoreAdmissionMu.Lock()
		defer restoreAdmissionMu.Unlock()
		if err := reserveRestoreIdentity(ctx, s, run, point, cmd.Restore.HeldVMID, cmd.Restore.ControllerIDChecked); err != nil {
			return err
		}
	} else {
		run.ForeignSource = !point.Own
		run.PointPath, run.ManifestSHA256 = point.Path, point.ManifestSHA256
	}
	return noteRestoreStage(s, run, run.Stage)
}

// Restore leaves the guest stopped for this boot, even when it keeps the backup's autostart setting.
func suppressRestoreAutostart(s *Store, spec protocol.VMCreateSpec) error {
	if !spec.Autostart {
		return nil
	}
	if _, err := ClaimClusterVMAutostartAttempt(s.dir, spec.ID); err != nil {
		return fmt.Errorf("cannot keep the restored VM stopped for this boot: %w", err)
	}
	return nil
}

// restoreAsNewSpec resolves networks before taking the admission lock. Under that lock
// the caller selects the identity and records the final placement before releasing it.
func restoreAsNewSpec(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, captured protocol.VMCreateSpec, refs *protocol.BackupReferences, req protocol.RestoreAsNewRequest) (protocol.VMCreateSpec, []protocol.RestoreAdapter, []protocol.BackupAdvisory, error) {
	raw, err := vmhost.BuildRestoreAsNewSpec(captured, req, s.State.ClusterID, s.State.HostID)
	if err != nil {
		return raw, nil, nil, err
	}
	nics, adapters, notes, err := restoreNetworks(ctx, s, engine, captured, refs, req.NetworkMap)
	raw.NICs = nics
	return raw, adapters, notes, err
}

func planRestoredVM(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, operationID string, spec protocol.VMCreateSpec, sourceID string, peerNames ...string) (protocol.VMCreateSpec, error) {
	admitted, err := admitRestoredVM(ctx, s, spec, operationID, sourceID, peerNames...)
	if err != nil {
		return admitted, err
	}
	plan, err := restorePlan(engine, operationID, admitted)
	if err != nil {
		return admitted, clusterVMPlacementRefusal(err.Error())
	}
	return plan.Spec, nil
}

// Only the original VM in the writing cluster may automatically start or
// reclaim hardware. Its identity can still be lost at admission or to a peer.
func restoreRecordedSettings(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, manifest protocol.BackupManifest, captured protocol.VMCreateSpec, spec *protocol.VMCreateSpec) (string, []protocol.BackupAdvisory, error) {
	storage, notes := restoreResources(ctx, s, engine, manifest, captured, spec)
	original := spec.ID == captured.ID && manifest.ClusterID == s.State.ClusterID
	spec.Autostart = original && captured.Autostart
	if captured.Autostart && !original {
		notes = append(notes, protocol.BackupAdvisory{Code: "autostart_off", Subject: "Autostart", Recorded: "On", Message: "Autostart is off. Turn it on only after confirming the original VM is no longer running."})
	}
	if original && manifest.References != nil {
		spec.Devices = captured.Devices
		spec.USBDevices = captured.USBDevices
	} else {
		omitted := func(name string) {
			notes = append(notes, protocol.BackupAdvisory{Code: "device_missing", Subject: "Device", Recorded: name, Message: "The device was left out. Check that it is free before attaching it."})
		}
		for _, d := range captured.Devices {
			omitted(cmp.Or(d.Name, d.Address))
		}
		for _, d := range captured.USBDevices {
			omitted(cmp.Or(d.Name, d.ID))
		}
	}
	settings, err := restoreSettings(engine, ctx, spec)
	return storage, append(notes, settings...), err
}

// driveRestoreAsNew runs a restore as new from the stage its run reached, on the host it restores
// to. Before its definition step, a definite refusal removes the restore's outputs and the run
// fails; from the definition step on, the run needs attention and the next drive continues it,
// unless the written disks can never match the definition: then the defined VM is removed too.
func driveRestoreAsNew(ctx context.Context, store *Store, cmd protocol.Command, run protocol.BackupRun) protocol.Result {
	ctx = vmhost.WithRestorePlacement(ctx)
	// The cluster may already keep this restore's own VM on another host, moved there with its
	// folder before the run settled: the restore is done, and defining or discarding it again here
	// would act on that VM's files.
	var restored protocol.VMCreateSpec
	if run.AdmittedSpec != nil && json.Unmarshal(run.AdmittedSpec, &restored) == nil {
		records, _, available, err := localClusterVMRecords(store)
		if kept, ok := records[restored.ID]; err == nil && available && ok && kept.HostID != store.State.HostID &&
			restored.Folder != "" && kept.Spec.Folder == restored.Folder {
			return settleRestoreRun(store, run, "succeeded", "")
		}
	}
	engine := vmhost.NewManaged(filepath.Join(store.dir, vmhost.JournalDir))
	out, defined, err := restoredOutputs(engine, cmd.OperationID)
	if err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	var placed *protocol.VMCreateSpec
	fail := func(message string) protocol.Result {
		if restoreInterrupted(ctx, cmd.OperationID) {
			return settleRestoreRun(store, run, "needs_attention", message)
		}
		if placed != nil {
			// Nothing is registered: remove what this restore may have written.
			if err := engine.RestoreDiscard(ctx, cmd.OperationID, *placed); err != nil {
				return settleRestoreRun(store, run, "needs_attention", message+"; the restore's outputs are not removed yet: "+err.Error())
			}
		}
		return settleRestoreRun(store, run, "failed", message)
	}
	if !defined {
		written, confirmed := restoreWritten(run), restoreConfirmed(run)
		if !confirmed {
			if err := noteRestoreStage(store, &run, restoreStaging); err != nil {
				return settleRestoreRun(store, run, "needs_attention", err.Error())
			}
		}
		if run.PointPath == "" {
			if err := bindRestorePoint(ctx, store, cmd, &run); err != nil {
				return fail(err.Error())
			}
		}
		if run.AdmittedSpec != nil {
			// The first drive's placement stands, so a later drive defines the same VM, and a
			// failure below removes what an earlier drive wrote.
			var spec protocol.VMCreateSpec
			if err := json.Unmarshal(run.AdmittedSpec, &spec); err != nil {
				return settleRestoreRun(store, run, "needs_attention", "the restore's saved VM settings cannot be read")
			}
			placed = &spec
		}
		var src vmhost.RestoreSource
		var captured protocol.VMCreateSpec
		var manifest protocol.BackupManifest
		if !written {
			backend, point, vm, err := restorePoint(ctx, store, cmd.Restore.RepositoryID, run)
			if err != nil {
				return fail(err.Error())
			}
			manifest, captured = point, vm
			if src, err = stageRestorePoint(ctx, backend, run.PointPath, restoreStagingDir(store, run.OperationID), manifest); err != nil {
				return fail(restorePointError(run.PointPath, err).Error())
			}
		}
		req := *cmd.Restore
		req.NewVMID = run.NewVMID
		base := cmp.Or(req.NewVMName, captured.Name)
		if placed != nil && !confirmed {
			if _, err := recheckRestoreNetworks(ctx, store, engine, &run, placed, nil); err != nil {
				return settleRestoreRun(store, run, "needs_attention", err.Error())
			}
		}
		var peerNames []string
		for !confirmed {
			if placed == nil {
				spec, _, notes, err := restoreAsNewSpec(ctx, store, engine, captured, manifest.References, req)
				if err != nil {
					return fail(err.Error())
				}
				_, settings, err := restoreRecordedSettings(ctx, store, engine, manifest, captured, &spec)
				if err != nil {
					return fail(err.Error())
				}
				notes = append(notes, settings...)
				restoreAdmissionMu.Lock()
				admitted, err := planRestoredVM(ctx, store, engine, cmd.OperationID, spec, captured.ID, peerNames...)
				if err == nil && admitted.ID != spec.ID {
					restoreAdmissionMu.Unlock()
					req.NewVMID = admitted.ID
					continue
				}
				if err == nil {
					spec.ID = restoreAdvisoryID(captured.ID, cmd.Restore.NewVMID, req.ControllerIDChecked)
					spec.Name = base
					next := run
					next.Advisories = append(notes, restorePlanAdvisories(spec, admitted)...)
					queueRestorePolicies(&next, manifest.References, req.PolicyGrants)
					next.AdmittedSpec, _ = json.Marshal(admitted)
					next.SourceVMID, next.NewVMID = captured.ID, admitted.ID
					err = noteRestoreStage(store, &next, restoreStaging)
					if err == nil {
						run = next
						delete(restoreClaimLosses, store.dir+"\x00"+run.OperationID)
					}
				}
				restoreAdmissionMu.Unlock()
				var refused clusterVMPlacementRefusal
				if errors.As(err, &refused) {
					return settleRestoreRun(store, run, "failed", err.Error())
				} else if err != nil {
					return settleRestoreRun(store, run, "needs_attention", err.Error())
				}
				placed = &admitted
			}

			// The native checks, then every host this one can reach agrees the claim before
			// anything is written; a later drive of a claim not confirmed yet does both again.
			err := placeRestoredVM(ctx, store, *placed, cmd.OperationID)
			if err == nil {
				err = confirmVMRestore(ctx, store, &run, placed)
			}
			var takenField restoreClaimTaken
			if errors.As(err, &takenField) {
				req.NewVMID = placed.ID
				if takenField.field == "id" && placed.ID != restoreCopyID(run.OperationID) {
					req.NewVMID = restoreCopyID(run.OperationID)
				} else if takenField.field == "name" && len(peerNames) < 1000 {
					peerNames = append(peerNames, placed.Name)
				} else {
					return settleRestoreRun(store, run, "failed", err.Error())
				}
				placed = nil
				continue
			}
			// An unconfirmed claim has written nothing yet: a refusal is final even at shutdown.
			var refused clusterVMPlacementRefusal
			if errors.As(err, &refused) {
				return settleRestoreRun(store, run, "failed", err.Error())
			} else if err != nil {
				return settleRestoreRun(store, run, "needs_attention", err.Error())
			}
			break
		}
		admitted := *placed
		if !written {
			if out, err = restoreWrite(engine, ctx, cmd.OperationID, admitted, src); err != nil {
				return fail(err.Error())
			}
			if err := noteRestoreStage(store, &run, restoreDefining); err != nil {
				return settleRestoreRun(store, run, "needs_attention", err.Error())
			}
		} else if out, err = restorePlan(engine, cmd.OperationID, admitted); err != nil {
			return settleRestoreRun(store, run, "needs_attention", err.Error())
		}
		ctx, err = restoreDefinitionContext(ctx, store, engine, &run, &out, nil)
		if err != nil {
			return settleRestoreRun(store, run, "needs_attention", err.Error())
		}
	} else if ctx, err = privateNetworkExecutionContext(ctx, store, out.Spec); err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	if err := suppressRestoreAutostart(store, out.Spec); err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	if err := restoreDefine(engine, ctx, cmd.OperationID, out, false); errors.Is(err, vmhost.ErrDiskSizeChanged) {
		// The run goes back to writing first, keeping its agreed claim. A later drive that finds no
		// journal then stages and writes again instead of defining outputs that may be gone.
		if err := noteRestoreStage(store, &run, restoreWriting); err != nil {
			return settleRestoreRun(store, run, "needs_attention", err.Error())
		}
		placed = &out.Spec
		return fail("the restored disk is not the size its VM settings give it")
	} else if err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	if err := noteRestoreStage(store, &run, restoreCommitting); err != nil {
		return settleRestoreRun(store, run, "needs_attention", err.Error())
	}
	// Two hosts that could not reach each other can restore one VM ID. The master keeps one; this
	// host's copy is then never the cluster's VM, and cannot start here. It is removed with its
	// files unless it was used meanwhile.
	if records, _, available, err := localClusterVMRecords(store); err == nil && available && records[out.Spec.ID].HostID != "" &&
		records[out.Spec.ID].HostID != store.State.HostID {
		const taken = "another host restored a VM with this ID, and the cluster keeps that one"
		// A drive cut short after the copy is removed writes it again, without asking the other
		// hosts again, and comes back here.
		if err := noteRestoreStage(store, &run, restoreWriting); err != nil {
			return settleRestoreRun(store, run, "needs_attention", err.Error())
		}
		switch err := restoreDiscardUnused(engine, ctx, cmd.OperationID, out.Spec, records[out.Spec.ID].Spec); {
		case errors.Is(err, vmhost.ErrRestoredVMUsed):
			return settleRestoreRun(store, run, "failed", taken+"; this host's copy may have been used, so it is kept, and it cannot start here")
		case err != nil:
			return settleRestoreRun(store, run, "needs_attention", taken+"; this host's copy is not removed yet: "+err.Error())
		}
		return settleRestoreRun(store, run, "failed", taken+"; nothing was kept on this host")
	}
	if err := confirmClusterVMCreation(ctx, store, out.Spec); err != nil {
		// Core finishes the run by itself once the master has recorded the VM on its storage.
		return settleRestoreRun(store, run, "needs_attention", "the restored VM is defined on this host; the cluster master still has to record it in its storage's recovery record: "+err.Error())
	}
	return settleRestoreRun(store, run, "succeeded", "")
}
