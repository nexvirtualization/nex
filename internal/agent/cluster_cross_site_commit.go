// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// crossSiteCommitMu serializes the commits of this master; a commit is rare and long.
var crossSiteCommitMu sync.Mutex

// crossSiteAttemptBytes is the random size of an import attempt, which is hex encoded.
const crossSiteAttemptBytes = 12

// crossSiteCommit makes the arrived VM a normal VM of this cluster, owned by the target host: it
// checks that the target host holds a verified receipt for every file, fences the VM ID in this
// cluster, installs the firmware, defines the VM stopped on the target host and records it with its
// snapshot points. Every step is idempotent, so the source repeats the commit after any lost
// answer. The destination answers committed only once its authority replicas hold the VM and the
// committed record. Each step repeats the request's admission in the term that admitted it.
func crossSiteCommit(ctx context.Context, s *Store, admitted crossSiteIncoming, req crossSiteCommitRequest, term uint64) (crossSiteControlStatus, error) {
	crossSiteCommitMu.Lock()
	defer crossSiteCommitMu.Unlock()
	in, err := crossSiteRecheck(s, admitted, term)
	if err != nil {
		return crossSiteStatusOf(admitted), err
	}
	if in.Stage == crossSiteCommitted {
		return crossSiteAcknowledgeCommit(ctx, s, in), nil
	}
	if req.Version != protocol.CrossSiteTransferVersion {
		return crossSiteStatusOf(in), refuseCrossSite(http.StatusConflict, fmt.Sprintf("this cluster speaks cross-site transfer protocol %d, not %d; update Nex Core on the older side", protocol.CrossSiteTransferVersion, req.Version))
	}
	membership, err := crossSiteMaster(s)
	if err != nil {
		return crossSiteStatusOf(in), err
	}
	in, err = updateCrossSiteIncoming(s, in.TransferID, func(r *crossSiteIncoming) error {
		if err := crossSiteStillAdmitted(*r, admitted); err != nil {
			return err
		}
		if r.Stage == crossSiteCancelled {
			return refuseCrossSite(http.StatusGone, "this transfer was cancelled")
		}
		r.Stage, r.WasRunning = crossSiteCommitting, req.WasRunning
		return nil
	})
	if err != nil {
		return crossSiteStatusOf(in), err
	}
	if !crossSiteRecorded(s, in) {
		if err = crossSiteImport(ctx, s, membership, in, req, admitted, term); err != nil {
			// A definite refusal left nothing behind, so the reservation may still be cancelled or
			// committed again; an uncertain failure stays committing until a retry settles it.
			var refusal *crossSiteRefusal
			if errors.As(err, &refusal) {
				_, _ = updateCrossSiteIncoming(s, in.TransferID, func(r *crossSiteIncoming) error {
					if r.Stage == crossSiteCommitting && crossSiteStillAdmitted(*r, admitted) == nil {
						r.Stage = crossSiteReserved
					}
					return nil
				})
			}
			return crossSiteStatusOf(in), err
		}
	}
	return crossSiteRecordCommit(ctx, s, in)
}

// crossSiteRecordCommit marks a transfer whose import recorded the VM committed, with the target's
// finish owed, once every required member's copy of the authority holds the VM: the source lets go
// on committed, so it is saved, and reported, only then. The caller holds crossSiteCommitMu.
func crossSiteRecordCommit(ctx context.Context, s *Store, in crossSiteIncoming) (crossSiteControlStatus, error) {
	if err := pushReplicasWaitingForBusy(ctx, s); err != nil {
		return crossSiteStatusOf(in), errors.New("the new VM record is not yet acknowledged by every cluster member: " + placementError(err))
	}
	// The import is recorded, so the record drops the definition it carried and is never refused for
	// room here.
	in, err := updateCrossSiteIncoming(s, in.TransferID, func(r *crossSiteIncoming) error {
		r.Stage, r.CommittedAt, r.StartPending = crossSiteCommitted, time.Now().UTC(), r.WasRunning || r.StartPending
		crossSiteDropDefinition(r)
		return nil
	})
	if err != nil {
		return crossSiteStatusOf(in), err
	}
	return crossSiteAcknowledgeCommit(ctx, s, in), nil
}

// crossSiteAcknowledgeCommit asks the target host for the finish a committed transfer owes until it
// acknowledges, and starts the VM if it was running. The commit and the tick call it.
func crossSiteAcknowledgeCommit(ctx context.Context, s *Store, in crossSiteIncoming) crossSiteControlStatus {
	if in.SettledAt.IsZero() {
		_ = crossSiteSettle(ctx, s, in, "finish")
	}
	crossSiteStartIncoming(ctx, s, in)
	in, _, _ = readCrossSiteIncoming(s, in.TransferID)
	return crossSiteStatusOf(in)
}

// crossSiteRecorded is whether this transfer's import already recorded the VM: the receipt its
// record carries names the transfer.
func crossSiteRecorded(s *Store, in crossSiteIncoming) bool {
	record, err := loadClusterVMMigration(s, in.VMID)
	return err == nil && record.PendingMigration == nil && record.LastMigration != nil && record.LastMigration.OperationID == in.TransferID && record.LastMigration.Status == "succeeded"
}

// crossSiteImportBegun is whether this cluster's VM record names an import of the transfer: its
// fence, from before the target changes anything, or its receipt. The record can outlive the
// incoming record across master changes, and while it names the import, a discard or a cancel
// could take the disks of the VM it made.
func crossSiteImportBegun(s *Store, in crossSiteIncoming) (bool, error) {
	record, err := loadClusterVMMigration(s, in.VMID)
	if err != nil {
		return false, err
	}
	return clusterStorageImportFenced(record, in.TransferID) || record.LastMigration != nil && record.LastMigration.OperationID == in.TransferID, nil
}

// crossSiteImport defines the arrived VM on the target host and records it, undoing the host's part
// when it fails before the record exists. Before each step it sends the target, after whatever the
// step before waited for, it repeats the request's admission in the term that admitted it.
func crossSiteImport(ctx context.Context, s *Store, membership protocol.ClusterMembership, in crossSiteIncoming, req crossSiteCommitRequest, admitted crossSiteIncoming, term uint64) error {
	host, op := in.TargetHostID, in.TransferID
	call := func(step crossSiteStep) (crossSiteReply, error) {
		if _, err := crossSiteRecheck(s, admitted, term); err != nil {
			return crossSiteReply{}, err
		}
		return crossSiteHostCall(ctx, s, membership, host, step)
	}
	reply, err := crossSiteHostCall(ctx, s, membership, host, crossSiteStep{Step: "receipts", OperationID: crossSiteProbeOperation(in.VMID), TransferID: op, VMID: in.VMID})
	if err != nil {
		return err
	}
	if reply.Progress == nil || reply.Progress.State != "done" || len(reply.Receipts) != len(in.Files) {
		return refuseCrossSite(http.StatusConflict, fmt.Sprintf("the destination host holds verified copies of %d of %d files", len(reply.Receipts), len(in.Files)))
	}
	layout, err := crossSiteReceiverLayout(in, req)
	if err != nil {
		return refuseCrossSite(http.StatusConflict, placementError(err))
	}
	recheck := func() error { _, err := crossSiteRecheck(s, admitted, term); return err }
	points, err := crossSitePointsFor(ctx, s, membership, in, req, layout, recheck)
	if err != nil {
		// A request no longer admitted answers that, not the points' failure.
		if admitErr := recheck(); admitErr != nil {
			return admitErr
		}
		return refuseCrossSite(http.StatusConflict, placementError(err))
	}
	spec := points.spec
	layout.Spec = spec
	// The target keeps its own mark of this attempt beside the fence, so a master that lost the fence
	// cannot have it discard the files an import uses, and an undo clears only its own attempt. Both
	// go only once the host confirmed the import undone. An undo, once begun, is finished before
	// anything else, and the import then runs under a new attempt.
	undoImport := func(attempt string) error {
		if _, err := crossSiteRecheck(s, admitted, term); err != nil {
			return err
		}
		if err := crossSiteImportUndoing(ctx, s, admitted); err != nil {
			return err
		}
		if _, err := clusterVMMigrateCall(ctx, s, membership, host, clusterVMMigrateStep{Step: "abort", OperationID: op, VMID: spec.ID, Spec: &spec, Layout: &layout}); err != nil {
			return err
		}
		if _, err := call(crossSiteStep{Step: "import-undone", OperationID: op, TransferID: op, VMID: spec.ID, ImportAttempt: attempt}); err != nil {
			return err
		}
		// The undo is recorded complete before the fence goes, so a retry never repeats the host's
		// abort, which needs the fence, and a fence left behind is taken again by the next commit.
		// Both writes happen only in the admitting term with writable authority, so neither lands
		// after a handoff froze the authority.
		if err := crossSiteImportUndone(s, admitted, term, attempt); err != nil {
			return err
		}
		return changeClusterStorageImport(s, spec.ID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
			if err := crossSiteInTermLocked(s, term); err != nil {
				return nil, err
			}
			return releasedClusterStorageImportFence(record, exists, op)
		})
	}
	if in.ImportUndoing {
		if err = undoImport(in.ImportAttempt); err != nil {
			return errors.New("host " + host + " has not confirmed an earlier import was undone, so the next commit resumes the undo there: " + placementError(err))
		}
	}
	attempt, err := crossSiteImportAttempt(ctx, s, in, admitted)
	if err != nil {
		return err
	}
	if _, err = fenceClusterStorageImport(s, op, spec, 1); err != nil {
		return refuseCrossSite(http.StatusConflict, placementError(err))
	}
	undo := func(cause error) error {
		if abortErr := undoImport(attempt); abortErr != nil {
			return errors.New(placementError(cause) + "; host " + host + " has not confirmed the import was undone, so the next commit resumes there: " + placementError(abortErr))
		}
		return refuseCrossSite(http.StatusConflict, "host "+host+" refused the VM: "+placementError(cause))
	}
	if _, err = call(crossSiteStep{Step: "import-begun", OperationID: op, TransferID: op, VMID: spec.ID, ImportAttempt: attempt}); err != nil {
		return undo(err)
	}
	if len(req.Artifacts) != 0 {
		// The target records what its install makes in the transfer's reservation, whose discard
		// removes it.
		if _, err = call(crossSiteStep{Step: "install", OperationID: op, TransferID: op, VMID: spec.ID, Spec: &spec, Layout: &layout, Artifacts: req.Artifacts}); err != nil {
			return undo(err)
		}
	}
	var binding *protocol.ClusterVMSnapshotHistoryBinding
	if points.history != nil {
		bound, storeErr := storeClusterStorageImportHistory(s, *points.history, points.items)
		if storeErr != nil {
			return undo(storeErr)
		}
		items := map[string][]byte{}
		for _, item := range points.items {
			items[item.SHA256] = item.Data
		}
		if _, err = crossSiteRecheck(s, admitted, term); err == nil {
			err = stageClusterVMHistoryItems(ctx, s, membership, host, clusterVMMigrateStep{Step: "history", OperationID: op, VMID: spec.ID, Spec: &spec}, items)
		}
		if err != nil {
			return undo(err)
		}
		binding = &bound
	}

	if _, err = crossSiteRecheck(s, admitted, term); err != nil {
		return undo(err)
	}
	imported, err := clusterVMMigrateCall(ctx, s, membership, host, clusterVMMigrateStep{
		Step: "import", OperationID: op, VMID: spec.ID, Epoch: 1, Spec: &spec, Layout: &layout, History: points.history,
		SnapshotDependencies: clusterVMSnapshotDependencies(clusterVMRecord{Snapshots: points.snapshots}), SnapshotMediaArtifactIDs: points.media,
	})
	if err == nil {
		err = clusterVMMigrationCopiedStorageMatches(ctx, s, imported.Storage, clusterVMRecord{Snapshots: points.snapshots}, spec, crossSiteCopiedStorage(spec, points.snapshots), false)
	}
	if err != nil {
		return undo(err)
	}
	vm := clusterStorageImportVM{spec: spec, layout: layout, autostart: req.Autostart, snapshots: points.snapshots, history: points.history, items: points.items, epoch: 1}
	vm.migrationOutcome = &clusterVMMigrationOutcome{OperationID: op, Status: "succeeded"}
	return saveClusterStorageImportRecord(s, op, vm, req.DetectedOS, binding)
}

// crossSiteImportAttempt is the transfer's import attempt: the one its record carries, which an
// earlier commit here or under another master saved, or a new one, saved on the record and on every
// required member's replica before any target marks it. A successor then resumes the same attempt,
// and its undo clears the mark. An attempt whose undo began is never used again.
func crossSiteImportAttempt(ctx context.Context, s *Store, in, admitted crossSiteIncoming) (string, error) {
	if in.ImportAttempt != "" && !in.ImportUndoing {
		return in.ImportAttempt, nil
	}
	attempt, _, err := randomHex(crossSiteAttemptBytes)
	if err != nil {
		return "", err
	}
	if _, err = updateCrossSiteIncoming(s, in.TransferID, func(r *crossSiteIncoming) error {
		if err := crossSiteStillAdmitted(*r, admitted); err != nil {
			return err
		}
		r.ImportAttempt, r.ImportUndoing = attempt, false
		return nil
	}); err != nil {
		return "", err
	}
	if err = pushReplicasWaitingForBusy(ctx, s); err != nil {
		return "", errors.New("the import attempt is not yet acknowledged by every cluster member: " + placementError(err))
	}
	return attempt, nil
}

// crossSiteImportUndoing records on the incoming record, and on every required member's replica,
// that the undo of its import attempt began, before the target is asked to clear the mark.
func crossSiteImportUndoing(ctx context.Context, s *Store, admitted crossSiteIncoming) error {
	if _, err := updateCrossSiteIncoming(s, admitted.TransferID, func(r *crossSiteIncoming) error {
		if err := crossSiteStillAdmitted(*r, admitted); err != nil {
			return err
		}
		r.ImportUndoing = true
		return nil
	}); err != nil {
		return err
	}
	if err := pushReplicasWaitingForBusy(ctx, s); err != nil {
		return errors.New("the undo of the import attempt is not yet acknowledged by every cluster member: " + placementError(err))
	}
	return nil
}

// crossSiteImportUndone records the undo of attempt complete, clearing import_attempt and
// import_undoing, only while this host is master of term with writable authority and the record is
// still undoing exactly attempt. The membership lock is held across the check and the save, so a
// handoff freeze cannot fall between them.
func crossSiteImportUndone(s *Store, admitted crossSiteIncoming, term uint64, attempt string) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	if err := crossSiteInTermLocked(s, term); err != nil {
		return err
	}
	_, err := changeCrossSiteIncoming(s, admitted.TransferID, func(r *crossSiteIncoming) error {
		if err := crossSiteStillAdmitted(*r, admitted); err != nil {
			return err
		}
		if !r.ImportUndoing || r.ImportAttempt != attempt {
			return errors.New("the undo of the import attempt changed while the request was handled; ask again")
		}
		r.ImportAttempt, r.ImportUndoing = "", false
		return nil
	})
	return err
}

// crossSiteInTermLocked refuses unless this host is master of term with writable authority. The
// caller holds clusterPeerMu.
func crossSiteInTermLocked(s *Store, term uint64) error {
	peer, err := loadClusterPeer(s)
	switch {
	case err != nil:
		return errors.New("could not read the cluster settings")
	case peer.Membership.MasterHostID != s.State.HostID:
		return errCrossSiteNotMaster
	case peer.Membership.Generation != term:
		return errors.New("this cluster's membership changed while the request was handled; ask again")
	}
	return clusterAuthorityWritable(peer)
}

// crossSiteReceiverLayout is the VM's layout on the target host: its disk chains at the targets the
// reservation named, with the device names and drive targets of the source's layout. Firmware is
// installed by the target host itself, which is why the layout names none.
func crossSiteReceiverLayout(in crossSiteIncoming, req crossSiteCommitRequest) (vmhost.MigrationLayout, error) {
	chains := make([][]string, len(in.Spec.Disks))
	for _, file := range in.SourceFiles {
		if file.Kind != "disk" {
			continue
		}
		if file.Disk >= len(chains) || file.Layer != len(chains[file.Disk]) {
			return vmhost.MigrationLayout{}, errors.New("the copied disk layers do not match the VM's disks")
		}
		chains[file.Disk] = append(chains[file.Disk], in.Files[file.Index].Target)
	}
	if len(req.Layout.Targets) != len(in.Spec.Disks) || len(req.Layout.DiskChains) != len(in.Spec.Disks) || req.Layout.MediaTarget == "" || req.Layout.DriversTarget == "" {
		return vmhost.MigrationLayout{}, errors.New("the source's disk layout does not match the VM's disks")
	}
	layout := vmhost.MigrationLayout{Targets: slices.Clone(req.Layout.Targets), MediaTarget: req.Layout.MediaTarget, DriversTarget: req.Layout.DriversTarget, LocalFirmware: true}
	for i, chain := range chains {
		if len(chain) == 0 || len(chain) != len(req.Layout.DiskChains[i]) {
			return vmhost.MigrationLayout{}, errors.New("the source's disk chains do not match the copied files")
		}
		layout.Disks = append(layout.Disks, chain[0])
		layout.DiskChains = append(layout.DiskChains, chain)
	}
	return layout, nil
}

// crossSiteAskTarget sends an ended transfer's target host a step that settles it. A target ejected
// from the cluster, or no longer in it, is not asked: its finish counts as done, since its reservation
// went with it, but its discard is never confirmed, since only the target can say that no import holds
// the copy. One that is only offline answers an error, and the tick asks again.
func crossSiteAskTarget(ctx context.Context, s *Store, in crossSiteIncoming, step crossSiteStep) (crossSiteReply, error) {
	membership, err := Membership(s)
	if err != nil {
		return crossSiteReply{}, err
	}
	if member, ok := clusterMemberByID(membership, in.TargetHostID); !ok || member.Status == "ejected" {
		if step.Step == "finish" {
			return crossSiteReply{}, nil
		}
		return crossSiteReply{}, errors.New("host " + in.TargetHostID + " is no longer a member of this cluster, so it cannot confirm that it discarded the copy")
	}
	step.OperationID, step.TransferID, step.VMID = crossSiteProbeOperation(in.VMID), in.TransferID, in.VMID
	return crossSiteHostCall(ctx, s, membership, in.TargetHostID, step)
}

// crossSiteSettle asks the target host for what the transfer owes it, the finish of a committed one
// or the discard of a cancelled or abandoned one, and records it settled once acknowledged. Both
// steps repeat safely. A discarded reservation is cancelled in the same write.
func crossSiteSettle(ctx context.Context, s *Store, in crossSiteIncoming, step string) error {
	reply, err := crossSiteAskTarget(ctx, s, in, crossSiteStep{Step: step})
	if err == nil {
		crossSiteSettled(s, in)
	}
	crossSiteNoteImportRefusal(ctx, s, in, reply)
	return err
}

// crossSiteNoteImportRefusal records on the incoming record, and pushes, a target's refusal to discard
// the copy because an import of it is marked there, so the operator sees it whatever later answers.
func crossSiteNoteImportRefusal(ctx context.Context, s *Store, in crossSiteIncoming, reply crossSiteReply) {
	if reply.State != crossSiteTargetImporting || in.ImportRefused {
		return
	}
	if _, err := updateCrossSiteIncoming(s, in.TransferID, func(r *crossSiteIncoming) error { r.ImportRefused = true; return nil }); err == nil {
		_ = pushReplicasWaitingForBusy(ctx, s)
	}
}

// crossSiteSettled records in settled, unless its stage changed since it was read. A settled record
// keeps only what answers the source for crossSiteRetention: the definition, maps, file lists and
// definition digest go, so the records the replicas carry stay small and settling never makes one
// larger.
func crossSiteSettled(s *Store, in crossSiteIncoming) {
	_, _ = updateCrossSiteIncoming(s, in.TransferID, func(r *crossSiteIncoming) error {
		if r.Stage != in.Stage {
			return errors.New("the transfer changed")
		}
		if r.Stage == crossSiteReserved {
			r.Stage = crossSiteCancelled
		}
		if r.SettledAt.IsZero() {
			r.SettledAt = time.Now().UTC()
		}
		crossSiteDropDefinition(r)
		r.SpecSHA256 = ""
		return nil
	})
}

// crossSiteDropDefinition drops what only an import uses: the definition, maps and file lists. A
// cancel, the commit and a settlement drop them, so none of them makes the record larger.
func crossSiteDropDefinition(r *crossSiteIncoming) {
	r.Spec, r.StorageMap, r.NetworkMap, r.Files, r.SourceFiles = protocol.VMCreateSpec{}, nil, nil, nil, nil
}

// crossSiteStartIncoming starts a committed VM that was running before the move, once the tick or
// the commit finds it recorded. A start that fails is reported in the transfer's status and left to
// the operator after a few attempts.
func crossSiteStartIncoming(ctx context.Context, s *Store, in crossSiteIncoming) {
	if !in.StartPending || in.StartAttempts >= 3 {
		return
	}
	membership, err := crossSiteMaster(s)
	if err != nil {
		return
	}
	attempt := in.StartAttempts
	_, startErr := crossSiteHostCall(ctx, s, membership, in.TargetHostID, crossSiteStep{Step: "start", OperationID: clusterUpdateOpID(in.TransferID+":start:"+fmt.Sprint(attempt), in.VMID), VMID: in.VMID})
	crossSiteFinishStart(s, in, membership.Generation, attempt, startErr)
}

// crossSiteFinishStart records the outcome of starting the committed VM, only in the term that sent
// the start with writable authority and while the transfer still waits for it. A success clears any
// failure saved meanwhile by another start without lowering the attempt count; a failure updates
// only a record still waiting at the same attempt.
func crossSiteFinishStart(s *Store, in crossSiteIncoming, term uint64, attempt int, startErr error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	if crossSiteInTermLocked(s, term) != nil {
		return
	}
	_, _ = changeCrossSiteIncoming(s, in.TransferID, func(r *crossSiteIncoming) error {
		if crossSiteStillAdmitted(*r, in) != nil || r.Stage != crossSiteCommitted || !r.StartPending {
			return errors.New("the transfer no longer waits for this start")
		}
		if startErr == nil {
			r.StartPending, r.StartError, r.StartAttempts = false, "", max(r.StartAttempts, attempt+1)
			return nil
		}
		// A failure that arrives after another start's result was saved changes nothing.
		if r.StartAttempts != attempt {
			return errors.New("the start attempt changed")
		}
		r.StartAttempts = attempt + 1
		r.StartError = "The VM was moved but could not be started: " + placementError(startErr)
		return nil
	})
}

// ReconcileClusterCrossSiteIncoming is the destination master's tick: it asks the target to expire
// reservations past this master's deadline, discards cancelled and abandoned ones, hands committed
// ones to their VM on the target host, starts committed VMs that were running, and forgets transfers
// crossSiteRetention after they settled. An abandoned transfer that may hold an imported VM, at
// committing or committed, is left for the operator.
func ReconcileClusterCrossSiteIncoming(ctx context.Context, s *Store) {
	if _, err := crossSiteMaster(s); err != nil {
		return
	}
	clusterCrossSiteMu.Lock()
	state, err := loadCrossSiteIncomingLocked(s)
	clusterCrossSiteMu.Unlock()
	if err != nil {
		return
	}
	now := time.Now()
	for id, in := range state.Transfers {
		switch {
		case !in.SettledAt.IsZero() && now.Sub(in.SettledAt) > crossSiteRetention:
			clusterCrossSiteMu.Lock()
			if latest, loadErr := loadCrossSiteIncomingLocked(s); loadErr == nil {
				delete(latest.Transfers, id)
				_ = saveCrossSiteIncomingLocked(s, latest)
			}
			clusterCrossSiteMu.Unlock()
		case in.Abandoned:
			// An import runs only from committing, but a VM record this host kept from its own term,
			// or the target's mark, can name one begun under the abandoned record.
			if begun, beginErr := crossSiteImportBegun(s, in); beginErr == nil && !begun && in.SettledAt.IsZero() && (in.Stage == crossSiteReserved || in.Stage == crossSiteCancelled) {
				_ = crossSiteSettle(ctx, s, in, "discard")
			}
		case in.Stage == crossSiteReserved && !in.ExpiresAt.After(now):
			crossSiteExpire(ctx, s, id)
		case in.Stage == crossSiteCancelled && in.SettledAt.IsZero():
			_ = crossSiteSettle(ctx, s, in, "discard")
		case in.Stage == crossSiteCommitting && crossSiteRecorded(s, in) && crossSiteCommitMu.TryLock():
			// A master that recorded the VM but failed or restarted before committing the transfer
			// left the finish owed; a commit running here holds the lock and settles it itself.
			if latest, found, readErr := readCrossSiteIncoming(s, id); readErr == nil && found && latest.Stage == crossSiteCommitting {
				_, _ = crossSiteRecordCommit(ctx, s, latest)
			}
			crossSiteCommitMu.Unlock()
		case in.Stage == crossSiteCommitted && (in.SettledAt.IsZero() || in.StartPending):
			crossSiteAcknowledgeCommit(ctx, s, in)
		}
	}
}

// crossSiteExpire asks the target host to discard a reservation past this master's deadline. The
// target decides: it aborts only once its own deadline has passed or it holds no reservation, and
// otherwise answers its deadline, which a renewal saved there but not here may have moved; this
// master records it. It never runs beside a commit of this master, nor while this cluster's VM
// record names an import of the transfer: the source then finishes by committing.
func crossSiteExpire(ctx context.Context, s *Store, transferID string) {
	if !crossSiteCommitMu.TryLock() {
		return
	}
	defer crossSiteCommitMu.Unlock()
	in, found, err := readCrossSiteIncoming(s, transferID)
	if err != nil || !found || in.Stage != crossSiteReserved {
		return
	}
	if begun, err := crossSiteImportBegun(s, in); err != nil || begun {
		return
	}
	reply, err := crossSiteAskTarget(ctx, s, in, crossSiteStep{Step: "discard", ExpiredOnly: true})
	crossSiteNoteImportRefusal(ctx, s, in, reply)
	switch {
	case err == nil:
		crossSiteSettled(s, in)
	case !reply.ExpiresAt.IsZero():
		_, _ = updateCrossSiteIncoming(s, transferID, func(r *crossSiteIncoming) error {
			if r.Stage != crossSiteReserved {
				return errors.New("the reservation is no longer reserved")
			}
			r.ExpiresAt = reply.ExpiresAt.UTC()
			return nil
		})
	}
}
