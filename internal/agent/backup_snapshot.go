// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The backup owns the snapshot operation orders reserved by the queue. Core must
// confirm the new point before capture. A failed upload leaves that local point intact.
var openBackupSnapshot = (*vmhost.ManagedEngine).OpenBackupSnapshot

// backupSnapshotStepOrders reserves one order after admission for creation and one
// per possible deletion of an earlier backup snapshot (at most 32 per VM).
const backupSnapshotStepOrders = 1 + clusterVMSnapshotLimit

const backupSnapshotStepsDir = "backup/snapshot-steps"

// backupSnapshotNotAttempted marks creates skipped because deletion failed to free space.
const backupSnapshotNotAttempted = "not attempted: "

// backupSnapshotResolveLimit bounds the wait for master or native confirmation.
// On timeout the backup fails, but the journal lets Core retry on a tick or before the VM's next backup.
var backupSnapshotResolveLimit = 5 * time.Minute

// backupSnapshotDrive runs one snapshot operation of the step; tests replace it.
var backupSnapshotDrive = runSnapshotOperation

// backupSnapshotRoom is the capacity check of the step; tests replace it.
var backupSnapshotRoom = func(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, vm protocol.VMCreateSpec) string {
	if reason := engine.SharedSnapshotRoomRefusal(ctx, vm); reason != "" {
		return reason
	}
	disks, err := engine.BackupDiskSources(vm.ID)
	if err != nil {
		return err.Error()
	}
	for _, disk := range disks {
		if err := checkBackupDiskRoom(disk.Source, vmhost.BackupStagingAvailableBytes); err != nil {
			return err.Error()
		}
	}
	return ""
}

// File overlays grow with guest writes during the transfer. Shared LVM checks
// its own volume allocation separately.
func checkBackupDiskRoom(head string, free func(string) (uint64, error)) error {
	if strings.HasPrefix(head, "/dev/") {
		return nil
	}
	available, err := free(filepath.Dir(head))
	if err != nil {
		return fmt.Errorf("Core could not check free space on the VM's storage: %w", err)
	}
	if available <= 1<<30 {
		return errors.New("The VM's storage has 1 GiB or less free. Free some space, then back up again.")
	}
	return nil
}

func watchBackupDiskRoom(ctx context.Context, heads []string, interval time.Duration, free func(string) (uint64, error)) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, head := range heads {
					if err := checkBackupDiskRoom(head, free); err != nil {
						cancel(err)
						return
					}
				}
			}
		}
	}()
	return ctx, cancel
}

type backupSnapshotOp struct {
	Kind        string `json:"kind"`
	OperationID string `json:"operation_id"`
	Order       uint64 `json:"order"`
	// SnapshotID is the new point of a create and the target of a delete; Name is the point's name.
	SnapshotID string `json:"snapshot_id"`
	Name       string `json:"name,omitempty"`
	Status     string `json:"status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// backupSnapshotStep journals operations on the executing host before they start
// so a resumed run uses the same operations.
type backupSnapshotStep struct {
	RunID   string             `json:"run_id"`
	VMID    string             `json:"vm_id"`
	Mode    string             `json:"mode"`
	Planned bool               `json:"planned,omitempty"`
	Done    bool               `json:"done,omitempty"`
	Ops     []backupSnapshotOp `json:"ops"`
}

func backupSnapshotStepPath(s *Store, runID string) string {
	return filepath.Join(s.dir, backupSnapshotStepsDir, runID+".json")
}

func loadBackupSnapshotStep(s *Store, runID string) (backupSnapshotStep, error) {
	raw, err := os.ReadFile(backupSnapshotStepPath(s, runID))
	if err != nil {
		return backupSnapshotStep{}, err
	}
	var step backupSnapshotStep
	if err := json.Unmarshal(raw, &step); err != nil || step.RunID != runID || !protocol.ValidBackupCaptureMode(step.Mode) || len(step.Ops) > backupSnapshotStepOrders || step.createIndex() < 0 {
		return backupSnapshotStep{}, errors.New("backup snapshot step journal is corrupt")
	}
	for i, op := range step.Ops {
		valid := op.Kind == "snapshot-delete" && op.OperationID == protocol.BackupSnapshotPruneID(runID, op.SnapshotID)
		if i == step.createIndex() {
			valid = op.Kind == "snapshot-create" && op.OperationID == protocol.BackupSnapshotID(runID) && op.OperationID == op.SnapshotID
		}
		if !valid || op.Order == 0 || op.Order != step.Ops[0].Order+uint64(i) {
			return backupSnapshotStep{}, errors.New("invalid backup snapshot operation")
		}
	}
	return step, nil
}

func saveBackupSnapshotStep(s *Store, step backupSnapshotStep) error {
	if err := os.MkdirAll(filepath.Join(s.dir, backupSnapshotStepsDir), 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(step)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(backupSnapshotStepPath(s, step.RunID), raw, 0600)
}

// createIndex accounts for deletions that precede creation when the catalog is full.
func (s backupSnapshotStep) createIndex() int {
	return slices.IndexFunc(s.Ops, func(op backupSnapshotOp) bool { return op.Kind == "snapshot-create" })
}

func takeBackupSnapshot(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, vm protocol.VMCreateSpec) error {
	runID := cmd.OperationID
	refuse := func(reason string) error {
		noteBackupRunSnapshot(store, runID, "", "", reason)
		return errors.New(reason)
	}
	entry := store.State.Journal[runID]
	if entry.Order == 0 || entry.OrderSpan < backupSnapshotStepOrders || entry.Command == nil || entry.Command.Backup == nil || entry.Command.Kind != protocol.BackupKindBackupNow {
		return refuse("Core could not reserve the backup snapshot. Start the backup again.")
	}
	if resolveBackupSnapshotLeftovers(ctx, store, engine, vm, runID) {
		if err := awaitNoBlockJobs(ctx, store, engine, vm, runID, nil); err != nil {
			return refuse(err.Error())
		}
	}
	step, err := loadBackupSnapshotStep(store, runID)
	switch {
	case errors.Is(err, os.ErrNotExist):
		snapshots, listErr := ListClusterVMSnapshots(ctx, store, vm.ID)
		if reason := backupSnapshotRefusal(ctx, store, engine, vm, snapshots, listErr); reason != "" {
			return refuse(reason)
		}
		// A full catalog has no room for the new point: the VM's own earlier backup snapshots go
		// first (the retention after the capture would delete them anyway).
		var ops []backupSnapshotOp
		if len(snapshots) >= clusterVMSnapshotLimit {
			ops = backupSnapshotDeletes(runID, backupSnapshotsExcept(snapshots, ""), entry.Order+1)
		}
		step = backupSnapshotStep{RunID: runID, VMID: vm.ID, Mode: cmd.Backup.EffectiveConsistency(), Ops: append(ops, backupSnapshotOp{
			Kind: "snapshot-create", OperationID: protocol.BackupSnapshotID(runID), Order: entry.Order + 1 + uint64(len(ops)),
			SnapshotID: protocol.BackupSnapshotID(runID), Name: uniqueSnapshotName("Backup ", snapshots),
		})}
		if err := saveBackupSnapshotStep(store, step); err != nil {
			return refuse("Core could not record the backup snapshot: " + err.Error())
		}
	case err != nil:
		return refuse(err.Error())
	case step.VMID != vm.ID || step.Mode != cmd.Backup.EffectiveConsistency():
		return refuse("The saved snapshot belongs to a different backup request.")
	}
	create := step.createIndex()
	for i := 0; i <= create; i++ {
		op := &step.Ops[i]
		if backupSnapshotOpUnresolved(*op) {
			driveBackupSnapshotOp(ctx, store, engine, vm, &step, i, false)
		}
		if op.Status != "succeeded" && i < create {
			// Even if the context expired during deletion, mark the skipped create as failed
			// so background recovery cannot take a snapshot after the run ends.
			for k := i + 1; k <= create; k++ {
				step.Ops[k].Status = "failed"
			}
			step.Ops[create].Error = fmt.Sprintf("%sthe earlier backup snapshot %q could not be deleted to make room (%s)", backupSnapshotNotAttempted, op.Name, op.Error)
			if saveErr := saveBackupSnapshotStep(store, step); saveErr != nil {
				log.Printf("backup %s: the snapshot step journal was not saved: %v", runID, saveErr)
			}
			if op.Status == "needs_attention" {
				if err := awaitNoBlockJobs(ctx, store, engine, vm, runID, &step); err != nil {
					return refuse(err.Error())
				}
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if op.Status != "succeeded" {
			break
		}
	}
	id, name, warning := backupStepOutcome(step)
	if id == "" {
		return refuse(warning)
	}
	if !step.Planned {
		noteBackupRunSnapshot(store, runID, id, name, warning)
	}
	return nil
}

// backupBlockJobsActive reports whether a disk of the running VM has a block job; tests replace it.
// A stopped VM has none.
var backupBlockJobsActive = func(ctx context.Context, engine *vmhost.ManagedEngine, vm protocol.VMCreateSpec) (bool, error) {
	if state, err := vmhost.ManagedVMState(ctx, vm.ID); err != nil || state != "running" {
		return false, err
	}
	disks, err := engine.BackupDiskSources(vm.ID)
	if err != nil {
		return false, err
	}
	for _, disk := range disks {
		if active, err := vmhost.BlockJobActive(ctx, vm.ID, disk.Target); err != nil || active {
			return active, err
		}
	}
	return false, nil
}

// A live commit must finish before opening any layer. Re-drive the delete
// while waiting so a copied commit can pivot.
func awaitNoBlockJobs(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, vm protocol.VMCreateSpec, runID string, step *backupSnapshotStep) error {
	for ctx.Err() == nil {
		active, err := backupBlockJobsActive(ctx, engine, vm)
		if err != nil {
			return fmt.Errorf("Core could not check whether the VM is still merging snapshots: %w", err)
		}
		if !active {
			return nil
		}
		if step != nil {
			for i := range step.Ops {
				if step.Ops[i].Kind == "snapshot-delete" && backupSnapshotOpUnresolved(step.Ops[i]) {
					driveBackupSnapshotOp(ctx, store, engine, vm, step, i, false)
				}
			}
		}
		resolveBackupSnapshotLeftovers(ctx, store, engine, vm, runID)
		awaitSnapshotRedrive(ctx)
	}
	return ctx.Err()
}

// backupStepOutcome uses the create result because a failed prerequisite deletion
// also fails the create. Later retention failures only add warnings.
func backupStepOutcome(step backupSnapshotStep) (snapshotID, name, warning string) {
	switch op := step.Ops[step.createIndex()]; op.Status {
	case "succeeded":
		return op.SnapshotID, op.Name, backupStepRetentionWarning(step)
	case "failed":
		return "", "", "no snapshot was taken: " + strings.TrimPrefix(op.Error, backupSnapshotNotAttempted)
	default:
		return "", "", "the snapshot is not confirmed yet (" + snapshotStepReason(op.Error, nil) + "); Core keeps driving it until the cluster master confirms it"
	}
}

// backupStepRetentionWarning names the earlier backup snapshots the step could not delete yet.
func backupStepRetentionWarning(step backupSnapshotStep) string {
	var failures []string
	for _, op := range step.Ops[step.createIndex()+1:] {
		switch op.Status {
		case "failed":
			failures = append(failures, fmt.Sprintf("the earlier backup snapshot %q could not be deleted (%s); Core deletes it at the next backup of this VM", op.Name, op.Error))
		case "needs_attention":
			failures = append(failures, fmt.Sprintf("the earlier backup snapshot %q could not be deleted yet (%s); Core keeps driving the delete until the cluster master confirms it", op.Name, op.Error))
		}
	}
	return strings.Join(failures, "; ")
}

// pruneBackupSnapshots removes earlier points only once the new snapshot exists.
// Wait until capture finishes or the run ends so merges cannot delay capture. Bounded,
// idempotent deletes stay journaled for Core or the next backup, with failures on the run.
func pruneBackupSnapshots(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, vm protocol.VMCreateSpec) {
	runID := cmd.OperationID
	entry, admitted := store.State.Journal[runID]
	step, err := loadBackupSnapshotStep(store, runID)
	if err != nil || !admitted || entry.Order == 0 || step.Done || ctx.Err() != nil || step.Ops[step.createIndex()].Status != "succeeded" {
		return
	}
	create := step.Ops[step.createIndex()]
	ctx, cancel := context.WithTimeout(ctx, backupSnapshotResolveLimit)
	defer cancel()
	if !step.Planned {
		snapshots, err := ListClusterVMSnapshots(ctx, store, vm.ID)
		if err != nil {
			noteBackupRunSnapshot(store, runID, create.SnapshotID, create.Name, "the earlier backup snapshots could not be listed: "+err.Error())
			return
		}
		// Step ops occupy consecutive reserved orders from entry.Order+1 (checked by
		// loadBackupSnapshotStep), so Ops[0].Order+len(Ops) is the next unused order.
		step.Ops = append(step.Ops, backupSnapshotDeletes(runID, backupSnapshotsExcept(snapshots, create.SnapshotID), step.Ops[0].Order+uint64(len(step.Ops)))...)
		step.Planned = true
		if err := saveBackupSnapshotStep(store, step); err != nil {
			noteBackupRunSnapshot(store, runID, create.SnapshotID, create.Name, "the retention step could not be journaled: "+err.Error())
			return
		}
	}
	for i := step.createIndex() + 1; i < len(step.Ops) && ctx.Err() == nil; i++ {
		op := &step.Ops[i]
		if op.Status == "succeeded" {
			continue
		}
		driveBackupSnapshotOp(ctx, store, engine, vm, &step, i, false)
		if op.Status == "needs_attention" {
			break // an unresolved operation holds the VM's recovery reservation; the rest wait for it
		}
	}
	pending := slices.ContainsFunc(step.Ops, func(op backupSnapshotOp) bool { return op.Status != "succeeded" })
	if !pending {
		step.Done = true
		if err := saveBackupSnapshotStep(store, step); err != nil {
			log.Printf("backup %s: the snapshot step journal was not saved: %v", runID, err)
		}
	}
	warning := backupStepRetentionWarning(step)
	if warning == "" && pending {
		warning = "deleting the earlier backup snapshots took too long; Core finishes it at the next backup of this VM"
	}
	noteBackupRunSnapshot(store, runID, create.SnapshotID, create.Name, warning)
}

// backupSnapshotRefusal is why the step does not take a snapshot, before any effect; empty when it
// may. A full catalog is no refusal while the VM holds a backup snapshot of its own, which the step
// deletes to make room. The master, the engine and the native capture apply their own refusals on top.
func backupSnapshotRefusal(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, vm protocol.VMCreateSpec, snapshots []protocol.ClusterVMSnapshot, listErr error) string {
	switch {
	case listErr != nil:
		return "no snapshot was taken: the cluster master's snapshot catalog is unavailable (" + listErr.Error() + ")"
	case len(snapshots) >= clusterVMSnapshotLimit && len(backupSnapshotsExcept(snapshots, "")) == 0:
		return fmt.Sprintf("This VM already has %d snapshots. Delete one, then back up again.", clusterVMSnapshotLimit)
	}
	if reason := backupSnapshotRoom(ctx, store, engine, vm); reason != "" {
		return "no snapshot was taken: " + reason
	}
	return ""
}

// backupSnapshotsExcept is the VM's backup snapshots other than keepID, oldest first.
func backupSnapshotsExcept(snapshots []protocol.ClusterVMSnapshot, keepID string) []protocol.ClusterVMSnapshot {
	points := slices.DeleteFunc(slices.Clone(snapshots), func(p protocol.ClusterVMSnapshot) bool {
		return p.Origin != protocol.SnapshotOriginBackup || p.ID == keepID
	})
	slices.SortFunc(points, func(a, b protocol.ClusterVMSnapshot) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return points
}

// backupSnapshotDeletes is the step's delete of each point, with the owner orders from firstOrder on.
func backupSnapshotDeletes(runID string, points []protocol.ClusterVMSnapshot, firstOrder uint64) []backupSnapshotOp {
	ops := make([]backupSnapshotOp, 0, len(points))
	for i, point := range points {
		ops = append(ops, backupSnapshotOp{
			Kind: "snapshot-delete", OperationID: protocol.BackupSnapshotPruneID(runID, point.ID),
			Order: firstOrder + uint64(i), SnapshotID: point.ID, Name: point.Name,
		})
	}
	return ops
}

// driveBackupSnapshotOp retries unconfirmed operations up to the resolve limit.
// With once set, make one attempt and leave unresolved work in the journal.
func driveBackupSnapshotOp(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, vm protocol.VMCreateSpec, step *backupSnapshotStep, index int, once bool) {
	op := &step.Ops[index]
	// Each drive is bounded on its own, whatever the caller's context: a hung native call ends as an
	// unresolved operation (journaled, driven again later), never as a stalled backup.
	deadline := time.Now().Add(backupSnapshotResolveLimit)
	ctx = vmhost.WithBackupCapture(ctx, step.Mode)
	ctx, cancel := context.WithDeadline(vmhost.WithBackupRun(ctx, step.RunID), deadline)
	defer cancel()
	for {
		cmd := protocol.Command{OperationID: op.OperationID, Kind: op.Kind, VM: &vm}
		if op.Kind == "snapshot-create" {
			cmd.Snapshot = &protocol.VMSnapshotRequest{Name: op.Name, Origin: protocol.SnapshotOriginBackup, OriginID: step.RunID}
		} else {
			cmd.Snapshot = &protocol.VMSnapshotRequest{SnapshotID: op.SnapshotID}
			snapshots, err := ListClusterVMSnapshots(ctx, store, vm.ID)
			at := slices.IndexFunc(snapshots, func(p protocol.ClusterVMSnapshot) bool { return p.ID == op.SnapshotID })
			if at >= 0 && snapshots[at].Origin != protocol.SnapshotOriginBackup {
				op.Status, op.Error = "failed", "Core cannot remove a manual or scheduled snapshot for a backup"
				break
			}
			if err == nil && at < 0 {
				// The point is gone: deleted by the operator, or settled at the master by an earlier
				// drive. That drive's engine journal settles only when the owner hears the reply, so a
				// delete this host journaled is driven to settle it, not taken as done.
				if _, journaled := engine.JournaledCommand(op.OperationID); !journaled {
					op.Status, op.Error = "succeeded", ""
					break
				}
			}
		}
		result, err := backupSnapshotDrive(ctx, store, engine, cmd, op.Order)
		if err == nil && (result.Status == "succeeded" || result.Status == "failed") {
			op.Status, op.Error = result.Status, result.Error
			break
		}
		op.Status, op.Error = "needs_attention", snapshotStepReason(result.Error, err)
		if once || ctx.Err() != nil {
			break
		}
		if err != nil {
			awaitSnapshotRedrive(ctx)
		}
	}
	if saveErr := saveBackupSnapshotStep(store, *step); saveErr != nil {
		log.Printf("backup %s: the snapshot step journal was not saved: %v", step.RunID, saveErr)
	}
}

func snapshotStepReason(message string, err error) string {
	switch {
	case message != "":
		return message
	case err != nil:
		return err.Error()
	default:
		return "the snapshot operation did not settle"
	}
}

// resolveBackupSnapshotLeftovers retries earlier operations to release the VM's reservation,
// updates outcomes and removes completed journals. It reports whether work remains.
// Backups skip currentRunID. A background tick tries each operation once to free the
// shared snapshot and restore slot between attempts.
func resolveBackupSnapshotLeftovers(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, vm protocol.VMCreateSpec, currentRunID string) (unresolvedLeft bool) {
	entries, err := os.ReadDir(filepath.Join(store.dir, backupSnapshotStepsDir))
	if err != nil {
		return false
	}
	// All the leftovers together are bounded like one operation: the backup does not wait longer.
	ctx, cancel := context.WithTimeout(ctx, backupSnapshotResolveLimit)
	defer cancel()
	for _, file := range entries {
		runID, ok := strings.CutSuffix(file.Name(), ".json")
		if !ok || runID == currentRunID {
			continue
		}
		step, err := loadBackupSnapshotStep(store, runID)
		if err != nil || step.VMID != vm.ID {
			continue
		}
		unresolved, drove := false, false
		for i := range step.Ops {
			if !backupSnapshotOpUnresolved(step.Ops[i]) {
				continue
			}
			driveBackupSnapshotOp(ctx, store, engine, vm, &step, i, currentRunID == "")
			drove = true
			if step.Ops[i].Status == "needs_attention" {
				unresolved = true
				break // it holds the VM's recovery reservation; the operations after it wait for it
			}
		}
		if unresolved || ctx.Err() != nil {
			unresolvedLeft = true
			continue
		}
		if drove {
			id, name, warning := backupStepOutcome(step)
			noteBackupRunSnapshot(store, runID, id, name, warning)
		}
		if run, err := loadClusterBackupRun(store, runID); err == nil && run.Status == "pending" || err != nil && !errors.Is(err, os.ErrNotExist) {
			continue // the run may still resume
		}
		_ = os.Remove(backupSnapshotStepPath(store, runID))
	}
	return unresolvedLeft
}

func backupSnapshotOpUnresolved(op backupSnapshotOp) bool {
	return op.Status == "" || op.Status == "needs_attention"
}

// backupSnapshotLeftoverRetry spaces the tick's drives of a VM whose leftover is still unresolved.
const backupSnapshotLeftoverRetry = time.Minute

// backupSnapshotLeftoverSlot is what Run's snapshot slot holds while the tick drives a leftover.
const backupSnapshotLeftoverSlot = "backup-snapshot-leftover"

type backupSnapshotLeftoverCompletion struct {
	vmID       string
	unresolved bool
}

// commandsOfVM lists the queued commands that must wait while Core drives the VM's leftover: all
// of the VM's, except an emergency power-off, which never waits for a snapshot.
func commandsOfVM(journal map[string]JournalEntry, vmID string) map[string]bool {
	if vmID == "" {
		return nil
	}
	waiting := map[string]bool{}
	for id, entry := range journal {
		if entry.Command == nil || managedCommandVMID(entry.Command) != vmID {
			continue
		}
		if power := entry.Command.Power; power != nil && (power.Action == "shutdown" || power.Action == "force-stop") {
			continue
		}
		waiting[id] = true
	}
	return waiting
}

// nextBackupSnapshotLeftover picks the VM whose backup snapshot operation a backup left
// unresolved and that Core can drive now, without waiting for the VM's next backup: this host
// owns the VM, and no snapshot or backup of it is queued, running or unresolved in the Core
// journal. retryAt holds when a VM may be driven again.
func nextBackupSnapshotLeftover(store *Store, engine *vmhost.ManagedEngine, now time.Time, retryAt map[string]time.Time) (protocol.VMCreateSpec, bool) {
	entries, err := os.ReadDir(filepath.Join(store.dir, backupSnapshotStepsDir))
	if err != nil {
		return protocol.VMCreateSpec{}, false
	}
	for _, file := range entries {
		runID, ok := strings.CutSuffix(file.Name(), ".json")
		if !ok {
			continue
		}
		step, err := loadBackupSnapshotStep(store, runID)
		if err != nil || !slices.ContainsFunc(step.Ops, backupSnapshotOpUnresolved) || now.Before(retryAt[step.VMID]) ||
			hasUnsettledSnapshot(store.State.Journal, step.VMID) || hasUnsettledBackup(restoreTargets(store, store.State.Journal, false), step.VMID) {
			continue
		}
		vm, err := engine.VMDefinition(step.VMID)
		if err != nil || vm.HostID != store.State.HostID || vm.ClusterID != store.State.ClusterID {
			continue
		}
		return vm, true
	}
	return protocol.VMCreateSpec{}, false
}

// cancelBackupSnapshotOp marks a pre-reservation backup snapshot operation as failed in its
// leftover step file so the background leftover driver does not re-drive it after VM deletion.
func cancelBackupSnapshotOp(store *Store, vmID, operationID, reason string) {
	entries, err := os.ReadDir(filepath.Join(store.dir, backupSnapshotStepsDir))
	if err != nil {
		return
	}
	for _, file := range entries {
		runID, ok := strings.CutSuffix(file.Name(), ".json")
		if !ok {
			continue
		}
		step, err := loadBackupSnapshotStep(store, runID)
		if err != nil || step.VMID != vmID {
			continue
		}
		changed := false
		for i := range step.Ops {
			if step.Ops[i].OperationID == operationID && backupSnapshotOpUnresolved(step.Ops[i]) {
				step.Ops[i].Status, step.Ops[i].Error = "failed", reason
				changed = true
			}
		}
		if !changed {
			continue
		}
		if !slices.ContainsFunc(step.Ops, backupSnapshotOpUnresolved) {
			_ = os.Remove(backupSnapshotStepPath(store, runID))
		} else {
			_ = saveBackupSnapshotStep(store, step)
		}
	}
}

// noteBackupRunSnapshot records the step's outcome on the run: the snapshot taken and, separately,
// a warning. The run's status is never touched. A run that cannot be written (the master is not
// writable) keeps nothing here; the catalog entry still carries the backup origin.
func noteBackupRunSnapshot(s *Store, runID, snapshotID, name, warning string) {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	run, err := loadClusterBackupRun(s, runID)
	if err != nil {
		log.Printf("backup %s: the snapshot outcome was not recorded: %v", runID, err)
		return
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID == s.State.HostID && requireClusterAuthorityWritable(s) != nil {
		return
	}
	before := run
	run.SnapshotID, run.SnapshotName, run.SnapshotError = snapshotID, name, resultError(warning)
	if reflect.DeepEqual(before, run) {
		return
	}
	run.UpdatedAt = time.Now().UTC()
	if err := saveClusterBackupRun(s, run); err != nil {
		log.Printf("backup %s: the snapshot outcome was not recorded: %v", runID, err)
	}
}
