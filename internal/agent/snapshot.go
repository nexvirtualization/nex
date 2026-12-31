// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var (
	ErrSnapshotInvalid        = errors.New("invalid snapshot request")
	ErrSnapshotConflict       = errors.New("this snapshot request conflicts with one still in progress")
	ErrSnapshotNotFound       = errors.New("snapshot operation not found for this VM")
	ErrSnapshotTargetNotFound = errors.New("this snapshot no longer exists for this VM")
	ErrSnapshotUnavailable    = errors.New("could not read snapshots on this host")
	// ErrSnapshotElsewhere refuses a VM that another host runs; unlike a conflict it is not "busy".
	ErrSnapshotElsewhere = errors.New("this VM runs on another host")
)

// snapshotRefusal is a refusal whose text is the operator's whole reason; it matches kind.
type snapshotRefusal struct {
	kind   error
	reason string
}

func (e snapshotRefusal) Error() string        { return e.reason }
func (e snapshotRefusal) Is(target error) bool { return target == e.kind }

// SnapshotRequest enters the same Store owner as Controller commands. A nil
// Command reads an operation, or the catalog when OperationID is empty.
type SnapshotRequest struct {
	VMID        string
	Command     *protocol.Command
	OperationID string
	Reply       chan SnapshotResponse // buffered once; a disconnected caller cannot block Run
}

type SnapshotResponse struct {
	Result    *protocol.Result
	Snapshots []protocol.ClusterVMSnapshot
	Err       error
}

func snapshotResult(id string, entry JournalEntry) *protocol.Result {
	return &protocol.Result{OperationID: id, Status: entry.Status, Error: entry.Error, ObservedAt: entry.ObservedAt}
}

func hasUnsettledSnapshot(journal map[string]JournalEntry, vmID string) bool {
	for _, entry := range journal {
		if entry.Command != nil && snapshotCommand(entry.Command.Kind) && (vmID == "" || !entry.Released && entry.Command.VM != nil && entry.Command.VM.ID == vmID) && (entry.Status == "pending" || entry.Status == "needs_attention") {
			return true
		}
	}
	return false
}

func snapshotNeedsAttention(journal map[string]JournalEntry, vmID string) bool {
	for _, entry := range journal {
		if entry.Command != nil && snapshotCommand(entry.Command.Kind) && !entry.Released && entry.Command.VM != nil && entry.Command.VM.ID == vmID && entry.Status == "needs_attention" {
			return true
		}
	}
	return false
}

func snapshotCommand(kind string) bool {
	return kind == "snapshot-create" || kind == "snapshot-revert" || kind == "snapshot-delete" || kind == "snapshot-clone"
}

func snapshotTargetCommand(kind string) bool {
	return kind == "snapshot-revert" || kind == "snapshot-delete" || kind == "snapshot-clone"
}

func executeStoppedSnapshot(ctx context.Context, dir string, identity State, cmd protocol.Command) (protocol.Result, error) {
	if cmd.VM == nil || identity.HostID == "" || cmd.VM.HostID != identity.HostID || cmd.VM.ClusterID != identity.ClusterID {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "This snapshot request was sent to the wrong host or cluster.", ObservedAt: time.Now().UTC()}, nil
	}
	entry := identity.Journal[cmd.OperationID]
	if entry.Order == 0 || entry.Command == nil || !reflect.DeepEqual(*entry.Command, cmd) {
		return protocol.Result{OperationID: cmd.OperationID}, errors.New("snapshot command has no matching durable admission order")
	}
	if isBulkSnapshotDelete(cmd) && entry.OrderSpan < uint64(len(cmd.Snapshot.SnapshotIDs)) {
		return protocol.Result{OperationID: cmd.OperationID}, errors.New("snapshot bulk delete command has insufficient reserved admission order span")
	}
	store := &Store{dir: dir, State: identity}
	result, err := runSnapshotOperation(ctx, store, vmhost.NewManaged(filepath.Join(dir, vmhost.JournalDir)), cmd, entry.Order)
	// The master learns a local VM's snapshot list from this host's inventory: send it now, not
	// at the worker's next tick, so the cluster's list matches the task that just ended.
	requestClusterVMInventory(store)
	return result, err
}

// runSnapshotOperation drives one snapshot operation on this host: confirms an unfinished
// journal is still this host's, resolves the target and the name, and runs the engine with the
// master's reservation. order is the owner operation order the reservation carries: the
// Core journal's admission order, or, for the snapshot step of a backup run, one of the orders
// that run keeps for itself.
func runSnapshotOperation(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
	began := time.Now()
	if isBulkSnapshotDelete(cmd) {
		return runBulkSnapshotDelete(ctx, store, engine, cmd, order)
	}
	if cmd.Kind == "snapshot-clone" && cloneReleased(store, cmd.OperationID) {
		// A clone that has read its copy no longer needs the VM or the point, only its registration.
		result, err := executeSnapshotClone(ctx, store, engine, cmd, order)
		if err == nil && result.Status == "needs_attention" {
			awaitSnapshotRedrive(ctx)
		}
		return result, err
	}
	identity := store.State
	reservation, unfinished := engine.SnapshotRedrive(cmd.OperationID)
	if !unfinished {
		vm := *cmd.VM
		if localDef, localErr := engine.VMDefinition(cmd.VM.ID); localErr == nil && localDef.HostID == identity.HostID && localDef.ClusterID == identity.ClusterID {
			vm = localDef
		}
		if len(vm.Disks) == 0 {
			if cmd.Kind == "snapshot-create" {
				return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "cannot take a snapshot of a VM with no disks", ObservedAt: time.Now().UTC()}, nil
			}
			if cloneCurrent(cmd) {
				if _, registered := journaledClone(engine, cmd.OperationID); !registered {
					return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "cannot clone a VM with no disks", ObservedAt: time.Now().UTC()}, nil
				}
			}
		}
	}
	// A local VM's snapshots are its owner's: reserved and settled in its journal, with no
	// master round trip. Any other VM's are the master's.
	local, err := localClusterVMSnapshotRecord(ctx, store, cmd.VM.ID)
	// Only a refused local VM's snapshots fail admission, and the refusal is for a new
	// operation: this host's own unfinished journal still runs, to resolve its native state.
	if err != nil && !unfinished {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: err.Error(), ObservedAt: time.Now().UTC()}, nil
	}
	isLocal := local != nil || err != nil
	// A journal this host left unfinished is driven only once the master confirms the
	// operation is still this host's: a move of the VM while it was down may have settled it.
	// A local VM cannot move without this host, so its journal needs no confirmation.
	if unfinished && !isLocal {
		if err := confirmClusterVMSnapshotRedrive(ctx, store, cmd.VM.ID, reservation); errors.Is(err, errSnapshotSettledElsewhere) {
			if err = engine.ArchiveSnapshotSettledElsewhere(ctx, cmd.OperationID); err != nil {
				return protocol.Result{OperationID: cmd.OperationID}, err
			}
			return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: errSnapshotSettledElsewhere.Error(), ObservedAt: time.Now().UTC()}, nil
		} else if err != nil {
			awaitSnapshotRedrive(ctx)
			return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: err.Error(), ObservedAt: time.Now().UTC()}, nil
		}
	}
	if cloneCurrent(cmd) {
		if early := prepareCloneFromCurrent(ctx, store, engine, cmd, order); early != nil {
			if early.Status == "needs_attention" {
				awaitSnapshotRedrive(ctx)
			}
			return *early, nil
		}
	}
	// The master drops a snapshot from its catalog once it settles the delete, so a
	// re-drive that only the owner's settlement is missing must keep its journaled target.
	if journaled, ok := engine.JournaledCommand(cmd.OperationID); ok && snapshotTargetCommand(cmd.Kind) && cmd.Snapshot != nil && cmd.Snapshot.Target == nil &&
		journaled.Snapshot != nil && journaled.Snapshot.Target != nil && journaled.Snapshot.SnapshotID == cmd.Snapshot.SnapshotID {
		cmd.Snapshot = journaled.Snapshot
	}
	if snapshotTargetCommand(cmd.Kind) && (cmd.Snapshot == nil || cmd.Snapshot.Target == nil) {
		if cmd.Snapshot == nil || !protocol.ValidSnapshotOperationID(cmd.Snapshot.SnapshotID) {
			return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "This request does not name a valid snapshot.", ObservedAt: time.Now().UTC()}, nil
		}
		snapshots, listErr := ListClusterVMSnapshots(ctx, store, cmd.VM.ID)
		if listErr != nil {
			return protocol.Result{OperationID: cmd.OperationID}, listErr
		}
		found := false
		for _, snapshot := range snapshots {
			if snapshot.ID == cmd.Snapshot.SnapshotID {
				descriptor := snapshot
				metadata := *cmd.Snapshot
				metadata.Target = &descriptor
				cmd.Snapshot = &metadata
				found = true
				break
			}
		}
		// A clone that already registered its VM no longer needs the point: executeSnapshotClone
		// goes on with no target, and fails when nothing was registered.
		if !found && cmd.Kind != "snapshot-clone" {
			return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: ErrSnapshotTargetNotFound.Error(), ObservedAt: time.Now().UTC()}, nil
		}
		if found && cmd.Snapshot.ValidFor(cmd.Kind) != nil {
			return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "The snapshot does not match this request. Refresh and try again.", ObservedAt: time.Now().UTC()}, nil
		}
	}
	if local, localErr := engine.VMDefinition(cmd.VM.ID); localErr == nil && local.HostID == identity.HostID && local.ClusterID == identity.ClusterID {
		cmd.VM = &local
	}
	if cmd.Kind == "snapshot-create" && cmd.Snapshot != nil && cmd.Snapshot.Name == "" {
		name, namedAt, nameErr := unnamedSnapshotName(ctx, store, engine, cmd)
		if nameErr != nil {
			// Nothing is journaled or captured yet. Run re-drives a needs_attention create, so
			// a cluster master that cannot be reached right now delays it instead of failing it.
			awaitSnapshotRedrive(ctx)
			return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: "No snapshot was taken because the cluster master's snapshot list could not be read: " + nameErr.Error(), ObservedAt: time.Now().UTC()}, nil
		}
		named := *cmd.Snapshot
		named.Name = name
		cmd.Snapshot = &named
		if !namedAt.IsZero() {
			ctx = vmhost.WithSnapshotCreatedAt(ctx, namedAt)
		}
	}
	if cmd.Kind == "snapshot-revert" {
		if early := prepareSnapshotRevert(ctx, store, engine, cmd, &order); early != nil {
			if early.Status == "needs_attention" {
				awaitSnapshotRedrive(ctx)
			}
			return *early, nil
		}
	}
	executionCtx, err := snapshotExecutionContext(ctx, store, engine, cmd)
	if err != nil {
		return protocol.Result{OperationID: cmd.OperationID}, err
	}
	var result protocol.Result
	settle := func(ctx context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
		return settleClusterVMSnapshotWithHistory(ctx, store, engine, evidence)
	}
	// The intent of each operation travels with its reservation, so a new owner can resolve it
	// from shared storage if this host dies before settling it.
	intentJournal := func(command protocol.Command) ([]byte, error) { return engine.SnapshotJournal(command.OperationID) }
	reserve := func(ctx context.Context, command protocol.Command, intent string, created time.Time, captured *protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
		journal, err := intentJournal(command)
		if err != nil {
			return protocol.ClusterVMRecoveryReservation{}, err
		}
		switch command.Kind {
		case "snapshot-revert":
			return ReserveClusterVMSnapshotRevert(ctx, store, command, order, intent, *captured, journal)
		case "snapshot-delete":
			return ReserveClusterVMSnapshotDelete(ctx, store, command, order, intent, journal)
		}
		return ReserveClusterVMSnapshot(ctx, store, command, order, intent, created, journal)
	}
	if isLocal {
		// The journal's settled entry is the record; the master adopts it from inventory.
		settle = func(context.Context, protocol.ClusterVMRecoveryEvidence) error { return nil }
		reserve = func(ctx context.Context, command protocol.Command, intent string, created time.Time, captured *protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
			return reserveLocalClusterVMSnapshot(ctx, store, command, order, intent, created, captured)
		}
	}
	switch cmd.Kind {
	case "snapshot-create":
		preparation := time.Since(began)
		var reserving, settling time.Duration
		result, err = engine.CreateStoppedSnapshot(executionCtx, cmd,
			func(ctx context.Context, command protocol.Command, intent string, created time.Time) (protocol.ClusterVMRecoveryReservation, error) {
				defer func(at time.Time) { reserving += time.Since(at) }(time.Now())
				return reserve(ctx, command, intent, created, nil)
			}, func(ctx context.Context, evidence protocol.ClusterVMRecoveryEvidence) error {
				defer func(at time.Time) { settling += time.Since(at) }(time.Now())
				return settle(ctx, evidence)
			})
		total := time.Since(began)
		reason := result.Error
		if err != nil {
			reason = err.Error()
		}
		log.Printf("snapshot %s of VM %s: %s %q after %s (preparation and compact admission %s, reservation %s, settlement %s, local capture and checks %s)",
			cmd.OperationID, cmd.VM.ID, result.Status, reason, total.Round(time.Millisecond), preparation.Round(time.Millisecond),
			reserving.Round(time.Millisecond), settling.Round(time.Millisecond), (total - preparation - reserving - settling).Round(time.Millisecond))
	case "snapshot-revert":
		result, err = engine.RevertStoppedSnapshot(executionCtx, cmd,
			func(ctx context.Context, command protocol.Command, intent string, captured protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
				return reserve(ctx, command, intent, time.Time{}, &captured)
			}, settle)
	case "snapshot-delete":
		result, err = engine.DeleteSnapshot(executionCtx, cmd,
			func(ctx context.Context, command protocol.Command, intent string) (protocol.ClusterVMRecoveryReservation, error) {
				return reserve(ctx, command, intent, time.Time{}, nil)
			}, settle)
	case "snapshot-clone":
		result, err = executeSnapshotClone(executionCtx, store, engine, cmd, order)
	default:
		return protocol.Result{OperationID: cmd.OperationID}, errors.New("unsupported snapshot operation")
	}
	if result.OperationID != cmd.OperationID {
		return protocol.Result{OperationID: cmd.OperationID}, errors.New("snapshot executor returned a mismatched operation identity")
	}
	if result.Status == "needs_attention" {
		awaitSnapshotRedrive(ctx)
	}
	return result, err
}

// snapshotRecoveryEvidence is the outcome this host's journal proves for a snapshot operation
// awaiting settlement, settledSnapshotEvidence the one it recorded once settled; tests replace
// them, as the proof reads libvirt.
var (
	snapshotRecoveryEvidence = (*vmhost.ManagedEngine).ClusterVMRecoveryEvidence
	settledSnapshotEvidence  = (*vmhost.ManagedEngine).SettledSnapshotEvidence
)

// hostVMSnapshotCatalog lists a VM's snapshots on its own host without the cluster master: a
// local VM's from this host's journal; any other from this host's copy of the cluster records,
// with a snapshot this host created or deleted applied, as the settlement does, when the records
// still show it pending. A VM another host owns is refused.
func hostVMSnapshotCatalog(ctx context.Context, s *Store, vmID string) ([]protocol.ClusterVMSnapshot, error) {
	if local, err := localClusterVMSnapshotRecord(ctx, s, vmID); err != nil || local != nil {
		if err != nil {
			return nil, err
		}
		return local.Snapshots, nil
	}
	records, conflicts, available, err := localClusterVMRecords(s)
	if err != nil {
		return nil, err
	}
	record, found := records[vmID]
	switch {
	case !available || slices.Contains(conflicts, vmID):
		return nil, errors.New("this host has no current copy of the cluster records")
	case !found:
		return nil, errors.New("the cluster records do not hold VM " + vmID)
	case record.HostID != s.State.HostID:
		return nil, errors.New("VM " + vmID + " is on host " + record.HostID + "; ask that host")
	}
	if err := validateClusterVMSnapshotCatalog(record); err != nil {
		return nil, err
	}
	snapshots := slices.Clone(record.Snapshots)
	if pending := record.PendingRecovery; pending != nil && pending.OwnerHostID == s.State.HostID {
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		evidence, err := snapshotRecoveryEvidence(engine, ctx, *pending)
		if err != nil {
			// The master settled it after the replica was taken; the journal keeps the outcome.
			evidence, err = settledSnapshotEvidence(engine, *pending)
		}
		switch {
		case err != nil || evidence.Outcome != "completed":
		case pending.Kind == "snapshot-create":
			snapshots = append(snapshots, *evidence.Snapshot)
		case pending.Kind == "snapshot-delete":
			snapshots = slices.DeleteFunc(snapshots, func(p protocol.ClusterVMSnapshot) bool { return p.ID == pending.TargetSnapshotID })
		}
	}
	if snapshots == nil {
		snapshots = []protocol.ClusterVMSnapshot{}
	}
	return snapshots, nil
}

// snapshotNameClock is the time an unnamed snapshot is named after; tests replace it.
var snapshotNameClock = func() time.Time { return time.Now().UTC() }

// uniqueSnapshotName names a snapshot after its capture time, with second precision, behind
// prefix, and appends " (2)", " (3)"... when the VM already has that name.
func uniqueSnapshotName(prefix string, snapshots []protocol.ClusterVMSnapshot) string {
	return uniqueSnapshotNameAt(prefix, snapshotNameClock(), snapshots)
}

func uniqueSnapshotNameAt(prefix string, at time.Time, snapshots []protocol.ClusterVMSnapshot) string {
	base := prefix + at.Format("2006-01-02 15:04:05") + " UTC"
	name := base
	for n := 2; clusterVMSnapshotNameExists(snapshots, name); n++ {
		name = base + " (" + strconv.Itoa(n) + ")"
	}
	return name
}

// unnamedSnapshotName names a create that carries no name, and returns the instant the name was
// taken from so the point's created time can be the same one. The name Core chose first is fixed
// in the managed journal, so an exact retry or re-drive returns the same one, and a zero time:
// the journal already holds that point's created time.
func unnamedSnapshotName(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, cmd protocol.Command) (string, time.Time, error) {
	if journaled, ok := engine.JournaledCommand(cmd.OperationID); ok && journaled.Snapshot != nil && journaled.Snapshot.Name != "" {
		return journaled.Snapshot.Name, time.Time{}, nil
	}
	snapshots, err := ListClusterVMSnapshots(ctx, store, cmd.VM.ID)
	if err != nil {
		return "", time.Time{}, err
	}
	at := snapshotNameClock()
	return uniqueSnapshotNameAt("", at, snapshots), at, nil
}

var snapshotRedriveDelay = 5 * time.Second

// awaitSnapshotRedrive spaces the drives of a needs_attention snapshot: Run re-drives one as
// soon as its drive returns, and an unreachable cluster master must not be hammered.
func awaitSnapshotRedrive(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(snapshotRedriveDelay):
	}
}

// errSnapshotSettledElsewhere is a snapshot operation this host had reserved that the cluster
// master settled without it.
var errSnapshotSettledElsewhere = errors.New("the cluster master settled this snapshot operation without this host: the VM was moved while this host was down, and the move finished or undid the operation from shared storage; the VM's snapshot list shows the outcome")

// confirmClusterVMSnapshotRedrive asks the cluster master, before this host drives a snapshot operation
// it journaled earlier, whether the operation is still its own to finish. reservation is the
// master's reservation the journal holds, nil for a local intent, which only replays its exact
// reservation request. A reservation no longer pending for this host was settled elsewhere: a
// relocation resolved it from shared storage while this host was down. A move recorded on the
// master may be resolving it now, so the drive waits; so does one the master cannot answer.
func confirmClusterVMSnapshotRedrive(ctx context.Context, s *Store, vmID string, reservation *protocol.ClusterVMRecoveryReservation) error {
	catalog, err := readClusterVMSnapshotCatalog(ctx, s, vmID)
	switch {
	case err != nil:
		return errors.New("the cluster master cannot confirm that VM " + vmID + "'s snapshot operation is still this host's to finish: " + err.Error())
	case catalog.OwnerHostID == "":
		return errors.New("the cluster master does not report VM " + vmID + "'s owner, so it cannot confirm that the snapshot operation is still this host's to finish; it does once it holds the cluster's current authority and runs this Nex Core version")
	case reservation != nil && (catalog.OwnerHostID != s.State.HostID || catalog.PendingRecovery == nil || *catalog.PendingRecovery != *reservation):
		return errSnapshotSettledElsewhere
	case catalog.Moving:
		return errors.New("VM " + vmID + " is being moved; its snapshot operation waits until the move finishes")
	}
	return nil
}

// driveSnapshot is the background drive of one snapshot operation; tests replace it.
var driveSnapshot = executeStoppedSnapshot

func executeSnapshotMetadata(ctx context.Context, store *Store, cmd protocol.Command) (protocol.Result, error) {
	observed := time.Now().UTC()
	if cmd.VM == nil || cmd.Snapshot == nil || cmd.Snapshot.ValidFor("snapshot-metadata") != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "This snapshot change is not valid.", ObservedAt: observed}, nil
	}
	_, err := UpdateClusterVMSnapshotMetadata(ctx, store, cmd.VM.ID, cmd.Snapshot.SnapshotID, cmd.Snapshot.Name, cmd.Snapshot.Description)
	if err != nil {
		status := "failed"
		if errors.Is(err, ErrSnapshotMetadataPending) {
			status = "needs_attention"
		}
		return protocol.Result{OperationID: cmd.OperationID, Status: status, Error: err.Error(), ObservedAt: observed}, nil
	}
	return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: observed}, nil
}

func snapshotExecutionContext(ctx context.Context, store *Store, engine *vmhost.ManagedEngine, command protocol.Command) (context.Context, error) {
	if command.Kind != "snapshot-revert" {
		return clusterVMExecutionContextWithLeaseResources(ctx, store, *command.VM, false)
	}
	if command.Snapshot == nil || command.Snapshot.Target == nil {
		return nil, errors.New("snapshot revert target is unavailable")
	}
	captured, err := engine.SnapshotCapturedSpec(*command.Snapshot.Target)
	if err != nil {
		return nil, err
	}
	storage, checks := engine.AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil, errors.New("managed storage state is unavailable")
	}
	byID := make(map[string]protocol.StorageRegistration, len(storage))
	for _, registration := range storage {
		byID[registration.ID] = registration
	}
	for _, spec := range []protocol.VMCreateSpec{*command.VM, captured} {
		for _, disk := range spec.Disks {
			if _, ok := byID[disk.StorageID]; !ok {
				return nil, errors.New("snapshot revert storage dependency is unavailable")
			}
		}
	}
	ctx, err = clusterVMExecutionContext(ctx, store, *command.VM)
	if err != nil {
		return nil, err
	}
	return clusterVMExecutionContext(ctx, store, captured)
}

// acceptSnapshotRequest runs only on Run's Store-owning goroutine. Accepted
// commands outlive the HTTP connection and reuse the existing durable queue.
func acceptSnapshotRequest(ctx context.Context, s *Store, request SnapshotRequest) SnapshotResponse {
	if !uuidLike(request.VMID) {
		return SnapshotResponse{Err: ErrSnapshotInvalid}
	}
	if request.Command == nil {
		if request.OperationID == "" {
			work, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			snapshots, err := ListClusterVMSnapshots(work, s, request.VMID)
			if err != nil {
				return SnapshotResponse{Err: ErrSnapshotUnavailable}
			}
			return SnapshotResponse{Snapshots: snapshots}
		}
		entry, ok := s.State.Journal[request.OperationID]
		if !ok || entry.Command == nil || !snapshotCommand(entry.Command.Kind) || entry.Command.VM == nil || entry.Command.VM.ID != request.VMID {
			return SnapshotResponse{Err: ErrSnapshotNotFound}
		}
		return SnapshotResponse{Result: snapshotResult(request.OperationID, entry)}
	}
	cmd := request.Command
	if request.OperationID != "" || !snapshotCommand(cmd.Kind) || !protocol.ValidSnapshotOperationID(cmd.OperationID) || !validSnapshotAdmissionRequest(cmd) {
		return SnapshotResponse{Err: ErrSnapshotInvalid}
	}
	if old, ok := s.State.Journal[cmd.OperationID]; ok {
		if old.Command == nil || old.Command.Kind != cmd.Kind || old.Command.VM == nil || old.Command.VM.ID != request.VMID || !sameSnapshotRequest(old.Command.Snapshot, cmd.Snapshot, cmd.Kind) {
			return SnapshotResponse{Err: snapshotRefusal{ErrSnapshotConflict, "operation ID " + cmd.OperationID + " was already used for a different request; use a new ID"}}
		}
		if old.Status == "needs_attention" {
			// Re-enter the exact retained native journal for observation. The
			// executor may settle evidence, but must never repeat an uncertain effect.
			old.Status, old.Error = "pending", ""
			s.State.Journal[cmd.OperationID] = old
			if err := s.Save(); err != nil {
				return SnapshotResponse{Err: persistenceError{err}}
			}
		}
		return SnapshotResponse{Result: snapshotResult(cmd.OperationID, old)}
	}
	if snapshotTargetCommand(cmd.Kind) && !isBulkSnapshotDelete(*cmd) && cmd.Snapshot.SnapshotID == cmd.OperationID {
		return SnapshotResponse{Err: ErrSnapshotInvalid}
	}
	if pendingVMCommand(restoreTargets(s, s.State.Journal, false), request.VMID) != "" || hasUnsettledSnapshot(s.State.Journal, request.VMID) {
		return SnapshotResponse{Err: ErrSnapshotConflict}
	}
	metadata := *cmd.Snapshot
	metadata.SnapshotIDs = slices.Clone(cmd.Snapshot.SnapshotIDs)
	// A clone of the VM's current state takes its point when it runs.
	if snapshotTargetCommand(cmd.Kind) && !isBulkSnapshotDelete(*cmd) && !cloneCurrent(*cmd) {
		work, cancel := context.WithTimeout(ctx, 10*time.Second)
		snapshots, err := ListClusterVMSnapshots(work, s, request.VMID)
		cancel()
		if err != nil {
			return SnapshotResponse{Err: ErrSnapshotUnavailable}
		}
		found := false
		for _, snapshot := range snapshots {
			if snapshot.ID == metadata.SnapshotID {
				descriptor := snapshot
				metadata.Target = &descriptor
				found = true
				break
			}
		}
		if !found {
			return SnapshotResponse{Err: ErrSnapshotTargetNotFound}
		}
		if metadata.ValidFor(cmd.Kind) != nil {
			return SnapshotResponse{Err: ErrSnapshotInvalid}
		}
	}
	vm, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).VMDefinition(request.VMID)
	if err != nil || vm.HostID != s.State.HostID || vm.ClusterID != s.State.ClusterID || s.State.HostID == "" {
		if records, _, _, err := localClusterVMRecords(s); err == nil {
			if record, ok := records[request.VMID]; ok && record.HostID != s.State.HostID {
				return SnapshotResponse{Err: snapshotRefusal{ErrSnapshotElsewhere, cmp.Or(record.Spec.Name, request.VMID) + " runs on " + memberHostName(s, record.HostID) + "; send the request to that host"}}
			}
		}
		return SnapshotResponse{Err: ErrSnapshotUnavailable}
	}
	if len(vm.Disks) == 0 {
		if cmd.Kind == "snapshot-create" {
			return SnapshotResponse{Err: fmt.Errorf("%w: cannot take a snapshot of a VM with no disks", ErrSnapshotInvalid)}
		}
		if cloneCurrent(*cmd) {
			return SnapshotResponse{Err: fmt.Errorf("%w: cannot clone a VM with no disks", ErrSnapshotInvalid)}
		}
	}
	if cmd.Kind == "snapshot-create" && cmd.Snapshot != nil {
		if gate := snapshotAdmissionPowerGate(s, request.VMID); gate != nil {
			return SnapshotResponse{Err: gate}
		}
	}
	accepted := protocol.Command{OperationID: cmd.OperationID, Kind: cmd.Kind, VM: &vm, Snapshot: &metadata}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{accepted}}); err != nil {
		return SnapshotResponse{Err: persistenceError{err}}
	}
	return SnapshotResponse{Result: snapshotResult(cmd.OperationID, s.State.Journal[cmd.OperationID])}
}

// snapshotAdmissionPowerGate refuses a create when the durable cluster owner power state, if
// this host holds it, is one no capture exists for.
func snapshotAdmissionPowerGate(s *Store, vmID string) error {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil // Feasible only when durable owner state is readable.
	}
	record, ok := state.VMs[vmID]
	if !ok || record.State == "running" || record.State == "defined" || record.State == "stopped" {
		return nil
	}
	return ErrSnapshotConflict
}

func sameSnapshotRequest(stored, incoming *protocol.VMSnapshotRequest, kind string) bool {
	if stored == nil || incoming == nil {
		return false
	}
	if snapshotTargetCommand(kind) {
		return stored.SnapshotID == incoming.SnapshotID && slices.Equal(stored.SnapshotIDs, incoming.SnapshotIDs) &&
			reflect.DeepEqual(stored.Clone, incoming.Clone) &&
			stored.StopFirst == incoming.StopFirst && stored.SafetySnapshot == incoming.SafetySnapshot
	}
	return reflect.DeepEqual(stored, incoming)
}

func validSnapshotAdmissionRequest(command *protocol.Command) bool {
	if command == nil || command.Snapshot == nil {
		return false
	}
	if isBulkSnapshotDelete(*command) {
		return command.Snapshot.ValidBulkDelete() == nil && !slices.Contains(command.Snapshot.SnapshotIDs, command.OperationID)
	}
	if snapshotTargetCommand(command.Kind) {
		return protocol.ValidSnapshotOperationID(command.Snapshot.SnapshotID) && len(command.Snapshot.SnapshotIDs) == 0 && command.Snapshot.Target == nil &&
			command.Snapshot.Name == "" && command.Snapshot.Description == "" &&
			(command.Kind == "snapshot-clone") == (command.Snapshot.Clone != nil) && (command.Snapshot.Clone == nil || command.Snapshot.Clone.Valid() == nil)
	}
	// The backup origin is taken inside a backup run, never admitted as a command.
	return command.Snapshot.Origin != protocol.SnapshotOriginBackup && command.Snapshot.ValidFor(command.Kind) == nil
}
