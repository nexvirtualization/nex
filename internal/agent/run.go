// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/version"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"log"
	"maps"
	"math"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

type persistenceError struct{ error }

// commandJournalCap bounds the local command journal; the engine's journal/ holds the
// same number of entries.
const commandJournalCap = 10000

// restoreReconcileBackoff is how long a restore as new or restore over a VM that still needs
// attention waits before Core drives it again, so every such restore gets its turn.
var restoreReconcileBackoff = 30 * time.Second

// catalogAttentionResult is a catalog command's outcome when it did not start or did not finish.
func catalogAttentionResult(operationID string, response BackupResponse) protocol.Result {
	if response.Result != nil {
		return *response.Result
	}
	result := protocol.Result{OperationID: operationID, Status: "needs_attention", Error: "Rebuilding the backup list needs attention.", ObservedAt: time.Now().UTC()}
	if response.Err != nil {
		result.Error = response.Err.Error()
	}
	return result
}

var peerBackupRequests sync.Map // *Store -> chan BackupRequest

var peerSnapshotRequests sync.Map // *Store -> chan SnapshotRequest, the cluster master's scheduled snapshot work

type preparedBackupRequest struct {
	request    BackupRequest
	journalID  string
	repository *protocol.BackupRepository
	err        error
	response   *BackupResponse
	finish     func()
}

type completedBackupCatalog struct {
	command  protocol.Command
	response BackupResponse
}

type directPeerBackupCompletion struct {
	peer peerBackupCompletion
}

// localBackupCompletion is what a local backup or restore came to. Without a result status it is
// the outcome of an attempt to start it: it started, or what it waits for.
type localBackupCompletion struct {
	managedCompletion
	stopped bool // its worker returned
	waits   string
}

func backupNeedsPreparation(request BackupRequest) bool {
	if request.PeerRepository != nil {
		return true
	}
	return request.Command != nil && (request.Command.Kind == "backup-repository-register" || request.Command.Kind == "backup-repository-test")
}

func prepareBackupRequestRepository(ctx context.Context, s *Store, request BackupRequest, repo protocol.BackupRepository) (protocol.BackupRepository, error) {
	if request.PeerRepository != nil {
		repo.SMBIdentity = request.PeerSMBIdentity
		return prepareBackupRepositoryForAdoption(ctx, s, repo, request.RepositoryMutation)
	}
	return prepareBackupRepositoryForRegistration(ctx, s, repo, request.Command.OperationID, request.Command.ReplaceRepository, request.RepositoryMutation)
}

func cleanupAbandonedBackupPreparation(s *Store, completion preparedBackupRequest) error {
	cmd := completion.request.Command
	if cmd == nil || cmd.Kind != "backup-repository-register" {
		return nil
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil {
		return err
	}
	if receipt.Status == "succeeded" {
		return nil
	}
	response := BackupResponse{Result: &protocol.Result{
		OperationID: cmd.OperationID, Status: "needs_attention",
		Error:      "Preparing the backup repository stopped before it was saved. Check the destination before trying again.",
		ObservedAt: time.Now().UTC(),
	}}
	if completion.response != nil {
		response = *completion.response
	} else if completion.err != nil {
		response = backupRegistrationFailure(*cmd, completion.err)
	} else if completion.repository != nil && completion.request.PreviousRepository != nil {
		completion.request.PreparedRepository = completion.repository
		work, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		rollbackErr := rollbackBackupRepositoryRegistration(work, s, completion.request)
		cancel()
		response = backupRegistrationFailure(*cmd, errors.Join(context.Canceled, rollbackErr))
	}
	response = settleBackupMetadataResponse(s, *cmd, receipt, response)
	var persistErr persistenceError
	if errors.As(response.Err, &persistErr) {
		return persistErr
	}
	return nil
}

func terminalBackupMetadataResponse(s *Store, request BackupRequest) (BackupResponse, bool) {
	if request.Command == nil || request.Command.Kind != "backup-repository-register" {
		return BackupResponse{}, false
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, request.Command.OperationID)
	if err != nil {
		return BackupResponse{}, false
	}
	intent, err := backupMetadataIntent(*request.Command)
	if err != nil || receipt.Kind != request.Command.Kind || receipt.IntentSHA256 != intent {
		return BackupResponse{Err: ErrBackupConflict}, true
	}
	if receipt.Status == "pending" {
		return BackupResponse{}, false
	}
	response := BackupResponse{Result: &protocol.Result{OperationID: receipt.OperationID, Status: receipt.Status, Error: receipt.Error, ObservedAt: receipt.ObservedAt}}
	if receipt.Kind == "backup-repository-register" && receipt.Status == "succeeded" && request.Command.BackupRepository != nil {
		repo, err := GetClusterBackupRepository(s, request.Command.BackupRepository.ID)
		if err == nil {
			response.Repository = &repo
		} else if !errors.Is(err, ErrBackupRepoNotFound) {
			response.Err = err
		}
	}
	return response, true
}

func peerBackupRequest(ctx context.Context, s *Store, request BackupRequest) (BackupResponse, error) {
	queue, ok := peerBackupRequests.Load(s)
	if !ok {
		return BackupResponse{}, ErrBackupUnavailable
	}
	request.Reply = make(chan BackupResponse, 1)
	select {
	case queue.(chan BackupRequest) <- request:
	case <-ctx.Done():
		return BackupResponse{}, ctx.Err()
	}
	select {
	case response := <-request.Reply:
		return response, nil
	case <-ctx.Done():
		return BackupResponse{}, ctx.Err()
	}
}

// peerSnapshotRequest hands a request from the cluster master's peer call to Run's snapshot queue.
func peerSnapshotRequest(ctx context.Context, s *Store, request SnapshotRequest) (SnapshotResponse, error) {
	queue, ok := peerSnapshotRequests.Load(s)
	if !ok {
		return SnapshotResponse{}, ErrSnapshotUnavailable
	}
	request.Reply = make(chan SnapshotResponse, 1)
	select {
	case queue.(chan SnapshotRequest) <- request:
	case <-ctx.Done():
		return SnapshotResponse{}, ctx.Err()
	}
	select {
	case response := <-request.Reply:
		return response, nil
	case <-ctx.Done():
		return SnapshotResponse{}, ctx.Err()
	}
}

type transientResultQueue[T any] struct {
	sync.Mutex
	byStore map[*Store][]T
	limit   int
}

func newTransientResultQueue[T any](limit int) transientResultQueue[T] {
	return transientResultQueue[T]{byStore: map[*Store][]T{}, limit: limit}
}

func (q *transientResultQueue[T]) drain(s *Store) []T {
	q.Lock()
	defer q.Unlock()
	out := q.byStore[s]
	delete(q.byStore, s)
	return out
}

func (q *transientResultQueue[T]) append(s *Store, results []T) {
	q.Lock()
	defer q.Unlock()
	room := q.limit - len(q.byStore[s])
	if room <= 0 {
		return
	}
	if len(results) > room {
		results = results[:room]
	}
	q.byStore[s] = append(q.byStore[s], results...)
}

var transientStorageDiscoveries = newTransientResultQueue[protocol.StorageDiscoveryResult](128)

// The probe forks the native inspection helper, so the answer is cached rather than
// repeated on every report. It only gates an optional capability, so 30s staleness is safe.
const iscsiInspectionProbeTTL = 30 * time.Second

var (
	iscsiInspectionProbe = vmhost.ISCSIInspectionAvailable
	sharedLVMAvailable   = vmhost.SharedLVMAvailable
	multipathAvailable   = vmhost.MultipathAvailable
	iscsiInspectionNow   = time.Now
	iscsiInspectionMu    sync.Mutex
	iscsiInspectionAt    time.Time
	iscsiInspectionOK    bool
)

func storageISCSIInspectionAvailable(ctx context.Context) bool {
	iscsiInspectionMu.Lock()
	defer iscsiInspectionMu.Unlock()
	if now := iscsiInspectionNow(); iscsiInspectionAt.IsZero() || now.Sub(iscsiInspectionAt) >= iscsiInspectionProbeTTL || now.Before(iscsiInspectionAt) {
		ok := iscsiInspectionProbe(ctx)
		if ctx.Err() != nil {
			return iscsiInspectionOK
		}
		iscsiInspectionOK, iscsiInspectionAt = ok, now
	}
	return iscsiInspectionOK
}

// transientClusterResults answers the Controller's brokered cluster requests on the next report.
// Nothing here is durable: the master's own offer record is the authority.
var transientClusterResults = newTransientResultQueue[protocol.ClusterResult](32)

// maxReportedMedia is the most ISOs a report carries; a Controller refuses a report with more.
const maxReportedMedia = 10000

// reportedMedia cuts a library too large for one report short; the cut copy claims no complete
// scan, so nothing is pruned.
func reportedMedia(managed *protocol.ManagedState) *protocol.ManagedState {
	if managed == nil || len(managed.Media) <= maxReportedMedia {
		return managed
	}
	copy := *managed
	copy.Media, copy.MediaScannedStorages = managed.Media[:maxReportedMedia], nil
	return &copy
}

type RunConfig struct {
	Heartbeat, ProbeInterval, ProbeTimeout time.Duration
	SnapshotRequests                       <-chan SnapshotRequest
	BackupRequests                         <-chan BackupRequest
	ClusterCommands                        <-chan ClusterCommandRequest
	history                                *usageHistory // set by Run; answers stats channels
	// Set by Run: the Controller connection a wake request may use, and the request for an
	// early report.
	wake       *atomic.Pointer[State]
	reportSoon chan struct{}
}

// ApplianceJournalDir is the local appliance engine's deploy journal (nex-core-local's
// data directory plus /vmhost). Its deployments are reported as this host's appliances.
// The packaged default matches nex-core-local's default data directory; nex-core-local
// itself sets it from its configuration before starting the embedded agent.
var ApplianceJournalDir = "/var/lib/nex/core-local/vmhost"

// ClusterPeerListen is the address this host's Core-to-Core peer listener is bound to, which
// is also the origin the master hands a joining host. The commands set it from their
// --cluster-peer-listen flag before starting the agent.
var ClusterPeerListen = ":" + strconv.Itoa(protocol.DefaultClusterPeerPort)

const (
	journalPruneRetainCount = 500
	journalPruneRoutineAge  = 24 * time.Hour
	journalPrunePressureCap = 2000
	journalPrunePressureAge = 1 * time.Hour
	journalPruneBurstCap    = 4000
	journalPruneBurstAge    = 5 * time.Minute
)

func completeJournal(s *Store, inv *protocol.Inventory, timeout time.Duration) bool {
	changed := reconcileClusterPromotionJournal(s)
	changed = reconcileClusterVMMigrationJournal(s) || changed
	for id, e := range s.State.Journal {
		if e.Status != "pending" || (e.Command != nil && managedCommand(e.Command.Kind)) {
			continue
		}
		if inv != nil && inv.ObservedAt.After(e.RequestedAt) {
			e.Status = "succeeded"
			e.ObservedAt = inv.ObservedAt
			s.State.Journal[id] = e
			changed = true
		} else if time.Since(e.RequestedAt) > timeout {
			e.Status = "failed"
			e.Error = "This host did not report fresh details in time."
			e.ObservedAt = time.Now().UTC()
			s.State.Journal[id] = e
			changed = true
		}
	}
	return changed
}

// A move or confirmation can settle durably before its worker result reaches the heartbeat owner.
// Recover that receipt here, where the journal is owned and reports retransmit it.
func reconcileClusterVMMigrationJournal(s *Store) bool {
	var state clusterVMState
	changed := false
	for id, entry := range s.State.Journal {
		cmd := entry.Command
		if entry.Status != "pending" && entry.Status != "running" && entry.Status != "needs_attention" ||
			cmd == nil || cmd.OperationID != id || cmd.Kind != "cluster-migrate" || !cmd.Cluster.IsVMMigration() ||
			cmd.Cluster.Migrate == nil || cmd.Cluster.Membership.MasterHostID != s.State.HostID {
			continue
		}
		if state.VMs == nil {
			clusterVMMu.Lock()
			loaded, err := loadClusterVMs(s)
			clusterVMMu.Unlock()
			if err != nil {
				return changed
			}
			state = loaded
		}
		if cmd.Cluster.Action == protocol.ClusterVMMigrateConfirmAction {
			receipt, ok := state.MigrationConfirmations[id]
			if !ok {
				continue
			}
			intent, err := clusterVMMigrationConfirmationIntent(s, *cmd)
			if err != nil {
				continue
			}
			if confirmedAt, err := receipt.durableReplay(s.dir, intent); err == nil {
				entry.Status, entry.Error, entry.ObservedAt, entry.Acknowledged = "succeeded", "", confirmedAt, false
				s.State.Journal[id] = entry
				changed = true
			}
			continue
		}
		record, ok := state.VMs[cmd.Cluster.Migrate.VMID]
		last := record.LastMigration
		if !ok || record.VMID != cmd.Cluster.Migrate.VMID || record.ClusterID != s.State.ClusterID ||
			last == nil || last.OperationID != id || last.Status != "failed" && last.Status != "succeeded" {
			continue
		}
		if pending := record.PendingMigration; pending != nil && pending.OperationID == id {
			// Cutover records success before activation and manifest confirmation.
			// Only failed abort cleanup is already terminal while this move remains.
			if last.Status != "failed" || pending.Stage != clusterVMMigrateAbortTarget {
				continue
			}
		}
		entry.Status, entry.Error, entry.ObservedAt, entry.Acknowledged = last.Status, last.Error, time.Now().UTC(), false
		s.State.Journal[id] = entry
		changed = true
	}
	return changed
}

// pruneJournal compacts settled terminal command journal entries once the journal
// exceeds journalPruneRetainCount, while preserving every active dependency,
// journal/ receipt, host-power expiry window, join-abandon fence, and unsettled
// backup run. It advances s.State.LastOrder before deleting any entry so admission
// order never regresses across pruning or restart.
func pruneJournal(s *Store, now time.Time) bool {
	if len(s.State.Journal) <= journalPruneRetainCount {
		return false
	}
	minAge := journalPruneRoutineAge
	if len(s.State.Journal) > journalPruneBurstCap {
		minAge = journalPruneBurstAge
	} else if len(s.State.Journal) > journalPrunePressureCap {
		minAge = journalPrunePressureAge
	}
	unsettledDeps := map[string]struct{}{}
	for _, e := range s.State.Journal {
		if e.Status == "succeeded" || e.Status == "failed" {
			continue
		}
		if e.AfterOperationID != "" {
			unsettledDeps[e.AfterOperationID] = struct{}{}
		}
		if e.Command != nil && e.Command.Power != nil && e.Command.Power.AfterOperationID != "" {
			unsettledDeps[e.Command.Power.AfterOperationID] = struct{}{}
		}
	}
	type pruneCandidate struct {
		id        string
		settledAt time.Time
		order     uint64
		endOrder  uint64
		burstOK   bool
		isBackup  bool
	}
	candidates := make([]pruneCandidate, 0, len(s.State.Journal))
	hasOldEnough := false
	for id, e := range s.State.Journal {
		if e.Status != "succeeded" && e.Status != "failed" {
			continue
		}
		if !e.PeerDispatched && !e.Acknowledged {
			continue
		}
		isBackup := e.Command != nil && backupCommand(e.Command.Kind)
		// Members do not store master backup/runs records, and master observe treats
		// 404 as proof the member never started the backup/restore. Never prune PeerDispatched
		// backup/restore entries without an explicit master acknowledgement protocol.
		if e.PeerDispatched && isBackup {
			continue
		}
		if _, protected := unsettledDeps[id]; protected {
			continue
		}
		settledAt := e.ObservedAt
		if settledAt.IsZero() {
			settledAt = e.RequestedAt
		}
		if settledAt.IsZero() {
			continue
		}
		if e.JoinAbandoned && now.Sub(settledAt) < journalPruneRoutineAge {
			continue
		}
		if e.Command != nil && e.Command.Cluster != nil && !e.Command.Cluster.PowerExpiresAt.IsZero() && now.Before(e.Command.Cluster.PowerExpiresAt) {
			continue
		}
		age := now.Sub(settledAt)
		burstOK := e.Status == "succeeded" && !e.JoinAbandoned
		if age >= journalPruneRoutineAge ||
			(minAge <= journalPrunePressureAge && age >= journalPrunePressureAge) ||
			(minAge <= journalPruneBurstAge && age >= journalPruneBurstAge && burstOK) {
			hasOldEnough = true
		}
		candidates = append(candidates, pruneCandidate{
			id:        id,
			settledAt: settledAt,
			order:     e.Order,
			endOrder:  journalEntryEndOrder(e),
			burstOK:   burstOK,
			isBackup:  isBackup,
		})
	}
	if len(candidates) <= journalPruneRetainCount || !hasOldEnough {
		return false
	}
	managedFiles := map[string]struct{}{}
	dirEntries, err := os.ReadDir(filepath.Join(s.dir, vmhost.JournalDir))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return false
		}
	} else {
		for _, de := range dirEntries {
			managedFiles[de.Name()] = struct{}{}
		}
	}
	if len(managedFiles) > 0 {
		filtered := candidates[:0]
		for _, c := range candidates {
			if _, protected := managedFiles[c.id+".json"]; protected {
				continue
			}
			filtered = append(filtered, c)
		}
		candidates = filtered
	}
	if len(candidates) <= journalPruneRetainCount {
		return false
	}
	slices.SortFunc(candidates, func(a, b pruneCandidate) int {
		if !a.settledAt.Equal(b.settledAt) {
			if a.settledAt.Before(b.settledAt) {
				return -1
			}
			return 1
		}
		if a.order != b.order {
			if a.order < b.order {
				return -1
			}
			return 1
		}
		return strings.Compare(a.id, b.id)
	})
	prunable := candidates[:len(candidates)-journalPruneRetainCount]
	pruned := false
	for _, c := range prunable {
		age := now.Sub(c.settledAt)
		switch {
		case age >= journalPruneRoutineAge:
		case len(s.State.Journal) > journalPrunePressureCap && age >= journalPrunePressureAge:
		case len(s.State.Journal) > journalPruneBurstCap && age >= journalPruneBurstAge && c.burstOK:
		default:
			continue
		}
		if c.isBackup {
			run, runErr := loadClusterBackupRun(s, c.id)
			if runErr != nil {
				if !errors.Is(runErr, os.ErrNotExist) {
					continue
				}
			} else if run.Status == "pending" || run.Status == "needs_attention" {
				continue
			}
		}
		s.State.LastOrder = max(s.State.LastOrder, c.endOrder)
		delete(s.State.Journal, c.id)
		pruned = true
	}
	return pruned
}

func applyResponse(s *Store, r protocol.ReportResponse) error {
	return applyResponseWithPeer(s, r, false)
}

func applyResponseWithPeer(s *Store, r protocol.ReportResponse, peer bool) error {
	order := s.State.LastOrder
	for _, entry := range s.State.Journal {
		order = max(order, journalEntryEndOrder(entry))
	}
	changed := false
	ackedOrAdmitted := false
	for _, id := range r.AcknowledgedResults {
		e, ok := s.State.Journal[id]
		if ok && e.Status != "pending" && !e.Acknowledged {
			e.Acknowledged = true
			s.State.Journal[id] = e
			changed = true
			ackedOrAdmitted = true
		}
	}
	for _, cmd := range r.Commands {
		if cmd.OperationID == "" || len(cmd.OperationID) > 128 {
			return errors.New("invalid controller command ID")
		}
		cmd = withVMFolder(s, cmd)
		if old, ok := s.State.Journal[cmd.OperationID]; ok {
			if old.JoinAbandoned && cmd.Kind == "cluster-join" && cmd.Cluster != nil && cmd.Cluster.MemberHostID == s.State.HostID {
				// A delayed delivery cannot revive an operation fenced before it started.
				continue
			}
			a, _ := json.Marshal(old.Command)
			b, _ := json.Marshal(cmd)
			if string(a) != string(b) {
				if old.Command != nil && old.Command.Kind == protocol.BackupKindBackupNow && cmd.Kind == protocol.BackupKindPolicyRunNow {
					run, runErr := loadClusterBackupRun(s, cmd.OperationID)
					if runErr == nil && run.Kind == cmd.Kind && cmd.BackupPolicy != nil && cmd.VM != nil &&
						run.PolicyID == cmd.BackupPolicy.ID && run.VMID == cmd.VM.ID && old.Command.VM != nil &&
						old.Command.VM.ID == run.VMID && old.Command.Backup != nil && old.Command.Backup.RepositoryID == run.RepositoryID {
						continue
					}
				}
				return errors.New("controller reused command ID with different input")
			}
			if peer && !old.PeerDispatched {
				old.PeerDispatched = true
				s.State.Journal[cmd.OperationID] = old
				changed = true
			}
			// Exact Controller replay of a snapshot that needs attention re-enters
			// observation/settle without requiring the snapshot HTTP path forever.
			if old.Status == "needs_attention" && old.Command != nil && snapshotCommand(old.Command.Kind) {
				old.Status, old.Error = "pending", ""
				s.State.Journal[cmd.OperationID] = old
				changed = true
			}
			continue
		}
		if len(s.State.Journal) >= commandJournalCap {
			return errors.New("local command journal full; manual recovery required")
		}
		// The orders after a backup's own are the snapshot step's: no other operation takes them.
		var span uint64
		if cmd.Kind == protocol.BackupKindBackupNow {
			span = backupSnapshotStepOrders
		} else if cmd.Kind == "snapshot-revert" && cmd.Snapshot != nil && cmd.Snapshot.SafetySnapshot {
			span = 1 // the safety snapshot Core takes before the revert
		} else if cloneCurrent(cmd) {
			span = 2 // the temporary snapshot Core takes before the clone, and its removal after
		} else if cmd.Kind == protocol.BackupKindRestoreReplace {
			span = clusterVMSnapshotLimit // a replace deletes the VM's snapshots before it replaces the VM
		} else if isBulkSnapshotDelete(cmd) && cmd.Snapshot.ValidBulkDelete() == nil {
			span = uint64(len(cmd.Snapshot.SnapshotIDs)) // one sub-delete per target snapshot
		}
		if order > math.MaxUint64-1-span {
			return errors.New("command admission order exhausted")
		}
		order++
		e := JournalEntry{Order: order, OrderSpan: span, Status: "pending", RequestedAt: time.Now(), Command: &cmd, PeerDispatched: peer, ResolveCPU: cmd.Kind == "vm-create" || cmd.Kind == "vm-update"}
		if cmd.Kind == "cluster-join" {
			e.JoinNotStarted = true
		}
		order += span
		s.State.LastOrder = max(s.State.LastOrder, order)
		if cmd.Power != nil {
			e.AfterOperationID = cmd.Power.AfterOperationID
			if e.AfterOperationID == "" || stopsVM(cmd.Power) {
				e.AfterOperationID = powerPredecessor(s.State.Journal, cmd.Power)
			}
		}
		if cmd.Kind != "refresh-inventory" && !managedCommand(cmd.Kind) {
			e.Status = "failed"
			e.Error = "This host does not recognize this action."
			e.ObservedAt = e.RequestedAt
		} else if !backupCommand(cmd.Kind) {
			// A backup or restore is refused when its run is reserved (ensureBackupRunReserved),
			// so its run never dangles.
			if reason := storageRemovalRefusal(context.Background(), s, cmd); reason != "" {
				e.Status, e.Error, e.ObservedAt = "failed", reason, e.RequestedAt
			}
		}
		s.State.Journal[cmd.OperationID] = e
		changed = true
		ackedOrAdmitted = true
	}
	if ackedOrAdmitted && len(s.State.Journal) > journalPruneRetainCount {
		if pruneJournal(s, time.Now().UTC()) {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.Save()
}

// Host certificates last 90 days; renewal starts with a third of that left so a long
// Controller outage still leaves room for hourly retries.
const (
	certificateRenewalWindow = 30 * 24 * time.Hour
	certificateRenewalCheck  = time.Hour
)

// renewCertificateIfDue runs on Run's own loop, the only writer of this credential; the
// store's process lock keeps the manual rotate command out while Run holds it. The next
// report builds its client from the renewed State. A pending key can also belong to a
// Controller handover, whose retry must present the same CSR, so renewal waits for it.
func renewCertificateIfDue(ctx context.Context, s *Store, now time.Time) error {
	expiry, err := CertificateExpiry(s.State)
	if err != nil || expiry.Sub(now) >= certificateRenewalWindow {
		return err
	}
	controllerHandoverMu.Lock()
	handover, err := loadControllerHandover(s)
	controllerHandoverMu.Unlock()
	if err != nil || handover.Pending != nil {
		return err
	}
	return Rotate(ctx, s)
}

func report(ctx context.Context, s *Store, m *Monitor, cfg RunConfig) error {
	return reportStorage(ctx, s, m, nil, cfg)
}

// healthyCheck reports a probe that worked, so a failure it reported earlier clears
// instead of lingering until it goes stale.
func healthyCheck(name string) protocol.Check {
	return protocol.Check{Name: name, Status: "healthy", Freshness: "fresh", ObservedAt: time.Now().UTC()}
}

// Libvirt undefines the source before Core archives its journal. Only the
// matching move can explain an absence. Before cutover require the source's
// successful transfer receipt as well, since the master records migrating
// before the native command runs.
func (s *Store) unexpectedMissingVMs(missing []string) []string {
	records, conflicts, available, err := localClusterVMRecords(s)
	if err != nil || !available {
		return missing
	}
	return slices.DeleteFunc(slices.Clone(missing), func(id string) bool {
		record := records[id]
		move := record.PendingMigration
		if move == nil || move.SourceHostID != s.State.HostID || slices.Contains(conflicts, id) {
			return false
		}
		if move.Stage == clusterVMMigrateReleaseSource {
			return record.HostID == move.TargetHostID
		}
		if !move.Live || move.Stage != clusterVMMigrateMigrating || record.HostID != move.SourceHostID {
			return false
		}
		source, err := loadClusterVMMigrateSource(s, id)
		receipt, ok := source.Results[move.OperationID]
		return err == nil && ok && clusterVMMigrateSourceResult(receipt) == nil
	})
}

func reportStorage(ctx context.Context, s *Store, m *Monitor, storage *vmhost.StorageMonitor, cfg RunConfig) error {
	if err := markDemotedMasterBackupJournal(s); err != nil {
		return err
	}
	inv := m.Snapshot()
	if cfg.history != nil {
		cfg.history.mu.Lock()
		inv.CurrentUsage = cfg.history.currentUsage
		cfg.history.mu.Unlock()
	}
	identityCtx, cancelIdentity := context.WithTimeout(ctx, 3*time.Second)
	permanentNICMACs(identityCtx, inv.NICs)
	cancelIdentity()
	// Libvirt can stall while a backing repository is unavailable. Bound only this
	// observational read: the caller's report context must remain usable for the
	// outbound heartbeat that records the uncertainty.
	appliedCtx, cancelApplied := context.WithTimeout(ctx, cfg.ProbeTimeout)
	managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedForReport(appliedCtx, s.unexpectedMissingVMs)
	cancelApplied()
	choiceCtx, cancelChoices := context.WithTimeout(ctx, cfg.ProbeTimeout)
	choices, choiceErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).BondMemberChoices(choiceCtx, s.State.HostID)
	cancelChoices()
	if choiceErr != nil {
		checks = append(checks, protocol.Check{Name: "bond-members", Status: "unknown", Error: "Bond member choices could not be read.", ObservedAt: time.Now().UTC()})
	} else {
		checks = append(checks, healthyCheck("bond-members"))
		managed.BondMemberChoices = choices
	}
	options, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).PrivateTransportOptions(s.State.HostID)
	if err != nil {
		checks = append(checks, protocol.Check{Name: "private-transport", Status: "failed", Error: "Private network interfaces could not be listed.", ObservedAt: time.Now().UTC()})
	} else {
		checks = append(checks, healthyCheck("private-transport"))
		managed.PrivateTransports = options
	}
	managed.ClusterName = ClusterName(s)
	managed.Storage = ClusterStorageMemberAccess(s, managed.Storage)
	managed.Networks = ClusterNetworkMemberAccess(s, managed.Networks)
	managed.Storage = ClusterStorageRecoveryManifests(s, managed.Storage)
	if check := ClusterStorageReconcileCheck(s); check != nil {
		checks = append(checks, *check)
	}
	checks = append(checks, ClusterConvergeChecks(s)...)
	checks = append(checks, ClusterVMCPUCheck(s, managed.VMs, inv.VMs))
	// Membership is a master-owned Core record (with the member's authenticated copy).
	// Reporting it is the sole Controller adoption path; no Controller cache derives it.
	if membership, err := Membership(s); err == nil {
		// The master overlays what each member acknowledged of its signed authority
		// replica: an observation on a copy of the record, never written back to it.
		managed.Membership = ClusterReplicaMembership(s, &membership)
		changes, changeErr := BondManagementChanges(ctx, s)
		if changeErr != nil {
			checks = append(checks, protocol.Check{Name: "management-bond-changes", Status: "failed", Error: "Management bond changes could not be read.", ObservedAt: time.Now().UTC()})
		} else {
			checks = append(checks, healthyCheck("management-bond-changes"))
			managed.BondManagementChanges = changes
		}
		// The rollout is the master's durable record; a fresh Controller reads it from here.
		if membership.MasterHostID == s.State.HostID {
			managed.UpdateRollout = ClusterUpdateForCluster(s)
			managed.Evacuations = ClusterEvacuationsForCluster(s)
			managed.Recovery = ClusterRecoveryForCluster(s)
			managed.Apps = appsReportFor(s, membership)
			if membership.HA != nil {
				if vms, vmErr := loadClusterEvacuationVMs(s); vmErr == nil {
					managed.HARefusals = ClusterHARefusalsForCluster(s, membership, vms)
					managed.HAStatus, managed.HAApprovals, managed.HAEvents = ClusterHAReport(s, membership, vms)
				}
			}
			if operations, opErr := BondNetworkInventory(s); opErr != nil {
				checks = append(checks, protocol.Check{Name: "bond-network-operations", Status: "failed", Error: "Bond network operations could not be read.", ObservedAt: time.Now().UTC()})
			} else {
				checks = append(checks, healthyCheck("bond-network-operations"))
				managed.BondNetworkOperations = operations
			}
			if bonds, bondErr := ClusterBondInventory(s); bondErr != nil {
				managed.Bonds = nil
				checks = append(checks, protocol.Check{Name: "cluster-bonds", Status: "failed", Error: "Cluster bonds could not be read.", ObservedAt: time.Now().UTC()})
			} else {
				checks = append(checks, healthyCheck("cluster-bonds"))
				managed.Bonds = bonds
			}
		} else {
			// Initialization recovery belongs to the current master. A safely
			// demoted host retains its journal, not cluster-scoped recovery inventory.
			managed.StorageInitializations = nil
			managed.Bonds = nil
		}
	} else {
		managed.Bonds = nil
	}
	detectedOS, detectedOSErr := clusterDetectedOS(s)
	managed.DetectedOS = detectedOS
	if detectedOSErr != nil {
		checks = append(checks, protocol.Check{Name: "guest-os-history", Status: "failed", Error: "Detected guest operating systems could not be read.", ObservedAt: time.Now().UTC()})
	} else {
		checks = append(checks, healthyCheck("guest-os-history"))
	}
	// This host's own stored replica, and the honest freshness of it on both sides. The
	// replica is reported, never acted on, and no other check is derived from it.
	managed.Replica = ClusterReplicaReport(s)
	checks = append(checks, ClusterReplicaChecks(s, cfg.ProbeInterval)...)
	// The master's own durable authority number and the content it numbered. Without it a
	// member's reported replica generation has nothing to be compared against, and a
	// lagging replica reads as a current one.
	managed.Authority = ClusterAuthorityReport(s)
	capacity := protocol.Check{Name: clusterBackupCapacityCheck, Status: "unknown", Freshness: "unknown", Error: "Could not read the cluster's host list, so backup limits are unknown."}
	if membership, membershipErr := Membership(s); membershipErr == nil && membership.MasterHostID == s.State.HostID {
		if reservations, reported, recoveryErr := ClusterVMRecoveryInventory(s); recoveryErr != nil {
			checks = append(checks, protocol.Check{Name: "cluster-vm-recovery", Status: "failed", Error: "Could not read the cluster's unfinished snapshot tasks.", ObservedAt: time.Now().UTC()})
		} else if reported {
			managed.RecoveryReservations = reservations
			managed.RecoveryReservationsReported = true
		}
		if snapshots, reported, snapshotErr := ClusterVMSnapshotInventory(s); snapshotErr != nil {
			checks = append(checks, protocol.Check{Name: "cluster-vm-snapshots", Status: "failed", Error: "Could not read the cluster's snapshot list.", ObservedAt: time.Now().UTC()})
		} else if reported {
			managed.ClusterVMSnapshots = snapshots
			managed.ClusterVMSnapshotsReported = true
		}
		if owners, moves, reported, ownerErr := ClusterVMOwnerInventory(s); ownerErr != nil {
			checks = append(checks, protocol.Check{Name: "cluster-vm-owners", Status: "failed", Error: "Could not read which host owns each VM.", ObservedAt: time.Now().UTC()})
		} else if reported {
			managed.ClusterVMOwners, managed.ClusterVMOwnersReported, managed.ClusterVMMigrations = owners, true, moves
		}
		capacity.Status, capacity.Freshness, capacity.ObservedAt = "failed", "fresh", time.Now().UTC()
		capacity.Error = "Could not count backup repositories and policies against their limits."
		if repos, backupErr := ListClusterBackupRepositories(s); backupErr != nil {
			checks = append(checks, protocol.Check{Name: "cluster-backup", Status: "failed", Error: "Could not read the cluster's backup settings.", ObservedAt: time.Now().UTC()})
		} else if policies, backupErr := ListClusterBackupPolicies(s); backupErr != nil {
			checks = append(checks, protocol.Check{Name: "cluster-backup", Status: "failed", Error: "Could not read the cluster's backup settings.", ObservedAt: time.Now().UTC()})
		} else {
			managed.BackupRepositories = repos
			managed.BackupRepositoriesReported = true
			managed.BackupPolicies = policies
			managed.BackupPoliciesReported = true
			if snapshotPolicies, snapshotErr := ListClusterSnapshotPolicies(s); snapshotErr != nil {
				checks = append(checks, protocol.Check{Name: "cluster-snapshot-policies", Status: "failed", Error: "Could not read the cluster's snapshot schedules.", ObservedAt: time.Now().UTC()})
			} else {
				managed.SnapshotPolicies, managed.SnapshotPoliciesReported = snapshotPolicies, true
			}
			capacity = ClusterBackupAuthorityCapacityCheck(len(repos), len(policies))
		}
	} else if membershipErr == nil {
		// Replace the former master sample without measuring member backup state.
		capacity = protocol.Check{Name: clusterBackupCapacityCheck, Status: "healthy", Freshness: "fresh", ObservedAt: time.Now().UTC()}
	}
	checks = append(checks, capacity)
	// This host's own part of a master change or an eject, from every participant, so the
	// Controller assembles one honest picture instead of keeping a job of its own.
	managed.Transfer = ClusterTransferReport(s)
	checks = append(checks, ClusterTransferCheck(s)...)
	// An operator-confirmed promotion this host is performing, and this host's own durable
	// refusal to act on cluster authority while it cannot prove it holds the current one.
	// Both are Core's records; the Controller displays them and enforces nothing.
	managed.Promotion = ClusterPromotionReport(s)
	checks = append(checks, ClusterPromotionCheck(s)...)
	managed.Restricted = ClusterRestrictedReport(s)
	checks = append(checks, ClusterRestrictedCheck(s)...)
	// The staged join is Core's own durable record. Reporting it is how a replaced
	// Controller adopts an interrupted join; the invitation is never part of it.
	managed.Join = ClusterJoinReport(s)
	managed.ClusterConvergence = ClusterConvergenceReport(s)
	// This host's own peer address is an observation for the join dialog to offer; the
	// join records it durably on the master. A host with no route reports none.
	if origin, originErr := ownPeerOrigin(); originErr == nil {
		managed.PeerOrigin = origin.String()
	}
	if storage != nil {
		managed.Storage = storage.Overlay(managed.Storage)
		managed.Media, managed.MediaScannedStorages = hostMedia(ctx, s, managed.Storage)
	}
	// Cluster-local ZFS access is a bounded fresh observation; never let an
	// unreachable member consume the outbound heartbeat's whole context.
	zfsAccessCtx, cancelZFSAccess := context.WithTimeout(ctx, cfg.ProbeTimeout)
	managed.Storage = ClusterZFSStorageProjection(zfsAccessCtx, s, managed.Storage)
	cancelZFSAccess()
	if _, err := vmhost.StorageCredentialReceipts(s.dir); err != nil {
		checks = append(checks, protocol.Check{Name: "storage-credentials", Status: "failed", Error: "Could not read saved storage credentials on this host.", ObservedAt: time.Now().UTC()})
	}
	receipts, err := BackupCredentialReceipts(s)
	managed.CredentialReceipts = append(managed.CredentialReceipts, receipts...)
	if err != nil {
		detail := "Could not read saved backup repository credentials on this host."
		if errors.Is(err, errBackupCredentialDamaged) {
			detail = err.Error()
		}
		checks = append(checks, protocol.Check{Name: "backup-credentials", Status: "failed", Error: detail, ObservedAt: time.Now().UTC()})
	}
	managed.Appliances = vmhost.Deployments(ApplianceJournalDir)
	confirmCtx, cancelConfirm := context.WithTimeout(ctx, cfg.ProbeTimeout)
	confirmedOutcomes, journalChanged := confirmClusterVMUpdateOutcomesTracked(confirmCtx, s, commandOutcomes(restoreTargets(s, s.State.Journal, true), managed.Outcomes), managed.Storage)
	managed.Outcomes = guardPrivateNetworkOutcomes(s, policyRunNowOutcomes(s, detachedDiskOutcomes(s, confirmedOutcomes)))
	cancelConfirm()
	managed.DiskMigrations = diskMigrationProgress(managed.Outcomes)
	managed.ZFSProvisions = ClusterZFSInventory(s)
	// Report the durable rollback deadline so a replacement Controller can adopt it.
	// Automatic rollback leaves a failed check until the next successful apply.
	// A completed rollback requested by the operator needs no alert.
	if status, statusErr := vmhost.ReadManagementNetworkStatus(s.dir); statusErr != nil {
		checks = append(checks, protocol.Check{Name: "management-network", Status: "failed", Error: "Could not read this host's management network settings.", ObservedAt: time.Now().UTC()})
	} else if status != nil {
		inv.ManagementNetwork = status
		switch {
		case status.Stage == protocol.ManagementNetworkRolledBack && !status.RequestedRollback:
			checks = append(checks, protocol.Check{Name: "management-network", Status: "failed", Error: resultError(status.LastError), ObservedAt: status.ObservedAt})
		case status.Stage == protocol.ManagementNetworkApplied && status.LastError != "":
			// The files are restored but the bridge still needs to apply them.
			// Report the retry even for a requested rollback so it doesn't look like an expired timer.
			checks = append(checks, protocol.Check{Name: "management-network", Status: "failed",
				Error: "This host is still trying to go back to its previous management network settings: " + resultError(status.LastError), ObservedAt: status.ObservedAt})
		}
	}
	inv.Managed = managed
	inv.Checks = append(inv.Checks, checks...)
	observeOperations(s, inv, m.Results())
	journalChanged = completeJournal(s, inv, cfg.ProbeInterval+2*cfg.ProbeTimeout) || journalChanged
	storeLastInventory(s.dir, inv)
	if s.State.Controller == "" {
		if journalChanged {
			if err := s.Save(); err != nil {
				return persistenceError{fmt.Errorf("persist local state: %w", err)}
			}
		}
		return nil
	}
	seq, needSave, rollbackSeq, err := s.nextReportSequence()
	if err != nil {
		return err
	}
	// Capabilities name what this host can do whatever its version: its own runtime and tools.
	var capabilities []string
	if _, available := operationsEngines.Load(s.dir); available {
		capabilities = append(capabilities, protocol.OperationsCapability)
	}
	if storageISCSIInspectionAvailable(ctx) {
		capabilities = append(capabilities, protocol.ISCSIInspectCapability, protocol.ISCSIInitializeCapability)
		if sharedLVMAvailable() {
			capabilities = append(capabilities, protocol.ISCSISharedLVMCapability)
			if multipathAvailable() {
				capabilities = append(capabilities, protocol.ISCSIMultipathCapability)
			}
		}
	}
	if appHardwareAvailable() {
		capabilities = append(capabilities, protocol.AppHardwareCapability)
	}
	if imageUpdateAvailable() {
		capabilities = append(capabilities, protocol.ImageUpdateCapability)
	}
	if inv.Managed != nil {
		managed := *inv.Managed
		if managed.Membership != nil {
			membership := *managed.Membership
			membership.Apps = appsSettingForController(membership.Apps)
			managed.Membership = &membership
		}
		managed.Apps = appsForController(managed.Apps)
		managed.ClusterVMCrossSite = ClusterVMCrossSiteReport(s)
		copy := *inv
		copy.Managed = reportedMedia(&managed)
		inv = &copy
	}
	req := protocol.ReportRequest{Capabilities: capabilities, Version: protocol.Version, Sequence: seq, Inventory: inv, Results: []protocol.Result{}, StorageDiscoveries: transientStorageDiscoveries.drain(s), ClusterResults: transientClusterResults.drain(s)}
	for id, e := range s.State.Journal {
		if e.Status != "pending" && !e.Acknowledged && !e.PeerDispatched {
			req.Results = append(req.Results, protocol.Result{OperationID: id, Status: e.Status, Error: resultError(e.Error), ObservedAt: e.ObservedAt})
			if len(req.Results) == 100 {
				break
			}
		}
	}
	if needSave || journalChanged {
		if err := s.Save(); err != nil {
			if !stateWasPublished(err) {
				rollbackSeq()
			}
			return persistenceError{fmt.Errorf("persist report: %w", err)}
		}
	}
	c, err := client(s.State, true)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	var response protocol.ReportResponse
	// GotConn captures the socket addresses before the request is written.
	// A reply over an unchanged NIC cannot confirm the new management configuration.
	var reportLocal, reportPeer netip.Addr
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		reportLocal = vmhost.ConnectionAddr(info.Conn.LocalAddr().String())
		reportPeer = vmhost.ConnectionAddr(info.Conn.RemoteAddr().String())
	}})
	if err = post(traced, c, s.State.Controller, "/api/v1/agent/report", req, &response); err != nil {
		return err
	}
	// An authenticated report answered by the enrolled Controller, over a socket whose local
	// address is one the applied spec puts on the management bridge, is this host proving its
	// connectivity over the configuration under test; a staged change cannot be confirmed
	// without such an observation. A no-op unless one is applied.
	_ = vmhost.RecordManagementConnectivity(s.dir, "controller-report", time.Now(), reportLocal, reportPeer)
	if cfg.wake != nil {
		cfg.wake.Store(&State{Controller: s.State.Controller, TrustPEM: s.State.TrustPEM, ControllerServerName: s.State.ControllerServerName, CertificatePEM: s.State.CertificatePEM, KeyPEM: s.State.KeyPEM})
	}
	redeemStorageCredentials(ctx, s, response.CredentialOffers)
	admitted := false
	for _, cmd := range response.Commands {
		if _, exists := s.State.Journal[cmd.OperationID]; !exists {
			admitted = true
			break
		}
	}
	if err = applyResponse(s, response); err != nil {
		return persistenceError{fmt.Errorf("persist commands: %w", err)}
	}
	// Run dispatches commands at the top of its loop, so newly admitted ones need another turn
	// now rather than at the next heartbeat.
	if admitted {
		requestReport(cfg.reportSoon)
		// A refresh completes from the probes this report starts below; report again once they
		// have had their time rather than at the next heartbeat.
		if slices.ContainsFunc(response.Commands, func(cmd protocol.Command) bool { return cmd.Kind == "refresh-inventory" }) {
			time.AfterFunc(cfg.ProbeTimeout, func() { requestReport(cfg.reportSoon) })
		}
	}
	var clusterRequests []protocol.ClusterRequest
	for _, request := range response.ClusterRequests {
		if request.Action == protocol.BackupCancelAction {
			transientClusterResults.append(s, []protocol.ClusterResult{executeBackupCancel(s, request)})
			requestReport(cfg.reportSoon)
			continue
		}
		if request.Action != "join-abandon" {
			clusterRequests = append(clusterRequests, request)
			continue
		}
		result, abandonErr := abandonClusterJoin(s, request)
		if abandonErr != nil {
			return persistenceError{fmt.Errorf("persist join abandonment: %w", abandonErr)}
		}
		transientClusterResults.append(s, []protocol.ClusterResult{result})
		requestReport(cfg.reportSoon)
	}
	if len(response.StorageDiscoveries) > 0 {
		go func(requests []protocol.StorageDiscoveryRequest) {
			results := make([]protocol.StorageDiscoveryResult, 0, len(requests))
			for _, request := range requests {
				if !storageDiscoveryScopeMatches(s.State, request) {
					continue
				}
				work, cancel := context.WithTimeout(ctx, 8*time.Second)
				if request.Kind == "zfs-device" {
					results = append(results, discoverZFSDevices(work, request))
				} else {
					results = append(results, vmhost.DiscoverStorage(work, filepath.Join(s.dir, vmhost.JournalDir), request))
				}
				cancel()
			}
			transientStorageDiscoveries.append(s, results)
			requestReport(cfg.reportSoon)
		}(append([]protocol.StorageDiscoveryRequest(nil), response.StorageDiscoveries...))
	}
	if len(clusterRequests) > 0 {
		// The master answers from its own durable offer record. The reply rides the next
		// report, which is what the Controller's one-round-trip broker waits for.
		go func(requests []protocol.ClusterRequest) {
			results := make([]protocol.ClusterResult, 0, len(requests))
			for _, request := range requests {
				if request.Action == "storage-files" {
					work, done := context.WithTimeout(context.Background(), time.Minute)
					results = append(results, ExecuteStorageFilesRequest(work, s, request))
					done()
					continue
				}
				if request.Action == protocol.ClusterRequestRecoveryDiscover || request.Action == protocol.ClusterRequestRecoveryPreflight {
					work, done := context.WithTimeout(context.Background(), clusterRecoveryRequestTimeout)
					results = append(results, ExecuteClusterRecoveryRequest(work, s, request))
					done()
					continue
				}
				if request.Apps != nil {
					work, done := context.WithTimeout(context.Background(), 2*time.Minute)
					results = append(results, ExecuteAppsRequest(work, s, request))
					done()
					continue
				}
				if request.Action == protocol.ClusterEvacuationPreviewAction {
					work, done := context.WithTimeout(context.Background(), time.Minute)
					results = append(results, ExecuteClusterEvacuationPreview(work, s, request))
					done()
					continue
				}
				if request.Action == protocol.RestorePreviewAction {
					work, done := context.WithTimeout(context.Background(), time.Minute)
					results = append(results, executeRestorePreview(work, s, request))
					done()
					continue
				}
				if request.BackupSignIn != nil {
					work, done := context.WithTimeout(context.Background(), time.Minute)
					results = append(results, executeBackupSignIn(work, s, request))
					done()
					continue
				}
				if request.Action == protocol.ClusterVMMovePreviewAction {
					work, done := context.WithTimeout(context.Background(), time.Minute)
					results = append(results, ExecuteClusterVMMovePreview(work, s, request))
					done()
					continue
				}
				if request.CrossSite != nil {
					work, done := context.WithTimeout(context.Background(), 3*time.Minute)
					results = append(results, ExecuteClusterCrossSiteRequest(work, s, request))
					done()
					continue
				}
				if request.Action == "promotion-preflight" {
					work, done := context.WithTimeout(context.Background(), time.Minute)
					results = append(results, ExecuteClusterPromotionRequest(work, s, request, 20*time.Second))
					done()
					continue
				}
				if request.Action == "storage-abandon-initialization" {
					work, done := context.WithTimeout(context.Background(), 2*time.Minute)
					results = append(results, ExecuteStorageAbandonInitialization(work, s, request))
					done()
					continue
				}
				results = append(results, ExecuteClusterRequest(s, request))
			}
			transientClusterResults.append(s, results)
			requestReport(cfg.reportSoon)
		}(clusterRequests)
	}

	for _, console := range response.Consoles {
		go func(req protocol.ConsoleRequest) {
			if err := serveConsole(ctx, s.State, req); err != nil {
				if req.App != nil {
					log.Printf("console for application %s: %v", req.App.AppID, err)
				} else if req.VMID == "" {
					log.Printf("host console: %v", err)
				} else {
					log.Printf("console for VM %s: %v", req.VMID, err)
				}
			}
		}(console)
	}
	for _, channel := range response.StatsChannels {
		if cfg.history == nil {
			break
		}
		handler := statsChannelHandler(cfg.history, s)
		go func(req protocol.StatsChannelRequest) {
			if err := serveStatsChannel(ctx, s.State, req, handler); err != nil {
				log.Printf("stats channel: %v", err)
			}
		}(channel)
	}
	if len(response.Commands) > 0 {
		m.Tick(ctx)
	}
	return nil
}

// A master demoted without a planned handoff keeps backup commands it accepted
// from the Controller. The new master now owns its replace restores and application backups, so
// mark them as peer work: the member reconciler can then settle them and the new master observes
// the result. A VM capture and a restore as new stay this host's own, master or member: it
// settles them and reports the result. A planned handoff source keeps its own Controller results.
func markDemotedMasterBackupJournal(s *Store) error {
	peer, err := loadClusterPeer(s)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if peer.Membership.MasterHostID == "" || peer.Membership.MasterHostID == s.State.HostID ||
		peer.Transfer != nil && peer.Transfer.Role == "source" {
		return nil
	}
	changed := false
	for id, entry := range s.State.Journal {
		if entry.PeerDispatched || entry.Acknowledged || entry.Command == nil || !backupCommand(entry.Command.Kind) || entry.Command.Kind == protocol.BackupKindBackupNow ||
			entry.Command.Kind == protocol.BackupKindRestoreNew {
			continue
		}
		run, err := loadClusterBackupRun(s, id)
		if err != nil || run.HostID != s.State.HostID || run.Kind != entry.Command.Kind {
			continue
		}
		entry.PeerDispatched = true
		s.State.Journal[id] = entry
		changed = true
	}
	if changed {
		return s.Save()
	}
	return nil
}

// confirmClusterVMUpdateOutcomes prevents a successful local managed journal from
// becoming a Controller-visible successful shared-VM definition change before
// the cluster master's exact durable record agrees. This covers both a lost
// update-commit reply and a crash after vmhost saved its local journal but
// before the managed worker recorded its completion. The existing define
// recovery request is read/compare only when create is false; it rejects a
// pending, foreign, or different master definition.
func confirmClusterVMUpdateOutcomes(ctx context.Context, s *Store, outcomes []protocol.ManagedOutcome, storage []protocol.StorageRegistration) []protocol.ManagedOutcome {
	confirmed, _ := confirmClusterVMUpdateOutcomesTracked(ctx, s, outcomes, storage)
	return confirmed
}

func confirmClusterVMUpdateOutcomesTracked(ctx context.Context, s *Store, outcomes []protocol.ManagedOutcome, storage []protocol.StorageRegistration) ([]protocol.ManagedOutcome, bool) {
	changed := false
	// At most one current nonterminal revision per guest merits a peer round
	// trip. Older interrupted revisions cannot be confirmed against the current
	// master definition and remain honestly uncertain without delaying reports.
	candidates := make(map[string]int)
	specs := make(map[string]*protocol.VMCreateSpec)
	// A pending entry's managed worker still owns completion and waits for the
	// receipt itself, so the operation is in progress rather than in attention.
	unconfirmed := func(outcome *protocol.ManagedOutcome, entry JournalEntry, reason string) {
		if entry.Status == "pending" {
			outcome.Status, outcome.Error = "queued", ""
			return
		}
		outcome.Status, outcome.Error = "needs_attention", reason
	}
	// Core settled this task from the VM itself after its own run gave up. Its entry must end
	// with it: a start queued behind the task waits for the entry.
	settled := func(outcome *protocol.ManagedOutcome, entry JournalEntry) {
		if entry.Status != "needs_attention" {
			return
		}
		entry.Status, entry.Error, entry.ObservedAt, entry.Acknowledged = outcome.Status, outcome.Error, time.Now().UTC(), false
		s.State.Journal[outcome.OperationID] = entry
		changed = true
	}
	for i := range outcomes {
		outcome := &outcomes[i]
		if entry := s.State.Journal[outcome.OperationID]; entry.Status == "needs_attention" || entry.Status == "failed" && outcome.Status == "needs_attention" {
			deleted, changedAgain := laterVMChange(s, entry)
			finished := outcome.Status == "succeeded" || outcome.Status == "failed"
			if deleted || changedAgain && finished {
				if !finished {
					outcome.Status, outcome.Error = "failed", "The VM was deleted before this task finished."
				}
				if outcome.Kind == "vm-update" {
					outcome.Kind = entry.Command.Kind
				}
				settled(outcome, entry)
				continue
			}
		}
		if entry := s.State.Journal[outcome.OperationID]; outcome.Kind == "vm-create" && outcome.Status == "failed" && entry.Command != nil && entry.Command.Kind == "vm-create" {
			settled(outcome, entry)
			continue
		}
		if (outcome.Kind == "vm-create" || outcome.Kind == "vm-delete") && outcome.Status == "succeeded" {
			entry, found := s.State.Journal[outcome.OperationID]
			command := resolvedJournalCommand(entry)
			if command == nil {
				if native, ok := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).JournaledCommand(outcome.OperationID); ok {
					command = &native
				}
			}
			var spec *protocol.VMCreateSpec
			if command != nil && outcome.Kind == "vm-create" {
				spec = command.VM
			}
			// Native success precedes the master's receipt; missing storage cannot prove
			// an unfinished outer command is safe to expose as completed.
			required := clusterVMNeedsRecovery(spec, storage)
			if !found && !required || found && entry.Status == "succeeded" && entry.Command != nil && entry.Command.Kind == outcome.Kind && managedCommandVMID(entry.Command) == outcome.ID {
				continue
			}
			if !required && outcome.Kind == "vm-create" && entry.Status == "needs_attention" && entry.Command != nil && entry.Command.Kind == "vm-create" && spec != nil && vmOnHostStorage(*spec, storage) {
				settled(outcome, entry)
				continue
			}
			reason := "local VM change requires durable cluster recovery confirmation"
			if entry.Error != "" {
				reason = resultError(entry.Error) // the worker's specific reason
			}
			unconfirmed(outcome, entry, reason)
			if !required || entry.Status != "needs_attention" || entry.Command == nil || entry.Command.Kind != outcome.Kind || managedCommandVMID(entry.Command) != outcome.ID {
				continue
			}
			native, ok := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).JournaledRequest(outcome.OperationID)
			matched := ok && reflect.DeepEqual(native, *command)
			if ok && !matched && outcome.Kind == "vm-create" && command.VM != nil {
				expected := *command
				vm := *expected.VM
				protocol.KeepUnsentSettings(nil, &vm)
				expected.VM = &vm
				matched = reflect.DeepEqual(native, expected)
			}
			if !matched {
				continue
			}
			if err := publishClusterVMInventory(ctx, s, false, outcome.ID); err != nil {
				continue
			}
			entry.Status, entry.Error, entry.ObservedAt, entry.Acknowledged = "succeeded", "", time.Now().UTC(), false
			s.State.Journal[outcome.OperationID] = entry
			changed = true
			outcome.Status, outcome.Error = "succeeded", ""
			continue
		}
		if outcome.Kind != "vm-update" {
			continue
		}
		entry, ok := s.State.Journal[outcome.OperationID]
		if ok && entry.Command != nil && (entry.Command.Kind == "vm-media" || entry.Command.Kind == "vm-disk-detach" || entry.Command.Kind == "vm-disk-migrate" || entry.Command.Kind == "vm-disk-attach") {
			// A console media change or detached-disk move applied as a vm-update is the
			// Controller's original operation; it only accepts outcomes under that kind.
			outcome.Kind = entry.Command.Kind
		}
		if outcome.Status != "succeeded" && outcome.Status != "failed" {
			continue
		}
		spec := clusterVMUpdateSpec(s, entry)
		if !ok || spec == nil {
			outcome.Status = "needs_attention"
			outcome.Error = "The cluster master has not confirmed this VM change yet."
			continue
		}
		// A terminal local result was already reported only after this same
		// confirmation. Re-checking it would incorrectly turn an older completed
		// revision into uncertainty after a later legitimate update.
		if entry.Status == "succeeded" || entry.Status == "failed" {
			continue
		}
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		// The outer journal keeps the original edit for retries. Confirm the settings
		// inherited by this operation, even if the VM has since changed.
		if entry.Command.Kind == "vm-update" {
			native, ok := engine.JournaledRequest(outcome.OperationID)
			if ok && native.Kind == "vm-update" && native.VM != nil &&
				native.VM.ID == spec.ID && native.VM.Revision == spec.Revision {
				settled := *spec
				protocol.KeepUnsentSettings(native.VM, &settled)
				spec = &settled
			}
		}
		specs[outcome.OperationID] = spec
		var previousSpec *protocol.VMCreateSpec
		var failedEvidence *vmhost.VMUpdateEvidence
		var evidenceErr error
		if outcome.Status == "succeeded" {
			evidence, err := engine.SuccessfulVMUpdateEvidence(ctx, spec.ID)
			if err == nil && reflect.DeepEqual(evidence.Current, *spec) {
				prev := evidence.Previous
				previousSpec = &prev
			}
		} else {
			var evidence vmhost.VMUpdateEvidence
			evidence, evidenceErr = engine.FailedVMUpdateEvidence(ctx, spec.ID, outcome.OperationID, *spec)
			if evidenceErr == nil {
				failedEvidence = &evidence
				prev := evidence.Previous
				previousSpec = &prev
			}
		}
		if len(storage) == 0 {
			referencesStorage := vmSpecReferencesStorage(*spec) || (previousSpec != nil && vmSpecReferencesStorage(*previousSpec))
			if referencesStorage {
				unconfirmed(outcome, entry, "Could not read VM storage, so the cluster master cannot confirm this VM change yet.")
				continue
			}
			if _, checks := engine.AppliedStorage(); !managedVMChecksReady(checks) {
				unconfirmed(outcome, entry, "Could not read VM storage, so the cluster master cannot confirm this VM change yet.")
				continue
			}
		}
		// Local-only VM updates never have a cluster owner record. Reuse the
		// already-read storage projection plus read-only update evidence and
		// shared-storage journal history to recognize an update that removed its
		// last shared disk or followed one onto 0 disks without adding a new
		// native observation to the report path.
		shared := vmUsesClusterSharedStorage(*spec, storage)
		if previousSpec != nil {
			shared = shared || vmUsesClusterSharedStorage(*previousSpec, storage)
		}
		if !shared {
			if used, err := engine.VMHasClusterSharedStorageHistory(ctx, spec.ID); err == nil && used {
				shared = true
			} else if err != nil {
				if _, statErr := os.Stat(filepath.Join(s.dir, vmhost.JournalDir)); statErr == nil || !errors.Is(statErr, os.ErrNotExist) {
					unconfirmed(outcome, entry, "Could not read this VM's shared storage history, so the cluster master cannot confirm this change yet.")
					continue
				}
			}
		}
		if !shared {
			settled(outcome, entry)
			continue
		}
		if outcome.Status == "failed" {
			if evidenceErr == nil {
				evidenceErr = clusterVMUpdateRequestPeer(ctx, s, spec.ID, "update-abort", outcome.OperationID, nil, nil, failedEvidence)
			}
			if evidenceErr != nil {
				outcome.Status, outcome.Error = "needs_attention", heldVMChangeError(outcome.Error, evidenceErr)
				continue
			}
			entry.Status, entry.Error, entry.ObservedAt = "failed", outcome.Error, time.Now().UTC()
			s.State.Journal[outcome.OperationID] = entry
			changed = true
			continue
		}
		if prior, ok := candidates[spec.ID]; ok {
			if specs[outcomes[prior].OperationID].Revision >= spec.Revision {
				outcome.Status, outcome.Error = "needs_attention", "The cluster master has not confirmed this VM change yet."
				continue
			}
			outcomes[prior].Status, outcomes[prior].Error = "needs_attention", "The cluster master has not confirmed this VM change yet."
		}
		candidates[spec.ID] = i
	}
	for _, i := range candidates {
		outcome := &outcomes[i]
		entry, spec := s.State.Journal[outcome.OperationID], specs[outcome.OperationID]
		if err := clusterVMRequestPeer(ctx, s, spec.ID, "define", nil, false, spec, nil); err != nil {
			unconfirmed(outcome, entry, unconfirmedVMChangeError(err))
			continue
		}
		if clusterVMNeedsRecovery(spec, storage) {
			if err := confirmClusterVMCreation(ctx, s, *spec); err != nil {
				unconfirmed(outcome, entry, "The VM change finished, but its recovery record is not saved yet: "+err.Error())
				continue
			}
		}
		entry.Status, entry.Error, entry.ObservedAt, entry.Acknowledged = "succeeded", "", time.Now().UTC(), false
		s.State.Journal[outcome.OperationID] = entry
		changed = true
	}
	return outcomes, changed
}

// vmOnHostStorage reports a VM whose disks are all on known storage of this host alone, so the
// cluster master has nothing to confirm for it.
func vmOnHostStorage(spec protocol.VMCreateSpec, storage []protocol.StorageRegistration) bool {
	return !slices.ContainsFunc(spec.Disks, func(disk protocol.VMDisk) bool {
		return !slices.ContainsFunc(storage, func(repo protocol.StorageRegistration) bool {
			return repo.ID == disk.StorageID && !protocol.IsClusterSharedStorage(repo)
		})
	})
}

// laterVMChange reports whether the VM of an unsettled task was deleted later, or edited later to a
// newer revision the cluster master confirmed. Either one leaves nothing to confirm for this task.
func laterVMChange(s *Store, entry JournalEntry) (deleted, changedAgain bool) {
	vmID := managedCommandVMID(entry.Command)
	if vmID == "" || entry.Command.Kind == "vm-delete" || snapshotCommand(entry.Command.Kind) || backupCommand(entry.Command.Kind) {
		return false, false
	}
	spec := clusterVMUpdateSpec(s, entry)
	for _, later := range s.State.Journal {
		if later.Status != "succeeded" || later.Order <= entry.Order || managedCommandVMID(later.Command) != vmID {
			continue
		}
		if later.Command.Kind == "vm-delete" {
			deleted = true
		} else if next := clusterVMUpdateSpec(s, later); spec != nil && next != nil && next.Revision > spec.Revision {
			changedAgain = true
		}
	}
	return deleted, changedAgain
}

// withVMFolder gives a VM create or edit the folder Core keeps for the VM as it is journaled: a
// create gets the one Core makes from its name and ID, whatever it sent, numbered when that one holds
// files on a storage its disks use, and keeps it when it is replayed; an edit sent without one keeps
// the VM's recorded folder. An edit naming another folder is refused when applied. Restores,
// snapshot copies, moves and new applications choose their folders where they are recorded.
func withVMFolder(s *Store, cmd protocol.Command) protocol.Command {
	if cmd.VM == nil || cmd.Kind != "vm-create" && (cmd.Kind != "vm-update" || cmd.VM.Folder != "") {
		return cmd
	}
	vm := *cmd.VM
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if old, replayed := s.State.Journal[cmd.OperationID]; cmd.Kind == "vm-create" && replayed && old.Command != nil && old.Command.VM != nil {
		vm.Folder = old.Command.VM.Folder
	} else if cmd.Kind == "vm-create" {
		vm.Folder = protocol.StorageFolder(vm.Name, vm.ID)
		vm.Folder = engine.VMFolderFor(vm)
	} else if current, err := engine.VMDefinition(vm.ID); err == nil {
		vm.Folder = current.Folder
	}
	cmd.VM = &vm
	return cmd
}

func resolvedJournalCommand(entry JournalEntry) *protocol.Command {
	if entry.Command == nil {
		return nil
	}
	command := *entry.Command
	if entry.ResolvedCPU != nil && command.VM != nil {
		vm := *command.VM
		vm.CPU = *entry.ResolvedCPU
		command.VM = &vm
	}
	return &command
}

// clusterVMUpdateSpec returns the definition a local vm-update outcome must confirm. A shared
// VM media change is journaled here as vm-media but executed by the managed engine as a
// vm-update under the same operation ID (ClusterVMMediaCommand); only that exact rewritten
// transition for the same VM is accepted, and the agent journal command is never rewritten.
func clusterVMUpdateSpec(s *Store, entry JournalEntry) *protocol.VMCreateSpec {
	switch {
	case entry.Command == nil:
		return nil
	case entry.Command.Kind == "vm-update":
		if entry.ResolvedCPU != nil && entry.Command.VM != nil {
			vm := *entry.Command.VM
			vm.CPU = *entry.ResolvedCPU
			return &vm
		}
		return entry.Command.VM
	case entry.Command.Kind == "vm-media" && entry.Command.VMMedia != nil:
		managed, ok := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).JournaledCommand(entry.Command.OperationID)
		if ok && managed.Kind == "vm-update" && managed.VM != nil && managed.VM.ID == entry.Command.VMMedia.VMID {
			return managed.VM
		}
	case (entry.Command.Kind == "vm-disk-detach" || entry.Command.Kind == "vm-disk-migrate") && entry.Command.DiskDetach != nil:
		managed, ok := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).JournaledCommand(entry.Command.OperationID)
		if ok && managed.Kind == "vm-update" && managed.VM != nil && managed.VM.ID == entry.Command.DiskDetach.VMID {
			return managed.VM
		}
	case entry.Command.Kind == "vm-disk-attach" && entry.Command.DiskAttach != nil:
		managed, ok := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).JournaledCommand(entry.Command.OperationID)
		if ok && managed.Kind == "vm-update" && managed.VM != nil && managed.VM.ID == entry.Command.DiskAttach.VMID {
			return managed.VM
		}
	}
	return nil
}

func vmSpecReferencesStorage(vm protocol.VMCreateSpec) bool {
	return len(vm.Disks) > 0 || vm.MediaID != "" || vm.DriversMediaID != ""
}

func vmUsesClusterSharedStorage(vm protocol.VMCreateSpec, storage []protocol.StorageRegistration) bool {
	for _, disk := range vm.Disks {
		for _, registration := range storage {
			if registration.ID == disk.StorageID && protocol.IsClusterSharedStorage(registration) {
				return true
			}
		}
	}
	return false
}

func storageDiscoveryScopeMatches(state State, request protocol.StorageDiscoveryRequest) bool {
	return request.HostID == state.HostID && request.ClusterID == state.ClusterID
}

func Run(ctx context.Context, s *Store, cfg RunConfig) (runErr error) {
	if cfg.Heartbeat < 100*time.Millisecond || cfg.ProbeInterval < 100*time.Millisecond || cfg.ProbeTimeout < 10*time.Millisecond {
		return errors.New("heartbeat/probe interval must be >=100ms and timeout >=10ms")
	}
	defer recordControllerReport(false)
	peerRequests := make(chan BackupRequest)
	peerBackupRequests.Store(s, peerRequests)
	defer peerBackupRequests.Delete(s)
	peerSnapshots := make(chan SnapshotRequest)
	peerSnapshotRequests.Store(s, peerSnapshots)
	defer peerSnapshotRequests.Delete(s)
	runDone := make(chan struct{})
	defer close(runDone)
	peerCommands := make(chan ClusterCommandRequest)
	peerCmdReg := &peerCommandRegistration{ch: peerCommands, done: runDone}
	peerClusterCommands.Store(s.dir, peerCmdReg)
	defer peerClusterCommands.CompareAndDelete(s.dir, peerCmdReg)
	storeRuns := make(chan storeRunRequest)
	storeRunReg := &storeRunnerRegistration{ch: storeRuns, done: runDone, started: time.Now()}
	storeRunners.Store(s.dir, storeRunReg)
	defer storeRunners.CompareAndDelete(s.dir, storeRunReg)
	defer lastInventories.Delete(s.dir)
	growthEngine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	growthEngine.ThawInterruptedSnapshots(ctx, s.State.ClusterID, s.State.HostID)
	// A single-host cluster is still a cluster: record this Core as its master before any
	// cluster work. On failure cluster operations stay refused; running VMs are unaffected.
	if err := EnsureClusterMembership(s); err != nil {
		log.Printf("cluster membership could not be recorded; cluster operations stay refused until it is")
	}
	joinCtx, joinCancel := context.WithTimeout(ctx, cfg.ProbeTimeout)
	if err := resumePendingBondJoin(joinCtx, s); err != nil {
		log.Printf("retained bond join adoption did not complete; cluster authority remains fenced")
	}
	joinCancel()
	// Before this host reports anything: an unconfirmed management network change whose
	// deadline passed, or that outlived a reboot, is restored now. A host that was cut off
	// by its own new configuration and power-cycled therefore comes back on the previous
	// one with no Controller involved at all.
	if _, err := vmhost.RecoverManagementNetwork(ctx, s.dir); err != nil {
		log.Printf("management network recovery did not complete; inspect the Core record")
	}
	if err := ReconcileBondStorageChange(ctx, s); err != nil {
		log.Printf("management bond storage recovery did not complete; inspect the Core record")
	}
	var err error
	if s.State.Controller != "" {
		c, cErr := client(s.State, true)
		if cErr != nil {
			return cErr
		}
		c.CloseIdleConnections()
	}
	// Pending read-only refreshes reconcile against a new sample after restart.
	// Retain monotonic time in memory; serialized timestamps are history only.
	startupChanged := false
	for id, e := range s.State.Journal {
		if e.Status == "pending" && (e.Command == nil || !managedCommand(e.Command.Kind)) {
			e.RequestedAt = time.Now()
			s.State.Journal[id] = e
			startupChanged = true
		}
	}
	if pruneJournal(s, time.Now().UTC()) {
		startupChanged = true
	}
	if startupChanged {
		if err := s.Save(); err != nil {
			return err
		}
	}
	reconcileBackupMetadataReceipts := func() bool {
		changed := false
		for id, entry := range s.State.Journal {
			if entry.Command == nil || entry.Status != "pending" && entry.Status != "needs_attention" ||
				!backupCatalogCommand(entry.Command.Kind) {
				continue
			}
			before := entry.Status
			if err := reconcileCatalogMetadataJournal(s, id); err != nil {
				log.Printf("backup metadata journal reconciliation needs attention: %v", err)
			} else if s.State.Journal[id].Status != before {
				changed = true
			}
		}
		return changed
	}
	// The storage monitor exists before the first ISO lookup: until it has scanned, lookups find
	// nothing and fail closed instead of walking every repository, where a hung share would hold
	// up the start.
	storage := vmhost.NewStorageMonitor(cfg.ProbeTimeout, filepath.Join(s.dir, vmhost.JournalDir))
	s.storageMonitor.Store(storage)
	// Runs once before any command can start, so no running operation's work directory can be
	// swept; only directories of operations this host no longer drives are removed.
	if err := os.RemoveAll(filepath.Join(s.dir, backupMergeDir)); err != nil {
		log.Printf("could not remove interrupted backup merge: %v", err)
	}
	// Core may have stopped between recording a failed backup and removing its block index.
	removeFailedBackupIndexes(s)
	// Every capture stages anew, so what an interrupted one left in Core's state goes.
	if err := os.RemoveAll(filepath.Join(s.dir, "backup-staging")); err != nil {
		log.Printf("could not remove interrupted backup staging: %v", err)
	}
	if stopOperations, operationsErr := startOperations(s); operationsErr == nil {
		defer stopOperations()
	} else {
		log.Printf("Core operational diagnostics unavailable; inspect private Core state")
	}
	cfg.history = newUsageHistory(filepath.Join(s.dir, "usage"), s.State.HostID)
	statsHandler := statsChannelHandler(cfg.history, s)
	statsHandlers.Store(s.dir, statsHandler)
	defer statsHandlers.CompareAndDelete(s.dir, statsHandler)
	sampler := newUsageSampler(cfg.history)
	appsSampler := newAppsUsage(cfg.history)
	s.mapApps.Store(appsSampler)
	probes := NativeProbes(version.Version, sampler)
	probes["operations-members"] = operationsMemberProbe(s)
	probes["cpu-baseline"] = ClusterCPUProbe(s)
	probes["guest"] = recordingGuestProbe(func(ctx context.Context, detected map[string]protocol.DetectedOS) { recordGuestOS(ctx, s, detected) })
	probes["image"] = imageProbe
	m := NewMonitor(cfg.ProbeTimeout, probes)
	var clusterReconcileRunning atomic.Bool
	var bondReconcileRunning atomic.Bool
	var bondJoinRecoveryRunning atomic.Bool
	var memberReportRunning atomic.Bool
	var leaseRuntimeRunning atomic.Bool
	var snapshotGrowthRunning atomic.Bool
	reconcileSnapshotGrowth := growthEngine.SnapshotGrowthReconciler()
	// Deferred before cancel so it runs after it: Run must not return while its background
	// work still reads the store, because a caller may re-enroll and rewrite it next.
	var runWork sync.WaitGroup
	backupPreparationFinishes := map[*backupRepositoryMutation]func(){}
	preparedBackupDone := make(chan preparedBackupRequest, 2)
	var abandonedBackupMu sync.Mutex
	var abandonedBackups []preparedBackupRequest
	abandonBackup := func(completion preparedBackupRequest) {
		abandonedBackupMu.Lock()
		abandonedBackups = append(abandonedBackups, completion)
		abandonedBackupMu.Unlock()
	}
	defer func() {
		runWork.Wait()
		for len(preparedBackupDone) != 0 {
			runErr = errors.Join(runErr, cleanupAbandonedBackupPreparation(s, <-preparedBackupDone))
		}
		for _, completion := range abandonedBackups {
			runErr = errors.Join(runErr, cleanupAbandonedBackupPreparation(s, completion))
		}
		for _, finish := range backupPreparationFinishes {
			finish()
		}
	}()
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The Controller answers an open wake request once work is
	// queued here; the report path also asks for an early turn once it admits new commands.
	reportSoon := make(chan struct{}, 1)
	var wakeTarget atomic.Pointer[State]
	cfg.wake, cfg.reportSoon = &wakeTarget, reportSoon
	runWork.Add(1)
	go func() {
		defer runWork.Done()
		awaitControllerWork(probeCtx, &wakeTarget, cfg.Heartbeat, reportSoon)
	}()
	// What this host reports about itself to the master is Core-owned work. Run it at startup
	// and with the existing probe cadence; a Controller report is never its worker.
	scheduleMemberReports := func() {
		if !memberReportRunning.CompareAndSwap(false, true) {
			return
		}
		runWork.Add(1)
		go func() {
			defer runWork.Done()
			defer memberReportRunning.Store(false)
			work, done := context.WithTimeout(probeCtx, 5*time.Minute)
			defer done()
			// A retained peer advertisement is Core recovery work; retry it here,
			// never from a Controller request.
			_ = RetryClusterPeerOrigin(work, s)
			_ = SyncClusterPeerOrigin(work, s)
			RetryControllerHandover(work, s)
			// The native generation of its live host lease in the authority lockspace,
			// sent with the prepared selection it was read under so the master records it
			// only for that selection.
			_ = ReportClusterSanlockHostGeneration(work, s)
			// And whether that machine can reset itself: sysfs only, never opening
			// the watchdog device, because opening it is what arms it.
			_ = ReportClusterWatchdog(work, s)
			_ = ReportClusterBackupProgress(work, s)
		}()
	}
	scheduleMemberReports()
	runWork.Add(1)
	go func() { defer runWork.Done(); sampler.run(probeCtx) }()
	runWork.Add(1)
	go func() { defer runWork.Done(); appsSampler.run(probeCtx) }()
	// The cluster master's rollout coordinator is a durable Core job that needs no Controller:
	// it runs on the host's own tick and does nothing unless this host is master with one.
	runWork.Add(1)
	go func() { defer runWork.Done(); RunClusterUpdateCoordinator(probeCtx, s) }()
	// Evacuations of the master's hosts continue by themselves, with no Controller.
	runWork.Add(1)
	go func() { defer runWork.Done(); RunClusterEvacuations(probeCtx, s) }()
	runWork.Add(1)
	go func() { defer runWork.Done(); RunPrivateNetworkCoordinator(probeCtx, s) }()
	// So is the master's recovery manifest on each shared LVM repository.
	runWork.Add(1)
	go func() { defer runWork.Done(); RunClusterStorageManifests(probeCtx, s) }()
	// Guided VM recovery is the master's own durable job too.
	runWork.Add(1)
	go func() { defer runWork.Done(); RunClusterRecovery(probeCtx, s) }()
	// HA is the same recovery, started by the master itself when a member stays silent.
	runWork.Add(1)
	go func() { defer runWork.Done(); RunClusterHA(probeCtx, s) }()
	runWork.Add(1)
	go func() { defer runWork.Done(); RunBackupRetention(probeCtx, s) }()
	// Applications: this host binds its share folders and starts Docker again on its own, while the
	// master reconciles the swarm and every application.
	// Docker finds the applications' address allocator before it starts.
	if err := vmhost.ServeAppsIPAM(probeCtx); err != nil {
		log.Printf("applications address allocator: %v", err)
	}
	go func() {
		if err := vmhost.RestoreAppsHost(probeCtx); err != nil {
			log.Printf("applications host: %v", err)
		}
	}()
	runWork.Add(1)
	go func() { defer runWork.Done(); RunApps(probeCtx, s, hostEnsurer{}) }()
	go m.WatchLibvirt(probeCtx)
	backupTicks := make(chan time.Time, 1)
	var backupHealthRunning, adoptedBackupRunning atomic.Bool
	var snapshotRemoteRunning atomic.Bool
	var nextBackupHealth time.Time
	backupHealthKick := make(chan struct{}, 1)
	backupHealthKicks.Store(s.dir, backupHealthKick)
	defer backupHealthKicks.CompareAndDelete(s.dir, backupHealthKick)
	signIns, stopSignIns := startBackupSignIns(probeCtx, s, reportSoon)
	defer stopSignIns()
	catalogDone := make(chan completedBackupCatalog, 1)
	backupPrepSlots := make(chan struct{}, 2)
	preparingManaged := map[string]bool{}
	activeBackupCatalog := map[string]bool{}
	catalogReplies := map[string][]chan BackupResponse{}
	peerBackupDone := make(chan peerBackupCompletion, 1)
	directPeerDone := make(chan directPeerBackupCompletion, 1)
	restoreReconcileDone := make(chan managedCompletion, 1)
	publishedBackupDone := make(chan managedCompletion, 1)
	localBackupDone := make(chan localBackupCompletion, 1)
	liveLocalBackups := map[string]bool{}
	restoreReconcileActive := false
	// restoreReconcileNext spaces out the re-drives of one restore, as new or over a VM, by
	// restoreReconcileBackoff (30 s), so every restore that needs attention gets its turn.
	restoreReconcileNext := map[string]time.Time{}
	// One whole-point retry at a time; use per-repository workers if recovery throughput matters.
	publishedBackupActive := false
	publishedBackupNext := map[string]time.Time{}
	peerBackupNext := peerBackoff{}
	directPeerReconcileActive := false
	peerBackupActive := false
	callNextPeerBackup := func(now time.Time) {
		work, ready := nextPendingPeerBackup(s, peerBackupNext, now)
		if !ready {
			return
		}
		peerBackupActive = true
		runWork.Add(1)
		go func() {
			defer runWork.Done()
			completion := callPeerBackup(probeCtx, work)
			// Settlement runs here, off the Run loop.
			settlePeerBackupCompletion(probeCtx, s, completion)
			select {
			case peerBackupDone <- completion:
			case <-probeCtx.Done():
			}
		}()
	}
	// backupSnapshotLeftoverDone ends the tick's drive of a VM's unresolved backup snapshot
	// operation, which holds the snapshot slot (activeSnapshot) and keeps the VM's other
	// commands waiting (leftoverVM) until then.
	backupSnapshotLeftoverDone := make(chan backupSnapshotLeftoverCompletion, 1)
	backupSnapshotLeftoverAt := map[string]time.Time{}
	leftoverVM := ""
	runWork.Add(1)
	go func() {
		defer runWork.Done()
		ticker := time.NewTicker(cfg.ProbeInterval)
		defer ticker.Stop()
		healthTicker := time.NewTicker(backupHealthInterval)
		defer healthTicker.Stop()
		tickStorage := func() {
			scheduleMemberReports()
			select {
			case backupTicks <- time.Now().UTC():
			default:
			}
			// The probe tick is the durable deadline timer: an applied change that was
			// not confirmed in time is rolled back here even if the in-process timer
			// armed at apply is gone with a restarted agent.
			if _, err := vmhost.RecoverManagementNetwork(probeCtx, s.dir); err != nil {
				log.Printf("management network recovery did not complete; inspect the Core record")
			}
			if err := ReconcileBondStorageChange(probeCtx, s); err != nil {
				log.Printf("management bond storage recovery did not complete; inspect the Core record")
			}
			if bondJoinRecoveryRunning.CompareAndSwap(false, true) {
				runWork.Add(1)
				go func() {
					defer runWork.Done()
					defer bondJoinRecoveryRunning.Store(false)
					if err := resumePendingBondJoin(probeCtx, s); err != nil && probeCtx.Err() == nil {
						log.Printf("retained bond join adoption did not complete; cluster authority remains fenced")
					}
				}()
			}
			appliedStorage, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
			storage.Tick(probeCtx, appliedStorage)
			// Only members reconcile from a master. The pass is not awaited by Run because a
			// hung remote mount can outlive its deadline; a master never starts it.
			membership, err := Membership(s)
			if err != nil {
				return
			}
			if snapshotGrowthRunning.CompareAndSwap(false, true) {
				runWork.Add(1)
				go func() {
					defer runWork.Done()
					defer snapshotGrowthRunning.Store(false)
					if err := runSnapshotGrowthPass(probeCtx, s, growthEngine.SnapshotGrowthPaused, reconcileSnapshotGrowth, 20*time.Second, 30*time.Second); err != nil && probeCtx.Err() == nil {
						log.Printf("snapshot capacity recovery deferred: %v", err)
					}
				}()
			}
			// Master and members alike: the lease runtime must run before lease selection can
			// see this host's watchdog, so it is driven by cluster state alone. Single-flight, as
			// systemctl can block behind a slow unit start.
			if leaseRuntimeRunning.CompareAndSwap(false, true) {
				runWork.Add(1)
				go func() {
					defer runWork.Done()
					defer leaseRuntimeRunning.Store(false)
					if err := ReconcileClusterLeaseRuntime(probeCtx, s); err != nil && probeCtx.Err() == nil {
						log.Printf("shared storage lock runtime (NFS disk leases, shared LVM) not ready: %v", err)
					}
				}()
			}
			// A master change and an eject are Core state machines: every stage resumes
			// here, on both hosts, with no Controller connection at all. A member also
			// converges its own view of which host is the master, from signed evidence
			// only, so one that missed a re-point catches up when it comes back.
			runWork.Add(1)
			go func() {
				defer runWork.Done()
				// A master checks it was not promoted away and a superseded host rejoins,
				// from signed evidence and live probes only, before anything else.
				ReconcileClusterRestriction(probeCtx, s, cfg.ProbeTimeout)
				AdvanceClusterAuthorityTransfer(probeCtx, s, cfg.ProbeTimeout)
				if membership.MasterHostID != s.State.HostID {
					ConvergeClusterAuthority(probeCtx, s, cfg.ProbeTimeout)
				}
			}()
			if membership.MasterHostID == s.State.HostID {
				// The master numbers and persists its authority generation here, then
				// pushes the signed replica to every ready member that is behind. It is
				// single-flight and never awaited: a member that cannot be reached is
				// caught up on a later tick, and nothing waits on a replica.
				if clusterAuthorityHandedOff(s) {
					return
				}
				if !clusterReconcileRunning.CompareAndSwap(false, true) {
					return
				}
				runWork.Add(1)
				go func() {
					defer runWork.Done()
					defer clusterReconcileRunning.Store(false)
					if err := PushClusterAuthorityReplicas(probeCtx, s, cfg.ProbeTimeout); err != nil && !errors.Is(err, errClusterAuthorityReplicaBusy) && probeCtx.Err() == nil {
						log.Printf("cluster authority replica push did not complete for every member: %v", err)
					}
					if bondReconcileRunning.CompareAndSwap(false, true) {
						bondCtx, cancel := context.WithTimeout(probeCtx, cfg.ProbeTimeout)
						if err := ReconcileBondNetworks(bondCtx, s); err != nil && probeCtx.Err() == nil {
							log.Printf("bond network operations could not be reconciled")
						}
						if err := ReconcileClusterBonds(bondCtx, s); err != nil && probeCtx.Err() == nil {
							log.Printf("cluster bonds could not be reconciled")
						}
						cancel()
						bondReconcileRunning.Store(false)
					}
					publishCtx, cancel := context.WithTimeout(probeCtx, cfg.ProbeTimeout)
					defer cancel()
					if err := PublishClusterBondOutcomes(publishCtx, s); err != nil && probeCtx.Err() == nil {
						log.Printf("cluster bond outcomes could not be published")
					}
				}()
				return
			}
			if !clusterReconcileRunning.CompareAndSwap(false, true) {
				return
			}
			runWork.Add(1)
			go func() {
				defer runWork.Done()
				defer clusterReconcileRunning.Store(false)
				// Native resource deadlines and the single-flight fence belong to Core.
				if bondReconcileRunning.CompareAndSwap(false, true) {
					bondCtx, cancel := context.WithTimeout(probeCtx, cfg.ProbeTimeout)
					if err := ReconcileClusterBonds(bondCtx, s); err != nil && probeCtx.Err() == nil {
						log.Printf("cluster bonds could not be reconciled")
					}
					cancel()
					bondReconcileRunning.Store(false)
				}
				reconcileClusterMember(probeCtx, s, cfg.ProbeTimeout, cfg.reportSoon)
				publishCtx, cancel := context.WithTimeout(probeCtx, cfg.ProbeTimeout)
				defer cancel()
				if err := PublishClusterBondOutcomes(publishCtx, s); err != nil && probeCtx.Err() == nil {
					log.Printf("cluster bond outcomes could not be published")
				}
			}()
		}
		m.Tick(probeCtx)
		tickStorage()
		for {
			select {
			case <-probeCtx.Done():
				return
			case <-ticker.C:
				m.Tick(probeCtx)
				tickStorage()
			case <-healthTicker.C:
				select {
				case backupTicks <- time.Now().UTC():
				default:
				}
			}
		}
	}()
	type cpuPreparation struct {
		original, resolved protocol.Command
		err                error
	}
	cpuPrepared := make(chan cpuPreparation, 1)
	cpuReady := map[string]protocol.Command{}
	commands := make(chan protocol.Command, 1)
	completed := make(chan managedCompletion, 1)
	var stopWorker context.CancelFunc
	var workerDone chan struct{}
	// The worker snapshots this Core's identity once. A completed cluster join rewrites that
	// identity, so the worker is restarted on the new cluster exactly as the host-local join
	// path restarts the embedded agent; nothing else in Run changes the worker.
	startWorker := func() {
		workerCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		stopWorker, workerDone = cancel, done
		identity := s.State
		go func() { defer close(done); managedWorker(workerCtx, s.dir, identity, commands, completed) }()
	}
	startWorker()
	defer func() { stopWorker(); <-workerDone }()
	restartWorker := func() {
		stopWorker()
		<-workerDone
		startWorker()
	}
	// A staged cluster join runs on this goroutine, which owns the Store, under the
	// convergence single-flight guard so no member pass sees a half-changed identity. A
	// pass already running simply leaves the work for the next heartbeat.
	joinCluster := func(id string, cmd protocol.Command) error {
		if !clusterReconcileRunning.CompareAndSwap(false, true) {
			return nil
		}
		if err := markClusterJoinStarted(s, id); err != nil {
			clusterReconcileRunning.Store(false)
			return err
		}
		join, done := context.WithTimeout(ctx, 2*time.Minute)
		result, changed := ExecuteClusterJoin(join, s, cmd)
		done()
		clusterReconcileRunning.Store(false)
		if _, err := completeManagedCommand(s, id, managedCompletion{result: result}, cfg.history); err != nil {
			return err
		}
		if changed {
			restartWorker()
		}
		return nil
	}
	var rehomeNext time.Time
	resumeClusterJoin := func() bool {
		if !clusterReconcileRunning.CompareAndSwap(false, true) {
			return false
		}
		join, done := context.WithTimeout(ctx, 2*time.Minute)
		before := s.State.ClusterID
		changed := ResumeClusterJoin(join, s)
		// A host-local join that failed after admission leaves only the rehome marker.
		// It rewrites this Core's cluster identity, so it runs here and never on a worker;
		// its credential pull may wait on the master, so it is retried once a minute.
		if now := time.Now(); !now.Before(rehomeNext) {
			rehomeNext = now.Add(time.Minute)
			_ = ResumeClusterRehome(join, s)
			changed = changed || s.State.ClusterID != before
		}
		// An ejected host re-initializes as the master of its own new cluster here, on the
		// goroutine that owns the Store and under the same convergence guard, because it
		// rewrites this Core's cluster identity exactly as a completed join does.
		changed = ResumeClusterLeave(join, s) || changed
		done()
		clusterReconcileRunning.Store(false)
		if changed {
			restartWorker()
		}
		return changed
	}
	active := ""
	// One background snapshot or restore per host; add bounded per-VM concurrency
	// only if snapshot throughput requires it. Ordinary VM control stays available, and
	// backups run beside it (liveLocalBackups, livePeerBackups).
	activeSnapshot := ""
	livePeerBackups := map[string]bool{}
	attempts := newBackupAttempts() // backups and restores waiting for a turn or space (backup_turns.go)
	// drivingSnapshot is the operation whose background drive has not returned yet. A snapshot
	// that needs attention is re-entered, but only after its previous drive returned.
	drivingSnapshot := ""
	// urgentStop is a Force stop running beside the worker's task on another VM.
	urgentStop := ""
	startBackupPreparation := func(request BackupRequest, journalID string) error {
		if request.Command == nil {
			return ErrBackupInvalid
		}
		var repo protocol.BackupRepository
		if request.PeerRepository != nil {
			repo = *request.PeerRepository
		} else if request.Command.Kind == "backup-repository-register" && request.Command.BackupRepository != nil {
			repo = *request.Command.BackupRepository
			if repo.ClusterID == "" {
				repo.ClusterID = s.State.ClusterID
			}
		} else if request.Command.Kind == "backup-repository-test" && request.Command.BackupRepository != nil {
			var err error
			repo, err = GetClusterBackupRepository(s, request.Command.BackupRepository.ID)
			if err != nil {
				return err
			}
		} else {
			return ErrBackupInvalid
		}
		if repo.Valid() != nil {
			return ErrBackupInvalid
		}
		select {
		case backupPrepSlots <- struct{}{}:
		default:
			return ErrBackupUnavailable
		}
		var finish func()
		{
			clusterBackupAuthorityMu.Lock()
			mutation, err := reserveBackupRepositoryMutation(s, repo.ID)
			clusterBackupAuthorityMu.Unlock()
			if err != nil {
				<-backupPrepSlots
				if request.PeerRepository != nil {
					return errBackupRepositoryBusy // the master may ask again
				}
				return err
			}
			request.RepositoryMutation = mutation
			if request.Command.Kind == "backup-repository-register" && request.PeerRepository == nil {
				if repo.Kind == protocol.BackupRepoKindSMB3 {
					previous, err := GetClusterBackupRepository(s, repo.ID)
					if err != nil && !errors.Is(err, ErrBackupRepoNotFound) {
						mutation.release()
						<-backupPrepSlots
						return err
					}
					if err == nil {
						request.PreviousRepository = &previous
					}
				}
				if err := reserveBackupMetadataReceipt(s, *request.Command); err != nil {
					mutation.release()
					<-backupPrepSlots
					return err
				}
			}
			var credentialFinish func()
			if protocol.BackupKindHasCredential(repo.Kind) {
				credentialFinish = beginBackupCredentialPreparation(s, repo.CredentialRef)
			}
			var once sync.Once
			finish = func() {
				once.Do(func() {
					if credentialFinish != nil {
						credentialFinish()
					}
					mutation.release()
				})
			}
			backupPreparationFinishes[mutation] = finish
		}
		runWork.Add(1)
		go func() {
			defer runWork.Done()
			defer func() { <-backupPrepSlots }()
			work, cancel := context.WithTimeout(probeCtx, 30*time.Second)
			defer cancel()
			var prepared protocol.BackupRepository
			var err error
			if request.Command.Kind == "backup-repository-test" {
				prepared = checkBackupRepositoryAccessForStore(work, s, repo)
			} else {
				prepared, err = prepareBackupRequestRepository(work, s, request, repo)
			}
			completion := preparedBackupRequest{request: request, journalID: journalID, err: err, finish: finish}
			if err == nil {
				completion.repository = &prepared
			}
			select {
			case preparedBackupDone <- completion:
			case <-probeCtx.Done():
				abandonBackup(completion)
			}
		}()
		return nil
	}
	// Catalog operations can wait on remote storage for up to 10 minutes. Do that work
	// off Run's select loop so heartbeats and other completions keep moving.
	startBackupCatalog := func(request BackupRequest) BackupResponse {
		if request.Command == nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		cmd := *request.Command
		switch {
		case cmd.Kind == "backup-repository-refresh" && cmd.BackupRefresh != nil:
		case cmd.Kind == "backup-orphan-cleanup" && cmd.OrphanCleanup != nil:
		case cmd.Kind == "backup-repository-forget" && cmd.ForgetRepository != nil:
		case cmd.Kind == "backup-protect" && cmd.BackupProtect != nil:
		default:
			return BackupResponse{Err: ErrBackupInvalid}
		}
		if activeBackupCatalog[cmd.OperationID] {
			return acceptBackupRequest(ctx, s, BackupRequest{Command: &cmd, ReserveOnly: true})
		}
		// Take the slot before reserving the receipt: a full set of slots must leave nothing
		// reserved that no worker would settle.
		select {
		case backupPrepSlots <- struct{}{}:
		default:
			return BackupResponse{Err: ErrBackupUnavailable}
		}
		reserved := acceptBackupRequest(ctx, s, BackupRequest{Command: &cmd, ReserveOnly: true})
		if reserved.Err != nil || reserved.Result == nil || reserved.Result.Status != "pending" {
			<-backupPrepSlots
			return reserved
		}
		activeBackupCatalog[cmd.OperationID] = true
		worker := &Store{dir: s.dir, State: copyState(s.State)}
		runWork.Add(1)
		go func() {
			defer runWork.Done()
			defer func() { <-backupPrepSlots }()
			work, cancel := context.WithTimeout(probeCtx, 10*time.Minute)
			defer cancel()
			response := acceptBackupRequestUnrecorded(work, worker, BackupRequest{Command: &cmd})
			select {
			case catalogDone <- completedBackupCatalog{command: cmd, response: response}:
			case <-probeCtx.Done():
			}
		}()
		return reserved
	}
	// A registration replies as soon as it commits. Listing the destination's existing points
	// walks the whole repository, so it runs off the loop under the repository workers'
	// concurrency limit; a failed listing leaves the registration in place for the next
	// health pass to list again.
	startRegisteredBackupListing := func(repo protocol.BackupRepository) {
		worker := &Store{dir: s.dir, State: copyState(s.State)}
		runWork.Add(1)
		go func() {
			defer runWork.Done()
			select {
			case backupPrepSlots <- struct{}{}:
			case <-probeCtx.Done():
				return
			}
			defer func() { <-backupPrepSlots }()
			if err := listRegisteredBackupRepository(probeCtx, worker, repo); err != nil && probeCtx.Err() == nil {
				log.Printf("registered backup repository %s could not be listed; it is listed again on the next health pass: %v", repo.ID, err)
			}
		}()
	}
	ticker := time.NewTicker(cfg.Heartbeat)
	defer ticker.Stop()
	disconnected := false
	shouldReport := true
	nextJournalPrune := time.Now().UTC().Add(backupHealthInterval)
	var nextCertificateRenewal time.Time
	for {
		// A member handed to a replacement Controller by its master re-enrolls here; the
		// client below is rebuilt from s.State on every report, so the new trust applies at once.
		if ControllerHandoverPending(s) {
			if err := ApplyControllerHandover(ctx, s); err != nil {
				log.Printf("Controller handover enrollment: %v", err)
			} else {
				shouldReport = true
			}
		}
		if active == "" && urgentStop == "" {
			// Re-attempt a persisted staged join after a restart, a reboot or a Controller
			// outage: the join finishes with no Controller connection at all. It restarts the
			// worker, so it runs between tasks and ahead of the next one.
			if activeSnapshot == "" && !hasUnsettledSnapshot(s.State.Journal, "") && !hasUnsettledBackup(s.State.Journal, "") && resumeClusterJoin() {
				shouldReport = true
			}
			waiting, noTurn := attempts.waiting(s, time.Now())
			id := nextManagedCommand(restoreTargets(s, s.State.Journal, false), activeSnapshot, managedCommandRecoveryRetry(s), peerBackupNext.skipping(preparingManaged, time.Now()), liveLocalBackups,
				livePeerBackups, waiting,
				commandsOfLiveBackupVMs(s.State.Journal, liveLocalBackups), commandsOfVM(s.State.Journal, leftoverVM), fencedBackupCommands(s))
			noteQueuedBackupBlockers(s, id, activeSnapshot, noTurn, liveLocalBackups, livePeerBackups)
			noteHeldPower(s, id)
			if err := cancelOvertakenPower(s, id, cfg.history); err != nil {
				return err
			}
			if id != "" && id != drivingSnapshot {
				// applyResponse already persisted the full command and admission order.
				if cmd := dispatchCommand(s.State.Journal[id]); snapshotCommand(cmd.Kind) {
					activeSnapshot, drivingSnapshot = id, id
					identity := copyState(s.State)
					runWork.Add(1)
					go func() {
						defer runWork.Done()
						executionCtx, release, workErr := vmhost.WithBondStorageConsumer(probeCtx, s.dir)
						result := protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", ObservedAt: time.Now().UTC()}
						if workErr != nil {
							result.Error, workErr = workErr.Error(), nil
						} else {
							defer release()
							result, workErr = driveSnapshot(executionCtx, s.dir, identity, cmd)
						}
						select {
						case completed <- managedCompletion{result: result, err: workErr, background: true}:
						case <-probeCtx.Done():
						}
					}()
				} else if backupCommand(cmd.Kind) && bondStorageFenced(s.dir) {
					// Fenced before any reservation: the command stays pending and dispatches once recovery lifts the fence.
					noteBlocker(s, id, "storage is fenced for a host network change")
					peerBackupNext.observed(id, "storage is fenced for a host network change", time.Now())
				} else if backupCommand(cmd.Kind) {
					if reserveErr := ensureBackupRunReserved(s, cmd); reserveErr != nil {
						result := unreservedBackupResult(s, cmd, time.Now().UTC(), reserveErr)
						err = completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, cfg.history)
						if err != nil {
							return err
						}
						shouldReport = true
						continue
					}
					run, loadErr := loadClusterBackupRun(s, id)
					if loadErr != nil {
						return loadErr
					}
					if run.HostID != "" && run.HostID != s.State.HostID {
						work, workErr := peerBackupWorkForCommand(s, cmd, run)
						if workErr != nil {
							now := time.Now()
							peerBackupNext.observed(id, workErr.Error(), now)
							reason := stalledPeerBackupReason(run, now)
							if reason == "" {
								if membership, err := Membership(s); err == nil {
									reason = unobservablePeerBackupReason(membership, s.State.HostID, run, peerBackupNext, now)
								}
							}
							if reason != "" {
								run.Status, run.Stage, run.Error = "needs_attention", "peer_dispatch", reason
								if err := SettleClusterBackupRun(s, run, nil); err != nil {
									peerBackupNext.observed(id, err.Error(), now)
									log.Printf("member backup %s cannot be settled yet: %v", id, err)
									continue
								}
								if err := completeBackgroundManagedCommand(s, managedCompletion{result: protocol.Result{
									OperationID: id, Status: run.Status, Error: reason, ObservedAt: now.UTC(),
								}, background: true}, cfg.history); err != nil {
									return err
								}
								shouldReport = true
								continue
							}
							noteBlocker(s, id, workErr.Error())
							log.Printf("member backup dispatch will retry: %v", workErr)
						} else {
							noteBlocker(s, id, "")
							if captureCommand(cmd.Kind) {
								livePeerBackups[id] = true
							} else {
								activeSnapshot = id
							}
							runWork.Add(1)
							go func() {
								defer runWork.Done()
								completion := waitPeerBackupTerminal(probeCtx, work)
								select {
								case directPeerDone <- directPeerBackupCompletion{peer: completion}:
								case <-probeCtx.Done():
								}
							}()
						}
					} else {
						if policyID := backupTurnPolicy(s, cmd); policyID != "" {
							attempts.asking[policyID] = id
						}
						if !captureCommand(cmd.Kind) {
							activeSnapshot = id
						}
						liveLocalBackups[id] = true
						worker, err := localBackupWorker(s, cmd)
						if err != nil {
							return err
						}
						runWork.Add(1)
						go func() {
							defer runWork.Done()
							report := func(done localBackupCompletion) {
								select {
								case localBackupDone <- done:
								case <-probeCtx.Done():
								}
							}
							runLocalBackup(probeCtx, worker, run, cmd, report)
						}()
						continue // Another VM's backup may start beside it now.
					}
				} else if cmd.Kind == "backup-repository-register" || cmd.Kind == "backup-repository-test" || cmd.Kind == "backup-repository-forget" || cmd.Kind == "backup-orphan-cleanup" ||
					cmd.Kind == "backup-policy-upsert" || cmd.Kind == "backup-policy-pause" || cmd.Kind == "backup-policy-delete" || cmd.Kind == "backup-policy-run-now" ||
					cmd.Kind == "snapshot-policy-upsert" || cmd.Kind == "snapshot-policy-pause" || cmd.Kind == "snapshot-policy-delete" ||
					cmd.Kind == "backup-protect" || cmd.Kind == "backup-repository-refresh" {
					if cmd.Kind == "backup-repository-register" || cmd.Kind == "backup-repository-test" {
						if replay, settled := terminalBackupMetadataResponse(s, BackupRequest{Command: &cmd}); settled {
							result := protocol.Result{OperationID: id, Status: "failed", ObservedAt: time.Now().UTC()}
							if replay.Result != nil {
								result = *replay.Result
							} else if replay.Err != nil {
								result.Error = replay.Err.Error()
							}
							if err := completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, cfg.history); err != nil {
								return err
							}
							shouldReport = true
							continue
						}
						if prepErr := startBackupPreparation(BackupRequest{Command: &cmd}, id); prepErr == nil {
							preparingManaged[id] = true
							continue
						} else {
							result := protocol.Result{OperationID: id, Status: "failed", Error: prepErr.Error(), ObservedAt: time.Now().UTC()}
							err = completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, cfg.history)
							if err != nil {
								return err
							}
							shouldReport = true
							continue
						}
					}
					if backupCatalogCommand(cmd.Kind) {
						response := startBackupCatalog(BackupRequest{Command: &cmd})
						if response.Result != nil && response.Result.Status == "pending" {
							delete(peerBackupNext, id)
							preparingManaged[id] = true
							continue
						}
						if response.Result == nil && errors.Is(response.Err, ErrBackupUnavailable) {
							// Every preparation slot is busy and nothing was reserved: try again shortly.
							peerBackupNext.observed(id, response.Err.Error(), time.Now())
							continue
						}
						if err := completeBackgroundManagedCommand(s, managedCompletion{result: catalogAttentionResult(id, response), background: true}, cfg.history); err != nil {
							return err
						}
						shouldReport = true
						continue
					}
					response := acceptBackupRequest(ctx, s, BackupRequest{Command: &cmd})
					err = completeBackupMetadataRequest(s, id, cmd, response, cfg.history)
					if err != nil {
						return err
					}
					shouldReport = true
				} else if cmd.Kind == "cluster-join" {
					if err = joinCluster(id, cmd); err != nil {
						return err
					}
					shouldReport = true
				} else if cmd.Kind == "storage-credential-retire" && cmd.CredentialRetire != nil {
					v := cmd.CredentialRetire
					handled, retireErr := RetireUnusedBackupCredential(s, v.Receipt, v.ClusterID, v.HostID)
					if handled || retireErr != nil {
						result := protocol.Result{OperationID: id, Status: "succeeded", ObservedAt: time.Now().UTC()}
						if retireErr != nil {
							result.Status, result.Error = "failed", retireErr.Error()
						}
						if err := completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, cfg.history); err != nil {
							return err
						}
						shouldReport = true
					} else {
						active = id
						commands <- cmd
					}
				} else {
					if ready, ok := cpuReady[id]; ok {
						cmd = ready
						delete(cpuReady, id)
					} else if cmd.VM != nil && (cmd.Kind == "vm-create" || cmd.Kind == "vm-update") {
						preparingManaged[id] = true
						snapshot := Store{dir: s.dir, State: s.State}
						snapshot.State.Journal = map[string]JournalEntry{id: s.State.Journal[id]}
						runWork.Add(1)
						go func(original protocol.Command) {
							defer runWork.Done()
							resolved, err := resolveAutomaticVMCPU(probeCtx, &snapshot, original)
							select {
							case cpuPrepared <- cpuPreparation{original: original, resolved: resolved, err: err}:
							case <-probeCtx.Done():
							}
						}(cmd)
						continue
					}
					active = id
					commands <- cmd
				}
			}
		} else if urgentStop == "" {
			urgentStop = nextUrgentStop(restoreTargets(s, s.State.Journal, false), active, s.State.HostID)
			if urgentStop != "" {
				if err := cancelOvertakenPower(s, urgentStop, cfg.history); err != nil {
					return err
				}
				cmd := dispatchCommand(s.State.Journal[urgentStop])
				store := workerStore(s.dir, copyState(s.State))
				runWork.Add(1)
				go func() {
					defer runWork.Done()
					engine := vmhost.NewManaged(filepath.Join(store.dir, vmhost.JournalDir))
					result, workErr := runManagedVMCommand(vmhost.WithUrgentStop(probeCtx), engine, store, cmd)
					select {
					case completed <- managedCompletion{result: result, err: workErr, background: true}:
					case <-probeCtx.Done():
					}
				}()
			}
		}
		if shouldReport {
			shouldReport = false
			if disconnected {
				m.Tick(probeCtx)
			}
			if s.State.Controller != "" {
				if now := time.Now(); !now.Before(nextCertificateRenewal) {
					nextCertificateRenewal = now.Add(certificateRenewalCheck)
					if err := renewCertificateIfDue(ctx, s, now); err != nil && ctx.Err() == nil {
						log.Printf("host certificate renewal: %v", err)
					}
				}
			}
			if err = reportStorage(ctx, s, m, storage, cfg); err != nil && ctx.Err() == nil {
				var diskError persistenceError
				if errors.As(err, &diskError) {
					return err
				}
				log.Printf("agent report: %v", err)
				disconnected = true
			} else if err == nil && disconnected {
				m.Tick(probeCtx)
				disconnected = false
			}
			if ctx.Err() == nil {
				recordControllerReport(err == nil && s.State.Controller != "")
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case done := <-completed:
			if ctx.Err() != nil {
				return nil // the task stopped with this Core: it stays pending and is reconciled at the next start
			}
			wasSnapshot := done.background && done.result.OperationID == activeSnapshot
			if done.background && done.result.OperationID == drivingSnapshot {
				drivingSnapshot = ""
			}
			if done.background && done.result.OperationID == urgentStop {
				urgentStop = ""
			}
			active, err = completeManagedCommand(s, active, done, cfg.history)
			if err != nil {
				return err
			}
			// A snapshot that needs attention gives up the slot too: it is re-driven in turn, and
			// nextManagedCommand keeps every other snapshot or backup of its VM waiting meanwhile.
			if wasSnapshot && s.State.Journal[done.result.OperationID].Status != "pending" {
				activeSnapshot = ""
			}
			m.Tick(probeCtx)
			shouldReport = true
		case done := <-localBackupDone:
			id := done.result.OperationID
			attempts.ended(id, done.waits, time.Now())
			if done.stopped || done.waits != "" {
				delete(liveLocalBackups, id)
			}
			if done.result.Status == "" {
				noteBlocker(s, id, done.waits)
				if done.waits != "" && activeSnapshot == id {
					activeSnapshot = ""
				}
				break
			}
			if done.result.Status == "pending" {
				peerBackupNext.observed(id, "pending", time.Now()) // an unfinished application restore: look again later
			}
			if err := completeBackgroundManagedCommand(s, done.managedCompletion, cfg.history); err != nil {
				return err
			}
			if activeSnapshot == id {
				activeSnapshot = ""
			}
			m.Tick(probeCtx)
			shouldReport = true
		case request := <-cfg.SnapshotRequests:
			response := acceptSnapshotRequest(ctx, s, request)
			var diskError persistenceError
			if errors.As(response.Err, &diskError) {
				return diskError
			}
			select {
			case request.Reply <- response:
			case <-ctx.Done():
				return nil
			}
			shouldReport = true
		case request := <-peerSnapshots:
			response := acceptScheduledSnapshot(ctx, s, request)
			var diskError persistenceError
			if errors.As(response.Err, &diskError) {
				return diskError
			}
			select {
			case request.Reply <- response:
			case <-ctx.Done():
				return nil
			}
			shouldReport = true
		case request := <-cfg.BackupRequests:
			shouldReport = true
			if backupNeedsPreparation(request) {
				if replay, done := terminalBackupMetadataResponse(s, request); done {
					request.Reply <- replay
					break
				}
				if err := startBackupPreparation(request, ""); err == nil {
					break
				} else {
					request.Reply <- BackupResponse{Err: err}
					break
				}
			}
			if request.Command != nil && (request.Command.Kind == "backup-repository-refresh" || request.Command.Kind == "backup-orphan-cleanup") {
				request.Reply <- startBackupCatalog(request)
				break
			}
			if request.Command != nil && (request.Command.Kind == "backup-repository-forget" || request.Command.Kind == "backup-protect") {
				// The caller waits for the settled outcome while the worker contacts storage.
				response := startBackupCatalog(request)
				if response.Result != nil && response.Result.Status == "pending" && activeBackupCatalog[request.Command.OperationID] {
					catalogReplies[request.Command.OperationID] = append(catalogReplies[request.Command.OperationID], request.Reply)
				} else {
					request.Reply <- response
				}
				break
			}
			response := acceptBackupRequest(ctx, s, request)
			var diskError persistenceError
			if errors.As(response.Err, &diskError) {
				return diskError
			}
			select {
			case request.Reply <- response:
			case <-ctx.Done():
				return nil
			}
		case request := <-cfg.ClusterCommands:
			response := acceptClusterCommand(s, request)
			var diskError persistenceError
			if errors.As(response.Err, &diskError) {
				return diskError
			}
			select {
			case request.Reply <- response:
			case <-ctx.Done():
				return nil
			}
			shouldReport = true
		case request := <-peerCommands:
			response := acceptClusterCommand(s, request)
			var diskError persistenceError
			if errors.As(response.Err, &diskError) {
				return diskError
			}
			select {
			case request.Reply <- response:
			case <-ctx.Done():
				return nil
			}
			shouldReport = true
		case runReq := <-storeRuns:
			runReq.fn(s)
			close(runReq.done)
		case request := <-peerRequests:
			shouldReport = true
			if backupNeedsPreparation(request) {
				if replay, done := terminalBackupMetadataResponse(s, request); done {
					request.Reply <- replay
					break
				}
				if err := startBackupPreparation(request, ""); err == nil {
					break
				} else {
					request.Reply <- BackupResponse{Err: err}
					break
				}
			}
			if request.Command != nil && (request.Command.Kind == "backup-repository-refresh" || request.Command.Kind == "backup-orphan-cleanup") {
				request.Reply <- startBackupCatalog(request)
				break
			}
			response := acceptBackupRequest(ctx, s, request)
			select {
			case request.Reply <- response:
			case <-ctx.Done():
				return nil
			}
		case preparation := <-cpuPrepared:
			id := preparation.original.OperationID
			delete(preparingManaged, id)
			entry, ok := s.State.Journal[id]
			if !ok || entry.Command == nil || !reflect.DeepEqual(*entry.Command, preparation.original) || entry.Status != "pending" {
				break
			}
			if preparation.err != nil {
				result := protocol.Result{OperationID: id, Status: "failed", Error: preparation.err.Error(), ObservedAt: time.Now().UTC()}
				if err := completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, cfg.history); err != nil {
					return err
				}
				shouldReport = true
				break
			}
			if preparation.resolved.VM != nil && !reflect.DeepEqual(preparation.resolved.VM.CPU, preparation.original.VM.CPU) {
				cpu := preparation.resolved.VM.CPU
				entry.ResolvedCPU = &cpu
				s.State.Journal[id] = entry
				if err := s.Save(); err != nil {
					return err
				}
			}
			cpuReady[id] = preparation.resolved
		case completion := <-catalogDone:
			delete(activeBackupCatalog, completion.command.OperationID)
			receipt, loadErr := loadClusterBackupMetadataReceipt(s, completion.command.OperationID)
			response := BackupResponse{Err: loadErr}
			if loadErr == nil {
				response = settleBackupMetadataResponse(s, completion.command, receipt, completion.response)
			}
			var persistErr persistenceError
			if errors.As(response.Err, &persistErr) {
				return persistErr
			}
			// A Controller command that joined a catalog run started elsewhere waits on it too.
			if journalID := completion.command.OperationID; preparingManaged[journalID] {
				delete(preparingManaged, journalID)
				if err := completeBackgroundManagedCommand(s, managedCompletion{result: catalogAttentionResult(journalID, response), background: true}, cfg.history); err != nil {
					return err
				}
			}
			shouldReport = true
			for _, reply := range catalogReplies[completion.command.OperationID] {
				select {
				case reply <- response:
				default:
				}
			}
			delete(catalogReplies, completion.command.OperationID)
		case completion := <-preparedBackupDone:
			completion.request.PreparedRepository = completion.repository
			response := BackupResponse{Err: completion.err}
			if completion.response != nil {
				response = *completion.response
			} else if completion.err == nil {
				response = acceptBackupRequest(ctx, s, completion.request)
			}
			if completion.request.Command.Kind == "backup-repository-register" {
				if replay, settled := terminalBackupMetadataResponse(s, completion.request); settled && replay.Result != nil && replay.Result.Status == "succeeded" {
					response = replay
				}
				if response.Err == nil && response.Result != nil && response.Result.Status == "succeeded" && response.Repository != nil {
					startRegisteredBackupListing(*response.Repository)
				}
			}
			if completion.response == nil && response.Err != nil && (response.Result == nil || response.Result.Status != "succeeded") && completion.repository != nil && completion.request.PreviousRepository != nil {
				worker := &Store{dir: s.dir, State: copyState(s.State)}
				runWork.Add(1)
				go func() {
					defer runWork.Done()
					work, cancel := context.WithTimeout(probeCtx, 30*time.Second)
					defer cancel()
					rollbackErr := rollbackBackupRepositoryRegistration(work, worker, completion.request)
					outcome := backupRegistrationFailure(*completion.request.Command, errors.Join(response.Err, rollbackErr))
					completion.response = &outcome
					select {
					case preparedBackupDone <- completion:
					case <-probeCtx.Done():
						abandonBackup(completion)
					}
				}()
				continue
			}
			if response.Err != nil && (response.Result == nil || response.Result.Status != "succeeded") && completion.request.Command.Kind == "backup-repository-register" {
				cmd := *completion.request.Command
				intent, intentErr := backupMetadataIntent(cmd)
				if intentErr != nil {
					return intentErr
				}
				failure := backupRegistrationFailure(cmd, response.Err)
				response = settleBackupMetadataResponse(s, cmd, protocol.BackupMetadataReceipt{
					OperationID: cmd.OperationID, Kind: cmd.Kind, IntentSHA256: intent,
				}, failure)
				if response.Result == nil {
					response.Result = failure.Result
				}
			}
			var persistErr persistenceError
			if errors.As(response.Err, &persistErr) {
				return persistErr
			}
			if completion.journalID != "" {
				delete(preparingManaged, completion.journalID)
				result := protocol.Result{OperationID: completion.journalID, Status: "failed", Error: "backup repository preparation failed", ObservedAt: time.Now().UTC()}
				if response.Result != nil {
					result = *response.Result
				} else if response.Err != nil {
					result.Error = response.Err.Error()
				}
				err = completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, cfg.history)
				if err != nil {
					return err
				}
				shouldReport = true
			}
			if completion.finish != nil {
				completion.finish()
				delete(backupPreparationFinishes, completion.request.RepositoryMutation)
			}
			if completion.journalID == "" {
				shouldReport = true
				select {
				case completion.request.Reply <- response:
				case <-ctx.Done():
					return nil
				}
			}
		case <-backupHealthKick:
			// Start the next health pass now; one still running starts it when it ends.
			nextBackupHealth = time.Time{}
			select {
			case backupTicks <- time.Now().UTC():
			default:
			}
		case now := <-backupTicks:
			signIns.sweep()
			if !now.Before(nextJournalPrune) {
				nextJournalPrune = now.Add(backupHealthInterval)
				if len(s.State.Journal) > journalPruneRetainCount && pruneJournal(s, now) {
					if err := s.Save(); err != nil {
						return persistenceError{fmt.Errorf("persist pruned journal: %w", err)}
					}
				}
			}
			if !now.Before(nextBackupHealth) && backupHealthRunning.CompareAndSwap(false, true) {
				nextBackupHealth = now.Add(backupHealthInterval)
				if cleanups, err := pendingForeignBackupCleanups(s); err != nil {
					log.Printf("interrupted foreign backup deletions could not be read: %v", err)
				} else {
					for _, cmd := range cleanups {
						if !activeBackupCatalog[cmd.OperationID] {
							if response := startBackupCatalog(BackupRequest{Command: &cmd}); errors.Is(response.Err, ErrBackupUnavailable) {
								break
							}
						}
					}
				}
				worker := &Store{dir: s.dir, State: copyState(s.State)}
				runWork.Add(1)
				go func() {
					defer runWork.Done()
					defer func() {
						backupHealthRunning.Store(false)
						select {
						case backupTicks <- time.Now().UTC():
						default:
						}
					}()
					if err := probeClusterBackupRepositories(probeCtx, worker, cfg.ProbeTimeout); err != nil && probeCtx.Err() == nil {
						log.Printf("backup repository health probe could not complete: %v", err)
					}
				}()
			}
			if reconcileBackupMetadataReceipts() {
				shouldReport = true
			}
			// A master that handed its authority over writes none of it, so these would only fail.
			if !clusterAuthorityHandedOff(s) {
				if adoptedBackupRunning.CompareAndSwap(false, true) {
					worker := &Store{dir: s.dir, State: copyState(s.State)}
					runWork.Add(1)
					go func() {
						defer runWork.Done()
						defer adoptedBackupRunning.Store(false)
						reconcileAdoptedBackupRuns(probeCtx, worker)
					}()
				}
				if results, err := ApplyBackupScheduleTick(s, now); err != nil && ctx.Err() == nil {
					log.Printf("backup schedule tick did not complete")
				} else if slices.ContainsFunc(results, func(tick BackupScheduleTickResult) bool {
					return len(tick.Dispatch) > 0 || len(tick.Missed) > 0 || len(tick.Skipped) > 0
				}) {
					shouldReport = true
				}
				remote, err := ApplySnapshotScheduleTick(ctx, s, now)
				var diskError persistenceError
				if errors.As(err, &diskError) {
					return diskError
				}
				if err != nil && ctx.Err() == nil {
					log.Printf("snapshot schedule tick did not complete")
				} else if len(remote) > 0 && snapshotRemoteRunning.CompareAndSwap(false, true) {
					worker := &Store{dir: s.dir, State: copyState(s.State)}
					runWork.Add(1)
					go func() {
						defer runWork.Done()
						defer snapshotRemoteRunning.Store(false)
						if err := DispatchSnapshotScheduleWork(probeCtx, worker, time.Now(), remote); err != nil && probeCtx.Err() == nil {
							log.Printf("scheduled snapshot dispatch did not complete")
						}
					}()
				}
			}
			if !restoreReconcileActive && activeSnapshot == "" {
				for _, entry := range s.State.Journal {
					if entry.Status != "needs_attention" || entry.Command == nil || liveLocalBackups[entry.Command.OperationID] ||
						entry.Command.Kind != protocol.BackupKindRestoreReplace && entry.Command.Kind != protocol.BackupKindRestoreNew ||
						now.Before(restoreReconcileNext[entry.Command.OperationID]) {
						continue
					}
					cmd := *entry.Command
					run, runErr := loadClusterBackupRun(s, cmd.OperationID)
					if runErr != nil || run.HostID != s.State.HostID {
						continue
					}
					restoreReconcileActive = true
					worker := &Store{dir: s.dir, State: copyState(s.State)}
					runWork.Add(1)
					go func() {
						defer runWork.Done()
						done := redriveVMRestore(probeCtx, worker, cmd)
						select {
						case restoreReconcileDone <- done:
						case <-probeCtx.Done():
						}
					}()
					break
				}
			}
			if !publishedBackupActive && activeSnapshot == "" {
				for _, entry := range s.State.Journal {
					if entry.Command == nil || liveLocalBackups[entry.Command.OperationID] || now.Before(publishedBackupNext[entry.Command.OperationID]) {
						continue
					}
					demoted := demotedBackupNeedsSettlement(s, entry)
					if !demoted && !publishedLocalBackupNeedsReconcile(s, entry) {
						continue
					}
					publishedBackupActive = true
					cmd, prior := *entry.Command, entry.Error
					worker := &Store{dir: s.dir, State: copyState(s.State)}
					runWork.Add(1)
					go func() {
						defer runWork.Done()
						work, cancel := context.WithTimeout(probeCtx, 10*time.Minute)
						defer cancel()
						var result protocol.Result
						switch {
						case demoted:
							result = settleBackupFromMaster(work, worker, cmd, prior)
						case cmd.Kind == protocol.BackupKindAppBackupNow:
							result = reconcileAppBackupNow(work, worker, cmd, prior, time.Now().UTC())
						default:
							result = reconcilePublishedBackupNow(work, worker, cmd, prior, time.Now().UTC())
						}
						select {
						case publishedBackupDone <- managedCompletion{result: result, background: true}:
						case <-probeCtx.Done():
						}
					}()
					break
				}
			}
			if !directPeerReconcileActive && activeSnapshot == "" {
				for _, entry := range s.State.Journal {
					if entry.Status != "needs_attention" || entry.Command == nil || !backupCommand(entry.Command.Kind) ||
						liveLocalBackups[entry.Command.OperationID] || peerBackupNext.waiting(entry.Command.OperationID, now) {
						continue
					}
					if result, settled := journalBackupSettlement(s, entry); settled {
						// The cluster record already settled it, possibly by a master that took over.
						if err = completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, cfg.history); err != nil {
							return err
						}
						shouldReport = true
						break
					}
					run, runErr := loadClusterBackupRun(s, entry.Command.OperationID)
					if runErr != nil || run.HostID == "" || run.HostID == s.State.HostID {
						continue
					}
					work, workErr := peerBackupWorkForCommand(s, *entry.Command, run)
					if workErr != nil {
						peerBackupNext.observed(run.OperationID, workErr.Error(), now)
						continue
					}
					work.observe = true
					directPeerReconcileActive = true
					activeSnapshot = run.OperationID
					runWork.Add(1)
					go func() {
						defer runWork.Done()
						completion := callPeerBackup(probeCtx, work)
						select {
						case directPeerDone <- directPeerBackupCompletion{peer: completion}:
						case <-probeCtx.Done():
						}
					}()
					break
				}
			}
			// A backup's snapshot operation left unresolved is driven here, in the exclusive
			// snapshot slot, with no backup of the VM needed: until it settles, the VM's
			// pending snapshot reservation refuses every other operation on it.
			if activeSnapshot == "" && active == "" {
				stepEngine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
				if vm, ok := nextBackupSnapshotLeftover(s, stepEngine, now, backupSnapshotLeftoverAt); ok {
					activeSnapshot, leftoverVM = backupSnapshotLeftoverSlot, vm.ID
					worker := &Store{dir: s.dir, State: copyState(s.State)}
					runWork.Add(1)
					go func() {
						defer runWork.Done()
						unresolved := resolveBackupSnapshotLeftovers(probeCtx, worker, stepEngine, vm, "")
						select {
						case backupSnapshotLeftoverDone <- backupSnapshotLeftoverCompletion{vmID: vm.ID, unresolved: unresolved}:
						case <-probeCtx.Done():
						}
					}()
				}
			}
			if !peerBackupActive {
				callNextPeerBackup(now)
			} else if runs, err := listClusterBackupRuns(s); err == nil {
				renewMemberAppTurns(s, runs, now)
			}
		case completion := <-peerBackupDone:
			peerBackupActive = false
			if completion.waiting == waitsForBackupTurn && completion.reply.Run == nil {
				delete(peerBackupNext, completion.run.OperationID) // It is called again only once it has a turn.
			} else {
				notePeerBackupAnswer(s, peerBackupNext, completion)
				status := completion.reply.Result.Status
				shouldReport = shouldReport || completion.err == nil && (status == "succeeded" || status == "failed")
			}
			callNextPeerBackup(time.Now()) // It also ends the turn of a run that is over.
		case done := <-directPeerDone:
			directPeerReconcileActive = false
			peer := done.peer
			delete(livePeerBackups, peer.run.OperationID)
			if activeSnapshot == peer.run.OperationID {
				activeSnapshot = ""
			}
			notePeerBackupAnswer(s, peerBackupNext, peer)
			if peer.waiting != "" {
				break
			}
			if peerBackupNotStarted(peer.err) {
				peer.reply = notStartedPeerReply(peer.run.OperationID, peer.err)
				peer.err = nil
			}
			// An observation that is still unsettled leaves the entry needing attention,
			// with the stage and reason it already has.
			if peerObservationUnsettled(peer) && s.State.Journal[peer.run.OperationID].Status == "needs_attention" {
				break
			}
			if peer.err != nil {
				var permanent permanentPeerBackupError
				_, silent := peerBackupNext.silent(peer.run.OperationID, time.Now())
				if !errors.As(peer.err, &permanent) && peer.reply.Result.Status != "succeeded" && !silent {
					break
				}
			}
			result := peer.reply.Result
			if peer.err != nil {
				result = protocol.Result{OperationID: peer.run.OperationID, Status: "needs_attention", Error: peer.err.Error(), ObservedAt: time.Now().UTC()}
			}
			run := peer.run
			run.Status, run.Error = result.Status, result.Error
			if peer.reply.Run != nil && peer.err == nil {
				run.Stage, run.FullReason = peer.reply.Run.Stage, peer.reply.Run.FullReason
				run.SnapshotID, run.SnapshotName, run.SnapshotError = peer.reply.Run.SnapshotID, peer.reply.Run.SnapshotName, peer.reply.Run.SnapshotError
				takePeerAppBackupOutcome(&run, *peer.reply.Run)
			} else {
				run.Stage = run.Status
			}
			point := peer.reply.Point
			if peer.err != nil {
				point = nil
			}
			settled, settleErr := commitClusterBackupRun(context.Background(), s, run, point)
			if settleErr != nil {
				result.Status, result.Error = "needs_attention", settleErr.Error()
			} else if settled != nil {
				queueBackupRetention(s, *settled, *point)
			}
			err = completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, cfg.history)
			if err != nil {
				return err
			}
			shouldReport = true
			if s.State.Journal[peer.run.OperationID].Status != "needs_attention" {
				delete(peerBackupNext, peer.run.OperationID)
			}
		case done := <-backupSnapshotLeftoverDone:
			if activeSnapshot == backupSnapshotLeftoverSlot {
				activeSnapshot = ""
			}
			leftoverVM = ""
			if done.unresolved {
				backupSnapshotLeftoverAt[done.vmID] = time.Now().Add(backupSnapshotLeftoverRetry)
			} else {
				delete(backupSnapshotLeftoverAt, done.vmID)
			}
		case done := <-restoreReconcileDone:
			restoreReconcileActive = false
			if done.result.Status == "" {
				restoreReconcileNext[done.result.OperationID] = time.Now().Add(backupSpaceRetry)
				break // It waits for space and keeps the reason it stopped.
			}
			restoreReconcileNext[done.result.OperationID] = time.Now().Add(restoreReconcileBackoff)
			err = completeBackgroundManagedCommand(s, done, cfg.history)
			if err != nil {
				return err
			}
			if s.State.Journal[done.result.OperationID].Status != "needs_attention" {
				delete(restoreReconcileNext, done.result.OperationID)
			}
			shouldReport = true
		case done := <-publishedBackupDone:
			publishedBackupActive = false
			publishedBackupNext[done.result.OperationID] = time.Now().Add(5 * time.Minute)
			if entry, ok := s.State.Journal[done.result.OperationID]; ok && entry.Status == "needs_attention" {
				err = completeBackgroundManagedCommand(s, done, cfg.history)
				if err != nil {
					return err
				}
				shouldReport = true
			}
			if s.State.Journal[done.result.OperationID].Status != "needs_attention" {
				delete(publishedBackupNext, done.result.OperationID)
			}
		case <-reportSoon:
			shouldReport = true
		case <-ticker.C:
			shouldReport = true
		}
	}
}

// completeManagedCommand runs only on the heartbeat owner of Store. Background
// recovery may finish while a different command is queued for the worker.
func completeBackupMetadataRequest(s *Store, id string, cmd protocol.Command, response BackupResponse, history *usageHistory) error {
	if cmd.Kind == protocol.BackupKindPolicyRunNow && response.Result != nil && response.Result.Status == "pending" {
		entry := s.State.Journal[id]
		if entry.Command != nil && entry.Command.Kind == protocol.BackupKindBackupNow && entry.Status == "pending" {
			return nil // The same journal entry now owns the executable backup.
		}
	}
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "backup request failed", ObservedAt: time.Now().UTC()}
	if response.Result != nil {
		result = *response.Result
	} else if response.Err != nil {
		if cmd.Kind == "backup-repository-register" {
			result = *backupRegistrationFailure(cmd, response.Err).Result
		}
		result.Error = response.Err.Error()
	}
	_, err := completeManagedCommand(s, id, managedCompletion{result: result}, history)
	return err
}

func completeBackgroundManagedCommand(s *Store, done managedCompletion, history *usageHistory) error {
	_, err := completeManagedCommand(s, "", done, history)
	return err
}

func completeManagedCommand(s *Store, active string, done managedCompletion, history *usageHistory) (string, error) {
	id := active
	if done.background {
		id = done.result.OperationID
	}
	if id == "" {
		return active, errors.New("invalid local managed command completion")
	}
	entry, found := s.State.Journal[id]
	if done.background && (!found || entry.Status == "succeeded" ||
		(entry.Status == "failed" && done.result.Status == "failed" && entry.Command != nil && entry.Command.Kind == "storage-zfs-provision")) {
		// Completed aggregates outlive transport acknowledgements. Do not invent
		// a missing command or re-publish an already settled result every tick.
		return active, nil
	}
	if done.background && done.err == nil && entry.Command != nil && (entry.Command.Kind == "cluster-migrate" || entry.Command.Kind == protocol.BackupKindRestoreReplace || crossSiteKind(entry.Command.Kind)) &&
		(done.result.Status == entry.Status && done.result.Error == entry.Error ||
			entry.Status == "failed" && (done.result.Status == "running" || done.result.Status == "needs_attention")) {
		// A move's tick repeats its in-progress result until it ends, and a transfer's result
		// can arrive after the tick saw the move fail: neither tells the Controller anything new.
		return active, nil
	}
	if !found {
		return active, errors.New("local managed command completion has no journal entry")
	}
	if done.background && done.err == nil && done.result.Status == "pending" && entry.Command != nil &&
		(entry.Command.Kind == protocol.BackupKindAppRestoreReplace || entry.Command.Kind == protocol.BackupKindAppRestoreRecreate) {
		// The restore has not ended: the master's applications pass drives it, and the command stays as it is.
		return active, nil
	}
	previous := entry.Status
	if done.err != nil {
		entry.Status = "needs_attention"
		entry.Error = "The action failed on this host or its result could not be saved. Check the VM before trying again."
		entry.ObservedAt = time.Now().UTC()
	} else {
		valid := done.result.Status == "succeeded" || done.result.Status == "failed" || done.result.Status == "needs_attention" ||
			done.result.Status == "running" && entry.Command != nil && (entry.Command.Kind == "cluster-migrate" || crossSiteKind(entry.Command.Kind))
		if done.result.OperationID != id || !valid {
			return active, errors.New("invalid local managed command completion")
		}
		// A run still unresolved after its deadline keeps the deadline explanation
		// instead of the latest raw observation error.
		keepDeadline := entry.Status == "needs_attention" && entry.Error == stalledRunReason() && done.result.Status == "needs_attention"
		entry.Status, entry.Error, entry.ObservedAt = done.result.Status, done.result.Error, done.result.ObservedAt
		entry.Released = entry.Command != nil && entry.Command.Kind == "snapshot-clone" && cloneReleased(s, id)
		if keepDeadline {
			entry.Error = stalledRunReason()
		}
		forgetDeletedVM(history, entry)
	}
	if done.background || entry.Status != previous || entry.Command != nil && entry.Command.Kind == "cluster-update" {
		entry.Acknowledged = false
	}
	if c := entry.Command; c != nil && c.Kind == protocol.CrossSiteKindMigrate && (entry.Status == "succeeded" || entry.Status == "failed") {
		scrubCrossSiteCommand(c)
	}
	s.State.Journal[id] = entry
	if err := s.Save(); err != nil {
		return active, persistenceError{err}
	}
	if entry.Command != nil && backupCommand(entry.Command.Kind) && entry.Status != previous &&
		(entry.Status == "failed" || entry.Status == "needs_attention") {
		requestBackupHealthPass(s)
	}
	if !done.background && id == active {
		active = ""
	}
	return active, nil
}

// Controller bounds each error to 4096 UTF-8 bytes; keep full details in the journal.
func resultError(detail string) string {
	detail = strings.ToValidUTF8(detail, "�")
	if len(detail) > 4096 {
		detail = detail[:4096]
		for !utf8.ValidString(detail) {
			detail = detail[:len(detail)-1]
		}
	}
	return detail
}

// peerObservationUnsettled reports an observation that decides nothing: no terminal answer
// from the member, or an error with no success behind it. Settling such an observation on a
// run that already needs attention would only rewrite its stage and reason.
func peerObservationUnsettled(peer peerBackupCompletion) bool {
	status := peer.reply.Result.Status
	if peer.err == nil {
		return status != "succeeded" && status != "failed"
	}
	return status != "succeeded"
}

// commandsOfLiveBackupVMs lists the snapshot and backup commands that must wait because a local
// backup worker of the same VM or application is still alive, even after its run was reported stalled.
func commandsOfLiveBackupVMs(journal map[string]JournalEntry, live map[string]bool) map[string]bool {
	if len(live) == 0 {
		return nil
	}
	sources := make(map[string]bool, len(live))
	for id := range live {
		if source := managedCommandSource(journal[id].Command); source != "" {
			sources[source] = true
		}
	}
	blocked := make(map[string]bool)
	for id, entry := range journal {
		if entry.Command != nil && !live[id] && (snapshotCommand(entry.Command.Kind) || backupCommand(entry.Command.Kind)) && sources[managedCommandSource(entry.Command)] {
			blocked[id] = true
		}
	}
	return blocked
}

// shutdownRecheckInterval is how often Core looks again at a shutdown the guest has not acted
// on, so a guest that stops within seconds settles its task without a minute of needs_attention.
const shutdownRecheckInterval = 5 * time.Second

func managedCommandRecoveryRetry(s *Store) func(string, JournalEntry) bool {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	now := time.Now()
	return func(id string, entry JournalEntry) bool {
		cmd := entry.Command
		if entry.Status == "needs_attention" && cmd != nil && cmd.Kind == "vm-delete" && cmd.Delete != nil {
			// A delete that stopped before it reached the engine is driven again once its VM is
			// gone, deleted by a later task, so it settles with that answer instead of staying open.
			if _, attempted := engine.JournaledCommand(id); attempted || now.Before(entry.ObservedAt.Add(defaultsInterval)) {
				return false
			}
			deleted, err := engine.VMDeleted(cmd.Delete.VMID)
			return err == nil && deleted
		}
		if entry.Status != "needs_attention" || cmd == nil || cmd.Kind != "vm-power" || cmd.Power == nil {
			return false
		}
		wait := defaultsInterval
		if cmd.Power.Action == "shutdown" {
			wait = shutdownRecheckInterval
		}
		if now.Before(entry.ObservedAt.Add(wait)) {
			return false
		}
		if cmd.Power.Action == "shutdown" || cmd.Power.Action == "force-stop" {
			return engine.CanReconcilePowerStop(dispatchCommand(entry))
		}
		if cmd.Power.Action != "start" {
			return false
		}
		if _, started := engine.JournaledCommand(id); started {
			return false
		}
		pin, found := engine.JournaledCommand(clusterCPUVendorPinOperationID(id))
		if !found {
			pin, found = latestClusterCPUVendorPin(context.Background(), engine, *cmd)
		}
		return found && clusterCPUVendorPinMatchesStart(pin, *cmd)
	}
}

func fencedBackupCommands(s *Store) map[string]bool {
	if !bondStorageFenced(s.dir) {
		return nil
	}
	skipped := map[string]bool{}
	for id, entry := range s.State.Journal {
		if entry.Command != nil && backupCommand(entry.Command.Kind) {
			skipped[id] = true
		}
	}
	return skipped
}

// Admission order survives restarts and wall-clock adjustments. Older entries have no
// order, so drain those first using their original receipt time and a stable tie-break.
func nextManagedCommand(journal map[string]JournalEntry, activeSnapshot string, retry func(string, JournalEntry) bool, skip ...map[string]bool) string {
	oldest := ""
	oldestSnapshotHeal := ""
	blockJoin := activeSnapshot != "" || hasUnsettledSnapshot(journal, "") || hasUnsettledBackup(journal, "")
entries:
	for id, entry := range journal {
		for _, skipped := range skip {
			if skipped[id] {
				continue entries
			}
		}
		if entry.Command == nil || !managedCommand(entry.Command.Kind) {
			continue
		}
		// A backup with an uncertain native outcome needs observation before any
		// retry. Re-entering its worker can write the same VM or point twice.
		snapshotHeal := entry.Status == "needs_attention" && snapshotCommand(entry.Command.Kind)
		clusterUpdateHeal := entry.Status == "needs_attention" && entry.Command.Kind == "cluster-update" &&
			entry.Command.Cluster != nil && entry.Command.Cluster.Action == "update-control"
		if clusterUpdateHeal && time.Now().Before(entry.ObservedAt.Add(clusterUpdateTickInterval)) {
			continue
		}
		if snapshotHeal {
			if activeSnapshot != "" && id != activeSnapshot {
				continue
			}
		} else if entry.Status != "pending" && !clusterUpdateHeal && (retry == nil || !retry(id, entry)) {
			continue
		}
		if (snapshotCommand(entry.Command.Kind) || backupCommand(entry.Command.Kind)) && activeSnapshot != "" {
			// Keep the in-flight snapshot/restore exclusive; only re-enter it when it needs attention.
			// Another VM's or application's backup runs beside it.
			if !backupRunsBeside(entry.Command, journal[activeSnapshot].Command) && (id != activeSnapshot || entry.Status != "needs_attention") {
				continue
			}
		}
		if backupCommand(entry.Command.Kind) && hasEarlierUnsettledBackup(journal, id, entry) {
			continue
		}
		if entry.Command.Kind == "cluster-join" && blockJoin {
			continue
		}
		if vmID := managedCommandVMID(entry.Command); vmID != "" {
			emergency := stopsVM(entry.Command.Power)
			if !emergency && !snapshotCommand(entry.Command.Kind) && !backupCommand(entry.Command.Kind) && (hasUnsettledSnapshot(journal, vmID) || hasUnsettledBackup(journal, vmID)) {
				continue
			}
			// A snapshot already asked for keeps its place ahead of the VM's backup.
			if captureCommand(entry.Command.Kind) && hasUnsettledSnapshot(journal, vmID) {
				continue
			}
			// The other VMs' snapshots and backups go ahead of an unresolved snapshot's re-drives;
			// its own VM's wait for it.
			if !snapshotHeal && (snapshotCommand(entry.Command.Kind) || backupCommand(entry.Command.Kind)) && snapshotNeedsAttention(journal, vmID) {
				continue
			}
		}
		if entry.Command.Power != nil {
			power := entry.Command.Power
			emergency := stopsVM(power)
			blocked := false
			for _, predecessorID := range []string{entry.AfterOperationID, power.AfterOperationID} {
				if predecessorID == "" {
					continue
				}
				before := journal[predecessorID]
				if before.Command == nil || before.Status != "pending" && before.Status != "needs_attention" {
					continue
				}
				if emergency && (before.Command.Kind != "vm-create" || before.Status != "pending") {
					continue
				}
				blocked = true
				break
			}
			if blocked {
				continue
			}
		}
		if snapshotHeal {
			old := journal[oldestSnapshotHeal]
			if oldestSnapshotHeal == "" || entry.Order < old.Order || entry.Order == old.Order &&
				(entry.RequestedAt.Before(old.RequestedAt) || entry.RequestedAt.Equal(old.RequestedAt) && id < oldestSnapshotHeal) {
				oldestSnapshotHeal = id
			}
			continue
		}
		old := journal[oldest]
		if oldest == "" || entry.Order < old.Order || entry.Order == old.Order &&
			(entry.RequestedAt.Before(old.RequestedAt) || entry.RequestedAt.Equal(old.RequestedAt) && id < oldest) {
			oldest = id
		}
	}
	if oldest != "" {
		return oldest
	}
	return oldestSnapshotHeal
}

// A standalone backup or snapshot may pass a waiting policy. The master rejects
// older snapshot orders, even after the overtaking command has left our journal.
// Keep the queue order and give only the worker a new span. A resumed step
// already has its own durable orders and must keep them.
func localBackupWorker(s *Store, cmd protocol.Command) (*Store, error) {
	worker := &Store{dir: s.dir, State: copyState(s.State)}
	entry := s.State.Journal[cmd.OperationID]
	if cmd.Kind != protocol.BackupKindBackupNow || entry.Order == 0 || entry.OrderSpan != backupSnapshotStepOrders ||
		journalEntryEndOrder(entry) >= s.State.LastOrder {
		return worker, nil
	}
	if _, err := os.Stat(backupSnapshotStepPath(s, cmd.OperationID)); !errors.Is(err, os.ErrNotExist) {
		return worker, nil
	}
	if s.State.LastOrder > math.MaxUint64-1-entry.OrderSpan {
		return nil, errors.New("command admission order exhausted")
	}
	entry.Order = s.State.LastOrder + 1
	s.State.LastOrder = journalEntryEndOrder(entry)
	worker.State.LastOrder = s.State.LastOrder
	worker.State.Journal[cmd.OperationID] = entry
	return worker, s.Save()
}

// hasEarlierUnsettledBackup reports a backup that waits for another one of its VM. A standalone
// backup goes ahead of a policy's that is only queued; one that runs is in commandsOfLiveBackupVMs.
func hasEarlierUnsettledBackup(journal map[string]JournalEntry, id string, entry JournalEntry) bool {
	target := managedCommandVMID(entry.Command)
	if target == "" {
		return false
	}
	passes := captureCommand(entry.Command.Kind) && capturePolicyID(*entry.Command) == ""
	for otherID, other := range journal {
		if otherID == id || other.Command == nil || !backupCommand(other.Command.Kind) || managedCommandVMID(other.Command) != target {
			continue
		}
		if other.Status == "pending" && passes && capturePolicyID(*other.Command) != "" {
			continue
		}
		if other.Status == "needs_attention" || other.Status == "pending" && (other.Order < entry.Order || other.Order == entry.Order && otherID < id) {
			return true
		}
	}
	return false
}

// managedCommandSource is the VM or application cmd works on.
func managedCommandSource(cmd *protocol.Command) string {
	switch {
	case cmd != nil && cmd.AppBackup != nil:
		return cmd.AppBackup.AppID
	case cmd != nil && cmd.AppRestoreReplace != nil:
		return cmd.AppRestoreReplace.AppID
	}
	return managedCommandVMID(cmd)
}

// backupRunsBeside reports a backup of another VM or application than active works on. A restore
// that makes a new application has none yet.
func backupRunsBeside(cmd, active *protocol.Command) bool {
	source := managedCommandSource(cmd)
	return captureCommand(cmd.Kind) && (source == "" || source != managedCommandSource(active))
}

func managedCommandVMID(cmd *protocol.Command) string {
	if cmd == nil {
		return ""
	}
	switch {
	case cmd.VM != nil:
		return cmd.VM.ID
	case cmd.Restore != nil:
		return cmd.Restore.NewVMID
	case cmd.RestoreReplace != nil:
		return cmd.RestoreReplace.OriginalVMID
	case cmd.Power != nil:
		return cmd.Power.VMID
	case cmd.VMMedia != nil:
		return cmd.VMMedia.VMID
	case cmd.DiskDetach != nil:
		return cmd.DiskDetach.VMID
	case cmd.DiskAttach != nil:
		return cmd.DiskAttach.VMID
	case cmd.ReleaseRetained != nil:
		return cmd.ReleaseRetained.VMID
	case cmd.Delete != nil:
		return cmd.Delete.VMID
	default:
		return ""
	}
}

// The Core queue is inventory too: a replacement Controller can display accepted work
// without reconstructing commands or dispatching them again. Engine outcomes win when
// execution has settled but its completion has not yet reached the agent journal.
func policyRunNowOutcomes(s *Store, outcomes []protocol.ManagedOutcome) []protocol.ManagedOutcome {
	for i := range outcomes {
		if outcomes[i].Kind != protocol.BackupKindBackupNow {
			continue
		}
		if run, err := loadClusterBackupRun(s, outcomes[i].OperationID); err == nil && run.Kind == protocol.BackupKindPolicyRunNow {
			outcomes[i].Kind = protocol.BackupKindPolicyRunNow
		}
	}
	return outcomes
}

// detachedDiskOutcomes names the disk a finished detach or disk migration kept, once its success is
// confirmed.
func detachedDiskOutcomes(s *Store, outcomes []protocol.ManagedOutcome) []protocol.ManagedOutcome {
	for i := range outcomes {
		outcome := &outcomes[i]
		command := s.State.Journal[outcome.OperationID].Command
		if outcome.Status == "succeeded" && (outcome.Kind == "vm-disk-detach" || outcome.Kind == "vm-disk-migrate") && command != nil && command.DiskDetach != nil {
			outcome.DetachedID = command.DiskDetach.DetachedID
		}
	}
	return outcomes
}

func diskMigrationProgress(outcomes []protocol.ManagedOutcome) []protocol.DiskMigrationProgress {
	for _, outcome := range outcomes {
		if outcome.Kind == "vm-disk-migrate" && outcome.Status == "queued" {
			if sample, ok := backupProgressOf(outcome.OperationID); ok {
				return []protocol.DiskMigrationProgress{{
					VMID: outcome.ID, OperationID: sample.OperationID, Phase: sample.Phase,
					DoneBytes: sample.DoneBytes, TotalBytes: sample.TotalBytes,
					BytesPerSecond: sample.BytesPerSecond, ObservedAt: sample.ObservedAt,
				}}
			}
		}
	}
	return nil
}

func commandOutcomes(journal map[string]JournalEntry, outcomes []protocol.ManagedOutcome) []protocol.ManagedOutcome {
	filtered := make([]protocol.ManagedOutcome, 0, len(outcomes))
	for _, outcome := range outcomes {
		entry, ok := journal[outcome.OperationID]
		// Internal move and CPU-policy updates, and the registration of a clone from another host,
		// use the native journal, not Controller tasks: the clone's host reports the clone.
		if vmhost.IsMigrationJournalID(outcome.OperationID) || !ok && (isClusterCPUVendorPinID(outcome.OperationID) || strings.HasPrefix(outcome.OperationID, cloneDerivedPrefix)) || ok && (entry.PeerDispatched || entry.Command != nil && (entry.Command.Kind == "cluster-member-join" || entry.Command.Kind == "cluster-storage-reconcile")) {
			continue
		}
		if ok && entry.Command != nil && (backupCommand(entry.Command.Kind) || outcome.Kind == "vm-create" && entry.Command.Kind == "snapshot-clone") {
			// Native creates share restore/clone IDs; their outer journal owns completion.
			continue
		}
		if ok {
			if outcome.Kind == "vm-power" && entry.Command != nil && entry.Command.Power != nil {
				outcome.ID, outcome.Action = entry.Command.Power.VMID, entry.Command.Power.Action
			}
			if outcome.RequestedAt.IsZero() {
				outcome.RequestedAt = entry.RequestedAt
			}
			if outcome.ObservedAt.IsZero() {
				outcome.ObservedAt = entry.ObservedAt
			}
			if entry.Status == "pending" && outcome.Status == "needs_attention" {
				// Interrupted with Core: this task is still queued here and settles when it runs again.
				outcome.Status, outcome.Error = "queued", resultError(entry.Error)
			}
		}
		filtered = append(filtered, outcome)
	}
	outcomes = filtered
	seen := make(map[string]bool, len(outcomes))
	for _, outcome := range outcomes {
		seen[outcome.OperationID] = true
	}
	ids := make([]string, 0, len(journal))
	for id := range journal {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		entry := journal[id]
		cmd := entry.Command
		// Peer join/reconcile and native migration steps are implementation work.
		// CPU steps have no agent journal entry; a journaled public command may share their ID syntax.
		if seen[id] || cmd == nil || entry.PeerDispatched || !managedCommand(cmd.Kind) || cmd.Kind == "cluster-member-join" || cmd.Kind == "cluster-storage-reconcile" || vmhost.IsMigrationJournalID(id) {
			continue
		}
		outcome := protocol.ManagedOutcome{OperationID: id, Kind: cmd.Kind, Status: entry.Status, Error: resultError(entry.Error), RequestedAt: entry.RequestedAt, ObservedAt: entry.ObservedAt}
		if entry.Status == "pending" {
			outcome.Status = "queued"
		}
		switch {
		case cmd.Storage != nil:
			outcome.ID, outcome.Name = cmd.Storage.ID, cmd.Storage.Name
		case cmd.StorageLifecycle != nil:
			outcome.ID = cmd.StorageLifecycle.RepositoryID
			if cmd.StorageLifecycle.Registration != nil {
				outcome.Name = cmd.StorageLifecycle.Registration.Name
			}
		case cmd.CredentialRetire != nil:
			outcome.ID = cmd.CredentialRetire.Receipt
		case cmd.Network != nil:
			outcome.ID, outcome.Name = cmd.Network.ID, cmd.Network.Name
		case cmd.Media != nil:
			outcome.ID, outcome.Name = cmd.Media.ID, cmd.Media.Name
		case cmd.BackupRepository != nil:
			outcome.ID, outcome.Name = cmd.BackupRepository.ID, cmd.BackupRepository.Name
		case cmd.ForgetRepository != nil:
			outcome.ID = cmd.ForgetRepository.RepositoryID
		case cmd.OrphanCleanup != nil:
			outcome.ID = cmd.OrphanCleanup.RepositoryID
		case cmd.Kind == protocol.BackupKindPolicyRunNow && cmd.VM != nil:
			outcome.ID, outcome.Name, outcome.Action = cmd.VM.ID, cmd.VM.Name, "vm"
		case cmd.Kind == protocol.BackupKindPolicyRunNow && cmd.BackupPolicy != nil:
			outcome.ID, outcome.Name, outcome.Action = cmd.BackupPolicy.ID, cmd.BackupPolicy.Name, "job"
		case cmd.BackupPolicy != nil:
			outcome.ID, outcome.Name = cmd.BackupPolicy.ID, cmd.BackupPolicy.Name
		case cmd.PolicyDelete != nil:
			outcome.ID = cmd.PolicyDelete.PolicyID
		case cmd.BackupProtect != nil:
			outcome.ID = cmd.BackupProtect.RecoveryPointID
		case cmd.BackupRefresh != nil:
			outcome.ID = cmd.BackupRefresh.RepositoryID
		case cmd.Backup != nil && cmd.Backup.PolicyID != "" && cmd.VM != nil:
			// A job's scheduled or whole-job capture names its job, so it does not read as a manual Back up now.
			outcome.ID, outcome.Name, outcome.Action = cmd.VM.ID, cmd.VM.Name, cmd.Backup.PolicyID
		case cmd.VM != nil:
			outcome.ID, outcome.Name = cmd.VM.ID, cmd.VM.Name
		case cmd.Restore != nil:
			outcome.ID, outcome.Name = cmd.Restore.NewVMID, cmd.Restore.NewVMName
		case cmd.RestoreReplace != nil:
			outcome.ID = cmd.RestoreReplace.OriginalVMID
		case cmd.Power != nil:
			outcome.ID, outcome.Action = cmd.Power.VMID, cmd.Power.Action
		case cmd.VMMedia != nil:
			outcome.ID = cmd.VMMedia.VMID
		case cmd.DiskDetach != nil:
			outcome.ID = cmd.DiskDetach.VMID
		case cmd.DiskAttach != nil:
			outcome.ID = cmd.DiskAttach.VMID
		case cmd.ReleaseRetained != nil:
			outcome.ID = cmd.ReleaseRetained.VMID
		case cmd.SnapshotPolicy != nil:
			outcome.ID, outcome.Name = cmd.SnapshotPolicy.ID, cmd.SnapshotPolicy.Name
		case cmd.DeleteSnapPolicy != nil:
			outcome.ID = cmd.DeleteSnapPolicy.PolicyID
		case cmd.AppBackup != nil:
			outcome.ID = cmd.AppBackup.AppID
		case cmd.Apps != nil:
			outcome.ID = cmd.Apps.AppID
		case cmd.ZFSProvision != nil:
			outcome.ID, outcome.Name = cmd.ZFSProvision.RepositoryID, cmd.ZFSProvision.Name
		case cmd.ZFSReplace != nil:
			outcome.ID = cmd.ZFSReplace.RepositoryID
		case cmd.StorageImportVMs != nil:
			outcome.ID = cmd.StorageImportVMs.StorageID
		case cmd.ImageUpdate != nil:
			outcome.ID = cmd.ImageUpdate.HostID
		case cmd.SystemDiskReplace != nil:
			outcome.ID = cmd.SystemDiskReplace.HostID
		}
		// Commands without a resource ID still have their original operation ID.
		// Project the journal status only; never infer resource creation or job success.
		outcomes = append(outcomes, outcome)
	}
	return outcomes
}

// A newly adopted Controller may not know an older command's payload. Core keeps
// the dependency itself without changing the original transport replay identity.
func pendingVMCommand(journal map[string]JournalEntry, vmID string) string {
	latest := ""
	for id, entry := range journal {
		if entry.Command == nil || entry.Released || (entry.Status != "pending" && !(entry.Status == "needs_attention" && snapshotCommand(entry.Command.Kind))) {
			continue
		}
		target := managedCommandVMID(entry.Command)
		old := journal[latest]
		if target == vmID && (latest == "" || entry.Order > old.Order || entry.Order == old.Order &&
			(entry.RequestedAt.After(old.RequestedAt) || entry.RequestedAt.Equal(old.RequestedAt) && id > latest)) {
			latest = id
		}
	}
	return latest
}

// powerPredecessor is the VM's latest unsettled command that a power request waits for. A start or
// reboot must see it succeed. A stop waits only for the VM to be created: an edit or snapshot that is
// held, stuck or still running must never keep an operator from stopping the VM.
func powerPredecessor(journal map[string]JournalEntry, power *protocol.VMPowerRequest) string {
	stop := stopsVM(power)
	candidates := maps.Clone(journal)
	maps.DeleteFunc(candidates, func(_ string, entry JournalEntry) bool {
		if entry.Command == nil {
			return true
		}
		switch entry.Command.Kind {
		case "vm-create":
			return false
		case "vm-update", "vm-media", "vm-disk-detach", "vm-disk-migrate", "vm-disk-attach", "snapshot-create", "snapshot-revert", "snapshot-delete":
			return stop
		case "vm-power":
			return stop || !stopsVM(entry.Command.Power)
		}
		return true
	})
	return pendingVMCommand(candidates, power.VMID)
}

func stopsVM(power *protocol.VMPowerRequest) bool {
	return power != nil && (power.Action == "shutdown" || power.Action == "force-stop")
}

// nextUrgentStop picks a Force stop that runs beside the worker's task on another VM, which may be
// a disk copy that takes hours. Pulling a VM's power needs nothing the other task holds. A VM that a
// snapshot, backup or restore works on, and cluster-wide work, keep the queue's order.
func nextUrgentStop(journal map[string]JournalEntry, active, hostID string) string {
	busy := journal[active].Command
	if busy == nil || busy.Cluster != nil {
		return ""
	}
	waits := map[string]bool{}
	for id, entry := range journal {
		cmd := entry.Command
		waits[id] = cmd == nil || cmd.Power == nil || cmd.Power.Action != "force-stop" || cmd.Power.VMID == managedCommandVMID(busy) ||
			commandHost(*cmd) != hostID || hasUnsettledSnapshot(journal, cmd.Power.VMID) || hasUnsettledBackup(journal, cmd.Power.VMID)
	}
	return nextManagedCommand(journal, "", nil, waits)
}

const (
	heldByBackup           = "waiting for this VM's backup or restore to finish"
	heldByUncertainBackup  = "this VM's backup needs attention. Check it in Backups; this runs once it is settled"
	heldByUncertainRestore = "this VM's restore needs attention. Check it in Backups; this runs once it is settled"
	heldBySnapshot         = "waiting for this VM's snapshot task to finish"
)

// noteHeldPower tells the operator that a backup, restore or snapshot holds a VM's task, and stops
// saying so once it no longer does. A stop is never held.
func noteHeldPower(s *Store, picked string) {
	journal := restoreTargets(s, s.State.Journal, false)
	reasons := map[string]string{}
	changed := false
	for id, entry := range journal {
		vmID := managedCommandVMID(entry.Command)
		if id == picked || entry.Status != "pending" || vmID == "" || stopsVM(entry.Command.Power) ||
			snapshotCommand(entry.Command.Kind) || backupCommand(entry.Command.Kind) {
			continue
		}
		reason, known := reasons[vmID]
		if !known {
			if reason = backupHoldReason(journal, vmID); reason == "" && hasUnsettledSnapshot(journal, vmID) {
				reason = heldBySnapshot
			}
			reasons[vmID] = reason
		}
		if reason != "" || entry.Error == heldByBackup || entry.Error == heldByUncertainBackup || entry.Error == heldByUncertainRestore || entry.Error == heldBySnapshot {
			changed = setBlocker(s, id, reason) || changed
		}
	}
	if changed {
		saveBlockers(s, "held power requests")
	}
}

// backupHoldReason says what a start waits for. A backup that needs attention still holds it:
// the backup may be reading the disks, and a restore may have replaced only some of them.
func backupHoldReason(journal map[string]JournalEntry, vmID string) string {
	if !hasUnsettledBackup(journal, vmID) {
		return ""
	}
	reason := heldByBackup
	for id, entry := range journal {
		if entry.Status != "needs_attention" || !hasUnsettledBackup(map[string]JournalEntry{id: entry}, vmID) {
			continue
		}
		if restoreBackupCommand(entry.Command.Kind) {
			return heldByUncertainRestore
		}
		reason = heldByUncertainBackup
	}
	return reason
}

// cancelOvertakenPower settles the VM's older start and reboot requests that are still waiting
// when a stop goes ahead of them: run later, they would undo the stop. One already sent to libvirt
// is never sent again, so it stays and settles from the VM's state.
func cancelOvertakenPower(s *Store, stopID string, history *usageHistory) error {
	stop := s.State.Journal[stopID]
	if stop.Status != "pending" || stop.Command == nil || !stopsVM(stop.Command.Power) {
		return nil
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for id, entry := range s.State.Journal {
		if entry.Status != "pending" || entry.Order >= stop.Order || entry.Command == nil || entry.Command.Power == nil ||
			stopsVM(entry.Command.Power) || entry.Command.Power.VMID != stop.Command.Power.VMID {
			continue
		}
		const reason = "Not run because the VM was asked to stop afterwards."
		if cancelled, err := engine.CancelPower(id, reason); err != nil || !cancelled {
			if err != nil {
				log.Printf("power request %s is left to its journal: %v", id, err)
			}
			continue
		}
		result := protocol.Result{OperationID: id, Status: "failed", Error: reason, ObservedAt: time.Now().UTC()}
		if err := completeBackgroundManagedCommand(s, managedCompletion{result: result, background: true}, history); err != nil {
			return err
		}
	}
	return nil
}

func dispatchCommand(entry JournalEntry) protocol.Command {
	cmd := *entry.Command
	if cmd.Power != nil {
		power := *cmd.Power
		if stopsVM(&power) {
			power.AfterOperationID = "" // the engine would refuse a stop after a change that failed
		} else if power.AfterOperationID == "" {
			power.AfterOperationID = entry.AfterOperationID
		}
		cmd.Power = &power
	}
	return cmd
}
