// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// backupScheduleFile is this host's place in each job's schedule. It is host-local and
// disposable: without it a job starts again from the next slot its definition saved, records the
// slots since then missed and fires the latest due slot that is not already on record.
const backupScheduleFile = "backup-schedule.json"

// BackupScheduleTickResult is one scheduler pass outcome for tests and dispatch.
type BackupScheduleTickResult struct {
	Missed   []protocol.BackupRun
	Dispatch []protocol.BackupRun
	Skipped  []protocol.BackupRun
}

// BackupSchedulePosition is how far this host has run one job: the last slot it fired and the
// last whole-job run request it ran.
type BackupSchedulePosition struct {
	LastSlot time.Time `json:"last_slot,omitzero"`
	Request  time.Time `json:"request,omitzero"`
}

func loadBackupSchedulePositions(s *Store) (map[string]BackupSchedulePosition, error) {
	positions := map[string]BackupSchedulePosition{}
	b, err := os.ReadFile(filepath.Join(s.dir, backupScheduleFile))
	if errors.Is(err, os.ErrNotExist) {
		return positions, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &positions); err != nil {
		log.Printf("backup schedule positions are unreadable; jobs start again from their next slot")
		return map[string]BackupSchedulePosition{}, nil
	}
	return positions, nil
}

func saveBackupSchedulePositions(s *Store, positions map[string]BackupSchedulePosition) error {
	b, err := json.Marshal(positions)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(filepath.Join(s.dir, backupScheduleFile), b, 0600)
}

// hostBackupJobs is what this host's backups run from: the job definitions, the run history the
// master holds and whether a cluster update holds new backups. The master reads its own records;
// a member reads its verified replica of them, so its jobs keep running while the master is away.
type hostBackupJobs struct {
	master   bool
	held     bool
	policies []protocol.BackupPolicy
	repos    map[string]protocol.BackupRepository
	history  []protocol.BackupRun
}

func loadHostBackupJobs(s *Store) (hostBackupJobs, error) {
	membership, err := Membership(s)
	if err != nil {
		return hostBackupJobs{}, ErrBackupUnavailable
	}
	jobs := hostBackupJobs{master: membership.MasterHostID == s.State.HostID, repos: map[string]protocol.BackupRepository{}}
	if jobs.master {
		state, err := loadClusterBackupPolicies(s)
		if err != nil {
			return hostBackupJobs{}, err
		}
		jobs.policies = slices.Collect(maps.Values(state.Policies))
		sort.Slice(jobs.policies, func(i, j int) bool { return jobs.policies[i].ID < jobs.policies[j].ID })
		jobs.held = clusterUpdateInProgress(s)
		return jobs, nil
	}
	record, err := loadClusterReplicaUnchecked(s)
	if err != nil {
		return hostBackupJobs{}, err
	}
	if record == nil || !record.Verified || record.Replica.ClusterID != membership.ClusterID || record.Replica.MemberHostID != s.State.HostID {
		// No jobs can be read here yet: the scheduler waits and keeps its positions.
		return hostBackupJobs{}, ErrBackupUnavailable
	}
	jobs.held = clusterUpdateActive(record.Replica.UpdateRollout)
	if record.Replica.BackupManifest == nil {
		return jobs, nil
	}
	err = walkClusterBackupAuthorityPages(s, record.Replica.BackupManifest, func(page *protocol.ClusterBackupAuthority) error {
		jobs.policies = append(jobs.policies, page.Definitions...)
		jobs.history = append(jobs.history, page.History...)
		for _, repo := range page.Repositories {
			jobs.repos[repo.ID] = repo
		}
		return nil
	})
	return jobs, err
}

// EvaluateBackupScheduleTick advances one job through its due slots for the given sources (VM IDs
// and application keys). Past-due slots are recorded missed (bounded); only the latest due slot
// fires. An occurrence already in existing is not run again. pending holds the sources with an
// unsettled run. A paused or disabled job has no due slots but still runs a requested run of the
// whole job.
func EvaluateBackupScheduleTick(policy protocol.BackupPolicy, position BackupSchedulePosition, sources []string, now time.Time, existing map[string]protocol.BackupRun, pending map[string]bool) (BackupScheduleTickResult, BackupSchedulePosition, error) {
	var out BackupScheduleTickResult
	scheduled := policy.Enabled && !policy.Paused
	requested := !policy.RunRequestedAt.IsZero() && !policy.RunRequestedAt.Equal(position.Request)
	if !scheduled && !requested {
		return out, position, nil
	}
	if err := policy.Valid(); err != nil {
		return out, position, ErrBackupInvalid
	}
	now = now.UTC()
	var slots []time.Time
	if scheduled {
		var err error
		// Until this host has fired a slot, the job's next occurrence when it was saved bounds
		// the first wake.
		if slots, _, err = dueScheduleSlots(policy.Rule, policy.TimeZone, position.LastSlot, policy.NextDispatchAt, now); err != nil {
			return out, position, err
		}
	}
	dispatch := func(slot time.Time, manual bool) error {
		for _, source := range sources {
			occID := protocol.BackupOccurrenceID(policy.ScheduleID, source, slot)
			if _, ok := existing[occID]; ok {
				continue
			}
			if pending[source] {
				reason := "prior backup still unsettled for this VM"
				if policyVMSource(source) == "" {
					reason = "prior backup or restore still unsettled for this application"
				}
				run, err := buildOccurrenceRun(policy, source, slot, "overlap", "skipped_overlap", reason)
				if err != nil {
					return err
				}
				run.Manual = manual
				out.Skipped = append(out.Skipped, run)
				existing[occID] = run
				continue
			}
			run, err := buildOccurrenceRun(policy, source, slot, "reserved", "pending", "")
			if err != nil {
				return err
			}
			run.Manual = manual
			out.Dispatch = append(out.Dispatch, run)
			existing[occID] = run
			pending[source] = true
		}
		return nil
	}
	if len(slots) > 0 {
		// All but the latest due slot are missed (no catch-up storm). Latest may dispatch.
		dispatchSlot := slots[len(slots)-1]
		for _, slot := range slots[:len(slots)-1] {
			for _, source := range sources {
				run, err := buildOccurrenceRun(policy, source, slot, "missed", "missed", "scheduler downtime; occurrence not catch-up dispatched")
				if err != nil {
					return out, position, err
				}
				if _, ok := existing[run.OccurrenceID]; ok {
					continue
				}
				out.Missed = append(out.Missed, run)
				existing[run.OccurrenceID] = run
			}
		}
		if err := dispatch(dispatchSlot, false); err != nil {
			return out, position, err
		}
		position.LastSlot = dispatchSlot
	}
	// A requested run of the whole job is one more occurrence at the time it was asked for: a
	// retried request names the same occurrences, and a source still busy is skipped as overlap.
	// Its runs are marked manual, as the schedule did not start them.
	if requested {
		if err := dispatch(policy.RunRequestedAt.UTC(), true); err != nil {
			return out, position, err
		}
		position.Request = policy.RunRequestedAt
	}
	return out, position, nil
}

// dueScheduleSlots is the cursor arithmetic backup and snapshot policies share: the due
// occurrences in (last, now], oldest first and bounded so downtime never storms, and the
// policy's next occurrence. With no due slot the next occurrence is returned as stored, or
// recomputed when it is unset or already past.
func dueScheduleSlots(rule protocol.BackupScheduleRule, timeZone string, last, next, now time.Time) ([]time.Time, time.Time, error) {
	after := last
	if after.IsZero() && !next.IsZero() {
		// First wake: only consider from just before next, not unbounded history.
		after = next.Add(-time.Second)
	}
	if after.IsZero() {
		after = now.Add(-time.Second)
	}
	slots, err := protocol.BackupOccurrenceDueSlots(rule, timeZone, after, now, protocol.BackupMissedCatchUpCap)
	if err != nil {
		return nil, next, err
	}
	if len(slots) == 0 {
		if next.IsZero() || !next.After(now) {
			next, err = protocol.NextBackupOccurrence(rule, timeZone, now.Add(time.Second))
		}
		return nil, next, err
	}
	next, err = protocol.NextBackupOccurrence(rule, timeZone, slots[len(slots)-1].Add(time.Second))
	return slots, next, err
}

// policyVMSource is the VM ID of a policy source key, or "" for an application's key. VM IDs are
// UUIDs, so they never carry the application prefix.
func policyVMSource(source string) string {
	if strings.HasPrefix(source, protocol.BackupAppSourceKey("")) {
		return ""
	}
	return source
}

// buildOccurrenceRun is one source's run of an occurrence. An application's run records the
// folders, capture mode and retention the policy gave it then.
func buildOccurrenceRun(policy protocol.BackupPolicy, source string, slot time.Time, stage, status, errMsg string) (protocol.BackupRun, error) {
	occID := protocol.BackupOccurrenceID(policy.ScheduleID, source, slot)
	now := time.Now().UTC()
	retention := policy.EffectiveRetention(source)
	run := protocol.BackupRun{
		OperationID: occID, Kind: protocol.BackupKindScheduled, ClusterID: policy.ClusterID,
		VMID: source, RepositoryID: policy.RepositoryID, PolicyID: policy.ID, ScheduleID: policy.ScheduleID,
		OccurrenceID: occID, PolicyRevision: policy.Revision, OccurrenceAt: slot,
		CaptureMode: policy.EffectiveCaptureMode(source), Retention: &retention,
		Stage: stage, Status: status, Error: errMsg, CreatedAt: now, UpdatedAt: now,
	}
	if policyVMSource(source) == "" {
		for _, app := range policy.Apps {
			if protocol.BackupAppSourceKey(app.AppID) == source {
				appRetention := policy.EffectiveAppRetention(app.AppID)
				run.VMID, run.AppID, run.AppFolders = "", app.AppID, maps.Clone(app.Folders)
				run.CaptureMode, run.Retention = policy.EffectiveAppCaptureMode(app.AppID), &appRetention
			}
		}
	}
	if err := run.Valid(); err != nil {
		return protocol.BackupRun{}, err
	}
	return run, nil
}

// ApplyBackupScheduleTick fires this host's due slots. Every host, the master included, runs each
// job for the VMs defined on it, from the job definitions it holds, so neither the Controller
// nor, for a member, the master needs to be reachable. The master also fires the jobs'
// applications and fails a slot of a VM the cluster no longer holds.
func ApplyBackupScheduleTick(s *Store, now time.Time) ([]BackupScheduleTickResult, error) {
	_, release, err := vmhost.WithBondStorageConsumer(context.Background(), s.dir)
	if err != nil {
		return nil, nil
	}
	defer release()
	jobs, err := loadHostBackupJobs(s)
	// Until a member can read its jobs, and during a cluster update, no slot is fired or recorded
	// and no position moves, so the latest slot due meanwhile runs once afterwards.
	if errors.Is(err, ErrBackupUnavailable) || err == nil && jobs.held {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return nil, err
	}
	positions, err := loadBackupSchedulePositions(s)
	if err != nil {
		return nil, err
	}
	existing := map[string]protocol.BackupRun{}
	for _, r := range slices.Concat(jobs.history, runs) {
		if r.OccurrenceID != "" {
			existing[r.OccurrenceID] = r
		}
		existing[r.OperationID] = r
	}
	pending := map[string]bool{}
	for _, r := range runs {
		// A member counts only the runs it executes: a demoted master keeps the old ones of others.
		if !jobs.master && r.HostID != s.State.HostID {
			continue
		}
		if source := backupRunSourceKey(r); (r.Status == "pending" || r.Status == "needs_attention") && source != "" {
			pending[source] = true
		}
	}
	records, conflicts, available, err := localClusterVMRecords(s)
	if err != nil {
		return nil, err
	}
	for vmID, record := range records {
		if record.PendingCrossSite != nil {
			pending[vmID] = true
		}
	}
	var results []BackupScheduleTickResult
	moved := map[string]BackupSchedulePosition{}
	for _, policy := range jobs.policies {
		// A host fires only the VMs it holds, as its own records show. The master also takes the
		// VMs the cluster no longer holds, whose slots then fail, and the job's applications.
		var sources []string
		for _, vmID := range policy.VMIDs {
			vm, err := lookupClusterVMSpec(s, vmID)
			owner := records[vmID].HostID
			if err == nil && vm.HostID == s.State.HostID && available && !slices.Contains(conflicts, vmID) && (owner == "" || owner == s.State.HostID) ||
				errors.Is(err, ErrBackupNotFound) && jobs.master {
				sources = append(sources, vmID)
			}
		}
		tick, position, err := EvaluateBackupScheduleTick(policy, positions[policy.ID], sources, now, existing, pending)
		if err != nil {
			return results, err
		}
		if jobs.master && len(policy.Apps) > 0 {
			// The master's applications keep their own place in the schedule, so a newly
			// promoted master starts them from the job's next slot, not from its own VMs' place.
			var apps []string
			for _, app := range policy.Apps {
				apps = append(apps, protocol.BackupAppSourceKey(app.AppID))
			}
			appTick, appPosition, err := EvaluateBackupScheduleTick(policy, positions[policy.ID+"/apps"], apps, now, existing, pending)
			if err != nil {
				return results, err
			}
			tick.Missed, tick.Skipped = slices.Concat(tick.Missed, appTick.Missed), slices.Concat(tick.Skipped, appTick.Skipped)
			tick.Dispatch = slices.Concat(tick.Dispatch, appTick.Dispatch)
			moved[policy.ID+"/apps"] = appPosition
		}
		for _, run := range slices.Concat(tick.Missed, tick.Skipped) {
			if err := saveScheduledBackupRun(s, run); err != nil {
				return results, err
			}
		}
		for _, run := range tick.Dispatch {
			if run.AppID != "" {
				if err := reserveScheduledAppBackupRun(s, policy, run); err != nil {
					return results, err
				}
				continue
			}
			if _, err := lookupClusterVMSpec(s, run.VMID); err != nil {
				// A VM that left the cluster or whose definition cannot be read fails only its own
				// occurrence; the other policies and VMs still dispatch.
				reason := "the VM definition could not be read"
				if errors.Is(err, ErrBackupNotFound) {
					reason = "the VM is no longer in this cluster"
				}
				log.Printf("backup policy %s: occurrence %s for VM %s not started: %v", policy.ID, run.OperationID, run.VMID, err)
				if err := recordUndispatchedBackupRun(s, run, "failed", "failed", reason); err != nil {
					return results, err
				}
				continue
			}
			prepared, cmd, err := prepareScheduledBackupRun(s, run, jobs.repos)
			if err != nil {
				log.Printf("backup policy %s: occurrence %s for VM %s not started: %v", policy.ID, run.OperationID, run.VMID, err)
				if err := recordUndispatchedBackupRun(s, run, "failed", "failed", "the backup command could not be prepared"); err != nil {
					return results, err
				}
				continue
			}
			run = prepared
			if _, err := ReserveClusterBackupRun(s, run); err != nil {
				switch {
				case errors.Is(err, ErrBackupPolicyNotFound):
					// The policy was deleted mid-tick.
				case errors.Is(err, ErrBackupConflict):
					reason := "the backup repository was busy with another operation"
					var refusal appBackupRefusal
					if errors.Is(err, errBackupHostPower) {
						reason = backupHostPowerReason
					} else if errors.Is(err, storageRemovalConflict{}) {
						reason = storageRemovalRefused
					} else if errors.As(err, &refusal) {
						reason = refusal.reason // a cluster update, or another change to the VM
					}
					if err := recordUndispatchedBackupRun(s, run, "busy", "skipped_overlap", reason); err != nil {
						return results, err
					}
				default:
					return results, err
				}
				continue
			}
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
				run.Status, run.Stage, run.Error = "needs_attention", "dispatch", err.Error()
				run.UpdatedAt = time.Now().UTC()
				_ = saveScheduledBackupRun(s, run)
			}
		}
		moved[policy.ID] = position
		results = append(results, tick)
	}
	if !maps.Equal(positions, moved) {
		if err := saveBackupSchedulePositions(s, moved); err != nil {
			return results, err
		}
	}
	return results, nil
}

// saveScheduledBackupRun records a slot's run in this host's own run store; the master's history
// learns of a member's runs from its reports. A VM's slot is the run of the host that fired it.
func saveScheduledBackupRun(s *Store, run protocol.BackupRun) error {
	if run.AppID == "" && run.HostID == "" {
		run.HostID = s.State.HostID
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	// A run from the master's own jobs (loadHostBackupJobs) needs its writable authority, which a
	// master handing its authority to another host no longer has.
	if membership, err := Membership(s); err == nil && membership.MasterHostID == s.State.HostID {
		if err := requireClusterAuthorityWritable(s); err != nil {
			return err
		}
	}
	return saveClusterBackupRun(s, run)
}

// prepareScheduledBackupRun binds the exact command intent and the point's repository
// path before the reservation. repos are the replicated repository definitions, which name the
// point on a member that has not used the repository yet.
func prepareScheduledBackupRun(s *Store, run protocol.BackupRun, repos map[string]protocol.BackupRepository) (protocol.BackupRun, protocol.Command, error) {
	vm, err := lookupClusterVMSpec(s, run.VMID)
	if err != nil {
		return protocol.BackupRun{}, protocol.Command{}, err
	}
	cmd := protocol.Command{
		OperationID: run.OperationID, Kind: "backup-now",
		VM:     &vm,
		Backup: &protocol.BackupNowRequest{RepositoryID: run.RepositoryID, Consistency: run.CaptureMode, PolicyID: run.PolicyID},
	}
	run.HostID = vm.HostID
	intent, err := backupIntentSHA256(cmd)
	if err != nil {
		return protocol.BackupRun{}, protocol.Command{}, err
	}
	run.IntentSHA256 = intent
	if run.PointPath == "" {
		repo, err := GetClusterBackupRepository(s, run.RepositoryID)
		if replicated, ok := repos[run.RepositoryID]; ok && errors.Is(err, ErrBackupRepoNotFound) {
			repo, err = replicated, nil
		}
		if err != nil {
			return protocol.BackupRun{}, protocol.Command{}, err
		}
		run.PointPath = newBackupPointPath(s, repo, protocol.BackupLayoutVMs, vm.Name, vm.ID, run.OperationID, cmp.Or(run.OccurrenceAt, run.CreatedAt))
	}
	run.RecoveryPointID = path.Base(run.PointPath)
	return run, cmd, nil
}

func lookupClusterVMSpec(s *Store, vmID string) (protocol.VMCreateSpec, error) {
	if vm, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).VMDefinition(vmID); err == nil {
		return vm, nil
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return protocol.VMCreateSpec{}, err
	}
	rec, ok := state.VMs[vmID]
	if !ok {
		return protocol.VMCreateSpec{}, ErrBackupNotFound
	}
	return rec.Spec, nil
}

// RequestClusterBackupPolicyRun asks every host to run the whole job as an occurrence at the
// given time. It changes no revision, so an operator's edit in progress still applies. Each new
// request replaces the job's latest one, and each host runs it once for its own sources, whether
// or not other hosts have run an earlier one. A paused or disabled job runs too; pausing stops
// only its schedule.
func RequestClusterBackupPolicyRun(s *Store, policyID string, at time.Time) (protocol.BackupPolicy, error) {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if err := masterBackupCluster(s, ""); err != nil {
		return protocol.BackupPolicy{}, err
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return protocol.BackupPolicy{}, err
	}
	state, err := loadClusterBackupPolicies(s)
	if err != nil {
		return protocol.BackupPolicy{}, err
	}
	policy, ok := state.Policies[policyID]
	switch {
	case !ok:
		return protocol.BackupPolicy{}, ErrBackupPolicyNotFound
	case !at.Truncate(time.Second).After(policy.RunRequestedAt):
		// A retry, or a request in the same second as the latest: never move the request back.
		return policy, nil
	}
	policy.RunRequestedAt = at.UTC().Truncate(time.Second)
	state.Policies[policyID] = policy
	if err := saveClusterBackupPolicies(s, state); err != nil {
		return protocol.BackupPolicy{}, err
	}
	return policy, nil
}

// ReservePolicyRunNow reserves and queues one VM's run of a job on the host that holds the VM,
// master or member, from the job definitions this host holds. It needs no receipt from the
// master and does not move the job's schedule. A retry of the same operation returns the run
// already reserved; a VM defined on another host is refused as a conflict.
func ReservePolicyRunNow(s *Store, policyID, vmID, operationID string) (protocol.BackupRun, error) {
	if !protocol.ValidSnapshotOperationID(operationID) || vmID == "" {
		return protocol.BackupRun{}, ErrBackupInvalid
	}
	if existing, err := loadClusterBackupRun(s, operationID); err == nil {
		if existing.Kind != protocol.BackupKindPolicyRunNow || existing.PolicyID != policyID || existing.VMID != vmID {
			return protocol.BackupRun{}, ErrBackupConflict
		}
		if existing.Status == "pending" {
			prepared, cmd, err := prepareScheduledBackupRun(s, existing, nil)
			if err != nil || prepared.IntentSHA256 != existing.IntentSHA256 || existing.HostID != prepared.HostID {
				return existing, ErrBackupConflict
			}
			if err := queuePolicyRunNowBackup(s, cmd, policyID, vmID); err != nil {
				return existing, err
			}
		}
		return existing, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return protocol.BackupRun{}, err
	}
	jobs, err := loadHostBackupJobs(s)
	if err != nil {
		return protocol.BackupRun{}, err
	}
	i := slices.IndexFunc(jobs.policies, func(p protocol.BackupPolicy) bool { return p.ID == policyID })
	if i < 0 {
		return protocol.BackupRun{}, ErrBackupPolicyNotFound
	}
	policy := jobs.policies[i]
	if !slices.Contains(policy.VMIDs, vmID) {
		return protocol.BackupRun{}, ErrBackupInvalid
	}
	vm, err := lookupClusterVMSpec(s, vmID)
	if err != nil {
		return protocol.BackupRun{}, err
	}
	if vm.HostID != s.State.HostID {
		return protocol.BackupRun{}, ErrBackupConflict
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return protocol.BackupRun{}, err
	}
	for _, prior := range runs {
		// Only this host's own runs count: a demoted master keeps the old runs of other hosts.
		if prior.HostID != s.State.HostID || prior.Status != "pending" && prior.Status != "needs_attention" {
			continue
		}
		if prior.VMID == vmID {
			return protocol.BackupRun{}, ErrBackupConflict
		}
	}
	now := time.Now().UTC()
	retention := policy.EffectiveRetention(vmID)
	run := protocol.BackupRun{
		OperationID: operationID, Kind: protocol.BackupKindPolicyRunNow, ClusterID: policy.ClusterID,
		VMID: vmID, RepositoryID: policy.RepositoryID, PolicyID: policy.ID, ScheduleID: policy.ScheduleID,
		PolicyRevision: policy.Revision,
		CaptureMode:    policy.EffectiveCaptureMode(vmID), Retention: &retention,
		Stage: "reserved", Status: "pending", CreatedAt: now, UpdatedAt: now,
	}
	run, cmd, err := prepareScheduledBackupRun(s, run, jobs.repos)
	if err != nil {
		return protocol.BackupRun{}, err
	}
	reserved, err := ReserveClusterBackupRun(s, run)
	if err != nil {
		return protocol.BackupRun{}, err
	}
	if err := queuePolicyRunNowBackup(s, cmd, policyID, vmID); err != nil {
		return reserved, err
	}
	return reserved, nil
}

func queuePolicyRunNowBackup(s *Store, cmd protocol.Command, policyID, vmID string) error {
	if entry, ok := s.State.Journal[cmd.OperationID]; ok && entry.Command != nil && entry.Command.Kind == protocol.BackupKindPolicyRunNow {
		if entry.Status != "pending" || entry.Command.BackupPolicy == nil || entry.Command.BackupPolicy.ID != policyID ||
			entry.Command.VM == nil || entry.Command.VM.ID != vmID {
			return ErrBackupConflict
		}
		entry.Command = &cmd
		if cmd.Kind == protocol.BackupKindBackupNow && entry.OrderSpan == 0 {
			// The run now becomes a backup: it takes the orders its snapshot step keeps, after every
			// order already given, so no other operation is ordered between them.
			top := s.State.LastOrder
			for _, other := range s.State.Journal {
				top = max(top, journalEntryEndOrder(other))
			}
			if top > math.MaxUint64-1-backupSnapshotStepOrders {
				return errors.New("command admission order exhausted")
			}
			entry.Order, entry.OrderSpan = top+1, backupSnapshotStepOrders
			s.State.LastOrder = max(s.State.LastOrder, entry.Order+entry.OrderSpan)
		}
		s.State.Journal[cmd.OperationID] = entry
		return s.Save()
	}
	return applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}})
}

// reserveScheduledAppBackupRun reserves an application's due run for its capture host, or records
// why it did not start. The master queues its own captures; a member's is sent by the master's
// peer scheduler.
func reserveScheduledAppBackupRun(s *Store, policy protocol.BackupPolicy, run protocol.BackupRun) error {
	prepared, err := prepareAppBackupRun(s, run)
	var refusal appBackupRefusal
	switch {
	case errors.Is(err, ErrBackupConflict):
		return recordUndispatchedBackupRun(s, run, "busy", "skipped_overlap", err.Error())
	case errors.As(err, &refusal):
		return recordUndispatchedBackupRun(s, run, "failed", "failed", refusal.reason)
	case err != nil:
		log.Printf("backup policy %s: occurrence %s for application %s not started: %v", policy.ID, run.OperationID, run.AppID, err)
		return recordUndispatchedBackupRun(s, run, "failed", "failed", "the backup could not be prepared")
	}
	if prepared.IntentSHA256, err = backupIntentSHA256(appBackupCommand(prepared)); err != nil {
		return err
	}
	if _, err := ReserveClusterBackupRun(s, prepared); err != nil {
		switch {
		case errors.Is(err, ErrBackupPolicyNotFound):
			return nil // The policy was deleted mid-tick.
		case errors.Is(err, errBackupHostPower):
			return recordUndispatchedBackupRun(s, run, "busy", "skipped_overlap", backupHostPowerReason)
		case errors.Is(err, errBackupHeldForUpdate):
			return recordUndispatchedBackupRun(s, run, "busy", "skipped_overlap", errBackupHeldForUpdate.reason)
		case errors.Is(err, storageRemovalConflict{}):
			return recordUndispatchedBackupRun(s, run, "busy", "skipped_overlap", storageRemovalRefused)
		case errors.Is(err, ErrBackupConflict):
			return recordUndispatchedBackupRun(s, run, "busy", "skipped_overlap", "a backup or restore of the application is already running")
		}
		return err
	}
	if prepared.HostID == s.State.HostID {
		if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{appBackupCommand(prepared)}}); err != nil {
			prepared.Status, prepared.Stage, prepared.Error = "needs_attention", "dispatch", err.Error()
			prepared.UpdatedAt = time.Now().UTC()
			_ = saveScheduledBackupRun(s, prepared)
		}
	}
	return nil
}

// recordUndispatchedBackupRun persists a due occurrence that could not start, so a slot
// never passes without a visible record.
func recordUndispatchedBackupRun(s *Store, run protocol.BackupRun, stage, status, reason string) error {
	run.Stage, run.Status, run.Error = stage, status, reason
	run.UpdatedAt = time.Now().UTC()
	return saveScheduledBackupRun(s, run)
}
