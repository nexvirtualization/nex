// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	// A due create the owner has not accepted within the slot grace is recorded failed; the
	// next occurrence is then a fresh attempt.
	snapshotSlotGrace = 15 * time.Minute
	// An accepted create whose point is not in the catalog after this long, or a retention
	// delete whose point is still there, is recorded failed.
	snapshotTakenGrace = 30 * time.Minute
	snapshotPruneGrace = 30 * time.Minute
	// A policy's PruneError holds one message; the per-VM run errors are shorter, see SnapshotRunErrorMax.
	snapshotPruneErrorLimit = 400

	snapshotSchedulePeerPath  = "/api/v1/cluster/snapshot-schedule"
	snapshotSchedulePeerLimit = 64 << 10
)

// scheduledJournalMargin is the room under the 10000-entry caps of the local command journal and
// the engine's journal/ that the scheduler leaves to work an operator starts. Neither
// journal is retired, and a full one stops managed operations or Core itself, so the scheduler,
// an automatic producer of entries, stops admitting work before it spends that room.
const scheduledJournalMargin = 500

// ErrSnapshotJournalFull is an owner's refusal of scheduled work while one of its journals is
// within scheduledJournalMargin of its cap.
var ErrSnapshotJournalFull = errors.New("too many actions are waiting on this host; scheduled snapshots are paused until they finish")

// SnapshotScheduleWork is one snapshot command the master asks a VM's owner to take.
type SnapshotScheduleWork struct {
	PolicyID    string           `json:"policy_id"`
	VMID        string           `json:"vm_id"`
	OperationID string           `json:"operation_id"`
	HostID      string           `json:"host_id"`
	Command     protocol.Command `json:"command"`
}

func (w SnapshotScheduleWork) create() bool { return w.Command.Kind == "snapshot-create" }

type snapshotWorkOutcome struct {
	work     SnapshotScheduleWork
	accepted bool // the owner has the operation; its journal makes a repeat a no-op
	failed   bool // a final refusal; the operation will not run
	busy     bool // the owner is occupied with the VM; waiting for it never starts the slot grace
	message  string
}

// snapshotOwnPoints lists the points a policy took of a VM, oldest first.
func snapshotOwnPoints(record clusterVMRecord, policyID string) []protocol.ClusterVMSnapshot {
	var own []protocol.ClusterVMSnapshot
	for _, snapshot := range record.Snapshots {
		if snapshot.Origin == protocol.SnapshotOriginSchedule && snapshot.OriginID == policyID {
			own = append(own, snapshot)
		}
	}
	sort.Slice(own, func(i, j int) bool {
		if !own[i].CreatedAt.Equal(own[j].CreatedAt) {
			return own[i].CreatedAt.Before(own[j].CreatedAt)
		}
		return own[i].ID < own[j].ID
	})
	return own
}

func snapshotCatalogHas(record clusterVMRecord, id string) bool {
	return slices.ContainsFunc(record.Snapshots, func(s protocol.ClusterVMSnapshot) bool { return s.ID == id })
}

func snapshotRunIndex(p *protocol.SnapshotPolicy, vmID string) int {
	return slices.IndexFunc(p.Runs, func(r protocol.SnapshotPolicyVMRun) bool { return r.VMID == vmID })
}

// ApplySnapshotScheduleTick is one scheduler pass on the cluster master. It advances each active
// policy's cursor through the shared backup schedule evaluator, records the latest due slot of
// each VM as a pending run, takes it by asking the VM's owner (an exact create keyed by the
// policy, VM and slot, so a retry or a restart never takes a second point), and prunes the
// policy's own oldest points beyond its keep count. It runs on Run's goroutine: work for a VM
// this host owns is accepted here; work for another host is returned for DispatchSnapshotScheduleWork.
// No Controller is involved.
func ApplySnapshotScheduleTick(ctx context.Context, s *Store, now time.Time) ([]SnapshotScheduleWork, error) {
	if masterBackupCluster(s, "") != nil {
		return nil, nil
	}
	now = now.UTC()
	work, err := planSnapshotSchedule(s, now)
	if err != nil || len(work) == 0 {
		return nil, err
	}
	var remote []SnapshotScheduleWork
	var outcomes []snapshotWorkOutcome
	for _, w := range work {
		if w.HostID != s.State.HostID {
			remote = append(remote, w)
			continue
		}
		cmd := w.Command
		response := acceptScheduledSnapshot(ctx, s, SnapshotRequest{VMID: w.VMID, Command: &cmd})
		var persistence persistenceError
		if errors.As(response.Err, &persistence) {
			return nil, persistence // the journal write failed: Run stops, as for every other admission
		}
		status := ""
		if response.Result != nil {
			status = response.Result.Status
		}
		outcomes = append(outcomes, snapshotOutcomeOf(w, status, response.Result, response.Err))
	}
	return remote, applySnapshotOutcomes(s, now, outcomes)
}

// acceptScheduledSnapshot admits one scheduler command on Run's goroutine. A new operation is
// refused while a journal is nearly full: the scheduler is an automatic producer of journal
// entries, and a full journal would stop the host's managed operations or Core itself.
func acceptScheduledSnapshot(ctx context.Context, s *Store, request SnapshotRequest) SnapshotResponse {
	if _, held := s.State.Journal[request.Command.OperationID]; !held && scheduledJournalNearlyFull(s) {
		return SnapshotResponse{Err: ErrSnapshotJournalFull}
	}
	return acceptSnapshotRequest(ctx, s, request)
}

func scheduledJournalNearlyFull(s *Store) bool {
	const limit = commandJournalCap - scheduledJournalMargin
	if len(s.State.Journal) >= limit {
		return true
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, vmhost.JournalDir))
	if err != nil {
		return false
	}
	held := 0
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			held++
		}
	}
	return held >= limit
}

func snapshotOutcomeOf(w SnapshotScheduleWork, status string, result *protocol.Result, err error) snapshotWorkOutcome {
	out := snapshotWorkOutcome{work: w}
	switch {
	case err == nil && status == "failed":
		out.failed = true
		out.message = "the VM's host refused the snapshot"
		if result != nil && result.Error != "" {
			out.message = result.Error
		}
	case err == nil:
		out.accepted = true
	case errors.Is(err, ErrSnapshotTargetNotFound) && !w.create():
		out.accepted = true // already gone
	case errors.Is(err, ErrSnapshotConflict):
		out.busy = true
		out.message = "the VM's host is busy with another snapshot action; retrying"
	case errors.Is(err, ErrSnapshotJournalFull):
		out.failed = true
		out.message = err.Error()
	case errors.Is(err, ErrSnapshotInvalid):
		out.failed = true // as a member's "invalid" answer is
		out.message = "the VM's host refused the request as not valid"
	default:
		out.message = "the VM's host could not take the request now; retrying"
	}
	return out
}

// truncateSnapshotMessage bounds a stored message by its JSON-encoded length, the size that
// counts against an authority page: quotes, <, >, & and control characters encode longer.
func truncateSnapshotMessage(message string, limit int) string {
	if len(message) > limit {
		message = strings.ToValidUTF8(message[:limit], "")
	}
	for protocol.SnapshotMessageLen(message) > limit {
		_, size := utf8.DecodeLastRuneInString(message)
		message = message[:len(message)-size]
	}
	return message
}

// planSnapshotSchedule evaluates every active policy under the authority lock, persists the
// cursor, run and prune bookkeeping it changed, and returns the commands to send.
func planSnapshotSchedule(s *Store, now time.Time) ([]SnapshotScheduleWork, error) {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if requireClusterAuthorityWritable(s) != nil {
		return nil, nil // a master that handed its authority over writes none of it
	}
	state, err := loadClusterSnapshotPolicies(s)
	if err != nil || len(state.Policies) == 0 {
		return nil, err
	}
	clusterVMMu.Lock()
	vms, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	// Creates this host owns and still holds unsettled (queued behind another operation or
	// running) are in progress, however long they have waited.
	unsettled := unsettledSnapshotCreates(s.State.Journal)
	var work []SnapshotScheduleWork
	changed := false
	for _, id := range sortedSnapshotPolicyIDs(state.Policies) {
		policy := state.Policies[id]
		if !snapshotPolicyActive(policy) {
			continue
		}
		updated, planned, err := planSnapshotPolicy(policy, vms.VMs, now, unsettled)
		if err != nil {
			log.Printf("snapshot policy %s: schedule could not be evaluated: %v", id, err)
			continue
		}
		work = append(work, planned...)
		if !snapshotPolicyEqual(policy, updated) {
			state.Policies[id] = updated
			changed = true
		}
	}
	if changed {
		if err := saveClusterSnapshotPolicies(s, state); err != nil {
			return nil, err
		}
	}
	return work, nil
}

func sortedSnapshotPolicyIDs(policies map[string]protocol.SnapshotPolicy) []string {
	ids := make([]string, 0, len(policies))
	for id := range policies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func snapshotPolicyEqual(a, b protocol.SnapshotPolicy) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

// unsettledSnapshotCreates names the snapshot creates this host's journal still holds pending or
// needing attention. The owner runs one snapshot, restore or clone at a time, and none of
// a VM being backed up, so an accepted create can wait behind a long backup before it takes its point.
func unsettledSnapshotCreates(journal map[string]JournalEntry) map[string]bool {
	unsettled := map[string]bool{}
	for id, entry := range journal {
		if entry.Command != nil && entry.Command.Kind == "snapshot-create" && (entry.Status == "pending" || entry.Status == "needs_attention") {
			unsettled[id] = true
		}
	}
	return unsettled
}

// planSnapshotPolicy is the pure step of a pass over one active policy: the fake-clock tests
// drive it directly. unsettled holds the operations the owner this host runs has not finished.
func planSnapshotPolicy(policy protocol.SnapshotPolicy, vms map[string]clusterVMRecord, now time.Time, unsettled map[string]bool) (protocol.SnapshotPolicy, []SnapshotScheduleWork, error) {
	slots, nextAt, err := dueScheduleSlots(policy.Rule, policy.TimeZone, policy.LastDispatchAt, policy.NextDispatchAt, now)
	if err != nil {
		return policy, nil, err
	}
	policy.Runs = slices.Clone(policy.Runs)
	policy.Prunes = slices.Clone(policy.Prunes)
	if len(slots) > 0 {
		// Only the latest due slot is taken; earlier ones are recorded missed, never caught up.
		slot := slots[len(slots)-1]
		for _, vmID := range policy.VMIDs {
			run := protocol.SnapshotPolicyVMRun{
				VMID: vmID, Slot: slot, OperationID: protocol.SnapshotOccurrenceID(policy.ID, vmID, slot),
				Missed: len(slots) - 1, Status: protocol.SnapshotRunPending, UpdatedAt: now,
			}
			if i := snapshotRunIndex(&policy, vmID); i >= 0 {
				policy.Runs[i] = run
			} else {
				policy.Runs = append(policy.Runs, run)
			}
		}
		policy.LastDispatchAt, policy.UpdatedAt = slot, now
	}
	policy.NextDispatchAt = nextAt
	var work []SnapshotScheduleWork
	outstandingPrune := false
	for _, vmID := range policy.VMIDs {
		record, known := vms[vmID]
		i := snapshotRunIndex(&policy, vmID)
		var run protocol.SnapshotPolicyVMRun
		if i >= 0 {
			run = policy.Runs[i]
		}
		own := snapshotOwnPoints(record, policy.ID)
		switch {
		case i < 0:
		case run.Status == protocol.SnapshotRunFailed && known && snapshotCatalogHas(record, run.OperationID):
			// An owner queued behind a long operation took the point after the grace ran out
			// (or Core never heard its answer): a point in the catalog is a taken slot.
			run.Status, run.Error, run.UpdatedAt = protocol.SnapshotRunTaken, "", now
			policy.Runs[i] = run
		case run.Status == protocol.SnapshotRunPending || run.Status == protocol.SnapshotRunDispatched:
			switch {
			case known && snapshotCatalogHas(record, run.OperationID):
				run.Status, run.Error, run.UpdatedAt = protocol.SnapshotRunTaken, "", now
			case !known:
				run.Status, run.Error, run.UpdatedAt = protocol.SnapshotRunFailed, "the VM is no longer in this cluster", now
			case run.Status == protocol.SnapshotRunPending && !run.Slot.Equal(policy.LastDispatchAt):
				// Resuming or editing restarts the cursor: a slot that passed before is never run late.
				run.Status, run.Error, run.UpdatedAt = protocol.SnapshotRunFailed, "the schedule was paused or edited before this snapshot was taken", now
			case run.Status == protocol.SnapshotRunPending && !run.FirstAttemptAt.IsZero() && now.Sub(run.FirstAttemptAt) > snapshotSlotGrace:
				if run.Error == "" {
					run.Error = "the VM's host did not take the snapshot in time"
				}
				run.Status, run.UpdatedAt = protocol.SnapshotRunFailed, now
			case run.Status == protocol.SnapshotRunDispatched && record.PendingRecovery == nil && !unsettled[run.OperationID] && now.Sub(run.UpdatedAt) > snapshotTakenGrace:
				run.Status, run.Error, run.UpdatedAt = protocol.SnapshotRunFailed, "the VM's host accepted it, but the snapshot is not listed yet; this changes to taken if it appears", now
			}
			policy.Runs[i] = run
		}
		if !known {
			continue
		}
		busy := record.PendingRecovery != nil || record.PendingCrossSite != nil
		pendingCreate := i >= 0 && run.Status == protocol.SnapshotRunPending
		// Retention: only this policy's own points, oldest first, one at a time. A catalog at its
		// limit cannot take the next point before a delete, so a due create first prunes.
		full := len(record.Snapshots) >= clusterVMSnapshotLimit && len(own) > 0
		over := len(own) > policy.Keep || pendingCreate && full
		slotRef := run.Slot
		if slotRef.IsZero() {
			slotRef = policy.LastDispatchAt
		}
		if slotRef.IsZero() {
			slotRef = policy.CreatedAt
		}
		kept := policy.Prunes[:0:0]
		for _, held := range policy.Prunes {
			if held.VMID == vmID && !snapshotCatalogHas(vms[vmID], held.SnapshotID) {
				continue // the delete finished
			}
			kept = append(kept, held)
		}
		policy.Prunes = kept
		if over {
			victim := own[0]
			opID := protocol.SnapshotPruneID(policy.ID, vmID, victim.ID, slotRef)
			j := slices.IndexFunc(policy.Prunes, func(p protocol.SnapshotPolicyPrune) bool { return p.OperationID == opID })
			outstandingPrune = true
			switch {
			case j >= 0 && now.Sub(policy.Prunes[j].DispatchedAt) > snapshotPruneGrace && !busy:
				policy.PruneError = truncateSnapshotMessage(fmt.Sprintf("retention could not delete snapshot %q of VM %s (operation %s did not finish); it is retried at the next scheduled run", victim.Name, vmID, opID), snapshotPruneErrorLimit)
			case j < 0 && !busy:
				work = append(work, SnapshotScheduleWork{PolicyID: policy.ID, VMID: vmID, OperationID: opID, HostID: record.HostID,
					Command: protocol.Command{OperationID: opID, Kind: "snapshot-delete", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: victim.ID}}})
				continue // the owner admits one snapshot operation per VM at a time
			}
		}
		if pendingCreate && !busy && !full {
			work = append(work, SnapshotScheduleWork{PolicyID: policy.ID, VMID: vmID, OperationID: run.OperationID, HostID: record.HostID,
				Command: protocol.Command{OperationID: run.OperationID, Kind: "snapshot-create",
					Snapshot: &protocol.VMSnapshotRequest{Origin: protocol.SnapshotOriginSchedule, OriginID: policy.ID}}})
		}
	}
	if !outstandingPrune {
		policy.PruneError = ""
	}
	return policy, work, nil
}

// applySnapshotOutcomes records what the owners answered: accepted creates are dispatched,
// final refusals are failures, transient answers stay pending with the reason. An accepted
// delete is remembered until the point leaves the catalog; any other answer but busy is the
// prune error, saved only when it changes.
func applySnapshotOutcomes(s *Store, now time.Time, outcomes []snapshotWorkOutcome) error {
	if len(outcomes) == 0 {
		return nil
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if requireClusterAuthorityWritable(s) != nil {
		return nil
	}
	state, err := loadClusterSnapshotPolicies(s)
	if err != nil {
		return err
	}
	changed := false
	for _, o := range outcomes {
		policy, ok := state.Policies[o.work.PolicyID]
		if !ok {
			continue
		}
		if o.work.create() {
			i := snapshotRunIndex(&policy, o.work.VMID)
			if i < 0 || policy.Runs[i].OperationID != o.work.OperationID {
				continue
			}
			run := &policy.Runs[i]
			before := *run
			// A busy owner holds the VM for a backup or another snapshot, possibly for hours: the
			// run waits for it until the next slot replaces the run, so a busy answer neither starts
			// the grace nor leaves one an earlier unavailable answer started.
			switch {
			case o.busy:
				run.FirstAttemptAt = time.Time{}
			case run.FirstAttemptAt.IsZero():
				run.FirstAttemptAt = now
			}
			switch {
			case o.accepted:
				run.Status, run.Error = protocol.SnapshotRunDispatched, ""
			case o.failed:
				run.Status, run.Error = protocol.SnapshotRunFailed, truncateSnapshotMessage(o.message, protocol.SnapshotRunErrorMax)
			default:
				run.Error = truncateSnapshotMessage(o.message, protocol.SnapshotRunErrorMax)
			}
			if *run == before {
				continue // the same answer again is not a change to save
			}
			run.UpdatedAt = now
		} else {
			switch {
			case o.accepted:
				if slices.ContainsFunc(policy.Prunes, func(p protocol.SnapshotPolicyPrune) bool { return p.OperationID == o.work.OperationID }) {
					continue
				}
				// One delete per VM is outstanding: a later slot's delete replaces the stuck one.
				kept := slices.DeleteFunc(slices.Clone(policy.Prunes), func(p protocol.SnapshotPolicyPrune) bool { return p.VMID == o.work.VMID })
				policy.Prunes = append(kept, protocol.SnapshotPolicyPrune{
					VMID: o.work.VMID, SnapshotID: o.work.Command.Snapshot.SnapshotID, OperationID: o.work.OperationID, DispatchedAt: now,
				})
			case o.busy:
				continue // the owner holds the VM for another operation; the delete is sent again next tick
			default:
				message := truncateSnapshotMessage("retention could not delete a point of VM "+o.work.VMID+": "+o.message+"; it is retried at the next scheduled run", snapshotPruneErrorLimit)
				if policy.PruneError == message {
					continue
				}
				policy.PruneError = message
			}
		}
		policy.UpdatedAt = now
		state.Policies[policy.ID] = policy
		changed = true
	}
	if !changed {
		return nil
	}
	return saveClusterSnapshotPolicies(s, state)
}

// snapshotPeerSend delivers one command to a member over the cluster peer channel; tests replace it.
var snapshotPeerSend = postPeerSnapshotWork

// DispatchSnapshotScheduleWork asks the owners that are other hosts. It runs off Run's loop
// with a worker Store; the outcomes land in the policy file like the local ones.
func DispatchSnapshotScheduleWork(ctx context.Context, s *Store, now time.Time, work []SnapshotScheduleWork) error {
	var outcomes []snapshotWorkOutcome
	for _, w := range work {
		if ctx.Err() != nil {
			break
		}
		status, result, err := snapshotPeerSend(ctx, s, w)
		outcomes = append(outcomes, snapshotOutcomeOf(w, status, result, err))
	}
	return applySnapshotOutcomes(s, now.UTC(), outcomes)
}

type snapshotSchedulePeerRequest struct {
	VMID    string           `json:"vm_id"`
	Command protocol.Command `json:"command"`
}

// snapshotSchedulePeerResponse carries the owner's answer. Code is empty when it accepted.
type snapshotSchedulePeerResponse struct {
	Result *protocol.Result `json:"result,omitempty"`
	Code   string           `json:"code,omitempty"` // busy, not-found, unavailable, invalid, journal-full
}

func postPeerSnapshotWork(ctx context.Context, s *Store, w SnapshotScheduleWork) (string, *protocol.Result, error) {
	membership, err := Membership(s)
	if err != nil {
		return "", nil, ErrBackupUnavailable
	}
	member, ok := clusterMemberByID(membership, w.HostID)
	if !ok || member.Status != "ready" || member.PeerOrigin == "" {
		return "", nil, ErrSnapshotUnavailable
	}
	client, err := clusterTransferClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return "", nil, ErrSnapshotUnavailable
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(snapshotSchedulePeerRequest{VMID: w.VMID, Command: w.Command})
	if err != nil {
		return "", nil, err
	}
	work, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(work, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+snapshotSchedulePeerPath, bytes.NewReader(body))
	if err != nil {
		return "", nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", nil, ErrSnapshotUnavailable
	}
	defer response.Body.Close()
	var reply snapshotSchedulePeerResponse
	decoder := json.NewDecoder(io.LimitReader(response.Body, snapshotSchedulePeerLimit))
	if response.StatusCode != http.StatusOK || decoder.Decode(&reply) != nil {
		return "", nil, ErrSnapshotUnavailable
	}
	switch reply.Code {
	case "":
		if reply.Result == nil {
			return "", nil, ErrSnapshotUnavailable
		}
		return reply.Result.Status, reply.Result, nil
	case "busy":
		return "", nil, ErrSnapshotConflict
	case "not-found":
		return "", nil, ErrSnapshotTargetNotFound
	case "journal-full":
		return "", nil, ErrSnapshotJournalFull
	case "invalid":
		return "failed", &protocol.Result{OperationID: w.OperationID, Status: "failed", Error: "the VM's host refused the request as not valid"}, nil
	default:
		return "", nil, ErrSnapshotUnavailable
	}
}

// ClusterSnapshotScheduleHandler is the member's route for the master's scheduled snapshot work.
// It admits the exact command through Run's snapshot queue, the same path a Controller create
// takes, so the owner's journal makes a repeated request a no-op.
func ClusterSnapshotScheduleHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "cluster master rejected", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body snapshotSchedulePeerRequest
		decoder := json.NewDecoder(io.LimitReader(r.Body, snapshotSchedulePeerLimit))
		if decoder.Decode(&body) != nil || decoder.Decode(&struct{}{}) != io.EOF || !uuidLike(body.VMID) || !validScheduledSnapshotCommand(body.Command) {
			http.Error(w, "invalid scheduled snapshot request", http.StatusBadRequest)
			return
		}
		response, err := peerSnapshotRequest(r.Context(), s, SnapshotRequest{VMID: body.VMID, Command: &body.Command})
		reply := snapshotSchedulePeerResponse{}
		switch {
		case err != nil:
			reply.Code = "unavailable"
		case errors.Is(response.Err, ErrSnapshotConflict):
			reply.Code = "busy"
		case errors.Is(response.Err, ErrSnapshotTargetNotFound):
			reply.Code = "not-found"
		case errors.Is(response.Err, ErrSnapshotInvalid):
			reply.Code = "invalid"
		case errors.Is(response.Err, ErrSnapshotJournalFull):
			reply.Code = "journal-full"
		case response.Err != nil || response.Result == nil:
			reply.Code = "unavailable"
		default:
			reply.Result = response.Result
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reply)
	})
}

// validScheduledSnapshotCommand admits only what the scheduler sends: a create marked as the
// schedule's, or the delete of one point.
func validScheduledSnapshotCommand(cmd protocol.Command) bool {
	if !protocol.ValidSnapshotOperationID(cmd.OperationID) || cmd.Snapshot == nil || cmd.VM != nil {
		return false
	}
	switch cmd.Kind {
	case "snapshot-create":
		return cmd.Snapshot.Origin == protocol.SnapshotOriginSchedule && cmd.Snapshot.Name == "" && cmd.Snapshot.Description == "" && validSnapshotAdmissionRequest(&cmd)
	case "snapshot-delete":
		return validSnapshotAdmissionRequest(&cmd)
	}
	return false
}
