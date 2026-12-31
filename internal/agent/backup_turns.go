// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// A policy's number of backups at once is a total over the cluster, so a host asks the cluster
// master for a turn before it starts one of the policy's backups and renews it while the backup
// runs. Turns live in memory: one that is not renewed expires, and a master that restarts or takes
// over learns the running ones from their renewals. With the master unreachable a host starts its
// own backups, up to the policy's number, so backups never depend on the master.

const clusterBackupTurnPath = "/api/v1/cluster/backup-turn"

// The states of a turn a host sends the master.
const (
	backupTurnTake = "take"
	backupTurnHold = "hold" // the backup is running: always recorded, even past the number
	backupTurnDone = "done"
)

var (
	backupTurnLease = time.Minute
	backupTurnRenew = 15 * time.Second
	// How long a backup that found no turn, or no space, waits before it is tried again.
	backupTurnRetry  = 5 * time.Second
	backupSpaceRetry = 5 * time.Second
)

// Why a queued backup or restore has not started, in the operator's words.
const (
	waitsForBackupTurn  = "waiting for other backups in this policy to finish"
	waitsForBackupSpace = "waiting for free space on the host"
)

type backupTurnRequest struct {
	PolicyID    string `json:"policy_id"`
	OperationID string `json:"operation_id"`
	State       string `json:"state"`
	// host runs the backup. The master takes it from the member's certificate, so no host can
	// renew or end another's turn.
	host string
}

type backupTurnReply struct {
	Granted bool `json:"granted"`
}

// backupAttempts spaces the attempts to start this host's queued backups and restores. An attempt
// gets a turn and scratch space or neither (admitLocalBackup), so one that waits holds nothing.
type backupAttempts struct {
	asking  map[string]string    // policy → its backup being tried; one at a time, so the oldest is first
	turnAt  map[string]time.Time // policy → when its backups ask for a turn again
	spaceAt map[string]time.Time // operation → when it asks for space again
}

func newBackupAttempts() backupAttempts {
	return backupAttempts{asking: map[string]string{}, turnAt: map[string]time.Time{}, spaceAt: map[string]time.Time{}}
}

// ended records the outcome of an attempt: it started, or what it waits for.
func (a backupAttempts) ended(operationID, waits string, now time.Time) {
	delete(a.spaceAt, operationID)
	if waits != "" && waits != waitsForBackupTurn {
		a.spaceAt[operationID] = now.Add(backupSpaceRetry)
	}
	for policyID, asking := range a.asking {
		if asking == operationID {
			delete(a.asking, policyID)
			if waits == waitsForBackupTurn {
				a.turnAt[policyID] = now.Add(backupTurnRetry)
			}
		}
	}
}

// waiting lists the queued operations not to try now, and those of them whose policy has no turn
// left. An application that is already stopped waits for nothing.
func (a backupAttempts) waiting(s *Store, now time.Time) (skip, noTurn map[string]bool) {
	if len(a.asking) == 0 && len(a.turnAt) == 0 && len(a.spaceAt) == 0 {
		return nil, nil
	}
	skip, noTurn = map[string]bool{}, map[string]bool{}
	for id, entry := range s.State.Journal {
		if entry.Command == nil || entry.Status != "pending" {
			continue
		}
		if now.Before(a.spaceAt[id]) {
			skip[id] = true
			continue
		}
		policyID := capturePolicyID(*entry.Command)
		none := now.Before(a.turnAt[policyID])
		if policyID == "" || !none && a.asking[policyID] == "" || backupTurnPolicy(s, *entry.Command) == "" || appStoppedForBackup(s, *entry.Command) {
			continue
		}
		skip[id] = true
		if none {
			noTurn[id] = true
		}
	}
	return skip, noTurn
}

// admitLocalBackup gets a queued backup or restore its policy's turn and its scratch space, or
// neither and why it waits. An application that is already down does not wait: without space it
// gets an error, so that its backup fails and it starts again.
func admitLocalBackup(ctx context.Context, s *Store, cmd protocol.Command) (turn, space func(), waits string, err error) {
	turn = func() {}
	policyID := backupTurnPolicy(s, cmd)
	needs := backupSpaceNeeds(ctx, s, cmd) // First: a VM that does not answer must not hold a turn meanwhile.
	if err := ctx.Err(); err != nil {
		return nil, nil, "", err // A size read as Core stops is not the backup's.
	}
	if appStoppedForBackup(s, cmd) {
		if space, err = confirmBackupSpace(s, cmd.OperationID, needs); err == nil && policyID != "" {
			turn = holdBackupTurn(ctx, s, policyID, cmd.OperationID)
		}
		return turn, space, "", err
	}
	// One that waits for space asks for that first, so it takes no turn it cannot use.
	key := backupOperationKey{s.dir, cmd.OperationID}
	_, inLine := knownBackupSpace(key)
	fits := false
	if inLine {
		if space, fits = takeBackupSpace(s, cmd, needs); !fits {
			return nil, nil, waitsForBackupSpace, nil
		}
	}
	if policyID != "" {
		granted, err := requestBackupTurn(ctx, s, backupTurnRequest{PolicyID: policyID, OperationID: cmd.OperationID, State: backupTurnTake})
		if err != nil || !granted {
			if fits {
				space()
			}
			keepBackupMeasurement(key, needs)
			return nil, nil, waitsForBackupTurn, err
		}
		turn = holdBackupTurn(ctx, s, policyID, cmd.OperationID)
	}
	if !inLine {
		if space, fits = takeBackupSpace(s, cmd, needs); !fits {
			turn()
			return nil, nil, waitsForBackupSpace, nil
		}
	}
	return turn, space, "", nil
}

// runLocalBackup starts a queued backup or restore and runs it to its end, or reports what it waits
// for.
func runLocalBackup(ctx context.Context, worker *Store, run protocol.BackupRun, cmd protocol.Command, report func(localBackupCompletion)) {
	outcome := managedCompletion{result: protocol.Result{OperationID: cmd.OperationID}, background: true}
	giveTurnBack, giveSpaceBack, waits, err := admitLocalBackup(ctx, worker, cmd)
	if err != nil {
		if ctx.Err() == nil {
			outcome.result = failAppBackupRun(worker, run, time.Now().UTC(), err.Error())
			report(localBackupCompletion{managedCompletion: outcome, stopped: true})
		}
		return // Core stopped before the run began: it stays pending.
	}
	if waits != "" {
		report(localBackupCompletion{managedCompletion: outcome, waits: waits})
		return
	}
	giveBack := sync.OnceFunc(func() {
		giveSpaceBack()
		giveTurnBack()
	})
	defer giveBack()
	if ctx.Err() != nil {
		return
	}
	if bondStorageFenced(worker.dir) {
		report(localBackupCompletion{managedCompletion: outcome, waits: "storage is fenced for a host network change"})
		return
	}
	report(localBackupCompletion{managedCompletion: outcome})
	completion := runLocalBackupWithDeadline(ctx, worker, run, func() managedCompletion {
		result, workErr := executeBackupCommand(ctx, worker.dir, worker.State, cmd)
		return managedCompletion{result: result, err: workErr, background: true}
	}, func(stalled managedCompletion) {
		report(localBackupCompletion{managedCompletion: stalled})
		giveTurnBack() // Work that does not stop must not hold up the policy.
	})
	if completion.err == nil && completion.result.Status == "" {
		waits = waitsForBackupSpace // Its size was read only now, and does not fit.
	}
	giveBack() // First: its next attempt takes both anew.
	report(localBackupCompletion{managedCompletion: completion, waits: waits, stopped: true})
}

// redriveVMRestore carries on a VM restore that needs attention. The result has no status when it
// waits for scratch space.
func redriveVMRestore(ctx context.Context, worker *Store, cmd protocol.Command) managedCompletion {
	giveBack, ok := takeBackupSpace(worker, cmd, backupSpaceNeeds(ctx, worker, cmd))
	if !ok {
		return managedCompletion{result: protocol.Result{OperationID: cmd.OperationID}, background: true}
	}
	defer giveBack()
	redrive := reconcileRestoreAsNewAttention
	if cmd.Kind == protocol.BackupKindRestoreReplace {
		redrive = reconcileRestoreReplaceAttention
	}
	result, err := redrive(ctx, worker.dir, worker.State, cmd)
	return managedCompletion{result: result, err: err, background: true}
}

// captureCommand reports a backup of a VM or an application, as opposed to a restore.
func captureCommand(kind string) bool {
	return kind == protocol.BackupKindBackupNow || kind == protocol.BackupKindAppBackupNow
}

// capturePolicyID is the policy a backup belongs to, or "" for a standalone backup or a restore.
func capturePolicyID(cmd protocol.Command) string {
	switch {
	case cmd.Kind == protocol.BackupKindBackupNow && cmd.Backup != nil:
		return cmd.Backup.PolicyID
	case cmd.Kind == protocol.BackupKindAppBackupNow && cmd.AppBackup != nil:
		return cmd.AppBackup.PolicyID
	}
	return ""
}

// backupTurnPolicy is the policy whose turn this host takes before it runs cmd, or "". The master
// already took the turn of an application it sends a member, before it stopped the application.
func backupTurnPolicy(s *Store, cmd protocol.Command) string {
	policyID := capturePolicyID(cmd)
	if policyID != "" && cmd.Kind == protocol.BackupKindAppBackupNow {
		if membership, err := Membership(s); err == nil && membership.MasterHostID != s.State.HostID {
			return ""
		}
	}
	return policyID
}

// memberApp is what the master knows of an application a member captures for it. Turns are in
// memory only, so a master that restarted or took over asks the member before it queues one: the
// member may be capturing it, or have finished, with the application still held stopped.
type memberApp struct {
	run        protocol.BackupRun
	since      time.Time // when it was last known to be queued; the member has had time to work since then
	notStarted bool      // the member said it has no record of the run
	silent     bool      // the member did not answer the last time; it must before the run gets a turn again
	unsent     bool      // the member said it has no record of the run and was not sent it since
}

var memberApps = struct {
	sync.Mutex
	runs map[backupOperationKey]memberApp
}{runs: map[backupOperationKey]memberApp{}}

func memberAppOf(s *Store, run protocol.BackupRun) memberApp {
	memberApps.Lock()
	defer memberApps.Unlock()
	return memberApps.runs[backupOperationKey{s.dir, run.OperationID}]
}

func noteMemberApp(s *Store, run protocol.BackupRun, note func(*memberApp)) {
	memberApps.Lock()
	defer memberApps.Unlock()
	key := backupOperationKey{s.dir, run.OperationID}
	app := memberApps.runs[key]
	app.run = run
	note(&app)
	memberApps.runs[key] = app
}

// backupRunStartedAt is when a run could first start: when it was reserved or, later, last queued.
func backupRunStartedAt(run protocol.BackupRun) time.Time {
	memberApps.Lock()
	defer memberApps.Unlock()
	since := run.CreatedAt
	for key, app := range memberApps.runs {
		if key.operationID == run.OperationID && app.since.After(since) {
			since = app.since
		}
	}
	return since
}

// appStoppedForBackup reports an application already down for the backup cmd runs, as when Core
// restarted during the capture. The master stops one before it asks a member to capture it.
func appStoppedForBackup(s *Store, cmd protocol.Command) bool {
	if cmd.Kind != protocol.BackupKindAppBackupNow || cmd.AppBackup == nil {
		return false
	}
	if _, err := appBackupHeldSince(s, cmd.AppBackup.AppID, cmd.OperationID); err == nil {
		return true
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	membership, memberErr := Membership(s)
	return err == nil && memberErr == nil && membership.MasterHostID != s.State.HostID && appBackupStops(run)
}

func memberAppTurn(run protocol.BackupRun, state string) backupTurnRequest {
	return backupTurnRequest{PolicyID: run.PolicyID, OperationID: run.OperationID, State: state, host: run.HostID}
}

func needsMemberAppTurn(s *Store, run protocol.BackupRun) bool {
	return run.AppID != "" && run.PolicyID != "" && run.Status == "pending" && run.HostID != "" && run.HostID != s.State.HostID
}

// renewMemberAppTurns keeps the turns of the applications members are capturing for the master, and
// ends those of runs that are no longer pending. One whose member stopped answering is left to
// expire.
func renewMemberAppTurns(s *Store, runs []protocol.BackupRun, now time.Time) {
	pending := map[string]bool{}
	for _, run := range runs {
		if run.Status != "pending" {
			continue
		}
		pending[run.OperationID] = true
		if needsMemberAppTurn(s, run) && !memberAppOf(s, run).silent && backupTurnHeld(s, run, now) {
			noteBackupTurn(s, memberAppTurn(run, backupTurnHold), 0, now)
		}
	}
	var over []protocol.BackupRun
	memberApps.Lock()
	for key, app := range memberApps.runs {
		if key.dir == s.dir && !pending[key.operationID] {
			over = append(over, app.run)
		}
	}
	memberApps.Unlock()
	for _, run := range over {
		endMemberAppTurn(s, run)
	}
}

// takeMemberAppTurn reports whether a member may capture the application of run now.
func takeMemberAppTurn(s *Store, run protocol.BackupRun, now time.Time) bool {
	if !needsMemberAppTurn(s, run) || backupTurnHeld(s, run, now) {
		return true
	}
	state, err := loadClusterBackupPolicies(s)
	granted := err == nil && noteBackupTurn(s, memberAppTurn(run, backupTurnTake), state.Policies[run.PolicyID].Limits.AtOnce(), now)
	if !granted && appStoppedForBackup(s, appBackupCommand(run)) {
		granted = noteBackupTurn(s, memberAppTurn(run, backupTurnHold), 0, now)
	}
	noteMemberApp(s, run, func(app *memberApp) {
		if !granted || app.since.IsZero() {
			app.since = now
		}
		app.notStarted = app.notStarted && !granted
	})
	return granted
}

// asksMemberFirst reports a run whose member must say whether it started it before it is queued.
func asksMemberFirst(s *Store, run protocol.BackupRun, now time.Time) bool {
	app := memberAppOf(s, run)
	return needsMemberAppTurn(s, run) && (!app.notStarted || app.silent) && !backupTurnHeld(s, run, now)
}

// noteMemberAppAnswer records whether the member had started run, and reports whether it may
// capture the application now.
func noteMemberAppAnswer(s *Store, run protocol.BackupRun, started bool, now time.Time) bool {
	noteMemberApp(s, run, func(app *memberApp) {
		app.notStarted = !started
		if started && app.since.IsZero() {
			app.since = now
		}
	})
	if !started {
		return takeMemberAppTurn(s, run, now)
	}
	return noteBackupTurn(s, memberAppTurn(run, backupTurnHold), 0, now)
}

// queueMemberApp gives back the turn of a run its member cannot start yet. The time until it is
// tried again is not time the member failed to start it.
func queueMemberApp(s *Store, run protocol.BackupRun, notStarted bool, now time.Time) {
	noteMemberApp(s, run, func(app *memberApp) { app.since, app.notStarted = now, notStarted })
	noteBackupTurn(s, memberAppTurn(run, backupTurnDone), 0, now)
}

func endMemberAppTurn(s *Store, run protocol.BackupRun) {
	memberApps.Lock()
	delete(memberApps.runs, backupOperationKey{s.dir, run.OperationID})
	memberApps.Unlock()
	noteBackupTurn(s, memberAppTurn(run, backupTurnDone), 0, time.Now())
}

func backupTurnHeld(s *Store, run protocol.BackupRun, now time.Time) bool {
	backupTurns.Lock()
	defer backupTurns.Unlock()
	return now.Before(backupTurns.held[backupTurnKey{s.dir, run.PolicyID}][backupTurnHolder{run.HostID, run.OperationID}])
}

type (
	backupTurnKey    struct{ dir, policyID string }
	backupTurnHolder struct{ host, operationID string }
)

var backupTurns = struct {
	sync.Mutex
	held map[backupTurnKey]map[backupTurnHolder]time.Time // when each turn expires
}{held: map[backupTurnKey]map[backupTurnHolder]time.Time{}}

// noteBackupTurn applies one request to the turns this host counts and reports whether the
// operation holds one.
func noteBackupTurn(s *Store, request backupTurnRequest, atOnce int, now time.Time) bool {
	backupTurns.Lock()
	defer backupTurns.Unlock()
	key, holder := backupTurnKey{s.dir, request.PolicyID}, backupTurnHolder{request.host, request.OperationID}
	if request.State == backupTurnDone {
		delete(backupTurns.held[key], holder)
	}
	for policy, held := range backupTurns.held {
		maps.DeleteFunc(held, func(_ backupTurnHolder, expires time.Time) bool { return policy.dir == s.dir && !now.Before(expires) })
		if len(held) == 0 {
			delete(backupTurns.held, policy)
		}
	}
	held := backupTurns.held[key]
	if request.State == backupTurnDone || request.State == backupTurnTake && len(held) >= atOnce && held[holder].IsZero() {
		return false
	}
	if held == nil {
		held = map[backupTurnHolder]time.Time{}
		backupTurns.held[key] = held
	}
	held[holder] = now.Add(backupTurnLease)
	return true
}

func backupPolicyAtOnce(policies []protocol.BackupPolicy, policyID string) int {
	if i := slices.IndexFunc(policies, func(p protocol.BackupPolicy) bool { return p.ID == policyID }); i >= 0 {
		return policies[i].Limits.AtOnce()
	}
	return protocol.DefaultBackupsAtOnce // deleted while its backup was queued
}

// holdBackupTurn counts a backup as running, even past the policy's number, until the returned
// func gives its turn back. Calling that again does nothing.
func holdBackupTurn(ctx context.Context, s *Store, policyID, operationID string) func() {
	request := backupTurnRequest{PolicyID: policyID, OperationID: operationID, State: backupTurnHold, host: s.State.HostID}
	noteBackupTurn(s, request, 0, time.Now())
	renewing, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(backupTurnRenew)
		defer ticker.Stop()
		for {
			select {
			case <-renewing.Done():
				return
			case <-ticker.C:
				_, _ = requestBackupTurn(renewing, s, request)
			}
		}
	}()
	return sync.OnceFunc(func() {
		stop()
		<-stopped
		request.State = backupTurnDone
		_, _ = requestBackupTurn(context.WithoutCancel(ctx), s, request)
	})
}

// requestBackupTurn asks this host's own count first, then the master's. A master that does not
// answer leaves the decision to this host.
func requestBackupTurn(ctx context.Context, s *Store, request backupTurnRequest) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	request.host = s.State.HostID
	atOnce := protocol.DefaultBackupsAtOnce
	if request.State == backupTurnTake {
		if jobs, err := loadHostBackupJobs(s); err == nil {
			atOnce = backupPolicyAtOnce(jobs.policies, request.PolicyID)
		}
	}
	granted := noteBackupTurn(s, request, atOnce, time.Now())
	if request.State == backupTurnTake && !granted {
		return false, nil
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID == s.State.HostID {
		return granted, nil
	}
	if master, err := postBackupTurn(ctx, s, request); err == nil && request.State == backupTurnTake && !master {
		request.State = backupTurnDone
		noteBackupTurn(s, request, atOnce, time.Now())
		return false, nil
	}
	return granted, nil
}

// postBackupTurn sends the master one request; tests replace it.
var postBackupTurn = func(ctx context.Context, s *Store, request backupTurnRequest) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	master, err := ClusterMasterURL(s)
	if err != nil {
		return false, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return false, err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(request)
	if err != nil {
		return false, err
	}
	post, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterBackupTurnPath, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	post.Header.Set("Content-Type", "application/json")
	response, err := client.Do(post)
	if err != nil {
		return false, err
	}
	defer response.Body.Close()
	var reply backupTurnReply
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 4<<10)).Decode(&reply) != nil {
		return false, errors.New("the cluster master did not answer the backup turn request")
	}
	return reply.Granted, nil
}

// handleBackupTurn answers a member's request on the master.
func handleBackupTurn(s *Store, w http.ResponseWriter, r *http.Request) {
	member, err := AuthenticateClusterPeer(s, r)
	if err != nil {
		http.Error(w, "peer rejected", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request backupTurnRequest
	if json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&request) != nil || request.PolicyID == "" || len(request.PolicyID) > 128 ||
		!protocol.ValidSnapshotOperationID(request.OperationID) ||
		!slices.Contains([]string{backupTurnTake, backupTurnHold, backupTurnDone}, request.State) {
		http.Error(w, "invalid backup turn request", http.StatusBadRequest)
		return
	}
	request.host = member.HostID
	state, err := loadClusterBackupPolicies(s)
	if err != nil {
		http.Error(w, "backup policies are unavailable", http.StatusServiceUnavailable)
		return
	}
	// A policy deleted while its backup is queued or runs has no number left to keep: the backup
	// may go on, and is not counted.
	policy, known := state.Policies[request.PolicyID]
	granted := request.State != backupTurnDone
	if known || !granted {
		granted = noteBackupTurn(s, request, policy.Limits.AtOnce(), time.Now())
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(backupTurnReply{Granted: granted})
}
