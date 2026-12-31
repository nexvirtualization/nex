// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestOvertakenPolicyBackupReservesFreshSnapshotOrders(t *testing.T) {
	for _, kind := range []string{protocol.BackupKindBackupNow, "snapshot-create"} {
		t.Run(kind, func(t *testing.T) {
			s := snapshotScheduleMaster(t)
			state := mustLoadClusterVMs(t, s)
			record := state.VMs[schedVM1]
			policy := protocol.Command{OperationID: "queued", Kind: protocol.BackupKindBackupNow, VM: &record.Spec,
				Backup: &protocol.BackupNowRequest{PolicyID: "pol-1", RepositoryID: "repo-1"}}
			manual := protocol.Command{OperationID: "manual", Kind: kind, VM: &record.Spec}
			if kind == "snapshot-create" {
				manual.Snapshot = &protocol.VMSnapshotRequest{Name: "Earlier"}
			} else {
				manual.Backup = &protocol.BackupNowRequest{RepositoryID: "repo-1"}
			}
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{policy, manual}}); err != nil {
				t.Fatal(err)
			}
			queued := s.State.Journal[policy.OperationID]
			if got := nextManagedCommand(s.State.Journal, "", nil, map[string]bool{policy.OperationID: true}); got != manual.OperationID {
				t.Fatalf("picked %q while the policy was waiting", got)
			}
			// The manual operation settled and was pruned before the policy got a turn.
			previous, err := clusterVMRecoveryReservationFor(record, "manual-point", "snapshot-create", strings.Repeat("a", 64), s.State.LastOrder)
			if err != nil {
				t.Fatal(err)
			}
			record.LastSettledRecovery = &protocol.ClusterVMRecoveryEvidence{Reservation: previous, Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("c", 64)}
			state.VMs[schedVM1] = record
			if err := saveClusterVMs(s, state); err != nil {
				t.Fatal(err)
			}
			delete(s.State.Journal, manual.OperationID)
			worker, err := localBackupWorker(s, policy)
			if err != nil {
				t.Fatal(err)
			}
			entry := worker.State.Journal[policy.OperationID]
			var saved State
			data, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
			if err != nil || json.Unmarshal(data, &saved) != nil || saved.LastOrder < journalEntryEndOrder(entry) ||
				saved.Journal[policy.OperationID].Order != queued.Order || s.State.Journal[policy.OperationID].Order != queued.Order {
				t.Fatalf("queue changed or the new span was not reserved: %+v, %v", saved.Journal, err)
			}
			snapshot := protocol.Command{OperationID: protocol.BackupSnapshotID(policy.OperationID), Kind: "snapshot-create", VM: policy.VM,
				Snapshot: &protocol.VMSnapshotRequest{Name: "Backup", Origin: protocol.SnapshotOriginBackup, OriginID: policy.OperationID}}
			if _, err := ReserveClusterVMSnapshot(t.Context(), worker, snapshot, entry.Order+1, strings.Repeat("b", 64), time.Now(), nil); err != nil {
				t.Fatalf("the master refused the overtaken backup's snapshot: %v", err)
			}
		})
	}
}

// A backup that waited its turn for longer than the stall limit has only just started.
func TestQueuedBackupIsNotStalledWhenItStarts(t *testing.T) {
	watched, limit := backupRunsWatchedSince, stalledRunLimit
	backupRunsWatchedSince, stalledRunLimit = time.Now().Add(-4*time.Hour), time.Minute
	t.Cleanup(func() { backupRunsWatchedSince, stalledRunLimit = watched, limit })
	s := seedBackupMaster(t)
	run := protocol.BackupRun{OperationID: "queued-run", ClusterID: "cluster-1", HostID: "host-a", VMID: "vm-1", Status: "pending", CreatedAt: time.Now().Add(-3 * time.Hour)}
	stalled := false
	runLocalBackupWithDeadline(context.Background(), s, run, func() managedCompletion {
		time.Sleep(200 * time.Millisecond)
		return managedCompletion{result: protocol.Result{OperationID: run.OperationID, Status: "succeeded"}}
	}, func(managedCompletion) { stalled = true })
	if stalled {
		t.Fatal("a backup queued for three hours was reported stalled as it started")
	}
}

func turnRequest(operationID, state string) backupTurnRequest {
	return backupTurnRequest{PolicyID: "pol-1", OperationID: operationID, State: state}
}

func TestBackupTurnsHoldThePolicyNumber(t *testing.T) {
	s, now := &Store{dir: t.TempDir()}, time.Now()
	for _, id := range []string{"a", "b"} {
		if !noteBackupTurn(s, turnRequest(id, backupTurnTake), 2, now) {
			t.Fatalf("%s got no turn below the number", id)
		}
	}
	if noteBackupTurn(s, turnRequest("c", backupTurnTake), 2, now) {
		t.Fatal("a third backup started past the number")
	}
	if !noteBackupTurn(s, turnRequest("a", backupTurnTake), 2, now) {
		t.Fatal("a repeated request lost its turn")
	}
	other := turnRequest("c", backupTurnTake)
	other.PolicyID = "pol-2"
	if !noteBackupTurn(s, other, 2, now) {
		t.Fatal("another policy's backups were counted")
	}
	noteBackupTurn(s, turnRequest("a", backupTurnDone), 2, now)
	if !noteBackupTurn(s, turnRequest("c", backupTurnTake), 2, now) {
		t.Fatal("a returned turn was not given to the next backup")
	}
	if noteBackupTurn(s, other, 2, now); turnsHeld(s, "pol-2") != 1 {
		t.Fatal("the other policy's turn is gone")
	}
	// The host running b stops renewing.
	noteBackupTurn(s, turnRequest("c", backupTurnHold), 2, now.Add(backupTurnLease/2))
	if !noteBackupTurn(s, turnRequest("d", backupTurnTake), 2, now.Add(backupTurnLease)) {
		t.Fatal("a turn nobody renewed did not expire")
	}
	if _, kept := backupTurns.held[backupTurnKey{s.dir, "pol-2"}]; kept {
		t.Fatal("the turns of a policy nobody asks for any more were kept")
	}
}

// Two members and the master share one number; the policy sets none, so it is the default of 2.
func TestBackupTurnsAreATotalOverTheCluster(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, first, second := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	policy := testPolicy()
	if err := saveClusterBackupPolicies(master, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	take := func(s *Store, id string) bool {
		granted, err := requestBackupTurn(context.Background(), s, turnRequest(id, backupTurnTake))
		if err != nil {
			t.Fatal(err)
		}
		return granted
	}
	if !take(master, "on-master") || !take(first, "on-first") {
		t.Fatal("two backups did not both get a turn")
	}
	if take(second, "on-second") {
		t.Fatal("a third host started a backup past the cluster total")
	}
	// A host ends its own turns only, whatever operation it names.
	if _, err := requestBackupTurn(context.Background(), second, turnRequest("on-first", backupTurnDone)); err != nil {
		t.Fatal(err)
	}
	if held := turnsHeld(master, policy.ID); held != 2 || take(second, "on-second") {
		t.Fatalf("a host ended another host's turn: %d are held", held)
	}
	if _, err := requestBackupTurn(context.Background(), first, turnRequest("on-first", backupTurnDone)); err != nil {
		t.Fatal(err)
	}
	if !take(second, "on-second") {
		t.Fatal("the finished backup's turn did not reach another host")
	}
	// The master keeps nothing for a policy it does not have, and the backup may go on.
	gone := turnRequest("of-deleted", backupTurnTake)
	gone.PolicyID = "pol-gone"
	for _, state := range []string{backupTurnTake, backupTurnHold} {
		gone.State = state
		if granted, err := postBackupTurn(context.Background(), first, gone); err != nil || !granted {
			t.Fatalf("the backup of a deleted policy was held back: %v, %v", granted, err)
		}
	}
	if turnsHeld(master, "pol-gone") != 0 {
		t.Fatal("the master counts turns of a policy it does not have")
	}
}

func TestBackupsRunWithoutTheMasterUpToTheNumber(t *testing.T) {
	previous := postBackupTurn
	postBackupTurn = func(context.Context, *Store, backupTurnRequest) (bool, error) {
		return false, errors.New("master is off")
	}
	t.Cleanup(func() { postBackupTurn = previous })
	member := newTransferLab(t, 1).host("member-1")
	for id, want := range map[string]bool{"a": true, "b": true} {
		if got, err := requestBackupTurn(context.Background(), member, turnRequest(id, backupTurnTake)); err != nil || got != want {
			t.Fatalf("%s = %v, %v", id, got, err)
		}
	}
	if got, _ := requestBackupTurn(context.Background(), member, turnRequest("c", backupTurnTake)); got {
		t.Fatal("the host passed the number on its own")
	}
}

// The master stops an application before it asks a member to capture it, so the application's turn
// comes first, and the time it was queued is not time the member failed to start.
func TestMemberApplicationTakesItsTurnBeforeDispatch(t *testing.T) {
	s, now := seedBackupMaster(t), time.Now()
	policy := testPolicy()
	policy.Limits.MaxConcurrent = 1
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	app := func(id string) protocol.BackupRun {
		return protocol.BackupRun{OperationID: id, AppID: "app-" + id, PolicyID: policy.ID, HostID: "member-1", Status: "pending", CreatedAt: now.Add(-3 * time.Hour)}
	}
	first, second := app("first"), app("second")
	if !takeMemberAppTurn(s, first, now) || takeMemberAppTurn(s, second, now) {
		t.Fatal("the policy's number was not held for member applications")
	}
	endMemberAppTurn(s, first)
	if !takeMemberAppTurn(s, second, now) {
		t.Fatal("the next application did not get the finished one's turn")
	}
	if got := backupRunStartedAt(second); !got.Equal(now) {
		t.Fatalf("started at %v, want its turn at %v", got, now)
	}
	endMemberAppTurn(s, second)
}

// fakeSpace is the free space of every staging root, and drops the test's claims at its end.
func fakeSpace(t *testing.T, free uint64) *atomic.Uint64 {
	t.Helper()
	var left atomic.Uint64
	left.Store(free)
	previous := backupSpaceFree
	backupSpaceFree = func(string) (uint64, error) { return left.Load(), nil }
	t.Cleanup(func() {
		backupSpaceFree = previous
		backupSpace.Lock()
		defer backupSpace.Unlock()
		clear(backupSpace.held)
		clear(backupSpace.waiting)
	})
	return &left
}

func TestBackupsThatDoNotFitTogetherWait(t *testing.T) {
	fakeSpace(t, 100)
	dir, start := t.TempDir(), time.Now()
	a, b, c, d := backupOperationKey{dir, "a"}, backupOperationKey{dir, "b"}, backupOperationKey{dir, "c"}, backupOperationKey{dir, "d"}
	claim := func(key backupOperationKey, age int, needs ...backupSpaceNeed) bool {
		return claimBackupSpace(key, backupSpaceClaim{needs: needs, since: start.Add(time.Duration(age) * time.Second)})
	}
	need := func(bytes uint64) backupSpaceNeed { return backupSpaceNeed{root: dir, bytes: bytes} }
	unknown := backupSpaceNeed{root: dir, unknown: true}
	if !claim(a, 1, need(60)) || !claim(b, 2, need(40)) {
		t.Fatal("backups that fit together were held back")
	}
	if !claim(c, 3, backupSpaceNeed{root: "/proc", bytes: 90}) {
		t.Fatal("a backup on another filesystem was held back")
	}
	releaseBackupSpace(c)
	if claim(c, 3, need(50)) {
		t.Fatal("a backup started that could fill the disk beside the others")
	}
	releaseBackupSpace(b)
	if claim(d, 4, need(10)) {
		t.Fatal("a later backup passed one that waits")
	}
	if claim(c, 3, need(50)) || !claim(b, 2, need(10)) {
		t.Fatal("the oldest did not go first")
	}
	releaseBackupSpace(a)
	releaseBackupSpace(b)
	if !claim(c, 3, need(50)) || !claim(d, 4, need(10)) {
		t.Fatal("space given back was not reused in order")
	}
	// One of unknown size has the filesystem to itself.
	if claim(a, 5, unknown) {
		t.Fatal("a backup of unknown size started beside others")
	}
	releaseBackupSpace(c)
	releaseBackupSpace(d)
	if !claim(a, 5, unknown) || claim(b, 6, need(1)) {
		t.Fatal("a backup of unknown size does not have the filesystem to itself")
	}
	releaseBackupSpace(a)
}

// A restore claims the point it copies, the points that one builds on, and what it writes from them.
func TestRestoreClaimsScratchSpace(t *testing.T) {
	s := seedBackupMaster(t)
	if err := writeBackupListing(s, backupListing{RepositoryID: "repo-1", Points: []protocol.BackupRecoveryPoint{
		{ID: "full", SizeBytes: 100}, {ID: "next", SizeBytes: 10, Chain: protocol.BackupChain{ParentID: "full"}}, {ID: "other", SizeBytes: 1000}}}); err != nil {
		t.Fatal(err)
	}
	run := protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1", HostID: "host-a", RepositoryID: "repo-1",
		RecoveryPointID: "next", VMID: "vm-1", NewVMID: "vm-2", Status: "pending", Stage: "reserved", CreatedAt: time.Now()}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew}
	if got := backupSpaceNeeds(context.Background(), s, cmd); len(got) != 1 || got[0].bytes != 220 || got[0].staged || got[0].unknown {
		t.Fatalf("claim = %+v, want 220 bytes that may wait", got)
	}
	run.OperationID, run.RecoveryPointID = "restore-2", "gone"
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	if got := backupSpaceNeeds(context.Background(), s, protocol.Command{OperationID: "restore-2", Kind: protocol.BackupKindRestoreNew}); len(got) != 1 || !got[0].unknown {
		t.Fatalf("claim of a point that is not listed = %+v, want an unknown size", got)
	}
	if err := os.MkdirAll(restoreStagingDir(s, "restore-1"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := backupSpaceNeeds(context.Background(), s, cmd); !got[0].staged {
		t.Fatal("a restore that already staged its files waits for space")
	}
}

// Two backups on a member may both be the first to use its repository.
func TestBackupWaitsWhileItsRepositoryIsMounted(t *testing.T) {
	retry := backupRepositoryRetry
	backupRepositoryRetry = 10 * time.Millisecond
	t.Cleanup(func() { backupRepositoryRetry = retry })
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Primary",
		Kind: protocol.BackupRepoKindNFS, Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount}); err != nil {
		t.Fatal(err)
	}
	vm := *clusterVMTestSpec("vm-1", member.State.HostID)
	vm.ClusterID = master.State.ClusterID
	vms := clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm}}}
	for _, s := range []*Store{master, member} {
		if err := saveClusterVMs(s, vms); err != nil {
			t.Fatal(err)
		}
	}
	pushReplicas(t, master)
	cmd := protocol.Command{OperationID: "second-first", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	if err := ensureBackupRunReserved(member, cmd); err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Lock()
	mounting, err := reserveBackupRepositoryMutation(member, "repo-1")
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureBackupRunReserved(member, cmd); err != nil {
		t.Fatalf("a reserved backup was refused while its repository is mounted: %v", err)
	}
	done := make(chan protocol.Result, 1)
	go func() {
		result, _ := executeBackupNow(context.Background(), member, cmd, time.Now())
		done <- result
	}()
	select {
	case result := <-done:
		mounting.release()
		t.Fatalf("the backup did not wait for its repository: %+v", result)
	case <-time.After(200 * time.Millisecond):
	}
	mounting.release()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the backup did not go on once its repository was mounted")
	}
	if _, err := GetClusterBackupRepository(member, "repo-1"); err != nil {
		t.Fatalf("the backup did not adopt its repository: %v", err)
	}
}

// Turns are in memory only, so a master that restarted asks a member what it knows of an
// application before it queues it.
func TestMasterAsksTheMemberBeforeQueueingItsApplication(t *testing.T) {
	s, now := seedBackupMaster(t), time.Now()
	policy := testPolicy()
	policy.Limits.MaxConcurrent = 1
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	noteBackupTurn(s, turnRequest("busy", backupTurnTake), 1, now)
	known, posts := false, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			posts++
		}
		if !known {
			http.Error(w, "backup operation not found", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(clusterBackupPeerResponse{Result: protocol.Result{OperationID: r.URL.Path[len(clusterBackupPeerPath)+1:], Status: "pending"}})
	}))
	t.Cleanup(server.Close)
	work := func(id string) pendingPeerBackup {
		return pendingPeerBackup{store: s, askFirst: true, client: server.Client(), member: protocol.ClusterMember{HostID: "member-1", PeerOrigin: server.URL},
			run: protocol.BackupRun{OperationID: id, AppID: "app-1", PolicyID: policy.ID, HostID: "member-1", Status: "pending", CreatedAt: now}}
	}
	fresh, running := work("fresh"), work("running")
	t.Cleanup(func() { endMemberAppTurn(s, fresh.run); endMemberAppTurn(s, running.run) })
	if !asksMemberFirst(s, fresh.run, now) {
		t.Fatal("the member is not asked about an application without a turn")
	}
	if got := callPeerBackup(context.Background(), fresh); got.waiting != waitsForBackupTurn || posts != 0 {
		t.Fatalf("an application its member has not started = %+v after %d posts, want queued", got, posts)
	}
	if asksMemberFirst(s, fresh.run, now) || takeMemberAppTurn(s, fresh.run, now) {
		t.Fatal("a queued application did not wait for its turn")
	}
	known = true
	if got := callPeerBackup(context.Background(), running); got.waiting != "" || got.reply.Result.Status != "pending" {
		t.Fatalf("a running capture was queued: %+v", got)
	}
	if !backupTurnHeld(s, running.run, time.Now()) {
		t.Fatal("the running capture is not counted")
	}
}

// Another VM's backup starts beside a running snapshot or restore; the same VM's waits.
func TestBackupsRunBesideOtherVMsWork(t *testing.T) {
	restore := JournalEntry{Status: "pending", Order: 1, Command: &protocol.Command{OperationID: "restore", Kind: protocol.BackupKindRestoreReplace,
		RestoreReplace: &protocol.RestoreReplaceRequest{OriginalVMID: "vm-1"}}}
	journal := map[string]JournalEntry{"restore": restore, "same": backupEntry("same", "vm-1", 2)}
	live := map[string]bool{"restore": true}
	if got := nextManagedCommand(journal, "restore", nil, live); got != "" {
		t.Fatalf("picked %q while its VM is being restored", got)
	}
	journal["other"] = backupEntry("other", "vm-2", 3)
	if got := nextManagedCommand(journal, "restore", nil, live); got != "other" {
		t.Fatalf("picked %q, want the other VM's backup", got)
	}
	live["other"] = true
	journal["third"] = backupEntry("third", "vm-3", 4)
	if got := nextManagedCommand(journal, "restore", nil, live); got != "third" {
		t.Fatalf("picked %q, want a second backup beside the first", got)
	}
}

// seedHeldBackups is a master with a policy of vmCount stopped VMs whose backups are held as
// holdVMBackups says and then fail.
func seedHeldBackups(t *testing.T, vmCount int) (*Store, protocol.BackupPolicy, string) {
	t.Helper()
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	policy := testPolicy()
	policy.Enabled = false
	var held string
	policy.VMIDs, held = holdVMBackups(t, s, vmCount, errors.New("the held backup ends"))
	saveTestPolicy(t, s, policy)
	return s, policy, held
}

func saveTestPolicy(t *testing.T, s *Store, policy protocol.BackupPolicy) {
	t.Helper()
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
}

// holdVMBackups gives s stopped VMs. Each of their backups that has started writes started-<vm> to
// the returned folder and waits until go-<vm> is there, or Core stops. It then ends with outcome,
// or goes on to capture a real disk when that is nil.
func holdVMBackups(t *testing.T, s *Store, vmCount int, outcome error) (ids []string, held string) {
	t.Helper()
	turnRetry, spaceRetry := backupTurnRetry, backupSpaceRetry
	backupTurnRetry, backupSpaceRetry = 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { backupTurnRetry, backupSpaceRetry = turnRetry, spaceRetry })
	held = t.TempDir()
	if outcome == nil {
		backupRequireTools(t, "qemu-img", "qemu-io", "qemu-nbd")
		stubBackupSnapshot(t)
	}
	backupStubTool(t, "virsh", `case " $* " in
*' list '*) echo "$HELD_VM_IDS";;
*' domstate '*) echo 'shut off';;
*' checkpoint-list '*) echo;;
*' dumpxml '*) echo '<domain type="kvm"><name>test</name></domain>';;
*) echo 'error: domain is not running' >&2; exit 1;;
esac`)
	vms, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	for i := range vmCount {
		id := fmt.Sprintf("%08d-1111-4111-8111-111111111111", i+1)
		ids = append(ids, id)
		spec, disk := clusterVMTestSpec(id, s.State.HostID), filepath.Join(t.TempDir(), "disk-0.qcow2")
		vms.VMs[id] = clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: s.State.HostID, State: "stopped", Epoch: 1, Spec: *spec}
		if outcome == nil {
			backupRunCmd(t, "", "qemu-img", "create", "-f", "qcow2", disk, "1G")
		}
		writeSnapshotTestVMJournalWithDisk(t, s, spec, disk)
		// The helper writes one operation, create-1; give each VM its own.
		dir := filepath.Join(s.dir, vmhost.JournalDir)
		raw, err := os.ReadFile(filepath.Join(dir, "create-1.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "create-"+id+".json"), bytes.ReplaceAll(raw, []byte("create-1"), []byte("create-"+id)), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "create-1.json")); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HELD_VM_IDS", strings.Join(ids, "\n"))
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	verify, dir := verifyBackupRepository, s.dir
	verifyBackupRepository = func(ctx context.Context, _ protocol.BackupRepository) error {
		progress := vmhost.TransferProgressFrom(ctx)
		if progress == nil {
			return nil // not a backup
		}
		progress.Begin(protocol.BackupProgressCapture, 0, 0)
		sample, _ := progress.Snapshot()
		run, err := loadClusterBackupRun(&Store{dir: dir}, sample.OperationID)
		if err != nil || run.VMID == "" {
			return nil // retention, or an application's backup
		}
		_ = os.WriteFile(filepath.Join(held, "started-"+run.VMID), nil, 0600)
		for !fileExists(filepath.Join(held, "go-"+run.VMID)) {
			time.Sleep(10 * time.Millisecond)
		}
		return cmp.Or(ctx.Err(), outcome)
	}
	t.Cleanup(func() { verifyBackupRepository = verify })
	return ids, held
}

// awaitTest waits until ok, or fails the test with what once ctx ends.
func awaitTest(t *testing.T, ctx context.Context, what string, ok func() bool) {
	t.Helper()
	for !ok() {
		if ctx.Err() != nil {
			t.Fatal(what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// savedReason is why Core last recorded that an operation waits.
func savedReason(s *Store, operationID string) string {
	raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
	var state State
	if err != nil || json.Unmarshal(raw, &state) != nil {
		return ""
	}
	return state.Journal[operationID].Error
}

// turnsHeld counts the turns of a policy that have not expired.
func turnsHeld(s *Store, policyID string) (held int) {
	backupTurns.Lock()
	defer backupTurns.Unlock()
	for _, expires := range backupTurns.held[backupTurnKey{s.dir, policyID}] {
		if time.Now().Before(expires) {
			held++
		}
	}
	return held
}

// runHeldBackups requests the policy's backups and runs Core until the test ends.
func runHeldBackups(t *testing.T, s *Store, policy protocol.BackupPolicy, held string) context.Context {
	t.Helper()
	if _, err := RequestClusterBackupPolicyRun(s, policy.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	return runCore(t, s, policy, held, nil)
}

func runCore(t *testing.T, s *Store, policy protocol.BackupPolicy, held string, snapshots chan SnapshotRequest) context.Context {
	t.Helper()
	ctx, _ := startCore(t, s, policy, held, snapshots)
	return ctx
}

// startCore runs Core until stop is called or the test ends, and then lets the held backups go.
func startCore(t *testing.T, s *Store, policy protocol.BackupPolicy, held string, snapshots chan SnapshotRequest) (ctx context.Context, stop func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 20 * time.Millisecond, SnapshotRequests: snapshots})
	}()
	stop = sync.OnceFunc(func() {
		cancel()
		for _, id := range policy.VMIDs {
			_ = os.WriteFile(filepath.Join(held, "go-"+id), nil, 0600)
		}
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
		waitBackupUpkeep(s)
	})
	t.Cleanup(stop)
	return ctx, stop
}

// runningHeld lists the policy's VMs whose backup has started and is still held.
func runningHeld(policy protocol.BackupPolicy, held string) (ids []string) {
	for _, id := range policy.VMIDs {
		if fileExists(filepath.Join(held, "started-"+id)) && !fileExists(filepath.Join(held, "go-"+id)) {
			ids = append(ids, id)
		}
	}
	return ids
}

// drainHeldBackups lets the policy's backups go one by one. Exactly atOnce run together until
// fewer are left, the queued ones say why they wait, and each VM's one run succeeds.
func drainHeldBackups(t *testing.T, ctx context.Context, s *Store, policy protocol.BackupPolicy, held string, passes chan SnapshotRequest, atOnce int) {
	t.Helper()
	for ended := range policy.VMIDs {
		want := min(atOnce, len(policy.VMIDs)-ended)
		awaitTest(t, ctx, fmt.Sprintf("after %d backups ended, fewer than %d run", ended, want), func() bool { return len(runningHeld(policy, held)) >= want })
		for range 3 {
			corePass(t, ctx, passes, nil)
		}
		now := runningHeld(policy, held)
		if len(now) != want {
			t.Fatalf("after %d backups ended, %d run at once, want %d", ended, len(now), want)
		}
		runs, err := listClusterBackupRuns(s)
		if err != nil || len(runs) != len(policy.VMIDs) {
			t.Fatalf("%d runs of %d VMs: %v", len(runs), len(policy.VMIDs), err)
		}
		for _, run := range runs {
			if !fileExists(filepath.Join(held, "started-"+run.VMID)) {
				awaitTest(t, ctx, "a queued backup does not say it waits for its turn", func() bool { return savedReason(s, run.OperationID) == waitsForBackupTurn })
			}
		}
		if err := os.WriteFile(filepath.Join(held, "go-"+now[0]), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	awaitTest(t, ctx, "the backups did not all end", func() bool {
		runs, err := listClusterBackupRuns(s)
		return err == nil && !slices.ContainsFunc(runs, func(r protocol.BackupRun) bool { return !backupRunSettled(r.Status) })
	})
	runs, err := listClusterBackupRuns(s)
	if err != nil || len(runs) != len(policy.VMIDs) {
		t.Fatalf("%d runs of %d VMs: %v", len(runs), len(policy.VMIDs), err)
	}
	for _, run := range runs {
		if run.Status != "succeeded" {
			t.Fatalf("a backup did not succeed: %+v", run)
		}
	}
}

// seedCapturedBackups is seedHeldBackups with atOnce as the policy's number and backups that
// succeed once they are let go. The policy's run is requested.
func seedCapturedBackups(t *testing.T, vmCount, atOnce int) (*Store, protocol.BackupPolicy, string) {
	t.Helper()
	s := seedBackupMaster(t)
	seedFlowRepository(t, s)
	policy := testPolicy()
	policy.Enabled, policy.Limits.MaxConcurrent = false, atOnce
	var held string
	policy.VMIDs, held = holdVMBackups(t, s, vmCount, nil)
	saveTestPolicy(t, s, policy)
	if _, err := RequestClusterBackupPolicyRun(s, policy.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	return s, policy, held
}

// Core runs a policy's backups side by side up to its number and starts the queued ones as others
// end. Even with all local staging space claimed, none is skipped and all succeed.
func TestRunBacksUpSeveralVMsAtOnce(t *testing.T) {
	s, policy, held := seedCapturedBackups(t, 4, 3)
	fakeSpace(t, 100)
	defer claimAllSpace(t, s.dir)()
	passes := make(chan SnapshotRequest)
	drainHeldBackups(t, runCore(t, s, policy, held, passes), s, policy, held, passes, 3)
}

// Core is killed while two backups run and two are queued. The next one runs all four to their
// end, two at once.
func TestBackupsGoOnAfterCoreIsKilled(t *testing.T) {
	s, policy, held := seedCapturedBackups(t, 4, 2)
	ctx, stop := startCore(t, s, policy, held, nil)
	awaitTest(t, ctx, "two backups did not start", func() bool { return len(runningHeld(policy, held)) == 2 })
	// What a killed Core leaves is its files as they were.
	left := filepath.Join(t.TempDir(), "left")
	awaitTest(t, ctx, "the state folder could not be copied", func() bool {
		_ = os.RemoveAll(left)
		return exec.Command("cp", "-a", s.dir, left).Run() == nil // a file replaced meanwhile fails it
	})
	stop()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	marks, err := filepath.Glob(filepath.Join(held, "*-*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range append(marks, s.dir) {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(left, s.dir); err != nil {
		t.Fatal(err)
	}
	next, err := OpenStore(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = next.Close() })
	passes := make(chan SnapshotRequest)
	drainHeldBackups(t, runCore(t, next, policy, held, passes), next, policy, held, passes, 2)
}

// seedMemberBackups is a cluster whose member holds the VMs of a policy that backs up atOnce of
// them. Their backups are held as seedCapturedBackups holds them, and the policy's run is requested.
func seedMemberBackups(t *testing.T, vmCount, atOnce int) (lab *transferLab, policy protocol.BackupPolicy, held string) {
	t.Helper()
	lab = promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary",
		Kind: protocol.BackupRepoKindNFS, Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount}); err != nil {
		t.Fatal(err)
	}
	policy = testPolicy()
	policy.Enabled, policy.Limits.MaxConcurrent = false, atOnce
	policy.VMIDs, held = holdVMBackups(t, member, vmCount, nil)
	vms, err := loadClusterVMs(member)
	if err == nil {
		err = saveClusterVMs(master, vms)
	}
	if err != nil {
		t.Fatal(err)
	}
	saveTestPolicy(t, master, policy)
	if _, err := RequestClusterBackupPolicyRun(master, policy.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	return lab, policy, held
}

// With the master stopped a member backs up its own VMs, as many at once as the policy says.
func TestMemberRunsThePolicyNumberWithoutTheMaster(t *testing.T) {
	lab, policy, held := seedMemberBackups(t, 4, 3)
	lab.powerOff("master-1")
	member, passes := lab.host("member-1"), make(chan SnapshotRequest)
	drainHeldBackups(t, runCore(t, member, policy, held, passes), member, policy, held, passes, 3)
}

// turnExpiry is when the operation's turn expires, or zero without one.
func turnExpiry(s *Store, policyID, hostID, operationID string) time.Time {
	backupTurns.Lock()
	defer backupTurns.Unlock()
	return backupTurns.held[backupTurnKey{s.dir, policyID}][backupTurnHolder{hostID, operationID}]
}

// awaitRenewals waits until the operation's turn was made to last longer twice.
func awaitRenewals(t *testing.T, ctx context.Context, s *Store, policyID, hostID, operationID string) {
	t.Helper()
	for range 2 {
		before := turnExpiry(s, policyID, hostID, operationID)
		awaitTest(t, ctx, "the turn of "+operationID+" is not renewed", func() bool { return turnExpiry(s, policyID, hostID, operationID).After(before) })
	}
}

// A member renews its turn on the master for as long as its backup runs, and ends it after.
func TestRunningBackupRenewsItsTurn(t *testing.T) {
	renew := backupTurnRenew
	backupTurnRenew = 20 * time.Millisecond
	t.Cleanup(func() { backupTurnRenew = renew })
	lab, policy, held := seedMemberBackups(t, 1, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	ctx := runCore(t, member, policy, held, nil)
	awaitTest(t, ctx, "the backup did not start", func() bool { return len(runningHeld(policy, held)) == 1 })
	runs, err := listClusterBackupRuns(member)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs = %+v, %v", runs, err)
	}
	for _, host := range []*Store{member, master} {
		awaitRenewals(t, ctx, host, policy.ID, "member-1", runs[0].OperationID)
	}
	if err := os.WriteFile(filepath.Join(held, "go-"+policy.VMIDs[0]), nil, 0600); err != nil {
		t.Fatal(err)
	}
	awaitTest(t, ctx, "the finished backup keeps its turn", func() bool { return turnsHeld(member, policy.ID)+turnsHeld(master, policy.ID) == 0 })
}

// The master gives members as many turns as the policy says. A member the master refuses gives up
// the turn it counted itself, so it still backs up its own VMs when the master is gone.
func TestMasterGrantsMembersThePolicyNumber(t *testing.T) {
	for _, atOnce := range []int{1, 3} {
		t.Run(fmt.Sprint(atOnce), func(t *testing.T) {
			lab := promotionLab(t, 2)
			master, members := lab.host("master-1"), []*Store{lab.host("member-1"), lab.host("member-2")}
			policy := testPolicy()
			policy.Limits.MaxConcurrent = atOnce
			saveTestPolicy(t, master, policy)
			pushReplicas(t, master)
			take := func(s *Store, id string) bool {
				t.Helper()
				granted, err := requestBackupTurn(t.Context(), s, turnRequest(id, backupTurnTake))
				if err != nil {
					t.Fatal(err)
				}
				return granted
			}
			for i := range atOnce {
				if !take(members[i%2], fmt.Sprintf("op-%d", i)) {
					t.Fatalf("turn %d of %d was refused", i+1, atOnce)
				}
			}
			last := members[atOnce%2]
			before := turnsHeld(last, policy.ID)
			if take(last, "one-more") || turnsHeld(master, policy.ID) != atOnce {
				t.Fatalf("a turn past %d was granted: the master counts %d", atOnce, turnsHeld(master, policy.ID))
			}
			if got := turnsHeld(last, policy.ID); got != before {
				t.Fatalf("the refused member counts %d turns, want %d", got, before)
			}
			lab.powerOff("master-1")
			if !take(last, "without-master") {
				t.Fatal("the refused turn kept the member from backing up without the master")
			}
		})
	}
}

// A backup that cannot start holds no turn, and starts once it can.
func TestBackupThatCannotStartHoldsNoTurn(t *testing.T) {
	s, policy, held := seedHeldBackups(t, 1)
	for _, id := range []string{"busy-1", "busy-2"} {
		noteBackupTurn(s, turnRequest(id, backupTurnTake), 2, time.Now())
	}
	if _, err := RequestClusterBackupPolicyRun(s, policy.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	passes := make(chan SnapshotRequest)
	ctx := runCore(t, s, policy, held, passes)
	id := queuedOldest(t, ctx, s, passes)
	awaitTest(t, ctx, "the backup does not say it waits for its turn", func() bool { return savedReason(s, id) == waitsForBackupTurn })
	fence := filepath.Join(s.dir, "network/management-network.json")
	if err := os.WriteFile(fence, []byte(`{"operation_id":"op","storage_guard":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	noteBackupTurn(s, turnRequest("busy-1", backupTurnDone), 2, time.Now())
	noteBackupTurn(s, turnRequest("busy-2", backupTurnDone), 2, time.Now())
	for range 3 {
		corePass(t, ctx, passes, nil)
	}
	awaitTest(t, ctx, "a backup that cannot start kept its turn", func() bool { return turnsHeld(s, policy.ID) == 0 })
	if fileExists(filepath.Join(held, "started-"+policy.VMIDs[0])) {
		t.Fatal("a backup started while storage was fenced")
	}
	if err := os.Remove(fence); err != nil {
		t.Fatal(err)
	}
	awaitTest(t, ctx, "the backup did not start once it could", func() bool { return fileExists(filepath.Join(held, "started-"+policy.VMIDs[0])) })
}

// corePass has Core handle an invalid request, and runs change while Core waits for its answer to
// be read, so change may use Core's journal.
func corePass(t *testing.T, ctx context.Context, snapshots chan SnapshotRequest, change func()) {
	t.Helper()
	reply := make(chan SnapshotResponse)
	select {
	case snapshots <- SnapshotRequest{VMID: "invalid", Reply: reply}:
	case <-ctx.Done():
		t.Fatal("Core stopped before the test ended")
	}
	if change != nil {
		change()
	}
	<-reply
}

// queuedOldest waits until Core has queued a backup and returns the first in line.
func queuedOldest(t *testing.T, ctx context.Context, s *Store, snapshots chan SnapshotRequest) (id string) {
	t.Helper()
	awaitTest(t, ctx, "no backup was queued", func() bool {
		corePass(t, ctx, snapshots, func() { id = nextManagedCommand(s.State.Journal, "", nil) })
		return id != ""
	})
	return id
}

// Work that does not stop when its run is reported stalled does not hold up the policy's others.
func TestStalledBackupGivesItsTurnBack(t *testing.T) {
	limit := stalledRunLimit
	stalledRunLimit = 500 * time.Millisecond
	t.Cleanup(func() { stalledRunLimit = limit })
	s, policy, held := seedHeldBackups(t, 3)
	ctx := runHeldBackups(t, s, policy, held)
	for _, id := range policy.VMIDs {
		awaitTest(t, ctx, "the backup of "+id+" did not start beside two that do not stop", func() bool { return fileExists(filepath.Join(held, "started-"+id)) })
	}
}

// A snapshot that needs attention is driven again on every pass. A backup it blocks does not hold
// a turn meanwhile.
func TestBackupBehindUnresolvedSnapshotHoldsNoTurn(t *testing.T) {
	drive := driveSnapshot
	driveSnapshot = func(_ context.Context, _ string, _ State, cmd protocol.Command) (protocol.Result, error) {
		time.Sleep(100 * time.Millisecond)
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: "unresolved", ObservedAt: time.Now().UTC()}, nil
	}
	t.Cleanup(func() { driveSnapshot = drive })
	s, policy, held := seedHeldBackups(t, 2)
	policy.Limits.MaxConcurrent = 1
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	first, other := policy.VMIDs[0], policy.VMIDs[1]
	s.State.Journal["snap-1"] = JournalEntry{Status: "needs_attention", Order: 1000, Command: &protocol.Command{OperationID: "snap-1", Kind: "snapshot-create",
		VM: &protocol.VMCreateSpec{ID: first}, Snapshot: &protocol.VMSnapshotRequest{Name: "manual"}}}
	ctx := runHeldBackups(t, s, policy, held)
	awaitTest(t, ctx, "the other VM's backup never started", func() bool { return fileExists(filepath.Join(held, "started-"+other)) })
	if fileExists(filepath.Join(held, "started-"+first)) {
		t.Fatal("a backup started behind its VM's unresolved snapshot")
	}
	if runs, err := listClusterBackupRuns(s); err != nil || !slices.ContainsFunc(runs, func(r protocol.BackupRun) bool { return r.VMID == first && r.Status == "pending" }) {
		t.Fatalf("the blocked backup is not queued: %+v, %v", runs, err)
	}
}

// An application that is already down for its backup waits for neither a turn nor space, whether
// this host or a member captures it.
func TestStoppedApplicationDoesNotQueue(t *testing.T) {
	ctx := context.Background()
	master, _, _, app := appBackupLab(t)
	policy := appBackupPolicy(app, map[string]bool{"CONFIG": true})
	policy.Limits.MaxConcurrent = 1
	saved, err := UpsertClusterBackupPolicy(master, policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(master, saved.NextDispatchAt); err != nil {
		t.Fatal(err)
	}
	id := protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, saved.NextDispatchAt)
	run, err := loadClusterBackupRun(master, id)
	if err != nil {
		t.Fatal(err)
	}
	cmd, now := appBackupCommand(run), time.Now()
	noteBackupTurn(master, backupTurnRequest{PolicyID: policy.ID, OperationID: "busy", State: backupTurnTake}, 1, now)
	master.State.Journal[id] = JournalEntry{Status: "pending", Command: &cmd}
	attempts := newBackupAttempts()
	attempts.asking[policy.ID] = "other"
	admit := func() (waits string, err error) {
		turn, space, waits, err := admitLocalBackup(ctx, master, cmd)
		if err == nil && waits == "" {
			turn()
			space()
		}
		return waits, err
	}
	if skip, _ := attempts.waiting(master, now); !skip[id] {
		t.Fatal("a running application was tried beside another of its policy")
	}
	if waits, err := admit(); waits != waitsForBackupTurn || err != nil {
		t.Fatalf("a running application did not queue: %q, %v", waits, err)
	}
	onMember := run
	onMember.HostID = "member-1"
	t.Cleanup(func() { endMemberAppTurn(master, onMember) })
	if noteMemberAppAnswer(master, onMember, false, now) {
		t.Fatal("a running application on a member did not queue")
	}
	if err := placeAppBackupHold(ctx, master, app.ID, id); err != nil {
		t.Fatal(err)
	}
	if skip, _ := attempts.waiting(master, now); skip[id] {
		t.Fatal("a stopped application was held back")
	}
	if waits, err := admit(); waits != "" || err != nil {
		t.Fatalf("a stopped application queued: %q, %v", waits, err)
	}
	// Without room beside the others its backup fails, so that it starts again.
	fakeSpace(t, 100)
	busy := backupOperationKey{master.dir, "busy"}
	if !claimBackupSpace(busy, backupSpaceClaim{needs: []backupSpaceNeed{{root: master.dir, bytes: 100}}}) {
		t.Fatal("the first claim was refused")
	}
	if waits, err := admit(); waits != "" || !errors.Is(err, errBackupSpace) {
		t.Fatalf("a stopped application without space = %q, %v", waits, err)
	}
	if !noteMemberAppAnswer(master, onMember, false, now) || !backupTurnHeld(master, onMember, now) {
		t.Fatal("a stopped application on a member queued")
	}
	// Once it has started, a turn that lapses has the member asked again.
	if !asksMemberFirst(master, onMember, now.Add(2*backupTurnLease)) {
		t.Fatal("the member is not asked again after the turn lapsed")
	}
}

// A member that does not answer keeps no turn past the lease and gets none until it answers. One
// that is not ready to answer for its runs does not have an application stopped.
func TestSilentMemberKeepsNoTurn(t *testing.T) {
	s, now := seedBackupMaster(t), time.Now()
	policy := testPolicy()
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			posts++
		}
		http.Error(w, "starting", http.StatusConflict)
	}))
	run := protocol.BackupRun{OperationID: "app-run", AppID: "app-1", PolicyID: policy.ID, HostID: "member-1", Status: "pending", CreatedAt: now}
	t.Cleanup(func() { endMemberAppTurn(s, run) })
	work := pendingPeerBackup{store: s, run: run, askFirst: true, client: server.Client(), member: protocol.ClusterMember{HostID: "member-1", PeerOrigin: server.URL}}
	if got := callPeerBackup(context.Background(), work); got.err == nil || posts != 0 || backupTurnHeld(s, run, now) {
		t.Fatalf("a member that is starting: %+v after %d posts", got, posts)
	}
	if !takeMemberAppTurn(s, run, now) {
		t.Fatal("no turn below the number")
	}
	renewMemberAppTurns(s, []protocol.BackupRun{run}, now.Add(backupTurnLease/2))
	if !backupTurnHeld(s, run, now.Add(backupTurnLease)) {
		t.Fatal("a member that answers lost its turn")
	}
	server.Close()
	work.askFirst = false
	callPeerBackup(context.Background(), work)
	renewMemberAppTurns(s, []protocol.BackupRun{run}, now.Add(backupTurnLease))
	later := now.Add(backupTurnLease * 7 / 4) // Past the last renewal, before one more would end.
	if backupTurnHeld(s, run, later) || !asksMemberFirst(s, run, later) {
		t.Fatal("a silent member kept its turn")
	}
}

// The applications pass may start a restore before the Run loop does, and claims its space too.
func TestApplicationsPassRestoreWaitsForSpace(t *testing.T) {
	master, _, f, app, _ := appRestoreLab(t)
	cmd := appRestoreReplace("queued-1", app.ID, runPoint(t, master, "point-1"))
	if response := acceptBackupRequest(context.Background(), master, BackupRequest{Command: &cmd}); response.Err != nil {
		t.Fatal(response.Err)
	}
	space := fakeSpace(t, 100)
	busy := backupOperationKey{master.dir, "busy"}
	if !claimBackupSpace(busy, backupSpaceClaim{needs: []backupSpaceNeed{{root: master.dir, bytes: 100}}}) {
		t.Fatal("the first claim was refused")
	}
	appsPass(context.Background(), master, f)
	appRestoreWork.Wait()
	if run, err := loadClusterBackupRun(master, "queued-1"); err != nil || run.Stage != "reserved" {
		t.Fatalf("a restore started without its space: %+v, %v", run, err)
	}
	releaseBackupSpace(busy)
	space.Store(1 << 40)
	if run := settleWithPasses(t, master, f, "queued-1", context.Background); run.Status != "succeeded" {
		t.Fatalf("restore = %+v", run)
	}
}

// backupRunOf is the policy run of one VM or application.
func backupRunOf(t *testing.T, s *Store, sourceID string) protocol.BackupRun {
	t.Helper()
	runs, err := listClusterBackupRuns(s)
	i := slices.IndexFunc(runs, func(r protocol.BackupRun) bool { return r.VMID == sourceID || r.AppID == sourceID })
	if err != nil || i < 0 {
		t.Fatalf("no run of %s in %+v: %v", sourceID, runs, err)
	}
	return runs[i]
}

// A snapshot already asked for keeps its place ahead of its VM's backup, which says what it waits for.
func TestSnapshotAskedForFirstGoesBeforeTheBackup(t *testing.T) {
	drive, entered, end := driveSnapshot, make(chan string, 2), make(chan struct{})
	driveSnapshot = func(ctx context.Context, _ string, _ State, cmd protocol.Command) (protocol.Result, error) {
		entered <- cmd.OperationID
		select {
		case <-end:
		case <-ctx.Done():
		}
		return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}, nil
	}
	t.Cleanup(func() { driveSnapshot = drive })
	s, policy, held := seedHeldBackups(t, 2)
	vm, other := policy.VMIDs[0], policy.VMIDs[1]
	policy.VMIDs = []string{vm}
	saveTestPolicy(t, s, policy)
	for i, target := range []string{other, vm} {
		id := fmt.Sprintf("snap-%d", i+1)
		s.State.Journal[id] = JournalEntry{Status: "pending", Order: uint64(i + 1), Command: &protocol.Command{OperationID: id, Kind: "snapshot-create",
			VM: clusterVMTestSpec(target, "host-a"), Snapshot: &protocol.VMSnapshotRequest{Name: "manual"}}}
	}
	if _, err := RequestClusterBackupPolicyRun(s, policy.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	passes := make(chan SnapshotRequest)
	ctx := runCore(t, s, policy, held, passes)
	started := func() bool { return fileExists(filepath.Join(held, "started-"+vm)) }
	next := func(want string) {
		t.Helper()
		select {
		case got := <-entered:
			if got != want {
				t.Fatalf("%s was driven, want %s", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("%s was never driven; the backup started: %v", want, started())
		}
	}
	next("snap-1")
	awaitTest(t, ctx, "the backup was not queued", func() bool {
		runs, err := listClusterBackupRuns(s)
		return err == nil && len(runs) == 1
	})
	id := backupRunOf(t, s, vm).OperationID
	for range 3 {
		corePass(t, ctx, passes, nil)
	}
	end <- struct{}{}
	next("snap-2")
	awaitTest(t, ctx, "the backup does not say it waits for the snapshot", func() bool { return savedReason(s, id) == "waiting for another backup or snapshot to finish" })
	if started() {
		t.Fatal("the backup started before a snapshot asked for earlier")
	}
	end <- struct{}{}
	awaitTest(t, ctx, "the backup did not start after the snapshot", started)
	awaitTest(t, ctx, "a running backup still says it waits", func() bool { return savedReason(s, id) == "" })
}

// A second backup, a restore and a snapshot of a VM all wait for the backup that runs, and the
// task of each backup and restore says so. Another VM's snapshot does not wait.
func TestWorkOnAVMWaitsForItsRunningBackup(t *testing.T) {
	drive, driven := driveSnapshot, make(chan string, 2)
	driveSnapshot = func(_ context.Context, _ string, _ State, cmd protocol.Command) (protocol.Result, error) {
		driven <- cmd.OperationID
		return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}, nil
	}
	t.Cleanup(func() { driveSnapshot = drive })
	s, policy, held := seedHeldBackups(t, 2)
	vm, other, passes := policy.VMIDs[0], policy.VMIDs[1], make(chan SnapshotRequest)
	policy.VMIDs = []string{vm}
	saveTestPolicy(t, s, policy)
	if _, err := RequestClusterBackupPolicyRun(s, policy.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx := runCore(t, s, policy, held, passes)
	awaitTest(t, ctx, "the backup did not start", func() bool { return len(runningHeld(policy, held)) == 1 })
	corePass(t, ctx, passes, func() {
		for i, cmd := range []protocol.Command{
			{OperationID: "second", Kind: protocol.BackupKindBackupNow, VM: clusterVMTestSpec(vm, "host-a"), Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}},
			{OperationID: "restore", Kind: protocol.BackupKindRestoreReplace, RestoreReplace: &protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", OriginalVMID: vm}},
			{OperationID: "snapshot", Kind: "snapshot-create", VM: clusterVMTestSpec(vm, "host-a"), Snapshot: &protocol.VMSnapshotRequest{Name: "manual"}},
			{OperationID: "other", Kind: "snapshot-create", VM: clusterVMTestSpec(other, "host-a"), Snapshot: &protocol.VMSnapshotRequest{Name: "manual"}},
		} {
			s.State.Journal[cmd.OperationID] = JournalEntry{Status: "pending", Order: uint64(1000 + i), Command: &cmd}
		}
	})
	select {
	case got := <-driven:
		if got != "other" {
			t.Fatalf("%q was driven beside the VM's backup", got)
		}
	case <-ctx.Done():
		t.Fatal("another VM's snapshot waited for the backup")
	}
	for range 5 {
		corePass(t, ctx, passes, nil)
	}
	for _, id := range []string{"second", "restore"} {
		awaitTest(t, ctx, id+" does not say it waits", func() bool { return savedReason(s, id) == "waiting for an earlier backup of this VM to finish" })
	}
	corePass(t, ctx, passes, func() {
		for _, outcome := range commandOutcomes(s.State.Journal, nil) {
			if entry := s.State.Journal[outcome.OperationID]; outcome.OperationID == "second" && (outcome.Status != "queued" || outcome.Error != entry.Error) {
				t.Errorf("the task shows %+v", outcome)
			}
		}
		for _, id := range []string{"second", "restore", "snapshot"} {
			if s.State.Journal[id].Status != "pending" {
				t.Errorf("%s did not wait: %+v", id, s.State.Journal[id])
			}
			if _, err := loadClusterBackupRun(s, id); err == nil {
				t.Errorf("%s started beside the VM's backup", id)
			}
		}
		// They need not run once the backup is let go.
		for _, id := range []string{"second", "restore", "snapshot"} {
			delete(s.State.Journal, id)
		}
	})
}

// holdOnlyTurn has another host hold the one turn of a policy for the rest of the test.
func holdOnlyTurn(t *testing.T, s *Store, policyID string) {
	t.Helper()
	busy := backupTurnRequest{PolicyID: policyID, OperationID: "busy", State: backupTurnTake, host: "member-2"}
	if turnsHeld(s, policyID) != 0 || !noteBackupTurn(s, busy, 1, time.Now().Add(time.Hour)) {
		t.Fatal("the policy's one turn is not free")
	}
}

// Core restarted while an application was stopped for its backup. The next one goes on with it at
// once, though its policy has no turn left and another of its backups asked first.
func TestRunBacksUpAStoppedApplicationAtOnce(t *testing.T) {
	master, _, f, app := appBackupLab(t)
	fakeAppFolders(t, map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "settings"})
	vms, held := holdVMBackups(t, master, 1, nil)
	backupTurnRetry = time.Hour // restored by holdVMBackups
	policy := appBackupPolicy(app, map[string]bool{"CONFIG": true})
	policy.VMIDs, policy.Limits.MaxConcurrent = vms, 1
	saveTestPolicy(t, master, policy)
	if _, err := RequestClusterBackupPolicyRun(master, policy.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(master, time.Now()); err != nil {
		t.Fatal(err)
	}
	vmRun, appRun := backupRunOf(t, master, vms[0]), backupRunOf(t, master, app.ID)
	for i, id := range []string{vmRun.OperationID, appRun.OperationID} {
		entry := master.State.Journal[id]
		if entry.Command == nil {
			t.Fatalf("%s is not queued", id)
		}
		entry.Order = uint64(i + 1)
		master.State.Journal[id] = entry
	}
	if err := placeAppBackupHold(t.Context(), master, app.ID, appRun.OperationID); err != nil {
		t.Fatal(err)
	}
	holdOnlyTurn(t, master, policy.ID)
	ctx := runCore(t, master, policy, held, nil)
	awaitTest(t, ctx, "the stopped application was not backed up", func() bool {
		appsPass(ctx, master, f)
		run, err := loadClusterBackupRun(master, appRun.OperationID)
		return err == nil && backupRunSettled(run.Status)
	})
	if run, err := loadClusterBackupRun(master, appRun.OperationID); err != nil || run.Status != "succeeded" {
		t.Fatalf("run = %+v, %v", run, err)
	}
	awaitTest(t, ctx, "the VM does not say it waits for its turn", func() bool { return savedReason(master, vmRun.OperationID) == waitsForBackupTurn })
	if fileExists(filepath.Join(held, "started-"+vms[0])) {
		t.Fatal("the VM's backup started past the policy's number")
	}
}

// A master that restarted learns from its member that an application is being captured, counts it
// past the policy's number and renews its turn. It ends the turn of one that finished meanwhile.
func TestRestartedMasterAsksForAMembersApplication(t *testing.T) {
	for _, finished := range []bool{false, true} {
		t.Run(fmt.Sprintf("finished %v", finished), func(t *testing.T) {
			lab, _, app, _ := appRecoveryLab(t, "member-1")
			master, member := lab.host("master-1"), lab.host("member-1")
			policy := appBackupPolicy(app, map[string]bool{"CONFIG": true})
			policy.Apps[0].CaptureMode, policy.Limits.MaxConcurrent = protocol.BackupCaptureOnline, 1
			saveTestPolicy(t, master, policy)
			if _, err := RequestClusterBackupPolicyRun(master, policy.ID, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := ApplyBackupScheduleTick(master, time.Now()); err != nil {
				t.Fatal(err)
			}
			id := backupRunOf(t, master, app.ID).OperationID
			work, ok := nextPendingPeerBackup(master, peerBackoff{}, time.Now())
			if !ok {
				t.Fatal("the application is not dispatched")
			}
			if got := callPeerBackup(t.Context(), work); got.err != nil || got.reply.Result.Status != "pending" {
				t.Fatalf("start on the member = %+v", got)
			}
			if finished {
				if result := executeOnMember(t, member, id); result.Status != "succeeded" {
					t.Fatalf("member capture = %+v", result)
				}
			}
			// The master restarts, and another host has the policy's one turn.
			endMemberAppTurn(master, work.run)
			holdOnlyTurn(t, master, policy.ID)
			ctx := runCore(t, master, protocol.BackupPolicy{}, "", nil)
			if !finished {
				awaitRenewals(t, ctx, master, policy.ID, "member-1", id)
				return
			}
			awaitTest(t, ctx, "the finished backup was not recorded", func() bool {
				run, err := loadClusterBackupRun(master, id)
				return err == nil && run.Status == "succeeded"
			})
			awaitTest(t, ctx, "the finished backup keeps its turn", func() bool { return turnExpiry(master, policy.ID, "member-1", id).IsZero() })
		})
	}
}

// A member may take long to answer. The master renews the turn of its application meanwhile.
func TestTurnIsRenewedWhileTheMemberIsAsked(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	seedFlowRepository(t, master)
	policy := testPolicy()
	saveTestPolicy(t, master, policy)
	run := boundsRun(master, "slow", "member-1", "pending")
	run.PolicyID, run.CreatedAt = policy.ID, time.Now()
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if !takeMemberAppTurn(master, run, time.Now()) {
		t.Fatal("no turn below the number")
	}
	asked, answer := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(answer) })
	once := sync.OnceFunc(func() { close(asked) })
	lab.intercept.Store(func(hostID string, r *http.Request) {
		if hostID == "member-1" && r.URL.Path == clusterBackupPeerPath+"/slow" {
			once()
			<-answer
		}
	})
	ctx := runCore(t, master, protocol.BackupPolicy{}, "", nil)
	select {
	case <-asked:
	case <-ctx.Done():
		t.Fatal("the member was not asked")
	}
	awaitRenewals(t, ctx, master, policy.ID, "member-1", "slow")
}

// The time an application waited for its turn counts neither as time its member failed to start it
// nor as time it was stalled.
func TestMemberApplicationLimitsCountFromItsTurn(t *testing.T) {
	watchedSinceLongAgo(t)
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	seedFlowRepository(t, master)
	policy := testPolicy()
	policy.Limits.MaxConcurrent = 1
	saveTestPolicy(t, master, policy)
	run := boundsRun(master, "late", "member-1", "pending") // reserved three hours ago
	run.PolicyID = policy.ID
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	queue := make(chan BackupRequest)
	peerBackupRequests.Store(member, queue)
	defer peerBackupRequests.Delete(member)
	defer close(queue)
	go func() {
		for request := range queue {
			request.Reply <- BackupResponse{Err: ErrBackupNotFound}
		}
	}()
	lab.drop("member-1", "!"+clusterBackupPeerPath+"/space")
	t.Cleanup(func() { endMemberAppTurn(master, run) })
	since := func(at time.Time) { noteMemberApp(master, run, func(app *memberApp) { app.since = at }) }
	attempt := func() peerBackupCompletion {
		t.Helper()
		work, ok := nextPendingPeerBackup(master, peerBackoff{}, time.Now())
		if !ok {
			saved, err := loadClusterBackupRun(master, "late")
			t.Fatalf("the run is not tried: %+v, %v", saved, err)
		}
		return callPeerBackup(t.Context(), work)
	}

	busy := backupTurnRequest{PolicyID: policy.ID, OperationID: "busy", State: backupTurnTake, host: "member-2"}
	if !noteBackupTurn(master, busy, 1, time.Now()) {
		t.Fatal("no turn below the number")
	}
	if got := attempt(); got.waiting != waitsForBackupTurn {
		t.Fatalf("an application without a turn = %+v", got)
	}
	busy.State = backupTurnDone
	noteBackupTurn(master, busy, 1, time.Now())
	if got := attempt(); got.err == nil || peerBackupNotStarted(got.err) {
		t.Fatalf("a member that is not ready just after the turn = %+v, want another try", got)
	}
	since(time.Now().Add(-peerBackupStartLimit - time.Minute))
	if got := attempt(); !peerBackupNotStarted(got.err) {
		t.Fatalf("a member that is not ready long after the turn = %+v, want not started", got)
	}
	since(time.Now().Add(-stalledRunLimit - time.Minute))
	if _, ok := nextPendingPeerBackup(master, peerBackoff{}, time.Now()); ok {
		t.Fatal("an application stalled since its turn is tried again")
	}
	if saved, err := loadClusterBackupRun(master, "late"); err != nil || saved.Status != "needs_attention" || saved.Stage != "run_deadline" {
		t.Fatalf("an application stalled since its turn = %+v, %v", saved, err)
	}
}

// peerCall is one call of a cluster peer route and its status.
type peerCall struct {
	name         string
	client       *http.Client
	method, body string
	want         int
}

func requirePeerStatus(t *testing.T, url string, calls []peerCall) {
	t.Helper()
	for _, call := range calls {
		request, err := http.NewRequestWithContext(t.Context(), call.method, url, strings.NewReader(call.body))
		if err != nil {
			t.Fatal(err)
		}
		response, err := call.client.Do(request)
		if err != nil {
			t.Fatalf("%s: %v", call.name, err)
		}
		response.Body.Close()
		if response.StatusCode != call.want {
			t.Errorf("%s = %d, want %d", call.name, response.StatusCode, call.want)
		}
	}
}

// withoutCertificate is a caller that is no cluster peer.
func withoutCertificate(t *testing.T) *http.Client {
	t.Helper()
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

// Only a cluster member may ask the master for a turn, and only with a whole request.
func TestBackupTurnRouteRefusals(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, url := lab.host("master-1"), lab.origin["master-1"]
	saveTestPolicy(t, master, testPolicy())
	member, err := ClusterPeerClient(lab.host("member-1"), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(member.CloseIdleConnections)
	stranger, post := withoutCertificate(t), http.MethodPost
	body := func(policyID, operationID, state string) string {
		return fmt.Sprintf(`{"policy_id":%q,"operation_id":%q,"state":%q}`, policyID, operationID, state)
	}
	valid := body("pol-1", "op-1", backupTurnTake)
	requirePeerStatus(t, url+clusterBackupTurnPath, []peerCall{
		{"no certificate", stranger, post, valid, http.StatusUnauthorized},
		{"no certificate and another method", stranger, http.MethodGet, "", http.StatusUnauthorized},
		{"another method", member, http.MethodGet, "", http.StatusMethodNotAllowed},
		{"no JSON", member, post, "{", http.StatusBadRequest},
		{"no policy", member, post, body("", "op-1", backupTurnTake), http.StatusBadRequest},
		{"a long policy", member, post, body(strings.Repeat("p", 129), "op-1", backupTurnTake), http.StatusBadRequest},
		{"no operation", member, post, body("pol-1", "", backupTurnTake), http.StatusBadRequest},
		{"an operation that is a path", member, post, body("pol-1", "../op", backupTurnTake), http.StatusBadRequest},
		{"no state", member, post, body("pol-1", "op-1", ""), http.StatusBadRequest},
		{"an unknown state", member, post, body("pol-1", "op-1", "keep"), http.StatusBadRequest},
	})
	if held := turnsHeld(master, "pol-1"); held != 0 {
		t.Fatalf("refused calls hold %d turns", held)
	}
	requirePeerStatus(t, url+clusterBackupTurnPath, []peerCall{{"a whole request", member, post, valid, http.StatusOK}})
	if held := turnsHeld(master, "pol-1"); held != 1 {
		t.Fatalf("a granted call holds %d turns", held)
	}
	if err := os.WriteFile(clusterBackupPoliciesPath(master), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	requirePeerStatus(t, url+clusterBackupTurnPath, []peerCall{{"unreadable policies", member, post, valid, http.StatusServiceUnavailable}})
}

// Only the cluster master may have a member keep space, and only for an application's backup.
func TestBackupSpaceRouteRefusals(t *testing.T) {
	lab := promotionLab(t, 2)
	member, url := lab.host("member-1"), lab.origin["member-1"]
	client := func(host string) *http.Client {
		c, err := clusterTransferClient(lab.host(host), url, "member-1")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.CloseIdleConnections)
		return c
	}
	master, post := client("master-1"), http.MethodPost
	body := func(change func(*protocol.Command)) string {
		cmd := appBackupNow("space-1", testPeerAppID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true})
		change(&cmd)
		raw, err := json.Marshal(peerBackupSpaceRequest{Command: cmd})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	valid := body(func(*protocol.Command) {})
	path := url + clusterBackupPeerPath + "/space"
	requirePeerStatus(t, path, []peerCall{
		{"no certificate", withoutCertificate(t), post, valid, http.StatusUnauthorized},
		{"a member that is not the master", client("member-2"), post, valid, http.StatusUnauthorized},
		{"no JSON", master, post, "{", http.StatusBadRequest},
		{"another command", master, post, body(func(c *protocol.Command) { c.Kind = protocol.BackupKindBackupNow }), http.StatusBadRequest},
		{"no application", master, post, body(func(c *protocol.Command) { c.AppBackup = nil }), http.StatusBadRequest},
		{"an invalid application", master, post, body(func(c *protocol.Command) { c.AppBackup.AppID = "app" }), http.StatusBadRequest},
		{"an operation that is a path", master, post, body(func(c *protocol.Command) { c.OperationID = "../op" }), http.StatusBadRequest},
	})
	fence := filepath.Join(member.dir, "network/management-network.json")
	if err := os.MkdirAll(filepath.Dir(fence), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fence, []byte(`{"operation_id":"op","storage_guard":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	requirePeerStatus(t, path, []peerCall{{"fenced storage", master, post, valid, http.StatusConflict}})
	key := backupOperationKey{member.dir, "space-1"}
	if needs, _ := knownBackupSpace(key); needs != nil {
		t.Fatalf("refused calls hold %+v", needs)
	}
	if err := os.Remove(fence); err != nil {
		t.Fatal(err)
	}
	fakeSpace(t, 1<<40)
	requirePeerStatus(t, path, []peerCall{{"the master", master, post, valid, http.StatusOK}})
	if needs, waiting := knownBackupSpace(key); len(needs) != 1 || waiting {
		t.Fatalf("the master's call holds %+v", needs)
	}
}
