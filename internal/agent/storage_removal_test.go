// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// idleStorageRemovalHosts lets a storage removal on these stores check their own work without
// Run, and answers for every other host that it has none.
func idleStorageRemovalHosts(t *testing.T, stores ...*Store) {
	t.Helper()
	checkStorageWithoutRun(t, stores...)
	stubAskStorageRemoval(t, func(context.Context, *Store, protocol.ClusterMember, storageRemovalCheck) ([]string, error) {
		return nil, nil
	})
}

// checkStorageWithoutRun lets these stores answer a storage removal check without Run.
func checkStorageWithoutRun(t *testing.T, stores ...*Store) {
	t.Helper()
	for _, s := range stores {
		t.Cleanup(AllowDirectPeerCommandsForTests(s.dir))
	}
}

func stubAskStorageRemoval(t *testing.T, ask func(context.Context, *Store, protocol.ClusterMember, storageRemovalCheck) ([]string, error)) {
	t.Helper()
	previous := askStorageRemoval
	t.Cleanup(func() { askStorageRemoval = previous })
	askStorageRemoval = ask
}

// storageRemovalLab is a master and members over real peer listeners that answer storage
// removal checks without Run.
func storageRemovalLab(t *testing.T, members int) *transferLab {
	t.Helper()
	lab := newTransferLab(t, members)
	checkStorageWithoutRun(t, lab.hosts...)
	return lab
}

func runningCommand(t *testing.T, s *Store, cmd protocol.Command) {
	t.Helper()
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "running", RequestedAt: time.Now()}
}

func restoreAsNewOnto(storage string) protocol.Command {
	return protocol.Command{OperationID: "restore-web", Kind: protocol.BackupKindRestoreNew, Restore: &protocol.RestoreAsNewRequest{
		RepositoryID: "backups-1", RecoveryPointID: "point-1", NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "web", StorageID: storage, HostID: "member-1",
	}}
}

// waitUnblocked waits for the master's lift of its blocks to reach a host.
func waitUnblocked(t *testing.T, s *Store) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); len(blockedStorageIDs(s)) != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s still blocks %v", s.State.HostID, blockedStorageIDs(s))
		}
	}
}

func removal(id, operation string) storageRemovalCheck {
	return storageRemovalCheck{ID: id, OperationID: operation}
}

func vmCreateOn(operation, storage string) protocol.Command {
	return protocol.Command{OperationID: operation, Kind: "vm-create", VM: &protocol.VMCreateSpec{
		ID: "33333333-3333-4333-8333-333333333333", Name: "db", Disks: []protocol.VMDisk{{StorageID: storage}},
	}}
}

// A member restoring a backup as a new VM writes onto its storage without asking the master, so
// the master asks it before removing that storage, and refuses while the restore runs.
func TestStorageRemovalIsRefusedWhileAMemberRestoresOntoIt(t *testing.T) {
	lab := storageRemovalLab(t, 2)
	master, member := lab.host("master-1"), lab.host("member-1")
	runningCommand(t, member, restoreAsNewOnto("repo-1"))

	_, err := checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-1"))
	want := "This cannot be removed yet: VM web is still being restored on " + memberRow(t, master, "member-1").Hostname + ". Try again when that is done."
	if err == nil || err.Error() != want {
		t.Fatalf("removal while a member restores onto the storage = %v, want %q", err, want)
	}
	for _, host := range lab.hosts {
		waitUnblocked(t, host)
	}
	release, err := checkStorageRemoval(context.Background(), master, removal("repo-2", "detach-2"))
	if err != nil {
		t.Fatalf("a restore onto repo-1 refused removing idle repo-2: %v", err)
	}
	release()
}

// The master's own unsettled work on the storage refuses the removal too, and a task that needs
// attention is named as such.
func TestStorageRemovalIsRefusedWhileTheMasterWritesOntoIt(t *testing.T) {
	lab := storageRemovalLab(t, 1)
	master := lab.host("master-1")
	runningCommand(t, master, vmCreateOn("create-db", "repo-1"))
	host := memberRow(t, master, "master-1").Hostname

	if _, err := checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-1")); err == nil || !strings.Contains(err.Error(), "VM db has an unfinished task on "+host) {
		t.Fatalf("removal while the master writes onto the storage = %v, want it refused", err)
	}
	entry := master.State.Journal["create-db"]
	entry.Status = "needs_attention"
	master.State.Journal["create-db"] = entry
	if _, err := checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-2")); err == nil || !strings.Contains(err.Error(), "a task on VM db needs attention on "+host) {
		t.Fatalf("removal with a task that needs attention = %v, want it named", err)
	}
}

// A host that does not answer may be writing there, so the removal is refused and names it, as is a
// host confirmed powered off, which would come back to storage gone. An ejected host is not asked.
func TestStorageRemovalIsRefusedWhileAHostIsNotAnswering(t *testing.T) {
	lab := storageRemovalLab(t, 2)
	master := lab.host("master-1")
	lab.drop("member-1", labPoweredOff)
	silent := memberRow(t, master, "member-1").Hostname

	_, err := checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-1"))
	if want := "This cannot be removed yet. Host " + silent + " is not answering. Start host " + silent + " or eject it, then try again."; err == nil || err.Error() != want {
		t.Fatalf("removal while a member is not answering = %v, want %q", err, want)
	}
	waitUnblocked(t, lab.host("member-2"))
	setMemberStatus(t, master, "member-1", "ejected")
	release, err := checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-2"))
	if err != nil {
		t.Fatalf("an ejected host that does not answer refused the removal: %v", err)
	}
	release()
	waitUnblocked(t, lab.host("member-2"))

	setMemberStatus(t, master, "member-1", "ready")
	if err := recordClusterHostsPoweredOff(master, []string{"member-1"}); err != nil {
		t.Fatal(err)
	}
	_, err = checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-3"))
	if want := "This cannot be removed yet. Host " + silent + " is powered off. Start it or eject it, then try again."; err == nil || err.Error() != want {
		t.Fatalf("removal while a member is confirmed powered off = %v, want %q", err, want)
	}
	if blocked := blockedStorageIDs(lab.host("member-2")); len(blocked) != 0 {
		t.Fatalf("a removal refused for a powered-off host left %v blocked", blocked)
	}
}

// A host that answers but cannot read its tasks is named, with what to do.
func TestStorageRemovalNamesAHostThatCannotCheckItsTasks(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	checkStorageWithoutRun(t, master) // member-1 has no Run, so it answers 503
	host := memberRow(t, master, "member-1").Hostname
	_, err := checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-1"))
	if want := "This cannot be removed yet. Host " + host + " could not check its tasks. Try again in a minute."; err == nil || err.Error() != want {
		t.Fatalf("removal while a member cannot read its tasks = %v, want %q", err, want)
	}
}

// Once a host has answered, it refuses new work on the storage until the master lifts the block or
// it lapses: no write starts between the check and the removal.
func TestStorageRemovalBlocksWorkStartedAfterTheHostAnswered(t *testing.T) {
	lab := storageRemovalLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	release, err := checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-1"))
	if err != nil {
		t.Fatalf("removal of idle storage: %v", err)
	}
	admit := func(cmd protocol.Command) JournalEntry {
		t.Helper()
		if err := applyResponseWithPeer(member, protocol.ReportResponse{Commands: []protocol.Command{cmd}}, true); err != nil {
			t.Fatal(err)
		}
		return member.State.Journal[cmd.OperationID]
	}
	if entry := admit(vmCreateOn("create-1", "repo-1")); entry.Status != "failed" || entry.Error != storageRemovalRefused {
		t.Fatalf("a create on storage being removed was admitted: %+v", entry)
	}
	if entry := admit(vmCreateOn("create-2", "repo-2")); entry.Status != "pending" {
		t.Fatalf("a create on other storage was refused: %+v", entry)
	}

	release()
	waitUnblocked(t, member)
	if entry := admit(vmCreateOn("create-3", "repo-1")); entry.Status != "pending" {
		t.Fatalf("a create after the block was lifted was refused: %+v", entry)
	}

	if _, err := checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-2")); err == nil || !strings.Contains(err.Error(), "VM db has an unfinished task") {
		t.Fatalf("removal with a pending create = %v, want it refused", err)
	}
	waitUnblocked(t, member)
	delete(member.State.Journal, "create-2")
	delete(member.State.Journal, "create-3")
	if _, err = checkStorageRemoval(context.Background(), master, removal("repo-1", "detach-3")); err != nil {
		t.Fatalf("removal once idle again: %v", err)
	}
	// A master lost mid-removal never lifts the block; it lapses.
	storageRemovalBlocks.Lock()
	for _, blocks := range storageRemovalBlocks.byKey {
		for operation, block := range blocks {
			block.until = time.Now().Add(-time.Second)
			blocks[operation] = block
		}
	}
	storageRemovalBlocks.Unlock()
	if entry := admit(vmCreateOn("create-4", "repo-1")); entry.Status != "pending" {
		t.Fatalf("a create after the block lapsed was refused: %+v", entry)
	}
}

// After a detach or source change, a member's block lifts as soon as its storage pass applies the
// master's change, not 10 minutes later; until then it holds.
func TestStorageBlockLiftsWhenTheStoragePassAppliesTheChange(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", Kind: protocol.StorageKindNFS, Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/share"}}}
	writeAppliedClusterStorage(t, member, storage)
	blockStorageRemoval(member, "repo-1", "update-1")
	blockStorageRemoval(member, "backups-1", "forget-1")
	t.Cleanup(func() { unblockStorageRemoval(member, "backups-1", "forget-1") })
	storage.Generation = 2
	writeAppliedClusterStorage(t, master, storage)
	previous := reconcileClusterStorage
	t.Cleanup(func() { reconcileClusterStorage = previous })
	applied := false
	reconcileClusterStorage = func(context.Context, *Store, string, string) error {
		if applied {
			writeAppliedClusterStorage(t, member, storage)
		}
		return nil
	}

	if err := reconcileClusterStorageFromMaster(context.Background(), member, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if blocked := blockedStorageIDs(member); len(blocked) != 2 {
		t.Fatalf("a pass that applied nothing new left %v blocked, want both", blocked)
	}
	applied = true
	if err := reconcileClusterStorageFromMaster(context.Background(), member, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if blocked := blockedStorageIDs(member); !slices.Equal(blocked, []string{"backups-1"}) {
		t.Fatalf("a pass that applied the change left %v blocked, want only the repository", blocked)
	}
	blockStorageRemoval(member, "repo-1", "detach-1")
	if err := os.Remove(filepath.Join(member.dir, vmhost.JournalDir, "storage-repo-1.json")); err != nil {
		t.Fatal(err)
	}
	liftChangedStorageBlocks(member)
	if blocked := blockedStorageIDs(member); !slices.Equal(blocked, []string{"backups-1"}) {
		t.Fatalf("a pass that applied the detach left %v blocked", blocked)
	}
}

// A task on local storage is never refused because its ISO is not found yet, though a removal
// check still counts it.
func TestUnfoundISODoesNotRefuseATaskOnOtherStorage(t *testing.T) {
	s := peerStore(t, "host-1", "cluster-1")
	writeAppliedClusterStorage(t, s, protocol.StorageRegistration{ID: "local-1", ClusterID: "cluster-1", HostID: "host-1", Name: "local", Path: t.TempDir(), Kind: protocol.StorageKindLocal, Generation: 1})
	writeAppliedClusterStorage(t, s, protocol.StorageRegistration{ID: "isos-1", ClusterID: "cluster-1", HostID: "host-1", Name: "isos", Path: t.TempDir(), Kind: protocol.StorageKindLocal, Generation: 1})
	blockStorageRemoval(s, "isos-1", "detach-1")
	t.Cleanup(func() { unblockStorageRemoval(s, "isos-1", "detach-1") })
	create := vmCreateOn("create-db", "local-1")
	create.VM.MediaID = protocol.MediaIDForFile("isos-1", "not-yet-scanned.iso")
	if reason := storageRemovalRefusal(context.Background(), s, create); reason != "" {
		t.Fatalf("a create on local storage with an unfound ISO was refused: %s", reason)
	}
	if !commandUsesStorage(context.Background(), s, create, []string{"isos-1"}, true) {
		t.Fatal("a removal check did not count a task with an unfound ISO")
	}
}

// Storage only one host has is checked on that host before it is detached.
func TestLocalStorageDetachIsRefusedWhileAWriteRuns(t *testing.T) {
	s := peerStore(t, "host-1", "cluster-1")
	checkStorageWithoutRun(t, s)
	writeAppliedClusterStorage(t, s, protocol.StorageRegistration{ID: "local-1", ClusterID: "cluster-1", HostID: "host-1", Name: "local", Path: t.TempDir(), Kind: protocol.StorageKindLocal, Generation: 1})
	runningCommand(t, s, vmCreateOn("create-db", "local-1"))
	detach := protocol.Command{OperationID: "detach-local", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "local-1", ClusterID: "cluster-1", HostID: "host-1", ExpectedGeneration: 1}}

	if _, err := BeginClusterStorageMutation(context.Background(), s, detach); err == nil || !strings.Contains(err.Error(), "This cannot be removed yet: VM db has an unfinished task") {
		t.Fatalf("local detach while a create writes there = %v, want it refused", err)
	}
	delete(s.State.Journal, "create-db")
	finish, err := BeginClusterStorageMutation(context.Background(), s, detach)
	if err != nil {
		t.Fatalf("local detach once idle: %v", err)
	}
	if blocked := blockedStorageIDs(s); len(blocked) != 1 {
		t.Fatalf("a local detach under way blocks %v, want local-1", blocked)
	}
	finish(true, false)
	if blocked := blockedStorageIDs(s); len(blocked) != 0 {
		t.Fatalf("a failed local detach left %v blocked", blocked)
	}
}

// A credential change waits only for unfinished tasks: a shut-off VM keeping its disk on the share
// does not stop it, though it stops a detach.
func TestCredentialChangeIsNotHeldByAVMOnTheStorage(t *testing.T) {
	lab := storageRemovalLab(t, 1)
	master := lab.host("master-1")
	idleStorageRemovalHosts(t)
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", Name: "share", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/share"}}, Generation: 1}
	writeAppliedClusterStorage(t, master, storage)
	vm := *clusterVMTestSpec(labVMA, "master-1")
	data, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: "create-guest", Kind: "vm-create", VM: &vm},
		"result":  protocol.Result{OperationID: "create-guest", Status: "succeeded"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, "create-guest.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	lifecycle := protocol.StorageLifecycleRequest{RepositoryID: storage.ID, ClusterID: storage.ClusterID, HostID: storage.HostID, ExpectedGeneration: 1}
	rotate := lifecycle
	rotate.Action, rotate.Registration, rotate.CredentialReceipt = "update", &storage, "receipt-2"
	finish, err := BeginClusterStorageMutation(context.Background(), master, protocol.Command{OperationID: "rotate-1", Kind: "storage-update", StorageLifecycle: &rotate})
	if err != nil {
		t.Fatalf("a credential change was refused for a VM on the storage: %v", err)
	}
	finish(true, true)
	if blocked := blockedStorageIDs(master); len(blocked) != 0 {
		t.Fatalf("a finished credential change left %v blocked", blocked)
	}
	// A source change that succeeded lifts only the master's own block: each member keeps its
	// block until its storage pass applies the new source.
	var lifts atomic.Int32
	stubAskStorageRemoval(t, func(_ context.Context, _ *Store, _ protocol.ClusterMember, check storageRemovalCheck) ([]string, error) {
		if check.Release {
			lifts.Add(1)
		}
		return nil, nil
	})
	moved := storage
	moved.Source = protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/moved"}}
	move := lifecycle
	move.Action, move.Registration = "update", &moved
	if finish, err = BeginClusterStorageMutation(context.Background(), master, protocol.Command{OperationID: "move-1", Kind: "storage-update", StorageLifecycle: &move}); err != nil {
		t.Fatalf("a source change of idle storage: %v", err)
	}
	finish(true, true)
	time.Sleep(100 * time.Millisecond)
	if blocked := blockedStorageIDs(master); len(blocked) != 0 || lifts.Load() != 0 {
		t.Fatalf("a finished source change left the master's %v blocked, or lifted members' blocks %d times", blocked, lifts.Load())
	}
	detach := lifecycle
	detach.Action = "detach"
	if _, err := BeginClusterStorageMutation(context.Background(), master, protocol.Command{OperationID: "detach-1", Kind: "storage-detach", StorageLifecycle: &detach}); err == nil || !strings.Contains(err.Error(), "still uses it for VM "+vm.Name) {
		t.Fatalf("detach under a VM's disk = %v, want it refused naming the VM", err)
	}
}

// A backup or restore is refused before its run is reserved, on every path: a scheduled run, a
// request to the host, and a command the Controller queued that reaches its run later.
func TestBackupAndRestoreAreRefusedOnStorageBeingRemoved(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	blockStorageRemoval(s, "repo-1", "forget-1")
	t.Cleanup(func() { unblockStorageRemoval(s, "repo-1", "forget-1") })
	run := protocol.BackupRun{
		OperationID: "capture-1", Kind: protocol.BackupKindBackupNow, RepositoryID: "repo-1", ClusterID: "cluster-1",
		VMID: "11111111-1111-4111-8111-111111111111", RecoveryPointID: "capture-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now(),
	}
	if _, err := ReserveClusterBackupRun(s, run); !errors.Is(err, ErrBackupConflict) || err.Error() != storageRemovalRefused {
		t.Fatalf("backup into a repository being removed = %v, want it refused", err)
	}

	restore := restoreAsNewOnto("repo-1")
	restore.Restore.HostID = "master-1"
	if response := acceptBackupRequestUnrecorded(context.Background(), s, BackupRequest{Command: &restore}); !errors.Is(response.Err, ErrBackupConflict) || response.Err.Error() != storageRemovalRefused {
		t.Fatalf("a restore request onto storage being removed = %v, want it refused", response.Err)
	}
	replace := protocol.Command{OperationID: "replace-web", Kind: protocol.BackupKindRestoreReplace, RestoreReplace: &protocol.RestoreReplaceRequest{
		RepositoryID: "backups-1", RecoveryPointID: "point-1", OriginalVMID: "22222222-2222-4222-8222-222222222222", StorageID: "repo-1", ConfirmReplace: true,
	}}
	if response := acceptBackupRequestUnrecorded(context.Background(), s, BackupRequest{Command: &replace}); !errors.Is(response.Err, ErrBackupConflict) || response.Err.Error() != storageRemovalRefused {
		t.Fatalf("a restore replace request onto storage being removed = %v, want it refused", response.Err)
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{restore}}); err != nil {
		t.Fatal(err)
	}
	err := ensureBackupRunReserved(s, restore)
	if !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("a queued restore onto storage being removed reserved its run: %v", err)
	}
	if result := unreservedBackupResult(s, restore, time.Now(), err); result.Status != "failed" || result.Error != storageRemovalRefused {
		t.Fatalf("a refused queued restore settles %+v, want failed", result)
	}
	for _, id := range []string{run.OperationID, restore.OperationID, replace.OperationID} {
		if _, err := loadClusterBackupRun(s, id); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a refused %s left a run record: %v", id, err)
		}
	}
}

// Forgetting a backup repository asks every host too: a member restoring from it refuses it.
func TestForgetIsRefusedWhileAMemberRestoresFromTheRepository(t *testing.T) {
	forgetDetachNothing(t)
	lab := storageRemovalLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: t.TempDir(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := master.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	restore := restoreAsNewOnto("local-1")
	restore.Restore.RepositoryID = "repo-1"
	runningCommand(t, member, restore)

	err := forgetClusterBackupRepository(context.Background(), master, protocol.ForgetRepositoryRequest{RepositoryID: "repo-1", Confirmation: "Primary"})
	if err == nil || !strings.Contains(err.Error(), "VM web is still being restored on "+memberRow(t, master, "member-1").Hostname) {
		t.Fatalf("forget while a member restores from the repository = %v, want it refused", err)
	}
	if _, err := GetClusterBackupRepository(master, "repo-1"); err != nil {
		t.Fatalf("a refused forget dropped the repository: %v", err)
	}
	waitUnblocked(t, member)
}

// An eject asks the host about its unfinished tasks on the cluster's shared storage, which it is
// about to lose.
func TestEjectIsRefusedWhileTheHostWritesSharedStorage(t *testing.T) {
	lab := storageRemovalLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	writeAppliedClusterStorage(t, master, protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", Name: "share", Kind: protocol.StorageKindNFS, Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/share"}}})
	runningCommand(t, member, restoreAsNewOnto("repo-1"))
	host := memberRow(t, master, "member-1").Hostname

	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	target := memberRow(t, master, "member-1")
	if err := clusterEjectRefusal(master, membership, target, "eject-1"); err == nil || err.Error() != "Host "+host+" cannot be ejected yet: VM web is still being restored on "+host+". Try again when that is done." {
		t.Fatalf("eject of a host writing shared storage = %v, want it refused", err)
	}
	waitUnblocked(t, member)
	delete(member.State.Journal, "restore-web")
	// An eject that a later step of the freeze refuses lifts the host's blocks.
	run := boundsRun(master, "capture-1", "master-1", "pending")
	run.AppID, run.VMID = "", "vm-on-master-1"
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if err := freezeClusterAuthority(master, &clusterTransferRecord{OperationID: "eject-1", Action: "eject", TargetHostID: "member-1"}); err == nil || !strings.Contains(err.Error(), "capture-1 (backup-scheduled) has not finished") {
		t.Fatalf("an eject with a backup running on the master = %v, want it refused", err)
	}
	waitUnblocked(t, member)
	// The check of an eject that goes ahead holds the host's blocks under the transfer's ID, and
	// cancelling the eject lifts them.
	if err := clusterEjectRefusal(master, membership, target, "eject-2"); err != nil {
		t.Fatalf("eject of an idle host: %v", err)
	}
	if blocked := blockedStorageIDs(member); len(blocked) != 1 {
		t.Fatalf("a host checked for an eject holds %v, want repo-1", blocked)
	}
	if err := saveClusterTransfer(master, &clusterTransferRecord{OperationID: "eject-2", Action: "eject", Role: "source", Stage: "freeze", Frozen: true, TargetHostID: "member-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := cancelClusterTransfer(context.Background(), master, "eject-2", "member-1", nil); err != nil {
		t.Fatal(err)
	}
	waitUnblocked(t, member)
}

// Only the cluster master may block a host's work on storage.
func TestStorageRemovalCheckIsTheMastersAlone(t *testing.T) {
	lab := storageRemovalLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	_, err := askStorageRemoval(context.Background(), member, memberRow(t, master, "master-1"), removal("repo-1", "detach-1"))
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("a member's storage removal check = %v, want it forbidden", err)
	}
	if blocked := blockedStorageIDs(master); len(blocked) != 0 {
		t.Fatalf("a member's check blocked %v on the master", blocked)
	}
}

// Hosts update one at a time, so a peer that knows a field this one does not is still answered.
func TestPeerStorageAndCloneStepsAcceptNewFields(t *testing.T) {
	lab := storageRemovalLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	row := memberRow(t, master, "member-1")
	client, err := clusterTransferClient(master, row.PeerOrigin, row.HostID)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	clone := protocol.SnapshotCloneRequest{NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "copy", StorageID: "repo-1", HostID: member.State.HostID}
	for path, body := range map[string]any{
		clusterStorageRemovalPath: removal("repo-1", "detach-1"),
		clusterClonePath:          cloneStep{Step: "abort", OperationID: "clone-1", Request: clone},
	} {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw[:len(raw)-1], `,"added_later":true}`...)
		response, err := client.Post(row.PeerOrigin+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Errorf("%s = %d %s", path, response.StatusCode, answer)
		}
	}
}

// A command uses storage only through a storage or repository ID field: the same text in a name or
// another field does not count.
func TestStorageUseIsReadFromStorageFields(t *testing.T) {
	s := peerStore(t, "host-1", "cluster-1")
	named := protocol.Command{OperationID: "create-nfs", Kind: "vm-create", VM: &protocol.VMCreateSpec{ID: "33333333-3333-4333-8333-333333333333", Name: "nfs"}}
	if commandUsesStorage(context.Background(), s, named, []string{"nfs"}, true) {
		t.Fatal("a VM named like a repository counted as using it")
	}
	if !commandUsesStorage(context.Background(), s, vmCreateOn("create-db", "nfs"), []string{"nfs"}, true) {
		t.Fatal("a disk on the storage did not count")
	}
	backup := protocol.Command{OperationID: "backup-1", Kind: protocol.BackupKindBackupNow, Backup: &protocol.BackupNowRequest{RepositoryID: "nfs"}}
	if !commandUsesStorage(context.Background(), s, backup, []string{"nfs"}, true) {
		t.Fatal("a backup into the repository did not count")
	}
	settings := appsSettings("Notes")
	settings.Storage = append(settings.Storage, protocol.AppStorage{Variable: "DATA", Target: "nfs"})
	install := protocol.Command{OperationID: "install-1", Kind: "app-install", Apps: &protocol.AppsCommand{ClusterID: "cluster-1", Settings: settings}}
	if !commandUsesStorage(context.Background(), s, install, []string{"nfs"}, true) || commandUsesStorage(context.Background(), s, install, []string{protocol.AppStorageHost}, true) {
		t.Fatal("an application install did not count only the share it maps")
	}
	recreate := protocol.Command{OperationID: "recreate-1", Kind: "app-restore-recreate", AppRestoreRecreate: &protocol.AppRestoreRecreateRequest{Storage: settings.Storage}}
	if !commandUsesStorage(context.Background(), s, recreate, []string{"nfs"}, true) {
		t.Fatal("an application restore as new did not count the share it maps")
	}
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	app := protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: *settings}
	setClusterApps(t, s, app)
	replace := protocol.Command{OperationID: "replace-1", Kind: "app-restore-replace", AppRestoreReplace: &protocol.AppRestoreReplaceRequest{AppID: app.ID, RepositoryID: "backups-1"}}
	if !commandUsesStorage(context.Background(), s, replace, []string{"nfs"}, true) {
		t.Fatal("an application restore did not count the share its application maps")
	}
}

func setClusterApps(t *testing.T, s *Store, apps ...protocol.Application) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership.Apps = &protocol.ClusterApps{Generation: 1, Applications: apps}
	if err = saveClusterPeer(s, state); err != nil {
		t.Fatal(err)
	}
}

// Shared storage an installed application maps is not detached under it, as with a VM's disks.
func TestStorageDetachIsRefusedWhileAnApplicationMapsIt(t *testing.T) {
	lab := storageRemovalLab(t, 1)
	master := lab.host("master-1")
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", Name: "share", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/share"}}, Generation: 1}
	writeAppliedClusterStorage(t, master, storage)
	settings := appsSettings("Notes")
	settings.Storage = append(settings.Storage, protocol.AppStorage{Variable: "DATA", Target: storage.ID})
	setClusterApps(t, master, protocol.Application{ID: "11111111-1111-4111-8111-111111111111", Settings: *settings})
	detach := protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: storage.ID, ClusterID: storage.ClusterID, HostID: storage.HostID, ExpectedGeneration: 1}
	if _, err := BeginClusterStorageMutation(context.Background(), master, protocol.Command{OperationID: "detach-1", Kind: "storage-detach", StorageLifecycle: &detach}); err == nil || err.Error() != "storage cannot detach while used by application Notes" {
		t.Fatalf("detach under an application's share = %v, want it refused naming the application", err)
	}
}
