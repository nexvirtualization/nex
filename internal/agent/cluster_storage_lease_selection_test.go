// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestClusterStorageLeaseSelectionKeepsPreparationOnlyForUnchangedSelection(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	selected := &protocol.ClusterStorageLeaseConfig{
		Repositories: []protocol.ClusterStorageLeaseRepository{{
			RepositoryID: "repo-1", RepositoryGeneration: 3,
			RepositoryIdentity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{
				Server: "nfs.example.test", Export: "/exports/vms", FilesystemID: "0:42",
			}},
			Lockspace: protocol.ClusterStorageLeaseLockspaceName("cluster-1", "repo-1"),
		}},
		AuthorityRepositoryID: "repo-1", IOTimeoutSeconds: 10, HostDeadSeconds: 60, FenceTimeoutSeconds: 120,
	}
	if err := setClusterStorageLeaseSelection(s, membership, selected); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	state.Membership.StorageLease.PreparedGeneration = 42
	if err := saveClusterPeer(s, state); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if err := setClusterStorageLeaseSelection(s, membership, selected); err != nil {
			t.Fatal(err)
		}
		current, err := Membership(s)
		if err != nil || current.StorageLease.PreparedGeneration != 42 {
			t.Fatalf("unchanged selection lost preparation: %+v, %v", current.StorageLease, err)
		}
	}
	changed := *selected
	changed.FenceTimeoutSeconds++
	if err := setClusterStorageLeaseSelection(s, membership, &changed); err != nil {
		t.Fatal(err)
	}
	current, err := Membership(s)
	if err != nil || current.StorageLease.PreparedGeneration != 0 || current.StorageLease.FenceTimeoutSeconds != changed.FenceTimeoutSeconds {
		t.Fatalf("changed selection kept preparation or was not saved: %+v, %v", current.StorageLease, err)
	}
}

// Sanlock host generations count joins of one lockspace. Registering a second NFS repository
// whose ID sorts first moves the authority lockspace to a new one, where every member's
// generation restarts; the master must take the member's new generation, not refuse every
// later replica acknowledgement as a step backwards.
func TestClusterStorageLeaseAuthorityLockspaceChangeKeepsReplicaAcks(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	joins := map[string]uint64{
		protocol.ClusterStorageLeaseLockspaceName("cluster-1", "repo-1"): 5,
		protocol.ClusterStorageLeaseLockspaceName("cluster-1", "repo-0"): 1,
	}
	ensureClusterLeaseLockspace = func(_ context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
		return config.LocalHostID, "HOST_LIVE", joins[config.Lockspace], nil
	}
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if got := memberRow(t, l.master, "member-1").SanlockHostGeneration; got != 5 {
		t.Fatalf("member generation in the first authority lockspace = %d, want 5", got)
	}

	addLabSharedStorage(t, l, "repo-0")
	if err := reconcileClusterStorageLeaseSelection(l.master); err != nil {
		t.Fatal(err)
	}
	if lease := storageLease(t, l.master); lease == nil || lease.AuthorityRepositoryID != "repo-0" || lease.PreparedGeneration != 0 {
		t.Fatalf("test did not move the authority lockspace: %+v", lease)
	}

	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err != nil {
		t.Fatalf("replica push after the authority lockspace moved: %v", err)
	}
	if lease := storageLease(t, l.master); lease == nil || lease.PreparedGeneration == 0 {
		t.Fatalf("the new storage-lease selection was never prepared: %+v", lease)
	}
	if got := memberRow(t, l.master, "member-1").SanlockHostGeneration; got != 1 {
		t.Fatalf("member generation in the new authority lockspace = %d, want 1", got)
	}

	// A report the member read under the old selection before it took the new one can still
	// land now. Recorded, it would refuse every later acknowledgement from the new lockspace.
	member := l.host("member-1")
	prepared := storageLease(t, l.master).PreparedGeneration
	if code, body := advertiseAs(t, l.transferLab, member, map[string]any{"sanlock_host_generation": 5, "prepared_generation": prepared - 1}); code != http.StatusConflict {
		t.Fatalf("a generation read under the old selection was accepted: %d %s", code, body)
	}
	if code, body := advertiseAs(t, l.transferLab, member, map[string]any{"sanlock_host_generation": 2, "prepared_generation": prepared}); code != http.StatusNoContent {
		t.Fatalf("a generation read under the prepared selection was refused: %d %s", code, body)
	}
	if got := memberRow(t, l.master, "member-1").SanlockHostGeneration; got != 2 {
		t.Fatalf("member generation after its report = %d, want 2", got)
	}

	// While the selection is prepared, a generation in its lockspace only moves forward: a
	// lower one is refused by the report, by the acknowledgement and by the push's progress check.
	if code, body := advertiseAs(t, l.transferLab, member, map[string]any{"sanlock_host_generation": 1, "prepared_generation": prepared}); code != http.StatusConflict {
		t.Fatalf("a lower generation was accepted from the report: %d %s", code, body)
	}
	if err := recordClusterSanlockHostGeneration(l.master, "member-1", 1); err == nil {
		t.Fatal("a lower generation was accepted from an acknowledgement")
	}
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err == nil || !strings.Contains(err.Error(), "invalid sanlock host generation") {
		t.Fatalf("a lower generation was accepted from a pushed replica's acknowledgement: %v", err)
	}
	if got := memberRow(t, l.master, "member-1").SanlockHostGeneration; got != 2 {
		t.Fatalf("member generation after lower reports = %d, want 2", got)
	}
	replica, digest, err := buildClusterAuthorityReplica(l.master)
	if err != nil {
		t.Fatal(err)
	}
	withMemberGeneration := func(generation uint64) protocol.ClusterAuthorityReplica {
		current := replica
		current.Membership.Members = slices.Clone(replica.Membership.Members)
		lease := *replica.Membership.StorageLease
		current.Membership.StorageLease = &lease
		for i := range current.Membership.Members {
			if current.Membership.Members[i].HostID == "member-1" {
				current.Membership.Members[i].SanlockHostGeneration = generation
			}
		}
		return current
	}
	if !clusterReplicaPushLeaseProgress(replica, withMemberGeneration(3), digest) {
		t.Fatal("a forward generation was not accepted as push progress")
	}
	if clusterReplicaPushLeaseProgress(replica, withMemberGeneration(1), digest) {
		t.Fatal("a lower generation was accepted as push progress while the selection is prepared")
	}
}

func storageLease(t *testing.T, s *Store) *protocol.ClusterStorageLeaseConfig {
	t.Helper()
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	return membership.StorageLease
}

// addLabSharedStorage registers one more shared NFS repository on every lab host, which every
// other host reports it can use, so the lease selection takes it.
func addLabSharedStorage(t *testing.T, l *migrateLab, id string) {
	t.Helper()
	storage := labSharedStorage(t)
	storage.ID, storage.Name = id, id
	storage.Identity.NFS.FilesystemID = "nfs-fs-" + id
	storage.Access = protocol.StorageAccess{Status: "ready", Readable: true, Writable: true}
	for _, host := range l.hosts {
		local := storage
		local.HostID = host.State.HostID
		writeAppliedClusterStorage(t, host, local)
		clusterStorageMu.Lock()
		accesses := clusterStorageAccess(host)
		accesses[storage.ID] = map[string]protocol.ClusterStorageAccess{}
		for _, observer := range l.hosts {
			if observer != host {
				accesses[storage.ID][observer.State.HostID] = protocol.ClusterStorageAccess{
					RepositoryID: storage.ID, HostID: observer.State.HostID, Generation: storage.Generation,
					Identity: storage.Identity.String(), Readable: true, Writable: true, QEMUWritable: true, Locking: true,
				}
			}
		}
		clusterStorageMu.Unlock()
	}
}

// recordAuthorityLease records the master's authority lease holds and releases, by repository.
func recordAuthorityLease(t *testing.T) *[]string {
	t.Helper()
	events := &[]string{}
	previousHold, previousSet := holdClusterStorageAuthorityLease, setSanlockAuthorityLease
	t.Cleanup(func() { holdClusterStorageAuthorityLease, setSanlockAuthorityLease = previousHold, previousSet })
	holdClusterStorageAuthorityLease = func(_ context.Context, s *Store) error {
		if lease := storageLease(t, s); lease != nil {
			*events = append(*events, "hold "+lease.AuthorityRepositoryID)
		}
		return nil
	}
	setSanlockAuthorityLease = func(_ context.Context, resource vmhost.SanlockResource, hold bool) (vmhost.SanlockAuthorityStatus, error) {
		if hold {
			t.Fatal("only the hold seam takes the authority lease in this lab")
		}
		for _, id := range []string{"repo-0", "repo-1", "repo-2"} {
			if resource.Lockspace == protocol.ClusterStorageLeaseLockspaceName("cluster-1", id) {
				*events = append(*events, "release "+id)
			}
		}
		return vmhost.SanlockAuthorityStatus{State: vmhost.SanlockAuthorityReleased}, nil
	}
	return events
}

func labStorageDetach(id string) protocol.Command {
	return protocol.Command{OperationID: "detach-" + id, Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{
		Action: "detach", RepositoryID: id, ClusterID: "cluster-1", HostID: "master-1", ExpectedGeneration: 1}}
}

// labPreparedLease pushes until the lab's lease selection is prepared and returns it.
func labPreparedLease(t *testing.T, l *migrateLab) *protocol.ClusterStorageLeaseConfig {
	t.Helper()
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	lease := storageLease(t, l.master)
	if lease == nil || lease.PreparedGeneration == 0 {
		t.Fatalf("lab lease selection was not prepared: %+v", lease)
	}
	return lease
}

// A detach of an NFS repository a VM uses is refused with that reason before the lease selection
// is touched, so the VM keeps its disk lease.
func TestClusterStorageDetachOfAUsedRepositoryKeepsTheLease(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	addLabSharedStorage(t, l, "repo-2")
	before := labPreparedLease(t, l)
	if !clusterVMDiskLockCovered(l.master, labSpec(labVMA, "master-1")) {
		t.Fatal("lab VM is not covered by its disk lease")
	}
	want := "storage cannot detach while used by VM " + labSpec(labVMA, "master-1").Name + " (" + labVMA + ")"
	if _, err := BeginClusterStorageMutation(context.Background(), l.master, labStorageDetach("repo-1")); err == nil || err.Error() != want {
		t.Fatalf("detach of the VM's repository = %v, want %q", err, want)
	}
	if clusterStorageIsLeaving(l.master, "repo-1") {
		t.Fatal("a refused detach left the repository marked leaving")
	}
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if after := storageLease(t, l.master); !reflect.DeepEqual(after, before) {
		t.Fatalf("a refused detach changed the lease selection:\n%+v\n%+v", before, after)
	}
	if !clusterVMDiskLockCovered(l.master, labSpec(labVMA, "master-1")) {
		t.Fatal("a refused detach dropped the VM's disk lease cover")
	}
}

// Detaching the repository that holds the master's storage lease completes in one request: the
// lease moves to the next selected repository, is held there, and only then is the old one released.
func TestClusterStorageDetachMovesTheAuthorityLeaseFirst(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	checkStorageWithoutRun(t, l.hosts...)
	addLabSharedStorage(t, l, "repo-0")
	events := recordAuthorityLease(t)
	if lease := labPreparedLease(t, l); lease.AuthorityRepositoryID != "repo-0" {
		t.Fatalf("lab did not prepare repo-0 as the authority: %+v", lease)
	}
	*events = nil
	finish, err := BeginClusterStorageMutation(context.Background(), l.master, labStorageDetach("repo-0"))
	if err != nil {
		t.Fatalf("detach of the authority repository: %v", err)
	}
	lease := storageLease(t, l.master)
	if lease == nil || lease.AuthorityRepositoryID != "repo-1" || len(lease.Repositories) != 1 || lease.PreparedGeneration == 0 {
		t.Fatalf("the detach did not move the prepared authority off repo-0: %+v", lease)
	}
	if !slices.Equal(*events, []string{"hold repo-1", "release repo-0"}) {
		t.Fatalf("authority lease changes = %v, want repo-1 held before repo-0 is released", *events)
	}
	if !clusterStorageIsLeaving(l.master, "repo-0") {
		t.Fatal("the repository returned to the selection while its detach runs")
	}
	finish(true, true)
	if clusterStorageIsLeaving(l.master, "repo-0") {
		t.Fatal("the leaving mark outlived the detach")
	}
}

// Right after a rollout every host has rejoined its lockspaces, so each sanlock host generation
// moved on, and the restarted master has not yet heard every member's access to every repository.
// An unused NFS repository still detaches in one request, and its authority lease moves with it.
// The awaited member kept the recorded selection, the repository with it, so the detach failed
// with "not every host has taken the new disk-lease selection yet" while every host was answering
// and current.
func TestClusterStorageDetachRightAfterARolloutTakesOneRequest(t *testing.T) {
	for _, tc := range []struct{ target, authority string }{{"repo-0", "repo-1"}, {"repo-2", "repo-0"}} {
		t.Run(tc.target, func(t *testing.T) {
			l := newMigrateLabOf(t, 2, "master-1", "stopped")
			checkStorageWithoutRun(t, l.hosts...)
			addLabSharedStorage(t, l, "repo-0")
			addLabSharedStorage(t, l, "repo-2")
			// A host's generation in a lockspace counts its joins there.
			var mu sync.Mutex
			joined, generations := map[string]bool{}, map[string]uint64{}
			ensureClusterLeaseLockspace = func(_ context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
				mu.Lock()
				defer mu.Unlock()
				key := fmt.Sprintf("%s/%d", config.Lockspace, config.LocalHostID)
				if !joined[key] {
					joined[key] = true
					generations[key]++
				}
				return config.LocalHostID, "HOST_LIVE", generations[key], nil
			}
			events := recordAuthorityLease(t)
			before := labPreparedLease(t, l)
			mu.Lock()
			clear(joined)
			mu.Unlock()
			clusterStorageMu.Lock()
			delete(clusterStorageAccess(l.master)["repo-1"], "member-2")
			clusterStorageMu.Unlock()
			*events = nil

			finish, err := BeginClusterStorageMutation(context.Background(), l.master, labStorageDetach(tc.target))
			if err != nil {
				t.Fatalf("detach of unused %s right after a rollout: %v", tc.target, err)
			}
			defer finish(true, true)
			lease := storageLease(t, l.master)
			if lease == nil || lease.PreparedGeneration == 0 || lease.AuthorityRepositoryID != tc.authority ||
				len(lease.Repositories) != len(before.Repositories)-1 || slices.ContainsFunc(lease.Repositories, func(r protocol.ClusterStorageLeaseRepository) bool { return r.RepositoryID == tc.target }) {
				t.Fatalf("the detach did not leave a prepared selection without %s: %+v", tc.target, lease)
			}
			if tc.target == before.AuthorityRepositoryID && (len(*events) == 0 || (*events)[0] != "hold "+tc.authority || !slices.Contains(*events, "release "+tc.target)) {
				t.Fatalf("authority lease changes = %v, want %s held before %s is released", *events, tc.authority, tc.target)
			}
		})
	}
}

// Detaching the only leased repository drops the lease selection, and the master releases its
// lease there once no lease is selected.
func TestClusterStorageDetachOfTheOnlyLeasedRepositoryDropsTheLease(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	checkStorageWithoutRun(t, l.hosts...)
	if err := saveClusterVMs(l.master, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	events := recordAuthorityLease(t)
	labPreparedLease(t, l)
	*events = nil
	finish, err := BeginClusterStorageMutation(context.Background(), l.master, labStorageDetach("repo-1"))
	if err != nil {
		t.Fatalf("detach of the only leased repository: %v", err)
	}
	defer finish(true, true)
	if lease := storageLease(t, l.master); lease != nil {
		t.Fatalf("the only leased repository is still selected: %+v", lease)
	}
	if !slices.Equal(*events, []string{"release repo-1"}) {
		t.Fatalf("authority lease changes = %v, want the lease on repo-1 released", *events)
	}
}

// A member that did not answer the last push could not acknowledge a changed selection, which
// would stay unprepared and take every NFS VM's lease cover with it. The detach is refused before
// the selection changes, its fence cleared, so it can simply be asked again.
func TestClusterStorageDetachRefusesWhileAMemberIsNotAnswering(t *testing.T) {
	l := newMigrateLab(t, "master-1", "running")
	checkStorageWithoutRun(t, l.hosts...)
	addLabSharedStorage(t, l, "repo-0")
	before := labPreparedLease(t, l)
	l.powerOff("member-1")
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err == nil {
		t.Fatal("a push reached a powered-off member")
	}
	_, err := BeginClusterStorageMutation(context.Background(), l.master, labStorageDetach("repo-0"))
	if want := "Host " + memberRow(t, l.master, "member-1").Hostname + " is not answering"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("detach while a member is not answering = %v, want a plain retryable refusal", err)
	}
	if after := storageLease(t, l.master); !reflect.DeepEqual(after, before) {
		t.Fatalf("a refused detach changed the prepared lease selection:\n%+v\n%+v", before, after)
	}
	if !clusterVMDiskLockCovered(l.master, labSpec(labVMA, "master-1")) {
		t.Fatal("a refused detach dropped the VM's disk lease cover")
	}
	if clusterStorageIsLeaving(l.master, "repo-0") {
		t.Fatal("a refused detach left the repository marked leaving")
	}
	if state, err := loadClusterStorage(l.master); err != nil || state.Mutations["repo-0"] != "" {
		t.Fatalf("a refused detach kept its fence: %+v, %v", state.Mutations, err)
	}
	l.powerOn("member-1")
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	finish, err := BeginClusterStorageMutation(context.Background(), l.master, labStorageDetach("repo-0"))
	if err != nil {
		t.Fatalf("detach once every member answers again: %v", err)
	}
	finish(true, true)
}

// A replay of a detach whose earlier outcome was uncertain keeps the fence that attempt left, even
// when the replay itself is refused: the repository may be half unmounted.
func TestClusterStorageDetachReplayRefusalKeepsTheEarlierFence(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	addLabSharedStorage(t, l, "repo-0")
	labPreparedLease(t, l)
	detach := labStorageDetach("repo-0")
	clusterStorageMu.Lock()
	state, err := loadClusterStorage(l.master)
	if err == nil {
		state.Mutations["repo-0"] = detach.OperationID
		err = saveClusterStorage(l.master, state)
	}
	clusterStorageMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	l.powerOff("member-1")
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err == nil {
		t.Fatal("a push reached a powered-off member")
	}
	if _, err := BeginClusterStorageMutation(context.Background(), l.master, detach); err == nil {
		t.Fatal("the replayed detach was admitted while a member is not answering")
	}
	if state, err := loadClusterStorage(l.master); err != nil || state.Mutations["repo-0"] != detach.OperationID {
		t.Fatalf("a refused replay cleared the earlier attempt's fence: %+v, %v", state.Mutations, err)
	}
}

// When registering a repository that sorts first moves the authority, the master releases its
// lease on the former authority repository once, so that repository can later detach.
func TestClusterStorageAuthorityMoveReleasesTheFormerLease(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	events := recordAuthorityLease(t)
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	*events = nil
	addLabSharedStorage(t, l, "repo-0")
	for range 2 {
		if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if lease := storageLease(t, l.master); lease == nil || lease.AuthorityRepositoryID != "repo-0" || lease.PreparedGeneration == 0 {
		t.Fatalf("lab did not move the authority to repo-0: %+v", lease)
	}
	if !slices.Equal(*events, []string{"hold repo-0", "release repo-1", "hold repo-0"}) {
		t.Fatalf("authority lease changes = %v, want repo-1 released once, after repo-0 is held", *events)
	}
}

// wdmd opens the watchdog only once sanlock has joined a lockspace, so a host that
// has joined none yet cannot show wdmd holding it. Lease selection and the first preparation
// happen before any lockspace exists; requiring the held device there meant no lease was ever
// selected.
func TestClusterStorageLeaseResetNeedsOnlyRunningDaemonsBeforeAnyLockspace(t *testing.T) {
	previousRunning, previousReady := checkSanlockWatchdogRunning, checkSanlockWatchdogReady
	t.Cleanup(func() { checkSanlockWatchdogRunning, checkSanlockWatchdogReady = previousRunning, previousReady })
	checkSanlockWatchdogRunning = func(context.Context, protocol.ClusterHostWatchdog) (int, error) { return 42, nil }
	checkSanlockWatchdogReady = func(context.Context, protocol.ClusterHostWatchdog) (vmhost.SanlockWatchdogStatus, error) {
		return vmhost.SanlockWatchdogStatus{}, errors.New("wdmd does not hold the recorded watchdog device")
	}
	member := protocol.ClusterMember{HostID: "host-a", Status: "ready", Watchdog: &protocol.ClusterHostWatchdog{
		Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", TimeoutSeconds: 60}}
	if err := requireClusterStorageLeaseReset(context.Background(), member); err != nil {
		t.Fatalf("a host with wdmd and sanlock running but no lockspace yet was refused: %v", err)
	}
	checkSanlockWatchdogRunning = func(context.Context, protocol.ClusterHostWatchdog) (int, error) {
		return 0, errors.New("wdmd is not active with a verifiable process")
	}
	if err := requireClusterStorageLeaseReset(context.Background(), member); err == nil {
		t.Fatal("a host whose wdmd is not running was accepted")
	}
}

// The lease runtime follows cluster state only. A watchdog is not part of it: wdmd, which the
// runtime starts, is what gives a host without a hardware watchdog its softdog.
func TestClusterLeaseRuntimeWanted(t *testing.T) {
	nfs := protocol.StorageRegistration{ID: "repo-nfs", Kind: protocol.StorageKindNFS, Path: "/srv/nfs"}
	smb := protocol.StorageRegistration{ID: "repo-smb", Kind: protocol.StorageKindSMB, Path: "/srv/smb"}
	local := protocol.StorageRegistration{ID: "repo-local", Kind: protocol.StorageKindLocal, Path: "/srv/local"}
	gone := protocol.StorageRegistration{ID: "repo-gone", Tombstone: true}
	member := func(id, status string) protocol.ClusterMember {
		return protocol.ClusterMember{HostID: id, Status: status}
	}
	for name, row := range map[string]struct {
		members []protocol.ClusterMember
		storage []protocol.StorageRegistration
		want    bool
	}{
		"two ready hosts with NFS, no watchdog reported": {
			[]protocol.ClusterMember{member("self", "ready"), member("other", "ready")}, []protocol.StorageRegistration{local, nfs}, true},
		"three hosts, one draining": {
			[]protocol.ClusterMember{member("self", "ready"), member("other", "ready"), member("third", "leaving")}, []protocol.StorageRegistration{nfs}, true},
		"single ready host": {
			[]protocol.ClusterMember{member("self", "ready"), member("other", "leaving")}, []protocol.StorageRegistration{nfs}, false},
		"this host not ready": {
			[]protocol.ClusterMember{member("self", "joining"), member("other", "ready"), member("third", "ready")}, []protocol.StorageRegistration{nfs}, false},
		"this host not a member": {
			[]protocol.ClusterMember{member("other", "ready"), member("third", "ready")}, []protocol.StorageRegistration{nfs}, false},
		"no NFS repository": {
			[]protocol.ClusterMember{member("self", "ready"), member("other", "ready")}, []protocol.StorageRegistration{local, smb, gone}, false},
		"no storage at all": {
			[]protocol.ClusterMember{member("self", "ready"), member("other", "ready")}, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			got := clusterLeaseRuntimeWanted(protocol.ClusterMembership{Members: row.members}, "self", row.storage)
			if got != row.want {
				t.Fatalf("clusterLeaseRuntimeWanted = %v, want %v", got, row.want)
			}
		})
	}
}

// Every ready host with an applied shared volume group runs lvmlockd with its own cluster sanlock
// host ID and starts that group's lockspace, so a restarted master or member rejoins on its own.
// A single-host cluster needs it too; NFS leases still wait for two hosts.
func TestReconcileClusterLeaseRuntimeStartsSharedLVMLockspaces(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	shared := protocol.StorageRegistration{ID: "repo-lvm", ClusterID: "cluster-1", HostID: "master-1", Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1,
		Path: "/dev/nex_0123456789abcdef0123456789abcdef",
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.test:shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: "nex_0123456789abcdef0123456789abcdef"}},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-10.test:shared", LUN: 1, WWID: "3600508b400105e210000900000490000", VolumeGroupUUID: "Xy3abc-1234"}}}
	nfs := protocol.StorageRegistration{ID: "repo-nfs", ClusterID: "cluster-1", HostID: "master-1", Name: "NAS", Kind: protocol.StorageKindNFS, Generation: 1, Path: t.TempDir(),
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}}
	writeAppliedClusterStorage(t, s, nfs)

	var sanlock int
	var hostIDs []uint64
	var started []string
	startErr := error(nil)
	setAgentSeam(t, &clusterLayerMerged, func() bool { return true })
	setAgentSeam(t, &ensureSanlockRuntime, func(context.Context) error { sanlock++; return nil })
	setAgentSeam(t, &ensureSharedLVMRuntime, func(_ context.Context, id uint64) error { hostIDs = append(hostIDs, id); return nil })
	setAgentSeam(t, &startSharedLVMLockspace, func(_ context.Context, vg string) error { started = append(started, vg); return startErr })

	if err := ReconcileClusterLeaseRuntime(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if sanlock != 0 || len(hostIDs) != 0 || len(started) != 0 {
		t.Fatalf("single-host NFS cluster started a lock runtime: sanlock=%d lvm=%v lockspaces=%v", sanlock, hostIDs, started)
	}

	writeAppliedClusterStorage(t, s, shared)
	if err := ReconcileClusterLeaseRuntime(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(hostIDs, []uint64{1}) || !slices.Equal(started, []string{shared.Source.ISCSI.VolumeGroup}) || sanlock != 0 {
		t.Fatalf("shared LVM runtime: sanlock=%d lvm=%v lockspaces=%v", sanlock, hostIDs, started)
	}

	startErr = errors.New("lockspace is starting")
	if err := ReconcileClusterLeaseRuntime(context.Background(), s); err == nil {
		t.Fatal("a lockspace that did not start was not reported")
	}
}

// Each member joins a new storage-lease lockspace before it acknowledges the replica,
// which sanlock takes about 20 seconds for. The master pushed one member after another, so
// preparing a new NFS repository took that long once per member.
func TestReplicaPushReachesMembersAtOnce(t *testing.T) {
	l := newMigrateLabOf(t, 3, "master-1", "stopped")
	var mu sync.Mutex
	inFlight, most := 0, 0
	ensureClusterLeaseLockspace = func(_ context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
		if !config.IsMaster {
			mu.Lock()
			inFlight++
			most = max(most, inFlight)
			mu.Unlock()
			time.Sleep(200 * time.Millisecond)
			mu.Lock()
			inFlight--
			mu.Unlock()
		}
		return config.LocalHostID, "HOST_LIVE", 1, nil
	}
	if err := PushClusterAuthorityReplicas(context.Background(), l.master, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if most != 3 {
		t.Fatalf("members joining the lease lockspace at once = %d, want 3", most)
	}
}

// Exclude only the inaccessible NFS repository so VMs on other repositories keep lease protection.
func TestARepositoryAMemberCannotUseLeavesOnlyItselfOutOfTheLease(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	addLabSharedStorage(t, l, "repo-2")
	clusterStorageMu.Lock()
	broken := clusterStorageAccess(l.master)["repo-2"]["member-1"]
	broken.Writable, broken.Error = false, "repository is read-only"
	clusterStorageAccess(l.master)["repo-2"]["member-1"] = broken
	clusterStorageMu.Unlock()
	if err := reconcileClusterStorageLeaseSelection(l.master); err != nil {
		t.Fatal(err)
	}
	lease := storageLease(t, l.master)
	if lease == nil || len(lease.Repositories) != 1 || lease.Repositories[0].RepositoryID != "repo-1" {
		t.Fatalf("storage lease with repo-2 unusable on member-1 = %+v, want repo-1 only", lease)
	}
}

// With no NFS repository every host can use, no lease is selected; a VM on such a repository was
// then started without a lease in a cluster that runs leases. It is refused instead.
func TestVMOnNFSStorageAHostCannotUseIsRefusedWithoutALease(t *testing.T) {
	l := newMigrateLab(t, "master-1", "stopped")
	clusterStorageMu.Lock()
	broken := clusterStorageAccess(l.master)["repo-1"]["member-1"]
	broken.Writable, broken.Error = false, "repository is read-only"
	clusterStorageAccess(l.master)["repo-1"]["member-1"] = broken
	clusterStorageMu.Unlock()
	if err := reconcileClusterStorageLeaseSelection(l.master); err != nil {
		t.Fatal(err)
	}
	if lease := storageLease(t, l.master); lease != nil {
		t.Fatalf("storage lease with repo-1 unusable on member-1 = %+v, want none", lease)
	}
	vm := *clusterVMTestSpec("33333333-3333-4333-8333-333333333336", l.master.State.HostID)
	_, err := clusterVMStorageLeaseContext(context.Background(), l.master, vm, []protocol.StorageRegistration{labSharedStorage(t)}, false)
	if err == nil || err.Error() != "Storage shared takes VMs once every host can use it; try again shortly, or check its access on each host" {
		t.Fatalf("a VM on NFS storage no lease covers = %v, want refused", err)
	}
}

// While a ready member has not reported since this Core started, the recorded selection is kept;
// a repository another ready member reports it cannot use still leaves it.
func TestAKeptSelectionDropsARepositoryAMemberCannotUse(t *testing.T) {
	l := newMigrateLabOf(t, 2, "master-1", "stopped")
	addLabSharedStorage(t, l, "repo-2")
	if err := reconcileClusterStorageLeaseSelection(l.master); err != nil {
		t.Fatal(err)
	}
	if lease := storageLease(t, l.master); lease == nil || len(lease.Repositories) != 2 {
		t.Fatalf("selection with both repositories usable = %+v", lease)
	}
	clusterStorageMu.Lock()
	delete(clusterStorageAccess(l.master)["repo-1"], "member-2")
	broken := clusterStorageAccess(l.master)["repo-2"]["member-1"]
	broken.Writable, broken.Error = false, "repository is read-only"
	clusterStorageAccess(l.master)["repo-2"]["member-1"] = broken
	clusterStorageMu.Unlock()
	if err := reconcileClusterStorageLeaseSelection(l.master); err != nil {
		t.Fatal(err)
	}
	if lease := storageLease(t, l.master); lease == nil || len(lease.Repositories) != 1 || lease.Repositories[0].RepositoryID != "repo-1" {
		t.Fatalf("kept selection with repo-2 unusable on member-1 = %+v, want repo-1 only", lease)
	}
}
