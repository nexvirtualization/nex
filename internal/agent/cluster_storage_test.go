// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestClusterProbeUsesCrossProcessOFDLockFamily(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".nex-peer-lock")
	first, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	requireOFDLocks(t, clusterProbeOFDLockAt(first, syscall.F_WRLCK, 0))
	defer clusterProbeOFDLockAt(first, syscall.F_UNLCK, 0)
	if err := clusterProbeOFDLockAt(second, syscall.F_WRLCK, 0); err == nil {
		t.Fatal("second open description acquired an OFD lock held by the first")
	}
	if err := clusterProbeOFDLockAt(first, syscall.F_UNLCK, 0); err != nil {
		t.Fatal(err)
	}
	if err := clusterProbeOFDLockAt(second, syscall.F_WRLCK, 0); err != nil {
		t.Fatalf("OFD lock did not recover after release: %v", err)
	}
	_ = clusterProbeOFDLockAt(second, syscall.F_UNLCK, 0)
}

func TestClusterProbeOFDLockConflictsWithQEMUPOSIXLockFamily(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".nex-peer-lock")
	ofd, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer ofd.Close()
	posix, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer posix.Close()
	requireOFDLocks(t, clusterProbeOFDLockAt(ofd, syscall.F_WRLCK, 7))
	defer clusterProbeOFDLockAt(ofd, syscall.F_UNLCK, 7)
	// QEMU falls back to POSIX byte-range locks on platforms without OFD support.
	// Linux requires those locks to conflict with an existing OFD lock.
	if err := syscall.FcntlFlock(posix.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 7, Len: 1}); err == nil {
		t.Fatal("POSIX image-style lock bypassed held OFD probe lock")
	}
}

func TestClusterProbeDistinctChallengesDoNotConflict(t *testing.T) {
	path := t.TempDir()
	firstChallenge, secondChallenge := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	firstOffset, err := clusterProbeOffset(firstChallenge)
	if err != nil {
		t.Fatal(err)
	}
	secondOffset, err := clusterProbeOffset(secondChallenge)
	if err != nil {
		t.Fatal(err)
	}
	if firstOffset == secondOffset || firstOffset == 0 || secondOffset == 0 {
		t.Fatalf("challenge offsets = %d, %d", firstOffset, secondOffset)
	}
	first := clusterProbeLockKey("member-1", "repo-1", "1", firstChallenge, clusterProbeModeChallengeByte)
	second := clusterProbeLockKey("member-2", "repo-1", "1", secondChallenge, clusterProbeModeChallengeByte)
	defer releaseClusterProbeLock(first)
	defer releaseClusterProbeLock(second)
	requireOFDLocks(t, holdClusterProbeLock(first, path, firstOffset))
	if err := holdClusterProbeLock(second, path, secondOffset); err != nil {
		t.Fatalf("distinct peer challenges interfered through one probe byte: %v", err)
	}
	releaseClusterProbeLock(first)
	third, err := os.OpenFile(filepath.Join(path, ".nex-peer-lock"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if err = clusterProbeOFDLockAt(third, syscall.F_WRLCK, secondOffset); !clusterProbeExpectedExclusion(err) {
		t.Fatalf("release of first challenge released the second challenge: %v", err)
	}
	releaseClusterProbeLock(second)
	if err = clusterProbeOFDLockAt(third, syscall.F_WRLCK, secondOffset); err != nil {
		t.Fatalf("second challenge did not recover after its release: %v", err)
	}
	_ = clusterProbeOFDLockAt(third, syscall.F_UNLCK, secondOffset)
}

func TestClusterProbeConcurrentLeasesShareOneDescription(t *testing.T) {
	// On SMB, closing one open description released a different
	// description's held range. Local filesystems keep per-description locks, so
	// assert the invariant directly: leases share one description that stays open
	// until the last range is released, and a held range cannot be leased twice.
	path := t.TempDir()
	defer releaseClusterProbeLock("share-a")
	defer releaseClusterProbeLock("share-b")
	requireOFDLocks(t, holdClusterProbeLock("share-a", path, 11))
	if err := holdClusterProbeLock("share-b", path, 12); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(path, ".nex-peer-lock")
	clusterProbeLocks.Lock()
	shared, opened := clusterProbeLocks.shared[name], len(clusterProbeLocks.shared)
	clusterProbeLocks.Unlock()
	if shared == nil || opened != 1 || len(shared.offsets) != 2 {
		t.Fatalf("concurrent leases opened %d descriptions, want one holding both ranges", opened)
	}
	if err := holdClusterProbeLock("share-dup", path, 12); err == nil {
		releaseClusterProbeLock("share-dup")
		t.Fatal("second lease on an already held range was accepted")
	}
	releaseClusterProbeLock("share-a")
	if _, err := shared.file.Stat(); err != nil {
		t.Fatalf("release of one lease closed the shared description: %v", err)
	}
	other, err := os.OpenFile(name, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err = clusterProbeOFDLockAt(other, syscall.F_WRLCK, 12); !clusterProbeExpectedExclusion(err) {
		t.Fatalf("remaining lease lost its range: %v", err)
	}
	releaseClusterProbeLock("share-b")
	if _, err := shared.file.Stat(); err == nil {
		t.Fatal("description stayed open after its last lease was released")
	}
	if err = clusterProbeOFDLockAt(other, syscall.F_WRLCK, 12); err != nil {
		t.Fatalf("range did not recover after the last release: %v", err)
	}
}

func TestClusterProbeLeaseCapRefusesNewLeaseUntilRelease(t *testing.T) {
	path := t.TempDir()
	const limit = 64
	keys := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		key := fmt.Sprintf("cap-%d", i)
		if err := holdClusterProbeLock(key, path, int64(i+1)); err != nil {
			t.Fatalf("lease %d = %v", i, err)
		}
		keys = append(keys, key)
	}
	defer func() {
		for _, key := range keys {
			releaseClusterProbeLock(key)
		}
	}()
	if err := holdClusterProbeLock(keys[1], path, 2); err != nil {
		t.Fatalf("idempotent held lease was refused at capacity: %v", err)
	}
	if err := holdClusterProbeLock("cap-overflow", path, limit+1); err == nil {
		t.Fatal("unbounded new probe lease was accepted")
	}
	releaseClusterProbeLock(keys[0])
	if err := holdClusterProbeLock("cap-overflow", path, limit+1); err != nil {
		t.Fatalf("released lease capacity did not recover: %v", err)
	}
	keys = append(keys, "cap-overflow")
}

func TestClusterProbeModeAndConflictValidationFailClosed(t *testing.T) {
	challenge := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	mode, offset, err := clusterProbeModeOffset(challenge, clusterProbeModeChallengeByte)
	if err != nil || mode != clusterProbeModeChallengeByte || offset == 0 {
		t.Fatalf("challenge mode = %q, %d, %v", mode, offset, err)
	}
	for _, bad := range []struct{ challenge, mode string }{{challenge, ""}, {"", clusterProbeModeChallengeByte}, {"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", clusterProbeModeChallengeByte}, {challenge, "unknown"}} {
		if _, _, err := clusterProbeModeOffset(bad.challenge, bad.mode); err == nil {
			t.Fatalf("invalid probe input accepted: %#v", bad)
		}
	}
	if !clusterProbeExpectedExclusion(syscall.EAGAIN) || !clusterProbeExpectedExclusion(syscall.EACCES) {
		t.Fatal("expected lock-conflict errno was rejected")
	}
	for _, err := range []error{syscall.EINTR, syscall.EINVAL, syscall.ENOLCK} {
		if clusterProbeExpectedExclusion(err) {
			t.Fatalf("non-conflict errno accepted as peer exclusion: %v", err)
		}
	}
}

func writeAppliedClusterStorage(t *testing.T, s *Store, storage protocol.StorageRegistration) {
	t.Helper()
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	intent := storage
	if storage.StorageKind() != protocol.StorageKindLocal {
		intent.Path = ""
	}
	intent.Identity = protocol.StorageIdentity{}
	journal, err := json.Marshal(map[string]any{
		"command":         protocol.Command{OperationID: "storage-" + storage.ID, Kind: "storage-register", Storage: &intent},
		"result":          protocol.Result{OperationID: "storage-" + storage.ID, Status: "succeeded"},
		"applied_storage": storage,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "storage-"+storage.ID+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMemberReconcileReadsStorageWithoutUnrelatedVMObservation(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "shared", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "nfs-fs-1"}}, Generation: 1}
	memberStorage := storage
	memberStorage.HostID = member.State.HostID
	writeAppliedClusterStorage(t, member, memberStorage)
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	accessPosts := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			transfer := storage
			transfer.HostID = member.State.HostID
			_ = json.NewEncoder(w).Encode(clusterStorageTransfer{Storage: transfer})
		case http.MethodPost:
			accessPosts++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(member)
	if err == nil {
		peer.MasterURL = server.URL
		err = saveClusterPeer(member, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	unrelated := clusterVMTestSpec("12345678-1234-4234-8234-123456789012", member.State.HostID)
	command := protocol.Command{OperationID: "unrelated-vm", Kind: "vm-create", VM: unrelated}
	if err := vmhost.ValidateManagedCommand(command); err != nil {
		t.Fatalf("unrelated VM fixture is invalid: %v", err)
	}
	vmJournal, err := json.Marshal(map[string]any{
		"command": command,
		"result":  protocol.Result{OperationID: "unrelated-vm", Status: "succeeded"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(member.dir, vmhost.JournalDir, "unrelated-vm.json"), vmJournal, 0600); err != nil {
		t.Fatal(err)
	}
	if _, checks := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).AppliedStorage(); len(checks) != 1 || checks[0].Status != "healthy" {
		t.Fatalf("unrelated VM made the durable journal unreadable: %#v", checks)
	}
	marker := filepath.Join(t.TempDir(), "virsh-called")
	bin := t.TempDir()
	if err = os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\nprintf called > \"$NEX_TEST_VIRSH_MARKER\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEX_TEST_VIRSH_MARKER", marker)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	oldValidate, oldLock := validateClusterStorageAccess, probeClusterStorageLock
	t.Cleanup(func() { validateClusterStorageAccess, probeClusterStorageLock = oldValidate, oldLock })
	validateClusterStorageAccess = func(_ context.Context, got protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		return got, nil
	}
	probeClusterStorageLock = func(context.Context, *Store, string, protocol.StorageRegistration) error { return nil }
	masterURL, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	if err = ReconcileClusterStorage(context.Background(), member, masterURL, storage.ID); err != nil {
		t.Fatalf("storage reconciliation = %v", err)
	}
	if accessPosts != 1 {
		t.Fatalf("member access posts = %d, want 1", accessPosts)
	}
	if _, err = os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("storage-only reconciliation observed unrelated VM: %v", err)
	}
}

func TestCrossCoreLockProbeSeparatesConcurrentAuthenticatedChallenges(t *testing.T) {
	master, first, second := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-1"), peerStore(t, "member-2", "other-2")
	joinPeerMember(t, master, first)
	joinPeerMember(t, master, second)
	path := t.TempDir()
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Generation: 1, Path: path, Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/repo"}}}
	writeAppliedClusterStorage(t, master, storage)
	if applied, _ := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).Applied(context.Background()); len(applied.Storage) != 1 {
		t.Fatalf("master storage fixture = %#v", applied.Storage)
	}
	firstURL, err := ClusterMasterURL(first)
	if err != nil {
		t.Fatal(err)
	}
	secondURL, err := ClusterMasterURL(second)
	if err != nil {
		t.Fatal(err)
	}
	firstClient, err := ClusterPeerClient(first, firstURL)
	if err != nil {
		t.Fatal(err)
	}
	secondClient, err := ClusterPeerClient(second, secondURL)
	if err != nil {
		t.Fatal(err)
	}
	defer firstClient.CloseIdleConnections()
	defer secondClient.CloseIdleConnections()
	challengeA, challengeB := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	post := func(client *http.Client, masterURL, challenge, generation string) string {
		t.Helper()
		lockURL := masterURL + clusterStoragePath + storage.ID + "/lock?generation=" + generation + "&challenge=" + challenge + "&probe_mode=" + clusterProbeModeChallengeByte
		req, err := http.NewRequest(http.MethodPost, lockURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent || resp.Header.Get(clusterProbeModeHeader) != clusterProbeModeChallengeByte {
			t.Fatalf("authenticated challenge hold = %d mode=%q", resp.StatusCode, resp.Header.Get(clusterProbeModeHeader))
		}
		return lockURL
	}
	firstLockURL := post(firstClient, firstURL, challengeA, "1")
	secondLockURL := post(secondClient, secondURL, challengeB, "1")
	defer func() {
		_ = releaseClusterProbeLease(firstClient, firstLockURL)
		_ = releaseClusterProbeLease(secondClient, secondLockURL)
	}()
	firstOffset, _ := clusterProbeOffset(challengeA)
	secondOffset, _ := clusterProbeOffset(challengeB)
	local, err := os.OpenFile(filepath.Join(path, ".nex-peer-lock"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	if err = clusterProbeOFDLockAt(local, syscall.F_WRLCK, firstOffset); !clusterProbeExpectedExclusion(err) {
		t.Fatalf("first held challenge did not exclude its member: %v", err)
	}
	if err = clusterProbeOFDLockAt(local, syscall.F_WRLCK, secondOffset); !clusterProbeExpectedExclusion(err) {
		t.Fatalf("second held challenge did not exclude its member: %v", err)
	}
	// A different authenticated member knows the URL but cannot release this member's lease.
	req, err := http.NewRequest(http.MethodDelete, firstLockURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := secondClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("cross-member delete status = %d", resp.StatusCode)
	}
	if err = clusterProbeOFDLockAt(local, syscall.F_WRLCK, firstOffset); !clusterProbeExpectedExclusion(err) {
		t.Fatalf("cross-member delete released another member's lease: %v", err)
	}
	if err = releaseClusterProbeLease(firstClient, firstLockURL); err != nil {
		t.Fatal(err)
	}
	if err = clusterProbeOFDLockAt(local, syscall.F_WRLCK, firstOffset); err != nil {
		t.Fatalf("first challenge did not recover after exact release: %v", err)
	}
	_ = clusterProbeOFDLockAt(local, syscall.F_UNLCK, firstOffset)
	// The handler rejects both a changed generation and malformed challenge before holding a lease.
	for _, raw := range []string{firstURL + clusterStoragePath + storage.ID + "/lock?generation=2&challenge=" + challengeA + "&probe_mode=" + clusterProbeModeChallengeByte, firstURL + clusterStoragePath + storage.ID + "/lock?generation=1&challenge=not-hex&probe_mode=" + clusterProbeModeChallengeByte} {
		req, err = http.NewRequest(http.MethodPost, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err = firstClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			t.Fatalf("invalid authenticated lock request was accepted: %s", raw)
		}
	}
	secondStorage := storage
	secondStorage.HostID = second.State.HostID
	if err = crossCoreLockProbe(context.Background(), second, secondURL, secondStorage); err != nil {
		t.Fatalf("full client probe did not recover after concurrent lease release: %v", err)
	}
}

func TestCrossCoreLockProbeRejectsUnexpectedModeEchoAndReleasesLease(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-1")
	joinPeerMember(t, master, member)
	path := t.TempDir()
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: member.State.HostID, Generation: 1, Path: path, Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/repo"}}}
	var released atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			if err := holdClusterProbeLock("unexpected-mode", path, 0); err != nil {
				http.Error(w, "lock unavailable", http.StatusConflict)
				return
			}
			w.Header().Set(clusterProbeModeHeader, "unexpected")
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			releaseClusterProbeLock("unexpected-mode")
			released.Store(true)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(member)
	if err == nil {
		peer.MasterURL = server.URL
		err = saveClusterPeer(member, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err = crossCoreLockProbe(context.Background(), member, server.URL, storage); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("unexpected mode echo = %v", err)
	}
	if !released.Load() {
		t.Fatal("unexpected mode echo left the acquired peer lease held")
	}
}

func TestClusterMasterDoesNotReconcileItsOwnStorage(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileClusterStorageFromMaster(context.Background(), s); err != nil {
		t.Fatalf("master reconcile was not a no-op: %v", err)
	}
}

func TestClusterStorageReconcileGivesLaterRepositoryFreshDeadline(t *testing.T) {
	s := peerStore(t, "member-1", "cluster-1")
	previous := reconcileClusterStorage
	t.Cleanup(func() { reconcileClusterStorage = previous })
	var calls []string
	reconcileClusterStorage = func(ctx context.Context, _ *Store, _ string, id string) error {
		calls = append(calls, id)
		if id == "first" {
			<-ctx.Done()
			return ctx.Err()
		}
		if ctx.Err() != nil {
			t.Fatalf("later repository inherited expired context: %v", ctx.Err())
		}
		return nil
	}
	storage := []protocol.StorageRegistration{
		{ID: "first", ClusterID: "cluster-1"},
		{ID: "later", ClusterID: "cluster-1"},
	}
	if _, err := reconcileClusterStorageEntries(context.Background(), s, "https://master.example.test", storage, 10*time.Millisecond); err == nil {
		t.Fatal("first deadline failure was hidden")
	}
	if got, want := strings.Join(calls, ","), "first,later"; got != want {
		t.Fatalf("later repository was not reconciled after earlier deadline: got %q want %q", got, want)
	}
}

// After login, vgchange --lockstart waits for sanlock. The short probe deadline
// can kill it before the member joins the shared LVM group.
func TestClusterStorageReconcileGivesASharedLVMJoinTimeToStartItsLockspace(t *testing.T) {
	s := peerStore(t, "member-1", "cluster-1")
	previous := reconcileClusterStorage
	t.Cleanup(func() { reconcileClusterStorage = previous })
	left := map[string]time.Duration{}
	reconcileClusterStorage = func(ctx context.Context, _ *Store, _ string, id string) error {
		deadline, _ := ctx.Deadline()
		left[id] = time.Until(deadline)
		return nil
	}
	storage := []protocol.StorageRegistration{
		{ID: "lvm", ClusterID: "cluster-1", Kind: protocol.StorageKindISCSI, Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Mode: protocol.ISCSIModeSharedLVM}}},
		{ID: "nfs", ClusterID: "cluster-1", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/vms"}}},
	}
	if _, err := reconcileClusterStorageEntries(context.Background(), s, "https://master.example.test", storage, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if left["lvm"] < vmhost.SharedLVMJoinTimeout-time.Second || left["nfs"] > 3*time.Second {
		t.Fatalf("deadlines: shared LVM %v, NFS %v", left["lvm"], left["nfs"])
	}
}

func TestMemberReconcilePostsLaterAccessAfterEarlierDeadline(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storages := []protocol.StorageRegistration{
		{ID: "first", ClusterID: "cluster-1", HostID: "master-1", Kind: protocol.StorageKindNFS, Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/first"}}},
		{ID: "later", ClusterID: "cluster-1", HostID: "master-1", Kind: protocol.StorageKindNFS, Generation: 1, Capabilities: protocol.StorageCapabilities{EligibleHostIDs: []string{"master-1"}}, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/later"}}},
	}
	dir := filepath.Join(master.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, storage := range storages {
		journal, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "storage-" + storage.ID, Kind: "storage-register", Storage: &storage}, "result": protocol.Result{OperationID: "storage-" + storage.ID, Status: "succeeded"}, "applied_storage": storage})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, "storage-"+storage.ID+".json"), journal, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(clusterStorageFile(master)); !os.IsNotExist(err) {
		t.Fatalf("access heartbeat unexpectedly created durable state: %v", err)
	}
	previous := reconcileClusterStorage
	t.Cleanup(func() { reconcileClusterStorage = previous })
	var firstPost error
	reconcileClusterStorage = func(ctx context.Context, s *Store, masterURL, id string) error {
		access := protocol.ClusterStorageAccess{RepositoryID: id, HostID: s.State.HostID, Generation: 1, Identity: "observed", Readable: true, Writable: true, QEMUWritable: true, Locking: true}
		if id == "first" {
			<-ctx.Done()
			firstPost = postClusterStorageAccess(ctx, s, masterURL, id, access)
			return nil // A late native call may appear successful after cancellation.
		}
		return postClusterStorageAccess(ctx, s, masterURL, id, access)
	}
	// The budget also covers the master list and each TLS POST; 10ms expired those under CI load.
	if err := reconcileClusterStorageFromMaster(context.Background(), member, time.Second); err == nil {
		t.Fatal("first repository deadline failure was hidden")
	}
	if firstPost == nil {
		t.Fatal("expired first repository published healthy member access")
	}
	accesses := clusterStorageAccess(master)
	if first := accesses["first"][member.State.HostID]; first.HostID != "" {
		t.Fatalf("expired first repository published access: %#v", first)
	}
	later := accesses["later"][member.State.HostID]
	if !later.Readable || !later.Writable || !later.QEMUWritable || !later.Locking || later.Error != "" || later.ObservedAt.IsZero() {
		t.Fatalf("later repository did not post fresh healthy access: %#v", later)
	}
	if _, err := os.Stat(clusterStorageFile(master)); !os.IsNotExist(err) {
		t.Fatalf("authenticated access heartbeat wrote durable state: %v", err)
	}
	reported := ClusterStorageMemberAccess(master, storages)
	if len(reported[1].MemberAccess) != 1 || reported[1].MemberAccess[0].HostID != member.State.HostID || reported[1].MemberAccess[0].Error != "" {
		t.Fatalf("current authenticated access was not reported: %#v", reported[1].MemberAccess)
	}
	masterURL, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	if err := postClusterStorageAccess(context.Background(), member, masterURL, "later", protocol.ClusterStorageAccess{RepositoryID: "later", HostID: member.State.HostID, Generation: 1, Error: "native validation failed"}); err != nil {
		t.Fatal(err)
	}
	current := clusterStorageAccess(master)["later"][member.State.HostID]
	if current.Error == "" || current.Readable || current.Writable || current.QEMUWritable || current.Locking {
		t.Fatalf("current error did not replace healthy access: %#v", current)
	}
	if err := os.WriteFile(clusterStorageFile(master), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := postClusterStorageAccess(context.Background(), member, masterURL, "later", protocol.ClusterStorageAccess{RepositoryID: "later", HostID: member.State.HostID, Generation: 1, Identity: "new-healthy", Readable: true, Writable: true, QEMUWritable: true, Locking: true}); err == nil {
		t.Fatal("authenticated access accepted corrupt durable state")
	}
	if got := clusterStorageAccess(master)["later"][member.State.HostID]; got.HostID != "" {
		t.Fatalf("durable-state failure retained an old observation: %#v", got)
	}
	reported = ClusterStorageMemberAccess(master, storages)
	if len(reported[1].MemberAccess) != 1 || reported[1].MemberAccess[0].Error != "awaiting member reconciliation" {
		t.Fatalf("corrupt durable state exposed cached health: %#v", reported[1].MemberAccess)
	}
	if err := saveClusterStorage(master, clusterStorageState{Mutations: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	reported = ClusterStorageMemberAccess(master, storages)
	if len(reported[1].MemberAccess) != 1 || reported[1].MemberAccess[0].Error != "awaiting member reconciliation" {
		t.Fatalf("repair resurrected an old observation without a new access report: %#v", reported[1].MemberAccess)
	}
	if err := postClusterStorageAccess(context.Background(), member, masterURL, "later", protocol.ClusterStorageAccess{RepositoryID: "later", HostID: member.State.HostID, Generation: 1, Identity: "fresh-healthy", Readable: true, Writable: true, QEMUWritable: true, Locking: true}); err != nil {
		t.Fatal(err)
	}
	reported = ClusterStorageMemberAccess(master, storages)
	if len(reported[1].MemberAccess) != 1 || reported[1].MemberAccess[0].Identity != "fresh-healthy" || reported[1].MemberAccess[0].Error != "" {
		t.Fatalf("new authenticated access was not projected after repair: %#v", reported[1].MemberAccess)
	}
	if caps := reported[1].Capabilities; !caps.Shared || !slices.Equal(caps.EligibleHostIDs, []string{reported[1].HostID, member.State.HostID}) {
		t.Fatalf("verified member access did not make the repository shared and eligible: %#v", caps)
	}
	if reported[0].Capabilities.Shared {
		t.Fatalf("repository without verified member access reported shared: %#v", reported[0].Capabilities)
	}
}

func TestClusterStorageAccessNeverRehydratesStaleHealthyRecord(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	stale := clusterStorageState{
		Access:    map[string]map[string]protocol.ClusterStorageAccess{"repo-1": {member.State.HostID: {RepositoryID: "repo-1", HostID: member.State.HostID, Generation: 1, Identity: "old", Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().UTC()}}},
		Mutations: map[string]string{"repo-2": "pending-mutation"},
	}
	// Write a file with access directly: saveClusterStorage intentionally strips access.
	b, err := json.Marshal(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(clusterStorageFile(master), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = master.Save(); err != nil {
		t.Fatal(err)
	}
	if err = master.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, err := OpenStore(master.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	state, err := loadClusterStorage(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Access) != 0 || state.Mutations["repo-2"] != "pending-mutation" {
		t.Fatalf("fresh state did not discard only stale access: %#v", state)
	}
	storage := []protocol.StorageRegistration{{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Kind: protocol.StorageKindNFS, Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/repo"}}, MemberAccess: []protocol.ClusterStorageAccess{{RepositoryID: "repo-1", HostID: member.State.HostID, Generation: 1, Identity: "historical-healthy", Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: time.Now().UTC()}}}}
	reported := ClusterStorageMemberAccess(fresh, storage)
	if len(reported[0].MemberAccess) != 1 || reported[0].MemberAccess[0].HostID != member.State.HostID || reported[0].MemberAccess[0].Error != "awaiting member reconciliation" {
		t.Fatalf("fresh Core reported stale healthy access: %#v", reported[0].MemberAccess)
	}
	if storage[0].MemberAccess[0].Identity != "historical-healthy" {
		t.Fatalf("report projection mutated caller-owned storage: %#v", storage[0].MemberAccess)
	}
}

func TestClusterStorageCorruptDurableStateIsNotMaskedByVolatileAccess(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := os.WriteFile(clusterStorageFile(s), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClusterStorage(s); err == nil {
		t.Fatal("corrupt durable cluster storage state was accepted")
	}
	before, err := os.ReadFile(clusterStorageFile(s))
	if err != nil {
		t.Fatal(err)
	}
	_ = ClusterStorageMemberAccess(s, []protocol.StorageRegistration{{ID: "repo-1", ClusterID: "cluster-1", Kind: protocol.StorageKindNFS}})
	after, err := os.ReadFile(clusterStorageFile(s))
	if err != nil || string(after) != string(before) {
		t.Fatalf("volatile observation masked or rewrote corrupt durable state: %q, %v", after, err)
	}
}

func TestClusterStorageReconcileDoesNotStartLaterRepositoryAfterShutdown(t *testing.T) {
	s := peerStore(t, "member-1", "cluster-1")
	previous := reconcileClusterStorage
	t.Cleanup(func() { reconcileClusterStorage = previous })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls []string
	reconcileClusterStorage = func(_ context.Context, _ *Store, _ string, id string) error {
		calls = append(calls, id)
		cancel()
		return context.Canceled
	}
	storage := []protocol.StorageRegistration{{ID: "first", ClusterID: "cluster-1"}, {ID: "later", ClusterID: "cluster-1"}}
	if _, err := reconcileClusterStorageEntries(ctx, s, "https://master.example.test", storage, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown cancellation was not returned: %v", err)
	}
	if got, want := strings.Join(calls, ","), "first"; got != want {
		t.Fatalf("reconciliation started a later repository after shutdown: got %q want %q", got, want)
	}
}

func TestMemberReconcileCheckReportsFailureThenFreshRecovery(t *testing.T) {
	s := peerStore(t, "member-1", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}, {HostID: "member-1", Hostname: "member-1", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"}}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	if check := ClusterStorageReconcileCheck(s); check == nil || check.Status != "unknown" {
		t.Fatalf("initial check = %#v", check)
	}
	recordClusterReconcile(s, clusterReconcileStage("master-list", errors.New("transport failed: secret-marker")))
	if check := ClusterStorageReconcileCheck(s); check == nil || check.Status != "failed" || check.Error != "This host could not sync storage with the cluster master (master-list failed)." || strings.Contains(check.Error, "secret-marker") {
		t.Fatalf("failure check = %#v", check)
	}
	recordClusterReconcile(s, clusterReconcileStage("repository", context.DeadlineExceeded))
	if check := ClusterStorageReconcileCheck(s); check == nil || check.Error != "This host could not sync storage with the cluster master (repository timed out)." {
		t.Fatalf("deadline check = %#v", check)
	}
	recordClusterReconcile(s, clusterReconcileStage("secret-stage", errors.New("secret-marker")))
	if check := ClusterStorageReconcileCheck(s); check == nil || check.Error != "This host could not sync storage with the cluster master (observation failed)." || strings.Contains(check.Error, "secret") {
		t.Fatalf("allowlisted stage check = %#v", check)
	}
	recordClusterReconcile(s, nil)
	if check := ClusterStorageReconcileCheck(s); check == nil || check.Status != "healthy" {
		t.Fatalf("recovery check = %#v", check)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(s)
	if err == nil {
		state.Membership.MasterHostID = s.State.HostID
		err = saveClusterPeer(s, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if check := ClusterStorageReconcileCheck(s); check == nil || check.Status != "healthy" || check.Freshness != "fresh" || check.ObservedAt.IsZero() || check.Error != "" {
		t.Fatalf("new master storage reconcile clear = %#v", check)
	}
}

func TestClusterStorageOperationIsManagedCommandIdentifier(t *testing.T) {
	operation := clusterConvergeOperation("storage-apply", "repo-1", 7)
	if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`).MatchString(operation) {
		t.Fatalf("invalid generated operation ID %q", operation)
	}
}

// memberOfferedStorage points the member at a cluster master that offers storage and returns
// the member's master URL with every access report the member posts back.
func memberOfferedStorage(t *testing.T, master, member *Store, storage protocol.StorageRegistration) (string, *[]protocol.ClusterStorageAccess) {
	t.Helper()
	transfer := &clusterStorageTransfer{Storage: storage}
	if protocol.IsSharedLVM(storage) {
		transfer.Storage.HostID = member.State.HostID
	}
	return memberOfferedTransfer(t, master, member, transfer)
}

// memberOfferedTransfer answers the member's storage fetch with *transfer as it is at that moment.
func memberOfferedTransfer(t *testing.T, master, member *Store, transfer *clusterStorageTransfer) (string, *[]protocol.ClusterStorageAccess) {
	t.Helper()
	tlsConfig, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	posts := &[]protocol.ClusterStorageAccess{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(transfer)
			return
		}
		var access protocol.ClusterStorageAccess
		_ = json.NewDecoder(r.Body).Decode(&access)
		*posts = append(*posts, access)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = tlsConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(member)
	if err == nil {
		peer.MasterURL = server.URL
		err = saveClusterPeer(member, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	masterURL, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	return masterURL, posts
}

// Eject's detach retired the member's copy of an SMB password. After the rejoin the
// member must take the master's password again and apply the share, and when it cannot get the
// password its reason names the storage.
func TestRejoinedMemberTakesTheSMBPasswordAgainAndApplies(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	identity := protocol.StorageIdentity{SMB: &protocol.SMBStorageIdentity{Server: "files.example.test", Share: "vms", MarkerID: "0123456789abcdef0123456789abcdef"}}
	offered := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "lab-vm-smb", Path: t.TempDir(), Kind: protocol.StorageKindSMB,
		Source: protocol.StorageSource{SMB: &protocol.SMBStorageSource{Server: "files.example.test", Share: "vms"}}, Identity: identity, Generation: 1}
	password := protocol.StorageCredentials{Username: "operator", Secret: "example-password"}
	transfer := &clusterStorageTransfer{Storage: offered}
	masterURL, posts := memberOfferedTransfer(t, master, member, transfer)
	share := t.TempDir()
	t.Cleanup(vmhost.StoragePrepareForTests(func(s protocol.StorageRegistration) (string, protocol.StorageIdentity, error) {
		if got, err := vmhost.ClusterStorageCredential(member.dir, s.CredentialReceipt); err != nil || got != password {
			t.Fatalf("the share was mounted without the master's password: %v", err)
		}
		return share, identity, nil
	}))
	setAgentSeam(t, &probeClusterStorageLock, func(context.Context, *Store, string, protocol.StorageRegistration) error { return nil })

	if err := ReconcileClusterStorage(context.Background(), member, masterURL, offered.ID); err == nil || err.Error() != "the cluster master sent no password for storage lab-vm-smb" {
		t.Fatalf("missing password = %v", err)
	}
	// What eject's detach left: the member's receipt for this generation, retired.
	retired, err := vmhost.SaveClusterStorageCredential(member.dir, "cluster-1", member.State.HostID, offered.ID, offered.Generation, password)
	if err != nil {
		t.Fatal(err)
	}
	retire := protocol.Command{OperationID: "retire-on-detach", Kind: "storage-credential-retire", CredentialRetire: &protocol.StorageCredentialRetireRequest{Receipt: retired, ClusterID: "cluster-1", HostID: member.State.HostID}}
	if result, err := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).Execute(context.Background(), retire, nil); err != nil || result.Status != "succeeded" {
		t.Fatalf("retire = %+v, %v", result, err)
	}

	transfer.Credentials = &password
	if err := ReconcileClusterStorage(context.Background(), member, masterURL, offered.ID); err != nil {
		t.Fatalf("rejoined member did not apply the share: %v", err)
	}
	applied, _ := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).AppliedStorage()
	if len(applied) != 1 || applied[0].ID != offered.ID || applied[0].CredentialReceipt == "" || applied[0].CredentialReceipt == retired {
		t.Fatalf("applied = %+v", applied)
	}
	if last := (*posts)[len(*posts)-1]; !last.Readable || !last.Writable || last.Error != "" {
		t.Fatalf("member access = %+v", last)
	}

	// A password this host cannot store is named too, and never shown.
	bad := protocol.StorageCredentials{Username: "operator=x", Secret: "example-password"}
	transfer.Credentials, transfer.Storage.Generation = &bad, 2
	if err := ReconcileClusterStorage(context.Background(), member, masterURL, offered.ID); err == nil || err.Error() != "this host could not keep the password for storage lab-vm-smb" {
		t.Fatalf("unstorable password = %v", err)
	}
}

// refusedStorageOutcomes counts the failed storage registrations in the member's journal, which
// Core reports as outcomes and a Controller adopts as one failed task each.
func refusedStorageOutcomes(t *testing.T, s *Store) int {
	t.Helper()
	applied, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(context.Background())
	failed := 0
	for _, outcome := range applied.Outcomes {
		if outcome.Kind == "storage-register" && outcome.Status == "failed" {
			failed++
		}
	}
	return failed
}

func TestRefusedMemberStorageApplyJournalsOncePerHour(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	source := protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}
	identity := protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "nfs-fs-1"}}
	// Another repository on this member already holds the offered source, so Core refuses the apply.
	writeAppliedClusterStorage(t, member, protocol.StorageRegistration{ID: "other", ClusterID: "cluster-1", HostID: member.State.HostID, Name: "Other", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: source, Identity: identity, Generation: 1})
	offered := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "shared", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: source, Identity: identity, Generation: 1}
	masterURL, _ := memberOfferedStorage(t, master, member, offered)
	now := time.Date(2026, 10, 13, 9, 5, 0, 0, time.UTC)
	setAgentSeam(t, &clusterConvergeNow, func() time.Time { return now })
	for tick := range 3 {
		if err := ReconcileClusterStorage(context.Background(), member, masterURL, offered.ID); err == nil || !strings.Contains(err.Error(), "already registered on this host") {
			t.Fatalf("tick %d: refusal = %v", tick, err)
		}
	}
	if got := refusedStorageOutcomes(t, member); got != 1 {
		t.Fatalf("three identical refusals journaled %d failed registrations, want 1", got)
	}
	now = now.Add(time.Hour)
	if err := ReconcileClusterStorage(context.Background(), member, masterURL, offered.ID); err == nil {
		t.Fatal("the next hour's retry was not refused")
	}
	if got := refusedStorageOutcomes(t, member); got != 2 {
		t.Fatalf("the next hour's retry journaled %d failed registrations in total, want 2", got)
	}
}

// Within the hour, ticks replay failures without retrying. Resending one would make
// the master timestamp a stale observation as fresh.
func TestReplayedMemberStorageFailureKeepsTheMastersObservation(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	source := protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}
	identity := protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "nfs-fs-1"}}
	writeAppliedClusterStorage(t, member, protocol.StorageRegistration{ID: "other", ClusterID: "cluster-1", HostID: member.State.HostID, Name: "Other", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: source, Identity: identity, Generation: 1})
	offered := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "shared", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: source, Identity: identity, Generation: 1}
	masterURL, posts := memberOfferedStorage(t, master, member, offered)
	now := time.Date(2026, 10, 13, 9, 5, 0, 0, time.UTC)
	setAgentSeam(t, &clusterConvergeNow, func() time.Time { return now })
	for tick := range 3 {
		time.Sleep(time.Millisecond)
		if err := ReconcileClusterStorage(context.Background(), member, masterURL, offered.ID); err == nil || !strings.Contains(err.Error(), "already registered on this host") {
			t.Fatalf("tick %d: refusal = %v", tick, err)
		}
		if len(*posts) != 1 || (*posts)[0].Error == "" {
			t.Fatalf("tick %d: member posted %+v, want only the one failure it evaluated", tick, *posts)
		}
	}
	now = now.Add(time.Hour)
	if err := ReconcileClusterStorage(context.Background(), member, masterURL, offered.ID); err == nil {
		t.Fatal("the next hour's retry was not refused")
	}
	if len(*posts) != 2 || (*posts)[1].Error == "" {
		t.Fatalf("the next hour's real retry was not posted: %+v", *posts)
	}
}

func TestClusterMemberStorageIntentStripsMasterObservationsForEngineValidation(t *testing.T) {
	master := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", Kind: protocol.StorageKindNFS, Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}, Path: "/var/lib/nex/storage/master", Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export"}}, Access: protocol.StorageAccess{Status: "healthy"}}
	if err := protocol.ValidateStorageRegistration(master, false); err == nil {
		t.Fatal("master observation unexpectedly accepted as member command")
	}
	member := clusterMemberStorageIntent(master)
	member.HostID = "member-1"
	if err := protocol.ValidateStorageRegistration(member, false); err != nil {
		t.Fatalf("client-shaped member intent rejected: %v", err)
	}
	if member.Path != "" || member.Identity.NFS != nil || member.Access.Status != "" {
		t.Fatalf("master observation leaked into intent: %#v", member)
	}
}

// The join dialog offers the address the master would dial; the host works it out the same
// way a master works out its own, from its configured peer listener.
func TestReportCarriesOwnPeerOrigin(t *testing.T) {
	setAgentSeam(t, &ClusterPeerListen, "192.0.2.50:9500")
	reports := make(chan protocol.ReportRequest, 1)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		reports <- request
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := testStore(t)
	s.State = identity
	if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	request := <-reports
	if request.Inventory.Managed == nil || request.Inventory.Managed.PeerOrigin != "https://192.0.2.50:9500" {
		t.Fatalf("own peer origin was not reported: %#v", request.Inventory.Managed)
	}
}

func TestReportProjectsCoreMembershipForControllerAdoption(t *testing.T) {
	reports := make(chan protocol.ReportRequest, 1)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request protocol.ReportRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		reports <- request
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s := testStore(t)
	s.State = identity
	s.State.ClusterID = "cluster-1"
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: identity.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: identity.HostID, Hostname: identity.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready", ObservedAt: time.Now().UTC()}}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	if err := report(context.Background(), s, NewMonitor(time.Second, nil), RunConfig{ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	request := <-reports
	if request.Inventory.Managed == nil || request.Inventory.Managed.Membership == nil || request.Inventory.Managed.Membership.ClusterID != "cluster-1" {
		t.Fatalf("membership was not projected: %#v", request.Inventory.Managed)
	}
}

func TestClusterStorageMutationFenceRetainsUncertainOutcome(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	if err := saveClusterPeer(s, clusterPeerState{CAKeyPEM: "master-key", Membership: membership}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterStorage(s, clusterStorageState{Access: map[string]map[string]protocol.ClusterStorageAccess{}, Mutations: map[string]string{"repo-1": "detach-1"}}); err != nil {
		t.Fatal(err)
	}
	finishClusterStorageMutation(s, "repo-1", "detach-1", false)
	state, err := loadClusterStorage(s)
	if err != nil || state.Mutations["repo-1"] != "detach-1" {
		t.Fatalf("uncertain outcome cleared fence: %#v %v", state.Mutations, err)
	}
	finishClusterStorageMutation(s, "repo-1", "detach-1", true)
	state, err = loadClusterStorage(s)
	if err != nil || state.Mutations["repo-1"] != "" {
		t.Fatalf("definitive outcome retained fence: %#v %v", state.Mutations, err)
	}
}

func TestClusterStoragePeerPeriodicHandlersUseStorageProjectionOnly(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "shared", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}, Generation: 1}
	writeAppliedClusterStorage(t, master, storage)
	// A successful detach remains a tombstone even when unrelated readable journal
	// entries are present; peer list and transfer must never resurrect it.
	tombstone := protocol.Command{OperationID: "detach-old", Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: "old-repo", ClusterID: master.State.ClusterID, HostID: master.State.HostID, ExpectedGeneration: 1}}
	if err := vmhost.ValidateManagedCommand(tombstone); err != nil {
		t.Fatalf("tombstone fixture is invalid: %v", err)
	}
	tombstoneJournal, err := json.Marshal(map[string]any{"command": tombstone, "result": protocol.Result{OperationID: tombstone.OperationID, Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	managedDir := filepath.Join(master.dir, vmhost.JournalDir)
	if err = os.WriteFile(filepath.Join(managedDir, tombstone.OperationID+".json"), tombstoneJournal, 0600); err != nil {
		t.Fatal(err)
	}
	// Full Applied observes unrelated VM state. These peer handlers need only the
	// durable storage projection, so an otherwise valid VM journal must not make
	// a periodic peer request invoke virsh.
	unrelated := clusterVMTestSpec("12345678-1234-4234-8234-123456789012", master.State.HostID)
	vmCommand := protocol.Command{OperationID: "unrelated-vm", Kind: "vm-create", VM: unrelated}
	if err = vmhost.ValidateManagedCommand(vmCommand); err != nil {
		t.Fatalf("unrelated VM fixture is invalid: %v", err)
	}
	vmJournal, err := json.Marshal(map[string]any{"command": vmCommand, "result": protocol.Result{OperationID: vmCommand.OperationID, Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(managedDir, vmCommand.OperationID+".json"), vmJournal, 0600); err != nil {
		t.Fatal(err)
	}
	marker, bin := filepath.Join(t.TempDir(), "virsh-called"), t.TempDir()
	if err = os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\nprintf called > \"$NEX_TEST_VIRSH_MARKER\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEX_TEST_VIRSH_MARKER", marker)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	client, err := ClusterPeerClient(member, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	request := func(method, path string, body string, want int) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != want {
			response.Body.Close()
			t.Fatalf("%s %s status = %d, want %d", method, path, response.StatusCode, want)
		}
		return response
	}

	response := request(http.MethodGet, strings.TrimSuffix(clusterStoragePath, "/"), "", http.StatusOK)
	var listed []protocol.StorageRegistration
	if err = json.NewDecoder(response.Body).Decode(&listed); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if len(listed) != 1 || listed[0].ID != storage.ID || listed[0].Generation != storage.Generation {
		t.Fatalf("peer storage list = %#v", listed)
	}
	response = request(http.MethodGet, clusterStoragePath+storage.ID, "", http.StatusOK)
	var transfer clusterStorageTransfer
	if err = json.NewDecoder(response.Body).Decode(&transfer); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if transfer.Storage.ID != storage.ID || transfer.Storage.Generation != storage.Generation || transfer.Storage.HostID != member.State.HostID {
		t.Fatalf("peer storage transfer = %#v", transfer.Storage)
	}
	response = request(http.MethodGet, clusterStoragePath+"old-repo", "", http.StatusNotFound)
	response.Body.Close()

	challenge := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	lockPath := clusterStoragePath + storage.ID + "/lock?generation=1&challenge=" + challenge + "&probe_mode=" + clusterProbeModeChallengeByte
	response = request(http.MethodPost, lockPath, "", http.StatusNoContent)
	if response.Header.Get(clusterProbeModeHeader) != clusterProbeModeChallengeByte {
		response.Body.Close()
		t.Fatalf("peer lock mode = %q", response.Header.Get(clusterProbeModeHeader))
	}
	response.Body.Close()
	defer func() { _ = releaseClusterProbeLease(client, server.URL+lockPath) }()
	response = request(http.MethodDelete, lockPath, "", http.StatusNoContent)
	response.Body.Close()
	response = request(http.MethodPost, clusterStoragePath+storage.ID+"/lock?generation=2&challenge="+challenge+"&probe_mode="+clusterProbeModeChallengeByte, "", http.StatusConflict)
	response.Body.Close()

	access := protocol.ClusterStorageAccess{RepositoryID: storage.ID, HostID: member.State.HostID, Generation: storage.Generation, Readable: true, Writable: true, QEMUWritable: true, Locking: true}
	accessBody, err := json.Marshal(access)
	if err != nil {
		t.Fatal(err)
	}
	response = request(http.MethodPost, clusterStoragePath+storage.ID+"/access", string(accessBody), http.StatusNoContent)
	response.Body.Close()
	access.Generation++
	accessBody, err = json.Marshal(access)
	if err != nil {
		t.Fatal(err)
	}
	response = request(http.MethodPost, clusterStoragePath+storage.ID+"/access", string(accessBody), http.StatusConflict)
	response.Body.Close()

	// The durable cluster-storage file is its own fail-closed guard.
	access.Generation = storage.Generation
	accessBody, err = json.Marshal(access)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(clusterStorageFile(master), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	response = request(http.MethodPost, clusterStoragePath+storage.ID+"/access", string(accessBody), http.StatusInternalServerError)
	response.Body.Close()
	if got := clusterStorageAccess(master)[storage.ID][member.State.HostID]; got.HostID != "" {
		t.Fatalf("corrupt cluster storage retained member access: %#v", got)
	}
	// An unreadable journal entry fails the repository
	// peer list closed, as the network and ISO lists already do, because a member reads
	// absence from this list as removal. It no longer serves a possibly short list.
	if err = os.WriteFile(filepath.Join(managedDir, "corrupt.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	response = request(http.MethodGet, strings.TrimSuffix(clusterStoragePath, "/"), "", http.StatusServiceUnavailable)
	short, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	response.Body.Close()
	if err != nil || !strings.Contains(string(short), "managed journal is incomplete") {
		t.Fatalf("incomplete journal list = %q (%v)", strings.TrimSpace(string(short)), err)
	}
	if _, err = os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("periodic storage peer handler observed unrelated VM: %v", err)
	}
}

// ClusterStorageMemberAccess once held clusterStorageMu while taking clusterPeerMu, the reverse of
// every other path (peer then storage), so the two deadlocked the master.
func TestClusterStorageMemberAccessKeepsPeerBeforeStorageLockOrder(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	clusterPeerMu.Lock()
	started, returned := make(chan struct{}), make(chan struct{})
	go func() {
		close(started)
		ClusterStorageMemberAccess(master, nil)
		close(returned)
	}()
	<-started
	time.Sleep(10 * time.Millisecond) // let it reach the first lock
	locked := make(chan struct{})
	go func() {
		clusterStorageMu.Lock() // a peer-then-storage caller already holds peer, then needs storage
		close(locked)
		clusterStorageMu.Unlock()
	}()
	select {
	case <-locked:
	case <-time.After(5 * time.Second):
		clusterPeerMu.Unlock() // release so the leaked goroutines finish
		t.Fatal("deadlock: ClusterStorageMemberAccess holds clusterStorageMu while waiting for clusterPeerMu")
	}
	clusterPeerMu.Unlock()
	<-returned
}

func TestClusterStorageMemberAccessDropsNonreadyEligibility(t *testing.T) {
	for _, status := range []string{"ejected", "pending", "failed"} {
		t.Run(status, func(t *testing.T) {
			master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
			joinPeerMember(t, master, member)
			storage := []protocol.StorageRegistration{{ID: "repo-1", HostID: master.State.HostID, Kind: protocol.StorageKindNFS, Generation: 1}}
			storage[0].Capabilities.EligibleHostIDs = []string{master.State.HostID}
			access := protocol.ClusterStorageAccess{RepositoryID: "repo-1", HostID: member.State.HostID, Generation: 1, Identity: "verified", Readable: true, Writable: true, QEMUWritable: true, Locking: true}
			master.clusterStorageAccess = map[string]map[string]protocol.ClusterStorageAccess{"repo-1": {member.State.HostID: access}}
			healthy := ClusterStorageMemberAccess(master, storage)
			if !healthy[0].Capabilities.Shared || !slices.Equal(healthy[0].Capabilities.EligibleHostIDs, []string{master.State.HostID, member.State.HostID}) {
				t.Fatalf("healthy member did not contribute eligibility: %#v", healthy[0])
			}
			if storage[0].Capabilities.Shared || !slices.Equal(storage[0].Capabilities.EligibleHostIDs, []string{master.State.HostID}) || storage[0].MemberAccess != nil {
				t.Fatalf("projection mutated caller storage: %#v", storage[0])
			}
			setMemberStatus(t, master, member.State.HostID, status)
			// A prior report is also safe to project again after membership changes.
			reported := ClusterStorageMemberAccess(master, healthy)
			if reported[0].Capabilities.Shared || !slices.Equal(reported[0].Capabilities.EligibleHostIDs, []string{master.State.HostID}) || len(reported[0].MemberAccess) != 0 {
				t.Fatalf("%s member retained shared access: %#v", status, reported[0])
			}
			if !healthy[0].Capabilities.Shared || !slices.Equal(healthy[0].Capabilities.EligibleHostIDs, []string{master.State.HostID, member.State.HostID}) || len(healthy[0].MemberAccess) != 1 {
				t.Fatalf("reprojection mutated caller report: %#v", healthy[0])
			}
			setMemberStatus(t, master, member.State.HostID, "ready")
			access.Generation++
			master.clusterStorageAccess["repo-1"][member.State.HostID] = access
			stale := ClusterStorageMemberAccess(master, healthy)
			if stale[0].Capabilities.Shared || !slices.Equal(stale[0].Capabilities.EligibleHostIDs, []string{master.State.HostID}) {
				t.Fatalf("stale generation retained eligibility: %#v", stale[0])
			}
		})
	}
}

// A stalled open on one storage (a hard-mounted share) must not stop probe leases on other
// storages, which every peer request and handshake would otherwise queue behind.
func TestClusterProbeLockStalledStorageDoesNotBlockOthers(t *testing.T) {
	stalled, healthy := t.TempDir(), t.TempDir()
	stop, entered := make(chan struct{}), make(chan struct{})
	realOpen := openClusterProbeFile
	openClusterProbeFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if filepath.Dir(name) == stalled {
			close(entered)
			<-stop
		}
		return realOpen(name, flag, perm)
	}
	defer func() { openClusterProbeFile = realOpen }()
	defer releaseClusterProbeLock("stalled-lease")
	defer releaseClusterProbeLock("healthy-lease")
	stalledDone := make(chan struct{})
	go func() {
		defer close(stalledDone)
		_ = holdClusterProbeLock("stalled-lease", stalled, 5)
	}()
	<-entered
	done := make(chan error, 1)
	go func() {
		err := holdClusterProbeLock("healthy-lease", healthy, 6)
		releaseClusterProbeLock("healthy-lease")
		done <- err
	}()
	select {
	case err := <-done:
		requireOFDLocks(t, err)
	case <-time.After(2 * time.Second):
		close(stop)
		<-stalledDone
		t.Fatal("a stalled open on one storage blocked a probe lease on another")
	}
	close(stop)
	<-stalledDone
}

// A stalled storage-access probe must not hold the fence that cluster authority
// adoption waits on, and a reconcile that resumes after adoption must not report access.
func TestMemberReconcileProbeDoesNotHoldAuthorityFence(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "shared", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "nfs-fs-1"}}, Generation: 1}
	memberStorage := storage
	memberStorage.HostID = member.State.HostID
	writeAppliedClusterStorage(t, member, memberStorage)
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	posts := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			transfer := storage
			transfer.HostID = member.State.HostID
			_ = json.NewEncoder(w).Encode(clusterStorageTransfer{Storage: transfer})
			return
		}
		posts++
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(member)
	if err == nil {
		peer.MasterURL = server.URL
		err = saveClusterPeer(member, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	oldValidate, oldLock := validateClusterStorageAccess, probeClusterStorageLock
	t.Cleanup(func() { validateClusterStorageAccess, probeClusterStorageLock = oldValidate, oldLock })
	validateClusterStorageAccess = func(_ context.Context, got protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		close(entered)
		<-release
		return got, nil
	}
	probeClusterStorageLock = func(context.Context, *Store, string, protocol.StorageRegistration) error { return nil }
	masterURL, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ReconcileClusterStorage(context.Background(), member, masterURL, storage.ID) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("reconcile never reached the storage-access probe")
	}
	locked := make(chan struct{})
	go func() {
		clusterStorageReconcileMu.Lock()
		close(locked)
		clusterStorageReconcileMu.Unlock()
	}()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("a stalled storage-access probe holds the fence cluster authority adoption waits on")
	}
	// The authority changes while the probe is stalled: this host becomes master.
	clusterPeerMu.Lock()
	peer, err = loadClusterPeer(member)
	if err == nil {
		peer.Membership.MasterHostID = member.State.HostID
		err = saveClusterPeer(member, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("reconcile resumed after authority changed and still succeeded")
	}
	if posts != 0 {
		t.Fatalf("reconcile reported access after authority changed: %d posts", posts)
	}
}

// A promotion during a repository probe must stop the orphan-detach loop: the list came from
// the old master, so detaching what it no longer lists could remove storage the new authority keeps.
func TestMemberReconcilePromotionDuringProbeSkipsOrphanDetach(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	listed := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "listed", Path: t.TempDir(), Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/listed"}}, Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/listed", FilesystemID: "nfs-fs-1"}}, Generation: 1}
	orphan := listed
	orphan.ID, orphan.Name, orphan.Path = "repo-2", "orphan", t.TempDir()
	orphan.Source.NFS = &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/orphan"}
	orphan.Identity.NFS = &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/orphan", FilesystemID: "nfs-fs-2"}
	for _, repo := range []protocol.StorageRegistration{listed, orphan} {
		repo.HostID = member.State.HostID
		writeAppliedClusterStorage(t, member, repo)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == strings.TrimSuffix(clusterStoragePath, "/") {
			_ = json.NewEncoder(w).Encode([]protocol.StorageRegistration{listed}) // the master no longer lists repo-2
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = config
	server.StartTLS()
	t.Cleanup(server.Close)
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(member)
	if err == nil {
		peer.MasterURL = server.URL
		err = saveClusterPeer(member, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	oldValidate, oldLock := validateClusterStorageAccess, probeClusterStorageLock
	t.Cleanup(func() { validateClusterStorageAccess, probeClusterStorageLock = oldValidate, oldLock })
	validateClusterStorageAccess = func(_ context.Context, got protocol.StorageRegistration) (protocol.StorageRegistration, error) {
		close(entered)
		<-release
		return got, nil
	}
	probeClusterStorageLock = func(context.Context, *Store, string, protocol.StorageRegistration) error { return nil }
	oldReconcile := reconcileClusterStorage
	t.Cleanup(func() { reconcileClusterStorage = oldReconcile })
	// Reach the real per-repository probe without a master transfer round trip.
	reconcileClusterStorage = func(ctx context.Context, _ *Store, _ string, id string) error {
		_, err := validateClusterStorageAccess(ctx, listed)
		return err
	}
	done := make(chan error, 1)
	go func() { done <- reconcileClusterStorageFromMaster(context.Background(), member, 10*time.Second) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("reconcile never reached the storage-access probe")
	}
	// The authority changes while the probe is stalled: this host becomes master.
	clusterPeerMu.Lock()
	peer, err = loadClusterPeer(member)
	if err == nil {
		peer.Membership.MasterHostID = member.State.HostID
		err = saveClusterPeer(member, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err == nil {
		t.Fatal("reconcile resumed after promotion and still succeeded")
	}
	applied, _ := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).AppliedStorage()
	for _, repo := range applied {
		if repo.ID == orphan.ID && repo.Tombstone {
			t.Fatal("orphan repository was detached on the old master's list after promotion")
		}
	}
}

func TestClusterProbeUnlockFailureClosesOnlyAfterAllLeasesRelease(t *testing.T) {
	path := t.TempDir()
	released := 0
	for i, id := range []string{"unlock-failure-a", "unlock-failure-b"} {
		if err := holdClusterProbeLock(id, path, int64(i+1), func() { released++ }); err != nil {
			t.Fatal(err)
		}
		defer releaseClusterProbeLock(id)
	}
	nativeLock := clusterProbeOFDLockAt
	clusterProbeOFDLockAt = func(f *os.File, kind int16, offset int64) error {
		if kind == syscall.F_UNLCK {
			return syscall.ENOLCK
		}
		return nativeLock(f, kind, offset)
	}
	defer func() { clusterProbeOFDLockAt = nativeLock }()
	releaseClusterProbeLock("unlock-failure-a")
	if released != 0 {
		t.Fatal("uncertain range released its consumer before the description closed")
	}
	other, err := os.OpenFile(filepath.Join(path, ".nex-peer-lock"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := nativeLock(other, syscall.F_WRLCK, 2); !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EACCES) {
		t.Fatalf("other active range was released: %v", err)
	}
	if err := holdClusterProbeLock("unlock-failure-new", path, 3); err == nil {
		releaseClusterProbeLock("unlock-failure-new")
		t.Error("new lease prolonged a failed native release")
	}
	releaseClusterProbeLock("unlock-failure-b")
	if released != 2 {
		t.Fatalf("released %d consumers, want 2 after the last lease release", released)
	}
	for _, offset := range []int64{1, 2} {
		if err := nativeLock(other, syscall.F_WRLCK, offset); err != nil {
			t.Fatalf("range %d remained locked after all leases released: %v", offset, err)
		}
	}
	clusterProbeLocks.Lock()
	_, retained := clusterProbeLocks.shared[filepath.Join(path, ".nex-peer-lock")]
	clusterProbeLocks.Unlock()
	if retained {
		t.Fatal("shared description retained after all releases")
	}
}
