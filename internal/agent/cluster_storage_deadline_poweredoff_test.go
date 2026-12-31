// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestClearClusterHostPoweredOffMissingFileSkipsReadAndBumpsLiveness(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if _, err := os.Stat(clusterVMFile(s)); !os.IsNotExist(err) {
		t.Fatalf("expected missing cluster/vms.json, got err=%v", err)
	}

	readsBefore := clusterVMFileReads.Load()
	epochsBefore := clusterHostLivenessEpochs(s, []string{"member-1"})

	if err := clearClusterHostPoweredOff(s, "member-1"); err != nil {
		t.Fatalf("clearClusterHostPoweredOff missing file: %v", err)
	}
	if got := clusterVMFileReads.Load() - readsBefore; got != 0 {
		t.Fatalf("expected 0 cluster/vms.json reads for missing file, got %d", got)
	}
	epochsAfter := clusterHostLivenessEpochs(s, []string{"member-1"})
	if epochsAfter["member-1"] != epochsBefore["member-1"]+1 {
		t.Fatalf("liveness epoch did not increment: before=%d after=%d", epochsBefore["member-1"], epochsAfter["member-1"])
	}
	if off := clusterHostsPoweredOff(s); len(off) != 0 {
		t.Fatalf("expected no powered-off hosts for missing file, got %#v", off)
	}
	if got := clusterVMFileReads.Load() - readsBefore; got != 0 {
		t.Fatalf("clusterHostsPoweredOff unexpectedly read missing file: %d", got)
	}
}

func TestClearClusterHostPoweredOffSettledCacheFastPathAndLiveness(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)

	clusterVMMu.Lock()
	err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}})
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatalf("saveClusterVMs: %v", err)
	}

	time.Sleep(clusterVMStatSettleWindow + 20*time.Millisecond)

	readsBeforeWarm := clusterVMFileReads.Load()
	if err := clearClusterHostPoweredOff(master, member.State.HostID); err != nil {
		t.Fatalf("warming clearClusterHostPoweredOff: %v", err)
	}
	if got := clusterVMFileReads.Load() - readsBeforeWarm; got != 1 {
		t.Fatalf("expected 1 verifying read after settle window, got %d", got)
	}

	readsAfterWarm := clusterVMFileReads.Load()
	epochsSnapshot := clusterHostLivenessEpochs(master, []string{member.State.HostID})

	for i := range 3 {
		if err := clearClusterHostPoweredOff(master, member.State.HostID); err != nil {
			t.Fatalf("cached clearClusterHostPoweredOff %d: %v", i, err)
		}
	}
	if got := clusterVMFileReads.Load() - readsAfterWarm; got != 0 {
		t.Fatalf("expected 0 file reads on settled clearClusterHostPoweredOff fast path, got %d", got)
	}

	for i := range 3 {
		if off := clusterHostsPoweredOff(master); len(off) != 0 {
			t.Fatalf("cached clusterHostsPoweredOff %d = %#v, want empty", i, off)
		}
	}
	if got := clusterVMFileReads.Load() - readsAfterWarm; got != 0 {
		t.Fatalf("expected 0 file reads on settled clusterHostsPoweredOff fast path, got %d", got)
	}

	authServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterPeer(master, r); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	tlsCfg, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatalf("ClusterPeerTLSConfig: %v", err)
	}
	authServer.TLS = tlsCfg
	authServer.StartTLS()
	t.Cleanup(authServer.Close)

	peerClient, err := ClusterPeerClient(member, authServer.URL)
	if err != nil {
		t.Fatalf("ClusterPeerClient: %v", err)
	}
	for i := range 3 {
		resp, err := peerClient.Get(authServer.URL)
		if err != nil {
			t.Fatalf("peer GET %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("peer GET %d status = %d, want 204", i, resp.StatusCode)
		}
	}
	if got := clusterVMFileReads.Load() - readsAfterWarm; got != 0 {
		t.Fatalf("expected 0 file reads on settled AuthenticateClusterPeer fast path, got %d", got)
	}

	epochsAfter := clusterHostLivenessEpochs(master, []string{member.State.HostID})
	if epochsAfter[member.State.HostID] < epochsSnapshot[member.State.HostID]+6 {
		t.Fatalf("liveness epoch did not increment on every fast-path call: before=%d after=%d", epochsSnapshot[member.State.HostID], epochsAfter[member.State.HostID])
	}
	if err := recordClusterHostsPoweredOffIfUnchanged(master, []string{member.State.HostID}, epochsSnapshot); err == nil {
		t.Fatal("recordClusterHostsPoweredOffIfUnchanged succeeded despite fast-path liveness updates")
	}
}

func TestClearClusterHostPoweredOffCatchesSameTickEqualLengthCorruption(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	valid := []byte(`{"vms":{}}`)
	corrupt := []byte(`{"vms":{{}`)
	if len(valid) != len(corrupt) {
		t.Fatalf("test setup requires equal lengths: %d != %d", len(valid), len(corrupt))
	}

	if err := os.WriteFile(clusterVMFile(s), valid, 0o600); err != nil {
		t.Fatalf("write valid cluster/vms.json: %v", err)
	}
	// First read occurs immediately (before settle window), so statTrustable must stay false.
	if err := clearClusterHostPoweredOff(s, "member-1"); err != nil {
		t.Fatalf("initial clearClusterHostPoweredOff: %v", err)
	}
	// Equal-length in-place overwrite inside the same coarse clock tick.
	if err := os.WriteFile(clusterVMFile(s), corrupt, 0o600); err != nil {
		t.Fatalf("write corrupt cluster/vms.json: %v", err)
	}
	if err := clearClusterHostPoweredOff(s, "member-1"); err == nil {
		t.Fatal("same-tick equal-length corruption was missed by clearClusterHostPoweredOff")
	}
	if off := clusterHostsPoweredOff(s); off != nil {
		t.Fatalf("clusterHostsPoweredOff returned %#v on corrupt file, want nil", off)
	}
}

func TestClearClusterHostPoweredOffDetectsExternalMutationsAfterSettle(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)

	warmSettledCache := func() {
		t.Helper()
		clusterVMMu.Lock()
		err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}})
		clusterVMMu.Unlock()
		if err != nil {
			t.Fatalf("saveClusterVMs: %v", err)
		}
		time.Sleep(clusterVMStatSettleWindow + 20*time.Millisecond)
		if err := clearClusterHostPoweredOff(master, member.State.HostID); err != nil {
			t.Fatalf("warm clearClusterHostPoweredOff: %v", err)
		}
		reads := clusterVMFileReads.Load()
		if err := clearClusterHostPoweredOff(master, member.State.HostID); err != nil {
			t.Fatalf("cached clearClusterHostPoweredOff: %v", err)
		}
		if clusterVMFileReads.Load() != reads {
			t.Fatal("expected settled cache hit before external mutation")
		}
	}

	// External changes to powered_off_hosts must be visible after the cache settles.
	warmSettledCache()
	withOff, err := json.Marshal(clusterVMState{
		VMs:        map[string]clusterVMRecord{},
		PoweredOff: map[string]time.Time{member.State.HostID: time.Now().UTC()},
	})
	if err != nil {
		t.Fatalf("marshal powered-off state: %v", err)
	}
	if err := os.WriteFile(clusterVMFile(master), withOff, 0o600); err != nil {
		t.Fatalf("external write powered_off_hosts: %v", err)
	}
	if err := clearClusterHostPoweredOff(master, member.State.HostID); err != nil {
		t.Fatalf("clearClusterHostPoweredOff after external powered-off write: %v", err)
	}
	clusterVMMu.Lock()
	diskState, loadErr := loadClusterVMs(master)
	clusterVMMu.Unlock()
	if loadErr != nil {
		t.Fatalf("loadClusterVMs after clear: %v", loadErr)
	}
	if len(diskState.PoweredOff) != 0 {
		t.Fatalf("expected member-1 cleared durably on disk, got %#v", diskState.PoweredOff)
	}

	// Corrupt JSON written after the cache settles must fail closed with HTTP 503.
	warmSettledCache()
	if err := os.WriteFile(clusterVMFile(master), []byte("{"), 0o600); err != nil {
		t.Fatalf("external write corrupt JSON: %v", err)
	}
	if err := clearClusterHostPoweredOff(master, member.State.HostID); err == nil {
		t.Fatal("expected clearClusterHostPoweredOff to fail closed on corrupt JSON")
	}
	masterURL, err := ClusterMasterURL(member)
	if err != nil {
		t.Fatalf("ClusterMasterURL: %v", err)
	}
	peerClient, err := ClusterPeerClient(member, masterURL)
	if err != nil {
		t.Fatalf("ClusterPeerClient: %v", err)
	}
	resp, err := peerClient.Get(strings.TrimRight(masterURL, "/") + strings.TrimSuffix(clusterStoragePath, "/"))
	if err != nil {
		t.Fatalf("peer request on corrupt cluster/vms.json: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("ClusterPeerHandler status on corrupt cluster/vms.json = %d, want 503", resp.StatusCode)
	}

	// A missing state file requires no read and returns nil.
	warmSettledCache()
	if err := os.Remove(clusterVMFile(master)); err != nil {
		t.Fatalf("os.Remove cluster/vms.json: %v", err)
	}
	readsBeforeRemoveCheck := clusterVMFileReads.Load()
	if err := clearClusterHostPoweredOff(master, member.State.HostID); err != nil {
		t.Fatalf("clearClusterHostPoweredOff after os.Remove: %v", err)
	}
	if got := clusterVMFileReads.Load() - readsBeforeRemoveCheck; got != 0 {
		t.Fatalf("expected 0 reads after os.Remove, got %d", got)
	}
}

func TestClearClusterHostPoweredOffWriteFaultRetriesDurably(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	clusterVMMu.Lock()
	err := saveClusterVMs(s, clusterVMState{
		VMs:        map[string]clusterVMRecord{},
		PoweredOff: map[string]time.Time{"member-1": time.Now().UTC()},
	})
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatalf("saveClusterVMs: %v", err)
	}

	// Settle past the window so the cache entry becomes statTrustable while still recording member-1 as off.
	time.Sleep(clusterVMStatSettleWindow + 20*time.Millisecond)

	origSave := saveClusterHostsPoweredOff
	t.Cleanup(func() { saveClusterHostsPoweredOff = origSave })
	saveClusterHostsPoweredOff = func(*Store, clusterVMState) error {
		return errors.New("injected powered-off write failure")
	}

	if err := clearClusterHostPoweredOff(s, "member-1"); err == nil {
		t.Fatal("first clearClusterHostPoweredOff succeeded despite save fault")
	}
	if clusterHostPoweredOff(s, "member-1") {
		t.Fatal("invalidated host was still reported as powered off after returning")
	}
	// Retry while write fault persists must still take the slow path and fail closed.
	if err := clearClusterHostPoweredOff(s, "member-1"); err == nil {
		t.Fatal("second clearClusterHostPoweredOff skipped write despite earlier failure")
	}

	// Once writes recover, retry must durably clear member-1 from disk.
	saveClusterHostsPoweredOff = origSave
	if err := clearClusterHostPoweredOff(s, "member-1"); err != nil {
		t.Fatalf("recovered clearClusterHostPoweredOff: %v", err)
	}
	clusterVMMu.Lock()
	diskState, loadErr := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if loadErr != nil {
		t.Fatalf("loadClusterVMs: %v", loadErr)
	}
	if _, stillOff := diskState.PoweredOff["member-1"]; stillOff {
		t.Fatalf("member-1 was not durably cleared after retry: %#v", diskState.PoweredOff)
	}
}

func TestClearClusterHostPoweredOffConcurrentAccess(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)

	clusterVMMu.Lock()
	err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}})
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatalf("saveClusterVMs: %v", err)
	}

	authServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterPeer(master, r); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	tlsCfg, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatalf("ClusterPeerTLSConfig: %v", err)
	}
	authServer.TLS = tlsCfg
	authServer.StartTLS()
	t.Cleanup(authServer.Close)

	peerClient, err := ClusterPeerClient(member, authServer.URL)
	if err != nil {
		t.Fatalf("ClusterPeerClient: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 32)

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				resp, err := peerClient.Get(authServer.URL)
				if err != nil {
					errCh <- err
					return
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					errCh <- errors.New("unexpected peer auth status")
					return
				}
			}
		}()
	}

	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 40 {
				if err := clearClusterHostPoweredOff(master, member.State.HostID); err != nil {
					errCh <- err
					return
				}
				_ = clusterHostsPoweredOff(master)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 15 {
			clusterVMMu.Lock()
			err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}})
			clusterVMMu.Unlock()
			if err != nil {
				errCh <- err
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent powered-off access error: %v", err)
	}
}

func TestClusterStorageListTimeout(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want time.Duration
	}{
		{-1 * time.Second, -1 * time.Second},
		{0, 0},
		{20 * time.Millisecond, 80 * time.Millisecond},
		{100 * time.Millisecond, 400 * time.Millisecond},
		{3 * time.Second, 12 * time.Second},
		{5 * time.Second, 12 * time.Second},
		{30 * time.Second, 30 * time.Second},
		{time.Hour, time.Hour},
	}
	for _, tc := range cases {
		if got := clusterStorageListTimeout(tc.in); got != tc.want {
			t.Errorf("clusterStorageListTimeout(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestClusterStorageReconcileMasterListHeadroomKeepsRepoDeadline(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)

	storages := []protocol.StorageRegistration{
		{ID: "slow-repo", ClusterID: "cluster-1", HostID: "master-1", Kind: protocol.StorageKindNFS, Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/slow"}}},
		{ID: "fast-repo", ClusterID: "cluster-1", HostID: "master-1", Kind: protocol.StorageKindNFS, Generation: 1, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/fast"}}},
	}

	tlsCfg, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatalf("ClusterPeerTLSConfig: %v", err)
	}
	var listHits atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == strings.TrimSuffix(clusterStoragePath, "/") {
			listHits.Add(1)
			select {
			case <-time.After(150 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(storages)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = tlsCfg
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
		t.Fatalf("update member MasterURL: %v", err)
	}

	var slowElapsed time.Duration
	var fastOK atomic.Bool
	setAgentSeam(t, &reconcileClusterStorage, func(ctx context.Context, _ *Store, _ string, id string) error {
		if id == "slow-repo" {
			start := time.Now()
			<-ctx.Done()
			slowElapsed = time.Since(start)
			return ctx.Err()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fastOK.Store(true)
		return nil
	})

	// perRepositoryTimeout=100ms gives master-list 400ms (succeeds past 150ms sleep),
	// while slow-repo still expires at ~100ms.
	err = reconcileClusterStorageFromMaster(context.Background(), member, 100*time.Millisecond)
	if err == nil {
		t.Fatal("expected slow-repo deadline failure to be returned")
	}
	if listHits.Load() != 1 {
		t.Fatalf("expected 1 master-list request, got %d", listHits.Load())
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if stage := clusterReconcileErrorStage(err); stage != "repository" {
		t.Fatalf("reconcile stage = %q, want %q (err=%v)", stage, "repository", err)
	}
	if slowElapsed < 75*time.Millisecond || slowElapsed > 350*time.Millisecond {
		t.Fatalf("slow-repo deadline = %v, expected near 100ms", slowElapsed)
	}
	if !fastOK.Load() {
		t.Fatal("fast-repo did not run cleanly after slow-repo deadline")
	}
}

func TestClusterStorageReconcileMasterListDeadlineFailsClosedWithoutOrphanDetach(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)

	existing := protocol.StorageRegistration{
		ID:         "shared-keep",
		Name:       "shared-keep",
		ClusterID:  "cluster-1",
		HostID:     member.State.HostID,
		Kind:       protocol.StorageKindNFS,
		Generation: 1,
		Source:     protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/keep"}},
	}
	writeAppliedClusterStorage(t, member, existing)

	tlsCfg, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatalf("ClusterPeerTLSConfig: %v", err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == strings.TrimSuffix(clusterStoragePath, "/") {
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = tlsCfg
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
		t.Fatalf("update member MasterURL: %v", err)
	}

	start := time.Now()
	err = reconcileClusterStorageFromMaster(context.Background(), member, 50*time.Millisecond)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected master-list deadline error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if stage := clusterReconcileErrorStage(err); stage != "master-list" {
		t.Fatalf("reconcile stage = %q, want %q", stage, "master-list")
	}
	if elapsed < 150*time.Millisecond || elapsed >= 450*time.Millisecond {
		t.Fatalf("master-list deadline elapsed %v, expected near 200ms and well below 500ms", elapsed)
	}

	check := ClusterStorageReconcileCheck(member)
	if check == nil || check.Status != "failed" || check.Error != "This host could not sync storage with the cluster master (master-list timed out)." {
		t.Fatalf("ClusterStorageReconcileCheck = %#v, want failed master-list deadline", check)
	}

	applied, checks := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		t.Fatalf("local managed storage checks not ready: %#v", checks)
	}
	if len(applied) != 1 || applied[0].ID != existing.ID || applied[0].Tombstone {
		t.Fatalf("existing shared storage was unexpectedly detached or altered: %#v", applied)
	}
}
