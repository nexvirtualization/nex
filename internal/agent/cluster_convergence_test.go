// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func convergenceFixture(t *testing.T) (*Store, *Store) {
	t.Helper()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "shared", Path: t.TempDir(), Kind: protocol.StorageKindNFS,
		Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}}, Generation: 1}
	writeAppliedClusterStorage(t, master, storage)
	network := protocol.NetworkRegistration{ID: "vlan-100", ClusterID: "cluster-1", HostID: master.State.HostID, Name: "Servers", Kind: "vlan", Source: protocol.GuestBridge("nex1", 100), Uplink: "nex1", VLAN: 100, Generation: 1}
	writeAppliedClusterNetwork(t, master, network)
	writeAppliedClusterNetworkMap(t, master, network.ID, 1, protocol.HostUplink{HostID: member.State.HostID, Uplink: "nex1", Method: "detected"})
	oldStorage, oldNetwork := reconcileClusterStorage, applyClusterNetwork
	t.Cleanup(func() {
		reconcileClusterStorage, applyClusterNetwork = oldStorage, oldNetwork
	})
	reconcileClusterStorage = func(_ context.Context, s *Store, _, _ string) error {
		copy := storage
		copy.HostID = s.State.HostID
		writeAppliedClusterStorage(t, s, copy)
		return nil
	}
	applyClusterNetwork = func(_ context.Context, s *Store, network protocol.NetworkRegistration) error {
		writeAppliedClusterNetwork(t, s, network)
		return nil
	}
	return master, member
}

func TestClusterConvergenceReportsActualRunningResourcePhasesAndRetainsIdleSuccess(t *testing.T) {
	_, member := convergenceFixture(t)
	var phases []string
	observe := func(phase, item string) {
		t.Helper()
		v := ClusterConvergenceReport(member)
		if v == nil || v.Valid() != nil || v.Status != "running" || v.Phase != phase || v.CurrentItem != item || v.CompletedItems != 0 || v.TotalItems != 1 {
			t.Fatalf("resource began without running progress: %+v", v)
		}
		phases = append(phases, phase)
	}
	storage, network := reconcileClusterStorage, applyClusterNetwork
	reconcileClusterStorage = func(ctx context.Context, s *Store, master, id string) error {
		observe("storage", "shared")
		return storage(ctx, s, master, id)
	}
	applyClusterNetwork = func(ctx context.Context, s *Store, v protocol.NetworkRegistration) error {
		observe("networks", v.Name)
		return network(ctx, s, v)
	}
	kick := make(chan struct{}, 1)
	reconcileClusterMember(context.Background(), member, time.Second, kick)
	if strings.Join(phases, ",") != "storage,networks" {
		t.Fatalf("phases: %v", phases)
	}
	terminal := ClusterConvergenceReport(member)
	if terminal == nil || terminal.Valid() != nil || terminal.Status != "succeeded" || terminal.Phase != "complete" || terminal.CompletedItems != 1 || terminal.TotalItems != 1 {
		t.Fatalf("terminal: %+v", terminal)
	}
	if len(kick) != 1 {
		t.Fatal("running resource progress did not request a report")
	}
	before, err := os.ReadFile(clusterConvergencePath(member))
	if err != nil {
		t.Fatal(err)
	}
	reconcileClusterStorage, applyClusterNetwork = storage, network
	reconcileClusterMember(context.Background(), member, time.Second, nil)
	after, err := os.ReadFile(clusterConvergencePath(member))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) || *ClusterConvergenceReport(member) != *terminal {
		t.Fatal("healthy idle probe rewrote progress or minted a task")
	}
	restarted := &Store{dir: member.dir, State: member.State}
	if got := ClusterConvergenceReport(restarted); got == nil || *got != *terminal {
		t.Fatalf("restart lost terminal observation: %+v", got)
	}
}

func TestClusterConvergenceFailureSurvivesLaterSuccessAndRetryRestart(t *testing.T) {
	_, member := convergenceFixture(t)
	storage := reconcileClusterStorage
	reconcileClusterStorage = func(context.Context, *Store, string, string) error { return errors.New("secret-source-marker") }
	reconcileClusterMember(context.Background(), member, time.Second, nil)
	failed := ClusterConvergenceReport(member)
	if failed == nil || failed.Valid() != nil || failed.Status != "failed" || failed.Phase != "storage" || failed.CompletedItems != 0 || failed.TotalItems != 1 || failed.CurrentItem != "shared" || strings.Contains(failed.Error, "secret") {
		t.Fatalf("failure hidden by later phase: %+v", failed)
	}
	// Both reports name the storage that failed, still without the raw error.
	const reason = "storage shared could not be applied on this host and will be tried again"
	if !strings.HasSuffix(failed.Error, ": "+reason) {
		t.Fatalf("failure gives no reason: %q", failed.Error)
	}
	if check := ClusterStorageReconcileCheck(member); check == nil || check.Status != "failed" || !strings.HasSuffix(check.Error, ": "+reason) {
		t.Fatalf("check gives no reason: %+v", check)
	}
	restarted := &Store{dir: member.dir, State: member.State}
	if got := ClusterConvergenceReport(restarted); got == nil || *got != *failed {
		t.Fatalf("failed restart: %+v", got)
	}
	reconcileClusterStorage = func(ctx context.Context, s *Store, master, id string) error {
		got := ClusterConvergenceReport(s)
		if got == nil || got.Status != "running" || got.OperationID != failed.OperationID || got.StartedAt != failed.StartedAt {
			t.Fatalf("retry lost logical activity: %+v", got)
		}
		return storage(ctx, s, master, id)
	}
	reconcileClusterMember(context.Background(), restarted, time.Second, nil)
	got := ClusterConvergenceReport(restarted)
	if got == nil || got.Status != "succeeded" || got.OperationID != failed.OperationID {
		t.Fatalf("retry did not converge: %+v", got)
	}
}

func TestClusterConvergenceCancellationNeverReportsSuccess(t *testing.T) {
	_, member := convergenceFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reconcileClusterStorage = func(context.Context, *Store, string, string) error { cancel(); return context.Canceled }
	reconcileClusterMember(ctx, member, time.Second, nil)
	got := ClusterConvergenceReport(member)
	if got == nil || got.Status != "failed" || got.Phase != "storage" || got.CompletedItems != 0 || !strings.Contains(got.Error, "cancelled") {
		t.Fatalf("cancelled pass: %+v", got)
	}
}

func TestClusterConvergenceInterruptedAndRejoinedMember(t *testing.T) {
	master, member := convergenceFixture(t)
	_, pass := beginClusterConvergence(context.Background(), member)
	if pass == nil {
		t.Fatal("no member pass")
	}
	first := ClusterConvergenceReport(member)
	restarted := &Store{dir: member.dir, State: member.State}
	interrupted := ClusterConvergenceReport(restarted)
	if interrupted == nil || interrupted.Status != "failed" || interrupted.OperationID != first.OperationID {
		t.Fatalf("interrupted pass: %+v", interrupted)
	}
	reconcileClusterMember(context.Background(), restarted, time.Second, nil)
	if got := ClusterConvergenceReport(restarted); got == nil || got.Status != "succeeded" || got.OperationID != first.OperationID {
		t.Fatalf("restart retry: %+v", got)
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(restarted)
	if err == nil {
		peer.Membership = nextClusterMembership(peer.Membership, peer.Membership.MasterHostID, "")
		err = saveClusterPeer(restarted, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := ClusterConvergenceReport(restarted); got == nil || got.OperationID != first.OperationID {
		t.Fatalf("unrelated membership change discarded convergence: %+v", got)
	}
	clusterPeerMu.Lock()
	peer, err = loadClusterPeer(restarted)
	if err == nil {
		for i := range peer.Membership.Members {
			if peer.Membership.Members[i].HostID == restarted.State.HostID {
				peer.Membership.Members[i].CertificateSHA256 = strings.Repeat("b", 64)
			}
		}
		err = saveClusterPeer(restarted, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := ClusterConvergenceReport(restarted); got != nil {
		t.Fatalf("former join observation leaked into rejoin: %+v", got)
	}
	_, next := beginClusterConvergence(context.Background(), restarted)
	if next == nil || ClusterConvergenceReport(restarted).OperationID == first.OperationID {
		t.Fatal("rejoin reused former activity")
	}
	if got := ClusterConvergenceReport(master); got != nil {
		t.Fatalf("master invented member activity: %+v", got)
	}
}

func TestClusterConvergenceIncludesRefusedOrphanCleanup(t *testing.T) {
	_, member := joinedPair(t)
	network := clusterVLAN("vlan-used", "cluster-1", member.State.HostID, "Servers", "nexqa", 100, 1)
	writeAppliedClusterNetwork(t, member, network)
	writeAppliedClusterVM(t, member, "11111111-1111-4111-8111-111111111111", network.ID, "")
	reconcileClusterMember(context.Background(), member, time.Second, nil)
	got := ClusterConvergenceReport(member)
	if got == nil || got.Status != "failed" || got.Phase != "networks" || got.TotalItems != 1 || got.CompletedItems != 0 || got.CurrentItem != network.Name {
		t.Fatalf("orphan cleanup failure hidden by later media success: %+v", got)
	}
	if _, live := liveMemberNetwork(t, member, network.ID); !live {
		t.Fatal("refused orphan network was removed")
	}
}

func TestClusterConvergenceChangedDesiredResourcesStartNewActivity(t *testing.T) {
	master, member := convergenceFixture(t)
	reconcileClusterMember(context.Background(), member, time.Second, nil)
	first := ClusterConvergenceReport(member)
	network := clusterVLAN("vlan-added", "cluster-1", master.State.HostID, "Added", "nex1", 200, 1)
	writeAppliedClusterNetwork(t, master, network)
	writeAppliedClusterNetworkMap(t, master, network.ID, 1, protocol.HostUplink{HostID: member.State.HostID, Uplink: "nex1", Method: "detected"})
	apply := applyClusterNetwork
	seen := false
	applyClusterNetwork = func(ctx context.Context, s *Store, network protocol.NetworkRegistration) error {
		v := ClusterConvergenceReport(s)
		if v == nil || v.Status != "running" || v.Phase != "networks" || v.TotalItems != 2 || v.OperationID == first.OperationID {
			t.Fatalf("changed desired set had no new running activity: %+v", v)
		}
		seen = true
		return apply(ctx, s, network)
	}
	reconcileClusterMember(context.Background(), member, time.Second, nil)
	if got := ClusterConvergenceReport(member); !seen || got == nil || got.Status != "succeeded" || got.OperationID == first.OperationID {
		t.Fatalf("changed desired resources did not converge: %+v", got)
	}
}

func TestClusterConvergenceResourceDeadlineCannotBecomeSuccess(t *testing.T) {
	_, member := convergenceFixture(t)
	reconcileClusterStorage = func(ctx context.Context, _ *Store, _, _ string) error {
		<-ctx.Done()
		return nil
	}
	reconcileClusterMember(context.Background(), member, 100*time.Millisecond, nil)
	v := ClusterConvergenceReport(member)
	if v == nil || v.Status != "failed" || v.Phase != "storage" || v.CompletedItems != 0 || !strings.Contains(v.Error, "timed out") {
		t.Fatalf("resource deadline was counted as success: %+v", v)
	}
}
