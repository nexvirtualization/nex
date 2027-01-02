// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestSnapshotGrowthAuthorityHoldsMasterAdmissionThroughNativeWork(t *testing.T) {
	lab := newTransferLab(t, 0)
	master := lab.hosts[0]
	peer, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	vm := labSpec(labVMA, master.State.HostID)
	record := clusterVMRecord{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Spec: vm, State: "running", Epoch: 1}
	state := clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: record}}
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	nativeErr := errors.New("native growth failed")
	err = runSnapshotGrowthTestPass(context.Background(), master, func(_ context.Context, owner func(string) (protocol.VMCreateSpec, bool)) error {
		for _, step := range []string{"extension", "resume"} {
			if spec, ok := owner(vm.ID); !ok || spec.ID != vm.ID {
				t.Fatalf("owner was refused before %s", step)
			}
			if clusterVMMu.TryLock() {
				clusterVMMu.Unlock()
				t.Fatalf("VM admission was available during %s", step)
			}
			if clusterPeerMu.TryLock() {
				clusterPeerMu.Unlock()
				t.Fatalf("master handoff was available during %s", step)
			}
		}
		return nativeErr
	})
	if !errors.Is(err, nativeErr) {
		t.Fatalf("lost native failure: %v", err)
	}
	if !clusterVMMu.TryLock() {
		t.Fatal("VM lock leaked after native failure")
	}
	clusterVMMu.Unlock()
	if !clusterPeerMu.TryLock() {
		t.Fatal("peer lock leaked after native failure")
	}
	clusterPeerMu.Unlock()

	record.PendingMigration = &clusterVMPendingMigration{OperationID: "op-move"}
	state.VMs[vm.ID] = record
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	assertSnapshotGrowthRefused(t, master, vm.ID, "settle pending operations")

	record.PendingMigration = nil
	reservation, err := clusterVMRecoveryReservationFor(record, "op-snapshot", "snapshot-create", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	record.PendingRecovery = &reservation
	descriptor := snapshotDescriptorForTest(reservation, "snapshot", "")
	record.PendingSnapshot = &descriptor
	state.VMs[vm.ID] = record
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	assertSnapshotGrowthRefused(t, master, vm.ID, "settle pending operations")

	peer.Transfer = &clusterTransferRecord{Frozen: true}
	if err := saveClusterPeer(master, peer); err != nil {
		t.Fatal(err)
	}
	assertSnapshotGrowthRefused(t, master, vm.ID, "check cluster ownership and any authority transfer")
}

func TestSnapshotGrowthAuthorityUsesLiveMasterForMember(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.hosts[0], lab.hosts[1]
	vm := labSpec(labVMA, member.State.HostID)
	record := clusterVMRecord{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Spec: vm, State: "running", Epoch: 1}
	oldMasterVM := labOwnedVM(labVMB, master.State.HostID)
	oldMasterVM.State = "running"
	saveOwner := func() error {
		return saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: record, labVMB: oldMasterVM}})
	}
	if err := saveOwner(); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	replica := storedReplica(t, member)
	peer, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	peer.Membership = replica.Replica.Membership
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	records, _, _, err := localClusterVMRecords(member)
	if err != nil || records[vm.ID].HostID != member.State.HostID {
		t.Fatalf("fixture did not give member cached ownership: %v", err)
	}
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "op-move"}
	if err := saveOwner(); err != nil {
		t.Fatal(err)
	}
	assertSnapshotGrowthRefused(t, member, vm.ID, "settle pending VM operations")
	record.PendingMigration = nil
	if err := saveOwner(); err != nil {
		t.Fatal(err)
	}
	lab.drop(master.State.HostID, "POST:"+snapshotGrowthExecutionPath)
	assertSnapshotGrowthRefused(t, member, vm.ID, "VM "+vm.ID+" remains paused")
	lab.drop(master.State.HostID, "")
	recovered := false
	err = runSnapshotGrowthTestPass(context.Background(), member, func(_ context.Context, owner func(string) (protocol.VMCreateSpec, bool)) error {
		spec, ok := owner(vm.ID)
		if !ok || spec.ID != vm.ID {
			return errors.New("member did not get exact master authority")
		}
		state, err := loadClusterVMs(master)
		if err != nil {
			return err
		}
		record := state.VMs[vm.ID]
		if record.PendingSnapshotGrowth == "" || clusterVMMigrationBusy(record) == nil ||
			!snapshotGrowthBlocksVMAction(record, "snapshot-reserve") {
			return errors.New("native work did not have a durable master fence")
		}
		if result := ExecuteClusterTransfer(context.Background(), master, transferCommand("growth-handoff", "master-change", member.State.HostID, master.State.HostID)); result.Status != "succeeded" {
			return errors.New("master change failed: " + result.Error)
		}
		state, err = loadClusterVMs(member)
		if err != nil || state.VMs[vm.ID].PendingSnapshotGrowth != record.PendingSnapshotGrowth {
			return errors.New("new master lost the executing member's reservation")
		}
		if _, ok := owner(vm.ID); !ok {
			return errors.New("master transition revoked an active recovery")
		}
		recovered = true
		return nil
	})
	if err != nil || !recovered {
		t.Fatalf("member recovery did not complete: %v", err)
	}
	state, err := loadClusterVMs(member)
	if err != nil || state.VMs[vm.ID].PendingSnapshotGrowth != "" {
		t.Fatalf("new master did not release reservation: %v", err)
	}

	// A VM whose owner was demoted still runs on the same host and now reserves
	// through the peer path automatically.
	err = runSnapshotGrowthTestPass(context.Background(), master, func(_ context.Context, owner func(string) (protocol.VMCreateSpec, bool)) error {
		spec, ok := owner(labVMB)
		if !ok || spec.HostID != master.State.HostID {
			return errors.New("previous master could not obtain authority for its own VM")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotGrowthExecutionRejectsUnauthenticatedPeer(t *testing.T) {
	lab := newTransferLab(t, 0)
	reply := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, snapshotGrowthExecutionPath, nil)
	ClusterPeerHandler(lab.hosts[0]).ServeHTTP(reply, req)
	if reply.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated reservation returned %d", reply.Code)
	}
}

func TestUncertainGrowthDoesNotBlockIndependentMemberVM(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 1)
	master, member := lab.hosts[0], lab.hosts[1]
	first, second := labSpec(labVMA, member.State.HostID), labSpec(labVMB, member.State.HostID)
	first.Disks[0].StorageID = "first-san"
	second.Disks[0].StorageID = "second-san"
	state := clusterVMState{VMs: map[string]clusterVMRecord{}}
	for _, vm := range []protocol.VMCreateSpec{first, second} {
		state.VMs[vm.ID] = clusterVMRecord{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Spec: vm, State: "running", Epoch: 1}
	}
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	err := withSnapshotGrowthAuthority(ctx, member, func(_ context.Context, pending []string, owner func(string) (protocol.VMCreateSpec, bool), report func(string, vmhost.SnapshotGrowthOutcome)) error {
		if len(pending) != 0 {
			t.Fatalf("unexpected pending VM %s", pending)
		}
		if _, ok := owner(first.ID); !ok {
			t.Fatal("first VM was not granted authority")
		}
		report(first.ID, vmhost.SnapshotGrowthUncertain)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	receipts, err := loadSnapshotGrowthReceipts(member)
	if err != nil || receipts[first.ID] == nil {
		t.Fatalf("first reservation was lost: %v", err)
	}
	firstToken := receipts[first.ID].request.Token
	failed := errors.New("extension effects are still uncertain")
	err = withSnapshotGrowthAuthority(ctx, member, func(_ context.Context, pending []string, owner func(string) (protocol.VMCreateSpec, bool), report func(string, vmhost.SnapshotGrowthOutcome)) error {
		if !slices.Equal(pending, []string{first.ID}) {
			t.Fatalf("pending VMs = %v, want %s", pending, first.ID)
		}
		if _, ok := owner(first.ID); !ok {
			t.Fatal("the uncertain grant could not be replayed")
		}
		report(first.ID, vmhost.SnapshotGrowthUncertain)
		if _, ok := owner(second.ID); !ok {
			t.Fatal("the uncertain extension starved the independent VM")
		}
		both, err := loadSnapshotGrowthReceipts(member)
		if err != nil || both[first.ID] == nil || both[second.ID] == nil || both[first.ID].request.Token != firstToken {
			t.Fatalf("durable grants were not independent: %+v, %v", both, err)
		}
		report(second.ID, vmhost.SnapshotGrowthSettled)
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("tick lost the first VM's failure: %v", err)
	}
	state, err = loadClusterVMs(master)
	if err != nil || state.VMs[first.ID].PendingSnapshotGrowth != firstToken || state.VMs[second.ID].PendingSnapshotGrowth != "" {
		t.Fatalf("completed tick released the wrong growth grant: %+v, %v", state.VMs, err)
	}
}

func assertSnapshotGrowthRefused(t *testing.T, s *Store, id, reason string) {
	t.Helper()
	err := runSnapshotGrowthTestPass(context.Background(), s, func(_ context.Context, owner func(string) (protocol.VMCreateSpec, bool)) error {
		if _, ok := owner(id); ok {
			t.Fatal("native extension and resume would be authorized")
		}
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("expected %q, got %v", reason, err)
	}
}

func runSnapshotGrowthTestPass(ctx context.Context, s *Store, work func(context.Context, func(string) (protocol.VMCreateSpec, bool)) error) error {
	return withSnapshotGrowthAuthority(ctx, s, func(ctx context.Context, pending []string, owner func(string) (protocol.VMCreateSpec, bool), report func(string, vmhost.SnapshotGrowthOutcome)) error {
		if len(pending) != 0 {
			report(pending[0], vmhost.SnapshotGrowthWaiting)
		}
		var attempted string
		err := work(ctx, func(id string) (protocol.VMCreateSpec, bool) {
			attempted = id
			return owner(id)
		})
		if err == nil && attempted != "" {
			report(attempted, vmhost.SnapshotGrowthSettled)
		}
		return err
	})
}

func TestSnapshotGrowthReleaseAndReplayAcrossTakeover(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 2)
	master, owner, successor := lab.hosts[0], lab.hosts[1], lab.hosts[2]
	vm := labSpec(labVMA, owner.State.HostID)
	record := clusterVMRecord{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Spec: vm, State: "running", Epoch: 1}
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: record}}); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)

	for _, member := range []*Store{owner, successor} {
		peer := peerState(t, member)
		peer.Membership = storedReplica(t, member).Replica.Membership
		if err := saveClusterPeer(member, peer); err != nil {
			t.Fatal(err)
		}
	}

	receipt := func() snapshotGrowthExecution {
		t.Helper()
		var req snapshotGrowthExecution
		data, err := os.ReadFile(snapshotGrowthReceiptPath(owner, vm.ID))
		if err != nil || json.Unmarshal(data, &req) != nil {
			t.Fatalf("read member receipt: %v", err)
		}
		return req
	}
	pass := func(pending string, outcome vmhost.SnapshotGrowthOutcome, nativeErr error, afterGrant func()) error {
		return withSnapshotGrowthAuthority(ctx, owner, func(_ context.Context, active []string, authorize func(string) (protocol.VMCreateSpec, bool), report func(string, vmhost.SnapshotGrowthOutcome)) error {
			if len(active) == 0 && pending != "" || len(active) != 0 && !slices.Equal(active, []string{pending}) {
				t.Fatalf("pending VM = %q, want %q", active, pending)
			}
			if _, ok := authorize(vm.ID); !ok {
				return errors.New("grant could not be obtained")
			}
			if afterGrant != nil {
				afterGrant()
			}
			report(vm.ID, outcome)
			return nativeErr
		})
	}
	if err := pass("", vmhost.SnapshotGrowthUncertain, context.DeadlineExceeded, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout = %v", err)
	}
	a := receipt()
	if !a.valid() || a.Done {
		t.Fatalf("timed-out work lost its active grant: %+v", a)
	}
	assertVM := func(s *Store, pending string, sequence uint64, replica bool) {
		t.Helper()
		var vms clusterVMState
		var err error
		if replica {
			err = json.Unmarshal(storedReplica(t, s).Replica.VMs, &vms.VMs)
		} else {
			vms, err = loadClusterVMs(s)
		}
		r := vms.VMs[vm.ID]
		if err != nil || r.PendingSnapshotGrowth != pending || r.SnapshotGrowthReplay[owner.State.HostID] != sequence {
			t.Fatalf("growth record on %s: pending %q sequence %d, error %v", s.State.HostID, r.PendingSnapshotGrowth, r.SnapshotGrowthReplay[owner.State.HostID], err)
		}
	}
	assertVM(successor, a.Token, a.Sequence, true)
	if result := ExecuteClusterTransfer(ctx, master, transferCommand("growth-handoff", "master-change", successor.State.HostID, master.State.HostID)); result.Status != "succeeded" {
		t.Fatal(result.Error)
	}
	AdvanceClusterAuthorityTransfer(ctx, successor, 20*time.Second)
	if peerState(t, owner).Membership.MasterHostID != successor.State.HostID {
		t.Fatalf("owner still follows %s after handoff", peerState(t, owner).Membership.MasterHostID)
	}
	assertVM(successor, a.Token, a.Sequence, false)
	for _, failure := range []error{errors.New("partial lvextend"), errors.New("failed resume")} {
		if err := pass(vm.ID, vmhost.SnapshotGrowthUncertain, failure, nil); !errors.Is(err, failure) || receipt() != a {
			t.Fatalf("native failure changed grant: %v", err)
		}
	}
	if err := pass(vm.ID, vmhost.SnapshotGrowthSettled, nil, func() {
		lab.drop(master.State.HostID, "POST:!"+clusterReplicaPath)
	}); err == nil || !receipt().Done {
		t.Fatalf("release was acknowledged without replication: %v", err)
	}
	assertVM(successor, "", a.Sequence, false)
	assertVM(master, a.Token, a.Sequence, true)
	noop := func(context.Context, []string, func(string) (protocol.VMCreateSpec, bool), func(string, vmhost.SnapshotGrowthOutcome)) error {
		return nil
	}
	if err := withSnapshotGrowthAuthority(ctx, owner, noop); err == nil || !receipt().Done {
		t.Fatalf("release replay skipped replication: %v", err)
	}
	lab.drop(master.State.HostID, "")
	if err := withSnapshotGrowthAuthority(ctx, owner, func(_ context.Context, pending []string, _ func(string) (protocol.VMCreateSpec, bool), _ func(string, vmhost.SnapshotGrowthOutcome)) error {
		if len(pending) != 0 {
			t.Fatal("acknowledged release still pending")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(snapshotGrowthReceiptPath(owner, vm.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("replicated release left its receipt: %v", err)
	}
	assertVM(master, "", a.Sequence, true)
	if err := pass("", vmhost.SnapshotGrowthUncertain, nil, nil); err != nil {
		t.Fatal(err)
	}
	b := receipt()
	if b.Sequence <= a.Sequence || b.Token == a.Token {
		t.Fatalf("new grant reused old identity: %+v", b)
	}
	if _, err := requestSnapshotGrowthExecution(ctx, owner, a); err == nil {
		t.Fatal("old acquire accepted during B")
	}
	a.Done = true
	if _, err := requestSnapshotGrowthExecution(ctx, owner, a); err != nil {
		t.Fatal(err)
	}
	assertVM(successor, b.Token, b.Sequence, false)
	if err := pass(vm.ID, vmhost.SnapshotGrowthWriterGone, nil, nil); err != nil {
		t.Fatal(err)
	}
	assertVM(master, "", b.Sequence, true)
	if result := ExecuteClusterTransfer(ctx, successor, transferCommand("growth-return", "master-change", master.State.HostID, successor.State.HostID)); result.Status != "succeeded" {
		t.Fatal(result.Error)
	}
	AdvanceClusterAuthorityTransfer(ctx, master, 20*time.Second)
	if peerState(t, owner).Membership.MasterHostID != master.State.HostID {
		t.Fatalf("owner still follows %s after the second handoff", peerState(t, owner).Membership.MasterHostID)
	}
	a.Done = false
	if _, err := requestSnapshotGrowthExecution(ctx, owner, a); err == nil {
		t.Fatal("old acquire accepted by successor after B settled")
	}
	a.Done = true
	if _, err := requestSnapshotGrowthExecution(ctx, owner, a); err != nil {
		t.Fatal(err)
	}
	assertVM(master, "", b.Sequence, false)
}

func TestSnapshotGrowthSettlesExactCapacityPausedStart(t *testing.T) {
	for _, remote := range []bool{false, true} {
		t.Run(fmt.Sprintf("remote=%t", remote), func(t *testing.T) {
			ctx := context.Background()
			lab := newTransferLab(t, 1)
			master, owner := lab.hosts[0], lab.hosts[0]
			if remote {
				owner = lab.hosts[1]
			}
			pushReplicas(t, master)
			record := labOwnedVM(labVMA, owner.State.HostID)
			vm := record.Spec
			if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: record}}); err != nil {
				t.Fatal(err)
			}
			const operation = "start-before-master-ack"
			var permit string
			var epoch uint64
			if err := clusterVMRequestPeerBound(ctx, owner, vm.ID, "start", operation, 0, &permit, false, nil, &epoch); err != nil || permit == "" || epoch == 0 {
				t.Fatalf("start admission: epoch %d, %v", epoch, err)
			}
			digest, _, err := clusterVMRecoveryDigests(vm)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name     string
				evidence *vmhost.SnapshotGrowthStart
				admit    bool
			}{
				{"no verified writer", nil, false},
				{"wrong operation", &vmhost.SnapshotGrowthStart{OperationID: "previous-start", Epoch: epoch, SpecSHA256: digest}, false},
				{"wrong epoch", &vmhost.SnapshotGrowthStart{OperationID: operation, Epoch: epoch + 1, SpecSHA256: digest}, false},
				{"wrong definition", &vmhost.SnapshotGrowthStart{OperationID: operation, Epoch: epoch, SpecSHA256: strings.Repeat("a", 64)}, false},
				{"exact ENOSPC start", &vmhost.SnapshotGrowthStart{OperationID: operation, Epoch: epoch, SpecSHA256: digest}, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					setAgentSeam(t, &pausedSnapshotGrowthStart, func(_ context.Context, got *Store, id string) *vmhost.SnapshotGrowthStart {
						if got != owner || id != vm.ID {
							t.Fatalf("wrong evidence source: %s / %s", got.State.HostID, id)
						}
						return tc.evidence
					})
					err := withSnapshotGrowthAuthority(ctx, owner, func(_ context.Context, _ []string, authorize func(string) (protocol.VMCreateSpec, bool), report func(string, vmhost.SnapshotGrowthOutcome)) error {
						spec, admitted := authorize(vm.ID)
						state, err := loadClusterVMs(master)
						got := state.VMs[vm.ID]
						if err != nil || admitted != tc.admit ||
							(!admitted && (got.PendingStartOperationID != operation || got.State != "starting" || got.PendingSnapshotGrowth != "")) ||
							(admitted && (spec.ID != vm.ID || got.PendingStartOperationID != "" || got.State != "running" || remote && got.PendingSnapshotGrowth == "")) {
							t.Fatalf("admitted %v, state %+v, read %v", admitted, got, err)
						}
						report(vm.ID, vmhost.SnapshotGrowthWaiting)
						return nil
					})
					if tc.admit && err != nil {
						t.Fatal(err)
					}
				})
			}
		})
	}
}

func TestSnapshotGrowthPendingReceiptHasWorkBudgetAfterSlowDiscovery(t *testing.T) {
	ctx := context.Background()
	lab := newTransferLab(t, 1)
	master, member := lab.hosts[0], lab.hosts[1]
	record := labOwnedVM(labVMA, member.State.HostID)
	record.State = "running"
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{record.VMID: record}}); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	peer := peerState(t, member)
	peer.Membership = storedReplica(t, member).Replica.Membership
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	if err := withSnapshotGrowthAuthority(ctx, member, func(_ context.Context, _ []string, authorize func(string) (protocol.VMCreateSpec, bool), _ func(string, vmhost.SnapshotGrowthOutcome)) error {
		if _, ok := authorize(record.VMID); !ok {
			return errors.New("could not create the pending receipt")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(snapshotGrowthReceiptPath(member, record.VMID))
	if err != nil {
		t.Fatal(err)
	}

	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\n[ \"$3\" = list ] && exec /bin/sleep 10\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	discovered := make(chan struct{})
	// Keep discoveryBudget + peerDelay > workBudget so spending workBudget during discovery
	// still fails, while leaving enough headroom for the mTLS peer call under -race.
	const discoveryBudget, workBudget, peerDelay = 1500 * time.Millisecond, 3000 * time.Millisecond, 1600 * time.Millisecond
	lab.intercept.Store(func(host string, req *http.Request) {
		if host != master.State.HostID || req.URL.Path != snapshotGrowthExecutionPath {
			return
		}
		select {
		case <-discovered:
		default:
			t.Error("member contacted the master before discovery returned")
		}
		timer := time.NewTimer(peerDelay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-req.Context().Done():
		}
	})
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	var scanErr error
	var authorized bool
	err = runSnapshotGrowthPass(ctx, member, func(ctx context.Context) ([]string, error) {
		ids, err := engine.SnapshotGrowthPaused(ctx)
		scanErr = err
		if ctx.Err() != context.DeadlineExceeded {
			t.Errorf("discovery did not hit its own deadline: %v", ctx.Err())
		}
		close(discovered)
		return ids, err
	}, func(_ context.Context, paused, pending []string, authorize func(string) (protocol.VMCreateSpec, bool), report func(string, vmhost.SnapshotGrowthOutcome)) error {
		if len(paused) != 0 || !slices.Equal(pending, []string{record.VMID}) {
			t.Fatalf("paused %v, pending %v", paused, pending)
		}
		spec, ok := authorize(record.VMID)
		authorized = ok && spec.ID == record.VMID
		report(record.VMID, vmhost.SnapshotGrowthUncertain)
		return nil
	}, discoveryBudget, workBudget)
	if scanErr == nil || !errors.Is(err, scanErr) || !authorized {
		t.Fatalf("slow discovery spent the pending receipt budget: authorized=%v, error=%v", authorized, err)
	}
	after, err := os.ReadFile(snapshotGrowthReceiptPath(member, record.VMID))
	if err != nil || string(before) != string(after) {
		t.Fatalf("pending receipt identity changed after retry: %v", err)
	}
}
