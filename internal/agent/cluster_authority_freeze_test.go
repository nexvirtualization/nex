// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The freeze exists so that one authority generation names exactly one content. This is the
// table that proves it: it freezes the master, drives every entry point that can write a
// replicated section, and asserts the replica's content digest is byte-identical afterwards.
// A mutation that slips past the guard shows up here as a changed digest at a pinned
// generation, which is the drift that makes a hand-off carry content nobody acknowledged.

import (
	"context"
	"errors"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func frozenAuthorityDigest(t *testing.T, s *Store) string {
	t.Helper()
	_, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		t.Fatalf("building the replica: %v", err)
	}
	return digest
}

func TestAuthorityFreezeDetectsVMChangeAfterReplicaBuild(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("44444444-4444-4444-8444-444444444444", "master-1")
	state := clusterVMState{VMs: map[string]clusterVMRecord{
		spec.ID: {ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, Epoch: 1, State: "stopped", Spec: spec},
	}}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	builtVMs, err := clusterReplicaVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	state.VMs[spec.ID] = clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, Epoch: 2, State: "stopped", Spec: spec}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	matches, err := clusterAuthorityVMSectionMatches(builtVMs, state.VMs)
	if err != nil || matches {
		t.Fatalf("freeze accepted a VM section changed after replica build: matches=%v err=%v", matches, err)
	}
}

// startAuthorityMembershipFreeze starts a freeze and holds it inside the bond-authority capture,
// after the replica (and its membership) was built and before the final peer-locked check.
func startAuthorityMembershipFreeze(t *testing.T, master *Store) (context.Context, *clusterTransferRecord, <-chan error, <-chan struct{}, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	record := &clusterTransferRecord{OperationID: "membership-capture", Action: "promote", Role: "source", Stage: "freeze", TargetHostID: "member-1"}
	bondEntered := armAuthorityLockHook(t, &beforeClusterBondAuthorityLock)
	clusterBondOutcomeMu.Lock()
	release := sync.OnceFunc(clusterBondOutcomeMu.Unlock)
	completed := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		completed <- freezeClusterAuthority(master, record)
	}()
	t.Cleanup(func() {
		release()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("membership freeze did not stop")
		}
		cancel()
	})
	waitForAuthorityLockHook(t, ctx, bondEntered, "ClusterBondAuthority")
	return ctx, record, completed, bondEntered, release
}

func finishAuthorityMembershipFreeze(t *testing.T, ctx context.Context, completed <-chan error) error {
	t.Helper()
	select {
	case err := <-completed:
		return err
	case <-ctx.Done():
		t.Fatal("membership freeze did not complete")
		return ctx.Err()
	}
}

func requireFrozenMembership(t *testing.T, master *Store, record *clusterTransferRecord) {
	t.Helper()
	peer := peerState(t, master)
	if peer.Transfer == nil || !peer.Transfer.Frozen || peer.Transfer.Stage != "replicate" || peer.AuthorityGeneration != record.AuthorityGeneration {
		t.Fatalf("freeze did not pin authority: %#v", peer.Transfer)
	}
	replica, digest, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(replica.Membership, peer.Membership) || peer.AuthorityDigest != digest {
		t.Fatal("freeze pinned authority that does not include the committed membership")
	}
}

// An endpoint advertisement or a maintenance change keeps the membership generation, so the
// final freeze check must compare the whole membership, not just the number and digest.
func TestAuthorityFreezeBindsCapturedMembership(t *testing.T) {
	for _, change := range []string{"stable", "endpoint", "maintenance"} {
		t.Run(change, func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			ctx, record, completed, _, release := startAuthorityMembershipFreeze(t, master)
			before := peerState(t, master).Membership
			var maintenance <-chan protocol.Result
			switch change {
			case "endpoint":
				if err := AdvertiseClusterPeerOrigin(ctx, member, lab.origin["master-1"]); err != nil {
					t.Fatalf("authenticated advertisement during capture: %v", err)
				}
			case "maintenance":
				result := make(chan protocol.Result, 1)
				maintenance = result
				go func() {
					result <- ExecuteClusterMaintenance(master, maintenanceCommand("master-1", "member-1", true, before.Generation))
				}()
				for !memberRecord(t, master, "member-1").Maintenance {
					if ctx.Err() != nil {
						t.Fatal("maintenance was not committed after capture")
					}
					runtime.Gosched()
				}
			}
			after := peerState(t, master).Membership
			if after.Generation != before.Generation || change != "stable" && reflect.DeepEqual(before, after) {
				t.Fatal("fixture did not commit an unchanged-generation membership change")
			}
			release()
			if err := finishAuthorityMembershipFreeze(t, ctx, completed); err != nil {
				t.Fatal(err)
			}
			if maintenance != nil {
				select {
				case result := <-maintenance:
					if result.Status != "succeeded" {
						t.Fatalf("maintenance failed: %#v", result)
					}
				case <-ctx.Done():
					t.Fatal("maintenance publication did not finish")
				}
			}
			requireFrozenMembership(t, master, record)
		})
	}
}

func TestAuthorityFreezeMembershipChangesExhaustRetries(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	vmEntered := armAuthorityLockHook(t, &beforeFreezeClusterAuthorityVMLock)
	ctx, record, completed, bondEntered, release := startAuthorityMembershipFreeze(t, master)
	generation := peerState(t, master).Membership.Generation
	for attempt := 0; attempt < 3; attempt++ {
		origin := lab.origin["master-1"]
		if attempt == 1 {
			origin = lab.origin["member-1"]
		}
		if err := AdvertiseClusterPeerOrigin(ctx, member, origin); err != nil {
			t.Fatal(err)
		}
		clusterVMMu.Lock()
		releaseVM := sync.OnceFunc(clusterVMMu.Unlock)
		t.Cleanup(releaseVM)
		release()
		waitForAuthorityLockHook(t, ctx, vmEntered, "freezeClusterAuthority")
		clusterBondOutcomeMu.Lock()
		release = sync.OnceFunc(clusterBondOutcomeMu.Unlock)
		t.Cleanup(release)
		releaseVM()
		if attempt < 2 {
			waitForAuthorityLockHook(t, ctx, bondEntered, "ClusterBondAuthority")
		}
	}
	if err := finishAuthorityMembershipFreeze(t, ctx, completed); err == nil || !strings.Contains(err.Error(), "kept changing") {
		t.Fatalf("membership churn did not refuse after bounded retries: %v", err)
	}
	peer := peerState(t, master)
	if record.Frozen || record.Stage != "freeze" || peer.Transfer != nil && peer.Transfer.Frozen || peer.Membership.Generation != generation {
		t.Fatal("membership churn left durable frozen authority or changed membership generation")
	}
	release()
	if err := freezeClusterAuthority(master, record); err != nil {
		t.Fatalf("stable retry after membership churn: %v", err)
	}
	requireFrozenMembership(t, master, record)
}

// freezeLabAuthority drives the transfer machine far enough to persist the freeze, with the
// target unreachable so nothing else moves.
func freezeLabAuthority(t *testing.T, lab *transferLab, operation string) *Store {
	t.Helper()
	master := lab.host("master-1")
	lab.drop("member-1", "!*")
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand(operation, "master-change", "member-1", "master-1"))
	if result.Status == "succeeded" {
		t.Fatalf("the transfer completed with an unreachable target: %#v", result)
	}
	record, err := loadClusterTransfer(master)
	if err != nil || record == nil || !record.Frozen {
		t.Fatalf("authority was not frozen: %#v (%v)", record, err)
	}
	return master
}

// Every write to every replicated section, while the authority is frozen.
func TestFrozenAuthorityContentDigestNeverMoves(t *testing.T) {
	vmID := "44444444-4444-4444-8444-444444444444"
	other := "55555555-5555-4555-8555-555555555555"
	cases := []struct {
		section string
		mutate  func(t *testing.T, lab *transferLab, master *Store)
	}{
		{"vms/placement", func(t *testing.T, lab *transferLab, master *Store) {
			_ = clusterVMLocal(master, vmID, "define", nil, true, clusterVMTestSpec(vmID, "master-1"), nil)
		}},
		{"vms/start", func(t *testing.T, lab *transferLab, master *Store) {
			permit := ""
			_ = clusterVMLocal(master, vmID, "start", &permit, false, nil, nil)
		}},
		{"vms/peer-inventory", func(t *testing.T, lab *transferLab, master *Store) {
			// The member's routine inventory publish, which seeds and prunes owner records.
			membership, err := Membership(master)
			if err != nil {
				t.Fatal(err)
			}
			spec := *clusterVMTestSpec(other, "member-1")
			spec.ClusterID = "cluster-1"
			_ = recordClusterVMInventory(master, membership, clusterVMInventory{
				HostID: "member-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{spec},
				Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{other: "shut off"},
				ObservedAt: time.Now().UTC(),
			})
		}},
		{"vms/peer-prune", func(t *testing.T, lab *transferLab, master *Store) {
			// A member reporting its own delete tombstone prunes the owner record, which is
			// a write to the replicated vms section even when nothing else seeds.
			membership, err := Membership(master)
			if err != nil {
				t.Fatal(err)
			}
			_ = recordClusterVMInventory(master, membership, clusterVMInventory{
				HostID: "member-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{},
				Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{},
				Deleted: []string{other}, ObservedAt: time.Now().UTC(),
			})
		}},
		{"vms/own-inventory", func(t *testing.T, lab *transferLab, master *Store) {
			_ = PublishClusterVMInventory(context.Background(), master)
		}},
		{"membership/maintenance", func(t *testing.T, lab *transferLab, master *Store) {
			_ = ExecuteClusterMaintenance(master, protocol.Command{OperationID: "op-drain", Kind: "cluster-maintenance", Cluster: &protocol.ClusterCommand{
				RequestID: "r-drain", Action: "maintenance", MemberHostID: "member-1", Enabled: true,
				Membership: protocol.ClusterMembership{MasterHostID: "master-1"},
			}})
		}},
		{"membership/join", func(t *testing.T, lab *transferLab, master *Store) {
			_, _ = CreateClusterJoinInvitation(master, lab.origin["master-1"], "member-9")
		}},
		{"storage+networks+media/registry", func(t *testing.T, lab *transferLab, master *Store) {
			for _, kind := range []string{"storage-register", "network-register", "media-remove", "iso-import", "storage-detach"} {
				if err := clusterRegistryCommandWritable(master, protocol.Command{Kind: kind}); err == nil {
					t.Fatalf("the managed worker would have performed %q during a freeze", kind)
				}
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.section, func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master := lab.host("master-1")
			writeClusterVMRecord(t, master, labVM("cluster-1", vmID, "master-1"))
			writeClusterVMRecord(t, master, labVM("cluster-1", other, "member-1"))
			writeAppliedClusterStorage(t, master, labSharedStorage(t))
			freezeLabAuthority(t, lab, "op-freeze")
			before := frozenAuthorityDigest(t, master)
			tc.mutate(t, lab, master)
			if after := frozenAuthorityDigest(t, master); after != before {
				t.Fatalf("a frozen authority's content changed: %s then %s", before, after)
			}
		})
	}
}

// A prune or seed a freeze refused is deferred, not dropped: the inventory snapshot is still
// durable, and the owner records settle from it once the transfer is over.
func TestOwnerRecordsSettleAfterTheFreezeEnds(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec("66666666-6666-4666-8666-666666666666", "member-1")
	spec.ClusterID = "cluster-1"
	inventory := clusterVMInventory{
		HostID: "member-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{spec},
		Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{spec.ID: "shut off"},
		ObservedAt: time.Now().UTC(),
	}
	freezeLabAuthority(t, lab, "op-defer")
	if err = recordClusterVMInventory(master, membership, inventory); !errors.Is(err, errClusterVMOwnersDeferred) {
		t.Fatalf("a frozen authority answered the publication with %v", err)
	}
	if _, ok := clusterVMRecords(t, master)[spec.ID]; ok {
		t.Fatal("a frozen authority seeded an owner record")
	}
	// The snapshot itself is durable, so nothing is lost by the refusal.
	clusterVMMu.Lock()
	state, loadErr := loadClusterVMs(master)
	clusterVMMu.Unlock()
	if loadErr != nil || state.Inventory["member-1"].Generation != membership.Generation {
		t.Fatalf("the inventory snapshot was refused as well: %#v (%v)", state.Inventory, loadErr)
	}
	// End the transfer; the same publication now settles.
	record, err := loadClusterTransfer(master)
	if err != nil || record == nil {
		t.Fatal(err)
	}
	record.Stage, record.Frozen, record.Status = "aborted", false, "failed"
	if err = saveClusterTransfer(master, record); err != nil {
		t.Fatal(err)
	}
	// The master's own snapshot completes the generation, as it does in a running cluster.
	if err = recordClusterVMInventory(master, membership, clusterVMInventory{
		HostID: "master-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{},
		Storage: map[string]protocol.StorageIdentity{}, Observed: map[string]string{}, ObservedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("the master's own snapshot after the freeze: %v", err)
	}
	if err = recordClusterVMInventory(master, membership, inventory); err != nil {
		t.Fatalf("settling after the freeze: %v", err)
	}
	if _, ok := clusterVMRecords(t, master)[spec.ID]; !ok {
		t.Fatal("the owner record never settled after the transfer ended")
	}
}

// Advertising a member endpoint writes membership, so the authority freeze applies.
func TestFrozenAuthorityRefusesAdvertisedEndpoints(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	freezeLabAuthority(t, lab, "op-advertise")
	lab.drop("member-1", "")
	before := frozenAuthorityDigest(t, master)
	moved := strings.TrimRight(lab.origin["member-1"], "/") + ":0"
	if err := AdvertiseClusterPeerOrigin(context.Background(), member, lab.origin["member-1"]); err == nil {
		t.Fatal("a frozen master accepted an advertised endpoint")
	}
	if after := frozenAuthorityDigest(t, master); after != before {
		t.Fatalf("an advertised endpoint changed a frozen authority: %s then %s", before, after)
	}
	_ = moved
	// Deferred, not dropped: the member keeps the advertisement pending and the same call
	// lands once the transfer is over.
	record, err := loadClusterTransfer(master)
	if err != nil || record == nil {
		t.Fatal(err)
	}
	if peerState(t, member).PendingPeerOrigin == "" {
		t.Fatal("the refused advertisement was dropped instead of retained")
	}
	record.Stage, record.Frozen, record.Status = "aborted", false, "failed"
	if err = saveClusterTransfer(master, record); err != nil {
		t.Fatal(err)
	}
	if err = RetryClusterPeerOrigin(context.Background(), member); err != nil {
		t.Fatalf("advertising after the freeze: %v", err)
	}
}
