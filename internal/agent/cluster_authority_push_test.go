// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestClusterAuthorityPushNumbersBackupSnapshotBeforeNextCommit(t *testing.T) {
	s := seedBackupMaster(t)
	previous := advanceClusterAuthorityGenerationForPush
	entered := make(chan string, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unpause := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() {
		unpause()
		advanceClusterAuthorityGenerationForPush = previous
	}()
	advanceClusterAuthorityGenerationForPush = func(store *Store, digest string) (uint64, error) {
		entered <- digest
		<-release
		return previous(store, digest)
	}
	pushDone := make(chan error, 1)
	go func() { pushDone <- PushClusterAuthorityReplicas(context.Background(), s, time.Second) }()
	var snapshotDigest string
	select {
	case snapshotDigest = <-entered:
	case <-time.After(time.Minute):
		t.Fatal("authority push did not reach generation advance")
	}
	// The push must hold the backup authority lock until the snapshot is numbered.
	if clusterBackupAuthorityMu.TryLock() {
		clusterBackupAuthorityMu.Unlock()
		t.Fatal("backup metadata could commit before snapshot generation")
	}
	unpause()
	if err := <-pushDone; err != nil {
		t.Fatal(err)
	}
	clusterBackupAuthorityMu.Lock()
	err := saveClusterBackupMetadataReceipt(s, protocol.BackupMetadataReceipt{
		OperationID: "receipt-after-snapshot", Kind: "backup-policy-upsert",
		IntentSHA256: fmt.Sprintf("%064x", 1), Status: "succeeded", ObservedAt: time.Now().UTC(),
	})
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_, numberedDigest, err := ClusterAuthorityGeneration(s)
	if err != nil || numberedDigest != snapshotDigest {
		t.Fatalf("numbered digest = %q, snapshot digest = %q: %v", numberedDigest, snapshotDigest, err)
	}
	_, currentDigest, err := buildClusterAuthorityReplica(s)
	if err != nil || currentDigest == snapshotDigest {
		t.Fatalf("backup commit did not change the authority digest: %v", err)
	}
}

// A join commits membership and then adopts the joining host's bonds without a lock capture
// shares, so a capture that read membership before the commit must not number later bonds.
func TestClusterAuthorityPushRefusesMembershipChangedDuringCapture(t *testing.T) {
	store := seedBackupMaster(t)
	before, err := Membership(store)
	if err != nil {
		t.Fatal(err)
	}
	bondEntered := armAuthorityLockHook(t, &beforeClusterBondAuthorityLock)
	clusterBondOutcomeMu.Lock()
	release := sync.OnceFunc(clusterBondOutcomeMu.Unlock)
	defer release()
	completed := make(chan error, 1)
	go func() {
		_, _, captureErr := numberClusterAuthorityReplicaForPush(context.Background(), store, time.Second)
		completed <- captureErr
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	waitForAuthorityLockHook(t, ctx, bondEntered, "ClusterBondAuthority")
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(store)
	if err == nil {
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
		err = saveClusterPeer(store, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case err = <-completed:
	case <-ctx.Done():
		t.Fatal("numbering did not finish", ctx.Err())
	}
	if generation, _, _ := ClusterAuthorityGeneration(store); err == nil || generation != 0 {
		t.Fatalf("numbered membership generation %d after it changed: generation=%d err=%v", before.Generation, generation, err)
	}
	next, _, err := numberClusterAuthorityReplicaForPush(ctx, store, time.Second)
	if err != nil || next.Generation == 0 || next.Membership.Generation != before.Generation+1 {
		t.Fatal("stable retry did not number the current membership", err)
	}
}

// A membership observation that lands during a capture (a lease generation, a join commit) must
// not fail the whole push: the next pass captures the new membership.
func TestClusterAuthorityPushRecapturesWhenMembershipMovesDuringCapture(t *testing.T) {
	store := seedBackupMaster(t)
	before, err := Membership(store)
	if err != nil {
		t.Fatal(err)
	}
	bondEntered := armAuthorityLockHook(t, &beforeClusterBondAuthorityLock)
	clusterBondOutcomeMu.Lock()
	release := sync.OnceFunc(clusterBondOutcomeMu.Unlock)
	defer release()
	completed := make(chan error, 1)
	go func() { completed <- PushClusterAuthorityReplicas(context.Background(), store, time.Second) }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	waitForAuthorityLockHook(t, ctx, bondEntered, "ClusterBondAuthority")
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(store)
	if err == nil {
		state.Membership.Generation++
		for i := range state.Membership.Members {
			state.Membership.Members[i].Generation = state.Membership.Generation
		}
		err = saveClusterPeer(store, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	release()
	select {
	case err = <-completed:
	case <-ctx.Done():
		t.Fatal("push did not finish", ctx.Err())
	}
	if err != nil {
		t.Fatalf("a membership change during capture failed the push: %v", err)
	}
	if now, err := Membership(store); err != nil || now.Generation != before.Generation+1 {
		t.Fatalf("membership = %+v, %v", now, err)
	}
}

// Removal reservation checks VM references and writes its marker in one VM hold, so a capture
// that numbers a VM still referencing media must not pair it with a later removal marker.
func TestClusterAuthorityPushCapturesResourceMarkersWithVMs(t *testing.T) {
	store := seedBackupMaster(t)
	vm := *clusterVMTestSpec("vm-1", store.State.HostID)
	vm.MediaID = "iso-1"
	save := func(vm protocol.VMCreateSpec) {
		t.Helper()
		if err := saveClusterVMs(store, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm}}}); err != nil {
			t.Fatal(err)
		}
	}
	save(vm)
	storageEntered := armAuthorityLockHook(t, &beforeClusterReplicaStorageLock)
	clusterStorageMu.Lock()
	release := sync.OnceFunc(clusterStorageMu.Unlock)
	defer release()
	completed := make(chan protocol.ClusterAuthorityReplica, 1)
	go func() {
		replica, _, _ := buildClusterAuthorityReplica(store)
		completed <- replica
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	waitForAuthorityLockHook(t, ctx, storageEntered, "clusterReplicaStorageAuthority")
	// Removal's VM check and marker share one VM hold. A capture that already read the VMs
	// and has yet to read the markers leaves the hold free for the writer; one that reads
	// both in its own hold keeps the writer out, so the writer never gets in here.
	if clusterVMMu.TryLock() {
		vm.MediaID = ""
		save(vm)
		state, err := loadClusterStorage(store)
		if err == nil {
			state.Mutations[clusterResourceMutationKey("media", "iso-1")] = "remove-iso-1"
			err = saveClusterStorage(store, state)
		}
		clusterVMMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	release()
	var replica protocol.ClusterAuthorityReplica
	select {
	case replica = <-completed:
	case <-ctx.Done():
		t.Fatal("capture did not finish", ctx.Err())
	}
	if len(replica.VMs) == 0 {
		t.Fatal("capture failed")
	}
	if strings.Contains(string(replica.VMs), "iso-1") && len(replica.ResourceMutations) != 0 {
		t.Fatal("captured a VM referencing media beside a pending removal of that media")
	}
}

// A bond network parent completes after its VLAN child registers, so a capture reading
// networks before parents could number a completed parent whose network is absent.
func TestClusterAuthorityPushCapturesCompletedBondNetworkWithItsNetwork(t *testing.T) {
	store := seedBackupMaster(t)
	membership, err := Membership(store)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: store.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	raw := protocol.BondNetworkRequest{OperationID: "parent-1", ClusterID: store.State.ClusterID, HostID: store.State.HostID, Bond: protocol.Bond{ClusterID: store.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}, Network: protocol.NetworkRegistration{ClusterID: store.State.ClusterID, HostID: store.State.HostID, Name: "Guests", Kind: "vlan", VLAN: 10}}
	allocated, err := normalizeBondCreate(protocol.BondRequest{OperationID: bondNetworkChild(raw.OperationID, "bond"), HostID: store.State.HostID, Action: "create", Bond: raw.Bond}, membership)
	if err != nil {
		t.Fatal(err)
	}
	network := raw.Network
	network.ID, network.OperationID, network.Generation = "network-"+bondNetworkChild(raw.OperationID, "network-id")[:32], bondNetworkChild(raw.OperationID, "network"), 1
	network.Uplink = allocated.Bond.Bindings[0].Device
	network.Source = protocol.GuestBridge(network.Uplink, network.VLAN)
	operation := protocol.BondNetworkOperation{OperationID: raw.OperationID, ClusterID: raw.ClusterID, HostID: raw.HostID, Revision: 2, Stage: "network", Status: "needs_attention", BondID: allocated.Bond.ID, Bond: &allocated.Bond, NetworkID: network.ID, Network: &network, ObservedAt: time.Now().UTC()}
	if err := saveBondNetworkRecords(store, []bondNetworkRecord{{Request: raw, Operation: operation, ReservedGrowthBytes: bondNetworkReservedGrowth}}); err != nil {
		t.Fatal(err)
	}
	bondEntered := armAuthorityLockHook(t, &beforeClusterBondAuthorityLock)
	clusterBondOutcomeMu.Lock()
	release := sync.OnceFunc(clusterBondOutcomeMu.Unlock)
	defer release()
	type captured struct {
		generation uint64
		networks   []protocol.NetworkRegistration
		operations json.RawMessage
	}
	completed := make(chan captured, 1)
	go func() {
		replica, _, _ := numberClusterAuthorityReplicaForPush(context.Background(), store, time.Second)
		completed <- captured{replica.Generation, replica.Networks, replica.BondNetworkOperations}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	waitForAuthorityLockHook(t, ctx, bondEntered, "ClusterBondAuthority")
	// ReconcileBondNetworks registers the child, then saves the parent completed.
	writeAppliedClusterNetwork(t, store, network)
	operation.Stage, operation.Status, operation.Revision = "completed", "succeeded", 3
	if err := saveBondNetworkRecords(store, []bondNetworkRecord{{Request: raw, Operation: operation, ReservedGrowthBytes: bondNetworkReservedGrowth}}); err != nil {
		t.Fatal(err)
	}
	release()
	var result captured
	select {
	case result = <-completed:
	case <-ctx.Done():
		t.Fatal("numbering did not finish", ctx.Err())
	}
	if result.generation == 0 {
		t.Fatal("capture was not numbered")
	}
	parents, err := decodeBondNetworkRecords(result.operations)
	if err != nil {
		t.Fatal(err)
	}
	for _, parent := range parents {
		present := slices.ContainsFunc(result.networks, func(n protocol.NetworkRegistration) bool { return n.ID == parent.Operation.NetworkID })
		if parent.Operation.Stage == "completed" && !present {
			t.Fatal("numbered a completed bond network parent without its network")
		}
	}
}

// Storage-lease preparation can hang on a mount that ctx cannot interrupt, so it must run
// before the backup authority lock is taken.
func TestClusterAuthorityPushPreparesStorageLeaseOutsideBackupLock(t *testing.T) {
	s := seedBackupMaster(t)
	previous := prepareClusterStorageLeaseForPush
	t.Cleanup(func() { prepareClusterStorageLeaseForPush = previous })
	prepared := false
	prepareClusterStorageLeaseForPush = func(context.Context, *Store) error {
		prepared = true
		if !clusterBackupAuthorityMu.TryLock() {
			return errors.New("storage lease preparation ran under the backup authority lock")
		}
		clusterBackupAuthorityMu.Unlock()
		return nil
	}
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	if !prepared {
		t.Fatal("storage lease was not prepared")
	}
}

// Only one push per store waits for the backup lock: the others are turned away at once, and
// the waiting one gives up when its context ends, so a writer stuck in the lock leaves no
// queue of blocked pushes behind the probe ticks.
func TestClusterAuthorityPushWaitsForBackupLockWithoutQueueing(t *testing.T) {
	s := seedBackupMaster(t)
	clusterBackupAuthorityMu.Lock()
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			clusterBackupAuthorityMu.Unlock()
		}
	}
	defer unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	waiting := make(chan error, 1)
	go func() { waiting <- PushClusterAuthorityReplicas(ctx, s, time.Minute) }()
	deadline := time.Now().Add(time.Minute)
	for {
		clusterReplicaMu.Lock()
		inFlight := clusterReplicaPushing[s.dir]
		clusterReplicaMu.Unlock()
		if inFlight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("push never started")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); !errors.Is(err, errClusterAuthorityReplicaBusy) {
		t.Fatalf("a second push queued behind the first: %v", err)
	}
	cancel()
	select {
	case err := <-waiting:
		if err == nil {
			t.Fatal("cancelled push reported success without the lock")
		}
	case <-time.After(time.Minute):
		t.Fatal("push kept waiting for the backup lock after its context ended")
	}
	unlock()
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); err != nil {
		t.Fatalf("push after the lock was released: %v", err)
	}
}

// An unchanged authority is not re-read in full on every tick, and a failed push makes the next
// one verify the whole root again and restage what is wrong.
func TestClusterAuthorityPushRestagesAfterFailureNotOnEveryTick(t *testing.T) {
	s := seedBackupMaster(t)
	seedLargeBackupRuns(t, s, 3)
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	replica, _, err := buildClusterAuthorityReplica(s)
	if err != nil || replica.BackupManifest == nil {
		t.Fatalf("manifest = %#v %v", replica.BackupManifest, err)
	}
	manifest := replica.BackupManifest
	page := clusterBackupPageFile(s, manifest.SHA256, 0)
	good, err := os.ReadFile(page)
	if err != nil {
		t.Fatal(err)
	}
	rotten := append([]byte(nil), good...)
	rotten[len(rotten)-1] ^= 1 // same size, so only a full read notices
	if err := os.WriteFile(page, rotten, 0600); err != nil {
		t.Fatal(err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(page); string(after) != string(rotten) {
		t.Fatal("an unchanged root was re-read and restaged on a quiet tick")
	}
	forgetStagedClusterBackupRoot(s) // what a refused or unreadable push does
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(page); string(after) != string(good) {
		t.Fatal("the staged root was not verified and restaged after a failed push")
	}
}

// A member that keeps answering costs no peer-state read: a silence planted behind the cache is
// not seen, while a failed push records one and an answer after it, or after a restart empties
// the cache, ends it.
func TestAnsweredMemberReadsNoPeerStateUntilItGoesSilent(t *testing.T) {
	s := testStore(t)
	silent := func() bool { _, ok := peerState(t, s).SilentSince["member-1"]; return ok }
	plant := func() {
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		state, err := loadClusterPeer(s)
		if err == nil {
			state.SilentSince = map[string]clusterMemberSilence{"member-1": {Since: time.Now(), Last: time.Now()}}
			err = saveClusterPeer(s, state)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	noteClusterReplicaAnswered(s, "member-1", true)
	plant()
	noteClusterReplicaAnswered(s, "member-1", true)
	if !silent() {
		t.Fatal("an answer read the peer state again although the member was already known to answer")
	}
	clusterPeerMu.Lock()
	delete(clusterReplicaAnswering, s.dir) // A restart.
	clusterPeerMu.Unlock()
	noteClusterReplicaAnswered(s, "member-1", true)
	if silent() {
		t.Fatal("the recorded silence survived an answer after a restart")
	}
	noteClusterReplicaAnswered(s, "member-1", false)
	if !silent() {
		t.Fatal("an unanswered push was not recorded")
	}
	noteClusterReplicaAnswered(s, "member-1", true)
	if silent() {
		t.Fatal("an answer did not end the recorded silence")
	}
}
