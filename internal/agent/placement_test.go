// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestPlacementErrorIsBoundedAndSingleLine(t *testing.T) {
	if got := placementError(errors.New("virsh failed:\nerror: disk has no space\r\n")); got != "virsh failed: error: disk has no space" {
		t.Fatalf("placement error %q lost its reason", got)
	}
	if got := peerRefusal("disk has no space\nsecret"); got != "selected host placement check failed" {
		t.Fatalf("unsafe peer refusal %q", got)
	}
	if got := placementError(errors.New(strings.Repeat("x", 300))); len(got) != placementErrorLimit {
		t.Fatalf("placement error length %d", len(got))
	}
}

// A member that has not applied a VM's cluster storage yet refuses its placement by the storage's
// name and says what to do, as the master does.
func TestPlacementNamesUnappliedClusterStorage(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	clusterReplicaMu.Lock()
	stored, err := loadClusterReplicaUnchecked(member)
	if err == nil {
		stored.Replica.Storage = append(stored.Replica.Storage, protocol.StorageRegistration{ID: "share-1", Name: "Shared VMs", Kind: protocol.StorageKindNFS,
			Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export"}}})
		err = saveClusterReplica(member, *stored)
	}
	clusterReplicaMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(member)
	if err != nil {
		t.Fatal(err)
	}
	place := func(storageID string) error {
		vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
		vm.ClusterID, vm.Disks[0].StorageID = member.State.ClusterID, storageID
		_, err := localClusterVMPlacement(context.Background(), member, membership.Generation, "op-place", protocol.Command{OperationID: "op-place", Kind: "vm-create", VM: vm})
		return err
	}
	if err, want := place("share-1"), "Storage Shared VMs takes VMs once every host can use it; try again shortly, or check its access on each host"; err == nil || err.Error() != want {
		t.Fatalf("placement on unapplied cluster storage = %v, want %q", err, want)
	}
	if err := place("local-elsewhere"); err == nil || err.Error() != "storage is not registered on this host" {
		t.Fatalf("placement on storage the cluster does not share = %v", err)
	}
}

func TestClusterPlacementPeerBindsExactReplayToCurrentMember(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	member.State.ClusterID = master.State.ClusterID
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
	vm.ClusterID = master.State.ClusterID
	command := protocol.Command{OperationID: "placement-replay", Kind: "vm-create", VM: vm}
	dir := filepath.Join(member.dir, vmhost.JournalDir)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: command.OperationID, Status: "needs_attention"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, command.OperationID+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	var selected protocol.ClusterMember
	for _, candidate := range membership.Members {
		if candidate.HostID == member.State.HostID {
			selected = candidate
		}
	}
	reply, err := clusterVMPlacement(context.Background(), master, membership, selected, command)
	if err != nil || !reply.Accepted || !reply.Replay || reply.OperationID != command.OperationID || reply.VMID != vm.ID || !reflect.DeepEqual(reply.VM, *vm) {
		t.Fatalf("placement replay = %+v, %v", reply, err)
	}
	changed := *vm
	changed.Name = "different"
	if _, err = clusterVMPlacement(context.Background(), master, membership, selected, protocol.Command{OperationID: command.OperationID, Kind: command.Kind, VM: &changed}); err == nil {
		t.Fatal("same operation accepted different placement definition")
	}
}

// The master must be able to decode a member's validation error. A plain-text
// refusal loses the field name on the way back to the operator.
func TestClusterPlacementRefusalNamesTheInvalidField(t *testing.T) {
	master, member, _, _ := cpuPeerPair(t)
	member.State.ClusterID = master.State.ClusterID
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
	vm.ClusterID = master.State.ClusterID
	// Creation requires revision zero.
	vm.Revision = 7
	command := protocol.Command{OperationID: "placement-invalid", Kind: "vm-create", VM: vm}

	direct := placementCommandError(command)
	if direct == nil {
		t.Fatal("an invalid definition was accepted by the placement validator")
	}
	if strings.TrimSpace(direct.Error()) == "" {
		t.Fatal("the placement validator gave an empty reason")
	}

	var selected protocol.ClusterMember
	for _, candidate := range membership.Members {
		if candidate.HostID == member.State.HostID {
			selected = candidate
		}
	}
	_, err = clusterVMPlacement(context.Background(), master, membership, selected, command)
	if err == nil {
		t.Fatal("an invalid definition was placed on a member")
	}
	// The whole point: the member's reason has to survive the peer hop.
	if strings.Contains(err.Error(), "refused placement observation") {
		t.Fatalf("member refusal lost its reason across the peer hop: %v", err)
	}
	if !strings.Contains(err.Error(), "revision") {
		t.Fatalf("member refusal does not name the invalid field: %v", err)
	}
}

func TestClusterPlacementRejectsUnauthenticatedCaller(t *testing.T) {
	_, _, _, memberServer := cpuPeerPair(t)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer client.CloseIdleConnections()
	response, err := client.Post(memberServer.URL+clusterPlacementPath, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated placement status %d", response.StatusCode)
	}
}

func TestManagedWorkerKeepsExactPlacementReplayAmbiguousWhenMasterIsOffline(t *testing.T) {
	master, member, masterServer, _ := cpuPeerPair(t)
	member.State.ClusterID = master.State.ClusterID
	membership, err := Membership(member)
	if err != nil || membership.MasterHostID != master.State.HostID {
		t.Fatalf("member membership = %+v, %v", membership, err)
	}
	masterServer.Close() // The existing journal must not become a new definite failure on outage.
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
	vm.ClusterID = master.State.ClusterID
	command := protocol.Command{OperationID: "placement-offline-replay", Kind: "vm-create", VM: vm}
	dir := filepath.Join(member.dir, vmhost.JournalDir)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: command.OperationID, Status: "needs_attention", Error: "interrupted"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, command.OperationID+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	commands := make(chan protocol.Command, 1)
	results := make(chan managedCompletion, 1)
	done := make(chan struct{})
	go func() { defer close(done); managedWorker(ctx, member.dir, member.State, commands, results) }()
	commands <- command
	select {
	case completion := <-results:
		if completion.err != nil || completion.result.Status != "needs_attention" || completion.result.Error == "" {
			t.Fatalf("offline exact replay = %+v", completion)
		}
	case <-time.After(time.Minute):
		t.Fatal("worker did not settle exact replay")
	}
	cancel()
	<-done
}

func placementMembership(t *testing.T, s *Store, generation uint64) protocol.ClusterMembership {
	t.Helper()
	membership := protocol.ClusterMembership{ClusterID: s.State.ClusterID, MasterHostID: s.State.HostID, Generation: generation, Members: []protocol.ClusterMember{
		{HostID: s.State.HostID, Hostname: s.State.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: generation, Status: "ready"},
		{HostID: "member-b", Hostname: "member-b", CertificateSHA256: strings.Repeat("b", 64), Generation: generation, Status: "ready"},
	}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	return membership
}

func TestLocalPlacementRejectsStaleMembershipWithoutOwnerRecord(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	placementMembership(t, s, 2) // The selected master is deliberately not the last member.
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	err := clusterVMLocalPlacement(s, vm.ID, "define", nil, true, vm, nil, &clusterPlacementReply{Generation: 1, VMID: vm.ID, VM: *vm, Accepted: true})
	if err == nil || !strings.Contains(err.Error(), "hosts changed") {
		t.Fatalf("stale placement admission = %v", err)
	}
	state, err := loadClusterVMs(s)
	if err != nil || len(state.VMs) != 0 {
		t.Fatalf("stale placement wrote owner state: %#v, %v", state, err)
	}
}

func TestLocalPlacementReplayRequiresExistingOwnerOrReservation(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	placement := &clusterPlacementReply{Generation: membership.Generation, VMID: vm.ID, VM: *vm, Accepted: true, Replay: true}
	if err := clusterVMLocalPlacement(s, vm.ID, "define", nil, true, vm, nil, placement); err == nil {
		t.Fatal("replayed create without durable owner was accepted")
	}
	state := clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: s.State.HostID, State: "stopped", Spec: *vm}}}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	next := *vm
	next.Revision = vm.Revision + 1
	if err := clusterVMLocalUpdatePlacement(s, vm.ID, "update-reserve", "replay-update", vm, &next, nil, placement); err == nil {
		t.Fatal("replayed update without matching durable reservation was accepted")
	}
	got, err := loadClusterVMs(s)
	if err != nil || got.VMs[vm.ID].PendingUpdate != nil {
		t.Fatalf("replayed update changed owner state: %#v, %v", got, err)
	}
}

// This exercises final master admission after preflight, without pretending to
// verify native storage. Native preflight is covered in vmhost/placement_test.go.
func TestLocalPlacementPersistsExactOwnerAndUpdateReservation(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	placement := &clusterPlacementReply{Generation: membership.Generation, VMID: vm.ID, VM: *vm, Accepted: true}
	if err := clusterVMLocalPlacement(s, vm.ID, "define", nil, true, vm, nil, placement); err != nil {
		t.Fatal(err)
	}
	initial, err := loadClusterVMs(s)
	if err != nil || len(initial.VMs) != 1 || !reflect.DeepEqual(initial.VMs[vm.ID].Spec, *vm) || initial.VMs[vm.ID].HostID != s.State.HostID {
		t.Fatalf("owner record = %+v, %v", initial, err)
	}
	placement.Replay = true
	if err := clusterVMLocalPlacement(s, vm.ID, "define", nil, true, vm, nil, placement); err != nil {
		t.Fatal(err)
	}
	changed := *vm
	changed.Name = "changed-retry"
	if err := clusterVMLocalPlacement(s, vm.ID, "define", nil, true, &changed, nil, placement); err == nil {
		t.Fatal("changed create replay accepted")
	}
	replayed, err := loadClusterVMs(s)
	if err != nil || !reflect.DeepEqual(initial, replayed) {
		t.Fatalf("create retry changed state: %+v, %v", replayed, err)
	}

	next := *vm
	next.Revision++
	next.Name = "updated-vm"
	placement.VM, placement.Replay = next, false
	if err := clusterVMLocalUpdatePlacement(s, vm.ID, "update-reserve", "update-local", vm, &next, nil, placement); err != nil {
		t.Fatal(err)
	}
	reserved, err := loadClusterVMs(s)
	if err != nil || !reflect.DeepEqual(reserved.VMs[vm.ID].Spec, *vm) || !placementReservationMatches(reserved.VMs[vm.ID], "update-local", &next) {
		t.Fatalf("reservation = %+v, %v", reserved, err)
	}
	placement.Replay = true
	if err := clusterVMLocalUpdatePlacement(s, vm.ID, "update-reserve", "update-local", vm, &next, nil, placement); err != nil {
		t.Fatal(err)
	}
	changed = next
	changed.Name = "changed-update-retry"
	if err := clusterVMLocalUpdatePlacement(s, vm.ID, "update-reserve", "update-local", vm, &changed, nil, placement); err == nil {
		t.Fatal("changed update replay accepted")
	}
	placementMembership(t, s, 2)
	if err := clusterVMLocalUpdatePlacement(s, vm.ID, "update-reserve", "update-local", vm, &next, nil, placement); err == nil {
		t.Fatal("stale update preflight accepted")
	}
	final, err := loadClusterVMs(s)
	if err != nil || !reflect.DeepEqual(reserved, final) {
		t.Fatalf("update retries changed durable state: %+v, %v", final, err)
	}
}

// placementRecoveryCluster is a master with one member whose managed journal is dir.
func placementRecoveryCluster(t *testing.T) (master, member *Store, membership protocol.ClusterMembership, dir string) {
	t.Helper()
	master = peerStore(t, "master-a", "cluster-1")
	member = peerStore(t, "member-b", "cluster-1")
	membership = maintenanceMembership(t, master, "master-a", maintenanceMember("master-a", false), maintenanceMember("member-b", false))
	dir = filepath.Join(member.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return master, member, membership, dir
}

func publishPlacementRecovery(t *testing.T, master, member *Store, membership protocol.ClusterMembership) clusterVMState {
	t.Helper()
	inv, err := localClusterVMInventory(context.Background(), member, membership.Generation)
	if err != nil {
		t.Fatal(err)
	}
	_ = recordClusterVMInventory(master, membership, clusterVMInventory{HostID: "master-a", Generation: membership.Generation})
	if err = recordClusterVMInventory(master, membership, inv); err != nil {
		t.Fatalf("member inventory refused: %v", err)
	}
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// deleteVM requires all local changes to settle, and its tombstone prevents reuse
// of the ID on this host. A pending master reservation therefore cannot take effect.
// Keeping the stale VM record would block host ejection.
func TestDeletedOwnerVMPrunesRecordWithUnresolvedUpdate(t *testing.T) {
	master, member, membership, dir := placementRecoveryCluster(t)
	vm := clusterVMTestSpec("22222222-2222-4222-8222-222222222222", "member-b")
	next := *vm
	next.Revision = 1
	writeManagedJournal(t, dir, "create", protocol.Command{OperationID: "create", Kind: "vm-create", VM: vm})
	writeManagedJournal(t, dir, "delete", protocol.Command{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: "cluster-1", HostID: "member-b"}})
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID: {ClusterID: "cluster-1", VMID: vm.ID, HostID: "member-b", State: "stopped", Epoch: 2, Spec: *vm, PendingUpdate: &clusterVMPendingUpdate{OperationID: "update-lost-reply", Next: next}},
	}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	if record, stale := publishPlacementRecovery(t, master, member, membership).VMs[vm.ID]; stale {
		t.Fatalf("deleted VM kept its master owner record: %+v", record)
	}
}

// The master records a create's owner before the target runs it, and nothing ever
// releases that record when the target proves the create failed before any VM-specific
// effect (stage "validating"). The guide promises such a failure creates no VM row.
func TestProvenFailedCreateReleasesMasterRecord(t *testing.T) {
	master, member, membership, dir := placementRecoveryCluster(t)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "member-b")
	b, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "create", Kind: "vm-create", VM: vm}, "result": protocol.Result{OperationID: "create", Status: "failed", Error: "interrupted before allocation"}, "stage": "validating"})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "create.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err = saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID: {ClusterID: "cluster-1", VMID: vm.ID, HostID: "member-b", State: "defined", Epoch: 1, Spec: *vm},
	}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	if record, stale := publishPlacementRecovery(t, master, member, membership).VMs[vm.ID]; stale {
		t.Fatalf("a create the owner proved failed kept its master owner record: %+v", record)
	}
}

// The master reserved an update and its reply was lost, so the member refused the
// operation before executing it. The member journals that refusal (RecordRefusal); its next
// inventory proves the update failed unapplied and the master releases the reservation, which
// otherwise nothing could ever settle.
func TestRefusedUpdateReleasesMasterReservation(t *testing.T) {
	master, member, membership, dir := placementRecoveryCluster(t)
	vm := clusterVMTestSpec("33333333-3333-4333-8333-333333333333", "member-b")
	next := *vm
	next.Revision, next.Name = 1, "Renamed guest"
	bin := t.TempDir()
	script := "#!/bin/sh\ncase \"$*\" in *domstate*) echo 'shut off';; *list*) echo " + vm.ID + ";; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeManagedJournal(t, dir, "create", protocol.Command{OperationID: "create", Kind: "vm-create", VM: vm})
	update := protocol.Command{OperationID: "update-lost-reply", Kind: "vm-update", VM: &next}
	if err := vmhost.NewManaged(dir).RecordRefusal(context.Background(), update, "cluster master request failed: EOF"); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID: {ClusterID: "cluster-1", VMID: vm.ID, HostID: "member-b", State: "stopped", Epoch: 1, Spec: *vm, PendingUpdate: &clusterVMPendingUpdate{OperationID: update.OperationID, Next: next}},
	}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	record := publishPlacementRecovery(t, master, member, membership).VMs[vm.ID]
	if record.PendingUpdate != nil || record.Spec.Revision != 0 || record.LastAbortedUpdate == nil {
		t.Fatalf("refused update left the master reservation: %+v", record)
	}
}

// The worker itself must journal an update the master refused before any local
// journal entry existed; otherwise nothing ever proves the reservation failed unapplied.
func TestManagedWorkerJournalsRefusedUpdate(t *testing.T) {
	master, member, masterServer, _ := cpuPeerPair(t)
	member.State.ClusterID = master.State.ClusterID
	masterServer.Close()
	vm := clusterVMTestSpec("44444444-4444-4444-8444-444444444444", member.State.HostID)
	vm.ClusterID, vm.Revision = member.State.ClusterID, 1
	update := protocol.Command{OperationID: "update-refused", Kind: "vm-update", VM: vm}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	commands, results := make(chan protocol.Command, 1), make(chan managedCompletion, 1)
	done := make(chan struct{})
	go func() { defer close(done); managedWorker(ctx, member.dir, member.State, commands, results) }()
	commands <- update
	select {
	case completion := <-results:
		if completion.result.Status != "failed" {
			t.Fatalf("refused update = %+v", completion)
		}
	case <-time.After(time.Minute):
		t.Fatal("worker did not settle refused update")
	}
	cancel()
	<-done
	if _, ok := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).JournaledCommand(update.OperationID); !ok {
		t.Fatal("refused update was not journaled")
	}
}
