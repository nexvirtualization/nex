// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestBondJoinFenceSurvivesPendingJoin(t *testing.T) {
	s := &Store{State: State{HostID: "host-1", ClusterID: "cluster-1"}}
	peer := clusterPeerState{Membership: protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-1"}, PendingJoin: &clusterPendingJoin{Stage: "precheck", Status: "pending"}}
	if !bondJoinFrozen(s, peer) {
		t.Fatal("pending source join did not freeze bond mutations")
	}
	peer.PendingJoin.Status = "failed"
	if bondJoinFrozen(s, peer) {
		t.Fatal("definite source precheck failure remained frozen")
	}
	peer.PendingRehome = &clusterRehome{ClusterID: "target-cluster"}
	if !bondJoinFrozen(s, peer) {
		t.Fatal("committed rehome did not freeze bond mutations")
	}
}

func TestBondReconcileRetriesExactInterruptedRetirement(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	binding := protocol.BondBinding{HostID: master.State.HostID, Device: "nb11111111", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	other := binding
	other.HostID, other.Device, other.MAC = member.State.HostID, "nb22222222", "02:00:00:00:00:02"
	old := protocol.Bond{ID: "bond-1", ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding, other}}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	admit := func() (func(), error) { return func() {}, nil }
	create := &protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: old}
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: create.OperationID, Kind: "bond-create", Bond: create}, admit); err != nil || result.Status != "succeeded" {
		t.Fatalf("create: %+v %v", result, err)
	}
	next := old
	next.Generation, next.Bindings = 2, []protocol.BondBinding{other}
	update := &protocol.BondRequest{OperationID: "update-1", HostID: master.State.HostID, Action: "update", ExpectedGeneration: 1, Bond: next}
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: update.OperationID, Kind: "bond-update", Bond: update}, admit); err != nil || result.Status != "succeeded" {
		t.Fatalf("update: %+v %v", result, err)
	}
	operation := bondChildOperation(old.ID, master.State.HostID, "remove", 2)
	interrupted := old
	interrupted.Generation = 2
	interruptedRequest := &protocol.BondRequest{OperationID: operation, HostID: master.State.HostID, Action: "remove", ExpectedGeneration: 1, Bond: interrupted}
	p04WriteBondJournal(t, master, protocol.Command{OperationID: operation, Kind: "bond-local-remove", Bond: interruptedRequest}, protocol.Result{OperationID: operation, Status: "pending"})
	previousLoad, previousStage, previousPrepare, previousExecute := loadLocalBondOutcomes, requiresManagementBondStage, prepareBondChild, executeLocalBond
	defer func() {
		loadLocalBondOutcomes, requiresManagementBondStage, prepareBondChild, executeLocalBond = previousLoad, previousStage, previousPrepare, previousExecute
	}()
	loadLocalBondOutcomes = func(*vmhost.ManagedEngine) ([]protocol.BondStatus, error) {
		return []protocol.BondStatus{{BondID: old.ID, ClusterID: old.ClusterID, HostID: master.State.HostID, OperationID: operation, Action: "remove", Generation: 2, Status: "needs_attention"}}, nil
	}
	requiresManagementBondStage = func(context.Context, *vmhost.ManagedEngine, protocol.Bond, string) (bool, error) { return false, nil }
	prepareBondChild = func(_ context.Context, _ *Store, _ protocol.ClusterMembership, request protocol.BondRequest) (*preparedBondChild, error) {
		if request.OperationID != operation || request.Bond.Bindings[0].HostID != master.State.HostID {
			t.Fatal("incorrect retirement permit")
		}
		return &preparedBondChild{}, nil
	}
	called := false
	executeLocalBond = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, command protocol.Command, _ *preparedBondChild) (protocol.Result, error) {
		called = command.Kind == "bond-local-remove" && command.OperationID == operation
		return protocol.Result{Status: "needs_attention"}, nil
	}
	_ = ReconcileClusterBonds(context.Background(), master)
	if !called {
		t.Fatal("interrupted retirement was not reconciled")
	}
}

func TestBondReconcileDoesNotReserveStagedRemoval(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	binding := protocol.BondBinding{HostID: master.State.HostID, Device: "nb11111111", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	admit := func() (func(), error) { return func() {}, nil }
	create := &protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: bond}
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: create.OperationID, Kind: "bond-create", Bond: create}, admit); err != nil || result.Status != "succeeded" {
		t.Fatalf("create: %+v %v", result, err)
	}
	removed := bond
	removed.Generation = 2
	remove := &protocol.BondRequest{OperationID: "remove-1", HostID: master.State.HostID, Action: "remove", ExpectedGeneration: 1, Bond: removed}
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: remove.OperationID, Kind: "bond-remove", Bond: remove}, admit); err != nil || result.Status != "succeeded" {
		t.Fatalf("remove: %+v %v", result, err)
	}
	previousLoad, previousStage, previousPrepare := loadLocalBondOutcomes, requiresManagementBondStage, prepareBondChild
	defer func() {
		loadLocalBondOutcomes, requiresManagementBondStage, prepareBondChild = previousLoad, previousStage, previousPrepare
	}()
	loadLocalBondOutcomes = func(*vmhost.ManagedEngine) ([]protocol.BondStatus, error) {
		return []protocol.BondStatus{{BondID: bond.ID, ClusterID: bond.ClusterID, HostID: master.State.HostID, OperationID: bondChildOperation(bond.ID, master.State.HostID, "create", 1), Action: "create", Generation: 1, AppliedRevision: 1, Status: "succeeded"}}, nil
	}
	requiresManagementBondStage = func(context.Context, *vmhost.ManagedEngine, protocol.Bond, string) (bool, error) { return true, nil }
	prepareBondChild = func(context.Context, *Store, protocol.ClusterMembership, protocol.BondRequest) (*preparedBondChild, error) {
		t.Fatal("a removal that needs the management stage reserved a child that nothing can confirm")
		return nil, nil
	}
	if err := ReconcileClusterBonds(context.Background(), master); err == nil || !strings.Contains(err.Error(), "staged management") {
		t.Fatalf("staged removal was not held: %v", err)
	}
}

func TestClusterJoinRefusesRetainedBondAuthority(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	member := peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, s, member)
	serveMemberPeer(t, s, member)
	binding := protocol.BondBinding{HostID: s.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	request := protocol.BondRequest{OperationID: "create-1", HostID: s.State.HostID, Action: "create", Bond: protocol.Bond{ClusterID: s.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	result, err := ExecuteBondCreate(context.Background(), s, protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: &request})
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("create intent: %+v %v", result, err)
	}
	if err := ClusterJoinPrecheck(context.Background(), s, nil); err == nil || !strings.Contains(err.Error(), "retained bonds") {
		t.Fatalf("retained authority did not fence rehome: %v", err)
	}
}

func TestNormalizeBondCreateAllocatesStableHostIdentity(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: member.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "physical-nic-01", PermanentMAC: "52:54:00:00:00:01"}, {Name: "physical-nic-02", PermanentMAC: "52:54:00:00:00:02"}}}
	request := protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: protocol.Bond{ClusterID: membership.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	first, err := normalizeBondCreate(request, membership)
	if err != nil {
		t.Fatal(err)
	}
	second, err := normalizeBondCreate(request, membership)
	if err != nil || !reflect.DeepEqual(first, second) || len(first.Bond.Bindings[0].Device) != 10 || !protocol.ValidUplink(first.Bond.Bindings[0].Device) {
		t.Fatalf("unstable or unusable allocation: %+v %v", first, err)
	}
	release, err := admitMasterBond(master, membership.Generation, request, first)
	if err != nil || release == nil {
		t.Fatalf("current master refused: %v", err)
	}
	release()
	if release, err := admitMasterBond(master, membership.Generation+1, request, first); err == nil {
		release()
		t.Fatal("stale membership generation accepted")
	}
	request.Bond.Bindings[0].Device = "bond0"
	if _, err := normalizeBondCreate(request, membership); err == nil {
		t.Fatal("client supplied device accepted")
	}
}

func TestNormalizeBondUpdatePreservesAllocatedIdentity(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: member.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	create := protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: protocol.Bond{ClusterID: membership.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	allocated, err := normalizeBondCreate(create, membership)
	if err != nil {
		t.Fatal(err)
	}
	update := protocol.BondRequest{OperationID: "update-1", HostID: master.State.HostID, Action: "update", ExpectedGeneration: 1, Bond: protocol.Bond{ID: allocated.Bond.ID, ClusterID: membership.ClusterID, Name: "Renamed", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	next, err := normalizeBondUpdate(update, membership, allocated.Bond)
	if err != nil || next.Bond.Generation != 2 || next.Bond.ID != allocated.Bond.ID || next.Bond.Bindings[0].Device != allocated.Bond.Bindings[0].Device || next.Bond.Bindings[0].MAC != allocated.Bond.Bindings[0].MAC {
		t.Fatalf("allocated identity was not retained: %+v %v", next, err)
	}
	update.Bond.Bindings[0].Device = "external"
	if _, err := normalizeBondUpdate(update, membership, allocated.Bond); err == nil {
		t.Fatal("caller supplied an allocated device")
	}
}

func TestBondUpdateRecoversInterruptedJournal(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: master.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	raw := protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: protocol.Bond{ClusterID: membership.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	created, err := ExecuteBondCreate(context.Background(), master, protocol.Command{OperationID: raw.OperationID, Kind: "bond-create", Bond: &raw})
	if err != nil || created.Bond == nil {
		t.Fatalf("create: %+v %v", created, err)
	}
	bond := created.Bond.Bond
	// Settle the create so the bond may be updated.
	child := bondChildOperation(bond.ID, master.State.HostID, "create", bond.Generation)
	reservation, err := bondChildReservation(protocol.BondRequest{OperationID: child, HostID: master.State.HostID, Action: "create", Bond: bond}, membership.Generation)
	if err != nil {
		t.Fatal(err)
	}
	reservation.Status = "completed"
	key := master.State.HostID + ":" + child
	outcome := protocol.BondStatus{BondID: bond.ID, HostID: master.State.HostID, Device: bond.Bindings[0].Device, OperationID: child, Action: "create", Generation: bond.Generation, AppliedRevision: bond.Generation, Status: "succeeded", Health: "healthy", Usable: true, ObservedAt: time.Now().UTC()}
	state := clusterBondOutcomeState{ClusterID: membership.ClusterID, Outcomes: map[string]protocol.BondStatus{key: outcome}, Reservations: map[string]protocol.BondChildReservation{key: reservation}}
	if err := saveClusterBondOutcomes(master, state); err != nil {
		t.Fatal(err)
	}
	update := protocol.BondRequest{OperationID: "update-1", HostID: master.State.HostID, Action: "update", ExpectedGeneration: bond.Generation, Bond: protocol.Bond{ID: bond.ID, ClusterID: bond.ClusterID, Name: "Renamed", Mode: bond.Mode, Bindings: []protocol.BondBinding{binding}}}
	command := protocol.Command{OperationID: update.OperationID, Kind: "bond-update", Bond: &update}
	if result, err := ExecuteBondUpdate(context.Background(), master, command); err != nil || result.Bond == nil || result.Bond.Bond.Generation != 2 {
		t.Fatalf("update: %+v %v", result, err)
	}
	// Crash before the desired journal reached its final save.
	path := filepath.Join(master.dir, vmhost.JournalDir, update.OperationID+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var journal map[string]any
	if err := json.Unmarshal(data, &journal); err != nil {
		t.Fatal(err)
	}
	journal["stage"] = "bond-desired"
	journal["result"].(map[string]any)["status"] = "pending"
	if data, err = json.Marshal(journal); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	result, err := ExecuteBondUpdate(context.Background(), master, command)
	if err != nil || result.Bond == nil || result.Bond.Bond.Generation != 2 || result.Bond.Bond.Name != "Renamed" {
		t.Fatalf("interrupted update was not recovered: %+v %v", result, err)
	}
}

func TestLocalBondAdmissionRequiresExactSignedAuthority(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	current := storedReplica(t, member)
	binding := protocol.BondBinding{HostID: member.State.HostID, Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := protocol.BondRequest{OperationID: "apply-1", HostID: member.State.HostID, Action: "create", Bond: bond}
	reservation, err := bondChildReservation(request, current.Replica.Membership.Generation)
	if err != nil {
		t.Fatal(err)
	}
	replica := current.Replica
	replica.Generation++
	replica.Bonds = []protocol.BondRegistration{{Bond: bond, OperationID: "desired-1", Status: "succeeded", Reservations: []protocol.BondChildReservation{reservation}}}
	if replica.Sections, err = replica.SectionDigests(); err != nil {
		t.Fatal(err)
	}
	signer, err := clusterCASigner(master)
	if err != nil {
		t.Fatal(err)
	}
	if err = signClusterAuthorityReplica(signer, &replica); err != nil {
		t.Fatal(err)
	}
	if _, err = acceptClusterAuthorityReplica(member, protocol.ClusterMember{HostID: master.State.HostID}, replica); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	permit := &preparedBondChild{reservation: reservation}
	release, err := admitLocalBond(member, engine, request, permit)
	if err != nil || release == nil {
		t.Fatalf("signed desired bond refused: %v", err)
	}
	release()
	called := false
	setAgentSeam(t, &prepareBondChild, func(context.Context, *Store, protocol.ClusterMembership, protocol.BondRequest) (*preparedBondChild, error) {
		return permit, nil
	})
	setAgentSeam(t, &executeLocalBond, func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, command protocol.Command, _ *preparedBondChild) (protocol.Result, error) {
		called = command.Kind == "bond-local-create" && command.Bond != nil && reflect.DeepEqual(command.Bond.Bond, bond)
		return protocol.Result{Status: "failed", Error: "member is in use"}, nil
	})
	if err := ReconcileClusterBonds(context.Background(), member); err == nil || !called {
		t.Fatalf("member failure was not reported: %v", err)
	}
	request.Bond.Name = "changed"
	if release, err := admitLocalBond(member, engine, request, permit); err == nil {
		release()
		t.Fatal("changed desired bond accepted")
	}
	request.Bond = bond
	editPeerState(t, member, func(peer *clusterPeerState) { peer.Membership.Generation++ })
	if release, err := admitLocalBond(member, engine, request, permit); err == nil {
		release()
		t.Fatal("stale membership replica accepted")
	}
	editPeerState(t, member, func(peer *clusterPeerState) { peer.Membership.Generation-- })
	clusterReplicaMu.Lock()
	tampered := storedReplica(t, member)
	tampered.Replica.Bonds[0].Bond.Name = "tampered"
	err = saveClusterReplica(member, *tampered)
	clusterReplicaMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if release, err := admitLocalBond(member, engine, request, permit); err == nil {
		release()
		t.Fatal("tampered signed replica accepted")
	}
}

func TestBondReconcileRetriesExactInterruptedCreate(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	placementMembership(t, master, 1)
	binding := protocol.BondBinding{HostID: master.State.HostID, Device: "nb11111111", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	create := &protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: bond}
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: create.OperationID, Kind: "bond-create", Bond: create}, func() (func(), error) { return func() {}, nil }); err != nil || result.Status != "succeeded" {
		t.Fatalf("create: %+v %v", result, err)
	}
	operation := bondChildOperation(bond.ID, master.State.HostID, "create", bond.Generation)
	interruptedRequest := &protocol.BondRequest{OperationID: operation, HostID: master.State.HostID, Action: "create", Bond: bond}
	p04WriteBondJournal(t, master, protocol.Command{OperationID: operation, Kind: "bond-local-create", Bond: interruptedRequest}, protocol.Result{OperationID: operation, Status: "pending"})
	setAgentSeam(t, &loadLocalBondOutcomes, func(*vmhost.ManagedEngine) ([]protocol.BondStatus, error) {
		return []protocol.BondStatus{{BondID: bond.ID, ClusterID: bond.ClusterID, HostID: master.State.HostID, OperationID: operation, Action: "create", Generation: 1, Status: "needs_attention"}}, nil
	})
	setAgentSeam(t, &requiresManagementBondStage, func(context.Context, *vmhost.ManagedEngine, protocol.Bond, string) (bool, error) { return false, nil })
	setAgentSeam(t, &prepareBondChild, func(_ context.Context, _ *Store, _ protocol.ClusterMembership, request protocol.BondRequest) (*preparedBondChild, error) {
		if request.OperationID != operation || request.ExpectedGeneration != 0 || !reflect.DeepEqual(request.Bond, bond) {
			t.Fatal("incorrect create permit")
		}
		return &preparedBondChild{}, nil
	})
	called := false
	setAgentSeam(t, &executeLocalBond, func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, command protocol.Command, _ *preparedBondChild) (protocol.Result, error) {
		called = command.Kind == "bond-local-create" && command.OperationID == operation
		return protocol.Result{Status: "needs_attention"}, nil
	})
	_ = ReconcileClusterBonds(context.Background(), master)
	if !called {
		t.Fatal("interrupted create was not reconciled")
	}
}

func createTestDesiredBond(t *testing.T, master *Store, id, hostID, device, opID string) protocol.Bond {
	t.Helper()
	bond := protocol.Bond{ID: id, ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{{HostID: hostID, Device: device, MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}}}
	if id == "bond-2" {
		bond.Bindings[0].Device, bond.Bindings[0].MAC = "nb22222222", "02:00:00:00:00:02"
		bond.Bindings[0].Members = []protocol.BondMember{{Name: "nic2", PermanentMAC: "52:54:00:00:00:03"}, {Name: "nic3", PermanentMAC: "52:54:00:00:00:04"}}
	}
	request := &protocol.BondRequest{OperationID: opID, HostID: master.State.HostID, Action: "create", Bond: bond}
	result, err := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)).ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: request}, func() (func(), error) { return func() {}, nil })
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("create desired bond: %+v %v", result, err)
	}
	return bond
}

func p04DesiredBond(t *testing.T, s *Store, id string) protocol.Bond {
	t.Helper()
	return createTestDesiredBond(t, s, id, s.State.HostID, "nb11111111", "create-"+id)
}

func p04WriteBondJournal(t *testing.T, s *Store, command protocol.Command, result protocol.Result) {
	t.Helper()
	data, err := json.Marshal(map[string]any{"command": command, "result": result, "stage": "validating"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, command.OperationID+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestP04ReconcileReplaysInterruptedRehomeCommand(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	bond := p04DesiredBond(t, s, "bond-1")
	request := protocol.BondRequest{OperationID: bondChildOperation(bond.ID, s.State.HostID, "create", 1), HostID: s.State.HostID, Action: "create", Bond: bond}
	command := protocol.Command{OperationID: request.OperationID, Kind: "bond-local-rehome", Bond: &request}
	p04WriteBondJournal(t, s, command, protocol.Result{OperationID: request.OperationID, Status: "pending"})
	previousStage, previousPrepare, previousExecute := requiresManagementBondStage, prepareBondChild, executeLocalBond
	t.Cleanup(func() {
		requiresManagementBondStage, prepareBondChild, executeLocalBond = previousStage, previousPrepare, previousExecute
	})
	requiresManagementBondStage = func(context.Context, *vmhost.ManagedEngine, protocol.Bond, string) (bool, error) { return false, nil }
	prepareBondChild = func(_ context.Context, _ *Store, _ protocol.ClusterMembership, got protocol.BondRequest) (*preparedBondChild, error) {
		if !reflect.DeepEqual(got, request) {
			t.Fatalf("changed interrupted request: %+v", got)
		}
		return &preparedBondChild{}, nil
	}
	called := false
	executeLocalBond = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, got protocol.Command, _ *preparedBondChild) (protocol.Result, error) {
		called = true
		if !reflect.DeepEqual(got, command) {
			t.Errorf("replay changed original command: %+v", got)
		}
		return protocol.Result{Status: "failed", Error: "native recovery refused"}, nil
	}
	err := ReconcileClusterBonds(context.Background(), s)
	if !called || err == nil || !strings.Contains(err.Error(), "native recovery refused") {
		t.Fatalf("interrupted command failure was not reported: called=%v err=%v", called, err)
	}
}

func TestP04ManagementAdmissionSeesOtherMasterReservation(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	bond := p04DesiredBond(t, s, "bond-1")
	other := p04DesiredBond(t, s, "bond-2")
	request := protocol.BondRequest{OperationID: bondChildOperation(bond.ID, s.State.HostID, "create", 1), HostID: s.State.HostID, Action: "create", Bond: bond}
	spec := protocol.ManagementNetworkSpec{Bond: &request}
	membership, _ := Membership(s)
	_, _ = prepareLocalBondChild(context.Background(), s, membership, request)
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	admit, err := PrepareManagementBondAdmission(context.Background(), s, spec)
	if err != nil {
		t.Fatal(err)
	}
	otherRequest := request
	otherRequest.Bond, otherRequest.OperationID = other, bondChildOperation(other.ID, s.State.HostID, "create", 1)
	reservation, err := bondChildReservation(otherRequest, membership.Generation)
	if err != nil {
		t.Fatal(err)
	}
	clusterBondOutcomeMu.Lock()
	state, err := loadClusterBondOutcomes(s)
	if err == nil {
		state.Reservations[s.State.HostID+":"+reservation.OperationID] = reservation
		err = saveClusterBondOutcomes(s, state)
	}
	clusterBondOutcomeMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_, release, err := admit(spec)
	if err == nil {
		release()
		t.Fatal("management mutation admitted with another pending child on this host")
	}
	if !strings.Contains(err.Error(), "another management bond mutation") {
		t.Fatal(err)
	}
}

func TestP04RunBoundsBondPublication(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	bond := p04DesiredBond(t, s, "bond-1")
	membership, _ := Membership(s)
	request := protocol.BondRequest{OperationID: bondChildOperation(bond.ID, s.State.HostID, "create", 1), HostID: s.State.HostID, Action: "create", Bond: bond}
	_, _ = prepareLocalBondChild(context.Background(), s, membership, request)
	if err := PushClusterAuthorityReplicas(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareLocalBondChild(context.Background(), s, membership, request); err != nil {
		t.Fatal(err)
	}
	status := protocol.BondStatus{BondID: bond.ID, ClusterID: bond.ClusterID, HostID: s.State.HostID, OperationID: request.OperationID, Action: "create", Status: "succeeded", Generation: 1, AppliedRevision: 1, Device: bond.Bindings[0].Device, ObservedAt: time.Now().UTC(), Health: "unavailable"}
	p04WriteBondJournal(t, s, protocol.Command{OperationID: request.OperationID, Kind: "bond-local-create", Bond: &request}, protocol.Result{OperationID: request.OperationID, Status: "succeeded", Bond: &protocol.BondRegistration{Bond: bond, MemberAccess: []protocol.BondStatus{status}}})
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(protocol.ReportResponse{}) }))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	previousObserve := observeLocalManagedBond
	t.Cleanup(func() { observeLocalManagedBond = previousObserve })
	var active, maximum, calls, unbounded atomic.Int32
	observeLocalManagedBond = func(ctx context.Context, _ *vmhost.ManagedEngine, _, _ string) (protocol.BondStatus, error) {
		calls.Add(1)
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 100*time.Millisecond {
			unbounded.Add(1)
		}
		n := active.Add(1)
		defer active.Add(-1)
		for old := maximum.Load(); n > old && !maximum.CompareAndSwap(old, n); old = maximum.Load() {
		}
		<-ctx.Done()
		return protocol.BondStatus{}, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := Run(ctx, s, RunConfig{Heartbeat: time.Hour, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: 30 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() < 2 || maximum.Load() != 1 || unbounded.Load() != 0 {
		t.Fatalf("publication calls=%d concurrent=%d without deadline=%d", calls.Load(), maximum.Load(), unbounded.Load())
	}
}

func TestNativeRetainedBondExportDecodesForJoin(t *testing.T) {
	root := t.TempDir()
	write := func(path, value string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), mode); err != nil {
			t.Fatal(err)
		}
	}
	sys := filepath.Join(root, "sys")
	for path, value := range map[string]string{
		"bond0/ifalias": "nex-bond:bond-1", "bond0/bonding/mode": "active-backup 1",
		"bond0/bonding/miimon": "100", "bond0/bonding/primary_reselect": "failure 2",
		"bond0/bonding/slaves": "nic0 nic1", "bond0/bonding/active_slave": "nic0",
		"bond0/mtu": "1500", "bond0/address": "02:00:00:00:00:01",
		"bond0/flags": "0x1003", "bond0/carrier": "1", "nic0/flags": "0x1003",
		"nic1/flags": "0x1003", "nic0/carrier": "1", "nic1/carrier": "1",
	} {
		write(filepath.Join(sys, path), value, 0644)
	}
	t.Cleanup(vmhost.NetworkSysfsRootsForTests(sys+string(os.PathSeparator), t.TempDir()))
	network := filepath.Join(root, "network")
	t.Cleanup(vmhost.HostNetworkDirForTests(network))
	bin := filepath.Join(root, "bin")
	write(filepath.Join(bin, "ethtool"), "#!/bin/sh\ncase \"$2\" in nic0) echo 'Permanent address: 52:54:00:00:00:01';; nic1) echo 'Permanent address: 52:54:00:00:00:02';; esac\n", 0755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	config := `# Nex Core bond bond-1; do not edit.
auto bond0
iface bond0 inet manual
    hwaddress ether 02:00:00:00:00:01
    mtu 1500
    bond-mode active-backup
    bond-miimon 100
    bond-slaves nic0 nic1
    pre-up test "$(ethtool -P nic0 | tr '[:upper:]' '[:lower:]')" = "permanent address: 52:54:00:00:00:01"
    pre-up test "$(ethtool -P nic1 | tr '[:upper:]' '[:lower:]')" = "permanent address: 52:54:00:00:00:02"
    pre-up if [ -e /sys/class/net/bond0 ]; then test "$(cat /sys/class/net/bond0/ifalias)" = nex-bond:bond-1; else ip link add name bond0 type bond && ip link set dev bond0 alias nex-bond:bond-1; fi
    bond-primary-reselect failure

allow-bond0 nic0 nic1

iface nic0 inet manual

iface nic1 inet manual
`
	write(filepath.Join(network, "interfaces.d", "nex-bond-bond0"), config, 0644)
	binding := protocol.BondBinding{HostID: "host-1", Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-a", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	state := filepath.Join(root, vmhost.JournalDir)
	for _, local := range []bool{false, true} {
		op, kind := "desired-1", "bond-create"
		if local {
			op, kind = "local-1", "bond-local-create"
		}
		request := &protocol.BondRequest{OperationID: op, HostID: binding.HostID, Action: "create", Bond: bond}
		receipt := protocol.BondRegistration{Bond: bond, OperationID: op, Status: "succeeded"}
		journal := map[string]any{"command": protocol.Command{OperationID: op, Kind: kind, Bond: request}}
		if local {
			receipt.MemberAccess = []protocol.BondStatus{{BondID: bond.ID, HostID: binding.HostID, Device: binding.Device, OperationID: op, Action: "create", Status: "succeeded", Generation: 1, AppliedRevision: 1}}
			members := []map[string]any{}
			for _, member := range binding.Members {
				members = append(members, map[string]any{"name": member.Name, "permanent_mac": member.PermanentMAC, "mac": member.PermanentMAC, "mtu": binding.MTU})
			}
			journal["bond_record"] = map[string]any{"local": true, "binding": binding, "members": members, "stage": "applied", "config": config, "touched": len(members)}
		}
		journal["result"] = protocol.Result{OperationID: op, Status: "succeeded", Bond: &receipt}
		raw, err := json.Marshal(journal)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(state, op+".json"), string(raw), 0600)
	}
	records, err := vmhost.NewManaged(state).ExportRetainedLocalBonds(context.Background(), bond.ClusterID, binding.HostID)
	if err != nil || len(records) != 1 {
		t.Fatalf("native retained export: %+v %v", records, err)
	}
	admission := bondJoinAdmission{OfferDigest: strings.Repeat("a", 64), CSRHash: strings.Repeat("b", 64), HostID: binding.HostID, SourceClusterID: bond.ClusterID, DestinationClusterID: "cluster-b", MembershipGeneration: 1, Expires: time.Now().UTC().Add(time.Hour), Bonds: records}
	raw, err := json.Marshal([]bondJoinAdmission{admission})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeBondJoinAdmissions(raw); err != nil {
		t.Fatalf("real native export refused by join admission: %v", err)
	}
}

func TestStorageRecoveryPreservesActivePreparation(t *testing.T) {
	s := seedBackupMaster(t)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, "network/management-network.json"), []byte(`{"operation_id":"op","stage":"staged"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	started, resume := filepath.Join(bin, "started"), filepath.Join(bin, "resume")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("PREPARATION_STARTED", started)
	t.Setenv("PREPARATION_RESUME", resume)
	script := "#!/bin/sh\ntouch \"$PREPARATION_STARTED\"\nwhile test ! -f \"$PREPARATION_RESUME\"; do sleep 0.01; done\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- PrepareBondStorageChange(ctx, s, "op", []string{"eth0"}) }()
	finished := false
	defer func() {
		cancel()
		if !finished {
			<-done
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("native inventory did not start")
		}
		time.Sleep(time.Millisecond)
	}
	if err := ReconcileBondStorageChange(ctx, s); err != nil {
		t.Fatal(err)
	}
	op, _, hasScope, err := vmhost.BondStorageGuardState(s.dir)
	if err != nil || op != "op" || hasScope {
		t.Fatalf("active preparation fence = %q, scope=%t, err=%v", op, hasScope, err)
	}
	if err := os.WriteFile(resume, nil, 0600); err != nil {
		t.Fatal(err)
	}
	err = <-done
	finished = true
	if err != nil {
		t.Fatalf("preparation failed after recovery tick: %v", err)
	}
	if _, err := vmhost.ReadBondStorageScope(s.dir, "op"); err != nil {
		t.Fatal(err)
	}
}
