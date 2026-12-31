// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestBondNetworkParentPersistsBeforeChildAndAdopts(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	binding := protocol.BondBinding{HostID: master.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	request := protocol.BondNetworkRequest{OperationID: "parent-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Bond: protocol.Bond{ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}, Network: protocol.NetworkRegistration{ClusterID: master.State.ClusterID, HostID: master.State.HostID, Name: "Guests", Kind: "vlan", VLAN: 10}}
	command := protocol.Command{OperationID: request.OperationID, Kind: "bond-network-create", BondNetwork: &request}
	result, err := ExecuteBondNetworkCreate(context.Background(), master, command)
	if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "bond" || result.BondNetwork.NetworkID == "" {
		t.Fatalf("parent intent: %+v %v", result, err)
	}
	second := request
	second.OperationID = "parent-2"
	if rejected, err := ExecuteBondNetworkCreate(context.Background(), master, protocol.Command{OperationID: second.OperationID, Kind: command.Kind, BondNetwork: &second}); err != nil || rejected.Status != "failed" {
		t.Fatalf("parent capacity reservation was bypassed: %+v %v", rejected, err)
	}
	if ready, err := bondNetworkAuthorityReady(master, request.OperationID, 1); err != nil || ready {
		t.Fatalf("unreplicated parent became ready: %v %v", ready, err)
	}
	raw, err := LoadBondNetworkAuthority(master)
	if err != nil || len(raw) == 0 || !json.Valid(raw) {
		t.Fatalf("durable parent authority: %s %v", raw, err)
	}
	replacement := peerStore(t, "replacement-1", "cluster-1")
	if err := AdoptBondNetworkAuthority(replacement, raw); err != nil {
		t.Fatal(err)
	}
	if err := AdoptBondNetworkAuthority(replacement, nil); err == nil {
		t.Fatal("unsigned omission retained a local parent")
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileBondNetworks(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	parents, err := BondNetworkInventory(master)
	if err != nil || len(parents) != 1 || parents[0].Stage != "bond" || parents[0].BondID == "" || parents[0].Status == "succeeded" {
		t.Fatalf("bond desired was confused with native completion: %+v %v", parents, err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	bond := *parents[0].Bond
	childOperation := bondChildOperation(bond.ID, master.State.HostID, "create", bond.Generation)
	child := protocol.BondRequest{OperationID: childOperation, HostID: master.State.HostID, Action: "create", Bond: bond}
	if _, err := reserveClusterBondChild(master, master.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: child}); err != nil {
		t.Fatal(err)
	}
	status := protocol.BondStatus{BondID: bond.ID, HostID: master.State.HostID, OperationID: childOperation, Action: "create", Status: "succeeded", Device: bond.Bindings[0].Device, Generation: 1, AppliedRevision: 1, Health: "healthy", Usable: true, ObservedAt: time.Now().UTC()}
	if err := recordClusterBondOutcomes(master, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: master.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{status}}); err != nil {
		t.Fatal(err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := ReconcileBondNetworks(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	parents, err = BondNetworkInventory(master)
	if err != nil || parents[0].Stage != "network" || parents[0].Network.Uplink != bond.Bindings[0].Device || parents[0].Status == "succeeded" {
		t.Fatalf("settled bond did not advance to VLAN draft: %+v %v", parents, err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	oldVLAN := executeBondNetworkVLAN
	defer func() { executeBondNetworkVLAN = oldVLAN }()
	journal := ""
	executeBondNetworkVLAN = func(_ context.Context, _ *vmhost.ManagedEngine, command protocol.Command, _ func() (func(), error)) (protocol.Result, error) {
		result := protocol.Result{OperationID: command.OperationID, Status: "failed", Error: "simulated network failure"}
		if journal != "" {
			saved := result
			saved.Status = journal
			data, err := json.Marshal(map[string]any{"command": command, "result": saved, "stage": "validating"})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, command.OperationID+".json"), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return result, nil
	}
	// The admission guard refuses before journal replay, so neither a missing
	// journal nor a pending one is a definite failure; both must be retried.
	for _, state := range []string{"", "pending"} {
		journal = state
		if err := ReconcileBondNetworks(context.Background(), master); err == nil {
			t.Fatalf("refusal with journal %q was not reported", state)
		}
		parents, err = BondNetworkInventory(master)
		if err != nil || len(parents) != 1 || parents[0].Status == "failed" || parents[0].Stage != "network" {
			t.Fatalf("transient refusal with journal %q failed the parent: %+v %v", state, parents, err)
		}
	}
	journal = "failed"
	if err := ReconcileBondNetworks(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	parents, err = BondNetworkInventory(master)
	if err != nil || parents[0].Status != "failed" || parents[0].BondID != bond.ID || parents[0].Bond == nil {
		t.Fatalf("network failure lost reusable bond: %+v %v", parents, err)
	}
	changed := request
	changed.Network.Name = "Different"
	if retry, err := ExecuteBondNetworkCreate(context.Background(), master, protocol.Command{OperationID: changed.OperationID, Kind: command.Kind, BondNetwork: &changed}); err != nil || retry.Status != "failed" {
		t.Fatalf("changed parent retry accepted: %+v %v", retry, err)
	}
}

func TestBondNetworkParentRetriesTransientBondRefusal(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	server := serveMemberPeer(t, master, member)
	binding := protocol.BondBinding{HostID: master.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	request := protocol.BondNetworkRequest{OperationID: "parent-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Bond: protocol.Bond{ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}, Network: protocol.NetworkRegistration{ClusterID: master.State.ClusterID, HostID: master.State.HostID, Name: "Guests", Kind: "vlan", VLAN: 10}}
	if result, err := ExecuteBondNetworkCreate(context.Background(), master, protocol.Command{OperationID: request.OperationID, Kind: "bond-network-create", BondNetwork: &request}); err != nil || result.Status != "needs_attention" {
		t.Fatalf("parent intent: %+v %v", result, err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	server.Close()
	_ = ReconcileBondNetworks(context.Background(), master) // the member's acknowledgement is pending, not refused
	parents, err := BondNetworkInventory(master)
	if err != nil || len(parents) != 1 || parents[0].Stage != "bond" || parents[0].Status == "failed" {
		t.Fatalf("transient refusal failed the parent: %+v %v", parents, err)
	}
}

func TestPromotedBondNetworkReplaysImmutablePrivateReservation(t *testing.T) {
	master := peerStore(t, "new-master", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: master.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	raw := protocol.BondNetworkRequest{OperationID: "parent-1", ClusterID: master.State.ClusterID, HostID: "old-master", Bond: protocol.Bond{ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}, Network: protocol.NetworkRegistration{ClusterID: master.State.ClusterID, HostID: "old-master", Name: "Private", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID}}}}}
	child := protocol.BondRequest{OperationID: bondNetworkChild(raw.OperationID, "bond"), HostID: master.State.HostID, Action: "create", Bond: raw.Bond}
	created, err := ExecuteBondCreate(context.Background(), master, protocol.Command{OperationID: child.OperationID, Kind: "bond-create", Bond: &child})
	if err != nil || created.Bond == nil {
		t.Fatalf("bond intent: %+v %v", created, err)
	}
	bond := created.Bond.Bond
	localOp := bondChildOperation(bond.ID, master.State.HostID, "create", 1)
	local := protocol.BondRequest{OperationID: localOp, HostID: master.State.HostID, Action: "create", Bond: bond}
	if _, err := reserveClusterBondChild(master, master.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: local}); err != nil {
		t.Fatal(err)
	}
	status := protocol.BondStatus{BondID: bond.ID, HostID: master.State.HostID, OperationID: localOp, Action: "create", Status: "succeeded", Device: bond.Bindings[0].Device, Generation: 1, AppliedRevision: 1, Health: "healthy", Usable: true, ObservedAt: time.Now().UTC()}
	if err := recordClusterBondOutcomes(master, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: master.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{status}}); err != nil {
		t.Fatal(err)
	}
	transport := protocol.PrivateBinding{HostID: master.State.HostID, Interface: bond.Bindings[0].Device, Address: "192.0.2.10", BondID: bond.ID}
	network := raw.Network
	network.ID, network.OperationID, network.Generation = "network-"+bondNetworkChild(raw.OperationID, "network-id")[:32], bondNetworkChild(raw.OperationID, "network"), 1
	private := *network.Private
	private.Bindings = []protocol.PrivateBinding{transport}
	network.Private = &private
	networkCommand := protocol.Command{OperationID: network.OperationID, Kind: "network-register", Network: &network}
	if _, err := reservePrivateVNI(master, networkCommand); err != nil {
		t.Fatal(err)
	}
	reservations, err := loadPrivateVNIs(master)
	if err != nil || len(reservations) != 1 {
		t.Fatalf("retained VNI: %+v %v", reservations, err)
	}
	resume := protocol.BondNetworkResumeRequest{OperationID: "resume-1", ParentOperationID: raw.OperationID, ClusterID: raw.ClusterID, ExpectedRevision: 2, Bindings: []protocol.PrivateBinding{transport}}
	operation := protocol.BondNetworkOperation{OperationID: raw.OperationID, ClusterID: raw.ClusterID, HostID: raw.HostID, Revision: 3, Stage: "network", Status: "needs_attention", BondID: bond.ID, Bond: &bond, NetworkID: network.ID, Network: &network, ObservedAt: time.Now().UTC()}
	if err := saveBondNetworkRecords(master, []bondNetworkRecord{{Request: raw, Operation: operation, Resume: &resume, ReservedGrowthBytes: bondNetworkReservedGrowth}}); err != nil {
		t.Fatal(err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	old := executeBondNetworkPrivateRetarget
	defer func() { executeBondNetworkPrivateRetarget = old }()
	called := false
	executeBondNetworkPrivateRetarget = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, reservation protocol.PrivateVNIReservation) (protocol.Result, error) {
		called = true
		if !reflect.DeepEqual(reservation, reservations[0]) {
			t.Fatal("private reservation changed during retarget")
		}
		return protocol.Result{OperationID: reservation.OperationID, Status: "needs_attention"}, nil
	}
	if err := ReconcileBondNetworks(context.Background(), master); err != nil || !called {
		t.Fatalf("promoted parent did not retarget: called=%v %v", called, err)
	}
	after, err := loadPrivateVNIs(master)
	if err != nil || !reflect.DeepEqual(after, reservations) {
		t.Fatalf("immutable VNI receipt changed: %+v %v", after, err)
	}
}

func TestBondNetworkResumeRequiresExactExplicitTransport(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	binding := protocol.BondBinding{HostID: master.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	raw := protocol.BondNetworkRequest{OperationID: "parent-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Bond: protocol.Bond{ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}, Network: protocol.NetworkRegistration{ClusterID: master.State.ClusterID, HostID: master.State.HostID, Name: "Private", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID}}}}}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	allocated, err := normalizeBondCreate(protocol.BondRequest{OperationID: bondNetworkChild(raw.OperationID, "bond"), HostID: master.State.HostID, Action: "create", Bond: raw.Bond}, membership)
	if err != nil {
		t.Fatal(err)
	}
	network := raw.Network
	network.ID, network.OperationID, network.Generation = "network-"+bondNetworkChild(raw.OperationID, "network-id")[:32], bondNetworkChild(raw.OperationID, "network"), 1
	operation := protocol.BondNetworkOperation{OperationID: raw.OperationID, ClusterID: raw.ClusterID, HostID: raw.HostID, Revision: 2, Stage: "waiting-for-transport-address", Status: "needs_attention", BondID: allocated.Bond.ID, Bond: &allocated.Bond, NetworkID: network.ID, Network: &network, ObservedAt: time.Now().UTC()}
	if err := saveBondNetworkRecords(master, []bondNetworkRecord{{Request: raw, Operation: operation, ReservedGrowthBytes: bondNetworkReservedGrowth}}); err != nil {
		t.Fatal(err)
	}
	old := preflightBondNetworkTransport
	defer func() { preflightBondNetworkTransport = old }()
	called := 0
	preflightBondNetworkTransport = func(_ context.Context, _ *Store, _ protocol.ClusterMembership, n protocol.PrivateNetwork) error {
		called++
		if len(n.Bindings) != 1 || n.Bindings[0].Address != "192.0.2.10" {
			t.Fatal("incorrect transport preflight")
		}
		return nil
	}
	resume := protocol.BondNetworkResumeRequest{OperationID: "resume-1", ParentOperationID: raw.OperationID, ClusterID: raw.ClusterID, ExpectedRevision: 2, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID, Interface: "wrong", Address: "192.0.2.10", BondID: allocated.Bond.ID}}}
	command := protocol.Command{OperationID: resume.OperationID, Kind: "bond-network-resume", BondNetworkResume: &resume}
	if result, err := ExecuteBondNetworkResume(context.Background(), master, command); err != nil || result.Status != "failed" || called != 0 {
		t.Fatalf("invalid interface accepted: %+v %v", result, err)
	}
	resume.Bindings[0].Interface = allocated.Bond.Bindings[0].Device
	result, err := ExecuteBondNetworkResume(context.Background(), master, command)
	if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "network" || called != 1 {
		t.Fatalf("explicit transport not retained: %+v %v", result, err)
	}
	if result, err = ExecuteBondNetworkResume(context.Background(), master, command); err != nil || result.Status != "needs_attention" || called != 1 {
		t.Fatalf("resume retry changed: %+v %v", result, err)
	}
	if result, err = CancelBondNetwork(master, protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: raw.OperationID, ClusterID: raw.ClusterID, ExpectedRevision: 3}); err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "failed" {
		t.Fatalf("unadmitted network child could not be cancelled: %+v %v", result, err)
	}
}

func TestBondNetworkCancelRetainsBondAndFencesUntilAck(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	binding := protocol.BondBinding{HostID: master.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	raw := protocol.BondNetworkRequest{OperationID: "parent-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Bond: protocol.Bond{ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}, Network: protocol.NetworkRegistration{ClusterID: master.State.ClusterID, HostID: master.State.HostID, Name: "Private", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID}}}}}
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	allocated, err := normalizeBondCreate(protocol.BondRequest{OperationID: bondNetworkChild(raw.OperationID, "bond"), HostID: master.State.HostID, Action: "create", Bond: raw.Bond}, membership)
	if err != nil {
		t.Fatal(err)
	}
	network := raw.Network
	network.ID, network.OperationID, network.Generation = "network-"+bondNetworkChild(raw.OperationID, "network-id")[:32], bondNetworkChild(raw.OperationID, "network"), 1
	operation := protocol.BondNetworkOperation{OperationID: raw.OperationID, ClusterID: raw.ClusterID, HostID: raw.HostID, Revision: 2, Stage: "waiting-for-transport-address", Status: "needs_attention", BondID: allocated.Bond.ID, Bond: &allocated.Bond, NetworkID: network.ID, Network: &network, ObservedAt: time.Now().UTC()}
	if err := saveBondNetworkRecords(master, []bondNetworkRecord{{Request: raw, Operation: operation, ReservedGrowthBytes: bondNetworkReservedGrowth}}); err != nil {
		t.Fatal(err)
	}
	if err := RefuseActiveBondNetworkParents(master); err == nil {
		t.Fatal("active parent did not fence authority")
	}
	cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: raw.OperationID, ClusterID: raw.ClusterID, ExpectedRevision: 2}
	result, err := CancelBondNetwork(master, cancel)
	if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.BondID != allocated.Bond.ID || result.BondNetwork.Stage != "failed" {
		t.Fatalf("cancellation did not retain bond: %+v %v", result, err)
	}
	if err := RefuseActiveBondNetworkParents(master); err == nil {
		t.Fatal("unreplicated cancellation released the membership fence")
	}
	if again, err := CancelBondNetwork(master, cancel); err != nil || again.Status != "needs_attention" {
		t.Fatalf("unreplicated cancellation retry: %+v %v", again, err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	results, err := CompletedBondNetworkResults(master)
	if err != nil || len(results) != 2 || results[0].OperationID != cancel.OperationID || results[0].Status != "succeeded" || results[1].OperationID != raw.OperationID || results[1].Status != "failed" {
		t.Fatalf("replicated cancellation was not replayed: %+v %v", results, err)
	}
	if err := RefuseActiveBondNetworkParents(master); err != nil {
		t.Fatalf("replicated cancellation kept the membership fence: %v", err)
	}
	before, err := LoadBondNetworkAuthority(master)
	if err != nil || len(before) == 0 {
		t.Fatalf("source history: %s %v", before, err)
	}
	if err := ArchiveTerminalBondNetworkParents(master, raw.ClusterID); err != nil {
		t.Fatal(err)
	}
	if after, err := LoadBondNetworkAuthority(master); err != nil || len(after) != 0 {
		t.Fatalf("active source authority was not retired: %s %v", after, err)
	}
	key := append(append([]byte(raw.ClusterID), 0), before...)
	archivePath := filepath.Join(master.dir, "retired/bond-network-authority", fmt.Sprintf("%x.json", sha256.Sum256(key)))
	data, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	var archive struct {
		ClusterID string          `json:"cluster_id"`
		Raw       json.RawMessage `json:"records"`
	}
	if json.Unmarshal(data, &archive) != nil || archive.ClusterID != raw.ClusterID || !bytes.Equal(archive.Raw, before) {
		t.Fatal("source parent bytes were not preserved")
	}
	if err := ArchiveTerminalBondNetworkParents(master, raw.ClusterID); err != nil {
		t.Fatalf("archive replay: %v", err)
	}
}

func TestBondNetworkCommandsAreAdmittedNotUnsupported(t *testing.T) {
	s := testStore(t)
	commands := []protocol.Command{
		{OperationID: "bn-create", Kind: "bond-network-create"},
		{OperationID: "bn-resume", Kind: "bond-network-resume"},
		{OperationID: "bn-cancel", Kind: "bond-network-cancel"},
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: commands}); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range commands {
		if entry := s.State.Journal[cmd.OperationID]; entry.Status != "pending" {
			t.Fatalf("%s journaled as %q (%s)", cmd.Kind, entry.Status, entry.Error)
		}
	}
}

func cancellationParent(t *testing.T, kind string) (*Store, protocol.BondNetworkRequest) {
	t.Helper()
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	binding := protocol.BondBinding{HostID: master.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	request := protocol.BondNetworkRequest{OperationID: "parent-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Bond: protocol.Bond{ClusterID: master.State.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}, Network: protocol.NetworkRegistration{ClusterID: master.State.ClusterID, HostID: master.State.HostID, Name: "Guests", Kind: kind, VLAN: 10}}
	if kind == "private" {
		request.Network.VLAN = 0
		request.Network.Private = &protocol.PrivateNetwork{MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID}}}
	}
	result, err := ExecuteBondNetworkCreate(context.Background(), master, protocol.Command{OperationID: request.OperationID, Kind: "bond-network-create", BondNetwork: &request})
	if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil {
		t.Fatalf("parent admission: %+v %v", result, err)
	}
	return master, request
}

func cancellationInventory(t *testing.T, s *Store) protocol.BondNetworkOperation {
	t.Helper()
	parents, err := BondNetworkInventory(s)
	if err != nil || len(parents) != 1 {
		t.Fatalf("parent inventory: %+v %v", parents, err)
	}
	return parents[0]
}

func pushCancellationAuthority(t *testing.T, s *Store) {
	t.Helper()
	if err := PushClusterAuthorityReplicas(context.Background(), s, 10*time.Second); err != nil {
		t.Fatal(err)
	}
}

func admitCancellationBond(t *testing.T, s *Store) protocol.Bond {
	t.Helper()
	pushCancellationAuthority(t, s)
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	parent := cancellationInventory(t, s)
	if parent.Stage != "bond" || parent.Bond == nil {
		t.Fatalf("bond was not durably admitted: %+v", parent)
	}
	return *parent.Bond
}

func recordCancellationBondOutcome(t *testing.T, s *Store, bond protocol.Bond, status string) {
	t.Helper()
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	op := bondChildOperation(bond.ID, s.State.HostID, "create", bond.Generation)
	request := protocol.BondRequest{OperationID: op, HostID: s.State.HostID, Action: "create", Bond: bond}
	if _, err := reserveClusterBondChild(s, s.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request}); err != nil {
		t.Fatal(err)
	}
	outcome := protocol.BondStatus{BondID: bond.ID, ClusterID: membership.ClusterID, HostID: s.State.HostID, OperationID: op, Action: "create", Status: status, Device: bond.Bindings[0].Device, Generation: 1, ObservedAt: time.Now().UTC()}
	if status == "succeeded" {
		outcome.AppliedRevision, outcome.Health, outcome.Usable = 1, "healthy", true
	} else if status == "failed" {
		outcome.Effect, outcome.Error = "not-applied", "simulated pre-effect refusal"
	}
	if err := recordClusterBondOutcomes(s, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: s.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{outcome}}); err != nil {
		t.Fatal(err)
	}
}

func cancellationNetworkParent(t *testing.T, kind string) (*Store, protocol.BondNetworkRequest) {
	t.Helper()
	s, request := cancellationParent(t, kind)
	bond := admitCancellationBond(t, s)
	recordCancellationBondOutcome(t, s, bond, "succeeded")
	pushCancellationAuthority(t, s)
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if kind == "private" {
		parent := cancellationInventory(t, s)
		old := preflightBondNetworkTransport
		preflightBondNetworkTransport = func(context.Context, *Store, protocol.ClusterMembership, protocol.PrivateNetwork) error { return nil }
		defer func() { preflightBondNetworkTransport = old }()
		resume := protocol.BondNetworkResumeRequest{OperationID: "resume-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: parent.Revision, Bindings: []protocol.PrivateBinding{{HostID: s.State.HostID, Interface: bond.Bindings[0].Device, Address: "192.0.2.10", BondID: bond.ID}}}
		result, err := ExecuteBondNetworkResume(context.Background(), s, protocol.Command{OperationID: resume.OperationID, Kind: "bond-network-resume", BondNetworkResume: &resume})
		if err != nil || result.Status != "needs_attention" {
			t.Fatalf("transport admission: %+v %v", result, err)
		}
	}
	if parent := cancellationInventory(t, s); parent.Stage != "network" {
		t.Fatalf("network draft was not ready: %+v", parent)
	}
	return s, request
}

func writeCancellationNetworkReceipt(t *testing.T, s *Store, command protocol.Command, status string) []byte {
	t.Helper()
	result := protocol.Result{OperationID: command.OperationID, Status: status, ObservedAt: time.Now().UTC()}
	data, err := json.Marshal(map[string]any{"command": command, "result": result, "stage": "validating"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, command.OperationID+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestBondNetworkCancelBeforeAdmissionStopsChildDispatch(t *testing.T) {
	s, request := cancellationParent(t, "vlan")
	before, err := LoadBondNetworkAuthority(s)
	if err != nil {
		t.Fatal(err)
	}
	cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: 2}
	if result, err := CancelBondNetwork(s, cancel); err != nil || result.Status != "failed" {
		t.Fatalf("stale revision accepted: %+v %v", result, err)
	}
	if after, err := LoadBondNetworkAuthority(s); err != nil || !bytes.Equal(after, before) {
		t.Fatalf("stale cancellation mutated authority: %s %v", after, err)
	}
	cancel.ExpectedRevision = 1
	result, err := CancelBondNetwork(s, cancel)
	if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Status != "failed" || result.BondNetwork.Bond != nil || result.BondNetwork.Error != bondNetworkCancelled {
		t.Fatalf("unadmitted cancellation: %+v %v", result, err)
	}
	if err := RefuseActiveBondNetworkParents(s); err == nil {
		t.Fatal("terminal cancellation released membership before replication")
	}
	if again, err := CancelBondNetwork(s, cancel); err != nil || again.Status != "needs_attention" || !reflect.DeepEqual(again.BondNetwork, result.BondNetwork) {
		t.Fatalf("exact unreplicated retry changed outcome: %+v %v", again, err)
	}
	changed := cancel
	changed.ExpectedRevision = result.BondNetwork.Revision
	if rejected, err := CancelBondNetwork(s, changed); err != nil || rejected.Status != "failed" {
		t.Fatalf("changed cancellation identity accepted: %+v %v", rejected, err)
	}
	pushCancellationAuthority(t, s)
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := RefuseActiveBondNetworkParents(s); err != nil {
		t.Fatalf("replicated cancellation did not release membership: %v", err)
	}
	if again, err := CancelBondNetwork(s, cancel); err != nil || again.Status != "succeeded" {
		t.Fatalf("exact acknowledged cancellation retry: %+v %v", again, err)
	}
	for _, kind := range []string{"bond", "network"} {
		if _, err := os.Stat(filepath.Join(s.dir, vmhost.JournalDir, bondNetworkChild(request.OperationID, kind)+".json")); !os.IsNotExist(err) {
			t.Fatalf("cancelled parent dispatched %s child: %v", kind, err)
		}
	}
	ClearClusterReplicaPostAcksForTest(s)
	if err := RefuseActiveBondNetworkParents(s); err == nil {
		t.Fatal("lost POST acknowledgement retained membership permission")
	}
	pushCancellationAuthority(t, s)
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := RefuseActiveBondNetworkParents(s); err != nil {
		t.Fatalf("recovered acknowledgement did not release membership: %v", err)
	}
	bondNetworkMu.Lock()
	delete(bondNetworkAcknowledgements, s.dir)
	bondNetworkMu.Unlock()
	if err := RefuseActiveBondNetworkParents(s); err == nil {
		t.Fatal("restart lost derived ACK evidence but released membership")
	}
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if err := RefuseActiveBondNetworkParents(s); err != nil {
		t.Fatalf("restart did not reestablish derived evidence: %v", err)
	}
}

func TestBondNetworkCancelRetainsSettledBondWithoutNetworkDispatch(t *testing.T) {
	for _, status := range []string{"succeeded", "failed"} {
		t.Run(status, func(t *testing.T) {
			s, request := cancellationParent(t, "vlan")
			bond := admitCancellationBond(t, s)
			recordCancellationBondOutcome(t, s, bond, status)
			before, err := ClusterBondAuthority(s)
			if err != nil {
				t.Fatal(err)
			}
			parent := cancellationInventory(t, s)
			cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: parent.Revision}
			result, err := CancelBondNetwork(s, cancel)
			if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "failed" || result.BondNetwork.BondID != bond.ID || result.BondNetwork.NetworkID != parent.NetworkID {
				t.Fatalf("settled child cancellation: %+v %v", result, err)
			}
			pushCancellationAuthority(t, s)
			if err := ReconcileBondNetworks(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			if after, err := ClusterBondAuthority(s); err != nil || !reflect.DeepEqual(after, before) {
				t.Fatalf("cancellation changed retained bond authority: %+v %v", after, err)
			}
			if _, err := os.Stat(filepath.Join(s.dir, vmhost.JournalDir, parent.Network.OperationID+".json")); !os.IsNotExist(err) {
				t.Fatalf("cancellation dispatched network child: %v", err)
			}
		})
	}
}

func TestBondNetworkCancelAmbiguousBondWaitsForExactTerminalOutcome(t *testing.T) {
	s, request := cancellationParent(t, "vlan")
	bond := admitCancellationBond(t, s)
	recordCancellationBondOutcome(t, s, bond, "needs_attention")
	parent := cancellationInventory(t, s)
	cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: parent.Revision}
	result, err := CancelBondNetwork(s, cancel)
	if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "bond" || result.BondNetwork.Error != bondNetworkCancellationPending {
		t.Fatalf("ambiguous bond was force-settled: %+v %v", result, err)
	}
	pushCancellationAuthority(t, s)
	for range 2 {
		if err := ReconcileBondNetworks(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	if current := cancellationInventory(t, s); current.Revision != result.BondNetwork.Revision || current.Status != "needs_attention" {
		t.Fatalf("ambiguous cancellation advanced: %+v", current)
	}
	if err := RefuseActiveBondNetworkParents(s); err == nil {
		t.Fatal("ambiguous child released membership fence")
	}
	results, err := CompletedBondNetworkResults(s)
	if err != nil || len(results) != 1 || results[0].OperationID != cancel.OperationID || results[0].Status != "needs_attention" {
		t.Fatalf("accepted intent was reported as settled: %+v %v", results, err)
	}
	recordCancellationBondOutcome(t, s, bond, "succeeded")
	pushCancellationAuthority(t, s)
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	terminal := cancellationInventory(t, s)
	if terminal.Stage != "failed" || terminal.BondID != bond.ID || terminal.NetworkID != parent.NetworkID || terminal.Revision != result.BondNetwork.Revision+1 {
		t.Fatalf("authentic terminal outcome did not settle cancellation: %+v", terminal)
	}
	if err := RefuseActiveBondNetworkParents(s); err == nil {
		t.Fatal("terminal revision released membership before acknowledgement")
	}
	if retry, err := CancelBondNetwork(s, cancel); err != nil || retry.Status != "needs_attention" || retry.BondNetwork.Revision != terminal.Revision {
		t.Fatalf("exact cancellation could not replay later revision: %+v %v", retry, err)
	}
	pushCancellationAuthority(t, s)
	if retry, err := CancelBondNetwork(s, cancel); err != nil || retry.Status != "succeeded" {
		t.Fatalf("settled cancellation did not complete: %+v %v", retry, err)
	}
	if err := RefuseActiveBondNetworkParents(s); err != nil {
		t.Fatalf("settled replicated cancellation retained fence: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, vmhost.JournalDir, parent.Network.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatalf("cancelled bond parent dispatched network child: %v", err)
	}
}

func TestBondNetworkCancelRetainsTerminalNetworkAndAllocation(t *testing.T) {
	for _, kind := range []string{"vlan", "private"} {
		for _, status := range []string{"succeeded", "failed"} {
			t.Run(kind+"/"+status, func(t *testing.T) {
				s, request := cancellationNetworkParent(t, kind)
				parent := cancellationInventory(t, s)
				network := *parent.Network
				command := protocol.Command{OperationID: network.OperationID, Kind: "network-register", Network: &network}
				if kind == "private" {
					var err error
					command, err = reservePrivateVNI(s, command)
					if err != nil {
						t.Fatal(err)
					}
				}
				before := writeCancellationNetworkReceipt(t, s, command, status)
				allocations, err := loadPrivateVNIs(s)
				if err != nil {
					t.Fatal(err)
				}
				cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: parent.Revision}
				result, err := CancelBondNetwork(s, cancel)
				if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "failed" || result.BondNetwork.BondID != parent.BondID || result.BondNetwork.NetworkID != network.ID {
					t.Fatalf("terminal network cancellation: %+v %v", result, err)
				}
				if kind == "private" && status == "succeeded" && result.BondNetwork.Network.Private.VNI != command.Network.Private.VNI {
					t.Fatal("retained successful network lost allocated VNI")
				}
				pushCancellationAuthority(t, s)
				if err := ReconcileBondNetworks(context.Background(), s); err != nil {
					t.Fatal(err)
				}
				if after, err := os.ReadFile(filepath.Join(s.dir, vmhost.JournalDir, command.OperationID+".json")); err != nil || !bytes.Equal(before, after) {
					t.Fatalf("cancellation rewrote or removed terminal network: %s %v", after, err)
				}
				if after, err := loadPrivateVNIs(s); err != nil || !reflect.DeepEqual(after, allocations) {
					t.Fatalf("cancellation changed retained allocations: %+v %v", after, err)
				}
			})
		}
	}
}

func TestBondNetworkCancelAmbiguousNetworkNeverDispatchesAgain(t *testing.T) {
	for _, kind := range []string{"vlan", "private"} {
		t.Run(kind, func(t *testing.T) {
			s, request := cancellationNetworkParent(t, kind)
			parent := cancellationInventory(t, s)
			network := *parent.Network
			command := protocol.Command{OperationID: network.OperationID, Kind: "network-register", Network: &network}
			if kind == "private" {
				var err error
				command, err = reservePrivateVNI(s, command)
				if err != nil {
					t.Fatal(err)
				}
			}
			before := writeCancellationNetworkReceipt(t, s, command, "needs_attention")
			oldVLAN, oldPrivate := executeBondNetworkVLAN, executeBondNetworkPrivateRetarget
			defer func() { executeBondNetworkVLAN, executeBondNetworkPrivateRetarget = oldVLAN, oldPrivate }()
			executeBondNetworkVLAN = func(context.Context, *vmhost.ManagedEngine, protocol.Command, func() (func(), error)) (protocol.Result, error) {
				t.Fatal("cancelled parent dispatched VLAN child")
				return protocol.Result{}, nil
			}
			executeBondNetworkPrivateRetarget = func(context.Context, *Store, *vmhost.ManagedEngine, protocol.PrivateVNIReservation) (protocol.Result, error) {
				t.Fatal("cancelled parent dispatched private child")
				return protocol.Result{}, nil
			}
			cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: parent.Revision}
			result, err := CancelBondNetwork(s, cancel)
			if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "network" || result.BondNetwork.Error != bondNetworkCancellationPending {
				t.Fatalf("ambiguous network was force-settled: %+v %v", result, err)
			}
			pushCancellationAuthority(t, s)
			for range 2 {
				if err := ReconcileBondNetworks(context.Background(), s); err != nil {
					t.Fatal(err)
				}
			}
			if retry, err := CancelBondNetwork(s, cancel); err != nil || retry.Status != "needs_attention" || !reflect.DeepEqual(retry.BondNetwork, result.BondNetwork) {
				t.Fatalf("ambiguous exact retry changed: %+v %v", retry, err)
			}
			if err := RefuseActiveBondNetworkParents(s); err == nil {
				t.Fatal("ambiguous network released membership fence")
			}
			if after, err := os.ReadFile(filepath.Join(s.dir, vmhost.JournalDir, command.OperationID+".json")); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("cancellation changed ambiguous child evidence: %s %v", after, err)
			}
			writeCancellationNetworkReceipt(t, s, command, "succeeded")
			pushCancellationAuthority(t, s)
			if err := ReconcileBondNetworks(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			terminal := cancellationInventory(t, s)
			if terminal.Stage != "failed" || terminal.BondID != parent.BondID || terminal.NetworkID != parent.NetworkID || terminal.Revision != result.BondNetwork.Revision+1 {
				t.Fatalf("terminal network receipt did not settle cancellation: %+v", terminal)
			}
			if err := RefuseActiveBondNetworkParents(s); err == nil {
				t.Fatal("new terminal network revision released membership before replication")
			}
			pushCancellationAuthority(t, s)
			if retry, err := CancelBondNetwork(s, cancel); err != nil || retry.Status != "succeeded" {
				t.Fatalf("terminal network cancellation retry: %+v %v", retry, err)
			}
			if err := RefuseActiveBondNetworkParents(s); err != nil {
				t.Fatalf("replicated terminal network retained membership fence: %v", err)
			}
		})
	}
}

func TestBondNetworkParentCompletesFromExactAppliedJournal(t *testing.T) {
	s, _ := cancellationNetworkParent(t, "vlan")
	parent := cancellationInventory(t, s)
	command := protocol.Command{OperationID: parent.Network.OperationID, Kind: "network-register", Network: parent.Network}
	writeCancellationNetworkReceipt(t, s, command, "succeeded")
	applied, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil || len(applied) != 1 || applied[0].OperationID != "" {
		t.Fatalf("actual applied projection did not omit envelope metadata: %+v %v", applied, err)
	}
	old := executeBondNetworkVLAN
	defer func() { executeBondNetworkVLAN = old }()
	executeBondNetworkVLAN = func(context.Context, *vmhost.ManagedEngine, protocol.Command, func() (func(), error)) (protocol.Result, error) {
		t.Fatal("already-applied child was dispatched again")
		return protocol.Result{}, nil
	}
	pushCancellationAuthority(t, s)
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	terminal := cancellationInventory(t, s)
	if terminal.Stage != "completed" || terminal.Status != "succeeded" || terminal.NetworkID != parent.NetworkID || terminal.Network.OperationID != command.OperationID {
		t.Fatalf("terminal child identity was lost in projection: %+v", terminal)
	}
}

func TestBondNetworkParentRefusesWrongAppliedChildEvidence(t *testing.T) {
	for _, mismatch := range []string{"configuration", "operation"} {
		t.Run(mismatch, func(t *testing.T) {
			s, _ := cancellationNetworkParent(t, "vlan")
			parent := cancellationInventory(t, s)
			network := *parent.Network
			command := protocol.Command{OperationID: network.OperationID, Kind: "network-register", Network: &network}
			if mismatch == "configuration" {
				network.Name = "Different intent"
			} else {
				command.OperationID = "different-operation"
			}
			writeCancellationNetworkReceipt(t, s, command, "succeeded")
			pushCancellationAuthority(t, s)
			if err := ReconcileBondNetworks(context.Background(), s); err == nil {
				t.Fatal("mismatched terminal child evidence was accepted")
			}
			current := cancellationInventory(t, s)
			if current.Revision != parent.Revision || current.Status != "needs_attention" {
				t.Fatalf("mismatched child changed parent outcome: %+v", current)
			}
		})
	}
}

func TestBondNetworkCancelReservedPrivateChildWithoutReceiptStaysFenced(t *testing.T) {
	s, request := cancellationNetworkParent(t, "private")
	parent := cancellationInventory(t, s)
	command := protocol.Command{OperationID: parent.Network.OperationID, Kind: "network-register", Network: parent.Network}
	if _, err := reservePrivateVNI(s, command); err != nil {
		t.Fatal(err)
	}
	cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: parent.Revision}
	result, err := CancelBondNetwork(s, cancel)
	if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "network" || result.BondNetwork.Error != bondNetworkCancellationPending {
		t.Fatalf("missing owner receipt force-settled admitted private allocation: %+v %v", result, err)
	}
	pushCancellationAuthority(t, s)
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, vmhost.JournalDir, command.OperationID+".json")); !os.IsNotExist(err) {
		t.Fatalf("cancelled parent dispatched reserved private child: %v", err)
	}
	if err := RefuseActiveBondNetworkParents(s); err == nil {
		t.Fatal("reserved private child without an outcome released membership")
	}
}

func TestBondNetworkCancelSerializesWithDispatchedChild(t *testing.T) {
	s, request := cancellationNetworkParent(t, "vlan")
	parent := cancellationInventory(t, s)
	pushCancellationAuthority(t, s)
	entered, release := make(chan struct{}), make(chan struct{})
	released := false
	releaseWork := func() {
		if !released {
			released = true
			close(release)
		}
	}
	old := executeBondNetworkVLAN
	executeBondNetworkVLAN = func(_ context.Context, _ *vmhost.ManagedEngine, command protocol.Command, _ func() (func(), error)) (protocol.Result, error) {
		close(entered)
		<-release
		writeCancellationNetworkReceipt(t, s, command, "failed")
		return protocol.Result{OperationID: command.OperationID, Status: "failed", Error: "simulated terminal child failure"}, nil
	}
	worker := make(chan error, 1)
	go func() { worker <- ReconcileBondNetworks(context.Background(), s) }()
	t.Cleanup(func() {
		releaseWork()
		select {
		case err := <-worker:
			if err != nil {
				t.Errorf("child reconciliation: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("child reconciliation did not stop")
		}
		executeBondNetworkVLAN = old
	})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("child dispatch did not start")
	}
	cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: parent.Revision}
	cancelled := make(chan protocol.Result, 1)
	go func() {
		result, _ := CancelBondNetwork(s, cancel)
		cancelled <- result
	}()
	select {
	case result := <-cancelled:
		t.Fatalf("cancellation crossed an executing child boundary: %+v", result)
	case <-time.After(50 * time.Millisecond):
	}
	releaseWork()
	select {
	case result := <-cancelled:
		if result.Status != "failed" || result.BondNetwork != nil {
			t.Fatalf("stale revision after child completion was accepted: %+v", result)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serialized cancellation did not finish")
	}
	records, err := readBondNetworkRecords(s)
	if err != nil || len(records) != 1 || records[0].Cancel != nil || records[0].Operation.Status != "failed" {
		t.Fatalf("stale cancellation replaced terminal child evidence: %+v %v", records, err)
	}
}

func TestBondNetworkCancelPersistsStopDespiteUnreadableChildEvidence(t *testing.T) {
	s, request := cancellationNetworkParent(t, "vlan")
	parent := cancellationInventory(t, s)
	path := filepath.Join(s.dir, vmhost.JournalDir, parent.Network.OperationID+".json")
	corrupt := []byte(`{"command":`)
	if err := os.WriteFile(path, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	cancel := protocol.BondNetworkCancelRequest{OperationID: "cancel-1", ParentOperationID: request.OperationID, ClusterID: request.ClusterID, ExpectedRevision: parent.Revision}
	result, err := CancelBondNetwork(s, cancel)
	if err != nil || result.Status != "needs_attention" || result.BondNetwork == nil || result.BondNetwork.Stage != "network" || result.BondNetwork.Error != bondNetworkCancellationPending {
		t.Fatalf("unreadable child prevented durable stop: %+v %v", result, err)
	}
	records, err := readBondNetworkRecords(s)
	if err != nil || len(records) != 1 || records[0].Cancel == nil || !reflect.DeepEqual(*records[0].Cancel, cancel) {
		t.Fatalf("stop receipt was not durably retained: %+v %v", records, err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, corrupt) {
		t.Fatalf("stop changed unreadable child evidence: %s %v", after, err)
	}
	if err := RefuseActiveBondNetworkParents(s); err == nil {
		t.Fatal("unreadable child released membership")
	}
	command := protocol.Command{OperationID: parent.Network.OperationID, Kind: "network-register", Network: parent.Network}
	repaired := writeCancellationNetworkReceipt(t, s, command, "needs_attention")
	old := executeBondNetworkVLAN
	defer func() { executeBondNetworkVLAN = old }()
	executeBondNetworkVLAN = func(context.Context, *vmhost.ManagedEngine, protocol.Command, func() (func(), error)) (protocol.Result, error) {
		t.Fatal("parent restarted child after evidence became readable")
		return protocol.Result{}, nil
	}
	pushCancellationAuthority(t, s)
	if err := ReconcileBondNetworks(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if retry, err := CancelBondNetwork(s, cancel); err != nil || retry.Status != "needs_attention" || retry.BondNetwork.Status != "needs_attention" {
		t.Fatalf("unresolved stop could not be replayed: %+v %v", retry, err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, repaired) {
		t.Fatalf("cancelled parent redrove repaired child: %s %v", after, err)
	}
}
