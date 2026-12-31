// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestPrivateAuthorityConfirmationPreservesPushFailure(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	command := p06PrivateCommand(s, "private-1", "private-create")
	normalized, err := reservePrivateVNI(s, command)
	if err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	clusterReplicaMu.Lock()
	clusterReplicaPushing[s.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() {
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, s.dir)
		clusterReplicaMu.Unlock()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := confirmPrivateNetworkAuthority(ctx, s, membership, normalized, false); !errors.Is(err, errClusterAuthorityReplicaBusy) {
		t.Fatalf("push failure hidden by an unrelated authority error: %v", err)
	}
	retained, err := loadPrivateVNIs(s)
	if err != nil || len(retained) != 1 || retained[0].VNI != normalized.Network.Private.VNI {
		t.Fatalf("pending confirmation lost its retry reservation: %+v %v", retained, err)
	}
}

func TestPrivateNetworkPreallocationFailureRemovalIsHostAuthoritative(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	command := protocol.Command{OperationID: "remove-private", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: "private-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: 1}}
	for range 2 {
		result, err := runManagedCommand(context.Background(), engine, s, command)
		if err != nil || result.Status != "succeeded" {
			t.Fatalf("preallocation removal or replay: %+v %v", result, err)
		}
	}
	if removed, err := engine.NetworkRemoved("private-1"); err != nil || !removed {
		t.Fatalf("no durable Core removal: %v %v", removed, err)
	}
}

func TestPrivateNetworkPreallocationRemovalKeepsClusterVMFence(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	state := clusterVMState{VMs: map[string]clusterVMRecord{"guest-1": {Spec: protocol.VMCreateSpec{ID: "guest-1", NICs: []protocol.VMNIC{{NetworkID: "private-1"}}}}}}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	command := protocol.Command{OperationID: "remove-private", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: "private-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: 1}}
	result, err := runManagedCommand(context.Background(), engine, s, command)
	if err != nil || result.Status != "failed" {
		t.Fatalf("cluster reference did not refuse deletion: %+v %v", result, err)
	}
	if removed, err := engine.NetworkRemoved("private-1"); err != nil || removed {
		t.Fatalf("refused removal published an absence tombstone: %v %v", removed, err)
	}
}

func TestPrivateVNIReservationReplayAndRetention(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	if err := makeStateGroups(s.dir); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "op-1", Kind: "network-register", Network: &protocol.NetworkRegistration{
		ID: "net-1", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450},
	}}
	first, err := reservePrivateVNI(s, cmd)
	if err != nil || first.Network.Private.VNI != 1 {
		t.Fatalf("first reservation: %+v %v", first.Network, err)
	}
	replayed, err := reservePrivateVNI(s, cmd)
	if err != nil || replayed.Network.Private.VNI != 1 {
		t.Fatalf("replay: %+v %v", replayed.Network, err)
	}
	changed := cmd
	network := *cmd.Network
	private := *network.Private
	private.MTU = 1400
	network.Private, changed.Network = &private, &network
	if _, err := reservePrivateVNI(s, changed); err == nil {
		t.Fatal("changed request reused the reservation")
	}
	other := cmd
	other.OperationID = "op-2"
	otherNetwork := *cmd.Network
	otherNetwork.ID = "net-2"
	other.Network = &otherNetwork
	next, err := reservePrivateVNI(s, other)
	if err != nil || next.Network.Private.VNI != 2 {
		t.Fatalf("retained first allocation: %+v %v", next.Network, err)
	}
}

func TestPrivateVNIReservationRefusesSourceJoin(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	membership := peer.Membership
	cmd := protocol.Command{OperationID: "op-join", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-join", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	clusterPeerMu.Lock()
	result := make(chan error, 1)
	go func() {
		_, err := reservePrivateVNIForMembership(s, membership, cmd)
		result <- err
	}()
	peer.PendingJoin = &clusterPendingJoin{Stage: "precheck", Status: "pending"}
	if err := saveClusterPeer(s, peer); err != nil {
		clusterPeerMu.Unlock()
		t.Fatal(err)
	}
	clusterPeerMu.Unlock()
	if err := <-result; err == nil {
		t.Fatal("allocated a private VNI during a pending source join")
	}
	if _, err := reserveClusterResourceMutation(s, membership, "network", "net-join", "map-join"); err == nil {
		t.Fatal("reserved a private network map during a pending source join")
	}
	reservations, err := loadPrivateVNIs(s)
	if err != nil || len(reservations) != 0 {
		t.Fatalf("unexpected reservation during join: %+v, %v", reservations, err)
	}
	peer.PendingJoin = nil
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	if _, err := reservePrivateVNIForMembership(s, membership, cmd); err != nil {
		t.Fatalf("reservation after join fence cleared: %v", err)
	}
}

func privateReservationForTest(id, operation string, vni uint32) protocol.PrivateVNIReservation {
	request := protocol.Command{OperationID: operation, Kind: "network-register", Network: &protocol.NetworkRegistration{ID: id, Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	b, _ := json.Marshal(request)
	return protocol.PrivateVNIReservation{NetworkID: id, OperationID: operation, RequestDigest: fmt.Sprintf("%x", sha256.Sum256(b)), VNI: vni, Request: &request}
}

func TestPrivateVNIAdoptionPreservesReservationsAndRefusesConflicts(t *testing.T) {
	s := &Store{dir: t.TempDir()}
	if err := makeStateGroups(s.dir); err != nil {
		t.Fatal(err)
	}
	first := privateReservationForTest("net-1", "op-1", 1)
	second := privateReservationForTest("net-2", "op-2", 2)
	if err := adoptPrivateVNIs(s, []protocol.PrivateVNIReservation{first}); err != nil {
		t.Fatal(err)
	}
	if err := adoptPrivateVNIs(s, []protocol.PrivateVNIReservation{first, second}); err != nil {
		t.Fatal(err)
	}
	if err := adoptPrivateVNIs(s, []protocol.PrivateVNIReservation{first, second}); err != nil {
		t.Fatal(err)
	}
	conflict := second
	conflict.VNI = first.VNI
	if err := adoptPrivateVNIs(s, []protocol.PrivateVNIReservation{conflict}); err == nil {
		t.Fatal("conflicting reservation accepted")
	}
	got, err := loadPrivateVNIs(s)
	if err != nil || len(got) != 2 || !reflect.DeepEqual(got[0], first) || !reflect.DeepEqual(got[1], second) {
		t.Fatalf("stored reservations after conflict: %+v, %v", got, err)
	}
}

func TestPrivateVNIAuthorityRequiresMatchingReservation(t *testing.T) {
	network := protocol.NetworkRegistration{ID: "net-1", Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450}}
	reservation := privateReservationForTest("net-1", "op-1", 7)
	if err := validatePrivateVNIAuthority([]protocol.NetworkRegistration{network}, nil); err == nil {
		t.Fatal("authority without VNI reservation accepted")
	}
	if err := validatePrivateVNIAuthority([]protocol.NetworkRegistration{network}, []protocol.PrivateVNIReservation{reservation}); err != nil {
		t.Fatal(err)
	}
	reservation.VNI++
	if err := validatePrivateVNIAuthority([]protocol.NetworkRegistration{network}, []protocol.PrivateVNIReservation{reservation}); err == nil {
		t.Fatal("authority with incorrect VNI accepted")
	}
}

func TestPrivateNetworkMemberProjectionPreservesAuthority(t *testing.T) {
	want := protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "member-1", Interface: "eth1", Address: "192.0.2.2"}}}
	n := protocol.NetworkRegistration{ID: "net-1", Kind: "private", HostID: "master-1", Source: "npb-example", Private: &want, Generation: 4}
	got := clusterNetworkFor(n, "member-1", "master-1")
	if got.HostID != "member-1" || got.Source != n.Source || got.Generation != 4 || !reflect.DeepEqual(got.Private, &want) {
		t.Fatalf("member projection lost private authority: %+v", got)
	}
}

func TestPrivateMemberBootDoesNotRestoreRetainedTunnel(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other")
	joinPeerMember(t, master, member)
	bridge, _ := vmhost.PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "member-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}}}}
	writeAppliedClusterNetwork(t, member, network)
	if err := member.Close(); err != nil {
		t.Fatal(err)
	}
	if err := RestorePrivateNetworksAtBoot(context.Background(), member.dir); err != nil {
		t.Fatalf("member boot attempted retained tunnel restore: %v", err)
	}
}

func TestPrivateBindingChangesIncludesClearsAndIsOrdered(t *testing.T) {
	current := []protocol.PrivateBinding{{HostID: "a", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "b", Interface: "eth0", Address: "192.0.2.2"}}
	desired := []protocol.PrivateBinding{{HostID: "b", Interface: "eth1", Address: "192.0.2.3"}, {HostID: "c", Interface: "eth0", Address: "192.0.2.4"}}
	want := []protocol.PrivateBinding{{HostID: "a"}, {HostID: "b", Interface: "eth1", Address: "192.0.2.3"}, {HostID: "c", Interface: "eth0", Address: "192.0.2.4"}}
	if got := privateBindingChanges(current, desired); !reflect.DeepEqual(got, want) {
		t.Fatalf("changes: %+v", got)
	}
}

func TestPrivateMapSettlementWaitsForMemberGeneration(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other")
	joinPeerMember(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	bridge, _ := vmhost.PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}}}}
	writeAppliedClusterNetwork(t, master, network)
	binding := protocol.PrivateBinding{HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}
	command := protocol.Command{OperationID: "private-map-1", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: "net-1", ClusterID: "cluster-1", HostID: "master-1", ExpectedGeneration: 1, PrivateBinding: &binding}}
	b, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: command.OperationID, Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, command.OperationID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	network.Private.Bindings = append(network.Private.Bindings, binding)
	network.Generation = 2
	digest, err := privateEndpointDigest(*network.Private, 2, membership.Generation)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := loadClusterStorage(master)
	if err != nil {
		t.Fatal(err)
	}
	storage.Mutations[clusterResourceMutationKey("network", network.ID)] = command.OperationID
	if err = saveClusterStorage(master, storage); err != nil {
		t.Fatal(err)
	}
	outcomes := []protocol.ManagedOutcome{{OperationID: command.OperationID, Kind: "network-map", Status: "succeeded"}}
	if got := guardPrivateNetworkOutcomes(master, outcomes); got[0].Status != "needs_attention" {
		t.Fatalf("pending map reported successful: %+v", got)
	}
	if err = settlePrivateNetworkMap(master, membership, network, digest); err == nil {
		t.Fatal("missing member acknowledgement released map")
	}
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(master) })
	server := serveMasterPeer(t, master, nil, nil)
	client, err := ClusterPeerClient(member, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for _, skew := range []time.Duration{-5 * time.Minute, 5 * time.Minute} {
		access := protocol.ClusterNetworkAccess{NetworkID: network.ID, HostID: member.State.HostID, Generation: 2, MembershipGeneration: membership.Generation, EndpointDigest: digest, State: "unknown", Error: "awaiting private network path verification", ObservedAt: time.Now().UTC().Add(skew)}
		payload, err := json.Marshal(access)
		if err != nil {
			t.Fatal(err)
		}
		started := time.Now().UTC()
		response, err := client.Post(server.URL+clusterNetworkPath+network.ID+"/access", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNoContent {
			t.Fatalf("member reconciliation refused: %s", response.Status)
		}
		clusterNetworkMu.Lock()
		stored := privateNetworkReconciled[master.dir][network.ID][member.State.HostID]
		clusterNetworkMu.Unlock()
		if stored.ObservedAt.Before(started) || stored.ObservedAt.After(time.Now().UTC()) {
			t.Fatalf("member clock skew %s changed receipt age: %s", skew, stored.ObservedAt)
		}
	}
	clusterNetworkMu.Lock()
	access := privateNetworkReconciled[master.dir][network.ID][member.State.HostID]
	access.ObservedAt = time.Now().UTC().Add(-privateObservationLifetime - time.Second)
	privateNetworkReconciled[master.dir][network.ID][member.State.HostID] = access
	clusterNetworkMu.Unlock()
	if err = settlePrivateNetworkMap(master, membership, network, digest); err == nil {
		t.Fatal("stale reconciliation receipt released map")
	}
	clusterNetworkMu.Lock()
	access.ObservedAt = time.Now().UTC()
	privateNetworkReconciled[master.dir][network.ID][member.State.HostID] = access
	clusterNetworkMu.Unlock()
	if err = settlePrivateNetworkMap(master, membership, network, digest); err != nil {
		t.Fatal(err)
	}
	storage, err = loadClusterStorage(master)
	if err != nil || storage.Mutations[clusterResourceMutationKey("network", network.ID)] != "" {
		t.Fatalf("marker not settled: %v", err)
	}
	outcomes[0].Status = "succeeded"
	if got := guardPrivateNetworkOutcomes(master, outcomes); got[0].Status != "needs_attention" {
		t.Fatalf("settled mutation without current path proof reported successful: %+v", got)
	}
}

func TestPrivateNetworkProofPeerEndpointRejectsExpiredEvidence(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other")
	joinPeerMember(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	bridge, _ := vmhost.PrivateNetworkDevices("net-1")
	network := protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}, {HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}}}}
	writeAppliedClusterNetwork(t, master, network)
	digest, err := privateEndpointDigest(*network.Private, 1, membership.Generation)
	if err != nil {
		t.Fatal(err)
	}
	now, expires := time.Now().UTC(), time.Now().UTC().Add(time.Minute)
	proof := protocol.ClusterNetworkAccess{NetworkID: network.ID, HostID: member.State.HostID, Generation: 1, MembershipGeneration: membership.Generation, EndpointDigest: digest, EffectiveMTU: 1450, PolicyVerified: true, State: "ready", ObservedAt: now, ExpiresAt: &expires, Peers: []protocol.PrivateNetworkPeerAccess{{HostID: "master-1", Forward: true, Reverse: true, ObservedAt: now}}}
	clusterNetworkMu.Lock()
	clusterNetworkAccessFor(master)[network.ID] = map[string]protocol.ClusterNetworkAccess{member.State.HostID: proof}
	clusterNetworkMu.Unlock()
	t.Cleanup(func() { ClearClusterNetworkAccessForTest(master) })
	server := serveMasterPeer(t, master, nil, nil)
	client, err := ClusterPeerClient(member, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	response, err := client.Get(server.URL + clusterNetworkPath + network.ID + "/private-access")
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("proof request failed: %v", err)
	}
	response.Body.Close()
	access, err := fetchPrivateNetworkAccess(context.Background(), member, network.ID)
	memberNetwork := network
	memberNetwork.HostID = member.State.HostID
	if err != nil || vmhost.CheckPrivateNetworkProof(memberNetwork, access) != nil {
		t.Fatalf("real peer endpoint did not supply usable authority time: %v", err)
	}
	clusterNetworkMu.Lock()
	expires = time.Now().Add(-time.Second)
	proof.ExpiresAt = &expires
	clusterNetworkAccessFor(master)[network.ID][member.State.HostID] = proof
	clusterNetworkMu.Unlock()
	response, err = client.Get(server.URL + clusterNetworkPath + network.ID + "/private-access")
	if err != nil || response.StatusCode != http.StatusConflict {
		t.Fatalf("expired proof accepted: %v", err)
	}
	response.Body.Close()
}
func TestPrivateRetargetRefusesNonMasterAndChangedReservation(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	member := lab.host("member-1")
	original := protocol.Command{OperationID: "retarget-1", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "old-master", Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	encoded, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	reservation := protocol.PrivateVNIReservation{NetworkID: "net-1", OperationID: "retarget-1", VNI: 7, RequestDigest: fmt.Sprintf("%x", sha256.Sum256(encoded)), Request: &original}
	engine := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir))
	if _, err := executeRetargetedPrivateReservation(context.Background(), member, engine, reservation); err == nil {
		t.Fatal("member retargeted without current master authority")
	}
	changed := reservation
	changed.RequestDigest = fmt.Sprintf("%064d", 0)
	if _, err := executeRetargetedPrivateReservation(context.Background(), master, vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir)), changed); err == nil {
		t.Fatal("changed reservation digest accepted")
	}
}

func TestPrivateAuthorityConfirmationWaitsForBackgroundPush(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	command := p06PrivateCommand(s, "private-1", "private-create")
	normalized, err := reservePrivateVNI(s, command)
	if err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	clusterReplicaMu.Lock()
	clusterReplicaPushing[s.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() { clusterReplicaMu.Lock(); delete(clusterReplicaPushing, s.dir); clusterReplicaMu.Unlock() })
	time.AfterFunc(100*time.Millisecond, func() { clusterReplicaMu.Lock(); delete(clusterReplicaPushing, s.dir); clusterReplicaMu.Unlock() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := confirmPrivateNetworkAuthority(ctx, s, membership, normalized, false); err != nil {
		t.Fatalf("background push prevented private authority confirmation: %v", err)
	}
}

func TestCompletedPrivateMapHistorySurvivesLaterNetworkChanges(t *testing.T) {
	for _, scenario := range []string{"new generation", "network removed", "proof expired"} {
		t.Run(scenario, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			binding := protocol.PrivateBinding{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}
			cmd := protocol.Command{OperationID: "completed-map", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: "net-1", ClusterID: "cluster-1", HostID: "master-1", ExpectedGeneration: 1, PrivateBinding: &binding}}
			old := time.Now().UTC().Add(-48 * time.Hour)
			s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "succeeded", RequestedAt: old.Add(-time.Minute), ObservedAt: old}
			dir := filepath.Join(s.dir, vmhost.JournalDir)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(map[string]any{"command": cmd, "result": protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: old}})
			if err := os.WriteFile(filepath.Join(dir, cmd.OperationID+".json"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			// Current generations and path proofs describe network health, not a settled task.
			if scenario != "network removed" {
				generation := uint64(2)
				if scenario == "new generation" {
					generation = 3
				}
				writeAppliedClusterNetwork(t, s, protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Generation: generation, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{binding}}})
			}
			outcomes := guardPrivateNetworkOutcomes(s, []protocol.ManagedOutcome{{OperationID: cmd.OperationID, Kind: cmd.Kind, Status: "succeeded", ObservedAt: old}})
			if len(outcomes) != 1 || outcomes[0].Status != "succeeded" || outcomes[0].Error != "" || !outcomes[0].ObservedAt.Equal(old) {
				t.Fatalf("completed history changed: %+v", outcomes)
			}
		})
	}
}

func TestPrivateMapOutcomeReportingRequiresSettledCurrentProof(t *testing.T) {
	for _, scenario := range []string{"ready", "later generation", "superseded binding", "pending", "other mutation", "expired", "wrong digest", "wrong authority", "missing member proof", "native pending"} {
		t.Run(scenario, func(t *testing.T) {
			master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other")
			joinPeerMember(t, master, member)
			t.Cleanup(func() { ClearClusterNetworkAccessForTest(master) })
			membership, err := Membership(master)
			if err != nil {
				t.Fatal(err)
			}
			bridge, _ := vmhost.PrivateNetworkDevices("net-1")
			network := protocol.NetworkRegistration{ID: "net-1", ClusterID: "cluster-1", HostID: "master-1", Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: "master-1", Interface: "eth0", Address: "192.0.2.1"}}}}
			writeAppliedClusterNetwork(t, master, network)
			binding := protocol.PrivateBinding{HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}
			command := protocol.Command{OperationID: "private-map-proof", Kind: "network-map", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "map", ResourceID: network.ID, ClusterID: network.ClusterID, HostID: network.HostID, ExpectedGeneration: 1, PrivateBinding: &binding}}
			status := "succeeded"
			if scenario == "native pending" {
				status = "pending"
			}
			data, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: command.OperationID, Status: status}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, command.OperationID+".json"), data, 0600); err != nil {
				t.Fatal(err)
			}
			master.State.Journal[command.OperationID] = JournalEntry{Command: &command, Status: "needs_attention", Error: "awaiting reconciliation"}
			network.Generation = 2
			network.Private.Bindings = append(network.Private.Bindings, binding)
			if scenario == "later generation" || scenario == "superseded binding" {
				next := command
				next.OperationID = "later-map"
				request := *command.ResourceLifecycle
				request.ExpectedGeneration = 2
				mapped := network.Private.Bindings[0]
				if scenario == "superseded binding" {
					mapped = binding
					mapped.Address = "192.0.2.3"
					network.Private.Bindings[1] = mapped
				}
				request.PrivateBinding = &mapped
				next.ResourceLifecycle = &request
				data, _ := json.Marshal(map[string]any{"command": next, "result": protocol.Result{OperationID: next.OperationID, Status: "succeeded"}})
				if err := os.WriteFile(filepath.Join(master.dir, vmhost.JournalDir, next.OperationID+".json"), data, 0600); err != nil {
					t.Fatal(err)
				}
				network.Generation = 3
			}
			digest, err := privateEndpointDigest(*network.Private, network.Generation, membership.Generation)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			expires := now.Add(time.Minute)
			proofs := map[string]protocol.ClusterNetworkAccess{}
			for _, b := range network.Private.Bindings {
				proof := protocol.ClusterNetworkAccess{NetworkID: network.ID, HostID: b.HostID, Generation: network.Generation, MembershipGeneration: membership.Generation, EndpointDigest: digest, State: "ready", EffectiveMTU: 1450, PolicyVerified: true, ObservedAt: now, ExpiresAt: &expires}
				for _, peer := range network.Private.Bindings {
					if peer.HostID != b.HostID {
						proof.Peers = append(proof.Peers, protocol.PrivateNetworkPeerAccess{HostID: peer.HostID, Forward: true, Reverse: true, ObservedAt: now})
					}
				}
				if b.HostID == member.State.HostID {
					switch scenario {
					case "expired":
						expired := now.Add(-time.Second)
						proof.ExpiresAt = &expired
					case "wrong digest":
						proof.EndpointDigest = "wrong"
					case "wrong authority":
						proof.MembershipGeneration++
					case "missing member proof":
						continue
					}
				}
				proofs[b.HostID] = proof
			}
			clusterNetworkMu.Lock()
			clusterNetworkAccessFor(master)[network.ID] = proofs
			clusterNetworkMu.Unlock()
			if scenario == "pending" || scenario == "other mutation" {
				storage, err := loadClusterStorage(master)
				if err != nil {
					t.Fatal(err)
				}
				mutation := command.OperationID
				if scenario == "other mutation" {
					mutation = "next-map"
				}
				storage.Mutations[clusterResourceMutationKey("network", network.ID)] = mutation
				if err := saveClusterStorage(master, storage); err != nil {
					t.Fatal(err)
				}
			}
			engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
			native, _ := engine.Applied(context.Background())
			outcomes := guardPrivateNetworkOutcomes(master, policyRunNowOutcomes(master, confirmClusterVMUpdateOutcomes(context.Background(), master, commandOutcomes(master.State.Journal, native.Outcomes), native.Storage)))
			found := false
			for _, outcome := range outcomes {
				if outcome.OperationID == command.OperationID {
					found = true
					want := "needs_attention"
					if scenario == "ready" || scenario == "later generation" {
						want = "succeeded"
					}
					if outcome.Status != want || want == "succeeded" && outcome.Error != "" {
						t.Fatalf("report = %+v, want %s", outcome, want)
					}
				}
			}
			if !found {
				t.Fatal("map absent from report")
			}
			if entry := master.State.Journal[command.OperationID]; entry.Status != "needs_attention" {
				t.Fatal("reporting changed retained history")
			}
		})
	}
}

func TestPrivateReadinessDoesNotGateExactMediaEject(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	vm.NICs = []protocol.VMNIC{{NetworkID: "unavailable-network", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	journal := map[string]any{"command": protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}, "result": protocol.Result{OperationID: "create-1", Status: "succeeded"}}
	data, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-1.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	command := ClusterVMMediaCommand(context.Background(), s, sharedMediaCommand(vm, "eject-1", "eject", ""))
	if command.Kind != "vm-update" {
		t.Fatalf("media eject did not use definition update: %+v", command)
	}
	if _, err := clusterVMCommandExecutionContext(context.Background(), s, command); err != nil {
		t.Fatalf("exact media eject required private readiness: %v", err)
	}
	command.VM.Description = "also edited"
	if _, err := clusterVMCommandExecutionContext(context.Background(), s, command); err == nil {
		t.Fatal("combined update bypassed network readiness")
	}
}

func TestPrivateReadinessDoesNotGateSnapshotStorageWork(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	vm.NICs = []protocol.VMNIC{{NetworkID: "unavailable-network", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	previous := joinClusterVMStorageLease
	t.Cleanup(func() { joinClusterVMStorageLease = previous })
	for _, kind := range []string{"snapshot-create", "snapshot-delete", "snapshot-clone"} {
		t.Run(kind, func(t *testing.T) {
			checked := false
			joinClusterVMStorageLease = func(ctx context.Context, _ *Store, spec protocol.VMCreateSpec, _ []protocol.StorageRegistration, initialize bool) (context.Context, error) {
				checked = spec.ID == vm.ID && !initialize
				return ctx, nil
			}
			command := protocol.Command{Kind: kind, VM: vm}
			if _, err := snapshotExecutionContext(context.Background(), s, engine, command); err != nil || !checked {
				t.Fatalf("snapshot storage work required private readiness or skipped its lease: %v, checked=%v", err, checked)
			}
			refused := errors.New("storage lease unavailable")
			joinClusterVMStorageLease = func(context.Context, *Store, protocol.VMCreateSpec, []protocol.StorageRegistration, bool) (context.Context, error) {
				return nil, refused
			}
			if _, err := snapshotExecutionContext(context.Background(), s, engine, command); !errors.Is(err, refused) {
				t.Fatalf("snapshot bypassed storage refusal: %v", err)
			}
		})
	}
}

func TestPrivateReadinessOnlyGatesConnectivityAdmission(t *testing.T) {
	s, vm := sharedMediaVMStore(t)
	vm.NICs = []protocol.VMNIC{{NetworkID: "unavailable-network", Model: "virtio", MAC: "52:54:00:00:00:01"}}
	// Supplying the observed definition isolates command admission from native observation.
	for _, kind := range []string{"vm-delete", "vm-release-retained", "vm-media", "snapshot-create", "snapshot-delete", "snapshot-metadata"} {
		t.Run(kind, func(t *testing.T) {
			if _, err := clusterVMCommandExecutionContext(context.Background(), s, protocol.Command{Kind: kind, VM: vm}); err != nil {
				t.Fatalf("unrelated command required network readiness: %v", err)
			}
		})
	}
	for _, action := range []string{"reboot", "force-reboot"} {
		command := protocol.Command{Kind: "vm-power", VM: vm, Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: action}}
		if _, err := clusterVMCommandExecutionContext(context.Background(), s, command); err != nil {
			t.Fatalf("%s required fresh network readiness: %v", action, err)
		}
	}
	for _, kind := range []string{"vm-create", "vm-update", "snapshot-revert"} {
		if _, err := clusterVMCommandExecutionContext(context.Background(), s, protocol.Command{Kind: kind, VM: vm}); err == nil {
			t.Fatalf("%s bypassed connectivity readiness", kind)
		}
	}
	start := protocol.Command{Kind: "vm-power", VM: vm, Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}
	if _, err := clusterVMCommandExecutionContext(context.Background(), s, start); err == nil {
		t.Fatal("start bypassed connectivity readiness")
	}
}

func TestPrivateNetworkAccessUsesAuthorityClock(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other")
	joinPeerMember(t, master, member)
	membership, err := Membership(member)
	if err != nil {
		t.Fatal(err)
	}
	network := protocol.NetworkRegistration{ID: "net-1", HostID: member.State.HostID, Kind: "private", Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID, Interface: "eth0", Address: "192.0.2.1"}, {HostID: member.State.HostID, Interface: "eth0", Address: "192.0.2.2"}}}}
	digest, err := privateEndpointDigest(*network.Private, 1, membership.Generation)
	if err != nil {
		t.Fatal(err)
	}
	var proof protocol.ClusterNetworkAccess
	var authorityDate string
	serveMasterPeer(t, master, member, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterPeer(master, r); err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header()["Date"] = []string{authorityDate}
		_ = json.NewEncoder(w).Encode(proof)
	}))
	for _, tc := range []struct {
		name     string
		skew     time.Duration
		age      time.Duration
		peerAge  time.Duration
		lifetime time.Duration
		badDate  bool
		wantOK   bool
	}{
		{name: "master ahead", skew: 5 * time.Minute, lifetime: time.Minute, wantOK: true},
		{name: "master behind", skew: -5 * time.Minute, lifetime: time.Minute, wantOK: true},
		{name: "expired at authority", skew: 5 * time.Minute, age: 2 * time.Minute, lifetime: time.Minute},
		{name: "future at authority", age: -time.Minute, lifetime: time.Minute},
		{name: "stale peer", lifetime: time.Minute, peerAge: 3 * time.Minute},
		{name: "future peer", lifetime: time.Minute, peerAge: -time.Minute},
		{name: "unbounded lifetime", lifetime: 3 * time.Minute},
		{name: "missing authority clock", lifetime: time.Minute, badDate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Add(tc.skew)
			observed := now.Add(-tc.age)
			expires := observed.Add(tc.lifetime)
			proof = protocol.ClusterNetworkAccess{NetworkID: network.ID, HostID: member.State.HostID, Generation: 1, MembershipGeneration: membership.Generation, EndpointDigest: digest, EffectiveMTU: 1450, PolicyVerified: true, State: "ready", ObservedAt: observed, ExpiresAt: &expires, Peers: []protocol.PrivateNetworkPeerAccess{{HostID: master.State.HostID, Forward: true, Reverse: true, ObservedAt: observed.Add(-tc.peerAge)}}}
			authorityDate = now.Format(http.TimeFormat)
			if tc.badDate {
				authorityDate = ""
			}
			access, err := fetchPrivateNetworkAccess(context.Background(), member, network.ID)
			if err == nil {
				err = vmhost.CheckPrivateNetworkProof(network, access)
			}
			if (err == nil) != tc.wantOK {
				t.Fatalf("proof accepted = %v, want %v: %v", err == nil, tc.wantOK, err)
			}
		})
	}
}

func TestPrivateNetworkAccessDoesNotExtendAuthorityExpiry(t *testing.T) {
	remote := time.Now().UTC().Truncate(time.Second)
	started := time.Now().Add(-10 * time.Second)
	expires := remote.Add(20 * time.Second)
	access := protocol.ClusterNetworkAccess{ObservedAt: remote.Add(-time.Second), ExpiresAt: &expires, Peers: []protocol.PrivateNetworkPeerAccess{{ObservedAt: remote.Add(-2 * time.Second)}}}
	if err := localizePrivateNetworkAccess(&access, remote.Format(http.TimeFormat), started); err != nil {
		t.Fatal(err)
	}
	if remaining := access.ExpiresAt.Sub(started); remaining != 19*time.Second {
		t.Fatalf("remaining authority lifetime = %s, want 19s", remaining)
	}
	if remaining := time.Until(*access.ExpiresAt); remaining > 9*time.Second {
		t.Fatalf("response latency extended authority lifetime: %s", remaining)
	}
	if !access.ObservedAt.Equal(started.Add(-2*time.Second)) || !access.Peers[0].ObservedAt.Equal(started.Add(-3*time.Second)) {
		t.Fatalf("observations did not retain their authority-clock age: %+v", access)
	}
}

// A restricted master's existing private forwarding grants no bond or private-network authority.
func TestRestrictedPrivateAuthorityDoesNotAuthorizeMutations(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	maintenanceMembership(t, s, s.State.HostID, maintenanceMember(s.State.HostID, false))
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Restricted = supersededClusterRestriction(nil)
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	if _, release, err := currentPrivateBondAdmission(s, s.State.HostID)(); err == nil {
		release()
		t.Fatal("a restricted host admitted private forwarding")
	}
	if _, release, err := currentBondAuthority(s); err == nil {
		release()
		t.Fatal("a restricted host read mutation authority")
	}
}

func TestPrivateBondAuthorizationUsesMemberSignedAuthority(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	current := storedReplica(t, member)
	binding := protocol.BondBinding{HostID: member.State.HostID, Device: "bond0", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	replica := current.Replica
	replica.Generation++
	replica.Bonds = []protocol.BondRegistration{{Bond: bond, OperationID: "desired-1", Status: "succeeded"}}
	var err error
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
	spec := protocol.ManagementNetworkSpec{Interfaces: []protocol.ManagementNIC{{Name: "bond0", BondID: "bond-1", MAC: binding.MAC, Mode: "dhcp", Management: true}}}
	_, release, err := admitManagementBonds(member, spec)
	if err != nil {
		t.Fatal(err)
	}
	release()
	spec.Interfaces[0].Name = "bond1"
	if _, release, err := admitManagementBonds(member, spec); err == nil {
		release()
		t.Fatal("foreign management bond accepted")
	}
	desired, release, err := currentPrivateBondAdmission(member, member.State.HostID)()
	if err != nil || desired.Bonds[bond.ID].ID != bond.ID {
		t.Fatalf("current bond refused: %+v %v", desired, err)
	}
	release()
	if _, ok := desired.Bonds["bond-unknown"]; ok {
		t.Fatal("unknown bond accepted")
	}
	request := protocol.BondRequest{OperationID: "pending-1", HostID: member.State.HostID, Action: "create", Bond: bond}
	reservation, err := bondChildReservation(request, replica.Membership.Generation)
	if err != nil {
		t.Fatal(err)
	}
	replica.Generation++
	replica.Bonds[0].Reservations = []protocol.BondChildReservation{reservation}
	if replica.Sections, err = replica.SectionDigests(); err != nil {
		t.Fatal(err)
	}
	if err = signClusterAuthorityReplica(signer, &replica); err != nil {
		t.Fatal(err)
	}
	if _, err = acceptClusterAuthorityReplica(member, protocol.ClusterMember{HostID: master.State.HostID}, replica); err != nil {
		t.Fatal(err)
	}
	desired, release, err = currentPrivateBondAdmission(member, member.State.HostID)()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := desired.Bonds[bond.ID]; ok {
		release()
		t.Fatal("pending bond mutation accepted")
	}
	release()
	spec.Interfaces[0].Name = "bond0"
	if _, release, err := admitManagementBonds(member, spec); err == nil {
		release()
		t.Fatal("management accepted pending bond mutation")
	}
}

func TestRetiredPrivateAuthorityJoinArchive(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	cmd := protocol.Command{OperationID: "create-private", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "private-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	normalized, err := reservePrivateVNI(s, cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySourcePrivateRetirement(s, engine); err == nil {
		t.Fatal("unapplied allocation allowed join")
	}
	writeAppliedClusterNetwork(t, s, *normalized.Network)
	if err := verifySourcePrivateRetirement(s, engine); err == nil {
		t.Fatal("live network allowed join")
	}
	remove := protocol.Command{OperationID: "remove-private", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: normalized.Network.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: 1}}
	write := func(status string) {
		t.Helper()
		b, err := json.Marshal(map[string]any{"command": remove, "result": protocol.Result{OperationID: remove.OperationID, Status: status}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, remove.OperationID+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("needs_attention")
	if err := verifySourcePrivateRetirement(s, engine); err == nil {
		t.Fatal("unresolved removal allowed join")
	}
	write("succeeded")
	if err := verifySourcePrivateRetirement(s, engine); err != nil {
		t.Fatalf("removed network: %v", err)
	}
	if err := ClusterJoinPrecheck(context.Background(), s, engine); err != nil {
		t.Fatalf("join after normal private removal: %v", err)
	}
	before, err := loadPrivateVNIs(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := archiveSourcePrivateAuthority(s, s.State.ClusterID); err != nil {
		t.Fatal(err)
	}
	if active, err := loadPrivateVNIs(s); err != nil || len(active) != 0 {
		t.Fatalf("active authority: %+v %v", active, err)
	}
	if err := archiveSourcePrivateAuthority(s, s.State.ClusterID); err != nil {
		t.Fatalf("rehome retry: %v", err)
	}
	if err := savePrivateVNIs(s, before); err != nil {
		t.Fatal(err)
	}
	if err := archiveSourcePrivateAuthority(s, s.State.ClusterID); err != nil {
		t.Fatalf("interrupted archive retry: %v", err)
	}
	if err := savePrivateVNIs(s, before); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(s.dir, "retired/private-authority"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("archive entries: %+v %v", entries, err)
	}
	path := filepath.Join(s.dir, "retired/private-authority", entries[0].Name())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var archive retiredPrivateAuthority
	if json.Unmarshal(data, &archive) != nil || !reflect.DeepEqual(archive.Reservations, before) {
		t.Fatal("archive did not preserve original reservations")
	}
	archive.ClusterID = "other-cluster"
	data, _ = json.Marshal(archive)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := archiveSourcePrivateAuthority(s, s.State.ClusterID); err == nil {
		t.Fatal("conflicting archive accepted")
	}
	if active, err := loadPrivateVNIs(s); err != nil || !reflect.DeepEqual(active, before) {
		t.Fatal("conflicting archive cleared live authority")
	}
	// A later departure from the same cluster must preserve its distinct history.
	archive.ClusterID = s.State.ClusterID
	data, _ = json.Marshal(archive)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := archiveSourcePrivateAuthority(s, s.State.ClusterID); err != nil {
		t.Fatal(err)
	}
	if _, err := reservePrivateVNI(s, cmd); err == nil {
		t.Fatal("retired network identity was reusable")
	}
	second := cmd
	second.OperationID = "create-private-next"
	next := *cmd.Network
	next.ID = "private-2"
	second.Network = &next
	normalized, err = reservePrivateVNI(s, second)
	if err != nil {
		t.Fatal(err)
	}
	if normalized.Network.Private.VNI != 2 {
		t.Fatalf("retired VNI was reused: %d", normalized.Network.Private.VNI)
	}
	writeAppliedClusterNetwork(t, s, *normalized.Network)
	remove.OperationID = "remove-private-next"
	remove.ResourceLifecycle.ResourceID = next.ID
	write("succeeded")
	if err := archiveSourcePrivateAuthority(s, s.State.ClusterID); err != nil {
		t.Fatalf("later departure: %v", err)
	}
	entries, err = os.ReadDir(filepath.Join(s.dir, "retired/private-authority"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("later archives: %+v %v", entries, err)
	}
}

func TestRetiredPrivateAuthorityRehomeResumesAfterArchive(t *testing.T) {
	s := rehomeMember(t)
	cmd := protocol.Command{OperationID: "create-private", Kind: "network-register", Network: &protocol.NetworkRegistration{ID: "private-1", ClusterID: "old-cluster", HostID: s.State.HostID, Kind: "private", Private: &protocol.PrivateNetwork{MTU: 1450}}}
	normalized, err := reservePrivateVNI(s, cmd)
	if err != nil {
		t.Fatal(err)
	}
	writeAppliedClusterNetwork(t, s, *normalized.Network)
	remove := protocol.Command{OperationID: "remove-private", Kind: "network-remove", ResourceLifecycle: &protocol.ResourceLifecycleRequest{Resource: "network", Action: "remove", ResourceID: normalized.Network.ID, ClusterID: "old-cluster", HostID: s.State.HostID, ExpectedGeneration: 1}}
	b, _ := json.Marshal(map[string]any{"command": remove, "result": protocol.Result{OperationID: remove.OperationID, Status: "succeeded"}})
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, remove.OperationID+".json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	markRehomePending(t, s)
	state := peerState(t, s)
	state.PendingRehome.BondSourceClusterID = "old-cluster"
	if err := saveClusterPeer(s, state); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clusterVMFile(s), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ResumeClusterRehome(ctx, s); err != context.Canceled {
		t.Fatalf("interrupted rehome: %v", err)
	}
	if active, err := loadPrivateVNIs(s); err != nil || len(active) != 0 {
		t.Fatalf("authority after archive: %+v %v", active, err)
	}
	if peerState(t, s).PendingRehome == nil {
		t.Fatal("interrupted rehome lost its marker")
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	if err := ResumeClusterRehome(context.Background(), s); err != nil {
		t.Fatalf("rehome retry: %v", err)
	}
	if peerState(t, s).PendingRehome != nil || s.State.ClusterID != "new-cluster" {
		t.Fatal("rehome did not settle")
	}
}
