// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestBondSettlementRequiresEveryExactNativeReceipt(t *testing.T) {
	b := protocol.Bond{ID: "bond-1", Generation: 1, Bindings: []protocol.BondBinding{{HostID: "host-1", Device: "nb111"}, {HostID: "host-2", Device: "nb222"}}}
	registration := protocol.BondRegistration{Bond: b, Status: "succeeded"}
	if status, _ := bondHostSettlement(registration); status == "succeeded" {
		t.Fatal("desired record alone completed creation")
	}
	for _, binding := range b.Bindings {
		registration.MemberAccess = append(registration.MemberAccess, protocol.BondStatus{BondID: b.ID, HostID: binding.HostID, Device: binding.Device, OperationID: bondChildOperation(b.ID, binding.HostID, "create", 1), Action: "create", Generation: 1, AppliedRevision: 1, Status: "succeeded"})
	}
	if status, _ := bondHostSettlement(registration); status != "succeeded" {
		t.Fatal("exact native receipts did not settle creation")
	}
	registration.MemberAccess[1].AppliedRevision = 0
	if status, _ := bondHostSettlement(registration); status == "succeeded" {
		t.Fatal("stale native receipt settled creation")
	}
	registration.Bond.Generation = 2
	registration.Bond.Bindings = registration.Bond.Bindings[:1]
	registration.MemberAccess = []protocol.BondStatus{
		{BondID: b.ID, HostID: "host-1", Device: "nb111", OperationID: bondChildOperation(b.ID, "host-1", "update", 2), Action: "update", Generation: 2, AppliedRevision: 2, Status: "succeeded"},
		{BondID: b.ID, HostID: "host-2", Device: "nb222", OperationID: bondChildOperation(b.ID, "host-2", "create", 1), Action: "create", Generation: 1, AppliedRevision: 1, Status: "succeeded"},
	}
	if status, _ := bondHostSettlement(registration); status == "succeeded" {
		t.Fatal("removed host was forgotten before native retirement")
	}
	registration.MemberAccess = append(registration.MemberAccess, protocol.BondStatus{BondID: b.ID, HostID: "host-2", Device: "nb222", OperationID: bondChildOperation(b.ID, "host-2", "remove", 2), Action: "remove", Generation: 2, Status: "succeeded"})
	if status, _ := bondHostSettlement(registration); status != "succeeded" {
		t.Fatal("exact retired-host receipt did not settle update")
	}
	registration.MemberAccess = registration.MemberAccess[:2]
	membership := protocol.ClusterMembership{Members: []protocol.ClusterMember{{HostID: "host-2", Status: "ejected"}}}
	if status, _ := bondHostSettlementWithMembership(registration, membership); status != "succeeded" {
		t.Fatal("explicitly ejected host blocked surviving metadata receipt")
	}
}

func TestBondChangeAdmissionRequiresTerminalEffectProof(t *testing.T) {
	bond := protocol.Bond{ID: "bond-1", Generation: 2, Bindings: []protocol.BondBinding{{HostID: "host-1", Device: "nb111"}}}
	receipt := protocol.BondStatus{BondID: bond.ID, HostID: "host-1", Device: "nb111", OperationID: bondChildOperation(bond.ID, "host-1", "update", 2), Action: "update", Generation: 2, Status: "failed"}
	registration := protocol.BondRegistration{Bond: bond, MemberAccess: []protocol.BondStatus{receipt}}
	if bondHostChangeResolved(registration, protocol.ClusterMembership{}) {
		t.Fatal("unproven failure admitted a new operation")
	}
	registration.MemberAccess[0].Effect = "rolled-back"
	if !bondHostChangeResolved(registration, protocol.ClusterMembership{}) {
		t.Fatal("proven rollback blocked explicit repair")
	}
	registration.MemberAccess[0].Status = "needs_attention"
	if bondHostChangeResolved(registration, protocol.ClusterMembership{}) {
		t.Fatal("uncertain child admitted a new operation")
	}
}

func TestBondPermitReservesTerminalOutcomeCapacity(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	binding := protocol.BondBinding{HostID: "master-1", Device: "nb12345678", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	bond := protocol.Bond{ID: "bond-1", ClusterID: "cluster-1", Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{binding}}
	request := protocol.BondRequest{OperationID: "child-1", HostID: binding.HostID, Action: "create", Bond: bond}
	reservation, err := bondChildReservation(request, 1)
	if err != nil {
		t.Fatal(err)
	}
	replica := protocol.ClusterAuthorityReplica{Bonds: []protocol.BondRegistration{{Bond: bond, Reservations: []protocol.BondChildReservation{reservation}}}}
	if err := clusterAuthorityReplicaFitsAddressedBodies(s, replica, ""); err != nil {
		t.Fatalf("one result reservation should fit: %v", err)
	}
	for len(replica.Bonds[0].Reservations) < 16 {
		replica.Bonds[0].Reservations = append(replica.Bonds[0].Reservations, reservation)
	}
	if err := clusterAuthorityReplicaFitsAddressedBodies(s, replica, ""); err == nil {
		t.Fatal("terminal outcome reservations exceeded peer body limit")
	}
}

func TestBondUpdateRetiringHostHasSignedRemovalPermit(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	b1 := protocol.BondBinding{HostID: master.State.HostID, Device: "nb11111111", MAC: "02:00:00:00:00:01", MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	b2 := b1
	b2.HostID, b2.Device, b2.MAC = member.State.HostID, "nb22222222", "02:00:00:00:00:02"
	old := protocol.Bond{ID: "bond-1", ClusterID: membership.ClusterID, Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: []protocol.BondBinding{b1, b2}}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	admit := func() (func(), error) { return func() {}, nil }
	create := &protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: old}
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: create.OperationID, Kind: "bond-create", Bond: create}, admit); err != nil || result.Status != "succeeded" {
		t.Fatalf("create: %+v %v", result, err)
	}
	next := old
	next.Generation, next.Bindings = 2, []protocol.BondBinding{b1}
	update := &protocol.BondRequest{OperationID: "update-1", HostID: master.State.HostID, Action: "update", ExpectedGeneration: 1, Bond: next}
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: update.OperationID, Kind: "bond-update", Bond: update}, admit); err != nil || result.Status != "succeeded" {
		t.Fatalf("update: %+v %v", result, err)
	}
	registrations, err := ClusterBondAuthority(master)
	if err != nil || len(registrations) != 1 || registrations[0].Previous == nil {
		t.Fatalf("previous binding authority absent: %+v %v", registrations, err)
	}
	retirement, ok := retiringBondRequest(registrations[0], member.State.HostID)
	if !ok || retirement.Bond.Generation != 2 {
		t.Fatal("removed host has no exact retirement request")
	}
	reservation, err := reserveClusterBondChild(master, member.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: retirement})
	if err != nil {
		t.Fatal(err)
	}
	if ready, err := bondReservationReady(master, reservation); err != nil || ready {
		t.Fatalf("unreplicated retirement permit became ready: %v %v", ready, err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if ready, err := bondReservationReady(master, reservation); err != nil || !ready {
		t.Fatalf("signed retirement permit did not settle: %v %v", ready, err)
	}
	status := protocol.BondStatus{BondID: old.ID, HostID: member.State.HostID, OperationID: retirement.OperationID, Action: "remove", Status: "succeeded", Device: b2.Device, Generation: 2, Health: "unknown", ObservedAt: time.Now().UTC()}
	if err := recordClusterBondOutcomes(master, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: member.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{status}}); err != nil {
		t.Fatal(err)
	}
	registrations, err = ClusterBondAuthority(master)
	if err != nil || len(registrations[0].MemberAccess) != 1 || registrations[0].MemberAccess[0].Action != "remove" {
		t.Fatalf("retirement receipt was not retained: %+v %v", registrations, err)
	}
}

func TestBondDesiredRemovalWaitsForNativeReceipts(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: member.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	raw := protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: protocol.Bond{ClusterID: membership.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	created, err := ExecuteBondCreate(context.Background(), master, protocol.Command{OperationID: raw.OperationID, Kind: "bond-create", Bond: &raw})
	if err != nil || created.Bond == nil || created.Status != "needs_attention" {
		t.Fatalf("create: %+v %v", created, err)
	}
	bond := created.Bond.Bond
	remove := protocol.BondRequest{OperationID: "remove-1", HostID: master.State.HostID, Action: "remove", ExpectedGeneration: 1, Bond: protocol.Bond{ID: bond.ID, ClusterID: bond.ClusterID}}
	command := protocol.Command{OperationID: remove.OperationID, Kind: "bond-remove", Bond: &remove}
	if result, err := ExecuteBondRemove(context.Background(), master, command); err != nil || result.Status != "failed" {
		t.Fatalf("unsettled bond removed: %+v %v", result, err)
	}
	operation := bondChildOperation(bond.ID, member.State.HostID, "create", bond.Generation)
	child := protocol.BondRequest{OperationID: operation, HostID: member.State.HostID, Action: "create", Bond: bond}
	if _, err := reserveClusterBondChild(master, member.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: child}); err != nil {
		t.Fatal(err)
	}
	status := protocol.BondStatus{BondID: bond.ID, HostID: member.State.HostID, OperationID: operation, Action: "create", Status: "succeeded", Device: bond.Bindings[0].Device, Generation: 1, AppliedRevision: 1, Health: "healthy", Usable: true, ObservedAt: time.Now().UTC()}
	if err := recordClusterBondOutcomes(master, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: member.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{status}}); err != nil {
		t.Fatal(err)
	}
	result, err := ExecuteBondRemove(context.Background(), master, command)
	if err != nil || result.Status != "needs_attention" || result.Bond == nil || !result.Bond.Tombstone {
		t.Fatalf("remove intent: %+v %v", result, err)
	}
	again, err := ExecuteBondRemove(context.Background(), master, command)
	if err != nil || again.Status != "needs_attention" || again.Bond == nil || again.Bond.Bond.ID != bond.ID {
		t.Fatalf("remove retry: %+v %v", again, err)
	}
	removedBond := result.Bond.Bond
	removeOperation := bondChildOperation(bond.ID, member.State.HostID, "remove", removedBond.Generation)
	removeChild := protocol.BondRequest{OperationID: removeOperation, HostID: member.State.HostID, Action: "remove", ExpectedGeneration: 1, Bond: removedBond}
	if _, err := reserveClusterBondChild(master, member.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: removeChild}); err != nil {
		t.Fatal(err)
	}
	if retry, err := ExecuteBondRemove(context.Background(), master, command); err != nil || retry.Status != "needs_attention" {
		t.Fatalf("pending remove retry lost its durable outcome: %+v %v", retry, err)
	}
	removed := protocol.BondStatus{BondID: bond.ID, HostID: member.State.HostID, OperationID: removeOperation, Action: "remove", Status: "succeeded", Device: bond.Bindings[0].Device, Generation: removedBond.Generation, Health: "unknown", ObservedAt: time.Now().UTC()}
	if err := recordClusterBondOutcomes(master, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: member.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{removed}}); err != nil {
		t.Fatal(err)
	}
	completions, err := completedBondCreates(master)
	if err != nil || len(completions) != 1 || completions[0].OperationID != remove.OperationID || completions[0].Status != "succeeded" {
		t.Fatalf("terminal removal was not replayed: %+v %v", completions, err)
	}
}

func TestBondExplicitRemovalAfterProvenFailedCreation(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: member.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	create := protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: protocol.Bond{ClusterID: membership.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	result, err := ExecuteBondCreate(context.Background(), master, protocol.Command{OperationID: create.OperationID, Kind: "bond-create", Bond: &create})
	if err != nil || result.Bond == nil {
		t.Fatalf("create: %+v %v", result, err)
	}
	bond := result.Bond.Bond
	op := bondChildOperation(bond.ID, member.State.HostID, "create", 1)
	child := protocol.BondRequest{OperationID: op, HostID: member.State.HostID, Action: "create", Bond: bond}
	if _, err := reserveClusterBondChild(master, member.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: child}); err != nil {
		t.Fatal(err)
	}
	status := protocol.BondStatus{BondID: bond.ID, HostID: member.State.HostID, OperationID: op, Action: "create", Status: "failed", Effect: "not-applied", Device: bond.Bindings[0].Device, Generation: 1, Health: "unknown", ObservedAt: time.Now().UTC()}
	unknown := status
	unknown.Effect = ""
	if err := recordClusterBondOutcomes(master, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: member.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{unknown}}); err == nil {
		t.Fatal("unproven failure released its permit")
	}
	if err := recordClusterBondOutcomes(master, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: member.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{status}}); err != nil {
		t.Fatal(err)
	}
	remove := protocol.BondRequest{OperationID: "remove-1", HostID: master.State.HostID, Action: "remove", ExpectedGeneration: 1, Bond: protocol.Bond{ID: bond.ID, ClusterID: bond.ClusterID}}
	result, err = ExecuteBondRemove(context.Background(), master, protocol.Command{OperationID: remove.OperationID, Kind: "bond-remove", Bond: &remove})
	if err != nil || result.Status != "needs_attention" || result.Bond == nil || !result.Bond.Tombstone {
		t.Fatalf("proven failed create could not be retired: %+v %v", result, err)
	}
}

func TestBondMetadataUpdateSettlesOnlyAfterCurrentReceipt(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: member.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nic0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nic1", PermanentMAC: "52:54:00:00:00:02"}}}
	create := protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: protocol.Bond{ClusterID: membership.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	created, err := ExecuteBondCreate(context.Background(), master, protocol.Command{OperationID: create.OperationID, Kind: "bond-create", Bond: &create})
	if err != nil || created.Bond == nil {
		t.Fatalf("create: %+v %v", created, err)
	}
	old := created.Bond.Bond
	ack := func(bond protocol.Bond, action string, expected uint64) {
		t.Helper()
		op := bondChildOperation(bond.ID, member.State.HostID, action, bond.Generation)
		request := protocol.BondRequest{OperationID: op, HostID: member.State.HostID, Action: action, ExpectedGeneration: expected, Bond: bond}
		if _, err := reserveClusterBondChild(master, member.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request}); err != nil {
			t.Fatal(err)
		}
		status := protocol.BondStatus{BondID: bond.ID, HostID: member.State.HostID, OperationID: op, Action: action, Status: "succeeded", Device: bond.Bindings[0].Device, Generation: bond.Generation, AppliedRevision: bond.Generation, Health: "healthy", Usable: true, ObservedAt: time.Now().UTC()}
		if err := recordClusterBondOutcomes(master, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: member.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{status}}); err != nil {
			t.Fatal(err)
		}
	}
	ack(old, "create", 0)
	update := protocol.BondRequest{OperationID: "update-1", HostID: master.State.HostID, Action: "update", ExpectedGeneration: 1, Bond: protocol.Bond{ID: old.ID, ClusterID: old.ClusterID, Name: "Renamed", Mode: old.Mode, Bindings: []protocol.BondBinding{binding}}}
	command := protocol.Command{OperationID: update.OperationID, Kind: "bond-update", Bond: &update}
	result, err := ExecuteBondUpdate(context.Background(), master, command)
	if err != nil || result.Status != "needs_attention" || result.Bond == nil || result.Bond.Bond.Generation != 2 || result.Bond.Bond.Bindings[0].MAC != old.Bindings[0].MAC {
		t.Fatalf("update desired: %+v %v", result, err)
	}
	child := protocol.BondRequest{OperationID: bondChildOperation(old.ID, member.State.HostID, "update", 2), HostID: member.State.HostID, Action: "update", ExpectedGeneration: 1, Bond: result.Bond.Bond}
	if _, err := reserveClusterBondChild(master, member.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: child}); err != nil {
		t.Fatal(err)
	}
	if retry, err := ExecuteBondUpdate(context.Background(), master, command); err != nil || retry.Status != "needs_attention" {
		t.Fatalf("pending update retry lost its durable outcome: %+v %v", retry, err)
	}
	changed := update
	changed.Bond.Name = "Different name"
	if retry, err := ExecuteBondUpdate(context.Background(), master, protocol.Command{OperationID: changed.OperationID, Kind: "bond-update", Bond: &changed}); err != nil || retry.Status != "failed" {
		t.Fatalf("changed update retry was accepted: %+v %v", retry, err)
	}
	ack(result.Bond.Bond, "update", 1)
	completions, err := completedBondCreates(master)
	if err != nil || len(completions) != 1 || completions[0].OperationID != update.OperationID || completions[0].Status != "succeeded" {
		t.Fatalf("metadata update did not settle: %+v %v", completions, err)
	}
}

func TestBondChildOutcomesPersistAndEnterSignedAuthority(t *testing.T) {
	master, member := peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BondBinding{HostID: member.State.HostID, MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
	raw := protocol.BondRequest{OperationID: "create-1", HostID: master.State.HostID, Action: "create", Bond: protocol.Bond{ClusterID: membership.ClusterID, Name: "Uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{binding}}}
	normalized, err := normalizeBondCreate(raw, membership)
	if err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: raw.OperationID, Kind: "bond-create", Bond: &raw}
	result, err := ExecuteBondCreate(context.Background(), master, command)
	if err != nil || result.Status != "needs_attention" {
		t.Fatalf("desired bond: %+v %v", result, err)
	}
	again, err := ExecuteBondCreate(context.Background(), master, command)
	if err != nil || again.Status != "needs_attention" || again.Bond == nil || again.Bond.Bond.ID != normalized.Bond.ID {
		t.Fatalf("desired retry changed identity: %+v %v", again, err)
	}
	reserve := func(operation string) protocol.BondChildReservation {
		t.Helper()
		request := protocol.BondRequest{OperationID: operation, HostID: member.State.HostID, Action: "create", Bond: normalized.Bond}
		reservation, err := reserveClusterBondChild(master, member.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request})
		if err != nil {
			t.Fatal(err)
		}
		return reservation
	}
	reservation := reserve("local-1")
	if retry, err := ExecuteBondCreate(context.Background(), master, command); err != nil || retry.Status != "needs_attention" || retry.Bond == nil {
		t.Fatalf("pending create retry lost its durable outcome: %+v %v", retry, err)
	}
	if RefusePendingBondReservations(master) == nil {
		t.Fatal("pending child did not fence authority")
	}
	if ready, err := bondReservationReady(master, reservation); err != nil || ready {
		t.Fatalf("unreplicated permit became ready: %v %v", ready, err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if ready, err := bondReservationReady(master, reservation); err != nil || !ready {
		t.Fatalf("acknowledged permit not ready: %v %v", ready, err)
	}
	outcome := protocol.BondStatus{BondID: normalized.Bond.ID, HostID: member.State.HostID, OperationID: "local-1", Action: "create", Status: "failed", Effect: "not-applied", Error: "interface in use", Device: normalized.Bond.Bindings[0].Device, Generation: 1, Health: "unknown", ObservedAt: time.Now().UTC()}
	report := clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: member.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{outcome}}
	if err := recordClusterBondOutcomes(master, report); err != nil {
		t.Fatal(err)
	}
	if err := RefusePendingBondReservations(master); err != nil {
		t.Fatalf("terminal result did not release fence: %v", err)
	}
	if err := recordClusterBondOutcomes(master, report); err != nil {
		t.Fatalf("idempotent report: %v", err)
	}
	authority, err := ClusterBondAuthority(master)
	if err != nil || len(authority) != 1 || len(authority[0].MemberAccess) != 1 || authority[0].MemberAccess[0].Error != outcome.Error {
		t.Fatalf("durable outcome: %+v %v", authority, err)
	}
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil || len(replica.Bonds) != 1 || len(replica.Bonds[0].MemberAccess) != 1 {
		t.Fatalf("replica missing outcome: %+v %v", replica.Bonds, err)
	}
	for i := 0; i < 2; i++ {
		if err := adoptClusterBondAuthority(context.Background(), member, replica); err != nil {
			t.Fatalf("bond authority adoption: %v", err)
		}
	}
	adopted, err := ClusterBondAuthority(member)
	if err != nil || len(adopted) != 1 || len(adopted[0].MemberAccess) != 1 || adopted[0].Bond.ID != normalized.Bond.ID {
		t.Fatalf("adopted bond authority: %+v %v", adopted, err)
	}
	conflicting := replica
	conflicting.Bonds = append([]protocol.BondRegistration(nil), replica.Bonds...)
	conflicting.Bonds[0].MemberAccess = append([]protocol.BondStatus(nil), replica.Bonds[0].MemberAccess...)
	conflicting.Bonds[0].MemberAccess[0].Error = "conflicting terminal result"
	if err := adoptClusterBondAuthority(context.Background(), member, conflicting); err == nil {
		t.Fatal("conflicting local outcome discarded")
	}
	report.Outcomes[0].Error = "different terminal result"
	if err := recordClusterBondOutcomes(master, report); err == nil {
		t.Fatal("terminal result was rewritten")
	}
	report.MembershipGeneration++
	if err := recordClusterBondOutcomes(master, report); err == nil {
		t.Fatal("stale membership accepted")
	}
	reserve("live-1")
	liveReceipt := protocol.BondStatus{BondID: normalized.Bond.ID, HostID: member.State.HostID, OperationID: "live-1", Action: "create", Status: "succeeded", Device: normalized.Bond.Bindings[0].Device, Generation: 1, AppliedRevision: 1, Health: "healthy", Usable: true, ObservedAt: time.Now().UTC()}
	observation := liveReceipt
	observation.Health, observation.ObservedAt = "degraded", liveReceipt.ObservedAt.Add(time.Second)
	liveReport := clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: member.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{liveReceipt}, Observations: []protocol.BondStatus{observation}}
	if err := recordClusterBondOutcomes(master, liveReport); err != nil {
		t.Fatal(err)
	}
	_, beforeDigest, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := ClusterBondInventory(master)
	if err != nil || len(inventory) != 1 || len(inventory[0].Observations) != 1 || inventory[0].Observations[0].Health != "degraded" {
		t.Fatalf("live health not reported: %+v %v", inventory, err)
	}
	observation.Health, observation.Usable, observation.ObservedAt = "unavailable", false, observation.ObservedAt.Add(time.Second)
	liveReport.Outcomes, liveReport.Observations = nil, []protocol.BondStatus{observation}
	if err := recordClusterBondOutcomes(master, liveReport); err != nil {
		t.Fatal(err)
	}
	_, afterDigest, err := buildClusterAuthorityReplica(master)
	if err != nil || beforeDigest != afterDigest {
		t.Fatalf("live health changed signed authority: %s %s %v", beforeDigest, afterDigest, err)
	}
	inventory, err = ClusterBondInventory(master)
	if err != nil || len(inventory[0].Observations) != 1 || inventory[0].Observations[0].Health != "unavailable" {
		t.Fatalf("changed live health missing: %+v %v", inventory, err)
	}
	clusterBondOutcomeMu.Lock()
	delete(clusterBondObservations, master.dir)
	clusterBondOutcomeMu.Unlock()
	inventory, err = ClusterBondInventory(master)
	if err != nil || len(inventory[0].Observations) != 0 {
		t.Fatalf("restart retained ephemeral health: %+v %v", inventory, err)
	}
	tlsConfig, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = tlsConfig
	server.StartTLS()
	defer server.Close()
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
	localRequest := protocol.BondRequest{OperationID: "local-mtls-1", HostID: member.State.HostID, Action: "create", Bond: normalized.Bond}
	reserve(localRequest.OperationID)
	localCommand := protocol.Command{OperationID: localRequest.OperationID, Kind: "bond-local-create", Bond: &localRequest}
	localResult := protocol.Result{OperationID: localRequest.OperationID, Status: "failed", Error: "no free interface", ObservedAt: time.Now().UTC()}
	journal, err := json.Marshal(struct {
		Command protocol.Command `json:"command"`
		Result  protocol.Result  `json:"result"`
		Stage   string           `json:"stage"`
	}{localCommand, localResult, "validating"})
	if err != nil {
		t.Fatal(err)
	}
	localDir := filepath.Join(member.dir, vmhost.JournalDir)
	if err := os.MkdirAll(localDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localDir, localRequest.OperationID+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterBondOutcomes(context.Background(), member); err != nil {
		t.Fatalf("authenticated peer outcome: %v", err)
	}
	authority, err = ClusterBondAuthority(master)
	if err != nil || len(authority) != 1 || len(authority[0].MemberAccess) != 3 {
		t.Fatalf("peer outcome not persisted: %+v %v", authority, err)
	}
}

// A solo master that created a bond holds its child outcomes under its own cluster ID. A join
// rehome changes that ID; when a later step fails, the retry must not trip over the old file.
func TestJoinRehomeDiscardsSourceBondOutcomes(t *testing.T) {
	s := rehomeMember(t)
	status := protocol.BondStatus{ClusterID: "old-cluster", BondID: "bond-1", HostID: "member-1", OperationID: "child-1", Action: "create", Device: "bond0", Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	if err := saveClusterBondOutcomes(s, clusterBondOutcomeState{ClusterID: "old-cluster", Outcomes: map[string]protocol.BondStatus{"member-1:child-1": status}}); err != nil {
		t.Fatal(err)
	}
	markRehomePending(t, s)
	// The VM ownership step follows the cluster ID change, so failing it leaves the rehome half done.
	if err := os.WriteFile(clusterVMFile(s), []byte("not JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ResumeClusterRehome(ctx, s); err != context.Canceled || s.State.ClusterID != "new-cluster" {
		t.Fatalf("first pass = %v in cluster %q, want a failure after the cluster ID change", err, s.State.ClusterID)
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	retry, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := ResumeClusterRehome(retry, s); err != nil {
		t.Fatalf("rehome retry = %v", err)
	}
	if state, err := loadClusterBondOutcomes(s); err != nil || len(state.Outcomes) != 0 {
		t.Fatalf("outcomes of the cluster that was left survived: %+v %v", state, err)
	}
}

// A host that once led the cluster holds its child outcomes under that cluster's ID. Ejected, it
// leads a new cluster, and the old file would refuse every bond read there.
func TestEjectedHostDiscardsOldClusterBondOutcomes(t *testing.T) {
	lab := newTransferLab(t, 2)
	member := lab.host("member-1")
	status := protocol.BondStatus{ClusterID: member.State.ClusterID, BondID: "bond-1", HostID: "member-1", OperationID: "child-1", Action: "create", Device: "bond0", Generation: 1, AppliedRevision: 1, Status: "succeeded", ObservedAt: time.Now().UTC()}
	if err := saveClusterBondOutcomes(member, clusterBondOutcomeState{ClusterID: member.State.ClusterID, Outcomes: map[string]protocol.BondStatus{"member-1:child-1": status}}); err != nil {
		t.Fatal(err)
	}
	ejected := ejectMember(t, lab, "op-eject-outcomes")
	if !ResumeClusterLeave(context.Background(), ejected) {
		t.Fatalf("the ejected host did not re-initialize: %#v", peerState(t, ejected).Transfer)
	}
	if err := RefusePendingBondReservations(ejected); err != nil {
		t.Fatalf("the cluster that was left still refuses bond reads: %v", err)
	}
}

func p04PermitDesiredBond(t *testing.T, master *Store, hostID string) protocol.BondRequest {
	t.Helper()
	bond := createTestDesiredBond(t, master, "bond-1", hostID, "nb12345678", "desired-1")
	return protocol.BondRequest{OperationID: bondChildOperation(bond.ID, hostID, "create", 1), HostID: hostID, Action: "create", Bond: bond}
}

func TestP04BondOutcomeCapacityRefusesBeforeReservation(t *testing.T) {
	master := peerStore(t, strings.Repeat("h", 64), "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	request := p04PermitDesiredBond(t, master, master.State.HostID)
	membership, _ := Membership(master)
	state, _ := loadClusterBondOutcomes(master)
	for i := 0; ; i++ {
		historical := request
		historical.OperationID = fmt.Sprintf("%0128d", i)
		reservation, err := bondChildReservation(historical, membership.Generation)
		if err != nil {
			t.Fatal(err)
		}
		reservation.Status = "completed"
		key := master.State.HostID + ":" + historical.OperationID
		state.Reservations[key] = reservation
		state.Outcomes[key] = protocol.BondStatus{BondID: request.Bond.ID, HostID: master.State.HostID, OperationID: historical.OperationID, Action: "create", Status: "failed", Effect: "not-applied", Generation: 1, Device: request.Bond.Bindings[0].Device, Health: "unknown", ObservedAt: time.Now().UTC(), Error: strings.Repeat("x", 4096)}
		encoded, _ := json.Marshal(state)
		if len(encoded) > clusterBondOutcomeLimit-(32<<10) {
			break
		}
	}
	if err := saveClusterBondOutcomes(master, state); err != nil {
		t.Fatal(err)
	}
	if _, err := reserveClusterBondChild(master, master.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request}); err == nil || !strings.Contains(err.Error(), "no room") {
		t.Fatalf("expected result capacity refusal before reservation, got %v", err)
	}
	stored, err := loadClusterBondOutcomes(master)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := stored.Reservations[master.State.HostID+":"+request.OperationID]; exists {
		t.Fatal("capacity refusal left a pending fence")
	}
	if !reflect.DeepEqual(stored, state) {
		t.Fatal("capacity refusal changed historical receipts")
	}
}

func TestP04BondPermitUsesRequiredAcknowledgements(t *testing.T) {
	for _, excluded := range []string{"confirmed-off", "ack-excluded"} {
		t.Run(excluded, func(t *testing.T) {
			lab := promotionLab(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			request := p04PermitDesiredBond(t, master, master.State.HostID)
			membership, _ := Membership(master)
			reservation, err := reserveClusterBondChild(master, master.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request})
			if err != nil {
				t.Fatal(err)
			}
			if excluded == "ack-excluded" {
				state := peerState(t, master)
				for i := range state.Membership.Members {
					if state.Membership.Members[i].HostID == member.State.HostID {
						state.Membership.Members[i].ReplicaAckExcluded = true
					}
				}
				if err := saveClusterPeer(master, state); err != nil {
					t.Fatal(err)
				}
			}
			pushReplicas(t, master)
			ClearClusterReplicaPostAcksForTest(master)
			switch excluded {
			case "confirmed-off":
				if err := recordClusterHostsPoweredOff(master, []string{member.State.HostID}); err != nil {
					t.Fatal(err)
				}
			}
			if ready, err := bondReservationReady(master, reservation); err != nil || !ready {
				t.Fatalf("%s member permanently blocked child: %v %v", excluded, ready, err)
			}
		})
	}
}
func TestP04BondRetryKeepsAmbiguousChildrenFenced(t *testing.T) {
	request := protocol.BondRequest{OperationID: "original", HostID: "host-1", Action: "remove", ExpectedGeneration: 1, Bond: protocol.Bond{ID: "bond-1", Generation: 2}}
	original := protocol.BondStatus{BondID: "bond-1", HostID: "host-1", OperationID: "original", Action: "remove", Generation: 2, Status: "failed", Effect: "not-applied"}
	registration := protocol.BondRegistration{MemberAccess: []protocol.BondStatus{original}}
	retry := nextBondChildRequest(registration, request)
	if retry.OperationID == request.OperationID || !bondRequestsMatchIntent(retry, request) || !reflect.DeepEqual(registration.MemberAccess[0], original) {
		t.Fatalf("definite refusal was rewritten or not retried: %+v", retry)
	}
	if again := nextBondChildRequest(registration, request); !reflect.DeepEqual(again, retry) {
		t.Fatal("retry identity changed without a new receipt")
	}
	pending := original
	pending.OperationID, pending.Status, pending.Effect = retry.OperationID, "needs_attention", ""
	registration.MemberAccess = append(registration.MemberAccess, pending)
	if again := nextBondChildRequest(registration, request); !reflect.DeepEqual(again, retry) {
		t.Fatal("ambiguous retry was bypassed")
	}
	registration.MemberAccess[1].Status, registration.MemberAccess[1].Effect = "failed", "not-applied"
	if next := nextBondChildRequest(registration, request); next.OperationID == retry.OperationID || !bondRequestsMatchIntent(next, request) {
		t.Fatal("second definite refusal has no durable next attempt")
	}
	registration.MemberAccess[0].Effect = ""
	if next := nextBondChildRequest(registration, request); next.OperationID != request.OperationID {
		t.Fatal("failure without no-effect proof was retried")
	}
}
func TestP04BondTombstoneRetriesDefiniteRefusal(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	membership, _ := Membership(s)
	create := p04PermitDesiredBond(t, s, s.State.HostID)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	reserve := func(request protocol.BondRequest) protocol.BondChildReservation {
		t.Helper()
		reservation, err := reserveClusterBondChild(s, s.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request})
		if err != nil {
			t.Fatal(err)
		}
		return reservation
	}
	record := func(outcome protocol.BondStatus) {
		t.Helper()
		if err := recordClusterBondOutcomes(s, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: s.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{outcome}}); err != nil {
			t.Fatal(err)
		}
	}
	reserve(create)
	created := protocol.BondStatus{BondID: create.Bond.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, OperationID: create.OperationID, Action: "create", Status: "succeeded", Device: create.Bond.Bindings[0].Device, Generation: 1, AppliedRevision: 1, Health: "unavailable", ObservedAt: time.Now().UTC()}
	record(created)
	removed := create
	removed.Bond.Generation, removed.ExpectedGeneration, removed.Action = 2, 1, "remove"
	removed.OperationID = "remove-desired"
	if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: removed.OperationID, Kind: "bond-remove", Bond: &removed}, func() (func(), error) { return func() {}, nil }); err != nil || result.Status != "succeeded" {
		t.Fatalf("tombstone: %+v %v", result, err)
	}
	removed.OperationID = bondChildOperation(removed.Bond.ID, s.State.HostID, "remove", 2)
	reserve(removed)
	refused := protocol.BondStatus{BondID: removed.Bond.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, OperationID: removed.OperationID, Action: "remove", Status: "failed", Effect: "not-applied", Error: "management transaction is staged", Device: removed.Bond.Bindings[0].Device, Generation: 2, Health: "unknown", ObservedAt: time.Now().UTC()}
	record(refused)
	oldLoad, oldPrepare, oldExecute, oldStage := loadLocalBondOutcomes, prepareBondChild, executeLocalBond, requiresManagementBondStage
	t.Cleanup(func() {
		loadLocalBondOutcomes, prepareBondChild, executeLocalBond, requiresManagementBondStage = oldLoad, oldPrepare, oldExecute, oldStage
	})
	loadLocalBondOutcomes = func(*vmhost.ManagedEngine) ([]protocol.BondStatus, error) {
		return []protocol.BondStatus{created, refused}, nil
	}
	requiresManagementBondStage = func(context.Context, *vmhost.ManagedEngine, protocol.Bond, string) (bool, error) { return false, nil }
	prepareBondChild = func(_ context.Context, _ *Store, _ protocol.ClusterMembership, request protocol.BondRequest) (*preparedBondChild, error) {
		if request.OperationID == removed.OperationID || !bondRequestsMatchIntent(request, removed) {
			t.Fatalf("reconciler replayed terminal refusal or changed input: %+v", request)
		}
		return &preparedBondChild{reservation: reserve(request)}, nil
	}
	called := false
	executeLocalBond = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, command protocol.Command, permit *preparedBondChild) (protocol.Result, error) {
		called = true
		if command.Kind != "bond-local-remove" || command.Bond == nil {
			t.Fatalf("unexpected retry: %+v", command)
		}
		release, err := admitLocalBond(s, engine, *command.Bond, permit)
		if err != nil {
			t.Fatalf("retry reservation not admitted: %v", err)
		}
		release()
		receipt := refused
		receipt.OperationID, receipt.Status, receipt.Effect, receipt.Error = command.OperationID, "succeeded", "", ""
		record(receipt)
		return protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, nil
	}
	if err := ReconcileClusterBonds(context.Background(), s); err != nil || !called {
		t.Fatalf("definite removal refusal was stuck: called=%v err=%v", called, err)
	}
	authority, err := ClusterBondInventory(s)
	if err != nil || len(authority) != 1 || authority[0].Status != "succeeded" {
		t.Fatalf("tombstone did not settle: %+v %v", authority, err)
	}
	state, err := loadClusterBondOutcomes(s)
	if err != nil || !reflect.DeepEqual(state.Outcomes[s.State.HostID+":"+refused.OperationID], refused) {
		t.Fatal("retry rewrote the original immutable refusal")
	}
}

func p04BondReceipt(id, host, device, action string, generation uint64) protocol.BondStatus {
	receipt := protocol.BondStatus{BondID: id, HostID: host, Device: device, Action: action, Generation: generation, Status: "succeeded", OperationID: bondChildOperation(id, host, action, generation)}
	if action != "remove" {
		receipt.AppliedRevision = generation
	}
	return receipt
}

func TestP04RetiredHostStaysSettledAcrossLaterGenerations(t *testing.T) {
	registration := protocol.BondRegistration{Bond: protocol.Bond{ID: "bond-1", Generation: 3, Bindings: []protocol.BondBinding{{HostID: "host-1", Device: "bond0"}}}, MemberAccess: []protocol.BondStatus{
		p04BondReceipt("bond-1", "host-1", "bond0", "update", 3),
		p04BondReceipt("bond-1", "host-2", "bond1", "create", 1),
		p04BondReceipt("bond-1", "host-2", "bond1", "remove", 2),
	}}
	if status, reason := bondHostSettlement(registration); status != "succeeded" {
		t.Fatalf("historical retirement lost: %s %s", status, reason)
	}
	if !bondHostChangeResolved(registration, protocol.ClusterMembership{}) {
		t.Fatal("historical retirement blocked edit")
	}
	registration.MemberAccess = append(registration.MemberAccess, p04BondReceipt("bond-1", "host-2", "bond1", "update", 3))
	registration.Bond.Generation = 4
	registration.MemberAccess[0] = p04BondReceipt("bond-1", "host-1", "bond0", "update", 4)
	if status, _ := bondHostSettlement(registration); status == "succeeded" {
		t.Fatal("older retirement covered later re-add")
	}
	if bondHostChangeResolved(registration, protocol.ClusterMembership{}) {
		t.Fatal("unretired re-add admitted edit")
	}
	registration.MemberAccess = append(registration.MemberAccess, p04BondReceipt("bond-1", "host-2", "bond1", "remove", 4))
	if status, reason := bondHostSettlement(registration); status != "succeeded" {
		t.Fatalf("later retirement did not settle: %s %s", status, reason)
	}
}

func TestP04TombstoneSettlesEjectedBinding(t *testing.T) {
	registration := protocol.BondRegistration{Bond: protocol.Bond{ID: "bond-1", Generation: 2, Bindings: []protocol.BondBinding{{HostID: "host-1", Device: "bond0"}}}, Tombstone: true}
	membership := protocol.ClusterMembership{Members: []protocol.ClusterMember{{HostID: "host-1", Status: "ejected"}}}
	if status, reason := bondHostSettlementWithMembership(registration, membership); status != "succeeded" {
		t.Fatalf("ejected tombstone waits forever: %s %s", status, reason)
	}
	if !bondHostChangeResolved(registration, membership) {
		t.Fatal("ejected tombstone remained unresolved")
	}
	membership.Members[0].Status = "ready"
	if status, _ := bondHostSettlementWithMembership(registration, membership); status == "succeeded" {
		t.Fatal("live bound host skipped without retirement authority")
	}
}

func p04WriteMasterBond(t *testing.T, s *Store, bindings ...protocol.BondBinding) protocol.Bond {
	t.Helper()
	bond := protocol.Bond{ID: "bond-p04", ClusterID: s.State.ClusterID, Name: "Uplink", Mode: "active-backup", Generation: 1, Bindings: bindings}
	request := &protocol.BondRequest{OperationID: "p04-create", HostID: s.State.HostID, Action: "create", Bond: bond}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: request.OperationID, Kind: "bond-create", Bond: request}, func() (func(), error) { return func() {}, nil })
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("desired create: %+v %v", result, err)
	}
	return bond
}

func p04Binding(host, device, mac string) protocol.BondBinding {
	return protocol.BondBinding{HostID: host, Device: device, MAC: mac, MTU: 1500, Members: []protocol.BondMember{{Name: "nex0", PermanentMAC: "52:54:00:00:00:01"}, {Name: "nex1", PermanentMAC: "52:54:00:00:00:02"}}}
}

func TestP04AdoptionPreservesAuthorizedEjectedBinding(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, candidate := lab.host("master-1"), lab.host("member-2")
	p04WriteMasterBond(t, master, p04Binding("member-1", "bond0", "02:00:00:00:00:01"))
	peer := peerState(t, master)
	for i := range peer.Membership.Members {
		if peer.Membership.Members[i].HostID == "member-1" {
			peer.Membership.Members[i].Status = "ejected"
		}
	}
	if err := saveClusterPeer(master, peer); err != nil {
		t.Fatal(err)
	}
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	if err := adoptClusterBondAuthority(context.Background(), candidate, replica); err != nil {
		t.Fatalf("authorized retirement could not be adopted: %v", err)
	}
	adopted, err := ClusterBondAuthority(candidate)
	if err != nil || len(adopted) != 1 || adopted[0].Bond.Bindings[0].HostID != "member-1" {
		t.Fatalf("retirement evidence lost: %+v %v", adopted, err)
	}
}

func p04RecordBondOutcome(t *testing.T, s *Store, request protocol.BondRequest) {
	t.Helper()
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := reserveClusterBondChild(s, request.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request})
	if err != nil {
		t.Fatal(err)
	}
	receipt := p04BondReceipt(request.Bond.ID, request.HostID, reservation.Binding.Device, request.Action, request.Bond.Generation)
	receipt.OperationID = request.OperationID
	receipt.ObservedAt = time.Now().UTC()
	if request.Action != "remove" {
		receipt.Health, receipt.Usable = "healthy", true
	}
	if err := recordClusterBondOutcomes(s, clusterBondOutcomeReport{ClusterID: s.State.ClusterID, HostID: request.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{receipt}}); err != nil {
		t.Fatal(err)
	}
}

func TestP04EjectDefersUntilPriorHostRetires(t *testing.T) {
	lab := newTransferLab(t, 3)
	master := lab.host("master-1")
	a, b, c := p04Binding("member-1", "bond0", "02:00:00:00:00:01"), p04Binding("member-2", "bond1", "02:00:00:00:00:02"), p04Binding("member-3", "bond2", "02:00:00:00:00:03")
	bond := p04WriteMasterBond(t, master, a, b, c)
	p04RecordBondOutcome(t, master, protocol.BondRequest{OperationID: bondChildOperation(bond.ID, c.HostID, "create", 1), HostID: c.HostID, Action: "create", Bond: bond})
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	bond.Generation, bond.Bindings = 2, []protocol.BondBinding{a, b}
	request := &protocol.BondRequest{OperationID: "p04-drop-c", HostID: master.State.HostID, Action: "update", ExpectedGeneration: 1, Bond: bond}
	result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: request.OperationID, Kind: "bond-update", Bond: request}, func() (func(), error) { return func() {}, nil })
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("drop host: %+v %v", result, err)
	}
	setMemberStatus(t, master, a.HostID, "ejected")
	if err := reconcileEjectedClusterReferences(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	records, err := ClusterBondAuthority(master)
	if err != nil || len(records) != 1 || records[0].Bond.Generation != 2 {
		t.Fatalf("eject erased outstanding predecessor: %+v %v", records, err)
	}
	retirement, ok := retiringBondRequest(records[0], c.HostID)
	if !ok {
		t.Fatal("outstanding host lost retirement command")
	}
	p04RecordBondOutcome(t, master, retirement)
	if err := reconcileEjectedClusterReferences(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	records, err = ClusterBondAuthority(master)
	if err != nil || records[0].Bond.Generation != 3 || len(records[0].Bond.Bindings) != 1 || records[0].Bond.Bindings[0].HostID != b.HostID {
		t.Fatalf("settled retirement did not unblock eject: %+v %v", records, err)
	}
}

func TestP04EjectedRetirementSurvivesRejoinAndAdoption(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, candidate := lab.host("master-1"), lab.host("member-2")
	binding := p04Binding("member-1", "bond0", "02:00:00:00:00:01")
	bond := p04WriteMasterBond(t, master, binding)
	p04RecordBondOutcome(t, master, protocol.BondRequest{OperationID: bondChildOperation(bond.ID, binding.HostID, "create", 1), HostID: binding.HostID, Action: "create", Bond: bond})
	setMemberStatus(t, master, binding.HostID, "ejected")
	if err := reconcileEjectedClusterReferences(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	setMemberStatus(t, master, binding.HostID, "ready")
	records, err := ClusterBondInventory(master)
	if err != nil || len(records) != 1 || records[0].Status != "succeeded" || records[0].EjectedBindings[binding.HostID] != 1 {
		t.Fatalf("rejoin lost committed ejection: %+v %v", records, err)
	}
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	if err := adoptClusterBondAuthority(context.Background(), candidate, replica); err != nil {
		t.Fatal(err)
	}
	adopted, err := ClusterBondAuthority(candidate)
	if err != nil || adopted[0].EjectedBindings[binding.HostID] != 1 {
		t.Fatalf("adoption lost committed ejection: %+v %v", adopted, err)
	}
	if status, reason := bondHostSettlementWithMembership(adopted[0], replica.Membership); status != "succeeded" {
		t.Fatalf("adopted retirement unresolved: %s %s", status, reason)
	}
	// Old ejection authority cannot cover a later native re-add.
	later := adopted[0]
	later.Tombstone = false
	later.Bond.Generation = 4
	later.Bond.Bindings = []protocol.BondBinding{p04Binding("member-2", "bond1", "02:00:00:00:00:02")}
	later.MemberAccess = append(later.MemberAccess, p04BondReceipt(bond.ID, binding.HostID, binding.Device, "update", 3), p04BondReceipt(bond.ID, "member-2", "bond1", "update", 4))
	if status, _ := bondHostSettlementWithMembership(later, replica.Membership); status == "succeeded" {
		t.Fatal("old ejection retired a later re-add")
	}
}

func TestP04ActiveBondParentDefersEjectWithoutBlockingPeersOrReplication(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, candidate := lab.host("master-1"), lab.host("member-2")
	p04WriteMasterBond(t, master, p04Binding("member-1", "bond0", "02:00:00:00:00:01"))
	bridge, _ := vmhost.PrivateNetworkDevices("private-p04")
	network := protocol.NetworkRegistration{ID: "private-p04", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Kind: "private", Source: bridge, Generation: 1, Private: &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: master.State.HostID, Interface: "eth0", Address: "192.0.2.1"}, {HostID: "member-1", Interface: "eth0", Address: "192.0.2.2"}}}}
	writeAppliedClusterNetwork(t, master, network)
	if err := savePrivateVNIs(master, []protocol.PrivateVNIReservation{privateReservationForTest(network.ID, "private-create-p04", 7)}); err != nil {
		t.Fatal(err)
	}
	rawBinding := p04Binding(master.State.HostID, "", "")
	request := protocol.BondNetworkRequest{OperationID: "p04-parent", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Bond: protocol.Bond{ClusterID: master.State.ClusterID, Name: "Other uplink", Mode: "active-backup", Bindings: []protocol.BondBinding{rawBinding}}, Network: protocol.NetworkRegistration{ClusterID: master.State.ClusterID, HostID: master.State.HostID, Name: "Guests", Kind: "vlan", VLAN: 10}}
	draft := request.Network
	draft.ID, draft.OperationID = "network-"+bondNetworkChild(request.OperationID, "network-id")[:32], bondNetworkChild(request.OperationID, "network")
	operation := protocol.BondNetworkOperation{OperationID: request.OperationID, ClusterID: request.ClusterID, HostID: request.HostID, Revision: 1, Stage: "bond", Status: "needs_attention", NetworkID: draft.ID, Network: &draft, ObservedAt: time.Now().UTC()}
	if err := saveBondNetworkRecords(master, []bondNetworkRecord{{Request: request, Operation: operation, ReservedGrowthBytes: bondNetworkReservedGrowth}}); err != nil {
		t.Fatal(err)
	}
	setMemberStatus(t, master, "member-1", "ejected")
	old := retirePrivatePeer
	t.Cleanup(func() { retirePrivatePeer = old })
	retired := false
	retirePrivatePeer = func(_ context.Context, _ *vmhost.ManagedEngine, cmd protocol.Command, admit func() (func(), error)) (protocol.Result, error) {
		release, err := admit()
		if err != nil {
			return protocol.Result{}, err
		}
		defer release()
		retired = true
		return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, 5*time.Second); err != nil {
		t.Fatalf("expected deferral blocked publication: %v", err)
	}
	if !retired {
		t.Fatal("bond deferral prevented independent private-peer revocation")
	}
	replica, err := loadClusterReplica(candidate)
	if err != nil || replica == nil || !replica.Verified {
		t.Fatalf("bond deferral blocked acknowledged replica: %+v %v", replica, err)
	}
}

func TestP04FormerHostEjectionSurvivesRejoin(t *testing.T) {
	lab := newTransferLab(t, 2)
	master := lab.host("master-1")
	a, b := p04Binding("member-1", "bond0", "02:00:00:00:00:01"), p04Binding("member-2", "bond1", "02:00:00:00:00:02")
	bond := p04WriteMasterBond(t, master, a, b)
	p04RecordBondOutcome(t, master, protocol.BondRequest{OperationID: bondChildOperation(bond.ID, a.HostID, "create", 1), HostID: a.HostID, Action: "create", Bond: bond})
	bond.Generation, bond.Bindings = 2, []protocol.BondBinding{b}
	request := &protocol.BondRequest{OperationID: "p04-drop-before-eject", HostID: master.State.HostID, Action: "update", ExpectedGeneration: 1, Bond: bond}
	engine := vmhost.NewManaged(filepath.Join(master.dir, vmhost.JournalDir))
	result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: request.OperationID, Kind: "bond-update", Bond: request}, func() (func(), error) { return func() {}, nil })
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("drop host: %+v %v", result, err)
	}
	setMemberStatus(t, master, a.HostID, "ejected")
	if err := reconcileEjectedClusterReferences(context.Background(), master); err != nil {
		t.Fatal(err)
	}
	setMemberStatus(t, master, a.HostID, "ready")
	records, err := ClusterBondAuthority(master)
	if err != nil || len(records) != 1 || records[0].EjectedBindings[a.HostID] != 1 {
		t.Fatalf("former-host eject history lost: %+v %v", records, err)
	}
	records[0].MemberAccess = append(records[0].MemberAccess, p04BondReceipt(bond.ID, b.HostID, b.Device, "update", 2))
	membership, _ := Membership(master)
	if status, reason := bondHostSettlementWithMembership(records[0], membership); status != "succeeded" {
		t.Fatalf("former-host rejoin blocked settlement: %s %s", status, reason)
	}
}

func TestManagementBondReplacementAdmission(t *testing.T) {
	for _, action := range []string{"create", "update"} {
		t.Run(action, func(t *testing.T) {
			s := peerStore(t, "master-1", "cluster-1")
			if err := EnsureClusterMembership(s); err != nil {
				t.Fatal(err)
			}
			r := p04PermitDesiredBond(t, s, s.State.HostID)
			membership, err := Membership(s)
			if err != nil {
				t.Fatal(err)
			}
			engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
			if action == "update" {
				r.Action, r.ExpectedGeneration, r.Bond.Generation, r.OperationID = "update", 1, 2, "desired-update"
				if result, err := engine.ExecuteMasterBondCreate(context.Background(), protocol.Command{OperationID: r.OperationID, Kind: "bond-update", Bond: &r}, func() (func(), error) { return func() {}, nil }); err != nil || result.Status != "succeeded" {
					t.Fatalf("desired update: %+v %v", result, err)
				}
				r.OperationID = bondChildOperation(r.Bond.ID, r.HostID, r.Action, r.Bond.Generation)
			}
			reserve := func(request protocol.BondRequest) {
				t.Helper()
				if _, err := reserveClusterBondChild(s, s.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request}); err != nil {
					t.Fatal(err)
				}
			}
			reserve(r)
			failed := protocol.BondStatus{BondID: r.Bond.ID, ClusterID: r.Bond.ClusterID, HostID: r.HostID, OperationID: r.OperationID, Action: r.Action, Generation: r.Bond.Generation, Device: r.Bond.Bindings[0].Device, Status: "failed", Effect: "not-applied", Health: "unknown", Error: "management change cancelled", ObservedAt: time.Now().UTC()}
			if action == "update" {
				failed.Effect, failed.Error = "rolled-back", "management change rolled back"
			}
			record := func(outcome protocol.BondStatus) {
				t.Helper()
				if err := recordClusterBondOutcomes(s, clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: s.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{outcome}}); err != nil {
					t.Fatal(err)
				}
			}
			record(failed)
			bonds, err := ClusterBondAuthority(s)
			if err != nil || len(bonds) != 1 {
				t.Fatalf("authority: %+v %v", bonds, err)
			}
			retry := nextBondChildRequest(bonds[0], r)
			if retry.OperationID == r.OperationID {
				t.Fatal("terminal child was reused")
			}
			reserve(retry)
			pushReplicas(t, s)
			spec := protocol.ManagementNetworkSpec{Bond: &retry}
			if _, release, err := AdmitManagementBonds(s, spec); err != nil {
				t.Errorf("reserved replacement admission: %v", err)
			} else {
				release()
			}
			admit, err := PrepareManagementBondAdmission(context.Background(), s, spec)
			if err != nil {
				t.Fatalf("replacement staging: %v", err)
			}
			if _, release, err := admit(spec); err != nil {
				t.Fatal(err)
			} else {
				release()
			}
			changed := retry
			changed.Bond.Name = "changed intent"
			if _, release, err := admit(protocol.ManagementNetworkSpec{Bond: &changed}); err == nil {
				release()
				t.Fatal("changed intent admitted")
			}
			if _, release, err := AdmitManagementBonds(s, protocol.ManagementNetworkSpec{Bond: &r}); err == nil {
				release()
				t.Fatal("completed original child admitted")
			}
			confirmed := failed
			confirmed.OperationID, confirmed.Status, confirmed.Effect, confirmed.Error, confirmed.AppliedRevision = retry.OperationID, "succeeded", "", "", retry.Bond.Generation
			confirmed.Health = "unavailable"
			record(confirmed)
			stored, err := loadClusterBondOutcomes(s)
			if err != nil || !reflect.DeepEqual(stored.Outcomes[s.State.HostID+":"+failed.OperationID], failed) || stored.Reservations[s.State.HostID+":"+retry.OperationID].Status != "completed" {
				t.Fatalf("confirmation receipts changed: %+v %v", stored, err)
			}
		})
	}
}
