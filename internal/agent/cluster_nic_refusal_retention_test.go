// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestNICRefusalHistoryPageIdentitiesAreScopedByRecordKind(t *testing.T) {
	s := seedBackupMaster(t)
	policy := testPolicy()
	policy.ID = "0retry"
	receipt := nicHistoryReceipt(t, s, "retry")
	manifest, err := stageClusterBackupAuthority(s, &protocol.ClusterBackupAuthority{Definitions: []protocol.BackupPolicy{policy}, NICRefusals: []protocol.ClusterNICRefusal{receipt}})
	if err != nil {
		t.Fatal(err)
	}
	var policies, refusals int
	if err := walkClusterBackupAuthorityPages(s, manifest, func(page *protocol.ClusterBackupAuthority) error {
		policies += len(page.Definitions)
		refusals += len(page.NICRefusals)
		return nil
	}); err != nil || policies != 1 || refusals != 1 {
		t.Fatalf("distinct policy/refusal identities collided: policies=%d refusals=%d err=%v", policies, refusals, err)
	}
}

func TestNICRefusalHistoryFormerClusterFencesSurvivePromotionWithoutPublication(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	former := nicHistoryReceipt(t, candidate, "former-cluster-refusal")
	former.Request.ClusterID = "former-cluster"
	local, err := loadClusterVMs(candidate)
	if err != nil {
		t.Fatal(err)
	}
	local.NICRefusals = map[string]clusterNICRefusal{former.OperationID: former}
	if err := saveClusterVMs(candidate, local); err != nil {
		t.Fatal(err)
	}
	current := nicHistoryReceipt(t, master, "current-cluster-refusal")
	if _, err := recordNICRefusal(master, current.OwnerHostID, current.OperationID, current.Kind, current.Request, current.Reason); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	lab.powerOff(master.State.HostID)
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("promote-rehomed-nic-history", candidate.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("former-cluster fence prevented promotion: %+v", result)
	}
	replica, _, err := buildClusterAuthorityReplica(candidate)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := stageClusterBackupAuthorityFromStore(candidate)
	if err != nil || replica.BackupManifest == nil || manifest == nil || manifest.SHA256 != replica.BackupManifest.SHA256 || manifest.NICRefusals != 1 {
		t.Fatalf("store published former-cluster history or disagreed with captured root: replica=%+v staged=%+v err=%v", replica.BackupManifest, manifest, err)
	}
	published, err := loadClusterNICRefusalAuthority(candidate, replica)
	if err != nil || len(published) != 1 || !reflect.DeepEqual(published[current.OperationID], current) {
		t.Fatalf("current authority mixed source-cluster fences: %+v %v", published, err)
	}
	local, err = loadClusterVMs(candidate)
	if err != nil || len(local.NICRefusals) != 2 || !reflect.DeepEqual(local.NICRefusals[former.OperationID], former) {
		t.Fatalf("promotion discarded a former-cluster fence: %+v %v", local.NICRefusals, err)
	}
	if matches, err := clusterNICRefusalAuthorityMatches(candidate, local.NICRefusals, replica); err != nil || !matches {
		t.Fatalf("local former-cluster history prevented authority comparison: %v %v", matches, err)
	}
	returned := &Store{dir: candidate.dir, State: candidate.State}
	returned.State.ClusterID = former.Request.ClusterID
	if _, err := normalizeClusterVMRequest(returned, former.Request, nil, former.OperationID, true); err == nil || !strings.Contains(err.Error(), former.Reason) {
		t.Fatalf("return to the former cluster lost delayed-request refusal: %v", err)
	}
	raw, err := encodeNICRefusalsForCluster(local.NICRefusals, former.Request.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodeNICRefusals(raw)
	if err != nil || len(restored) != 1 || !reflect.DeepEqual(restored[former.OperationID], former) {
		t.Fatalf("former cluster could not recover its complete request binding: %+v %v", restored, err)
	}
}

func TestNICRefusalFormerClusterFencesSurviveJoin(t *testing.T) {
	for _, role := range []string{"master", "source"} {
		t.Run(role, func(t *testing.T) {
			master, member, server, invitation := clusterJoinLab(t)
			holder := master
			if role == "source" {
				holder = member
			}
			former := nicHistoryReceipt(t, holder, "former-cluster-refusal")
			former.Request.ClusterID = "former-cluster"
			state, err := loadClusterVMs(holder)
			if err != nil {
				t.Fatal(err)
			}
			state.NICRefusals = map[string]clusterNICRefusal{former.OperationID: former}
			if err := saveClusterVMs(holder, state); err != nil {
				t.Fatal(err)
			}
			if role == "master" {
				offer, err := decodePeerOffer(invitation.Invitation)
				if err != nil {
					t.Fatal(err)
				}
				csr, err := ClusterJoinCSR(member)
				if err != nil {
					t.Fatal(err)
				}
				_, err = acceptPeerJoin(master, peerJoinRequest{Offer: offer.Token, HostID: member.State.HostID, Hostname: "member.example.test", CSRPEM: csr})
				if err != nil {
					t.Fatalf("former-cluster receipt refused the join: %v", err)
				}
			} else {
				csr, err := ClusterJoinCSR(member)
				if err != nil {
					t.Fatal(err)
				}
				bound, err := bindClusterJoinInvitation(invitation.Invitation, csr)
				if err != nil {
					t.Fatal(err)
				}
				if err := JoinClusterPeer(context.Background(), member, server.URL, invitation.ClusterCAPEM, bound); err != nil {
					t.Fatalf("former-cluster receipt refused the join: %v", err)
				}
			}
			retained, err := loadClusterVMs(holder)
			if err != nil || !reflect.DeepEqual(retained.NICRefusals[former.OperationID], former) {
				t.Fatalf("compatible join discarded delayed-request fence: %+v %v", retained.NICRefusals, err)
			}
		})
	}
}

func TestNICRefusalCapacityPreservesPendingSnapshotSettlementRoom(t *testing.T) {
	s := seedBackupMaster(t)
	spec := *clusterVMTestSpec(labVMA, s.State.HostID)
	record := clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, Epoch: 1, State: "stopped", Spec: spec}
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-before-refusal", "snapshot-create", strings.Repeat("d", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := snapshotDescriptorForTest(reservation, "before-refusal", "")
	record.PendingRecovery, record.PendingSnapshot = &reservation, &descriptor
	state := clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: record}, NICRefusals: map[string]clusterNICRefusal{}}
	for i := range 9 {
		receipt := nicHistoryReceipt(t, s, fmt.Sprintf("retained-refusal-%d", i))
		state.NICRefusals[receipt.OperationID] = receipt
	}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	oldRefusals, err := encodeNICRefusalsForCluster(state.NICRefusals, peer.Membership.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	fits := func(vmBytes json.RawMessage, refusals json.RawMessage) bool {
		replica, _, err := buildClusterAuthorityReplicaWithNICRefusals(s, peer.Membership, vmBytes, refusals)
		return err == nil && clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM) == nil
	}
	settlementFits := func() bool {
		vmBytes, err := clusterVMRecoverySettlementProjection(state)
		return err == nil && fits(vmBytes, oldRefusals)
	}
	paddingID := "22222222-2222-4222-8222-222222222222"
	padding := *clusterVMTestSpec(paddingID, s.State.HostID)
	state.VMs[paddingID] = clusterVMRecord{ClusterID: padding.ClusterID, VMID: padding.ID, HostID: padding.HostID, State: "defined", Spec: padding}
	full := false
	for i := 1; i <= 300; i++ {
		id := fmt.Sprintf("33333333-3333-4333-8333-%012x", i)
		filler := *clusterVMTestSpec(id, s.State.HostID)
		filler.Description = strings.Repeat("x", 4096)
		state.VMs[id] = clusterVMRecord{ClusterID: filler.ClusterID, VMID: id, HostID: filler.HostID, State: "defined", Spec: filler}
		if !settlementFits() {
			delete(state.VMs, id)
			full = true
			break
		}
	}
	if !full {
		t.Fatal("could not bound snapshot settlement fixture")
	}
	setPadding := func(description string) {
		entry := state.VMs[paddingID]
		entry.Spec.Description = description
		state.VMs[paddingID] = entry
	}
	// Newline bytes encode as two JSON bytes, allowing valid padding beyond one
	// ordinary 4096-byte description; one trailing x covers the odd-byte boundary.
	low, high, best := 0, 4096, -1
	for low <= high {
		mid := low + (high-low)/2
		setPadding(strings.Repeat("\n", mid))
		if settlementFits() {
			best, low = mid, mid+1
		} else {
			high = mid - 1
		}
	}
	if best < 0 || best == 4096 {
		t.Fatal("could not reach the precise reserved settlement boundary")
	}
	setPadding(strings.Repeat("\n", best) + "x")
	if !settlementFits() {
		setPadding(strings.Repeat("\n", best))
	}
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatalf("baseline with reserved settlement room did not fit: %v", err)
	}
	receipt := nicHistoryReceipt(t, s, "tenth-refusal")
	state.NICRefusals[receipt.OperationID] = receipt
	newRefusals, err := encodeNICRefusalsForCluster(state.NICRefusals, peer.Membership.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	currentVMs, err := json.Marshal(state.VMs)
	if err != nil || !fits(currentVMs, newRefusals) {
		t.Fatalf("fixture does not isolate pending settlement headroom: %v", err)
	}
	terminalVMs, err := clusterVMRecoverySettlementProjection(state)
	if err != nil || fits(terminalVMs, newRefusals) {
		t.Fatalf("fixture did not consume already-promised settlement capacity: %v", err)
	}
	if _, err := recordNICRefusal(s, receipt.OwnerHostID, receipt.OperationID, receipt.Kind, receipt.Request, receipt.Reason); err == nil {
		t.Fatal("new refusal consumed a pending snapshot's reserved terminal capacity")
	}
	stored, err := loadClusterVMs(s)
	if err != nil || len(stored.NICRefusals) != 9 || stored.VMs[spec.ID].PendingRecovery == nil || *stored.VMs[spec.ID].PendingRecovery != reservation {
		t.Fatalf("rejected refusal changed durable history or pending recovery: %+v %v", stored, err)
	}
	settled := stored.VMs[spec.ID]
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("e", 64), Snapshot: &descriptor}
	if err := settleClusterVMRecovery(&settled, s.State.HostID, evidence); err != nil {
		t.Fatal(err)
	}
	stored.VMs[spec.ID] = settled
	if err := saveClusterVMs(s, stored); err != nil {
		t.Fatalf("refusal admission left existing snapshot unable to settle: %v", err)
	}
}
