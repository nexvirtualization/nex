// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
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

// Native results are journal fixtures; membership, signatures, mTLS collection,
// durable adoption and the actual promotion state machine are not mocked.
func bondPromotionLab(t *testing.T) (*transferLab, *Store, *Store, protocol.BondRequest, protocol.BondChildReservation) {
	t.Helper()
	lab := promotionLab(t, 2)
	master, candidate, owner := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	request := p04PermitDesiredBond(t, master, owner.State.HostID)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	reservation, err := reserveClusterBondChild(master, owner.State.HostID, clusterBondPrepareRequest{MembershipGeneration: membership.Generation, Request: request})
	if err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	if err := os.MkdirAll(filepath.Join(owner.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	return lab, candidate, owner, request, reservation
}

func writeBondPromotionTerminal(t *testing.T, owner *Store, request protocol.BondRequest, status string) protocol.BondStatus {
	t.Helper()
	result := protocol.Result{OperationID: request.OperationID, Status: status, ObservedAt: time.Now().UTC()}
	if status == "succeeded" {
		receipt := protocol.BondStatus{ClusterID: request.Bond.ClusterID, BondID: request.Bond.ID, HostID: request.HostID, OperationID: request.OperationID, Action: request.Action, Status: status, Device: request.Bond.Bindings[0].Device, Generation: request.Bond.Generation, AppliedRevision: request.Bond.Generation, Health: "healthy", Usable: true, ObservedAt: result.ObservedAt}
		result.Bond = &protocol.BondRegistration{Bond: request.Bond, MemberAccess: []protocol.BondStatus{receipt}}
	} else if status == "failed" {
		result.Error = "members were unavailable before native apply"
	}
	p04WriteBondJournal(t, owner, protocol.Command{OperationID: request.OperationID, Kind: "bond-local-" + request.Action, Bond: &request}, result)
	outcomes, err := vmhost.NewManaged(filepath.Join(owner.dir, vmhost.JournalDir)).LocalBondOutcomes()
	if err != nil || len(outcomes) != 1 {
		t.Fatalf("native receipt fixture: %+v %v", outcomes, err)
	}
	return outcomes[0]
}

func TestBondPromotionCollectsTerminalOwnerReceiptBeforeActivation(t *testing.T) {
	for _, terminal := range []string{"succeeded", "failed"} {
		t.Run(terminal, func(t *testing.T) {
			lab, candidate, owner, request, reservation := bondPromotionLab(t)
			outcome := writeBondPromotionTerminal(t, owner, request, terminal)
			stored, err := loadClusterReplica(candidate)
			if err != nil || stored == nil {
				t.Fatalf("pending replica: %v", err)
			}
			original := stored.Replica
			if err := replicatedPendingBondRefusal(original); err == nil {
				t.Fatal("fixture has no pending replicated child fence")
			}
			lab.powerOff("master-1")
			verdict := promotionVerdict(t, candidate)
			if !verdict.ReadyToFence {
				t.Fatalf("terminal owner could not reconcile before can-promote gate: %+v", verdict)
			}
			scope, err := bondPromotionRequest(original, original.Bonds[0], reservation)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := loadBondPromotionReceipt(candidate, scope)
			if err != nil || proof == nil || !reflect.DeepEqual(proof.Outcome, outcome) {
				t.Fatalf("preflight did not durably retain exact owner proof: %+v %v", proof, err)
			}
			beforeActivation := false
			previousSave := clusterTransferFailSavePeerAfterVMAdopt
			t.Cleanup(func() { clusterTransferFailSavePeerAfterVMAdopt = previousSave })
			clusterTransferFailSavePeerAfterVMAdopt = func() error {
				beforeActivation = true
				// Activation owns clusterPeerMu at this failpoint.
				peer, err := loadClusterPeer(candidate)
				if err != nil || peer.Membership.MasterHostID == candidate.State.HostID {
					t.Fatal("candidate activated before receipt settlement")
				}
				state, err := loadClusterBondOutcomes(candidate)
				key := reservation.HostID + ":" + reservation.OperationID
				if err != nil || state.Reservations[key].Status != "completed" || !reflect.DeepEqual(state.Outcomes[key], outcome) {
					t.Fatalf("candidate had not durably settled exact receipt before activation: %+v %v", state, err)
				}
				return nil
			}
			result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("bond-promotion-"+terminal, candidate.State.HostID))
			if result.Status != "succeeded" || !beforeActivation {
				t.Fatalf("promotion with owner terminal receipt: %+v; activation=%v", result, beforeActivation)
			}
			if err := RefusePendingBondReservations(candidate); err != nil {
				t.Fatal(err)
			}
			after, err := loadClusterReplica(candidate)
			if err != nil || after == nil || !reflect.DeepEqual(after.Replica, original) {
				t.Fatal("promotion rewrote original signed pending authority")
			}
			engine := vmhost.NewManaged(filepath.Join(owner.dir, vmhost.JournalDir))
			if release, err := admitLocalBond(owner, engine, request, &preparedBondChild{reservation: reservation}); err == nil {
				release()
				t.Fatal("owner returning with old pending permit could execute superseded work")
			}
			membership, err := Membership(candidate)
			if err != nil {
				t.Fatal(err)
			}
			report := clusterBondOutcomeReport{ClusterID: membership.ClusterID, HostID: owner.State.HostID, MembershipGeneration: membership.Generation, Outcomes: []protocol.BondStatus{outcome}}
			if err := recordClusterBondOutcomes(candidate, report); err != nil {
				t.Fatalf("exact late owner receipt was not idempotent after promotion: %v", err)
			}
			report.Outcomes[0].Error = "changed immutable owner result"
			if err := recordClusterBondOutcomes(candidate, report); err == nil {
				t.Fatal("changed late terminal owner receipt was accepted")
			}
		})
	}
}

func TestBondPromotionCollectsTerminalRehomeReceipt(t *testing.T) {
	lab, candidate, owner, request, reservation := bondPromotionLab(t)
	outcome := writeBondPromotionTerminal(t, owner, request, "succeeded")
	p04WriteBondJournal(t, owner,
		protocol.Command{OperationID: request.OperationID, Kind: "bond-local-rehome", Bond: &request},
		protocol.Result{OperationID: request.OperationID, Status: "succeeded", ObservedAt: outcome.ObservedAt,
			Bond: &protocol.BondRegistration{Bond: request.Bond, MemberAccess: []protocol.BondStatus{outcome}}},
	)
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("bond-rehome-promotion", candidate.State.HostID))
	if result.Status != "succeeded" {
		t.Fatalf("exact terminal retained-bond rehome did not permit promotion: %+v", result)
	}
	state, err := loadClusterBondOutcomes(candidate)
	key := reservation.HostID + ":" + reservation.OperationID
	if err != nil || state.Reservations[key].Status != "completed" || !reflect.DeepEqual(state.Outcomes[key], outcome) {
		t.Fatalf("rehome evidence was not adopted before promotion: %+v %v", state, err)
	}
}

func TestBondPromotionRecoveryRefusesUnavailableAmbiguousAndMismatchedOwner(t *testing.T) {
	for _, failure := range []string{"unavailable", "missing", "pending", "body-mismatch", "certificate-unpinned", "proof-not-durable"} {
		t.Run(failure, func(t *testing.T) {
			lab, candidate, owner, request, reservation := bondPromotionLab(t)
			command := promoteCommand("bond-refuse-"+failure, candidate.State.HostID)
			switch failure {
			case "unavailable":
				writeBondPromotionTerminal(t, owner, request, "succeeded")
				lab.powerOff(owner.State.HostID)
				command.Cluster.FenceHostIDs = append(command.Cluster.FenceHostIDs, owner.State.HostID)
			case "pending":
				writeBondPromotionTerminal(t, owner, request, "pending")
			case "body-mismatch":
				changed := request
				changed.Bond.Name = "Different exact child body"
				writeBondPromotionTerminal(t, owner, changed, "succeeded")
			case "certificate-unpinned":
				writeBondPromotionTerminal(t, owner, request, "succeeded")
				state := peerState(t, owner)
				for i := range state.Membership.Members {
					if state.Membership.Members[i].HostID == candidate.State.HostID {
						state.Membership.Members[i].CertificateSHA256 = strings.Repeat("f", 64)
					}
				}
				if err := saveClusterPeer(owner, state); err != nil {
					t.Fatal(err)
				}
			case "proof-not-durable":
				writeBondPromotionTerminal(t, owner, request, "succeeded")
				replica, err := loadClusterReplica(candidate)
				if err != nil || replica == nil {
					t.Fatal(err)
				}
				scope, err := bondPromotionRequest(replica.Replica, replica.Replica.Bonds[0], reservation)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(bondPromotionReceiptFile(candidate, scope), 0700); err != nil {
					t.Fatal(err)
				}
			}
			lab.powerOff("master-1")
			verdict := promotionVerdict(t, candidate)
			if verdict.CanPromote || verdict.ReadyToFence || verdictCheck(t, verdict, "bond-reservations").Status != "blocked" {
				t.Fatalf("unproven child permitted promotion: %+v", verdict)
			}
			result := ExecuteClusterPromotion(context.Background(), candidate, command)
			if result.Status == "succeeded" || peerState(t, candidate).Membership.MasterHostID == candidate.State.HostID {
				t.Fatalf("fence confirmation forced unknown bond settlement: %+v", result)
			}
			state, err := loadClusterBondOutcomes(lab.host("master-1"))
			if err != nil || state.Reservations[reservation.HostID+":"+reservation.OperationID].Status != "pending" {
				t.Fatal("refusal destroyed original pending owner evidence")
			}
		})
	}
}

func TestBondPromotionReceiptReplaySurvivesInterruptedActivation(t *testing.T) {
	lab, candidate, owner, request, _ := bondPromotionLab(t)
	outcome := writeBondPromotionTerminal(t, owner, request, "succeeded")
	lab.powerOff("master-1")
	previousSave := clusterTransferFailSavePeerAfterVMAdopt
	setAgentSeam(t, &clusterTransferFailSavePeerAfterVMAdopt, func() error { return errors.New("injected activation durability failure") })
	command := promoteCommand("bond-interrupted-activation", candidate.State.HostID)
	first := ExecuteClusterPromotion(context.Background(), candidate, command)
	if first.Status == "succeeded" || peerState(t, candidate).Membership.MasterHostID == candidate.State.HostID {
		t.Fatalf("interrupted activation unexpectedly committed: %+v", first)
	}
	clusterTransferFailSavePeerAfterVMAdopt = previousSave
	// The owner still answers ordinary authority probes, but cannot resend its
	// receipt. Recovery must use the authenticated proof already on candidate disk.
	lab.drop(owner.State.HostID, "!"+clusterBondPromotionReceiptPath)
	var requests atomic.Int64
	lab.intercept.Store(func(host string, r *http.Request) {
		if host == owner.State.HostID && r.URL.Path == clusterBondPromotionReceiptPath {
			requests.Add(1)
		}
	})
	result := ExecuteClusterPromotion(context.Background(), candidate, command)
	if result.Status != "succeeded" || requests.Load() != 0 {
		t.Fatalf("durable terminal proof was not replayed after interruption: %+v; requests=%d", result, requests.Load())
	}
	state, err := loadClusterBondOutcomes(candidate)
	if err != nil || !reflect.DeepEqual(state.Outcomes[owner.State.HostID+":"+request.OperationID], outcome) {
		t.Fatalf("interrupted activation changed immutable terminal proof: %+v %v", state, err)
	}
}

func TestBondPromotionReceiptBindsFullScopeAndTerminalBody(t *testing.T) {
	_, candidate, owner, request, reservation := bondPromotionLab(t)
	writeBondPromotionTerminal(t, owner, request, "failed")
	stored, err := loadClusterReplica(candidate)
	if err != nil || stored == nil {
		t.Fatal(err)
	}
	replica := stored.Replica
	bond := replica.Bonds[0]
	scope, err := bondPromotionRequest(replica, bond, reservation)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := localBondPromotionReceipt(owner, scope)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*clusterBondPromotionReceipt){
		"cluster":              func(r *clusterBondPromotionReceipt) { r.Scope.ClusterID = "other-cluster" },
		"master":               func(r *clusterBondPromotionReceipt) { r.Scope.MasterHostID = "other-master" },
		"membership":           func(r *clusterBondPromotionReceipt) { r.Scope.MembershipGeneration++ },
		"authority":            func(r *clusterBondPromotionReceipt) { r.Scope.AuthorityGeneration++ },
		"authority-digest":     func(r *clusterBondPromotionReceipt) { r.Scope.AuthorityDigest = strings.Repeat("a", 64) },
		"reservation":          func(r *clusterBondPromotionReceipt) { r.Scope.Reservation.ReservedResultBytes++ },
		"action":               func(r *clusterBondPromotionReceipt) { r.Scope.Request.Action = "remove" },
		"host":                 func(r *clusterBondPromotionReceipt) { r.Scope.Request.HostID = candidate.State.HostID },
		"generation":           func(r *clusterBondPromotionReceipt) { r.Scope.Request.Bond.Generation++ },
		"full-body":            func(r *clusterBondPromotionReceipt) { r.Scope.Request.Bond.Name = "Different body" },
		"terminal-body":        func(r *clusterBondPromotionReceipt) { r.Outcome.Error = "Different terminal body" },
		"nonterminal":          func(r *clusterBondPromotionReceipt) { r.Outcome.Status = "needs_attention" },
		"missing-effect-proof": func(r *clusterBondPromotionReceipt) { r.Outcome.Effect = "" },
		"owner-certificate":    func(r *clusterBondPromotionReceipt) { r.CertificatePEM = peerState(t, candidate).CertificatePEM },
		"signature":            func(r *clusterBondPromotionReceipt) { r.Signature = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := receipt
			mutate(&changed)
			if err := verifyBondPromotionReceipt(changed, scope, replica.Membership, bond); err == nil {
				t.Fatal("mismatched authenticated terminal receipt was accepted")
			}
		})
	}
	changed := receipt
	changed.Outcome.Error = "a different terminal receipt"
	clusterBondOutcomeMu.Lock()
	err = saveBondPromotionReceipt(owner, changed)
	clusterBondOutcomeMu.Unlock()
	if err == nil {
		t.Fatal("immutable durable terminal receipt was overwritten")
	}
	retained, err := loadBondPromotionReceipt(owner, scope)
	if err != nil || retained == nil || !reflect.DeepEqual(retained.Outcome, receipt.Outcome) {
		t.Fatal("refused overwrite changed retained terminal evidence")
	}
}

func TestBondPromotionCollectsCandidatesOwnTerminalJournal(t *testing.T) {
	lab, _, candidate, request, reservation := bondPromotionLab(t)
	outcome := writeBondPromotionTerminal(t, candidate, request, "succeeded")
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("bond-local-owner-promotion", candidate.State.HostID))
	if result.Status != "succeeded" {
		t.Fatalf("candidate could not settle its own terminal native receipt without a master: %+v", result)
	}
	state, err := loadClusterBondOutcomes(candidate)
	key := reservation.HostID + ":" + reservation.OperationID
	if err != nil || state.Reservations[key].Status != "completed" || !reflect.DeepEqual(state.Outcomes[key], outcome) {
		t.Fatalf("candidate's own exact receipt did not settle: %+v %v", state, err)
	}
}

func TestBondPromotionUsesNewerSignedMembershipForReceiptRecovery(t *testing.T) {
	lab, candidate, owner, request, _ := bondPromotionLab(t)
	writeBondPromotionTerminal(t, owner, request, "succeeded")
	state := peerState(t, candidate)
	state.Membership.Generation--
	for i := range state.Membership.Members {
		state.Membership.Members[i].Generation = state.Membership.Generation
	}
	if err := state.Membership.Valid(); err != nil {
		t.Fatalf("prior local membership fixture is invalid: %v", err)
	}
	if err := saveClusterPeer(candidate, state); err != nil {
		t.Fatal(err)
	}
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("bond-newer-signed-membership", candidate.State.HostID))
	if result.Status != "succeeded" {
		t.Fatalf("authenticated newer replica could not recover terminal child: %+v", result)
	}
	current := peerState(t, candidate)
	if len(current.Membership.Members) != len(state.Membership.Members) {
		t.Fatal("promotion orphaned a membership record while recovering newer signed authority")
	}
	for _, previous := range state.Membership.Members {
		member, ok := clusterMemberByID(current.Membership, previous.HostID)
		if !ok || member.Status != previous.Status || member.CertificateSHA256 != previous.CertificateSHA256 {
			t.Fatal("promotion lost a current certificate-pinned membership identity")
		}
	}
}

func TestBondPromotionReceiptUsesCurrentMembershipIdentityNotObservations(t *testing.T) {
	_, candidate, owner, request, reservation := bondPromotionLab(t)
	writeBondPromotionTerminal(t, owner, request, "succeeded")
	stored, err := loadClusterReplica(candidate)
	if err != nil || stored == nil {
		t.Fatal(err)
	}
	scope, err := bondPromotionRequest(stored.Replica, stored.Replica.Bonds[0], reservation)
	if err != nil {
		t.Fatal(err)
	}
	current := peerState(t, owner)
	current.Membership.Name = "Local display observation"
	for i := range current.Membership.Members {
		current.Membership.Members[i].Hostname += "-observed"
		current.Membership.Members[i].ObservedAt = time.Now().UTC()
		current.Membership.Members[i].Maintenance = true
		current.Membership.Members[i].MaintenanceSince = time.Now().UTC()
	}
	if reflect.DeepEqual(current.Membership, stored.Replica.Membership) {
		t.Fatal("fixture did not retain independent same-generation observations")
	}
	if err := saveClusterPeer(owner, current); err != nil {
		t.Fatal(err)
	}
	if _, err := localBondPromotionReceipt(owner, scope); err != nil {
		t.Fatalf("current certificate-pinned identity was rejected for independent observations: %v", err)
	}
	for _, host := range []string{owner.State.HostID, current.Membership.MasterHostID} {
		t.Run(host, func(t *testing.T) {
			changed := current
			changed.Membership.Members = append([]protocol.ClusterMember(nil), current.Membership.Members...)
			for i := range changed.Membership.Members {
				if changed.Membership.Members[i].HostID == host {
					changed.Membership.Members[i].CertificateSHA256 = strings.Repeat("f", 64)
				}
			}
			if err := saveClusterPeer(owner, changed); err != nil {
				t.Fatal(err)
			}
			if _, err := localBondPromotionReceipt(owner, scope); err == nil {
				t.Fatal("changed current certificate pin reused previously authenticated receipt")
			}
		})
	}
}
