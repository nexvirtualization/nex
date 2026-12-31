// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Every test here runs a real cluster of in-process hosts over the real mTLS peer transport,
// with real certificates, real replicas and real signatures. Core never powers a host off; the
// lab models the operator's power-off by making the host stop answering. Each test asserts the
// two invariants after every step: no instant has two hosts that would write cluster authority,
// and no instant has two hosts that would start one guest.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func promoteCommand(operationID, candidate string) protocol.Command {
	return protocol.Command{OperationID: operationID, Kind: "cluster-promote", Cluster: &protocol.ClusterCommand{
		RequestID: "request-" + operationID, Action: "promote", MemberHostID: candidate, FenceConfirmed: true,
		// What the operator confirmed powered off, as Core's preflight named it. Most labs
		// have one host to exclude; a test with more overrides this.
		FenceHostIDs: []string{"master-1"},
	}}
}

// promotionLab is a cluster whose members hold the master's current membership.
func promotionLab(t *testing.T, members int) *transferLab {
	t.Helper()
	lab := newTransferLab(t, members)
	// Every member converges on the master's current membership the way it does in a running
	// cluster: one probe, one signed notice. Without it a member that joined first would hold a
	// membership that predates the member that joined after it.
	for _, host := range lab.hosts[1:] {
		ConvergeClusterAuthority(context.Background(), host, 5*time.Second)
	}
	return lab
}

func pushReplicas(t *testing.T, master *Store) {
	t.Helper()
	if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Minute); err != nil {
		t.Fatalf("replica push: %v", err)
	}
}

// powerOff models the operator powering a host off: it stops answering and stops executing.
// Its connections fail before any reply, since any reply would show a running host.
func (l *transferLab) powerOff(hostID string) {
	l.t.Helper()
	l.off[hostID] = true
	l.drop(hostID, labPoweredOff)
}

func (l *transferLab) powerOn(hostID string) {
	l.t.Helper()
	l.off[hostID] = false
	l.drop(hostID, "")
}

// permitWriters counts the hosts that would issue or receive a start permit for one shared
// VM right now: the host must not be restricted, the host it follows must be a master that
// still accepts authority writes, and that master's durable record must name this host as
// the VM's owner. Two hosts here would be two writers of one disk.
func (l *transferLab) permitWriters(vmID string) []string {
	l.t.Helper()
	out := []string{}
	for _, host := range l.hosts {
		if l.off[host.State.HostID] {
			continue
		}
		if requireClusterStartPath(host) != nil {
			continue
		}
		clusterPeerMu.Lock()
		state, err := loadClusterPeer(host)
		clusterPeerMu.Unlock()
		if err != nil || state.Membership.Valid() != nil {
			continue
		}
		master := l.host(state.Membership.MasterHostID)
		if l.off[master.State.HostID] {
			continue
		}
		clusterPeerMu.Lock()
		masterState, masterErr := loadClusterPeer(master)
		clusterPeerMu.Unlock()
		if masterErr != nil || masterState.Membership.MasterHostID != master.State.HostID || clusterAuthorityWritable(masterState) != nil {
			continue
		}
		if requireClusterVMAuthorityWritable(master, "start", false) != nil {
			continue
		}
		record, ok := clusterVMRecords(l.t, master)[vmID]
		if !ok || record.HostID != host.State.HostID {
			continue
		}
		out = append(out, host.State.HostID)
	}
	return out
}

func (l *transferLab) requireAtMostOneWriter(step, vmID string) {
	l.t.Helper()
	if writers := l.permitWriters(vmID); len(writers) > 1 {
		l.t.Fatalf("%s: hosts that would start %s = %v, want at most one", step, vmID, writers)
	}
}

func labSpec(id, host string) protocol.VMCreateSpec {
	spec := *clusterVMTestSpec(id, host)
	spec.ClusterID = "cluster-1"
	return spec
}

func labOwnedVM(id, host string) clusterVMRecord {
	spec := labSpec(id, host)
	return clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: host, State: "stopped", Epoch: 7, Spec: spec}
}

const labVMA = "11111111-1111-4111-8111-111111111111"

// labVMAFolder is labVMA's folder on file storage (clusterVMTestSpec's name and ID).
const labVMAFolder = "Shared-guest-" + labVMA
const labVMB = "22222222-2222-4222-8222-222222222222"

func promotionVerdict(t *testing.T, candidate *Store) protocol.ClusterPromotionVerdict {
	t.Helper()
	return ClusterPromotionPreflight(context.Background(), candidate, "", 5*time.Second)
}

func verdictCheck(t *testing.T, verdict protocol.ClusterPromotionVerdict, name string) protocol.ClusterPromotionCheck {
	t.Helper()
	for _, check := range verdict.Checks {
		if check.Name == name {
			return check
		}
	}
	t.Fatalf("verdict has no %s check: %#v", name, verdict.Checks)
	return protocol.ClusterPromotionCheck{}
}

// The preflight verdict is the whole proof, computed on Core and changing nothing. Each case
// breaks exactly one check and expects that check, and only that check, to block.
func TestClusterPromotionPreflightVerdictMatrix(t *testing.T) {
	t.Run("no replica blocks and no fence can substitute", func(t *testing.T) {
		lab := promotionLab(t, 1)
		candidate := lab.host("member-1")
		lab.powerOff("master-1")
		verdict := promotionVerdict(t, candidate)
		if verdict.CanPromote {
			t.Fatal("a host with no authority replica was allowed to promote itself")
		}
		if check := verdictCheck(t, verdict, "replica-integrity"); check.Status != "blocked" {
			t.Fatalf("replica-integrity = %#v", check)
		}
	})

	t.Run("a tampered replica is refused", func(t *testing.T) {
		lab := promotionLab(t, 1)
		master, candidate := lab.host("master-1"), lab.host("member-1")
		pushReplicas(t, master)
		clusterReplicaMu.Lock()
		record, err := loadClusterReplica(candidate)
		if err == nil && record != nil {
			record.Replica.Membership.ClusterID = record.Replica.ClusterID
			record.Replica.Generation++
			err = saveClusterReplica(candidate, *record)
		}
		clusterReplicaMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		lab.powerOff("master-1")
		verdict := promotionVerdict(t, candidate)
		if verdict.CanPromote {
			t.Fatal("a tampered replica was accepted")
		}
		if check := verdictCheck(t, verdict, "replica-integrity"); check.Status != "blocked" {
			t.Fatalf("replica-integrity = %#v", check)
		}
	})

	t.Run("a reachable healthy old master is sent to the planned master change", func(t *testing.T) {
		lab := promotionLab(t, 1)
		master, candidate := lab.host("master-1"), lab.host("member-1")
		pushReplicas(t, master)
		verdict := promotionVerdict(t, candidate)
		if verdict.CanPromote {
			t.Fatal("a promotion was allowed while the old master was healthy")
		}
		check := verdictCheck(t, verdict, "old-master-exclusion")
		if check.Status != "blocked" || check.Reason == "" {
			t.Fatalf("old-master-exclusion = %#v", check)
		}
	})

	t.Run("a reachable member holding a higher generation is named instead", func(t *testing.T) {
		lab := promotionLab(t, 2)
		master, candidate, other := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
		pushReplicas(t, master)
		// member-2 is ahead: it holds the newer replica the candidate never received.
		clusterReplicaMu.Lock()
		record, err := loadClusterReplica(other)
		if err == nil && record != nil {
			record.Replica.Generation += 5
			err = saveClusterReplica(other, *record)
		}
		clusterReplicaMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		lab.powerOff("master-1")
		verdict := promotionVerdict(t, candidate)
		if verdict.CanPromote {
			t.Fatal("a promotion was allowed over a member holding a newer authority")
		}
		check := verdictCheck(t, verdict, "replica-supremacy")
		if check.Status != "blocked" || len(check.Hosts) != 1 || check.Hosts[0] != "member-2" {
			t.Fatalf("replica-supremacy = %#v", check)
		}
	})

	t.Run("a reachable owner that disagrees blocks the promotion", func(t *testing.T) {
		lab := promotionLab(t, 2)
		master, candidate := lab.host("master-1"), lab.host("member-1")
		// member-2 is recorded as owning a VM it does not define.
		writeClusterVMRecord(t, master, labOwnedVM(labVMA, "member-2"))
		pushReplicas(t, master)
		lab.powerOff("master-1")
		verdict := promotionVerdict(t, candidate)
		if verdict.CanPromote {
			t.Fatal("a promotion was allowed while a reachable owner disagreed with the replica")
		}
		check := verdictCheck(t, verdict, "accepted-ownership")
		if check.Status != "blocked" || len(check.VMs) != 1 || check.VMs[0] != labVMA {
			t.Fatalf("accepted-ownership = %#v", check)
		}
		if len(verdict.VMs) != 1 || verdict.VMs[0].State != "blocked" {
			t.Fatalf("VM classification = %#v", verdict.VMs)
		}
	})

	t.Run("every other check passing leaves only the confirmation, and it is unknown not passed", func(t *testing.T) {
		lab := promotionLab(t, 1)
		master, candidate := lab.host("master-1"), lab.host("member-1")
		writeClusterVMRecord(t, master, labOwnedVM(labVMA, "master-1"))
		pushReplicas(t, master)
		lab.powerOff("master-1")
		verdict := promotionVerdict(t, candidate)
		if verdict.CanPromote {
			t.Fatal("a promotion with no confirmation was allowed")
		}
		if !slices.Equal(verdict.FenceHostIDs, []string{"master-1"}) || !verdict.ReadyToFence {
			t.Fatalf("the verdict did not name the host to power off: %#v", verdict)
		}
		for _, name := range []string{"replica-integrity", "replica-supremacy", "accepted-ownership"} {
			if check := verdictCheck(t, verdict, name); check.Status != "passed" {
				t.Fatalf("%s = %#v", name, check)
			}
		}
		if check := verdictCheck(t, verdict, "old-master-exclusion"); check.Status != "unknown" {
			t.Fatalf("old-master-exclusion = %#v", check)
		}
		// The unreachable old master's guest stays visible and is not startable.
		if len(verdict.VMs) != 1 || verdict.VMs[0].State != "blocked" || verdict.VMs[0].VMID != labVMA {
			t.Fatalf("VM classification = %#v", verdict.VMs)
		}
	})
}

// Core refuses a confirmation it can see contradicted: a listed host that still answers over
// the peer route is not powered off, whatever the operator confirmed.
func TestClusterPromotionRefusesAConfirmedHostThatAnswers(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	// The old master is up but restricted, so it is not the healthy master a planned master
	// change would serve; it still answers, so it is not powered off.
	markClusterAuthoritySuperseded(master)
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-answers", "member-1"))
	if result.Status == "succeeded" || !strings.Contains(result.Error, "cluster host master-1 answers over the cluster network, so it is not powered off") {
		t.Fatalf("promotion over a host that answers = %#v", result)
	}
	if peerState(t, candidate).Membership.MasterHostID == "member-1" {
		t.Fatal("the candidate promoted itself over a host that answers")
	}
	if member, ok := clusterMemberByID(peerState(t, candidate).Membership, "master-1"); ok && member.ReplicaAckExcluded {
		t.Fatal("a refused confirmation marked the old master as ACK-excluded")
	}
	lab.requireNoWriter("after a refused promotion")
}

func TestFencedOfflineFormerMasterDoesNotBlockSnapshotReservation(t *testing.T) {
	lab := promotionLab(t, 2)
	oldMaster, candidate := lab.host("master-1"), lab.host("member-2")
	pushReplicas(t, oldMaster)
	lab.powerOff(oldMaster.State.HostID)
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("offline-master-promotion", candidate.State.HostID))
	if result.Status != "succeeded" {
		t.Fatalf("promotion with a proven powered-off master = %#v", result)
	}

	vm := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", candidate.State.HostID)
	state, err := loadClusterVMs(candidate)
	if err != nil {
		t.Fatal(err)
	}
	state.VMs[vm.ID] = clusterVMRecord{ClusterID: candidate.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, Epoch: 1, State: "stopped", Spec: vm}
	if err := saveClusterVMs(candidate, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{
		OperationID: "11111111-2222-4333-8444-555555555555", Kind: "snapshot-create", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{Name: "before-change"},
	}
	if _, err := ReserveClusterVMSnapshot(context.Background(), candidate, command, 1, strings.Repeat("a", 64), time.Now().UTC(), nil); err != nil {
		t.Fatalf("verified survivor did not acknowledge snapshot reservation while the fenced former master was offline: %v", err)
	}
}

func TestUnprovenOfflineReadyMemberStillBlocksSnapshotReservation(t *testing.T) {
	lab := promotionLab(t, 2)
	master := lab.host("master-1")
	pushReplicas(t, master)
	// This member is merely unreachable. No promotion or fresh fence proof has
	// established that it can no longer act on the old authority.
	lab.powerOff("member-2")
	vm := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", master.State.HostID)
	state := clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID: {ClusterID: master.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, Epoch: 1, State: "stopped", Spec: vm},
	}}
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{
		OperationID: "11111111-2222-4333-8444-555555555555", Kind: "snapshot-create", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{Name: "before-change"},
	}
	if _, err := ReserveClusterVMSnapshot(context.Background(), master, command, 1, strings.Repeat("a", 64), time.Now().UTC(), nil); err == nil {
		t.Fatal("an unreachable ready member without a verified promotion fence was excluded from snapshot reservation")
	}
	member, ok := clusterMemberByID(peerState(t, master).Membership, "member-2")
	if !ok || member.ReplicaAckExcluded {
		t.Fatalf("unproven unreachable member was marked ACK-excluded: %#v", member)
	}
}

func TestReturningFencedMemberRejoinsBeforeReplicaAckExclusionClears(t *testing.T) {
	lab := promotionLab(t, 1)
	oldMaster, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, oldMaster)
	lab.powerOff(oldMaster.State.HostID)
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("returning-member-promotion", candidate.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	member, ok := clusterMemberByID(peerState(t, candidate).Membership, oldMaster.State.HostID)
	if !ok || !member.ReplicaAckExcluded {
		t.Fatalf("verified-fenced former master was not retained with explicit replica ACK exclusion: %#v", member)
	}

	// The former master first adopts the new signed authority while remaining
	// restricted. Merely returning or receiving the replica does not clear exclusion.
	lab.powerOn(oldMaster.State.HostID)
	ReconcileClusterRestriction(context.Background(), oldMaster, 5*time.Second)
	member, ok = clusterMemberByID(peerState(t, candidate).Membership, oldMaster.State.HostID)
	if !ok || !member.ReplicaAckExcluded {
		t.Fatal("repointing the returning host alone cleared replica ACK exclusion")
	}

	pushReplicas(t, candidate)
	storedReplica, err := loadClusterReplica(oldMaster)
	if err != nil || storedReplica == nil {
		t.Fatalf("returning member did not durably receive the promoted master's replica: %v", err)
	}
	storedMember, ok := clusterMemberByID(storedReplica.Replica.Membership, oldMaster.State.HostID)
	if !ok || !storedMember.ReplicaAckExcluded {
		t.Fatal("the verified-fence ACK exclusion was not preserved in the signed replica delivered to the returning member")
	}
	if err := PublishClusterVMInventory(context.Background(), candidate); err != nil && !errors.Is(err, errClusterVMInventoryIncomplete) {
		t.Fatalf("current master's initial inventory = %v", err)
	}
	if err := PublishClusterVMInventory(context.Background(), oldMaster); err != nil {
		t.Fatalf("returning host current-generation inventory: %v", err)
	}
	member, ok = clusterMemberByID(peerState(t, candidate).Membership, oldMaster.State.HostID)
	if !ok || member.ReplicaAckExcluded {
		t.Fatalf("accepted inventory and exact current replica ACK did not restore mandatory ACK eligibility: %#v", member)
	}
	// The clear changes signed authority content. A subsequent normal push must
	// deliver and acknowledge that changed replica before further quorum work.
	pushReplicas(t, candidate)
	lab.powerOff(oldMaster.State.HostID)
	vm := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", candidate.State.HostID)
	state, err := loadClusterVMs(candidate)
	if err != nil {
		t.Fatal(err)
	}
	state.VMs[vm.ID] = clusterVMRecord{ClusterID: candidate.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, Epoch: 1, State: "stopped", Spec: vm}
	if err = saveClusterVMs(candidate, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{
		OperationID: "11111111-3333-4333-8444-555555555555", Kind: "snapshot-create", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{Name: "after-rejoin"},
	}
	if _, err = ReserveClusterVMSnapshot(context.Background(), candidate, command, 1, strings.Repeat("b", 64), time.Now().UTC(), nil); err == nil {
		t.Fatal("the returned host was still treated as ACK-excluded after current inventory adoption")
	}
}

// Without the operator's confirmation nothing is even attempted.
func TestClusterPromotionRequiresTheOperatorsConfirmation(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	lab.powerOff("master-1")
	command := promoteCommand("op-unconfirmed", "member-1")
	command.Cluster.FenceConfirmed = false
	result := ExecuteClusterPromotion(context.Background(), candidate, command)
	if result.Status == "succeeded" || result.Error != "a promotion needs the operator's confirmation that the hosts this cluster reports are powered off; power them off and confirm them" {
		t.Fatalf("an unconfirmed promotion = %#v", result)
	}
	if record, err := loadClusterTransfer(candidate); err != nil || record != nil {
		t.Fatalf("an unconfirmed promotion was recorded: %#v (%v)", record, err)
	}
	lab.requireNoWriter("after an unconfirmed promotion")
}

func requirePromoted(t *testing.T, lab *transferLab, candidate *Store, before protocol.ClusterMembership) {
	t.Helper()
	after := peerState(t, candidate).Membership
	if after.ClusterID != before.ClusterID || candidate.State.ClusterID != before.ClusterID {
		t.Fatalf("the cluster identity changed: %q then %q", before.ClusterID, after.ClusterID)
	}
	if after.MasterHostID != candidate.State.HostID || after.Generation != before.Generation+1 {
		t.Fatalf("membership after promotion = %#v", after)
	}
	if len(after.Members) != len(before.Members) {
		t.Fatalf("the promotion lost a host: %#v", after.Members)
	}
	for _, was := range before.Members {
		is, ok := clusterMemberByID(after, was.HostID)
		if !ok || is.CertificateSHA256 != was.CertificateSHA256 || is.PeerOrigin != was.PeerOrigin {
			t.Fatalf("member %s identity changed: %#v then %#v", was.HostID, was, is)
		}
	}
}

// The whole promotion, on a two-host cluster and on a three-host cluster: the cluster, its VM records,
// epochs and specs survive byte for byte, and exactly one host ends up master.
func TestClusterPromotionPreservesEveryIdentity(t *testing.T) {
	for _, members := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d-host cluster", members+1), func(t *testing.T) {
			lab := promotionLab(t, members)
			master, candidate := lab.host("master-1"), lab.host("member-1")
			writeClusterVMRecord(t, master, labOwnedVM(labVMA, "master-1"))
			writeClusterVMRecord(t, master, labOwnedVM(labVMB, "member-1"))
			writeAppliedClusterVMSpec(t, candidate, labSpec(labVMB, "member-1"))
			pushReplicas(t, master)
			before := peerState(t, master).Membership
			recorded := clusterVMRecords(t, master)
			lab.requireSingleMaster("before the promotion", "master-1")

			lab.powerOff("master-1")
			lab.requireNoWriter("while the master is fenced")
			result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-promote", "member-1"))
			if result.Status != "succeeded" {
				t.Fatalf("promotion = %#v", result)
			}
			lab.requireSingleMaster("after the promotion", "member-1")
			lab.requireAtMostOneWriter("after the promotion", labVMA)
			lab.requireAtMostOneWriter("after the promotion", labVMB)
			requirePromoted(t, lab, candidate, before)

			adopted := clusterVMRecords(t, candidate)
			if len(adopted) != len(recorded) {
				t.Fatalf("the new master adopted %d VM records, want %d", len(adopted), len(recorded))
			}
			for id, was := range recorded {
				wasJSON, _ := json.Marshal(was)
				isJSON, _ := json.Marshal(adopted[id])
				if string(wasJSON) != string(isJSON) {
					t.Fatalf("VM %s record is not byte-identical:\n%s\n%s", id, wasJSON, isJSON)
				}
			}
			if members == 2 {
				// The bystander follows the new master, from its signed notice alone.
				if got := peerState(t, lab.host("member-2")).Membership.MasterHostID; got != "member-1" {
					t.Fatalf("the bystander follows %q", got)
				}
			}
			// Health is not derived from the replica: the new master reports what it has
			// actually re-collected, which at this instant is nothing.
			if status := ClusterPromotionReport(candidate); status == nil || status.Status != "succeeded" {
				t.Fatalf("promotion report = %#v", status)
			}
		})
	}
}

// Interruption at every stage on the candidate, in the same cluster, resumes to exactly one
// master and never to two.
func TestClusterPromotionResumesFromEveryStage(t *testing.T) {
	for _, stage := range []string{"preflight", "activate", "repoint"} {
		t.Run("interrupted at "+stage, func(t *testing.T) {
			lab := promotionLab(t, 2)
			master, candidate := lab.host("master-1"), lab.host("member-1")
			writeClusterVMRecord(t, master, labOwnedVM(labVMA, "master-1"))
			pushReplicas(t, master)
			before := peerState(t, master).Membership
			lab.powerOff("master-1")

			// Crash the candidate at this stage: its durable record is rewound to the stage
			// and the process "restarts" into the tick.
			result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-"+stage, "member-1"))
			lab.requireAtMostOneWriter("after the first pass at "+stage, labVMA)
			if stage != "repoint" && result.Status == "failed" {
				t.Fatalf("promotion failed at %s: %#v", stage, result)
			}
			for pass := 0; pass < 4; pass++ {
				AdvanceClusterAuthorityTransfer(context.Background(), candidate, 5*time.Second)
				lab.requireAtMostOneWriter("resuming at "+stage, labVMA)
			}
			lab.requireSingleMaster("after resuming from "+stage, "member-1")
			requirePromoted(t, lab, candidate, before)
		})
	}
}

func TestClusterPromotionJournalRecoversAfterDurableCompletion(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	replica, err := loadClusterReplica(candidate)
	if err != nil || replica == nil {
		t.Fatalf("candidate replica = %#v, %v", replica, err)
	}
	operationID := "op-recovered-receipt"
	command := promoteCommand(operationID, candidate.State.HostID)
	// The promotion passed its preflight and is about to activate when the old master answers
	// again: the activation re-proves everything, stops, and leaves the operation in progress.
	if err = saveClusterTransfer(candidate, &clusterTransferRecord{
		OperationID: operationID, Action: "promote", Role: "candidate", TargetHostID: "member-1",
		Stage: "activate", Status: "pending", AuthorityGeneration: replica.Replica.Generation, FenceAgreed: []string{"master-1"},
	}); err != nil {
		t.Fatal(err)
	}
	result := ExecuteClusterPromotion(context.Background(), candidate, command)
	if result.Status != "needs_attention" {
		t.Fatalf("first promotion = %+v", result)
	}
	candidate.State.Journal[operationID] = JournalEntry{Command: &command, Status: "needs_attention", Error: result.Error, Acknowledged: true}
	completeJournal(candidate, nil, time.Second)
	if entry := candidate.State.Journal[operationID]; entry.Status != "needs_attention" || !entry.Acknowledged {
		t.Fatalf("unproved promotion was reconciled: %+v", entry)
	}
	lab.powerOff("master-1")
	AdvanceClusterAuthorityTransfer(context.Background(), candidate, 5*time.Second)
	if status := ClusterPromotionReport(candidate); status == nil || status.Status != "succeeded" {
		t.Fatalf("durable promotion = %+v", status)
	}
	completeJournal(candidate, nil, time.Second)
	if entry := candidate.State.Journal[operationID]; entry.Status != "succeeded" || entry.Error != "" || entry.Acknowledged {
		t.Fatalf("recovered promotion receipt = %+v", entry)
	}
	if result := ExecuteClusterPromotion(context.Background(), candidate, command); result.Status != "succeeded" {
		t.Fatalf("exact replay = %+v", result)
	}
}

// The activation re-proves the whole verdict: a member that holds a newer authority by then
// stops the promotion, whatever was confirmed at the preflight.
func TestClusterPromotionActivationReprovesSupremacy(t *testing.T) {
	lab := promotionLab(t, 2)
	master, candidate, other := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	pushReplicas(t, master)
	clusterReplicaMu.Lock()
	otherReplica, err := loadClusterReplica(other)
	if err == nil && otherReplica != nil {
		otherReplica.Replica.Generation++
		err = saveClusterReplica(other, *otherReplica)
	}
	clusterReplicaMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	lab.powerOff("master-1")
	replica, _ := loadClusterReplica(candidate)
	record := &clusterTransferRecord{OperationID: "op-activate-supremacy", Action: "promote", Role: "candidate", TargetHostID: "member-1", Stage: "activate", Status: "pending",
		AuthorityGeneration: replica.Replica.Generation, FenceAgreed: []string{"master-1"}}
	if err := saveClusterTransfer(candidate, record); err != nil {
		t.Fatal(err)
	}
	AdvanceClusterAuthorityTransfer(context.Background(), candidate, 5*time.Second)
	if got := peerState(t, candidate).Membership.MasterHostID; got != "master-1" {
		t.Fatalf("the candidate activated over a newer authority: master=%s", got)
	}
	if updated, _ := loadClusterTransfer(candidate); updated == nil || !strings.Contains(updated.LastError, "member-2") {
		t.Fatalf("activation refusal does not name the newer host: %#v", updated)
	}
}

// A restarted master whose member still follows it stays master and keeps every start path.
func TestRestartedMasterStaysUnrestrictedWhenItsMembersAgree(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	ReconcileClusterRestriction(context.Background(), master, 5*time.Second)
	if err := requireClusterStartPath(master); err != nil {
		t.Fatalf("a master its member agrees with was restricted: %v", err)
	}
	lab.requireSingleMaster("after its member agreed", "master-1")
}

// A clear restriction is a fresh Core observation, not an omitted check. Consumers retain
// omitted checks to survive partial inventory reports, so an explicit healthy sample is what
// replaces an earlier failed restriction after this host has re-established authority.
func TestClusterRestrictedCheckPublishesFreshHealthyClear(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	markClusterAuthoritySuperseded(master)
	failed := ClusterRestrictedCheck(master)
	if len(failed) != 1 || failed[0].Status != "failed" || failed[0].Freshness != "fresh" {
		t.Fatalf("restricted check = %#v", failed)
	}
	clearClusterRestriction(master)
	if status := ClusterRestrictedReport(master); status != nil {
		t.Fatalf("cleared restriction report = %#v", status)
	}
	cleared := ClusterRestrictedCheck(master)
	if len(cleared) != 1 || cleared[0].Name != clusterRestrictedCheck || cleared[0].Status != "healthy" || cleared[0].Freshness != "fresh" || cleared[0].ObservedAt.IsZero() || cleared[0].Error != "" {
		t.Fatalf("cleared restriction check = %#v", cleared)
	}
}

func TestClusterPromotionCheckPublishesFreshHealthyAfterSuccess(t *testing.T) {
	lab := promotionLab(t, 1)
	candidate := lab.host("member-1")
	record := &clusterTransferRecord{OperationID: "promotion-clear", Action: "promote", Role: "candidate", TargetHostID: candidate.State.HostID, Stage: "preflight", LastError: "promotion refused"}
	if err := saveClusterTransfer(candidate, record); err != nil {
		t.Fatal(err)
	}
	failed := ClusterPromotionCheck(candidate)
	if len(failed) != 1 || failed[0].Status != "failed" || failed[0].Freshness != "fresh" {
		t.Fatalf("failed promotion check = %#v", failed)
	}
	record.Stage, record.LastError = "done", ""
	if err := saveClusterTransfer(candidate, record); err != nil {
		t.Fatal(err)
	}
	cleared := ClusterPromotionCheck(candidate)
	if len(cleared) != 1 || cleared[0].Name != clusterPromotionCheck || cleared[0].Status != "healthy" || cleared[0].Freshness != "fresh" || cleared[0].ObservedAt.IsZero() || cleared[0].Error != "" {
		t.Fatalf("successful promotion check = %#v", cleared)
	}
}

func TestClusterPromotionCheckPublishesFreshHealthyWhenCandidateRoleEnds(t *testing.T) {
	lab := promotionLab(t, 1)
	host := lab.host("member-1")
	if err := saveClusterTransfer(host, &clusterTransferRecord{OperationID: "promotion-old", Action: "promote", Role: "candidate", TargetHostID: host.State.HostID, Stage: "activate"}); err != nil {
		t.Fatal(err)
	}
	if check := ClusterPromotionCheck(host); len(check) != 1 || check[0].Status != "unknown" {
		t.Fatalf("candidate promotion check = %#v", check)
	}
	if err := saveClusterTransfer(host, &clusterTransferRecord{OperationID: "historical-eject", Action: "eject", Role: "source", TargetHostID: "other", Stage: "done"}); err != nil {
		t.Fatal(err)
	}
	cleared := ClusterPromotionCheck(host)
	if len(cleared) != 1 || cleared[0].Name != clusterPromotionCheck || cleared[0].Status != "healthy" || cleared[0].Freshness != "fresh" || cleared[0].ObservedAt.IsZero() || cleared[0].Error != "" {
		t.Fatalf("historical non-candidate promotion check = %#v", cleared)
	}
}

func TestClusterPromotionCheckPublishesFreshHealthyWhenNoPromotionRecordExists(t *testing.T) {
	lab := promotionLab(t, 1)
	host := lab.host("member-1")
	cleared := ClusterPromotionCheck(host)
	if len(cleared) != 1 || cleared[0].Name != clusterPromotionCheck || cleared[0].Status != "healthy" || cleared[0].Freshness != "fresh" || cleared[0].ObservedAt.IsZero() || cleared[0].Error != "" {
		t.Fatalf("absent promotion check = %#v", cleared)
	}
}

// An unreachable member is not evidence of anything: a restarted master that cannot reach it
// stays master, with no restriction and nothing for the operator to confirm.
func TestRestartedMasterStaysUnrestrictedWhileAMemberIsUnreachable(t *testing.T) {
	lab := promotionLab(t, 2)
	master := lab.host("master-1")
	lab.powerOff("member-2")
	for pass := 0; pass < 3; pass++ {
		ReconcileClusterRestriction(context.Background(), master, 2*time.Second)
	}
	if err := requireClusterStartPath(master); err != nil {
		t.Fatalf("a restarted master was restricted by an unreachable member: %v", err)
	}
	if checks := ClusterRestrictedCheck(master); len(checks) != 1 || checks[0].Status != "healthy" {
		t.Fatalf("restricted check = %#v", checks)
	}
	lab.requireSingleMaster("with a member unreachable", "master-1")
}

func TestReturningOldMasterRejoinsSafely(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, "master-1"))
	pushReplicas(t, master)
	lab.powerOff("master-1")
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-rejoin", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}

	// The old master comes back, reaches the promoted member and converges to member on the
	// new master's signed notice, still restricted.
	lab.powerOn("master-1")
	ReconcileClusterRestriction(context.Background(), master, 5*time.Second)
	if got := peerState(t, master).Membership.MasterHostID; got != "member-1" {
		t.Fatalf("the returning master follows %q", got)
	}
	if status := ClusterRestrictedReport(master); status == nil || status.Kind != clusterRestrictedSuperseded {
		t.Fatalf("restricted report = %#v", status)
	}
	if requireClusterStartPath(master) == nil {
		t.Fatal("the returning master cleared its restriction merely by re-pointing")
	}
	lab.requireSingleMaster("after the old master rejoined as a member", "member-1")
	lab.requireAtMostOneWriter("after the old master rejoined as a member", labVMA)
	if _, err := advanceClusterAuthorityGeneration(master, "some-digest"); err == nil {
		t.Fatal("a restricted host numbered its own cluster authority")
	}
	// Stopping a guest is never blocked: a restricted host must be able to put one down.
	// (The admission path itself needs a live libvirt observation, which this in-process
	// lab has none of, so the guard is asserted where it is decided.)
	if err := requireClusterVMAuthorityWritable(master, "stop", false); err != nil {
		t.Fatalf("a restricted host refused to stop a guest: %v", err)
	}
	if err := requireClusterVMAuthorityWritable(master, "start", false); err == nil {
		t.Fatal("a restricted host would still record a start")
	}

	pushReplicas(t, candidate)
	for pass := 0; pass < 3; pass++ {
		ReconcileClusterRestriction(context.Background(), master, 5*time.Second)
	}
	if err := requireClusterStartPath(master); err != nil {
		t.Fatalf("a reconciled host is still restricted: %v", err)
	}
	lab.requireSingleMaster("after reconciliation", "member-1")
}

// A guest the current master records elsewhere is never started here: the local definition
// stays, the host stays restricted, and the conflict is named.
func TestReturningOldMasterStaysRestrictedOnAnOwnershipConflict(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	// The VM is defined on the old master but the authority records it on the candidate:
	// this is the "recovered elsewhere" case.
	writeAppliedClusterVMSpec(t, master, labSpec(labVMA, "master-1"))
	writeAppliedClusterStorage(t, master, labSharedStorage(t))
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, "member-1"))
	writeAppliedClusterVMSpec(t, candidate, labSpec(labVMA, "member-1"))
	pushReplicas(t, master)
	lab.powerOff("master-1")
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-conflict", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	lab.powerOn("master-1")
	for pass := 0; pass < 4; pass++ {
		// The new master can only replicate to this host once it follows it; the
		// restriction cannot clear before that either.
		ReconcileClusterRestriction(context.Background(), master, 5*time.Second)
		_ = PushClusterAuthorityReplicas(context.Background(), candidate, 5*time.Second)
	}
	if requireClusterStartPath(master) == nil {
		t.Fatal("a host with a VM recovered elsewhere cleared its restriction")
	}
	status := ClusterRestrictedReport(master)
	if status == nil || len(status.Conflicts) != 1 || status.Conflicts[0] != labVMA {
		t.Fatalf("restricted report = %#v", status)
	}
	// The local definition is fenced off, not deleted.
	if _, err := os.Stat(filepath.Join(master.dir, vmhost.JournalDir, "vm-"+labVMA+".json")); err != nil {
		t.Fatalf("the local VM record was removed: %v", err)
	}
	lab.requireSingleMaster("with an unresolved ownership conflict", "member-1")
	lab.requireAtMostOneWriter("with an unresolved ownership conflict", labVMA)
}

func labSharedStorage(t *testing.T) protocol.StorageRegistration {
	t.Helper()
	return protocol.StorageRegistration{
		ID: "repo-1", ClusterID: "cluster-1", HostID: "master-1", Name: "shared", Path: t.TempDir(),
		Kind: protocol.StorageKindNFS, Generation: 1,
		Source:   protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports"}},
		Identity: protocol.StorageIdentity{NFS: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/exports", FilesystemID: "nfs-fs-1"}},
	}
}

// Every start path on a restricted host refuses, in Core's own words, before any storage or
// inventory work: the admission a Controller-driven start takes, the boot autostart pass and
// the durable record that would issue the permit.
func TestRestrictedHostRefusesEveryStartPath(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	writeAppliedClusterStorage(t, master, labSharedStorage(t))
	writeAppliedClusterVMSpec(t, master, labSpec(labVMA, "master-1"))
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, "master-1"))
	start := protocol.Command{OperationID: "op-start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: labVMA, ClusterID: "cluster-1", HostID: "master-1", Action: "start"}}
	markClusterAuthoritySuperseded(master)
	_, err := AdmitClusterVMExecution(context.Background(), master, start)
	if err == nil || !strings.Contains(err.Error(), "another host became the cluster master") {
		t.Fatalf("restricted start admission = %v", err)
	}
	if err = requireClusterVMAuthorityWritable(master, "start", false); err == nil {
		t.Fatal("a restricted host would still record a start")
	}
	if err = requireClusterVMAuthorityWritable(master, "define", true); err == nil {
		t.Fatal("a restricted host would still record a new definition")
	}
	if err = requireClusterVMAuthorityWritable(master, "update-reserve", false); err == nil {
		t.Fatal("a restricted host would still reserve a definition transition")
	}
	if err = requireClusterVMAuthorityWritable(master, "stop", false); err != nil {
		t.Fatalf("a restricted host refused to record a stop: %v", err)
	}
	// The boot autostart pass starts nothing and leaves no permit behind.
	ReconcileClusterVMAutostart(context.Background(), master)
	if _, statErr := os.Stat(filepath.Join(master.dir, "cluster/vm-permits", labVMA+".json")); statErr == nil {
		t.Fatal("a restricted host wrote a start permit during autostart")
	}
}

// A restricted master cannot eject a dead member, because an eject is an authority write.
func TestRestrictedMasterCannotEjectADeadMember(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	pushReplicas(t, master)
	lab.powerOff("member-1")
	markClusterAuthoritySuperseded(master)
	result := ExecuteClusterTransfer(context.Background(), master, transferCommand("op-eject", "eject", "member-1", "master-1"))
	if result.Status == "succeeded" {
		t.Fatal("a restricted master performed an authority write")
	}
	if !strings.Contains(result.Error, "another host became the cluster master") {
		t.Fatalf("eject refusal = %q", result.Error)
	}
	lab.requireNoWriter("a restricted master with a dead member")
}

// Three hosts: the member that was promoted re-pointed the bystander before it died. The
// returning master learns it was superseded from the bystander, not from the dead host.
func TestRestartedMasterLearnsItWasSupersededFromABystander(t *testing.T) {
	lab := promotionLab(t, 2)
	master, candidate, bystander := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	pushReplicas(t, master)
	lab.powerOff("master-1")
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-3host", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	if got := peerState(t, bystander).Membership.MasterHostID; got != "member-1" {
		t.Fatalf("the bystander follows %q", got)
	}
	// The promoted master dies; the old one comes back and can only reach the bystander.
	lab.powerOn("master-1")
	lab.powerOff("member-1")
	ReconcileClusterRestriction(context.Background(), master, 5*time.Second)
	status := ClusterRestrictedReport(master)
	if status == nil || !strings.Contains(status.Reason, "another host became the cluster master") {
		t.Fatalf("restricted report = %#v", status)
	}
	if requireClusterStartPath(master) == nil {
		t.Fatal("a superseded master started guests")
	}
	lab.requireNoWriter("a superseded master and an unreachable new master")
}

// A restricted host is refused, not silenced: it keeps reporting, it keeps publishing its
// own VM inventory, and its reason and conflicts reach both the Controller inventory and the
// host-local cluster view through the same report.
func TestRestrictedHostKeepsReportingAndStopping(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	markClusterAuthoritySuperseded(master)
	status := ClusterRestrictedReport(master)
	if status == nil || !strings.Contains(status.Reason, "another host became the cluster master") || status.Since.IsZero() {
		t.Fatalf("restricted report = %#v", status)
	}
	if checks := ClusterRestrictedCheck(master); len(checks) != 1 || checks[0].Status != "failed" || checks[0].Error != status.Reason {
		t.Fatalf("restricted check = %#v", checks)
	}
	// Reporting its own inventory is how the cluster reconciles it, so the restriction never
	// blocks it. (A cluster whose other member has not published yet answers "incomplete",
	// which is the ordinary seeding rule and not a refusal.)
	// A restricted host still records the snapshot; what it defers is the owner-record
	// projection, which is an authority write it must not perform.
	if err := PublishClusterVMInventory(context.Background(), master); err != nil && !errors.Is(err, errClusterVMOwnersDeferred) && !errors.Is(err, errClusterVMInventoryIncomplete) {
		t.Fatalf("a restricted host was blocked from publishing its own VM inventory: %v", err)
	}
	// Stops are decided by the same durable record that refuses starts, and are allowed.
	for _, action := range []string{"stop", "stopped", "running"} {
		if err := requireClusterVMAuthorityWritable(master, action, false); err != nil {
			t.Fatalf("a restricted host refused %q: %v", action, err)
		}
	}
	// Conflicts ride the same report.
	recordClusterRestrictionConflicts(master, []string{labVMA})
	if status = ClusterRestrictedReport(master); status == nil || len(status.Conflicts) != 1 || status.Conflicts[0] != labVMA {
		t.Fatalf("restricted report with a conflict = %#v", status)
	}
}

// The structural fields a caller offers the promotion on, so nothing has to read Core's
// sentences: ready_to_fence is true exactly when confirming the listed hosts powered off
// would let the promotion proceed.
func TestPromotionVerdictReportsReadinessStructurally(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)

	// A reachable, healthy old master is not a power-off question at all.
	verdict := promotionVerdict(t, candidate)
	if verdict.ReadyToFence || verdict.CanPromote {
		t.Fatalf("a healthy cluster offered a promotion: %#v", verdict)
	}
	if check := verdictCheck(t, verdict, "old-master-exclusion"); check.Status != "blocked" || !strings.Contains(check.Reason, "planned master change") {
		t.Fatalf("old-master-exclusion = %#v", check)
	}

	// The master is gone: every other check passes, and the exclusion is open only because
	// nobody has confirmed it powered off yet.
	lab.powerOff("master-1")
	verdict = promotionVerdict(t, candidate)
	if !verdict.ReadyToFence || !slices.Equal(verdict.FenceHostIDs, []string{"master-1"}) {
		t.Fatalf("a promotion that would proceed on confirmation was not offered: %#v", verdict)
	}
	if verdict.CanPromote {
		t.Fatal("can_promote was true before anything was confirmed")
	}
	check := verdictCheck(t, verdict, "old-master-exclusion")
	if check.Status != "unknown" || check.Reason != "Core cannot see whether cluster host master-1 is powered off; power it off, then confirm it to promote this host" {
		t.Fatalf("old-master-exclusion = %#v", check)
	}
}

// The restriction's kind is on the wire wherever the restriction is, so no caller matches on
// the sentence.
func TestRestrictionReportsItsKind(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	markClusterAuthoritySuperseded(master)
	if status := ClusterRestrictedReport(master); status == nil || status.Kind != "superseded" {
		t.Fatalf("restricted report after supersession = %#v", status)
	}
	// The authority probe carries the same record, so a peer reads the kind too.
	probe, err := probeClusterAuthority(context.Background(), lab.host("member-1"), lab.origin["master-1"], "master-1", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if probe.Restricted == nil || probe.Restricted.Kind != "superseded" {
		t.Fatalf("probe restriction = %#v", probe.Restricted)
	}
}

func TestClusterPromotionReplaysEveryActivationBoundary(t *testing.T) {
	for _, boundary := range []string{"powered-off", "adoption", "adoption-after-rename", "activation", "activation-after-rename"} {
		t.Run(boundary, func(t *testing.T) {
			lab := promotionLab(t, 1)
			master, candidate := lab.host("master-1"), lab.host("member-1")
			writeClusterVMRecord(t, master, labOwnedVM(labVMA, master.State.HostID))
			pushReplicas(t, master)
			lab.powerOff(master.State.HostID)
			oldOff, oldAdopt, oldConfirm := saveClusterHostsPoweredOff, saveClusterAuthorityAdoption, saveClusterPromotionConfirmation
			t.Cleanup(func() {
				saveClusterHostsPoweredOff, saveClusterAuthorityAdoption, saveClusterPromotionConfirmation = oldOff, oldAdopt, oldConfirm
			})
			injected := errors.New("injected promotion durability failure")
			switch boundary {
			case "powered-off":
				saveClusterHostsPoweredOff = func(*Store, clusterVMState) error { return injected }
			case "adoption", "adoption-after-rename":
				saveClusterAuthorityAdoption = func(s *Store, state clusterPeerState) error {
					if boundary == "adoption-after-rename" {
						if err := oldAdopt(s, state); err != nil {
							return err
						}
					}
					return injected
				}
			case "activation", "activation-after-rename":
				saveClusterPromotionConfirmation = func(s *Store, state clusterPeerState) error {
					if boundary == "activation-after-rename" {
						if err := oldConfirm(s, state); err != nil {
							return err
						}
					}
					return injected
				}
			}
			cmd := promoteCommand("durable-promotion", candidate.State.HostID)
			if result := ExecuteClusterPromotion(context.Background(), candidate, cmd); result.Status == "succeeded" {
				t.Fatalf("interrupted promotion reported success: %+v", result)
			}
			state := peerState(t, candidate)
			if state.Transfer == nil || state.Transfer.Stage != "activate" {
				t.Fatalf("interrupted adoption advanced beyond activation: %+v", state.Transfer)
			}
			if state.Membership.MasterHostID == candidate.State.HostID {
				if !clusterHostPoweredOff(candidate, master.State.HostID) || requireClusterAuthorityWritable(candidate) == nil {
					t.Fatal("an adopted but unfinished promotion was not durably fenced and frozen")
				}
			}
			saveClusterHostsPoweredOff, saveClusterAuthorityAdoption, saveClusterPromotionConfirmation = oldOff, oldAdopt, oldConfirm
			AdvanceClusterAuthorityTransfer(context.Background(), candidate, time.Second)
			if state := peerState(t, candidate); state.Transfer == nil || state.Transfer.Stage != "done" || state.Membership.MasterHostID != candidate.State.HostID {
				t.Fatalf("promotion replay did not converge: %+v", state.Transfer)
			}
			if !clusterHostPoweredOff(candidate, master.State.HostID) || requireClusterAuthorityWritable(candidate) != nil {
				t.Fatal("completed promotion lacks its exclusion or remains frozen")
			}
			lab.requireSingleMaster("after activation replay", candidate.State.HostID)
			if owner := clusterVMRecords(t, candidate)[labVMA]; owner.HostID != master.State.HostID || owner.Epoch != 7 {
				t.Fatalf("activation replay changed durable ownership: %+v", owner)
			}
		})
	}
}

func TestClusterPromotionRejectsAuthenticatedReturnAfterSilentProbe(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	lab.powerOff(master.State.HostID)
	lab.powerOffDial.Store(func(host string) {
		if host != master.State.HostID {
			return
		}
		if _, err := probeClusterAuthority(context.Background(), master, lab.origin[candidate.State.HostID], candidate.State.HostID, time.Second); err != nil {
			t.Errorf("returning master's request = %v", err)
		}
	})
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("racing-promotion", candidate.State.HostID))
	if result.Status == "succeeded" || peerState(t, candidate).Membership.MasterHostID == candidate.State.HostID || clusterHostPoweredOff(candidate, master.State.HostID) {
		t.Fatalf("an authenticated return raced into a powered-off promotion: %+v", result)
	}
}

func TestClusterPromotionRepairsAnAdoptedAuthorityBeforeRepoint(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	lab.powerOff(master.State.HostID)
	cmd := promoteCommand("repair-adopted-promotion", candidate.State.HostID)
	if result := ExecuteClusterPromotion(context.Background(), candidate, cmd); result.Status != "succeeded" {
		t.Fatalf("promotion = %+v", result)
	}
	// Recreate an interrupted activation with the new membership already landed
	// but no durable exclusion. Replay must repair it without adopting N+2.
	record, err := loadClusterTransfer(candidate)
	if err != nil || record == nil {
		t.Fatalf("transfer = %+v, %v", record, err)
	}
	record.Stage, record.Frozen, record.Repointed = "activate", true, nil
	if err := saveClusterTransfer(candidate, record); err != nil {
		t.Fatal(err)
	}
	vms, err := loadClusterVMs(candidate)
	if err != nil {
		t.Fatal(err)
	}
	delete(vms.PoweredOff, master.State.HostID)
	if err := saveClusterVMs(candidate, vms); err != nil {
		t.Fatal(err)
	}
	generation := peerState(t, candidate).AuthorityGeneration
	if requireClusterAuthorityWritable(candidate) == nil {
		t.Fatal("the incomplete adopted authority was writable")
	}
	AdvanceClusterAuthorityTransfer(context.Background(), candidate, time.Second)
	state := peerState(t, candidate)
	if state.Transfer == nil || state.Transfer.Stage != "done" || state.AuthorityGeneration != generation || !clusterHostPoweredOff(candidate, master.State.HostID) {
		t.Fatalf("adopted promotion was not repaired in place: %+v", state.Transfer)
	}
}

// silenceMembers backdates the master's durable record of when hosts' pushes began going
// unanswered to before the grace period.
func silenceMembers(t *testing.T, master *Store, hosts ...string) {
	t.Helper()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	state.SilentSince = map[string]clusterMemberSilence{}
	delete(clusterReplicaAnswering, master.dir)
	for _, host := range hosts {
		state.SilentSince[host] = clusterMemberSilence{Since: time.Now().Add(-2 * clusterReplicaUnreachableGrace), Last: time.Now()}
	}
	if err = saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
}

// markMembersBehind records hosts behind on the master, as a push does once they are silent past the grace.
func markMembersBehind(t *testing.T, master *Store, hosts ...string) {
	t.Helper()
	if err := recordClusterMembersBehind(master, hosts); err != nil {
		t.Fatal(err)
	}
}

func TestMemberSilentPastTheGraceIsRecordedBehindAndStopsBlockingSnapshots(t *testing.T) {
	lab := promotionLab(t, 2)
	master := lab.host("master-1")
	pushReplicas(t, master)
	lab.powerOff("member-2")
	if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Minute); err == nil {
		t.Fatal("a push succeeded while a member was silent within the grace period")
	}
	// The silence is the master's durable record: a restart does not start the grace again.
	ClearClusterReplicaStateForTest(master)
	if _, recorded := peerState(t, master).SilentSince["member-2"]; !recorded || memberRow(t, master, "member-2").ReplicaAckExcluded {
		t.Fatalf("silence was not recorded durably, or the member was marked behind within the grace: %+v", peerState(t, master).SilentSince)
	}
	silenceMembers(t, master, "member-2")
	vm := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", master.State.HostID)
	state := clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID: {ClusterID: master.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, Epoch: 1, State: "stopped", Spec: vm},
	}}
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{
		OperationID: "11111111-2222-4333-8444-555555555555", Kind: "snapshot-create", VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{Name: "before-change"},
	}
	if _, err := ReserveClusterVMSnapshot(context.Background(), master, command, 1, strings.Repeat("a", 64), time.Now().UTC(), nil); err != nil {
		t.Fatalf("a member silent past the grace period still blocked snapshot reservation: %v", err)
	}
	held, err := loadClusterReplica(lab.host("member-1"))
	if err != nil || held == nil {
		t.Fatalf("member-1 holds no replica: %v", err)
	}
	if behind, ok := clusterMemberByID(held.Replica.Membership, "member-2"); !memberRow(t, master, "member-2").ReplicaAckExcluded || !ok || !behind.ReplicaAckExcluded {
		t.Fatal("the silent member was not recorded behind in the authority every reachable member holds")
	}
}

// A member recorded behind is waited for only by a move it takes part in.
func TestMemberRecordedBehindBlocksOnlyAMoveItTakesPartIn(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	pushReplicas(t, master)
	markMembersBehind(t, master, "member-1")
	membership := peerState(t, master).Membership
	const unseenDigest = "digest-the-member-never-acknowledged"
	if !clusterReplicaAckedByRequiredMembers(master, membership, nil, 1, unseenDigest) {
		t.Fatal("an acknowledgement still waited for a bystander recorded behind")
	}
	if clusterReplicaAckedByRequiredMembers(master, membership, nil, 1, unseenDigest, "master-1", "member-1") {
		t.Fatal("a move skipped its own host recorded behind")
	}
}

func TestMemberThatAnsweredTheStatusReadStaysRequiredWhenItsPostFails(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	member := lab.host("member-1")
	lab.intercept.Store(func(_ string, r *http.Request) {
		if r.Method == http.MethodPost {
			panic(http.ErrAbortHandler)
		}
	})
	silenceMembers(t, master, member.State.HostID)
	if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Minute); err == nil {
		t.Fatal("a push whose POST was cut off succeeded")
	}
	row := memberRow(t, master, member.State.HostID)
	if _, silent := peerState(t, master).SilentSince[member.State.HostID]; silent || !clusterAuthorityReplicaAckRequired(row, nil, true) {
		t.Fatal("a member that answered the status read was exempted because its POST failed")
	}
}

func TestMemberNoLongerPushedToLosesItsUnansweredStreak(t *testing.T) {
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	silenceMembers(t, master, member.State.HostID)
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		state.Membership.Members[1].Status = "ejected"
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	_ = PushClusterAuthorityReplicas(context.Background(), master, 2*time.Minute)
	if _, kept := peerState(t, master).SilentSince[member.State.HostID]; kept {
		t.Fatal("a skipped member kept its old unanswered streak")
	}
}

// A member recorded behind takes the current authority from the next push when it answers again,
// and is required again once it has reported its VMs at the current membership generation. Until
// then it does not hold the master's VM inventory incomplete.
func TestMemberRecordedBehindCatchesUpWhenItReturns(t *testing.T) {
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	lab.powerOff(member.State.HostID)
	silenceMembers(t, master, member.State.HostID)
	pushReplicas(t, master)
	if !memberRow(t, master, member.State.HostID).ReplicaAckExcluded {
		t.Fatal("a member silent past the grace period was not recorded behind")
	}
	if err := PublishClusterVMInventory(context.Background(), master); err != nil {
		t.Fatalf("a member recorded behind held the VM inventory incomplete: %v", err)
	}

	lab.powerOn(member.State.HostID)
	pushReplicas(t, master)
	_, digest, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := loadClusterReplica(member); err != nil || held == nil || held.Digest != digest {
		t.Fatalf("the returning member did not take the current authority: %v", err)
	}
	if _, silent := peerState(t, master).SilentSince[member.State.HostID]; silent || !memberRow(t, master, member.State.HostID).ReplicaAckExcluded {
		t.Fatal("answering a push alone must end the silence but not the behind record")
	}
	if err := PublishClusterVMInventory(context.Background(), member); err != nil {
		t.Fatalf("returning member inventory: %v", err)
	}
	if memberRow(t, master, member.State.HostID).ReplicaAckExcluded {
		t.Fatal("a member that holds the current authority and reported its VMs stayed behind")
	}
}

// Storage-lease activation waits for a member recorded behind as well: it never joins the lockspace,
// so its free slot would read as "not running". NFS starts stay refused, and the master starts
// none of the behind member's VMs.
func TestStorageLeaseStaysUnpreparedWhileAMemberIsBehind(t *testing.T) {
	lab := promotionLab(t, 2)
	master := lab.host("master-1")
	pushReplicas(t, master)
	lease := labStorageLease(master.State.ClusterID, "repo-1")
	lease.PreparedGeneration = 0
	setLabStorageLease(t, master, lease)
	markMembersBehind(t, master, "member-2")
	_, digest, err := buildClusterAuthorityReplica(master)
	if err != nil {
		t.Fatal(err)
	}
	generation, err := advanceClusterAuthorityGeneration(master, digest)
	if err != nil {
		t.Fatal(err)
	}
	recordClusterReplicaPostAck(master, "member-1", protocol.ClusterReplicaStatus{Verified: true, Generation: generation, Digest: digest})
	if err := markClusterStorageLeasePrepared(master, generation, digest); err == nil || peerState(t, master).Membership.StorageLease.PreparedGeneration != 0 {
		t.Fatalf("the lease was activated without the acknowledgement of a member recorded behind: %v", err)
	}
	storage := labSharedStorage(t)
	nfsVM := *clusterVMTestSpec("33333333-3333-4333-8333-333333333333", master.State.HostID)
	if _, err := clusterVMStorageLeaseContext(context.Background(), master, nfsVM, []protocol.StorageRegistration{storage}, false); err == nil ||
		err.Error() != "VM storage leases are being prepared on this cluster; every host must be online to finish" {
		t.Fatalf("an NFS start was not refused while the lease is unprepared: %v", err)
	}

	vm := *clusterVMTestSpec("33333333-3333-4333-8333-333333333334", "member-2")
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID: {ClusterID: master.State.ClusterID, VMID: vm.ID, HostID: vm.HostID, Epoch: 1, State: "stopped", Spec: vm},
	}}); err != nil {
		t.Fatal(err)
	}
	var permit string
	var epoch uint64
	err = clusterVMRequestPeerBound(context.Background(), lab.host("member-2"), vm.ID, "start", "behind-start", 0, &permit, false, nil, &epoch)
	if err == nil || !strings.Contains(err.Error(), "behind the cluster's authority") {
		t.Fatalf("the master admitted a start from a member recorded behind: %v", err)
	}
}

// NFS access can be healthy before the disk lease is ready. Name the repository
// and the pending lease when refusing VM placement.
func TestVMOnStorageNotYetInTheLeaseIsRefusedPlainly(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	setLabStorageLease(t, master, labStorageLease(master.State.ClusterID, "repo-1"))
	fresh := labSharedStorage(t)
	fresh.ID, fresh.Name = "repo-2", "new-nfs"
	vm := *clusterVMTestSpec("33333333-3333-4333-8333-333333333335", master.State.HostID)
	vm.Disks[0].StorageID = fresh.ID
	_, err := clusterVMStorageLeaseContext(context.Background(), master, vm, []protocol.StorageRegistration{labSharedStorage(t), fresh}, false)
	if err == nil || err.Error() != "Storage new-nfs takes VMs once every host can use it; try again shortly, or check its access on each host" {
		t.Fatalf("a VM on storage outside the prepared lease = %v", err)
	}
}

// Only retries risk a late request reaching the master. A first refusal can settle
// without waiting for every host to record it during lease preparation.
func TestCreateOnStorageNotYetInTheLeaseFailsAtOnce(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	setLabStorageLease(t, master, labStorageLease(master.State.ClusterID, "repo-1"))
	writeAppliedClusterStorage(t, master, labSharedStorage(t))
	fresh := labSharedStorage(t)
	fresh.ID, fresh.Name = "repo-2", "new-nfs"
	writeAppliedClusterStorage(t, master, fresh)
	// The member cannot record anything: a refusal that waited for it would not settle.
	lab.powerOff("member-1")
	vm := clusterVMTestSpec("33333333-3333-4333-8333-333333333337", master.State.HostID)
	vm.Disks[0].StorageID = fresh.ID
	requireFirstAttemptRefused(t, master, master, protocol.Command{OperationID: "create-on-new-nfs", Kind: "vm-create", VM: vm, NormalizeNICs: true},
		"Storage new-nfs takes VMs once every host can use it; try again shortly, or check its access on each host")
}

// In the lab the creates landed on members, which read the lease from their replica.
func TestMemberCreateOrChangeOnStorageNotYetInTheLeaseFailsAtOnce(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	pushReplicas(t, l.master)
	fresh := labSharedStorage(t)
	fresh.ID, fresh.Name, fresh.HostID = "repo-2", "new-nfs", "member-1"
	writeAppliedClusterStorage(t, l.member, fresh)
	l.powerOff("master-1")
	const refusal = "Storage new-nfs takes VMs once every host can use it; try again shortly, or check its access on each host"
	vm := clusterVMTestSpec("33333333-3333-4333-8333-333333333338", "member-1")
	vm.Disks[0].StorageID = fresh.ID
	requireFirstAttemptRefused(t, l.member, l.master, protocol.Command{OperationID: "member-create-on-new-nfs", Kind: "vm-create", VM: vm, NormalizeNICs: true}, refusal)

	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	autostartVirsh(t, labVMA)
	current := labSpec(labVMA, "member-1")
	current.Revision = 1
	writeAppliedClusterVMSpec(t, l.member, current)
	next := current
	next.Revision = 2
	next.Disks = append(slices.Clone(current.Disks), protocol.VMDisk{StorageID: fresh.ID, Name: "data", SizeGiB: 1, Bus: "virtio"})
	requireFirstAttemptRefused(t, l.member, l.master, protocol.Command{OperationID: "member-change-on-new-nfs", Kind: "vm-update", VM: &next, NormalizeNICs: true}, refusal)
}

// requireFirstAttemptRefused runs command for the first time on host and requires it to fail with
// refusal and settle there: nothing left to re-drive and nothing recorded on master.
func requireFirstAttemptRefused(t *testing.T, host, master *Store, command protocol.Command, refusal string) {
	t.Helper()
	engine := vmhost.NewManaged(filepath.Join(host.dir, vmhost.JournalDir))
	result, err := runManagedCommand(context.Background(), engine, host, command)
	if err != nil || result.Status != "failed" || result.Error != refusal {
		t.Fatalf("%s refused on its first attempt = %+v, %v", command.Kind, result, err)
	}
	if engine.VMNormalizationPending(command.OperationID) {
		t.Fatalf("the refused %s is left to re-drive", command.Kind)
	}
	if state, err := loadClusterVMs(master); err != nil || len(state.NICRefusals) != 0 {
		t.Fatalf("the refused %s was recorded on the master: %+v, %v", command.Kind, state.NICRefusals, err)
	}
	if again, err := runManagedCommand(context.Background(), engine, host, command); err != nil || again.Status != "failed" || again.Error != refusal {
		t.Fatalf("the %s sent again = %+v, %v", command.Kind, again, err)
	}
}

// A run of unanswered pushes with a gap of more than the grace and no failure seen in it (the
// master was off, for example after a site power loss) or a clock step restarts the grace rather
// than recording the member behind at once.
func TestSilenceAfterAGapOrAClockStepRestartsTheGrace(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	pushReplicas(t, master)
	lab.powerOff("member-1")
	setSilence := func(silence clusterMemberSilence) {
		t.Helper()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		state, err := loadClusterPeer(master)
		if err == nil {
			state.SilentSince = map[string]clusterMemberSilence{"member-1": silence}
			delete(clusterReplicaAnswering, master.dir)
			err = saveClusterPeer(master, state)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-10 * clusterReplicaUnreachableGrace)
	for _, silence := range []clusterMemberSilence{{Since: old, Last: old}, {Since: time.Now().Add(time.Hour), Last: time.Now().Add(time.Hour)}} {
		setSilence(silence)
		if err := PushClusterAuthorityReplicas(context.Background(), master, 2*time.Minute); err == nil {
			t.Fatalf("a push succeeded without the silent member after %+v", silence)
		}
		if since, _ := clusterMemberSilentSince(master, "member-1"); memberRow(t, master, "member-1").ReplicaAckExcluded || time.Since(since) > time.Minute {
			t.Fatalf("the grace did not restart after %+v", silence)
		}
	}
	// An unbroken run, failures seen all along, still records the member behind after the grace.
	setSilence(clusterMemberSilence{Since: old, Last: time.Now().Add(-30 * time.Second)})
	pushReplicas(t, master)
	if !memberRow(t, master, "member-1").ReplicaAckExcluded {
		t.Fatal("an unbroken silence past the grace did not record the member behind")
	}
}

// A member recorded behind cannot answer the native MAC check; the guests it last reported keep
// their addresses on shared networks.
func TestMACCheckCountsTheLastReportOfAMemberRecordedBehind(t *testing.T) {
	lab := promotionLab(t, 2)
	master := lab.host("master-1")
	pushReplicas(t, master)
	setAgentSeam(t, &checkNativeMACClaims, func(context.Context, string, []string) error { return nil })
	writeAppliedClusterNetwork(t, master, protocol.NetworkRegistration{ID: "vlan-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Kind: "vlan", Source: "nex1v10", Uplink: "nex1", VLAN: 10, Generation: 1})
	lab.powerOff("member-2")
	markMembersBehind(t, master, "member-2")
	held := *clusterVMTestSpec("44444444-4444-4444-8444-444444444444", "member-2")
	held.NICs = []protocol.VMNIC{{NetworkID: "vlan-1", MAC: "52:54:00:aa:bb:cc"}}
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		"member-2": {HostID: "member-2", Generation: 1, VMs: []protocol.VMCreateSpec{held}},
	}}); err != nil {
		t.Fatal(err)
	}
	membership := peerState(t, master).Membership
	vm := *clusterVMTestSpec("55555555-5555-4555-8555-555555555555", master.State.HostID)
	vm.NICs = []protocol.VMNIC{{NetworkID: "vlan-1", MAC: "52:54:00:AA:BB:CC"}}
	if err := observeClusterMACClaims(context.Background(), master, membership, "mac-op", vm, nil, nil); err == nil || !strings.Contains(err.Error(), "is already used by VM") {
		t.Fatalf("a MAC the behind member last reported was claimed again: %v", err)
	}
	vm.NICs[0].MAC = "52:54:00:aa:bb:cd"
	if err := observeClusterMACClaims(context.Background(), master, membership, "mac-op", vm, nil, nil); err != nil {
		t.Fatalf("a member recorded behind blocked a free MAC: %v", err)
	}
}

// A shared LVM repository's volumes are active on a host only while it holds its lvmlockd host
// lease. Besides the authority lockspace, promotion reads the lease of every shared LVM repository in
// the replica, and only a lease sanlock reports dead or free proves the host stopped.
func TestClusterPromotionExclusionReadsSharedLVMHostLeases(t *testing.T) {
	type labState struct {
		lab               *transferLab
		master, candidate *Store
		lockspace         string
		masterSanlockID   uint64
		state             *string
		err               *error
		read              *[]string
	}
	setup := func(t *testing.T) labState {
		lab := promotionLab(t, 1)
		master, candidate := lab.host("master-1"), lab.host("member-1")
		repo := sharedClusterStorage()
		writeAppliedClusterStorage(t, master, repo)
		pushReplicas(t, master)
		setAgentSeam(t, &importClusterAuthoritySharedLVM, func(_ context.Context, host *Store, _ string, desired protocol.StorageRegistration) error {
			writeAppliedClusterStorage(t, host, desired)
			return nil
		})
		state, read, err := "HOST_LIVE", []string{}, error(nil)
		stubClusterSanlockHostState(t, func(lockspace string, hostID uint64) (string, error) {
			read = append(read, fmt.Sprintf("%s/%d", lockspace, hostID))
			return state, err
		})
		lab.powerOff("master-1")
		return labState{lab: lab, master: master, candidate: candidate, lockspace: "lvm_" + repo.Source.ISCSI.VolumeGroup,
			masterSanlockID: memberRow(t, master, "master-1").SanlockHostID, state: &state, err: &err, read: &read}
	}
	exclusion := func(t *testing.T, l labState) protocol.ClusterPromotionCheck {
		verdict := evaluateClusterPromotion(context.Background(), l.candidate, "", []string{"master-1"}, 5*time.Second)
		return verdictCheck(t, verdict, "old-master-exclusion")
	}
	t.Run("a live lease blocks, and it is read in the volume group's lockspace", func(t *testing.T) {
		l := setup(t)
		for _, state := range []string{"HOST_LIVE", "HOST_FAIL"} {
			*l.state = state
			check := exclusion(t, l)
			if check.Status != "blocked" || !strings.Contains(check.Reason, "still holds a live storage lease") || !slices.Equal(check.Hosts, []string{"master-1"}) {
				t.Fatalf("%s: old-master-exclusion = %#v", state, check)
			}
		}
		if want := fmt.Sprintf("%s/%d", l.lockspace, l.masterSanlockID); !slices.Contains(*l.read, want) {
			t.Fatalf("leases read %v, want %s among them", *l.read, want)
		}
	})
	t.Run("before the candidate joined the lockspace an unreadable lease does not block, a live one does", func(t *testing.T) {
		l := setup(t)
		*l.state, *l.err = "", errors.New("lockspace is not joined")
		if check := exclusion(t, l); check.Status != "passed" {
			t.Fatalf("unreadable lease before import: old-master-exclusion = %#v", check)
		}
		*l.state, *l.err = "HOST_LIVE", nil
		if check := exclusion(t, l); check.Status != "blocked" {
			t.Fatalf("live lease: old-master-exclusion = %#v", check)
		}
	})
	t.Run("a dead or free lease lets the confirmation stand", func(t *testing.T) {
		l := setup(t)
		for _, state := range []string{"HOST_DEAD", "HOST_FREE"} {
			*l.state = state
			if check := exclusion(t, l); check.Status != "passed" {
				t.Fatalf("%s: old-master-exclusion = %#v", state, check)
			}
		}
	})
	t.Run("the promotion is refused while the lease is live and made once it is dead", func(t *testing.T) {
		l := setup(t)
		if result := ExecuteClusterPromotion(context.Background(), l.candidate, promoteCommand("op-lvm-live", "member-1")); result.Status == "succeeded" {
			t.Fatalf("a host holding a live shared LVM lease was promoted over: %+v", result)
		}
		if got := peerState(t, l.candidate).Membership.MasterHostID; got != "master-1" {
			t.Fatalf("the candidate follows %q after a refused promotion", got)
		}
		*l.state = "HOST_DEAD"
		if result := ExecuteClusterPromotion(context.Background(), l.candidate, promoteCommand("op-lvm-dead", "member-1")); result.Status != "succeeded" {
			t.Fatalf("promotion over a host whose lease is dead = %+v", result)
		}
		l.lab.requireSingleMaster("after the promotion", "member-1")
	})
	t.Run("the activation reads the lease again", func(t *testing.T) {
		l := setup(t)
		*l.state = "HOST_DEAD"
		if result := ExecuteClusterPromotion(context.Background(), l.candidate, promoteCommand("op-lvm-repair", "member-1")); result.Status != "succeeded" {
			t.Fatalf("promotion = %+v", result)
		}
		// An interrupted activation: the new membership landed, the durable exclusion did not.
		record, err := loadClusterTransfer(l.candidate)
		if err != nil || record == nil {
			t.Fatalf("transfer = %+v, %v", record, err)
		}
		record.Stage, record.Frozen, record.Repointed = "activate", true, nil
		if err := saveClusterTransfer(l.candidate, record); err != nil {
			t.Fatal(err)
		}
		vms, err := loadClusterVMs(l.candidate)
		if err != nil {
			t.Fatal(err)
		}
		delete(vms.PoweredOff, l.master.State.HostID)
		if err := saveClusterVMs(l.candidate, vms); err != nil {
			t.Fatal(err)
		}
		*l.state = "HOST_LIVE"
		AdvanceClusterAuthorityTransfer(context.Background(), l.candidate, time.Second)
		if state := peerState(t, l.candidate); state.Transfer == nil || state.Transfer.Stage == "done" || clusterHostPoweredOff(l.candidate, l.master.State.HostID) {
			t.Fatalf("the activation recorded a host with a live lease as powered off: %+v", state.Transfer)
		}
		*l.state = "HOST_DEAD"
		AdvanceClusterAuthorityTransfer(context.Background(), l.candidate, time.Second)
		if state := peerState(t, l.candidate); state.Transfer == nil || state.Transfer.Stage != "done" || !clusterHostPoweredOff(l.candidate, l.master.State.HostID) {
			t.Fatalf("the activation did not finish once the lease was dead: %+v", state.Transfer)
		}
	})
}

// One host's unreadable lease never hides another's live one, whichever is read first, before the
// candidate has joined the volume group's lockspace; after it has, the unreadable one blocks too.
func TestClusterPromotionLeaseReadsKeepALiveHostWhenAnotherCannotBeRead(t *testing.T) {
	repo := sharedClusterStorage()
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Members: []protocol.ClusterMember{
		{HostID: "host-a", Status: "ready"}, // no cluster sanlock identity: its lease cannot be read
		{HostID: "host-b", Status: "ready", SanlockHostID: 2},
	}}
	stubClusterSanlockHostState(t, func(string, uint64) (string, error) { return "HOST_LIVE", nil })
	storage := []protocol.StorageRegistration{repo}
	for _, hosts := range [][]string{{"host-a", "host-b"}, {"host-b", "host-a"}} {
		live, err := clusterLivePromotionLeases(context.Background(), membership, storage, hosts, false)
		if err != nil || !slices.Equal(live, []string{"host-b"}) {
			t.Fatalf("hosts %v before the lockspace is joined: live %v, %v; want host-b live", hosts, live, err)
		}
		live, err = clusterLivePromotionLeases(context.Background(), membership, storage, hosts, true)
		if err == nil || !strings.Contains(err.Error(), "Core cannot read the storage lease of cluster host host-a") {
			t.Fatalf("hosts %v after joining: live %v, %v; want the unreadable lease to block", hosts, live, err)
		}
	}
}

// Member access is a process-local observation, so a master that has just been
// promoted or restarted has heard nothing yet from a member that is powered off. Lease
// selection read that silence as "the member cannot reach the repository" and dropped the
// prepared lease; the re-selected lease then waited for the silent member's acknowledgement for
// ever. Only an actual member report changes the selection.
func TestMasterKeepsItsStorageLeaseWhileAMemberHasNotReported(t *testing.T) {
	lab := promotionLab(t, 1)
	master := lab.host("master-1")
	storage := labSharedStorage(t)
	storage.Access = protocol.StorageAccess{Status: "ready", Readable: true, Writable: true}
	writeAppliedClusterStorage(t, master, storage)
	setAgentSeam(t, &checkSanlockWatchdogRunning, func(context.Context, protocol.ClusterHostWatchdog) (int, error) { return 1, nil })
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		for i := range state.Membership.Members {
			state.Membership.Members[i].Watchdog = &protocol.ClusterHostWatchdog{Kind: protocol.ClusterWatchdogSoftware, Device: "watchdog0", TimeoutSeconds: 60}
		}
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	report := func(access protocol.ClusterStorageAccess) {
		master.clusterStorageAccess = map[string]map[string]protocol.ClusterStorageAccess{"repo-1": {"member-1": access}}
	}
	healthy := protocol.ClusterStorageAccess{RepositoryID: "repo-1", HostID: "member-1", Generation: 1, Identity: storage.Identity.String(), Readable: true, Writable: true, QEMUWritable: true, Locking: true}
	prepare := func(generation uint64) {
		t.Helper()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		state, err := loadClusterPeer(master)
		if err != nil || state.Membership.StorageLease == nil {
			t.Fatalf("no lease to prepare: %v", err)
		}
		state.Membership.StorageLease.PreparedGeneration = generation
		if err = saveClusterPeer(master, state); err != nil {
			t.Fatal(err)
		}
	}
	prepared := func(step string, want uint64) {
		t.Helper()
		lease := peerState(t, master).Membership.StorageLease
		if lease == nil || len(lease.Repositories) != 1 || lease.Repositories[0].RepositoryID != "repo-1" || lease.PreparedGeneration != want {
			t.Fatalf("%s: storage lease = %+v, want repo-1 prepared at %d", step, lease, want)
		}
	}

	report(healthy)
	if err := reconcileClusterStorageLeaseSelection(master); err != nil {
		t.Fatal(err)
	}
	prepared("selected with every member's access proved", 0)
	prepare(9)

	// Promoted or restarted: nothing heard from member-1 yet.
	master.clusterStorageAccess = nil
	if err := reconcileClusterStorageLeaseSelection(master); err != nil {
		t.Fatalf("selection before member-1 reported: %v", err)
	}
	prepared("before member-1 reported again", 9)

	// A report that member-1 cannot write the repository is evidence, and still drops the lease.
	broken := healthy
	broken.Writable, broken.Error = false, "repository is read-only"
	report(broken)
	if err := reconcileClusterStorageLeaseSelection(master); err != nil {
		t.Fatal(err)
	}
	if lease := peerState(t, master).Membership.StorageLease; lease != nil {
		t.Fatalf("a member that reported no write access kept the lease: %+v", lease)
	}
}

// A powered-off former master cannot publish inventory for the new generation.
// Eject without it only after confirmed power-off and with no cluster VMs still owned.
func TestThePoweredOffOldMasterCanBeEjectedAfterAPromotion(t *testing.T) {
	ctx := context.Background()
	lab := promotionLab(t, 2)
	oldMaster, candidate := lab.host("master-1"), lab.host("member-2")
	vm := labOwnedVM(labVMA, oldMaster.State.HostID)
	writeClusterVMRecord(t, oldMaster, vm)
	pushReplicas(t, oldMaster)
	lab.powerOff(oldMaster.State.HostID)
	if result := ExecuteClusterPromotion(ctx, candidate, promoteCommand("promotion", candidate.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	eject := func(op, host string) protocol.Result {
		return ExecuteClusterTransfer(ctx, candidate, transferCommand(op, "eject", host, candidate.State.HostID))
	}
	if result := eject("eject-owner", oldMaster.State.HostID); result.Status == "succeeded" || !strings.Contains(result.Error, "still owns cluster VM records ("+labVMA) {
		t.Fatalf("eject of a powered-off host that still owns a VM = %#v", result)
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(candidate)
	if err == nil {
		delete(state.VMs, labVMA)
		err = saveClusterVMs(candidate, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if result := eject("eject-live", "member-1"); result.Status == "succeeded" || !strings.Contains(result.Error, "has not reported a current VM inventory") {
		t.Fatalf("eject of a member with no current inventory that was not confirmed powered off = %#v", result)
	}
	if result := eject("eject-old-master", oldMaster.State.HostID); result.Status != "succeeded" {
		t.Fatalf("eject of the powered-off old master = %#v", result)
	}
	if member, ok := clusterMemberByID(peerState(t, candidate).Membership, oldMaster.State.HostID); !ok || member.Status != "ejected" {
		t.Fatalf("old master after the eject = %#v", member)
	}
}

// The former master stays ready but cannot report inventory while off. Once Core verifies
// silence and the operator confirms power-off, exclude it so shared VM starts can proceed.
func TestPromotedMasterAcceptsInventoryWithoutTheConfirmedOffOldMaster(t *testing.T) {
	lab := promotionLab(t, 1)
	oldMaster, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, oldMaster)
	lab.powerOff(oldMaster.State.HostID)
	if result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("inventory-after-promotion", candidate.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	if err := PublishClusterVMInventory(context.Background(), candidate); err != nil {
		t.Fatalf("the promoted master's own inventory was not accepted while the confirmed-off old master is away: %v", err)
	}
}

// writeJournaledCommand records a succeeded managed command in a host's own journal.
func writeJournaledCommand(t *testing.T, host *Store, cmd protocol.Command) {
	t.Helper()
	if err := vmhost.ValidateManagedCommand(cmd); err != nil {
		t.Fatalf("journal fixture is invalid: %v", err)
	}
	body, err := json.Marshal(map[string]any{"command": cmd, "result": protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(host.dir, vmhost.JournalDir)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, cmd.OperationID+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func journalVMDelete(t *testing.T, host *Store, vmID string) {
	t.Helper()
	writeJournaledCommand(t, host, protocol.Command{OperationID: "delete-" + vmID, Kind: "vm-delete",
		Delete: &protocol.VMDeleteRequest{VMID: vmID, ClusterID: host.State.ClusterID, HostID: host.State.HostID}})
}

// An owner's delete tombstone can explain a stale replica during promotion.
// Absence alone is still a mismatch.
func TestClusterPromotionAcceptsAnOwnersDeleteTombstone(t *testing.T) {
	setup := func(t *testing.T) (*transferLab, *Store) {
		lab := promotionLab(t, 2)
		master, candidate := lab.host("master-1"), lab.host("member-1")
		writeClusterVMRecord(t, master, labOwnedVM(labVMA, "member-2"))
		pushReplicas(t, master)
		lab.powerOff("master-1")
		return lab, candidate
	}

	t.Run("owner deleted it", func(t *testing.T) {
		lab, candidate := setup(t)
		journalVMDelete(t, lab.host("member-2"), labVMA)
		check := verdictCheck(t, promotionVerdict(t, candidate), "accepted-ownership")
		if check.Status != "passed" {
			t.Fatalf("accepted-ownership = %#v", check)
		}
	})

	t.Run("another host still defines it", func(t *testing.T) {
		lab, candidate := setup(t)
		journalVMDelete(t, lab.host("member-2"), labVMA)
		writeJournaledCommand(t, candidate, protocol.Command{OperationID: "create-" + labVMA, Kind: "vm-create", VM: clusterVMTestSpec(labVMA, "member-1")})
		check := verdictCheck(t, promotionVerdict(t, candidate), "accepted-ownership")
		if check.Status != "blocked" || len(check.VMs) != 1 || check.VMs[0] != labVMA {
			t.Fatalf("accepted-ownership = %#v", check)
		}
	})
}

func TestClusterPromotionDeleteTombstoneNeedsEveryHostReported(t *testing.T) {
	record := clusterVMRecord{VMID: labVMA, HostID: "member-2"}
	owned := map[string][]protocol.ClusterVMOwnership{"member-2": {{VMID: labVMA, HostID: "member-2", Deleted: true}}, "member-3": nil}
	if err := clusterPromotionOwnerAgrees(record, owned, map[string]bool{"member-2": true, "member-3": false}); err == nil {
		t.Fatal("a tombstone was accepted while a reachable host failed to report")
	}
	if err := clusterPromotionOwnerAgrees(record, owned, map[string]bool{"member-2": true, "member-3": true}); err != nil {
		t.Fatalf("a tombstone every reachable host confirmed was refused: %v", err)
	}
}

// Both isolated survivors can reach the Controller. Only one may take over, and only
// after the operator confirms the other is powered off. Silence alone proves nothing.

// partitionLab is a three-host cluster whose master is dead and whose two survivors cannot
// reach each other.
func partitionLab(t *testing.T) (*transferLab, *Store, *Store) {
	t.Helper()
	lab := promotionLab(t, 2)
	pushReplicas(t, lab.host("master-1"))
	lab.powerOff("master-1")
	// The two survivors are cut off from each other but not from the Controller.
	lab.drop("member-1", "!*")
	lab.drop("member-2", "!*")
	return lab, lab.host("member-1"), lab.host("member-2")
}

// Confirming only the old master's power-off leaves both survivors ineligible.
func TestPartitionedSurvivorsAreNotBothPromoted(t *testing.T) {
	lab, first, second := partitionLab(t)
	firstResult := ExecuteClusterPromotion(context.Background(), first, promoteCommand("op-first", "member-1"))
	lab.requireNoWriter("after the first promotion attempt")
	secondResult := ExecuteClusterPromotion(context.Background(), second, promoteCommand("op-second", "member-2"))
	if masters := lab.masters(); len(masters) > 1 {
		t.Fatalf("DUAL MASTER: %v (first=%#v second=%#v)", masters, firstResult, secondResult)
	}
	if firstResult.Status == "succeeded" || secondResult.Status == "succeeded" {
		t.Fatalf("a promotion succeeded over an unreachable survivor: first=%#v second=%#v", firstResult, secondResult)
	}
	for _, result := range []protocol.Result{firstResult, secondResult} {
		if !strings.Contains(result.Error, "member-") {
			t.Fatalf("the refusal does not name the host that blocks it: %#v", result)
		}
	}
	lab.requireNoWriter("after both promotion attempts")
}

// The preflight names structurally every host that must be powered off, so an operator sees
// the whole decision before confirming any of it.
func TestPreflightNamesEveryHostThatMustBePoweredOff(t *testing.T) {
	_, candidate, _ := partitionLab(t)
	verdict := promotionVerdict(t, candidate)
	if verdict.CanPromote || !verdict.ReadyToFence {
		t.Fatalf("verdict = %#v", verdict)
	}
	if !slices.Equal(verdict.FenceHostIDs, []string{"master-1", "member-2"}) {
		t.Fatalf("fence_host_ids = %v, want the old master and the unreachable survivor", verdict.FenceHostIDs)
	}
	rows := map[string]protocol.ClusterPromotionHost{}
	for _, host := range verdict.Hosts {
		rows[host.HostID] = host
	}
	if other := rows["member-2"]; !other.Blocks || other.Reachable {
		t.Fatalf("the unreachable survivor's row = %#v", other)
	}
	if old := rows["master-1"]; !old.Blocks || old.Reachable {
		t.Fatalf("the old master's row = %#v", old)
	}
	if check := verdictCheck(t, verdict, "old-master-exclusion"); check.Status != "unknown" || !strings.Contains(check.Reason, "master-1, member-2") {
		t.Fatalf("old-master-exclusion = %#v", check)
	}
	if check := verdictCheck(t, verdict, "replica-supremacy"); check.Status != "unknown" || !slices.Equal(check.Hosts, []string{"member-2"}) {
		t.Fatalf("replica-supremacy = %#v", check)
	}
}

// Confirming both excluded hosts powered off is what makes exactly one survivor promotable.
func TestPromotionSucceedsWhenEveryBlockingHostIsConfirmedOff(t *testing.T) {
	lab, candidate, _ := partitionLab(t)
	lab.powerOff("member-2")
	command := promoteCommand("op-both", "member-1")
	command.Cluster.FenceHostIDs = []string{"member-2", "master-1"}
	if result := ExecuteClusterPromotion(context.Background(), candidate, command); result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	lab.requireSingleMaster("after both excluded hosts were confirmed off", "member-1")
	verdict := ClusterPromotionPreflight(context.Background(), candidate, "", 5*time.Second)
	if verdict.OldMasterHostID == "" {
		t.Fatalf("verdict after promotion = %#v", verdict)
	}
}

func TestPromotionRefusesAConfirmedHostThatAnswersWithAnHTTPError(t *testing.T) {
	lab, candidate, _ := partitionLab(t)
	// The other survivor refuses every request with an authenticated HTTP 503.
	// Failure to report authority is not evidence that the host is powered off.
	command := promoteCommand("op-authenticated-refusal", candidate.State.HostID)
	command.Cluster.FenceHostIDs = []string{"member-2", "master-1"}
	result := ExecuteClusterPromotion(context.Background(), candidate, command)
	if result.Status == "succeeded" || !strings.Contains(result.Error, "answered after its powered-off probe") {
		t.Fatalf("promotion over an authenticated refusal = %+v", result)
	}
	if peerState(t, candidate).Membership.MasterHostID == candidate.State.HostID || clusterHostPoweredOff(candidate, "member-2") {
		t.Fatal("a live survivor that refused its authority probe was excluded")
	}
	lab.requireNoWriter("after authenticated survivor refusal")
}

// The operator must have confirmed exactly the hosts Core named.
func TestPromotionRefusesAConfirmationListThatDoesNotMatch(t *testing.T) {
	lab, candidate, _ := partitionLab(t)
	for i, list := range [][]string{{"master-1"}, {"master-1", "member-2", "member-9"}, {"member-2"}} {
		// Each attempt is its own operation; a refusal at the preflight ends it.
		command := promoteCommand("op-list-"+strconv.Itoa(i), "member-1")
		command.Cluster.FenceHostIDs = list
		result := ExecuteClusterPromotion(context.Background(), candidate, command)
		if result.Status == "succeeded" {
			t.Fatalf("a promotion ran with the host list %v", list)
		}
		if !strings.Contains(result.Error, "power off") {
			t.Fatalf("refusal for %v = %q", list, result.Error)
		}
		lab.requireNoWriter("after a mismatched host list")
	}
	command := promoteCommand("op-unconfirmed", "member-1")
	command.Cluster.FenceHostIDs = nil
	result := ExecuteClusterPromotion(context.Background(), candidate, command)
	if result.Status == "succeeded" || result.Error != "a promotion needs the operator's confirmation that the hosts this cluster reports are powered off; power them off and confirm them" {
		t.Fatalf("promotion without a host list = %#v", result)
	}
	lab.requireNoWriter("after every mismatched host list")
}

// Two candidates that CAN see each other: the one that started second finds the first's
// promotion record and refuses, so exactly one proceeds.
func TestConcurrentReachableCandidatesLeaveOneMaster(t *testing.T) {
	lab := promotionLab(t, 2)
	pushReplicas(t, lab.host("master-1"))
	lab.powerOff("master-1")

	first := ExecuteClusterPromotion(context.Background(), lab.host("member-1"), promoteCommand("op-a", "member-1"))
	if first.Status != "succeeded" {
		t.Fatalf("the first promotion = %#v", first)
	}
	second := ExecuteClusterPromotion(context.Background(), lab.host("member-2"), promoteCommand("op-b", "member-2"))
	if second.Status == "succeeded" {
		t.Fatalf("a second candidate promoted itself over a reachable master: %#v", second)
	}
	lab.requireSingleMaster("after two concurrent reachable candidates", "member-1")
}

// A promotion over a master that is reachable and healthy is refused whatever the operator
// confirmed: that is a planned master change.
func TestPromotionRefusesAReachableHealthyMaster(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, master)
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-healthy", "member-1"))
	if result.Status == "succeeded" || !strings.Contains(result.Error, "planned master change") {
		t.Fatalf("promotion against a healthy master = %#v", result)
	}
	lab.requireSingleMaster("after refusing to promote over a healthy master", "master-1")
}
