// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// The master's view of a member goes over the real pinned mTLS transport to the member's own
// handler: what the member answers is what the coordinator reads, not a zero value.
func TestLivePeersReadTheMembersAnswerOverTheRealTransport(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	engine := &stepEngine{refuse: map[string]*nexupdate.Error{}, status: nexupdate.ImageStatus{
		Channel: "stable", Phase: nexupdate.PhaseCommitted, StateFormat: 2,
		Slots: []nexupdate.SlotStatus{{Role: "booted", Sequence: 1}, {Role: "staged", Sequence: 2}}}}
	guests := &stepGuests{running: map[string]bool{"vm-1": true}}
	SetImageUpdater(engine)
	previous, previousDir := clusterUpdateGuestOps, ApplianceJournalDir
	clusterUpdateGuestOps = func(*Store) ClusterUpdateGuests { return guests }
	ApplianceJournalDir = t.TempDir()
	t.Cleanup(func() { SetImageUpdater(nil); clusterUpdateGuestOps = previous; ApplianceJournalDir = previousDir })

	member, ok := memberOf(master, "member-1")
	if !ok || member.PeerOrigin != lab.origin["member-1"] {
		t.Fatalf("the lab's member row = %+v", member)
	}
	peers := liveClusterUpdatePeers{master}
	status, err := peers.Status(context.Background(), member)
	if err != nil {
		t.Fatal(err)
	}
	if status.HostID != "member-1" || status.Channel != "stable" || status.RunningSequence != 1 || status.StagedSequence != 2 ||
		status.StateFormat != 2 || !reflect.DeepEqual(status.RunningVMs, []string{"vm-1"}) {
		t.Fatalf("status over the transport = %+v", status)
	}
	stage := protocol.ClusterUpdateStep{RolloutID: "transport", StepID: clusterUpdateStepID("transport", "member-1", "stage", 0), Action: "stage", Sequence: 2}
	result, err := peers.Step(context.Background(), member, stage)
	if err != nil || !result.Done {
		t.Fatalf("a staged host's stage step over the transport = %+v %v", result, err)
	}
	engine.status.Slots = []nexupdate.SlotStatus{{Role: "booted", Sequence: 1}}
	engine.refuse["apply"] = &nexupdate.Error{Code: "insufficient_space", Message: "no room"}
	result, err = peers.Step(context.Background(), member, stage)
	if err != nil || result.Done || result.Code != "insufficient_space" || result.Message != "no room" {
		t.Fatalf("a refused stage over the transport = %+v %v", result, err)
	}
}

// Reading a host's status and stepping it are the master's alone: neither another member nor a
// caller without a member certificate gets an answer.
func TestOnlyTheMasterReadsStatusOrSteps(t *testing.T) {
	lab := newTransferLab(t, 2)
	master, member1 := lab.host("master-1"), lab.host("member-1")
	SetImageUpdater(&stepEngine{refuse: map[string]*nexupdate.Error{}, status: nexupdate.ImageStatus{
		Channel: "stable", Phase: nexupdate.PhaseCommitted, StateFormat: 2, Slots: []nexupdate.SlotStatus{{Role: "booted", Sequence: 1}}}})
	previous, previousDir := clusterUpdateGuestOps, ApplianceJournalDir
	clusterUpdateGuestOps = func(*Store) ClusterUpdateGuests { return &stepGuests{running: map[string]bool{}} }
	ApplianceJournalDir = t.TempDir()
	t.Cleanup(func() { SetImageUpdater(nil); clusterUpdateGuestOps = previous; ApplianceJournalDir = previousDir })

	// member-1 joined before member-2; give it the current membership a replica push would bring.
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(member1)
	if err == nil {
		state.Membership = membership
		err = saveClusterPeer(member1, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	peers := liveClusterUpdatePeers{member1}
	for _, id := range []string{"master-1", "member-2"} {
		row, ok := memberOf(master, id)
		if !ok {
			t.Fatalf("no membership row for %s", id)
		}
		if status, err := peers.Status(context.Background(), row); err == nil {
			t.Fatalf("member-1 read %s's status: %+v", id, status)
		}
	}
	masterRow, _ := memberOf(master, "master-1")
	step := protocol.ClusterUpdateStep{RolloutID: "member", StepID: clusterUpdateStepID("member", "master-1", "stage", 0), Action: "stage", Sequence: 2}
	if _, err := peers.Step(context.Background(), masterRow, step); err == nil {
		t.Fatal("a member stepped the master")
	}
	member2Row, _ := memberOf(master, "member-2")
	if _, err := peers.Step(context.Background(), member2Row, step); err == nil {
		t.Fatal("a member stepped another member")
	}

	anonymous := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for _, id := range []string{"master-1", "member-2"} {
		response, err := anonymous.Get(lab.origin[id] + clusterUpdateStatusPath)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("a caller without a member certificate read %s's status: %d", id, response.StatusCode)
		}
	}
}

// A promotion has the inherited rollout on disk before the write that makes the host master, so
// there is never a master without it; a promotion that fails takes it back out.
func TestPromotionRecordsTheInheritedRolloutBeforeItPublishesTheMaster(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, target := lab.host("master-1"), lab.host("member-1")
	now := time.Date(2026, 10, 2, 9, 0, 0, 0, time.UTC)
	rollout := &protocol.ClusterUpdateRollout{ID: "inherit-1", ClusterID: "cluster-1", Sequence: 2, RunningVMs: "refuse", State: protocol.ClusterUpdateRunning,
		Phase: "hosts", MembershipGeneration: 1, CreatedAt: now, UpdatedAt: now,
		Hosts: []protocol.ClusterUpdateHost{{HostID: "member-1", Stage: stageDrain}, {HostID: "master-1", Stage: stageStaged}}}
	if err := saveClusterUpdate(master, rollout); err != nil {
		t.Fatal(err)
	}
	pushReplicas(t, master)
	replica := storedReplica(t, target)
	if replica.Replica.UpdateRollout == nil {
		t.Fatal("the replica carries no rollout")
	}
	record := &clusterTransferRecord{OperationID: "op-inherit", Action: "promote", Role: "target", TargetHostID: "member-1", Stage: "activate", AuthorityGeneration: replica.Replica.Generation}
	state := peerState(t, target)
	state.Transfer = record
	if err := saveClusterPeer(target, state); err != nil {
		t.Fatal(err)
	}
	var atPublish *protocol.ClusterUpdateRollout
	clusterTransferFailSavePeerAfterVMAdopt = func() error {
		// This is the last step before the peer record is written; the record must exist now.
		atPublish, _ = LoadClusterUpdate(target)
		return errors.New("test injected save failure")
	}
	t.Cleanup(func() { clusterTransferFailSavePeerAfterVMAdopt = nil })
	if _, err := adoptClusterAuthorityFromReplica(context.Background(), target, replica.Replica, record); err == nil {
		t.Fatal("activation should fail when the peer-state write fails")
	}
	if atPublish == nil || atPublish.State != protocol.ClusterUpdatePaused || atPublish.Pause.Code != protocol.ClusterUpdateMasterChanged {
		t.Fatalf("at the moment of publishing, the inherited rollout was %+v", atPublish)
	}
	if got, _ := LoadClusterUpdate(target); got != nil {
		t.Fatalf("a promotion that failed left the inherited rollout behind: %+v", got)
	}
	if peerState(t, target).Membership.MasterHostID != "master-1" {
		t.Fatal("the target recorded itself master without a durable peer write")
	}
	clusterTransferFailSavePeerAfterVMAdopt = nil
	if _, err := adoptClusterAuthorityFromReplica(context.Background(), target, replica.Replica, record); err != nil {
		t.Fatal(err)
	}
	if got, _ := LoadClusterUpdate(target); got == nil || got.State != protocol.ClusterUpdatePaused || got.Hosts[0].Stage != stageDrain {
		t.Fatalf("the promoted master's rollout = %+v", got)
	}
}
