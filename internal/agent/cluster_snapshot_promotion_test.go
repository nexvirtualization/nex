// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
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

func TestSnapshotReserveAndSettlementReplicateBeforeAcknowledgementAndPromotion(t *testing.T) {
	lab := promotionLab(t, 2)
	master, owner, bystander := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	spec := labSpec(labVMA, owner.State.HostID)
	writeClusterVMSnapshotTestStorage(t, master)
	keepNoFileRecoveryRecords(t)
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, owner.State.HostID))
	writeAppliedClusterVMSpec(t, owner, spec)

	command := protocol.Command{
		OperationID: "snapshot-promote",
		Kind:        "snapshot-create",
		VM:          &spec,
		Snapshot:    &protocol.VMSnapshotRequest{Name: "before-promotion"},
	}
	createdAt := time.Date(2026, 9, 26, 1, 2, 3, 0, time.UTC)
	reservation, err := ReserveClusterVMSnapshot(context.Background(), owner, command, 1, strings.Repeat("a", 64), createdAt, nil)
	if err != nil {
		t.Fatalf("reserve snapshot: %v", err)
	}
	assertSnapshotReplica := func(host *Store, settled *protocol.ClusterVMRecoveryEvidence) {
		t.Helper()
		replica := storedReplica(t, host)
		if replica == nil {
			t.Fatalf("%s has no verified authority replica", host.State.HostID)
		}
		var records map[string]clusterVMRecord
		if err := json.Unmarshal(replica.Replica.VMs, &records); err != nil {
			t.Fatalf("decode %s replica: %v", host.State.HostID, err)
		}
		record, ok := records[labVMA]
		if !ok {
			t.Fatalf("%s replica omitted VM %s", host.State.HostID, labVMA)
		}
		if settled == nil {
			if record.PendingRecovery == nil || *record.PendingRecovery != reservation || record.PendingSnapshot == nil || record.PendingSnapshot.ID != command.OperationID {
				t.Fatalf("%s acknowledged reservation without exact pending state: %#v", host.State.HostID, record)
			}
			return
		}
		if record.PendingRecovery != nil || record.PendingSnapshot != nil || record.LastSettledRecovery == nil || !reflect.DeepEqual(*record.LastSettledRecovery, *settled) {
			t.Fatalf("%s acknowledged settlement without exact terminal receipt: %#v", host.State.HostID, record)
		}
	}
	assertSnapshotReplica(owner, nil)
	assertSnapshotReplica(bystander, nil)

	masterState, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := *masterState.VMs[labVMA].PendingSnapshot
	evidence := protocol.ClusterVMRecoveryEvidence{
		Reservation:   reservation,
		Outcome:       "completed",
		JournalSHA256: strings.Repeat("b", 64),
		Snapshot:      &descriptor,
	}
	if err := clusterVMSnapshotSettlementPeer(context.Background(), owner, evidence, nil, nil); err != nil {
		t.Fatalf("settle snapshot: %v", err)
	}
	assertSnapshotReplica(owner, &evidence)
	assertSnapshotReplica(bystander, &evidence)

	lab.powerOff("master-1")
	if result := ExecuteClusterPromotion(context.Background(), owner, promoteCommand("promote-with-snapshot", owner.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("promote member with acknowledged snapshot catalog: %#v", result)
	}
	adopted := clusterVMRecords(t, owner)[labVMA]
	if len(adopted.Snapshots) != 1 || !reflect.DeepEqual(adopted.Snapshots[0], descriptor) {
		t.Fatalf("promotion did not adopt the acknowledged snapshot catalog: %#v", adopted)
	}
}

// The owner cannot tell a master that saved the reservation and lost the reply from one
// that saved nothing, so every ambiguous failure must keep the owner's intent for an exact
// re-drive instead of aborting it and stranding the master's pending reservation.
func TestSnapshotReservationWithLostReplyIsUnconfirmedAndRedrivesExactly(t *testing.T) {
	lab := promotionLab(t, 1)
	master, owner := lab.host("master-1"), lab.host("member-1")
	spec := labSpec(labVMA, owner.State.HostID)
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, owner.State.HostID))
	writeAppliedClusterVMSpec(t, owner, spec)
	command := protocol.Command{OperationID: "snapshot-lost-reply", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "lost-reply"}}
	createdAt := time.Date(2026, 10, 1, 1, 2, 3, 0, time.UTC)
	intent := strings.Repeat("e", 64)

	lab.drop(master.State.HostID, "POST:"+clusterVMPath+labVMA)
	if _, err := ReserveClusterVMSnapshot(context.Background(), owner, command, 1, intent, createdAt, nil); !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		t.Fatalf("a lost reservation reply must keep the owner intent for a re-drive: %v", err)
	}
	if state, err := loadClusterVMs(master); err != nil || state.VMs[labVMA].PendingRecovery == nil {
		t.Fatalf("master did not keep the saved reservation: %#v (%v)", state.VMs[labVMA], err)
	}
	lab.drop(master.State.HostID, "")
	reservation, err := ReserveClusterVMSnapshot(context.Background(), owner, command, 1, intent, createdAt, nil)
	if err != nil {
		t.Fatalf("exact re-drive: %v", err)
	}
	if state, err := loadClusterVMs(master); err != nil || state.VMs[labVMA].PendingRecovery == nil || *state.VMs[labVMA].PendingRecovery != reservation {
		t.Fatalf("re-drive changed the master reservation: %#v (%v)", state.VMs[labVMA], err)
	}
}

// Once the master settles a delete it drops the target from its catalog. If the owner then
// missed the acknowledgement, its re-drive must resume from the journaled target instead of
// failing "target not found" and leaving its own journal unsettled (and the VM undeletable).
func TestSnapshotDeleteRedriveAfterMasterSettledUsesJournaledTarget(t *testing.T) {
	lab := promotionLab(t, 1)
	master, owner := lab.host("master-1"), lab.host("member-1")
	spec := labSpec(labVMA, owner.State.HostID)
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, owner.State.HostID))
	writeAppliedClusterVMSpec(t, owner, spec)
	t.Setenv("PATH", t.TempDir()) // no virsh: the engine must fail after it has taken the journal over

	const snapshotID = "snapshot-gone"
	target := protocol.ClusterVMSnapshot{ID: snapshotID, VMID: labVMA, Name: "gone", CreatedAt: time.Date(2026, 10, 1, 1, 2, 3, 0, time.UTC),
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64)}
	bound := protocol.Command{OperationID: "snapshot-delete-redrive", Kind: "snapshot-delete", VM: &spec,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: snapshotID, Target: &target}}
	data, err := json.Marshal(map[string]any{
		"command": bound, "result": protocol.Result{OperationID: bound.OperationID, Status: "pending"},
		"stage": "snapshot-delete-preflight", "recovery_stage": "preflight",
		"snapshot_delete": map[string]any{"target_snapshot_id": snapshotID, "created_at": target.CreatedAt},
	})
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(owner.dir, vmhost.JournalDir, bound.OperationID+".json")
	if err := os.WriteFile(journal, data, 0600); err != nil {
		t.Fatal(err)
	}

	// The owner's admitted command never carries the target; the master catalog no longer lists it.
	admitted := bound
	admitted.Snapshot = &protocol.VMSnapshotRequest{SnapshotID: snapshotID}
	identity := copyState(owner.State)
	identity.Journal = map[string]JournalEntry{admitted.OperationID: {Order: 1, Status: "pending", Command: &admitted}}
	result, err := executeStoppedSnapshot(context.Background(), owner.dir, identity, admitted)
	if strings.Contains(result.Error, ErrSnapshotTargetNotFound.Error()) || err != nil && strings.Contains(err.Error(), ErrSnapshotTargetNotFound.Error()) {
		t.Fatalf("re-drive lost its journaled target: %+v %v", result, err)
	}
	// The engine either dropped the preflight it could not use or, with libvirt unreachable here,
	// kept it and said it cannot confirm the VM's state yet: both mean it ran the journaled command.
	if _, statErr := os.Stat(journal); !errors.Is(statErr, os.ErrNotExist) && !strings.Contains(result.Error, "cannot confirm the VM's state yet") {
		t.Fatalf("re-drive never reached the engine with the journaled command: %+v %v (%v)", result, err, statErr)
	}
}

func TestSnapshotReplicaFailureKeepsDurableIntentForExactRetry(t *testing.T) {
	lab := promotionLab(t, 2)
	master, owner, bystander := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
	spec := labSpec(labVMA, owner.State.HostID)
	writeClusterVMSnapshotTestStorage(t, master)
	keepNoFileRecoveryRecords(t)
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, owner.State.HostID))
	writeAppliedClusterVMSpec(t, owner, spec)
	command := protocol.Command{
		OperationID: "snapshot-retry",
		Kind:        "snapshot-create",
		VM:          &spec,
		Snapshot:    &protocol.VMSnapshotRequest{Name: "retry-after-replica"},
	}
	createdAt := time.Date(2026, 9, 26, 2, 3, 4, 0, time.UTC)
	intent := strings.Repeat("c", 64)

	lab.drop(bystander.State.HostID, "!*")
	if _, err := ReserveClusterVMSnapshot(context.Background(), owner, command, 1, intent, createdAt, nil); err == nil {
		t.Fatal("reservation passed while a ready member could not acknowledge the replica")
	}
	state, err := loadClusterVMs(master)
	if err != nil || state.VMs[labVMA].PendingRecovery == nil || state.VMs[labVMA].PendingRecovery.OperationID != command.OperationID || len(state.VMs[labVMA].Snapshots) != 0 {
		t.Fatalf("lost reserve acknowledgement did not retain only the exact pending intent: %#v (%v)", state.VMs[labVMA], err)
	}
	lab.drop(bystander.State.HostID, "")
	reservation, err := ReserveClusterVMSnapshot(context.Background(), owner, command, 1, intent, createdAt, nil)
	if err != nil {
		t.Fatalf("exact reservation retry: %v", err)
	}
	state, err = loadClusterVMs(master)
	if err != nil || state.VMs[labVMA].PendingRecovery == nil || *state.VMs[labVMA].PendingRecovery != reservation || len(state.VMs[labVMA].Snapshots) != 0 {
		t.Fatalf("exact reserve retry changed intent or created a catalog point: %#v (%v)", state.VMs[labVMA], err)
	}

	descriptor := *state.VMs[labVMA].PendingSnapshot
	evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("d", 64), Snapshot: &descriptor}
	lab.drop(bystander.State.HostID, "!*")
	if err := clusterVMSnapshotSettlementPeer(context.Background(), owner, evidence, nil, nil); err == nil {
		t.Fatal("settlement passed while a ready member could not acknowledge the terminal replica")
	}
	state, err = loadClusterVMs(master)
	if err != nil || state.VMs[labVMA].PendingRecovery != nil || len(state.VMs[labVMA].Snapshots) != 1 || state.VMs[labVMA].Snapshots[0].ID != command.OperationID {
		t.Fatalf("lost settlement acknowledgement did not retain one exact committed catalog point: %#v (%v)", state.VMs[labVMA], err)
	}
	lab.drop(bystander.State.HostID, "")
	if err := clusterVMSnapshotSettlementPeer(context.Background(), owner, evidence, nil, nil); err != nil {
		t.Fatalf("exact settlement retry: %v", err)
	}
	state, err = loadClusterVMs(master)
	if err != nil || len(state.VMs[labVMA].Snapshots) != 1 || state.VMs[labVMA].Snapshots[0].ID != command.OperationID {
		t.Fatalf("exact settlement retry duplicated the catalog point: %#v (%v)", state.VMs[labVMA], err)
	}
	for _, host := range []*Store{owner, bystander} {
		replica := storedReplica(t, host)
		var records map[string]clusterVMRecord
		if replica == nil || json.Unmarshal(replica.Replica.VMs, &records) != nil || len(records[labVMA].Snapshots) != 1 || records[labVMA].Snapshots[0].ID != command.OperationID {
			t.Fatalf("%s did not converge on the exact settled catalog point: %+v", host.State.HostID, replica)
		}
	}
}

// A dead member the operator confirmed powered off (recorded by a relocation or a
// promotion) no longer holds every snapshot in the cluster until it
// returns. Silence alone excuses nothing, and its first answer to the master makes its
// acknowledgement mandatory again, so it must take the current replica before the next settles.
// That answer may be its own VM request or its reply to the master's replica push, which can
// come first: the push answers before its managed tick publishes its VM inventory.
func TestSnapshotSkipsTheAcknowledgementOfAMemberConfirmedPoweredOffUntilItAnswers(t *testing.T) {
	for _, answer := range []struct {
		name    string
		publish bool // the returning host sends its VM inventory before the settlement's push
	}{{"with its VM inventory", true}, {"to the replica push", false}} {
		t.Run(answer.name, func(t *testing.T) {
			lab := promotionLab(t, 2)
			master, owner, returning := lab.host("master-1"), lab.host("member-1"), lab.host("member-2")
			spec := labSpec(labVMA, owner.State.HostID)
			writeClusterVMSnapshotTestStorage(t, master)
			keepNoFileRecoveryRecords(t)
			writeClusterVMRecord(t, master, labOwnedVM(labVMA, owner.State.HostID))
			writeAppliedClusterVMSpec(t, owner, spec)
			command := protocol.Command{OperationID: "snapshot-while-off", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "while-off"}}
			createdAt := time.Date(2026, 10, 16, 1, 2, 3, 0, time.UTC)
			intent := strings.Repeat("e", 64)

			lab.powerOff(returning.State.HostID)
			if _, err := ReserveClusterVMSnapshot(context.Background(), owner, command, 1, intent, createdAt, nil); err == nil {
				t.Fatal("a snapshot was reserved without a silent member nobody confirmed powered off")
			}
			if err := recordClusterHostsPoweredOff(master, []string{returning.State.HostID}); err != nil {
				t.Fatal(err)
			}
			reservation, err := ReserveClusterVMSnapshot(context.Background(), owner, command, 1, intent, createdAt, nil)
			if err != nil {
				t.Fatalf("the reservation waited for a member confirmed powered off: %v", err)
			}
			if !clusterHostPoweredOff(master, returning.State.HostID) {
				t.Fatal("a push the powered-off host never answered cleared its confirmation")
			}
			state, err := loadClusterVMs(master)
			if err != nil {
				t.Fatal(err)
			}
			descriptor := *state.VMs[labVMA].PendingSnapshot
			evidence := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("f", 64), Snapshot: &descriptor}

			// The host returns. It answers the master before it can take the replica.
			lab.powerOn(returning.State.HostID)
			lab.drop(returning.State.HostID, "!"+clusterReplicaPath)
			if answer.publish {
				_ = PublishClusterVMInventory(context.Background(), returning)
				if clusterHostPoweredOff(master, returning.State.HostID) {
					t.Fatal("the returning host's answer did not clear its powered-off confirmation")
				}
			}
			if err := clusterVMSnapshotSettlementPeer(context.Background(), owner, evidence, nil, nil); err == nil {
				t.Fatal("settlement passed before the returning host acknowledged the current replica")
			}
			if clusterHostPoweredOff(master, returning.State.HostID) {
				t.Fatal("the returning host's answer to the replica push did not clear its powered-off confirmation")
			}
			lab.drop(returning.State.HostID, "")
			if err := clusterVMSnapshotSettlementPeer(context.Background(), owner, evidence, nil, nil); err != nil {
				t.Fatalf("exact settlement retry once the returning host caught up: %v", err)
			}
			var records map[string]clusterVMRecord
			replica := storedReplica(t, returning)
			if replica == nil || json.Unmarshal(replica.Replica.VMs, &records) != nil || len(records[labVMA].Snapshots) != 1 || records[labVMA].Snapshots[0].ID != command.OperationID {
				t.Fatalf("the returning host did not catch up on the settled snapshot: %+v", replica)
			}
		})
	}
}

// The push loop decides whether a failed member counts after the attempt: a host confirmed
// powered off that answered it, here refusing the replica status read, fails the push.
func TestClusterReplicaPushCountsAPoweredOffHostThatAnswersIt(t *testing.T) {
	lab := promotionLab(t, 1)
	master, returning := lab.host("master-1"), lab.host("member-1")
	lab.powerOff(returning.State.HostID)
	if err := recordClusterHostsPoweredOff(master, []string{returning.State.HostID}); err != nil {
		t.Fatal(err)
	}
	if err := PushClusterAuthorityReplicas(context.Background(), master, time.Minute); err != nil {
		t.Fatalf("a push failed for a silent host confirmed powered off: %v", err)
	}
	lab.powerOn(returning.State.HostID)
	lab.drop(returning.State.HostID, "!"+clusterReplicaPath)
	if err := PushClusterAuthorityReplicas(context.Background(), master, time.Minute); err == nil {
		t.Fatal("a push passed while a returning host confirmed powered off refused it")
	}
	if clusterHostPoweredOff(master, returning.State.HostID) {
		t.Fatal("the returning host's answer to the push did not clear its powered-off confirmation")
	}
}

func TestReturnedHostRequiresReplicaAckEvenWhenClearingCannotPersist(t *testing.T) {
	for _, route := range []string{"authority-request", "authority-reply", "transfer-reply", "replica-reply", "inventory-request", "unrouted-request", "unrouted-reply"} {
		t.Run(route, func(t *testing.T) {
			lab := promotionLab(t, 1)
			master, returning := lab.host("master-1"), lab.host("member-1")
			if err := recordClusterHostsPoweredOff(master, []string{returning.State.HostID}); err != nil {
				t.Fatal(err)
			}
			previous := saveClusterHostsPoweredOff
			t.Cleanup(func() { saveClusterHostsPoweredOff = previous })
			saveClusterHostsPoweredOff = func(s *Store, state clusterVMState) error {
				if s == master {
					return errors.New("injected powered-off clear failure")
				}
				return previous(s, state)
			}
			var err error
			switch route {
			case "authority-request":
				_, err = probeClusterAuthority(context.Background(), returning, lab.origin[master.State.HostID], master.State.HostID, time.Second)
			case "authority-reply":
				_, err = probeClusterAuthority(context.Background(), master, lab.origin[returning.State.HostID], returning.State.HostID, time.Second)
			case "transfer-reply":
				_, err = clusterTransferRPC(context.Background(), master, lab.origin[returning.State.HostID], returning.State.HostID, protocol.ClusterTransferRequest{Action: "invalid"}, time.Second)
			case "replica-reply":
				err = PushClusterAuthorityReplicas(context.Background(), master, time.Second)
			case "inventory-request":
				err = PublishClusterVMInventory(context.Background(), returning)
			case "unrouted-request", "unrouted-reply":
				caller, target := returning, master
				if route == "unrouted-reply" {
					caller, target = master, returning
				}
				client, clientErr := clusterTransferClient(caller, lab.origin[target.State.HostID], target.State.HostID)
				if clientErr != nil {
					t.Fatal(clientErr)
				}
				defer client.CloseIdleConnections()
				request, requestErr := http.NewRequestWithContext(context.Background(), http.MethodGet, lab.origin[target.State.HostID]+"/no-such-peer-route", nil)
				if requestErr != nil {
					t.Fatal(requestErr)
				}
				response, requestErr := client.Do(request)
				err = requestErr
				if response != nil {
					_ = response.Body.Close()
					if response.StatusCode != http.StatusOK {
						err = errors.New("peer request refused")
					}
				}
			}
			if err == nil {
				t.Fatal("a failed durable return transition was accepted")
			}
			// A move still needs the returning host once its powered-off record is gone.
			member := memberRow(t, master, returning.State.HostID)
			if clusterHostPoweredOff(master, returning.State.HostID) || !clusterAuthorityReplicaAckRequired(member, clusterHostsPoweredOff(master), false) {
				t.Fatal("a failed clear still excused the returning host's replica acknowledgement")
			}
			saveClusterHostsPoweredOff = previous
			if _, err := probeClusterAuthority(context.Background(), returning, lab.origin[master.State.HostID], master.State.HostID, time.Second); err != nil {
				t.Fatalf("retrying the authenticated return = %v", err)
			}
			state, err := loadClusterVMs(master)
			if err != nil {
				t.Fatal(err)
			}
			if _, off := state.PoweredOff[returning.State.HostID]; off {
				t.Fatal("the retried return did not durably remove the powered-off record on the serving master")
			}
		})
	}
}

func TestReturningFormerMasterCannotUseRejoinMetadataToSkipReplica(t *testing.T) {
	lab := promotionLab(t, 1)
	oldMaster, promoted := lab.host("master-1"), lab.host("member-1")
	pushReplicas(t, oldMaster)
	lab.powerOff(oldMaster.State.HostID)
	if result := ExecuteClusterPromotion(context.Background(), promoted, promoteCommand("return-before-rejoin", promoted.State.HostID)); result.Status != "succeeded" {
		t.Fatalf("promotion = %+v", result)
	}
	lab.powerOn(oldMaster.State.HostID)
	markClusterAuthoritySuperseded(oldMaster)
	if _, err := probeClusterAuthority(context.Background(), oldMaster, lab.origin[promoted.State.HostID], promoted.State.HostID, time.Second); err != nil {
		t.Fatalf("returning host's authority request = %v", err)
	}
	if member := memberRow(t, promoted, oldMaster.State.HostID); !member.ReplicaAckExcluded {
		t.Fatal("the test did not retain the unreconciled host's rejoin metadata")
	}
	if clusterHostPoweredOff(promoted, oldMaster.State.HostID) {
		t.Fatal("the serving master retained its caller's powered-off proof")
	}
	lab.drop(oldMaster.State.HostID, "!"+clusterReplicaPath)
	if err := PushClusterAuthorityReplicas(context.Background(), promoted, time.Second); err == nil {
		t.Fatal("rejoin metadata excused a returning former master that refused the current replica")
	}
}

// Another VM can change after the last digest check in the push but before
// the master confirms the snapshot. The member must receive both changes.
func TestSnapshotReservationRepushesAfterConcurrentWrite(t *testing.T) {
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	spec := labSpec(labVMA, master.State.HostID)
	writeClusterVMSnapshotTestStorage(t, master)
	keepNoFileRecoveryRecords(t)
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, master.State.HostID))
	writeAppliedClusterVMSpec(t, master, spec)

	hold := holdClusterStorageAuthorityLease
	changed := false
	setAgentSeam(t, &holdClusterStorageAuthorityLease, func(ctx context.Context, s *Store) error {
		if s == master && !changed {
			changed = true
			writeClusterVMRecord(t, master, labOwnedVM(labVMB, master.State.HostID))
		}
		return hold(ctx, s)
	})
	cmd := protocol.Command{OperationID: "snapshot-overlap", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "overlap"}}
	reservation, err := ReserveClusterVMSnapshot(context.Background(), master, cmd, 1, strings.Repeat("a", 64), time.Now().UTC(), nil)
	if err != nil {
		t.Fatal(err)
	}
	replica := storedReplica(t, member)
	var records map[string]clusterVMRecord
	if replica == nil || !replica.Verified || json.Unmarshal(replica.Replica.VMs, &records) != nil {
		t.Fatal("member has no verified VM records")
	}
	if !changed || records[labVMB].VMID != labVMB || !reflect.DeepEqual(records[labVMA].PendingRecovery, &reservation) {
		t.Fatal("reservation returned without the member acknowledging both changes")
	}
}
