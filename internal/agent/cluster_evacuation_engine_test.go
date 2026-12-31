// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// evacuationLab is a move lab (real begin and drive over fake libvirt) whose master evacuates hosts.
func newEvacuationEngineLab(t *testing.T, members int, owner string, states map[string]string) *migrateLab {
	t.Helper()
	fakeLibvirtTLSHost(t)
	l := newMigrateLabOf(t, members, owner, states[labVMA])
	if state, ok := states[labVMB]; ok {
		record := labOwnedVM(labVMB, owner)
		record.State = state
		writeClusterVMRecord(t, l.master, record)
		libvirtState := "shut off"
		if state == "running" {
			libvirtState = "running"
			if err := l.libvirt.lock(owner, labVMB, "ey"); err != nil {
				t.Fatal(err)
			}
		}
		l.libvirt.set(owner, labVMB, libvirtState)
	}
	previous := pushClusterAuthorityReplicasAfterEvacuation
	pushClusterAuthorityReplicasAfterEvacuation = func(context.Context, *Store, time.Duration) error { return nil }
	previousMaintenance := pushClusterAuthorityReplicasAfterMaintenance
	pushClusterAuthorityReplicasAfterMaintenance = func(context.Context, *Store, time.Duration) error { return nil }
	t.Cleanup(func() {
		pushClusterAuthorityReplicasAfterEvacuation = previous
		pushClusterAuthorityReplicasAfterMaintenance = previousMaintenance
	})
	return l
}

// advanceUntil runs the engine's pass until done holds; live transfers settle in the background.
func (l *migrateLab) advanceUntil(what string, done func(map[string]clusterVMRecord) bool) map[string]clusterVMRecord {
	l.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		AdvanceClusterEvacuations(context.Background(), l.master)
		if records := clusterVMRecords(l.t, l.master); done(records) {
			return records
		}
	}
	l.t.Fatalf("%s never happened: %+v", what, clusterVMRecords(l.t, l.master))
	return nil
}

func (l *migrateLab) maintenance(host string) bool {
	l.t.Helper()
	return memberRow(l.t, l.master, host).Maintenance
}

func (l *migrateLab) evacuationCommand(requestID, host string, request protocol.ClusterEvacuationRequest) protocol.Command {
	return protocol.Command{OperationID: "op-" + requestID, Kind: "cluster-evacuate", Cluster: &protocol.ClusterCommand{
		RequestID: requestID, Action: "evacuate", Membership: protocol.ClusterMembership{MasterHostID: "master-1"}, MemberHostID: host, Evacuation: &request}}
}

// A running and a stopped VM on shared storage leave the host one move at a time, to different hosts
// by load; the host ends up in maintenance mode, and Return puts both back and ends it.
func TestEvacuationMovesVMsAwayAndReturnsThem(t *testing.T) {
	l := newEvacuationEngineLab(t, 2, "member-1", map[string]string{labVMA: "running", labVMB: "stopped"})
	if err := evacuateCluster(context.Background(), l.master, "member-1", "evac-1"); err != nil {
		t.Fatal(err)
	}
	if !l.maintenance("member-1") {
		t.Fatal("the evacuated host is not in maintenance mode")
	}
	records := clusterVMRecords(t, l.master)
	for _, id := range []string{labVMA, labVMB} {
		if ob := records[id].Evacuation; ob == nil || ob.OriginHostID != "member-1" || ob.ID != "evac-1" {
			t.Fatalf("VM %s has no obligation before its first move: %+v", id, records[id].Evacuation)
		}
	}
	if !records[labVMA].Evacuation.WasRunning || records[labVMB].Evacuation.WasRunning {
		t.Fatal("the obligation did not record which VM was running")
	}
	records = l.advanceUntil("both VMs moved", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].HostID != "member-1" && r[labVMB].HostID != "member-1" && r[labVMA].PendingMigration == nil && r[labVMB].PendingMigration == nil
	})
	if records[labVMA].HostID == records[labVMB].HostID {
		t.Fatalf("both VMs went to %s", records[labVMA].HostID)
	}
	if records[labVMA].State != "running" || l.libvirt.state(records[labVMA].HostID, labVMA) != "running" {
		t.Fatalf("the running VM did not keep running: %+v", records[labVMA])
	}
	l.advanceUntil("settled obligations", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].Evacuation != nil && r[labVMA].Evacuation.ToHostID == r[labVMA].HostID && r[labVMB].Evacuation != nil && r[labVMB].Evacuation.ToHostID == r[labVMB].HostID
	})
	status := clusterEvacuationStatus(clusterVMRecords(t, l.master))
	if len(status) != 1 || status[0].HostID != "member-1" || status[0].State != protocol.ClusterEvacuationDone || len(status[0].VMs) != 2 {
		t.Fatalf("status = %+v", status)
	}
	// Return refuses while maintenance mode is on, unless it is asked to end it.
	if err := returnCluster(context.Background(), l.master, "member-1", "ret-1", false); err == nil || !strings.Contains(err.Error(), "maintenance mode") {
		t.Fatalf("return in maintenance = %v", err)
	}
	if err := returnCluster(context.Background(), l.master, "member-1", "ret-1", true); err != nil {
		t.Fatal(err)
	}
	if l.maintenance("member-1") {
		t.Fatal("return did not end maintenance mode")
	}
	records = l.advanceUntil("both VMs back", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].HostID == "member-1" && r[labVMB].HostID == "member-1" && r[labVMA].PendingMigration == nil && r[labVMB].PendingMigration == nil
	})
	l.advanceUntil("obligations cleared", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].Evacuation == nil && r[labVMB].Evacuation == nil
	})
	if records[labVMA].State != "running" || records[labVMB].State != "stopped" {
		t.Fatalf("the VMs did not come back in their old states: %+v %+v", records[labVMA].State, records[labVMB].State)
	}
	if status = clusterEvacuationStatus(clusterVMRecords(t, l.master)); len(status) != 0 {
		t.Fatalf("a finished return is still reported: %+v", status)
	}
}

// A target that refuses the VM is skipped: the next host takes it, and the refusal is not kept.
func TestEvacuationTriesTheNextTargetAfterARefusal(t *testing.T) {
	l := newEvacuationEngineLab(t, 2, "member-1", map[string]string{labVMA: "stopped"})
	l.libvirt.fail["master-1:admit"] = errors.New("target placement refused: the host cannot keep the VM's dedicated memory")
	if err := evacuateCluster(context.Background(), l.master, "member-1", "evac-2"); err != nil {
		t.Fatal(err)
	}
	records := l.advanceUntil("the VM moved", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].HostID != "member-1" && r[labVMA].PendingMigration == nil
	})
	if records[labVMA].HostID != "member-2" || l.libvirt.called("master-1:admit") == 0 {
		t.Fatalf("VM on %s; calls %v", records[labVMA].HostID, l.libvirt.calls)
	}
}

// A VM no host accepts is reported with Core's reason and left running; the evacuation waits for the
// operator, and a new request retries it once the cause is gone. Nothing is ever shut down.
func TestEvacuationBlocksAVMNoHostAcceptsAndNeverStopsIt(t *testing.T) {
	l := newEvacuationEngineLab(t, 1, "master-1", map[string]string{labVMA: "running"})
	l.libvirt.fail["member-1:admit"] = errors.New("target placement refused: the host cannot keep the VM's dedicated memory")
	if err := evacuateCluster(context.Background(), l.master, "master-1", "evac-3"); err != nil {
		t.Fatal(err)
	}
	records := l.advanceUntil("the VM blocked", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].Evacuation != nil && r[labVMA].Evacuation.Blocked != ""
	})
	if !strings.Contains(records[labVMA].Evacuation.Blocked, "dedicated memory") || records[labVMA].HostID != "master-1" || l.libvirt.state("master-1", labVMA) != "running" {
		t.Fatalf("blocked record = %+v", records[labVMA])
	}
	// The master recorded, with the failed move, that the target refused it: nothing parses its text.
	if last := records[labVMA].LastMigration; last == nil || last.Status != "failed" || !last.TargetRefused {
		t.Fatalf("last move = %+v, want a failed move recorded as the target's refusal", last)
	}
	status := clusterEvacuationStatus(records)
	if len(status) != 1 || status[0].State != protocol.ClusterEvacuationNeedsAttention || !strings.Contains(status[0].Message, "Nothing was shut down.") {
		t.Fatalf("status = %+v", status)
	}
	// The engine leaves a blocked VM alone: more passes change nothing.
	calls := l.libvirt.called("member-1:admit")
	AdvanceClusterEvacuations(context.Background(), l.master)
	if l.libvirt.called("member-1:admit") != calls {
		t.Fatal("the engine kept trying a blocked VM")
	}
	delete(l.libvirt.fail, "member-1:admit")
	if err := evacuateCluster(context.Background(), l.master, "master-1", "evac-3-again"); err != nil {
		t.Fatal(err)
	}
	l.advanceUntil("the VM moved after the retry", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].HostID == "member-1" && r[labVMA].PendingMigration == nil
	})
}

// A stopped VM that no host accepts is not touched by the host's restart: it stays and is listed,
// and the evacuation does not wait for the operator on its account.
func TestEvacuationLeavesAStoppedVMNoHostAcceptsWhereItIs(t *testing.T) {
	l := newEvacuationEngineLab(t, 1, "master-1", map[string]string{labVMA: "stopped"})
	l.libvirt.fail["member-1:admit"] = errors.New("target placement refused: the host cannot keep the VM's dedicated memory")
	if err := evacuateCluster(context.Background(), l.master, "master-1", "evac-3s"); err != nil {
		t.Fatal(err)
	}
	records := l.advanceUntil("the VM stays", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].Evacuation != nil && r[labVMA].Evacuation.Stays != ""
	})
	ob := records[labVMA].Evacuation
	if !strings.Contains(ob.Stays, "dedicated memory") || ob.Blocked != "" || records[labVMA].HostID != "master-1" || l.libvirt.state("master-1", labVMA) != "shut off" {
		t.Fatalf("stopped VM = %+v on %s", ob, records[labVMA].HostID)
	}
	status := clusterEvacuationStatus(records)
	if len(status) != 1 || status[0].State != protocol.ClusterEvacuationDone || status[0].VMs[0].State != protocol.ClusterEvacuationVMStays {
		t.Fatalf("a staying VM held the evacuation: %+v", status)
	}
}

// A pass that is cut short leaves the move recorded under the engine's operation ID; the next pass
// drives that same move and no second one is begun.
func TestEvacuationResumesAnInterruptedMoveWithoutDuplicating(t *testing.T) {
	l := newEvacuationEngineLab(t, 1, "master-1", map[string]string{labVMA: "stopped"})
	if err := evacuateCluster(context.Background(), l.master, "master-1", "evac-4"); err != nil {
		t.Fatal(err)
	}
	l.drop("member-1", clusterVMMigratePath)
	AdvanceClusterEvacuations(context.Background(), l.master)
	record := l.record()
	op := evacuationOperationID(record.Evacuation, labVMA)
	if record.PendingMigration == nil || record.PendingMigration.OperationID != op || record.HostID != "master-1" {
		t.Fatalf("interrupted record = %+v", record)
	}
	l.drop("member-1", "")
	l.advanceUntil("the move finished", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].HostID == "member-1" && r[labVMA].PendingMigration == nil
	})
	record = l.record()
	if record.LastMigration == nil || record.LastMigration.OperationID != op || record.Evacuation.Attempt != 0 || len(record.Evacuation.Refused) != 0 {
		t.Fatalf("the move was begun again: %+v / %+v", record.LastMigration, record.Evacuation)
	}
}

// Cancel releases the VMs that did not move and leaves the moved ones owed back.
func TestEvacuationCancelReleasesWhatDidNotMove(t *testing.T) {
	l := newEvacuationEngineLab(t, 1, "master-1", map[string]string{labVMA: "stopped", labVMB: "stopped"})
	if err := evacuateCluster(context.Background(), l.master, "master-1", "evac-5"); err != nil {
		t.Fatal(err)
	}
	if err := cancelClusterEvacuation(context.Background(), l.master, "master-1"); err != nil {
		t.Fatal(err)
	}
	for id, record := range clusterVMRecords(t, l.master) {
		if record.Evacuation != nil || record.HostID != "master-1" {
			t.Fatalf("VM %s kept an obligation or moved after cancel: %+v", id, record)
		}
	}
	if err := evacuateCluster(context.Background(), l.master, "master-1", "evac-5b"); err != nil {
		t.Fatal(err)
	}
	l.advanceUntil("both moved", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].HostID == "member-1" && r[labVMB].HostID == "member-1" && r[labVMA].PendingMigration == nil && r[labVMB].PendingMigration == nil
	})
	if err := cancelClusterEvacuation(context.Background(), l.master, "master-1"); err != nil {
		t.Fatal(err)
	}
	for id, record := range clusterVMRecords(t, l.master) {
		if record.Evacuation == nil || record.HostID != "member-1" {
			t.Fatalf("VM %s lost its return obligation on cancel: %+v", id, record)
		}
	}
}

// The obligation is part of the VM record the authority replica carries, so a promoted master that
// adopts the records finds it and continues.
func TestEvacuationObligationRidesTheReplica(t *testing.T) {
	l := newEvacuationEngineLab(t, 1, "master-1", map[string]string{labVMA: "stopped"})
	if err := evacuateCluster(context.Background(), l.master, "master-1", "evac-6"); err != nil {
		t.Fatal(err)
	}
	raw, err := clusterReplicaVMs(l.master)
	if err != nil {
		t.Fatal(err)
	}
	var adopted map[string]clusterVMRecord
	if err = json.Unmarshal(raw, &adopted); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(clusterVMRecords(t, l.master)[labVMA].Evacuation)
	got, _ := json.Marshal(adopted[labVMA].Evacuation)
	if adopted[labVMA].Evacuation == nil || string(want) != string(got) {
		t.Fatalf("the replica carries %s, want %s", got, want)
	}
	if status := clusterEvacuationStatus(adopted); len(status) != 1 || status[0].HostID != "master-1" {
		t.Fatalf("a promoted master would report %+v", status)
	}
}

// What a host would do, before anyone confirms: a movable VM gets a target, a stopped VM whose disk only
// its host reaches stays with the reason, and nothing is recorded.
func TestEvacuationPreviewPlansWithoutRecording(t *testing.T) {
	l := newEvacuationEngineLab(t, 2, "master-1", map[string]string{labVMA: "stopped"})
	local := labOwnedVM(labVMB, "master-1")
	local.Spec.Disks[0].StorageID = "local-disk"
	writeClusterVMRecord(t, l.master, local)
	preview, err := clusterEvacuationPreview(context.Background(), l.master, "master-1")
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]protocol.ClusterEvacuationVM{}
	for _, vm := range preview.VMs {
		states[vm.VMID] = vm
	}
	if a := states[labVMA]; a.State != protocol.ClusterEvacuationVMPending || a.TargetHostID == "" || a.TargetHostID == "master-1" {
		t.Fatalf("movable VM = %+v", a)
	}
	if b := states[labVMB]; b.State != protocol.ClusterEvacuationVMStays || !strings.Contains(b.Reason, "stays here") {
		t.Fatalf("local-disk VM = %+v", b)
	}
	for id, record := range clusterVMRecords(t, l.master) {
		if record.Evacuation != nil {
			t.Fatalf("the preview recorded an obligation on %s", id)
		}
	}
	if l.maintenance("master-1") {
		t.Fatal("the preview changed maintenance mode")
	}
	// The brokered form answers the same plan, and only for the master it addresses.
	result := ExecuteClusterEvacuationPreview(context.Background(), l.master, protocol.ClusterRequest{RequestID: "preview-1", ClusterID: "cluster-1", HostID: "master-1", Action: protocol.ClusterEvacuationPreviewAction, MemberHostID: "master-1"})
	if result.Status != "succeeded" || result.Evacuation == nil || len(result.Evacuation.VMs) != 2 {
		t.Fatalf("brokered preview = %+v", result)
	}
	result = ExecuteClusterEvacuationPreview(context.Background(), l.master, protocol.ClusterRequest{RequestID: "preview-2", ClusterID: "cluster-1", HostID: "member-1", Action: protocol.ClusterEvacuationPreviewAction, MemberHostID: "master-1"})
	if result.Status != "failed" {
		t.Fatalf("a preview for another master = %+v", result)
	}
}

// The command refuses in Core's words: not the master, no such member, a rollout in progress, and a
// return while maintenance mode is still on.
func TestExecuteClusterEvacuateRefusals(t *testing.T) {
	l := newEvacuationEngineLab(t, 1, "member-1", map[string]string{labVMA: "stopped"})
	ctx := context.Background()
	evacuate := protocol.ClusterEvacuationRequest{Action: protocol.ClusterEvacuationEvacuate}
	notMaster := l.evacuationCommand("r1", "member-1", evacuate)
	notMaster.Cluster.Membership.MasterHostID = "member-1"
	for name, tc := range map[string]struct {
		store *Store
		cmd   protocol.Command
		want  string
	}{
		"not the master":  {l.member, notMaster, "performed by the cluster master"},
		"no such member":  {l.master, l.evacuationCommand("r2", "member-9", evacuate), "no such member of this cluster"},
		"no request":      {l.master, protocol.Command{OperationID: "op-r3", Kind: "cluster-evacuate"}, "carries no evacuation request"},
		"return in drain": {l.master, l.evacuationCommand("r4", "member-1", protocol.ClusterEvacuationRequest{Action: protocol.ClusterEvacuationReturn}), ""},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.want == "" {
				// The host is not in maintenance mode, so a return is simply nothing to do.
				if result := ExecuteClusterEvacuate(ctx, tc.store, tc.cmd); result.Status != "succeeded" {
					t.Fatalf("result = %+v", result)
				}
				return
			}
			if result := ExecuteClusterEvacuate(ctx, tc.store, tc.cmd); result.Status != "failed" || !strings.Contains(result.Error, tc.want) {
				t.Fatalf("result = %+v, want %q", result, tc.want)
			}
		})
	}
	if result := ExecuteClusterEvacuate(ctx, l.master, l.evacuationCommand("r5", "member-1", evacuate)); result.Status != "succeeded" || !l.maintenance("member-1") {
		t.Fatalf("evacuate = %+v", result)
	}
	// A repeat of the same request is a success and changes nothing.
	before := clusterVMRecords(t, l.master)[labVMA].Evacuation
	if result := ExecuteClusterEvacuate(ctx, l.master, l.evacuationCommand("r5", "member-1", evacuate)); result.Status != "succeeded" {
		t.Fatalf("repeat = %+v", result)
	}
	if after := clusterVMRecords(t, l.master)[labVMA].Evacuation; after == nil || after.ID != before.ID || after.Attempt != before.Attempt {
		t.Fatalf("a repeat changed the obligation: %+v -> %+v", before, after)
	}
	if result := ExecuteClusterEvacuate(ctx, l.master, l.evacuationCommand("r6", "member-1", protocol.ClusterEvacuationRequest{Action: protocol.ClusterEvacuationReturn})); result.Status != "failed" || !strings.Contains(result.Error, "maintenance mode") {
		t.Fatalf("return in maintenance mode = %+v", result)
	}
	// A rollout owns maintenance mode and the host's VMs: no evacuation while one is active.
	now := time.Now().UTC()
	rollout := &protocol.ClusterUpdateRollout{ID: "ru-1", ClusterID: "cluster-1", Sequence: 2, RunningVMs: "refuse", State: protocol.ClusterUpdateRunning, Phase: "hosts", CreatedAt: now, UpdatedAt: now}
	if err := saveClusterUpdate(l.master, rollout); err != nil {
		t.Fatal(err)
	}
	if result := ExecuteClusterEvacuate(ctx, l.master, l.evacuationCommand("r7", "member-1", protocol.ClusterEvacuationRequest{Action: protocol.ClusterEvacuationCancel})); result.Status != "failed" || !strings.Contains(result.Error, "cluster update is running") {
		t.Fatalf("evacuation during a rollout = %+v", result)
	}
}

// A VM on a network that only its own host has (a host-local registration, which no other host knows)
// cannot go anywhere. A running one is blocked in the preview and the run alike, in the same plain
// words, and left running; a stopped one is not touched by the host's restart, so it stays and is listed.
func TestEvacuationHandlesAVMOnAHostLocalNetwork(t *testing.T) {
	for _, state := range []string{"running", "stopped"} {
		t.Run(state, func(t *testing.T) {
			l := newEvacuationEngineLab(t, 2, "master-1", map[string]string{labVMA: state})
			record := l.record()
			record.Spec.NICs = []protocol.VMNIC{{NetworkID: "net-local", Model: "virtio"}}
			writeClusterVMRecord(t, l.master, record)
			clusterVMMu.Lock()
			saved, err := loadClusterVMs(l.master)
			if err == nil {
				saved.Inventory["master-1"] = clusterVMInventory{HostID: "master-1", Networks: []protocol.NetworkRegistration{{ID: "net-local", ClusterID: "cluster-1", HostID: "master-1", Name: "nex2", Kind: "bridge"}}}
				err = saveClusterVMs(l.master, saved)
			}
			clusterVMMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			label := "master-1"
			if hostname := memberRow(t, l.master, "master-1").Hostname; hostname != "" {
				label = hostname
			}
			reason := record.Spec.Name + " uses network nex2, which exists only on " + label
			wantState, want := protocol.ClusterEvacuationVMBlocked, reason
			if state == "stopped" {
				wantState, want = protocol.ClusterEvacuationVMStays, "This stopped VM stays here: "+reason
			}
			preview, err := clusterEvacuationPreview(context.Background(), l.master, "master-1")
			if err != nil || len(preview.VMs) != 1 || preview.VMs[0].State != wantState || preview.VMs[0].Reason != want {
				t.Fatalf("preview = %+v, %v; want %s with %q", preview.VMs, err, wantState, want)
			}
			if err = evacuateCluster(context.Background(), l.master, "master-1", "evac-local"); err != nil {
				t.Fatal(err)
			}
			if state == "stopped" {
				AdvanceClusterEvacuations(context.Background(), l.master)
				got := l.record()
				if ob := got.Evacuation; ob == nil || ob.Stays != want || ob.Blocked != "" || got.HostID != "master-1" {
					t.Fatalf("stopped VM = %+v", got.Evacuation)
				}
				if status := clusterEvacuationStatus(clusterVMRecords(t, l.master)); len(status) != 1 || status[0].State == protocol.ClusterEvacuationNeedsAttention || status[0].VMs[0].State != protocol.ClusterEvacuationVMStays {
					t.Fatalf("a staying VM held the evacuation: %+v", status)
				}
			} else {
				records := l.advanceUntil("the VM blocked", func(r map[string]clusterVMRecord) bool {
					return r[labVMA].Evacuation != nil && r[labVMA].Evacuation.Blocked != ""
				})
				if records[labVMA].Evacuation.Blocked != want || records[labVMA].HostID != "master-1" {
					t.Fatalf("blocked = %q on %s", records[labVMA].Evacuation.Blocked, records[labVMA].HostID)
				}
			}
			if l.libvirt.called("member-1:admit") != 0 || l.libvirt.called("member-2:admit") != 0 {
				t.Fatalf("a host was asked about a VM that cannot go: %v", l.libvirt.calls)
			}
		})
	}
}

// A refusal about the VM or the moment (here a start still settling) is nobody's fault: no host is
// blamed, the VM is not blocked, and the move goes ahead once the cause has passed.
func TestEvacuationWaitsOutAVMLevelRefusal(t *testing.T) {
	l := newEvacuationEngineLab(t, 2, "master-1", map[string]string{labVMA: "stopped"})
	record := l.record()
	record.PendingStartOperationID = "op-start"
	writeClusterVMRecord(t, l.master, record)
	if err := evacuateCluster(context.Background(), l.master, "master-1", "evac-wait"); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		AdvanceClusterEvacuations(context.Background(), l.master)
	}
	got := l.record()
	if ob := got.Evacuation; ob == nil || ob.Blocked != "" || len(ob.Refused) != 0 || !strings.Contains(ob.Waiting, "is starting") || got.HostID != "master-1" {
		t.Fatalf("a transient refusal was held against hosts: %+v", got.Evacuation)
	}
	if status := clusterEvacuationStatus(clusterVMRecords(t, l.master)); len(status) != 1 || status[0].State != protocol.ClusterEvacuationMoving {
		t.Fatalf("status = %+v", status)
	}
	got.PendingStartOperationID = ""
	writeClusterVMRecord(t, l.master, got)
	l.advanceUntil("the VM moved", func(r map[string]clusterVMRecord) bool {
		return r[labVMA].HostID != "master-1" && r[labVMA].PendingMigration == nil
	})
}

// Cancel on a VM that is already home drops its obligation, whichever way it pointed, and does not
// turn a return into an evacuation that would move the VM away again.
func TestEvacuationCancelOfAVMAlreadyHomeDropsTheObligation(t *testing.T) {
	l := newEvacuationEngineLab(t, 1, "master-1", map[string]string{labVMA: "stopped"})
	record := l.record()
	record.Evacuation = &clusterVMEvacuation{ID: "ret-9", OriginHostID: "master-1", Returning: true, ToHostID: "master-1"}
	writeClusterVMRecord(t, l.master, record)
	if err := cancelClusterEvacuation(context.Background(), l.master, "master-1"); err != nil {
		t.Fatal(err)
	}
	AdvanceClusterEvacuations(context.Background(), l.master)
	if got := l.record(); got.Evacuation != nil || got.HostID != "master-1" || got.PendingMigration != nil {
		t.Fatalf("a returned VM was disturbed by cancel: %+v", got)
	}
}

// The status says which way the VMs are going, so a client offers Return, not Evacuate, to try again.
func TestEvacuationStatusReportsTheDirection(t *testing.T) {
	spec := protocol.VMCreateSpec{Name: "web"}
	back := map[string]clusterVMRecord{"a": {VMID: "a", HostID: "member-2", Spec: spec, Evacuation: &clusterVMEvacuation{OriginHostID: "member-1", Returning: true, Blocked: "it is full"}}}
	got := clusterEvacuationStatus(back)
	if len(got) != 1 || got[0].State != protocol.ClusterEvacuationNeedsAttention || !got[0].Returning {
		t.Fatalf("a stuck return = %+v", got)
	}
	away := map[string]clusterVMRecord{"a": {VMID: "a", HostID: "member-1", Spec: spec, Evacuation: &clusterVMEvacuation{OriginHostID: "member-1", Blocked: "no host"}}}
	if got = clusterEvacuationStatus(away); len(got) != 1 || got[0].Returning {
		t.Fatalf("a stuck evacuation = %+v", got)
	}
}

func TestEvacuationRearmRefreshesOriginEligibility(t *testing.T) {
	for _, state := range []string{"running", "stopped"} {
		t.Run(state, func(t *testing.T) {
			l := newEvacuationEngineLab(t, 2, "member-1", map[string]string{labVMA: state, labVMB: "stopped"})
			a := clusterVMRecords(t, l.master)[labVMA]
			a.Evacuation = &clusterVMEvacuation{ID: "old", OriginHostID: "member-1", Stays: "old blocker"}
			writeClusterVMRecord(t, l.master, a)
			b := clusterVMRecords(t, l.master)[labVMB]
			b.HostID = "master-1"
			b.Evacuation = &clusterVMEvacuation{ID: "old", OriginHostID: "member-1", WasRunning: true, ToHostID: "master-1"}
			writeClusterVMRecord(t, l.master, b)
			if err := evacuateCluster(context.Background(), l.master, "member-1", "new"); err != nil {
				t.Fatal(err)
			}
			records := clusterVMRecords(t, l.master)
			if ob := records[labVMA].Evacuation; ob.Stays != "" || ob.WasRunning != (state == "running") {
				t.Fatalf("stale eligibility: %+v", ob)
			}
			if ob := records[labVMB].Evacuation; !ob.WasRunning || ob.ToHostID != "master-1" || ob.OriginHostID != "member-1" {
				t.Fatalf("lost return obligation: %+v", ob)
			}
		})
	}
}

// A VM a host other than its owner reports running (it ran it while cut off during a move or a
// master change) is neither moved nor evacuated: either would check only the owner and settle the
// record stopped over that copy.
func TestAVMRunningOnAnotherHostIsNeitherMovedNorEvacuated(t *testing.T) {
	l := newEvacuationEngineLab(t, 2, "master-1", map[string]string{labVMA: "stopped"})
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	owned := l.record().Spec
	copied := owned
	copied.HostID = "member-1"
	for _, inv := range []clusterVMInventory{
		{HostID: "master-1", VMs: []protocol.VMCreateSpec{owned}, Observed: map[string]string{labVMA: "shut off"}},
		{HostID: "member-1", VMs: []protocol.VMCreateSpec{copied}, Observed: map[string]string{labVMA: "running"}},
		{HostID: "member-2", VMs: []protocol.VMCreateSpec{}, Observed: map[string]string{}},
	} {
		inv.Generation, inv.Storage, inv.ObservedAt = membership.Generation, map[string]protocol.StorageIdentity{}, time.Now().UTC()
		if err := recordClusterVMInventory(l.master, membership, inv); err != nil {
			t.Fatalf("inventory of %s: %v", inv.HostID, err)
		}
	}
	if state := l.record().State; state != "unknown" {
		t.Fatalf("record state with a copy running elsewhere = %q", state)
	}
	const refusal = "reported running on a host other than its owner"
	if result := l.move("op-move", "member-2"); result.Status == "succeeded" || !strings.Contains(result.Error, refusal) {
		t.Fatalf("move = %+v", result)
	}
	preview, err := clusterEvacuationPreview(context.Background(), l.master, "master-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.VMs) != 1 || preview.VMs[0].State == protocol.ClusterEvacuationVMPending || !strings.Contains(preview.VMs[0].Reason, refusal) {
		t.Fatalf("evacuation preview = %+v", preview.VMs)
	}
	if got := l.record(); got.HostID != "master-1" || got.State != "unknown" || got.PendingMigration != nil {
		t.Fatalf("record after the refusals = %+v", got)
	}
}
