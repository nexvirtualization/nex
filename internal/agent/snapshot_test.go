// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func writeSnapshotTestVMJournal(t *testing.T, s *Store, vm *protocol.VMCreateSpec) {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm},
		"result":  protocol.Result{OperationID: "create-1", Status: "succeeded"},
		"stage":   "defined",
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "create-1.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

// A host asked to snapshot a VM another host runs names that host instead of failing vaguely.
func TestLocalSnapshotAdmissionNamesTheVMsHost(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	spec := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "member-1")
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: "member-1", State: "stopped", Spec: *spec})
	got := acceptSnapshotRequest(context.Background(), master, SnapshotRequest{VMID: spec.ID, Command: &protocol.Command{
		OperationID: "snapshot-1", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{Name: "Before update"},
	}})
	want := "Shared guest runs on " + memberHostName(master, "member-1") + "; send the request to that host"
	if !errors.Is(got.Err, ErrSnapshotElsewhere) || errors.Is(got.Err, ErrSnapshotConflict) || got.Err.Error() != want || strings.Contains(want, "member-1") {
		t.Fatalf("snapshot of a VM on another host = %#v, want %q", got, want)
	}
}

func TestLocalSnapshotAdmissionPersistsExactRequestAndScopesReplay(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	writeSnapshotTestVMJournal(t, s, vm)
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	request := SnapshotRequest{VMID: vm.ID, Command: &protocol.Command{
		OperationID: "snapshot-1", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{Name: "Before update"},
	}}
	response := acceptSnapshotRequest(context.Background(), s, request)
	if response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("admission: %#v", response)
	}
	data, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved State
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	entry := saved.Journal["snapshot-1"]
	if entry.Order == 0 || entry.Command == nil || entry.Command.VM == nil || entry.Command.VM.ID != vm.ID || entry.Command.Snapshot.Name != "Before update" || entry.Status != "pending" {
		t.Fatalf("acknowledged without exact durable command: %#v", entry)
	}
	s.State = saved
	// An exact retry uses the retained spec even after the live definition is gone.
	if err := os.Remove(filepath.Join(dir, "create-1.json")); err != nil {
		t.Fatal(err)
	}
	if got := acceptSnapshotRequest(context.Background(), s, request); got.Err != nil || got.Result.OperationID != "snapshot-1" {
		t.Fatalf("exact replay: %#v", got)
	}
	if s.State.Journal["snapshot-1"].Order != entry.Order {
		t.Fatal("exact replay after state reload changed the durable operation order")
	}
	request.Command.Snapshot.Name = "Different intent"
	if got := acceptSnapshotRequest(context.Background(), s, request); !errors.Is(got.Err, ErrSnapshotConflict) ||
		got.Err.Error() != "operation ID snapshot-1 was already used for a different request; use a new ID" {
		t.Fatalf("changed intent replay: %#v", got)
	}
	lookup := SnapshotRequest{VMID: vm.ID, OperationID: "snapshot-1"}
	if got := acceptSnapshotRequest(context.Background(), s, lookup); got.Err != nil || got.Result.Status != "pending" {
		t.Fatalf("retained operation lookup: %#v", got)
	}
	lookup.VMID = "22222222-2222-4222-8222-222222222222"
	if got := acceptSnapshotRequest(context.Background(), s, lookup); !errors.Is(got.Err, ErrSnapshotNotFound) {
		t.Fatalf("cross-VM lookup: %#v", got)
	}
	entry = s.State.Journal["snapshot-1"]
	entry.Status = "needs_attention"
	s.State.Journal["snapshot-1"] = entry
	request.Command.OperationID = "snapshot-2"
	if got := acceptSnapshotRequest(context.Background(), s, request); !errors.Is(got.Err, ErrSnapshotConflict) {
		t.Fatalf("new operation bypassed unresolved snapshot: %#v", got)
	}
	request.Command.OperationID = "snapshot-1"
	request.Command.Snapshot.Name = "Before update"
	if got := acceptSnapshotRequest(context.Background(), s, request); got.Err != nil || got.Result.Status != "pending" {
		t.Fatalf("exact reconciliation request: %#v", got)
	}
}

// A clone of a VM's current state names the point it will take, which does not exist yet: the
// VM's own Core admits it without looking the point up.
func TestLocalCloneOfTheCurrentStateIsAdmittedBeforeItsPointExists(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	writeSnapshotTestVMJournal(t, s, vm)
	clone := &protocol.SnapshotCloneRequest{NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "copy", StorageID: "storage-1", FromCurrent: true}
	request := SnapshotRequest{VMID: vm.ID, Command: &protocol.Command{OperationID: "clone-op-1", Kind: "snapshot-clone",
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "clone-" + clone.NewVMID, Clone: clone}}}
	if got := acceptSnapshotRequest(context.Background(), s, request); got.Err != nil || got.Result == nil || got.Result.Status != "pending" {
		t.Fatalf("clone of the current state = %#v", got)
	}
	if entry := s.State.Journal["clone-op-1"]; entry.Command == nil || entry.Command.VM == nil || entry.Command.VM.ID != vm.ID || !cloneCurrent(*entry.Command) {
		t.Fatalf("journal entry = %#v", entry)
	}
}

func TestLocalSnapshotRevertAdmissionCapturesCatalogTargetAndExactReplay(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	writeSnapshotTestVMJournal(t, s, vm)
	if err := clusterVMLocal(s, vm.ID, "define", nil, true, vm, nil); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vm.ID]
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-001", "snapshot-create", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	target := snapshotDescriptorForTest(reservation, "before-update", "known good")
	record.Snapshots = []protocol.ClusterVMSnapshot{target}
	state.VMs[vm.ID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	missing := SnapshotRequest{VMID: vm.ID, Command: &protocol.Command{
		OperationID: "revert-missing", Kind: "snapshot-revert", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snapshot-missing"},
	}}
	if got := acceptSnapshotRequest(context.Background(), s, missing); !errors.Is(got.Err, ErrSnapshotTargetNotFound) {
		t.Fatalf("unknown target snapshot: %#v", got)
	}
	request := SnapshotRequest{VMID: vm.ID, Command: &protocol.Command{
		OperationID: "revert-001", Kind: "snapshot-revert", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID},
	}}
	accepted := acceptSnapshotRequest(context.Background(), s, request)
	if accepted.Err != nil || accepted.Result == nil || accepted.Result.Status != "pending" {
		t.Fatalf("revert admission: %#v", accepted)
	}
	entry := s.State.Journal[request.Command.OperationID]
	if entry.Order == 0 || entry.Command == nil || entry.Command.VM == nil || entry.Command.VM.ID != vm.ID ||
		entry.Command.Snapshot == nil || entry.Command.Snapshot.SnapshotID != target.ID || entry.Command.Snapshot.Target == nil ||
		!reflect.DeepEqual(*entry.Command.Snapshot.Target, target) || entry.Status != "pending" {
		t.Fatalf("accepted revert did not persist current VM and exact catalog descriptor: %#v", entry)
	}
	request.Command.Snapshot.SnapshotID = "snapshot-unknown"
	if got := acceptSnapshotRequest(context.Background(), s, request); !errors.Is(got.Err, ErrSnapshotConflict) {
		t.Fatalf("same revert operation ID changed target: %#v", got)
	}
	request.Command.Snapshot.SnapshotID = request.Command.OperationID
	if got := acceptSnapshotRequest(context.Background(), s, request); !errors.Is(got.Err, ErrSnapshotConflict) {
		t.Fatalf("same revert operation ID changed target to itself: %#v", got)
	}
	request.Command.Snapshot.SnapshotID = target.ID
	if got := acceptSnapshotRequest(context.Background(), s, request); got.Err != nil || got.Result == nil || got.Result.OperationID != request.Command.OperationID {
		t.Fatalf("exact durable revert retry: %#v", got)
	}
	lookup := SnapshotRequest{VMID: vm.ID, OperationID: request.Command.OperationID}
	if got := acceptSnapshotRequest(context.Background(), s, lookup); got.Err != nil || got.Result == nil || got.Result.Status != "pending" {
		t.Fatalf("revert status lookup: %#v", got)
	}
	lookup.VMID = "22222222-2222-4222-8222-222222222222"
	if got := acceptSnapshotRequest(context.Background(), s, lookup); !errors.Is(got.Err, ErrSnapshotNotFound) {
		t.Fatalf("cross-VM revert status lookup: %#v", got)
	}
	if got := acceptSnapshotRequest(context.Background(), s, SnapshotRequest{VMID: vm.ID, Command: &protocol.Command{
		OperationID: target.ID, Kind: "snapshot-revert", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID},
	}}); !errors.Is(got.Err, ErrSnapshotInvalid) {
		t.Fatalf("operation ID reused as target ID: %#v", got)
	}
	newRequest := SnapshotRequest{VMID: vm.ID, Command: &protocol.Command{
		OperationID: "revert-003", Kind: "snapshot-revert", Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID},
	}}
	if got := acceptSnapshotRequest(context.Background(), s, newRequest); !errors.Is(got.Err, ErrSnapshotConflict) {
		t.Fatalf("second revert bypassed unresolved first revert: %#v", got)
	}
	entry = s.State.Journal[request.Command.OperationID]
	entry.Status, entry.Error = "needs_attention", "native state uncertain"
	s.State.Journal[request.Command.OperationID] = entry
	if got := acceptSnapshotRequest(context.Background(), s, request); got.Err != nil || got.Result == nil || got.Result.Status != "pending" {
		t.Fatalf("exact unresolved revert did not re-enter observation: %#v", got)
	}
	if !s.State.Journal[request.Command.OperationID].RequestedAt.Equal(entry.RequestedAt) || s.State.Journal[request.Command.OperationID].Order != entry.Order {
		t.Fatal("revert retry changed its durable acceptance order")
	}
}

func TestSnapshotBackgroundDispatchLeavesEmergencyAndUnrelatedControlAvailable(t *testing.T) {
	s := testStore(t)
	snapshot := protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: &protocol.VMCreateSpec{ID: "vm-1"}, Snapshot: &protocol.VMSnapshotRequest{Name: "Before update"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{snapshot}}); err != nil {
		t.Fatal(err)
	}
	stop := protocol.Command{OperationID: "stop-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "vm-1", Action: "force-stop"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{stop}}); err != nil {
		t.Fatal(err)
	}
	if s.State.Journal[stop.OperationID].AfterOperationID != "" || nextManagedCommand(s.State.Journal, snapshot.OperationID, nil) != stop.OperationID {
		t.Fatal("snapshot blocked emergency stop dispatch")
	}
	entry := s.State.Journal[stop.OperationID]
	entry.Status = "succeeded"
	s.State.Journal[stop.OperationID] = entry
	unrelated := protocol.Command{OperationID: "start-2", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "vm-2", Action: "start"}}
	join := protocol.Command{OperationID: "join-1", Kind: "cluster-join"}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{join, unrelated}}); err != nil {
		t.Fatal(err)
	}
	if got := nextManagedCommand(s.State.Journal, snapshot.OperationID, nil); got != unrelated.OperationID {
		t.Fatalf("expected unrelated VM control while snapshot/identity change held, got %q", got)
	}
	entry = s.State.Journal[snapshot.OperationID]
	entry.Status = "needs_attention"
	s.State.Journal[snapshot.OperationID] = entry
	if !hasUnsettledSnapshot(s.State.Journal, "") || nextManagedCommand(s.State.Journal, "", nil) == join.OperationID {
		t.Fatal("unresolved durable snapshot allowed cluster identity rewrite")
	}
}

func TestSnapshotRevertIsManagedQueuedAndFencesClusterIdentityChanges(t *testing.T) {
	s := testStore(t)
	vm := &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Name: "guest"}
	revert := protocol.Command{
		OperationID: "revert-1", Kind: "snapshot-revert", VM: vm,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snapshot-1", Target: &protocol.ClusterVMSnapshot{ID: "snapshot-1"}},
	}
	if !managedCommand(revert.Kind) || commandHost(revert) != vm.HostID {
		t.Fatal("snapshot revert was not treated as a host-addressed managed command")
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{revert}}); err != nil {
		t.Fatal(err)
	}
	if got := nextManagedCommand(s.State.Journal, "", nil); got != revert.OperationID {
		t.Fatalf("revert was not selected from the durable queue: %q", got)
	}
	start := protocol.Command{OperationID: "start-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "start"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{start}}); err != nil {
		t.Fatal(err)
	}
	if s.State.Journal[start.OperationID].AfterOperationID != revert.OperationID {
		t.Fatal("same-VM power change did not wait for snapshot revert")
	}
	entry := s.State.Journal[revert.OperationID]
	entry.Status = "needs_attention"
	s.State.Journal[revert.OperationID] = entry
	if nextManagedCommand(s.State.Journal, "", nil) == start.OperationID {
		t.Fatal("already-chained same-VM start was released while revert needed attention")
	}
	entry = s.State.Journal[start.OperationID]
	entry.Status = "failed"
	s.State.Journal[start.OperationID] = entry
	reboot := protocol.Command{OperationID: "reboot-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "reboot"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{reboot}}); err != nil {
		t.Fatal(err)
	}
	if s.State.Journal[reboot.OperationID].AfterOperationID != revert.OperationID {
		t.Fatal("new same-VM reboot was not linked to unresolved snapshot revert")
	}
	stop := protocol.Command{OperationID: "stop-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "force-stop", AfterOperationID: revert.OperationID}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{stop}}); err != nil {
		t.Fatal(err)
	}
	if s.State.Journal[stop.OperationID].AfterOperationID != "" || s.State.Journal[stop.OperationID].Command.Power.AfterOperationID != revert.OperationID || dispatchCommand(s.State.Journal[stop.OperationID]).Power.AfterOperationID != "" || nextManagedCommand(s.State.Journal, revert.OperationID, nil) != stop.OperationID {
		t.Fatal("snapshot revert blocked emergency force-stop")
	}
	entry = s.State.Journal[stop.OperationID]
	entry.Status = "succeeded"
	s.State.Journal[stop.OperationID] = entry
	shutdown := protocol.Command{OperationID: "shutdown-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "shutdown"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{shutdown}}); err != nil {
		t.Fatal(err)
	}
	if s.State.Journal[shutdown.OperationID].AfterOperationID != "" || s.State.Journal[shutdown.OperationID].Command.Power.AfterOperationID != "" || dispatchCommand(s.State.Journal[shutdown.OperationID]).Power.AfterOperationID != "" || nextManagedCommand(s.State.Journal, revert.OperationID, nil) != shutdown.OperationID {
		t.Fatal("snapshot revert blocked emergency shutdown")
	}
	entry = s.State.Journal[shutdown.OperationID]
	entry.Status = "succeeded"
	s.State.Journal[shutdown.OperationID] = entry
	unrelated := protocol.Command{OperationID: "other-vm-start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "vm-2", HostID: vm.HostID, Action: "start"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{unrelated}}); err != nil {
		t.Fatal(err)
	}
	join := protocol.Command{OperationID: "join-1", Kind: "cluster-join"}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{join}}); err != nil {
		t.Fatal(err)
	}
	if !hasUnsettledSnapshot(s.State.Journal, vm.ID) || !hasUnsettledSnapshot(s.State.Journal, "") || nextManagedCommand(s.State.Journal, "", nil) != unrelated.OperationID {
		t.Fatal("unresolved snapshot revert allowed a cluster identity rewrite")
	}
	outcomes := commandOutcomes(s.State.Journal, nil)
	found := false
	for _, outcome := range outcomes {
		if outcome.OperationID == revert.OperationID {
			found = outcome.Kind == "snapshot-revert" && outcome.Status == "needs_attention" && outcome.ID == vm.ID
		}
	}
	if !found {
		t.Fatalf("replacement Controller outcome omitted snapshot revert: %#v", outcomes)
	}
}

func TestNeedsAttentionSnapshotKeepsSameVMPowerBehindBothSnapshotKinds(t *testing.T) {
	for _, kind := range []string{"snapshot-create", "snapshot-revert", "snapshot-delete"} {
		t.Run(kind, func(t *testing.T) {
			s := testStore(t)
			vm := &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Name: "guest"}
			oldPower := protocol.Command{OperationID: "old-power", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "start"}}
			s.State.Journal[oldPower.OperationID] = JournalEntry{Order: 1, Status: "failed", Command: &oldPower}
			snapshot := protocol.Command{OperationID: "snapshot-1", Kind: kind, VM: vm}
			if kind == "snapshot-create" {
				snapshot.Snapshot = &protocol.VMSnapshotRequest{Name: "before-update"}
			} else {
				snapshot.Snapshot = &protocol.VMSnapshotRequest{SnapshotID: "target-1", Target: &protocol.ClusterVMSnapshot{ID: "target-1"}}
			}
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{snapshot}}); err != nil {
				t.Fatal(err)
			}
			start := protocol.Command{OperationID: "start-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "start", AfterOperationID: oldPower.OperationID}}
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{start}}); err != nil {
				t.Fatal(err)
			}
			if s.State.Journal[start.OperationID].AfterOperationID != oldPower.OperationID || s.State.Journal[start.OperationID].Command.Power.AfterOperationID != oldPower.OperationID || dispatchCommand(s.State.Journal[start.OperationID]).Power.AfterOperationID != oldPower.OperationID {
				t.Fatal("older explicit predecessor bypassed the unresolved snapshot or changed replay identity")
			}
			entry := s.State.Journal[snapshot.OperationID]
			entry.Status = "needs_attention"
			s.State.Journal[snapshot.OperationID] = entry
			if got := nextManagedCommand(s.State.Journal, "", nil); got == start.OperationID {
				t.Fatal("already-chained start was released while snapshot recovery was unresolved")
			}
			entry = s.State.Journal[start.OperationID]
			entry.Status = "failed"
			s.State.Journal[start.OperationID] = entry
			reboot := protocol.Command{OperationID: "reboot-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "reboot"}}
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{reboot}}); err != nil {
				t.Fatal(err)
			}
			if s.State.Journal[reboot.OperationID].AfterOperationID != snapshot.OperationID {
				t.Fatal("new reboot was not linked to needs_attention snapshot")
			}
			entry = s.State.Journal[snapshot.OperationID]
			entry.Status = "succeeded"
			s.State.Journal[snapshot.OperationID] = entry
			entry = s.State.Journal[reboot.OperationID]
			entry.Status = "succeeded"
			s.State.Journal[reboot.OperationID] = entry
			conditional := protocol.Command{OperationID: "conditional-start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "start", AfterOperationID: oldPower.OperationID}}
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{conditional}}); err != nil {
				t.Fatal(err)
			}
			if got := nextManagedCommand(s.State.Journal, "", nil); got != conditional.OperationID || dispatchCommand(s.State.Journal[conditional.OperationID]).Power.AfterOperationID != oldPower.OperationID {
				t.Fatal("failed original predecessor was lost when the conditional command was dispatched")
			}
		})
	}
}

func TestUnsettledSnapshotBlocksSameVMNonEmergencyManagedCommands(t *testing.T) {
	s := testStore(t)
	vm := &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Name: "guest"}
	snapshot := protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: vm, Snapshot: &protocol.VMSnapshotRequest{Name: "before"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{snapshot}}); err != nil {
		t.Fatal(err)
	}
	entry := s.State.Journal[snapshot.OperationID]
	entry.Status = "needs_attention"
	s.State.Journal[snapshot.OperationID] = entry
	update := protocol.Command{OperationID: "update-1", Kind: "vm-update", VM: vm}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{update}}); err != nil {
		t.Fatal(err)
	}
	deleteCmd := protocol.Command{OperationID: "delete-1", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{deleteCmd}}); err != nil {
		t.Fatal(err)
	}
	other := protocol.Command{OperationID: "other-start", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: "vm-2", HostID: vm.HostID, Action: "start"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{other}}); err != nil {
		t.Fatal(err)
	}
	if got := nextManagedCommand(s.State.Journal, "", nil); got != other.OperationID {
		t.Fatalf("cross-VM control should stay available ahead of snapshot heal: got %q", got)
	}
	entry = s.State.Journal[other.OperationID]
	entry.Status = "succeeded"
	s.State.Journal[other.OperationID] = entry
	if got := nextManagedCommand(s.State.Journal, "", nil); got == update.OperationID || got == deleteCmd.OperationID {
		t.Fatalf("same-VM non-emergency work dispatched while snapshot needs attention: %q", got)
	}
	if got := nextManagedCommand(s.State.Journal, "", nil); got != snapshot.OperationID {
		t.Fatalf("expected snapshot heal when no cross-VM work remains: got %q", got)
	}
	edit := protocol.Command{OperationID: "edit-pending", Kind: "vm-update", VM: vm}
	s.State.Journal[edit.OperationID] = JournalEntry{Order: 50, Status: "pending", Command: &edit}
	stop := protocol.Command{OperationID: "stop-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, HostID: vm.HostID, Action: "force-stop"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{stop}}); err != nil {
		t.Fatal(err)
	}
	if s.State.Journal[stop.OperationID].AfterOperationID != "" || nextManagedCommand(s.State.Journal, "", nil) != stop.OperationID {
		t.Fatalf("a stop waits for an edit the snapshot holds: %#v", s.State.Journal[stop.OperationID])
	}
}

func TestNeedsAttentionSnapshotReentersFromQueueAndControllerReplay(t *testing.T) {
	s := testStore(t)
	vm := &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: "host-1", Name: "guest"}
	snapshot := protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: vm, Snapshot: &protocol.VMSnapshotRequest{Name: "before"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{snapshot}}); err != nil {
		t.Fatal(err)
	}
	entry := s.State.Journal[snapshot.OperationID]
	entry.Status, entry.Error = "needs_attention", "native state uncertain"
	s.State.Journal[snapshot.OperationID] = entry
	if got := nextManagedCommand(s.State.Journal, "", nil); got != snapshot.OperationID {
		t.Fatalf("needs_attention snapshot was not selected for observation: %q", got)
	}
	if got := nextManagedCommand(s.State.Journal, snapshot.OperationID, nil); got != snapshot.OperationID {
		t.Fatalf("active needs_attention snapshot did not re-enter: %q", got)
	}
	otherSnap := protocol.Command{OperationID: "snapshot-2", Kind: "snapshot-create", VM: &protocol.VMCreateSpec{ID: "vm-2"}, Snapshot: &protocol.VMSnapshotRequest{Name: "other"}}
	s.State.Journal[otherSnap.OperationID] = JournalEntry{Order: 2, Status: "pending", Command: &otherSnap}
	if got := nextManagedCommand(s.State.Journal, snapshot.OperationID, nil); got == otherSnap.OperationID {
		t.Fatal("second snapshot started while first still needs attention")
	}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{snapshot}}); err != nil {
		t.Fatal(err)
	}
	if s.State.Journal[snapshot.OperationID].Status != "pending" || s.State.Journal[snapshot.OperationID].Error != "" {
		t.Fatalf("identical Controller replay did not flip needs_attention to pending: %#v", s.State.Journal[snapshot.OperationID])
	}
}

func TestSnapshotAdmissionWaitsForPendingDelete(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	delete := protocol.Command{OperationID: "delete-1", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{
		VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID,
	}}
	s.State.Journal[delete.OperationID] = JournalEntry{Command: &delete, Status: "pending", Order: 1}
	request := SnapshotRequest{VMID: vm.ID, Command: &protocol.Command{
		OperationID: "snapshot-1", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{Name: "Before delete"},
	}}
	if got := acceptSnapshotRequest(context.Background(), s, request); !errors.Is(got.Err, ErrSnapshotConflict) {
		t.Fatalf("snapshot accepted while delete is pending: %#v", got)
	}
}

func TestSnapshotBackgroundExecutionRejectsAnotherHostBeforeNativeWork(t *testing.T) {
	command := protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: "host-other"}}
	result, err := executeStoppedSnapshot(context.Background(), t.TempDir(), State{HostID: "host-local", ClusterID: "cluster-1"}, command)
	if err != nil || result.OperationID != command.OperationID || result.Status != "failed" {
		t.Fatalf("foreign snapshot command was not refused before native work: %#v, %v", result, err)
	}
}

func TestSnapshotBackgroundExecutionRequiresDurableAdmissionOrder(t *testing.T) {
	command := protocol.Command{OperationID: "snapshot-1", Kind: "snapshot-create", VM: &protocol.VMCreateSpec{ID: "vm-1", ClusterID: "cluster-1", HostID: "host-local"}}
	different := command
	different.OperationID = "snapshot-other"
	for _, entry := range []JournalEntry{
		{Command: &command},
		{Order: 1},
		{Order: 1, Command: &different},
	} {
		identity := State{HostID: "host-local", ClusterID: "cluster-1", Journal: map[string]JournalEntry{command.OperationID: entry}}
		result, err := executeStoppedSnapshot(context.Background(), t.TempDir(), identity, command)
		if err == nil || err.Error() != "snapshot command has no matching durable admission order" || result.OperationID != command.OperationID {
			t.Fatalf("snapshot without matching durable order reached execution: %#v, %v", result, err)
		}
	}
}

// An omitted name stays omitted in the durable request, so an exact retry matches it; Core
// chooses the name when it runs the operation.
func TestLocalSnapshotAdmissionKeepsAnOmittedNameForExactRetries(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	writeSnapshotTestVMJournal(t, s, vm)
	request := SnapshotRequest{VMID: vm.ID, Command: &protocol.Command{
		OperationID: "snapshot-1", Kind: "snapshot-create", Snapshot: &protocol.VMSnapshotRequest{},
	}}
	if got := acceptSnapshotRequest(context.Background(), s, request); got.Err != nil || got.Result == nil || got.Result.Status != "pending" {
		t.Fatalf("admission of an unnamed create: %#v", got)
	}
	entry := s.State.Journal["snapshot-1"]
	if entry.Command == nil || entry.Command.Snapshot == nil || entry.Command.Snapshot.Name != "" {
		t.Fatalf("durable request = %#v", entry.Command)
	}
	if got := acceptSnapshotRequest(context.Background(), s, request); got.Err != nil || got.Result == nil || s.State.Journal["snapshot-1"].Order != entry.Order {
		t.Fatalf("exact retry of an unnamed create: %#v", got)
	}
	request.Command.Snapshot = &protocol.VMSnapshotRequest{Name: "Chosen later"}
	if got := acceptSnapshotRequest(context.Background(), s, request); !errors.Is(got.Err, ErrSnapshotConflict) {
		t.Fatalf("a retry that adds a name is a different request: %#v", got)
	}
}

func seedSnapshotNames(t *testing.T, s *Store, vmID string, names ...string) {
	t.Helper()
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[vmID]
	for _, name := range names {
		reservation := protocol.ClusterVMRecoveryReservation{OperationID: "seeded-" + string(rune('a'+len(record.Snapshots))), VMID: vmID, OwnerHostID: "host-a",
			SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64)}
		record.Snapshots = append(record.Snapshots, snapshotDescriptorForTest(reservation, name, ""))
	}
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
}

func TestUnnamedSnapshotIsNamedAfterItsCaptureTimeAndNeverCollides(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec(vmID, "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	previous := snapshotNameClock
	snapshotNameClock = func() time.Time { return time.Date(2026, 10, 20, 13, 4, 5, 0, time.UTC) }
	t.Cleanup(func() { snapshotNameClock = previous })
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	command := protocol.Command{OperationID: "snapshot-auto-1", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{}}
	name := func() string {
		t.Helper()
		got, at, err := unnamedSnapshotName(context.Background(), s, engine, command)
		if err != nil {
			t.Fatal(err)
		}
		// The point's created time is this instant, so the name and the Taken column agree.
		if want := at.Format("2006-01-02 15:04:05"); !strings.HasPrefix(got, want+" UTC") {
			t.Fatalf("name %q is not the name of the instant %v it was taken at", got, at)
		}
		return got
	}

	if got := name(); got != "2026-10-20 13:04:05 UTC" {
		t.Fatalf("name = %q", got)
	}
	// Two creates in the same second get distinct names, and a user's own point of that name,
	// whatever its case, is never overwritten or refused.
	seedSnapshotNames(t, s, vmID, "2026-10-20 13:04:05 UTC")
	if got := name(); got != "2026-10-20 13:04:05 UTC (2)" {
		t.Fatalf("second name = %q", got)
	}
	seedSnapshotNames(t, s, vmID, "2026-10-20 13:04:05 utc (2)")
	if got := name(); got != "2026-10-20 13:04:05 UTC (3)" {
		t.Fatalf("third name = %q", got)
	}
	if err := (protocol.VMSnapshotRequest{Name: "2026-10-20 13:04:05 UTC (3)"}).Valid(); err != nil {
		t.Fatalf("generated name is not a valid snapshot name: %v", err)
	}
}

// The name Core first chose is fixed in the managed journal: an exact retry or a re-drive after
// the catalog changed gets the same name, so the journaled command never differs.
func TestUnnamedSnapshotNameIsFixedOnceJournaled(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec(vmID, "host-a")
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	previous := snapshotNameClock
	snapshotNameClock = func() time.Time { return time.Date(2026, 10, 20, 13, 4, 6, 0, time.UTC) }
	t.Cleanup(func() { snapshotNameClock = previous })
	journaled := protocol.Command{OperationID: "snapshot-auto-2", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "2026-10-20 13:04:05 UTC"}}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{
		"command": journaled, "result": protocol.Result{OperationID: journaled.OperationID, Status: "pending"},
		"stage": "snapshot-preflight", "recovery_stage": "preflight",
		"snapshot": map[string]any{"snapshot_id": journaled.OperationID, "name": journaled.Snapshot.Name, "created_at": time.Date(2026, 10, 20, 13, 4, 5, 0, time.UTC)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, journaled.OperationID+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	retry := journaled
	retry.Snapshot = &protocol.VMSnapshotRequest{}
	got, at, err := unnamedSnapshotName(context.Background(), s, vmhost.NewManaged(dir), retry)
	if err != nil || got != journaled.Snapshot.Name || !at.IsZero() {
		t.Fatalf("retry named the point %q at %v (%v), want the journaled %q with no new instant", got, at, err, journaled.Snapshot.Name)
	}
}

// When the master's snapshot list cannot be read, nothing has happened yet: the create is retried
// after the usual spacing with an accurate reason, not recorded as a local execution failure.
func TestUnnamedSnapshotWhoseCatalogCannotBeReadWaitsForARetry(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	spec := *clusterVMTestSpec(vmID, "host-a")
	previous := snapshotRedriveDelay
	snapshotRedriveDelay = 40 * time.Millisecond
	t.Cleanup(func() { snapshotRedriveDelay = previous })
	command := protocol.Command{OperationID: "snapshot-auto-3", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{}}
	started := time.Now()
	result, err := runSnapshotOperation(context.Background(), s, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)), command, 1)
	if err != nil || result.OperationID != command.OperationID || result.Status != "needs_attention" || !strings.Contains(result.Error, "No snapshot was taken") {
		t.Fatalf("result = %+v, err = %v", result, err)
	}
	if time.Since(started) < snapshotRedriveDelay {
		t.Fatal("the create was handed straight back for a re-drive without the spacing")
	}
}

// The capture and its note ride the owner's evidence into the master's catalog entry; a rename
// keeps them, and they are part of the descriptor digest later operations bind.
func TestSettledSnapshotKeepsItsCaptureThroughRenameAndInTheDigest(t *testing.T) {
	const vmID = "11111111-1111-4111-8111-111111111111"
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	spec := *clusterVMTestSpec(vmID, "host-a")
	writeClusterVMSnapshotTestStorage(t, s)
	keepNoFileRecoveryRecords(t)
	if err := clusterVMLocal(s, spec.ID, "define", nil, true, &spec, nil); err != nil {
		t.Fatal(err)
	}
	command := protocol.Command{OperationID: "snapshot_capture-1", Kind: "snapshot-create", VM: &spec, Snapshot: &protocol.VMSnapshotRequest{Name: "2026-10-20 13:04:05 UTC"}}
	reservation, err := ReserveClusterVMSnapshot(context.Background(), s, command, 1, strings.Repeat("c", 64), time.Date(2026, 10, 20, 13, 4, 5, 0, time.UTC), nil)
	if err != nil {
		t.Fatal(err)
	}
	state := mustLoadClusterVMs(t, s)
	record := state.VMs[vmID]
	if record.PendingSnapshot == nil || record.PendingSnapshot.Capture != "" {
		t.Fatalf("the master cannot know the capture before the owner takes it: %+v", record.PendingSnapshot)
	}
	taken := *record.PendingSnapshot
	taken.Capture, taken.CaptureNote = protocol.SnapshotCaptureCrash, "Freeze failed, took a crash-consistent capture: the guest agent did not answer"
	if err := settleClusterVMRecovery(&record, "host-a", protocol.ClusterVMRecoveryEvidence{
		Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("a", 64), Snapshot: &taken,
	}); err != nil {
		t.Fatal(err)
	}
	state.VMs[vmID] = record
	if err := saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	listed, err := ListClusterVMSnapshots(context.Background(), s, vmID)
	if err != nil || len(listed) != 1 || listed[0].Capture != taken.Capture || listed[0].CaptureNote != taken.CaptureNote {
		t.Fatalf("catalog entry lost its capture: %+v (%v)", listed, err)
	}
	digest, err := protocol.ClusterVMSnapshotDescriptorSHA256(listed[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UpdateClusterVMSnapshotMetadata(context.Background(), s, vmID, taken.ID, "Renamed", "kept"); err != nil {
		t.Fatal(err)
	}
	renamed, err := ListClusterVMSnapshots(context.Background(), s, vmID)
	if err != nil || len(renamed) != 1 || renamed[0].Capture != taken.Capture || renamed[0].CaptureNote != taken.CaptureNote || renamed[0].Name != "Renamed" {
		t.Fatalf("rename dropped the capture: %+v (%v)", renamed, err)
	}
	if renamedDigest, _ := protocol.ClusterVMSnapshotDescriptorSHA256(renamed[0]); renamedDigest == digest {
		t.Fatal("the descriptor digest ignores the rename")
	}
	// Evidence that claims an unrecordable capture never reaches the catalog.
	bad := taken
	bad.Capture = "memory"
	if err := (protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("a", 64), Snapshot: &bad}).Valid(); err == nil {
		t.Fatal("evidence with an unknown capture was accepted")
	}
}

// Overlapping retries would queue a goroutine on the VM's snapshot lock on every pass.
func TestRunDrivesANeedsAttentionSnapshotOneAtATime(t *testing.T) {
	s := testStore(t)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM, s.State.HostID = identity.CertificatePEM, identity.KeyPEM, identity.HostID
	vm := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", HostID: s.State.HostID, Name: "guest"}
	cmd := protocol.Command{OperationID: "snapshot-heal", Kind: "snapshot-create", VM: &vm, Snapshot: &protocol.VMSnapshotRequest{Name: "point"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	entry := s.State.Journal[cmd.OperationID]
	entry.Status, entry.Error = "needs_attention", "snapshot operation is unresolved"
	s.State.Journal[cmd.OperationID] = entry
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	var running, peak, drives atomic.Int32
	previous := driveSnapshot
	driveSnapshot = func(ctx context.Context, _ string, _ State, got protocol.Command) (protocol.Result, error) {
		now := running.Add(1)
		defer running.Add(-1)
		for {
			seen := peak.Load()
			if now <= seen || peak.CompareAndSwap(seen, now) {
				break
			}
		}
		drives.Add(1)
		select {
		case <-ctx.Done():
		case <-time.After(300 * time.Millisecond):
		}
		return protocol.Result{OperationID: got.OperationID, Status: "needs_attention", Error: "snapshot operation is unresolved", ObservedAt: time.Now().UTC()}, nil
	}
	t.Cleanup(func() { driveSnapshot = previous })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if drives.Load() < 2 {
		t.Fatalf("the snapshot that needs attention was driven %d times, want it re-driven", drives.Load())
	}
	if peak.Load() != 1 {
		t.Fatalf("%d drives of one snapshot ran at once", peak.Load())
	}
}

// Release the host slot between retries so other VMs can take snapshots and backups.
// Snapshots still run one at a time and preserve order within each VM.
func TestRunDrivesOtherVMsSnapshotsWhileOneNeedsAttention(t *testing.T) {
	s := testStore(t)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM, s.State.HostID = identity.CertificatePEM, identity.KeyPEM, identity.HostID
	stuck := protocol.VMCreateSpec{ID: "11111111-1111-4111-8111-111111111111", HostID: s.State.HostID, Name: "stuck"}
	other := protocol.VMCreateSpec{ID: "22222222-2222-4222-8222-222222222222", HostID: s.State.HostID, Name: "other"}
	snapshot := func(id string, vm *protocol.VMCreateSpec) protocol.Command {
		return protocol.Command{OperationID: id, Kind: "snapshot-create", VM: vm, Snapshot: &protocol.VMSnapshotRequest{Name: id}}
	}
	// Admitted in this order: the stuck VM's snapshot is dispatched first.
	for _, cmd := range []protocol.Command{snapshot("stuck-1", &stuck), snapshot("other-1", &other), snapshot("stuck-2", &stuck)} {
		if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
			t.Fatal(err)
		}
	}
	var running, peak atomic.Int32
	var mu sync.Mutex
	drives := map[string]int{}
	previous := driveSnapshot
	driveSnapshot = func(ctx context.Context, _ string, _ State, got protocol.Command) (protocol.Result, error) {
		now := running.Add(1)
		defer running.Add(-1)
		for {
			seen := peak.Load()
			if now <= seen || peak.CompareAndSwap(seen, now) {
				break
			}
		}
		mu.Lock()
		drives[got.OperationID]++
		mu.Unlock()
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
		if got.OperationID == "stuck-1" {
			return protocol.Result{OperationID: got.OperationID, Status: "needs_attention", Error: "snapshot operation is unresolved", ObservedAt: time.Now().UTC()}, nil
		}
		return protocol.Result{OperationID: got.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}, nil
	}
	t.Cleanup(func() { driveSnapshot = previous })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := Run(ctx, s, RunConfig{Heartbeat: 100 * time.Millisecond, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if drives["other-1"] != 1 || s.State.Journal["other-1"].Status != "succeeded" {
		t.Fatalf("the other VM's snapshot was driven %d times (status %q) while one needed attention", drives["other-1"], s.State.Journal["other-1"].Status)
	}
	if drives["stuck-1"] < 2 {
		t.Fatalf("the snapshot that needs attention was driven %d times, want it re-driven", drives["stuck-1"])
	}
	if drives["stuck-2"] != 0 || s.State.Journal["stuck-2"].Status != "pending" {
		t.Fatalf("a second snapshot of the stuck VM ran (%d drives, status %q)", drives["stuck-2"], s.State.Journal["stuck-2"].Status)
	}
	if peak.Load() != 1 {
		t.Fatalf("%d snapshot drives ran at once", peak.Load())
	}
}

// The owner of labVMA died during a capture it had reserved, and a relocation resolved the capture
// from shared storage. When the owner returns, the master no longer confirms the operation as its
// own, so its redrive sets the journal aside instead of touching storage again.
func TestSnapshotRedriveOfAReturningOwnerIsFencedByTheMaster(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingOrphanCreate()
	reservation := *l.record().PendingRecovery
	if err := confirmClusterVMSnapshotRedrive(context.Background(), l.member, labVMA, &reservation); err != nil {
		t.Fatalf("the owner's own pending reservation was not confirmed: %v", err)
	}
	l.powerOff("member-1")
	if result := l.moveConfirmedOff("move-1", "master-1"); result.Status != "succeeded" {
		t.Fatalf("relocation = %+v", result)
	}
	l.powerOn("member-1")
	if err := confirmClusterVMSnapshotRedrive(context.Background(), l.member, labVMA, &reservation); !errors.Is(err, errSnapshotSettledElsewhere) {
		t.Fatalf("a reservation the move settled was confirmed to its old owner: %v", err)
	}
}

// While a move of the VM is recorded it may be resolving the operation from shared storage, so
// a redrive of the owner's journal waits without driving it, even before it holds a reservation.
func TestSnapshotRedriveWaitsWhileTheVMIsBeingMoved(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	l.pendingOrphanCreate()
	record := l.record()
	next := record.Spec
	next.HostID, next.Revision = "master-1", next.Revision+1
	record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "member-1", TargetHostID: "master-1", Stage: clusterVMMigratePrepare, Next: next, SourcePoweredOff: true}
	writeClusterVMRecord(t, l.master, record)
	reservation := *record.PendingRecovery
	if err := confirmClusterVMSnapshotRedrive(context.Background(), l.member, labVMA, &reservation); err == nil || errors.Is(err, errSnapshotSettledElsewhere) {
		t.Fatalf("a reservation a move may be resolving was confirmed or settled: %v", err)
	}

	spec := record.Spec
	target := record.Snapshots[0]
	cmd := protocol.Command{OperationID: "snapshot-delete-moving", Kind: "snapshot-delete", VM: &spec,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
	data, err := json.Marshal(map[string]any{
		"command": cmd, "result": protocol.Result{OperationID: cmd.OperationID, Status: "pending"},
		"stage": "snapshot-delete-preflight", "recovery_stage": "preflight",
		"snapshot_delete": map[string]any{"target_snapshot_id": target.ID, "created_at": target.CreatedAt},
	})
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(l.member.dir, vmhost.JournalDir, cmd.OperationID+".json")
	if err = os.MkdirAll(filepath.Dir(journal), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(journal, data, 0600); err != nil {
		t.Fatal(err)
	}
	previous := snapshotRedriveDelay
	snapshotRedriveDelay = 0
	t.Cleanup(func() { snapshotRedriveDelay = previous })
	identity := copyState(l.member.State)
	identity.Journal = map[string]JournalEntry{cmd.OperationID: {Order: 1, Status: "needs_attention", Command: &cmd}}
	result, err := executeStoppedSnapshot(context.Background(), l.member.dir, identity, cmd)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "is being moved") {
		t.Fatalf("redrive during a move = %+v, %v", result, err)
	}
	if kept, readErr := os.ReadFile(journal); readErr != nil || !bytes.Equal(kept, data) {
		t.Fatalf("the waiting redrive changed its journal: %v", readErr)
	}
}

// A local VM refuses new snapshot operations while a move is recorded, but the journal this host
// left unfinished is still driven: refusing it would leave its native intent unresolved, and the
// next move's export refuses a VM with an unresolved operation.
func TestLocalSnapshotRedriveRunsWhileAMoveIsRecorded(t *testing.T) {
	_, master, member, local := localVMLab(t)
	recordOnMaster(t, master, func(record *clusterVMRecord) {
		next := record.Spec
		next.HostID, next.Revision = "master-1", next.Revision+1
		record.PendingMigration = &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: "member-1", TargetHostID: "master-1", Stage: clusterVMMigratePrepare, Next: next, SourcePoweredOff: true}
	})
	if _, err := localClusterVMSnapshotRecord(context.Background(), member, labVMA); err == nil || !strings.Contains(err.Error(), "is being moved") {
		t.Fatalf("the recorded move did not refuse the local VM's snapshot operations: %v", err)
	}
	reservation, err := clusterVMRecoveryReservationFor(clusterVMRecord{ClusterID: "cluster-1", VMID: labVMA, HostID: "member-1", Epoch: 1, Spec: local}, "snapshot-point", "snapshot-create", strings.Repeat("c", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	target := snapshotDescriptorForTest(reservation, "point", "")
	cmd := protocol.Command{OperationID: "snapshot-delete-refused", Kind: "snapshot-delete", VM: &local,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: target.ID, Target: &target}}
	data, err := json.Marshal(map[string]any{
		"command": cmd, "result": protocol.Result{OperationID: cmd.OperationID, Status: "pending"},
		"stage": "snapshot-delete-preflight", "recovery_stage": "preflight",
		"snapshot_delete": map[string]any{"target_snapshot_id": target.ID, "created_at": target.CreatedAt},
	})
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(member.dir, vmhost.JournalDir, cmd.OperationID+".json")
	if err = os.WriteFile(journal, data, 0600); err != nil {
		t.Fatal(err)
	}
	previous := snapshotRedriveDelay
	snapshotRedriveDelay = 0
	t.Cleanup(func() { snapshotRedriveDelay = previous })
	identity := copyState(member.State)
	identity.Journal = map[string]JournalEntry{cmd.OperationID: {Order: 1, Status: "needs_attention", Command: &cmd}}
	result, err := executeStoppedSnapshot(context.Background(), member.dir, identity, cmd)
	// The engine resolves the intent itself (here it drops it, as no point was captured); the
	// admission refusal alone would have left the journal untouched.
	if _, statErr := os.Stat(journal); !os.IsNotExist(statErr) {
		t.Fatalf("the unfinished local journal was not driven: %+v, %v (%v)", result, err, statErr)
	}
}

// A local VM's snapshot list reaches the master only in its owner's inventory, so a snapshot
// task that ends sends that inventory at once rather than at the worker's next tick.
func TestLocalSnapshotTaskSendsItsInventoryWhenItEnds(t *testing.T) {
	_, _, member, local := localVMLab(t)
	kick := make(chan struct{}, 1)
	clusterVMInventoryKicks.Store(member.dir, kick)
	defer clusterVMInventoryKicks.CompareAndDelete(member.dir, kick)
	cmd := protocol.Command{OperationID: "snapshot-delete-gone", Kind: "snapshot-delete", VM: &local,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: "snapshot-gone"}}
	identity := copyState(member.State)
	identity.Journal = map[string]JournalEntry{cmd.OperationID: {Order: 1, Status: "pending", Command: &cmd}}
	if result, err := executeStoppedSnapshot(context.Background(), member.dir, identity, cmd); err != nil || result.Status != "failed" {
		t.Fatalf("delete of a missing snapshot = %+v, %v", result, err)
	}
	select {
	case <-kick:
	default:
		t.Fatal("the ended snapshot task did not send this host's inventory to the master")
	}
}

const revertPrepareVM = "11111111-2222-4333-8444-555555555555"

type revertPrepareLab struct {
	state       string
	honours     bool // a graceful shutdown stops the guest
	calls       []string
	safety      *protocol.Command
	order       uint64
	revertOrder uint64
	create      protocol.Result
}

func newRevertPrepareLab(t *testing.T, state string) *revertPrepareLab {
	t.Helper()
	lab := &revertPrepareLab{state: state, honours: true, create: protocol.Result{Status: "succeeded"}}
	prevState, prevPower, prevDrive, prevWait, prevPoll := revertVMState, revertPower, revertSafetyDrive, revertShutdownWait, revertPowerWait
	t.Cleanup(func() {
		revertVMState, revertPower, revertSafetyDrive, revertShutdownWait, revertPowerWait = prevState, prevPower, prevDrive, prevWait, prevPoll
	})
	revertShutdownWait, revertPowerWait = 20*time.Millisecond, time.Millisecond
	revertVMState = func(context.Context, string) (string, error) { return lab.state, nil }
	revertPower = func(_ context.Context, _ *Store, opID, _, action string) error {
		lab.calls = append(lab.calls, action+" "+opID)
		if action == "force-stop" || action == "shutdown" && lab.honours {
			lab.state = "shut off"
		}
		return nil
	}
	revertSafetyDrive = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
		lab.calls = append(lab.calls, "create "+cmd.OperationID)
		lab.safety, lab.order = &cmd, order
		result := lab.create
		result.OperationID = cmd.OperationID
		return result, nil
	}
	return lab
}

func (l *revertPrepareLab) prepare(t *testing.T, request protocol.VMSnapshotRequest) *protocol.Result {
	t.Helper()
	request.Target = &protocol.ClusterVMSnapshot{ID: "point-1", Name: "Before upgrade"}
	cmd := protocol.Command{OperationID: "revert-op-1", Kind: "snapshot-revert", VM: &protocol.VMCreateSpec{ID: revertPrepareVM, Name: "web-1"}, Snapshot: &request}
	l.revertOrder = 7
	return prepareSnapshotRevert(context.Background(), &Store{}, vmhost.NewManaged(t.TempDir()), cmd, &l.revertOrder)
}

func TestPrepareRevertShutsDownThenKeepsSafetySnapshot(t *testing.T) {
	lab := newRevertPrepareLab(t, "running")
	if result := lab.prepare(t, protocol.VMSnapshotRequest{SnapshotID: "point-1", StopFirst: true, SafetySnapshot: true}); result != nil {
		t.Fatalf("revert must go on, got %+v", result)
	}
	if len(lab.calls) != 2 || !strings.HasPrefix(lab.calls[0], "shutdown ") || !strings.HasPrefix(lab.calls[1], "create ") {
		t.Fatalf("expected shutdown then safety snapshot, got %v", lab.calls)
	}
	if lab.order != 7 || lab.safety.Kind != "snapshot-create" || !strings.Contains(lab.safety.Snapshot.Description, "Before upgrade") {
		t.Fatalf("safety snapshot must use the first reserved order: order %d, %+v", lab.order, lab.safety)
	}
	if lab.revertOrder != 8 {
		t.Fatalf("the revert must use the order after the safety snapshot, got %d", lab.revertOrder)
	}
}

func TestPrepareRevertSafetySnapshotReplaysBeforeMasterAdmission(t *testing.T) {
	lab := newCloneLab(t)
	newRevertPrepareLab(t, "shut off")
	ctx := context.Background()
	engine := vmhost.NewManaged(filepath.Join(lab.s.dir, vmhost.JournalDir))
	revert := protocol.Command{OperationID: "revert-with-safety", Kind: "snapshot-revert", VM: &lab.spec,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: lab.target.ID, Target: &lab.target, SafetySnapshot: true}}
	digest := strings.Repeat("a", 64)
	revertSafetyDrive = func(_ context.Context, s *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
		done := protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}
		state := mustLoadClusterVMs(t, s)
		if settled := state.VMs[lab.spec.ID].LastSettledRecovery; settled != nil && settled.Reservation.OperationID == cmd.OperationID {
			if settled.Reservation.OwnerOperationOrder != order {
				t.Fatalf("safety snapshot retry changed the order from %d to %d", settled.Reservation.OwnerOperationOrder, order)
			}
			return done, nil
		}
		ack, err := reserveClusterVMSnapshotLocked(s, lab.spec.HostID, clusterVMRequest{
			VMID: lab.spec.ID, VM: &lab.spec, Action: "snapshot-reserve", OperationID: cmd.OperationID,
			Snapshot: &protocol.VMSnapshotRequest{Name: "safety"}, SnapshotCreatedAt: time.Now().UTC(),
			IntentSHA256: digest, OwnerOperationOrder: order,
		})
		if err != nil {
			return done, err
		}
		state = mustLoadClusterVMs(t, s)
		record := state.VMs[lab.spec.ID]
		evidence := protocol.ClusterVMRecoveryEvidence{Reservation: *ack.SnapshotReservation, Outcome: "completed",
			JournalSHA256: digest, Snapshot: record.PendingSnapshot}
		if err = settleClusterVMRecovery(&record, lab.spec.HostID, evidence); err != nil {
			return done, err
		}
		state.VMs[lab.spec.ID] = record
		return done, saveClusterVMs(s, state)
	}
	var order uint64
	for range 2 {
		order = 7
		if early := prepareSnapshotRevert(ctx, lab.s, engine, revert, &order); early != nil {
			t.Fatalf("preparing revert: %+v", early)
		}
	}
	if record := mustLoadClusterVMs(t, lab.s).VMs[lab.spec.ID]; len(record.Snapshots) != 2 {
		t.Fatalf("expected the target and one safety snapshot after retry, got %d points", len(record.Snapshots))
	}
	if _, err := reserveClusterVMSnapshotLocked(lab.s, lab.spec.HostID, clusterVMRequest{
		VMID: lab.spec.ID, VM: &lab.spec, Action: "snapshot-reserve", RecoveryKind: revert.Kind, OperationID: revert.OperationID,
		Snapshot: revert.Snapshot, CapturedSpec: &lab.spec, IntentSHA256: digest, OwnerOperationOrder: order,
	}); err != nil {
		t.Fatalf("master rejected the revert after a settled safety snapshot: %v", err)
	}
}

func TestPrepareRevertForcesOffWhenGuestIgnoresShutdown(t *testing.T) {
	lab := newRevertPrepareLab(t, "running")
	lab.honours = false
	if result := lab.prepare(t, protocol.VMSnapshotRequest{SnapshotID: "point-1", StopFirst: true}); result != nil {
		t.Fatalf("revert must go on, got %+v", result)
	}
	if len(lab.calls) != 2 || !strings.HasPrefix(lab.calls[0], "shutdown ") || !strings.HasPrefix(lab.calls[1], "force-stop ") {
		t.Fatalf("expected shutdown then force-stop, got %v", lab.calls)
	}
}

func TestPrepareRevertRefusesRunningVMWithoutStopFirst(t *testing.T) {
	for _, request := range []protocol.VMSnapshotRequest{{SnapshotID: "point-1", SafetySnapshot: true}, {SnapshotID: "point-1"}} {
		lab := newRevertPrepareLab(t, "running")
		result := lab.prepare(t, request)
		if result == nil || result.Status != "failed" || len(lab.calls) != 0 || result.Error != "Stop web-1 before reverting it, or choose Stop first." {
			t.Fatalf("a running VM must be refused before any effect: %+v %v", result, lab.calls)
		}
	}
}

func TestPrepareRevertOfStoppedVMOnlyTakesSafetySnapshot(t *testing.T) {
	lab := newRevertPrepareLab(t, "shut off")
	if result := lab.prepare(t, protocol.VMSnapshotRequest{SnapshotID: "point-1", StopFirst: true, SafetySnapshot: true}); result != nil {
		t.Fatalf("revert must go on, got %+v", result)
	}
	if len(lab.calls) != 1 || !strings.HasPrefix(lab.calls[0], "create ") {
		t.Fatalf("a stopped VM is not shut down again: %v", lab.calls)
	}
}

func TestPrepareRevertStopsBeforeRevertWhenSafetySnapshotIsNotKept(t *testing.T) {
	for status, want := range map[string]string{"failed": "failed", "needs_attention": "needs_attention"} {
		lab := newRevertPrepareLab(t, "running")
		lab.create = protocol.Result{Status: status, Error: "catalog full"}
		result := lab.prepare(t, protocol.VMSnapshotRequest{SnapshotID: "point-1", StopFirst: true, SafetySnapshot: true})
		if result == nil || result.Status != want || !strings.Contains(result.Error, "nothing was reverted") {
			t.Fatalf("%s: revert must not go on: %+v", status, result)
		}
	}
}

func TestPrepareRevertStepIDsAreStableAndDistinct(t *testing.T) {
	ids := []string{revertStepID("a", "shutdown"), revertStepID("a", "force"), revertStepID("a", "safety"), revertStepID("b", "safety")}
	for i, id := range ids {
		if !protocol.ValidSnapshotOperationID(id) || slices.Index(ids, id) != i {
			t.Fatalf("step IDs must be valid and distinct: %v", ids)
		}
	}
	if revertStepID("a", "safety") != ids[2] {
		t.Fatal("a re-drive must derive the same ID")
	}
}

// A plain revert of a VM whose state is neither running nor shut off (paused, crashed) goes on to
// the revert's own checks, which refuse it; it never waits as needs_attention on the state read.
func TestPrepareRevertLeavesAnUnreadableStateToThePlainRevert(t *testing.T) {
	lab := newRevertPrepareLab(t, "running")
	revertVMState = func(context.Context, string) (string, error) { return "", errors.New("cannot confirm the VM's state") }
	if result := lab.prepare(t, protocol.VMSnapshotRequest{SnapshotID: "point-1"}); result != nil || len(lab.calls) != 0 {
		t.Fatalf("a plain revert must not wait on the state read: %+v %v", result, lab.calls)
	}
}

// A paused or crashed VM's state is known, so a revert of it is refused at once with what
// to do, whatever it asks for first, and nothing is stopped or snapshotted.
func TestPrepareRevertRefusesAPausedVMAtOnce(t *testing.T) {
	for _, request := range []protocol.VMSnapshotRequest{
		{SnapshotID: "point-1"}, {SnapshotID: "point-1", StopFirst: true}, {SnapshotID: "point-1", StopFirst: true, SafetySnapshot: true},
	} {
		lab := newRevertPrepareLab(t, "running")
		revertVMState = func(context.Context, string) (string, error) { return "", vmhost.ErrVMForceStopOnly }
		result := lab.prepare(t, request)
		if result == nil || result.Status != "failed" || result.Error != "Force stop web-1 before reverting it." || len(lab.calls) != 0 {
			t.Fatalf("revert %+v of a paused VM = %+v after %v, want refused at once", request, result, lab.calls)
		}
	}
}

func TestPrepareRevertReadFailureChangesNothing(t *testing.T) {
	lab := newRevertPrepareLab(t, "running")
	revertVMState = func(context.Context, string) (string, error) { return "", errors.New("libvirt down") }
	result := lab.prepare(t, protocol.VMSnapshotRequest{SnapshotID: "point-1", StopFirst: true})
	if result == nil || result.Status != "needs_attention" || len(lab.calls) != 0 {
		t.Fatalf("an unreadable state must wait, not act: %+v %v", result, lab.calls)
	}
}

type bulkDeleteStepCall struct {
	command protocol.Command
	order   uint64
}

func installBulkDeleteStepDrive(t *testing.T, reply func(protocol.Command) (protocol.Result, error)) *[]bulkDeleteStepCall {
	t.Helper()
	previous := bulkDeleteStepDrive
	previousDelay := snapshotRedriveDelay
	snapshotRedriveDelay = time.Millisecond
	t.Cleanup(func() {
		bulkDeleteStepDrive = previous
		snapshotRedriveDelay = previousDelay
	})
	var calls []bulkDeleteStepCall
	bulkDeleteStepDrive = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
		calls = append(calls, bulkDeleteStepCall{cmd, order})
		result, err := reply(cmd)
		result.OperationID = cmd.OperationID
		return result, err
	}
	return &calls
}

func bulkDeleteCmd(spec protocol.VMCreateSpec, opID string, ids ...string) protocol.Command {
	return protocol.Command{
		OperationID: opID,
		Kind:        "snapshot-delete",
		VM:          &spec,
		Snapshot:    &protocol.VMSnapshotRequest{SnapshotIDs: ids},
	}
}

func TestBulkSnapshotDeleteSucceedsInOrderWithDeterministicIDs(t *testing.T) {
	l := newCloneLab(t)
	engine := vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir))
	cmd := bulkDeleteCmd(l.spec, "bulk-op-1", "snap-1", "snap-2", "snap-3")
	calls := installBulkDeleteStepDrive(t, func(protocol.Command) (protocol.Result, error) {
		return protocol.Result{Status: "succeeded"}, nil
	})
	res, err := runSnapshotOperation(context.Background(), l.s, engine, cmd, 20)
	if err != nil || res.Status != "succeeded" || res.OperationID != "bulk-op-1" || res.Error != "" {
		t.Fatalf("bulk delete result = %+v, err = %v", res, err)
	}
	got := *calls
	if len(got) != 3 {
		t.Fatalf("calls = %d, want 3", len(got))
	}
	wantIDs := []string{"snap-1", "snap-2", "snap-3"}
	for i, snapID := range wantIDs {
		step := got[i]
		wantOpID := bulkSnapshotDeleteID("bulk-op-1", snapID)
		if step.command.Kind != "snapshot-delete" || step.command.OperationID != wantOpID ||
			!protocol.ValidSnapshotOperationID(wantOpID) || !strings.HasPrefix(wantOpID, "sdel-") ||
			step.command.Snapshot == nil || step.command.Snapshot.SnapshotID != snapID ||
			len(step.command.Snapshot.SnapshotIDs) != 0 || step.order != uint64(20+i+1) {
			t.Fatalf("step %d = %+v, want snap=%s op=%s order=%d", i, step, snapID, wantOpID, 20+i+1)
		}
	}
	if bulkSnapshotDeleteID("bulk-op-1", "snap-1") == bulkSnapshotDeleteID("bulk-op-1", "snap-2") ||
		bulkSnapshotDeleteID("bulk-op-1", "snap-1") == bulkSnapshotDeleteID("bulk-op-2", "snap-1") {
		t.Fatal("bulk snapshot delete sub-operation IDs must be distinct per operation and snapshot")
	}
}

func TestBulkSnapshotDeleteRedriveSkipsAlreadyDeletedSnapshots(t *testing.T) {
	l := newCloneLab(t)
	engine := vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir))
	cmd := bulkDeleteCmd(l.spec, "bulk-op-redrive", "snap-1", "snap-2", "snap-3")
	calls := installBulkDeleteStepDrive(t, func(sub protocol.Command) (protocol.Result, error) {
		if sub.Snapshot.SnapshotID == "snap-1" || sub.Snapshot.SnapshotID == "snap-2" {
			return protocol.Result{Status: "failed", Error: ErrSnapshotTargetNotFound.Error()}, nil
		}
		return protocol.Result{Status: "succeeded"}, nil
	})
	res, err := runSnapshotOperation(context.Background(), l.s, engine, cmd, 10)
	if err != nil || res.Status != "succeeded" || res.OperationID != cmd.OperationID {
		t.Fatalf("redrive result = %+v, err = %v", res, err)
	}
	if len(*calls) != 3 {
		t.Fatalf("calls = %d, want 3", len(*calls))
	}
}

func TestBulkSnapshotDeletePausesForRedriveOnNeedsAttentionOrError(t *testing.T) {
	l := newCloneLab(t)
	engine := vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir))
	cmd := bulkDeleteCmd(l.spec, "bulk-op-pause", "snap-1", "snap-2", "snap-3")

	for name, reply := range map[string]func(protocol.Command) (protocol.Result, error){
		"needs_attention": func(sub protocol.Command) (protocol.Result, error) {
			if sub.Snapshot.SnapshotID == "snap-2" {
				return protocol.Result{Status: "needs_attention", Error: "master unreachable"}, nil
			}
			return protocol.Result{Status: "succeeded"}, nil
		},
		"pending": func(sub protocol.Command) (protocol.Result, error) {
			if sub.Snapshot.SnapshotID == "snap-2" {
				return protocol.Result{Status: "pending"}, nil
			}
			return protocol.Result{Status: "succeeded"}, nil
		},
		"step error": func(sub protocol.Command) (protocol.Result, error) {
			if sub.Snapshot.SnapshotID == "snap-2" {
				return protocol.Result{}, errors.New("connection cut")
			}
			return protocol.Result{Status: "succeeded"}, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			calls := installBulkDeleteStepDrive(t, reply)
			res, err := runSnapshotOperation(context.Background(), l.s, engine, cmd, 30)
			if err != nil || res.Status != "needs_attention" || res.OperationID != cmd.OperationID {
				t.Fatalf("result = %+v, err = %v, want needs_attention", res, err)
			}
			if !strings.Contains(res.Error, "deleted 1 of 3 snapshots; snapshot snap-2") {
				t.Fatalf("error = %q, want progress and snapshot snap-2", res.Error)
			}
			if len(*calls) != 2 {
				t.Fatalf("calls = %d, want 2 (stopped before snap-3)", len(*calls))
			}
		})
	}
}

func TestBulkSnapshotDeleteReportsMidBatchHardFailure(t *testing.T) {
	l := newCloneLab(t)
	engine := vmhost.NewManaged(filepath.Join(l.s.dir, vmhost.JournalDir))
	cmd := bulkDeleteCmd(l.spec, "bulk-op-fail", "snap-1", "snap-2", "snap-3")
	calls := installBulkDeleteStepDrive(t, func(sub protocol.Command) (protocol.Result, error) {
		if sub.Snapshot.SnapshotID == "snap-2" {
			return protocol.Result{Status: "failed", Error: "media overlay active"}, nil
		}
		return protocol.Result{Status: "succeeded"}, nil
	})
	res, err := runSnapshotOperation(context.Background(), l.s, engine, cmd, 40)
	if err != nil || res.Status != "failed" || res.OperationID != cmd.OperationID {
		t.Fatalf("result = %+v, err = %v, want failed", res, err)
	}
	wantErr := "deleted 1 of 3 snapshots; snapshot snap-2 failed: media overlay active"
	if res.Error != wantErr {
		t.Fatalf("error = %q, want %q", res.Error, wantErr)
	}
	if len(*calls) != 2 {
		t.Fatalf("calls = %d, want 2 (stopped before snap-3)", len(*calls))
	}
}

func TestBulkSnapshotDeleteAdmissionDeduplicationAndOrderSpan(t *testing.T) {
	l := newCloneLab(t)
	cmd := bulkDeleteCmd(l.spec, "bulk-admit-1", "snap-1", "snap-2")
	if !validSnapshotAdmissionRequest(&cmd) {
		t.Fatal("valid bulk snapshot delete refused by admission check")
	}
	sameID := bulkDeleteCmd(l.spec, "snap-1", "snap-1", "snap-2")
	if validSnapshotAdmissionRequest(&sameID) {
		t.Fatal("bulk delete with OperationID matching a SnapshotID was admitted")
	}
	hybrid := protocol.Command{
		OperationID: "hybrid-1",
		Kind:        "snapshot-delete",
		VM:          &l.spec,
		Snapshot:    &protocol.VMSnapshotRequest{SnapshotID: "snap-1", SnapshotIDs: []string{"snap-2"}},
	}
	if validSnapshotAdmissionRequest(&hybrid) {
		t.Fatal("hybrid single+bulk snapshot delete was admitted")
	}
	if !sameSnapshotRequest(cmd.Snapshot, &protocol.VMSnapshotRequest{SnapshotIDs: []string{"snap-1", "snap-2"}}, "snapshot-delete") {
		t.Fatal("identical bulk delete snapshot_ids did not match")
	}
	if sameSnapshotRequest(cmd.Snapshot, &protocol.VMSnapshotRequest{SnapshotIDs: []string{"snap-2", "snap-1"}}, "snapshot-delete") {
		t.Fatal("reordered bulk delete snapshot_ids matched")
	}

	nextCmd := protocol.Command{OperationID: "after-bulk", Kind: "snapshot-create", VM: &l.spec, Snapshot: &protocol.VMSnapshotRequest{Name: "later"}}
	if err := applyResponse(l.s, protocol.ReportResponse{Commands: []protocol.Command{cmd, nextCmd}}); err != nil {
		t.Fatalf("applyResponse: %v", err)
	}
	bulkEntry := l.s.State.Journal[cmd.OperationID]
	nextEntry := l.s.State.Journal[nextCmd.OperationID]
	if bulkEntry.OrderSpan != 2 {
		t.Fatalf("OrderSpan = %d, want 2", bulkEntry.OrderSpan)
	}
	if nextEntry.Order != bulkEntry.Order+bulkEntry.OrderSpan+1 {
		t.Fatalf("next order = %d, want %d", nextEntry.Order, bulkEntry.Order+bulkEntry.OrderSpan+1)
	}
	if !reflect.DeepEqual(bulkEntry.Command.Snapshot.SnapshotIDs, []string{"snap-1", "snap-2"}) {
		t.Fatalf("stored snapshot_ids = %v", bulkEntry.Command.Snapshot.SnapshotIDs)
	}
}

// With its master powered off, a member lists a shared VM's snapshots on its stats channel from
// its replica of the cluster records, with the create or delete it finished and the master has
// not settled yet applied. A VM another host owns is refused.
func TestMemberListsSharedVMSnapshotsWithMasterOff(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	autostartVirsh(t, labVMA, labVMB)
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	storage := labSharedStorage(t)
	writeAppliedClusterStorage(t, master, storage)
	storage.HostID = "member-1"
	writeAppliedClusterStorage(t, member, storage)
	shared := labSpec(labVMB, "member-1")
	writeAppliedClusterVMSpec(t, member, shared)
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: labVMB, HostID: "member-1", State: "stopped", Epoch: 1, Spec: shared}
	reservation := func(id, kind string) protocol.ClusterVMRecoveryReservation {
		r, err := clusterVMRecoveryReservationFor(record, id, kind, strings.Repeat("c", 64), 1)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	point := func(id string) protocol.ClusterVMSnapshot {
		return snapshotDescriptorForTest(reservation(id, "snapshot-create"), id, "")
	}
	first, second, third := point("snapshot-first"), point("snapshot-second"), point("snapshot-third")
	record.Snapshots = []protocol.ClusterVMSnapshot{first, second}
	writeClusterVMRecord(t, master, record)
	writeClusterVMRecord(t, master, labOwnedVM(labVMA, "master-1"))

	previous := snapshotRecoveryEvidence
	t.Cleanup(func() { snapshotRecoveryEvidence = previous })
	snapshotRecoveryEvidence = func(_ *vmhost.ManagedEngine, _ context.Context, r protocol.ClusterVMRecoveryReservation) (protocol.ClusterVMRecoveryEvidence, error) {
		evidence := protocol.ClusterVMRecoveryEvidence{Reservation: r, Outcome: "completed", JournalSHA256: strings.Repeat("d", 64)}
		if r.Kind == "snapshot-create" {
			evidence.Snapshot = &third
		}
		return evidence, nil
	}
	ask := func(vmID string) ([]protocol.ClusterVMSnapshot, *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		statsChannelHandler(http.NotFoundHandler(), member).ServeHTTP(w, httptest.NewRequest("GET", "/vm-snapshots?vm_id="+vmID, nil))
		var listed []protocol.ClusterVMSnapshot
		if w.Code == 200 && json.Unmarshal(w.Body.Bytes(), &listed) != nil {
			t.Fatalf("snapshot list is not JSON: %s", w.Body.String())
		}
		return listed, w
	}
	// pending reserves an operation of this host on the master, which replicates it.
	pending := func(r protocol.ClusterVMRecoveryReservation, descriptor *protocol.ClusterVMSnapshot) {
		lab.powerOn("master-1")
		record.PendingRecovery, record.PendingSnapshot = &r, descriptor
		writeClusterVMRecord(t, master, record)
		pushReplicas(t, master)
		lab.powerOff("master-1")
	}

	pending(reservation("snapshot-third", "snapshot-create"), &third)
	if listed, w := ask(labVMB); w.Code != 200 || !reflect.DeepEqual(listed, []protocol.ClusterVMSnapshot{first, second, third}) {
		t.Fatalf("shared VM with an unsettled create: %d %s", w.Code, w.Body.String())
	}
	deletion, err := clusterVMDeleteReservationFor(record, "snapshot-delete-first", strings.Repeat("d", 64), 2, first)
	if err != nil {
		t.Fatal(err)
	}
	pending(deletion, nil)
	if listed, w := ask(labVMB); w.Code != 200 || !reflect.DeepEqual(listed, []protocol.ClusterVMSnapshot{second}) {
		t.Fatalf("shared VM with an unsettled delete: %d %s", w.Code, w.Body.String())
	}
	if _, w := ask(labVMA); w.Code != 503 || !strings.Contains(w.Body.String(), "is on host master-1") {
		t.Fatalf("VM another host owns: %d %s", w.Code, w.Body.String())
	}
	// The master settled each operation after the replica was taken, then went off: the journal
	// no longer awaits settlement and holds the settled outcome.
	settled := snapshotRecoveryEvidence
	previousSettled := settledSnapshotEvidence
	t.Cleanup(func() { settledSnapshotEvidence = previousSettled })
	snapshotRecoveryEvidence = func(*vmhost.ManagedEngine, context.Context, protocol.ClusterVMRecoveryReservation) (protocol.ClusterVMRecoveryEvidence, error) {
		return protocol.ClusterVMRecoveryEvidence{}, errors.New("snapshot recovery is settled")
	}
	settledSnapshotEvidence = func(engine *vmhost.ManagedEngine, r protocol.ClusterVMRecoveryReservation) (protocol.ClusterVMRecoveryEvidence, error) {
		return settled(engine, context.Background(), r)
	}
	pending(reservation("snapshot-third", "snapshot-create"), &third)
	if listed, w := ask(labVMB); w.Code != 200 || !reflect.DeepEqual(listed, []protocol.ClusterVMSnapshot{first, second, third}) {
		t.Fatalf("shared VM with a create settled after the replica: %d %s", w.Code, w.Body.String())
	}
	pending(deletion, nil)
	if listed, w := ask(labVMB); w.Code != 200 || !reflect.DeepEqual(listed, []protocol.ClusterVMSnapshot{second}) {
		t.Fatalf("shared VM with a delete settled after the replica: %d %s", w.Code, w.Body.String())
	}
}
