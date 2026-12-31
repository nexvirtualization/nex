// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func cpuVendorPinFixture(t *testing.T) (*Store, protocol.Command, protocol.Command) {
	t.Helper()
	s, vm := sharedMediaVMStore(t)
	vm.CPU.Model = "qemu64-v1"
	vm.MediaID, vm.Boot.MediaBootOrder, vm.Disks[0].BootOrder = "", 0, 1
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, vm.ID+"-disk.qcow2"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	create := protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: vm}
	writeCPUVendorPinJournal(t, s, create, "succeeded", "defined")
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[vm.ID]
	record.Spec = *vm
	state.VMs[vm.ID] = record
	if err = saveClusterVMs(s, state); err != nil {
		t.Fatal(err)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	cache := clusterCPUCacheOf(s)
	cache.mu.Lock()
	cache.membership = membership
	cache.baseline = protocol.CPUBaseline{Model: "qemu64-v1", VendorID: protocol.GuestCPUVendorIntel, ObservedAt: time.Now()}
	cache.mu.Unlock()
	start := protocol.Command{OperationID: "start-cpu-pin", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}
	pin, ok := ClusterVMCPUPin(context.Background(), s, start)
	if !ok {
		t.Fatal("stopped generic CPU did not produce a vendor update")
	}
	s.State.Journal[start.OperationID] = JournalEntry{Command: &start, Status: "pending"}
	return s, start, pin
}

func writeCPUVendorPinJournal(t *testing.T, s *Store, command protocol.Command, status, stage string) {
	t.Helper()
	layout := vmhost.MigrationLayout{Disks: []string{filepath.Join(s.dir, vmhost.JournalDir, command.VM.ID+"-disk.qcow2")}, Targets: []string{"vda"}, MediaTarget: "sda", DriversTarget: "sdb"}
	layout.DiskChains = [][]string{{layout.Disks[0]}}
	if command.VM.Disks[0].StorageID == "repo-lvm" {
		layout = manifestLayout(*command.VM)
	}
	data, err := json.Marshal(map[string]any{
		"command": command, "result": protocol.Result{OperationID: command.OperationID, Status: status}, "stage": stage,
		"disks": layout.Disks, "disk_chains": layout.DiskChains, "targets": layout.Targets,
		"media_target": layout.MediaTarget, "drivers_target": layout.DriversTarget,
	})
	if err == nil {
		err = os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, command.OperationID+".json"), data, 0600)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func admitCPUVendorPinReplay(t *testing.T, s *Store, pin protocol.Command) func(protocol.Result, error) error {
	t.Helper()
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	previous := state.VMs[pin.VM.ID].Spec
	if err = clusterVMLocalUpdate(s, pin.VM.ID, "update-reserve", pin.OperationID, &previous, pin.VM, nil); err != nil {
		t.Fatal(err)
	}
	// This is the restart boundary after admission and native journaling. Replay
	// must retain the exact owner reservation, without rerunning KVM placement.
	writeCPUVendorPinJournal(t, s, pin, "pending", "prepared")
	finish, err := AdmitClusterVMExecution(context.Background(), s, pin)
	if err != nil || finish == nil {
		t.Fatalf("stopped CPU update replay admission: %v", err)
	}
	return finish
}

func TestCPUVendorPinCommitsWithoutAnAdoptableSubtask(t *testing.T) {
	ctx := context.Background()
	s, start, pin := cpuVendorPinFixture(t)
	finish := admitCPUVendorPinReplay(t, s, pin)
	// Simulate the native define's durable completion boundary, then use the real
	// owner-commit callback and report projection. No real libvirt is involved.
	writeCPUVendorPinJournal(t, s, pin, "succeeded", "defined")
	if err := finish(protocol.Result{OperationID: pin.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatalf("CPU pin owner commit: %v", err)
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[pin.VM.ID]
	if record.PendingUpdate != nil || !reflect.DeepEqual(record.Spec, *pin.VM) {
		t.Fatalf("CPU pin did not durably commit the exact definition: %+v", record)
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	journaled, ok := engine.JournaledCommand(pin.OperationID)
	if !ok || !reflect.DeepEqual(journaled, pin) {
		t.Fatalf("CPU pin lost its durable native journal: %+v", journaled)
	}
	managed, checks := engine.Applied(ctx)
	if !managedVMChecksReady(checks) {
		t.Fatalf("managed report unavailable: %+v", checks)
	}
	outcomes := confirmClusterVMUpdateOutcomes(ctx, s, commandOutcomes(s.State.Journal, managed.Outcomes), managed.Storage)
	parentFound := false
	for _, outcome := range outcomes {
		if outcome.OperationID == pin.OperationID {
			t.Fatalf("internal CPU pin became a Controller/adoption task: %+v", outcome)
		}
		if outcome.OperationID == start.OperationID {
			parentFound = outcome.Kind == "vm-power" && outcome.Status == "queued"
		}
	}
	if !parentFound {
		t.Fatalf("the parent start stopped owning completion: %+v", outcomes)
	}
}

func TestUnresolvedCPUVendorPinKeepsParentStartFenced(t *testing.T) {
	ctx := context.Background()
	s, start, pin := cpuVendorPinFixture(t)
	admitCPUVendorPinReplay(t, s, pin)
	writeCPUVendorPinJournal(t, s, pin, "needs_attention", "defining")
	if _, err := AdmitClusterVMExecution(ctx, s, start); err == nil {
		t.Fatal("parent start bypassed the unresolved CPU definition update")
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	record := state.VMs[pin.VM.ID]
	if record.PendingUpdate == nil || record.PendingUpdate.OperationID != pin.OperationID || record.Spec.CPU.VendorID != "" {
		t.Fatalf("uncertain pin lost its reservation or changed the committed CPU: %+v", record)
	}
	// The operator reads what happened to the start, never why the inner step ended.
	stopping, cancel := context.WithCancel(ctx)
	cancel()
	result, err := runManagedVMCommand(stopping, vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)), s, start)
	if err != nil || result.Status != "needs_attention" || result.Error != "The VM was not started because its CPU change is not confirmed yet. Core will try again." {
		t.Fatalf("start = %+v, %v", result, err)
	}
}

func TestCPUVendorPinOutcomeClassificationKeepsOperatorCommands(t *testing.T) {
	id := "cpu-vendor-" + strings.Repeat("a", 53)
	for _, status := range []string{"succeeded", "failed", "needs_attention"} {
		t.Run(status, func(t *testing.T) {
			outcome := protocol.ManagedOutcome{OperationID: id, Kind: "vm-update", Status: status}
			if got := commandOutcomes(nil, []protocol.ManagedOutcome{outcome}); len(got) != 0 {
				t.Fatalf("internal CPU substep became an adoptable operation: %+v", got)
			}
			command := protocol.Command{OperationID: id, Kind: "vm-update"}
			journal := map[string]JournalEntry{id: {Command: &command, Status: status}}
			if got := commandOutcomes(journal, []protocol.ManagedOutcome{outcome}); len(got) != 1 || !reflect.DeepEqual(got[0], outcome) {
				t.Fatalf("operator command sharing the ID syntax was hidden: %+v", got)
			}
		})
	}
	for _, id := range []string{"cpu-vendor-", "cpu-vendor-" + strings.Repeat("a", 52), "cpu-vendor-" + strings.Repeat("a", 54), "cpu-vendor-" + strings.Repeat("g", 53)} {
		outcome := protocol.ManagedOutcome{OperationID: id, Kind: "vm-update", Status: "succeeded"}
		if got := commandOutcomes(nil, []protocol.ManagedOutcome{outcome}); len(got) != 1 {
			t.Fatalf("unrelated operation %q was hidden", id)
		}
	}
}

func TestCPUVendorPinSyntaxPreservesJournaledBackupWithoutNativeOutcome(t *testing.T) {
	for _, status := range []string{"pending", "failed"} {
		t.Run(status, func(t *testing.T) {
			s := testStore(t)
			id := "cpu-vendor-" + strings.Repeat("a", 53)
			requested := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
			observed := requested.Add(time.Minute)
			command := protocol.Command{
				OperationID: id, Kind: protocol.BackupKindBackupNow,
				VM:     &protocol.VMCreateSpec{ID: "vm-1", Name: "Example VM"},
				Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"},
			}
			detail := ""
			if status == "failed" {
				detail = "backup rejected before native execution"
			}
			s.State.Journal = map[string]JournalEntry{id: {
				Command: &command, Status: status, Error: detail,
				RequestedAt: requested, ObservedAt: observed, Acknowledged: true,
			}}
			if err := s.Save(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(filepath.Join(s.dir, "state.json"))
			if err != nil {
				t.Fatal(err)
			}
			var durable State
			if err := json.Unmarshal(raw, &durable); err != nil {
				t.Fatal(err)
			}
			wantStatus := status
			if status == "pending" {
				wantStatus = "queued"
			}
			want := []protocol.ManagedOutcome{{
				OperationID: id, Kind: protocol.BackupKindBackupNow,
				ID: command.VM.ID, Name: command.VM.Name, Status: wantStatus, Error: detail,
				RequestedAt: requested, ObservedAt: observed,
			}}
			internal := []protocol.ManagedOutcome{
				{OperationID: "cpu-vendor-" + strings.Repeat("b", 53), Kind: "vm-update", Status: "succeeded"},
				{OperationID: vmhost.MigrationJournalID("internal-move"), Kind: "vm-update", Status: "failed"},
			}
			for _, native := range [][]protocol.ManagedOutcome{nil, internal} {
				if got := commandOutcomes(durable.Journal, native); !reflect.DeepEqual(got, want) {
					t.Fatalf("public backup lost during Core adoption or internal steps leaked: got %+v, want %+v", got, want)
				}
			}
		})
	}
}

func TestCPUVendorPinRejectsUnsuitableBaselineWithoutHostWork(t *testing.T) {
	for _, baseline := range []protocol.CPUBaseline{{}, {Model: "qemu64-v1", ObservedAt: time.Now()}, {VendorID: protocol.GuestCPUVendorIntel, Error: "unavailable", ObservedAt: time.Now()}} {
		t.Run(baseline.Error+baseline.VendorID+baseline.Model, func(t *testing.T) {
			s, start, _ := cpuVendorPinFixture(t)
			cache := clusterCPUCacheOf(s)
			cache.mu.Lock()
			cache.baseline = baseline
			cache.mu.Unlock()
			bin := t.TempDir()
			marker := filepath.Join(bin, "called")
			if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\ntouch '"+marker+"'\nexit 1\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			if got, ok := ClusterVMCPUPin(context.Background(), s, start); ok || !reflect.DeepEqual(got, start) {
				t.Fatalf("unsuitable baseline changed the start: %+v, %t", got, ok)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("cheap baseline rejection queried libvirt: %v", err)
			}
		})
	}
}

func TestCPUVendorPinMissingPredecessorCannotBypassReceiptOnFreshStart(t *testing.T) {
	ctx := context.Background()
	s, start, pin := cpuVendorPinFixture(t)
	writeCPUVendorPinJournal(t, s, pin, "succeeded", "defined")
	if err := os.Remove(filepath.Join(s.dir, vmhost.JournalDir, "create-1.json")); err != nil {
		t.Fatal(err)
	}
	clusterCPUCaches.Delete(s.dir)
	fresh := start
	fresh.OperationID = "fresh-with-incomplete-pin-history"
	if retry, ok := ClusterVMCPUPin(ctx, s, fresh); !ok || !reflect.DeepEqual(retry, pin) {
		t.Fatalf("incomplete predecessor history hid the unconfirmed current pin: %+v, %t", retry, ok)
	}
	if err := confirmClusterCPUVendorPin(ctx, s, *pin.VM); err == nil {
		t.Fatal("missing predecessor evidence was treated as no automatic pin")
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if confirmed, err := engine.VMUpdateClusterConfirmed(pin); err != nil || confirmed {
		t.Fatalf("incomplete history gained a receipt: %t, %v", confirmed, err)
	}
}

// A local VM's CPU fit at start is an edit like any other: its host admits, applies and settles
// it with no master round trip, the start follows at once, and the master learns the fitted
// definition from the host's inventory. A master that does not answer holds none of it.
func TestLocalVMCPUFitStartsWithoutAnAnsweringMaster(t *testing.T) {
	ctx := context.Background()
	_, master, member, local := localVMLab(t)
	local.CPU.Model = "qemu64"
	writeLabLocalVM(t, member, local)
	recordOnMaster(t, master, func(r *clusterVMRecord) { r.Spec = local })
	membership, err := Membership(member)
	if err != nil {
		t.Fatal(err)
	}
	cache := clusterCPUCacheOf(member)
	cache.mu.Lock()
	cache.membership = membership
	cache.baseline = protocol.CPUBaseline{Model: "qemu64", VendorID: protocol.GuestCPUVendorIntel, ObservedAt: time.Now()}
	cache.mu.Unlock()
	t.Cleanup(func() { clusterCPUCaches.Delete(member.dir) })
	// The host's native preflight needs KVM, which a test host may lack.
	previous := localClusterVMPlacement
	t.Cleanup(func() { localClusterVMPlacement = previous })
	localClusterVMPlacement = func(context.Context, *Store, uint64, string, protocol.Command) (clusterPlacementReply, error) {
		return clusterPlacementReply{}, nil
	}
	peer, err := loadClusterPeer(member)
	if err != nil {
		t.Fatal(err)
	}
	reachable := peer.MasterURL
	peer.MasterURL = silentMasterURL(t)
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}

	started := time.Now()
	start := labPower(member, labVMA, "start")
	pin, ok := ClusterVMCPUPin(ctx, member, start)
	if !ok || pin.VM.CPU.VendorID != protocol.GuestCPUVendorIntel {
		t.Fatalf("start of a generic CPU in a mixed-vendor cluster = %+v, %t", pin, ok)
	}
	finish, err := AdmitClusterVMExecution(ctx, member, pin)
	if err != nil {
		t.Fatalf("local CPU fit admission: %v", err)
	}
	storage, _ := vmhost.NewManaged(filepath.Join(member.dir, vmhost.JournalDir)).AppliedStorage()
	disk := ""
	for _, repo := range storage {
		if repo.ID == local.Disks[0].StorageID {
			disk = filepath.Join(repo.Path, "nex/vms", local.ID, "disk-0.qcow2")
		}
	}
	journal, err := json.Marshal(map[string]any{
		"command": pin, "result": protocol.Result{OperationID: pin.OperationID, Status: "succeeded"},
		"disks": []string{disk}, "targets": []string{"vda"},
	})
	if err == nil {
		err = os.WriteFile(filepath.Join(member.dir, vmhost.JournalDir, pin.OperationID+".json"), journal, 0600)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := finish(protocol.Result{OperationID: pin.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatalf("local CPU fit completion: %v", err)
	}
	if again, ok := ClusterVMCPUPin(ctx, member, start); ok {
		t.Fatalf("a settled CPU fit was applied again: %+v", again)
	}
	if _, err := AdmitClusterVMExecution(ctx, member, start); err != nil {
		t.Fatalf("local start after its CPU fit: %v", err)
	}
	if held := time.Since(started); held > 10*time.Second {
		t.Fatalf("the CPU fit and start waited %v on a master that does not answer", held)
	}

	peer.MasterURL = reachable
	if err := saveClusterPeer(member, peer); err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterVMInventory(ctx, member); err != nil {
		t.Fatal(err)
	}
	if got := clusterVMRecords(t, master)[labVMA].Spec; got.Revision != pin.VM.Revision || got.CPU.VendorID != protocol.GuestCPUVendorIntel {
		t.Fatalf("the master's record after the host's inventory: revision %d, CPU %+v", got.Revision, got.CPU)
	}
}

func TestCPUVendorPinReceiptRejectsDifferentCurrentSpec(t *testing.T) {
	ctx := context.Background()
	s, _, pin := cpuVendorPinFixture(t)
	finish := admitCPUVendorPinReplay(t, s, pin)
	writeCPUVendorPinJournal(t, s, pin, "succeeded", "defined")
	if err := finish(protocol.Result{OperationID: pin.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatal(err)
	}
	different := *pin.VM
	different.Name += "-different"
	if err := confirmClusterCPUVendorPin(ctx, s, different); err == nil {
		t.Fatal("a confirmed pin's receipt was reused for a different current definition")
	}
}
