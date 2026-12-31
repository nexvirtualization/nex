// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func offlineVMEditFixture(t *testing.T, ownerID, networkKind string, checksum bool) (*Store, *Store, protocol.VMCreateSpec) {
	t.Helper()
	lab := promotionLab(t, 2)
	master, owner := lab.host("master-1"), lab.host(ownerID)
	storage := protocol.StorageRegistration{ID: "local-1", ClusterID: owner.State.ClusterID, HostID: ownerID, Name: "Local", Path: t.TempDir(), Kind: protocol.StorageKindLocal, Generation: 1}
	writeAppliedClusterStorage(t, owner, storage)
	previous := *clusterVMTestSpec(labVMA, ownerID)
	previous.Disks[0].StorageID = storage.ID
	previous.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-1", Model: "virtio", MAC: "52:54:00:12:34:56", DisableRXChecksumOffload: checksum}}
	network := protocol.NetworkRegistration{ID: "net-1", ClusterID: owner.State.ClusterID, HostID: ownerID, Name: "Guest network", Kind: networkKind, Source: "br-test", Generation: 1}
	if networkKind == "private" {
		network.Source, _ = vmhost.PrivateNetworkDevices(network.ID)
		network.Private = &protocol.PrivateNetwork{VNI: 7, MTU: 1450, Bindings: []protocol.PrivateBinding{{HostID: ownerID, Interface: "eth0", Address: "192.0.2.1"}}}
	}
	writeAppliedClusterNetwork(t, owner, network)
	create := protocol.Command{OperationID: "create-offline-edit", Kind: "vm-create", VM: &previous}
	journal, err := json.Marshal(map[string]any{"command": create, "result": protocol.Result{OperationID: create.OperationID, Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owner.dir, vmhost.JournalDir, create.OperationID+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
	writeClusterVMRecord(t, master, clusterVMRecord{VMID: previous.ID, ClusterID: previous.ClusterID, HostID: ownerID, State: "stopped", Epoch: 1, Spec: previous})
	autostartVirsh(t, previous.ID)
	lab.powerOff("member-2")
	return master, owner, previous
}

func TestFreshNICChecksumUpdateReachesNativePlacementWithOfflinePeer(t *testing.T) {
	for _, ownerID := range []string{"master-1", "member-1"} {
		for _, policy := range []struct {
			name          string
			before, after bool
		}{{"enable", false, true}, {"disable", true, false}, {"preserve", true, true}} {
			t.Run(ownerID+"/"+policy.name, func(t *testing.T) {
				master, owner, previous := offlineVMEditFixture(t, ownerID, "bridge", policy.before)
				next := previous
				next.Revision++
				next.Description = "fresh offline edit"
				next.NICs = append([]protocol.VMNIC(nil), previous.NICs...)
				next.NICs[0].DisableRXChecksumOffload = policy.after
				const operationID = "fresh-offline-checksum-update"
				engine := vmhost.NewManaged(filepath.Join(owner.dir, vmhost.JournalDir))
				if _, found := engine.JournaledCommand(operationID); found {
					t.Fatal("fresh update already has a journal")
				}
				err := clusterVMUpdateRequestPeer(context.Background(), owner, next.ID, "update-reserve", operationID, &previous, &next, nil)
				if err == nil || !strings.Contains(err.Error(), "record of the VM's disks is incomplete") {
					t.Fatalf("fresh update did not reach the native disk-layout fence: %v", err)
				}
				command := protocol.Command{OperationID: operationID, Kind: "vm-update", VM: &next}
				if _, err := AdmitClusterVMExecution(context.Background(), owner, command); err == nil || !strings.Contains(err.Error(), "record of the VM's disks is incomplete") {
					t.Fatalf("fresh execution admission did not reach the native disk-layout fence: %v", err)
				}
				record := mustLoadClusterVMs(t, master).VMs[next.ID]
				if record.PendingUpdate != nil || !clusterVMRecordMatchesSpec(record, previous) {
					t.Fatalf("native placement refusal changed owner state: %+v", record)
				}
				if _, found := engine.JournaledCommand(operationID); found {
					t.Fatal("read-only placement wrote an update journal")
				}
			})
		}
	}
}

func TestFreshPrivateNetworkUpdateUsesLocalOwnerVerifier(t *testing.T) {
	for _, ownerID := range []string{"master-1", "member-1"} {
		t.Run(ownerID, func(t *testing.T) {
			_, owner, previous := offlineVMEditFixture(t, ownerID, "private", false)
			next := previous
			next.Revision++
			next.Description = "fresh private network edit"
			next.NICs = append([]protocol.VMNIC(nil), previous.NICs...)
			next.NICs[0].DisableRXChecksumOffload = true
			command := protocol.Command{OperationID: "fresh-private-update", Kind: "vm-update", VM: &next}
			engine := vmhost.NewManaged(filepath.Join(owner.dir, vmhost.JournalDir))
			if _, found := engine.JournaledCommand(command.OperationID); found {
				t.Fatal("fresh private update already has a journal")
			}
			_, err := clusterVMCommandExecutionContext(context.Background(), owner, command)
			if err == nil || err.Error() != "private network local transport or policy is unavailable" {
				t.Fatalf("unchanged claims did not reach the current local verifier: %v", err)
			}
			if _, err := privateNetworkLocalVMContext(context.Background(), owner, next, false); err == nil || err.Error() != "VM definition no longer matches its local owner" {
				t.Fatalf("start accepted a changed definition: %v", err)
			}
			next.NICs[0].MAC = "52:54:00:12:34:57"
			if _, err := privateNetworkLocalVMContext(context.Background(), owner, next, true); err == nil || err.Error() != "VM definition no longer matches its local owner" {
				t.Fatalf("local update accepted changed address claims: %v", err)
			}
			_, err = clusterVMCommandExecutionContext(context.Background(), owner, command)
			if err == nil || err.Error() != "private network access is unavailable or stale" {
				t.Fatalf("changed claims bypassed master-authorized private access: %v", err)
			}
		})
	}
}

func offlineSucceededVMUpdateFixture(t *testing.T, ownerID string) (*Store, *Store, protocol.Command, func() []string) {
	t.Helper()
	master, owner, previous := offlineVMEditFixture(t, ownerID, "bridge", false)
	next := previous
	next.Revision++
	next.Description = "succeeded offline edit"
	next.NICs = append([]protocol.VMNIC(nil), previous.NICs...)
	next.NICs[0].DisableRXChecksumOffload = true
	command := protocol.Command{OperationID: "succeeded-offline-update", Kind: "vm-update", VM: &next}
	record := mustLoadClusterVMs(t, master).VMs[previous.ID]
	record.Epoch = 7
	if err := reserveClusterVMUpdate(&record, ownerID, command.OperationID, next); err != nil {
		t.Fatal(err)
	}
	writeClusterVMRecord(t, master, record)
	state := mustLoadClusterVMs(t, master)
	delete(state.Inventory, "member-2")
	if err := saveClusterVMs(master, state); err != nil {
		t.Fatal(err)
	}
	journal, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: command.OperationID, Status: "succeeded"}, "stage": "defined"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(owner.dir, vmhost.JournalDir, command.OperationID+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
	return master, owner, command, autostartVirsh(t, next.ID)
}

func TestSucceededVMUpdateRetrySettlesWithOfflinePeer(t *testing.T) {
	for _, ownerID := range []string{"master-1", "member-1"} {
		t.Run(ownerID, func(t *testing.T) {
			master, owner, command, nativeCalls := offlineSucceededVMUpdateFixture(t, ownerID)
			ctx := context.Background()
			if err := PublishClusterVMInventory(ctx, master); !errors.Is(err, errClusterVMInventoryIncomplete) {
				t.Fatalf("unrelated absent peer did not block global inventory: %v", err)
			}
			before := mustLoadClusterVMs(t, master).VMs[command.VM.ID]
			if before.PendingUpdate == nil || before.Spec.Revision != command.VM.Revision-1 {
				t.Fatalf("fixture has no unsettled native success: %+v", before)
			}
			engine := vmhost.NewManaged(filepath.Join(owner.dir, vmhost.JournalDir))
			for attempt := 0; attempt < 2; attempt++ {
				finish, err := AdmitClusterVMExecution(ctx, owner, command)
				if err != nil {
					t.Fatalf("exact succeeded retry %d refused: %v", attempt, err)
				}
				callsBefore := nativeCalls()
				result, err := engine.Execute(ctx, command, nil)
				if err != nil || result.Status != "succeeded" {
					t.Fatalf("native journal replay: %+v, %v", result, err)
				}
				if !reflect.DeepEqual(callsBefore, nativeCalls()) {
					t.Fatal("succeeded journal replay reexecuted native work")
				}
				if err := finish(result, nil); err != nil {
					t.Fatalf("retry receipt: %v", err)
				}
				after := mustLoadClusterVMs(t, master).VMs[command.VM.ID]
				if after.PendingUpdate != nil || !clusterVMRecordMatchesSpec(after, *command.VM) || after.Epoch != before.Epoch || after.State != before.State {
					t.Fatalf("retry did not settle the exact owner definition: %+v", after)
				}
			}
			if err := PublishClusterVMInventory(ctx, master); !errors.Is(err, errClusterVMInventoryIncomplete) {
				t.Fatalf("receipt recovery broadened global inventory admission: %v", err)
			}
			for _, call := range nativeCalls() {
				if !strings.HasPrefix(call, "list ") && !strings.HasPrefix(call, "domstate ") && !strings.HasPrefix(call, "dominfo ") {
					t.Fatalf("receipt retry performed native mutation: %q", call)
				}
			}
		})
	}
}

func TestSucceededVMUpdateRetryWithOfflinePeerRefusesMismatches(t *testing.T) {
	for _, ownerID := range []string{"master-1", "member-1"} {
		for _, mismatch := range []string{"command-operation", "command-definition", "reservation-operation", "reservation-definition", "previous-definition", "owner", "no-reservation", "changed-nic", "superseded"} {
			t.Run(ownerID+"/"+mismatch, func(t *testing.T) {
				master, owner, command, _ := offlineSucceededVMUpdateFixture(t, ownerID)
				record := mustLoadClusterVMs(t, master).VMs[command.VM.ID]
				switch mismatch {
				case "command-operation":
					command.OperationID = "different-update"
				case "command-definition":
					command.VM.Description = "different request"
				case "reservation-operation":
					record.PendingUpdate.OperationID = "different-update"
				case "reservation-definition":
					record.PendingUpdate.Next.Description = "different reservation"
				case "previous-definition":
					record.Spec.Description = "different previous definition"
				case "owner":
					record.HostID, record.Spec.HostID, record.PendingUpdate.Next.HostID = "member-2", "member-2", "member-2"
				case "no-reservation":
					record.PendingUpdate = nil
				case "changed-nic":
					record.Spec.NICs[0].MAC = "52:54:00:12:34:57"
					previousCommand := protocol.Command{OperationID: "create-offline-edit", Kind: "vm-create", VM: &record.Spec}
					journal, err := json.Marshal(map[string]any{"command": previousCommand, "result": protocol.Result{OperationID: previousCommand.OperationID, Status: "succeeded"}})
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(owner.dir, vmhost.JournalDir, previousCommand.OperationID+".json"), journal, 0600); err != nil {
						t.Fatal(err)
					}
				case "superseded":
					peer, err := loadClusterPeer(owner)
					if err != nil {
						t.Fatal(err)
					}
					peer.Restricted = &clusterRestrictedRecord{Kind: mismatch}
					if err := saveClusterPeer(owner, peer); err != nil {
						t.Fatal(err)
					}
				}
				writeClusterVMRecord(t, master, record)
				_, err := AdmitClusterVMExecution(context.Background(), owner, command)
				// With no reservation the master's record holds nothing for this local VM, so its
				// owner on the master admits the retry of its own succeeded edit from its records;
				// a member without a replica still asks the master, which refuses.
				if mismatch == "no-reservation" && ownerID == "master-1" {
					if err != nil {
						t.Fatalf("the owner refused the retry of its own succeeded edit: %v", err)
					}
				} else if err == nil {
					t.Fatal("mismatched or unauthorized retry was admitted")
				}
				if after := mustLoadClusterVMs(t, master).VMs[command.VM.ID]; !reflect.DeepEqual(after, record) {
					t.Fatalf("refused retry changed durable owner state: %+v", after)
				}
			})
		}
	}
}
