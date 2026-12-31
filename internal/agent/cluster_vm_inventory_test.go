// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestPublishClusterVMInventoryRefreshesStaleMemberAndAcceptsPartialSnapshot(t *testing.T) {
	master := peerStore(t, "master-1", "cluster-1")
	memberA := peerStore(t, "member-a", "other-cluster")
	memberB := peerStore(t, "member-b", "other-cluster")
	csr, err := ClusterJoinCSR(memberA)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = CreateClusterJoinOffer(master, "https://master.example.test", memberA.State.HostID, csr); err != nil {
		t.Fatal(err)
	}
	config, err := ClusterPeerTLSConfig(master)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(ClusterPeerHandler(master))
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	join := func(member *Store) {
		memberCSR, err := ClusterJoinCSR(member)
		if err != nil {
			t.Fatal(err)
		}
		ca, offer, err := CreateClusterJoinOffer(master, server.URL, member.State.HostID, memberCSR)
		if err != nil {
			t.Fatal(err)
		}
		if err = JoinClusterPeer(context.Background(), member, server.URL, ca, offer); err != nil {
			t.Fatal(err)
		}
	}
	join(memberA) // member A retains generation 2 after member B joins.
	join(memberB)
	before, err := Membership(memberA)
	if err != nil || before.Generation != 2 {
		t.Fatalf("stale member setup = %#v, %v", before, err)
	}
	if err = PublishClusterVMInventory(context.Background(), memberA); err != nil {
		t.Fatalf("stale member inventory did not refresh/retry: %v", err)
	}
	after, err := Membership(memberA)
	if err != nil || after.Generation != 3 {
		t.Fatalf("refreshed member membership = %#v, %v", after, err)
	}
	state, err := loadClusterVMs(master)
	if err != nil || state.Inventory[memberA.State.HostID].Generation != 3 || len(state.VMs) != 0 {
		t.Fatalf("partial current snapshot was not retained without owners: %#v, %v", state, err)
	}
}

func TestClusterVMInventoryAcceptsRealHealthyManagedObservations(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	storage := protocol.StorageRegistration{ID: "repo-1", ClusterID: "cluster-1", HostID: "host-a", Name: "shared", Kind: protocol.StorageKindNFS, Source: protocol.StorageSource{NFS: &protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/exports", Directory: "guests"}}, Generation: 1}
	journal := map[string]any{"command": protocol.Command{OperationID: "register-1", Kind: "storage-register", Storage: &storage}, "result": protocol.Result{OperationID: "register-1", Status: "succeeded"}, "applied_storage": storage}
	b, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "register-1.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	inv, err := localClusterVMInventory(context.Background(), s, 1)
	if err != nil || inv.Storage[storage.ID] != storage.Identity {
		t.Fatalf("healthy local inventory = %#v, %v", inv, err)
	}
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{"host-a": inv}}
	if err = seedClusterVMOwners(s, membership, &state, "host-a", clusterMasterSharedStorage(s)); err != nil {
		t.Fatalf("healthy master inventory was rejected: %v", err)
	}
}

func failedStartInventoryFixture(t *testing.T) (*Store, protocol.VMCreateSpec) {
	t.Helper()
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	storage := protocol.StorageRegistration{ID: "local-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "local", Path: t.TempDir(), Kind: protocol.StorageKindLocal, Generation: 1}
	vm := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	vm.Disks[0].StorageID = storage.ID
	if err := os.MkdirAll(filepath.Join(s.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, record any) {
		t.Helper()
		b, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, name+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("register-local", map[string]any{"command": protocol.Command{OperationID: "register-local", Kind: "storage-register", Storage: &storage}, "result": protocol.Result{OperationID: "register-local", Status: "succeeded"}, "applied_storage": storage})
	write("create-local", map[string]any{"command": protocol.Command{OperationID: "create-local", Kind: "vm-create", VM: &vm}, "result": protocol.Result{OperationID: "create-local", Status: "succeeded"}})
	autostartVirsh(t, vm.ID)
	return s, vm
}

func TestClusterVMInventorySettlesExactFailedStartAfterRestart(t *testing.T) {
	s, local := failedStartInventoryFixture(t)
	const operationID = "start-memory-preflight"
	command := protocol.Command{OperationID: operationID, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "start"}}
	journal, err := json.Marshal(map[string]any{
		"command": command,
		"result":  protocol.Result{OperationID: operationID, Status: "failed", Error: "insufficient available memory"},
		"stage":   "validating",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, operationID+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
	record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "starting", Epoch: 2, PendingStartOperationID: operationID, Spec: local}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterVMInventory(context.Background(), s); err != nil {
		t.Fatalf("owner inventory did not reconcile the failed start: %v", err)
	}
	settled := mustLoadClusterVMs(t, s).VMs[local.ID]
	if settled.State != "stopped" || settled.PendingStartOperationID != "" || settled.Epoch != 2 {
		t.Fatalf("exact failed start was not safely released: %+v", settled)
	}
}

func TestClusterVMInventorySettlesFailedStartAfterCreateAfterRestart(t *testing.T) {
	s, local := failedStartInventoryFixture(t)
	local.StartAfterCreate = true
	create, err := json.Marshal(map[string]any{
		"command":       protocol.Command{OperationID: "create-local", Kind: "vm-create", VM: &local},
		"result":        protocol.Result{OperationID: "create-local", Status: "succeeded"},
		"stage":         "started",
		"start":         "libvirt refused the start request",
		"start_outcome": "failed-before-request",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-local.json"), create, 0600); err != nil {
		t.Fatal(err)
	}
	record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "starting", Epoch: 2, PendingStartOperationID: "create-local", Spec: local}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterVMInventory(context.Background(), s); err != nil {
		t.Fatalf("owner inventory did not reconcile failed StartAfterCreate: %v", err)
	}
	settled := mustLoadClusterVMs(t, s).VMs[local.ID]
	if settled.State != "stopped" || settled.PendingStartOperationID != "" || settled.Epoch != 2 {
		t.Fatalf("failed StartAfterCreate was not safely released: %+v", settled)
	}
}

// A start Core lost track of leaves the VM off on a host that shows it over: the record follows.
func TestClusterVMInventorySettlesAnInterruptedAutomaticStart(t *testing.T) {
	for _, tc := range []struct {
		name, job, wantState, pending string
	}{
		{"over", "Requested operation is not valid: domain is not running", "stopped", ""},
		{"job still held", "Timed out during operation: cannot acquire state change lock", "starting", "create-local"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, local := failedStartInventoryFixture(t)
			local.StartAfterCreate = true
			create, err := json.Marshal(map[string]any{
				"command":       protocol.Command{OperationID: "create-local", Kind: "vm-create", VM: &local},
				"result":        protocol.Result{OperationID: "create-local", Status: "succeeded", ObservedAt: time.Now().UTC().Add(-2 * time.Minute)},
				"stage":         "started",
				"start":         "interrupted before the automatic start completed",
				"start_outcome": "uncertain",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-local.json"), create, 0600); err != nil {
				t.Fatal(err)
			}
			native, err := exec.LookPath("virsh")
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			script := "#!/bin/sh\ncase \" $* \" in *' domjobinfo '*) echo 'error: " + tc.job + "' >&2; exit 1;; esac\nexec '" + native + "' \"$@\"\n"
			if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "starting", Epoch: 2, PendingStartOperationID: "create-local", Spec: local}
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
				t.Fatal(err)
			}
			if err := PublishClusterVMInventory(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			settled := mustLoadClusterVMs(t, s).VMs[local.ID]
			if settled.State != tc.wantState || settled.PendingStartOperationID != tc.pending || settled.Epoch != 2 {
				t.Fatalf("record = %+v, want state %s pending %q", settled, tc.wantState, tc.pending)
			}
		})
	}
}

// Core died while it started the VM: the journal says pending when the answer was never saved. The
// record of a shared VM then stayed at starting, which refuses every later start and move.
func TestClusterVMInventorySettlesALostStart(t *testing.T) {
	for _, status := range []string{"pending", "needs_attention"} {
		t.Run(status, func(t *testing.T) {
			s, local := failedStartInventoryFixture(t)
			t.Setenv("NEX_TEST_STATE", "shut off")
			command := protocol.Command{OperationID: "start-lost", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "start"}}
			journal, err := json.Marshal(map[string]any{"command": command, "stage": "powering",
				"result": protocol.Result{OperationID: "start-lost", Status: status, ObservedAt: time.Now().UTC().Add(-2 * time.Minute)}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "start-lost.json"), journal, 0600); err != nil {
				t.Fatal(err)
			}
			native, err := exec.LookPath("virsh")
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			script := "#!/bin/sh\ncase \" $* \" in *' domjobinfo '*) echo 'error: Requested operation is not valid: domain is not running' >&2; exit 1;; esac\nexec '" + native + "' \"$@\"\n"
			if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "starting", Epoch: 2, PendingStartOperationID: "start-lost", Spec: local}
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
				t.Fatal(err)
			}
			// Another VM's task holds the engine: this report leaves the start as it is.
			lock, err := os.OpenFile(filepath.Join(s.dir, vmhost.JournalDir, "operations.lock"), os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			busy, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := PublishClusterVMInventory(busy, s); err != nil {
				t.Fatalf("the report while the engine is busy: %v", err)
			}
			if held := mustLoadClusterVMs(t, s).VMs[local.ID]; held.State != "starting" {
				t.Fatalf("record while the engine is busy = %+v", held)
			}
			lock.Close()
			if err := PublishClusterVMInventory(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			if settled := mustLoadClusterVMs(t, s).VMs[local.ID]; settled.State != "stopped" || settled.PendingStartOperationID != "" {
				t.Fatalf("record = %+v, want it stopped with no pending start", settled)
			}
		})
	}
}

func TestClusterVMInventoryKeepsAmbiguousAutomaticStartAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name      string
		start     string
		outcome   string
		observed  string
		wantState string
		pending   string
	}{
		{name: "request outcome uncertain and shut off", start: "libvirt did not confirm the start request; inspect the VM on its host", outcome: "uncertain", observed: "shut off", wantState: "starting", pending: "create-auto"},
		{name: "interrupted outcome and shut off", start: "interrupted before the automatic start completed", outcome: "uncertain", observed: "shut off", wantState: "starting", pending: "create-auto"},
		{name: "reason without outcome and shut off", start: "libvirt refused the start request; inspect the VM on its host", observed: "shut off", wantState: "starting", pending: "create-auto"},
		{name: "uncertain but currently running", start: "libvirt did not confirm the start request; inspect the VM on its host", outcome: "uncertain", observed: "running", wantState: "running"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, local := failedStartInventoryFixture(t)
			_ = os.Remove(filepath.Join(s.dir, vmhost.JournalDir, "create-local.json"))
			local.StartAfterCreate = true
			t.Setenv("NEX_TEST_STATE", tc.observed)
			create, err := json.Marshal(map[string]any{
				"command":       protocol.Command{OperationID: "create-auto", Kind: "vm-create", VM: &local},
				"result":        protocol.Result{OperationID: "create-auto", Status: "succeeded"},
				"stage":         "started",
				"start":         tc.start,
				"start_outcome": tc.outcome,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-auto.json"), create, 0600); err != nil {
				t.Fatal(err)
			}
			record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "starting", Epoch: 2, PendingStartOperationID: "create-auto", Spec: local}
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
				t.Fatal(err)
			}
			if err := PublishClusterVMInventory(context.Background(), s); err != nil {
				t.Fatalf("owner inventory: %v", err)
			}
			settled := mustLoadClusterVMs(t, s).VMs[local.ID]
			if settled.State != tc.wantState || settled.PendingStartOperationID != tc.pending {
				t.Fatalf("automatic start reconciliation = %+v, want state %s pending %s", settled, tc.wantState, tc.pending)
			}
		})
	}
}

func TestClusterVMInventorySettlesObservedRunningStartAfterLostAcknowledgement(t *testing.T) {
	s, local := failedStartInventoryFixture(t)
	t.Setenv("NEX_TEST_STATE", "running")
	const operationID = "start-lost-ack"
	command := protocol.Command{OperationID: operationID, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "start"}}
	journal, err := json.Marshal(map[string]any{
		"command": command,
		"result":  protocol.Result{OperationID: operationID, Status: "succeeded"},
		"stage":   "powering",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, operationID+".json"), journal, 0600); err != nil {
		t.Fatal(err)
	}
	record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "starting", Epoch: 2, PendingStartOperationID: operationID, Spec: local}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}
	if err := PublishClusterVMInventory(context.Background(), s); err != nil {
		t.Fatalf("owner inventory did not reconcile the observed running guest: %v", err)
	}
	settled := mustLoadClusterVMs(t, s).VMs[local.ID]
	if settled.State != "running" || settled.PendingStartOperationID != "" || settled.Epoch != 2 {
		t.Fatalf("observed running guest was not reconciled: %+v", settled)
	}
}

func TestClusterVMInventoryKeepsStartPendingWithoutExactDefinitiveFailure(t *testing.T) {
	for _, tc := range []struct {
		name        string
		journalID   string
		journalKind string
		status      string
		pending     string
		observed    string
		wantState   string
		wantPending string
	}{
		{name: "different operation", journalID: "older-failed-start", journalKind: "vm-power", status: "failed", pending: "current-start", observed: "shut off", wantState: "starting", wantPending: "current-start"},
		{name: "ambiguous result", journalID: "current-start", journalKind: "vm-power", status: "needs_attention", pending: "current-start", observed: "shut off", wantState: "starting", wantPending: "current-start"},
		{name: "failed stop command", journalID: "current-start", journalKind: "vm-power", status: "failed", pending: "current-start", observed: "shut off", wantState: "starting", wantPending: "current-start"},
		{name: "running observation", journalID: "current-start", journalKind: "vm-power", status: "needs_attention", pending: "current-start", observed: "running", wantState: "running"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, local := failedStartInventoryFixture(t)
			t.Setenv("NEX_TEST_STATE", tc.observed)
			action := "start"
			if tc.name == "failed stop command" {
				action = "shutdown"
			}
			command := protocol.Command{OperationID: tc.journalID, Kind: tc.journalKind, Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: action}}
			journal, err := json.Marshal(map[string]any{
				"command": command,
				"result":  protocol.Result{OperationID: tc.journalID, Status: tc.status, Error: "native start unresolved"},
				"stage":   "powering",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, tc.journalID+".json"), journal, 0600); err != nil {
				t.Fatal(err)
			}
			record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "starting", Epoch: 2, PendingStartOperationID: tc.pending, Spec: local}
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
				t.Fatal(err)
			}
			if err := PublishClusterVMInventory(context.Background(), s); err != nil {
				t.Fatalf("inventory publish: %v", err)
			}
			unsettled := mustLoadClusterVMs(t, s).VMs[local.ID]
			if unsettled.State != tc.wantState || unsettled.PendingStartOperationID != tc.wantPending {
				t.Fatalf("start reconciliation = %+v, want state %s pending %s", unsettled, tc.wantState, tc.wantPending)
			}
		})
	}
}

func TestClusterVMInventoryKeepsFailedStartFencedDuringUpdateOrRecovery(t *testing.T) {
	for _, kind := range []string{"update", "recovery"} {
		t.Run(kind, func(t *testing.T) {
			s, local := failedStartInventoryFixture(t)
			const operationID = "start-pending-work"
			command := protocol.Command{OperationID: operationID, Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "start"}}
			journal, err := json.Marshal(map[string]any{"command": command, "result": protocol.Result{OperationID: operationID, Status: "failed", Error: "preflight failed"}, "stage": "validating"})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, operationID+".json"), journal, 0600); err != nil {
				t.Fatal(err)
			}
			record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "starting", Epoch: 2, PendingStartOperationID: operationID, Spec: local}
			if kind == "update" {
				next := local
				next.Revision++
				record.PendingUpdate = &clusterVMPendingUpdate{OperationID: "update-pending", Next: next}
			} else {
				stopped := record
				stopped.State, stopped.PendingStartOperationID = "stopped", ""
				reservation, err := clusterVMRecoveryReservationFor(stopped, "snapshot-pending", "snapshot-create", strings.Repeat("d", 64), 1)
				if err != nil {
					t.Fatal(err)
				}
				if err := reserveClusterVMRecovery(&stopped, reservation); err != nil {
					t.Fatal(err)
				}
				descriptor := snapshotDescriptorForTest(reservation, "pending", "")
				dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(local)
				if err != nil {
					t.Fatal(err)
				}
				descriptor.Dependencies = &dependencies
				stopped.PendingSnapshot = &descriptor
				record.PendingRecovery, record.PendingSnapshot = stopped.PendingRecovery, stopped.PendingSnapshot
			}
			inv, err := localClusterVMInventory(context.Background(), s, 1)
			if err != nil {
				t.Fatalf("owner inventory: %v", err)
			}
			membership, err := Membership(s)
			if err != nil {
				t.Fatal(err)
			}
			state := clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}, Inventory: map[string]clusterVMInventory{local.HostID: inv}}
			if err := seedClusterVMOwners(s, membership, &state, local.HostID, clusterMasterSharedStorage(s)); err != nil {
				t.Fatalf("owner seed: %v", err)
			}
			unsettled := state.VMs[local.ID]
			if unsettled.State != "starting" || unsettled.PendingStartOperationID != operationID {
				t.Fatalf("failed start bypassed pending %s: %+v", kind, unsettled)
			}
		})
	}
}

func TestClusterVMInventoryKeepsPausedLocalDefinitionWithoutBlockingCluster(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	storage := protocol.StorageRegistration{ID: "local-repo", ClusterID: "cluster-1", HostID: "host-a", Name: "local", Path: "/var/lib/nex/storage/local", Kind: protocol.StorageKindLocal}
	journal := map[string]any{"command": protocol.Command{OperationID: "register-local", Kind: "storage-register", Storage: &storage}, "result": protocol.Result{OperationID: "register-local", Status: "succeeded"}, "applied_storage": storage}
	b, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "register-local.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	vm.Disks[0].StorageID = storage.ID
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{"host-a": {HostID: "host-a", Generation: 1, VMs: []protocol.VMCreateSpec{*vm}, Observed: map[string]string{vm.ID: "paused"}}}}
	if err = seedClusterVMOwners(s, membership, &state, "host-a", clusterMasterSharedStorage(s)); err != nil {
		t.Fatalf("paused local definition blocked cluster inventory: %v", err)
	}
	if record := state.VMs[vm.ID]; !clusterVMRecordMatchesSpec(record, *vm) || record.State != "running" {
		t.Fatalf("paused local definition = %#v", record)
	}
}

// A VM being started reads as shut off until libvirt takes its start permit, so an inventory taken
// meanwhile, as every report and retry takes one, must leave the permit; once the start ends, or
// Core restarts, the permit goes.
func TestClusterVMInventoryKeepsThePermitOfAStartUnderWay(t *testing.T) {
	s, vm := failedStartInventoryFixture(t)
	permit := filepath.Join(s.dir, "cluster/vm-permits", vm.ID+".json")
	exists := func() bool { _, err := os.Stat(permit); return err == nil }
	inventory := func() {
		t.Helper()
		inv, err := localClusterVMInventory(context.Background(), s, 1)
		if err != nil || inv.Observed[vm.ID] != "shut off" {
			t.Fatalf("inventory = %+v, %v", inv.Observed, err)
		}
	}
	if err := vmhost.WriteClusterVMStartPermit(s.dir, vm.ID, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	inventory()
	if !exists() {
		t.Fatal("the inventory removed the permit of a start under way")
	}
	left, err := os.ReadFile(permit)
	if err != nil {
		t.Fatal(err)
	}
	if err := vmhost.RemoveClusterVMStartPermit(s.dir, vm.ID); err != nil || exists() {
		t.Fatalf("the start's end left its permit (%v)", err)
	}
	if err := os.WriteFile(permit, left, 0600); err != nil { // as an earlier Core process left it
		t.Fatal(err)
	}
	inventory()
	if exists() {
		t.Fatal("a leftover permit survived the inventory")
	}
}

func TestClusterVMInventoryPublishesPausedSharedVMWithoutSettlingStart(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	local, shared := autostartFixture(t, s, false, false)
	sharedVMFixtureIdentity(t, s)
	dir := t.TempDir()
	script := `#!/bin/sh
case "$3" in
  list) printf '%s\n' "` + local.ID + `" "` + shared.ID + `";;
  domstate)
    if [ "$4" = "` + shared.ID + `" ]; then printf 'paused\n'; else printf 'shut off\n'; fi;;
  *) exit 1;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	ctx := context.Background()
	if state, err := vmhost.ManagedVMState(ctx, shared.ID); err == nil {
		t.Fatalf("runtime proof accepted paused state %q", state)
	}
	membership, err := Membership(s)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := localClusterVMInventory(ctx, s, membership.Generation)
	if err != nil || inv.Observed[shared.ID] != "paused" || inv.Observed[local.ID] != "shut off" {
		t.Fatalf("local inventory observations = %+v, %v", inv.Observed, err)
	}
	const start = "start-still-pending"
	state := clusterVMState{
		VMs: map[string]clusterVMRecord{shared.ID: {
			ClusterID: shared.ClusterID, VMID: shared.ID, HostID: shared.HostID, State: "starting", Epoch: 1,
			Spec: shared, PendingStartOperationID: start,
		}},
		Inventory: map[string]clusterVMInventory{s.State.HostID: inv},
	}
	if err := seedClusterVMOwners(s, membership, &state, s.State.HostID, clusterMasterSharedStorage(s)); err != nil {
		t.Fatalf("master refused paused shared VM inventory: %v", err)
	}
	if got := state.VMs[shared.ID]; got.State != "starting" || got.PendingStartOperationID != start {
		t.Fatalf("paused runtime settled a start: %+v", got)
	}
	if got := state.VMs[local.ID]; got.State != "stopped" {
		t.Fatalf("unrelated VM did not settle: %+v", got)
	}
}

func TestClusterVMInventoryAdvancesOnlyWithExactSuccessfulUpdateEvidence(t *testing.T) {
	previous := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	next := *previous
	next.Revision, next.Autostart = 1, true
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: previous.ID, HostID: "host-a", State: "running", Autostart: false, Epoch: 1, Spec: *previous}
	if err := settleClusterVMInventoryDefinition(&record, "host-a", next, nil); err == nil {
		t.Fatal("newer inventory definition without journal evidence advanced the master record")
	}
	evidence := vmhost.VMUpdateEvidence{OperationID: "update-1", Status: "succeeded", Previous: *previous, Current: next}
	if err := settleClusterVMInventoryDefinition(&record, "host-a", next, &evidence); err != nil {
		t.Fatalf("exact successful update evidence did not recover the master record: %v", err)
	}
	if !clusterVMRecordMatchesSpec(record, next) || !record.Autostart || record.PendingUpdate != nil {
		t.Fatalf("recovered master record = %#v", record)
	}
	bad := evidence
	bad.Current = *previous
	record = clusterVMRecord{ClusterID: "cluster-1", VMID: previous.ID, HostID: "host-a", State: "running", Spec: *previous}
	if err := settleClusterVMInventoryDefinition(&record, "host-a", next, &bad); err == nil {
		t.Fatal("mismatched journal evidence advanced the master record")
	}
}

// A replace on the VM's own host reserves nothing at the master: its definition is journaled as
// an update of the VM, so the master settles the new definition of a shared VM from the host's
// inventory, folder and disks included, and refuses one whose evidence does not match.
func TestClusterVMInventorySettlesReplacedSharedVM(t *testing.T) {
	previous := *clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	replaced := previous
	replaced.Revision++
	replaced.Folder = protocol.TaggedStorageFolder(previous.Folder, "r0123abcd")
	replaced.Disks = slices.Clone(previous.Disks)
	replaced.Disks[0].SizeGiB++
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: previous.ID, HostID: "host-a", State: "stopped", Epoch: 1, Spec: previous}
	evidence := vmhost.VMUpdateEvidence{OperationID: "replace-1", Status: "succeeded", Previous: previous, Current: replaced}
	stale := record
	stale.Spec.Revision++
	if err := settleClusterVMInventoryDefinition(&stale, "host-a", replaced, &evidence); err == nil {
		t.Fatal("a replace whose previous definition is not the master's was settled")
	}
	if err := settleClusterVMInventoryDefinition(&record, "host-b", replaced, &evidence); err == nil {
		t.Fatal("another host settled the replaced VM")
	}
	if err := settleClusterVMInventoryDefinition(&record, "host-a", replaced, &evidence); err != nil {
		t.Fatalf("the master did not settle the replaced VM: %v", err)
	}
	if !clusterVMRecordMatchesSpec(record, replaced) || record.PendingUpdate != nil {
		t.Fatalf("settled record = %#v", record)
	}
}

func TestClusterVMInventoryDoesNotReplayForeignCachedRuntimeObservation(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "owner-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 1, Members: []protocol.ClusterMember{
		{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: "owner-1", Hostname: "owner-1", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"},
	}}
	state := clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: "cluster-1", VMID: vm.ID, HostID: "owner-1", State: "running", Epoch: 3, Spec: *vm}}, Inventory: map[string]clusterVMInventory{
		"master-1": {HostID: "master-1", Generation: 1, Observed: map[string]string{}},
		"owner-1":  {HostID: "owner-1", Generation: 1, VMs: []protocol.VMCreateSpec{*vm}, Observed: map[string]string{vm.ID: "shut off"}},
	}}
	if err := seedClusterVMOwners(s, membership, &state, "master-1", clusterMasterSharedStorage(s)); err != nil {
		t.Fatal(err)
	}
	if state.VMs[vm.ID].State != "running" || state.VMs[vm.ID].Epoch != 3 {
		t.Fatalf("foreign cached observation changed owner execution state: %#v", state.VMs[vm.ID])
	}
	if err := seedClusterVMOwners(s, membership, &state, "owner-1", clusterMasterSharedStorage(s)); err != nil {
		t.Fatal(err)
	}
	if state.VMs[vm.ID].State != "stopped" || state.VMs[vm.ID].Epoch != 3 {
		t.Fatalf("fresh owner observation did not reconcile safely: %#v", state.VMs[vm.ID])
	}
}

func TestClusterVMInventoryRequiresEveryReadyMemberAtCurrentGeneration(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 7, Members: []protocol.ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 7, Status: "ready"},
		{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 7, Status: "ready"},
	}}
	state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		"host-a": {HostID: "host-a", Generation: 7},
	}}
	if err := seedClusterVMOwners(s, membership, &state, "host-a", clusterMasterSharedStorage(s)); err == nil {
		t.Fatal("incomplete current-generation inventory seeded a shared VM owner")
	}
}

func TestClusterVMInventoryRetainsFirstSnapshotWithoutOwnerAdmission(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 7, Members: []protocol.ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 7, Status: "ready"},
		{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 7, Status: "ready"},
	}}
	if err := recordClusterVMInventory(s, membership, clusterVMInventory{HostID: "host-a", Generation: 7}); err == nil {
		t.Fatal("partial inventory was treated as complete")
	}
	got, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if got.Inventory["host-a"].Generation != 7 || len(got.VMs) != 0 {
		t.Fatalf("partial snapshot was not retained safely: %#v", got)
	}
}

func TestClusterVMInventoryRejectsStaleGeneration(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 7, Members: []protocol.ClusterMember{{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 7, Status: "ready"}}}
	if err := recordClusterVMInventory(s, membership, clusterVMInventory{HostID: "host-a", Generation: 6}); err == nil {
		t.Fatal("stale VM inventory was accepted")
	}
}

func TestClusterReplicaRejoinRequiresCapturedSameGenerationAuthority(t *testing.T) {
	captured := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 7, Members: []protocol.ClusterMember{
		{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 7, Status: "ready"},
		{HostID: "member-1", Hostname: "member-1", CertificateSHA256: strings.Repeat("b", 64), Generation: 7, Status: "ready", ReplicaAckExcluded: true},
	}}
	state := clusterVMState{Inventory: map[string]clusterVMInventory{"member-1": {HostID: "member-1", Generation: 7}}}
	peer := clusterPeerState{Membership: captured, AuthorityDigest: strings.Repeat("c", 64)}
	if !clusterReplicaRejoinStillCurrent(peer, captured, peer.AuthorityDigest, peer.AuthorityDigest, state, "member-1", "master-1") {
		t.Fatal("the exact captured authority and accepted inventory were rejected")
	}
	if clusterReplicaRejoinStillCurrent(peer, captured, peer.AuthorityDigest, strings.Repeat("d", 64), state, "member-1", "master-1") {
		t.Fatal("same-generation content that changed after the acknowledged digest was treated as current")
	}
	changed := captured
	changed.Members = append([]protocol.ClusterMember(nil), captured.Members...)
	changed.Members[1].Maintenance = true // authority-only change, same membership generation
	peer.Membership = changed
	if clusterReplicaRejoinStillCurrent(peer, captured, peer.AuthorityDigest, peer.AuthorityDigest, state, "member-1", "master-1") {
		t.Fatal("a same-generation authority change after replica push was treated as the acknowledged snapshot")
	}
}

func TestClusterVMInventoryRefreshesOnlyNewerPinnedMembership(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	current := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-master", Generation: 2, Members: []protocol.ClusterMember{
		{HostID: "host-master", Hostname: "host-master", CertificateSHA256: strings.Repeat("a", 64), Generation: 2, Status: "ready"},
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("b", 64), Generation: 2, Status: "ready"},
	}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: current}); err != nil {
		t.Fatal(err)
	}
	fresh := current
	fresh.Generation = 3
	fresh.Members = append(fresh.Members, protocol.ClusterMember{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("c", 64), Generation: 3, Status: "ready"})
	for i := range fresh.Members {
		fresh.Members[i].Generation = 3
	}
	if err := updateClusterVMMembership(s, fresh); err != nil {
		t.Fatal(err)
	}
	got, err := Membership(s)
	if err != nil || got.Generation != 3 || len(got.Members) != 3 {
		t.Fatalf("membership refresh = %#v, %v", got, err)
	}
	fresh.Generation = 4
	for i := range fresh.Members {
		fresh.Members[i].Generation = 4
	}
	fresh.Members[1].CertificateSHA256 = strings.Repeat("d", 64)
	if err := updateClusterVMMembership(s, fresh); err == nil {
		t.Fatal("membership refresh changed the pinned local peer identity")
	}
}

// Ejected rows persist but cannot own VMs. Counting them would prevent inventory
// from recording a shared VM as stopped, blocking every later start.
func TestClusterVMInventorySettlesWithAnEjectedMembershipRow(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	mine := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "master-1")
	theirs := clusterVMTestSpec("22222222-2222-4222-8222-222222222222", "owner-1")
	gone := clusterVMTestSpec("33333333-3333-4333-8333-333333333333", "gone-1")
	ejected := maintenanceMember("gone-1", false)
	ejected.Status = "ejected"
	membership := maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false), maintenanceMember("owner-1", false), ejected)
	// Both guests were started, then stopped natively. A shared-storage stop deliberately
	// posts nothing to the master, so this snapshot is the only path that records it.
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{
		mine.ID:   {ClusterID: "cluster-1", VMID: mine.ID, HostID: "master-1", State: "running", Epoch: 2, Spec: *mine},
		theirs.ID: {ClusterID: "cluster-1", VMID: theirs.ID, HostID: "owner-1", State: "running", Epoch: 2, Spec: *theirs},
	}, Inventory: map[string]clusterVMInventory{
		// The ejected host's last snapshot, left at the generation it was ejected at.
		"gone-1": {HostID: "gone-1", Generation: 2, VMs: []protocol.VMCreateSpec{*gone}, Observed: map[string]string{gone.ID: "running"}},
	}}); err != nil {
		t.Fatal(err)
	}
	report := func(host string, vm *protocol.VMCreateSpec, complete bool) {
		t.Helper()
		inv := clusterVMInventory{HostID: host, Generation: membership.Generation, VMs: []protocol.VMCreateSpec{*vm}, Observed: map[string]string{vm.ID: "shut off"}}
		err := recordClusterVMInventory(s, membership, inv)
		if complete && err != nil {
			t.Fatalf("an ejected membership row blocked the %s settle: %v", host, err)
		}
		if !complete && !errors.Is(err, errClusterVMInventoryIncomplete) {
			t.Fatalf("the first snapshot of a generation is not a complete picture: %v", err)
		}
	}
	// The first host to report cannot settle anything: the other ready member has not been
	// heard from at this generation yet. Only the ejected row is exempt.
	report("master-1", mine, false)
	report("owner-1", theirs, true)
	report("master-1", mine, true)
	state, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{mine.ID, theirs.ID} {
		if got := state.VMs[id]; got.State != "stopped" || got.Epoch != 2 {
			t.Fatalf("stopped shared VM %s was not settled: %#v", id, got)
		}
	}
	if _, ok := state.VMs[gone.ID]; ok {
		t.Fatal("an ejected host's stale snapshot seeded a cluster VM owner record")
	}
	// The master's own guest can be started again; the member's record is back in the one
	// state the master's start admission accepts.
	permit, epoch := "", uint64(0)
	if err := clusterVMLocalBound(s, mine.ID, "start", "inventory-restart", 0, &permit, false, nil, &epoch); err != nil {
		t.Fatalf("start on the master after a stop: %v", err)
	}
	if permit == "" || epoch != 3 {
		t.Fatalf("start admission = %q, epoch %d", permit, epoch)
	}
}

// An ejected row cannot hold a cluster VM record by construction, which is what makes it safe to
// leave out of the completeness rule: the master refuses the eject from its own records while
// the target still owns one, including when it could not reach that host to ask.
func TestClusterEjectIsRefusedWhileTheTargetOwnsAClusterVM(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "owner-1")
	membership := maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false), maintenanceMember("owner-1", false))
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID: {ClusterID: "cluster-1", VMID: vm.ID, HostID: "owner-1", State: "running", Epoch: 1, Spec: *vm},
	}, Inventory: map[string]clusterVMInventory{"owner-1": {HostID: "owner-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{*vm}, Storage: map[string]protocol.StorageIdentity{vm.Disks[0].StorageID: {}}, Observed: map[string]string{vm.ID: "running"}}}}); err != nil {
		t.Fatal(err)
	}
	target, _ := clusterMemberByID(membership, "owner-1")
	err := clusterEjectRefusal(s, membership, target, "eject-1")
	if err == nil || !strings.Contains(err.Error(), vm.ID) {
		t.Fatalf("a host still owning a cluster VM record was ejectable: %v", err)
	}
}

func TestClusterEjectRefusesStaleTargetInventoryEvenWithoutAnOwnerRecord(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	vm := clusterVMTestSpec("22222222-2222-4222-8222-222222222222", "owner-1")
	membership := maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false), maintenanceMember("owner-1", false))
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		"owner-1": {HostID: "owner-1", Generation: membership.Generation - 1, VMs: []protocol.VMCreateSpec{*vm}, Storage: map[string]protocol.StorageIdentity{vm.Disks[0].StorageID: {}}, Observed: map[string]string{vm.ID: "running"}},
	}}); err != nil {
		t.Fatal(err)
	}
	target, _ := clusterMemberByID(membership, "owner-1")
	if err := clusterEjectRefusal(s, membership, target, "eject-1"); err == nil || !strings.Contains(err.Error(), "current VM inventory") {
		t.Fatalf("stale target inventory allowed an eject: %v", err)
	}
}

// A host confirmed powered off is ejected without a current VM inventory only once it owns no
// cluster VM record: its last report, which shows the VM as a local-only one, proves nothing now.
func TestClusterEjectOfAPoweredOffHostNeedsNoInventoryOnceItOwnsNoVM(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	vm := clusterVMTestSpec("22222222-2222-4222-8222-222222222222", "owner-1")
	membership := maintenanceMembership(t, s, "master-1", maintenanceMember("master-1", false), maintenanceMember("owner-1", false))
	state := clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: "cluster-1", VMID: vm.ID, HostID: "owner-1", State: "stopped", Epoch: 1, Spec: *vm}},
		Inventory: map[string]clusterVMInventory{"owner-1": {HostID: "owner-1", Generation: membership.Generation - 1, VMs: []protocol.VMCreateSpec{*vm}, Observed: map[string]string{vm.ID: "shut off"}}}}
	target, _ := clusterMemberByID(membership, "owner-1")
	if err := clusterEjectOwnerRefusal(state, membership, target, false); err == nil || !strings.Contains(err.Error(), "current VM inventory") {
		t.Fatalf("a host not confirmed powered off was ejectable without a current inventory: %v", err)
	}
	if err := clusterEjectOwnerRefusal(state, membership, target, true); err == nil || !strings.Contains(err.Error(), vm.ID) {
		t.Fatalf("a powered-off host still owning a cluster VM record was ejectable: %v", err)
	}
	delete(state.VMs, vm.ID)
	if err := clusterEjectOwnerRefusal(state, membership, target, true); err != nil {
		t.Fatalf("a powered-off host owning no cluster VM was refused: %v", err)
	}
}

// A host that is no longer part of the cluster must stop holding the cluster's resources too: its
// snapshot is dropped when the next inventory is recorded, so cluster/vms.json does not keep it
// for ever and no later pass reads it.
func TestClusterVMInventoryDropsSnapshotsOfNonMembers(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 12, Members: []protocol.ClusterMember{
		{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 12, Status: "ready"},
		{HostID: "gone-1", Hostname: "gone-1", CertificateSHA256: strings.Repeat("c", 64), Generation: 12, Status: "ejected"},
	}}
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		"gone-1": {HostID: "gone-1", Generation: 9},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := recordClusterVMInventory(s, membership, clusterVMInventory{HostID: "master-1", Generation: 12}); err != nil {
		t.Fatalf("a cluster whose only other row is ejected could not record inventory: %v", err)
	}
	got, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Inventory["gone-1"]; ok {
		t.Fatalf("an ejected host's snapshot was retained: %#v", got.Inventory)
	}
}

// An ejected host keeps local VM definitions under its new cluster, but a VM it deleted in
// the old cluster remains old-cluster history. If it later rejoins that same cluster, the master
// needs the tombstone to retire any stale owner record; the deleted definition must never
// reappear in the new cluster's inventory.
func TestClusterVMInventoryPublishesOldClusterDeleteAfterEjectAndSameClusterRejoin(t *testing.T) {
	ctx := context.Background()
	master := peerStore(t, "master-1", "cluster-1")
	member := peerStore(t, "member-1", "cluster-1")
	if err := EnsureClusterMembership(master); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(member.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", member.State.HostID)
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "create", protocol.Command{OperationID: "create", Kind: "vm-create", VM: vm})
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "delete", protocol.Command{OperationID: "delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: "cluster-1", HostID: member.State.HostID}})
	if err := vmhost.RehomeLeavingClusterScope(filepath.Join(member.dir, vmhost.JournalDir), "own-cluster", member.State.HostID); err != nil {
		t.Fatal(err)
	}
	member.State.ClusterID = "own-cluster"
	if err := member.Save(); err != nil {
		t.Fatal(err)
	}
	if inv, err := localClusterVMInventory(ctx, member, 1); err != nil || len(inv.VMs) != 0 || len(inv.Deleted) != 0 {
		t.Fatalf("ejected own-cluster inventory resurrected/deleted = %#v, %v", inv, err)
	}
	// Rejoining cluster-1 rehomes no workload and leaves the old-cluster delete history intact.
	member.State.ClusterID = "cluster-1"
	if err := member.Save(); err != nil {
		t.Fatal(err)
	}
	membership := maintenanceMembership(t, master, master.State.HostID, maintenanceMember(master.State.HostID, false), maintenanceMember(member.State.HostID, false))
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: "cluster-1", VMID: vm.ID, HostID: member.State.HostID, State: "running", Epoch: 3, Spec: *vm}}, Inventory: map[string]clusterVMInventory{}}); err != nil {
		t.Fatal(err)
	}
	if err := recordClusterVMInventory(master, membership, clusterVMInventory{HostID: master.State.HostID, Generation: membership.Generation}); !errors.Is(err, errClusterVMInventoryIncomplete) {
		t.Fatalf("master snapshot = %v", err)
	}
	inv, err := localClusterVMInventory(ctx, member, membership.Generation)
	if err != nil || len(inv.VMs) != 0 || len(inv.Deleted) != 1 || inv.Deleted[0] != vm.ID {
		t.Fatalf("same-cluster rejoin inventory = %#v, %v", inv, err)
	}
	if err = recordClusterVMInventory(master, membership, inv); err != nil {
		t.Fatal(err)
	}
	state, err := loadClusterVMs(master)
	if err != nil {
		t.Fatal(err)
	}
	if _, stale := state.VMs[vm.ID]; stale {
		t.Fatalf("same-cluster delete did not prune stale owner: %#v", state.VMs)
	}
}

// Ready, pending and failed members can still own or run VMs. Name any missing host
// and leave ownership unsettled until its inventory arrives.
func TestClusterVMInventoryStillRefusesAnIncompletePictureAndNamesTheHost(t *testing.T) {
	s := peerStore(t, "master-1", "cluster-1")
	for _, status := range []string{"ready", "pending", "failed"} {
		t.Run(status, func(t *testing.T) {
			membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: 12, Members: []protocol.ClusterMember{
				{HostID: "master-1", Hostname: "master-1", CertificateSHA256: strings.Repeat("a", 64), Generation: 12, Status: "ready"},
				{HostID: "silent-1", Hostname: "silent-1", CertificateSHA256: strings.Repeat("b", 64), Generation: 12, Status: status},
			}}
			state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
				"master-1": {HostID: "master-1", Generation: 12},
			}}
			err := seedClusterVMOwners(s, membership, &state, "master-1", clusterMasterSharedStorage(s))
			if !errors.Is(err, errClusterVMInventoryIncomplete) {
				t.Fatalf("a %s member that has not reported did not block the seed: %v", status, err)
			}
			if !strings.Contains(err.Error(), "silent-1") {
				t.Fatalf("the refusal does not name the host it is waiting for: %v", err)
			}
		})
	}
}

// Report the owner's observed shut-off through the inventory loop as soon as stop
// completes, off the VM task queue. A stale running record blocks the next start.
func TestClusterVMStopCompletionRecordsTheOwnersObservedShutOff(t *testing.T) {
	for _, tc := range []struct {
		name, action, state, pending, observed, want string
	}{
		{"force-stop", "force-stop", "running", "", "shut off", "stopped"},
		{"shutdown that already finished", "shutdown", "running", "", "shut off", "stopped"},
		{"shutdown the guest has not yet honoured", "shutdown", "running", "", "running", "running"},
		{"a stop never releases a pending start", "force-stop", "starting", "start-pending", "shut off", "starting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, local := failedStartInventoryFixture(t)
			t.Setenv("NEX_TEST_STATE", tc.observed)
			record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: tc.state, Epoch: 2, PendingStartOperationID: tc.pending, Spec: local}
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
				t.Fatal(err)
			}
			stop := protocol.Command{OperationID: "stop-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: tc.action}}
			finish, err := AdmitClusterVMExecution(context.Background(), s, stop)
			if err != nil {
				t.Fatalf("%s admission: %v", tc.action, err)
			}
			if err := finish(protocol.Result{OperationID: stop.OperationID, Status: "succeeded"}, nil); err != nil {
				t.Fatalf("%s completion: %v", tc.action, err)
			}
			_ = reportClusterVMStops(context.Background(), s) // as the inventory loop does next
			got := mustLoadClusterVMs(t, s).VMs[local.ID]
			if got.State != tc.want || got.Epoch != 2 || got.PendingStartOperationID != tc.pending {
				t.Fatalf("record after %s = %+v, want state %s at epoch 2 with start %q still pending", tc.action, got, tc.want, tc.pending)
			}
		})
	}
}

func TestClusterVMStartAfterAsynchronousShutdown(t *testing.T) {
	for _, owner := range []string{"master", "member"} {
		t.Run(owner, func(t *testing.T) {
			for _, tc := range []struct {
				name, observed, state, pending string
				admitted                       bool
			}{
				{"shutdown finished after completion", "shut off", "running", "", true},
				{"guest still running", "running", "running", "", false},
				{"runtime unknown", "unknown", "running", "", false},
				{"earlier start unresolved", "shut off", "starting", "earlier-start", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ctx := context.Background()
					s, local := failedStartInventoryFixture(t)
					master := s
					if owner == "member" {
						master = peerStore(t, "master-1", local.ClusterID)
						joinPeerMember(t, master, s)
					}
					record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: tc.state, Epoch: 2, PendingStartOperationID: tc.pending, Spec: local}
					if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
						t.Fatal(err)
					}
					t.Setenv("NEX_TEST_STATE", "running")
					stop := protocol.Command{OperationID: "shutdown-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "shutdown"}}
					finish, err := AdmitClusterVMExecution(ctx, s, stop)
					if err != nil {
						t.Fatal(err)
					}
					if err := finish(protocol.Result{OperationID: stop.OperationID, Status: "succeeded"}, nil); err != nil {
						t.Fatal(err)
					}
					if got := mustLoadClusterVMs(t, master).VMs[local.ID]; got.State != tc.state || got.Epoch != record.Epoch {
						t.Fatalf("ACPI acceptance changed execution before shutdown: %+v", got)
					}
					t.Setenv("NEX_TEST_STATE", tc.observed)
					start := protocol.Command{OperationID: "start-after-shutdown", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "start"}}
					_, err = AdmitClusterVMExecution(ctx, s, start)
					got := mustLoadClusterVMs(t, master).VMs[local.ID]
					if owner == "master" {
						// The master's own local VM is admitted from its records, never gated or
						// written by the catalogue's state; libvirt itself refuses a second start.
						if err != nil || !reflect.DeepEqual(got, record) {
							t.Fatalf("local start on the master: %+v, %v", got, err)
						}
					} else if tc.admitted {
						if err != nil || got.State != "starting" || got.Epoch != 3 || got.PendingStartOperationID != start.OperationID {
							t.Fatalf("late shutdown was not admitted exactly once: %+v, %v", got, err)
						}
						if _, err := AdmitClusterVMExecution(ctx, s, start); err == nil {
							t.Fatal("shut-off observation released the newly pending start")
						}
					} else if err == nil || got.State != record.State || got.Epoch != record.Epoch || got.PendingStartOperationID != record.PendingStartOperationID {
						t.Fatalf("unproven shutdown or unresolved start changed admission: %+v, %v", got, err)
					}
				})
			}
		})
	}
}

// A stop is never held up by the master: when the record cannot be reached the stop result
// stands untouched and the inventory publication settles the record later.
func TestClusterVMStopCompletionIgnoresAnUnreachableMaster(t *testing.T) {
	s, local := failedStartInventoryFixture(t)
	maintenanceMembership(t, s, "host-b",
		maintenanceMember(s.State.HostID, false),
		protocol.ClusterMember{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 4, Status: "ready", PeerOrigin: "https://127.0.0.1:1"},
	)
	stop := protocol.Command{OperationID: "stop-1", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "force-stop"}}
	finish, err := AdmitClusterVMExecution(context.Background(), s, stop)
	if err != nil {
		t.Fatalf("emergency stop depended on an unreachable master: %v", err)
	}
	if err := finish(protocol.Result{OperationID: stop.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatalf("an unreachable master turned a completed stop into an error: %v", err)
	}
}

// After a reset, a restricted master defers inventory writes until rejoin. The owner
// can settle a stale running record from libvirt unless a start is pending.
func TestClusterVMOwnerSettlesAnUncleanlyResetGuestWhileInventoryIsDeferred(t *testing.T) {
	for _, tc := range []struct {
		name, state, pending, observed, want string
	}{
		{"running record, shut off domain", "running", "", "shut off", "stopped"},
		{"running record, running domain", "running", "", "running", "running"},
		{"pending start is not released by an observation", "starting", "start-pending", "shut off", "starting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, local := failedStartInventoryFixture(t)
			t.Setenv("NEX_TEST_STATE", tc.observed)
			record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: tc.state, Epoch: 3, PendingStartOperationID: tc.pending, Spec: local}
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
				t.Fatal(err)
			}
			clusterPeerMu.Lock()
			peer, err := loadClusterPeer(s)
			if err == nil {
				peer.Restricted = &clusterRestrictedRecord{Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason, Since: time.Now().UTC()}
				err = saveClusterPeer(s, peer)
			}
			clusterPeerMu.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			if err := PublishClusterVMInventory(context.Background(), s); !errors.Is(err, errClusterVMOwnersDeferred) {
				t.Fatalf("inventory on a restricted master = %v, want its owner records deferred", err)
			}
			if got := mustLoadClusterVMs(t, s).VMs[local.ID]; got.State != tc.state {
				t.Fatalf("a deferred inventory changed the record: %+v", got)
			}
			ReconcileClusterVMStopped(context.Background(), s)
			_ = reportClusterVMStops(context.Background(), s) // as the inventory loop does next
			got := mustLoadClusterVMs(t, s).VMs[local.ID]
			if got.State != tc.want || got.Epoch != 3 || got.PendingStartOperationID != tc.pending {
				t.Fatalf("record after the owner pass = %+v, want state %s at epoch 3 with start %q still pending", got, tc.want, tc.pending)
			}
		})
	}
}

func TestReconcileClusterVMStoppedClearsCacheWhenVMNotShutOff(t *testing.T) {
	s, local := failedStartInventoryFixture(t)

	t.Cleanup(func() {
		clusterVMStoppedReported.Range(func(key, value interface{}) bool {
			clusterVMStoppedReported.Delete(key)
			return true
		})
	})

	// The owner has already reported this guest stopped.
	key := s.dir + "/" + local.ID
	clusterVMStoppedReported.Store(key, true)

	if _, exists := clusterVMStoppedReported.Load(key); !exists {
		t.Fatal("cache entry should exist before test")
	}

	t.Setenv("NEX_TEST_STATE", "running")

	record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "running", Spec: local}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}

	ReconcileClusterVMStopped(context.Background(), s)

	if _, exists := clusterVMStoppedReported.Load(key); exists {
		t.Fatal("cache entry should be deleted when VM is not shut off")
	}
}

func TestReconcileClusterVMStoppedCacheReportedAgain(t *testing.T) {
	s, local := failedStartInventoryFixture(t)

	t.Cleanup(func() {
		clusterVMStoppedReported.Range(func(key, value interface{}) bool {
			clusterVMStoppedReported.Delete(key)
			return true
		})
	})

	key := s.dir + "/" + local.ID

	if _, exists := clusterVMStoppedReported.Load(key); exists {
		t.Fatal("cache entry should not exist initially")
	}

	t.Setenv("NEX_TEST_STATE", "shut off")

	record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "shut off", Spec: local}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}

	ReconcileClusterVMStopped(context.Background(), s)

	// The cache entry depends on a successful report, which this fixture cannot guarantee.
}

// A guest can start and stop between passes. Core's start must invalidate the cached
// stop so the owner releases shared LVM volumes and reports the new shut-off.
func TestReconcileClusterVMStoppedReleasesAndReportsAShutOffAfterAShortRun(t *testing.T) {
	ctx := context.Background()
	s, local := failedStartInventoryFixture(t)
	t.Cleanup(func() { clusterVMStoppedReported.Delete(s.dir + "/" + local.ID) })
	const vg = "nex_0123456789abcdef0123456789abcdef"
	writeAppliedClusterStorage(t, s, protocol.StorageRegistration{ID: "repo-lvm", ClusterID: local.ClusterID, HostID: local.HostID, Name: "SAN", Kind: protocol.StorageKindISCSI, Generation: 1, Path: "/dev/" + vg,
		Source: protocol.StorageSource{ISCSI: &protocol.ISCSIStorageSource{Portal: "san.example.test", TargetIQN: "iqn.2026-10.test:shared", LUN: 1,
			WWID: "3600508b400105e210000900000490000", Mode: protocol.ISCSIModeSharedLVM, VolumeGroup: vg}},
		Identity: protocol.StorageIdentity{ISCSI: &protocol.ISCSIStorageIdentity{TargetIQN: "iqn.2026-10.test:shared", LUN: 1, WWID: "3600508b400105e210000900000490000", VolumeGroupUUID: "Xy3abc-1234"}}})
	local.Disks[0].StorageID = "repo-lvm"
	create, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: "create-local", Kind: "vm-create", VM: &local}, "result": protocol.Result{OperationID: "create-local", Status: "succeeded"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-local.json"), create, 0600); err != nil {
		t.Fatal(err)
	}
	// lvs lists the guest's volume and whether it is active here; lvchange records each change.
	bin := t.TempDir()
	active, changes := filepath.Join(bin, "active"), filepath.Join(bin, "lvchange.log")
	scripts := map[string]string{
		"lvs":      "#!/bin/sh\nprintf '  %s|%s\\n' nex-" + local.ID + "-disk0 \"$(cat " + active + ")\"\n",
		"lvchange": "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + changes + "\ncase \"$*\" in\n  *'--activate n'*) echo 0 > " + active + " ;;\nesac\n",
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	activate := func() {
		t.Helper()
		if err := os.WriteFile(active, []byte("1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	settled := func(when string) {
		t.Helper()
		b, err := os.ReadFile(active)
		if err != nil {
			t.Fatal(err)
		}
		log, _ := os.ReadFile(changes)
		if got := mustLoadClusterVMs(t, s).VMs[local.ID]; strings.TrimSpace(string(b)) != "0" || got.State != "stopped" {
			t.Fatalf("%s: volume active %q (lvchange %q), record %+v; want released and stopped", when, strings.TrimSpace(string(b)), log, got)
		}
	}
	record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "running", Epoch: 3, Spec: local}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}
	activate()
	t.Setenv("NEX_TEST_STATE", "shut off")
	ReconcileClusterVMStopped(ctx, s)
	_ = reportClusterVMStops(ctx, s)
	settled("first shut-off")

	// Core starts the guest, which shuts itself down again before the next pass.
	activate()
	start := protocol.Command{OperationID: "start-short-run", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: local.ID, ClusterID: local.ClusterID, HostID: local.HostID, Action: "start"}}
	finish, err := AdmitClusterVMExecution(ctx, s, start)
	if err != nil {
		t.Fatalf("start admission: %v", err)
	}
	t.Setenv("NEX_TEST_STATE", "running")
	if err := finish(protocol.Result{OperationID: start.OperationID, Status: "succeeded"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := mustLoadClusterVMs(t, s).VMs[local.ID]; got.State != "running" {
		t.Fatalf("record after the start = %+v", got)
	}
	t.Setenv("NEX_TEST_STATE", "shut off")
	ReconcileClusterVMStopped(ctx, s)
	_ = reportClusterVMStops(ctx, s)
	settled("shut-off after a run shorter than one pass")
}

// A stop report is sent off the managed worker, so Core can start the guest while the
// report is on its way. The start begins a new shut-off period; the late report must not mark it
// settled, or the next pass would neither release the guest's volumes nor report its next stop.
func TestAStopReportInFlightDuringAStartLeavesTheNextShutOffToThePass(t *testing.T) {
	s, local := failedStartInventoryFixture(t)
	key := s.dir + "/" + local.ID
	t.Cleanup(func() { clusterVMStoppedReported.Delete(key); clusterVMStopReports.Delete(key) })
	record := clusterVMRecord{ClusterID: local.ClusterID, VMID: local.ID, HostID: local.HostID, State: "running", Epoch: 3, Spec: local}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{local.ID: record}}); err != nil {
		t.Fatal(err)
	}
	// virsh answers the report's state read only once the test has started the guest.
	bin := t.TempDir()
	asked, resume := filepath.Join(bin, "asked"), filepath.Join(bin, "resume")
	script := "#!/bin/sh\nshift 2\ncase \"$1\" in\n  domstate) touch " + asked + "; while [ ! -f " + resume + " ]; do sleep 0.01; done; echo 'shut off' ;;\nesac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	clusterVMStopReports.Store(key, true)
	sent := make(chan error)
	go func() { sent <- reportClusterVMStops(context.Background(), s) }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(asked); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the stop report never read the guest's state")
		}
	}
	forgetClusterVMStopped(s, local.ID) // as Core's own start of the guest does
	if err := os.WriteFile(resume, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if _, settled := clusterVMStoppedReported.Load(key); settled {
		t.Fatal("a stop report sent before the start marked the shut-off after it as settled")
	}
}

func TestClusterVMInventoryOmitsOversizedOptionalLayouts(t *testing.T) {
	inv := clusterVMInventory{HostID: "member-1", Generation: 1, Observed: map[string]string{labVMA: "shut off"},
		Layouts:         map[string]vmhost.MigrationLayout{labVMA: {Disks: []string{strings.Repeat("x", protocol.ClusterReplicaLimit)}}},
		LayoutHistories: map[string]string{labVMA: "history"}}
	body, err := marshalClusterVMInventory(inv)
	if err != nil || len(body) > protocol.ClusterReplicaLimit {
		t.Fatalf("optional layouts blocked base inventory: %d bytes, %v", len(body), err)
	}
	var received clusterVMInventory
	if err := json.Unmarshal(body, &received); err != nil {
		t.Fatal(err)
	}
	if received.HostID != inv.HostID || received.Generation != inv.Generation || received.Observed[labVMA] != "shut off" ||
		len(received.Layouts) != 0 || len(received.LayoutHistories) != 0 || len(inv.Layouts) != 1 {
		t.Fatalf("bounded inventory lost base facts or changed original: %+v", received)
	}
	inv.Layouts[labVMA] = vmhost.MigrationLayout{Disks: []string{"/shared/disk.qcow2"}}
	body, err = marshalClusterVMInventory(inv)
	if err != nil || json.Unmarshal(body, &received) != nil || len(received.Layouts) != 1 {
		t.Fatal("a layout that fits was omitted")
	}
}

func TestClusterVMInventoryRefusesOnlyLayoutGrowthAtReplicaLimit(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	membership, err := Membership(l.master)
	if err != nil {
		t.Fatal(err)
	}
	record := l.record()
	layout := vmhost.MigrationLayout{Spec: record.Spec, Disks: []string{strings.Repeat("x", protocol.ClusterReplicaLimit)}}
	inv := clusterVMInventory{HostID: "member-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{record.Spec},
		Storage:  map[string]protocol.StorageIdentity{l.libvirt.storage.ID: l.libvirt.storage.Identity},
		Observed: map[string]string{labVMA: "running"}, Layouts: map[string]vmhost.MigrationLayout{labVMA: layout}}
	if err := recordClusterVMInventory(l.master, membership, inv); err != nil {
		t.Fatalf("optional layout rejected base inventory: %v", err)
	}
	got := l.record()
	if got.State != "running" || got.Layout != nil {
		t.Fatalf("base observation or layout admission = %+v", got)
	}
	state, err := loadClusterVMs(l.master)
	if err != nil || clusterVMReplicaFits(l.master, membership, state.VMs) != nil ||
		state.Inventory["member-1"].Observed[labVMA] != "running" {
		t.Fatalf("accepted base inventory is not durable and replicable: %v", err)
	}
}

func TestClusterVMOwnerInventoryExportsDurableDefinition(t *testing.T) {
	l := newMigrateLab(t, "member-1", "stopped")
	record := l.record()
	record.Spec.Description = "Recovered definition"
	record.Spec.Tags = []string{"database"}
	record.Spec.StartAfterCreate = true
	writeClusterVMRecord(t, l.master, record)
	owners, _, reported, err := ClusterVMOwnerInventory(l.master)
	if err != nil || !reported || len(owners) != 1 {
		t.Fatalf("owners = %+v, %t, %v", owners, reported, err)
	}
	raw := owners[0].Spec
	want := record.Spec
	want.StartAfterCreate = false
	if !reflect.DeepEqual(raw, &want) {
		t.Fatalf("definition = %+v, want %+v", raw, want)
	}
	if owners, _, reported, err := ClusterVMOwnerInventory(l.member); err != nil || reported || len(owners) != 0 {
		t.Fatalf("member exported authority: %+v, %t, %v", owners, reported, err)
	}
}

// Two hosts can each report a VM ID the master has not recorded yet, after restores made while
// it was away. Recording goes on for the cluster: the lower host ID gets the record every time,
// and the other's copy shows as a conflict until the cluster's VM is deleted.
func TestClusterVMInventorySeedsAnUnrecordedDuplicateOnce(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	membership := protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "host-a", Generation: 1, Members: []protocol.ClusterMember{
		{HostID: "host-a", Hostname: "host-a", CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"},
		{HostID: "host-b", Hostname: "host-b", CertificateSHA256: strings.Repeat("b", 64), Generation: 1, Status: "ready"}}}
	copyB := *vm
	copyB.HostID = "host-b"
	for i := range 20 {
		state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
			"host-a": {HostID: "host-a", Generation: 1, VMs: []protocol.VMCreateSpec{*vm}, Observed: map[string]string{vm.ID: "shut off"}},
			"host-b": {HostID: "host-b", Generation: 1, VMs: []protocol.VMCreateSpec{copyB}, Observed: map[string]string{vm.ID: "shut off"}}}}
		if err := seedClusterVMOwners(s, membership, &state, []string{"host-a", "host-b"}[i%2], map[string]protocol.StorageRegistration{}); err != nil {
			t.Fatalf("an unrecorded VM ID on two hosts stopped recording: %v", err)
		}
		if record := state.VMs[vm.ID]; record.HostID != "host-a" {
			t.Fatalf("the duplicate was recorded on %q, want host-a every time", record.HostID)
		}
		if conflict := clusterVMConflicts(state, membership.Members)[vm.ID]; !strings.Contains(conflict, "host-b") {
			t.Fatalf("conflict = %q", conflict)
		}
	}
	// Once the cluster's VM is deleted, the other host's copy becomes the cluster's.
	state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{
		"host-a": {HostID: "host-a", Generation: 1},
		"host-b": {HostID: "host-b", Generation: 1, VMs: []protocol.VMCreateSpec{copyB}, Observed: map[string]string{vm.ID: "shut off"}}}}
	if err := seedClusterVMOwners(s, membership, &state, "host-b", map[string]protocol.StorageRegistration{}); err != nil || state.VMs[vm.ID].HostID != "host-b" {
		t.Fatalf("the other copy after the delete = %+v, %v", state.VMs[vm.ID], err)
	}
}
