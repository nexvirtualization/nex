// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func rehomeTestSpec(clusterID, hostID, storageID string) *protocol.VMCreateSpec {
	return &protocol.VMCreateSpec{
		ID: "11111111-1111-4111-8111-111111111111", ClusterID: clusterID, HostID: hostID, Name: "Guest", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 1, Model: "host-model"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: storageID, Name: "disk", SizeGiB: 1, Bus: "virtio", BootOrder: 1}}, Boot: protocol.VMBoot{Firmware: "bios"},
	}
}

// Local placement uses the verified registration. Both join and agent startup
// must update AppliedStorage and DownloadedMedia along with the command.
func TestRehomeClusterScopeRehomesEveryScopeBearingCopy(t *testing.T) {
	e := NewManaged(t.TempDir())
	local := protocol.StorageRegistration{ID: "local-repo", ClusterID: "old-cluster", HostID: "old-host", Name: "Local storage", Path: t.TempDir(), Kind: protocol.StorageKindLocal, Generation: 1}
	applied := local
	media := protocol.Media{URL: "https://example.test/debian.iso", ID: "iso-1", ClusterID: "old-cluster", HostID: "old-host", StorageID: local.ID, Name: "debian.iso"}
	downloaded := media
	downloaded.URL, downloaded.SizeBytes, downloaded.SHA256 = "", 40000, strings.Repeat("a", 64)
	vm := rehomeTestSpec("old-cluster", "old-host", local.ID)
	save := func(j managedJournal) {
		t.Helper()
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	save(managedJournal{Command: protocol.Command{OperationID: "store", Kind: "storage-register", Storage: &local}, AppliedStorage: &applied, Result: protocol.Result{OperationID: "store", Status: "succeeded"}})
	rename := protocol.StorageLifecycleRequest{Action: "update", RepositoryID: local.ID, ClusterID: "old-cluster", HostID: "old-host", ExpectedGeneration: 1, Registration: &local}
	save(managedJournal{Command: protocol.Command{OperationID: "rename", Kind: "storage-update", StorageLifecycle: &rename}, Result: protocol.Result{OperationID: "rename", Status: "succeeded"}})
	save(managedJournal{Command: protocol.Command{OperationID: "iso", Kind: "iso-import", Media: &media}, DownloadedMedia: &downloaded, Result: protocol.Result{OperationID: "iso", Status: "succeeded"}})
	// A host that has already joined runs this pass again on every agent start, with its
	// managed VMs in the journal. That must not abort the pass.
	save(managedJournal{Command: protocol.Command{OperationID: "vm", Kind: "vm-create", VM: vm}, Result: protocol.Result{OperationID: "vm", Status: "succeeded"}})

	if err := RehomeClusterScope(e.stateDir, "new-cluster", "new-host"); err != nil {
		t.Fatalf("rehome on a host that already holds VMs: %v", err)
	}
	storage, _ := e.AppliedStorage()
	if len(storage) != 1 || storage[0].ID != local.ID || storage[0].ClusterID != "new-cluster" || storage[0].HostID != "new-host" {
		t.Fatalf("rehomed storage projection = %#v", storage)
	}
	writeTestISO(t, filepath.Join(local.Path, protocol.NexShareISODir, "debian.iso"), 40000)
	isos, err := e.AppliedMedia(context.Background())
	if err != nil || len(isos) != 1 || isos[0].ClusterID != "new-cluster" || isos[0].HostID != "new-host" {
		t.Fatalf("rehomed media projection = %#v, %v", isos, err)
	}
	// Workload definitions are never retargeted by a join: the join precheck refuses a host
	// that holds any, and this pass must leave the ones a joined host has alone.
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range js {
		if j.Command.VM != nil && (j.Command.VM.ClusterID != "old-cluster" || j.Command.VM.HostID != "old-host") {
			t.Fatalf("a join rehomed a managed workload: %#v", j.Command.VM)
		}
	}
	// Idempotent: a second pass changes nothing, so a crash between entries is safe to repeat.
	before, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	if err = RehomeClusterScope(e.stateDir, "new-cluster", "new-host"); err != nil {
		t.Fatal(err)
	}
	after, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != len(after) {
		t.Fatalf("repeated rehome changed the journal: %d -> %d", len(before), len(after))
	}
}

// An ejected host keeps its local repositories, so every copy needs the new cluster scope.
func TestRehomeLeavingClusterScopeRehomesAppliedCopies(t *testing.T) {
	e := NewManaged(t.TempDir())
	local := protocol.StorageRegistration{ID: "local-repo", ClusterID: "old-cluster", HostID: "host-b", Name: "Local storage", Path: "/var/lib/nex/storage/local", Kind: protocol.StorageKindLocal, Generation: 1}
	applied := local
	vm := rehomeTestSpec("old-cluster", "host-b", local.ID)
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "store", Kind: "storage-register", Storage: &local}, AppliedStorage: &applied, Result: protocol.Result{OperationID: "store", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "vm", Kind: "vm-create", VM: vm}, Result: protocol.Result{OperationID: "vm", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	deleted := protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: "old-cluster", HostID: "host-b"}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "delete", Kind: "vm-delete", Delete: &deleted}, Result: protocol.Result{OperationID: "delete", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := RehomeLeavingClusterScope(e.stateDir, "own-cluster", "host-b"); err != nil {
		t.Fatal(err)
	}
	storage, _ := e.AppliedStorage()
	if len(storage) != 1 || storage[0].ClusterID != "own-cluster" {
		t.Fatalf("leaving rehome left an applied copy behind: %#v", storage)
	}
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range js {
		if j.Command.VM != nil && j.Command.VM.ClusterID != "own-cluster" {
			t.Fatalf("leaving rehome did not carry its own VM: %#v", j.Command.VM)
		}
		if j.Command.Delete != nil && j.Command.Delete.ClusterID != "old-cluster" {
			t.Fatalf("leaving rehome retargeted old-cluster delete history: %#v", j.Command.Delete)
		}
	}
	managed, _ := e.Applied(context.Background())
	if len(managed.VMs) != 0 {
		t.Fatalf("old-cluster delete resurrected a VM in the new cluster inventory: %#v", managed.VMs)
	}
}

func TestClusterCommandCannotCreateMembershipFromControllerTransport(t *testing.T) {
	member := func(generation uint64) protocol.ClusterMembership {
		return protocol.ClusterMembership{ClusterID: "cluster-1", MasterHostID: "master-1", Generation: generation, Members: []protocol.ClusterMember{{HostID: "master-1", Hostname: "master-1", CertificateSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", Generation: generation, Status: "ready"}}}
	}
	command := protocol.Command{OperationID: "cluster-op", Kind: "cluster-member-join", Cluster: &protocol.ClusterCommand{RequestID: "join-1", Action: "member-join", Membership: member(1), ExpectedVersion: 1}}
	if err := HandleClusterCommand(context.Background(), t.TempDir(), "master-1", command); err == nil {
		t.Fatal("controller transport created membership")
	}
}

func TestRehomeClusterScopePreservesDefaultResourceIdentity(t *testing.T) {
	e := NewManaged(t.TempDir())
	s := protocol.StorageRegistration{ID: "default-store", ClusterID: "old-cluster", HostID: "old-host", Name: "ISO", Path: "/srv/vms"}
	n := protocol.NetworkRegistration{ID: "default-network", ClusterID: "old-cluster", HostID: "old-host", Name: "Guests", Kind: "bridge", Source: "br0"}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "store", Kind: "storage-register", Storage: &s}, Result: protocol.Result{OperationID: "store", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.save(managedJournal{Command: protocol.Command{OperationID: "network", Kind: "network-register", Network: &n}, Result: protocol.Result{OperationID: "network", Status: "succeeded"}}); err != nil {
		t.Fatal(err)
	}
	if err := RehomeClusterScope(e.stateDir, "new-cluster", "new-host"); err != nil {
		t.Fatal(err)
	}
	got, _ := e.Applied(context.Background())
	if len(got.Storage) != 1 || got.Storage[0].ID != s.ID || got.Storage[0].ClusterID != "new-cluster" || len(got.Networks) != 1 || got.Networks[0].ID != n.ID || got.Networks[0].HostID != "new-host" {
		t.Fatalf("rehomed = %#v", got)
	}
}

func TestRehomeClusterScopeAllowsMissingStateAndFencesUnsettledSnapshots(t *testing.T) {
	fresh := filepath.Join(t.TempDir(), JournalDir)
	if err := RehomeClusterScope(fresh, "new-cluster", "new-host"); err != nil {
		t.Fatalf("fresh host rehome should be a no-op: %v", err)
	}
	if _, err := os.Stat(fresh); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh-host no-op unexpectedly created managed state: %v", err)
	}

	for _, kind := range []string{"snapshot-create", "snapshot-revert", "snapshot-delete"} {
		t.Run(kind, func(t *testing.T) {
			e, vm, journalName := unsettledSnapshotClusterFenceFixture(t, kind)
			if err := RehomeClusterScope(e.stateDir, "new-cluster", "new-host"); err == nil || !strings.Contains(err.Error(), "snapshot operation is unresolved") {
				t.Fatalf("join rehome crossed unresolved %s fence: %v", kind, err)
			}
			if err := RehomeLeavingClusterScope(e.stateDir, "new-cluster", "new-host"); err == nil || !strings.Contains(err.Error(), "snapshot operation is unresolved") {
				t.Fatalf("leave rehome crossed unresolved %s fence: %v", kind, err)
			}
			current, err := e.VMDefinition(vm.ID)
			if err != nil || current.ClusterID != vm.ClusterID || current.HostID != vm.HostID {
				t.Fatalf("refused rehome changed VM ownership: %+v err=%v", current, err)
			}
			entry, err := e.readJournal(journalName)
			if err != nil || entry.Command.VM.ClusterID != vm.ClusterID || entry.Command.VM.HostID != vm.HostID {
				t.Fatalf("refused rehome rewrote unsettled %s journal scope: entry=%+v err=%v", kind, entry.Command.VM, err)
			}
		})
	}
}

// unsettledSnapshotClusterFenceFixture seeds a VM plus one unsettled snapshot mutation journal
// of the given kind so leave/join fences can be exercised without running native work.
func unsettledSnapshotClusterFenceFixture(t *testing.T, kind string) (*ManagedEngine, protocol.VMCreateSpec, string) {
	t.Helper()
	if kind == "snapshot-create" {
		e, vm, _ := managedRecoveryFixture(t)
		return e, vm, "snapshot-op.json"
	}
	e := NewManaged(filepath.Join(t.TempDir(), "managed"))
	if err := os.Mkdir(e.stateDir, 0700); err != nil {
		t.Fatal(err)
	}
	vm := managedTestVM()
	create := protocol.Command{OperationID: "create-seed", Kind: "vm-create", VM: &vm}
	if err := e.save(managedJournal{Command: create, Result: protocol.Result{OperationID: create.OperationID, Status: "succeeded"}, Stage: "defined"}); err != nil {
		t.Fatal(err)
	}
	targetID := "prior-snap-target"
	descriptor := protocol.ClusterVMSnapshot{
		ID: targetID, VMID: vm.ID, Name: "prior", CreatedAt: time.Now().UTC(), SpecRevision: 0,
		SpecSHA256: strings.Repeat("a", 64), DiskIdentitySHA256: strings.Repeat("b", 64),
	}
	opID := "snapshot-fence-op"
	command := protocol.Command{
		OperationID: opID, Kind: kind, VM: &vm,
		Snapshot: &protocol.VMSnapshotRequest{SnapshotID: targetID, Target: &descriptor},
	}
	entry := managedJournal{
		Command: command, Result: protocol.Result{OperationID: opID, Status: "pending"},
		Stage: kind + "-preflight", RecoveryStage: "preflight",
	}
	switch kind {
	case "snapshot-revert":
		entry.SnapshotRevert = &managedSnapshotRevertRecord{TargetSnapshotID: targetID, CreatedAt: time.Now().UTC()}
	case "snapshot-delete":
		entry.SnapshotDelete = &managedSnapshotDeleteRecord{TargetSnapshotID: targetID, CreatedAt: time.Now().UTC()}
	default:
		t.Fatalf("unsupported snapshot fence kind %q", kind)
	}
	if err := e.save(entry); err != nil {
		t.Fatal(err)
	}
	return e, vm, opID + ".json"
}

func TestRehomeClusterScopeWaitsForManagedOperationsLock(t *testing.T) {
	e, _, _ := managedRecoveryFixture(t)
	lock, err := (&Engine{config: Config{StateDir: e.stateDir}}).lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	started := make(chan struct{})
	go func() {
		close(started)
		finished <- RehomeLeavingClusterScope(e.stateDir, "new-cluster", "new-host")
	}()
	<-started
	select {
	case err := <-finished:
		unlock(lock)
		t.Fatalf("rehome passed a held managed-operations lock: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	unlock(lock)
	select {
	case err := <-finished:
		if err == nil || !strings.Contains(err.Error(), "snapshot operation is unresolved") {
			t.Fatalf("rehome after lock release = %v, want unresolved snapshot refusal", err)
		}
	case <-time.After(time.Minute):
		t.Fatal("rehome did not continue after managed-operations lock release")
	}
}

// A completed snapshot is history once the master's catalog no longer lists it; the
// master refuses the eject while it does. A leave that refused every settled snapshot-create
// journal stranded an ejected host for good after its snapshots or VMs had been deleted.
func TestRehomeLeavingClusterScopeKeepsSettledSnapshotHistory(t *testing.T) {
	e, vm, _ := managedRecoveryFixture(t)
	entry, err := e.readJournal("snapshot-op.json")
	if err != nil {
		t.Fatal(err)
	}
	entry.Result.Status = "succeeded"
	entry.RecoverySettled = true
	entry.Result.ObservedAt = time.Now().UTC()
	if err := e.save(entry); err != nil {
		t.Fatal(err)
	}
	if err := RehomeLeavingClusterScope(e.stateDir, "new-cluster", vm.HostID); err != nil {
		t.Fatalf("settled snapshot history blocked the leave: %v", err)
	}
	entry, err = e.readJournal("snapshot-op.json")
	if err != nil || entry.Command.VM.ClusterID != vm.ClusterID {
		t.Fatalf("the leave rewrote the old cluster's snapshot history: entry=%+v err=%v", entry.Command.VM, err)
	}
	current, err := e.VMDefinition(vm.ID)
	if err != nil || current.ClusterID != "new-cluster" || current.HostID != vm.HostID {
		t.Fatalf("the kept VM did not move to the new cluster: %+v err=%v", current, err)
	}
}

// readJournal requires the request before NIC normalization to match the command.
// Agent startup must repair mismatched scopes after ejection to restore authority.
func TestRehomeLeavingClusterScopeRehomesVMDefinitionCopies(t *testing.T) {
	e := NewManaged(t.TempDir())
	raw := managedTestVM()
	raw.ClusterID = "old-cluster"
	created := raw
	created.NICs = []protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "n", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}}
	request := protocol.Command{OperationID: "create", Kind: "vm-create", VM: &raw, NormalizeNICs: true}
	normalized := request
	normalized.VM = &created
	save := func(j managedJournal) {
		t.Helper()
		if err := e.save(j); err != nil {
			t.Fatal(err)
		}
	}
	save(managedJournal{Command: normalized, OriginalCommand: &request, Result: protocol.Result{OperationID: "create", Status: "succeeded"}, Stage: "defined"})
	check := func(when string) {
		t.Helper()
		js, err := e.journals()
		if err != nil {
			t.Fatalf("%s: the journal is unreadable: %v", when, err)
		}
		for _, j := range js {
			if j.OriginalCommand != nil && j.OriginalCommand.VM.ClusterID != "own-cluster" {
				t.Fatalf("%s: a copy of the VM stayed in the old cluster: %+v", when, j)
			}
		}
	}
	if err := RehomeLeavingClusterScope(e.stateDir, "own-cluster", raw.HostID); err != nil {
		t.Fatal(err)
	}
	check("after the leave")

	// The journal as an earlier build left it: the commands moved, their copies did not.
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	for _, j := range js {
		if j.OriginalCommand != nil {
			j.OriginalCommand.VM.ClusterID = "old-cluster"
		}
		save(j)
	}
	if _, bad := e.readable(); len(bad) != 1 {
		t.Fatalf("the stale copies did not reproduce the unreadable journal: %v", bad)
	}
	if err := RehomeClusterScope(e.stateDir, "own-cluster", raw.HostID); err != nil {
		t.Fatal(err)
	}
	check("after the start-up pass")
}

// A settled revert can supply the current VM definition. Ejection and startup
// recovery must move that projection with the VM and preserve the original receipt.
func TestRehomeLeavingClusterScopeMovesSettledRevertProjection(t *testing.T) {
	e, completed, _ := settledMediaProjectionFixture(t)
	vm := completed.SnapshotRevert.ResultSpec
	receipt := func(j managedJournal) string {
		t.Helper()
		b, err := json.Marshal([]any{j.Command, j.SnapshotRevert, j.RecoveryReservation})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	want := receipt(completed)
	check := func(when string) {
		t.Helper()
		js, err := e.journals()
		if err != nil {
			t.Fatalf("%s: the journal is unreadable: %v", when, err)
		}
		current, err := e.VMDefinition(vm.ID)
		if err != nil || current.ClusterID != "own-cluster" || current.Revision != vm.Revision || currentDefinitions(js)[vm.ID].ClusterID != "own-cluster" {
			t.Fatalf("%s: the reverted VM did not move to the new cluster: %+v err=%v", when, current, err)
		}
		revert, err := e.readJournal(completed.Command.OperationID + ".json")
		if err != nil || receipt(revert) != want {
			t.Fatalf("%s: the leave rewrote the revert receipt: err=%v", when, err)
		}
	}
	if err := RehomeLeavingClusterScope(e.stateDir, "own-cluster", vm.HostID); err != nil {
		t.Fatal(err)
	}
	check("after the leave")
	// A later capture or media change in the new cluster rewrites the projection through its view.
	js, err := e.journals()
	if err != nil {
		t.Fatal(err)
	}
	cur, err := managedCurrent(js, vm.ID)
	if err != nil || !cur.projectionView {
		t.Fatalf("the revert is not the VM's current layout: err=%v", err)
	}
	if err := e.save(cur); err != nil {
		t.Fatal(err)
	}
	check("after a later projection update")

	// The journal as an earlier build left it: the VM's entries moved, its revert projection did not.
	revert, err := e.readJournal(completed.Command.OperationID + ".json")
	if err != nil {
		t.Fatal(err)
	}
	revert.CurrentProjection.Spec.ClusterID = vm.ClusterID
	if err := e.saveSnapshotJournal(revert); err != nil {
		t.Fatal(err)
	}
	if err := RehomeClusterScope(e.stateDir, "own-cluster", vm.HostID); err != nil {
		t.Fatal(err)
	}
	check("after the start-up pass")
}

// A settled revert that is not a kept VM's current layout is history: the rehome leaves its
// file exactly as it was. A later restore-replace copies its projection into a retirement
// receipt, so moving one that is no longer current would make the entry unreadable again.
func TestRehomeClusterScopeKeepsRevertsThatAreNotCurrent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		later func(protocol.VMCreateSpec, managedJournal) managedJournal
		want  int // the current revision, or -1 for a deleted VM
	}{
		{name: "outranked by a later update", want: 3, later: func(vm protocol.VMCreateSpec, revert managedJournal) managedJournal {
			p := revert.CurrentProjection
			vm.Revision++
			return managedJournal{
				Command: protocol.Command{OperationID: "later-update", Kind: "vm-update", VM: &vm}, Result: protocol.Result{OperationID: "later-update", Status: "succeeded"}, Stage: "defined",
				Disks: p.Disks, DiskChains: p.DiskChains, Targets: p.Targets, MediaTarget: p.MediaTarget, DriversTarget: p.DriversTarget, Domain: p.Domain,
			}
		}},
		{name: "deleted VM", want: -1, later: func(vm protocol.VMCreateSpec, _ managedJournal) managedJournal {
			return managedJournal{
				Command: protocol.Command{OperationID: "later-delete", Kind: "vm-delete", Delete: &protocol.VMDeleteRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID}},
				Result:  protocol.Result{OperationID: "later-delete", Status: "succeeded"},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, completed, _ := settledMediaProjectionFixture(t)
			vm := completed.SnapshotRevert.ResultSpec
			if err := e.save(tc.later(vm, completed)); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(e.stateDir, completed.Command.OperationID+".json")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, pass := range []func() error{
				func() error { return RehomeLeavingClusterScope(e.stateDir, "own-cluster", vm.HostID) },
				func() error { return RehomeClusterScope(e.stateDir, "own-cluster", vm.HostID) },
			} {
				if err := pass(); err != nil {
					t.Fatal(err)
				}
				if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
					t.Fatalf("the rehome rewrote a revert that is not the VM's current layout: err=%v", err)
				}
				if _, err := e.journals(); err != nil {
					t.Fatalf("the journal is unreadable: %v", err)
				}
				current, err := e.VMDefinition(vm.ID)
				if tc.want < 0 && err == nil || tc.want >= 0 && (err != nil || current.Revision != tc.want || current.ClusterID != "own-cluster") {
					t.Fatalf("current definition = %+v err=%v, want revision %d in the new cluster", current, err, tc.want)
				}
			}
		})
	}
}
