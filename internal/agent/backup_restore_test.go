// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const replaceTestVMID = "11111111-1111-4111-8111-111111111111"

// writeTestManagedStorage registers storage id, a local folder, on the host's managed engine.
func writeTestManagedStorage(t *testing.T, s *Store, id string) {
	t.Helper()
	storage := protocol.StorageRegistration{ID: id, ClusterID: s.State.ClusterID, HostID: s.State.HostID,
		Kind: protocol.StorageKindLocal, Generation: 1, Path: t.TempDir()}
	raw, err := json.Marshal(map[string]any{
		"command":         protocol.Command{OperationID: "storage-" + id, Kind: "storage-register", Storage: &storage},
		"applied_storage": &storage,
		"result":          protocol.Result{OperationID: "storage-" + id, Status: "succeeded", ObservedAt: time.Now().UTC()},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "storage-"+id+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

// replaceTestHost is a master holding a stopped VM on its storage-1, a repository with one point
// of that VM, the VM's libvirt state given by state, and the replace's snapshot list and
// inventory publication stubbed. Its
// write and define steps record what they were asked; define fails while defineErr is set.
type replaceTestHost struct {
	s         *Store
	vm        *protocol.VMCreateSpec
	cmd       protocol.Command
	writes    int
	defines   []bool
	defineErr error
	steps     []string
}

func newReplaceTestHost(t *testing.T, state string, confirmedSnapshots ...string) *replaceTestHost {
	stubRestoreSettings(t)
	t.Helper()
	stubReplaceClusterOwner(t)
	h := &replaceTestHost{s: seedBackupMaster(t)}
	mount := t.TempDir()
	if _, err := upsertTestBackupRepository(h.s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1", replaceTestVMID)
	refreshTestBackupListing(t, h.s)
	writeTestManagedStorage(t, h.s, "storage-1")
	h.vm = clusterVMTestSpec(replaceTestVMID, "host-a")
	h.vm.Disks[0].StorageID = "storage-1"
	writeSnapshotTestVMJournalWithDisk(t, h.s, h.vm, filepath.Join(t.TempDir(), "disk-0.qcow2"))
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\ncase \"$3\" in list) echo '"+replaceTestVMID+"';; domstate) echo '"+state+"';; checkpoint-list) printf '\\n';; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	write, define := restoreWrite, restoreDefine
	t.Cleanup(func() { restoreWrite, restoreDefine = write, define })
	restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, src vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		h.writes++
		h.steps = append(h.steps, "write")
		if len(src.Disks) != 1 || !strings.HasPrefix(src.Disks[0].Filename, h.cmd.RestoreReplace.RecoveryPointID+"/") {
			t.Errorf("restore wrote from %+v", src)
		}
		return vmhost.RestoreOutputs{Spec: spec, Disks: []string{"/out/disk-0.qcow2"}}, nil
	}
	restoreDefine = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, out vmhost.RestoreOutputs, replace bool) error {
		h.defines = append(h.defines, replace)
		h.steps = append(h.steps, "define")
		return h.defineErr
	}
	h.cmd = protocol.Command{OperationID: "replace-1", Kind: protocol.BackupKindRestoreReplace,
		RestoreReplace: &protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			OriginalVMID: replaceTestVMID, StorageID: "storage-1", ConfirmReplace: true, SnapshotIDs: confirmedSnapshots}}
	if err := ensureBackupRunReserved(h.s, h.cmd); err != nil {
		t.Fatal(err)
	}
	h.s.State.Journal[h.cmd.OperationID] = JournalEntry{Order: 40, OrderSpan: clusterVMSnapshotLimit, Command: &h.cmd, Status: "pending", RequestedAt: time.Now()}
	return h
}

func (h *replaceTestHost) run(t *testing.T) protocol.Result {
	t.Helper()
	result, err := executeBackupCommand(context.Background(), h.s.dir, h.s.State, h.cmd)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// A replace on the VM's host runs staging, writing, defining and committing, and registers the
// restore's own outputs over the VM's identity.
func TestRestoreReplaceSettlesThroughFourStages(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	if result := h.run(t); result.Status != "succeeded" {
		t.Fatalf("replace = %+v", result)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil || run.Stage != restoreCommitting || run.Status != "succeeded" || run.AdmittedSpec == nil {
		t.Fatalf("run = %+v, %v", run, err)
	}
	var admitted protocol.VMCreateSpec
	if err := json.Unmarshal(run.AdmittedSpec, &admitted); err != nil || admitted.ID != replaceTestVMID || admitted.Revision != h.vm.Revision+1 || admitted.Folder == h.vm.Folder {
		t.Fatalf("admitted spec %+v, %v", admitted, err)
	}
	if !slices.Equal(h.defines, []bool{true}) || h.writes != 1 {
		t.Fatalf("write %d times, define %v", h.writes, h.defines)
	}
	if s := h.s.pointsInUse(); s["point-1"] {
		t.Fatal("a finished replace still holds its point")
	}
}

// A replace deletes the VM's snapshots through the snapshot delete path, each with an owner order
// its admission kept, before it defines the VM; the list is fixed when the
// replace starts, so a re-drive deletes the same snapshots with the same orders.
func TestReplaceDeletesSnapshotsAndRetainsOriginals(t *testing.T) {
	h := newReplaceTestHost(t, "shut off", "snap-new", "snap-old")
	now := time.Now().UTC()
	listReplaceSnapshots = func(context.Context, *Store, string) ([]protocol.ClusterVMSnapshot, error) {
		return []protocol.ClusterVMSnapshot{{ID: "snap-new", CreatedAt: now}, {ID: "snap-old", CreatedAt: now.Add(-time.Hour)}}, nil
	}
	type drive struct {
		id    string
		order uint64
	}
	var drives []drive
	gone := map[string]bool{}
	previous := backupSnapshotDrive
	t.Cleanup(func() { backupSnapshotDrive = previous })
	backupSnapshotDrive = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, order uint64) (protocol.Result, error) {
		if cmd.Kind != "snapshot-delete" || cmd.VM == nil || cmd.VM.ID != replaceTestVMID {
			t.Fatalf("snapshot step %+v", cmd)
		}
		drives = append(drives, drive{cmd.Snapshot.SnapshotID, order})
		h.steps = append(h.steps, "delete "+cmd.Snapshot.SnapshotID)
		if gone[cmd.Snapshot.SnapshotID] {
			return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: ErrSnapshotTargetNotFound.Error()}, nil
		}
		gone[cmd.Snapshot.SnapshotID] = true
		return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil
	}
	h.defineErr = errors.New("the host stopped answering")
	if result := h.run(t); result.Status != "needs_attention" {
		t.Fatalf("interrupted replace = %+v", result)
	}
	if want := []string{"write", "delete snap-old", "delete snap-new", "define"}; !slices.Equal(h.steps, want) {
		t.Fatalf("replace steps %v, want %v", h.steps, want)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil || !slices.Equal(run.DeletedSnapshots, []string{"snap-old", "snap-new"}) || run.Stage != restoreDefining {
		t.Fatalf("run = %+v, %v", run, err)
	}
	// The snapshots are gone from the catalog now; the re-drive still deletes the listed ones, with
	// the same orders, and does not write the outputs again.
	listReplaceSnapshots = func(context.Context, *Store, string) ([]protocol.ClusterVMSnapshot, error) { return nil, nil }
	h.defineErr = nil
	if result, err := reconcileRestoreReplaceAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "succeeded" {
		t.Fatalf("re-drive = %+v, %v", result, err)
	}
	want := []drive{{"snap-old", 41}, {"snap-new", 42}, {"snap-old", 41}, {"snap-new", 42}}
	if !slices.Equal(drives, want) || h.writes != 1 || !slices.Equal(h.defines, []bool{true, true}) {
		t.Fatalf("snapshot drives %v, writes %d, defines %v", drives, h.writes, h.defines)
	}
}

// A replace that deleted the VM's snapshots sends this host's inventory, which carries
// the emptied list, to the master before it reports success, so the list is current when it ends.
func TestReplaceSendsItsInventoryBeforeItSucceeds(t *testing.T) {
	h := newReplaceTestHost(t, "shut off", "snap-1")
	listReplaceSnapshots = func(context.Context, *Store, string) ([]protocol.ClusterVMSnapshot, error) {
		return []protocol.ClusterVMSnapshot{{ID: "snap-1", CreatedAt: time.Now().UTC()}}, nil
	}
	previous := backupSnapshotDrive
	t.Cleanup(func() { backupSnapshotDrive = previous })
	backupSnapshotDrive = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, _ uint64) (protocol.Result, error) {
		return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil
	}
	sent := 0
	publishReplacedVM = func(_ context.Context, s *Store) {
		if run, err := loadClusterBackupRun(s, h.cmd.OperationID); err != nil || run.Status != "pending" {
			t.Errorf("inventory sent after the replace settled: %+v, %v", run, err)
		}
		sent++
	}
	if result := h.run(t); result.Status != "succeeded" || sent != 1 {
		t.Fatalf("replace = %+v, inventory sent %d times, want once before it succeeded", result, sent)
	}
}

// On a single-host master, publication must remove deleted snapshots from the
// Controller's list before the replace reports success.
func TestReplaceOnTheMasterDropsDeletedSnapshotsFromItsList(t *testing.T) {
	publish := publishReplacedVM
	h := newReplaceTestHost(t, "shut off", "snap-1")
	publishReplacedVM = publish
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	autostartVirsh(t, h.vm.ID) // libvirt as the inventory reads it: the VM defined and shut off
	specSHA, diskSHA, err := clusterVMRecoveryDigests(*h.vm)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := protocol.ClusterVMSnapshot{ID: "snap-1", VMID: h.vm.ID, Name: "before", CreatedAt: time.Now().UTC().Add(-time.Hour),
		SpecRevision: h.vm.Revision, SpecSHA256: specSHA, DiskIdentitySHA256: diskSHA}
	record := clusterVMRecord{ClusterID: "cluster-1", VMID: h.vm.ID, HostID: h.s.State.HostID, Epoch: 1, State: "stopped", Spec: *h.vm,
		Snapshots: []protocol.ClusterVMSnapshot{snapshot}}
	if err := saveClusterVMs(h.s, clusterVMState{VMs: map[string]clusterVMRecord{h.vm.ID: record}}); err != nil {
		t.Fatal(err)
	}
	if listed, _, err := ClusterVMSnapshotInventory(h.s); err != nil || len(listed) != 1 {
		t.Fatalf("snapshot list before the replace = %+v, %v", listed, err)
	}
	listReplaceSnapshots = func(context.Context, *Store, string) ([]protocol.ClusterVMSnapshot, error) {
		return []protocol.ClusterVMSnapshot{snapshot}, nil
	}
	previous := backupSnapshotDrive
	t.Cleanup(func() { backupSnapshotDrive = previous })
	backupSnapshotDrive = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, _ uint64) (protocol.Result, error) {
		return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil
	}
	if result := h.run(t); result.Status != "succeeded" {
		t.Fatalf("replace = %+v", result)
	}
	if listed, reported, err := ClusterVMSnapshotInventory(h.s); err != nil || !reported || len(listed) != 0 {
		t.Fatalf("snapshot list after the replace = %+v, reported %v, %v; want the deleted snapshot gone", listed, reported, err)
	}
}

// A replace never overwrites a powered VM: it fails before anything is written.
func TestReplaceRefusesRunningVM(t *testing.T) {
	h := newReplaceTestHost(t, "running")
	if result := h.run(t); result.Status != "failed" || !strings.Contains(result.Error, "Shut down the original VM") {
		t.Fatalf("replace of a running VM = %+v", result)
	}
	if h.writes != 0 || len(h.defines) != 0 {
		t.Fatal("a refused replace wrote or defined")
	}
}

// A write that fails ends the replace before it touched the VM: the run fails.
func TestRestoreReplaceWriteFailureFails(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	restoreWrite = func(*vmhost.ManagedEngine, context.Context, string, protocol.VMCreateSpec, vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		return vmhost.RestoreOutputs{}, errors.New("storage is full")
	}
	if result := h.run(t); result.Status != "failed" || !strings.Contains(result.Error, "storage is full") {
		t.Fatalf("replace = %+v", result)
	}
	if len(h.defines) != 0 {
		t.Fatal("a replace whose write failed defined the VM")
	}
	if _, err := os.Stat(restoreStagingDir(h.s, h.cmd.OperationID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the failed replace kept its staging: %v", err)
	}
}

// Once its outputs are written, a replace whose point changed in the repository waits for
// attention and copies nothing.
func TestRestoreReplaceRefusesChangedManifestAfterWriting(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	h.defineErr = errors.New("the host stopped answering")
	if result := h.run(t); result.Status != "needs_attention" {
		t.Fatalf("replace = %+v", result)
	}
	repo, err := GetClusterBackupRepository(h.s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	replaceCatalogedPointWithValidManifest(t, h.s, repo, "point-1")
	h.defineErr = nil
	result, err := reconcileRestoreReplaceAttention(context.Background(), h.s.dir, h.s.State, h.cmd)
	if err != nil || result.Status != "needs_attention" || result.Error != ErrBackupConflict.Error() || h.writes != 1 || len(h.defines) != 1 {
		t.Fatalf("replace of a changed point = %+v, %v (writes %d, defines %v)", result, err, h.writes, h.defines)
	}
}

// Admission keeps an owner order for each snapshot a replace may delete, as for a backup's own.
func TestRestoreReplaceAdmissionKeepsSnapshotOrders(t *testing.T) {
	s := seedBackupMaster(t)
	cmd := protocol.Command{OperationID: "replace-orders", Kind: protocol.BackupKindRestoreReplace,
		RestoreReplace: &protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			OriginalVMID: replaceTestVMID, StorageID: "storage-1", ConfirmReplace: true}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
		t.Fatal(err)
	}
	next := protocol.Command{OperationID: "after-replace", Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: replaceTestVMID, Action: "start"}}
	if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{next}}); err != nil {
		t.Fatal(err)
	}
	entry, later := s.State.Journal[cmd.OperationID], s.State.Journal[next.OperationID]
	if entry.OrderSpan != clusterVMSnapshotLimit || later.Order <= entry.Order+entry.OrderSpan {
		t.Fatalf("replace admitted at %d keeping %d, next command at %d", entry.Order, entry.OrderSpan, later.Order)
	}
}

// writeReplaceTestVirsh makes the fake libvirt report the VM in state.
func writeReplaceTestVirsh(t *testing.T, state string) {
	t.Helper()
	bin := strings.Split(os.Getenv("PATH"), string(os.PathListSeparator))[0]
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\ncase \"$3\" in list) echo '"+replaceTestVMID+"';; domstate) echo '"+state+"';; checkpoint-list) printf '\\n';; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
}

// A replace whose outputs are written, re-driven when the VM no longer passes its preflight (it
// was started meanwhile), waits for attention and keeps them: its update may be reserved.
func TestRestoreReplaceRedriveRefusalAfterWritingNeedsAttention(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	h.defineErr = errors.New("the host stopped answering")
	if result := h.run(t); result.Status != "needs_attention" {
		t.Fatalf("replace = %+v", result)
	}
	plan, err := vmhost.NewManaged(filepath.Join(h.s.dir, vmhost.JournalDir)).RestorePlan(h.cmd.OperationID, h.admitted(t))
	if err != nil {
		t.Fatal(err)
	}
	output := h.writeOutput(t, plan)
	writeReplaceTestVirsh(t, "running")
	result, err := reconcileRestoreReplaceAttention(context.Background(), h.s.dir, h.s.State, h.cmd)
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "Shut down the original VM") {
		t.Fatalf("re-drive of a written replace = %+v, %v", result, err)
	}
	if _, err := os.Stat(output); err != nil {
		t.Fatalf("the written replace's outputs were removed: %v", err)
	}
}

// A replace re-driven before its outputs were written whole, when the VM no longer passes its
// preflight, fails and removes what its earlier attempt wrote.
func TestRestoreReplaceRedriveRefusalBeforeWritingRemovesItsOutputs(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	restoreWrite = func(*vmhost.ManagedEngine, context.Context, string, protocol.VMCreateSpec, vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		cancel() // the host shuts down while the disk is written
		return vmhost.RestoreOutputs{}, context.Canceled
	}
	if result, err := executeBackupCommand(ctx, h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "needs_attention" {
		t.Fatalf("interrupted replace = %+v, %v", result, err)
	}
	plan, err := vmhost.NewManaged(filepath.Join(h.s.dir, vmhost.JournalDir)).RestorePlan(h.cmd.OperationID, h.admitted(t))
	if err != nil {
		t.Fatal(err)
	}
	output := h.writeOutput(t, plan)
	writeReplaceTestVirsh(t, "running")
	result, err := reconcileRestoreReplaceAttention(context.Background(), h.s.dir, h.s.State, h.cmd)
	if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "Shut down the original VM") {
		t.Fatalf("re-drive of an unwritten replace = %+v, %v", result, err)
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the failed replace kept its partial outputs: %v", err)
	}
}

// admitted is the definition the replace's run saved.
func (h *replaceTestHost) admitted(t *testing.T) protocol.VMCreateSpec {
	t.Helper()
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	var spec protocol.VMCreateSpec
	if err != nil || json.Unmarshal(run.AdmittedSpec, &spec) != nil {
		t.Fatalf("run %+v has no admitted definition: %v", run, err)
	}
	return spec
}

// writeOutput leaves a file where the replace writes its first disk, as an attempt would.
func (h *replaceTestHost) writeOutput(t *testing.T, plan vmhost.RestoreOutputs) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(plan.Disks[0]), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plan.Disks[0], []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	return plan.Disks[0]
}

// A replace deletes only the snapshots the operator confirmed: when the VM's snapshots differ
// from the confirmed list, it fails before anything is written or deleted.
func TestRestoreReplaceRefusesSnapshotsOtherThanConfirmed(t *testing.T) {
	for _, tc := range []struct {
		name      string
		confirmed []string
		ok        bool
	}{
		{"none confirmed", nil, false},
		{"one missing", []string{"snap-a"}, false},
		{"one extra", []string{"snap-a", "snap-b", "snap-c"}, false},
		{"same set", []string{"snap-b", "snap-a"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newReplaceTestHost(t, "shut off", tc.confirmed...)
			listReplaceSnapshots = func(context.Context, *Store, string) ([]protocol.ClusterVMSnapshot, error) {
				return []protocol.ClusterVMSnapshot{{ID: "snap-a"}, {ID: "snap-b"}}, nil
			}
			previous := backupSnapshotDrive
			t.Cleanup(func() { backupSnapshotDrive = previous })
			backupSnapshotDrive = func(_ context.Context, _ *Store, _ *vmhost.ManagedEngine, cmd protocol.Command, _ uint64) (protocol.Result, error) {
				return protocol.Result{OperationID: cmd.OperationID, Status: "succeeded"}, nil
			}
			result := h.run(t)
			if tc.ok {
				if result.Status != "succeeded" {
					t.Fatalf("replace with the confirmed snapshots = %+v", result)
				}
				return
			}
			if result.Status != "failed" || !strings.Contains(result.Error, "snapshots changed") || h.writes != 0 {
				t.Fatalf("replace with unconfirmed snapshots = %+v (writes %d)", result, h.writes)
			}
		})
	}
}

// asNewTestHost is a master with a repository holding point-1, storage-1, and a restore as new
// of that point whose native placement, write and define steps are stubbed; define fails while
// defineErr is set.
type asNewTestHost struct {
	s         *Store
	cmd       protocol.Command
	writes    int
	defineErr error
}

func newAsNewTestHost(t *testing.T) *asNewTestHost {
	t.Helper()
	h := &asNewTestHost{s: seedBackupMaster(t)}
	mount := t.TempDir()
	if _, err := upsertTestBackupRepository(h.s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1")
	refreshTestBackupListing(t, h.s)
	writeTestManagedStorage(t, h.s, "storage-1")
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\ncase \"$3\" in list) exit 0;; *) exit 1;; esac\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	stubRestorePlacement(t, nil)
	previousWrite, previousDefine := restoreWrite, restoreDefine
	t.Cleanup(func() { restoreWrite, restoreDefine = previousWrite, previousDefine })
	restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, _ vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		h.writes++
		return vmhost.RestoreOutputs{Spec: spec, Disks: []string{"/out/disk-0.qcow2"}}, nil
	}
	restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error {
		return h.defineErr
	}
	h.cmd = protocol.Command{OperationID: "restore-new-1", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: h.s.State.HostID}}
	return h
}

// stubRestorePlacement replaces the native placement check with one that accepts the definition
// admitRestoredVM decided from the host's records, and notes each placement in placed.
func stubRestorePlacement(t *testing.T, placed *[]protocol.VMCreateSpec) {
	stubRestoreSettings(t)
	stubRestoreNativeNetwork(t)
	t.Helper()
	previous := placeRestoredVM
	t.Cleanup(func() { placeRestoredVM = previous })
	placeRestoredVM = func(_ context.Context, _ *Store, vm protocol.VMCreateSpec, _ string) error {
		if placed != nil {
			*placed = append(*placed, vm)
		}
		return nil
	}
}

// A restore as new whose definition step fails before it saved anything keeps its written
// outputs and its placement and waits for attention; the next drive defines them without
// writing them again.
func TestRestoreAsNewDefineFailureKeepsTheWrittenOutputs(t *testing.T) {
	h := newAsNewTestHost(t)
	h.defineErr = errors.New("libvirt is restarting")
	result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC())
	if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "libvirt is restarting") {
		t.Fatalf("restore whose definition failed = %+v, %v", result, err)
	}
	if run, err := loadClusterBackupRun(h.s, h.cmd.OperationID); err != nil || run.AdmittedSpec == nil || run.Stage != restoreDefining {
		t.Fatalf("the restore's placement was not kept: %+v %v", run, err)
	}
	h.defineErr = nil
	if result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "succeeded" || h.writes != 1 {
		t.Fatalf("re-drive = %+v, %v (writes %d)", result, err, h.writes)
	}
}

func TestRestoredAutostartWaitsForNextBoot(t *testing.T) {
	for _, mode := range []string{"as-new", "replace"} {
		t.Run(mode, func(t *testing.T) {
			setClusterVMAutostartBootID(t, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
			var s *Store
			var cmd protocol.Command
			var spec protocol.VMCreateSpec
			if mode == "replace" {
				h := newReplaceTestHost(t, "shut off")
				s, cmd = h.s, h.cmd
				var err error
				spec, err = vmhost.BuildRestoreReplaceSpec(*h.vm, *h.vm, *cmd.RestoreReplace)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				h := newAsNewTestHost(t)
				s, cmd = h.s, h.cmd
				spec = mustBuildRestoreSpec(t, restoreCapturedSpec(), *cmd.Restore, s.State.HostID)
				if err := ensureBackupRunReserved(s, cmd); err != nil {
					t.Fatal(err)
				}
			}
			spec.Autostart = true
			run, err := loadClusterBackupRun(s, cmd.OperationID)
			if err != nil {
				t.Fatal(err)
			}
			run.AdmittedSpec, err = json.Marshal(spec)
			if err != nil {
				t.Fatal(err)
			}
			if err = noteRestoreStage(s, &run, restoreDefining); err != nil {
				t.Fatal(err)
			}
			defined := false
			restoreDefine = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, out vmhost.RestoreOutputs, _ bool) error {
				defined = true
				if attempted, err := clusterVMAutostartAttempted(s.dir, spec.ID); err != nil || !attempted || !out.Spec.Autostart {
					t.Fatalf("defining autostart=%t, suppressed this boot=%t, error=%v", out.Spec.Autostart, attempted, err)
				}
				return nil
			}
			result, err := executeBackupCommand(t.Context(), s.dir, s.State, cmd)
			if err != nil || result.Status != "succeeded" || !defined {
				t.Fatalf("restore result %+v, defined=%t, error=%v", result, defined, err)
			}
			setClusterVMAutostartBootID(t, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
			if attempted, err := clusterVMAutostartAttempted(s.dir, spec.ID); err != nil || attempted {
				t.Fatalf("autostart suppressed on the next boot=%t, error=%v", attempted, err)
			}
		})
	}
}

// A restore as new whose VM the cluster recorded and then moved to another host, with its folder,
// before the run settled is done: a re-drive neither defines it again here nor removes its files.
func TestRestoreAsNewWhoseVMMovedAwaySettlesWithoutTouchingIt(t *testing.T) {
	h := newAsNewTestHost(t)
	h.defineErr = errors.New("libvirt is restarting")
	if result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
		t.Fatalf("restore whose definition failed = %+v, %v", result, err)
	}
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	var moved protocol.VMCreateSpec
	if err := json.Unmarshal(run.AdmittedSpec, &moved); err != nil {
		t.Fatal(err)
	}
	moved.HostID = "host-b"
	if err := saveClusterVMs(h.s, clusterVMState{VMs: map[string]clusterVMRecord{moved.ID: {ClusterID: "cluster-1", VMID: moved.ID, HostID: "host-b", Spec: moved}}}); err != nil {
		t.Fatal(err)
	}
	defines, discards := 0, 0
	restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error {
		defines++
		return nil
	}
	previous := restoreDiscardUnused
	t.Cleanup(func() { restoreDiscardUnused = previous })
	restoreDiscardUnused = func(*vmhost.ManagedEngine, context.Context, string, protocol.VMCreateSpec, protocol.VMCreateSpec) error {
		discards++
		return nil
	}
	result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd)
	if err != nil || result.Status != "succeeded" || defines != 0 || discards != 0 || h.writes != 1 {
		t.Fatalf("re-drive of a restore whose VM moved away = %+v, %v (defines %d, discards %d, writes %d)", result, err, defines, discards, h.writes)
	}
}

// A restore as new whose host stops before the definition step, while it reads or copies the
// point, was never refused: it waits for attention and the next drive finishes it with one VM.
func TestRestoreAsNewInterruptedBeforeDefiningFinishesOnTheNextDrive(t *testing.T) {
	h := newAsNewTestHost(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the host is shutting down
	result, err := executeRestoreAsNew(ctx, h.s, h.cmd, time.Now().UTC())
	if err != nil || result.Status != "needs_attention" || h.writes != 0 {
		t.Fatalf("interrupted restore = %+v, %v (writes %d)", result, err, h.writes)
	}
	if result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "succeeded" || h.writes != 1 {
		t.Fatalf("re-drive = %+v, %v (writes %d)", result, err, h.writes)
	}
}

// A restore cancelled for stalling still fails: only Core stopping leaves it for the next drive.
func TestRestoreAsNewStalledBeforeDefiningFails(t *testing.T) {
	h := newAsNewTestHost(t)
	backupStalledRuns.Store(h.cmd.OperationID, struct{}{})
	t.Cleanup(func() { backupStalledRuns.Delete(h.cmd.OperationID) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the stall watch cancels the run
	if result, err := executeRestoreAsNew(ctx, h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "failed" || h.writes != 0 {
		t.Fatalf("stalled restore = %+v, %v (writes %d)", result, err, h.writes)
	}
}

// A restore replace whose host stops before it has written the VM's outputs waits for attention
// with nothing discarded, and the next drive finishes it.
func TestRestoreReplaceInterruptedBeforeWritingFinishesOnTheNextDrive(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the host is shutting down
	if result, err := executeBackupCommand(ctx, h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "needs_attention" || h.writes != 0 {
		t.Fatalf("interrupted replace = %+v, %v (writes %d)", result, err, h.writes)
	}
	if result, err := reconcileRestoreReplaceAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "succeeded" || h.writes != 1 {
		t.Fatalf("re-drive = %+v, %v (writes %d)", result, err, h.writes)
	}
}

// A restore as new whose written disk is not the size its definition gives it can never be
// defined. It fails and removes the VM and outputs it wrote, instead of needing attention for
// ever; so does a run already waiting at its definition step.
func TestRestoreAsNewWithAMismatchedDiskFailsAndRemovesIt(t *testing.T) {
	settled := func(t *testing.T, h *asNewTestHost, result protocol.Result) {
		t.Helper()
		if result.Status != "failed" || !strings.Contains(result.Error, "not the size") {
			t.Fatalf("restore of a mismatched disk = %+v", result)
		}
		if run, err := loadClusterBackupRun(h.s, h.cmd.OperationID); err != nil || run.Status != "failed" {
			t.Fatalf("run = %+v, %v", run, err)
		}
	}
	t.Run("first drive", func(t *testing.T) {
		h := newAsNewTestHost(t)
		h.defineErr = fmt.Errorf("observe: %w", vmhost.ErrDiskSizeChanged)
		result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		settled(t, h, result)
	})
	t.Run("waiting at its definition", func(t *testing.T) {
		h := newAsNewTestHost(t)
		h.defineErr = errors.New("libvirt is restarting")
		if result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
			t.Fatalf("first drive = %+v, %v", result, err)
		}
		run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		var spec protocol.VMCreateSpec
		if err := json.Unmarshal(run.AdmittedSpec, &spec); err != nil {
			t.Fatal(err)
		}
		// The definition step journaled the VM; libvirt holds it, and its disk is the wrong size.
		outputs := restoredOutputs
		t.Cleanup(func() { restoredOutputs = outputs })
		restoredOutputs = func(*vmhost.ManagedEngine, string) (vmhost.RestoreOutputs, bool, error) {
			return vmhost.RestoreOutputs{Spec: spec, Disks: []string{"/out/disk-0.qcow2"}}, true, nil
		}
		h.defineErr = vmhost.ErrDiskSizeChanged
		result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd)
		if err != nil {
			t.Fatal(err)
		}
		settled(t, h, result)
		if h.writes != 1 {
			t.Fatalf("the restore wrote its disks again: %d writes", h.writes)
		}
	})
}

// A restore as new that has written its outputs no longer needs the point: when the point is
// gone before the definition step finishes, the next drive still defines the written VM.
func TestRestoreAsNewWrittenFinishesWithThePointGone(t *testing.T) {
	h := newAsNewTestHost(t)
	h.defineErr = errors.New("libvirt is restarting")
	if result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
		t.Fatalf("first drive = %+v, %v", result, err)
	}
	repo, err := GetClusterBackupRepository(h.s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(testBackupPointDir(repo.MountPath, "cluster-1", "point-1")); err != nil {
		t.Fatal(err)
	}
	h.defineErr = nil
	if result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd); err != nil || result.Status != "succeeded" || h.writes != 1 {
		t.Fatalf("re-drive with the point gone = %+v, %v (writes %d)", result, err, h.writes)
	}
}

// A re-driven restore as new keeps the placement its first drive saved, so when the point is gone
// for good the run fails and removes the outputs an earlier drive left.
func TestRestoreAsNewRedriveWithThePointGoneFailsAndRemovesItsOutputs(t *testing.T) {
	h := newAsNewTestHost(t)
	var placed []protocol.VMCreateSpec
	stubRestorePlacement(t, &placed)
	h.defineErr = errors.New("libvirt is restarting")
	if result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
		t.Fatalf("first drive = %+v, %v", result, err)
	}
	// The earlier drive was cut off while writing: it left part of its outputs.
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	run.Stage = restoreWriting
	if err := saveClusterBackupRun(h.s, run); err != nil {
		t.Fatal(err)
	}
	var spec protocol.VMCreateSpec
	if err := json.Unmarshal(run.AdmittedSpec, &spec); err != nil {
		t.Fatal(err)
	}
	out, err := restorePlan(vmhost.NewManaged(filepath.Join(h.s.dir, vmhost.JournalDir)), h.cmd.OperationID, spec)
	if err != nil || len(out.Disks) == 0 {
		t.Fatalf("restore plan = %+v, %v", out, err)
	}
	if err := os.MkdirAll(filepath.Dir(out.Disks[0]), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out.Disks[0], []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	repo, err := GetClusterBackupRepository(h.s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(testBackupPointDir(repo.MountPath, "cluster-1", "point-1")); err != nil {
		t.Fatal(err)
	}
	result, err := reconcileRestoreAsNewAttention(context.Background(), h.s.dir, h.s.State, h.cmd)
	if err != nil || result.Status != "failed" {
		t.Fatalf("re-drive with the point gone = %+v, %v", result, err)
	}
	if _, err := os.Stat(out.Disks[0]); !os.IsNotExist(err) {
		t.Fatalf("the earlier drive's output was not discarded: %v", err)
	}
	if len(placed) != 1 {
		t.Fatalf("the re-drive placed the VM again: %d placements", len(placed))
	}
}

// A VM restore left unfinished by a change of master keeps its stage, and a retry of the same
// request on the new master journals it again, which carries it to the end.
func TestRestoreUnfinishedAtMasterChangeResumesOnRetry(t *testing.T) {
	resume := func(t *testing.T, s *Store, cmd protocol.Command, stage string) {
		t.Helper()
		run, err := loadClusterBackupRun(s, cmd.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		run.Stage, run.Status = stage, "pending"
		root, _, release, err := stageClusterBackupAuthorityActivation(s, &protocol.ClusterBackupAuthority{History: []protocol.BackupRun{run}}, 2)
		if err != nil {
			t.Fatal(err)
		}
		release()
		var inherited protocol.BackupRun
		raw, err := os.ReadFile(filepath.Join(s.dir, root, clusterBackupRunsDir, cmd.OperationID+".json"))
		if err != nil || json.Unmarshal(raw, &inherited) != nil || inherited.Status != "needs_attention" || inherited.Stage != stage {
			t.Fatalf("inherited run = %+v, %v", inherited, err)
		}
		// The new master holds the run as the transfer left it and no journal entry for it.
		if err := saveClusterBackupRun(s, inherited); err != nil {
			t.Fatal(err)
		}
		delete(s.State.Journal, cmd.OperationID)
		response := acceptBackupRequestUnrecorded(context.Background(), s, BackupRequest{Command: &cmd})
		if response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
			t.Fatalf("retry = %+v", response)
		}
		if entry, ok := s.State.Journal[cmd.OperationID]; !ok || entry.Command == nil || !sameBackupRequest(entry.Command, &cmd) {
			t.Fatalf("the retry journaled %+v", entry)
		}
		result, err := executeBackupCommand(context.Background(), s.dir, s.State, cmd)
		if err != nil || result.Status != "succeeded" {
			t.Fatalf("resumed restore = %+v, %v", result, err)
		}
		if run, err := loadClusterBackupRun(s, cmd.OperationID); err != nil || run.Status != "succeeded" {
			t.Fatalf("run = %+v, %v", run, err)
		}
	}
	t.Run("as new", func(t *testing.T) {
		h := newAsNewTestHost(t)
		h.defineErr = errors.New("the host stopped answering")
		if result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
			t.Fatalf("first drive = %+v, %v", result, err)
		}
		h.defineErr = nil
		resume(t, h.s, h.cmd, restoreDefining)
	})
	t.Run("replace", func(t *testing.T) {
		h := newReplaceTestHost(t, "shut off")
		resume(t, h.s, h.cmd, "reserved")
		if h.writes != 1 {
			t.Fatalf("write %d times", h.writes)
		}
	})
}

func TestRestoredVMWaitsForRecoveryManifest(t *testing.T) {
	kind := protocol.BackupKindRestoreNew
	for _, shared := range []bool{true, false} {
		t.Run(kind+map[bool]string{true: "/shared", false: "/local"}[shared], func(t *testing.T) {
			s := seedBackupMaster(t)
			seedFlowRepository(t, s, "point-1")
			repo := sharedClusterStorage()
			repo.ClusterID, repo.HostID = s.State.ClusterID, s.State.HostID
			if !shared {
				repo = protocol.StorageRegistration{ID: repo.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, Name: "Local", Path: t.TempDir()}
			}
			writeAppliedClusterStorage(t, s, repo)
			if !shared {
				writeManagedJournal(t, filepath.Join(s.dir, vmhost.JournalDir), "storage-"+repo.ID, protocol.Command{OperationID: "storage-" + repo.ID, Kind: "storage-register", Storage: &repo})
			}
			stubRestorePlacement(t, nil)
			oldWrite, oldDefine := restoreWrite, restoreDefine
			t.Cleanup(func() { restoreWrite, restoreDefine = oldWrite, oldDefine })
			restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, _ vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
				return vmhost.RestoreOutputs{Spec: spec}, nil
			}
			restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error { return nil }
			// Native registration is complete, but its layout is unavailable to inventory.
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			req := protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: manifestVMA, NewVMName: "Restored", StorageID: repo.ID, HostID: s.State.HostID}
			cmd := protocol.Command{OperationID: "restore-manifest", Kind: kind, Restore: &req}
			result, err := executeRestoreAsNew(context.Background(), s, cmd, time.Now().UTC())
			want := "succeeded"
			if shared {
				want = "needs_attention"
			}
			if err != nil || result.Status != want || shared && !strings.Contains(result.Error, "recovery layout") {
				t.Fatalf("restore completion = %+v, %v; want %s", result, err, want)
			}
			if !shared {
				return
			}
			if _, err := os.Stat(restoreStagingDir(s, cmd.OperationID)); err != nil {
				t.Fatalf("unconfirmed restore discarded staging: %v", err)
			}
			if pins := s.pointsInUse(); !pins["point-1"] {
				t.Fatalf("unconfirmed restore discarded its pin: %v, %v", pins, err)
			}
			result, err = reconcileRestoreAsNewAttention(context.Background(), s.dir, s.State, cmd)
			if err != nil || result.Status != "needs_attention" || !strings.Contains(result.Error, "recovery layout") {
				t.Fatalf("restore replay bypassed recovery confirmation: %+v, %v", result, err)
			}
		})
	}
}

// Restoring as new reattaches interfaces on available host networks, proposes
// their captured MAC addresses and names any networks the host lacks.
func TestRestoreAsNewKeepsRecordedAdapterSettings(t *testing.T) {
	stubRestoreNativeNetwork(t)
	host := &Store{dir: t.TempDir(), State: State{ClusterID: "cluster-1", HostID: "host-1"}}
	writeTestManagedStorage(t, host, "storage-1")
	dir := filepath.Join(host.dir, vmhost.JournalDir)
	writeManagedJournal(t, dir, "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: "host-1", Name: "LAN", Kind: "bridge", Source: "br0"}})
	// The network the copy cannot reattach belongs to another host; the note names it as Core does.
	writeManagedJournal(t, dir, "net-dmz-op", protocol.Command{OperationID: "net-dmz-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-gone", ClusterID: "cluster-1", HostID: "host-2", Name: "DMZ", Kind: "bridge", Source: "br1"}})
	captured := restoreCapturedSpec()
	req := restoreNICRequest()

	engine := vmhost.NewManaged(dir)
	raw, _, notes, err := restoreAsNewSpec(t.Context(), host, engine, captured, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw.NICs) != 1 || raw.NICs[0] != captured.NICs[0] || len(notes) != 2 || notes[1].Code != "network_unmatched" || !strings.Contains(notes[1].Recorded, captured.NICs[1].MAC) {
		t.Fatalf("restored adapters: %+v, notes: %+v", raw.NICs, notes)
	}
}

func restoreCapturedSpec() protocol.VMCreateSpec {
	return protocol.VMCreateSpec{ID: "12345678-1234-4234-8234-123456789012", ClusterID: "cluster-1", HostID: "host-1", Name: "guest", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 2, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 2048},
		Disks: []protocol.VMDisk{{StorageID: "s", Name: "system", SizeGiB: 20, Bus: "virtio", BootOrder: 1}},
		NICs: []protocol.VMNIC{
			{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-lan", Model: "e1000e", MAC: "52:54:00:aa:bb:cc", MTU: 1500},
			{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", NetworkID: "net-gone", Model: "virtio", MAC: "52:54:00:aa:bb:cd"},
		},
		Boot: protocol.VMBoot{Firmware: "uefi"}}
}

func restoreNICRequest() protocol.RestoreAsNewRequest {
	return protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
		NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1"}
}

func TestRestoreAsNewChangesOnlyHeldMACs(t *testing.T) {
	captured, req := restoreCapturedSpec(), restoreNICRequest()
	const takenMAC = "52:54:00:aa:bb:cd"
	sourceRecord := clusterVMRecord{ClusterID: "cluster-1", VMID: captured.ID, HostID: "host-1", Spec: captured}
	otherVM := *clusterVMTestSpec("33333333-3333-4333-8333-333333333333", "host-1")
	otherVM.NICs = []protocol.VMNIC{{ID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", NetworkID: "net-lan", MAC: takenMAC}}
	otherRecord := clusterVMRecord{ClusterID: "cluster-1", VMID: otherVM.ID, HostID: "host-1", Spec: otherVM}
	definedSource := *clusterVMTestSpec(captured.ID, "host-a")
	for _, tc := range []struct {
		name     string
		recorded []clusterVMRecord
		defined  *protocol.VMCreateSpec
		kept     []bool
	}{
		{"source gone", nil, nil, []bool{true, true}},
		{"source still exists", []clusterVMRecord{sourceRecord}, nil, []bool{false, false}},
		{"source here with different MACs", nil, &definedSource, []bool{true, true}},
		{"one MAC held by another VM", []clusterVMRecord{otherRecord}, nil, []bool{true, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := peerStore(t, "host-a", "cluster-1")
			placementMembership(t, s, 1)
			state := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{}}
			for _, record := range tc.recorded {
				state.VMs[record.VMID] = record
			}
			if err := saveClusterVMs(s, state); err != nil {
				t.Fatal(err)
			}
			if tc.defined != nil {
				autostartVirsh(t, tc.defined.ID)
				writeAppliedClusterVMSpec(t, s, *tc.defined)
			}
			raw := mustBuildRestoreSpec(t, captured, req, s.State.HostID)
			raw.NICs = captured.NICs
			vm, err := admitRestoredVM(context.Background(), s, raw, "restore-op", captured.ID)
			if err != nil {
				t.Fatal(err)
			}
			for i, want := range tc.kept {
				if kept := vm.NICs[i].MAC == raw.NICs[i].MAC; kept != want || vm.NICs[i].MAC == "" || vm.NICs[i].ID != captured.NICs[i].ID {
					t.Fatalf("interface %d kept MAC = %v, want %v: %+v", i, kept, want, vm.NICs)
				}
			}
		})
	}
}

// A restore as new never takes a VM ID or name the cluster already uses, recorded or defined on
// this host only, and a member with no copy of the cluster records refuses it outright.
func TestRestoreAsNewMovesPastHeldIdentityAndRequiresRecords(t *testing.T) {
	captured, req := restoreCapturedSpec(), restoreNICRequest()
	held := *clusterVMTestSpec(req.NewVMID, "host-1")
	named := *clusterVMTestSpec("33333333-3333-4333-8333-333333333333", "host-1")
	named.Name = req.NewVMName
	for _, tc := range []struct {
		name    string
		record  *protocol.VMCreateSpec
		defined *protocol.VMCreateSpec
		want    string
	}{
		{"recorded ID", &held, nil, "id_taken"},
		{"defined ID", nil, &held, "id_taken"},
		{"recorded name", &named, nil, "name_taken"},
		{"defined name", nil, &named, "name_taken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := peerStore(t, "host-a", "cluster-1")
			placementMembership(t, s, 1)
			state := clusterVMState{VMs: map[string]clusterVMRecord{}}
			if tc.record != nil {
				state.VMs[tc.record.ID] = clusterVMRecord{ClusterID: "cluster-1", VMID: tc.record.ID, HostID: "host-1", Spec: *tc.record}
			}
			if err := saveClusterVMs(s, state); err != nil {
				t.Fatal(err)
			}
			if tc.defined != nil {
				autostartVirsh(t, tc.defined.ID)
				writeAppliedClusterVMSpec(t, s, *tc.defined)
			}
			raw := mustBuildRestoreSpec(t, captured, req, s.State.HostID)
			vm, err := admitRestoredVM(t.Context(), s, raw, "restore-op", captured.ID)
			if notes := restorePlanAdvisories(raw, vm); err != nil || len(notes) != 1 || notes[0].Code != tc.want {
				t.Fatalf("admission: %+v %v", notes, err)
			}
		})
	}
	t.Run("member without records", func(t *testing.T) {
		s := peerStore(t, "host-a", "cluster-1")
		membership := placementMembership(t, s, 1)
		membership.MasterHostID = "member-b"
		if err := saveClusterPeer(s, clusterPeerState{Membership: membership}); err != nil {
			t.Fatal(err)
		}
		_, err := admitRestoredVM(context.Background(), s, mustBuildRestoreSpec(t, captured, req, s.State.HostID), "restore-op", captured.ID)
		var refused clusterVMPlacementRefusal
		if !errors.As(err, &refused) || !strings.Contains(err.Error(), "no current copy of the cluster records") {
			t.Fatalf("admission without records = %v", err)
		}
	})
}

func mustBuildRestoreSpec(t *testing.T, captured protocol.VMCreateSpec, req protocol.RestoreAsNewRequest, hostID string) protocol.VMCreateSpec {
	t.Helper()
	raw, err := vmhost.BuildRestoreAsNewSpec(captured, req, "cluster-1", hostID)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Before the definition journal exists a network may disappear. Keep the placement
// and report the omitted adapter without reassigning the VM.
func TestRestoreAsNewRedriveReportsRemovedNetwork(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPointNICs(t, mount, testBackupPointPath("cluster-1", "point-1"), "repo-1", "cluster-1", "vm-1", protocol.BackupCaptureStopped,
		[]protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-lan", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}})
	refreshTestBackupListing(t, s)
	journals := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journals, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, journals, "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: s.State.HostID, Name: "LAN", Kind: "bridge", Source: "br0"}})
	writeTestManagedStorage(t, s, "storage-1")
	var placed []protocol.VMCreateSpec
	stubRestorePlacement(t, &placed)
	previousWrite, previousDefine := restoreWrite, restoreDefine
	t.Cleanup(func() { restoreWrite, restoreDefine = previousWrite, previousDefine })
	var defined []protocol.VMCreateSpec
	restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, _ vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		return vmhost.RestoreOutputs{Spec: spec}, nil
	}
	restoreDefine = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, out vmhost.RestoreOutputs, _ bool) error {
		defined = append(defined, out.Spec)
		if len(defined) == 1 {
			return errors.New("libvirt is restarting")
		}
		return nil
	}
	cmd := protocol.Command{OperationID: "restore-redrive", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: s.State.HostID}}
	if result, err := executeRestoreAsNew(context.Background(), s, cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
		t.Fatalf("first drive = %+v, %v", result, err)
	}
	if len(placed) != 1 || len(placed[0].NICs) != 1 {
		t.Fatalf("the first drive must place the interface on LAN: %+v", placed)
	}
	if err := os.Remove(filepath.Join(journals, "net-lan-op.json")); err != nil {
		t.Fatal(err)
	}
	if result, err := executeRestoreAsNew(context.Background(), s, cmd, time.Now().UTC()); err != nil || result.Status != "succeeded" {
		t.Fatalf("redrive = %+v, %v", result, err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	placed[0].NICs = nil
	if err != nil || !slices.ContainsFunc(run.Advisories, func(note protocol.BackupAdvisory) bool { return note.Code == "network_unavailable" }) || len(placed) != 1 || len(defined) != 2 || !reflect.DeepEqual(defined[1], placed[0]) {
		t.Fatalf("the redrive defined %+v, want the first placement %+v", defined, placed)
	}
}

// A drive that finds the restored VM already defined, such as the one after a wait for the master,
// still says what happened to its network interfaces.
func TestRestoreAsNewRedriveOfADefinedVMKeepsAdvisories(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPointNICs(t, mount, testBackupPointPath("cluster-1", "point-1"), "repo-1", "cluster-1", "vm-1", protocol.BackupCaptureStopped,
		[]protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-lan", Model: "virtio", MAC: "52:54:00:aa:bb:cc"}})
	refreshTestBackupListing(t, s)
	journals := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journals, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, journals, "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: s.State.HostID, Name: "LAN", Kind: "bridge", Source: "br0"}})
	writeTestManagedStorage(t, s, "storage-1")
	stubRestorePlacement(t, nil)
	previousWrite, previousDefine, previousOutputs := restoreWrite, restoreDefine, restoredOutputs
	t.Cleanup(func() { restoreWrite, restoreDefine, restoredOutputs = previousWrite, previousDefine, previousOutputs })
	restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, _ vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		return vmhost.RestoreOutputs{Spec: spec}, nil
	}
	restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error {
		return errors.New("libvirt is restarting")
	}
	cmd := protocol.Command{OperationID: "restore-note", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: s.State.HostID}}
	if result, err := executeRestoreAsNew(context.Background(), s, cmd, time.Now().UTC()); err != nil || result.Status != "needs_attention" {
		t.Fatalf("first drive = %+v, %v", result, err)
	}
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	var spec protocol.VMCreateSpec
	if err != nil || json.Unmarshal(run.AdmittedSpec, &spec) != nil {
		t.Fatalf("the admitted VM = %+v, %v", run, err)
	}
	restoredOutputs = func(*vmhost.ManagedEngine, string) (vmhost.RestoreOutputs, bool, error) {
		return vmhost.RestoreOutputs{Spec: spec}, true, nil
	}
	restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error { return nil }
	result, err := reconcileRestoreAsNewAttention(context.Background(), s.dir, s.State, cmd)
	settled, readErr := loadClusterBackupRun(s, cmd.OperationID)
	if err != nil || result.Status != "succeeded" || result.Error != "" || readErr != nil || settled.Error != "" || len(settled.Advisories) == 0 || settled.Advisories[0].Code != "references_missing" {
		t.Fatalf("re-drive of a defined restore = %+v, %v", result, err)
	}
}

// The staging directory already exists when the host places the restored VM, so a refusal must
// settle the run failed and leave no staging directory, never needs_attention.
func TestRestoreAsNewPlacementRefusalFailsAndRemovesStaging(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1")
	refreshTestBackupListing(t, s)
	previous := placeRestoredVM
	t.Cleanup(func() { placeRestoredVM = previous })
	placeRestoredVM = func(context.Context, *Store, protocol.VMCreateSpec, string) error {
		return clusterVMPlacementRefusal("this host has too little free memory")
	}
	cmd := protocol.Command{OperationID: "restore-refused-staging", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: s.State.HostID}}
	result, err := executeRestoreAsNew(context.Background(), s, cmd, time.Now().UTC())
	if err != nil || result.Status != "failed" {
		t.Fatalf("a placement refusal must settle failed: %+v %v", result, err)
	}
	if _, statErr := os.Lstat(restoreStagingDir(s, cmd.OperationID)); !os.IsNotExist(statErr) {
		t.Fatalf("refused restore left its staging directory: %v", statErr)
	}
	if pins := s.pointsInUse(); pins["point-1"] {
		t.Fatalf("point still in use after the refusal: %+v", pins)
	}
}

func seedLineagePoint(t *testing.T, h *replaceTestHost, sourceCluster, vmID string) protocol.BackupRecoveryPoint {
	t.Helper()
	repo, err := GetClusterBackupRepository(h.s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	seedPublishedPoint(t, repo.MountPath, "repo-1", sourceCluster, "point-a", vmID)
	point, err := refreshedPoint(context.Background(), h.s, "repo-1", "point-a")
	if err != nil {
		t.Fatal(err)
	}
	// One replace of a VM at a time: the fixture's own run ends before this one is reserved.
	run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	settleRestoreRun(h.s, run, "failed", "superseded")
	delete(h.s.State.Journal, h.cmd.OperationID)
	h.cmd.OperationID, h.cmd.RestoreReplace.RecoveryPointID = "replace-lineage", "point-a"
	return point
}

func setLineage(t *testing.T, h *replaceTestHost, sourceCluster string) {
	t.Helper()
	writeClusterVMRecord(t, h.s, clusterVMRecord{ClusterID: "cluster-1", VMID: h.vm.ID, HostID: h.s.State.HostID, Epoch: 1, State: "stopped",
		Spec: *h.vm, SourceClusterID: sourceCluster})
}

func TestRestoreReplaceAnyClusterRequiresMatchingVM(t *testing.T) {
	for _, id := range []string{replaceTestVMID, "another-vm"} {
		t.Run(id, func(t *testing.T) {
			h := newReplaceTestHost(t, "shut off")
			seedLineagePoint(t, h, "cluster-a", id)
			setLineage(t, h, "")
			if err := ensureBackupRunReserved(h.s, h.cmd); err != nil {
				t.Fatal(err)
			}
			h.s.State.Journal[h.cmd.OperationID] = JournalEntry{Order: 80, OrderSpan: clusterVMSnapshotLimit, Command: &h.cmd, Status: "pending", RequestedAt: time.Now()}
			result := h.run(t)
			if id == replaceTestVMID && result.Status != "succeeded" || id != replaceTestVMID && (result.Status != "failed" || h.writes != 0) {
				t.Fatalf("replace: %+v, writes %d", result, h.writes)
			}
		})
	}
}

// Restore-as-new reads any cluster's point from the shared bank; it never compares the
// point's cluster with the VM lineage, so recovery changes nothing for it.
func TestRestoreAsNewReadsFormerClusterPoint(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	point := seedLineagePoint(t, h, "cluster-a", replaceTestVMID)
	repo, err := GetClusterBackupRepository(h.s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	for _, lineage := range []string{"cluster-a", "", "cluster-c"} {
		setLineage(t, h, lineage)
		manifest, _, err := validatedBackupRestoreManifest(context.Background(), h.s, repo, point.Path, point.ManifestSHA256)
		if err != nil || manifest.ClusterID != "cluster-a" {
			t.Fatalf("lineage %q: restore-as-new read: %+v %v", lineage, manifest, err)
		}
	}
}

// With its master powered off, a member restores a backup as new onto cluster-shared NFS storage
// and a cluster network. It admits the VM from its replica, keeps the backup's MAC address because
// the backed-up VM is gone, and defines and finishes it. When the master returns, the member's report records the run and the VM once each, and
// a VM the master gave the same MAC address meanwhile is flagged on both, not duplicated.
func TestMemberRestoresAsNewWithItsMasterOff(t *testing.T) {
	keepNoFileRecoveryRecords(t)
	stubRestoreSettings(t)
	stubRestoreNativeNetwork(t)
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	ctx := context.Background()
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := backupSeedNFSRepo(t, master)
	setTestPromotionBackupMount(t, mount)
	const mac = "52:54:00:aa:bb:cc"
	seedPublishedPointNICs(t, mount, testBackupPointPath("cluster-1", "point-1"), "repo-1", "cluster-1", "vm-gone", protocol.BackupCaptureStopped,
		[]protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-lan", Model: "virtio", MAC: mac}})
	shared := labSharedStorage(t)
	shared.ID = "nfs-1"
	writeAppliedClusterStorage(t, master, shared)
	shared.HostID = member.State.HostID
	writeAppliedClusterStorage(t, member, shared)
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: member.State.HostID, Name: "LAN", Kind: "bridge", Source: "br0"}})
	pushReplicas(t, master)
	lab.powerOff("master-1")
	// The lab's switched-off host still accepts connections; a real one refuses them.
	previousAsk := askRestoreClaim
	t.Cleanup(func() { askRestoreClaim = previousAsk })
	askRestoreClaim = func(ctx context.Context, s *Store, member protocol.ClusterMember, claim protocol.RestoreClaim) (protocol.RestoreClaimReply, error) {
		if lab.off[member.HostID] {
			return protocol.RestoreClaimReply{}, restoreClaimUnreachable{errors.New("connection refused")}
		}
		return previousAsk(ctx, s, member, claim)
	}

	const newVMID = "22222222-2222-4222-8222-222222222222"
	autostartVirsh(t, newVMID)
	var placed []protocol.VMCreateSpec
	previousPlace, previousWrite, previousDefine := placeRestoredVM, restoreWrite, restoreDefine
	t.Cleanup(func() { placeRestoredVM, restoreWrite, restoreDefine = previousPlace, previousWrite, previousDefine })
	// The native checks need KVM, so the real placement is run only to see that nothing but this
	// member's own native preflight decides it; the rest of the placement is the member's own.
	placeRestoredVM = func(ctx context.Context, s *Store, vm protocol.VMCreateSpec, operationID string) error {
		membership, err := Membership(s)
		if err != nil {
			return err
		}
		_, native := localClusterVMPlacement(ctx, s, membership.Generation, operationID, protocol.Command{OperationID: operationID, Kind: "vm-create", VM: &vm, NormalizeNICs: true})
		if real := previousPlace(ctx, s, vm, operationID); native == nil && real != nil || native != nil && fmt.Sprint(real) != placementError(native) {
			t.Errorf("real placement with the master off = %v, want only the native preflight's answer (%v)", real, native)
		}
		storage, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
		if err := clusterVMPlacementStorageMatches(ctx, s, clusterPlacementReply{Storage: storage}, vm); err != nil {
			return clusterVMPlacementRefusal(err.Error())
		}
		placed = append(placed, vm)
		return nil
	}
	restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, _ vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		return vmhost.RestoreOutputs{Spec: spec}, nil
	}
	restoreDefine = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, out vmhost.RestoreOutputs, _ bool) error {
		writeAppliedClusterVMSpec(t, member, out.Spec)
		return nil
	}
	cmd := protocol.Command{OperationID: "restore-master-off", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: newVMID, NewVMName: "restored", StorageID: shared.ID, HostID: member.State.HostID}}
	for range 2 { // the same request_id twice is one restore
		if response := acceptBackupRequest(ctx, member, BackupRequest{Command: &cmd}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
			t.Fatalf("member refused the restore with its master off: %+v", response)
		}
	}
	result, err := executeRestoreAsNew(ctx, member, cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" {
		t.Fatalf("restore with the master off = %+v, %v", result, err)
	}
	if len(placed) != 1 || placed[0].HostID != member.State.HostID || len(placed[0].NICs) != 1 ||
		placed[0].NICs[0].NetworkID != "net-lan" || placed[0].NICs[0].MAC != mac || placed[0].Disks[0].StorageID != shared.ID {
		t.Fatalf("restored VM = %+v", placed)
	}

	// Meanwhile the master gave another VM the same address.
	other := *clusterVMTestSpec("33333333-3333-4333-8333-333333333333", master.State.HostID)
	other.NICs = []protocol.VMNIC{{ID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", NetworkID: "net-lan", MAC: mac}}
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: "cluster-1", VMID: other.ID, HostID: other.HostID, State: "stopped", Epoch: 1, Spec: other})
	lab.powerOn("master-1")
	for range 2 { // a repeated report changes nothing
		reportMemberBackupRuns(t, master, member)
		if err := publishClusterVMInventory(ctx, member, false, ""); err != nil {
			t.Fatalf("member inventory after the master returned: %v", err)
		}
	}
	if run, err := loadClusterBackupRun(master, cmd.OperationID); err != nil || run.HostID != member.State.HostID || run.NewVMID != newVMID {
		t.Fatalf("the master did not record the member's restore: %+v %v", run, err)
	}
	owners, _, ok, err := ClusterVMOwnerInventory(master)
	if err != nil || !ok {
		t.Fatalf("owners = %v", err)
	}
	restored := slices.DeleteFunc(slices.Clone(owners), func(o protocol.ClusterVMOwnership) bool { return o.VMID != newVMID })
	if len(restored) != 1 || restored[0].HostID != member.State.HostID || !strings.Contains(restored[0].Conflict, other.Name) {
		t.Fatalf("the master adopted the restored VM as %+v", restored)
	}
	if i := slices.IndexFunc(owners, func(o protocol.ClusterVMOwnership) bool { return o.VMID == other.ID }); i < 0 || !strings.Contains(owners[i].Conflict, "restored") {
		t.Fatalf("the conflict is not shown on the master's VM: %+v", owners)
	}
}

// With its master hung, accepting connections and never answering, a member restores a backup as
// new onto its local storage: it waits for the master's answer to the claim check at most
// clusterPeerClientTimeout, then goes on without it. The backed-up VM is gone, but the master may
// use its MAC address, so the restored VM gets a new one, and the note says why.
func TestMemberRestoresAsNewWithItsMasterHung(t *testing.T) {
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	ctx := context.Background()
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := backupSeedNFSRepo(t, master)
	setTestPromotionBackupMount(t, mount)
	const mac = "52:54:00:aa:bb:cc"
	seedPublishedPointNICs(t, mount, testBackupPointPath("cluster-1", "point-1"), "repo-1", "cluster-1", "vm-gone", protocol.BackupCaptureStopped,
		[]protocol.VMNIC{{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-lan", Model: "virtio", MAC: mac}})
	local := labLocalSpec(t, member, "11111111-1111-4111-8111-111111111111").Disks[0].StorageID
	writeManagedJournal(t, filepath.Join(member.dir, vmhost.JournalDir), "net-lan-op", protocol.Command{OperationID: "net-lan-op", Kind: "network-register",
		Network: &protocol.NetworkRegistration{ID: "net-lan", ClusterID: "cluster-1", HostID: member.State.HostID, Name: "LAN", Kind: "bridge", Source: "br0"}})
	pushReplicas(t, master)
	setMemberPeerOrigin(t, member, "master-1", silentMasterURL(t))
	setAgentSeam(t, &clusterPeerClientTimeout, time.Second)

	const newVMID = "22222222-2222-4222-8222-222222222222"
	autostartVirsh(t, newVMID)
	stubRestorePlacement(t, nil)
	var written []protocol.VMCreateSpec
	previousWrite, previousDefine := restoreWrite, restoreDefine
	t.Cleanup(func() { restoreWrite, restoreDefine = previousWrite, previousDefine })
	restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, _ vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		written = append(written, spec)
		return vmhost.RestoreOutputs{Spec: spec}, nil
	}
	restoreDefine = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, out vmhost.RestoreOutputs, _ bool) error {
		writeAppliedClusterVMSpec(t, member, out.Spec)
		return nil
	}
	cmd := protocol.Command{OperationID: "restore-master-hung", Kind: protocol.BackupKindRestoreNew,
		Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
			NewVMID: newVMID, NewVMName: "restored", StorageID: local, HostID: member.State.HostID}}
	if response := acceptBackupRequest(ctx, member, BackupRequest{Command: &cmd}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("member refused the restore with its master hung: %+v", response)
	}
	started := time.Now()
	result, err := executeRestoreAsNew(ctx, member, cmd, time.Now().UTC())
	if err != nil || result.Status != "succeeded" || result.Error != "" {
		t.Fatalf("restore with the master hung = %+v, %v", result, err)
	}
	if took := time.Since(started); took > 10*time.Second {
		t.Fatalf("the restore took %v: it waited on the master", took)
	}
	if len(written) != 1 || len(written[0].NICs) != 1 || written[0].NICs[0].NetworkID != "net-lan" || strings.EqualFold(written[0].NICs[0].MAC, mac) {
		t.Fatalf("restored VM = %+v, want its interface on net-lan with a new MAC address", written)
	}
}

// A restore as new runs only on the host it restores to, and only one unfinished restore
// creates a given VM ID.
func TestRestoreAsNewReservesDistinctIDsAndReplaysOnItsHost(t *testing.T) {
	s := seedBackupMaster(t)
	request := func(op, hostID string) protocol.Command {
		return protocol.Command{OperationID: op, Kind: protocol.BackupKindRestoreNew,
			Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1",
				NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored", StorageID: "storage-1", HostID: hostID}}
	}
	foreign := request("restore-foreign-host", "member-b")
	if response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &foreign}); !errors.Is(response.Err, ErrBackupConflict) || !strings.Contains(response.Err.Error(), "send it to host member-b") {
		t.Fatalf("a restore for another host = %+v", response)
	}
	if err := ensureBackupRunReserved(s, foreign); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("a reservation for another host = %v", err)
	}
	if err := ensureBackupRunReserved(s, request("restore-first", s.State.HostID)); err != nil {
		t.Fatal(err)
	}
	if err := ensureBackupRunReserved(s, request("restore-first", s.State.HostID)); err != nil {
		t.Fatalf("an exact retry = %v", err)
	}
	if err := ensureBackupRunReserved(s, request("restore-second", s.State.HostID)); err != nil {
		t.Fatalf("a second restore to the same VM ID = %v", err)
	}
	first, _ := loadClusterBackupRun(s, "restore-first")
	second, _ := loadClusterBackupRun(s, "restore-second")
	if first.NewVMID == second.NewVMID || second.NewVMID == "" {
		t.Fatalf("reservations: %s, %s", first.NewVMID, second.NewVMID)
	}
	cmd := request("restore-second", s.State.HostID)
	journal := map[string]JournalEntry{cmd.OperationID: {Command: &cmd, Status: "pending"}}
	bound := restoreTargets(s, journal, false)
	if !hasUnsettledBackup(bound, second.NewVMID) || hasUnsettledBackup(bound, first.NewVMID) || journal[cmd.OperationID].Command.Restore.NewVMID != first.NewVMID {
		t.Fatal("busy checks must hold only the reserved VM without changing replay identity")
	}
	second.AdmittedSpec = mustJSON(t, protocol.VMCreateSpec{ID: second.NewVMID, Name: "copy"})
	if err := saveClusterBackupRun(s, second); err != nil {
		t.Fatal(err)
	}
	outcomes := commandOutcomes(restoreTargets(s, journal, true), nil)
	if len(outcomes) != 1 || outcomes[0].ID != second.NewVMID || outcomes[0].Name != "copy" {
		t.Fatalf("restore task: %+v", outcomes)
	}
	restarted := &Store{dir: s.dir, State: s.State}
	if err := ensureBackupRunReserved(restarted, request("restore-second", s.State.HostID)); err != nil {
		t.Fatal(err)
	}
	saved, err := loadClusterBackupRun(restarted, "restore-second")
	if err != nil || saved.NewVMID != second.NewVMID {
		t.Fatalf("retry: %v %v", saved, err)
	}
}

// Two hosts can restore one VM ID while the master is away. The master keeps one; the other host's
// run then fails instead of waiting for the master forever, and removes its copy unless it was used.
// The host whose copy the master keeps succeeds and removes nothing.
func TestRestoreAsNewThatLostItsVMIDToAnotherHost(t *testing.T) {
	for name, tc := range map[string]struct {
		recordedOn string
		discard    error
		status     string
		want       string
	}{
		"never used": {"host-other", nil, "failed", "nothing was kept on this host"},
		"used":       {"host-other", vmhost.ErrRestoredVMUsed, "failed", "so it is kept, and it cannot start here"},
		"kept here":  {"", nil, "succeeded", ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAsNewTestHost(t)
			id := h.cmd.Restore.NewVMID
			host := cmp.Or(tc.recordedOn, h.s.State.HostID)
			kept := *clusterVMTestSpec(id, host)
			restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error {
				state := clusterVMState{VMs: map[string]clusterVMRecord{id: {ClusterID: "cluster-1", VMID: id, HostID: host, Spec: kept}}}
				return saveClusterVMs(h.s, state)
			}
			previous := restoreDiscardUnused
			t.Cleanup(func() { restoreDiscardUnused = previous })
			var discarded []string
			restoreDiscardUnused = func(_ *vmhost.ManagedEngine, _ context.Context, operationID string, spec, cluster protocol.VMCreateSpec) error {
				if cluster.HostID != host {
					t.Errorf("discard was given %s as the cluster's VM", cluster.HostID)
				}
				discarded = append(discarded, operationID+"/"+spec.ID)
				return tc.discard
			}
			result, err := executeRestoreAsNew(context.Background(), h.s, h.cmd, time.Now().UTC())
			if err != nil || result.Status != tc.status || tc.recordedOn != "" && !strings.Contains(result.Error, "another host restored a VM with this ID") || !strings.Contains(result.Error, tc.want) {
				t.Fatalf("restore whose VM ID the cluster records on %s = %+v, %v", host, result, err)
			}
			if want := []string{h.cmd.OperationID + "/" + id}; tc.recordedOn == "" && discarded != nil || tc.recordedOn != "" && !slices.Equal(discarded, want) {
				t.Fatalf("discarded %v", discarded)
			}
		})
	}
}

// The master names, on the VM it records, another member that also defines that VM ID; the two
// hosts of a move and an ejected host are not a conflict.
func TestClusterVMConflictsNameAnotherHostWithTheSameVMID(t *testing.T) {
	const id = "22222222-2222-4222-8222-222222222222"
	members := []protocol.ClusterMember{{HostID: "host-a", Hostname: "alpha"}, {HostID: "host-b", Hostname: "bravo"}, {HostID: "host-c", Hostname: "charlie", Status: "ejected"}}
	for name, tc := range map[string]struct {
		reporter string
		change   func(*clusterVMRecord)
		want     string
	}{
		"another member":  {"host-b", func(*clusterVMRecord) {}, "host bravo also has a VM with this ID"},
		"the owner":       {"host-a", func(*clusterVMRecord) {}, ""},
		"an ejected host": {"host-c", func(*clusterVMRecord) {}, ""},
		"a move": {"host-b", func(r *clusterVMRecord) {
			r.PendingMigration = &clusterVMPendingMigration{SourceHostID: "host-a", TargetHostID: "host-b"}
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			record := clusterVMRecord{ClusterID: "cluster-1", VMID: id, HostID: "host-a", Spec: *clusterVMTestSpec(id, "host-a")}
			tc.change(&record)
			state := clusterVMState{VMs: map[string]clusterVMRecord{id: record},
				Inventory: map[string]clusterVMInventory{tc.reporter: {HostID: tc.reporter, VMs: []protocol.VMCreateSpec{*clusterVMTestSpec(id, tc.reporter)}}}}
			if got := clusterVMConflicts(state, members)[id]; tc.want == "" && got != "" || !strings.Contains(got, tc.want) {
				t.Fatalf("conflict = %q, want %q", got, tc.want)
			}
		})
	}
}

// A host restricted for holding stale records restores only a VM no other host could run.
func TestRestoreAsNewOnARestrictedHostOnlyRestoresALocalVM(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	membership := placementMembership(t, s, 1)
	if err := saveClusterPeer(s, clusterPeerState{Membership: membership, Restricted: &clusterRestrictedRecord{
		Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason, Since: time.Now().UTC()}}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	shared := sharedClusterStorage()
	shared.ClusterID, shared.HostID = "cluster-1", s.State.HostID
	writeAppliedClusterStorage(t, s, shared)
	captured, req := restoreCapturedSpec(), restoreNICRequest()
	req.StorageID = shared.ID
	_, err := admitRestoredVM(context.Background(), s, mustBuildRestoreSpec(t, captured, req, s.State.HostID), "restore-op", captured.ID)
	var refused clusterVMPlacementRefusal
	if !errors.As(err, &refused) || !strings.Contains(err.Error(), clusterSupersededReason) {
		t.Fatalf("restore onto shared storage on a restricted host = %v", err)
	}
	req.StorageID = "storage-1"
	if _, err := admitRestoredVM(context.Background(), s, mustBuildRestoreSpec(t, captured, req, s.State.HostID), "restore-op", captured.ID); err != nil {
		t.Fatalf("local restore on a restricted host = %v", err)
	}
}

// Restores run side by side on one host. One admitted but not yet defined still holds its name
// and MAC addresses, so a second restore cannot take them and then fail to define forever. On the
// master, a restore a member has reported holds them too.
func TestRestoreAsNewAdmissionCountsUnsettledRestores(t *testing.T) {
	for _, runHost := range []string{"host-a", "member-b"} {
		t.Run(runHost, func(t *testing.T) {
			s := peerStore(t, "host-a", "cluster-1")
			placementMembership(t, s, 1)
			if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
				t.Fatal(err)
			}
			captured, req := restoreCapturedSpec(), restoreNICRequest()
			build := func(req protocol.RestoreAsNewRequest) protocol.VMCreateSpec {
				raw := mustBuildRestoreSpec(t, captured, req, s.State.HostID)
				raw.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "e1000e", MAC: "52:54:00:aa:bb:cc"}}
				return raw
			}
			first, err := admitRestoredVM(context.Background(), s, build(req), "restore-1", "gone")
			if err != nil {
				t.Fatal(err)
			}
			spec, _ := json.Marshal(first)
			run := protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1", HostID: runHost,
				RepositoryID: "repo-1", RecoveryPointID: "point-1", NewVMID: req.NewVMID, AdmittedSpec: spec, Stage: restoreWriting, Status: "pending", CreatedAt: time.Now().UTC()}
			if err := saveClusterBackupRun(s, run); err != nil {
				t.Fatal(err)
			}
			second := req
			second.NewVMID = "33333333-3333-4333-8333-333333333333"
			renamed, err := admitRestoredVM(t.Context(), s, build(second), "restore-2", "gone")
			if err != nil || renamed.Name != first.Name+"-restored" {
				t.Fatalf("second restore: %+v %v", renamed, err)
			}
			second.NewVMName = "restored-2"
			vm, err := admitRestoredVM(context.Background(), s, build(second), "restore-2", "gone")
			if err != nil || len(vm.NICs) != 1 || first.NICs[0].MAC != "52:54:00:aa:bb:cc" || vm.NICs[0].MAC == first.NICs[0].MAC {
				t.Fatalf("a second restore kept a MAC an unsettled one holds: %+v, %v", vm.NICs, err)
			}
			run.Status = "failed"
			if err := saveClusterBackupRun(s, run); err != nil {
				t.Fatal(err)
			}
			if _, err := admitRestoredVM(context.Background(), s, build(req), "restore-2", "gone"); err != nil {
				t.Fatalf("a failed restore still holds its name: %v", err)
			}
		})
	}
}

// A host's copy of the records learns of a VM it deleted only from its next inventory. Its own
// journal already shows the delete, so a restore right after it takes the name and keeps the
// MAC addresses the deleted VM held.
func TestRestoreAsNewRightAfterALocalDeleteTakesItsNameAndMACs(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	placementMembership(t, s, 1)
	captured, req := restoreCapturedSpec(), restoreNICRequest()
	deleted := *clusterVMTestSpec("33333333-3333-4333-8333-333333333333", s.State.HostID)
	deleted.Name = req.NewVMName
	deleted.NICs = []protocol.VMNIC{{ID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", NetworkID: "net-lan", Model: "virtio", MAC: captured.NICs[0].MAC}}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{deleted.ID: {ClusterID: "cluster-1", VMID: deleted.ID, HostID: s.State.HostID, Spec: deleted}}}); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(s.dir, vmhost.JournalDir)
	if err := os.MkdirAll(journal, 0700); err != nil {
		t.Fatal(err)
	}
	writeManagedJournal(t, journal, "create", protocol.Command{OperationID: "create", Kind: "vm-create", VM: &deleted})
	writeManagedJournal(t, journal, "delete", protocol.Command{OperationID: "delete", Kind: "vm-delete",
		Delete: &protocol.VMDeleteRequest{VMID: deleted.ID, ClusterID: "cluster-1", HostID: s.State.HostID}})
	raw := mustBuildRestoreSpec(t, captured, req, s.State.HostID)
	raw.ID = deleted.ID
	raw.NICs = []protocol.VMNIC{{NetworkID: "net-lan", Model: "e1000e", MAC: captured.NICs[0].MAC}}
	vm, err := admitRestoredVM(context.Background(), s, raw, "restore-op", captured.ID)
	if err != nil || vm.ID != restoreCopyID("restore-op") || vm.Name != req.NewVMName || len(vm.NICs) != 1 || vm.NICs[0].MAC != captured.NICs[0].MAC {
		t.Fatalf("a restore right after a local delete = %+v, %v", vm.NICs, err)
	}
}

// The master records a shared VM one change at a time, from the definition before it, so a
// second replace before it has recorded the first would leave a definition it refuses, and with
// it this host's whole inventory. A local VM, which the master records from this host's report,
// is replaced again at once.
func TestReplaceOfASharedVMWaitsForTheMasterToRecordTheLastChange(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	if result := h.run(t); result.Status != "succeeded" {
		t.Fatalf("first replace = %+v", result)
	}
	// The first replace left the VM at revision 1 here; the master's record is still at 0.
	shared := labSharedStorage(t)
	shared.ClusterID, shared.HostID = h.s.State.ClusterID, h.s.State.HostID
	writeAppliedClusterStorage(t, h.s, shared)
	recorded := *h.vm
	recorded.Disks = slices.Clone(h.vm.Disks)
	recorded.Disks[0].StorageID = shared.ID
	replaced := recorded
	replaced.Revision++
	writeSnapshotTestVMJournalWithDisk(t, h.s, &replaced, filepath.Join(t.TempDir(), "disk-0.qcow2"))
	record := func(spec protocol.VMCreateSpec) {
		t.Helper()
		if err := saveClusterVMs(h.s, clusterVMState{VMs: map[string]clusterVMRecord{spec.ID: {ClusterID: "cluster-1", VMID: spec.ID, HostID: h.s.State.HostID, Epoch: 1, State: "stopped", Spec: spec}}}); err != nil {
			t.Fatal(err)
		}
	}
	record(recorded)
	again := h.cmd
	again.OperationID = "replace-2"
	if err := ensureBackupRunReserved(h.s, again); !errors.Is(err, ErrBackupConflict) || !strings.Contains(err.Error(), "Wait for the cluster master to record the previous change") {
		t.Fatalf("second replace before the master recorded the first = %v", err)
	}
	if _, err := loadClusterBackupRun(h.s, again.OperationID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the refused replace reserved a run: %v", err)
	}
	record(replaced)
	if err := ensureBackupRunReserved(h.s, again); err != nil {
		t.Fatalf("second replace once the master recorded the first = %v", err)
	}

	// A local VM at a revision the master has not recorded yet is replaced again.
	local := *h.vm
	local.Revision = replaced.Revision + 1
	writeSnapshotTestVMJournalWithDisk(t, h.s, &local, filepath.Join(t.TempDir(), "disk-0.qcow2"))
	run, err := loadClusterBackupRun(h.s, again.OperationID)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status = "succeeded"; saveClusterBackupRun(h.s, run) != nil {
		t.Fatal("the second replace's run was not settled")
	}
	third := h.cmd
	third.OperationID = "replace-3"
	if err := ensureBackupRunReserved(h.s, third); err != nil {
		t.Fatalf("replace of a local VM the master has not recorded yet = %v", err)
	}
}

// A replace is admitted under the run store's lock, from the records it reads there: a move this
// host acknowledged before the replace reserves its run refuses it, so the move's export, which
// checks the runs under that lock, never runs beside it.
func TestReplaceReservationRefusesAVMBeingMoved(t *testing.T) {
	h := newReplaceTestHost(t, "shut off")
	if result := h.run(t); result.Status != "succeeded" {
		t.Fatalf("first replace = %+v", result)
	}
	if err := saveClusterVMs(h.s, clusterVMState{VMs: map[string]clusterVMRecord{h.vm.ID: {ClusterID: "cluster-1", VMID: h.vm.ID, HostID: h.s.State.HostID,
		Epoch: 1, State: "stopped", Spec: *h.vm, PendingMigration: &clusterVMPendingMigration{OperationID: "move-1", SourceHostID: h.s.State.HostID, TargetHostID: "host-b", Stage: "export"}}}}); err != nil {
		t.Fatal(err)
	}
	_, err := ReserveClusterBackupRun(h.s, protocol.BackupRun{OperationID: "replace-2", Kind: protocol.BackupKindRestoreReplace, ClusterID: "cluster-1",
		HostID: h.s.State.HostID, VMID: h.vm.ID, RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()})
	if !errors.Is(err, ErrBackupConflict) || !strings.Contains(err.Error(), "being moved") {
		t.Fatalf("replace of a VM being moved = %v", err)
	}
}

func TestRestoreAsNewTwoHostsKeepOneOriginalAndOneCopy(t *testing.T) {
	stubRestoreSettings(t)
	stubRestoreNativeNetwork(t)
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := backupSeedNFSRepo(t, master)
	setTestPromotionBackupMount(t, mount)
	const id = "12345678-1234-4234-8234-123456789012"
	nic := protocol.VMNIC{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", NetworkID: "net-lan", Model: "virtio", MAC: "52:54:00:aa:bb:cc", MTU: 1500, DisableRXChecksumOffload: true}
	seedPublishedPointNICs(t, mount, testBackupPointPath("another", "point-1"), "repo-1", "another", id, protocol.BackupCaptureStopped, []protocol.VMNIC{nic})
	refreshTestBackupListing(t, master)
	for _, s := range []*Store{master, member} {
		writeTestManagedStorage(t, s, "storage-1")
		writeAppliedClusterNetwork(t, s, protocol.NetworkRegistration{ID: nic.NetworkID, Name: "LAN", Kind: "bridge", Source: "br0", HostID: s.State.HostID, ClusterID: s.State.ClusterID})
	}
	pushReplicas(t, master)
	oldPlace, oldWrite, oldDefine := placeRestoredVM, restoreWrite, restoreDefine
	t.Cleanup(func() { placeRestoredVM, restoreWrite, restoreDefine = oldPlace, oldWrite, oldDefine })
	ready := make(chan struct{}, 2)
	first := make(chan struct{})
	placeRestoredVM = func(ctx context.Context, s *Store, vm protocol.VMCreateSpec, op string) error {
		if vm.ID == id && vm.Name == "app" {
			ready <- struct{}{}
			select {
			case <-first:
			case <-time.After(10 * time.Second):
				return errors.New("other host did not reach placement")
			}
		}
		return nil
	}
	restoreWrite = func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, _ vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		return vmhost.RestoreOutputs{Spec: spec}, nil
	}
	restoreDefine = func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error { return nil }
	done := make(chan protocol.Result, 2)
	for _, s := range []*Store{master, member} {
		req := restoreNICRequest()
		req.NewVMID, req.NewVMName, req.HostID = id, "", s.State.HostID
		cmd := protocol.Command{OperationID: "restore-" + s.State.HostID, Kind: protocol.BackupKindRestoreNew, Restore: &req}
		go func() {
			result, err := executeRestoreAsNew(t.Context(), s, cmd, time.Now().UTC())
			if err != nil {
				t.Error(err)
			}
			done <- result
		}()
	}
	for range 2 {
		select {
		case <-ready:
		case result := <-done:
			close(first)
			<-done
			t.Fatalf("restore before peer: %+v", result)
		}
	}
	close(first)
	a, b := <-done, <-done
	if a.Status != "succeeded" || b.Status != "succeeded" {
		t.Fatalf("restore outcomes: %+v %+v", a, b)
	}
	var specs []protocol.VMCreateSpec
	for _, s := range []*Store{master, member} {
		run, err := loadClusterBackupRun(s, "restore-"+s.State.HostID)
		var spec protocol.VMCreateSpec
		if err != nil || json.Unmarshal(run.AdmittedSpec, &spec) != nil || spec.ID != run.NewVMID || len(spec.NICs) != 1 {
			t.Fatalf("run: %+v %v", run, err)
		}
		if spec.ID == id && (spec.Name != "app" || spec.NICs[0] != nic) {
			t.Fatalf("original: %+v", spec)
		}
		specs = append(specs, spec)
	}
	if specs[0].ID == specs[1].ID || specs[0].ID != id && specs[1].ID != id || specs[0].Name == specs[1].Name || specs[0].NICs[0].MAC == specs[1].NICs[0].MAC {
		t.Fatalf("copies: %+v", specs)
	}
}

func TestRestoreMACAdvisoryIdentifiesOnlyTheAffectedAdapter(t *testing.T) {
	captured := restoreCapturedSpec()
	before := captured
	before.NICs = captured.NICs[1:]
	after := before
	after.NICs = slices.Clone(before.NICs)
	after.NICs[0].MAC = "52:54:00:aa:bb:09"
	notes := restorePlanAdvisories(before, after)
	if len(notes) != 1 || notes[0].Code != "mac_taken" || !strings.Contains(notes[0].Subject, captured.NICs[1].MAC) {
		t.Fatalf("MAC advisory: %+v", notes)
	}
}

func TestRestoreNameKeepsSuffixWithinFolderLimit(t *testing.T) {
	for _, n := range []int{1, 2, 101} {
		name := restoreName(strings.Repeat("名", 60), n)
		if !protocol.ValidResourceName(name) || len(name) > 54 || !strings.Contains(name, "-restored") {
			t.Fatalf("suffix %d: %q", n, name)
		}
	}
}

func TestRestoreReservationUsesRecordedIDUnlessCloneHoldsIt(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1", cloneNewVM)
	refreshTestBackupListing(t, s)
	req := restoreNICRequest()
	req.HostID = s.State.HostID
	req.NewVMID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	reserve := func(op string) protocol.BackupRun {
		cmd := protocol.Command{OperationID: op, Kind: protocol.BackupKindRestoreNew, Restore: &req}
		if err := ensureBackupRunReserved(s, cmd); err != nil {
			t.Fatal(err)
		}
		run, err := loadClusterBackupRun(s, op)
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	first := reserve("original")
	if first.NewVMID != cloneNewVM || first.PointPath == "" {
		t.Fatalf("recorded identity: %+v", first)
	}
	if result := settleRestoreRun(s, first, "failed", "cancelled"); result.Status != "failed" {
		t.Fatal(result)
	}
	req.ControllerIDChecked = true
	if explicit := reserve("explicit"); explicit.NewVMID != req.NewVMID {
		t.Fatalf("ignored the supplied ID: %+v", explicit)
	}
	if collision := reserve("explicit-held"); collision.NewVMID != restoreCopyID("explicit-held") {
		t.Fatalf("reserved an occupied supplied ID: %+v", collision)
	}
	req.ControllerIDChecked = false
	vm := claimTestVM(cloneNewVM, "copy", "52:54:00:aa:bb:09")
	vm.HostID = s.State.HostID
	for name, v := range map[string]any{"claim.json": cloneClaim{Spec: vm}, "sender.json": vm.HostID} {
		if err := writeCloneJSON(s, cloneStagingDir(s, "clone-held"), name, v); err != nil {
			t.Fatal(err)
		}
	}
	if second := reserve("copy"); second.NewVMID != restoreCopyID("copy") {
		t.Fatalf("reserved a clone's ID: %+v", second)
	}
}

func stubRestoreSettings(t *testing.T) {
	t.Helper()
	previous := restoreSettings
	t.Cleanup(func() { restoreSettings = previous })
	restoreSettings = func(*vmhost.ManagedEngine, context.Context, *protocol.VMCreateSpec) ([]protocol.BackupAdvisory, error) {
		return nil, nil
	}
}

func TestRestoreOtherClusterIDRequiresMatchingCandidate(t *testing.T) {
	for _, source := range []string{cloneNewVM, cloneSourceVM, "vm-fixture-1"} {
		h := newAsNewTestHost(t)
		req := h.cmd.Restore
		repo, err := GetClusterBackupRepository(h.s, req.RepositoryID)
		if err != nil {
			t.Fatal(err)
		}
		nic := protocol.VMNIC{ID: "11111111-aaaa-4111-8111-111111111111", Model: "virtio", NetworkID: "lan", MAC: "52:54:00:01:02:03"}
		writeAppliedClusterNetwork(t, h.s, protocol.NetworkRegistration{ID: "lan", Name: "LAN", ClusterID: h.s.State.ClusterID, HostID: h.s.State.HostID, Kind: "bridge", Source: "br0"})
		req.RecoveryPointID = "foreign"
		seedPublishedPointNICs(t, repo.MountPath, testBackupPointPath("other", "foreign"), repo.ID, "other", source, protocol.BackupCaptureStopped, []protocol.VMNIC{nic})
		refreshTestBackupListing(t, h.s)
		req.NewVMID, req.HeldVMID = cloneNewVM, cloneNewVM
		want := restoreCopyID(h.cmd.OperationID)
		if source == cloneSourceVM {
			want = source
		}
		q := protocol.RestorePreviewQuery{HeldVMID: req.HeldVMID, Request: protocol.RestorePreviewRequest{RequestID: h.cmd.OperationID, HostID: req.HostID, RepositoryID: req.RepositoryID, RecoveryPointID: req.RecoveryPointID, StorageID: req.StorageID, NewVMID: req.NewVMID, NewVMName: req.NewVMName}}
		p, err := PreviewRestore(t.Context(), h.s, q)
		if err != nil || p.VMID != want {
			t.Errorf("source %s preview %+v want %s: %v", source, p, want, err)
		}
		result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
		if err != nil || result.Status != "succeeded" {
			t.Fatal(result, err)
		}
		run, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
		var spec protocol.VMCreateSpec
		if err != nil || !run.ForeignSource || run.NewVMID != want || json.Unmarshal(run.AdmittedSpec, &spec) != nil || len(spec.NICs) != 1 || spec.NICs[0] != nic {
			t.Errorf("source %s restored %s want %s, NICs %+v: %v", source, run.NewVMID, want, spec.NICs, err)
		}
	}
}
