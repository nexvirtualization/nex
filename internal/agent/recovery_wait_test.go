// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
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

// If storage becomes unreadable, cancellation fails the import to unblock recovery.
// Preserve the recorded owner so a retry cannot assign the VM to a second host.
func TestRecoveryCancelEndsAFencedImportThatWaits(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"))
	request := recoveryRequest(recoveryPlan(false, manifestVMA), "delta")
	if result := l.recover("job-1", request); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	if !setClusterRecoveryStage(l.s, "job-1", manifestVMA, protocol.RecoveryStagePending, protocol.RecoveryStageOwnershipRecorded, "", 0) {
		t.Fatal("ownership was not recorded")
	}
	// The master stops in the middle of the import and then cannot read the record.
	l.host.interrupt = func(*Store, protocol.VMCreateSpec) error { return errors.New("the master stopped") }
	job := *l.job()
	_ = clusterRecoveryImport(context.Background(), l.s, job, job.VMs[0])
	fence := l.records()[manifestVMA]
	if !clusterStorageImportFenced(fence, "") || fence.HostID != "master-1" {
		t.Fatalf("the interrupted import left %+v", fence)
	}
	// Until a pass finds that it waits, the import may be under way, so it cannot be cancelled.
	if view := ClusterRecoveryForCluster(l.s); view == nil || view.Cancellable {
		t.Fatalf("job in the middle of its import = %+v", view)
	}
	if result := l.cancel("job-1"); result.Status != "failed" || !strings.Contains(result.Error, "can no longer be cancelled") {
		t.Fatalf("cancel in the middle of an import = %+v", result)
	}
	clusterStorageManifestRuntimes.Delete(l.s.dir)
	read := readClusterStorageManifest
	setAgentSeam(t, &readClusterStorageManifest, func(context.Context, string) (*vmhost.SharedLVMManifest, error) {
		return nil, errors.New("the LUN did not answer")
	})
	l.advance()
	if view := ClusterRecoveryForCluster(l.s); view.State != protocol.RecoveryJobRunning || !strings.Contains(view.VMs[0].Error, "the LUN did not answer") || !view.Cancellable {
		t.Fatalf("waiting job = %+v", view)
	}
	if result := l.cancel("job-1"); result.Status != "succeeded" {
		t.Fatalf("cancel of a waiting import = %+v", result)
	}
	l.advance()
	ended := l.job()
	if ended.State != protocol.RecoveryJobFinished || ended.VMs[0].Stage != protocol.RecoveryStageFailed ||
		!strings.Contains(ended.VMs[0].Error, "the LUN did not answer") || !strings.HasSuffix(ended.VMs[0].Error, ". Fix that, then recover the VM again. It continues on host "+memberHostName(l.s, "master-1")+".") {
		t.Fatalf("cancelled job = %+v", ended)
	}
	if kept := l.records()[manifestVMA]; !clusterStorageImportFenced(kept, "") || kept.HostID != "master-1" || kept.PendingMigration.OperationID != fence.PendingMigration.OperationID {
		t.Fatalf("the cancelled import's owner = %+v", kept)
	}

	readClusterStorageManifest = read
	if result := l.recover("job-2", request); result.Status != "succeeded" {
		t.Fatalf("the next recovery = %+v", result)
	}
	l.advance()
	record := l.records()[manifestVMA]
	if job := l.job(); job.State != protocol.RecoveryJobFinished || job.VMs[0].Stage != protocol.RecoveryStageLeftStopped || record.HostID != "master-1" || record.PendingMigration != nil || l.host.adoptions != 1 {
		t.Fatalf("resumed job = %+v, record %+v, defined %d times", job, record, l.host.adoptions)
	}
}

// Cancelling while the target is silent unblocks recovery, HA restarts and master changes.
// The master remains responsible for completing the move exactly once.
func TestRecoveryCancelEndsARelocationThatWaits(t *testing.T) {
	l := newMigrateLabOf(t, 2, "member-1", "stopped")
	l.reportLayout("member-1")
	l.powerOff("member-1")
	job := protocol.RecoveryJob{ID: "job-1", ClusterID: "cluster-1", State: protocol.RecoveryJobRunning, Plan: protocol.RecoveryPlan{Start: true},
		VMs: []protocol.RecoveryJobVM{{VMID: labVMA, Name: "Shared guest", HostID: "member-2", OwnerHostID: "member-1", Stage: protocol.RecoveryStageOwnershipRecorded}}}
	if err := saveClusterRecovery(l.master, &job); err != nil {
		t.Fatal(err)
	}
	cancel := func() protocol.Result {
		return ExecuteClusterRecovery(t.Context(), l.master, protocol.Command{OperationID: "cancel-1", Kind: "cluster-recover", Cluster: &protocol.ClusterCommand{
			RequestID: "cancel-1", Action: protocol.ClusterCommandRecoverCancel, Membership: protocol.ClusterMembership{MasterHostID: "master-1"}, RecoveryID: "job-1"}})
	}
	l.drop("member-2", clusterVMMigratePath)
	_ = clusterRecoveryTake(t.Context(), l.master, job, job.VMs[0])
	moving := l.record()
	if moving.HostID != "member-1" || moving.PendingMigration == nil || moving.PendingMigration.OperationID != clusterRecoveryMoveOperation("job-1", labVMA) {
		t.Fatalf("interrupted relocation = %+v", moving)
	}
	// Until a pass finds that it waits, the move may be under way.
	if view := ClusterRecoveryForCluster(l.master); view.Cancellable {
		t.Fatalf("job in the middle of its move = %+v", view)
	}
	for range 3 {
		advanceClusterRecovery(t.Context(), l.master)
	}
	view := ClusterRecoveryForCluster(l.master)
	if view.State != protocol.RecoveryJobRunning || clusterHARecoveryFree(l.master) || clusterRecoveryTransferRefusal(l.master, "promote") == nil {
		t.Fatalf("a waiting relocation does not hold the job: %+v", view)
	}
	if !view.Cancellable || view.VMs[0].Error == "" {
		t.Fatalf("waiting job = %+v", view)
	}
	if result := cancel(); result.Status != "succeeded" {
		t.Fatalf("cancel of a waiting relocation = %+v", result)
	}
	advanceClusterRecovery(t.Context(), l.master)
	ended, err := LoadClusterRecovery(l.master)
	if err != nil || ended.State != protocol.RecoveryJobFinished || ended.VMs[0].Stage != protocol.RecoveryStageFailed || !strings.HasPrefix(ended.VMs[0].Error, "Cancelled while waiting: ") ||
		!strings.HasSuffix(ended.VMs[0].Error, ". The move to host "+memberHostName(l.master, "member-2")+" goes on by itself. Start the VM once it is there.") {
		t.Fatalf("cancelled job = %+v, %v", ended, err)
	}
	if !clusterHARecoveryFree(l.master) || clusterRecoveryTransferRefusal(l.master, "promote") != nil {
		t.Fatal("the cancelled job still blocks HA or a change of master")
	}
	if kept := l.record(); kept.HostID != "member-1" || kept.PendingMigration == nil || kept.PendingMigration.OperationID != moving.PendingMigration.OperationID || kept.PendingMigration.TargetHostID != "member-2" {
		t.Fatalf("the cancelled relocation's owner = %+v", kept)
	}

	l.drop("member-2", "")
	l.reconcile()
	if got := l.record(); got.HostID != "member-2" || got.State != "stopped" || got.LastMigration == nil || got.LastMigration.Status != "succeeded" || l.libvirt.called("member-1:import") != 0 {
		t.Fatalf("the move after the cancel = %+v", got)
	}
}

// Import stays pending until the recovery record is durable.
func TestRecoveryImportWaitsForItsRecordToBeSaved(t *testing.T) {
	l := newRecoveryWorkflowLab(t)
	l.stage(recoveryManifestVM(manifestVMA, "delta"))
	if result := l.recover("job-1", recoveryRequest(recoveryPlan(false, manifestVMA), "delta")); result.Status != "succeeded" {
		t.Fatalf("recovery = %+v", result)
	}
	write, refuse := writeClusterStorageManifest, true
	setAgentSeam(t, &writeClusterStorageManifest, func(ctx context.Context, vg string, m vmhost.SharedLVMManifest) error {
		if refuse && len(m.VMs) == 1 && !m.VMs[0].Pending {
			return errors.New("the LUN is full")
		}
		return write(ctx, vg, m)
	})
	l.advance()
	if job := l.job(); job.VMs[0].Stage != protocol.RecoveryStageOwnershipRecorded || !strings.Contains(job.VMs[0].Error, "the VM's recovery record is not saved yet: the LUN is full") {
		t.Fatalf("job while the record cannot be saved = %+v", job)
	}
	refuse = false
	l.advance()
	if job := l.job(); job.VMs[0].Stage != protocol.RecoveryStageLeftStopped || l.host.imports != 1 {
		t.Fatalf("job once it is saved = %+v, %d imports", job, l.host.imports)
	}
}

// A replace keeps the VM's originals, and while a VM keeps originals its host refuses to have it moved.
// Neither may hold up the replace, nor the edits after it: the recovery record names the VM's own files,
// and no longer those the replace set aside.
func TestReplaceWithOriginalsAndItsNextEditSettle(t *testing.T) {
	publish := publishReplacedVM
	h := newReplaceTestHost(t, "shut off")
	publishReplacedVM = publish
	t.Cleanup(vmhost.ManagedStorageReadyForTests())
	autostartVirsh(t, h.vm.ID)
	records := stubFileRecords(t)
	setAgentSeam(t, &clusterFileRecordLocation, func(repo protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
		return vmhost.FileRecoveryLocation{ID: repo.ID, Root: repo.Path, Kind: repo.StorageKind()}, nil
	})
	t.Cleanup(func() { clusterStorageManifestRuntimes.Delete(h.s.dir) })
	repo := fileRecordStorage()
	repo.ID, repo.HostID, repo.Capabilities.EligibleHostIDs = "storage-1", "host-a", []string{"host-a"}
	writeAppliedClusterStorage(t, h.s, repo)
	disk := func(folder string) string {
		return filepath.Join(repo.Path, protocol.NexShareVMsDir, folder, "disk-0.qcow2")
	}
	journal := func(op string, spec protocol.VMCreateSpec, retained ...string) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"command": protocol.Command{OperationID: op, Kind: "vm-update", VM: &spec},
			"result": protocol.Result{OperationID: op, Status: "succeeded", ObservedAt: time.Now().UTC()}, "stage": "defined",
			"disks": []string{disk(spec.Folder)}, "targets": []string{"vda"}, "media_target": "sda", "drivers_target": "sdb", "retained": retained})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(h.s.dir, vmhost.JournalDir, op+".json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	original := filepath.Join(filepath.Dir(disk(h.vm.Folder)), "retained", h.cmd.OperationID, "disk-0.qcow2")
	var replaced protocol.VMCreateSpec
	restoreDefine = func(_ *vmhost.ManagedEngine, _ context.Context, op string, out vmhost.RestoreOutputs, _ bool) error {
		replaced = out.Spec
		journal(op, out.Spec, original)
		return nil
	}
	if result := h.run(t); result.Status != "succeeded" {
		t.Fatalf("replace that keeps originals = %+v", result)
	}

	next := replaced
	next.Revision++
	next.Memory.SizeMiB *= 2
	if err := clusterVMLocalUpdate(h.s, next.ID, "update-reserve", "edit-1", &replaced, &next, nil); err != nil {
		t.Fatal(err)
	}
	journal("edit-1", next)
	if err := clusterVMLocalUpdate(h.s, next.ID, "update-commit", "edit-1", nil, nil,
		&vmhost.VMUpdateEvidence{OperationID: "edit-1", Status: "succeeded", Previous: replaced, Current: next}); err != nil {
		t.Fatal(err)
	}
	h.s.State.Journal["edit-1"] = JournalEntry{Command: &protocol.Command{OperationID: "edit-1", Kind: "vm-update", VM: &next}, Status: "needs_attention"}
	got := confirmClusterVMUpdateOutcomes(t.Context(), h.s, []protocol.ManagedOutcome{{OperationID: "edit-1", Kind: "vm-update", ID: next.ID, Status: "succeeded"}}, []protocol.StorageRegistration{repo})
	if len(got) != 1 || got[0].Status != "succeeded" || got[0].Error != "" {
		t.Fatalf("edit of a VM that keeps originals = %+v", got)
	}
	entry := records.get(t, repo.Path).VMs
	if len(entry) != 1 || !reflect.DeepEqual(entry[0].Spec, next) || !slices.Equal(entry[0].Layout.Disks, []string{"storage-1/nex/vms/" + next.Folder + "/disk-0.qcow2"}) || len(entry[0].Layout.Retained) != 0 {
		t.Fatalf("recorded VM = %+v", entry)
	}

	// The originals still keep the VM where it is, and their files too.
	record := clusterVMRecords(t, h.s)[next.ID]
	membership, err := Membership(h.s)
	if err != nil {
		t.Fatal(err)
	}
	if record.LayoutBlocked != clusterVMLayoutBlockedRetained {
		t.Fatalf("record of a VM that keeps originals = %+v", record)
	}
	state := clusterVMState{VMs: map[string]clusterVMRecord{next.ID: record}}
	other := repo
	other.ID = "storage-2"
	if err := clusterVMOnStorage(membership, state, next.ID, other); !errors.Is(err, errVMFilesUnknown) {
		t.Fatalf("files of a VM whose originals could be anywhere: %v", err)
	}
}

// A recovered VM can bring originals with it, and its new host then refuses to have it moved. That
// refusal took the layout off the VM's record, so a recovery still waiting for the VM's new recovery
// record never ended.
func TestImportedVMThatKeepsOriginalsIsRecorded(t *testing.T) {
	l := newFileRecordLab(t, false)
	spec := fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan")
	record := settledFileRecord(spec)
	record.Layout.Retained = []vmhost.MigrationRetained{{Path: filepath.Join(filepath.Dir(record.Layout.Disks[0]), "disk-0.old.qcow2"), StorageID: fileRepoID}}
	l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: record}})
	membership, err := Membership(l.s)
	if err != nil {
		t.Fatal(err)
	}
	if err := recordClusterVMInventory(l.s, membership, clusterVMInventory{HostID: "master-1", Generation: membership.Generation, VMs: []protocol.VMCreateSpec{spec}, Storage: map[string]protocol.StorageIdentity{l.repo.ID: l.repo.Identity},
		Observed: map[string]string{manifestVMA: "shut off"}, Layouts: map[string]vmhost.MigrationLayout{manifestVMA: *record.Layout}, LayoutHistories: map[string]string{manifestVMA: ""},
		LayoutBlocked: map[string]string{manifestVMA: clusterVMLayoutBlockedRetained}}); err != nil {
		t.Fatal(err)
	}
	if _, imported, err := clusterRecoveryImported(l.s, manifestVMA); err != nil || !imported {
		t.Fatalf("finished import = %v, %v", imported, err)
	}
	if err := confirmClusterStorageManifest(t.Context(), l.s, manifestVMA, false); err != nil {
		t.Fatalf("the VM's recovery record: %v", err)
	}
	if vms := l.stored().VMs; len(vms) != 1 || len(vms[0].Layout.Retained) != 1 {
		t.Fatalf("recorded VMs = %+v", vms)
	}
}

// If the storage record is missing or corrupt, only the master knows which VMs
// are waiting. The regular pass rewrites the record so they survive a restart.
func TestLostRecoveryRecordIsWrittenAgain(t *testing.T) {
	for name, lose := range map[string]func(*fileRecords){
		"removed": func(v *fileRecords) { delete(v.byRoot, fileRepoRoot) },
		"damaged": func(v *fileRecords) { v.unusable = vmhost.ErrFileRecoveryInvalid },
	} {
		t.Run(name, func(t *testing.T) {
			l := newFileRecordLab(t, false)
			l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: settledFileRecord(fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))}})
			l.records.put(t, fileRepoRoot, vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(l.repo),
				Networks: []vmhost.SharedLVMManifestNetwork{{ID: "net-old-lan", Name: "LAN", Kind: "bridge", Source: "br0"}}, VMs: []vmhost.SharedLVMManifestVM{formerFileVM(manifestVMB, "net-old-lan")}})
			writeClusterStorageManifests(t.Context(), l.s)
			before := l.stored()
			if len(before.VMs) != 2 {
				t.Fatalf("record = %+v", before)
			}
			writes := l.records.count()
			writeClusterStorageManifests(t.Context(), l.s)
			if l.records.count() != writes {
				t.Fatal("an intact record was written again")
			}
			l.records.mu.Lock()
			lose(l.records)
			l.records.mu.Unlock()
			writeClusterStorageManifests(t.Context(), l.s)
			if l.records.count() != writes+1 {
				t.Fatalf("the lost record was written %d times", l.records.count()-writes)
			}
			clusterStorageManifestRuntimes.Delete(l.s.dir)
			writeClusterStorageManifests(t.Context(), l.s)
			after := l.stored()
			i := slices.IndexFunc(after.VMs, func(vm vmhost.SharedLVMManifestVM) bool { return vm.Spec.ID == manifestVMB })
			if len(after.VMs) != 2 || i < 0 || !after.VMs[i].Pending {
				t.Fatalf("record after the loss = %+v", after)
			}
		})
	}
	// A readable record: this cluster's own from before is written again, another cluster's never is.
	for cluster, writesAgain := range map[string]int{"cluster-1": 1, "cluster-2": 0} {
		l := newFileRecordLab(t, false)
		l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: settledFileRecord(fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))}})
		writeClusterStorageManifests(t.Context(), l.s)
		older := l.stored()
		older.ClusterID, older.WrittenAt, older.VMs = cluster, older.WrittenAt.Add(-time.Hour), []vmhost.SharedLVMManifestVM{}
		l.records.put(t, fileRepoRoot, older)
		writes := l.records.count()
		writeClusterStorageManifests(t.Context(), l.s)
		if now := l.stored(); l.records.count()-writes != writesAgain || now.ClusterID != cluster || len(now.VMs) != writesAgain {
			t.Fatalf("an older record of %s was written %d times and is now %+v", cluster, l.records.count()-writes, now)
		}
	}
	for _, unusable := range []error{vmhost.ErrFileRecoveryForeign, vmhost.ErrFileRecoveryUnproven, vmhost.ErrFileRecoveryIncompatible, vmhost.ErrFileRecoveryStalled} {
		l := newFileRecordLab(t, false)
		l.save(clusterVMState{VMs: map[string]clusterVMRecord{manifestVMA: settledFileRecord(fileSpec(manifestVMA, "cluster-1", "master-1", "net-lan"))}})
		writeClusterStorageManifests(t.Context(), l.s)
		writes := l.records.count()
		l.records.unusable = unusable
		writeClusterStorageManifests(t.Context(), l.s)
		if l.records.count() != writes {
			t.Fatalf("Core wrote over a record it must not touch: %v", unusable)
		}
	}
}

// The reason a finished VM change waits is the record's own, not a general remark.
func TestVMChangeSaysWhyItsRecoveryRecordIsNotSaved(t *testing.T) {
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	previous := clusterVMTestSpec(labVMA, "host-a")
	if err := clusterVMLocal(s, labVMA, "define", nil, true, previous, nil); err != nil {
		t.Fatal(err)
	}
	next := *previous
	next.Revision, next.Autostart = 1, true
	if err := clusterVMLocalUpdate(s, labVMA, "update-reserve", "update-1", previous, &next, nil); err != nil {
		t.Fatal(err)
	}
	evidence := vmhost.VMUpdateEvidence{OperationID: "update-1", Status: "succeeded", Previous: *previous, Current: next}
	if err := clusterVMLocalUpdate(s, labVMA, "update-commit", "update-1", nil, nil, &evidence); err != nil {
		t.Fatal(err)
	}
	repo := labSharedStorage(t)
	repo.HostID = "host-a"
	writeAppliedClusterStorage(t, s, repo)
	setAgentSeam(t, &clusterFileRecordLocation, func(repo protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
		return vmhost.FileRecoveryLocation{ID: repo.ID, Root: repo.Path, Kind: repo.StorageKind()}, nil
	})
	want := confirmClusterVMCreation(t.Context(), s, next)
	if want == nil {
		t.Fatal("the recovery record was saved")
	}
	command := protocol.Command{OperationID: "update-1", Kind: "vm-update", VM: &next}
	s.State.Journal["update-1"] = JournalEntry{Command: &command, Status: "needs_attention"}
	got := confirmClusterVMUpdateOutcomes(t.Context(), s, []protocol.ManagedOutcome{{OperationID: "update-1", Kind: "vm-update", ID: labVMA, Status: "succeeded"}}, []protocol.StorageRegistration{repo})
	if len(got) != 1 || got[0].Status != "needs_attention" || got[0].Error != "The VM change finished, but its recovery record is not saved yet: "+want.Error() {
		t.Fatalf("outcome = %+v, want the record's reason %q", got, want)
	}
}

// A member must receive the master's reason when a rename is saved but replication is busy.
func TestSnapshotRenameSaysWhyItIsNotFinished(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	keepNoFileRecoveryRecords(t)
	for _, host := range []*Store{master, member} {
		repo := labSharedStorage(t)
		repo.HostID = host.State.HostID
		writeAppliedClusterStorage(t, host, repo)
	}
	record := labOwnedVM(labVMA, "member-1")
	reservation, err := clusterVMRecoveryReservationFor(record, "snapshot-001", "snapshot-create", strings.Repeat("a", 64), 1)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := snapshotDescriptorForTest(reservation, "before", "")
	record.Snapshots = []protocol.ClusterVMSnapshot{snapshot}
	writeClusterVMRecord(t, master, record)
	writeAppliedClusterVMSpec(t, member, record.Spec)
	clusterReplicaMu.Lock()
	clusterReplicaPushing[master.dir] = true
	clusterReplicaMu.Unlock()
	t.Cleanup(func() {
		clusterReplicaMu.Lock()
		delete(clusterReplicaPushing, master.dir)
		clusterReplicaMu.Unlock()
	})
	_, err = UpdateClusterVMSnapshotMetadata(t.Context(), member, labVMA, snapshot.ID, "after", "")
	if err == nil || !strings.HasPrefix(err.Error(), "The snapshot change is saved, but not finished: ") || !strings.Contains(err.Error(), errClusterAuthorityReplicaBusy.Error()) {
		t.Fatalf("rename = %v", err)
	}
}
