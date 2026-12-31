// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	discardVM   = "11111111-1111-4111-8111-111111111111"
	discardKept = "22222222-2222-4222-8222-222222222222"
)

// waitingFormerVM is a VM of a lost cluster with its disk on repo, as that cluster recorded it.
func waitingFormerVM(repo protocol.StorageRegistration, id string) vmhost.SharedLVMManifestVM {
	spec := filesVMSpec(id, repo.ID)
	spec.ClusterID, spec.HostID = "old-cluster", "old-host"
	return vmhost.SharedLVMManifestVM{Spec: spec, Layout: fileLayoutUnder(repo.ID, spec), Repositories: []vmhost.SharedLVMManifestRepository{clusterStorageManifestRepository(repo)}}
}

func formerRecord(repo protocol.StorageRegistration, ids ...string) vmhost.SharedLVMManifest {
	record := vmhost.SharedLVMManifest{Format: vmhost.SharedLVMManifestFormatFiles, ClusterID: "old-cluster", Repository: clusterStorageManifestRepository(repo), WrittenAt: time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC)}
	for _, id := range ids {
		record.VMs = append(record.VMs, waitingFormerVM(repo, id))
	}
	return record
}

// discardLab is a master whose share holds the folders and the adopted record of two waiting VMs.
type discardLab struct {
	*vmFilesLab
	share *fileRecords
}

func newDiscardLab(t *testing.T) *discardLab {
	t.Helper()
	l := &discardLab{vmFilesLab: newVMFilesLab(t, protocol.StorageKindNFS, map[string]clusterVMRecord{}), share: stubFileRecords(t)}
	t.Cleanup(func() { clusterStorageManifestRuntimes.Delete(l.s.dir) })
	setAgentSeam(t, &clusterFileRecordLocation, func(repo protocol.StorageRegistration) (vmhost.FileRecoveryLocation, error) {
		return vmhost.FileRecoveryLocation{ID: repo.ID, Root: repo.Path, Kind: repo.StorageKind()}, nil
	})
	setAgentSeam(t, &clusterRecoveryImageLocked, func(context.Context, string) (bool, error) { return false, nil })
	l.adopt()
	return l
}

// adopt puts the lost cluster's record and folders back and has this cluster take the record over.
func (l *discardLab) adopt() {
	l.t.Helper()
	for _, id := range []string{discardVM, discardKept} {
		l.file("nex/vms/web-" + id + "/disk-0.qcow2")
	}
	l.share.put(l.t, l.root, formerRecord(l.repo, discardVM, discardKept))
	l.restartedPass()
	if record := l.share.get(l.t, l.root); record.ClusterID != "cluster-1" || len(record.VMs) != 2 || !record.VMs[0].Pending {
		l.t.Fatalf("adopted record = %+v", record)
	}
}

// restartedPass brings the record up to date as a master that has just started does.
func (l *discardLab) restartedPass() {
	l.t.Helper()
	clusterStorageManifestRuntimes.Delete(l.s.dir)
	runtime := clusterStorageManifestRuntimeFor(l.s)
	runtime.work.Lock()
	defer runtime.work.Unlock()
	if _, err := recordClusterStorageManifest(l.t.Context(), l.s, runtime, l.repo, nil); err != nil {
		l.t.Fatal(err)
	}
}

func (l *discardLab) waits(id string) bool {
	l.t.Helper()
	return slices.Contains(manifestVMIDs(l.share.get(l.t, l.root)), id)
}

func (l *discardLab) discard(ctx context.Context, path string) protocol.ClusterResult {
	l.t.Helper()
	return ExecuteStorageFilesRequest(ctx, l.s, protocol.ClusterRequest{RequestID: "discard", ClusterID: "cluster-1", HostID: l.s.State.HostID, Action: "storage-files",
		StorageFiles: &protocol.StorageFilesRequest{StorageID: l.repo.ID, Action: "delete", Path: path, Confirm: path, Identity: l.identity(path, statOpenFile), DiscardWaitingVM: true}})
}

func listedWaiting(t *testing.T, s *Store, storageID, action, path string) map[string]*protocol.StorageFilesWaitingVM {
	t.Helper()
	res := ExecuteStorageFilesRequest(t.Context(), s, protocol.ClusterRequest{RequestID: "list", ClusterID: "cluster-1", HostID: s.State.HostID, Action: "storage-files",
		StorageFiles: &protocol.StorageFilesRequest{StorageID: storageID, Action: action, Path: path}})
	if res.Status != "succeeded" {
		t.Fatalf("%s %s = %+v", action, path, res)
	}
	waiting := map[string]*protocol.StorageFilesWaitingVM{}
	for _, entry := range res.StorageFiles.Entries {
		if entry.WaitingVM != nil {
			waiting[entry.Name] = entry.WaitingVM
		}
	}
	return waiting
}

// A deleted VM ID can prevent recovery. On confirmed discard, remove only that VM
// from the recovery record before deleting its files.
func TestStorageFilesDiscardsAWaitingVM(t *testing.T) {
	l := newDiscardLab(t)
	folder := "nex/vms/web-" + discardVM
	disk := filepath.Join(l.root, folder, "disk-0.qcow2")
	if waiting := listedWaiting(t, l.s, l.repo.ID, "list", "nex/vms"); len(waiting) != 2 || *waiting["web-"+discardVM] != (protocol.StorageFilesWaitingVM{VMID: discardVM, Name: "web"}) {
		t.Fatalf("waiting folders = %+v", waiting)
	}
	if waiting := listedWaiting(t, l.s, l.repo.ID, "inspect", folder); waiting["web-"+discardVM] == nil {
		t.Fatal("the inspected folder names no waiting VM")
	}
	l.delete(folder, "This VM is waiting to be recovered. Recover it, or confirm deleting it for good.")
	l.delete(folder+"/disk-0.qcow2", "This file belongs to a VM that is waiting to be recovered. Recover the VM, or delete its whole folder.")

	// Another folder under the VM's ID is not where its files are, so confirming it must not lose the VM.
	other := "nex/vms/copy-" + discardVM
	l.file(other + "/disk-0.qcow2")
	if res := l.discard(t.Context(), other); res.Status != "failed" || res.Error != "A VM with this ID is waiting to be recovered from the folder web-"+discardVM+". Recover it, or delete that folder first." || !l.waits(discardVM) {
		t.Fatalf("discard of another folder = %+v", res)
	}
	if listedWaiting(t, l.s, l.repo.ID, "list", "nex/vms")["copy-"+discardVM] != nil {
		t.Fatal("another folder is listed as the waiting VM's")
	}

	write := writeClusterFileRecord
	setAgentSeam(t, &writeClusterFileRecord, func(ctx context.Context, loc vmhost.FileRecoveryLocation, m vmhost.SharedLVMManifest) error {
		if _, err := os.Stat(disk); err != nil {
			t.Errorf("the files went before the VM left the record: %v", err)
		}
		return write(ctx, loc, m)
	})
	if res := l.discard(t.Context(), folder); res.Status != "succeeded" || res.StorageFiles.Status != "succeeded" {
		t.Fatalf("discard = %+v", res)
	}
	if _, err := os.Stat(filepath.Join(l.root, folder)); !os.IsNotExist(err) || l.waits(discardVM) || !l.waits(discardKept) {
		t.Fatalf("after the discard: folder %v, record %v", err, manifestVMIDs(l.share.get(t, l.root)))
	}
	l.delete(other, "")
	// A restarted master does not bring it back.
	l.restartedPass()
	if l.waits(discardVM) || !l.waits(discardKept) {
		t.Fatal("the next pass changed who waits")
	}
}

// Core stopping between the two steps leaves an ordinary folder, which Files deletes as any other.
func TestStorageFilesDiscardCutShortLeavesAnOrdinaryFolder(t *testing.T) {
	l := newDiscardLab(t)
	folder := "nex/vms/web-" + discardVM
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	write := writeClusterFileRecord
	setAgentSeam(t, &writeClusterFileRecord, func(ctx context.Context, loc vmhost.FileRecoveryLocation, m vmhost.SharedLVMManifest) error {
		defer stop()
		return write(ctx, loc, m)
	})
	if res := l.discard(ctx, folder); res.Status != "failed" {
		t.Fatalf("the interrupted discard = %+v", res)
	}
	if _, err := os.Stat(filepath.Join(l.root, folder, "disk-0.qcow2")); err != nil || l.waits(discardVM) {
		t.Fatalf("after the interruption: disk %v, still waiting %v", err, l.waits(discardVM))
	}
	if waiting := listedWaiting(t, l.s, l.repo.ID, "list", "nex/vms"); waiting["web-"+discardVM] != nil {
		t.Fatal("the leftover folder is still listed as a waiting VM's")
	}
	l.delete(folder, "")
}

// Confirming is not enough while anything says the files are, or may be, needed.
func TestStorageFilesDiscardRefusals(t *testing.T) {
	const unlisted = "cannot read this storage's recovery record"
	record := func(l *discardLab, storage string, change func(*clusterVMRecord)) {
		spec := filesVMSpec(discardVM, storage)
		spec.HostID = "member-1"
		layout := fileLayoutUnder("/srv/"+storage, spec)
		vm := clusterVMRecord{ClusterID: "cluster-1", VMID: discardVM, HostID: "member-1", State: "stopped", Epoch: 1, Spec: spec, Layout: &layout}
		if change != nil {
			change(&vm)
		}
		l.records(map[string]clusterVMRecord{discardVM: vm})
	}
	unusable := func(err error) func(*discardLab) {
		return func(l *discardLab) { l.share.unusable = err }
	}
	for _, test := range []struct {
		name    string
		prepare func(*discardLab)
		refusal string
	}{
		{"unreadable record", unusable(vmhost.ErrFileRecoveryStalled), unlisted},
		{"newer Core's record", unusable(vmhost.ErrFileRecoveryIncompatible), unlisted},
		{"nobody's record for certain", unusable(vmhost.ErrFileRecoveryUnproven), unlisted},
		{"other storage's record", unusable(vmhost.ErrFileRecoveryForeign), unlisted},
		{"another cluster's record", func(l *discardLab) { l.share.put(l.t, l.root, formerRecord(l.repo, discardVM)) },
			"Another cluster's recovery record lists the VM these files belong to, so they were not deleted. Delete them from that cluster."},
		{"running recovery", func(l *discardLab) {
			if err := saveClusterRecovery(l.s, &protocol.RecoveryJob{ID: "job-1", ClusterID: "cluster-1", State: protocol.RecoveryJobRunning, VMs: []protocol.RecoveryJobVM{{VMID: discardVM, HostID: "master-1", Stage: protocol.RecoveryStagePending}}}); err != nil {
				l.t.Fatal(err)
			}
		}, "This VM is being recovered. Wait for that to finish, or cancel it, then try again."},
		{"VM of this cluster on this storage", func(l *discardLab) { record(l, l.repo.ID, nil) }, vmFilesRefusal},
		{"unfinished transfer", func(l *discardLab) {
			record(l, "other-repo", func(vm *clusterVMRecord) {
				vm.PendingMigration = &clusterVMPendingMigration{OperationID: "xs-1", Stage: clusterVMMigrateImport}
			})
		}, "A task for this VM has not finished"},
		// A cancelled recovery leaves its VM with the host it chose, where only recovering it again helps.
		{"unfinished recovery", func(l *discardLab) {
			record(l, l.repo.ID, func(vm *clusterVMRecord) {
				vm.PendingMigration = &clusterVMPendingMigration{OperationID: "storage-import-" + discardVM + "-0123456789ab", Stage: clusterVMMigrateImport}
			})
		}, "A recovery that did not finish gave this VM to host m2. Recover the VM again, then delete it."},
		{"running guest", func(l *discardLab) {
			setAgentSeam(l.t, &clusterRecoveryImageLocked, func(context.Context, string) (bool, error) { return true, nil })
		}, "A VM is still running from these files. Power off the host that runs it, then try again."},
		{"guest unknown", func(l *discardLab) {
			setAgentSeam(l.t, &clusterRecoveryImageLocked, func(context.Context, string) (bool, error) { return false, errors.New("no answer") })
		}, "Core could not check whether disk-0.qcow2 is in use, so nothing was deleted. Check the storage, then try again."},
		{"record not saved", func(l *discardLab) { l.share.failWrite = l.share.count() + 1 }, "the share could not be written"},
	} {
		t.Run(test.name, func(t *testing.T) {
			l := newDiscardLab(t)
			folder := "nex/vms/web-" + discardVM
			test.prepare(l)
			if res := l.discard(t.Context(), folder); res.Status != "failed" || !strings.Contains(res.Error, test.refusal) {
				t.Fatalf("discard = %+v, want %q", res, test.refusal)
			}
			if _, err := os.Stat(filepath.Join(l.root, folder, "disk-0.qcow2")); err != nil || !l.waits(discardVM) {
				t.Fatalf("a refused discard changed something: disk %v, still recorded %v", err, l.waits(discardVM))
			}
		})
	}

	// The same VM restored onto other storage is another copy, which the waiting one's files are not part of.
	l := newDiscardLab(t)
	record(l, "other-repo", nil)
	if res := l.discard(t.Context(), "nex/vms/web-"+discardVM); res.Status != "succeeded" || l.waits(discardVM) {
		t.Fatalf("discard beside a restored VM = %+v", res)
	}
	if vms := clusterVMRecords(t, l.s); vms[discardVM].Spec.Disks[0].StorageID != "other-repo" {
		t.Fatalf("the restored VM's record = %+v", vms[discardVM])
	}

	// A storage that lost its record still has its waiting VMs, by the master's copy.
	l = newDiscardLab(t)
	l.share.mu.Lock()
	delete(l.share.byRoot, l.root)
	l.share.mu.Unlock()
	l.delete("nex/vms/web-"+discardVM, "This VM is waiting to be recovered.")
}

// On a share that tells names apart by case, WEB-<id> beside web-<id> passed for the waiting VM's
// folder: deleting it dropped the VM from the recovery record and left its real files.
func TestStorageFilesTellsAWaitingVMsFolderByCase(t *testing.T) {
	l := newDiscardLab(t)
	folder, twin := "nex/vms/web-"+discardVM, "nex/vms/WEB-"+discardVM
	l.file(twin + "/disk-0.qcow2")
	if waiting := listedWaiting(t, l.s, l.repo.ID, "list", "nex/vms"); waiting["web-"+discardVM] == nil || waiting["WEB-"+discardVM] != nil {
		t.Fatalf("waiting folders = %+v", waiting)
	}
	if res := l.discard(t.Context(), twin); res.Status != "failed" || res.Error != "A VM with this ID is waiting to be recovered from the folder web-"+discardVM+". Recover it, or delete that folder first." {
		t.Fatalf("discard of the other folder = %+v", res)
	}
	for _, kept := range []string{folder, twin} {
		if _, err := os.Stat(filepath.Join(l.root, kept, "disk-0.qcow2")); err != nil || !l.waits(discardVM) {
			t.Fatalf("%s: %v, still recorded %v", kept, err, l.waits(discardVM))
		}
	}
}

// A member's own storage: the member asks the master, which alone changes a record, and the master
// has the member write it before the member deletes the files.
func TestStorageFilesDiscardsAWaitingVMOnAMembersStorage(t *testing.T) {
	records := stubFileRecords(t)
	root := t.TempDir()
	lab := newOwnerRecordLab(t, 1, func(string) string { return root })
	member, repo := lab.host("member-1"), lab.repos["member-1"]
	setAgentSeam(t, &clusterRecoveryImageLocked, func(context.Context, string) (bool, error) { return false, nil })
	t.Cleanup(vmhost.StorageFilesAccessForTests())
	folder := "nex/vms/web-" + discardVM
	if err := os.MkdirAll(filepath.Join(root, folder), 0700); err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(root, folder, "disk-0.qcow2")
	if err := os.WriteFile(disk, []byte("disk"), 0600); err != nil {
		t.Fatal(err)
	}
	records.put(t, root, formerRecord(repo, discardVM, discardKept))
	writeClusterStorageManifests(t.Context(), lab.master)
	if waiting := listedWaiting(t, member, repo.ID, "list", "nex/vms"); waiting["web-"+discardVM] == nil {
		t.Fatal("the member's listing names no waiting VM")
	}
	discard := func() protocol.ClusterResult {
		t.Helper()
		inspected, err := storageFilesAt(t.Context(), root, protocol.StorageFilesRequest{StorageID: repo.ID, Action: "inspect", Path: folder}, 1)
		if err != nil {
			t.Fatal(err)
		}
		return ExecuteStorageFilesRequest(t.Context(), member, protocol.ClusterRequest{RequestID: "discard", ClusterID: "cluster-1", HostID: "member-1", Action: "storage-files",
			StorageFiles: &protocol.StorageFilesRequest{StorageID: repo.ID, Action: "delete", Path: folder, Confirm: folder, Identity: inspected.Entries[0].Identity, DiscardWaitingVM: true}})
	}
	lab.powerOff("master-1")
	if res := discard(); res.Status != "failed" || res.Error != "The cluster master did not answer, so the VM was not deleted. Try again when it is back." {
		t.Fatalf("discard without the master = %+v", res)
	}
	lab.powerOn("master-1")
	// The master refuses what only it knows, in the same words.
	lab.save(lab.vm(discardVM, "member-1"))
	if res := discard(); res.Status != "failed" || !strings.Contains(res.Error, vmFilesRefusal) {
		t.Fatalf("discard of a VM the master has here = %+v", res)
	}
	if _, err := os.Stat(disk); err != nil {
		t.Fatal(err)
	}
	lab.save()
	records.put(t, root, formerRecord(repo, discardVM, discardKept))
	clusterStorageManifestRuntimes.Delete(lab.master.dir)
	writeClusterStorageManifests(t.Context(), lab.master)
	if res := discard(); res.Status != "succeeded" {
		t.Fatalf("discard = %+v", res)
	}
	if _, err := os.Stat(disk); !os.IsNotExist(err) || !slices.Equal(manifestVMIDs(records.get(t, root)), []string{discardKept}) {
		t.Fatalf("after the discard: disk %v, record %v", err, manifestVMIDs(records.get(t, root)))
	}

	// The master changes only the asking member's own record, and only a master answers.
	step := protocol.RecoveryRecordStep{Step: "recovery-vm-discard", ClusterID: "cluster-1", StorageID: "repo-elsewhere", Generation: 1, VMID: discardKept}
	if status := lab.stepStatus(member, "master-1", step); status != http.StatusConflict {
		t.Fatalf("a discard on storage the member does not have = %d", status)
	}
	if status := lab.stepStatus(lab.master, "member-1", step); status != http.StatusForbidden {
		t.Fatalf("a discard sent to a member = %d", status)
	}
}

func TestStorageFilesDiscardFlagNamesOneVMFolder(t *testing.T) {
	request := func(action, path string) error {
		return protocol.StorageFilesRequest{StorageID: "repo-1", Action: action, Path: path, Confirm: path, Identity: "1:2", DiscardWaitingVM: true}.Valid()
	}
	if err := request("delete", "nex/vms/web-"+discardVM); err != nil {
		t.Fatal(err)
	}
	for action, path := range map[string]string{"inspect": "nex/vms/web", "delete": "nex/vms/web/disk-0.qcow2"} {
		if request(action, path) == nil {
			t.Errorf("%s %s accepted the confirmation", action, path)
		}
	}
	for _, path := range []string{"nex/vms", "images/web", "nex/detached/web"} {
		if request("delete", path) == nil {
			t.Errorf("delete %s accepted the confirmation", path)
		}
	}
}

// Deleting a detached disk also removes its UEFI settings and TPM state, and the listing says which
// files those are before the operator confirms.
func TestStorageFilesListsWhatADetachedDiskTakesWithIt(t *testing.T) {
	l := newVMFilesLab(t, protocol.StorageKindLocal, map[string]clusterVMRecord{})
	const disk = "0123456789abcdef.qcow2"
	kept := []string{disk + ".nvram.fd", disk + ".tpm.img"}
	for _, name := range append([]string{disk, disk + ".notes", "fedcba9876543210.qcow2", "fedcba9876543210.qcow2.nvram.fd"}, kept...) {
		l.file("nex/detached/" + name)
	}
	for _, action := range []string{"list", "inspect"} {
		path := "nex/detached"
		if action == "inspect" {
			path += "/" + disk
		}
		res := ExecuteStorageFilesRequest(t.Context(), l.s, protocol.ClusterRequest{RequestID: "list", ClusterID: "cluster-1", HostID: "master-1", Action: "storage-files",
			StorageFiles: &protocol.StorageFilesRequest{StorageID: l.repo.ID, Action: action, Path: path}})
		if res.Status != "succeeded" {
			t.Fatalf("%s = %+v", action, res)
		}
		for _, entry := range res.StorageFiles.Entries {
			slices.Sort(entry.DeletesWith)
			want := map[string][]string{disk: kept, "fedcba9876543210.qcow2": {"fedcba9876543210.qcow2.nvram.fd"}}[entry.Name]
			if !slices.Equal(entry.DeletesWith, want) {
				t.Errorf("%s: %s deletes %v, want %v", action, entry.Name, entry.DeletesWith, want)
			}
		}
	}
	if err := vmhost.RemoveDetachedFirmware(filepath.Join(l.root, "nex/detached", disk)); err != nil {
		t.Fatal(err)
	}
	for _, name := range kept {
		if _, err := os.Stat(filepath.Join(l.root, "nex/detached", name)); !os.IsNotExist(err) {
			t.Errorf("%s was listed but not removed", name)
		}
	}
}

// Only the local host can recover this VM, and it has deleted the ID.
// Adding another host cannot help, so Core must explain how to discard the VM.
func TestWaitingVMItsHostDeletedSaysHowToRemoveIt(t *testing.T) {
	records := stubFileRecords(t)
	lab := newOwnerRecordLab(t, 1, memberRepositoryRoot)
	repo := lab.repos["member-1"]
	records.put(t, repo.Path, formerRecord(repo, discardVM))
	clusterVMMu.Lock()
	state, err := loadClusterVMs(lab.master)
	if err == nil {
		inventory := state.Inventory["member-1"]
		inventory.Deleted = []string{discardVM}
		state.Inventory["member-1"] = inventory
		err = saveClusterVMs(lab.master, state)
	}
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	ExecuteStorageImportVMs(t.Context(), lab.master, importRequestCommand(protocol.StorageImportVMsRequest{StorageID: repo.ID}))
	want := "Host " + memberHostName(lab.master, "member-1") + " once deleted a VM with this ID, so it cannot take it, and no other host can use this storage. To remove the waiting VM, delete its folder in this storage's Files."
	if entry := records.get(t, repo.Path).VMs[0]; !entry.Pending || entry.ImportError != want {
		t.Fatalf("import of a VM its only host deleted = %q, want %q", entry.ImportError, want)
	}
}

// Without the local recovery record only the master knows which VMs are waiting.
// The member cannot safely classify any VM folder as a leftover.
func TestStorageFilesDeletesNoVMFolderWhileTheRecordIsMissing(t *testing.T) {
	records := stubFileRecords(t)
	root := t.TempDir()
	lab := newOwnerRecordLab(t, 1, func(string) string { return root })
	repo := lab.repos["member-1"]
	setAgentSeam(t, &clusterRecoveryImageLocked, func(context.Context, string) (bool, error) { return false, nil })
	t.Cleanup(vmhost.StorageFilesAccessForTests())
	l := &vmFilesLab{t: t, s: lab.host("member-1"), repo: repo, root: root}
	folder, unnamed := "nex/vms/web-"+discardVM, "nex/vms/other"
	l.file(folder + "/disk-0.qcow2")
	l.file(unnamed + "/disk-0.qcow2")
	records.put(t, root, formerRecord(repo, discardVM))
	writeClusterStorageManifests(t.Context(), lab.master)

	records.mu.Lock()
	delete(records.byRoot, root)
	records.mu.Unlock()
	const missing = "This storage's recovery record is missing, so these files were not deleted. Core writes it again within a few minutes; try again then."
	for _, path := range []string{folder, folder + "/disk-0.qcow2", unnamed} {
		l.delete(path, missing)
	}
	if res := (&discardLab{vmFilesLab: l}).discard(t.Context(), folder); res.Status != "failed" || res.Error != missing {
		t.Fatalf("discard without a record = %+v", res)
	}

	writeClusterStorageManifests(t.Context(), lab.master)
	if waiting := listedWaiting(t, l.s, repo.ID, "list", "nex/vms"); waiting["web-"+discardVM] == nil {
		t.Fatal("the rewritten record names no waiting VM")
	}
	l.delete(folder, "This VM is waiting to be recovered.")
	l.delete(unnamed, "")

	// Storage on the system volume never keeps a record, so it has none to miss.
	keepNoFileRecoveryRecords(t)
	leftover := "nex/vms/old-" + discardKept
	l.file(leftover + "/disk-0.qcow2")
	l.delete(leftover, "")
}
