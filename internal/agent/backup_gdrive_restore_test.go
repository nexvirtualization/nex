// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// signInHost gives another host the Drive repository, with its registration and credential.
func (r *driveTestRepository) signInHost(t *testing.T, s *Store) {
	t.Helper()
	credentials, err := ResolveBackupCredential(r.s, r.repo)
	if err != nil {
		t.Fatal(err)
	}
	repo := r.repo
	repo.ClusterID = s.State.ClusterID
	repo.CredentialRef = backupTestCredHandoff(t, s, "credential-1", "backup-credential:gdrive:register-1", repo.ID, credentials)
	backupSaveRepos(t, s, repo)
}

// limitReached is Google's daily upload limit, met by a backup earlier today.
func (r *driveTestRepository) limitReached(t *testing.T) {
	t.Helper()
	func() {
		defer r.lock()()
		r.fake.dailyLimit["account-1"] = true
	}()
	driveUploadLimits.Store("account-1", driveEnv.now().Add(time.Hour))
	if err := r.backend.Verify(t.Context()); !errors.Is(err, errDriveUploadLimit) {
		t.Fatalf("the remembered limit is not in force: %v", err)
	}
}

// driveFull is a Drive with no space left, and no daily limit.
func (r *driveTestRepository) driveFull(*testing.T) {
	driveUploadLimits.Clear()
	defer r.lock()()
	r.fake.dailyLimit["account-1"] = false
	r.fake.limit, r.fake.otherUsage = 1<<20, 1<<20
}

// takesBackups ends both.
func (r *driveTestRepository) takesBackups() {
	driveUploadLimits.Clear()
	defer r.lock()()
	r.fake.dailyLimit["account-1"] = false
	r.fake.limit, r.fake.otherUsage = 0, 0
}

// driveRefusals are the states in which a Drive takes no backup and must still give one back.
var driveRefusals = []struct {
	name   string
	refuse func(*driveTestRepository, *testing.T)
	want   error
}{
	{"daily limit", (*driveTestRepository).limitReached, errDriveUploadLimit},
	{"Drive full", (*driveTestRepository).driveFull, errDriveStorageFull},
}

// requireOnlyRead runs do, which must change nothing on Drive.
func (r *driveTestRepository) requireOnlyRead(t *testing.T, do func()) {
	t.Helper()
	changes := func() (n int) {
		for _, operation := range []string{"start", "chunk", "create", "rename", "delete"} {
			n += r.fake.count(operation)
		}
		return n
	}
	before := changes()
	do()
	if n := changes() - before; n != 0 {
		t.Fatalf("a restore made %d changes on Drive", n)
	}
}

// restoresDisk makes the restore's write step check the disk it was given against want.
func restoresDisk(t *testing.T, want string) *int {
	t.Helper()
	same := 0
	setAgentSeam(t, &restoreWrite, func(_ *vmhost.ManagedEngine, _ context.Context, _ string, spec protocol.VMCreateSpec, src vmhost.RestoreSource) (vmhost.RestoreOutputs, error) {
		if len(src.Disks) != 1 {
			t.Fatalf("source %+v", src)
		}
		out := filepath.Join(t.TempDir(), "restored.qcow2")
		backupRunCmd(t, "", "qemu-img", "convert", "-O", "qcow2", filepath.Join(src.Dir, src.Disks[0].Filename), out)
		backupRunCmd(t, "", "qemu-img", "compare", want, out)
		same++
		return vmhost.RestoreOutputs{Spec: spec, Disks: []string{out}}, nil
	})
	return &same
}

// moveAppsToDrive copies the lab's repository to Drive as published points, registers Drive in
// its place and deletes the local copy.
func moveAppsToDrive(t *testing.T, s *Store) *driveTestRepository {
	t.Helper()
	old, err := GetClusterBackupRepository(s, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	r := newDriveTestRepository(t, s, old.SiteName)
	moved := 0
	err = filepath.WalkDir(old.MountPath, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.Name() != "manifest.json" {
			return err
		}
		dir := filepath.Dir(p)
		m, digest, err := vmhost.ReadBackupManifest(dir)
		if err != nil {
			return err
		}
		files := map[string]string{}
		for _, a := range vmhost.BackupArtifacts(m) {
			files[a.Filename] = filepath.Join(dir, a.Filename)
		}
		rel, _ := filepath.Rel(old.MountPath, dir)
		got, err := r.backend.Publish(t.Context(), filepath.ToSlash(rel), m, files)
		if err == nil && got != digest {
			t.Errorf("%s has another digest on Drive", rel)
		}
		moved++
		return err
	})
	if err != nil || moved == 0 {
		t.Fatalf("moved %d: %v", moved, err)
	}
	if err := os.RemoveAll(old.MountPath); err != nil {
		t.Fatal(err)
	}
	refreshTestBackupListing(t, s)
	return r
}

// Every restore works from Drive through the flow the other kinds use, and gives back exactly
// what was backed up. It needs no upload, so it works while Google takes none.
func TestDriveRestoresUseTheExistingFlow(t *testing.T) {
	// A full backup and two incrementals through the normal backup.
	backUp := func(t *testing.T, s *Store) (r *driveTestRepository, disk, pointID string) {
		t.Helper()
		r = newDriveTestRepository(t, s, "")
		c := newChainVM(t, s, r.backend)
		full := c.backup(t, 0, "")
		c.write(t, "write -P 23 9M 64k")
		first := c.backup(t, 1, full.RecoveryPointID)
		c.write(t, "write -P 24 20M 64k")
		return r, c.disk, c.backup(t, 2, first.RecoveryPointID).RecoveryPointID
	}

	t.Run("preview and restore as new", func(t *testing.T) {
		r, disk, pointID := backUp(t, seedBackupMaster(t))
		h := newAsNewTestHost(t)
		r.signInHost(t, h.s)
		r.limitReached(t)
		same := restoresDisk(t, disk)
		h.cmd.Restore.RecoveryPointID = pointID
		r.requireOnlyRead(t, func() {
			if _, err := PreviewRestore(t.Context(), h.s, protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: h.cmd.OperationID,
				HostID: h.s.State.HostID, RepositoryID: "repo-1", RecoveryPointID: pointID, NewVMID: h.cmd.Restore.NewVMID, NewVMName: h.cmd.Restore.NewVMName,
				StorageID: h.cmd.Restore.StorageID}}); err != nil {
				t.Fatalf("preview: %v", err)
			}
			result, err := executeRestoreAsNew(t.Context(), h.s, h.cmd, time.Now().UTC())
			if err != nil || result.Status != "succeeded" || result.Error != "" || *same != 1 {
				t.Fatalf("restore as new: %+v %v, compared %d", result, err, *same)
			}
		})
	})

	t.Run("replace", func(t *testing.T) {
		r, disk, pointID := backUp(t, seedBackupMaster(t))
		h := newReplaceTestHost(t, "shut off")
		// End the fixture's pending restore because the VM can have only one.
		waiting, err := loadClusterBackupRun(h.s, h.cmd.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		waiting.Status, waiting.Error = "failed", "not needed"
		if err := SettleClusterBackupRun(h.s, waiting, nil); err != nil {
			t.Fatal(err)
		}
		delete(h.s.State.Journal, h.cmd.OperationID)
		r.signInHost(t, h.s)
		refreshTestBackupListing(t, h.s)
		same := restoresDisk(t, disk)
		request := *h.cmd.RestoreReplace
		request.RecoveryPointID = pointID
		h.cmd.RestoreReplace = &request
		for i, refusal := range driveRefusals {
			refusal.refuse(r, t)
			h.cmd.OperationID = fmt.Sprint("replace-drive-", i)
			if err := ensureBackupRunReserved(h.s, h.cmd); err != nil {
				t.Fatal(err)
			}
			cmd := h.cmd
			h.s.State.Journal[cmd.OperationID] = JournalEntry{Order: uint64(1+i) * 200, OrderSpan: clusterVMSnapshotLimit, Command: &cmd, Status: "pending", RequestedAt: time.Now()}
			r.requireOnlyRead(t, func() {
				if result := h.run(t); result.Status != "succeeded" || result.Error != "" || *same != i+1 {
					t.Fatalf("replace, %s: %+v, compared %d", refusal.name, result, *same)
				}
			})
			delete(h.s.State.Journal, cmd.OperationID)
		}
	})

	t.Run("application replace", func(t *testing.T) {
		master, _, f, app, disk := appRestoreLab(t)
		r := moveAppsToDrive(t, master)
		r.limitReached(t)
		r.requireOnlyRead(t, func() {
			if result := restoreWithPasses(t, master, f, t.Context(), appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))); result.Status != "succeeded" {
				t.Fatalf("restore = %+v", result)
			}
		})
		live, stage, prev, _ := disk.snapshot()
		want := map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-1", "share-1:nex/apps/" + app.Folder + "/DATA": "data-1",
			"share-1:library": "media-2", "share-1:library.restored-" + time.Now().UTC().Format("2006-01-02"): "media-1", appspec.VolumeName(app.ID, "CACHE"): "cache-2"}
		if !maps.Equal(live, want) || len(stage)+len(prev) != 0 {
			t.Fatalf("folders %v, staged %v, kept %v", live, stage, prev)
		}
		if restored, _ := appsRecord(t, master).Application(app.ID); restored.Settings.Answers["PORT"] != "9090" {
			t.Fatalf("answers %v", restored.Settings.Answers["PORT"])
		}

		r.driveFull(t)
		config, data := appspec.VolumeName(app.ID, "CONFIG"), "share-1:nex/apps/"+app.Folder+"/DATA"
		disk.set(map[string]string{config: "config-3", data: "data-3"})
		r.requireOnlyRead(t, func() {
			if result := restoreWithPasses(t, master, f, t.Context(), appRestoreReplace("restore-2", app.ID, runPoint(t, master, "point-1"))); result.Status != "succeeded" {
				t.Fatalf("restore from a full Drive = %+v", result)
			}
		})
		if live, _, _, _ := disk.snapshot(); live[config] != "config-1" || live[data] != "data-1" {
			t.Fatalf("folders after a restore from a full Drive: %v", live)
		}
	})

	t.Run("application recreate", func(t *testing.T) {
		master, _, f, app, disk := appRecreateLab(t)
		r := moveAppsToDrive(t, master)
		for i, refusal := range driveRefusals {
			if i > 0 {
				removeAppWithPasses(t, master, f, app.ID)
			}
			refusal.refuse(r, t)
			id := fmt.Sprint("restore-", i)
			r.requireOnlyRead(t, func() {
				cmd := appRestoreRecreate(id, runPoint(t, master, "point-1"), protocol.AppRestoreRecreateRequest{HostID: "master-1", ConfirmReplaceData: true})
				if result := restoreWithPasses(t, master, f, t.Context(), cmd); result.Status != "succeeded" {
					t.Fatalf("restore, %s = %+v", refusal.name, result)
				}
			})
			live, stage, prev, _ := disk.snapshot()
			for name, content := range map[string]string{"CONFIG": "config-1", "DATA": "data-1", "library": "media-1"} {
				found := false
				for folder, got := range live {
					found = found || strings.Contains(strings.ToLower(folder), strings.ToLower(name)) && got == content
				}
				if !found {
					t.Errorf("%s: %s is not back: %v", refusal.name, name, live)
				}
			}
			if restored, ok := appsRecord(t, master).Application(app.ID); !ok || restored.Settings.Answers["PORT"] != "9090" || len(stage)+len(prev) != 0 {
				t.Fatalf("recreated %v %v, staged %v, kept %v", ok, restored.Settings.Answers["PORT"], stage, prev)
			}
			// The next one has something to put back.
			changed := map[string]string{}
			for folder := range live {
				changed[folder] = "changed"
			}
			disk.set(changed)
		}
	})

	// A member holds the registration in its replica and the credential the master sent. Its first
	// use of the repository is a restore or a look at its files.
	for _, refusal := range driveRefusals {
		t.Run("first use on a member, "+refusal.name, func(t *testing.T) {
			ctx := t.Context()
			t.Cleanup(vmhost.ManagedStorageReadyForTests())
			stubReplaceClusterOwner(t)
			lab := promotionLab(t, 3)
			master := lab.host("master-1")
			r, disk, pointID := backUp(t, master)
			membership, err := Membership(master)
			if err != nil {
				t.Fatal(err)
			}
			if failed := projectBackupCredentialToMembers(ctx, master, membership, r.repo); len(failed) != 0 {
				t.Fatal(failed)
			}
			// The VM moved to the member after its last backup on the master.
			replacing := lab.host("member-2")
			vm := clusterVMTestSpec(schedVM1, replacing.State.HostID)
			vm.Disks[0].StorageID = "storage-1"
			state, err := loadClusterVMs(master)
			if err != nil {
				t.Fatal(err)
			}
			record := state.VMs[vm.ID]
			record.HostID, record.Spec = vm.HostID, *vm
			record.Epoch++
			state.VMs[vm.ID] = record
			if err := saveClusterVMs(master, state); err != nil {
				t.Fatal(err)
			}
			pushReplicas(t, master)
			refusal.refuse(r, t)
			firstUse := func(member *Store, do func()) {
				t.Helper()
				if _, err := GetClusterBackupRepository(member, "repo-1"); !errors.Is(err, ErrBackupRepoNotFound) {
					t.Fatalf("the member has used the repository: %v", err)
				}
				r.requireOnlyRead(t, do)
				if repo, err := GetClusterBackupRepository(member, "repo-1"); err != nil || !samePeerRepository(repo, r.repo) {
					t.Fatalf("the member registered %+v, %v", repo, err)
				}
			}

			browsing := lab.host("member-3")
			firstUse(browsing, func() {
				if page, err := queryBackupFiles(ctx, browsing, "repo-1", "", "", ""); err != nil || len(page.Entries) == 0 {
					t.Fatalf("explorer: %+v, %v", page, err)
				}
			})

			const newVMID = "22222222-2222-4222-8222-222222222222"
			autostartVirsh(t, newVMID, schedVM1)
			stubRestorePlacement(t, nil)
			same := restoresDisk(t, disk)

			writeTestManagedStorage(t, replacing, "storage-1")
			writeSnapshotTestVMJournalWithDisk(t, replacing, vm, filepath.Join(t.TempDir(), "disk-0.qcow2"))
			setAgentSeam(t, &restoreDefine, func(*vmhost.ManagedEngine, context.Context, string, vmhost.RestoreOutputs, bool) error { return nil })
			replace := protocol.Command{OperationID: "replace-member", Kind: protocol.BackupKindRestoreReplace,
				RestoreReplace: &protocol.RestoreReplaceRequest{RepositoryID: "repo-1", RecoveryPointID: pointID, OriginalVMID: schedVM1, StorageID: "storage-1", ConfirmReplace: true}}
			firstUse(replacing, func() {
				if result, err := executeRestoreReplace(ctx, replacing, replace, time.Now().UTC()); err != nil || result.Status != "succeeded" || *same != 1 {
					t.Fatalf("replace: %+v %v, compared %d", result, err, *same)
				}
			})

			member := lab.host("member-1")
			writeTestManagedStorage(t, member, "storage-1")
			setAgentSeam(t, &restoreDefine, func(_ *vmhost.ManagedEngine, _ context.Context, _ string, out vmhost.RestoreOutputs, _ bool) error {
				writeAppliedClusterVMSpec(t, member, out.Spec)
				return nil
			})
			cmd := protocol.Command{OperationID: "restore-member", Kind: protocol.BackupKindRestoreNew,
				Restore: &protocol.RestoreAsNewRequest{RepositoryID: "repo-1", RecoveryPointID: pointID,
					NewVMID: newVMID, NewVMName: "restored", StorageID: "storage-1", HostID: member.State.HostID}}
			firstUse(member, func() {
				if _, err := PreviewRestore(ctx, member, protocol.RestorePreviewQuery{Request: protocol.RestorePreviewRequest{RequestID: cmd.OperationID,
					HostID: member.State.HostID, RepositoryID: "repo-1", RecoveryPointID: pointID, NewVMID: newVMID, NewVMName: "restored", StorageID: "storage-1"}}); err != nil {
					t.Fatalf("preview: %v", err)
				}
				if response := acceptBackupRequest(ctx, member, BackupRequest{Command: &cmd}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
					t.Fatalf("the member refused the restore: %+v", response)
				}
				result, err := executeRestoreAsNew(ctx, member, cmd, time.Now().UTC())
				if err != nil || result.Status != "succeeded" || *same != 2 {
					t.Fatalf("restore: %+v %v, compared %d", result, err, *same)
				}
			})
		})
	}
}

// A Drive that takes no backup is found before the application stops, and the run says so. The
// same member then becomes the master and restores the application from that Drive.
func TestMemberApplicationKeepsRunningWhenDriveTakesNoBackup(t *testing.T) {
	ctx := t.Context()
	lab, f, app, disk := appRecoveryLab(t, "member-1")
	master, member := lab.host("master-1"), lab.host("member-1")
	old, err := GetClusterBackupRepository(master, "repo-1")
	if err != nil {
		t.Fatal(err)
	}
	r := newDriveTestRepository(t, master, old.SiteName)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if failed := projectBackupCredentialToMembers(ctx, master, membership, r.repo); len(failed) != 0 {
		t.Fatal(failed)
	}
	folders := map[string]bool{"CONFIG": true}
	for i, refusal := range driveRefusals {
		refusal.refuse(r, t)
		cmd := appBackupNow(fmt.Sprint("refused-", i), app.ID, protocol.BackupCaptureStopped, folders)
		if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
			t.Fatalf("admission = %+v", response)
		}
		run, err := loadClusterBackupRun(master, cmd.OperationID)
		if err != nil {
			t.Fatal(err)
		}
		work, err := peerBackupWorkForCommand(master, cmd, run)
		if err != nil {
			t.Fatal(err)
		}
		before, _ := appsRecord(t, master).Application(app.ID)
		started := callPeerBackup(ctx, work)
		if after, _ := appsRecord(t, master).Application(app.ID); after.BackupHold != nil || after.Revision != before.Revision {
			t.Fatalf("%s: the application was held: %+v", refusal.name, after.BackupHold)
		}
		appsPass(ctx, master, f)
		if _, deployed := appHeld(t, master, f, app); !deployed {
			t.Fatalf("%s: the application was stopped", refusal.name)
		}
		settlePeerBackupCompletion(ctx, master, started)
		if run, err = loadClusterBackupRun(master, cmd.OperationID); err != nil || run.Status != "failed" || !strings.Contains(run.Error, refusal.want.Error()) {
			t.Fatalf("%s: run = %q %q, %v", refusal.name, run.Status, run.Error, err)
		}
		if _, ok := member.State.Journal[cmd.OperationID]; ok {
			t.Fatalf("%s: the member was sent the backup", refusal.name)
		}
	}

	r.takesBackups()
	captureOnMember(t, lab, f, app, "point-1")
	pushReplicas(t, master)
	r.limitReached(t)
	promoted := promoteMember(t, lab, f)
	refreshTestBackupListing(t, promoted)
	volume := appspec.VolumeName(app.ID, "CONFIG")
	for i, refusal := range driveRefusals {
		refusal.refuse(r, t)
		disk.set(map[string]string{volume: "config-2"})
		r.requireOnlyRead(t, func() {
			if result := restoreWithPasses(t, promoted, f, ctx, appRestoreReplace(fmt.Sprint("restore-", i), app.ID, runPoint(t, promoted, "point-1"))); result.Status != "succeeded" {
				t.Fatalf("restore on the promoted member, %s = %+v", refusal.name, result)
			}
		})
		if live, _, _, _ := disk.snapshot(); live[volume] != "config-1" {
			t.Fatalf("%s: folder %q", refusal.name, live[volume])
		}
		runningAgain(t, promoted, f, app)
	}
}
