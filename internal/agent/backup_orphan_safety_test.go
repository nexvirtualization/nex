// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// orphanSafetyLab is a master with repo-1 holding one orphaned point per given ID and an empty VM inventory.
func orphanSafetyLab(t *testing.T, points ...string) (*Store, string, backupRepositoryStorage) {
	t.Helper()
	master := newTransferLab(t, 0).host("master-1")
	mount := t.TempDir()
	repo, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range points {
		seedPublishedPoint(t, mount, "repo-1", "cluster-1", id, "vm-gone-"+id)
	}
	if _, err := master.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	backend, err := openBackupRepositoryStorage(master, repo)
	if err != nil {
		t.Fatal(err)
	}
	return master, mount, backend
}

type failingDeleteBackend struct{ backupRepositoryStorage }

func (failingDeleteBackend) Delete(context.Context, string) error {
	return errors.New("destination unavailable")
}

func TestOrphanPointNotInCatalogIsNotReportedDeleted(t *testing.T) {
	master, mount, backend := orphanSafetyLab(t, "gone-1")
	dropListedPoint(master, "repo-1", testBackupPointPath("cluster-1", "gone-1"))
	req := orphanRequest([]string{"vm-gone-gone-1"}, 1, 0, false)
	result := protocol.BackupOrphanPointResult{RecoveryPointID: "gone-1", Path: testBackupPointPath("cluster-1", "gone-1"), VMID: "vm-gone-gone-1", Status: "pending"}
	if err := deleteOrphanedPoint(context.Background(), master, backend, testListing(master), req, &result); err != nil || result.Status != "skipped" {
		t.Fatalf("the destination still holds the point: %+v %v", result, err)
	}
	if err := os.RemoveAll(filepath.Join(mount, testBackupFolder, "gone-1")); err != nil {
		t.Fatal(err)
	}
	result.Status = "pending"
	if err := deleteOrphanedPoint(context.Background(), master, backend, testListing(master), req, &result); err != nil || result.Status != "deleted" {
		t.Fatalf("the destination confirms it is gone: %+v %v", result, err)
	}
}

func TestOrphanCleanupKeepsProtectionWhenDeleteFails(t *testing.T) {
	master, mount, backend := orphanSafetyLab(t, "gone-1")
	if _, err := SetClusterBackupPointProtected(master, protocol.ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "gone-1", Protected: true}); err != nil {
		t.Fatal(err)
	}
	req := orphanRequest([]string{"vm-gone-gone-1"}, 1, 1, true)
	rec, err := planOrphanCleanup(context.Background(), master, "failed-delete", req, testListing(master))
	if err != nil {
		t.Fatal(err)
	}
	result := rec.Points[0]
	if err := deleteOrphanedPoint(context.Background(), master, failingDeleteBackend{backend}, testListing(master), req, &result); err == nil {
		t.Fatalf("a failed delete was reported: %+v", result)
	}
	point, err := refreshedPoint(context.Background(), master, "repo-1", "gone-1")
	if err != nil || !point.Protected {
		t.Fatalf("protection was dropped: %+v %v", point, err)
	}
	if protected, err := backupPointProtected(context.Background(), backend, testBackupPointPath("cluster-1", "gone-1")); err != nil || !protected {
		t.Fatalf("destination protection was dropped: %v %v", protected, err)
	}
	if _, err := os.Stat(filepath.Join(mount, testBackupFolder, "gone-1")); err != nil {
		t.Fatal(err)
	}
}

func TestOrphanCleanupKeepsPinnedProtectedPoint(t *testing.T) {
	master, _, backend := orphanSafetyLab(t, "gone-1")
	if _, err := SetClusterBackupPointProtected(master, protocol.ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "gone-1", Protected: true}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1",
		RepositoryID: "repo-1", RecoveryPointID: "gone-1", NewVMID: "vm-restored", Stage: "staging", Status: "needs_attention", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	req := orphanRequest([]string{"vm-gone-gone-1"}, 1, 1, true)
	rec, err := planOrphanCleanup(context.Background(), master, "pinned-delete", req, testListing(master))
	if err != nil {
		t.Fatal(err)
	}
	result := rec.Points[0]
	if err := deleteOrphanedPoint(context.Background(), master, backend, testListing(master), req, &result); err != nil || result.Status != "skipped" {
		t.Fatalf("%+v %v", result, err)
	}
	if point, err := refreshedPoint(context.Background(), master, "repo-1", "gone-1"); err != nil || !point.Protected {
		t.Fatalf("protection was dropped: %+v %v", point, err)
	}
}

func TestOrphanCleanupResumeStopsWithoutAuthority(t *testing.T) {
	master, mount, _ := orphanSafetyLab(t, "gone-1")
	req := orphanRequest([]string{"vm-gone-gone-1"}, 1, 0, false)
	if _, err := planOrphanCleanup(context.Background(), master, "clean-1", req, testListing(master)); err != nil {
		t.Fatal(err)
	}
	state := peerState(t, master)
	state.Transfer = &clusterTransferRecord{Frozen: true}
	if err := saveClusterPeer(master, state); err != nil {
		t.Fatal(err)
	}
	rec, err := cleanupBackupOrphans(context.Background(), master, "clean-1", req)
	if err == nil || rec.Points[0].Status != "pending" {
		t.Fatalf("a frozen cluster kept deleting: %+v %v", rec, err)
	}
	if _, err := os.Stat(filepath.Join(mount, testBackupFolder, "gone-1")); err != nil {
		t.Fatal("the point was deleted:", err)
	}
}

func TestOrphanGroupsHaveStableOrder(t *testing.T) {
	master, _, _ := orphanSafetyLab(t, "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8")
	for i := 0; i < 5; i++ {
		query, err := queryBackupOrphans(context.Background(), master, "repo-1")
		if err != nil || len(query.Groups) != 8 {
			t.Fatalf("%+v %v", query, err)
		}
		for j := 1; j < len(query.Groups); j++ {
			if query.Groups[j-1].VMID >= query.Groups[j].VMID {
				t.Fatalf("unsorted groups: %+v", query.Groups)
			}
		}
	}
}

func TestForgetRefusedWhileCleanupHoldsRetention(t *testing.T) {
	master, _, _ := orphanSafetyLab(t)
	clusterBackupRetentionMu.Lock()
	defer clusterBackupRetentionMu.Unlock()
	err := forgetClusterBackupRepository(context.Background(), master, protocol.ForgetRepositoryRequest{RepositoryID: "repo-1", Confirmation: "Primary"})
	if err == nil || !strings.Contains(err.Error(), "cleanup") {
		t.Fatalf("forget ran under a cleanup: %v", err)
	}
	if _, err := GetClusterBackupRepository(master, "repo-1"); err != nil {
		t.Fatal("the repository was forgotten:", err)
	}
}

func TestForgetKeepsRecordWhenDetachFails(t *testing.T) {
	master, _, _ := orphanSafetyLab(t)
	checkStorageWithoutRun(t, master)
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error { return errors.New("target is busy") }
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	req := protocol.ForgetRepositoryRequest{RepositoryID: "repo-1", Confirmation: "Primary"}
	if err := forgetClusterBackupRepository(context.Background(), master, req); err == nil {
		t.Fatal("a failed detach was reported as forgotten")
	}
	if _, err := GetClusterBackupRepository(master, "repo-1"); err != nil {
		t.Fatal("the record went before the mount did:", err)
	}
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error { return nil }
	if err := forgetClusterBackupRepository(context.Background(), master, req); err != nil {
		t.Fatal(err)
	}
	if _, err := GetClusterBackupRepository(master, "repo-1"); !errors.Is(err, ErrBackupRepoNotFound) {
		t.Fatalf("the repeat did not forget it: %v", err)
	}
}

func TestMemberKeepsRepositoryUsedByItsOwnJournal(t *testing.T) {
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(context.Context, protocol.BackupRepository) error { return nil }
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	member := newTransferLab(t, 1).host("member-1")
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: t.TempDir()}
	backupSaveRepos(t, member, repo)
	member.State.Journal = map[string]JournalEntry{"backup-1": {Status: "pending", Command: &protocol.Command{
		OperationID: "backup-1", Kind: protocol.BackupKindBackupNow, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}}}
	if err := forgetMemberBackupRepository(context.Background(), member, "repo-1", &repo); err == nil {
		t.Fatal("a member dropped a repository its backup is writing to")
	}
	member.State.Journal["backup-1"] = JournalEntry{Status: "succeeded", Command: member.State.Journal["backup-1"].Command}
	if err := forgetMemberBackupRepository(context.Background(), member, "repo-1", &repo); err != nil {
		t.Fatal(err)
	}
}

func TestForgetWorksAfterCredentialKeyLoss(t *testing.T) {
	s := seedBackupMaster(t)
	checkStorageWithoutRun(t, s)
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Cloud", Kind: protocol.BackupRepoKindS3,
		CredentialRef: receipt.Receipt, S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"},
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)}}
	backupSaveRepos(t, s, repo)
	if err := os.RemoveAll(filepath.Join(s.dir, "backup-credential-key")); err != nil {
		t.Fatal(err)
	}
	if err := forgetClusterBackupRepository(context.Background(), s, protocol.ForgetRepositoryRequest{RepositoryID: "repo-1", Confirmation: "Cloud"}); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, clusterSecretDirectory, "backup", "*.json")); len(left) != 0 {
		t.Fatalf("the unreadable receipt stayed: %v", left)
	}
}

func TestLeavingAClusterErasesSMBCredentialFile(t *testing.T) {
	var removed []string
	previous := removeBackupSMBCredentialNative
	removeBackupSMBCredentialNative = func(reference string) error { removed = append(removed, reference); return nil }
	t.Cleanup(func() { removeBackupSMBCredentialNative = previous })
	s := seedBackupMaster(t)
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:smb3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	s.State.ClusterID = "cluster-2"
	if err := eraseForeignBackupCredentials(s); err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0] != receipt.Receipt {
		t.Fatalf("the mount credentials file was not erased: %v", removed)
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, clusterSecretDirectory, "backup", "*.json")); len(left) != 0 {
		t.Fatalf("receipt left: %v", left)
	}
}

// A cleanup record the authority would refuse must never reach disk: one bad record stops
// every later publication of the cluster's backup state.
func TestOrphanCleanupRecordThatBreaksAuthorityIsNotSaved(t *testing.T) {
	master, _, _ := orphanSafetyLab(t, "gone-1")
	req := orphanRequest([]string{"vm-gone-gone-1"}, 1, 0, false)
	rec, err := planOrphanCleanup(context.Background(), master, "clean-1", req, testListing(master))
	if err != nil {
		t.Fatal(err)
	}
	rec.Points[0].Status, rec.Points[0].Reason = "failed", strings.Repeat("x", 5000)
	if err := saveOrphanCleanup(master, rec); err == nil {
		t.Fatal("an oversized reason was saved")
	}
	saved, err := loadOrphanCleanup(master, "clean-1")
	if err != nil || saved.Points[0].Status != "pending" {
		t.Fatalf("the earlier record was damaged: %+v %v", saved, err)
	}
	if _, err := encodeClusterBackupAuthorityFromStore(master, nil); err != nil {
		t.Fatalf("the authority cannot be published: %v", err)
	}
}

func TestClusterBackupAuthorityWalkRejectsInvalidOrphanCleanup(t *testing.T) {
	master, _, _ := orphanSafetyLab(t, "gone-1")
	req := orphanRequest([]string{"vm-gone-gone-1"}, 1, 0, false)
	rec, err := planOrphanCleanup(context.Background(), master, "clean-1", req, testListing(master))
	if err != nil {
		t.Fatal(err)
	}
	rec.Points[0].Reason, rec.UpdatedAt = strings.Repeat("x", 5000), time.Now().UTC()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanCleanupPath(master, "clean-1"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := walkClusterBackupAuthorityRecords(master, func(byte, any) error { return nil }); err == nil {
		t.Fatal("an invalid cleanup record was published")
	}
}

func TestUnboundCleanupHistorySurvivesAuthorityWithoutDeletion(t *testing.T) {
	for _, status := range []string{"running", "succeeded", "failed"} {
		t.Run(status, func(t *testing.T) {
			master, _, backend := orphanSafetyLab(t, "gone-1")
			pointStatus := "pending"
			if status == "succeeded" {
				pointStatus = "deleted"
			}
			raw := fmt.Sprintf(`{"operation_id":"unbound-1","request":{"repository_id":"repo-1","vm_ids":["vm-gone-gone-1"],"confirmation":"delete 1 recovery points","recovery_points":1,"protected_points":0},"status":%q,"points":[{"recovery_point_id":"gone-1","path":"site/cluster-1/vms/app/gone-1","vm_id":"vm-gone-gone-1","status":%q}],"updated_at":"2026-10-26T00:00:00Z"}`, status, pointStatus)
			if err := os.MkdirAll(orphanCleanupsPath(master), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(orphanCleanupPath(master, "unbound-1"), []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			rec, err := loadOrphanCleanup(master, "unbound-1")
			if err != nil {
				t.Fatalf("unbound history became unreadable: %v", err)
			}
			manifest, err := stageClusterBackupAuthorityFromStore(master)
			if err != nil {
				t.Fatalf("unbound history blocked authority export: %v", err)
			}
			root, _, release, err := stageClusterBackupAuthorityActivationPages(master, manifest, 3)
			if err != nil {
				t.Fatalf("unbound history blocked authority adoption: %v", err)
			}
			defer release()
			adopted, err := loadOrphanCleanup(&Store{dir: filepath.Join(master.dir, root)}, rec.OperationID)
			if err != nil || adopted.Status != status || adopted.Request.Confirmation != rec.Request.Confirmation ||
				adopted.Repository != nil || adopted.Points[0].ClusterID != "" || adopted.Points[0].ManifestSHA256 != "" {
				t.Fatalf("adoption changed the retained outcome or invented bindings: %+v, %v", adopted, err)
			}
			_, before, err := backend.StatPoint(context.Background(), testBackupPointPath("cluster-1", "gone-1"))
			if err != nil {
				t.Fatal(err)
			}
			result, err := cleanupBackupOrphans(context.Background(), master, rec.OperationID, rec.Request)
			if status == "running" && err == nil || status != "running" && (err != nil || result.Status != status) {
				t.Fatalf("unbound replay: status=%s result=%+v err=%v", status, result, err)
			}
			_, after, err := backend.StatPoint(context.Background(), testBackupPointPath("cluster-1", "gone-1"))
			if err != nil || after != before {
				t.Fatalf("unbound replay changed destination data: %q, %v", after, err)
			}
			saved, err := loadOrphanCleanup(master, rec.OperationID)
			if err != nil || saved.Status != status || saved.Repository != nil || saved.Points[0].ManifestSHA256 != "" {
				t.Fatalf("unbound replay rewrote the destructive intent: %+v, %v", saved, err)
			}
		})
	}
}

// A long cleanup checkpoints its record in batches; every point is still settled and the
// stored record stays complete.
func TestOrphanCleanupOfManyPointsSettlesEveryPoint(t *testing.T) {
	ids := make([]string, 60)
	vms := make([]string, 60)
	for i := range ids {
		ids[i] = fmt.Sprintf("gone-%02d", i)
		vms[i] = "vm-gone-" + ids[i]
	}
	master, mount, _ := orphanSafetyLab(t, ids...)
	req := orphanRequest(vms, len(ids), 0, false)
	rec, err := cleanupBackupOrphans(context.Background(), master, "clean-1", req)
	if err != nil || rec.Status != "succeeded" {
		t.Fatalf("cleanup = %+v %v", rec, err)
	}
	stored, err := loadOrphanCleanup(master, "clean-1")
	if err != nil || stored.Status != "succeeded" || len(stored.Points) != len(ids) {
		t.Fatalf("stored cleanup = %+v %v", stored, err)
	}
	for _, point := range stored.Points {
		if point.Status != "deleted" {
			t.Fatalf("point %s = %+v", point.RecoveryPointID, point)
		}
		if _, err := os.Stat(filepath.Join(mount, point.RecoveryPointID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("destination still holds %s: %v", point.RecoveryPointID, err)
		}
	}
}

func TestOrphanCleanupPublicationWaitsForAuthoritySnapshot(test *testing.T) {
	for _, phase := range []string{"plan", "checkpoint", "finish"} {
		test.Run(phase, func(test *testing.T) {
			master := seedBackupMaster(test)
			previous := backupAuthorityCleanupFixture(3)
			previous.Status, previous.Error = "running", ""
			for index := range previous.Points {
				previous.Points[index].Status, previous.Points[index].Reason = "pending", ""
			}
			if phase != "plan" {
				if err := saveOrphanCleanup(master, previous); err != nil {
					test.Fatal(err)
				}
			}
			next := previous
			next.Points = append([]protocol.BackupOrphanPointResult(nil), previous.Points...)
			if phase == "checkpoint" {
				next.Points[0].Status = "deleted"
			}
			if phase == "finish" {
				next.Status = "succeeded"
				for index := range next.Points {
					next.Points[index].Status = "deleted"
				}
			}
			clusterBackupAuthorityMu.Lock()
			release := sync.OnceFunc(clusterBackupAuthorityMu.Unlock)
			test.Cleanup(release)
			before, err := encodeClusterBackupAuthorityFromStore(master, nil)
			if err != nil {
				test.Fatal(err)
			}
			completed := make(chan struct{})
			var writeErr error
			go func() {
				clusterBackupRetentionMu.Lock()
				defer clusterBackupRetentionMu.Unlock()
				writeErr = saveOrphanCleanup(master, next)
				close(completed)
			}()
			test.Cleanup(func() {
				release()
				select {
				case <-completed:
				case <-time.After(5 * time.Second):
					test.Error("cleanup publication did not finish after snapshot release")
				}
			})
			deadline := time.Now().Add(5 * time.Second)
			buffer := make([]byte, 1024*1024)
			blocked := false
			for !blocked && time.Now().Before(deadline) {
				select {
				case <-completed:
					test.Fatalf("cleanup publication completed while the authority snapshot lock was held: %v", writeErr)
				default:
				}
				length := runtime.Stack(buffer, true)
				for _, stack := range strings.Split(string(buffer[:length]), "\n\n") {
					lockIdx := strings.Index(stack, "Mutex).Lock(")
					if lockIdx < 0 {
						lockIdx = strings.Index(stack, "Mutex).lockSlow(")
					}
					saveIdx := strings.Index(stack, "agent.saveOrphanCleanup(")
					if lockIdx >= 0 && saveIdx > lockIdx {
						blocked = true
						break
					}
				}
				runtime.Gosched()
			}
			if !blocked {
				test.Fatal("cleanup writer did not reach the authority snapshot lock")
			}
			during, err := encodeClusterBackupAuthorityFromStore(master, nil)
			if err != nil || !reflect.DeepEqual(before, during) {
				test.Fatalf("captured cleanup authority changed while its snapshot lock was held: %v", err)
			}
			if err := stageClusterBackupReplicaPages(master, before); err != nil {
				test.Fatalf("cleanup progress invalidated the root being staged: %v", err)
			}
			if before != nil {
				if err := verifyClusterBackupAuthorityPages(master, before); err != nil {
					test.Fatalf("staged cleanup snapshot is unavailable: %v", err)
				}
			}
			release()
			select {
			case <-completed:
			case <-time.After(5 * time.Second):
				test.Fatal("cleanup publication did not resume")
			}
			if writeErr != nil {
				test.Fatal(writeErr)
			}
			stored, err := loadOrphanCleanup(master, next.OperationID)
			if err != nil || stored.Status != next.Status || !reflect.DeepEqual(stored.Points, next.Points) {
				test.Fatalf("cleanup publication lost its exact progress: %+v, %v", stored, err)
			}
			after, err := encodeClusterBackupAuthorityFromStore(master, nil)
			if err != nil || reflect.DeepEqual(before, after) {
				test.Fatalf("resumed cleanup publication is absent from the next snapshot: %v", err)
			}
		})
	}
}

// A member leaving the cluster is not proof that its admitted backup stopped.
func TestNeedsAttentionBackupOfDepartedMemberKeepsExecutionExcluded(t *testing.T) {
	s := seedBackupMaster(t)
	vm := clusterVMTestSpec("vm-1", "member-gone")
	cmd := protocol.Command{OperationID: "departed", Kind: protocol.BackupKindBackupNow, VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	run := protocol.BackupRun{OperationID: cmd.OperationID, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", HostID: "member-gone",
		RepositoryID: "repo-1", VMID: vm.ID, Stage: "peer_verification", Status: "needs_attention", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	entry := JournalEntry{Command: &cmd, Status: "needs_attention", Order: 1}
	if result, settled := journalBackupSettlement(s, entry); settled {
		t.Fatalf("unknown departed-member outcome became terminal: %+v", result)
	}
	later := cmd
	later.OperationID = "later"
	journal := map[string]JournalEntry{
		cmd.OperationID:   entry,
		later.OperationID: {Command: &later, Status: "pending", Order: 2},
	}
	if next := nextManagedCommand(journal, "", nil); next != "" {
		t.Fatalf("departure released same-VM execution exclusion: %q", next)
	}
	if got, err := loadClusterBackupRun(s, run.OperationID); err != nil || got.Status != "needs_attention" {
		t.Fatalf("run row = %+v %v", got, err)
	}
}
