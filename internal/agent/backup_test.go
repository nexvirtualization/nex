// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

var testBackupMounts sync.Map

func init() {
	verifyBackupRepository = func(ctx context.Context, repo protocol.BackupRepository) error {
		if _, ok := testBackupMounts.Load(repo.MountPath); ok {
			return nil
		}
		return vmhost.VerifyBackupRepository(ctx, repo)
	}
	verifyBackupRepositoryRead = func(ctx context.Context, repo protocol.BackupRepository) error {
		if _, ok := testBackupMounts.Load(repo.MountPath); ok {
			return verifyBackupRepository(ctx, repo)
		}
		return vmhost.VerifyBackupRepositoryRead(ctx, repo)
	}
}

func upsertTestBackupRepository(s *Store, repo protocol.BackupRepository) (protocol.BackupRepository, error) {
	testBackupMounts.Store(repo.MountPath, true)
	prepared := repo
	prepared.Identity = &protocol.NFSStorageIdentity{
		Server: repo.Source.Server, Export: repo.Source.Export, FilesystemID: "test-nfs",
	}
	prepared = checkBackupRepositoryAccessForStore(context.Background(), s, prepared)
	repo.MountPath = ""
	registered, err := upsertClusterBackupRepositoryPrepared(s, repo, prepared, false, nil)
	if err == nil {
		// Registration lists the repository, as Run does after a registration.
		_, _ = s.refreshBackupListing(context.Background(), registered.ID)
	}
	return registered, err
}

func seedBackupMaster(t *testing.T) *Store {
	t.Helper()
	s := peerStore(t, "host-a", "cluster-1")
	if err := EnsureClusterMembership(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBackupRepositoryCRUDAndInventoryFlags(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source:    protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
		MountPath: mount,
	}
	saved, err := upsertTestBackupRepository(s, repo)
	if err != nil || saved.ID != repo.ID {
		t.Fatalf("upsert: %#v err=%v", saved, err)
	}
	listed, err := ListClusterBackupRepositories(s)
	if err != nil || len(listed) != 1 || listed[0].ID != "repo-1" {
		t.Fatalf("list: %#v err=%v", listed, err)
	}
	tested, err := TestClusterBackupRepositoryAccess(s, "repo-1")
	if err != nil || tested.Access.Status != "ok" {
		t.Fatalf("test access: %#v err=%v", tested, err)
	}
}

func TestBackupAdmissionExactRetryAndChangedInputConflict(t *testing.T) {
	s := seedBackupMaster(t)
	backupSeedNFSRepo(t, s)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	writeSnapshotTestVMJournal(t, s, vm)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\necho 'shut off'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	request := BackupRequest{Command: &protocol.Command{
		OperationID: "backup-1", Kind: "backup-now",
		VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"},
	}}
	response := acceptBackupRequest(context.Background(), s, request)
	if response.Err != nil || response.Result == nil || response.Result.Status != "pending" {
		t.Fatalf("admission: %#v", response)
	}
	run, err := loadClusterBackupRun(s, "backup-1")
	if err != nil || run.Status != "pending" || run.Stage != "reserved" {
		t.Fatalf("run reservation: %#v err=%v", run, err)
	}
	if got := acceptBackupRequest(context.Background(), s, request); got.Err != nil || got.Result.OperationID != "backup-1" {
		t.Fatalf("exact retry: %#v", got)
	}
	changed := request
	changed.Command = &protocol.Command{
		OperationID: "backup-1", Kind: "backup-now",
		VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-other"},
	}
	if got := acceptBackupRequest(context.Background(), s, changed); !errors.Is(got.Err, ErrBackupConflict) {
		t.Fatalf("changed input: %#v", got)
	}
	lookup := BackupRequest{OperationID: "backup-1"}
	if got := acceptBackupRequest(context.Background(), s, lookup); got.Err != nil || got.Result.Status != "pending" {
		t.Fatalf("lookup: %#v", got)
	}
}

func TestBackupNowControllerPathReservesRunAndExactPublishRetrySettles(t *testing.T) {
	// Controller dispatches backup-now through the journal without acceptBackupRequest,
	// so execute must reserve backup/runs before settle. A published point for the
	// same operation_id must settle succeeded without failing "already exists".
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
	seedCoreVM(t, s, vm.ID, vm.Name)
	diskPath := filepath.Join(t.TempDir(), "vda.qcow2")
	if err := os.WriteFile(diskPath, []byte("disk-bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("disk-bytes"))
	diskSHA := hex.EncodeToString(sum[:])
	if _, err := os.Stat(filepath.Join(s.dir, clusterBackupRunsDir, "backup-ctrl-1.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("controller path must start without a reserved run: %v", err)
	}
	cmd := protocol.Command{
		OperationID: "backup-ctrl-1", Kind: "backup-now",
		VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"},
	}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatalf("controller-path reserve: %v", err)
	}
	run, err := loadClusterBackupRun(s, "backup-ctrl-1")
	if err != nil || run.Status != "pending" || run.PointPath == "" || run.RecoveryPointID != path.Base(run.PointPath) {
		t.Fatalf("reserved run: %#v err=%v", run, err)
	}
	manifest, err := vmhost.BuildBackupManifest(run.RecoveryPointID, "repo-1", "cluster-1", vm.ID, vm.Name, protocol.BackupCaptureStopped,
		strings.Repeat("b", 64), *vm,
		[]protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2", Size: int64(len("disk-bytes")), SHA256: diskSHA}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	publishedDigest, err := vmhost.PublishBackupRecoveryPoint(context.Background(), mount, run.PointPath, manifest, map[string]string{"vda.qcow2": diskPath})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := backupIntentSHA256(cmd)
	if err != nil {
		t.Fatal(err)
	}
	point := protocol.BackupRecoveryPoint{
		ID: run.RecoveryPointID, Path: run.PointPath, RepositoryID: "repo-1", ClusterID: "cluster-1", SourceVMID: vm.ID,
		SourceVMName: vm.Name, CapturedAt: manifest.CapturedAt, Consistency: protocol.BackupCaptureStopped,
		ManifestSHA256: publishedDigest,
	}
	if err := SettleClusterBackupRun(s, protocol.BackupRun{
		OperationID: "backup-ctrl-1", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
		VMID: vm.ID, RepositoryID: "repo-1", IntentSHA256: intent,
		Stage: "published", Status: "succeeded", CreatedAt: time.Now().UTC(),
	}, &point); err != nil {
		t.Fatalf("settle after publish: %v", err)
	}
	again, err := vmhost.PublishBackupRecoveryPoint(context.Background(), mount, run.PointPath, manifest, map[string]string{"vda.qcow2": diskPath})
	if err != nil || again != publishedDigest {
		t.Fatalf("exact republish must succeed: digest=%q err=%v", again, err)
	}
	catalog, err := listedTestPoints(s)
	if err != nil || len(catalog) != 1 || catalog[0].ID != run.RecoveryPointID {
		t.Fatalf("catalog after settle: %#v err=%v", catalog, err)
	}
}

func TestRestoreAsNewControllerPathReservesMissingRunBeforeSettle(t *testing.T) {
	// Browser restore-as-new via Controller left needs_attention with
	// backup/runs/{id}.json missing after the guest was created.
	s := seedBackupMaster(t)
	mount := t.TempDir()
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-restore")
	if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{
		OperationID: "restore-ctrl-1", Kind: "backup-restore-as-new",
		Restore: &protocol.RestoreAsNewRequest{
			RepositoryID: "repo-1", RecoveryPointID: "point-restore",
			NewVMID: "22222222-2222-4222-8222-222222222222", NewVMName: "restored-ctrl", StorageID: "storage-1", HostID: s.State.HostID,
		},
	}
	if _, err := os.Stat(filepath.Join(s.dir, clusterBackupRunsDir, "restore-ctrl-1.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("want no run file before execute: %v", err)
	}
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatalf("reserve on controller path: %v", err)
	}
	intent, err := backupIntentSHA256(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := SettleClusterBackupRun(s, protocol.BackupRun{
		OperationID: "restore-ctrl-1", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1",
		RepositoryID: "repo-1", RecoveryPointID: "point-restore", NewVMID: cmd.Restore.NewVMID,
		IntentSHA256: intent, Stage: "registered", Status: "succeeded", CreatedAt: time.Now().UTC(),
	}, nil); err != nil {
		t.Fatalf("settle after register must find reserved run: %v", err)
	}
	run, err := loadClusterBackupRun(s, "restore-ctrl-1")
	if err != nil || run.Status != "succeeded" || run.Stage != "registered" {
		t.Fatalf("restored run: %#v err=%v", run, err)
	}
	// Exact retry of reservation is idempotent.
	if err := ensureBackupRunReserved(s, cmd); err != nil {
		t.Fatalf("exact reserve retry: %v", err)
	}
	changed := cmd
	changed.Restore = &protocol.RestoreAsNewRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-restore",
		NewVMID: "33333333-3333-4333-8333-333333333333", NewVMName: "other", StorageID: "storage-1", HostID: s.State.HostID,
	}
	if err := ensureBackupRunReserved(s, changed); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("different input same operation_id: %v", err)
	}
}

func TestBackupAdmissionAdmitsOnlineUEFI(t *testing.T) {
	// A running UEFI guest, with or without a vTPM, is backed up online; its variable store and
	// TPM state are captured with its disks. One accepted backup holds the VM's slot, so each
	// case has its own store.
	for _, tc := range []struct{ name, tpm string }{{"uefi", protocol.TPMNone}, {"uefi-vtpm", protocol.TPM20}} {
		t.Run(tc.name, func(t *testing.T) {
			s := seedBackupMaster(t)
			backupSeedNFSRepo(t, s)
			vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", "host-a")
			vm.Boot.Firmware, vm.Boot.TPM = "uefi", tc.tpm
			writeSnapshotTestVMJournal(t, s, vm)
			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "virsh"), []byte("#!/bin/sh\necho running\n"), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			online := BackupRequest{Command: &protocol.Command{
				OperationID: "backup-u", Kind: "backup-now",
				VM: vm, Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: protocol.BackupCaptureOnline},
			}}
			got := acceptBackupRequest(context.Background(), s, online)
			if got.Err != nil || got.Result == nil || got.Result.Status != "pending" {
				t.Fatalf("running guest was not admitted for online backup: err=%v result=%+v", got.Err, got.Result)
			}
		})
	}
}

func TestBackupIncompleteNeverCataloged(t *testing.T) {
	s := seedBackupMaster(t)
	backupSeedNFSRepo(t, s)
	intent := strings.Repeat("a", 64)
	run := protocol.BackupRun{
		OperationID: "backup-fail", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
		VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: "backup-fail", PointPath: testBackupPointPath("cluster-1", "backup-fail"),
		IntentSHA256: intent, Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC(),
	}
	if _, err := ReserveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	run.Stage, run.Status, run.Error = "failed", "failed", "convert failed"
	if err := SettleClusterBackupRun(s, run, nil); err != nil {
		t.Fatal(err)
	}
	points, err := listedTestPoints(s)
	if err != nil || len(points) != 0 {
		t.Fatalf("failed run must not publish catalog entries: %#v err=%v", points, err)
	}
}

// Snapshot reservation holds clusterPeerMu while sizing the authority replica. Calling
// Membership from ClusterBackupAuthorityRefs re-enters that lock and hangs the Catalog suite.
func TestClusterBackupAuthorityRefsDoesNotReenterPeerLock(t *testing.T) {
	s := seedBackupMaster(t)
	vms, err := loadClusterVMs(s)
	if err != nil {
		t.Fatal(err)
	}
	vms.VMs["vm-1"] = clusterVMRecord{ClusterID: "cluster-1", VMID: "vm-1", HostID: "host-a", State: "stopped", Epoch: 1, Spec: *clusterVMTestSpec("vm-1", "host-a")}
	if err := saveClusterVMs(s, vms); err != nil {
		t.Fatal(err)
	}
	backupSeedNFSRepo(t, s)
	policy := testPolicy()
	policy.NextDispatchAt = time.Time{}
	if _, err := UpsertClusterBackupPolicy(s, policy); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		auth, err := ClusterBackupAuthorityRefs(s)
		if err != nil {
			done <- err
			return
		}
		if auth == nil || len(auth.Policies) != 1 {
			done <- errors.New("expected compact policy refs under peer lock")
			return
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("ClusterBackupAuthorityRefs deadlocked re-entering clusterPeerMu (Membership)")
	}
}

func TestBackupMetadataReceiptBindsExactIntentAcrossRetry(t *testing.T) {
	s := seedBackupMaster(t)
	seedFlowRepository(t, s, "point-1")
	cmd := protocol.Command{OperationID: "protect-1", Kind: "backup-protect", BackupProtect: &protocol.ProtectRecoveryPointRequest{
		RepositoryID: "repo-1", RecoveryPointID: "point-1", Protected: true,
	}}
	first := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if first.Err != nil || first.Result == nil || first.Result.Status != "succeeded" {
		t.Fatalf("first metadata operation: %#v", first)
	}
	if retry := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd}); retry.Err != nil || retry.Result == nil || retry.Result.Status != "succeeded" {
		t.Fatalf("exact retry: %#v", retry)
	}
	changed := cmd
	copyReq := *cmd.BackupProtect
	copyReq.Protected = false
	changed.BackupProtect = &copyReq
	if retry := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &changed}); !errors.Is(retry.Err, ErrBackupConflict) {
		t.Fatalf("changed intent replay: %#v", retry)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil || receipt.Status != "succeeded" || receipt.IntentSHA256 == "" {
		t.Fatalf("durable metadata receipt: %#v err=%v", receipt, err)
	}
}

func TestBackupMetadataInvalidRequestSettlesFailedReceipt(t *testing.T) {
	s := seedBackupMaster(t)
	cmd := protocol.Command{OperationID: "bad-register", Kind: "backup-repository-register"}
	first := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if !errors.Is(first.Err, ErrBackupInvalid) {
		t.Fatalf("invalid request: %#v", first)
	}
	receipt, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
	if err != nil || receipt.Status != "failed" {
		t.Fatalf("invalid request left an unresolved receipt: %#v err=%v", receipt, err)
	}
	retry := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
	if retry.Err != nil || retry.Result == nil || retry.Result.Status != "failed" {
		t.Fatalf("invalid exact retry: %#v", retry)
	}
}

func TestUnknownBackupRecordsRemainReadableWithoutAdmission(t *testing.T) {
	for _, status := range []string{"pending", "needs_attention", "succeeded", "failed"} {
		t.Run(status, func(t *testing.T) {
			s := seedBackupMaster(t)
			run := protocol.BackupRun{OperationID: "retired-operation", Kind: "backup-retired-recovery",
				ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1",
				RecoveryPointID: "point-1", Stage: "reserved", Status: status, CreatedAt: time.Now().UTC()}
			if err := saveClusterBackupRun(s, run); err != nil {
				t.Fatal(err)
			}
			runs, err := listClusterBackupRuns(s)
			if err != nil || len(runs) != 1 || runs[0].Kind != run.Kind || runs[0].Status != status {
				t.Fatalf("unknown persisted history became unreadable or changed: %+v, %v", runs, err)
			}
			run.OperationID, run.Status = "new-unknown-operation", "pending"
			if _, err := ReserveClusterBackupRun(s, run); !errors.Is(err, ErrBackupInvalid) {
				t.Fatalf("new unknown operation was admitted: %v", err)
			}
			if _, err := loadClusterBackupRun(s, run.OperationID); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refused operation left a durable run: %v", err)
			}
		})
	}
}

// The guest agent refusal from the snapshot is final, including on an exact retry.
func TestQuiescedBackupKeepsSnapshotRefusalOnRetry(t *testing.T) {
	lab, cmd := endToEndFixture(t, nil)
	cmd.Backup.Consistency = protocol.BackupCaptureQuiesced
	backupStubTool(t, "virsh", `case "$3" in
domstate) echo running;;
checkpoint-list) echo;;
*) exit 1;;
esac`)
	lab.respond = func(protocol.Command) (protocol.Result, bool) {
		return protocol.Result{Status: "failed", Error: "a quiesced backup needs a responding guest agent in the VM"}, true
	}
	for range 2 {
		result, err := executeBackupNow(t.Context(), lab.s, cmd, time.Now().UTC())
		if err != nil || result.Status != "failed" || !strings.Contains(result.Error, "guest agent") || lab.creates() != 1 {
			t.Fatalf("result %+v err %v after %d attempts", result, err, lab.creates())
		}
	}
	if run, err := loadClusterBackupRun(lab.s, cmd.OperationID); err != nil || run.SnapshotID != "" || len(lab.backupPoints()) != 0 || run.Status != "failed" {
		t.Fatalf("a snapshot was taken before the refusal: run %+v err %v points %+v", run, err, lab.backupPoints())
	}
	if _, err := os.Stat(filepath.Join(lab.s.dir, "backup-staging", cmd.OperationID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("work directory left behind: %v", err)
	}
}

func TestBackupCapacityObservesLocalStagingWithoutCreatingIt(t *testing.T) {
	s := seedBackupMaster(t)
	vm := clusterVMTestSpec("11111111-1111-4111-8111-111111111111", s.State.HostID)
	writeSnapshotTestVMJournalWithDisk(t, s, vm, filepath.Join(s.dir, "disk.qcow2"))
	backupStubTool(t, "virsh", "exit 1")
	handler := statsChannelHandler(http.NotFoundHandler(), s)
	get := func(path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != status {
			t.Fatalf("%s got %d, want %d: %s", path, w.Code, status, w.Body)
		}
		return w
	}
	get("/backup-capacity?vm_id="+vm.ID+"&vm_id=other", 400)
	get("/backup-capacity?vm_id=..%2Fother", 400)
	get("/backup-capacity?vm_id=22222222-2222-4222-8222-222222222222", 409)
	path := "/backup-capacity?vm_id=" + vm.ID
	w := get(path, 200)
	var preview protocol.VMBackupCapacity
	if err := json.Unmarshal(w.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(s.dir, &fs); err != nil {
		t.Fatal(err)
	}
	if free := preview.Staging.AvailableBytes; free == nil || *free > fs.Blocks*uint64(fs.Bsize) ||
		preview.Staging.RequiredBytes == nil || *preview.Staging.RequiredBytes != 0 || preview.Staging.Error != "" {
		t.Fatalf("expected staging filesystem free bytes and zero required, got %s", w.Body)
	}
	if preview.Snapshot.Volumes == nil || len(preview.Snapshot.Volumes) != 0 || preview.Snapshot.Error != "" {
		t.Fatalf("expected an empty shared-LVM volume list, got %s", w.Body)
	}
	if _, err := os.Lstat(filepath.Join(s.dir, "backup-staging")); !os.IsNotExist(err) {
		t.Fatalf("preview changed the staging directory: %v", err)
	}

	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{
		vm.ID: {VMID: vm.ID, ClusterID: s.State.ClusterID, HostID: "host-b", Epoch: 2},
	}}); err != nil {
		t.Fatal(err)
	}
	if body := get(path, 409).Body.String(); strings.Contains(body, "host-b") {
		t.Fatalf("response disclosed the replacement owner: %s", body)
	}
}

// A local release request names only the VM; Core journals it for this host and answers a retry
// of the same request_id with the journaled operation instead of a second one.
func TestReleaseRetainedRequestIsJournaledForThisHostAndIdempotent(t *testing.T) {
	s := seedBackupMaster(t)
	request := func(confirmation string) BackupRequest {
		return BackupRequest{Command: &protocol.Command{OperationID: "release-1", Kind: "vm-release-retained",
			ReleaseRetained: &protocol.VMReleaseRetainedRequest{VMID: "12345678-1234-4234-8234-123456789012", ClusterID: "-", HostID: "-", Confirmation: confirmation}}}
	}
	first := acceptBackupRequest(context.Background(), s, request("guest"))
	if first.Err != nil || first.Result == nil || first.Result.Status != "pending" {
		t.Fatalf("accepted: %+v", first)
	}
	entry := s.State.Journal["release-1"]
	if entry.Command == nil || entry.Command.ReleaseRetained.HostID != s.State.HostID || entry.Command.ReleaseRetained.ClusterID != s.State.ClusterID {
		t.Fatalf("journaled command %+v", entry.Command)
	}
	if again := acceptBackupRequest(context.Background(), s, request("guest")); again.Err != nil || again.Result.Status != "pending" {
		t.Fatalf("retry: %+v", again)
	}
	if changed := acceptBackupRequest(context.Background(), s, request("other")); !errors.Is(changed.Err, ErrBackupConflict) {
		t.Fatalf("changed confirmation under the same request_id: %+v", changed)
	}
}
