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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// chainVM is a shut-off VM with a real disk that one backup job captures to repo-1.
type chainVM struct {
	s       *Store
	backend backupRepositoryStorage
	vm      *protocol.VMCreateSpec
	disk    string
	policy  protocol.BackupPolicy
	runs    int
}

func newChainVM(t *testing.T, s *Store, backend backupRepositoryStorage) *chainVM {
	t.Helper()
	backupRequireTools(t, "qemu-img", "qemu-io", "qemu-nbd")
	c := &chainVM{s: s, backend: backend, vm: clusterVMTestSpec(schedVM1, s.State.HostID), policy: testPolicy()}
	c.disk = stoppedBackupSource(t, s, c.vm)
	c.write(t, "write -P 42 0 4M")
	c.policy.VMIDs = []string{c.vm.ID}
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{c.policy.ID: c.policy}}); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *chainVM) write(t *testing.T, command string) {
	t.Helper()
	backupRunCmd(t, "", "qemu-io", "-c", command, c.disk)
}

// attempt runs the job's next backup and returns its command, recorded run and result.
func (c *chainVM) attempt(t *testing.T) (protocol.Command, protocol.BackupRun, protocol.Result) {
	t.Helper()
	return c.attemptWith(t, t.Context())
}

func (c *chainVM) attemptWith(t *testing.T, ctx context.Context) (protocol.Command, protocol.BackupRun, protocol.Result) {
	t.Helper()
	run, err := buildOccurrenceRun(c.policy, c.vm.ID, c.policy.NextDispatchAt.AddDate(0, 0, c.runs), "reserved", "pending", "")
	if err != nil {
		t.Fatal(err)
	}
	c.runs++
	run, cmd, err := prepareScheduledBackupRun(c.s, run, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ReserveClusterBackupRun(c.s, run); err != nil {
		t.Fatal(err)
	}
	result, err := runTestBackup(t, ctx, c.s, cmd, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if run, err = loadClusterBackupRun(c.s, cmd.OperationID); err != nil {
		t.Fatal(err)
	}
	return cmd, run, result
}

// backup runs the job's next backup, which must publish a point of depth over parent that
// restores to the disk exactly.
func (c *chainVM) backup(t *testing.T, depth int, parent string) protocol.BackupRun {
	t.Helper()
	_, run, result := c.attempt(t)
	if result.Status != "succeeded" {
		t.Fatalf("backup %d: %+v", c.runs, result)
	}
	c.check(t, run, depth, parent)
	return run
}

func (c *chainVM) check(t *testing.T, run protocol.BackupRun, depth int, parent string) {
	t.Helper()
	m, _, err := c.backend.StatPoint(t.Context(), run.PointPath)
	if err != nil {
		t.Fatal(err)
	}
	if m.CBT == nil || m.CBT.Depth != depth || m.CBT.ParentID != parent {
		t.Fatalf("backup %d: want depth %d over %q, got %+v", c.runs, depth, parent, m.CBT)
	}
	if depth > 0 && m.Disks[0].Size >= 2<<20 {
		t.Fatalf("backup %d: the incremental holds %d bytes", c.runs, m.Disks[0].Size)
	}
	src, err := stageRestorePoint(t.Context(), c.backend, run.PointPath, t.TempDir(), m)
	if err != nil {
		t.Fatal(err)
	}
	backupRunCmd(t, "", "qemu-img", "compare", c.disk, filepath.Join(src.Dir, src.Disks[0].Filename))
}

// indexed lists the points this host keeps a block index or bitmap record of.
func (c *chainVM) indexed(t *testing.T) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(c.s.dir, vmhost.JournalDir, c.vm.ID+".backup-index", "*", "*"))
	if err != nil {
		t.Fatal(err)
	}
	points := []string{}
	for _, dir := range dirs {
		points = append(points, filepath.Base(dir))
	}
	slices.Sort(points)
	return points
}

func (c *chainVM) requireIndexed(t *testing.T, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := c.indexed(t); !slices.Equal(got, want) {
		t.Fatalf("block indexes of %v are kept, want %v", got, want)
	}
}

// An unreadable parent chain fails the run before capture to avoid an unpublishable
// incremental. Resume the chain when readable, or start a full backup after
// backupParentUnreadLimit failures so an unreadable chain can't block backups indefinitely.
func TestUnreadableChainFailsTheRunThenContinues(t *testing.T) {
	s := seedBackupMaster(t)
	fake := &fakeS3{objects: map[string][]byte{}}
	server := httptest.NewTLSServer(fake)
	t.Cleanup(server.Close)
	previous := newBackupS3Client
	newBackupS3Client = func(options s3.Options) *s3.Client {
		options.HTTPClient = server.Client()
		return s3.New(options)
	}
	t.Cleanup(func() { newBackupS3Client = previous })
	receipt, err := saveCredentialHandoff(s, testBackupCredentialHandoff(s, "credential-1"))
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Test", SiteName: "site", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: server.URL, Bucket: "backups", Prefix: "cluster-1"}, CredentialRef: receipt.Receipt}
	backupSaveRepos(t, s, repo)
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		t.Fatal(err)
	}
	proofKey := backend.(*s3BackupStorage).multipartProofKey()
	s3MultipartProof.Delete(proofKey)
	t.Cleanup(func() { s3MultipartProof.Delete(proofKey) })

	c := newChainVM(t, s, backend)
	root := c.backup(t, 0, "")
	first := c.backup(t, 1, root.RecoveryPointID)
	deny := func(key string) {
		fake.mu.Lock()
		fake.denyGet = key
		fake.mu.Unlock()
	}
	rootManifest := backend.(*s3BackupStorage).pointKey(root.PointPath, "manifest.json")
	refused := func() {
		t.Helper()
		_, run, result := c.attempt(t)
		if result.Status != "failed" || run.Status != "failed" || !strings.Contains(run.Error, "AccessDenied") {
			t.Fatalf("a run over an unreadable chain: %+v, run %s %q", result, run.Status, run.Error)
		}
		fake.mu.Lock()
		defer fake.mu.Unlock()
		for key := range fake.objects {
			if strings.Contains(key, run.RecoveryPointID) {
				t.Fatalf("the failed run wrote %s", key)
			}
		}
		c.requireIndexed(t, first.RecoveryPointID)
	}

	c.write(t, "write -P 7 5M 64k")
	deny(rootManifest)
	refused()
	deny("")
	second := c.backup(t, 2, first.RecoveryPointID)

	first = second
	c.write(t, "write -P 8 6M 64k")
	deny(rootManifest)
	for range backupParentUnreadLimit {
		refused()
	}
	full := c.backup(t, 0, "")
	c.write(t, "write -P 9 7M 64k")
	c.backup(t, 1, full.RecoveryPointID)
}

// Clean up the failed run's block index, bitmap records and stop bitmap.
// Preserve other jobs' records and the parent so the next backup can continue the chain.
func TestFailedBackupsLeaveNoBlockIndex(t *testing.T) {
	s := seedBackupMaster(t)
	_, backend := testNFSCBTBackend(t, s)
	c := newChainVM(t, s, backend)
	parent := c.backup(t, 0, "")
	other := filepath.Join(s.dir, vmhost.JournalDir, c.vm.ID+".backup-index", "0123456789abcdef", "other-job-point")
	if err := os.MkdirAll(other, 0700); err != nil {
		t.Fatal(err)
	}
	// A failed restore names the point it read, which is still the parent.
	restore := parent
	restore.OperationID, restore.Kind, restore.Status, restore.Stage = "failed-restore", protocol.BackupKindRestoreReplace, "failed", "failed"
	if err := saveClusterBackupRun(s, restore); err != nil {
		t.Fatal(err)
	}
	c.write(t, "write -P 7 5M 64k")
	previous := publishFilesystemBackupPoint
	publishFilesystemBackupPoint = func(context.Context, string, string, protocol.BackupManifest, map[string]string, ...vmhost.BackupStream) (string, error) {
		return "", errors.New("no space left on the repository")
	}
	t.Cleanup(func() { publishFilesystemBackupPoint = previous })
	for range 3 {
		if _, run, result := c.attempt(t); result.Status != "failed" || run.Status != "failed" {
			t.Fatalf("a backup that could not be saved: %+v, run %s", result, run.Status)
		}
		c.requireIndexed(t, parent.RecoveryPointID, "other-job-point")
	}
	publishFilesystemBackupPoint = previous
	next := c.backup(t, 1, parent.RecoveryPointID)
	if got := c.indexed(t); !slices.Contains(got, next.RecoveryPointID) || slices.Contains(got, parent.RecoveryPointID) {
		t.Fatalf("block indexes after a success: %v", got)
	}
}

// Failure on the second disk must also clear the first disk's index.
func TestFailedDiskCaptureLeavesNoBlockIndex(t *testing.T) {
	s := seedBackupMaster(t)
	_, backend := testNFSCBTBackend(t, s)
	c := newChainVM(t, s, backend)
	c.vm.Disks = append(c.vm.Disks, protocol.VMDisk{StorageID: "repo-1", Name: "data", SizeGiB: 1, Bus: "virtio", BootOrder: 2})
	data := filepath.Join(t.TempDir(), "data.qcow2")
	backupRunCmd(t, "", "qemu-img", "create", "-f", "qcow2", data, "1G")
	raw, err := json.Marshal(map[string]any{
		"command": protocol.Command{OperationID: "create-1", Kind: "vm-create", VM: c.vm},
		"result":  protocol.Result{OperationID: "create-1", Status: "succeeded"},
		"stage":   "defined", "disks": []string{c.disk, data}, "targets": []string{"vda", "vdb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dir, vmhost.JournalDir, "create-1.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	parent := c.backup(t, 0, "")
	c.write(t, "write -P 7 5M 64k")
	if err := os.Rename(data, data+".away"); err != nil {
		t.Fatal(err)
	}
	if _, _, result := c.attempt(t); result.Status != "failed" {
		t.Fatalf("a backup without its second disk: %+v", result)
	}
	c.requireIndexed(t, parent.RecoveryPointID)
	if err := os.Rename(data+".away", data); err != nil {
		t.Fatal(err)
	}
	c.backup(t, 1, parent.RecoveryPointID)
}

// While it is not known whether a backup was saved, its index stays: it may settle as the next
// parent. It goes only once the run settles as failed.
func TestUncertainPublicationKeepsItsBlockIndex(t *testing.T) {
	for _, saved := range []bool{true, false} {
		t.Run(map[bool]string{true: "saved", false: "not saved"}[saved], func(t *testing.T) {
			s := seedBackupMaster(t)
			repo, backend := testNFSCBTBackend(t, s)
			c := newChainVM(t, s, backend)
			parent := c.backup(t, 0, "")
			c.write(t, "write -P 7 5M 64k")
			previous := publishFilesystemBackupPoint
			publishFilesystemBackupPoint = func(ctx context.Context, root, pointPath string, m protocol.BackupManifest, files map[string]string, streams ...vmhost.BackupStream) (string, error) {
				if saved {
					if _, err := previous(ctx, root, pointPath, m, files, streams...); err != nil {
						return "", err
					}
				} else if err := streams[0].Capture(ctx, discardBackupImage{}); err != nil {
					t.Fatal(err)
				}
				testBackupMounts.Delete(repo.MountPath)
				return "", vmhost.ErrBackupPublishUncertain
			}
			t.Cleanup(func() { publishFilesystemBackupPoint = previous })
			cmd, run, result := c.attempt(t)
			if result.Status != "needs_attention" || run.Status != "needs_attention" {
				t.Fatalf("an uncertain save: %+v, run %s", result, run.Status)
			}
			removeFailedBackupIndexes(s)
			c.requireIndexed(t, parent.RecoveryPointID, run.RecoveryPointID)

			publishFilesystemBackupPoint = previous
			testBackupMounts.Store(repo.MountPath, true)
			result = reconcilePublishedBackupNow(t.Context(), s, cmd, result.Error, time.Now().UTC())
			if saved {
				if result.Status != "succeeded" {
					t.Fatalf("a saved backup settled %+v", result)
				}
				c.requireIndexed(t, run.RecoveryPointID)
				c.check(t, run, 1, parent.RecoveryPointID)
				c.write(t, "write -P 8 6M 64k")
				c.backup(t, 2, run.RecoveryPointID)
				return
			}
			if result.Status != "failed" {
				t.Fatalf("a backup that was not saved settled %+v", result)
			}
			c.requireIndexed(t, parent.RecoveryPointID)
			c.backup(t, 1, parent.RecoveryPointID)
		})
	}
}

// Core can stop between recording a failure and removing the index, so its start removes the
// indexes of every failed run and keeps those of the rest.
func TestStartRemovesFailedBlockIndexes(t *testing.T) {
	s := seedBackupMaster(t)
	engineDir := filepath.Join(s.dir, vmhost.JournalDir)
	c := &chainVM{s: s, vm: &protocol.VMCreateSpec{ID: "vm-1"}}
	for _, status := range []string{"failed", "needs_attention", "pending", "succeeded"} {
		id := "point-" + strings.ReplaceAll(status, "_", "-")
		run := *testCBTRun("repo-1")
		run.OperationID, run.Kind, run.HostID = "op-"+id, protocol.BackupKindBackupNow, s.State.HostID
		run.RecoveryPointID, run.PointPath = id, testCBTFolder+"/"+id
		run.Status, run.Stage, run.CreatedAt = status, "publication", time.Now().UTC()
		if status == "succeeded" {
			run.ManifestSHA256 = strings.Repeat("a", 64)
		}
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(engineDir, "vm-1.backup-index", clusterBackupHash([]byte(backupCBTScope(run)))[:16], id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := Run(ctx, s, RunConfig{Heartbeat: time.Second, ProbeInterval: time.Second, ProbeTimeout: time.Second}); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	c.requireIndexed(t, "point-needs-attention", "point-pending", "point-succeeded")
}

type discardBackupImage struct{}

func (discardBackupImage) WriteAt(data []byte, _ int64) (int, error) { return len(data), nil }

func TestStoppedBackupReportsProgress(t *testing.T) {
	s := seedBackupMaster(t)
	_, backend := testNFSCBTBackend(t, s)
	c := newChainVM(t, s, backend)
	real, err := exec.LookPath("qemu-img")
	if err != nil {
		t.Fatal(err)
	}
	// The copy waits until the test has looked at the progress it reports.
	dir := t.TempDir()
	shim := "#!/bin/sh\nif [ \"$1\" = check ]; then touch " + dir + "/copying; while [ ! -e " + dir + "/go ]; do sleep 0.02; done; fi\nexec " + real + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, "qemu-img"), []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	progress := vmhost.NewTransferProgress("backup-1")
	sampled := make(chan protocol.BackupProgress, 1)
	go func() {
		for {
			if _, err := os.Stat(filepath.Join(dir, "copying")); err == nil || t.Context().Err() != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		got, _ := progress.Snapshot()
		sampled <- got
		_ = os.WriteFile(filepath.Join(dir, "go"), nil, 0600)
	}()
	if _, run, result := c.attemptWith(t, vmhost.WithTransferProgress(t.Context(), progress)); result.Status != "succeeded" || run.FullReason == "" {
		t.Fatalf("backup = %+v, %+v", result, run)
	}
	if got := <-sampled; got.Valid() != nil || got.Phase != protocol.BackupProgressCapture || got.Percent < 1 || got.TotalBytes == 0 {
		t.Fatalf("while copying = %+v", got)
	}
	if got, _ := progress.Snapshot(); got.Phase != protocol.BackupProgressVerify || got.Percent != 99 {
		t.Fatalf("once saved = %+v", got)
	}
}
