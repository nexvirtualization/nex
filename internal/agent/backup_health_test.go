// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestBackupRepositoryHealthTransitionsAndFreshness(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	_, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	probe := func() protocol.BackupRepository {
		t.Helper()
		if err := probeClusterBackupRepositories(context.Background(), s, time.Second); err != nil {
			t.Fatal(err)
		}
		repos, err := ListClusterBackupRepositories(s)
		if err != nil || len(repos) != 1 {
			t.Fatalf("repositories = %v, %v", repos, err)
		}
		return repos[0]
	}
	if repo := probe(); repo.Health.Status != "online" || repo.LastHealthTransition != nil {
		t.Fatalf("initial health = %+v, %+v", repo.Health, repo.LastHealthTransition)
	}
	entries, err := os.ReadDir(mount)
	if err != nil || len(entries) != 0 {
		t.Fatalf("probe left files: %v, %v", entries, err)
	}
	// The destination goes away: the probe cannot write.
	if err := os.Rename(mount, mount+".away"); err != nil {
		t.Fatal(err)
	}
	failed := probe()
	if failed.Health.Status != "offline" || failed.LastHealthTransition == nil || failed.LastHealthTransition.Status != "offline" {
		t.Fatalf("failed health = %+v, %+v", failed.Health, failed.LastHealthTransition)
	}
	if repeat := probe(); repeat.LastHealthTransition.At != failed.LastHealthTransition.At {
		t.Fatalf("repeated failure added transition: %+v", repeat.LastHealthTransition)
	}
	if err := os.Rename(mount+".away", mount); err != nil {
		t.Fatal(err)
	}
	recovered := probe()
	if recovered.Health.Status != "online" || recovered.LastHealthTransition == nil || recovered.LastHealthTransition.Status != "recovered" {
		t.Fatalf("recovered health = %+v, %+v", recovered.Health, recovered.LastHealthTransition)
	}
	authority, err := ClusterBackupAuthorityRefs(s)
	if err != nil || len(authority.Repositories) != 1 || authority.Repositories[0].Health.Status != "" || authority.Repositories[0].LastHealthTransition.Status != "recovered" {
		t.Fatalf("replicated health = %+v, %v", authority, err)
	}
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		t.Fatal(err)
	}
	repo := state.Repositories["repo-1"]
	repo.Health.ObservedAt = time.Now().Add(-backupHealthFreshness - time.Second)
	state.Repositories[repo.ID] = repo
	if err := saveClusterBackupRepositories(s, state); err != nil {
		t.Fatal(err)
	}
	listed, err := ListClusterBackupRepositories(s)
	if err != nil || listed[0].Health.Status != "unknown" || listed[0].LastHealthTransition.Status != "recovered" {
		t.Fatalf("stale health = %+v, %v", listed, err)
	}
}

func TestBackupRepositoryHealthTimeoutDoesNotOverlapProbe(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	_, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	})
	if err != nil {
		t.Fatal(err)
	}
	oldVerify := verifyBackupRepository
	defer func() { verifyBackupRepository = oldVerify }()
	release := make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error {
		calls.Add(1)
		<-release
		return nil
	}
	start := time.Now()
	if err := probeClusterBackupRepositories(context.Background(), s, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timed-out repository probe blocked the scheduler")
	}
	if err := probeClusterBackupRepositories(context.Background(), s, 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("overlapping probes = %d", calls.Load())
	}
	repos, err := ListClusterBackupRepositories(s)
	if err != nil || repos[0].Health.Status != "offline" || repos[0].LastHealthTransition == nil || repos[0].LastHealthTransition.Status != "offline" {
		t.Fatalf("timeout health = %+v, %v", repos, err)
	}
}

func healthTestRepository(t *testing.T) *Store {
	t.Helper()
	s := seedBackupMaster(t)
	backupSeedNFSRepo(t, s)
	return s
}

// A health observation cannot grow the replicated authority, so recording it never
// re-reads every authority record: a record the authority walk rejects does not stop it.
func TestBackupRepositoryHealthSaveDoesNotWalkTheAuthority(t *testing.T) {
	s := healthTestRepository(t)
	if err := os.MkdirAll(orphanCleanupsPath(s), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(orphanCleanupPath(s, "cleanup-bad"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := probeClusterBackupRepositories(context.Background(), s, time.Second); err != nil {
		t.Fatalf("health observation was refused by the authority walk: %v", err)
	}
	repos, err := ListClusterBackupRepositories(s)
	if err != nil || len(repos) != 1 || repos[0].Health.Status != "online" {
		t.Fatalf("health = %+v, %v", repos, err)
	}
}

// Shutting down mid-probe says nothing about the destination, so it is not recorded offline.
func TestBackupProbeCancelledByShutdownIsNotRecordedOffline(t *testing.T) {
	s := healthTestRepository(t)
	oldVerify := verifyBackupRepository
	defer func() { verifyBackupRepository = oldVerify }()
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{})
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error {
		close(started)
		<-release
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- probeClusterBackupRepositories(ctx, s, time.Minute) }()
	<-started
	cancel()
	if err := <-done; err == nil {
		t.Fatal("a cancelled probe pass reported success")
	}
	repos, err := ListClusterBackupRepositories(s)
	if err != nil || len(repos) != 1 || repos[0].Health.Status == "offline" || repos[0].LastHealthTransition != nil {
		t.Fatalf("shutdown was recorded as an outage: %+v, %v", repos, err)
	}
}

func healthTestBackupRun(t *testing.T, s *Store, id, hostID string) protocol.BackupRun {
	t.Helper()
	run := protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindBackupNow, ClusterID: s.State.ClusterID,
		VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: id, PointPath: testBackupPointPath(s.State.ClusterID, id), HostID: hostID, Stage: "reserved", Status: "pending",
		CreatedAt: time.Now().UTC()}
	clusterBackupAuthorityMu.Lock()
	err := saveClusterBackupRun(s, run)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// A published backup is an online sample of its repository: it records the recovery at once
// instead of waiting for the next probe, and leaves fresh online health untouched. A member's
// publication says nothing about the master's own access.
func TestPublishedBackupRecordsItsRepositoryOnline(t *testing.T) {
	s := healthTestRepository(t)
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		t.Fatal(err)
	}
	repo := state.Repositories["repo-1"]
	repo.Health = protocol.BackupRepositoryHealth{Status: "offline", Error: "backup repository health probe failed", ObservedAt: time.Now().UTC().Add(-time.Minute)}
	state.Repositories[repo.ID] = repo
	if err := saveClusterBackupRepositories(s, state); err != nil {
		t.Fatal(err)
	}
	settle := func(id, hostID string) protocol.BackupRepository {
		t.Helper()
		run := healthTestBackupRun(t, s, id, hostID)
		run.Stage, run.Status = "published", "succeeded"
		point := protocol.BackupRecoveryPoint{ID: id, Path: testBackupPointPath(run.ClusterID, id), RepositoryID: "repo-1", ClusterID: run.ClusterID, SourceVMID: run.VMID,
			CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped, ManifestSHA256: strings.Repeat("a", 64)}
		if err := SettleClusterBackupRun(s, run, &point); err != nil {
			t.Fatal(err)
		}
		repo, err := GetClusterBackupRepository(s, "repo-1")
		if err != nil {
			t.Fatal(err)
		}
		return repo
	}
	if member := settle("backup-member", "host-member"); member.Health.Status != "offline" || member.LastHealthTransition != nil {
		t.Fatalf("a member's publication changed master health: %+v, %+v", member.Health, member.LastHealthTransition)
	}
	recovered := settle("backup-1", "")
	if recovered.Health.Status != "online" || recovered.LastHealthTransition == nil || recovered.LastHealthTransition.Status != "recovered" {
		t.Fatalf("published backup did not record recovery: %+v, %+v", recovered.Health, recovered.LastHealthTransition)
	}
	if again := settle("backup-2", s.State.HostID); !again.Health.ObservedAt.Equal(recovered.Health.ObservedAt) {
		t.Fatalf("fresh online health was rewritten: %+v then %+v", recovered.Health, again.Health)
	}
}

// A backup command whose journal outcome becomes failed or needs_attention asks for a health
// pass once, not on every repeat of the same outcome.
func TestFailedBackupJournalOutcomeRequestsHealthPass(t *testing.T) {
	s := seedBackupMaster(t)
	kick := make(chan struct{}, 1)
	backupHealthKicks.Store(s.dir, kick)
	t.Cleanup(func() { backupHealthKicks.Delete(s.dir) })
	cmd := protocol.Command{OperationID: "backup-journal", Kind: protocol.BackupKindBackupNow,
		VM:     &protocol.VMCreateSpec{ID: "vm-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID},
		Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1"}}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "pending"}
	requested := func(status string) bool {
		t.Helper()
		if err := completeBackgroundManagedCommand(s, managedCompletion{result: protocol.Result{OperationID: cmd.OperationID,
			Status: status, Error: "repository read failed", ObservedAt: time.Now().UTC()}, background: true}, nil); err != nil {
			t.Fatal(err)
		}
		select {
		case <-kick:
			return true
		default:
			return false
		}
	}
	if !requested("needs_attention") {
		t.Fatal("needs_attention did not request a health pass")
	}
	if requested("needs_attention") {
		t.Fatal("a repeated needs_attention requested another health pass")
	}
	if !requested("failed") {
		t.Fatal("failure did not request a health pass")
	}
}

// A failed run asks for a health pass at once rather than at the next one-minute interval.
func TestFailedBackupRunStartsAnEarlyHealthPass(t *testing.T) {
	s := healthTestRepository(t)
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	oldVerify := verifyBackupRepository
	defer func() { verifyBackupRepository = oldVerify }()
	probes := make(chan struct{}, 8)
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error {
		select {
		case probes <- struct{}{}:
		default:
		}
		return nil
	}
	worker := &Store{dir: s.dir, State: copyState(s.State)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: time.Hour, ProbeInterval: 100 * time.Millisecond, ProbeTimeout: time.Second})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Core Run stopped with error: %v", err)
		}
	}()
	select {
	case <-probes: // the startup pass
	case <-ctx.Done():
		t.Fatal("startup health pass did not run")
	}
	select {
	case <-probes:
		t.Fatal("a second health pass ran before the interval with nothing failing")
	case <-time.After(200 * time.Millisecond):
	}
	run := healthTestBackupRun(t, worker, "backup-failed", "")
	run.Stage, run.Status, run.Error = "failed", "failed", "capture failed"
	if err := SettleClusterBackupRun(worker, run, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-probes:
	case <-time.After(10 * time.Second):
		t.Fatal("a failed run did not start an early health pass")
	}
}

// A health pass asked for while one runs starts when that one ends, not at the next probe tick:
// the master lists a member's newly reported backup point in that pass.
func TestHealthPassAskedForDuringAPassRunsWhenItEnds(t *testing.T) {
	s := healthTestRepository(t)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	oldVerify := verifyBackupRepository
	defer func() { verifyBackupRepository = oldVerify }()
	probes, release := make(chan struct{}, 8), make(chan struct{})
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error {
		probes <- struct{}{}
		<-release
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: time.Hour, ProbeInterval: time.Hour, ProbeTimeout: time.Minute})
	}()
	defer func() {
		cancel()
		close(release)
		if err := <-done; err != nil {
			t.Errorf("Core Run stopped with error: %v", err)
		}
	}()
	select {
	case <-probes: // the startup pass, held until released
	case <-ctx.Done():
		t.Fatal("startup health pass did not run")
	}
	requestBackupHealthPass(s)
	release <- struct{}{}
	select {
	case <-probes:
	case <-time.After(10 * time.Second):
		t.Fatal("the pass asked for during the startup pass waited for the next probe tick")
	}
}
