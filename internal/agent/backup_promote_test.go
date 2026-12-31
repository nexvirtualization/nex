// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func setTestPromotionBackupMount(t *testing.T, mount string) {
	t.Helper()
	testBackupMounts.Store(mount, true)
	t.Cleanup(func() { testBackupMounts.Delete(mount) })
	previous := prepareBackupRepositoryNative
	prepareBackupRepositoryNative = func(_ context.Context, repo protocol.BackupRepository) (protocol.BackupRepository, error) {
		identity := &protocol.NFSStorageIdentity{Server: repo.Source.Server, Export: repo.Source.Export, FilesystemID: "test-nfs"}
		if repo.Identity != nil && *repo.Identity != *identity {
			return protocol.BackupRepository{}, ErrBackupUnavailable
		}
		repo.MountPath = mount
		repo.Identity = identity
		return repo, nil
	}
	t.Cleanup(func() { prepareBackupRepositoryNative = previous })
}

func seedPromotionBackupVM(t *testing.T, master *Store) {
	t.Helper()
	vm := protocol.VMCreateSpec{
		ID: "vm-1", ClusterID: master.State.ClusterID, HostID: master.State.HostID, Name: "guest", GuestOS: "linux",
		CPU: protocol.VMCPU{Count: 1, Model: "host-passthrough"}, Memory: protocol.VMMemory{Mode: "dedicated", SizeMiB: 512},
		Disks: []protocol.VMDisk{{StorageID: "repo-1", Name: "system", SizeGiB: 1, Bus: "virtio", BootOrder: 2}},
		NICs:  []protocol.VMNIC{{NetworkID: "net-1", Model: "virtio"}}, Boot: protocol.VMBoot{Firmware: "uefi", MediaBootOrder: 1},
	}
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: vm}}}); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptEmptyBackupAuthorityRemovesStaleRecords(t *testing.T) {
	s := seedBackupMaster(t)
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{"pol-1": testPolicy()}}); err != nil {
		t.Fatal(err)
	}
	root, rollback, release, err := stageClusterBackupAuthorityActivation(s, nil, 1)
	if err != nil || rollback == nil {
		t.Fatalf("stage empty authority: rollback=%v err=%v", rollback != nil, err)
	}
	defer release()
	peer := peerState(t, s)
	peer.BackupActiveRoot = root
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	policies, err := ListClusterBackupPolicies(s)
	if err != nil || len(policies) != 0 {
		t.Fatalf("stale policies survived empty authority: %v %v", policies, err)
	}
}

// Fence-verified promotion must materialize durable backup repositories, policies,
// retained runs and catalog index from the signed authority replica (Campaign B gap).
func TestClusterPromotionRetainsBackupAuthority(t *testing.T) {
	lab := promotionLab(t, 1)
	master, candidate := lab.host("master-1"), lab.host("member-1")
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	seedPromotionBackupVM(t, master)
	if _, err := upsertTestBackupRepository(master, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1")
	policy := testPolicy()
	policy.NextDispatchAt = time.Time{}
	if _, err := UpsertClusterBackupPolicy(master, policy); err != nil {
		t.Fatal(err)
	}
	observed := time.Now().UTC()
	if _, err := ReserveClusterBackupRun(master, protocol.BackupRun{
		OperationID: "run-1", Kind: protocol.BackupKindScheduled, ClusterID: "cluster-1",
		VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: "point-1", PointPath: testBackupPointPath("cluster-1", "point-1"), PolicyID: "pol-1", ScheduleID: "sch-1",
		OccurrenceID: "bso-aaaaaaaaaaaaaa", IntentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Stage: "reserved", Status: "pending", CreatedAt: observed,
	}); err != nil {
		t.Fatal(err)
	}
	if err := SettleClusterBackupRun(master, protocol.BackupRun{
		OperationID: "run-1", Kind: protocol.BackupKindScheduled, ClusterID: "cluster-1",
		VMID: "vm-1", RepositoryID: "repo-1", PolicyID: "pol-1", ScheduleID: "sch-1",
		OccurrenceID: "bso-aaaaaaaaaaaaaa", RecoveryPointID: "point-1", PointPath: testBackupPointPath("cluster-1", "point-1"),
		IntentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Stage:        "published", Status: "succeeded", CreatedAt: observed, UpdatedAt: observed,
	}, &protocol.BackupRecoveryPoint{
		ID: "point-1", Path: testBackupPointPath("cluster-1", "point-1"), RepositoryID: "repo-1", ClusterID: "cluster-1", SourceVMID: "vm-1",
		CapturedAt: observed, Consistency: protocol.BackupCaptureStopped,
		ManifestSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}); err != nil {
		t.Fatal(err)
	}

	pushReplicas(t, master)
	stored, err := loadClusterReplica(candidate)
	if err != nil || stored == nil || stored.Replica.BackupManifest == nil {
		t.Fatalf("candidate replica missing backup authority: %#v err=%v", stored, err)
	}
	auth, err := loadClusterBackupAuthorityPages(candidate, stored.Replica.BackupManifest)
	if err != nil {
		t.Fatal(err)
	}
	if len(auth.Definitions) != 1 || auth.Definitions[0].ID != "pol-1" ||
		len(auth.History) != 1 || auth.History[0].OperationID != "run-1" ||
		len(auth.Repositories) != 1 || auth.Repositories[0].ID != "repo-1" {
		t.Fatalf("replica backup authority incomplete: %#v", auth)
	}

	before := peerState(t, master).Membership
	lab.powerOff("master-1")
	result := ExecuteClusterPromotion(context.Background(), candidate, promoteCommand("op-backup-promote", "member-1"))
	if result.Status != "succeeded" {
		t.Fatalf("promotion = %#v", result)
	}
	requirePromoted(t, lab, candidate, before)

	policies, err := ListClusterBackupPolicies(candidate)
	if err != nil || len(policies) != 1 || policies[0].ID != "pol-1" || policies[0].ScheduleID != "sch-1" {
		t.Fatalf("promoted master policies: %#v err=%v", policies, err)
	}
	repos, err := ListClusterBackupRepositories(candidate)
	if err != nil || len(repos) != 1 || repos[0].ID != "repo-1" || repos[0].MountPath != mount {
		t.Fatalf("promoted master repositories: %#v err=%v", repos, err)
	}
	runs, err := listClusterBackupRuns(candidate)
	if err != nil || len(runs) != 1 || runs[0].OperationID != "run-1" || runs[0].Status != "succeeded" {
		t.Fatalf("promoted master runs: %#v err=%v", runs, err)
	}
	listing, err := candidate.refreshBackupListing(context.Background(), "repo-1")
	if err != nil || len(listing.Points) != 1 || listing.Points[0].ID != "point-1" {
		t.Fatalf("promoted master listing: %#v err=%v", listing, err)
	}
	if _, err := TestClusterBackupRepositoryAccess(candidate, "repo-1"); err != nil {
		t.Fatalf("backup ops must be available after promote: %v", err)
	}
}

func TestAdoptClusterBackupAuthorityAndListFromMount(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-rebuild")
	auth := &protocol.ClusterBackupAuthority{
		Repositories: []protocol.BackupRepository{{
			ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
			Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
			Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export/backups", FilesystemID: "test-nfs"},
		}},
		Definitions: []protocol.BackupPolicy{testPolicy()},
	}
	if err := auth.Valid(); err != nil {
		t.Fatal(err)
	}
	root, rollback, release, err := stageClusterBackupAuthorityActivation(s, auth, 1)
	if err != nil || rollback == nil {
		t.Fatalf("stage: rollback=%v err=%v", rollback != nil, err)
	}
	defer release()
	peer := peerState(t, s)
	previousRoot := peer.BackupActiveRoot
	peer.BackupActiveRoot = root
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	release()
	listing, err := s.refreshBackupListing(context.Background(), "repo-1")
	if err != nil || len(listing.Points) != 1 || listing.Points[0].ID != "point-rebuild" {
		t.Fatalf("listing after adopt: %#v err=%v", listing, err)
	}
	policies, err := ListClusterBackupPolicies(s)
	if err != nil || len(policies) != 1 || policies[0].ID != "pol-1" {
		t.Fatalf("policies after adopt: %#v err=%v", policies, err)
	}
	peer.BackupActiveRoot = previousRoot
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	rollback()
	if policies, err := loadClusterBackupPolicies(s); err != nil || len(policies.Policies) != 0 {
		t.Fatalf("rollback policies: %#v err=%v", policies, err)
	}
	if _, err := os.Stat(testBackupPointDir(mount, "cluster-1", "point-rebuild")); err != nil {
		t.Fatalf("NFS payload must survive rollback: %v", err)
	}
}

// Staging adopts an unreachable repository as offline and still stages a reachable peer.
func TestStageActivationContinuesPastUnreachableRepository(t *testing.T) {
	s := seedBackupMaster(t)
	okMount := t.TempDir()
	setTestPromotionBackupMount(t, okMount)
	previous := prepareBackupRepositoryNative
	t.Cleanup(func() { prepareBackupRepositoryNative = previous })
	prepareBackupRepositoryNative = func(_ context.Context, repo protocol.BackupRepository) (protocol.BackupRepository, error) {
		if repo.ID == "repo-bad" {
			return protocol.BackupRepository{}, ErrBackupUnavailable
		}
		identity := &protocol.NFSStorageIdentity{Server: repo.Source.Server, Export: repo.Source.Export, FilesystemID: "test-nfs"}
		repo.MountPath = okMount
		repo.Identity = identity
		return repo, nil
	}
	ok := protocol.BackupRepository{ID: "repo-ok", ClusterID: "cluster-1", Name: "OK", Kind: protocol.BackupRepoKindNFS,
		Source:   protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/ok"},
		Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export/ok", FilesystemID: "test-nfs"}}
	bad := protocol.BackupRepository{ID: "repo-bad", ClusterID: "cluster-1", Name: "Bad", Kind: protocol.BackupRepoKindNFS,
		Source:   protocol.NFSStorageSource{Server: "nfs.down.test", Export: "/export/bad"},
		Identity: &protocol.NFSStorageIdentity{Server: "nfs.down.test", Export: "/export/bad", FilesystemID: "test-nfs-bad"}}
	root, _, release, err := stageClusterBackupAuthorityActivation(s, &protocol.ClusterBackupAuthority{Repositories: []protocol.BackupRepository{ok, bad}}, 4)
	if err != nil {
		t.Fatalf("one unreachable repository blocked staging: %v", err)
	}
	defer release()
	adopted, err := loadClusterBackupRepositories(&Store{dir: filepath.Join(s.dir, root)})
	if err != nil {
		t.Fatal(err)
	}
	if got := adopted.Repositories[bad.ID]; got.Access.Status != "failed" || got.Health.Status != "offline" || got.MountPath != "" {
		t.Fatalf("unreachable repository not offline: %+v", got)
	}
	if got := adopted.Repositories[ok.ID]; got.MountPath == "" || got.Access.Status == "failed" {
		t.Fatalf("reachable repository was not staged: %+v", got)
	}
}

// A takeover leaves in-flight runs needs_attention with no journal on the new master. A
// published manifest settles them; without one they fail only when the executor is confirmed off.
func TestAdoptedNeedsAttentionBackupRunsReconcile(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	setTestPromotionBackupMount(t, mount)
	if _, err := upsertTestBackupRepository(s, protocol.BackupRepository{
		ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}, MountPath: mount,
	}); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "run-published", "vm-1")
	intentOf := func(requested, policyID string) string {
		intent, err := backupIntentSHA256(protocol.Command{Kind: protocol.BackupKindBackupNow, VM: &protocol.VMCreateSpec{ID: "vm-1"},
			Backup: &protocol.BackupNowRequest{RepositoryID: "repo-1", Consistency: requested, PolicyID: policyID}})
		if err != nil {
			t.Fatal(err)
		}
		return intent
	}
	// A manual Back up now run records no capture mode, only the digest of what was requested: nothing
	// when the API omitted it, or the explicit mode the console sent. Its published point settles it,
	// whatever the point's own mode is (an online request for a VM that was off captured it stopped).
	manual := []struct{ id, requested, captured string }{
		{"run-manual-crash", protocol.BackupCaptureOnline, protocol.BackupCaptureOnline},
		{"run-manual-quiesced", protocol.BackupCaptureQuiesced, protocol.BackupCaptureQuiesced},
		{"run-manual-omitted", "", protocol.BackupCaptureStopped},
		{"run-manual-online-off", protocol.BackupCaptureOnline, protocol.BackupCaptureStopped},
		{"run-auto-crash", protocol.BackupCaptureAuto, protocol.BackupCaptureOnline},
		{"run-auto-quiesced", protocol.BackupCaptureAuto, protocol.BackupCaptureQuiesced},
		{"run-auto-stopped", protocol.BackupCaptureAuto, protocol.BackupCaptureStopped},
		{"run-omitted-crash", "", protocol.BackupCaptureOnline},
		{"run-omitted-quiesced", "", protocol.BackupCaptureQuiesced},
		// No point was published and the executor is confirmed off: the run fails.
		{"run-manual-explicit-fenced", protocol.BackupCaptureStopped, ""},
		{"run-manual-omitted-fenced", "", ""},
		{"run-manual-crash-fenced", protocol.BackupCaptureOnline, ""},
	}
	for _, m := range manual {
		if m.captured != "" {
			seedPublishedPointCaptured(t, mount, testBackupPointPath("cluster-1", m.id), "repo-1", "cluster-1", "vm-1", m.captured)
		}
		if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: m.id, Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
			VMID: "vm-1", HostID: "old-master", RepositoryID: "repo-1", RecoveryPointID: m.id, PointPath: testBackupPointPath("cluster-1", m.id), IntentSHA256: intentOf(m.requested, ""),
			Stage: "publication", Status: "needs_attention", Error: backupAuthorityMovedError, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	// A run whose recorded digest matches no consistency it could have asked for is left alone.
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "run-manual-foreign", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1",
		VMID: "vm-1", HostID: "old-master", RepositoryID: "repo-1", RecoveryPointID: "run-manual-foreign", PointPath: testBackupPointPath("cluster-1", "run-manual-foreign"), IntentSHA256: strings.Repeat("a", 64),
		Stage: "publication", Status: "needs_attention", Error: backupAuthorityMovedError, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	for id, host := range map[string]string{"run-published": "old-master", "run-fenced": "old-master", "run-unknown": "other-host"} {
		if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: id, Kind: protocol.BackupKindScheduled, ClusterID: "cluster-1",
			VMID: "vm-1", HostID: host, RepositoryID: "repo-1", RecoveryPointID: id, PointPath: testBackupPointPath("cluster-1", id), PolicyID: policy.ID, IntentSHA256: intentOf("", policy.ID),
			Stage: "publication", Status: "needs_attention", Error: backupAuthorityMovedError, CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	clusterVMMu.Lock()
	err := recordClusterHostsPoweredOffLocked(s, []string{"old-master"})
	clusterVMMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // The second pass must change nothing.
		reconcileAdoptedBackupRuns(context.Background(), s)
	}
	status := func(id string) string {
		run, err := loadClusterBackupRun(s, id)
		if err != nil {
			t.Fatal(err)
		}
		return run.Status
	}
	if got := status("run-published"); got != "succeeded" {
		t.Fatalf("published run = %s", got)
	}
	for _, m := range manual {
		want := "succeeded"
		if m.captured == "" {
			want = "failed"
		}
		if got := status(m.id); got != want {
			t.Fatalf("%s = %s, want %s", m.id, got, want)
		}
	}
	if got := status("run-manual-foreign"); got != "needs_attention" {
		t.Fatalf("run whose request cannot be recovered = %s", got)
	}
	if got := status("run-fenced"); got != "failed" {
		t.Fatalf("run of a powered-off executor with no manifest = %s", got)
	}
	if got := status("run-unknown"); got != "needs_attention" {
		t.Fatalf("run of an executor not known to be stopped = %s", got)
	}
	catalog, err := listedTestPoints(s)
	if err != nil {
		t.Fatal(err)
	}
	captured := map[string]string{"run-published": protocol.BackupCaptureStopped}
	for _, m := range manual {
		if m.captured != "" {
			captured[m.id] = m.captured
		}
	}
	for _, point := range catalog {
		if want, exists := captured[point.ID]; !exists || want != point.Consistency {
			t.Fatalf("unexpected catalog point or consistency: %+v", point)
		}
		delete(captured, point.ID)
	}
	if len(captured) != 0 {
		t.Fatalf("published points missing from adopted catalog: %v", captured)
	}
	// Only the unknown run still blocks the job; once it is settled the job can be deleted.
	if err := deleteClusterBackupPolicy(s, protocol.DeleteBackupPolicyRequest{PolicyID: policy.ID, Confirmation: policy.Name}); err == nil {
		t.Fatal("a run of unknown outcome did not block deleting its job")
	}
	unknown, _ := loadClusterBackupRun(s, "run-unknown")
	unknown.Status = "failed"
	if err := saveClusterBackupRun(s, unknown); err != nil {
		t.Fatal(err)
	}
	if err := deleteClusterBackupPolicy(s, protocol.DeleteBackupPolicyRequest{PolicyID: policy.ID, Confirmation: policy.Name}); err != nil {
		t.Fatalf("settled runs still block deleting the job: %v", err)
	}
}

// The old master's planned-change command returns before the new master answers, so its
// journal receipt settles once the durable cluster membership shows the target as master AND this
// host's finished source record is for the same operation. A record that is gone or replaced
// leaves the receipt needing attention: it never reports success it cannot prove.
func TestPlannedMasterChangeReceiptSettlesFromMembership(t *testing.T) {
	s := seedBackupMaster(t)
	// host-a leads the cluster. The change to host-b has not happened yet.
	cmd := protocol.Command{OperationID: "op-change", Kind: "cluster-transfer",
		Cluster: &protocol.ClusterCommand{Action: "master-change", MemberHostID: "host-b"}}
	s.State.Journal = map[string]JournalEntry{"op-change": {Command: &cmd, Status: "needs_attention", Error: "not confirmed"}}
	reconcileClusterPromotionJournal(s)
	if entry := s.State.Journal["op-change"]; entry.Status != "needs_attention" {
		t.Fatalf("settled before the master changed: %+v", entry)
	}
	// host-a now leads and holds the finished source record: the state a demoted old master
	// reads after the change.
	cmd.Cluster = &protocol.ClusterCommand{Action: "master-change", MemberHostID: "host-a"}
	if err := saveClusterTransfer(s, &clusterTransferRecord{OperationID: "op-change", Action: "promote", Role: "source", TargetHostID: "host-a", Stage: "done", Status: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	reconcileClusterPromotionJournal(s)
	entry := s.State.Journal["op-change"]
	if entry.Status != "succeeded" || entry.Error != "" || entry.Acknowledged {
		t.Fatalf("receipt = %+v", entry)
	}
	// Settled once: a second pass leaves the entry alone.
	reconcileClusterPromotionJournal(s)
	if s.State.Journal["op-change"] != entry {
		t.Fatalf("receipt changed on a second pass")
	}
}

// An earlier unresolved change to the same target must not settle because the target became
// master through some other operation.
func TestMasterChangeReceiptIgnoresAnotherOperationsPromotion(t *testing.T) {
	s := seedBackupMaster(t)
	if err := saveClusterTransfer(s, &clusterTransferRecord{OperationID: "op-new", Action: "promote", Role: "source", TargetHostID: "host-a", Stage: "done", Status: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "op-old", Kind: "cluster-transfer",
		Cluster: &protocol.ClusterCommand{Action: "master-change", MemberHostID: "host-a"}}
	s.State.Journal = map[string]JournalEntry{"op-old": {Command: &cmd, Status: "needs_attention", Error: "not confirmed"}}
	for range 2 {
		reconcileClusterPromotionJournal(s)
		if entry := s.State.Journal["op-old"]; entry.Status != "needs_attention" || !strings.Contains(entry.Error, "another operation") {
			t.Fatalf("receipt = %+v", entry)
		}
	}
}

// An NFS repository adopted while unreachable is mounted by the next probe once it answers.
func TestProbeRemountsRepositoryAdoptedOffline(t *testing.T) {
	s := seedBackupMaster(t)
	mount := t.TempDir()
	previous := prepareBackupRepositoryNative
	t.Cleanup(func() { prepareBackupRepositoryNative = previous })
	prepareBackupRepositoryNative = func(_ context.Context, repo protocol.BackupRepository) (protocol.BackupRepository, error) {
		repo.MountPath = mount
		return repo, nil
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source:   protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"},
		Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/export/backups", FilesystemID: "test-nfs"}}
	backupSaveRepos(t, s, repo)
	if err := probeClusterBackupRepositories(context.Background(), s, time.Second); err != nil {
		t.Fatal(err)
	}
	if got, err := GetClusterBackupRepository(s, repo.ID); err != nil || got.MountPath != mount {
		t.Fatalf("repository after probe = %+v, %v", got, err)
	}
}

// An orphan-cleanup record is part of the signed authority, so the new master still answers
// for an operation the old master ran.
func TestOrphanCleanupRecordTravelsWithAuthority(t *testing.T) {
	master := seedBackupMaster(t)
	record := protocol.BackupOrphanCleanup{
		OperationID: "orph-1", Status: "succeeded", UpdatedAt: time.Now().UTC(),
		Repository: &protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: protocol.BackupRepoKindNFS,
			Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}},
		Request: protocol.OrphanCleanupRequest{
			RepositoryID: "repo-1", VMIDs: []string{"vm-gone"}, Confirmation: "delete 1 backups", RecoveryPoints: 1,
		},
		Points: []protocol.BackupOrphanPointResult{
			{RecoveryPointID: "point-1", Path: testBackupPointPath("cluster-1", "point-1"), ClusterID: "cluster-1", ManifestSHA256: strings.Repeat("a", 64), VMID: "vm-gone", Status: "deleted"},
		},
	}
	if err := saveOrphanCleanup(master, record); err != nil {
		t.Fatal(err)
	}
	manifest, err := stageClusterBackupAuthorityFromStore(master)
	if err != nil || manifest == nil || manifest.OrphanCleanups != 1 {
		t.Fatalf("manifest = %+v, %v", manifest, err)
	}
	root, _, release, err := stageClusterBackupAuthorityActivationPages(master, manifest, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	got, err := loadOrphanCleanup(&Store{dir: filepath.Join(master.dir, root)}, "orph-1")
	if err != nil || got.Status != "succeeded" {
		t.Fatalf("cleanup on the new master = %+v, %v", got, err)
	}
}

// A stale pending receipt or a journal entry whose durable record already ended must not pin
// the cluster, but fresh pending work still does.
func TestStaleBackupOperationsDoNotBlockMasterChange(t *testing.T) {
	s := seedBackupMaster(t)
	receipt := protocol.BackupMetadataReceipt{OperationID: "rcpt-1", Kind: "backup-repository-refresh", IntentSHA256: strings.Repeat("a", 64),
		Status: "pending", ObservedAt: time.Now().UTC()}
	if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
		t.Fatal(err)
	}
	if err := unsettledBackupTransferRefusal(s, "promote", "member-1"); err == nil || !strings.Contains(err.Error(), "rcpt-1") {
		t.Fatalf("fresh pending receipt = %v", err)
	}
	receipt.ObservedAt = time.Now().UTC().Add(-13 * time.Hour)
	if err := saveClusterBackupMetadataReceipt(s, receipt); err != nil {
		t.Fatal(err)
	}
	if err := unsettledBackupTransferRefusal(s, "promote", "member-1"); err != nil {
		t.Fatalf("stale receipt blocked: %v", err)
	}
	if got, _ := loadClusterBackupMetadataReceipt(s, "rcpt-1"); got.Status != "needs_attention" || got.Error == "" {
		t.Fatalf("stale receipt = %+v", got)
	}
	ended := protocol.BackupMetadataReceipt{OperationID: "rcpt-2", Kind: "backup-repository-refresh", IntentSHA256: strings.Repeat("b", 64),
		Status: "succeeded", ObservedAt: time.Now().UTC()}
	if err := saveClusterBackupMetadataReceipt(s, ended); err != nil {
		t.Fatal(err)
	}
	cmd := protocol.Command{OperationID: "rcpt-2", Kind: "backup-repository-refresh"}
	s.State.Journal = map[string]JournalEntry{"rcpt-2": {Command: &cmd, Status: "needs_attention"}}
	if err := unsettledBackupTransferRefusal(s, "promote", "member-1"); err != nil {
		t.Fatalf("journal entry of an ended operation blocked: %v", err)
	}
}

func TestBackupTransferLiveMutationScope(test *testing.T) {
	for _, sameDirectory := range []bool{true, false} {
		name := "other-directory-prefix"
		if sameDirectory {
			name = "same-directory"
		}
		test.Run(name, func(test *testing.T) {
			store := seedBackupMaster(test)
			ownerStore := store
			if !sameDirectory {
				ownerStore = &Store{dir: store.dir + "-other"}
			}
			clusterBackupAuthorityMu.Lock()
			owner, err := reserveBackupRepositoryMutation(ownerStore, "repo-preparing")
			clusterBackupAuthorityMu.Unlock()
			if err != nil {
				test.Fatal(err)
			}
			defer owner.release()
			receipt := protocol.BackupMetadataReceipt{
				OperationID: "aged-preparation", Kind: "backup-repository-register",
				IntentSHA256: strings.Repeat("a", 64), Status: "pending",
				ObservedAt: time.Now().UTC().Add(-2 * peerBackupRunLimit),
			}
			if err := saveClusterBackupMetadataReceipt(store, receipt); err != nil {
				test.Fatal(err)
			}
			before, err := loadClusterBackupMetadataReceipt(store, receipt.OperationID)
			if err != nil {
				test.Fatal(err)
			}
			clusterBackupAuthorityMu.Lock()
			err = unsettledBackupTransferRefusal(store, "master-change", "member-1")
			clusterBackupAuthorityMu.Unlock()
			after, loadErr := loadClusterBackupMetadataReceipt(store, receipt.OperationID)
			if loadErr != nil {
				test.Fatal(loadErr)
			}
			if sameDirectory {
				if err == nil || !reflect.DeepEqual(before, after) {
					test.Fatalf("live local preparation was aged or admitted: %v, before=%+v after=%+v", err, before, after)
				}
			} else if err != nil || after.Status != "needs_attention" {
				test.Fatalf("another directory pinned stale unowned work: %v, %+v", err, after)
			}
		})
	}
}

func TestBackupTransferLivePreparationSettlesBeforeHandoff(test *testing.T) {
	lab := newTransferLab(test, 1)
	master, successor := lab.host("master-1"), lab.host("member-1")
	repository := protocol.BackupRepository{
		ID: "repo-preparing", Name: "Preparation", SiteName: "Example Site",
		ClusterID: master.State.ClusterID, Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"},
	}
	command := protocol.Command{OperationID: "backup-preparing", Kind: "backup-repository-register", BackupRepository: &repository}
	clusterBackupAuthorityMu.Lock()
	owner, err := reserveBackupRepositoryMutation(master, repository.ID)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		test.Fatal(err)
	}
	defer owner.release()
	if err := reserveBackupMetadataReceipt(master, command); err != nil {
		test.Fatal(err)
	}
	intent, err := backupMetadataIntent(command)
	if err != nil {
		test.Fatal(err)
	}
	entered, resume, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var resumeOnce sync.Once
	unblock := func() { resumeOnce.Do(func() { close(resume) }) }
	previous := prepareBackupRepositoryNative
	prepareBackupRepositoryNative = func(context.Context, protocol.BackupRepository) (protocol.BackupRepository, error) {
		close(entered)
		<-resume
		return protocol.BackupRepository{}, ErrBackupUnavailable
	}
	go func() {
		_, err := prepareBackupRepositoryForRegistration(context.Background(), master, repository, command.OperationID, "", owner)
		finished <- err
	}()
	workerJoined := false
	defer func() {
		unblock()
		if !workerJoined {
			<-finished
		}
		prepareBackupRepositoryNative = previous
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	select {
	case <-entered:
	case <-ctx.Done():
		test.Fatal("preparation did not start")
	}
	receipt, err := loadClusterBackupMetadataReceipt(master, command.OperationID)
	if err != nil {
		test.Fatal(err)
	}
	receipt.ObservedAt = time.Now().UTC().Add(-2 * peerBackupRunLimit)
	if err := saveClusterBackupMetadataReceipt(master, receipt); err != nil {
		test.Fatal(err)
	}
	refuse := func(operationID string) {
		test.Helper()
		result := ExecuteClusterTransfer(ctx, master, transferCommand(operationID, "master-change", "member-1", "master-1"))
		if result.Status != "failed" || !strings.Contains(result.Error, "backup or restore") {
			test.Fatalf("live preparation or unsettled callback did not refuse handoff: %+v", result)
		}
		clusterPeerMu.Lock()
		peer, err := loadClusterPeer(master)
		clusterPeerMu.Unlock()
		if err != nil || peer.Transfer != nil && (peer.Transfer.Frozen || peer.Transfer.AuthorityGeneration != 0) {
			test.Fatalf("live preparation numbered or froze authority: %+v %v", peer.Transfer, err)
		}
	}
	refuse("handoff-native")
	before, err := loadClusterBackupMetadataReceipt(master, command.OperationID)
	if err != nil || before.Status != "pending" || !before.ObservedAt.Equal(receipt.ObservedAt) {
		test.Fatalf("live receipt was aged: %+v %v", before, err)
	}
	unblock()
	preparationErr := <-finished
	workerJoined = true
	if !errors.Is(preparationErr, ErrBackupUnavailable) {
		test.Fatalf("unexpected simulated completion: %v", preparationErr)
	}
	refuse("handoff-callback")
	response := settleBackupMetadataResponse(master, command,
		protocol.BackupMetadataReceipt{OperationID: command.OperationID, Kind: command.Kind, IntentSHA256: intent},
		backupRegistrationFailure(command, preparationErr))
	if response.Result == nil || response.Result.Status != "failed" {
		test.Fatalf("final result was not durably settled: %+v", response)
	}
	refuse("handoff-release")
	owner.release()
	result := ExecuteClusterTransfer(ctx, master, transferCommand("handoff-settled", "master-change", "member-1", "master-1"))
	if result.Status != "succeeded" {
		test.Fatalf("released preparation blocked authenticated handoff: %+v", result)
	}
	final, err := loadClusterBackupMetadataReceipt(master, command.OperationID)
	adopted, adoptedErr := loadClusterBackupMetadataReceipt(successor, command.OperationID)
	if err != nil || adoptedErr != nil || final.Status != "failed" || !reflect.DeepEqual(final, adopted) {
		test.Fatalf("successor lost exact final receipt: %+v %+v %v %v", final, adopted, err, adoptedErr)
	}
	replay := acceptBackupRequest(ctx, successor, BackupRequest{Command: &command})
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "failed" {
		test.Fatalf("successor retry did not retain final result: %+v", replay)
	}
	changed := repository
	changed.Name = "Different preparation"
	command.BackupRepository = &changed
	if conflict := acceptBackupRequest(ctx, successor, BackupRequest{Command: &command}); !errors.Is(conflict.Err, ErrBackupConflict) {
		test.Fatalf("successor accepted conflicting intent: %+v", conflict)
	}
}
