// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func orphanCommand(id string, req protocol.OrphanCleanupRequest) protocol.Command {
	return protocol.Command{OperationID: id, Kind: "backup-orphan-cleanup", OrphanCleanup: &req}
}

func orphanRequest(vms []string, points, protected int, include bool) protocol.OrphanCleanupRequest {
	return protocol.OrphanCleanupRequest{RepositoryID: "repo-1", VMIDs: vms, IncludeProtected: include, RecoveryPoints: points,
		ProtectedPoints: protected, Confirmation: protocol.OrphanCleanupConfirmation(points, protected, include)}
}

func TestBackupOrphanQueryAndCleanup(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	mount := backupSeedNFSRepo(t, master)
	for id, vm := range map[string]string{"live-1": "vm-live", "gone-1": "vm-gone", "gone-2": "vm-gone", "gone-3": "vm-gone", "other-1": "vm-other"} {
		seedPublishedPoint(t, mount, "repo-1", "cluster-1", id, vm)
	}
	if _, err := master.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := SetClusterBackupPointProtected(master, protocol.ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "gone-2", Protected: true}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1",
		RepositoryID: "repo-1", RecoveryPointID: "gone-3", NewVMID: "vm-restored", Stage: "staging", Status: "needs_attention", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}

	// Without a VM inventory nothing can be called an orphan.
	if err := os.Remove(clusterVMFile(master)); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := queryBackupOrphans(context.Background(), master, "repo-1"); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("query without inventory: %v", err)
	}
	// vm-live sits on a member that is not reachable; its record still says it exists.
	vms := map[string]clusterVMRecord{}
	for _, id := range []string{"vm-live"} {
		vm := clusterVMTestSpec(id, "member-1")
		vms[id] = clusterVMRecord{ClusterID: vm.ClusterID, VMID: id, HostID: "member-1", State: "running", Spec: *vm}
	}
	if err := saveClusterVMs(master, clusterVMState{VMs: vms}); err != nil {
		t.Fatal(err)
	}
	policy := testPolicy()
	policy.VMIDs = []string{"vm-live"}
	if _, err := UpsertClusterBackupPolicy(master, policy); err != nil {
		t.Fatal(err)
	}
	// The job keeps listing a VM that has since been deleted from the cluster.
	state, _ := loadClusterBackupPolicies(master)
	policy = state.Policies[policy.ID]
	policy.VMIDs = append(policy.VMIDs, "vm-gone")
	state.Policies[policy.ID] = policy
	if err := saveClusterBackupPolicies(master, state); err != nil {
		t.Fatal(err)
	}

	query, err := queryBackupOrphans(context.Background(), master, "repo-1")
	if err != nil || len(query.Groups) != 2 || query.Groups[0].VMID != "vm-gone" || query.Groups[1].VMID != "vm-other" {
		t.Fatalf("query %+v %v", query, err)
	}
	gone := query.Groups[0]
	if gone.RecoveryPoints != 3 || gone.ProtectedPoints != 1 || !gone.InUse || gone.SizeBytes != 3*int64(len(seedDiskPayload)) ||
		gone.VMName != "app" || gone.Oldest.After(gone.Newest) {
		t.Fatalf("group %+v", gone)
	}
	if len(query.Warnings) != 1 || !strings.Contains(query.Warnings[0], "vm-gone") {
		t.Fatalf("warnings %v", query.Warnings)
	}
	if _, err := queryBackupOrphans(context.Background(), member, "repo-1"); err == nil {
		t.Fatal("a member answered an orphan query")
	}

	run := func(id string, req protocol.OrphanCleanupRequest) protocol.Result {
		t.Helper()
		response := acceptBackupRequest(context.Background(), master, BackupRequest{Command: ptr(orphanCommand(id, req))})
		if response.Err != nil || response.Result == nil {
			t.Fatalf("%s: %+v", id, response)
		}
		return *response.Result
	}
	refused := func(id string, req protocol.OrphanCleanupRequest, want string) {
		t.Helper()
		if result := run(id, req); result.Status != "failed" || !strings.Contains(result.Error, want) {
			t.Fatalf("%s: %+v, want refusal containing %q", id, result, want)
		}
	}
	present := func(id string) bool {
		found, _ := filepath.Glob(filepath.Join(mount, "*", "*", "vms", "*", id))
		return len(found) == 1
	}
	refused("wrong-text", protocol.OrphanCleanupRequest{RepositoryID: "repo-1", VMIDs: []string{"vm-gone"}, RecoveryPoints: 3, ProtectedPoints: 1, Confirmation: "yes"}, "to confirm")
	refused("wrong-counts", orphanRequest([]string{"vm-gone"}, 2, 1, false), "review and confirm again")
	refused("live-vm", orphanRequest([]string{"vm-live"}, 1, 0, false), "review and confirm again")
	if !present("gone-1") {
		t.Fatal("a refusal deleted data")
	}

	ok := run("clean-1", orphanRequest([]string{"vm-gone"}, 3, 1, false))
	if ok.Status != "succeeded" {
		t.Fatalf("cleanup %+v", ok)
	}
	rec, err := loadOrphanCleanup(master, "clean-1")
	if err != nil || rec.Status != "succeeded" {
		t.Fatalf("record %+v %v", rec, err)
	}
	got := map[string]string{}
	for _, point := range rec.Points {
		got[point.RecoveryPointID] = point.Status + ":" + point.Reason
	}
	if got["gone-1"] != "deleted:" || got["gone-2"] != "skipped:protected" || !strings.HasPrefix(got["gone-3"], "skipped:in use") {
		t.Fatalf("results %v", got)
	}
	if present("gone-1") || !present("gone-2") || !present("gone-3") || !present("other-1") || !present("live-1") {
		t.Fatal("destination data does not match the results")
	}
	if _, err := refreshedPoint(context.Background(), master, "repo-1", "gone-1"); !errors.Is(err, errBackupNotListed) {
		t.Fatalf("deleted point is still cataloged: %v", err)
	}
	// The recorded outcome is replayed, not run again; the same id with other parameters conflicts.
	if replay := run("clean-1", orphanRequest([]string{"vm-gone"}, 3, 1, false)); replay.Status != "succeeded" {
		t.Fatalf("replay %+v", replay)
	}
	if response := acceptBackupRequest(context.Background(), master, BackupRequest{Command: ptr(orphanCommand("clean-1", orphanRequest([]string{"vm-other"}, 1, 0, false)))}); !errors.Is(response.Err, ErrBackupConflict) {
		t.Fatalf("changed payload: %+v", response)
	}

	// Protected points go only when asked, and the pin still holds.
	refused("no-protected-count", protocol.OrphanCleanupRequest{RepositoryID: "repo-1", VMIDs: []string{"vm-gone"}, IncludeProtected: true, RecoveryPoints: 2, ProtectedPoints: 1,
		Confirmation: protocol.OrphanCleanupConfirmation(2, 0, true)}, "to confirm")
	if result := run("clean-2", orphanRequest([]string{"vm-gone"}, 2, 1, true)); result.Status != "succeeded" {
		t.Fatalf("include protected %+v", result)
	}
	if present("gone-2") || !present("gone-3") {
		t.Fatal("protected point should be deleted and the pinned one kept")
	}

	// An interrupted run continues from its recorded plan: a point added since is not in it,
	// and a VM that exists again is left alone.
	if _, err := planOrphanCleanup(context.Background(), master, "resume-1", orphanRequest([]string{"vm-other"}, 1, 0, false), testListing(master)); err != nil {
		t.Fatal(err)
	}
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "other-2", "vm-other")
	if _, err := master.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	if err := reserveBackupMetadataReceipt(master, orphanCommand("resume-1", orphanRequest([]string{"vm-other"}, 1, 0, false))); err != nil {
		t.Fatal(err)
	}
	if result := run("resume-1", orphanRequest([]string{"vm-other"}, 1, 0, false)); result.Status != "succeeded" {
		t.Fatalf("resume %+v", result)
	}
	if present("other-1") || !present("other-2") {
		t.Fatal("resume must delete exactly the planned point")
	}
	if _, err := planOrphanCleanup(context.Background(), master, "recreated-1", orphanRequest([]string{"vm-other"}, 1, 0, false), testListing(master)); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec("vm-other", "master-1")
	vms["vm-other"] = clusterVMRecord{ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: *vm}
	if err := saveClusterVMs(master, clusterVMState{VMs: vms}); err != nil {
		t.Fatal(err)
	}
	if result := run("recreated-1", orphanRequest([]string{"vm-other"}, 1, 0, false)); result.Status != "succeeded" || !present("other-2") {
		t.Fatalf("a re-created VM lost its points: %+v", result)
	}
	if rec, _ := loadOrphanCleanup(master, "recreated-1"); rec.Points[0].Reason != "the VM exists again" {
		t.Fatalf("recreated %+v", rec)
	}
}

// Samba can lose an acknowledged delete on power loss. Count the deletion
// only after a post-cleanup check confirms the point is gone.
func TestOrphanCleanupCountsOnlyConfirmedDeletes(t *testing.T) {
	s := seedBackupMaster(t)
	mount := backupSeedNFSRepo(t, s)
	for _, id := range []string{"gone-1", "gone-2", "gone-3"} {
		seedPublishedPoint(t, mount, "repo-1", s.State.ClusterID, id, "vm-gone")
	}
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	// The share answers the first delete, then its server loses power.
	previousWrite, previousRead := verifyBackupRepository, verifyBackupRepositoryRead
	t.Cleanup(func() { verifyBackupRepository, verifyBackupRepositoryRead = previousWrite, previousRead })
	writes, down := 0, false
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error {
		if writes++; writes > 1 {
			down = true
		}
		if down {
			return errors.New("storage mountpoint is unavailable")
		}
		return nil
	}
	verifyBackupRepositoryRead = func(context.Context, protocol.BackupRepository) error {
		if down {
			return errors.New("storage mountpoint is unavailable")
		}
		return nil
	}
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: ptr(orphanCommand("cut-1", orphanRequest([]string{"vm-gone"}, 3, 0, false)))})
	if response.Err != nil || response.Result == nil || response.Result.Status != "failed" {
		t.Fatalf("cleanup cut off by the server: %+v", response)
	}
	rec, err := loadOrphanCleanup(s, "cut-1")
	if err != nil || writes < 2 {
		t.Fatalf("record %+v %v, write checks %d", rec, err, writes)
	}
	for _, point := range rec.Points {
		if point.Status != "failed" {
			t.Fatalf("a delete the destination could not confirm was recorded %q: %+v", point.Status, rec.Points)
		}
	}
}

// Points of a removed application are orphans, grouped by the application and never with VMs;
// points of an application the cluster still has, or is still removing, never are. A pending run
// of one application marks only that application's points in use.
func TestBackupOrphansListRemovedApplications(t *testing.T) {
	s := seedBackupMaster(t)
	mount := seedFlowRepository(t, s)
	if err := saveClusterVMs(s, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	const removingID = "00000000-0000-4000-8000-0000000000a3"
	kept, gone, removing := backupTestApplication(backupTestRadarrID, "Radarr"), backupTestApplication(backupTestSonarrID, "Sonarr"), backupTestApplication(removingID, "Lidarr")
	if err := changeClusterApps(context.Background(), s, s.State.ClusterID, func(apps *protocol.ClusterApps) error {
		apps.Applications = append(apps.Applications, kept)
		apps.Removals = append(apps.Removals, protocol.AppRemoval{Application: removing})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for id, app := range map[string]protocol.Application{"kept-1": kept, "gone-1": gone, "gone-2": gone, "removing-1": removing} {
		seedAppPointAt(t, mount, "site/cluster-1/apps/"+app.Settings.Name+"/"+id, "repo-1", s.State.ClusterID, app, map[string]string{"CONFIG": "config-tar"})
	}
	seedPublishedPoint(t, mount, "repo-1", s.State.ClusterID, "vm-gone-1", "vm-gone")
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	query, err := queryBackupOrphans(context.Background(), s, "repo-1")
	if err != nil || len(query.Groups) != 2 {
		t.Fatalf("query %+v, %v", query, err)
	}
	vm, app := query.Groups[0], query.Groups[1]
	if vm.VMID != "vm-gone" || vm.AppID != "" || vm.RecoveryPoints != 1 || vm.InUse {
		t.Fatalf("VM group %+v", vm)
	}
	if app.VMID != "" || app.AppID != backupTestSonarrID || app.AppName != "Sonarr" || app.RecoveryPoints != 2 ||
		app.SizeBytes != 2*int64(len("config-tar")) || app.InUse {
		t.Fatalf("application group %+v", app)
	}
	if err := saveClusterBackupRun(s, protocol.BackupRun{OperationID: "app-run-1", Kind: protocol.BackupKindAppBackupNow, ClusterID: s.State.ClusterID,
		AppID: backupTestSonarrID, RepositoryID: "repo-1", RecoveryPointID: "app-run-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if query, err = queryBackupOrphans(context.Background(), s, "repo-1"); err != nil || query.Groups[0].InUse || !query.Groups[1].InUse {
		t.Fatalf("pending application run: %+v, %v", query, err)
	}

	// An application's orphans are cleaned up by point ID; the pending run keeps them until it settles.
	byID := protocol.OrphanCleanupRequest{RepositoryID: "repo-1", RecoveryPointIDs: []string{"gone-1", "gone-2"}, RecoveryPoints: 2,
		Confirmation: protocol.OrphanCleanupConfirmation(2, 0, false)}
	clean := func(id string) protocol.BackupOrphanCleanup {
		t.Helper()
		response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: ptr(orphanCommand(id, byID))})
		if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
			t.Fatalf("%s: %+v", id, response)
		}
		rec, err := loadOrphanCleanup(s, id)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	present := func(id string) bool {
		_, err := os.Stat(filepath.Join(mount, "site", "cluster-1", "apps", "Sonarr", id))
		return err == nil
	}
	if rec := clean("app-clean-1"); rec.Points[0].Reason != "in use by an unfinished backup or restore" || !present("gone-1") {
		t.Fatalf("a point of an application with a pending run was cleaned up: %+v", rec)
	}
	run, _ := loadClusterBackupRun(s, "app-run-1")
	run.Stage, run.Status, run.Error = "reserved", "failed", "stopped"
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	point, _ := refreshedPoint(context.Background(), s, "repo-1", "gone-1")
	repo, _ := GetClusterBackupRepository(s, "repo-1")
	backend, _ := openBackupRepositoryStorage(s, repo)
	planned := protocol.BackupOrphanPointResult{RecoveryPointID: point.ID, Path: point.Path, ClusterID: point.ClusterID, ManifestSHA256: point.ManifestSHA256,
		AppID: kept.ID, Status: "pending"}
	if err := deleteOrphanedPoint(context.Background(), s, backend, testListing(s), byID, &planned); err == nil || !present("gone-1") {
		t.Fatalf("a point planned for another application was deleted: %v", err)
	}
	rec := clean("app-clean-2")
	for _, point := range rec.Points {
		if point.Status != "deleted" || point.AppID != backupTestSonarrID || point.VMID != "" {
			t.Fatalf("results %+v", rec.Points)
		}
	}
	if present("gone-1") || present("gone-2") {
		t.Fatal("the application's orphans are still on the destination")
	}
	if query, err = queryBackupOrphans(context.Background(), s, "repo-1"); err != nil || len(query.Groups) != 1 || query.Groups[0].VMID != "vm-gone" {
		t.Fatalf("after cleanup: %+v, %v", query, err)
	}
	if _, err := refreshedPoint(context.Background(), s, "repo-1", "kept-1"); err != nil {
		t.Fatalf("a point of an existing application went: %v", err)
	}
}

func pointDeleteRequest(ids []string, protected int, include bool) protocol.OrphanCleanupRequest {
	return protocol.OrphanCleanupRequest{RepositoryID: "repo-1", RecoveryPointIDs: ids, IncludeProtected: include, RecoveryPoints: len(ids),
		ProtectedPoints: protected, Confirmation: protocol.OrphanCleanupConfirmation(len(ids), protected, include)}
}

// Selected backups are deleted regardless of origin or whether their VM still exists.
// Missing points and changed protected counts refuse the entire
// selection; protected and pinned backups are skipped without the corresponding opt-in or release.
func TestDeleteChosenRecoveryPoints(t *testing.T) {
	master := newTransferLab(t, 0).host("master-1")
	mount := backupSeedNFSRepo(t, master)
	for _, id := range []string{"live-1", "live-2", "live-3", "live-4"} {
		seedPublishedPoint(t, mount, "repo-1", "cluster-1", id, "vm-live")
	}
	seedPublishedPoint(t, mount, "repo-1", "cluster-2", "foreign-1", "vm-foreign")
	if _, err := master.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	if point, err := refreshedPoint(context.Background(), master, "repo-1", "live-4"); err != nil || point.SizeBytes != int64(len(seedDiskPayload)) {
		t.Fatalf("an imported point is not sized from its manifest: %+v %v", point, err)
	}
	vm := clusterVMTestSpec("vm-live", "master-1")
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{vm.ID: {ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "running", Spec: *vm}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := SetClusterBackupPointProtected(master, protocol.ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "live-2", Protected: true}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRun(master, protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindRestoreNew, ClusterID: "cluster-1",
		RepositoryID: "repo-1", RecoveryPointID: "live-3", NewVMID: "vm-restored", Stage: "staging", Status: "needs_attention", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}

	run := func(id string, req protocol.OrphanCleanupRequest) protocol.Result {
		t.Helper()
		response := acceptBackupRequest(context.Background(), master, BackupRequest{Command: ptr(orphanCommand(id, req))})
		if response.Err != nil || response.Result == nil {
			t.Fatalf("%s: %+v", id, response)
		}
		return *response.Result
	}
	refused := func(id string, req protocol.OrphanCleanupRequest, want string) {
		t.Helper()
		if result := run(id, req); result.Status != "failed" || !strings.Contains(result.Error, want) {
			t.Fatalf("%s: %+v, want refusal containing %q", id, result, want)
		}
	}
	present := func(id string) bool {
		found, _ := filepath.Glob(filepath.Join(mount, "*", "*", "vms", "*", id))
		return len(found) == 1
	}
	refused("unknown", pointDeleteRequest([]string{"live-1", "missing-1"}, 0, false), "no longer in this repository")
	refused("protected-count", pointDeleteRequest([]string{"live-1", "live-2"}, 0, false), "review and confirm again")
	if !present("live-1") || !present("foreign-1") {
		t.Fatal("a refusal deleted data")
	}

	if result := run("delete-foreign", pointDeleteRequest([]string{"foreign-1"}, 0, false)); result.Status != "succeeded" || present("foreign-1") {
		t.Fatalf("selected backup from another cluster was not deleted: %+v", result)
	}
	deleteReq := pointDeleteRequest([]string{"live-1", "live-2", "live-3"}, 1, false)
	if result := run("delete-1", deleteReq); result.Status != "succeeded" {
		t.Fatalf("delete %+v", result)
	}
	rec, err := loadOrphanCleanup(master, "delete-1")
	if err != nil {
		t.Fatal(err)
	}
	outcomes := map[string]string{}
	for _, point := range rec.Points {
		outcomes[point.RecoveryPointID] = point.Status + ": " + point.Reason
	}
	if outcomes["live-1"] != "deleted: " ||
		outcomes["live-2"] != "skipped: protected" || !strings.HasPrefix(outcomes["live-3"], "skipped: in use") {
		t.Fatalf("outcomes %v", outcomes)
	}
	if _, err := refreshedPoint(context.Background(), master, "repo-1", "live-1"); present("live-1") || !errors.Is(err, errBackupNotListed) {
		t.Fatalf("live-1 is still held: %v", err)
	}
	if !present("live-2") || !present("live-3") || !present("live-4") {
		t.Fatal("a point that was not deleted is gone")
	}
	if result := run("delete-1", deleteReq); result.Status != "succeeded" {
		t.Fatalf("safe exact replay: %+v", result)
	}

	if result := run("delete-2", pointDeleteRequest([]string{"live-2"}, 1, true)); result.Status != "succeeded" || present("live-2") {
		t.Fatalf("include protected %+v", result)
	}
}

func TestOrphanCleanupRequestSelection(t *testing.T) {
	both := pointDeleteRequest([]string{"point-1"}, 0, false)
	both.VMIDs = []string{"vm-1"}
	miscounted := pointDeleteRequest([]string{"point-1", "point-2"}, 0, false)
	miscounted.RecoveryPoints = 3
	for name, req := range map[string]protocol.OrphanCleanupRequest{
		"neither":    {RepositoryID: "repo-1", RecoveryPoints: 1, Confirmation: "delete 1 backups"},
		"both":       both,
		"miscounted": miscounted,
		"duplicate":  pointDeleteRequest([]string{"point-1", "point-1"}, 0, false),
	} {
		if req.Valid() == nil {
			t.Errorf("%s: accepted %+v", name, req)
		}
	}
	if err := pointDeleteRequest([]string{"point-1", "point-2"}, 1, true).Valid(); err != nil {
		t.Fatal(err)
	}
}

// Protecting a point holds only that point: a run of the same VM still records its progress
// while the marker is written, and the point itself is not deleted meanwhile.
func TestProtectHoldsOnlyThePoint(t *testing.T) {
	master := newTransferLab(t, 0).host("master-1")
	mount := backupSeedNFSRepo(t, master)
	seedPublishedPoint(t, mount, "repo-1", "cluster-1", "point-1", "vm-live")
	if _, err := master.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	point, err := listedBackupPoint(master, "repo-1", "point-1")
	if err != nil {
		t.Fatal(err)
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	previous := verifyBackupRepositoryRead
	t.Cleanup(func() { verifyBackupRepositoryRead = previous })
	var once sync.Once
	verifyBackupRepositoryRead = func(context.Context, protocol.BackupRepository) error {
		once.Do(func() {
			close(entered)
			<-resume
		})
		return nil
	}
	done := make(chan error)
	go func() {
		_, err := SetClusterBackupPointProtected(master, protocol.ProtectRecoveryPointRequest{RepositoryID: "repo-1", RecoveryPointID: "point-1", Protected: true})
		done <- err
	}()
	<-entered
	publishing := protocol.BackupRun{OperationID: "backup-1", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-live",
		HostID: "master-1", RepositoryID: "repo-1", RecoveryPointID: "point-2", Stage: "publication", Status: "pending", CreatedAt: time.Now().UTC()}
	deleteErr := deleteListedPoint(context.Background(), master, nil, point, true)
	saveErr := saveClusterBackupRun(master, publishing)
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if saveErr != nil {
		t.Fatalf("a run of the protected point's VM could not record its stage: %v", saveErr)
	}
	if !errors.Is(deleteErr, errBackupPointBusy) {
		t.Fatalf("delete during protection = %v", deleteErr)
	}
}
