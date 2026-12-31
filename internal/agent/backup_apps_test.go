// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// appBackupLab is a master and a member with one application deployed on the master and a backup
// repository.
func appBackupLab(t *testing.T) (master, member *Store, f *fakeCluster, app protocol.Application) {
	t.Helper()
	master, member = peerStore(t, "master-1", "cluster-1"), peerStore(t, "member-1", "other-cluster")
	joinPeerMember(t, master, member)
	serveMemberPeer(t, master, member)
	setMemberPeerOrigin(t, master, "master-1", peerState(t, master).MasterURL)
	f = newFakeCluster(t)
	settings := appsSettings("Notes")
	settings.Advanced.Mounts = []protocol.AppMount{{Service: "web", Path: "/data", Storage: protocol.AppStorage{Variable: "DATA", Target: protocol.AppStorageHost}}}
	if r := ExecuteApps(context.Background(), master, appsCommand("install", protocol.AppInstallKind, protocol.AppsCommand{Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: settings})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	for range 3 {
		appsPass(context.Background(), master, f)
	}
	backupSeedNFSRepo(t, master)
	return master, member, f, appsRecord(t, master).Applications[0]
}

func appBackupPolicy(app protocol.Application, folders map[string]bool) protocol.BackupPolicy {
	return protocol.BackupPolicy{
		ID: "pol-apps", ScheduleID: "sch-apps", ClusterID: "cluster-1", Name: "Apps nightly", Enabled: true,
		RepositoryID: "repo-1", CaptureMode: protocol.BackupCaptureAuto, TimeZone: "UTC",
		Rule:      protocol.BackupScheduleRule{Frequency: protocol.BackupScheduleDaily, Hour: 2},
		Retention: protocol.BackupRetention{KeepLatest: 3}, Revision: 1,
		Apps: []protocol.BackupPolicyApp{{AppID: app.ID, Folders: folders, CaptureMode: protocol.BackupCaptureStopped}},
	}
}

// A job keeps the operator's decisions for current folders, undecided ones stay undecided and
// decisions for folders the application no longer has are dropped.
func TestAppBackupJobKeepsCurrentDecisions(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	policy := appBackupPolicy(app, map[string]bool{"CONFIG": true, "GONE": true})
	saved, err := UpsertClusterBackupPolicy(master, policy)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(saved.Apps[0].Folders, map[string]bool{"CONFIG": true}) {
		t.Fatalf("saved folders %v", saved.Apps[0].Folders)
	}
	missing := appBackupPolicy(protocol.Application{ID: "00000000-0000-4000-8000-000000000001"}, nil)
	missing.ID, missing.ScheduleID = "pol-gone", "sch-gone"
	if _, err := UpsertClusterBackupPolicy(master, missing); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("a job named an application the cluster does not have: %v", err)
	}
}

// The tick reserves one run per application and occurrence with the folders, mode and retention
// it was due with; a later job edit does not change that run, and the next occurrence is skipped
// while it is unsettled. Moving, removed and restoring applications are not started.
func TestAppBackupTickReservesOneRunPerApplication(t *testing.T) {
	ctx := context.Background()
	master, _, _, app := appBackupLab(t)
	saved, err := UpsertClusterBackupPolicy(master, appBackupPolicy(app, map[string]bool{"CONFIG": true}))
	if err != nil {
		t.Fatal(err)
	}
	slot := saved.NextDispatchAt
	if _, err := ApplyBackupScheduleTick(master, slot); err != nil {
		t.Fatal(err)
	}
	id := protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, slot)
	run, err := loadClusterBackupRun(master, id)
	if err != nil {
		t.Fatal(err)
	}
	if run.Status != "pending" || run.AppID != app.ID || run.VMID != "" || run.HostID != "master-1" || run.CaptureMode != protocol.BackupCaptureStopped ||
		!maps.Equal(run.AppFolders, map[string]bool{"CONFIG": true}) || run.Retention == nil || run.Retention.KeepLatest != 3 ||
		run.PointPath != "site/cluster-1/apps/Notes/"+protocol.BackupPointID(slot, id) || run.IntentSHA256 == "" || run.RecoveryPointID != path.Base(run.PointPath) {
		t.Fatalf("reserved run = %+v", run)
	}
	edit := appBackupPolicy(app, map[string]bool{"CONFIG": false, "DATA": true})
	edit.ExpectedRevision = &saved.Revision
	if _, err := UpsertClusterBackupPolicy(master, edit); err != nil {
		t.Fatal(err)
	}
	if again, _ := loadClusterBackupRun(master, id); !maps.Equal(again.AppFolders, run.AppFolders) {
		t.Fatalf("a job edit changed a reserved run: %v", again.AppFolders)
	}
	next := slot.AddDate(0, 0, 1)
	if _, err := ApplyBackupScheduleTick(master, next); err != nil {
		t.Fatal(err)
	}
	if skipped, err := loadClusterBackupRun(master, protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, next)); err != nil || skipped.Status != "skipped_overlap" {
		t.Fatalf("overlapping occurrence = %+v, %v", skipped, err)
	}

	// Once the first run settles, a moving application is skipped and a removed one fails.
	run.Status, run.Stage = "failed", "failed"
	if err := SettleClusterBackupRun(master, run, nil); err != nil {
		t.Fatal(err)
	}
	refused := func(when time.Time) protocol.BackupRun {
		t.Helper()
		if _, err := ApplyBackupScheduleTick(master, when); err != nil {
			t.Fatal(err)
		}
		r, err := loadClusterBackupRun(master, protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, when))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Move = &protocol.AppMove{To: "member-1", Phase: protocol.AppMoveStop, Since: time.Now().UTC()}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if r := refused(next.AddDate(0, 0, 1)); r.Status != "skipped_overlap" || !strings.Contains(r.Error, "moving") {
		t.Fatalf("moving application = %+v", r)
	}
	restore := protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindAppRestoreReplace, ClusterID: "cluster-1", AppID: app.ID,
		RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "reserved", Status: "pending", CreatedAt: time.Now().UTC()}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Move = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterBackupRun(master, restore); err != nil {
		t.Fatal(err)
	}
	if r := refused(next.AddDate(0, 0, 2)); r.Status != "skipped_overlap" {
		t.Fatalf("application being restored = %+v", r)
	}
	if err := os.Remove(filepath.Join(clusterBackupRunsPath(master), "restore-1.json")); err != nil {
		t.Fatal(err)
	}
	if r := ExecuteApps(ctx, master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if r := refused(next.AddDate(0, 0, 3)); r.Status != "failed" || !strings.Contains(r.Error, "no longer") {
		t.Fatalf("removed application = %+v", r)
	}
}

// Back up now reserves an application run with the request's folders and the capture host, once
// per operation, refuses a second run of the same application and a folder the application does
// not map. A scheduled run built from a policy with such a folder drops it instead.
func TestAppBackupNowReservesOnceAndRefusesASecondRun(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	cmd := protocol.Command{OperationID: "app-now-1", Kind: protocol.BackupKindAppBackupNow,
		AppBackup: &protocol.AppBackupNowRequest{AppID: app.ID, RepositoryID: "repo-1", Folders: map[string]bool{"CONFIG": true}}}
	for range 2 {
		if err := ensureBackupRunReserved(master, cmd); err != nil {
			t.Fatal(err)
		}
	}
	run, err := loadClusterBackupRun(master, "app-now-1")
	if err != nil || run.Kind != protocol.BackupKindAppBackupNow || run.HostID != "master-1" || run.CaptureMode != protocol.BackupCaptureAuto ||
		!maps.Equal(run.AppFolders, map[string]bool{"CONFIG": true}) || run.PointPath != "site/cluster-1/apps/Notes/"+protocol.BackupPointID(run.CreatedAt, "app-now-1") {
		t.Fatalf("run = %+v, %v", run, err)
	}
	stale := cmd
	stale.OperationID, stale.AppBackup = "app-now-stale", &protocol.AppBackupNowRequest{AppID: app.ID, RepositoryID: "repo-1", Folders: map[string]bool{"CONFIG": true, "OLD": true}}
	if err := ensureBackupRunReserved(master, stale); !errors.Is(err, ErrBackupConflict) || !strings.Contains(err.Error(), "no folder OLD") {
		t.Fatalf("an unmapped folder: %v", err)
	}
	if _, err := loadClusterBackupRun(master, "app-now-stale"); err == nil {
		t.Fatal("a refused request reserved a run")
	}
	second := cmd
	second.OperationID = "app-now-2"
	if err := ensureBackupRunReserved(master, second); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("second run of one application: %v", err)
	}
}

// A scheduled run built from a job still naming a folder the application has dropped is prepared
// without it; only a Back up now request is refused for one.
func TestAppBackupScheduledRunDropsAStaleFolder(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	run := protocol.BackupRun{OperationID: "app-sched", Kind: protocol.BackupKindScheduled, AppID: app.ID, RepositoryID: "repo-1",
		AppFolders: map[string]bool{"CONFIG": true, "OLD": true}}
	prepared, err := prepareAppBackupRun(master, run)
	if err != nil || !maps.Equal(prepared.AppFolders, map[string]bool{"CONFIG": true}) {
		t.Fatalf("prepared = %+v, %v", prepared.AppFolders, err)
	}
}

// A retry of a reserved application run is the run as reserved, without being prepared again: once
// its hold has taken the application down, no host is seen running it. A retry that names other
// folders is not the same request.
func TestAppBackupNowRetryKeepsTheReservedRun(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	// The application may run on any host, so its folders are read where it is seen running.
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Settings.HostIDs = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	appsPass(ctx, master, f)
	appsSeenMu.Lock()
	appsSeen.Apps[app.ID] = appsSeenApp{Hosts: []string{"member-1"}}
	appsSeenMu.Unlock()
	cmd := protocol.Command{OperationID: "app-retry", Kind: protocol.BackupKindAppBackupNow,
		AppBackup: &protocol.AppBackupNowRequest{AppID: app.ID, RepositoryID: "repo-1", Consistency: protocol.BackupCaptureStopped, Folders: map[string]bool{"CONFIG": true}}}
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatal(err)
	}
	if err := placeAppBackupHold(ctx, master, app.ID, "app-retry"); err != nil {
		t.Fatal(err)
	}
	appsPass(ctx, master, f)
	if err := ensureBackupRunReserved(master, cmd); err != nil {
		t.Fatalf("retry of a held run: %v", err)
	}
	if run, err := loadClusterBackupRun(master, "app-retry"); err != nil || run.HostID != "member-1" || run.Status != "pending" {
		t.Fatalf("run = %+v, %v", run, err)
	}
	wider := cmd
	wider.AppBackup = &protocol.AppBackupNowRequest{AppID: app.ID, RepositoryID: "repo-1", Consistency: protocol.BackupCaptureStopped, Folders: map[string]bool{"CONFIG": true, "DATA": true}}
	if err := ensureBackupRunReserved(master, wider); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("a retry with another folder was taken as the reserved run: %v", err)
	}
}

// A ticked application run and a Back up now run are both driven as appBackupCommand(run), on the
// master and on the member that captures, like a ticked VM run is driven as backup-now.
func TestAppBackupRunsDriveAsTheirReservedCommand(t *testing.T) {
	master, member, _, app := appBackupLab(t)
	saved, err := UpsertClusterBackupPolicy(master, appBackupPolicy(app, map[string]bool{"CONFIG": true}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(master, saved.NextDispatchAt); err != nil {
		t.Fatal(err)
	}
	ticked, err := loadClusterBackupRun(master, protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, saved.NextDispatchAt))
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureBackupRunReserved(master, appBackupCommand(ticked)); err != nil {
		t.Fatalf("ticked run on the master: %v", err)
	}
	if err := saveClusterBackupRun(member, ticked); err != nil {
		t.Fatal(err)
	}
	if err := ensureBackupRunReserved(member, appBackupCommand(ticked)); err != nil {
		t.Fatalf("ticked run on the member: %v", err)
	}
	ticked.Kind, ticked.Status, ticked.Stage = protocol.BackupKindAppBackupNow, "failed", "failed"
	if err := SettleClusterBackupRun(master, ticked, nil); err != nil {
		t.Fatalf("settling a ticked run as its capture: %v", err)
	}
	if settled, _ := loadClusterBackupRun(master, ticked.OperationID); settled.Kind != protocol.BackupKindScheduled || settled.Status != "failed" {
		t.Fatalf("settled run = %+v", settled)
	}

	// Back up now as received names no mode; its folders are the run's.
	manual := protocol.Command{OperationID: "app-now", Kind: protocol.BackupKindAppBackupNow,
		AppBackup: &protocol.AppBackupNowRequest{AppID: app.ID, RepositoryID: "repo-1", Folders: map[string]bool{"CONFIG": true}}}
	if err := ensureBackupRunReserved(master, manual); err != nil {
		t.Fatal(err)
	}
	run, err := loadClusterBackupRun(master, "app-now")
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureBackupRunReserved(master, appBackupCommand(run)); err != nil {
		t.Fatalf("Back up now run on the master: %v", err)
	}
	if err := saveClusterBackupRun(member, run); err != nil {
		t.Fatal(err)
	}
	if err := ensureBackupRunReserved(member, appBackupCommand(run)); err != nil {
		t.Fatalf("Back up now run on the member: %v", err)
	}
	other := manual
	other.AppBackup = &protocol.AppBackupNowRequest{AppID: app.ID, RepositoryID: "repo-1", Folders: map[string]bool{"CONFIG": false}}
	if err := ensureBackupRunReserved(member, other); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("the member took other folders than the reserved run's: %v", err)
	}
}

// A hold keeps the application stopped without touching what the operator asked for, refuses
// changes, and ends with its run however the run ends, also when the run is gone or the master changes.
func TestAppBackupHoldStopsTheApplicationUntilItsRunSettles(t *testing.T) {
	ctx := context.Background()
	master, _, f, app := appBackupLab(t)
	stack := app.StackName()
	reserve := func(id string) protocol.BackupRun {
		t.Helper()
		cmd := protocol.Command{OperationID: id, Kind: protocol.BackupKindAppBackupNow, AppBackup: &protocol.AppBackupNowRequest{AppID: app.ID, RepositoryID: "repo-1", Consistency: protocol.BackupCaptureStopped}}
		if err := ensureBackupRunReserved(master, cmd); err != nil {
			t.Fatal(err)
		}
		if err := placeAppBackupHold(ctx, master, app.ID, id); err != nil {
			t.Fatal(err)
		}
		if err := placeAppBackupHold(ctx, master, app.ID, id); err != nil {
			t.Fatalf("placing the same hold again: %v", err)
		}
		run, _ := loadClusterBackupRun(master, id)
		return run
	}
	released := func(name string) {
		t.Helper()
		appsPass(ctx, master, f)
		if got := appsRecord(t, master).Applications[0]; got.BackupHold != nil || f.deployed[stack] == "" {
			t.Fatalf("%s: hold %+v, deployed %v", name, got.BackupHold, f.deployed[stack] != "")
		}
	}

	run := reserve("hold-1")
	if err := placeAppBackupHold(ctx, master, app.ID, "other-run"); err == nil {
		t.Fatal("a hold was placed for a run that does not exist")
	}
	appsPass(ctx, master, f)
	held := appsRecord(t, master).Applications[0]
	if held.BackupHold == nil || held.BackupHold.OperationID != "hold-1" || held.Desired != protocol.AppRunning || held.Revision != app.Revision || f.deployed[stack] != "" || !f.saw("stack rm "+stack) {
		t.Fatalf("held application = %+v, deployed %v", held, f.deployed[stack] != "")
	}
	membership, _ := Membership(master)
	if status := appsReportFor(master, membership).Applications[0]; status.Application.BackupHold == nil {
		t.Fatal("the hold is not in the applications report")
	}
	for name, cmd := range map[string]protocol.Command{
		"power":  appsCommand("stop", protocol.AppPowerKind, protocol.AppsCommand{AppID: app.ID, Action: protocol.AppPowerStop}),
		"update": appsCommand("edit", protocol.AppUpdateKind, protocol.AppsCommand{AppID: app.ID, ExpectedRevision: held.Revision, Settings: appsSettings("Renamed")}),
		"move":   appsMoveCommand("move", held, "member-1"),
		"remove": appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID}),
	} {
		if r := ExecuteApps(ctx, master, cmd); r.Status != "failed" || !strings.Contains(r.Error, "backup") {
			t.Fatalf("%s while held: %+v", name, r)
		}
	}
	// The replica a promoted master adopts carries the hold.
	replica, _, err := buildClusterAuthorityReplica(master)
	if err != nil || replica.Membership.Apps == nil || replica.Membership.Apps.Applications[0].BackupHold == nil {
		t.Fatalf("replica hold missing: %v", err)
	}
	run.Status, run.Stage, run.Error = "failed", "failed", "capture failed"
	if err := SettleClusterBackupRun(master, run, nil); err != nil {
		t.Fatal(err)
	}
	released("failure")

	run = reserve("hold-2")
	run.Status, run.Stage = "succeeded", "settled"
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	released("success")

	// A hold whose run is gone is released.
	reserve("hold-run-gone")
	if err := os.Remove(filepath.Join(clusterBackupRunsPath(master), "hold-run-gone.json")); err != nil {
		t.Fatal(err)
	}
	released("run gone")

	// A promoted master reads an unfinished backup as needing attention: it no longer stops the
	// application. An unfinished restore keeps its hold until it rolls back or forward.
	run = reserve("hold-4")
	run.Status, run.Stage, run.Error = "needs_attention", "authority_transfer", backupAuthorityMovedError
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	released("abandoned by a master change")
	restore := protocol.BackupRun{OperationID: "restore-hold", Kind: protocol.BackupKindAppRestoreReplace, ClusterID: "cluster-1", AppID: app.ID,
		RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "authority_transfer", Status: "needs_attention", CreatedAt: time.Now().UTC()}
	if err := saveClusterBackupRun(master, restore); err != nil {
		t.Fatal(err)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].BackupHold = &protocol.AppBackupHold{OperationID: "restore-hold", Since: time.Now().UTC()}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	appsPass(ctx, master, f)
	if got := appsRecord(t, master).Applications[0]; got.BackupHold == nil || f.deployed[stack] != "" {
		t.Fatal("an unresolved restore lost its hold")
	}
}

// The Controller's pages list VM and application runs, points and orphan groups alike.
func TestAppBackupsListedToTheController(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	now := time.Now().UTC()
	for _, run := range []protocol.BackupRun{
		{OperationID: "vm-run", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", VMID: "vm-1", RepositoryID: "repo-1", RecoveryPointID: "vm-point",
			PointPath: "site/cluster-1/vms/vm-1/vm-point", Stage: "failed", Status: "failed", CreatedAt: now},
		{OperationID: "app-run", Kind: protocol.BackupKindAppBackupNow, ClusterID: "cluster-1", AppID: app.ID, RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: now},
	} {
		if err := saveClusterBackupRun(master, run); err != nil {
			t.Fatal(err)
		}
	}
	vmPoint := protocol.BackupRecoveryPoint{ID: "vm-point", RepositoryID: "repo-1", ClusterID: "cluster-1", SourceVMID: "vm-1", SourceVMName: "web", Path: "site/cluster-1/vms/web/vm-point",
		CapturedAt: now, ManifestSHA256: strings.Repeat("a", 64), Consistency: protocol.BackupCaptureStopped, Own: true}
	appPoint := protocol.BackupRecoveryPoint{ID: "app-point", RepositoryID: "repo-1", ClusterID: "cluster-1", SourceKind: protocol.BackupSourceApp, SourceAppID: app.ID, SourceAppName: "Notes",
		Path: "site/cluster-1/apps/Notes/app-point", CapturedAt: now, ManifestSHA256: strings.Repeat("b", 64), Consistency: protocol.BackupCaptureStopped, Own: true}
	for _, point := range []protocol.BackupRecoveryPoint{vmPoint, appPoint} {
		if err := point.Valid(); err != nil {
			t.Fatal(err)
		}
	}
	writeTestListing(t, master, vmPoint, appPoint)
	if err := saveClusterVMs(master, clusterVMState{VMs: map[string]clusterVMRecord{}}); err != nil {
		t.Fatal(err)
	}
	if r := ExecuteApps(context.Background(), master, appsCommand("remove", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Removals = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	get := func(path string, out any) {
		t.Helper()
		w := httptest.NewRecorder()
		statsChannelHandler(http.NotFoundHandler(), master).ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), out) != nil {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	var runs protocol.BackupRunPage
	get("/backup-runs", &runs)
	var points protocol.BackupCatalogPage
	get("/backup-catalog", &points)
	var orphans protocol.BackupOrphanQuery
	get("/backup-orphans?repository_id=repo-1", &orphans)
	appGroups := 0
	for _, group := range orphans.Groups {
		if group.AppID != "" {
			appGroups++
		}
	}
	if runs.Total != 2 || points.Total != 2 || appGroups != 1 {
		t.Fatalf("runs %d, points %d, application orphan groups %d", runs.Total, points.Total, appGroups)
	}
	// A job that still lists a removed application says so.
	state, _ := loadClusterBackupPolicies(master)
	state.Policies["pol-apps"] = appBackupPolicy(app, nil)
	if err := saveClusterBackupPolicies(master, state); err != nil {
		t.Fatal(err)
	}
	orphans = protocol.BackupOrphanQuery{}
	get("/backup-orphans?repository_id=repo-1", &orphans)
	if !slices.ContainsFunc(orphans.Warnings, func(w string) bool { return strings.Contains(w, "application "+app.ID) }) {
		t.Fatalf("warnings = %v", orphans.Warnings)
	}
}

// Two folders whose names differ only in case would share one file in a point, so a backup refuses
// them by name rather than leaving one out.
func TestAppBackupRefusesFoldersThatDifferOnlyInCase(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	app.Settings.Advanced.Mounts = append(app.Settings.Advanced.Mounts,
		protocol.AppMount{Service: "web", Path: "/lower", Storage: protocol.AppStorage{Variable: "data", Target: protocol.AppStorageHost}})
	if _, err := appBackupSources(master, app, map[string]bool{"DATA": true, "data": true}); err == nil || !strings.Contains(err.Error(), "DATA and data differ only in case") {
		t.Fatalf("folders that differ only in case = %v", err)
	}
}

// An eject waits for an application run that changes a folder on the host being ejected, or that
// this process is working on, and not for one that only waits for the hosts or that nothing drives.
func TestEjectWaitsOnlyForApplicationRunsThatNeedTheHost(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	now := time.Now().UTC()
	save := func(run protocol.BackupRun) {
		t.Helper()
		if err := saveClusterBackupRun(master, run); err != nil {
			t.Fatal(err)
		}
	}
	refused := func() bool {
		clusterBackupAuthorityMu.Lock()
		defer clusterBackupAuthorityMu.Unlock()
		return unsettledBackupTransferRefusal(master, "eject", "member-1") != nil
	}
	capture := protocol.BackupRun{OperationID: "capture-1", Kind: protocol.BackupKindAppBackupNow, ClusterID: "cluster-1", AppID: app.ID, HostID: "member-1",
		RepositoryID: "repo-1", RecoveryPointID: "capture-1", Stage: "reserved", Status: "pending", CreatedAt: now}
	save(capture)
	if !refused() {
		t.Fatal("the eject did not wait for a capture on the host")
	}
	// A capture the master settled needs_attention once the host stopped answering holds nothing, and
	// its journal entry, which settles only from a terminal run, must not pin the cluster either.
	capture.Status = "needs_attention"
	save(capture)
	master.State.Journal["capture-1"] = JournalEntry{Command: &protocol.Command{OperationID: "capture-1", Kind: protocol.BackupKindAppBackupNow,
		AppBackup: &protocol.AppBackupNowRequest{AppID: app.ID, RepositoryID: "repo-1"}}, Status: "needs_attention"}
	if refused() {
		t.Fatal("the eject waited for an unobservable capture on the host")
	}
	delete(master.State.Journal, "capture-1")
	capture.Status = "pending"
	capture.HostID = "master-1"
	save(capture)
	if !refused() {
		t.Fatal("the eject did not wait for a capture that is not waiting for the hosts")
	}
	done := awaitingHosts(master, "capture-1")
	if refused() {
		t.Fatal("the eject waited for a capture waiting only for the hosts")
	}
	done()
	capture.Status, capture.Stage = "failed", "failed"
	save(capture)

	restore := protocol.BackupRun{OperationID: "restore-1", Kind: protocol.BackupKindAppRestoreReplace, ClusterID: "cluster-1", AppID: app.ID,
		RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "staged", Status: "pending", CreatedAt: now,
		AppRestore: []protocol.AppRestoreFolder{{Variable: "DATA", Action: protocol.AppRestoreOverwrite, Storage: protocol.AppStorageHost, HostID: "master-1"}}}
	save(restore)
	if refused() {
		t.Fatal("the eject waited for a restore nothing drives")
	}
	key := master.dir + "/restore-1"
	appRestoreDriving.Store(key, make(chan struct{}))
	t.Cleanup(func() { appRestoreDriving.Delete(key) })
	if !refused() {
		t.Fatal("the eject did not wait for a restore this process is working on")
	}
	done = awaitingHosts(master, "restore-1")
	if refused() {
		t.Fatal("the eject waited for a restore waiting only for the hosts")
	}
	done()
	restore.AppRestore[0].HostID = "member-1"
	save(restore)
	appRestoreDriving.Delete(key)
	if !refused() {
		t.Fatal("the eject did not wait for a restore of a folder on the host")
	}
}

// The job editor's folder list names every folder an application maps with its label, container
// path and location, the other applications on the same share folder, and a size the host that
// keeps the folder measures now: a member's own folders on the member, a folder it cannot measure
// in time as unknown. It carries no password and is answered only by the master.
func TestAppBackupFoldersListEveryFolderWithItsSize(t *testing.T) {
	ctx := context.Background()
	master, member, _, notes := appBackupLab(t)
	share := labSharedStorage(t)
	share.ID, share.Name = "share-1", "media-share"
	writeAppliedClusterStorage(t, master, share)
	media := backupTestApplication("33333333-3333-4333-8333-333333333333", "Media")
	media.Settings.HostIDs = []string{member.State.HostID}
	media.Settings.Advanced.Mounts = []protocol.AppMount{{Service: "web", Path: "/media", Storage: protocol.AppStorage{Variable: "MEDIA", Target: "share-1", Path: "library"}}}
	movies := backupTestApplication("44444444-4444-4444-8444-444444444444", "Movies")
	movies.Settings.Storage = []protocol.AppStorage{{Variable: "CONFIG", Target: "share-1"}}
	movies.Settings.Advanced.Mounts = []protocol.AppMount{{Service: "web", Path: "/movies", Storage: protocol.AppStorage{Variable: "MOVIES", Target: "share-1", Path: "library/movies"}}}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications = append(a.Applications, media, movies)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	onMember := map[string]bool{}
	previous := measureAppFolder
	t.Cleanup(func() { measureAppFolder = previous })
	measureAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, bound time.Duration) (int64, error) {
		key := cmp.Or(src.Volume, src.StorageID+":"+src.Path)
		if deadline, ok := ctx.Deadline(); bound != 2*time.Second || !ok || time.Until(deadline) > 5*time.Second {
			t.Errorf("%s measured within %v and no 5 s total", key, bound)
		}
		mu.Lock()
		onMember[key] = ctx.Value(http.ServerContextKey) != nil // the member's peer route measured it
		mu.Unlock()
		if src.Path == "library/movies" {
			return 0, vmhost.ErrAppFolderSizeUnknown
		}
		return int64(len(key)), nil
	}
	ask := func(s *Store, query protocol.AppsQuery) protocol.ClusterResult {
		return ExecuteAppsRequest(ctx, s, protocol.ClusterRequest{RequestID: "r-1", ClusterID: "cluster-1", HostID: s.State.HostID,
			Action: protocol.AppsRequestBackupFolders, Apps: &query})
	}
	list := func(app protocol.Application) []protocol.AppBackupFolder {
		t.Helper()
		r := ask(master, protocol.AppsQuery{ApplicationID: app.ID})
		if r.Status != "succeeded" || r.Apps == nil {
			t.Fatalf("%s: %+v", app.Settings.Name, r)
		}
		if raw, _ := json.Marshal(r); strings.Contains(string(raw), "hunter2") {
			t.Fatalf("a password in the folder list: %s", raw)
		}
		return r.Apps.BackupFolders
	}
	same := func(got []protocol.AppBackupFolder, want ...protocol.AppBackupFolder) {
		t.Helper()
		raw, _ := json.Marshal(got)
		expected, _ := json.Marshal(want)
		if string(raw) != string(expected) {
			t.Fatalf("folders\n%s\nwant\n%s", raw, expected)
		}
	}
	notesConfig, notesData := appspec.VolumeName(notes.ID, "CONFIG"), appspec.VolumeName(notes.ID, "DATA")
	same(list(notes),
		protocol.AppBackupFolder{Variable: "CONFIG", Label: "Settings storage", ContainerPath: "/config", Storage: protocol.AppStorageHost, HostID: "master-1", Size: int64(len(notesConfig))},
		protocol.AppBackupFolder{Variable: "DATA", ContainerPath: "/data", Storage: protocol.AppStorageHost, HostID: "master-1", Size: int64(len(notesData))})
	mediaConfig := appspec.VolumeName(media.ID, "CONFIG")
	same(list(media),
		protocol.AppBackupFolder{Variable: "CONFIG", Label: "Settings storage", ContainerPath: "/config", Storage: protocol.AppStorageHost, HostID: member.State.HostID, Size: int64(len(mediaConfig))},
		protocol.AppBackupFolder{Variable: "MEDIA", ContainerPath: "/media", Storage: protocol.BackupAppStorageShare, StorageID: "share-1", StorageName: "media-share",
			Path: "library", OperatorPath: true, SharedWith: []protocol.AppBackupFolderShare{{AppID: movies.ID, AppName: "Movies", Variable: "MOVIES"}}, Size: int64(len("share-1:library"))})
	moviesConfig := "nex/apps/" + movies.Folder + "/CONFIG"
	same(list(movies),
		protocol.AppBackupFolder{Variable: "CONFIG", Label: "Settings storage", ContainerPath: "/config", Storage: protocol.BackupAppStorageShare, StorageID: "share-1", StorageName: "media-share",
			Path: moviesConfig, Size: int64(len("share-1:" + moviesConfig))},
		protocol.AppBackupFolder{Variable: "MOVIES", ContainerPath: "/movies", Storage: protocol.BackupAppStorageShare, StorageID: "share-1", StorageName: "media-share",
			Path: "library/movies", OperatorPath: true, SharedWith: []protocol.AppBackupFolderShare{{AppID: media.ID, AppName: "Media", Variable: "MEDIA"}}, SizeUnknown: true})
	mu.Lock()
	if !onMember[mediaConfig] || !onMember["share-1:library"] || onMember[notesConfig] || onMember["share-1:"+moviesConfig] {
		t.Fatalf("measured on the member: %v", onMember)
	}
	mu.Unlock()

	// A member that does not answer leaves its folders' sizes unknown.
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	setMemberPeerOrigin(t, master, member.State.HostID, gone.URL)
	for _, folder := range list(media) {
		if !folder.SizeUnknown || folder.Size != 0 {
			t.Fatalf("a folder on an unreachable member: %+v", folder)
		}
	}
	if r := ask(member, protocol.AppsQuery{ApplicationID: media.ID}); r.Status != "failed" {
		t.Fatalf("a member answered: %+v", r)
	}
	if r := ask(master, protocol.AppsQuery{ApplicationID: media.ID, Lines: 5}); r.Status != "failed" || r.Error != "invalid applications request" {
		t.Fatalf("a request with more than an application: %+v", r)
	}
	if r := ask(master, protocol.AppsQuery{ApplicationID: "55555555-5555-4555-8555-555555555555"}); r.Status != "failed" || r.Error != "no such application" {
		t.Fatalf("an unknown application: %+v", r)
	}
}

// A newly promoted master's place in a job's schedule is where it ran its own VMs; its
// applications start from the job's next slot, so a slot the old master never fired still runs.
func TestPromotedMasterFiresApplicationSlotsFromTheJob(t *testing.T) {
	master, _, _, app := appBackupLab(t)
	saved, err := UpsertClusterBackupPolicy(master, appBackupPolicy(app, map[string]bool{"CONFIG": true}))
	if err != nil {
		t.Fatal(err)
	}
	slot := saved.NextDispatchAt
	// As a member it had already run its own VMs' slot, after the old master went away.
	if err := saveBackupSchedulePositions(master, map[string]BackupSchedulePosition{saved.ID: {LastSlot: slot}}); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyBackupScheduleTick(master, slot.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if run, err := loadClusterBackupRun(master, protocol.BackupAppOccurrenceID(saved.ScheduleID, app.ID, slot)); err != nil || run.Status != "pending" {
		t.Fatalf("the application's slot = %+v, %v; want it fired", run, err)
	}
}
