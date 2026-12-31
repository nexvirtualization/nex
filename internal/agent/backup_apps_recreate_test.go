// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// appRecreateLab is the restore lab after Notes was removed with its data kept: its "This host"
// volumes and its own share folder stay on the disk, the operator's share folder stays as it was,
// and nothing in the cluster has its ID.
func appRecreateLab(t *testing.T) (master, member *Store, f *fakeCluster, app protocol.Application, disk *restoreDisk) {
	t.Helper()
	master, member, f, app, disk = appRestoreLab(t)
	removeAppWithPasses(t, master, f, app.ID)
	return master, member, f, app, disk
}

// removeAppWithPasses removes an application, keeping its data, and runs passes until it is gone.
func removeAppWithPasses(t *testing.T, s *Store, f HostEnsurer, id string) {
	t.Helper()
	ctx := context.Background()
	if r := ExecuteApps(ctx, s, appsCommand("remove-"+id+fmt.Sprint(time.Now().UnixNano()), protocol.AppRemoveKind, protocol.AppsCommand{AppID: id})); r.Status != "succeeded" {
		t.Fatalf("remove = %+v", r)
	}
	for range 50 {
		appsPass(ctx, s, f)
		if a := appsRecord(t, s); len(a.Removals) == 0 {
			return
		}
	}
	t.Fatalf("the removal never finished: %+v", appsRecord(t, s).Removals)
}

func appRestoreRecreate(id, pointID string, req protocol.AppRestoreRecreateRequest) protocol.Command {
	req.RepositoryID, req.RecoveryPointID = cmp.Or(req.RepositoryID, "repo-1"), cmp.Or(req.RecoveryPointID, pointID)
	return protocol.Command{OperationID: id, Kind: protocol.BackupKindAppRestoreRecreate, AppRestoreRecreate: &req}
}

// recreatePreview reads the point for a recreate with the given choices.
func recreatePreview(t *testing.T, s *Store, req *protocol.AppRestoreRecreateRequest) *protocol.AppBackupPoint {
	t.Helper()
	q := &protocol.AppsQuery{RepositoryID: "repo-1", RecoveryPointID: runPoint(t, s, "point-1"), Recreate: req}
	if req != nil {
		q.RepositoryID, q.RecoveryPointID = req.RepositoryID, req.RecoveryPointID
	}
	r := ExecuteAppsRequest(context.Background(), s, protocol.ClusterRequest{RequestID: "r-1", ClusterID: "cluster-1", HostID: "master-1",
		Action: protocol.AppsRequestBackupPoint, Apps: q})
	if r.Status != "succeeded" || r.Apps == nil || r.Apps.BackupPoint == nil {
		t.Fatalf("point read = %+v", r)
	}
	if raw, _ := json.Marshal(r); strings.Contains(string(raw), "hunter2") {
		t.Fatalf("a password in the point read: %s", raw)
	}
	return r.Apps.BackupPoint
}

func previewActions(read *protocol.AppBackupPoint) map[string]string {
	actions := map[string]string{}
	for _, folder := range read.Restore {
		kept := ""
		if folder.KeptData {
			kept = "kept"
		}
		actions[folder.Variable] = strings.Join(slices.DeleteFunc([]string{folder.Action, folder.Beside, folder.Reason, folder.HostID, kept}, func(s string) bool { return s == "" }), " ")
	}
	return actions
}

// A recreate from the orphaned point of an application removed with its data kept makes the
// application again with its original ID, so its stack, volumes and LAN MAC are the same; the read
// shows which folders hold kept data, and the operator's choice is honoured per folder: the backup
// over kept settings, the kept data of another folder left as it is, and the operator's share folder
// restored beside it. Retries change nothing.
func TestAppRecreateWithTheOriginalIDHonoursTheKeptDataChoice(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appRecreateLab(t)
	if err := os.WriteFile(clusterVMFile(master), []byte(`{"vms":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	orphaned := func() bool {
		t.Helper()
		orphans, err := queryBackupOrphans(ctx, master, "repo-1")
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(orphans.Groups, func(g protocol.BackupOrphanGroup) bool { return g.AppID == app.ID })
	}
	if !orphaned() {
		t.Fatal("the removed application's point is not an orphan")
	}
	beside := "library.restored-" + time.Now().UTC().Format("2006-01-02")
	read := recreatePreview(t, master, nil)
	if actions := previewActions(read); read.Refusal != "" || read.ForeignCluster || !maps.Equal(actions, map[string]string{
		"CONFIG": "overwrite master-1 kept", "DATA": "overwrite kept", "MEDIA": "beside " + beside}) {
		t.Fatalf("recreate preview = %v, refusal %q", actions, read.Refusal)
	}
	choice := protocol.AppRestoreRecreateRequest{KeepData: []string{"DATA"}}
	if actions := previewActions(recreatePreview(t, master, &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: runPoint(t, master, "point-1"), KeepData: choice.KeepData})); actions["DATA"] != "keep kept-data kept" {
		t.Fatalf("preview keeping DATA = %v", actions)
	}

	// The kept data is replaced only with the operator's confirmation, refused before anything changes.
	if result := restoreWithPasses(t, master, f, ctx, appRestoreRecreate("unconfirmed", runPoint(t, master, "point-1"), choice)); result.Status != "failed" || !strings.Contains(result.Error, "confirm the backup replaces") ||
		disk.steps != 0 || len(appsRecord(t, master).Applications) != 1 {
		t.Fatalf("unconfirmed = %+v, %d steps", result, disk.steps)
	}
	choice.ConfirmReplaceData = true
	// From the moment it exists until every folder is in place, the application is held and never deployed.
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	var unheld string
	disk.during = func(step string) {
		held, _ := appsRecord(t, master).Application(app.ID)
		if step == "stage" && (held.BackupHold == nil || appsPrevious().Apps[app.ID].HeldStopped != "recreate-1" || f.saw("stack deploy")) {
			unheld = fmt.Sprintf("staged while not held stopped: %+v", held.BackupHold)
		}
	}
	cmd := appRestoreRecreate("recreate-1", runPoint(t, master, "point-1"), choice)
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result == nil {
		t.Fatalf("admission = %+v", response)
	}
	other := appRestoreRecreate("recreate-1", runPoint(t, master, "point-1"), protocol.AppRestoreRecreateRequest{ConfirmReplaceData: true})
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &other}); !errors.Is(response.Err, ErrBackupConflict) {
		t.Fatalf("another recreate under the same operation ID = %+v", response)
	}
	if result := restoreWithPasses(t, master, f, ctx, cmd); result.Status != "succeeded" || result.Error != "" || unheld != "" {
		t.Fatalf("recreate = %+v %s", result, unheld)
	}
	disk.during = nil
	live, stage, prev, marked := disk.snapshot()
	want := map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-1", "share-1:nex/apps/" + app.Folder + "/DATA": "data-2",
		"share-1:library": "media-2", "share-1:" + beside: "media-1", appspec.VolumeName(app.ID, "CACHE"): "cache-2"}
	if !maps.Equal(live, want) || len(stage) != 0 || len(prev) != 0 || len(marked) != 0 {
		t.Fatalf("folders = %v, staged %v, kept %v, marked %v", live, stage, prev, marked)
	}
	recreated, ok := appsRecord(t, master).Application(app.ID)
	mounts := recreated.Settings.Advanced.Mounts
	if !ok || recreated.StackName() != app.StackName() || recreated.Settings.Name != "Notes" || recreated.Settings.Answers["PORT"] != "9090" ||
		recreated.Settings.Answers["SECRET"] != "hunter2-long" || len(mounts) != 2 || mounts[1].Storage.Path != beside || recreated.Revision != 1 ||
		!slices.Equal(recreated.Settings.HostIDs, []string{"master-1"}) || len(recreated.Settings.Hardware) != 0 ||
		protocol.AppLANMAC(recreated.ID, protocol.AppMainLAN) != protocol.AppLANMAC(app.ID, protocol.AppMainLAN) {
		t.Fatalf("recreated record = %+v", recreated)
	}
	run, err := loadClusterBackupRun(master, "recreate-1")
	if err != nil || run.Status != "succeeded" || run.Stage != restoreCommitting || run.AppID != app.ID {
		t.Fatalf("run = %+v, %v", run, err)
	}
	if a := appsRecord(t, master); slices.ContainsFunc(a.Kept, func(k protocol.AppKept) bool { return k.Application.ID == app.ID }) {
		t.Fatal("the recreated application is still kept")
	}
	// The task names the application it made, so a fresh Controller still lists it on its page.
	if named := appsRecord(t, master).OperationApps["recreate-1"]; named != app.ID {
		t.Fatalf("the recreate names application %q", named)
	}
	if pins := master.pointsInUse(); len(pins) != 0 {
		t.Fatalf("points in use after the recreate = %+v", pins)
	}
	if orphaned() {
		t.Fatal("the recreated application's point is still an orphan")
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the recreate: hold %+v, deployed %v", hold, deployed)
	}
	f.mu.Lock()
	asks := f.asks["master-1"]
	volumeBound := slices.ContainsFunc(asks[len(asks)-1].Binds, func(b protocol.AppsBind) bool { return b.Path == beside })
	f.mu.Unlock()
	if !volumeBound {
		t.Fatal("the restored folder is not bound after the recreate")
	}

	steps := disk.steps
	again, err := executeBackupCommand(ctx, master.dir, copyState(master.State), cmd)
	if err != nil || again.Status != "succeeded" || disk.steps != steps {
		t.Fatalf("a retry under the same operation ID = %+v, %v, %d steps", again, err, disk.steps-steps)
	}
	if now, _ := appsRecord(t, master).Application(app.ID); now.Revision != recreated.Revision || len(appsRecord(t, master).Applications) != 2 {
		t.Fatal("a retry changed the application")
	}
	if result, err := executeBackupCommand(ctx, master.dir, copyState(master.State), other); err != nil || result.Status == "succeeded" || !strings.Contains(result.Error, "conflicts") || disk.steps != steps {
		t.Fatalf("another recreate executed under the same operation ID = %+v, %v", result, err)
	}
	// Now that it exists, a recreate is refused and a replace offered.
	again2 := appRestoreRecreate("recreate-2", runPoint(t, master, "point-1"), choice)
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &again2}); !errors.Is(response.Err, ErrBackupConflict) || !strings.Contains(response.Err.Error(), "restore over it") {
		t.Fatalf("recreate of an application that exists = %+v", response)
	}
	if read := recreatePreview(t, master, nil); !strings.Contains(read.Refusal, "restore over it") {
		t.Fatalf("preview of an application that exists: %q", read.Refusal)
	}
}

// A recreate is refused, before anything is written, while the application is still being removed,
// and when another application took its stack or name, or when the requested
// kept data is missing.
func TestAppRecreateRefusesBeforeAnythingIsWritten(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appRestoreLab(t)
	if r := ExecuteApps(ctx, master, appsCommand("remove-notes", protocol.AppRemoveKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "succeeded" {
		t.Fatal(r)
	}
	pending := appRestoreRecreate("while-removing", runPoint(t, master, "point-1"), protocol.AppRestoreRecreateRequest{ConfirmReplaceData: true})
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &pending}); !errors.Is(response.Err, ErrBackupConflict) || !strings.Contains(response.Err.Error(), "being removed") {
		t.Fatalf("recreate while the removal is pending = %+v", response)
	}
	for range 50 {
		if appsPass(ctx, master, f); len(appsRecord(t, master).Removals) == 0 {
			break
		}
	}
	refused := func(id, reason string, req protocol.AppRestoreRecreateRequest) {
		t.Helper()
		before := appsRecord(t, master)
		result := restoreWithPasses(t, master, f, ctx, appRestoreRecreate(id, runPoint(t, master, "point-1"), req))
		if result.Status != "failed" || !strings.Contains(result.Error, reason) {
			t.Fatalf("%s = %+v", id, result)
		}
		after := appsRecord(t, master)
		if disk.steps != 0 || len(after.Applications) != len(before.Applications) || slices.ContainsFunc(after.Applications, func(a protocol.Application) bool { return a.ID == app.ID }) {
			t.Fatalf("%s changed a folder (%d steps) or wrote an application: %+v", id, disk.steps, after.Applications)
		}
		if pins := master.pointsInUse(); len(pins) != 0 {
			t.Fatalf("%s left its pin: %+v", id, pins)
		}
	}
	setOther := func(change func(*protocol.Application)) {
		t.Helper()
		if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
			change(&a.Applications[0])
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	confirmed := protocol.AppRestoreRecreateRequest{ConfirmReplaceData: true}
	// Another application whose ID starts with the same digits would share the stack and its volumes.
	otherID := appsRecord(t, master).Applications[0].ID
	twin := app.ID[:len(app.ID)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(app.ID, "0")]
	setOther(func(o *protocol.Application) { o.ID = twin })
	refused("stack", "stack name", confirmed)
	if read := recreatePreview(t, master, nil); !strings.Contains(read.Refusal, "stack name") {
		t.Fatalf("preview with the stack taken: %q", read.Refusal)
	}
	setOther(func(o *protocol.Application) { o.ID = otherID })
	setOther(func(o *protocol.Application) { o.Settings.Name = "Notes" })
	refused("name", "already has this name", confirmed)
	if read := recreatePreview(t, master, nil); !strings.Contains(read.Refusal, "already has this name") {
		t.Fatalf("preview with the name taken: %q", read.Refusal)
	}
	refused("keep-missing", "no data kept", protocol.AppRestoreRecreateRequest{Name: "Notes 2", ConfirmReplaceData: true, KeepData: []string{"MEDIA"}})
	refused("no-host", "no folder", protocol.AppRestoreRecreateRequest{Name: "Notes 2", ConfirmReplaceData: true,
		Storage: []protocol.AppStorage{{Variable: "GONE", Target: protocol.AppStorageHost}}})
	// A new name when the original is taken, on a member, which keeps no data of the application:
	// its settings volume is made there through the member's peer route.
	disk.mu.Lock()
	delete(disk.live, appspec.VolumeName(app.ID, "CONFIG"))
	disk.mu.Unlock()
	if result := restoreWithPasses(t, master, f, ctx, appRestoreRecreate("renamed", runPoint(t, master, "point-1"), protocol.AppRestoreRecreateRequest{Name: "Notes 2", HostID: "member-1", ConfirmReplaceData: true})); result.Status != "succeeded" {
		t.Fatalf("recreate under a new name = %+v", result)
	}
	recreated, ok := appsRecord(t, master).Application(app.ID)
	if !ok || recreated.Settings.Name != "Notes 2" || !slices.Equal(recreated.Settings.HostIDs, []string{"member-1"}) {
		t.Fatalf("recreated = %+v", recreated)
	}
	if live, _, _, _ := disk.snapshot(); live[appspec.VolumeName(app.ID, "CONFIG")] != "config-1" || live["share-1:nex/apps/"+app.Folder+"/DATA"] != "data-1" || disk.remote < 3 {
		t.Fatalf("folders = %v, steps on the member %d", live, disk.remote)
	}
	run, _ := loadClusterBackupRun(master, "renamed")
	if i := slices.IndexFunc(run.AppRestore, func(f protocol.AppRestoreFolder) bool { return f.Variable == "CONFIG" }); i < 0 ||
		run.AppRestore[i].Action != protocol.AppRestoreNew || run.AppRestore[i].HostID != "member-1" {
		t.Fatalf("plan = %+v", run.AppRestore)
	}
}

// Stopped at any step, before or after it took effect, and again as it is taken up, a recreate is
// taken up from its run and finishes: the application exists on wholly the point's folders, and
// nothing staged, kept or marked is left, and no hold.
func TestAppRecreateConvergesAfterACrashAtEveryStep(t *testing.T) {
	master, _, f, app, disk := appRecreateLab(t)
	// The removal kept the data folder and the cache, but not the settings volume.
	disk.mu.Lock()
	delete(disk.live, appspec.VolumeName(app.ID, "CONFIG"))
	before := maps.Clone(disk.live)
	disk.mu.Unlock()
	req := protocol.AppRestoreRecreateRequest{ConfirmReplaceData: true}
	n := 0
	for step := 1; ; step++ {
		last := false
		for _, mode := range []string{"before", "after", "acked", "twice", "stalled"} {
			n++
			id := fmt.Sprintf("crash-%d-%s", step, mode)
			disk.mu.Lock()
			disk.live = maps.Clone(before)
			disk.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			first := mode
			switch mode {
			case "twice":
				first = "after"
			case "stalled":
				first = "acked"
			}
			disk.arm(step, first, cancel)
			result := restoreWithPasses(t, master, f, ctx, appRestoreRecreate(id, runPoint(t, master, "point-1"), req))
			appRestoreWork.Wait()
			if ctx.Err() == nil {
				if result.Status != "succeeded" {
					t.Fatalf("%s = %+v", id, result)
				}
				last = true
			}
			if reserved, _ := loadClusterBackupRun(master, id); mode == "stalled" && (reserved.Status == "pending" || reserved.Status == "needs_attention") {
				reserved.Stage, reserved.Status, reserved.AppRestore = "run_deadline", "needs_attention", nil
				if err := SettleClusterBackupRun(master, reserved, nil); err != nil {
					t.Fatal(id, err)
				}
			}
			restarts := 0
			run := settleWithPasses(t, master, f, id, func() context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				if restarts++; mode == "twice" && restarts == 1 {
					disk.arm(1, "after", cancel)
				} else {
					disk.arm(0, "", cancel)
				}
				return ctx
			})
			live, stage, prev, marked := disk.snapshot()
			now, exists := appsRecord(t, master).Application(app.ID)
			switch {
			case len(stage) != 0 || len(prev) != 0 || len(marked) != 0:
				t.Fatalf("%s left staged %v, kept %v, marked %v", id, stage, prev, marked)
			case run.Status != "succeeded":
				t.Fatalf("%s ended %+v", id, run)
			default:
				restored := maps.Clone(before)
				restored[appspec.VolumeName(app.ID, "CONFIG")], restored["share-1:nex/apps/"+app.Folder+"/DATA"] = "config-1", "data-1"
				restored["share-1:"+path.Base(now.Settings.Advanced.Mounts[1].Storage.Path)] = "media-1"
				if !exists || now.BackupHold != nil || !maps.Equal(live, restored) {
					t.Fatalf("%s rolled forward to folders %v, application %+v", id, live, now)
				}
				removeAppWithPasses(t, master, f, app.ID)
			}
		}
		if last {
			break
		}
	}
	t.Logf("%d crashes", n)
}

// seedForeignAppPoint catalogues a point another cluster made of an application this cluster never
// had: its record maps hardware on the old cluster's host and has a fixed address on the main network.
func seedForeignAppPoint(t *testing.T, s *Store) protocol.Application {
	t.Helper()
	repo, _ := GetClusterBackupRepository(s, "repo-1")
	app := backupTestApplication(backupTestRadarrID, "Radarr")
	app.Settings.Answers["PORT"] = "7878"
	app.Settings.HostIDs = []string{"old-host"}
	app.Settings.Hardware = []protocol.AppHardware{{Service: "web", HostID: "old-host", Devices: []protocol.VMDevice{{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "5678"}}}}
	app.Settings.Networks = []protocol.AppNetwork{{NetworkID: protocol.AppMainLAN, Service: "web", Mode: protocol.AppNetworkStatic, Address: "192.0.2.50/24", Gateway: "192.0.2.1"}}
	pointPath := "site-old/cluster-old/apps/Radarr/point-old"
	seedAppPointAt(t, repo.MountPath, pointPath, "repo-1", "cluster-old", app, map[string]string{"CONFIG": "radarr-config"})
	if _, err := s.refreshBackupListing(context.Background(), "repo-1"); err != nil {
		t.Fatal(err)
	}
	return app
}

// A point another cluster made, as on a rebuilt cluster, is recreated only once the operator
// confirms the other cluster no longer runs the application, on the host the operator picks, and with
// its fixed address checked: one another application holds refuses it. It comes back with the same
// LAN MAC, and without its hardware mappings, from the point its run bound.
func TestAppRestoreRecreateFromForeignCluster(t *testing.T) {
	ctx := context.Background()
	master, member, cluster, _, disk := appRecreateLab(t)
	installLAN(t, cluster)
	setMemberPeerOrigin(t, master, "master-1", "https://192.0.2.10:7443")
	f := cluster
	appsPass(ctx, master, f)
	seeded := seedForeignAppPoint(t, master)
	foreign := protocol.AppRestoreRecreateRequest{RecoveryPointID: "point-old"}
	cmd := appRestoreRecreate("foreign-1", runPoint(t, master, "point-1"), foreign)
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); !errors.Is(response.Err, ErrBackupConflict) || !strings.Contains(response.Err.Error(), "another cluster") {
		t.Fatalf("an unconfirmed recreate from another cluster = %+v", response)
	}
	foreign.ConfirmForeignCluster = true
	read := recreatePreview(t, master, &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: "point-old"})
	if !read.ForeignCluster || read.Refusal == "" {
		t.Fatalf("preview on the original host, which is not here = %+v", read)
	}
	foreign.HostID = "master-1"
	choices := foreign
	choices.RepositoryID = "repo-1"
	if read := recreatePreview(t, master, &choices); read.Refusal != "" || !maps.Equal(previewActions(read), map[string]string{"CONFIG": "new master-1"}) {
		t.Fatalf("preview on the master = %v, refusal %q", previewActions(read), read.Refusal)
	}

	// Another application took its address: refused before anything is written.
	camera := appsSettings("Camera")
	camera.Answers = map[string]string{"PORT": "8095"}
	camera.Networks = seeded.Settings.Networks
	installMainLAN(t, master, camera)
	if result := restoreWithPasses(t, master, f, ctx, appRestoreRecreate("foreign-taken", runPoint(t, master, "point-1"), foreign)); result.Status != "failed" || !strings.Contains(result.Error, "192.0.2.50 is already used") || disk.steps != 0 {
		t.Fatalf("recreate onto a taken address = %+v, %d steps", result, disk.steps)
	}
	removeAppWithPasses(t, master, f, appsRecord(t, master).Applications[1].ID)

	if result := restoreWithPasses(t, master, f, ctx, appRestoreRecreate("foreign-2", runPoint(t, master, "point-1"), foreign)); result.Status != "succeeded" {
		t.Fatalf("confirmed recreate = %+v", result)
	}
	live, stage, prev, _ := disk.snapshot()
	if live[appspec.VolumeName(seeded.ID, "CONFIG")] != "radarr-config" || len(stage) != 0 || len(prev) != 0 {
		t.Fatalf("folders %v, staged %v, kept %v", live, stage, prev)
	}
	if run, _ := loadClusterBackupRun(master, "foreign-2"); run.Status != "succeeded" || run.Stage != restoreCommitting ||
		run.PointPath != "site-old/cluster-old/apps/Radarr/point-old" || run.ManifestSHA256 == "" {
		t.Fatalf("run = %+v", run)
	}
	recreated, ok := appsRecord(t, master).Application(seeded.ID)
	if !ok || len(recreated.Settings.Hardware) != 0 || !slices.Equal(recreated.Settings.HostIDs, []string{"master-1"}) ||
		recreated.Settings.Name != "Radarr" || len(recreated.Settings.Networks) != 1 || recreated.Settings.Answers["SECRET"] != "hunter2-long" {
		t.Fatalf("recreated = %+v", recreated.Settings)
	}
	appsPass(ctx, master, f)
	f.mu.Lock()
	asks := f.asks["master-1"]
	links := asks[len(asks)-1].Links
	f.mu.Unlock()
	if !slices.ContainsFunc(links, func(l protocol.AppsLink) bool {
		return l.Name == protocol.AppLANLink(seeded.ID, protocol.AppMainLAN) && l.MAC == protocol.AppLANMAC(seeded.ID, protocol.AppMainLAN) && l.Address == "192.0.2.50"
	}) {
		t.Fatalf("the recreated application's link = %+v", links)
	}
	// A member neither admits a recreate nor drives one.
	other := appRestoreRecreate("foreign-3", runPoint(t, master, "point-1"), foreign)
	if response := acceptBackupRequest(ctx, member, BackupRequest{Command: &other}); response.Err == nil {
		t.Fatalf("a member admitted a recreate: %+v", response)
	}
}

// The record a recreate makes keeps the point's identity, package and answers, takes the request's
// host, name and folder locations, and leaves out the hardware mappings and every transient field.
func TestAppRecreateRecordLeavesOutHardwareAndTransientState(t *testing.T) {
	rec := backupTestApplication(backupTestRadarrID, "Radarr")
	rec.Settings.Hardware = []protocol.AppHardware{{Service: "web", HostID: "old-host"}}
	rec.Settings.HostIDs = []string{"old-host"}
	rec.Settings.Advanced.Mounts = []protocol.AppMount{{Service: "web", Path: "/data", Storage: protocol.AppStorage{Variable: "DATA", Target: "share-1"}}}
	rec.Digests = map[string]string{"example/notes:1.2.3": "sha256:" + strings.Repeat("a", 64)}
	rec.Desired, rec.Revision, rec.DeployedRevision, rec.PreviousDNSName = protocol.AppStopped, 9, 9, "old-name"
	rec.Leases = []protocol.AppLease{{NetworkID: "lan", Address: "192.0.2.60/24"}}
	rec.BackupHold = &protocol.AppBackupHold{OperationID: "point-1"}
	app, err := appRecreateRecord(rec, protocol.AppRestoreRecreateRequest{HostID: "master-1", Name: "Radarr 2",
		Storage: []protocol.AppStorage{{Variable: "DATA", Target: "share-2", Path: "media"}, {Variable: "CONFIG", Target: protocol.AppStorageHost}}})
	if err != nil {
		t.Fatal(err)
	}
	if app.ID != rec.ID || app.Compose != rec.Compose || !maps.Equal(app.Digests, rec.Digests) || app.Settings.Answers["SECRET"] != "hunter2-long" ||
		app.Settings.Name != "Radarr 2" || !slices.Equal(app.Settings.HostIDs, []string{"master-1"}) || len(app.Settings.Hardware) != 0 ||
		app.Settings.Advanced.Mounts[0].Storage != (protocol.AppStorage{Variable: "DATA", Target: "share-2", Path: "media"}) ||
		app.Desired != protocol.AppRunning || app.Revision != 1 || app.DeployedRevision != 0 || app.PreviousDNSName != "" || app.Leases != nil || app.BackupHold != nil {
		t.Fatalf("recreated record = %+v", app)
	}
	if rec.Settings.Advanced.Mounts[0].Storage.Target != "share-1" || len(rec.Settings.Hardware) != 1 {
		t.Fatal("the point's record was changed")
	}
	if _, err := appRecreateRecord(rec, protocol.AppRestoreRecreateRequest{Storage: []protocol.AppStorage{{Variable: "GONE", Target: protocol.AppStorageHost}}}); err == nil {
		t.Fatal("placed a folder the application does not have")
	}
}

// A recreate stopped while it waits for its new, held application to be confirmed stopped, before
// anything is staged, is taken up again by the master and finishes.
func TestAppRecreateInterruptedWhileHeldIsTakenUpAgain(t *testing.T) {
	master, _, f, app, _ := appRecreateLab(t)
	f.mu.Lock()
	f.silent["master-1"] = true // no stop proof: the recreate waits, held
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for ctx.Err() == nil {
			if held, ok := appsRecord(t, master).Application(app.ID); ok && held.BackupHold != nil {
				cancel()
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	if result := restoreWithPasses(t, master, f, ctx, appRestoreRecreate("held-1", runPoint(t, master, "point-1"), protocol.AppRestoreRecreateRequest{ConfirmReplaceData: true})); result.Status != "needs_attention" {
		t.Fatalf("interrupted recreate = %+v", result)
	}
	appRestoreWork.Wait()
	if run, _ := loadClusterBackupRun(master, "held-1"); run.Stage != restoreWriting {
		t.Fatalf("interrupted at stage %q", run.Stage)
	}
	// The kept record stays while the recreate holds the application, and cannot be installed again.
	if a := appsRecord(t, master); !slices.ContainsFunc(a.Kept, func(k protocol.AppKept) bool { return k.Application.ID == app.ID }) {
		t.Fatalf("the hold dropped the kept record: %+v", a.Kept)
	}
	if r := ExecuteApps(context.Background(), master, appsCommand("reinstall-held", protocol.AppReinstallKind, protocol.AppsCommand{AppID: app.ID})); r.Status != "failed" || !strings.Contains(r.Error, "in progress") {
		t.Fatalf("reinstall of a held recreate = %+v", r)
	}
	f.mu.Lock()
	delete(f.silent, "master-1")
	f.mu.Unlock()
	run := settleWithPasses(t, master, f, "held-1", context.Background)
	if recreated, exists := appsRecord(t, master).Application(app.ID); run.Status != "succeeded" || !exists || recreated.BackupHold != nil {
		t.Fatalf("after the restart: run %+v, application %+v", run, recreated)
	}
}

// A recreate that was rolling back and had removed its application when the process stopped, before
// it settled, settles failed once taken up again rather than waiting for an application to hold.
func TestAppRecreateStoppedAfterRemovingItsApplicationSettles(t *testing.T) {
	master, _, f, app, disk := appRecreateLab(t)
	ctx, cancel := context.WithCancel(context.Background())
	disk.arm(1, "before", cancel)
	if result := restoreWithPasses(t, master, f, ctx, appRestoreRecreate("gone-1", runPoint(t, master, "point-1"), protocol.AppRestoreRecreateRequest{ConfirmReplaceData: true})); result.Status != "needs_attention" {
		t.Fatalf("interrupted recreate = %+v", result)
	}
	appRestoreWork.Wait()
	disk.arm(0, "", func() {})
	r := &appRestore{ctx: context.Background(), s: master}
	r.run, _ = loadClusterBackupRun(master, "gone-1")
	if err := r.uncreate(); err != nil {
		t.Fatal(err)
	}
	run := settleWithPasses(t, master, f, "gone-1", context.Background)
	live, stage, prev, _ := disk.snapshot()
	if _, exists := appsRecord(t, master).Application(app.ID); run.Status != "failed" || exists || len(stage) != 0 || len(prev) != 0 ||
		live[appspec.VolumeName(app.ID, "CONFIG")] != "config-2" {
		t.Fatalf("run %+v, application left %v, folders %v staged %v kept %v", run, exists, live, stage, prev)
	}
}

// A recreate on another host than the one the application kept its "This host" data on says so per
// folder, as the kept data stays there and a later move back would replace it; a host that cannot
// say is named as unknown.
func TestAppRecreatePreviewNamesDataKeptOnAnotherHost(t *testing.T) {
	master, _, _, app, disk := appRecreateLab(t)
	exists := appFolderExists
	t.Cleanup(func() { appFolderExists = exists })
	appFolderExists = func(ctx context.Context, src vmhost.AppFolderSource) (bool, error) {
		if ctx.Value(http.ServerContextKey) != nil {
			return false, nil // the member keeps nothing of the application
		}
		return exists(ctx, src)
	}
	elsewhere := recreatePreview(t, master, &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: runPoint(t, master, "point-1"), HostID: "member-1"})
	i := slices.IndexFunc(elsewhere.Restore, func(f protocol.AppRestoreFolder) bool { return f.Variable == "CONFIG" })
	if elsewhere.Refusal != "" || i < 0 || elsewhere.Restore[i].Action != protocol.AppRestoreNew || !slices.Equal(elsewhere.Restore[i].KeptOn, []string{"master-1"}) {
		t.Fatalf("preview on the member = %+v", elsewhere)
	}
	// A host that cannot say is named as unknown, not as keeping nothing.
	appFolderExists = func(ctx context.Context, src vmhost.AppFolderSource) (bool, error) {
		if ctx.Value(http.ServerContextKey) != nil {
			return false, nil
		}
		if src.Volume == appspec.VolumeName(app.ID, "CONFIG") {
			return false, errors.New("docker is not answering")
		}
		return exists(ctx, src)
	}
	unknown := recreatePreview(t, master, &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: runPoint(t, master, "point-1"), HostID: "member-1"})
	if i := slices.IndexFunc(unknown.Restore, func(f protocol.AppRestoreFolder) bool { return f.Variable == "CONFIG" }); i < 0 ||
		unknown.Restore[i].KeptOn != nil || !slices.Equal(unknown.Restore[i].KeptOnUnknown, []string{"master-1"}) {
		t.Fatalf("preview with the original host unable to answer = %+v", unknown.Restore)
	}
	appFolderExists = func(ctx context.Context, src vmhost.AppFolderSource) (bool, error) {
		if ctx.Value(http.ServerContextKey) != nil {
			return false, nil
		}
		return exists(ctx, src)
	}
	for _, f := range recreatePreview(t, master, nil).Restore {
		if f.KeptOn != nil || f.KeptOnUnknown != nil {
			t.Fatalf("a recreate on the host keeping the data named it elsewhere: %+v", f)
		}
	}
	disk.mu.Lock()
	delete(disk.live, appspec.VolumeName(app.ID, "CONFIG"))
	disk.mu.Unlock()
	if read := recreatePreview(t, master, &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: runPoint(t, master, "point-1"), HostID: "member-1"}); slices.ContainsFunc(read.Restore, func(f protocol.AppRestoreFolder) bool { return f.KeptOn != nil || f.KeptOnUnknown != nil }) {
		t.Fatalf("no kept data, yet named: %+v", read.Restore)
	}
}

// The recreate preview checks the record the recreate makes, with an operator's share folder
// repointed to the copy restored beside it, as a replace's preview does.
func TestAppRecreatePreviewChecksTheRecordItMakes(t *testing.T) {
	master, _, _, _, _ := appRecreateLab(t)
	long := strings.Repeat("folder/", 144) + "media" // 1013 bytes; the copy beside it is past the 1024 a share folder may have
	read := recreatePreview(t, master, &protocol.AppRestoreRecreateRequest{RepositoryID: "repo-1", RecoveryPointID: runPoint(t, master, "point-1"),
		Storage: []protocol.AppStorage{{Variable: "MEDIA", Target: "share-1", Path: long}}})
	if !strings.Contains(read.Refusal, "share folder must be a relative path") {
		t.Fatalf("preview of a record that cannot be written = %+v", read.Refusal)
	}
}
