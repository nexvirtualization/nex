// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// restoreDisk stands in for the hosts' application folders: each folder's contents, the copy a
// restore staged beside it and the contents a swap kept, by folder. It follows the host steps'
// rules, and can stop the process (cancel the driver's context) at one of the steps that change a
// folder: before the change, after it without answering, or after answering.
type restoreDisk struct {
	mu                  sync.Mutex
	live, stage, prev   map[string]string
	marked              map[string]bool // beside folders their restore still marks
	free                uint64
	steps, remote       int
	crashAt             int
	mode                string
	cancel              context.CancelFunc
	during              func(step string) // runs at each step that changes a folder
	slow                time.Duration     // how long a stage takes over each byte it reads
	refuseAt            int               // the step the host refuses
	stagedWhileUnbound  bool
	stagedWhileUnheldBy string
}

func restoreDiskKey(src vmhost.AppFolderSource) string {
	return cmp.Or(src.Volume, src.StorageID+":"+path.Join(src.Directory, src.Path))
}

func besideDiskKey(src vmhost.AppFolderSource, name string) string {
	return src.StorageID + ":" + path.Join(src.Directory, path.Dir(src.Path), name)
}

func fakeRestoreDisk(t *testing.T) *restoreDisk {
	t.Helper()
	d := &restoreDisk{live: map[string]string{}, stage: map[string]string{}, prev: map[string]string{}, marked: map[string]bool{}, free: 1 << 40}
	saved := []any{readAppFolder, measureAppFolder, appBackupStopPoll, stageAppFolder, swapAppFolder, removeStagedAppFolder, dropRetainedAppFolder,
		appFolderFreeSpace, besideFolderName, createBesideFolder, settleBesideFolder, appFolderExists, removeEmptyAppFolder}
	t.Cleanup(func() {
		appRestoreWork.Wait()
		readAppFolder, measureAppFolder, appBackupStopPoll = saved[0].(func(context.Context, vmhost.AppFolderSource, bool, io.Writer) (vmhost.AppFolderCopy, error)),
			saved[1].(func(context.Context, vmhost.AppFolderSource, time.Duration) (int64, error)), saved[2].(time.Duration)
		stageAppFolder = saved[3].(func(context.Context, vmhost.AppFolderSource, string, io.Reader, string, int64) error)
		swapAppFolder, removeStagedAppFolder, dropRetainedAppFolder = saved[4].(func(context.Context, vmhost.AppFolderSource, string) error),
			saved[5].(func(context.Context, vmhost.AppFolderSource, string) error), saved[6].(func(context.Context, vmhost.AppFolderSource, string) error)
		appFolderFreeSpace = saved[7].(func(context.Context, vmhost.AppFolderSource) (uint64, error))
		besideFolderName = saved[8].(func(context.Context, vmhost.AppFolderSource, time.Time) (string, error))
		createBesideFolder = saved[9].(func(context.Context, vmhost.AppFolderSource, string, string) (vmhost.AppFolderSource, error))
		settleBesideFolder = saved[10].(func(context.Context, vmhost.AppFolderSource, string, string) error)
		appFolderExists = saved[11].(func(context.Context, vmhost.AppFolderSource) (bool, error))
		removeEmptyAppFolder = saved[12].(func(context.Context, vmhost.AppFolderSource, string) error)
	})
	appBackupStopPoll = 5 * time.Millisecond
	measureAppFolder = func(context.Context, vmhost.AppFolderSource, time.Duration) (int64, error) { return 0, nil }
	readAppFolder = func(_ context.Context, src vmhost.AppFolderSource, _ bool, w io.Writer) (vmhost.AppFolderCopy, error) {
		d.mu.Lock()
		data := d.live[restoreDiskKey(src)]
		d.mu.Unlock()
		if _, err := io.WriteString(w, data); err != nil {
			return vmhost.AppFolderCopy{}, err
		}
		sum := sha256.Sum256([]byte(data))
		return vmhost.AppFolderCopy{SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(data)), Files: 1}, nil
	}
	appFolderFreeSpace = func(context.Context, vmhost.AppFolderSource) (uint64, error) { return d.free, nil }
	besideFolderName = func(_ context.Context, src vmhost.AppFolderSource, date time.Time) (string, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		name := path.Base(src.Path) + ".restored-" + date.UTC().Format("2006-01-02")
		for n := 2; ; n++ {
			if _, taken := d.live[besideDiskKey(src, name)]; !taken {
				return name, nil
			}
			name = fmt.Sprintf("%s.restored-%s-%d", path.Base(src.Path), date.UTC().Format("2006-01-02"), n)
		}
	}
	stageAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, _ string, r io.Reader, sha string, size int64) error {
		var data []byte
		for byte := make([]byte, 1); int64(len(data)) <= size; {
			n, err := r.Read(byte)
			data = append(data, byte[:n]...)
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			time.Sleep(d.slow)
		}
		return d.step(ctx, "stage", func(key string) error {
			if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != sha || int64(len(data)) != size {
				return errors.New("the restored copy does not match the backup")
			}
			if _, swapped := d.prev[key]; !swapped {
				d.stage[key] = string(data)
			}
			return nil
		}, src)
	}
	swapAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, _ string) error {
		return d.step(ctx, "swap", func(key string) error {
			staged, retained := d.has(d.stage, key), d.has(d.prev, key)
			current := d.has(d.live, key)
			switch {
			case !staged && retained && current:
				return nil
			case !staged:
				return errors.New("nothing is staged to put in place")
			case retained && current:
				return errors.New("changed during the restore")
			case current:
				d.prev[key] = d.live[key]
			case !retained:
				d.prev[key] = ""
			}
			d.live[key] = d.stage[key]
			delete(d.stage, key)
			return nil
		}, src)
	}
	removeStagedAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, _ string) error {
		return d.step(ctx, "undo", func(key string) error {
			delete(d.stage, key)
			return nil
		}, src)
	}
	dropRetainedAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, _ string) error {
		return d.step(ctx, "drop", func(key string) error {
			if d.has(d.stage, key) || !d.has(d.live, key) {
				return errors.New("the restored copy is not in place")
			}
			delete(d.prev, key)
			return nil
		}, src)
	}
	createBesideFolder = func(ctx context.Context, src vmhost.AppFolderSource, _, name string) (vmhost.AppFolderSource, error) {
		beside := besideDiskKey(src, name)
		return src, d.step(ctx, "create", func(key string) error {
			_, taken := d.live[beside]
			switch {
			case d.has(d.stage, key) && taken && !d.marked[beside]:
				return errors.New(name + " already exists; choose another name")
			case d.has(d.stage, key):
				d.live[beside], d.marked[beside] = d.stage[key], true
				delete(d.stage, key)
			case !taken || !d.marked[beside]:
				return errors.New("nothing is staged to put beside the folder")
			}
			return nil
		}, src)
	}
	settleBesideFolder = func(ctx context.Context, src vmhost.AppFolderSource, _, name string) error {
		return d.step(ctx, "settle", func(key string) error {
			if d.has(d.stage, key) {
				return errors.New("the restored folder is not in place")
			}
			delete(d.marked, besideDiskKey(src, name))
			return nil
		}, src)
	}
	appFolderExists = func(_ context.Context, src vmhost.AppFolderSource) (bool, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.has(d.live, restoreDiskKey(src)), nil
	}
	removeEmptyAppFolder = func(ctx context.Context, src vmhost.AppFolderSource, _ string) error {
		return d.step(ctx, "remove-empty", func(key string) error {
			if d.has(d.stage, key) || d.has(d.prev, key) {
				return errors.New("the restored copy is not undone")
			}
			if data, ok := d.live[key]; ok && data == "" {
				delete(d.live, key)
			}
			return nil
		}, src)
	}
	return d
}

func (d *restoreDisk) has(m map[string]string, key string) bool {
	_, ok := m[key]
	return ok
}

// step makes one change to a folder, stopping the process at the armed step.
func (d *restoreDisk) step(ctx context.Context, name string, change func(key string) error, src vmhost.AppFolderSource) error {
	d.mu.Lock()
	during := d.during
	d.mu.Unlock()
	if during != nil {
		during(name)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err // a stopped process changes nothing more
	}
	if ctx.Value(http.ServerContextKey) != nil {
		d.remote++
	}
	d.steps++
	if d.refuseAt == d.steps {
		return errors.New("the host refused the step")
	}
	crash := d.crashAt == d.steps
	if crash && d.mode == "before" {
		d.cancel()
		return context.Canceled
	}
	if err := change(restoreDiskKey(src)); err != nil {
		return err
	}
	if crash {
		d.cancel()
		if d.mode == "after" {
			return context.Canceled
		}
	}
	return nil
}

// arm stops the process at the given step from now, in mode, by cancelling with cancel.
func (d *restoreDisk) arm(step int, mode string, cancel context.CancelFunc) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.crashAt, d.mode, d.cancel = 0, mode, cancel
	if step > 0 {
		d.crashAt = d.steps + step
	}
}

func (d *restoreDisk) snapshot() (live, stage, prev map[string]string, marked map[string]bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return maps.Clone(d.live), maps.Clone(d.stage), maps.Clone(d.prev), maps.Clone(d.marked)
}

func (d *restoreDisk) set(live map[string]string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	maps.Copy(d.live, live)
}

const restoreOtherApp = "33333333-3333-4333-8333-333333333333"

// appRestoreLab is the backup lab with a recovery point of its application, Notes: its settings in
// a "This host" volume on the master, its data in its own folder on a share and its media in a
// share folder the operator picked, which another application maps too. Since the point, Notes'
// answers and every folder changed, and a folder was added.
func appRestoreLab(t *testing.T) (master, member *Store, f *fakeCluster, app protocol.Application, disk *restoreDisk) {
	t.Helper()
	ctx := context.Background()
	master, member, f, app = appBackupLab(t)
	share := labSharedStorage(t)
	share.ID, share.Name = "share-1", "media-share"
	writeAppliedClusterStorage(t, master, share)
	disk = fakeRestoreDisk(t)
	withSecret := backupTestApplication(app.ID, "Notes")
	other := backupTestApplication(restoreOtherApp, "Other")
	other.Settings.Answers["PORT"], other.Settings.HostIDs = "8090", []string{"master-1"}
	other.Settings.Advanced.Mounts = []protocol.AppMount{{Service: "web", Path: "/media", Storage: protocol.AppStorage{Variable: "MEDIA", Target: "share-1", Path: "library"}}}
	other.Desired, other.Revision, other.CreatedAt, other.UpdatedAt = protocol.AppRunning, 1, time.Now().UTC(), time.Now().UTC()
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		notes := &a.Applications[0]
		notes.Compose = withSecret.Compose
		notes.Settings.Answers = map[string]string{"PORT": "9090", "SECRET": "hunter2-long"}
		notes.Settings.Advanced.Mounts = []protocol.AppMount{
			{Service: "web", Path: "/data", Storage: protocol.AppStorage{Variable: "DATA", Target: "share-1"}},
			{Service: "web", Path: "/media", Storage: protocol.AppStorage{Variable: "MEDIA", Target: "share-1", Path: "library"}},
		}
		notes.Revision++
		a.Applications = append(a.Applications, other)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	disk.set(map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-1", "share-1:nex/apps/" + app.Folder + "/DATA": "data-1", "share-1:library": "media-1"})
	point := appBackupNow("point-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true, "DATA": true, "MEDIA": true})
	if result := captureWithPasses(t, master, f, point); result.Status != "succeeded" {
		t.Fatalf("capture = %+v", result)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		notes := &a.Applications[0]
		notes.Settings.Answers = map[string]string{"PORT": "9091", "SECRET": "changed-secret"}
		notes.Settings.Advanced.Mounts = append(notes.Settings.Advanced.Mounts,
			protocol.AppMount{Service: "web", Path: "/cache", Storage: protocol.AppStorage{Variable: "CACHE", Target: protocol.AppStorageHost}})
		notes.Revision++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		appsPass(ctx, master, f)
	}
	disk.set(map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-2", "share-1:nex/apps/" + app.Folder + "/DATA": "data-2",
		"share-1:library": "media-2", appspec.VolumeName(app.ID, "CACHE"): "cache-2"})
	return master, member, f, appsRecord(t, master).Applications[0], disk
}

func appRestoreReplace(id, appID, pointID string) protocol.Command {
	return protocol.Command{OperationID: id, Kind: protocol.BackupKindAppRestoreReplace,
		AppRestoreReplace: &protocol.AppRestoreReplaceRequest{AppID: appID, RepositoryID: "repo-1", RecoveryPointID: pointID, ConfirmReplace: true}}
}

// restoreWithPasses executes a restore under ctx while the master's applications passes run beside it.
// A ctx a disk step cancelled stopped the process: it reports nothing, so the result is the run it
// recorded. A pass may have taken the restore up first, and then the command only waited for it.
func restoreWithPasses(t *testing.T, s *Store, f HostEnsurer, ctx context.Context, cmd protocol.Command) protocol.Result {
	t.Helper()
	done := make(chan protocol.Result, 1)
	go func() {
		result, err := executeBackupCommand(ctx, s.dir, copyState(s.State), cmd)
		if err != nil {
			result.Error = err.Error()
		}
		done <- result
	}()
	for {
		select {
		case result := <-done:
			if ctx.Err() != nil {
				appRestoreWork.Wait()
				if run, err := loadClusterBackupRun(s, cmd.OperationID); err == nil {
					return appRestoreResult(run)
				}
			}
			return result
		case <-time.After(10 * time.Millisecond):
			appsPass(ctx, s, f)
		}
	}
}

// settleWithPasses runs applications passes, as a restarted master does, until the run has ended;
// next gives each restart its context, which a disk step may cancel again.
func settleWithPasses(t *testing.T, s *Store, f HostEnsurer, id string, next func() context.Context) protocol.BackupRun {
	t.Helper()
	ctx := next()
	deadline := time.Now().Add(20 * time.Second)
	for {
		appsPass(ctx, s, f)
		if run, err := loadClusterBackupRun(s, id); err == nil && (run.Status == "succeeded" || run.Status == "failed") {
			appRestoreWork.Wait()
			appsPass(context.Background(), s, f)
			return run
		}
		if time.Now().After(deadline) {
			run, _ := loadClusterBackupRun(s, id)
			t.Fatalf("the restore never ended: %+v", run)
		}
		if ctx.Err() != nil {
			appRestoreWork.Wait()
			ctx = next()
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A replace puts the point's folders back where Nex made them, restores the share folder the
// operator picked beside the original and repoints the application to it, leaves the original and
// a folder the point does not have alone, and writes the point's answers over the application's
// own identity and placement. A retry under its operation ID changes nothing.
func TestAppRestoreReplacePutsThePointBackAndRepointsAnOperatorFolder(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appRestoreLab(t)
	date := time.Now().UTC().Format("2006-01-02")
	beside := "library.restored-" + date

	// The dialog's read: what happens to each folder, and the point's record without its password.
	r := ExecuteAppsRequest(ctx, master, protocol.ClusterRequest{RequestID: "r-1", ClusterID: "cluster-1", HostID: "master-1", Action: protocol.AppsRequestBackupPoint,
		Apps: &protocol.AppsQuery{ApplicationID: app.ID, RepositoryID: "repo-1", RecoveryPointID: runPoint(t, master, "point-1")}})
	if r.Status != "succeeded" || r.Apps == nil || r.Apps.BackupPoint == nil {
		t.Fatalf("point read = %+v", r)
	}
	if raw, _ := json.Marshal(r); strings.Contains(string(raw), "hunter2") || strings.Contains(string(raw), "changed-secret") {
		t.Fatalf("a password in the point read: %s", raw)
	}
	read := r.Apps.BackupPoint
	actions := map[string]string{}
	for _, folder := range read.Restore {
		actions[folder.Variable] = strings.Join(slices.DeleteFunc([]string{folder.Action, folder.Beside, folder.Reason, folder.HostID}, func(s string) bool { return s == "" }), " ")
	}
	if read.Refusal != "" || !maps.Equal(actions, map[string]string{"CONFIG": "overwrite master-1", "DATA": "overwrite", "MEDIA": "beside " + beside,
		"CACHE": "keep not-in-point master-1"}) || read.Application.Settings.Answers["PORT"] != "9090" {
		t.Fatalf("restore preview = %v, refusal %q, answers %v", actions, read.Refusal, read.Application.Settings.Answers)
	}

	disk.during = func(step string) {
		if step != "stage" {
			return
		}
		held, _ := appsRecord(t, master).Application(app.ID)
		f.mu.Lock()
		asks := f.asks["master-1"]
		bound := len(asks) > 0 && slices.ContainsFunc(asks[len(asks)-1].Binds, func(b protocol.AppsBind) bool { return strings.HasPrefix(b.Name, app.ID+"/") })
		f.mu.Unlock()
		disk.mu.Lock()
		disk.stagedWhileUnbound = disk.stagedWhileUnbound || bound
		if held.BackupHold == nil || appsPrevious().Apps[app.ID].HeldStopped != "restore-1" {
			disk.stagedWhileUnheldBy = "staged while running"
		}
		disk.mu.Unlock()
	}
	// Until the application's host answers that it stopped, nothing is staged.
	f.mu.Lock()
	f.silent["master-1"] = true
	f.mu.Unlock()
	time.AfterFunc(300*time.Millisecond, func() {
		f.mu.Lock()
		delete(f.silent, "master-1")
		f.mu.Unlock()
	})
	cmd := appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result == nil {
		t.Fatalf("admission = %+v", response)
	}
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result == nil {
		t.Fatalf("the same restore again = %+v", response)
	}
	other := appRestoreReplace("restore-1", app.ID, runPoint(t, master, "point-1"))
	other.AppRestoreReplace.RecoveryPointID = "point-2"
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &other}); !errors.Is(response.Err, ErrBackupConflict) {
		t.Fatalf("another restore under the same operation ID = %+v", response)
	}
	if result := restoreWithPasses(t, master, f, ctx, cmd); result.Status != "succeeded" {
		t.Fatalf("restore = %+v", result)
	}
	if disk.stagedWhileUnheldBy != "" || disk.stagedWhileUnbound {
		t.Fatalf("staged while the application was not held stopped (%q) or its share folders were bound (%v)", disk.stagedWhileUnheldBy, disk.stagedWhileUnbound)
	}
	live, stage, prev, marked := disk.snapshot()
	want := map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-1", "share-1:nex/apps/" + app.Folder + "/DATA": "data-1",
		"share-1:library": "media-2", "share-1:" + beside: "media-1", appspec.VolumeName(app.ID, "CACHE"): "cache-2"}
	if !maps.Equal(live, want) || len(stage) != 0 || len(prev) != 0 || len(marked) != 0 {
		t.Fatalf("folders = %v, staged %v, kept %v, marked %v", live, stage, prev, marked)
	}
	run, err := loadClusterBackupRun(master, "restore-1")
	if err != nil || run.Status != "succeeded" || run.Stage != restoreCommitting || len(run.AppRestore) != 3 {
		t.Fatalf("run = %+v, %v", run, err)
	}
	if named := appsRecord(t, master).OperationApps["restore-1"]; named != app.ID {
		t.Fatalf("the restore names application %q", named)
	}
	if pins := master.pointsInUse(); len(pins) != 0 {
		t.Fatalf("points in use after the restore = %+v", pins)
	}
	restored, _ := appsRecord(t, master).Application(app.ID)
	mounts := restored.Settings.Advanced.Mounts
	if restored.ID != app.ID || restored.Settings.Name != "Notes" || restored.Settings.Answers["PORT"] != "9090" || restored.Settings.Answers["SECRET"] != "hunter2-long" ||
		len(mounts) != 3 || mounts[1].Storage.Path != beside || mounts[2].Storage.Variable != "CACHE" || restored.Revision != app.Revision+1 ||
		!slices.Equal(restored.Settings.HostIDs, app.Settings.HostIDs) {
		t.Fatalf("restored record = %+v", restored)
	}
	if sharing, _ := appsRecord(t, master).Application(restoreOtherApp); sharing.Settings.Advanced.Mounts[0].Storage.Path != "library" {
		t.Fatalf("another application's folder was repointed: %+v", sharing.Settings.Advanced.Mounts)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the restore: hold %+v, deployed %v", hold, deployed)
	}
	f.mu.Lock()
	asks := f.asks["master-1"]
	rebound := slices.ContainsFunc(asks[len(asks)-1].Binds, func(b protocol.AppsBind) bool { return b.Path == beside })
	f.mu.Unlock()
	if !rebound {
		t.Fatal("the restored folder is not bound after the restore")
	}

	steps := disk.steps
	again, err := executeBackupCommand(ctx, master.dir, copyState(master.State), cmd)
	if err != nil || again.Status != "succeeded" || disk.steps != steps {
		t.Fatalf("a retry under the same operation ID = %+v, %v, steps %d then %d", again, err, steps, disk.steps)
	}
	if record, _ := appsRecord(t, master).Application(app.ID); record.Revision != restored.Revision {
		t.Fatal("a retry wrote the record again")
	}
	if pins := master.pointsInUse(); len(pins) != 0 {
		t.Fatalf("a retry left the point in use: %+v", pins)
	}
}

// A restore whose record conflicts with the cluster, here the point's port that another application
// took since, is refused with the reason before anything stops, and the application keeps running.
// So is one whose folders do not fit beside themselves, and a point whose folder copy or manifest no
// longer matches what was catalogued.
func TestAppRestoreReplaceRefusesBeforeTheApplicationStops(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appRestoreLab(t)
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	refused := func(id, reason string) {
		t.Helper()
		result := restoreWithPasses(t, master, f, ctx, appRestoreReplace(id, app.ID, runPoint(t, master, "point-1")))
		if result.Status != "failed" || !strings.Contains(result.Error, reason) {
			t.Fatalf("%s = %+v", id, result)
		}
		if f.saw("stack rm") || disk.steps != 0 {
			t.Fatalf("%s stopped the application (%v) or changed a folder (%d steps)", id, f.saw("stack rm"), disk.steps)
		}
		if hold, _ := appHeld(t, master, f, app); hold != nil {
			t.Fatalf("%s held the application", id)
		}
		if record, _ := appsRecord(t, master).Application(app.ID); record.Revision != app.Revision {
			t.Fatalf("%s wrote the record", id)
		}
		if pins := master.pointsInUse(); len(pins) != 0 {
			t.Fatalf("%s left its pin: %+v", id, pins)
		}
	}
	disk.free = 4
	refused("no-room", "need")
	disk.free = 1 << 40

	run, _ := loadClusterBackupRun(master, "point-1")
	repo, _ := GetClusterBackupRepository(master, "repo-1")
	dir := filepath.Join(repo.MountPath, filepath.FromSlash(run.PointPath))
	folder := filepath.Join(dir, "volumes", "config.tar")
	good, err := os.ReadFile(folder)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(folder, []byte("config-X"), 0600); err != nil {
		t.Fatal(err)
	}
	refused("corrupt-tar", "digest mismatch")
	if err := os.WriteFile(folder, good, 0600); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(strings.Replace(string(manifest), `"9090"`, `"9092"`, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	result := restoreWithPasses(t, master, f, ctx, appRestoreReplace("corrupt-manifest", app.ID, runPoint(t, master, "point-1")))
	if result.Status != "failed" || disk.steps != 0 || f.saw("stack rm") {
		t.Fatalf("a changed manifest = %+v, steps %d", result, disk.steps)
	}
}

// Stopped at any step, before or after the step took effect, and again as it is taken up, a restore
// is taken up from its run by a retry under its operation ID and finishes: every folder holds the
// point's data, the record matches, nothing the restore staged or kept is left, and the hold ends.
// The retry reads the point its run bound, though the listing changed since, and a stalled run's
// settlement, which knows nothing of the restore, keeps the stage it reached.
func TestAppRestoreReplaceRetryAfterCrash(t *testing.T) {
	master, _, f, app, disk := appRestoreLab(t)
	before := map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-2", "share-1:nex/apps/" + app.Folder + "/DATA": "data-2", "share-1:library": "media-2",
		appspec.VolumeName(app.ID, "CACHE"): "cache-2"}
	listing, ok := master.backupListing("repo-1")
	if !ok {
		t.Fatal("repository not listed")
	}
	changed := listing
	changed.Points = slices.Clone(listing.Points)
	for i := range changed.Points {
		changed.Points[i].ManifestSHA256 = strings.Repeat("e", 64)
	}
	n := 0
	for step := 1; ; step++ {
		last := false
		for _, mode := range []string{"before", "after", "acked", "twice", "stalled"} {
			n++
			id := fmt.Sprintf("crash-%d-%s", step, mode)
			disk.set(before)
			for key := range disk.live {
				if strings.Contains(key, ".restored-") {
					delete(disk.live, key)
				}
			}
			record, _ := appsRecord(t, master).Application(app.ID)
			ctx, cancel := context.WithCancel(context.Background())
			first := mode
			switch mode {
			case "twice":
				first = "after"
			case "stalled":
				first = "acked"
			}
			disk.arm(step, first, cancel)
			steps := disk.steps
			cmd := appRestoreReplace(id, app.ID, runPoint(t, master, "point-1"))
			result := restoreWithPasses(t, master, f, ctx, cmd)
			appRestoreWork.Wait()
			if ctx.Err() == nil {
				last = true // the restore ended before the step: every step was tried
			} else {
				if run, _ := loadClusterBackupRun(master, id); mode == "stalled" && (run.Status == "pending" || run.Status == "needs_attention") {
					// As a stalled run's watchdog settles it, from the run as it was reserved.
					run.Stage, run.Status, run.AppRestore = "run_deadline", "needs_attention", nil
					if err := SettleClusterBackupRun(master, run, nil); err != nil {
						t.Fatal(id, err)
					}
				}
				if err := writeBackupListing(master, changed); err != nil {
					t.Fatal(err)
				}
				for retries := 1; ; retries++ {
					ctx, cancel := context.WithCancel(context.Background())
					if mode == "twice" && retries == 1 {
						disk.arm(1, "after", cancel) // and again at the first step it takes up
					} else {
						disk.arm(0, "", cancel)
					}
					result = restoreWithPasses(t, master, f, ctx, cmd)
					appRestoreWork.Wait()
					if ctx.Err() == nil {
						break
					}
				}
				if err := writeBackupListing(master, listing); err != nil {
					t.Fatal(err)
				}
			}
			run, _ := loadClusterBackupRun(master, id)
			if result.Status != "succeeded" || run.Status != "succeeded" || run.Stage != restoreCommitting {
				t.Fatalf("%s = %+v, run %+v", id, result, run)
			}
			appsPass(context.Background(), master, f)
			live, stage, prev, marked := disk.snapshot()
			now, _ := appsRecord(t, master).Application(app.ID)
			restoredTo := maps.Clone(before)
			for key, data := range map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-1", "share-1:nex/apps/" + app.Folder + "/DATA": "data-1",
				"share-1:" + path.Base(now.Settings.Advanced.Mounts[1].Storage.Path): "media-1"} {
				restoredTo[key] = data
			}
			if len(stage) != 0 || len(prev) != 0 || len(marked) != 0 || !maps.Equal(live, restoredTo) || now.Revision != record.Revision+1 || now.Settings.Answers["PORT"] != "9090" {
				t.Fatalf("%s left folders %v, staged %v, kept %v, marked %v (%d steps), record %+v", id, live, stage, prev, marked, disk.steps-steps, now.Settings)
			}
			if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
				t.Fatalf("%s: hold %+v, deployed %v", id, hold, deployed)
			}
			// Put the record back as it was, for the next run.
			if err := changeClusterApps(context.Background(), master, "cluster-1", func(a *protocol.ClusterApps) error {
				a.Applications[0] = record
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			appsPass(context.Background(), master, f)
		}
		if last {
			break
		}
	}
	t.Logf("%d crashes", n)
}

// A restore whose drive stops before it starts, as a stopping master's does, is still pending: its
// result says so, and the master's journal keeps the command pending for the next drive.
func TestAppRestorePendingRunIsReportedPending(t *testing.T) {
	master, _, _, app, _ := appRestoreLab(t)
	cmd := appRestoreReplace("pending-1", app.ID, runPoint(t, master, "point-1"))
	if response := acceptBackupRequest(context.Background(), master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
		t.Fatalf("admission = %+v", response)
	}
	stopping, cancel := context.WithCancel(context.Background())
	cancel()
	result, err := executeAppRestore(stopping, master, cmd, time.Now().UTC())
	if run, _ := loadClusterBackupRun(master, "pending-1"); err != nil || result.Status != "pending" || run.Status != "pending" {
		t.Fatalf("stopped drive = %+v %v, run %+v", result, err, run)
	}
	if err := completeBackgroundManagedCommand(master, managedCompletion{result: result, background: true}, nil); err != nil {
		t.Fatal(err)
	}
	if entry := master.State.Journal["pending-1"]; entry.Status != "pending" {
		t.Fatalf("journal = %+v", entry)
	}
}

// A retry that finds the restore's run but no journal entry, as on a newly promoted master,
// is told the run is pending: the applications pass drives it.
func TestAppRestoreRetryWithoutJournalEntryIsPending(t *testing.T) {
	master, _, _, app, _ := appRestoreLab(t)
	cmd := appRestoreReplace("retry-1", app.ID, runPoint(t, master, "point-1"))
	if response := acceptBackupRequest(context.Background(), master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
		t.Fatalf("admission = %+v", response)
	}
	delete(master.State.Journal, "retry-1")
	if response := acceptBackupRequestUnrecorded(context.Background(), master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
		t.Fatalf("retry = %+v", response)
	}
}

// A restore taken up once its record is written, that cannot read whether it still holds the
// application, stops there: it neither ends the hold nor drops the folders' previous contents.
func TestAppRestoreCommittingWaitsWhenTheHoldCannotBeRead(t *testing.T) {
	master, _, f, app, disk := appRestoreLab(t)
	ctx, cancel := context.WithCancel(context.Background())
	disk.during = func(step string) {
		if step == "create" { // the last folder put in place: the process stops once it is
			disk.mu.Lock()
			disk.crashAt, disk.mode, disk.cancel = disk.steps+1, "acked", cancel
			disk.mu.Unlock()
		}
	}
	cmd := appRestoreReplace("unread-1", app.ID, runPoint(t, master, "point-1"))
	restoreWithPasses(t, master, f, ctx, cmd)
	appRestoreWork.Wait()
	disk.during = nil
	if run, _ := loadClusterBackupRun(master, "unread-1"); run.Stage != restoreCommitting {
		t.Fatalf("stopped at %+v", run)
	}
	peer, err := loadClusterPeer(master)
	if err != nil {
		t.Fatal(err)
	}
	peer.Transfer = &clusterTransferRecord{Frozen: true} // as a master change freezes the record
	if err := saveClusterPeer(master, peer); err != nil {
		t.Fatal(err)
	}
	result, _ := executeAppRestore(context.Background(), master, cmd, time.Now().UTC())
	_, _, prev, _ := disk.snapshot()
	if result.Status != "needs_attention" || len(prev) == 0 {
		t.Fatalf("taken up without the record = %+v, kept %v", result, prev)
	}
	peer.Transfer = nil
	if err := saveClusterPeer(master, peer); err != nil {
		t.Fatal(err)
	}
	if hold, _ := appHeld(t, master, f, app); hold == nil {
		t.Fatal("the hold ended without the record")
	}
	if result := restoreWithPasses(t, master, f, context.Background(), cmd); result.Status != "succeeded" {
		t.Fatalf("retry = %+v", result)
	}
}

// A restore whose process stopped once it held the application, before it recorded the write
// stage, is taken up with the plan and the hold it made and finishes.
func TestAppRestoreHeldBeforeWritingIsTakenUp(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appRestoreLab(t)
	cmd := appRestoreReplace("held-1", app.ID, runPoint(t, master, "point-1"))
	if response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd}); response.Err != nil || response.Result.Status != "pending" {
		t.Fatalf("admission = %+v", response)
	}
	r := &appRestore{ctx: ctx, s: master}
	r.run, _ = loadClusterBackupRun(master, "held-1")
	if _, err := r.point(); err != nil {
		t.Fatal(err)
	}
	membership, apps, err := clusterApps(master)
	if err != nil {
		t.Fatal(err)
	}
	held, err := r.plan(membership, apps)
	if err == nil {
		err = r.hold(held)
	}
	if run, _ := loadClusterBackupRun(master, "held-1"); err != nil || run.Stage != restoreStaging {
		t.Fatalf("held = %v, run %+v", err, run)
	}
	if result := restoreWithPasses(t, master, f, ctx, cmd); result.Status != "succeeded" {
		t.Fatalf("taken up = %+v", result)
	}
	appsPass(ctx, master, f)
	live, stage, prev, _ := disk.snapshot()
	now, _ := appsRecord(t, master).Application(app.ID)
	if live[appspec.VolumeName(app.ID, "CONFIG")] != "config-1" || len(stage) != 0 || len(prev) != 0 || now.Settings.Answers["PORT"] != "9090" {
		t.Fatalf("folders %v, staged %v, kept %v, answers %v", live, stage, prev, now.Settings.Answers)
	}
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("hold %+v, deployed %v", hold, deployed)
	}
}

// A step that fails once the application is held, here the host refusing the second folder's copy,
// removes what the restore wrote and fails the run, which ends the hold: the application starts
// again on its own data under its own record.
func TestAppRestoreReplaceFailedWriteLeavesTheApplicationAsItWas(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appRestoreLab(t)
	before, _, _, _ := disk.snapshot()
	disk.mu.Lock()
	disk.refuseAt = disk.steps + 2
	disk.mu.Unlock()
	result := restoreWithPasses(t, master, f, ctx, appRestoreReplace("refused-1", app.ID, runPoint(t, master, "point-1")))
	appRestoreWork.Wait()
	run, _ := loadClusterBackupRun(master, "refused-1")
	live, stage, prev, marked := disk.snapshot()
	if result.Status != "failed" || run.Status != "failed" || !maps.Equal(live, before) || len(stage) != 0 || len(prev) != 0 || len(marked) != 0 {
		t.Fatalf("refused restore = %+v, run %+v; folders %v staged %v kept %v marked %v", result, run, live, stage, prev, marked)
	}
	appsPass(ctx, master, f)
	if hold, deployed := appHeld(t, master, f, app); hold != nil || !deployed {
		t.Fatalf("after the refused restore: hold %+v, deployed %v", hold, deployed)
	}
	if now, _ := appsRecord(t, master).Application(app.ID); now.Revision != app.Revision {
		t.Fatalf("the refused restore wrote the record: revision %d of %d", now.Revision, app.Revision)
	}
}

// A point folder with no location in the application gets a "This host" volume on the
// application's host, here a package folder an update since removed; the other folders stay.
func TestAppRestoreReplaceGivesAFolderWithNoLocationAHostVolume(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appBackupLabWithFolder(t)
	result := restoreWithPasses(t, master, f, ctx, appRestoreReplace("restore-new", app.ID, runPoint(t, master, "point-1")))
	if result.Status != "succeeded" {
		t.Fatalf("restore = %+v", result)
	}
	restored, _ := appsRecord(t, master).Application(app.ID)
	if !slices.Contains(restored.Settings.Storage, protocol.AppStorage{Variable: "LOGS", Target: protocol.AppStorageHost}) || !strings.Contains(restored.Compose, "LOGS") {
		t.Fatalf("restored record = %+v", restored.Settings.Storage)
	}
	live, _, _, _ := disk.snapshot()
	if live[appspec.VolumeName(app.ID, "LOGS")] != "logs-1" || live[appspec.VolumeName(app.ID, "CONFIG")] != "config-1" {
		t.Fatalf("folders = %v", live)
	}
	run, _ := loadClusterBackupRun(master, "restore-new")
	if i := slices.IndexFunc(run.AppRestore, func(f protocol.AppRestoreFolder) bool { return f.Variable == "LOGS" }); i < 0 ||
		run.AppRestore[i].Action != protocol.AppRestoreNew || run.AppRestore[i].HostID != "master-1" {
		t.Fatalf("plan = %+v", run.AppRestore)
	}
}

// appBackupLabWithFolder is the backup lab whose point has a package folder, LOGS, that an update
// since removed from the application.
func appBackupLabWithFolder(t *testing.T) (*Store, *Store, *fakeCluster, protocol.Application, *restoreDisk) {
	t.Helper()
	ctx := context.Background()
	master, member, f, app := appBackupLab(t)
	disk := fakeRestoreDisk(t)
	withLogs := strings.Replace(appsCompose, "    PORT: Web port\n", "    PORT: Web port\n    LOGS: Log storage\n", 1)
	withLogs = strings.Replace(withLogs, `volumes: ["${CONFIG}:/config"]`, `volumes: ["${CONFIG}:/config", "${LOGS}:/logs"]`, 1)
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Compose = withLogs
		a.Applications[0].Settings.Storage = append(a.Applications[0].Settings.Storage, protocol.AppStorage{Variable: "LOGS", Target: protocol.AppStorageHost})
		a.Applications[0].Revision++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	disk.set(map[string]string{appspec.VolumeName(app.ID, "CONFIG"): "config-1", appspec.VolumeName(app.ID, "LOGS"): "logs-1"})
	if result := captureWithPasses(t, master, f, appBackupNow("point-1", app.ID, protocol.BackupCaptureStopped, map[string]bool{"CONFIG": true, "LOGS": true, "DATA": false})); result.Status != "succeeded" {
		t.Fatalf("capture = %+v", result)
	}
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Compose = appsCompose
		a.Applications[0].Settings.Storage = a.Applications[0].Settings.Storage[:1]
		a.Applications[0].Revision++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		appsPass(ctx, master, f)
	}
	disk.mu.Lock()
	delete(disk.live, appspec.VolumeName(app.ID, "LOGS"))
	disk.live[appspec.VolumeName(app.ID, "CONFIG")] = "config-2"
	disk.mu.Unlock()
	return master, member, f, appsRecord(t, master).Applications[0], disk
}

// A member keeps the application's "This host" volume: the master stages and swaps it there through
// the member's peer route, and the master alone writes the record.
func TestAppRestoreReplaceOfAVolumeAMemberKeeps(t *testing.T) {
	ctx := context.Background()
	master, member, f, app, disk := appBackupLabWithFolder(t)
	if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
		a.Applications[0].Settings.HostIDs = []string{member.State.HostID}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if result := restoreWithPasses(t, master, f, ctx, appRestoreReplace("restore-member", app.ID, runPoint(t, master, "point-1"))); result.Status != "succeeded" {
		t.Fatalf("restore = %+v", result)
	}
	live, stage, prev, _ := disk.snapshot()
	if live[appspec.VolumeName(app.ID, "CONFIG")] != "config-1" || len(stage) != 0 || len(prev) != 0 || disk.remote < 4 {
		t.Fatalf("folders %v, staged %v, kept %v, steps on the member %d", live, stage, prev, disk.remote)
	}
	run, _ := loadClusterBackupRun(master, "restore-member")
	if i := slices.IndexFunc(run.AppRestore, func(f protocol.AppRestoreFolder) bool { return f.Variable == "CONFIG" }); i < 0 || run.AppRestore[i].HostID != member.State.HostID {
		t.Fatalf("plan = %+v", run.AppRestore)
	}
	// A member neither admits a restore nor drives one.
	cmd := appRestoreReplace("restore-member-2", app.ID, runPoint(t, master, "point-1"))
	if response := acceptBackupRequest(ctx, member, BackupRequest{Command: &cmd}); response.Err == nil {
		t.Fatalf("a member admitted a restore: %+v", response)
	}
	steps := disk.steps
	if result := driveAppRestore(ctx, member, "restore-member"); result.Status == "pending" || disk.steps != steps {
		t.Fatalf("a member drove a restore: %+v, %d steps", result, disk.steps-steps)
	}
}

// Exercise the stage and its watchdog on the same clock, without timing replica writes and
// other restore steps that move no data.
func TestAppRestoreReplaceStagingLongerThanTheStallLimit(t *testing.T) {
	const data = "config-1"
	file := filepath.Join(t.TempDir(), "config.tar")
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(data))
	disk := fakeRestoreDisk(t)
	disk.slow = 400 * time.Millisecond
	previous := backupStallLimit
	backupStallLimit = 2 * time.Second
	t.Cleanup(func() { backupStallLimit = previous })
	synctest.Test(t, func(t *testing.T) {
		const id = "slow-1"
		size := int64(len(data))
		ctx, untrack := withBackupProgress(context.Background(), id)
		defer untrack()
		vmhost.TransferProgressFrom(ctx).Begin(protocol.BackupProgressRestore, 0, size)
		started := time.Now()
		ctx, stop := watchBackupStall(ctx, id, started)
		defer stop()
		r := appRestore{ctx: ctx, s: &Store{State: State{HostID: "master-1"}},
			run: protocol.BackupRun{OperationID: id, AppID: restoreOtherApp}}
		folder := protocol.AppRestoreFolder{Variable: "CONFIG", Storage: protocol.AppStorageHost}
		if err := r.stage(folder, file, hex.EncodeToString(sum[:]), size); err != nil {
			t.Fatalf("staging with moving data: %v", err)
		}
		progress, _ := backupProgressOf(id)
		if elapsed := time.Since(started); elapsed <= backupStallLimit || progress.DoneBytes != size {
			t.Fatalf("staged %d of %d bytes in %v", progress.DoneBytes, size, elapsed)
		}
	})
}

// A port another application takes while the restore holds the application is written with the
// restored record anyway, which the folders need, and the run says why the application cannot start.
// A restore keeps the application's hardware mappings but puts back the point's Compose file. A
// mapping to a service added since the point is refused before the application stops, not after
// its folders are replaced, when the final write would refuse it and leave the restore stuck.
func TestAppRestoreReplaceRefusesHardwareForAServiceThePointLacks(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appRestoreLab(t)
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		notes := &state.Membership.Apps.Applications[0]
		notes.Compose += "  worker:\n    image: example/worker:1\n"
		notes.Settings.HostIDs = []string{"master-1"}
		notes.Settings.Hardware = []protocol.AppHardware{{Service: "worker", HostID: "master-1", Devices: []protocol.VMDevice{{Address: "0000:01:00.0", VendorID: "1234", DeviceID: "5678"}}}}
		notes.Revision++
		err = validateAppHardware(state.Membership)
		if err == nil {
			err = saveClusterPeer(master, state)
		}
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
	result := restoreWithPasses(t, master, f, ctx, appRestoreReplace("worker-hardware", app.ID, runPoint(t, master, "point-1")))
	if result.Status != "failed" || !strings.Contains(result.Error, "hardware service worker does not exist") {
		t.Fatalf("restore = %+v", result)
	}
	if f.saw("stack rm") || disk.steps != 0 {
		t.Fatalf("restore stopped the application (%v) or changed a folder (%d steps)", f.saw("stack rm"), disk.steps)
	}
	if held, _ := appsRecord(t, master).Application(app.ID); held.BackupHold != nil {
		t.Fatalf("refused restore left the application held: %+v", held.BackupHold)
	}
}

// fillAppsRecord adds stopped applications to a until the cluster's replicated record would hold
// it with only margin bytes to spare, as fits reports.
func fillAppsRecord(t *testing.T, a *protocol.ClusterApps, margin int, fits func(protocol.ClusterApps) bool) {
	t.Helper()
	filler := func(i, pad int) protocol.Application {
		x := backupTestApplication(fmt.Sprintf("22222222-2222-4222-8222-%012d", i), fmt.Sprintf("Filler %d", i))
		x.Compose += "# " + strings.Repeat("a", pad) + "\n"
		x.Desired, x.Revision = protocol.AppStopped, 1
		return x
	}
	const full, most = 10000, 22000
	for i := 0; ; i++ {
		a.Applications = append(a.Applications, filler(i, full))
		if fits(*a) {
			continue
		}
		// Drop the one that does not fit and grow the one before it, which fits, into the room left:
		// less than one more filler, so it always ends within reach.
		a.Applications = a.Applications[:len(a.Applications)-1]
		last := len(a.Applications) - 1
		lo, hi := full, most
		for lo < hi {
			mid := (lo + hi + 1) / 2
			a.Applications[last] = filler(i-1, mid)
			if fits(*a) {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		if lo == most {
			t.Fatal("the room left is larger than one filler")
		}
		a.Applications[last] = filler(i-1, lo-margin)
		return
	}
}

// A restored record larger than the replicated record has room for is refused before the
// application stops, not by the final write after its folders are replaced.
func TestAppRestoreReplaceRefusesARecordTheReplicaHasNoRoomFor(t *testing.T) {
	// Without the check the restore never settles; the deadline turns that into a failure.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	master, _, f, app, disk := appRestoreLab(t)
	_, a, err := clusterApps(master)
	if err != nil {
		t.Fatal(err)
	}
	// The point's Compose file is about 400 bytes longer than the application's now; leave room
	// for the hold, not for the restored record.
	a.Applications[0].Compose = "services:\n  web:\n    image: example/notes:1.2.3\n"
	fillAppsRecord(t, &a, 250, func(a protocol.ClusterApps) bool { return appsReplicaFits(master, a) == nil })
	clusterPeerMu.Lock()
	state, err := loadClusterPeer(master)
	if err == nil {
		state.Membership.Apps = &a
		err = saveClusterPeer(master, state)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	result := restoreWithPasses(t, master, f, ctx, appRestoreReplace("no-room", app.ID, runPoint(t, master, "point-1")))
	if result.Status != "failed" || !strings.Contains(result.Error, "has no room") {
		t.Fatalf("restore = %+v", result)
	}
	if disk.steps != 0 {
		t.Fatalf("refused restore changed a folder (%d steps)", disk.steps)
	}
	if held, _ := appsRecord(t, master).Application(app.ID); held.BackupHold != nil {
		t.Fatalf("refused restore left the application held: %+v", held.BackupHold)
	}
}

// The restore's last write keeps the hold, records its operation and the application it names and
// updates the record, after the hold and the write have each advanced the generation, so a restored
// record that fits only without one of them is refused too. Each case fills the record with
// everything but one.
func TestAppReplaceCheckSizesTheRestoresLastWrite(t *testing.T) {
	for name, counted := range map[string]int{"hold and operation": 0, "operation's application": 1, "update": 2, "generation": 3} {
		t.Run(name, func(t *testing.T) {
			master, _, _, app, _ := appRestoreLab(t)
			membership, a, err := clusterApps(master)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == app.ID })
			// A time in whole seconds encodes shortest, and generation 8 is a digit short of 10.
			a.Applications[i].UpdatedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			a.Generation = 8
			fillAppsRecord(t, &a, 0, func(a protocol.ClusterApps) bool {
				if counted > 0 {
					a = copyClusterApps(&a)
					a.Applications[i].Revision++
					a.Applications[i].BackupHold = &protocol.AppBackupHold{OperationID: appRestoreSizingOperation, Since: appRestoreSizingTime}
					a.Generation++
					a.Operations = append(a.Operations, appRestoreSizingOperation)
				}
				if counted > 1 {
					a.OperationApps = map[string]string{appRestoreSizingOperation: app.ID}
				}
				if counted > 2 {
					a.Applications[i].UpdatedAt = appRestoreSizingTime
				}
				return appsReplicaFits(master, a) == nil
			})
			if err = appReplaceCheck(master, membership, a, a.Applications[i]); err == nil || !strings.Contains(err.Error(), "has no room") {
				t.Fatalf("record with no room for the restore's last write = %v", err)
			}
		})
	}
}

// A port another application took while the restore held its record is a real conflict now that
// applications publish ports on hosts: the data is restored and the restore says why it cannot start.
func TestAppRestoreReplaceReportsPortOverlapWhileHeld(t *testing.T) {
	ctx := context.Background()
	master, _, f, app, disk := appRestoreLab(t)
	var once sync.Once
	disk.during = func(step string) {
		once.Do(func() {
			if err := changeClusterApps(ctx, master, "cluster-1", func(a *protocol.ClusterApps) error {
				a.Applications[1].Settings.Answers["PORT"] = "9090"
				return nil
			}); err != nil {
				t.Error(err)
			}
		})
	}
	result := restoreWithPasses(t, master, f, ctx, appRestoreReplace("port-overlap", app.ID, runPoint(t, master, "point-1")))
	run, _ := loadClusterBackupRun(master, "port-overlap")
	restored, _ := appsRecord(t, master).Application(app.ID)
	if result.Status != "succeeded" || !strings.Contains(result.Error, "cannot start: Port 9090 is already used") || run.Error != result.Error ||
		restored.Settings.Answers["PORT"] != "9090" {
		t.Fatalf("restore with a port overlap = %+v, run error %q, answers %v", result, run.Error, restored.Settings.Answers)
	}
}

// Each restore needs its own cluster because the fixture IDs share a stack name.
// Replacement restores the archived folder and answers for the same application ID
// (v098 versions 2 and 4, v1 version 4). Recreate drops the unavailable Swarm network.
func TestAppRestoreFromFixtures(t *testing.T) {
	for _, tc := range []struct{ fixture, point, kind string }{
		{"v098", "pt-fixture-app-v2", protocol.BackupKindAppRestoreReplace},
		{"v098", "pt-fixture-app-v4", protocol.BackupKindAppRestoreReplace},
		{"v098", "pt-fixture-app-v4", protocol.BackupKindAppRestoreRecreate},
		{"v1", "pt-v1-app", protocol.BackupKindAppRestoreReplace},
		{"v1", "pt-v1-swarm-app", protocol.BackupKindAppRestoreReplace},
		{"v1", "pt-v1-swarm-app", protocol.BackupKindAppRestoreRecreate},
	} {
		t.Run(tc.fixture+"/"+tc.point+"/"+tc.kind, func(t *testing.T) {
			ctx := context.Background()
			master, _, f, _, disk := appRecreateLab(t)
			repo, _ := GetClusterBackupRepository(master, "repo-1")
			copyFixtureTree(t, filepath.Join("testdata", "backup-repository", tc.fixture), repo.MountPath)
			if _, err := master.refreshBackupListing(ctx, "repo-1"); err != nil {
				t.Fatal(err)
			}
			listed, err := listedBackupPoint(master, "repo-1", tc.point)
			if err != nil {
				t.Fatal(err)
			}
			m, _, err := validatedBackupRestoreManifest(ctx, master, repo, listed.Path, listed.ManifestSHA256)
			if err != nil {
				t.Fatal(err)
			}
			cmd := appRestoreReplace("restore-1", m.SourceAppID, tc.point)
			if tc.kind == protocol.BackupKindAppRestoreRecreate {
				rec, err := m.Application()
				if err != nil || len(rec.Settings.SwarmNetworks) != 1 {
					t.Fatalf("point record = %+v %v", rec.Settings, err)
				}
				cmd = appRestoreRecreate("restore-1", tc.point, protocol.AppRestoreRecreateRequest{HostID: "master-1", ConfirmForeignCluster: true,
					SwarmNetworks: map[string]string{rec.Settings.SwarmNetworks[0].NetworkID: ""}})
			} else if r := ExecuteApps(ctx, master, appsCommand("install-1", protocol.AppInstallKind, protocol.AppsCommand{AppID: m.SourceAppID,
				Source: protocol.AppSource{Kind: protocol.AppSourceCustom}, Compose: appsCompose, Settings: appsSettings(m.SourceAppName)})); r.Status != "succeeded" {
				t.Fatalf("install = %+v", r)
			}
			for range 2 {
				appsPass(ctx, master, f)
			}
			if result := restoreWithPasses(t, master, f, ctx, cmd); result.Status != "succeeded" {
				t.Fatalf("restore = %+v", result)
			}
			run, _ := loadClusterBackupRun(master, "restore-1")
			archive, err := os.ReadFile(filepath.Join(repo.MountPath, filepath.FromSlash(listed.Path), "volumes", "config.tar"))
			if err != nil {
				t.Fatal(err)
			}
			live, stage, prev, _ := disk.snapshot()
			restored, _ := appsRecord(t, master).Application(m.SourceAppID)
			if restored.Settings.Answers["SECRET"] != "fixture-answer" || run.Stage != restoreCommitting || run.PointPath != listed.Path ||
				live[appspec.VolumeName(m.SourceAppID, "CONFIG")] != string(archive) || len(stage) != 0 || len(prev) != 0 {
				t.Fatalf("run %+v, application %+v, staged %v, kept %v", run, restored.Settings, stage, prev)
			}
			if tc.kind == protocol.BackupKindAppRestoreRecreate && len(restored.Settings.SwarmNetworks) != 0 {
				t.Fatalf("recreated with the point's Swarm network: %+v", restored.Settings.SwarmNetworks)
			}
			if _, err := os.Stat(restoreStagingDir(master, run.OperationID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the restore left its staging: %v", err)
			}
		})
	}
}
