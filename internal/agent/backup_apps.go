// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Applications as backup targets on the cluster master:
// run admission and the backup hold. Jobs, runs and holds are the master's
// Core state, carried in the authority replica; nothing here waits for a Controller.

import (
	"bytes"
	"cmp"
	"context"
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
	"time"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// appBackupRefusal is why an application or VM is not backed up now. Its text is the
// operator's reason and the run's recorded error; it matches the backup error it stands for.
type appBackupRefusal struct {
	kind   error
	reason string
}

func (e appBackupRefusal) Error() string        { return e.reason }
func (e appBackupRefusal) Is(target error) bool { return target == e.kind }

var (
	// errAppBackupHeld refuses a change while a backup or restore holds the application stopped.
	errAppBackupHeld = errors.New("a backup or restore of the application is in progress; try again when it has finished")
)

// appBackupFolders keeps the decisions for the application's current storage variables. A
// variable without a decision stays undecided; one the application no longer has is dropped.
func appBackupFolders(app protocol.Application, folders map[string]bool) map[string]bool {
	var out map[string]bool
	for _, st := range appsStorages(app) {
		if tick, ok := folders[st.Variable]; ok {
			if out == nil {
				out = map[string]bool{}
			}
			out[st.Variable] = tick
		}
	}
	return out
}

// refuseUnmappedAppFolders refuses a Back up now naming a folder the application does not map: the
// operator's list is out of date, and the run would otherwise capture less than they ticked.
func refuseUnmappedAppFolders(app protocol.Application, folders map[string]bool) error {
	have := appBackupFolders(app, folders)
	for _, variable := range slices.Sorted(maps.Keys(folders)) {
		if _, ok := have[variable]; !ok {
			return appBackupRefusal{ErrBackupConflict, "the application has no folder " + variable + "; reload its folders"}
		}
	}
	return nil
}

// appBackupCaptureHost is the host that reads an application's folders: the one that keeps its
// "This host" volumes, or for an application on shares alone, a host it runs on (observed), or
// the master when it runs nowhere. Empty when its volumes' host cannot be told.
func appBackupCaptureHost(app protocol.Application, observed []string, master string) string {
	if len(appsHostVolumes(app)) > 0 {
		if len(app.Settings.HostIDs) == 1 {
			return app.Settings.HostIDs[0]
		}
		if len(observed) == 1 {
			return observed[0]
		}
		return ""
	}
	if len(observed) > 0 {
		return slices.Min(observed)
	}
	return master
}

// prepareAppBackupRun completes an application run before its reservation, from the master's
// current record: the capture host, the point's folder and the folders it captures, all fixed
// for the run's life. It refuses an application that is gone, moving or held by another run.
func prepareAppBackupRun(s *Store, run protocol.BackupRun) (protocol.BackupRun, error) {
	membership, apps, err := clusterApps(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return run, ErrBackupUnavailable
	}
	app, ok := apps.Application(run.AppID)
	switch {
	case !ok:
		return run, appBackupRefusal{ErrBackupNotFound, "the application is no longer in this cluster"}
	case app.Moving():
		return run, appBackupRefusal{ErrBackupConflict, errAppsMoving.Error()}
	case app.BackupHold != nil && app.BackupHold.OperationID != run.OperationID:
		return run, appBackupRefusal{ErrBackupConflict, errAppBackupHeld.Error()}
	}
	if run.Kind == protocol.BackupKindAppBackupNow {
		if err := refuseUnmappedAppFolders(app, run.AppFolders); err != nil {
			return run, err
		}
	}
	var observed []string
	if seen := appsPrevious(); seen.ClusterID == membership.ClusterID {
		observed = seen.Apps[app.ID].Hosts
	}
	host := appBackupCaptureHost(app, observed, s.State.HostID)
	if readyBackupTarget(s, host) != nil {
		return run, appBackupRefusal{ErrBackupUnavailable, "the host that keeps the application's folders is not ready"}
	}
	repo, err := GetClusterBackupRepository(s, run.RepositoryID)
	if err != nil {
		return run, err
	}
	run.HostID = host
	run.AppFolders = appBackupFolders(app, run.AppFolders)
	if run.PointPath == "" {
		run.PointPath = newBackupPointPath(s, repo, protocol.BackupLayoutApps, app.Settings.Name, app.ID, run.OperationID, cmp.Or(run.OccurrenceAt, run.CreatedAt))
	}
	run.RecoveryPointID = path.Base(run.PointPath)
	return run, nil
}

// appBackupCommand is the app-backup-now a reserved application run executes.
func appBackupCommand(run protocol.BackupRun) protocol.Command {
	return protocol.Command{OperationID: run.OperationID, Kind: protocol.BackupKindAppBackupNow, AppBackup: &protocol.AppBackupNowRequest{
		AppID: run.AppID, RepositoryID: run.RepositoryID, Consistency: run.CaptureMode, Folders: run.AppFolders, PolicyID: run.PolicyID}}
}

// appBackupRun is the run cmd executes. A member that has not been given it yet, but is asked to
// make room for it, takes it from the command the master will send.
func appBackupRun(s *Store, cmd protocol.Command) (protocol.BackupRun, error) {
	run, err := loadClusterBackupRun(s, cmd.OperationID)
	if errors.Is(err, os.ErrNotExist) && cmd.AppBackup != nil {
		return protocol.BackupRun{OperationID: cmd.OperationID, AppID: cmd.AppBackup.AppID, AppFolders: cmd.AppBackup.Folders,
			CaptureMode: cmd.AppBackup.Consistency}, nil
	}
	return run, err
}

// placeAppBackupHold holds an application stopped for its pending run. Reconcile then takes its
// stack down without changing Desired; placing the same run's hold again is a no-op.
func placeAppBackupHold(ctx context.Context, s *Store, appID, operationID string) error {
	if run, err := loadClusterBackupRun(s, operationID); err != nil || run.AppID != appID || run.Status != "pending" {
		return ErrBackupConflict
	}
	err := changeClusterApps(ctx, s, s.State.ClusterID, func(a *protocol.ClusterApps) error {
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == appID })
		switch {
		case i < 0:
			return errors.New("no such application")
		case a.Applications[i].BackupHold != nil && a.Applications[i].BackupHold.OperationID == operationID:
			return errAppsUnchanged
		case a.Applications[i].BackupHold != nil:
			return errAppBackupHeld
		case a.Applications[i].Moving():
			return errAppsMoving
		}
		a.Applications[i].BackupHold = &protocol.AppBackupHold{OperationID: operationID, Since: time.Now().UTC()}
		return nil
	})
	if errors.Is(err, errAppsUnchanged) {
		return nil
	}
	if err == nil {
		appsWake()
	}
	return err
}

// releaseAppBackupHold ends the hold of one run; another run's hold, or none, is left alone.
func releaseAppBackupHold(ctx context.Context, s *Store, appID, operationID string) error {
	err := changeClusterApps(ctx, s, s.State.ClusterID, func(a *protocol.ClusterApps) error {
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == appID })
		if i < 0 || a.Applications[i].BackupHold == nil || a.Applications[i].BackupHold.OperationID != operationID {
			return errAppsUnchanged
		}
		a.Applications[i].BackupHold = nil
		return nil
	})
	if errors.Is(err, errAppsUnchanged) {
		return nil
	}
	return err
}

// appBackupHoldSettled reports whether a hold's run no longer needs its application stopped: the
// run is gone or has ended, or it is a backup whose folders are copied and only upload. A backup
// whose outcome a master change left unknown ends its hold too, since a stopped capture fails once
// the application starts; a restore keeps it until it fails or finishes. A run that cannot be read
// keeps the hold.
func appBackupHoldSettled(run protocol.BackupRun, err error) bool {
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	if run.Kind == protocol.BackupKindAppRestoreReplace || run.Kind == protocol.BackupKindAppRestoreRecreate {
		return run.Status != "pending" && run.Status != "needs_attention"
	}
	return run.Status != "pending" || run.Stage == "publication"
}

// sweepAppBackupHolds releases every hold whose run has settled or is gone, so a hold never
// outlives its run whatever ended it: settlement, a crash, a restart or a change of master. It
// returns the applications as they now stand, for the rest of the pass.
func sweepAppBackupHolds(ctx context.Context, s *Store, apps protocol.ClusterApps) protocol.ClusterApps {
	for i, app := range apps.Applications {
		if app.BackupHold == nil || !appBackupHoldSettled(loadClusterBackupRun(s, app.BackupHold.OperationID)) {
			continue
		}
		if err := releaseAppBackupHold(ctx, s, app.ID, app.BackupHold.OperationID); err != nil {
			continue
		}
		apps.Applications[i].BackupHold = nil
	}
	return apps
}

// Seams of the capture, which reads real Docker volumes and shares; tests replace them.
var (
	readAppFolder    = vmhost.ReadAppFolder
	measureAppFolder = vmhost.MeasureAppFolder
	// appBackupStopPoll is how often a stopped capture on the master looks for its stop proof.
	appBackupStopPoll = time.Second
)

// appBackupStops reports whether a run stops its application: a stopped capture that reads a folder.
// A point of the application's record alone leaves it running.
func appBackupStops(run protocol.BackupRun) bool {
	if run.CaptureMode != protocol.BackupCaptureStopped {
		return false
	}
	for _, tick := range run.AppFolders {
		if tick {
			return true
		}
	}
	return false
}

// appBackupFolder is one folder an application maps: how its point describes it, where this host
// reads it, and, when the run leaves it out, why.
type appBackupFolder struct {
	volume protocol.BackupAppVolume
	source vmhost.AppFolderSource
	skip   string
}

// appBackupSources lists, from the application's own record, every folder it maps and whether the
// run reads it. A folder the run ticks that the application no longer maps fails the run, so a
// ticked folder is never left out quietly; one without a decision is left out as undecided.
func appBackupSources(s *Store, app protocol.Application, ticks map[string]bool) ([]appBackupFolder, error) {
	pkg, _ := appsParseExisting(app.Compose)
	var shares map[string]protocol.StorageRegistration
	var out []appBackupFolder
	for _, st := range appsStorages(app) {
		if i := slices.IndexFunc(out, func(f appBackupFolder) bool { return strings.EqualFold(f.volume.Variable, st.Variable) }); i >= 0 {
			if out[i].volume.Variable != st.Variable {
				// Their files in a point would have the same name.
				return nil, fmt.Errorf("folders %s and %s differ only in case, which a backup cannot keep apart; rename one", out[i].volume.Variable, st.Variable)
			}
			continue
		}
		v := protocol.BackupAppVolume{Variable: st.Variable, Storage: protocol.AppStorageHost, Filename: protocol.BackupAppVolumeFilename(st.Variable)}
		if i := slices.IndexFunc(pkg.Fields, func(f protocol.AppField) bool { return f.Variable == st.Variable }); i >= 0 {
			v.Label, v.ContainerPath = pkg.Fields[i].Label, pkg.Fields[i].Path
		} else if i := slices.IndexFunc(app.Settings.Advanced.Mounts, func(m protocol.AppMount) bool { return m.Storage.Variable == st.Variable }); i >= 0 {
			v.ContainerPath = app.Settings.Advanced.Mounts[i].Path
		}
		folder := appBackupFolder{volume: v, source: vmhost.AppFolderSource{Volume: appspec.VolumeName(app.ID, st.Variable)}}
		if st.Target != protocol.AppStorageHost {
			if shares == nil {
				storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
				if !managedVMChecksReady(checks) {
					return nil, errors.New("this host's storage registrations are unavailable")
				}
				shares = map[string]protocol.StorageRegistration{}
				for _, reg := range storage {
					shares[reg.ID] = reg
				}
			}
			reg, ok := shares[st.Target]
			directory := ""
			switch {
			case ok && reg.Source.NFS != nil:
				directory = reg.Source.NFS.Directory
			case ok && reg.Source.SMB != nil:
				directory = reg.Source.SMB.Directory
			default:
				return nil, fmt.Errorf("folder %s is on storage this host does not have", st.Variable)
			}
			sharePath := appsSharePath(app, st)
			folder.volume.Storage, folder.volume.StorageID, folder.volume.StorageName = protocol.BackupAppStorageShare, st.Target, reg.Name
			folder.volume.Path, folder.volume.OperatorPath = sharePath, st.Path != ""
			folder.source = vmhost.AppFolderSource{StorageID: st.Target, Directory: directory, Path: sharePath}
		}
		switch tick, decided := ticks[st.Variable]; {
		case !decided:
			folder.skip = protocol.BackupAppSkipUndecided
		case !tick:
			folder.skip = protocol.BackupAppSkipNotSelected
		}
		out = append(out, folder)
	}
	for variable, tick := range ticks {
		if tick && !slices.ContainsFunc(out, func(f appBackupFolder) bool { return f.volume.Variable == variable }) {
			return nil, fmt.Errorf("the application no longer has folder %s, which this backup was to read", variable)
		}
	}
	return out, nil
}

// measureAppFolders sizes folders on this host within about 2 seconds each and 5 in all; -1 is a
// size not known in time.
func measureAppFolders(ctx context.Context, sources []vmhost.AppFolderSource) []int64 {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sizes := make([]int64, len(sources))
	for i, source := range sources {
		size, err := measureAppFolder(ctx, source, 2*time.Second)
		if err != nil {
			size = -1
		}
		sizes[i] = size
	}
	return sizes
}

// appBackupStagingBytes is what a capture's folders hold, or unknown when one could not be measured
// in a few seconds. A capture that writes more claims it then.
func appBackupStagingBytes(ctx context.Context, folders []appBackupFolder) (need uint64, unknown bool) {
	var ticked []vmhost.AppFolderSource
	for _, folder := range folders {
		if folder.skip == "" {
			ticked = append(ticked, folder.source)
		}
	}
	for _, size := range measureAppFolders(ctx, ticked) {
		need, unknown = need+uint64(max(size, 0)), unknown || size < 0
	}
	if len(ticked) > 0 {
		need += backupSpaceStep // for the headers and padding of their archives
	}
	return need, unknown
}

// appBackupStopped reports whether the newest applications pass saw every host confirm the held
// application stopped for this run, or why not yet.
func appBackupStopped(s *Store, appID, operationID string) error {
	seen := appsPrevious()
	if seen.ClusterID == s.State.ClusterID && seen.Apps[appID].HeldStopped == operationID {
		return nil
	}
	return fmt.Errorf("waiting for every host to confirm the application stopped: %s", cmp.Or(seen.Apps[appID].Error, "not confirmed yet"))
}

// appBackupApps is the applications record a capture reads from: the master's own, or a member's
// current verified copy of the master's.
func appBackupApps(s *Store) (protocol.ClusterApps, error) {
	membership, err := appHardwareMembership(s)
	return copyClusterApps(membership.Apps), err
}

// appBackupHeldSince is when this run's hold on the application began, or why it is not held.
func appBackupHeldSince(s *Store, appID, operationID string) (time.Time, error) {
	apps, err := appBackupApps(s)
	if err != nil {
		return time.Time{}, err
	}
	if app, _ := apps.Application(appID); app.BackupHold != nil && app.BackupHold.OperationID == operationID {
		return app.BackupHold.Since, nil
	}
	return time.Time{}, errors.New("the application is no longer held stopped for this backup")
}

// appBackupAwaitingHosts holds, by state directory and operation, the application runs this process
// drives that are waiting only for the hosts: to confirm the application stopped, or, for a
// restore, to hold its record. Ejecting a host none of their folders is on does not wait for them.
var appBackupAwaitingHosts sync.Map

// awaitingHosts marks run operationID of s waiting for the hosts until the returned func is called.
func awaitingHosts(s *Store, operationID string) func() {
	key := s.dir + "/" + operationID
	appBackupAwaitingHosts.Store(key, true)
	return func() { appBackupAwaitingHosts.Delete(key) }
}

// holdAppForBackup has the application stopped for a stopped capture and returns since when. The
// master holds it and waits, as long as a move would, for every host to confirm it stopped; a
// member, which the master sends the run only after that, finds the hold in its copy of the record.
func holdAppForBackup(ctx context.Context, s *Store, appID, operationID string) (time.Time, error) {
	if membership, err := Membership(s); err == nil && membership.MasterHostID == s.State.HostID {
		if err := placeAppBackupHold(ctx, s, appID, operationID); err != nil {
			return time.Time{}, err
		}
		defer awaitingHosts(s, operationID)()
		deadline := time.Now().Add(appsMoveWait)
		for err := appBackupStopped(s, appID, operationID); err != nil; err = appBackupStopped(s, appID, operationID) {
			if time.Now().After(deadline) {
				return time.Time{}, err
			}
			appsWake()
			select {
			case <-ctx.Done():
				return time.Time{}, ctx.Err()
			case <-time.After(appBackupStopPoll):
			}
		}
	}
	return appBackupHeldSince(s, appID, operationID)
}

// progressCount counts the bytes written through it in the run's progress.
type progressCount struct{ progress *vmhost.TransferProgress }

func (c progressCount) Write(b []byte) (int, error) {
	c.progress.Add(int64(len(b)))
	return len(b), nil
}

// readAppBackupFolder reads one folder into its file in the staging folder, within the space the
// capture claimed.
func readAppBackupFolder(ctx context.Context, folder appBackupFolder, live bool, dest string, space *backupSpaceWriter) (vmhost.AppFolderCopy, error) {
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return vmhost.AppFolderCopy{}, err
	}
	space.Writer = f
	copied, err := readAppFolder(ctx, folder.source, live, io.MultiWriter(space, progressCount{vmhost.TransferProgressFrom(ctx)}))
	return copied, errors.Join(err, f.Close())
}

// buildAppBackupManifest describes an application point: the application's record as it stood,
// each folder read into the point, and each folder it maps that was left out, and why.
func buildAppBackupManifest(run protocol.BackupRun, clusterID string, app protocol.Application, consistency string, folders []appBackupFolder, copies map[string]vmhost.AppFolderCopy) (protocol.BackupManifest, error) {
	record, sum := protocol.BackupAppRecord(app)
	m := protocol.BackupManifest{Version: protocol.BackupManifestAppVersion, Kind: protocol.BackupSourceApp, RecoveryPointID: run.RecoveryPointID,
		RepositoryID: run.RepositoryID, ClusterID: clusterID, PolicyID: run.PolicyID, CapturedAt: time.Now().UTC(), Consistency: consistency,
		SourceAppID: app.ID, SourceAppName: app.Settings.Name, App: record, AppSHA256: sum, Complete: true, Success: 1}
	for _, folder := range folders {
		v := folder.volume
		if folder.skip != "" {
			m.Skipped = append(m.Skipped, protocol.BackupAppSkipped{Variable: v.Variable, Label: v.Label, ContainerPath: v.ContainerPath, Storage: v.Storage, Reason: folder.skip})
			continue
		}
		c := copies[v.Variable]
		v.Size, v.SHA256, v.Files, v.ChangedFiles = c.Bytes, c.SHA256, int64(c.Files), int64(c.ChangedFiles)
		m.Volumes = append(m.Volumes, v)
	}
	if raw, err := json.Marshal(m); err != nil || len(raw) > protocol.BackupManifestMaxBytes {
		return m, errors.New("application record too large to back up")
	}
	return m, m.Valid()
}

// appBackupRunOutcome is a settlement of an application run as the command it executes.
func appBackupRunOutcome(run protocol.BackupRun, stage, status, message string, observed time.Time) protocol.BackupRun {
	return protocol.BackupRun{OperationID: run.OperationID, Kind: protocol.BackupKindAppBackupNow, ClusterID: run.ClusterID, AppID: run.AppID,
		RepositoryID: run.RepositoryID, RecoveryPointID: run.RecoveryPointID, IntentSHA256: run.IntentSHA256,
		Stage: stage, Status: status, Error: message, CreatedAt: observed, UpdatedAt: observed}
}

// appBackupPublished settles a run whose point the repository holds, with the folders the point
// left out and the files its capture saw change.
func appBackupPublished(run protocol.BackupRun, manifest protocol.BackupManifest, observed time.Time) protocol.BackupRun {
	out := appBackupRunOutcome(run, "published", "succeeded", "", observed)
	for _, skipped := range manifest.Skipped {
		if out.AppSkipped == nil {
			out.AppSkipped = map[string]string{}
		}
		out.AppSkipped[skipped.Variable] = skipped.Reason
	}
	for _, volume := range manifest.Volumes {
		out.AppChangedFiles += volume.ChangedFiles
	}
	return out
}

// failAppBackupRun settles an application run failed; its hold, if any, then ends.
func failAppBackupRun(store *Store, run protocol.BackupRun, observed time.Time, message string) protocol.Result {
	if err := SettleClusterBackupRun(store, appBackupRunOutcome(run, "failed", "failed", message, observed), nil); err != nil {
		return protocol.Result{OperationID: run.OperationID, Status: "needs_attention", Error: err.Error(), ObservedAt: observed}
	}
	return protocol.Result{OperationID: run.OperationID, Status: "failed", Error: message, ObservedAt: observed}
}

// Drive normally returns the checksum with the upload. Other backends also read each archive back.
func appPublicationBytes(backend backupRepositoryStorage, manifest protocol.BackupManifest) int64 {
	if _, drive := backend.(gdriveBackupStorage); drive {
		return manifest.SizeBytes()
	}
	return 2 * manifest.SizeBytes()
}

// executeAppBackupNow captures an application on this host, as its reserved run says: the folders
// it reads, how, and where its point goes. A stopped capture reads only while the application is
// held stopped; a live one reads it running and counts the files that changed meanwhile.
func executeAppBackupNow(ctx context.Context, store *Store, cmd protocol.Command, observed time.Time) (protocol.Result, error) {
	if cmd.AppBackup == nil || cmd.AppBackup.Valid() != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "invalid app-backup-now command", ObservedAt: observed}, nil
	}
	if err := ensureBackupRunReserved(store, cmd); err != nil {
		return unreservedBackupResult(store, cmd, observed, err), nil
	}
	run, err := loadClusterBackupRun(store, cmd.OperationID)
	if err != nil {
		return unreservedBackupResult(store, cmd, observed, err), nil
	}
	if run.Status != "pending" {
		// A run that has ended, or whose outcome is unknown, is never captured again.
		return protocol.Result{OperationID: run.OperationID, Status: run.Status, Error: run.Error, ObservedAt: observed}, nil
	}
	if run.Stage == "publication" {
		// An earlier attempt began publishing: settle from what the repository holds.
		return reconcileAppBackupNow(ctx, store, cmd, "", observed), nil
	}
	fail := func(message string) (protocol.Result, error) {
		return failAppBackupRun(store, run, observed, message), nil
	}
	repo, err := GetClusterBackupRepository(store, run.RepositoryID)
	if err != nil {
		return fail(err.Error())
	}
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		return fail(err.Error())
	}
	if err := backend.Verify(ctx); err != nil {
		return fail(err.Error())
	}
	apps, err := appBackupApps(store)
	if err != nil {
		return fail("the application's record is unavailable")
	}
	app, ok := apps.Application(run.AppID)
	if !ok {
		return fail("the application is no longer in this cluster")
	}
	if len(appsHostVolumes(app)) > 0 && len(app.Settings.HostIDs) == 1 && app.Settings.HostIDs[0] != store.State.HostID {
		return fail("the application's folders are now kept on another host")
	}
	folders, err := appBackupSources(store, app, run.AppFolders)
	if err != nil {
		return fail(err.Error())
	}
	staging := backupCaptureWorkDir(store, run.OperationID)
	needs := backupSpaceNeeds(ctx, store, cmd)
	giveBack, err := confirmBackupSpace(store, run.OperationID, needs)
	if err != nil {
		return fail(err.Error())
	}
	defer giveBack()
	defer os.RemoveAll(staging)
	if err := os.MkdirAll(staging, 0750); err != nil {
		return fail(err.Error())
	}
	if err := checkBackupSpace(needs); err != nil {
		return fail(err.Error())
	}
	live := run.CaptureMode != protocol.BackupCaptureStopped
	var since time.Time
	if appBackupStops(run) {
		if since, err = holdAppForBackup(ctx, store, app.ID, run.OperationID); err != nil {
			return fail(err.Error())
		}
	}
	transfer, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	unregister := registerBackupTransfer(store, run.OperationID, transfer, cancel)
	defer unregister()
	stageFiles, copies := map[string]string{}, map[string]vmhost.AppFolderCopy{}
	progress := vmhost.TransferProgressFrom(ctx)
	space := &backupSpaceWriter{key: backupOperationKey{store.dir, run.OperationID}}
	for _, need := range needs {
		space.claimed += need.bytes
	}
	var read int64
	for _, folder := range folders {
		if folder.skip != "" {
			continue
		}
		dest := filepath.Join(staging, path.Base(folder.volume.Filename))
		progress.Begin(protocol.BackupProgressCapture, read, 0)
		copied, err := readAppBackupFolder(transfer, folder, live, dest, space)
		if err != nil {
			if context.Cause(transfer) == errBackupCancelled {
				return fail(protocol.BackupCancelledMessage)
			}
			return fail(fmt.Sprintf("folder %s could not be read: %v", folder.volume.Variable, err))
		}
		read += copied.Bytes
		copies[folder.volume.Variable], stageFiles[folder.volume.Filename] = copied, dest
	}
	if !since.IsZero() {
		// The folders are a stopped copy only if the application was held stopped throughout. A
		// member's copy of the hold can lag the master's, which ends it once the run is no longer pending.
		if held, err := appBackupHeldSince(store, app.ID, run.OperationID); err != nil {
			return fail(err.Error())
		} else if !held.Equal(since) {
			return fail("the application was started again during this backup")
		}
		if membership, err := Membership(store); err != nil || membership.MasterHostID != store.State.HostID {
			if master, found, err := readMasterBackupRun(ctx, store, run.OperationID); err != nil || !found || master.Status != "pending" {
				return fail("the application is no longer held stopped for this backup")
			}
		}
	}
	consistency := protocol.BackupCaptureStopped
	if live {
		consistency = protocol.BackupCaptureOnline
	}
	manifest, err := buildAppBackupManifest(run, store.State.ClusterID, app, consistency, folders, copies)
	if err != nil {
		return fail(err.Error())
	}
	staged := appBackupRunOutcome(run, "publication", "pending", "", observed)
	if !since.IsZero() {
		staged.AppStoppedSeconds = int64(time.Since(since).Seconds()) // its hold ends with this settlement
	}
	if err := SettleClusterBackupRun(store, staged, nil); err != nil {
		return fail(err.Error())
	}
	progress.Step(50, 100, appPublicationBytes(backend, manifest))
	manifestSHA, err := backend.Publish(transfer, run.PointPath, manifest, stageFiles)
	unregister()
	if err != nil {
		message := err.Error()
		if context.Cause(transfer) == errBackupCancelled && !errors.Is(err, ErrBackupConflict) {
			message = protocol.BackupCancelledMessage
		}
		if _, filesystem := backend.(filesystemBackupStorage); filesystem && !errors.Is(err, vmhost.ErrBackupPublishUncertain) {
			return fail(message)
		}
		// The point may be in the repository whatever the error said.
		if saveErr := SettleClusterBackupRun(store, appBackupRunOutcome(run, "publication", "needs_attention", message, observed), nil); saveErr != nil {
			return protocol.Result{OperationID: run.OperationID, Status: "needs_attention", Error: saveErr.Error(), ObservedAt: observed}, nil
		}
		return reconcileAppBackupNow(ctx, store, cmd, message, observed), nil
	}
	persisted, digest, err := backend.StatPoint(ctx, run.PointPath)
	if err != nil || digest != manifestSHA || persisted.ClusterID != store.State.ClusterID {
		return appBackupUncertain(store, run, observed, "published backup manifest cannot be reconciled"), nil
	}
	point := backupPointFromManifest(persisted, repo.ID, run.PointPath, digest)
	if err := SettleClusterBackupRun(store, appBackupPublished(run, persisted, observed), &point); err != nil {
		return appBackupUncertain(store, run, observed, err.Error()), nil
	}
	return protocol.Result{OperationID: run.OperationID, Status: "succeeded", ObservedAt: observed}, nil
}

// appBackupUncertain records that a run whose folders were read has an unknown outcome: the run
// needs attention, which ends the application's hold, and reconcile settles it from the repository.
func appBackupUncertain(store *Store, run protocol.BackupRun, observed time.Time, message string) protocol.Result {
	result := protocol.Result{OperationID: run.OperationID, Status: "needs_attention", Error: message, ObservedAt: observed}
	if err := SettleClusterBackupRun(store, appBackupRunOutcome(run, "publication", "needs_attention", message, observed), nil); err != nil {
		result.Error = err.Error()
	}
	return result
}

// reconcileAppBackupNow settles an application run whose capture stopped without an outcome, from
// what the repository holds: its published point, or nothing, which fails the run. Until the
// repository answers the run needs attention, so the application is never left held. prior is why
// the capture stopped.
func reconcileAppBackupNow(ctx context.Context, store *Store, cmd protocol.Command, prior string, observed time.Time) protocol.Result {
	run, err := loadClusterBackupRun(store, cmd.OperationID)
	if err != nil {
		return protocol.Result{OperationID: cmd.OperationID, Status: "needs_attention", Error: err.Error(), ObservedAt: observed}
	}
	// Reconcile never publishes again, so the staged folders on this host are of no further use.
	defer os.RemoveAll(backupCaptureWorkDir(store, run.OperationID))
	repo, err := GetClusterBackupRepository(store, run.RepositoryID)
	var backend backupRepositoryStorage
	if err == nil {
		backend, err = openBackupRepositoryStorage(store, repo)
	}
	if err == nil {
		err = backupRepositoryAnswers(backend)
	}
	// The repository may stay unreachable for good, so the run fails once it has been unreachable
	// for a while; one read error is not an outage. Nothing is written to the repository.
	unreachable := func(reason string) protocol.Result {
		if !backupOutageOutlasted(store, run.OperationID) {
			return appBackupUncertain(store, run, observed, reason)
		}
		endBackupOutageWait(store, run.OperationID)
		return failAppBackupRun(store, run, observed, backupUnreachableMessage)
	}
	switch {
	case run.Status == "succeeded" || run.Status == "failed":
		return protocol.Result{OperationID: run.OperationID, Status: run.Status, Error: run.Error, ObservedAt: observed}
	case run.Stage == "reserved":
		// A run records its publication before it publishes, so nothing of this one was published.
		return failAppBackupRun(store, run, observed, cmp.Or(run.Error, prior, "the backup stopped before it was captured; start it again"))
	case err != nil:
		return unreachable(err.Error())
	}
	manifest, digest, err := backend.StatPoint(ctx, run.PointPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, ErrBackupConflict) {
		return unreachable(err.Error())
	}
	endBackupOutageWait(store, run.OperationID)
	switch {
	case err == nil && (manifest.RecoveryPointID != run.RecoveryPointID || manifest.ClusterID != store.State.ClusterID || manifest.SourceAppID != run.AppID):
		return appBackupUncertain(store, run, observed, "published backup cannot be reconciled")
	case err == nil:
		point := backupPointFromManifest(manifest, repo.ID, run.PointPath, digest)
		if err := SettleClusterBackupRun(store, appBackupPublished(run, manifest, observed), &point); err != nil {
			return appBackupUncertain(store, run, observed, err.Error())
		}
		return protocol.Result{OperationID: run.OperationID, Status: "succeeded", ObservedAt: observed}
	case errors.Is(err, ErrBackupConflict):
		return appBackupUncertain(store, run, observed, err.Error())
	}
	if err := backend.Abort(ctx, run.PointPath); err != nil {
		return appBackupUncertain(store, run, observed, err.Error())
	}
	if run.HostID == store.State.HostID {
		// This host alone could publish the point, and its capture is over.
		if err := backend.ReleaseAbort(ctx, run.PointPath); err != nil {
			return appBackupUncertain(store, run, observed, err.Error())
		}
	}
	return failAppBackupRun(store, run, observed, cmp.Or(run.Error, prior, "the backup's publication was interrupted before it finished"))
}

// appsBackupFolders lists every folder an application maps for the backup job editor, with the
// other applications on the same share folder and a size measured now on the host a capture would
// read it on. Nothing here is stored.
func appsBackupFolders(ctx context.Context, s *Store, a protocol.ClusterApps, appID string) ([]protocol.AppBackupFolder, error) {
	app, ok := a.Application(appID)
	if !ok {
		return nil, errors.New("no such application")
	}
	folders, err := appBackupSources(s, app, nil)
	if err != nil {
		return nil, err
	}
	var observed []string
	if seen := appsPrevious(); seen.ClusterID == s.State.ClusterID {
		observed = seen.Apps[app.ID].Hosts
	}
	host := appBackupCaptureHost(app, observed, s.State.HostID)
	sources := make([]vmhost.AppFolderSource, len(folders))
	for i, folder := range folders {
		sources[i] = folder.source
	}
	var sizes []int64
	switch host {
	case s.State.HostID:
		sizes = measureAppFolders(ctx, sources)
	case "":
	default:
		sizes, _ = appFolderSizesPeer(ctx, s, host, sources)
	}
	if len(sizes) != len(folders) {
		sizes = slices.Repeat([]int64{-1}, len(folders))
	}
	out := make([]protocol.AppBackupFolder, len(folders))
	for i, folder := range folders {
		v := folder.volume
		out[i] = protocol.AppBackupFolder{Variable: v.Variable, Label: v.Label, ContainerPath: v.ContainerPath, Storage: v.Storage,
			StorageID: v.StorageID, StorageName: v.StorageName, Path: v.Path, OperatorPath: v.OperatorPath, Size: max(sizes[i], 0), SizeUnknown: sizes[i] < 0}
		if v.Storage == protocol.AppStorageHost {
			out[i].HostID = host
			continue
		}
		for _, other := range a.Applications {
			for _, st := range appsStorages(other) {
				if other.ID != app.ID && st.Target == v.StorageID && appSharePathsOverlap(appsSharePath(other, st), v.Path) &&
					!slices.ContainsFunc(out[i].SharedWith, func(x protocol.AppBackupFolderShare) bool { return x.AppID == other.ID && x.Variable == st.Variable }) {
					out[i].SharedWith = append(out[i].SharedWith, protocol.AppBackupFolderShare{AppID: other.ID, AppName: other.Settings.Name, Variable: st.Variable})
				}
			}
		}
	}
	return out, nil
}

// appSharePathsOverlap reports whether two folders on one share are the same or one holds the
// other, so a backup of each copies the shared part.
func appSharePathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// appFolderSizesPeer has a member measure folders it keeps.
func appFolderSizesPeer(ctx context.Context, s *Store, host string, sources []vmhost.AppFolderSource) ([]int64, error) {
	client, origin, err := appsPeer(s, host)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	payload, err := json.Marshal(sources)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+clusterAppsPath+"measure", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, appsPeerRefusal(host, response)
	}
	var sizes []int64
	err = json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&sizes)
	return sizes, err
}
