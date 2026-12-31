// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Restoring an application recovery point over the application, or recreating a removed
// application from one with its original ID (Replace and Recreate). The cluster master drives it as
// one restore run with a VM restore's stages: staging copies the point, writing holds the
// application stopped and writes each folder's copy beside it under a name of the operation's,
// defining puts them in place and writes the record, and committing ends the hold and drops what
// they replaced. An interruption is taken up from the stage reached, whichever master or process
// takes it up; a failure before defining removes what the restore wrote and leaves the application
// as it was, or for a recreate, absent. The application is held stopped throughout, so it never
// runs on a mix.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	appspec "github.com/nexvirtualization/nex/internal/apps"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Seams of the host steps, which work on real Docker volumes and shares; tests replace them.
var (
	stageAppFolder        = vmhost.StageAppFolder
	swapAppFolder         = vmhost.SwapAppFolder
	removeStagedAppFolder = vmhost.RemoveStagedAppFolder
	dropRetainedAppFolder = vmhost.DropRetainedAppFolder
	appFolderFreeSpace    = vmhost.AppFolderFreeSpace
	besideFolderName      = vmhost.BesideFolderName
	createBesideFolder    = vmhost.CreateBesideFolder
	settleBesideFolder    = vmhost.SettleBesideFolder
	appFolderExists       = vmhost.AppFolderExists
	removeEmptyAppFolder  = vmhost.RemoveEmptyAppFolder
)

var (
	errAppRestoreNoHost    = errors.New("the restored application keeps folders on a host but is not kept on one host; choose its host, then restore")
	errAppRecreateExists   = errors.New("an application with this ID is in the cluster; restore over it instead")
	errAppRecreateRemoving = errors.New("the application is still being removed; recreate it once the removal has finished")
	errAppRecreateStack    = errors.New("another application in the cluster runs under this application's stack name; remove it first")
	errAppRecreateForeign  = errors.New("the recovery point is from another cluster; confirm that cluster no longer runs the application")
)

// appReplacePlan is what replacing app with its point m, whose record is rec, does with each folder:
// a folder the application keeps is overwritten where it is, a share folder the operator picked is
// restored beside it, and a folder of the point's package with no location gets a "This host"
// volume; every other folder is kept. The point's folders come first, then the application's others.
func appReplacePlan(ctx context.Context, s *Store, app protocol.Application, m protocol.BackupManifest, rec protocol.Application) ([]protocol.AppRestoreFolder, error) {
	current, err := appBackupSources(s, app, nil)
	if err != nil {
		return nil, err
	}
	pkg, err := appsParseExisting(rec.Compose)
	if err != nil {
		return nil, err
	}
	var out []protocol.AppRestoreFolder
	for _, v := range m.Volumes {
		f := protocol.AppRestoreFolder{Variable: v.Variable, Label: v.Label, ContainerPath: v.ContainerPath, Action: protocol.AppRestoreOverwrite, Storage: v.Storage}
		i := slices.IndexFunc(current, func(c appBackupFolder) bool { return c.volume.Variable == v.Variable })
		switch {
		case i >= 0:
			c := current[i].volume
			f.Label, f.ContainerPath, f.Storage, f.StorageID, f.StorageName, f.Path = c.Label, c.ContainerPath, c.Storage, c.StorageID, c.StorageName, c.Path
			if c.OperatorPath {
				f.Action = protocol.AppRestoreBeside
				if f.Beside, err = besideFolderName(ctx, current[i].source, m.CapturedAt); err != nil {
					return nil, err
				}
			}
		case slices.ContainsFunc(pkg.Fields, func(field protocol.AppField) bool {
			return field.Variable == v.Variable && field.Kind == protocol.AppFieldStorage
		}):
			f.Action, f.Storage = protocol.AppRestoreNew, protocol.AppStorageHost
		default:
			f.Action, f.Reason = protocol.AppRestoreKeep, protocol.AppRestoreNotMapped
		}
		if f.Action != protocol.AppRestoreKeep && f.Storage == protocol.AppStorageHost {
			if len(app.Settings.HostIDs) != 1 {
				return nil, errAppRestoreNoHost
			}
			f.HostID = app.Settings.HostIDs[0]
		}
		out = append(out, f)
	}
	for _, c := range current {
		if slices.ContainsFunc(m.Volumes, func(v protocol.BackupAppVolume) bool { return v.Variable == c.volume.Variable }) {
			continue
		}
		v := c.volume
		f := protocol.AppRestoreFolder{Variable: v.Variable, Label: v.Label, ContainerPath: v.ContainerPath, Action: protocol.AppRestoreKeep,
			Storage: v.Storage, StorageID: v.StorageID, StorageName: v.StorageName, Path: v.Path, Reason: protocol.AppRestoreNotInPoint}
		if i := slices.IndexFunc(m.Skipped, func(k protocol.BackupAppSkipped) bool { return k.Variable == v.Variable }); i >= 0 {
			f.Reason = m.Skipped[i].Reason
		}
		if v.Storage == protocol.AppStorageHost && len(app.Settings.HostIDs) == 1 {
			f.HostID = app.Settings.HostIDs[0]
		}
		out = append(out, f)
	}
	return out, nil
}

// appRestorePlanned is the part of a plan a run records: the folders it puts in place, and where.
func appRestorePlanned(plan []protocol.AppRestoreFolder) []protocol.AppRestoreFolder {
	var out []protocol.AppRestoreFolder
	for _, f := range plan {
		if f.Action != protocol.AppRestoreKeep {
			out = append(out, protocol.AppRestoreFolder{Variable: f.Variable, Action: f.Action, Storage: f.Storage, HostID: f.HostID,
				StorageID: f.StorageID, Path: f.Path, Beside: f.Beside})
		}
	}
	return out
}

// appReplaceRecord is the record a replace writes: the point's package, images, answers, environment
// and overrides over the application's own ID, name, placement, networks, ports, mounts and folders,
// with each share folder the operator picked repointed to its restored copy and each new folder a
// "This host" volume.
func appReplaceRecord(app, rec protocol.Application, plan []protocol.AppRestoreFolder) protocol.Application {
	next := app
	next.Source, next.Compose, next.Digests = rec.Source, rec.Compose, rec.Digests
	next.Settings.Answers, next.Settings.Advanced.Env, next.Settings.Overrides = rec.Settings.Answers, rec.Settings.Advanced.Env, rec.Settings.Overrides
	next.Settings.Storage, next.Settings.Advanced.Mounts = slices.Clone(app.Settings.Storage), slices.Clone(app.Settings.Advanced.Mounts)
	for _, f := range plan {
		switch f.Action {
		case protocol.AppRestoreNew:
			next.Settings.Storage = append(next.Settings.Storage, protocol.AppStorage{Variable: f.Variable, Target: protocol.AppStorageHost})
		case protocol.AppRestoreBeside:
			moved := path.Join(path.Dir(f.Path), f.Beside)
			for i, st := range next.Settings.Storage {
				if st.Variable == f.Variable {
					next.Settings.Storage[i].Path = moved
				}
			}
			for i, m := range next.Settings.Advanced.Mounts {
				if m.Storage.Variable == f.Variable {
					next.Settings.Advanced.Mounts[i].Storage.Path = moved
				}
			}
		}
	}
	return next
}

// appReplaceCheck checks the record a replace writes as appReplaceAdmit does, and that the cluster's
// replicated record has room for it as the restore's last write leaves it: held, a revision on,
// updated and its operation recorded, with times, generation and an identifier at their longest.
func appReplaceCheck(s *Store, membership protocol.ClusterMembership, a protocol.ClusterApps, next protocol.Application) error {
	if err := appReplaceAdmit(s, membership, a, next); err != nil {
		return err
	}
	final := next
	final.Revision++
	final.UpdatedAt = appRestoreSizingTime
	if final.BackupHold == nil {
		final.BackupHold = &protocol.AppBackupHold{OperationID: appRestoreSizingOperation, Since: appRestoreSizingTime}
	}
	sized := copyClusterApps(&a)
	if i := slices.IndexFunc(sized.Applications, func(x protocol.Application) bool { return x.ID == next.ID }); i >= 0 {
		sized.Applications[i] = final
	} else {
		sized.Applications = append(sized.Applications, final)
	}
	sized.Generation = ^uint64(0) // the hold and the last write each advance it
	sized.Operations = append(sized.Operations, appRestoreSizingOperation)
	if sized.OperationApps == nil {
		sized.OperationApps = map[string]string{}
	}
	sized.OperationApps[appRestoreSizingOperation] = next.ID
	return appsReplicaFits(s, sized)
}

var (
	appRestoreSizingOperation = strings.Repeat("x", 64) // as long as ValidSnapshotOperationID allows
	appRestoreSizingTime      = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
)

// appReplaceAdmit checks the record a replace writes as an edit is checked: its settings, ports,
// addresses, storage, name and hardware against the cluster as it stands.
func appReplaceAdmit(s *Store, membership protocol.ClusterMembership, a protocol.ClusterApps, next protocol.Application) error {
	pkg, err := appsParseExisting(next.Compose)
	if err != nil {
		return err
	}
	if err := next.Settings.Valid(); err != nil {
		return err
	}
	admitted := next
	// A restored install keeps the answers it was backed up with.
	if err := appsAdmitExisting(pkg, &admitted, appsFacts(s, membership, a, next.ID), appsConnectionPeers(a), admitted.Settings.Answers, true); err != nil {
		return err
	}
	// An edit would choose a host for it here; a restore keeps the application's placement.
	if !slices.Equal(admitted.Settings.HostIDs, next.Settings.HostIDs) {
		return errAppRestoreNoHost
	}
	// The kept hardware mappings must fit the restored services, as the final write checks them.
	apps := copyClusterApps(&a)
	if i := slices.IndexFunc(apps.Applications, func(x protocol.Application) bool { return x.ID == next.ID }); i >= 0 {
		apps.Applications[i] = next
	} else {
		apps.Applications = append(apps.Applications, next)
	}
	proposed := membership
	proposed.Apps = &apps
	if err := validateAppHardware(proposed); err != nil {
		return err
	}
	if len(appHardwareMappings(proposed, next)) > 0 {
		if err := appHardwareReachCheck(proposed, next, appspec.Reach(next.Settings, appsFacts(s, proposed, apps, next.ID))); err != nil {
			return err
		}
	}
	return nil
}

// prepareAppRestoreRun admits a replace restore on the master: the application is here, neither
// moving nor held, and the point is one of its own.
func prepareAppRestoreRun(s *Store, req protocol.AppRestoreReplaceRequest) error {
	_, apps, err := clusterApps(s)
	if err != nil {
		return ErrBackupUnavailable
	}
	app, ok := apps.Application(req.AppID)
	switch {
	case !ok:
		return appBackupRefusal{ErrBackupNotFound, "the application is no longer in this cluster"}
	case app.Moving():
		return appBackupRefusal{ErrBackupConflict, errAppsMoving.Error()}
	case app.BackupHold != nil:
		return appBackupRefusal{ErrBackupConflict, errAppBackupHeld.Error()}
	}
	point, err := listedRestorePoint(s, req.RepositoryID, req.RecoveryPointID)
	if err != nil {
		return err
	}
	if point.SourceKind != protocol.BackupSourceApp || point.SourceAppID != app.ID {
		return appBackupRefusal{ErrBackupConflict, "the recovery point is not one of this application's"}
	}
	_, err = GetClusterBackupRepository(s, req.RepositoryID)
	return err
}

// appRecreateRecord is the application a recreate makes from its point's record rec: the same ID,
// package, images and answers, with the request's host, name and folder locations, running, and
// without hardware mappings, which belong to the hosts it ran on.
func appRecreateRecord(rec protocol.Application, req protocol.AppRestoreRecreateRequest) (protocol.Application, error) {
	now := time.Now().UTC()
	app := protocol.Application{ID: rec.ID, Source: rec.Source, Compose: rec.Compose, Settings: rec.Settings, Logo: rec.Logo, LogoType: rec.LogoType,
		Digests: rec.Digests, Desired: protocol.AppRunning, Revision: 1, Folder: rec.Folder, CreatedAt: now, UpdatedAt: now}
	if !protocol.StorageFolderOf(app.Folder, app.ID) {
		return app, errors.New("the application backup records no valid folder for the application")
	}
	app.Settings.Name, app.Settings.Hardware = cmp.Or(req.Name, rec.Settings.Name), nil
	if req.HostID != "" {
		app.Settings.HostIDs = []string{req.HostID}
	}
	if len(req.SwarmNetworks) > 0 {
		for src := range req.SwarmNetworks {
			inOriginal := slices.ContainsFunc(rec.Settings.SwarmNetworks, func(att protocol.AppSwarmAttachment) bool { return att.NetworkID == src })
			if !inOriginal {
				return app, fmt.Errorf("the application backup does not reference Docker Swarm network %s", src)
			}
		}
		if dst, ok := req.SwarmNetworks[app.Settings.PrimaryNetwork]; ok {
			if dst == "" || dst == "host" {
				app.Settings.PrimaryNetwork = "host"
			} else {
				app.Settings.PrimaryNetwork = dst
			}
		}
		var primaryService string
		if pkg, err := appsParseExisting(rec.Compose); err == nil {
			primaryService = pkg.PrimaryService
		}
		var remapped []protocol.AppSwarmAttachment
		for _, att := range rec.Settings.SwarmNetworks {
			if dst, ok := req.SwarmNetworks[att.NetworkID]; ok {
				if dst == "" || dst == "host" {
					continue
				}
				att.NetworkID = dst
			}
			remapped = mergeAppSwarmAttachments(remapped, []protocol.AppSwarmAttachment{att}, primaryService)
		}
		app.Settings.SwarmNetworks = remapped
	}
	app.Settings.Storage, app.Settings.Advanced.Mounts = slices.Clone(rec.Settings.Storage), slices.Clone(rec.Settings.Advanced.Mounts)
	for _, st := range req.Storage {
		found := false
		for i := range app.Settings.Storage {
			if app.Settings.Storage[i].Variable == st.Variable {
				app.Settings.Storage[i], found = st, true
			}
		}
		for i := range app.Settings.Advanced.Mounts {
			if app.Settings.Advanced.Mounts[i].Storage.Variable == st.Variable {
				app.Settings.Advanced.Mounts[i].Storage, found = st, true
			}
		}
		if !found {
			return app, fmt.Errorf("the application has no folder %s", st.Variable)
		}
	}
	return app, nil
}

// appRecreatePlan is what recreating the application of point m, whose record is rec, does with the
// request's choices: the record it makes, checked as an install is, and each folder. A folder of the
// point overwrites the data the application's removal kept, or keeps that data as asked, or is made
// new; one in a share folder the operator picked is restored beside it, as in a replace. A folder the
// point lacks keeps what is there.
func appRecreatePlan(ctx context.Context, s *Store, membership protocol.ClusterMembership, a protocol.ClusterApps, m protocol.BackupManifest,
	rec protocol.Application, req protocol.AppRestoreRecreateRequest) (protocol.Application, []protocol.AppRestoreFolder, error) {
	switch {
	case slices.ContainsFunc(a.Applications, func(x protocol.Application) bool { return x.ID == rec.ID }):
		return rec, nil, errAppRecreateExists
	case slices.ContainsFunc(a.Removals, func(x protocol.AppRemoval) bool { return x.Application.ID == rec.ID }):
		return rec, nil, errAppRecreateRemoving
	case appsStackTaken(a, rec.ID, true):
		return rec, nil, errAppRecreateStack
	case m.ClusterID != membership.ClusterID && !req.ConfirmForeignCluster:
		return rec, nil, errAppRecreateForeign
	case len(a.Applications) >= protocol.AppMaxApplications:
		return rec, nil, fmt.Errorf("a cluster runs at most %d applications", protocol.AppMaxApplications)
	}
	next, err := appRecreateRecord(rec, req)
	if err != nil {
		return next, nil, err
	}
	plan, err := appReplacePlan(ctx, s, next, m, rec)
	if err != nil {
		return next, nil, err
	}
	// The record checked is the one made: with the beside folders and the new "This host" volumes.
	next = appReplaceRecord(next, rec, appRestorePlanned(plan))
	if err := appReplaceCheck(s, membership, a, next); err != nil {
		return next, nil, err
	}
	// Only the folders Nex makes for the application keep data when it is removed.
	probe := &appRestore{ctx: ctx, s: s, run: protocol.BackupRun{AppID: next.ID}}
	for i, f := range plan {
		if f.Action == protocol.AppRestoreBeside || f.Storage != protocol.AppStorageHost && f.Path != appsSharePath(next, protocol.AppStorage{Variable: f.Variable}) {
			continue
		}
		src, err := probe.source(f)
		if err != nil {
			return next, nil, err
		}
		found, err := appRestoreStep(ctx, s, probe.host(f), "exists", src, "")
		if err != nil {
			return next, nil, fmt.Errorf("folder %s: %w", f.Variable, err)
		}
		plan[i].KeptData = found.Exists
		switch {
		case f.Action == protocol.AppRestoreKeep:
		case !found.Exists:
			plan[i].Action = protocol.AppRestoreNew
		case slices.Contains(req.KeepData, f.Variable):
			plan[i].Action, plan[i].Reason = protocol.AppRestoreKeep, protocol.AppRestoreKeptData
		case !req.ConfirmReplaceData:
			return next, nil, fmt.Errorf("folder %s holds the data kept when the application was removed; confirm the backup replaces it, or keep it", f.Variable)
		default:
			plan[i].Action = protocol.AppRestoreOverwrite
		}
	}
	for _, v := range req.KeepData {
		if !slices.ContainsFunc(plan, func(f protocol.AppRestoreFolder) bool {
			return f.Variable == v && f.Reason == protocol.AppRestoreKeptData
		}) {
			return next, nil, fmt.Errorf("folder %s has no data kept from the application's removal that the recovery point would replace", v)
		}
	}
	return next, plan, nil
}

// prepareAppRecreateRun admits a recreate on the master: the point is an application's, from this
// cluster or confirmed as no longer run by its own, and no application with its ID is here or
// still being removed. It returns that ID.
func prepareAppRecreateRun(s *Store, req protocol.AppRestoreRecreateRequest) (string, error) {
	membership, apps, err := clusterApps(s)
	if err != nil {
		return "", ErrBackupUnavailable
	}
	point, err := listedRestorePoint(s, req.RepositoryID, req.RecoveryPointID)
	if err != nil {
		return "", err
	}
	switch _, exists := apps.Application(point.SourceAppID); {
	case point.SourceKind != protocol.BackupSourceApp:
		return "", appBackupRefusal{ErrBackupConflict, "not an application recovery point"}
	case exists:
		return "", appBackupRefusal{ErrBackupConflict, errAppRecreateExists.Error()}
	case slices.ContainsFunc(apps.Removals, func(x protocol.AppRemoval) bool { return x.Application.ID == point.SourceAppID }):
		return "", appBackupRefusal{ErrBackupConflict, errAppRecreateRemoving.Error()}
	case appsStackTaken(apps, point.SourceAppID, true):
		return "", appBackupRefusal{ErrBackupConflict, errAppRecreateStack.Error()}
	case point.ClusterID != membership.ClusterID && !req.ConfirmForeignCluster:
		return "", appBackupRefusal{ErrBackupConflict, errAppRecreateForeign.Error()}
	}
	if _, err := GetClusterBackupRepository(s, req.RepositoryID); err != nil {
		return "", err
	}
	return point.SourceAppID, nil
}

// appRestoreCommandValid reports an application restore command that carries its kind's request alone, valid.
func appRestoreCommandValid(cmd protocol.Command) bool {
	switch cmd.Kind {
	case protocol.BackupKindAppRestoreReplace:
		return cmd.AppRestoreReplace != nil && cmd.AppRestoreRecreate == nil && cmd.AppRestoreReplace.Valid() == nil
	case protocol.BackupKindAppRestoreRecreate:
		return cmd.AppRestoreRecreate != nil && cmd.AppRestoreReplace == nil && cmd.AppRestoreRecreate.Valid() == nil
	}
	return false
}

// appRestoreDriving holds, per restore this process drives now, a channel closed when it stops, so
// the journal and the applications pass never drive one restore twice at once.
var appRestoreDriving sync.Map

// appRecreateProbeLimit bounds how long a recreate's preview waits for each of the application's
// other hosts to say whether it keeps the application's data.
const appRecreateProbeLimit = 5 * time.Second

// appRestoreWork counts the restores driven in the background; tests wait for it.
var appRestoreWork sync.WaitGroup

// executeAppRestore runs a replace or recreate restore the master admitted.
func executeAppRestore(ctx context.Context, store *Store, cmd protocol.Command, observed time.Time) (protocol.Result, error) {
	if !appRestoreCommandValid(cmd) {
		return protocol.Result{OperationID: cmd.OperationID, Status: "failed", Error: "invalid " + cmd.Kind + " command", ObservedAt: observed}, nil
	}
	if err := ensureBackupRunReserved(store, cmd); err != nil {
		return unreservedBackupResult(store, cmd, observed, err), nil
	}
	return driveAppRestore(ctx, store, cmd.OperationID), nil
}

// resumeAppRestores drives, in the background, every application restore that has not ended and
// that nothing in this process drives: one a restart, a change of master or a failed step left
// unfinished. Each is taken up from the stage its run reached.
func resumeAppRestores(ctx context.Context, s *Store) {
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return
	}
	for _, run := range runs {
		if run.Kind != protocol.BackupKindAppRestoreReplace && run.Kind != protocol.BackupKindAppRestoreRecreate || run.Status != "pending" && run.Status != "needs_attention" {
			continue
		}
		if _, driving := appRestoreDriving.Load(s.dir + "/" + run.OperationID); driving {
			continue
		}
		worker := &Store{dir: s.dir, State: copyState(s.State)}
		appRestoreWork.Add(1)
		go func() {
			defer appRestoreWork.Done()
			ctx, release, err := vmhost.WithBondStorageConsumer(ctx, worker.dir)
			if err != nil {
				return
			}
			defer release()
			cmd := protocol.Command{OperationID: run.OperationID, Kind: run.Kind}
			giveBack, ok := takeBackupSpace(worker, cmd, backupSpaceNeeds(ctx, worker, cmd))
			if !ok {
				return // The next pass tries again.
			}
			defer giveBack()
			driveAppRestore(ctx, worker, run.OperationID)
		}()
	}
}

// appRestore is one restore as its driver sees it: its run, as last recorded, and what it read;
// for a recreate, the record it makes.
type appRestore struct {
	ctx      context.Context
	s        *Store
	run      protocol.BackupRun
	manifest protocol.BackupManifest
	record   protocol.Application
	created  protocol.Application
	dirs     map[string]string
}

func (r *appRestore) recreate() bool { return r.run.Kind == protocol.BackupKindAppRestoreRecreate }

// driveAppRestore takes a restore from its recorded stage to its end, or as far as it can now.
func driveAppRestore(ctx context.Context, s *Store, operationID string) protocol.Result {
	done := make(chan struct{})
	key := s.dir + "/" + operationID
	if other, busy := appRestoreDriving.LoadOrStore(key, done); busy {
		select {
		case <-other.(chan struct{}):
		case <-ctx.Done():
		}
		run, err := loadClusterBackupRun(s, operationID)
		if err != nil {
			return protocol.Result{OperationID: operationID, Status: "needs_attention", Error: err.Error(), ObservedAt: time.Now().UTC()}
		}
		return appRestoreResult(run)
	}
	defer func() {
		appRestoreDriving.Delete(key)
		close(done)
	}()
	run, err := loadClusterBackupRun(s, operationID)
	if err != nil {
		return protocol.Result{OperationID: operationID, Status: "needs_attention", Error: err.Error(), ObservedAt: time.Now().UTC()}
	}
	if ctx.Err() != nil {
		// A stopping master starts nothing; the next applications pass takes the restore up again.
		return appRestoreResult(run)
	}
	r := &appRestore{ctx: ctx, s: s, run: run}
	switch {
	case run.Status != "pending" && run.Status != "needs_attention":
		return appRestoreResult(run)
	case run.Kind != protocol.BackupKindAppRestoreReplace && (!r.recreate() || run.AppRecreate == nil):
		return r.attention(errors.New("not an application restore"))
	}
	membership, err := Membership(s)
	if err != nil {
		return appRestoreResult(run)
	}
	if membership.MasterHostID != s.State.HostID {
		// A demoted host's record of the run is stale; the new master's final record settles it.
		return protocol.Result{OperationID: operationID, Status: "needs_attention",
			Error: "this host is no longer the cluster master; the master carries the restore on", ObservedAt: time.Now().UTC()}
	}
	if run.Stage != restoreDefining && run.Stage != restoreCommitting {
		if err := r.write(); err != nil {
			if ctx.Err() != nil {
				return r.attention(err)
			}
			// A rollback that fails leaves the run at writing, still held: the next drive runs write
			// again, which copies the point again and converges.
			return r.rollback(err)
		}
	}
	return r.finish()
}

// appRestoreResult is the run as it stands; a pending one is driven again (resumeAppRestores).
func appRestoreResult(run protocol.BackupRun) protocol.Result {
	return protocol.Result{OperationID: run.OperationID, Status: run.Status, Error: run.Error, ObservedAt: time.Now().UTC()}
}

// note records the stage the restore reached, and stops it there if its process is stopping.
func (r *appRestore) note(stage string) error {
	if err := noteRestoreStage(r.s, &r.run, stage); err != nil {
		return err
	}
	return r.ctx.Err()
}

// attention records that the restore stopped where it was; the applications pass takes it up again.
func (r *appRestore) attention(err error) protocol.Result {
	return settleRestoreRun(r.s, r.run, "needs_attention", err.Error())
}

// point reads the recovery point's manifest, checked against the digest the restore was
// admitted with, and the application record it keeps, and opens its repository.
func (r *appRestore) point() (backupRepositoryStorage, error) {
	repo, err := GetClusterBackupRepository(r.s, r.run.RepositoryID)
	if err != nil {
		return nil, err
	}
	m, _, err := validatedBackupRestoreManifest(r.ctx, r.s, repo, r.run.PointPath, r.run.ManifestSHA256)
	if err != nil {
		return nil, restorePointError(r.run.PointPath, err)
	}
	if m.Kind != protocol.BackupSourceApp || m.SourceAppID != r.run.AppID {
		return nil, errors.New("the recovery point is not one of this application's")
	}
	rec, err := m.Application()
	if err != nil {
		return nil, err
	}
	r.manifest, r.record = m, rec
	return openBackupRepositoryStorage(r.s, repo)
}

// volume is the point's copy of folder f.
func (r *appRestore) volume(f protocol.AppRestoreFolder) protocol.BackupAppVolume {
	return r.manifest.Volumes[slices.IndexFunc(r.manifest.Volumes, func(v protocol.BackupAppVolume) bool { return v.Variable == f.Variable })]
}

// write admits the restore, copies the point here, holds the application stopped and writes the
// point's copy of each folder beside it, under a name of the operation's that a retry replaces. The
// application keeps running until it is held, and nothing it uses changes before. Taken up again,
// the restore keeps the plan and the hold it made.
func (r *appRestore) write() error {
	membership, apps, err := clusterApps(r.s)
	if err != nil {
		return err
	}
	backend, err := r.point()
	if err != nil {
		return err
	}
	op := r.run.OperationID
	app, _ := apps.Application(r.run.AppID)
	held := app.BackupHold != nil && app.BackupHold.OperationID == op
	if !held && r.run.Stage == restoreWriting {
		return errors.New("the application is no longer held stopped for the restore")
	}
	if !held {
		if app, err = r.plan(membership, apps); err != nil {
			return err
		}
	}
	staging := restoreStagingDir(r.s, op)
	if held {
		// The application is down, so the restore does not wait for space: without it, it rolls
		// back and the application starts again.
		giveBack, err := r.refit(staging)
		if err != nil {
			return err
		}
		defer giveBack()
	}
	if _, err := stageRestorePoint(r.ctx, backend, r.run.PointPath, staging, r.manifest); err != nil {
		return restorePointError(r.run.PointPath, err)
	}
	// The run counts the folders' bytes as they are written, so a long write is never taken for a stall.
	progress := vmhost.TransferProgressFrom(r.ctx)
	progress.Begin(protocol.BackupProgressRestore, 0, 0)
	if !held {
		if err := r.hold(app); err != nil {
			return err
		}
	}
	if err := r.note(restoreWriting); err != nil {
		return err
	}
	if _, err := holdAppForBackup(r.ctx, r.s, r.run.AppID, op); err != nil {
		return err
	}
	if err := r.replicated(); err != nil {
		return err
	}
	var total int64
	for _, f := range r.run.AppRestore {
		total += r.volume(f).Size
	}
	progress.Begin(protocol.BackupProgressRestore, 0, total)
	for _, f := range r.run.AppRestore {
		v := r.volume(f)
		if err := r.stage(f, filepath.Join(staging, r.manifest.RecoveryPointID, filepath.FromSlash(v.Filename)), v.SHA256, v.Size); err != nil {
			return fmt.Errorf("folder %s could not be staged: %w", f.Variable, err)
		}
	}
	return r.note(restoreDefining)
}

// plan checks the restore against the application and the cluster as they are now and records in
// the run what it does with each folder. It returns the application to hold: the one replaced, or
// for a recreate the one it makes.
func (r *appRestore) plan(membership protocol.ClusterMembership, apps protocol.ClusterApps) (protocol.Application, error) {
	app, ok := apps.Application(r.run.AppID)
	var planned []protocol.AppRestoreFolder
	if r.recreate() {
		created, plan, err := appRecreatePlan(r.ctx, r.s, membership, apps, r.manifest, r.record, *r.run.AppRecreate)
		if err != nil {
			return app, err
		}
		app, r.created, planned = created, created, appRestorePlanned(plan)
	} else {
		switch {
		case !ok:
			return app, errors.New("the application is no longer in this cluster")
		case app.Moving():
			return app, errAppsMoving
		case app.BackupHold != nil:
			return app, errAppBackupHeld
		}
		plan, err := appReplacePlan(r.ctx, r.s, app, r.manifest, r.record)
		if err != nil {
			return app, err
		}
		planned = appRestorePlanned(plan)
		if err := appReplaceCheck(r.s, membership, apps, appReplaceRecord(app, r.record, planned)); err != nil {
			return app, err
		}
	}
	if err := r.fits(planned); err != nil {
		return app, err
	}
	r.run.AppRestore = planned
	return app, r.note(restoreStaging)
}

// refit checks and claims the space of a restore taken up again with its application held. What it
// wrote beside the folders goes first: stage writes that again, and it would count twice.
func (r *appRestore) refit(staging string) (giveBack func(), err error) {
	need := backupSpaceNeed{root: filepath.Dir(staging), bytes: 2 * uint64(r.manifest.SizeBytes())}
	need.bytes -= min(stagedBytes(staging), need.bytes)
	giveBack, err = confirmBackupSpace(r.s, r.run.OperationID, []backupSpaceNeed{need})
	if err != nil {
		return nil, errors.New("this host has too little free space for the restore beside the backups running now")
	}
	for _, f := range r.run.AppRestore {
		src, err := r.source(f)
		if err == nil {
			_, err = appRestoreStep(r.ctx, r.s, r.host(f), "undo", src, r.run.OperationID)
		}
		if err != nil {
			giveBack()
			return nil, fmt.Errorf("folder %s: %w", f.Variable, err)
		}
	}
	if err := r.fits(r.run.AppRestore); err != nil {
		giveBack()
		return nil, err
	}
	return giveBack, nil
}

// fits checks that each folder can be staged beside itself and the point copied to this host.
func (r *appRestore) fits(plan []protocol.AppRestoreFolder) error {
	need := map[string]int64{}
	where := map[string]protocol.AppRestoreFolder{}
	for _, f := range plan {
		key := cmp.Or(f.HostID, "share "+f.StorageID)
		need[key] += r.volume(f).Size
		where[key] = f
	}
	for key, size := range need {
		src, err := r.source(where[key])
		if err != nil {
			return err
		}
		space, err := appRestoreStep(r.ctx, r.s, r.host(where[key]), "free", src, r.run.OperationID)
		if err != nil {
			return err
		}
		if uint64(size) > space.Free {
			return fmt.Errorf("the restored folders need %d MiB on %s, which has %d MiB free", size>>20, key, space.Free>>20)
		}
	}
	var st unix.Statfs_t
	if err := unix.Statfs(r.s.dir, &st); err != nil {
		return err
	}
	size := uint64(r.manifest.SizeBytes())
	if size -= min(stagedBytes(restoreStagingDir(r.s, r.run.OperationID)), size); size > st.Bavail*uint64(st.Bsize) {
		return fmt.Errorf("the recovery point needs %d MiB to copy to the cluster master, which has %d MiB free", size>>20, st.Bavail*uint64(st.Bsize)>>20)
	}
	return nil
}

// hold holds the application stopped for the restore, checking again, in the same change, the
// record the restore writes against the cluster as it is, so a conflict never stops it; a recreate
// makes its application, held from the start.
func (r *appRestore) hold(app protocol.Application) error {
	err := changeClusterApps(r.ctx, r.s, r.s.State.ClusterID, func(a *protocol.ClusterApps) error {
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == app.ID })
		if r.recreate() {
			return r.create(a, i)
		}
		switch {
		case i < 0:
			return errors.New("the application is no longer in this cluster")
		case a.Applications[i].BackupHold != nil:
			return errAppBackupHeld
		case a.Applications[i].Moving():
			return errAppsMoving
		}
		current := a.Applications[i]
		if !sameAppsJSON(current.Settings.Storage, app.Settings.Storage) || !sameAppsJSON(current.Settings.Advanced.Mounts, app.Settings.Advanced.Mounts) ||
			!slices.Equal(current.Settings.HostIDs, app.Settings.HostIDs) {
			return errors.New("the application's folders changed while the restore was prepared; try again")
		}
		membership, err := Membership(r.s)
		if err != nil {
			return err
		}
		if err := appReplaceCheck(r.s, membership, *a, appReplaceRecord(current, r.record, r.run.AppRestore)); err != nil {
			return err
		}
		a.Applications[i].BackupHold = &protocol.AppBackupHold{OperationID: r.run.OperationID, Since: time.Now().UTC()}
		return nil
	})
	if err == nil {
		appsWake()
	}
	return err
}

// create adds, for a recreate, the application it makes to a, held stopped, checking it again
// against the cluster as it is; i is where an application with its ID already is.
func (r *appRestore) create(a *protocol.ClusterApps, i int) error {
	switch {
	case i >= 0:
		return errAppRecreateExists
	case slices.ContainsFunc(a.Removals, func(x protocol.AppRemoval) bool { return x.Application.ID == r.created.ID }):
		return errAppRecreateRemoving
	case appsStackTaken(*a, r.created.ID, true):
		return errAppRecreateStack
	case len(a.Applications) >= protocol.AppMaxApplications:
		return fmt.Errorf("a cluster runs at most %d applications", protocol.AppMaxApplications)
	}
	membership, err := Membership(r.s)
	if err != nil {
		return err
	}
	if err := appReplaceCheck(r.s, membership, *a, r.created); err != nil {
		return err
	}
	created := r.created
	created.BackupHold = &protocol.AppBackupHold{OperationID: r.run.OperationID, Since: time.Now().UTC()}
	a.Applications = append(a.Applications, created)
	return nil
}

// uncreate removes, as a recreate rolls back, the application it made, and only that: one its hold
// names. The application never ran, since it was held from the start.
func (r *appRestore) uncreate() error {
	err := changeClusterApps(r.ctx, r.s, r.s.State.ClusterID, func(a *protocol.ClusterApps) error {
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool {
			return x.ID == r.run.AppID && x.BackupHold != nil && x.BackupHold.OperationID == r.run.OperationID
		})
		if i < 0 {
			return errAppsUnchanged
		}
		a.Applications = slices.Delete(a.Applications, i, i+1)
		return nil
	})
	if errors.Is(err, errAppsUnchanged) {
		return nil
	}
	appsWake()
	return err
}

// source is where folder f is: the application's volume on its host, or its share folder through
// this host's storage mount, never an application's bind.
func (r *appRestore) source(f protocol.AppRestoreFolder) (vmhost.AppFolderSource, error) {
	if f.Storage == protocol.AppStorageHost {
		return vmhost.AppFolderSource{Volume: appspec.VolumeName(r.run.AppID, f.Variable)}, nil
	}
	if r.dirs == nil {
		dirs, err := appsShareDirectories(r.s)
		if err != nil {
			return vmhost.AppFolderSource{}, err
		}
		r.dirs = dirs
	}
	directory, ok := r.dirs[f.StorageID]
	if !ok {
		return vmhost.AppFolderSource{}, fmt.Errorf("folder %s is on storage this host does not have", f.Variable)
	}
	return vmhost.AppFolderSource{StorageID: f.StorageID, Directory: directory, Path: f.Path}, nil
}

// host is the host that keeps folder f: a volume's, or this one for a share folder.
func (r *appRestore) host(f protocol.AppRestoreFolder) string {
	return cmp.Or(f.HostID, r.s.State.HostID)
}

// replicated waits, as long as a move waits for its stop, until every member that could be promoted
// holds this master's current record: the restore's plan and stage and the application's hold. It
// runs before the restore first writes a folder, before it puts one in place and, once the record
// is written, before the hold ends and the previous contents are dropped, so a member promoted from
// its copy always takes the restore up from where it is, as a VM move's hosts must hold its record.
func (r *appRestore) replicated() error {
	defer awaitingHosts(r.s, r.run.OperationID)()
	deadline := time.Now().Add(appsMoveWait)
	for {
		err := pushReplicasWaitingForBusy(r.ctx, r.s)
		if err == nil {
			err = appRestoreReplicaAcknowledged(r.s)
		}
		if err == nil || time.Now().After(deadline) {
			return err
		}
		select {
		case <-r.ctx.Done():
			return r.ctx.Err()
		case <-time.After(appBackupStopPoll):
		}
	}
}

// appRestoreReplicaAcknowledged reports whether every member that could be promoted and take the
// restore up acknowledged the authority this master holds now: every ready member, even one
// recorded behind, as the hosts a VM move acts on; one the operator confirmed powered off is not.
func appRestoreReplicaAcknowledged(s *Store) error {
	_, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return err
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil {
		return err
	}
	var members []string
	for _, member := range peer.Membership.Members {
		members = append(members, member.HostID)
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	acked := err == nil && peer.AuthorityDigest == digest &&
		clusterReplicaAckedByRequiredMembers(s, peer.Membership, state.PoweredOff, peer.AuthorityGeneration, digest, members...)
	clusterVMMu.Unlock()
	if !acked {
		return errors.New("waiting for every cluster member to hold the restore's record")
	}
	return nil
}

// stage writes the point's copy of folder f, from file, beside the folder on its host, which keeps
// it only if it matches the manifest.
func (r *appRestore) stage(f protocol.AppRestoreFolder, file, sha string, size int64) error {
	src, err := r.source(f)
	if err != nil {
		return err
	}
	opened, err := os.Open(file)
	if err != nil {
		return err
	}
	defer opened.Close()
	stream := vmhost.TransferProgressFrom(r.ctx).Reader(opened)
	if r.host(f) == r.s.State.HostID {
		return stageAppFolder(r.ctx, src, r.run.OperationID, stream, sha, size)
	}
	client, origin, err := appsPeer(r.s, f.HostID)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(r.ctx, appsVolumeCopyLimit)
	defer cancel()
	query := url.Values{"operation_id": {r.run.OperationID}, "volume": {src.Volume}, "sha256": {sha}, "size": {strconv.FormatInt(size, 10)}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, origin+clusterAppsPath+"folder?"+query.Encode(), stream)
	if err != nil {
		return err
	}
	request.ContentLength = size
	return appRestorePeerReply(f.HostID, client, request, nil)
}

// place puts the staged folder f in place: in place of the folder, or as the new folder beside it.
func (r *appRestore) place(f protocol.AppRestoreFolder) error {
	src, err := r.source(f)
	if err != nil {
		return err
	}
	if f.Action == protocol.AppRestoreBeside {
		_, err = createBesideFolder(r.ctx, src, r.run.OperationID, f.Beside)
		return err
	}
	_, err = appRestoreStep(r.ctx, r.s, r.host(f), "swap", src, r.run.OperationID)
	return err
}

// rollback removes what the restore wrote, each folder's staged copy and any folder its stage made,
// and fails the run, which ends the hold: the application starts again on its own data, and a
// recreate's application is gone. Nothing was put in place before the restore reached defining.
func (r *appRestore) rollback(cause error) protocol.Result {
	op := r.run.OperationID
	written := r.run.AppRestore
	if r.run.Stage != restoreWriting {
		written = nil // nothing is written before the application is held
	}
	for _, f := range slices.Backward(written) {
		src, err := r.source(f)
		if err == nil {
			_, err = appRestoreStep(r.ctx, r.s, r.host(f), "undo", src, op)
		}
		if err == nil && f.Action == protocol.AppRestoreNew {
			_, err = appRestoreStep(r.ctx, r.s, r.host(f), "remove", src, op)
		}
		if err != nil {
			return r.attention(fmt.Errorf("the restore is rolling back; folder %s: %w", f.Variable, err))
		}
	}
	// A recreate's application goes first, so its hold never ends with it in the cluster.
	if r.recreate() {
		if err := r.uncreate(); err != nil {
			return r.attention(fmt.Errorf("the restore is rolling back: %w", err))
		}
	}
	return settleRestoreRun(r.s, r.run, "failed", cause.Error())
}

// finish puts every folder in place and writes the record, then ends the hold and drops what the
// folders held before. It runs from defining on, whichever process or master takes the restore
// up, and only goes forward.
func (r *appRestore) finish() protocol.Result {
	op := r.run.OperationID
	if r.run.Stage == restoreDefining {
		if err := r.replicated(); err != nil {
			return r.attention(err)
		}
		for _, f := range r.run.AppRestore {
			if err := r.place(f); err != nil {
				return r.attention(fmt.Errorf("folder %s could not be put in place: %w", f.Variable, err))
			}
		}
		if err := r.writeRecord(); err != nil {
			return r.attention(err)
		}
		if err := r.note(restoreCommitting); err != nil {
			return r.attention(err)
		}
	}
	apps, err := appBackupApps(r.s)
	if err != nil {
		return r.attention(err)
	}
	if app, _ := apps.Application(r.run.AppID); app.BackupHold != nil && app.BackupHold.OperationID == op {
		if err := r.replicated(); err != nil {
			return r.attention(err)
		}
		if err := releaseAppBackupHold(r.ctx, r.s, r.run.AppID, op); err != nil {
			return r.attention(err)
		}
		appsWake()
	}
	for _, f := range r.run.AppRestore {
		src, err := r.source(f)
		if err == nil && f.Action == protocol.AppRestoreBeside {
			err = settleBesideFolder(r.ctx, src, op, f.Beside)
		} else if err == nil {
			_, err = appRestoreStep(r.ctx, r.s, r.host(f), "drop", src, op)
		}
		if err != nil {
			return r.attention(fmt.Errorf("the restore is in place; folder %s still has its previous contents: %w", f.Variable, err))
		}
	}
	return settleRestoreRun(r.s, r.run, "succeeded", r.startProblem())
}

// startProblem is why the restored record, checked against the cluster as it is now, cannot be
// deployed, such as a port another application took while the restore held the application; the
// folders need their record, so it was written anyway.
func (r *appRestore) startProblem() string {
	membership, apps, err := clusterApps(r.s)
	if err != nil {
		return ""
	}
	app, ok := apps.Application(r.run.AppID)
	if !ok {
		return ""
	}
	if err := appReplaceAdmit(r.s, membership, apps, app); err != nil {
		return "the application was restored but cannot start: " + err.Error()
	}
	return ""
}

// writeRecord records the restored application: the point's package and answers over its own
// identity, placement and folders, once, by the restore's operation, which names the application;
// a recreate's record only gains the operation.
func (r *appRestore) writeRecord() error {
	if !r.recreate() {
		if _, err := r.point(); err != nil {
			return err
		}
	}
	op := r.run.OperationID
	err := changeClusterApps(r.ctx, r.s, r.s.State.ClusterID, func(a *protocol.ClusterApps) error {
		if slices.Contains(a.Operations, op) {
			return errAppsUnchanged
		}
		i := slices.IndexFunc(a.Applications, func(x protocol.Application) bool { return x.ID == r.run.AppID })
		if i < 0 {
			return errors.New("the application is no longer in this cluster")
		}
		// The record was checked when the application was held; the folders in place need it whatever
		// changed since. A recreate's was made then.
		if !r.recreate() {
			next := appReplaceRecord(a.Applications[i], r.record, r.run.AppRestore)
			next.Revision++
			next.UpdatedAt = time.Now().UTC()
			a.Applications[i] = next
		}
		a.Operations = append(a.Operations, op)
		if extra := len(a.Operations) - protocol.AppRecentOperations; extra > 0 {
			a.Operations = slices.Delete(a.Operations, 0, extra)
		}
		if a.OperationApps == nil {
			a.OperationApps = map[string]string{}
		}
		a.OperationApps[op] = r.run.AppID
		return nil
	})
	if errors.Is(err, errAppsUnchanged) {
		return nil
	}
	return err
}

// appRestoreStep runs one step of a restore on folder src on the host that keeps it: this one
// directly, a member over the peer API. A member keeps only "This host" volumes; share folders are
// restored through the master's own storage mount.
func appRestoreStep(ctx context.Context, s *Store, host, step string, src vmhost.AppFolderSource, operationID string) (appRestorePeerAnswer, error) {
	if host == s.State.HostID {
		return appRestoreLocalStep(ctx, step, src, operationID)
	}
	var reply appRestorePeerAnswer
	client, origin, err := appsPeer(s, host)
	if err != nil {
		return reply, err
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, clusterAppsHostTimeout)
	defer cancel()
	payload, err := json.Marshal(appRestorePeerStep{Step: step, Volume: src.Volume, OperationID: operationID})
	if err != nil {
		return reply, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+clusterAppsPath+"folder", bytes.NewReader(payload))
	if err != nil {
		return reply, err
	}
	err = appRestorePeerReply(host, client, request, &reply)
	return reply, err
}

func appRestoreLocalStep(ctx context.Context, step string, src vmhost.AppFolderSource, operationID string) (answer appRestorePeerAnswer, err error) {
	switch step {
	case "free":
		answer.Free, err = appFolderFreeSpace(ctx, src)
	case "exists":
		answer.Exists, err = appFolderExists(ctx, src)
	case "swap":
		err = swapAppFolder(ctx, src, operationID)
	case "undo":
		err = removeStagedAppFolder(ctx, src, operationID)
	case "remove":
		err = removeEmptyAppFolder(ctx, src, operationID)
	case "drop":
		err = dropRetainedAppFolder(ctx, src, operationID)
	default:
		err = errors.New("unknown restore step")
	}
	return answer, err
}

// appRestorePeerStep is one restore step the master asks of the member that keeps a volume.
type appRestorePeerStep struct {
	Step        string `json:"step"`
	Volume      string `json:"volume"`
	OperationID string `json:"operation_id"`
}

type appRestorePeerAnswer struct {
	Free   uint64 `json:"free,omitempty"`
	Exists bool   `json:"exists,omitempty"`
}

func appRestorePeerReply(host string, client *http.Client, request *http.Request, out *appRestorePeerAnswer) error {
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusConflict && response.Header.Get("Retry-After") != "" {
			return vmhost.ErrAppVolumeBusy
		}
		return appsPeerRefusal(host, response)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<12)).Decode(out)
}

// serveAppRestorePeer runs, on a member, a restore step for a volume it keeps: PUT stages the
// point's copy sent as the body, POST runs any other step.
func serveAppRestorePeer(w http.ResponseWriter, r *http.Request) {
	var step appRestorePeerStep
	var answer appRestorePeerAnswer
	var err error
	if r.Method == http.MethodPut {
		q := r.URL.Query()
		size, sizeErr := strconv.ParseInt(q.Get("size"), 10, 64)
		step = appRestorePeerStep{Step: "stage", Volume: q.Get("volume"), OperationID: q.Get("operation_id")}
		if sizeErr != nil || size < 0 || step.Volume == "" {
			http.Error(w, "invalid restore step", http.StatusBadRequest)
			return
		}
		extendDiskTransferDeadlines(w, appsVolumeCopyLimit)
		// A master that went silent must not keep the volume: each read waits at most appsVolumeStall.
		rc := http.NewResponseController(w)
		body := activeReader{r.Body, func() { _ = rc.SetReadDeadline(time.Now().Add(appsVolumeStall)) }}
		err = stageAppFolder(r.Context(), vmhost.AppFolderSource{Volume: step.Volume}, step.OperationID, body, q.Get("sha256"), size)
	} else {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12))
		if decoder.Decode(&step) != nil || step.Volume == "" || step.Step == "stage" {
			http.Error(w, "invalid restore step", http.StatusBadRequest)
			return
		}
		answer, err = appRestoreLocalStep(r.Context(), step.Step, vmhost.AppFolderSource{Volume: step.Volume}, step.OperationID)
	}
	if err != nil {
		if errors.Is(err, vmhost.ErrAppVolumeBusy) {
			w.Header().Set("Retry-After", "1")
		}
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

// appsBackupPoint reads an application recovery point for a restore dialog, its record with
// passwords blank. Given the application, it says what a replace does with each folder and, if the
// replace would be refused now, why; otherwise the same for a recreate with the dialog's choices,
// including which folders hold data the application's removal kept.
func appsBackupPoint(ctx context.Context, s *Store, membership protocol.ClusterMembership, a protocol.ClusterApps, q protocol.AppsQuery) (*protocol.AppBackupPoint, error) {
	point, err := listedBackupPoint(s, q.RepositoryID, q.RecoveryPointID)
	if err != nil {
		return nil, err
	}
	if point.SourceKind != protocol.BackupSourceApp {
		return nil, errors.New("not an application recovery point")
	}
	repo, err := GetClusterBackupRepository(s, q.RepositoryID)
	if err != nil {
		return nil, err
	}
	m, _, err := validatedBackupRestoreManifest(ctx, s, repo, point.Path, point.ManifestSHA256)
	if err != nil {
		return nil, err
	}
	rec, err := m.Application()
	if err != nil {
		return nil, err
	}
	rec.PreviousDNSName, rec.PreviousSwarmNetworks, rec.StopPending, rec.LastHostIDs = "", nil, false, nil
	out := &protocol.AppBackupPoint{Application: appsRedacted(rec), CapturedAt: m.CapturedAt, Consistency: m.Consistency, Volumes: m.Volumes, Skipped: m.Skipped,
		ForeignCluster: m.ClusterID != membership.ClusterID}
	if q.ApplicationID == "" {
		// A recreate with the dialog's choices so far, whose confirmations it asks for itself.
		var req protocol.AppRestoreRecreateRequest
		if q.Recreate != nil {
			req = *q.Recreate
		}
		req.ConfirmReplaceData, req.ConfirmForeignCluster = true, true
		if _, out.Restore, err = appRecreatePlan(ctx, s, membership, a, m, rec, req); err != nil {
			out.Refusal = err.Error()
		}
		// Kept "This host" data on the application's other hosts is not used; the dialog warns of it,
		// and of each such host it cannot ask: one confirmed powered off, or one that did not answer
		// for an earlier folder, is not asked again.
		unknown := map[string]bool{}
		for host := range clusterHostsPoweredOff(s) {
			unknown[host] = true
		}
		for i, f := range out.Restore {
			for _, host := range rec.Settings.HostIDs {
				member, ok := clusterMemberByID(membership, host)
				if f.Storage != protocol.AppStorageHost || host == f.HostID || !ok || member.Status == "ejected" {
					continue
				}
				if !unknown[host] {
					probe, cancel := context.WithTimeout(ctx, appRecreateProbeLimit)
					found, err := appRestoreStep(probe, s, host, "exists", vmhost.AppFolderSource{Volume: appspec.VolumeName(rec.ID, f.Variable)}, "")
					cancel()
					unknown[host] = err != nil
					if found.Exists {
						out.Restore[i].KeptOn = append(out.Restore[i].KeptOn, host)
					}
				}
				if unknown[host] {
					out.Restore[i].KeptOnUnknown = append(out.Restore[i].KeptOnUnknown, host)
				}
			}
		}
		return out, nil
	}
	app, ok := a.Application(q.ApplicationID)
	switch {
	case !ok:
		return nil, errors.New("no such application")
	case app.ID != m.SourceAppID:
		return nil, errors.New("the recovery point is not one of this application's")
	case app.Moving():
		out.Refusal = errAppsMoving.Error()
	case app.BackupHold != nil:
		out.Refusal = errAppBackupHeld.Error()
	}
	if out.Restore, err = appReplacePlan(ctx, s, app, m, rec); err != nil {
		out.Refusal = err.Error()
	} else if err := appReplaceCheck(s, membership, a, appReplaceRecord(app, rec, appRestorePlanned(out.Restore))); err != nil && out.Refusal == "" {
		out.Refusal = err.Error()
	}
	return out, nil
}
