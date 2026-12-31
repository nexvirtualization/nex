// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func executeRestorePreview(ctx context.Context, s *Store, r protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: r.RequestID, HostID: r.HostID, ClusterID: r.ClusterID, ObservedAt: time.Now().UTC(), Status: "failed"}
	if r.Valid() != nil || r.RestorePreview == nil || r.ClusterID != s.State.ClusterID {
		result.Error = "Check the restore request and target host."
		return result
	}
	preview, err := PreviewRestore(ctx, s, *r.RestorePreview)
	if err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	result.RestorePreview, result.Status = preview, "succeeded"
	return result
}

var mountBackupRepositoryForPreview = vmhost.MountBackupRepositoryForPreview

// A replica can supply the registration. Preview never adopts a repository or
// probes write access, and uses only the selected host's credentials.
func previewRepository(ctx context.Context, s *Store, id string) (backupRepositoryStorage, func(), error) {
	repo, err := backupRepositoryRecord(s, id)
	if err != nil {
		return nil, nil, errors.New("The repository is unavailable here. Refresh it on the selected host.")
	}
	if !protocol.BackupKindIsRemote(repo.Kind) {
		return previewFilesystemRepository(ctx, s, repo)
	}
	credentials, err := ResolveBackupCredentialForAdoption(s, repo)
	if err != nil {
		return nil, nil, err
	}
	if repo.Kind == protocol.BackupRepoKindSFTP {
		backend, err := newSFTPBackupStorageWithCredential(s, repo, credentials)
		if err != nil {
			return nil, nil, err
		}
		return backend.(sftpBackupStorage).session(ctx)
	}
	if repo.Kind == protocol.BackupRepoKindGDrive {
		backend, err := newGDriveBackupStorageWithCredential(s, repo, credentials)
		return backend, func() {}, err
	}
	if repo.RemoteIdentity == nil {
		return nil, nil, ErrBackupUnavailable
	}
	backend, err := newS3BackupStorageWithCredential(s, repo, credentials)
	return backend, func() {}, err
}

func previewFilesystemRepository(ctx context.Context, s *Store, repo protocol.BackupRepository) (backupRepositoryStorage, func(), error) {
	if repo.MountPath != "" {
		backend, err := openBackupRepositoryStorage(s, repo)
		if err != nil {
			return nil, nil, err
		}
		if err := backupRepositoryAnswers(backend); err != nil {
			return nil, nil, err
		}
		// A replica can carry the master's path even when it is absent here.
		_, err = os.Lstat(repo.MountPath)
		if err == nil {
			var release func()
			backend, release, err = backend.(filesystemBackupStorage).session(ctx)
			if err == nil {
				return backend, release, nil
			}
		}
		if !vmhost.BackupRepositoryMountMissing(err) {
			return nil, nil, err
		}
	}
	var credentials protocol.StorageCredentials
	if repo.Kind == protocol.BackupRepoKindSMB3 {
		var err error
		credentials, err = ResolveBackupCredentialForAdoption(s, repo)
		if err != nil {
			return nil, nil, err
		}
	}
	path, release, err := mountBackupRepositoryForPreview(ctx, repo, credentials)
	if err != nil {
		return nil, nil, err
	}
	repo.MountPath = path
	return filesystemBackupStorage{repo: repo, s: s, readVerified: true}, release, nil
}

// previewChainLimit bounds the preview's walk of the backups a point builds on. A chain has no
// depth limit, so a slow repository can need longer than the whole preview has.
var previewChainLimit = 15 * time.Second

// PreviewRestore uses admission's local checks without reserving an identity, claiming
// addresses on peers, staging files or editing the repository's listing.
func PreviewRestore(ctx context.Context, s *Store, q protocol.RestorePreviewQuery) (_ *protocol.RestorePreview, err error) {
	defer func() {
		if err != nil && (ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded)) {
			err = errors.New("Could not check this backup in time. Try again.")
		}
	}()
	r := q.Request
	if err := r.Valid(); err != nil {
		return nil, err
	}
	if r.HostID != s.State.HostID {
		return nil, errors.New("Open the selected host to preview this restore.")
	}
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = vmhost.WithRestorePlacement(ctx)
	backend, closeRepository, err := previewRepository(ctx, s, r.RepositoryID)
	if err != nil {
		return nil, err
	}
	defer closeRepository()
	listing, _ := s.backupListing(r.RepositoryID)
	point, err := checkRestorePoint(listing.point(r.RecoveryPointID))
	if errors.Is(err, errBackupNotListed) {
		// Reuse the Drive listing needed for discovery when checking the point and its ancestors.
		if drive, ok := backend.(gdriveBackupStorage); ok {
			if backend, err = drive.fresh(ctx); err != nil {
				return nil, err
			}
		}
		listing, err = s.scanBackupListing(ctx, backend, r.RepositoryID)
		if err != nil {
			return nil, err
		}
		point, err = checkRestorePoint(listing.point(r.RecoveryPointID))
	}
	if err != nil {
		return nil, err
	}
	run := protocol.BackupRun{OperationID: r.RequestID, ClusterID: s.State.ClusterID, HostID: r.HostID, RepositoryID: r.RepositoryID, RecoveryPointID: r.RecoveryPointID, PointPath: point.Path, ManifestSHA256: point.ManifestSHA256}
	manifest, captured, err := readRestorePoint(ctx, backend, run)
	if err != nil {
		return nil, err
	}
	var unchecked []protocol.BackupAdvisory
	if manifest.CBT != nil {
		// The restore also reads every backup this one builds on.
		chainCtx, cancel := context.WithTimeout(ctx, previewChainLimit)
		defer cancel()
		_, err := resolveBackupCBT(chainCtx, backend, point.Path, manifest)
		switch {
		case err != nil && errors.Is(chainCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil && !errors.As(err, new(backupPointDamaged)):
			// stageRestorePoint checks the whole chain, with no such limit, before anything is written.
			unchecked = []protocol.BackupAdvisory{{Code: "chain_unchecked", Subject: "Earlier backups", Message: "Not all could be checked in time. The restore checks them before it writes anything."}}
		case err != nil:
			return nil, restorePointError(point.Path, err)
		}
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if r.StorageID == "" {
		storage, suggested, _, _ := restoreStorage(s, engine, manifest.References, captured)
		if len(storage) == 0 {
			return nil, errors.New("No storage is available. Add storage on the selected host.")
		}
		r.StorageID = cmp.Or(suggested, storage[0].ID)
	}
	var spec protocol.VMCreateSpec
	var adapters []protocol.RestoreAdapter
	if r.OriginalVMID != "" {
		if r.OriginalVMID != captured.ID {
			return nil, ErrBackupConflict
		}
		current, err := restoreReplaceTarget(ctx, engine, r.OriginalVMID)
		if err != nil {
			return nil, err
		}
		if current.HostID != r.HostID || current.ClusterID != s.State.ClusterID {
			return nil, ErrBackupConflict
		}
		run.Kind, run.VMID = protocol.BackupKindRestoreReplace, current.ID
		spec, adapters, run.Advisories, err = prepareRestoreReplace(ctx, s, engine, current, captured, manifest, protocol.RestoreReplaceRequest{RepositoryID: r.RepositoryID, RecoveryPointID: r.RecoveryPointID, StorageID: r.StorageID, NetworkMap: r.NetworkMap, OriginalVMID: r.OriginalVMID, ConfirmReplace: true})
		if err != nil {
			return nil, err
		}
	} else {
		run.Kind, run.NewVMID = protocol.BackupKindRestoreNew, r.NewVMID
		if run.NewVMID == "" && !protocol.ValidAppID(point.SourceVMID) {
			run.NewVMID = restoreCopyID(r.RequestID)
		}
		restoreAdmissionMu.Lock()
		err = reserveRestoreIdentity(ctx, s, &run, point, q.HeldVMID, q.ControllerIDChecked)
		restoreAdmissionMu.Unlock()
		if err != nil {
			return nil, err
		}
		spec, adapters, run.Advisories, err = restoreAsNewSpec(ctx, s, engine, captured, manifest.References, protocol.RestoreAsNewRequest{RepositoryID: r.RepositoryID, RecoveryPointID: r.RecoveryPointID, StorageID: r.StorageID, NetworkMap: r.NetworkMap, NewVMID: run.NewVMID, NewVMName: r.NewVMName, HostID: r.HostID})
		if err != nil {
			return nil, err
		}
	}
	storage, settings, err := restoreRecordedSettings(ctx, s, engine, manifest, captured, &spec)
	if err != nil {
		return nil, err
	}
	run.Advisories = append(append(run.Advisories, settings...), unchecked...)
	restoreAdmissionMu.Lock()
	admitted, err := planRestoredVM(ctx, s, engine, r.RequestID, spec, captured.ID)
	restoreAdmissionMu.Unlock()
	if err != nil {
		return nil, err
	}
	if r.OriginalVMID == "" {
		if admitted.ID != spec.ID {
			return nil, errors.New("The VM ID changed. Preview the restore again.")
		}
		spec.ID = restoreAdvisoryID(captured.ID, r.NewVMID, q.ControllerIDChecked)
		spec.Name = cmp.Or(r.NewVMName, captured.Name)
	}
	run.Advisories = append(run.Advisories, restorePlanAdvisories(spec, admitted)...)
	// Omitted adapters have no counterpart in the admitted definition.
	matched := 0
	for i := range adapters {
		if adapters[i].Network.MappedTo != "" {
			adapters[i].TargetMAC = admitted.NICs[matched].MAC
			matched++
		}
	}
	run.AdmittedSpec, _ = json.Marshal(admitted)
	queueRestorePolicies(&run, manifest.References, q.PolicyGrants)
	previewRestorePolicies(s, &run)
	p := &protocol.RestorePreview{
		VMID: admitted.ID, Name: admitted.Name, OriginalID: admitted.ID == captured.ID, OriginalName: admitted.Name == captured.Name,
		Mode: "original", SourceClusterID: manifest.ClusterID, SuggestedStorageID: storage,
		Adapters: append([]protocol.RestoreAdapter{}, adapters...), Autostart: admitted.Autostart,
		MediaID: admitted.MediaID, DriversMediaID: admitted.DriversMediaID, Advisories: append([]protocol.BackupAdvisory{}, run.Advisories...),
	}
	switch {
	case r.OriginalVMID != "":
		p.Mode = "replace"
	case !p.OriginalID:
		p.Mode = "copy"
	case manifest.ClusterID != s.State.ClusterID:
		p.Mode = "foreign"
	}
	for _, other := range listing.Points {
		if !other.Missing && other.ClusterID == manifest.ClusterID && (p.LatestBackupAt == nil || other.CapturedAt.After(*p.LatestBackupAt)) {
			p.LatestBackupAt = &other.CapturedAt
		}
	}
	for _, d := range admitted.Devices {
		p.Devices = append(p.Devices, cmp.Or(d.Name, d.Address))
	}
	for _, d := range admitted.USBDevices {
		p.Devices = append(p.Devices, cmp.Or(d.Name, d.ID))
	}
	if refs := manifest.References; refs != nil {
		for _, job := range refs.Policies.Backup {
			p.Policies = append(p.Policies, job.Name)
		}
		p.Policies = append(p.Policies, refs.Policies.Snapshot...)
		p.Policies = append(p.Policies, refs.Policies.HA...)
	}
	return p, nil
}
