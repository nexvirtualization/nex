// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/nexvirtualization/nex/internal/protocol"
)

var errBackupHasDependent = errors.New("backup has a dependent recovery point")

// checkBackupPointDependents reads the destination afresh, including points published
// since the last listing. A direct child check at every deletion keeps the entire chain alive.
// An open session is read as it is, so a delete must not pass one that began before its lock.
func checkBackupPointDependents(ctx context.Context, backend backupRepositoryStorage, point protocol.BackupRecoveryPoint, bases map[string]string) error {
	dir := path.Dir(point.Path)
	// CBT is confined to VM source folders: application points cannot be CBT parents.
	if point.SourceAppID != "" {
		return nil
	}
	if filesystem, ok := backend.(filesystemBackupStorage); ok {
		if err := filesystem.refreshFolder(dir); err != nil {
			return err
		}
	}
	if sessioner, ok := backend.(backupRepositorySessioner); ok {
		session, done, err := sessioner.session(ctx)
		if err != nil {
			return err
		}
		defer done()
		backend = session
	}
	// A v3 point can only depend on another v3 point. Preserve the standalone
	// deletion path even when an unrelated sibling cannot be read.
	target, digest, err := backend.StatPoint(ctx, point.Path)
	if err == nil && digest == point.ManifestSHA256 && target.CBT == nil {
		return nil
	}
	entries, err := backend.List(ctx, dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		// Abort markers are files; deleting folders and leftovers are not point names.
		if entry.Name == point.ID || entry.Type != protocol.BackupFileDir || !protocol.ValidSnapshotOperationID(entry.Name) {
			continue
		}
		raw, err := backend.Read(ctx, path.Join(dir, entry.Name, "manifest.json"), protocol.BackupManifestMaxBytes)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		var manifest struct {
			CBT *struct {
				ParentID string `json:"parent_id"`
			} `json:"cbt"`
		}
		if err == nil && json.Unmarshal(raw, &manifest) != nil {
			err = ErrBackupConflict
		}
		if err != nil {
			return errors.Join(backupRefusal("cannot establish backup dependencies for "+entry.Name), err)
		}
		if manifest.CBT != nil && strings.EqualFold(manifest.CBT.ParentID, point.ID) {
			// Only this retention pass can release a dependency. Both
			// manifests must still be the ones it verified byte for byte.
			location := path.Join(dir, entry.Name, sha256Hex(raw), entry.Name)
			if expected := bases[location]; expected != "" {
				if _, digest, err := backend.StatPoint(ctx, location); err != nil || digest != expected {
					return ErrBackupConflict
				}
				if err := checkBaseSeal(ctx, backend, location, expected); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("%w: backup is required by %s", errBackupHasDependent, entry.Name)
		}
	}
	return nil
}

// sweepOwnBackupFolders runs Sweep in every VM and application folder of this cluster's
// folders in repo, and in each folder its listing holds an own point in: a recovered VM's
// points stay in its former cluster's folder.
func sweepOwnBackupFolders(ctx context.Context, s *Store, repo protocol.BackupRepository, backend backupRepositoryStorage) error {
	if sessioner, ok := backend.(backupRepositorySessioner); ok {
		session, done, err := sessioner.session(ctx)
		if err != nil {
			return err
		}
		defer done()
		backend = session
	}
	sites, names := ownBackupFolders(s, repo)
	var folders []string
	for _, site := range sites {
		for _, name := range names {
			folders = append(folders, path.Join(site, name, protocol.BackupLayoutVMs), path.Join(site, name, protocol.BackupLayoutApps))
		}
	}
	var failed error
	sweep := map[string]bool{}
	for _, dir := range folders {
		entries, err := backend.List(ctx, dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		for _, entry := range entries {
			if entry.Type == protocol.BackupFileDir && protocol.ValidBackupNameSegment(entry.Name) {
				sweep[path.Join(dir, entry.Name)] = true
			}
		}
	}
	listing, _ := s.backupListing(repo.ID)
	for _, point := range listing.Points {
		if point.Own {
			sweep[path.Dir(point.Path)] = true
		}
	}
	for dir := range sweep {
		failed = errors.Join(failed, backend.Sweep(ctx, dir))
	}
	return failed
}

// refreshFolder makes an NFS or SMB3 client read dir afresh from the server before a
// dependents check, so it sees points other hosts published.
func (b filesystemBackupStorage) refreshFolder(dir string) error {
	f, err := openFilesystemPath(b.repo.MountPath, dir, syscall.O_RDONLY|syscall.O_DIRECTORY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if b.repo.Kind == protocol.BackupRepoKindSMB3 {
		// Even with actimeo=0, CIFS can cache negative path lookups; a fresh
		// enumeration revalidates the entries.
		_, err := f.Readdirnames(-1)
		return err
	}
	var stat unix.Statx_t
	return unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH|unix.AT_STATX_FORCE_SYNC, unix.STATX_BASIC_STATS, &stat)
}

// backupRepositoryScan is one walk of a repository: every cluster's readable points, and what
// stood in the way.
type backupRepositoryScan struct {
	Incomplete bool                           // a folder, or a point that may be this cluster's, could not be read
	Points     []protocol.BackupRecoveryPoint // every readable point, own and foreign, with Path and origin ClusterID; one copy per ID
}

// backupRepositorySessioner is a kind whose reads can share one connected, verified session;
// the walk reads through the returned backend and calls done when it finishes.
type backupRepositorySessioner interface {
	session(ctx context.Context) (backend backupRepositoryStorage, done func(), err error)
}

// scanBackupRepository walks <site>/<cluster>/vms|apps/<name>/<id> points through List, Read and
// StatPoint only, so every kind is read the same way. A point's owner is its manifest's
// cluster_id; an ID found at several paths keeps its lexically first copy. The walk never writes.
func scanBackupRepository(ctx context.Context, s *Store, backend backupRepositoryStorage, repositoryID string) (backupRepositoryScan, error) {
	var scan backupRepositoryScan
	repo, err := backupRepositoryRecord(s, repositoryID)
	if err != nil {
		return scan, err
	}
	// This cluster's folders, for points whose manifest cannot name their cluster.
	sites, ownNames := ownBackupFolders(s, repo)
	if sessioner, ok := backend.(backupRepositorySessioner); ok {
		var done func()
		if backend, done, err = sessioner.session(ctx); err != nil {
			return scan, err
		}
		defer done()
	}
	root, err := backend.List(ctx, "")
	if err != nil {
		return scan, err
	}
	// Folders are listed site, cluster, type, then VM or application; the last hold the points.
	level := []string{""}
	entries := map[string][]protocol.BackupFileEntry{"": root}
	for depth := range 4 {
		var next []string
		for _, dir := range level {
			for _, entry := range entries[dir] {
				if entry.Type != protocol.BackupFileDir || !protocol.ValidBackupNameSegment(entry.Name) ||
					depth == 2 && entry.Name != protocol.BackupLayoutVMs && entry.Name != protocol.BackupLayoutApps {
					continue
				}
				child := path.Join(dir, entry.Name)
				listed, err := backend.List(ctx, child)
				if ctx.Err() != nil {
					return scan, ctx.Err()
				}
				if err != nil {
					scan.Incomplete = true
					continue
				}
				entries[child] = listed
				next = append(next, child)
			}
			delete(entries, dir)
		}
		level = next
	}
	for _, dir := range level {
		if err := scanBackupPointFolder(ctx, s, backend, repositoryID, sites, ownNames, dir, entries[dir], &scan); err != nil {
			return scan, err
		}
	}
	slices.SortFunc(scan.Points, func(x, y protocol.BackupRecoveryPoint) int {
		return cmp.Or(strings.Compare(x.ID, y.ID), strings.Compare(x.Path, y.Path))
	})
	scan.Points = slices.CompactFunc(scan.Points, func(x, y protocol.BackupRecoveryPoint) bool { return x.ID == y.ID })
	slices.SortFunc(scan.Points, func(x, y protocol.BackupRecoveryPoint) int {
		return cmp.Or(y.CapturedAt.Compare(x.CapturedAt), strings.Compare(x.ID, y.ID))
	})
	return scan, nil
}

// scanBackupPointFolder reads the points of one <site>/<cluster>/vms|apps/<name> folder. Only
// entries named like a point are read: staging and deleting folders and the files of removed
// coordination mechanisms are not points. A point whose manifest cannot be read is skipped; when
// it may be this cluster's the listing is incomplete, since retention could not see what it
// depends on.
func scanBackupPointFolder(ctx context.Context, s *Store, backend backupRepositoryStorage, repositoryID string, sites, ownNames []string, dir string, entries []protocol.BackupFileEntry, scan *backupRepositoryScan) error {
	// Keep incremental manifests only for this source folder. A parent
	// directory can outlive its manifest during an interrupted delete.
	present := make(map[string]bool, len(entries))
	incrementals := make(map[int]protocol.BackupManifest)
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		pointPath := path.Join(dir, entry.Name)
		if entry.Type == protocol.BackupFileOther || !protocol.ValidBackupPointPath(pointPath, entry.Name) {
			continue
		}
		manifest, digest, damaged, err := statListedPoint(ctx, backend, pointPath)
		var point protocol.BackupRecoveryPoint
		if err == nil {
			point = backupPointFromManifest(manifest, repositoryID, pointPath, digest)
			if damaged {
				point.Unrestorable = "damaged"
			}
			if point.Protected, err = backupPointProtected(ctx, backend, pointPath); err == nil {
				err = point.Valid()
			}
		}
		switch {
		case err == nil:
			present[point.ID] = true
			if point.Chain.ParentID != "" {
				incrementals[len(scan.Points)] = manifest
			}
			scan.Points = append(scan.Points, point)
		case errors.Is(err, os.ErrNotExist):
			// An abort marker, or a folder a delete or publish has not finished.
		default:
			present[entry.Name] = true // Unreadable is not evidence of deletion.
			if backupPointMayBeOwn(ctx, s, backend, sites, ownNames, pointPath) {
				scan.Incomplete = true
			}
		}
	}
	for i, manifest := range incrementals {
		point := &scan.Points[i]
		if present[point.Chain.ParentID] {
			continue
		}
		base, err := verifiedRollingBase(ctx, backend, point.Path, manifest, point.ManifestSHA256)
		switch {
		case err == nil:
			point.Chain = protocol.BackupChain{RootID: point.ID}
			point.BackupType = protocol.BackupTypeFull
			point.SizeBytes += base.SizeBytes()
			point.Unrestorable = ""
		case !errors.Is(err, os.ErrNotExist):
			point.Unrestorable = "damaged"
			if !errors.As(err, new(backupPointDamaged)) {
				scan.Incomplete = true
			}
		}
	}
	return nil
}

// statListedPoint is StatPoint for the listing and for deletes: a point whose manifest reads and
// is valid but whose artifacts are missing or changed is returned with damaged set, so it stays
// listed, out of retention, and deletable.
func statListedPoint(ctx context.Context, backend backupRepositoryStorage, pointPath string) (protocol.BackupManifest, string, bool, error) {
	manifest, digest, err := backend.StatPoint(ctx, pointPath)
	var damage backupPointDamaged
	if !errors.As(err, &damage) {
		return manifest, digest, false, err
	}
	raw, readErr := backend.Read(ctx, pointPath+"/manifest.json", protocol.BackupManifestMaxBytes)
	if readErr != nil || json.Unmarshal(raw, &manifest) != nil || manifest.Valid() != nil || manifest.RecoveryPointID != path.Base(pointPath) {
		return protocol.BackupManifest{}, "", false, err
	}
	return manifest, sha256Hex(raw), true, nil
}

// backupPointMayBeOwn classifies an unreadable point by its manifest's cluster_id when that
// can be read, else by the folder it sits in.
func backupPointMayBeOwn(ctx context.Context, s *Store, backend backupRepositoryStorage, sites, ownNames []string, pointPath string) bool {
	if raw, err := backend.Read(ctx, pointPath+"/manifest.json", protocol.BackupManifestMaxBytes); err == nil {
		if cluster := backupManifestClusterID(raw); cluster != "" {
			return cluster == s.State.ClusterID
		}
	}
	return withinOwnPrefix(sites, ownNames, pointPath)
}
