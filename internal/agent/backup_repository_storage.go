// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// backupRepositoryStorage is the Core boundary between backup operations and a repository.
// Point methods take the point's repo-relative path (`<site>/<cluster>/vms|apps/<name>/<id>`);
// the point ID is path.Base(point). Publish and Abort stay inside this cluster's folder.
// Publish stages under its own name and commits atomically, Abort
// takes the point name for good, Delete takes the point out of listings in its first step and
// Sweep finishes deletes a crash interrupted.
type backupRepositoryStorage interface {
	Verify(context.Context) error
	Probe(context.Context) error
	// List returns dir's entries ("" = repository root) sorted by name. Missing dir: os.ErrNotExist
	// (S3: no objects and no common prefixes under a non-root dir). Symlinks/specials are BackupFileOther
	// and never followed, opened or walked; a symlinked or non-folder path component is ErrBackupConflict.
	List(ctx context.Context, dir string) ([]protocol.BackupFileEntry, error)
	// Read returns a regular file's bytes. Missing: os.ErrNotExist. Not a regular file, a symlink anywhere
	// in the path, or longer than limit: ErrBackupConflict.
	Read(ctx context.Context, file string, limit int64) ([]byte, error)
	// StatPoint checks the manifest and artifact sizes without reading artifact content.
	// Nothing published at point (an abort marker, uploads without a manifest) is os.ErrNotExist.
	StatPoint(ctx context.Context, point string) (protocol.BackupManifest, string, error)
	// Publish verifies every artifact before committing the manifest. Drive checks the
	// stored SHA-256 when available. Other destinations read the bytes back.
	// Streamed disks fill manifest sizes and digests during publication.
	Publish(ctx context.Context, point string, manifest protocol.BackupManifest, stageFiles map[string]string, streams ...vmhost.BackupStream) (string, error)
	// Abort takes the point name with an abort marker, so a publisher still running cannot
	// publish there, and removes what the abandoned publish uploaded. A published point is
	// ErrBackupConflict.
	Abort(ctx context.Context, point string) error
	// ReleaseAbort removes the marker, and the workload folder it leaves empty, after Abort. Only
	// for a point whose one publisher has ended: any request of it still on its way needs the
	// staging folder Abort removed. S3 has no such folder and keeps the marker.
	ReleaseAbort(ctx context.Context, point string) error
	// CopyPoint copies the artifacts of manifest into localDir, checking every SHA-256.
	CopyPoint(ctx context.Context, point, localDir string, manifest protocol.BackupManifest) error
	// SealBase records the verified manifest digest of a merged VM baseline.
	SealBase(ctx context.Context, location, digest string) error
	SetProtected(ctx context.Context, point string, protected bool) error
	// Delete removes a point. It is safe to repeat.
	Delete(ctx context.Context, point string) error
	// Sweep finishes this cluster's interrupted deletes among dir's points.
	Sweep(ctx context.Context, dir string) error
}

// backupAccessProber is a backend whose health check does more than Probe: it also reports the space, or
// writes less often. It fails as Probe does.
type backupAccessProber interface {
	ProbeAccess(context.Context) (protocol.StorageAccess, error)
}

type filesystemBackupStorage struct {
	repo protocol.BackupRepository
	s    *Store
	// readVerified is set on a session whose mount was verified once for all its reads.
	readVerified bool
}

var publishFilesystemBackupPoint = vmhost.PublishBackupRecoveryPoint

// errBackupNotOwn refuses an unbound write outside the cluster.
var errBackupNotOwn = backupRefusal("this operation requires a backup in this cluster's folder")

// backupAbortMarker is what an abort marker holds; any prefix of it is one cut short.
func backupAbortMarker(id string) string { return "nex-backup-abort:" + id + "\n" }

// backupDeletingPrefix names a point folder (S3: a marker object) a delete has taken out of
// listings and not finished removing.
const backupDeletingPrefix = ".deleting-"

// ownBackupFolders returns this cluster's site folders in repo and its own cluster folder
// names: the current site and name and every one it used before (Membership.BackupSites and
// BackupNames), so a rename never strands its earlier points.
func ownBackupFolders(s *Store, repo protocol.BackupRepository) (sites, names []string) {
	usedSites, usedNames := []string{repo.SiteName}, []string{ClusterName(s)}
	if membership, err := Membership(s); err == nil {
		membership = maintenanceMembershipFor(s, membership)
		usedSites, usedNames = append(usedSites, membership.BackupSites...), append(usedNames, membership.BackupNames...)
	}
	for _, site := range usedSites {
		sites = append(sites, protocol.BackupNameSegment(site, "site"))
	}
	for _, name := range usedNames {
		names = append(names, protocol.BackupNameSegment(name, s.State.ClusterID))
	}
	slices.Sort(sites)
	slices.Sort(names)
	return slices.Compact(sites), slices.Compact(names)
}

// withinOwnPrefix reports whether name lies inside one of this cluster's folders in one of its sites.
func withinOwnPrefix(sites, names []string, name string) bool {
	return slices.ContainsFunc(sites, func(site string) bool {
		return slices.ContainsFunc(names, func(folder string) bool { return strings.HasPrefix(name, site+"/"+folder+"/") })
	})
}

func requireOwnBackupPath(s *Store, repo protocol.BackupRepository, name string) error {
	if sites, names := ownBackupFolders(s, repo); !withinOwnPrefix(sites, names, name) {
		return errBackupNotOwn
	}
	return nil
}

// ownBackupManifest reports a stored manifest of this cluster, or of a VM guided recovery
// brought here from the manifest's cluster.
func ownBackupManifest(s *Store, raw []byte) bool {
	var manifest struct {
		ClusterID  string `json:"cluster_id"`
		SourceVMID string `json:"source_vm_id"`
	}
	_ = json.Unmarshal(raw, &manifest)
	return manifest.ClusterID == s.State.ClusterID ||
		manifest.ClusterID != "" && manifest.SourceVMID != "" && backupPointBelongsToVM(s, manifest.SourceVMID, manifest.ClusterID)
}

// A change outside our own points must name the exact manifest selected from the
// listing. A raw path alone never authorizes changing another cluster's point.
type selectedBackupPoint struct{}

func sweepBackupPoint(ctx context.Context, repoID, dir, id string) (string, bool) {
	selected, ok := ctx.Value(selectedBackupPoint{}).(protocol.BackupRecoveryPoint)
	if !ok {
		return "", true
	}
	return selected.ManifestSHA256, selected.RepositoryID == repoID && selected.Path == path.Join(dir, id) && selected.ManifestSHA256 != ""
}

func admitBackupPoint(ctx context.Context, s *Store, repo protocol.BackupRepository, point string, raw []byte) error {
	if selected, ok := ctx.Value(selectedBackupPoint{}).(protocol.BackupRecoveryPoint); ok {
		if selected.RepositoryID != repo.ID || selected.Path != point || selected.ManifestSHA256 != sha256Hex(raw) {
			return backupRefusal("the backup changed since it was listed; refresh the repository and try again")
		}
	} else if !ownBackupManifest(s, raw) || backupManifestClusterID(raw) == s.State.ClusterID && requireOwnBackupPath(s, repo, point) != nil {
		return errBackupNotOwn
	}
	return requireClusterAuthorityWritable(s)
}

// admitOwnBackupWrite admits a master's write at name: inside this cluster's folder, while
// this host holds the cluster's authority.
func admitOwnBackupWrite(s *Store, repo protocol.BackupRepository, name string) error {
	if err := requireOwnBackupPath(s, repo, name); err != nil {
		return err
	}
	return requireClusterAuthorityWritable(s)
}

const backupBaseSealName = "verified.sha256"

// admitBaseSeal permits only an exact, verified nested baseline. StatPoint
// computes a lowercase SHA-256 from the manifest bytes on every backend.
func admitBaseSeal(ctx context.Context, s *Store, repo protocol.BackupRepository, backend backupRepositoryStorage, location, digest string) (bool, error) {
	id := path.Base(location)
	if !protocol.ValidBackupStoragePath(location, id) || protocol.ValidBackupPointPath(location, id) {
		return false, ErrBackupInvalid
	}
	if err := requireOwnBackupPath(s, repo, location); err != nil {
		return false, err
	}
	base, observed, err := backend.StatPoint(ctx, location)
	if err != nil {
		return false, err
	}
	if observed != digest || base.ClusterID != s.State.ClusterID || base.CBT == nil || base.CBT.Depth != 0 {
		return false, ErrBackupConflict
	}
	marker, err := backend.Read(ctx, location+"/"+backupBaseSealName, sha256.Size*2)
	if err == nil && string(marker) != digest {
		return false, ErrBackupConflict
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return errors.Is(err, os.ErrNotExist), requireClusterAuthorityWritable(s)
}

// Check the manifest again before changing its protection marker.
func admitBackupProtectionChange(ctx context.Context, s *Store, repo protocol.BackupRepository, backend backupRepositoryStorage, point string) error {
	if err := requireClusterAuthorityWritable(s); err != nil {
		return err
	}
	raw, err := backend.Read(ctx, point+"/manifest.json", protocol.BackupManifestMaxBytes)
	if err != nil {
		return err
	}
	return admitBackupPoint(ctx, s, repo, point, raw)
}

// backupManifestClusterID is the cluster a stored manifest names; nothing else of it is checked.
func backupManifestClusterID(raw []byte) string {
	var manifest struct {
		ClusterID string `json:"cluster_id"`
	}
	_ = json.Unmarshal(raw, &manifest)
	return manifest.ClusterID
}

// backupPointProtected reports a point's protection marker. Any marker file within the size
// bound protects the point.
func backupPointProtected(ctx context.Context, backend backupRepositoryStorage, point string) (bool, error) {
	_, err := backend.Read(ctx, point+"/"+protocol.BackupProtectMarkerName, protocol.BackupProtectMarkerMaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func openBackupRepositoryStorage(s *Store, repo protocol.BackupRepository) (backupRepositoryStorage, error) {
	if repo.Kind == protocol.BackupRepoKindS3 {
		return newS3BackupRepositoryStorage(s, repo)
	}
	if repo.Kind == protocol.BackupRepoKindSFTP {
		return newSFTPBackupStorage(s, repo)
	}
	if repo.Kind == protocol.BackupRepoKindGDrive {
		return newGDriveBackupStorage(s, repo)
	}
	if repo.MountPath == "" {
		return nil, errors.New("backup repository backend is unavailable")
	}
	switch repo.Kind {
	case protocol.BackupRepoKindNFS:
		if repo.Identity == nil {
			return nil, errors.New("backup repository NFS identity is unavailable")
		}
	case protocol.BackupRepoKindSMB3:
		if repo.SMBIdentity == nil || repo.SMBIdentity.MarkerID == "" {
			return nil, errors.New("backup repository SMB identity is unavailable")
		}
	default:
		return nil, errors.New("backup repository backend is unavailable")
	}
	return filesystemBackupStorage{repo: repo, s: s}, nil
}

// Verify gates writes. SMB reads use the already authenticated mount, but writes still need
// the repository's current credential.
func (b filesystemBackupStorage) Verify(ctx context.Context) error {
	if b.repo.Kind == protocol.BackupRepoKindSMB3 {
		if _, err := ResolveBackupCredential(b.s, b.repo); err != nil {
			return err
		}
	}
	return verifyBackupRepository(ctx, b.repo)
}

func (b filesystemBackupStorage) verifyRead(ctx context.Context) error {
	if b.readVerified {
		return nil
	}
	return verifyBackupRepositoryRead(ctx, b.repo)
}

// session verifies the mount once for a repository walk's many reads.
func (b filesystemBackupStorage) session(ctx context.Context) (backupRepositoryStorage, func(), error) {
	if err := b.verifyRead(ctx); err != nil {
		return nil, nil, err
	}
	b.readVerified = true
	return b, func() {}, nil
}

func (b filesystemBackupStorage) Probe(ctx context.Context) (probeErr error) {
	if err := b.Verify(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(b.repo.MountPath, ".nex-health-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		if err := os.Remove(f.Name()); err != nil && probeErr == nil {
			probeErr = err
		}
	}()
	const payload = "nex repository health\n"
	if _, err = io.WriteString(f, payload); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(len(payload)+1)))
	if err != nil || string(data) != payload {
		return errors.New("backup repository probe read failed")
	}
	entries, err := os.ReadDir(b.repo.MountPath)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() == filepath.Base(f.Name()) {
			return ctx.Err()
		}
	}
	return errors.New("backup repository probe is missing from listing")
}

// backupMountProbe reads a repository mount in a child process; tests stand in a hung one.
var (
	backupMountProbe        = func(path string) *exec.Cmd { return exec.Command("stat", "-f", "--", path) }
	backupMountProbeTimeout = 5 * time.Second
)

// backupRepositoryAnswers checks that a mounted repository answers before Core reads it itself: a
// read of an NFS hard mount whose server is off blocks until the server is back, and only a
// child process can be killed out of that wait. Any other outcome is left to the reads that follow.
func backupRepositoryAnswers(backend backupRepositoryStorage) error {
	filesystem, ok := backend.(filesystemBackupStorage)
	if !ok {
		return nil
	}
	probe := backupMountProbe(filesystem.repo.MountPath)
	if err := probe.Start(); err != nil {
		return err
	}
	exited := make(chan struct{})
	go func() {
		_ = probe.Wait()
		close(exited)
	}()
	select {
	case <-exited:
		return nil
	case <-time.After(backupMountProbeTimeout):
		_ = probe.Process.Kill()
		return errors.New("the backup repository does not answer")
	}
}

func backupCaptureWorkDir(s *Store, operationID string) string {
	return filepath.Join(s.dir, "backup-staging", operationID)
}

func (b filesystemBackupStorage) List(ctx context.Context, dir string) ([]protocol.BackupFileEntry, error) {
	if !protocol.ValidBackupExplorerPath(dir) {
		return nil, ErrBackupInvalid
	}
	if err := b.verifyRead(ctx); err != nil {
		return nil, err
	}
	f, err := openFilesystemPath(b.repo.MountPath, dir, syscall.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dirents, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	entries := make([]protocol.BackupFileEntry, 0, len(dirents))
	for _, dirent := range dirents {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		info, err := dirent.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue // removed while listing
		}
		if err != nil {
			return nil, err
		}
		entry := protocol.BackupFileEntry{Name: info.Name(), Type: protocol.BackupFileOther, Modified: info.ModTime().UTC()}
		switch {
		case info.IsDir():
			entry.Type = protocol.BackupFileDir
		case info.Mode().IsRegular():
			entry.Type, entry.Size = protocol.BackupFileFile, info.Size()
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(x, y protocol.BackupFileEntry) int { return strings.Compare(x.Name, y.Name) })
	return entries, nil
}

func (b filesystemBackupStorage) Read(ctx context.Context, file string, limit int64) ([]byte, error) {
	if file == "" || !protocol.ValidBackupExplorerPath(file) {
		return nil, ErrBackupInvalid
	}
	if err := b.verifyRead(ctx); err != nil {
		return nil, err
	}
	f, err := openFilesystemPath(b.repo.MountPath, file, syscall.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedOpenFile(f, limit)
}

// openFilesystemPath opens rel below root one folder at a time with O_NOFOLLOW, so a symlink
// anywhere in the path is refused, never followed, even one that stays inside the root. The
// last component is opened with flags; every folder above it must be a directory.
func openFilesystemPath(root, rel string, flags int) (*os.File, error) {
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if rel != "" {
		segments := strings.Split(rel, "/")
		for i, segment := range segments {
			mode := syscall.O_RDONLY | syscall.O_DIRECTORY
			if i == len(segments)-1 {
				mode = flags
			}
			next, err := syscall.Openat(fd, segment, mode|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			_ = syscall.Close(fd)
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return nil, fmt.Errorf("%w: %s is not a folder or is a symlink", ErrBackupConflict, rel)
			}
			if err != nil {
				return nil, err
			}
			fd = next
		}
	}
	return os.NewFile(uintptr(fd), filepath.Join(root, filepath.FromSlash(rel))), nil
}

// filesystemPointID validates a point path and returns the point's ID.
func filesystemPointID(pointPath string) (string, error) {
	id := path.Base(pointPath)
	if !protocol.ValidBackupPointPath(pointPath, id) {
		return "", ErrBackupInvalid
	}
	return id, nil
}

// pointDir returns the point's folder once every folder above it is proven a real
// directory: a symlink there is refused, never followed.
func (b filesystemBackupStorage) pointDir(pointPath string) (string, error) {
	if parent := path.Dir(pointPath); parent != "." {
		f, err := openFilesystemPath(b.repo.MountPath, parent, syscall.O_RDONLY|syscall.O_DIRECTORY)
		if err != nil {
			return "", err
		}
		f.Close()
	}
	return filepath.Join(b.repo.MountPath, filepath.FromSlash(pointPath)), nil
}

func (b filesystemBackupStorage) StatPoint(ctx context.Context, pointPath string) (protocol.BackupManifest, string, error) {
	id := path.Base(pointPath)
	if !protocol.ValidBackupStoragePath(pointPath, id) {
		return protocol.BackupManifest{}, "", ErrBackupInvalid
	}
	if err := b.verifyRead(ctx); err != nil {
		return protocol.BackupManifest{}, "", err
	}
	pointDir, err := b.pointDir(pointPath)
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	info, err := os.Lstat(pointDir)
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	if info.Mode().IsRegular() {
		return protocol.BackupManifest{}, "", os.ErrNotExist // an abort marker holds the name
	}
	if !info.IsDir() {
		return protocol.BackupManifest{}, "", ErrBackupConflict
	}
	if b.repo.Kind == protocol.BackupRepoKindNFS {
		// The client can answer for a file the server lost until it reads the folder afresh.
		if err := b.refreshFolder(pointPath); err != nil {
			return protocol.BackupManifest{}, "", err
		}
	}
	manifest, digest, err := vmhost.ReadBackupManifest(pointDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return protocol.BackupManifest{}, "", fmt.Errorf("%w: backup %s is incomplete", os.ErrNotExist, pointPath)
		}
		return protocol.BackupManifest{}, "", err
	}
	if manifest.RecoveryPointID != id {
		return protocol.BackupManifest{}, "", ErrBackupConflict
	}
	if err := vmhost.CheckPublishedBackupArtifactSizes(pointDir, manifest); errors.Is(err, vmhost.ErrBackupArtifactChanged) {
		return protocol.BackupManifest{}, "", backupPointDamaged("backup " + pointPath + " is missing an artifact or one changed size")
	} else if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	return manifest, digest, nil
}

// Publish copies staged files and streams any disk captures into the point's own .staging-<id>
// folder, verifies every artifact by read-back, then renames staging to the point. An abort
// marker at the point makes the rename fail.
func (b filesystemBackupStorage) Publish(ctx context.Context, pointPath string, manifest protocol.BackupManifest, stageFiles map[string]string, streams ...vmhost.BackupStream) (string, error) {
	if !protocol.ValidBackupStoragePath(pointPath, manifest.RecoveryPointID) {
		return "", ErrBackupInvalid
	}
	if err := requireOwnBackupPath(b.s, b.repo, pointPath); err != nil {
		return "", err
	}
	if err := b.Verify(ctx); err != nil {
		return "", err
	}
	return publishFilesystemBackupPoint(ctx, b.repo.MountPath, pointPath, manifest, stageFiles, streams...)
}

func (b filesystemBackupStorage) Abort(ctx context.Context, pointPath string) error {
	id, err := filesystemPointID(pointPath)
	if err != nil {
		return err
	}
	if err := admitOwnBackupWrite(b.s, b.repo, pointPath); err != nil {
		return err
	}
	if err := b.Verify(ctx); err != nil {
		return err
	}
	// A publish still on its way creates the same folders, so the marker needs them too.
	parent, err := vmhost.MkdirBackupPointParent(b.repo.MountPath, pointPath)
	if err != nil {
		return err
	}
	final, marker := filepath.Join(parent, id), backupAbortMarker(id)
	f, err := os.OpenFile(final, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	switch {
	case err == nil:
		_, err = f.WriteString(marker)
		if err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	case errors.Is(err, os.ErrExist):
		// A published point, or anything but this abort's marker, keeps the name.
		raw, readErr := readBoundedBackupFile(final, int64(len(marker)))
		if readErr != nil || !strings.HasPrefix(marker, string(raw)) {
			return errors.Join(ErrBackupConflict, readErr)
		}
	default:
		return err
	}
	// With the marker in place the staging copy can no longer be published.
	if err := os.RemoveAll(filepath.Join(parent, ".staging-"+id)); err != nil {
		return err
	}
	return syncBackupDirectory(parent)
}

func (b filesystemBackupStorage) ReleaseAbort(ctx context.Context, pointPath string) error {
	id, err := filesystemPointID(pointPath)
	if err != nil {
		return err
	}
	if err := admitOwnBackupWrite(b.s, b.repo, pointPath); err != nil {
		return err
	}
	if err := b.Verify(ctx); err != nil {
		return err
	}
	name, err := b.pointDir(pointPath)
	if err != nil {
		return ignoreMissing(err)
	}
	parent, marker := filepath.Dir(name), backupAbortMarker(id)
	if _, err := os.Lstat(filepath.Join(parent, ".staging-"+id)); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(ErrBackupConflict, err)
	}
	raw, err := readBoundedBackupFile(name, int64(len(marker)))
	if err != nil {
		return ignoreMissing(err)
	}
	if !strings.HasPrefix(marker, string(raw)) {
		return ErrBackupConflict
	}
	if err := ignoreMissing(os.Remove(name)); err != nil {
		return err
	}
	if err := ignoreMissing(syncBackupDirectory(parent)); err != nil {
		return err
	}
	_ = os.Remove(parent) // fails while the folder holds anything
	return nil
}

func (b filesystemBackupStorage) CopyPoint(ctx context.Context, pointPath, localDir string, manifest protocol.BackupManifest) error {
	if !protocol.ValidBackupStoragePath(pointPath, manifest.RecoveryPointID) {
		return ErrBackupInvalid
	}
	if err := b.verifyRead(ctx); err != nil {
		return err
	}
	pointDir, err := b.pointDir(pointPath)
	if err != nil {
		return err
	}
	return vmhost.CopyBackupArtifactsLocal(ctx, pointDir, localDir, manifest)
}

func (b filesystemBackupStorage) SealBase(ctx context.Context, location, digest string) error {
	write, err := admitBaseSeal(ctx, b.s, b.repo, b, location, digest)
	if err != nil {
		return err
	}
	// A previous publish can have renamed the base but failed to sync
	// its entry or the enclosing digest directory. Retry both on replay.
	parent := path.Dir(location)
	for _, name := range []string{parent, path.Dir(parent)} {
		f, err := openFilesystemPath(b.repo.MountPath, name, syscall.O_RDONLY|syscall.O_DIRECTORY)
		if err != nil {
			return err
		}
		if err := errors.Join(f.Sync(), f.Close()); err != nil {
			return err
		}
	}
	dir, err := openFilesystemPath(b.repo.MountPath, location, syscall.O_RDONLY|syscall.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer dir.Close()
	if !write {
		return dir.Sync()
	}
	// Pin the directory while AtomicWrite creates and renames the marker.
	return vmhost.AtomicWrite(fmt.Sprintf("/proc/self/fd/%d/%s", dir.Fd(), backupBaseSealName), []byte(digest), 0644)
}

// writeBackupProtectMarker writes or removes a filesystem point's protection marker.
var writeBackupProtectMarker = func(pointDir string, protected bool) error {
	marker := filepath.Join(pointDir, protocol.BackupProtectMarkerName)
	if protected {
		return vmhost.AtomicWrite(marker, protocol.NewBackupProtectMarker(filepath.Base(pointDir)), 0644)
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncBackupDirectory(pointDir)
}

func (b filesystemBackupStorage) SetProtected(ctx context.Context, pointPath string, protected bool) error {
	if _, err := filesystemPointID(pointPath); err != nil {
		return err
	}
	if err := admitBackupProtectionChange(ctx, b.s, b.repo, b, pointPath); err != nil {
		return err
	}
	pointDir, err := b.pointDir(pointPath)
	if err != nil {
		return err
	}
	return writeBackupProtectMarker(pointDir, protected)
}

// Delete renames the point to .deleting-<id> in the same folder, which takes it out of listings
// at once, then removes that folder. A retry, or Sweep, finishes a delete a crash interrupted.
func (b filesystemBackupStorage) Delete(ctx context.Context, pointPath string) error {
	id, err := filesystemPointID(pointPath)
	if err != nil {
		return err
	}
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	if err := b.Verify(ctx); err != nil {
		return err
	}
	pointDir, err := b.pointDir(pointPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	parent := filepath.Dir(pointDir)
	var digest string
	deleting := filepath.Join(parent, backupDeletingPrefix+id)
	info, err := os.Lstat(pointDir)
	switch {
	case err == nil && !info.IsDir():
		return ErrBackupConflict
	case err == nil:
		raw, err := readBoundedBackupFile(filepath.Join(pointDir, "manifest.json"), protocol.BackupManifestMaxBytes)
		if err != nil {
			return err
		}
		digest = sha256Hex(raw)
		if err := admitBackupPoint(ctx, b.s, b.repo, pointPath, raw); err != nil {
			return err
		}
		if err := os.Rename(pointDir, deleting); err != nil {
			return err
		}
		if err := syncBackupDirectory(parent); err != nil {
			return err
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	case requireOwnBackupPath(b.s, b.repo, pointPath) != nil:
		// Only this cluster's own folders hold its interrupted deletes.
		return errBackupNotOwn
	}
	return b.removeDeleting(deleting, digest)
}

func (b filesystemBackupStorage) Sweep(ctx context.Context, dir string) error {
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	foreign := requireOwnBackupPath(b.s, b.repo, dir+"/") != nil
	// The health pass that runs the sweep has just verified the mount for writing.
	if err := b.verifyRead(ctx); err != nil {
		return err
	}
	f, err := openFilesystemPath(b.repo.MountPath, dir, syscall.O_RDONLY|syscall.O_DIRECTORY)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	names, err := f.Readdirnames(-1)
	f.Close()
	if err != nil {
		return err
	}
	var failed error
	for _, name := range names {
		deleting := filepath.Join(b.repo.MountPath, filepath.FromSlash(dir), name)
		if id, ok := strings.CutPrefix(name, backupDeletingPrefix); ok && protocol.ValidSnapshotOperationID(id) {
			digest, sweep := sweepBackupPoint(ctx, b.repo.ID, dir, id)
			if !sweep {
				continue
			}
			if foreign {
				// Outside this cluster's folders, only a leftover whose manifest names it is removed.
				if _, err := os.Lstat(filepath.Join(deleting, "manifest.json")); err != nil {
					continue
				}
			}
			if err := b.removeDeleting(deleting, digest); err != nil && !errors.Is(err, errBackupNotOwn) {
				failed = errors.Join(failed, err)
			}
		}
	}
	return failed
}

// removeDeleting removes a folder a delete renamed, its manifest last, so the folder names its
// cluster until it is gone. A sweep without the selected digest leaves other clusters' points alone.
func (b filesystemBackupStorage) removeDeleting(dir, digest string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return ErrBackupConflict
	}
	manifest := filepath.Join(dir, "manifest.json")
	if raw, err := readBoundedBackupFile(manifest, protocol.BackupManifestMaxBytes); err == nil {
		if digest != "" && digest != sha256Hex(raw) {
			return ErrBackupConflict
		}
		if digest == "" && !ownBackupManifest(b.s, raw) {
			return errBackupNotOwn
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil // a delete and the health pass sweep can remove the same folder at once
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		// RemoveAll removes a symlink itself, never what it points to.
		if entry.Name() != "manifest.json" {
			if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
				return err
			}
		}
	}
	if err := os.Remove(manifest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dir)
	if err := syncBackupDirectory(parent); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// The workload's folder goes with its last backup; removing one that holds anything fails.
	_ = os.Remove(parent)
	return nil
}

// readBoundedBackupFile reads a regular file of at most limit bytes without
// following a symlink, so a share writer cannot swap in a huge file or device.
func readBoundedBackupFile(path string, limit int64) ([]byte, error) {
	f, err := openNoFollow(path, syscall.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedOpenFile(f, limit)
}

func readBoundedOpenFile(f *os.File, limit int64) ([]byte, error) {
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.Join(ErrBackupConflict, err)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, ErrBackupConflict
	}
	return raw, nil
}

func syncBackupDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// openNoFollow opens path without following a final symlink. A symlink fails
// with the raw ELOOP errno.
func openNoFollow(path string, flags int) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// hashLimited hashes at most size+1 bytes of r, so callers can tell a stream
// longer than size (n > size) from a match.
func hashLimited(r io.Reader, size int64) (n int64, digest string, err error) {
	return vmhost.HashReader(io.LimitReader(r, size+1))
}

// requireSameManifest compares encodings: a manifest read back from storage went
// through JSON, so DeepEqual would fail on time.Time.
func requireSameManifest(stored, manifest protocol.BackupManifest) error {
	left, _ := json.Marshal(stored)
	right, _ := json.Marshal(manifest)
	if !bytes.Equal(left, right) {
		return ErrBackupConflict
	}
	return nil
}

// ctxReader stops a long read once its context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// copyVerifiedToLocal makes localPath an exact copy of the remote object. An
// existing file with the right size and digest is kept; anything else there is
// replaced. A failed or mismatched copy leaves no file behind.
func copyVerifiedToLocal(ctx context.Context, open func() (io.ReadCloser, error), localPath string, size int64, digest string) (err error) {
	progress := vmhost.TransferProgressFrom(ctx)
	if info, statErr := os.Lstat(localPath); statErr == nil {
		if info.Mode().IsRegular() && info.Size() == size {
			if local, openErr := os.Open(localPath); openErr == nil {
				n, sum, hashErr := hashLimited(progress.File(protocol.BackupProgressVerify, local), size)
				local.Close()
				if hashErr == nil && n == size && sum == digest {
					return nil
				}
			}
		}
		if err := os.Remove(localPath); err != nil {
			return err
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	remote, err := open()
	if err != nil {
		return err
	}
	defer remote.Close()
	f, err := os.OpenFile(localPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
		if err != nil {
			_ = os.Remove(localPath)
		}
	}()
	progress.Begin(protocol.BackupProgressDownload, 0, size)
	n, sum, err := hashLimited(io.TeeReader(progress.Reader(remote), f), size)
	if err != nil {
		return err
	}
	if n != size || sum != digest {
		return ErrBackupConflict
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

// progressConn renews the deadline on every read and write, so a connection
// fails only after timeout without any progress. A response is read only after
// the whole request body is sent; the reader waiting for it stays alive for as
// long as the upload makes progress.
type progressConn struct {
	net.Conn
	timeout time.Duration
}

func (c progressConn) renew() error { return c.SetDeadline(time.Now().Add(c.timeout)) }

func (c progressConn) Read(p []byte) (int, error) {
	if err := c.renew(); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c progressConn) Write(p []byte) (int, error) {
	if err := c.renew(); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}
