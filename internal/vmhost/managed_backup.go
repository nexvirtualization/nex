// SPDX-License-Identifier: AGPL-3.0-only
package vmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"golang.org/x/sys/unix"
)

const (
	backupManifestName     = "manifest.json"
	backupStagingPrefix    = ".staging-"
	maxBackupDiskArtifacts = 32
	backupNFSHardeningOpts = ",nosuid,nodev,noexec"
)

var ErrBackupPublishUncertain = errors.New("Core could not confirm that the backup was saved")

var inspectBackupSMB = inspectSMB
var probeBackupQEMUAccess = qemuStorageAccess
var probeBackupPublication = probeBackupFilesystemPublication

// nfsRootSquash explains the one refusal an operator cannot otherwise diagnose: Core writes as
// root, so an export that squashes root denies every write.
func nfsRootSquash(err error) error {
	if err != nil && (errors.Is(err, os.ErrPermission) || strings.Contains(err.Error(), "permission denied")) {
		return errors.New("the NFS export denied access to the repository directory: root_squash is not supported, export it with no_root_squash (" + err.Error() + ")")
	}
	return err
}

func backupStorageRegistration(repo protocol.BackupRepository) protocol.StorageRegistration {
	sum := sha256.Sum256([]byte(repo.ID))
	registration := protocol.StorageRegistration{
		ID: "backup-" + hex.EncodeToString(sum[:16]), ClusterID: repo.ClusterID,
		Name: repo.Name, Kind: protocol.StorageKindNFS,
		Source: protocol.StorageSource{NFS: &repo.Source},
	}
	if repo.Kind == protocol.BackupRepoKindSMB3 {
		registration.Kind = protocol.StorageKindSMB
		registration.Source = protocol.StorageSource{SMB: repo.SMBSource}
		registration.Identity.SMB = repo.SMBIdentity
		registration.CredentialReceipt = repo.CredentialRef
	} else if repo.Identity != nil {
		registration.Identity.NFS = repo.Identity
	}
	return registration
}

// PrepareBackupRepository mounts the registered filesystem source and proves it can publish
// recovery points. Data already in the repository is left as it is.
func PrepareBackupRepository(ctx context.Context, repo protocol.BackupRepository) (protocol.BackupRepository, error) {
	if err := repo.Valid(); err != nil {
		return protocol.BackupRepository{}, err
	}
	registration := backupStorageRegistration(repo)
	var access storageAccess
	var err error
	switch repo.Kind {
	case protocol.BackupRepoKindNFS:
		access, err = prepareNFS(ctx, registration, backupNFSHardeningOpts)
		err = nfsRootSquash(err)
	case protocol.BackupRepoKindSMB3:
		if repo.CredentialRef == "" {
			return protocol.BackupRepository{}, errors.New("backup repository SMB credentials are unavailable")
		}
		access, err = prepareBackupSMB(ctx, registration)
	default:
		return protocol.BackupRepository{}, errors.New("backup repository kind is unsupported")
	}
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	if repo.MountPath != "" && repo.MountPath != access.Path {
		return protocol.BackupRepository{}, errors.New("backup repository mount path differs from Core's mounted source")
	}
	repo.MountPath = access.Path
	if repo.Kind == protocol.BackupRepoKindSMB3 {
		repo.SMBIdentity = access.Observed.SMB
		if repo.SMBIdentity == nil || repo.SMBIdentity.MarkerID == "" {
			return protocol.BackupRepository{}, errors.New("backup repository SMB identity is incomplete")
		}
	} else {
		repo.Identity = access.Observed.NFS
	}
	if repo.Kind == protocol.BackupRepoKindNFS {
		// Registration's only write check on NFS: Core publishes as root.
		if err := probeBackupPublication(repo.MountPath); err != nil {
			return protocol.BackupRepository{}, nfsRootSquash(err)
		}
	}
	return repo, nil
}

// DetachBackupRepository stops and removes the mount of a filesystem backup
// repository. The repository's data on the share is left untouched.
func DetachBackupRepository(ctx context.Context, repo protocol.BackupRepository) error {
	if repo.Kind != protocol.BackupRepoKindNFS && repo.Kind != protocol.BackupRepoKindSMB3 {
		return nil
	}
	registration := backupStorageRegistration(repo)
	if err := detachRemote(ctx, registration); err != nil {
		return err
	}
	// The unit is gone, so the mountpoint is an empty directory; a non-empty one is left alone.
	_ = os.Remove(remoteMountPath(registration))
	if repo.Kind == protocol.BackupRepoKindSMB3 {
		return RemoveBackupSMBCredential(repo.CredentialRef)
	}
	return nil
}

// VerifyBackupRepository proves the mounted source is writable for publication.
func VerifyBackupRepository(ctx context.Context, repo protocol.BackupRepository) error {
	return verifyBackupRepository(ctx, repo, true)
}

// VerifyBackupRepositoryRead proves the mounted source for read access.
func VerifyBackupRepositoryRead(ctx context.Context, repo protocol.BackupRepository) error {
	return verifyBackupRepository(ctx, repo, false)
}

func verifyBackupRepository(ctx context.Context, repo protocol.BackupRepository, writable bool) error {
	if err := repo.Valid(); err != nil || repo.MountPath == "" {
		return errors.New("backup repository mount identity is incomplete")
	}
	registration := backupStorageRegistration(repo)
	var access storageAccess
	var err error
	switch repo.Kind {
	case protocol.BackupRepoKindNFS:
		if repo.Identity == nil {
			return errors.New("backup repository mount identity is incomplete")
		}
		access, err = inspectNFS(ctx, registration)
	case protocol.BackupRepoKindSMB3:
		if repo.SMBIdentity == nil || repo.SMBIdentity.MarkerID == "" || repo.CredentialRef == "" {
			return errors.New("backup repository SMB identity is incomplete")
		}
		access, err = inspectBackupSMB(ctx, registration)
	default:
		return errors.New("backup repository kind is unsupported")
	}
	if err != nil {
		return err
	}
	if access.Path != repo.MountPath {
		return errors.New("backup repository mount path changed")
	}
	if repo.Kind == protocol.BackupRepoKindSMB3 {
		observed := access.Observed.SMB
		if observed == nil || observed.Server != repo.SMBIdentity.Server || observed.Share != repo.SMBIdentity.Share || observed.MarkerID != repo.SMBIdentity.MarkerID {
			return errors.New("backup repository SMB identity changed")
		}
		if writable {
			if err := probeBackupQEMUAccess(ctx, repo.MountPath); err != nil {
				return err
			}
			if err := probeBackupPublication(repo.MountPath); err != nil {
				return err
			}
		}
	} else if access.Observed.NFS == nil || *access.Observed.NFS != *repo.Identity {
		return errors.New("backup repository NFS identity changed")
	}
	return nil
}

// CaptureBackupDisk converts a disk, including its snapshot chain, to a standalone qcow2.
func CaptureBackupDisk(ctx context.Context, source, destination string, virtualBytes int64) error {
	if !filepath.IsAbs(source) || filepath.Clean(source) != source ||
		!filepath.IsAbs(destination) || filepath.Clean(destination) != destination {
		return errors.New("backup disk conversion paths are invalid")
	}
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return errors.New("backup disk destination already exists")
		}
		return err
	}
	if vg, name, ok := lvmVolumeOf(source); ok {
		release, err := activateStoppedVMVolumes(ctx, vg, lvmVolumeVM(name))
		if err != nil {
			return err
		}
		defer release()
	}
	if _, err := runQemuImgProgress(ctx, virtualBytes, "convert", "-O", "qcow2", source, destination); err != nil {
		return err
	}
	chain, err := observeManagedDiskChain(ctx, destination)
	if err != nil {
		_ = os.Remove(destination)
		return err
	}
	if len(chain) != 1 || chain[0] != destination {
		_ = os.Remove(destination)
		return errors.New("converted backup image retained a backing link")
	}
	if _, err := run(ctx, "qemu-img", "check", destination); err != nil {
		_ = os.Remove(destination)
		return errors.New("converted backup image failed qemu-img check")
	}
	return nil
}

// CompareBackupDisk verifies logical equality across two QCOW2 backing chains.
func CompareBackupDisk(ctx context.Context, source, destination string, virtualBytes int64) error {
	if _, err := runQemuImgProgress(ctx, virtualBytes, "compare", "-f", "qcow2", "-F", "qcow2", source, destination); err != nil {
		return errors.New("backup image does not match the source disk")
	}
	return nil
}

// PublishBackupRecoveryPoint writes artifacts into a unique staging directory beside the point,
// validates the complete manifest, then publishes with sync → rename → sync parent. Incomplete
// points are never published. pointPath is relative to repoRoot and ends in the point's ID.
// When streams are supplied, each disk is streamed straight into staging and verified by
// read-back before its size and digest fill the manifest; non-streamed retries settle from an
// existing identical published manifest without re-staging.
func PublishBackupRecoveryPoint(ctx context.Context, repoRoot, pointPath string, manifest protocol.BackupManifest, stageFiles map[string]string, streams ...BackupStream) (manifestSHA256 string, err error) {
	if err := ValidateBackupStreams(manifest, streams); err != nil {
		return "", err
	}
	if !filepath.IsAbs(repoRoot) || filepath.Clean(repoRoot) != repoRoot || !protocol.ValidBackupStoragePath(pointPath, manifest.RecoveryPointID) {
		return "", errors.New("backup path is invalid")
	}
	parent, err := MkdirBackupPointParent(repoRoot, pointPath)
	if err != nil {
		return "", err
	}
	published := filepath.Join(parent, manifest.RecoveryPointID)
	if info, statErr := os.Lstat(published); !errors.Is(statErr, os.ErrNotExist) {
		if statErr != nil {
			return "", statErr
		}
		if !info.IsDir() {
			return "", errors.New("backup already exists")
		}
		// Exact same-key retry after a published point: settle from the existing
		// complete manifest without re-staging. A corrupt or incomplete directory
		// stays a hard conflict so operators inspect before overwrite.
		existing, digest, readErr := ReadBackupManifest(published)
		if readErr != nil {
			return "", errors.New("backup already exists")
		}
		if existing.RepositoryID != manifest.RepositoryID || existing.ClusterID != manifest.ClusterID ||
			existing.SourceVMID != manifest.SourceVMID || existing.SourceVMName != manifest.SourceVMName ||
			existing.Consistency != manifest.Consistency || existing.SpecSHA256 != manifest.SpecSHA256 ||
			existing.DiskIdentitySHA256 != manifest.DiskIdentitySHA256 ||
			!slices.Equal(existing.Disks, manifest.Disks) || !slices.Equal(existing.Firmware, manifest.Firmware) ||
			existing.Kind != manifest.Kind || existing.SourceAppID != manifest.SourceAppID ||
			existing.SourceAppName != manifest.SourceAppName || existing.AppSHA256 != manifest.AppSHA256 ||
			existing.Version != manifest.Version || !slices.Equal(existing.Volumes, manifest.Volumes) ||
			!slices.Equal(existing.Skipped, manifest.Skipped) {
			return "", errors.New("backup already exists")
		}
		if err := validatePublishedBackupPoint(ctx, published, existing); err != nil {
			return "", err
		}
		return digest, nil
	}
	staging := filepath.Join(parent, backupStagingPrefix+manifest.RecoveryPointID)
	if err := os.RemoveAll(staging); err != nil {
		return "", err
	}
	err = mkdirBackupFolder(staging, 0755)
	for range backupFolderRetries {
		if !errors.Is(err, os.ErrNotExist) {
			break
		}
		// Deleting the folder's last backup, on any host, removes it until staging holds it open.
		if _, err = MkdirBackupPointParent(repoRoot, pointPath); err == nil {
			err = mkdirBackupFolder(staging, 0755)
		}
	}
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(staging)
		}
	}()

	stagedArtifacts, err := StagedBackupArtifacts(manifest, stageFiles, streams)
	if err != nil {
		return "", err
	}
	volumes := filepath.Join(staging, BackupVolumesFolder)
	var previous map[string]string
	if len(manifest.Volumes) > 0 {
		previous = previousAppArchives(parent, manifest)
		if err := os.Mkdir(volumes, 0755); err != nil {
			return "", err
		}
	}
	for i, stream := range streams {
		disk := &manifest.Disks[i]
		if !safeBackupStageName(disk.Filename) {
			return "", errors.New("invalid backup disk name")
		}
		name := filepath.Join(staging, disk.Filename)
		file, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return "", err
		}
		size, digest, err := stream.Send(ctx, func(_ int32, offset int64, data []byte) error {
			_, err := file.WriteAt(data, offset)
			return err
		}, func(_ int64) (io.ReadCloser, error) {
			if err := file.Sync(); err != nil {
				return nil, err
			}
			if err := file.Close(); err != nil {
				return nil, err
			}
			if err := dropCachedFile(name); err != nil {
				return nil, err
			}
			return openRegularNoFollow(name)
		})
		if err != nil {
			file.Close()
			return "", err
		}
		disk.Size, disk.SHA256 = size, digest
	}
	raw, err := MarshalBackupManifest(manifest)
	if err != nil {
		return "", err
	}
	for _, artifact := range stagedArtifacts {
		name := artifact.Filename
		if !safeBackupStageName(name) {
			return "", errors.New("backup staging filename is unsafe or unexpected")
		}
		if err := copyRegularFileExclusive(ctx, protocol.BackupProgressUpload, stageFiles[name], filepath.Join(staging, filepath.FromSlash(name)), previous[name]); err != nil {
			return "", err
		}
	}
	if len(manifest.Volumes) > 0 {
		if err := syncManagedDir(volumes); err != nil {
			return "", err
		}
	}
	if err := AtomicWrite(filepath.Join(staging, backupManifestName), raw, 0644); err != nil {
		return "", err
	}
	if err := validateBackupStaging(ctx, staging, raw, manifest, len(streams)); err != nil {
		return "", err
	}
	if err := syncManagedDir(staging); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.Rename(staging, published); err != nil {
		return "", errors.Join(ErrBackupPublishUncertain, err)
	}
	if err := syncManagedDir(parent); err != nil {
		return "", errors.Join(ErrBackupPublishUncertain, err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// backupFolderRetries bounds how often a publish makes a workload folder that deletes keep removing.
const backupFolderRetries = 5

// mkdirBackupFolder makes one folder in a repository; tests replace it.
var mkdirBackupFolder = os.Mkdir

// MkdirBackupPointParent creates the missing folders above a recovery point and returns the
// parent folder's path. A folder on the way that is a symlink or not a directory is refused,
// never followed.
func MkdirBackupPointParent(repoRoot, pointPath string) (string, error) {
	dir := repoRoot
	segments := strings.Split(pointPath, "/")
	for _, segment := range segments[:len(segments)-1] {
		parent := dir
		dir = filepath.Join(dir, segment)
		created := mkdirBackupFolder(dir, 0755)
		info, err := os.Lstat(dir)
		for retries := 0; (created == nil || errors.Is(created, os.ErrExist)) && errors.Is(err, os.ErrNotExist) && retries < backupFolderRetries; retries++ {
			// A delete removed the empty folder in between.
			created = mkdirBackupFolder(dir, 0755)
			info, err = os.Lstat(dir)
		}
		if created != nil && !errors.Is(created, os.ErrExist) {
			return "", created
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", errors.New("backup folder " + segment + " is not a directory")
		}
		if created == nil {
			if err := syncManagedDir(parent); err != nil {
				return "", err
			}
		}
	}
	return dir, nil
}

// safeBackupStageName admits a point-top-level filename, or one inside volumes/.
func safeBackupStageName(name string) bool {
	name = strings.TrimPrefix(name, BackupVolumesFolder+"/")
	return name != "" && name != backupManifestName && !strings.Contains(name, "/") &&
		!strings.Contains(name, `\`) && !strings.ContainsRune(name, '\x00') &&
		filepath.Clean(name) == name && name != ".."
}

// copyRegularFileExclusive copies source to a new destination as the run's phase.
func copyRegularFileExclusive(ctx context.Context, phase, source, destination, previous string) (err error) {
	in, err := openRegularNoFollow(source)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("backup source is not a regular file")
	}
	mode := os.O_WRONLY
	if previous != "" {
		mode = os.O_RDWR
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|mode, 0600)
	if err != nil {
		return err
	}
	// Close before removing: an open file unlinked on NFS becomes a .nfs entry that keeps
	// the staging directory from being removed.
	defer func() {
		if err != nil {
			_ = os.Remove(destination)
		}
	}()
	defer out.Close()
	TransferProgressFrom(ctx).Begin(phase, 0, info.Size())
	if previous != "" && seedAppArchive(ctx, previous, out, info.Size()) {
		err = patchAppArchive(ctx, out, in, info.Size())
	} else {
		err = copyFileCounted(ctx, out, in)
	}
	if err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	return out.Close()
}

// openRegularNoFollow opens a path without following a final-component symlink, for
// artifact copy and digests.
func openRegularNoFollow(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func validateBackupStaging(ctx context.Context, staging string, expected []byte, stored protocol.BackupManifest, streamed int) error {
	raw, err := readBackupManifestBytes(filepath.Join(staging, backupManifestName))
	if err != nil || !bytes.Equal(raw, expected) {
		return errors.New("backup staging manifest does not match the publication intent")
	}
	if err := CheckPublishedBackupArtifactSizes(staging, stored); err != nil {
		return err
	}
	// Streamed disks were read back before their digests entered the manifest.
	for _, artifact := range BackupArtifacts(stored)[streamed:] {
		path := filepath.Join(staging, filepath.FromSlash(artifact.Filename))
		if err := dropCachedFile(path); err != nil {
			return err
		}
		if same, err := fileHolds(ctx, path, artifact.SHA256, artifact.Size); err != nil {
			return err
		} else if !same {
			return errors.New("backup staging artifact digest mismatch: " + artifact.Filename)
		}
	}
	return nil
}

// dropCachedFile makes the next read of a synced file come from its storage, not from what this
// host still holds of writing it.
func dropCachedFile(path string) error {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
}

// ErrBackupManifestCorrupt is a manifest that was read but does not describe its point. Reading it
// again gives the same bytes, unlike an error of the read itself.
var ErrBackupManifestCorrupt = errors.New("backup manifest is corrupt")

// ReadBackupManifest loads and validates a published recovery-point manifest.
// The directory basename must equal RecoveryPointID; a renamed or relocated directory is refused.
func ReadBackupManifest(pointDir string) (protocol.BackupManifest, string, error) {
	path := filepath.Join(pointDir, backupManifestName)
	raw, err := readBackupManifestBytes(path)
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	var manifest protocol.BackupManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return protocol.BackupManifest{}, "", ErrBackupManifestCorrupt
	}
	if err := manifest.Valid(); err != nil {
		return protocol.BackupManifest{}, "", fmt.Errorf("%w: %v", ErrBackupManifestCorrupt, err)
	}
	if filepath.Base(filepath.Clean(pointDir)) != manifest.RecoveryPointID {
		return protocol.BackupManifest{}, "", fmt.Errorf("%w: backup directory does not match the manifest id", ErrBackupManifestCorrupt)
	}
	sum := sha256.Sum256(raw)
	return manifest, hex.EncodeToString(sum[:]), nil
}

func readBackupManifestBytes(path string) ([]byte, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("backup manifest is not a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, protocol.BackupManifestMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > protocol.BackupManifestMaxBytes {
		return nil, fmt.Errorf("%w: it exceeds the size limit", ErrBackupManifestCorrupt)
	}
	return raw, nil
}

// CopyBackupArtifactsLocal copies published recovery-point files into a local directory
// for restore. Restore never opens NFS exports in place as VM disks.
func CopyBackupArtifactsLocal(ctx context.Context, pointDir, localDir string, manifest protocol.BackupManifest) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := manifest.Valid(); err != nil {
		return err
	}
	if filepath.Base(filepath.Clean(pointDir)) != manifest.RecoveryPointID {
		return errors.New("backup directory does not match the manifest id")
	}
	if err := checkBackupVolumesFolder(pointDir, manifest); err != nil {
		return err
	}
	if err := MkdirBackupArtifactDirs(localDir, manifest); err != nil {
		return err
	}
	copyOne := func(name, wantSHA string, wantSize int64) error {
		source := filepath.Join(pointDir, filepath.FromSlash(name))
		destination := filepath.Join(localDir, filepath.FromSlash(name))
		if _, err := os.Lstat(destination); err == nil {
			// An earlier copy that cannot be read is copied again.
			if same, _ := fileHolds(ctx, destination, wantSHA, wantSize); same || ctx.Err() != nil {
				return ctx.Err()
			}
			if err := os.Remove(destination); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return copyRegularFileExclusive(ctx, protocol.BackupProgressDownload, source, destination, "")
	}
	for _, artifact := range BackupArtifacts(manifest) {
		if err := copyOne(artifact.Filename, artifact.SHA256, artifact.Size); err != nil {
			return err
		}
		if same, err := fileHolds(ctx, filepath.Join(localDir, filepath.FromSlash(artifact.Filename)), artifact.SHA256, artifact.Size); err != nil {
			return err
		} else if !same {
			return errors.New("local restore copy digest mismatch: " + artifact.Filename)
		}
	}
	return nil
}

// MkdirBackupArtifactDirs creates a restore copy's folder and, for an application point, its
// volumes/ folder.
func MkdirBackupArtifactDirs(localDir string, manifest protocol.BackupManifest) error {
	if len(manifest.Volumes) > 0 {
		localDir = filepath.Join(localDir, BackupVolumesFolder)
	}
	return os.MkdirAll(localDir, 0700)
}

// ValidateBackupFirmwareForRestore checks every supplied artifact. Missing stores are initialized at restore.
func ValidateBackupFirmwareForRestore(manifest protocol.BackupManifest) error {
	spec, err := manifest.Spec()
	if err != nil {
		return err
	}
	want := map[string]bool{}
	if spec.Boot.Firmware == "uefi" {
		want["nvram"] = true
	}
	if spec.Boot.TPMEnabled() {
		want["swtpm"] = true
	}
	for _, artifact := range manifest.Firmware {
		if !want[artifact.Kind] || artifact.Valid() != nil {
			return errors.New("backup firmware state does not match the VM")
		}
		delete(want, artifact.Kind)
	}
	return nil
}

func fileSHA256(path string) (string, int64, error) {
	return fileSHA256Context(context.Background(), path)
}

// fileSHA256Context hashes a regular file as the run's verify phase.
func fileSHA256Context(ctx context.Context, path string) (string, int64, error) {
	f, err := openRegularNoFollow(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", 0, errors.New("backup artifact is not a regular file")
	}
	r := &managedContextReader{ctx, TransferProgressFrom(ctx).File(protocol.BackupProgressVerify, f)}
	var sum string
	if info.Size() <= hashBlock {
		_, sum, err = hashReaderSmall(r)
	} else {
		_, sum, err = HashReader(r)
	}
	if err != nil {
		return "", 0, err
	}
	return sum, info.Size(), nil
}

const hashBlock = 4 << 20

func hashReaderSmall(r io.Reader) (int64, string, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return n, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// HashReader returns the length and SHA-256 of r. It reads large blocks, and the next one while it
// hashes the last: backup shares are mounted without a client cache, so each read is a round trip.
// Bounded reads of at most hashBlock skip the 8 MiB double-buffer and reader goroutine.
func HashReader(r io.Reader) (n int64, digest string, err error) {
	if lr, ok := r.(*io.LimitedReader); ok && lr.N <= hashBlock {
		return hashReaderSmall(r)
	}
	h := sha256.New()
	n, err = readHashBlocks(r, make([]byte, 2*hashBlock), nil, func(block []byte) error {
		h.Write(block)
		return nil
	})
	if err != nil {
		return n, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// readHashBlocks overlaps each read with the previous block's hashes.
// Reuse the same pair of buffers across all parts of a streamed image.
// If hash returns an error, abort (when set) interrupts any in-flight read and
// readHashBlocks waits for the reader goroutine before returning that error.
func readHashBlocks(r io.Reader, buf []byte, abort func(), hash func([]byte) error) (n int64, err error) {
	type block struct {
		data []byte
		err  error
	}
	free, full := make(chan []byte, 2), make(chan block, 2)
	stop := make(chan struct{})
	readerDone := make(chan struct{})
	free <- buf[:hashBlock]
	free <- buf[hashBlock : 2*hashBlock]
	go func() {
		defer close(readerDone)
		for {
			var b []byte
			select {
			case <-stop:
				return
			case b = <-free:
			}
			// Not io.ReadFull: its short last block and a connection cut short are the same error.
			var got int
			var err error
			for got < len(b) && err == nil {
				var read int
				read, err = r.Read(b[got:])
				got += read
			}
			select {
			case full <- block{b[:got], err}:
			case <-stop:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		b := <-full
		if len(b.data) > 0 {
			if hashErr := hash(b.data); hashErr != nil {
				close(stop)
				if abort != nil {
					abort()
				}
				<-readerDone
				return n, hashErr
			}
			n += int64(len(b.data))
		}
		if b.err == io.EOF {
			<-readerDone
			return n, nil
		}
		if b.err != nil {
			<-readerDone
			return n, b.err
		}
		free <- b.data[:hashBlock]
	}
}

// fileHolds reports whether path holds exactly this data. A read that failed or was stopped with
// ctx is an error, never a mismatch.
func fileHolds(ctx context.Context, path, sha256 string, size int64) (bool, error) {
	sum, got, err := fileSHA256Context(ctx, path)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		var native *os.PathError
		if errors.As(err, &native) { // its text names the path on the host
			err = native.Err
		}
		return false, fmt.Errorf("%s could not be read: %w", filepath.Base(path), err)
	}
	return err == nil && sum == sha256 && got == size, nil
}

// BuildBackupManifest leaves validation of disk sizes and digests to publication.
func BuildBackupManifest(pointID, repositoryID, clusterID, vmID, vmName, consistency, diskIdentitySHA256 string, captured protocol.VMCreateSpec, disks []protocol.BackupDiskArtifact, firmware []protocol.BackupFirmwareArtifact) (protocol.BackupManifest, error) {
	if consistency == "" {
		consistency = protocol.BackupCaptureStopped
	}
	if captured.ID != vmID {
		return protocol.BackupManifest{}, errors.New("backup captured spec identity does not match the source VM")
	}
	spec, err := json.Marshal(captured)
	if err != nil {
		return protocol.BackupManifest{}, err
	}
	specSum := sha256.Sum256(spec)
	manifest := protocol.BackupManifest{
		Version:            protocol.BackupManifestVersion,
		RecoveryPointID:    pointID,
		RepositoryID:       repositoryID,
		ClusterID:          clusterID,
		SourceVMID:         vmID,
		SourceVMName:       vmName,
		CapturedAt:         time.Now().UTC(),
		Consistency:        consistency,
		SpecSHA256:         hex.EncodeToString(specSum[:]),
		DiskIdentitySHA256: diskIdentitySHA256,
		CapturedSpec:       spec,
		Disks:              disks,
		Firmware:           firmware,
		Complete:           true,
		Success:            1,
	}
	if len(disks) > maxBackupDiskArtifacts {
		return protocol.BackupManifest{}, errors.New("backup disk set exceeds limit")
	}
	return manifest, nil
}

// BackupDiskSource is a qcow2 head and its virtual size. Backups read the frozen head.
type BackupDiskSource struct {
	Target string
	Source string
	Bytes  int64    // virtual size the VM definition gives the disk
	lock   *os.File // inherited by snapshot readers until they exit
}

// BackupDiskSources returns current journaled writable disk heads, the same projection snapshots use.
func (e *ManagedEngine) BackupDiskSources(vmID string) ([]BackupDiskSource, error) {
	js, err := e.journals()
	if err != nil {
		return nil, err
	}
	if managedDeletedVMs(js)[vmID] {
		return nil, errors.New("VM is not defined on this host")
	}
	cur, err := managedCurrent(js, vmID)
	if err != nil {
		return nil, err
	}
	if cur.Command.VM == nil || len(cur.Command.VM.Disks) == 0 {
		return nil, errors.New("backup source VM has no disks")
	}
	if len(cur.Disks) == 0 || len(cur.Targets) != len(cur.Disks) || len(cur.Disks) != len(cur.Command.VM.Disks) {
		return nil, errors.New("managed VM disk heads are unavailable for backup")
	}
	out := make([]BackupDiskSource, 0, len(cur.Disks))
	seen := map[string]bool{}
	for i, source := range cur.Disks {
		target := strings.TrimSpace(cur.Targets[i])
		if target == "" || !filepath.IsAbs(source) || filepath.Clean(source) != source || seen[target] {
			return nil, errors.New("managed VM disk heads are incomplete or ambiguous")
		}
		seen[target] = true
		out = append(out, BackupDiskSource{Target: target, Source: source, Bytes: int64(cur.Command.VM.Disks[i].SizeGiB) << 30})
	}
	return out, nil
}

var errBackupFirmwareChanged = errors.New("the VM's firmware variables or TPM state changed while they were being copied")

func (e *ManagedEngine) captureMigrationFirmware(ctx context.Context, vmID, workRoot string, running bool) ([]protocol.BackupFirmwareArtifact, error) {
	if !uuidPattern.MatchString(vmID) || !filepath.IsAbs(workRoot) {
		return nil, errors.New("firmware export arguments are invalid")
	}
	args := []string{"dumpxml", vmID}
	if !running {
		args = append(args, "--inactive")
	}
	raw, err := managedVirsh(ctx, args...)
	if err != nil {
		return nil, errors.New("VM definition is unavailable for firmware export")
	}
	var domain managedDomain
	if err := xml.Unmarshal(raw, &domain); err != nil {
		return nil, errors.New("VM definition is invalid for firmware export")
	}
	// A stopped VM's NVRAM volume on shared LVM and its TPM container are activated for the copy
	// and released again unless the VM started meanwhile.
	if !running {
		if err := e.activateStoppedVM(ctx, vmID); err != nil {
			return nil, err
		}
		defer e.releaseVMVolumes(ctx, vmID)
	}
	sources, err := snapshotFirmwareSources(ctx, domain, vmID, workRoot, "backup", "")
	if err != nil {
		return nil, err
	}
	return stageFirmware(ctx, workRoot, sources, false)
}

// A migration reads the VM's own state. Backups and clones read the snapshot copies.
func stageFirmware(ctx context.Context, dir string, sources []managedSnapshotFirmwareArtifact, snapshot bool) ([]protocol.BackupFirmwareArtifact, error) {
	var artifacts []protocol.BackupFirmwareArtifact
	for _, source := range sources {
		path, want := source.SourcePath, source.SourceManifest
		if snapshot {
			path, want = source.SnapshotPath, source.SnapshotManifest
		}
		name := "nvram"
		if source.Kind == "swtpm" {
			name = "swtpm-tree"
		} else if source.Kind != "nvram" {
			return nil, errors.New("unsupported VM firmware kind")
		}
		dest := filepath.Join(dir, name)
		if nvramVolume(path) {
			if err := copyNVRAMVolumeRaw(ctx, path, dest, want); err != nil {
				return nil, err
			}
		} else {
			got, err := copyManagedSnapshotFirmware(ctx, path, dest)
			if err != nil {
				return nil, err
			}
			if !snapshotManifestsEqual(got, want) {
				return nil, errBackupFirmwareChanged
			}
		}
		if source.Kind == "swtpm" {
			name = "swtpm.tar"
			_, err := run(ctx, "tar", "-C", dir, "-cf", filepath.Join(dir, name), "swtpm-tree")
			_ = os.RemoveAll(dest)
			if err != nil {
				return nil, err
			}
		}
		sum, size, err := fileSHA256Context(ctx, filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		artifacts = append(artifacts, protocol.BackupFirmwareArtifact{Kind: source.Kind, Filename: name, SHA256: sum, Size: size})
	}
	return artifacts, nil
}

// copyNVRAMVolumeRaw writes an NVRAM volume's guest-visible content to the raw file a backup
// records. It copies the volume's qcow2 image bytes first, so a running guest's write lock on the
// volume does not matter, and refuses a copy that differs from the manifest read before it.
func copyNVRAMVolumeRaw(ctx context.Context, source, destination string, want managedSnapshotFileManifest) error {
	if !want.Exists || len(want.Files) != 1 {
		return errors.New("VM NVRAM volume is missing")
	}
	image := destination + ".qcow2"
	defer os.Remove(image)
	in, err := openVolume(source, os.O_RDONLY)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(image, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, copyErr := io.CopyN(io.MultiWriter(out, h), in, want.Files[0].Size)
	if err = errors.Join(copyErr, out.Close()); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != want.Files[0].SHA256 {
		return errBackupFirmwareChanged
	}
	if _, err = run(ctx, "qemu-img", "convert", "-f", "qcow2", "-O", "raw", image, destination); err != nil {
		return errors.New("cannot read the VM's NVRAM volume")
	}
	return nil
}

// ValidateBackupStreams matches each capture to its manifest entry before opening any destination.
// Callers slicing BackupArtifacts(m)[len(streams):] rely on BackupArtifacts always returning
// manifest.Disks first in manifest order, followed by Firmware and Volumes.
func ValidateBackupStreams(m protocol.BackupManifest, streams []BackupStream) error {
	if len(streams) == 0 {
		return m.Valid()
	}
	if len(streams) != len(m.Disks) {
		return errors.New("backup disk count does not match")
	}
	for i, stream := range streams {
		if (stream.Capture == nil && stream.Open == nil) || stream.Target != m.Disks[i].Target || stream.Target+".qcow2" != m.Disks[i].Filename {
			return errors.New("unexpected backup disk")
		}
	}
	return m.ValidateCapture()
}

// StagedBackupArtifacts validates that stageFiles holds the exact non-streamed artifacts
// required by manifest (relying on BackupArtifacts listing manifest.Disks first) and returns
// those artifacts in manifest order.
func StagedBackupArtifacts(m protocol.BackupManifest, stageFiles map[string]string, streams []BackupStream) ([]protocol.BackupDiskArtifact, error) {
	artifacts := BackupArtifacts(m)
	if len(stageFiles)+len(streams) != len(artifacts) {
		return nil, errors.New("backup staging file set does not match the manifest")
	}
	staged := artifacts[len(streams):]
	for _, artifact := range staged {
		if _, ok := stageFiles[artifact.Filename]; !ok {
			return nil, errors.New("backup staging file set does not match the manifest")
		}
	}
	return staged, nil
}

// MarshalBackupManifest validates a complete manifest and encodes it within the size limit.
func MarshalBackupManifest(m protocol.BackupManifest) ([]byte, error) {
	if err := m.Valid(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(raw) > protocol.BackupManifestMaxBytes {
		return nil, errors.New("backup manifest exceeds size limit")
	}
	return raw, nil
}
