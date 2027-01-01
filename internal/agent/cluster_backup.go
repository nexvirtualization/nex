// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type backupRepoKey struct{ dir, id string }

var clusterBackupAuthorityMu sync.Mutex
var backupHealthActive sync.Map // one filesystem probe per repository and state directory, including timed-out probes
var backupUpkeepActive sync.Map // one sweep and listing per repository and state directory
var driveUpkeepStarted sync.Map // when a Drive's last sweep and listing began; a change in it removes the entry
var backupHealthKicks sync.Map  // by state directory: the running Core's request for an early health pass
var backupMemberAccessMu sync.Mutex
var backupMemberAccess = map[string]map[string]map[string]protocol.ClusterStorageAccess{} // by state directory

var verifyBackupRepository = vmhost.VerifyBackupRepository
var verifyBackupRepositoryRead = vmhost.VerifyBackupRepositoryRead
var prepareBackupRepositoryNative = vmhost.PrepareBackupRepository
var prepareBackupRepositorySMBNative = vmhost.PrepareBackupRepositorySMB
var detachBackupRepositoryNative = vmhost.DetachBackupRepository
var removeBackupSMBCredentialNative = vmhost.RemoveBackupSMBCredential
var prepareBackupRepositorySFTPNative = prepareSFTPBackupRepository

const (
	clusterBackupRepositoriesFile = "backup/repositories.json"
	clusterBackupRunsDir          = "backup/runs"
	clusterBackupReceiptsDir      = "backup/receipts"
	backupHealthInterval          = time.Minute
	backupHealthFreshness         = 2 * backupHealthInterval
	backupHostPowerReason         = "the host is being restarted or shut down"
)

var (
	ErrBackupInvalid      = errors.New("invalid backup request")
	ErrBackupConflict     = errors.New("backup request conflicts with retained work")
	ErrBackupNotFound     = errors.New("backup operation not found")
	ErrBackupUnavailable  = errors.New("backup state is unavailable on this host")
	ErrBackupRepoNotFound = errors.New("backup repository not found")
	// ErrBackupCredentialInUse refuses replacing a credential this host can still read.
	ErrBackupCredentialInUse = errors.New("this repository already has a working credential; confirm replacing it with the repository ID, or forget the repository first")
)

// errBackupHeldForUpdate refuses a new backup or restore run while a cluster update runs.
var errBackupHeldForUpdate = appBackupRefusal{ErrBackupConflict, "a cluster update is running; backups and restores resume when it finishes"}

// errBackupHostPower is the conflict of a new run on a host an orderly power request holds.
var errBackupHostPower = fmt.Errorf("%w: %s", ErrBackupConflict, backupHostPowerReason)

type clusterBackupRepositoriesState struct {
	Repositories map[string]protocol.BackupRepository `json:"repositories"`
}

func clusterBackupRepositoriesPath(s *Store) string {
	return filepath.Join(clusterBackupStoreDir(s), clusterBackupRepositoriesFile)
}

func clusterBackupRunsPath(s *Store) string {
	return filepath.Join(clusterBackupStoreDir(s), clusterBackupRunsDir)
}

func clusterBackupReceiptsPath(s *Store) string {
	return filepath.Join(clusterBackupStoreDir(s), clusterBackupReceiptsDir)
}

func loadClusterBackupMetadataReceipt(s *Store, operationID string) (protocol.BackupMetadataReceipt, error) {
	raw, err := os.ReadFile(filepath.Join(clusterBackupReceiptsPath(s), operationID+".json"))
	if err != nil {
		return protocol.BackupMetadataReceipt{}, err
	}
	var receipt protocol.BackupMetadataReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.Valid() != nil || receipt.OperationID != operationID {
		return protocol.BackupMetadataReceipt{}, errors.New("backup metadata receipt is corrupt")
	}
	return receipt, nil
}

var writeBackupMetadataReceipt = vmhost.AtomicWrite

func saveClusterBackupMetadataReceipt(s *Store, receipt protocol.BackupMetadataReceipt) error {
	receipt.Error = resultError(receipt.Error)
	if err := receipt.Valid(); err != nil {
		return err
	}
	if err := checkClusterBackupAuthorityCapacity(s, func(auth *protocol.ClusterBackupAuthority) {
		for i := range auth.MetadataReceipts {
			if auth.MetadataReceipts[i].OperationID == receipt.OperationID {
				auth.MetadataReceipts[i] = receipt
				return
			}
		}
		auth.MetadataReceipts = append(auth.MetadataReceipts, receipt)
	}); err != nil {
		return err
	}
	if err := os.MkdirAll(clusterBackupReceiptsPath(s), 0700); err != nil {
		return persistenceError{err}
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return persistenceError{err}
	}
	if err := writeBackupMetadataReceipt(filepath.Join(clusterBackupReceiptsPath(s), receipt.OperationID+".json"), raw, 0600); err != nil {
		return persistenceError{err}
	}
	return nil
}

func listClusterBackupMetadataReceipts(s *Store) ([]protocol.BackupMetadataReceipt, error) {
	entries, err := os.ReadDir(clusterBackupReceiptsPath(s))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var receipts []protocol.BackupMetadataReceipt
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		receipt, err := loadClusterBackupMetadataReceipt(s, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return nil, err
		}
		receipts = append(receipts, receipt)
	}
	sort.Slice(receipts, func(i, j int) bool { return receipts[i].OperationID < receipts[j].OperationID })
	return receipts, nil
}

func loadClusterBackupRepositories(s *Store) (clusterBackupRepositoriesState, error) {
	state := clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{}}
	b, err := os.ReadFile(clusterBackupRepositoriesPath(s))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(b, &state); err != nil {
		return clusterBackupRepositoriesState{}, err
	}
	if state.Repositories == nil {
		state.Repositories = map[string]protocol.BackupRepository{}
	}
	return state, nil
}

func saveClusterBackupRepositories(s *Store, state clusterBackupRepositoriesState) error {
	if state.Repositories == nil {
		state.Repositories = map[string]protocol.BackupRepository{}
	}
	for id, repo := range state.Repositories {
		repo.MemberAccess = nil
		state.Repositories[id] = repo
	}
	if err := checkClusterBackupAuthorityCapacity(s, func(auth *protocol.ClusterBackupAuthority) {
		auth.Repositories = auth.Repositories[:0]
		for _, repo := range state.Repositories {
			repo.Access = protocol.StorageAccess{}
			repo.MemberAccess = nil
			repo.Health = protocol.BackupRepositoryHealth{}
			auth.Repositories = append(auth.Repositories, repo)
		}
	}); err != nil {
		return err
	}
	return writeClusterBackupRepositories(s, state)
}

// writeClusterBackupRepositories persists state whose authority capacity is already checked,
// or whose change cannot grow the authority.
func writeClusterBackupRepositories(s *Store, state clusterBackupRepositoriesState) error {
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterBackupRepositoriesPath(s), b, 0600)
}

func prepareBackupRepository(ctx context.Context, repo protocol.BackupRepository) (protocol.BackupRepository, error) {
	if err := repo.Valid(); err != nil || repo.Kind != protocol.BackupRepoKindNFS {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	if repo.MountPath != "" || repo.Identity != nil {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	return prepareBackupRepositoryNative(ctx, repo)
}

// A non-empty replaceID (the typed repository ID) registers over an existing repository, replacing its
// credential or, for SFTP, its pinned host key. Registration requires the cluster's site name.
func prepareBackupRepositoryForRegistration(ctx context.Context, s *Store, repo protocol.BackupRepository, operationID, replaceID string, mutation *backupRepositoryMutation) (prepared protocol.BackupRepository, prepErr error) {
	ownedMutation := false
	defer func() {
		if ownedMutation {
			mutation.release()
		}
	}()
	defer func() {
		if prepErr != nil || prepared.Kind == protocol.BackupRepoKindGDrive { // a Drive's own preparation reports its access
			return
		}
		if protocol.BackupKindHasCredential(prepared.Kind) {
			// Native preparation already probed with the operation's credential.
			// The normal backend resolver requires the not-yet-committed row.
			now := time.Now().UTC()
			prepared.Health = protocol.BackupRepositoryHealth{Status: "online", ObservedAt: now}
			prepared.Access = protocol.StorageAccess{Status: "ok", Readable: true, Writable: true, ObservedAt: now}
		} else {
			prepared = checkBackupRepositoryAccessForStore(ctx, s, prepared)
		}
	}()
	clusterBackupAuthorityMu.Lock()
	if mutation == nil {
		var err error
		mutation, err = reserveBackupRepositoryMutation(s, repo.ID)
		if err != nil {
			clusterBackupAuthorityMu.Unlock()
			return protocol.BackupRepository{}, err
		}
		ownedMutation = true
	}
	locked := true
	defer func() {
		if locked {
			clusterBackupAuthorityMu.Unlock()
		}
	}()
	if backupRepositoryMutationBusy(s, repo.ID, mutation) {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || membership.ClusterID != repo.ClusterID {
		return protocol.BackupRepository{}, ErrBackupUnavailable
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return protocol.BackupRepository{}, err
	}
	if repo.Kind == protocol.BackupRepoKindNFS && (repo.Valid() != nil || repo.MountPath != "" || repo.Identity != nil) || repo.SiteName == "" {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	replace := replaceID != ""
	if replace && replaceID != repo.ID {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	var existingRepository *protocol.BackupRepository
	if existing, err := GetClusterBackupRepository(s, repo.ID); err == nil {
		if err := backupReplacementError(s, existing, repo, replace); err != nil {
			return protocol.BackupRepository{}, err
		}
		existingRepository = &existing
		if repo.Kind == protocol.BackupRepoKindNFS {
			if existing.Identity == nil || existing.MountPath == "" {
				return protocol.BackupRepository{}, ErrBackupUnavailable
			}
			repo.Identity, repo.MountPath = existing.Identity, existing.MountPath
			clusterBackupAuthorityMu.Unlock()
			locked = false
			return prepareBackupRepositoryNative(ctx, repo)
		}
	} else if !errors.Is(err, ErrBackupRepoNotFound) || replace {
		return protocol.BackupRepository{}, err
	}
	clusterBackupAuthorityMu.Unlock()
	locked = false
	if repo.Kind == protocol.BackupRepoKindNFS {
		return prepareBackupRepository(ctx, repo)
	}
	if protocol.BackupKindIsRemote(repo.Kind) {
		if repo.Valid() != nil || repo.MountPath != "" || repo.Identity != nil || repo.SMBIdentity != nil || repo.RemoteIdentity != nil || repo.CredentialRef == "" {
			return protocol.BackupRepository{}, ErrBackupInvalid
		}
		credentials, err := ResolveBackupCredentialForRegistration(s, repo, operationID)
		if err != nil {
			return protocol.BackupRepository{}, err
		}
		if existingRepository != nil && repo.Kind == protocol.BackupRepoKindS3 {
			repo.RemoteIdentity = existingRepository.RemoteIdentity
			if repo.RemoteIdentity == nil {
				return protocol.BackupRepository{}, ErrBackupUnavailable
			}
		}
		return prepareRemoteBackupRepository(ctx, s, repo, credentials)
	}
	if repo.Kind != protocol.BackupRepoKindSMB3 || repo.Valid() != nil || repo.MountPath != "" || repo.Identity != nil || repo.SMBIdentity != nil {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	credentials, err := ResolveBackupCredentialForRegistration(s, repo, operationID)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	if existingRepository != nil {
		repo.SMBIdentity = existingRepository.SMBIdentity
	}
	return prepareBackupRepositorySMBNative(ctx, repo, credentials)
}

// prepareRemoteBackupRepository checks that this host can use a repository it reaches without a
// mount, and records its identity. An adopted repository already has one.
func prepareRemoteBackupRepository(ctx context.Context, s *Store, repo protocol.BackupRepository, credentials protocol.StorageCredentials) (protocol.BackupRepository, error) {
	switch repo.Kind {
	case protocol.BackupRepoKindS3:
		return prepareS3BackupRepository(ctx, s, repo, credentials)
	case protocol.BackupRepoKindSFTP:
		return prepareBackupRepositorySFTPNative(ctx, repo, credentials)
	default:
		return prepareGDriveBackupRepository(ctx, s, repo, credentials)
	}
}

// prepareGDriveBackupRepository writes to the Drive only to register it. A host adopting it may
// need it for a restore, which has to work while the Drive is full or takes no more uploads today.
// For the same reason such a Drive can be registered: after losing every host that is the way to its backups.
func prepareGDriveBackupRepository(ctx context.Context, s *Store, repo protocol.BackupRepository, credentials protocol.StorageCredentials) (protocol.BackupRepository, error) {
	adopting := repo.RemoteIdentity != nil
	if !adopting {
		identity := gdriveIdentity(repo.GDriveSource.AccountID, repo.GDriveSource.FolderID)
		repo.RemoteIdentity = &identity
	}
	backend, err := newGDriveBackupStorageWithCredential(s, repo, credentials)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	drive := backend.(gdriveBackupStorage)
	if adopting {
		if _, err := drive.root().Root(ctx); err != nil {
			return protocol.BackupRepository{}, err
		}
		return repo, nil
	}
	about, folder, err := drive.takesBackups(ctx)
	if err != nil && driveBackupRefusal(err) == nil {
		return protocol.BackupRepository{}, err
	}
	source := driveSource(about, folder)
	if !sameDriveFolder(repo.GDriveSource, &source) {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	if source.Valid() != nil {
		// A reconnect may have kept the last usable name after a rename in Drive.
		previous, readErr := GetClusterBackupRepository(s, repo.ID)
		if readErr != nil || !sameDriveFolder(previous.GDriveSource, &source) {
			return protocol.BackupRepository{}, ErrBackupInvalid
		}
		source.FolderName = previous.GDriveSource.FolderName
		if source.Valid() != nil {
			return protocol.BackupRepository{}, ErrBackupInvalid
		}
	}
	repo.GDriveSource = &source
	if err == nil {
		err = drive.proveWrite(ctx)
		if err == nil {
			if _, existing := GetClusterBackupRepository(s, repo.ID); errors.Is(existing, ErrBackupRepoNotFound) {
				err = drive.prepareEmptyRoot(ctx)
			}
		}
	}
	setBackupRepositoryAccess(&repo, protocol.StorageAccess{}, err)
	if repo.Health.Status != "online" {
		return protocol.BackupRepository{}, err
	}
	return repo, nil
}

func prepareBackupRepositoryForAdoption(ctx context.Context, s *Store, repo protocol.BackupRepository, mutation *backupRepositoryMutation) (protocol.BackupRepository, error) {
	clusterBackupAuthorityMu.Lock()
	if s != nil && mutation == nil {
		var err error
		mutation, err = reserveBackupRepositoryMutation(s, repo.ID)
		if err != nil {
			clusterBackupAuthorityMu.Unlock()
			return protocol.BackupRepository{}, err
		}
		defer mutation.release()
	}
	busy := backupRepositoryMutationBusy(s, repo.ID, mutation)
	clusterBackupAuthorityMu.Unlock()
	if busy {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	if repo.Kind == protocol.BackupRepoKindNFS {
		if repo.Valid() != nil || repo.Identity == nil || repo.MountPath != "" {
			return protocol.BackupRepository{}, ErrBackupInvalid
		}
		return prepareBackupRepositoryNative(ctx, repo)
	}
	if protocol.BackupKindIsRemote(repo.Kind) {
		if repo.Valid() != nil || repo.MountPath != "" || repo.Identity != nil || repo.SMBIdentity != nil || repo.RemoteIdentity == nil || repo.CredentialRef == "" {
			return protocol.BackupRepository{}, ErrBackupInvalid
		}
		credentials, err := ResolveBackupCredentialForAdoption(s, repo)
		if err != nil {
			return protocol.BackupRepository{}, err
		}
		return prepareRemoteBackupRepository(ctx, s, repo, credentials)
	}
	// An adopted SMB repository carries the cluster's share identity, so preparation only
	// verifies that marker and never creates a new one on a different share.
	expected := repo.SMBIdentity
	repo.SMBIdentity = nil
	if repo.Identity != nil || !validPeerSMBIdentity(repo, expected) {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	credentials, err := ResolveBackupCredentialForAdoption(s, repo)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	repo.SMBIdentity = expected
	return prepareBackupRepositorySMBNative(ctx, repo, credentials)
}

func upsertClusterBackupRepositoryPrepared(s *Store, repo, prepared protocol.BackupRepository, replace bool, mutation *backupRepositoryMutation) (protocol.BackupRepository, error) {
	if !preparedBackupRepositoryMatches(repo, prepared) {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if backupRepositoryMutationBusy(s, repo.ID, mutation) {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || membership.ClusterID != repo.ClusterID {
		return protocol.BackupRepository{}, ErrBackupUnavailable
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return protocol.BackupRepository{}, err
	}
	repo = prepared
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	if existing, ok := state.Repositories[repo.ID]; ok {
		if err := backupReplacementError(s, existing, repo, replace); err != nil {
			return protocol.BackupRepository{}, err
		}
		if repo.Kind == protocol.BackupRepoKindNFS && !reflect.DeepEqual(existing.Identity, repo.Identity) {
			return protocol.BackupRepository{}, ErrBackupUnavailable
		}
	}
	if existing, ok := state.Repositories[repo.ID]; ok && repo.Kind == protocol.BackupRepoKindSMB3 &&
		!samePeerSMBIdentity(existing.SMBIdentity, repo.SMBIdentity) {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	// An SFTP identity includes the host key and user, so a confirmed replacement changes it.
	if existing, ok := state.Repositories[repo.ID]; ok && existing.RemoteIdentity != nil && !reflect.DeepEqual(existing.RemoteIdentity, repo.RemoteIdentity) &&
		!(replace && repo.Kind == protocol.BackupRepoKindSFTP) {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	now := time.Now().UTC()
	if existing, ok := state.Repositories[repo.ID]; ok {
		repo.CreatedAt = existing.CreatedAt
		repo.LastHealthTransition = existing.LastHealthTransition
		if repo.Health.Status != existing.Health.Status &&
			(repo.Health.Status == "offline" || repo.Health.Status == "online" && existing.Health.Status == "offline") {
			status := "recovered"
			if repo.Health.Status == "offline" {
				status = "offline"
			}
			repo.LastHealthTransition = &protocol.BackupRepositoryHealthTransition{Status: status, At: repo.Health.ObservedAt, Error: repo.Health.Error}
		}
	} else {
		repo.CreatedAt = now
	}
	repo.UpdatedAt = now
	if err := recordBackupSite(s, repo.SiteName); err != nil {
		return protocol.BackupRepository{}, err
	}
	if protocol.BackupKindHasCredential(repo.Kind) {
		if _, err := localBackupCredential(s, repo); err != nil {
			return protocol.BackupRepository{}, ErrBackupUnavailable
		}
	}
	state.Repositories[repo.ID] = repo
	if err := saveClusterBackupRepositories(s, state); err != nil {
		return protocol.BackupRepository{}, err
	}
	if protocol.BackupKindHasCredential(repo.Kind) {
		if err := retireSupersededBackupCredentials(s, repo); err != nil {
			return protocol.BackupRepository{}, ErrBackupUnavailable
		}
	}
	requestBackupHealthPass(s)
	return repo, nil
}

// recordBackupSite adds a site name to the site folders this cluster owns in its repositories.
func recordBackupSite(s *Store, site string) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || slices.Contains(state.Membership.BackupSites, site) {
		return err
	}
	state.Membership.BackupSites = append(state.Membership.BackupSites, site)
	return saveClusterPeer(s, state)
}

// listRegisteredBackupRepository lists a just-registered repository's existing points. Run
// calls it off its loop once the registration has committed. A destination that failed its
// registration probe is saved offline and is listed by a later health pass.
var listRegisteredBackupRepository = func(ctx context.Context, s *Store, repo protocol.BackupRepository) error {
	if repo.Health.Status != "online" {
		return nil
	}
	_, err := s.refreshBackupListing(ctx, repo.ID)
	return err
}

// A successful native SMB replacement may still fail its durable commit.
// Restore the prior mount only while the repository still names that prior record.
func rollbackBackupRepositoryRegistration(ctx context.Context, s *Store, request BackupRequest) error {
	if request.PreviousRepository == nil || request.PreviousRepository.Kind != protocol.BackupRepoKindSMB3 {
		return nil
	}
	previous := *request.PreviousRepository
	clusterBackupAuthorityMu.Lock()
	current, err := GetClusterBackupRepository(s, previous.ID)
	if err != nil || !sameBackupRepositoryRegistration(current, previous) {
		clusterBackupAuthorityMu.Unlock()
		return errors.Join(vmhost.ErrStorageRollbackUncertain, err)
	}
	mutation := request.RepositoryMutation
	if mutation == nil {
		mutation, err = reserveBackupRepositoryMutation(s, previous.ID)
		if err != nil {
			clusterBackupAuthorityMu.Unlock()
			return errors.Join(vmhost.ErrStorageRollbackUncertain, err)
		}
		defer mutation.release()
	} else if backupRepositoryMutationBusy(s, previous.ID, mutation) {
		clusterBackupAuthorityMu.Unlock()
		return errors.Join(vmhost.ErrStorageRollbackUncertain, ErrBackupConflict)
	}
	clusterBackupAuthorityMu.Unlock()
	credentials, err := ResolveBackupCredential(s, previous)
	if err != nil {
		return errors.Join(vmhost.ErrStorageRollbackUncertain, err)
	}
	_, err = prepareBackupRepositorySMBNative(ctx, previous, credentials)
	if err != nil {
		return errors.Join(vmhost.ErrStorageRollbackUncertain, err)
	}
	if request.PreparedRepository != nil && request.PreparedRepository.CredentialRef != previous.CredentialRef {
		err = removeBackupSMBCredentialNative(request.PreparedRepository.CredentialRef)
	}
	return err
}

// A repository keeps its credential unless this host can no longer read it (for example the
// sealing key was lost) or the operator confirmed a replacement; then registering the same
// destination again supplies a new one. A confirmed replacement may also re-pin an SFTP host key
// or an S3 certificate.
func backupReplacementError(s *Store, existing, requested protocol.BackupRepository, replace bool) error {
	if existing.CredentialRef != requested.CredentialRef && !replace && (!protocol.BackupKindHasCredential(existing.Kind) || credentialReadable(s, existing)) {
		return ErrBackupCredentialInUse
	}
	if existing.Kind != requested.Kind ||
		!reflect.DeepEqual(existing.Source, requested.Source) ||
		!reflect.DeepEqual(existing.SMBSource, requested.SMBSource) ||
		!reflect.DeepEqual(existing.S3Source, requested.S3Source) && !(replace && sameS3Destination(existing.S3Source, requested.S3Source)) ||
		!reflect.DeepEqual(existing.SFTPSource, requested.SFTPSource) && !(replace && sameSFTPDestination(existing.SFTPSource, requested.SFTPSource)) ||
		!sameDriveFolder(existing.GDriveSource, requested.GDriveSource) {
		return repositoryMismatchError{}
	}
	return nil
}

// repositoryMismatchError is ErrBackupUnavailable for callers, worded for the operator.
type repositoryMismatchError struct{}

func (repositoryMismatchError) Error() string {
	return "a repository with this ID already exists for a different destination; replacing changes only its credential, SFTP host key or S3 certificate pin, so register another destination with a new ID"
}

func (repositoryMismatchError) Is(target error) bool { return target == ErrBackupUnavailable }

// sameSFTPDestination reports whether two SFTP sources differ at most in the pinned host key.
func sameSFTPDestination(a, b *protocol.BackupSFTPSource) bool {
	if a == nil || b == nil {
		return a == b
	}
	pinned := *a
	pinned.HostKeySHA256 = b.HostKeySHA256
	return pinned == *b
}

// sameS3Destination reports whether two S3 sources differ at most in the pinned certificate.
func sameS3Destination(a, b *protocol.BackupS3Source) bool {
	if a == nil || b == nil {
		return a == b
	}
	pinned := *a
	pinned.CertificateSHA256 = b.CertificateSHA256
	return pinned == *b
}

// sameDriveFolder reports whether two Google Drive sources are the same folder of the same
// account. The email and the folder name are for display and may change.
func sameDriveFolder(a, b *protocol.BackupGDriveSource) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.AccountID == b.AccountID && a.FolderID == b.FolderID
}

// credentialReadable is false when this host has no usable credential: the sealing key is
// lost, a receipt is damaged or the receipt is gone, the cases a re-registration repairs.
// An I/O failure reading the vault says nothing about the credential, so it counts as
// readable and the replacement keeps its typed confirmation.
func credentialReadable(s *Store, repo protocol.BackupRepository) bool {
	_, err := localBackupCredential(s, repo)
	var pathErr *os.PathError
	return err == nil || errors.As(err, &pathErr) && !errors.Is(err, os.ErrNotExist)
}

// projectBackupCredentialToMembers returns the members that did not receive the credential.
func projectBackupCredentialToMembers(ctx context.Context, s *Store, membership protocol.ClusterMembership, repo protocol.BackupRepository) map[string]error {
	failed := map[string]error{}
	for _, member := range membership.Members {
		if member.HostID == s.State.HostID || member.Status != "ready" {
			continue
		}
		err := ErrBackupUnavailable
		if member.PeerOrigin != "" {
			err = deliverPeerBackupCredential(ctx, s, member, repo)
		}
		if err != nil {
			log.Printf("backup repository %s credential not delivered to member %s: %v", repo.ID, member.HostID, err)
			failed[member.HostID] = err
		}
	}
	return failed
}

func retireSupersededBackupCredentials(s *Store, repo protocol.BackupRepository) error {
	current, err := localBackupCredential(s, repo)
	if err != nil {
		return err
	}
	dir, err := backupCredentialDir(s)
	if err != nil {
		return err
	}
	clusterSecretMu.Lock()
	files, _, err := readBackupCredentials(s, dir)
	clusterSecretMu.Unlock()
	if err != nil {
		return err
	}
	for _, file := range files {
		r := file.stored.Receipt
		if r.ClusterID != repo.ClusterID || r.HostID != s.State.HostID || r.RepositoryID != repo.ID ||
			r.Reference == repo.CredentialRef || !r.CreatedAt.Before(current.Receipt.CreatedAt) {
			continue
		}
		old := protocol.BackupRepository{ID: r.RepositoryID, ClusterID: r.ClusterID, Kind: r.Kind, CredentialRef: r.Reference}
		if err := RetireBackupCredential(s, old, repo); err != nil {
			return err
		}
	}
	return nil
}

func preparedBackupRepositoryMatches(repo, prepared protocol.BackupRepository) bool {
	if repo.Valid() != nil || prepared.Valid() != nil || repo.Kind != prepared.Kind || repo.ID != prepared.ID ||
		repo.ClusterID != prepared.ClusterID || repo.Name != prepared.Name || repo.SiteName != prepared.SiteName || repo.CredentialRef != prepared.CredentialRef ||
		!reflect.DeepEqual(repo.Source, prepared.Source) || !reflect.DeepEqual(repo.SMBSource, prepared.SMBSource) ||
		!reflect.DeepEqual(repo.S3Source, prepared.S3Source) || !reflect.DeepEqual(repo.SFTPSource, prepared.SFTPSource) ||
		!sameDriveFolder(repo.GDriveSource, prepared.GDriveSource) || repo.MountPath != "" || repo.SMBIdentity != nil {
		return false
	}
	if protocol.BackupKindIsRemote(repo.Kind) {
		return prepared.MountPath == "" && prepared.Identity == nil && prepared.SMBIdentity == nil &&
			prepared.RemoteIdentity != nil && (repo.RemoteIdentity == nil || reflect.DeepEqual(repo.RemoteIdentity, prepared.RemoteIdentity))
	}
	if prepared.MountPath == "" {
		return false
	}
	switch repo.Kind {
	case protocol.BackupRepoKindNFS:
		return prepared.Identity != nil && (repo.Identity == nil || reflect.DeepEqual(repo.Identity, prepared.Identity)) && prepared.SMBIdentity == nil
	case protocol.BackupRepoKindSMB3:
		return prepared.Identity == nil && prepared.SMBIdentity != nil && prepared.SMBIdentity.MarkerID != "" &&
			prepared.SMBIdentity.Server == repo.SMBSource.Server && prepared.SMBIdentity.Share == repo.SMBSource.Share
	default:
		return false
	}
}

// ListClusterBackupRepositories returns the master's durable destination list.
func ListClusterBackupRepositories(s *Store) ([]protocol.BackupRepository, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil, ErrBackupUnavailable
	}
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.BackupRepository, 0, len(state.Repositories))
	for _, repo := range state.Repositories {
		if repo.Health.Status == "" || time.Since(repo.Health.ObservedAt) > backupHealthFreshness {
			repo.Health.Status = "unknown"
		}
		repo.MemberAccess = clusterBackupMemberAccess(s, repo)
		out = append(out, repo)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func clusterBackupMemberAccess(s *Store, repo protocol.BackupRepository) []protocol.ClusterStorageAccess {
	members := readyClusterMembers(s)
	backupMemberAccessMu.Lock()
	defer backupMemberAccessMu.Unlock()
	rows := make([]protocol.ClusterStorageAccess, 0, len(members))
	for _, hostID := range members {
		access := backupMemberAccess[s.dir][repo.ID][hostID]
		if access.ObservedAt.IsZero() || access.ObservedAt.After(time.Now()) || time.Since(access.ObservedAt) > backupHealthFreshness {
			access = protocol.ClusterStorageAccess{RepositoryID: repo.ID, HostID: hostID, Error: "Waiting for this host to check the repository."}
		}
		rows = append(rows, access)
	}
	return rows
}

func sameBackupProbeRepository(expected, local protocol.BackupRepository) bool {
	return expected.ID == local.ID && expected.ClusterID == local.ClusterID && expected.Kind == local.Kind &&
		expected.CredentialRef == local.CredentialRef &&
		reflect.DeepEqual(expected.Source, local.Source) && reflect.DeepEqual(expected.SMBSource, local.SMBSource) &&
		reflect.DeepEqual(expected.S3Source, local.S3Source) && reflect.DeepEqual(expected.SFTPSource, local.SFTPSource) &&
		sameDriveFolder(expected.GDriveSource, local.GDriveSource) &&
		reflect.DeepEqual(expected.Identity, local.Identity) && (expected.Kind != protocol.BackupRepoKindSMB3 || samePeerSMBIdentity(expected.SMBIdentity, local.SMBIdentity)) &&
		reflect.DeepEqual(expected.RemoteIdentity, local.RemoteIdentity)
}

func probePeerBackupRepository(ctx context.Context, s *Store, expected protocol.BackupRepository) protocol.ClusterStorageAccess {
	access := protocol.ClusterStorageAccess{RepositoryID: expected.ID, HostID: s.State.HostID, ObservedAt: time.Now().UTC()}
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		access.Error = "This host could not reach the backup repository."
		return access
	}
	defer release()
	clusterBackupAuthorityMu.Lock()
	mutation, err := reserveBackupRepositoryMutation(s, expected.ID)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		access.Error = "This host could not reach the backup repository."
		return access
	}
	defer mutation.release()
	local, err := GetClusterBackupRepository(s, expected.ID)
	missing := errors.Is(err, ErrBackupRepoNotFound)
	// The master owns the record's name and credential reference; a re-registration
	// of the same destination replaces both here instead of being a conflict; so does a
	// confirmed SFTP host-key, S3 certificate-pin or credential replacement, and a new
	// Google account email or folder name.
	renamed := local
	renamed.Name, renamed.CredentialRef = expected.Name, expected.CredentialRef
	if local.Kind == protocol.BackupRepoKindSFTP && sameSFTPDestination(local.SFTPSource, expected.SFTPSource) {
		renamed.SFTPSource, renamed.RemoteIdentity = expected.SFTPSource, expected.RemoteIdentity
	}
	if local.Kind == protocol.BackupRepoKindS3 && sameS3Destination(local.S3Source, expected.S3Source) {
		renamed.S3Source = expected.S3Source
	}
	replaced := err == nil && (local.Name != expected.Name || local.CredentialRef != expected.CredentialRef ||
		!reflect.DeepEqual(local.RemoteIdentity, expected.RemoteIdentity) || !reflect.DeepEqual(local.S3Source, expected.S3Source) ||
		!reflect.DeepEqual(local.GDriveSource, expected.GDriveSource)) &&
		sameBackupProbeRepository(expected, renamed)
	if missing || replaced {
		adopt := portablePeerRepository(expected)
		adopt.SMBIdentity = expected.SMBIdentity
		local, err = prepareBackupRepositoryForAdoption(ctx, s, adopt, mutation)
	}
	if err == nil && !sameBackupProbeRepository(expected, local) {
		err = ErrBackupConflict
	}
	if err == nil && replaced {
		clusterBackupAuthorityMu.Lock()
		err = adoptPeerBackupRepository(s, BackupRequest{PeerSMBIdentity: expected.SMBIdentity, RepositoryMutation: mutation}, expected, local)
		clusterBackupAuthorityMu.Unlock()
	}
	if err == nil && missing {
		clusterBackupAuthorityMu.Lock()
		state, loadErr := loadClusterBackupRepositories(s)
		if loadErr == nil {
			if current, exists := state.Repositories[expected.ID]; exists {
				if sameBackupProbeRepository(expected, current) {
					local = current
				} else {
					loadErr = ErrBackupConflict
				}
			} else {
				loadErr = adoptPeerBackupRepository(s, BackupRequest{PeerSMBIdentity: expected.SMBIdentity, RepositoryMutation: mutation}, expected, local)
			}
		}
		clusterBackupAuthorityMu.Unlock()
		err = loadErr
	}
	var probed protocol.StorageAccess
	if err == nil {
		probed, err = probeBackupRepositoryForStore(ctx, s, local)
	}
	setBackupRepositoryAccess(&local, probed, err)
	access.ObservedAt, access.Readable, access.Writable = local.Access.ObservedAt, local.Access.Readable, local.Access.Writable
	access.Error = local.Health.Error
	if err != nil && local.Health.Code == "" {
		access.Error = "This host could not reach the backup repository."
	}
	return access
}

func probeBackupMember(ctx context.Context, s *Store, repo protocol.BackupRepository, member protocol.ClusterMember, timeout time.Duration) protocol.ClusterStorageAccess {
	access := protocol.ClusterStorageAccess{RepositoryID: repo.ID, HostID: member.HostID, ObservedAt: time.Now().UTC(), Error: "Could not ask this host whether it can reach the repository."}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, member.HostID)
	if err != nil {
		return access
	}
	defer client.CloseIdleConnections()
	client.Timeout = 0 // requestCtx bounds it
	requestCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	repo.MemberAccess = nil
	body, err := json.Marshal(repo)
	if err != nil {
		return access
	}
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterBackupPeerPath+"/access", strings.NewReader(string(body)))
	if err != nil {
		return access
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return access
	}
	defer response.Body.Close()
	var observed protocol.ClusterStorageAccess
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&observed) != nil ||
		observed.RepositoryID != repo.ID || observed.HostID != member.HostID || observed.ObservedAt.IsZero() {
		return access
	}
	observed.ObservedAt = time.Now().UTC()
	return observed
}

// GetClusterBackupRepository returns one durable destination by ID.
func GetClusterBackupRepository(s *Store, id string) (protocol.BackupRepository, error) {
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	repo, ok := state.Repositories[id]
	if ok && repo.ClusterID == s.State.ClusterID {
		return repo, nil
	}
	return protocol.BackupRepository{}, ErrBackupRepoNotFound
}

// backupRepositoryRecord is the registration of a repository: this host's own, or, on a member
// that has not written to it yet, the master's from the member's verified replica.
func backupRepositoryRecord(s *Store, id string) (protocol.BackupRepository, error) {
	repo, err := GetClusterBackupRepository(s, id)
	if !errors.Is(err, ErrBackupRepoNotFound) {
		return repo, err
	}
	listed, listedErr := replicaBackupRepositories(s)
	if errors.Is(listedErr, errNoBackupReplica) {
		return repo, err
	}
	if i := slices.IndexFunc(listed, func(r protocol.BackupRepository) bool { return r.ID == id }); i >= 0 {
		repo, err = listed[i], nil
	}
	return repo, errors.Join(err, listedErr)
}

var errNoBackupReplica = errors.New("this host holds no verified copy of the cluster's backup records")

// replicaBackupRepositories are the master's registrations in this member's verified replica.
func replicaBackupRepositories(s *Store) ([]protocol.BackupRepository, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID == s.State.HostID {
		return nil, errNoBackupReplica
	}
	replica := verifiedClusterReplica(s, membership)
	if replica == nil {
		return nil, errNoBackupReplica
	}
	if replica.Replica.BackupManifest == nil { // the master has no backup records
		return nil, nil
	}
	var repos []protocol.BackupRepository
	err = walkClusterBackupAuthorityPages(s, replica.Replica.BackupManifest, func(page *protocol.ClusterBackupAuthority) error {
		for _, repo := range page.Repositories {
			if repo.ClusterID == s.State.ClusterID {
				repos = append(repos, repo)
			}
		}
		return nil
	})
	return repos, err
}

// errBackupRepositoryBusy is an adoption that waits on another change of the same repository.
var errBackupRepositoryBusy = fmt.Errorf("%w: the repository is being changed on this host", ErrBackupUnavailable)

var backupRepositoryRetry = time.Second

// adoptBackupRepository returns the repository a capture or restore on this host uses. A
// member adopts the replica's registration on its first use of it.
func adoptBackupRepository(ctx context.Context, s *Store, id string) (protocol.BackupRepository, error) {
	repo, err := GetClusterBackupRepository(s, id)
	if !errors.Is(err, ErrBackupRepoNotFound) {
		return repo, err
	}
	if repo, err = backupRepositoryRecord(s, id); err != nil {
		return repo, err
	}
	clusterBackupAuthorityMu.Lock()
	mutation, err := reserveBackupRepositoryMutation(s, id)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		return protocol.BackupRepository{}, errBackupRepositoryBusy
	}
	defer mutation.release()
	prepared, err := prepareReplicaBackupRepository(ctx, s, repo, mutation)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	clusterBackupAuthorityMu.Lock()
	err = adoptPeerBackupRepository(s, BackupRequest{RepositoryMutation: mutation, PeerSMBIdentity: repo.SMBIdentity}, portablePeerRepository(repo), prepared)
	clusterBackupAuthorityMu.Unlock()
	return prepared, err
}

// validatedBackupRestoreManifest reads the point a restore run is bound to, at the run's path,
// and checks its manifest digest is the one the run was admitted with.
func validatedBackupRestoreManifest(ctx context.Context, s *Store, repo protocol.BackupRepository, pointPath, expectedSHA string) (protocol.BackupManifest, string, error) {
	if repo.ClusterID != s.State.ClusterID {
		return protocol.BackupManifest{}, "", ErrBackupConflict
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	return readBoundBackupManifest(ctx, backend, pointPath, expectedSHA)
}

func readBoundBackupManifest(ctx context.Context, backend backupRepositoryStorage, pointPath, expectedSHA string) (protocol.BackupManifest, string, error) {
	if expectedSHA == "" || pointPath == "" {
		return protocol.BackupManifest{}, "", ErrBackupConflict
	}
	// CopyPoint verifies every artifact digest, so this check reads only metadata.
	manifest, digest, err := statBackupRestoreManifest(ctx, backend, pointPath)
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	// An application point has no VM firmware; its manifest's own validation covers its folders.
	if manifest.Kind != protocol.BackupSourceApp {
		if err := vmhost.ValidateBackupFirmwareForRestore(manifest); err != nil {
			return protocol.BackupManifest{}, "", err
		}
	}
	if digest != expectedSHA {
		return protocol.BackupManifest{}, "", ErrBackupConflict
	}
	return manifest, digest, nil
}

// TestClusterBackupRepositoryAccess checks the destination's identity and write access.
func TestClusterBackupRepositoryAccess(s *Store, id string) (protocol.BackupRepository, error) {
	repo, err := GetClusterBackupRepository(s, id)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	repo = checkBackupRepositoryAccessForStore(context.Background(), s, repo)
	return repo, saveClusterBackupRepositoryAccess(s, repo)
}

func checkBackupRepositoryAccessForStore(ctx context.Context, s *Store, repo protocol.BackupRepository) protocol.BackupRepository {
	access, err := probeBackupRepositoryForStore(ctx, s, repo)
	setBackupRepositoryAccess(&repo, access, err)
	return repo
}

// setBackupRepositoryAccess records the result of a probe. A Drive that only takes no more backups is
// online, because its backups can still be restored.
func setBackupRepositoryAccess(repo *protocol.BackupRepository, access protocol.StorageAccess, err error) {
	now := time.Now().UTC()
	repo.Health = protocol.BackupRepositoryHealth{Status: "online", ObservedAt: now}
	access.Status, access.Readable, access.Writable, access.ObservedAt = "ok", true, err == nil, now
	if err != nil {
		repo.Health.Error, repo.Health.Code = backupHealthError(err)
		access.Error = repo.Health.Error
		if driveBackupRefusal(err) == nil {
			repo.Health.Status, access.Status, access.Readable = "offline", "failed", false
		}
	}
	repo.Access = access
}

var driveHealthCodes = map[error]string{
	errDriveSignIn:      protocol.BackupHealthSignIn,
	errDriveFolderGone:  protocol.BackupHealthFolderMissing,
	errDriveStorageFull: protocol.BackupHealthStorageFull,
	errDriveUploadLimit: protocol.BackupHealthUploadLimit,
	errDriveClock:       protocol.BackupHealthClock,
}

// backupHealthError keeps probe details out of health, except the ones an operator can act on.
func backupHealthError(err error) (text, code string) {
	for known, code := range driveHealthCodes {
		if errors.Is(err, known) {
			return known.Error(), code
		}
	}
	if strings.Contains(err.Error(), "host key differs from pinned key") {
		return "backup repository health probe failed: the SFTP server's host key differs from the pinned key; verify the server, then register the repository again with its ID, the new fingerprint and the typed ID confirmation", ""
	}
	if pin := (s3CertificatePinError{}); errors.As(err, &pin) {
		return "backup repository health probe failed: the S3 endpoint's certificate does not match the pinned SHA-256; it presents " + pin.Observed +
			"; verify the endpoint, then register the repository again with its ID, the new certificate SHA-256 and the typed ID confirmation", ""
	}
	return "backup repository health probe failed", ""
}

func probeBackupRepositoryForStore(ctx context.Context, s *Store, repo protocol.BackupRepository) (protocol.StorageAccess, error) {
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		return protocol.StorageAccess{}, err
	}
	defer release()
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		return protocol.StorageAccess{}, err
	}
	if prober, ok := backend.(backupAccessProber); ok {
		return prober.ProbeAccess(ctx)
	}
	return protocol.StorageAccess{}, backend.Probe(ctx)
}

// upkeepBackupRepositoryForStore finishes this cluster's deletes a crash interrupted in repo,
// then lists it, after a health probe has just verified it.
func upkeepBackupRepositoryForStore(ctx context.Context, s *Store, repo protocol.BackupRepository) error {
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		return err
	}
	defer release()
	backend, err := openBackupRepositoryStorage(s, repo)
	if err != nil {
		return err
	}
	if filesystem, ok := backend.(filesystemBackupStorage); ok {
		filesystem.readVerified = true // the health probe has just verified the mount
		backend = filesystem
	}
	sweepErr := sweepOwnBackupFolders(ctx, s, repo, backend)
	if sweepErr != nil {
		sweepErr = fmt.Errorf("interrupted deletes were not finished: %w", sweepErr)
	}
	_, listErr := s.listBackupRepository(ctx, backend, repo.ID)
	if listErr != nil {
		listErr = fmt.Errorf("the repository could not be listed: %w", listErr)
	}
	return errors.Join(sweepErr, listErr)
}

// startBackupRepositoryUpkeep runs the post-probe sweep and listing in the background so a slow
// or failing pass never marks the repository offline.
func startBackupRepositoryUpkeep(ctx context.Context, s *Store, repo protocol.BackupRepository) {
	key := backupRepoKey{s.dir, repo.ID}
	// A listing of a Drive reads all of it, so it is made hourly and after a change.
	if repo.Kind == protocol.BackupRepoKindGDrive {
		if last, ok := driveUpkeepStarted.Load(key); ok && driveEnv.now().Sub(last.(time.Time)) < driveUpkeepInterval {
			return
		}
	}
	done := make(chan struct{})
	// Upkeep has its own slot, so the next probe is never skipped while it runs.
	if _, active := backupUpkeepActive.LoadOrStore(key, done); active {
		return
	}
	if repo.Kind == protocol.BackupRepoKindGDrive {
		driveUpkeepStarted.Store(key, driveEnv.now())
	}
	go func() {
		defer close(done)
		defer backupUpkeepActive.Delete(key)
		upkeep, cancelUpkeep := context.WithTimeout(context.Background(), backupSweepTimeout)
		defer cancelUpkeep()
		defer context.AfterFunc(ctx, cancelUpkeep)()
		if err := upkeepBackupRepositoryForStore(upkeep, s, repo); err != nil {
			driveUpkeepStarted.Delete(key)
			log.Printf("backup repository %s: %v", repo.ID, err)
		}
	}()
}

// backupSweepTimeout bounds the sweep of interrupted deletes and the listing that follow a
// health probe.
const backupSweepTimeout = 10 * time.Minute

const driveUpkeepInterval = time.Hour

func probeClusterBackupRepositories(ctx context.Context, s *Store, timeout time.Duration) error {
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		return err
	}
	defer release()
	repos, err := ListClusterBackupRepositories(s)
	if errors.Is(err, ErrBackupUnavailable) {
		return nil
	}
	if err != nil {
		return err
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, repo := range repos {
		timeout := timeout
		if repo.Kind == protocol.BackupRepoKindGDrive {
			// The probe ends itself. This is for one that does not.
			timeout = max(timeout, driveProbeTimeout+driveProofCleanup+5*time.Second)
		}
		listed[repo.ID] = true
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var undelivered map[string]error
		if protocol.BackupKindHasCredential(repo.Kind) && requireClusterAuthorityWritable(s) == nil {
			if err := retireSupersededBackupCredentials(s, repo); err != nil {
				// A current credential that still opens is not offline: keep probing and retry retirement later.
				if _, currentErr := localBackupCredential(s, repo); currentErr != nil {
					now := time.Now().UTC()
					repo.Health = protocol.BackupRepositoryHealth{Status: "offline", ObservedAt: now,
						Error: "backup credential is unreadable on this host; register the repository again with its credentials"}
					repo.Access = protocol.StorageAccess{Status: "failed", Error: repo.Health.Error, ObservedAt: now}
					if err := saveClusterBackupRepositoryAccess(s, repo); err != nil && !errors.Is(err, ErrBackupConflict) && !errors.Is(err, ErrBackupUnavailable) {
						return err
					}
					continue
				}
			} else {
				undelivered = projectBackupCredentialToMembers(ctx, s, membership, repo)
			}
		}
		if repo.MountPath == "" && (repo.Kind == protocol.BackupRepoKindNFS || repo.Kind == protocol.BackupRepoKindSMB3) && requireClusterAuthorityWritable(s) == nil {
			// Adopted unreachable at promotion: mount it now that it may answer.
			repo = remountAdoptedBackupRepository(ctx, s, repo, timeout)
		}
		// Each pass replaces the repository's rows, so ejected members drop out.
		rows := map[string]protocol.ClusterStorageAccess{}
		members := clusterConfirmationPeers(membership, s.State.HostID)
		probed := make(chan protocol.ClusterStorageAccess)
		for _, member := range members {
			go func() { probed <- probeBackupMember(ctx, s, repo, member, timeout) }()
		}
		for range members {
			row := <-probed
			if err := undelivered[row.HostID]; err != nil && !row.Readable {
				row.Error = "The repository credentials could not be sent to this host: " + err.Error()
			}
			rows[row.HostID] = row
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		backupMemberAccessMu.Lock()
		if backupMemberAccess[s.dir] == nil {
			backupMemberAccess[s.dir] = map[string]map[string]protocol.ClusterStorageAccess{}
		}
		backupMemberAccess[s.dir][repo.ID] = rows
		backupMemberAccessMu.Unlock()
		key := backupRepoKey{s.dir, repo.ID}
		if _, active := backupHealthActive.LoadOrStore(key, true); active {
			continue
		}
		// The probe can outlive this loop after cancellation, so it needs its own
		// storage admission rather than inheriting the loop's consumer token.
		work, cancel := context.WithTimeout(context.Background(), timeout)
		stopCancel := context.AfterFunc(ctx, cancel)
		type probeResult struct {
			access protocol.StorageAccess
			err    error
		}
		finished := make(chan probeResult, 1)
		probeRepo := repo
		go func() {
			access, err := probeBackupRepositoryForStore(work, s, probeRepo)
			backupHealthActive.Delete(key)
			finished <- probeResult{access, err}
		}()
		var access protocol.StorageAccess
		var probeErr error
		select {
		case result := <-finished:
			access, probeErr = result.access, result.err
		case <-work.Done():
			probeErr = work.Err()
		}
		cancel()
		stopCancel()
		if ctx.Err() != nil {
			// Shutdown or reconfiguration cut the probe short; it says nothing about the destination.
			return ctx.Err()
		}
		setBackupRepositoryAccess(&repo, access, probeErr)
		if repo.Health.Status == "online" && masterBackupCluster(s, s.State.ClusterID) == nil {
			startBackupRepositoryUpkeep(ctx, s, probeRepo)
		}
		if probeErr != nil && strings.Contains(probeErr.Error(), "storage is fenced for a host network change") {
			return probeErr
		}
		if err := saveClusterBackupRepositoryAccess(s, repo); err != nil && !errors.Is(err, ErrBackupConflict) && !errors.Is(err, ErrBackupUnavailable) {
			return err
		}
	}
	backupMemberAccessMu.Lock()
	for id := range backupMemberAccess[s.dir] {
		if !listed[id] {
			delete(backupMemberAccess[s.dir], id)
		}
	}
	backupMemberAccessMu.Unlock()
	if requireClusterAuthorityWritable(s) == nil {
		retainBackupRepositoryOnMembers(ctx, s, membership)
	}
	return nil
}

// remountAdoptedBackupRepository returns repo unchanged when it still cannot be mounted.
func remountAdoptedBackupRepository(ctx context.Context, s *Store, repo protocol.BackupRepository, timeout time.Duration) protocol.BackupRepository {
	work, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	clusterBackupAuthorityMu.Lock()
	mutation, err := reserveBackupRepositoryMutation(s, repo.ID)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		return repo
	}
	defer mutation.release()
	prepared, err := prepareBackupRepositoryForAdoption(work, s, repo, mutation)
	if err != nil || prepared.MountPath == "" || prepared.ID != repo.ID {
		return repo
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	state, err := loadClusterBackupRepositories(s)
	current, ok := state.Repositories[repo.ID]
	if err != nil || !ok || current.MountPath != "" {
		return repo
	}
	current.MountPath, current.Identity, current.SMBIdentity = prepared.MountPath, prepared.Identity, prepared.SMBIdentity
	state.Repositories[repo.ID] = current
	if saveClusterBackupRepositories(s, state) != nil {
		return repo
	}
	repo.MountPath, repo.Identity, repo.SMBIdentity = current.MountPath, current.Identity, current.SMBIdentity
	return repo
}

// requestBackupHealthPass asks the running Core to sample repository health now instead of at
// its next interval. An operation error alone never marks a repository offline; the probe decides.
func requestBackupHealthPass(s *Store) {
	driveUpkeepStarted.Range(func(key, _ any) bool {
		if key.(backupRepoKey).dir == s.dir {
			driveUpkeepStarted.Delete(key)
		}
		return true
	})
	if kick, ok := backupHealthKicks.Load(s.dir); ok {
		select {
		case kick.(chan struct{}) <- struct{}{}:
		default:
		}
	}
}

// noteBackupRepositoryOnline records a published backup as an online sample of its repository,
// unless fresh online health is already recorded. The caller holds clusterBackupAuthorityMu.
func noteBackupRepositoryOnline(s *Store, repositoryID string) {
	state, err := loadClusterBackupRepositories(s)
	repo, ok := state.Repositories[repositoryID]
	if err != nil || !ok || repo.Health.Status == "online" && time.Since(repo.Health.ObservedAt) <= backupHealthFreshness {
		return
	}
	repo.Health = protocol.BackupRepositoryHealth{Status: "online", ObservedAt: time.Now().UTC()}
	_ = saveClusterBackupRepositoryAccessLocked(s, repo)
}

func saveClusterBackupRepositoryAccess(s *Store, repo protocol.BackupRepository) error {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	return saveClusterBackupRepositoryAccessLocked(s, repo)
}

func saveClusterBackupRepositoryAccessLocked(s *Store, repo protocol.BackupRepository) error {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return ErrBackupUnavailable
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return err
	}
	state, err := loadClusterBackupRepositories(s)
	if err != nil {
		return err
	}
	current, ok := state.Repositories[repo.ID]
	if !ok || current.ClusterID != repo.ClusterID || current.Kind != repo.Kind ||
		!reflect.DeepEqual(current.Source, repo.Source) || !reflect.DeepEqual(current.SMBSource, repo.SMBSource) ||
		!reflect.DeepEqual(current.S3Source, repo.S3Source) || !reflect.DeepEqual(current.SFTPSource, repo.SFTPSource) ||
		!sameDriveFolder(current.GDriveSource, repo.GDriveSource) ||
		!reflect.DeepEqual(current.Identity, repo.Identity) ||
		!reflect.DeepEqual(current.SMBIdentity, repo.SMBIdentity) || !reflect.DeepEqual(current.RemoteIdentity, repo.RemoteIdentity) ||
		current.MountPath != repo.MountPath || current.CredentialRef != repo.CredentialRef {
		return ErrBackupConflict
	}
	if repo.Health.Status == "online" || repo.Health.Status == "offline" {
		if repo.Health.ObservedAt.Before(current.Health.ObservedAt) {
			return ErrBackupConflict
		}
		if current.Health.Status != repo.Health.Status && (repo.Health.Status == "offline" || current.Health.Status == "offline") {
			status := "recovered"
			if repo.Health.Status == "offline" {
				status = "offline"
			}
			current.LastHealthTransition = &protocol.BackupRepositoryHealthTransition{Status: status, At: repo.Health.ObservedAt, Error: repo.Health.Error}
		}
		current.Health = repo.Health
	}
	if repo.Access.Status != "" {
		if repo.Access.ObservedAt.Before(current.Access.ObservedAt) {
			return ErrBackupConflict
		}
		current.Access = repo.Access
	}
	state.Repositories[repo.ID] = current
	// Health and access are stripped from the replicated record, so this write cannot grow
	// the authority and skips its whole-store capacity walk.
	return writeClusterBackupRepositories(s, state)
}

// backupPointFromManifest is the listing entry of the point a manifest describes, found at
// pointPath in repository repositoryID: a VM's, or an application's naming its application.
func backupPointFromManifest(manifest protocol.BackupManifest, repositoryID, pointPath, digest string) protocol.BackupRecoveryPoint {
	point := protocol.BackupRecoveryPoint{
		ID: manifest.RecoveryPointID, RepositoryID: repositoryID, ClusterID: manifest.ClusterID, Path: pointPath,
		SourceVMID: manifest.SourceVMID, SourceVMName: manifest.SourceVMName, PolicyID: manifest.PolicyID,
		CapturedAt: manifest.CapturedAt, Consistency: manifest.Consistency, ManifestSHA256: digest, SizeBytes: manifest.SizeBytes(),
		BackupType: protocol.BackupTypeFull,
	}
	if cbt := manifest.CBT; cbt != nil {
		point.Chain = protocol.BackupChain{ParentID: cbt.ParentID, RootID: cbt.RootID, Depth: cbt.Depth}
		if cbt.Depth > 0 {
			point.BackupType = protocol.BackupTypeIncremental
		}
	}
	if manifest.Kind == protocol.BackupSourceApp {
		point.SourceKind, point.SourceAppID, point.SourceAppName = protocol.BackupSourceApp, manifest.SourceAppID, manifest.SourceAppName
	}
	return point
}

func saveClusterBackupRun(s *Store, run protocol.BackupRun) error {
	// Captures and restores must reserve their source before reading a chain.
	if run.Status == "pending" && (run.VMID != "" || run.SourceVMID != "") {
		for _, source := range clusterBackupPruning {
			if source == run.VMID || source == run.SourceVMID {
				return ErrBackupConflict
			}
		}
	}
	run.Error = resultError(run.Error)
	if err := run.Valid(); err != nil {
		return err
	}
	if err := checkClusterBackupAuthorityCapacity(s, func(auth *protocol.ClusterBackupAuthority) {
		for i := range auth.History {
			if auth.History[i].OperationID == run.OperationID {
				auth.History[i] = run
				return
			}
		}
		auth.History = append(auth.History, run)
	}); err != nil {
		return err
	}
	if err := os.MkdirAll(clusterBackupRunsPath(s), 0700); err != nil {
		return err
	}
	b, err := json.Marshal(run)
	if err != nil {
		return err
	}
	if err := vmhost.AtomicWrite(filepath.Join(clusterBackupRunsPath(s), run.OperationID+".json"), b, 0600); err != nil {
		return err
	}
	if run.AppID != "" && run.Status != "pending" {
		appsWake() // The next pass releases a hold this run may have.
	}
	return nil
}

// noteBackupRunWaiting records on the master why a member has not started a pending run, and
// clears it once it has. The run's settlement replaces it.
func noteBackupRunWaiting(s *Store, operationID, reason string) {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	run, err := loadClusterBackupRun(s, operationID)
	if err != nil || run.Status != "pending" || run.Error == reason {
		return
	}
	run.Error, run.UpdatedAt = reason, time.Now().UTC()
	if err := saveClusterBackupRun(s, run); err != nil {
		log.Printf("why backup %s waits was not recorded: %v", operationID, err)
	}
}

func loadClusterBackupRun(s *Store, operationID string) (protocol.BackupRun, error) {
	raw, err := os.ReadFile(filepath.Join(clusterBackupRunsPath(s), operationID+".json"))
	if err != nil {
		return protocol.BackupRun{}, err
	}
	var run protocol.BackupRun
	if err := json.Unmarshal(raw, &run); err != nil || run.Valid() != nil {
		return protocol.BackupRun{}, errors.New("backup run record is corrupt")
	}
	return run, nil
}

func listClusterBackupRuns(s *Store) ([]protocol.BackupRun, error) {
	dir := clusterBackupRunsPath(s)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]protocol.BackupRun, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		run, err := loadClusterBackupRun(s, strings.TrimSuffix(entry.Name(), ".json"))
		if err != nil {
			return nil, err
		}
		out = append(out, run)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].OperationID < out[j].OperationID
	})
	return out, nil
}

// ReserveClusterBackupRun persists the durable master run record before native effects.
func ReserveClusterBackupRun(s *Store, run protocol.BackupRun) (protocol.BackupRun, error) {
	if !backupCommand(run.Kind) && run.Kind != protocol.BackupKindScheduled && run.Kind != protocol.BackupKindPolicyRunNow && run.Kind != protocol.BackupKindAppBackupNow {
		return protocol.BackupRun{}, ErrBackupInvalid
	}
	if err := run.Valid(); err != nil {
		return protocol.BackupRun{}, ErrBackupInvalid
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if backupForgetPending(s, run.RepositoryID) {
		return protocol.BackupRun{}, ErrBackupConflict
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != run.ClusterID {
		return protocol.BackupRun{}, ErrBackupUnavailable
	}
	if membership.MasterHostID == s.State.HostID {
		if err := requireClusterAuthorityWritable(s); err != nil {
			return protocol.BackupRun{}, err
		}
	}
	if existing, err := loadClusterBackupRun(s, run.OperationID); err == nil {
		// A ticked run executes as its source's capture; the VM and application IDs below tell which.
		kindOK := existing.Kind == run.Kind ||
			((existing.Kind == protocol.BackupKindScheduled || existing.Kind == protocol.BackupKindPolicyRunNow) &&
				(run.Kind == protocol.BackupKindBackupNow || run.Kind == protocol.BackupKindAppBackupNow))
		if !kindOK || existing.RepositoryID != run.RepositoryID || existing.VMID != run.VMID || existing.AppID != run.AppID ||
			existing.RecoveryPointID != run.RecoveryPointID || existing.NewVMID != run.NewVMID ||
			existing.IntentSHA256 != run.IntentSHA256 || run.ManifestSHA256 != "" && existing.ManifestSHA256 != run.ManifestSHA256 ||
			(existing.HostID == "" && run.HostID != "" && run.HostID != s.State.HostID &&
				(existing.Kind == protocol.BackupKindScheduled || existing.Kind == protocol.BackupKindPolicyRunNow)) ||
			(existing.HostID != "" && run.HostID != "" && existing.HostID != run.HostID) {
			return protocol.BackupRun{}, ErrBackupConflict
		}
		return existing, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return protocol.BackupRun{}, err
	}
	if backupRepositoryMutationBusy(s, run.RepositoryID, nil) {
		return protocol.BackupRun{}, ErrBackupConflict
	}
	if bondStorageFenced(s.dir) {
		return protocol.BackupRun{}, ErrBackupUnavailable
	}
	if slices.Contains(blockedStorageIDs(s), run.RepositoryID) {
		return protocol.BackupRun{}, storageRemovalConflict{}
	}
	if backupRunPublishes(run) {
		// A point ID is a second plus 48 bits of the operation's digest, so two runs may draw the
		// same one: refuse a point another run holds or the repository's listing shows.
		runs, err := listClusterBackupRuns(s)
		if err != nil {
			return protocol.BackupRun{}, err
		}
		listing, _ := s.backupListing(run.RepositoryID)
		if slices.ContainsFunc(listing.Points, func(p protocol.BackupRecoveryPoint) bool { return p.ID == run.RecoveryPointID }) ||
			slices.ContainsFunc(runs, func(r protocol.BackupRun) bool {
				return backupRunPublishes(r) && r.RecoveryPointID == run.RecoveryPointID
			}) {
			return protocol.BackupRun{}, ErrBackupConflict
		}
	}
	if run.AppID != "" || run.Kind == protocol.BackupKindRestoreReplace {
		// One run per application at a time, whatever its kind, and one replace per VM.
		runs, err := listClusterBackupRuns(s)
		if err != nil {
			return protocol.BackupRun{}, err
		}
		if slices.ContainsFunc(runs, func(r protocol.BackupRun) bool {
			same := run.AppID != "" && r.AppID == run.AppID || run.Kind == protocol.BackupKindRestoreReplace && r.Kind == run.Kind && r.VMID == run.VMID
			return same && (r.Status == "pending" || r.Status == "needs_attention")
		}) {
			return protocol.BackupRun{}, ErrBackupConflict
		}
	}
	// The master checks every run; a member checks the VM captures it reserves itself. Each reads
	// its own copy: the master's records, or a member's verified replica, which a member
	// acknowledges before a move of one of its VMs takes a step.
	capture := run.AppID == "" && backupRunPublishes(run)
	// A replace runs on the VM's own host too, so a member admits it and checks the update hold
	// and host power for it as the master would.
	if membership.MasterHostID == s.State.HostID || capture || run.Kind == protocol.BackupKindRestoreReplace {
		records, conflicts, available, err := localClusterVMRecords(s)
		if err != nil {
			return protocol.BackupRun{}, err
		}
		if backupHeldForUpdate(s, membership) {
			return protocol.BackupRun{}, errBackupHeldForUpdate
		}
		if capture {
			// Only the VM's own host captures it, never while it is being moved.
			if admitted, err := localClusterVMAdmitted(s, records, conflicts, available, run.VMID, ""); err != nil {
				log.Printf("backup %s of VM %s not started: %v", run.OperationID, run.VMID, err)
				reason := "an earlier change to this VM has not finished; see its task in Activity"
				if record, ok := records[run.VMID]; slices.Contains(conflicts, run.VMID) || ok && record.HostID != s.State.HostID {
					reason = "this VM is on another host now"
				} else if record.PendingMigration != nil {
					reason = "this VM is being moved to another host"
				}
				return protocol.BackupRun{}, appBackupRefusal{ErrBackupConflict, reason}
			} else if !admitted {
				return protocol.BackupRun{}, ErrBackupUnavailable
			}
		} else if run.Kind == protocol.BackupKindRestoreReplace {
			if err := admitRestoreReplace(s, records, conflicts, available, run.VMID); err != nil {
				return protocol.BackupRun{}, err
			}
		} else if records[run.VMID].PendingCrossSite != nil {
			return protocol.BackupRun{}, ErrBackupConflict
		}
		// An orderly power request checked its host's runs and dispatches without looking again,
		// so no new run may start there; runs already reserved settle as before.
		if slices.ContainsFunc(membership.Members, func(m protocol.ClusterMember) bool {
			p := m.Power
			return p != nil && p.Active() && !p.Forced() &&
				(run.HostID == m.HostID || records[run.VMID].HostID == m.HostID || records[run.NewVMID].HostID == m.HostID)
		}) {
			return protocol.BackupRun{}, errBackupHostPower
		}
	}
	// On the master, a delete accepted before this point found no pending run of the job, so a new
	// run of it must not start; a delete after it sees this run and refuses. A member runs a job
	// from its replica, so a delete never sees that run; once reported it joins the history
	// without the deleted job's retention (recordHostBackupRuns).
	if run.PolicyID != "" && membership.MasterHostID == s.State.HostID {
		policies, err := loadClusterBackupPolicies(s)
		if err != nil {
			return protocol.BackupRun{}, err
		}
		if _, ok := policies.Policies[run.PolicyID]; !ok {
			return protocol.BackupRun{}, ErrBackupPolicyNotFound
		}
	}
	run.Stage = "reserved"
	run.Status = "pending"
	now := time.Now().UTC()
	if run.CreatedAt.IsZero() {
		run.CreatedAt = now
	}
	run.UpdatedAt = now
	if err := saveClusterBackupRun(s, run); err != nil {
		return protocol.BackupRun{}, err
	}
	return run, nil
}

// backupHeldForUpdate reports a cluster update in progress, from the master's rollout record or
// the copy of it in a member's verified replica.
func backupHeldForUpdate(s *Store, membership protocol.ClusterMembership) bool {
	if membership.MasterHostID == s.State.HostID {
		return clusterUpdateInProgress(s)
	}
	replica := verifiedClusterReplica(s, membership)
	return replica != nil && clusterUpdateActive(replica.Replica.UpdateRollout)
}

// SettleClusterBackupRun commits terminal evidence; a successful backup records its point's manifest digest.
func SettleClusterBackupRun(s *Store, run protocol.BackupRun, point *protocol.BackupRecoveryPoint) error {
	return settleClusterBackupRun(context.Background(), s, run, point)
}

func settleClusterBackupRun(ctx context.Context, s *Store, run protocol.BackupRun, point *protocol.BackupRecoveryPoint) error {
	settled, err := commitClusterBackupRun(ctx, s, run, point)
	if err == nil && settled != nil {
		queueBackupRetention(s, *settled, *point)
	}
	return err
}

// backupRetentionDue is, by state directory, the settled runs whose retention the next
// background pass applies: one per repository, source and policy, the latest settled.
var backupRetentionDue = struct {
	sync.Mutex
	runs map[string]map[string]protocol.BackupRun
}{runs: map[string]map[string]protocol.BackupRun{}}

// backupMergeRetry is how often retention that waits for free space is tried again.
var backupMergeRetry = 15 * time.Minute

var backupRetentionKicks sync.Map // by state directory: the running Core's request for a retention pass

// queueBackupRetention lists the point the master just published and leaves its run's
// retention to the background pass, so settlement never walks the repository.
func queueBackupRetention(s *Store, run protocol.BackupRun, point protocol.BackupRecoveryPoint) {
	addListedPoint(s, point)
	if run.Retention == nil {
		return
	}
	backupRetentionDue.Lock()
	if backupRetentionDue.runs[s.dir] == nil {
		backupRetentionDue.runs[s.dir] = map[string]protocol.BackupRun{}
	}
	backupRetentionDue.runs[s.dir][run.RepositoryID+"/"+backupRunSourceKey(run)+"/"+run.PolicyID] = run
	backupRetentionDue.Unlock()
	if kick, ok := backupRetentionKicks.Load(s.dir); ok {
		select {
		case kick.(chan struct{}) <- struct{}{}:
		default:
		}
	}
}

// RunBackupRetention applies queued retention one pass at a time; a pass lists each
// repository once for every settlement queued since the last. It starts with a pass for
// settlements queued before it registered its kick, and tries merges that wait for space again.
func RunBackupRetention(ctx context.Context, s *Store) {
	kick := make(chan struct{}, 1)
	kick <- struct{}{}
	backupRetentionKicks.Store(s.dir, kick)
	defer backupRetentionKicks.CompareAndDelete(s.dir, kick)
	retry := time.NewTicker(backupMergeRetry)
	defer retry.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			runBackupRetentionPass(ctx, s)
		case <-retry.C:
			runBackupRetentionPass(ctx, s)
		}
	}
}

func runBackupRetentionPass(ctx context.Context, s *Store) {
	backupRetentionDue.Lock()
	due := backupRetentionDue.runs[s.dir]
	delete(backupRetentionDue.runs, s.dir)
	backupRetentionDue.Unlock()
	byRepository := map[string][]protocol.BackupRun{}
	for _, run := range due {
		byRepository[run.RepositoryID] = append(byRepository[run.RepositoryID], run)
	}
	for repositoryID, runs := range byRepository {
		failed := pruneBackupRepository(ctx, s, repositoryID, runs)
		for key, run := range due {
			if run.RepositoryID != repositoryID {
				continue
			}
			err := failed[run.OperationID]
			noteBackupRetention(s, run.OperationID, err)
			if errors.Is(err, errBackupMergeSpace) {
				requeueBackupRetention(s, key, run)
			}
		}
	}
}

// requeueBackupRetention leaves run's retention for a later pass, unless a newer run's is queued.
func requeueBackupRetention(s *Store, key string, run protocol.BackupRun) {
	backupRetentionDue.Lock()
	defer backupRetentionDue.Unlock()
	if backupRetentionDue.runs[s.dir] == nil {
		backupRetentionDue.runs[s.dir] = map[string]protocol.BackupRun{}
	}
	if _, newer := backupRetentionDue.runs[s.dir][key]; !newer {
		backupRetentionDue.runs[s.dir][key] = run
	}
}

// commitClusterBackupRun records the settlement and, when it published a point on the master,
// returns the settled run, which carries the policy and retention its reservation recorded.
func commitClusterBackupRun(ctx context.Context, s *Store, run protocol.BackupRun, point *protocol.BackupRecoveryPoint) (*protocol.BackupRun, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	run.Error = resultError(run.Error)
	if run.Status == "failed" && run.Error == protocol.BackupCancelledMessage && protocol.IsBackupCaptureKind(run.Kind) {
		run.Stage = "cancelled"
	}
	if _, stalled := backupStalledRuns.Load(run.OperationID); stalled && run.Status != "succeeded" && run.Status != "pending" {
		if run.Status == "failed" {
			run.Stage = backupStalledStage
		}
		run.Error = backupStalledError(run.Status, run.Error)
	}
	if err := run.Valid(); err != nil {
		return nil, ErrBackupInvalid
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != run.ClusterID {
		return nil, ErrBackupUnavailable
	}
	if membership.MasterHostID == s.State.HostID {
		if err := requireClusterAuthorityWritable(s); err != nil {
			return nil, err
		}
	}
	existing, err := loadClusterBackupRun(s, run.OperationID)
	if err != nil {
		return nil, err
	}
	kindOK := existing.Kind == run.Kind ||
		((existing.Kind == protocol.BackupKindScheduled || existing.Kind == protocol.BackupKindPolicyRunNow) &&
			(run.Kind == protocol.BackupKindBackupNow || run.Kind == protocol.BackupKindAppBackupNow))
	// A settlement that leaves the point unnamed takes the one its run reserved.
	if !kindOK || existing.RepositoryID != run.RepositoryID || existing.VMID != run.VMID || existing.AppID != run.AppID ||
		run.RecoveryPointID != "" && existing.RecoveryPointID != run.RecoveryPointID || restoreIDConflict(existing, run) ||
		(existing.HostID != "" && run.HostID != "" && existing.HostID != run.HostID) {
		return nil, ErrBackupConflict
	}
	if existing.IntentSHA256 != "" && run.IntentSHA256 != "" && existing.IntentSHA256 != run.IntentSHA256 {
		return nil, ErrBackupConflict
	}
	published := run.Status == "succeeded" && (run.Kind == protocol.BackupKindBackupNow || run.Kind == protocol.BackupKindAppBackupNow ||
		existing.Kind == protocol.BackupKindScheduled || existing.Kind == protocol.BackupKindPolicyRunNow)
	pointPath, manifestSHA := existing.PointPath, existing.ManifestSHA256
	if published && point != nil && manifestSHA == "" {
		manifestSHA = point.ManifestSHA256
	}
	if restoreBackupCommand(run.Kind) && manifestSHA == "" {
		// A restore binds its point once, when its host starts it (bindRestorePoint).
		pointPath, manifestSHA = run.PointPath, run.ManifestSHA256
	} else {
		run.ForeignSource = existing.ForeignSource
	}
	if run.ManifestSHA256 != "" && run.ManifestSHA256 != manifestSHA {
		return nil, ErrBackupConflict
	}
	if existing.Status == "succeeded" || existing.Status == "failed" {
		// A succeeded run's error can only be a later retention note.
		if existing.Status == run.Status && existing.Stage == run.Stage && (existing.Error == run.Error || existing.Status == "succeeded") {
			return nil, nil
		}
		return nil, ErrBackupConflict
	}
	if run.Advisories == nil {
		run.Advisories = existing.Advisories
	}
	if run.FullReason == "" {
		run.FullReason = existing.FullReason
	}
	if run.AppStoppedSeconds == 0 {
		run.AppStoppedSeconds = existing.AppStoppedSeconds
	}
	run.PolicyID = existing.PolicyID
	run.ManifestSHA256 = manifestSHA
	if run.HostID == "" {
		run.HostID = existing.HostID
	}
	run.Retention = existing.Retention
	run.RecoveryPointID, run.PointPath = existing.RecoveryPointID, pointPath
	run.CaptureMode = existing.CaptureMode
	run.AppFolders, run.AppRecreate = existing.AppFolders, existing.AppRecreate
	if run.AdmittedSpec == nil {
		run.AdmittedSpec, run.SourceVMID, run.DeletedSnapshots = existing.AdmittedSpec, existing.SourceVMID, existing.DeletedSnapshots
	}
	// A settlement that does not know a restore's plan, such as a stalled run's, keeps it and the stage it reached.
	if run.AppRestore == nil && existing.AppRestore != nil {
		run.AppRestore, run.Stage = existing.AppRestore, existing.Stage
	}
	run.UpdatedAt = time.Now().UTC()
	run.CreatedAt = existing.CreatedAt
	run.ScheduleID = existing.ScheduleID
	run.OccurrenceID = existing.OccurrenceID
	run.PolicyRevision = existing.PolicyRevision
	run.OccurrenceAt = existing.OccurrenceAt
	run.Manual = existing.Manual
	// The snapshot step records its own outcome (noteBackupRunSnapshot), so a settlement of a run
	// loaded earlier never rewinds it.
	run.SnapshotID, run.SnapshotName, run.SnapshotError = existing.SnapshotID, existing.SnapshotName, existing.SnapshotError
	// Preserve reserved kind (scheduled / run-now) across native settlement.
	if existing.Kind == protocol.BackupKindScheduled || existing.Kind == protocol.BackupKindPolicyRunNow {
		run.Kind = existing.Kind
	}
	if published && (point == nil || point.Valid() != nil || point.ID != run.RecoveryPointID || point.Path != run.PointPath ||
		point.RepositoryID != run.RepositoryID || point.ClusterID != run.ClusterID || point.SourceKey() != backupRunSourceKey(run)) {
		return nil, errors.New("successful backup settlement requires the published point")
	}
	var due *protocol.BackupRun
	if published && membership.MasterHostID == s.State.HostID {
		due = &run
	}
	if err := saveClusterBackupRun(s, run); err != nil {
		return nil, err
	}
	if run.AppID != "" && (run.Status != "pending" || run.Stage == "publication") {
		appsWake() // the next pass ends the application's hold
	}
	if membership.MasterHostID != s.State.HostID && run.Status != existing.Status {
		// The master's history learns a member's run from its inventory: send it now, so a VM
		// whose backup or restore just finished is not still held there as in progress.
		requestClusterVMInventory(s)
	}
	if membership.MasterHostID == s.State.HostID {
		if published && run.Status != existing.Status {
			driveUpkeepStarted.Delete(backupRepoKey{s.dir, run.RepositoryID})
		}
		if published && (run.HostID == "" || run.HostID == s.State.HostID) {
			// A member's publication is evidence of its own access, not the master's.
			noteBackupRepositoryOnline(s, run.RepositoryID)
		} else if run.Status != existing.Status && (run.Status == "failed" || run.Status == "needs_attention") {
			requestBackupHealthPass(s)
		}
	}
	return due, nil
}

// clusterBackupRetentionMu runs one retention pass or orphan cleanup at a time, so none
// ranks a listing while another is deleting from it.
var clusterBackupRetentionMu sync.Mutex

// clusterBackupPruning holds the points being deleted outside the cluster backup lock;
// a new capture of their source and protection changes wait for them. Guarded by
// clusterBackupAuthorityMu.
var clusterBackupPruning = map[string]string{} // point ID to source key, or "protect" while its marker changes

// pruneBackupRepository applies, for each settled run, its policy's retention to the points
// that policy created for the run's VM or application (its source key) in one repository,
// ranked by capture time, from one fresh, complete listing. A recovered VM's points from its
// former cluster rank under the policy that covers it now. Manual backups, other policies'
// points and other clusters' points are never counted or removed. A run's own point is never
// removed by its retention, even when the capturing host's clock was behind, but it never
// outranks a point captured after it. A point that cannot be removed is skipped so it never
// holds back the others. It returns each run's joined failures.
func pruneBackupRepository(parent context.Context, s *Store, repositoryID string, runs []protocol.BackupRun) map[string]error {
	clusterBackupRetentionMu.Lock()
	defer clusterBackupRetentionMu.Unlock()
	// Large merges can take hours. Bound inactivity instead of elapsed time.
	id := ".retention-" + repositoryID
	ctx, release := withBackupProgress(parent, id)
	defer release()
	ctx, stop := watchBackupStall(ctx, id, time.Now())
	defer stop()
	backend, listing, err := listForRetention(ctx, s, repositoryID)
	failed := map[string]error{}
	for _, run := range runs {
		runErr := err
		if runErr == nil {
			runErr = pruneListedSource(ctx, s, backend, listing, run)
		}
		if runErr != nil {
			failed[run.OperationID] = runErr
		}
	}
	return failed
}

func listForRetention(ctx context.Context, s *Store, repositoryID string) (backupRepositoryStorage, backupListing, error) {
	if err := masterBackupCluster(s, s.State.ClusterID); err != nil {
		return nil, backupListing{}, err
	}
	listing, err := s.refreshBackupListing(ctx, repositoryID)
	if err != nil {
		return nil, listing, err
	}
	if listing.Incomplete {
		return nil, listing, errBackupListingIncomplete
	}
	repo, err := GetClusterBackupRepository(s, repositoryID)
	if err != nil {
		return nil, listing, err
	}
	backend, err := openBackupRepositoryStorage(s, repo)
	return backend, listing, err
}

func pruneListedSource(ctx context.Context, s *Store, backend backupRepositoryStorage, listing backupListing, run protocol.BackupRun) error {
	var eligible []protocol.BackupRecoveryPoint
	for _, point := range listing.Points {
		// A point that cannot be restored is never a kept generation; the operator deletes it.
		if point.Own && point.SourceKey() == backupRunSourceKey(run) && !point.Missing && point.Unrestorable == "" && point.PolicyID != "" && run.PolicyID != "" &&
			(point.PolicyID == run.PolicyID || point.ClusterID != s.State.ClusterID) {
			eligible = append(eligible, point)
		}
	}
	// A restore may still be copying any ancestor of the named point.
	inUse := s.pointsInUse()
	if len(inUse) != 0 {
		parents := make(map[string]string, len(eligible))
		for _, point := range eligible {
			parents[point.ID] = point.Chain.ParentID
		}
		for id := range inUse {
			for parent := parents[id]; parent != "" && !inUse[parent]; parent = parents[parent] {
				inUse[parent] = true
			}
		}
	}
	_, prune := protocol.RetentionEligiblePrune(eligible, backupRunSourceKey(run), *run.Retention, time.Now().UTC(), inUse)
	prune = slices.DeleteFunc(prune, func(point protocol.BackupRecoveryPoint) bool { return point.ID == run.RecoveryPointID })
	if len(prune) == 0 {
		return nil
	}
	var failed []error
	// Consolidate every kept child at a retention boundary, including branches
	// separated by protected points. A failed merge leaves its parent pinned.
	// On Drive a merge would download and upload whole disks. There an expired backup stays until none
	// is built on it, and the monthly full (driveFullDue) ends the chain.
	_, drive := backend.(gdriveBackupStorage)
	expiring := make(map[string]bool, len(prune))
	for _, point := range prune {
		expiring[point.Path] = true
	}
	parentPath := func(point protocol.BackupRecoveryPoint) string {
		return path.Join(path.Dir(point.Path), point.Chain.ParentID)
	}
	children := map[string]int{}
	for _, point := range listing.Points {
		if point.Chain.ParentID != "" {
			children[parentPath(point)]++
		}
	}
	bases := map[string]string{}
	for _, point := range eligible {
		if drive || point.ClusterID != s.State.ClusterID || point.Chain.ParentID == "" || expiring[point.Path] || !expiring[parentPath(point)] {
			continue
		}
		digest, err := rollBackupBase(ctx, s, backend, point)
		if err != nil {
			failed = append(failed, fmt.Errorf("consolidate backup %s: %w", point.ID, err))
			continue
		}
		bases[path.Join(point.Path, point.ManifestSHA256, point.ID)] = digest
	}
	for len(prune) > 0 {
		retry := prune[:0]
		for _, point := range prune {
			if err := ctx.Err(); err != nil {
				return errors.Join(append(failed, err)...)
			}
			if drive && children[point.Path] > 0 {
				retry = append(retry, point) // each delete reads the whole Drive, so none that must fail is tried
				continue
			}
			err := deleteBackupWithBases(ctx, s, backend, point, false, bases)
			if err == nil {
				children[parentPath(point)]--
			}
			if errors.Is(err, errBackupHasDependent) {
				retry = append(retry, point)
			} else if err != nil && !errors.Is(err, errBackupPointBusy) {
				failed = append(failed, fmt.Errorf("backup %s: %w", point.ID, err))
			}
		}
		if len(retry) == len(prune) {
			break
		}
		prune = retry
	}
	if len(bases) > 0 {
		if _, err := s.listBackupRepository(ctx, backend, run.RepositoryID); err != nil {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

// errBackupPointBusy skips a point that is protected, in use, or being deleted already.
var errBackupPointBusy = backupRefusal("the backup is protected or in use by an unfinished backup or restore")

// deleteListedPoint deletes a listed point. It refuses a protected point
// unless includeProtected, a point an unfinished run names or whose source an unfinished
// capture is backing up, and a point another point in its folder depends on. Repository I/O
// runs outside the authority lock; the point is held against a second delete meanwhile.
func deleteListedPoint(ctx context.Context, s *Store, backend backupRepositoryStorage, point protocol.BackupRecoveryPoint, includeProtected bool) error {
	return deleteBackupWithBases(ctx, s, backend, point, includeProtected, nil)
}

func deleteBackupWithBases(ctx context.Context, s *Store, backend backupRepositoryStorage, point protocol.BackupRecoveryPoint, includeProtected bool, bases map[string]string) error {
	err := func() error {
		clusterBackupAuthorityMu.Lock()
		defer clusterBackupAuthorityMu.Unlock()
		if err := masterBackupCluster(s, s.State.ClusterID); err != nil {
			return err
		}
		if err := requireClusterAuthorityWritable(s); err != nil {
			return err
		}
		runs, err := listClusterBackupRuns(s)
		if err != nil {
			return err
		}
		if point.Protected && !includeProtected || backupPointsInUse(runs)[point.ID] || clusterBackupPruning[point.ID] != "" {
			return errBackupPointBusy
		}
		for _, run := range runs {
			if run.RepositoryID != point.RepositoryID {
				continue
			}
			if len(bases) > 0 && restoreBackupCommand(run.Kind) && (run.Status == "pending" || run.Status == "needs_attention") &&
				path.Dir(run.PointPath) == path.Dir(point.Path) {
				return errBackupPointBusy
			}
			sameSource := backupRunSourceKey(run) == point.SourceKey()
			if run.Status == "pending" && sameSource ||
				run.Status == "needs_attention" && run.Stage == "publication" && sameSource &&
					point.SourceVMID != "" && run.PolicyID == point.PolicyID &&
					path.Dir(run.PointPath) == path.Dir(point.Path) {
				return errBackupPointBusy
			}
		}
		clusterBackupPruning[point.ID] = point.SourceKey()
		return nil
	}()
	if err != nil {
		return err
	}
	defer func() {
		clusterBackupAuthorityMu.Lock()
		delete(clusterBackupPruning, point.ID)
		clusterBackupAuthorityMu.Unlock()
	}()
	// Share one Drive listing across the checks and deletion. It must start after
	// reserving this point, even if the caller already had a session.
	if drive, ok := backend.(gdriveBackupStorage); ok {
		backend, err = drive.fresh(ctx)
		if err != nil {
			return err
		}
	}
	// The stored point must still be the listed one: protection is read from the repository.
	if protected, err := backupPointProtected(ctx, backend, point.Path); err != nil {
		return err
	} else if protected && !includeProtected {
		return errBackupPointBusy
	}
	if _, digest, _, err := statListedPoint(ctx, backend, point.Path); err == nil && digest != point.ManifestSHA256 {
		return backupRefusal("the backup changed since it was listed; refresh the repository and try again")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := checkBackupPointDependents(ctx, backend, point, bases); err != nil {
		return err
	}
	if err := backend.Delete(ctx, point.Path); err != nil {
		return err
	}
	dropListedPoint(s, point.RepositoryID, point.Path)
	driveUpkeepStarted.Delete(backupRepoKey{s.dir, point.RepositoryID})
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	return markBackupPointDeleted(s, point.RepositoryID, point.Path)
}

// noteBackupRetention records on the settled run that retention left expired points
// behind, once, or that it did not after all. The next settlement for the VM tries them again.
func noteBackupRetention(s *Store, operationID string, pruneErr error) {
	note := ""
	if pruneErr != nil {
		note = "retention could not remove every expired backup: " + pruneErr.Error()
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	run, err := loadClusterBackupRun(s, operationID)
	if err == nil && run.Error == note {
		return
	}
	if pruneErr != nil {
		log.Printf("backup retention for %s left expired backups: %v", operationID, pruneErr)
	}
	if err != nil || run.Status != "succeeded" || requireClusterAuthorityWritable(s) != nil {
		return
	}
	run.Error = note
	run.UpdatedAt = time.Now().UTC()
	if err := saveClusterBackupRun(s, run); err != nil {
		log.Printf("backup retention note for %s was not saved: %v", operationID, err)
	}
}

func backupIntentSHA256(command protocol.Command) (string, error) {
	payload := struct {
		Kind           string                              `json:"kind"`
		VMID           string                              `json:"vm_id,omitempty"`
		Backup         *protocol.BackupNowRequest          `json:"backup,omitempty"`
		Restore        *protocol.RestoreAsNewRequest       `json:"restore,omitempty"`
		RestoreReplace *protocol.RestoreReplaceRequest     `json:"restore_replace,omitempty"`
		AppBackup      *protocol.AppBackupNowRequest       `json:"app_backup,omitempty"`
		AppReplace     *protocol.AppRestoreReplaceRequest  `json:"app_restore_replace,omitempty"`
		AppRecreate    *protocol.AppRestoreRecreateRequest `json:"app_restore_recreate,omitempty"`
	}{Kind: command.Kind, AppBackup: command.AppBackup, AppReplace: command.AppRestoreReplace, AppRecreate: command.AppRestoreRecreate}
	if command.VM != nil {
		payload.VMID = command.VM.ID
	}
	payload.Backup, payload.Restore = command.Backup, command.Restore
	payload.RestoreReplace = command.RestoreReplace
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
