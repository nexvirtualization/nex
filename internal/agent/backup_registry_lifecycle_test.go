// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestPreparedRegistrationCommitDoesNotProbeRepository(t *testing.T) {
	s := seedBackupMaster(t)
	requested := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", SiteName: "Site", Kind: protocol.BackupRepoKindNFS,
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}}
	prepared := requested
	prepared.MountPath = t.TempDir()
	prepared.Identity = &protocol.NFSStorageIdentity{Server: requested.Source.Server, Export: requested.Source.Export, FilesystemID: "test-nfs"}
	prepared.Health = protocol.BackupRepositoryHealth{Status: "offline", Error: "preparation probe failed", ObservedAt: time.Now().UTC()}
	prepared.Access = protocol.StorageAccess{Status: "failed", Error: "preparation probe failed", ObservedAt: prepared.Health.ObservedAt}
	previous := verifyBackupRepository
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error {
		t.Error("registration commit repeated repository I/O")
		return errors.New("unexpected probe")
	}
	t.Cleanup(func() { verifyBackupRepository = previous })
	response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &protocol.Command{OperationID: "register-1",
		Kind: "backup-repository-register", BackupRepository: &requested}, PreparedRepository: &prepared})
	if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" {
		t.Fatalf("prepared commit failed: %+v", response)
	}
	got, err := GetClusterBackupRepository(s, requested.ID)
	if err != nil || got.Health.Status != "offline" || got.Health.Error != prepared.Health.Error || !got.Health.ObservedAt.Equal(prepared.Health.ObservedAt) {
		t.Fatalf("prepared health was lost or fabricated: %+v %v", got.Health, err)
	}
}

func TestRetainSnapshotPreservesActiveMemberCredential(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Cloud", Kind: protocol.BackupRepoKindS3,
		S3Source:       &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"},
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)}}
	repo.CredentialRef = peerTestBackupCredential(t, master, "credential-old", "register-old", "old-example-secret")
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	if failed := projectBackupCredentialToMembers(context.Background(), master, membership, repo); len(failed) != 0 {
		t.Fatal(failed)
	}
	backupSaveRepos(t, member, repo)
	stale := repo
	repo.CredentialRef = peerTestBackupCredential(t, master, "credential-new", "register-new", "new-example-secret")
	repo.UpdatedAt = time.Now().UTC()
	if failed := projectBackupCredentialToMembers(context.Background(), master, membership, repo); len(failed) != 0 {
		t.Fatal(failed)
	}
	clusterBackupAuthorityMu.Lock()
	err = adoptPeerBackupRepository(member, BackupRequest{}, repo, repo)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	peer := clusterConfirmationPeers(membership, master.State.HostID)[0]
	if err := postPeerBackupRoute(context.Background(), master, peer, "/retain", peerRetainRepositories{Repositories: []protocol.BackupRepository{stale}}); err != nil {
		t.Fatal(err)
	}
	if got, err := localBackupCredential(member, repo); err != nil || got.Credentials.Secret != "new-example-secret" {
		t.Fatalf("stale sweep retired active adopted credential: %v", err)
	}
	if got, err := GetClusterBackupRepository(member, repo.ID); err != nil || got.CredentialRef != repo.CredentialRef {
		t.Fatalf("stale sweep removed adoption: %+v %v", got, err)
	}
}

func TestSMBPreparationFreezeRefusesCommitAndRestoresPriorMount(t *testing.T) {
	s := seedBackupMaster(t)
	oldRef := readableRemoteCredential(t, s, protocol.BackupRepoKindSMB3)
	previous := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Share", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
		SMBIdentity:   &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)},
		CredentialRef: oldRef, MountPath: t.TempDir()}
	backupSaveRepos(t, s, previous)
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{RequestID: "credential-new", RegistrationRequestID: "backup-credential:smb3:register-new",
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: previous.ID, ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "new-example-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	requested := previous
	requested.MountPath, requested.SMBIdentity, requested.CredentialRef, requested.SiteName = "", nil, receipt.Receipt, "Site"
	priorPrepare, priorVerify, priorRemove := prepareBackupRepositorySMBNative, verifyBackupRepository, removeBackupSMBCredentialNative
	t.Cleanup(func() {
		prepareBackupRepositorySMBNative, verifyBackupRepository, removeBackupSMBCredentialNative = priorPrepare, priorVerify, priorRemove
	})
	started, release := make(chan struct{}), make(chan struct{})
	activeRef := previous.CredentialRef
	prepareBackupRepositorySMBNative = func(_ context.Context, repo protocol.BackupRepository, credentials protocol.StorageCredentials) (protocol.BackupRepository, error) {
		if repo.CredentialRef == requested.CredentialRef {
			close(started)
			<-release
		}
		activeRef = repo.CredentialRef
		repo.MountPath, repo.SMBIdentity = previous.MountPath, previous.SMBIdentity
		return repo, nil
	}
	verifyBackupRepository = func(context.Context, protocol.BackupRepository) error { return nil }
	removed := ""
	removeBackupSMBCredentialNative = func(reference string) error {
		removed = reference
		return nil
	}
	done := make(chan BackupResponse, 1)
	go func() {
		prepared, err := prepareBackupRepositoryForRegistration(context.Background(), s, requested, "register-new", previous.ID, nil)
		done <- BackupResponse{Repository: &prepared, Err: err}
	}()
	<-started
	clusterBackupAuthorityMu.Lock()
	state, err := loadClusterPeer(s)
	if err == nil {
		state.Transfer = &clusterTransferRecord{Frozen: true}
		err = saveClusterPeer(s, state)
	}
	clusterBackupAuthorityMu.Unlock()
	close(release)
	completion := <-done
	if err != nil || completion.Err != nil {
		t.Fatalf("freeze/preparation failed: %v %v", err, completion.Err)
	}
	request := BackupRequest{Command: &protocol.Command{OperationID: "register-new", Kind: "backup-repository-register",
		BackupRepository: &requested, ReplaceRepository: previous.ID}, PreparedRepository: completion.Repository, PreviousRepository: &previous}
	if response := acceptBackupRequest(context.Background(), s, request); response.Err == nil {
		t.Fatalf("frozen master committed prepared replacement: %+v", response)
	}
	if err := rollbackBackupRepositoryRegistration(context.Background(), s, request); err != nil {
		t.Fatal(err)
	}
	if activeRef != oldRef || removed != requested.CredentialRef {
		t.Fatalf("rollback did not restore prior mount/remove replacement plaintext: active=%s removed=%s", activeRef, removed)
	}
	got, err := GetClusterBackupRepository(s, previous.ID)
	if err != nil || !sameBackupRepositoryRegistration(got, previous) {
		t.Fatalf("frozen registration changed durable row: %+v %v", got, err)
	}
	if _, err := localBackupCredential(s, previous); err != nil {
		t.Fatalf("rollback retired active prior credential: %v", err)
	}
}

func TestSMBRegistrationRollbackUncertaintyRetainsCredentials(t *testing.T) {
	for _, scenario := range []struct {
		name          string
		uncertain     bool
		commitFailure bool
	}{
		{name: "native-definite-rollback"},
		{name: "native-uncertain-rollback", uncertain: true},
		{name: "commit-definite-rollback", commitFailure: true},
		{name: "commit-uncertain-rollback", commitFailure: true, uncertain: true},
	} {
		uncertain := scenario.uncertain
		wantStatus := "failed"
		if uncertain {
			wantStatus = "needs_attention"
		}
		t.Run(scenario.name, func(t *testing.T) {
			s := seedBackupMaster(t)
			oldRef := readableRemoteCredential(t, s, protocol.BackupRepoKindSMB3)
			previous := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Share", Kind: protocol.BackupRepoKindSMB3,
				SMBSource: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
				SMBIdentity: &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups",
					MarkerID: strings.Repeat("a", 32)}, CredentialRef: oldRef, MountPath: t.TempDir()}
			backupSaveRepos(t, s, previous)
			receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
				Offer: protocol.StorageCredentialOffer{RequestID: "credential-new", RegistrationRequestID: "backup-credential:smb3:register-new",
					ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: previous.ID, ExpiresAt: time.Now().Add(time.Minute)},
				Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "new-example-secret"},
			})
			if err != nil {
				t.Fatal(err)
			}
			requested := previous
			requested.MountPath, requested.SMBIdentity, requested.CredentialRef, requested.SiteName = "", nil, receipt.Receipt, "Site"
			cmd := protocol.Command{OperationID: "register-new", Kind: "backup-repository-register",
				BackupRepository: &requested, ReplaceRepository: previous.ID}
			if err := applyResponse(s, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
				t.Fatal(err)
			}
			priorPrepare, priorRemove := prepareBackupRepositorySMBNative, removeBackupSMBCredentialNative
			defer func() {
				prepareBackupRepositorySMBNative, removeBackupSMBCredentialNative = priorPrepare, priorRemove
			}()
			activeRef := oldRef
			prepareBackupRepositorySMBNative = func(_ context.Context, repo protocol.BackupRepository, _ protocol.StorageCredentials) (protocol.BackupRepository, error) {
				if scenario.commitFailure && repo.CredentialRef == requested.CredentialRef {
					peer, err := loadClusterPeer(s)
					if err != nil {
						return protocol.BackupRepository{}, err
					}
					peer.Transfer = &clusterTransferRecord{Frozen: true}
					if err := saveClusterPeer(s, peer); err != nil {
						return protocol.BackupRepository{}, err
					}
					activeRef = repo.CredentialRef
					repo.MountPath, repo.SMBIdentity = previous.MountPath, previous.SMBIdentity
					return repo, nil
				}
				if scenario.commitFailure && !uncertain {
					activeRef = repo.CredentialRef
					return repo, nil
				}
				err := errors.New("native mount rollback failed")
				if uncertain {
					err = errors.Join(err, vmhost.ErrStorageRollbackUncertain)
				}
				return protocol.BackupRepository{}, err
			}
			removed := ""
			removeBackupSMBCredentialNative = func(reference string) error {
				removed = reference
				return nil
			}
			response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
			if response.Result == nil || response.Result.Status != wantStatus {
				t.Fatalf("registration outcome lost rollback certainty: %+v", response)
			}
			if scenario.commitFailure {
				if !uncertain && activeRef != oldRef || uncertain && activeRef != requested.CredentialRef {
					t.Fatalf("rollback did not preserve observed mount outcome: active=%q", activeRef)
				}
				peer, err := loadClusterPeer(s)
				if err != nil {
					t.Fatal(err)
				}
				peer.Transfer = nil
				if err := saveClusterPeer(s, peer); err != nil {
					t.Fatal(err)
				}
				pending, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
				if err != nil {
					t.Fatal(err)
				}
				response = settleBackupMetadataResponse(s, cmd, pending, response)
			}
			if err := completeBackupMetadataRequest(s, cmd.OperationID, cmd, response, nil); err != nil {
				t.Fatal(err)
			}
			if entry := s.State.Journal[cmd.OperationID]; entry.Status != wantStatus {
				t.Fatalf("registration journal lost rollback certainty: %+v", entry)
			}
			metadata, err := loadClusterBackupMetadataReceipt(s, cmd.OperationID)
			if err != nil || metadata.Status != wantStatus {
				t.Fatalf("registration receipt lost rollback certainty: %+v %v", metadata, err)
			}
			listed, err := BackupCredentialReceipts(s)
			if err != nil {
				t.Fatal(err)
			}
			eligible := map[string]bool{}
			for _, receipt := range listed {
				eligible[receipt.Receipt] = receipt.RetireEligible
			}
			if eligible[oldRef] || eligible[receipt.Receipt] == uncertain {
				t.Fatalf("credential eligibility ignored rollback certainty: %+v", listed)
			}
			handled, retireErr := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID)
			if !handled || uncertain && retireErr == nil || !uncertain && retireErr != nil {
				t.Fatalf("replacement credential retirement ignored rollback certainty: handled=%v err=%v", handled, retireErr)
			}
			if uncertain && removed != "" || !uncertain && removed != receipt.Receipt {
				t.Fatalf("plaintext credential removal ignored rollback certainty: removed=%q", removed)
			}
			saved, err := GetClusterBackupRepository(s, previous.ID)
			if err != nil || !sameBackupRepositoryRegistration(saved, previous) {
				t.Fatalf("failed replacement changed registration: %+v %v", saved, err)
			}
			if _, err := localBackupCredential(s, previous); err != nil {
				t.Fatalf("prior credential was lost: %v", err)
			}
			if uncertain {
				if _, err := ResolveBackupCredentialForRegistration(s, requested, cmd.OperationID); err != nil {
					t.Fatalf("uncertain replacement credential was lost: %v", err)
				}
			}
		})
	}
}

func readableRemoteCredential(t *testing.T, s *Store, kind string) string {
	t.Helper()
	creds := protocol.StorageCredentials{Username: "example-user", Secret: "example-secret"}
	if kind == protocol.BackupRepoKindSFTP {
		creds = protocol.StorageCredentials{Username: "example-user", SSHPrivateKey: "example-key"}
	}
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{RequestID: "old", RegistrationRequestID: "backup-credential:" + kind + ":register-old",
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: creds,
	})
	if err != nil {
		t.Fatal(err)
	}
	return receipt.Receipt
}

func TestRemoteRepositoryReplacementPreservesRetainedPoints(t *testing.T) {
	for _, kind := range []string{protocol.BackupRepoKindS3, protocol.BackupRepoKindSFTP, protocol.BackupRepoKindGDrive} {
		for _, change := range []string{"source", "credential"} {
			t.Run(kind+"/"+change, func(t *testing.T) {
				s := seedBackupMaster(t)
				// A readable credential is kept; only an unreadable one may be replaced.
				existing := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: kind,
					CredentialRef: readableRemoteCredential(t, s, kind), RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)}}
				switch kind {
				case protocol.BackupRepoKindS3:
					existing.S3Source = &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups", Prefix: "old"}
				case protocol.BackupRepoKindSFTP:
					existing.SFTPSource = &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/old", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
				default:
					existing.GDriveSource = &protocol.BackupGDriveSource{AccountID: "account-1", FolderID: "folder-old", FolderName: "Nex Backups"}
				}
				backupSaveRepos(t, s, existing)
				requested := existing
				requested.RemoteIdentity, requested.SiteName = nil, "Site"
				if change == "credential" {
					requested.CredentialRef = "new-receipt"
				} else if kind == protocol.BackupRepoKindS3 {
					requested.S3Source = &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups", Prefix: "new"}
				} else if kind == protocol.BackupRepoKindGDrive {
					requested.GDriveSource = &protocol.BackupGDriveSource{AccountID: "account-1", FolderID: "folder-new", FolderName: "Nex Backups"}
				} else {
					requested.SFTPSource = &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/new", HostKeySHA256: existing.SFTPSource.HostKeySHA256}
				}
				prepared := requested
				prepared.RemoteIdentity = existing.RemoteIdentity
				if _, err := upsertClusterBackupRepositoryPrepared(s, requested, prepared, false, nil); !errors.Is(err, ErrBackupUnavailable) && !errors.Is(err, ErrBackupCredentialInUse) {
					t.Fatalf("same-ID replacement committed: %v", err)
				}
				saved, err := GetClusterBackupRepository(s, existing.ID)
				if err != nil || !reflect.DeepEqual(saved.S3Source, existing.S3Source) || !reflect.DeepEqual(saved.SFTPSource, existing.SFTPSource) || !reflect.DeepEqual(saved.GDriveSource, existing.GDriveSource) || saved.CredentialRef != existing.CredentialRef {
					t.Fatalf("durable destination changed: %+v, %v", saved, err)
				}
				if _, err := prepareBackupRepositoryForRegistration(context.Background(), s, requested, "register-new", "", nil); !errors.Is(err, ErrBackupUnavailable) && !errors.Is(err, ErrBackupCredentialInUse) {
					t.Fatalf("same-ID replacement reached remote preparation: %v", err)
				}
			})
		}
	}
}

func TestNFSRepositoryReplacementPreservesRetainedPoints(t *testing.T) {
	for _, change := range []string{"source", "filesystem"} {
		t.Run(change, func(t *testing.T) {
			s := seedBackupMaster(t)
			existing := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary",
				Kind: protocol.BackupRepoKindNFS, Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"},
				Identity:  &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/backups", FilesystemID: "fs-1"},
				MountPath: t.TempDir()}
			backupSaveRepos(t, s, existing)
			requested := existing
			requested.Identity, requested.MountPath, requested.SiteName = nil, "", "Site"
			if change == "source" {
				requested.Source.Server = "other.example.test"
				if _, err := prepareBackupRepositoryForRegistration(context.Background(), s, requested, "register-new", "", nil); !errors.Is(err, ErrBackupUnavailable) && !errors.Is(err, ErrBackupCredentialInUse) {
					t.Fatalf("source replacement reached mount preparation: %v", err)
				}
			} else {
				previous := prepareBackupRepositoryNative
				t.Cleanup(func() { prepareBackupRepositoryNative = previous })
				prepareBackupRepositoryNative = func(_ context.Context, got protocol.BackupRepository) (protocol.BackupRepository, error) {
					if !reflect.DeepEqual(got.Identity, existing.Identity) || got.MountPath != existing.MountPath {
						t.Fatal("re-registration did not pin the prior filesystem before mounting")
					}
					return protocol.BackupRepository{}, ErrBackupUnavailable
				}
				if _, err := prepareBackupRepositoryForRegistration(context.Background(), s, requested, "register-new", "", nil); !errors.Is(err, ErrBackupUnavailable) && !errors.Is(err, ErrBackupCredentialInUse) {
					t.Fatalf("changed filesystem reached mount preparation: %v", err)
				}
			}
			prepared := requested
			identity := *existing.Identity
			if change == "filesystem" {
				identity.FilesystemID = "fs-2"
			} else {
				identity.Server = requested.Source.Server
			}
			prepared.Identity, prepared.MountPath = &identity, existing.MountPath
			if _, err := upsertClusterBackupRepositoryPrepared(s, requested, prepared, false, nil); !errors.Is(err, ErrBackupUnavailable) {
				t.Fatalf("same-ID replacement committed: %v", err)
			}
			saved, err := GetClusterBackupRepository(s, existing.ID)
			if err != nil || !reflect.DeepEqual(saved.Source, existing.Source) || !reflect.DeepEqual(saved.Identity, existing.Identity) {
				t.Fatalf("durable destination changed: %+v, %v", saved, err)
			}
		})
	}
}

func TestPeerNFSAdoptionPinsMasterFilesystem(t *testing.T) {
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Primary", Kind: protocol.BackupRepoKindNFS,
		Source:   protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/backups"},
		Identity: &protocol.NFSStorageIdentity{Server: "nfs.example.test", Export: "/backups", FilesystemID: "nfs4:7f000001:801:1:2"}}
	peer := portablePeerRepository(repo)
	if !reflect.DeepEqual(peer.Identity, repo.Identity) || peer.MountPath != "" {
		t.Fatal("peer request lost the master's NFS identity")
	}
	previous := prepareBackupRepositoryNative
	t.Cleanup(func() { prepareBackupRepositoryNative = previous })
	prepareBackupRepositoryNative = func(_ context.Context, got protocol.BackupRepository) (protocol.BackupRepository, error) {
		if !reflect.DeepEqual(got.Identity, repo.Identity) {
			t.Fatal("member did not pin the master's filesystem before mounting")
		}
		return protocol.BackupRepository{}, ErrBackupUnavailable
	}
	if _, err := prepareBackupRepositoryForAdoption(context.Background(), nil, peer, nil); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatalf("member preparation did not fail closed: %v", err)
	}
	missing := peer
	missing.Identity = nil
	if _, err := prepareBackupRepositoryForAdoption(context.Background(), nil, missing, nil); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("member accepted missing master identity: %v", err)
	}
	changed := peer
	changed.Identity = &protocol.NFSStorageIdentity{Server: repo.Source.Server, Export: repo.Source.Export, FilesystemID: "nfs4:7f000001:801:1:3"}
	prepared := changed
	prepared.MountPath = "/mnt/repository"
	if preparedBackupRepositoryMatches(peer, prepared) {
		t.Fatal("member accepted a different filesystem identity")
	}
}

// A confirmed same-ID registration re-pins an SFTP host key and keeps the repository's
// identity and creation time.
func TestSFTPRegistrationReplacesPinOnlyWithConfirmation(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	existing := testPeerSFTPRepository(t, master)
	existing.CreatedAt = time.Now().Add(-time.Hour).UTC()
	backupSaveRepos(t, master, existing)
	requested := existing
	requested.RemoteIdentity, requested.SiteName = nil, "Site"
	requested.SFTPSource = &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}
	previous := prepareBackupRepositorySFTPNative
	t.Cleanup(func() { prepareBackupRepositorySFTPNative = previous })
	prepareBackupRepositorySFTPNative = func(_ context.Context, got protocol.BackupRepository, _ protocol.StorageCredentials) (protocol.BackupRepository, error) {
		got.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: sftpIdentity(got.SFTPSource, "backup")}
		return got, nil
	}
	ctx := context.Background()
	if _, err := prepareBackupRepositoryForRegistration(ctx, master, requested, "register-1", "", nil); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatalf("unconfirmed host-key change was not refused: %v", err)
	}
	if _, err := prepareBackupRepositoryForRegistration(ctx, master, requested, "register-1", "other-repo", nil); !errors.Is(err, ErrBackupInvalid) {
		t.Fatalf("wrong confirmation accepted: %v", err)
	}
	moved := requested
	moved.SFTPSource = &protocol.BackupSFTPSource{Host: "other.example.test", Root: "/backups", HostKeySHA256: requested.SFTPSource.HostKeySHA256}
	if _, err := prepareBackupRepositoryForRegistration(ctx, master, moved, "register-1", existing.ID, nil); !errors.Is(err, ErrBackupUnavailable) || !strings.Contains(err.Error(), "different destination") {
		t.Fatalf("replacement moved the destination without naming why: %v", err)
	}
	unknown := requested
	unknown.ID = "repo-unknown"
	if _, err := prepareBackupRepositoryForRegistration(ctx, master, unknown, "register-1", unknown.ID, nil); !errors.Is(err, ErrBackupRepoNotFound) {
		t.Fatalf("replacement of an unknown repository: %v", err)
	}
	prepared, err := prepareBackupRepositoryForRegistration(ctx, master, requested, "register-1", existing.ID, nil)
	if err != nil {
		t.Fatalf("confirmed replacement failed: %v", err)
	}
	if _, err := upsertClusterBackupRepositoryPrepared(master, requested, prepared, false, nil); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatalf("unconfirmed upsert accepted the new pin: %v", err)
	}
	saved, err := upsertClusterBackupRepositoryPrepared(master, requested, prepared, true, nil)
	if err != nil {
		t.Fatalf("confirmed upsert failed: %v", err)
	}
	if saved.LastHealthTransition != nil {
		t.Fatalf("first successful observation fabricated a recovery transition: %+v", saved.LastHealthTransition)
	}
	if saved.SFTPSource.HostKeySHA256 != requested.SFTPSource.HostKeySHA256 || saved.ID != existing.ID || !saved.CreatedAt.Equal(existing.CreatedAt) {
		t.Fatalf("saved repository lost its identity: %+v", saved)
	}
}

// The account and folder IDs identify a Drive repository. Its email and folder name are for display.
func TestDriveSourceIsPartOfRepositoryEquality(t *testing.T) {
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Drive", Kind: protocol.BackupRepoKindGDrive, CredentialRef: "credential-1",
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)},
		GDriveSource:   &protocol.BackupGDriveSource{AccountID: "account-1", AccountEmail: "account-1@example.com", FolderID: "folder-1", FolderName: "Nex Backups"}}
	for _, test := range []struct {
		name   string
		change func(*protocol.BackupGDriveSource)
		same   bool
	}{
		{"folder", func(s *protocol.BackupGDriveSource) { s.FolderID = "folder-2" }, false},
		{"account", func(s *protocol.BackupGDriveSource) { s.AccountID = "account-2" }, false},
		{"email", func(s *protocol.BackupGDriveSource) { s.AccountEmail = "renamed@example.com" }, true},
		{"folder name", func(s *protocol.BackupGDriveSource) { s.FolderName = "Renamed" }, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The fingerprint stays, so only the source can tell the two apart.
			other := repo
			source := *repo.GDriveSource
			test.change(&source)
			other.GDriveSource = &source
			for name, got := range map[string]bool{
				"samePeerRepository":              samePeerRepository(repo, other),
				"sameBackupProbeRepository":       sameBackupProbeRepository(repo, other),
				"preparedBackupRepositoryMatches": preparedBackupRepositoryMatches(repo, other),
				"backupReplacementError":          backupReplacementError(nil, repo, other, true) == nil,
			} {
				if got != test.same {
					t.Errorf("%s = %v, want %v", name, got, test.same)
				}
			}
			s := seedBackupMaster(t)
			backupSaveRepos(t, s, repo)
			observed := other
			observed.Health = protocol.BackupRepositoryHealth{Status: "online", ObservedAt: time.Now().UTC()}
			if err := saveClusterBackupRepositoryAccess(s, observed); (err == nil) != test.same {
				t.Errorf("saving an observation = %v", err)
			}
			clusterBackupAuthorityMu.Lock()
			err := adoptPeerBackupRepository(s, BackupRequest{}, other, other)
			clusterBackupAuthorityMu.Unlock()
			if (err == nil) != test.same {
				t.Errorf("adopting over the record = %v", err)
			}
		})
	}
}

func TestMemberRefusesACredentialForAnotherDriveFolder(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	repo := newDriveTestRepository(t, master, "Site").repo
	projection, err := exportPeerBackupCredential(master, repo, member.State.HostID)
	if err != nil {
		t.Fatal(err)
	}
	record := func(change func(*protocol.BackupGDriveSource)) {
		held := repo
		source := *repo.GDriveSource
		change(&source)
		held.GDriveSource = &source
		backupSaveRepos(t, member, held)
	}
	record(func(s *protocol.BackupGDriveSource) { s.FolderID = "folder-other" })
	if err := importPeerBackupCredential(member, projection); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("credential for another folder = %v", err)
	}
	record(func(s *protocol.BackupGDriveSource) { s.FolderName = "Renamed" })
	if err := importPeerBackupCredential(member, projection); err != nil {
		t.Fatalf("credential for a renamed folder = %v", err)
	}
}

// Register, sign in again, adopt on a member, promote it and forget, all on one Drive folder.
func TestDriveRepositoryLifecycle(t *testing.T) {
	ctx := t.Context()
	lab := promotionLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	checkStorageWithoutRun(t, lab.hosts...)
	startBackupForgetOwner(t, member)
	r := newDriveTestRepository(t, master, "Site")
	credentials, err := ResolveBackupCredential(master, r.repo)
	if err != nil {
		t.Fatal(err)
	}
	backupSaveRepos(t, master) // the credential is stored, the repository is not registered yet
	signIn := func(name string) string {
		return backupTestCredHandoff(t, master, "credential-"+name, "backup-credential:gdrive:register-"+name, "repo-1", credentials)
	}
	register := func(operationID, credential, replace string, change func(*protocol.BackupGDriveSource)) BackupResponse {
		requested := r.repo
		source := *r.repo.GDriveSource
		change(&source)
		requested.GDriveSource, requested.RemoteIdentity, requested.CredentialRef = &source, nil, credential
		cmd := protocol.Command{OperationID: operationID, Kind: "backup-repository-register", BackupRepository: &requested, ReplaceRepository: replace}
		if err := applyResponse(master, protocol.ReportResponse{Commands: []protocol.Command{cmd}}); err != nil {
			t.Fatal(err)
		}
		response := acceptBackupRequest(ctx, master, BackupRequest{Command: &cmd})
		if err := completeBackupMetadataRequest(master, operationID, cmd, response, nil); err != nil {
			t.Fatal(err)
		}
		return response
	}
	status := func(response BackupResponse) string {
		if response.Result == nil {
			return "refused"
		}
		return response.Result.Status
	}
	same := func(*protocol.BackupGDriveSource) {}
	eligible := func(reference string) bool {
		receipts, err := BackupCredentialReceipts(master)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(receipts, func(receipt protocol.StorageCredentialReceipt) bool { return receipt.Receipt == reference })
		return i >= 0 && receipts[i].RetireEligible
	}

	// A folder that is not there fails the registration, and its credential may be erased.
	if response := register("register-1", r.repo.CredentialRef, "", func(s *protocol.BackupGDriveSource) { s.FolderID = "folder-missing" }); status(response) == "succeeded" ||
		strings.Contains(responseText(response), "folder-missing") || strings.Contains(responseText(response), "account-1") {
		t.Fatalf("registered a missing folder: %+v", response)
	}
	if !eligible(r.repo.CredentialRef) {
		t.Fatal("the credential of the failed registration cannot be erased")
	}

	first := signIn("2")
	if response := register("register-2", first, "", same); status(response) != "succeeded" {
		t.Fatalf("register: %+v", response)
	}
	saved, err := GetClusterBackupRepository(master, "repo-1")
	if err != nil || saved.CredentialRef != first || !reflect.DeepEqual(saved.RemoteIdentity, r.repo.RemoteIdentity) ||
		!reflect.DeepEqual(saved.GDriveSource, r.repo.GDriveSource) || saved.Health.Status != "online" || !saved.Access.Writable {
		t.Fatalf("registered as %+v, %v", saved, err)
	}

	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	reach := func() {
		t.Helper()
		if saved, err = GetClusterBackupRepository(master, "repo-1"); err != nil {
			t.Fatal(err)
		}
		if failed := projectBackupCredentialToMembers(ctx, master, membership, saved); len(failed) != 0 {
			t.Fatal(failed)
		}
		if access := probePeerBackupRepository(ctx, member, saved); !access.Writable || access.Error != "" {
			t.Fatalf("member access: %+v", access)
		}
		adopted, err := GetClusterBackupRepository(member, "repo-1")
		if err != nil || !samePeerRepository(adopted, saved) || !reflect.DeepEqual(adopted.GDriveSource, saved.GDriveSource) {
			t.Fatalf("member adopted %+v, %v", adopted.GDriveSource, err)
		}
	}
	reach()

	// Signing in again brings a new credential, and a new email where the account has one.
	second := signIn("3")
	if response := register("register-3", second, "", same); status(response) == "succeeded" {
		t.Fatal("a readable credential was replaced without confirmation")
	}
	third := signIn("4")
	if response := register("register-4", third, "repo-1", func(s *protocol.BackupGDriveSource) { s.FolderID = "folder-other" }); status(response) == "succeeded" ||
		!strings.Contains(responseText(response), "different destination") {
		t.Fatalf("a confirmed replacement moved the folder: %+v", response)
	}
	fourth := signIn("5")
	r.fake.inject(&fakeDriveFault{on: "about", times: 1, status: 200,
		body: `{"user":{"permissionId":"account-1","emailAddress":"renamed@example.com"}}`})
	if response := register("register-5", fourth, "repo-1", same); status(response) != "succeeded" {
		t.Fatalf("sign in again: %+v", response)
	}
	reach()
	if saved.CredentialRef != fourth || saved.GDriveSource.AccountEmail != "renamed@example.com" {
		t.Fatalf("after signing in again: %+v", saved)
	}
	// Only the email changed: the member's record follows.
	display := saved
	source := *saved.GDriveSource
	source.AccountEmail = "account-1@example.com"
	display.GDriveSource = &source
	backupSaveRepos(t, master, display)
	reach()

	// The member becomes the master while the Drive takes no uploads.
	pushReplicas(t, master)
	driveUploadLimits.Store("account-1", driveEnv.now().Add(time.Hour))
	before := peerState(t, master).Membership
	lab.powerOff("master-1")
	if result := ExecuteClusterPromotion(ctx, member, promoteCommand("op-drive-promote", "member-1")); result.Status != "succeeded" {
		t.Fatalf("promotion: %+v", result)
	}
	requirePromoted(t, lab, member, before)
	promoted, err := GetClusterBackupRepository(member, "repo-1")
	if err != nil || promoted.Access.Status == "failed" || !samePeerRepository(promoted, saved) {
		t.Fatalf("the new master holds %+v, %v", promoted, err)
	}
	if backend, err := openBackupRepositoryStorage(member, promoted); err != nil {
		t.Fatal(err)
	} else if _, err := backend.List(ctx, ""); err != nil {
		t.Fatalf("the new master cannot read the repository: %v", err)
	}
	driveUploadLimits.Clear()
	setMemberStatus(t, member, "master-1", "ejected") // a host that is off would hold the removal up
	if err := forgetClusterBackupRepository(ctx, member, protocol.ForgetRepositoryRequest{RepositoryID: "repo-1", Confirmation: "Drive"}); err != nil {
		t.Fatalf("forget: %v", err)
	}
	if _, err := GetClusterBackupRepository(member, "repo-1"); !errors.Is(err, ErrBackupRepoNotFound) {
		t.Fatalf("the repository is still registered: %v", err)
	}
	if _, err := localBackupCredential(member, promoted); err == nil {
		t.Fatal("the forgotten repository's credential is still stored")
	}
}

func responseText(response BackupResponse) string {
	text := ""
	if response.Err != nil {
		text = response.Err.Error()
	}
	if response.Result != nil {
		text += response.Result.Error
	}
	return text
}
