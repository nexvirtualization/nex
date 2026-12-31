// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/nexvirtualization/nex/internal/protocol"
)

// The fake HTTPS server tests the API contract. Durability and fencing require real S3.
func testPeerS3Repository(t *testing.T, master *Store) protocol.BackupRepository {
	repo, _ := testPeerS3RepositoryWithFake(t, master)
	return repo
}

func testPeerS3RepositoryWithFake(t *testing.T, master *Store) (protocol.BackupRepository, *fakeS3) {
	t.Helper()
	fake := &fakeS3{objects: map[string][]byte{}}
	server := httptest.NewTLSServer(fake)
	t.Cleanup(server.Close)
	setAgentSeam(t, &newBackupS3Client, func(options s3.Options) *s3.Client {
		options.HTTPClient = server.Client()
		return s3.New(options)
	})
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Backup",
		Kind: protocol.BackupRepoKindS3, S3Source: &protocol.BackupS3Source{Endpoint: server.URL, Bucket: "backups", Prefix: "cluster-1"}}
	repo.CredentialRef = peerTestBackupCredential(t, master, "credential-s3", "register-s3", "private-example-secret")
	prepared, err := prepareS3BackupRepository(context.Background(), master, repo,
		protocol.StorageCredentials{Username: "example-key", Secret: "private-example-secret"})
	if err != nil {
		t.Fatal(err)
	}
	return prepared, fake
}

func testPeerSMBRepository(t *testing.T, master *Store) protocol.BackupRepository {
	t.Helper()
	receipt := backupTestCredHandoff(t, master, "smb-credential-1", "backup-credential:smb3:register-1", "repo-1",
		protocol.StorageCredentials{Username: "backup", Secret: "private-example-secret"})
	return protocol.BackupRepository{ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindSMB3,
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups", Directory: "cluster-1"},
		SMBIdentity:   &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)},
		CredentialRef: receipt, MountPath: t.TempDir()}
}

func testPeerSFTPRepository(t *testing.T, master *Store) protocol.BackupRepository {
	t.Helper()
	receipt := backupTestCredHandoff(t, master, "sftp-credential-1", "backup-credential:sftp:register-1", "repo-1",
		protocol.StorageCredentials{Username: "backup", SSHPrivateKey: "private-example-key"})
	return protocol.BackupRepository{ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindSFTP,
		SFTPSource:     &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)}, CredentialRef: receipt}
}

func testPeerDriveRepository(t *testing.T, master *Store) protocol.BackupRepository {
	t.Helper()
	return newDriveTestRepository(t, master, "").repo
}

type peerPreflightKind struct {
	name          string
	capPath       string
	seedRepo      func(t *testing.T, master *Store) protocol.BackupRepository
	wireRepo      func(repo protocol.BackupRepository) protocol.BackupRepository
	stubNative    func(t *testing.T, repo protocol.BackupRepository) *int
	preflight     func(ctx context.Context, work pendingPeerBackup) error
	mismatchCases func(repo protocol.BackupRepository) ([]protocol.BackupRepository, []*protocol.SMBStorageIdentity)
	matches       func(repo, prepared protocol.BackupRepository) bool
}

func peerPreflightKinds() []peerPreflightKind {
	return []peerPreflightKind{
		{
			name:      "s3",
			capPath:   clusterBackupPeerPath + "/capability/s3",
			seedRepo:  testPeerS3Repository,
			wireRepo:  func(r protocol.BackupRepository) protocol.BackupRepository { return r },
			preflight: preflightPeerRemoteRepository,
			mismatchCases: func(repo protocol.BackupRepository) ([]protocol.BackupRepository, []*protocol.SMBStorageIdentity) {
				r1 := repo
				r1.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}
				r2 := repo
				r2.S3Source = &protocol.BackupS3Source{Endpoint: repo.S3Source.Endpoint, Bucket: "other-bucket", Prefix: repo.S3Source.Prefix}
				r3 := repo
				r3.CredentialRef = "other-receipt"
				return []protocol.BackupRepository{r1, r2, r3}, []*protocol.SMBStorageIdentity{nil, nil, nil}
			},
			matches: preparedBackupRepositoryMatches,
		},
		{
			name:     "smb3",
			capPath:  clusterBackupPeerPath + "/capability/smb3",
			seedRepo: testPeerSMBRepository,
			wireRepo: portablePeerRepository,
			stubNative: func(t *testing.T, repo protocol.BackupRepository) *int {
				calls := 0
				setAgentSeam(t, &prepareBackupRepositorySMBNative, func(_ context.Context, got protocol.BackupRepository, credentials protocol.StorageCredentials) (protocol.BackupRepository, error) {
					calls++
					if got.ID != repo.ID || credentials.Username != "backup" || credentials.Secret != "private-example-secret" {
						t.Fatalf("wrong member SMB prepare scope: %+v %+v", got, credentials)
					}
					got.MountPath = t.TempDir()
					got.SMBIdentity = repo.SMBIdentity
					return got, nil
				})
				return &calls
			},
			preflight: preflightPeerSMBRepository,
			mismatchCases: func(repo protocol.BackupRepository) ([]protocol.BackupRepository, []*protocol.SMBStorageIdentity) {
				wrong := *repo.SMBIdentity
				wrong.MarkerID = strings.Repeat("b", 32)
				return []protocol.BackupRepository{portablePeerRepository(repo)}, []*protocol.SMBStorageIdentity{&wrong}
			},
			matches: func(repo, prepared protocol.BackupRepository) bool {
				return samePeerSMBIdentity(prepared.SMBIdentity, repo.SMBIdentity)
			},
		},
		{
			name:     "sftp",
			capPath:  clusterBackupPeerPath + "/capability/sftp",
			seedRepo: testPeerSFTPRepository,
			wireRepo: func(r protocol.BackupRepository) protocol.BackupRepository { return r },
			stubNative: func(t *testing.T, repo protocol.BackupRepository) *int {
				calls := 0
				setAgentSeam(t, &prepareBackupRepositorySFTPNative, func(_ context.Context, got protocol.BackupRepository, credentials protocol.StorageCredentials) (protocol.BackupRepository, error) {
					calls++
					if got.ID != repo.ID || credentials.Username != "backup" || credentials.SSHPrivateKey != "private-example-key" {
						t.Fatal("wrong member SFTP credential scope")
					}
					got.RemoteIdentity = repo.RemoteIdentity
					return got, nil
				})
				return &calls
			},
			preflight: preflightPeerRemoteRepository,
			mismatchCases: func(repo protocol.BackupRepository) ([]protocol.BackupRepository, []*protocol.SMBStorageIdentity) {
				wrong := repo
				wrong.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}
				return []protocol.BackupRepository{wrong}, []*protocol.SMBStorageIdentity{nil}
			},
			matches: preparedBackupRepositoryMatches,
		},
		{
			name:      "gdrive",
			capPath:   clusterBackupPeerPath + "/capability/remote",
			seedRepo:  testPeerDriveRepository,
			wireRepo:  func(r protocol.BackupRepository) protocol.BackupRepository { return r },
			preflight: preflightPeerRemoteRepository,
			mismatchCases: func(repo protocol.BackupRepository) ([]protocol.BackupRepository, []*protocol.SMBStorageIdentity) {
				otherIdentity := repo
				otherIdentity.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}
				otherFolder := repo
				source := *repo.GDriveSource
				source.FolderID = "folder-other"
				otherFolder.GDriveSource = &source
				otherCredential := repo
				otherCredential.CredentialRef = "other-receipt"
				return []protocol.BackupRepository{otherIdentity, otherFolder, otherCredential}, []*protocol.SMBStorageIdentity{nil, nil, nil}
			},
			matches: preparedBackupRepositoryMatches,
		},
	}
}

// One route prepares every remote kind; the S3 and SFTP routes of the previous release answer the same.
func TestPeerRemoteCapabilityRouteServesEveryRemoteKind(t *testing.T) {
	for _, kind := range peerPreflightKinds() {
		if kind.name == "smb3" {
			continue
		}
		t.Run(kind.name, func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			repo := kind.seedRepo(t, master)
			projection, err := exportPeerBackupCredential(master, repo, member.State.HostID)
			if err != nil || importPeerBackupCredential(member, projection) != nil {
				t.Fatalf("private projection: %v", err)
			}
			if kind.stubNative != nil {
				kind.stubNative(t, repo)
			}
			membership, err := Membership(master)
			if err != nil {
				t.Fatal(err)
			}
			peer, _ := clusterMemberByID(membership, member.State.HostID)
			client, err := clusterTransferClient(master, peer.PeerOrigin, peer.HostID)
			if err != nil {
				t.Fatal(err)
			}
			post := func(route string, body any) *http.Response {
				raw, err := json.Marshal(body)
				if err != nil {
					t.Fatal(err)
				}
				response, err := client.Post(strings.TrimRight(peer.PeerOrigin, "/")+route, "application/json", bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { response.Body.Close() })
				return response
			}
			for _, route := range []string{clusterBackupPeerPath + "/capability/remote", kind.capPath} {
				response := post(route, repo)
				var reply peerRemoteCapabilityResponse
				if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&reply) != nil ||
					reply.CredentialRef != repo.CredentialRef || reply.Fingerprint != repo.RemoteIdentity.Fingerprint {
					t.Fatalf("%s: status %d, %+v", route, response.StatusCode, reply)
				}
			}
			unidentified := repo
			unidentified.RemoteIdentity = nil
			if response := post(clusterBackupPeerPath+"/capability/remote", unidentified); response.StatusCode != http.StatusBadRequest {
				t.Fatalf("a repository without an identity: status %d", response.StatusCode)
			}
			share := testPeerSMBRepository(t, seedBackupMaster(t))
			if response := post(clusterBackupPeerPath+"/capability/remote", portablePeerRepository(share)); response.StatusCode != http.StatusBadRequest {
				t.Fatalf("an SMB repository: status %d", response.StatusCode)
			}
		})
	}
}

func TestPeerPreflightRequiresPrivateReceiptExactIdentity(t *testing.T) {
	for _, kind := range peerPreflightKinds() {
		t.Run(kind.name, func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			repo := kind.seedRepo(t, master)
			wire := kind.wireRepo(repo)
			if _, err := preparePeerRepository(context.Background(), member, wire, repo.SMBIdentity); err == nil {
				t.Fatalf("member prepared %s without private receipt", kind.name)
			}
			projection, err := exportPeerBackupCredential(master, repo, member.State.HostID)
			if err != nil || importPeerBackupCredential(member, projection) != nil {
				t.Fatalf("private projection: %v", err)
			}
			if kind.stubNative != nil {
				kind.stubNative(t, repo)
			}
			prepared, err := preparePeerRepository(context.Background(), member, wire, repo.SMBIdentity)
			if err != nil || !kind.matches(repo, prepared) {
				t.Fatalf("member %s capability: %+v, %v", kind.name, prepared, err)
			}
			backupSaveRepos(t, member, prepared)
			badRepos, badSMBs := kind.mismatchCases(repo)
			for i := range badRepos {
				if _, err := preparePeerRepository(context.Background(), member, badRepos[i], badSMBs[i]); !errors.Is(err, ErrBackupConflict) {
					t.Fatalf("%s mismatch case %d accepted: %v", kind.name, i, err)
				}
			}
		})
	}
}

func TestPeerPreflightAuthenticatedLostReplyRetryAndFencedMaster(t *testing.T) {
	for _, kind := range peerPreflightKinds() {
		t.Run(kind.name, func(t *testing.T) {
			lab := newTransferLab(t, 1)
			master, member := lab.host("master-1"), lab.host("member-1")
			repo := kind.seedRepo(t, master)
			backupSaveRepos(t, master, repo)
			membership, err := Membership(master)
			if err != nil {
				t.Fatal(err)
			}
			peer, ok := clusterMemberByID(membership, member.State.HostID)
			if !ok {
				t.Fatal("member missing")
			}
			if err := deliverPeerBackupCredential(context.Background(), master, peer, repo); err != nil {
				t.Fatal(err)
			}
			var calls *int
			if kind.stubNative != nil {
				calls = kind.stubNative(t, repo)
			}
			client, err := clusterTransferClient(master, peer.PeerOrigin, peer.HostID)
			if err != nil {
				t.Fatal(err)
			}
			work := pendingPeerBackup{store: master, repo: kind.wireRepo(repo), localRepo: repo, member: peer, client: client}
			lab.drop(member.State.HostID, "POST:"+kind.capPath)
			if err := kind.preflight(context.Background(), work); err == nil {
				t.Fatalf("%s lost capability reply accepted", kind.name)
			}
			if calls != nil && *calls != 1 {
				t.Fatalf("%s prepare calls after lost reply = %d, want 1", kind.name, *calls)
			}
			lab.drop(member.State.HostID, "")
			if err := kind.preflight(context.Background(), work); err != nil {
				t.Fatalf("%s exact capability retry: %v", kind.name, err)
			}
			if calls != nil && *calls != 2 {
				t.Fatalf("%s prepare calls after retry = %d, want 2", kind.name, *calls)
			}

			request := httptest.NewRequest(http.MethodPost, kind.capPath, strings.NewReader("{}"))
			response := httptest.NewRecorder()
			ClusterBackupPeerHandler(member).ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("%s unauthenticated capability status = %d", kind.name, response.Code)
			}

			fencedRequests := 0
			fencedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fencedRequests++
				http.NotFound(w, r)
			}))
			defer fencedServer.Close()
			work.member.PeerOrigin, work.client = fencedServer.URL, fencedServer.Client()
			var permanent permanentPeerBackupError
			if err := kind.preflight(context.Background(), work); err == nil || !errors.As(err, &permanent) {
				t.Fatalf("%s permanent HTTP refusal = %v, want permanentPeerBackupError", kind.name, err)
			}
			fencedRequests = 0
			state := peerState(t, master)
			state.Transfer = &clusterTransferRecord{Frozen: true}
			if err := saveClusterPeer(master, state); err != nil {
				t.Fatal(err)
			}
			if err := kind.preflight(context.Background(), work); err == nil || fencedRequests != 0 {
				t.Fatalf("fenced master contacted member for %s: %v, requests=%d", kind.name, err, fencedRequests)
			}
		})
	}
}

func TestPeerS3CapabilityRejectsChangedResponse(t *testing.T) {
	lab := newTransferLab(t, 1)
	master := lab.host("master-1")
	repo := testPeerS3Repository(t, master)
	backupSaveRepos(t, master, repo)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(peerRemoteCapabilityResponse{CredentialRef: repo.CredentialRef, Fingerprint: strings.Repeat("c", 64)})
	}))
	defer server.Close()
	work := pendingPeerBackup{store: master, repo: repo, localRepo: repo,
		member: protocol.ClusterMember{PeerOrigin: server.URL}, client: server.Client()}
	if err := preflightPeerRemoteRepository(context.Background(), work); err == nil {
		t.Fatal("changed S3 identity accepted")
	} else {
		var permanent permanentPeerBackupError
		if !errors.As(err, &permanent) {
			t.Fatalf("changed identity was retryable: %v", err)
		}
	}
}

// Only the two texts Core knows reach the run. A member's other words do not, and it is asked again.
func TestPeerDriveCapabilityPassesOnlyKnownRefusals(t *testing.T) {
	master := newTransferLab(t, 1).host("master-1")
	repo := newDriveTestRepository(t, master, "Site").repo
	refused := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(peerRemoteCapabilityResponse{Refused: refused})
	}))
	defer server.Close()
	work := pendingPeerBackup{store: master, repo: repo, localRepo: repo,
		member: protocol.ClusterMember{PeerOrigin: server.URL}, client: server.Client()}
	var permanent permanentPeerBackupError
	for _, want := range []error{errDriveStorageFull, errDriveUploadLimit} {
		refused = want.Error()
		if err := preflightPeerRemoteRepository(t.Context(), work); !errors.As(err, &permanent) || err.Error() != want.Error() {
			t.Errorf("refused with %q = %v", refused, err)
		}
	}
	refused = "account-1@example.com said no"
	if err := preflightPeerRemoteRepository(t.Context(), work); err == nil || errors.As(err, &permanent) || strings.Contains(err.Error(), "account-1") {
		t.Errorf("unknown refusal = %v", err)
	}
}

func TestPeerBackupPreparationAcceptsRetainedRemoteIdentity(t *testing.T) {
	s := seedBackupMaster(t)
	_, identity := testManagedIdentity(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(protocol.ReportResponse{})
	}))
	s.State.Controller, s.State.TrustPEM = identity.Controller, identity.TrustPEM
	s.State.CertificatePEM, s.State.KeyPEM = identity.CertificatePEM, identity.KeyPEM
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, s, RunConfig{Heartbeat: time.Hour, ProbeInterval: time.Hour, ProbeTimeout: 20 * time.Millisecond})
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Core Run stopped with error: %v", err)
		}
	}()
	for _, kind := range []string{protocol.BackupRepoKindSFTP, protocol.BackupRepoKindS3, protocol.BackupRepoKindGDrive} {
		repo := protocol.BackupRepository{
			ID: "repo-" + kind, ClusterID: s.State.ClusterID, Name: "Primary", Kind: kind,
			CredentialRef:  "credential-1",
			RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)},
		}
		switch kind {
		case protocol.BackupRepoKindSFTP:
			repo.SFTPSource = &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:" + strings.Repeat("A", 43)}
		case protocol.BackupRepoKindS3:
			repo.S3Source = &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}
		default:
			repo.GDriveSource = &protocol.BackupGDriveSource{AccountID: "account-1", FolderID: "folder-1", FolderName: "Nex Backups"}
		}
		if err := repo.Valid(); err != nil {
			t.Fatal(err)
		}
		cmd := protocol.Command{OperationID: "restore-1", Kind: protocol.BackupKindRestoreReplace}
		// The Run loop's peer path must reach adoption, not registration.
		response := runLoopPeerRequest(t, ctx, s, done, BackupRequest{Command: &cmd, PeerRepository: &repo})
		if response.Err == nil || errors.Is(response.Err, ErrBackupInvalid) || !strings.Contains(response.Err.Error(), "credential receipt is unavailable") {
			t.Fatalf("%s peer request through Run did not reach retained credential lookup: %+v", kind, response)
		}
		_, err := prepareBackupRequestRepository(context.Background(), s, BackupRequest{Command: &cmd, PeerRepository: &repo}, repo)
		if err == nil || errors.Is(err, ErrBackupInvalid) || !strings.Contains(err.Error(), "credential receipt is unavailable") {
			t.Fatalf("%s peer request did not reach retained credential lookup: %v", kind, err)
		}
		_, err = prepareBackupRequestRepository(context.Background(), s, BackupRequest{Command: &cmd}, repo)
		if !errors.Is(err, ErrBackupInvalid) {
			t.Fatalf("%s registration accepted a retained remote identity: %v", kind, err)
		}
	}
}

// runLoopPeerRequest sends a peer backup request through a running Core Run
// loop, retrying until Run has registered its peer queue.
func runLoopPeerRequest(t *testing.T, ctx context.Context, s *Store, done <-chan error, request BackupRequest) BackupResponse {
	t.Helper()
	for {
		response, err := peerBackupRequest(ctx, s, request)
		if err == nil {
			return response
		}
		if !errors.Is(err, ErrBackupUnavailable) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("Core Run stopped: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// After the master re-pins an SFTP host key, a member's next probe adopts the new pin and
// identity. A change to anything else about the destination stays a conflict.
func TestMemberAdoptsReplacedSFTPHostKeyPinOnly(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	old := testPeerSFTPRepository(t, master)
	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := clusterMemberByID(membership, member.State.HostID)
	if err := deliverPeerBackupCredential(context.Background(), master, peer, old); err != nil {
		t.Fatal(err)
	}
	backupSaveRepos(t, member, old)
	setAgentSeam(t, &prepareBackupRepositorySFTPNative, func(_ context.Context, got protocol.BackupRepository, _ protocol.StorageCredentials) (protocol.BackupRepository, error) {
		return got, nil
	})

	moved := old
	moved.SFTPSource = &protocol.BackupSFTPSource{Host: "other.example.test", Root: old.SFTPSource.Root, HostKeySHA256: old.SFTPSource.HostKeySHA256}
	probePeerBackupRepository(context.Background(), member, moved)
	if got, err := GetClusterBackupRepository(member, old.ID); err != nil || got.SFTPSource.Host != old.SFTPSource.Host {
		t.Fatalf("member accepted a different destination: %+v %v", got.SFTPSource, err)
	}

	repinned := old
	repinned.SFTPSource = &protocol.BackupSFTPSource{Host: old.SFTPSource.Host, Root: old.SFTPSource.Root, HostKeySHA256: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}
	repinned.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("b", 64)}
	probePeerBackupRepository(context.Background(), member, repinned)
	got, err := GetClusterBackupRepository(member, old.ID)
	if err != nil || got.SFTPSource.HostKeySHA256 != repinned.SFTPSource.HostKeySHA256 || got.RemoteIdentity.Fingerprint != repinned.RemoteIdentity.Fingerprint {
		t.Fatalf("member did not adopt the new pin: %+v %v", got, err)
	}
}

func TestBackupRequestUsesStorageClassification(t *testing.T) {
	cmd := protocol.Command{Kind: protocol.BackupKindBackupNow}
	cases := []struct {
		name    string
		request BackupRequest
		want    bool
	}{
		{name: "snapshots", request: BackupRequest{PeerRepositorySnapshots: true}},
		{name: "status", request: BackupRequest{PeerStatus: true, OperationID: "op-1"}},
		{name: "repositories", request: BackupRequest{List: "repositories"}},
		{name: "forget", request: BackupRequest{PeerForgetRepositoryID: "repo-1"}, want: true},
		{name: "orphans", request: BackupRequest{List: "orphans"}, want: true},
		{name: "backup-now", request: BackupRequest{Command: &cmd}, want: true},
		{name: "policy-local", request: BackupRequest{Command: &protocol.Command{Kind: "backup-policy-upsert"}}},
		{name: "policy-peer-repo", request: BackupRequest{Command: &protocol.Command{Kind: "backup-policy-upsert"}, PeerRepository: &protocol.BackupRepository{}}, want: true},
	}
	for _, tt := range cases {
		if got := backupRequestUsesStorage(tt.request); got != tt.want {
			t.Fatalf("%s: usesStorage=%t want %t", tt.name, got, tt.want)
		}
	}
}

func TestPeerBackupMetadataWorksThroughStorageFence(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	startBackupForgetOwner(t, member)
	if err := os.WriteFile(filepath.Join(member.dir, "network/management-network.json"), []byte(`{"operation_id":"op","storage_guard":"op"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if !bondStorageFenced(member.dir) {
		t.Fatal("fence not observed")
	}

	if response := acceptBackupRequest(context.Background(), member, BackupRequest{PeerRepositorySnapshots: true}); response.Err != nil {
		t.Fatalf("snapshot inventory blocked by fence: %v", response.Err)
	}
	if response := acceptBackupRequest(context.Background(), member, BackupRequest{List: "orphans"}); response.Err == nil || !strings.Contains(response.Err.Error(), "fenced") {
		t.Fatalf("orphan query admitted while fenced: %+v", response)
	}

	membership, err := Membership(master)
	if err != nil {
		t.Fatal(err)
	}
	peer, ok := clusterMemberByID(membership, member.State.HostID)
	if !ok {
		t.Fatal("member missing")
	}
	client, err := clusterTransferClient(master, peer.PeerOrigin, peer.HostID)
	if err != nil {
		t.Fatal(err)
	}

	credRepo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Backup",
		Kind: protocol.BackupRepoKindS3, S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backup"},
	}
	credRepo.CredentialRef = peerTestBackupCredential(t, master, "credential-fence", "register-fence", "fence-example-secret")
	if err := deliverPeerBackupCredential(context.Background(), master, peer, credRepo); err != nil {
		t.Fatalf("credential delivery blocked by fence: %v", err)
	}

	status, err := client.Get(strings.TrimRight(peer.PeerOrigin, "/") + clusterBackupPeerPath + "/missing-status-1")
	if err != nil {
		t.Fatal(err)
	}
	statusBody := readHTTPError(t, status)
	if status.StatusCode != http.StatusNotFound || strings.Contains(statusBody, "storage is fenced") {
		t.Fatalf("status read hit the storage fence: %d %q", status.StatusCode, statusBody)
	}

	retain, err := client.Get(strings.TrimRight(peer.PeerOrigin, "/") + clusterBackupPeerPath + "/retain")
	if err != nil {
		t.Fatal(err)
	}
	body := readHTTPError(t, retain)
	if retain.StatusCode != http.StatusOK {
		t.Fatalf("repository snapshot blocked by fence: %d %q", retain.StatusCode, body)
	}

	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: master.State.ClusterID, Name: "Backup",
		Kind:           protocol.BackupRepoKindS3,
		S3Source:       &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backup"},
		CredentialRef:  "credential-fence-ref",
		RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("a", 64)},
	}
	payload, err := json.Marshal(repo)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := client.Post(strings.TrimRight(peer.PeerOrigin, "/")+clusterBackupPeerPath+"/capability/s3", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	msg := readHTTPError(t, capability)
	if capability.StatusCode != http.StatusConflict || !strings.Contains(msg, "fenced") {
		t.Fatalf("S3 capability admitted while fenced: %d %q", capability.StatusCode, msg)
	}
}

func readHTTPError(t *testing.T, response *http.Response) string {
	t.Helper()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(response.Body)
	response.Body.Close()
	return strings.TrimSpace(buf.String())
}
