// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"github.com/nexvirtualization/nex/internal/vmhost/vmhosttest"
)

func TestBackupCredentialHandoffScopeReplayRotationAndPrivacy(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{
			RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
		},
		Credentials: protocol.StorageCredentials{Username: "example-access-key", Secret: "private-example-secret"},
	}
	receipt, err := saveCredentialHandoff(s, handoff)
	if err != nil || receipt.Receipt == "" {
		t.Fatalf("save handoff: %+v, %v", receipt, err)
	}
	if replay, err := saveCredentialHandoff(s, handoff); err != nil || replay.Receipt != receipt.Receipt {
		t.Fatalf("replay: %+v, %v", replay, err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Kind: protocol.BackupRepoKindS3, CredentialRef: receipt.Receipt}
	got, err := ResolveBackupCredentialForRegistration(s, repo, "register-1")
	if err != nil || got != handoff.Credentials {
		t.Fatalf("resolve: %+v, %v", got, err)
	}
	if _, err := ResolveBackupCredential(s, repo); err == nil {
		t.Fatal("routine resolver accepted an uncommitted repository")
	}
	if _, err := ResolveBackupCredentialForRegistration(s, repo, "register-other"); err == nil {
		t.Fatal("registration resolver accepted a different operation")
	}
	for _, changed := range []protocol.StorageCredentialHandoff{
		func() protocol.StorageCredentialHandoff { v := handoff; v.Credentials.Secret = "changed"; return v }(),
		func() protocol.StorageCredentialHandoff { v := handoff; v.Offer.RepositoryID = "repo-2"; return v }(),
		func() protocol.StorageCredentialHandoff {
			v := handoff
			v.Offer.RegistrationRequestID = "backup-credential:unsupported:register-1"
			return v
		}(),
		func() protocol.StorageCredentialHandoff {
			v := handoff
			v.Offer.RegistrationRequestID = "backup-credential:s3:register-2"
			return v
		}(),
	} {
		if _, err := saveCredentialHandoff(s, changed); err == nil || strings.Contains(err.Error(), "private-example-secret") || strings.Contains(err.Error(), "changed") {
			t.Fatalf("conflicting replay was accepted or leaked secret: %v", err)
		}
	}
	for _, changed := range []protocol.BackupRepository{
		func() protocol.BackupRepository { v := repo; v.ID = "repo-2"; return v }(),
		func() protocol.BackupRepository { v := repo; v.ClusterID = "cluster-2"; return v }(),
		func() protocol.BackupRepository { v := repo; v.Kind = "unsupported"; return v }(),
		func() protocol.BackupRepository { v := repo; v.CredentialRef = "other"; return v }(),
	} {
		if _, err := ResolveBackupCredentialForRegistration(s, changed, "register-1"); err == nil {
			t.Fatalf("wrong scope resolved: %+v", changed)
		}
	}
	handoff.Offer.RequestID = "credential-2"
	handoff.Offer.RegistrationRequestID = "backup-credential:s3:register-2"
	handoff.Credentials.Secret = "rotated-private-secret"
	rotated, err := saveCredentialHandoff(s, handoff)
	if err != nil || rotated.Receipt == receipt.Receipt {
		t.Fatalf("rotation: %+v, %v", rotated, err)
	}
	repo.CredentialRef = rotated.Receipt
	if got, err := ResolveBackupCredentialForRegistration(s, repo, "register-2"); err != nil || got.Secret != "rotated-private-secret" {
		t.Fatalf("rotated resolver: %+v, %v", got, err)
	}
	public, err := json.Marshal(struct {
		Receipt protocol.StorageCredentialReceipt `json:"receipt"`
		Repo    protocol.BackupRepository         `json:"repo"`
		Command protocol.Command                  `json:"command"`
	}{rotated, repo, protocol.Command{Kind: "backup-repository-register", BackupRepository: &repo}})
	if err != nil || strings.Contains(string(public), "private-secret") {
		t.Fatalf("public data exposed backup material: %s, %v", public, err)
	}
	dir, err := backupCredentialDir(s)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("private receipts: %v, %v", entries, err)
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("receipt mode = %v, %v", info, err)
		}
	}
}

// Receipts are AES-GCM ciphertext bound to cluster, host and reference: no plaintext at rest,
// and a flipped byte, a rewritten header, a replaced key file or a plaintext file is refused.
func TestBackupCredentialsAreEncryptedAtRest(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:smb3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret", Domain: "EXAMPLE"}}
	receipt, err := saveCredentialHandoff(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Kind: protocol.BackupRepoKindSMB3, CredentialRef: receipt.Receipt}
	if got, err := ResolveBackupCredentialForRegistration(s, repo, "register-1"); err != nil || got != handoff.Credentials {
		t.Fatalf("resolve: %+v, %v", got, err)
	}
	path, err := backupCredentialPath(s, "credential-1")
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"private-example-secret", "example-user", "EXAMPLE"} {
		if strings.Contains(string(original), plain) {
			t.Fatalf("receipt holds plaintext %q: %s", plain, original)
		}
	}
	var sealed sealedBackupCredential
	if err := json.Unmarshal(original, &sealed); err != nil {
		t.Fatal(err)
	}
	refuse := func(name string, raw []byte, want error) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ResolveBackupCredentialForRegistration(s, repo, "register-1"); err == nil {
			t.Fatalf("%s: receipt resolved", name)
		}
		if _, err := saveCredentialHandoff(s, handoff); err == nil || want != nil && !errors.Is(err, want) || strings.Contains(err.Error(), "private-example-secret") {
			t.Fatalf("%s: replay = %v", name, err)
		}
	}
	flipped := sealed
	flipped.Ciphertext = append([]byte(nil), sealed.Ciphertext...)
	flipped.Ciphertext[0] ^= 1
	raw, _ := json.Marshal(flipped)
	refuse("flipped ciphertext", raw, nil)
	moved := sealed
	moved.Reference = "other-reference"
	raw, _ = json.Marshal(moved)
	refuse("rewritten header", raw, nil)
	plaintext, _ := json.Marshal(storedBackupCredential{Receipt: backupCredentialReceipt{Reference: receipt.Receipt}, Credentials: handoff.Credentials})
	refuse("plaintext receipt", plaintext, errBackupCredentialUnencrypted)
	listed, err := BackupCredentialReceipts(s)
	if err == nil || !strings.Contains(err.Error(), "not encrypted") || len(listed) != 0 {
		t.Fatalf("plaintext receipt listing = %+v, %v", listed, err)
	}
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveBackupCredentialForRegistration(s, repo, "register-1"); err != nil {
		t.Fatalf("restored receipt: %v", err)
	}
	keyPath := filepath.Join(s.dir, "backup-credential-key", "key.cred")
	if err := os.WriteFile(keyPath, append([]byte("sealed:"), make([]byte, 32)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveBackupCredentialForRegistration(s, repo, "register-1"); err == nil {
		t.Fatal("receipt opened under a different key")
	}
	// A lost key is reported, never replaced by a new one.
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveBackupCredentialForRegistration(s, repo, "register-1"); !errors.Is(err, errBackupCredentialKeyMissing) {
		t.Fatalf("lost key error = %v", err)
	}
	if _, err := BackupCredentialReceipts(s); !errors.Is(err, errBackupCredentialKeyMissing) {
		t.Fatalf("lost key listing error = %v", err)
	}
	if _, err := os.Lstat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("a read path recreated the key: %v", err)
	}
}

func TestBackupCredentialDomainIsSMBOnlyAndValidated(t *testing.T) {
	s := seedBackupMaster(t)
	for kind, cases := range map[string]map[string]bool{
		"smb3": {"EXAMPLE": true, "corp.example.test": true, "EX,AMPLE": false, "EX=AMPLE": false, "EX\nAMPLE": false, "EX\\AMPLE": false},
		"s3":   {"EXAMPLE": false},
	} {
		for domain, ok := range cases {
			id := kind + "-" + domain
			_, err := backupCredentialScope(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
				RequestID: "credential-1", RegistrationRequestID: "backup-credential:" + kind + ":register-1",
				ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
			}, Credentials: protocol.StorageCredentials{Username: "user", Secret: "secret", Domain: domain}})
			if (err == nil) != ok {
				t.Fatalf("%s: accepted=%v want %v (%v)", id, err == nil, ok, err)
			}
		}
	}
}

func TestBackupCredentialRejectsWrongRecipientAndMaterial(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:sftp:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "backup", SSHPrivateKey: "private\nkey"}}
	if _, err := saveCredentialHandoff(s, handoff); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []protocol.StorageCredentialHandoff{
		func() protocol.StorageCredentialHandoff { v := handoff; v.Offer.HostID = "other-host"; return v }(),
		func() protocol.StorageCredentialHandoff { v := handoff; v.Offer.ClusterID = "other-cluster"; return v }(),
		func() protocol.StorageCredentialHandoff {
			v := handoff
			v.Offer.ExpiresAt = time.Now().Add(-time.Second)
			return v
		}(),
		func() protocol.StorageCredentialHandoff { v := handoff; v.Credentials.Secret = "password"; return v }(),
	} {
		if _, err := saveCredentialHandoff(s, changed); err == nil {
			t.Fatalf("invalid handoff accepted: %+v", changed.Offer)
		}
	}
}

// Core is the only check that a registration names a receipt made for exactly that registration.
func TestBackupRegistrationRefusesAReceiptForAnotherScope(t *testing.T) {
	for name, tc := range map[string]struct {
		host, cluster string // whose receipt it is, when not this host's or cluster's
		operation     string
		change        func(*protocol.BackupRepository)
		ok            bool
	}{
		"exact":              {ok: true},
		"another host":       {host: "host-b"},
		"another cluster":    {cluster: "cluster-2"},
		"another operation":  {operation: "register-2"},
		"another repository": {change: func(r *protocol.BackupRepository) { r.ID = "repo-2" }},
		"another kind": {change: func(r *protocol.BackupRepository) {
			r.Kind, r.SMBSource = protocol.BackupRepoKindS3, nil
			r.S3Source = &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}
		}},
		"unknown receipt": {change: func(r *protocol.BackupRepository) { r.CredentialRef = "other-receipt" }},
	} {
		t.Run(name, func(t *testing.T) {
			s := seedBackupMaster(t)
			host, cluster := s.State.HostID, s.State.ClusterID
			s.State.HostID, s.State.ClusterID = cmp.Or(tc.host, host), cmp.Or(tc.cluster, cluster)
			receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
				RequestID: "credential-1", RegistrationRequestID: "backup-credential:smb3:register-1",
				ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
			}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}})
			s.State.HostID, s.State.ClusterID = host, cluster
			if err != nil {
				t.Fatal(err)
			}
			prepared := 0
			mount := t.TempDir()
			setAgentSeam(t, &verifyBackupRepository, func(context.Context, protocol.BackupRepository) error { return nil })
			setAgentSeam(t, &prepareBackupRepositorySMBNative, func(_ context.Context, repo protocol.BackupRepository, _ protocol.StorageCredentials) (protocol.BackupRepository, error) {
				prepared++
				repo.MountPath = mount
				repo.SMBIdentity = &protocol.SMBStorageIdentity{Server: repo.SMBSource.Server, Share: repo.SMBSource.Share, MarkerID: strings.Repeat("a", 32)}
				return repo, nil
			})
			repo := protocol.BackupRepository{ID: "repo-1", ClusterID: cluster, Name: "Share", SiteName: "Site", Kind: protocol.BackupRepoKindSMB3,
				SMBSource: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"}, CredentialRef: receipt.Receipt}
			if tc.change != nil {
				tc.change(&repo)
			}
			cmd := protocol.Command{OperationID: cmp.Or(tc.operation, "register-1"), Kind: "backup-repository-register", BackupRepository: &repo}
			response := acceptBackupRequest(context.Background(), s, BackupRequest{Command: &cmd})
			_, stored := GetClusterBackupRepository(s, repo.ID)
			if tc.ok {
				if response.Err != nil || response.Result == nil || response.Result.Status != "succeeded" || prepared != 1 || stored != nil {
					t.Fatalf("matching receipt: %+v, prepared %d, stored %v", response, prepared, stored)
				}
				return
			}
			if response.Result == nil || response.Result.Status != "failed" || !strings.Contains(response.Result.Error, "backup credential receipt") {
				t.Fatalf("registration did not fail on its receipt: %+v", response)
			}
			if prepared != 0 || !errors.Is(stored, ErrBackupRepoNotFound) {
				t.Fatalf("refused registration took effect: prepared %d, stored %v", prepared, stored)
			}
		})
	}
}

func TestBackupCredentialRotationRetiresOldReceipt(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-access-key", Secret: "old-private-secret"}}
	oldReceipt, err := saveCredentialHandoff(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	oldRepo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindS3,
		S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}, CredentialRef: oldReceipt.Receipt}
	handoff.Offer.RequestID = "credential-2"
	handoff.Offer.RegistrationRequestID = "backup-credential:s3:register-2"
	handoff.Credentials.Secret = "new-private-secret"
	newReceipt, err := saveCredentialHandoff(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	newRepo := oldRepo
	newRepo.CredentialRef = newReceipt.Receipt
	if err := RetireBackupCredential(s, oldRepo, newRepo); err == nil {
		t.Fatal("retired old receipt before the new registration was durable")
	}
	backupSaveRepos(t, s, newRepo)
	if err := RetireBackupCredential(s, oldRepo, newRepo); err != nil {
		t.Fatal(err)
	}
	if err := RetireBackupCredential(s, oldRepo, newRepo); err != nil {
		t.Fatalf("retirement retry: %v", err)
	}
	if _, err := ResolveBackupCredential(s, oldRepo); err == nil {
		t.Fatal("old receipt remained usable after rotation")
	}
	previous := handoff
	previous.Offer.RequestID = "credential-1"
	previous.Offer.RegistrationRequestID = "backup-credential:s3:register-1"
	previous.Credentials.Secret = "old-private-secret"
	if _, err := saveCredentialHandoff(s, previous); err == nil {
		t.Fatal("retired receipt was revived by exact handoff retry")
	}
	if got, err := ResolveBackupCredential(s, newRepo); err != nil || got.Secret != "new-private-secret" {
		t.Fatalf("new receipt unavailable: %+v, %v", got, err)
	}
	if replay, err := saveCredentialHandoff(s, handoff); err != nil || replay.Receipt != newReceipt.Receipt {
		t.Fatalf("new handoff exact retry: %+v, %v", replay, err)
	}
	oldPath, err := backupCredentialPath(s, oldReceipt.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(oldPath)
	if err != nil || strings.Contains(string(data), "old-private-secret") {
		t.Fatalf("retired receipt retained material: %v", err)
	}
	if err := os.Remove(oldPath); err != nil {
		t.Fatal(err)
	}
	if err := RetireBackupCredential(s, oldRepo, newRepo); err != nil {
		t.Fatalf("already removed receipt blocked rotation retry: %v", err)
	}
}

// The receipt key is sealed by systemd-creds (the fake runner here); no plaintext key file exists.
func TestBackupCredentialKeyIsSealedAtRest(t *testing.T) {
	s := seedBackupMaster(t)
	if _, err := backupCredentialAEAD(s, true); err != nil {
		t.Fatalf("create: %v", err)
	}
	dir := filepath.Join(s.dir, "backup-credential-key")
	if _, err := os.Lstat(filepath.Join(dir, "key")); !os.IsNotExist(err) {
		t.Fatalf("plaintext key file exists: %v", err)
	}
	sealed, err := os.ReadFile(filepath.Join(dir, "key.cred"))
	if err != nil || !bytes.HasPrefix(sealed, []byte("sealed:")) {
		t.Fatalf("key is not sealed at rest: %v", err)
	}
	forgetBackupCredentialKey(s)
	again, err := backupCredentialAEAD(s, false)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	nonce := make([]byte, again.NonceSize())
	if got := again.Seal(nil, nonce, []byte("x"), nil); len(got) == 0 {
		t.Fatal("reopened key does not seal")
	}
}

func countingSystemdCreds(t *testing.T) *atomic.Int32 {
	t.Helper()
	var execs atomic.Int32
	vmhost.SetSystemdCredsRunner(func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
		execs.Add(1)
		return vmhosttest.FakeSystemdCreds(ctx, stdin, name, args...)
	})
	t.Cleanup(func() { vmhost.SetSystemdCredsRunner(vmhosttest.FakeSystemdCreds) })
	return &execs
}

func testBackupCredentialHandoff(s *Store, requestID string) protocol.StorageCredentialHandoff {
	return protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{RequestID: requestID,
		RegistrationRequestID: "backup-credential:s3:register-1", ClusterID: s.State.ClusterID, HostID: s.State.HostID,
		RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: protocol.StorageCredentials{Username: "example-key", Secret: "example-secret"}}
}

// Opening N receipts must not exec systemd-creds N times (once per receipt, under
// clusterSecretMu, on every heartbeat); a replaced key file is still noticed.
func TestBackupCredentialKeyIsDecryptedOncePerKeyFile(t *testing.T) {
	s := seedBackupMaster(t)
	for i := range 5 {
		if _, err := saveBackupCredential(s, testBackupCredentialHandoff(s, fmt.Sprintf("credential-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	forgetBackupCredentialKey(s) // as after a Core restart
	execs := countingSystemdCreds(t)
	for i := 0; i < 3; i++ {
		if _, err := BackupCredentialReceipts(s); err != nil {
			t.Fatal(err)
		}
	}
	if got := execs.Load(); got != 1 {
		t.Fatalf("systemd-creds execs for 3 listings of 5 receipts = %d, want 1", got)
	}
	keyPath := filepath.Join(s.dir, "backup-credential-key", "key.cred")
	if err := os.WriteFile(keyPath, append([]byte("sealed:"), make([]byte, 32)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupCredentialReceipts(s); !errors.Is(err, errBackupCredentialDamaged) {
		t.Fatalf("listing after the key file was replaced = %v, want every receipt reported damaged", err)
	}
}

// A key lost while receipts remain is reported, never replaced: a new key would leave every
// receipt unreadable, and restoring the old key.cred later would no longer help.
func TestBackupCredentialWriteAfterKeyLossRefusesToCreateKey(t *testing.T) {
	s := seedBackupMaster(t)
	if _, err := saveBackupCredential(s, testBackupCredentialHandoff(s, "credential-1")); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(s.dir, "backup-credential-key", "key.cred")
	sealed, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := saveBackupCredential(s, testBackupCredentialHandoff(s, "credential-2")); !errors.Is(err, errBackupCredentialKeyMissing) {
		t.Fatalf("save after key loss = %v, want key missing", err)
	}
	if _, err := os.Lstat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("a receipt write recreated the lost key: %v", err)
	}
	if err := os.WriteFile(keyPath, sealed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := saveBackupCredential(s, testBackupCredentialHandoff(s, "credential-1")); err != nil {
		t.Fatalf("replay with the restored key: %v", err)
	}
}

// If the key on disk can't authenticate a stored receipt, retrying with the
// same request ID won't help. The error must direct the operator to use a new ID.
func TestBackupCredentialRequestUnderOtherKeySaysToUseNewRequestID(t *testing.T) {
	s := seedBackupMaster(t)
	if _, err := saveBackupCredential(s, testBackupCredentialHandoff(s, "credential-1")); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(s.dir, "backup-credential-key", "key.cred")
	if err := os.WriteFile(keyPath, append([]byte("sealed:"), make([]byte, 32)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := saveBackupCredential(s, testBackupCredentialHandoff(s, "credential-1")); err == nil || !strings.Contains(err.Error(), "new request id") {
		t.Fatalf("reused request id under another key = %v", err)
	}
}

func clusterChangeCredential(t *testing.T, s *Store, requestID, kind, repoID, secret string) string {
	t.Helper()
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{RequestID: requestID, RegistrationRequestID: "backup-credential:" + kind + ":register-" + requestID,
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: repoID, ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: protocol.StorageCredentials{Username: "example-user", Secret: secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	return receipt.Receipt
}

func backupCredentialNames(t *testing.T, s *Store) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(s.dir, clusterSecretDirectory, "backup"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// A former cluster's receipt, a damaged file or a crashed write's temp file must not take down
// the listing or resolution of every other backup credential on the host.
func TestBackupCredentialReceiptsSkipForeignAndDamagedFiles(t *testing.T) {
	s := seedBackupMaster(t)
	clusterChangeCredential(t, s, "credential-old", protocol.BackupRepoKindS3, "repo-old", "old-cluster-secret")
	s.State.ClusterID = "cluster-2"
	ref := clusterChangeCredential(t, s, "credential-new", protocol.BackupRepoKindS3, "repo-new", "new-cluster-secret")
	dir, err := backupCredentialDir(s)
	if err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{"corrupt.json": 0600, "unsafe.json": 0640, ".write-123": 0600} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("username=x\npassword=plaintext"), mode); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := BackupCredentialReceipts(s)
	if !errors.Is(err, errBackupCredentialDamaged) || len(listed) != 1 || listed[0].Receipt != ref {
		t.Fatalf("listing = %+v, %v", listed, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".write-123")); !os.IsNotExist(err) {
		t.Fatalf("crashed write left plaintext temp file: %v", err)
	}
	repo := protocol.BackupRepository{ID: "repo-new", ClusterID: s.State.ClusterID, Kind: protocol.BackupRepoKindS3, CredentialRef: ref}
	if got, err := ResolveBackupCredentialForRegistration(s, repo, "register-credential-new"); err != nil || got.Secret != "new-cluster-secret" {
		t.Fatalf("damaged file blocked resolution: %v", err)
	}
	if err := eraseForeignBackupCredentials(s); err != nil {
		t.Fatal(err)
	}
	if names := backupCredentialNames(t, s); len(names) != 3 || strings.Contains(strings.Join(names, ","), ".write-") {
		t.Fatalf("former cluster receipt survived: %v", names)
	}
}

// The heartbeat's receipt listing must not wait behind a long cluster backup authority holder.
func TestBackupCredentialReceiptsDoNotWaitForBackupAuthority(t *testing.T) {
	s := seedBackupMaster(t)
	clusterChangeCredential(t, s, "credential-1", protocol.BackupRepoKindS3, "repo-1", "example-secret")
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := BackupCredentialReceipts(s)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Minute):
		t.Fatal("receipt listing waited for the cluster backup authority")
	}
}

func TestBackupCredentialScopeRefusesSMBUsernameWithEquals(t *testing.T) {
	s := seedBackupMaster(t)
	_, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{
		Offer: protocol.StorageCredentialOffer{RequestID: "credential-1", RegistrationRequestID: "backup-credential:smb3:register-1",
			ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute)},
		Credentials: protocol.StorageCredentials{Username: "user=admin", Secret: "example-secret"},
	})
	if err == nil {
		t.Fatal("SMB username the mount credential file cannot hold was stored")
	}
	if names := backupCredentialNames(t, s); len(names) != 0 {
		t.Fatalf("refused credential left a receipt: %v", names)
	}
}

func TestRetiredBackupCredentialReplayReportsRetirement(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "example-secret"}}
	receipt, err := saveBackupCredential(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || err != nil {
		t.Fatalf("retire: %t, %v", handled, err)
	}
	if _, err := saveBackupCredential(s, handoff); err == nil || err.Error() != "backup credential receipt was retired" {
		t.Fatalf("retired replay = %v", err)
	}
}

// Joining another cluster erases the solo cluster's receipts, and a pull larger than the former
// 1 MiB cap still delivers every repository's credential.
func TestJoinErasesFormerClusterCredentialsAndPullsLargeSet(t *testing.T) {
	master := seedBackupMaster(t)
	state := clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{}}
	secret := strings.Repeat("s", 60<<10)
	for i := range 20 {
		id := fmt.Sprintf("repo-%d", i)
		repo := protocol.BackupRepository{ID: id, ClusterID: master.State.ClusterID, Name: "Backup",
			Kind: protocol.BackupRepoKindS3, S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backup"}}
		repo.CredentialRef = clusterChangeCredential(t, master, "credential-"+id, protocol.BackupRepoKindS3, id, secret)
		state.Repositories[id] = repo
	}
	if err := saveClusterBackupRepositories(master, state); err != nil {
		t.Fatal(err)
	}
	member := peerStore(t, "member-join", "solo-join")
	clusterChangeCredential(t, member, "credential-solo", protocol.BackupRepoKindS3, "repo-solo", "solo-cluster-secret")
	joinPeerMember(t, master, member)
	listed, err := BackupCredentialReceipts(member)
	if err != nil || len(listed) != len(state.Repositories) {
		t.Fatalf("joined member receipts = %d, %v", len(listed), err)
	}
	for _, repo := range state.Repositories {
		if _, err := localBackupCredential(member, repo); err != nil {
			t.Fatalf("joined member lacks %s: %v", repo.ID, err)
		}
	}
	if names := backupCredentialNames(t, member); len(names) != len(state.Repositories) {
		t.Fatalf("former cluster receipt survived the join: %d files", len(names))
	}
}

// An ejected host becomes its own new cluster and keeps no secret of the cluster it left.
func TestEjectedHostErasesBackupCredentials(t *testing.T) {
	lab := newTransferLab(t, 2)
	useClusterNetworkSysfs(t)
	member := lab.host("member-1")
	if err := os.MkdirAll(filepath.Join(member.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	clusterChangeCredential(t, member, "credential-smb", protocol.BackupRepoKindSMB3, "repo-smb", "smb-secret")
	ejected := ejectMember(t, lab, "op-eject-credentials")
	if !ResumeClusterLeave(context.Background(), ejected) {
		t.Fatalf("the ejected host did not re-initialize: %#v", peerState(t, ejected).Transfer)
	}
	if names := backupCredentialNames(t, ejected); len(names) != 0 {
		t.Fatalf("ejected host kept backup receipts: %v", names)
	}
}

// A former cluster's receipt is wiped from readable sealed metadata even when the sealing key is
// gone and the ciphertext is damaged.
func TestEraseForeignBackupCredentialsWithoutDecrypt(t *testing.T) {
	s := seedBackupMaster(t)
	foreignRef := clusterChangeCredential(t, s, "credential-old", protocol.BackupRepoKindSMB3, "repo-old", "old-cluster-secret")
	s.State.ClusterID = "cluster-2"
	currentRef := clusterChangeCredential(t, s, "credential-new", protocol.BackupRepoKindS3, "repo-new", "new-cluster-secret")
	dir, err := backupCredentialDir(s)
	if err != nil {
		t.Fatal(err)
	}
	foreignPath := ""
	for _, name := range backupCredentialNames(t, s) {
		path := filepath.Join(dir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var sealed sealedBackupCredential
		if err := json.Unmarshal(raw, &sealed); err != nil {
			t.Fatal(err)
		}
		if sealed.Reference != foreignRef {
			continue
		}
		foreignPath = path
		sealed.Ciphertext[0] ^= 0xff
		damaged, err := json.Marshal(sealed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, damaged, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if foreignPath == "" {
		t.Fatal("foreign receipt missing")
	}
	if err := os.RemoveAll(filepath.Join(s.dir, "backup-credential-key")); err != nil {
		t.Fatal(err)
	}
	var removed []string
	previous := removeBackupSMBCredentialNative
	removeBackupSMBCredentialNative = func(reference string) error {
		removed = append(removed, reference)
		return nil
	}
	t.Cleanup(func() { removeBackupSMBCredentialNative = previous })
	if err := eraseForeignBackupCredentials(s); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(foreignPath); !os.IsNotExist(err) {
		t.Fatalf("damaged foreign receipt survived without a key: %v", err)
	}
	if len(removed) != 1 || removed[0] != foreignRef {
		t.Fatalf("SMB credential file not erased: %v", removed)
	}
	listed, err := BackupCredentialReceipts(s)
	if !errors.Is(err, errBackupCredentialKeyMissing) {
		t.Fatalf("current receipt listing without key: %+v %v", listed, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, backupCredentialNames(t, s)[0]))
	if err != nil {
		t.Fatal(err)
	}
	var sealed sealedBackupCredential
	if err := json.Unmarshal(raw, &sealed); err != nil || sealed.Reference != currentRef {
		t.Fatalf("current-cluster receipt was wiped: %+v %v", sealed, err)
	}
}

func TestOrdinaryStorageCredentialRetirementSkipsBackupStore(t *testing.T) {
	s := seedBackupMaster(t)
	if handled, err := RetireUnusedBackupCredential(s, "ordinary-receipt", s.State.ClusterID, s.State.HostID); handled || err != nil {
		t.Fatalf("ordinary receipt intercepted: %t, %v", handled, err)
	}
	if _, err := os.Lstat(filepath.Join(s.dir, clusterSecretDirectory, "backup")); !os.IsNotExist(err) {
		t.Fatalf("ordinary retirement created backup store: %v", err)
	}
}

func TestUnusedBackupCredentialRetirementKeepsReplayTombstone(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}}
	receipt, err := saveBackupCredential(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := BackupCredentialReceipts(s)
	if err != nil || len(listed) != 1 || !listed[0].RetireEligible || listed[0].Receipt != receipt.Receipt {
		t.Fatalf("unused handoff inventory: %+v, %v", listed, err)
	}
	if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, "wrong-host"); handled || err == nil {
		t.Fatal("wrong host retired backup credential")
	}
	if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || err != nil {
		t.Fatalf("retire: %t, %v", handled, err)
	}
	if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || err != nil {
		t.Fatalf("retire replay: %t, %v", handled, err)
	}
	path, err := backupCredentialPath(s, handoff.Offer.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(data), handoff.Credentials.Secret) {
		t.Fatalf("retired receipt retained secret: %v", err)
	}
	if _, err := saveBackupCredential(s, handoff); err == nil {
		t.Fatal("exact handoff replay revived retired credential")
	}
	if handled, err := RetireUnusedBackupCredential(s, "unrelated-receipt", s.State.ClusterID, s.State.HostID); handled || err != nil {
		t.Fatalf("ordinary storage receipt intercepted: %t, %v", handled, err)
	}
	listed, err = BackupCredentialReceipts(s)
	if err != nil || len(listed) != 1 || listed[0].Status != "retired" || listed[0].RetireEligible {
		t.Fatalf("retired receipt inventory: %+v, %v", listed, err)
	}
}

func TestBackupCredentialRetirementRejectsCommittedAndUnresolvedRegistration(t *testing.T) {
	for _, status := range []string{"committed", "pending", "needs_attention", "succeeded"} {
		t.Run(status, func(t *testing.T) {
			s := seedBackupMaster(t)
			handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
				RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
				ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
			}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}}
			receipt, err := saveBackupCredential(s, handoff)
			if err != nil {
				t.Fatal(err)
			}
			repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindS3,
				CredentialRef: receipt.Receipt, S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}}
			if status == "committed" {
				backupSaveRepos(t, s, repo)
			} else {
				cmd := protocol.Command{OperationID: "register-1", Kind: "backup-repository-register", BackupRepository: &repo}
				s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: status}
			}
			listed, err := BackupCredentialReceipts(s)
			if err != nil || len(listed) != 1 || listed[0].RetireEligible {
				t.Fatalf("unsafe receipt eligible: %+v, %v", listed, err)
			}
			if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || err == nil {
				t.Fatalf("unsafe retirement accepted: %t, %v", handled, err)
			}
			if _, err := ResolveBackupCredentialForRegistration(s, repo, "register-1"); err != nil {
				t.Fatalf("refused retirement changed material: %v", err)
			}
		})
	}
}

func TestFailedBackupRegistrationCredentialMayBeRetired(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}}
	receipt, err := saveBackupCredential(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindS3,
		CredentialRef: receipt.Receipt, S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}}
	cmd := protocol.Command{OperationID: "register-1", Kind: "backup-repository-register", BackupRepository: &repo}
	s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: "failed"}
	listed, err := BackupCredentialReceipts(s)
	if err != nil || len(listed) != 1 || !listed[0].RetireEligible {
		t.Fatalf("failed registration inventory: %+v, %v", listed, err)
	}
	if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || err != nil {
		t.Fatalf("failed registration retirement: %t, %v", handled, err)
	}
}

// A registration that failed because it named another repository or receipt leaves the credential
// it did not use removable; until it settles it still protects it.
func TestMismatchedRegistrationProtectsCredentialOnlyUntilItFails(t *testing.T) {
	for name, tc := range map[string]struct {
		repoID, reference string // what the command names, when not the receipt's own
		metadataKind      string // recorded as a metadata receipt of this kind instead of in the journal
	}{
		"another repository":      {repoID: "repo-2"},
		"another reference":       {reference: "other-receipt"},
		"another metadata change": {metadataKind: "backup-policy-upsert"},
	} {
		for status, unused := range map[string]bool{"failed": true, "pending": false, "needs_attention": false, "succeeded": false} {
			t.Run(name+" "+status, func(t *testing.T) {
				s := seedBackupMaster(t)
				receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
					RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
					ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
				}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}})
				if err != nil {
					t.Fatal(err)
				}
				if tc.metadataKind != "" {
					if err := saveClusterBackupMetadataReceipt(s, protocol.BackupMetadataReceipt{OperationID: "register-1", Kind: tc.metadataKind,
						IntentSHA256: strings.Repeat("a", 64), Status: status, ObservedAt: time.Now().UTC()}); err != nil {
						t.Fatal(err)
					}
				} else {
					repo := protocol.BackupRepository{ID: cmp.Or(tc.repoID, "repo-1"), ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindS3,
						CredentialRef: cmp.Or(tc.reference, receipt.Receipt), S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}}
					cmd := protocol.Command{OperationID: "register-1", Kind: "backup-repository-register", BackupRepository: &repo}
					s.State.Journal[cmd.OperationID] = JournalEntry{Command: &cmd, Status: status}
				}
				listed, err := BackupCredentialReceipts(s)
				if err != nil || len(listed) != 1 || listed[0].RetireEligible != unused {
					t.Errorf("listed %+v, %v; want eligible %t", listed, err, unused)
				}
				if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || (err == nil) != unused {
					t.Errorf("retire: %t, %v; want accepted %t", handled, err, unused)
				}
			})
		}
	}
}

func TestPendingBackupMetadataReceiptBlocksCredentialRetirement(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}}
	receipt, err := saveBackupCredential(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	metadata := protocol.BackupMetadataReceipt{OperationID: "register-1", Kind: "backup-repository-register",
		IntentSHA256: strings.Repeat("a", 64), Status: "pending", ObservedAt: time.Now().UTC()}
	if err := saveClusterBackupMetadataReceipt(s, metadata); err != nil {
		t.Fatal(err)
	}
	listed, err := BackupCredentialReceipts(s)
	if err != nil || len(listed) != 1 || listed[0].RetireEligible {
		t.Fatalf("pending metadata receipt eligible: %+v, %v", listed, err)
	}
	if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || err == nil {
		t.Fatalf("pending metadata retirement accepted: %t, %v", handled, err)
	}
}

func TestBackupCredentialRetirementWaitsForPreparation(t *testing.T) {
	s := seedBackupMaster(t)
	handoff := protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:smb3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}}
	receipt, err := saveBackupCredential(s, handoff)
	if err != nil {
		t.Fatal(err)
	}
	finish := beginBackupCredentialPreparation(s, receipt.Receipt)
	listed, err := BackupCredentialReceipts(s)
	if err != nil || len(listed) != 1 || listed[0].RetireEligible {
		t.Fatalf("in-flight receipt eligible: %+v, %v", listed, err)
	}
	if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || err == nil {
		t.Fatalf("in-flight retirement accepted: %t, %v", handled, err)
	}
	finish()
	if handled, err := RetireUnusedBackupCredential(s, receipt.Receipt, s.State.ClusterID, s.State.HostID); !handled || err != nil {
		t.Fatalf("SMB retirement: %t, %v", handled, err)
	}
	if _, err := ResolveBackupCredentialForAdoption(s, protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Kind: protocol.BackupRepoKindSMB3, CredentialRef: receipt.Receipt,
		SMBSource: &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"}, Name: "Backup"}); err == nil {
		t.Fatal("retired receipt kept its material")
	}
}

func TestSMBRepositoryReplacementFailsBeforePreparationAndDurableCommit(t *testing.T) {
	s := seedBackupMaster(t)
	existing := protocol.BackupRepository{
		ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Primary", Kind: protocol.BackupRepoKindSMB3, SiteName: "Site A",
		SMBSource:     &protocol.SMBStorageSource{Server: "smb.example.test", Share: "backups"},
		SMBIdentity:   &protocol.SMBStorageIdentity{Server: "smb.example.test", Share: "backups", MarkerID: strings.Repeat("a", 32)},
		CredentialRef: "old-receipt", MountPath: t.TempDir(),
	}
	backupSaveRepos(t, s, existing)
	previous := prepareBackupRepositorySMBNative
	t.Cleanup(func() { prepareBackupRepositorySMBNative = previous })
	prepareCalls := 0
	prepareBackupRepositorySMBNative = func(context.Context, protocol.BackupRepository, protocol.StorageCredentials) (protocol.BackupRepository, error) {
		prepareCalls++
		return protocol.BackupRepository{}, nil
	}
	for _, change := range []func(*protocol.BackupRepository){
		func(r *protocol.BackupRepository) {
			r.SMBSource = &protocol.SMBStorageSource{Server: "other.example.test", Share: "backups"}
		},
	} {
		requested := existing
		requested.MountPath, requested.SMBIdentity = "", nil
		change(&requested)
		if _, err := prepareBackupRepositoryForRegistration(context.Background(), s, requested, "register-new", "", nil); !errors.Is(err, ErrBackupUnavailable) || prepareCalls != 0 {
			t.Fatalf("unsafe replacement reached native prepare: %v, calls=%d", err, prepareCalls)
		}
		prepared := requested
		prepared.MountPath, prepared.SMBIdentity = t.TempDir(), existing.SMBIdentity
		if prepared.SMBSource.Server != existing.SMBSource.Server {
			prepared.SMBIdentity = &protocol.SMBStorageIdentity{Server: prepared.SMBSource.Server, Share: prepared.SMBSource.Share, MarkerID: strings.Repeat("a", 32)}
		}
		if _, err := upsertClusterBackupRepositoryPrepared(s, requested, prepared, false, nil); !errors.Is(err, ErrBackupUnavailable) {
			t.Fatalf("unsafe replacement committed from prepared result: %v", err)
		}
	}
	requested := existing
	requested.MountPath, requested.SMBIdentity = "", nil
	prepared := requested
	prepared.MountPath = t.TempDir()
	prepared.SMBIdentity = &protocol.SMBStorageIdentity{Server: existing.SMBSource.Server, Share: existing.SMBSource.Share, MarkerID: strings.Repeat("b", 32)}
	if _, err := upsertClusterBackupRepositoryPrepared(s, requested, prepared, false, nil); !errors.Is(err, ErrBackupConflict) {
		t.Fatalf("changed SMB marker committed under the existing repository: %v", err)
	}
	current, err := GetClusterBackupRepository(s, existing.ID)
	if err != nil || current.CredentialRef != existing.CredentialRef || current.SMBIdentity.MarkerID != existing.SMBIdentity.MarkerID {
		t.Fatalf("failed replacement changed durable repository: %+v, %v", current, err)
	}
}

// Retiring an ordinary storage receipt runs on the Run loop and must not wait for the
// cluster backup authority.
func TestOrdinaryCredentialRetireDoesNotWaitForBackupAuthority(t *testing.T) {
	s := seedBackupMaster(t)
	clusterChangeCredential(t, s, "credential-1", protocol.BackupRepoKindS3, "repo-1", "example-secret")
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	type outcome struct {
		handled bool
		err     error
	}
	done := make(chan outcome, 1)
	go func() {
		handled, err := RetireUnusedBackupCredential(s, "storage-receipt-1", s.State.ClusterID, s.State.HostID)
		done <- outcome{handled, err}
	}()
	select {
	case got := <-done:
		if got.handled || got.err != nil {
			t.Fatalf("ordinary receipt = %t, %v", got.handled, got.err)
		}
	case <-time.After(time.Minute):
		t.Fatal("ordinary receipt retirement waited for the cluster backup authority")
	}
}

// A missing backup sealing key must not block ordinary storage credential retirement.
func TestOrdinaryCredentialRetireWithoutBackupSealingKey(t *testing.T) {
	s := seedBackupMaster(t)
	clusterChangeCredential(t, s, "credential-1", protocol.BackupRepoKindS3, "repo-1", "example-secret")
	if err := os.RemoveAll(filepath.Join(s.dir, "backup-credential-key")); err != nil {
		t.Fatal(err)
	}
	handled, err := RetireUnusedBackupCredential(s, "storage-receipt-1", s.State.ClusterID, s.State.HostID)
	if handled || err != nil {
		t.Fatalf("missing sealing key blocked ordinary retirement: %t, %v", handled, err)
	}
}

// An ejected host unmounts and forgets the repositories of the cluster it left.
// Unmount outside the cluster backup lock. A retry after a failed unmount
// must keep the cluster identity assigned on the first attempt.
func TestEjectedHostDetachesFormerClusterBackupRepositories(t *testing.T) {
	lab := newTransferLab(t, 2)
	useClusterNetworkSysfs(t)
	member := lab.host("member-1")
	if err := os.MkdirAll(filepath.Join(member.dir, vmhost.JournalDir), 0700); err != nil {
		t.Fatal(err)
	}
	repo := protocol.BackupRepository{ID: "repo-smb", ClusterID: member.State.ClusterID, Name: "Backup",
		Kind: protocol.BackupRepoKindSMB3, CredentialRef: "credential-smb"}
	backupSaveRepos(t, member, repo)
	var detached []string
	attempts, heldLock := 0, false
	previous := detachBackupRepositoryNative
	detachBackupRepositoryNative = func(_ context.Context, repo protocol.BackupRepository) error {
		if !clusterBackupAuthorityMu.TryLock() {
			heldLock = true
		} else {
			clusterBackupAuthorityMu.Unlock()
		}
		if attempts++; attempts == 1 {
			return errors.New("share busy")
		}
		detached = append(detached, repo.ID)
		return nil
	}
	t.Cleanup(func() { detachBackupRepositoryNative = previous })
	ejected := ejectMember(t, lab, "op-eject-repositories")
	ResumeClusterLeave(context.Background(), ejected)
	firstClusterID := ejected.State.ClusterID
	if record := peerState(t, ejected).Transfer; record == nil || record.Stage == "done" || firstClusterID == "" {
		t.Fatalf("a failed unmount finished the eject: %#v", record)
	}
	ResumeClusterLeave(context.Background(), ejected)
	if record := peerState(t, ejected).Transfer; record == nil || record.Stage != "done" {
		t.Fatalf("the ejected host did not re-initialize: %#v", record)
	}
	if ejected.State.ClusterID != firstClusterID || heldLock {
		t.Fatalf("retry cluster ID %s after %s; unmount under the backup lock %v", ejected.State.ClusterID, firstClusterID, heldLock)
	}
	state, err := loadClusterBackupRepositories(ejected)
	if err != nil || len(state.Repositories) != 0 || len(detached) != 1 || detached[0] != repo.ID {
		t.Fatalf("former cluster repositories = %+v, %v; detached %v", state.Repositories, err, detached)
	}
}

// Only a credential this host cannot use waives the typed confirmation for replacing it; a
// failed read of the credential store does not.
func TestReplacementConfirmationIsWaivedOnlyForUnusableCredential(t *testing.T) {
	s := seedBackupMaster(t)
	receipt, err := saveBackupCredential(s, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "credential-1", RegistrationRequestID: "backup-credential:s3:register-1",
		ClusterID: s.State.ClusterID, HostID: s.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "example-user", Secret: "private-example-secret"}})
	if err != nil {
		t.Fatal(err)
	}
	existing := protocol.BackupRepository{ID: "repo-1", ClusterID: s.State.ClusterID, Name: "Cloud", Kind: protocol.BackupRepoKindS3,
		CredentialRef: receipt.Receipt, S3Source: &protocol.BackupS3Source{Endpoint: "https://s3.example.test", Bucket: "backups"}}
	requested := existing
	requested.CredentialRef = "credential-2"
	if err := backupReplacementError(s, existing, requested, false); !errors.Is(err, ErrBackupCredentialInUse) {
		t.Fatalf("a working credential was replaced without confirmation: %v", err)
	}
	dir, err := backupCredentialDir(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0300); err != nil {
		t.Fatal(err)
	}
	err = backupReplacementError(s, existing, requested, false)
	_ = os.Chmod(dir, 0700)
	if !errors.Is(err, ErrBackupCredentialInUse) {
		t.Fatalf("a failed read of the credential store waived the confirmation: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(s.dir, "backup-credential-key")); err != nil {
		t.Fatal(err)
	}
	if err := backupReplacementError(s, existing, requested, false); err != nil {
		t.Fatalf("a lost sealing key kept the credential from being replaced: %v", err)
	}
}
