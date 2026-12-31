// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func TestSFTPHostKeyPinRejectsWrongKey(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(public)
	if err := sftpPinnedHostKey(fingerprint)("", nil, public); err != nil {
		t.Fatal(err)
	}
	if err := sftpPinnedHostKey("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")("", nil, public); err == nil {
		t.Fatal("wrong host key was accepted")
	}
}

func TestSFTPConnectCancelsStalledHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			defer conn.Close()
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	storage := sftpBackupStorage{repo: protocol.BackupRepository{SFTPSource: &protocol.BackupSFTPSource{
		Host: "127.0.0.1", Port: port,
	}}, credentials: protocol.StorageCredentials{Username: "backup", SSHPrivateKey: testSSHPrivateKey(t)}}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, _, err = storage.connect(ctx)
	if err == nil || time.Since(started) > time.Second {
		t.Fatalf("stalled SSH handshake ignored cancellation: %v", err)
	}
}

func TestSFTPIdentityBindsDestinationAndAccount(t *testing.T) {
	source := &protocol.BackupSFTPSource{Host: "backup.example.test", Root: "/backup", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	fingerprint := sftpIdentity(source, "backup")
	if len(fingerprint) != hex.EncodedLen(sha256.Size) {
		t.Fatal("invalid identity fingerprint")
	}
	changed := *source
	changed.Root = "/other"
	if fingerprint == sftpIdentity(&changed, "backup") {
		t.Fatal("root change retained identity")
	}
	if fingerprint == sftpIdentity(source, "other") {
		t.Fatal("account change retained identity")
	}
}

// stubSFTPSync replaces durable file sync, and directory sync when dirs is set,
// with no-ops for the in-process protocol mock.
func stubSFTPSync(t *testing.T, dirs bool) {
	t.Helper()
	oldFile, oldDir := syncSFTPFile, syncSFTPDir
	syncSFTPFile = func(*sftp.File) error { return nil }
	if dirs {
		syncSFTPDir = func(*sftp.Client, string) error { return nil }
	}
	t.Cleanup(func() { syncSFTPFile, syncSFTPDir = oldFile, oldDir })
}

func testSFTPClient(t *testing.T, options ...sftp.ServerOption) *sftp.Client {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	server, err := sftp.NewServer(serverConn, options...)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	client, err := sftp.NewClientPipe(clientConn, clientConn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	return client
}

// The server refuses every write itself: a chmod would not stop root, which is who CI runs as.
func TestSFTPPublishReportsReadOnlyRoot(t *testing.T) {
	client := testSFTPClient(t, sftp.ReadOnly())
	oldSync := syncSFTPDir
	syncSFTPDir = func(*sftp.Client, string) error { return nil }
	t.Cleanup(func() { syncSFTPDir = oldSync })
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	storage := sftpBackupStorage{repo: protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", SFTPSource: &protocol.BackupSFTPSource{Root: root}}}
	manifest := protocol.BackupManifest{RecoveryPointID: "point-1"}
	raw := []byte("{}")
	_, err := storage.publishOnClient(context.Background(), client, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, nil, raw)
	if err == nil || errors.Is(err, ErrBackupConflict) || !strings.Contains(strings.ToLower(err.Error()), "permission") {
		t.Fatalf("read-only root returned %v instead of a permission failure", err)
	}
	sum := sha256.Sum256(raw)
	if err := os.WriteFile(filepath.Join(root, testBackupFolder, ".nex-intent-point-1"), []byte(hex.EncodeToString(sum[:])), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = storage.publishOnClient(context.Background(), client, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, nil, raw)
	if err == nil || errors.Is(err, ErrBackupConflict) || !strings.Contains(strings.ToLower(err.Error()), "permission") {
		t.Fatalf("read-only retry returned %v instead of a permission failure", err)
	}
}

func TestSFTPScanRejectsPublishedCorruption(t *testing.T) {
	client := testSFTPClient(t)
	stubSFTPSync(t, false)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	storage := sftpBackupStorage{repo: protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", SFTPSource: &protocol.BackupSFTPSource{Root: root}}}
	if _, _, err := storage.readPoint(client, testBackupPointPath("cluster-1", "point-missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing point error lost os.ErrNotExist:", err)
	}
	if err := client.Mkdir(filepath.Join(root, testBackupFolder, "point-1")); err != nil {
		t.Fatal(err)
	}
	points, err := sftpOwnPoints(storage, client)
	if err != nil || len(points) != 0 {
		t.Fatalf("incomplete point: %v, %d", err, len(points))
	}
	if err := storage.writeExclusive(client, filepath.Join(root, testBackupFolder, "point-1", sftpManifestName), strings.NewReader("corrupt")); err != nil {
		t.Fatal(err)
	}
	if _, err := sftpOwnPoints(storage, client); err == nil {
		t.Fatal("published corrupt manifest was skipped")
	}
	if err := client.Remove(filepath.Join(root, testBackupFolder, "point-1", sftpManifestName)); err != nil {
		t.Fatal(err)
	}
	manifest := protocol.BackupManifest{
		Version: protocol.BackupManifestVersion, RecoveryPointID: "point-1", RepositoryID: "repo-1", ClusterID: "cluster-1",
		SourceVMID: "vm-1", CapturedAt: time.Now(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: sha256Hex(testVM1Spec), CapturedSpec: testVM1Spec, DiskIdentitySHA256: strings.Repeat("0", 64),
		Disks:    []protocol.BackupDiskArtifact{{Target: "vda", Filename: "disk.qcow2", Format: "qcow2", Size: 1, SHA256: strings.Repeat("0", 64)}},
		Complete: true, Success: 1,
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.writeExclusive(client, filepath.Join(root, testBackupFolder, "point-1", sftpManifestName), strings.NewReader(string(raw))); err != nil {
		t.Fatal(err)
	}
	if _, err := sftpOwnPoints(storage, client); err == nil {
		t.Fatal("published missing artifact was skipped")
	}
}

func TestSFTPDirectorySyncRefusesUnsupportedServer(t *testing.T) {
	client := testSFTPClient(t) // In-process server does not advertise fsync@openssh.com.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	if err := syncSFTPPath(client, root); err == nil {
		t.Fatal("unsupported directory fsync was accepted")
	}
	stubSFTPSync(t, false)
	if err := syncSFTPPath(client, root); err != nil {
		t.Fatal("directory OPEN/close failed:", err)
	}
}

func TestSFTPRegistrationRefusesMemberBeforePreparation(t *testing.T) {
	lab := newTransferLab(t, 1)
	member := lab.host("member-1")
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: member.State.ClusterID, Name: "Test", Kind: protocol.BackupRepoKindSFTP,
		SFTPSource:    &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		CredentialRef: "credential-1"}
	if _, err := prepareBackupRepositoryForRegistration(context.Background(), member, repo, "register-1", "", nil); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatalf("member reached SFTP preparation: %v", err)
	}
}

func TestSFTPPreparedIdentityMatchesExactSource(t *testing.T) {
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Test", Kind: protocol.BackupRepoKindSFTP,
		SFTPSource: &protocol.BackupSFTPSource{Host: "sftp.example.test", Root: "/backups", HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}
	prepared := repo
	prepared.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: sftpIdentity(repo.SFTPSource, "backup")}
	if !preparedBackupRepositoryMatches(repo, prepared) {
		t.Fatal("prepared SFTP identity rejected")
	}
	changed := repo
	changed.SFTPSource = &protocol.BackupSFTPSource{Host: repo.SFTPSource.Host, Root: "/other", HostKeySHA256: repo.SFTPSource.HostKeySHA256}
	if preparedBackupRepositoryMatches(changed, prepared) {
		t.Fatal("changed SFTP source accepted")
	}
	adopted := prepared
	adopted.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: strings.Repeat("0", 64)}
	if preparedBackupRepositoryMatches(prepared, adopted) {
		t.Fatal("wrong adopted identity accepted")
	}
}

func TestMemberBackupSettlementLeavesRetentionToMaster(t *testing.T) {
	lab := newTransferLab(t, 1)
	master, member := lab.host("master-1"), lab.host("member-1")
	now := time.Now().UTC()
	run := protocol.BackupRun{OperationID: "point-1", Kind: protocol.BackupKindBackupNow,
		ClusterID: member.State.ClusterID, HostID: member.State.HostID, RepositoryID: "repo-1", RecoveryPointID: "point-1", PointPath: testBackupPointPath(member.State.ClusterID, "point-1"), VMID: "vm-1",
		Status: "pending", Stage: "reserved", CreatedAt: now, Retention: &protocol.BackupRetention{KeepLatest: 1}}
	point := protocol.BackupRecoveryPoint{ID: "point-1", Path: testBackupPointPath(member.State.ClusterID, "point-1"), RepositoryID: "repo-1", ClusterID: member.State.ClusterID,
		SourceVMID: "vm-1", CapturedAt: now, Consistency: protocol.BackupCaptureStopped, ManifestSHA256: strings.Repeat("a", 64)}
	if err := saveClusterBackupRun(member, run); err != nil {
		t.Fatal(err)
	}
	settled := run
	settled.Status, settled.Stage = "succeeded", "published"
	if err := SettleClusterBackupRun(member, settled, &point); err != nil {
		t.Fatal("member performed retention or refused settlement:", err)
	}
	if saved, err := loadClusterBackupRun(member, run.OperationID); err != nil || saved.Status != "succeeded" {
		t.Fatal("member run not settled", err)
	}
	if err := pruneTestSource(context.Background(), member, run.RepositoryID, run.VMID, "policy-1", *run.Retention, ""); !errors.Is(err, ErrBackupUnavailable) {
		t.Fatalf("member entered retention path: %v", err)
	}
	if err := saveClusterBackupRun(master, run); err != nil {
		t.Fatal(err)
	}
	if err := SettleClusterBackupRun(master, settled, &point); err != nil {
		t.Fatal("retention failure blocked master settlement:", err)
	}
	runBackupRetentionPass(context.Background(), master)
	if saved, err := loadClusterBackupRun(master, run.OperationID); err != nil || saved.Status != "succeeded" ||
		!strings.Contains(saved.Error, ErrBackupRepoNotFound.Error()) {
		t.Fatalf("master skipped retention path: %+v %v", saved, err)
	}
}

// A stalled server must time out during or after the SSH handshake
// even when the caller sets no deadline.
func TestSFTPConnectTimesOutStalledServer(t *testing.T) {
	oldTimeout := sftpIOTimeout
	sftpIOTimeout = 200 * time.Millisecond
	t.Cleanup(func() { sftpIOTimeout = oldTimeout })
	hostSigner := testSSHSigner(t)
	for _, afterHandshake := range []bool{false, true} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			defer conn.Close()
			if afterHandshake {
				config := &ssh.ServerConfig{NoClientAuth: true}
				config.AddHostKey(hostSigner)
				if _, _, _, err := ssh.NewServerConn(conn, config); err != nil {
					return
				}
				// Never service channels or global requests: a hung server.
			}
			_, _ = io.Copy(io.Discard, conn)
		}()
		storage := sftpBackupStorage{repo: protocol.BackupRepository{SFTPSource: &protocol.BackupSFTPSource{
			Host: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port), HostKeySHA256: ssh.FingerprintSHA256(hostSigner.PublicKey()),
		}}, credentials: protocol.StorageCredentials{Username: "backup", SSHPrivateKey: testSSHPrivateKey(t)}}
		started := time.Now()
		_, closeAll, err := storage.connect(context.Background())
		if err == nil {
			closeAll()
		}
		if err == nil || time.Since(started) > 3*time.Second {
			t.Fatalf("stalled server (after handshake %t) was not bounded: %v after %s", afterHandshake, err, time.Since(started))
		}
	}
}

// A busy link can delay keepalive replies. Keep the connection open while
// data arrives and time out a silent peer.
func TestSFTPKeepsProgressingConnectionAndClosesSilentOne(t *testing.T) {
	oldTimeout, oldRequests := sftpIOTimeout, testSFTPServerRequests
	sftpIOTimeout = 50 * time.Millisecond
	// A server whose keepalive replies never arrive.
	testSFTPServerRequests = func(requests <-chan *ssh.Request) {
		for range requests {
		}
	}
	t.Cleanup(func() { sftpIOTimeout, testSFTPServerRequests = oldTimeout, oldRequests })
	hostKey := testSSHSigner(t)
	storage := sftpBackupStorage{repo: protocol.BackupRepository{SFTPSource: &protocol.BackupSFTPSource{
		Host: "127.0.0.1", Port: startTestSFTPServer(t, hostKey), HostKeySHA256: ssh.FingerprintSHA256(hostKey.PublicKey()),
	}}, credentials: protocol.StorageCredentials{Username: "backup", SSHPrivateKey: testSSHPrivateKey(t)}}
	client, closeAll, err := storage.connect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll()
	for until := time.Now().Add(250 * time.Millisecond); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
		if _, err := client.Getwd(); err != nil {
			t.Fatal("progressing connection was closed:", err)
		}
	}
	time.Sleep(250 * time.Millisecond)
	if _, err := client.Getwd(); err == nil {
		t.Fatal("silent connection stayed open")
	}
}

// Pruning, protection and rebuild check the manifest and artifact sizes.
// Only restores need to hash artifact contents.
func TestSFTPMetadataReadsSkipArtifactContent(t *testing.T) {
	client := testSFTPClient(t)
	stubSFTPSync(t, false)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	store := seedBackupMaster(t)
	storage := sftpBackupStorage{s: store, repo: protocol.BackupRepository{ID: "repo-1", ClusterID: store.State.ClusterID, SFTPSource: &protocol.BackupSFTPSource{Root: root}}}
	if err := writeClusterBackupRepositories(store, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{storage.repo.ID: storage.repo}}); err != nil {
		t.Fatal(err)
	}
	artifact := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(artifact, []byte("disk"), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("disk"))
	manifest := protocol.BackupManifest{Version: protocol.BackupManifestVersion, RecoveryPointID: "point-1", RepositoryID: "repo-1", ClusterID: store.State.ClusterID,
		SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: sha256Hex(testVM1Spec), CapturedSpec: testVM1Spec, DiskIdentitySHA256: strings.Repeat("0", 64), Complete: true, Success: 1,
		Disks: []protocol.BackupDiskArtifact{{Target: "vda", Filename: "disk.qcow2", Format: "qcow2", Size: 4, SHA256: hex.EncodeToString(sum[:])}}}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.publishOnClient(context.Background(), client, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, map[string]string{"disk.qcow2": artifact}, raw); err != nil {
		t.Fatal(err)
	}
	// Same-size content change: only a hashing read can detect it.
	if err := os.WriteFile(filepath.Join(root, testBackupFolder, "point-1", "disk.qcow2"), []byte("DISK"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := copyBackupPoint(t, storage, "point-1"); err == nil {
		t.Fatal("restore copy accepted changed artifact content")
	}
	if points, err := sftpOwnPoints(storage, client); err != nil || len(points) != 1 {
		t.Fatalf("rebuild hashed artifact content: %v", err)
	}
}

// testSFTPServerRequests handles the test server's global requests, keepalives included.
var testSFTPServerRequests = ssh.DiscardRequests

// testSFTPConnections counts the connections every test SFTP server accepted.
var testSFTPConnections atomic.Int64

// startTestSFTPServer serves the in-process SFTP subsystem over SSH with the
// given host keys and accepts any client key.
func startTestSFTPServer(t *testing.T, hostKeys ...ssh.Signer) uint16 {
	t.Helper()
	return startTestSFTPSubsystem(t, func(channel ssh.Channel) {
		service, err := sftp.NewServer(channel)
		if err == nil {
			service.Serve()
			service.Close()
		}
	}, hostKeys...)
}

func startTestSFTPSubsystem(t *testing.T, serve func(ssh.Channel), hostKeys ...ssh.Signer) uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	serverConfig := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	for _, key := range hostKeys {
		serverConfig.AddHostKey(key)
	}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			testSFTPConnections.Add(1)
			go func() {
				server, channels, requests, err := ssh.NewServerConn(connection, serverConfig)
				if err != nil {
					connection.Close()
					return
				}
				defer server.Close()
				go testSFTPServerRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "session" {
						incoming.Reject(ssh.UnknownChannelType, "session required")
						continue
					}
					channel, requests, err := incoming.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer channel.Close()
						for request := range requests {
							if request.Type != "subsystem" {
								request.Reply(false, nil)
								continue
							}
							request.Reply(true, nil)
							serve(channel)
							return
						}
					}()
				}
			}()
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

func testSSHSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func testSSHPrivateKey(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

// testSFTPRepository registers an SFTP repository at root on a seeded master,
// served over real SSH by the in-process server. Durable sync is stubbed.
func testSFTPRepository(t *testing.T, root string) (*Store, protocol.BackupRepository) {
	t.Helper()
	store := seedBackupMaster(t)
	return store, registerTestSFTPRepository(t, store, root)
}

// registerTestSFTPRepository registers repo-1 on store as an SFTP repository at root.
func registerTestSFTPRepository(t *testing.T, store *Store, root string) protocol.BackupRepository {
	t.Helper()
	oldFileSync, oldDirSync, oldSyncSupported := syncSFTPFile, syncSFTPDir, sftpSyncSupported
	syncSFTPFile = func(*sftp.File) error { return nil }
	syncSFTPDir = func(*sftp.Client, string) error { return nil }
	sftpSyncSupported = func(*sftp.Client) bool { return true }
	t.Cleanup(func() { syncSFTPFile, syncSFTPDir, sftpSyncSupported = oldFileSync, oldDirSync, oldSyncSupported })
	hostKey := testSSHSigner(t)
	port := startTestSFTPServer(t, hostKey)
	receipt, err := saveBackupCredential(store, protocol.StorageCredentialHandoff{Offer: protocol.StorageCredentialOffer{
		RequestID: "sftp-test-credential", RegistrationRequestID: "backup-credential:sftp:test-register",
		ClusterID: store.State.ClusterID, HostID: store.State.HostID, RepositoryID: "repo-1", ExpiresAt: time.Now().Add(time.Minute),
	}, Credentials: protocol.StorageCredentials{Username: "backup", SSHPrivateKey: testSSHPrivateKey(t)}})
	if err != nil {
		t.Fatal(err)
	}
	source := &protocol.BackupSFTPSource{Host: "127.0.0.1", Port: port, Root: root, HostKeySHA256: ssh.FingerprintSHA256(hostKey.PublicKey())}
	repo := protocol.BackupRepository{ID: "repo-1", ClusterID: store.State.ClusterID, SiteName: "site-a", Name: "Primary", Kind: protocol.BackupRepoKindSFTP,
		SFTPSource: source, RemoteIdentity: &protocol.BackupRemoteIdentity{Fingerprint: sftpIdentity(source, "backup")}, CredentialRef: receipt.Receipt}
	backupSaveRepos(t, store, repo)
	return repo
}

// sftpOwnPoints reads the points of testBackupFolder the way the shared walk treats
// own points: nothing to catalogue is skipped, any other refusal fails.
func sftpOwnPoints(storage sftpBackupStorage, client *sftp.Client) ([]protocol.BackupRecoveryPoint, error) {
	entries, err := client.ReadDir(path.Join(storage.root(), testBackupFolder))
	if err != nil {
		return nil, err
	}
	storage.client = client
	points := []protocol.BackupRecoveryPoint{}
	for _, entry := range entries {
		id := entry.Name()
		if !protocol.ValidSnapshotOperationID(id) {
			continue
		}
		manifest, digest, err := storage.readPoint(client, testBackupPointPath("cluster-1", id))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		protected, err := backupPointProtected(context.Background(), storage, testBackupPointPath("cluster-1", id))
		if err != nil {
			return nil, err
		}
		points = append(points, protocol.BackupRecoveryPoint{ID: id, Path: testBackupPointPath(manifest.ClusterID, id), RepositoryID: storage.repo.ID, ClusterID: manifest.ClusterID, ManifestSHA256: digest, Protected: protected})
	}
	return points, nil
}

// testVM1Spec is a minimal captured spec for VM "vm-1" as a manifest stores it.
var testVM1Spec = json.RawMessage(`{"id":"vm-1"}`)

// setTestCapturedSpec gives m a minimal captured spec for its source VM.
func setTestCapturedSpec(m *protocol.BackupManifest) {
	m.CapturedSpec = json.RawMessage(`{"id":"` + m.SourceVMID + `"}`)
	m.SpecSHA256 = sha256Hex(m.CapturedSpec)
}

// testSFTPPoint returns a valid one-disk manifest and its local artifact.
func testSFTPPoint(t *testing.T, clusterID, id string) (protocol.BackupManifest, map[string]string) {
	t.Helper()
	artifact := filepath.Join(t.TempDir(), "disk.qcow2")
	if err := os.WriteFile(artifact, []byte("disk"), 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("disk"))
	return protocol.BackupManifest{Version: protocol.BackupManifestVersion, RecoveryPointID: id, RepositoryID: "repo-1", ClusterID: clusterID,
		SourceVMID: "vm-1", CapturedAt: time.Now().UTC(), Consistency: protocol.BackupCaptureStopped,
		SpecSHA256: sha256Hex(testVM1Spec), CapturedSpec: testVM1Spec, DiskIdentitySHA256: strings.Repeat("0", 64), Complete: true, Success: 1,
		Disks: []protocol.BackupDiskArtifact{{Target: "vda", Filename: "disk.qcow2", Format: "qcow2", Size: 4, SHA256: hex.EncodeToString(sum[:])}}}, map[string]string{"disk.qcow2": artifact}
}

// publishTestSFTPPoint publishes raw as the point's manifest and catalogs it.
func publishTestSFTPPoint(t *testing.T, storage sftpBackupStorage, client *sftp.Client, manifest protocol.BackupManifest, files map[string]string, raw []byte) {
	t.Helper()
	if err := writeClusterBackupRepositories(storage.s, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{storage.repo.ID: storage.repo}}); err != nil {
		t.Fatal(err)
	}
	if _, err := storage.publishOnClient(context.Background(), client, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, files, raw); err != nil {
		t.Fatal(err)
	}
}

// Offering one plain host-key type at a time lets the client find a pinned
// Ed25519 or ECDSA key even when the server also has other keys and certificates.
func TestSFTPConnectFindsPinnedHostKeyType(t *testing.T) {
	plain := testSSHSigner(t)
	ca := testSSHSigner(t)
	cert := &ssh.Certificate{Key: plain.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"127.0.0.1"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(cert, plain)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaSigner, err := ssh.NewSignerFromKey(ecdsaKey)
	if err != nil {
		t.Fatal(err)
	}
	port := startTestSFTPServer(t, ecdsaSigner, plain, certSigner)
	privateKey := testSSHPrivateKey(t)
	for i, pinned := range []ssh.PublicKey{plain.PublicKey(), ecdsaSigner.PublicKey(), ca.PublicKey()} {
		storage := sftpBackupStorage{repo: protocol.BackupRepository{SFTPSource: &protocol.BackupSFTPSource{
			Host: "127.0.0.1", Port: port, HostKeySHA256: ssh.FingerprintSHA256(pinned),
		}}, credentials: protocol.StorageCredentials{Username: "backup", SSHPrivateKey: privateKey}}
		_, closeAll, err := storage.connect(context.Background())
		if i == 2 {
			if err == nil || !strings.Contains(err.Error(), "pinned") {
				t.Fatalf("unpinned host key accepted or misreported: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("pinned %s host key refused: %v", pinned.Type(), err)
		}
		closeAll()
	}
}

// Health probes require cluster authority and must clean up even if the first write fails.
func TestSFTPProbeChecksAuthorityAndCleansUp(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	store, repo := testSFTPRepository(t, root)
	repo.SiteName = "" // testBackupPointPath writes in the "site" folder
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		t.Fatal(err)
	}
	probes := func() []string {
		matches, _ := filepath.Glob(filepath.Join(root, ".nex-probe-*"))
		return matches
	}
	syncSFTPFile = func(*sftp.File) error { return errors.New("injected sync failure") }
	if err := backend.Probe(context.Background()); err == nil || len(probes()) != 0 {
		t.Fatalf("failed probe write left %v: %v", probes(), err)
	}
	syncSFTPFile = func(*sftp.File) error { return nil }
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(store)
	if err == nil {
		peer.Restricted = &clusterRestrictedRecord{Kind: clusterRestrictedSuperseded, Reason: clusterSupersededReason, Since: time.Now().UTC()}
		err = saveClusterPeer(store, peer)
	}
	clusterPeerMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	want := clusterAuthorityWritable(peer)
	if err := backend.Probe(context.Background()); err == nil || err.Error() != want.Error() {
		t.Fatalf("restricted host probed the repository: %v", err)
	}
}

// Exercise the public wrappers over SSH so restore copies preserve the underlying read error.
func TestSFTPPublicWrappersOverSSH(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	store, repo := testSFTPRepository(t, root)
	repo.SiteName = "" // testBackupPointPath writes in the "site" folder
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		t.Fatal(err)
	}
	manifest, files := testSFTPPoint(t, store.State.ClusterID, "point-1")
	if _, err := backend.Publish(context.Background(), testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, files); err != nil {
		t.Fatal(err)
	}
	restore := t.TempDir()
	missing := manifest
	missing.RecoveryPointID = "point-2"
	if err := backend.CopyPoint(context.Background(), testBackupPointPath("cluster-1", "point-2"), restore, missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing point copy returned %v", err)
	}
	if err := backend.CopyPoint(context.Background(), testBackupPointPath("cluster-1", "point-1"), restore, manifest); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(restore, "disk.qcow2")); err != nil || string(got) != "disk" {
		t.Fatalf("restored artifact %q: %v", got, err)
	}
	protector := backend.(sftpBackupStorage)
	if err := protector.SetProtected(context.Background(), testBackupPointPath("cluster-1", "point-1"), true); err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(context.Background(), protector, testBackupPointPath("cluster-1", "point-1")); err != nil || !protected {
		t.Fatalf("protection not reported: %t %v", protected, err)
	}
	if err := protector.SetProtected(context.Background(), testBackupPointPath("cluster-1", "point-1"), false); err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(context.Background(), protector, testBackupPointPath("cluster-1", "point-1")); err != nil || protected {
		t.Fatalf("protection not cleared: %t %v", protected, err)
	}
	entries, err := protector.List(context.Background(), testBackupFolder)
	if err != nil || !slices.ContainsFunc(entries, func(e protocol.BackupFileEntry) bool { return e.Name == "point-1" && e.Type == protocol.BackupFileDir }) {
		t.Fatalf("list omitted the point: %v %v", entries, err)
	}
	if got, err := protector.Read(context.Background(), testBackupFolder+"/point-1/disk.qcow2", 16); err != nil || string(got) != "disk" {
		t.Fatalf("read returned %q %v", got, err)
	}
}

// Publishing a nested point creates its missing parent folders and keeps its
// control files beside it.
func TestSFTPNestedPublishCreatesParents(t *testing.T) {
	client := testSFTPClient(t)
	stubSFTPSync(t, false)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	store := seedBackupMaster(t)
	storage := sftpBackupStorage{s: store, repo: protocol.BackupRepository{ID: "repo-1", ClusterID: store.State.ClusterID, SFTPSource: &protocol.BackupSFTPSource{Root: root}}}
	manifest, files := testSFTPPoint(t, store.State.ClusterID, "point-1")
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	pointPath := "site/cluster/vms/vm/point-1"
	digest, err := storage.publishOnClient(context.Background(), client, pointPath, manifest, files, raw)
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(filepath.Join(root, "site", "cluster", "vms", "vm")); err != nil || len(entries) != 1 {
		t.Fatalf("publish left more than the point beside it: %v %v", entries, err)
	}
	if _, observed, err := storage.readPoint(client, pointPath); err != nil || observed != digest {
		t.Fatalf("nested point unreadable: %v", err)
	}
	if _, _, err := storage.readPoint(client, testBackupPointPath("cluster-1", "point-1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("nested point readable at the legacy path: %v", err)
	}
}

// A root holding another cluster's points and a stale owner marker verifies, and
// its points read with their origin cluster.
func TestSFTPRootWithAnotherClustersPointsVerifies(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	store, repo := testSFTPRepository(t, root)
	repo.SiteName = "" // testBackupPointPath writes in the "site" folder
	if err := os.WriteFile(filepath.Join(root, "owner.json"), []byte(`{"repository":"other-repo","cluster":"cluster-other"}`), 0600); err != nil {
		t.Fatal(err)
	}
	pointPath := writeForeignSFTPPoint(t, root, "site/other/vms/vm", "point-9")
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Verify(context.Background()); err != nil {
		t.Fatal("root with another cluster's data did not verify:", err)
	}
	manifest, _, err := backend.StatPoint(context.Background(), pointPath)
	if err != nil || manifest.ClusterID != "cluster-other" || manifest.RepositoryID != "other-repo" {
		t.Fatalf("foreign point unreadable: %+v %v", manifest, err)
	}
	if err := backend.SetProtected(context.Background(), pointPath, true); !errors.Is(err, errBackupNotOwn) {
		t.Fatalf("foreign point protection changed without selecting its manifest: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(root, pointPath, ".nex-protected")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("foreign point gained a marker: %v", err)
	}
}

// writeForeignSFTPPoint writes a published point of cluster-other at dir/id.
func writeForeignSFTPPoint(t *testing.T, root, dir, id string) string {
	t.Helper()
	manifest, files := testSFTPPoint(t, "cluster-other", id)
	manifest.RepositoryID = "other-repo"
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	pointPath := path.Join(dir, id)
	point := filepath.Join(root, filepath.FromSlash(pointPath))
	disk, err := os.ReadFile(files["disk.qcow2"])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(point, 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{sftpManifestName: raw, "disk.qcow2": disk} {
		if err := os.WriteFile(filepath.Join(point, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return pointPath
}

// The read limit must accommodate the 102-byte marker for a maximum-length point ID.
func TestSFTPProtectsMaximumLengthPointID(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	store, repo := testSFTPRepository(t, root)
	repo.SiteName = "" // testBackupPointPath writes in the "site" folder
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	manifest, files := testSFTPPoint(t, store.State.ClusterID, id)
	if _, err := backend.Publish(context.Background(), testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, files); err != nil {
		t.Fatal(err)
	}
	if err := backend.SetProtected(context.Background(), testBackupPointPath("cluster-1", id), true); err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(context.Background(), backend, testBackupPointPath("cluster-1", id)); err != nil || !protected {
		t.Fatalf("maximum-length marker unreadable: %t %v", protected, err)
	}
	if err := backend.SetProtected(context.Background(), testBackupPointPath("cluster-1", id), false); err != nil {
		t.Fatal(err)
	}
}

func testSFTPReviewPoint(t *testing.T) (sftpBackupStorage, *sftp.Client, protocol.BackupManifest, map[string]string, []byte) {
	t.Helper()
	client := testSFTPClient(t)
	stubSFTPSync(t, false)
	store := seedBackupMaster(t)
	storage := sftpBackupStorage{s: store, repo: protocol.BackupRepository{ID: "repo-1", ClusterID: store.State.ClusterID,
		SFTPSource: &protocol.BackupSFTPSource{Root: t.TempDir()}}}
	if err := writeClusterBackupRepositories(store, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{storage.repo.ID: storage.repo}}); err != nil {
		t.Fatal(err)
	}
	manifest, files := testSFTPPoint(t, store.State.ClusterID, "point-1")
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return storage, client, manifest, files, raw
}

func TestSFTPResumedArtifactRetriesFailedSync(t *testing.T) {
	storage, client, manifest, files, raw := testSFTPReviewPoint(t)
	target := filepath.Join(storage.root(), testBackupFolder, ".staging-point-1", manifest.Disks[0].Filename)
	syncFailure := errors.New("injected artifact sync failure")
	syncSFTPFile = func(file *sftp.File) error {
		if file.Name() == target {
			return syncFailure
		}
		return nil
	}
	for attempt := range 2 {
		if _, err := storage.publishOnClient(context.Background(), client, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, files, raw); !errors.Is(err, syncFailure) {
			t.Fatalf("attempt %d accepted an artifact without durable sync: %v", attempt, err)
		}
		if _, err := os.Lstat(filepath.Join(storage.point(testBackupPointPath("cluster-1", "point-1")), sftpManifestName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed artifact sync published a manifest:", err)
		}
		if got, err := os.ReadFile(target); err != nil || string(got) != "disk" {
			t.Fatalf("exact reusable artifact was lost: %q %v", got, err)
		}
	}
	syncSFTPFile = func(*sftp.File) error { return nil }
	digest, err := storage.publishOnClient(context.Background(), client, testBackupPointPath("cluster-1", manifest.RecoveryPointID), manifest, files, raw)
	if err != nil || digest != sha256Hex(raw) {
		t.Fatalf("durable retry failed: %q %v", digest, err)
	}
}

// stallSFTPDirSync blocks the first directory sync of dir after skip earlier
// ones, which is how a stalled server holds a removal step.
func stallSFTPDirSync(t *testing.T, dir string, skip int32) (entered, release chan struct{}) {
	t.Helper()
	entered, release = make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	syncSFTPDir = func(_ *sftp.Client, name string) error {
		if name == dir && calls.Add(1) == skip+1 {
			close(entered)
			<-release
		}
		return nil
	}
	return entered, release
}

func requireSFTPMembershipFree(t *testing.T, s *Store, entered, release chan struct{}) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(time.Minute):
		t.Fatal("the operation never reached the stalled step")
	}
	member := make(chan struct{})
	go func() { Membership(s); close(member) }()
	select {
	case <-member:
	case <-time.After(time.Minute):
		close(release)
		t.Fatal("Membership blocked on clusterPeerMu during SFTP I/O")
	}
}

func TestSFTPDeleteRemovesFilesWithoutClusterPeerLock(t *testing.T) {
	client := testSFTPClient(t)
	stubSFTPSync(t, true)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	store := seedBackupMaster(t)
	storage := sftpBackupStorage{s: store, repo: protocol.BackupRepository{ID: "repo-1", ClusterID: store.State.ClusterID, SFTPSource: &protocol.BackupSFTPSource{Root: root}}}
	manifest, files := testSFTPPoint(t, store.State.ClusterID, "point-1")
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	publishTestSFTPPoint(t, storage, client, manifest, files, raw)
	entered, release := stallSFTPDirSync(t, filepath.Join(root, testBackupFolder), 0)
	storage.client = client
	done := make(chan error, 1)
	go func() {
		done <- storage.Delete(context.Background(), testBackupPointPath("cluster-1", "point-1"))
	}()
	requireSFTPMembershipFree(t, store, entered, release)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// stallingConn blocks the next write once armed, holding the request that follows.
type stallingConn struct {
	net.Conn
	armed            atomic.Bool
	entered, release chan struct{}
}

func (c *stallingConn) Write(p []byte) (int, error) {
	if c.armed.CompareAndSwap(true, false) {
		close(c.entered)
		<-c.release
	}
	return c.Conn.Write(p)
}

func TestSFTPSetProtectedReadsOutsideClusterPeerLock(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	server, err := sftp.NewServer(serverConn)
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	conn := &stallingConn{Conn: clientConn, entered: make(chan struct{}), release: make(chan struct{})}
	client, err := sftp.NewClientPipe(conn, conn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	stubSFTPSync(t, true)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, testBackupFolder), 0755); err != nil {
		t.Fatal(err)
	}
	store := seedBackupMaster(t)
	storage := sftpBackupStorage{s: store, repo: protocol.BackupRepository{ID: "repo-1", ClusterID: store.State.ClusterID, SFTPSource: &protocol.BackupSFTPSource{Root: root}}}
	manifest, files := testSFTPPoint(t, store.State.ClusterID, "point-1")
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	publishTestSFTPPoint(t, storage, client, manifest, files, raw)
	conn.armed.Store(true)
	done := make(chan error, 1)
	storage.client = client
	go func() {
		done <- storage.SetProtected(context.Background(), testBackupPointPath("cluster-1", "point-1"), true)
	}()
	requireSFTPMembershipFree(t, store, conn.entered, conn.release)
	close(conn.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if protected, err := backupPointProtected(context.Background(), storage, testBackupPointPath("cluster-1", "point-1")); err != nil || !protected {
		t.Fatalf("point not protected: %v %v", protected, err)
	}
}

// A server that offers only a host key type Core never negotiates has not
// presented a different key, so the error must not say the pin differs.
func TestSFTPConnectReportsUnsupportedHostKeyTypes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaOnly, err := ssh.NewSignerWithAlgorithms(signer.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
	if err != nil {
		t.Fatal(err)
	}
	port := startTestSFTPServer(t, rsaOnly)
	storage := sftpBackupStorage{repo: protocol.BackupRepository{SFTPSource: &protocol.BackupSFTPSource{
		Host: "127.0.0.1", Port: port, HostKeySHA256: ssh.FingerprintSHA256(rsaOnly.PublicKey()),
	}}, credentials: protocol.StorageCredentials{Username: "backup", SSHPrivateKey: testSSHPrivateKey(t)}}
	_, closeAll, err := storage.connect(context.Background())
	if err == nil {
		closeAll()
		t.Fatal("a server with only an unsupported host key type connected")
	}
	if strings.Contains(err.Error(), "differs") || !strings.Contains(err.Error(), "host key type") {
		t.Fatalf("unsupported host key type misreported: %v", err)
	}
}

// A point whose artifact cannot be looked at, as on an I/O error, is unread, not damaged: only a
// missing artifact or one of the wrong size is damage. The point folder's path is so long that
// a 200-byte artifact name in it fails with "name too long" while its manifest still reads,
// which no permission bit (and so no root) changes.
func TestStatPointReportsOnlyAMissingOrResizedArtifactAsDamaged(t *testing.T) {
	store := seedBackupMaster(t)
	pointPath := testBackupPointPath("cluster-1", "point-1")
	mount := t.TempDir()
	for len(mount) < 3700 {
		mount = filepath.Join(mount, strings.Repeat("d", 200))
	}
	mount = filepath.Join(mount, strings.Repeat("d", 3920-len(mount)-1))
	pointDir := filepath.Join(mount, filepath.FromSlash(pointPath))
	if err := os.MkdirAll(pointDir, 0o755); err != nil {
		t.Fatal(err)
	}
	filesystem := restoreFilesystemTestBackend(t, store, mount)
	stubSFTPSync(t, false)
	sftpStorage := sftpBackupStorage{s: store, repo: protocol.BackupRepository{ID: "repo-1", ClusterID: store.State.ClusterID,
		SFTPSource: &protocol.BackupSFTPSource{Root: mount}}}
	client := testSFTPClient(t)
	stat := map[string]func() error{
		"filesystem": func() error { _, _, err := filesystem.StatPoint(context.Background(), pointPath); return err },
		"sftp":       func() error { _, _, err := sftpStorage.readPoint(client, pointPath); return err },
	}
	publish := func(filename string) {
		t.Helper()
		manifest, _ := testSFTPPoint(t, "cluster-1", "point-1")
		manifest.Disks[0].Filename = filename
		raw, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pointDir, "manifest.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var damage backupPointDamaged
	publish(strings.Repeat("a", 194) + ".qcow2")
	for kind, check := range stat {
		if err := check(); err == nil || errors.As(err, &damage) || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: an artifact that could not be looked at = %v", kind, err)
		}
	}
	publish("disk.qcow2")
	for kind, check := range stat {
		if err := check(); !errors.As(err, &damage) {
			t.Fatalf("%s: a missing artifact = %v", kind, err)
		}
	}
	if err := os.WriteFile(filepath.Join(pointDir, "disk.qcow2"), []byte("disk!"), 0o600); err != nil {
		t.Fatal(err)
	}
	for kind, check := range stat {
		if err := check(); !errors.As(err, &damage) {
			t.Fatalf("%s: an artifact of the wrong size = %v", kind, err)
		}
	}
	if err := os.WriteFile(filepath.Join(pointDir, "disk.qcow2"), []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	for kind, check := range stat {
		if err := check(); err != nil {
			t.Fatalf("%s: an intact point = %v", kind, err)
		}
	}
}

// nativeSFTPBackupRepository serves a repository through OpenSSH's own sftp-server, whose
// rename, exclusive create and fsync are what a real SFTP repository answers with.
func nativeSFTPBackupRepository(t *testing.T) sftpBackupStorage {
	t.Helper()
	const server = "/usr/lib/openssh/sftp-server"
	if _, err := os.Stat(server); err != nil {
		t.Skip(err)
	}
	hostKey := testSSHSigner(t)
	port := startTestSFTPSubsystem(t, func(channel ssh.Channel) {
		cmd := exec.Command(server)
		cmd.Stdin, cmd.Stdout = channel, channel
		_ = cmd.Run()
	}, hostKey)
	store := seedBackupMaster(t)
	credentials := protocol.StorageCredentials{Username: "backup", SSHPrivateKey: testSSHPrivateKey(t)}
	repo := protocol.BackupRepository{
		ID: "repo-1", ClusterID: store.State.ClusterID, Kind: protocol.BackupRepoKindSFTP, Name: "Backup",
		SFTPSource: &protocol.BackupSFTPSource{Host: "127.0.0.1", Port: port, Root: t.TempDir(), HostKeySHA256: ssh.FingerprintSHA256(hostKey.PublicKey())},
	}
	repo, err := prepareSFTPBackupRepository(context.Background(), repo, credentials)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeClusterBackupRepositories(store, clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{repo.ID: repo}}); err != nil {
		t.Fatal(err)
	}
	return sftpBackupStorage{s: store, repo: repo, credentials: credentials}
}

func nativeSFTPBackendCase(t *testing.T) backendCase {
	t.Helper()
	backend := nativeSFTPBackupRepository(t)
	return localBackendCase(backend.s, backend, backend.root())
}

func TestSFTPNativeServerBackendBehaviour(t *testing.T) {
	t.Run("publish retry", func(t *testing.T) { testPublishRetryReusesOwnStaging(t, nativeSFTPBackendCase(t)) })
	t.Run("abort fence", func(t *testing.T) { testAbortFenceBlocksLatePublish(t, nativeSFTPBackendCase(t), true) })
	t.Run("delete crash", func(t *testing.T) { testDeleteRenameThenRemoveSurvivesCrash(t, nativeSFTPBackendCase(t)) })
	t.Run("own prefix", func(t *testing.T) { testWriteOutsideOwnPrefixRefused(t, nativeSFTPBackendCase(t)) })
	t.Run("protection", func(t *testing.T) { testProtectionIsOneMarker(t, nativeSFTPBackendCase(t)) })
}

// A CBT chain on a real SFTP server publishes, refuses its parent's delete, restores flattened
// and deletes leaf first.
func TestSFTPCBTNativeRepository(t *testing.T) {
	for _, executable := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(executable); err != nil {
			t.Skip(err)
		}
	}
	ctx := context.Background()
	backend := nativeSFTPBackupRepository(t)
	const folder = "site/cluster-1/vms/vm-1/"
	const disk = "disk.qcow2"
	source := t.TempDir()
	run := func(dir, command string, args ...string) {
		t.Helper()
		cmd := exec.Command(command, args...)
		cmd.Dir = dir
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", command, err, output)
		}
	}
	for _, id := range []string{"root", "leaf"} {
		if err := os.Mkdir(filepath.Join(source, id), 0700); err != nil {
			t.Fatal(err)
		}
	}
	rootDir, leafDir := filepath.Join(source, "root"), filepath.Join(source, "leaf")
	run(rootDir, "qemu-img", "create", "-f", "qcow2", disk, "2M")
	run(rootDir, "qemu-io", "-f", "qcow2", "-c", "write -P 0x6a 0 1M", disk)
	run(leafDir, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", "../root/"+disk, disk)
	run(leafDir, "qemu-io", "-f", "qcow2", "-c", "write -z 0 64k", disk)
	point := func(id string, cbt protocol.BackupCBT) (protocol.BackupManifest, map[string]string) {
		t.Helper()
		manifest, _ := testSFTPPoint(t, backend.s.State.ClusterID, id)
		manifest.CBT = &cbt
		filename := filepath.Join(source, id, disk)
		digest, size, err := backupFileDigest(ctx, filename)
		if err != nil {
			t.Fatal(err)
		}
		manifest.Disks[0].SHA256, manifest.Disks[0].Size = digest, size
		return manifest, map[string]string{disk: filename}
	}
	root, rootFiles := point("root", protocol.BackupCBT{Checkpoint: "cp-root", RootID: "root"})
	rootDigest, err := backend.Publish(ctx, folder+"root", root, rootFiles)
	if err != nil {
		t.Fatal(err)
	}
	leaf, leafFiles := point("leaf", protocol.BackupCBT{Checkpoint: "cp-leaf", RootID: "root", ParentID: "root", ParentSHA256: rootDigest, Depth: 1})
	if _, err := backend.Publish(ctx, folder+"leaf", leaf, rootFiles); err == nil {
		t.Fatal("published a delta with incorrect artifact bytes")
	}
	if _, _, err := backend.StatPoint(ctx, folder+"leaf"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted upload is visible: %v", err)
	}
	leafDigest, err := backend.Publish(ctx, folder+"leaf", leaf, leafFiles)
	if err != nil {
		t.Fatal(err)
	}
	if replay, err := backend.Publish(ctx, folder+"leaf", leaf, leafFiles); err != nil || replay != leafDigest {
		t.Fatalf("publish replay returned %q: %v", replay, err)
	}
	if err := checkBackupPointDependents(ctx, backend, backupPointFromManifest(root, backend.repo.ID, folder+"root", rootDigest), nil); !errors.Is(err, errBackupHasDependent) {
		t.Fatalf("parent delete check returned %v", err)
	}
	staging := t.TempDir()
	src, err := stageRestorePoint(ctx, backend, folder+"leaf", staging, leaf)
	if err != nil {
		t.Fatal(err)
	}
	run(staging, "qemu-io", "-f", "qcow2", "-c", "read -P 0 0 64k", "-c", "read -P 0x6a 64k 960k", src.Disks[0].Filename)
	for _, id := range []string{"leaf", "root"} {
		if err := backend.Delete(ctx, folder+id); err != nil {
			t.Fatalf("delete %s: %v", id, err)
		}
	}
	if _, err := os.Stat(filepath.Join(backend.root(), folder)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted chain left its folder: %v", err)
	}
}

func TestSFTPBaseSealRetriesDirectorySyncAndListsInOneSession(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, repo := testSFTPRepository(t, root)
	repo.SiteName = ""
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		t.Fatal(err)
	}
	point := testBackupPointPath("cluster-1", "leaf")
	leaf, files := testSFTPPoint(t, store.State.ClusterID, "leaf")
	leaf.CBT = &protocol.BackupCBT{Checkpoint: "cp-leaf", RootID: "parent", ParentID: "parent", ParentSHA256: strings.Repeat("a", 64), Depth: 1}
	digest, err := backend.Publish(ctx, point, leaf, files)
	if err != nil {
		t.Fatal(err)
	}
	location := path.Join(point, digest, "leaf")
	fail := path.Join(root, point, digest)
	injected := errors.New("directory sync failed")
	syncSFTPDir = func(_ *sftp.Client, name string) error {
		if name == fail {
			return injected
		}
		return nil
	}
	if _, err := backend.Publish(ctx, location, rollingManifest(leaf), files); !errors.Is(err, injected) {
		t.Fatalf("post-rename failure: %v", err)
	}
	_, baseDigest, err := backend.StatPoint(ctx, location)
	if err != nil {
		t.Fatal(err)
	}
	for _, sealed := range []bool{false, true} {
		for _, fail = range []string{path.Join(root, point, digest), path.Join(root, point)} {
			if err := backend.SealBase(ctx, location, baseDigest); !errors.Is(err, injected) {
				t.Fatalf("sealed=%v: missed sync failure at %s: %v", sealed, fail, err)
			}
		}
		fail = ""
		if err := backend.SealBase(ctx, location, baseDigest); err != nil {
			t.Fatal(err)
		}
	}
	// An interrupted delete may leave the parent folder without a manifest.
	if err := os.Mkdir(path.Join(root, path.Dir(point), "parent"), 0700); err != nil {
		t.Fatal(err)
	}
	before := testSFTPConnections.Load()
	listing, err := store.scanBackupListing(ctx, backend, repo.ID)
	if err != nil || listing.Incomplete || len(listing.Points) != 1 || listing.Points[0].BackupType != protocol.BackupTypeFull || listing.Points[0].Unrestorable != "" {
		t.Fatalf("consolidated listing: %+v, %v", listing, err)
	}
	if count := testSFTPConnections.Load() - before; count != 1 {
		t.Fatalf("listing used %d SSH sessions", count)
	}
}

func TestSFTPStreamedPublishCleansUpFaultsAndRetriesStalePartial(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	store, repo := testSFTPRepository(t, root)
	repo.SiteName = ""
	backend, err := openBackupRepositoryStorage(store, repo)
	if err != nil {
		t.Fatal(err)
	}
	const header = 64 << 10
	payload := make([]byte, 8<<20+header)
	payload[0], payload[len(payload)-1] = 0x11, 0x22
	point := testBackupPointPath(store.State.ClusterID, "stream-retry")
	staging := filepath.Join(root, path.Dir(point), ".staging-stream-retry")
	stagedDisk := filepath.Join(staging, "vda.qcow2")

	baseManifest := func() protocol.BackupManifest {
		m, _ := testSFTPPoint(t, store.State.ClusterID, "stream-retry")
		m.Disks = []protocol.BackupDiskArtifact{{Target: "vda", Filename: "vda.qcow2", Format: "qcow2"}}
		return m
	}

	// A failed capture must remove the partial file from remote staging.
	failStream := vmhost.BackupStream{Target: "vda", MaxBytes: int64(len(payload)), Capture: func(_ context.Context, w io.WriterAt) error {
		if _, err := w.WriteAt(payload[header:], header); err != nil {
			return err
		}
		return io.ErrUnexpectedEOF
	}}
	if _, err := backend.Publish(ctx, point, baseManifest(), nil, failStream); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("interrupted SFTP stream returned %v, want ErrUnexpectedEOF", err)
	}
	if _, err := os.Stat(stagedDisk); !os.IsNotExist(err) {
		t.Fatalf("interrupted SFTP stream left partial disk behind: %v", err)
	}

	// A crash can leave a partial file for the retry to replace.
	if err := os.MkdirAll(staging, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedDisk, []byte("stale partial"), 0600); err != nil {
		t.Fatal(err)
	}
	goodStream := vmhost.BackupStream{Target: "vda", MaxBytes: int64(len(payload)), Capture: func(_ context.Context, w io.WriterAt) error {
		if _, err := w.WriteAt(payload[header:], header); err != nil {
			return err
		}
		_, err := w.WriteAt(payload[:header], 0)
		return err
	}}
	digest, err := backend.Publish(ctx, point, baseManifest(), nil, goodStream)
	if err != nil || digest == "" {
		t.Fatalf("SFTP streamed retry after stale partial failed: %q, %v", digest, err)
	}
	saved, err := os.ReadFile(filepath.Join(root, point, "vda.qcow2"))
	if err != nil || !bytes.Equal(saved, payload) {
		t.Fatalf("published SFTP streamed disk mismatch: len=%d err=%v", len(saved), err)
	}
	manifest, gotDigest, err := backend.StatPoint(ctx, point)
	if err != nil || gotDigest != digest || manifest.Disks[0].Size != int64(len(payload)) || manifest.Disks[0].SHA256 != sha256Hex(payload) {
		t.Fatalf("StatPoint after SFTP stream: %+v %q %v", manifest.Disks, gotDigest, err)
	}
}
