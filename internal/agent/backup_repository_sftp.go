// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const sftpManifestName = "manifest.json"

var syncSFTPFile = func(file *sftp.File) error { return file.Sync() }
var syncSFTPDir = syncSFTPPath
var sftpSyncSupported = func(client *sftp.Client) bool {
	version, ok := client.HasExtension("fsync@openssh.com")
	return ok && version == "1"
}

// sftpIOTimeout is the keepalive interval. A connection that receives nothing
// for three intervals fails, so a stalled server cannot hold an operation
// forever while a slow but progressing transfer survives missed keepalives.
var sftpIOTimeout = 30 * time.Second

func syncSFTPPath(client *sftp.Client, name string) error {
	file, err := client.Open(name)
	if err != nil {
		return err
	}
	syncErr := syncSFTPFile(file)
	closeErr := file.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

type sftpBackupStorage struct {
	s           *Store
	repo        protocol.BackupRepository
	credentials protocol.StorageCredentials
	// client, when set, is a session's connected and verified client that every call reuses.
	client *sftp.Client
}

func newSFTPBackupStorage(s *Store, repo protocol.BackupRepository) (backupRepositoryStorage, error) {
	credentials, err := ResolveBackupCredential(s, repo)
	if err != nil {
		return nil, err
	}
	return newSFTPBackupStorageWithCredential(s, repo, credentials)
}

func newSFTPBackupStorageWithCredential(s *Store, repo protocol.BackupRepository, credentials protocol.StorageCredentials) (backupRepositoryStorage, error) {
	if repo.Kind != protocol.BackupRepoKindSFTP || repo.SFTPSource == nil || repo.Valid() != nil {
		return nil, ErrBackupInvalid
	}
	if !validSFTPCredentials(credentials) {
		return nil, errors.New("backup SFTP credentials are incomplete")
	}
	if repo.RemoteIdentity == nil || repo.RemoteIdentity.Fingerprint != sftpIdentity(repo.SFTPSource, credentials.Username) {
		return nil, errors.New("backup SFTP remote identity is not established")
	}
	return sftpBackupStorage{s: s, repo: repo, credentials: credentials}, nil
}

func validSFTPCredentials(c protocol.StorageCredentials) bool {
	return c.Username != "" && c.SSHPrivateKey != "" && !strings.ContainsAny(c.Username, "\x00\r\n")
}

// prepareSFTPBackupRepository records the root's exact pinned endpoint/account
// identity after a fresh authenticated probe. A root may already hold points.
func prepareSFTPBackupRepository(ctx context.Context, repo protocol.BackupRepository, credentials protocol.StorageCredentials) (protocol.BackupRepository, error) {
	if repo.Kind != protocol.BackupRepoKindSFTP || repo.SFTPSource == nil || repo.Valid() != nil || !validSFTPCredentials(credentials) {
		return protocol.BackupRepository{}, ErrBackupInvalid
	}
	storage := sftpBackupStorage{repo: repo, credentials: credentials}
	client, closeAll, err := storage.connect(ctx)
	if err != nil {
		return protocol.BackupRepository{}, err
	}
	defer closeAll()
	observedIdentity := sftpIdentity(repo.SFTPSource, credentials.Username)
	if repo.RemoteIdentity != nil && repo.RemoteIdentity.Fingerprint != observedIdentity {
		return protocol.BackupRepository{}, ErrBackupConflict
	}
	repo.RemoteIdentity = &protocol.BackupRemoteIdentity{Fingerprint: observedIdentity}
	storage.repo = repo
	if err := storage.verify(client); err != nil {
		return protocol.BackupRepository{}, err
	}
	if err := storage.probeOnClient(ctx, client); err != nil {
		return protocol.BackupRepository{}, err
	}
	return repo, nil
}

// session binds the storage to one connected, verified client, so a repository walk's many
// reads cost one SSH handshake.
func (b sftpBackupStorage) session(ctx context.Context) (backupRepositoryStorage, func(), error) {
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := b.verify(client); err != nil {
		closeAll()
		return nil, nil, err
	}
	b.client = client
	return b, closeAll, nil
}

func (b sftpBackupStorage) connect(ctx context.Context) (*sftp.Client, func(), error) {
	if b.client != nil {
		return b.client, func() {}, nil
	}
	return b.dial(ctx)
}

func (b sftpBackupStorage) dial(ctx context.Context) (*sftp.Client, func(), error) {
	key, err := ssh.ParsePrivateKey([]byte(b.credentials.SSHPrivateKey))
	if err != nil {
		return nil, nil, errors.New("backup SFTP private key is invalid")
	}
	port := b.repo.SFTPSource.Port
	if port == 0 {
		port = 22
	}
	address := net.JoinHostPort(b.repo.SFTPSource.Host, fmt.Sprint(port))
	anyOffered := false
	var sshConnection ssh.Conn
	var channels <-chan ssh.NewChannel
	var requests <-chan *ssh.Request
	var stopCancel func() bool
	var transport net.Conn
	for _, algorithms := range sftpHostKeyAlgorithms {
		pinned, offered := false, false
		config := &ssh.ClientConfig{
			User:              b.credentials.Username,
			Auth:              []ssh.AuthMethod{ssh.PublicKeys(key)},
			HostKeyAlgorithms: algorithms,
			HostKeyCallback: func(host string, remote net.Addr, key ssh.PublicKey) error {
				offered = true
				err := sftpPinnedHostKey(b.repo.SFTPSource.HostKeySHA256)(host, remote, key)
				pinned = err == nil
				return err
			},
		}
		conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", address)
		if err != nil {
			return nil, nil, err
		}
		stopCancel = context.AfterFunc(ctx, func() { conn.Close() })
		// NewClientConn ignores ClientConfig.Timeout; the read deadline bounds the handshake too.
		sshConnection, channels, requests, err = ssh.NewClientConn(progressConn{conn, 3 * sftpIOTimeout}, address, config)
		if err == nil {
			transport = conn
			break
		}
		stopCancel()
		conn.Close()
		anyOffered = anyOffered || offered
		var negotiation *ssh.AlgorithmNegotiationError
		if pinned || ctx.Err() != nil || !offered && !errors.As(err, &negotiation) {
			return nil, nil, err
		}
	}
	if sshConnection == nil {
		if !anyOffered {
			return nil, nil, errors.New("backup SFTP server offers no supported host key type")
		}
		return nil, nil, errors.New("backup SFTP host key differs from pinned key")
	}
	done := make(chan struct{})
	sshClient := ssh.NewClient(sshConnection, channels, requests)
	go func() {
		ticker := time.NewTicker(sftpIOTimeout)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
			}
			// Replies keep an idle connection reading. A reply queued behind a
			// busy link may be late; only silence fails the connection.
			if _, _, err := sshClient.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				return
			}
		}
	}()
	client, err := sftp.NewClient(sshClient, sftp.UseConcurrentWrites(true))
	if err != nil {
		close(done)
		stopCancel()
		sshClient.Close()
		return nil, nil, err
	}
	closeAll := func() {
		close(done)
		stopCancel()
		transport.Close()
		client.Close()
		sshClient.Close()
	}
	return client, closeAll, nil
}

// sftpHostKeyAlgorithms offers one plain host-key type per handshake. Only one
// key is pinned, and Go would otherwise negotiate a certificate or the server's
// ECDSA or RSA key ahead of the Ed25519 key an operator usually pins.
var sftpHostKeyAlgorithms = [][]string{
	{ssh.KeyAlgoED25519},
	{ssh.KeyAlgoECDSA256},
	{ssh.KeyAlgoECDSA384},
	{ssh.KeyAlgoECDSA521},
	{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
}

func sftpPinnedHostKey(fingerprint string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if ssh.FingerprintSHA256(key) != fingerprint {
			return errors.New("backup SFTP host key differs from pinned key")
		}
		return nil
	}
}

func (b sftpBackupStorage) root() string { return b.repo.SFTPSource.Root }

// point is the remote folder of the point at repo-relative pointPath.
func (b sftpBackupStorage) point(pointPath string) string { return path.Join(b.root(), pointPath) }

// parent is the remote parent folder of the point at pointPath.
func (b sftpBackupStorage) parent(pointPath string) string {
	return path.Join(b.root(), path.Dir(pointPath))
}

func validSFTPPointPath(pointPath string) bool {
	return protocol.ValidBackupExplorerPath(pointPath) && protocol.ValidBackupPointPath(pointPath, path.Base(pointPath))
}

// sftpFolderRetries bounds how often publication makes a folder again after another host's delete removed it.
const sftpFolderRetries = 5

// checkFolders walks the repo-relative folder dir one component at a time with
// Lstat. A missing component is os.ErrNotExist unless create makes it; a
// symlinked or non-folder component is ErrBackupConflict.
func (b sftpBackupStorage) checkFolders(client *sftp.Client, dir string, create bool) error {
	current := b.root()
	if dir == "." {
		dir = ""
	}
	for _, name := range strings.Split(dir, "/") {
		if name == "" {
			continue
		}
		next := path.Join(current, name)
		info, err := client.Lstat(next)
		// Another host's delete can remove an empty folder again before it is used.
		for retries := 0; create && errors.Is(err, os.ErrNotExist) && retries < sftpFolderRetries; retries++ {
			mkdirErr := client.Mkdir(next)
			if mkdirErr == nil {
				if err := syncSFTPDir(client, current); err != nil {
					return err
				}
			}
			if info, err = client.Lstat(next); err != nil && mkdirErr != nil {
				err = mkdirErr
			}
		}
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return ErrBackupConflict
		}
		current = next
	}
	return nil
}

func (b sftpBackupStorage) List(ctx context.Context, dir string) ([]protocol.BackupFileEntry, error) {
	if !protocol.ValidBackupExplorerPath(dir) {
		return nil, ErrBackupInvalid
	}
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return nil, err
	}
	if err := b.checkFolders(client, dir, false); err != nil {
		return nil, err
	}
	infos, err := client.ReadDir(path.Join(b.root(), dir))
	if err != nil {
		return nil, err
	}
	entries := make([]protocol.BackupFileEntry, 0, len(infos))
	for _, info := range infos {
		entry := protocol.BackupFileEntry{Name: info.Name(), Type: protocol.BackupFileOther, Modified: info.ModTime()}
		switch mode := info.Mode(); {
		case mode&os.ModeSymlink != 0:
		case mode.IsDir():
			entry.Type = protocol.BackupFileDir
		case mode.IsRegular():
			entry.Type, entry.Size = protocol.BackupFileFile, info.Size()
		}
		entries = append(entries, entry)
	}
	slices.SortFunc(entries, func(x, y protocol.BackupFileEntry) int { return strings.Compare(x.Name, y.Name) })
	return entries, ctx.Err()
}

func (b sftpBackupStorage) Read(ctx context.Context, file string, limit int64) ([]byte, error) {
	if file == "" || !protocol.ValidBackupExplorerPath(file) {
		return nil, ErrBackupInvalid
	}
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return nil, err
	}
	if err := b.checkFolders(client, path.Dir(file), false); err != nil {
		return nil, err
	}
	return b.readFile(client, path.Join(b.root(), file), limit)
}

// checkRoot confirms the root is the configured real directory on a server
// with durable file sync.
func (b sftpBackupStorage) checkRoot(client *sftp.Client) error {
	root := b.root()
	canonical, err := client.RealPath(root)
	if err != nil || canonical != root {
		return errors.New("backup SFTP root identity changed")
	}
	info, err := client.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("backup SFTP root is unavailable")
	}
	if !sftpSyncSupported(client) {
		return errors.New("backup SFTP server does not support durable file sync")
	}
	return nil
}

func (b sftpBackupStorage) verify(client *sftp.Client) error {
	if client == b.client {
		return nil // The session verified its client.
	}
	if err := b.checkRoot(client); err != nil {
		return err
	}
	fingerprint := sftpIdentity(b.repo.SFTPSource, b.credentials.Username)
	if b.repo.RemoteIdentity == nil || b.repo.RemoteIdentity.Fingerprint != fingerprint {
		return errors.New("backup SFTP remote identity changed")
	}
	return nil
}

func sftpIdentity(source *protocol.BackupSFTPSource, user string) string {
	port := source.Port
	if port == 0 {
		port = 22
	}
	return sha256Hex([]byte(net.JoinHostPort(source.Host, fmt.Sprint(port)) + "\x00" + source.HostKeySHA256 + "\x00" + source.Root + "\x00" + user))
}

func (b sftpBackupStorage) Verify(ctx context.Context) error {
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	return b.verify(client)
}

func (b sftpBackupStorage) Probe(ctx context.Context) error {
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return err
	}
	// Preparation has no store; its caller checks authority.
	if b.s != nil {
		if err := requireClusterAuthorityWritable(b.s); err != nil {
			return err
		}
	}
	return b.probeOnClient(ctx, client)
}

// probeOnClient proves the server honors exclusive create and refuses to
// overwrite a rename target, both durably synced.
func (b sftpBackupStorage) probeOnClient(ctx context.Context, client *sftp.Client) (probeErr error) {
	name := path.Join(b.root(), ".nex-probe-"+fmt.Sprint(time.Now().UnixNano()))
	renamed := name + "-renamed"
	collision := name + "-collision"
	defer func() {
		for _, candidate := range []string{name, renamed, collision} {
			if removeErr := client.Remove(candidate); removeErr == nil {
				if syncErr := syncSFTPDir(client, b.root()); probeErr == nil {
					probeErr = syncErr
				}
			} else if !errors.Is(removeErr, os.ErrNotExist) && probeErr == nil {
				probeErr = removeErr
			}
		}
	}()
	if err := b.writeExclusive(client, name, strings.NewReader("probe")); err != nil {
		return err
	}
	if err := b.writeExclusive(client, name, strings.NewReader("collision")); err == nil {
		return errors.New("backup SFTP server ignored exclusive create")
	}
	if err := client.Rename(name, renamed); err != nil {
		return err
	}
	if err := syncSFTPDir(client, b.root()); err != nil {
		return err
	}
	if err := b.writeExclusive(client, collision, strings.NewReader("occupied")); err != nil {
		return err
	}
	if err := client.Rename(renamed, collision); err == nil {
		return errors.New("backup SFTP server overwrote an existing rename target")
	}
	for file, want := range map[string]string{collision: "occupied", renamed: "probe"} {
		if data, err := b.readFile(client, file, 16); err != nil || string(data) != want {
			return errors.New("backup SFTP rename changed existing data")
		}
	}
	return ctx.Err()
}

func (b sftpBackupStorage) readFile(client *sftp.Client, name string, limit int64) ([]byte, error) {
	info, err := client.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, ErrBackupConflict
	}
	file, err := client.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("backup SFTP file read failed")
	}
	return data, nil
}

func (b sftpBackupStorage) writeExclusive(client *sftp.Client, name string, source io.Reader) error {
	file, err := client.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	_, writeErr := io.Copy(file, source)
	if writeErr == nil {
		writeErr = syncSFTPFile(file)
	}
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return syncSFTPDir(client, path.Dir(name))
}

// readPoint checks the published manifest and artifact sizes without reading artifact
// content. Nothing published at the point, such as an abort marker, is os.ErrNotExist.
func (b sftpBackupStorage) readPoint(client *sftp.Client, pointPath string) (protocol.BackupManifest, string, error) {
	if !protocol.ValidBackupStoragePath(pointPath, path.Base(pointPath)) {
		return protocol.BackupManifest{}, "", ErrBackupInvalid
	}
	id := path.Base(pointPath)
	if err := b.checkFolders(client, path.Dir(pointPath), false); err != nil {
		return protocol.BackupManifest{}, "", err
	}
	info, err := client.Lstat(b.point(pointPath))
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	if info.Mode().IsRegular() {
		return protocol.BackupManifest{}, "", os.ErrNotExist // an abort marker holds the name
	}
	if !info.IsDir() {
		return protocol.BackupManifest{}, "", ErrBackupConflict
	}
	raw, err := b.readFile(client, path.Join(b.point(pointPath), sftpManifestName), protocol.BackupManifestMaxBytes)
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	var manifest protocol.BackupManifest
	if json.Unmarshal(raw, &manifest) != nil || manifest.Valid() != nil || manifest.RecoveryPointID != id {
		return protocol.BackupManifest{}, "", backupPointDamaged("the manifest of backup " + id + " is invalid")
	}
	if len(manifest.Volumes) > 0 {
		info, err := client.Lstat(path.Join(b.point(pointPath), vmhost.BackupVolumesFolder))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return protocol.BackupManifest{}, "", err
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return protocol.BackupManifest{}, "", backupPointDamaged("the volumes folder of backup " + id + " is missing or not a folder")
		}
	}
	for _, artifact := range vmhost.BackupArtifacts(manifest) {
		if err := b.statArtifact(client, path.Join(b.point(pointPath), artifact.Filename), artifact.Size); err != nil {
			return protocol.BackupManifest{}, "", err
		}
	}
	return manifest, sha256Hex(raw), nil
}

// statArtifact reports a missing or resized artifact as damage, and returns any other error,
// such as a read failure, as it is.
func (b sftpBackupStorage) statArtifact(client *sftp.Client, name string, size int64) error {
	info, err := client.Lstat(name)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return backupPointDamaged("backup artifact " + path.Base(name) + " is missing or changed on the destination")
	}
	return nil
}

func (b sftpBackupStorage) checkArtifact(ctx context.Context, client *sftp.Client, name string, size int64, digest string) error {
	if err := b.statArtifact(client, name, size); err != nil {
		return err
	}
	file, err := client.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	progress := vmhost.TransferProgressFrom(ctx)
	progress.Begin(protocol.BackupProgressVerify, 0, size)
	actual, sum, err := hashLimited(ctxReader{ctx, progress.Reader(file)}, size)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err != nil || actual != size || sum != digest {
		return errors.New("backup SFTP artifact digest differs")
	}
	return nil
}

func (b sftpBackupStorage) StatPoint(ctx context.Context, pointPath string) (protocol.BackupManifest, string, error) {
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return protocol.BackupManifest{}, "", err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return protocol.BackupManifest{}, "", err
	}
	return b.readPoint(client, pointPath)
}

// Publish uploads staged artifacts and streams any disk captures into the point's own
// .staging-<id> folder, verifies every artifact by read-back before writing manifest.json,
// then renames staging to the point. For non-streamed publishes, a retry reuses already-verified
// staged files and settles on an identical published manifest; streamed disks replace any prior
// partial file in staging and cannot pre-compute the manifest before capture. An abort marker at
// the point makes the rename fail.
func (b sftpBackupStorage) Publish(ctx context.Context, pointPath string, manifest protocol.BackupManifest, files map[string]string, streams ...vmhost.BackupStream) (string, error) {
	if !protocol.ValidBackupStoragePath(pointPath, manifest.RecoveryPointID) {
		return "", ErrBackupInvalid
	}
	if err := vmhost.ValidateBackupStreams(manifest, streams); err != nil {
		return "", err
	}
	if err := requireOwnBackupPath(b.s, b.repo, pointPath); err != nil {
		return "", err
	}
	if _, err := vmhost.StagedBackupArtifacts(manifest, files, streams); err != nil {
		return "", ErrBackupInvalid
	}
	var raw []byte
	if len(streams) == 0 {
		var err error
		if raw, err = vmhost.MarshalBackupManifest(manifest); err != nil {
			return "", ErrBackupInvalid
		}
	}
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return "", err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return "", err
	}
	return b.publishOnClient(ctx, client, pointPath, manifest, files, raw, streams...)
}

func (b sftpBackupStorage) publishOnClient(ctx context.Context, client *sftp.Client, pointPath string, manifest protocol.BackupManifest, files map[string]string, raw []byte, streams ...vmhost.BackupStream) (string, error) {
	var digest string
	if raw != nil {
		digest = sha256Hex(raw)
	}
	if err := b.checkFolders(client, path.Dir(pointPath), true); err != nil {
		return "", err
	}
	published := func() (bool, error) {
		_, observed, err := b.readPoint(client, pointPath)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err == nil && observed != digest {
			err = ErrBackupConflict
		}
		return err == nil, err
	}
	if done, err := published(); err != nil || done {
		return digest, err
	}
	// A file at the point's name is an abort marker: nothing may be uploaded for it.
	if info, err := client.Lstat(b.point(pointPath)); err == nil && !info.IsDir() {
		return "", ErrBackupConflict
	}
	parent := b.parent(pointPath)
	staging := path.Join(parent, ".staging-"+path.Base(pointPath))
	for _, dir := range []string{staging, path.Join(staging, vmhost.BackupVolumesFolder)} {
		if dir != staging && len(manifest.Volumes) == 0 {
			continue
		}
		err := client.Mkdir(dir)
		for retries := 0; dir == staging && errors.Is(err, os.ErrNotExist) && retries < sftpFolderRetries; retries++ {
			// Deleting the folder's last backup, on any host, removes it until staging holds it open.
			if err = b.checkFolders(client, path.Dir(pointPath), true); err == nil {
				err = client.Mkdir(dir)
			}
		}
		if err != nil {
			if info, statErr := client.Lstat(dir); statErr != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return "", errors.Join(err, statErr)
			}
		}
	}
	for i, stream := range streams {
		disk := &manifest.Disks[i]
		remote := path.Join(staging, disk.Filename)
		if err := client.Remove(remote); err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		file, err := client.OpenFile(remote, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return "", err
		}
		size, digest, err := stream.Send(ctx, func(_ int32, offset int64, data []byte) error {
			_, err := file.WriteAt(data, offset)
			return err
		}, func(size int64) (io.ReadCloser, error) {
			if err := syncSFTPFile(file); err != nil {
				return nil, err
			}
			if err := file.Close(); err != nil {
				return nil, err
			}
			if err := b.statArtifact(client, remote, size); err != nil {
				return nil, err
			}
			return client.Open(remote)
		})
		if err != nil {
			file.Close()
			_ = client.Remove(remote)
			return "", err
		}
		disk.Size, disk.SHA256 = size, digest
	}
	if len(streams) > 0 {
		var err error
		if raw, err = vmhost.MarshalBackupManifest(manifest); err != nil {
			return "", ErrBackupInvalid
		}
		digest = sha256Hex(raw)
	}
	for _, artifact := range vmhost.BackupArtifacts(manifest)[len(streams):] {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		remoteName := path.Join(staging, artifact.Filename)
		if _, err := client.Lstat(remoteName); err == nil {
			if b.checkArtifact(ctx, client, remoteName, artifact.Size, artifact.SHA256) == nil {
				// Uploaded by an earlier attempt, whose sync may have failed.
				if err := syncSFTPPath(client, remoteName); err != nil {
					return "", err
				}
				continue
			}
			if err := client.Remove(remoteName); err != nil {
				return "", err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		local, err := os.Open(files[artifact.Filename])
		if err != nil {
			return "", err
		}
		upload := vmhost.TransferProgressFrom(ctx).File(protocol.BackupProgressUpload, local)
		err = b.writeExclusive(client, remoteName, ctxReader{ctx, upload})
		local.Close()
		if err != nil {
			return "", err
		}
		if err := b.checkArtifact(ctx, client, remoteName, artifact.Size, artifact.SHA256); err != nil {
			return "", err
		}
	}
	manifestName := path.Join(staging, sftpManifestName)
	if err := client.Remove(manifestName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := b.writeExclusive(client, manifestName, bytes.NewReader(raw)); err != nil {
		return "", err
	}
	for _, disk := range manifest.Disks[:len(streams)] {
		if err := b.statArtifact(client, path.Join(staging, disk.Filename), disk.Size); err != nil {
			return "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := client.Rename(staging, b.point(pointPath)); err != nil {
		// A lost reply is settled only by the exact published manifest.
		if done, readErr := published(); readErr != nil || !done {
			return "", errors.Join(err, readErr)
		}
	}
	if err := syncSFTPDir(client, parent); err != nil {
		return "", err
	}
	if done, err := published(); err != nil || !done {
		return "", errors.Join(errors.New("backup SFTP publication could not be read back"), err)
	}
	return digest, nil
}

// Abort creates the abort marker at the point name exclusively, so a publisher still running
// cannot rename its staging folder there, then removes that staging folder.
func (b sftpBackupStorage) Abort(ctx context.Context, pointPath string) error {
	if !validSFTPPointPath(pointPath) {
		return ErrBackupInvalid
	}
	if err := admitOwnBackupWrite(b.s, b.repo, pointPath); err != nil {
		return err
	}
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return err
	}
	if err := b.checkFolders(client, path.Dir(pointPath), true); err != nil {
		return err
	}
	marker := backupAbortMarker(path.Base(pointPath))
	if writeErr := b.writeExclusive(client, b.point(pointPath), strings.NewReader(marker)); writeErr != nil {
		if _, err := client.Lstat(b.point(pointPath)); err != nil {
			return writeErr // nothing holds the name, so this is a failed write, not a conflict
		}
		// A published point, or anything but this abort's marker, keeps the name.
		raw, readErr := b.readFile(client, b.point(pointPath), int64(len(marker)))
		if readErr != nil || !strings.HasPrefix(marker, string(raw)) {
			return errors.Join(ErrBackupConflict, readErr)
		}
	}
	if err := removeSFTPTree(client, path.Join(b.parent(pointPath), ".staging-"+path.Base(pointPath))); err != nil {
		return err
	}
	return syncSFTPDir(client, b.parent(pointPath))
}

func (b sftpBackupStorage) ReleaseAbort(ctx context.Context, pointPath string) error {
	if !validSFTPPointPath(pointPath) {
		return ErrBackupInvalid
	}
	if err := admitOwnBackupWrite(b.s, b.repo, pointPath); err != nil {
		return err
	}
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return err
	}
	if err := b.checkFolders(client, path.Dir(pointPath), false); err != nil {
		return ignoreMissing(err)
	}
	name, parent, marker := b.point(pointPath), b.parent(pointPath), backupAbortMarker(path.Base(pointPath))
	if _, err := client.Lstat(path.Join(parent, ".staging-"+path.Base(pointPath))); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(ErrBackupConflict, err)
	}
	raw, err := b.readFile(client, name, int64(len(marker)))
	if err != nil {
		return ignoreMissing(err)
	}
	if !strings.HasPrefix(marker, string(raw)) {
		return ErrBackupConflict
	}
	if err := ignoreMissing(client.Remove(name)); err != nil {
		return err
	}
	if err := ignoreMissing(syncSFTPDir(client, parent)); err != nil {
		return err
	}
	_ = client.RemoveDirectory(parent) // fails while the folder holds anything
	return nil
}

func (b sftpBackupStorage) CopyPoint(ctx context.Context, pointPath, localDir string, manifest protocol.BackupManifest) error {
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return err
	}
	stored, _, err := b.readPoint(client, pointPath)
	if err != nil {
		return err
	}
	if err := requireSameManifest(stored, manifest); err != nil {
		return err
	}
	if err := vmhost.MkdirBackupArtifactDirs(localDir, manifest); err != nil {
		return err
	}
	for _, artifact := range vmhost.BackupArtifacts(manifest) {
		if err := ctx.Err(); err != nil {
			return err
		}
		open := func() (io.ReadCloser, error) { return client.Open(path.Join(b.point(pointPath), artifact.Filename)) }
		if err := copyVerifiedToLocal(ctx, open, filepath.Join(localDir, artifact.Filename), artifact.Size, artifact.SHA256); err != nil {
			return err
		}
	}
	return syncBackupDirectory(localDir)
}

func (b sftpBackupStorage) SealBase(ctx context.Context, location, digest string) error {
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	b.client = client
	write, err := admitBaseSeal(ctx, b.s, b.repo, b, location, digest)
	if err != nil {
		return err
	}
	dir := b.point(location)
	// A visible base or seal does not prove its enclosing entries were synced.
	parent := path.Dir(dir)
	for _, name := range []string{parent, path.Dir(parent)} {
		if err := syncSFTPDir(client, name); err != nil {
			return err
		}
	}
	if !write {
		return syncSFTPDir(client, dir)
	}
	tmp := path.Join(dir, ".seal-"+rand.Text())
	if err := b.writeExclusive(client, tmp, strings.NewReader(digest)); err != nil {
		return err
	}
	if err := client.Rename(tmp, path.Join(dir, backupBaseSealName)); err != nil {
		_ = client.Remove(tmp)
		return err
	}
	return syncSFTPDir(client, dir)
}

func (b sftpBackupStorage) SetProtected(ctx context.Context, pointPath string, protected bool) error {
	if !validSFTPPointPath(pointPath) {
		return ErrBackupInvalid
	}
	if err := admitBackupProtectionChange(ctx, b.s, b.repo, b, pointPath); err != nil {
		return err
	}
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return err
	}
	name := path.Join(b.point(pointPath), protocol.BackupProtectMarkerName)
	if !protected {
		if err := client.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncSFTPDir(client, b.point(pointPath))
	}
	file, err := client.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(protocol.NewBackupProtectMarker(path.Base(pointPath)))
	if writeErr == nil {
		writeErr = syncSFTPFile(file)
	}
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	return syncSFTPDir(client, b.point(pointPath))
}

// Delete renames the point to .deleting-<id> in the same folder, which takes it out of listings
// at once, then removes that folder. A retry, or Sweep, finishes a delete a crash interrupted.
func (b sftpBackupStorage) Delete(ctx context.Context, pointPath string) error {
	if !validSFTPPointPath(pointPath) {
		return ErrBackupInvalid
	}
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return err
	}
	if err := b.checkFolders(client, path.Dir(pointPath), false); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	parent := b.parent(pointPath)
	var digest string
	deleting := path.Join(parent, backupDeletingPrefix+path.Base(pointPath))
	info, err := client.Lstat(b.point(pointPath))
	switch {
	case err == nil && (!info.IsDir() || info.Mode()&os.ModeSymlink != 0):
		return ErrBackupConflict
	case err == nil:
		raw, err := b.readFile(client, path.Join(b.point(pointPath), sftpManifestName), protocol.BackupManifestMaxBytes)
		if err != nil {
			return err
		}
		digest = sha256Hex(raw)
		if err := admitBackupPoint(ctx, b.s, b.repo, pointPath, raw); err != nil {
			return err
		}
		if err := client.Rename(b.point(pointPath), deleting); err != nil {
			return err
		}
		if err := syncSFTPDir(client, parent); err != nil {
			return err
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	case requireOwnBackupPath(b.s, b.repo, pointPath) != nil:
		// Only this cluster's own folders hold its interrupted deletes.
		return errBackupNotOwn
	}
	return b.removeDeleting(client, deleting, digest)
}

func (b sftpBackupStorage) Sweep(ctx context.Context, dir string) error {
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	foreign := requireOwnBackupPath(b.s, b.repo, dir+"/") != nil
	client, closeAll, err := b.connect(ctx)
	if err != nil {
		return err
	}
	defer closeAll()
	if err := b.verify(client); err != nil {
		return err
	}
	if err := b.checkFolders(client, dir, false); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	entries, err := client.ReadDir(path.Join(b.root(), dir))
	if err != nil {
		return err
	}
	var failed error
	for _, entry := range entries {
		deleting := path.Join(b.root(), dir, entry.Name())
		if id, ok := strings.CutPrefix(entry.Name(), backupDeletingPrefix); ok && protocol.ValidSnapshotOperationID(id) {
			digest, sweep := sweepBackupPoint(ctx, b.repo.ID, dir, id)
			if !sweep {
				continue
			}
			if foreign {
				// Outside this cluster's folders, only a leftover whose manifest names it is removed.
				if _, err := client.Lstat(path.Join(deleting, sftpManifestName)); err != nil {
					continue
				}
			}
			if err := b.removeDeleting(client, deleting, digest); err != nil && !errors.Is(err, errBackupNotOwn) {
				failed = errors.Join(failed, err)
			}
		}
	}
	return failed
}

// removeDeleting removes a folder a delete renamed, its manifest last, so the folder names its
// cluster until it is gone. A sweep without the selected digest leaves other clusters' points alone.
func (b sftpBackupStorage) removeDeleting(client *sftp.Client, dir, digest string) error {
	info, err := client.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ErrBackupConflict
	}
	if raw, err := b.readFile(client, path.Join(dir, sftpManifestName), protocol.BackupManifestMaxBytes); err == nil {
		if digest != "" && digest != sha256Hex(raw) {
			return ErrBackupConflict
		}
		if digest == "" && !ownBackupManifest(b.s, raw) {
			return errBackupNotOwn
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := removeSFTPTree(client, dir); err != nil {
		return err
	}
	if err := syncSFTPDir(client, path.Dir(dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// The workload's folder goes with its last backup; removing one that holds anything fails.
	_ = client.RemoveDirectory(path.Dir(dir))
	return nil
}

// removeSFTPTree removes name and everything below it, a folder's manifest last, without
// following a symlink.
func removeSFTPTree(client *sftp.Client, name string) error {
	info, err := client.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return ignoreMissing(client.Remove(name))
	}
	entries, err := client.ReadDir(name)
	if err != nil {
		return ignoreMissing(err)
	}
	for _, entry := range entries {
		if entry.Name() != sftpManifestName {
			if err := removeSFTPTree(client, path.Join(name, entry.Name())); err != nil {
				return err
			}
		}
	}
	if err := removeSFTPTree(client, path.Join(name, sftpManifestName)); err != nil {
		return err
	}
	return ignoreMissing(client.RemoveDirectory(name))
}

// ignoreMissing treats a removal of something already gone as done: a delete and the health
// pass sweep can remove the same folder at once.
func ignoreMissing(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
