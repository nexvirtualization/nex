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
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// gdriveBackupStorage keeps a repository in one folder of a Google account. Drive allows several files
// of one name, so a point is decided by its state file (gdriveBackupStorage.decide), not by a name. A new file can
// take driveListingDelay to be listed, and Publish and Abort wait that long before they rely on a listing.
type gdriveBackupStorage struct {
	s           *Store
	repo        protocol.BackupRepository
	client      *driveClient
	tree        *driveTree // on a session: the one listing its reads and its sweep use
	stagingRoot string     // the capture's private work directory, for VM disk streams
}

func gdriveIdentity(accountID, folderID string) protocol.BackupRemoteIdentity {
	return protocol.BackupRemoteIdentity{Fingerprint: sha256Hex([]byte("gdrive\n" + accountID + "\n" + folderID))}
}

func newGDriveBackupStorage(s *Store, repo protocol.BackupRepository) (backupRepositoryStorage, error) {
	credential, err := ResolveBackupCredential(s, repo)
	if err != nil {
		return nil, err
	}
	return newGDriveBackupStorageWithCredential(s, repo, credential)
}

func newGDriveBackupStorageWithCredential(s *Store, repo protocol.BackupRepository, credential protocol.StorageCredentials) (backupRepositoryStorage, error) {
	if s == nil || repo.Kind != protocol.BackupRepoKindGDrive || repo.Valid() != nil || repo.CredentialRef == "" || repo.RemoteIdentity == nil {
		return nil, ErrBackupInvalid
	}
	source := repo.GDriveSource
	if *repo.RemoteIdentity != gdriveIdentity(source.AccountID, source.FolderID) {
		return nil, ErrBackupConflict
	}
	var google driveCredential
	if json.Unmarshal([]byte(credential.Secret), &google) != nil || credential.Username != source.AccountID || google.FolderID != source.FolderID || google.Type != "authorized_user" ||
		google.ClientID == "" || google.ClientSecret == "" || google.RefreshToken == "" {
		return nil, errors.New("the stored Google sign-in is not usable. Sign in again.")
	}
	google.reference = repo.CredentialRef
	return gdriveBackupStorage{s: s, repo: repo, client: resolvedDriveClient(source.AccountID, google)}, nil
}

func (b gdriveBackupStorage) root() *driveRoot { return b.client.root(b.repo.GDriveSource.FolderID) }

// fresh is a session on a new listing, for a write that also reads.
func (b gdriveBackupStorage) fresh(ctx context.Context) (gdriveBackupStorage, error) {
	tree, err := newDriveTree(ctx, b.root())
	b.tree = tree
	return b, err
}

// reading is the session b is, or a new one.
func (b gdriveBackupStorage) reading(ctx context.Context) (gdriveBackupStorage, error) {
	if b.tree != nil {
		return b, nil
	}
	return b.fresh(ctx)
}

// look runs read on the session b is. Without one it first looks up only what is at dir, and believes only
// success there: something missing or damaged can be a file Google does not list yet, which a full listing and
// its waits settle.
func (b gdriveBackupStorage) look(ctx context.Context, dir string, read func(gdriveBackupStorage) error) error {
	if b.tree == nil {
		one := b
		var err error
		if one.tree, err = newDrivePath(ctx, b.root(), dir); err == nil {
			err = read(one)
		}
		if err == nil || errors.Is(err, errDriveUnreachable) {
			return err
		}
	}
	b, err := b.reading(ctx)
	if err != nil {
		return err
	}
	return read(b)
}

func (b gdriveBackupStorage) session(ctx context.Context) (backupRepositoryStorage, func(), error) {
	b, err := b.reading(ctx)
	if err != nil {
		return nil, nil, err
	}
	return b, func() {}, nil
}

// Verify also refuses a full Drive, and while Google's daily upload limit is remembered, so a run fails
// before its capture. An abort, a delete or a restore must still work then and does not call it.
func (b gdriveBackupStorage) Verify(ctx context.Context) error {
	_, _, err := b.takesBackups(ctx)
	return err
}

func (b gdriveBackupStorage) takesBackups(ctx context.Context) (driveAbout, driveFile, error) {
	folder, err := b.root().Root(ctx)
	if err != nil {
		return driveAbout{}, driveFile{}, err
	}
	about, err := b.client.About(ctx)
	if err == nil && about.Limit > 0 && about.Usage >= about.Limit {
		err = errDriveStorageFull
	}
	if err == nil {
		err = b.client.uploadLimit()
	}
	return about, folder, err
}

var driveProbeTimeout = 20 * time.Second // Google can take several seconds to answer

const (
	driveProofInterval     = time.Hour
	driveProofRetry        = 10 * time.Minute // after one that ran out of time
	driveProofCleanup      = 10 * time.Second
	driveSharedFolderDepth = 3
)

// driveWriteProof is what this host last learned from writing to a Drive, and when it writes again.
type driveWriteProof struct {
	credentialRef string
	err           error
	next          time.Time
}

var driveWriteProofs sync.Map // backupRepoKey to driveWriteProof

// ProbeAccess writes to the Drive only once an hour, because it runs every minute. A write that ran out
// of time after the other checks passed says only that the line is busy, so what was known before stays,
// unless Google answered it with an error until then.
func (b gdriveBackupStorage) ProbeAccess(ctx context.Context) (access protocol.StorageAccess, err error) {
	ctx, cancel := context.WithTimeout(ctx, driveProbeTimeout)
	defer cancel()
	about, _, err := b.takesBackups(ctx)
	if about.Limit > 0 {
		available := uint64(max(0, about.Limit-about.Usage))
		access.TotalBytes, access.AvailableBytes = uint64(about.Limit), &available
	}
	if err != nil {
		return access, err
	}
	key := backupRepoKey{b.s.dir, b.repo.ID}
	stored, _ := driveWriteProofs.Load(key)
	last, _ := stored.(driveWriteProof)
	if last.credentialRef != b.repo.CredentialRef {
		last = driveWriteProof{credentialRef: b.repo.CredentialRef}
	}
	if now := driveEnv.now(); !now.Before(last.next) {
		err := b.proveWrite(ctx)
		var late driveLateAnswer
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			return access, ctx.Err()
		case err == nil:
			last.err, last.next = nil, now.Add(driveProofInterval)
		case errors.As(err, &late):
			// It may have been one passing error on a busy line, so it counts for this pass only.
			last.next = now
			driveWriteProofs.Store(key, last)
			return access, late.answer
		case errors.Is(err, context.DeadlineExceeded):
			last.next = now.Add(driveProofRetry)
		default:
			last.err, last.next = err, now
		}
		driveWriteProofs.Store(key, last)
	}
	return access, last.err
}

func (b gdriveBackupStorage) Probe(ctx context.Context) error {
	if err := b.Verify(ctx); err != nil {
		return err
	}
	return b.proveWrite(ctx)
}

// proveWrite stores a small file, reads it back and deletes it.
func (b gdriveBackupStorage) proveWrite(ctx context.Context) (probeErr error) {
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	root := b.root()
	id, err := b.newID(ctx)
	if err != nil {
		return err
	}
	payload := []byte("nex backup probe")
	f := driveFile{ID: id, Name: ".nex-probe-" + rand.Text(), Parents: []string{root.id}, Size: int64(len(payload))}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), driveProofCleanup)
		defer cancel()
		if _, known := root.lookup(f.ID); !known {
			// An upload that failed may have stored it all the same.
			if _, err := root.Get(cleanup, f); err != nil {
				return
			}
		}
		if err := root.Delete(cleanup, f); err != nil && probeErr == nil {
			probeErr = err
		}
	}()
	stored, err := root.Upload(ctx, f, bytes.NewReader(payload), nil)
	if errors.Is(err, errDriveExists) {
		stored, err = root.Get(ctx, f)
	}
	if err != nil {
		return err
	}
	body, err := root.Download(ctx, stored, 0, stored.Size)
	if err != nil {
		return err
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, 128))
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, payload) {
		return errors.New("Google Drive did not return what was stored")
	}
	return nil
}

// List also shows a VM or application folder that holds nothing. Delete keeps it, because Drive would
// delete what another host is just putting there with it.
func (b gdriveBackupStorage) List(ctx context.Context, dir string) (entries []protocol.BackupFileEntry, err error) {
	if !protocol.ValidBackupExplorerPath(dir) {
		return nil, ErrBackupInvalid
	}
	err = b.look(ctx, dir, func(b gdriveBackupStorage) error {
		entries, err = b.entries(ctx, dir)
		return err
	})
	return entries, err
}

// entries is List on this session.
func (b gdriveBackupStorage) entries(ctx context.Context, dir string) ([]protocol.BackupFileEntry, error) {
	t := b.tree
	parents, err := t.folders(ctx, dir)
	if err != nil {
		return nil, err
	}
	entries := []protocol.BackupFileEntry{}
	for _, parent := range parents {
		manifest := driveFile{}
		if d := t.decided[parent.ID]; d.outcome == driveCommitted {
			manifest, _ = t.manifest(parent, d)
		}
		for _, f := range t.children[parent.ID] {
			entry := protocol.BackupFileEntry{Name: f.Name, Type: protocol.BackupFileFile, Size: f.Size, Modified: f.Modified.UTC()}
			switch {
			case f.MimeType == driveFolderType:
				entry.Type = protocol.BackupFileDir
			case driveGoogleDocument(f):
				entry.Type = protocol.BackupFileOther
			case f.ID == manifest.ID:
				entry.Name = "manifest.json"
			}
			entries = append(entries, entry)
		}
	}
	slices.SortStableFunc(entries, func(x, y protocol.BackupFileEntry) int {
		if x.Name == y.Name {
			return strings.Compare(x.Type, y.Type)
		}
		return strings.Compare(x.Name, y.Name)
	})
	return slices.CompactFunc(entries, func(x, y protocol.BackupFileEntry) bool { return x.Name == y.Name && x.Type == y.Type }), nil
}

func (b gdriveBackupStorage) Read(ctx context.Context, file string, limit int64) (raw []byte, err error) {
	if file == "" || !protocol.ValidBackupExplorerPath(file) || limit < 0 {
		return nil, ErrBackupInvalid
	}
	dir, _ := path.Split(file)
	err = b.look(ctx, strings.TrimSuffix(dir, "/"), func(b gdriveBackupStorage) error {
		raw, err = b.read(ctx, file, limit)
		return err
	})
	return raw, err
}

// A committed point with no visible manifest can still depend on another point.
// Returning os.ErrNotExist would let retention remove its parent.
func missingDriveManifest(dir string) error {
	return backupPointDamaged("backup " + dir + " is missing its committed manifest")
}

// read is Read on this session.
func (b gdriveBackupStorage) read(ctx context.Context, file string, limit int64) ([]byte, error) {
	raw, err := b.tree.read(ctx, file, limit)
	dir, name := path.Split(file)
	if (name == "manifest.json" || name == backupBaseSealName) && (errors.Is(err, os.ErrNotExist) || errors.As(err, new(backupPointDamaged))) {
		// A backup published moments ago can be listed without them. A delete can depend on what this finds,
		// so it waits every time.
		settled, settleErr := b.settle(ctx, strings.TrimSuffix(dir, "/"), false)
		if settleErr != nil {
			return nil, settleErr
		}
		if settled {
			return b.tree.read(ctx, file, limit)
		}
	}
	return raw, err
}

// settle reads the listing again when a published point is so new that files of it may be missing from
// this one. It reports whether it did. With once it does not wait again for what this process waited for before.
func (b gdriveBackupStorage) settle(ctx context.Context, pointPath string, once bool) (bool, error) {
	if b.tree.partial || !protocol.ValidBackupStoragePath(pointPath, path.Base(pointPath)) {
		return false, nil
	}
	p, err := b.tree.point(ctx, pointPath)
	if errors.Is(err, os.ErrNotExist) || err == nil && !p.published() {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// A point's files are made before its state file.
	newest := []driveFile{p.decision.state}
	if p.decision.state.ID == "" {
		newest = append(slices.Clone(b.tree.children[p.folder.ID]), p.folder)
	}
	until := b.tree.settledAt(once, newest...)
	if until.IsZero() {
		return false, nil
	}
	if err := b.tree.wait(ctx, until); err != nil {
		return false, err
	}
	return true, b.tree.load(ctx)
}

func (b gdriveBackupStorage) StatPoint(ctx context.Context, pointPath string) (manifest protocol.BackupManifest, digest string, err error) {
	if !protocol.ValidBackupStoragePath(pointPath, path.Base(pointPath)) {
		return protocol.BackupManifest{}, "", ErrBackupInvalid
	}
	err = b.look(ctx, pointPath, func(b gdriveBackupStorage) error {
		manifest, digest, _, err = b.stat(ctx, pointPath)
		return err
	})
	return manifest, digest, err
}

// stat is StatPoint on this session, with the point's published folder.
func (b gdriveBackupStorage) stat(ctx context.Context, pointPath string) (protocol.BackupManifest, string, driveFile, error) {
	manifest, digest, folder, err := b.statListed(ctx, pointPath)
	if errors.Is(err, os.ErrNotExist) || errors.As(err, new(backupPointDamaged)) {
		settled, settleErr := b.settle(ctx, pointPath, true)
		if settleErr != nil {
			return protocol.BackupManifest{}, "", driveFile{}, settleErr
		}
		if settled {
			return b.statListed(ctx, pointPath)
		}
	}
	return manifest, digest, folder, err
}

func (b gdriveBackupStorage) statListed(ctx context.Context, pointPath string) (manifest protocol.BackupManifest, digest string, folder driveFile, err error) {
	fail := func(err error) (protocol.BackupManifest, string, driveFile, error) {
		return protocol.BackupManifest{}, "", driveFile{}, err
	}
	id := path.Base(pointPath)
	p, err := b.tree.point(ctx, pointPath)
	if err != nil {
		return fail(err)
	}
	if !p.published() {
		return fail(os.ErrNotExist)
	}
	if p.split {
		return fail(backupPointDamaged("Google Drive holds different backups named " + id))
	}
	file, ok := b.tree.manifest(p.folder, p.decision)
	if !ok {
		return fail(missingDriveManifest(pointPath))
	}
	raw, err := b.tree.content(ctx, file, protocol.BackupManifestMaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		return fail(missingDriveManifest(pointPath))
	}
	if err != nil {
		return fail(err)
	}
	digest = sha256Hex(raw)
	if digest != p.decision.digest || json.Unmarshal(raw, &manifest) != nil || manifest.Valid() != nil || manifest.RecoveryPointID != id {
		return fail(backupPointDamaged("the manifest of backup " + id + " is invalid"))
	}
	for _, artifact := range vmhost.BackupArtifacts(manifest) {
		if _, ok := b.tree.artifact(p.folder, artifact); !ok {
			return fail(backupPointDamaged("backup " + id + " is missing its file " + artifact.Filename + " or it changed"))
		}
	}
	return manifest, digest, p.folder, nil
}

// sameContent compares a stored file with what it should be. Without Google's checksum it reads the file.
func (b gdriveBackupStorage) sameContent(ctx context.Context, f driveFile, size int64, digest string) (bool, error) {
	if f.Size != size {
		return false, nil
	}
	if f.SHA256 != "" {
		return f.SHA256 == digest, nil
	}
	reader := b.tree.reader(ctx, f)
	defer reader.Close()
	progress := vmhost.TransferProgressFrom(ctx)
	progress.Begin(protocol.BackupProgressVerify, 0, size)
	n, sum, err := hashLimited(ctxReader{ctx, progress.Reader(reader)}, size)
	return n == size && sum == digest, err
}

// driveUploadItem is one file of a point: the manifest from raw, an artifact from local.
type driveUploadItem struct {
	folder, name string // folder is "" or volumes
	size         int64
	digest       string
	raw          []byte
	local        string
}

func driveManifestItem(manifest protocol.BackupManifest) (driveUploadItem, error) {
	raw, err := vmhost.MarshalBackupManifest(manifest)
	if err != nil {
		return driveUploadItem{}, ErrBackupInvalid
	}
	return driveUploadItem{name: drivePendingManifest, size: int64(len(raw)), digest: sha256Hex(raw), raw: raw}, nil
}

// Publish commits only after all uploads are verified. Staged backups send their manifest first
// so a retry can keep matching uploads. A streamed backup knows its manifest only after capture.
func (b gdriveBackupStorage) Publish(ctx context.Context, pointPath string, manifest protocol.BackupManifest, stageFiles map[string]string, streams ...vmhost.BackupStream) (string, error) {
	if !protocol.ValidBackupStoragePath(pointPath, manifest.RecoveryPointID) || vmhost.ValidateBackupStreams(manifest, streams) != nil {
		return "", ErrBackupInvalid
	}
	if err := requireOwnBackupPath(b.s, b.repo, pointPath); err != nil {
		return "", err
	}
	staged, err := vmhost.StagedBackupArtifacts(manifest, stageFiles, streams)
	if err != nil {
		return "", ErrBackupInvalid
	}
	var digest string
	var items []driveUploadItem
	if len(streams) == 0 {
		item, err := driveManifestItem(manifest)
		if err != nil {
			return "", err
		}
		digest = item.digest
		items = append(items, item)
	}
	for _, artifact := range staged {
		dir, name := path.Split(artifact.Filename)
		items = append(items, driveUploadItem{folder: strings.TrimSuffix(dir, "/"), name: name, size: artifact.Size, digest: artifact.SHA256, local: stageFiles[artifact.Filename]})
	}
	if err := b.client.uploadLimit(); err != nil {
		return "", err
	}
	if b, err = b.fresh(ctx); err != nil {
		return "", err
	}
	folder, done, err := b.standing(ctx, pointPath, digest)
	if done {
		_, digest, _, err = b.stat(ctx, pointPath)
	}
	if err != nil || done {
		return digest, err
	}
	if len(streams) > 0 {
		release, err := b.claimDiskSpace(streams)
		if err != nil {
			return "", err
		}
		defer release()
	}
	// A conflict ends the VM run without a path-wide abort. Fence just this
	// upload's folder before clearing any disks it already holds.
	uploadFailed := func(err error) error {
		if folder.ID != "" && errors.Is(err, ErrBackupConflict) && !errors.Is(err, errDrivePointRemoved) {
			if abortErr := b.giveUp(ctx, folder); abortErr != nil {
				// Reconcile an uncertain abort through the saved publication run.
				return fmt.Errorf("%v. Could not abort the upload: %w", err, abortErr)
			}
		}
		return err
	}
	stored, err := b.upload(ctx, pointPath, digest, &folder, items)
	if err != nil {
		return "", uploadFailed(err)
	}
	for i, stream := range streams {
		disk := &manifest.Disks[i]
		f, err := b.uploadDisk(ctx, folder, disk.Filename, stream)
		if err != nil {
			if refusal := driveBackupRefusal(err); refusal != nil {
				return "", refusal
			}
			return "", uploadFailed(fmt.Errorf("save %s to Google Drive: %w", disk.Filename, err))
		}
		disk.Size, disk.SHA256 = f.Size, f.SHA256
		stored = append(stored, f)
	}
	if len(streams) > 0 {
		item, err := driveManifestItem(manifest)
		if err != nil {
			return "", err
		}
		f, err := b.uploadItem(ctx, folder, item)
		if err != nil {
			return "", uploadFailed(err)
		}
		digest = item.digest
		stored = append(stored, f)
	}
	if err := b.tree.wait(ctx, b.tree.seen[folder.ID].Add(driveListingDelay)); err != nil {
		return "", err
	}
	if err := b.tree.load(ctx); err != nil {
		return "", err
	}
	if done, err := b.mayCommit(ctx, pointPath, digest, folder); err != nil || done {
		if done || errors.Is(err, ErrBackupConflict) {
			_ = b.giveUp(ctx, folder)
		}
		if done {
			_, digest, _, err = b.stat(ctx, pointPath)
		}
		return digest, err
	}
	if err := b.checkStored(ctx, stored); err != nil {
		return "", uploadFailed(err)
	}
	if _, err := b.tree.root.Root(ctx); err != nil {
		return "", err
	}
	d, err := b.decide(ctx, folder, driveCommitted, digest)
	if err != nil {
		return "", err
	}
	if d.outcome != driveCommitted || d.digest != digest {
		_ = b.giveUp(ctx, folder)
		return "", ErrBackupConflict
	}
	// The point is published; Sweep finishes a rename that fails.
	_ = b.tree.finishRename(ctx, folder, d)
	return digest, nil
}

// standing settles a publish against what is at the point already: done when it is published with this
// manifest, a conflict when it was aborted or holds another backup. Otherwise folder is where an earlier
// try of the same publish left its uploads, if there is one.
func (b gdriveBackupStorage) standing(ctx context.Context, pointPath, digest string) (folder driveFile, done bool, err error) {
	p, err := b.tree.point(ctx, pointPath)
	if errors.Is(err, os.ErrNotExist) {
		return driveFile{}, false, nil
	}
	if err != nil {
		return driveFile{}, false, err
	}
	switch {
	case digest == "" && len(p.folders) != 0:
		return driveFile{}, false, ErrBackupConflict
	case p.published() && !p.split && p.decision.digest == digest:
		_ = b.tree.finishRename(ctx, p.folder, p.decision)
		return p.folder, true, nil
	case p.published() || p.aborted:
		return driveFile{}, false, ErrBackupConflict
	}
	for _, f := range p.folders {
		if f.Properties[driveStateProperty] != "" && f.Properties[driveManifestProperty] == digest {
			return f, false, nil
		}
	}
	return driveFile{}, false, nil
}

// mayCommit looks at the point again after the wait. The publish's own folder must be there: one that is
// still not listed was removed, or a folder above it was.
func (b gdriveBackupStorage) mayCommit(ctx context.Context, pointPath, digest string, folder driveFile) (done bool, err error) {
	if _, done, err := b.standing(ctx, pointPath, digest); err != nil || done {
		return done, err
	}
	p, err := b.tree.point(ctx, pointPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if !slices.ContainsFunc(p.folders, func(f driveFile) bool { return f.ID == folder.ID }) {
		return false, errDrivePointRemoved
	}
	return false, nil
}

// checkStored reads every uploaded file's record again: it can have been changed or removed since.
func (b gdriveBackupStorage) checkStored(ctx context.Context, stored []driveFile) error {
	for _, f := range stored {
		now, err := b.tree.root.Get(ctx, f)
		same := err == nil && now.Name == f.Name && now.Size == f.Size && slices.Equal(now.Parents, f.Parents)
		if same && f.SHA256 != "" {
			same, err = b.sameContent(ctx, now, f.Size, f.SHA256)
		}
		if errors.Is(err, os.ErrNotExist) {
			if f.Properties[driveStateProperty] != "" {
				return errDrivePointRemoved
			}
			return fmt.Errorf("%w: %s was removed from Google Drive", ErrBackupConflict, f.Name)
		}
		if err != nil {
			return err
		}
		if !same {
			return fmt.Errorf("%w: %s changed in Google Drive", ErrBackupConflict, f.Name)
		}
	}
	return nil
}

// giveUp removes the uploads of a publish that lost. It aborts the folder first, so it never removes what
// another host is committing.
func (b gdriveBackupStorage) giveUp(ctx context.Context, folder driveFile) error {
	d, err := b.decide(ctx, folder, driveAborted, "")
	if err == nil && d.outcome == driveAborted && d.state.Properties[driveClusterProperty] == b.s.State.ClusterID {
		_ = b.clear(ctx, folder) // Sweep retries interrupted cleanup.
	}
	return err
}

// clear removes everything from an aborted folder but its decision.
func (b gdriveBackupStorage) clear(ctx context.Context, folder driveFile) error {
	for _, f := range slices.Clone(b.tree.children[folder.ID]) {
		if f.ID != folder.Properties[driveStateProperty] {
			if err := b.tree.remove(ctx, f); err != nil {
				return err
			}
		}
	}
	return nil
}

// upload stores the items that folder does not hold yet, making the folder when there is none, and
// returns the record of every file and folder the point consists of.
func (b gdriveBackupStorage) upload(ctx context.Context, pointPath, digest string, folder *driveFile, items []driveUploadItem) ([]driveFile, error) {
	kept := make([]driveFile, len(items))
	var missing int64
	for i, item := range items {
		if folder.ID != "" {
			for _, f := range b.itemFiles(*folder, item) {
				same, err := b.sameContent(ctx, f, item.size, item.digest)
				if err != nil {
					return nil, err
				}
				if same {
					kept[i] = f
					break
				}
			}
		}
		if kept[i].ID == "" {
			missing += item.size
		}
	}
	if missing > 0 {
		about, err := b.client.About(ctx)
		if err != nil {
			return nil, err
		}
		if about.Limit > 0 && missing > about.Limit-about.Usage {
			return nil, errDriveStorageFull
		}
	}
	if folder.ID == "" {
		made, err := b.makePointFolder(ctx, pointPath, digest)
		if err != nil {
			return nil, err
		}
		*folder = made
	}
	stored := []driveFile{*folder}
	for i, item := range items {
		parent := *folder
		if item.folder != "" {
			folders, _ := b.tree.named([]driveFile{*folder}, item.folder)
			if len(folders) == 0 {
				made, err := b.makeFolder(ctx, *folder, item.folder, nil)
				if err != nil {
					return nil, err
				}
				folders = []driveFile{made}
			}
			parent = folders[0]
			if !slices.ContainsFunc(stored, func(f driveFile) bool { return f.ID == parent.ID }) {
				stored = append(stored, parent)
			}
		}
		if kept[i].ID == "" {
			for _, f := range b.itemFiles(*folder, item) {
				if err := b.tree.remove(ctx, f); err != nil {
					return nil, err
				}
			}
			f, err := b.uploadItem(ctx, parent, item)
			if err != nil {
				return nil, err
			}
			kept[i] = f
		}
		kept[i].SHA256 = item.digest // a reused file may have been verified by reading it
		stored = append(stored, kept[i])
	}
	return stored, nil
}

// itemFiles are the files folder holds under an item's name.
func (b gdriveBackupStorage) itemFiles(folder driveFile, item driveUploadItem) []driveFile {
	parents := []driveFile{folder}
	if item.folder != "" {
		parents, _ = b.tree.named(parents, item.folder)
	}
	_, files := b.tree.named(parents, item.name)
	return files
}

func (b gdriveBackupStorage) claimDiskSpace(streams []vmhost.BackupStream) (func(), error) {
	if !filepath.IsAbs(b.stagingRoot) {
		return nil, ErrBackupInvalid
	}
	var largest int64
	for _, stream := range streams {
		if stream.MaxBytes <= 0 {
			return nil, ErrBackupInvalid
		}
		largest = max(largest, stream.MaxBytes)
	}
	needs := []backupSpaceNeed{{root: b.stagingRoot, bytes: uint64(largest)}}
	release, ok := claimSpareBackupSpace(backupOperationKey{b.s.dir, b.stagingRoot}, needs)
	if !ok {
		return nil, errBackupSpace
	}
	if err := checkBackupSpace(needs); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// Drive accepts only consecutive bytes, but the qcow2 header arrives last. Assemble and
// verify each disk while uploading it. The unlinked file also lets a resumable upload retry any offset.
func (b gdriveBackupStorage) uploadDisk(ctx context.Context, parent driveFile, name string, stream vmhost.BackupStream) (driveFile, error) {
	if err := checkBackupSpace([]backupSpaceNeed{{root: b.stagingRoot, bytes: uint64(stream.MaxBytes)}}); err != nil {
		return driveFile{}, err
	}
	disk, err := os.CreateTemp(b.stagingRoot, "drive-*")
	if err != nil {
		return driveFile{}, err
	}
	defer disk.Close()
	if err := os.Remove(disk.Name()); err != nil {
		return driveFile{}, err
	}
	var stored driveFile
	upload := func(ctx context.Context, size int64) error {
		var err error
		stored, err = b.sendFile(ctx, parent, name, size, disk, vmhost.TransferProgressFrom(ctx))
		return err
	}
	size, digest, err := stream.Send(ctx, func(_ int32, offset int64, data []byte) error {
		_, err := disk.WriteAt(data, offset)
		return err
	}, func(size int64) (io.ReadCloser, error) {
		return io.NopCloser(io.NewSectionReader(disk, 0, size)), nil
	}, vmhost.BackupStreamOptions{Concurrency: 2, Upload: upload})
	if err != nil {
		return driveFile{}, err
	}
	return b.checkUpload(ctx, driveUploadItem{name: name, size: size, digest: digest}, stored)
}

func (b gdriveBackupStorage) uploadItem(ctx context.Context, parent driveFile, item driveUploadItem) (driveFile, error) {
	var body io.ReaderAt = bytes.NewReader(item.raw)
	var progress *vmhost.TransferProgress
	if item.raw == nil {
		f, err := openNoFollow(item.local, syscall.O_RDONLY)
		if err != nil {
			return driveFile{}, err
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() != item.size {
			return driveFile{}, ErrBackupInvalid
		}
		body = f
		progress = vmhost.TransferProgressFrom(ctx)
		progress.Begin(protocol.BackupProgressUpload, 0, item.size)
	}
	stored, err := b.sendFile(ctx, parent, item.name, item.size, body, progress)
	if err != nil {
		return driveFile{}, err
	}
	return b.checkUpload(ctx, item, stored)
}

func (b gdriveBackupStorage) sendFile(ctx context.Context, parent driveFile, name string, size int64, body io.ReaderAt, progress *vmhost.TransferProgress) (driveFile, error) {
	var acked func(int64)
	if progress != nil {
		acked = progress.Add
		body = progress.UploadReader(body)
	}
	// The client forgets an unused ID after some days, and the files before this one can take that long.
	id, err := b.newID(ctx)
	if err != nil {
		return driveFile{}, err
	}
	f := driveFile{ID: id, Name: name, Parents: []string{parent.ID}, Size: size}
	stored, err := b.tree.root.Upload(ctx, f, body, acked)
	if errors.Is(err, errDriveExists) {
		stored, err = b.tree.root.Get(ctx, f) // sent before, and the answer was lost
	}
	if err != nil {
		return driveFile{}, drivePointGone(err)
	}
	b.tree.add(stored)
	return stored, nil
}

func (b gdriveBackupStorage) checkUpload(ctx context.Context, item driveUploadItem, stored driveFile) (driveFile, error) {
	if item.raw == nil && stored.SHA256 == "" && stored.Size == item.size {
		// Read back the disk once, in checkStored just before committing it.
		stored.SHA256 = item.digest
		return stored, nil
	}
	same, err := b.sameContent(ctx, stored, item.size, item.digest)
	if err != nil {
		return driveFile{}, err
	}
	if !same {
		return driveFile{}, errors.Join(fmt.Errorf("%w: Google Drive holds another %s than the backup", ErrBackupConflict, item.name), b.tree.remove(ctx, stored))
	}
	stored.SHA256 = item.digest // also when Google gave none and the file was read instead
	return stored, nil
}

// drivePointGone names what a missing file means while a point is written: something above it was removed.
func drivePointGone(err error) error {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, errDriveIDDeleted) {
		return errDrivePointRemoved
	}
	return err
}

func (b gdriveBackupStorage) newID(ctx context.Context) (string, error) {
	ids, err := b.client.GenerateIDs(ctx, 1)
	if err != nil {
		return "", err
	}
	return ids[0], nil
}

func (b gdriveBackupStorage) makeFolder(ctx context.Context, parent driveFile, name string, properties map[string]string) (driveFile, error) {
	id, err := b.newID(ctx)
	if err != nil {
		return driveFile{}, err
	}
	f := driveFile{ID: id, Name: name, MimeType: driveFolderType, Parents: []string{parent.ID}, Properties: properties}
	made, err := b.tree.root.Create(ctx, f)
	if errors.Is(err, errDriveExists) {
		made, err = b.tree.root.Get(ctx, f)
	}
	if err != nil {
		return driveFile{}, drivePointGone(err)
	}
	b.tree.add(made)
	return made, nil
}

// Prepare the common folders before members can start independent scheduled backups.
// A reconnected repository may belong to a lost cluster. Leave its contents alone.
func (b gdriveBackupStorage) prepareEmptyRoot(ctx context.Context) error {
	tree, err := newDrivePath(ctx, b.root(), "")
	if err != nil {
		return err
	}
	b.tree = tree
	site := protocol.BackupNameSegment(b.repo.SiteName, "site")
	cluster := protocol.BackupNameSegment(ClusterName(b.s), b.s.State.ClusterID)
	// A previous attempt may have stopped partway through this exact sequence.
	children := tree.children[tree.root.id]
	for _, name := range []string{site, cluster, protocol.BackupLayoutVMs} {
		if len(children) == 0 {
			break
		}
		if len(children) != 1 || children[0].Name != name || children[0].MimeType != driveFolderType {
			return nil
		}
		children, err = tree.root.Within(ctx, children)
		if err != nil {
			return err
		}
		tree.addListing(children)
	}
	if len(children) != 0 {
		return nil
	}
	for _, kind := range []string{protocol.BackupLayoutVMs, protocol.BackupLayoutApps} {
		if _, err := b.ensureFolders(ctx, []string{site, cluster, kind}); err != nil {
			return err
		}
	}
	return nil
}

// A member can see an earlier listing than the master that prepared the folders.
// Wait only for shared ancestors. A scheduled backup must also work without a master.
func (b gdriveBackupStorage) waitSharedFolders(ctx context.Context, segments []string) error {
	membership, err := Membership(b.s)
	if err != nil || membership.MasterHostID == b.s.State.HostID {
		return err
	}
	until := b.tree.now().Add(driveListingDelay)
	for delay := time.Second; b.tree.now().Before(until); delay *= 2 {
		if err := b.client.env.sleep(ctx, min(delay, until.Sub(b.tree.now()))); err != nil {
			return err
		}
		if err := b.tree.refreshFolders(ctx, segments); err != nil {
			return err
		}
		if _, err := b.tree.folders(ctx, strings.Join(segments, "/")); !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// prepareSharedFolders ensures the shared ancestor folders (site/cluster/kind) for pointPath
// exist, caching recent verifications and coalescing concurrent checks for the same path.
func (b gdriveBackupStorage) prepareSharedFolders(ctx context.Context, pointPath string) error {
	segments := strings.Split(pointPath, "/")
	if len(segments) < driveSharedFolderDepth || slices.Contains(segments[:driveSharedFolderDepth], "") {
		return ErrBackupInvalid
	}
	shared := segments[:driveSharedFolderDepth]
	return b.client.recent.ensureShared(ctx, b.repo.GDriveSource.FolderID, strings.Join(shared, "/"), b.client.credential.reference, b.client.env.now, func(ctx context.Context) error {
		drive := b
		var err error
		drive.tree, err = newDrivePath(ctx, drive.root(), strings.Join(shared[:driveSharedFolderDepth-1], "/"))
		if err != nil {
			return err
		}
		_, err = drive.ensureFolders(ctx, shared)
		return err
	})
}

// Recheck a missing path after taking its scoped lock. Folders includes this host's
// recent creations even while Google omits them from the listing.
func (b gdriveBackupStorage) ensureFolders(ctx context.Context, segments []string) (driveFile, error) {
	if len(segments) < driveSharedFolderDepth {
		return driveFile{}, ErrBackupInvalid
	}
	if _, err := b.tree.folders(ctx, strings.Join(segments[:driveSharedFolderDepth], "/")); errors.Is(err, os.ErrNotExist) {
		if err := b.waitSharedFolders(ctx, segments[:driveSharedFolderDepth]); err != nil {
			return driveFile{}, err
		}
	}
	parent := driveFile{ID: b.tree.root.id}
	for i, segment := range segments {
		dir := strings.Join(segments[:i+1], "/")
		folders, err := b.tree.folders(ctx, dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return driveFile{}, err
		}
		if protocol.ValidBackupPointPath(dir, segment) && (err != nil || b.tree.decided[folders[0].ID].outcome != driveCommitted) {
			return driveFile{}, fmt.Errorf("%w: the backup this base belongs to is not published", ErrBackupConflict)
		}
		if err == nil {
			parent = folders[0]
			continue
		}
		release, err := b.client.recent.lockFolder(ctx, b.tree.root.id, dir)
		if err != nil {
			return driveFile{}, err
		}
		parent, err = b.ensureMissingFolder(ctx, parent, segments, i, dir)
		release()
		if err != nil {
			return driveFile{}, err
		}
	}
	return parent, nil
}

func (b gdriveBackupStorage) ensureMissingFolder(ctx context.Context, parent driveFile, segments []string, i int, dir string) (driveFile, error) {
	if err := b.tree.refreshFolders(ctx, segments[i:]); err != nil {
		return driveFile{}, err
	}
	folders, err := b.tree.folders(ctx, dir)
	if err == nil {
		return folders[0], nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return driveFile{}, err
	}
	return b.makeFolder(ctx, parent, segments[i], nil)
}

// A merged base goes only into a published point. Each point has its own decision ID.
func (b gdriveBackupStorage) makePointFolder(ctx context.Context, pointPath, digest string) (driveFile, error) {
	segments := strings.Split(pointPath, "/")
	parent, err := b.ensureFolders(ctx, segments[:len(segments)-1])
	if err != nil {
		return driveFile{}, err
	}
	state, err := b.newID(ctx)
	if err != nil {
		return driveFile{}, err
	}
	properties := map[string]string{driveStateProperty: state}
	if digest != "" {
		properties[driveManifestProperty] = digest
	}
	return b.makeFolder(ctx, parent, segments[len(segments)-1], properties)
}

// Abort decides every folder of the point as aborted, or one of its own when there is none, so no
// publisher can commit there, and removes what was uploaded. A folder made shortly before is listed only
// after the wait, so Abort looks twice.
func (b gdriveBackupStorage) Abort(ctx context.Context, pointPath string) error {
	if !protocol.ValidBackupPointPath(pointPath, path.Base(pointPath)) {
		return ErrBackupInvalid
	}
	if err := admitOwnBackupWrite(b.s, b.repo, pointPath); err != nil {
		return err
	}
	b, err := b.fresh(ctx)
	if err != nil {
		return err
	}
	var own driveFile
	aborted, err := b.abortFolders(ctx, pointPath)
	if err == nil && len(aborted) == 0 {
		if own, err = b.makePointFolder(ctx, pointPath, ""); err == nil {
			_, err = b.decide(ctx, own, driveAborted, "")
		}
	}
	if err != nil {
		return err
	}
	if err := b.tree.wait(ctx, b.tree.now().Add(driveListingDelay)); err != nil {
		return err
	}
	if err := b.tree.load(ctx); err != nil {
		return err
	}
	aborted, err = b.abortFolders(ctx, pointPath)
	if errors.Is(err, ErrBackupConflict) && own.ID != "" {
		return errors.Join(err, b.tree.remove(ctx, own))
	}
	if err != nil {
		return err
	}
	if len(aborted) == 0 {
		return errDrivePointRemoved
	}
	for _, folder := range aborted {
		if err := b.clear(ctx, folder); err != nil {
			return err
		}
	}
	return nil
}

// abortFolders decides every listed folder of the point. A published one is ErrBackupConflict.
func (b gdriveBackupStorage) abortFolders(ctx context.Context, pointPath string) (aborted []driveFile, err error) {
	p, err := b.tree.point(ctx, pointPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if p.published() {
		return nil, ErrBackupConflict
	}
	for _, folder := range p.folders {
		if folder.Properties[driveStateProperty] == "" {
			continue // Nex did not make it and cannot publish in it
		}
		d, err := b.tree.decision(ctx, folder)
		if err == nil && d.outcome != driveAborted {
			d, err = b.decide(ctx, folder, driveAborted, "")
		}
		if errors.Is(err, errDrivePointRemoved) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if d.outcome != driveAborted {
			return nil, ErrBackupConflict
		}
		aborted = append(aborted, folder)
	}
	return aborted, nil
}

// ReleaseAbort keeps the decision: a publisher's request can still arrive, and Google does not say
// whether it would accept a deleted ID again.
func (b gdriveBackupStorage) ReleaseAbort(context.Context, string) error { return nil }

func (b gdriveBackupStorage) CopyPoint(ctx context.Context, pointPath, localDir string, manifest protocol.BackupManifest) error {
	b, folder, err := b.openPoint(ctx, pointPath, manifest)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(localDir) {
		return ErrBackupInvalid
	}
	if err := vmhost.MkdirBackupArtifactDirs(localDir, manifest); err != nil {
		return err
	}
	for _, artifact := range vmhost.BackupArtifacts(manifest) {
		f, _ := b.tree.artifact(folder, artifact)
		open := func() (io.ReadCloser, error) { return b.tree.reader(ctx, f), nil }
		if err := copyVerifiedToLocal(ctx, open, filepath.Join(localDir, artifact.Filename), artifact.Size, artifact.SHA256); err != nil {
			return err
		}
	}
	return nil
}

// openPoint finds a point that has exactly this manifest, and returns the session it is on.
func (b gdriveBackupStorage) openPoint(ctx context.Context, pointPath string, manifest protocol.BackupManifest) (on gdriveBackupStorage, folder driveFile, err error) {
	if !protocol.ValidBackupStoragePath(pointPath, manifest.RecoveryPointID) {
		return b, driveFile{}, ErrBackupInvalid
	}
	err = b.look(ctx, pointPath, func(b gdriveBackupStorage) error {
		on = b
		var stored protocol.BackupManifest
		if stored, _, folder, err = b.stat(ctx, pointPath); err != nil {
			return err
		}
		return requireSameManifest(stored, manifest)
	})
	return on, folder, err
}

func (b gdriveBackupStorage) SealBase(ctx context.Context, location, digest string) error {
	b, err := b.fresh(ctx)
	if err != nil {
		return err
	}
	if write, err := admitBaseSeal(ctx, b.s, b.repo, b, location, digest); err != nil || !write {
		return err
	}
	p, err := b.tree.point(ctx, location)
	if err != nil {
		return err
	}
	_, err = b.uploadItem(ctx, p.folder, driveUploadItem{name: backupBaseSealName, size: int64(len(digest)), digest: sha256Hex([]byte(digest)), raw: []byte(digest)})
	return err
}

// SetProtected keeps one marker, in the published folder. Unprotect removes the markers of every folder
// of the point.
func (b gdriveBackupStorage) SetProtected(ctx context.Context, pointPath string, protected bool) error {
	if !protocol.ValidBackupPointPath(pointPath, path.Base(pointPath)) {
		return ErrBackupInvalid
	}
	b, err := b.fresh(ctx)
	if err != nil {
		return err
	}
	if err := admitBackupProtectionChange(ctx, b.s, b.repo, b, pointPath); err != nil {
		return err
	}
	p, err := b.tree.point(ctx, pointPath)
	if err != nil {
		return err
	}
	_, markers := b.tree.named(p.folders, protocol.BackupProtectMarkerName)
	for _, f := range markers {
		if protected && f.Size <= protocol.BackupProtectMarkerMaxBytes && !driveGoogleDocument(f) {
			if err := b.confirmProtection(ctx, f); !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if err := b.tree.remove(ctx, f); err != nil {
			return err
		}
	}
	if !protected {
		return nil
	}
	marker := protocol.NewBackupProtectMarker(path.Base(pointPath))
	stored, err := b.uploadItem(ctx, p.folder, driveUploadItem{name: protocol.BackupProtectMarkerName, size: int64(len(marker)), digest: sha256Hex(marker), raw: marker})
	if err == nil {
		return b.confirmProtection(ctx, stored)
	}
	if !errors.Is(err, errDriveStorageFull) && !errors.Is(err, errDriveUploadLimit) {
		return err
	}
	// An empty file is no upload, and any marker protects.
	id, err := b.newID(ctx)
	if err != nil {
		return err
	}
	f := driveFile{ID: id, Name: protocol.BackupProtectMarkerName, Parents: []string{p.folder.ID}}
	if stored, err = b.tree.root.Create(ctx, f); errors.Is(err, errDriveExists) {
		stored, err = b.tree.root.Get(ctx, f)
	}
	if err != nil {
		return drivePointGone(err)
	}
	return b.confirmProtection(ctx, stored)
}

// A new master has no record of this host's recent writes. A filtered List
// only includes IDs Google actually lists, even for a retry on this host.
func (b gdriveBackupStorage) confirmProtection(ctx context.Context, marker driveFile) error {
	query := driveQuote(marker.Parents[0]) + " in parents and name = " + driveQuote(protocol.BackupProtectMarkerName)
	until := b.tree.now().Add(driveListingDelay)
	for delay := time.Second; ; delay = min(2*delay, 5*time.Second) {
		files, err := b.tree.root.List(ctx, query)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(files, func(f driveFile) bool { return f.ID == marker.ID }) {
			// A listing can still include a marker another host just removed.
			current, err := b.tree.root.Get(ctx, marker)
			if err != nil {
				return err
			}
			if current.Name != protocol.BackupProtectMarkerName || !slices.Equal(current.Parents, marker.Parents) ||
				current.Size > protocol.BackupProtectMarkerMaxBytes || driveGoogleDocument(current) {
				return ErrBackupConflict
			}
			return nil
		}
		left := until.Sub(b.tree.now())
		if left <= 0 {
			return fmt.Errorf("%w: Google Drive has not listed the protection marker yet", ErrBackupConflict)
		}
		if err := b.client.env.sleep(ctx, min(delay, left)); err != nil {
			return err
		}
	}
}

// Delete renames every folder of the point to .deleting-<id>, the published one last, so the point stays
// whole until it leaves the listings. Then it deletes them, with any merged base inside. A retry, or
// Sweep, finishes a delete a crash interrupted.
func (b gdriveBackupStorage) Delete(ctx context.Context, pointPath string) error {
	if !protocol.ValidBackupPointPath(pointPath, path.Base(pointPath)) {
		return ErrBackupInvalid
	}
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	b, err := b.reading(ctx)
	if err != nil {
		return err
	}
	p, err := b.tree.point(ctx, pointPath)
	if errors.Is(err, os.ErrNotExist) {
		return requireOwnBackupPath(b.s, b.repo, pointPath)
	}
	if err != nil {
		return err
	}
	if !p.published() {
		// Only this cluster's own folders hold its interrupted deletes. An aborted folder stays.
		if err := requireOwnBackupPath(b.s, b.repo, pointPath); err != nil {
			return err
		}
		for _, folder := range b.deletingFolders(ctx, pointPath) {
			if err := b.removeDeleting(ctx, folder, ""); err != nil {
				return err
			}
		}
		return nil
	}
	raw, err := b.Read(ctx, pointPath+"/manifest.json", protocol.BackupManifestMaxBytes)
	if err != nil {
		return err
	}
	if err := admitBackupPoint(ctx, b.s, b.repo, pointPath, raw); err != nil {
		return err
	}
	// The read can have listed again.
	if p, err = b.tree.point(ctx, pointPath); err != nil {
		return err
	}
	folders := append(b.deletingFolders(ctx, pointPath), slices.DeleteFunc(p.folders, func(f driveFile) bool { return f.ID == p.folder.ID })...)
	folders = append(folders, p.folder)
	for _, folder := range folders {
		other, err := b.folderManifest(ctx, folder)
		if errors.Is(err, os.ErrNotExist) {
			continue // never published
		}
		if err != nil {
			return err
		}
		if backupManifestClusterID(other) != backupManifestClusterID(raw) {
			return errBackupNotOwn
		}
	}
	for _, folder := range folders {
		if err := ignoreMissing(b.tree.root.Rename(ctx, folder, backupDeletingPrefix+path.Base(pointPath))); err != nil {
			return err
		}
	}
	for _, folder := range folders {
		if err := b.tree.remove(ctx, folder); err != nil {
			return err
		}
	}
	return nil
}

// deletingFolders are what interrupted deletes of a point left beside it.
func (b gdriveBackupStorage) deletingFolders(ctx context.Context, pointPath string) []driveFile {
	parents, err := b.tree.folders(ctx, path.Dir(pointPath))
	if err != nil {
		return nil
	}
	folders, _ := b.tree.named(parents, backupDeletingPrefix+path.Base(pointPath))
	return folders
}

// folderManifest reads the manifest of a folder that was published, whatever its name is now.
func (b gdriveBackupStorage) folderManifest(ctx context.Context, folder driveFile) ([]byte, error) {
	d, err := b.tree.decision(ctx, folder)
	if err != nil {
		return nil, err
	}
	f, ok := b.tree.manifest(folder, d)
	if d.outcome != driveCommitted || !ok {
		return nil, os.ErrNotExist
	}
	return b.tree.content(ctx, f, protocol.BackupManifestMaxBytes)
}

// removeDeleting removes a folder a delete renamed. Without the selected digest it leaves another
// cluster's alone.
func (b gdriveBackupStorage) removeDeleting(ctx context.Context, folder driveFile, digest string) error {
	raw, err := b.folderManifest(ctx, folder)
	switch {
	case err == nil && digest != "" && digest != sha256Hex(raw):
		return ErrBackupConflict
	case err == nil && digest == "" && !ownBackupManifest(b.s, raw):
		return errBackupNotOwn
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return err
	}
	return b.tree.remove(ctx, folder)
}

// Sweep also gives this cluster's published manifests their final name where a crash left the first one.
func (b gdriveBackupStorage) Sweep(ctx context.Context, dir string) error {
	if err := requireClusterAuthorityWritable(b.s); err != nil {
		return err
	}
	foreign := requireOwnBackupPath(b.s, b.repo, dir+"/") != nil
	b, err := b.reading(ctx)
	if err != nil {
		return err
	}
	parents, err := b.tree.folders(ctx, dir)
	if err != nil {
		return ignoreMissing(err)
	}
	var failed error
	for _, parent := range parents {
		for _, folder := range slices.Clone(b.tree.children[parent.ID]) {
			id, deleting := strings.CutPrefix(folder.Name, backupDeletingPrefix)
			if folder.MimeType != driveFolderType || !protocol.ValidSnapshotOperationID(id) {
				continue
			}
			if !deleting {
				if !foreign && ctx.Value(selectedBackupPoint{}) == nil {
					failed = errors.Join(failed, b.sweepPoint(ctx, folder))
				}
				continue
			}
			digest, sweep := sweepBackupPoint(ctx, b.repo.ID, dir, id)
			if !sweep {
				continue
			}
			if foreign {
				// Outside this cluster's folders, only a leftover whose manifest names it is removed.
				if _, err := b.folderManifest(ctx, folder); errors.Is(err, os.ErrNotExist) {
					continue
				}
			}
			if err := b.removeDeleting(ctx, folder, digest); err != nil && !errors.Is(err, errBackupNotOwn) {
				failed = errors.Join(failed, err)
			}
		}
	}
	return failed
}

// A resumable upload can finish after Abort has cleared the point. Only
// the exact abort decision inside this folder authorizes another cleanup.
func (b gdriveBackupStorage) sweepPoint(ctx context.Context, folder driveFile) error {
	children := b.tree.children[folder.ID]
	if len(children) > 1 && !slices.ContainsFunc(children, func(f driveFile) bool { return f.Name == "manifest.json" }) {
		for _, f := range children {
			if f.ID == folder.Properties[driveStateProperty] && f.Name == driveStateName &&
				f.Properties[driveOutcomeProperty] == driveAborted && f.Properties[driveClusterProperty] == b.s.State.ClusterID {
				return b.clear(ctx, folder)
			}
		}
	}
	return b.finishRenames(ctx, folder)
}

// finishRenames finishes the manifest's rename in a point and in the merged bases inside it.
func (b gdriveBackupStorage) finishRenames(ctx context.Context, point driveFile) error {
	folders := []driveFile{point}
	for _, base := range b.tree.children[point.ID] {
		folders = append(folders, b.tree.children[base.ID]...)
	}
	var failed error
	for _, folder := range folders {
		if _, pending := b.tree.named([]driveFile{folder}, drivePendingManifest); len(pending) == 0 {
			continue
		}
		raw, err := b.folderManifest(ctx, folder)
		if errors.Is(err, os.ErrNotExist) || err == nil && !ownBackupManifest(b.s, raw) {
			continue
		}
		if err == nil {
			err = b.tree.finishRename(ctx, folder, b.tree.decided[folder.ID])
		}
		failed = errors.Join(failed, err)
	}
	return failed
}

var (
	_ backupRepositoryStorage   = gdriveBackupStorage{}
	_ backupRepositorySessioner = gdriveBackupStorage{}
)
