// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterBackupPageDir = "backup/replica-pages"
const clusterBackupBlobDir = "backup/page-blobs"

var errClusterBackupBlobCorrupt = errors.New("backup authority page blob is corrupt")
var clusterBackupBlobMu sync.Mutex
var activeClusterBackupStages = map[string]bool{}
var removeClusterBackupPageRoot = os.RemoveAll

type clusterBackupPageUpload struct {
	Replica        *protocol.ClusterAuthorityReplica `json:"replica,omitempty"`
	ManifestSHA256 string                            `json:"manifest_sha256,omitempty"`
	Index          int                               `json:"index"`
	Data           []byte                            `json:"data"`
	ReuseSHA256    string                            `json:"reuse_sha256,omitempty"`
}

type clusterBackupPageProgress struct {
	NextIndex int `json:"next_index"`
}

func clusterBackupPageFile(s *Store, digest string, index int) string {
	return filepath.Join(s.dir, clusterBackupPageDir, digest, fmt.Sprintf("%04d", index))
}

func clusterBackupBlobFile(s *Store, digest string) string {
	return filepath.Join(s.dir, clusterBackupBlobDir, digest)
}

func newClusterBackupStage(s *Store) (string, error) {
	clusterBackupBlobMu.Lock()
	defer clusterBackupBlobMu.Unlock()
	parent := filepath.Join(s.dir, clusterBackupPageDir)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", err
	}
	if err := syncBackupDirectory(filepath.Dir(parent)); err != nil {
		return "", err
	}
	removed, err := removeAbandonedClusterBackupStages(parent)
	if err != nil {
		return "", err
	}
	if removed {
		if err := gcClusterBackupOrphanBlobs(s); err != nil {
			return "", err
		}
	}
	stage, err := os.MkdirTemp(parent, ".stage-")
	if err == nil {
		activeClusterBackupStages[stage] = true
	}
	return stage, err
}

func releaseClusterBackupStage(path string) {
	clusterBackupBlobMu.Lock()
	defer clusterBackupBlobMu.Unlock()
	_ = os.RemoveAll(path)
	delete(activeClusterBackupStages, path)
}

// Called under clusterBackupBlobMu; only stages from a previous process are reaped.
func removeAbandonedClusterBackupStages(parent string) (bool, error) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return false, err
	}
	removed := false
	for _, entry := range entries {
		path := filepath.Join(parent, entry.Name())
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), ".stage-") || activeClusterBackupStages[path] {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			return false, err
		}
		removed = true
	}
	if removed {
		return true, syncClusterBackupDirectory(parent)
	}
	return false, nil
}

func clusterBackupHash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func validClusterBackupHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}

func readBoundedClusterBackupFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, protocol.ClusterBackupPageLimit+1))
}

func storeClusterBackupBlob(s *Store, page []byte) (string, error) {
	if len(page) == 0 || len(page) > protocol.ClusterBackupPageLimit {
		return "", errors.New("backup authority page size is invalid")
	}
	hash := clusterBackupHash(page)
	path := clusterBackupBlobFile(s, hash)
	data, err := readBoundedClusterBackupFile(path)
	if err == nil {
		if !bytes.Equal(data, page) {
			// Rewrite the corrupt inode itself so page links to it are repaired too.
			return hash, rewriteClusterBackupBlob(path, page)
		}
		return hash, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", err
	}
	if err := vmhost.AtomicWrite(path, page, 0600); err != nil {
		return "", err
	}
	return hash, syncClusterBackupDirectory(filepath.Dir(path))
}

func rewriteClusterBackupBlob(path string, page []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := file.Write(page); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

func linkClusterBackupBlob(s *Store, hash, path string) error {
	if !validClusterBackupHash(hash) {
		return errors.New("backup authority page blob digest is invalid")
	}
	blob := clusterBackupBlobFile(s, hash)
	data, err := readBoundedClusterBackupFile(blob)
	if err != nil {
		return fmt.Errorf("read backup page blob %s: %w", blob, err)
	}
	if len(data) == 0 || len(data) > protocol.ClusterBackupPageLimit || clusterBackupHash(data) != hash {
		return errClusterBackupBlobCorrupt
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create backup page directory %s: %w", filepath.Dir(path), err)
	}
	if old, err := readBoundedClusterBackupFile(path); err == nil && clusterBackupHash(old) == hash {
		return nil
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read staged backup page %s: %w", path, err)
	}
	// Link under a temporary name and rename over the page, so a crash or a reader never sees
	// the page missing and a page of a verified root is replaced in one step.
	temporary := path + ".link"
	if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear temporary backup page link %s: %w", temporary, err)
	}
	if err := os.Link(blob, temporary); err != nil {
		return fmt.Errorf("link backup page %s: %w", path, err)
	}
	if err := os.Rename(temporary, path); err != nil {
		_ = os.Remove(temporary)
		return fmt.Errorf("replace backup page %s: %w", path, err)
	}
	return syncClusterBackupDirectory(filepath.Dir(path))
}

// Keep the pushed, stored and live upload roots. Root selection and deletion
// share the replica/session/blob lock order with replacement and uploads.
// A running transfer can still need an older signed replica, so it defers GC.
func gcClusterBackupPages(s *Store, keep string) error {
	transfer, err := loadClusterTransfer(s)
	if err != nil || transfer != nil && !clusterTransferTerminal(transfer.Stage) {
		return err
	}
	clusterReplicaMu.Lock()
	defer clusterReplicaMu.Unlock()
	clusterBackupPushSessionMu.Lock()
	defer clusterBackupPushSessionMu.Unlock()
	clusterBackupBlobMu.Lock()
	defer clusterBackupBlobMu.Unlock()
	stored, uploading := "", ""
	record, err := loadClusterReplicaUnchecked(s)
	if err != nil {
		return err
	}
	if record != nil && record.Replica.BackupManifest != nil {
		stored = record.Replica.BackupManifest.SHA256
	}
	if session, ok := clusterBackupPushSessions[s.dir]; ok && time.Now().Before(session.expires) {
		uploading = session.manifest.SHA256
	}
	parent := filepath.Join(s.dir, clusterBackupPageDir)
	if _, err := removeAbandonedClusterBackupStages(parent); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	entries, err := os.ReadDir(parent)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || entry.Name() == keep || entry.Name() == stored || entry.Name() == uploading || strings.HasPrefix(entry.Name(), ".stage-") {
			continue
		}
		if err := removeClusterBackupPageRoot(filepath.Join(parent, entry.Name())); err != nil {
			return err
		}
	}
	if err := syncClusterBackupDirectory(parent); err != nil {
		return err
	}
	return gcClusterBackupOrphanBlobs(s)
}

// The caller holds clusterBackupBlobMu and has removed any temporary page links.
func gcClusterBackupOrphanBlobs(s *Store) error {
	blobs := filepath.Join(s.dir, clusterBackupBlobDir)
	files, err := os.ReadDir(blobs)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range files {
		if entry.IsDir() || !validClusterBackupHash(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink == 1 {
			if err := os.Remove(filepath.Join(blobs, entry.Name())); err != nil {
				return err
			}
		}
	}
	return syncClusterBackupDirectory(blobs)
}

// Check an authority edit before it is committed. A master must not accept backup
// state that cannot be replicated in a signed replica. It does not wait for members
// to hold the current replica: one unreachable member must not stop backups, and a
// member that fell behind catches up from the next push when it returns.
func checkClusterBackupAuthorityCapacity(s *Store, edit func(*protocol.ClusterBackupAuthority)) error {
	peer, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	if s.State.HostID == "" || peer.Membership.MasterHostID != s.State.HostID {
		return nil // Member mirrors and promotion staging do not publish authority.
	}
	// The edit lists only the records it writes; the authority is never loaded whole.
	auth := &protocol.ClusterBackupAuthority{}
	edit(auth)
	if _, err := encodeClusterBackupAuthority(auth, nil); err != nil {
		return fmt.Errorf("backup authority cannot be replicated: %w", err)
	}
	return nil
}

// Each frame is a type byte and a four-byte big-endian JSON length. Frames
// never cross pages or exceed 256 KiB; cleanup headers precede point frames, and
// snapshot history item headers precede the chunk frames holding the item's bytes.
type clusterBackupEncoder struct {
	m     protocol.ClusterBackupManifest
	page  bytes.Buffer
	whole hash.Hash
	emit  func([]byte) error
}

type clusterBackupOrphanCleanupHeader struct {
	Cleanup    protocol.BackupOrphanCleanup `json:"cleanup"`
	PointCount int                          `json:"point_count"`
}

type clusterVMSnapshotHistoryItemHeader struct {
	SHA256 string `json:"sha256"`
	Size   int    `json:"size"`
}

// clusterVMSnapshotHistoryChunk keeps a base64 chunk frame well inside a page.
const clusterVMSnapshotHistoryChunk = 128 << 10

func (e *clusterBackupEncoder) flush() error {
	if e.page.Len() == 0 {
		return nil
	}
	data := e.page.Bytes()
	e.m.PageCount++
	e.m.TotalBytes += len(data)
	_, _ = e.whole.Write(data)
	if e.emit != nil {
		if err := e.emit(data); err != nil {
			return err
		}
	}
	e.page.Reset()
	return nil
}

func (e *clusterBackupEncoder) add(kind byte, record any) error {
	switch kind {
	case 7:
		cleanup := record.(protocol.BackupOrphanCleanup)
		if err := cleanup.Valid(); err != nil {
			return err
		}
		points := cleanup.Points
		cleanup.Points = nil
		if err := e.frame(7, clusterBackupOrphanCleanupHeader{Cleanup: cleanup, PointCount: len(points)}); err != nil {
			return err
		}
		return addClusterBackupRecords(e, 8, points)
	case 10:
		item := record.(protocol.ClusterVMSnapshotHistoryBlob)
		if err := item.Valid(); err != nil {
			return err
		}
		if err := e.frame(10, clusterVMSnapshotHistoryItemHeader{SHA256: item.SHA256, Size: len(item.Data)}); err != nil {
			return err
		}
		for data := item.Data; len(data) > 0; {
			chunk := data[:min(len(data), clusterVMSnapshotHistoryChunk)]
			if err := e.frame(11, chunk); err != nil {
				return err
			}
			data = data[len(chunk):]
		}
		return nil
	}
	return e.frame(kind, record)
}

func (e *clusterBackupEncoder) frame(kind byte, record any) error {
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if len(body)+5 > protocol.ClusterBackupPageLimit {
		return errors.New("backup authority record exceeds page limit")
	}
	if e.page.Len()+len(body)+5 > protocol.ClusterBackupPageLimit {
		if err := e.flush(); err != nil {
			return err
		}
	}
	e.page.WriteByte(kind)
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(body)))
	_, _ = e.page.Write(size[:])
	_, _ = e.page.Write(body)
	switch kind {
	case 1:
		e.m.Repositories++
	case 2:
		e.m.Definitions++
	case 3:
		e.m.History++
	case 6:
		e.m.MetadataReceipts++
	case 7:
		e.m.OrphanCleanups++
	case 9:
		e.m.SnapshotHistories++
	case 10:
		e.m.SnapshotHistoryItems++
	case 12:
		e.m.SnapshotPolicies++
	case 13:
		e.m.NICRefusals++
		e.m.NICRefusalHistoryVersion = protocol.ClusterNICRefusalHistoryVersion
	case 8, 11:
		// Point and chunk frames belong to the preceding header, not a new record.
	default:
		return errors.New("backup authority record kind is invalid")
	}
	// Records content decides where a page ends, so one changed or inserted
	// record leaves the other pages, and their reusable blobs, unchanged.
	if sha256.Sum256(body)[0] == 0 {
		return e.flush()
	}
	return nil
}

func (e *clusterBackupEncoder) finish() (*protocol.ClusterBackupManifest, error) {
	if err := e.flush(); err != nil {
		return nil, err
	}
	e.m.SHA256 = fmt.Sprintf("%x", e.whole.Sum(nil))
	return &e.m, e.m.Valid()
}

func addClusterBackupRecords[T any](e *clusterBackupEncoder, kind byte, records []T) error {
	for _, record := range records {
		if err := e.add(kind, record); err != nil {
			return err
		}
	}
	return nil
}

// encodeClusterBackupAuthority frames an authority held in memory; an empty one is
// a single marker page.
func encodeClusterBackupAuthority(auth *protocol.ClusterBackupAuthority, emit func([]byte) error) (*protocol.ClusterBackupManifest, error) {
	if err := auth.Valid(); err != nil {
		return nil, err
	}
	e := &clusterBackupEncoder{whole: sha256.New(), emit: emit}
	if err := errors.Join(
		addClusterBackupRecords(e, 1, auth.Repositories), addClusterBackupRecords(e, 2, auth.Definitions),
		addClusterBackupRecords(e, 3, auth.History), addClusterBackupRecords(e, 6, auth.MetadataReceipts),
		addClusterBackupRecords(e, 7, auth.OrphanCleanups), addClusterBackupRecords(e, 9, auth.SnapshotHistories),
		addClusterBackupRecords(e, 10, auth.SnapshotHistoryItems), addClusterBackupRecords(e, 12, auth.SnapshotPolicies),
		addClusterBackupRecords(e, 13, auth.NICRefusals),
	); err != nil {
		return nil, err
	}
	if e.m.TotalBytes == 0 && e.page.Len() == 0 {
		_, _ = e.page.Write([]byte{0, 0, 0, 0, 0})
	}
	return e.finish()
}

func encodeClusterBackupAuthorityFromStore(s *Store, emit func([]byte) error) (*protocol.ClusterBackupManifest, error) {
	e := &clusterBackupEncoder{whole: sha256.New(), emit: emit}
	nonempty, err := walkClusterBackupAuthorityRecords(s, e.add)
	if err != nil || !nonempty {
		return nil, err
	}
	return e.finish()
}

const clusterBackupCapacityCheck = "cluster-backup-authority-capacity"

// ClusterBackupAuthorityCapacityCheck warns once a limit Core refuses at, the number of
// repositories or policies, is 80% used. Sizes and record counts only pick the
// replication form and are never limits. The master counts the lists it reads for every
// report, so each heartbeat carries a new sample.
func ClusterBackupAuthorityCapacityCheck(repositories, policies int) protocol.Check {
	var near []string
	for _, limit := range []struct {
		name          string
		used, maximum int
	}{
		{"repositories", repositories, protocol.ClusterBackupMaxRepositories},
		{"policies", policies, protocol.ClusterBackupMaxDefinitions},
	} {
		if limit.used*5 >= limit.maximum*4 {
			near = append(near, fmt.Sprintf("%s %d of %d", limit.name, limit.used, limit.maximum))
		}
	}
	check := protocol.Check{Name: clusterBackupCapacityCheck, Status: "healthy", Freshness: "fresh", ObservedAt: time.Now().UTC()}
	if len(near) != 0 {
		check.Status = "degraded"
		check.Error = "Backups are near their limits (80% or more used): " + strings.Join(near, ", ")
	}
	return check
}

// clusterBackupStageSlot names one remembered root. A store keeps two: the root the master stages
// for pushing and the root of its own stored replica, which differ on a promoted master that kept
// its old replica file, so each is remembered separately instead of evicting the other.
type clusterBackupStageSlot struct {
	dir    string
	stored bool
}

func stagedMasterSlot(s *Store) clusterBackupStageSlot { return clusterBackupStageSlot{dir: s.dir} }
func stagedReplicaSlot(s *Store) clusterBackupStageSlot {
	return clusterBackupStageSlot{dir: s.dir, stored: true}
}

// clusterBackupStagedRoots remembers, per slot, the root whose pages this process last verified
// or wrote, so an unchanged authority is not re-read in full on every probe tick. The remembered
// root is still checked for presence and size before it is trusted, and a failed push forgets it.
var clusterBackupStagedRoots = map[clusterBackupStageSlot]string{}
var clusterBackupStagedMu sync.Mutex

// clusterBackupVerifiedAt is when this process last read the remembered pages in full.
var clusterBackupVerifiedAt = map[clusterBackupStageSlot]time.Time{}

// clusterBackupReverifyInterval bounds how often the member probe re-hashes stored pages to catch rot.
// Rot can sit unseen for up to this long; shorten it, or verify incrementally, if that matters.
const clusterBackupReverifyInterval = time.Hour

func rememberStagedClusterBackupRoot(slot clusterBackupStageSlot, root string) {
	clusterBackupStagedMu.Lock()
	clusterBackupStagedRoots[slot] = root
	clusterBackupVerifiedAt[slot] = time.Now()
	clusterBackupStagedMu.Unlock()
}

// reverifyStagedClusterBackupRootWhenDue forgets each remembered root of the store once its last
// full read is old, so the next status read hashes the pages again.
func reverifyStagedClusterBackupRootWhenDue(s *Store) {
	clusterBackupStagedMu.Lock()
	for _, slot := range []clusterBackupStageSlot{stagedMasterSlot(s), stagedReplicaSlot(s)} {
		if time.Since(clusterBackupVerifiedAt[slot]) >= clusterBackupReverifyInterval {
			delete(clusterBackupStagedRoots, slot)
		}
	}
	clusterBackupStagedMu.Unlock()
}

// forgetStagedClusterBackupRoot drops the root the master staged for pushing.
func forgetStagedClusterBackupRoot(s *Store) {
	clusterBackupStagedMu.Lock()
	delete(clusterBackupStagedRoots, stagedMasterSlot(s))
	clusterBackupStagedMu.Unlock()
}

func clusterBackupPagesPresent(s *Store, m *protocol.ClusterBackupManifest) bool {
	total := 0
	for index := range m.PageCount {
		info, err := os.Lstat(clusterBackupPageFile(s, m.SHA256, index))
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
		total += int(info.Size())
	}
	return total == m.TotalBytes
}

// clusterBackupRootStaged reports whether the pages of m are already staged and intact under slot.
func clusterBackupRootStaged(s *Store, slot clusterBackupStageSlot, m *protocol.ClusterBackupManifest) bool {
	clusterBackupStagedMu.Lock()
	remembered := clusterBackupStagedRoots[slot] == m.SHA256
	clusterBackupStagedMu.Unlock()
	if remembered && clusterBackupPagesPresent(s, m) {
		return true
	}
	if verifyClusterBackupAuthorityPages(s, m) != nil {
		return false
	}
	rememberStagedClusterBackupRoot(slot, m.SHA256)
	return true
}

// stageClusterBackupAuthorityFromStore stages the store's current root and reports its manifest.
func stageClusterBackupAuthorityFromStore(s *Store) (*protocol.ClusterBackupManifest, error) {
	m, err := encodeClusterBackupAuthorityFromStore(s, nil)
	if err != nil || m == nil {
		return m, err
	}
	return m, stageClusterBackupReplicaPages(s, m)
}

// stageClusterBackupReplicaPages makes the pages of m, a manifest just built from the store,
// readable for the push. It writes them only when that root is not already staged, in one walk
// that must end at the same root. The caller holds clusterBackupAuthorityMu, so the store cannot
// move on.
func stageClusterBackupReplicaPages(s *Store, m *protocol.ClusterBackupManifest) error {
	if m == nil || clusterBackupRootStaged(s, stagedMasterSlot(s), m) {
		return nil
	}
	temporary, err := newClusterBackupStage(s)
	if err != nil {
		return err
	}
	defer releaseClusterBackupStage(temporary)
	index := 0
	staged, err := encodeClusterBackupAuthorityFromStore(s, func(page []byte) error {
		path := filepath.Join(temporary, fmt.Sprintf("%04d", index))
		index++
		clusterBackupBlobMu.Lock()
		defer clusterBackupBlobMu.Unlock()
		hash, err := storeClusterBackupBlob(s, page)
		if err != nil {
			return err
		}
		return os.Link(clusterBackupBlobFile(s, hash), path)
	})
	if err != nil {
		return err
	}
	if staged == nil || staged.SHA256 != m.SHA256 {
		return errors.New("backup authority changed while its pages were staged")
	}
	if err := syncClusterBackupDirectory(temporary); err != nil {
		return err
	}
	parent := filepath.Join(s.dir, clusterBackupPageDir)
	clusterBackupBlobMu.Lock()
	defer clusterBackupBlobMu.Unlock()
	root := filepath.Join(parent, m.SHA256)
	if err := os.RemoveAll(root); err != nil {
		return fmt.Errorf("clear staged backup root %s: %w", root, err)
	}
	if err := os.Rename(temporary, root); err != nil {
		return fmt.Errorf("install staged backup root %s: %w", root, err)
	}
	if err := syncClusterBackupDirectory(parent); err != nil {
		return err
	}
	rememberStagedClusterBackupRoot(stagedMasterSlot(s), m.SHA256)
	return nil
}

func readClusterBackupPage(s *Store, m *protocol.ClusterBackupManifest, index int) ([]byte, error) {
	if m == nil || m.Valid() != nil || index < 0 || index >= m.PageCount {
		return nil, errors.New("backup authority page reference is invalid")
	}
	page, err := readBoundedClusterBackupFile(clusterBackupPageFile(s, m.SHA256, index))
	if err != nil {
		return nil, err
	}
	if len(page) == 0 || len(page) > protocol.ClusterBackupPageLimit {
		return nil, errors.New("backup authority page size is invalid")
	}
	return page, nil
}

type clusterBackupDecoder struct {
	cleanup   *protocol.BackupOrphanCleanup
	remaining int
	item      *protocol.ClusterVMSnapshotHistoryBlob
	itemSize  int
}

func (d *clusterBackupDecoder) decodePage(auth *protocol.ClusterBackupAuthority, page []byte) error {
	for len(page) > 0 {
		if len(page) < 5 {
			return errors.New("backup authority frame is incomplete")
		}
		kind, size := page[0], int(binary.BigEndian.Uint32(page[1:5]))
		if d.cleanup != nil && kind != 8 || d.item != nil && kind != 11 {
			return errors.New("backup authority continuation frames are incomplete")
		}
		page = page[5:]
		if size > len(page) {
			return errors.New("backup authority frame is incomplete")
		}
		body := page[:size]
		page = page[size:]
		switch kind {
		case 0:
			if size != 0 || len(page) != 0 {
				return errors.New("backup authority empty marker is invalid")
			}
		case 1:
			var value protocol.BackupRepository
			if json.Unmarshal(body, &value) != nil {
				return errors.New("backup repository frame is invalid")
			}
			auth.Repositories = append(auth.Repositories, value)
		case 2:
			var value protocol.BackupPolicy
			if json.Unmarshal(body, &value) != nil {
				return errors.New("backup policy frame is invalid")
			}
			auth.Definitions = append(auth.Definitions, value)
		case 3:
			var value protocol.BackupRun
			if json.Unmarshal(body, &value) != nil {
				return errors.New("backup run frame is invalid")
			}
			auth.History = append(auth.History, value)
		case 6:
			var value protocol.BackupMetadataReceipt
			if json.Unmarshal(body, &value) != nil {
				return errors.New("backup receipt frame is invalid")
			}
			auth.MetadataReceipts = append(auth.MetadataReceipts, value)
		case 7:
			header := clusterBackupOrphanCleanupHeader{PointCount: -1}
			if json.Unmarshal(body, &header) != nil || header.PointCount < 0 ||
				len(header.Cleanup.Points) != 0 || header.Cleanup.Valid() != nil {
				return errors.New("backup orphan cleanup header is invalid")
			}
			if header.PointCount == 0 {
				auth.OrphanCleanups = append(auth.OrphanCleanups, header.Cleanup)
			} else {
				d.cleanup, d.remaining = &header.Cleanup, header.PointCount
			}
		case 8:
			var point protocol.BackupOrphanPointResult
			if d.cleanup == nil || json.Unmarshal(body, &point) != nil || point.Valid() != nil {
				return errors.New("backup orphan cleanup point frame is invalid")
			}
			d.cleanup.Points = append(d.cleanup.Points, point)
			d.remaining--
			if d.remaining == 0 {
				auth.OrphanCleanups = append(auth.OrphanCleanups, *d.cleanup)
				d.cleanup = nil
			}
		case 9:
			var value protocol.ClusterVMSnapshotHistory
			if json.Unmarshal(body, &value) != nil {
				return errors.New("snapshot history frame is invalid")
			}
			auth.SnapshotHistories = append(auth.SnapshotHistories, value)
		case 10:
			var header clusterVMSnapshotHistoryItemHeader
			if json.Unmarshal(body, &header) != nil || header.Size <= 0 || header.Size > protocol.ClusterVMSnapshotHistoryItemLimit {
				return errors.New("snapshot history item header is invalid")
			}
			d.item, d.itemSize = &protocol.ClusterVMSnapshotHistoryBlob{SHA256: header.SHA256}, header.Size
		case 11:
			var chunk []byte
			if d.item == nil || json.Unmarshal(body, &chunk) != nil || len(chunk) == 0 || len(d.item.Data)+len(chunk) > d.itemSize {
				return errors.New("snapshot history item chunk is invalid")
			}
			d.item.Data = append(d.item.Data, chunk...)
			if len(d.item.Data) == d.itemSize {
				auth.SnapshotHistoryItems = append(auth.SnapshotHistoryItems, *d.item)
				d.item = nil
			}
		case 12:
			var value protocol.SnapshotPolicy
			if json.Unmarshal(body, &value) != nil {
				return errors.New("snapshot policy frame is invalid")
			}
			auth.SnapshotPolicies = append(auth.SnapshotPolicies, value)
		case 13:
			var value protocol.ClusterNICRefusal
			if json.Unmarshal(body, &value) != nil {
				return errors.New("NIC refusal frame is invalid")
			}
			auth.NICRefusals = append(auth.NICRefusals, value)
		default:
			return errors.New("backup authority frame type is invalid")
		}
	}
	return nil
}

func verifyClusterBackupAuthorityPages(s *Store, m *protocol.ClusterBackupManifest) error {
	if m == nil || m.Valid() != nil {
		return errors.New("backup authority manifest is invalid")
	}
	digest := sha256.New()
	total := 0
	for index := 0; index < m.PageCount; index++ {
		page, err := readClusterBackupPage(s, m, index)
		if err != nil {
			return err
		}
		_, _ = digest.Write(page)
		total += len(page)
	}
	if total != m.TotalBytes {
		return errors.New("backup authority bundle size does not match")
	}
	if fmt.Sprintf("%x", digest.Sum(nil)) != m.SHA256 {
		return errors.New("backup authority bundle digest does not match")
	}
	return nil
}

// walkClusterBackupAuthorityPages reads a staged root one page at a time, refusing
// invalid or duplicate records, and hands each decoded page to visit. Only after
// the last page do the root digest, size and record counts have to match, so a
// caller must discard whatever visit built when it returns an error.
func walkClusterBackupAuthorityPages(s *Store, m *protocol.ClusterBackupManifest, visit func(*protocol.ClusterBackupAuthority) error) error {
	if m == nil || m.Valid() != nil {
		return errors.New("backup authority manifest is invalid")
	}
	digest := sha256.New()
	total := 0
	decoder := &clusterBackupDecoder{}
	var counts [9]int
	type recordKey struct {
		kind int
		id   string
	}
	seen := map[recordKey]bool{}
	note := func(kind int, id string) error {
		key := recordKey{kind: kind, id: id}
		if seen[key] {
			return errors.New("backup authority has a duplicate record")
		}
		seen[key] = true
		counts[kind]++
		return nil
	}
	for index := 0; index < m.PageCount; index++ {
		page, err := readClusterBackupPage(s, m, index)
		if err != nil {
			return err
		}
		total += len(page)
		_, _ = digest.Write(page)
		auth := &protocol.ClusterBackupAuthority{}
		if err := decoder.decodePage(auth, page); err != nil || auth.Valid() != nil {
			return errors.New("backup authority page has invalid records")
		}
		for _, repo := range auth.Repositories {
			if err := note(0, repo.ID); err != nil {
				return err
			}
		}
		for _, policy := range auth.Definitions {
			if err := note(1, policy.ID); err != nil {
				return err
			}
		}
		for _, run := range auth.History {
			if err := note(2, run.OperationID); err != nil {
				return err
			}
		}
		for _, receipt := range auth.MetadataReceipts {
			if err := note(3, receipt.OperationID); err != nil {
				return err
			}
		}
		for _, cleanup := range auth.OrphanCleanups {
			if err := note(4, cleanup.OperationID); err != nil {
				return err
			}
		}
		for _, history := range auth.SnapshotHistories {
			binding, _ := history.Binding()
			if err := note(5, binding.SHA256); err != nil {
				return err
			}
		}
		for _, item := range auth.SnapshotHistoryItems {
			if err := note(6, item.SHA256); err != nil {
				return err
			}
		}
		for _, policy := range auth.SnapshotPolicies {
			if err := note(7, policy.ID); err != nil {
				return err
			}
		}
		for _, receipt := range auth.NICRefusals {
			if err := note(8, receipt.OperationID); err != nil {
				return err
			}
		}
		if visit != nil {
			if err := visit(auth); err != nil {
				return err
			}
		}
	}
	if decoder.cleanup != nil || decoder.item != nil || total != m.TotalBytes || fmt.Sprintf("%x", digest.Sum(nil)) != m.SHA256 ||
		counts != [9]int{m.Repositories, m.Definitions, m.History, m.MetadataReceipts, m.OrphanCleanups, m.SnapshotHistories, m.SnapshotHistoryItems, m.SnapshotPolicies, m.NICRefusals} {
		return errors.New("backup authority root or counts do not match")
	}
	return nil
}
