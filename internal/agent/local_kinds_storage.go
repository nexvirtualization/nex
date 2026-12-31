// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

func init() {
	RegisterHostLocalKind("storage-register", validateHostLocalStorageRegister)
	RegisterHostLocalKind("storage-update", validateHostLocalStorageLifecycle)
	RegisterHostLocalKind("storage-recheck", validateHostLocalStorageLifecycle)
	RegisterHostLocalKind("storage-detach", validateHostLocalStorageLifecycle)
	RegisterHostLocalKind("storage-import-vms", validateHostLocalStorageImportVMs)
	RegisterHostLocalKind("storage-zfs-provision", validateHostLocalZFSProvision)
	RegisterHostLocalKind("storage-zfs-replace", validateHostLocalZFSReplace)
	RegisterHostLocalKind("storage-credential-retire", validateHostLocalCredentialRetire)
	RegisterHostLocalKind("iso-import", validateHostLocalISOImport)
	RegisterHostLocalKind("media-remove", validateHostLocalMediaRemove)
}

func validateHostLocalStorageRegister(s *Store, cmd protocol.Command) bool {
	if cmd.Storage == nil || cmd.Storage.ClusterID != s.State.ClusterID || cmd.Storage.HostID != s.State.HostID {
		return false
	}
	return protocol.ValidateStorageRegistrationRequest(*cmd.Storage, cmd.StorageInitialization, cmd.StorageImport) == nil
}

func validateHostLocalStorageLifecycle(s *Store, cmd protocol.Command) bool {
	v := cmd.StorageLifecycle
	if v == nil || v.ClusterID != s.State.ClusterID || v.HostID != s.State.HostID {
		return false
	}
	if v.Action != strings.TrimPrefix(cmd.Kind, "storage-") {
		return false
	}
	return protocol.ValidateStorageLifecycle(*v) == nil
}

func validateHostLocalStorageImportVMs(_ *Store, cmd protocol.Command) bool {
	return cmd.StorageImportVMs != nil && cmd.StorageImportVMs.Valid() == nil
}

func validateHostLocalZFSProvision(s *Store, cmd protocol.Command) bool {
	if cmd.ZFSProvision == nil || cmd.ZFSProvision.ClusterID != s.State.ClusterID {
		return false
	}
	return protocol.ValidateZFSProvision(*cmd.ZFSProvision) == nil
}

func validateHostLocalZFSReplace(s *Store, cmd protocol.Command) bool {
	if cmd.ZFSReplace == nil || cmd.ZFSReplace.OperationID != cmd.OperationID || cmd.ZFSReplace.ClusterID != s.State.ClusterID {
		return false
	}
	return cmd.ZFSReplace.Valid() == nil
}

func validateHostLocalCredentialRetire(s *Store, cmd protocol.Command) bool {
	v := cmd.CredentialRetire
	if v == nil || v.ClusterID != s.State.ClusterID || v.HostID != s.State.HostID {
		return false
	}
	return protocol.ValidateStorageCredentialRetire(*v) == nil
}

func validateHostLocalISOImport(s *Store, cmd protocol.Command) bool {
	m := cmd.Media
	if m == nil || m.ID == "" || m.StorageID == "" || m.Name == "" || m.ClusterID != s.State.ClusterID || m.HostID != s.State.HostID {
		return false
	}
	if m.URL != "" {
		return protocol.ValidateISOURL(m.URL) == nil && m.SizeBytes == 0 && m.SHA256 == ""
	}
	return m.SizeBytes >= 32774 && len(m.SHA256) == 64
}

func validateHostLocalMediaRemove(s *Store, cmd protocol.Command) bool {
	v := cmd.ResourceLifecycle
	if v == nil || v.Resource != "media" || v.Action != "remove" || v.ClusterID != s.State.ClusterID || v.HostID != s.State.HostID {
		return false
	}
	return protocol.ValidateResourceLifecycle(*v) == nil
}

// AdmitLocalHostCommand admits a host-local journalable command into s's journal, synchronizing
// with Run when active or applying directly to s in standalone tests.
func AdmitLocalHostCommand(ctx context.Context, s *Store, cmd protocol.Command) (ClusterOperation, bool, error) {
	resp := submitPeerClusterCommand(ctx, s, ClusterCommandRequest{Command: &cmd})
	return resp.Operation, resp.Replayed, resp.Err
}

// SaveDirectStorageCredential persists a direct host-local credential handoff (SMB/CHAP or
// backup-credential:smb3|s3|sftp) and returns its opaque receipt immediately.
func SaveDirectStorageCredential(s *Store, handoff protocol.StorageCredentialHandoff) (protocol.StorageCredentialReceipt, error) {
	return saveCredentialHandoff(s, handoff)
}

// ListLocalStorageCredentials returns this host's ordinary storage and backup credential receipts
// with their current retire eligibility.
func ListLocalStorageCredentials(ctx context.Context, s *Store) ([]protocol.StorageCredentialReceipt, error) {
	if s == nil {
		return nil, errors.New("agent store unavailable")
	}
	out := []protocol.StorageCredentialReceipt{}
	storageReceipts, err := vmhost.StorageCredentialReceipts(s.dir)
	if err != nil {
		return nil, err
	}
	attached := attachedStorageReceipts(ctx, s)
	for _, r := range storageReceipts {
		if r.ClusterID != s.State.ClusterID || r.HostID != s.State.HostID {
			continue
		}
		r.RetireEligible = r.Status == "ready" && !attached[r.Receipt]
		out = append(out, r)
	}
	backupReceipts, bErr := BackupCredentialReceipts(s)
	if bErr == nil || errors.Is(bErr, errBackupCredentialDamaged) {
		for _, r := range backupReceipts {
			if r.ClusterID != s.State.ClusterID || r.HostID != s.State.HostID {
				continue
			}
			out = append(out, r)
		}
	} else if !errors.Is(bErr, errBackupCredentialKeyMissing) {
		return nil, bErr
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].Receipt < out[j].Receipt
	})
	return out, nil
}

func attachedStorageReceipts(ctx context.Context, s *Store) map[string]bool {
	attached := map[string]bool{}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	repos, _ := engine.AppliedStorage()
	for _, repo := range repos {
		if !repo.Tombstone && repo.CredentialReceipt != "" {
			attached[repo.CredentialReceipt] = true
		}
	}
	// Also protect receipts referenced by pending/unresolved commands in the agent journal.
	_ = RunOnStore(ctx, s, func(st *Store) {
		for _, entry := range st.State.Journal {
			if entry.Command == nil || (entry.Status != "pending" && entry.Status != "needs_attention") {
				continue
			}
			if entry.Command.Storage != nil && entry.Command.Storage.CredentialReceipt != "" {
				attached[entry.Command.Storage.CredentialReceipt] = true
			}
			if entry.Command.StorageLifecycle != nil && entry.Command.StorageLifecycle.CredentialReceipt != "" {
				attached[entry.Command.StorageLifecycle.CredentialReceipt] = true
			}
		}
	})
	return attached
}

// DiscoverLocalStorage executes a read-only storage discovery probe on this host.
func DiscoverLocalStorage(ctx context.Context, s *Store, req protocol.StorageDiscoveryRequest) protocol.StorageDiscoveryResult {
	if req.Kind == "zfs-device" {
		return discoverZFSDevices(ctx, req)
	}
	return vmhost.DiscoverStorage(ctx, filepath.Join(s.dir, vmhost.JournalDir), req)
}

// HostStorageSnapshot carries one host's local storage observations for master aggregation.
type HostStorageSnapshot struct {
	HostID          string                                 `json:"host_id"`
	Hostname        string                                 `json:"hostname,omitempty"`
	Repositories    []protocol.StorageRegistration         `json:"repositories"`
	Initializations []protocol.StorageInitializationResult `json:"initializations"`
	ZFSProvisions   []protocol.ZFSProvisionHostResult      `json:"zfs_provisions"`
	ISCSIInitiator  string                                 `json:"iscsi_initiator,omitempty"`
	JournalComplete bool                                   `json:"journal_complete"`
}

// LocalISCSIInitiator reads this host's configured iSCSI initiator IQN, or "" when absent.
func LocalISCSIInitiator() string {
	data, err := os.ReadFile("/etc/iscsi/initiatorname.iscsi")
	if err != nil || len(data) > 4096 {
		return ""
	}
	var initiator string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "InitiatorName" {
			continue
		}
		v = strings.TrimSpace(v)
		if initiator != "" || !protocol.ValidISCSITarget(v) {
			return ""
		}
		initiator = v
	}
	return initiator
}

// LocalStorageSnapshot reads this host's current repositories, initializations, ZFS provisions,
// and iSCSI initiator name from Core's authoritative journal and live observations.
func LocalStorageSnapshot(ctx context.Context, s *Store) HostStorageSnapshot {
	hostname, _ := os.Hostname()
	snap := HostStorageSnapshot{
		HostID:          s.State.HostID,
		Hostname:        hostname,
		Repositories:    []protocol.StorageRegistration{},
		Initializations: []protocol.StorageInitializationResult{},
		ZFSProvisions:   []protocol.ZFSProvisionHostResult{},
		ISCSIInitiator:  LocalISCSIInitiator(),
		JournalComplete: true,
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	repos, checks := engine.AppliedStorage()
	for _, c := range checks {
		if c.Name == "managed-journal" && c.Status == "failed" {
			snap.JournalComplete = false
			break
		}
	}
	// Overlay live access/capacity observations from the latest heartbeat inventory when present.
	inv := LastInventory(s.dir)
	liveAccess := map[string]protocol.StorageRegistration{}
	if inv != nil && inv.Managed != nil {
		for _, r := range inv.Managed.Storage {
			if !r.Tombstone {
				liveAccess[r.ID] = r
			}
		}
		if len(inv.Managed.StorageInitializations) > 0 {
			snap.Initializations = append(snap.Initializations, inv.Managed.StorageInitializations...)
		}
	}
	filtered := make([]protocol.StorageRegistration, 0, len(repos))
	for _, r := range repos {
		if r.Tombstone {
			continue
		}
		r.CredentialReceipt, r.CredentialRequestID = "", ""
		if r.Status == "" {
			r.Status = "succeeded"
		}
		if live, ok := liveAccess[r.ID]; ok && live.Generation == r.Generation {
			if live.Access.Status != "" || !live.Access.ObservedAt.IsZero() {
				r.Access = live.Access
			}
		}
		filtered = append(filtered, r)
	}
	if membership, err := Membership(s); err == nil && membership.MasterHostID == s.State.HostID {
		filtered = ClusterStorageMemberAccess(s, filtered)
		filtered = ClusterStorageRecoveryManifests(s, filtered)
		zfsCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		filtered = ClusterZFSStorageProjection(zfsCtx, s, filtered)
		cancel()
		// Filter any ZFS detach tombstones appended by ClusterZFSStorageProjection.
		liveRepos := make([]protocol.StorageRegistration, 0, len(filtered))
		for _, r := range filtered {
			if !r.Tombstone {
				liveRepos = append(liveRepos, r)
			}
		}
		filtered = liveRepos
		if provisions := ClusterZFSInventory(s); len(provisions) > 0 {
			snap.ZFSProvisions = provisions
		}
		if len(snap.Initializations) == 0 {
			snap.Initializations = pendingInitializationsFromJournal(s)
		}
	}
	snap.Repositories = filtered
	return snap
}

func pendingInitializationsFromJournal(s *Store) []protocol.StorageInitializationResult {
	out := []protocol.StorageInitializationResult{}
	_ = RunOnStore(context.Background(), s, func(st *Store) {
		for opID, entry := range st.State.Journal {
			if entry.Command == nil || entry.Command.Kind != "storage-register" || entry.Command.Storage == nil || entry.Command.StorageInitialization == nil {
				continue
			}
			if entry.Status == "succeeded" {
				continue
			}
			status := entry.Status
			if status == "" {
				status = "pending"
			}
			out = append(out, protocol.StorageInitializationResult{
				OperationID:       opID,
				ClusterID:         entry.Command.Storage.ClusterID,
				HostID:            entry.Command.Storage.HostID,
				Name:              entry.Command.Storage.Name,
				Status:            status,
				Error:             entry.Error,
				Source:            entry.Command.Storage.Source,
				ExpectedSizeBytes: entry.Command.StorageInitialization.ExpectedSizeBytes,
			})
		}
	})
	return out
}

// LocalMediaUse records one VM CD drive that names an ISO.
type LocalMediaUse struct {
	VMID   string `json:"vm_id"`
	Name   string `json:"name"`
	HostID string `json:"host_id"`
	Drive  string `json:"drive"`
}

// LocalMediaItem is one published ISO in Core's media library response.
type LocalMediaItem struct {
	ID             string          `json:"id"`
	ClusterID      string          `json:"cluster_id"`
	HostID         string          `json:"host_id"`
	StorageID      string          `json:"storage_id"`
	Name           string          `json:"name"`
	File           string          `json:"file,omitempty"`
	SizeBytes      int64           `json:"size_bytes"`
	SHA256         string          `json:"sha256,omitempty"`
	ExpectedSHA256 string          `json:"expected_sha256,omitempty"`
	OperationID    string          `json:"operation_id"`
	URL            string          `json:"url"`
	Status         string          `json:"status"`
	Error          string          `json:"error"`
	Bundled        bool            `json:"bundled"`
	UsedBy         []LocalMediaUse `json:"used_by"`
}

// LocalMediaImport is an ISO download or upload not yet published (pending, failed, or needs_attention).
type LocalMediaImport struct {
	OperationID    string         `json:"operation_id"`
	Media          LocalMediaItem `json:"media"`
	Download       bool           `json:"download"`
	Status         string         `json:"status"`
	Error          string         `json:"error"`
	ReceivedBytes  int64          `json:"received_bytes"`
	TotalBytes     int64          `json:"total_bytes"`
	BytesPerSecond int64          `json:"bytes_per_second"`
	ObservedAt     *time.Time     `json:"observed_at,omitempty"`
}

// LocalMediaUpload tracks a live streaming ISO upload being received on this host.
type LocalMediaUpload struct {
	RequestID      string     `json:"request_id"`
	StorageID      string     `json:"storage_id"`
	Name           string     `json:"name"`
	ReceivedBytes  int64      `json:"received_bytes"`
	TotalBytes     int64      `json:"total_bytes"`
	BytesPerSecond int64      `json:"bytes_per_second"`
	StartedAt      *time.Time `json:"started_at,omitempty"`
}

// LocalMediaStorage describes one ISO-capable storage repository on this host.
type LocalMediaStorage struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	HostID string `json:"host_id"`
	Kind   string `json:"kind"`
	Shared bool   `json:"shared"`
}

// HostMediaSnapshot is one host's ISO library, in-progress/failed imports, active uploads, and ISO targets.
type HostMediaSnapshot struct {
	HostID  string              `json:"host_id"`
	Media   []LocalMediaItem    `json:"media"`
	Imports []LocalMediaImport  `json:"imports"`
	Uploads []LocalMediaUpload  `json:"uploads"`
	Storage []LocalMediaStorage `json:"storage"`
}

// Active streaming uploads keyed by stateDir -> requestID.
var (
	activeMediaUploadsMu sync.Mutex
	activeMediaUploads   = map[string]map[string]*LocalMediaUpload{}
)

func registerActiveUpload(stateDir string, u *LocalMediaUpload) {
	activeMediaUploadsMu.Lock()
	if activeMediaUploads[stateDir] == nil {
		activeMediaUploads[stateDir] = map[string]*LocalMediaUpload{}
	}
	activeMediaUploads[stateDir][u.RequestID] = u
	activeMediaUploadsMu.Unlock()
}

func updateActiveUpload(stateDir, requestID string, received, rate int64) {
	activeMediaUploadsMu.Lock()
	if m := activeMediaUploads[stateDir]; m != nil {
		if u := m[requestID]; u != nil {
			u.ReceivedBytes = received
			u.BytesPerSecond = rate
		}
	}
	activeMediaUploadsMu.Unlock()
}

func unregisterActiveUpload(stateDir, requestID string) {
	activeMediaUploadsMu.Lock()
	if m := activeMediaUploads[stateDir]; m != nil {
		delete(m, requestID)
		if len(m) == 0 {
			delete(activeMediaUploads, stateDir)
		}
	}
	activeMediaUploadsMu.Unlock()
}

func snapshotActiveUploads(stateDir string) []LocalMediaUpload {
	activeMediaUploadsMu.Lock()
	defer activeMediaUploadsMu.Unlock()
	m := activeMediaUploads[stateDir]
	out := make([]LocalMediaUpload, 0, len(m))
	for _, u := range m {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestID < out[j].RequestID })
	return out
}

// StorageSupportsISO reports whether repo can store ISO media.
func StorageSupportsISO(repo protocol.StorageRegistration) bool {
	if repo.Tombstone {
		return false
	}
	if repo.ZFSProvisioned {
		return repo.Capabilities.ISO
	}
	kind := repo.StorageKind()
	if kind == protocol.StorageKindISCSI {
		return false
	}
	if repo.Kind == "" {
		// v1 path-only local storage supports ISO media.
		return repo.Path != ""
	}
	if !repo.Capabilities.ISO {
		return false
	}
	if repo.Access.Status != "" && (!repo.Access.Readable || !repo.Access.Writable) {
		return false
	}
	return true
}

const discardedMediaImportsFile = "discarded-media-imports.json"

var discardedMediaMu sync.Mutex

// loadDiscardedMediaImports fails on a record it cannot read: a discard replay must not be
// mistaken for "nothing recorded", or a retry could remove the published ISO sharing its file ID.
func loadDiscardedMediaImports(s *Store) (map[string]bool, error) {
	out := map[string]bool{}
	b, err := os.ReadFile(filepath.Join(s.dir, discardedMediaImportsFile))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read discarded imports: %w", err)
	}
	var ids []string
	if err := json.Unmarshal(b, &ids); err != nil {
		return nil, fmt.Errorf("read discarded imports: %w", err)
	}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

func saveDiscardedMediaImports(s *Store, m map[string]bool) error {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	b, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(filepath.Join(s.dir, discardedMediaImportsFile), b, 0600)
}

// discardRequestKey names, in the discard record, the request that discarded an import of mediaID;
// the import's operation ID follows it.
func discardRequestKey(requestID, mediaID string) string {
	return "request:" + requestID + ":" + mediaID + ":"
}

// discardReplay is the import a request already discarded, from the record.
func discardReplay(discarded map[string]bool, requestID, mediaID string) (string, bool) {
	prefix := discardRequestKey(requestID, mediaID)
	for key := range discarded {
		if op, ok := strings.CutPrefix(key, prefix); ok {
			return op, true
		}
	}
	return "", false
}

// MediaDiscardReplayed is the import this request already discarded, if it did. A retry is
// answered from the record: by then a published ISO may share the import's file ID, and the retry
// must not reach it.
func MediaDiscardReplayed(s *Store, requestID, mediaID string) (MediaDiscardResult, bool, error) {
	discardedMediaMu.Lock()
	defer discardedMediaMu.Unlock()
	discarded, err := loadDiscardedMediaImports(s)
	if err != nil {
		return MediaDiscardResult{}, false, err
	}
	op, ok := discardReplay(discarded, requestID, mediaID)
	return MediaDiscardResult{ID: mediaID, OperationID: op, Deleted: true}, ok, nil
}

// LocalMediaSnapshot returns this host's published ISOs, pending/failed imports, active uploads,
// and ISO-capable storage targets.
func LocalMediaSnapshot(ctx context.Context, s *Store) HostMediaSnapshot {
	snap := HostMediaSnapshot{
		HostID:  s.State.HostID,
		Media:   []LocalMediaItem{},
		Imports: []LocalMediaImport{},
		Uploads: snapshotActiveUploads(s.dir),
		Storage: []LocalMediaStorage{},
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	repos, _ := engine.AppliedStorage()
	for _, repo := range repos {
		if !StorageSupportsISO(repo) {
			continue
		}
		kind := repo.StorageKind()
		if kind == "" {
			kind = protocol.StorageKindLocal
		}
		snap.Storage = append(snap.Storage, LocalMediaStorage{
			ID:     repo.ID,
			Name:   repo.Name,
			HostID: s.State.HostID,
			Kind:   kind,
			Shared: protocol.IsClusterSharedStorage(repo),
		})
	}
	applied, _ := hostMedia(ctx, s, repos)
	// Map journal import metadata (operation_id) by media ID so recently imported ISOs retain them.
	// Imports of one file share its media ID; the published file names the latest import that
	// succeeded, so a retry of that request finds it.
	type importRef struct {
		opID      string
		succeeded bool
		at        time.Time
	}
	importMeta := map[string]importRef{}
	downloadProgress := map[string]protocol.ISODownloadProgress{}
	if inv := LastInventory(s.dir); inv != nil && inv.Managed != nil {
		for _, p := range inv.Managed.ISODownloads {
			downloadProgress[p.OperationID] = p
		}
	}
	// An unreadable record only shows discarded imports again; nothing is removed from a listing.
	discardedMediaMu.Lock()
	discarded, _ := loadDiscardedMediaImports(s)
	discardedMediaMu.Unlock()

	publishedIDs := map[string]bool{}
	for _, m := range applied {
		publishedIDs[m.ID] = true
	}

	var journalImports []LocalMediaImport
	_ = RunOnStore(ctx, s, func(st *Store) {
		for opID, entry := range st.State.Journal {
			if entry.Command == nil || entry.Command.Kind != "iso-import" || entry.Command.Media == nil {
				continue
			}
			m := *entry.Command.Media
			ref := importRef{opID, entry.Status == "succeeded", entry.ObservedAt}
			if cur, ok := importMeta[m.ID]; !ok || (ref.succeeded && !cur.succeeded) ||
				(ref.succeeded == cur.succeeded && (ref.at.After(cur.at) || ref.at.Equal(cur.at) && ref.opID > cur.opID)) {
				importMeta[m.ID] = ref
			}
			// A failed import stays listed until discarded even when a file now holds its path: the
			// two share the file's ID, and only the import's row offers the discard. A pending one
			// whose file is published is that upload, done.
			if entry.Status == "succeeded" || (publishedIDs[m.ID] && cmp.Or(entry.Status, "pending") == "pending") {
				continue
			}
			// A discard names its operation: the media ID is the file's, which a later import shares.
			if discarded[opID] {
				continue
			}
			status := entry.Status
			if status == "" {
				status = "pending"
			}
			// Keep failed/needs_attention imports visible for 24 hours, pending always.
			if status != "pending" && !entry.ObservedAt.IsZero() && time.Since(entry.ObservedAt) > 24*time.Hour {
				continue
			}
			var obs *time.Time
			if !entry.ObservedAt.IsZero() {
				t := entry.ObservedAt.UTC()
				obs = &t
			}
			prog := downloadProgress[opID]
			// Never expose an import's URL (it may carry a token).
			imp := LocalMediaImport{
				OperationID: opID,
				Media: LocalMediaItem{
					ID:          m.ID,
					ClusterID:   m.ClusterID,
					HostID:      s.State.HostID,
					StorageID:   m.StorageID,
					Name:        m.Name,
					File:        m.File,
					SizeBytes:   m.SizeBytes,
					SHA256:      m.SHA256,
					OperationID: opID,
					Status:      status,
					Error:       entry.Error,
					UsedBy:      []LocalMediaUse{},
				},
				Download:       m.URL != "",
				Status:         status,
				Error:          entry.Error,
				ReceivedBytes:  prog.ReceivedBytes,
				TotalBytes:     prog.TotalBytes,
				BytesPerSecond: prog.BytesPerSecond,
				ObservedAt:     obs,
			}
			journalImports = append(journalImports, imp)
		}
	})
	sort.Slice(journalImports, func(i, j int) bool { return journalImports[i].OperationID < journalImports[j].OperationID })
	snap.Imports = journalImports

	for _, m := range applied {
		meta := importMeta[m.ID]
		// An operator's own file at that path is not the bundled image.
		bundled := m.File == protocol.NexShareISODir+"/"+vmhost.BundledVirtIOWinName && m.SizeBytes == vmhost.BundledVirtIOWinSize
		snap.Media = append(snap.Media, LocalMediaItem{
			ID:          m.ID,
			ClusterID:   m.ClusterID,
			HostID:      m.HostID,
			StorageID:   m.StorageID,
			Name:        m.Name,
			File:        m.File,
			SizeBytes:   m.SizeBytes,
			SHA256:      m.SHA256,
			OperationID: meta.opID,
			Status:      m.Status,
			Error:       m.Error,
			Bundled:     bundled,
			UsedBy:      []LocalMediaUse{},
		})
	}
	return snap
}

// MediaDiscardResult is returned when a failed or interrupted ISO import is discarded.
type MediaDiscardResult struct {
	ID          string `json:"id"`
	OperationID string `json:"operation_id"`
	Deleted     bool   `json:"deleted"`
}

// DiscardFailedMediaImport removes a failed or needs_attention ISO import from the library
// listing while leaving its journal entry intact as task history.
// Returns (result, statusCode, err). statusCode is 404 when not found, 409 when still running.
func DiscardFailedMediaImport(ctx context.Context, s *Store, mediaID, requestID string) (MediaDiscardResult, int, error) {
	discardedMediaMu.Lock()
	defer discardedMediaMu.Unlock()
	discarded, err := loadDiscardedMediaImports(s)
	if err != nil {
		return MediaDiscardResult{}, http.StatusInternalServerError, err
	}
	if op, ok := discardReplay(discarded, requestID, mediaID); ok {
		return MediaDiscardResult{ID: mediaID, OperationID: op, Deleted: true}, http.StatusOK, nil
	}
	// Several imports can share the file's media ID; the one to discard is the import not yet
	// published or discarded, and a running one refuses.
	var foundOp string
	var foundAt time.Time
	published, running := false, false
	_ = RunOnStore(ctx, s, func(st *Store) {
		for opID, entry := range st.State.Journal {
			if entry.Command == nil || entry.Command.Kind != "iso-import" || entry.Command.Media == nil || entry.Command.Media.ID != mediaID || discarded[opID] {
				continue
			}
			switch status := cmp.Or(entry.Status, "pending"); {
			case status == "succeeded":
				published = true
			case status == "pending":
				running = true
			case foundOp == "" || entry.ObservedAt.After(foundAt) || entry.ObservedAt.Equal(foundAt) && opID > foundOp:
				// The newest failure is the one the library shows.
				foundOp, foundAt = opID, entry.ObservedAt
			}
		}
	})
	if running {
		return MediaDiscardResult{}, http.StatusConflict, errors.New("this import is still running; wait for its task to finish")
	}
	if foundOp == "" && published {
		return MediaDiscardResult{}, http.StatusConflict, errors.New("import already published")
	}
	if foundOp == "" {
		return MediaDiscardResult{}, http.StatusNotFound, errors.New("media not found")
	}
	// The import and the request that discarded it are recorded in one write.
	discarded[foundOp] = true
	if requestID != "" {
		discarded[discardRequestKey(requestID, mediaID)+foundOp] = true
	}
	if err := saveDiscardedMediaImports(s, discarded); err != nil {
		return MediaDiscardResult{}, http.StatusInternalServerError, err
	}
	return MediaDiscardResult{ID: mediaID, OperationID: foundOp, Deleted: true}, http.StatusOK, nil
}

// ClusterMediaUsage builds a map of media_id -> []LocalMediaUse from the master's cluster VM
// ownership record and local VM definitions.
func ClusterMediaUsage(ctx context.Context, s *Store) (map[string][]LocalMediaUse, string) {
	uses := map[string][]LocalMediaUse{}
	seen := map[string]bool{}
	add := func(mediaID, vmID, vmName, hostID, drive string) {
		if mediaID == "" {
			return
		}
		key := mediaID + "\x00" + vmID + "\x00" + drive
		if seen[key] {
			return
		}
		seen[key] = true
		uses[mediaID] = append(uses[mediaID], LocalMediaUse{
			VMID:   vmID,
			Name:   vmName,
			HostID: hostID,
			Drive:  drive,
		})
	}
	owners, _, reported, err := ClusterVMOwnerInventory(s)
	usageErr := ""
	if err != nil {
		usageErr = "VM media usage could not be read"
	} else if reported {
		for _, o := range owners {
			if o.Spec == nil {
				continue
			}
			add(o.Spec.MediaID, o.VMID, o.Spec.Name, o.HostID, "install")
			add(o.Spec.DriversMediaID, o.VMID, o.Spec.Name, o.HostID, "drivers")
		}
	}
	// Also include local VMs from the latest inventory snapshot (covers single-host / tests
	// where cluster/vms.json has not recorded specs yet).
	if inv := LastInventory(s.dir); inv != nil && inv.Managed != nil {
		for _, vm := range inv.Managed.VMs {
			add(vm.MediaID, vm.ID, vm.Name, s.State.HostID, "install")
			add(vm.DriversMediaID, vm.ID, vm.Name, s.State.HostID, "drivers")
		}
	}
	for id := range uses {
		sort.Slice(uses[id], func(i, j int) bool {
			if uses[id][i].VMID != uses[id][j].VMID {
				return uses[id][i].VMID < uses[id][j].VMID
			}
			return uses[id][i].Drive < uses[id][j].Drive
		})
	}
	return uses, usageErr
}

// LocalMediaUploadParams carries validated query parameters for a streamed ISO upload.
type LocalMediaUploadParams struct {
	RequestID      string
	MediaID        string
	StorageID      string
	Name           string
	ExpectedSHA256 string
}

const localMediaStagingReserve int64 = 256 << 20

// StageAndPublishLocalMedia streams an ISO upload to private staging on s, validates the ISO-9660
// signature and optional SHA-256 checksum, and publishes it through ManagedEngine so the subsequent
// journaled iso-import command completes cleanly with no Controller connection.
func StageAndPublishLocalMedia(ctx context.Context, s *Store, params LocalMediaUploadParams, contentLength int64, body io.Reader) (protocol.Command, int, error) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	repos, _ := engine.AppliedStorage()
	var target *protocol.StorageRegistration
	for i := range repos {
		if repos[i].ID == params.StorageID && StorageSupportsISO(repos[i]) {
			target = &repos[i]
			break
		}
	}
	if target == nil {
		return protocol.Command{}, http.StatusConflict, errors.New("selected storage must be verified storage of a host in this cluster")
	}

	stagingDir := filepath.Join(s.dir, "media-staging")
	if err := os.MkdirAll(stagingDir, 0700); err != nil {
		return protocol.Command{}, http.StatusInternalServerError, errors.New("media staging unavailable")
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(stagingDir, &fs); err != nil {
		return protocol.Command{}, http.StatusInternalServerError, errors.New("cannot check staging capacity")
	}
	budget := int64(fs.Bavail)*int64(fs.Bsize) - localMediaStagingReserve
	if budget < 32774 || (contentLength > 0 && contentLength > budget) {
		return protocol.Command{}, http.StatusInsufficientStorage, errors.New("insufficient media staging space")
	}

	startedAt := time.Now().UTC()
	var totalBytes int64
	if contentLength > 0 {
		totalBytes = contentLength
	}
	registerActiveUpload(s.dir, &LocalMediaUpload{
		RequestID:  params.RequestID,
		StorageID:  params.StorageID,
		Name:       params.Name,
		TotalBytes: totalBytes,
		StartedAt:  &startedAt,
	})
	defer unregisterActiveUpload(s.dir, params.RequestID)

	f, err := os.CreateTemp(stagingDir, "upload-*")
	if err != nil {
		return protocol.Command{}, http.StatusInternalServerError, errors.New("media staging unavailable")
	}
	tempPath := f.Name()
	defer func() {
		f.Close()
		_ = os.Remove(tempPath)
	}()
	if err := f.Chmod(0600); err != nil {
		return protocol.Command{}, http.StatusInternalServerError, errors.New("media staging unavailable")
	}

	h := sha256.New()
	pr := &uploadProgressWriter{
		w:         io.MultiWriter(f, h),
		stateDir:  s.dir,
		requestID: params.RequestID,
		started:   time.Now(),
	}
	n, err := io.Copy(pr, io.LimitReader(body, budget+1))
	if err != nil {
		return protocol.Command{}, http.StatusBadRequest, errors.New("ISO upload interrupted; retry the same request_id")
	}
	if n > budget {
		return protocol.Command{}, http.StatusRequestEntityTooLarge, errors.New("ISO exceeds available media staging capacity")
	}
	if n < 32774 {
		return protocol.Command{}, http.StatusBadRequest, errors.New("invalid ISO image")
	}
	magic := make([]byte, 5)
	if _, err := f.ReadAt(magic, 32769); err != nil || string(magic) != "CD001" {
		return protocol.Command{}, http.StatusBadRequest, errors.New("ISO9660 image signature required")
	}
	if err := f.Sync(); err != nil {
		return protocol.Command{}, http.StatusInternalServerError, errors.New("ISO staging sync failed")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if params.ExpectedSHA256 != "" && sum != strings.ToLower(params.ExpectedSHA256) {
		return protocol.Command{}, http.StatusBadRequest, errors.New("the uploaded ISO's SHA-256 does not match the expected checksum")
	}

	file := protocol.NexShareISODir + "/" + protocol.ISOFileName(params.Name, params.RequestID)
	mediaID := protocol.MediaIDForFile(params.StorageID, file)
	// A retry of this request keeps the path it already chose: by now its own file may be there.
	if previous, ok := engine.JournaledCommand(params.RequestID); ok && previous.Media != nil {
		file, mediaID = previous.Media.File, previous.Media.ID
	} else if items, _, scanErr := vmhost.ScanStorageMedia(ctx, *target); scanErr == nil {
		for _, existing := range items {
			if existing.File == file {
				base := protocol.ISOFileName(params.Name, params.RequestID)
				ext := filepath.Ext(base)
				suffix := params.MediaID
				if len(suffix) > 8 {
					suffix = suffix[:8]
				}
				file = protocol.NexShareISODir + "/" + strings.TrimSuffix(base, ext) + "-" + suffix + ext
				mediaID = protocol.MediaIDForFile(params.StorageID, file)
				break
			}
		}
	}
	cmd := protocol.Command{
		OperationID: params.RequestID,
		Kind:        "iso-import",
		Media: &protocol.Media{
			ID:          mediaID,
			ClusterID:   s.State.ClusterID,
			HostID:      s.State.HostID,
			StorageID:   params.StorageID,
			Name:        params.Name,
			File:        file,
			SizeBytes:   n,
			SHA256:      sum,
			OperationID: params.RequestID,
			Status:      "queued",
		},
	}

	res, execErr := engine.Execute(ctx, cmd, func(_ context.Context, _ string) (io.ReadCloser, error) {
		return os.Open(tempPath)
	})
	if execErr != nil {
		return protocol.Command{}, http.StatusInternalServerError, fmt.Errorf("ISO publish failed: %w", execErr)
	}
	if res.Status != "succeeded" {
		msg := res.Error
		if msg == "" {
			msg = "ISO publish refused"
		}
		return protocol.Command{}, http.StatusConflict, errors.New(msg)
	}
	vmhost.InvalidateHostMedia(params.StorageID)
	return cmd, http.StatusOK, nil
}

type uploadProgressWriter struct {
	w         io.Writer
	stateDir  string
	requestID string
	started   time.Time
	last      time.Time
	received  int64
}

func (u *uploadProgressWriter) Write(p []byte) (int, error) {
	n, err := u.w.Write(p)
	u.received += int64(n)
	now := time.Now()
	if n > 0 && (u.last.IsZero() || now.Sub(u.last) >= 500*time.Millisecond) {
		elapsed := now.Sub(u.started).Seconds()
		var rate int64
		if elapsed > 0 {
			rate = int64(float64(u.received) / elapsed)
		}
		updateActiveUpload(u.stateDir, u.requestID, u.received, rate)
		u.last = now
	}
	return n, err
}
