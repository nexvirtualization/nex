// SPDX-License-Identifier: AGPL-3.0-only
package agent

// A cluster VM's snapshot history moves with the VM. The owner uploads it to the cluster master at
// every snapshot settlement: each point's exact native definition, the current point and the
// journals later reverts and deletes rely on. The master keeps the bytes in the paged cluster
// authority, which is replicated to every ready member and adopted on promotion, and binds
// the manifest on the VM's record in the same write as the catalog. Whichever host the VM
// moves to re-establishes its points from that history.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterVMSnapshotHistoryDir = "cluster/vm-snapshot-history"

// clusterVMSnapshotHistoryPath is the owner's upload route under clusterVMPath<vm-id>.
const clusterVMSnapshotHistoryPath = "/snapshot-history"

// An upload request carries at most clusterVMSnapshotHistoryBatch item bytes, which base64
// leaves well inside the request limit; one item is at most 1 MiB.
const (
	clusterVMSnapshotHistoryRequestLimit = 4 << 20
	clusterVMSnapshotHistoryBatch        = 2 << 20
)

// clusterVMSnapshotHistoryGrace keeps an unbound upload long enough for its settlement to bind it.
var clusterVMSnapshotHistoryGrace = 10 * time.Minute

// clusterVMSnapshotHistoryHost reads a VM's history from this host's libvirt and managed
// journals; tests replace it.
var clusterVMSnapshotHistoryHost interface {
	native(ctx context.Context, s *Store, vmID string) (string, error)
	export(ctx context.Context, s *Store, vmID, settlingOp string) (protocol.ClusterVMSnapshotHistory, map[string][]byte, error)
} = nativeClusterVMSnapshotHistory{}

type nativeClusterVMSnapshotHistory struct{}

func (nativeClusterVMSnapshotHistory) native(ctx context.Context, s *Store, vmID string) (string, error) {
	return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).SnapshotHistoryNative(ctx, vmID)
}

func (nativeClusterVMSnapshotHistory) export(ctx context.Context, s *Store, vmID, settlingOp string) (protocol.ClusterVMSnapshotHistory, map[string][]byte, error) {
	return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).SnapshotHistory(ctx, vmID, settlingOp)
}

// clusterVMHistoryNative is the native snapshot digest of the history the master holds for record.
func clusterVMHistoryNative(record clusterVMRecord) string {
	if record.SnapshotHistory == nil {
		return ""
	}
	return record.SnapshotHistory.NativeSHA256
}

// requireClusterVMHistoryNative refuses to export a VM whose points on this host differ from the
// history the master moves with it. A local VM's points reach the master only with its owner's
// inventory, so a move started before that must wait instead of dropping them.
func requireClusterVMHistoryNative(ctx context.Context, s *Store, vmID, want string) error {
	native, err := clusterVMSnapshotHistoryHost.native(ctx, s, vmID)
	if err != nil {
		return err
	}
	if native != want {
		return errors.New("VM " + vmID + " snapshot points on this host differ from the history the cluster master holds; wait for its owner to report them")
	}
	return nil
}

func clusterVMSnapshotHistoryManifestFile(s *Store, digest string) string {
	return filepath.Join(clusterBackupStoreDir(s), clusterVMSnapshotHistoryDir, "manifests", digest+".json")
}

func clusterVMSnapshotHistoryItemFile(s *Store, digest string) string {
	return filepath.Join(clusterBackupStoreDir(s), clusterVMSnapshotHistoryDir, "items", digest)
}

func writeClusterVMSnapshotHistory(s *Store, history protocol.ClusterVMSnapshotHistory) error {
	binding, err := history.Binding()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(history)
	if err != nil {
		return err
	}
	path := clusterVMSnapshotHistoryManifestFile(s, binding.SHA256)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return vmhost.AtomicWrite(path, raw, 0600)
}

func writeClusterVMSnapshotHistoryItem(s *Store, item protocol.ClusterVMSnapshotHistoryBlob) error {
	if err := item.Valid(); err != nil {
		return err
	}
	path := clusterVMSnapshotHistoryItemFile(s, item.SHA256)
	if _, err := loadClusterVMSnapshotHistoryItem(s, item.SHA256); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return vmhost.AtomicWrite(path, item.Data, 0600)
}

func loadClusterVMSnapshotHistory(s *Store, digest string) (protocol.ClusterVMSnapshotHistory, error) {
	var history protocol.ClusterVMSnapshotHistory
	raw, err := os.ReadFile(clusterVMSnapshotHistoryManifestFile(s, digest))
	if err != nil {
		return history, err
	}
	if json.Unmarshal(raw, &history) != nil {
		return history, errors.New("snapshot history manifest is corrupt")
	}
	if binding, err := history.Binding(); err != nil || binding.SHA256 != digest {
		return history, errors.New("snapshot history manifest is corrupt")
	}
	return history, nil
}

func loadClusterVMSnapshotHistoryItem(s *Store, digest string) ([]byte, error) {
	data, err := os.ReadFile(clusterVMSnapshotHistoryItemFile(s, digest))
	if err != nil {
		return nil, err
	}
	if (protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: data}).Valid() != nil {
		return nil, errors.New("snapshot history item is corrupt")
	}
	return data, nil
}

func clusterVMSnapshotHistoryItems(history protocol.ClusterVMSnapshotHistory) []protocol.ClusterVMSnapshotHistoryItem {
	return append(slices.Clone(history.Points), history.Journals...)
}

// missingClusterVMSnapshotHistoryItems lists, once each, the items of history the store lacks.
func missingClusterVMSnapshotHistoryItems(s *Store, history protocol.ClusterVMSnapshotHistory) []string {
	var missing []string
	for _, item := range clusterVMSnapshotHistoryItems(history) {
		if slices.Contains(missing, item.SHA256) {
			continue
		}
		if _, err := loadClusterVMSnapshotHistoryItem(s, item.SHA256); err != nil {
			missing = append(missing, item.SHA256)
		}
	}
	return missing
}

// walkClusterVMSnapshotHistoryRecords emits the stored manifests and items for the paged
// authority, in directory order so unchanged state has stable bytes.
func walkClusterVMSnapshotHistoryRecords(s *Store, visit func(byte, any) error) error {
	root := filepath.Join(clusterBackupStoreDir(s), clusterVMSnapshotHistoryDir)
	for _, kind := range []byte{9, 10} {
		dir := filepath.Join(root, map[byte]string{9: "manifests", 10: "items"}[kind])
		entries, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
				continue
			}
			var record any
			if kind == 9 {
				history, loadErr := loadClusterVMSnapshotHistory(s, strings.TrimSuffix(entry.Name(), ".json"))
				record, err = history, loadErr
			} else {
				data, loadErr := loadClusterVMSnapshotHistoryItem(s, entry.Name())
				record, err = protocol.ClusterVMSnapshotHistoryBlob{SHA256: entry.Name(), Data: data}, loadErr
			}
			if errors.Is(err, os.ErrNotExist) {
				continue // Collected since the listing; an unlocked sizing walk just omits it.
			}
			if err != nil {
				return err
			}
			if err := visit(kind, record); err != nil {
				return err
			}
		}
	}
	return nil
}

// gcClusterVMSnapshotHistories removes manifests no VM record binds and items no remaining
// manifest names, once they are older than the grace an upload has to be bound. The caller
// holds clusterBackupAuthorityMu; clusterVMMu pins the keep set through deletion.
func gcClusterVMSnapshotHistories(s *Store) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, record := range state.VMs {
		if record.SnapshotHistory != nil {
			keep[record.SnapshotHistory.SHA256] = true
		}
		if record.PendingSnapshotIntent != "" {
			keep[record.PendingSnapshotIntent] = true
		}
	}
	old := func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && time.Since(info.ModTime()) > clusterVMSnapshotHistoryGrace
	}
	root := filepath.Join(clusterBackupStoreDir(s), clusterVMSnapshotHistoryDir)
	manifests, err := os.ReadDir(filepath.Join(root, "manifests"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range manifests {
		digest := strings.TrimSuffix(entry.Name(), ".json")
		path := filepath.Join(root, "manifests", entry.Name())
		if !keep[digest] && old(path) {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if history, err := loadClusterVMSnapshotHistory(s, digest); err == nil {
			for _, item := range clusterVMSnapshotHistoryItems(history) {
				keep[item.SHA256] = true
			}
		}
	}
	items, err := os.ReadDir(filepath.Join(root, "items"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range items {
		path := filepath.Join(root, "items", entry.Name())
		if !keep[entry.Name()] && old(path) {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// checkClusterVMSnapshotHistoryRoom admits, when a snapshot operation is reserved, the paged
// authority growth its settlement brings: items new history items of the largest size. A
// settlement therefore never fails for room; a backfill's growth is admitted by its upload.
func checkClusterVMSnapshotHistoryRoom(s *Store, items int) error {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	// Each item is a different window of one buffer, so none is taken for one already stored.
	fill := make([]byte, protocol.ClusterVMSnapshotHistoryItemLimit+items)
	for i := range fill {
		fill[i] = byte(i)
	}
	if err := checkClusterBackupAuthorityCapacity(s, func(auth *protocol.ClusterBackupAuthority) {
		for i := range items {
			data := fill[i : i+protocol.ClusterVMSnapshotHistoryItemLimit]
			auth.SnapshotHistoryItems = append(auth.SnapshotHistoryItems, protocol.ClusterVMSnapshotHistoryBlob{SHA256: clusterBackupHash(data), Data: data})
		}
	}); err != nil {
		return errors.New("the cluster authority has no room for this snapshot's history: " + err.Error())
	}
	return nil
}

// clusterVMSnapshotHistoryCurrent checks binding as the history of record: a stored manifest of
// the VM whose points are exactly its catalog and whose items are all stored. A record without
// points binds none.
func clusterVMSnapshotHistoryCurrent(s *Store, record clusterVMRecord, binding *protocol.ClusterVMSnapshotHistoryBinding) (protocol.ClusterVMSnapshotHistory, error) {
	if len(record.Snapshots) == 0 {
		if binding != nil {
			return protocol.ClusterVMSnapshotHistory{}, errors.New("VM " + record.VMID + " has no snapshots, so it binds no snapshot history")
		}
		return protocol.ClusterVMSnapshotHistory{}, nil
	}
	if binding == nil {
		return protocol.ClusterVMSnapshotHistory{}, errors.New("VM " + record.VMID + " has no snapshot history recorded on the cluster master")
	}
	history, err := loadClusterVMSnapshotHistory(s, binding.SHA256)
	if err != nil || history.VMID != record.VMID || history.NativeSHA256 != binding.NativeSHA256 {
		return protocol.ClusterVMSnapshotHistory{}, errors.New("VM " + record.VMID + "'s snapshot history is not stored on the cluster master")
	}
	if len(history.Points) != len(record.Snapshots) {
		return protocol.ClusterVMSnapshotHistory{}, errors.New("VM " + record.VMID + "'s snapshot history does not match its snapshot catalog")
	}
	for _, snapshot := range record.Snapshots {
		if !slices.ContainsFunc(history.Points, func(point protocol.ClusterVMSnapshotHistoryItem) bool { return point.ID == snapshot.ID }) {
			return protocol.ClusterVMSnapshotHistory{}, errors.New("VM " + record.VMID + "'s snapshot history does not match its snapshot catalog")
		}
	}
	if missing := missingClusterVMSnapshotHistoryItems(s, history); len(missing) != 0 {
		return protocol.ClusterVMSnapshotHistory{}, errors.New("VM " + record.VMID + "'s snapshot history is not completely stored on the cluster master")
	}
	return history, nil
}

// bindClusterVMSnapshotSettlement records, on a record whose snapshot transition evidence just
// settled, the owner's history and layout taken after it. A history must be exactly the
// catalog and carry the settled operation's terminal journal when later reverts and deletes
// rely on it; a layout is kept only for the definition the record now has. Without them a
// completed transition leaves the record unbound, and the VM unmovable, until the owner's
// next inventory pass binds its history and reports its layout.
func bindClusterVMSnapshotSettlement(s *Store, record *clusterVMRecord, evidence protocol.ClusterVMRecoveryEvidence, binding *protocol.ClusterVMSnapshotHistoryBinding, layout *vmhost.MigrationLayout) error {
	if binding != nil {
		history, err := clusterVMSnapshotHistoryCurrent(s, *record, binding)
		if err != nil {
			return err
		}
		if evidence.Outcome == "completed" && evidence.Reservation.Kind != "snapshot-delete" &&
			!slices.Contains(history.Journals, protocol.ClusterVMSnapshotHistoryItem{ID: evidence.Reservation.OperationID, SHA256: evidence.JournalSHA256}) {
			return errors.New("VM " + record.VMID + "'s snapshot history does not carry the settled operation's journal")
		}
		record.SnapshotHistory = binding
	}
	if layout != nil && reflect.DeepEqual(layout.Spec, record.Spec) {
		record.Layout = layout
	}
	return nil
}

// storeClusterVMSnapshotHistoryUpload stores the owner's upload on the master and, for Bind,
// binds it to the VM's record when nothing is pending for the VM and the manifest is exactly
// its catalog: the backfill of points that predate a settlement.
func storeClusterVMSnapshotHistoryUpload(s *Store, owner, vmID string, request protocol.ClusterVMSnapshotHistoryRequest) (protocol.ClusterVMSnapshotHistoryReply, error) {
	history := request.History
	binding, err := history.Binding()
	if err != nil || history.VMID != vmID {
		return protocol.ClusterVMSnapshotHistoryReply{}, errors.New("invalid snapshot history upload")
	}
	reply := protocol.ClusterVMSnapshotHistoryReply{SHA256: binding.SHA256}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if err := requireClusterAuthorityWritable(s); err != nil {
		return reply, err
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return reply, errors.New("snapshot history is kept by the cluster master")
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if record, ok := state.VMs[vmID]; err != nil || !ok || record.HostID != owner {
		return reply, errors.New("snapshot history upload does not come from the VM's owner")
	}
	if err := gcClusterVMSnapshotHistories(s); err != nil {
		return reply, err
	}
	if request.Bind {
		// No reservation admitted a backfill's growth; it is admitted here.
		if err := checkClusterBackupAuthorityCapacity(s, func(auth *protocol.ClusterBackupAuthority) {
			auth.SnapshotHistories, auth.SnapshotHistoryItems = []protocol.ClusterVMSnapshotHistory{history}, request.Items
		}); err != nil {
			return reply, errors.New("the cluster authority has no room for this snapshot history: " + err.Error())
		}
	}
	for _, item := range request.Items {
		if !slices.ContainsFunc(clusterVMSnapshotHistoryItems(history), func(named protocol.ClusterVMSnapshotHistoryItem) bool { return named.SHA256 == item.SHA256 }) {
			return reply, errors.New("snapshot history upload carries an item its manifest does not name")
		}
		if err := writeClusterVMSnapshotHistoryItem(s, item); err != nil {
			return reply, err
		}
	}
	if err := writeClusterVMSnapshotHistory(s, history); err != nil {
		return reply, err
	}
	if reply.Missing = missingClusterVMSnapshotHistoryItems(s, history); len(reply.Missing) != 0 || !request.Bind {
		return reply, nil
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || clusterAuthorityWritable(peer) != nil {
		return reply, errors.New("cluster authority is not writable")
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		return reply, err
	}
	record := state.VMs[vmID]
	if record.HostID != owner || record.PendingRecovery != nil || record.PendingMigration != nil {
		return reply, errors.New("VM " + vmID + " has a snapshot operation or move pending; its history is bound when that settles")
	}
	if _, err := clusterVMSnapshotHistoryCurrent(s, record, &binding); err != nil {
		return reply, err
	}
	// A revert leaves the catalog as it was: a history exported before the last settled
	// operation lacks that operation's journal, and binding it would turn the record back.
	if last := record.LastSettledRecovery; last != nil && last.Outcome == "completed" && last.Reservation.Kind != "snapshot-delete" {
		carried := func(journal protocol.ClusterVMSnapshotHistoryItem) bool {
			return journal.ID == last.Reservation.OperationID
		}
		if !slices.ContainsFunc(history.Journals, carried) {
			return reply, errors.New("VM " + vmID + "'s snapshot history was exported before its last snapshot operation settled")
		}
	}
	if !reflect.DeepEqual(record.SnapshotHistory, &binding) {
		record.SnapshotHistory = &binding
		state.VMs[vmID] = record
		if err := clusterVMReplicaFits(s, peer.Membership, state.VMs); err != nil {
			return reply, err
		}
		if err := saveClusterVMs(s, state); err != nil {
			return reply, err
		}
	}
	reply.Bound = true
	return reply, nil
}

// uploadClusterVMSnapshotHistory sends history to the cluster master: the manifest, then the items
// it answers missing in bounded batches. It reports whether the master bound it (bind only).
func uploadClusterVMSnapshotHistory(ctx context.Context, s *Store, history protocol.ClusterVMSnapshotHistory, items map[string][]byte, bind bool) (bool, error) {
	request := protocol.ClusterVMSnapshotHistoryRequest{History: history, Bind: bind}
	for sent := map[string]bool{}; ; {
		reply, err := postClusterVMSnapshotHistory(ctx, s, request)
		if err != nil {
			return false, err
		}
		if len(reply.Missing) == 0 {
			return reply.Bound, nil
		}
		request.Items, err = nil, nil
		size := 0
		for _, digest := range reply.Missing {
			data, ok := items[digest]
			if !ok || sent[digest] {
				return false, errors.New("the cluster master did not keep this host's snapshot history items")
			}
			if size+len(data) > clusterVMSnapshotHistoryBatch && size != 0 {
				break
			}
			sent[digest], size = true, size+len(data)
			request.Items = append(request.Items, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: data})
		}
	}
}

func postClusterVMSnapshotHistory(ctx context.Context, s *Store, request protocol.ClusterVMSnapshotHistoryRequest) (protocol.ClusterVMSnapshotHistoryReply, error) {
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return protocol.ClusterVMSnapshotHistoryReply{}, errors.New("could not read the cluster's snapshot records")
	}
	if membership.MasterHostID == s.State.HostID {
		return storeClusterVMSnapshotHistoryUpload(s, s.State.HostID, request.History.VMID, request)
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return protocol.ClusterVMSnapshotHistoryReply{}, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return protocol.ClusterVMSnapshotHistoryReply{}, err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(request)
	if err != nil || len(body) > clusterVMSnapshotHistoryRequestLimit {
		return protocol.ClusterVMSnapshotHistoryReply{}, errors.New("snapshot history upload exceeds the peer request size")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+request.History.VMID+clusterVMSnapshotHistoryPath, bytes.NewReader(body))
	if err != nil {
		return protocol.ClusterVMSnapshotHistoryReply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return protocol.ClusterVMSnapshotHistoryReply{}, err
	}
	defer response.Body.Close()
	var reply protocol.ClusterVMSnapshotHistoryReply
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&reply) != nil {
		return protocol.ClusterVMSnapshotHistoryReply{}, errors.New("cluster master refused the snapshot history upload")
	}
	return reply, nil
}

// serveClusterVMSnapshotHistory is the master's upload route for an authenticated owner.
func serveClusterVMSnapshotHistory(w http.ResponseWriter, r *http.Request, s *Store, owner, vmID string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var request protocol.ClusterVMSnapshotHistoryRequest
	if !uuidLike(vmID) || json.NewDecoder(http.MaxBytesReader(w, r.Body, clusterVMSnapshotHistoryRequestLimit)).Decode(&request) != nil {
		http.Error(w, "invalid snapshot history upload", http.StatusBadRequest)
		return
	}
	reply, err := storeClusterVMSnapshotHistoryUpload(s, owner, vmID, request)
	if err != nil {
		http.Error(w, placementError(err), http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reply)
}

// settleClusterVMSnapshotWithHistory uploads the owner's history and layout taken after a
// snapshot transition, then settles it with them, so the master records the catalog, the
// history and the layout in one write.
func settleClusterVMSnapshotWithHistory(ctx context.Context, s *Store, engine *vmhost.ManagedEngine, evidence protocol.ClusterVMRecoveryEvidence) error {
	vmID, operationID := evidence.Reservation.VMID, evidence.Reservation.OperationID
	binding, err := uploadClusterVMSettlementHistory(ctx, s, vmID, operationID)
	if err != nil {
		return err
	}
	var layout *vmhost.MigrationLayout
	if taken, err := engine.MigrationLayout(ctx, vmID, true, operationID); err == nil {
		layout = &taken
	}
	return SettleClusterVMSnapshot(ctx, s, evidence, binding, layout)
}

// uploadClusterVMSettlementHistory uploads vmID's history after the snapshot operation operationID
// and returns its binding, nil for a VM without points. A history that no retry can export, or
// that is not a valid history, never holds the settlement up: it settles unbound, as through the
// owner's inventory, and the VM moves once its inventory pass binds a history. Any other failure
// is the settlement's to redrive: an unbound settlement drops the layout a relocation needs.
func uploadClusterVMSettlementHistory(ctx context.Context, s *Store, vmID, operationID string) (*protocol.ClusterVMSnapshotHistoryBinding, error) {
	history, items, err := clusterVMSnapshotHistoryHost.export(ctx, s, vmID, operationID)
	if err != nil && !errors.Is(err, vmhost.ErrSnapshotHistoryUnportable) {
		return nil, err
	}
	var binding protocol.ClusterVMSnapshotHistoryBinding
	if err == nil && len(history.Points) != 0 {
		binding, err = history.Binding()
	}
	if err != nil {
		log.Printf("the snapshot operation %s of VM %s settles without its history: %v", operationID, vmID, err)
		return nil, nil
	}
	if len(history.Points) == 0 {
		return nil, nil
	}
	if _, err = uploadClusterVMSnapshotHistory(ctx, s, history, items, false); err != nil {
		return nil, err
	}
	return &binding, nil
}

// backfillClusterVMSnapshotHistories binds missing libvirt history during owner inventory,
// including older points and failed settlement bindings. It stops and returns the error
// if the master is unreachable.
func backfillClusterVMSnapshotHistories(ctx context.Context, s *Store) error {
	membership, err := Membership(s)
	if err != nil {
		return nil
	}
	var records map[string]clusterVMRecord
	if membership.MasterHostID == s.State.HostID {
		clusterVMMu.Lock()
		state, loadErr := loadClusterVMs(s)
		clusterVMMu.Unlock()
		records, err = state.VMs, loadErr
	} else if replica, loadErr := loadClusterReplicaUnchecked(s); loadErr != nil || replica == nil {
		return nil
	} else {
		err = json.Unmarshal(replica.Replica.VMs, &records)
	}
	if err != nil {
		return nil
	}
	for id, record := range records {
		if record.HostID != s.State.HostID || record.PendingRecovery != nil || record.PendingMigration != nil || len(record.Snapshots) == 0 {
			continue
		}
		native, err := clusterVMSnapshotHistoryHost.native(ctx, s, id)
		if err != nil || native == "" || record.SnapshotHistory != nil && record.SnapshotHistory.NativeSHA256 == native {
			continue
		}
		history, items, err := clusterVMSnapshotHistoryHost.export(ctx, s, id, "")
		if err == nil {
			_, err = uploadClusterVMSnapshotHistory(ctx, s, history, items, true)
		}
		if clusterMasterUnreachable(err) {
			return err
		}
		if err != nil {
			log.Printf("snapshot history of VM %s is not yet recorded on the cluster master: %v", id, err)
		}
	}
	return nil
}

// clusterVMSnapshotHistoryBundle reads a bound history and its items from the master's store.
func clusterVMSnapshotHistoryBundle(s *Store, binding protocol.ClusterVMSnapshotHistoryBinding) (protocol.ClusterVMSnapshotHistory, map[string][]byte, error) {
	history, err := loadClusterVMSnapshotHistory(s, binding.SHA256)
	if err != nil {
		return history, nil, err
	}
	items := map[string][]byte{}
	for _, item := range clusterVMSnapshotHistoryItems(history) {
		if items[item.SHA256], err = loadClusterVMSnapshotHistoryItem(s, item.SHA256); err != nil {
			return history, nil, err
		}
	}
	return history, items, nil
}

// Retained media IDs are provenance; only native CD overlay artifacts retain an
// ISO's bytes. Read the exact history bound to the catalog, never an unbound upload.
func clusterVMSnapshotMediaArtifactRefusal(s *Store, vm clusterVMRecord, mediaID string) error {
	ids, err := clusterVMSnapshotMediaArtifactIDs(s, vm, mediaID)
	if err != nil {
		return err
	}
	if slices.Contains(ids, mediaID) {
		return errors.New("ISO is required by a retained VM snapshot CD overlay artifact")
	}
	return nil
}

// An empty mediaID selects every physical media dependency for target admission.
func clusterVMSnapshotMediaArtifactIDs(s *Store, vm clusterVMRecord, mediaID string) ([]string, error) {
	if !slices.ContainsFunc(vm.Snapshots, func(snapshot protocol.ClusterVMSnapshot) bool { return snapshotMayUseMedia(snapshot, mediaID) }) {
		return []string{}, nil
	}
	if vm.SnapshotHistory == nil {
		return nil, errors.New("snapshot backing artifacts are unavailable; media dependencies cannot be established")
	}
	history, items, err := clusterVMSnapshotHistoryBundle(s, *vm.SnapshotHistory)
	if err != nil || history.VMID != vm.VMID {
		return nil, errors.New("snapshot media artifact history is unavailable")
	}
	return clusterVMSnapshotHistoryMediaArtifactIDs(vm.Snapshots, history, items, mediaID)
}

func snapshotMayUseMedia(snapshot protocol.ClusterVMSnapshot, mediaID string) bool {
	if snapshot.Dependencies == nil {
		return true
	}
	if mediaID == "" {
		return len(snapshot.Dependencies.MediaIDs) != 0
	}
	return slices.Contains(snapshot.Dependencies.MediaIDs, mediaID)
}

func clusterVMSnapshotHistoryMediaArtifactIDs(snapshots []protocol.ClusterVMSnapshot, history protocol.ClusterVMSnapshotHistory, items map[string][]byte, mediaID string) ([]string, error) {
	if history.Valid() != nil {
		return nil, errors.New("snapshot media artifact history is invalid")
	}
	ids := []string{}
	for _, snapshot := range snapshots {
		if !snapshotMayUseMedia(snapshot, mediaID) {
			continue
		}
		journalIndex := slices.IndexFunc(history.Journals, func(item protocol.ClusterVMSnapshotHistoryItem) bool { return item.ID == snapshot.ID })
		pointIndex := slices.IndexFunc(history.Points, func(item protocol.ClusterVMSnapshotHistoryItem) bool { return item.ID == snapshot.ID })
		if journalIndex < 0 || pointIndex < 0 {
			return nil, errors.New("snapshot media artifact history is incomplete")
		}
		journal, point := history.Journals[journalIndex], history.Points[pointIndex]
		for _, item := range []protocol.ClusterVMSnapshotHistoryItem{journal, point} {
			if (protocol.ClusterVMSnapshotHistoryBlob{SHA256: item.SHA256, Data: items[item.SHA256]}).Valid() != nil {
				return nil, errors.New("snapshot media artifact history item is corrupt")
			}
		}
		var capture struct {
			Command protocol.Command `json:"command"`
		}
		if json.Unmarshal(items[journal.SHA256], &capture) != nil || capture.Command.VM == nil {
			return nil, errors.New("snapshot media artifact capture is invalid")
		}
		captured := *capture.Command.VM
		specSHA, diskSHA, err := clusterVMRecoveryDigests(captured)
		if err != nil || captured.ID != history.VMID || captured.ID != snapshot.VMID ||
			specSHA != snapshot.SpecSHA256 || diskSHA != snapshot.DiskIdentitySHA256 || captured.Revision != snapshot.SpecRevision {
			return nil, errors.New("snapshot media artifact capture differs from the catalog")
		}
		pointIDs, err := vmhost.SnapshotMediaArtifactIDs(items[point.SHA256], captured)
		if err != nil {
			return nil, err
		}
		ids = append(ids, pointIDs...)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}
