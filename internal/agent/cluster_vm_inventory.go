// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

type clusterVMInventory struct {
	powerFence   string
	Networks     []protocol.NetworkRegistration `json:"networks,omitempty"`
	RecoveryVMID string                         `json:"recovery_vm_id,omitempty"`
	DetectedOS   map[string]protocol.DetectedOS `json:"detected_os,omitempty"`
	HostID       string                         `json:"host_id"`
	// Machine is this host's hardware (vmhost.MachineIdentity), which its next installation keeps.
	Machine    string                              `json:"machine,omitempty"`
	Generation uint64                              `json:"generation"`
	VMs        []protocol.VMCreateSpec             `json:"vms"`
	Storage    map[string]protocol.StorageIdentity `json:"storage"`
	// RecordedStorage are this host's local and ZFS repositories that keep a recovery record,
	// with their path, identity, generation, access and record status. The master builds their
	// records from it and sends them back over clusterRecoveryRecordPath.
	RecordedStorage []protocol.StorageRegistration `json:"recorded_storage,omitempty"`
	Observed        map[string]string              `json:"observed"`
	// StartOutcomes contains exact failed start journal IDs. The master accepts one
	// only with matching fresh shutoff state and a pending admission match.
	StartOutcomes []clusterVMStartOutcome `json:"start_outcomes,omitempty"`
	// Updates contains only exact, successful local managed-journal evidence
	// for a current revision. It lets the master settle a pre-existing pending
	// transition after a restart. A proof with empty Previous can only restore an
	// absent CPU limit at the same revision; inventory alone is never authoritative.
	Updates map[string]vmhost.VMUpdateEvidence `json:"updates,omitempty"`
	// Aborted maps an operation ID to journal proof that this exact next-revision update
	// failed unapplied, so the master can release a reservation whose outcome it never saw.
	Aborted map[string]vmhost.VMUpdateEvidence `json:"aborted,omitempty"`
	// Recoveries contains terminal evidence constructed by this owner's managed journal.
	// An omitted operation remains reserved; inventory absence is never completion evidence.
	Recoveries map[string]protocol.ClusterVMRecoveryEvidence `json:"recoveries,omitempty"` // operation ID to evidence
	// Deleted names the VMs this host durably deleted: succeeded vm-delete tombstones
	// from its own journal. It is the positive evidence the master prunes owner records
	// with; absence from VMs above is never read as a deletion.
	Deleted []string `json:"deleted,omitempty"`
	// SettledDeleted is the master's own record, never taken from a report: VMs it settled as
	// deleted from this host that a report collected before the native delete may still list.
	// recordClusterVMInventory strips them from such a report and drops an entry once a report
	// omits the VM or the VM has an owner row on this host again.
	SettledDeleted []string `json:"settled_deleted,omitempty"`
	// Layouts are this host's current disk layouts of its VMs on cluster-shared storage. The master
	// keeps each on the VM's owner record, so a VM can be relocated after this host is confirmed
	// powered off, even by a master promoted after it.
	Layouts map[string]vmhost.MigrationLayout `json:"layouts,omitempty"`
	// LayoutBlocked explicitly blocks retained originals, or acknowledges their
	// absence with an empty value alongside a usable layout. A layout reported with a block is for
	// the recovery record only. Body fallback keeps it.
	LayoutBlocked map[string]string `json:"layout_blocked,omitempty"`
	// LayoutHistories is, for each layout, the native snapshot history digest libvirt showed
	// just before the layout was taken ("" without points). A layout is kept only while it
	// equals the history the record binds: a snapshot settled since then moved the disk heads.
	LayoutHistories map[string]string `json:"layout_histories,omitempty"`
	// Local names the VMs this owner runs as local VMs, on its own records and journal
	// (localClusterVMSnapshotRecord); the master adopts their newer definitions. Snapshots is
	// their snapshot catalogues as this owner's journal keeps them, which the master adopts too;
	// the size fallback may drop it.
	Local     []string                                `json:"local,omitempty"`
	Snapshots map[string][]protocol.ClusterVMSnapshot `json:"snapshots,omitempty"`
	// BackupRuns are the VM backup runs this member recorded that its replica of the master's
	// history does not yet show (unreportedBackupRuns). The master records them into its history
	// (recordHostBackupRuns) and never keeps them with the inventory snapshot.
	BackupRuns []protocol.BackupRun `json:"backup_runs,omitempty"`
	// CloneVMs are the new VMs of the clones this host is writing (readCloneClaims), which no record
	// names yet. Null means it cannot tell, and then the master deletes no VM files on shared storage.
	CloneVMs []string `json:"clone_vms"`
	// CloneNetworks protects the target's shared bridges until its next report
	// replaces the claims with the new VM or confirms the clone was abandoned.
	CloneNetworks []string  `json:"clone_networks,omitempty"`
	ObservedAt    time.Time `json:"observed_at"`
}

const clusterVMInventoryFenceHeader = "Nex-VM-Inventory-Fence"

func vmInventoryPowerFence(membership protocol.ClusterMembership, host string) string {
	if member, ok := clusterMemberByID(membership, host); ok && member.Power != nil {
		return member.Power.InventoryFence
	}
	return ""
}

type clusterVMStartOutcome struct {
	VMID        string `json:"vm_id"`
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
}

var errClusterVMSnapshotTombstone = errors.New("VM delete tombstone conflicts with unresolved snapshot state")

// ClusterVMRecoveryInventory reports the master's unresolved snapshot reservations to a fresh
// Controller. The durable authority is cluster/vms.json; members never publish this projection.
func ClusterVMRecoveryInventory(s *Store) ([]protocol.ClusterVMRecoveryReservation, bool, error) {
	membership, err := Membership(s)
	if err != nil {
		return nil, false, err
	}
	if membership.MasterHostID != s.State.HostID {
		return nil, false, nil
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, false, err
	}
	reservations := make([]protocol.ClusterVMRecoveryReservation, 0)
	for _, record := range state.VMs {
		if record.PendingRecovery == nil {
			continue
		}
		want, bindingErr := clusterVMRecoveryReservationFor(record, record.PendingRecovery.OperationID, record.PendingRecovery.Kind, record.PendingRecovery.IntentSHA256, record.PendingRecovery.OwnerOperationOrder)
		got := *record.PendingRecovery
		got.AdmissionRefusal = ""
		if got.Kind == "snapshot-revert" {
			want.TargetSnapshotID, want.TargetSnapshotSHA256, want.ResultSpecSHA256 = got.TargetSnapshotID, got.TargetSnapshotSHA256, got.ResultSpecSHA256
			if record.PendingRecoveryResultSpec == nil || clusterVMResultSpecMatchesReservation(got, *record.PendingRecoveryResultSpec) != nil ||
				!clusterVMHasSnapshotDescriptor(record.Snapshots, got.TargetSnapshotID, got.TargetSnapshotSHA256) {
				bindingErr = errors.New("pending snapshot revert result or target is invalid")
			}
		} else if got.Kind == "snapshot-delete" {
			want.TargetSnapshotID, want.TargetSnapshotSHA256 = got.TargetSnapshotID, got.TargetSnapshotSHA256
			if record.PendingRecoveryResultSpec != nil || !clusterVMHasSnapshotDescriptor(record.Snapshots, got.TargetSnapshotID, got.TargetSnapshotSHA256) {
				bindingErr = errors.New("pending snapshot delete target is invalid")
			}
		} else if record.PendingRecoveryResultSpec != nil {
			bindingErr = errors.New("non-revert recovery has a pending result definition")
		}
		if err := record.PendingRecovery.Valid(); err != nil || bindingErr != nil || want != got || record.PendingRecovery.ClusterID != membership.ClusterID || record.PendingRecovery.VMID != record.VMID || record.PendingRecovery.OwnerHostID != record.HostID {
			return nil, false, errors.New("durable snapshot recovery reservation is invalid")
		}
		reservations = append(reservations, *record.PendingRecovery)
	}
	slices.SortFunc(reservations, func(a, b protocol.ClusterVMRecoveryReservation) int {
		return strings.Compare(a.VMID, b.VMID)
	})
	b, err := json.Marshal(reservations)
	if err != nil || len(b) > protocol.ClusterReplicaLimit {
		return nil, false, errors.New("snapshot recovery inventory exceeds the cluster authority limit")
	}
	return reservations, true, nil
}

// ClusterVMSnapshotInventory returns the catalog owned by the current cluster master.
// Members report it as unknown rather than substituting local libvirt metadata.
func ClusterVMSnapshotInventory(s *Store) ([]protocol.ClusterVMSnapshot, bool, error) {
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return nil, false, errors.New("cluster snapshot catalog authority is unavailable")
	}
	// A master catching up with its members leaves the list out, and the Controller asks each
	// VM's host instead.
	if membership.MasterHostID != s.State.HostID || clusterMasterCatchingUp(s) {
		return nil, false, nil
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, false, err
	}
	snapshots := make([]protocol.ClusterVMSnapshot, 0)
	for id, record := range state.VMs {
		if id != record.VMID || record.ClusterID != membership.ClusterID {
			return nil, false, errors.New("cluster snapshot catalog contains an invalid VM record")
		}
		if err := validateClusterVMSnapshotCatalog(record); err != nil {
			return nil, false, err
		}
		snapshots = append(snapshots, record.Snapshots...)
	}
	slices.SortFunc(snapshots, func(a, b protocol.ClusterVMSnapshot) int {
		if order := strings.Compare(a.VMID, b.VMID); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
	encoded, err := json.Marshal(snapshots)
	if err != nil || len(encoded) > protocol.ClusterReplicaLimit {
		return nil, false, errors.New("cluster snapshot catalog exceeds the authority limit")
	}
	return snapshots, true, nil
}

type clusterVMInventoryReply struct {
	Membership protocol.ClusterMembership `json:"membership,omitempty"`
}

var errClusterVMInventoryIncomplete = errors.New("cluster VM inventory is incomplete for current membership")

// errClusterVMOwnersDeferred reports that the snapshot is durable but the owner records it would
// settle were not written, because this host's cluster authority is frozen or handed over. The
// projection is deferred, never dropped: the next publication after the transfer settles it on
// whichever host is master then.
var errClusterVMOwnersDeferred = errors.New("cluster VM owner records are deferred while cluster authority is frozen")
var errClusterVMInventoryStale = errors.New("stale cluster VM inventory")

func settleClusterVMInventoryDefinition(record *clusterVMRecord, owner string, observed protocol.VMCreateSpec, evidence *vmhost.VMUpdateEvidence) error {
	if record.Spec.ID == "" || reflect.DeepEqual(record.Spec, observed) {
		return nil
	}
	if evidence == nil {
		return errors.New("shared VM definition conflicts with durable inventory")
	}
	// Older authority records can lack CPU fitting metadata that the owner's
	// succeeded journal retained. Restore only that absent field at the same
	// revision; a current-only proof must never authorize a definition update.
	withoutLimit := observed
	withoutLimit.CPU.Limit = nil
	if record.ClusterID == observed.ClusterID && record.VMID == observed.ID && record.HostID == owner && observed.HostID == owner &&
		record.PendingUpdate == nil && record.PendingRecovery == nil && record.PendingSnapshot == nil && record.PendingSnapshotIntent == "" &&
		record.PendingStartOperationID == "" && record.State != "starting" &&
		record.PendingMigration == nil && record.PendingCrossSite == nil &&
		observed.Revision > 0 && len(record.Spec.CPU.Limit) == 0 && len(observed.CPU.Limit) > 0 && reflect.DeepEqual(record.Spec, withoutLimit) &&
		evidence.Status == "succeeded" && validClusterVMUpdateOperation(evidence.OperationID) && reflect.DeepEqual(evidence.Current, observed) && protocol.ValidateVMSpec(observed) == nil {
		record.Spec = observed
		return nil
	}
	if record.PendingUpdate != nil {
		if commitClusterVMUpdate(record, owner, *evidence) != nil {
			return errors.New("shared VM update evidence conflicts with durable inventory")
		}
	} else if recoverClusterVMUpdate(record, owner, *evidence) != nil {
		return errors.New("shared VM definition conflicts with durable inventory")
	}
	if !reflect.DeepEqual(record.Spec, observed) {
		return errors.New("shared VM update evidence conflicts with durable inventory")
	}
	return nil
}

// PublishClusterVMInventory sends only durable local facts to the master.  The master
// rejects incomplete/current-generation snapshots rather than electing the first caller.
// The same pass binds the snapshot history of this host's VMs the master does not hold yet,
// whatever the publication answered: a master's publication stays incomplete while any member
// is down, and the master checks each binding on its own.
func PublishClusterVMInventory(ctx context.Context, s *Store) error {
	err := publishClusterVMInventory(ctx, s, false, "")
	_ = backfillClusterVMSnapshotHistories(ctx, s)
	return err
}

var clusterVMInventoryKicks sync.Map // by state directory: the running Core's request for a publication now

// requestClusterVMInventory asks the running Core to publish this host's VM inventory now,
// without waiting for it. The managed worker's tick asks it too.
func requestClusterVMInventory(s *Store) {
	if kick, ok := clusterVMInventoryKicks.Load(s.dir); ok {
		select {
		case kick.(chan struct{}) <- struct{}{}:
		default:
		}
	}
}

// clusterMasterUnanswered holds, by state directory, the failure that showed the inventory loop's
// last pass that this host's master cannot be reached.
var clusterMasterUnanswered sync.Map

// lastClusterMasterUnreachable is that failure, or nil once a pass reached the master.
func lastClusterMasterUnreachable(s *Store) error {
	err, _ := clusterMasterUnanswered.Load(s.dir)
	unreachable, _ := err.(error)
	return unreachable
}

// startClusterVMInventoryKicks takes requests from now on and serves them in the background, one
// pass at a time, until ctx ends: requests made during one are covered by the next, and a master
// that cannot be reached holds only this loop, never the managed worker. A pass removes what clones
// nothing will finish left on this host (sweepClones), reports the stops this host made
// (reportClusterVMStops), publishes the inventory and then binds the snapshot
// history of this host's VMs the master does not hold yet, whatever the publication answered: a
// master's publication stays incomplete while any member is down, and the master checks each
// binding on its own. The returned channel is closed once the loop has ended.
func startClusterVMInventoryKicks(ctx context.Context, s *Store) <-chan struct{} {
	kick, ended := make(chan struct{}, 1), make(chan struct{})
	clusterVMInventoryKicks.Store(s.dir, kick)
	go func() {
		defer close(ended)
		defer clusterVMInventoryKicks.CompareAndDelete(s.dir, kick)
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
				sweepClones(ctx, s)
				err := reportClusterVMStops(ctx, s)
				if err == nil {
					publish, cancel := context.WithTimeout(ctx, clusterPeerClientTimeout)
					err = publishClusterVMInventory(publish, s, false, "")
					cancel()
				}
				if !clusterMasterUnreachable(err) {
					err = backfillClusterVMSnapshotHistories(ctx, s)
				}
				if clusterMasterUnreachable(err) {
					clusterMasterUnanswered.Store(s.dir, err)
				} else {
					clusterMasterUnanswered.Delete(s.dir)
				}
			}
		}
	}()
	return ended
}

func publishClusterVMInventory(ctx context.Context, s *Store, refreshed bool, recoveryVMID string) error {
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	// An older report must not arrive after a clone publishes its bridge claims.
	// The recursive membership retry is part of the same publication.
	if !refreshed && membership.MasterHostID != s.State.HostID {
		s.memberInventoryMu.Lock()
		defer s.memberInventoryMu.Unlock()
	}
	fence := vmInventoryPowerFence(membership, s.State.HostID)
	if membership.MasterHostID != s.State.HostID {
		// The copy was signature-checked on ingress. The inventory fence does
		// not depend on verifying unrelated backup pages on each publication.
		if record, err := loadClusterReplicaUnchecked(s); err == nil && record != nil && record.Verified {
			replica := record.Replica.Membership
			if replica.ClusterID == membership.ClusterID && replica.MasterHostID == membership.MasterHostID && replica.Generation >= membership.Generation {
				fence = vmInventoryPowerFence(replica, s.State.HostID)
			}
		}
	}
	inv, err := localClusterVMInventory(ctx, s, membership.Generation)
	if err != nil {
		return err
	}
	inv.powerFence = fence
	inv.RecoveryVMID = recoveryVMID
	if recoveryVMID != "" {
		if _, ok := inv.Layouts[recoveryVMID]; !ok && !slices.Contains(inv.Deleted, recoveryVMID) {
			return errors.New("VM recovery layout is unavailable")
		}
	}
	if membership.MasterHostID == s.State.HostID {
		return recordClusterVMInventory(s, membership, inv)
	}
	inv.BackupRuns = unreportedBackupRuns(s, membership)
	master, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	c, err := ClusterPeerClient(s, master)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	resp, err := postClusterVMInventory(ctx, c, master, inv)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if recoveryVMID != "" && resp.StatusCode >= 200 && resp.StatusCode < 300 && resp.Header.Get(clusterVMRecoveryManifestHeader) != recoveryVMID {
		if resp.StatusCode == http.StatusAccepted {
			return errors.New("cluster master is waiting for every cluster member to report before it confirms the VM recovery manifest")
		}
		return errors.New("cluster master did not acknowledge the VM recovery manifest")
	}
	if resp.StatusCode == http.StatusAccepted {
		return nil // Accepted means master durably retained a current partial snapshot.
	}
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusConflict && !refreshed {
		var reply clusterVMInventoryReply
		if json.Unmarshal(body, &reply) == nil && updateClusterVMMembership(s, reply.Membership) == nil {
			return publishClusterVMInventory(ctx, s, true, recoveryVMID)
		}
	}
	if reason, ok := strings.CutPrefix(strings.TrimSpace(string(body)), "VM inventory refused: "); ok {
		return errors.New("cluster master refused VM inventory: " + reason)
	}
	return errors.New("cluster master refused VM inventory")
}

func postClusterVMInventory(ctx context.Context, client *http.Client, master string, inv clusterVMInventory) (*http.Response, error) {
	body, err := marshalClusterVMInventory(inv)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, master+clusterVMPath+"inventory", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if inv.powerFence != "" {
		req.Header.Set(clusterVMInventoryFenceHeader, inv.powerFence)
	}
	return client.Do(req)
}

// Optional layout and network observations must not block the base inventory.
func marshalClusterVMInventory(inv clusterVMInventory) ([]byte, error) {
	body, err := json.Marshal(inv)
	if err != nil {
		return nil, err
	}
	if len(body) > protocol.ClusterReplicaLimit && len(inv.Layouts) != 0 && inv.RecoveryVMID == "" {
		inv.Layouts, inv.LayoutHistories = nil, nil
		body, err = json.Marshal(inv)
	}
	if err == nil && len(body) > protocol.ClusterReplicaLimit && len(inv.Networks) != 0 {
		inv.Networks = nil
		body, err = json.Marshal(inv)
	}
	if err == nil && len(body) > protocol.ClusterReplicaLimit && len(inv.Snapshots) != 0 {
		inv.Snapshots = nil
		body, err = json.Marshal(inv)
	}
	for err == nil && len(body) > protocol.ClusterReplicaLimit && len(inv.BackupRuns) != 0 {
		// The newest runs come first; later reports carry the rest.
		inv.BackupRuns = inv.BackupRuns[:len(inv.BackupRuns)/2]
		body, err = json.Marshal(inv)
	}
	if err != nil || len(body) > protocol.ClusterReplicaLimit {
		return nil, errors.New("cluster VM inventory exceeds the peer body limit")
	}
	return body, nil
}

// SettleClusterVMSnapshot publishes owner-journal evidence, with the owner's history and layout
// taken after the transition, and returns success only when the current master echoes the
// exact settled evidence receipt.
func SettleClusterVMSnapshot(ctx context.Context, s *Store, evidence protocol.ClusterVMRecoveryEvidence, history *protocol.ClusterVMSnapshotHistoryBinding, layout *vmhost.MigrationLayout) error {
	if evidence.Valid() != nil || evidence.Reservation.Kind != "snapshot-create" && evidence.Reservation.Kind != "snapshot-revert" && evidence.Reservation.Kind != "snapshot-delete" {
		return errors.New("invalid snapshot settlement evidence")
	}
	actual, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).ClusterVMRecoveryEvidence(ctx, evidence.Reservation)
	if err != nil || !reflect.DeepEqual(actual, evidence) {
		return errors.New("local managed journal does not match the requested snapshot settlement")
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != evidence.Reservation.ClusterID || membership.MasterHostID == "" {
		return errors.New("could not read the cluster's snapshot records")
	}
	if membership.MasterHostID == s.State.HostID {
		err := func() error {
			clusterBackupAuthorityMu.Lock()
			defer clusterBackupAuthorityMu.Unlock()
			clusterVMMu.Lock()
			defer clusterVMMu.Unlock()
			clusterPeerMu.Lock()
			defer clusterPeerMu.Unlock()
			peer, err := loadClusterPeer(s)
			if err != nil || peer.Membership.Generation != membership.Generation || peer.Membership.MasterHostID != s.State.HostID {
				return errors.New("cluster snapshot authority changed before settlement")
			}
			if err := clusterAuthorityWritable(peer); err != nil {
				return err
			}
			state, err := loadClusterVMs(s)
			if err != nil {
				return err
			}
			return settleClusterVMSnapshotStateLocked(s, &state, peer.Membership, s.State.HostID, evidence, history, layout)
		}()
		if err != nil {
			return err
		}
		err = confirmClusterVMSnapshotReplica(ctx, s, nil, &evidence)
		if errors.Is(err, errClusterStorageManifestNotApplicable) {
			return nil
		}
		return err
	}
	return clusterVMSnapshotSettlementPeer(ctx, s, evidence, history, layout)
}

// clusterPushBusyWait bounds how long pushReplicasWaitingForBusy waits for a background push.
var clusterPushBusyWait = 10 * time.Second

// pushReplicasWaitingForBusy pushes the replica, waiting briefly for a background push to
// finish, or retrying when another writer changes the authority mid-push, instead of failing a
// snapshot reservation or VM move on it. A push already in flight may predate the caller's
// change, so the caller still needs a push of its own. The wait ends at clusterPushBusyWait or
// when ctx ends, and then reports the last refusal.
func pushReplicasWaitingForBusy(ctx context.Context, s *Store) error {
	return pushReplicasWaitingForBusyWithin(ctx, s, 20*time.Second)
}

// pushReplicasWaitingForBusyWithin is pushReplicasWaitingForBusy with the given per-member timeout.
func pushReplicasWaitingForBusyWithin(ctx context.Context, s *Store, timeout time.Duration) error {
	return retryAuthorityPush(ctx, func() error {
		return PushClusterAuthorityReplicas(ctx, s, timeout)
	})
}

// confirmClusterVMSnapshotReplica proves every member not recorded behind has the exact pending
// reservation or settled evidence before the owner may proceed or release its
// local journal fence. It drops all cluster locks for peer I/O, then pins the same
// authority digest and exact VM record again before returning.
func confirmClusterVMSnapshotReplica(ctx context.Context, s *Store, request *clusterVMRequest, evidence *protocol.ClusterVMRecoveryEvidence) error {
	if (request == nil) == (evidence == nil) || request != nil && (request.Action != "snapshot-reserve" || request.SnapshotReservation == nil || request.Snapshot == nil) {
		return errors.New("snapshot replica acknowledgement requires one exact transition")
	}
	// A concurrent backup can change the authority after the push returns.
	// Retry the push and its proof together, within the same wait budget.
	if err := retryAuthorityPush(ctx, func() error {
		return pushAndVerifySnapshotReplica(ctx, s, request, evidence)
	}); err != nil {
		return err
	}
	// A reservation's intent is on the LUN before any native effect, as a settlement's result.
	if evidence != nil {
		return confirmClusterStorageManifest(ctx, s, evidence.Reservation.VMID, false)
	}
	return confirmClusterStorageManifest(ctx, s, request.VMID, false)
}

func pushAndVerifySnapshotReplica(ctx context.Context, s *Store, request *clusterVMRequest, evidence *protocol.ClusterVMRecoveryEvidence) error {
	if err := PushClusterAuthorityReplicas(ctx, s, 20*time.Second); err != nil {
		return fmt.Errorf("snapshot authority replica is not acknowledged by every reachable member: %w", err)
	}
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return errors.New("snapshot authority replica is unavailable")
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID ||
		peer.Membership.ClusterID != s.State.ClusterID || peer.AuthorityGeneration == 0 || clusterAuthorityWritable(peer) != nil {
		return errors.New("snapshot authority changed before member acknowledgement")
	}
	if peer.AuthorityDigest != digest {
		return errClusterAuthorityChangedDuringPush
	}
	replica.Generation = peer.AuthorityGeneration

	clusterVMMu.Lock()
	clusterPeerMu.Lock()
	currentPeer, peerErr := loadClusterPeer(s)
	state, stateErr := loadClusterVMs(s)
	vmBytes, marshalErr := json.Marshal(state.VMs)
	sameVMs := bytes.Equal(vmBytes, replica.VMs)
	validRecord := false
	if stateErr == nil && marshalErr == nil && sameVMs {
		var record clusterVMRecord
		var ok bool
		if request != nil {
			reservation := request.SnapshotReservation
			record, ok = state.VMs[reservation.VMID]
			if request.RecoveryKind == "snapshot-revert" {
				if ok && request.CapturedSpec != nil && record.PendingRecovery != nil && record.PendingSnapshot == nil && record.PendingRecoveryResultSpec != nil {
					result := *record.PendingRecoveryResultSpec
					validRecord = reflect.DeepEqual(*record.PendingRecovery, *reservation) &&
						protocol.ValidateClusterVMSnapshotRevertResult(*request.CapturedSpec, record.Spec, result) == nil &&
						clusterVMResultSpecMatchesReservation(*reservation, result) == nil &&
						clusterVMHasSnapshotDescriptor(record.Snapshots, reservation.TargetSnapshotID, reservation.TargetSnapshotSHA256)
				}
			} else if request.RecoveryKind == "snapshot-delete" {
				validRecord = ok && record.PendingRecovery != nil && record.PendingSnapshot == nil && record.PendingRecoveryResultSpec == nil &&
					reflect.DeepEqual(*record.PendingRecovery, *reservation) &&
					clusterVMHasSnapshotDescriptor(record.Snapshots, reservation.TargetSnapshotID, reservation.TargetSnapshotSHA256)
			} else {
				derived, depErr := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
				validRecord = ok && record.PendingRecovery != nil && record.PendingSnapshot != nil &&
					reflect.DeepEqual(*record.PendingRecovery, *reservation) && record.PendingSnapshot.ID == reservation.OperationID &&
					record.PendingSnapshot.VMID == request.VMID && record.PendingSnapshot.Name == request.Snapshot.Name &&
					record.PendingSnapshot.Description == request.Snapshot.Description && record.PendingSnapshot.CreatedAt.Equal(request.SnapshotCreatedAt) &&
					record.PendingSnapshot.SpecRevision == reservation.SpecRevision && record.PendingSnapshot.SpecSHA256 == reservation.SpecSHA256 &&
					record.PendingSnapshot.DiskIdentitySHA256 == reservation.DiskIdentitySHA256 &&
					depErr == nil && record.PendingSnapshot.Dependencies != nil && reflect.DeepEqual(record.PendingSnapshot.Dependencies, &derived)
			}
		} else {
			record, ok = state.VMs[evidence.Reservation.VMID]
			validRecord = ok && record.PendingRecovery == nil && record.PendingSnapshot == nil &&
				record.LastSettledRecovery != nil && reflect.DeepEqual(*record.LastSettledRecovery, *evidence)
		}
	}
	// Checked under clusterVMMu: a confirmed powered-off host that has answered since is required.
	acked := stateErr == nil && clusterReplicaAckedByRequiredMembers(s, peer.Membership, state.PoweredOff, replica.Generation, digest)
	valid := peerErr == nil && stateErr == nil && marshalErr == nil &&
		currentPeer.Membership.Valid() == nil && currentPeer.Membership.MasterHostID == s.State.HostID &&
		reflect.DeepEqual(currentPeer.Membership, peer.Membership) && clusterAuthorityWritable(currentPeer) == nil
	clusterPeerMu.Unlock()
	clusterVMMu.Unlock()
	if valid && (!sameVMs || currentPeer.AuthorityGeneration != replica.Generation || currentPeer.AuthorityDigest != digest) {
		return errClusterAuthorityChangedDuringPush
	}
	if !acked {
		return errors.New("every reachable cluster member must acknowledge snapshot state before native work or settlement")
	}
	if !valid || !validRecord {
		return errors.New("snapshot authority changed after member acknowledgement")
	}
	return nil
}

// confirmClusterVMSnapshotCancelReplica confirms the replicated cancellation of an unconfirmed
// pre-effect snapshot reservation. If the VM's recovery manifest entry is unsettled, it still
// succeeds once it verifies that no repository manifest recorded that pending operation.
func confirmClusterVMSnapshotCancelReplica(ctx context.Context, s *Store, evidence protocol.ClusterVMRecoveryEvidence) error {
	err := confirmClusterVMSnapshotReplica(ctx, s, nil, &evidence)
	if err == nil || errors.Is(err, errClusterStorageManifestNotApplicable) {
		return nil
	}
	if errors.Is(err, errClusterStorageManifestUnsettled) {
		return clusterStorageManifestLacksPendingOp(ctx, s, evidence.Reservation.VMID, evidence.Reservation.OperationID)
	}
	return err
}

// confirmClusterVMSnapshotMetadataReplica proves every member not recorded behind has the updated
// catalog descriptor before metadata success is returned to the caller.
func confirmClusterVMSnapshotMetadataReplica(ctx context.Context, s *Store, vmID string, updated protocol.ClusterVMSnapshot) error {
	if vmID == "" || updated.Valid() != nil || updated.VMID != vmID {
		return errors.New("snapshot metadata replica acknowledgement requires one exact catalog entry")
	}
	if err := PushClusterAuthorityReplicas(ctx, s, 20*time.Second); err != nil {
		return fmt.Errorf("snapshot authority replica is not acknowledged by every reachable member: %w", err)
	}
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return errors.New("snapshot authority replica is unavailable")
	}
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID ||
		peer.Membership.ClusterID != s.State.ClusterID || peer.AuthorityGeneration == 0 || peer.AuthorityDigest != digest || clusterAuthorityWritable(peer) != nil {
		return errors.New("snapshot authority changed before member acknowledgement")
	}
	replica.Generation = peer.AuthorityGeneration

	clusterVMMu.Lock()
	clusterPeerMu.Lock()
	currentPeer, peerErr := loadClusterPeer(s)
	state, stateErr := loadClusterVMs(s)
	vmBytes, marshalErr := json.Marshal(state.VMs)
	validRecord := false
	if stateErr == nil && marshalErr == nil && string(vmBytes) == string(replica.VMs) {
		record, ok := state.VMs[vmID]
		if ok {
			for _, snapshot := range record.Snapshots {
				if snapshot.ID == updated.ID {
					validRecord = reflect.DeepEqual(snapshot, updated) && record.PendingRecovery == nil
					break
				}
			}
		}
	}
	acked := stateErr == nil && clusterReplicaAckedByRequiredMembers(s, peer.Membership, state.PoweredOff, replica.Generation, digest)
	valid := peerErr == nil && stateErr == nil && marshalErr == nil && validRecord &&
		currentPeer.Membership.Valid() == nil && currentPeer.Membership.MasterHostID == s.State.HostID &&
		reflect.DeepEqual(currentPeer.Membership, peer.Membership) && currentPeer.AuthorityGeneration == replica.Generation &&
		currentPeer.AuthorityDigest == digest && clusterAuthorityWritable(currentPeer) == nil
	clusterPeerMu.Unlock()
	clusterVMMu.Unlock()
	if !acked {
		return errors.New("every reachable cluster member must acknowledge snapshot state before metadata success")
	}
	if !valid {
		return errors.New("snapshot authority changed after member acknowledgement")
	}
	return confirmClusterStorageManifest(ctx, s, vmID, false)
}

// clusterReplicaAckedByRequiredMembers reports whether every member whose acknowledgement is
// required has acknowledged this exact replica. The caller holds clusterVMMu, so poweredOff is the
// record that a returning host's first answer clears (clearClusterHostPoweredOff). A member
// recorded behind is excused unless it is one of involved: the hosts a move or retained release
// acts on (clusterVMMoveAckHosts).
func clusterReplicaAckedByRequiredMembers(s *Store, membership protocol.ClusterMembership, poweredOff map[string]time.Time, generation uint64, digest string, involved ...string) bool {
	for _, member := range membership.Members {
		off := poweredOff
		if clusterHostPoweredOffInvalidatedLocked(s, member.HostID) {
			off = nil
		}
		if member.HostID == s.State.HostID || !clusterAuthorityReplicaAckRequired(member, off, !slices.Contains(involved, member.HostID)) {
			continue
		}
		if member.PeerOrigin == "" || !clusterReplicaPostAckMatches(s, member.HostID, generation, digest) {
			return false
		}
	}
	return true
}

func settleClusterVMSnapshotStateLocked(s *Store, state *clusterVMState, membership protocol.ClusterMembership, owner string, evidence protocol.ClusterVMRecoveryEvidence, history *protocol.ClusterVMSnapshotHistoryBinding, layout *vmhost.MigrationLayout) error {
	if membership.Valid() != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID != s.State.HostID ||
		evidence.Valid() != nil || evidence.Reservation.ClusterID != membership.ClusterID || evidence.Reservation.OwnerHostID != owner {
		return errors.New("snapshot settlement evidence does not match current cluster authority")
	}
	if _, err := settleClusterVMRecoveryInventory(state, owner, map[string]protocol.ClusterVMRecoveryEvidence{evidence.Reservation.OperationID: evidence}); err != nil {
		return err
	}
	record, ok := state.VMs[evidence.Reservation.VMID]
	if !ok || record.LastSettledRecovery == nil || !reflect.DeepEqual(*record.LastSettledRecovery, evidence) {
		return errors.New("snapshot settlement has no matching pending master reservation")
	}
	unbound := record
	if err := bindClusterVMSnapshotSettlement(s, &record, evidence, history, layout); err != nil {
		return err
	}
	// Keep the exact history binding when only the optional layout exceeds replica room.
	err := saveClusterVMSettlement(s, state, membership, record)
	if errors.Is(err, errClusterVMReplicaFull) && layout != nil {
		record.Layout = nil
		err = saveClusterVMSettlement(s, state, membership, record)
	}
	if errors.Is(err, errClusterVMReplicaFull) && !reflect.DeepEqual(record, unbound) {
		err = saveClusterVMSettlement(s, state, membership, unbound)
	}
	return err
}

func saveClusterVMSettlement(s *Store, state *clusterVMState, membership protocol.ClusterMembership, record clusterVMRecord) error {
	state.VMs[record.VMID] = record
	if err := clusterVMReplicaFits(s, membership, state.VMs); err != nil {
		return err
	}
	return saveClusterVMs(s, *state)
}

func clusterVMSnapshotSettlementPeer(ctx context.Context, s *Store, evidence protocol.ClusterVMRecoveryEvidence, history *protocol.ClusterVMSnapshotHistoryBinding, layout *vmhost.MigrationLayout) error {
	var spec *protocol.VMCreateSpec
	if layout != nil {
		spec = &layout.Spec
	}
	required, err := clusterVMRecoveryRequired(s, spec)
	if err != nil {
		return err
	}
	if required && spec == nil {
		current, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).VMDefinition(evidence.Reservation.VMID)
		if err != nil {
			return err
		}
		required, err = clusterVMRecoveryRequired(s, &current)
		if err != nil {
			return err
		}
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	request := clusterVMRequest{VMID: evidence.Reservation.VMID, Action: "snapshot-settle", RecoveryEvidence: &evidence, SnapshotHistory: history, Layout: layout}
	body, err := json.Marshal(request)
	if err == nil && len(body) > protocol.ClusterReplicaLimit && request.Layout != nil {
		request.Layout = nil
		body, err = json.Marshal(request)
	}
	if err != nil || len(body) > protocol.ClusterReplicaLimit {
		return errors.New("snapshot settlement exceeds the bounded peer request size")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+evidence.Reservation.VMID, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(clusterMasterRefusal(resp, "cluster master refused snapshot settlement"))
	}
	if required && !clusterVMRecoveryReceipted(resp, evidence.Reservation.VMID) {
		return errors.New("cluster master did not acknowledge the snapshot recovery manifest")
	}
	var ack clusterVMRequest
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&ack) != nil || !validClusterVMSnapshotSettlementAck(ack, evidence) {
		return errors.New("cluster master did not acknowledge the exact snapshot settlement")
	}
	return nil
}

func validClusterVMSnapshotSettlementAck(ack clusterVMRequest, evidence protocol.ClusterVMRecoveryEvidence) bool {
	return ack.VMID == evidence.Reservation.VMID && ack.Action == "snapshot-settle" && ack.SnapshotSettled &&
		ack.RecoveryEvidence != nil && reflect.DeepEqual(*ack.RecoveryEvidence, evidence)
}

func updateClusterVMMembership(s *Store, membership protocol.ClusterMembership) error {
	if membership.Valid() != nil || membership.ClusterID != s.State.ClusterID {
		return errors.New("cluster membership refresh is invalid")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	if state.Membership.Valid() != nil || membership.MasterHostID != state.Membership.MasterHostID || membership.Generation <= state.Membership.Generation {
		return errors.New("cluster membership refresh is stale")
	}
	var current, updated protocol.ClusterMember
	for _, member := range state.Membership.Members {
		if member.HostID == s.State.HostID {
			current = member
		}
	}
	for _, member := range membership.Members {
		if member.HostID == s.State.HostID {
			updated = member
		}
	}
	if current.HostID == "" || updated.HostID == "" || current.CertificateSHA256 != updated.CertificateSHA256 {
		return errors.New("cluster membership refresh changes local peer identity")
	}
	state.Membership = membership
	return saveClusterPeer(s, state)
}

func localClusterVMInventory(ctx context.Context, s *Store, generation uint64) (clusterVMInventory, error) {
	managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	if !managedVMChecksReady(checks) {
		return clusterVMInventory{}, errors.New("managed VM inventory is unavailable")
	}
	storage := map[string]protocol.StorageIdentity{}
	var recorded []protocol.StorageRegistration
	for _, r := range managed.Storage {
		if protocol.IsClusterSharedStorage(r) {
			storage[r.ID] = r.Identity
		}
		if !r.Tombstone && clusterRecoveryHostRepository(r) && r.ClusterID == s.State.ClusterID && r.HostID == s.State.HostID && clusterRecoveryRecorded(r) {
			recorded = append(recorded, r)
		}
	}
	observed := make(map[string]string, len(managed.VMs))
	startOutcomes := make([]clusterVMStartOutcome, 0)
	updates := make(map[string]vmhost.VMUpdateEvidence)
	for _, vm := range managed.VMs {
		state, err := vmhost.ManagedVMInventoryState(ctx, vm.ID)
		if err != nil {
			return clusterVMInventory{}, errors.New("managed VM runtime observation is unavailable")
		}
		observed[vm.ID] = state
		if state == "shut off" {
			// A locally confirmed owner stop invalidates any unconsumed admission;
			// ownership itself remains on the master record.
			_ = vmhost.RemoveLeftoverClusterVMStartPermit(s.dir, vm.ID)
		}
		// Read-only journal evidence can settle the exact next revision or restore missing CPU
		// metadata for a proven current definition. Without proof, publish the highest successful
		// revision without an Updates entry and keep pending guards in force. A mismatch rejects
		// the whole publication unless the master can adopt a newer local VM definition.
		if vm.Revision > 0 {
			evidence, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).SuccessfulVMUpdateEvidence(ctx, vm.ID)
			if err != nil && len(vm.CPU.Limit) > 0 {
				evidence, err = vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).SuccessfulVMCurrentUpdateEvidence(ctx, vm)
			}
			if err == nil && reflect.DeepEqual(evidence.Current, vm) {
				updates[vm.ID] = evidence
			}
		}
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for _, outcome := range managed.Outcomes {
		lostStart := outcome.Kind == "vm-power" && outcome.Status == "needs_attention"
		if (outcome.Status != "failed" && outcome.Status != "succeeded" && !lostStart) || outcome.OperationID == "" {
			continue
		}
		command, ok := engine.JournaledCommand(outcome.OperationID)
		if !ok || command.OperationID != outcome.OperationID {
			continue
		}
		vmID, status := "", outcome.Status
		switch command.Kind {
		case "vm-power":
			if command.Power == nil || command.Power.Action != "start" || command.Power.ClusterID != s.State.ClusterID || command.Power.HostID != s.State.HostID {
				continue
			}
			vmID = command.Power.VMID
			if lostStart {
				settled, err := engine.SettleInterruptedStart(ctx, command.OperationID)
				if err != nil {
					return clusterVMInventory{}, errors.New("managed VM start journal is unavailable")
				}
				if settled != "" {
					status = settled
				}
			}
		case "vm-create":
			if command.VM == nil || !command.VM.StartAfterCreate || outcome.Status != "succeeded" ||
				command.VM.ClusterID != s.State.ClusterID || command.VM.HostID != s.State.HostID {
				continue
			}
			vmID = command.VM.ID
			start, found, err := engine.CreateStartOutcome(ctx, command.OperationID)
			if err != nil {
				return clusterVMInventory{}, errors.New("managed VM automatic-start journal is unavailable")
			}
			if !found || start.OperationID != command.OperationID+":start" || start.Kind != "vm-power" || start.ID != vmID {
				continue
			}
			status = start.Status
		default:
			continue
		}
		if status != "failed" {
			continue
		}
		if outcome.ID != vmID || observed[vmID] != "shut off" {
			continue
		}
		startOutcomes = append(startOutcomes, clusterVMStartOutcome{VMID: vmID, OperationID: outcome.OperationID, Status: status})
	}
	slices.SortFunc(startOutcomes, func(a, b clusterVMStartOutcome) int {
		if order := strings.Compare(a.VMID, b.VMID); order != 0 {
			return order
		}
		if order := strings.Compare(a.OperationID, b.OperationID); order != 0 {
			return order
		}
		return strings.Compare(a.Status, b.Status)
	})
	aborted := make(map[string]vmhost.VMUpdateEvidence)
	for _, outcome := range managed.Outcomes {
		if outcome.Kind != "vm-update" || outcome.Status != "failed" {
			continue
		}
		cmd, ok := engine.JournaledCommand(outcome.OperationID)
		if !ok || cmd.VM == nil {
			continue
		}
		if evidence, err := engine.FailedVMUpdateEvidence(ctx, cmd.VM.ID, outcome.OperationID, *cmd.VM); err == nil {
			aborted[outcome.OperationID] = evidence
		}
	}
	deleted := make([]string, 0, len(managed.DeletedVMs))
	for _, tombstone := range managed.DeletedVMs {
		if tombstone.ID != "" && tombstone.HostID == s.State.HostID && tombstone.ClusterID == s.State.ClusterID {
			deleted = append(deleted, tombstone.ID)
		}
	}
	// A create proven never to have run here releases its admission record the same way.
	neverCreated, err := engine.NeverCreatedVMs()
	if err != nil {
		return clusterVMInventory{}, errors.New("managed VM journal is unavailable")
	}
	deleted = append(deleted, neverCreated...)
	recoveries, err := clusterVMRecoveryJournalEvidence(ctx, engine, s.State.ClusterID, s.State.HostID, managed.VMs)
	if err != nil {
		return clusterVMInventory{}, errors.New("managed snapshot recovery journal is unavailable")
	}
	detectedOS, err := retainLocalDetectedOS(s, managed.VMs, nil)
	if err != nil {
		return clusterVMInventory{}, err
	}
	layouts, histories := map[string]vmhost.MigrationLayout{}, map[string]string{}
	layoutBlocked := map[string]string{}
	for _, vm := range managed.VMs {
		if !vmUsesInventorySharedStorage(vm, storage) && !slices.ContainsFunc(vm.Disks, func(disk protocol.VMDisk) bool {
			return slices.ContainsFunc(recorded, func(r protocol.StorageRegistration) bool { return r.ID == disk.StorageID })
		}) {
			continue
		}
		// The history is read first, so a snapshot that settles in between leaves a layout
		// newer than its history, which the master refuses, never an older one it accepts.
		history, historyErr := engine.SnapshotHistoryNative(ctx, vm.ID)
		// Even when optional snapshot metadata is unavailable, an explicit
		// retained-original refusal must invalidate a master's older layout.
		// InventoryLayout skips pre-reservation snapshot journals (preflight/local-intent)
		// so a pending reservation can obtain the pre-snapshot layout it needs to settle.
		layout, err := engine.InventoryLayout(ctx, vm.ID)
		var blocked *vmhost.MigrationLayoutBlockedError
		if errors.As(err, &blocked) {
			layoutBlocked[vm.ID] = clusterVMLayoutBlockedRetained
		}
		// The recovery record needs the layout of a VM that keeps originals too.
		if historyErr == nil && layout.Spec.ID == vm.ID {
			layouts[vm.ID], histories[vm.ID] = layout, history
			if blocked == nil {
				layoutBlocked[vm.ID] = ""
			}
		}
	}
	// Without its own records this host reports no VM as local; the master then decides them all.
	records, _, err := localClusterVMSnapshotRecords(ctx, s, managed, "")
	if err != nil {
		log.Printf("this host reports no local VMs: %v", err)
	}
	snapshots := map[string][]protocol.ClusterVMSnapshot{}
	for id, record := range records {
		snapshots[id] = record.Snapshots
	}
	// Read last, so a clone that began during this report is in it. One that ended during it already
	// has its VM recorded on the master.
	var cloneVMs, cloneNetworks []string
	if clones, err := readCloneClaims(s); err != nil {
		log.Printf("this host cannot report its unfinished clones: %v", err)
	} else {
		cloneVMs = make([]string, 0, len(clones))
		for _, clone := range clones {
			cloneVMs = append(cloneVMs, clone.Spec.ID)
			for _, nic := range clone.Spec.NICs {
				cloneNetworks = append(cloneNetworks, nic.NetworkID)
			}
		}
		slices.Sort(cloneVMs)
		slices.Sort(cloneNetworks)
	}
	return clusterVMInventory{CloneVMs: cloneVMs, CloneNetworks: slices.Compact(cloneNetworks), Local: slices.Sorted(maps.Keys(snapshots)), Snapshots: snapshots, DetectedOS: detectedOS, HostID: s.State.HostID, Machine: vmhost.MachineIdentity(), Generation: generation, Networks: slices.DeleteFunc(slices.Clone(managed.Networks), func(n protocol.NetworkRegistration) bool { return n.Tombstone || n.ClusterID != s.State.ClusterID }), VMs: managed.VMs, Storage: storage, RecordedStorage: recorded, Observed: observed, StartOutcomes: startOutcomes, Updates: updates, Aborted: aborted, Recoveries: recoveries, Deleted: deleted, Layouts: layouts, LayoutHistories: histories, LayoutBlocked: layoutBlocked, ObservedAt: time.Now().UTC()}, nil
}

func clusterVMRecoveryJournalEvidence(ctx context.Context, engine *vmhost.ManagedEngine, clusterID, hostID string, vms []protocol.VMCreateSpec) (map[string]protocol.ClusterVMRecoveryEvidence, error) {
	reservations, err := engine.ClusterVMRecoveryReservations()
	if err != nil {
		return nil, err
	}
	byID := make(map[string]protocol.VMCreateSpec, len(vms))
	for _, vm := range vms {
		byID[vm.ID] = vm
	}
	evidence := make(map[string]protocol.ClusterVMRecoveryEvidence)
	for _, reservation := range reservations {
		vm, ok := byID[reservation.VMID]
		if !ok || reservation.ClusterID != clusterID || reservation.OwnerHostID != hostID {
			continue // Old journal receipts can outlive a VM deletion or cluster transfer.
		}
		if reservation.Valid() != nil {
			return nil, errors.New("managed snapshot recovery reservation is invalid")
		}
		specDigest, diskDigest, err := clusterVMRecoveryDigests(vm)
		if err != nil {
			return nil, err
		}
		if reservation.Kind == "snapshot-revert" {
			if vm.Revision != reservation.SpecRevision && vm.Revision != reservation.SpecRevision+1 {
				continue
			}
			if vm.Revision == reservation.SpecRevision && (reservation.SpecSHA256 != specDigest || reservation.DiskIdentitySHA256 != diskDigest) {
				continue
			}
		} else if reservation.Kind == "snapshot-delete" {
			if reservation.SpecRevision != vm.Revision || reservation.SpecSHA256 != specDigest || reservation.DiskIdentitySHA256 != diskDigest {
				continue
			}
		} else if reservation.SpecRevision != vm.Revision || reservation.SpecSHA256 != specDigest || reservation.DiskIdentitySHA256 != diskDigest {
			continue // A terminal operation may describe an older VM definition.
		}
		terminal, err := engine.ClusterVMRecoveryEvidence(ctx, reservation)
		if err != nil {
			continue // In-progress, partial, or unknown remains held at the master.
		}
		if terminal.Valid() != nil || terminal.Reservation != reservation {
			return nil, errors.New("managed snapshot recovery journal evidence is invalid")
		}
		if reservation.Kind == "snapshot-revert" {
			if terminal.Outcome == "completed" && !clusterVMRevertInventoryMatchesEvidence(reservation, vm, terminal, specDigest, diskDigest) {
				continue
			}
			if terminal.Outcome == "failed-before-effects" && (reservation.SpecRevision != vm.Revision || reservation.SpecSHA256 != specDigest || reservation.DiskIdentitySHA256 != diskDigest) {
				continue
			}
		}
		evidence[reservation.OperationID] = terminal
	}
	return evidence, nil
}

func clusterVMRevertInventoryMatchesEvidence(reservation protocol.ClusterVMRecoveryReservation, vm protocol.VMCreateSpec, evidence protocol.ClusterVMRecoveryEvidence, specDigest, diskDigest string) bool {
	if evidence.ResultSpec == nil || evidence.Valid() != nil || evidence.Reservation != reservation {
		return false
	}
	if vm.Revision == reservation.SpecRevision {
		return specDigest == reservation.SpecSHA256 && diskDigest == reservation.DiskIdentitySHA256
	}
	return vm.Revision == reservation.SpecRevision+1 && reflect.DeepEqual(*evidence.ResultSpec, vm)
}

func settleClusterVMRecoveryInventory(state *clusterVMState, owner string, recoveries map[string]protocol.ClusterVMRecoveryEvidence) ([]protocol.ClusterVMRecoveryEvidence, error) {
	settled := make([]protocol.ClusterVMRecoveryEvidence, 0, len(recoveries))
	for operationID, evidence := range recoveries {
		if evidence.Reservation.OperationID != operationID || evidence.Valid() != nil {
			return nil, errors.New("snapshot recovery inventory contains invalid journal evidence")
		}
		vmID := evidence.Reservation.VMID
		record, ok := state.VMs[vmID]
		if !ok || record.HostID != owner {
			continue // A terminal receipt can outlive a deleted or transferred VM.
		}
		if record.PendingRecovery == nil {
			if record.LastSettledRecovery == nil || record.LastSettledRecovery.Reservation.OperationID != operationID {
				continue // Obsolete terminal history is not current master authority.
			}
			if err := settleClusterVMRecovery(&record, owner, evidence); err != nil {
				return nil, err
			}
			continue // Already terminal; no fresh replica confirm required.
		} else if record.PendingRecovery.OperationID != operationID {
			continue // Retained terminal history for an earlier operation.
		}
		if err := settleClusterVMRecovery(&record, owner, evidence); err != nil {
			return nil, err
		}
		state.VMs[vmID] = record
		settled = append(settled, evidence)
	}
	return settled, nil
}

func vmUsesInventorySharedStorage(vm protocol.VMCreateSpec, storage map[string]protocol.StorageIdentity) bool {
	for _, disk := range vm.Disks {
		if _, ok := storage[disk.StorageID]; ok {
			return true
		}
	}
	return false
}
func recordClusterVMInventory(s *Store, membership protocol.ClusterMembership, inv clusterVMInventory) error {
	if inv.RecoveryVMID != "" && (!uuidLike(inv.RecoveryVMID) || !slices.Contains(inv.Deleted, inv.RecoveryVMID) && !slices.ContainsFunc(inv.VMs, func(vm protocol.VMCreateSpec) bool { return vm.ID == inv.RecoveryVMID && vm.HostID == inv.HostID })) {
		return errors.New("invalid VM recovery inventory")
	}
	for _, network := range inv.Networks {
		if network.HostID != inv.HostID || network.ClusterID != membership.ClusterID || network.ID == "" || network.Name == "" || network.Tombstone {
			return errors.New("invalid cluster network inventory")
		}
	}
	for _, repo := range inv.RecordedStorage {
		if repo.HostID != inv.HostID || repo.ClusterID != membership.ClusterID || repo.ID == "" || repo.Tombstone || !clusterRecoveryHostRepository(repo) || !clusterStorageManifestIdentified(repo) {
			return errors.New("invalid recorded storage inventory")
		}
	}
	recoveryVMID := inv.RecoveryVMID
	inv.RecoveryVMID = ""
	if inv.HostID == "" || inv.Generation != membership.Generation {
		return errClusterVMInventoryStale
	}
	ready := false
	for _, m := range membership.Members {
		ready = ready || (m.HostID == inv.HostID && m.Status == "ready")
	}
	if !ready {
		return errors.New("VM inventory host is not ready")
	}
	recordHostBackupRuns(s, membership, inv.HostID, inv.BackupRuns)
	relayHostBackupProgress(s, inv.HostID, inv.BackupRuns, nil)
	inv.BackupRuns = nil
	if len(inv.DetectedOS) > len(inv.VMs) {
		return errors.New("invalid detected OS inventory")
	}
	byID := make(map[string]protocol.VMCreateSpec, len(inv.VMs))
	for _, vm := range inv.VMs {
		if previous, ok := byID[vm.ID]; ok && previous.ID != "" {
			byID[vm.ID] = protocol.VMCreateSpec{}
			continue
		}
		byID[vm.ID] = vm
	}
	for id, detected := range inv.DetectedOS {
		vm := byID[id]
		if vm.ID == "" || vm.HostID != inv.HostID || vm.ClusterID != membership.ClusterID || detected.Valid() != nil {
			return errors.New("invalid detected OS inventory")
		}
	}
	// The receiving master timestamps its own accepted snapshot; a member-provided
	// time cannot make an old generation appear current.
	inv.ObservedAt = time.Now().UTC()
	var settled []protocol.ClusterVMRecoveryEvidence
	masterStorage := clusterMasterSharedStorage(s)
	seedErr, err := func() (error, error) {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		state, err := loadClusterVMs(s)
		if err != nil {
			return nil, err
		}
		for _, id := range inv.Deleted {
			record, exists := state.VMs[id]
			if exists && record.HostID == inv.HostID && clusterVMSnapshotUnresolved(record) {
				return nil, errClusterVMSnapshotTombstone
			}
		}
		if state.Inventory == nil {
			state.Inventory = map[string]clusterVMInventory{}
		}
		// The layouts are kept on the owner records below, which the authority replica carries.
		snapshot := inv
		if inv.CloneVMs == nil {
			snapshot.CloneNetworks = state.Inventory[inv.HostID].CloneNetworks
		}
		snapshot.Layouts, snapshot.LayoutHistories, snapshot.LayoutBlocked = nil, nil, nil
		snapshot.SettledDeleted = nil
		for _, id := range state.Inventory[inv.HostID].SettledDeleted {
			if owner, owned := state.VMs[id]; owned && owner.HostID == inv.HostID ||
				!slices.ContainsFunc(snapshot.VMs, func(vm protocol.VMCreateSpec) bool { return vm.ID == id }) {
				continue
			}
			// Collected before the delete the master settled: the report is the stale side.
			stripClusterVMFromInventory(&snapshot, id)
			snapshot.SettledDeleted = append(snapshot.SettledDeleted, id)
		}
		state.Inventory[inv.HostID] = snapshot
		// A host that is no longer part of the cluster is no longer part of its picture. Its row
		// stays in membership for ever, so its snapshot is dropped here instead: otherwise it
		// keeps holding cluster networks and ISOs against removal, and cluster/vms.json grows without
		// bound. Dropping an observation removes no authority; owner records are untouched, and
		// the eject that produced the row already proved the host owned none.
		for host := range state.Inventory {
			member, known := clusterMemberByID(membership, host)
			if !known || !clusterVMInventoryMember(member) {
				delete(state.Inventory, host)
			}
		}
		// The snapshot above is an observation and is always stored; the owner records below are
		// the replicated `vms` section. Keep the peer lock through their commit so a freeze cannot
		// race between checking authority and settling an owner record.
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		peer, peerErr := loadClusterPeer(s)
		if peerErr == nil && peer.Membership.ClusterID == membership.ClusterID && inv.powerFence != vmInventoryPowerFence(peer.Membership, inv.HostID) {
			return nil, errors.New("VM inventory predates the latest host power observation")
		}
		if peerErr != nil || peer.Membership.Valid() != nil || peer.Membership.MasterHostID != s.State.HostID ||
			peer.Membership.ClusterID != membership.ClusterID || peer.Membership.Generation != membership.Generation {
			clearClusterVMStartFailures(&state, inv.HostID)
			if err = saveClusterVMs(s, state); err != nil {
				return nil, err
			}
			return nil, errClusterVMInventoryStale
		}
		if refusal := clusterAuthorityWritable(peer); refusal != nil {
			clearClusterVMStartFailures(&state, inv.HostID)
			if err = saveClusterVMs(s, state); err != nil {
				return nil, err
			}
			return nil, errClusterVMOwnersDeferred
		}
		// Owner records are pruned from this host's own delete tombstones before the seed
		// pass, so a deleted guest stops holding a cluster fence and cluster/vms.json stops growing
		// without bound. The cluster-wide network/ISO dependency check keeps reading the
		// published inventory snapshots, which this never touches.
		pruneClusterVMOwners(&state, inv.HostID)
		// The power stage can change without incrementing membership generation.
		seedErr := seedClusterVMOwners(s, peer.Membership, &state, inv.HostID, masterStorage)
		if seedErr == nil {
			var settleErr error
			settled, settleErr = settleClusterVMRecoveryInventory(&state, inv.HostID, inv.Recoveries)
			if settleErr != nil {
				return nil, settleErr
			}
			recordClusterVMLayouts(s, membership, &state, inv.HostID, inv.Layouts, inv.LayoutHistories, inv.LayoutBlocked)
		}
		recordClusterVMLayoutBlocks(&state, inv.HostID, inv.VMs, inv.LayoutBlocked)
		clearClusterVMStartFailures(&state, inv.HostID)
		// A partial current-generation snapshot is durable evidence, not an execution
		// admission.  Retain it so later ready members can complete the same generation;
		// owner records remain untouched until seedClusterVMOwners succeeds.
		if err = saveClusterVMs(s, state); err != nil {
			return nil, err
		}
		return seedErr, nil
	}()
	if err != nil {
		return err
	}
	// The inventory is saved and its runs are in the history, so the backup pages stop waiting
	// for this host, even when its seed was refused and its snapshot settlements wait for the
	// next one. An inventory deferred while the authority is not writable is not noted; the
	// catch-up bound ends that wait.
	noteMemberInventory(s, inv.HostID)
	for i := range settled {
		evidence := settled[i]
		if confirmErr := confirmClusterVMSnapshotReplica(context.Background(), s, nil, &evidence); confirmErr != nil && !errors.Is(confirmErr, errClusterStorageManifestNotApplicable) {
			return confirmErr
		}
	}
	if seedErr == nil && recoveryVMID != "" {
		if slices.Contains(inv.Deleted, recoveryVMID) {
			clusterVMMu.Lock()
			state, err := loadClusterVMs(s)
			_, exists := state.VMs[recoveryVMID]
			clusterVMMu.Unlock()
			if err != nil || exists {
				return errors.New("deleted VM still has a cluster owner record")
			}
		}
		return confirmClusterStorageManifest(context.Background(), s, recoveryVMID, true)
	}
	return seedErr
}

func clearClusterVMStartFailures(state *clusterVMState, hostID string) {
	if state == nil || state.Inventory == nil {
		return
	}
	inv, ok := state.Inventory[hostID]
	if !ok || len(inv.StartOutcomes) == 0 {
		return
	}
	inv.StartOutcomes = nil
	state.Inventory[hostID] = inv
}

const clusterVMLayoutBlockedRetained = "retained-originals"

// A current owner's explicit safety refusal is authoritative even while other
// members have not yet completed the cluster's base inventory. Only an exact usable
// layout can clear it; absence, optional truncation and stale owners cannot. It drops a layout
// recorded before the refusal; one the owner reported with it stays, for the recovery record alone.
func recordClusterVMLayoutBlocks(state *clusterVMState, owner string, vms []protocol.VMCreateSpec, blocked map[string]string) {
	for id, reason := range blocked {
		record, ok := state.VMs[id]
		if reason != clusterVMLayoutBlockedRetained || !ok || record.LayoutBlocked == reason || record.HostID != owner ||
			!slices.ContainsFunc(vms, func(vm protocol.VMCreateSpec) bool { return reflect.DeepEqual(vm, record.Spec) }) {
			continue
		}
		record.Layout, record.LayoutBlocked = nil, reason
		state.VMs[id] = record
	}
}

// recordClusterVMLayouts keeps owner's reported layout on each of its VM records whose definition it
// was taken from, after the snapshot history the record binds (none for a VM without points): a
// snapshot settled since the layout was taken recorded the heads it left, which a layout taken
// before it would turn back. An unchanged layout leaves the record, and so the signed replica,
// as it is.
func recordClusterVMLayouts(s *Store, membership protocol.ClusterMembership, state *clusterVMState, owner string, layouts map[string]vmhost.MigrationLayout, histories map[string]string, blocked map[string]string) {
	for id, layout := range layouts {
		record, ok := state.VMs[id]
		bound := ""
		if record.SnapshotHistory != nil {
			bound = record.SnapshotHistory.NativeSHA256
		}
		reason, explicit := blocked[id]
		if record.LayoutBlocked != "" && !explicit {
			continue
		}
		if !ok || record.HostID != owner || !reflect.DeepEqual(layout.Spec, record.Spec) || reflect.DeepEqual(record.Layout, &layout) && record.LayoutBlocked == reason ||
			histories[id] != bound || bound == "" && len(record.Snapshots) != 0 ||
			// A store the record names that the owner no longer reports is lost, not "never created".
			record.Layout != nil && record.Layout.NVRAM != "" && layout.NVRAM == "" && layout.Spec.Boot.Firmware == "uefi" {
			continue
		}
		previous := record
		record.Layout, record.LayoutBlocked = &layout, reason
		state.VMs[id] = record
		if clusterVMReplicaFits(s, membership, state.VMs) != nil {
			state.VMs[id] = previous
		}
	}
}

// completeClusterVMReplicaRejoin drops the ACK exclusion only after an excluded member has
// published an accepted current-generation inventory and acknowledged the exact current
// authority replica. The push is deliberately outside the VM and peer locks.
func completeClusterVMReplicaRejoin(ctx context.Context, s *Store, hostID string) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return
	}
	member, ok := clusterMemberByID(membership, hostID)
	if !ok || !member.ReplicaAckExcluded || member.Status != "ready" || hostID == s.State.HostID {
		return
	}
	_ = PushClusterAuthorityReplicas(ctx, s, 20*time.Second)
	_, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return
	}

	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	state, stateErr := loadClusterVMs(s)
	if err != nil || stateErr != nil || peer.Membership.Valid() != nil {
		return
	}
	vmSection, err := json.Marshal(state.VMs)
	if err != nil {
		return
	}
	_, currentDigest, err := buildClusterAuthorityReplicaForMembership(s, peer.Membership, vmSection)
	if err != nil || !clusterReplicaRejoinStillCurrent(peer, membership, digest, currentDigest, state, hostID, s.State.HostID) ||
		!clusterReplicaPostAckMatches(s, hostID, peer.AuthorityGeneration, digest) {
		return
	}
	for i := range peer.Membership.Members {
		if peer.Membership.Members[i].HostID == hostID {
			peer.Membership.Members[i].ReplicaAckExcluded = false
			break
		}
	}
	// This authority-only field is outside membership generation. The changed signed
	// replica content advances AuthorityGeneration on the next push before any new ACK.
	_ = saveClusterPeer(s, peer)
}

func clusterReplicaRejoinStillCurrent(peer clusterPeerState, captured protocol.ClusterMembership, digest, currentDigest string, state clusterVMState, hostID, self string) bool {
	member, ok := clusterMemberByID(peer.Membership, hostID)
	return peer.Membership.Valid() == nil && peer.Membership.MasterHostID == self &&
		reflect.DeepEqual(peer.Membership, captured) && peer.AuthorityDigest == digest && currentDigest == digest &&
		ok && member.ReplicaAckExcluded && member.Status == "ready" &&
		state.Inventory[hostID].HostID == hostID && state.Inventory[hostID].Generation == peer.Membership.Generation
}

// clusterVMInventoryMember includes pending and failed hosts because they may still run guests.
// Ejection requires zero owned VMs. Counting permanent ejected rows would prevent inventory
// from ever proving that a shared VM stopped and can safely restart.
func clusterVMInventoryMember(member protocol.ClusterMember) bool { return member.Status != "ejected" }

// stripClusterVMFromInventory removes one VM's facts from a snapshot. It copies VMs, whose backing
// array a caller may still share; the maps are the snapshot's own.
func stripClusterVMFromInventory(inv *clusterVMInventory, vmID string) {
	inv.VMs = slices.DeleteFunc(slices.Clone(inv.VMs), func(vm protocol.VMCreateSpec) bool { return vm.ID == vmID })
	delete(inv.Observed, vmID)
	delete(inv.DetectedOS, vmID)
}

// dropClusterVMCachedInventory removes a VM the master has just settled as deleted from its host's
// cached inventory and records it in SettledDeleted. Without the first, the next report from any
// host seeds the owner row back from the stale snapshot until that host reports again; without
// the second, a report collected before the delete and ingested after this settlement does the
// same. An ordinary delete cannot leave either window: its owner row is pruned by the very
// report that replaces the snapshot.
func dropClusterVMCachedInventory(state *clusterVMState, hostID, vmID string) {
	inv := state.Inventory[hostID]
	inv.HostID = hostID
	stripClusterVMFromInventory(&inv, vmID)
	if !slices.Contains(inv.SettledDeleted, vmID) {
		inv.SettledDeleted = append(slices.Clone(inv.SettledDeleted), vmID)
	}
	state.Inventory[hostID] = inv
}

// clusterMasterSharedStorage is this master's shared storage registrations, nil when they cannot be
// read. It reads the managed journal and libvirt, so callers take it before any cluster lock: a
// stalled mount must not queue every peer handler behind it. Tests replace it.
var clusterMasterSharedStorage = func(s *Store) map[string]protocol.StorageRegistration {
	applied, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(context.Background())
	if !managedVMChecksReady(checks) {
		return nil
	}
	shared := map[string]protocol.StorageRegistration{}
	for _, storage := range applied.Storage {
		if protocol.IsClusterSharedStorage(storage) {
			shared[storage.ID] = storage
		}
	}
	return shared
}

func seedClusterVMOwners(s *Store, membership protocol.ClusterMembership, state *clusterVMState, observedHost string, masterStorage map[string]protocol.StorageRegistration) error {
	members := map[string]bool{}
	var preservePowerStops bool
	for _, member := range membership.Members {
		if !clusterVMInventoryMember(member) {
			continue
		}
		// A member recorded behind (confirmed powered off in a promotion, or silent past the grace)
		// stays ACK-excluded until it rejoins with a current inventory
		// (completeClusterVMReplicaRejoin). Its owner records stay as the authority replica left
		// them, so it cannot hold the cluster's picture open and nothing concludes its VMs stopped.
		if member.ReplicaAckExcluded && member.Status == "ready" {
			continue
		}
		members[member.HostID] = true
		if power := member.Power; member.HostID == observedHost && member.Maintenance && power != nil && !power.Forced() {
			preservePowerStops = power.Stage == "dispatch" || power.Stage == "waiting" || power.Stage == "uncertain"
		}
		if member.Status != "ready" || state.Inventory[member.HostID].Generation != membership.Generation {
			return fmt.Errorf("%w: host %s (%s) has not reported at generation %d", errClusterVMInventoryIncomplete, member.HostID, member.Status, membership.Generation)
		}
	}
	if masterStorage == nil {
		return errors.New("master storage inventory is unavailable")
	}
	// The master checks what an owner lists as local against its own network records: a VM with
	// a NIC on a private network is never local. It cannot see the owner's disk history.
	networks, networksErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	runningElsewhere := map[string]bool{}
	// The first copy of a VM ID recorded keeps it. Hosts are taken in ID order, so when two report
	// one ID before either is recorded the lower host ID gets it; the other copy is a conflict.
	for _, host := range slices.Sorted(maps.Keys(state.Inventory)) {
		inv := state.Inventory[host]
		if !members[host] {
			continue // A host that left the cluster seeds nothing; its VMs left with it.
		}
		for _, vm := range inv.VMs {
			if vm.ID == "" || vm.ClusterID != s.State.ClusterID || vm.HostID != host || protocol.ValidateVMSpec(vm) != nil {
				return errors.New("invalid VM definition in cluster inventory")
			}
			shared := false
			for _, disk := range vm.Disks {
				if observed, ok := inv.Storage[disk.StorageID]; ok {
					expected, registered := masterStorage[disk.StorageID]
					if !registered || !vmhost.StorageIdentityMatchesExpected(expected.Identity, observed) {
						return errors.New("shared VM inventory storage identity does not match master registration")
					}
					shared = true
				}
			}
			old, exists := state.VMs[vm.ID]
			observed := inv.Observed[vm.ID]
			active := observed == "running" || observed == "paused"
			// A VM that moved to another cluster is no VM of this one, whatever its old host still reports.
			if !exists && crossSiteSourceCopyKept(s, vm.ID) {
				continue
			}
			// A VM being moved is defined on both hosts of the move until the source releases
			// it; the move settles its owner and state, not either host's inventory. After the
			// cutover the target is the owner and reports like any owner, and so does the
			// source of a failed move whose powered-off target still owes its undo.
			if p := old.PendingMigration; exists && p != nil && (host == p.SourceHostID || host == p.TargetHostID) &&
				(host != old.HostID || p.Stage != clusterVMMigrateReleaseSource && p.Stage != clusterVMMigrateAbortTarget) {
				continue
			}
			// A host that reports a VM the cluster records on another host (it ran it while cut off
			// during a move or a master change) holds only that VM: its record keeps the current
			// owner, the replica that host takes refuses its own starts of it, and every other VM
			// still settles. While that copy runs, the owner's observation cannot say the VM is off.
			if exists && old.HostID != host {
				log.Printf("host %s reports VM %s, which the cluster records on host %s; the record is kept", host, vm.ID, old.HostID)
				runningElsewhere[vm.ID] = runningElsewhere[vm.ID] || active
				continue
			}
			if shared && !active && observed != "shut off" {
				return errors.New("shared VM runtime observation is invalid")
			}
			// A local VM's owner edits it without its master (admitLocalClusterVM): the record
			// follows the owner's fresh report, however many revisions it moved, and then its state.
			// Whether the VM is local is the owner's decision, which it reports. The owner already
			// counted a NIC on a network it does not know as private; this master cannot see a
			// member's host-local networks, so it rules out only the private ones it knows.
			local := host == observedHost && slices.Contains(inv.Local, vm.ID) && networksErr == nil && !slices.ContainsFunc(vm.NICs, func(nic protocol.VMNIC) bool {
				return slices.ContainsFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == nic.NetworkID && isPrivateNetwork(n) })
			})
			if exists && local && !shared && old.HostID == host && vm.Revision > old.Spec.Revision && old.PendingUpdate == nil &&
				old.PendingRecovery == nil && old.PendingMigration == nil && old.PendingCrossSite == nil {
				old.Spec, old.Autostart = vm, vm.Autostart
				state.VMs[vm.ID] = old
			}
			if !exists {
				vmState := "defined"
				if active {
					vmState = "running"
				} else if observed == "shut off" {
					vmState = "stopped"
				}
				state.VMs[vm.ID] = clusterVMRecord{ClusterID: s.State.ClusterID, VMID: vm.ID, HostID: host, State: vmState, Autostart: vm.Autostart, Epoch: 1, Spec: vm}
			} else if old.Spec.ID != "" && !reflect.DeepEqual(old.Spec, vm) {
				evidence, proven := inv.Updates[vm.ID]
				if !proven {
					return errors.New("shared VM definition conflicts with durable inventory")
				}
				if err := settleClusterVMInventoryDefinition(&old, host, vm, &evidence); err != nil {
					return err
				}
				state.VMs[vm.ID] = old
			} else if old.PendingUpdate != nil && host == observedHost && abortClusterVMUpdate(&old, host, inv.Aborted[old.PendingUpdate.OperationID]) == nil {
				// The owner proved the reserved update failed unapplied; release the reservation.
				state.VMs[vm.ID] = old
			} else if old.HostID == host && host == observedHost && old.State == "starting" && old.PendingStartOperationID != "" &&
				old.PendingUpdate == nil && old.PendingRecovery == nil {
				if observed == "running" {
					// A fresh observation of the exact owner's currently running guest is
					// sufficient to record its present execution state; it cannot authorize
					// a second start. Shutoff still needs exact terminal failure evidence.
					old.State, old.PendingStartOperationID = "running", ""
					state.VMs[vm.ID] = old
				} else if observed == "shut off" {
					for _, outcome := range inv.StartOutcomes {
						if outcome.VMID == vm.ID && outcome.OperationID == old.PendingStartOperationID && outcome.Status == "failed" {
							old.State, old.PendingStartOperationID = "stopped", ""
							state.VMs[vm.ID] = old
							break
						}
					}
				}
			} else if old.HostID == host && host == observedHost && old.State != "starting" {
				// Only the just-authenticated owner's fresh native observation may
				// reconcile execution state. Replaying another host's cached
				// inventory must never demote or promote this VM.
				switch observed {
				case "running", "paused":
					if old.State != "running" && !(preservePowerStops && old.State == "stopped") {
						old.State = "running"
						state.VMs[vm.ID] = old
					}
				case "shut off":
					if old.State != "stopped" {
						old.State = "stopped"
						state.VMs[vm.ID] = old
					}
				}
			}
			// A local VM's snapshot catalogue is its owner's journal, adopted while the master holds
			// no snapshot, move or release of its own for the VM and the records still fit.
			if snapshots, sent := inv.Snapshots[vm.ID]; sent && local && !shared {
				record := state.VMs[vm.ID]
				if record.HostID == host && record.PendingRecovery == nil && record.PendingSnapshot == nil && record.PendingMigration == nil &&
					record.PendingCrossSite == nil && !reflect.DeepEqual(record.Snapshots, snapshots) {
					previous := state.VMs[vm.ID]
					record.Snapshots = snapshots
					state.VMs[vm.ID] = record
					if err := validateClusterVMSnapshotCatalog(record); err != nil {
						state.VMs[vm.ID] = previous
					} else if err := clusterVMReplicaFits(s, membership, state.VMs); err != nil {
						state.VMs[vm.ID] = previous
						log.Printf("the snapshot catalogue host %s reports for VM %s is not recorded: %v", host, vm.ID, err)
					}
				}
			}
			if detected, ok := inv.DetectedOS[vm.ID]; ok && host == observedHost {
				record := state.VMs[vm.ID]
				if detected.Valid() != nil {
					return errors.New("invalid detected OS inventory")
				}
				if record.DetectedOS == nil || detected.ObservedAt.After(record.DetectedOS.ObservedAt) {
					record.DetectedOS = &detected
					state.VMs[vm.ID] = record
				}
			}
		}
	}
	for id, running := range runningElsewhere {
		if record := state.VMs[id]; running && record.State != "starting" {
			// The owner's start is refused until the other copy stops; its next report settles it.
			record.State = "unknown"
			state.VMs[id] = record
		}
	}
	return nil
}
