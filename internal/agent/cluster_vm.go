// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Cluster VM execution is deliberately a small, master-owned fence: it says which host may run
// one particular guest.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterVMPath = "/api/v1/cluster/vms/"
const clusterVMRecoveryManifestHeader = "X-Nex-VM-Recovery-Manifest"
const clusterVMRecoveryNotApplicable = "not-applicable:"

var (
	ErrSnapshotMetadataNotFound = errors.New("cluster VM snapshot not found")
	ErrSnapshotMetadataConflict = errors.New("a snapshot with that name already exists")
	ErrSnapshotMetadataPending  = errors.New("snapshot details cannot change while a snapshot task for this VM is unfinished")
	errSnapshotMetadataOwner    = errors.New("snapshot metadata update does not match the authenticated VM owner")
)

type clusterVMRecord struct {
	ClusterID         string                  `json:"cluster_id"`
	VMID              string                  `json:"vm_id"`
	HostID            string                  `json:"host_id"`
	CreateOperationID string                  `json:"create_operation_id,omitempty"`
	NICAdmissions     []clusterVMNICAdmission `json:"nic_admissions,omitempty"`
	State             string                  `json:"state"` // defined, starting, running, stopped, unknown; never inferred from time.
	Autostart         bool                    `json:"autostart"`
	Epoch             uint64                  `json:"epoch"`
	// PendingStartOperationID binds the durable starting state to the exact
	// admitted owner command until a fresh native observation settles it.
	PendingStartOperationID string `json:"pending_start_operation_id,omitempty"`
	// Spec is the master-owned inventory copy used to re-adopt a cluster VM after a
	// Controller replacement.  It is written only from a complete, generation
	// matched host inventory or a validated new vm-create request.
	Spec       protocol.VMCreateSpec `json:"spec"`
	DetectedOS *protocol.DetectedOS  `json:"detected_os,omitempty"`
	// PendingUpdate is a master-owned reservation for one exact next revision.
	// The committed Spec never changes until the owner proves the matching local
	// managed journal succeeded; a timeout therefore blocks rather than adopts
	// an arbitrary later inventory report.
	PendingUpdate *clusterVMPendingUpdate `json:"pending_update,omitempty"`
	// PendingRecovery is the master-owned fence for one exact snapshot transition.
	// Native chains and progress stay in the executing Core's managed journal.
	PendingRecovery       *protocol.ClusterVMRecoveryReservation `json:"pending_recovery,omitempty"`
	PendingSnapshotGrowth string                                 `json:"pending_snapshot_growth,omitempty"`
	SnapshotGrowthReplay  map[string]uint64                      `json:"snapshot_growth_replay,omitempty"`
	PendingSnapshot       *protocol.ClusterVMSnapshot            `json:"pending_snapshot,omitempty"`
	// PendingRecoveryResultSpec is the master's independently derived next VM
	// definition for a reserved revert. It exists only until exact settlement.
	PendingRecoveryResultSpec *protocol.VMCreateSpec       `json:"pending_recovery_result_spec,omitempty"`
	Snapshots                 []protocol.ClusterVMSnapshot `json:"snapshots,omitempty"`
	// LastSettledRecovery is one bounded exact replay receipt, like LastAbortedUpdate.
	LastSettledRecovery *protocol.ClusterVMRecoveryEvidence `json:"last_settled_recovery,omitempty"`
	// LastAbortedUpdate is the single bounded replay receipt retained after an
	// exact failed update-abort response was lost.
	LastAbortedUpdate *clusterVMPendingUpdate `json:"last_aborted_update,omitempty"`
	// PendingMigration is the master's record of a move of this VM to another host; HostID
	// changes only at its cutover. LastMigration is the receipt of the last move's outcome.
	PendingMigration *clusterVMPendingMigration `json:"pending_migration,omitempty"`
	LastMigration    *clusterVMMigrationOutcome `json:"last_migration,omitempty"`
	// PendingCrossSite seals the VM while it moves to another cluster; see clusterVMPendingCrossSite.
	PendingCrossSite *clusterVMPendingCrossSite `json:"pending_cross_site,omitempty"`
	// Layout is the owner's last reported disk layout of the VM, kept on the record so the
	// authority replica carries it: a promoted master relocates the VM from it once its owner,
	// even the old master, is confirmed powered off. A settled snapshot transition replaces it
	// with the layout taken after it, or drops it until the owner reports again.
	Layout *vmhost.MigrationLayout `json:"layout,omitempty"`
	// LayoutBlocked is an explicit owner refusal, kept with authority after the
	// owner goes offline. Optional layout omission never clears this safety fact. Layout is then
	// what the recovery record names of the VM, and nothing may move the VM by it.
	LayoutBlocked string `json:"layout_blocked,omitempty"`
	// SnapshotHistory binds the VM's portable snapshot history in the paged cluster authority,
	// written with the catalog it describes; a VM without points has none.
	SnapshotHistory *protocol.ClusterVMSnapshotHistoryBinding `json:"snapshot_history,omitempty"`
	// PendingSnapshotIntent is the paged-authority item holding the owner's intent journal of
	// the pending snapshot operation, so a new owner can resolve it if the owner dies.
	PendingSnapshotIntent string `json:"pending_snapshot_intent,omitempty"`
	// SnapshotSettlement is the operator's recorded outcome of the interrupted snapshot delete
	// PendingRecovery reserves, which the VM's move consumes when it resolves that delete from
	// shared storage. It stays as the replay receipt of its request.
	SnapshotSettlement *clusterVMSnapshotSettlement `json:"snapshot_settlement,omitempty"`
	// ManifestSequence is the sequence of the VM's recovery manifest entry whose digest is
	// ManifestDigest; the master raises it when the entry changes (clusterStorageManifestSequence).
	ManifestSequence uint64 `json:"manifest_sequence,omitempty"`
	ManifestDigest   string `json:"manifest_digest,omitempty"`
	// SourceClusterID is the cluster whose recovery record this VM was recovered from, kept so
	// the lineage of a recovered VM survives; RecoveryStart is the recovery whose operator asked
	// for this VM to be started once recovered, until that start finished. Both replicate with the
	// record, so a promoted master finishes the start.
	SourceClusterID string `json:"source_cluster_id,omitempty"`
	RecoveryStart   string `json:"recovery_start,omitempty"`
	// Evacuation is the master's return obligation while a host evacuation moves this VM off its
	// origin host; it replicates with the record, so a promoted master resumes it.
	Evacuation *clusterVMEvacuation `json:"evacuation,omitempty"`
}

func clusterVMSnapshotUsesResource(vm clusterVMRecord, resource, id string) bool {
	if resource == "storage" && vm.PendingSnapshotGrowth != "" && slices.ContainsFunc(vm.Spec.Disks, func(disk protocol.VMDisk) bool {
		return disk.StorageID == id
	}) {
		return true
	}
	uses := func(deps *protocol.ClusterVMSnapshotDependencies) bool {
		if deps == nil {
			return true
		}
		switch resource {
		case "storage":
			return slices.Contains(deps.StorageIDs, id)
		case "network":
			return slices.Contains(deps.NetworkIDs, id)
		case "media":
			return slices.Contains(deps.MediaIDs, id)
		default:
			return true
		}
	}
	// Settled captures retain storage, not old external attachments. An unresolved
	// operation still reserves its captured provenance until its effects are settled.
	if resource == "storage" || vm.PendingRecovery != nil {
		for _, snapshot := range vm.Snapshots {
			if uses(snapshot.Dependencies) {
				return true
			}
		}
	}
	if vm.PendingSnapshot != nil && uses(vm.PendingSnapshot.Dependencies) {
		return true
	}
	if vm.PendingRecovery != nil {
		deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(vm.Spec)
		if err != nil || uses(&deps) {
			return true
		}
		if vm.PendingRecoveryResultSpec != nil {
			deps, err := protocol.ClusterVMSnapshotDependenciesForSpec(*vm.PendingRecoveryResultSpec)
			if err != nil || uses(&deps) {
				return true
			}
		}
	}
	return false
}

var errClusterVMRecoverySettled = errors.New("snapshot recovery operation is already terminal")

func clusterVMRecoveryDigests(spec protocol.VMCreateSpec) (string, string, error) {
	if err := protocol.ValidateVMSpec(spec); err != nil {
		return "", "", err
	}
	specBytes, err := json.Marshal(spec)
	if err != nil {
		return "", "", err
	}
	diskBytes, err := json.Marshal(spec.Disks)
	if err != nil {
		return "", "", err
	}
	specDigest := sha256.Sum256(specBytes)
	diskDigest := sha256.Sum256(diskBytes)
	return hex.EncodeToString(specDigest[:]), hex.EncodeToString(diskDigest[:]), nil
}

func clusterVMRecoveryReservationFor(record clusterVMRecord, operationID, kind, intentSHA256 string, ownerOperationOrder uint64) (protocol.ClusterVMRecoveryReservation, error) {
	specDigest, diskDigest, err := clusterVMRecoveryDigests(record.Spec)
	if err != nil {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("snapshot recovery VM definition is unavailable")
	}
	reservation := protocol.ClusterVMRecoveryReservation{
		OperationID: operationID, Kind: kind, OwnerOperationOrder: ownerOperationOrder, ClusterID: record.ClusterID, VMID: record.VMID,
		OwnerHostID: record.HostID, Epoch: record.Epoch, SpecRevision: record.Spec.Revision,
		SpecSHA256: specDigest, DiskIdentitySHA256: diskDigest, IntentSHA256: intentSHA256,
	}
	if kind != "snapshot-revert" && kind != "snapshot-delete" {
		if err := reservation.Valid(); err != nil {
			return protocol.ClusterVMRecoveryReservation{}, err
		}
	}
	return reservation, nil
}

func reserveClusterVMRecovery(record *clusterVMRecord, reservation protocol.ClusterVMRecoveryReservation) error {
	if err := reservation.Valid(); err != nil || record == nil || record.ClusterID != reservation.ClusterID ||
		record.VMID != reservation.VMID || record.HostID != reservation.OwnerHostID || record.Epoch != reservation.Epoch ||
		record.Spec.Revision != reservation.SpecRevision {
		return errors.New("snapshot recovery reservation does not match the durable cluster VM owner")
	}
	want, err := clusterVMRecoveryReservationFor(*record, reservation.OperationID, reservation.Kind, reservation.IntentSHA256, reservation.OwnerOperationOrder)
	got := reservation
	got.AdmissionRefusal = ""
	if reservation.Kind == "snapshot-revert" || reservation.Kind == "snapshot-delete" {
		got.TargetSnapshotID = ""
		got.TargetSnapshotSHA256 = ""
		got.ResultSpecSHA256 = ""
	}
	if err != nil || want != got {
		return errors.New("snapshot recovery reservation does not match the durable VM definition")
	}
	if reservation.Kind == "snapshot-revert" {
		if record.PendingSnapshot != nil || record.PendingRecoveryResultSpec == nil ||
			clusterVMResultSpecMatchesReservation(reservation, *record.PendingRecoveryResultSpec) != nil ||
			!clusterVMHasSnapshotDescriptor(record.Snapshots, reservation.TargetSnapshotID, reservation.TargetSnapshotSHA256) {
			return errors.New("snapshot revert reservation does not match its target or derived definition")
		}
	} else if reservation.Kind == "snapshot-delete" {
		if record.PendingSnapshot != nil || record.PendingRecoveryResultSpec != nil ||
			!clusterVMHasSnapshotDescriptor(record.Snapshots, reservation.TargetSnapshotID, reservation.TargetSnapshotSHA256) {
			return errors.New("snapshot delete reservation does not match its target catalog descriptor")
		}
	} else if record.PendingRecoveryResultSpec != nil {
		return errors.New("unexpected pending snapshot revert definition")
	}
	if record.PendingRecovery != nil {
		if *record.PendingRecovery == reservation {
			return nil
		}
		return errors.New("another snapshot recovery operation is pending")
	}
	if record.LastSettledRecovery != nil {
		last := record.LastSettledRecovery.Reservation
		if last.OperationID == reservation.OperationID {
			last.AdmissionRefusal = ""
			if last == got {
				return errClusterVMRecoverySettled
			}
			return errors.New("snapshot recovery operation ID was already used for another intent")
		}
		if last.OwnerHostID == record.HostID && reservation.OwnerOperationOrder != 0 {
			if record.Epoch < last.Epoch {
				return errors.New("snapshot recovery owner epoch moved backwards")
			}
			if reservation.OwnerOperationOrder <= last.OwnerOperationOrder {
				return errors.New("snapshot recovery operation order is stale")
			}
		}
	}
	for _, snapshot := range record.Snapshots {
		if snapshot.ID == reservation.OperationID {
			return errors.New("snapshot operation ID is already in the master catalog")
		}
	}
	if record.PendingUpdate != nil {
		return errors.New("an earlier change to this VM has not finished yet")
	}
	if record.State != "defined" && record.State != "stopped" && record.State != "running" {
		return errors.New("VM execution state is not settled for snapshot recovery")
	}
	record.PendingRecovery = &reservation
	record.LastSettledRecovery = nil
	return nil
}

func clusterVMResultSpecMatchesReservation(reservation protocol.ClusterVMRecoveryReservation, spec protocol.VMCreateSpec) error {
	specSHA, _, err := clusterVMRecoveryDigests(spec)
	if err != nil || reservation.Kind != "snapshot-revert" || spec.ID != reservation.VMID || spec.ClusterID != reservation.ClusterID ||
		spec.HostID != reservation.OwnerHostID || spec.Revision != reservation.SpecRevision+1 || specSHA != reservation.ResultSpecSHA256 {
		return errors.New("snapshot revert result definition does not match its reservation")
	}
	return nil
}

func clusterVMRevertReservationMatchesTarget(reservation protocol.ClusterVMRecoveryReservation, current, captured protocol.VMCreateSpec, target protocol.ClusterVMSnapshot, result protocol.VMCreateSpec) error {
	if reservation.Kind != "snapshot-revert" || reservation.TargetSnapshotID != target.ID || target.VMID != reservation.VMID ||
		!clusterVMHasSnapshotDescriptor([]protocol.ClusterVMSnapshot{target}, reservation.TargetSnapshotID, reservation.TargetSnapshotSHA256) {
		return errors.New("snapshot revert reservation target does not match its descriptor")
	}
	capturedSpecSHA, capturedDiskSHA, err := clusterVMRecoveryDigests(captured)
	dependencies, depErr := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
	if err != nil || depErr != nil || captured.Revision != target.SpecRevision || capturedSpecSHA != target.SpecSHA256 || capturedDiskSHA != target.DiskIdentitySHA256 ||
		target.Dependencies == nil || !reflect.DeepEqual(*target.Dependencies, dependencies) {
		return errors.New("snapshot revert captured VM definition differs from its catalog descriptor")
	}
	if err := protocol.ValidateClusterVMSnapshotRevertResult(captured, current, result); err != nil {
		return err
	}
	return clusterVMResultSpecMatchesReservation(reservation, result)
}

func clusterVMHasSnapshotDescriptor(snapshots []protocol.ClusterVMSnapshot, id, digest string) bool {
	if id == "" || !lowerHexDigest(digest) {
		return false
	}
	for _, snapshot := range snapshots {
		if snapshot.ID != id {
			continue
		}
		actual, err := protocol.ClusterVMSnapshotDescriptorSHA256(snapshot)
		return err == nil && actual == digest
	}
	return false
}

func settleClusterVMRecovery(record *clusterVMRecord, owner string, evidence protocol.ClusterVMRecoveryEvidence) error {
	if err := evidence.Valid(); err != nil || record == nil || evidence.Reservation.OwnerHostID != owner ||
		record.ClusterID != evidence.Reservation.ClusterID || record.VMID != evidence.Reservation.VMID || record.HostID != owner {
		return errors.New("snapshot recovery journal evidence does not match the durable cluster VM owner")
	}
	if record.PendingRecovery == nil {
		if record.LastSettledRecovery != nil && reflect.DeepEqual(*record.LastSettledRecovery, evidence) {
			return nil
		}
		return errors.New("snapshot recovery journal evidence has no matching reservation")
	}
	if *record.PendingRecovery != evidence.Reservation {
		return errors.New("snapshot recovery journal evidence does not match the pending intent")
	}
	var revertedSpec *protocol.VMCreateSpec
	if evidence.Reservation.Kind == "snapshot-create" {
		if evidence.Outcome == "completed" {
			var dependencies *protocol.ClusterVMSnapshotDependencies
			if record.PendingSnapshot != nil && record.PendingSnapshot.Dependencies != nil {
				derived, dependencyErr := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
				if dependencyErr != nil {
					return errors.New("snapshot VM resource dependencies are invalid")
				}
				dependencies = &derived
			}
			if record.PendingSnapshot == nil || evidence.Snapshot == nil || evidence.Snapshot.VMID != record.VMID ||
				evidence.Snapshot.ID != record.PendingSnapshot.ID || evidence.Snapshot.Name != record.PendingSnapshot.Name ||
				evidence.Snapshot.Description != record.PendingSnapshot.Description || !evidence.Snapshot.CreatedAt.Equal(record.PendingSnapshot.CreatedAt) ||
				evidence.Snapshot.SpecRevision != record.PendingSnapshot.SpecRevision || evidence.Snapshot.SpecSHA256 != record.PendingSnapshot.SpecSHA256 ||
				evidence.Snapshot.DiskIdentitySHA256 != record.PendingSnapshot.DiskIdentitySHA256 ||
				!reflect.DeepEqual(record.PendingSnapshot.Dependencies, dependencies) || !reflect.DeepEqual(evidence.Snapshot.Dependencies, dependencies) {
				return errors.New("snapshot catalog descriptor does not match the durable reservation")
			}
			if len(record.Snapshots) >= clusterVMSnapshotLimit || clusterVMSnapshotNameExists(record.Snapshots, evidence.Snapshot.Name) {
				return errors.New("snapshot catalog is full or name is already in use")
			}
			record.Snapshots = append(record.Snapshots, *evidence.Snapshot)
		} else if evidence.Outcome != "failed-before-effects" || record.PendingSnapshot == nil {
			return errors.New("snapshot failure evidence does not match a pending create")
		}
		record.PendingSnapshot = nil
	} else if evidence.Reservation.Kind == "snapshot-revert" {
		reservation := evidence.Reservation
		if record.PendingSnapshot != nil || !clusterVMHasSnapshotDescriptor(record.Snapshots, reservation.TargetSnapshotID, reservation.TargetSnapshotSHA256) {
			return errors.New("snapshot revert target differs from the current master catalog")
		}
		if evidence.Outcome == "completed" {
			if record.PendingRecoveryResultSpec == nil || evidence.ResultSpec == nil ||
				!reflect.DeepEqual(*evidence.ResultSpec, *record.PendingRecoveryResultSpec) ||
				clusterVMResultSpecMatchesReservation(reservation, *evidence.ResultSpec) != nil {
				return errors.New("snapshot revert result differs from the master's reserved VM definition")
			}
			revertedSpec = evidence.ResultSpec
		} else if evidence.Outcome != "failed-before-effects" || evidence.ResultSpec != nil {
			return errors.New("snapshot revert failure evidence is invalid")
		}
		record.PendingRecoveryResultSpec = nil
	} else if evidence.Reservation.Kind == "snapshot-delete" {
		reservation := evidence.Reservation
		if record.PendingSnapshot != nil || record.PendingRecoveryResultSpec != nil ||
			!clusterVMHasSnapshotDescriptor(record.Snapshots, reservation.TargetSnapshotID, reservation.TargetSnapshotSHA256) {
			return errors.New("snapshot delete target differs from the current master catalog")
		}
		if evidence.Outcome == "completed" {
			if evidence.Snapshot != nil || evidence.ResultSpec != nil {
				return errors.New("snapshot delete evidence must not carry catalog or VM definition payloads")
			}
			next := make([]protocol.ClusterVMSnapshot, 0, len(record.Snapshots)-1)
			for _, snapshot := range record.Snapshots {
				if snapshot.ID == reservation.TargetSnapshotID {
					continue
				}
				next = append(next, snapshot)
			}
			record.Snapshots = next
		} else if evidence.Outcome != "failed-before-effects" || evidence.Snapshot != nil || evidence.ResultSpec != nil {
			return errors.New("snapshot delete failure evidence is invalid")
		}
	} else if record.PendingRecoveryResultSpec != nil {
		return errors.New("unexpected pending snapshot revert definition")
	}
	want, err := clusterVMRecoveryReservationFor(*record, evidence.Reservation.OperationID, evidence.Reservation.Kind, evidence.Reservation.IntentSHA256, evidence.Reservation.OwnerOperationOrder)
	got := evidence.Reservation
	got.AdmissionRefusal = ""
	got.TargetSnapshotID = ""
	got.TargetSnapshotSHA256 = ""
	got.ResultSpecSHA256 = ""
	if err != nil || want != got {
		return errors.New("snapshot recovery journal evidence does not match the current VM definition")
	}
	if evidence.Outcome == "completed" {
		// The disk heads moved: the layout and history the record held describe the VM before
		// this transition. The settlement that carries the owner's new ones records them.
		record.Layout, record.SnapshotHistory = nil, nil
	}
	if revertedSpec != nil {
		record.Spec = *revertedSpec
		record.Autostart = revertedSpec.Autostart
	}
	record.LastSettledRecovery = &evidence
	record.PendingRecovery = nil
	record.PendingSnapshotIntent = ""
	return nil
}

const clusterVMSnapshotLimit = 32

func clusterVMSnapshotNameExists(snapshots []protocol.ClusterVMSnapshot, name string) bool {
	for _, snapshot := range snapshots {
		if strings.EqualFold(snapshot.Name, name) {
			return true
		}
	}
	return false
}

func reserveClusterVMSnapshotPeer(ctx context.Context, s *Store, membership protocol.ClusterMembership, request clusterVMRequest, label string) (protocol.ClusterVMRecoveryReservation, error) {
	return reserveClusterVMSnapshotWithHealing(ctx, s, request, func(ctx context.Context) (protocol.ClusterVMRecoveryReservation, error) {
		if membership.MasterHostID == s.State.HostID {
			if err := requireClusterVMAuthorityWritable(s, request.Action, false); err != nil {
				return protocol.ClusterVMRecoveryReservation{}, err
			}
			if err := admitClusterVMSnapshotHistory(s, request); err != nil {
				return protocol.ClusterVMRecoveryReservation{}, err
			}
			masterRepos, err := clusterStorageManifestMasterRepos(s)
			if err != nil {
				return protocol.ClusterVMRecoveryReservation{}, reservationUnconfirmed{err}
			}
			clusterVMMu.Lock()
			if err := requireClusterVMAuthorityWritable(s, request.Action, false); err != nil {
				clusterVMMu.Unlock()
				return protocol.ClusterVMRecoveryReservation{}, err
			}
			ack, err := reserveClusterVMSnapshotWithReposLocked(s, s.State.HostID, request, masterRepos)
			clusterVMMu.Unlock()
			if err != nil {
				return protocol.ClusterVMRecoveryReservation{}, err
			}
			if !validClusterVMSnapshotReservationAck(ack, request, s.State.ClusterID, s.State.HostID) {
				return protocol.ClusterVMRecoveryReservation{}, errors.New("cluster master did not confirm " + label + " reservation")
			}
			if err := confirmClusterVMSnapshotReplica(ctx, s, &ack, nil); err != nil && !errors.Is(err, errClusterStorageManifestNotApplicable) {
				return protocol.ClusterVMRecoveryReservation{}, reservationUnconfirmed{err}
			}
			return *ack.SnapshotReservation, nil
		}
		master, err := ClusterMasterURL(s)
		if err != nil {
			return protocol.ClusterVMRecoveryReservation{}, err
		}
		client, err := ClusterPeerClient(s, master)
		if err != nil {
			return protocol.ClusterVMRecoveryReservation{}, err
		}
		defer client.CloseIdleConnections()
		body, err := json.Marshal(request)
		if err != nil || len(body) > clusterVMSnapshotHistoryRequestLimit {
			return protocol.ClusterVMRecoveryReservation{}, errors.New(label + " reservation exceeds the bounded peer request size")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+request.VMID, strings.NewReader(string(body)))
		if err != nil {
			return protocol.ClusterVMRecoveryReservation{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		response, err := client.Do(req)
		if err != nil {
			return protocol.ClusterVMRecoveryReservation{}, reservationUnconfirmed{err}
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return protocol.ClusterVMRecoveryReservation{}, snapshotReservationRefusal(response, "cluster master refused "+label+" reservation")
		}
		var ack clusterVMRequest
		if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&ack) != nil || !validClusterVMSnapshotReservationAck(ack, request, s.State.ClusterID, s.State.HostID) {
			return protocol.ClusterVMRecoveryReservation{}, reservationUnconfirmed{errors.New("cluster master did not return an exact " + label + " reservation acknowledgement")}
		}
		if err := clusterVMSnapshotReservationReceipt(response, request.VMID); err != nil {
			return protocol.ClusterVMRecoveryReservation{}, reservationUnconfirmed{err}
		}
		return *ack.SnapshotReservation, nil
	})
}

func ReserveClusterVMSnapshot(ctx context.Context, s *Store, command protocol.Command, ownerOperationOrder uint64, intentSHA256 string, createdAt time.Time, intentJournal []byte) (protocol.ClusterVMRecoveryReservation, error) {
	if command.Kind != "snapshot-create" || command.VM == nil || command.Snapshot == nil ||
		!protocol.ValidSnapshotOperationID(command.OperationID) || command.Snapshot.Valid() != nil ||
		!lowerHexDigest(intentSHA256) || createdAt.IsZero() || ownerOperationOrder == 0 || protocol.ValidateVMSpec(*command.VM) != nil {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("invalid stopped VM snapshot request")
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("could not read the cluster's snapshot records")
	}
	request := clusterVMRequest{
		VMID: command.VM.ID, Action: "snapshot-reserve", OperationID: command.OperationID,
		VM: command.VM, Snapshot: command.Snapshot, SnapshotCreatedAt: createdAt.UTC(), IntentSHA256: intentSHA256, OwnerOperationOrder: ownerOperationOrder,
		IntentJournal: intentJournal,
	}
	return reserveClusterVMSnapshotPeer(ctx, s, membership, request, "snapshot")
}

// The master must confirm the reservation's intent on the LUN, or explicitly say no manifest keeps
// this VM.
func clusterVMSnapshotReservationReceipt(response *http.Response, vmID string) error {
	if !clusterVMRecoveryReceipted(response, vmID) {
		return errors.New("cluster master did not confirm the snapshot recovery manifest")
	}
	return nil
}

// clusterVMRecoveryReceipted reports whether the master confirmed vmID's recovery manifest, or
// that no manifest keeps the VM.
func clusterVMRecoveryReceipted(response *http.Response, vmID string) bool {
	receipt := response.Header.Get(clusterVMRecoveryManifestHeader)
	return receipt == vmID || receipt == clusterVMRecoveryNotApplicable+vmID
}

// ReserveClusterVMSnapshotRevert reserves an exact catalog target and the master's
// derived resulting VM definition before the owner applies native revert effects. The owner's
// intent journal travels with the reservation, as a create's does.
func ReserveClusterVMSnapshotRevert(ctx context.Context, s *Store, command protocol.Command, ownerOperationOrder uint64, intentSHA256 string, capturedSpec protocol.VMCreateSpec, intentJournal []byte) (protocol.ClusterVMRecoveryReservation, error) {
	if command.Kind != "snapshot-revert" || command.VM == nil || command.Snapshot == nil || command.Snapshot.ValidFor(command.Kind) != nil ||
		!protocol.ValidSnapshotOperationID(command.OperationID) || command.OperationID == command.Snapshot.SnapshotID || !lowerHexDigest(intentSHA256) || ownerOperationOrder == 0 ||
		protocol.ValidateVMSpec(*command.VM) != nil || protocol.ValidateVMSpec(capturedSpec) != nil ||
		capturedSpec.ID != command.VM.ID || capturedSpec.ClusterID != command.VM.ClusterID {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("invalid stopped VM snapshot revert request")
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("could not read the cluster's snapshot records")
	}
	// A revert needs a stopped guest. A graceful shutdown returns before the guest is off, so
	// the master may still record it running until the owner's stopped pass, up to a minute
	// later; report the stop the owner sees first.
	reportClusterVMStopped(ctx, s, command.VM.ID)
	request := clusterVMRequest{
		VMID: command.VM.ID, Action: "snapshot-reserve", RecoveryKind: "snapshot-revert", OperationID: command.OperationID,
		VM: command.VM, Snapshot: command.Snapshot, CapturedSpec: &capturedSpec, IntentSHA256: intentSHA256, OwnerOperationOrder: ownerOperationOrder,
		IntentJournal: intentJournal,
	}
	return reserveClusterVMSnapshotPeer(ctx, s, membership, request, "snapshot revert")
}

// ReserveClusterVMSnapshotDelete reserves an exact catalog target before the owner
// applies native delete effects, whether the guest is shut off or running. It does not change the
// VM definition. The owner's intent journal travels with the reservation, as a create's does.
func ReserveClusterVMSnapshotDelete(ctx context.Context, s *Store, command protocol.Command, ownerOperationOrder uint64, intentSHA256 string, intentJournal []byte) (protocol.ClusterVMRecoveryReservation, error) {
	if command.Kind != "snapshot-delete" || command.VM == nil || command.Snapshot == nil || command.Snapshot.ValidFor(command.Kind) != nil ||
		!protocol.ValidSnapshotOperationID(command.OperationID) || command.OperationID == command.Snapshot.SnapshotID || !lowerHexDigest(intentSHA256) || ownerOperationOrder == 0 ||
		protocol.ValidateVMSpec(*command.VM) != nil {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("invalid VM snapshot delete request")
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("could not read the cluster's snapshot records")
	}
	request := clusterVMRequest{
		VMID: command.VM.ID, Action: "snapshot-reserve", RecoveryKind: "snapshot-delete", OperationID: command.OperationID,
		VM: command.VM, Snapshot: command.Snapshot, IntentSHA256: intentSHA256, OwnerOperationOrder: ownerOperationOrder,
		IntentJournal: intentJournal,
	}
	return reserveClusterVMSnapshotPeer(ctx, s, membership, request, "snapshot delete")
}

func isSnapshotManifestUnsettledError(err error) bool {
	return err != nil && (errors.Is(err, errClusterStorageManifestUnsettled) || strings.Contains(err.Error(), errClusterStorageManifestUnsettled.Error()))
}

// reserveClusterVMSnapshotWithHealing resolves the layout/snapshot-reservation deadlock:
// when the master reports the VM's recovery manifest entry is unsettled (for example because
// its disk layout was not recorded yet), this refreshes VM inventory once (using InventoryLayout,
// which skips pre-reservation local-intent journals) and retries. If an already-saved reservation
// still cannot form a recovery manifest entry and this host proves the operation never left
// local-intent, it cancels that unconfirmed reservation on the master so the VM is not deadlocked.
func reserveClusterVMSnapshotWithHealing(ctx context.Context, s *Store, request clusterVMRequest, attempt func(context.Context) (protocol.ClusterVMRecoveryReservation, error)) (protocol.ClusterVMRecoveryReservation, error) {
	res, err := attempt(ctx)
	if !isSnapshotManifestUnsettledError(err) {
		return res, err
	}
	if PublishClusterVMInventory(ctx, s) == nil {
		retry, retryErr := attempt(ctx)
		if retryErr == nil {
			return retry, nil
		}
		// A failed retry cannot disprove a reservation already saved by the master.
		if errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) && !errors.Is(retryErr, vmhost.ErrSnapshotReservationUnconfirmed) {
			return protocol.ClusterVMRecoveryReservation{}, reservationUnconfirmed{retryErr}
		}
		err = retryErr
	}
	if !isSnapshotManifestUnsettledError(err) || !errors.Is(err, vmhost.ErrSnapshotReservationUnconfirmed) {
		return protocol.ClusterVMRecoveryReservation{}, err
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	pre, ok, preErr := engine.PreReservationSnapshot(request.VMID)
	if preErr != nil || !ok || pre.OperationID != request.OperationID || pre.Stage != "local-intent" || pre.IntentSHA256 != request.IntentSHA256 {
		return protocol.ClusterVMRecoveryReservation{}, err
	}
	if cancelErr := CancelUnconfirmedClusterVMSnapshot(ctx, s, request.VMID, pre.OperationID, pre.Kind, pre.IntentSHA256, request.OwnerOperationOrder, pre.JournalSHA256); cancelErr != nil {
		return protocol.ClusterVMRecoveryReservation{}, err
	}
	var unconfirmed reservationUnconfirmed
	if errors.As(err, &unconfirmed) {
		return protocol.ClusterVMRecoveryReservation{}, unconfirmed.error
	}
	return protocol.ClusterVMRecoveryReservation{}, errors.New(err.Error())
}

func validateUnconfirmedSnapshotCancelRequest(req clusterVMRequest) error {
	if !uuidLike(req.VMID) || !protocol.ValidSnapshotOperationID(req.OperationID) ||
		(req.RecoveryKind != "snapshot-create" && req.RecoveryKind != "snapshot-revert" && req.RecoveryKind != "snapshot-delete") ||
		!lowerHexDigest(req.IntentSHA256) || !lowerHexDigest(req.JournalSHA256) {
		return errors.New("invalid unconfirmed snapshot cancellation request")
	}
	return nil
}

func pendingMatchesUnconfirmedCancel(pending protocol.ClusterVMRecoveryReservation, req clusterVMRequest) error {
	if pending.OperationID != req.OperationID || pending.Kind != req.RecoveryKind || pending.IntentSHA256 != req.IntentSHA256 ||
		(req.OwnerOperationOrder != 0 && pending.OwnerOperationOrder != req.OwnerOperationOrder) {
		return errors.New("pending snapshot reservation does not match the local intent")
	}
	return nil
}

func matchingCancelledRecovery(record clusterVMRecord, clusterID, owner string, req clusterVMRequest) *protocol.ClusterVMRecoveryEvidence {
	last := record.LastSettledRecovery
	if last == nil || last.Outcome != "failed-before-effects" ||
		last.Reservation.ClusterID != clusterID || last.Reservation.VMID != req.VMID || last.Reservation.OwnerHostID != owner ||
		last.Reservation.OperationID != req.OperationID || last.Reservation.Kind != req.RecoveryKind ||
		last.Reservation.IntentSHA256 != req.IntentSHA256 ||
		(req.OwnerOperationOrder != 0 && last.Reservation.OwnerOperationOrder != req.OwnerOperationOrder) {
		return nil
	}
	cp := *last
	return &cp
}

func loadCancelAuthorityLocked(s *Store, owner string, member *protocol.ClusterMember, expectedGen uint64, req clusterVMRequest) (clusterPeerState, clusterVMState, clusterVMRecord, error) {
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.ClusterID != s.State.ClusterID || peer.Membership.MasterHostID != s.State.HostID {
		return clusterPeerState{}, clusterVMState{}, clusterVMRecord{}, errors.New("cluster snapshot authority changed before cancellation")
	}
	if expectedGen != 0 && peer.Membership.Generation != expectedGen {
		return clusterPeerState{}, clusterVMState{}, clusterVMRecord{}, errors.New("cluster snapshot authority changed before cancellation")
	}
	if member != nil && !clusterPeerMemberCurrent(peer.Membership, *member) {
		return clusterPeerState{}, clusterVMState{}, clusterVMRecord{}, errors.New("VM recovery owner is no longer a current cluster member")
	}
	if err := clusterAuthorityWritable(peer); err != nil {
		return clusterPeerState{}, clusterVMState{}, clusterVMRecord{}, err
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return clusterPeerState{}, clusterVMState{}, clusterVMRecord{}, err
	}
	record, ok := state.VMs[req.VMID]
	if !ok || record.ClusterID != peer.Membership.ClusterID || record.HostID != owner {
		return clusterPeerState{}, clusterVMState{}, clusterVMRecord{}, errors.New("snapshot cancellation does not match the authenticated VM owner")
	}
	if snapshotGrowthBlocksVMAction(record, req.Action) {
		return clusterPeerState{}, clusterVMState{}, clusterVMRecord{}, errVMSnapshotGrowthPending
	}
	return peer, state, record, nil
}

// cancelUnconfirmedClusterVMSnapshotMaster validates authority and ownership before touching any
// recovery manifest, then holds runtime.work across the unsettled-manifest check and the
// cluster/vms.json settlement so no concurrent manifest pass can write PendingOperation in between.
// Lock order: runtime.work -> clusterBackupAuthorityMu -> clusterVMMu -> clusterPeerMu.
func cancelUnconfirmedClusterVMSnapshotMaster(ctx context.Context, s *Store, owner string, member *protocol.ClusterMember, expectedGen uint64, req clusterVMRequest) (uint64, *protocol.ClusterVMRecoveryEvidence, error) {
	if err := validateUnconfirmedSnapshotCancelRequest(req); err != nil {
		return 0, nil, err
	}
	// Preflight authority, owner and pending state before taking runtime.work or reading manifests.
	epoch, settledEv, needCancel, err := func() (uint64, *protocol.ClusterVMRecoveryEvidence, bool, error) {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		peer, _, record, err := loadCancelAuthorityLocked(s, owner, member, expectedGen, req)
		if err != nil {
			return 0, nil, false, err
		}
		if record.PendingRecovery == nil {
			return record.Epoch, matchingCancelledRecovery(record, peer.Membership.ClusterID, owner, req), false, nil
		}
		if err := pendingMatchesUnconfirmedCancel(*record.PendingRecovery, req); err != nil {
			return 0, nil, false, err
		}
		return record.Epoch, nil, true, nil
	}()
	if err != nil || !needCancel {
		return epoch, settledEv, err
	}

	masterRepos, err := clusterStorageManifestMasterRepos(s)
	if err != nil {
		return 0, nil, err
	}
	runtime := clusterStorageManifestRuntimeFor(s)
	runtime.work.Lock()
	defer runtime.work.Unlock()

	var checkedSet []protocol.StorageRegistration
	epoch, settledEv, checkedSet, err = func() (uint64, *protocol.ClusterVMRecoveryEvidence, []protocol.StorageRegistration, error) {
		clusterBackupAuthorityMu.Lock()
		defer clusterBackupAuthorityMu.Unlock()
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		peer, state, record, err := loadCancelAuthorityLocked(s, owner, member, expectedGen, req)
		if err != nil {
			return 0, nil, nil, err
		}
		if record.PendingRecovery != nil {
			if err := pendingMatchesUnconfirmedCancel(*record.PendingRecovery, req); err != nil {
				return 0, nil, nil, err
			}
			repos := clusterRecoveryReposOn(record.HostID, clusterStorageManifestReposFor(s, peer.Membership, state, masterRepos))
			set := clusterVMRecordedRepositories(record, repos)
			if len(set) > 0 {
				if _, entryErr := clusterStorageManifestEntryReason(s, record, set, peer.Membership.Members, state.Inventory[record.HostID].Machine); entryErr != nil {
					return 0, nil, set, nil
				}
			}
		}
		ev, settled, err := cancelClusterVMSnapshotLocked(s, &state, peer.Membership, owner, req)
		if err != nil {
			return 0, nil, nil, err
		}
		if !settled {
			return record.Epoch, nil, nil, nil
		}
		return state.VMs[req.VMID].Epoch, &ev, nil, nil
	}()
	if err != nil || len(checkedSet) == 0 {
		return epoch, settledEv, err
	}

	if err := clusterStorageManifestLacksPendingOpLocked(ctx, s, runtime, req.VMID, req.OperationID, checkedSet); err != nil {
		return 0, nil, err
	}

	return func() (uint64, *protocol.ClusterVMRecoveryEvidence, error) {
		clusterBackupAuthorityMu.Lock()
		defer clusterBackupAuthorityMu.Unlock()
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		peer, state, record, err := loadCancelAuthorityLocked(s, owner, member, expectedGen, req)
		if err != nil {
			return 0, nil, err
		}
		if record.PendingRecovery != nil {
			repos := clusterRecoveryReposOn(record.HostID, clusterStorageManifestReposFor(s, peer.Membership, state, masterRepos))
			currentSet := clusterVMRecordedRepositories(record, repos)
			for _, repo := range currentSet {
				key := clusterRecoveryKey(repo)
				if !slices.ContainsFunc(checkedSet, func(r protocol.StorageRegistration) bool { return clusterRecoveryKey(r) == key }) {
					return 0, nil, errors.New("VM recovery repositories changed before cancellation")
				}
			}
		}
		ev, settled, err := cancelClusterVMSnapshotLocked(s, &state, peer.Membership, owner, req)
		if err != nil {
			return 0, nil, err
		}
		if !settled {
			return record.Epoch, nil, nil
		}
		return state.VMs[req.VMID].Epoch, &ev, nil
	}()
}

// CancelUnconfirmedClusterVMSnapshot releases a master PendingRecovery reservation for a snapshot
// operation that this owner host proves never left local-intent (zero native effects). It settles
// the reservation as failed-before-effects, replicates the settlement, and verifies no repository
// manifest retains that pending operation.
func CancelUnconfirmedClusterVMSnapshot(ctx context.Context, s *Store, vmID, operationID, kind, intentSHA256 string, ownerOperationOrder uint64, journalSHA256 string) error {
	request := clusterVMRequest{
		VMID: vmID, Action: "snapshot-cancel-unconfirmed", RecoveryKind: kind, OperationID: operationID,
		IntentSHA256: intentSHA256, OwnerOperationOrder: ownerOperationOrder, JournalSHA256: journalSHA256,
	}
	if err := validateUnconfirmedSnapshotCancelRequest(request); err != nil {
		return err
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return errors.New("could not read the cluster's snapshot records")
	}
	if membership.MasterHostID == s.State.HostID {
		_, evidence, err := cancelUnconfirmedClusterVMSnapshotMaster(ctx, s, s.State.HostID, nil, membership.Generation, request)
		if err != nil || evidence == nil {
			return err
		}
		return confirmClusterVMSnapshotCancelReplica(ctx, s, *evidence)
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
	body, err := json.Marshal(request)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+vmID, strings.NewReader(string(body)))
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
		return errors.New(clusterMasterRefusal(resp, "cluster master refused snapshot cancellation"))
	}
	var ack clusterVMRequest
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&ack) != nil || ack.VMID != vmID || ack.Action != "snapshot-cancel-unconfirmed" || !ack.SnapshotSettled {
		return errors.New("cluster master did not acknowledge snapshot cancellation")
	}
	return nil
}

func cancelClusterVMSnapshotLocked(s *Store, state *clusterVMState, membership protocol.ClusterMembership, owner string, req clusterVMRequest) (protocol.ClusterVMRecoveryEvidence, bool, error) {
	if err := validateUnconfirmedSnapshotCancelRequest(req); err != nil {
		return protocol.ClusterVMRecoveryEvidence{}, false, err
	}
	record, ok := state.VMs[req.VMID]
	if !ok || record.ClusterID != membership.ClusterID || record.HostID != owner {
		return protocol.ClusterVMRecoveryEvidence{}, false, errors.New("snapshot cancellation does not match the authenticated VM owner")
	}
	if record.PendingRecovery == nil {
		if last := matchingCancelledRecovery(record, membership.ClusterID, owner, req); last != nil {
			return *last, true, nil
		}
		return protocol.ClusterVMRecoveryEvidence{}, false, nil
	}
	pending := *record.PendingRecovery
	if err := pendingMatchesUnconfirmedCancel(pending, req); err != nil {
		return protocol.ClusterVMRecoveryEvidence{}, false, err
	}
	evidence := protocol.ClusterVMRecoveryEvidence{
		Reservation:   pending,
		Outcome:       "failed-before-effects",
		JournalSHA256: req.JournalSHA256,
	}
	if err := settleClusterVMSnapshotStateLocked(s, state, membership, owner, evidence, nil, nil); err != nil {
		return protocol.ClusterVMRecoveryEvidence{}, false, err
	}
	return evidence, true, nil
}

// abortPreReservationSnapshotForDelete cancels an unfinished preflight or local-intent snapshot
// for vmID before vm-delete completes. It verifies the VM is stopped and, because no master
// reservation was persisted on the owner and zero native snapshot effects exist, cancels any
// unconfirmed reservation on the master (when needed) and removes the local intent.
func abortPreReservationSnapshotForDelete(ctx context.Context, s *Store, vmID string) error {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	pre, ok, err := engine.PreReservationSnapshot(vmID)
	if err != nil || !ok {
		return err
	}
	err = engine.AbortPreReservationSnapshot(ctx, vmID, pre.OperationID, func(intent vmhost.PreReservationSnapshotInfo) error {
		state, err := vmhost.ManagedVMState(ctx, vmID)
		if err != nil {
			return errors.New("VM not found or its state cannot be established on this host")
		}
		if state != "shut off" {
			return errors.New("stop the VM before deleting it; observed state is " + state)
		}
		if intent.Stage == "local-intent" {
			local, localErr := localClusterVMSnapshotRecord(ctx, s, vmID)
			if localErr != nil {
				return localErr
			}
			if local == nil {
				if err := CancelUnconfirmedClusterVMSnapshot(ctx, s, vmID, intent.OperationID, intent.Kind, intent.IntentSHA256, 0, intent.JournalSHA256); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	cancelBackupSnapshotOp(s, vmID, pre.OperationID, "cancelled because the VM is being deleted")
	return nil
}

func lowerHexDigest(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validClusterVMSnapshotReservationAck(ack, request clusterVMRequest, clusterID, owner string) bool {
	if ack.VMID != request.VMID || ack.Action != "snapshot-reserve" || ack.OperationID != request.OperationID ||
		ack.RecoveryKind != request.RecoveryKind || !reflect.DeepEqual(ack.Snapshot, request.Snapshot) ||
		!reflect.DeepEqual(ack.CapturedSpec, request.CapturedSpec) ||
		!ack.SnapshotCreatedAt.Equal(request.SnapshotCreatedAt) || ack.SnapshotReservation == nil {
		return false
	}
	reservation := *ack.SnapshotReservation
	kind := request.RecoveryKind
	if kind == "" {
		kind = "snapshot-create"
	}
	if reservation.Valid() != nil || reservation.OperationID != request.OperationID || reservation.Kind != kind || reservation.OwnerOperationOrder != request.OwnerOperationOrder ||
		reservation.ClusterID != clusterID || reservation.VMID != request.VMID || reservation.OwnerHostID != owner || reservation.IntentSHA256 != request.IntentSHA256 {
		return false
	}
	if ack.SnapshotAccepted != (reservation.AdmissionRefusal == "") {
		return false
	}
	if request.VM == nil || reservation.SpecRevision != request.VM.Revision || !clusterVMRecoverySpecMatches(reservation, *request.VM) {
		return false
	}
	if kind == "snapshot-revert" {
		if request.Snapshot == nil || request.Snapshot.ValidFor(kind) != nil || request.CapturedSpec == nil ||
			reservation.TargetSnapshotID != request.Snapshot.SnapshotID {
			return false
		}
		var result protocol.VMCreateSpec
		if len(request.IntentJournal) != 0 {
			var intent struct {
				Revert *struct {
					ResultSpec protocol.VMCreateSpec `json:"result_spec"`
				} `json:"snapshot_revert"`
			}
			if json.Unmarshal(request.IntentJournal, &intent) != nil || intent.Revert == nil {
				return false
			}
			result = intent.Revert.ResultSpec
		} else {
			var err error
			result, err = protocol.ClusterVMSnapshotRevertSpec(*request.CapturedSpec, *request.VM)
			if err != nil {
				return false
			}
		}
		return clusterVMRevertReservationMatchesTarget(reservation, *request.VM, *request.CapturedSpec, *request.Snapshot.Target, result) == nil
	}
	if kind == "snapshot-delete" {
		if request.Snapshot == nil || request.Snapshot.ValidFor(kind) != nil || request.CapturedSpec != nil ||
			reservation.TargetSnapshotID != request.Snapshot.SnapshotID || reservation.ResultSpecSHA256 != "" {
			return false
		}
		targetDigest, err := protocol.ClusterVMSnapshotDescriptorSHA256(*request.Snapshot.Target)
		return err == nil && reservation.TargetSnapshotSHA256 == targetDigest
	}
	return request.RecoveryKind == "" && request.Snapshot != nil && request.Snapshot.ValidFor(kind) == nil
}

func clusterVMRecoverySpecMatches(reservation protocol.ClusterVMRecoveryReservation, spec protocol.VMCreateSpec) bool {
	specSHA, diskSHA, err := clusterVMRecoveryDigests(spec)
	return err == nil && reservation.SpecSHA256 == specSHA && reservation.DiskIdentitySHA256 == diskSHA
}

func reserveClusterVMSnapshotWithReposLocked(s *Store, owner string, req clusterVMRequest, masterRepos []protocol.StorageRegistration) (clusterVMRequest, error) {
	if req.RecoveryKind == "snapshot-revert" {
		return reserveClusterVMSnapshotRevertLocked(s, owner, req, masterRepos)
	}
	if req.RecoveryKind == "snapshot-delete" {
		return reserveClusterVMSnapshotDeleteLocked(s, owner, req, masterRepos)
	}
	if req.Action != "snapshot-reserve" || req.RecoveryKind != "" || req.CapturedSpec != nil || req.VM == nil || req.Snapshot == nil || req.Snapshot.Valid() != nil ||
		!protocol.ValidSnapshotOperationID(req.OperationID) || !lowerHexDigest(req.IntentSHA256) || req.SnapshotCreatedAt.IsZero() ||
		req.VMID != req.VM.ID || req.VM.HostID != owner || req.VM.ClusterID != s.State.ClusterID || protocol.ValidateVMSpec(*req.VM) != nil {
		return clusterVMRequest{}, errors.New("invalid snapshot reservation request")
	}
	// Keep the authority record locked from the writable check through the durable
	// reservation. Otherwise a concurrent transfer could freeze a replica digest
	// that omits a reservation accepted just after its replica was built.
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.ClusterID != s.State.ClusterID ||
		peer.Membership.MasterHostID != s.State.HostID || owner == "" {
		return clusterVMRequest{}, errors.New("could not read the cluster's snapshot records")
	}
	if err := clusterAuthorityWritable(peer); err != nil {
		return clusterVMRequest{}, err
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return clusterVMRequest{}, errors.New("cluster VM recovery state is unavailable")
	}
	record, ok := state.VMs[req.VMID]
	if !ok || record.HostID != owner || record.ClusterID != s.State.ClusterID || !clusterVMRecordMatchesSpec(record, *req.VM) {
		return clusterVMRequest{}, errors.New("this snapshot request does not match the cluster master's record of the VM")
	}
	if record.PendingRecovery != nil {
		pending := record.PendingSnapshot
		if record.PendingRecovery.OperationID == req.OperationID && record.PendingSnapshot != nil &&
			record.PendingRecovery.Kind == "snapshot-create" && record.PendingRecovery.IntentSHA256 == req.IntentSHA256 &&
			record.PendingRecovery.OwnerOperationOrder == req.OwnerOperationOrder &&
			pending.Name == req.Snapshot.Name && pending.Description == req.Snapshot.Description && pending.CreatedAt.Equal(req.SnapshotCreatedAt) {
			return snapshotReservationAck(req, *record.PendingRecovery), nil
		}
		return clusterVMRequest{}, errors.New("another snapshot recovery operation is pending")
	}
	if record.LastSettledRecovery != nil && record.LastSettledRecovery.Reservation.OperationID == req.OperationID {
		return clusterVMRequest{}, errors.New("snapshot operation ID was already settled")
	}
	if last := record.LastSettledRecovery; last != nil && last.Reservation.OwnerHostID == owner {
		if record.Epoch < last.Reservation.Epoch {
			return clusterVMRequest{}, errors.New("snapshot recovery owner epoch moved backwards")
		}
		if req.OwnerOperationOrder <= last.Reservation.OwnerOperationOrder {
			return clusterVMRequest{}, errors.New("snapshot operation order is stale")
		}
	}
	if record.PendingStartOperationID != "" {
		return clusterVMRequest{}, errors.New("snapshot creation cannot start while a start is pending")
	}
	// The owner decides the capture from the state it observes; native firmware limits are
	// enforced there. The master only refuses a state no capture exists for.
	if record.State != "running" && record.State != "defined" && record.State != "stopped" {
		return clusterVMRequest{}, errors.New("snapshot creation requires a running, defined or stopped VM")
	}
	if err := validateClusterVMSnapshotCatalog(record); err != nil {
		return clusterVMRequest{}, errors.New("cluster VM snapshot catalog is invalid")
	}
	if record.PendingUpdate != nil {
		return clusterVMRequest{}, errors.New("VM definition update is pending")
	}
	if err := clusterVMMigrationBusy(record); err != nil {
		return clusterVMRequest{}, err
	}
	reservation, err := clusterVMRecoveryReservationFor(record, req.OperationID, "snapshot-create", req.IntentSHA256, req.OwnerOperationOrder)
	if err != nil {
		return clusterVMRequest{}, err
	}
	if len(record.Snapshots) >= clusterVMSnapshotLimit {
		reservation.AdmissionRefusal = "catalog-full"
	} else if clusterVMSnapshotNameExists(record.Snapshots, req.Snapshot.Name) {
		reservation.AdmissionRefusal = "name-in-use"
	}
	descriptor := protocol.ClusterVMSnapshot{
		ID: req.OperationID, VMID: req.VMID, Name: req.Snapshot.Name, Description: req.Snapshot.Description,
		CreatedAt: req.SnapshotCreatedAt.UTC(), SpecRevision: reservation.SpecRevision,
		SpecSHA256: reservation.SpecSHA256, DiskIdentitySHA256: reservation.DiskIdentitySHA256,
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	if err != nil {
		return clusterVMRequest{}, errors.New("snapshot VM resource dependencies are invalid")
	}
	descriptor.Dependencies = &dependencies
	if descriptor.Valid() != nil {
		return clusterVMRequest{}, errors.New("snapshot descriptor is invalid")
	}
	// Recovery admission and storage-source mutation share VM → storage lock order.
	// Once the reservation is saved, the mutation path sees it before changing a disk source.
	clusterStorageMu.Lock()
	storage, err := loadClusterStorage(s)
	if err != nil {
		clusterStorageMu.Unlock()
		return clusterVMRequest{}, errors.New("cluster storage mutation state is unavailable")
	}
	for _, disk := range record.Spec.Disks {
		if disk.StorageID != "" && storage.Mutations[disk.StorageID] != "" {
			clusterStorageMu.Unlock()
			return clusterVMRequest{}, errors.New("snapshot storage source has a mutation pending")
		}
	}
	if clusterResourceMutationForSpec(s, storage, record.Spec) != "" {
		clusterStorageMu.Unlock()
		return clusterVMRequest{}, errors.New("snapshot network or media source has a removal pending")
	}
	clusterStorageMu.Unlock()
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		return clusterVMRequest{}, err
	}
	record.PendingSnapshot = &descriptor
	if len(req.IntentJournal) != 0 {
		// admitClusterVMSnapshotHistory stored it before this lock was taken.
		record.PendingSnapshotIntent = clusterBackupHash(req.IntentJournal)
	}
	state.VMs[record.VMID] = record
	if err := clusterVMReplicaFits(s, peer.Membership, state.VMs); err != nil {
		return clusterVMRequest{}, err
	}
	// Reserve enough space for the largest terminal record before native effects
	// begin. cluster/vms.json is replicated as one bounded authority section; a
	// successful capture must not outgrow the section needed to settle its receipt.
	prospective := record
	prospective.Snapshots = append([]protocol.ClusterVMSnapshot(nil), record.Snapshots...)
	completion := protocol.ClusterVMRecoveryEvidence{Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("0", 64), Snapshot: &descriptor}
	if reservation.AdmissionRefusal != "" {
		completion.Outcome, completion.Snapshot = "failed-before-effects", nil
	}
	if err := settleClusterVMRecovery(&prospective, owner, completion); err != nil {
		return clusterVMRequest{}, errors.New("snapshot catalog cannot reserve its terminal receipt")
	}
	state.VMs[record.VMID] = prospective
	if err := clusterVMReplicaFits(s, peer.Membership, state.VMs); err != nil {
		return clusterVMRequest{}, err
	}
	state.VMs[record.VMID] = record
	if err := clusterVMSnapshotManifestPrecheck(s, peer.Membership, state, record, masterRepos); err != nil {
		return clusterVMRequest{}, err
	}
	if err := saveClusterVMs(s, state); err != nil {
		return clusterVMRequest{}, err
	}
	return snapshotReservationAck(req, reservation), nil
}

// errClusterVMReplicaFull is a snapshot transition the replicated cluster authority has no room for;
// no retry changes that.
var errClusterVMReplicaFull = errors.New("snapshot transition would exceed the cluster replica limit")

func clusterVMReplicaFits(s *Store, membership protocol.ClusterMembership, vms map[string]clusterVMRecord) error {
	vmBytes, err := json.Marshal(vms)
	if err != nil || len(vmBytes) > protocol.ClusterReplicaLimit {
		return errClusterVMReplicaFull
	}
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Generation != membership.Generation {
		return errors.New("snapshot transition membership changed during replica sizing")
	}
	replica, _, err := buildClusterAuthorityReplicaForMembership(s, membership, vmBytes)
	if err != nil {
		return errors.New("the cluster settings could not be copied to the other hosts: " + err.Error())
	}
	return clusterVMReplicaSizingError(clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM))
}

// clusterVMReplicaSizingError is "full" for a sizing refusal, except a changed capture, which is
// not a size verdict and must stay retryable: a permanent "full" drops optional layout records.
func clusterVMReplicaSizingError(err error) error {
	if err == nil || errors.Is(err, errClusterAuthorityCaptureChanged) {
		return err
	}
	return errClusterVMReplicaFull
}

func clusterVMRevertReservationFor(record clusterVMRecord, operationID, intentSHA256 string, ownerOrder uint64, target protocol.ClusterVMSnapshot, captured protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, protocol.VMCreateSpec, error) {
	reservation, err := clusterVMRecoveryReservationFor(record, operationID, "snapshot-revert", intentSHA256, ownerOrder)
	if err != nil {
		return protocol.ClusterVMRecoveryReservation{}, protocol.VMCreateSpec{}, err
	}
	capturedSpecSHA, capturedDiskSHA, err := clusterVMRecoveryDigests(captured)
	if err != nil || target.VMID != record.VMID || target.SpecRevision != captured.Revision || target.SpecSHA256 != capturedSpecSHA || target.DiskIdentitySHA256 != capturedDiskSHA {
		return protocol.ClusterVMRecoveryReservation{}, protocol.VMCreateSpec{}, errors.New("captured VM definition does not match the snapshot target")
	}
	dependencies, err := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
	if err != nil || target.Dependencies == nil || !reflect.DeepEqual(*target.Dependencies, dependencies) {
		return protocol.ClusterVMRecoveryReservation{}, protocol.VMCreateSpec{}, errors.New("snapshot target resource dependencies do not match its captured VM")
	}
	targetSHA, err := protocol.ClusterVMSnapshotDescriptorSHA256(target)
	if err != nil {
		return protocol.ClusterVMRecoveryReservation{}, protocol.VMCreateSpec{}, err
	}
	result, err := protocol.ClusterVMSnapshotRevertSpec(captured, record.Spec)
	if err != nil {
		return protocol.ClusterVMRecoveryReservation{}, protocol.VMCreateSpec{}, err
	}
	resultSHA, _, err := clusterVMRecoveryDigests(result)
	if err != nil {
		return protocol.ClusterVMRecoveryReservation{}, protocol.VMCreateSpec{}, err
	}
	reservation.TargetSnapshotID = target.ID
	reservation.TargetSnapshotSHA256 = targetSHA
	reservation.ResultSpecSHA256 = resultSHA
	if err = reservation.Valid(); err != nil {
		return protocol.ClusterVMRecoveryReservation{}, protocol.VMCreateSpec{}, err
	}
	return reservation, result, nil
}

func reserveClusterVMSnapshotRevertLocked(s *Store, owner string, req clusterVMRequest, masterRepos []protocol.StorageRegistration) (clusterVMRequest, error) {
	if req.Action != "snapshot-reserve" || req.RecoveryKind != "snapshot-revert" || req.VM == nil || req.Snapshot == nil ||
		req.Snapshot.ValidFor("snapshot-revert") != nil || req.CapturedSpec == nil || !protocol.ValidSnapshotOperationID(req.OperationID) || req.OperationID == req.Snapshot.SnapshotID ||
		!lowerHexDigest(req.IntentSHA256) || req.OwnerOperationOrder == 0 || req.VMID != req.VM.ID || req.VM.HostID != owner ||
		req.VM.ClusterID != s.State.ClusterID || protocol.ValidateVMSpec(*req.VM) != nil || protocol.ValidateVMSpec(*req.CapturedSpec) != nil {
		return clusterVMRequest{}, errors.New("invalid snapshot revert reservation request")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.ClusterID != s.State.ClusterID || peer.Membership.MasterHostID != s.State.HostID || owner == "" {
		return clusterVMRequest{}, errors.New("could not read the cluster's snapshot records")
	}
	if err := clusterAuthorityWritable(peer); err != nil {
		return clusterVMRequest{}, err
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return clusterVMRequest{}, errors.New("cluster VM recovery state is unavailable")
	}
	record, ok := state.VMs[req.VMID]
	if !ok || record.HostID != owner || record.ClusterID != s.State.ClusterID || !clusterVMRecordMatchesSpec(record, *req.VM) {
		return clusterVMRequest{}, errors.New("this snapshot request does not match the cluster master's record of the VM")
	}
	if record.PendingRecovery == nil && (record.PendingSnapshot != nil || record.PendingRecoveryResultSpec != nil) {
		return clusterVMRequest{}, errors.New("cluster VM has inconsistent pending snapshot recovery state")
	}
	if err := validateClusterVMSnapshotCatalog(record); err != nil {
		return clusterVMRequest{}, errors.New("cluster VM snapshot catalog is invalid")
	}
	var target *protocol.ClusterVMSnapshot
	for i := range record.Snapshots {
		if record.Snapshots[i].ID == req.Snapshot.SnapshotID {
			target = &record.Snapshots[i]
			break
		}
	}
	if target == nil || !reflect.DeepEqual(*target, *req.Snapshot.Target) {
		return clusterVMRequest{}, errors.New("snapshot revert target differs from the current master catalog")
	}
	if target.Dependencies == nil {
		return clusterVMRequest{}, errors.New("snapshot revert target does not record complete resource dependencies")
	}
	if record.PendingRecovery != nil {
		reservation := *record.PendingRecovery
		expected, err := clusterVMRecoveryReservationFor(record, req.OperationID, "snapshot-revert", req.IntentSHA256, req.OwnerOperationOrder)
		expected.TargetSnapshotID, expected.TargetSnapshotSHA256, expected.ResultSpecSHA256 = reservation.TargetSnapshotID, reservation.TargetSnapshotSHA256, reservation.ResultSpecSHA256
		if err == nil && expected == reservation && record.PendingRecoveryResultSpec != nil &&
			clusterVMRevertReservationMatchesTarget(reservation, record.Spec, *req.CapturedSpec, *target, *record.PendingRecoveryResultSpec) == nil {
			return snapshotReservationAck(req, reservation), nil
		}
		return clusterVMRequest{}, errors.New("another snapshot recovery operation is pending")
	}
	reservation, resultSpec, err := clusterVMRevertReservationFor(record, req.OperationID, req.IntentSHA256, req.OwnerOperationOrder, *target, *req.CapturedSpec)
	if err != nil {
		return clusterVMRequest{}, err
	}
	if len(req.IntentJournal) != 0 && !validClusterVMSnapshotReservationAck(snapshotReservationAck(req, reservation), req, record.ClusterID, owner) {
		return clusterVMRequest{}, errors.New("snapshot revert intent does not carry the newly derived result definition")
	}
	if record.LastSettledRecovery != nil && record.LastSettledRecovery.Reservation.OperationID == req.OperationID {
		return clusterVMRequest{}, errors.New("snapshot operation ID was already settled")
	}
	if last := record.LastSettledRecovery; last != nil && last.Reservation.OwnerHostID == owner {
		if record.Epoch < last.Reservation.Epoch || req.OwnerOperationOrder <= last.Reservation.OwnerOperationOrder {
			return clusterVMRequest{}, errors.New("snapshot operation order is stale")
		}
	}
	if (record.State != "defined" && record.State != "stopped") || record.PendingUpdate != nil || record.PendingStartOperationID != "" {
		return clusterVMRequest{}, errors.New("stop the VM and wait for other changes to it to finish before reverting to a snapshot")
	}
	if err := clusterVMMigrationBusy(record); err != nil {
		return clusterVMRequest{}, err
	}
	clusterStorageMu.Lock()
	storage, err := loadClusterStorage(s)
	if err != nil {
		clusterStorageMu.Unlock()
		return clusterVMRequest{}, errors.New("snapshot storage mutation state is unavailable")
	}
	for _, spec := range []protocol.VMCreateSpec{record.Spec, resultSpec} {
		for _, disk := range spec.Disks {
			if disk.StorageID != "" && storage.Mutations[disk.StorageID] != "" {
				clusterStorageMu.Unlock()
				return clusterVMRequest{}, errors.New("snapshot revert storage source has a mutation pending")
			}
		}
		if clusterResourceMutationForSpec(s, storage, spec) != "" {
			clusterStorageMu.Unlock()
			return clusterVMRequest{}, errors.New("snapshot revert network or media source has a removal pending")
		}
	}
	clusterStorageMu.Unlock()
	record.PendingRecoveryResultSpec = &resultSpec
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		return clusterVMRequest{}, err
	}
	if len(req.IntentJournal) != 0 {
		// admitClusterVMSnapshotHistory stored it before this lock was taken.
		record.PendingSnapshotIntent = clusterBackupHash(req.IntentJournal)
	}
	state.VMs[record.VMID] = record
	if err := clusterVMReplicaFits(s, peer.Membership, state.VMs); err != nil {
		return clusterVMRequest{}, err
	}
	prospective := record
	resultCopy := resultSpec
	if err := settleClusterVMRecovery(&prospective, owner, protocol.ClusterVMRecoveryEvidence{
		Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("0", 64), ResultSpec: &resultCopy,
	}); err != nil {
		return clusterVMRequest{}, errors.New("snapshot revert cannot reserve its terminal receipt")
	}
	prospectiveVMs := make(map[string]clusterVMRecord, len(state.VMs))
	for id, vm := range state.VMs {
		prospectiveVMs[id] = vm
	}
	prospectiveVMs[record.VMID] = prospective
	if err := clusterVMReplicaFits(s, peer.Membership, prospectiveVMs); err != nil {
		return clusterVMRequest{}, err
	}
	if err := clusterVMSnapshotManifestPrecheck(s, peer.Membership, state, record, masterRepos); err != nil {
		return clusterVMRequest{}, err
	}
	if err := saveClusterVMs(s, state); err != nil {
		return clusterVMRequest{}, err
	}
	return snapshotReservationAck(req, reservation), nil
}

func clusterVMDeleteReservationFor(record clusterVMRecord, operationID, intentSHA256 string, ownerOrder uint64, target protocol.ClusterVMSnapshot) (protocol.ClusterVMRecoveryReservation, error) {
	reservation, err := clusterVMRecoveryReservationFor(record, operationID, "snapshot-delete", intentSHA256, ownerOrder)
	if err != nil {
		return protocol.ClusterVMRecoveryReservation{}, err
	}
	if target.VMID != record.VMID {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("snapshot delete target does not belong to this VM")
	}
	targetSHA, err := protocol.ClusterVMSnapshotDescriptorSHA256(target)
	if err != nil {
		return protocol.ClusterVMRecoveryReservation{}, err
	}
	reservation.TargetSnapshotID = target.ID
	reservation.TargetSnapshotSHA256 = targetSHA
	if err = reservation.Valid(); err != nil {
		return protocol.ClusterVMRecoveryReservation{}, err
	}
	return reservation, nil
}

func reserveClusterVMSnapshotDeleteLocked(s *Store, owner string, req clusterVMRequest, masterRepos []protocol.StorageRegistration) (clusterVMRequest, error) {
	if req.Action != "snapshot-reserve" || req.RecoveryKind != "snapshot-delete" || req.VM == nil || req.Snapshot == nil ||
		req.Snapshot.ValidFor("snapshot-delete") != nil || req.CapturedSpec != nil || !protocol.ValidSnapshotOperationID(req.OperationID) || req.OperationID == req.Snapshot.SnapshotID ||
		!lowerHexDigest(req.IntentSHA256) || req.OwnerOperationOrder == 0 || req.VMID != req.VM.ID || req.VM.HostID != owner ||
		req.VM.ClusterID != s.State.ClusterID || protocol.ValidateVMSpec(*req.VM) != nil {
		return clusterVMRequest{}, errors.New("invalid snapshot delete reservation request")
	}
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.ClusterID != s.State.ClusterID || peer.Membership.MasterHostID != s.State.HostID || owner == "" {
		return clusterVMRequest{}, errors.New("could not read the cluster's snapshot records")
	}
	if err := clusterAuthorityWritable(peer); err != nil {
		return clusterVMRequest{}, err
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return clusterVMRequest{}, errors.New("cluster VM recovery state is unavailable")
	}
	record, ok := state.VMs[req.VMID]
	if !ok || record.HostID != owner || record.ClusterID != s.State.ClusterID || !clusterVMRecordMatchesSpec(record, *req.VM) {
		return clusterVMRequest{}, errors.New("this snapshot request does not match the cluster master's record of the VM")
	}
	if record.PendingRecovery == nil && (record.PendingSnapshot != nil || record.PendingRecoveryResultSpec != nil) {
		return clusterVMRequest{}, errors.New("cluster VM has inconsistent pending snapshot recovery state")
	}
	if err := validateClusterVMSnapshotCatalog(record); err != nil {
		return clusterVMRequest{}, errors.New("cluster VM snapshot catalog is invalid")
	}
	var target *protocol.ClusterVMSnapshot
	for i := range record.Snapshots {
		if record.Snapshots[i].ID == req.Snapshot.SnapshotID {
			target = &record.Snapshots[i]
			break
		}
	}
	if target == nil || !reflect.DeepEqual(*target, *req.Snapshot.Target) {
		return clusterVMRequest{}, errors.New("snapshot delete target differs from the current master catalog")
	}
	reservation, err := clusterVMDeleteReservationFor(record, req.OperationID, req.IntentSHA256, req.OwnerOperationOrder, *target)
	if err != nil {
		return clusterVMRequest{}, err
	}
	if record.PendingRecovery != nil {
		if *record.PendingRecovery == reservation {
			return snapshotReservationAck(req, reservation), nil
		}
		return clusterVMRequest{}, errors.New("another snapshot recovery operation is pending")
	}
	if record.LastSettledRecovery != nil && record.LastSettledRecovery.Reservation.OperationID == req.OperationID {
		return clusterVMRequest{}, errors.New("snapshot operation ID was already settled")
	}
	if last := record.LastSettledRecovery; last != nil && last.Reservation.OwnerHostID == owner {
		if record.Epoch < last.Reservation.Epoch || req.OwnerOperationOrder <= last.Reservation.OwnerOperationOrder {
			return clusterVMRequest{}, errors.New("snapshot operation order is stale")
		}
	}
	if (record.State != "defined" && record.State != "stopped" && record.State != "running") || record.PendingUpdate != nil || record.PendingStartOperationID != "" {
		return clusterVMRequest{}, errors.New("wait for other changes to this VM to finish before deleting a snapshot")
	}
	if err := clusterVMMigrationBusy(record); err != nil {
		return clusterVMRequest{}, err
	}
	clusterStorageMu.Lock()
	storage, err := loadClusterStorage(s)
	if err != nil {
		clusterStorageMu.Unlock()
		return clusterVMRequest{}, errors.New("snapshot storage mutation state is unavailable")
	}
	for _, disk := range record.Spec.Disks {
		if disk.StorageID != "" && storage.Mutations[disk.StorageID] != "" {
			clusterStorageMu.Unlock()
			return clusterVMRequest{}, errors.New("snapshot delete storage source has a mutation pending")
		}
	}
	if clusterResourceMutationForSpec(s, storage, record.Spec) != "" {
		clusterStorageMu.Unlock()
		return clusterVMRequest{}, errors.New("snapshot delete network or media source has a removal pending")
	}
	clusterStorageMu.Unlock()
	if err := reserveClusterVMRecovery(&record, reservation); err != nil {
		return clusterVMRequest{}, err
	}
	if len(req.IntentJournal) != 0 {
		// admitClusterVMSnapshotHistory stored it before this lock was taken.
		record.PendingSnapshotIntent = clusterBackupHash(req.IntentJournal)
	}
	state.VMs[record.VMID] = record
	if err := clusterVMReplicaFits(s, peer.Membership, state.VMs); err != nil {
		return clusterVMRequest{}, err
	}
	prospective := record
	if err := settleClusterVMRecovery(&prospective, owner, protocol.ClusterVMRecoveryEvidence{
		Reservation: reservation, Outcome: "completed", JournalSHA256: strings.Repeat("0", 64),
	}); err != nil {
		return clusterVMRequest{}, errors.New("snapshot delete cannot reserve its terminal receipt")
	}
	prospectiveVMs := make(map[string]clusterVMRecord, len(state.VMs))
	for id, vm := range state.VMs {
		prospectiveVMs[id] = vm
	}
	prospectiveVMs[record.VMID] = prospective
	if err := clusterVMReplicaFits(s, peer.Membership, prospectiveVMs); err != nil {
		return clusterVMRequest{}, err
	}
	if err := clusterVMSnapshotManifestPrecheck(s, peer.Membership, state, record, masterRepos); err != nil {
		return clusterVMRequest{}, err
	}
	if err := saveClusterVMs(s, state); err != nil {
		return clusterVMRequest{}, err
	}
	return snapshotReservationAck(req, reservation), nil
}

// reservationUnconfirmed marks a reservation the master may have saved without the
// requester learning of it: a lost reply, a server error, or a master that could not
// get every ready member to acknowledge. The master keeps it for an exact retry, so the
// requester must keep its intent and retry rather than abandon it and strand it.
type reservationUnconfirmed struct{ error }

func (reservationUnconfirmed) Is(target error) bool {
	return target == vmhost.ErrSnapshotReservationUnconfirmed
}

func (e reservationUnconfirmed) Unwrap() error { return e.error }

// clusterSnapshotSavedHeader marks a refusal that follows a saved reservation or settlement the
// master could not yet get every ready member to acknowledge. It is a header, not message
// text, so rewording the refusal cannot turn a retryable answer into an abandoned one.
const clusterSnapshotSavedHeader = "X-Nex-Snapshot-Saved"

func snapshotReservationRefusal(response *http.Response, message string) error {
	message = clusterMasterRefusal(response, message)
	if response.StatusCode >= 500 || response.Header.Get(clusterSnapshotSavedHeader) != "" {
		return reservationUnconfirmed{errors.New(message)}
	}
	return errors.New(message)
}

// clusterMasterRefusal names the master's reason, so an operation it keeps retrying says what it
// waits for.
func clusterMasterRefusal(response *http.Response, message string) string {
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4<<10))
	if reason := strings.TrimSpace(string(body)); reason != "" {
		return message + ": " + reason
	}
	return message
}

func snapshotReservationAck(request clusterVMRequest, reservation protocol.ClusterVMRecoveryReservation) clusterVMRequest {
	request.SnapshotAccepted = reservation.AdmissionRefusal == ""
	request.SnapshotReservation = &reservation
	request.IntentJournal = nil
	return request
}

// admitClusterVMSnapshotHistory runs before a snapshot reservation takes the VM lock: it admits
// the paged authority growth the settlement brings and stores the owner's intent journal, which
// the reservation then references. Besides the intent, a create adds its point and journal, a
// revert its journal and the two points libvirt rewrites (the target and the old current one),
// and a delete rewrites at most each point it leaves, every child naming a new parent.
func admitClusterVMSnapshotHistory(s *Store, req clusterVMRequest) error {
	items := 3
	switch req.RecoveryKind {
	case "snapshot-revert":
		items = 4
	case "snapshot-delete":
		clusterVMMu.Lock()
		state, err := loadClusterVMs(s)
		clusterVMMu.Unlock()
		if err != nil {
			return errors.New("cluster VM ownership record is unavailable")
		}
		items = len(state.VMs[req.VMID].Snapshots) // the points it leaves, and the intent
	}
	if err := checkClusterVMSnapshotHistoryRoom(s, items); err != nil {
		return err
	}
	if len(req.IntentJournal) == 0 {
		return nil
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	return writeClusterVMSnapshotHistoryItem(s, protocol.ClusterVMSnapshotHistoryBlob{SHA256: clusterBackupHash(req.IntentJournal), Data: req.IntentJournal})
}

type clusterVMSnapshotCatalog struct {
	VMID      string                       `json:"vm_id"`
	Snapshots []protocol.ClusterVMSnapshot `json:"snapshots"`
	// OwnerHostID, PendingRecovery and Moving tell a host that stopped during a snapshot
	// operation whether the operation is still its own to finish (confirmClusterVMSnapshotRedrive).
	// Only a master that holds the cluster's current authority reports them.
	OwnerHostID     string                                 `json:"owner_host_id,omitempty"`
	PendingRecovery *protocol.ClusterVMRecoveryReservation `json:"pending_recovery,omitempty"`
	Moving          bool                                   `json:"moving,omitempty"`
}

func clusterVMSnapshotCatalogOf(s *Store, record clusterVMRecord) clusterVMSnapshotCatalog {
	catalog := clusterVMSnapshotCatalog{VMID: record.VMID, Snapshots: record.Snapshots}
	if requireClusterAuthorityWritable(s) == nil {
		catalog.OwnerHostID, catalog.PendingRecovery, catalog.Moving = record.HostID, record.PendingRecovery, clusterVMMigrationBusy(record) != nil
	}
	return catalog
}

func validateClusterVMSnapshotCatalog(record clusterVMRecord) error {
	if len(record.Snapshots) > clusterVMSnapshotLimit {
		return errors.New("snapshot catalog exceeds its bounded size")
	}
	ids := make(map[string]bool, len(record.Snapshots))
	names := make([]protocol.ClusterVMSnapshot, 0, len(record.Snapshots))
	for _, snapshot := range record.Snapshots {
		if snapshot.Valid() != nil || snapshot.VMID != record.VMID || ids[snapshot.ID] || clusterVMSnapshotNameExists(names, snapshot.Name) {
			return errors.New("snapshot catalog contains an invalid or duplicate descriptor")
		}
		ids[snapshot.ID] = true
		names = append(names, snapshot)
	}
	return nil
}

// localSnapshotJournal is a local VM's points in its owner's managed journal. Tests replace it:
// a settled point's journal entry is bound by digests vmhost derives from libvirt's own
// observations, which an agent test cannot produce without libvirt.
var localSnapshotJournal = struct {
	read   func(*vmhost.ManagedEngine) (vmhost.LocalVMJournal, error)
	rename func(*vmhost.ManagedEngine, context.Context, string, protocol.VMSnapshotRequest) error
}{(*vmhost.ManagedEngine).LocalVMJournal, (*vmhost.ManagedEngine).RenameSnapshot}

// localClusterVMCatalog is a local VM's catalogue: its journal's points, each named as last renamed
// here or, failing that, as the cluster's record names it.
func localClusterVMCatalog(journal vmhost.LocalVMJournal, record clusterVMRecord) []protocol.ClusterVMSnapshot {
	catalog := slices.Clone(journal.Catalogs[record.VMID])
	if catalog == nil {
		catalog = []protocol.ClusterVMSnapshot{}
	}
	for i, snapshot := range catalog {
		if j := slices.IndexFunc(record.Snapshots, func(p protocol.ClusterVMSnapshot) bool { return p.ID == snapshot.ID }); j >= 0 && !journal.Renamed[snapshot.ID] {
			catalog[i].Name, catalog[i].Description = record.Snapshots[j].Name, record.Snapshots[j].Description
		}
	}
	return catalog
}

// localClusterVMSnapshotRecords are the records this host's local VMs in managed keep their
// snapshots by (localClusterVMSnapshotRecord), from one read of the journal and of the records.
// refused names the local VMs whose records, or whose journal, refuse them now, with the reason.
func localClusterVMSnapshotRecords(ctx context.Context, s *Store, managed *protocol.ManagedState, only string) (local map[string]*clusterVMRecord, refused map[string]error, err error) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	local, refused = map[string]*clusterVMRecord{}, map[string]error{}
	candidates := slices.DeleteFunc(slices.Clone(managed.VMs), func(vm protocol.VMCreateSpec) bool {
		return only != "" && vm.ID != only || vm.HostID != s.State.HostID || vm.ClusterID != s.State.ClusterID ||
			clusterVMOnSharedStorage(managed, vm) || clusterVMNICsOn(managed.Networks, isPrivateNetwork, vm)
	})
	if len(candidates) == 0 {
		return local, refused, nil
	}
	journal, err := localSnapshotJournal.read(engine)
	if err != nil {
		return nil, nil, err
	}
	records, conflicts, available, err := localClusterVMRecords(s)
	if err != nil {
		return nil, nil, err
	}
	for _, vm := range candidates {
		if journal.SharedHistory[vm.ID] {
			continue
		}
		if admitted, err := localClusterVMAdmitted(s, records, conflicts, available, vm.ID, ""); err != nil && !errors.Is(err, errClusterVMMasterReserved) {
			refused[vm.ID] = err
			continue
		} else if !admitted {
			continue
		}
		if err := journal.Failed[vm.ID]; err != nil {
			refused[vm.ID] = err
			continue
		}
		record, found := records[vm.ID]
		if !found {
			record = clusterVMRecord{ClusterID: s.State.ClusterID, VMID: vm.ID, HostID: s.State.HostID, Epoch: 1}
		}
		record.Spec, record.Snapshots = vm, localClusterVMCatalog(journal, record)
		local[vm.ID] = &record
	}
	return local, refused, nil
}

// localClusterVMSnapshotRecord is the record a local VM's owner keeps its snapshots by, or nil
// for a VM whose snapshots the master decides: a VM on another host, a shared VM, one whose
// records cannot rule out a move (localClusterVMAdmission) or one with a snapshot the master
// reserved. Its catalogue is this host's journal; a point it did not rename here keeps the name
// the cluster's record gives it, from a rename through the master or on an earlier host.
func localClusterVMSnapshotRecord(ctx context.Context, s *Store, vmID string) (*clusterVMRecord, error) {
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	// A VM this host's journal does not define is not local; skip the libvirt scan Applied makes.
	if _, err := engine.VMDefinition(vmID); err != nil {
		return nil, nil
	}
	managed, checks := engine.Applied(ctx)
	if !managedVMChecksReady(checks) {
		return nil, nil
	}
	local, refused, err := localClusterVMSnapshotRecords(ctx, s, managed, vmID)
	if err == nil {
		err = refused[vmID]
	}
	return local[vmID], err
}

// reserveLocalClusterVMSnapshot is the reservation a local VM's owner makes for itself: the one
// the master would make, against the owner's own catalogue and the room the cluster's record has,
// kept only in the managed journal that receives it. The engine journals the operation's intent
// before it asks, and a move's export refuses a VM with an unresolved operation; so a move whose
// export came first has its record here by now (the export waits for that), which admitting the
// VM again sees. captured is a revert's captured definition.
func reserveLocalClusterVMSnapshot(ctx context.Context, s *Store, command protocol.Command, order uint64, intent string, created time.Time, captured *protocol.VMCreateSpec) (protocol.ClusterVMRecoveryReservation, error) {
	if command.VM == nil || command.Snapshot == nil || order == 0 || !lowerHexDigest(intent) {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("invalid snapshot request")
	}
	local, err := localClusterVMSnapshotRecord(ctx, s, command.VM.ID)
	if err == nil && local == nil {
		err = errors.New("VM " + command.VM.ID + "'s snapshots are now decided by the cluster master; retry the operation")
	}
	if err != nil {
		return protocol.ClusterVMRecoveryReservation{}, err
	}
	record := *local
	record.Spec = *command.VM
	if command.Kind == "snapshot-create" {
		reservation, err := clusterVMRecoveryReservationFor(record, command.OperationID, command.Kind, intent, order)
		if err != nil {
			return reservation, err
		}
		if len(record.Snapshots) >= clusterVMSnapshotLimit {
			reservation.AdmissionRefusal = "catalog-full"
		} else if clusterVMSnapshotNameExists(record.Snapshots, command.Snapshot.Name) {
			reservation.AdmissionRefusal = "name-in-use"
		} else {
			descriptor := protocol.ClusterVMSnapshot{ID: command.OperationID, VMID: record.VMID, Name: command.Snapshot.Name, Description: command.Snapshot.Description,
				CreatedAt: created, SpecRevision: reservation.SpecRevision, SpecSHA256: reservation.SpecSHA256, DiskIdentitySHA256: reservation.DiskIdentitySHA256}
			record.Snapshots = append(record.Snapshots, descriptor)
			err = clusterVMRecordFits(s, record)
		}
		return reservation, err
	}
	target := command.Snapshot.Target
	if target == nil || !slices.ContainsFunc(record.Snapshots, func(p protocol.ClusterVMSnapshot) bool { return reflect.DeepEqual(p, *target) }) {
		return protocol.ClusterVMRecoveryReservation{}, errors.New("snapshot target differs from the VM's current catalog")
	}
	if command.Kind == "snapshot-revert" {
		if captured == nil {
			return protocol.ClusterVMRecoveryReservation{}, errors.New("snapshot revert captured definition is unavailable")
		}
		reservation, _, err := clusterVMRevertReservationFor(record, command.OperationID, intent, order, *target, *captured)
		return reservation, err
	}
	return clusterVMDeleteReservationFor(record, command.OperationID, intent, order, *target)
}

// clusterVMRecordFits refuses a local VM record the cluster's replicated VM records could not
// hold once the master adopts it, by the master's own measure: the whole authority replica. A
// member cannot build that replica, so it sizes the verified copy it holds with the record in it.
func clusterVMRecordFits(s *Store, record clusterVMRecord) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil {
		return errors.New("could not read the cluster settings")
	}
	var records map[string]clusterVMRecord
	var replica *clusterReplicaRecord
	if peer.Membership.MasterHostID == s.State.HostID {
		state, err := loadClusterVMs(s)
		if err != nil {
			return err
		}
		records = state.VMs
	} else if replica = verifiedClusterReplica(s, peer.Membership); replica == nil || json.Unmarshal(replica.Replica.VMs, &records) != nil {
		return errors.New("cluster VM records are unavailable")
	}
	if records == nil {
		records = map[string]clusterVMRecord{}
	}
	records[record.VMID] = record
	if replica == nil {
		return clusterVMReplicaFits(s, peer.Membership, records)
	}
	vms, err := json.Marshal(records)
	if err != nil {
		return errClusterVMReplicaFull
	}
	replica.Replica.VMs = vms
	// A member holds no CA key to wrap: sized as a PEM-encoded P-256 private key, under 256 bytes.
	if clusterAuthorityReplicaFitsAddressedBodies(s, replica.Replica, strings.Repeat("A", 256)) != nil {
		return errClusterVMReplicaFull
	}
	return nil
}

// ListClusterVMSnapshots reads a VM's catalog: a local VM's from this host's journal, any other
// from the current cluster master. A member never substitutes its libvirt snapshot list for it.
func ListClusterVMSnapshots(ctx context.Context, s *Store, vmID string) ([]protocol.ClusterVMSnapshot, error) {
	catalog, err := readClusterVMSnapshotCatalog(ctx, s, vmID)
	if err != nil {
		return nil, err
	}
	return append([]protocol.ClusterVMSnapshot(nil), catalog.Snapshots...), nil
}

func readClusterVMSnapshotCatalog(ctx context.Context, s *Store, vmID string) (clusterVMSnapshotCatalog, error) {
	if !uuidLike(vmID) {
		return clusterVMSnapshotCatalog{}, errors.New("invalid cluster VM snapshot catalog request")
	}
	if record, err := localClusterVMSnapshotRecord(ctx, s, vmID); err != nil || record != nil {
		if err != nil {
			return clusterVMSnapshotCatalog{}, err
		}
		return clusterVMSnapshotCatalog{VMID: vmID, Snapshots: record.Snapshots}, nil
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return clusterVMSnapshotCatalog{}, errors.New("could not read the cluster's snapshot records")
	}
	if membership.MasterHostID == s.State.HostID {
		clusterVMMu.Lock()
		state, loadErr := loadClusterVMs(s)
		clusterVMMu.Unlock()
		if loadErr != nil {
			return clusterVMSnapshotCatalog{}, loadErr
		}
		record, ok := state.VMs[vmID]
		if !ok || record.ClusterID != membership.ClusterID {
			return clusterVMSnapshotCatalog{}, errors.New("cluster VM snapshot catalog not found")
		}
		if err := validateClusterVMSnapshotCatalog(record); err != nil {
			return clusterVMSnapshotCatalog{}, err
		}
		return clusterVMSnapshotCatalogOf(s, record), nil
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return clusterVMSnapshotCatalog{}, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return clusterVMSnapshotCatalog{}, err
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(master, "/")+clusterVMPath+vmID+"/snapshots", nil)
	if err != nil {
		return clusterVMSnapshotCatalog{}, err
	}
	response, err := client.Do(req)
	if err != nil {
		return clusterVMSnapshotCatalog{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return clusterVMSnapshotCatalog{}, errors.New("cluster master refused VM snapshot catalog")
	}
	var catalog clusterVMSnapshotCatalog
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&catalog) != nil || catalog.VMID != vmID {
		return clusterVMSnapshotCatalog{}, errors.New("cluster master returned an invalid VM snapshot catalog")
	}
	if err := validateClusterVMSnapshotCatalog(clusterVMRecord{VMID: vmID, Snapshots: catalog.Snapshots}); err != nil {
		return clusterVMSnapshotCatalog{}, err
	}
	return catalog, nil
}

// UpdateClusterVMSnapshotMetadata renames or redescribes one settled catalog entry on
// the current cluster master. Identity, digests and capture time stay fixed; later
// revert/delete bind the updated descriptor SHA.
func UpdateClusterVMSnapshotMetadata(ctx context.Context, s *Store, vmID, snapshotID, name, description string) (protocol.ClusterVMSnapshot, error) {
	req := protocol.VMSnapshotRequest{SnapshotID: snapshotID, Name: name, Description: description}
	if !uuidLike(vmID) || req.ValidFor("snapshot-metadata") != nil {
		return protocol.ClusterVMSnapshot{}, errors.New("invalid cluster VM snapshot metadata update")
	}
	if record, err := localClusterVMSnapshotRecord(ctx, s, vmID); err != nil || record != nil {
		if err != nil {
			return protocol.ClusterVMSnapshot{}, err
		}
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		updated, err := applyClusterVMSnapshotMetadata(record, req)
		// Admitted, and the name checked, again under the rename's locks: neither a move nor
		// another rename recorded since can slip in.
		fenced := vmhost.WithAdmissionFence(ctx, func() error {
			if err := clusterVMLocalFence(s, vmID, "snapshot-metadata"); err != nil {
				return err
			}
			journal, err := localSnapshotJournal.read(engine)
			if err != nil {
				return err
			}
			records, _, _, err := localClusterVMRecords(s)
			current := *record
			if found, ok := records[vmID]; ok {
				current.Snapshots = found.Snapshots
			}
			current.Snapshots = localClusterVMCatalog(journal, current)
			if err == nil {
				_, err = applyClusterVMSnapshotMetadata(&current, req)
			}
			return err
		})
		if err == nil {
			err = localSnapshotJournal.rename(engine, fenced, vmID, req)
		}
		if err == nil {
			// The master learns the new name from this host's inventory: send it now.
			requestClusterVMInventory(s)
		}
		return updated, err
	}
	membership, err := Membership(s)
	if err != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID == "" {
		return protocol.ClusterVMSnapshot{}, errors.New("could not read the cluster's snapshot records")
	}
	if membership.MasterHostID == s.State.HostID {
		return updateClusterVMSnapshotMetadataLocal(s, vmID, req)
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	client, err := ClusterPeerClient(s, master)
	if err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(clusterVMRequest{VMID: vmID, Action: "snapshot-metadata", Snapshot: &req})
	if err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+vmID, strings.NewReader(string(body)))
	if err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	response, err := client.Do(httpReq)
	if err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		if reason, _ := io.ReadAll(io.LimitReader(response.Body, 4096)); strings.TrimSpace(string(reason)) != "" {
			return protocol.ClusterVMSnapshot{}, errors.New(strings.TrimSpace(string(reason)))
		}
		return protocol.ClusterVMSnapshot{}, errors.New("cluster master refused VM snapshot metadata update")
	}
	required, err := clusterVMRecoveryRequired(s, nil)
	if err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	if required {
		current, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).VMDefinition(vmID)
		if err != nil {
			return protocol.ClusterVMSnapshot{}, err
		}
		required, err = clusterVMRecoveryRequired(s, &current)
		if err != nil {
			return protocol.ClusterVMSnapshot{}, err
		}
	}
	if required && !clusterVMRecoveryReceipted(response, vmID) {
		return protocol.ClusterVMSnapshot{}, errors.New("cluster master did not acknowledge the snapshot recovery manifest")
	}
	var ack clusterVMRequest
	if json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&ack) != nil || ack.VMID != vmID || ack.Action != "snapshot-metadata" ||
		ack.Snapshot == nil || ack.Snapshot.SnapshotID != snapshotID || ack.Snapshot.Name != name || ack.Snapshot.Description != description ||
		ack.Snapshot.Target == nil || ack.Snapshot.Target.Valid() != nil || ack.Snapshot.Target.ID != snapshotID || ack.Snapshot.Target.VMID != vmID ||
		ack.Snapshot.Target.Name != name || ack.Snapshot.Target.Description != description {
		return protocol.ClusterVMSnapshot{}, errors.New("cluster master returned an invalid VM snapshot metadata update")
	}
	return *ack.Snapshot.Target, nil
}

func updateClusterVMSnapshotMetadataLocal(s *Store, vmID string, req protocol.VMSnapshotRequest) (protocol.ClusterVMSnapshot, error) {
	updated, err := func() (protocol.ClusterVMSnapshot, error) {
		clusterVMMu.Lock()
		defer clusterVMMu.Unlock()
		if err := requireClusterVMAuthorityWritable(s, "snapshot-metadata", false); err != nil {
			return protocol.ClusterVMSnapshot{}, err
		}
		membership, err := Membership(s)
		if err != nil || membership.MasterHostID != s.State.HostID {
			return protocol.ClusterVMSnapshot{}, errors.New("could not read the cluster's snapshot records")
		}
		state, err := loadClusterVMs(s)
		if err != nil {
			return protocol.ClusterVMSnapshot{}, err
		}
		record, ok := state.VMs[vmID]
		if !ok || record.ClusterID != membership.ClusterID {
			return protocol.ClusterVMSnapshot{}, errors.New("cluster VM snapshot catalog not found")
		}
		if record.HostID != s.State.HostID {
			return protocol.ClusterVMSnapshot{}, errors.New("snapshot metadata update does not address this Core host")
		}
		updated, err := applyClusterVMSnapshotMetadata(&record, req)
		if err != nil {
			return protocol.ClusterVMSnapshot{}, err
		}
		state.VMs[vmID] = record
		if err := saveClusterVMs(s, state); err != nil {
			return protocol.ClusterVMSnapshot{}, err
		}
		return updated, nil
	}()
	if err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	if err := confirmClusterVMSnapshotMetadataReplica(context.Background(), s, vmID, updated); err != nil && !errors.Is(err, errClusterStorageManifestNotApplicable) {
		return protocol.ClusterVMSnapshot{}, err
	}
	return updated, nil
}

func applyClusterVMSnapshotMetadata(record *clusterVMRecord, req protocol.VMSnapshotRequest) (protocol.ClusterVMSnapshot, error) {
	if record == nil || req.ValidFor("snapshot-metadata") != nil {
		return protocol.ClusterVMSnapshot{}, errors.New("invalid cluster VM snapshot metadata update")
	}
	// Any pending recovery fences the catalog: renaming into a reserved create name
	// would make a completed create unsettleable.
	if record.PendingRecovery != nil {
		return protocol.ClusterVMSnapshot{}, ErrSnapshotMetadataPending
	}
	if err := validateClusterVMSnapshotCatalog(*record); err != nil {
		return protocol.ClusterVMSnapshot{}, err
	}
	index := -1
	for i, snapshot := range record.Snapshots {
		if snapshot.ID == req.SnapshotID {
			index = i
			break
		}
	}
	if index < 0 {
		return protocol.ClusterVMSnapshot{}, ErrSnapshotMetadataNotFound
	}
	others := append(append([]protocol.ClusterVMSnapshot(nil), record.Snapshots[:index]...), record.Snapshots[index+1:]...)
	if record.PendingSnapshot != nil {
		others = append(others, *record.PendingSnapshot)
	}
	if clusterVMSnapshotNameExists(others, req.Name) {
		return protocol.ClusterVMSnapshot{}, ErrSnapshotMetadataConflict
	}
	updated := record.Snapshots[index]
	updated.Name, updated.Description = req.Name, req.Description
	if updated.Valid() != nil {
		return protocol.ClusterVMSnapshot{}, errors.New("cluster VM snapshot metadata update is invalid")
	}
	record.Snapshots[index] = updated
	return updated, nil
}

type clusterVMPendingUpdate struct {
	OperationID   string                    `json:"operation_id"`
	Next          protocol.VMCreateSpec     `json:"next"`
	DetachedClaim *ClusterDetachedDiskClaim `json:"detached_claim,omitempty"`
}
type clusterVMState struct {
	NICRefusals     map[string]clusterNICRefusal   `json:"nic_refusals,omitempty"`
	LocalDetectedOS map[string]protocol.DetectedOS `json:"local_detected_os,omitempty"`
	VMs             map[string]clusterVMRecord     `json:"vms"`
	Inventory       map[string]clusterVMInventory  `json:"inventory,omitempty"`
	// PoweredOff are hosts an operator confirmed powered off (on promotion, or on moving one of their VMs)
	// and that have not been heard from since: their VMs may be relocated without them.
	PoweredOff map[string]time.Time `json:"powered_off_hosts,omitempty"`
	// Local transport receipts, omitted from the signed VM ownership section.
	MigrationConfirmations map[string]clusterVMMigrationConfirmation `json:"migration_confirmations,omitempty"`
}
type clusterVMRequest struct {
	FirstAttempt         bool                                   `json:"first_attempt,omitempty"`
	RefusalReason        string                                 `json:"refusal_reason,omitempty"`
	NICRefusal           *clusterNICRefusal                     `json:"nic_refusal,omitempty"`
	NICRefusalReplicated bool                                   `json:"nic_refusal_replicated,omitempty"`
	NormalizeNICs        bool                                   `json:"normalize_nics,omitempty"`
	RequestVM            *protocol.VMCreateSpec                 `json:"request_vm,omitempty"`
	VMID                 string                                 `json:"vm_id,omitempty"`
	Action               string                                 `json:"action,omitempty"`
	Permit               string                                 `json:"permit,omitempty"`
	Create               bool                                   `json:"create,omitempty"`
	VM                   *protocol.VMCreateSpec                 `json:"vm,omitempty"`
	DiskDetach           *protocol.VMDiskDetachRequest          `json:"disk_detach,omitempty"`
	DiskAttach           *protocol.VMDiskAttachRequest          `json:"disk_attach,omitempty"`
	Snapshot             *protocol.VMSnapshotRequest            `json:"snapshot,omitempty"`
	RecoveryKind         string                                 `json:"recovery_kind,omitempty"`
	CapturedSpec         *protocol.VMCreateSpec                 `json:"captured_spec,omitempty"`
	SnapshotCreatedAt    time.Time                              `json:"snapshot_created_at,omitempty"`
	IntentSHA256         string                                 `json:"intent_sha256,omitempty"`
	JournalSHA256        string                                 `json:"journal_sha256,omitempty"`
	OwnerOperationOrder  uint64                                 `json:"owner_operation_order,omitempty"`
	SnapshotReservation  *protocol.ClusterVMRecoveryReservation `json:"snapshot_reservation,omitempty"`
	RecoveryEvidence     *protocol.ClusterVMRecoveryEvidence    `json:"recovery_evidence,omitempty"`
	// IntentJournal is a snapshot reservation's owner intent journal; SnapshotHistory and
	// Layout are the owner's history and layout a settlement records with its catalog change.
	IntentJournal   []byte                                    `json:"intent_journal,omitempty"`
	SnapshotHistory *protocol.ClusterVMSnapshotHistoryBinding `json:"snapshot_history,omitempty"`
	Layout          *vmhost.MigrationLayout                   `json:"layout,omitempty"`
	// SpecMatch is the master's explicit acknowledgement for recovery admission; a 200
	// without it is treated as unsafe.
	SpecMatch   bool                     `json:"spec_match,omitempty"`
	Epoch       uint64                   `json:"epoch,omitempty"`
	OperationID string                   `json:"operation_id,omitempty"`
	Previous    *protocol.VMCreateSpec   `json:"previous,omitempty"`
	Update      *vmhost.VMUpdateEvidence `json:"update,omitempty"`
	// UpdateAccepted is set only by the master after its durable record was
	// saved. It prevents a member from mistaking an empty 200 for
	// a definition-transition acknowledgement.
	UpdateAccepted bool `json:"update_accepted,omitempty"`
	// SnapshotCount is a delete-check's snapshot count, which only a master on the previous
	// release checks.
	SnapshotCount  int `json:"snapshot_count,omitempty"`
	UpdateRevision int `json:"update_revision,omitempty"`
	// PlacementAccepted is an explicit acknowledgement from a current master
	// after its fresh target-host preflight and durable definition reservation.
	PlacementAccepted bool `json:"placement_accepted,omitempty"`
	SnapshotAccepted  bool `json:"snapshot_accepted,omitempty"`
	SnapshotSettled   bool `json:"snapshot_settled,omitempty"`
}

// clusterVMRecordMatchesSpec binds an interrupted operation to the immutable
// master-owned definition rather than trusting the caller's copy. A later
// inventory observation may refresh a record, so recovery fails closed on any
// revision, disk, or other definition difference.
func clusterVMRecordMatchesSpec(record clusterVMRecord, want protocol.VMCreateSpec) bool {
	return record.ClusterID == want.ClusterID && record.VMID == want.ID && record.HostID == want.HostID && protocol.ValidateVMSpec(record.Spec) == nil && reflect.DeepEqual(record.Spec, want)
}

func validClusterVMUpdateOperation(id string) bool {
	return len(id) > 0 && len(id) <= 200 && strings.TrimSpace(id) == id && !strings.ContainsAny(id, "/\\\x00")
}

func clusterVMUpdateEvidenceMatches(record clusterVMRecord, pending clusterVMPendingUpdate, evidence vmhost.VMUpdateEvidence) bool {
	return evidence.Status == "succeeded" && evidence.OperationID == pending.OperationID && reflect.DeepEqual(evidence.Previous, record.Spec) && reflect.DeepEqual(evidence.Current, pending.Next) && evidence.Current.ID == record.VMID && evidence.Current.ClusterID == record.ClusterID && evidence.Current.HostID == record.HostID && evidence.Current.Revision == record.Spec.Revision+1 && protocol.ValidateVMSpec(evidence.Current) == nil
}

// clusterVMUpdateBlocker names what in the master's record of a VM holds a change of it back.
func clusterVMUpdateBlocker(record clusterVMRecord, owner string) error {
	switch {
	case record.ClusterID == "":
		return errors.New("the cluster master has no record of this VM")
	case record.HostID != owner:
		return errors.New("this VM is now on another host (" + record.HostID + "); refresh the page, then make the change again")
	case record.PendingRecovery != nil:
		return errors.New("a snapshot task of this VM is not finished (task " + record.PendingRecovery.OperationID + "); wait for it or retry it, then make the change again")
	case record.PendingStartOperationID != "":
		return errors.New("this VM is starting (task " + record.PendingStartOperationID + "); wait for it to start, then make the change again")
	case record.State != "defined" && record.State != "stopped" && record.State != "running":
		return errors.New("this VM is " + record.State + "; wait until it is running or stopped, then make the change again")
	}
	return nil
}

func reserveClusterVMUpdate(record *clusterVMRecord, owner, operationID string, next protocol.VMCreateSpec, detachedClaim ...*ClusterDetachedDiskClaim) error {
	if err := clusterVMUpdateBlocker(*record, owner); err != nil {
		return err
	}
	if !validClusterVMUpdateOperation(operationID) || next.ID != record.VMID || next.ClusterID != record.ClusterID || next.HostID != owner {
		return errors.New("this change does not name this VM, its cluster and its host")
	}
	if next.Revision != record.Spec.Revision+1 {
		return errors.New("this VM was changed after you opened it; refresh the page, then make the change again")
	}
	if err := protocol.ValidateVMSpec(next); err != nil {
		return err
	}
	if err := clusterVMMigrationBusy(*record); err != nil {
		return err
	}
	var claim *ClusterDetachedDiskClaim
	if len(detachedClaim) > 0 && detachedClaim[0] != nil {
		c := *detachedClaim[0]
		claim = &c
	}
	if record.PendingUpdate != nil {
		if record.PendingUpdate.OperationID == operationID && reflect.DeepEqual(record.PendingUpdate.Next, next) && reflect.DeepEqual(record.PendingUpdate.DetachedClaim, claim) {
			return nil
		}
		return errors.New("an earlier change to this VM has not finished yet (task " + record.PendingUpdate.OperationID + "); open that task to see why")
	}
	record.PendingUpdate = &clusterVMPendingUpdate{OperationID: operationID, Next: next, DetachedClaim: claim}
	record.LastAbortedUpdate = nil
	return nil
}

// reserveOrSeedClusterVMUpdate creates a first cluster owner record only from the
// authenticated member's current-generation inventory. The caller-supplied
// Previous is a comparison value, never an authority to adopt or transfer a
// local VM definition.
func reserveOrSeedClusterVMUpdate(state *clusterVMState, membership protocol.ClusterMembership, record *clusterVMRecord, exists bool, owner, operationID string, previous, next *protocol.VMCreateSpec, detachedClaim ...*ClusterDetachedDiskClaim) error {
	if previous == nil || next == nil || previous.ID != next.ID || previous.ClusterID != next.ClusterID || previous.HostID != owner || next.HostID != owner || next.Revision != previous.Revision+1 || protocol.ValidateVMSpec(*previous) != nil {
		return errors.New("this VM was changed after you opened it; refresh the page, then make the change again")
	}
	if exists {
		if !clusterVMRecordMatchesSpec(*record, *previous) {
			return errors.New("this VM change does not match the cluster master's record of the VM")
		}
		return reserveClusterVMUpdate(record, owner, operationID, *next, detachedClaim...)
	}
	memberReady := false
	for _, member := range membership.Members {
		if member.HostID == owner && member.Status == "ready" && member.Generation == membership.Generation {
			memberReady = true
		}
	}
	inv, inventoryOK := state.Inventory[owner]
	if !memberReady || !inventoryOK || inv.Generation != membership.Generation || inv.HostID != owner || !reflect.DeepEqual(findClusterVMInventorySpec(inv, previous.ID), *previous) {
		return errors.New("VM update requires an exact current owner inventory")
	}
	observed := inv.Observed[previous.ID]
	if observed != "running" && observed != "shut off" {
		return errors.New("VM update owner runtime observation is unavailable")
	}
	stateName := "stopped"
	if observed == "running" {
		stateName = "running"
	}
	*record = clusterVMRecord{ClusterID: previous.ClusterID, VMID: previous.ID, HostID: owner, State: stateName, Autostart: previous.Autostart, Epoch: 1, Spec: *previous}
	return reserveClusterVMUpdate(record, owner, operationID, *next, detachedClaim...)
}

func findClusterVMInventorySpec(inv clusterVMInventory, id string) protocol.VMCreateSpec {
	var found protocol.VMCreateSpec
	for _, vm := range inv.VMs {
		if vm.ID != id {
			continue
		}
		if found.ID != "" {
			return protocol.VMCreateSpec{}
		}
		found = vm
	}
	return found
}

func commitClusterVMUpdate(record *clusterVMRecord, owner string, evidence vmhost.VMUpdateEvidence) error {
	if record.ClusterID == "" || record.HostID != owner || record.PendingUpdate == nil || !clusterVMUpdateEvidenceMatches(*record, *record.PendingUpdate, evidence) {
		return errors.New("this VM change does not match the cluster master's record of the VM")
	}
	dropNICAdmission(record, record.PendingUpdate.OperationID)
	record.Spec, record.Autostart, record.PendingUpdate = evidence.Current, evidence.Current.Autostart, nil
	return nil
}

// abortClusterVMUpdate releases only a journal-proven failed, unapplied update.
// Timeouts, needs_attention, and any evidence of a newer definition deliberately
// leave the pending record in place: another execution could still have changed
// the guest and must be reconciled rather than retried as a new update.
func abortClusterVMUpdate(record *clusterVMRecord, owner string, evidence vmhost.VMUpdateEvidence) error {
	if record.ClusterID == "" || record.HostID != owner || evidence.Status != "failed" || !reflect.DeepEqual(evidence.Previous, record.Spec) || evidence.Current.ID != record.VMID || evidence.Current.ClusterID != record.ClusterID || evidence.Current.HostID != record.HostID || evidence.Current.Revision != record.Spec.Revision+1 || protocol.ValidateVMSpec(evidence.Current) != nil {
		return errors.New("this VM change does not match the cluster master's record of the VM")
	}
	if record.PendingUpdate == nil {
		// Retrying an exact authenticated abort after its response was lost is a
		// read/compare acknowledgement. It cannot release a later reservation.
		if record.LastAbortedUpdate != nil && evidence.OperationID == record.LastAbortedUpdate.OperationID && reflect.DeepEqual(evidence.Current, record.LastAbortedUpdate.Next) {
			return nil
		}
		return errors.New("this VM change does not match the cluster master's record of the VM")
	}
	if evidence.OperationID != record.PendingUpdate.OperationID || !reflect.DeepEqual(evidence.Current, record.PendingUpdate.Next) {
		return errors.New("this VM change does not match the cluster master's record of the VM")
	}
	dropNICAdmission(record, record.PendingUpdate.OperationID)
	record.LastAbortedUpdate = record.PendingUpdate
	record.PendingUpdate = nil
	return nil
}

// recoverClusterVMUpdate accepts only a journal-backed, one-revision successor
// from the already recorded owner. It is the bounded recovery path for an
// update applied without a recorded update reservation; inventory
// alone never reaches this function.
func recoverClusterVMUpdate(record *clusterVMRecord, owner string, evidence vmhost.VMUpdateEvidence) error {
	if record.ClusterID == "" || record.HostID != owner || record.PendingUpdate != nil || evidence.Status != "succeeded" || !validClusterVMUpdateOperation(evidence.OperationID) || !reflect.DeepEqual(evidence.Previous, record.Spec) || evidence.Current.ID != record.VMID || evidence.Current.ClusterID != record.ClusterID || evidence.Current.HostID != record.HostID || evidence.Current.Revision != record.Spec.Revision+1 || protocol.ValidateVMSpec(evidence.Current) != nil {
		return errors.New("this VM change does not match the cluster master's record of the VM")
	}
	record.Spec, record.Autostart = evidence.Current, evidence.Current.Autostart
	return nil
}

// heldVMChangeError is the task error of a change that failed on its host while the master still
// holds the VM for it: the failure's own reason first, then why the VM is still held.
func heldVMChangeError(reason string, held error) string {
	if reason == "" {
		reason = "The change failed on the VM's host."
	}
	if !strings.HasSuffix(reason, ".") {
		reason += "."
	}
	return resultError(reason + " Nex unlocks the VM as soon as it has confirmed that nothing changed: " + held.Error() + ".")
}

// unconfirmedVMChangeError is the task error of a change made on its host that the master has not recorded.
func unconfirmedVMChangeError(err error) string {
	return resultError("The change was made on the VM's host, but the cluster master has not recorded it yet: " + err.Error())
}

// errStartDuringChange refuses a start while the master still waits for the outcome of an edit.
const errStartDuringChange = "an earlier change to this VM has not finished yet; wait for it to finish, then start the VM"

var clusterVMMu sync.Mutex

const clusterVMAutostartAttemptLimit = 4 << 10

type clusterVMAutostartAttempt struct {
	VMID   string `json:"vm_id"`
	BootID string `json:"boot_id"`
}

var clusterVMAutostartMu sync.Mutex
var clusterVMAutostartBootID = func() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	bootID := strings.TrimSpace(string(b))
	if err != nil || !validClusterVMAutostartID(bootID) {
		return "", errors.New("local boot identity is unavailable")
	}
	return bootID, nil
}
var clusterVMAutostartOwner = func(uid uint32) bool {
	return uid == 0 || uid == uint32(os.Geteuid())
}

func validClusterVMAutostartID(id string) bool {
	return id == strings.ToLower(id) && uuidLike(id)
}

// ClaimClusterVMAutostartAttempt durably records one autostart reconciliation for
// vmID during the current OS boot. A failed claim is fail-closed: callers must
// not infer that a restart of the agent is permission to start a stopped VM.
func ClaimClusterVMAutostartAttempt(stateDir, vmID string) (bool, error) {
	if !validClusterVMAutostartID(vmID) {
		return false, errors.New("invalid cluster VM identity")
	}
	bootID, err := clusterVMAutostartBootID()
	if err != nil {
		return false, err
	}

	clusterVMAutostartMu.Lock()
	defer clusterVMAutostartMu.Unlock()
	dir, err := clusterVMAutostartAttemptDir(stateDir)
	if err != nil {
		return false, err
	}
	path := filepath.Join(dir, vmID+"-"+bootID+".json")
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		if errors.Is(err, syscall.EEXIST) {
			return clusterVMAutostartAttemptExists(path, vmID, bootID)
		}
		return false, err
	}
	f := os.NewFile(uintptr(fd), path)
	b, err := json.Marshal(clusterVMAutostartAttempt{VMID: vmID, BootID: bootID})
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		// Do not remove a partial claim: a later attempt must fail closed rather
		// than treat an interrupted durable write as permission to start.
		return false, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return false, err
	}
	return true, nil
}

// clusterVMAutostartAttempted reports whether vmID's attempt for this boot is already
// recorded, without recording one. An unreadable record is an error, never "not attempted".
func clusterVMAutostartAttempted(stateDir, vmID string) (bool, error) {
	if !validClusterVMAutostartID(vmID) {
		return false, errors.New("invalid cluster VM identity")
	}
	bootID, err := clusterVMAutostartBootID()
	if err != nil {
		return false, err
	}
	clusterVMAutostartMu.Lock()
	defer clusterVMAutostartMu.Unlock()
	dir, err := clusterVMAutostartAttemptDir(stateDir)
	if err != nil {
		return false, err
	}
	path := filepath.Join(dir, vmID+"-"+bootID+".json")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return false, nil
	}
	if _, err := clusterVMAutostartAttemptExists(path, vmID, bootID); err != nil {
		return false, err
	}
	return true, nil
}

// releaseClusterVMAutostartAttempt is only for a native start proven refused
// before power execution and acknowledged stopped by the master.
func releaseClusterVMAutostartAttempt(stateDir, vmID string) error {
	if !validClusterVMAutostartID(vmID) {
		return errors.New("invalid cluster VM identity")
	}
	bootID, err := clusterVMAutostartBootID()
	if err != nil {
		return err
	}
	clusterVMAutostartMu.Lock()
	defer clusterVMAutostartMu.Unlock()
	dir, err := clusterVMAutostartAttemptDir(stateDir)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, vmID+"-"+bootID+".json")
	if _, err := clusterVMAutostartAttemptExists(path, vmID, bootID); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func clusterVMAutostartAttemptDir(stateDir string) (string, error) {
	if err := trustedClusterVMAutostartStateDir(stateDir); err != nil {
		return "", errors.New("Core state directory is unsafe")
	}
	dir := filepath.Join(stateDir, "cluster/vm-autostart-attempts")
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	if err := trustedClusterVMAutostartDir(dir); err != nil {
		return "", errors.New("cluster VM autostart state directory is unsafe")
	}
	return dir, nil
}

func clusterVMAutostartAttemptExists(path, vmID, bootID string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0600 || !clusterVMAutostartOwned(info) {
		return false, errors.New("cluster VM autostart attempt is unsafe")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var stat syscall.Stat_t
	if err = syscall.Fstat(fd, &stat); err != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFREG || stat.Mode&0077 != 0 || !clusterVMAutostartOwner(stat.Uid) {
		return false, errors.New("cluster VM autostart attempt changed or is unsafe")
	}
	b, err := io.ReadAll(io.LimitReader(f, clusterVMAutostartAttemptLimit+1))
	if err != nil || len(b) > clusterVMAutostartAttemptLimit {
		return false, errors.New("cluster VM autostart attempt is unreadable")
	}
	var attempt clusterVMAutostartAttempt
	if json.Unmarshal(b, &attempt) != nil || attempt.VMID != vmID || attempt.BootID != bootID {
		return false, errors.New("cluster VM autostart attempt is invalid")
	}
	return false, nil
}

func clusterVMAutostartOwned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && clusterVMAutostartOwner(stat.Uid)
}

func trustedClusterVMAutostartDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 || !clusterVMAutostartOwned(info) {
		return errors.New("unsafe private directory")
	}
	return nil
}

func trustedClusterVMAutostartStateDir(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("unsafe Core state directory path")
	}
	if err := trustedClusterVMAutostartDir(path); err != nil {
		return err
	}
	// A writable ancestor may rename the state directory between validation and
	// creation. Sticky parents protect an entry owned by this Core; all other
	// ancestors must not be writable by group or other users.
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("unsafe Core state parent")
		}
		if info.Mode().Perm()&0022 != 0 {
			if info.Mode()&os.ModeSticky == 0 || !clusterVMAutostartOwned(info) {
				return errors.New("writable Core state parent is unsafe")
			}
		}
		if parent == "/" {
			return nil
		}
	}
}

// pruneClusterVMOwners removes owner records for VMs their owner has provably deleted. The
// rule is positive evidence only, never absence: a record is removed when the host that
// just published its inventory is the record's owner, that inventory carries a succeeded
// vm-delete tombstone (or a create it proved failed before allocating) for the same cluster
// and host, and no other host's stored inventory still defines that VM. A deleted VM ID
// can never be defined again on the same host, so the tombstone cannot prune a later VM,
// and a pending update for it can no longer take effect.
// Everything else is kept: an unreported, unreachable or mid-placement VM keeps its owner
// record, because a lost record is a lost fence. It returns the pruned IDs.
func pruneClusterVMOwners(state *clusterVMState, observedHost string) []string {
	inventory, ok := state.Inventory[observedHost]
	if !ok || len(inventory.Deleted) == 0 {
		return nil
	}
	defined := map[string]bool{}
	for host, inv := range state.Inventory {
		if host == observedHost {
			continue
		}
		for _, vm := range inv.VMs {
			defined[vm.ID] = true
		}
	}
	var pruned []string
	for _, id := range inventory.Deleted {
		record, exists := state.VMs[id]
		if !exists || record.HostID != observedHost || defined[id] {
			continue
		}
		// A tombstone cannot discard unresolved snapshot state; a settled catalog goes with
		// the deleted VM.
		if clusterVMSnapshotUnresolved(record) || record.PendingMigration != nil || record.PendingCrossSite != nil {
			continue
		}
		delete(state.VMs, id)
		pruned = append(pruned, id)
	}
	return pruned
}

func clusterVMSnapshotUnresolved(record clusterVMRecord) bool {
	return record.PendingRecovery != nil || record.PendingSnapshot != nil
}

func clusterVMHasSnapshotState(record clusterVMRecord) bool {
	return clusterVMSnapshotUnresolved(record) || len(record.Snapshots) != 0
}

const clusterVMStatSettleWindow = 50 * time.Millisecond

type clusterVMFileStamp struct {
	dev       uint64
	ino       uint64
	size      int64
	mtimeSec  int64
	mtimeNsec int64
	ctimeSec  int64
	ctimeNsec int64
}

func (s clusterVMFileStamp) mtime() time.Time {
	return time.Unix(s.mtimeSec, s.mtimeNsec)
}

func (s clusterVMFileStamp) ctime() time.Time {
	return time.Unix(s.ctimeSec, s.ctimeNsec)
}

type clusterVMPoweredOffEntry struct {
	stamp         clusterVMFileStamp
	poweredOff    map[string]time.Time
	statTrustable bool
}

// clusterVMPoweredOffMu is a leaf-only mutex guarding clusterVMPoweredOffCache;
// it must never acquire any other lock or perform I/O while held.
var (
	clusterVMPoweredOffMu    sync.Mutex
	clusterVMPoweredOffCache = map[string]clusterVMPoweredOffEntry{}
	clusterVMFileReads       atomic.Int64
)

func clusterVMFileStampFromInfo(info os.FileInfo) (clusterVMFileStamp, bool) {
	if info == nil || !info.Mode().IsRegular() {
		return clusterVMFileStamp{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return clusterVMFileStamp{}, false
	}
	return clusterVMFileStamp{
		dev:       uint64(st.Dev),
		ino:       uint64(st.Ino),
		size:      int64(st.Size),
		mtimeSec:  int64(st.Mtim.Sec),
		mtimeNsec: int64(st.Mtim.Nsec),
		ctimeSec:  int64(st.Ctim.Sec),
		ctimeNsec: int64(st.Ctim.Nsec),
	}, true
}

func clonePoweredOff(src map[string]time.Time) map[string]time.Time {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]time.Time, len(src))
	for host, at := range src {
		dst[host] = at
	}
	return dst
}

func getClusterVMPoweredOffCache(dir string) (clusterVMPoweredOffEntry, bool) {
	clusterVMPoweredOffMu.Lock()
	entry, ok := clusterVMPoweredOffCache[dir]
	clusterVMPoweredOffMu.Unlock()
	return entry, ok
}

func setClusterVMPoweredOffCache(dir string, stamp clusterVMFileStamp, poweredOff map[string]time.Time, statTrustable bool) {
	clusterVMPoweredOffMu.Lock()
	clusterVMPoweredOffCache[dir] = clusterVMPoweredOffEntry{
		stamp:         stamp,
		poweredOff:    poweredOff,
		statTrustable: statTrustable,
	}
	clusterVMPoweredOffMu.Unlock()
}

func deleteClusterVMPoweredOffCache(dir string) {
	clusterVMPoweredOffMu.Lock()
	delete(clusterVMPoweredOffCache, dir)
	clusterVMPoweredOffMu.Unlock()
}

func clusterVMFile(s *Store) string { return filepath.Join(s.dir, "cluster/vms.json") }
func loadClusterVMs(s *Store) (clusterVMState, error) {
	state, _, _, _, err := loadClusterVMsWithStamp(s)
	return state, err
}

func loadClusterVMsWithStamp(s *Store) (clusterVMState, clusterVMFileStamp, bool, bool, error) {
	out := clusterVMState{VMs: map[string]clusterVMRecord{}, Inventory: map[string]clusterVMInventory{}}
	beforeRead := time.Now()
	f, err := os.Open(clusterVMFile(s))
	if os.IsNotExist(err) {
		return out, clusterVMFileStamp{}, false, false, nil
	}
	if err != nil {
		return out, clusterVMFileStamp{}, false, false, err
	}
	defer f.Close()
	clusterVMFileReads.Add(1)
	b, err := io.ReadAll(f)
	if err != nil {
		return out, clusterVMFileStamp{}, true, false, err
	}
	info, statErr := f.Stat()
	stamp, stampOK := clusterVMFileStampFromInfo(info)
	statTrustable := statErr == nil && stampOK && info.Mode().IsRegular() && int64(len(b)) == info.Size() &&
		beforeRead.Sub(stamp.ctime()) >= clusterVMStatSettleWindow &&
		beforeRead.Sub(stamp.mtime()) >= clusterVMStatSettleWindow
	if json.Unmarshal(b, &out) != nil || out.VMs == nil {
		return out, stamp, true, false, errors.New("invalid cluster VM state")
	}
	for _, record := range out.VMs {
		if err := validateNICAdmissions(record); err != nil {
			return out, stamp, true, false, err
		}
	}
	if out.Inventory == nil {
		out.Inventory = map[string]clusterVMInventory{}
	}
	if err := validateNICRefusals(out.NICRefusals); err != nil {
		return out, stamp, true, false, err
	}
	return out, stamp, true, statTrustable, nil
}
func saveClusterVMs(s *Store, state clusterVMState) error {
	if err := clusterVMRecoverySettlementHeadroom(s, state); err != nil {
		return err
	}
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if err := vmhost.AtomicWrite(clusterVMFile(s), b, 0600); err != nil {
		deleteClusterVMPoweredOffCache(s.dir)
		return err
	}
	deleteClusterVMPoweredOffCache(s.dir)
	// The master's recovery manifests follow its VM records, written off this lock.
	requestClusterStorageManifests(s)
	return nil
}

// clusterVMRecoverySettlementProjection reserves each pending VM's largest current,
// completed or no-effects-failure representation. Independent recoveries may settle
// in any order, so pending deletion shrinkage never offsets another VM's growth.
// It returns nil when no recovery is pending. Callers hold clusterVMMu.
func clusterVMRecoverySettlementProjection(state clusterVMState) (json.RawMessage, error) {
	var prospective map[string]clusterVMRecord
	for id, record := range state.VMs {
		if record.PendingRecovery == nil && record.PendingRecoveryResultSpec != nil {
			return nil, errors.New("snapshot revert result definition has no pending reservation")
		}
		if record.PendingRecovery == nil {
			continue
		}
		if prospective == nil {
			prospective = make(map[string]clusterVMRecord, len(state.VMs))
			for otherID, other := range state.VMs {
				prospective[otherID] = other
			}
		}
		var descriptor *protocol.ClusterVMSnapshot
		var resultSpec *protocol.VMCreateSpec
		outcome := "failed-before-effects"
		if record.PendingRecovery.Kind == "snapshot-create" && record.PendingRecovery.AdmissionRefusal == "" {
			if record.PendingSnapshot == nil {
				return nil, errors.New("pending snapshot create has no durable descriptor")
			}
			copy := *record.PendingSnapshot
			descriptor = &copy
			outcome = "completed"
		} else if record.PendingRecovery.Kind == "snapshot-revert" {
			if record.PendingRecoveryResultSpec == nil {
				return nil, errors.New("pending snapshot revert has no derived result definition")
			}
			copy := *record.PendingRecoveryResultSpec
			resultSpec = &copy
			outcome = "completed"
		} else if record.PendingRecovery.Kind == "snapshot-delete" {
			outcome = "completed"
		}
		evidence := protocol.ClusterVMRecoveryEvidence{
			Reservation: *record.PendingRecovery, Outcome: outcome, JournalSHA256: strings.Repeat("0", 64), Snapshot: descriptor, ResultSpec: resultSpec,
		}
		current, err := json.Marshal(record)
		if err != nil {
			return nil, err
		}
		largest, largestSize := record, len(current)
		failure := protocol.ClusterVMRecoveryEvidence{Reservation: *record.PendingRecovery,
			Outcome: "failed-before-effects", JournalSHA256: strings.Repeat("0", 64)}
		for i, terminal := range [...]protocol.ClusterVMRecoveryEvidence{evidence, failure} {
			if i == 1 && outcome == "failed-before-effects" {
				break
			}
			candidate := record
			if err := settleClusterVMRecovery(&candidate, record.HostID, terminal); err != nil {
				return nil, errors.New("pending snapshot recovery has invalid terminal replica intent")
			}
			encoded, err := json.Marshal(candidate)
			if err != nil {
				return nil, err
			}
			if len(encoded) > largestSize {
				largest, largestSize = candidate, len(encoded)
			}
		}
		prospective[id] = largest
	}
	if prospective == nil {
		return nil, nil
	}
	vmBytes, err := json.Marshal(prospective)
	if err != nil || len(vmBytes) > protocol.ClusterReplicaLimit {
		return nil, errors.New("too many snapshots are pending; wait for some to finish")
	}
	return vmBytes, nil
}

// clusterVMRecoverySettlementHeadroom prevents later owner writes from consuming the
// replica capacity already promised to a pending snapshot's terminal catalog entry.
func clusterVMRecoverySettlementHeadroom(s *Store, state clusterVMState) error {
	pending := false
	for _, record := range state.VMs {
		if record.PendingRecovery == nil && record.PendingRecoveryResultSpec != nil {
			return errors.New("snapshot revert result definition has no pending reservation")
		}
		pending = pending || record.PendingRecovery != nil
	}
	if !pending {
		return nil
	}
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.Valid() != nil || peer.Membership.ClusterID != s.State.ClusterID {
		return errors.New("could not read the cluster settings while a snapshot is pending")
	}
	if peer.Membership.MasterHostID != s.State.HostID {
		return nil // Members do not write the master's cluster/vms.json owner projection.
	}
	vmBytes, err := clusterVMRecoverySettlementProjection(state)
	if err != nil {
		return err
	}
	replica, _, err := buildClusterAuthorityReplicaForMembership(s, peer.Membership, vmBytes)
	if err == nil {
		err = clusterAuthorityReplicaFitsAddressedBodies(s, replica, peer.CAKeyPEM)
	}
	if errors.Is(err, errClusterAuthorityCaptureChanged) {
		return err
	}
	if err != nil {
		return errors.New("pending snapshots would exceed the cluster replica limit when settled")
	}
	return nil
}

func clusterSharedVM(ctx context.Context, s *Store, cmd protocol.Command) (protocol.VMCreateSpec, bool, error) {
	var v protocol.VMCreateSpec
	if cmd.VM != nil {
		v = *cmd.VM
	} else if cmd.Power != nil {
		state, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
		if !managedVMChecksReady(checks) {
			return v, false, errors.New("managed VM state is unavailable")
		}
		for _, candidate := range state.VMs {
			if candidate.ID == cmd.Power.VMID {
				v = candidate
				break
			}
		}
	} else if cmd.Delete != nil || cmd.ReleaseRetained != nil {
		id := ""
		if cmd.Delete != nil {
			id = cmd.Delete.VMID
		} else {
			id = cmd.ReleaseRetained.VMID
		}
		state, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
		if !managedVMChecksReady(checks) {
			return v, false, errors.New("managed VM state is unavailable")
		}
		for _, candidate := range state.VMs {
			if candidate.ID == id {
				v = candidate
				break
			}
		}
	} else if cmd.VMMedia != nil || cmd.DiskDetach != nil || cmd.DiskAttach != nil {
		id := ""
		switch {
		case cmd.VMMedia != nil:
			id = cmd.VMMedia.VMID
		case cmd.DiskDetach != nil:
			id = cmd.DiskDetach.VMID
		case cmd.DiskAttach != nil:
			id = cmd.DiskAttach.VMID
		}
		state, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
		if !managedVMChecksReady(checks) {
			return v, false, errors.New("managed VM state is unavailable")
		}
		for _, candidate := range state.VMs {
			if candidate.ID == id {
				v = candidate
				break
			}
		}
	}
	if v.ID == "" {
		return v, false, nil
	}
	state, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	if !managedVMChecksReady(checks) {
		return v, false, errors.New("managed storage state is unavailable")
	}
	definitions := []protocol.VMCreateSpec{v}
	if cmd.Kind == "vm-update" {
		for _, current := range state.VMs {
			if current.ID == v.ID {
				definitions = append(definitions, current)
				break
			}
		}
	}
	for _, definition := range definitions {
		for _, disk := range definition.Disks {
			for _, storage := range state.Storage {
				if storage.ID == disk.StorageID && isClusterSharedStorage(storage) {
					return v, true, nil
				}
			}
		}
	}
	// A VM which ever used a successfully registered cluster-shared repository
	// remains cluster-owned after an edit removes its final shared disk or after
	// that repository is detached. The proof is read-only managed history, not
	// a member policy cache.
	if cmd.Kind == "vm-update" || cmd.Power != nil || cmd.Delete != nil || cmd.ReleaseRetained != nil || cmd.VMMedia != nil || cmd.DiskDetach != nil || cmd.DiskAttach != nil {
		used, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).VMHasClusterSharedStorageHistory(ctx, v.ID)
		if err != nil {
			return v, false, errors.New("managed VM shared-storage history is unavailable")
		}
		if used {
			return v, true, nil
		}
	}
	return v, false, nil
}

func clusterVMUpdatePrevious(ctx context.Context, s *Store, id string) (*protocol.VMCreateSpec, error) {
	state, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	if !managedVMChecksReady(checks) {
		return nil, errors.New("managed VM state is unavailable")
	}
	for _, candidate := range state.VMs {
		if candidate.ID == id {
			previous := candidate
			return &previous, nil
		}
	}
	return nil, errors.New("managed VM definition is unavailable")
}

// ManagedEngine always reports observational checks.  Healthy observations are
// positive evidence; only failed or unknown journal/libvirt state blocks a
// shared-disk execution admission.
func managedVMChecksReady(checks []protocol.Check) bool {
	if len(checks) == 0 {
		return false
	}
	for _, check := range checks {
		if check.Status != "healthy" && check.Status != "passed" {
			return false
		}
	}
	return true
}

func isClusterSharedStorage(s protocol.StorageRegistration) bool {
	return protocol.IsClusterSharedStorage(s)
}

// clusterVMExecutionContext binds a VM operation to the cluster's storage leases. It is
// deliberately derived from the local managed journal, never from the client command.
func clusterVMExecutionContext(ctx context.Context, s *Store, v protocol.VMCreateSpec) (context.Context, error) {
	ctx, err := clusterVMExecutionContextWithLeaseResources(ctx, s, v, false)
	if err != nil {
		return ctx, err
	}
	return privateNetworkExecutionContext(ctx, s, v)
}

func clusterVMExecutionContextWithLeaseResources(ctx context.Context, s *Store, v protocol.VMCreateSpec, initializeVMResources bool) (context.Context, error) {
	ctx, release, guardErr := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if guardErr != nil {
		return ctx, guardErr
	}
	defer release()
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil, errors.New("managed storage state is unavailable")
	}
	if leaseCtx, err := joinClusterVMStorageLease(ctx, s, v, storage, initializeVMResources); err != nil {
		return nil, err
	} else if leaseCtx != nil {
		ctx = leaseCtx
	}
	return ctx, nil
}

// joinClusterVMStorageLease is the native seam of clusterVMStorageLeaseContext, which checks the NFS
// mounts and joins their sanlock lockspaces; a test replaces it so none does either.
var joinClusterVMStorageLease = clusterVMStorageLeaseContext

func clusterVMStorageLeaseContext(ctx context.Context, s *Store, vm protocol.VMCreateSpec, applied []protocol.StorageRegistration, initializeVMResources bool) (context.Context, error) {
	var nfs []protocol.StorageRegistration
	byID := make(map[string]protocol.StorageRegistration, len(applied))
	for _, registration := range applied {
		byID[registration.ID] = registration
	}
	for _, disk := range vm.Disks {
		registration, ok := byID[disk.StorageID]
		if ok && registration.Kind == protocol.StorageKindNFS && protocol.IsClusterSharedStorage(registration) {
			nfs = append(nfs, registration)
		}
	}
	if len(nfs) == 0 {
		return nil, nil
	}
	local, err := Membership(s)
	if err != nil {
		return nil, err
	}
	membership := local
	if local.MasterHostID != s.State.HostID {
		replica, replicaErr := loadClusterReplica(s)
		if replicaErr != nil || replica == nil || replica.Replica.ClusterID != local.ClusterID || replica.Replica.MemberHostID != s.State.HostID {
			return nil, errors.New("cluster storage-lease authority replica is unavailable")
		}
		membership = replica.Replica.Membership
	}
	lease := membership.StorageLease
	if lease == nil {
		// The master selects leases once two or more ready hosts report a watchdog. With none
		// selected then, no repository is one every host can use, and no VM runs on it unleased.
		ready := slices.DeleteFunc(slices.Clone(membership.Members), func(m protocol.ClusterMember) bool { return m.Status != "ready" })
		if len(ready) >= 2 && !slices.ContainsFunc(ready, func(m protocol.ClusterMember) bool { return !clusterStorageLeaseWatchdog(m.Watchdog) }) {
			return nil, storageNotReadyEverywhere(nfs[0].Name)
		}
		return nil, nil
	}
	// Any change to the selection, such as adding or removing NFS storage, prepares it again: every
	// ready host joins its lockspaces (sanlock takes about 20 seconds) and acknowledges it.
	if lease.PreparedGeneration == 0 || lease.Valid(membership.ClusterID) != nil {
		return nil, errors.New("VM storage leases are being prepared on this cluster; every host must be online to finish")
	}
	for _, registration := range nfs {
		if !slices.ContainsFunc(lease.Repositories, func(r protocol.ClusterStorageLeaseRepository) bool {
			return r.RepositoryID == registration.ID && r.RepositoryGeneration == registration.Generation
		}) {
			return nil, storageNotReadyEverywhere(registration.Name)
		}
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || self.Status != "ready" || self.SanlockHostID == 0 {
		return nil, errors.New("this host has no prepared sanlock membership identity")
	}
	if err := requireClusterStorageLeaseReset(ctx, self); err != nil {
		return nil, err
	}
	ids := make([]uint64, 0, len(membership.Members))
	for _, member := range membership.Members {
		if member.Status == "ready" {
			if member.SanlockHostID == 0 {
				return nil, errors.New("a ready cluster member has no stable sanlock host ID")
			}
			ids = append(ids, member.SanlockHostID)
		}
	}
	slices.Sort(ids)
	joinCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := prepareClusterStorageLeaseHost(joinCtx, s, membership, false); err != nil {
		return nil, err
	}
	joined := make([]vmhost.SanlockJoinedRepository, 0, len(lease.Repositories))
	for _, repository := range lease.Repositories {
		storage, ok := byID[repository.RepositoryID]
		if !ok || storage.Tombstone || storage.Generation != repository.RepositoryGeneration ||
			storage.Identity.String() != repository.RepositoryIdentity.String() || !clusterNFSIdentity(storage.Identity) || !protocol.IsClusterSharedStorage(storage) {
			return nil, errors.New("shared NFS VM storage does not match the prepared repository identity")
		}
		storage, err = vmhost.ValidateClusterStorageAccess(joinCtx, storage)
		if err != nil || storage.Identity.String() != repository.RepositoryIdentity.String() {
			return nil, errors.New("shared NFS VM repository is not mounted with the prepared identity")
		}
		path, err := vmhost.ResolveSanlockLockspacePath(joinCtx, storage.Path, repository.Lockspace)
		if err != nil {
			return nil, errors.New("shared NFS VM repository has no safe sanlock path")
		}
		status, err := vmhost.EnsureSanlockLockspace(joinCtx, vmhost.SanlockLockspaceConfig{
			Lockspace: repository.Lockspace, LeasePath: path, LocalHostID: self.SanlockHostID,
			HostIDs: ids, IsMaster: membership.MasterHostID == s.State.HostID, IOTimeout: uint32(lease.IOTimeoutSeconds),
		})
		if err != nil || status.HostID != self.SanlockHostID || status.HostState != "HOST_LIVE" {
			return nil, errors.New("this host has not joined every VM storage lockspace")
		}
		joined = append(joined, vmhost.SanlockJoinedRepository{
			RepositoryID: repository.RepositoryID, Lockspace: repository.Lockspace,
			HostID: status.HostID, Generation: status.Generation, HostState: status.HostState,
		})
	}
	return vmhost.WithClusterStorageLeaseConfig(ctx, membership.ClusterID, *lease, self.SanlockHostID, ids, joined, initializeVMResources), nil
}

// clusterMasterUnreachable is whether err is a failure to reach the master at all. Any answer,
// a refusal included, is the master's and is final; so is a peer that answered but failed the
// membership pin, or one whose answer this host could not record.
func clusterMasterUnreachable(err error) bool {
	var unreachable *url.Error
	var identity clusterPeerIdentityError
	var persistence *clusterHostLivenessPersistenceError
	return errors.As(err, &unreachable) && !errors.As(err, &identity) && !errors.As(err, &persistence)
}

// clusterVMDiskLockCovered reports whether a disk lock refuses a start of v while another host
// runs it: v has a disk and every disk is on shared LVM, whose exclusive volume activation fails
// while another host holds a volume, or on a cluster-shared NFS repository in the cluster's
// prepared storage lease, whose sanlock VM lease libvirt acquires as the guest starts. The lease
// is the one this host holds: a member's verified authority replica, the master's own
// membership. A host whose copy has no lease, or one not yet prepared, never learned it and is
// not covered.
func clusterVMDiskLockCovered(s *Store, v protocol.VMCreateSpec) bool {
	membership, err := Membership(s)
	if err != nil {
		return false
	}
	if membership.MasterHostID != s.State.HostID {
		replica, err := loadClusterReplica(s)
		if err != nil || replica == nil || !replica.Verified || replica.Replica.ClusterID != membership.ClusterID || replica.Replica.MemberHostID != s.State.HostID {
			return false
		}
		membership = replica.Replica.Membership
	}
	lease := membership.StorageLease
	leased := lease != nil && lease.PreparedGeneration != 0 && lease.Valid(membership.ClusterID) == nil
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return false
	}
	for _, disk := range v.Disks {
		i := slices.IndexFunc(storage, func(r protocol.StorageRegistration) bool { return r.ID == disk.StorageID })
		if i >= 0 && protocol.IsSharedLVM(storage[i]) {
			continue
		}
		if i < 0 || !leased || storage[i].StorageKind() != protocol.StorageKindNFS || !protocol.IsClusterSharedStorage(storage[i]) ||
			!slices.ContainsFunc(lease.Repositories, func(r protocol.ClusterStorageLeaseRepository) bool { return r.RepositoryID == disk.StorageID }) {
			return false
		}
	}
	return len(v.Disks) != 0
}

// clusterVMWithoutMaster admits, while the master cannot be reached (masterErr), this owner's
// start, reboot or force-reboot of the shared VM v when a disk lock covers every disk: the lock,
// not the master, then refuses the start while another host runs the guest. The owner is the host
// this host's journal names, checked against its own copy of the cluster's records as a local VM's
// start is. It writes nothing the master holds; the master records the run from this host's
// inventory.
func clusterVMWithoutMaster(s *Store, v protocol.VMCreateSpec, masterErr error) error {
	if v.ClusterID != s.State.ClusterID || v.HostID != s.State.HostID {
		return errors.New("VM power request does not match the local cluster owner")
	}
	if admitted, err := localClusterVMAdmission(s, v.ID, "vm-power"); err != nil {
		return err
	} else if !admitted {
		return fmt.Errorf("the cluster master cannot be reached, and this host holds no verified copy of the cluster's records: %w", masterErr)
	}
	if !clusterVMDiskLockCovered(s, v) {
		return fmt.Errorf("the cluster master cannot be reached, and VM %s has a disk no disk lock covers (only shared LVM and NFS in the cluster's prepared storage lease are); try again once the master answers: %w", v.ID, masterErr)
	}
	return nil
}

type masterlessFenceKey struct{}

// withMasterlessAdmission is the context a caller admits an operation with and then builds its
// execution context from: admitClusterVMWithoutMaster leaves in it the check it made, which
// clusterVMCommandExecutionContext makes again under the managed operations lock. A
// master-admitted operation leaves none.
func withMasterlessAdmission(ctx context.Context) context.Context {
	return context.WithValue(ctx, masterlessFenceKey{}, new(func() error))
}

// admitClusterVMWithoutMaster is admitClusterVMExecution's start, reboot or force-reboot of a
// shared VM while its master cannot be reached (clusterVMWithoutMaster). For a start Core writes
// the one-use start permit the libvirt hook requires of a shared guest itself; a reboot keeps the
// running guest and the locks it holds.
func admitClusterVMWithoutMaster(ctx context.Context, s *Store, cmd protocol.Command, v protocol.VMCreateSpec, masterErr error) (func(protocol.Result, error) error, error) {
	if err := clusterVMWithoutMaster(s, v, masterErr); err != nil {
		return nil, err
	}
	permitted := false
	if cmd.Power.Action == "start" {
		if err := confirmClusterCPUVendorPin(ctx, s, v); err != nil {
			return nil, fmt.Errorf("the VM's CPU change is not confirmed yet: %w", err)
		}
		// Only a guest that is off gets a permit: a running or sleeping one (the engine wakes it)
		// already runs here under its locks, and a permit left unconsumed would admit a later start.
		state, err := vmhost.ManagedVMState(ctx, v.ID)
		if err != nil {
			return nil, errors.New("managed VM runtime observation is unavailable")
		}
		permitted = state == "shut off"
	}
	if permitted {
		permit, err := randomPermit()
		if err == nil {
			err = vmhost.WriteClusterVMStartPermitAdmission(s.dir, s.State.ClusterID, s.State.HostID, v.ID, 1, permit)
		}
		if err != nil {
			return nil, err
		}
		forgetClusterVMStopped(s, v.ID)
	}
	if slot, ok := ctx.Value(masterlessFenceKey{}).(*func() error); ok {
		*slot = func() error { return clusterVMWithoutMaster(s, v, masterErr) }
	}
	return func(protocol.Result, error) error {
		if permitted {
			_ = vmhost.RemoveClusterVMStartPermit(s.dir, v.ID)
		}
		return nil
	}, nil
}

// admitUncreatedVMDelete admits the delete of a VM whose creation never finished on this host. The
// master is asked only before files on shared storage go, so a VM can always be deleted without its
// disks. It reports false for any other VM.
func admitUncreatedVMDelete(ctx context.Context, s *Store, req protocol.VMDeleteRequest) (bool, error) {
	v, files, uncreated, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).UncreatedVM(req.VMID)
	if err != nil || !uncreated {
		return false, err
	}
	if req.ClusterID != s.State.ClusterID || req.HostID != s.State.HostID {
		return true, errors.New("VM delete does not match the local cluster owner")
	}
	if err := uncreatedVMDeleteFence(s, req.VMID); err != nil {
		return true, err
	}
	if v == nil || !files || !req.DeleteDisks {
		return true, nil
	}
	_, shared, err := clusterSharedVM(ctx, s, protocol.Command{Kind: "vm-create", VM: v})
	if err == nil && shared {
		err = clusterVMRequestPeer(ctx, s, v.ID, "define", nil, false, v, nil)
	}
	if err != nil {
		return true, fmt.Errorf("the cluster master does not confirm that this host owns the VM's files; delete the VM again without deleting its disks (%w)", err)
	}
	return true, nil
}

// uncreatedVMDeleteFence refuses to delete a VM this host has no finished creation of when the
// cluster's records place it on another host: a VM that moved away leaves no journal here either.
func uncreatedVMDeleteFence(s *Store, vmID string) error {
	v, _, uncreated, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).UncreatedVM(vmID)
	if err != nil {
		return err
	}
	if !uncreated {
		return errors.New("the VM's creation has just finished; delete the VM again")
	}
	records, _, available, err := localClusterVMRecords(s)
	if err != nil {
		return err
	}
	if !available && v == nil {
		return errors.New("this host has no record of the VM and cannot check the cluster's; try again once the cluster master is reachable")
	}
	if record, found := records[vmID]; found && record.HostID != s.State.HostID {
		return errors.New("VM " + vmID + " is owned by host " + record.HostID)
	}
	return nil
}

func clusterVMCommandExecutionContext(ctx context.Context, s *Store, cmd protocol.Command) (context.Context, error) {
	v, shared, err := clusterSharedVM(ctx, s, cmd)
	if err != nil {
		return ctx, err
	}
	if cmd.Kind == "vm-delete" && cmd.Delete != nil && v.ID == "" {
		_, _, uncreated, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).UncreatedVM(cmd.Delete.VMID)
		if err != nil || !uncreated {
			return ctx, err
		}
		// Rechecked under the operations lock, which a move's cleanup of this host and the
		// reconciliation of the creation also take.
		return vmhost.WithAdmissionFence(ctx, func() error { return uncreatedVMDeleteFence(s, cmd.Delete.VMID) }), nil
	}
	if err := clusterVMStopOnly(s, cmd, v); err == nil {
		// A stop only reduces the locally observed execution set and writes no
		// start permit, so it never waits on a storage lease: an operator can
		// always stop the exact local owner. All state-changing admissions remain below.
		return ctx, nil
	} else if isClusterVMStopOnly(cmd) {
		if shared {
			return ctx, err
		}
		return ctx, nil
	}
	if shared {
		ctx, err = clusterVMExecutionContextWithLeaseResources(ctx, s, v, cmd.Kind == "vm-create" || cmd.Kind == "vm-update")
		if err != nil {
			return ctx, err
		}
		if slot, ok := ctx.Value(masterlessFenceKey{}).(*func() error); ok && *slot != nil {
			ctx = vmhost.WithAdmissionFence(ctx, *slot)
		}
	} else if v.ID != "" && (clusterVMStartsExecution(cmd) || cmd.Kind == "vm-update" || cmd.Kind == "vm-delete" || cmd.Kind == "vm-media") {
		// Recheck a local operation's records under the operations lock: a move's export takes
		// the same lock after its record reached this host, so the two never both proceed.
		ctx = vmhost.WithAdmissionFence(ctx, func() error { return clusterVMLocalFence(s, v.ID, cmd.Kind) })
	}
	if cmd.Kind == "vm-update" {
		current, currentErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).VMDefinition(v.ID)
		if currentErr == nil && vmhost.MediaEjectOnly(current, v) {
			return ctx, nil
		}
		if currentErr == nil && protocol.VMNICClaimsEqual(current, v) {
			return privateNetworkLocalVMContext(ctx, s, v, true)
		}
	}
	if cmd.Kind == "vm-power" && cmd.Power != nil && cmd.Power.Action == "start" {
		return privateNetworkLocalVMContext(ctx, s, v, false)
	}
	if v.ID != "" && (cmd.Kind == "vm-create" || cmd.Kind == "vm-update" || cmd.Kind == "snapshot-revert") {
		return privateNetworkExecutionContext(ctx, s, v)
	}
	return ctx, nil
}

// isClusterVMStopOnly identifies the two reducing-only power requests.  Reboot and
// force-reboot deliberately remain execution admissions: they can resume a writable VM.
func isClusterVMStopOnly(cmd protocol.Command) bool {
	return cmd.Kind == "vm-power" && cmd.Power != nil && (cmd.Power.Action == "shutdown" || cmd.Power.Action == "force-stop")
}

// clusterVMStartsExecution identifies the requests that begin a new execution on this host: a
// power start, the S3 wake AdmitClusterVMExecution turns a start into, and a create that asks
// for the guest to be started. A reboot or force-reboot needs a guest that is already
// running here, so it is not a new placement and maintenance never refuses it.
func clusterVMStartsExecution(cmd protocol.Command) bool {
	if cmd.Kind == "vm-create" {
		return cmd.VM != nil && cmd.VM.StartAfterCreate
	}
	return cmd.Kind == "vm-power" && cmd.Power != nil && (cmd.Power.Action == "start" || cmd.Power.Action == "wake")
}

// clusterVMStopOnly proves a stop request is for the exact locally journaled
// owner before allowing it to bypass storage-lease admission.  It
// does not contact or alter the master record; a fresh authenticated inventory
// observation reconciles a confirmed stop once the master is reachable.
func clusterVMStopOnly(s *Store, cmd protocol.Command, v protocol.VMCreateSpec) error {
	if !isClusterVMStopOnly(cmd) {
		return errors.New("VM power action is not stop-only")
	}
	if err := vmhost.ValidateManagedCommand(cmd); err != nil {
		return err
	}
	p := cmd.Power
	if v.ID == "" || p.VMID != v.ID || p.ClusterID != s.State.ClusterID || p.HostID != s.State.HostID || v.ClusterID != s.State.ClusterID || v.HostID != s.State.HostID {
		return errors.New("stop request does not match the local cluster VM owner")
	}
	return nil
}

func randomPermit() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return hex.EncodeToString(b), err
}
func uuidLike(id string) bool {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	return err == nil
}

// ClusterVMHandler is mounted by ClusterPeerHandler.  It accepts requests only from a ready member;
// the master writes the record before returning a start permit.  There is intentionally no
// expiry or timeout cleanup: unknown execution remains fenced.
func ClusterVMHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		member, err := AuthenticateClusterPeer(s, r)
		if err != nil {
			http.Error(w, "peer rejected", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == clusterVMPath+"inventory" {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			var inv clusterVMInventory
			if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&inv) != nil || inv.HostID != member.HostID {
				http.Error(w, "invalid VM inventory", http.StatusBadRequest)
				return
			}
			inv.powerFence = r.Header.Get(clusterVMInventoryFenceHeader)
			membership, err := Membership(s)
			if err != nil {
				http.Error(w, "membership unavailable", http.StatusConflict)
				return
			}
			if err = recordClusterVMInventory(s, membership, inv); err != nil {
				if errors.Is(err, errClusterVMSnapshotTombstone) {
					http.Error(w, err.Error(), http.StatusConflict)
					return
				}
				if errors.Is(err, errClusterVMInventoryIncomplete) || errors.Is(err, errClusterVMOwnersDeferred) {
					// The snapshot is durable but cannot activate owner
					// adoption until every current ready member has reported.
					w.WriteHeader(http.StatusAccepted)
					return
				}
				if errors.Is(err, errClusterVMInventoryStale) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(clusterVMInventoryReply{Membership: membership})
					return
				}
				http.Error(w, "VM inventory refused: "+err.Error(), http.StatusConflict)
				return
			}
			completeClusterVMReplicaRejoin(r.Context(), s, inv.HostID)
			if inv.RecoveryVMID != "" {
				w.Header().Set(clusterVMRecoveryManifestHeader, inv.RecoveryVMID)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(clusterVMInventoryReply{})
			return
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, clusterVMPath) && strings.HasSuffix(r.URL.Path, "/snapshots") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, clusterVMPath), "/snapshots")
			membership, membershipErr := Membership(s)
			if !uuidLike(id) || membershipErr != nil || membership.MasterHostID != s.State.HostID {
				http.Error(w, "snapshot catalog is unavailable on this host", http.StatusConflict)
				return
			}
			clusterVMMu.Lock()
			state, stateErr := loadClusterVMs(s)
			clusterVMMu.Unlock()
			if stateErr != nil {
				http.Error(w, "snapshot catalog is unavailable", http.StatusServiceUnavailable)
				return
			}
			record, ok := state.VMs[id]
			if !ok || record.ClusterID != membership.ClusterID {
				http.Error(w, "cluster VM snapshot catalog not found", http.StatusNotFound)
				return
			}
			if err := validateClusterVMSnapshotCatalog(record); err != nil {
				http.Error(w, "cluster VM snapshot catalog is invalid", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(clusterVMSnapshotCatalogOf(s, record))
			return
		}
		if strings.HasSuffix(r.URL.Path, clusterVMSnapshotHistoryPath) {
			serveClusterVMSnapshotHistory(w, r, s, member.HostID, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, clusterVMPath), "/snapshot-history"))
			return
		}
		id := strings.TrimPrefix(r.URL.Path, clusterVMPath)
		if id == "" || strings.ContainsAny(id, "/\\") {
			http.NotFound(w, r)
			return
		}
		var req clusterVMRequest
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !uuidLike(id) || json.NewDecoder(http.MaxBytesReader(w, r.Body, clusterVMSnapshotHistoryRequestLimit)).Decode(&req) != nil || req.VMID != id {
			http.Error(w, "invalid VM execution request", http.StatusBadRequest)
			return
		}
		if req.NICRefusal != nil || req.NICRefusalReplicated {
			http.Error(w, "invalid VM execution request", http.StatusBadRequest)
			return
		}
		if req.Action == "nic-refuse" {
			if !req.NormalizeNICs || req.FirstAttempt || !validClusterVMUpdateOperation(req.OperationID) || req.VM == nil || req.RequestVM != nil || req.VM.ID != id || req.VM.HostID != member.HostID || req.VM.ClusterID != s.State.ClusterID || protocol.ValidateVMSpec(*req.VM) != nil || req.RefusalReason == "" || len(req.RefusalReason) > 240 || strings.ContainsAny(req.RefusalReason, "\r\n\x00") {
				http.Error(w, "invalid NIC admission refusal request", http.StatusBadRequest)
				return
			}
			req.Action = "update-reserve"
			if req.Create {
				req.Action = "define"
			}
			req.RequestVM = req.VM
			writeNICInputRefusal(w, r, s, member.HostID, req, req.RefusalReason)
			return
		}
		if req.RefusalReason != "" {
			http.Error(w, "invalid VM execution request", http.StatusBadRequest)
			return
		}
		req.PlacementAccepted, req.UpdateAccepted, req.SpecMatch, req.SnapshotAccepted, req.SnapshotSettled = false, false, false, false, false
		if req.Action == "snapshot-cancel-unconfirmed" {
			if err := validateUnconfirmedSnapshotCancelRequest(req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			epoch, evidence, cancelErr := cancelUnconfirmedClusterVMSnapshotMaster(r.Context(), s, member.HostID, &member, 0, req)
			if cancelErr != nil {
				http.Error(w, placementError(cancelErr), http.StatusConflict)
				return
			}
			if evidence != nil {
				if ackErr := confirmClusterVMSnapshotCancelReplica(r.Context(), s, *evidence); ackErr != nil {
					w.Header().Set(clusterSnapshotSavedHeader, "1")
					http.Error(w, "snapshot state was saved but is not yet confirmed: "+placementError(ackErr), http.StatusConflict)
					return
				}
			}
			req.Epoch = epoch
			req.SnapshotSettled = true
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(req)
			return
		}
		// A definition placement is decided by the master for every VM, including
		// local-storage guests.  Do the bounded target RPC before the durable VM
		// lock; locks must never span a peer request.
		var placement clusterPlacementReply
		if req.Action == "define" && req.Create || req.Action == "update-reserve" {
			if req.NormalizeNICs {
				if req.VM == nil || req.RequestVM != nil {
					http.Error(w, "invalid NIC normalization request", http.StatusBadRequest)
					return
				}
				raw := *req.VM
				req.RequestVM = &raw
				normalized, normalizeErr := normalizeClusterVMRequest(s, raw, req.Previous, req.OperationID, req.Action == "define")
				if normalizeErr != nil {
					var refused nicInputRefusal
					if errors.As(normalizeErr, &refused) {
						writeNICInputRefusal(w, r, s, member.HostID, req, refused.Error())
						return
					}
					http.Error(w, normalizeErr.Error(), http.StatusConflict)
					return
				}
				req.RequestVM, req.VM = &raw, &normalized
			}
			membership, membershipErr := Membership(s)
			cmdKind := "vm-create"
			if req.Action == "update-reserve" {
				cmdKind = "vm-update"
			}
			command := protocol.Command{OperationID: req.OperationID, Kind: cmdKind, VM: req.VM, NormalizeNICs: req.NormalizeNICs, DiskDetach: req.DiskDetach, DiskAttach: req.DiskAttach}
			if membershipErr != nil || req.OperationID == "" || req.VM == nil {
				http.Error(w, "VM placement preflight is unavailable", http.StatusConflict)
				return
			}
			placement, membershipErr = clusterVMPlacement(r.Context(), s, membership, member, command)
			if membershipErr == nil {
				membershipErr = clusterVMPlacementStorageMatches(r.Context(), s, placement, *req.VM)
			}
			if membershipErr == nil && req.NormalizeNICs {
				membershipErr = verifyNormalizedNICClaims(r.Context(), s, membership, req.OperationID, *req.RequestVM, *req.VM, req.Previous, placement.Networks)
			}
			if membershipErr != nil {
				if req.NormalizeNICs {
					writeNICInputRefusal(w, r, s, member.HostID, req, placementError(membershipErr))
					return
				}
				http.Error(w, "VM placement preflight refused: "+placementError(membershipErr), http.StatusConflict)
				return
			}
		}
		var masterRepos []protocol.StorageRegistration
		if req.Action == "snapshot-reserve" {
			if err := admitClusterVMSnapshotHistory(s, req); err != nil {
				http.Error(w, placementError(err), http.StatusConflict)
				return
			}
			var repoErr error
			masterRepos, repoErr = clusterStorageManifestMasterRepos(s)
			if repoErr != nil {
				http.Error(w, placementError(repoErr), http.StatusServiceUnavailable)
				return
			}
		}
		// A delete-check refuses while a backup or restore run of the VM is pending. The backup
		// authority lock is taken before the VM lock everywhere, so read it first.
		deleteBackupBusy := false
		if req.Action == "delete-check" {
			busy, busyErr := clusterVMBackupBusy(s, id, "")
			if busyErr != nil {
				http.Error(w, busyErr.Error(), http.StatusConflict)
				return
			}
			deleteBackupBusy = busy
		}
		clusterBackupLocked := req.Action == "snapshot-settle"
		if clusterBackupLocked {
			clusterBackupAuthorityMu.Lock()
		}
		defer func() {
			if clusterBackupLocked {
				clusterBackupAuthorityMu.Unlock()
			}
		}()
		// A new or edited VM and a restore as new are admitted one at a time (restoreClaimRefusal).
		restoreAdmissionLocked := req.Action == "define" && req.Create || req.Action == "update-reserve"
		restoreCatchingUp := false
		if restoreAdmissionLocked {
			restoreAdmissionMu.Lock()
			restoreCatchingUp = clusterMasterCatchingUp(s)
		}
		defer func() {
			if restoreAdmissionLocked {
				restoreAdmissionMu.Unlock()
			}
		}()
		clusterVMMu.Lock()
		clusterVMLocked := true
		defer func() {
			if clusterVMLocked {
				clusterVMMu.Unlock()
			}
		}()
		// A frozen or handed-over cluster authority refuses new ownership and new start
		// permits here, inside the same lock section that would record them, which is what
		// makes the freeze an ordering guarantee rather than a hint.
		if err := requireClusterVMAuthorityWritable(s, req.Action, req.Create); err != nil {
			http.Error(w, placementError(err), http.StatusConflict)
			return
		}
		// All placement admission paths take the established VM → peer lock order.
		// Keep the peer lock through saveClusterVMs so membership cannot change between
		// the authenticated preflight and durable owner/reservation record.
		placementMutation := (req.Action == "define" && req.Create) || req.Action == "update-reserve"
		recoveryMutation := req.Action == "snapshot-settle"
		clusterPeerLocked := false
		defer func() {
			if clusterPeerLocked {
				clusterPeerMu.Unlock()
			}
		}()
		var currentMembership protocol.ClusterMembership
		refuseNICAdmission := func(reason string) {
			if clusterPeerLocked {
				clusterPeerMu.Unlock()
				clusterPeerLocked = false
			}
			clusterVMMu.Unlock()
			clusterVMLocked = false
			if restoreAdmissionLocked {
				restoreAdmissionMu.Unlock()
				restoreAdmissionLocked = false
			}
			writeNICInputRefusal(w, r, s, member.HostID, req, reason)
		}
		if placementMutation || recoveryMutation {
			clusterPeerMu.Lock()
			clusterPeerLocked = true
			peer, peerErr := loadClusterPeer(s)
			if peerErr != nil || peer.Membership.Valid() != nil {
				http.Error(w, "VM placement membership is unavailable", http.StatusConflict)
				return
			}
			currentMembership = peer.Membership
			if recoveryMutation && !clusterPeerMemberCurrent(currentMembership, member) {
				http.Error(w, "VM recovery owner is no longer a current cluster member", http.StatusConflict)
				return
			}
			if recoveryMutation {
				if refusal := clusterAuthorityWritable(peer); refusal != nil {
					http.Error(w, placementError(refusal), http.StatusConflict)
					return
				}
			}
		}
		state, err := loadClusterVMs(s)
		if err != nil {
			http.Error(w, "execution state unavailable", 500)
			return
		}
		if placementMutation && !placementMembershipMatches(s, currentMembership, placement.Generation, member) {
			http.Error(w, "VM placement membership changed before durable admission", http.StatusConflict)
			return
		}
		record, ok := state.VMs[id]
		if placement.Replay && (!ok || (req.Action == "update-reserve" && !placementReservationMatches(record, req.OperationID, req.VM))) {
			http.Error(w, "the cluster master has no record of where this VM was placed", http.StatusConflict)
			return
		}
		if ok && snapshotGrowthBlocksVMAction(record, req.Action) {
			http.Error(w, errVMSnapshotGrowthPending.Error(), http.StatusConflict)
			return
		}
		if ok && clusterVMMigrationGuarded(req.Action) {
			if err := clusterVMMigrationBusy(record); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		}
		if ok && record.PendingMigration != nil && (req.Action == "delete-check" || req.Action == "release") {
			http.Error(w, "VM migration cleanup is still pending", http.StatusConflict)
			return
		}
		switch req.Action {
		case "snapshot-reserve":
			ack, reserveErr := reserveClusterVMSnapshotWithReposLocked(s, member.HostID, req, masterRepos)
			if reserveErr != nil {
				http.Error(w, placementError(reserveErr), http.StatusConflict)
				return
			}
			req = ack
		case "snapshot-metadata":
			if req.Snapshot == nil || req.Snapshot.ValidFor("snapshot-metadata") != nil {
				http.Error(w, "invalid VM snapshot metadata update", http.StatusBadRequest)
				return
			}
			if !ok || record.HostID != member.HostID {
				http.Error(w, errSnapshotMetadataOwner.Error(), http.StatusConflict)
				return
			}
			updated, metaErr := applyClusterVMSnapshotMetadata(&record, *req.Snapshot)
			if metaErr != nil {
				http.Error(w, placementError(metaErr), http.StatusConflict)
				return
			}
			state.VMs[id] = record
			if err = saveClusterVMs(s, state); err != nil {
				http.Error(w, "execution state unavailable", 500)
				return
			}
			req.Snapshot = &protocol.VMSnapshotRequest{SnapshotID: updated.ID, Name: updated.Name, Description: updated.Description, Target: &updated}
			req.Epoch = record.Epoch
			if clusterPeerLocked {
				clusterPeerMu.Unlock()
				clusterPeerLocked = false
			}
			clusterVMMu.Unlock()
			clusterVMLocked = false
			ackErr := confirmClusterVMSnapshotMetadataReplica(r.Context(), s, id, updated)
			receipt := id
			if errors.Is(ackErr, errClusterStorageManifestNotApplicable) {
				receipt, ackErr = clusterVMRecoveryNotApplicable+id, nil
			}
			if ackErr != nil {
				http.Error(w, "The snapshot change is saved, but not finished: "+placementError(ackErr), http.StatusConflict)
				return
			}
			w.Header().Set(clusterVMRecoveryManifestHeader, receipt)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(req)
			return
		case "snapshot-settle":
			if req.RecoveryEvidence == nil || req.RecoveryEvidence.Reservation.VMID != id || req.RecoveryEvidence.Reservation.OwnerHostID != member.HostID {
				http.Error(w, "snapshot settlement does not match the authenticated VM owner", http.StatusConflict)
				return
			}
			if err := settleClusterVMSnapshotStateLocked(s, &state, currentMembership, member.HostID, *req.RecoveryEvidence, req.SnapshotHistory, req.Layout); err != nil {
				http.Error(w, placementError(err), http.StatusConflict)
				return
			}
			req.SnapshotSettled = true
		case "update-reserve":
			if _, refused := state.NICRefusals[req.OperationID]; refused {
				http.Error(w, "VM NIC operation is durably refused", http.StatusConflict)
				return
			}
			current := record
			if !ok && req.Previous != nil {
				current.Spec = *req.Previous
			}
			if req.VM != nil && requireNormalizedNICAdmission(current, *req.VM, req.NormalizeNICs) != nil {
				http.Error(w, "VM update requires normalized NIC admission", http.StatusConflict)
				return
			}
			if req.VM != nil {
				refusal := clusterNICClaimsRefusal(state, *req.VM)
				if refusal == nil && restoreClaimsChanged(current.Spec, *req.VM) {
					refusal = restoreClaimRefusal(s, currentMembership, *req.VM, restoreCatchingUp)
				}
				if refusal == nil && !placementReservationMatches(record, req.OperationID, req.VM) {
					refusal = sharedNetworkAdmission(s, currentMembership, member.HostID, current.Spec, *req.VM)
				}
				if errors.As(refusal, new(restoreClaimsUnavailable)) {
					http.Error(w, refusal.Error(), http.StatusServiceUnavailable)
					return
				}
				if refusal != nil {
					if req.NormalizeNICs {
						refuseNICAdmission(refusal.Error())
						return
					}
					http.Error(w, refusal.Error(), http.StatusConflict)
					return
				}
			}
			resourceErr := error(nil)
			if req.VM != nil {
				resourceErr = clusterResourceMutationRefusal(s, *req.VM)
			}
			claim, claimErr := detachedDiskClaim(state, req.Previous, req.DiskDetach, req.DiskAttach)
			if claimErr != nil {
				http.Error(w, claimErr.Error(), http.StatusConflict)
				return
			}
			reserveErr := resourceErr
			if req.VM == nil || !placementMutation {
				reserveErr = errors.New("the request does not carry the VM's new settings")
			}
			if reserveErr == nil {
				reserveErr = vmhost.ValidateManagedCommand(protocol.Command{OperationID: req.OperationID, Kind: "vm-update", VM: req.VM, DiskDetach: req.DiskDetach, DiskAttach: req.DiskAttach})
			}
			if reserveErr == nil {
				reserveErr = reserveOrSeedClusterVMUpdate(&state, currentMembership, &record, ok, member.HostID, req.OperationID, req.Previous, req.VM, claim)
			}
			if reserveErr != nil {
				if req.NormalizeNICs {
					refuseNICAdmission(placementError(reserveErr))
					return
				}
				http.Error(w, placementError(reserveErr), http.StatusConflict)
				return
			}
			state.VMs[id] = record
			if req.NormalizeNICs && record.PendingUpdate != nil {
				if err := recordNICAdmission(s, currentMembership, &state, &record, req.OperationID, *req.RequestVM, *req.VM); err != nil {
					http.Error(w, err.Error(), http.StatusConflict)
					return
				}
			}
			err = saveClusterVMs(s, state)
			if err == nil && record.PendingUpdate != nil {
				req.UpdateAccepted = true
				req.UpdateRevision = record.PendingUpdate.Next.Revision
				req.PlacementAccepted = true
			}
		case "update-commit":
			if !ok || req.Update == nil || commitClusterVMUpdate(&record, member.HostID, *req.Update) != nil {
				http.Error(w, "this VM change does not match the cluster master's record of the VM", http.StatusConflict)
				return
			}
			state.VMs[id] = record
			err = saveClusterVMs(s, state)
			if err == nil {
				req.UpdateAccepted = true
				req.UpdateRevision = record.Spec.Revision
			}
		case "update-abort":
			if !ok || req.Update == nil || abortClusterVMUpdate(&record, member.HostID, *req.Update) != nil {
				http.Error(w, "this VM change does not match the cluster master's record of the VM", http.StatusConflict)
				return
			}
			state.VMs[id] = record
			err = saveClusterVMs(s, state)
			if err == nil {
				req.UpdateAccepted = true
				req.UpdateRevision = req.Update.Current.Revision
			}
		case "define":
			if req.Create {
				if _, refused := state.NICRefusals[req.OperationID]; refused {
					http.Error(w, "VM NIC operation is durably refused", http.StatusConflict)
					return
				}
			}
			if req.Create && req.VM != nil && requireNormalizedNICAdmission(record, *req.VM, req.NormalizeNICs) != nil {
				http.Error(w, "VM creation requires normalized NIC admission", http.StatusConflict)
				return
			}
			if req.Create && req.VM != nil {
				refusal := clusterNICClaimsRefusal(state, *req.VM)
				if refusal == nil {
					refusal = restoreClaimRefusal(s, currentMembership, *req.VM, restoreCatchingUp)
				}
				if refusal == nil && !ok {
					refusal = sharedNetworkAdmission(s, currentMembership, member.HostID, protocol.VMCreateSpec{}, *req.VM)
				}
				if errors.As(refusal, new(restoreClaimsUnavailable)) {
					http.Error(w, refusal.Error(), http.StatusServiceUnavailable)
					return
				}
				if refusal != nil {
					if req.NormalizeNICs {
						refuseNICAdmission(refusal.Error())
						return
					}
					http.Error(w, refusal.Error(), http.StatusConflict)
					return
				}
			}
			if ok && record.PendingRecovery != nil {
				http.Error(w, "a snapshot task for this VM is unfinished; settle it first", http.StatusConflict)
				return
			}
			if ok && (record.PendingUpdate != nil || record.ClusterID != s.State.ClusterID || record.HostID != member.HostID) {
				http.Error(w, "VM is owned by another host", http.StatusConflict)
				return
			}
			if ok && req.VM != nil && !clusterVMRecordMatchesSpec(record, *req.VM) {
				http.Error(w, "this VM's settings on this host do not match the cluster master's record", http.StatusConflict)
				return
			}
			if !ok && !req.Create {
				http.Error(w, "the cluster master has no record of this VM", http.StatusConflict)
				return
			}
			if !ok {
				if req.VM == nil || req.VM.ID != id || req.VM.ClusterID != s.State.ClusterID || req.VM.HostID != member.HostID || protocol.ValidateVMSpec(*req.VM) != nil {
					http.Error(w, "invalid VM definition", http.StatusBadRequest)
					return
				}
				if req.Create && clusterResourceMutationRefusal(s, *req.VM) != nil {
					if req.NormalizeNICs {
						refuseNICAdmission("VM definition uses a network or media resource with removal pending")
						return
					}
					http.Error(w, "VM definition uses a network or media resource with removal pending", http.StatusConflict)
					return
				}
				record = clusterVMRecord{ClusterID: s.State.ClusterID, VMID: id, HostID: member.HostID, CreateOperationID: req.OperationID, State: "defined", Autostart: req.VM.Autostart, Epoch: 1, Spec: *req.VM}
				if req.NormalizeNICs {
					if err := recordNICAdmission(s, currentMembership, &state, &record, req.OperationID, *req.RequestVM, *req.VM); err != nil {
						http.Error(w, err.Error(), http.StatusConflict)
						return
					}
				}
				state.VMs[id] = record
				err = saveClusterVMs(s, state)
			}
			if req.VM != nil && err == nil && clusterVMRecordMatchesSpec(record, *req.VM) {
				req.SpecMatch = true
				if req.Create {
					req.PlacementAccepted = true
				}
			}
		case "delete-check":
			if deleteBackupBusy {
				http.Error(w, "a backup or restore is in progress", http.StatusConflict)
				return
			}
			if !ok || req.VM == nil || record.ClusterID != s.State.ClusterID || record.HostID != member.HostID || !clusterVMRecordMatchesSpec(record, *req.VM) {
				http.Error(w, "this delete does not match the cluster master's record of the VM", http.StatusConflict)
				return
			}
			if err := validateClusterVMSnapshotCatalog(record); err != nil {
				http.Error(w, "VM snapshot catalog is invalid", http.StatusConflict)
				return
			}
			if err := clusterVMDeleteBlocker(record); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			req.SpecMatch = true
		case "start":
			// A drained host starts nothing new. Stop and the transitions that follow a
			// start already under way are deliberately not refused here.
			if err := clusterHostInMaintenance(s, member.HostID); err != nil {
				http.Error(w, placementError(err), http.StatusConflict)
				return
			}
			// A host recorded behind may not hold the storage lease the cluster now uses. Its local
			// VMs start on its own records and do not ask.
			if member.ReplicaAckExcluded {
				http.Error(w, "host "+member.HostID+" is behind the cluster's authority; the cluster master starts none of its VMs until it has caught up", http.StatusConflict)
				return
			}
			if ok && record.PendingUpdate != nil && record.HostID == member.HostID {
				http.Error(w, errStartDuringChange, http.StatusConflict)
				return
			}
			if !ok || !validClusterVMUpdateOperation(req.OperationID) || record.PendingRecovery != nil || record.PendingStartOperationID != "" || record.ClusterID != s.State.ClusterID || record.HostID != member.HostID || (record.State != "defined" && record.State != "stopped") {
				http.Error(w, "VM execution is not eligible to start", http.StatusConflict)
				return
			}
			record.State, record.Epoch = "starting", record.Epoch+1
			record.PendingStartOperationID = req.OperationID
			state.VMs[id] = record
			err = saveClusterVMs(s, state)
			if err == nil {
				req.Permit, err = randomPermit()
			}
		case "running":
			if !ok || record.PendingUpdate != nil || record.PendingRecovery != nil || record.HostID != member.HostID || record.State != "starting" || record.PendingStartOperationID == "" || req.OperationID != record.PendingStartOperationID || req.Epoch == 0 || req.Epoch != record.Epoch {
				http.Error(w, "VM execution transition refused", http.StatusConflict)
				return
			}
			record.State = "running"
			record.PendingStartOperationID = ""
			state.VMs[id] = record
			err = saveClusterVMs(s, state)
		case "stop":
			if !ok || record.PendingUpdate != nil || record.HostID != member.HostID {
				http.Error(w, "VM execution owner mismatch", http.StatusConflict)
				return
			}
		case "stopped":
			// Only the recorded owner may prove a stop.  It retains placement; another host
			// cannot claim the VM merely because this host is quiet or unreachable.
			if !ok || record.PendingUpdate != nil || record.HostID != member.HostID {
				http.Error(w, "VM execution owner mismatch", http.StatusConflict)
				return
			}
			if record.State == "starting" {
				if record.PendingStartOperationID == "" || req.OperationID != record.PendingStartOperationID || req.Epoch == 0 || req.Epoch != record.Epoch || record.PendingRecovery != nil {
					http.Error(w, "VM start outcome does not match the pending owner operation", http.StatusConflict)
					return
				}
			} else if req.OperationID != "" || req.Epoch != 0 {
				http.Error(w, "stale VM start outcome", http.StatusConflict)
				return
			}
			record.State = "stopped"
			record.PendingStartOperationID = ""
			state.VMs[id] = record
			err = saveClusterVMs(s, state)
		case "reboot", "force-reboot", "wake", "media":
			// wake resumes a guest that put itself to sleep (ACPI S3): the domain is
			// still this owner's running execution, so the record keeps state and epoch.
			// It is nevertheless an operator pressing Start, so a drained host refuses it;
			// a reboot of a guest already executing there is not a new placement and is
			// deliberately allowed.
			if req.Action == "wake" {
				if err := clusterHostInMaintenance(s, member.HostID); err != nil {
					http.Error(w, placementError(err), http.StatusConflict)
					return
				}
			}
			if !ok || record.PendingUpdate != nil || record.PendingRecovery != nil || record.PendingStartOperationID != "" || record.HostID != member.HostID || (req.Action != "media" && record.State != "running") {
				http.Error(w, "VM execution is not eligible for this action", http.StatusConflict)
				return
			}
		default:
			http.Error(w, "unsupported VM execution action", http.StatusBadRequest)
			return
		}
		if err != nil {
			http.Error(w, "execution state persistence failed", 500)
			return
		}
		recoveryReceipt := id
		if req.Action == "snapshot-reserve" || req.Action == "snapshot-settle" {
			if clusterPeerLocked {
				clusterPeerMu.Unlock()
				clusterPeerLocked = false
			}
			clusterVMMu.Unlock()
			clusterVMLocked = false
			if clusterBackupLocked {
				clusterBackupAuthorityMu.Unlock()
				clusterBackupLocked = false
			}
			var ackErr error
			if req.Action == "snapshot-reserve" {
				ackErr = confirmClusterVMSnapshotReplica(r.Context(), s, &req, nil)
			} else if req.RecoveryEvidence != nil {
				ackErr = confirmClusterVMSnapshotReplica(r.Context(), s, nil, req.RecoveryEvidence)
			}
			if errors.Is(ackErr, errClusterStorageManifestNotApplicable) {
				recoveryReceipt, ackErr = clusterVMRecoveryNotApplicable+id, nil
			}
			if ackErr != nil {
				w.Header().Set(clusterSnapshotSavedHeader, "1")
				http.Error(w, "snapshot state was saved but is not yet confirmed: "+placementError(ackErr), http.StatusConflict)
				return
			}
		}
		req.Epoch = record.Epoch
		if req.Action == "snapshot-reserve" || req.Action == "snapshot-settle" {
			w.Header().Set(clusterVMRecoveryManifestHeader, recoveryReceipt)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(req)
	})
}

// clusterVMMediaChangesDefinition reports whether a media request would rewrite the durable VM
// definition the cluster master owns.  Re-inserting the ISO that definition already names does
// not: it reconnects a tray, which is how an operator recovers a disc the guest ejected.
func clusterVMMediaChangesDefinition(v protocol.VMCreateSpec, req protocol.VMMediaRequest) bool {
	return !reflect.DeepEqual(protocol.ApplyVMMedia(v, req.Action, req.Drive, req.MediaID), v)
}

// ClusterVMMediaCommand expresses a shared VM's media change as the same durable prior→next
// definition transition vm-update uses, so the master reserves the exact next revision
// before this host applies it and its committed Spec cannot drift.  The operation keeps its
// identity, so the Controller still tracks the media task it queued. A media
// request that leaves the definition unchanged keeps the lighter vm-media path.
func ClusterVMMediaCommand(ctx context.Context, s *Store, cmd protocol.Command) protocol.Command {
	if cmd.Kind != "vm-media" || cmd.VMMedia == nil {
		return cmd
	}
	// A redelivered operation is applied exactly as it was journaled.  The current
	// definition already carries the first attempt's change, so deriving the next revision
	// again would make one operation ID mean two different commands.
	if journaled, ok := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).JournaledCommand(cmd.OperationID); ok {
		if journaled.Kind == "vm-media" && reflect.DeepEqual(journaled, cmd) {
			return journaled
		}
		if journaled.Kind == "vm-update" && journaled.VM != nil && journaled.VM.ID == cmd.VMMedia.VMID && journaled.VM.ClusterID == cmd.VMMedia.ClusterID && journaled.VM.HostID == cmd.VMMedia.HostID && reflect.DeepEqual(protocol.ApplyVMMedia(*journaled.VM, cmd.VMMedia.Action, cmd.VMMedia.Drive, cmd.VMMedia.MediaID), *journaled.VM) {
			return journaled
		}
		return cmd
	}
	v, _, err := clusterSharedVM(ctx, s, cmd)
	if err != nil || !clusterVMMediaChangesDefinition(v, *cmd.VMMedia) {
		return cmd
	}
	next := protocol.ApplyVMMedia(v, cmd.VMMedia.Action, cmd.VMMedia.Drive, cmd.VMMedia.MediaID)
	next.Revision, next.StartAfterCreate = v.Revision+1, false
	update := protocol.Command{OperationID: cmd.OperationID, Kind: "vm-update", VM: &next}
	if vmhost.ValidateManagedCommand(update) != nil {
		return cmd
	}
	return update
}

// clusterVMDeleteMatchesOwner reports whether a delete or release request names the VM v, this
// host and its cluster. clusterSharedVM prefers a command's VM definition, so the request's own VM
// identity is compared rather than assumed.
func clusterVMDeleteMatchesOwner(s *Store, cmd protocol.Command, v protocol.VMCreateSpec) bool {
	id, cluster, host := "", "", ""
	if cmd.Delete != nil {
		id, cluster, host = cmd.Delete.VMID, cmd.Delete.ClusterID, cmd.Delete.HostID
	} else if cmd.ReleaseRetained != nil {
		id, cluster, host = cmd.ReleaseRetained.VMID, cmd.ReleaseRetained.ClusterID, cmd.ReleaseRetained.HostID
	}
	return id == v.ID && cluster == s.State.ClusterID && host == s.State.HostID
}

func isPrivateNetwork(n protocol.NetworkRegistration) bool { return n.Kind == "private" }

// clusterVMNICsOn reports whether a NIC of any of specs is on a network that match accepts. A NIC
// on a network not in networks counts, so it keeps the master's path.
func clusterVMNICsOn(networks []protocol.NetworkRegistration, match func(protocol.NetworkRegistration) bool, specs ...protocol.VMCreateSpec) bool {
	for _, spec := range specs {
		for _, nic := range spec.NICs {
			i := slices.IndexFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == nic.NetworkID && !n.Tombstone })
			if i < 0 || match(networks[i]) {
				return true
			}
		}
	}
	return false
}

// clusterVMSharedMedia reports whether an ISO spec attaches is on cluster-shared storage, which
// the master reserves against removal; an ISO this host does not know counts.
func clusterVMSharedMedia(managed *protocol.ManagedState, spec protocol.VMCreateSpec) bool {
	for _, id := range []string{spec.MediaID, spec.DriversMediaID} {
		if id == "" {
			continue
		}
		i := slices.IndexFunc(managed.Media, func(m protocol.Media) bool { return m.ID == id })
		if i < 0 || slices.ContainsFunc(managed.Storage, func(r protocol.StorageRegistration) bool {
			return r.ID == managed.Media[i].StorageID && isClusterSharedStorage(r)
		}) {
			return true
		}
	}
	return false
}

// admitLocalClusterVM admits, with no master round trip, an owner's operation on a local VM v:
// one with no disk on cluster-shared storage, now or in its history (the caller checked), and
// no NIC on a private network. No other host can open its disks, so the master's record of it
// is a catalogue it settles from this host's inventory, never a gate. It reports false for an
// operation that still needs the master: a stop (which needs nothing), a NIC change on a
// cluster network (the master checks its MAC), an ISO from shared storage (the master reserves
// it), a release of retained originals, or a member without the records to rule out a move.
func admitLocalClusterVM(ctx context.Context, s *Store, cmd protocol.Command, v protocol.VMCreateSpec, normalized, original *protocol.VMCreateSpec) (bool, error) {
	managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	if v.MediaID != "" || v.DriversMediaID != "" {
		managed.Media, managed.MediaScannedStorages = hostMedia(ctx, s, managed.Storage)
	}
	if !managedVMChecksReady(checks) {
		return false, nil
	}
	var previous *protocol.VMCreateSpec
	switch {
	case cmd.Kind == "vm-power" && cmd.Power != nil && slices.Contains([]string{"start", "wake", "reboot", "force-reboot"}, cmd.Power.Action):
	case cmd.Kind == "vm-media" && cmd.VMMedia != nil && !clusterVMMediaChangesDefinition(v, *cmd.VMMedia):
	case cmd.Kind == "vm-delete" && cmd.Delete != nil:
		if !clusterVMDeleteMatchesOwner(s, cmd, v) {
			return true, errors.New("VM delete does not match the local cluster owner")
		}
	case cmd.Kind == "vm-create" && cmd.VM != nil:
		if clusterVMNICsOn(managed.Networks, protocol.IsClusterSharedNetwork, v) {
			return false, nil
		}
	case cmd.Kind == "vm-update" && cmd.VM != nil:
		var err error
		if previous, err = clusterVMUpdatePrevious(ctx, s, v.ID); err != nil {
			return true, err
		}
		if clusterVMNICsOn(managed.Networks, isPrivateNetwork, *previous) || !protocol.VMNICClaimsEqual(*previous, v) && clusterVMNICsOn(managed.Networks, protocol.IsClusterSharedNetwork, *previous, v) {
			return false, nil
		}
	default:
		return false, nil
	}
	if clusterVMNICsOn(managed.Networks, isPrivateNetwork, v) || (cmd.Kind == "vm-create" || cmd.Kind == "vm-update" || cmd.Kind == "vm-media") && clusterVMSharedMedia(managed, v) {
		return false, nil
	}
	if admitted, err := localClusterVMAdmission(s, v.ID, cmd.Kind); errors.Is(err, errClusterVMMasterReserved) {
		return false, nil
	} else if !admitted || err != nil {
		return err != nil, err
	}
	if cmd.Kind != "vm-create" && cmd.Kind != "vm-update" {
		return true, nil
	}
	if normalized != nil && original != nil {
		vm, err := normalizeVMNICs(*original, previous, cmd.OperationID)
		if err != nil {
			return true, nicInputRefusal(err.Error())
		}
		*normalized, v = vm, vm
	}
	membership, err := Membership(s)
	if err == nil && (cmd.Kind == "vm-create" || restoreClaimsChanged(*previous, v)) {
		// A restore as new holds its ID, name and MAC addresses here too: this host knows its own
		// restores, those in its records, and the claims other hosts' restores asked it about.
		// Until the VM is applied, it holds them against restores in turn.
		restoreAdmissionMu.Lock()
		if err = restoreClaimRefusal(s, membership, v, clusterMasterCatchingUp(s)); err == nil {
			localVMAdmissions[s.dir+"\x00"+cmd.OperationID] = v
		}
		restoreAdmissionMu.Unlock()
	}
	// The native preflight the master would ask this host for, maintenance included.
	if err == nil {
		_, err = localClusterVMPlacement(ctx, s, membership.Generation, cmd.OperationID, protocol.Command{OperationID: cmd.OperationID, Kind: cmd.Kind, VM: &v, NormalizeNICs: normalized != nil, DiskDetach: cmd.DiskDetach, DiskAttach: cmd.DiskAttach})
	}
	if err != nil {
		releaseLocalVMAdmission(s, cmd.OperationID)
	}
	return true, err
}

// clusterVMLocalFence is localClusterVMAdmission's refusal, rechecked under the managed operations
// lock. An operation the master reserved was admitted by the master, so that is no refusal here.
func clusterVMLocalFence(s *Store, vmID, kind string) error {
	if _, err := localClusterVMAdmission(s, vmID, kind); err != nil && !errors.Is(err, errClusterVMMasterReserved) {
		return err
	}
	return nil
}

// localClusterVMBackupBusy reports a backup or restore of vmID pending in this host's journal as
// last saved (the in-memory journal is the main loop's alone) or in its run records: all of them
// on the master, and on a member the runs it executes, since a demoted master leaves stale runs
// of other hosts there. A member's run is recorded before its command is queued.
func localClusterVMBackupBusy(s *Store, vmID string) (bool, error) {
	saved, err := savedJournal(s)
	if err != nil {
		return false, err
	}
	if hasUnsettledBackup(restoreTargets(s, saved, false), vmID) {
		return true, nil
	}
	membership, err := Membership(s)
	if err != nil {
		return false, err
	}
	if membership.MasterHostID == s.State.HostID {
		return clusterVMBackupBusy(s, vmID, "")
	}
	return clusterVMBackupBusy(s, vmID, s.State.HostID)
}

// savedJournal is this host's journal as last saved; the in-memory journal is the main loop's alone.
func savedJournal(s *Store) (map[string]JournalEntry, error) {
	var saved State
	if b, err := os.ReadFile(filepath.Join(s.dir, "state.json")); err == nil {
		if err := json.Unmarshal(b, &saved); err != nil {
			return nil, errors.New("this host's action records are damaged")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("could not read this host's action records")
	}
	return saved.Journal, nil
}

// localClusterVMBackupRefusal keeps a move from taking its first step on the VM's host while that
// host backs the VM up or clones it. The master cannot see a member's backup until the member
// reports it, and a backup reserved once the member holds the move's record is refused, so the two
// never overlap. A clone's unsettled journal entry is its hold on the source VM until it has read
// its copy.
func localClusterVMBackupRefusal(s *Store, vmID string) error {
	saved, err := savedJournal(s)
	if err != nil {
		return err
	}
	for _, entry := range saved {
		if entry.Command != nil && entry.Command.Kind == "snapshot-clone" && !entry.Released && entry.Command.VM != nil && entry.Command.VM.ID == vmID &&
			(entry.Status == "pending" || entry.Status == "needs_attention") {
			return errors.New("VM " + vmID + " is being cloned on its host; wait for the clone to finish")
		}
	}
	busy, err := localClusterVMBackupBusy(s, vmID)
	if err == nil && busy {
		err = errors.New("a backup or restore of VM " + vmID + " is in progress on its host; wait for it to finish")
	}
	return err
}

var errClusterVMDeletePendingSnapshot = errors.New("an earlier snapshot task for this VM is unfinished; wait for it to finish or retry it, then delete the VM")

// clusterVMDeleteBlocker names the unfinished work in the master's record of a VM that a delete
// waits for. A backup's snapshot is driven again by its host until the master confirms it.
func clusterVMDeleteBlocker(record clusterVMRecord) error {
	switch {
	case record.PendingRecovery != nil || record.PendingSnapshot != nil:
		return errClusterVMDeletePendingSnapshot
	case record.PendingUpdate != nil:
		return errors.New("an earlier change to this VM has not finished yet; wait for it to finish, then delete the VM")
	case record.PendingStartOperationID != "":
		return errors.New("the VM is starting; wait for it to start, then stop it and delete it")
	}
	return nil
}

var errClusterVMMasterReserved = errors.New("the cluster master holds a pending update, restore or snapshot of this VM; it settles it first")

// verifiedClusterReplica is this member's stored authority replica, or nil when it holds none
// for this cluster that it has verified.
func verifiedClusterReplica(s *Store, membership protocol.ClusterMembership) *clusterReplicaRecord {
	replica, err := loadClusterReplica(s)
	if err != nil || replica == nil || !replica.Verified || replica.Replica.ClusterID != membership.ClusterID || replica.Replica.MemberHostID != s.State.HostID {
		return nil
	}
	return replica
}

// localClusterVMRecords reads the cluster's VM records from this host's own copy: the master's
// own records on the master, and on a member its verified authority replica, which the member
// acknowledges before any move, restore move or cross-site move of a VM takes a step. available
// is false on a member with no verified replica. conflicts are the VMs a superseded host's
// restriction names, whose records here are stale.
func localClusterVMRecords(s *Store) (records map[string]clusterVMRecord, conflicts []string, available bool, err error) {
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err == nil {
		err = peer.Membership.Valid()
	}
	if err != nil {
		return nil, nil, false, errors.New("could not read the cluster settings")
	}
	if peer.Restricted != nil {
		conflicts = peer.Restricted.Conflicts
	}
	if peer.Membership.MasterHostID == s.State.HostID {
		clusterVMMu.Lock()
		state, loadErr := loadClusterVMs(s)
		clusterVMMu.Unlock()
		records, err = state.VMs, loadErr
	} else if replica := verifiedClusterReplica(s, peer.Membership); replica == nil {
		return nil, conflicts, false, nil
	} else {
		err = json.Unmarshal(replica.Replica.VMs, &records)
	}
	if err != nil {
		return nil, nil, false, errors.New("cluster VM records are unavailable")
	}
	return records, conflicts, true, nil
}

// localClusterVMAdmission checks a local VM against this host's own records, and writes none,
// so neither an unreachable master nor a frozen, handed-off or superseded authority refuses it.
// The managed engine refuses again, under its lock, what its journal holds unresolved: a
// snapshot intent, or a restore that retired the VM. kind is the command's (empty for no
// operation). A member with no verified replica reports false: only its master can say whether the VM is being
// moved. A VM with an update, restore or snapshot the master reserved answers
// errClusterVMMasterReserved: the master settles it.
func localClusterVMAdmission(s *Store, vmID, kind string) (bool, error) {
	records, conflicts, available, err := localClusterVMRecords(s)
	if err != nil {
		return false, err
	}
	return localClusterVMAdmitted(s, records, conflicts, available, vmID, kind)
}

func localClusterVMAdmitted(s *Store, records map[string]clusterVMRecord, conflicts []string, available bool, vmID, kind string) (bool, error) {
	if slices.Contains(conflicts, vmID) {
		return false, errors.New("VM " + vmID + " is recorded on another host by the cluster's current authority; this host is restricted until they agree")
	}
	if !available {
		return false, nil
	}
	// A backup reading the disks, or a restore that would recreate them, holds a deletion.
	if kind == "vm-delete" {
		if busy, err := localClusterVMBackupBusy(s, vmID); err != nil || busy {
			return false, errors.Join(errors.New("a backup or restore of VM "+vmID+" is in progress"), err)
		}
	}
	record, found := records[vmID]
	if !found {
		return true, nil // Created here since the records were written; the inventory adds it.
	}
	if record.HostID != s.State.HostID {
		return false, errors.New("VM " + vmID + " is owned by host " + record.HostID)
	}
	if err := clusterVMMigrationBusy(record); err != nil {
		return false, err
	}
	if record.PendingUpdate != nil || record.PendingRecovery != nil {
		return false, errClusterVMMasterReserved
	}
	if kind == "vm-delete" && (record.PendingSnapshot != nil || record.PendingMigration != nil) {
		return false, errors.New("VM " + vmID + " has a pending snapshot or move; wait for it to finish")
	}
	return true, nil
}

// AdmitClusterVMExecution must wrap every managed create/start/stop.  Its returned callback
// records only a confirmed local observation; it never frees ownership after an error/timeout.
func AdmitClusterVMExecution(ctx context.Context, s *Store, cmd protocol.Command) (func(protocol.Result, error) error, error) {
	return admitClusterVMExecution(ctx, s, cmd, nil, nil)
}

func AdmitClusterVMExecutionNormalized(ctx context.Context, s *Store, cmd protocol.Command) (protocol.Command, func(protocol.Result, error) error, error) {
	if cmd.VM == nil || (cmd.Kind != "vm-create" && cmd.Kind != "vm-update") {
		finish, err := AdmitClusterVMExecution(ctx, s, cmd)
		return cmd, finish, err
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	if original, found := engine.JournaledRequest(cmd.OperationID); found && !engine.VMNormalizationPending(cmd.OperationID) {
		if !reflect.DeepEqual(original, cmd) {
			return cmd, nil, errors.New("VM operation ID already has different input")
		}
		effective, found := engine.JournaledCommand(cmd.OperationID)
		if !found || effective.VM == nil {
			return cmd, nil, errors.New("could not read this host's action records")
		}
		vm := *effective.VM
		vm.NICs = slices.Clone(vm.NICs)
		effective.VM = &vm
		finish, err := admitClusterVMExecution(ctx, s, effective, &vm, cmd.VM)
		return effective, finish, err
	}
	vm := *cmd.VM
	vm.NICs = slices.Clone(vm.NICs)
	original := cmd.VM
	cmd.VM = &vm
	finish, err := admitClusterVMExecution(ctx, s, cmd, &vm, original)
	if err != nil && engine.VMNormalizationPending(cmd.OperationID) {
		if membership, membershipErr := Membership(s); membershipErr == nil && membership.MasterHostID == s.State.HostID {
			err = localNICInputRefusal(ctx, s, cmd.OperationID, cmd.Kind, *original, err)
		}
	}
	return cmd, finish, err
}

func admitClusterVMExecution(ctx context.Context, s *Store, cmd protocol.Command, normalized, original *protocol.VMCreateSpec) (func(protocol.Result, error) error, error) {
	// A drained host starts nothing new. Reboots and every reducing power request are
	// deliberately not refused here.
	if clusterVMStartsExecution(cmd) {
		if err := clusterHostInMaintenance(s, s.State.HostID); err != nil {
			return nil, err
		}
	}
	if cmd.Kind == "vm-delete" && cmd.Delete != nil {
		if uncreated, err := admitUncreatedVMDelete(ctx, s, *cmd.Delete); uncreated || err != nil {
			return func(result protocol.Result, executeErr error) error {
				if executeErr == nil && result.Status == "succeeded" {
					requestClusterVMInventory(s)
				}
				return nil
			}, err
		}
	}
	v, shared, err := clusterSharedVM(ctx, s, cmd)
	if err == nil && v.ID != "" && !shared {
		if local, err := admitLocalClusterVM(ctx, s, cmd, v, normalized, original); local || err != nil {
			if err == nil && cmd.Kind == "vm-delete" {
				err = abortPreReservationSnapshotForDelete(ctx, s, v.ID)
			}
			if err != nil {
				err = localVMRefusal{err}
			}
			return func(result protocol.Result, executeErr error) error {
				// The master's records learn of a local VM from this host's inventory: send it now,
				// so a deleted one's name and MAC addresses are free for a restore or create.
				if (cmd.Kind == "vm-create" || cmd.Kind == "vm-update" || cmd.Kind == "vm-delete") && executeErr == nil && result.Status == "succeeded" {
					requestClusterVMInventory(s)
					// A start's CPU fit owes the master nothing more: mark it settled, so the
					// next start does not apply it again (ClusterVMCPUPin).
					if isClusterCPUVendorPinID(cmd.OperationID) {
						return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).ConfirmVMUpdateCluster(ctx, cmd)
					}
				}
				return nil
			}, err
		}
	}
	// Check authority before requesting a permit so a restricted host cannot start a guest
	// another host could start. Always allow stop, shutdown and force-stop. Local VMs,
	// console access and recovery remain available.
	if !isClusterVMStopOnly(cmd) {
		if err := requireClusterStartPath(s); err != nil {
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	if isClusterVMStopOnly(cmd) {
		// A stop only reduces the executions this host runs, so nothing is asked of the master
		// first: an unreachable master must not hold a known local writer up.
		// Once it has run, the owner's own observation that the guest is off is the fact the
		// durable record is missing. Report it as a stopped transition, which the master
		// accepts only from the recorded owner and never over a start still pending; if the
		// master cannot be reached the stop stands and a later pass or inventory settles it.
		if stopErr := clusterVMStopOnly(s, cmd, v); stopErr != nil {
			if shared {
				return nil, stopErr
			}
			return func(protocol.Result, error) error { return nil }, nil
		}
		return func(protocol.Result, error) error {
			requestClusterVMStoppedReport(s, v.ID)
			return nil
		}, nil
	}
	definition := cmd.Kind == "vm-create" || cmd.Kind == "vm-update"
	ownerAdmission := shared || definition
	if v.ID != "" && cmd.Kind == "vm-power" && cmd.Power != nil {
		switch cmd.Power.Action {
		case "start", "wake", "reboot", "force-reboot":
			ownerAdmission = true
		}
	}
	ownerAdmission = ownerAdmission || (v.ID != "" && cmd.Kind == "vm-media")
	// A deletion that needs the master (see admitLocalClusterVM) is durable master state.
	// Keep the check independent of DeleteDisks: retaining or unlinking disks must not discard
	// catalog points.
	// Releasing retained originals deletes files a settling restore may still rely on, so it
	// takes the same owner admission: the master refuses it while an update, restore or
	// snapshot recovery is pending for the VM.
	if (cmd.Kind == "vm-delete" || cmd.Kind == "vm-release-retained") && v.ID != "" {
		if !clusterVMDeleteMatchesOwner(s, cmd, v) {
			return nil, errors.New("VM delete does not match the local cluster owner")
		}
		// Only a master on the previous release checks the count. The engine refuses to release
		// retained originals while the VM has a snapshot.
		confirmed := 0
		if cmd.Kind == "vm-delete" && cmd.Delete != nil {
			confirmed = cmd.Delete.SnapshotCount
		}
		if err := clusterVMRequestPeerCounted(ctx, s, v.ID, "delete-check", "", 0, confirmed, nil, false, &v, nil); err != nil {
			if cmd.Kind != "vm-delete" || !strings.Contains(err.Error(), errClusterVMDeletePendingSnapshot.Error()) {
				return nil, err
			}
			engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
			if _, ok, preErr := engine.PreReservationSnapshot(v.ID); preErr != nil {
				return nil, preErr
			} else if !ok {
				return nil, err
			}
			if busy, busyErr := localClusterVMBackupBusy(s, v.ID); busyErr != nil || busy {
				return nil, errors.Join(errors.New("a backup or restore of VM "+v.ID+" is in progress"), busyErr)
			}
			if cancelErr := abortPreReservationSnapshotForDelete(ctx, s, v.ID); cancelErr != nil {
				return nil, cancelErr
			}
			if retryErr := clusterVMRequestPeerCounted(ctx, s, v.ID, "delete-check", "", 0, confirmed, nil, false, &v, nil); retryErr != nil {
				return nil, retryErr
			}
		} else if cmd.Kind == "vm-delete" {
			if cancelErr := abortPreReservationSnapshotForDelete(ctx, s, v.ID); cancelErr != nil {
				return nil, cancelErr
			}
		}
	}
	if cmd.Kind == "vm-delete" && cmd.Delete != nil {
		required, err := clusterVMRecoveryRequired(s, nil)
		if err != nil {
			return nil, err
		}
		if required {
			return func(result protocol.Result, executeErr error) error {
				if executeErr != nil || result.Status != "succeeded" {
					return nil
				}
				settle, cancel := context.WithTimeout(context.Background(), clusterStorageManifestInterval)
				defer cancel()
				return publishClusterVMInventory(settle, s, false, cmd.Delete.VMID)
			}, nil
		}
	}
	// Placement ownership covers every VM definition the master admits. The shared-storage
	// fence below still covers only operations which could create a second writer.
	if !ownerAdmission {
		return func(protocol.Result, error) error { return nil }, nil
	}
	if shared {
		if _, err := clusterVMCommandExecutionContext(ctx, s, cmd); err != nil {
			return nil, err
		}
	}
	if (shared || definition) && cmd.Kind != "vm-create" {
		if err := PublishClusterVMInventory(ctx, s); err != nil {
			if shared && cmd.Kind == "vm-power" && cmd.Power != nil && slices.Contains([]string{"start", "reboot", "force-reboot"}, cmd.Power.Action) && clusterMasterUnreachable(err) {
				return admitClusterVMWithoutMaster(ctx, s, cmd, v, err)
			}
			knownUpdate := false
			if cmd.Kind == "vm-update" && errors.Is(err, errClusterVMInventoryIncomplete) {
				previous, previousErr := clusterVMUpdatePrevious(ctx, s, v.ID)
				knownUpdate = previousErr == nil && clusterVMUpdatePreservesNICClaims(s, previous, cmd.VM)
				if !knownUpdate && cmd.VM != nil {
					evidence, evidenceErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).SuccessfulVMUpdateEvidence(ctx, v.ID)
					if evidenceErr == nil && evidence.OperationID == cmd.OperationID && reflect.DeepEqual(evidence.Current, *cmd.VM) &&
						clusterVMUpdatePreservesNICClaims(s, &evidence.Previous, cmd.VM) {
						knownUpdate = clusterVMUpdateRequestPeer(ctx, s, v.ID, "update-commit", cmd.OperationID, nil, nil, &evidence) == nil
					}
				}
			}
			if !knownUpdate {
				return nil, err
			}
		}
	}
	if cmd.Kind == "vm-power" && cmd.Power != nil && cmd.Power.Action == "start" {
		if err := confirmClusterCPUVendorPin(ctx, s, v); err != nil {
			return nil, fmt.Errorf("the VM's CPU change is not confirmed yet: %w", err)
		}
	}
	action := ""
	switch cmd.Kind {
	case "vm-create":
		action = "define"
	case "vm-update":
		action = "update-reserve"
	case "vm-power":
		action = cmd.Power.Action
	case "vm-media":
		// A media change that rewrites the definition must arrive as the vm-update
		// transition ClusterVMMediaCommand produces. The remaining operation only
		// reconnects the tray to the ISO the definition already names, and still
		// needs the owner admission every other execution action takes.
		if cmd.VMMedia == nil || clusterVMMediaChangesDefinition(v, *cmd.VMMedia) {
			return nil, errors.New("this disc change also changes the VM's settings, so the cluster master must save it first")
		}
		action = "media"
	default:
		return func(protocol.Result, error) error { return nil }, nil
	}
	if action != "define" && action != "update-reserve" && action != "start" && action != "reboot" && action != "force-reboot" && action != "media" {
		return func(protocol.Result, error) error { return nil }, nil
	}
	if action == "start" {
		// The engine wakes a guest asleep in ACPI S3 instead of starting it. The master
		// already records that execution as running, so it is asked for a wake, which
		// needs no permit; a second start permit would claim a second execution.
		asleep, err := vmhost.ManagedVMAsleep(ctx, v.ID)
		if err != nil {
			return nil, errors.New("managed VM runtime observation is unavailable")
		}
		if asleep {
			action = "wake"
		} else {
			// ACPI shutdown may finish after its completion callback. Reconcile the
			// owner's fresh shut-off observation before requesting another start.
			reportClusterVMStopped(ctx, s, v.ID)
		}
	}
	permit := ""
	epoch := uint64(0)
	startAdmitted := false
	if action == "update-reserve" {
		previous, priorErr := clusterVMUpdatePrevious(ctx, s, v.ID)
		if cmd.VM == nil || priorErr != nil || vmhost.ValidateManagedCommand(cmd) != nil {
			return nil, errors.New("VM update definition is unavailable or invalid")
		}
		engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
		if evidence, evidenceErr := engine.SuccessfulVMUpdateEvidence(ctx, v.ID); evidenceErr == nil &&
			evidence.OperationID == cmd.OperationID && reflect.DeepEqual(evidence.Current, *cmd.VM) {
			// Inventory may already have committed this exact native success before
			// its completion receipt arrived. Retry the receipt, not another revision.
			if err := clusterVMRequestPeer(ctx, s, v.ID, "define", nil, false, cmd.VM, nil); err != nil {
				if !protocol.VMNICClaimsEqual(evidence.Previous, evidence.Current) {
					return nil, err
				}
				if err := clusterVMUpdateRequestPeer(ctx, s, v.ID, "update-commit", cmd.OperationID, nil, nil, &evidence); err != nil {
					return nil, err
				}
			}
			return func(result protocol.Result, executeErr error) error {
				if executeErr != nil || result.Status != "succeeded" {
					return errors.New("committed VM update lost its succeeded native result")
				}
				if isClusterCPUVendorPinID(cmd.OperationID) {
					return confirmClusterCPUVendorPin(ctx, s, v)
				}
				return confirmClusterVMCreation(ctx, s, v)
			}, nil
		}
		request := cmd.VM
		if original != nil {
			request = original
		}
		if err := clusterVMUpdateRequestPeerWithDisk(ctx, s, v.ID, action, cmd.OperationID, previous, request, nil, cmd.DiskDetach, cmd.DiskAttach, normalized); err != nil {
			return nil, err
		}
	} else if action == "define" && cmd.Kind == "vm-create" {
		request := cmd.VM
		if original != nil {
			request = original
		}
		if err := clusterVMDefineNormalizedRequestPeer(ctx, s, *request, cmd.OperationID, normalized); err != nil {
			return nil, err
		}
	} else if action != "start" {
		if err := clusterVMRequestPeer(ctx, s, v.ID, action, nil, cmd.Kind == "vm-create", cmd.VM, nil); err != nil {
			return nil, err
		}
	}
	if normalized != nil {
		v = *normalized
	}
	if cmd.Kind == "vm-create" && v.StartAfterCreate {
		if err := clusterVMRequestPeerBound(ctx, s, v.ID, "start", cmd.OperationID, 0, &permit, false, nil, &epoch); err != nil {
			return nil, err
		}
		startAdmitted = true
	} else if action == "start" {
		if err := clusterVMRequestPeerBound(ctx, s, v.ID, action, cmd.OperationID, 0, &permit, false, nil, &epoch); err != nil {
			return nil, err
		}
		startAdmitted = true
	}
	if permit != "" && shared {
		if err := vmhost.WriteBoundClusterVMStartPermitAdmission(s.dir, v, epoch, permit, cmd.OperationID); err != nil {
			return nil, err
		}
	}
	if startAdmitted {
		forgetClusterVMStopped(s, v.ID)
	}
	return func(result protocol.Result, executeErr error) error {
		if permit != "" {
			_ = vmhost.RemoveClusterVMStartPermit(s.dir, v.ID)
		}
		if cmd.Kind == "vm-update" && (executeErr != nil || result.Status != "succeeded") {
			settle, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			evidence, evidenceErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).FailedVMUpdateEvidence(settle, v.ID, cmd.OperationID, *cmd.VM)
			if evidenceErr == nil {
				evidenceErr = clusterVMUpdateRequestPeer(settle, s, v.ID, "update-abort", cmd.OperationID, nil, nil, &evidence)
			}
			if evidenceErr != nil {
				return errors.New(heldVMChangeError(result.Error, evidenceErr))
			}
			return nil
		}
		if executeErr != nil || result.Status != "succeeded" {
			if startAdmitted && executeErr == nil && result.Status == "failed" {
				if cmd.Kind == "vm-create" && v.StartAfterCreate {
					// Creation failure is not evidence about a separately admitted
					// automatic start. Keep its reservation until an exact start result
					// or owner observation can reconcile it.
					return nil
				}
				state, observeErr := vmhost.ManagedVMState(context.Background(), v.ID)
				if observeErr == nil && state == "shut off" {
					if err := clusterVMRequestPeerBound(context.Background(), s, v.ID, "stopped", cmd.OperationID, epoch, nil, false, nil, nil); err == nil {
						return nil
					}
				}
				return errors.New("the VM failed to start; waiting for the cluster master to confirm it")
			}
			return nil
		}
		if cmd.Kind == "vm-create" && shared {
			settle, cancel := context.WithTimeout(context.Background(), clusterStorageManifestInterval)
			defer cancel()
			if err := confirmClusterVMCreation(settle, s, v); err != nil {
				return fmt.Errorf("VM creation is pending recovery manifest confirmation: %w", err)
			}
		}
		if cmd.Kind == "vm-update" {
			settle, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			evidence, evidenceErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).SuccessfulVMUpdateEvidence(settle, v.ID)
			if evidenceErr == nil {
				evidenceErr = clusterVMUpdateRequestPeer(settle, s, v.ID, "update-commit", cmd.OperationID, nil, nil, &evidence)
			}
			if evidenceErr != nil {
				return errors.New(unconfirmedVMChangeError(evidenceErr))
			}
			if isClusterCPUVendorPinID(cmd.OperationID) {
				return confirmClusterCPUVendorPin(settle, s, v)
			}
			return confirmClusterVMCreation(settle, s, v)
		}
		if cmd.Kind == "vm-power" && (cmd.Power.Action == "reboot" || cmd.Power.Action == "force-reboot") {
			// Reboot has no stopped/running acknowledgement: an ambiguous guest
			// reboot must not be translated into a placement transition.
			return nil
		}
		if !ownerAdmission || (cmd.Kind == "vm-create" && !v.StartAfterCreate) {
			return nil
		}
		state, err := vmhost.ManagedVMState(context.Background(), v.ID)
		if err != nil {
			return nil
		}
		if state == "running" {
			if startAdmitted {
				_ = clusterVMRequestPeerBound(context.Background(), s, v.ID, "running", cmd.OperationID, epoch, nil, false, nil, nil)
			} else {
				_ = clusterVMRequestPeer(context.Background(), s, v.ID, "running", nil, false, nil, nil)
			}
		}
		if state == "shut off" {
			_ = vmhost.RemoveClusterVMStartPermit(s.dir, v.ID)
			_ = vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).DeactivateVMVolumes(context.Background(), v)
			if startAdmitted {
				if cmd.Kind == "vm-create" && v.StartAfterCreate {
					start, found, startErr := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).CreateStartOutcome(context.Background(), cmd.OperationID)
					if startErr != nil || !found || start.OperationID != cmd.OperationID+":start" || start.Status != "failed" {
						return nil
					}
				}
				_ = clusterVMRequestPeerBound(context.Background(), s, v.ID, "stopped", cmd.OperationID, epoch, nil, false, nil, nil)
			} else {
				_ = clusterVMRequestPeer(context.Background(), s, v.ID, "stopped", nil, false, nil, nil)
			}
		}
		return nil
	}, nil
}

// clusterVMPlacementRefusal is a definite master refusal (HTTP 409) of a VM
// placement, as opposed to a transport or server failure whose outcome is unknown.
type clusterVMPlacementRefusal string

func (r clusterVMPlacementRefusal) Error() string { return string(r) }

func clusterVMDefineRequestPeer(ctx context.Context, s *Store, vm protocol.VMCreateSpec, operationID string) error {
	return clusterVMDefineNormalizedRequestPeer(ctx, s, vm, operationID)
}

func clusterVMDefineNormalizedRequestPeer(ctx context.Context, s *Store, vm protocol.VMCreateSpec, operationID string, normalized ...*protocol.VMCreateSpec) error {
	normalize := len(normalized) > 0 && normalized[0] != nil
	raw := vm
	membership, err := Membership(s)
	if err != nil || operationID == "" {
		return errors.New("VM placement membership or operation is unavailable")
	}
	if membership.MasterHostID == s.State.HostID {
		clusterVMFirstAttemptOf(ctx).ask(s.State.HostID)
		if normalize {
			vm, err = normalizeClusterVMRequest(s, raw, nil, operationID, true)
			if err != nil {
				return localNICInputRefusal(ctx, s, operationID, "vm-create", raw, err)
			}
		}
		member := protocol.ClusterMember{HostID: s.State.HostID, Generation: membership.Generation, Status: "ready"}
		placement, err := clusterVMPlacement(ctx, s, membership, member, protocol.Command{OperationID: operationID, Kind: "vm-create", VM: &vm, NormalizeNICs: normalize})
		if err != nil {
			if normalize {
				return localNICInputRefusal(ctx, s, operationID, "vm-create", raw, err)
			}
			return err
		}
		if err := clusterVMPlacementStorageMatches(ctx, s, placement, vm); err != nil {
			return err
		}
		if normalize {
			if err := verifyNormalizedNICClaims(ctx, s, membership, operationID, raw, vm, nil, placement.Networks); err != nil {
				return localNICInputRefusal(ctx, s, operationID, "vm-create", raw, err)
			}
			if err := clusterVMLocalPlacementBound(s, vm.ID, "define", operationID, 0, nil, true, &vm, nil, &placement, &raw); err != nil {
				if errors.As(err, new(restoreClaimsUnavailable)) {
					return err
				}
				return localNICInputRefusal(ctx, s, operationID, "vm-create", raw, err)
			}
			*normalized[0] = vm
			return nil
		}
		return clusterVMLocalPlacementBound(s, vm.ID, "define", operationID, 0, nil, true, &vm, nil, &placement)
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
	attempt := clusterVMFirstAttemptOf(ctx)
	first := normalize && attempt.settlesOn(membership.MasterHostID)
	body, _ := json.Marshal(clusterVMRequest{VMID: vm.ID, Action: "define", Create: true, OperationID: operationID, VM: &vm, NormalizeNICs: normalize, FirstAttempt: first})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+vm.ID, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	attempt.ask(membership.MasterHostID)
	response, err := client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, clusterVMSnapshotHistoryRequestLimit))
		if normalize && response.StatusCode == http.StatusConflict {
			if refusal := decodeNICInputRefusal(body, s.State.HostID, vm.ID, operationID, "vm-create", raw); refusal != nil {
				return refusal
			}
			if refusal := decodeFirstAttemptRefusal(body, vm.ID, "define", operationID); first && refusal != nil {
				return refusal
			}
		}
		message := "cluster master refused VM placement: " + peerRefusal(string(body))
		if response.StatusCode == http.StatusConflict {
			return clusterVMPlacementRefusal(message)
		}
		return errors.New(message)
	}
	var reply clusterVMRequest
	if json.NewDecoder(response.Body).Decode(&reply) != nil || reply.VMID != vm.ID || reply.Action != "define" || reply.OperationID != operationID || !reply.PlacementAccepted || !reply.SpecMatch {
		return errors.New("cluster master did not acknowledge VM placement")
	}
	if normalize {
		if !reply.NormalizeNICs || reply.VM == nil || !reflect.DeepEqual(reply.RequestVM, &raw) {
			return errors.New("cluster master did not acknowledge NIC normalization")
		}
		*normalized[0] = *reply.VM
	}
	return nil
}

func clusterVMRequestPeer(ctx context.Context, s *Store, id, action string, permit *string, create bool, vm *protocol.VMCreateSpec, epoch *uint64) error {
	return clusterVMRequestPeerBound(ctx, s, id, action, "", 0, permit, create, vm, epoch)
}

func clusterVMRequestPeerBound(ctx context.Context, s *Store, id, action, operationID string, expectedEpoch uint64, permit *string, create bool, vm *protocol.VMCreateSpec, epoch *uint64) error {
	return clusterVMRequestPeerCounted(ctx, s, id, action, operationID, expectedEpoch, 0, permit, create, vm, epoch)
}

// clusterVMRequestPeerCounted also sends a delete-check's snapshot count, for a master on the
// previous release.
func clusterVMRequestPeerCounted(ctx context.Context, s *Store, id, action, operationID string, expectedEpoch uint64, snapshotCount int, permit *string, create bool, vm *protocol.VMCreateSpec, epoch *uint64) error {
	if create {
		return errors.New("VM creation requires exact operation placement admission")
	}
	if action == "start" && !validClusterVMUpdateOperation(operationID) {
		return errors.New("VM start requires an exact owner operation ID")
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	if membership.MasterHostID == s.State.HostID {
		localPermit, localEpoch := "", uint64(0)
		if err := clusterVMLocalPlacementBound(s, id, action, operationID, expectedEpoch, &localPermit, create, vm, &localEpoch, nil); err != nil {
			return err
		}
		if action == "start" && (localPermit == "" || localEpoch == 0) {
			return errors.New("cluster master did not issue an exact VM start admission")
		}
		if permit != nil {
			*permit = localPermit
		}
		if epoch != nil {
			*epoch = localEpoch
		}
		return nil
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	c, err := ClusterPeerClient(s, master)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	reqBody := clusterVMRequest{VMID: id, Action: action, OperationID: operationID, Epoch: expectedEpoch, SnapshotCount: snapshotCount, Create: create, VM: vm}
	body, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+id, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// The master's own sentence, not a bare refusal: an operator whose start was
		// refused has to be told which check refused it and on which host.
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		if reason := peerRefusal(string(detail)); reason != "" {
			return errors.New("cluster master refused VM execution: " + reason)
		}
		return errors.New("cluster master refused VM execution")
	}
	var result clusterVMRequest
	if json.NewDecoder(resp.Body).Decode(&result) != nil {
		return errors.New("invalid cluster VM execution response")
	}
	if action == "start" && (result.VMID != id || result.Action != action || result.OperationID != operationID || result.Permit == "" || result.Epoch == 0) {
		return errors.New("cluster master did not issue an exact VM start admission")
	}
	if (action == "running" || action == "stopped") && operationID != "" && (result.VMID != id || result.Action != action || result.OperationID != operationID || result.Epoch != expectedEpoch) {
		return errors.New("cluster master did not acknowledge the exact VM start outcome")
	}
	if action == "delete-check" && (result.VMID != id || result.Action != action || !result.SpecMatch) {
		return errors.New("cluster master did not authorize the exact VM delete")
	}
	if action == "define" && !create && vm != nil && !result.SpecMatch {
		return errors.New("the cluster master did not confirm the VM's settings")
	}
	if permit != nil {
		*permit = result.Permit
	}
	if epoch != nil {
		*epoch = result.Epoch
	}
	return nil
}

// clusterVMUpdateRequestPeer is deliberately separate from execution permits: a
// definition revision has a two-step master record (reserve then journal-backed
// commit), while power permits are one-use runtime admissions.
func clusterVMUpdateRequestPeer(ctx context.Context, s *Store, id, action, operationID string, previous, next *protocol.VMCreateSpec, evidence *vmhost.VMUpdateEvidence, normalized ...*protocol.VMCreateSpec) error {
	return clusterVMUpdateRequestPeerWithDisk(ctx, s, id, action, operationID, previous, next, evidence, nil, nil, normalized...)
}

func clusterVMUpdateRequestPeerWithDisk(ctx context.Context, s *Store, id, action, operationID string, previous, next *protocol.VMCreateSpec, evidence *vmhost.VMUpdateEvidence, diskDetach *protocol.VMDiskDetachRequest, diskAttach *protocol.VMDiskAttachRequest, normalized ...*protocol.VMCreateSpec) error {
	normalize := action == "update-reserve" && len(normalized) > 0 && normalized[0] != nil
	raw := next
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	if membership.MasterHostID == s.State.HostID {
		clusterVMFirstAttemptOf(ctx).ask(s.State.HostID)
		if action == "update-reserve" {
			if next == nil {
				return errors.New("VM placement definition is unavailable")
			}
			if normalize {
				vm, err := normalizeClusterVMRequest(s, *next, previous, operationID, false)
				if err != nil {
					return localNICInputRefusal(ctx, s, operationID, "vm-update", *raw, err)
				}
				next = &vm
			}
			member := protocol.ClusterMember{HostID: s.State.HostID, Generation: membership.Generation, Status: "ready"}
			placement, preflightErr := clusterVMPlacement(ctx, s, membership, member, protocol.Command{OperationID: operationID, Kind: "vm-update", VM: next, NormalizeNICs: normalize, DiskDetach: diskDetach, DiskAttach: diskAttach})
			if preflightErr != nil {
				if normalize {
					return localNICInputRefusal(ctx, s, operationID, "vm-update", *raw, preflightErr)
				}
				return preflightErr
			}
			if err := clusterVMPlacementStorageMatches(ctx, s, placement, *next); err != nil {
				return err
			}
			if normalize {
				if err := verifyNormalizedNICClaims(ctx, s, membership, operationID, *raw, *next, previous, placement.Networks); err != nil {
					return localNICInputRefusal(ctx, s, operationID, "vm-update", *raw, err)
				}
				if err := clusterVMLocalUpdatePlacementWithDisk(s, id, action, operationID, previous, next, evidence, &placement, diskDetach, diskAttach, raw); err != nil {
					if errors.As(err, new(restoreClaimsUnavailable)) {
						return err
					}
					return localNICInputRefusal(ctx, s, operationID, "vm-update", *raw, err)
				}
				*normalized[0] = *next
				return nil
			}
			return clusterVMLocalUpdatePlacementWithDisk(s, id, action, operationID, previous, next, evidence, &placement, diskDetach, diskAttach)
		}
		return clusterVMLocalUpdate(s, id, action, operationID, previous, next, evidence)
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		return err
	}
	c, err := ClusterPeerClient(s, master)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	attempt := clusterVMFirstAttemptOf(ctx)
	first := normalize && attempt.settlesOn(membership.MasterHostID)
	body, _ := json.Marshal(clusterVMRequest{VMID: id, Action: action, OperationID: operationID, Previous: previous, VM: next, Update: evidence, NormalizeNICs: normalize, DiskDetach: diskDetach, DiskAttach: diskAttach, FirstAttempt: first})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(master, "/")+clusterVMPath+id, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	attempt.ask(membership.MasterHostID)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, clusterVMSnapshotHistoryRequestLimit))
		if normalize && raw != nil && resp.StatusCode == http.StatusConflict {
			if refusal := decodeNICInputRefusal(body, s.State.HostID, id, operationID, "vm-update", *raw); refusal != nil {
				return refusal
			}
			if refusal := decodeFirstAttemptRefusal(body, id, action, operationID); first && refusal != nil {
				return refusal
			}
		}
		return errors.New(peerRefusal(string(body)))
	}
	var result clusterVMRequest
	if json.NewDecoder(resp.Body).Decode(&result) != nil {
		return errors.New("invalid cluster VM update transition response")
	}
	if result.VMID != id || result.Action != action || result.OperationID != operationID || !result.UpdateAccepted || (action == "update-reserve" && !result.PlacementAccepted) {
		return errors.New("the cluster master did not confirm this VM change")
	}
	wantRevision := 0
	if next != nil {
		wantRevision = next.Revision
	} else if evidence != nil {
		wantRevision = evidence.Current.Revision
	}
	if wantRevision < 1 || result.UpdateRevision != wantRevision {
		return errors.New("the cluster master confirmed a different VM change than this one")
	}
	if normalize {
		if !result.NormalizeNICs || result.VM == nil || !reflect.DeepEqual(result.RequestVM, raw) {
			return errors.New("cluster master did not acknowledge NIC normalization")
		}
		*normalized[0] = *result.VM
	}
	return nil
}

// placementMembershipMatches validates the final admission snapshot while the
// caller holds clusterPeerMu through the durable VM record write.
func placementMembershipMatches(s *Store, membership protocol.ClusterMembership, generation uint64, selected protocol.ClusterMember) bool {
	if membership.Valid() != nil || membership.ClusterID != s.State.ClusterID || membership.MasterHostID != s.State.HostID || membership.Generation != generation {
		return false
	}
	for _, member := range membership.Members {
		if member.HostID == selected.HostID && member.Status == "ready" && member.Generation == generation {
			return selected.CertificateSHA256 == "" || member.CertificateSHA256 == selected.CertificateSHA256
		}
	}
	return false
}

func clusterPeerMemberCurrent(membership protocol.ClusterMembership, selected protocol.ClusterMember) bool {
	if membership.Valid() != nil || membership.MasterHostID == "" || selected.HostID == "" {
		return false
	}
	for _, member := range membership.Members {
		if member.HostID == selected.HostID && member.Status == "ready" &&
			member.CertificateSHA256 == selected.CertificateSHA256 && member.Generation <= membership.Generation {
			return true
		}
	}
	return false
}

func placementReservationMatches(record clusterVMRecord, operationID string, next *protocol.VMCreateSpec) bool {
	return next != nil && record.PendingUpdate != nil && record.PendingUpdate.OperationID == operationID && reflect.DeepEqual(record.PendingUpdate.Next, *next)
}

func clusterVMLocalUpdate(s *Store, id, action, operationID string, previous, next *protocol.VMCreateSpec, evidence *vmhost.VMUpdateEvidence) error {
	return clusterVMLocalUpdatePlacement(s, id, action, operationID, previous, next, evidence, nil)
}

func clusterVMLocalUpdatePlacement(s *Store, id, action, operationID string, previous, next *protocol.VMCreateSpec, evidence *vmhost.VMUpdateEvidence, placement *clusterPlacementReply, original ...*protocol.VMCreateSpec) error {
	return clusterVMLocalUpdatePlacementWithDisk(s, id, action, operationID, previous, next, evidence, placement, nil, nil, original...)
}

func clusterVMLocalUpdatePlacementWithDisk(s *Store, id, action, operationID string, previous, next *protocol.VMCreateSpec, evidence *vmhost.VMUpdateEvidence, placement *clusterPlacementReply, diskDetach *protocol.VMDiskDetachRequest, diskAttach *protocol.VMDiskAttachRequest, original ...*protocol.VMCreateSpec) error {
	restoreCatchingUp := false
	if action == "update-reserve" {
		// An edited VM and a restore as new are admitted one at a time (restoreClaimRefusal).
		restoreAdmissionMu.Lock()
		defer restoreAdmissionMu.Unlock()
		restoreCatchingUp = clusterMasterCatchingUp(s)
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	if err := requireClusterVMAuthorityWritable(s, action, false); err != nil {
		return err
	}
	var membership protocol.ClusterMembership
	if placement != nil {
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		peer, err := loadClusterPeer(s)
		membership = peer.Membership
		if err != nil || !placementMembershipMatches(s, membership, placement.Generation, protocol.ClusterMember{HostID: s.State.HostID}) {
			return errors.New("the cluster's hosts changed before the VM could be placed; try again")
		}
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return err
	}
	record, ok := state.VMs[id]
	if placement != nil && placement.Replay && (!ok || !placementReservationMatches(record, operationID, next)) {
		return errors.New("the cluster master has no matching record of where this VM was placed")
	}
	if !ok && action != "update-reserve" {
		return errors.New("the cluster master has no record of this VM")
	}
	switch action {
	case "update-reserve":
		if _, refused := state.NICRefusals[operationID]; refused {
			return errors.New("VM NIC operation is durably refused")
		}
		current := record
		if !ok && previous != nil {
			current.Spec = *previous
		}
		if next != nil && requireNormalizedNICAdmission(current, *next, len(original) > 0 && original[0] != nil) != nil {
			return errors.New("VM update requires normalized NIC admission")
		}
		if next != nil {
			if err := clusterNICClaimsRefusal(state, *next); err != nil {
				return err
			}
			if restoreClaimsChanged(current.Spec, *next) {
				if err := restoreClaimRefusal(s, membership, *next, restoreCatchingUp); err != nil {
					return err
				}
			}
			if placement != nil && !placementReservationMatches(record, operationID, next) {
				if err := sharedNetworkAdmission(s, membership, s.State.HostID, current.Spec, *next); err != nil {
					return err
				}
			}
		}
		claim, claimErr := detachedDiskClaim(state, previous, diskDetach, diskAttach)
		if claimErr != nil {
			return claimErr
		}
		if err := vmhost.ValidateManagedCommand(protocol.Command{OperationID: operationID, Kind: "vm-update", VM: next, DiskDetach: diskDetach, DiskAttach: diskAttach}); err != nil {
			return err
		}
		if !ok && placement == nil {
			if membership, err = Membership(s); err != nil {
				return err
			}
		}
		if err := reserveOrSeedClusterVMUpdate(&state, membership, &record, ok, s.State.HostID, operationID, previous, next, claim); err != nil {
			return err
		}
	case "update-commit":
		if evidence == nil || commitClusterVMUpdate(&record, s.State.HostID, *evidence) != nil {
			return errors.New("this VM change does not match the cluster master's record of the VM")
		}
	case "update-abort":
		if evidence == nil || abortClusterVMUpdate(&record, s.State.HostID, *evidence) != nil {
			return errors.New("this VM change does not match the cluster master's record of the VM")
		}
	default:
		return errors.New("unsupported VM update transition")
	}
	state.VMs[id] = record
	if len(original) > 0 && original[0] != nil && next != nil {
		if err := recordNICAdmission(s, membership, &state, &record, operationID, *original[0], *next); err != nil {
			return err
		}
	}
	return saveClusterVMs(s, state)
}

func clusterVMLocal(s *Store, id, action string, permit *string, create bool, vm *protocol.VMCreateSpec, epoch *uint64) error {
	return clusterVMLocalBound(s, id, action, "", 0, permit, create, vm, epoch)
}

func clusterVMLocalBound(s *Store, id, action, operationID string, expectedEpoch uint64, permit *string, create bool, vm *protocol.VMCreateSpec, epoch *uint64) error {
	return clusterVMLocalPlacementBound(s, id, action, operationID, expectedEpoch, permit, create, vm, epoch, nil)
}

func clusterVMLocalPlacement(s *Store, id, action string, permit *string, create bool, vm *protocol.VMCreateSpec, epoch *uint64, placement *clusterPlacementReply) error {
	return clusterVMLocalPlacementBound(s, id, action, "", 0, permit, create, vm, epoch, placement)
}

func clusterVMLocalPlacementBound(s *Store, id, action, operationID string, expectedEpoch uint64, permit *string, create bool, vm *protocol.VMCreateSpec, epoch *uint64, placement *clusterPlacementReply, original ...*protocol.VMCreateSpec) error {
	// The master's own guests take this path instead of the peer handler. Read the drain
	// flag before any lock: a placement already carries its own refusal from
	// clusterVMPlacement, and reading membership here would otherwise take the peer lock in
	// the wrong order behind the VM lock a placement already holds. A wake is a start an
	// operator asked for; a reboot of a guest already running here is not.
	if action == "start" || action == "wake" {
		if err := clusterHostInMaintenance(s, s.State.HostID); err != nil {
			return err
		}
	}
	deleteBackupBusy := false
	if action == "delete-check" {
		busy, busyErr := clusterVMBackupBusy(s, id, "")
		if busyErr != nil {
			return busyErr
		}
		deleteBackupBusy = busy
	}
	restoreCatchingUp := false
	if action == "define" && create {
		// A new VM and a restore as new are admitted one at a time (restoreClaimRefusal).
		restoreAdmissionMu.Lock()
		defer restoreAdmissionMu.Unlock()
		restoreCatchingUp = clusterMasterCatchingUp(s)
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	if err := requireClusterVMAuthorityWritable(s, action, create); err != nil {
		return err
	}
	var membership protocol.ClusterMembership
	if placement != nil {
		clusterPeerMu.Lock()
		defer clusterPeerMu.Unlock()
		peer, err := loadClusterPeer(s)
		if err != nil || !placementMembershipMatches(s, peer.Membership, placement.Generation, protocol.ClusterMember{HostID: s.State.HostID}) {
			return errors.New("the cluster's hosts changed before the VM could be placed; try again")
		}
		membership = peer.Membership
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return err
	}
	r, ok := state.VMs[id]
	if placement != nil && placement.Replay && !ok {
		return errors.New("the cluster master has no record of where this VM was placed")
	}
	if ok && snapshotGrowthBlocksVMAction(r, action) {
		return errVMSnapshotGrowthPending
	}
	if ok && clusterVMMigrationGuarded(action) {
		if err := clusterVMMigrationBusy(r); err != nil {
			return err
		}
	}
	if ok && r.PendingMigration != nil && (action == "delete-check" || action == "release") {
		return errors.New("VM migration cleanup is still pending")
	}
	switch action {
	case "define":
		if create {
			if _, refused := state.NICRefusals[operationID]; refused {
				return errors.New("VM NIC operation is durably refused")
			}
		}
		if create && vm != nil && requireNormalizedNICAdmission(r, *vm, len(original) > 0 && original[0] != nil) != nil {
			return errors.New("VM creation requires normalized NIC admission")
		}
		if create && vm != nil {
			if err := clusterNICClaimsRefusal(state, *vm); err != nil {
				return err
			}
			if err := restoreClaimRefusal(s, membership, *vm, restoreCatchingUp); err != nil {
				return err
			}
			if placement != nil && !ok {
				if err := sharedNetworkAdmission(s, membership, s.State.HostID, protocol.VMCreateSpec{}, *vm); err != nil {
					return err
				}
			}
		}
		if ok && r.PendingRecovery != nil {
			return errors.New("a snapshot task for this VM is unfinished; settle it first")
		}
		if ok && (r.PendingUpdate != nil || r.HostID != s.State.HostID) {
			return errors.New("VM is owned by another host")
		}
		if ok && vm != nil && !clusterVMRecordMatchesSpec(r, *vm) {
			return errors.New("this VM's settings on this host do not match the cluster master's record")
		}
		if !ok && !create {
			return errors.New("the cluster master has no record of this VM")
		}
		if !ok {
			if vm == nil || vm.ID != id || vm.ClusterID != s.State.ClusterID || vm.HostID != s.State.HostID || protocol.ValidateVMSpec(*vm) != nil {
				return errors.New("invalid VM definition")
			}
			r = clusterVMRecord{ClusterID: s.State.ClusterID, VMID: id, HostID: s.State.HostID, CreateOperationID: operationID, State: "defined", Autostart: vm.Autostart, Epoch: 1, Spec: *vm}
		}
	case "delete-check":
		if deleteBackupBusy {
			return errors.New("a backup or restore is in progress")
		}
		if !ok || vm == nil || r.ClusterID != s.State.ClusterID || r.HostID != s.State.HostID || !clusterVMRecordMatchesSpec(r, *vm) {
			return errors.New("this delete does not match the cluster master's record of the VM")
		}
		if err := validateClusterVMSnapshotCatalog(r); err != nil {
			return errors.New("VM snapshot catalog is invalid")
		}
		if err := clusterVMDeleteBlocker(r); err != nil {
			return err
		}
	case "start":
		if ok && r.PendingUpdate != nil && r.HostID == s.State.HostID {
			return errors.New(errStartDuringChange)
		}
		if !ok || !validClusterVMUpdateOperation(operationID) || r.PendingRecovery != nil || r.PendingStartOperationID != "" || r.HostID != s.State.HostID || (r.State != "defined" && r.State != "stopped") {
			return errors.New("VM execution is not eligible to start")
		}
		r.State, r.Epoch = "starting", r.Epoch+1
		r.PendingStartOperationID = operationID
		if permit != nil {
			*permit, err = randomPermit()
			if err != nil {
				return err
			}
		}
	case "running":
		if !ok || r.PendingUpdate != nil || r.PendingRecovery != nil || r.HostID != s.State.HostID || r.State != "starting" || r.PendingStartOperationID == "" || operationID != r.PendingStartOperationID || expectedEpoch == 0 || expectedEpoch != r.Epoch {
			return errors.New("VM execution transition refused")
		}
		r.State = "running"
		r.PendingStartOperationID = ""
	case "stop":
		if !ok || r.PendingUpdate != nil || r.HostID != s.State.HostID {
			return errors.New("VM execution owner mismatch")
		}
	case "stopped":
		if !ok || r.PendingUpdate != nil || r.HostID != s.State.HostID {
			return errors.New("VM execution owner mismatch")
		}
		if r.State == "starting" {
			if r.PendingStartOperationID == "" || operationID != r.PendingStartOperationID || expectedEpoch == 0 || expectedEpoch != r.Epoch || r.PendingRecovery != nil {
				return errors.New("VM start outcome does not match the pending owner operation")
			}
		} else if operationID != "" || expectedEpoch != 0 {
			return errors.New("stale VM start outcome")
		}
		r.State = "stopped"
		r.PendingStartOperationID = ""
	case "reboot", "force-reboot", "wake", "media":
		if !ok || r.PendingUpdate != nil || r.PendingRecovery != nil || r.PendingStartOperationID != "" || r.HostID != s.State.HostID || (action != "media" && r.State != "running") {
			return errors.New("VM execution is not eligible for this action")
		}
	default:
		return errors.New("unsupported VM execution action")
	}
	if len(original) > 0 && original[0] != nil && vm != nil {
		if err := recordNICAdmission(s, membership, &state, &r, operationID, *original[0], *vm); err != nil {
			return err
		}
	}
	state.VMs[id] = r
	if err := saveClusterVMs(s, state); err != nil {
		return err
	}
	if epoch != nil {
		*epoch = r.Epoch
	}
	return nil
}

// clusterVMStopReports holds, by Store directory and VM, the stops of this host's guests that its
// inventory loop reports to the master next, so neither a stop nor the worker's tick waits on the
// master. The value says whether the stopped pass has released the guest's volumes: once the
// master records such a stop, the pass leaves the guest until it runs again.
var clusterVMStopReports sync.Map

// requestClusterVMStoppedReport asks the inventory loop to report a stop this host made.
func requestClusterVMStoppedReport(s *Store, vmID string) {
	clusterVMStopReports.Store(s.dir+"/"+vmID, false)
	requestClusterVMInventory(s)
}

// reportClusterVMStops reports the stops requested so far. At a master that cannot be reached it
// stops and returns that failure, keeping this stop and the rest for the loop's next pass.
func reportClusterVMStops(ctx context.Context, s *Store) error {
	var unreachable error
	clusterVMStopReports.Range(func(k, released any) bool {
		key := k.(string)
		vmID, ok := strings.CutPrefix(key, s.dir+"/")
		if !ok {
			return true
		}
		err := reportClusterVMStopped(ctx, s, vmID)
		if clusterMasterUnreachable(err) {
			unreachable = err
			return false
		}
		// A start that dropped the report meanwhile (forgetClusterVMStopped) began a new period,
		// which this older report does not settle.
		if clusterVMStopReports.CompareAndDelete(key, released) && err == nil && released.(bool) {
			clusterVMStoppedReported.Store(key, true)
		}
		return true
	})
	return unreachable
}

// reportClusterVMStopped is this host, as the VM's owner, telling the master what its own
// libvirt shows: the guest is shut off. The master records it only from the recorded owner,
// never over a pending update, and for a start still pending only with that start's operation
// and epoch, which this bare report does not carry. So it cannot release a start or let a
// second host run the guest. It returns nil once the master has recorded it.
func reportClusterVMStopped(ctx context.Context, s *Store, vmID string) error {
	state, err := vmhost.ManagedVMState(ctx, vmID)
	if err != nil {
		return err
	}
	if state != "shut off" {
		return errors.New("the VM is not shut off")
	}
	return clusterVMRequestPeer(ctx, s, vmID, "stopped", nil, false, nil, nil)
}

// clusterVMStoppedReported holds the guests (by Store directory and VM) whose current shut-off
// this host has released and the master has recorded, so the pass below acts once per shut-off
// period. Core's own start of a guest here ends the period (forgetClusterVMStopped), and drops a
// stop report not yet sent: a guest that runs for less than one pass is never seen running by it.
var clusterVMStoppedReported sync.Map

func forgetClusterVMStopped(s *Store, vmID string) {
	clusterVMStoppedReported.Delete(s.dir + "/" + vmID)
	clusterVMStopReports.Delete(s.dir + "/" + vmID)
}

// ReconcileClusterVMStopped runs from the managed worker's tick. A guest that was running when
// this host was reset uncleanly is shut off here while the master still records it running.
// The inventory cannot always settle that: the master defers every owner-record write while
// its own authority is superseded, frozen or handed over. So the owning host reports what its
// own libvirt shows, directly: this pass releases the guest's volumes and leaves the report to
// the inventory loop (reportClusterVMStops), so a master that does not answer never holds the
// worker, which also runs the host's VM tasks. It starts nothing and takes no permit.
func ReconcileClusterVMStopped(ctx context.Context, s *Store) {
	managed, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	if !managedVMChecksReady(checks) {
		return
	}
	for _, vm := range managed.VMs {
		key := s.dir + "/" + vm.ID
		if state, err := vmhost.ManagedVMState(ctx, vm.ID); err == nil && state != "shut off" {
			clusterVMStoppedReported.Delete(key)
			continue
		}
		if _, done := clusterVMStoppedReported.Load(key); !done {
			// A guest that shut itself down still holds its shared LVM volumes active here; the
			// engine releases them only after its own operations. It refuses a running guest,
			// and a release that failed is retried with the next pass.
			released := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).DeactivateVMVolumes(ctx, vm) == nil
			clusterVMStopReports.Store(key, released)
		}
	}
}

// executeClusterVMAutostart is the native start; a variable for tests.
var executeClusterVMAutostart = func(ctx context.Context, engine *vmhost.ManagedEngine, command protocol.Command) (protocol.Result, error) {
	return engine.Execute(ctx, command, nil)
}

// ReconcileClusterVMAutostart is called from the serialized managed worker.  It starts only the
// already-recorded owner: a local VM on this host's own admission, any other only after a fresh
// master permit; it is not HA or failover. It returns the reason the pass did nothing, or ""
// when it ran.
func ReconcileClusterVMAutostart(ctx context.Context, s *Store) string {
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		return "cluster VM autostart skipped: " + err.Error()
	}
	defer release()
	// A drained host does not autostart cluster guests on boot. Say so once for the pass: the
	// master would refuse each start anyway, and a silent skip reads like a failed start.
	// The operator-visible reason is the maintenance flag this host reports in inventory.
	drained := clusterHostInMaintenance(s, s.State.HostID)
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	managed, checks := engine.Applied(ctx)
	// libvirt starts enabled domains before this agent can check them. Keep native autostart
	// disabled for every managed VM; the durable Core Autostart setting below is the boot
	// intent, and this pass starts it only after the host and per-VM gates have passed.
	suppressionFailed := make(map[string]bool)
	for _, vm := range managed.VMs {
		if err := engine.SetManagedVMAutostart(ctx, vm); err != nil {
			suppressionFailed[vm.ID] = true
			log.Print("libvirt autostart could not be reconciled for a managed VM; inspect this host")
		}
	}
	if drained != nil {
		log.Print("cluster VM autostart skipped: this host is in maintenance mode")
		return "cluster VM autostart skipped: this host is in maintenance mode"
	}
	if !managedVMChecksReady(checks) {
		return "cluster VM autostart skipped: managed VM checks are not ready"
	}
	reason := ""
	// The failure that showed this host its master cannot be reached: the inventory loop's last
	// one, or this pass's own. The worker also runs this host's VM tasks, so the pass does not
	// wait on a master the loop already found silent.
	masterUnreachable := lastClusterMasterUnreachable(s)
	for _, vm := range managed.VMs {
		if !vm.Autostart || suppressionFailed[vm.ID] {
			continue
		}
		start := protocol.Command{Kind: "vm-power", Power: &protocol.VMPowerRequest{VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, Action: "start"}}
		_, historyShared, sharedErr := clusterSharedVM(ctx, s, start)
		// A local VM is admitted from this host's own records; any other needs its master.
		admitted, admissionErr := false, error(nil)
		if sharedErr == nil && !historyShared && !clusterVMNICsOn(managed.Networks, isPrivateNetwork, vm) {
			if admitted, admissionErr = localClusterVMAdmission(s, vm.ID, ""); errors.Is(admissionErr, errClusterVMMasterReserved) {
				admissionErr = nil
			}
		}
		if !admitted && admissionErr == nil {
			if err := requireClusterStartPath(s); err != nil {
				reason = "cluster VM autostart restricted: some guests require cluster authority reconciliation"
				continue
			}
		}
		shared := clusterVMOnSharedStorage(managed, vm)
		state, stateErr := vmhost.ManagedVMState(ctx, vm.ID)
		executionCtx := ctx
		if stateErr == nil && state == "shut off" {
			if masterUnreachable != nil && !admitted && !clusterVMDiskLockCovered(s, vm) {
				continue
			}
			executionCtx, err = clusterVMCommandExecutionContext(ctx, s, start)
			if err != nil {
				continue
			}
		}
		// Readiness refusals above have no guest effect and may recover this boot.
		// Running or unobserved guests still consume the intent, so a later manual
		// stop cannot turn autostart into a keepalive policy.
		if stateErr != nil || state != "shut off" {
			_, _ = ClaimClusterVMAutostartAttempt(s.dir, vm.ID)
			continue
		}
		// A shut-off guest spends its attempt only once its start is admitted, so a master that
		// is down or refusing leaves a shared guest for a later pass this boot.
		if attempted, err := clusterVMAutostartAttempted(s.dir, vm.ID); err != nil || attempted || admissionErr != nil {
			continue
		}
		op, err := randomPermit()
		if err != nil {
			continue
		}
		permit := ""
		epoch := uint64(0)
		if !admitted {
			_ = vmhost.RemoveClusterVMStartPermit(s.dir, vm.ID)
		}
		if !admitted && masterUnreachable == nil {
			// Confirm the exact master-owned definition before the start consumes a permit.
			if err := clusterVMRequestPeer(ctx, s, vm.ID, "define", nil, false, &vm, nil); err != nil {
				// This worker also runs stops: an unreachable master costs one peer timeout
				// per pass, not one per guest. The pass goes on so running guests are claimed.
				if !clusterMasterUnreachable(err) {
					continue
				}
				masterUnreachable = err
			}
		}
		// Without the master, only a shared guest a disk lock covers starts, on this host's own admission.
		if !admitted && masterUnreachable != nil {
			if clusterVMWithoutMaster(s, vm, masterUnreachable) != nil || confirmClusterCPUVendorPin(ctx, s, vm) != nil {
				continue
			}
			if permit, err = randomPermit(); err != nil {
				continue
			}
			admitted, epoch = true, 1
			masterErr := masterUnreachable
			executionCtx = vmhost.WithAdmissionFence(executionCtx, func() error { return clusterVMWithoutMaster(s, vm, masterErr) })
		}
		if !admitted {
			if err := confirmClusterCPUVendorPin(ctx, s, vm); err != nil {
				continue
			}
			if clusterVMRequestPeer(ctx, s, vm.ID, "stopped", nil, false, nil, nil) != nil {
				continue
			}
			if clusterVMRequestPeerBound(ctx, s, vm.ID, "start", op, 0, &permit, false, nil, &epoch) != nil {
				continue
			}
		}
		if claimed, err := ClaimClusterVMAutostartAttempt(s.dir, vm.ID); err != nil || !claimed {
			if !admitted {
				_ = clusterVMRequestPeerBound(ctx, s, vm.ID, "stopped", op, epoch, nil, false, nil, nil)
			}
			continue
		}
		if shared {
			var permitErr error
			if admitted {
				permitErr = vmhost.WriteClusterVMStartPermitAdmission(s.dir, s.State.ClusterID, s.State.HostID, vm.ID, epoch, permit)
			} else {
				permitErr = vmhost.WriteBoundClusterVMStartPermitAdmission(s.dir, vm, epoch, permit, op)
			}
			if permitErr != nil {
				continue
			}
		}
		forgetClusterVMStopped(s, vm.ID)
		command := protocol.Command{OperationID: op, Kind: "vm-power", Power: start.Power}
		result, err := executeClusterVMAutostart(executionCtx, engine, command)
		_ = vmhost.RemoveClusterVMStartPermit(s.dir, vm.ID)
		if err != nil || result.Status != "succeeded" {
			if err == nil && result.Status == "failed" {
				if state, stateErr := vmhost.ManagedVMState(ctx, vm.ID); stateErr == nil && state == "shut off" {
					if admitted || clusterVMRequestPeerBound(ctx, s, vm.ID, "stopped", op, epoch, nil, false, nil, nil) == nil {
						if refused, checkErr := engine.VMStartReadinessRefused(command); checkErr == nil && refused {
							_ = releaseClusterVMAutostartAttempt(s.dir, vm.ID)
						}
					}
				}
			}
			continue
		}
		// A local VM's start reaches its master's catalogue with this host's next inventory.
		if admitted {
			continue
		}
		if observed, err := vmhost.ManagedVMState(ctx, vm.ID); err == nil && observed == "running" {
			_ = clusterVMRequestPeerBound(ctx, s, vm.ID, "running", op, epoch, nil, false, nil, nil)
		} else if err == nil && observed == "shut off" {
			_ = clusterVMRequestPeerBound(ctx, s, vm.ID, "stopped", op, epoch, nil, false, nil, nil)
		}
	}
	return reason
}

// clusterVMOnSharedStorage answers whether any of this VM's disks sit on a repository the cluster
// shares. Shared guests additionally need the repository execution context and a start permit.
func clusterVMOnSharedStorage(managed *protocol.ManagedState, vm protocol.VMCreateSpec) bool {
	for _, disk := range vm.Disks {
		for _, storage := range managed.Storage {
			if disk.StorageID == storage.ID && isClusterSharedStorage(storage) {
				return true
			}
		}
	}
	return false
}
