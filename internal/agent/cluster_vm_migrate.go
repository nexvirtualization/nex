// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Moving a cluster VM to another host is one master-owned operation. The master records the
// move on the VM's owner record (pending_migration) before each step it asks a host to take,
// changes the owner only at cutover, and after any interruption decides from what both hosts'
// libvirt shows. A running VM migrates live with libvirt's own TLS transport; a stopped VM, or
// one whose owner was confirmed powered off, is relocated without starting. Disks stay where
// they are: only VMs whose every disk is on cluster-shared storage can move.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterVMMigratePath = "/api/v1/cluster/vms/migrate"
const clusterVMMigrateCheckStoppedCheckpoints = "check-stopped-checkpoints"
const clusterVMMigrateLimit = 4 << 20

// Stages of pending_migration. A relocation goes prepare → target-defined → release-source; a
// live migration goes prepare → target-prepared → migrating → release-source. The owner moves
// to the target when release-source is recorded; until then the source keeps the VM.
// abort-target is a failed move whose target was confirmed powered off before it confirmed its
// undo, or whose source has not confirmed stopping the copy: the source keeps the VM, and the
// master repeats the undo until both hosts confirm it or the target leaves the cluster.
// import is no move: it fences a VM a recovery manifest import defines on TargetHostID, so the
// import's steps there pass the replica gate as a move's do. The import takes it forward
// (clusterStorageImport.importOnto); no drive of moves does.
const (
	clusterVMMigratePrepare        = "prepare"
	clusterVMMigrateTargetDefined  = "target-defined"
	clusterVMMigrateTargetPrepared = "target-prepared"
	clusterVMMigrateMigrating      = "migrating"
	clusterVMMigrateReleaseSource  = "release-source"
	clusterVMMigrateAbortTarget    = "abort-target"
	clusterVMMigrateImport         = "import"
)

type clusterVMPendingMigration struct {
	OperationID  string `json:"operation_id"`
	SourceHostID string `json:"source_host_id"`
	TargetHostID string `json:"target_host_id"`
	Live         bool   `json:"live"`
	Stage        string `json:"stage"`
	// Next is the definition the VM has after cutover: the target as its host, one revision on.
	Next protocol.VMCreateSpec `json:"next"`
	// SourcePoweredOff is the operator's confirmation, carried by the request, that the owner
	// is powered off. Core checks it before relying on it.
	SourcePoweredOff bool                    `json:"source_powered_off,omitempty"`
	Layout           *vmhost.MigrationLayout `json:"layout,omitempty"`
	// TargetDomain is the definition the target built for a live migration; libvirt keeps it
	// there as the persistent definition.
	TargetDomain []byte `json:"target_domain,omitempty"`
	// Normal mutations resume only after the target holds both its definition/history
	// and its exclusive volumes/restored runtime channels. Source cleanup may remain.
	Adopted   bool `json:"adopted,omitempty"`
	Activated bool `json:"activated,omitempty"`
	// Resolving is a relocation that asked its target to resolve its dead owner's pending
	// snapshot operation, which may change shared storage from then on; Resolved is one that
	// settled the operation from the target's evidence. Either is retried rather than failed back
	// to that owner, and a new move request may hand it to another target (retarget).
	Resolving bool `json:"resolving,omitempty"`
	Resolved  bool `json:"resolved,omitempty"`
	// Copy is the plan of the move's disk copy, recorded before any host acts on it; StorageMap
	// is the operator's choice of target storage for the copied disks, by source storage ID.
	Copy       *clusterVMCopy    `json:"copy,omitempty"`
	StorageMap map[string]string `json:"storage_map,omitempty"`
	// TargetUndone and SourceUndone are the hosts of a failed move at abort-target whose part of
	// the undo is settled: the target answered its abort or left the cluster, and the source
	// answered its disk-abort or was confirmed powered off. Neither is asked again.
	TargetUndone bool `json:"target_undone,omitempty"`
	SourceUndone bool `json:"source_undone,omitempty"`
}

// clusterVMMigrationOutcome is the one bounded receipt of the last move, so a redelivered
// command answers with its outcome instead of starting another move.
type clusterVMMigrationOutcome struct {
	OperationID string `json:"operation_id"`
	Status      string `json:"status"`
	Error       string `json:"error,omitempty"`
	// TargetRefused says a failed move was refused by its target host (its readiness, maintenance
	// mode, access or placement, or its answer to a step), not by the VM or the moment. A caller
	// that tries other hosts counts only such a failure against the target.
	TargetRefused bool `json:"target_refused,omitempty"`
}

// clusterVMMigrateStep is one master → host step of a move. Step is observe, fence-idle, export,
// share, admit, resolve, resolve-settled (a resolve with the operator's outcome), history, import,
// import-retained (an import whose layout keeps retained files), migrate, progress (the source's
// running migration job), adopt, release, activate, deactivate or abort; and for a move that copies
// disks disk-sizes, disk-targets, disk-reserve, disk-send, disk-status, disk-abort, disk-install and
// disk-finish (see cluster_vm_migrate_disks.go).
type clusterVMMigrateStep struct {
	Step        string                  `json:"step"`
	OperationID string                  `json:"operation_id"`
	VMID        string                  `json:"vm_id"`
	Live        bool                    `json:"live,omitempty"`
	Epoch       uint64                  `json:"epoch,omitempty"`
	Spec        *protocol.VMCreateSpec  `json:"spec,omitempty"`
	Layout      *vmhost.MigrationLayout `json:"layout,omitempty"`
	Domain      []byte                  `json:"domain,omitempty"`
	Destination string                  `json:"destination,omitempty"`
	MigrateURI  string                  `json:"migrate_uri,omitempty"`
	// History is the VM's snapshot history an import or adopt re-establishes, or a resolve
	// starts from; history steps stage its items on the target first. HistoryNativeSHA256 is the
	// native digest the source's libvirt must show before a live migration detaches its
	// snapshot metadata, and before a relocation's export.
	History             *protocol.ClusterVMSnapshotHistory      `json:"history,omitempty"`
	HistoryItems        []protocol.ClusterVMSnapshotHistoryBlob `json:"history_items,omitempty"`
	HistoryNativeSHA256 string                                  `json:"history_native_sha256,omitempty"`
	// Reservation and Intent are a dead owner's pending snapshot operation the resolve step
	// settles from shared storage: the master's reservation and the owner's intent journal.
	Reservation *protocol.ClusterVMRecoveryReservation `json:"reservation,omitempty"`
	Intent      []byte                                 `json:"intent,omitempty"`
	// SnapshotSettlement is the operator's recorded outcome for a delete the resolve step refuses
	// without it (protocol.SnapshotSettle*).
	SnapshotSettlement string `json:"snapshot_settlement,omitempty"`
	// SnapshotDependencies carries capture provenance. Retained points require storage;
	// current VM placement independently checks networking and media.
	SnapshotDependencies []protocol.ClusterVMSnapshotDependencies `json:"snapshot_dependencies,omitempty"`
	// SnapshotMediaArtifactIDs is the exact native CD-overlay backing set derived
	// from bound history, not captured attachment provenance. [] means none; nil
	// means no artifact evidence was supplied by the master.
	SnapshotMediaArtifactIDs []string `json:"snapshot_media_artifact_ids"`
	// SourceCPU is the source host's native CPU definition of a live move of a VM whose CPU
	// follows its host. The target compares its own processor to it and refuses one it lacks.
	SourceCPU string `json:"source_cpu,omitempty"`
	// Copy is the disk copy a disk step, an import, a migrate, a release or an abort concerns;
	// Send is the data-plane job a disk-send step starts on the source; ExpiresAt is the fixed
	// deadline a disk-reserve step carries from the master.
	Copy      *clusterVMCopy       `json:"copy,omitempty"`
	Send      *diskTransferSendJob `json:"send,omitempty"`
	ExpiresAt time.Time            `json:"expires_at,omitempty"`
}

func clusterVMSnapshotDependencies(record clusterVMRecord) []protocol.ClusterVMSnapshotDependencies {
	var dependencies []protocol.ClusterVMSnapshotDependencies
	for _, snapshot := range record.Snapshots {
		if snapshot.Dependencies != nil {
			dependencies = append(dependencies, *snapshot.Dependencies)
		}
	}
	return dependencies
}

type clusterVMMigrateReply struct {
	Step        string                         `json:"step"`
	OperationID string                         `json:"operation_id"`
	VMID        string                         `json:"vm_id"`
	State       string                         `json:"state,omitempty"`
	Layout      *vmhost.MigrationLayout        `json:"layout,omitempty"`
	Domain      []byte                         `json:"domain,omitempty"`
	Storage     []protocol.StorageRegistration `json:"storage,omitempty"`
	Error       string                         `json:"error,omitempty"`
	// Echo only after target admission checked the exact physical artifact set.
	SnapshotMediaArtifactIDs []string `json:"snapshot_media_artifact_ids,omitempty"`
	// TPM is the TPM container the target mounted for the VM: the moved one for a relocation,
	// the per-operation one a live migration fills. A Core without TPM containers sends none.
	TPM string `json:"tpm,omitempty"`
	// Resolution is the resolve step's outcome of a dead owner's pending snapshot operation.
	Resolution *vmhost.OrphanSnapshotResolution `json:"resolution,omitempty"`
	// Progress is the progress step's reading of the source's migration job.
	Progress *protocol.ClusterVMMigrationProgress `json:"progress,omitempty"`
	// CPUChecked echoes that the target compared its processor to the step's SourceCPU.
	// Transitional: an older master refuses an admit reply without it; stop sending it in the
	// release after this one.
	CPUChecked bool `json:"cpu_checked,omitempty"`
	// CoreVersion is the answering host's Nex Core version, reported with the move and never
	// compared: a move that cannot work on a host is refused by that host.
	CoreVersion string `json:"core_version,omitempty"`
	// Disks answers the disk steps of a move that copies disks.
	Disks *clusterVMMigrateDisks `json:"disks,omitempty"`
}

// clusterVMMigrateHost is the native work of each step on the host that performs it.
type clusterVMMigrateHost interface {
	observe(ctx context.Context, s *Store, vmID string) (string, error)
	checkStoppedCheckpoints(ctx context.Context, s *Store, vmID string) error
	jobIdle(ctx context.Context, s *Store, vmID string) error
	export(ctx context.Context, s *Store, step clusterVMMigrateStep) (vmhost.MigrationLayout, error)
	share(ctx context.Context, s *Store, step clusterVMMigrateStep) error
	admit(ctx context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, error)
	importVM(ctx context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, []byte, string, error)
	resolve(ctx context.Context, s *Store, step clusterVMMigrateStep) (vmhost.OrphanSnapshotResolution, error)
	history(ctx context.Context, s *Store, step clusterVMMigrateStep) error
	migrate(ctx context.Context, s *Store, step clusterVMMigrateStep) error
	progress(ctx context.Context, s *Store, vmID string) (protocol.ClusterVMMigrationProgress, error)
	adopt(ctx context.Context, s *Store, step clusterVMMigrateStep) error
	release(ctx context.Context, s *Store, step clusterVMMigrateStep) error
	activate(ctx context.Context, s *Store, step clusterVMMigrateStep) error
	deactivate(ctx context.Context, s *Store, step clusterVMMigrateStep) error
	abort(ctx context.Context, s *Store, step clusterVMMigrateStep) error
	disks(ctx context.Context, s *Store, step clusterVMMigrateStep) (clusterVMMigrateDisks, error)
}

var clusterVMMigrateNative clusterVMMigrateHost = nativeClusterVMMigrate{}

// clusterVMMigrateTargetHost is the address libvirt on the source reaches the target at.
var clusterVMMigrateTargetHost = clusterLibvirtTLSHost

// errClusterVMMigrateUnreachable is a host that sent no HTTP response at all: never evidence about
// its guest. A host that answers in any way is running.
var errClusterVMMigrateUnreachable = errors.New("cluster host did not answer")
var errClusterVMMigrateConfirmationUncertain = errors.New("Core could not verify durable storage of the powered-off confirmation")
var errClusterVMMigrateProbeUnavailable = errors.New("authenticated cluster peer probe is unavailable")

// errClusterVMMigrateRetry is a step whose outcome a host could not settle yet, such as a disk
// reservation it may have published: the move waits and repeats the step instead of ending.
var errClusterVMMigrateRetry = errors.New("the host could not settle the step yet")
var syncClusterVMMigrationConfirmation = syncBackupDirectory

// errClusterVMMigrateReplica is a move step whose record is not yet held by the move's own hosts
// (the master, source and target) and every other member not recorded behind.
var errClusterVMMigrateReplica = errors.New("VM move authority is not acknowledged by every required cluster member")

// errClusterVMMigrateReplicaState is a replica wait that is Core's own failure to read its cluster
// authority or to write it, not a member still to answer. It is errClusterVMMigrateReplica, so every
// step handles it alike; only the move's reported status differs.
var errClusterVMMigrateReplicaState = fmt.Errorf("%w: the cluster master cannot read or write its cluster authority", errClusterVMMigrateReplica)

func confirmClusterVMMigrationReplica(ctx context.Context, s *Store, vmID, operationID string) error {
	if clusterVMMigrationReplicaAcknowledged(s, vmID, operationID) == nil {
		return nil
	}
	// An acknowledgement remains proof of these exact bytes after a peer is lost.
	// A newer phase, however, cannot borrow that proof from an older replica.
	if err := pushReplicasWaitingForBusy(ctx, s); err != nil {
		if ackErr := clusterVMMigrationReplicaAcknowledged(s, vmID, operationID); errors.Is(ackErr, errClusterVMMigrateReplicaState) {
			return ackErr
		} else if ackErr != nil {
			return fmt.Errorf("%w: %v", errClusterVMMigrateReplica, err)
		}
		return nil
	}
	return clusterVMMigrationReplicaAcknowledged(s, vmID, operationID)
}

func clusterVMMigrationReplicaAcknowledged(s *Store, vmID, operationID string) error {
	replica, digest, err := buildClusterAuthorityReplica(s)
	if err != nil {
		return fmt.Errorf("%w: %v", errClusterVMMigrateReplicaState, err)
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, peerErr := loadClusterPeer(s)
	state, stateErr := loadClusterVMs(s)
	vmBytes, marshalErr := json.Marshal(state.VMs)
	if err = errors.Join(peerErr, stateErr, marshalErr); err == nil {
		err = clusterAuthorityWritable(peer)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", errClusterVMMigrateReplicaState, err)
	}
	record := state.VMs[vmID]
	moving, sealed := record.PendingMigration, record.PendingCrossSite
	// A cross-site move's only host in this cluster is the VM's owner.
	involved := []string{record.HostID}
	if moving != nil && moving.OperationID == operationID {
		// A host whose part of a failed move's undo is settled is no longer acted on.
		involved = nil
		if !moving.SourceUndone {
			involved = append(involved, moving.SourceHostID)
		}
		if !moving.TargetUndone {
			involved = append(involved, moving.TargetHostID)
		}
	} else if sealed == nil || sealed.OperationID != operationID {
		return errClusterVMMigrateReplica
	}
	if peer.Membership.MasterHostID != s.State.HostID ||
		peer.AuthorityDigest != digest || !bytes.Equal(vmBytes, replica.VMs) ||
		!reflect.DeepEqual(peer.Membership, replica.Membership) ||
		!clusterReplicaAckedByRequiredMembers(s, peer.Membership, state.PoweredOff, peer.AuthorityGeneration, digest, clusterVMMoveAckHosts(peer, involved...)...) {
		return errClusterVMMigrateReplica
	}
	return nil
}

// clusterVMMoveAckHosts are the members a move step waits for even when recorded behind: the hosts
// the move acts on, and a member recorded behind that answers again without taking the replica,
// which a move would otherwise pass because it accepts acknowledgements made before
// a failed push. A silent member recorded behind is not waited for; it catches up from the replica.
func clusterVMMoveAckHosts(peer clusterPeerState, hosts ...string) []string {
	for _, member := range peer.Membership.Members {
		if _, silent := peer.SilentSince[member.HostID]; member.ReplicaAckExcluded && !silent {
			hosts = append(hosts, member.HostID)
		}
	}
	return hosts
}

// clusterVMMigrateClaims are the VMs whose move a drive in this process is taking forward. A live
// transfer keeps its VM's claim while libvirt moves the guest, so neither a redelivered command
// nor the tick observes or settles that move under it.
var (
	clusterVMMigrateClaimMu sync.Mutex
	clusterVMMigrateClaims  = map[string]bool{}
)

// ExecuteClusterVMMigrate runs the Controller's migrate command on the cluster master as far as it
// goes now. succeeded is a completed cutover, failed a refusal or a move undone with the VM
// still on its source, running a move Core is still taking forward by itself, and
// needs_attention one that waits for the operator or whose record Core cannot read or write.
// The tick reconciles both. A live transfer runs in the background: the command answers running
// at once, and transferred receives the operation's result when the transfer settles.
func ExecuteClusterVMMigrate(ctx context.Context, s *Store, cmd protocol.Command, transferred func(protocol.Result)) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if !v.IsVMMigration() || v.Valid() != nil || !validClusterVMUpdateOperation(cmd.OperationID) {
		result.Error = "cluster VM move command carries no migrate request"
		return result
	}
	// A target takes these operations for an import from another cluster, which re-creates the
	// VM's lease files, so a request may not name one.
	if strings.HasPrefix(cmd.OperationID, "storage-import-") || strings.HasPrefix(cmd.OperationID, "xs-") {
		result.Error = "request ID " + cmd.OperationID + " is reserved for VM imports; use another"
		return result
	}
	if v.Membership.MasterHostID != s.State.HostID {
		result.Error = "Only the cluster master can move VMs."
		return result
	}
	if confirmedAt, err := confirmClusterVMMigrationHostsOff(ctx, s, cmd); !confirmedAt.IsZero() || err != nil {
		if err != nil {
			result.Error = err.Error()
			if errors.Is(err, errClusterVMMigrateConfirmationUncertain) {
				result.Status = "needs_attention"
			}
		} else {
			result.Status, result.ObservedAt = "succeeded", confirmedAt
		}
		return result
	}
	handed, err := retargetClusterVMMigration(ctx, s, cmd.OperationID, *v.Migrate)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	// The operation the move was handed over from ends failed; its result reaches it as a live
	// transfer's does, from the background, since this worker answers only the new operation.
	if handed != nil && transferred != nil {
		go transferred(clusterVMMigrationResult(handed))
	}
	outcome, err := beginClusterVMMigration(ctx, s, cmd.OperationID, *v.Migrate)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if outcome == nil {
		outcome = driveClusterVMMigration(ctx, s, v.Migrate.VMID, cmd.OperationID, transferred)
	}
	result.Status, result.Error = outcome.Status, outcome.Error
	return result
}

// retargetClusterVMMigration hands a relocation that settled its dead owner's snapshot operation,
// or began to, to the target a new move request names. Such a move is never failed back to that
// owner, so a target that keeps refusing the VM, or has left the cluster, would hold it for good.
// The old target undoes its part first; one that has left the cluster holds nothing. The new
// operation then goes on from the import, and handed is the old operation's failed outcome.
// Any other recorded move refuses the request in beginClusterVMMigration.
func retargetClusterVMMigration(ctx context.Context, s *Store, operationID string, request protocol.ClusterVMMigrateRequest) (handed *clusterVMMigrationOutcome, err error) {
	record, err := loadClusterVMMigration(s, request.VMID)
	p := record.PendingMigration
	if err != nil || p == nil || p.OperationID == operationID || !(p.Resolving || p.Resolved) || p.Stage != clusterVMMigrateTargetDefined {
		return nil, nil
	}
	if err = requireClusterAuthorityWritable(s); err != nil {
		return nil, err
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil, errors.New("Only the cluster master can move VMs.")
	}
	if request.TargetHostID == p.TargetHostID {
		return nil, errors.New("VM " + record.VMID + " is already being moved to host " + p.TargetHostID + " (operation " + p.OperationID + ")")
	}
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil, errors.New("master storage observation is unavailable")
	}
	// The owner's confirmation was checked when the move was prepared; its snapshot operation is
	// this move's to settle now.
	if err = clusterVMMigrationRefusal(record, membership, storage, request.TargetHostID, true); err != nil {
		return nil, err
	}
	if err = sharedNetworkAdmission(s, membership, request.TargetHostID, protocol.VMCreateSpec{}, record.Spec); err != nil {
		return nil, err
	}
	// Whatever the first target's preparation decided, the CPU is decided again for the new
	// target: a live move between vendors it cannot make is refused before the old target undoes
	// anything.
	moved := *p
	moved.TargetHostID = request.TargetHostID
	cpu, err := clusterVMMigrationCPU(ctx, s, membership, record.VMID, &moved, p.Live)
	if err != nil {
		return nil, err
	}
	_, err = clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{Step: "abort", OperationID: p.OperationID, VMID: record.VMID, Spec: &p.Next, Layout: p.Layout})
	if _, member := clusterMemberByID(membership, p.TargetHostID); err != nil && (member || !errors.Is(err, errClusterVMMigrateUnreachable)) {
		return nil, errors.New("VM " + record.VMID + " cannot be moved to host " + request.TargetHostID + " until host " + p.TargetHostID + " undoes its part of the move " + p.OperationID + ", or leaves the cluster: " + placementError(err))
	}
	handed = &clusterVMMigrationOutcome{OperationID: p.OperationID, Status: "failed", Error: "Replaced by a new move to host " + request.TargetHostID + " (operation " + operationID + ")."}
	if err = updateClusterVMMigration(s, record.VMID, p.OperationID, func(r *clusterVMRecord) {
		retargeted := *r.PendingMigration
		retargeted.OperationID, retargeted.TargetHostID = operationID, request.TargetHostID
		retargeted.Next.HostID, retargeted.Next.CPU = request.TargetHostID, cpu
		r.PendingMigration = &retargeted
		r.LastMigration = handed
	}); err != nil {
		return nil, err
	}
	return handed, nil
}

// ReconcileClusterVMMigrations resumes, on the master's tick, every move an interruption left
// recorded. It never issues a live migration twice: a move found migrating is only observed.
// It returns the result of each move it drove in this pass, for the operation that asked for
// it, so the operation follows the move's step and wait; a live transfer it starts reports
// through transferred.
func ReconcileClusterVMMigrations(ctx context.Context, s *Store, transferred func(protocol.Result)) []protocol.Result {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil
	}
	var results []protocol.Result
	for id, record := range state.VMs {
		p := record.PendingMigration
		if p == nil || p.Stage == clusterVMMigrateImport || ctx.Err() != nil {
			continue
		}
		outcome := driveClusterVMMigration(ctx, s, id, p.OperationID, transferred)
		// A failed move still undoing its target reported its failure when it failed.
		if p.Stage != clusterVMMigrateAbortTarget {
			results = append(results, clusterVMMigrationResult(outcome))
		}
	}
	return results
}

func clusterVMMigrationResult(outcome *clusterVMMigrationOutcome) protocol.Result {
	return protocol.Result{OperationID: outcome.OperationID, Status: outcome.Status, Error: outcome.Error, ObservedAt: time.Now().UTC()}
}

type clusterVMMigrationConfirmation struct {
	IntentSHA256 string    `json:"intent_sha256"`
	ConfirmedAt  time.Time `json:"confirmed_at"`
}

func clusterVMMigrationConfirmationIntent(s *Store, cmd protocol.Command) (string, error) {
	raw, err := json.Marshal(cmd)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(append([]byte(s.State.ClusterID+"\x00"), raw...))), nil
}

func (r clusterVMMigrationConfirmation) durableReplay(dir, intent string) (time.Time, error) {
	if r.IntentSHA256 != intent || r.ConfirmedAt.IsZero() {
		return time.Time{}, errors.New("the VM move confirmation operation ID was already used with different input")
	}
	if err := syncClusterVMMigrationConfirmation(dir); err != nil {
		return time.Time{}, errClusterVMMigrateConfirmationUncertain
	}
	return r.ConfirmedAt, nil
}

// confirmClusterVMMigrationHostsOff records the named participants of an interrupted move.
func confirmClusterVMMigrationHostsOff(ctx context.Context, s *Store, cmd protocol.Command) (time.Time, error) {
	request := cmd.Cluster.Migrate
	attestation := request.ConfirmPoweredOff
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return time.Time{}, errors.New("cluster VM ownership record is unavailable")
	}
	var intent string
	receipt, recorded := state.MigrationConfirmations[cmd.OperationID]
	if !attestation.IsZero() {
		intent, err = clusterVMMigrationConfirmationIntent(s, cmd)
		if err != nil {
			return time.Time{}, err
		}
	}
	if recorded {
		return receipt.durableReplay(s.dir, intent)
	}
	if attestation.IsZero() {
		return time.Time{}, nil
	}
	record := state.VMs[request.VMID]
	p := record.PendingMigration
	changed := errors.New("the interrupted move changed or ended; refresh it before confirming hosts powered off")
	if p == nil || p.OperationID == cmd.OperationID || p.TargetHostID != request.TargetHostID || p.OperationID != attestation.OperationID {
		return time.Time{}, changed
	}
	// Only the source's part of an undo is excused by its host being powered off; the
	// target's waits for its answer, or for it to leave the cluster.
	undoing := p.Stage == clusterVMMigrateAbortTarget
	switch p.Stage {
	case clusterVMMigrateCopyDisks:
		return time.Time{}, errors.New("a powered-off confirmation cannot resume a move while Core is copying disks; the copy waits for the hosts to return")
	case clusterVMMigratePrepare, clusterVMMigrateTargetDefined, clusterVMMigrateTargetPrepared, clusterVMMigrateMigrating, clusterVMMigrateAbortTarget:
	default:
		return time.Time{}, changed
	}
	if err = requireClusterAuthorityWritable(s); err != nil {
		return time.Time{}, err
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return time.Time{}, errors.New("Only the cluster master can move VMs.")
	}
	var members []string
	for _, host := range []string{p.SourceHostID, p.TargetHostID} {
		if _, ok := clusterMemberByID(membership, host); ok && host != membership.MasterHostID && !(undoing && host == p.TargetHostID) {
			members = append(members, host)
		}
	}
	hosts := attestation.HostIDs
	for _, host := range hosts {
		if !slices.Contains(members, host) {
			return time.Time{}, fmt.Errorf("host %s is not a member participant of this move that can be confirmed powered off", host)
		}
	}
	epochs := clusterHostLivenessEpochs(s, hosts)
	for _, host := range hosts {
		_, probeErr := clusterVMMigrateObserve(ctx, s, membership, host, p.OperationID, record.VMID)
		if err = ctx.Err(); err != nil {
			return time.Time{}, err
		}
		// Any answer, even an error, comes from a running host.
		if !errors.Is(probeErr, errClusterVMMigrateUnreachable) {
			if errors.Is(probeErr, errClusterVMMigrateProbeUnavailable) {
				return time.Time{}, probeErr
			}
			return time.Time{}, fmt.Errorf("host %s answers over the cluster network, so it cannot be confirmed powered off", host)
		}
		if err = clusterVMHostLeaseRefusal(ctx, s, membership, record, host); err != nil {
			return time.Time{}, err
		}
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || !reflect.DeepEqual(peer.Membership, membership) {
		return time.Time{}, errors.New("cluster membership changed or is unavailable; retry confirmation")
	}
	if err = clusterAuthorityWritable(peer); err != nil {
		return time.Time{}, err
	}
	state, err = loadClusterVMs(s)
	if err != nil {
		return time.Time{}, errors.New("cluster VM ownership record is unavailable")
	}
	if receipt, recorded := state.MigrationConfirmations[cmd.OperationID]; recorded {
		return receipt.durableReplay(s.dir, intent)
	}
	current := state.VMs[request.VMID]
	if !reflect.DeepEqual(current.PendingMigration, p) || !reflect.DeepEqual(current.Spec.Disks, record.Spec.Disks) || !reflect.DeepEqual(current.Snapshots, record.Snapshots) {
		return time.Time{}, changed
	}
	if !clusterHostLivenessEpochsUnchangedLocked(s, hosts, epochs) {
		return time.Time{}, errors.New("a host answered after its powered-off probe; retry confirmation")
	}
	if err = ctx.Err(); err != nil {
		return time.Time{}, err
	}
	confirmedAt := time.Now().UTC()
	if len(state.MigrationConfirmations) >= commandJournalCap {
		return time.Time{}, errors.New("local VM move confirmation journal is full")
	}
	if state.MigrationConfirmations == nil {
		state.MigrationConfirmations = make(map[string]clusterVMMigrationConfirmation)
	}
	state.MigrationConfirmations[cmd.OperationID] = clusterVMMigrationConfirmation{IntentSHA256: intent, ConfirmedAt: confirmedAt}
	if err := saveClusterHostsPoweredOffLocked(s, state, hosts, confirmedAt); err != nil {
		// The rename can succeed before the directory sync fails.
		written, readErr := loadClusterVMs(s)
		if readErr != nil {
			return time.Time{}, errClusterVMMigrateConfirmationUncertain
		}
		if receipt, ok := written.MigrationConfirmations[cmd.OperationID]; ok {
			// The matching record is visible and the earlier liveness check still holds
			// under clusterVMMu. A later peer observation can invalidate it normally.
			if receipt.IntentSHA256 == intent && receipt.ConfirmedAt.Equal(confirmedAt) {
				acceptClusterHostsPoweredOffLocked(s, hosts)
			}
			return receipt.durableReplay(s.dir, intent)
		}
		return time.Time{}, err
	}
	return confirmedAt, nil
}

// beginClusterVMMigration validates a new move and records it, or finds the same move already
// recorded. A non-nil outcome is the receipt of this operation's finished move.
func beginClusterVMMigration(ctx context.Context, s *Store, operationID string, request protocol.ClusterVMMigrateRequest) (*clusterVMMigrationOutcome, error) {
	vmID, target := request.VMID, request.TargetHostID
	if !uuidLike(vmID) {
		return nil, errors.New("VM " + vmID + " has no cluster owner record")
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return nil, err
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil, errors.New("Only the cluster master can move VMs.")
	}
	if busy, err := clusterVMBackupBusy(s, vmID, ""); err != nil || busy {
		if err != nil {
			return nil, err
		}
		return nil, errors.New("VM " + vmID + " has a backup or restore in progress; wait for it to finish")
	}
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil, errors.New("master storage observation is unavailable")
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return nil, errors.New("cluster VM ownership record is unavailable")
	}
	record, ok := state.VMs[vmID]
	if !ok || record.ClusterID != membership.ClusterID {
		return nil, errors.New("VM " + vmID + " has no cluster owner record")
	}
	if p := record.PendingMigration; p != nil {
		if p.OperationID == operationID {
			return nil, nil
		}
		if p.Stage == clusterVMMigrateAbortTarget {
			return nil, errors.New("VM " + vmID + "'s last move (operation " + p.OperationID + ") is still being undone; the VM can move again once host " + p.TargetHostID + " confirms the undo or leaves the cluster, and host " + p.SourceHostID + " confirms it or is confirmed powered off (confirm_powered_off for that move)")
		}
		return nil, errors.New("VM " + vmID + " is already being migrated (operation " + p.OperationID + ")")
	}
	if last := record.LastMigration; last != nil && last.OperationID == operationID {
		return last, nil
	}
	sourceOff := request.SourcePoweredOff || !state.PoweredOff[record.HostID].IsZero() && !clusterHostPoweredOffInvalidatedLocked(s, record.HostID)
	if err := clusterVMMigrationRefusal(record, membership, clusterVMInventoryStorage(storage, state), target, sourceOff); err != nil {
		return nil, err
	}
	if err := sharedNetworkAdmission(s, membership, target, protocol.VMCreateSpec{}, record.Spec); err != nil {
		return nil, err
	}
	if _, err := clusterVMSnapshotHistoryCurrent(s, record, record.SnapshotHistory); err != nil {
		return nil, errors.New(err.Error() + "; its owner records it with its next inventory report, then the VM can move")
	}
	if request.SourcePoweredOff && record.HostID == membership.MasterHostID {
		return nil, errors.New("VM " + vmID + " is on the cluster master " + record.HostID + ", which is running this move; a cluster master is confirmed powered off by promoting another member, not with source_powered_off")
	}
	next := record.Spec
	next.HostID, next.Revision, next.StartAfterCreate = target, record.Spec.Revision+1, false
	record.PendingMigration = &clusterVMPendingMigration{OperationID: operationID, SourceHostID: record.HostID, TargetHostID: target, Stage: clusterVMMigratePrepare, Next: next, SourcePoweredOff: request.SourcePoweredOff, StorageMap: request.StorageMap}
	state.VMs[vmID] = record
	if err = saveClusterVMs(s, state); err != nil {
		return nil, errors.New("the VM move could not be recorded durably")
	}
	return nil, nil
}

// clusterVMRunningElsewhereRefusal refuses to move a VM seedClusterVMOwners marked unknown because a
// host other than its owner reports it running: a move checks only the owner, so it would settle the
// record stopped, and replace or hand over the disks, while that copy still runs.
func clusterVMRunningElsewhereRefusal(record clusterVMRecord) error {
	if record.State == "unknown" {
		return errors.New("VM " + record.VMID + " is reported running on a host other than its owner; stop that copy before moving it")
	}
	return nil
}

// clusterVMMigrationRefusal is every reason a VM cannot move to target that the master can decide
// from its own records. The hosts decide the rest (their libvirt, storage and placement).
// sourceOff is an owner confirmed powered off: a snapshot it was taking then no longer blocks
// a relocation, whose target resolves it from shared storage. storage holds the members' local
// and ZFS repositories too (clusterVMInventoryStorage) when the owner may be powered off.
func clusterVMMigrationRefusal(record clusterVMRecord, membership protocol.ClusterMembership, storage []protocol.StorageRegistration, target string, sourceOff bool) error {
	if len(record.Spec.Devices) != 0 || len(record.Spec.USBDevices) != 0 {
		return errors.New(protocol.VMHostBoundRefusal)
	}
	if p := record.PendingCrossSite; p != nil {
		return crossSiteSealedRefusal(record.VMID, p)
	}
	id := record.VMID
	if record.HostID == target {
		return errors.New("VM " + id + " is already on host " + target)
	}
	member, ok := clusterMemberByID(membership, target)
	if !ok || member.Status != "ready" || member.Generation != membership.Generation || (member.PeerOrigin == "" && target != membership.MasterHostID) {
		return targetRefusal(errors.New("target host " + target + " is not a ready cluster member"))
	}
	if member.Maintenance {
		return targetRefusal(errors.New("target host " + target + " is in maintenance mode"))
	}
	if record.PendingSnapshotGrowth != "" && !sourceOff {
		return errVMSnapshotGrowthPending
	}
	if record.PendingUpdate != nil || record.PendingRecovery != nil && !(sourceOff && clusterVMOrphanSnapshot(record)) {
		return errors.New("VM " + id + " has a pending snapshot, update or recovery; wait for it to finish")
	}
	if record.LayoutBlocked != "" {
		return errors.New("VM " + id + " cannot be moved while host " + record.HostID + " retains original disks or firmware state; release retained originals there and wait for a usable layout report")
	}
	if record.State == "starting" || record.PendingStartOperationID != "" {
		return errors.New("VM " + id + " is starting; wait for it to settle")
	}
	if err := clusterVMRunningElsewhereRefusal(record); err != nil {
		return err
	}
	copied := map[string]bool{}
	for _, disk := range record.Spec.Disks {
		if !clusterMigrationStorageSharedFor(membership, storage, disk.StorageID, record.HostID, target, sourceOff) {
			copied[disk.StorageID] = true
		}
	}
	// A disk the move copies is read from its owner, which must answer.
	if sourceOff && len(copied) != 0 {
		return errors.New("VM " + id + " has disks on storage only host " + record.HostID + " can read, so it cannot be moved while that host is powered off")
	}
	// A snapshot point's disks stay where it was taken, unless that storage is copied with the VM.
	for _, snapshot := range record.Snapshots {
		if snapshot.Dependencies == nil {
			return errors.New("VM " + id + " has snapshot " + snapshot.Name + " that does not record the storage it depends on; delete it before moving the VM")
		}
		for _, storageID := range snapshot.Dependencies.StorageIDs {
			if !copied[storageID] && !clusterMigrationStorageSharedFor(membership, storage, storageID, record.HostID, target, sourceOff) {
				return errors.New("VM " + id + " has snapshot " + snapshot.Name + " on storage " + storageID + " that is not shared by the cluster and holds none of the VM's disks; delete that snapshot before moving the VM")
			}
		}
	}
	return nil
}

// clusterVMInventoryStorage is storage with every member's local and ZFS repositories as its last
// inventory reported them, a silent member's included, so a relocation from a powered-off owner
// can see which host now holds that owner's storage.
func clusterVMInventoryStorage(storage []protocol.StorageRegistration, state clusterVMState) []protocol.StorageRegistration {
	out := slices.Clone(storage)
	for _, host := range slices.Sorted(maps.Keys(state.Inventory)) {
		out = append(out, state.Inventory[host].RecordedStorage...)
	}
	return out
}

// clusterVMOrphanSnapshot is a pending snapshot operation whose intent travelled with its
// reservation, which a new owner can resolve from shared storage if the owner died.
func clusterVMOrphanSnapshot(record clusterVMRecord) bool {
	return record.PendingRecovery != nil && record.PendingRecovery.AdmissionRefusal == "" && record.PendingSnapshotIntent != ""
}

// clusterVMBackupBusy reports a pending backup or restore run of vmID that hostID executes, or
// that any host does when hostID is empty.
func clusterVMBackupBusy(s *Store, vmID, hostID string) (bool, error) {
	clusterBackupAuthorityMu.Lock()
	runs, err := listClusterBackupRuns(s)
	clusterBackupAuthorityMu.Unlock()
	if err != nil {
		return false, errors.New("backup run history is unavailable")
	}
	for _, run := range runs {
		if run.Status == "pending" && (run.VMID == vmID || run.NewVMID == vmID) && (hostID == "" || run.HostID == hostID) {
			return true, nil
		}
	}
	return false, nil
}

// clusterVMMigrationGuarded are the owner transitions a recorded move refuses. Stops and the
// settlement of work already admitted stay open: a guest can always be put down.
func clusterVMMigrationGuarded(action string) bool {
	switch action {
	case "define", "start", "reboot", "force-reboot", "wake", "media", "delete-check", "release":
		return true
	}
	return false
}

// clusterVMMigrationBusy keeps normal mutations fenced until target activation has completed.
// Source cleanup may remain pending after activation; deletion must still retain that record.
func clusterVMMigrationBusy(record clusterVMRecord) error {
	if record.PendingSnapshotGrowth != "" {
		return errVMSnapshotGrowthPending
	}
	if p := record.PendingCrossSite; p != nil {
		return crossSiteSealedRefusal(record.VMID, p)
	}
	if p := record.PendingMigration; p != nil && p.Stage == clusterVMMigrateImport {
		return errors.New("VM " + record.VMID + " is being imported onto host " + p.TargetHostID + "; wait for the import to finish")
	}
	if p := record.PendingMigration; p != nil && !(p.Stage == clusterVMMigrateReleaseSource && p.Adopted && p.Activated) && p.Stage != clusterVMMigrateAbortTarget {
		return errors.New("VM " + record.VMID + " is being moved to host " + p.TargetHostID + "; wait for the move to finish")
	}
	// The copy's sender may still read the VM's disks until the source confirms its abort.
	if p := record.PendingMigration; p != nil && p.Stage == clusterVMMigrateAbortTarget && p.Copy != nil && !p.SourceUndone {
		return errors.New("VM " + record.VMID + "'s failed move is still being undone on host " + p.SourceHostID + "; wait for it to finish")
	}
	return nil
}

// driveClusterVMMigration takes the recorded move as far as it goes now. A live migration is
// requested only by the pass that recorded the migrating stage itself; a move found already at
// that stage, after a restart or a redelivered command, is only observed and settled. The
// transfer runs in the background holding the VM's claim until transferred has its result;
// meanwhile every other drive of that move answers that it is in progress.
func driveClusterVMMigration(ctx context.Context, s *Store, vmID, operationID string, transferred func(protocol.Result)) *clusterVMMigrationOutcome {
	clusterVMMigrateClaimMu.Lock()
	claimed := clusterVMMigrateClaims[vmID]
	clusterVMMigrateClaims[vmID] = true
	clusterVMMigrateClaimMu.Unlock()
	if claimed {
		// A live transfer holds the claim for hours: the tick repeats its answer word for word,
		// so the operation's step does not change under it.
		if record, err := loadClusterVMMigration(s, vmID); err == nil && record.PendingMigration != nil && record.PendingMigration.OperationID == operationID && record.PendingMigration.Stage == clusterVMMigrateMigrating {
			return transferringClusterVMMigration(vmID, record.PendingMigration)
		}
		return runningClusterVMMigration(operationID, "the move of VM "+vmID+" is in progress; Core reports its outcome when it settles")
	}
	outcome, transferring := runClusterVMMigration(ctx, s, vmID, operationID, transferred)
	if !transferring {
		releaseClusterVMMigrationClaim(vmID)
	}
	return outcome
}

func releaseClusterVMMigrationClaim(vmID string) {
	clusterVMMigrateClaimMu.Lock()
	delete(clusterVMMigrateClaims, vmID)
	clusterVMMigrateClaimMu.Unlock()
}

// runClusterVMMigration drives a move whose claim the caller holds. transferring is a move it
// handed to a live transfer, which then holds the claim.
func runClusterVMMigration(ctx context.Context, s *Store, vmID, operationID string, transferred func(protocol.Result)) (outcome *clusterVMMigrationOutcome, transferring bool) {
	previous := ""
	for {
		record, err := loadClusterVMMigration(s, vmID)
		if err != nil {
			return attentionClusterVMMigration(operationID, err.Error()), false
		}
		p := record.PendingMigration
		if p == nil || p.OperationID != operationID {
			if last := record.LastMigration; last != nil && last.OperationID == operationID {
				return last, false
			}
			return &clusterVMMigrationOutcome{OperationID: operationID, Status: "failed", Error: "the VM move is no longer recorded"}, false
		}
		membership, err := Membership(s)
		if err != nil {
			return attentionClusterVMMigration(operationID, "cluster membership is unavailable"), false
		}
		// An undo the master stopped in after the target confirmed its part goes on from there.
		if last := record.LastMigration; p.TargetUndone && p.Stage != clusterVMMigrateAbortTarget && last != nil && last.OperationID == p.OperationID {
			cause := errors.New(last.Error)
			if last.TargetRefused {
				cause = targetRefusal(cause)
			}
			return abortClusterVMMigration(ctx, s, membership, record, cause), false
		}
		switch p.Stage {
		case clusterVMMigratePrepare:
			outcome = prepareClusterVMMigration(ctx, s, membership, record)
		case clusterVMMigrateCopyDisks:
			outcome = copyClusterVMMigrationDisks(ctx, s, membership, record)
		case clusterVMMigrateTargetDefined, clusterVMMigrateTargetPrepared:
			outcome = importClusterVMMigration(ctx, s, membership, record)
		case clusterVMMigrateMigrating:
			if previous != clusterVMMigrateTargetPrepared {
				outcome = settleClusterVMLiveMigration(ctx, s, membership, record, nil)
				break
			}
			// The transfer may take hours; the master's other work goes on meanwhile. Its
			// stage is durable already, so a restart only observes it.
			go func() {
				outcome := transferClusterVMMigration(ctx, s, membership, record)
				if outcome == nil {
					// Settling only observes the migrating stage: no second transfer starts.
					outcome, _ = runClusterVMMigration(ctx, s, vmID, operationID, transferred)
				}
				// The claim outlasts the result's delivery, so no later drive's result
				// reaches the operation before this one.
				if transferred != nil {
					transferred(clusterVMMigrationResult(outcome))
				}
				releaseClusterVMMigrationClaim(vmID)
			}()
			return transferringClusterVMMigration(vmID, p), true
		case clusterVMMigrateReleaseSource:
			return releaseClusterVMMigration(ctx, s, membership, record), false
		case clusterVMMigrateAbortTarget:
			return undoClusterVMMigrationTarget(ctx, s, membership, record), false
		default:
			return attentionClusterVMMigration(operationID, "the VM move has an unknown stage"), false
		}
		if outcome != nil {
			return outcome, false
		}
		previous = p.Stage
	}
}

func loadClusterVMMigration(s *Store, vmID string) (clusterVMRecord, error) {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return clusterVMRecord{}, errors.New("cluster VM ownership record is unavailable")
	}
	return state.VMs[vmID], nil
}

// updateClusterVMMigration applies change to the exact recorded move, durably, on a master
// whose authority is writable.
func updateClusterVMMigration(s *Store, vmID, operationID string, change func(*clusterVMRecord)) error {
	if err := requireClusterAuthorityWritable(s); err != nil {
		return err
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return errors.New("cluster VM ownership record is unavailable")
	}
	record, ok := state.VMs[vmID]
	if !ok || record.PendingMigration == nil || record.PendingMigration.OperationID != operationID {
		return errors.New("the VM move is no longer recorded")
	}
	before := record.PendingMigration
	change(&record)
	if record.PendingMigration == nil {
		// The move is over and its host that does not keep the VM confirmed it no longer defines
		// it; that host's last snapshot may predate this, and nothing skips that copy any more.
		other := before.SourceHostID
		if other == record.HostID {
			other = before.TargetHostID
		}
		dropClusterVMCachedInventory(&state, other, vmID)
	}
	state.VMs[vmID] = record
	if err = saveClusterVMs(s, state); err != nil {
		return errors.New("the VM move could not be recorded durably")
	}
	return nil
}

// failClusterVMMigration ends a move that changed nothing the VM depends on: the source keeps it.
func failClusterVMMigration(s *Store, record clusterVMRecord, cause error) *clusterVMMigrationOutcome {
	outcome := &clusterVMMigrationOutcome{OperationID: record.PendingMigration.OperationID, Status: "failed", Error: placementError(cause), TargetRefused: errors.Is(cause, errClusterVMMigrationTargetRefused)}
	if err := updateClusterVMMigration(s, record.VMID, outcome.OperationID, func(r *clusterVMRecord) {
		r.PendingMigration, r.LastMigration = nil, outcome
	}); err != nil {
		return attentionClusterVMMigration(outcome.OperationID, err.Error())
	}
	return outcome
}

// runningClusterVMMigration is a move Core is still taking forward by itself; step is what it is
// doing or waiting for, in the operator's words.
func runningClusterVMMigration(operationID, step string) *clusterVMMigrationOutcome {
	return &clusterVMMigrationOutcome{OperationID: operationID, Status: "running", Error: step}
}

// transferringClusterVMMigration is a live transfer under way: the drive that starts it and every
// drive that finds it holding the claim answer the same.
func transferringClusterVMMigration(vmID string, p *clusterVMPendingMigration) *clusterVMMigrationOutcome {
	return runningClusterVMMigration(p.OperationID, "the live migration of VM "+vmID+" to host "+p.TargetHostID+" is in progress; Core reports its outcome when it settles")
}

// replicaClusterVMMigration is a move whose next step waits until every required cluster member
// holds its record (errClusterVMMigrateReplica, with any detail after it), or, when the cluster master
// cannot read or write its own authority, a move that needs attention.
func replicaClusterVMMigration(operationID string, err error) *clusterVMMigrationOutcome {
	if errors.Is(err, errClusterVMMigrateReplicaState) {
		return attentionClusterVMMigration(operationID, strings.TrimPrefix(err.Error(), errClusterVMMigrateReplica.Error()+": "))
	}
	return runningClusterVMMigration(operationID, "waiting for every required cluster member to acknowledge the move record"+strings.TrimPrefix(err.Error(), errClusterVMMigrateReplica.Error()))
}

// attentionClusterVMMigration is a move that waits for the operator, or whose record Core cannot
// read or write.
func attentionClusterVMMigration(operationID, cause string) *clusterVMMigrationOutcome {
	return &clusterVMMigrationOutcome{OperationID: operationID, Status: "needs_attention", Error: cause}
}

// prepareClusterVMMigration decides from the source's own libvirt whether the move is live or a
// relocation, and takes the layout the target needs. Nothing changes on any host here.
func prepareClusterVMMigration(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	id, source := record.VMID, p.SourceHostID
	epochs := clusterHostLivenessEpochs(s, []string{source})
	state, err := clusterVMMigrateObserve(ctx, s, membership, source, p.OperationID, id)
	if err == nil && state != "running" && record.Evacuation != nil && record.Evacuation.PowerDrain && evacuationOperationID(record.Evacuation, id) == p.OperationID {
		return failClusterVMMigration(s, record, targetRefusal(errors.New("the VM can no longer be live-moved")))
	}
	var layout vmhost.MigrationLayout
	live := false
	switch {
	case errors.Is(err, errClusterVMMigrateUnreachable):
		if !p.SourcePoweredOff && !clusterHostPoweredOff(s, source) {
			return failClusterVMMigration(s, record, errors.New("VM "+id+" owner "+source+" is not reachable and has not been confirmed powered off; power it off and confirm that with the move (source_powered_off) before relocating"))
		}
		if err = clusterVMHostLeaseRefusal(ctx, s, membership, record, source); err != nil {
			return failClusterVMMigration(s, record, err)
		}
		// Nothing Core can see contradicts the operator's confirmation: it is recorded like a
		// promotion's, until the host is heard from again.
		if p.SourcePoweredOff {
			if err = recordClusterHostsPoweredOffIfUnchanged(s, []string{source}, epochs); err != nil {
				return attentionClusterVMMigration(p.OperationID, err.Error())
			}
		}
		// The owner's last reported layout, from the record the authority replica carries, so
		// a master promoted after that owner died has it too.
		if record.Layout == nil || record.LayoutBlocked != "" || !reflect.DeepEqual(record.Layout.Spec, record.Spec) {
			return failClusterVMMigration(s, record, errors.New("VM "+id+" has no disk layout recorded from its owner "+source+"; it cannot be relocated until that host reports again"))
		}
		layout = *record.Layout
	case p.SourcePoweredOff:
		// Any answer, even an error, comes from a running host.
		return failClusterVMMigration(s, record, errors.New("VM "+id+" owner "+source+" answers over the cluster network, so it is not powered off; power it off and retry, or move the VM without confirming its host powered off once the Controller sees that host again"))
	case err != nil:
		return failClusterVMMigration(s, record, err)
	case record.PendingRecovery != nil:
		// Only a dead owner's snapshot is resolved by the move; a running owner finishes its own.
		return failClusterVMMigration(s, record, errors.New("VM "+id+" has a pending snapshot on host "+source+"; wait for it to finish"))
	case state == "running" || state == "shut off":
		live = state == "running"
		reply, stepErr := clusterVMMigrateCall(ctx, s, membership, source, clusterVMMigrateStep{Step: "export", OperationID: p.OperationID, VMID: id, Live: live, Spec: &record.Spec, HistoryNativeSHA256: clusterVMHistoryNative(record)})
		if stepErr != nil || reply.Layout == nil {
			if stepErr == nil {
				stepErr = errors.New("VM " + id + " owner returned no disk layout")
			}
			if errors.Is(stepErr, errClusterVMMigrateReplica) {
				return replicaClusterVMMigration(p.OperationID, stepErr)
			}
			return failClusterVMMigration(s, record, stepErr)
		}
		layout = *reply.Layout
	case state == "absent":
		return failClusterVMMigration(s, record, errors.New("VM "+id+" is not defined on its owner host "+source))
	default:
		return failClusterVMMigration(s, record, errors.New("VM "+id+" is "+state+" on host "+source+"; it can be moved only while running or shut off"))
	}
	if !reflect.DeepEqual(layout.Spec, record.Spec) {
		return failClusterVMMigration(s, record, errors.New("VM "+id+" definition on host "+source+" differs from the cluster record; wait for it to reconcile"))
	}
	if err := layout.ValidateGuestTiming(); err != nil {
		return failClusterVMMigration(s, record, err)
	}
	cpu, err := clusterVMMigrationCPU(ctx, s, membership, id, p, live)
	if err != nil {
		return failClusterVMMigration(s, record, err)
	}
	stage := clusterVMMigrateTargetDefined
	if live {
		stage = clusterVMMigrateTargetPrepared
	}
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return attentionClusterVMMigration(p.OperationID, "master storage observation is unavailable")
	}
	clusterVMMu.Lock()
	vms, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return attentionClusterVMMigration(p.OperationID, "cluster VM ownership record is unavailable")
	}
	if len(clusterVMCopiedDisksOf(membership, clusterVMInventoryStorage(storage, vms), record)) != 0 {
		stage = clusterVMMigrateCopyDisks
	}
	if err = updateClusterVMMigration(s, id, p.OperationID, func(r *clusterVMRecord) {
		r.PendingMigration.Live, r.PendingMigration.Layout, r.PendingMigration.Stage = live, &layout, stage
		r.PendingMigration.Next.CPU = cpu
	}); err != nil {
		return attentionClusterVMMigration(p.OperationID, err.Error())
	}
	return nil
}

// clusterVMMigrationCPU is the CPU VM id keeps on the move's target. Between hosts with different
// CPU vendors a running guest must already see the fixed Intel vendor: QEMU derives some CPU bits
// from the vendor (see protocol.GuestCPUVendorIntel), and libvirt never changes a running
// guest's CPU. A stopped VM with the portable cluster CPU definition is given that vendor here,
// so it boots with a CPU both hosts present identically and can move live afterwards; a start
// from off gives it one too (ClusterVMCPUPin). A host whose vendor cannot be read leaves the
// decision to libvirt. A stopped VM's CPU is also fitted to the cluster's current hosts
// (clusterFitCPU), as a start from off would. A live move with nested virtualization on an AMD
// source host is refused before reading the target's vendor, wrapped in targetRefusal so
// evacuation and HA treat it as permanent rather than retrying.
func clusterVMMigrationCPU(ctx context.Context, s *Store, membership protocol.ClusterMembership, id string, p *clusterVMPendingMigration, live bool) (protocol.VMCPU, error) {
	cpu := p.Next.CPU
	if baseline, ok := lastClusterCPUBaseline(s); ok && !live {
		cpu, _ = clusterFitCPU(cpu, baseline)
	}
	named := clusterVMCrossVendorCPU(cpu)
	if cpu.VendorID != "" || !live && !named {
		return cpu, nil
	}
	source, err := clusterMigrationHostVendor(ctx, s, membership, p.SourceHostID)
	if err != nil {
		return cpu, nil
	}
	if live {
		if err := nestedLiveMoveRefusal(cpu, source); err != nil {
			return cpu, targetRefusal(err)
		}
	}
	target, err := clusterMigrationHostVendor(ctx, s, membership, p.TargetHostID)
	if err != nil {
		return cpu, nil
	}
	if source == target {
		return cpu, nil
	}
	if !live {
		cpu.VendorID = protocol.GuestCPUVendorIntel
		return cpu, nil
	}
	if named {
		return cpu, targetRefusal(errors.New("Shut this VM down and start it again once to move it live between Intel and AMD hosts, or move it while it is off"))
	}
	return cpu, targetRefusal(errors.New("Shut this VM down and set its CPU model to Cluster CPU baseline to move it live between Intel and AMD hosts; " + cpu.Model + " is not a cross-vendor CPU definition"))
}

// startClusterLVMLockspace is the native seam that joins this host to a shared volume group's lockspace.
var startClusterLVMLockspace = vmhost.StartSharedLVMLockspace

// clusterVMHostLeaseRefusal applies the promotion's lease check to a host of a VM's move that was
// confirmed powered off, in every lockspace covering the VM's storage: the cluster's authority
// lockspace, the lease lockspace of each NFS repository holding a disk, and lvmlockd's lockspace
// of each shared LVM volume group holding one, where the host has its cluster sanlock host ID.
func clusterVMHostLeaseRefusal(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, host string) error {
	id := record.VMID
	holds := func(storageID string) bool {
		usesStorage := func(disk protocol.VMDisk) bool { return disk.StorageID == storageID }
		return slices.ContainsFunc(record.Spec.Disks, usesStorage) ||
			record.PendingMigration != nil && host == record.PendingMigration.TargetHostID && slices.ContainsFunc(record.PendingMigration.Next.Disks, usesStorage) ||
			slices.ContainsFunc(record.Snapshots, func(snapshot protocol.ClusterVMSnapshot) bool {
				return snapshot.Dependencies != nil && slices.Contains(snapshot.Dependencies.StorageIDs, storageID)
			})
	}
	var lockspaces []string
	if lease := membership.StorageLease; lease != nil {
		for _, repository := range lease.Repositories {
			if repository.RepositoryID == lease.AuthorityRepositoryID || holds(repository.RepositoryID) {
				lockspaces = append(lockspaces, repository.Lockspace)
			}
		}
	}
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return errors.New("VM " + id + " host " + host + " may still be running: Core cannot read the storage lease of cluster host " + host + ": master storage observation is unavailable; try again")
	}
	for _, registration := range storage {
		if protocol.IsSharedLVM(registration) && holds(registration.ID) {
			// This host reads the lease through its own membership of the volume group's lockspace, which
			// a host that ran no VM on that group since it booted has not joined.
			if err := startClusterLVMLockspace(ctx, registration.Source.ISCSI.VolumeGroup); err != nil {
				return errors.New("VM " + id + " host " + host + " may still be running: Core could not join the storage lockspace of " + registration.Name + " to read its lease: " + placementError(err))
			}
			lockspaces = append(lockspaces, "lvm_"+registration.Source.ISCSI.VolumeGroup)
		}
	}
	live, err := clusterLiveSanlockLeases(ctx, membership, lockspaces, []string{host})
	if errors.Is(err, errClusterLeaseWaiting) {
		return fmt.Errorf("VM %s host %s: %w", id, host, err)
	}
	if err != nil {
		return errors.New("VM " + id + " host " + host + " may still be running: " + err.Error())
	}
	if len(live) != 0 {
		return errors.New("VM " + id + " host " + host + " may still be running: it holds a live storage lease; make sure it is powered off and retry once its lease has expired, a few minutes after it stopped")
	}
	return nil
}

// admitClusterVMMigrationTarget is every refusal of the target for the VM arriving as the move
// records it, checked before anything changes there: its CPU against the source's for a live
// move, then placement, and its storage observation. placed is the VM's record with its snapshot
// points as the target must find them. A move that copies disks runs it before the first byte
// is copied, and again at the import.
func admitClusterVMMigrationTarget(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, preview *migrationPreviewSource) (placed clusterVMRecord, mediaArtifacts []string, err error) {
	p := record.PendingMigration
	// A network that failed since the move was asked for stops it. One being checked again, after a
	// restart of this master, does not: that would throw a finished copy away.
	if err = sharedNetworkAdmission(s, membership, p.TargetHostID, protocol.VMCreateSpec{}, p.Next); errors.Is(err, errClusterVMMigrationTargetRefused) {
		return record, nil, err
	}
	if mediaArtifacts, err = clusterVMSnapshotMediaArtifactIDs(s, record, ""); err != nil {
		return record, nil, err
	}
	sourceCPU := ""
	if p.Live {
		if preview != nil && preview.cpuRead {
			sourceCPU, err = preview.cpu, preview.cpuErr
		} else {
			sourceCPU, err = clusterVMMigrationSourceCPU(ctx, s, membership, p.SourceHostID, p.Next)
			if preview != nil {
				preview.cpu, preview.cpuErr, preview.cpuRead = sourceCPU, err, true
			}
		}
		if err != nil {
			return record, nil, err
		}
	}
	if placed, err = clusterVMMigrationPlacedRecord(s, record); err != nil {
		return record, nil, err
	}
	stepName := "admit"
	if preview != nil {
		stepName = "preview-admit"
	}
	admitted, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{
		Step: stepName, OperationID: p.OperationID, VMID: record.VMID, Live: p.Live, Spec: &p.Next, Layout: p.Layout, Copy: p.Copy, SnapshotDependencies: clusterVMSnapshotDependencies(placed), SnapshotMediaArtifactIDs: mediaArtifacts, SourceCPU: sourceCPU,
	})
	if preview == nil {
		recordClusterVMMigrateVersion(p.OperationID, p.TargetHostID, admitted.CoreVersion)
	}
	if err == nil {
		err = clusterVMMigrationCopiedStorageMatches(ctx, s, admitted.Storage, placed, p.Next, clusterVMCopyTargetIDs(p.Copy), p.SourcePoweredOff)
	}
	// Whatever the target answered or failed to confirm is its refusal, not the VM's.
	return placed, mediaArtifacts, targetRefusal(err)
}

// importClusterVMMigration asks the target to take the VM: a relocation defines it there, a live
// migration prepares the target to receive it. A refused or failed import is undone on the
// target before the move is failed; one the target cannot confirm undone stays recorded. Once
// this move settled the dead owner's pending snapshot operation, the move is never failed back
// to that owner, whose own journal of the operation no longer matches the record: it stays
// recorded and the import is retried.
func importClusterVMMigration(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	abort := func(err error) *clusterVMMigrationOutcome {
		if errors.Is(err, errClusterVMMigrateReplica) {
			return replicaClusterVMMigration(p.OperationID, err)
		}
		if p.Resolving || p.Resolved {
			return attentionClusterVMMigration(p.OperationID, "VM "+record.VMID+"'s pending snapshot operation was settled for this move, so it is retried until host "+p.TargetHostID+" takes the VM, or a new move request names another host: "+placementError(err))
		}
		return abortClusterVMMigration(ctx, s, membership, record, err)
	}
	placed, mediaArtifacts, admitErr := admitClusterVMMigrationTarget(ctx, s, membership, record, nil)
	if admitErr != nil {
		return abort(admitErr)
	}
	dependencies := clusterVMSnapshotDependencies(placed)
	if p.Live {
		// The running guest holds its shared LVM volumes exclusively, and lvmlockd grants the
		// target its shared activation only once the source holds them shared too.
		if _, err := clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "share", OperationID: p.OperationID, VMID: record.VMID, Spec: &record.Spec}); err != nil {
			return abort(err)
		}
	} else if record.PendingRecovery != nil {
		// The owner died during a snapshot: the target settles it from shared storage first,
		// and this stage then runs again on the record that settlement left.
		return resolveClusterVMMigrationSnapshot(ctx, s, membership, record)
	} else {
		// A guest that shut itself down may still hold its volumes exclusively on the source,
		// which refuses the target's activation. The source releases them only while its
		// libvirt shows the guest shut off; a source confirmed powered off holds nothing once
		// its lease has expired, which preparing the move checked.
		_, err := clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "deactivate", OperationID: p.OperationID, VMID: record.VMID, Spec: &record.Spec})
		if err != nil && !(errors.Is(err, errClusterVMMigrateUnreachable) && clusterHostPoweredOff(s, p.SourceHostID)) {
			return abort(err)
		}
	}
	// A live move's target adopts the history after cutover; only a relocation imports it.
	var history *protocol.ClusterVMSnapshotHistory
	var err error
	if !p.Live {
		if history, err = stageClusterVMMigrationHistory(ctx, s, membership, record, p.TargetHostID); err != nil {
			return abort(err)
		}
	}
	// A layout that keeps the layer a pivoted delete did not merge travels under its own step
	// name, so the target keeps the retained files, Core's only record of that layer.
	stepName := "import"
	if len(p.Layout.Retained) != 0 {
		stepName = "import-retained"
	}
	layout := clusterVMMigrationLayout(p)
	reply, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{
		Step: stepName, OperationID: p.OperationID, VMID: record.VMID, Live: p.Live, Epoch: record.Epoch + 1, Spec: &p.Next, Layout: &layout, History: history, Copy: p.Copy,
		SnapshotDependencies: dependencies, SnapshotMediaArtifactIDs: mediaArtifacts,
	})
	if err == nil {
		err = clusterVMMigrationCopiedStorageMatches(ctx, s, reply.Storage, placed, p.Next, clusterVMCopyTargetIDs(p.Copy), p.SourcePoweredOff)
	}
	if err == nil && p.Live && len(reply.Domain) == 0 {
		err = errors.New("target host " + p.TargetHostID + " returned no VM definition")
	}
	if err == nil && p.Next.Boot.TPMEnabled() && (reply.TPM == "" || reply.TPM != clusterVMMigrationTPM(p)) {
		err = errors.New("target host " + p.TargetHostID + " did not confirm it carries the VM's TPM state")
	}
	if err != nil {
		return abort(targetRefusal(err))
	}
	if p.Live {
		return clusterVMMigrationAdvance(s, record, func(m *clusterVMPendingMigration) { m.TargetDomain, m.Stage = reply.Domain, clusterVMMigrateMigrating })
	}
	return cutoverClusterVMMigration(s, record, "stopped")
}

func clusterVMMigrationAdvance(s *Store, record clusterVMRecord, change func(*clusterVMPendingMigration)) *clusterVMMigrationOutcome {
	if err := updateClusterVMMigration(s, record.VMID, record.PendingMigration.OperationID, func(r *clusterVMRecord) { change(r.PendingMigration) }); err != nil {
		return attentionClusterVMMigration(record.PendingMigration.OperationID, err.Error())
	}
	return nil
}

// stageClusterVMMigrationHistory sends the VM's bound snapshot history to host in bounded history
// steps, and returns the manifest the import or adopt step re-establishes there; nil for a VM
// without points.
func stageClusterVMMigrationHistory(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, host string) (*protocol.ClusterVMSnapshotHistory, error) {
	p := record.PendingMigration
	if record.SnapshotHistory == nil {
		return nil, nil
	}
	history, items, err := clusterVMSnapshotHistoryBundle(s, *record.SnapshotHistory)
	if err != nil {
		return nil, errors.New("VM " + record.VMID + "'s snapshot history cannot be read on the cluster master: " + err.Error())
	}
	// A move that copies the VM's disks gives its points the target's storage and paths.
	rehomed, err := rehomeClusterVMMigrationHistory(s, record)
	if err != nil {
		return nil, err
	}
	if rehomed != nil {
		history, items = rehomed.history, rehomed.items
	}
	if err := stageClusterVMHistoryItems(ctx, s, membership, host, clusterVMMigrateStep{Step: "history", OperationID: p.OperationID, VMID: record.VMID, Spec: &p.Next}, items); err != nil {
		return nil, err
	}
	return &history, nil
}

// stageClusterVMHistoryItems sends items to host in history steps of at most
// clusterVMSnapshotHistoryBatch bytes each, in digest order.
func stageClusterVMHistoryItems(ctx context.Context, s *Store, membership protocol.ClusterMembership, host string, step clusterVMMigrateStep, items map[string][]byte) error {
	size := 0
	send := func() error {
		_, err := clusterVMMigrateCall(ctx, s, membership, host, step)
		step.HistoryItems, size = nil, 0
		return err
	}
	for _, digest := range slices.Sorted(maps.Keys(items)) {
		if size != 0 && size+len(items[digest]) > clusterVMSnapshotHistoryBatch {
			if err := send(); err != nil {
				return err
			}
		}
		step.HistoryItems = append(step.HistoryItems, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: items[digest]})
		size += len(items[digest])
	}
	return send()
}

// clusterVMMigrationStorageMatches checks the target's storage observation for the shared storage
// a VM keeps using. It is the check of an import from a recovery record and of the resolution of a
// dead owner's snapshot operation: both are made under the operator's powered-off confirmation, so
// file repositories without a lease fence are accepted too.
func clusterVMMigrationStorageMatches(ctx context.Context, s *Store, storage []protocol.StorageRegistration, record clusterVMRecord, spec protocol.VMCreateSpec) error {
	return clusterVMMigrationCopiedStorageMatches(ctx, s, storage, record, spec, nil, true)
}

// clusterVMMigrationCopiedStorageMatches is that check for a move that copies disks; copied are the
// target storages the copied disks land on, which are the target's own. unfenced accepts the
// cluster-shared NFS and SMB repositories, and the target's own local and ZFS storage, that a move
// from a powered-off owner re-homes in place with no lease fence (see
// clusterMigrationStorageSharedFor); otherwise only leased NFS and shared LVM.
func clusterVMMigrationCopiedStorageMatches(ctx context.Context, s *Store, storage []protocol.StorageRegistration, record clusterVMRecord, spec protocol.VMCreateSpec, copied []string, unfenced bool) error {
	spec.Disks = slices.Clone(spec.Disks)
	for _, snapshot := range record.Snapshots {
		if snapshot.Dependencies == nil {
			return errors.New("snapshot storage dependencies are unavailable")
		}
		for _, id := range snapshot.Dependencies.StorageIDs {
			spec.Disks = append(spec.Disks, protocol.VMDisk{StorageID: id})
		}
	}
	for _, observed := range storage {
		if slices.ContainsFunc(spec.Disks, func(disk protocol.VMDisk) bool { return disk.StorageID == observed.ID }) && !slices.Contains(copied, observed.ID) &&
			observed.StorageKind() != protocol.StorageKindNFS && !protocol.IsSharedLVM(observed) &&
			!(unfenced && (protocol.IsClusterSharedStorage(observed) || clusterRecoveryHostRepository(observed) && observed.HostID == spec.HostID)) {
			return errors.New("target migration storage is not lease-fenced NFS or shared LVM")
		}
	}
	return clusterVMPlacementStorageMatches(ctx, s, clusterPlacementReply{Storage: storage}, spec)
}

// resolveClusterVMMigrationSnapshot settles the snapshot operation a dead owner left pending, from
// what its target finds on shared storage (vmhost.ResolveOrphanSnapshot holds the rule for a
// capture, a revert and a delete). The master records the outcome like the owner's own
// settlement, with the history and layout after it, before the relocation goes on.
func resolveClusterVMMigrationSnapshot(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	id := record.VMID
	clusterBackupAuthorityMu.Lock()
	intent, err := loadClusterVMSnapshotHistoryItem(s, record.PendingSnapshotIntent)
	clusterBackupAuthorityMu.Unlock()
	mediaArtifacts, artifactErr := clusterVMSnapshotMediaArtifactIDs(s, record, "")
	if artifactErr != nil {
		if p.Resolving || p.Resolved {
			return attentionClusterVMMigration(p.OperationID, placementError(artifactErr))
		}
		return abortClusterVMMigration(ctx, s, membership, record, artifactErr)
	}
	admitted, admissionErr := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{
		Step: "admit", OperationID: p.OperationID, VMID: id, Spec: &p.Next, Layout: p.Layout, SnapshotDependencies: clusterVMSnapshotDependencies(record), SnapshotMediaArtifactIDs: mediaArtifacts,
	})
	if admissionErr == nil {
		admissionErr = clusterVMMigrationStorageMatches(ctx, s, admitted.Storage, record, p.Next)
	}
	if admissionErr != nil {
		if p.Resolving || p.Resolved {
			return attentionClusterVMMigration(p.OperationID, placementError(admissionErr))
		}
		return abortClusterVMMigration(ctx, s, membership, record, targetRefusal(admissionErr))
	}
	if !p.Resolving {
		// The operation is resolved only while its owner is still the dead host the move was
		// prepared on: an owner that answers again finishes its own, and one that holds a live
		// lease may still be working on the same files.
		_, observeErr := clusterVMMigrateObserve(ctx, s, membership, p.SourceHostID, p.OperationID, id)
		if !clusterVMOrphanSnapshot(record) || !errors.Is(observeErr, errClusterVMMigrateUnreachable) || !clusterHostPoweredOff(s, p.SourceHostID) {
			return failClusterVMMigration(s, record, errors.New("VM "+id+" has a pending snapshot on host "+p.SourceHostID+"; wait for it to finish"))
		}
		if err := clusterVMHostLeaseRefusal(ctx, s, membership, record, p.SourceHostID); err != nil {
			return failClusterVMMigration(s, record, err)
		}
		if err != nil {
			return failClusterVMMigration(s, record, errors.New("VM "+id+"'s pending snapshot intent is not stored on the cluster master"))
		}
		// From the resolve step on the target may change shared storage, and the owner's journal
		// would no longer match it: the move is retried, never failed back to that owner.
		if outcome := clusterVMMigrationAdvance(s, record, func(m *clusterVMPendingMigration) { m.Resolving = true }); outcome != nil {
			return outcome
		}
	}
	// A delete Core refuses to resolve until the operator settles it waits for the operator;
	// anything else Core retries by itself.
	retry := func(err error) *clusterVMMigrationOutcome {
		if clusterVMSnapshotSettled(record) == "" && vmhost.OrphanDeleteNeedsSettlement(intent) {
			return attentionClusterVMMigration(p.OperationID, "the pending snapshot delete of VM "+id+" waits for the operator to settle it before host "+p.TargetHostID+" can resolve it for this move: "+placementError(err))
		}
		return runningClusterVMMigration(p.OperationID, "the pending snapshot operation of VM "+id+" is being resolved on host "+p.TargetHostID+" for this move, which Core retries until it settles: "+placementError(err))
	}
	if err != nil {
		return attentionClusterVMMigration(p.OperationID, "VM "+id+"'s pending snapshot intent cannot be read on the cluster master: "+err.Error())
	}
	history, err := stageClusterVMMigrationHistory(ctx, s, membership, record, p.TargetHostID)
	if err != nil {
		return retry(err)
	}
	// A settlement travels under its own step name, so the target applies the outcome rather
	// than committing the stale layer over the parent.
	settlement, stepName := clusterVMSnapshotSettled(record), "resolve"
	if settlement != "" {
		stepName = "resolve-settled"
	}
	reply, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{
		Step: stepName, OperationID: p.OperationID, VMID: id, Spec: &record.Spec, Layout: p.Layout,
		Reservation: record.PendingRecovery, Intent: intent, History: history, SnapshotSettlement: settlement,
	})
	if err == nil && reply.Resolution == nil {
		err = errors.New("target host " + p.TargetHostID + " returned no outcome for the pending snapshot operation")
	}
	if err != nil {
		return retry(err)
	}
	resolution := *reply.Resolution
	evidence := resolution.Evidence
	mismatch := evidence.Reservation != *record.PendingRecovery || clusterBackupHash(resolution.Journal) != evidence.JournalSHA256 ||
		evidence.Outcome == "completed" && resolution.History != nil && resolution.History.VMID != id
	for _, item := range resolution.Items {
		mismatch = mismatch || resolution.History == nil || item.Valid() != nil ||
			!slices.ContainsFunc(clusterVMSnapshotHistoryItems(*resolution.History), func(named protocol.ClusterVMSnapshotHistoryItem) bool { return named.SHA256 == item.SHA256 })
	}
	if mismatch {
		return retry(errors.New("target host " + p.TargetHostID + " resolved it with evidence that does not match it"))
	}
	// The settled definition is what the VM moves with, and a revert may have changed its CPU, so
	// the stopped move's CPU is decided again from it.
	settledPending := *p
	settledPending.Next = resolution.Layout.Spec
	settledPending.Next.HostID, settledPending.Next.Revision, settledPending.Next.StartAfterCreate = p.TargetHostID, resolution.Layout.Spec.Revision+1, false
	cpu, _ := clusterVMMigrationCPU(ctx, s, membership, id, &settledPending, false)
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	var binding *protocol.ClusterVMSnapshotHistoryBinding
	if evidence.Outcome == "completed" && resolution.History != nil {
		bound, bindErr := resolution.History.Binding()
		if bindErr == nil {
			for _, item := range resolution.Items {
				bindErr = errors.Join(bindErr, writeClusterVMSnapshotHistoryItem(s, item))
			}
			bindErr = errors.Join(bindErr, writeClusterVMSnapshotHistory(s, *resolution.History))
		}
		if bindErr != nil {
			return attentionClusterVMMigration(p.OperationID, "the pending snapshot operation of VM "+id+" could not be recorded: "+bindErr.Error())
		}
		binding = &bound
	}
	var settleErr error
	if err := updateClusterVMMigration(s, id, p.OperationID, func(r *clusterVMRecord) {
		settled := *r
		if settleErr = settleClusterVMRecovery(&settled, r.HostID, evidence); settleErr == nil {
			settleErr = bindClusterVMSnapshotSettlement(s, &settled, evidence, binding, &resolution.Layout)
		}
		if settleErr == nil && !reflect.DeepEqual(resolution.Layout.Spec, settled.Spec) {
			settleErr = errors.New("its layout is not the VM's definition after it")
		} else if settleErr == nil {
			_, settleErr = clusterVMSnapshotHistoryCurrent(s, settled, settled.SnapshotHistory)
		}
		if settleErr == nil {
			// A revert that took effect changed the definition the VM moves with.
			layout, next := resolution.Layout, settled.Spec
			next.HostID, next.Revision, next.StartAfterCreate, next.CPU = p.TargetHostID, settled.Spec.Revision+1, false, cpu
			settled.PendingMigration.Layout, settled.PendingMigration.Next, settled.PendingMigration.Resolved = &layout, next, true
			*r = settled
		}
	}); err != nil || settleErr != nil {
		return attentionClusterVMMigration(p.OperationID, "the pending snapshot operation of VM "+id+" could not be settled: "+placementError(errors.Join(err, settleErr)))
	}
	return nil
}

// abortClusterVMMigration undoes the target's part of a move that has not cut over and fails it.
// The source never stopped owning the VM; after a live attempt the guest still running there
// gets its volumes back exclusively and its console clipboard channel plugged back in, and the
// move stays recorded until the source confirms both. A guest stopped there has its volumes
// released, best effort: the next start or move activates or releases them again.
// A target confirmed powered off cannot confirm its undo, nor can a source whose sender of the
// copy is still draining: the move fails at once and keeps the undo recorded (abort-target) until
// the target confirms it or leaves the cluster, and the source confirms it or is confirmed
// powered off.
func abortClusterVMMigration(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, cause error) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	if errors.Is(cause, errClusterVMMigrateReplica) {
		return replicaClusterVMMigration(p.OperationID, cause)
	}
	outcome := &clusterVMMigrationOutcome{OperationID: p.OperationID, Status: "failed", Error: placementError(cause), TargetRefused: errors.Is(cause, errClusterVMMigrationTargetRefused)}
	targetOff := false
	if !p.TargetUndone {
		_, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{Step: "abort", OperationID: p.OperationID, VMID: record.VMID, Live: p.Live, Spec: &p.Next, Layout: p.Layout, Copy: p.Copy})
		targetOff = errors.Is(err, errClusterVMMigrateUnreachable) && clusterHostPoweredOff(s, p.TargetHostID)
		if err != nil && !targetOff {
			undo := "the VM move failed (" + placementError(cause) + ") and host " + p.TargetHostID + " has not confirmed it was undone: " + placementError(err)
			if errors.Is(err, errClusterVMMigrateReplica) && !errors.Is(err, errClusterVMMigrateReplicaState) {
				return runningClusterVMMigration(p.OperationID, undo)
			}
			return attentionClusterVMMigration(p.OperationID, undo)
		}
		// The target's answer is kept before the source is asked, which can take long: a
		// restart resumes this undo (runClusterVMMigration) without asking the target again.
		if err == nil && p.Copy != nil {
			if err := updateClusterVMMigration(s, record.VMID, p.OperationID, func(r *clusterVMRecord) {
				r.PendingMigration.TargetUndone, r.LastMigration = true, outcome
			}); err != nil {
				return attentionClusterVMMigration(p.OperationID, err.Error())
			}
		}
	}
	var sourceErr error
	if p.Copy != nil {
		sourceErr = clusterVMCopyAbortSource(ctx, s, membership, record)
		clearClusterVMCopyProgress(p.OperationID)
	}
	if p.Live {
		state, err := clusterVMMigrateObserve(ctx, s, membership, p.SourceHostID, p.OperationID, record.VMID)
		switch {
		case errors.Is(err, errClusterVMMigrateUnreachable) && clusterHostPoweredOff(s, p.SourceHostID):
			// A source confirmed powered off runs no guest.
		case err != nil:
			return attentionClusterVMMigration(p.OperationID, "the VM move failed ("+placementError(cause)+") and host "+p.SourceHostID+" has not yet confirmed the state of its guest: "+placementError(err))
		case state == "shut off" || state == "absent":
			_, _ = clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "deactivate", OperationID: p.OperationID, VMID: record.VMID, Spec: &record.Spec})
		default:
			if _, err = clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "activate", OperationID: p.OperationID, VMID: record.VMID, Spec: &record.Spec}); err != nil {
				return attentionClusterVMMigration(p.OperationID, "the VM move failed ("+placementError(cause)+") and host "+p.SourceHostID+" has not yet taken its guest's volumes back exclusively or restored its console clipboard channel: "+placementError(err))
			}
		}
	}
	if !targetOff && sourceErr == nil {
		return failClusterVMMigration(s, record, cause)
	}
	if err := updateClusterVMMigration(s, record.VMID, p.OperationID, func(r *clusterVMRecord) {
		r.PendingMigration.Stage, r.LastMigration = clusterVMMigrateAbortTarget, outcome
		r.PendingMigration.TargetUndone, r.PendingMigration.SourceUndone = !targetOff, sourceErr == nil
	}); err != nil {
		return attentionClusterVMMigration(p.OperationID, err.Error())
	}
	return outcome
}

// undoClusterVMMigrationTarget finishes the undo a failed move owes a target that was powered off,
// once that host answers or leaves the cluster, and a source whose sender was still draining, once
// it answers or is confirmed powered off. A host whose part is settled is recorded and not asked
// again. The move's failure stands throughout.
func undoClusterVMMigrationTarget(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	failed := record.LastMigration
	if failed == nil || failed.OperationID != p.OperationID {
		failed = &clusterVMMigrationOutcome{OperationID: p.OperationID, Status: "failed"}
	}
	targetUndone, sourceUndone := p.TargetUndone, p.SourceUndone
	// Each host's settled part is recorded as soon as it answers, before the other is asked; a part
	// that could not be recorded ends the pass.
	settle := func() error {
		return updateClusterVMMigration(s, record.VMID, p.OperationID, func(r *clusterVMRecord) {
			if targetUndone && sourceUndone {
				r.PendingMigration = nil
			} else {
				r.PendingMigration.TargetUndone, r.PendingMigration.SourceUndone = targetUndone, sourceUndone
			}
		})
	}
	if !targetUndone {
		member, ok := clusterMemberByID(membership, p.TargetHostID)
		switch {
		case !ok:
			targetUndone = true
		case member.Status == "ejected":
			if clusterVMMigrateEjectedTargetSafe(s, p) {
				targetUndone = true
			} else if _, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{Step: "abort", OperationID: p.OperationID, Live: p.Live, VMID: record.VMID, Spec: &p.Next, Layout: p.Layout, Copy: p.Copy}); err == nil {
				targetUndone = true
			}
		default:
			_, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{Step: "abort", OperationID: p.OperationID, Live: p.Live, VMID: record.VMID, Spec: &p.Next, Layout: p.Layout, Copy: p.Copy})
			targetUndone = err == nil
		}
		if targetUndone {
			if err := settle(); err != nil {
				return attentionClusterVMMigration(p.OperationID, err.Error())
			}
		}
	}
	if !sourceUndone && (p.Copy == nil || clusterVMCopyAbortSource(ctx, s, membership, record) == nil) {
		sourceUndone = true
		if err := settle(); err != nil {
			return attentionClusterVMMigration(p.OperationID, err.Error())
		}
	}
	return failed
}

// transferClusterVMMigration requests the live migration, once, and settles it.
func transferClusterVMMigration(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	target, ok := clusterMemberByID(membership, p.TargetHostID)
	host, err := clusterVMMigrateTargetHost(target)
	if !ok || err != nil {
		return abortClusterVMMigration(ctx, s, membership, record, targetRefusal(errors.New("target host "+p.TargetHostID+" has no cluster peer address for the migration")))
	}
	native := ""
	if record.SnapshotHistory != nil {
		native = record.SnapshotHistory.NativeSHA256
	}
	stop := watchClusterVMMigrationProgress(ctx, s, membership, record)
	// libvirt refuses to migrate a domain with snapshot metadata: the source detaches it, once
	// its libvirt shows exactly the history the master holds, and the target adopts that.
	_, migrateErr := clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{
		Step: "migrate", OperationID: p.OperationID, VMID: record.VMID, Live: true, Spec: &record.Spec, Domain: p.TargetDomain,
		Destination: "qemu+tls://" + host + "/system", MigrateURI: "tcp://" + host, HistoryNativeSHA256: native, Copy: p.Copy,
	})
	stop()
	return settleClusterVMLiveMigration(ctx, s, membership, record, migrateErr)
}

// clusterVMMigrateProgress is the last reading of each live transfer this master runs, by
// operation: an observation for the inventory only, gone when the transfer ends.
var (
	clusterVMMigrateProgressMu       sync.Mutex
	clusterVMMigrateProgress         = map[string]protocol.ClusterVMMigrationProgress{}
	clusterVMMigrateProgressInterval = 3 * time.Second
)

const clusterVMMigrateProgressStale = 10 * time.Second

// Migration may resend dirty pages: processed bytes, not total minus remaining, measures
// actual traffic. A reset starts a new baseline; missing observations cannot bridge a rate.
func clusterVMMigrationRate(previous, current protocol.ClusterVMMigrationProgress, elapsed time.Duration) uint64 {
	if previous.TotalBytes == 0 || current.TotalBytes == 0 || elapsed <= 0 || elapsed > clusterVMMigrateProgressStale || current.ProcessedBytes <= previous.ProcessedBytes {
		return 0
	}
	rate := float64(current.ProcessedBytes-previous.ProcessedBytes) / elapsed.Seconds()
	if rate >= float64(^uint64(0)) {
		return ^uint64(0)
	}
	return uint64(rate)
}

// watchClusterVMMigrationProgress reads the source's migration job while the transfer runs, until
// stop. A source that predates the progress step rejects it, and the move then has none.
func watchClusterVMMigrationProgress(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) (stop func()) {
	p := record.PendingMigration
	ctx, cancel := context.WithCancel(ctx)
	var stopped bool // protected by clusterVMMigrateProgressMu
	interval := clusterVMMigrateProgressInterval
	go func() {
		var previous protocol.ClusterVMMigrationProgress
		var sampledAt time.Time
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
			if ctx.Err() != nil {
				return
			}
			probeCtx, probeCancel := context.WithTimeout(ctx, interval)
			reply, err := clusterVMMigrateCall(probeCtx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "progress", OperationID: p.OperationID, VMID: record.VMID})
			probeCancel()
			if err != nil || reply.Progress == nil {
				previous, sampledAt = protocol.ClusterVMMigrationProgress{}, time.Time{}
				clusterVMMigrateProgressMu.Lock()
				if progress, ok := clusterVMMigrateProgress[p.OperationID]; ok && !stopped {
					progress.BytesPerSecond = 0
					clusterVMMigrateProgress[p.OperationID] = progress
				}
				clusterVMMigrateProgressMu.Unlock()
				continue
			}
			now := time.Now()
			progress := *reply.Progress
			progress.BytesPerSecond = clusterVMMigrationRate(previous, progress, now.Sub(sampledAt))
			previous, sampledAt = progress, now
			progress.ObservedAt = now.UTC()
			clusterVMMigrateProgressMu.Lock()
			if !stopped && ctx.Err() == nil {
				clusterVMMigrateProgress[p.OperationID] = progress
			}
			clusterVMMigrateProgressMu.Unlock()
		}
	}()
	return func() {
		cancel()
		clusterVMMigrateProgressMu.Lock()
		stopped = true
		delete(clusterVMMigrateProgress, p.OperationID)
		clusterVMMigrateProgressMu.Unlock()
	}
}

// settleClusterVMLiveMigration decides a live migration only from what both hosts' libvirt shows,
// with migrateErr the answer of the migration request when this pass issued it. Neither a
// timeout nor an unanswering host is taken as an outcome; a host an operator confirmed powered
// off runs no guest.
func settleClusterVMLiveMigration(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, migrateErr error) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	sourceState, sourceErr := clusterVMMigrateObserve(ctx, s, membership, p.SourceHostID, p.OperationID, record.VMID)
	targetState, targetErr := clusterVMMigrateObserve(ctx, s, membership, p.TargetHostID, p.OperationID, record.VMID)
	waiting := "the live migration of VM " + record.VMID + " has no settled outcome yet; Core keeps observing both hosts"
	if migrateErr != nil {
		waiting += " (" + placementError(migrateErr) + ")"
	}
	cause := targetRefusal(migrateErr)
	if cause == nil {
		cause = targetRefusal(errors.New("the live migration of VM " + record.VMID + " did not complete; it stays on host " + p.SourceHostID))
	}
	sourceOff := errors.Is(sourceErr, errClusterVMMigrateUnreachable) && clusterHostPoweredOff(s, p.SourceHostID)
	targetOff := errors.Is(targetErr, errClusterVMMigrateUnreachable) && clusterHostPoweredOff(s, p.TargetHostID)
	sourceKeeps := sourceErr == nil && (sourceState == "running" || sourceState == "shut off")
	sourceGone := sourceOff || sourceErr == nil && (sourceState == "absent" || sourceState == "shut off")
	// A host that sends no answer may still run the guest; only it answering again or the
	// operator's powered-off confirmation lets the move settle.
	unanswered := func(host string) *clusterVMMigrationOutcome {
		return attentionClusterVMMigration(p.OperationID, "the live migration of VM "+record.VMID+" has no settled outcome yet: host "+host+" is not answering; Core keeps observing both hosts until it answers, or power it off and confirm that host with the move (confirm_powered_off)")
	}
	rollback := func() *clusterVMMigrationOutcome {
		// The HTTP request can disappear while libvirt's peer-to-peer transfer
		// continues. Runtime placement alone never proves that transfer ended.
		for _, participant := range []struct {
			host  string
			off   bool
			state string
		}{
			{p.SourceHostID, sourceOff, sourceState},
			{p.TargetHostID, targetOff, targetState},
		} {
			// Absence is the independent domain observation, never a failed job
			// query. An absent or physically powered-off host has no local job.
			if participant.off || participant.state == "absent" {
				continue
			}
			if _, err := clusterVMMigrateCall(ctx, s, membership, participant.host, clusterVMMigrateStep{
				Step: "fence-idle", OperationID: p.OperationID, VMID: record.VMID,
			}); errors.Is(err, errClusterVMMigrateUnreachable) {
				return unanswered(participant.host)
			} else if err != nil {
				return runningClusterVMMigration(p.OperationID, waiting+"; host "+participant.host+" has not confirmed its native migration job ended: "+placementError(err))
			}
		}
		return abortClusterVMMigration(ctx, s, membership, record, cause)
	}
	switch {
	case targetOff && sourceKeeps:
		// The source's guest is the only one: the target is powered off.
		return rollback()
	case targetErr != nil:
	case targetState == "running" && sourceGone:
		return cutoverClusterVMMigration(s, record, "running")
	case targetState == "shut off" && (sourceOff || sourceErr == nil && sourceState == "absent"):
		// Only a finished migration leaves the target a persistent definition (the source
		// undefined its copy, or died having handed it over); the guest has stopped since.
		return cutoverClusterVMMigration(s, record, "stopped")
	case targetState == "shut off" && sourceErr == nil && sourceState == "running":
		// A failed arrival may leave an inactive target definition. Once both
		// native jobs ended, remove it and restore the guest still on the source.
		return rollback()
	case targetState == "absent" && (sourceKeeps || sourceOff):
		// The target never received the guest. It stays with the source; one confirmed
		// powered off keeps it fenced there until it is relocated.
		return rollback()
	}
	switch {
	case errors.Is(sourceErr, errClusterVMMigrateUnreachable) && !sourceOff:
		return unanswered(p.SourceHostID)
	case errors.Is(targetErr, errClusterVMMigrateUnreachable) && !targetOff:
		return unanswered(p.TargetHostID)
	}
	return runningClusterVMMigration(p.OperationID, waiting)
}

// cutoverClusterVMMigration is the one write that moves the VM: owner, definition and a new
// execution epoch together, with the layout the target defined it with on the same shared
// disks, until the target reports its own. Everything after it finishes on the target's side.
func cutoverClusterVMMigration(s *Store, record clusterVMRecord, observed string) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	layout := clusterVMMigrationLayout(p)
	layout.Spec, layout.TPM = p.Next, clusterVMMigrationTPM(p)
	rehomed, err := rehomeClusterVMMigrationHistory(s, record)
	if err == nil && rehomed != nil {
		err = storeClusterVMRehomedHistory(s, rehomed)
	}
	if err != nil {
		return attentionClusterVMMigration(p.OperationID, err.Error())
	}
	if err = updateClusterVMMigration(s, record.VMID, p.OperationID, func(r *clusterVMRecord) {
		r.HostID, r.Spec, r.Epoch, r.State, r.PendingStartOperationID, r.Layout = p.Next.HostID, p.Next, r.Epoch+1, observed, "", &layout
		r.PendingSnapshotGrowth = ""
		if rehomed != nil {
			r.SnapshotHistory, r.Snapshots = &rehomed.binding, rehomed.snapshots
		}
		r.PendingMigration.Stage, r.PendingMigration.Adopted, r.PendingMigration.Activated = clusterVMMigrateReleaseSource, !p.Live, !p.Live
		r.LastMigration = &clusterVMMigrationOutcome{OperationID: p.OperationID, Status: "succeeded"}
	}); err != nil {
		return attentionClusterVMMigration(p.OperationID, err.Error())
	}
	return nil
}

// clusterVMMigrationTPM is the TPM container the VM uses after the move: a relocation mounts the
// one it had, a live migration fills a new one per operation on the target.
func clusterVMMigrationTPM(p *clusterVMPendingMigration) string {
	// TPM state that travels with a copied first disk is the target's own, placed by the target in
	// the container the plan names beside the first disk.
	source := p.Layout.TPM
	if p.Copy != nil && p.Copy.LocalFirmware {
		source = p.Copy.TargetTPM
	}
	if p.Live {
		return vmhost.MigrationTPMContainer(source, p.OperationID)
	}
	return source
}

// releaseClusterVMMigration finishes a move after cutover: the target records the live-migrated
// definition and adopts the VM's snapshot history, the source drops its own, and the target
// takes its volumes exclusively. A source that does not answer keeps the move recorded until
// it returns or leaves the cluster; the VM is meanwhile the target's.
func releaseClusterVMMigration(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord) *clusterVMMigrationOutcome {
	p := record.PendingMigration
	done := &clusterVMMigrationOutcome{OperationID: p.OperationID, Status: "succeeded"}
	previous := p.Layout.Spec
	layout := clusterVMMigrationLayout(p)
	if p.Live && !p.Adopted {
		history, err := stageClusterVMMigrationHistory(ctx, s, membership, record, p.TargetHostID)
		if err == nil {
			_, err = clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{Step: "adopt", OperationID: p.OperationID, VMID: record.VMID, Spec: &p.Next, Layout: &layout, Domain: p.TargetDomain, History: history})
		}
		if err != nil {
			return runningClusterVMMigration(p.OperationID, "VM "+record.VMID+" runs on host "+p.TargetHostID+"; Core is still recording it there: "+placementError(err))
		}
	}
	_, releaseErr := clusterVMMigrateCall(ctx, s, membership, p.SourceHostID, clusterVMMigrateStep{Step: "release", OperationID: p.OperationID, VMID: record.VMID, Live: p.Live, Spec: &previous, Copy: p.Copy})
	if !p.Activated {
		if _, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{Step: "activate", OperationID: p.OperationID, VMID: record.VMID, Spec: &p.Next}); err != nil {
			return runningClusterVMMigration(p.OperationID, "VM "+record.VMID+" runs on host "+p.TargetHostID+"; its volumes are not yet held exclusively there or its console clipboard channel is not yet restored: "+placementError(err))
		}
		if err := updateClusterVMMigration(s, record.VMID, p.OperationID, func(r *clusterVMRecord) { r.PendingMigration.Adopted, r.PendingMigration.Activated = true, true }); err != nil {
			return attentionClusterVMMigration(p.OperationID, err.Error())
		}
	}
	if p.Copy != nil {
		if _, err := clusterVMMigrateCall(ctx, s, membership, p.TargetHostID, clusterVMMigrateStep{Step: "disk-finish", OperationID: p.OperationID, VMID: record.VMID, Spec: &p.Next, Copy: &clusterVMCopy{TransferID: p.Copy.TransferID}}); err != nil {
			return runningClusterVMMigration(p.OperationID, "VM "+record.VMID+" runs on host "+p.TargetHostID+"; Core is still cleaning up the copy there: "+placementError(err))
		}
	}
	if errors.Is(releaseErr, errClusterVMMigrateUnreachable) {
		if _, member := clusterMemberByID(membership, p.SourceHostID); member {
			return confirmedClusterVMMigration(ctx, s, record.VMID, done)
		}
	} else if releaseErr != nil {
		return runningClusterVMMigration(p.OperationID, "VM "+record.VMID+" was moved to host "+p.TargetHostID+"; host "+p.SourceHostID+" has not yet removed its old definition: "+placementError(releaseErr))
	}
	// The move stays recorded until its receipt, so the master's tick drives it again.
	if confirmed := confirmedClusterVMMigration(ctx, s, record.VMID, done); confirmed != done {
		return confirmed
	}
	if err := updateClusterVMMigration(s, record.VMID, p.OperationID, func(r *clusterVMRecord) { r.PendingMigration = nil }); err != nil {
		return attentionClusterVMMigration(p.OperationID, err.Error())
	}
	return done
}

// confirmedClusterVMMigration reports a finished move only once its VM's recovery manifest holds
// the VM on its new host; until then the move is still in progress.
func confirmedClusterVMMigration(ctx context.Context, s *Store, vmID string, done *clusterVMMigrationOutcome) *clusterVMMigrationOutcome {
	if done.Status != "succeeded" {
		return done
	}
	if err := confirmClusterStorageManifest(ctx, s, vmID, false); err != nil && !errors.Is(err, errClusterStorageManifestNotApplicable) {
		return runningClusterVMMigration(done.OperationID, "VM "+vmID+" was moved; Core is still recording it in its shared storage recovery manifest: "+placementError(err))
	}
	return done
}

func clusterVMMigrateObserve(ctx context.Context, s *Store, membership protocol.ClusterMembership, hostID, operationID, vmID string) (string, error) {
	reply, err := clusterVMMigrateCall(ctx, s, membership, hostID, clusterVMMigrateStep{Step: "observe", OperationID: operationID, VMID: vmID})
	recordClusterVMMigrateVersion(operationID, hostID, reply.CoreVersion)
	return reply.State, err
}

// Replication may publish newer native lease proofs while preserving the move's
// routing and lease configuration. No other membership change can reuse a plan.
func clusterVMMigrateMembershipProofRefresh(previous, current protocol.ClusterMembership) bool {
	oldMembers, newMembers := previous.Members, current.Members
	oldLease, newLease := previous.StorageLease, current.StorageLease
	previous.Members, current.Members = nil, nil
	previous.StorageLease, current.StorageLease = nil, nil
	if !reflect.DeepEqual(previous, current) || len(oldMembers) != len(newMembers) {
		return false
	}
	for i, old := range oldMembers {
		next := newMembers[i]
		if next.SanlockHostGeneration < old.SanlockHostGeneration {
			return false
		}
		old.SanlockHostGeneration = next.SanlockHostGeneration
		if !reflect.DeepEqual(old, next) {
			return false
		}
	}
	if oldLease == nil || newLease == nil {
		return oldLease == newLease
	}
	old, next := *oldLease, *newLease
	if next.PreparedGeneration < old.PreparedGeneration {
		return false
	}
	old.PreparedGeneration = next.PreparedGeneration
	return reflect.DeepEqual(old, next)
}

// A pre-upgrade Windows live move may already bind its target XML without a timing layout.
func clusterVMMigrateBoundAdoption(s *Store, step clusterVMMigrateStep) (bool, error) {
	if step.Step != "adopt" || step.Spec == nil || step.Layout == nil || len(step.Domain) == 0 {
		return false, nil
	}
	membership, err := Membership(s)
	if err != nil {
		return false, err
	}
	var records map[string]clusterVMRecord
	if membership.MasterHostID == s.State.HostID {
		clusterVMMu.Lock()
		state, loadErr := loadClusterVMs(s)
		clusterVMMu.Unlock()
		records, err = state.VMs, loadErr
	} else if replica, loadErr := loadClusterReplica(s); loadErr != nil {
		return false, loadErr
	} else if replica == nil {
		return false, errors.New("required replica unavailable")
	} else {
		err = json.Unmarshal(replica.Replica.VMs, &records)
	}
	if err != nil {
		return false, err
	}
	record := records[step.VMID]
	p := record.PendingMigration
	return p != nil && p.Live && p.Stage == clusterVMMigrateReleaseSource && p.OperationID == step.OperationID &&
		p.TargetHostID == step.Spec.HostID && reflect.DeepEqual(p.Next, *step.Spec) && reflect.DeepEqual(p.Layout, step.Layout) && bytes.Equal(p.TargetDomain, step.Domain), nil
}

func clusterVMMigrateTimingSensitive(step clusterVMMigrateStep) bool {
	if step.Spec == nil || step.Spec.GuestOS != "windows" && (step.Layout == nil || step.Layout.GuestTiming == nil) {
		return false
	}
	switch step.Step {
	case "admit", "preview-admit", "import", "import-retained", "adopt", "resolve", "resolve-settled":
		return true
	}
	return false
}

// clusterVMMigrateCall runs one step on hostID: in process on the master itself, otherwise over
// the authenticated peer route. errClusterVMMigrateUnreachable means no HTTP response at all; any
// other error is the host's own answer, which also proves the host is running.
func clusterVMMigrateCall(ctx context.Context, s *Store, membership protocol.ClusterMembership, hostID string, step clusterVMMigrateStep) (clusterVMMigrateReply, error) {
	settling, err := clusterVMMigrateBoundAdoption(s, step)
	if err != nil {
		return clusterVMMigrateReply{}, err
	}
	// Adoption settles the already-running domain; the timing check belongs before cutover.
	if !settling && clusterVMMigrateTimingSensitive(step) {
		if step.Layout == nil {
			return clusterVMMigrateReply{}, errors.New("Windows VM has no observed guest timing layout; refresh its owner layout")
		}
		if err := step.Layout.ValidateGuestTiming(); err != nil {
			return clusterVMMigrateReply{}, err
		}
	}
	if step.Step != "observe" && step.Step != clusterVMMigrateCheckStoppedCheckpoints && step.Step != "admit" && step.Step != "preview-admit" && step.Step != "progress" && !clusterVMDiskReadStep(step.Step) && !strings.HasPrefix(step.Step, clusterRecoveryStepPrefix) {
		if err := confirmClusterVMMigrationReplica(ctx, s, step.VMID, step.OperationID); err != nil {
			return clusterVMMigrateReply{}, err
		}
		current, err := Membership(s)
		if err != nil || !clusterVMMigrateMembershipProofRefresh(membership, current) {
			return clusterVMMigrateReply{}, errClusterVMMigrateReplica
		}
		membership = current
	}
	timeout := time.Minute
	switch step.Step {
	case "import", "import-retained", "resolve", "resolve-settled", "adopt":
		timeout = 5 * time.Minute
	case "migrate":
		timeout = 6 * time.Hour
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if hostID == s.State.HostID {
		return clusterVMMigrateLocal(ctx, s, step)
	}
	member, ok := clusterMemberByID(membership, hostID)
	if !ok {
		return clusterVMMigrateReply{}, errClusterVMMigrateUnreachable
	}
	if member.PeerOrigin == "" {
		if step.Step == "observe" {
			return clusterVMMigrateReply{}, fmt.Errorf("%w for host %s", errClusterVMMigrateProbeUnavailable, hostID)
		}
		return clusterVMMigrateReply{}, errClusterVMMigrateUnreachable
	}
	client, err := ClusterMemberPeerClient(s, member.PeerOrigin, hostID)
	if err != nil {
		if step.Step == "observe" {
			return clusterVMMigrateReply{}, fmt.Errorf("%w for host %s: %v", errClusterVMMigrateProbeUnavailable, hostID, err)
		}
		return clusterVMMigrateReply{}, errClusterVMMigrateUnreachable
	}
	defer client.CloseIdleConnections()
	// A host that completes the TLS handshake is running, even if it then drops the request: it
	// must not stay confirmed powered off, which would excuse its probe or the source's abort.
	var peerAnswered atomic.Bool
	if step.Step == "observe" || step.Step == "disk-abort" {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
				if err == nil {
					peerAnswered.Store(true)
				}
			},
		})
	}
	// An import or a live migration outlasts the peer client's own bound; the step's
	// context bounds the request instead.
	client.Timeout = 0
	body, err := json.Marshal(step)
	if err != nil {
		return clusterVMMigrateReply{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(member.PeerOrigin, "/")+clusterVMMigratePath, bytes.NewReader(body))
	if err != nil {
		return clusterVMMigrateReply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := client.Do(req)
	if err != nil {
		var persistenceErr *clusterHostLivenessPersistenceError
		if errors.As(err, &persistenceErr) {
			return clusterVMMigrateReply{}, persistenceErr
		}
		var identityErr clusterPeerIdentityError
		if step.Step == "observe" && errors.As(err, &identityErr) {
			return clusterVMMigrateReply{}, fmt.Errorf("%w for host %s: %v", errClusterVMMigrateProbeUnavailable, hostID, err)
		}
		if peerAnswered.Load() {
			if err := clearClusterHostPoweredOff(s, hostID); err != nil {
				return clusterVMMigrateReply{}, err
			}
			return clusterVMMigrateReply{}, fmt.Errorf("host %s answered the VM move step %s over TLS", hostID, step.Step)
		}
		return clusterVMMigrateReply{}, errClusterVMMigrateUnreachable
	}
	defer response.Body.Close()
	var reply clusterVMMigrateReply
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, clusterVMMigrateLimit)).Decode(&reply)
	if response.StatusCode == http.StatusConflict && decodeErr == nil && reply.Error != "" {
		return reply, errors.New(reply.Error)
	}
	if response.StatusCode == http.StatusServiceUnavailable && decodeErr == nil && reply.Error != "" {
		return reply, fmt.Errorf("%w: %s", errClusterVMMigrateRetry, reply.Error)
	}
	if response.StatusCode != http.StatusOK || decodeErr != nil || reply.Step != step.Step || reply.OperationID != step.OperationID || reply.VMID != step.VMID {
		return clusterVMMigrateReply{}, fmt.Errorf("host %s answered the VM move step %s without a usable reply (HTTP %d)", hostID, step.Step, response.StatusCode)
	}
	if (step.Step == "admit" || step.Step == "preview-admit" || step.Step == "import" || step.Step == "import-retained") &&
		!slices.Equal(reply.SnapshotMediaArtifactIDs, step.SnapshotMediaArtifactIDs) {
		return reply, errors.New("target host did not confirm the snapshot ISO artifact placement")
	}
	return reply, nil
}

func clusterVMMigrateLocal(ctx context.Context, s *Store, step clusterVMMigrateStep) (clusterVMMigrateReply, error) {
	reply := clusterVMMigrateReply{Step: step.Step, OperationID: step.OperationID, VMID: step.VMID, CoreVersion: clusterVMCoreVersion}
	readOnlySource := step.Step == "observe" || step.Step == "progress" || step.Step == clusterVMMigrateCheckStoppedCheckpoints
	if !readOnlySource && step.Step != "fence-idle" {
		var release func()
		var guardErr error
		ctx, release, guardErr = vmhost.WithBondStorageConsumer(ctx, s.dir)
		if guardErr != nil {
			return reply, guardErr
		}
		defer release()
	}
	if strings.HasPrefix(step.Step, clusterRecoveryStepPrefix) {
		return clusterRecoveryStepLocal(ctx, s, step, reply)
	}
	if !uuidLike(step.VMID) || !validClusterVMUpdateOperation(step.OperationID) || !readOnlySource && step.Step != "fence-idle" && (step.Spec == nil || step.Spec.ID != step.VMID) {
		return reply, errors.New("invalid VM move step")
	}
	var err error
	switch step.Step {
	case "observe":
		reply.State, err = clusterVMMigrateNative.observe(ctx, s, step.VMID)
	case clusterVMMigrateCheckStoppedCheckpoints:
		probe, cancel := context.WithTimeout(ctx, clusterVMPreviewProbeWindow)
		defer cancel()
		err = clusterVMMigrateNative.checkStoppedCheckpoints(probe, s, step.VMID)
	case "fence-idle":
		err = fenceClusterVMMigrateSourceIdle(ctx, s, step)
	case "export":
		var layout vmhost.MigrationLayout
		if err = localClusterVMBackupRefusal(s, step.VMID); err != nil {
			break
		}
		if layout, err = clusterVMMigrateNative.export(ctx, s, step); err == nil {
			reply.Layout = &layout
		}
	case "share":
		err = clusterVMMigrateNative.share(ctx, s, step)
	case "admit", "preview-admit":
		if step.Spec.HostID != s.State.HostID {
			return reply, errors.New("invalid VM move step")
		}
		if err = clusterVMAdmitCompat(ctx, s, step, &reply); err != nil {
			return reply, err
		}
		if err = clusterVMMoveRecordRefusal(ctx, s, step); err != nil {
			return reply, err
		}
		reply.Storage, err = clusterVMMigrateNative.admit(ctx, s, step)
		if err == nil {
			reply.SnapshotMediaArtifactIDs = slices.Clone(step.SnapshotMediaArtifactIDs)
		}
	case "import", "import-retained":
		if step.Layout == nil || step.Spec.HostID != s.State.HostID || (step.Step == "import-retained") != (len(step.Layout.Retained) != 0) {
			return reply, errors.New("invalid VM move step")
		}
		// The guest arrives here, starting a new period for this host's stopped report.
		forgetClusterVMStopped(s, step.VMID)
		reply.Storage, reply.Domain, reply.TPM, err = clusterVMMigrateNative.importVM(ctx, s, step)
		if err == nil {
			reply.SnapshotMediaArtifactIDs = slices.Clone(step.SnapshotMediaArtifactIDs)
		}
	case "migrate":
		if len(step.Domain) == 0 || !strings.HasPrefix(step.Destination, "qemu+tls://") || !strings.HasPrefix(step.MigrateURI, "tcp://") {
			return reply, errors.New("invalid VM move step")
		}
		err = runClusterVMMigrateSource(ctx, s, step)
	case "progress":
		// Read-only beside the migrate step it watches: it takes none of that step's locks.
		var progress protocol.ClusterVMMigrationProgress
		if progress, err = clusterVMMigrateNative.progress(ctx, s, step.VMID); err == nil {
			reply.Progress = &progress
		}
	case "adopt":
		if step.Layout == nil || len(step.Domain) == 0 || step.Spec.HostID != s.State.HostID {
			return reply, errors.New("invalid VM move step")
		}
		err = clusterVMMigrateNative.adopt(ctx, s, step)
	case "history":
		if step.Spec.HostID != s.State.HostID {
			return reply, errors.New("invalid VM move step")
		}
		err = clusterVMMigrateNative.history(ctx, s, step)
	case "resolve", "resolve-settled":
		if step.Layout == nil || step.Reservation == nil || len(step.Intent) == 0 || (step.Step == "resolve-settled") != (step.SnapshotSettlement != "") {
			return reply, errors.New("invalid VM move step")
		}
		var resolution vmhost.OrphanSnapshotResolution
		if resolution, err = resolveClusterVMMigrationDetached(ctx, s, step); err == nil {
			reply.Resolution = &resolution
		}
	case "release":
		err = clusterVMMigrateNative.release(ctx, s, step)
	case "activate":
		err = clusterVMMigrateNative.activate(ctx, s, step)
	case "deactivate":
		err = clusterVMMigrateNative.deactivate(ctx, s, step)
	case "abort":
		err = clusterVMMigrateNative.abort(ctx, s, step)
	case "disk-sizes", "disk-targets", "disk-reserve", "disk-send", "disk-status", "disk-abort", "disk-install", "disk-finish":
		onTarget := step.Step == "disk-targets" || step.Step == "disk-reserve" || step.Step == "disk-install" || step.Step == "disk-finish"
		if step.Copy == nil || step.Step == "disk-send" && step.Send == nil || onTarget && step.Spec.HostID != s.State.HostID {
			return reply, errors.New("invalid VM move step")
		}
		var disks clusterVMMigrateDisks
		disks, err = clusterVMMigrateNative.disks(ctx, s, step)
		reply.Disks = &disks
	default:
		return reply, errors.New("invalid VM move step")
	}
	return reply, err
}

// A source handler owns its launch claim before any native preparation. Native
// Job type: None alone cannot rule out that handler launching a moment later.
// Receipts also fence a migrate RPC delayed until after idle was acknowledged.
type clusterVMMigrateSourceReceipt struct {
	OperationID string `json:"operation_id"`
	Digest      string `json:"digest,omitempty"`
	Instance    string `json:"instance"`
	Fenced      bool   `json:"fenced,omitempty"`
	Error       string `json:"error,omitempty"`
}

type clusterVMMigrateSourceState struct {
	Active  *clusterVMMigrateSourceReceipt           `json:"active,omitempty"`
	Results map[string]clusterVMMigrateSourceReceipt `json:"results"`
}

type clusterVMMigrateSourceRuntime struct {
	sync.Mutex
	running        string
	done           chan struct{}
	completed      string
	completedError string
}

var (
	clusterVMMigrateSourceMu            sync.Mutex
	clusterVMMigrateSources             = map[string]*clusterVMMigrateSourceRuntime{}
	clusterVMMigrateSourceInstanceOnce  sync.Once
	clusterVMMigrateSourceInstance      string
	clusterVMMigrateSourceInstanceError error
)

func clusterVMMigrateSourceProcess() (string, error) {
	clusterVMMigrateSourceInstanceOnce.Do(func() {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			clusterVMMigrateSourceInstanceError = err
			return
		}
		clusterVMMigrateSourceInstance = fmt.Sprintf("%x", nonce)
	})
	return clusterVMMigrateSourceInstance, clusterVMMigrateSourceInstanceError
}

func clusterVMMigrateSourceRuntimeFor(s *Store, vmID string) *clusterVMMigrateSourceRuntime {
	key := filepath.Join(s.dir, "cluster/vm-source-claims", vmID+".json")
	clusterVMMigrateSourceMu.Lock()
	defer clusterVMMigrateSourceMu.Unlock()
	runtime := clusterVMMigrateSources[key]
	if runtime == nil {
		runtime = &clusterVMMigrateSourceRuntime{}
		clusterVMMigrateSources[key] = runtime
	}
	return runtime
}

func loadClusterVMMigrateSource(s *Store, vmID string) (clusterVMMigrateSourceState, error) {
	state := clusterVMMigrateSourceState{Results: map[string]clusterVMMigrateSourceReceipt{}}
	data, err := os.ReadFile(filepath.Join(s.dir, "cluster/vm-source-claims", vmID+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	state = clusterVMMigrateSourceState{}
	if err = json.Unmarshal(data, &state); err != nil {
		return state, err
	}
	if state.Results == nil {
		return state, errors.New("source migration receipt state is incomplete")
	}
	valid := func(receipt clusterVMMigrateSourceReceipt) bool {
		return validClusterVMUpdateOperation(receipt.OperationID) && receipt.Instance != "" &&
			(len(receipt.Digest) == 64 || receipt.Fenced && receipt.Digest == "")
	}
	if state.Active != nil && (!valid(*state.Active) || state.Active.Fenced) {
		return state, errors.New("source migration launch claim is invalid")
	}
	for operationID, receipt := range state.Results {
		if receipt.OperationID != operationID || !valid(receipt) {
			return state, errors.New("source migration receipt is invalid")
		}
	}
	return state, nil
}

func saveClusterVMMigrateSource(s *Store, vmID string, state clusterVMMigrateSourceState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.dir, "cluster/vm-source-claims")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return vmhost.AtomicWrite(filepath.Join(dir, vmID+".json"), data, 0600)
}

func clusterVMMigrateSourceResult(receipt clusterVMMigrateSourceReceipt) error {
	if receipt.Fenced {
		return errors.New("source migration launch was fenced; this operation cannot launch again")
	}
	if receipt.Error != "" {
		return errors.New(receipt.Error)
	}
	return nil
}

// No native call is repeated from an interrupted receipt. A different process
// incarnation proves the old handler cannot launch; native idle is still required
// before an interrupted claim can be sealed or a later operation admitted.
func clusterVMMigrateSourceHandlerEnded(runtime *clusterVMMigrateSourceRuntime, receipt clusterVMMigrateSourceReceipt, instance string) bool {
	return receipt.Instance != instance || runtime.completed == receipt.OperationID
}

func settleClusterVMMigrateSourceClaim(state *clusterVMMigrateSourceState, runtime *clusterVMMigrateSourceRuntime) {
	receipt := *state.Active
	if runtime.completed == receipt.OperationID {
		receipt.Error = runtime.completedError
	} else {
		receipt.Fenced = true
	}
	state.Results[receipt.OperationID] = receipt
	state.Active = nil
}

func runClusterVMMigrateSource(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	instance, err := clusterVMMigrateSourceProcess()
	if err != nil {
		return err
	}
	body, err := json.Marshal(step)
	if err != nil {
		return err
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(body))
	runtime := clusterVMMigrateSourceRuntimeFor(s, step.VMID)
	runtime.Lock()
	state, err := loadClusterVMMigrateSource(s, step.VMID)
	if err != nil {
		runtime.Unlock()
		return err
	}
	if receipt, ok := state.Results[step.OperationID]; ok {
		runtime.Unlock()
		if receipt.Digest != "" && receipt.Digest != digest {
			return errors.New("source migration operation was reused with another request")
		}
		return clusterVMMigrateSourceResult(receipt)
	}
	if state.Active != nil && state.Active.OperationID == step.OperationID && state.Active.Digest != digest {
		runtime.Unlock()
		return errors.New("source migration operation was reused with another request")
	}
	if runtime.running != "" {
		if runtime.running != step.OperationID {
			runtime.Unlock()
			return errors.New("another source migration handler can still launch for this VM")
		}
		done := runtime.done
		runtime.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return runClusterVMMigrateSource(ctx, s, step)
		}
	}
	if state.Active != nil {
		if state.Active.OperationID == step.OperationID || !clusterVMMigrateSourceHandlerEnded(runtime, *state.Active, instance) {
			runtime.Unlock()
			return errors.New("an interrupted source migration claim needs idle fencing before another launch")
		}
		if err := clusterVMMigrateNative.jobIdle(ctx, s, step.VMID); err != nil {
			runtime.Unlock()
			return err
		}
		settleClusterVMMigrateSourceClaim(&state, runtime)
	}
	receipt := clusterVMMigrateSourceReceipt{OperationID: step.OperationID, Digest: digest, Instance: instance}
	state.Active = &receipt
	if err := saveClusterVMMigrateSource(s, step.VMID, state); err != nil {
		// Even a possibly published claim cannot launch after this return.
		runtime.completed, runtime.completedError = step.OperationID, placementError(err)
		runtime.Unlock()
		return err
	}
	runtime.running, runtime.done = step.OperationID, make(chan struct{})
	runtime.Unlock()

	nativeErr := clusterVMMigrateNative.migrate(ctx, s, step)
	runtime.Lock()
	defer runtime.Unlock()
	runtime.running, runtime.completed = "", step.OperationID
	runtime.completedError = ""
	if nativeErr != nil {
		runtime.completedError = placementError(nativeErr)
	}
	defer close(runtime.done)
	state, err = loadClusterVMMigrateSource(s, step.VMID)
	if err != nil {
		return errors.Join(nativeErr, err)
	}
	if state.Active == nil || state.Active.OperationID != step.OperationID || state.Active.Digest != digest {
		return errors.New("source migration launch claim changed before its outcome was recorded")
	}
	settleClusterVMMigrateSourceClaim(&state, runtime)
	if err := saveClusterVMMigrateSource(s, step.VMID, state); err != nil {
		return errors.Join(nativeErr, err)
	}
	return nativeErr
}

func fenceClusterVMMigrateSourceIdle(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	instance, err := clusterVMMigrateSourceProcess()
	if err != nil {
		return err
	}
	runtime := clusterVMMigrateSourceRuntimeFor(s, step.VMID)
	runtime.Lock()
	defer runtime.Unlock()
	if runtime.running != "" {
		return errors.New("an accepted source migration handler can still launch for this VM")
	}
	state, err := loadClusterVMMigrateSource(s, step.VMID)
	if err != nil {
		return err
	}
	if state.Active != nil && (state.Active.OperationID != step.OperationID || !clusterVMMigrateSourceHandlerEnded(runtime, *state.Active, instance)) {
		return errors.New("source migration launch state is unknown; idle cannot be acknowledged")
	}
	if err := clusterVMMigrateNative.jobIdle(ctx, s, step.VMID); err != nil {
		return err
	}
	if state.Active != nil {
		settleClusterVMMigrateSourceClaim(&state, runtime)
	} else if _, ok := state.Results[step.OperationID]; ok {
		return nil
	} else {
		state.Results[step.OperationID] = clusterVMMigrateSourceReceipt{OperationID: step.OperationID, Instance: instance, Fenced: true}
	}
	return saveClusterVMMigrateSource(s, step.VMID, state)
}

// clusterVMResolves are the resolve steps this host runs for the cluster master, by move. Their work is
// detached from the master's request: a current-leaf delete's commit can outlast any request, and
// one cut off part way would only start over. The master asks again until it has the outcome,
// which ResolveOrphanSnapshot gives a repeat unchanged.
var (
	clusterVMResolveMu sync.Mutex
	clusterVMResolves  = map[string]*clusterVMResolve{}
)

type clusterVMResolve struct {
	done       chan struct{}
	resolution vmhost.OrphanSnapshotResolution
	err        error
}

// clusterVMResolveWait is how long a resolve step waits for its work before it answers that the
// work goes on, well within the master's bound on the request.
var clusterVMResolveWait = time.Minute

func resolveClusterVMMigrationDetached(ctx context.Context, s *Store, step clusterVMMigrateStep) (vmhost.OrphanSnapshotResolution, error) {
	clusterVMResolveMu.Lock()
	job := clusterVMResolves[step.OperationID]
	if job == nil {
		job = &clusterVMResolve{done: make(chan struct{})}
		clusterVMResolves[step.OperationID] = job
		go func() {
			job.resolution, job.err = clusterVMMigrateNative.resolve(context.WithoutCancel(ctx), s, step)
			close(job.done)
		}()
	}
	clusterVMResolveMu.Unlock()
	select {
	case <-job.done:
	case <-ctx.Done():
		return vmhost.OrphanSnapshotResolution{}, ctx.Err()
	case <-time.After(clusterVMResolveWait):
		return vmhost.OrphanSnapshotResolution{}, errors.New("host " + s.State.HostID + " is still resolving it; Core asks again")
	}
	clusterVMResolveMu.Lock()
	if clusterVMResolves[step.OperationID] == job {
		delete(clusterVMResolves, step.OperationID)
	}
	clusterVMResolveMu.Unlock()
	return job.resolution, job.err
}

// ClusterVMMigrateHandler runs one step of a move for the current cluster master only.
func ClusterVMMigrateHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthenticateClusterMaster(s, r); err != nil {
			http.Error(w, "cluster master rejected", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var step clusterVMMigrateStep
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, clusterVMMigrateLimit)).Decode(&step) != nil {
			http.Error(w, "invalid VM move step", http.StatusBadRequest)
			return
		}
		reply, err := clusterVMMigrateLocal(r.Context(), s, step)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			reply.Error = placementError(err)
			status := http.StatusConflict
			if errors.Is(err, errClusterVMMigrateRetry) {
				status = http.StatusServiceUnavailable
			}
			w.WriteHeader(status)
		}
		_ = json.NewEncoder(w).Encode(reply)
	})
}

// recordClusterHostsPoweredOff keeps the operator's confirmation that hosts are powered off, which
// is what allows their VMs to be relocated without them and excuses them from acknowledging
// authority replicas (clusterAuthorityReplicaAckRequired). Hearing from a host again clears it.
var saveClusterHostsPoweredOff = saveClusterVMs

func recordClusterHostsPoweredOff(s *Store, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	return recordClusterHostsPoweredOffLocked(s, hosts)
}

func recordClusterHostsPoweredOffIfUnchanged(s *Store, hosts []string, epochs map[string]uint64) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	if !clusterHostLivenessEpochsUnchangedLocked(s, hosts, epochs) {
		return errors.New("a host answered after its powered-off probe; retry confirmation")
	}
	return recordClusterHostsPoweredOffLocked(s, hosts)
}

func recordClusterHostsPoweredOffLocked(s *Store, hosts []string) error {
	state, err := loadClusterVMs(s)
	if err != nil {
		return errors.New("the powered-off confirmation could not be recorded durably; retry it")
	}
	return saveClusterHostsPoweredOffLocked(s, state, hosts, time.Now().UTC())
}

func saveClusterHostsPoweredOffLocked(s *Store, state clusterVMState, hosts []string, confirmedAt time.Time) error {
	if state.PoweredOff == nil {
		state.PoweredOff = map[string]time.Time{}
	}
	for _, host := range hosts {
		state.PoweredOff[host] = confirmedAt
	}
	if err := saveClusterHostsPoweredOff(s, state); err != nil {
		return errors.New("the powered-off confirmation could not be recorded durably; retry it")
	}
	deleteClusterVMPoweredOffCache(s.dir)
	acceptClusterHostsPoweredOffLocked(s, hosts)
	return nil
}

// clearClusterHostPoweredOff forgets a confirmation once the host is heard from: a host that
// answers is running, and its VMs move only with its own participation again.
func clearClusterHostPoweredOff(s *Store, host string) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	return clearClusterHostPoweredOffLocked(s, host)
}

func clearClusterHostPoweredOffLocked(s *Store, host string) error {
	observeClusterHostLivenessLocked(s, host)
	info, err := os.Stat(clusterVMFile(s))
	if os.IsNotExist(err) {
		deleteClusterVMPoweredOffCache(s.dir)
		return nil
	}
	if err != nil {
		deleteClusterVMPoweredOffCache(s.dir)
		return err
	}
	if curStamp, stampOK := clusterVMFileStampFromInfo(info); stampOK {
		if entry, ok := getClusterVMPoweredOffCache(s.dir); ok && entry.statTrustable && entry.stamp == curStamp {
			if _, off := entry.poweredOff[host]; !off {
				return nil
			}
		}
	}
	state, readStamp, exists, statTrustable, err := loadClusterVMsWithStamp(s)
	if err != nil {
		deleteClusterVMPoweredOffCache(s.dir)
		return err
	}
	if !exists {
		deleteClusterVMPoweredOffCache(s.dir)
		return nil
	}
	setClusterVMPoweredOffCache(s.dir, readStamp, clonePoweredOff(state.PoweredOff), statTrustable)
	if _, ok := state.PoweredOff[host]; !ok {
		return nil
	}
	delete(state.PoweredOff, host)
	if err := saveClusterHostsPoweredOff(s, state); err != nil {
		return err
	}
	deleteClusterVMPoweredOffCache(s.dir)
	return nil
}

func clusterHostPoweredOff(s *Store, host string) bool {
	_, ok := clusterHostsPoweredOff(s)[host]
	return ok
}

// clusterHostsPoweredOff is the master's record of hosts confirmed powered off, or nil when it
// cannot be read, so that nothing is then excused for being off.
func clusterHostsPoweredOff(s *Store) map[string]time.Time {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	info, err := os.Stat(clusterVMFile(s))
	if os.IsNotExist(err) {
		deleteClusterVMPoweredOffCache(s.dir)
		return nil
	}
	if err != nil {
		deleteClusterVMPoweredOffCache(s.dir)
		return nil
	}
	var src map[string]time.Time
	cacheHit := false
	if curStamp, stampOK := clusterVMFileStampFromInfo(info); stampOK {
		if entry, ok := getClusterVMPoweredOffCache(s.dir); ok && entry.statTrustable && entry.stamp == curStamp {
			src = entry.poweredOff
			cacheHit = true
		}
	}
	if !cacheHit {
		state, readStamp, exists, statTrustable, err := loadClusterVMsWithStamp(s)
		if err != nil {
			deleteClusterVMPoweredOffCache(s.dir)
			return nil
		}
		if !exists {
			deleteClusterVMPoweredOffCache(s.dir)
			return nil
		}
		setClusterVMPoweredOffCache(s.dir, readStamp, clonePoweredOff(state.PoweredOff), statTrustable)
		src = state.PoweredOff
	}
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]time.Time, len(src))
	for host, at := range src {
		if !clusterHostPoweredOffInvalidatedLocked(s, host) {
			out[host] = at
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ClusterVMOwnerInventory is the master's owner of every cluster VM and its recorded moves, for a
// fresh Controller to recover each VM definition and owner. Members report nothing. Failed moves
// still undoing (stage abort-target) are reported with SourceUndone and TargetUndone so callers can
// see which host's undo remains pending and offer source powered-off confirmation when needed. A
// move migrating carries the last reading of the live transfer this master runs, when there is one.
func ClusterVMOwnerInventory(s *Store) ([]protocol.ClusterVMOwnership, []protocol.ClusterVMMigration, bool, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil, nil, false, err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, nil, false, err
	}
	owners := make([]protocol.ClusterVMOwnership, 0, len(state.VMs))
	conflicts := clusterVMConflicts(state, membership.Members)
	var moves []protocol.ClusterVMMigration
	for id, record := range state.VMs {
		if p := record.PendingMigration; p != nil && p.Stage == clusterVMMigrateImport {
			continue // Not a VM of this cluster until its import records it.
		}
		spec := record.Spec
		spec.ID, spec.ClusterID, spec.HostID = id, record.ClusterID, record.HostID
		spec.StartAfterCreate = false
		owners = append(owners, protocol.ClusterVMOwnership{Spec: &spec, VMID: id, HostID: record.HostID, Revision: record.Spec.Revision, ClusterID: record.ClusterID, SourceClusterID: record.SourceClusterID, Conflict: conflicts[id]})
		if p := record.PendingMigration; p != nil {
			move := protocol.ClusterVMMigration{VMID: id, OperationID: p.OperationID, SourceHostID: p.SourceHostID, TargetHostID: p.TargetHostID, Live: p.Live, Stage: p.Stage, Retargetable: p.Stage == clusterVMMigrateTargetDefined && (p.Resolving || p.Resolved), SnapshotSettlement: clusterVMSnapshotSettlementState(s, record), SourceUndone: p.SourceUndone, TargetUndone: p.TargetUndone}
			move.SourceCoreVersion, move.TargetCoreVersion = clusterVMMigrateHostVersions(p.OperationID, p.SourceHostID, p.TargetHostID)
			if p.Copy != nil {
				move.Copies = p.Copy.Display
			}
			if p.Stage == clusterVMMigrateMigrating || p.Stage == clusterVMMigrateCopyDisks {
				clusterVMMigrateProgressMu.Lock()
				if progress, ok := clusterVMMigrateProgress[p.OperationID]; ok {
					if age := time.Since(progress.ObservedAt); age < 0 || age > clusterVMMigrateProgressStale {
						progress.BytesPerSecond = 0
					}
					move.Progress = &progress
				}
				clusterVMMigrateProgressMu.Unlock()
			}
			moves = append(moves, move)
		}
	}
	return owners, moves, true, nil
}

type nativeClusterVMMigrate struct{}

func (nativeClusterVMMigrate) engine(s *Store) *vmhost.ManagedEngine {
	return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
}

func (nativeClusterVMMigrate) observe(ctx context.Context, _ *Store, vmID string) (string, error) {
	return vmhost.MigrationDomainState(ctx, vmID)
}

func (n nativeClusterVMMigrate) checkStoppedCheckpoints(ctx context.Context, s *Store, vmID string) error {
	return n.engine(s).CheckStoppedVMCheckpoints(ctx, vmID)
}

func (nativeClusterVMMigrate) jobIdle(ctx context.Context, _ *Store, vmID string) error {
	return vmhost.MigrationJobIdle(ctx, vmID)
}

func (n nativeClusterVMMigrate) export(ctx context.Context, s *Store, step clusterVMMigrateStep) (vmhost.MigrationLayout, error) {
	if step.Live {
		if err := ensureClusterLibvirtTLSReady(ctx, s); err != nil {
			return vmhost.MigrationLayout{}, err
		}
	}
	state, err := vmhost.MigrationDomainState(ctx, step.VMID)
	if err != nil {
		return vmhost.MigrationLayout{}, err
	}
	want := map[bool]string{true: "running", false: "shut off"}[step.Live]
	if state != want {
		return vmhost.MigrationLayout{}, errors.New("VM " + step.VMID + " is " + state + " on host " + s.State.HostID + " and changed while the move was prepared; retry the move")
	}
	layout, err := n.engine(s).MigrationLayout(ctx, step.VMID, true, "")
	if err != nil {
		return layout, err
	}
	// Taking the layout waited for any start or snapshot holding the operations lock, and a later
	// one's fence sees this move in the records, so what still matches here stays so.
	if state, err = vmhost.MigrationDomainState(ctx, step.VMID); err != nil || state != want {
		return vmhost.MigrationLayout{}, errors.New("VM " + step.VMID + " changed state on host " + s.State.HostID + " while the move was prepared; retry the move")
	}
	// A relocation carries the points the master's history holds; the live path checks its own.
	if !step.Live {
		if err = n.checkStoppedCheckpoints(ctx, s, step.VMID); err != nil {
			return vmhost.MigrationLayout{}, err
		}
		if err = requireClusterVMHistoryNative(ctx, s, step.VMID, step.HistoryNativeSHA256); err != nil {
			return vmhost.MigrationLayout{}, err
		}
	}
	return layout, nil
}

// share holds the running guest's shared LVM volumes shared, so the target of its live move
// can activate them too.
func (n nativeClusterVMMigrate) share(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	return n.engine(s).ActivateVMVolumes(ctx, *step.Spec, true)
}

func clusterVMMigrateTargetTiming(step clusterVMMigrateStep) ([]*vmhost.GuestTiming, error) {
	if step.Layout == nil {
		if step.Spec.GuestOS == "windows" {
			return nil, errors.New("Windows VM has no observed guest timing layout; refresh its owner layout")
		}
		return nil, nil
	}
	if err := step.Layout.ValidateGuestTiming(); err != nil || step.Layout.GuestTiming == nil {
		return nil, err
	}
	return []*vmhost.GuestTiming{step.Layout.GuestTiming}, nil
}

// admit is every refusal of the target for a VM arriving with step's definition, checked before
// anything changes: the import checks it again, and a relocation that resolves its dead owner's
// snapshot operation checks it first.
func (n nativeClusterVMMigrate) admit(ctx context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, error) {
	if err := requireClusterStartPath(s); err != nil {
		return nil, errors.New("target host " + s.State.HostID + " is restricted until its cluster authority is reconciled")
	}
	if err := clusterHostInMaintenance(s, s.State.HostID); err != nil {
		return nil, errors.New("target host " + s.State.HostID + " is in maintenance mode")
	}
	checkTLS := func() error {
		if step.Step == "preview-admit" {
			return clusterLibvirtTLSReady(s)
		}
		return ensureClusterLibvirtTLSReady(ctx, s)
	}
	timingSensitive := step.Spec.GuestOS == "windows" || step.Layout != nil && step.Layout.GuestTiming != nil
	if step.Live && !timingSensitive {
		if err := checkTLS(); err != nil {
			return nil, err
		}
	}
	timing, err := clusterVMMigrateTargetTiming(step)
	if err != nil {
		return nil, err
	}
	// A private network NIC is admitted only with the master's readiness evidence, as on import.
	placement, err := privateNetworkExecutionContext(ctx, s, *step.Spec)
	if err != nil {
		return nil, errors.New("target placement refused: " + placementError(err))
	}
	storage, err := n.engine(s).CheckVMMigratePlacement(placement, step.OperationID, *step.Spec, step.SnapshotDependencies, step.SnapshotMediaArtifactIDs, timing...)
	if err != nil {
		return nil, errors.New("target placement refused: " + placementError(err))
	}
	if step.Live && timingSensitive {
		if err := checkTLS(); err != nil {
			return nil, err
		}
	}
	return storage, nil
}

// importedVMSanlockResources is vmhost.WithImportedVMSanlockResources; a test replaces it to see it used.
var importedVMSanlockResources = vmhost.WithImportedVMSanlockResources

// importExecutionContext is the import step's execution context. A VM arriving from another site
// creates its NFS lease files for this cluster, as one imported from another cluster's storage
// does (AdoptMigratedVM).
func importExecutionContext(ctx context.Context, s *Store, step clusterVMMigrateStep) (context.Context, error) {
	execution, err := clusterVMExecutionContext(ctx, s, *step.Spec)
	if err == nil && crossSiteImporting(s, step.OperationID) {
		execution = importedVMSanlockResources(execution)
	}
	return execution, err
}

func (n nativeClusterVMMigrate) importVM(ctx context.Context, s *Store, step clusterVMMigrateStep) ([]protocol.StorageRegistration, []byte, string, error) {
	spec, engine := *step.Spec, n.engine(s)
	storage, err := n.admit(ctx, s, step)
	if err != nil {
		return nil, nil, "", err
	}
	if step.Live {
		if _, admitted := engine.JournaledCommand(vmhost.MigrationJournalID(step.OperationID)); admitted {
			domain, tpm, replayErr := engine.AdmittedMigrationDomain(ctx, step.OperationID, spec)
			return storage, domain, tpm, replayErr
		}
	}
	execution, err := importExecutionContext(ctx, s, step)
	if err != nil {
		return nil, nil, "", err
	}
	if err = engine.ActivateVMVolumes(ctx, spec, true); err != nil {
		return nil, nil, "", err
	}
	// The VM arrives stopped or running; this boot's autostart pass must not start it.
	if _, err = ClaimClusterVMAutostartAttempt(s.dir, spec.ID); err != nil {
		return nil, nil, "", err
	}
	if step.Copy != nil {
		if err = n.importCopiedDisks(ctx, s, step); err != nil {
			return nil, nil, "", err
		}
	}
	if step.Live {
		domain, err := engine.MigrationDomainXML(execution, spec, *step.Layout)
		if err != nil {
			return nil, nil, "", err
		}
		tpm, err := engine.PrepareIncomingTPM(execution, step.OperationID, spec, *step.Layout)
		if err != nil {
			return nil, nil, "", err
		}
		// libvirt's prepare hook on this host consumes a start permit for the incoming guest.
		permit, err := randomPermit()
		if err == nil {
			err = vmhost.WriteClusterVMStartPermitAdmission(s.dir, s.State.ClusterID, s.State.HostID, spec.ID, step.Epoch, permit)
		}
		return storage, domain, tpm, err
	}
	if _, err = engine.AdoptMigratedVM(execution, step.OperationID, spec, *step.Layout, nil, step.History); err != nil {
		return nil, nil, "", err
	}
	return storage, nil, step.Layout.TPM, engine.DeactivateVMVolumes(ctx, spec)
}

// resolve settles a dead owner's pending snapshot operation from shared storage, holding the
// VM's volumes exclusively while it works.
func (n nativeClusterVMMigrate) resolve(ctx context.Context, s *Store, step clusterVMMigrateStep) (vmhost.OrphanSnapshotResolution, error) {
	execution, err := clusterVMExecutionContext(ctx, s, *step.Spec)
	if err != nil {
		return vmhost.OrphanSnapshotResolution{}, err
	}
	return n.engine(s).ResolveOrphanSnapshot(execution, step.OperationID, *step.Spec, *step.Layout, *step.Reservation, step.Intent, step.History, step.SnapshotSettlement)
}

// history stages items of the VM's snapshot history for the resolve, import or adopt step.
func (n nativeClusterVMMigrate) history(_ context.Context, s *Store, step clusterVMMigrateStep) error {
	items := make(map[string][]byte, len(step.HistoryItems))
	for _, item := range step.HistoryItems {
		items[item.SHA256] = item.Data
	}
	return n.engine(s).StageSnapshotHistory(step.OperationID, items)
}

func (n nativeClusterVMMigrate) migrate(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	if err := ensureClusterLibvirtTLSReady(ctx, s); err != nil {
		return err
	}
	var copyTargets []string
	if step.Copy != nil {
		for _, disk := range step.Copy.Disks {
			copyTargets = append(copyTargets, disk.Device)
		}
	}
	return n.engine(s).MigrateVMLive(ctx, step.VMID, step.Destination, step.MigrateURI, step.Domain, step.HistoryNativeSHA256, copyTargets)
}

func (nativeClusterVMMigrate) progress(ctx context.Context, _ *Store, vmID string) (protocol.ClusterVMMigrationProgress, error) {
	return vmhost.MigrationJobProgress(ctx, vmID)
}

func (n nativeClusterVMMigrate) adopt(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	if _, err := n.engine(s).AdoptMigratedVM(ctx, step.OperationID, *step.Spec, *step.Layout, step.Domain, step.History); err != nil {
		return err
	}
	return vmhost.RemoveClusterVMStartPermit(s.dir, step.VMID)
}

// release drops the moved VM from its old owner. Its volumes are released first, while the
// journals ReleaseMigratedVM archives still name every volume group of the VM's history: a live
// move's share step activated each of them shared, and the target takes them exclusively next.
func (n nativeClusterVMMigrate) release(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	engine := n.engine(s)
	if err := engine.DeactivateVMVolumes(ctx, *step.Spec); err != nil {
		return err
	}
	if err := engine.ReleaseMigratedVM(ctx, step.OperationID, step.VMID, step.Live); err != nil {
		return err
	}
	if step.Copy != nil {
		if err := n.releaseCopiedDisks(ctx, s, step); err != nil {
			return err
		}
	}
	return vmhost.RemoveClusterVMStartPermit(s.dir, step.VMID)
}

// activate settles the host the guest runs on after a live move, or after its undo: its
// snapshot metadata a failed migration detached is attached again, its volumes go back to
// exclusive activation (a no-op without shared LVM) and the console clipboard channel the
// migration unplugged is plugged back in.
func (n nativeClusterVMMigrate) activate(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	engine := n.engine(s)
	if err := engine.AttachSnapshotMetadata(ctx, step.VMID); err != nil {
		return err
	}
	if err := engine.ActivateVMVolumes(ctx, *step.Spec, false); err != nil {
		return err
	}
	return engine.RestoreConsoleChannel(ctx, step.VMID)
}

// deactivate releases the volumes of a guest that is not running here after a failed live move,
// attaching again the snapshot metadata the migration detached; DeactivateVMVolumes refuses
// unless libvirt shows it shut off or undefined.
func (n nativeClusterVMMigrate) deactivate(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	engine := n.engine(s)
	if err := engine.AttachSnapshotMetadata(ctx, step.VMID); err != nil {
		return err
	}
	return engine.DeactivateVMVolumes(ctx, *step.Spec)
}

// abort undoes the target's part of a move; a live one also removes the TPM container it recorded
// preparing for the incoming guest.
func (n nativeClusterVMMigrate) abort(ctx context.Context, s *Store, step clusterVMMigrateStep) error {
	engine := n.engine(s)
	if err := engine.AbortMigratedVM(ctx, step.OperationID, step.VMID); err != nil {
		return err
	}
	if err := engine.DeactivateVMVolumes(ctx, *step.Spec); err != nil {
		return err
	}
	if step.Copy != nil {
		if err := n.abortCopiedDisks(ctx, s, step); err != nil {
			return err
		}
	}
	return vmhost.RemoveClusterVMStartPermit(s.dir, step.VMID)
}
