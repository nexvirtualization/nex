// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nexvirtualization/nex/internal/nexupdate"
	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterStoragePath = "/api/v1/cluster/storage/"
const clusterResourceMutationPrefix = "@resource/"

const (
	clusterProbeModeChallengeByte = "challenge-byte-v1"
	clusterProbeModeHeader        = "X-Nex-Cluster-Probe-Mode"
	// clusterProbeLeaseLimit bounds only concurrent, challenge-addressed peer
	// probes. Each lease is ephemeral (ten seconds) and is never VM ownership.
	clusterProbeLeaseLimit = 64
)

type clusterStorageTransfer struct {
	Storage     protocol.StorageRegistration `json:"storage"`
	Credentials *protocol.StorageCredentials `json:"credentials,omitempty"`
}

type clusterStorageState struct {
	Access    map[string]map[string]protocol.ClusterStorageAccess `json:"access"`
	Mutations map[string]string                                   `json:"mutations"`
}

var clusterStorageMu sync.Mutex

// Member native mutations and authority adoption share this outer lock. Never
// acquire it while holding clusterVMMu, clusterPeerMu, clusterStorageMu or the native lock.
var clusterStorageReconcileMu sync.Mutex
var clusterReconcileStatus = struct {
	sync.Mutex
	byDir map[string]clusterReconcileObservation
}{byDir: map[string]clusterReconcileObservation{}}

type clusterReconcileObservation struct {
	at    time.Time
	err   error
	stage string
}

type clusterReconcileStageError struct {
	stage string
	err   error
}

var clusterReconcileStages = map[string]bool{
	"membership": true, "master-url": true, "peer-client": true, "master-list": true,
	"repository": true, "local-observation": true, "orphan-detach": true, "observation": true,
}

func (e *clusterReconcileStageError) Error() string { return e.err.Error() }
func (e *clusterReconcileStageError) Unwrap() error { return e.err }
func clusterReconcileStage(stage string, err error) error {
	if err == nil {
		return nil
	}
	return &clusterReconcileStageError{stage: stage, err: err}
}
func clusterReconcileErrorStage(err error) string {
	var staged *clusterReconcileStageError
	if errors.As(err, &staged) && clusterReconcileStages[staged.stage] {
		return staged.stage
	}
	return "observation"
}

func clusterStorageEligibleForMember(storage protocol.StorageRegistration, hostID string) bool {
	return protocol.IsClusterSharedStorage(storage)
}

// Concurrent leases on one repository share one open description. On the SMB
// client/server stack, closing one description released another description's
// still-held OFD range, so the description closes only after its
// last held range is unlocked.
//
// The embedded mutex guards only the maps. Opening, locking and closing the lock file can
// block for as long as a hard-mounted share is stalled, so that I/O runs under the
// per-storage mutex from storage instead; lock order is storage, then the maps.
var clusterProbeLocks = struct {
	sync.Mutex
	files   map[string]clusterProbeLock
	shared  map[string]*clusterProbeFile
	storage map[string]*sync.Mutex
}{files: map[string]clusterProbeLock{}, shared: map[string]*clusterProbeFile{}, storage: map[string]*sync.Mutex{}}

var openClusterProbeFile = os.OpenFile

type clusterProbeFile struct {
	file      *os.File
	offsets   map[int64]bool
	releasing map[int64]bool
}

type clusterProbeLock struct {
	path            string
	offset          int64
	releaseConsumer func()
}

// reconcileClusterStorage is the periodic, member-local reconciliation boundary.
var reconcileClusterStorage = reconcileClusterStorageLocked
var validateClusterStorageAccess = vmhost.ValidateClusterStorageAccess
var probeClusterStorageLock = crossCoreLockProbe

// reconcileClusterStorageLeaseSelection records the exact NFS repositories all ready
// members have proved accessible. The record is cluster authority, never a client choice.
// Leases are selected when two or more ready members each report a hardware or software
// watchdog; they cover each shared NFS repository every ready member can use.
func reconcileClusterStorageLeaseSelection(s *Store) error {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return nil
	}
	ready := make([]protocol.ClusterMember, 0, len(membership.Members))
	for _, member := range membership.Members {
		if member.Status == "ready" {
			ready = append(ready, member)
		}
	}
	var selected *protocol.ClusterStorageLeaseConfig
	if len(ready) >= 2 {
		self, ok := clusterMemberByID(membership, s.State.HostID)
		if !ok || requireClusterStorageLeaseReset(context.Background(), self) != nil {
			return setClusterStorageLeaseSelection(s, membership, nil)
		}
		registrations, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
		if managedVMChecksReady(checks) {
			registrations = ClusterStorageMemberAccess(s, registrations)
			repositories := make([]protocol.ClusterStorageLeaseRepository, 0)
			watchdogBound := 60
			for _, member := range ready {
				if !clusterStorageLeaseWatchdog(member.Watchdog) {
					repositories = nil
					break
				}
				if bound := member.Watchdog.TimeoutSeconds * 2; bound > watchdogBound {
					watchdogBound = bound
				}
			}
			// A ready member this Core has not heard from since it started, such as one that
			// is off while this host restarts or is promoted, decides nothing either way.
			awaited := false
			unusable := map[string]bool{}
			if repositories != nil {
				for _, registration := range registrations {
					if registration.Tombstone || registration.Kind != protocol.StorageKindNFS || clusterStorageIsLeaving(s, registration.ID) {
						continue
					}
					ownProof := clusterNFSIdentity(registration.Identity) && registration.Access.Readable && registration.Access.Writable
					if ownProof && !clusterStorageAccessibleToAll(registration, ready, s.State.HostID) && clusterStorageAccessAwaited(registration, ready, s.State.HostID) {
						awaited = true
						continue
					}
					if !ownProof || !clusterStorageAccessibleToAll(registration, ready, s.State.HostID) {
						// A repository some ready host cannot use stays out of the lease, and VMs on
						// it are refused; it never takes the lease from the others.
						unusable[registration.ID] = true
						continue
					}
					repositories = append(repositories, protocol.ClusterStorageLeaseRepository{
						RepositoryID: registration.ID, RepositoryGeneration: registration.Generation,
						RepositoryIdentity: registration.Identity,
						Lockspace:          protocol.ClusterStorageLeaseLockspaceName(membership.ClusterID, registration.ID),
					})
				}
			}
			if repositories != nil && awaited {
				// Keep the recorded selection, prepared or not, until that member reports; only
				// a repository whose detach is under way, or one a ready host reports it cannot
				// use, leaves it.
				leaving := func(r protocol.ClusterStorageLeaseRepository) bool {
					return clusterStorageIsLeaving(s, r.RepositoryID) || unusable[r.RepositoryID]
				}
				recorded := membership.StorageLease
				if recorded == nil || !slices.ContainsFunc(recorded.Repositories, leaving) {
					return nil
				}
				kept := *recorded
				kept.Repositories = slices.DeleteFunc(slices.Clone(recorded.Repositories), leaving)
				if len(kept.Repositories) != 0 {
					kept.AuthorityRepositoryID = kept.Repositories[0].RepositoryID
					selected = &kept
				}
				return setClusterStorageLeaseSelection(s, membership, selected)
			}
			if len(repositories) != 0 {
				slices.SortFunc(repositories, func(a, b protocol.ClusterStorageLeaseRepository) int {
					return strings.Compare(a.RepositoryID, b.RepositoryID)
				})
				selected = &protocol.ClusterStorageLeaseConfig{
					Repositories: repositories, AuthorityRepositoryID: repositories[0].RepositoryID,
					IOTimeoutSeconds: 10, HostDeadSeconds: 60, FenceTimeoutSeconds: watchdogBound,
				}
			}
		}
	}
	return setClusterStorageLeaseSelection(s, membership, selected)
}

func clusterNFSIdentity(identity protocol.StorageIdentity) bool {
	return identity.NFS != nil && identity.Local == nil && identity.ZFS == nil && identity.SMB == nil && identity.ISCSI == nil &&
		identity.NFS.Server != "" && identity.NFS.Export != "" && identity.NFS.FilesystemID != ""
}

// clusterStorageAccessibleToAll is every ready member's own proof that it reads, writes, locks and
// lets QEMU write the exact repository generation and identity the master recorded.
func clusterStorageAccessibleToAll(registration protocol.StorageRegistration, ready []protocol.ClusterMember, self string) bool {
	for _, member := range ready {
		if member.HostID == self {
			continue
		}
		if !slices.ContainsFunc(registration.MemberAccess, func(access protocol.ClusterStorageAccess) bool {
			return access.HostID == member.HostID && access.RepositoryID == registration.ID && access.Generation == registration.Generation &&
				access.Readable && access.Writable && access.QEMUWritable && access.Locking && access.Identity == registration.Identity.String()
		}) {
			return false
		}
	}
	return true
}

// clusterStorageAccessAwaiting marks a ready member this Core has no access observation for since
// it started. Member access is process-local, so after a restart or a promotion it is silence,
// not evidence about the repository.
const clusterStorageAccessAwaiting = "awaiting member reconciliation"

const clusterStorageAccessFreshness = 2 * time.Minute

func sharedLVMAccessError(storage protocol.StorageRegistration, access protocol.ClusterStorageAccess, now time.Time) string {
	if !protocol.IsSharedLVM(storage) || access.Error != "" {
		return access.Error
	}
	if access.RepositoryID != storage.ID || access.Generation != storage.Generation {
		return "member repository generation is stale"
	}
	var identity protocol.StorageIdentity
	decoder := json.NewDecoder(strings.NewReader(access.Identity))
	if decoder.Decode(&identity) != nil || decoder.Decode(&struct{}{}) != io.EOF || identity.ISCSI == nil ||
		storage.Identity.ISCSI == nil || storage.Identity.ISCSI.VolumeGroupUUID == "" ||
		!vmhost.StorageIdentityMatchesExpected(storage.Identity, identity) {
		return "member repository identity does not match the master observation"
	}
	if access.ObservedAt.IsZero() || access.ObservedAt.After(now.Add(5*time.Second)) || now.Sub(access.ObservedAt) > clusterStorageAccessFreshness {
		return "member repository access observation is stale"
	}
	return ""
}

// clusterStorageAccessAwaited is true when every ready member that lacks a proof of access is one
// this Core has not heard from yet, and there is at least one.
func clusterStorageAccessAwaited(registration protocol.StorageRegistration, ready []protocol.ClusterMember, self string) bool {
	awaited := false
	for _, member := range ready {
		if member.HostID == self || clusterStorageAccessibleToAll(registration, []protocol.ClusterMember{member}, self) {
			continue
		}
		if !slices.ContainsFunc(registration.MemberAccess, func(access protocol.ClusterStorageAccess) bool {
			return access.HostID == member.HostID && access.Error == clusterStorageAccessAwaiting
		}) {
			return false
		}
		awaited = true
	}
	return awaited
}

// clusterStorageLeaseWatchdog is a reported device sanlock's watchdog daemon can hold.
func clusterStorageLeaseWatchdog(w *protocol.ClusterHostWatchdog) bool {
	return w != nil && (w.Kind == protocol.ClusterWatchdogHardware || w.Kind == protocol.ClusterWatchdogSoftware) && w.TimeoutSeconds > 0
}

// clusterLeaseRuntimeWanted is whether this host may be asked to hold NFS disk leases: it is a
// ready member of a cluster with two or more ready members and a cluster-shared NFS repository. It
// deliberately ignores the watchdog: on a host without a hardware one, starting wdmd is what
// loads softdog, and lease selection waits for that device to be reported.
func clusterLeaseRuntimeWanted(membership protocol.ClusterMembership, hostID string, storage []protocol.StorageRegistration) bool {
	ready, self := 0, false
	for _, member := range membership.Members {
		if member.Status == "ready" {
			ready++
			self = self || member.HostID == hostID
		}
	}
	return self && ready >= 2 && slices.ContainsFunc(storage, func(r protocol.StorageRegistration) bool {
		return !r.Tombstone && r.StorageKind() == protocol.StorageKindNFS
	})
}

// The native seams; a test replaces them so none reads the layer store or runs systemctl.
var (
	clusterLayerMerged      = vmhost.ClusterLayerMerged
	ensureLayer             = func(ctx context.Context, name string) error { return nexupdate.HostLayers().Ensure(ctx, name) }
	ensureSanlockRuntime    = vmhost.EnsureSanlockRuntime
	ensureSharedLVMRuntime  = vmhost.EnsureSharedLVMRuntime
	startSharedLVMLockspace = vmhost.StartSharedLVMLockspace
)

const clusterLayer = "nex-cluster"

// A VM that holds an AMD card needing the reset helper enables its layer as it starts.
func init() {
	vmhost.EnsureGPUResetLayer = func(ctx context.Context) error { return ensureLayer(ctx, "nex-gpu-reset") }
}

// clusterLayerAttempt is this process's work on the nex-cluster layer: the download it asked the
// update engine for, and, after a failure, when it tries again.
var clusterLayerAttempt struct {
	sync.Mutex
	requestID string
	retryAt   time.Time
	backoff   time.Duration
}

// enableClusterLayer enables the nex-cluster layer, first downloading the running release's copy
// through the update engine when the host has none, as a fresh install never does. Shared iSCSI
// and NFS disk leases need it on every cluster host, so no operator step is asked for. A download
// starts only while the engine is idle, so it never takes the slot of an update in progress; a
// failure is returned once and retried after a backoff of one hour, doubling to a day, so a host
// that cannot reach its update server neither floods the log nor fills the engine's history.
func enableClusterLayer(ctx context.Context, now time.Time) error {
	a := &clusterLayerAttempt
	a.Lock()
	defer a.Unlock()
	if now.Before(a.retryAt) {
		return nil
	}
	err := ensureLayer(ctx, clusterLayer)
	var missing *vmhost.LayerError
	if err == nil || !errors.As(err, &missing) || (missing.Reason != vmhost.LayerNotInStore && missing.Reason != vmhost.LayerSignatureFailed) {
		return clusterLayerOutcome(now, err)
	}
	engine := currentImageUpdater()
	fetcher, ok := engine.(OfflineUpdater)
	if !ok {
		return clusterLayerOutcome(now, err)
	}
	if a.requestID == "" {
		// A running or interrupted update is refused by the engine itself (update_in_progress); an
		// interrupted fetch, such as this one cut short by a restart, is closed by the next request.
		status, err := engine.Status(ctx)
		if err != nil || status.Running || status.Phase == nexupdate.PhaseStaged || status.Phase == nexupdate.PhaseArmed || status.Phase == nexupdate.PhaseBooted {
			return nil
		}
		a.requestID = clusterLayer + "-" + now.UTC().Format("20060102150405")
	}
	op, _, err := fetcher.FetchComponent(ctx, clusterLayer, nexupdate.FetchRequest{RequestID: a.requestID})
	var refused *nexupdate.Error
	if errors.As(err, &refused) && refused.Code == "update_in_progress" {
		a.requestID = "" // refused before it was recorded; an update took the engine first
		return nil
	}
	if err == nil && op.FinishedAt == nil {
		return nil // still downloading; a later pass enables it
	}
	a.requestID = ""
	if err == nil && op.Error != nil {
		err = errors.New(op.Error.Message)
	}
	if err != nil {
		return clusterLayerOutcome(now, fmt.Errorf("download %s: %w", clusterLayer, err))
	}
	return clusterLayerOutcome(now, ensureLayer(ctx, clusterLayer))
}

// clusterLayerOutcome resets the backoff on success and lengthens it on failure.
func clusterLayerOutcome(now time.Time, err error) error {
	a := &clusterLayerAttempt
	if err == nil {
		a.retryAt, a.backoff = time.Time{}, 0
		return nil
	}
	a.backoff = min(max(2*a.backoff, time.Hour), 24*time.Hour)
	a.retryAt = now.Add(a.backoff)
	return fmt.Errorf("%w; Core retries in %s", err, a.backoff)
}

// ReconcileClusterLeaseRuntime enables the nex-cluster layer on every cluster host, then switches on
// sanlock, wdmd and libvirt's sanlock lock manager once this host, master or member, could be
// asked to hold NFS disk leases. There is no off path: a running sanlock with no lockspaces holds
// nothing, so a cluster that shrinks leaves it running.
// It also keeps lvmlockd and every applied shared volume group's lockspace running, so a
// restarted host rejoins its shared LVM repositories without another registration.
func ReconcileClusterLeaseRuntime(ctx context.Context, s *Store) error {
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		return err
	}
	defer release()
	membership, err := Membership(s)
	if err != nil {
		return nil
	}
	if !clusterLayerMerged() {
		if err := enableClusterLayer(ctx, time.Now()); err != nil || !clusterLayerMerged() {
			return err
		}
	}
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil
	}
	if clusterLeaseRuntimeWanted(membership, s.State.HostID, storage) {
		if err := ensureSanlockRuntime(ctx); err != nil {
			return err
		}
	}
	var groups []string
	for _, r := range storage {
		if !r.Tombstone && protocol.IsSharedLVM(r) {
			groups = append(groups, r.Source.ISCSI.VolumeGroup)
		}
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if len(groups) == 0 || !ok || self.Status != "ready" || self.SanlockHostID == 0 {
		return nil
	}
	if err := ensureSharedLVMRuntime(ctx, self.SanlockHostID); err != nil {
		return err
	}
	var errs []error
	for _, vg := range groups {
		errs = append(errs, startSharedLVMLockspace(ctx, vg))
	}
	return errors.Join(errs...)
}

// withClusterSanlockHostID lets storage preparation configure lvmlockd with this member's cluster
// sanlock host ID before it creates or joins a shared volume group.
func withClusterSanlockHostID(ctx context.Context, membership protocol.ClusterMembership, hostID string) context.Context {
	if self, ok := clusterMemberByID(membership, hostID); ok && self.Status == "ready" && self.SanlockHostID != 0 {
		return vmhost.WithSanlockHostID(ctx, self.SanlockHostID)
	}
	return ctx
}

// requireClusterStorageLeaseReset proves this host's own watchdog is the one it reported and that
// sanlock and wdmd run. wdmd holds the device only while sanlock has a lockspace, so that is
// proved after joining, in prepareClusterStorageLeaseHost.
func requireClusterStorageLeaseReset(ctx context.Context, member protocol.ClusterMember) error {
	if !clusterStorageLeaseWatchdog(member.Watchdog) {
		return errors.New("cluster storage leases need a reported hardware or software watchdog")
	}
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := checkSanlockWatchdogRunning(checkCtx, *member.Watchdog); err != nil {
		return errors.New("cluster storage leases need sanlock and wdmd running with this host's watchdog: " + err.Error())
	}
	return nil
}

// The native seams; a test replaces them so none reads systemd.
var (
	checkSanlockWatchdogRunning       = vmhost.CheckSanlockWatchdogRunning
	checkSanlockWatchdogReady         = vmhost.CheckSanlockWatchdogReady
	validateClusterLeaseStorageAccess = vmhost.ValidateClusterStorageAccess
	ensureClusterLeaseLockspace       = func(ctx context.Context, config vmhost.SanlockLockspaceConfig) (uint64, string, uint64, error) {
		status, err := vmhost.EnsureSanlockLockspace(ctx, config)
		return status.HostID, status.HostState, status.Generation, err
	}
)

// prepareClusterStorageLeaseHost joins every exact configured lockspace before this host
// accepts a replica or uses a shared repository. Only the master initializes a missing
// lockspace file; members never create a parallel one.
func prepareClusterStorageLeaseHost(ctx context.Context, s *Store, membership protocol.ClusterMembership, initialize bool) (uint64, error) {
	ctx, release, guardErr := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if guardErr != nil {
		return 0, guardErr
	}
	defer release()
	lease := membership.StorageLease
	if lease == nil {
		return 0, nil
	}
	if err := lease.Valid(membership.ClusterID); err != nil {
		return 0, errors.New("cluster storage-lease configuration is invalid")
	}
	self, ok := clusterMemberByID(membership, s.State.HostID)
	if !ok || self.Status != "ready" || self.SanlockHostID == 0 || (initialize && membership.MasterHostID != s.State.HostID) {
		return 0, errors.New("this host is not authorized to prepare the cluster storage lease")
	}
	if err := requireClusterStorageLeaseReset(ctx, self); err != nil {
		return 0, err
	}
	ids := make([]uint64, 0, len(membership.Members))
	for _, member := range membership.Members {
		if member.Status == "ready" {
			if member.SanlockHostID == 0 {
				return 0, errors.New("a ready cluster member has no sanlock host ID")
			}
			ids = append(ids, member.SanlockHostID)
		}
	}
	slices.Sort(ids)
	registrations, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return 0, errors.New("managed storage state is unavailable")
	}
	byID := make(map[string]protocol.StorageRegistration, len(registrations))
	for _, storage := range registrations {
		byID[storage.ID] = storage
	}
	var authorityGeneration uint64
	for _, repository := range lease.Repositories {
		storage, ok := byID[repository.RepositoryID]
		if !ok || storage.Tombstone || storage.Generation != repository.RepositoryGeneration ||
			storage.Identity.String() != repository.RepositoryIdentity.String() || !clusterNFSIdentity(storage.Identity) || !protocol.IsClusterSharedStorage(storage) {
			return 0, errors.New("a configured cluster lease repository does not match this host's applied NFS registration")
		}
		storage, err := validateClusterLeaseStorageAccess(ctx, storage)
		if err != nil || storage.Identity.String() != repository.RepositoryIdentity.String() {
			return 0, errors.New("a configured cluster lease repository is not mounted with the recorded NFS identity")
		}
		path, err := vmhost.ResolveSanlockLockspacePath(ctx, storage.Path, repository.Lockspace)
		if err != nil {
			return 0, fmt.Errorf("a configured cluster lease repository has no safe lease path: %w", err)
		}
		create := false
		if initialize {
			_, statErr := os.Lstat(path)
			if os.IsNotExist(statErr) {
				create = true
			} else if statErr != nil {
				return 0, errors.New("cluster lease file state is unavailable")
			}
		}
		hostID, hostState, generation, err := ensureClusterLeaseLockspace(ctx, vmhost.SanlockLockspaceConfig{
			Lockspace: repository.Lockspace, LeasePath: path, LocalHostID: self.SanlockHostID,
			HostIDs: ids, Initialize: create, IsMaster: membership.MasterHostID == s.State.HostID,
			IOTimeout: uint32(lease.IOTimeoutSeconds),
		})
		if err != nil {
			return 0, fmt.Errorf("this host has not joined every configured sanlock lockspace: %w", err)
		}
		if hostID != self.SanlockHostID || hostState != "HOST_LIVE" {
			return 0, errors.New("this host has not joined every configured sanlock lockspace")
		}
		if repository.RepositoryID == lease.AuthorityRepositoryID {
			authorityGeneration = generation
		}
	}
	if authorityGeneration == 0 {
		return 0, errors.New("authority sanlock host generation is unavailable")
	}
	// Joined, wdmd now holds the watchdog: an expired lease resets this host.
	if _, err := checkSanlockWatchdogReady(ctx, *self.Watchdog); err != nil {
		return 0, errors.New("cluster storage leases need wdmd holding this host's watchdog: " + err.Error())
	}
	return authorityGeneration, nil
}

func setClusterStorageLeaseSelection(s *Store, observed protocol.ClusterMembership, selected *protocol.ClusterStorageLeaseConfig) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil || state.Membership.Generation != observed.Generation || state.Membership.MasterHostID != s.State.HostID {
		return errors.New("cluster membership changed while selecting the storage lease")
	}
	if state.Membership.StorageLease != nil && selected != nil {
		unprepared := *state.Membership.StorageLease
		unprepared.PreparedGeneration = 0
		if reflect.DeepEqual(&unprepared, selected) {
			return nil
		}
	} else if state.Membership.StorageLease == selected {
		return nil
	}
	if err = clusterAuthorityWritable(state); err != nil {
		return err
	}
	if selected != nil {
		selected.PreparedGeneration = 0
	}
	state.Membership.StorageLease = selected
	return saveClusterPeer(s, state)
}

// F_OFD_SETLK is the Linux open-file-description byte-range lock command.
// QEMU uses OFD/POSIX image locks; unlike flock, OFD locks participate in the
// same kernel lock family and remain associated with this open description.
// Unsupported filesystems or kernels are rejected rather than downgraded.
const fOFDSetLK = 37

var clusterProbeOFDLockAt = func(f *os.File, lockType int16, offset int64) error {
	if offset < 0 {
		return errors.New("invalid shared-storage probe offset")
	}
	return syscall.FcntlFlock(f.Fd(), fOFDSetLK, &syscall.Flock_t{Type: lockType, Whence: int16(0), Start: offset, Len: 1})
}

func clusterProbeOffset(challenge string) (int64, error) {
	b, err := hex.DecodeString(challenge)
	if err != nil || len(b) != 16 {
		return 0, errors.New("invalid shared-storage probe challenge")
	}
	digest := sha256.Sum256(b)
	// Byte zero is never used. A collision between two
	// challenge hashes can only fail a concurrent probe; it cannot report health.
	return int64(binary.BigEndian.Uint64(digest[:8])&uint64((1<<63)-2)) + 1, nil
}

func clusterProbeModeOffset(challenge, mode string) (string, int64, error) {
	if mode != clusterProbeModeChallengeByte {
		return "", 0, errors.New("unsupported shared-storage probe mode")
	}
	offset, err := clusterProbeOffset(challenge)
	if err != nil {
		return "", 0, err
	}
	return mode, offset, nil
}

func clusterProbeLockKey(hostID, repositoryID, generation, challenge, mode string) string {
	return hostID + "\x00" + repositoryID + "\x00" + generation + "\x00" + challenge + "\x00" + mode
}

func clusterStorageFile(s *Store) string { return filepath.Join(s.dir, "cluster/storage.json") }
func loadClusterStorage(s *Store) (clusterStorageState, error) {
	state := clusterStorageState{Access: map[string]map[string]protocol.ClusterStorageAccess{}, Mutations: map[string]string{}}
	b, err := os.ReadFile(clusterStorageFile(s))
	if os.IsNotExist(err) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err = json.Unmarshal(b, &state); err != nil {
		return state, errors.New("invalid cluster storage state")
	}
	// Member access is a process-local observation. Older files may contain
	// health reports from a prior agent process; never rehydrate those as current.
	state.Access = map[string]map[string]protocol.ClusterStorageAccess{}
	if state.Mutations == nil {
		state.Mutations = map[string]string{}
	}
	return state, nil
}

func clusterStorageAccess(s *Store) map[string]map[string]protocol.ClusterStorageAccess {
	if s.clusterStorageAccess == nil {
		s.clusterStorageAccess = map[string]map[string]protocol.ClusterStorageAccess{}
	}
	return s.clusterStorageAccess
}

func ClusterStorageMemberAccess(s *Store, storage []protocol.StorageRegistration) []protocol.StorageRegistration {
	// Lock order is peer before storage: read membership before taking clusterStorageMu.
	membership, _ := Membership(s)
	clusterStorageMu.Lock()
	defer clusterStorageMu.Unlock()
	accesses := clusterStorageAccess(s)
	if _, err := loadClusterStorage(s); err != nil {
		// A corrupt durable mutation record must not be masked by a
		// prior process-local healthy observation.
		s.clusterStorageAccess = map[string]map[string]protocol.ClusterStorageAccess{}
		accesses = s.clusterStorageAccess
	}
	out := append([]protocol.StorageRegistration(nil), storage...)
	for i := range out {
		// Member access is this process's observation, never a journaled or
		// caller-provided health cache. The copy above keeps the caller untouched.
		out[i].MemberAccess = nil
		if protocol.IsClusterSharedStorage(out[i]) {
			out[i].Capabilities.EligibleHostIDs = nil
			if slices.Contains(storage[i].Capabilities.EligibleHostIDs, out[i].HostID) {
				out[i].Capabilities.EligibleHostIDs = []string{out[i].HostID}
			}
			out[i].Capabilities.Shared = false
		}
		if protocol.IsClusterSharedStorage(out[i]) {
			for _, member := range membership.Members {
				if member.HostID != s.State.HostID && member.Status == "ready" && clusterStorageEligibleForMember(out[i], member.HostID) && accesses[out[i].ID][member.HostID].HostID == "" {
					out[i].MemberAccess = append(out[i].MemberAccess, protocol.ClusterStorageAccess{RepositoryID: out[i].ID, HostID: member.HostID, Generation: out[i].Generation, Error: clusterStorageAccessAwaiting})
				}
			}
		}
		for _, access := range accesses[out[i].ID] {
			if !slices.ContainsFunc(membership.Members, func(member protocol.ClusterMember) bool {
				return member.HostID == access.HostID && member.Status == "ready"
			}) {
				continue
			}
			if protocol.IsSharedLVM(out[i]) {
				access.Error = sharedLVMAccessError(out[i], access, time.Now().UTC())
				if access.Error != "" {
					access.Readable, access.Writable, access.QEMUWritable, access.Locking = false, false, false, false
					access.ISCSIPaths = nil
				}
			}
			out[i].MemberAccess = append(out[i].MemberAccess, access)
			// Shared and eligibility follow verified per-host access.
			if protocol.IsClusterSharedStorage(out[i]) && access.HostID != out[i].HostID && access.Generation == out[i].Generation && access.Identity != "" && access.Error == "" && access.Readable && access.Writable && access.QEMUWritable && access.Locking && !slices.Contains(out[i].Capabilities.EligibleHostIDs, access.HostID) {
				out[i].Capabilities.EligibleHostIDs = append(out[i].Capabilities.EligibleHostIDs, access.HostID)
				out[i].Capabilities.Shared = true
			}
		}
	}
	return out
}
func saveClusterStorage(s *Store, state clusterStorageState) error {
	// Access observations are not durable state: a restarted Core must wait for
	// another authenticated native observation rather than reuse an old healthy one.
	state.Access = map[string]map[string]protocol.ClusterStorageAccess{}
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterStorageFile(s), b, 0600)
}

// clusterPeerStorageList is the master's durable repository set for peers. It fails closed
// when this host cannot read its own managed journal whole, exactly as the network and ISO
// peer lists already do: a member reads absence from these lists as removal, so a short
// list would detach a repository that is still registered.
func clusterPeerStorageList(s *Store) ([]protocol.StorageRegistration, error) {
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil, vmhost.ErrManagedJournalIncomplete
	}
	return storage, nil
}

// ClusterStorageHandler runs only on the dedicated peer listener. The mTLS member identity
// determines who receives a resource/secret; client input cannot select another member.
func ClusterStorageHandler(s *Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		member, err := AuthenticateClusterPeer(s, r)
		if err != nil {
			http.Error(w, "peer rejected", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, clusterStoragePath), "/access")
			var access protocol.ClusterStorageAccess
			if id == "" || json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&access) != nil || access.RepositoryID != id || access.HostID != member.HostID {
				http.Error(w, "invalid member access", http.StatusBadRequest)
				return
			}
			storage, storageErr := clusterPeerStorageList(s)
			if storageErr != nil {
				http.Error(w, clusterJournalIncomplete, http.StatusServiceUnavailable)
				return
			}
			valid := false
			preserveObservation := false
			for _, entry := range storage {
				if entry.ID == id && !entry.Tombstone && entry.Generation == access.Generation && clusterStorageEligibleForMember(entry, member.HostID) {
					valid = true
					access.Error = sharedLVMAccessError(entry, access, time.Now().UTC())
					if protocol.IsSharedLVM(entry) && access.Error != "" {
						access.Readable, access.Writable, access.QEMUWritable, access.Locking = false, false, false, false
						access.ISCSIPaths = nil
					}
					preserveObservation = protocol.IsSharedLVM(entry) && access.Error == ""
					break
				}
			}
			if !valid {
				http.Error(w, "repository generation is unavailable", http.StatusConflict)
				return
			}
			if !preserveObservation {
				access.ObservedAt = time.Now().UTC()
			}
			clusterStorageMu.Lock()
			_, e := loadClusterStorage(s)
			if e == nil {
				accesses := clusterStorageAccess(s)
				if accesses[id] == nil {
					accesses[id] = map[string]protocol.ClusterStorageAccess{}
				}
				accesses[id][member.HostID] = access
			} else {
				s.clusterStorageAccess = map[string]map[string]protocol.ClusterStorageAccess{}
			}
			clusterStorageMu.Unlock()
			if e != nil {
				http.Error(w, "access unavailable", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if (r.Method == http.MethodPost || r.Method == http.MethodDelete) && strings.HasSuffix(r.URL.Path, "/lock") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, clusterStoragePath), "/lock")
			generation, challenge, requestedMode := r.URL.Query().Get("generation"), r.URL.Query().Get("challenge"), r.URL.Query().Get("probe_mode")
			mode, offset, modeErr := clusterProbeModeOffset(challenge, requestedMode)
			if id == "" || generation == "" || modeErr != nil {
				http.NotFound(w, r)
				return
			}
			lockKey := clusterProbeLockKey(member.HostID, id, generation, challenge, mode)
			if r.Method == http.MethodDelete {
				releaseClusterProbeLock(lockKey)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			storage, storageErr := clusterPeerStorageList(s)
			if storageErr != nil {
				http.Error(w, clusterJournalIncomplete, http.StatusServiceUnavailable)
				return
			}
			for _, entry := range storage {
				if entry.ID == id && clusterStorageEligibleForMember(entry, member.HostID) {
					if strconv.FormatUint(entry.Generation, 10) != generation {
						http.Error(w, "storage generation changed", http.StatusConflict)
						return
					}
					_, release, guardErr := vmhost.WithBondStorageConsumer(r.Context(), s.dir)
					if guardErr != nil {
						http.Error(w, "storage is fenced", http.StatusConflict)
						return
					}
					if err := holdClusterProbeLock(lockKey, entry.Path, offset, release); err != nil {
						http.Error(w, "lock unavailable", http.StatusConflict)
						return
					}
					w.Header().Set(clusterProbeModeHeader, mode)
					w.WriteHeader(http.StatusNoContent)
					return
				}
			}
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == strings.TrimSuffix(clusterStoragePath, "/") {
			storage, storageErr := clusterPeerStorageList(s)
			if storageErr != nil {
				http.Error(w, clusterJournalIncomplete, http.StatusServiceUnavailable)
				return
			}
			out := []protocol.StorageRegistration{}
			for _, entry := range storage {
				if !entry.Tombstone && clusterStorageEligibleForMember(entry, member.HostID) {
					entry.MemberAccess = nil
					entry.CredentialReceipt = ""
					out = append(out, entry)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		if r.Method != http.MethodGet || !strings.HasPrefix(r.URL.Path, clusterStoragePath) {
			http.NotFound(w, r)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, clusterStoragePath)
		if id == "" || strings.ContainsAny(id, "/\\") {
			http.NotFound(w, r)
			return
		}
		storage, storageErr := clusterPeerStorageList(s)
		if storageErr != nil {
			http.Error(w, clusterJournalIncomplete, http.StatusServiceUnavailable)
			return
		}
		for _, entry := range storage {
			if entry.ID == id && !entry.Tombstone {
				if !clusterStorageEligibleForMember(entry, member.HostID) {
					http.Error(w, "repository is not cluster-shareable", http.StatusConflict)
					return
				}
				transfer := clusterStorageTransfer{Storage: entry}
				transfer.Storage.MemberAccess = nil
				if entry.StorageKind() == protocol.StorageKindSMB {
					c, e := vmhost.ClusterStorageCredential(s.dir, entry.CredentialReceipt)
					if e != nil {
						http.Error(w, "credential unavailable", http.StatusConflict)
						return
					}
					transfer.Credentials = &c
				}
				transfer.Storage.HostID = member.HostID
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(transfer)
				return
			}
		}
		http.NotFound(w, r)
	})
}

var importClusterAuthoritySharedLVM = func(ctx context.Context, s *Store, operation string, storage protocol.StorageRegistration) error {
	return vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).ImportClusterSharedLVMStorage(ctx, operation, storage)
}

// The replica supplies completed metadata, not access. Import through the native
// journal before becoming master; an unavailable LUN leaves activation refused.
func adoptClusterAuthoritySharedLVM(ctx context.Context, s *Store, replica protocol.ClusterAuthorityReplica, operation string) error {
	offered := make(map[string]bool)
	for _, storage := range replica.Storage {
		if protocol.IsSharedLVM(storage) {
			if storage.ClusterID != replica.ClusterID || storage.HostID != replica.MasterHostID || storage.Generation == 0 ||
				protocol.ValidateStoredStorageRegistration(storage, false) != nil {
				return errors.New("replicated shared LVM registration does not belong to this cluster authority")
			}
			if offered[storage.ID] {
				return errors.New("replicated shared LVM registration is duplicated")
			}
			offered[storage.ID] = true
		} else if storage.StorageKind() == protocol.StorageKindISCSI {
			return errors.New("replicated iSCSI registration requires explicit shared LVM mode")
		}
	}
	local, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	for _, storage := range local {
		if protocol.IsSharedLVM(storage) && !storage.Tombstone && storage.ClusterID == replica.ClusterID && !offered[storage.ID] {
			return errors.New("this candidate has a shared LVM repository absent from the signed authority; reconcile its removal before changing the master")
		}
	}
	if len(offered) == 0 {
		return nil
	}
	if !managedVMChecksReady(checks) {
		return vmhost.ErrManagedJournalIncomplete
	}
	self, ok := clusterMemberByID(replica.Membership, s.State.HostID)
	if !ok || self.Status != "ready" || self.SanlockHostID == 0 || self.SanlockHostID > protocol.ClusterSanlockMaxHostID {
		return errors.New("shared LVM authority adoption requires this host's ready sanlock identity")
	}
	ctx = withClusterSanlockHostID(ctx, replica.Membership, s.State.HostID)
	for _, storage := range replica.Storage {
		if !protocol.IsSharedLVM(storage) {
			continue
		}
		storage.HostID = s.State.HostID
		storage.MemberAccess = nil
		sum := sha256.Sum256([]byte(replica.ClusterID + "\x00" + operation + "\x00" + storage.ID + "\x00" + strconv.FormatUint(storage.Generation, 10)))
		if err := importClusterAuthoritySharedLVM(ctx, s, "authority-storage-"+hex.EncodeToString(sum[:20]), storage); err != nil {
			return fmt.Errorf("shared LVM repository %s must be imported on this Core before authority activation: %w", storage.ID, err)
		}
	}
	return nil
}

// ReconcileClusterStorage fetches exactly one master repository over pinned mTLS, persists
// any SMB secret directly to the member credential store, then prepares/mounts it locally.
func ReconcileClusterStorage(ctx context.Context, s *Store, masterURL, repositoryID string) error {
	clusterStorageReconcileMu.Lock()
	defer clusterStorageReconcileMu.Unlock()
	return reconcileClusterStorageLocked(ctx, s, masterURL, repositoryID)
}

func clusterStorageReconcileAuthority(s *Store, expected protocol.ClusterMembership) error {
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	state, err := loadClusterPeer(s)
	if err != nil {
		return err
	}
	membership := state.Membership
	if membership.Valid() != nil || membership.ClusterID != expected.ClusterID || membership.Generation != expected.Generation ||
		membership.MasterHostID != expected.MasterHostID || membership.MasterHostID == s.State.HostID {
		return errors.New("cluster authority changed while member storage reconciliation was in flight")
	}
	if record := state.Transfer; record != nil && !clusterTransferTerminal(record.Stage) && (record.Role == "candidate" || record.Role == "target") {
		return errors.New("member storage reconciliation is paused while this Core adopts cluster authority")
	}
	return nil
}

// The caller holds clusterStorageReconcileMu. It is dropped only around the read-only access probe,
// and authority is re-checked before anything further happens.
func reconcileClusterStorageLocked(ctx context.Context, s *Store, masterURL, repositoryID string) error {
	ctx, release, guardErr := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if guardErr != nil {
		return guardErr
	}
	defer release()
	expectedMembership, err := Membership(s)
	if err != nil {
		return err
	}
	if repositoryID == "" || strings.ContainsAny(repositoryID, "/\\") {
		return errors.New("invalid cluster repository ID")
	}
	c, err := ClusterPeerClient(s, masterURL)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(masterURL, "/")+clusterStoragePath+repositoryID, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("cluster master refused repository reconciliation")
	}
	var transfer clusterStorageTransfer
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if decoder.Decode(&transfer) != nil {
		return errors.New("invalid cluster storage response")
	}
	storage := transfer.Storage
	if storage.ID != repositoryID || storage.ClusterID != s.State.ClusterID || !clusterStorageEligibleForMember(storage, s.State.HostID) {
		return errors.New("cluster storage response does not match membership")
	}
	if protocol.IsSharedLVM(storage) {
		identity := storage.Identity.ISCSI
		if storage.HostID != s.State.HostID || storage.Generation == 0 || identity == nil || identity.VolumeGroupUUID == "" ||
			identity.TargetIQN != storage.Source.ISCSI.TargetIQN || identity.LUN != storage.Source.ISCSI.LUN {
			return errors.New("cluster iSCSI response has no matching member repository identity")
		}
	}
	if err := protocol.ValidateStoredStorageRegistration(storage, false); err != nil {
		return fmt.Errorf("invalid cluster storage registration: %w", err)
	}
	if storage.StorageKind() == protocol.StorageKindISCSI && transfer.Credentials != nil {
		return errors.New("cluster iSCSI storage does not accept credentials")
	}
	if err := clusterStorageReconcileAuthority(s, expectedMembership); err != nil {
		return err
	}
	storage.HostID = s.State.HostID
	expectedIdentity := storage.Identity
	executionCtx := vmhost.WithClusterStorageExpectation(ctx, expectedIdentity, storage.Generation)
	membership, membershipErr := Membership(s)
	if protocol.IsSharedLVM(storage) {
		self, ok := clusterMemberByID(membership, s.State.HostID)
		if membershipErr != nil || !ok || self.Status != "ready" || self.SanlockHostID == 0 || self.SanlockHostID > protocol.ClusterSanlockMaxHostID {
			return errors.New("cluster iSCSI reconciliation requires this host's ready cluster sanlock identity")
		}
	}
	if membershipErr == nil {
		executionCtx = withClusterSanlockHostID(executionCtx, membership, s.State.HostID)
	}
	if storage.StorageKind() == protocol.StorageKindSMB {
		if transfer.Credentials == nil {
			return clusterConvergeRefusalf("the cluster master sent no password for storage %s", storage.Name)
		}
		receipt, err := vmhost.SaveClusterStorageCredential(s.dir, s.State.ClusterID, s.State.HostID, storage.ID, storage.Generation, *transfer.Credentials)
		if err != nil {
			return clusterConvergeRefusalf("this host could not keep the password for storage %s", storage.Name)
		}
		storage.CredentialReceipt = receipt
		storage.CredentialRequestID = vmhost.ClusterStorageCredentialRequestID(storage.ID, storage.Generation)
	}
	// Peer transfer carries master observations for identity comparison, but a member
	// ManagedEngine accepts only client-shaped configuration and must observe its own
	// mount path/access. Never loosen the public command validator for this transport.
	storage = clusterMemberStorageIntent(storage)
	// Execute journals intent before native mount/session side effects and supplies the
	// existing recovery/tombstone/dependency behavior to member-applied storage too.
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	applied, _ := engine.AppliedStorage()
	// Hour-pinned like the network apply: a refused apply replays one journal entry instead of
	// writing one per probe tick, each of which the Controller would adopt as a new failed task.
	operation := clusterConvergeOperation("storage-apply", storage.ID, storage.Generation)
	command := protocol.Command{OperationID: operation, Kind: "storage-register", Storage: &storage}
	alreadyCurrent := false
	for _, current := range applied {
		if current.ID == storage.ID && !current.Tombstone {
			if current.Generation == storage.Generation {
				// A read-only probe of a hard-mounted share can block indefinitely, so it runs
				// outside the fence and authority adoption never waits on it. Adoption may
				// finish meanwhile: re-check the authority before reporting anything.
				clusterStorageReconcileMu.Unlock()
				storage, err = validateClusterStorageAccess(executionCtx, current)
				clusterStorageReconcileMu.Lock()
				if authorityErr := clusterStorageReconcileAuthority(s, expectedMembership); authorityErr != nil {
					return authorityErr
				}
				if err != nil {
					_ = postClusterStorageAccess(ctx, s, masterURL, repositoryID, protocol.ClusterStorageAccess{RepositoryID: repositoryID, HostID: s.State.HostID, Generation: current.Generation, Error: err.Error()})
					return err
				}
				alreadyCurrent = true
				break
			}
			command.Kind = "storage-update"
			command.Storage = nil
			command.StorageLifecycle = &protocol.StorageLifecycleRequest{Action: "update", RepositoryID: storage.ID, ClusterID: storage.ClusterID, HostID: storage.HostID, ExpectedGeneration: current.Generation, Registration: &storage}
			break
		}
	}
	if !alreadyCurrent {
		membership, membershipErr := Membership(s)
		if membershipErr != nil {
			return membershipErr
		}
		reapply, reapplyErr := engine.EjectCleanupReapplyAvailable(command, s.State.ClusterID, s.State.HostID, membership.Generation)
		if reapplyErr != nil {
			return clusterConvergeRefusalf("cluster repository %s cannot be reapplied: %s", storage.ID, reapplyErr)
		}
		var result protocol.Result
		started := time.Now().UTC()
		if reapply {
			result, err = engine.ExecuteEjectCleanupReapply(executionCtx, command, s.State.ClusterID, s.State.HostID, membership.Generation)
		} else {
			result, err = engine.Execute(executionCtx, command, nil)
		}
		if err != nil || result.Status != "succeeded" {
			if err == nil {
				// An older result is this hour's stored failure replayed, not an attempt: the
				// master keeps the member's last real observation and its time.
				if result.ObservedAt.Before(started) {
					return clusterReplayedFailure{at: result.ObservedAt, detail: result.Error}
				}
				err = errors.New(result.Error)
			}
			_ = postClusterStorageAccess(ctx, s, masterURL, repositoryID, protocol.ClusterStorageAccess{RepositoryID: repositoryID, HostID: s.State.HostID, Generation: storage.Generation, Error: err.Error()})
			return err
		}
		applied, _ = engine.AppliedStorage()
		for _, candidate := range applied {
			if candidate.ID == storage.ID {
				storage = candidate
				break
			}
		}
	}
	if !vmhost.StorageIdentityMatchesExpected(expectedIdentity, storage.Identity) {
		err = errors.New("member repository identity does not match the master observation")
		_ = postClusterStorageAccess(ctx, s, masterURL, repositoryID, protocol.ClusterStorageAccess{RepositoryID: repositoryID, HostID: s.State.HostID, Generation: storage.Generation, Error: err.Error()})
		return err
	}
	if storage.Generation < transfer.Storage.Generation {
		return reconcileClusterStorageLocked(ctx, s, masterURL, repositoryID)
	}
	if storage.Generation > transfer.Storage.Generation {
		return errors.New("member repository generation is newer than the master")
	}
	// A shared volume group has no file to lock; its started sanlock lockspace is the lock proof.
	if !protocol.IsSharedLVM(storage) {
		if err = probeClusterStorageLock(ctx, s, masterURL, storage); err != nil {
			_ = postClusterStorageAccess(ctx, s, masterURL, repositoryID, protocol.ClusterStorageAccess{RepositoryID: repositoryID, HostID: s.State.HostID, Generation: storage.Generation, Error: err.Error()})
			return err
		}
	}
	identity, _ := json.Marshal(storage.Identity)
	access := protocol.ClusterStorageAccess{RepositoryID: repositoryID, HostID: s.State.HostID, Generation: storage.Generation, Identity: string(identity), Readable: true, Writable: true, QEMUWritable: true, Locking: true, ObservedAt: storage.Access.ObservedAt}
	if monitor := s.storageMonitor.Load(); monitor != nil {
		access.ISCSIPaths = monitor.Overlay([]protocol.StorageRegistration{storage})[0].Access.ISCSIPaths
	}
	return postClusterStorageAccess(ctx, s, masterURL, repositoryID, access)
}

func clusterMemberStorageIntent(storage protocol.StorageRegistration) protocol.StorageRegistration {
	storage.Path, storage.Identity, storage.Capabilities, storage.Access = "", protocol.StorageIdentity{}, protocol.StorageCapabilities{}, protocol.StorageAccess{}
	storage.Status, storage.Error, storage.OperationID = "", "", ""
	return storage
}

// lockClusterProbeStorage serializes the lock-file I/O of one storage and returns its unlock.
func lockClusterProbeStorage(name string) func() {
	clusterProbeLocks.Lock()
	m := clusterProbeLocks.storage[name]
	if m == nil {
		m = &sync.Mutex{}
		clusterProbeLocks.storage[name] = m
	}
	clusterProbeLocks.Unlock()
	m.Lock()
	return m.Unlock
}

func holdClusterProbeLock(id, path string, offset int64, consumer ...func()) error {
	var release func()
	if len(consumer) > 0 {
		release = consumer[0]
	}
	retained := false
	defer func() {
		if release != nil && !retained {
			release()
		}
	}()
	name := filepath.Join(path, ".nex-peer-lock")
	defer lockClusterProbeStorage(name)()
	clusterProbeLocks.Lock()
	_, held := clusterProbeLocks.files[id]
	full := len(clusterProbeLocks.files) >= clusterProbeLeaseLimit
	shared := clusterProbeLocks.shared[name]
	clusterProbeLocks.Unlock()
	if held {
		return nil
	}
	if full {
		return errors.New("too many active shared-storage probe leases")
	}
	if shared != nil && shared.offsets[offset] {
		// One description re-locking its own range would succeed silently; separate
		// leases must never share a held range.
		return errors.New("shared-storage probe range is already leased")
	}
	if shared != nil && len(shared.releasing) != 0 {
		return errors.New("shared-storage probe release is pending")
	}
	if shared == nil {
		f, err := openClusterProbeFile(name, os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			return err
		}
		shared = &clusterProbeFile{file: f, offsets: map[int64]bool{}, releasing: map[int64]bool{}}
	}
	if err := clusterProbeOFDLockAt(shared.file, syscall.F_WRLCK, offset); err != nil {
		if len(shared.offsets) == 0 {
			shared.file.Close()
		}
		return fmt.Errorf("shared-storage OFD locking is unavailable: %w", err)
	}
	clusterProbeLocks.Lock()
	shared.offsets[offset] = true
	clusterProbeLocks.shared[name] = shared
	clusterProbeLocks.files[id] = clusterProbeLock{path: name, offset: offset, releaseConsumer: release}
	retained = true
	clusterProbeLocks.Unlock()
	// A peer crash or lost DELETE must not leave a probe lock as a denial of service.
	// The member's conflicting probe runs immediately; this bounded lease is not a VM fence.
	time.AfterFunc(10*time.Second, func() { releaseClusterProbeLock(id) })
	return nil
}

func releaseClusterProbeLock(id string) {
	clusterProbeLocks.Lock()
	lock, held := clusterProbeLocks.files[id]
	clusterProbeLocks.Unlock()
	if !held {
		return
	}
	defer lockClusterProbeStorage(lock.path)()
	clusterProbeLocks.Lock()
	lock, held = clusterProbeLocks.files[id]
	if !held {
		clusterProbeLocks.Unlock()
		return
	}
	shared := clusterProbeLocks.shared[lock.path]
	clusterProbeLocks.Unlock()
	shared.releasing[lock.offset] = true
	if len(shared.releasing) == len(shared.offsets) {
		// Close only after every range owner requested release. Closing an earlier
		// description can release another owner's SMB lock.
		_ = shared.file.Close()
		var consumers []func()
		clusterProbeLocks.Lock()
		for key, candidate := range clusterProbeLocks.files {
			if candidate.path == lock.path {
				delete(clusterProbeLocks.files, key)
				if candidate.releaseConsumer != nil {
					consumers = append(consumers, candidate.releaseConsumer)
				}
			}
		}
		delete(clusterProbeLocks.shared, lock.path)
		clusterProbeLocks.Unlock()
		for _, release := range consumers {
			release()
		}
		return
	}
	// Keep the admission pinned while native unlock is uncertain, and retry so a
	// transient share error cannot hold the storage consumer until restart.
	if err := clusterProbeOFDLockAt(shared.file, syscall.F_UNLCK, lock.offset); err != nil {
		time.AfterFunc(10*time.Second, func() { releaseClusterProbeLock(id) })
		return
	}
	clusterProbeLocks.Lock()
	delete(clusterProbeLocks.files, id)
	delete(shared.offsets, lock.offset)
	delete(shared.releasing, lock.offset)
	clusterProbeLocks.Unlock()
	if lock.releaseConsumer != nil {
		lock.releaseConsumer()
	}
}

func clusterProbeExpectedExclusion(err error) bool {
	return errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EACCES)
}

func releaseClusterProbeLease(c *http.Client, lockURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	release, err := http.NewRequestWithContext(ctx, http.MethodDelete, lockURL, nil)
	if err != nil {
		return err
	}
	released, err := c.Do(release)
	if err != nil {
		return err
	}
	defer released.Body.Close()
	if released.StatusCode != http.StatusNoContent {
		return errors.New("master could not release shared-storage lock")
	}
	return nil
}
func crossCoreLockProbe(ctx context.Context, s *Store, masterURL string, storage protocol.StorageRegistration) error {
	c, err := ClusterPeerClient(s, masterURL)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	challengeBytes := make([]byte, 16)
	if _, err := rand.Read(challengeBytes); err != nil {
		return err
	}
	challenge := hex.EncodeToString(challengeBytes)
	lockURL := strings.TrimRight(masterURL, "/") + clusterStoragePath + storage.ID + "/lock?generation=" + strconv.FormatUint(storage.Generation, 10) + "&challenge=" + challenge + "&probe_mode=" + clusterProbeModeChallengeByte
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, lockURL, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	mode := resp.Header.Get(clusterProbeModeHeader)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("master could not hold shared-storage lock")
	}
	if mode != clusterProbeModeChallengeByte {
		_ = releaseClusterProbeLease(c, lockURL)
		return errors.New("master returned an unsupported shared-storage probe mode")
	}
	offset, err := clusterProbeOffset(challenge)
	if err != nil {
		_ = releaseClusterProbeLease(c, lockURL)
		return err
	}
	leased := true
	defer func() {
		if leased {
			_ = releaseClusterProbeLease(c, lockURL)
		}
	}()
	f, err := os.OpenFile(filepath.Join(storage.Path, ".nex-peer-lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = clusterProbeOFDLockAt(f, syscall.F_WRLCK, offset); err == nil {
		_ = clusterProbeOFDLockAt(f, syscall.F_UNLCK, offset)
		return errors.New("shared storage OFD lock is not exclusive across Cores")
	}
	if !clusterProbeExpectedExclusion(err) {
		return fmt.Errorf("shared storage OFD lock probe failed: %w", err)
	}
	if err = releaseClusterProbeLease(c, lockURL); err != nil {
		return errors.New("cannot release master shared-storage lock")
	}
	leased = false
	if err = clusterProbeOFDLockAt(f, syscall.F_WRLCK, offset); err != nil {
		return errors.New("shared storage OFD lock did not recover after master release")
	}
	_ = clusterProbeOFDLockAt(f, syscall.F_UNLCK, offset)
	return nil
}

func postClusterStorageAccess(ctx context.Context, s *Store, masterURL, repositoryID string, access protocol.ClusterStorageAccess) error {
	c, err := ClusterPeerClient(s, masterURL)
	if err != nil {
		return err
	}
	defer c.CloseIdleConnections()
	b, err := json.Marshal(access)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(masterURL, "/")+clusterStoragePath+repositoryID+"/access", strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("cluster master rejected member access")
	}
	return nil
}

// clusterStorageCommandIDs is the storage a VM, disk or ISO command uses: its VM's disks and ISOs,
// the disk it detaches or attaches, and the ISO it imports.
func clusterStorageCommandIDs(ctx context.Context, s *Store, command protocol.Command, unfoundMedia bool) []string {
	seen, ids := map[string]bool{}, []string{}
	add := func(id string) {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	// A command uses the repository of each ISO it attaches. With unfoundMedia, an ISO the last
	// scans have not found yet counts as on every repository that can hold one.
	addMedia := func(mediaIDs ...string) {
		if !slices.ContainsFunc(mediaIDs, func(id string) bool { return id != "" }) {
			return
		}
		storage, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
		mediaList, _ := hostMedia(ctx, s, storage)
		for _, id := range mediaIDs {
			if i := slices.IndexFunc(mediaList, func(m protocol.Media) bool { return m.ID == id }); i >= 0 {
				add(mediaList[i].StorageID)
			} else if id != "" && unfoundMedia {
				for _, repo := range storage {
					if !protocol.IsSharedLVM(repo) && !repo.ZFSProvisioned {
						add(repo.ID)
					}
				}
			}
		}
	}
	if command.VM != nil {
		for _, disk := range command.VM.Disks {
			add(disk.StorageID)
		}
		addMedia(command.VM.MediaID, command.VM.DriversMediaID)
	}
	if command.DiskDetach != nil {
		if cur, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).VMDefinition(command.DiskDetach.VMID); err == nil {
			for _, disk := range cur.Disks {
				if disk.Name == command.DiskDetach.DiskName {
					add(disk.StorageID)
					break
				}
			}
		}
	}
	if command.DiskAttach != nil {
		add(command.DiskAttach.StorageID)
	}
	if command.Restore != nil || command.RestoreReplace != nil {
		var vm protocol.VMCreateSpec
		if run, err := loadClusterBackupRun(s, command.OperationID); err == nil && json.Unmarshal(run.AdmittedSpec, &vm) == nil {
			addMedia(vm.MediaID, vm.DriversMediaID)
		}
	}
	if command.Media != nil {
		add(command.Media.StorageID)
	}
	if command.VMMedia != nil {
		addMedia(command.VMMedia.MediaID)
	}
	// An application writes into the shares its storage settings map; a restore replace writes
	// into the ones its application already maps.
	var appStorage []protocol.AppStorage
	if command.Apps != nil && command.Apps.Settings != nil {
		appStorage = command.Apps.Settings.Storage
	}
	if command.AppRestoreRecreate != nil {
		appStorage = command.AppRestoreRecreate.Storage
	}
	if command.AppRestoreReplace != nil {
		if _, apps, err := clusterApps(s); err == nil {
			if app, ok := apps.Application(command.AppRestoreReplace.AppID); ok {
				appStorage = app.Settings.Storage
			}
		}
	}
	for _, storage := range appStorage {
		if storage.Target != protocol.AppStorageHost {
			add(storage.Target)
		}
	}
	return ids
}

// hostMedia is this host's ISO library: the storage monitor's last scans, or a fresh scan when no
// monitor runs.
func hostMedia(ctx context.Context, s *Store, storage []protocol.StorageRegistration) ([]protocol.Media, []string) {
	var media []protocol.Media
	var scanned []string
	if monitor := s.storageMonitor.Load(); monitor != nil {
		media, scanned = monitor.Media(storage)
	} else {
		media, scanned = vmhost.ScanManagedMedia(ctx, storage)
	}
	return media, scanned
}

// BeginClusterStorageMutation is the master-side fence for a remote repository source,
// credential or detach operation. The marker rejects a second mutation until the outcome is
// definite. A detach goes ahead only once no host has work on the repository, and a source or
// credential change once no host has an unfinished task there (checkStorageRemoval). A detach of
// storage only this host has checks this host's own work. finish is told whether the outcome is
// definite and succeeded.
func BeginClusterStorageMutation(ctx context.Context, s *Store, command protocol.Command) (finish func(definitive, succeeded bool), err error) {
	if command.StorageLifecycle == nil || (command.Kind != "storage-update" && command.Kind != "storage-detach") {
		return func(bool, bool) {}, nil
	}
	id := command.StorageLifecycle.RepositoryID
	managed, _ := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).Applied(ctx)
	var current *protocol.StorageRegistration
	for _, storage := range managed.Storage {
		if storage.ID == id && !storage.Tombstone {
			copy := storage
			current = &copy
			break
		}
	}
	if current == nil {
		return func(bool, bool) {}, nil
	}
	if !protocol.IsClusterSharedStorage(*current) {
		if command.Kind != "storage-detach" {
			return func(bool, bool) {}, nil
		}
		// The engine's own detach check refuses for what keeps using the storage.
		release, err := checkStorageWork(ctx, s, storageRemovalCheck{ID: id, OperationID: command.OperationID, TasksOnly: true}, nil, "This cannot be removed yet")
		if err != nil {
			return nil, err
		}
		return func(definitive, _ bool) {
			if definitive {
				release()
			}
		}, nil
	}
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return func(bool, bool) {}, nil
	}
	sourceMutation := command.Kind == "storage-detach" || command.StorageLifecycle.Registration == nil ||
		current.Path != command.StorageLifecycle.Registration.Path || current.Kind != command.StorageLifecycle.Registration.Kind ||
		!reflect.DeepEqual(current.Source, command.StorageLifecycle.Registration.Source) ||
		!reflect.DeepEqual(current.Identity, command.StorageLifecycle.Registration.Identity)
	clusterVMMu.Lock()
	owners, ownerErr := loadClusterVMs(s)
	if ownerErr != nil {
		clusterVMMu.Unlock()
		return nil, errors.New("cluster VM recovery state is unavailable")
	}
	for _, vm := range owners.VMs {
		if clusterVMRecoveryUsesStorage(vm, id) {
			clusterVMMu.Unlock()
			return nil, errors.New("cluster repository has a VM snapshot recovery operation pending")
		}
		if sourceMutation && clusterVMSnapshotUsesResource(vm, "storage", id) {
			clusterVMMu.Unlock()
			return nil, errors.New("cluster repository is required by a retained VM snapshot")
		}
		if command.Kind == "storage-detach" && slices.ContainsFunc(vm.Spec.Disks, func(d protocol.VMDisk) bool { return d.StorageID == id }) {
			clusterVMMu.Unlock()
			return nil, fmt.Errorf("storage cannot detach while used by VM %s (%s)", vm.Spec.Name, vm.VMID)
		}
	}
	if command.Kind == "storage-detach" && membership.Apps != nil {
		for _, app := range membership.Apps.Applications {
			if slices.ContainsFunc(app.Settings.Storage, func(storage protocol.AppStorage) bool { return storage.Target == id }) {
				clusterVMMu.Unlock()
				return nil, fmt.Errorf("storage cannot detach while used by application %s", app.Settings.Name)
			}
		}
	}
	clusterStorageMu.Lock()
	state, err := loadClusterStorage(s)
	// A restarted master may safely replay its own retained operation; another
	// operation remains fenced until its outcome is made definite.
	created := err == nil && state.Mutations[id] != command.OperationID
	if created && state.Mutations[id] != "" {
		err = errors.New("cluster repository mutation already pending")
	} else if created {
		state.Mutations[id] = command.OperationID
		err = saveClusterStorage(s, state)
	}
	clusterStorageMu.Unlock()
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	unmark := func(definitive bool) {
		finishClusterStorageMutation(s, id, command.OperationID, definitive)
	}
	release := func() {}
	if command.Kind == "storage-detach" || sourceMutation || command.StorageLifecycle.CredentialReceipt != "" {
		check := storageRemovalCheck{ID: id, OperationID: command.OperationID, TasksOnly: command.Kind != "storage-detach"}
		if release, err = checkStorageRemoval(ctx, s, check); err != nil {
			// A replayed operation whose earlier outcome was uncertain keeps its fence.
			if created {
				unmark(true)
			}
			return nil, err
		}
	}
	forget := func() {}
	if command.Kind == "storage-detach" && current.StorageKind() == protocol.StorageKindNFS {
		err = vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).CheckStorageDetach(ctx, id)
		if err == nil {
			forget, err = moveClusterStorageLeaseOff(ctx, s, membership, id)
		}
		if err != nil {
			// A replayed operation whose earlier outcome was uncertain keeps its fence and mark.
			release()
			if created {
				forget()
				unmark(true)
			}
			return nil, err
		}
	}
	return func(definitive, succeeded bool) {
		// After a detach or source change that succeeded, each member keeps its block until its
		// storage pass applies the change, so no host starts work on the old registration; this
		// host applied it already. Any other definite outcome lifts every block. An uncertain
		// outcome keeps the fence and keeps the repository out of the lease selection, but the
		// blocks lapse: a retry of the same operation checks the hosts again.
		if definitive && succeeded && sourceMutation {
			unblockStorageRemoval(s, id, command.OperationID)
		} else if definitive {
			release()
		}
		if definitive {
			forget()
		}
		unmark(definitive)
	}, nil
}

// clusterStorageLeaving holds the NFS repositories, by store directory and repository ID, whose
// detach is under way; the storage-lease selection leaves them out.
var clusterStorageLeaving = struct {
	sync.Mutex
	ids map[string]bool
}{ids: map[string]bool{}}

func clusterStorageIsLeaving(s *Store, id string) bool {
	clusterStorageLeaving.Lock()
	defer clusterStorageLeaving.Unlock()
	return clusterStorageLeaving.ids[s.dir+"/"+id]
}

// markClusterStorageLeaving leaves an NFS repository out of the storage-lease selection while its
// detach runs, and returns the call that puts it back (a detached repository stays out as a tombstone).
func markClusterStorageLeaving(s *Store, id string) func() {
	key := s.dir + "/" + id
	clusterStorageLeaving.Lock()
	clusterStorageLeaving.ids[key] = true
	clusterStorageLeaving.Unlock()
	return func() {
		clusterStorageLeaving.Lock()
		delete(clusterStorageLeaving.ids, key)
		clusterStorageLeaving.Unlock()
	}
}

// moveClusterStorageLeaseOff marks an NFS repository leaving and takes it out of a selection that
// still names it before its detach leaves the repository's lockspaces on every host; it returns
// the call that clears the mark, also on a failed move. The required push
// re-selects without it, waits for every ready member to acknowledge the new selection, holds the
// new authority lease and only then releases this master's lease on the repository, exactly as
// registering a repository that sorts first moves the authority. No member then rejoins the
// repository's lockspace between leaving it and unmounting it.
func moveClusterStorageLeaseOff(ctx context.Context, s *Store, membership protocol.ClusterMembership, id string) (func(), error) {
	selected := func(lease *protocol.ClusterStorageLeaseConfig) bool {
		return lease != nil && slices.ContainsFunc(lease.Repositories, func(r protocol.ClusterStorageLeaseRepository) bool { return r.RepositoryID == id })
	}
	if !selected(membership.StorageLease) {
		return markClusterStorageLeaving(s, id), nil
	}
	// Changing the selection unprepares it, and every NFS VM loses its lease cover until each
	// member acknowledges the change; a member that did not answer the last push would not.
	poweredOff := clusterHostsPoweredOff(s)
	clusterReplicaMu.Lock()
	acks := maps.Clone(clusterReplicaAcks[s.dir])
	clusterReplicaMu.Unlock()
	for _, member := range membership.Members {
		if member.HostID == s.State.HostID || !clusterAuthorityReplicaAckRequired(member, poweredOff, false) {
			continue
		}
		ack, answered := acks[member.HostID]
		if _, silent := clusterMemberSilentSince(s, member.HostID); silent || !answered || ack.Error != "" {
			return func() {}, fmt.Errorf("storage cannot detach while host %s is not answering the cluster master; try again once it is", member.Hostname)
		}
	}
	forget := markClusterStorageLeaving(s, id)
	err := pushRequiredClusterAuthorityReplicas(ctx, s, 20*time.Second)
	if err == nil {
		membership, err = Membership(s)
	}
	if lease := membership.StorageLease; err == nil && (selected(lease) || lease != nil && lease.PreparedGeneration == 0) {
		err = errors.New("not every host has taken the new disk-lease selection yet")
	}
	if err != nil {
		return forget, fmt.Errorf("the cluster's disk-lease change did not finish; try again: %w", err)
	}
	return forget, nil
}

func clusterVMRecoveryUsesStorage(vm clusterVMRecord, repositoryID string) bool {
	if vm.PendingRecovery == nil || repositoryID == "" {
		return false
	}
	for _, disk := range vm.Spec.Disks {
		if disk.StorageID == repositoryID {
			return true
		}
	}
	return false
}

func finishClusterStorageMutation(s *Store, id, operation string, definitive bool) {
	if definitive {
		clearClusterStorageMutation(s, id, operation)
	}
}

func clusterResourceMutationKey(resource, id string) string {
	return clusterResourceMutationPrefix + resource + "/" + id
}

func clusterResourceMutationPending(state clusterStorageState) bool {
	for key := range state.Mutations {
		if strings.HasPrefix(key, clusterResourceMutationPrefix) {
			return true
		}
	}
	return false
}

func clusterResourceMutationForSpec(s *Store, state clusterStorageState, spec protocol.VMCreateSpec) string {
	for _, nic := range spec.NICs {
		if operation := state.Mutations[clusterResourceMutationKey("network", nic.NetworkID)]; operation != "" {
			return operation
		}
	}
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	for _, id := range []string{spec.MediaID, spec.DriversMediaID} {
		if id == "" {
			continue
		}
		// The file has an ID on each nested repository, and a removal under any is this ISO's;
		// while they cannot all be named, any pending ISO removal may be.
		ids, known := engine.MediaAliases(id)
		for _, alias := range ids {
			if operation := state.Mutations[clusterResourceMutationKey("media", alias)]; operation != "" {
				return operation
			}
		}
		if !known {
			for key, operation := range state.Mutations {
				if strings.HasPrefix(key, clusterResourceMutationKey("media", "")) {
					return operation
				}
			}
		}
	}
	return ""
}

func clusterResourceMutationRefusal(s *Store, spec protocol.VMCreateSpec) error {
	clusterStorageMu.Lock()
	defer clusterStorageMu.Unlock()
	state, err := loadClusterStorage(s)
	if err != nil {
		return errors.New("cluster resource mutation state is unavailable")
	}
	if clusterResourceMutationForSpec(s, state, spec) != "" {
		return errors.New("VM definition uses a network or media resource with removal pending")
	}
	return nil
}

func clearClusterStorageMutation(s *Store, id, operation string) {
	clusterStorageMu.Lock()
	defer clusterStorageMu.Unlock()
	state, err := loadClusterStorage(s)
	if err == nil && state.Mutations[id] == operation {
		delete(state.Mutations, id)
		_ = saveClusterStorage(s, state)
	}
}

const (
	clusterStorageListTimeoutScale = 4
	clusterStorageListMaxTimeout   = 12 * time.Second
)

// clusterStorageListTimeout gives the master repository-list RPC headroom over a
// single local probe deadline under transient master I/O, while keeping small test
// timeouts fast and staying below clusterPeerClientTimeout (15s) so listCtx reports
// context.DeadlineExceeded deterministically.
func clusterStorageListTimeout(perRepositoryTimeout time.Duration) time.Duration {
	if perRepositoryTimeout <= 0 {
		return perRepositoryTimeout
	}
	capTimeout := min(clusterStorageListMaxTimeout, clusterPeerClientTimeout)
	if perRepositoryTimeout >= capTimeout {
		return perRepositoryTimeout
	}
	if perRepositoryTimeout > capTimeout/clusterStorageListTimeoutScale {
		return capTimeout
	}
	return perRepositoryTimeout * clusterStorageListTimeoutScale
}

// ReconcileClusterStorageFromMaster is member pull transport for the master's durable desired
// projection. It discovers only already-authorized cluster-shareable repository IDs; the master
// owns configuration, generations and outcomes, while the member owns its native mount state.
// Direct calls retain the normal independent storage probe deadline per repository.
func ReconcileClusterStorageFromMaster(ctx context.Context, s *Store) error {
	return reconcileClusterStorageFromMaster(ctx, s, 3*time.Second)
}

// reconcileClusterStorageFromMaster reconciles one master list without allowing a
// slow earlier repository to poison the deadline of a later one. A native
// filesystem call can still be uninterruptible after its own deadline; the
// caller remains single-flight in that case rather than starting another pass.
func reconcileClusterStorageFromMaster(ctx context.Context, s *Store, perRepositoryTimeout time.Duration) error {
	ctx, release, guardErr := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if guardErr != nil {
		return guardErr
	}
	defer release()
	if perRepositoryTimeout <= 0 {
		return errors.New("cluster storage reconciliation timeout is required")
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	if membership.MasterHostID == s.State.HostID {
		return nil
	}
	var result error
	defer func() { recordClusterReconcile(s, result) }()
	engine := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir))
	beforeList, checks := engine.AppliedStorage()
	if !managedVMChecksReady(checks) {
		result = clusterReconcileStage("local-observation", vmhost.ErrManagedJournalIncomplete)
		return result
	}
	master, err := ClusterMasterURL(s)
	if err != nil {
		result = clusterReconcileStage("master-url", err)
		return result
	}
	c, err := ClusterPeerClient(s, master)
	if err != nil {
		result = clusterReconcileStage("peer-client", err)
		return result
	}
	defer c.CloseIdleConnections()
	listCtx, cancelList := context.WithTimeout(ctx, clusterStorageListTimeout(perRepositoryTimeout))
	defer cancelList()
	req, err := http.NewRequestWithContext(listCtx, http.MethodGet, strings.TrimRight(master, "/")+strings.TrimSuffix(clusterStoragePath, "/"), nil)
	if err != nil {
		result = clusterReconcileStage("master-list", err)
		return result
	}
	resp, err := c.Do(req)
	if err != nil {
		result = clusterReconcileStage("master-list", err)
		return result
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		result = clusterReconcileStage("master-list", errors.New("cluster master repository list unavailable"))
		return result
	}
	var storage []protocol.StorageRegistration
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&storage) != nil {
		result = clusterReconcileStage("master-list", errors.New("invalid cluster master repository list"))
		return result
	}
	if err := listCtx.Err(); err != nil {
		result = clusterReconcileStage("master-list", err)
		return result
	}
	cancelList()
	for _, entry := range storage {
		if entry.ClusterID != s.State.ClusterID {
			result = clusterReconcileStage("master-list", errors.New("cluster master returned another cluster repository"))
			return result
		}
	}
	clusterStorageReconcileMu.Lock()
	defer clusterStorageReconcileMu.Unlock()
	// The list may have arrived before an activation that imported newer
	// signed repositories. Revalidate only after joining its native-write fence.
	if err := clusterStorageReconcileAuthority(s, membership); err != nil {
		result = clusterReconcileStage("master-list", err)
		return result
	}
	desired, last := reconcileClusterStorageEntries(ctx, s, master, storage, perRepositoryTimeout)
	if err := ctx.Err(); err != nil {
		result = clusterReconcileStage("repository", err)
		return result
	}
	// Each entry's probe drops the fence, so a promotion may have moved authority meanwhile.
	if err := clusterStorageReconcileAuthority(s, membership); err != nil {
		result = clusterReconcileStage("orphan-detach", err)
		return result
	}
	current, checks := engine.AppliedStorage()
	if !managedVMChecksReady(checks) {
		result = clusterReconcileStage("local-observation", vmhost.ErrManagedJournalIncomplete)
		return result
	}
	byID := make(map[string]int, len(current))
	for i := range current {
		byID[current[i].ID] = i
	}
	for _, entry := range beforeList {
		index, exists := byID[entry.ID]
		if !exists {
			continue
		}
		observed := &current[index]
		if observed.Tombstone || observed.Generation != entry.Generation || observed.Name != entry.Name ||
			!reflect.DeepEqual(observed.Source, entry.Source) || !reflect.DeepEqual(observed.Identity, entry.Identity) {
			continue
		}
		if err := ctx.Err(); err != nil {
			result = clusterReconcileStage("orphan-detach", err)
			return result
		}
		if !desired[entry.ID] && protocol.IsClusterSharedStorage(entry) {
			convergenceItem(ctx, entry.ID, entry.Name, true)
			// Only unchanged repositories observed before the list request may be orphaned.
			// Precheck before Execute, exactly as the network and media orphan loops do: a
			// repository a local VM disk or an imported ISO still holds would otherwise mint
			// a journal entry on every probe tick and reach the retained-entry cap in a day.
			if err := engine.CheckStorageDetach(ctx, entry.ID); err != nil {
				last = clusterReconcileStage("orphan-detach", clusterConvergeRefusalf("cluster repository %s cannot be detached on this host: %s", entry.ID, err))
				convergenceItemDone(ctx, err)
				continue
			}
			timeout := perRepositoryTimeout
			if entry.StorageKind() == protocol.StorageKindNFS {
				// Leaving its lease lockspace waits for sanlock to release it.
				timeout = max(timeout, time.Minute)
			}
			work, cancel := context.WithTimeout(ctx, timeout)
			// Deterministic within the UTC hour: an unexpected native failure replays one
			// stored entry instead of writing a new file on every probe tick, and retries
			// for real next hour.
			detachResult, detachErr := engine.Execute(work, protocol.Command{OperationID: clusterConvergeOperation("storage-detach", entry.ID, entry.Generation), Kind: "storage-detach", StorageLifecycle: &protocol.StorageLifecycleRequest{Action: "detach", RepositoryID: entry.ID, ClusterID: s.State.ClusterID, HostID: s.State.HostID, ExpectedGeneration: entry.Generation}}, nil)
			deadlineErr := work.Err()
			cancel()
			if deadlineErr != nil {
				last = clusterReconcileStage("orphan-detach", deadlineErr)
				convergenceItemDone(ctx, deadlineErr)
				if ctx.Err() != nil {
					result = clusterReconcileStage("orphan-detach", deadlineErr)
					return result
				}
				continue
			}
			if detachErr != nil || detachResult.Status != "succeeded" {
				last = clusterReconcileStage("orphan-detach", errors.New("cluster storage detach did not converge"))
				convergenceItemDone(ctx, last)
			} else {
				convergenceItemDone(ctx, nil)
			}
		}
	}
	liftChangedStorageBlocks(s)
	result = last
	return result
}

func reconcileClusterStorageEntries(ctx context.Context, s *Store, master string, storage []protocol.StorageRegistration, perRepositoryTimeout time.Duration) (map[string]bool, error) {
	desired := map[string]bool{}
	var last error
	items := make([]string, 0, len(storage))
	for _, entry := range storage {
		items = append(items, entry.ID+":"+strconv.FormatUint(entry.Generation, 10))
	}
	convergenceItems(ctx, items)
	for _, entry := range storage {
		if err := ctx.Err(); err != nil {
			return desired, err
		}
		desired[entry.ID] = true
		convergenceItem(ctx, entry.ID, entry.Name, false)
		timeout := perRepositoryTimeout
		if protocol.IsSharedLVM(entry) {
			// Joining its lockspace waits for sanlock; a probe-sized deadline kills every join.
			timeout = max(timeout, vmhost.SharedLVMJoinTimeout)
		}
		work, cancel := context.WithTimeout(ctx, timeout)
		err := reconcileClusterStorage(work, s, master, entry.ID)
		deadlineErr := work.Err()
		cancel()
		if deadlineErr != nil {
			last = clusterReconcileStage("repository", deadlineErr)
			convergenceItemDone(ctx, deadlineErr)
			continue
		}
		// Name the storage, never the raw error: a failure before the member applies it reaches
		// no other report.
		var refusal clusterConvergeRefusal
		if err != nil && !errors.As(err, &refusal) {
			err = clusterConvergeRefusalf("storage %s could not be applied on this host and will be tried again", entry.Name)
		}
		convergenceItemDone(ctx, err)
		if err != nil {
			last = clusterReconcileStage("repository", err)
		}
	}
	return desired, last
}

func recordClusterReconcile(s *Store, err error) {
	clusterReconcileStatus.Lock()
	defer clusterReconcileStatus.Unlock()
	clusterReconcileStatus.byDir[s.dir] = clusterReconcileObservation{at: time.Now().UTC(), err: err, stage: clusterReconcileErrorStage(err)}
}
func ClusterStorageReconcileCheck(s *Store) *protocol.Check {
	membership, err := Membership(s)
	if err != nil {
		return nil
	}
	if membership.MasterHostID == s.State.HostID {
		return &protocol.Check{Name: "cluster-storage-reconciliation", Status: "healthy", Freshness: "fresh", ObservedAt: time.Now().UTC()}
	}
	clusterReconcileStatus.Lock()
	observed, ok := clusterReconcileStatus.byDir[s.dir]
	clusterReconcileStatus.Unlock()
	if !ok {
		return &protocol.Check{Name: "cluster-storage-reconciliation", Status: "unknown", Freshness: "unknown", ObservedAt: time.Now().UTC(), Error: "Waiting for this host's first storage sync with the cluster master."}
	}
	if time.Since(observed.at) > 2*time.Minute {
		return &protocol.Check{Name: "cluster-storage-reconciliation", Status: "unknown", Freshness: "stale", ObservedAt: observed.at, Error: "No recent storage sync with the cluster master."}
	}
	if observed.err != nil {
		outcome := "failed"
		if errors.Is(observed.err, context.DeadlineExceeded) {
			outcome = "timed out"
		}
		if errors.Is(observed.err, context.Canceled) {
			outcome = "cancelled"
		}
		message := "This host could not sync storage with the cluster master (" + observed.stage + " " + outcome + ")."
		var refusal clusterConvergeRefusal
		if errors.As(observed.err, &refusal) {
			message = "This host could not sync storage with the cluster master: " + refusal.detail
		}
		return &protocol.Check{Name: "cluster-storage-reconciliation", Status: "failed", Freshness: "fresh", ObservedAt: observed.at, Error: message}
	}
	return &protocol.Check{Name: "cluster-storage-reconciliation", Status: "healthy", Freshness: "fresh", ObservedAt: observed.at}
}
