// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// The cluster master keeps a recovery record on each repository that keeps one: a manifest volume
// on shared LVM (vmhost.SharedLVMManifest), a .nex-recovery record on an NFS or SMB share, a local
// directory or a ZFS dataset (vmhost.WriteFileRecovery, the same model). The master writes those
// registered on it; a member writes those of its own local and ZFS repositories, which it reports
// in its VM inventory, from the entries the master sends it. Every VM whose volumes all lie on such
// repositories is recorded in each of them, taken from the master's cluster VM records and
// snapshot history store, so a fresh cluster importing them can define the VMs again. A record written by another cluster names VMs this cluster has
// no record of; they are marked pending in it, which is their only durable record, until the
// operator imports them (storage-import-vms) onto the hosts the import's placement chooses. Shared
// LVM VMs are imported on first read; NFS and SMB VMs wait for that explicit import.

// clusterStorageManifestInterval is how often the master brings its manifests up to date when no
// cluster VM record change prompts it.
const clusterStorageManifestInterval = 5 * time.Minute

// The manifest volume of a shared LVM repository; tests replace both. A file repository's record
// is read and written through readClusterFileRecord and writeClusterFileRecord.
var (
	readClusterStorageManifest  = vmhost.ReadSharedLVMManifest
	writeClusterStorageManifest = vmhost.WriteSharedLVMManifest
)

var errClusterStorageManifestNotMaster = errors.New("recovery manifests are kept by the cluster master")
var errClusterStorageManifestAccess = errors.New("the cluster master has no healthy access to this repository")
var errClusterStorageManifestNotApplicable = errors.New("VM is not wholly recoverable from cluster-shared repositories")

func clusterVMRecoveryRequired(s *Store, spec *protocol.VMCreateSpec) (bool, error) {
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return false, errors.New("VM recovery storage is unavailable")
	}
	return clusterVMNeedsRecovery(spec, storage), nil
}

// clusterVMNeedsRecovery reports whether a change of the VM waits for its recovery record entry:
// every disk of spec lies on a repository of storage, this host's, that keeps a record or, for a
// VM whose definition is gone (spec nil), any such repository is registered.
func clusterVMNeedsRecovery(spec *protocol.VMCreateSpec, storage []protocol.StorageRegistration) bool {
	recorded := func(id string) bool {
		return slices.ContainsFunc(storage, func(repo protocol.StorageRegistration) bool {
			return !repo.Tombstone && clusterRecoveryRecorded(repo) && (spec == nil || repo.ID == id)
		})
	}
	if spec == nil {
		return recorded("")
	}
	return len(spec.Disks) > 0 && !slices.ContainsFunc(spec.Disks, func(disk protocol.VMDisk) bool { return !recorded(disk.StorageID) })
}

// confirmClusterStorageManifest is a completion gate, after releasing all cluster locks.
// Its receipt proves the settled VM and snapshot history are already on their LUN.
func confirmClusterStorageManifest(ctx context.Context, s *Store, vmID string, required bool) error {
	// Local/file-backed VMs must not queue behind shared-storage import or LUN I/O.
	// Revalidate this preflight without taking work; applicable VMs are read again under it.
	if !required {
		repos, err := clusterStorageManifestRepositories(s)
		if err != nil {
			return err
		}
		clusterVMMu.Lock()
		state, err := loadClusterVMs(s)
		clusterVMMu.Unlock()
		if err != nil {
			return err
		}
		outside := func(record clusterVMRecord, repos []protocol.StorageRegistration) bool {
			repos = clusterRecoveryReposOn(record.HostID, repos)
			_, known := clusterVMRecoveryRepositories(record, repos)
			onManifest := slices.ContainsFunc(record.Spec.Disks, func(disk protocol.VMDisk) bool {
				return slices.ContainsFunc(repos, func(repo protocol.StorageRegistration) bool { return repo.ID == disk.StorageID })
			})
			return len(clusterVMRecordedRepositories(record, repos)) == 0 && (known || !onManifest)
		}
		// The second read checks only this VM's record and the decision it gives, never the other
		// repositories or their live access. If either changed, the gate under work decides.
		if record, ok := state.VMs[vmID]; ok && outside(record, repos) {
			currentRepos, err := clusterStorageManifestRepositories(s)
			if err != nil {
				return err
			}
			clusterVMMu.Lock()
			current, err := loadClusterVMs(s)
			clusterVMMu.Unlock()
			if err == nil && reflect.DeepEqual(current.VMs[vmID], record) && outside(record, currentRepos) {
				return errClusterStorageManifestNotApplicable
			}
		}
	}
	runtime := clusterStorageManifestRuntimeFor(s)
	runtime.work.Lock()
	defer runtime.work.Unlock()
	repos, err := clusterStorageManifestRepositories(s)
	if err != nil {
		return err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return err
	}
	record, ok := state.VMs[vmID]
	if !ok {
		// Only the repositories the deleting host could use can hold the VM.
		var held []protocol.StorageRegistration
		for host, inv := range state.Inventory {
			if slices.Contains(inv.Deleted, vmID) {
				held = append(held, clusterRecoveryReposOn(host, repos)...)
			}
		}
		if len(held) == 0 {
			return errors.New("VM recovery record is unavailable")
		}
		slices.SortFunc(held, func(a, b protocol.StorageRegistration) int {
			return strings.Compare(clusterRecoveryKey(a), clusterRecoveryKey(b))
		})
		held = slices.CompactFunc(held, func(a, b protocol.StorageRegistration) bool { return clusterRecoveryKey(a) == clusterRecoveryKey(b) })
		for _, repo := range held {
			manifest, err := recordClusterStorageManifest(ctx, s, runtime, repo, nil)
			runtime.record(clusterRecoveryKey(repo), manifest, err)
			if clusterRecoveryRecordForeign(repo, err) {
				continue // It lists no VM of this cluster, so the deleted one has no entry to remove.
			}
			if err != nil {
				return err
			}
			if slices.ContainsFunc(manifest.VMs, func(vm vmhost.SharedLVMManifestVM) bool { return vm.Spec.ID == vmID && !vm.Pending }) {
				return errors.New("deleted VM still has a recovery manifest entry")
			}
		}
		clusterVMMu.Lock()
		current, err := loadClusterVMs(s)
		_, exists := current.VMs[vmID]
		clusterVMMu.Unlock()
		if err != nil || exists {
			return errors.New("deleted VM recovery record changed before completion")
		}
		return nil
	}
	// Only repositories that keep a record concern this gate, and of the local and ZFS ones only
	// those of the VM's own host; a disk on any other storage has no record to wait for.
	repos = clusterRecoveryReposOn(record.HostID, repos)
	onManifest := func(disk protocol.VMDisk) bool {
		return slices.ContainsFunc(repos, func(repo protocol.StorageRegistration) bool { return repo.ID == disk.StorageID })
	}
	disks := record.Spec.Disks
	disksOnManifest := len(disks) > 0 && !slices.ContainsFunc(disks, func(disk protocol.VMDisk) bool { return !onManifest(disk) })
	required = required || disksOnManifest
	_, known := clusterVMRecoveryRepositories(record, repos)
	set := clusterVMRecordedRepositories(record, repos)
	switch {
	case required && len(disks) == 0:
		return errors.New("VM has no disk recovery repository")
	case !known && (required || slices.ContainsFunc(disks, onManifest)):
		return errors.New("VM snapshot storage dependencies are unavailable")
	case required && !disksOnManifest:
		return errors.New("VM recovery repository is unavailable")
	case len(set) == 0:
		clusterVMMu.Lock()
		current, err := loadClusterVMs(s)
		unchanged := err == nil && reflect.DeepEqual(current.VMs[vmID], record)
		clusterVMMu.Unlock()
		if !unchanged {
			return errors.New("VM recovery dependencies changed before completion")
		}
		return errClusterStorageManifestNotApplicable
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	entry, err := clusterStorageManifestEntryReason(s, record, set, membership.Members, state.Inventory[record.HostID].Machine)
	if err != nil {
		return err
	}
	// Every repository the VM lies on must hold the entry, under one sequence; one that cannot be
	// written, or whose owner does not answer, fails the gate, and the caller retries it.
	var sequence uint64
	for _, repo := range set {
		manifest, err := recordClusterStorageManifest(ctx, s, runtime, repo, nil)
		runtime.record(clusterRecoveryKey(repo), manifest, err)
		if clusterRecoveryRecordForeign(repo, err) {
			return clusterRecoveryRecordProblem(repo, err)
		}
		if err != nil {
			return err
		}
		j := slices.IndexFunc(manifest.VMs, func(vm vmhost.SharedLVMManifestVM) bool { return vm.Spec.ID == vmID })
		recorded := entry
		if j >= 0 {
			recorded.Sequence = manifest.VMs[j].Sequence
		}
		if j < 0 || !reflect.DeepEqual(manifest.VMs[j], recorded) || sequence != 0 && recorded.Sequence != sequence {
			return errors.New("VM recovery manifest changed before completion")
		}
		sequence = recorded.Sequence
	}
	clusterVMMu.Lock()
	current, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return errors.New("VM recovery record changed before completion")
	}
	if latest, settled := clusterStorageManifestEntry(s, current.VMs[vmID], set, membership.Members, current.Inventory[record.HostID].Machine); !settled || !reflect.DeepEqual(latest, entry) {
		return errors.New("VM recovery record changed before completion")
	}
	return nil
}

func confirmClusterVMCreation(ctx context.Context, s *Store, spec protocol.VMCreateSpec) error {
	required, err := clusterVMRecoveryRequired(s, &spec)
	if err != nil || !required {
		return err
	}
	return publishClusterVMInventory(ctx, s, false, spec.ID)
}

// clusterStorageManifestRuntime is one Core's view of its repositories' manifests: on the master,
// the copy each repository last held as this process read or wrote it and the outcome reported
// for it; on any host, the outcome of the last write of each of its own local and ZFS records.
type clusterStorageManifestRuntime struct {
	// work serializes passes, completion gates and imports, always outside clusterVMMu.
	work   sync.Mutex
	kick   chan struct{}
	mu     sync.Mutex
	copies map[string]*vmhost.SharedLVMManifest // by clusterRecoveryKey; nil when it has none yet
	lost   map[string]bool                      // the copies their repository no longer holds, by clusterRecoveryKey
	status map[string]clusterStorageManifestOutcome
	owned  map[string]clusterStorageManifestOutcome // by repository ID
}

// clusterStorageManifestOutcome is what Core reports of a record. blocked is an Error that lasts
// until the operator acts, so the repository is not healthy.
type clusterStorageManifestOutcome struct {
	protocol.StorageRecoveryManifest
	blocked bool
}

func (o *clusterStorageManifestOutcome) fail(err error) {
	o.Error = ""
	if err != nil {
		o.Error = err.Error()
	}
	o.blocked = errors.As(err, new(clusterRecoveryRecordBlocked)) || errors.Is(err, errClusterStorageManifestUnrestored)
}

// report sets the outcome on repo, a copy for the inventory.
func (o clusterStorageManifestOutcome) report(repo *protocol.StorageRegistration) {
	repo.RecoveryManifest = &o.StorageRecoveryManifest
	if o.blocked && repo.Access.Status == "healthy" {
		repo.Access.Status, repo.Access.Error = "degraded", o.Error
	}
}

var clusterStorageManifestRuntimes sync.Map // by state directory

func clusterStorageManifestRuntimeFor(s *Store) *clusterStorageManifestRuntime {
	runtime, _ := clusterStorageManifestRuntimes.LoadOrStore(s.dir, &clusterStorageManifestRuntime{
		kick: make(chan struct{}, 1), copies: map[string]*vmhost.SharedLVMManifest{}, lost: map[string]bool{}, status: map[string]clusterStorageManifestOutcome{},
		owned: map[string]clusterStorageManifestOutcome{},
	})
	return runtime.(*clusterStorageManifestRuntime)
}

// requestClusterStorageManifests asks the running Core for a manifest pass without waiting.
func requestClusterStorageManifests(s *Store) {
	if runtime, ok := clusterStorageManifestRuntimes.Load(s.dir); ok {
		select {
		case runtime.(*clusterStorageManifestRuntime).kick <- struct{}{}:
		default:
		}
	}
}

// clusterStorageManifestGap is the least time between two passes a cluster VM record change prompts:
// the master rewrites its records at every member's inventory report.
var clusterStorageManifestGap = 30 * time.Second

// RunClusterStorageManifests keeps the master's manifests current until ctx ends: after cluster VM
// record changes, after a repository import, and periodically. It does nothing on a member.
func RunClusterStorageManifests(ctx context.Context, s *Store) {
	runtime := clusterStorageManifestRuntimeFor(s)
	ticker := time.NewTicker(clusterStorageManifestInterval)
	defer ticker.Stop()
	for {
		// Changes requested until now are covered by this pass.
		select {
		case <-runtime.kick:
		default:
		}
		started := time.Now()
		pass, cancel := context.WithTimeout(ctx, clusterStorageManifestInterval)
		writeClusterStorageManifests(pass, s)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-runtime.kick:
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Until(started.Add(clusterStorageManifestGap))):
			}
		}
	}
}

// writeClusterStorageManifests keeps manifests current. The first worker read of a foreign-cluster
// manifest imports recoverable VMs with spread placement; later passes only observe waiting VMs.
func writeClusterStorageManifests(ctx context.Context, s *Store) {
	runtime := clusterStorageManifestRuntimeFor(s)
	findLostRecoveryRecords(ctx, s, runtime)
	runtime.work.Lock()
	defer runtime.work.Unlock()
	rereadBlockedRecoveryRecords(ctx, s, runtime)
	repos, err := clusterStorageManifestRepositories(s)
	if errors.Is(err, errClusterStorageManifestNotMaster) {
		runtime.keep(nil)
		return
	}
	if err != nil {
		return
	}
	runtime.keep(repos)
	var attached []string
	ready := make([]protocol.StorageRegistration, 0, len(repos))
	for _, repo := range repos {
		if clusterStorageManifestReachable(repo) {
			manifest, err := loadClusterStorageManifest(ctx, s, runtime, repo)
			if err != nil {
				runtime.record(clusterRecoveryKey(repo), manifest, err)
				continue
			}
			if manifest != nil && manifest.ClusterID != s.State.ClusterID && !clusterRecoveryFileRepository(repo) {
				attached = append(attached, clusterRecoveryKey(repo))
			}
		}
		ready = append(ready, repo)
	}
	recordClusterStorageManifests(ctx, s, runtime, ready, nil)
	run, err := newClusterStorageImport(s, runtime, repos)
	if err != nil {
		return
	}
	imports := &vmhost.SharedLVMManifest{}
	for _, id := range attached {
		if manifest := run.copies[id]; manifest != nil {
			imports.VMs = append(imports.VMs, manifest.VMs...)
		}
	}
	// One whose ID this cluster deleted waits for the operator: Core never brings it back by itself.
	imports.VMs = slices.DeleteFunc(imports.VMs, func(vm vmhost.SharedLVMManifestVM) bool { return len(run.deleted[vm.Spec.ID]) != 0 })
	marks := run.importPending(ctx, imports)
	for id, mark := range run.examine(ctx) {
		if _, attempted := marks[id]; !attempted {
			marks[id] = mark
		}
	}
	if len(marks) != 0 {
		recordClusterStorageManifests(ctx, s, runtime, repos, marks)
	}
}

// recordClusterStorageManifests reads every available copy before rewriting any repository, so
// pruning sees waiting consumers on other LUNs, and returns each outcome by clusterRecoveryKey.
func recordClusterStorageManifests(ctx context.Context, s *Store, runtime *clusterStorageManifestRuntime, repos []protocol.StorageRegistration, marks map[string]clusterStorageImportMark) map[string]error {
	outcomes := map[string]error{}
	for _, repo := range repos {
		key := clusterRecoveryKey(repo)
		if !clusterStorageManifestReachable(repo) {
			outcomes[key] = errClusterStorageManifestAccess
			runtime.record(key, nil, outcomes[key])
			continue
		}
		manifest, err := loadClusterStorageManifest(ctx, s, runtime, repo)
		if err != nil {
			runtime.record(key, manifest, err)
			outcomes[key] = err
		}
	}
	for _, repo := range repos {
		key := clusterRecoveryKey(repo)
		if outcomes[key] != nil {
			continue
		}
		manifest, err := recordClusterStorageManifest(ctx, s, runtime, repo, marks)
		runtime.record(key, manifest, err)
		outcomes[key] = err
	}
	return outcomes
}

// keep forgets every repository not in repos; a host that is not the master forgets all, so a
// later promotion reads each manifest again.
func (r *clusterStorageManifestRuntime) keep(repos []protocol.StorageRegistration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := func(key string) bool {
		return slices.ContainsFunc(repos, func(repo protocol.StorageRegistration) bool { return clusterRecoveryKey(repo) == key })
	}
	maps.DeleteFunc(r.copies, func(key string, _ *vmhost.SharedLVMManifest) bool { return !kept(key) })
	maps.DeleteFunc(r.lost, func(key string, _ bool) bool { return !kept(key) })
	maps.DeleteFunc(r.status, func(key string, _ clusterStorageManifestOutcome) bool { return !kept(key) })
}

// own keeps the outcome of writing m, this host's record of its own repository id. A failed write
// keeps the last copy's time and count.
func (r *clusterStorageManifestRuntime) own(id string, m vmhost.SharedLVMManifest, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	status := r.owned[id]
	if err == nil {
		status.WrittenAt, status.VMs = m.WrittenAt, len(m.VMs)
	}
	status.fail(err)
	r.owned[id] = status
}

// ownRead keeps problem, why this host cannot keep the record of its own repository id, or clears
// the one an earlier reading kept.
func (r *clusterStorageManifestRuntime) ownRead(id string, problem error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if status := r.owned[id]; problem != nil || status.blocked {
		status.fail(problem)
		r.owned[id] = status
	}
}

// record keeps the reported outcome of a pass: the manifest it left, when it has one, and its
// failure. A failed pass keeps the last copy's time and count.
func (r *clusterStorageManifestRuntime) record(id string, manifest *vmhost.SharedLVMManifest, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	status := r.status[id]
	if manifest != nil {
		status.WrittenAt, status.VMs = manifest.WrittenAt, len(manifest.VMs)
	}
	status.fail(err)
	r.status[id] = status
}

func (r *clusterStorageManifestRuntime) copy(id string) (*vmhost.SharedLVMManifest, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	manifest, known := r.copies[id]
	return manifest, known
}

func (r *clusterStorageManifestRuntime) setCopy(id string, manifest *vmhost.SharedLVMManifest) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.copies[id] = manifest
	delete(r.lost, id)
}

// markLost has the next pass write the copy held again, unless another was written meanwhile.
func (r *clusterStorageManifestRuntime) markLost(id string, held *vmhost.SharedLVMManifest) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.copies[id] == held {
		r.lost[id] = true
	}
}

func (r *clusterStorageManifestRuntime) isLost(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lost[id]
}

func (r *clusterStorageManifestRuntime) forgetCopy(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.copies, id)
}

func (r *clusterStorageManifestRuntime) copiesSnapshot() map[string]*vmhost.SharedLVMManifest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return maps.Clone(r.copies)
}

// errClusterStorageManifestUnsettled reports that a VM's recovery manifest entry cannot be
// built from the master's current record (missing or stale layout, unbound history, or invalid
// recovery paths/XML). Unlike a repository I/O error, no manifest write happened.
var errClusterStorageManifestUnsettled = errors.New("VM recovery layout or snapshot history is not settled")

// clusterStorageManifestMasterRepos lists the recovery-recorded repositories registered on this
// master, read outside clusterVMMu so callers can precheck reservations without lock-order issues.
func clusterStorageManifestMasterRepos(s *Store) ([]protocol.StorageRegistration, error) {
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return nil, errors.New("managed storage state is unavailable")
	}
	if monitor := s.storageMonitor.Load(); monitor != nil {
		storage = monitor.Overlay(storage)
	}
	var repos []protocol.StorageRegistration
	for _, repo := range storage {
		if !repo.Tombstone && clusterRecoveryRecorded(repo) && repo.ClusterID == s.State.ClusterID && repo.HostID == s.State.HostID {
			repos = append(repos, repo)
		}
	}
	return repos, nil
}

func clusterStorageManifestReposFor(s *Store, membership protocol.ClusterMembership, state clusterVMState, masterRepos []protocol.StorageRegistration) []protocol.StorageRegistration {
	repos := slices.Clone(masterRepos)
	for _, member := range membership.Members {
		if member.HostID != s.State.HostID && clusterVMInventoryMember(member) {
			repos = append(repos, state.Inventory[member.HostID].RecordedStorage...)
		}
	}
	return repos
}

// clusterVMSnapshotManifestPrecheck verifies, before saving a new snapshot reservation, that any
// recovery manifest holding the VM can form a settled entry for that reserved record. Refusing
// here avoids saving an unconfirmable PendingRecovery that would strand the VM in a deadlock.
func clusterVMSnapshotManifestPrecheck(s *Store, membership protocol.ClusterMembership, state clusterVMState, record clusterVMRecord, masterRepos []protocol.StorageRegistration) error {
	repos := clusterRecoveryReposOn(record.HostID, clusterStorageManifestReposFor(s, membership, state, masterRepos))
	_, known := clusterVMRecoveryRepositories(record, repos)
	set := clusterVMRecordedRepositories(record, repos)
	onManifest := func(disk protocol.VMDisk) bool {
		return slices.ContainsFunc(repos, func(repo protocol.StorageRegistration) bool { return repo.ID == disk.StorageID })
	}
	if !known && slices.ContainsFunc(record.Spec.Disks, onManifest) {
		return errors.New("VM snapshot storage dependencies are unavailable")
	}
	if len(set) == 0 {
		return nil
	}
	_, err := clusterStorageManifestEntryReason(s, record, set, membership.Members, state.Inventory[record.HostID].Machine)
	return err
}

// clusterStorageManifestLacksPendingOpLocked verifies, with runtime.work held by the caller and
// without taking clusterVMMu, that none of set hold a manifest entry with PendingOperation for
// operationID.
func clusterStorageManifestLacksPendingOpLocked(ctx context.Context, s *Store, runtime *clusterStorageManifestRuntime, vmID, operationID string, set []protocol.StorageRegistration) error {
	for _, repo := range set {
		manifest, err := loadClusterStorageManifest(ctx, s, runtime, repo)
		if clusterRecoveryRecordForeign(repo, err) {
			continue
		}
		if err != nil {
			return err
		}
		if manifest == nil {
			continue
		}
		for _, vm := range manifest.VMs {
			if vm.Spec.ID == vmID && vm.PendingOperation != nil && vm.PendingOperation.Reservation.OperationID == operationID {
				return errors.New("recovery manifest still records the pending snapshot operation")
			}
		}
	}
	return nil
}

// clusterStorageManifestLacksPendingOp verifies that none of vmID's recovery repositories hold a
// manifest entry with PendingOperation for operationID. Used when cancelling an unconfirmed
// pre-effect snapshot reservation whose manifest entry cannot be written: if the operation never
// reached any repository manifest, clearing PendingRecovery on the master leaves storage consistent.
func clusterStorageManifestLacksPendingOp(ctx context.Context, s *Store, vmID, operationID string) error {
	runtime := clusterStorageManifestRuntimeFor(s)
	runtime.work.Lock()
	defer runtime.work.Unlock()
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || membership.ClusterID != s.State.ClusterID || requireClusterAuthorityWritable(s) != nil {
		return errClusterStorageManifestNotMaster
	}
	masterRepos, err := clusterStorageManifestMasterRepos(s)
	if err != nil {
		return err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return err
	}
	record, ok := state.VMs[vmID]
	if !ok {
		return nil
	}
	repos := clusterRecoveryReposOn(record.HostID, clusterStorageManifestReposFor(s, membership, state, masterRepos))
	set := clusterVMRecordedRepositories(record, repos)
	return clusterStorageManifestLacksPendingOpLocked(ctx, s, runtime, vmID, operationID, set)
}

// clusterStorageManifestRepositories lists the repositories that keep a record: those registered on
// this master, with this host's latest observation of its access to them, and each member's own
// local and ZFS ones as its last VM inventory reported them, a silent member's included, so a
// change of its VMs waits for it.
func clusterStorageManifestRepositories(s *Store) ([]protocol.StorageRegistration, error) {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID || membership.ClusterID != s.State.ClusterID || requireClusterAuthorityWritable(s) != nil {
		return nil, errClusterStorageManifestNotMaster
	}
	repos, err := clusterStorageManifestMasterRepos(s)
	if err != nil {
		return nil, err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	for _, member := range membership.Members {
		if member.HostID != s.State.HostID && clusterVMInventoryMember(member) {
			repos = append(repos, state.Inventory[member.HostID].RecordedStorage...)
		}
	}
	return repos, nil
}

func clusterStorageManifestReachable(repo protocol.StorageRegistration) bool {
	return repo.Access.Status == "healthy" && repo.Access.Writable
}

// clusterStorageManifestNetworks are this cluster's reported per-host network registrations.
func clusterStorageManifestNetworks(s *Store) ([]protocol.NetworkRegistration, error) {
	networks, err := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedNetworks()
	if err != nil {
		return nil, err
	}
	membership, err := Membership(s)
	if err != nil {
		return nil, err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	master := networks
	for _, member := range membership.Members {
		inv := state.Inventory[member.HostID]
		if member.HostID != s.State.HostID && member.Status == "ready" && member.Generation == membership.Generation && inv.Generation == membership.Generation && !inv.ObservedAt.IsZero() && time.Since(inv.ObservedAt) <= clusterStorageManifestInterval {
			for _, n := range inv.Networks {
				if n.Kind != "shared" || currentSharedNetwork(master, n) {
					networks = append(networks, n)
				}
			}
		}
	}
	return slices.DeleteFunc(networks, func(n protocol.NetworkRegistration) bool {
		return n.Tombstone || n.ClusterID != s.State.ClusterID
	}), nil
}

// clusterNetworkNamed is the one network of networks called name, or "" for none or several.
func clusterNetworkNamed(networks []protocol.NetworkRegistration, name string) string {
	found := ""
	for _, n := range networks {
		if name == "" || n.Name != name {
			continue
		}
		if found != "" && found != n.ID {
			return ""
		}
		found = n.ID
	}
	return found
}

// loadClusterStorageManifest reads a repository once per runtime, before any pass adopts its manifest.
func loadClusterStorageManifest(ctx context.Context, s *Store, runtime *clusterStorageManifestRuntime, repo protocol.StorageRegistration) (*vmhost.SharedLVMManifest, error) {
	if !clusterStorageManifestIdentified(repo) {
		return nil, errors.New("the repository's identity is not recorded")
	}
	previous, known := runtime.copy(clusterRecoveryKey(repo))
	if !known {
		read, err := readClusterRecoveryRecordOf(ctx, s, repo)
		switch {
		case clusterRecoveryRecordReplaceable(err):
			read = nil // The next write replaces it.
		case err != nil && clusterRecoveryFileRepository(repo) && (!clusterRecoveryOwnedElsewhere(s, repo) || clusterRecoveryRecordStatus(nil, err) != clusterRecoveryRecordUnreadable):
			return nil, clusterRecoveryRecordProblem(repo, err)
		case err != nil:
			return nil, err
		}
		if read != nil && !clusterStorageManifestRestored(s, repo, *read) {
			// Its VMs name the repository ID and generation the import could not restore.
			// Rewriting them would break their snapshot catalogs and generation checks, so
			// the manifest is kept unchanged and its VMs wait, refused, as reported here.
			held := *read
			held.VMs = slices.Clone(read.VMs)
			for i := range held.VMs {
				held.VMs[i].Pending, held.VMs[i].ImportError = true, errClusterStorageManifestUnrestored.Error()
			}
			read = &held
		}
		previous = read
		runtime.setCopy(clusterRecoveryKey(repo), read)
	}
	if previous != nil && !clusterStorageManifestRestored(s, repo, *previous) {
		return previous, errClusterStorageManifestUnrestored
	}
	return previous, nil
}

// recordClusterStorageManifest brings repo's manifest up to date with the cluster VM records and
// writes it when its content changed or the repository lost it. marks are what an import pass found of VMs awaiting import.
func recordClusterStorageManifest(ctx context.Context, s *Store, runtime *clusterStorageManifestRuntime, repo protocol.StorageRegistration, marks map[string]clusterStorageImportMark) (*vmhost.SharedLVMManifest, error) {
	previous, err := loadClusterStorageManifest(ctx, s, runtime, repo)
	if err != nil {
		return previous, err
	}
	networks, err := clusterStorageManifestNetworks(s)
	if err != nil {
		return previous, err
	}
	next, err := buildClusterStorageManifest(s, repo, previous, marks, runtime.copiesSnapshot(), networks)
	if err != nil {
		return previous, err
	}
	if previous != nil && sameClusterStorageManifest(*previous, next) && !runtime.isLost(clusterRecoveryKey(repo)) {
		return previous, nil
	}
	next.WrittenAt = time.Now().UTC()
	for i := range next.Networks {
		if slices.ContainsFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == next.Networks[i].ID }) {
			next.Networks[i].RecordedAt = &next.WrittenAt
		}
	}
	if err := writeClusterRecoveryRecord(ctx, s, repo, next, previous == nil); err != nil {
		if errors.Is(err, vmhost.ErrFileRecoveryChanged) {
			runtime.forgetCopy(clusterRecoveryKey(repo)) // The next pass starts from the record there.
		}
		if clusterRecoveryRecordStatus(nil, err) != clusterRecoveryRecordUnreadable && clusterRecoveryFileRepository(repo) {
			err = clusterRecoveryRecordProblem(repo, err)
		}
		return previous, err
	}
	runtime.setCopy(clusterRecoveryKey(repo), &next)
	return &next, nil
}

var errClusterStorageManifestUnrestored = errors.New("the repository's original identity could not be restored, so its VMs cannot be imported")

// clusterStorageManifestRestored reports whether repo is the repository the manifest records: its
// ID, its volume group exactly as observed and, for a manifest another cluster wrote, the
// generation its VMs' records were checked against.
func clusterStorageManifestRestored(s *Store, repo protocol.StorageRegistration, m vmhost.SharedLVMManifest) bool {
	if clusterRecoveryFileRepository(repo) {
		return m.Repository.ID == repo.ID && clusterFileRepositoryRestored(repo, m.Repository) && (m.ClusterID == s.State.ClusterID || m.Repository.Generation == repo.Generation)
	}
	return m.Repository.ID == repo.ID && m.Repository.VolumeGroupUUID == repo.Identity.ISCSI.VolumeGroupUUID &&
		(m.ClusterID == s.State.ClusterID || m.Repository.Generation == repo.Generation)
}

func sameClusterStorageManifest(a, b vmhost.SharedLVMManifest) bool {
	a.WrittenAt, b.WrittenAt = time.Time{}, time.Time{}
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

// buildClusterStorageManifest records each VM recorded on repo from its settled record, under the
// sequence of that entry, and keeps the previous entry of one whose record is not settled. A
// previous entry without a record stays only while it is pending; a manifest another cluster wrote
// marks all of those pending, one this cluster deleted under the same ID included: that cluster's VM
// is not the one deleted here. A local or ZFS repository records only the VMs of its own host.
func buildClusterStorageManifest(s *Store, repo protocol.StorageRegistration, previous *vmhost.SharedLVMManifest, marks map[string]clusterStorageImportMark, copies map[string]*vmhost.SharedLVMManifest, networks []protocol.NetworkRegistration) (vmhost.SharedLVMManifest, error) {
	repos, err := clusterStorageManifestRepositories(s)
	if err != nil {
		return vmhost.SharedLVMManifest{}, err
	}
	membership, err := Membership(s)
	if err != nil {
		return vmhost.SharedLVMManifest{}, err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return vmhost.SharedLVMManifest{}, err
	}
	next := vmhost.SharedLVMManifest{
		ClusterID: s.State.ClusterID, VMs: []vmhost.SharedLVMManifestVM{}, Repository: clusterStorageManifestRepository(repo),
	}
	prior, priorNetworks := map[string]vmhost.SharedLVMManifestVM{}, map[string]vmhost.SharedLVMManifestNetwork{}
	imported := false
	if previous != nil {
		imported = previous.ClusterID != s.State.ClusterID
		for _, vm := range previous.VMs {
			prior[vm.Spec.ID] = vm
		}
		for _, n := range previous.Networks {
			if n.RecordedAt == nil {
				at := clusterStorageManifestNetworkTime(*previous, n)
				n.RecordedAt = &at
			}
			priorNetworks[n.ID] = n
		}
	}
	// A VM recorded on another host's registration of this repository over the same backing, a
	// silent member's pool or disk this host has imported since, stays in its record until it moves.
	recordedHere := func(record clusterVMRecord) []protocol.StorageRegistration {
		set := clusterVMRecordedRepositories(record, repos)
		if !slices.ContainsFunc(set, func(r protocol.StorageRegistration) bool {
			return clusterRecoveryKey(r) == clusterRecoveryKey(repo) ||
				r.ID == repo.ID && clusterRecoveryHostRepository(r) && clusterRecoverySameBacking(r, repo.Identity)
		}) {
			return nil
		}
		return set
	}
	for _, id := range slices.Sorted(maps.Keys(state.VMs)) {
		record := state.VMs[id]
		set := recordedHere(record)
		if set == nil {
			continue
		}
		entry, settled := clusterStorageManifestEntry(s, record, set, membership.Members, state.Inventory[record.HostID].Machine)
		if settled {
			if entry.Sequence, err = clusterStorageManifestSequence(s, entry); err != nil {
				return vmhost.SharedLVMManifest{}, err
			}
		} else {
			old, ok := prior[id]
			if !ok {
				continue
			}
			// A VM this cluster holds no longer waits for import, even if the write that said so
			// failed; only an unfinished import's record does.
			if clusterStorageImportFenced(record, "") || clusterStorageImportBare(record) {
				old.Pending = old.Pending || imported
			} else {
				old.Pending, old.ImportError, old.UnrecordedVolumes = false, "", nil
			}
			entry = old
		}
		next.VMs = append(next.VMs, entry)
	}
	for _, id := range slices.Sorted(maps.Keys(prior)) {
		old := prior[id]
		if record, ok := state.VMs[id]; ok && recordedHere(record) != nil {
			continue
		}
		old.Pending = old.Pending || imported
		if !old.Pending {
			continue // Deleted, or moved off this repository.
		}
		if marks[id].Discard {
			continue // The operator deletes its files here for good.
		}
		next.VMs = append(next.VMs, old)
	}
	for i, vm := range next.VMs {
		if mark, ok := marks[vm.Spec.ID]; ok && vm.Pending {
			next.VMs[i].ImportError, next.VMs[i].UnrecordedVolumes = mark.Error, mark.Unrecorded
		}
	}
	// Each referenced network as this cluster knows it, else as the manifest recorded it.
	referenced := map[string]bool{}
	for _, vm := range next.VMs {
		for _, id := range clusterStorageManifestVMNetworks(vm) {
			referenced[id] = true
		}
	}
	// A repository not read yet may hold the only waiting consumer of an inherited
	// descriptor. Keep that evidence until the complete attached set can be examined.
	for _, attached := range repos {
		if _, read := copies[clusterRecoveryKey(attached)]; !read {
			for id := range priorNetworks {
				referenced[id] = true
			}
			break
		}
	}
	// Importing one VM must not prune a newer or conflicting descriptor another LUN's
	// waiting VM still needs; its name must remain equally authoritative after restart.
	for _, manifest := range copies {
		if manifest == nil {
			continue
		}
		for _, vm := range manifest.VMs {
			if !vm.Pending && manifest.ClusterID == s.State.ClusterID {
				continue
			}
			for _, id := range clusterStorageManifestVMNetworks(vm) {
				if _, recorded := priorNetworks[id]; recorded {
					referenced[id] = true
				}
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(referenced)) {
		recorded, ok := priorNetworks[id]
		if !ok {
			recorded.ID = id
		}
		if i := slices.IndexFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == id }); i >= 0 {
			n := networks[i]
			recorded = vmhost.SharedLVMManifestNetwork{ID: n.ID, Name: n.Name, Kind: n.Kind, Source: n.Source, Uplink: n.Uplink, VLAN: n.VLAN, RecordedAt: recorded.RecordedAt}
		} else if !ok {
			recorded.RecordedAt = new(time.Time)
		}
		next.Networks = append(next.Networks, recorded)
	}
	next.Format = next.RequiredFormat()
	if previous != nil && previous.Repository.ID == repo.ID {
		next.Repository.MarkerID = previous.Repository.MarkerID
	}
	return next, nil
}

func sameClusterStorageManifestNetwork(a, b vmhost.SharedLVMManifestNetwork) bool {
	a.RecordedAt, b.RecordedAt = nil, nil
	return a == b
}

// A legacy descriptor can inherit its writer's timestamp only while its VMs still belong to
// that writer. An earlier adoption may already have replaced the timestamp without refreshing
// the descriptor; its original freshness is then irrecoverable.
func clusterStorageManifestNetworkTime(m vmhost.SharedLVMManifest, n vmhost.SharedLVMManifestNetwork) time.Time {
	if n.RecordedAt != nil {
		return *n.RecordedAt
	}
	for _, vm := range m.VMs {
		if vm.Spec.ClusterID != m.ClusterID && slices.Contains(clusterStorageManifestVMNetworks(vm), n.ID) {
			return time.Time{}
		}
	}
	return m.WrittenAt
}

// Resolve from descriptor provenance, never the adoption write time. An unread repository or
// conflicting equal/unknown-time copies can hide the authoritative name, requiring an explicit map.
func clusterStorageImportNetworks(repos []protocol.StorageRegistration, copies map[string]*vmhost.SharedLVMManifest) map[string]vmhost.SharedLVMManifestNetwork {
	for _, repo := range repos {
		if _, read := copies[clusterRecoveryKey(repo)]; !read {
			return nil
		}
	}
	type candidate struct {
		newest, unknown                 vmhost.SharedLVMManifestNetwork
		at                              time.Time
		conflicting, unknownConflicting bool
	}
	candidates := map[string]candidate{}
	for _, repo := range repos {
		m := copies[clusterRecoveryKey(repo)]
		if m == nil {
			continue
		}
		for _, n := range m.Networks {
			c := candidates[n.ID]
			at := clusterStorageManifestNetworkTime(*m, n)
			if at.IsZero() {
				if c.unknown.ID == "" {
					c.unknown = n
				} else if !sameClusterStorageManifestNetwork(c.unknown, n) {
					c.unknownConflicting = true
				}
			} else if c.newest.ID == "" || at.After(c.at) {
				c.newest, c.at, c.conflicting = n, at, false
			} else if at.Equal(c.at) && !sameClusterStorageManifestNetwork(c.newest, n) {
				c.conflicting = true
			}
			candidates[n.ID] = c
		}
	}
	recorded := make(map[string]vmhost.SharedLVMManifestNetwork, len(candidates))
	for id, c := range candidates {
		if c.newest.ID == "" {
			c.newest = c.unknown
		}
		if c.conflicting || c.unknownConflicting || c.unknown.ID != "" && !sameClusterStorageManifestNetwork(c.newest, c.unknown) {
			continue
		}
		recorded[id] = c.newest
	}
	return recorded
}

// clusterStorageManifestSequence is the sequence of entry, a VM's settled manifest entry: the one
// its record holds while the entry is unchanged, else the next, which the record then keeps.
func clusterStorageManifestSequence(s *Store, entry vmhost.SharedLVMManifestVM) (uint64, error) {
	raw, err := json.Marshal(entry)
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	state, err := loadClusterVMs(s)
	if err != nil {
		return 0, err
	}
	record, ok := state.VMs[entry.Spec.ID]
	switch {
	case !ok:
		return 0, errors.New("VM " + entry.Spec.ID + " recovery record changed while its manifest entry was written")
	case record.ManifestDigest == digest:
		return record.ManifestSequence, nil
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return 0, err
	}
	record.ManifestSequence, record.ManifestDigest = record.ManifestSequence+1, digest
	state.VMs[entry.Spec.ID] = record
	return record.ManifestSequence, saveClusterVMs(s, state)
}

func clusterStorageManifestRepository(repo protocol.StorageRegistration) vmhost.SharedLVMManifestRepository {
	if clusterRecoveryFileRepository(repo) {
		return clusterFileManifestRepository(repo)
	}
	return vmhost.SharedLVMManifestRepository{
		ID: repo.ID, Name: repo.Name, Generation: repo.Generation,
		VolumeGroup: repo.Source.ISCSI.VolumeGroup, VolumeGroupUUID: repo.Identity.ISCSI.VolumeGroupUUID,
	}
}

// clusterVMRecoveryRepositories is the sorted set of repositories the VM's volumes lie on: its
// disks, firmware state, the files its layout retains and the storage of each snapshot point, the one a pending
// create captures and the definition a pending revert reserves included. known is false for a
// VM without disks or with a point that predates dependency records, which cannot prove where
// it lies. Firmware state outside every repository of repos, such as beside a first disk on
// local storage, leaves the VM on none of them wholly: ids is then empty, as for a local disk.
func clusterVMRecoveryRepositories(record clusterVMRecord, repos []protocol.StorageRegistration) (ids []string, known bool) {
	if len(record.Spec.Disks) == 0 {
		return nil, false
	}
	specs, points := []protocol.VMCreateSpec{record.Spec}, slices.Clone(record.Snapshots)
	if record.PendingRecoveryResultSpec != nil {
		specs = append(specs, *record.PendingRecoveryResultSpec)
	}
	if record.PendingSnapshot != nil {
		points = append(points, *record.PendingSnapshot)
	}
	for _, spec := range specs {
		for _, disk := range spec.Disks {
			ids = append(ids, disk.StorageID)
		}
	}
	outside := false
	if record.Layout != nil {
		for _, path := range []string{record.Layout.NVRAM, record.Layout.TPM} {
			if path == "" {
				continue
			}
			i := slices.IndexFunc(repos, func(repo protocol.StorageRegistration) bool {
				if clusterRecoveryFileRepository(repo) {
					return repo.Path != "" && strings.HasPrefix(path, repo.Path+"/")
				}
				return protocol.IsSharedLVM(repo) && strings.HasPrefix(path, "/dev/"+repo.Source.ISCSI.VolumeGroup+"/")
			})
			if i < 0 {
				outside = true
				continue
			}
			ids = append(ids, repos[i].ID)
		}
		for _, retained := range record.Layout.Retained {
			ids = append(ids, retained.StorageID)
		}
	}
	for _, point := range points {
		if point.Dependencies == nil || point.Dependencies.Valid() != nil || len(point.Dependencies.StorageIDs) == 0 {
			return nil, false
		}
		ids = append(ids, point.Dependencies.StorageIDs...)
	}
	if outside {
		// Firmware sits beside the first disk, so it is outside only when a volume is too;
		// with every volume on repos, the registrations and the layout disagree and prove nothing.
		offRepos := slices.ContainsFunc(ids, func(id string) bool {
			return !slices.ContainsFunc(repos, func(repo protocol.StorageRegistration) bool { return repo.ID == id })
		})
		return nil, offRepos
	}
	slices.Sort(ids)
	return slices.Compact(ids), true
}

// clusterVMRecordedRepositories are the repositories that record the VM: every repository it lies
// on when all of them are among repos, the repositories that keep a record, of which a local or
// ZFS one only on the VM's own host, and none otherwise.
func clusterVMRecordedRepositories(record clusterVMRecord, repos []protocol.StorageRegistration) []protocol.StorageRegistration {
	repos = clusterRecoveryReposOn(record.HostID, repos)
	ids, known := clusterVMRecoveryRepositories(record, repos)
	if !known {
		return nil
	}
	set := make([]protocol.StorageRegistration, 0, len(ids))
	for _, id := range ids {
		i := slices.IndexFunc(repos, func(repo protocol.StorageRegistration) bool { return repo.ID == id })
		if i < 0 {
			return nil
		}
		set = append(set, repos[i])
	}
	return set
}

// clusterStorageManifestEntry is a VM's manifest entry, on the repositories set, from a settled
// record with a current layout and, for a VM with points, its complete bound snapshot history.
// A move that cut over and only releases its source is settled. A snapshot operation the owner
// reserved with its intent journal is recorded with that intent, beside the layout and history
// from before it, so an import can resolve it from the LUNs as a move does; one the master
// refused at admission changes nothing. A VM that keeps originals (LayoutBlocked) is recorded by its
// own files; the originals no import recorded are not named. machine is the hardware the VM's host reports.
func clusterStorageManifestEntry(s *Store, record clusterVMRecord, set []protocol.StorageRegistration, members []protocol.ClusterMember, machine string) (vmhost.SharedLVMManifestVM, bool) {
	entry, err := clusterStorageManifestEntryReason(s, record, set, members, machine)
	return entry, err == nil
}

func clusterStorageManifestEntryReason(s *Store, record clusterVMRecord, set []protocol.StorageRegistration, members []protocol.ClusterMember, machine string) (vmhost.SharedLVMManifestVM, error) {
	m, r := record.PendingMigration, record.PendingRecovery
	moving := m != nil && !(m.Stage == clusterVMMigrateReleaseSource && m.Adopted && m.Activated)
	reserved := r != nil && r.AdmissionRefusal == ""
	switch {
	case record.Layout == nil:
		return vmhost.SharedLVMManifestVM{}, fmt.Errorf("%w: the VM's disk layout has not been recorded yet", errClusterStorageManifestUnsettled)
	case !reflect.DeepEqual(record.Layout.Spec, record.Spec):
		return vmhost.SharedLVMManifestVM{}, fmt.Errorf("%w: the recorded disk layout does not match the current VM definition", errClusterStorageManifestUnsettled)
	case record.PendingStartOperationID != "" || record.PendingUpdate != nil || moving ||
		r == nil && (record.PendingSnapshot != nil || record.PendingRecoveryResultSpec != nil || record.PendingSnapshotIntent != "") ||
		reserved && !clusterVMOrphanSnapshot(record):
		return vmhost.SharedLVMManifestVM{}, errClusterStorageManifestUnsettled
	}
	entry := vmhost.SharedLVMManifestVM{Spec: record.Spec, Layout: *record.Layout, Autostart: record.Autostart, DetectedOS: record.DetectedOS, Snapshots: record.Snapshots}
	// The record names every file path under its repository, as any host's data root of it.
	roots := map[string]string{}
	for _, repo := range set {
		if !clusterStorageManifestIdentified(repo) {
			return vmhost.SharedLVMManifestVM{}, fmt.Errorf("%w: repository %s has no recorded identity", errClusterStorageManifestUnsettled, repo.ID)
		}
		entry.Repositories = append(entry.Repositories, clusterStorageManifestRepository(repo))
		if clusterRecoveryFileRepository(repo) {
			roots[repo.ID] = repo.Path
		}
	}
	if i := slices.IndexFunc(members, func(member protocol.ClusterMember) bool { return member.HostID == record.HostID }); i >= 0 && protocol.ValidClusterHostname(members[i].Hostname) {
		entry.LastHostHostname, entry.LastHostMachine = members[i].Hostname, machine
	}
	if reserved {
		intent, err := loadClusterVMSnapshotHistoryItem(s, record.PendingSnapshotIntent)
		if err != nil {
			return vmhost.SharedLVMManifestVM{}, fmt.Errorf("%w: pending snapshot intent could not be read", errClusterStorageManifestUnsettled)
		}
		entry.PendingOperation = &vmhost.SharedLVMManifestPending{Reservation: *r, Snapshot: record.PendingSnapshot,
			ResultSpec: record.PendingRecoveryResultSpec, Intent: intent, Settlement: clusterVMSnapshotSettled(record)}
	}
	if len(record.Snapshots) == 0 {
		relative, err := vmhost.RelativeRecoveryVM(entry, roots)
		if err != nil {
			return vmhost.SharedLVMManifestVM{}, fmt.Errorf("%w: %w", errClusterStorageManifestUnsettled, err)
		}
		return relative, nil
	}
	history, err := clusterVMSnapshotHistoryCurrent(s, record, record.SnapshotHistory)
	if err != nil {
		return vmhost.SharedLVMManifestVM{}, fmt.Errorf("%w: %w", errClusterStorageManifestUnsettled, err)
	}
	_, items, err := clusterVMSnapshotHistoryBundle(s, *record.SnapshotHistory)
	if err != nil {
		return vmhost.SharedLVMManifestVM{}, fmt.Errorf("%w: %w", errClusterStorageManifestUnsettled, err)
	}
	entry.SnapshotHistory = &history
	for _, digest := range slices.Sorted(maps.Keys(items)) {
		entry.SnapshotHistoryItems = append(entry.SnapshotHistoryItems, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: items[digest]})
	}
	relative, err := vmhost.RelativeRecoveryVM(entry, roots)
	if err != nil {
		return vmhost.SharedLVMManifestVM{}, fmt.Errorf("%w: %w", errClusterStorageManifestUnsettled, err)
	}
	return relative, nil
}

// errClusterStorageImportWaits is a VM that waits, without an import error: for a repository to be
// attached, for its networks to be mapped or for the operator to accept its unrecorded volumes.
var errClusterStorageImportWaits = errors.New("the VM waits for its repositories, its networks or the operator")

const clusterStorageImportUnrecorded = "the VM's repositories hold volumes of it that its recovery record does not name; import it accepting them to leave them in place"

// The native seams of an import; tests replace them.
var (
	listClusterStorageImportVolumes   = vmhost.ListSharedLVMVolumes
	rebindClusterStorageImportHistory = vmhost.RebindSnapshotHistory
)

// clusterStorageImportMark is what an import pass found of a VM awaiting import, kept on its
// entries: why it waits, and the volumes of it its entry does not name.
type clusterStorageImportMark struct {
	Error      string
	Unrecorded []string
	// Discard drops the entry: the operator deletes the VM's files here for good.
	Discard bool
}

// importClusterStorageManifestVMs brings every reachable repository's manifest up to date, then
// imports the VMs awaiting import in the request's repository, in each record it has under that ID
// that could be read (one per host for a cluster-scoped ZFS repository): in manual placement those
// its host map names, otherwise all of them. What each VM waits for stays in the manifests; the
// error is the request's repository's own.
func importClusterStorageManifestVMs(ctx context.Context, s *Store, runtime *clusterStorageManifestRuntime, request protocol.StorageImportVMsRequest) error {
	repos, err := clusterStorageManifestRepositories(s)
	if err != nil {
		return err
	}
	outcomes := recordClusterStorageManifests(ctx, s, runtime, repos, nil)
	manifest := &vmhost.SharedLVMManifest{}
	var refusal error
	read := false
	for _, repo := range repos {
		if repo.ID != request.StorageID {
			continue
		}
		key := clusterRecoveryKey(repo)
		if outcomes[key] != nil {
			refusal = cmp.Or(refusal, outcomes[key])
			continue
		}
		read = true
		if copied, _ := runtime.copy(key); copied != nil {
			manifest.VMs = append(manifest.VMs, copied.VMs...)
		}
	}
	if !read {
		return refusal
	}
	if len(manifest.VMs) == 0 {
		return nil
	}
	run, err := newClusterStorageImport(s, runtime, repos)
	if err != nil {
		return err
	}
	run.request = request
	marks := run.importPending(ctx, manifest)
	if len(marks) == 0 {
		return nil
	}
	outcomes = recordClusterStorageManifests(ctx, s, runtime, repos, marks)
	for _, repo := range repos {
		if repo.ID == request.StorageID && outcomes[clusterRecoveryKey(repo)] != nil {
			return outcomes[clusterRecoveryKey(repo)]
		}
	}
	return nil
}

// importPending attempts each VM once from the requested or newly attached manifests.
func (run *clusterStorageImport) importPending(ctx context.Context, manifest *vmhost.SharedLVMManifest) map[string]clusterStorageImportMark {
	marks := map[string]clusterStorageImportMark{}
	for _, vm := range manifest.VMs {
		_, seen := marks[vm.Spec.ID]
		_, mapped := run.request.HostMap[vm.Spec.ID]
		if seen || !vm.Pending || run.request.Placement == protocol.StorageImportManual && !mapped {
			continue
		}
		if latest, err := run.latest(vm); err == nil && run.incomplete(latest) {
			continue
		}
		unrecorded, err := run.importVM(ctx, vm)
		mark := clusterStorageImportMark{Unrecorded: unrecorded}
		switch {
		case errors.Is(err, errClusterStorageImportWaits) && len(unrecorded) != 0:
			mark.Error = clusterStorageImportUnrecorded
		case err != nil && !errors.Is(err, errClusterStorageImportWaits):
			mark.Error = err.Error()
		}
		marks[vm.Spec.ID] = mark
	}
	return marks
}

// clusterStorageImport is the master's view of the VMs awaiting import: the request of an import
// run, this cluster's hosts, repositories and networks, and the manifests it holds.
type clusterStorageImport struct {
	s          *Store
	runtime    *clusterStorageManifestRuntime
	request    protocol.StorageImportVMsRequest
	membership protocol.ClusterMembership
	// repos are the shared LVM repositories registered here, with every member's verified access.
	repos    []protocol.StorageRegistration
	copies   map[string]*vmhost.SharedLVMManifest
	networks []protocol.NetworkRegistration
	// recorded are the networks of the clusters that wrote the manifests, by ID.
	recorded map[string]vmhost.SharedLVMManifestNetwork
	// vms and dedicated are each host's cluster VM records and their dedicated memory in MiB,
	// the VMs this run imported included.
	vms, dedicated map[string]int
	// deleted are the hosts of this cluster that deleted a VM of that ID: such a host defines none
	// under it again.
	deleted map[string][]string
	counted map[string]clusterStorageImportCount
	// volumes are the VM volumes of each volume group, listed once per run.
	volumes map[string][]string
}

type clusterStorageImportCount struct {
	host      string
	dedicated int
}

// newClusterStorageImport reads the view; on an error it is the part it could read.
func newClusterStorageImport(s *Store, runtime *clusterStorageManifestRuntime, repos []protocol.StorageRegistration) (*clusterStorageImport, error) {
	run := &clusterStorageImport{s: s, runtime: runtime, repos: ClusterStorageMemberAccess(s, repos), copies: runtime.copiesSnapshot(),
		vms: map[string]int{}, dedicated: map[string]int{}, deleted: map[string][]string{}, counted: map[string]clusterStorageImportCount{}, volumes: map[string][]string{}}
	run.recorded = clusterStorageImportNetworks(run.repos, run.copies)
	membership, membershipErr := Membership(s)
	run.membership = membership
	networks, networksErr := clusterStorageManifestNetworks(s)
	run.networks = networks
	clusterVMMu.Lock()
	state, stateErr := loadClusterVMs(s)
	clusterVMMu.Unlock()
	for _, record := range state.VMs {
		run.count(record.HostID, record.Spec)
	}
	for host, inventory := range state.Inventory {
		for _, id := range inventory.Deleted {
			run.deleted[id] = append(run.deleted[id], host)
		}
	}
	return run, errors.Join(membershipErr, networksErr, stateErr)
}

func (run *clusterStorageImport) count(host string, spec protocol.VMCreateSpec) {
	next := clusterStorageImportCount{host: host}
	if spec.Memory.Mode == "dedicated" {
		next.dedicated = spec.Memory.SizeMiB
	}
	if previous, exists := run.counted[spec.ID]; exists {
		if previous == next {
			return
		}
		run.vms[previous.host]--
		run.dedicated[previous.host] -= previous.dedicated
	}
	run.counted[spec.ID] = next
	run.vms[host]++
	run.dedicated[host] += next.dedicated
}

// examine marks each VM awaiting import whose repositories are all here with the volumes of it
// its entry does not name, as an import would find them.
func (run *clusterStorageImport) examine(ctx context.Context) map[string]clusterStorageImportMark {
	marks := map[string]clusterStorageImportMark{}
	for _, id := range slices.Sorted(maps.Keys(run.copies)) {
		manifest := run.copies[id]
		if manifest == nil {
			continue
		}
		for _, listed := range manifest.VMs {
			if _, seen := marks[listed.Spec.ID]; seen || !listed.Pending {
				continue
			}
			vm, volumes, err := run.entry(ctx, listed)
			if err != nil {
				continue
			}
			mark := clusterStorageImportMark{Error: vm.ImportError, Unrecorded: vm.Unrecorded(volumes)}
			if len(mark.Unrecorded) != 0 && (mark.Error == "" || mark.Error == clusterStorageImportUnrecorded) {
				mark.Error = clusterStorageImportUnrecorded
			} else if mark.Error == clusterStorageImportUnrecorded {
				mark.Error = ""
			}
			marks[listed.Spec.ID] = mark
		}
	}
	return marks
}

// pending is the report of manifest's VMs awaiting import.
func (run *clusterStorageImport) pending(manifest vmhost.SharedLVMManifest) []protocol.StorageImportPendingVM {
	var pending []protocol.StorageImportPendingVM
	for _, vm := range manifest.VMs {
		if !vm.Pending {
			continue
		}
		if latest, err := run.latest(vm); err == nil {
			vm = latest
		}
		if run.incomplete(vm) {
			continue
		}
		waiting := protocol.StorageImportPendingVM{VMID: vm.Spec.ID, Name: vm.Spec.Name, Error: vm.ImportError, LastHostHostname: vm.LastHostHostname,
			SameHostnameHostID: run.sameHostname(vm, run.eligible(vm)), MissingRepositories: run.missing(vm), UnrecordedVolumes: vm.UnrecordedVolumes,
			NeedsSnapshotSettlement: clusterStorageImportNeedsSettlement(vm)}
		for _, id := range clusterStorageManifestVMNetworks(vm) {
			n := run.recorded[id]
			waiting.Networks = append(waiting.Networks, protocol.StorageImportNetwork{
				ID: id, Name: n.Name, Kind: n.Kind, VLAN: n.VLAN, MappedTo: clusterNetworkNamed(run.networks, n.Name),
			})
		}
		pending = append(pending, waiting)
	}
	return pending
}

// clusterStorageImportNeedsSettlement is a VM whose cluster left a live snapshot delete unfinished
// that only the operator can settle, and has no settlement recorded.
func clusterStorageImportNeedsSettlement(vm vmhost.SharedLVMManifestVM) bool {
	p := vm.PendingOperation
	return p != nil && p.Settlement == "" && vmhost.OrphanDeleteNeedsSettlement(p.Intent)
}

// clusterStorageManifestVMNetworks are the networks required by the current VM and
// unresolved snapshot work. Retained points' old NICs are capture provenance only.
func clusterStorageManifestVMNetworks(vm vmhost.SharedLVMManifestVM) []string {
	specs := []protocol.VMCreateSpec{vm.Spec}
	var points []protocol.ClusterVMSnapshot
	if p := vm.PendingOperation; p != nil {
		// Pending operations may still execute definitions from their source points.
		points = vm.Snapshots
		if p.ResultSpec != nil {
			specs = append(specs, *p.ResultSpec)
		}
		if p.Snapshot != nil {
			points = append(points, *p.Snapshot)
		}
	}
	var ids []string
	for _, spec := range specs {
		for _, nic := range spec.NICs {
			ids = append(ids, nic.NetworkID)
		}
	}
	for _, point := range points {
		if point.Dependencies != nil {
			ids = append(ids, point.Dependencies.NetworkIDs...)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// registered is the index in run.repos of the repository a record lists: its ID with the identity
// the record names, which tells apart the pools a cluster-scoped ZFS repository has on each host.
func (run *clusterStorageImport) registered(listed vmhost.SharedLVMManifestRepository) int {
	return slices.IndexFunc(run.repos, func(repo protocol.StorageRegistration) bool {
		return repo.ID == listed.ID && clusterStorageManifestSameRepository(repo, listed)
	})
}

// missing lists the repositories vm lies on that are not registered here with the identity its
// entry records, restored (ID, volume group, share directory, filesystem or dataset, and
// generation), and reachable.
func (run *clusterStorageImport) missing(vm vmhost.SharedLVMManifestVM) []protocol.StorageImportRepository {
	var missing []protocol.StorageImportRepository
	for _, listed := range vm.Repositories {
		i := run.registered(listed)
		restored := i >= 0
		if restored {
			repo := run.repos[i]
			manifest := run.copies[clusterRecoveryKey(repo)]
			restored = repo.Generation == listed.Generation && clusterStorageManifestReachable(repo) &&
				manifest != nil && clusterStorageManifestRestored(run.s, repo, *manifest)
		}
		if !restored {
			missing = append(missing, clusterImportRepository(listed))
		}
	}
	return missing
}

// clusterStorageImportFileAbsent reports whether a file a record names is gone from its share.
var clusterStorageImportFileAbsent = func(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, fs.ErrNotExist)
}

// incomplete reports whether a disk layer or firmware file vm's layout names is gone from a file
// repository whose files the master sees and reaches: a share, or its own local or ZFS one. Such a
// VM can never be imported, so it is not offered.
func (run *clusterStorageImport) incomplete(vm vmhost.SharedLVMManifestVM) bool {
	paths := []string{vm.Layout.NVRAM, vm.Layout.TPM}
	for _, chain := range vm.Layout.DiskChains {
		paths = append(paths, chain...)
	}
	for _, path := range paths {
		id, rest, _ := strings.Cut(path, "/")
		for _, listed := range vm.Repositories {
			i := run.registered(listed)
			if listed.ID != id || listed.Kind == "" || i < 0 || clusterRecoveryOwnedElsewhere(run.s, run.repos[i]) || !clusterStorageManifestReachable(run.repos[i]) {
				continue
			}
			if clusterStorageImportFileAbsent(filepath.Join(run.repos[i].Path, rest)) {
				return true
			}
		}
	}
	return false
}

// eligible are the hosts vm may be imported onto, sorted: ready, current-generation cluster hosts
// out of maintenance that the master reaches and that never deleted a VM of its ID, with verified access to every repository of vm
// (the master by its own observation), which for a local or ZFS repository is its own host only.
// Each host's admission checks the rest, its networks too.
func (run *clusterStorageImport) eligible(vm vmhost.SharedLVMManifestVM) []string {
	m := run.membership
	var hosts []string
	for _, member := range m.Members {
		if member.Status != "ready" || member.Generation != m.Generation || member.Maintenance || member.PeerOrigin == "" && member.HostID != m.MasterHostID ||
			slices.Contains(run.deleted[vm.Spec.ID], member.HostID) {
			continue
		}
		if !slices.ContainsFunc(vm.Repositories, func(listed vmhost.SharedLVMManifestRepository) bool {
			i := run.registered(listed)
			switch {
			case i < 0:
				return true
			case clusterRecoveryHostRepository(run.repos[i]):
				return run.repos[i].HostID != member.HostID || !clusterStorageManifestReachable(run.repos[i])
			case member.HostID == run.s.State.HostID:
				return !clusterStorageManifestReachable(run.repos[i])
			}
			return !slices.Contains(run.repos[i].Capabilities.EligibleHostIDs, member.HostID)
		}) {
			hosts = append(hosts, member.HostID)
		}
	}
	slices.Sort(hosts)
	return hosts
}

// sameHostname is the one host of eligible with the host name of vm's last owner, "" for none.
func (run *clusterStorageImport) sameHostname(vm vmhost.SharedLVMManifestVM, eligible []string) string {
	found := ""
	for _, member := range run.membership.Members {
		if vm.LastHostHostname == "" || !slices.Contains(eligible, member.HostID) || !strings.EqualFold(member.Hostname, vm.LastHostHostname) {
			continue
		}
		if found != "" {
			return ""
		}
		found = member.HostID
	}
	return found
}

// spread orders hosts by their cluster VMs, then their dedicated memory, then their ID.
func (run *clusterStorageImport) spread(hosts []string) []string {
	order := slices.Clone(hosts)
	slices.SortFunc(order, func(a, b string) int {
		return cmp.Or(cmp.Compare(run.vms[a], run.vms[b]), cmp.Compare(run.dedicated[a], run.dedicated[b]), strings.Compare(a, b))
	})
	return order
}

// mapping maps each current or unresolved-operation network to this cluster's:
// by the request's network map, else to the one network here with the same name.
// It is false while one has neither.
func (run *clusterStorageImport) mapping(vm vmhost.SharedLVMManifestVM) (map[string]string, bool) {
	mapping := map[string]string{}
	for _, id := range clusterStorageManifestVMNetworks(vm) {
		to := run.request.NetworkMap[id]
		if to == "" {
			to = clusterNetworkNamed(run.networks, run.recorded[id].Name)
		}
		if to == "" {
			return nil, false
		}
		mapping[id] = to
	}
	return mapping, true
}

// importVM imports listed, a VM awaiting import, when its repositories are all here and its
// networks resolve. It returns the VM's volumes its entry does not name, which keep it waiting
// unless the request accepts them. A live snapshot delete its cluster left unfinished needs the
// operator's settlement from the request.
func (run *clusterStorageImport) importVM(ctx context.Context, listed vmhost.SharedLVMManifestVM) ([]string, error) {
	// Select the current definition before considering networks or repository dependencies.
	vm, volumes, err := run.entry(ctx, listed)
	if err != nil {
		return nil, err
	}
	mapping, resolved := run.mapping(vm)
	if !resolved || len(run.missing(vm)) != 0 {
		return nil, errClusterStorageImportWaits
	}
	unrecorded := vm.Unrecorded(volumes)
	if len(unrecorded) != 0 && !slices.Contains(run.request.AllowUnrecordedVolumes, vm.Spec.ID) {
		return unrecorded, errClusterStorageImportWaits
	}
	if vm.PendingOperation != nil {
		outcome, given := run.request.SnapshotSettlements[vm.Spec.ID]
		recorded := vm.PendingOperation.Settlement
		if given && recorded != "" && recorded != outcome {
			return unrecorded, errors.New("VM " + vm.Spec.ID + " already recorded snapshot settlement " + recorded + "; a different outcome is refused")
		}
		if clusterStorageImportNeedsSettlement(vm) && !given {
			return unrecorded, errors.New("VM " + vm.Spec.ID + " has a snapshot delete its cluster did not finish while the VM ran; only the operator can tell whether it pivoted, so import it with that settlement")
		}
		if given {
			if err := vmhost.OrphanDeleteSettlementRefusal(vm.PendingOperation.Intent, outcome); err != nil {
				return unrecorded, errors.New("VM " + vm.Spec.ID + " cannot import with settlement " + outcome + "; repeat storage-import-vms with snapshot_settlements[" + vm.Spec.ID + "]=pivoted: Core commits no layer and retains every old top layer for inspection")
			}
			if recorded == "" {
				if !clusterStorageImportNeedsSettlement(vm) {
					return unrecorded, errors.New("VM " + vm.Spec.ID + " does not need an operator snapshot settlement")
				}
				if vm.Sequence == ^uint64(0) {
					return unrecorded, errors.New("VM recovery manifest sequence is exhausted")
				}
				settled := *vm.PendingOperation
				settled.Settlement = outcome
				vm.PendingOperation = &settled
				vm.Sequence++
			}
		}
		if vm.PendingOperation.Settlement != "" {
			if err := run.persistSettlement(ctx, vm); err != nil {
				return unrecorded, err
			}
		}
	}
	if vm, err = run.resolve(vm); err != nil {
		return unrecorded, err
	}
	targets, operationID, err := run.targets(vm)
	if err != nil {
		return unrecorded, err
	}
	prepared, err := run.prepare(vm, mapping)
	if err != nil {
		return unrecorded, err
	}
	target, err := run.admit(ctx, prepared, operationID, targets)
	if err != nil {
		return unrecorded, err
	}
	if err = run.importOnto(ctx, vm, mapping, target, operationID); err != nil {
		return unrecorded, err
	}
	return nil, nil
}

// resolve names vm's file paths, as its record holds them, under the data root of each repository
// it lies on, and binds its snapshots to those repositories. Every host an import may choose reaches the same root: the one mount of a share, or
// the local or ZFS repository of the one host it is attached to.
func (run *clusterStorageImport) resolve(vm vmhost.SharedLVMManifestVM) (vmhost.SharedLVMManifestVM, error) {
	repos := map[string]protocol.StorageRegistration{}
	for _, listed := range vm.Repositories {
		if i := run.registered(listed); i >= 0 && listed.Kind != "" {
			repos[listed.ID] = run.repos[i]
		}
	}
	if len(repos) == 0 {
		return vm, nil // A VM wholly on shared LVM names its volumes the same on every host.
	}
	return vmhost.ResolveRecoveryVM(vm, repos)
}

// latest chooses across every attached copy, including copies on newly added repositories
// that an older entry's dependency list cannot name.
func (run *clusterStorageImport) latest(listed vmhost.SharedLVMManifestVM) (vmhost.SharedLVMManifestVM, error) {
	newest := []vmhost.SharedLVMManifestVM{listed}
	for _, manifest := range run.copies {
		if manifest == nil {
			continue
		}
		i := slices.IndexFunc(manifest.VMs, func(vm vmhost.SharedLVMManifestVM) bool { return vm.Spec.ID == listed.Spec.ID })
		switch {
		case i < 0 || manifest.VMs[i].Sequence < newest[0].Sequence:
		case manifest.VMs[i].Sequence > newest[0].Sequence:
			newest = []vmhost.SharedLVMManifestVM{manifest.VMs[i]}
		case !slices.ContainsFunc(newest, func(c vmhost.SharedLVMManifestVM) bool { return vmhost.SameSharedLVMManifestVM(c, manifest.VMs[i]) }):
			newest = append(newest, manifest.VMs[i])
		}
	}
	if len(newest) != 1 {
		return vmhost.SharedLVMManifestVM{}, errors.New("the repositories of VM " + listed.Spec.ID + " record different entries of the same sequence, so none of them is known to be current")
	}
	return newest[0], nil
}

// entry only inspects volumes after the newest entry's complete dependencies are available.
func (run *clusterStorageImport) entry(ctx context.Context, listed vmhost.SharedLVMManifestVM) (vmhost.SharedLVMManifestVM, []string, error) {
	vm, err := run.latest(listed)
	if err != nil {
		return vmhost.SharedLVMManifestVM{}, nil, err
	}
	if len(run.missing(vm)) != 0 {
		return vm, nil, errClusterStorageImportWaits
	}
	if err := vmhost.ValidateSharedLVMManifestImport(vm); err != nil {
		return vm, nil, err
	}
	var volumes []string
	for _, r := range vm.Repositories {
		if r.Kind != "" {
			continue // A file repository lists no volumes; its files are the layout's paths.
		}
		listed, err := run.vgVolumes(ctx, r.VolumeGroup)
		if err != nil {
			return vmhost.SharedLVMManifestVM{}, nil, err
		}
		volumes = append(volumes, listed...)
	}
	return vm, volumes, nil
}

// persistSettlement writes the same final operator answer to every dependency before any
// resolve effect. A partial write leaves the higher sequence authoritative for an exact retry.
func (run *clusterStorageImport) persistSettlement(ctx context.Context, vm vmhost.SharedLVMManifestVM) error {
	for _, repo := range vm.Repositories {
		found := run.registered(repo)
		if found < 0 || run.copies[clusterRecoveryKey(run.repos[found])] == nil {
			return errors.New("snapshot settlement recovery manifest is unavailable")
		}
		registered := run.repos[found]
		key := clusterRecoveryKey(registered)
		previous := run.copies[key]
		next := *previous
		next.VMs = slices.Clone(previous.VMs)
		i := slices.IndexFunc(next.VMs, func(entry vmhost.SharedLVMManifestVM) bool { return entry.Spec.ID == vm.Spec.ID })
		if i < 0 {
			next.VMs = append(next.VMs, vm)
			slices.SortFunc(next.VMs, func(a, b vmhost.SharedLVMManifestVM) int { return strings.Compare(a.Spec.ID, b.Spec.ID) })
		} else {
			next.VMs[i] = vm
		}
		if sameClusterStorageManifest(*previous, next) {
			continue
		}
		next.WrittenAt = time.Now().UTC()
		if err := writeClusterRecoveryRecord(ctx, run.s, registered, next, false); err != nil {
			run.runtime.record(key, previous, err)
			return errors.New("the snapshot settlement must be recorded on every VM repository before import: " + placementError(err))
		}
		run.copies[key] = &next
		run.runtime.setCopy(key, &next)
		run.runtime.record(key, &next, nil)
	}
	return nil
}

func (run *clusterStorageImport) vgVolumes(ctx context.Context, vg string) ([]string, error) {
	if volumes, ok := run.volumes[vg]; ok {
		return volumes, nil
	}
	volumes, err := listClusterStorageImportVolumes(ctx, vg)
	if err == nil {
		run.volumes[vg] = volumes
	}
	return volumes, err
}

// clusterStorageImportOperation names the import of vm, the same whichever of its repositories
// prompts it, scoped to the receiving cluster so its cancellation cannot poison a later cluster.
func clusterStorageImportOperation(vm vmhost.SharedLVMManifestVM, clusterID string) string {
	ids := make([]string, 0, len(vm.Repositories))
	for _, r := range vm.Repositories {
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	sum := sha256.Sum256([]byte(clusterID + "\x00" + strings.Join(ids, "\n")))
	return "storage-import-" + vm.Spec.ID + "-" + hex.EncodeToString(sum[:6])
}

// targets are the hosts vm may be imported onto, in the order they are tried, and the import's
// operation. An import that did not finish resumes on its host only, where the VM may be defined
// already, unless that host has left the cluster and holds nothing any more.
func (run *clusterStorageImport) targets(vm vmhost.SharedLVMManifestVM) ([]string, string, error) {
	id, operationID := vm.Spec.ID, clusterStorageImportOperation(vm, run.s.State.ClusterID)
	clusterVMMu.Lock()
	state, err := loadClusterVMs(run.s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, "", err
	}
	if record, ok := state.VMs[id]; ok {
		owner, found := clusterMemberByID(run.membership, record.HostID)
		member := found && owner.Status != "ejected"
		switch p := record.PendingMigration; {
		case p != nil && p.Stage == clusterVMMigrateImport && p.OperationID == operationID:
			if member {
				return []string{record.HostID}, p.OperationID, nil
			}
			if p.Resolving || p.Resolved {
				return nil, "", errors.New("VM " + id + "'s snapshot resolution must resume on host " + record.HostID + "; that host is no longer a cluster member")
			}
			if err := releaseClusterStorageImportFence(run.s, id, p.OperationID); err != nil {
				return nil, "", err
			}
		default:
			return nil, "", errors.New("VM " + id + " already has a record in this cluster")
		}
	}
	for _, listed := range vm.Repositories {
		if i := run.registered(listed); i >= 0 && clusterRecoveryHostRepository(run.repos[i]) && slices.Contains(run.deleted[id], run.repos[i].HostID) {
			return nil, "", errors.New("Host " + memberHostName(run.s, run.repos[i].HostID) + " once deleted a VM with this ID, so it cannot take it, and no other host can use this storage. To remove the waiting VM, delete its folder in this storage's Files.")
		}
	}
	eligible := run.eligible(vm)
	if host, mapped := run.request.HostMap[id]; mapped {
		if _, member := clusterMemberByID(run.membership, host); !member {
			return nil, "", errors.New("host " + host + " is not a member of this cluster")
		}
		if slices.Contains(run.deleted[id], host) {
			return nil, "", errors.New("Host " + memberHostName(run.s, host) + " once deleted a VM with this ID, so it cannot take it. Choose another host.")
		}
		if !slices.Contains(eligible, host) {
			return nil, "", errors.New("host " + host + " cannot take VM " + id + ": it is not a ready cluster host out of maintenance with verified access to every repository of the VM")
		}
		return []string{host}, operationID, nil
	}
	order := run.spread(eligible)
	if host := run.sameHostname(vm, eligible); host != "" && run.request.Placement == protocol.StorageImportSameHostname {
		order = append([]string{host}, slices.DeleteFunc(order, func(h string) bool { return h == host })...)
	}
	if len(order) == 0 && len(run.deleted[id]) != 0 {
		advice := "Make another host that has this storage ready, then try again."
		if !slices.ContainsFunc(vm.Repositories, func(r vmhost.SharedLVMManifestRepository) bool { return r.Kind == "" }) {
			advice = "Make another host that has this storage ready, or delete the VM's folder in this storage's Files."
		}
		return nil, "", errors.New("A host of this cluster once deleted a VM with this ID, so it cannot take it, and no other host can right now. " + advice)
	}
	if len(order) == 0 {
		return nil, "", errors.New("no cluster host is ready, out of maintenance and verified to reach every repository of VM " + id)
	}
	return order, operationID, nil
}

// admit asks each target in turn to admit vm; the first that does takes it. All refusing, the
// last refusal is the reason.
func (run *clusterStorageImport) admit(ctx context.Context, vm clusterStorageImportVM, operationID string, targets []string) (string, error) {
	mediaArtifacts, err := vm.mediaArtifactIDs()
	if err != nil {
		return "", err
	}
	var refusal error
	for _, target := range targets {
		on := vm.on(target)
		networkVM := vmhost.SharedLVMManifestVM{Spec: on.spec, Snapshots: on.snapshots}
		if slices.ContainsFunc(clusterStorageManifestVMNetworks(networkVM), func(id string) bool {
			return !slices.ContainsFunc(run.networks, func(n protocol.NetworkRegistration) bool { return n.ID == id && n.HostID == target })
		}) {
			refusal = errors.New("host " + target + " has not reported every mapped network of VM " + on.spec.ID)
			continue
		}
		if err := sharedNetworkAdmission(run.s, run.membership, target, protocol.VMCreateSpec{}, on.spec); err != nil {
			refusal = err
			continue
		}
		reply, err := clusterVMMigrateCall(ctx, run.s, run.membership, target, clusterVMMigrateStep{
			Step: "admit", OperationID: operationID, VMID: on.spec.ID, Spec: &on.spec, Layout: &on.layout, SnapshotDependencies: on.dependencies(), SnapshotMediaArtifactIDs: mediaArtifacts,
		})
		if err == nil {
			err = clusterVMMigrationStorageMatches(ctx, run.s, reply.Storage, clusterVMRecord{Snapshots: on.snapshots}, on.spec)
		}
		if err == nil {
			return target, nil
		}
		refusal = errors.New("host " + target + " refused VM " + on.spec.ID + ": " + placementError(err))
	}
	return "", refusal
}

// clusterStorageImportVM is a manifest VM as this cluster defines it: its NICs on the mapped
// networks, no ISO inserted, and its snapshot history and catalog rebound to the cluster.
// sequence is its entry's.
type clusterStorageImportVM struct {
	spec             protocol.VMCreateSpec
	layout           vmhost.MigrationLayout
	autostart        bool
	snapshots        []protocol.ClusterVMSnapshot
	history          *protocol.ClusterVMSnapshotHistory
	items            []protocol.ClusterVMSnapshotHistoryBlob
	sequence         uint64
	epoch            uint64
	migrationOutcome *clusterVMMigrationOutcome
	// sourceClusterID is the cluster whose record the VM was recovered from.
	sourceClusterID string
}

// on is v on host.
func (v clusterStorageImportVM) on(host string) clusterStorageImportVM {
	v.spec.HostID = host
	v.layout.Spec = v.spec
	return v
}

// dependencies are the points' resources the target must provide.
func (v clusterStorageImportVM) dependencies() []protocol.ClusterVMSnapshotDependencies {
	return clusterVMSnapshotDependencies(clusterVMRecord{Snapshots: v.snapshots})
}

func (v clusterStorageImportVM) mediaArtifactIDs() ([]string, error) {
	if !slices.ContainsFunc(v.snapshots, func(snapshot protocol.ClusterVMSnapshot) bool { return snapshotMayUseMedia(snapshot, "") }) {
		return []string{}, nil
	}
	if v.history == nil {
		return nil, errors.New("snapshot backing artifacts are unavailable; media dependencies cannot be established")
	}
	items := make(map[string][]byte, len(v.items))
	for _, item := range v.items {
		items[item.SHA256] = item.Data
	}
	return clusterVMSnapshotHistoryMediaArtifactIDs(v.snapshots, *v.history, items, "")
}

// prepare rebinds vm to this cluster. Each point's catalog entry takes the digest and the
// dependencies of its captured VM as rebound, so the point can be restored here and the VM moved.
func (run *clusterStorageImport) prepare(vm vmhost.SharedLVMManifestVM, mapping map[string]string) (clusterStorageImportVM, error) {
	epoch, revision, err := vmhost.SnapshotImportState(vm)
	if err != nil {
		return clusterStorageImportVM{}, err
	}
	spec := vm.Spec
	// Keep the manifest's exact definition for snapshot settlement; only the imported VM
	// drops the old host's physical assignments, before admission or definition.
	spec.Devices = nil
	spec.USBDevices = nil
	spec.Revision = revision
	spec.NICs = slices.Clone(spec.NICs)
	for i := range spec.NICs {
		spec.NICs[i].NetworkID = mapping[spec.NICs[i].NetworkID]
	}
	// ISOs are never on shared LVM, so the old cluster's media cannot come along.
	spec.MediaID, spec.DriversMediaID, spec.ClusterID = "", "", run.s.State.ClusterID
	if err := protocol.ValidateVMSpec(spec); err != nil {
		return clusterStorageImportVM{}, err
	}
	out := clusterStorageImportVM{spec: spec, layout: vm.Layout, autostart: vm.Autostart, snapshots: slices.Clone(vm.Snapshots), sequence: vm.Sequence, epoch: epoch, sourceClusterID: vm.Spec.ClusterID}
	out.layout.Spec = spec
	if vm.SnapshotHistory == nil {
		return out, nil
	}
	networks := map[string]protocol.NetworkRegistration{}
	for _, n := range run.networks {
		networks[n.ID] = n
	}
	history, items, captured, err := rebindClusterStorageImportHistory(*vm.SnapshotHistory, vm.SnapshotHistoryItems, vmhost.SnapshotRebind{ClusterID: spec.ClusterID, NetworkMap: mapping, Networks: networks})
	if err != nil {
		return clusterStorageImportVM{}, err
	}
	for i, point := range out.snapshots {
		captured, ok := captured[point.ID]
		if !ok {
			return clusterStorageImportVM{}, errors.New("snapshot " + point.Name + " of VM " + spec.ID + " has no capture journal in its history")
		}
		specSHA, _, err := clusterVMRecoveryDigests(captured)
		dependencies, dependenciesErr := protocol.ClusterVMSnapshotDependenciesForSpec(captured)
		if err = errors.Join(err, dependenciesErr); err != nil {
			return clusterStorageImportVM{}, errors.New("snapshot " + point.Name + " of VM " + spec.ID + " cannot be rebound: " + err.Error())
		}
		out.snapshots[i].SpecSHA256, out.snapshots[i].Dependencies = specSHA, &dependencies
	}
	out.history, out.items = &history, items
	return out, nil
}

// importOnto defines vm, stopped, on target through the move protocol's steps under the
// import's fence, after resolving there the snapshot operation its cluster left pending, and
// records it. Before snapshot resolution starts, failure may undo the definition; afterwards
// shared storage may have changed, so the durable fence stays and every retry uses this target.
func (run *clusterStorageImport) importOnto(ctx context.Context, vm vmhost.SharedLVMManifestVM, mapping map[string]string, target, operationID string) error {
	s, membership, id := run.s, run.membership, vm.Spec.ID
	prepared, err := run.prepare(vm, mapping)
	if err != nil {
		return err
	}
	prepared = prepared.on(target)
	mediaArtifacts, err := prepared.mediaArtifactIDs()
	if err != nil {
		return err
	}
	if err := requireClusterStorageRecoveryTarget(ctx, s, membership, target); err != nil {
		return err
	}
	epoch, err := fenceClusterStorageImport(s, operationID, prepared.spec, prepared.epoch)
	if err != nil {
		return err
	}
	// A host that has left the cluster holds nothing of the VM any more, as for a move.
	fail := func(cause error) error {
		clusterVMMu.Lock()
		state, readErr := loadClusterVMs(s)
		clusterVMMu.Unlock()
		if record := state.VMs[id]; readErr != nil || clusterStorageImportFenced(record, operationID) && (record.PendingMigration.Resolving || record.PendingMigration.Resolved) {
			return errors.New(placementError(cause) + "; snapshot resolution may have changed shared storage, so the import remains fenced and must resume on host " + target)
		}
		_, err := clusterVMMigrateCall(ctx, s, membership, target, clusterVMMigrateStep{Step: "abort", OperationID: operationID, VMID: id, Spec: &prepared.spec, Layout: &prepared.layout})
		if current, membershipErr := Membership(s); errors.Is(err, errClusterVMMigrateUnreachable) && membershipErr == nil {
			if _, member := clusterMemberByID(current, target); !member {
				err = nil
			}
		}
		if err == nil {
			err = releaseClusterStorageImportFence(s, id, operationID)
		}
		if err != nil {
			return errors.New(placementError(cause) + "; host " + target + " has not confirmed the import was undone, so the next import of the VM resumes there: " + placementError(err))
		}
		return cause
	}
	if vm.PendingOperation != nil {
		if vm, err = resolveClusterStorageImportSnapshot(ctx, s, membership, target, operationID, vm, prepared.spec); err != nil {
			return fail(err)
		}
		if prepared, err = run.prepare(vm, mapping); err != nil {
			return fail(err)
		}
		prepared = prepared.on(target)
		mediaArtifacts, err = prepared.mediaArtifactIDs()
		if err != nil {
			return fail(err)
		}
		prepared.epoch = max(prepared.epoch, epoch)
	}
	if prepared.epoch, err = fenceClusterStorageImport(s, operationID, prepared.spec, max(prepared.epoch, epoch)); err != nil {
		return fail(err)
	}
	var binding *protocol.ClusterVMSnapshotHistoryBinding
	if prepared.history != nil {
		bound, err := storeClusterStorageImportHistory(s, *prepared.history, prepared.items)
		if err != nil {
			return fail(err)
		}
		items := map[string][]byte{}
		for _, item := range prepared.items {
			items[item.SHA256] = item.Data
		}
		if err := stageClusterVMHistoryItems(ctx, s, membership, target, clusterVMMigrateStep{Step: "history", OperationID: operationID, VMID: id, Spec: &prepared.spec}, items); err != nil {
			return fail(err)
		}
		binding = &bound
	}
	stepName := "import"
	if len(prepared.layout.Retained) != 0 {
		stepName = "import-retained"
	}
	reply, err := clusterVMMigrateCall(ctx, s, membership, target, clusterVMMigrateStep{
		Step: stepName, OperationID: operationID, VMID: id, Epoch: prepared.epoch, Spec: &prepared.spec, Layout: &prepared.layout, History: prepared.history,
		SnapshotDependencies: prepared.dependencies(), SnapshotMediaArtifactIDs: mediaArtifacts,
	})
	if err == nil {
		err = clusterVMMigrationStorageMatches(ctx, s, reply.Storage, clusterVMRecord{Snapshots: prepared.snapshots}, prepared.spec)
	}
	if err == nil && prepared.spec.Boot.TPMEnabled() && reply.TPM != prepared.layout.TPM {
		err = errors.New("host " + target + " did not confirm it carries the VM's TPM state")
	}
	if err != nil {
		return fail(err)
	}
	if err := saveClusterStorageImportRecord(s, operationID, prepared, vm.DetectedOS, binding); err != nil {
		return err
	}
	run.count(target, prepared.spec)
	return nil
}

// resolveClusterStorageImportSnapshot settles, on target, the snapshot operation vm's cluster left
// pending, from what target finds on shared storage, as a move settles its dead owner's
// (resolveClusterVMMigrationSnapshot), and returns vm as that operation left it, in its old cluster.
// staged is the definition the target stages the history under.
func resolveClusterStorageImportSnapshot(ctx context.Context, s *Store, membership protocol.ClusterMembership, target, operationID string, vm vmhost.SharedLVMManifestVM, staged protocol.VMCreateSpec) (vmhost.SharedLVMManifestVM, error) {
	p, id := vm.PendingOperation, vm.Spec.ID
	items := map[string][]byte{}
	for _, item := range vm.SnapshotHistoryItems {
		items[item.SHA256] = item.Data
	}
	if vm.SnapshotHistory != nil {
		if err := stageClusterVMHistoryItems(ctx, s, membership, target, clusterVMMigrateStep{Step: "history", OperationID: operationID, VMID: id, Spec: &staged}, items); err != nil {
			return vm, err
		}
	}
	// A settlement travels under its own step name, which a target that predates it rejects.
	stepName := "resolve"
	if p.Settlement != "" {
		stepName = "resolve-settled"
	}
	if err := changeClusterStorageImport(s, id, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
		if !exists || !clusterStorageImportFenced(record, operationID) || record.HostID != target {
			return nil, errors.New("the snapshot import fence changed before resolution")
		}
		pending := *record.PendingMigration
		pending.Resolving = true
		record.PendingMigration = &pending
		return &record, nil
	}); err != nil {
		return vm, err
	}
	reply, err := clusterVMMigrateCall(ctx, s, membership, target, clusterVMMigrateStep{
		Step: stepName, OperationID: operationID, VMID: id, Spec: &vm.Spec, Layout: &vm.Layout,
		Reservation: &p.Reservation, Intent: p.Intent, History: vm.SnapshotHistory, SnapshotSettlement: p.Settlement,
	})
	if err == nil && reply.Resolution == nil {
		err = errors.New("host " + target + " returned no outcome for it")
	}
	if err != nil {
		return vm, errors.New("the snapshot operation VM " + id + "'s cluster did not finish could not be resolved on host " + target + ": " + placementError(err))
	}
	resolution := *reply.Resolution
	evidence := resolution.Evidence
	settled := clusterVMRecord{ClusterID: p.Reservation.ClusterID, VMID: id, HostID: p.Reservation.OwnerHostID, Epoch: p.Reservation.Epoch, Spec: vm.Spec, Autostart: vm.Autostart,
		Snapshots: slices.Clone(vm.Snapshots), PendingRecovery: &p.Reservation, PendingSnapshot: p.Snapshot, PendingRecoveryResultSpec: p.ResultSpec}
	if evidence.Reservation != p.Reservation || clusterBackupHash(resolution.Journal) != evidence.JournalSHA256 || resolution.History != nil && resolution.History.VMID != id {
		err = errors.New("host " + target + " resolved it with evidence that does not match it")
	}
	for _, item := range resolution.Items {
		if err == nil && item.Valid() != nil {
			err = errors.New("host " + target + " resolved it with an invalid snapshot history item")
		}
		items[item.SHA256] = item.Data
	}
	if err == nil {
		err = settleClusterVMRecovery(&settled, settled.HostID, evidence)
	}
	if err == nil && !reflect.DeepEqual(resolution.Layout.Spec, settled.Spec) {
		err = errors.New("its layout is not the VM's definition after it")
	}
	if err != nil {
		return vm, errors.New("the snapshot operation VM " + id + "'s cluster did not finish could not be settled: " + err.Error())
	}
	out := vm
	out.Spec, out.Autostart, out.Snapshots, out.Layout, out.PendingOperation = settled.Spec, settled.Autostart, settled.Snapshots, resolution.Layout, nil
	if evidence.Outcome != "completed" {
		return out, nil
	}
	out.SnapshotHistory, out.SnapshotHistoryItems = resolution.History, nil
	if h := resolution.History; h != nil {
		named := map[string]bool{}
		for _, it := range slices.Concat(h.Points, h.Journals) {
			if _, ok := items[it.SHA256]; !ok {
				return vm, errors.New("the snapshot history of VM " + id + " after its pending snapshot operation lacks item " + it.ID)
			}
			named[it.SHA256] = true
		}
		for _, digest := range slices.Sorted(maps.Keys(named)) {
			out.SnapshotHistoryItems = append(out.SnapshotHistoryItems, protocol.ClusterVMSnapshotHistoryBlob{SHA256: digest, Data: items[digest]})
		}
	}
	return out, nil
}

// clusterStorageImportFenced is a record holding the fence of an unfinished import: of operationID,
// or of any import for "".
func clusterStorageImportFenced(record clusterVMRecord, operationID string) bool {
	p := record.PendingMigration
	return p != nil && p.Stage == clusterVMMigrateImport && (operationID == "" || p.OperationID == operationID)
}

// clusterStorageImportBare is the bare record the master's inventory seeds for a VM a host defines
// before its record does, as an import before placement left one when Core stopped between
// defining the VM and recording it. A record with a layout, snapshot state or work in progress
// is a VM this cluster already holds.
func clusterStorageImportBare(record clusterVMRecord) bool {
	return record.Layout == nil && record.SnapshotHistory == nil && !clusterVMHasSnapshotState(record) && record.PendingStartOperationID == "" &&
		record.PendingUpdate == nil && record.PendingMigration == nil
}

// fenceClusterStorageImport records the import operationID of spec on its host before any step of
// it changes anything there: a record of the definition alone, fenced (clusterVMMigrateImport),
// which every required member acknowledges with the cluster authority before a step runs
// (clusterVMMigrationReplicaAcknowledged). The fence of the same import is kept, and a bare record
// of exactly spec, an earlier Core's unfinished import, takes the fence.
func fenceClusterStorageImport(s *Store, operationID string, spec protocol.VMCreateSpec, epoch uint64) (uint64, error) {
	if epoch == 0 {
		return 0, errors.New("invalid VM import owner epoch")
	}
	// An imported VM keeps its identity, so it waits while a restore as new holds its ID, name or
	// a MAC address (restoreClaimRefusal), admitted one at a time with restores.
	restoreAdmissionMu.Lock()
	defer restoreAdmissionMu.Unlock()
	membership, err := Membership(s)
	if err != nil {
		return 0, err
	}
	catchingUp := clusterMasterCatchingUp(s)
	err = changeClusterStorageImport(s, spec.ID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
		// Recheck under clusterVMMu before reserving a new placement. Keep the
		// networks already reserved by an interrupted import on its target.
		if !slices.Equal(record.Spec.NICs, spec.NICs) {
			if err := clusterResourceMutationRefusal(s, spec); err != nil {
				return nil, err
			}
			if err := sharedNetworkAdmission(s, membership, spec.HostID, record.Spec, spec); err != nil {
				return nil, err
			}
		}
		switch {
		case exists && clusterStorageImportFenced(record, operationID):
			if record.HostID != spec.HostID {
				return nil, errors.New("VM import target changed")
			}
			// Snapshot resolution or a new mapping can change the networks.
			// Keep both definitions protected until the host confirms the import.
			if !slices.Equal(record.PendingMigration.Next.NICs, spec.NICs) {
				pending := *record.PendingMigration
				pending.Next = spec
				record.PendingMigration = &pending
			}
			epoch = max(epoch, record.Epoch)
			record.Epoch = epoch
			return &record, nil
		case exists && (!clusterStorageImportBare(record) || record.ClusterID != spec.ClusterID || record.HostID != spec.HostID || !reflect.DeepEqual(record.Spec, spec)):
			return nil, errors.New("VM " + spec.ID + " already has a record in this cluster")
		case !exists:
			if err := restoreClaimRefusal(s, membership, spec, catchingUp); errors.As(err, new(restoreClaimsUnavailable)) {
				return nil, err
			} else if err != nil {
				return nil, errors.New("VM " + spec.Name + " cannot be imported yet: " + strings.TrimSuffix(err.Error(), "; choose another name") +
					"; import it once that restore has finished")
			}
			record = clusterVMRecord{ClusterID: spec.ClusterID, VMID: spec.ID, HostID: spec.HostID, State: "stopped", Epoch: epoch, Spec: spec}
		}
		record.Epoch = max(record.Epoch, epoch)
		epoch = record.Epoch
		record.PendingMigration = &clusterVMPendingMigration{OperationID: operationID, TargetHostID: spec.HostID, Stage: clusterVMMigrateImport, Next: spec}
		return &record, nil
	})
	return epoch, err
}

// releaseClusterStorageImportFence drops the record of an import its host confirmed undone.
func releaseClusterStorageImportFence(s *Store, vmID, operationID string) error {
	return changeClusterStorageImport(s, vmID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
		return releasedClusterStorageImportFence(record, exists, operationID)
	})
}

// releasedClusterStorageImportFence is the VM's record once the fence of import operationID is
// released: none, or the record unchanged when it holds no such fence.
func releasedClusterStorageImportFence(record clusterVMRecord, exists bool, operationID string) (*clusterVMRecord, error) {
	if exists && !clusterStorageImportFenced(record, operationID) {
		return &record, nil
	}
	if exists && (record.PendingMigration.Resolving || record.PendingMigration.Resolved) {
		return nil, errors.New("an import that started snapshot resolution cannot release its fence")
	}
	return nil, nil
}

// changeClusterStorageImport replaces the VM's record by what change makes of it, or of its
// absence (nil removes it), on a master whose authority is writable.
func changeClusterStorageImport(s *Store, vmID string, change func(record clusterVMRecord, exists bool) (*clusterVMRecord, error)) error {
	clusterVMMu.Lock()
	defer clusterVMMu.Unlock()
	clusterPeerMu.Lock()
	defer clusterPeerMu.Unlock()
	peer, err := loadClusterPeer(s)
	if err != nil || peer.Membership.MasterHostID != s.State.HostID || clusterAuthorityWritable(peer) != nil {
		return errors.New("cluster authority is not writable on this host")
	}
	state, err := loadClusterVMs(s)
	if err != nil {
		return err
	}
	record, exists := state.VMs[vmID]
	next, err := change(record, exists)
	switch {
	case err != nil:
		return err
	case next == nil && !exists, next != nil && exists && reflect.DeepEqual(*next, record):
		return nil
	case next == nil:
		dropClusterVMCachedInventory(&state, record.HostID, vmID)
		delete(state.VMs, vmID)
	default:
		state.VMs[vmID] = *next
		// A record no larger never makes the replica larger, so unsealing a VM is never refused for room.
		if !exists || clusterVMRecordGrows(record, *next) {
			if err := clusterVMReplicaFits(s, peer.Membership, state.VMs); err != nil {
				return err
			}
		}
	}
	return saveClusterVMs(s, state)
}

// clusterVMRecordGrows is whether next encodes larger than record.
func clusterVMRecordGrows(record, next clusterVMRecord) bool {
	before, beforeErr := json.Marshal(record)
	after, afterErr := json.Marshal(next)
	return beforeErr != nil || afterErr != nil || len(after) > len(before)
}

// storeClusterStorageImportHistory stores a manifest VM's snapshot history in the master's store,
// admitted like an owner's upload, and returns the binding its record takes.
func storeClusterStorageImportHistory(s *Store, history protocol.ClusterVMSnapshotHistory, items []protocol.ClusterVMSnapshotHistoryBlob) (protocol.ClusterVMSnapshotHistoryBinding, error) {
	binding, err := history.Binding()
	if err != nil {
		return binding, err
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if err := checkClusterBackupAuthorityCapacity(s, func(auth *protocol.ClusterBackupAuthority) {
		auth.SnapshotHistories, auth.SnapshotHistoryItems = []protocol.ClusterVMSnapshotHistory{history}, items
	}); err != nil {
		return binding, errors.New("the cluster authority has no room for this VM's snapshot history: " + err.Error())
	}
	for _, item := range items {
		if err := writeClusterVMSnapshotHistoryItem(s, item); err != nil {
			return binding, err
		}
	}
	return binding, writeClusterVMSnapshotHistory(s, history)
}

// saveClusterStorageImportRecord records an imported VM as its host's stopped VM in place of the
// import's fence, with the snapshot catalog, history and layout the import gave it. Its autostart
// is kept; its host's autostart pass for this boot was claimed by the import, so it is not started.
func saveClusterStorageImportRecord(s *Store, operationID string, vm clusterStorageImportVM, detectedOS *protocol.DetectedOS, binding *protocol.ClusterVMSnapshotHistoryBinding) error {
	return changeClusterStorageImport(s, vm.spec.ID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
		if !exists || !clusterStorageImportFenced(record, operationID) || record.HostID != vm.spec.HostID || record.Epoch != vm.epoch {
			return nil, errors.New("the import of VM " + vm.spec.ID + " is no longer recorded in this cluster")
		}
		layout := vm.layout
		record.Spec, record.Autostart, record.DetectedOS, record.Snapshots, record.State = vm.spec, vm.autostart, detectedOS, vm.snapshots, "stopped"
		record.Layout, record.LayoutBlocked, record.SnapshotHistory, record.PendingMigration = &layout, "", binding, nil
		if vm.migrationOutcome != nil {
			record.LastMigration = vm.migrationOutcome
		}
		// The VM's next entry outranks every copy the old cluster left on its repositories.
		record.ManifestSequence, record.ManifestDigest = max(record.ManifestSequence, vm.sequence), ""
		if vm.sourceClusterID != vm.spec.ClusterID {
			record.SourceClusterID = vm.sourceClusterID
		}
		if err := validateClusterVMSnapshotCatalog(record); err != nil {
			return nil, err
		}
		if _, err := clusterVMSnapshotHistoryCurrent(s, record, binding); err != nil {
			return nil, err
		}
		return &record, nil
	})
}

// ExecuteStorageImportVMs runs storage-import-vms on the cluster master: it imports the VMs a
// repository's manifest still holds onto the hosts the request's placement chooses, with the
// operator's network map. It succeeds once it ran; each VM's failure stays in the reported manifest.
func ExecuteStorageImportVMs(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	request := cmd.StorageImportVMs
	if request == nil || request.Valid() != nil {
		result.Error = "invalid VM import request"
		return result
	}
	runtime := clusterStorageManifestRuntimeFor(s)
	runtime.work.Lock()
	defer runtime.work.Unlock()
	repos, err := clusterStorageManifestRepositories(s)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	listed := slices.DeleteFunc(slices.Clone(repos), func(repo protocol.StorageRegistration) bool { return repo.ID != request.StorageID })
	if len(listed) == 0 {
		result.Error = "Repository " + request.StorageID + " is not a repository of this cluster that keeps a recovery record."
		return result
	}
	if !slices.ContainsFunc(listed, clusterStorageManifestReachable) {
		result.Error = "Core cannot reach repository " + request.StorageID + "."
		return result
	}
	networks, err := clusterStorageManifestNetworks(s)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	for _, to := range request.NetworkMap {
		if !slices.ContainsFunc(networks, func(n protocol.NetworkRegistration) bool { return n.ID == to }) {
			result.Error = "Network " + to + " is not a network of this cluster."
			return result
		}
	}
	if err := importClusterStorageManifestVMs(ctx, s, runtime, *request); err != nil {
		result.Error = err.Error()
		return result
	}
	result.Status = "succeeded"
	return result
}

// ClusterStorageRecoveryManifests adds the observation of each repository's recovery manifest to
// the reported storage: on the master, the last outcome and the VMs still awaiting import, with
// what each waits for; on a member, the outcome of its last write of each of its own local and ZFS
// records. It is never stored.
func ClusterStorageRecoveryManifests(s *Store, storage []protocol.StorageRegistration) []protocol.StorageRegistration {
	value, ok := clusterStorageManifestRuntimes.Load(s.dir)
	if !ok {
		return storage
	}
	membership, err := Membership(s)
	if err != nil {
		return storage
	}
	if membership.MasterHostID != s.State.HostID {
		return ownedRecoveryManifests(s, storage)
	}
	runtime := value.(*clusterStorageManifestRuntime)
	out := slices.Clone(storage)
	repos, _ := clusterStorageManifestRepositories(s)
	view, _ := newClusterStorageImport(s, runtime, repos)
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	for i := range out {
		key := clusterRecoveryKey(out[i])
		status, ok := runtime.status[key]
		if !ok {
			continue
		}
		if manifest := runtime.copies[key]; manifest != nil {
			status.Pending = view.pending(*manifest)
		}
		status.report(&out[i])
	}
	return out
}

// ownedRecoveryManifests sets on each of this host's own local and ZFS repositories among storage
// the outcome of its last write of the repository's record.
func ownedRecoveryManifests(s *Store, storage []protocol.StorageRegistration) []protocol.StorageRegistration {
	runtime := clusterStorageManifestRuntimeFor(s)
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	out := slices.Clone(storage)
	for i := range out {
		if status, ok := runtime.owned[out[i].ID]; ok && clusterRecoveryHostRepository(out[i]) && out[i].HostID == s.State.HostID {
			status.report(&out[i])
		}
	}
	return out
}
