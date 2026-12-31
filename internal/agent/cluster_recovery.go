// SPDX-License-Identifier: AGPL-3.0-only
package agent

// Guided VM recovery. The operator installs a replacement Core, registers the surviving storage
// and asks the cluster master to recover the VMs its recovery records name. Everything is the
// master's own work and the Controller only relays it:
//
//   - recovery-discover and recovery-preflight are brokered, read-only questions. Core reads each
//     repository's record, says what each VM waits for, picks a host for each VM and lists the
//     former hosts the operator has to confirm are powered off. A local or ZFS repository is
//     read, and its files checked, by the host it is attached to, which is the one host its VMs
//     can be recovered onto, in place.
//   - the cluster-recover command records one durable job (cluster/recovery.json beside
//     cluster/vms.json) and returns. A coordinator on the master moves each VM through its stages
//     (pending, ownership-recorded, imported, starting, started or left-stopped) with no
//     Controller or browser. Every stage is idempotent: the import uses the storage import's
//     deterministic operation and its durable fence, the start the owner's permitted start path,
//     so a master that restarts resumes from the file.
//   - what a promoted master needs to finish a start travels with the VM's own record
//     (RecoveryStart), which replicates with the rest of the cluster's VMs.
//
// Core never powers a host off. Exclusive ownership of the disks rests on the operator's
// confirmation and on what Core can check: a former host that still answers on the cluster port,
// a disk file a running guest still holds open, and, last, the exclusive activation of shared LVM
// volumes at import.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const (
	clusterRecoveryStateFile = "cluster/recovery.json"
	// clusterRecoveryStepPrefix names the peer steps of the recovery; the migrate transport carries
	// them, and clusterVMMigrateLocal hands them to clusterRecoveryStepLocal.
	clusterRecoveryStepPrefix = "recover-"
	clusterRecoveryStepStart  = clusterRecoveryStepPrefix + "start"
	// clusterRecoveryStartAttempts bounds the starts of one VM: a start that keeps failing leaves
	// the VM stopped, with the host's words, rather than trying for ever.
	clusterRecoveryStartAttempts = 5
)

var (
	// clusterRecoveryRequestTimeout bounds one discovery or preflight, which the Controller waits for.
	clusterRecoveryRequestTimeout = 40 * time.Second
	clusterRecoveryTick           = 2 * time.Second

	// clusterRecoveryMu serializes changes of the job record; clusterRecoveryStartMu serializes
	// whole recovery requests, so two attempts never both pass the "one at a time" check;
	// clusterRecoveryPassMu lets one coordinator pass run at a time.
	clusterRecoveryMu      sync.Mutex
	clusterRecoveryStartMu sync.Mutex
	clusterRecoveryPassMu  sync.Mutex
	clusterRecoveryKick    = make(chan struct{}, 1)

	// clusterRecoveryOrphanStarts counts the starts a promoted master made for a recovery it holds no job of.
	clusterRecoveryOrphanStarts sync.Map

	// The probes of the ownership proof; tests replace them.
	clusterRecoveryHostAnswers = peerPortAnswers
	clusterRecoveryImageLocked = qemuImageLocked
	clusterRecoveryPathExists  = pathExistsWithin
	// clusterRecoveryProbeTimeout bounds each probe of a former host or a disk by itself, so one host
	// that does not answer cannot use up the time the other checks and the lease read need.
	clusterRecoveryProbeTimeout = 5 * time.Second
	// clusterRecoveryLeaseTimeout bounds a sanlock lease read, which runs on its own context.
	clusterRecoveryLeaseTimeout = 15 * time.Second
	// clusterRecoveryStartGuest is the owner's start through its permitted start path. It is set in
	// init: Start reaches clusterRecoveryStepLocal through the move steps, so a declaration
	// initializer would be an initialization cycle.
	clusterRecoveryStartGuest func(ctx context.Context, s *Store, operationID, vmID string) error
)

func init() {
	clusterRecoveryStartGuest = func(ctx context.Context, s *Store, operationID, vmID string) error {
		return localClusterUpdateGuests{s}.Start(ctx, operationID, vmID)
	}
}

var errClusterRecoveryChanged = errors.New("the recovery changed")

func clusterRecoveryPath(s *Store) string { return filepath.Join(s.dir, clusterRecoveryStateFile) }

// LoadClusterRecovery is the master's recovery record, nil when it never recovered anything or the
// record is that of another cluster.
func LoadClusterRecovery(s *Store) (*protocol.RecoveryJob, error) {
	b, err := os.ReadFile(clusterRecoveryPath(s))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var job protocol.RecoveryJob
	if err = json.Unmarshal(b, &job); err != nil || job.Valid() != nil {
		return nil, errors.New("cluster recovery record is invalid")
	}
	if s.State.ClusterID != "" && job.ClusterID != s.State.ClusterID {
		return nil, nil
	}
	return &job, nil
}

func saveClusterRecovery(s *Store, job *protocol.RecoveryJob) error {
	if err := job.Valid(); err != nil {
		return err
	}
	b, err := json.Marshal(job)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterRecoveryPath(s), b, 0600)
}

// changeClusterRecovery applies change to the stored job under the record lock and saves it.
func changeClusterRecovery(s *Store, change func(*protocol.RecoveryJob) error) (*protocol.RecoveryJob, error) {
	clusterRecoveryMu.Lock()
	defer clusterRecoveryMu.Unlock()
	job, err := LoadClusterRecovery(s)
	if err != nil {
		return nil, err
	}
	if job == nil {
		return nil, errors.New("there is no recovery")
	}
	if err = change(job); err != nil {
		return job, err
	}
	job.UpdatedAt = time.Now().UTC()
	return job, saveClusterRecovery(s, job)
}

// ClusterRecoveryForCluster is the recovery as the master reports it in inventory.
func ClusterRecoveryForCluster(s *Store) *protocol.RecoveryJob {
	job, err := LoadClusterRecovery(s)
	if err != nil {
		return nil
	}
	if job != nil && job.State == protocol.RecoveryJobRunning {
		clusterVMMu.Lock()
		state, err := loadClusterVMs(s)
		clusterVMMu.Unlock()
		job.Cancellable = err == nil && clusterRecoveryCancellable(state, *job)
	}
	return job
}

// Reading recovery records

// clusterRecoveryVerdict is what reading one repository's record found, before the master's own
// refresh of it: the refresh rewrites a record another cluster wrote, and the original is what
// the operator wants to know about.
type clusterRecoveryVerdict struct {
	record    string
	detail    string
	writtenAt *time.Time
	source    string
}

// clusterRecoveryView is the master's reading of the selected repositories, for one request.
// The caller holds clusterStorageManifestRuntimeFor(s).work for as long as it uses it.
type clusterRecoveryView struct {
	s        *Store
	runtime  *clusterStorageManifestRuntime
	all      []protocol.StorageRegistration
	selected []protocol.StorageRegistration
	verdicts map[string]clusterRecoveryVerdict // by clusterRecoveryKey
	run      *clusterStorageImport
	state    clusterVMState
	answers  map[string]bool
	// unchecked is why Core could not look for a former host at all, by host name.
	unchecked map[string]error
	probeMu   sync.Mutex
	members   map[string]clusterRecoveryMemberVM
}

func newClusterRecoveryView(ctx context.Context, s *Store, runtime *clusterStorageManifestRuntime, ids []string) (*clusterRecoveryView, error) {
	repos, err := clusterStorageManifestRepositories(s)
	if errors.Is(err, errClusterStorageManifestNotMaster) {
		return nil, errors.New("guided recovery runs on the cluster master, and this host is not a cluster master whose authority it can write")
	}
	if err != nil {
		return nil, err
	}
	v := &clusterRecoveryView{s: s, runtime: runtime, all: repos, verdicts: map[string]clusterRecoveryVerdict{}, answers: map[string]bool{}}
	for _, id := range ids {
		if !slices.ContainsFunc(repos, func(repo protocol.StorageRegistration) bool { return repo.ID == id }) {
			return nil, errors.New("repository " + id + " keeps no recovery record in this cluster")
		}
	}
	for _, repo := range repos {
		if len(ids) == 0 || slices.Contains(ids, repo.ID) {
			v.selected = append(v.selected, repo)
			v.verdicts[clusterRecoveryKey(repo)] = v.readRecord(ctx, repo)
		}
	}
	// Bring every manifest up to date as an import does, which marks the VMs a record of another
	// cluster names as waiting, and writes a new record over a damaged one of this repository.
	for key, refreshErr := range recordClusterStorageManifests(ctx, s, runtime, repos, nil) {
		if verdict, ok := v.verdicts[key]; ok && errors.Is(refreshErr, errClusterStorageManifestUnrestored) && verdict.record == protocol.RecoveryRecordOK {
			verdict.record, verdict.detail = protocol.RecoveryRecordIncompatible, "the repository's original identity could not be restored here; register the storage with Import existing data"
			v.verdicts[key] = verdict
		} else if ok && refreshErr == nil && verdict.record == protocol.RecoveryRecordCorrupt {
			verdict.detail = "the recovery record on this storage was damaged or out of date, so Core wrote a new one; restore VMs that are not in this cluster from a backup"
			v.verdicts[key] = verdict
		}
	}
	if v.run, err = newClusterStorageImport(s, runtime, repos); err != nil {
		return nil, err
	}
	clusterVMMu.Lock()
	v.state, err = loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return nil, err
	}
	v.markStale()
	return v, nil
}

// readRecord reads repo's record where it lives: on this master, or through the host a local or
// ZFS repository is attached to.
func (v *clusterRecoveryView) readRecord(ctx context.Context, repo protocol.StorageRegistration) clusterRecoveryVerdict {
	host := memberHostName(v.s, repo.HostID)
	if !clusterStorageManifestReachable(repo) {
		return clusterRecoveryVerdict{record: protocol.RecoveryRecordUnreachable, detail: "host " + host + " has no healthy access to this storage"}
	}
	manifest, err := readClusterRecoveryRecordOf(ctx, v.s, repo)
	if errors.As(err, new(clusterRecoveryOwnerSilent)) {
		return clusterRecoveryVerdict{record: protocol.RecoveryRecordUnreachable, detail: "host " + host + ", which this storage is attached to, does not answer, so Core cannot read its recovery record; check again once it answers"}
	}
	switch clusterRecoveryRecordStatus(manifest, err) {
	case clusterRecoveryRecordMissing:
		return clusterRecoveryVerdict{record: protocol.RecoveryRecordMissing, detail: "this storage holds no recovery record, so no VM can be recovered from it"}
	case clusterRecoveryRecordCorrupt:
		if errors.Is(err, vmhost.ErrFileRecoveryForeign) || errors.Is(err, vmhost.ErrFileRecoveryUnproven) {
			return clusterRecoveryVerdict{record: protocol.RecoveryRecordCorrupt, detail: clusterRecoveryRecordProblem(repo, err).Error()}
		}
		return clusterRecoveryVerdict{record: protocol.RecoveryRecordCorrupt, detail: "the recovery record on this storage is damaged: " + placementError(err)}
	case clusterRecoveryRecordIncompatible:
		return clusterRecoveryVerdict{record: protocol.RecoveryRecordIncompatible, detail: "the recovery record on this storage was written by a newer Nex Core; update Nex Core on this host"}
	case clusterRecoveryRecordUnreadable:
		return clusterRecoveryVerdict{record: protocol.RecoveryRecordUnreachable, detail: "Core could not read this storage: " + placementError(err)}
	}
	verdict := clusterRecoveryVerdict{record: protocol.RecoveryRecordOK, writtenAt: &manifest.WrittenAt}
	if manifest.ClusterID != v.s.State.ClusterID {
		verdict.source = manifest.ClusterID
	}
	return verdict
}

// hostAnswers probes a former host once, on its own short context, and keeps the outcome.
func (v *clusterRecoveryView) hostAnswers(ctx context.Context, host string) bool {
	v.probeMu.Lock()
	answers, probed := v.answers[host]
	v.probeMu.Unlock()
	if probed {
		return answers
	}
	answers, err := clusterRecoveryProbeHost(ctx, host)
	v.probeMu.Lock()
	defer v.probeMu.Unlock()
	if err != nil {
		if v.unchecked == nil {
			v.unchecked = map[string]error{}
		}
		v.unchecked[host] = err
	}
	v.answers[host] = answers
	return answers
}

// clusterRecoveryProbeHost looks for host on the cluster port, on a short context of its own. A
// probe its context cut short is errClusterRecoveryProbeCut, never a host that does not answer.
func clusterRecoveryProbeHost(ctx context.Context, host string) (bool, error) {
	probeCtx, cancel := context.WithTimeout(ctx, clusterRecoveryProbeTimeout)
	defer cancel()
	answers, err := clusterRecoveryHostAnswers(probeCtx, host)
	// A dial can end on the context's deadline just before the context itself reports it, and one that
	// was cut short may give any error of its own.
	deadline, _ := probeCtx.Deadline()
	if !answers && (probeCtx.Err() != nil || time.Until(deadline) <= 0) {
		err = errClusterRecoveryProbeCut
	}
	return answers, err
}

// probeHosts probes the former hosts of the selected VMs together, so the preflight waits for the
// slowest one, not for the sum.
func (v *clusterRecoveryView) probeHosts(ctx context.Context, hosts []string) {
	var wg sync.WaitGroup
	for _, host := range hosts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v.hostAnswers(ctx, host)
		}()
	}
	wg.Wait()
}

const clusterRecoveryTimedOut = "did not answer in time"

var errClusterRecoveryProbeCut = errors.New(clusterRecoveryTimedOut)

// clusterRecoveryProbeError words a probe that failed: an expired context is a host or share that
// did not answer, which is not the same as a probe Core could not run.
func clusterRecoveryProbeError(err error) string {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return clusterRecoveryTimedOut
	}
	return placementError(err)
}

// clusterRecoveryLeaseRefusal reads the owner's storage leases on a context of its own: the probes
// before it must not have spent the time it needs, and an expired request context must not make
// a lease Core can read look unavailable.
func clusterRecoveryLeaseRefusal(ctx context.Context, s *Store, membership protocol.ClusterMembership, record clusterVMRecord, host string) error {
	leaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), clusterRecoveryLeaseTimeout)
	defer cancel()
	return clusterVMHostLeaseRefusal(leaseCtx, s, membership, record, host)
}

// markStale downgrades a record that is behind: another repository holds a newer entry of one of
// its VMs, so recovering from this one alone would use old data.
func (v *clusterRecoveryView) markStale() {
	for _, repo := range v.selected {
		key := clusterRecoveryKey(repo)
		verdict := v.verdicts[key]
		manifest := v.run.copies[key]
		if verdict.record != protocol.RecoveryRecordOK || manifest == nil {
			continue
		}
		behind := 0
		for _, listed := range manifest.VMs {
			if latest, err := v.run.latest(listed); err == nil && latest.Sequence > listed.Sequence {
				behind++
			}
		}
		if behind != 0 {
			verdict.record = protocol.RecoveryRecordStale
			verdict.detail = fmt.Sprintf("another repository holds a newer record of %d of this storage's VMs; Core uses the newest entry of each VM", behind)
			v.verdicts[key] = verdict
		}
	}
}

// readable reports whether the selected repository's record, by clusterRecoveryKey, can name VMs.
func (v *clusterRecoveryView) readable(key string) bool {
	record := v.verdicts[key].record
	return record == protocol.RecoveryRecordOK || record == protocol.RecoveryRecordStale
}

func (v *clusterRecoveryView) repositories() []protocol.RecoveryRepository {
	out := []protocol.RecoveryRepository{}
	for _, repo := range v.selected {
		key := clusterRecoveryKey(repo)
		verdict := v.verdicts[key]
		item := protocol.RecoveryRepository{ID: repo.ID, Name: repo.Name, Kind: repo.StorageKind(), HostID: repo.HostID, HostName: memberHostName(v.s, repo.HostID),
			Record: verdict.record, Detail: verdict.detail, WrittenAt: verdict.writtenAt, SourceClusterID: verdict.source}
		if manifest := v.run.copies[key]; manifest != nil && v.readable(key) {
			item.RecordedVMs = len(manifest.VMs)
			for _, vm := range manifest.VMs {
				if vm.Pending {
					item.VMs++
					if item.SourceClusterID == "" {
						item.SourceClusterID = vm.Spec.ClusterID
					}
				}
			}
			if item.OwnRecord = item.VMs == 0 && item.SourceClusterID == ""; item.OwnRecord && item.Detail == "" {
				item.Detail = "This is the record this cluster keeps of its own VMs. It holds none to recover."
			}
		}
		out = append(out, item)
	}
	return out
}

// clusterRecoveryEntry is a waiting VM as Core sees it now: its newest entry and what Core tells
// the operator of it.
type clusterRecoveryEntry struct {
	vm      vmhost.SharedLVMManifestVM
	volumes []string
	public  protocol.RecoveryVM
	// blocked is a cause the operator has to clear before this VM can be recovered; a VM Core
	// merely cannot judge yet is unknown instead.
	blocked bool
	// err is why the record of the VM cannot be used at all.
	err error
}

// waiting is every VM the selected records still hold for import, newest entry of each, by ID.
func (v *clusterRecoveryView) waiting(ctx context.Context) map[string]clusterRecoveryEntry {
	out := map[string]clusterRecoveryEntry{}
	for _, repo := range v.selected {
		manifest := v.run.copies[clusterRecoveryKey(repo)]
		if manifest == nil || !v.readable(clusterRecoveryKey(repo)) {
			continue
		}
		for _, listed := range manifest.VMs {
			if _, seen := out[listed.Spec.ID]; seen || !listed.Pending {
				continue
			}
			out[listed.Spec.ID] = v.describe(ctx, listed)
		}
	}
	return out
}

// registered is the registration of vm's repository id: the one with the identity vm records,
// which names the host of a ZFS repository several hosts share an ID of, or else any with that ID.
func (v *clusterRecoveryView) registered(vm vmhost.SharedLVMManifestVM, id string) (protocol.StorageRegistration, bool) {
	for _, listed := range vm.Repositories {
		if i := v.run.registered(listed); listed.ID == id && i >= 0 {
			return v.run.repos[i], true
		}
	}
	i := slices.IndexFunc(v.all, func(repo protocol.StorageRegistration) bool { return repo.ID == id })
	if i < 0 {
		return protocol.StorageRegistration{}, false
	}
	return v.all[i], true
}

// sameMachine reports Core's proof that the host that last ran vm is gone: it was an earlier
// installation on a machine that a host of this cluster runs on now. The machine identity is of the
// hardware; a name proves nothing. A host that has the VM itself is that installation, not a later one.
func (v *clusterRecoveryView) sameMachine(vm vmhost.SharedLVMManifestVM) bool {
	return vm.LastHostHostname != "" && vm.LastHostMachine != "" && slices.ContainsFunc(v.run.membership.Members, func(m protocol.ClusterMember) bool {
		return m.Status == "ready" && clusterHostMachine(v.state, m.HostID) == vm.LastHostMachine &&
			!slices.ContainsFunc(v.state.Inventory[m.HostID].VMs, func(spec protocol.VMCreateSpec) bool { return spec.ID == vm.Spec.ID })
	})
}

// sharesName reports whether a host of this cluster has the name of a former host.
func (v *clusterRecoveryView) sharesName(host string) bool {
	return slices.ContainsFunc(v.run.membership.Members, func(m protocol.ClusterMember) bool { return strings.EqualFold(m.Hostname, host) })
}

func (v *clusterRecoveryView) describe(ctx context.Context, listed vmhost.SharedLVMManifestVM) clusterRecoveryEntry {
	vm, volumes, err := v.run.entry(ctx, listed)
	if vm.Spec.ID == "" {
		vm = listed
	}
	out := protocol.RecoveryVM{VMID: vm.Spec.ID, Name: vm.Spec.Name, FormerHost: vm.LastHostHostname, FormerHostSameMachine: v.sameMachine(vm), SourceClusterID: vm.Spec.ClusterID, StorageIDs: []string{}}
	for _, r := range vm.Repositories {
		out.StorageIDs = append(out.StorageIDs, r.ID)
	}
	slices.Sort(out.StorageIDs)
	entry := clusterRecoveryEntry{vm: vm, volumes: volumes}
	if len(vm.Repositories) == 0 {
		err = errors.New("the record names no storage for this VM")
	}
	block := func(blocker, next string) {
		entry.blocked = true
		out.Blockers = append(out.Blockers, blocker)
		if out.NextAction == "" {
			out.NextAction = next
		}
	}
	unknown := false
	for _, m := range v.run.missing(vm) {
		label := cmpName(m.Name, m.ID)
		repo, registered := v.registered(vm, m.ID)
		switch {
		case !registered:
			block("The storage "+label+" is not registered on this cluster.", "Register it under Storage with Import existing data, then check again.")
		case !clusterStorageManifestReachable(repo):
			unknown = true
			out.Blockers = append(out.Blockers, "Core cannot reach the storage "+label+" right now.")
			if out.NextAction == "" {
				out.NextAction = "Check the storage connection of host " + memberHostName(v.s, repo.HostID) + ", then check again."
			}
		default:
			block("The storage "+label+" is registered, but it is not the repository this VM was recorded on.", "Import the existing data instead of creating the repository again, then check again.")
		}
	}
	switch {
	case err != nil && !errors.Is(err, errClusterStorageImportWaits):
		entry.err = err
		block(err.Error(), "This record cannot be used. Restore the VM from a backup instead.")
	case vm.ImportError != "" && vm.ImportError != clusterStorageImportUnrecorded && out.NextAction == "":
		out.NextAction = "The last attempt to import this VM failed: " + placementError(errors.New(vm.ImportError)) + " Core tries again from the start."
	}
	if volumes != nil {
		out.UnrecordedVolumes = vm.Unrecorded(volumes)
	}
	out.NeedsSnapshotSettlement = clusterStorageImportNeedsSettlement(vm)
	for _, id := range clusterStorageManifestVMNetworks(vm) {
		n := v.run.recorded[id]
		out.Networks = append(out.Networks, protocol.RecoveryNetwork{ID: id, Name: cmpName(n.Name, id), Kind: n.Kind, VLAN: n.VLAN, MappedTo: clusterNetworkNamed(v.run.networks, n.Name)})
	}
	switch {
	case entry.blocked:
		out.Status = protocol.RecoveryVMBlocked
	case unknown:
		out.Status = protocol.RecoveryVMUnknown
	default:
		out.Status = protocol.RecoveryVMReady
	}
	entry.public = out
	return entry
}

func cmpName(name, fallback string) string {
	if name != "" {
		return name
	}
	return fallback
}

// recovered are the VMs an earlier import brought into this cluster that still sit stopped: the
// VMs of the selected storage whose record names the cluster they came from.
func (v *clusterRecoveryView) recovered() map[string]protocol.RecoveryVM {
	out := map[string]protocol.RecoveryVM{}
	for id, record := range v.state.VMs {
		if record.SourceClusterID == "" || record.ClusterID != v.s.State.ClusterID || record.State != "stopped" || record.PendingMigration != nil || record.RecoveryStart != "" {
			continue
		}
		var storage []string
		for _, disk := range record.Spec.Disks {
			if !slices.Contains(storage, disk.StorageID) {
				storage = append(storage, disk.StorageID)
			}
		}
		slices.Sort(storage)
		if !slices.ContainsFunc(storage, func(id string) bool {
			return slices.ContainsFunc(v.selected, func(repo protocol.StorageRegistration) bool { return repo.ID == id })
		}) {
			continue
		}
		out[id] = protocol.RecoveryVM{VMID: id, Name: record.Spec.Name, SourceClusterID: record.SourceClusterID, StorageIDs: storage, Status: protocol.RecoveryVMRecovered,
			NextAction: "Already in this cluster and stopped; recovering it again only starts it."}
	}
	return out
}

// clusterRecoveryDiscover answers recovery-discover.
func clusterRecoveryDiscover(ctx context.Context, s *Store, plan protocol.RecoveryPlan) (protocol.RecoveryDiscovery, error) {
	runtime := clusterStorageManifestRuntimeFor(s)
	runtime.work.Lock()
	defer runtime.work.Unlock()
	v, err := newClusterRecoveryView(ctx, s, runtime, plan.StorageIDs)
	if err != nil {
		return protocol.RecoveryDiscovery{}, err
	}
	out := protocol.RecoveryDiscovery{Repositories: v.repositories(), VMs: []protocol.RecoveryVM{}, CheckedAt: time.Now().UTC()}
	for _, entry := range v.waiting(ctx) {
		out.VMs = append(out.VMs, entry.public)
	}
	for _, member := range v.memberVMs(ctx) {
		out.VMs = append(out.VMs, member.public)
	}
	for _, vm := range v.recovered() {
		out.VMs = append(out.VMs, vm)
	}
	slices.SortFunc(out.VMs, func(a, b protocol.RecoveryVM) int {
		return strings.Compare(strings.ToLower(a.Name)+"\x00"+a.VMID, strings.ToLower(b.Name)+"\x00"+b.VMID)
	})
	return out, nil
}

// Preflight

// clusterRecoveryPlanned is Core's plan for one selected VM, with what the job needs of it.
type clusterRecoveryPlanned struct {
	public protocol.RecoveryPreflightVM
	// pending is a VM still to be imported; recovered ones only start.
	pending bool
	// proven is a pending VM whose former host Core knows is gone, so nobody has to confirm it.
	proven bool
	former string
	source string
	owner  string
}

func recoveryCheck(name string, ok bool, detail string) protocol.RecoveryCheck {
	status := "passed"
	if !ok {
		status = "failed"
	}
	return protocol.RecoveryCheck{Name: name, Status: status, Detail: detail}
}

func (v *clusterRecoveryView) hostName(hostID string) string {
	if member, ok := clusterMemberByID(v.run.membership, hostID); ok && member.Hostname != "" {
		return member.Hostname
	}
	return hostID
}

// networkChoices are this cluster's networks, one per ID, for the operator to map a recorded
// network to.
func (v *clusterRecoveryView) networkChoices() []protocol.RecoveryChoice {
	seen := map[string]bool{}
	var choices []protocol.RecoveryChoice
	for _, n := range v.run.networks {
		if !seen[n.ID] {
			seen[n.ID] = true
			choices = append(choices, protocol.RecoveryChoice{ID: n.ID, Name: cmpName(n.Name, n.ID)})
		}
	}
	slices.SortFunc(choices, func(a, b protocol.RecoveryChoice) int { return strings.Compare(a.Name+"\x00"+a.ID, b.Name+"\x00"+b.ID) })
	return choices
}

// files checks every file the VM's layout names where it lies: a shared LVM volume among the
// volume group's volumes, a file on a share or on this master's own storage by looking at it, one
// on another host's local or ZFS repository through that host. It returns the files that are
// missing and the disks a running guest still holds open.
func (v *clusterRecoveryView) files(ctx context.Context, entry clusterRecoveryEntry) ([]string, []protocol.RecoveryCheck, error) {
	vm, err := v.run.resolve(entry.vm)
	if err != nil {
		return nil, nil, clusterRecoveryFilesRefused{errors.New("The recovery record of this VM cannot be used: " + err.Error() + ". Check that its storage is registered, or restore the VM from a backup.")}
	}
	layout := vm.Layout
	paths := slices.Concat(layout.Disks, []string{layout.NVRAM, layout.TPM})
	for _, chain := range layout.DiskChains {
		paths = append(paths, chain...)
	}
	for _, retained := range layout.Retained {
		paths = append(paths, retained.Path)
	}
	var missing, files []string
	seen := map[string]bool{}
	for _, p := range paths {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if !strings.HasPrefix(p, "/dev/") {
			files = append(files, p)
		} else if !slices.Contains(entry.volumes, p) {
			missing = append(missing, path.Base(p))
		}
	}
	var owned []protocol.StorageRegistration
	for _, listed := range vm.Repositories {
		if i := v.run.registered(listed); i >= 0 && clusterRecoveryOwnedElsewhere(v.s, v.run.repos[i]) {
			owned = append(owned, v.run.repos[i])
		}
	}
	absent, locks, err := clusterRecoveryFiles(ctx, v.s, owned, files, layout.Disks)
	return append(missing, absent...), locks, err
}

// ownershipChecks are what Core can verify about the host that ran vm: that it no longer answers
// on the cluster port. With the disk locks (files) they are evidence beside the operator's
// confirmation, never instead of it: a host Core cannot reach by name is reported as unchecked.
func (v *clusterRecoveryView) ownershipChecks(ctx context.Context, vm vmhost.SharedLVMManifestVM) []protocol.RecoveryCheck {
	var checks []protocol.RecoveryCheck
	host := vm.LastHostHostname
	switch {
	case v.sameMachine(vm):
		checks = append(checks, recoveryCheck("Original host", true, "This VM last ran on an earlier installation on a machine that is now in this cluster, so nothing else is running it."))
	case host == "":
		checks = append(checks, protocol.RecoveryCheck{Name: "Original host", Status: "warning", Detail: "The record does not name the host that ran this VM; Core relies on your confirmation."})
	case v.sharesName(host):
		checks = append(checks, protocol.RecoveryCheck{Name: "Original host", Status: "warning", Detail: "This VM last ran on another installation named " + host + ". A host of this cluster has the same name, so Core cannot look for the other one; it relies on your confirmation that it is powered off."})
	default:
		answers := v.hostAnswers(ctx, host)
		switch err := v.unchecked[host]; {
		case err != nil:
			checks = append(checks, protocol.RecoveryCheck{Name: "Original host", Status: "warning", Detail: "Core could not look for the host " + host + " (" + clusterRecoveryProbeError(err) + "), so it relies on your confirmation that it is powered off."})
		case answers:
			checks = append(checks, recoveryCheck("Original host", false, "The host "+host+" still answers on the cluster port, so it is not powered off. Power it off, then check again."))
		default:
			checks = append(checks, recoveryCheck("Original host", true, "The host "+host+" does not accept connections on the cluster port. That is not proof it is powered off; your confirmation is."))
		}
	}
	return checks
}

type diskLockProbe struct {
	disk   string
	locked bool
	err    error
}

// probeDiskLocks asks of each file disk whether a running guest holds it open. The disks are probed
// together: each is one qemu-img on a share that may be stalled.
func probeDiskLocks(ctx context.Context, disks []string) []*diskLockProbe {
	var probes []*diskLockProbe
	var wg sync.WaitGroup
	for _, disk := range disks {
		if strings.HasPrefix(disk, "/dev/") {
			continue // Shared LVM volumes are activated exclusively at import, the last barrier.
		}
		probe := &diskLockProbe{disk: disk}
		probes = append(probes, probe)
		wg.Add(1)
		go func() {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, clusterRecoveryProbeTimeout)
			defer cancel()
			probe.locked, probe.err = clusterRecoveryImageLocked(probeCtx, probe.disk)
		}()
	}
	wg.Wait()
	return probes
}

// clusterRecoveryDiskLocks looks for a running guest that still holds one of the file disks open.
func clusterRecoveryDiskLocks(ctx context.Context, disks []string) []protocol.RecoveryCheck {
	var checks []protocol.RecoveryCheck
	for _, probe := range probeDiskLocks(ctx, disks) {
		switch {
		case probe.err != nil:
			checks = append(checks, protocol.RecoveryCheck{Name: "Disk locks", Status: "warning", Detail: "Core could not check whether " + path.Base(probe.disk) + " is in use: " + clusterRecoveryProbeError(probe.err)})
		case probe.locked:
			checks = append(checks, recoveryCheck("Disk locks", false, "The disk "+path.Base(probe.disk)+" is still open by a running guest, so the host that runs it is not powered off. Power it off, then check again."))
		}
	}
	return checks
}

// plan checks one selected VM and chooses its host.
func (v *clusterRecoveryView) plan(ctx context.Context, plan protocol.RecoveryPlan, choice protocol.RecoveryVMChoice, waiting map[string]clusterRecoveryEntry, recovered map[string]protocol.RecoveryVM) clusterRecoveryPlanned {
	id := choice.VMID
	out := clusterRecoveryPlanned{public: protocol.RecoveryPreflightVM{VMID: id, Checks: []protocol.RecoveryCheck{}}}
	finish := func() clusterRecoveryPlanned {
		out.public.Ready = true
		for _, check := range out.public.Checks {
			if check.Status == "failed" {
				out.public.Ready = false
				out.public.Blockers = append(out.public.Blockers, check.Detail)
			}
		}
		return out
	}
	if member, ok := v.memberVMs(ctx)[id]; ok {
		v.planMember(ctx, &out, choice, member)
		return finish()
	}
	if already, ok := recovered[id]; ok {
		v.planRecovered(&out, already)
		return finish()
	}
	entry, ok := waiting[id]
	if !ok {
		out.public.Name = id
		out.public.Checks = append(out.public.Checks, recoveryCheck("Recovery record", false, "The selected storage's recovery records do not hold this VM."))
		return finish()
	}
	vm := entry.vm
	out.pending, out.proven, out.former, out.source = true, v.sameMachine(vm), vm.LastHostHostname, vm.Spec.ClusterID
	out.public.Name = vm.Spec.Name
	public := entry.public
	if entry.err != nil {
		out.public.Checks = append(out.public.Checks, recoveryCheck("Recovery record", false, "The recovery record of this VM cannot be used: "+entry.err.Error()))
		return finish()
	}
	out.public.Checks = append(out.public.Checks, recoveryCheck("Recovery record", true, "The recovery record of this VM is usable."))
	if len(v.run.missing(vm)) != 0 {
		out.public.Checks = append(out.public.Checks, recoveryCheck("Storage", false, strings.Join(public.Blockers, " ")))
		return finish()
	}
	out.public.Checks = append(out.public.Checks, recoveryCheck("Storage", true, "Every storage of this VM is registered and reachable."))
	missing, locks, err := v.files(ctx, entry)
	switch {
	case errors.As(err, new(clusterRecoveryFilesRefused)):
		out.public.Checks = append(out.public.Checks, recoveryCheck("Disks and firmware", false, err.Error()))
	case err != nil:
		out.public.Checks = append(out.public.Checks, recoveryCheck("Disks and firmware", false, placementError(err)+". Check again once it answers."))
	case len(missing) != 0:
		out.public.Checks = append(out.public.Checks, recoveryCheck("Disks and firmware", false, "These files of the VM are missing on the storage: "+strings.Join(missing, ", ")+". Without them the VM cannot be recovered; restore it from a backup."))
	default:
		out.public.Checks = append(out.public.Checks, recoveryCheck("Disks and firmware", true, "All disks, firmware and TPM state of the VM are present."))
	}
	if len(public.UnrecordedVolumes) != 0 {
		allowed := slices.Contains(plan.AllowUnrecordedVolumes, id)
		out.public.Checks = append(out.public.Checks, recoveryCheck("Unrecorded volumes", allowed, "The storage holds volumes of this VM its record does not name ("+strings.Join(public.UnrecordedVolumes, ", ")+"). Choose to leave them where they are, or stop."))
	}
	if public.NeedsSnapshotSettlement {
		_, settled := plan.SnapshotSettlements[id]
		out.public.Checks = append(out.public.Checks, recoveryCheck("Snapshot delete", settled, "A snapshot delete was unfinished when the original host stopped, and only you can say whether it had finished. Choose what happened."))
	}
	out.public.Checks = append(append(out.public.Checks, v.ownershipChecks(ctx, vm)...), locks...)

	request := protocol.StorageImportVMsRequest{StorageID: vm.Repositories[0].ID, NetworkMap: plan.NetworkMap, AllowUnrecordedVolumes: plan.AllowUnrecordedVolumes, SnapshotSettlements: plan.SnapshotSettlements}
	if choice.HostID != "" {
		request.HostMap = map[string]string{id: choice.HostID}
	}
	v.run.request = request
	mapping, resolved := v.run.mapping(vm)
	choices := v.networkChoices()
	for _, n := range public.Networks {
		mapped := plan.NetworkMap[n.ID]
		if mapped == "" {
			mapped = n.MappedTo
		}
		out.public.Networks = append(out.public.Networks, protocol.RecoveryNetworkChoice{ID: n.ID, Name: n.Name, MappedTo: mapped, Choices: choices})
		if mapped == "" {
			detail := "Choose which network of this cluster the network " + n.Name + " becomes."
			if len(choices) == 0 {
				detail = "This cluster has no network the network " + n.Name + " can become; create one first."
			}
			out.public.Checks = append(out.public.Checks, recoveryCheck("Network "+n.Name, false, detail))
		}
	}
	for _, hostID := range v.run.eligible(vm) {
		out.public.HostChoices = append(out.public.HostChoices, protocol.RecoveryChoice{ID: hostID, Name: v.hostName(hostID)})
	}
	if !resolved {
		return finish()
	}
	// The host the VM goes to finds its files under its own data roots.
	resolvedVM, err := v.run.resolve(vm)
	var targets []string
	var operationID string
	if err == nil {
		targets, operationID, err = v.run.targets(resolvedVM)
	}
	var prepared clusterStorageImportVM
	if err == nil {
		prepared, err = v.run.prepare(resolvedVM, mapping)
	}
	var target string
	if err == nil {
		target, err = v.run.admit(ctx, prepared, operationID, targets)
	}
	if err != nil {
		out.public.Checks = append(out.public.Checks, recoveryCheck("Host", false, placementError(err)))
		return finish()
	}
	out.public.HostID, out.public.HostName = target, v.hostName(target)
	out.public.Checks = append(out.public.Checks, recoveryCheck("Host", true, "The host "+out.public.HostName+" can run this VM."))
	return finish()
}

func (v *clusterRecoveryView) planRecovered(out *clusterRecoveryPlanned, already protocol.RecoveryVM) {
	record := v.state.VMs[already.VMID]
	out.public.Name, out.source = already.Name, already.SourceClusterID
	out.public.HostID, out.public.HostName = record.HostID, v.hostName(record.HostID)
	out.public.Checks = append(out.public.Checks, recoveryCheck("Already in this cluster", true, "This VM was recovered earlier and is stopped on "+out.public.HostName+"; recovering it again only starts it."))
	member, ok := clusterMemberByID(v.run.membership, record.HostID)
	out.public.Checks = append(out.public.Checks, recoveryCheck("Host", ok && member.Status == "ready", "The host "+out.public.HostName+" must be a ready member of this cluster."))
}

// clusterRecoveryPreflight answers recovery-preflight, and is what a recovery request is checked
// against: the plan per VM, the hosts to confirm and whether every VM is ready.
func clusterRecoveryPreflight(ctx context.Context, s *Store, plan protocol.RecoveryPlan) ([]clusterRecoveryPlanned, protocol.RecoveryPreflight, error) {
	runtime := clusterStorageManifestRuntimeFor(s)
	// Reading the records holds the repository work lock; the per-VM checks probe hosts and disk
	// files, which can stall, so they run on the snapshot the view took after it is released.
	runtime.work.Lock()
	v, err := newClusterRecoveryView(ctx, s, runtime, plan.StorageIDs)
	if err != nil {
		runtime.work.Unlock()
		return nil, protocol.RecoveryPreflight{}, err
	}
	waiting, recovered := v.waiting(ctx), v.recovered()
	runtime.work.Unlock()
	var former []string
	for _, choice := range plan.VMs {
		if entry, ok := waiting[choice.VMID]; ok && entry.vm.LastHostHostname != "" && !slices.Contains(former, entry.vm.LastHostHostname) &&
			!v.sharesName(entry.vm.LastHostHostname) && !v.sameMachine(entry.vm) {
			former = append(former, entry.vm.LastHostHostname)
		}
	}
	v.probeHosts(ctx, former)
	out := protocol.RecoveryPreflight{VMs: []protocol.RecoveryPreflightVM{}, PoweredOffHosts: []string{}, Ready: len(plan.VMs) != 0, CheckedAt: time.Now().UTC()}
	var planned []clusterRecoveryPlanned
	for _, choice := range plan.VMs {
		p := v.plan(ctx, plan, choice, waiting, recovered)
		planned = append(planned, p)
		out.VMs = append(out.VMs, p.public)
		out.Ready = out.Ready && p.public.Ready
		if p.pending && !p.proven {
			out.ConfirmationRequired = true
			if p.former != "" && !slices.Contains(out.PoweredOffHosts, p.former) {
				out.PoweredOffHosts = append(out.PoweredOffHosts, p.former)
				if v.sharesName(p.former) {
					out.SameNameHosts = append(out.SameNameHosts, p.former)
				}
			}
		}
	}
	slices.Sort(out.PoweredOffHosts)
	slices.Sort(out.SameNameHosts)
	return planned, out, nil
}

// ExecuteClusterRecoveryRequest answers the brokered recovery-discover and recovery-preflight
// requests. Nothing about either is durable and the Controller stores nothing of them.
func ExecuteClusterRecoveryRequest(ctx context.Context, s *Store, request protocol.ClusterRequest) protocol.ClusterResult {
	result := protocol.ClusterResult{RequestID: request.RequestID, ClusterID: request.ClusterID, HostID: request.HostID, Status: "failed", ObservedAt: time.Now().UTC()}
	if request.Valid() != nil || request.Recovery == nil || request.HostID != s.State.HostID || request.ClusterID != s.State.ClusterID {
		result.Error = "This request was sent to the wrong host."
		return result
	}
	var err error
	switch request.Action {
	case protocol.ClusterRequestRecoveryDiscover:
		var discovery protocol.RecoveryDiscovery
		if discovery, err = clusterRecoveryDiscover(ctx, s, *request.Recovery); err == nil {
			result.RecoveryDiscovery = &discovery
		}
	default:
		var preflight protocol.RecoveryPreflight
		if _, preflight, err = clusterRecoveryPreflight(ctx, s, *request.Recovery); err == nil {
			result.RecoveryPreflight = &preflight
		}
	}
	if err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	result.Status = "succeeded"
	return result
}

// Recovery command

// ExecuteClusterRecovery runs a relayed cluster-recover command on the master: recover records
// the job and returns, recover-cancel cancels its VMs that have not begun.
// A refusal is a definite failed result in Core's own words.
func ExecuteClusterRecovery(ctx context.Context, s *Store, cmd protocol.Command) protocol.Result {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "failed", ObservedAt: time.Now().UTC()}
	v := cmd.Cluster
	if v == nil || v.Valid() != nil || v.Action != protocol.ClusterCommandRecover && v.Action != protocol.ClusterCommandRecoverCancel {
		result.Error = "cluster recovery command carries no valid request"
		return result
	}
	if v.Membership.MasterHostID != s.State.HostID {
		result.Error = "Only the cluster master can run guided recovery."
		return result
	}
	var err error
	if v.Action == protocol.ClusterCommandRecover {
		err = startClusterRecovery(ctx, s, v.RequestID, *v.Recovery)
	} else {
		err = cancelClusterRecovery(s, v.RecoveryID)
	}
	if err != nil {
		result.Error = resultError(err.Error())
		return result
	}
	select {
	case clusterRecoveryKick <- struct{}{}:
	default:
	}
	result.Status = "succeeded"
	return result
}

func sameClusterRecoveryRequest(job *protocol.RecoveryJob, req protocol.RecoveryExecuteRequest) bool {
	return reflect.DeepEqual(job.Plan, req.RecoveryPlan) && (len(job.PoweredOffHosts) == 0 && !req.HostsPoweredOff || slices.Equal(job.PoweredOffHosts, req.PoweredOffHosts))
}

func hostList(hosts []string) string {
	if len(hosts) == 0 {
		return "the hosts that ran these VMs"
	}
	return strings.Join(hosts, ", ")
}

// startClusterRecovery records the recovery of req as the job requestID, after the whole plan is
// ready and the operator's confirmation matches the hosts Core lists now. The same request again
// is the job it made; another request while a job runs is refused.
func startClusterRecovery(ctx context.Context, s *Store, requestID string, req protocol.RecoveryExecuteRequest) error {
	clusterRecoveryStartMu.Lock()
	defer clusterRecoveryStartMu.Unlock()
	if err := requireClusterAuthorityWritable(s); err != nil {
		return err
	}
	existing, err := LoadClusterRecovery(s)
	if err != nil {
		return err
	}
	if existing != nil && existing.ID == requestID {
		if !sameClusterRecoveryRequest(existing, req) {
			return errors.New("this request_id started a different recovery")
		}
		return nil
	}
	if existing != nil && existing.State == protocol.RecoveryJobRunning {
		return errors.New("another recovery is still running; wait for it to finish, or cancel its VMs that have not begun")
	}
	planned, preflight, err := clusterRecoveryPreflight(ctx, s, req.RecoveryPlan)
	if err != nil {
		return err
	}
	if !preflight.Ready {
		var reasons []string
		for _, vm := range preflight.VMs {
			for _, blocker := range vm.Blockers {
				reasons = append(reasons, vm.Name+": "+blocker)
			}
		}
		return errors.New("recovery is refused: " + strings.Join(reasons, " "))
	}
	if preflight.ConfirmationRequired {
		switch {
		case !req.HostsPoweredOff:
			named := slices.Clone(preflight.PoweredOffHosts)
			for i, host := range named {
				if slices.Contains(preflight.SameNameHosts, host) {
					named[i] = "the other installation named " + host
				}
			}
			return errors.New("confirm that " + hostList(named) + " are powered off before recovering; Nex never powers a host off")
		case !slices.Equal(req.PoweredOffHosts, preflight.PoweredOffHosts):
			return errors.New("the hosts you confirmed (" + hostList(req.PoweredOffHosts) + ") are not the hosts of these VMs' records (" + hostList(preflight.PoweredOffHosts) + "); review the list and confirm again")
		}
	}
	now := time.Now().UTC()
	job := protocol.RecoveryJob{ID: requestID, ClusterID: s.State.ClusterID, State: protocol.RecoveryJobRunning, Plan: req.RecoveryPlan, CreatedAt: now, UpdatedAt: now}
	if preflight.ConfirmationRequired {
		job.PoweredOffHosts = preflight.PoweredOffHosts
	}
	for _, p := range planned {
		job.VMs = append(job.VMs, protocol.RecoveryJobVM{VMID: p.public.VMID, Name: p.public.Name, HostID: p.public.HostID, Stage: protocol.RecoveryStagePending, OwnerHostID: p.owner})
		if p.source != "" && !slices.Contains(job.SourceClusterIDs, p.source) {
			job.SourceClusterIDs = append(job.SourceClusterIDs, p.source)
		}
	}
	slices.Sort(job.SourceClusterIDs)
	clusterRecoveryMu.Lock()
	defer clusterRecoveryMu.Unlock()
	// The preflight can take a while; a master change may have frozen the authority since the first
	// check, and the job saved after it would be stranded on the old master.
	if err = requireClusterAuthorityWritable(s); err != nil {
		return err
	}
	return saveClusterRecovery(s, &job)
}

// cancelClusterRecovery cancels every VM of the recovery that has not begun and leaves the others to
// the coordinator, which ends one it would wait for: cancelling must never undo or hide an ownership
// change or a boot. It refuses when that would end no VM.
func cancelClusterRecovery(s *Store, recoveryID string) error {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return err
	}
	_, err = changeClusterRecovery(s, func(job *protocol.RecoveryJob) error {
		switch {
		case job.ID != recoveryID:
			return errors.New("recovery " + recoveryID + " is not the current recovery")
		case job.CancelRequested:
			return nil
		case job.State != protocol.RecoveryJobRunning:
			return errors.New("the recovery has already ended")
		}
		if !clusterRecoveryCancellable(state, *job) {
			return errors.New("every VM left in this recovery has already begun, so it can no longer be cancelled; VMs already recovered stay as they are")
		}
		job.CancelRequested = true
		for i := range job.VMs {
			// A pass may be about to begin a VM at a later stage, so the coordinator cancels that one.
			if vm := &job.VMs[i]; vm.Stage == protocol.RecoveryStagePending {
				vm.Stage, vm.Error = protocol.RecoveryStageCancelled, ""
			}
		}
		endClusterRecovery(job)
		return nil
	})
	return err
}

// clusterRecoveryCancellable reports whether cancelling job, which runs, would end a VM of it: one
// that has not begun, or one the last pass left waiting for its storage or its host.
func clusterRecoveryCancellable(state clusterVMState, job protocol.RecoveryJob) bool {
	return !job.CancelRequested && slices.ContainsFunc(job.VMs, func(vm protocol.RecoveryJobVM) bool {
		return vm.Stage == protocol.RecoveryStagePending ||
			vm.Stage == protocol.RecoveryStageOwnershipRecorded && (!clusterRecoveryBegun(state, job.ID, vm) || vm.Error != "")
	})
}

// clusterRecoveryCancelledWait is how a cancelled recovery ends a begun VM that waits for cause. What
// it recorded stays, so the VM keeps its one owner: a later recovery goes on with an import, and the
// master finishes a relocation by itself (ReconcileClusterVMMigrations).
func clusterRecoveryCancelledWait(s *Store, vm protocol.RecoveryJobVM, cause error) string {
	reason := "Cancelled while waiting: " + strings.TrimSuffix(strings.TrimPrefix(cause.Error(), errClusterRecoveryWait.Error()+": "), ".") + ". "
	if vm.OwnerHostID != "" {
		return reason + "The move to host " + memberHostName(s, vm.HostID) + " goes on by itself. Start the VM once it is there."
	}
	if _, imported, err := clusterRecoveryImported(s, vm.VMID); err == nil && imported {
		return reason + "The VM is already in this cluster."
	}
	return reason + "Fix that, then recover the VM again. It continues on host " + memberHostName(s, vm.HostID) + "."
}

// clusterRecoveryBegun reports whether this cluster's records hold anything of the recovery of vm: the
// fence an import records before its first step, or the move of a relocation.
func clusterRecoveryBegun(state clusterVMState, jobID string, vm protocol.RecoveryJobVM) bool {
	record, ok := state.VMs[vm.VMID]
	if vm.OwnerHostID == "" || !ok {
		return ok
	}
	return record.HostID == vm.HostID || record.PendingMigration != nil && record.PendingMigration.OperationID == clusterRecoveryMoveOperation(jobID, vm.VMID)
}

// endClusterRecovery ends the job once every VM of it has, and reports whether it did.
func endClusterRecovery(job *protocol.RecoveryJob) bool {
	if slices.ContainsFunc(job.VMs, func(vm protocol.RecoveryJobVM) bool { return !clusterRecoveryTerminal(vm.Stage) }) {
		return false
	}
	job.State = protocol.RecoveryJobFinished
	if !slices.ContainsFunc(job.VMs, func(vm protocol.RecoveryJobVM) bool { return vm.Stage != protocol.RecoveryStageCancelled }) {
		job.State = protocol.RecoveryJobCancelled
	}
	return true
}

// Recovery coordinator

// RunClusterRecovery advances the master's recovery until ctx ends. It is cheap while none runs.
func RunClusterRecovery(ctx context.Context, s *Store) {
	ticker := time.NewTicker(clusterRecoveryTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-clusterRecoveryKick:
		}
		advanceClusterRecovery(ctx, s)
	}
}

func clusterRecoveryTerminal(stage string) bool {
	switch stage {
	case protocol.RecoveryStageFailed, protocol.RecoveryStageStarted, protocol.RecoveryStageLeftStopped, protocol.RecoveryStageCancelled:
		return true
	}
	return false
}

// advanceClusterRecovery moves every VM of the running job as far as it goes now, then finishes
// the job when every VM has ended. It does work only on the cluster master.
func advanceClusterRecovery(ctx context.Context, s *Store) {
	clusterRecoveryPassMu.Lock()
	defer clusterRecoveryPassMu.Unlock()
	if membership, err := Membership(s); err != nil || membership.MasterHostID != s.State.HostID || requireClusterAuthorityWritable(s) != nil {
		return
	}
	job, err := LoadClusterRecovery(s)
	if err == nil && job != nil && job.State == protocol.RecoveryJobRunning {
		for _, vm := range job.VMs {
			if ctx.Err() != nil {
				return
			}
			advanceClusterRecoveryVM(ctx, s, job.ID, vm.VMID)
		}
		_, _ = changeClusterRecovery(s, func(job *protocol.RecoveryJob) error {
			if job.State != protocol.RecoveryJobRunning || !endClusterRecovery(job) {
				return errClusterRecoveryChanged
			}
			return nil
		})
	}
	continueClusterRecoveryStarts(ctx, s, job)
}

// setClusterRecoveryStage moves one VM of job from one stage to the next; it reports false when
// the job or the VM is not as expected any more (cancelled meanwhile) or the record cannot be saved.
func setClusterRecoveryStage(s *Store, jobID, vmID, from, to, reason string, attempts int) bool {
	_, err := changeClusterRecovery(s, func(job *protocol.RecoveryJob) error {
		i := slices.IndexFunc(job.VMs, func(vm protocol.RecoveryJobVM) bool { return vm.VMID == vmID })
		if job.ID != jobID || job.State != protocol.RecoveryJobRunning || i < 0 || job.VMs[i].Stage != from {
			return errClusterRecoveryChanged
		}
		job.VMs[i].Stage, job.VMs[i].Error, job.VMs[i].Attempts = to, resultError(reason), attempts
		return nil
	})
	return err == nil
}

func advanceClusterRecoveryVM(ctx context.Context, s *Store, jobID, vmID string) {
	for ctx.Err() == nil {
		job, err := LoadClusterRecovery(s)
		if err != nil || job == nil || job.ID != jobID || job.State != protocol.RecoveryJobRunning {
			return
		}
		i := slices.IndexFunc(job.VMs, func(vm protocol.RecoveryJobVM) bool { return vm.VMID == vmID })
		if i < 0 {
			return
		}
		vm := job.VMs[i]
		move := func(to, reason string) bool {
			return setClusterRecoveryStage(s, jobID, vmID, vm.Stage, to, reason, vm.Attempts)
		}
		switch vm.Stage {
		case protocol.RecoveryStagePending:
			if err := clusterRecoveryProveVM(ctx, s, *job, vm); errors.Is(err, errClusterRecoveryWait) {
				// A lease Core cannot judge yet: the next pass asks again, and the reason shows meanwhile.
				setClusterRecoveryStage(s, job.ID, vmID, vm.Stage, vm.Stage, err.Error(), vm.Attempts)
				return
			} else if err != nil {
				move(protocol.RecoveryStageFailed, err.Error())
				return
			}
			if !move(protocol.RecoveryStageOwnershipRecorded, "") {
				return
			}
		case protocol.RecoveryStageOwnershipRecorded:
			begun := func() (bool, error) {
				clusterVMMu.Lock()
				defer clusterVMMu.Unlock()
				state, err := loadClusterVMs(s)
				return err == nil && clusterRecoveryBegun(state, job.ID, vm), err
			}
			if job.CancelRequested {
				if begun, err := begun(); err != nil {
					return
				} else if !begun {
					move(protocol.RecoveryStageCancelled, "")
					return
				}
			}
			if err := clusterRecoveryTake(ctx, s, *job, vm); errors.Is(err, errClusterRecoveryWait) {
				if begun, _ := begun(); begun {
					if current, loadErr := LoadClusterRecovery(s); loadErr == nil && current != nil && current.CancelRequested {
						move(protocol.RecoveryStageFailed, clusterRecoveryCancelledWait(s, vm, err))
						return
					}
				}
				setClusterRecoveryStage(s, job.ID, vmID, vm.Stage, vm.Stage, err.Error(), vm.Attempts)
				return
			} else if err != nil {
				move(protocol.RecoveryStageFailed, err.Error())
				return
			}
			if !move(protocol.RecoveryStageImported, "") {
				return
			}
		case protocol.RecoveryStageImported:
			if !job.Plan.Start {
				move(protocol.RecoveryStageLeftStopped, "")
				return
			}
			if err := markClusterRecoveryStart(s, vmID, job.ID); err != nil {
				move(protocol.RecoveryStageLeftStopped, "the VM was recovered, but Core could not record that it should start: "+err.Error())
				return
			}
			if !move(protocol.RecoveryStageStarting, "") {
				return
			}
		case protocol.RecoveryStageStarting:
			started, err := clusterRecoveryStart(ctx, s, job.ID, vmID)
			switch {
			case started:
				move(protocol.RecoveryStageStarted, "")
			case vm.Attempts+1 >= clusterRecoveryStartAttempts:
				_ = markClusterRecoveryStart(s, vmID, "")
				move(protocol.RecoveryStageLeftStopped, "the VM was recovered but did not start: "+err.Error())
			default:
				setClusterRecoveryStage(s, jobID, vmID, vm.Stage, vm.Stage, err.Error(), vm.Attempts+1)
			}
			return
		default:
			return
		}
	}
}

// clusterRecoveryProve is the ownership proof, run again just before ownership is recorded: the
// checks of the preflight for this one VM, which refuse while a former host answers or a disk is
// still open. A VM already imported has nothing left to prove.
func clusterRecoveryProve(ctx context.Context, s *Store, job protocol.RecoveryJob, vm protocol.RecoveryJobVM) error {
	runtime := clusterStorageManifestRuntimeFor(s)
	// The record reads hold the repository work lock; the probes of the former host and of the disk
	// files can stall on a dead host or a hung share and run after it is released.
	runtime.work.Lock()
	v, err := newClusterRecoveryView(ctx, s, runtime, job.Plan.StorageIDs)
	if err != nil {
		runtime.work.Unlock()
		return err
	}
	_, already := v.recovered()[vm.VMID]
	entry, ok := v.waiting(ctx)[vm.VMID]
	runtime.work.Unlock()
	if already {
		return nil
	}
	if !ok {
		unread := map[string]error{}
		for _, repo := range v.selected {
			if key := clusterRecoveryKey(repo); !v.readable(key) && unread[repo.ID] == nil {
				unread[repo.ID] = errors.New(v.verdicts[key].detail)
				if v.verdicts[key].record == protocol.RecoveryRecordUnreachable {
					unread[repo.ID] = fmt.Errorf("%w: %w", errClusterRecoveryWait, unread[repo.ID])
				}
			}
		}
		return clusterRecoveryNotWaiting(vm, job.Plan.StorageIDs, unread)
	}
	// The job names every former host the operator confirmed; one missing from it was proven gone, and
	// that proof must still hold.
	if host := entry.vm.LastHostHostname; host != "" && !slices.Contains(job.PoweredOffHosts, host) && !v.sameMachine(entry.vm) {
		return fmt.Errorf("%w: Core has no recent report from the machine that last ran this VM", errClusterRecoveryWait)
	}
	_, locks, err := v.files(ctx, entry)
	if err != nil {
		return clusterRecoveryFilesError(err)
	}
	for _, check := range append(v.ownershipChecks(ctx, entry.vm), locks...) {
		if check.Status == "failed" {
			return errors.New(check.Detail)
		}
	}
	return nil
}

// clusterRecoveryNotWaiting says why the records no longer list a VM as waiting: a record of the
// job's storage that could not be read, by repository ID, may be the one that lists it. Every
// storage counts when the job selected none. One Core cannot reach now, such as that of a host that
// does not answer, may still list the VM, so it is waited for (errClusterRecoveryWait).
func clusterRecoveryNotWaiting(vm protocol.RecoveryJobVM, storageIDs []string, unread map[string]error) error {
	var found error
	for _, id := range slices.Sorted(maps.Keys(unread)) {
		if unread[id] != nil && (len(storageIDs) == 0 || slices.Contains(storageIDs, id)) && (found == nil || !errors.Is(found, errClusterRecoveryWait) && errors.Is(unread[id], errClusterRecoveryWait)) {
			found = fmt.Errorf("the recovery record on %s could not be read: %w", id, unread[id])
		}
	}
	if found != nil {
		return found
	}
	return errors.New("the recovery records no longer list " + vm.Name + " as waiting")
}

// clusterRecoveryImported reports whether the VM is in this cluster as a finished import: a stopped
// VM with its layout and no import fence, move or other work pending on it.
func clusterRecoveryImported(s *Store, vmID string) (clusterVMRecord, bool, error) {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return clusterVMRecord{}, false, err
	}
	record, ok := state.VMs[vmID]
	return record, ok && record.ClusterID == s.State.ClusterID && record.Layout != nil && record.PendingMigration == nil && !clusterStorageImportFenced(record, ""), nil
}

// clusterRecoveryImport imports one VM onto the host the job chose, through the storage import's
// own steps: its deterministic operation, its durable fence and its admission. A VM the master
// already holds as a finished import is done, so a resumed job never imports twice.
func clusterRecoveryImport(ctx context.Context, s *Store, job protocol.RecoveryJob, vm protocol.RecoveryJobVM) error {
	runtime := clusterStorageManifestRuntimeFor(s)
	runtime.work.Lock()
	defer runtime.work.Unlock()
	if _, done, err := clusterRecoveryImported(s, vm.VMID); err != nil || done {
		return err
	}
	repos, err := clusterStorageManifestRepositories(s)
	if err != nil {
		return err
	}
	// A master that just restarted holds no copy yet; reading brings them in, as every import does.
	outcomes := recordClusterStorageManifests(ctx, s, runtime, repos, nil)
	copies := runtime.copiesSnapshot()
	var listed *vmhost.SharedLVMManifestVM
	storageID := ""
	unread := map[string]error{}
	for _, repo := range repos {
		outcome := outcomes[clusterRecoveryKey(repo)]
		if outcome != nil && clusterRecoveryRecordStatus(nil, outcome) == clusterRecoveryRecordUnreadable && !errors.Is(outcome, errClusterStorageManifestUnrestored) {
			outcome = fmt.Errorf("%w: %w", errClusterRecoveryWait, outcome)
		}
		unread[repo.ID] = cmp.Or(unread[repo.ID], outcome)
		copied := copies[clusterRecoveryKey(repo)]
		if listed != nil || copied == nil {
			continue
		}
		if i := slices.IndexFunc(copied.VMs, func(entry vmhost.SharedLVMManifestVM) bool { return entry.Spec.ID == vm.VMID && entry.Pending }); i >= 0 {
			listed, storageID = &copied.VMs[i], repo.ID
		}
	}
	if listed == nil {
		return clusterRecoveryNotWaiting(vm, job.Plan.StorageIDs, unread)
	}
	run, err := newClusterStorageImport(s, runtime, repos)
	if err != nil {
		return err
	}
	run.request = protocol.StorageImportVMsRequest{StorageID: storageID, NetworkMap: job.Plan.NetworkMap, Placement: protocol.StorageImportManual,
		HostMap: map[string]string{vm.VMID: vm.HostID}, AllowUnrecordedVolumes: job.Plan.AllowUnrecordedVolumes, SnapshotSettlements: job.Plan.SnapshotSettlements}
	marks := run.importPending(ctx, &vmhost.SharedLVMManifest{VMs: []vmhost.SharedLVMManifestVM{*listed}})
	_ = recordClusterStorageManifests(ctx, s, runtime, repos, marks)
	if _, done, err := clusterRecoveryImported(s, vm.VMID); err != nil || done {
		return err
	}
	if reason := marks[vm.VMID].Error; reason != "" {
		return errors.New(reason)
	}
	return errors.New("the VM is still waiting for its storage or its networks")
}

// markClusterRecoveryStart records on the VM's own record, which replicates with the cluster's
// VMs, the recovery whose operator asked for it to be started; "" clears it.
func markClusterRecoveryStart(s *Store, vmID, jobID string) error {
	return changeClusterStorageImport(s, vmID, func(record clusterVMRecord, exists bool) (*clusterVMRecord, error) {
		if !exists {
			return nil, errors.New("the VM has no record in this cluster")
		}
		record.RecoveryStart = jobID
		return &record, nil
	})
}

func clusterRecoveryStartOperation(jobID, vmID string) string {
	sum := sha256.Sum256([]byte("cluster-recovery-start\x00" + jobID + "\x00" + vmID))
	return "recovery-start-" + hex.EncodeToString(sum[:12])
}

// clusterRecoveryStart asks the VM's owner to start it through its permitted start path, and
// reports whether the VM is running. It first looks: a start whose reply was lost, or one a
// promoted master repeats, finds the guest running and starts nothing twice.
func clusterRecoveryStart(ctx context.Context, s *Store, jobID, vmID string) (bool, error) {
	record, _, err := clusterRecoveryImported(s, vmID)
	if err != nil {
		return false, err
	}
	membership, err := Membership(s)
	if err != nil {
		return false, err
	}
	operationID := clusterRecoveryStartOperation(jobID, vmID)
	if record.State == "running" {
		return true, markClusterRecoveryStart(s, vmID, "")
	}
	if state, observeErr := clusterVMMigrateObserve(ctx, s, membership, record.HostID, operationID, vmID); observeErr == nil && state == "running" {
		return true, markClusterRecoveryStart(s, vmID, "")
	}
	if _, err = clusterVMMigrateCall(ctx, s, membership, record.HostID, clusterVMMigrateStep{Step: clusterRecoveryStepStart, OperationID: operationID, VMID: vmID}); err != nil {
		return false, errors.New(placementError(err))
	}
	return true, markClusterRecoveryStart(s, vmID, "")
}

// clusterRecoveryStepLocal is the owner's side of a recovery's start: the same permitted start path
// the host's autostart uses, which asks the master for its permit and starts nothing unless the
// master admits it.
func clusterRecoveryStepLocal(ctx context.Context, s *Store, step clusterVMMigrateStep, reply clusterVMMigrateReply) (clusterVMMigrateReply, error) {
	if step.Step != clusterRecoveryStepStart || !uuidLike(step.VMID) || !validClusterVMUpdateOperation(step.OperationID) {
		return reply, errors.New("invalid VM recovery step")
	}
	return reply, clusterRecoveryStartGuest(ctx, s, step.OperationID, step.VMID)
}

// continueClusterRecoveryStarts finishes the starts a recovery's operator asked for that no running
// job of this master owns: a promoted master finds the request on the VM's replicated record. A VM
// that keeps refusing is left stopped after a few attempts.
func continueClusterRecoveryStarts(ctx context.Context, s *Store, job *protocol.RecoveryJob) {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return
	}
	for _, id := range slices.Sorted(maps.Keys(state.VMs)) {
		record := state.VMs[id]
		if record.RecoveryStart == "" || ctx.Err() != nil || job != nil && job.ID == record.RecoveryStart && job.State == protocol.RecoveryJobRunning {
			continue
		}
		key := s.dir + "/" + id
		attempts := 0
		if n, ok := clusterRecoveryOrphanStarts.Load(key); ok {
			attempts = n.(int)
		}
		if started, _ := clusterRecoveryStart(ctx, s, record.RecoveryStart, id); started {
			clusterRecoveryOrphanStarts.Delete(key)
		} else if attempts+1 >= clusterRecoveryStartAttempts {
			_ = markClusterRecoveryStart(s, id, "")
			clusterRecoveryOrphanStarts.Delete(key)
		} else {
			clusterRecoveryOrphanStarts.Store(key, attempts+1)
		}
	}
}

// Ownership probes

// peerPortAnswers reports whether a host of that name accepts a connection on the cluster peer
// port, which a powered-off host cannot.
func peerPortAnswers(ctx context.Context, host string) (bool, error) {
	dialer := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(protocol.DefaultClusterPeerPort)))
	if err != nil {
		// A name Core cannot resolve says nothing about the host: only a refused or timed-out
		// connection to an address does.
		var dns *net.DNSError
		if errors.As(err, &dns) {
			return false, errors.New("the name does not resolve here")
		}
		return false, nil
	}
	_ = conn.Close()
	return true, nil
}

// qemuImageLocked reports whether another process, a running guest, holds the image open for
// writing: qemu-img refuses to open it without sharing, and says so.
func qemuImageLocked(ctx context.Context, image string) (bool, error) {
	type probe struct {
		locked bool
		err    error
	}
	done := make(chan probe, 1)
	// qemu-img on a share that stopped answering sits in uninterruptible I/O and cannot be killed,
	// so the wait is bounded here instead of on the process.
	go func() {
		output, err := exec.Command("qemu-img", "info", "--output=json", image).CombinedOutput()
		switch {
		case err == nil:
			done <- probe{}
		case strings.Contains(string(output), "Failed to get") && strings.Contains(string(output), "lock"):
			done <- probe{locked: true}
		default:
			done <- probe{err: errors.New(strings.TrimSpace(string(output)))}
		}
	}()
	select {
	case p := <-done:
		return p.locked, p.err
	case <-ctx.Done():
		return false, context.DeadlineExceeded
	case <-time.After(15 * time.Second):
		return false, context.DeadlineExceeded
	}
}

// pathExistsWithin reports whether the file exists, giving up on a share that does not answer.
func pathExistsWithin(ctx context.Context, file string) bool {
	found := make(chan bool, 1)
	go func() {
		_, err := os.Stat(file)
		found <- err == nil
	}()
	select {
	case ok := <-found:
		return ok
	case <-ctx.Done():
		return false
	case <-time.After(15 * time.Second):
		return false
	}
}

// recoveryFilesCheck checks, on its owner, the files a recorded VM needs on a local or ZFS
// repository (protocol.RecoveryFilesCheck): which of the paths are missing, and which of the
// disks a running guest holds open. Every path is root-relative and must lie in a VM's folder of
// the step's repository.
func recoveryFilesCheck(ctx context.Context, s *Store, step protocol.RecoveryRecordStep) (protocol.RecoveryFilesReply, error) {
	repo, _, err := recoveryStepRepository(s, step)
	if err != nil {
		return protocol.RecoveryFilesReply{}, err
	}
	resolve := func(relative string) (string, error) {
		id, rest, _ := strings.Cut(relative, "/")
		if id != repo.ID {
			return "", errRecoveryStepNotOwned
		}
		if path.Clean(rest) != rest || len(strings.Split(rest, "/")) < 4 || !strings.HasPrefix(rest, "nex/vms/") {
			return "", fmt.Errorf("%w: %s is not a file of a VM folder", errRecoveryStepInvalid, relative)
		}
		return filepath.Join(repo.Path, rest), nil
	}
	var reply protocol.RecoveryFilesReply
	for _, relative := range step.Paths {
		file, err := resolve(relative)
		if err != nil {
			return protocol.RecoveryFilesReply{}, err
		}
		if !clusterRecoveryPathExists(ctx, file) {
			reply.Missing = append(reply.Missing, relative)
		}
	}
	var disks []string
	for _, relative := range step.LockPaths {
		disk, err := resolve(relative)
		if err != nil {
			return protocol.RecoveryFilesReply{}, err
		}
		disks = append(disks, disk)
	}
	reply.Checks = clusterRecoveryDiskLocks(ctx, disks)
	return reply, nil
}

// clusterRecoveryFilesRefused is a files check that asking again cannot change: the record names
// no usable files, or the owner answered that the step is invalid or the repository is not its own.
type clusterRecoveryFilesRefused struct{ error }

// clusterRecoveryFilesError is how a failed files check ends a proof: a refusal fails the VM,
// while an owner that did not give a definite answer is asked again on the next pass.
func clusterRecoveryFilesError(err error) error {
	if errors.As(err, new(clusterRecoveryFilesRefused)) {
		return err
	}
	return fmt.Errorf("%w: %w", errClusterRecoveryWait, err)
}

// clusterRecoveryFiles looks for the files at paths and probes the disks for a running guest's
// lock, all named as the hosts they lie on name them: here, or, for a file on another host's
// local or ZFS repository among owned, through that host (protocol.RecoveryFilesCheck). It
// returns the base names of the missing files; an owner that cannot answer is an error, and one that
// refuses for good is clusterRecoveryFilesRefused.
func clusterRecoveryFiles(ctx context.Context, s *Store, owned []protocol.StorageRegistration, paths, disks []string) ([]string, []protocol.RecoveryCheck, error) {
	steps := map[int]*protocol.RecoveryRecordStep{}
	elsewhere := func(file string) (*protocol.RecoveryRecordStep, string) {
		for i, repo := range owned {
			if rest, ok := strings.CutPrefix(file, repo.Path+"/"); ok {
				if steps[i] == nil {
					steps[i] = &protocol.RecoveryRecordStep{Step: protocol.RecoveryFilesCheck, ClusterID: s.State.ClusterID, StorageID: repo.ID, Generation: repo.Generation}
				}
				return steps[i], repo.ID + "/" + rest
			}
		}
		return nil, ""
	}
	var missing, here []string
	for _, file := range paths {
		if step, relative := elsewhere(file); step != nil {
			step.Paths = append(step.Paths, relative)
		} else if !clusterRecoveryPathExists(ctx, file) {
			missing = append(missing, path.Base(file))
		}
	}
	for _, disk := range disks {
		if step, relative := elsewhere(disk); step != nil {
			step.LockPaths = append(step.LockPaths, relative)
		} else {
			here = append(here, disk)
		}
	}
	locks := clusterRecoveryDiskLocks(ctx, here)
	for _, i := range slices.Sorted(maps.Keys(steps)) {
		repo := owned[i]
		callCtx, cancel := context.WithTimeout(ctx, clusterRecoveryLeaseTimeout)
		raw, err := clusterRecoveryRecordCall(callCtx, s, repo.HostID, *steps[i])
		cancel()
		var reply protocol.RecoveryFilesReply
		if err == nil {
			err = json.Unmarshal(raw, &reply)
		}
		// A 409 is the master's view of the registration lagging its owner's, which the owner's next
		// inventory settles, so only these two answers are final.
		if refusal := (clusterRecoveryStepRefusal{}); errors.As(err, &refusal) && (refusal.status == http.StatusBadRequest || refusal.status == http.StatusNotFound) {
			return nil, nil, clusterRecoveryFilesRefused{errors.New("Host " + memberHostName(s, repo.HostID) + " refused to check the files of storage " + repo.Name + ": " + refusal.reason + ". Check that storage, or restore the VM from a backup.")}
		}
		if err != nil {
			return nil, nil, errors.New("Core could not check the files of storage " + repo.Name + " on host " + memberHostName(s, repo.HostID) + ", which it is attached to: " + clusterRecoveryProbeError(err))
		}
		for _, file := range reply.Missing {
			missing = append(missing, path.Base(file))
		}
		locks = append(locks, reply.Checks...)
	}
	return missing, locks, nil
}
