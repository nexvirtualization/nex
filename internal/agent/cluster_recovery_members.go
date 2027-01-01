// SPDX-License-Identifier: AGPL-3.0-only
package agent

// The guided recovery also covers a host of this cluster that stopped answering: its VMs are in the
// master's own records, not in a record of another cluster, so recovery relocates them with the move
// engine under the operator's powered-off confirmation (the same refusals, lease checks and durable
// move record as Move), inside the same job and followed by the same optional start. A VM on the
// silent host's own local or ZFS storage goes, in place, to the host that has imported that storage
// since. A cluster master that is itself lost cannot run any of this: a surviving member is
// promoted first, and the workflow continues on the new master.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// errClusterRecoveryWait is a stage that is not finished and not failed: the coordinator asks again.
var errClusterRecoveryWait = errors.New("the recovery step is still under way")

// clusterRecoveryMemberVM is a VM whose owner is a member of this cluster that does not answer.
type clusterRecoveryMemberVM struct {
	public protocol.RecoveryVM
	record clusterVMRecord
}

// memberVMs lists the VMs of members that do not answer over the cluster network. An unreachable
// host is unknown, never proven down: that is why the operator confirms it before anything moves.
func (v *clusterRecoveryView) memberVMs(ctx context.Context) map[string]clusterRecoveryMemberVM {
	if v.members != nil {
		return v.members
	}
	v.members = map[string]clusterRecoveryMemberVM{}
	// Each owner is probed once, together with the others, on a short context of its own: a firewalled
	// host makes the connection wait, and the lease reads that follow need time left.
	owned := map[string]string{} // owner -> one of its VMs, the probe's subject
	for id, record := range v.state.VMs {
		member, ok := clusterMemberByID(v.run.membership, record.HostID)
		if !ok || record.HostID == v.s.State.HostID || member.Status == "ejected" || record.ClusterID != v.s.State.ClusterID || record.PendingMigration != nil {
			continue
		}
		if known, seen := owned[record.HostID]; !seen || id < known {
			owned[record.HostID] = id
		}
	}
	silent := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for host, id := range owned {
		wg.Add(1)
		go func() {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, clusterRecoveryProbeTimeout)
			defer cancel()
			_, err := clusterVMMigrateObserve(probeCtx, v.s, v.run.membership, host, "recovery-probe", id)
			mu.Lock()
			silent[host] = errors.Is(err, errClusterVMMigrateUnreachable)
			mu.Unlock()
		}()
	}
	wg.Wait()
	for id, record := range v.state.VMs {
		if !silent[record.HostID] || record.PendingMigration != nil || record.ClusterID != v.s.State.ClusterID {
			continue
		}
		var storage []string
		for _, disk := range record.Spec.Disks {
			if !slices.Contains(storage, disk.StorageID) {
				storage = append(storage, disk.StorageID)
			}
		}
		slices.Sort(storage)
		host := v.hostName(record.HostID)
		v.members[id] = clusterRecoveryMemberVM{record: record, public: protocol.RecoveryVM{VMID: id, Name: record.Spec.Name, FormerHost: host, StorageIDs: storage,
			Status: protocol.RecoveryVMReady, OwnerHostID: record.HostID,
			NextAction: "The host " + host + " does not answer. Power it off, then recover the VM onto another host of this cluster."}}
	}
	return v.members
}

// planMember checks one such VM: its owner still silent, a target host, the move engine's own
// refusals for a relocation with the owner confirmed powered off, and the owner's storage leases.
// A VM on its owner's own local or ZFS storage can go only to a host that has imported that
// storage, the same filesystem or pool.
func (v *clusterRecoveryView) planMember(ctx context.Context, out *clusterRecoveryPlanned, choice protocol.RecoveryVMChoice, m clusterRecoveryMemberVM) {
	out.pending, out.former, out.owner = true, m.public.FormerHost, m.record.HostID
	out.public.Name = m.public.Name
	out.public.Checks = append(out.public.Checks, recoveryCheck("Original host", true, "The host "+m.public.FormerHost+" does not answer over the cluster network."))
	applied, checks := vmhost.NewManaged(filepath.Join(v.s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		out.public.Checks = append(out.public.Checks, recoveryCheck("Host", false, "The master's storage observation is unavailable; try again."))
		return
	}
	storage := clusterVMInventoryStorage(applied, v.state)
	onOwnStorage := slices.ContainsFunc(m.record.Spec.Disks, func(disk protocol.VMDisk) bool {
		return slices.ContainsFunc(storage, func(repo protocol.StorageRegistration) bool {
			return repo.ID == disk.StorageID && repo.HostID == m.record.HostID && clusterRecoveryHostRepository(repo)
		})
	})
	var candidates []string
	for _, member := range v.run.membership.Members {
		if member.HostID != m.record.HostID && member.Status == "ready" && member.Generation == v.run.membership.Generation && !member.Maintenance && (member.PeerOrigin != "" || member.HostID == v.s.State.HostID) &&
			(!onOwnStorage || clusterVMMigrationRefusal(m.record, v.run.membership, storage, member.HostID, true) == nil) {
			candidates = append(candidates, member.HostID)
		}
	}
	candidates = v.run.spread(candidates)
	for _, id := range candidates {
		out.public.HostChoices = append(out.public.HostChoices, protocol.RecoveryChoice{ID: id, Name: v.hostName(id)})
	}
	refusal := func(host string) error {
		if err := clusterVMMigrationRefusal(m.record, v.run.membership, storage, host, true); err != nil {
			return err
		}
		return sharedNetworkAdmission(v.s, v.run.membership, host, protocol.VMCreateSpec{}, m.record.Spec)
	}
	target := choice.HostID
	if target == "" && len(candidates) != 0 {
		// With no host that can take the VM, the first one says why.
		target = candidates[max(0, slices.IndexFunc(candidates, func(host string) bool { return refusal(host) == nil }))]
	}
	switch {
	case onOwnStorage && len(candidates) == 0:
		out.public.Checks = append(out.public.Checks, recoveryCheck("Host", false, "This VM's disks are on storage only host "+m.public.FormerHost+" could read. Import that storage, with Import existing data, on the host its disks are in now, then check again."))
		return
	case !slices.Contains(candidates, target):
		out.public.Checks = append(out.public.Checks, recoveryCheck("Host", false, "No ready host of this cluster, out of maintenance, can take this VM."))
		return
	}
	if err := refusal(target); err != nil {
		out.public.Checks = append(out.public.Checks, recoveryCheck("Host", false, placementError(err)))
		return
	}
	if err := clusterRecoveryLeaseRefusal(ctx, v.s, v.run.membership, m.record, m.record.HostID); err != nil {
		out.public.Checks = append(out.public.Checks, recoveryCheck("Original host", false, placementError(err)))
		return
	}
	// Storage without a lease (SMB, NFS without one, local and ZFS) is re-homed in place: the proof
	// that no guest still writes it is the operator's confirmation plus a lock probe of its disk files.
	locks, err := clusterRecoveryMemberLocks(ctx, v.s, storage, m.record, target)
	if err != nil {
		out.public.Checks = append(out.public.Checks, recoveryCheck("Disk locks", false, placementError(err)))
		return
	}
	out.public.Checks = append(out.public.Checks, locks...)
	out.public.HostID, out.public.HostName = target, v.hostName(target)
	out.public.Checks = append(out.public.Checks, recoveryCheck("Host", true, "The host "+out.public.HostName+" can take this VM."))
}

// clusterRecoveryProveVM makes the ownership proof of one job VM again before it is recorded.
func clusterRecoveryProveVM(ctx context.Context, s *Store, job protocol.RecoveryJob, vm protocol.RecoveryJobVM) error {
	if vm.OwnerHostID == "" {
		return clusterRecoveryProve(ctx, s, job, vm)
	}
	membership, err := Membership(s)
	if err != nil {
		return err
	}
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return err
	}
	record, ok := state.VMs[vm.VMID]
	if !ok {
		return errors.New("the VM has no record in this cluster")
	}
	if record.HostID == vm.HostID {
		return nil // Already relocated; the dead owner releases its copy when it returns.
	}
	probeCtx, cancel := context.WithTimeout(ctx, clusterRecoveryProbeTimeout)
	defer cancel()
	if _, err = clusterVMMigrateObserve(probeCtx, s, membership, vm.OwnerHostID, "recovery-probe", vm.VMID); !errors.Is(err, errClusterVMMigrateUnreachable) {
		return errors.New("the host " + vm.OwnerHostID + " answers over the cluster network, so it is not powered off. Power it off, then check again.")
	}
	if err := clusterRecoveryLeaseRefusal(ctx, s, membership, record, vm.OwnerHostID); err != nil {
		if errors.Is(err, errClusterLeaseWaiting) {
			return fmt.Errorf("%w: %w", errClusterRecoveryWait, err)
		}
		return err
	}
	storage, checks := vmhost.NewManaged(filepath.Join(s.dir, vmhost.JournalDir)).AppliedStorage()
	if !managedVMChecksReady(checks) {
		return fmt.Errorf("%w: the master's storage observation is unavailable", errClusterRecoveryWait)
	}
	locks, err := clusterRecoveryMemberLocks(ctx, s, clusterVMInventoryStorage(storage, state), record, vm.HostID)
	if err != nil {
		return clusterRecoveryFilesError(err)
	}
	for _, check := range locks {
		if check.Status == "failed" {
			return errors.New(check.Detail)
		}
	}
	return nil
}

// clusterRecoveryMemberLocks probes record's file disks for a running guest's lock: a share's here,
// and those on a local or ZFS repository of target, which holds its owner's storage now, there.
func clusterRecoveryMemberLocks(ctx context.Context, s *Store, storage []protocol.StorageRegistration, record clusterVMRecord, target string) ([]protocol.RecoveryCheck, error) {
	if record.Layout == nil {
		return nil, nil
	}
	owned := slices.DeleteFunc(slices.Clone(storage), func(repo protocol.StorageRegistration) bool {
		return repo.HostID != target || !clusterRecoveryOwnedElsewhere(s, repo)
	})
	_, locks, err := clusterRecoveryFiles(ctx, s, owned, nil, record.Layout.Disks)
	return locks, err
}

// clusterRecoveryTake brings the VM under this cluster's control on its chosen host: an import from
// a record, which ends once the VM's new recovery record is saved, or a relocation for a VM of an
// unreachable member.
func clusterRecoveryTake(ctx context.Context, s *Store, job protocol.RecoveryJob, vm protocol.RecoveryJobVM) error {
	if vm.OwnerHostID == "" {
		if err := clusterRecoveryImport(ctx, s, job, vm); err != nil {
			return err
		}
		if err := confirmClusterStorageManifest(ctx, s, vm.VMID, false); err != nil && !errors.Is(err, errClusterStorageManifestNotApplicable) {
			return fmt.Errorf("%w: the VM's recovery record is not saved yet: %w", errClusterRecoveryWait, err)
		}
		return nil
	}
	return clusterRecoveryRelocate(ctx, s, job, vm)
}

func clusterRecoveryMoveOperation(jobID, vmID string) string {
	sum := sha256.Sum256([]byte("cluster-recovery-move\x00" + jobID + "\x00" + vmID))
	return "recovery-move-" + hex.EncodeToString(sum[:12])
}

// clusterRecoveryRelocate drives the move of one VM with the owner confirmed powered off. The
// operation is deterministic, so the same call resumes the durable move record and a finished move
// is recognised by its receipt; a move still under way answers errClusterRecoveryWait.
func clusterRecoveryRelocate(ctx context.Context, s *Store, job protocol.RecoveryJob, vm protocol.RecoveryJobVM) error {
	operationID := clusterRecoveryMoveOperation(job.ID, vm.VMID)
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return err
	}
	record := state.VMs[vm.VMID]
	if record.HostID == vm.HostID && record.LastMigration != nil &&
		record.LastMigration.OperationID == operationID && record.LastMigration.Status == "succeeded" {
		return nil
	}
	if record.PendingMigration == nil {
		membership, err := Membership(s)
		if err != nil {
			return err
		}
		// After a restart of this master its hosts report their networks again within seconds. One that
		// died meanwhile never will, so its move is refused below.
		since, silent := clusterMemberSilentSince(s, vm.HostID)
		gone := silent && time.Since(since) >= clusterReplicaUnreachableGrace
		if err = sharedNetworkAdmission(s, membership, vm.HostID, protocol.VMCreateSpec{}, record.Spec); err != nil && !gone && !errors.Is(err, errClusterVMMigrationTargetRefused) {
			return fmt.Errorf("%w: %w", errClusterRecoveryWait, err)
		}
	}
	result := ExecuteClusterVMMigrate(ctx, s, protocol.Command{OperationID: operationID, Kind: "cluster-migrate", Cluster: &protocol.ClusterCommand{
		RequestID: operationID, Action: "migrate", Membership: protocol.ClusterMembership{MasterHostID: s.State.HostID},
		Migrate: &protocol.ClusterVMMigrateRequest{VMID: vm.VMID, TargetHostID: vm.HostID, SourcePoweredOff: true}}}, func(protocol.Result) {})
	switch result.Status {
	case "succeeded":
		return nil
	case "failed":
		return errors.New(strings.TrimSpace(result.Error))
	}
	return fmt.Errorf("%w: %s", errClusterRecoveryWait, cmp.Or(strings.TrimSpace(result.Error), "the move is not finished"))
}

// backupPointBelongsToVM reports whether a backup point taken in clusterID is one of the VM's own:
// taken in this cluster, or in the cluster the VM was recovered from, which kept its VM ID.
func backupPointBelongsToVM(s *Store, vmID, clusterID string) bool {
	if clusterID == s.State.ClusterID {
		return true
	}
	records, _, available, err := localClusterVMRecords(s)
	return err == nil && available && clusterID != "" && records[vmID].SourceClusterID == clusterID
}
