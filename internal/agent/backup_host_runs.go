// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"cmp"
	"context"
	"errors"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Each host captures its own VMs whether or not the master is reachable, so its run store holds
// runs the master has not seen. The host reports them with its VM inventory and the master
// records them into the cluster's history, which replicates back and ends the report.

// maxReportedBackupRuns bounds one inventory post; later posts carry the rest once the replica
// shows the first ones.
const maxReportedBackupRuns = 64

// hostBackupRun reports a VM run that host recorded in the cluster: a capture it executed, a slot
// of its VM that it recorded missed, skipped or failed without one, or a restore it ran.
func hostBackupRun(run protocol.BackupRun, clusterID, hostID string) bool {
	return run.ClusterID == clusterID && run.HostID == hostID && run.AppID == "" &&
		(run.VMID != "" && (backupRunPublishes(run) || run.Kind == protocol.BackupKindRestoreReplace ||
			run.Kind == protocol.BackupKindScheduled && backupRunSettled(run.Status)) ||
			run.Kind == protocol.BackupKindRestoreNew && run.NewVMID != "")
}

// An unconfirmed restore can lose the original ID to a peer. Once writing starts,
// its ID is fixed, including on later inventory reports.
func restoreIDConflict(previous, next protocol.BackupRun) bool {
	if previous.NewVMID == next.NewVMID {
		return false
	}
	if previous.Kind != protocol.BackupKindRestoreNew || next.Kind != previous.Kind || restoreConfirmed(previous) || previous.IntentSHA256 != next.IntentSHA256 {
		return true
	}
	return next.NewVMID != restoreCopyID(next.OperationID) && !(previous.PointPath == "" && next.PointPath != "" && next.NewVMID == next.SourceVMID)
}

// hostBackupRunConflicts reports a run the master's history already gives another host, VM,
// repository or point, which the master never takes from a report.
func hostBackupRunConflicts(recorded, run protocol.BackupRun) bool {
	return recorded.HostID != "" && recorded.HostID != run.HostID || recorded.VMID != run.VMID || restoreIDConflict(recorded, run) ||
		recorded.RepositoryID != run.RepositoryID || recorded.PointPath != "" && recorded.PointPath != run.PointPath
}

func backupRunSettled(status string) bool { return status != "pending" && status != "needs_attention" }

// unreportedBackupRuns are the VM backup runs this member recorded that its verified replica of
// the master's history does not show in the same status, newest first, so a run the master
// refuses never holds back a later one.
func unreportedBackupRuns(s *Store, membership protocol.ClusterMembership) []protocol.BackupRun {
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return nil
	}
	runs = slices.DeleteFunc(runs, func(run protocol.BackupRun) bool { return !hostBackupRun(run, membership.ClusterID, s.State.HostID) })
	if len(runs) == 0 {
		return nil
	}
	recorded, repos, err := replicaBackupHistory(s, membership)
	if err != nil {
		repos = nil // Every run whose page was not read is reported again.
	}
	runs = slices.DeleteFunc(runs, func(run protocol.BackupRun) bool { return !backupRunUnreported(run, recorded, repos) })
	return runs[:min(len(runs), maxReportedBackupRuns)]
}

// backupRunUnreported reports a run of this member that recorded, its replica of the master's
// history, does not show in the same status, or for a restore as new the same stage, which also
// changes its admitted VM. A run the master holds settled is not reported again: the master never
// changes a settled outcome. Nor is one the master would refuse: a run its history gives to another
// host, VM or point, or one in a repository it no longer holds (repos, nil when unknown).
func backupRunUnreported(run protocol.BackupRun, recorded map[string]protocol.BackupRun, repos map[string]bool) bool {
	held, ok := recorded[run.OperationID]
	same := held.Status == run.Status && (!restoreBackupCommand(run.Kind) || held.Stage == run.Stage && held.NewVMID == run.NewVMID)
	return !(ok && (same || backupRunSettled(held.Status) || hostBackupRunConflicts(held, run)) ||
		repos != nil && !repos[run.RepositoryID])
}

// replicaBackupHistory reads the runs, by operation ID, and the repository IDs of this member's
// verified replica of the master's backup records. repos is nil when it holds no replica for
// this membership. A page it cannot read is an error, with what was read so far.
func replicaBackupHistory(s *Store, membership protocol.ClusterMembership) (recorded map[string]protocol.BackupRun, repos map[string]bool, err error) {
	recorded, repos = map[string]protocol.BackupRun{}, map[string]bool{}
	found, err := walkReplicaBackupAuthority(s, membership, func(page *protocol.ClusterBackupAuthority) error {
		for _, run := range page.History {
			recorded[run.OperationID] = run
		}
		for _, repo := range page.Repositories {
			repos[repo.ID] = true
		}
		return nil
	})
	if !found {
		repos = nil
	}
	return recorded, repos, err
}

// walkReplicaBackupAuthority visits each page of this member's verified replica of the master's
// backup records, and reports false when it holds none for this membership. The walk checks
// each page it reads, so the replica's pages are not verified twice.
func walkReplicaBackupAuthority(s *Store, membership protocol.ClusterMembership, visit func(*protocol.ClusterBackupAuthority) error) (bool, error) {
	replica, err := loadClusterReplicaUnchecked(s)
	if err != nil || replica == nil || !replica.Verified || replica.Replica.BackupManifest == nil || replica.Replica.MemberHostID != s.State.HostID ||
		replica.Replica.Membership.ClusterID != membership.ClusterID || replica.Replica.Membership.MasterHostID != membership.MasterHostID {
		return false, nil
	}
	return true, walkClusterBackupAuthorityPages(s, replica.Replica.BackupManifest, visit)
}

// clusterBackupHistory is the cluster's backup history as this host knows it, newest first: the
// master's run store on the master. On a member it is its verified replica of that history with
// the runs it would report (unreportedBackupRuns, uncapped) laid over it, so the master's settled
// record wins and the member's newer status of its own run wins over a pending one; with no
// replica, its own runs alone, and complete is false.
func clusterBackupHistory(s *Store) (history []protocol.BackupRun, complete bool, err error) {
	membership, err := Membership(s)
	if err != nil {
		return nil, false, err
	}
	// The lock covers only the reads; a slow reader never holds it.
	clusterBackupAuthorityMu.Lock()
	runs, err := listClusterBackupRuns(s)
	clusterBackupAuthorityMu.Unlock()
	if err != nil || membership.MasterHostID == s.State.HostID {
		return runs, err == nil, err
	}
	recorded, repos, err := replicaBackupHistory(s, membership)
	if err != nil || repos == nil {
		return runs, false, err
	}
	for _, run := range runs {
		if hostBackupRun(run, membership.ClusterID, s.State.HostID) && backupRunUnreported(run, recorded, repos) {
			recorded[run.OperationID] = run
		}
	}
	history = slices.Collect(maps.Values(recorded))
	slices.SortFunc(history, func(x, y protocol.BackupRun) int {
		return cmp.Or(y.CreatedAt.Compare(x.CreatedAt), strings.Compare(x.OperationID, y.OperationID))
	})
	return history, true, nil
}

// masterCatchUpWait bounds how long a master that just started waits for its members' VM
// inventories, which each member sends every defaultsInterval, before it answers the backup
// pages without them.
var masterCatchUpWait = 2 * defaultsInterval

// clusterMasterCatchingUp lets members answer for up to masterCatchUpWait after restart
// because the master may lack runs and snapshot changes from the outage. Wait for ready
// members' inventories unless they're behind, confirmed powered off or silent.
func clusterMasterCatchingUp(s *Store) bool {
	runner, running := storeRunners.Load(s.dir)
	if !running || time.Since(runner.(*storeRunnerRegistration).started) >= masterCatchUpWait {
		return false
	}
	reg := runner.(*storeRunnerRegistration)
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID != s.State.HostID {
		return false
	}
	var poweredOff map[string]time.Time
	for _, member := range membership.Members {
		if _, heard := reg.inventories.Load(member.HostID); heard || member.HostID == s.State.HostID || !clusterMemberAcknowledges(member) {
			continue
		}
		if poweredOff == nil {
			poweredOff = clusterHostsPoweredOff(s)
		}
		if _, silent := clusterMemberSilentSince(s, member.HostID); !silent && clusterAuthorityReplicaAckRequired(member, poweredOff, true) {
			return true
		}
	}
	return false
}

// noteMemberInventory records that this master's Core has recorded a host's VM inventory.
func noteMemberInventory(s *Store, hostID string) {
	if runner, running := storeRunners.Load(s.dir); running {
		runner.(*storeRunnerRegistration).inventories.Store(hostID, true)
	}
}

// hostBackupProgress is the live progress of the VM backup runs this member is executing. It
// reads only the runs this process tracks, not the whole run store, on every probe tick.
func hostBackupProgress(s *Store, membership protocol.ClusterMembership) []protocol.BackupProgress {
	var runs []protocol.BackupRun
	backupProgressSources.Range(func(key, value any) bool {
		if value.(*backupProgressSource).received.IsZero() {
			run, err := loadClusterBackupRun(s, key.(string))
			if err == nil && run.Status == "pending" && hostBackupRun(run, membership.ClusterID, s.State.HostID) {
				runs = append(runs, run)
			}
		}
		return true
	})
	return backupRunPageProgress(runs)
}

// ReportClusterBackupProgress sends the master the live progress of this member's VM backups.
// It runs on every probe tick and sends nothing while no backup is moving, so the master's run
// page follows a member's backup about as closely as its own.
func ReportClusterBackupProgress(ctx context.Context, s *Store) error {
	membership, err := Membership(s)
	if err != nil || membership.MasterHostID == s.State.HostID {
		return err
	}
	progress := hostBackupProgress(s, membership)
	if len(progress) == 0 {
		return nil
	}
	return postClusterAdvertise(ctx, s, map[string]any{"backup_progress": progress})
}

// relayHostBackupProgress shows on the master's run page the progress a member sent, for the
// pending runs that member executes. A run the member reported settled with its inventory
// leaves the page at once; a sample with no newer one ages like any relayed sample.
func relayHostBackupProgress(s *Store, hostID string, runs []protocol.BackupRun, samples []protocol.BackupProgress) {
	for _, run := range runs {
		if current, ok := backupProgressSources.Load(run.OperationID); ok && backupRunSettled(run.Status) && !current.(*backupProgressSource).received.IsZero() {
			backupProgressSources.CompareAndDelete(run.OperationID, current)
		}
	}
	for _, sample := range samples[:min(len(samples), protocol.MaxBackupRunPageProgress)] {
		run, err := loadClusterBackupRun(s, sample.OperationID)
		current, found := backupProgressSources.Load(sample.OperationID)
		if err != nil || !hostBackupRun(run, run.ClusterID, hostID) || run.Status != "pending" || sample.Valid() != nil ||
			sample.CancelHostID != "" && sample.CancelHostID != hostID ||
			found && current.(*backupProgressSource).received.IsZero() {
			continue
		}
		keepRelayedBackupProgress(current, sample)
	}
}

// recordHostBackupRuns saves the VM runs a ready member reported from its own run store
// into the master's history. It takes only runs that member recorded, in a repository the cluster
// still holds, and never replaces a settled record. Pending runs are saved too, so retention and
// deletes leave their points alone. A run it could not save is reported again with the next
// inventory. Newly succeeded runs have their points listed and, while their job exists, queue
// their retention.
func recordHostBackupRuns(s *Store, membership protocol.ClusterMembership, hostID string, runs []protocol.BackupRun) {
	if len(runs) == 0 {
		return
	}
	var succeeded []protocol.BackupRun
	func() {
		clusterBackupAuthorityMu.Lock()
		defer clusterBackupAuthorityMu.Unlock()
		if masterBackupCluster(s, membership.ClusterID) != nil || requireClusterAuthorityWritable(s) != nil {
			return
		}
		policies, err := loadClusterBackupPolicies(s)
		if err != nil {
			return
		}
		// Oldest first, so the newest of a job's succeeded runs sets its retention.
		for _, run := range slices.Backward(runs[:min(len(runs), maxReportedBackupRuns)]) {
			if !hostBackupRun(run, membership.ClusterID, hostID) || run.Valid() != nil {
				continue
			}
			if _, err := GetClusterBackupRepository(s, run.RepositoryID); err != nil {
				continue
			}
			existing, err := loadClusterBackupRun(s, run.OperationID)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err == nil && (backupRunSettled(existing.Status) || hostBackupRunConflicts(existing, run)) {
				continue
			}
			// A delayed inventory must not release a restore's confirmed name, addresses or bridges.
			if err == nil && restoreBackupCommand(existing.Kind) && restoreConfirmed(existing) && !backupRunSettled(run.Status) && !restoreConfirmed(run) {
				continue
			}
			if err := saveClusterBackupRun(s, run); err != nil {
				log.Printf("backup run %s reported by host %s was not recorded: %v", run.OperationID, hostID, err)
				continue
			}
			if run.Status == "succeeded" {
				if policy, kept := policies.Policies[run.PolicyID]; !kept {
					// A job deleted before the master saw this run prunes no more of its points.
					run.Retention = nil
				} else if run.Retention != nil {
					// A member may have run an older copy of the job; it prunes by the job as it is now.
					retention := policy.EffectiveRetention(run.VMID)
					run.Retention = &retention
				}
				succeeded = append(succeeded, run)
			}
		}
	}()
	if len(succeeded) == 0 {
		return
	}
	backupRetentionDue.Lock()
	for _, run := range succeeded {
		if run.Retention == nil {
			continue
		}
		if backupRetentionDue.runs[s.dir] == nil {
			backupRetentionDue.runs[s.dir] = map[string]protocol.BackupRun{}
		}
		backupRetentionDue.runs[s.dir][run.RepositoryID+"/"+backupRunSourceKey(run)+"/"+run.PolicyID] = run
	}
	backupRetentionDue.Unlock()
	if kick, ok := backupRetentionKicks.Load(s.dir); ok {
		select {
		case kick.(chan struct{}) <- struct{}{}:
		default:
		}
	}
	// Listing a point here, rather than in the next health pass, keeps the catalogue as prompt for
	// a member's backups as for the master's own. Reading the repository never holds the report.
	go listReportedBackupPoints(s, succeeded)
}

// listReportedBackupPoints lists the points of a member's succeeded backup runs by reading each
// one from the repository. A point it cannot read, that does not match its run, or of a repository
// not listed yet is left to the health pass, which it asks for.
func listReportedBackupPoints(s *Store, runs []protocol.BackupRun) {
	ctx, cancel := context.WithTimeout(context.Background(), backupStatusStatLimit)
	defer cancel()
	ctx, release, err := vmhost.WithBondStorageConsumer(ctx, s.dir)
	if err != nil {
		requestBackupHealthPass(s)
		return
	}
	defer release()
	for _, run := range runs {
		if !backupRunPublishes(run) {
			continue
		}
		point, err := statBackupPoint(ctx, s, run.RepositoryID, run.PointPath)
		_, listed := readBackupListing(s, run.RepositoryID)
		if err != nil || !listed || point.ID != run.RecoveryPointID || point.ManifestSHA256 != run.ManifestSHA256 ||
			point.ClusterID != run.ClusterID || point.SourceKey() != backupRunSourceKey(run) {
			requestBackupHealthPass(s)
			continue
		}
		addListedPoint(s, point)
	}
}
