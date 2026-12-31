// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

const backupAuthorityMovedError = "the cluster master changed before this backup action finished, so its result is unknown; check the target before trying again"

// stageClusterBackupAuthorityActivationPages writes every backup store into a new tree.
// A signed root has no aggregate byte limit, so its pages are decoded one at a
// time; the caller makes the tree active only with the same atomic cluster-peer
// write that makes this host master. A crash before that write keeps the old
// complete tree active.
func stageClusterBackupAuthorityActivationPages(s *Store, manifest *protocol.ClusterBackupManifest, generation uint64) (string, func(), func(), error) {
	if manifest != nil && manifest.Valid() != nil || generation == 0 {
		return "", nil, nil, errors.New("replicated backup authority manifest is invalid")
	}
	digest := clusterBackupHash(nil) // A nil manifest is an empty authority.
	if manifest != nil {
		digest = manifest.SHA256
	}
	root := filepath.Join("backup/authority", fmt.Sprintf("%020d-%s", generation, digest))
	current, err := loadClusterPeer(s)
	if err != nil || current.BackupActiveRoot == root {
		return "", nil, nil, errors.New("replicated backup authority tree cannot be activated")
	}
	parent := filepath.Join(s.dir, "backup/authority")
	if err := os.MkdirAll(parent, 0700); err != nil {
		return "", nil, nil, err
	}
	// The peer commit syncs only cluster/, so make the authority folder's own entry durable first.
	if err := syncBackupDirectory(filepath.Dir(parent)); err != nil {
		return "", nil, nil, err
	}
	temporary, err := os.MkdirTemp(parent, ".stage-")
	if err != nil {
		return "", nil, nil, err
	}
	defer os.RemoveAll(temporary)
	if err := makeStateGroups(temporary); err != nil {
		return "", nil, nil, err
	}
	stage := &Store{dir: temporary, State: s.State} // Not *s: Store holds a lock.
	repos := clusterBackupRepositoriesState{Repositories: map[string]protocol.BackupRepository{}}
	policies := clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{}}
	snapshotPolicies := clusterSnapshotPoliciesState{Policies: map[string]protocol.SnapshotPolicy{}}
	var mutations []*backupRepositoryMutation
	release := func() {
		for _, mutation := range mutations {
			mutation.release()
		}
	}
	staged := false
	defer func() {
		if !staged {
			release()
		}
	}()
	visit := func(page *protocol.ClusterBackupAuthority) error {
		for _, repo := range page.Repositories {
			// Native units belong to the live host, not the temporary record tree.
			clusterBackupAuthorityMu.Lock()
			mutation, err := reserveBackupRepositoryMutation(s, repo.ID)
			clusterBackupAuthorityMu.Unlock()
			if err != nil {
				return err
			}
			mutations = append(mutations, mutation)
			// A repository this host cannot reach or read does not block promotion: the
			// record is adopted and its access is recorded failed for the operator.
			work, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			prepared, prepErr := prepareReplicaBackupRepository(work, s, repo, mutation)
			cancel()
			if prepErr != nil {
				repo.MountPath, repo.Access, repo.MemberAccess = "", protocol.StorageAccess{}, nil
				prepared = repo
				markBackupRepositoryUnreachable(&prepared)
			}
			repos.Repositories[repo.ID] = prepared
		}
		for _, policy := range page.Definitions {
			policies.Policies[policy.ID] = policy
		}
		for _, policy := range page.SnapshotPolicies {
			snapshotPolicies.Policies[policy.ID] = policy
		}
		for _, run := range page.History {
			if run.Status == "pending" {
				run.Status, run.Error, run.UpdatedAt = "needs_attention", backupAuthorityMovedError, time.Now().UTC()
				// A restore is taken up from its stage.
				if !restoreBackupCommand(run.Kind) && run.Kind != protocol.BackupKindAppRestoreReplace && run.Kind != protocol.BackupKindAppRestoreRecreate {
					run.Stage = "authority_transfer"
				}
			}
			if err := saveClusterBackupRun(stage, run); err != nil {
				return err
			}
		}
		for _, cleanup := range page.OrphanCleanups {
			if err := saveOrphanCleanup(stage, cleanup); err != nil {
				return err
			}
		}
		for _, receipt := range page.MetadataReceipts {
			if receipt.Status == "pending" {
				receipt.Status = "needs_attention"
				receipt.Error = backupAuthorityMovedError
				receipt.ObservedAt = time.Now().UTC()
			}
			if err := saveClusterBackupMetadataReceipt(stage, receipt); err != nil {
				return err
			}
		}
		for _, history := range page.SnapshotHistories {
			if err := writeClusterVMSnapshotHistory(stage, history); err != nil {
				return err
			}
		}
		for _, item := range page.SnapshotHistoryItems {
			if err := writeClusterVMSnapshotHistoryItem(stage, item); err != nil {
				return err
			}
		}
		return nil
	}
	if manifest != nil {
		// The visitor reserves repositories, resolves credentials and mounts native units from
		// each page, so the whole root is proven against its signed digest before any page is acted on.
		if err := verifyClusterBackupAuthorityPages(s, manifest); err != nil {
			return "", nil, nil, err
		}
		if err := walkClusterBackupAuthorityPages(s, manifest, visit); err != nil {
			return "", nil, nil, err
		}
	}
	// Keep this host's captures and completed restores that the master had not yet seen.
	// An outage restore may still have policies for the new master to apply.
	own, err := listClusterBackupRuns(s)
	if err != nil {
		return "", nil, nil, err
	}
	for _, run := range own {
		restored := restoreBackupCommand(run.Kind) && run.Status == "succeeded"
		if run.ClusterID != s.State.ClusterID || run.HostID != s.State.HostID || run.AppID != "" || !backupRunPublishes(run) && !restored {
			continue
		}
		if adopted, err := loadClusterBackupRun(stage, run.OperationID); err == nil && (backupRunSettled(adopted.Status) || hostBackupRunConflicts(adopted, run)) {
			continue
		}
		if err := saveClusterBackupRun(stage, run); err != nil {
			return "", nil, nil, err
		}
	}
	if err := saveClusterBackupRepositories(stage, repos); err != nil {
		return "", nil, nil, err
	}
	if err := saveClusterBackupPolicies(stage, policies); err != nil {
		return "", nil, nil, err
	}
	if err := saveClusterSnapshotPolicies(stage, snapshotPolicies); err != nil {
		return "", nil, nil, err
	}
	if err := syncClusterBackupTree(temporary); err != nil {
		return "", nil, nil, err
	}
	destination := filepath.Join(s.dir, root)
	if err := os.RemoveAll(destination); err != nil {
		return "", nil, nil, err
	}
	if err := os.Rename(temporary, destination); err != nil {
		return "", nil, nil, err
	}
	if err := syncClusterBackupDirectory(parent); err != nil {
		return "", nil, nil, err
	}
	staged = true
	return root, func() {
		// A peer write can report a late fsync error after its atomic rename.
		// Keep the tree whenever the durable peer record may already select it.
		state, err := loadClusterPeer(s)
		if err == nil && state.BackupActiveRoot != root {
			_ = os.RemoveAll(destination)
		}
	}, release, nil
}

// reconcileAdoptedBackupRuns settles backup runs a takeover left needs_attention that no
// journal on this master tracks, the runs a host the operator confirmed powered off reported
// unfinished, and application captures whose own journal entry here has ended. A valid
// published manifest settles the run as succeeded. With none, the run fails only when nothing
// can still be writing: its executor is a host the operator confirmed powered off, or, for an
// application capture, this host. A live member settles and reports its own VM captures, and
// nextPendingPeerBackup observes its application captures.
func reconcileAdoptedBackupRuns(ctx context.Context, s *Store) {
	if membership, err := Membership(s); err != nil || membership.MasterHostID != s.State.HostID {
		return
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return
	}
	poweredOff := clusterHostsPoweredOff(s)
	for _, run := range runs {
		if run.Status == "succeeded" && run.PendingPolicies != nil && restoreBackupCommand(run.Kind) {
			reconcileRestorePolicies(ctx, s, run)
			continue
		}
		if run.Status == "needs_attention" && run.AppID != "" && run.Kind != protocol.BackupKindAppRestoreReplace && run.Kind != protocol.BackupKindAppRestoreRecreate {
			// An application capture is settled from the repository once nothing can still write its
			// point: this host's own with no capture of it in progress here, or one on a host the
			// operator confirmed powered off. A live member's is observed by nextPendingPeerBackup.
			entry, journaled := s.State.Journal[run.OperationID]
			_, off := poweredOff[run.HostID]
			if run.HostID == s.State.HostID && (!journaled || entry.Status == "succeeded" || entry.Status == "failed") || run.HostID != s.State.HostID && off && !journaled {
				reconcileAppBackupNow(ctx, s, appBackupCommand(run), "", time.Now().UTC())
			}
			continue
		}
		_, off := poweredOff[run.HostID]
		if run.Status != "needs_attention" && (run.Status != "pending" || !off) || run.HostID == "" || run.HostID == s.State.HostID || run.VMID == "" ||
			run.Kind != protocol.BackupKindBackupNow && run.Kind != protocol.BackupKindScheduled && run.Kind != protocol.BackupKindPolicyRunNow {
			continue
		}
		if _, journaled := s.State.Journal[run.OperationID]; journaled {
			continue
		}
		cmd := protocol.Command{OperationID: run.OperationID, Kind: protocol.BackupKindBackupNow, VM: &protocol.VMCreateSpec{ID: run.VMID},
			Backup: &protocol.BackupNowRequest{RepositoryID: run.RepositoryID, Consistency: run.CaptureMode, PolicyID: run.PolicyID}}
		repo, err := GetClusterBackupRepository(s, run.RepositoryID)
		if err != nil {
			continue
		}
		backend, err := openBackupRepositoryStorage(s, repo)
		if err != nil {
			continue
		}
		if run.CaptureMode == "" {
			// A manual run records no capture mode, only the digest of the consistency that was
			// requested; settling either way must hash the same request or the run refuses it.
			matched := false
			for _, requested := range []string{"", protocol.BackupCaptureAuto, protocol.BackupCaptureStopped, protocol.BackupCaptureOnline, protocol.BackupCaptureQuiesced} {
				cmd.Backup.Consistency = requested
				if intent, err := backupIntentSHA256(cmd); err == nil && intent == run.IntentSHA256 {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		now := time.Now().UTC()
		if settlePublishedBackupNow(ctx, s, backend, repo, run, cmd, now) != nil {
			continue
		}
		if !off {
			continue
		}
		if backend.Abort(ctx, run.PointPath) != nil {
			continue
		}
		failBackupRun(s, cmd, now, "the host running this backup was confirmed powered off before it published a backup; start it again")
	}
}

// prepareReplicaBackupRepository mounts or connects, on this host, a repository registration from
// the master's replicated records. Its credential reached this host when it was registered or
// when the host joined.
func prepareReplicaBackupRepository(ctx context.Context, s *Store, repo protocol.BackupRepository, mutation *backupRepositoryMutation) (protocol.BackupRepository, error) {
	repo.MountPath, repo.Access, repo.MemberAccess = "", protocol.StorageAccess{}, nil
	if protocol.BackupKindHasCredential(repo.Kind) {
		if _, err := localBackupCredential(s, repo); err != nil {
			return protocol.BackupRepository{}, err
		}
	}
	return prepareBackupRepositoryForAdoption(ctx, s, repo, mutation)
}

func markBackupRepositoryUnreachable(repo *protocol.BackupRepository) {
	now := time.Now().UTC()
	reason := "the new cluster master could not reach or read this repository; check its network path and credentials from this host"
	repo.Health = protocol.BackupRepositoryHealth{Status: "offline", Error: reason, ObservedAt: now}
	repo.Access = protocol.StorageAccess{Status: "failed", Error: reason, ObservedAt: now}
}

func syncClusterBackupDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func syncClusterBackupTree(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return syncClusterBackupDirectory(path)
		}
		return nil
	})
}
