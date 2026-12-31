// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

const clusterBackupPoliciesFile = "backup/policies.json"

var ErrBackupPolicyNotFound = errors.New("backup policy not found")

type clusterBackupPoliciesState struct {
	Policies map[string]protocol.BackupPolicy `json:"policies"`
}

func clusterBackupPoliciesPath(s *Store) string {
	return filepath.Join(clusterBackupStoreDir(s), clusterBackupPoliciesFile)
}

func loadClusterBackupPolicies(s *Store) (clusterBackupPoliciesState, error) {
	state := clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{}}
	b, err := os.ReadFile(clusterBackupPoliciesPath(s))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(b, &state); err != nil {
		return clusterBackupPoliciesState{}, err
	}
	if state.Policies == nil {
		state.Policies = map[string]protocol.BackupPolicy{}
	}
	return state, nil
}

func saveClusterBackupPolicies(s *Store, state clusterBackupPoliciesState) error {
	if state.Policies == nil {
		state.Policies = map[string]protocol.BackupPolicy{}
	}
	if err := checkClusterBackupAuthorityCapacity(s, func(auth *protocol.ClusterBackupAuthority) {
		auth.Definitions = auth.Definitions[:0]
		for _, policy := range state.Policies {
			auth.Definitions = append(auth.Definitions, policy)
		}
	}); err != nil {
		return err
	}
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterBackupPoliciesPath(s), b, 0600)
}

// notBackupMasterError is ErrBackupUnavailable for callers, worded for an operator whose request
// reached the old master while the cluster master changed.
type notBackupMasterError struct{}

func (notBackupMasterError) Error() string {
	return "this host is not the cluster master; try again once the cluster master change finishes"
}

func (notBackupMasterError) Is(target error) bool { return target == ErrBackupUnavailable }

func masterBackupCluster(s *Store, clusterID string) error {
	clusterPeerMu.Lock()
	peer, err := loadClusterPeer(s)
	clusterPeerMu.Unlock()
	if err != nil || peer.Membership.Valid() != nil {
		return ErrBackupUnavailable
	}
	membership := peer.Membership
	// A master that handed its authority to another host is no longer the master, even while its
	// membership does not say so yet.
	if membership.MasterHostID != s.State.HostID || peer.Transfer != nil && peer.Transfer.HandedOff {
		return notBackupMasterError{}
	}
	if clusterID != "" && membership.ClusterID != clusterID {
		return ErrBackupUnavailable
	}
	return nil
}

// UpsertClusterBackupPolicy creates or updates a durable policy/schedule on the master.
func UpsertClusterBackupPolicy(s *Store, policy protocol.BackupPolicy) (protocol.BackupPolicy, error) {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if policy.ClusterID == "" {
		policy.ClusterID = s.State.ClusterID
	}
	if policy.Revision == 0 {
		policy.Revision = 1
	}
	if err := policy.Valid(); err != nil || policy.ClusterID == "" {
		return protocol.BackupPolicy{}, ErrBackupInvalid
	}
	if err := masterBackupCluster(s, policy.ClusterID); err != nil {
		return protocol.BackupPolicy{}, err
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return protocol.BackupPolicy{}, err
	}
	repo, err := GetClusterBackupRepository(s, policy.RepositoryID)
	if err != nil {
		return protocol.BackupPolicy{}, err
	}
	// A Drive chain is never merged, only replaced by a monthly full. More than 64 backups in one make a
	// restore need space for extra copies of the disks.
	if repo.Kind == protocol.BackupRepoKindGDrive && policy.Rule.Frequency == protocol.BackupScheduleHourly && policy.Rule.EveryHours < 12 {
		return protocol.BackupPolicy{}, backupRefusal("Google Drive backups can run at most twice a day.")
	}
	// A forget in progress has already counted the repository's jobs; a new one would
	// point at a repository that is about to be gone.
	if backupRepositoryRemoving(s, policy.RepositoryID) {
		return protocol.BackupPolicy{}, ErrBackupConflict
	}
	membership, err := Membership(s)
	if err != nil {
		return protocol.BackupPolicy{}, ErrBackupUnavailable
	}
	for _, vmID := range policy.VMIDs {
		vm, err := lookupClusterVMSpec(s, vmID)
		if err != nil || vm.ID != vmID || vm.ClusterID != policy.ClusterID {
			return protocol.BackupPolicy{}, ErrBackupInvalid
		}
		member, ok := clusterMemberByID(membership, vm.HostID)
		if !ok || member.Status != "ready" {
			return protocol.BackupPolicy{}, ErrBackupInvalid
		}
	}
	apps := copyClusterApps(membership.Apps)
	policy.Apps = slices.Clone(policy.Apps)
	for i, target := range policy.Apps {
		// An application being removed is no longer in Applications.
		app, ok := apps.Application(target.AppID)
		if !ok {
			return protocol.BackupPolicy{}, ErrBackupInvalid
		}
		policy.Apps[i].Folders = appBackupFolders(app, target.Folders)
	}
	state, err := loadClusterBackupPolicies(s)
	if err != nil {
		return protocol.BackupPolicy{}, err
	}
	now := time.Now().UTC()
	// Only a run request sets the latest request; an edit keeps it.
	policy.RunRequestedAt = time.Time{}
	if existing, ok := state.Policies[policy.ID]; ok {
		if policy.ExpectedRevision == nil || *policy.ExpectedRevision != existing.Revision {
			return protocol.BackupPolicy{}, ErrBackupConflict
		}
		if existing.ScheduleID != policy.ScheduleID {
			return protocol.BackupPolicy{}, ErrBackupConflict
		}
		policy.CreatedAt = existing.CreatedAt
		policy.Revision = existing.Revision + 1
		policy.RunRequestedAt = existing.RunRequestedAt
	} else {
		if policy.ExpectedRevision != nil {
			return protocol.BackupPolicy{}, ErrBackupConflict
		}
		if policy.Revision == 0 {
			policy.Revision = 1
		}
		policy.CreatedAt = now
	}
	policy.ExpectedRevision = nil
	// The saved next occurrence bounds a host's first wake for the job; hosts keep their own
	// place in the schedule after that.
	if policy.Enabled && !policy.Paused {
		next, err := protocol.NextBackupOccurrence(policy.Rule, policy.TimeZone, now)
		if err != nil {
			return protocol.BackupPolicy{}, err
		}
		policy.NextDispatchAt = next
	}
	policy.UpdatedAt = now
	if err := policy.Valid(); err != nil {
		return protocol.BackupPolicy{}, ErrBackupInvalid
	}
	state.Policies[policy.ID] = policy
	if err := saveClusterBackupPolicies(s, state); err != nil {
		return protocol.BackupPolicy{}, err
	}
	return policy, nil
}

// SetClusterBackupPolicyPaused toggles pause without rewriting coverage.
func SetClusterBackupPolicyPaused(s *Store, policyID string, paused bool) (protocol.BackupPolicy, error) {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	state, err := loadClusterBackupPolicies(s)
	if err != nil {
		return protocol.BackupPolicy{}, err
	}
	if err := masterBackupCluster(s, ""); err != nil {
		return protocol.BackupPolicy{}, err
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return protocol.BackupPolicy{}, err
	}
	policy, ok := state.Policies[policyID]
	if !ok {
		return protocol.BackupPolicy{}, ErrBackupPolicyNotFound
	}
	policy.Paused = paused
	policy.Revision++
	policy.UpdatedAt = time.Now().UTC()
	if policy.Enabled && !policy.Paused {
		next, err := protocol.NextBackupOccurrence(policy.Rule, policy.TimeZone, time.Now().UTC())
		if err != nil {
			return protocol.BackupPolicy{}, err
		}
		policy.NextDispatchAt = next
	}
	state.Policies[policyID] = policy
	if err := saveClusterBackupPolicies(s, state); err != nil {
		return protocol.BackupPolicy{}, err
	}
	return policy, nil
}

// ListClusterBackupPolicies returns the master's durable policies. The next run shown is
// computed from each job's rule, as every host keeps its own place in the schedule.
func ListClusterBackupPolicies(s *Store) ([]protocol.BackupPolicy, error) {
	if err := masterBackupCluster(s, ""); err != nil {
		return nil, err
	}
	state, err := loadClusterBackupPolicies(s)
	if err != nil {
		return nil, err
	}
	return listedBackupPolicies(slices.Collect(maps.Values(state.Policies))), nil
}

// listedBackupPolicies returns the policies sorted by ID, each with its next run time.
func listedBackupPolicies(policies []protocol.BackupPolicy) []protocol.BackupPolicy {
	now := time.Now().UTC()
	out := make([]protocol.BackupPolicy, 0, len(policies))
	for _, p := range policies {
		p.NextDispatchAt = time.Time{}
		if p.Enabled && !p.Paused {
			p.NextDispatchAt, _ = protocol.NextBackupOccurrence(p.Rule, p.TimeZone, now)
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetClusterBackupPolicy returns one policy by ID.
func GetClusterBackupPolicy(s *Store, id string) (protocol.BackupPolicy, error) {
	policies, err := ListClusterBackupPolicies(s)
	if err != nil {
		return protocol.BackupPolicy{}, err
	}
	for _, p := range policies {
		if p.ID == id {
			return p, nil
		}
	}
	return protocol.BackupPolicy{}, ErrBackupPolicyNotFound
}

// ClusterBackupAuthorityRefs builds the durable backup authority projection for the replica.
// Must not call Membership: snapshot reservation holds clusterPeerMu while sizing the
// authority replica via buildClusterAuthorityReplicaForMembership, which calls here.
// The caller already verified this host is the cluster master. Recovery points stay in the
// repositories; the authority holds no list of them.
func ClusterBackupAuthorityRefs(s *Store) (*protocol.ClusterBackupAuthority, error) {
	state, err := loadClusterBackupPolicies(s)
	if err != nil {
		return nil, err
	}
	runs, err := listClusterBackupRuns(s)
	if err != nil {
		return nil, err
	}
	reposState, err := loadClusterBackupRepositories(s)
	if err != nil {
		return nil, err
	}
	auth := &protocol.ClusterBackupAuthority{}
	repos := make([]protocol.BackupRepository, 0, len(reposState.Repositories))
	for _, repo := range reposState.Repositories {
		repo.Access = protocol.StorageAccess{}
		repo.MemberAccess = nil
		repo.Health = protocol.BackupRepositoryHealth{}
		repos = append(repos, repo)
	}
	sort.Slice(repos, func(i, j int) bool { return repos[i].ID < repos[j].ID })
	auth.Repositories = repos

	policies := make([]protocol.BackupPolicy, 0, len(state.Policies))
	for _, p := range state.Policies {
		policies = append(policies, p)
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].ID < policies[j].ID })
	auth.Definitions = policies
	for _, p := range policies {
		auth.Policies = append(auth.Policies, protocol.BackupPolicyRef{
			ID: p.ID, ScheduleID: p.ScheduleID, Revision: p.Revision,
			Enabled: p.Enabled, Paused: p.Paused, Name: p.Name, UpdatedAt: p.UpdatedAt,
		})
	}

	// Transfer every retained record. The peer body limit refuses an oversized
	// transfer rather than silently losing history on the new master.
	var unresolved, terminal []protocol.BackupRun
	for _, r := range runs {
		if r.Status == "pending" || r.Status == "needs_attention" {
			unresolved = append(unresolved, r)
		} else {
			terminal = append(terminal, r)
		}
	}
	appendRun := func(r protocol.BackupRun) {
		auth.History = append(auth.History, r)
		auth.Runs = append(auth.Runs, protocol.BackupRunRef{
			OperationID: r.OperationID, OccurrenceID: r.OccurrenceID, Kind: r.Kind,
			Status: r.Status, PolicyID: r.PolicyID, VMID: r.VMID, UpdatedAt: r.UpdatedAt,
		})
	}
	for _, r := range unresolved {
		appendRun(r)
	}
	for _, r := range terminal {
		appendRun(r)
	}

	receipts, err := listClusterBackupMetadataReceipts(s)
	if err != nil {
		return nil, err
	}
	auth.MetadataReceipts = receipts
	sort.Slice(auth.MetadataReceipts, func(i, j int) bool {
		return auth.MetadataReceipts[i].OperationID < auth.MetadataReceipts[j].OperationID
	})
	if auth.OrphanCleanups, err = listOrphanCleanups(s); err != nil {
		return nil, err
	}

	snapshotPolicies, err := loadClusterSnapshotPolicies(s)
	if err != nil {
		return nil, err
	}
	for _, id := range slices.Sorted(maps.Keys(snapshotPolicies.Policies)) {
		auth.SnapshotPolicies = append(auth.SnapshotPolicies, snapshotPolicies.Policies[id])
	}
	if err := auth.Valid(); err != nil {
		return nil, err
	}
	if len(auth.Repositories) == 0 && len(auth.Definitions) == 0 && len(auth.History) == 0 && len(auth.SnapshotPolicies) == 0 &&
		len(auth.Policies) == 0 && len(auth.Runs) == 0 && len(auth.MetadataReceipts) == 0 && len(auth.OrphanCleanups) == 0 {
		return nil, nil
	}
	return auth, nil
}

// Walk one durable record at a time for v2 replica construction. Directory
// entries are sorted by os.ReadDir, so unchanged host state has stable bytes.
func walkClusterBackupAuthorityRecords(s *Store, emit func(byte, any) error) (bool, error) {
	state, err := loadClusterVMs(s)
	if err != nil {
		return false, err
	}
	return walkClusterBackupAuthorityRecordsWithNICRefusals(s, state.NICRefusals, emit)
}

func walkClusterBackupAuthorityRecordsWithNICRefusals(s *Store, refusals map[string]clusterNICRefusal, emit func(byte, any) error) (bool, error) {
	nonempty := false
	visit := func(kind byte, record any) error {
		nonempty = true
		return emit(kind, record)
	}
	repos, err := loadClusterBackupRepositories(s)
	if err != nil {
		return false, err
	}
	for _, id := range slices.Sorted(maps.Keys(repos.Repositories)) {
		repo := repos.Repositories[id]
		repo.Access, repo.MemberAccess, repo.Health = protocol.StorageAccess{}, nil, protocol.BackupRepositoryHealth{}
		if err := visit(1, repo); err != nil {
			return false, err
		}
	}
	policies, err := loadClusterBackupPolicies(s)
	if err != nil {
		return false, err
	}
	for _, id := range slices.Sorted(maps.Keys(policies.Policies)) {
		if err := visit(2, policies.Policies[id]); err != nil {
			return false, err
		}
	}
	for _, group := range []struct {
		kind    byte
		path    string
		corrupt string
	}{
		{3, clusterBackupRunsPath(s), "backup run record is corrupt"},
		{6, clusterBackupReceiptsPath(s), "backup metadata receipt is corrupt"},
		{7, orphanCleanupsPath(s), "orphaned backup cleanup record is corrupt"},
	} {
		entries, err := os.ReadDir(group.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		for _, entry := range entries {
			if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(group.path, entry.Name()))
			if errors.Is(err, os.ErrNotExist) {
				continue // Pruned since the listing; an unlocked sizing walk just omits it.
			}
			if err != nil {
				return false, err
			}
			// Every record is named for its ID; a mismatch means the file is corrupt.
			var record any
			var valid error
			var id string
			switch group.kind {
			case 3:
				var run protocol.BackupRun
				err = json.Unmarshal(raw, &run)
				record, valid, id = run, run.Valid(), run.OperationID
			case 6:
				var receipt protocol.BackupMetadataReceipt
				err = json.Unmarshal(raw, &receipt)
				record, valid, id = receipt, receipt.Valid(), receipt.OperationID
			case 7:
				var cleanup protocol.BackupOrphanCleanup
				err = json.Unmarshal(raw, &cleanup)
				record, valid, id = cleanup, cleanup.Valid(), cleanup.OperationID
			}
			if err != nil || valid != nil || id+".json" != entry.Name() {
				return false, errors.New(group.corrupt)
			}
			err = visit(group.kind, record)
			if err != nil {
				return false, err
			}
		}
	}
	if err := walkClusterVMSnapshotHistoryRecords(s, visit); err != nil {
		return false, err
	}
	snapshotPolicies, err := loadClusterSnapshotPolicies(s)
	if err != nil {
		return false, err
	}
	for _, id := range slices.Sorted(maps.Keys(snapshotPolicies.Policies)) {
		if err := visit(12, snapshotPolicies.Policies[id]); err != nil {
			return false, err
		}
	}
	if err := validateNICRefusals(refusals); err != nil {
		return false, err
	}
	for _, id := range slices.Sorted(maps.Keys(refusals)) {
		if refusals[id].Request.ClusterID != s.State.ClusterID {
			continue
		}
		if err := visit(13, refusals[id]); err != nil {
			return false, err
		}
	}
	return nonempty, nil
}
