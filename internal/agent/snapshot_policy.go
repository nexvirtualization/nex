// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
	"github.com/nexvirtualization/nex/internal/vmhost"
)

// Snapshot policies live on the cluster master next to the backup policies, in the same
// replicated authority root, and reuse the backup schedule rule and evaluator.
const clusterSnapshotPoliciesFile = "cluster/snapshot-policies.json"

var ErrSnapshotPolicyNotFound = errors.New("snapshot policy not found")

type clusterSnapshotPoliciesState struct {
	Policies map[string]protocol.SnapshotPolicy `json:"policies"`
}

func clusterSnapshotPoliciesPath(s *Store) string {
	return filepath.Join(clusterBackupStoreDir(s), clusterSnapshotPoliciesFile)
}

func loadClusterSnapshotPolicies(s *Store) (clusterSnapshotPoliciesState, error) {
	state := clusterSnapshotPoliciesState{Policies: map[string]protocol.SnapshotPolicy{}}
	b, err := os.ReadFile(clusterSnapshotPoliciesPath(s))
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(b, &state); err != nil {
		return clusterSnapshotPoliciesState{}, err
	}
	if state.Policies == nil {
		state.Policies = map[string]protocol.SnapshotPolicy{}
	}
	return state, nil
}

func saveClusterSnapshotPolicies(s *Store, state clusterSnapshotPoliciesState) error {
	if state.Policies == nil {
		state.Policies = map[string]protocol.SnapshotPolicy{}
	}
	if err := checkClusterBackupAuthorityCapacity(s, func(auth *protocol.ClusterBackupAuthority) {
		for _, policy := range state.Policies {
			auth.SnapshotPolicies = append(auth.SnapshotPolicies, policy)
		}
	}); err != nil {
		return err
	}
	b, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return vmhost.AtomicWrite(clusterSnapshotPoliciesPath(s), b, 0600)
}

// ListClusterSnapshotPolicies returns the master's durable snapshot policies.
func ListClusterSnapshotPolicies(s *Store) ([]protocol.SnapshotPolicy, error) {
	if err := masterBackupCluster(s, ""); err != nil {
		return nil, err
	}
	state, err := loadClusterSnapshotPolicies(s)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.SnapshotPolicy, 0, len(state.Policies))
	for _, p := range state.Policies {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// snapshotPolicyClock is the time a policy save counts its next occurrence from; tests replace it.
var snapshotPolicyClock = func() time.Time { return time.Now().UTC() }

// snapshotPolicyStorage is the storage the master has applied, by ID, with its last observed free
// space.
func snapshotPolicyStorage(s *Store) (map[string]protocol.StorageRegistration, error) {
	storage, err := clusterPeerStorageList(s)
	if err != nil {
		return nil, err
	}
	if monitor := s.storageMonitor.Load(); monitor != nil {
		storage = monitor.Overlay(storage)
	}
	byID := map[string]protocol.StorageRegistration{}
	for _, registration := range storage {
		if !registration.Tombstone {
			byID[registration.ID] = registration
		}
	}
	return byID, nil
}

func snapshotPolicyActive(p protocol.SnapshotPolicy) bool { return p.Enabled && !p.Paused }

// UpsertClusterSnapshotPolicy creates or updates a snapshot policy on the master. Saving an
// active policy is refused, with the reason as a backupRefusal, when its points could not fit:
// an unknown VM, the shared-LVM volume group's free space, or the cluster authority replica.
func UpsertClusterSnapshotPolicy(s *Store, policy protocol.SnapshotPolicy) (protocol.SnapshotPolicy, error) {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if policy.ClusterID == "" {
		policy.ClusterID = s.State.ClusterID
	}
	if policy.Revision == 0 {
		policy.Revision = 1
	}
	if err := policy.Valid(); err != nil || policy.ClusterID == "" {
		return protocol.SnapshotPolicy{}, ErrBackupInvalid
	}
	if err := masterBackupCluster(s, policy.ClusterID); err != nil {
		return protocol.SnapshotPolicy{}, err
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return protocol.SnapshotPolicy{}, err
	}
	membership, err := Membership(s)
	if err != nil {
		return protocol.SnapshotPolicy{}, ErrBackupUnavailable
	}
	for _, vmID := range policy.VMIDs {
		vm, err := lookupClusterVMSpec(s, vmID)
		if err != nil || vm.ID != vmID || vm.ClusterID != policy.ClusterID {
			return protocol.SnapshotPolicy{}, backupRefusal("VM " + vmID + " is not in this cluster")
		}
		member, ok := clusterMemberByID(membership, vm.HostID)
		if !ok || member.Status != "ready" {
			return protocol.SnapshotPolicy{}, backupRefusal("the host of VM " + vm.Name + " is not a ready cluster member")
		}
	}
	state, err := loadClusterSnapshotPolicies(s)
	if err != nil {
		return protocol.SnapshotPolicy{}, err
	}
	now := snapshotPolicyClock()
	if existing, ok := state.Policies[policy.ID]; ok {
		if policy.ExpectedRevision == nil || *policy.ExpectedRevision != existing.Revision {
			return protocol.SnapshotPolicy{}, ErrBackupConflict
		}
		policy.Runs, policy.Prunes = nil, nil // bookkeeping is Core's, never taken from a request
		policy.CreatedAt = existing.CreatedAt
		policy.Revision = existing.Revision + 1
		policy.LastDispatchAt = existing.LastDispatchAt
		policy.NextDispatchAt = existing.NextDispatchAt
		for _, run := range existing.Runs {
			if slices.Contains(policy.VMIDs, run.VMID) {
				policy.Runs = append(policy.Runs, run)
			}
		}
		for _, prune := range existing.Prunes {
			if slices.Contains(policy.VMIDs, prune.VMID) {
				policy.Prunes = append(policy.Prunes, prune)
			}
		}
		policy.PruneError = existing.PruneError
	} else {
		if policy.ExpectedRevision != nil {
			return protocol.SnapshotPolicy{}, ErrBackupConflict
		}
		if len(state.Policies) >= protocol.ClusterSnapshotMaxPolicies {
			return protocol.SnapshotPolicy{}, backupRefusal("the cluster already has the maximum of " + strconv.Itoa(protocol.ClusterSnapshotMaxPolicies) + " snapshot policies")
		}
		policy.Runs, policy.Prunes, policy.PruneError = nil, nil, ""
		policy.CreatedAt = now
	}
	policy.ExpectedRevision = nil
	if snapshotPolicyActive(policy) {
		// An enabling or edited policy starts like a first wake: a slot that fell before this
		// save is never run late, and an old cursor cannot make one look due.
		policy.LastDispatchAt = time.Time{}
		next, err := protocol.NextBackupOccurrence(policy.Rule, policy.TimeZone, now)
		if err != nil {
			return protocol.SnapshotPolicy{}, err
		}
		policy.NextDispatchAt = next
	}
	policy.UpdatedAt = now
	if err := policy.Valid(); err != nil {
		return protocol.SnapshotPolicy{}, ErrBackupInvalid
	}
	state.Policies[policy.ID] = policy
	if snapshotPolicyActive(policy) {
		if err := checkSnapshotPolicyRoom(s, membership, state.Policies, policy.ID); err != nil {
			return protocol.SnapshotPolicy{}, err
		}
	}
	if err := saveClusterSnapshotPolicies(s, state); err != nil {
		return protocol.SnapshotPolicy{}, err
	}
	return policy, nil
}

// SetClusterSnapshotPolicyPaused pauses or resumes a policy. Resuming is an enabling save, so the
// same room checks apply.
func SetClusterSnapshotPolicyPaused(s *Store, policyID string, paused bool) (protocol.SnapshotPolicy, error) {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if err := masterBackupCluster(s, ""); err != nil {
		return protocol.SnapshotPolicy{}, err
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return protocol.SnapshotPolicy{}, err
	}
	state, err := loadClusterSnapshotPolicies(s)
	if err != nil {
		return protocol.SnapshotPolicy{}, err
	}
	policy, ok := state.Policies[policyID]
	if !ok {
		return protocol.SnapshotPolicy{}, ErrSnapshotPolicyNotFound
	}
	if policy.Paused == paused {
		return policy, nil
	}
	now := snapshotPolicyClock()
	policy.Paused = paused
	policy.Revision++
	policy.UpdatedAt = now
	if snapshotPolicyActive(policy) {
		// Starting like a first wake: the slots slept through while paused are never run.
		policy.LastDispatchAt = time.Time{}
		next, err := protocol.NextBackupOccurrence(policy.Rule, policy.TimeZone, now)
		if err != nil {
			return protocol.SnapshotPolicy{}, err
		}
		policy.NextDispatchAt = next
	}
	state.Policies[policyID] = policy
	if snapshotPolicyActive(policy) {
		membership, err := Membership(s)
		if err != nil {
			return protocol.SnapshotPolicy{}, ErrBackupUnavailable
		}
		if err := checkSnapshotPolicyRoom(s, membership, state.Policies, policyID); err != nil {
			return protocol.SnapshotPolicy{}, err
		}
	}
	if err := saveClusterSnapshotPolicies(s, state); err != nil {
		return protocol.SnapshotPolicy{}, err
	}
	return policy, nil
}

// DeleteClusterSnapshotPolicy removes a policy after its name is typed. The points it took stay
// as ordinary catalog points, no longer pruned.
func DeleteClusterSnapshotPolicy(s *Store, req protocol.DeleteSnapshotPolicyRequest) error {
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if err := masterBackupCluster(s, s.State.ClusterID); err != nil {
		return err
	}
	if err := requireClusterAuthorityWritable(s); err != nil {
		return err
	}
	state, err := loadClusterSnapshotPolicies(s)
	if err != nil {
		return err
	}
	policy, ok := state.Policies[req.PolicyID]
	if !ok {
		return ErrSnapshotPolicyNotFound
	}
	if req.Confirmation != policy.Name {
		return backupRefusal(fmt.Sprintf("type the snapshot policy name %q to confirm", policy.Name))
	}
	delete(state.Policies, req.PolicyID)
	return saveClusterSnapshotPolicies(s, state)
}

// executeSnapshotPolicyCommand runs one Controller snapshot-policy command on the master.
func executeSnapshotPolicyCommand(s *Store, cmd protocol.Command) BackupResponse {
	result := protocol.Result{OperationID: cmd.OperationID, Status: "succeeded", ObservedAt: time.Now().UTC()}
	var saved *protocol.SnapshotPolicy
	var err error
	switch cmd.Kind {
	case "snapshot-policy-upsert":
		if cmd.SnapshotPolicy == nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		policy := *cmd.SnapshotPolicy
		if policy.ClusterID == "" {
			policy.ClusterID = s.State.ClusterID
		}
		if policy.Valid() != nil || policy.ClusterID == "" {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		var policySaved protocol.SnapshotPolicy
		if policySaved, err = UpsertClusterSnapshotPolicy(s, policy); err == nil {
			saved = &policySaved
		}
	case "snapshot-policy-pause":
		if cmd.SnapshotPolicy == nil || !protocol.ValidSnapshotOperationID(cmd.SnapshotPolicy.ID) {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		var policySaved protocol.SnapshotPolicy
		if policySaved, err = SetClusterSnapshotPolicyPaused(s, cmd.SnapshotPolicy.ID, cmd.SnapshotPolicy.Paused); err == nil {
			saved = &policySaved
		}
	case "snapshot-policy-delete":
		if cmd.DeleteSnapPolicy == nil || cmd.DeleteSnapPolicy.Valid() != nil {
			return BackupResponse{Err: ErrBackupInvalid}
		}
		err = DeleteClusterSnapshotPolicy(s, *cmd.DeleteSnapPolicy)
	default:
		return BackupResponse{Err: ErrBackupInvalid}
	}
	var refusal backupRefusal
	switch {
	case errors.As(err, &refusal):
		result.Status, result.Error = "failed", err.Error()
	case err != nil:
		return BackupResponse{Err: err}
	}
	return BackupResponse{Result: &result, SnapshotPolicy: saved}
}

// snapshotWorstCase is the largest catalog entry a point of the VM's current spec can be.
func snapshotWorstCase(record clusterVMRecord) protocol.ClusterVMSnapshot {
	deps, _ := protocol.ClusterVMSnapshotDependenciesForSpec(record.Spec)
	return protocol.ClusterVMSnapshot{
		ID: "sso-" + strings.Repeat("0", 28), VMID: record.VMID, Name: strings.Repeat("n", 64),
		CreatedAt: time.Now().UTC(), SpecRevision: record.Spec.Revision,
		SpecSHA256: strings.Repeat("0", 64), DiskIdentitySHA256: strings.Repeat("0", 64), Dependencies: &deps,
		Capture: protocol.SnapshotCaptureCrash, CaptureNote: strings.Repeat("n", protocol.SnapshotCaptureNoteLimit),
		Origin: protocol.SnapshotOriginSchedule, OriginID: strings.Repeat("p", 64),
	}
}

// checkSnapshotPolicyRoom refuses policies whose retained points could not fit. Every active
// policy counts, because each VM's points come from all the policies that cover it. The extra
// point is the one taken before the oldest is pruned. Two limits apply:
//
//   - shared LVM: every point is a fully allocated volume the size of each disk, so the points a
//     VM can still add must fit the free space of each volume group its disks use;
//   - the cluster authority: the VM catalog is replicated whole, bounded by ClusterReplicaLimit, so
//     the catalog with every point added must still fit.
//
// The caller holds clusterBackupAuthorityMu.
func checkSnapshotPolicyRoom(s *Store, membership protocol.ClusterMembership, policies map[string]protocol.SnapshotPolicy, saving string) error {
	clusterVMMu.Lock()
	state, err := loadClusterVMs(s)
	clusterVMMu.Unlock()
	if err != nil {
		return err
	}
	// A VM deleted from the cluster while another policy still names it takes no room: only the
	// policy being saved is refused for it, so one stale policy cannot block every other save.
	wanted := map[string]int{}
	selecting := map[string]map[string]bool{} // VM -> the active policies that prune its points
	for _, policy := range policies {
		if !snapshotPolicyActive(policy) {
			continue
		}
		for _, vmID := range policy.VMIDs {
			if _, ok := state.VMs[vmID]; !ok && policy.ID != saving {
				continue
			}
			wanted[vmID] += policy.Keep
			if selecting[vmID] == nil {
				selecting[vmID] = map[string]bool{}
			}
			selecting[vmID][policy.ID] = true
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	storage, err := snapshotPolicyStorage(s)
	if err != nil {
		return errors.New("cluster storage state is unavailable")
	}
	projected := make(map[string]clusterVMRecord, len(state.VMs))
	for id, record := range state.VMs {
		projected[id] = record
	}
	need := map[string]uint64{}
	for _, vmID := range slices.Sorted(maps.Keys(wanted)) {
		record, ok := projected[vmID]
		if !ok {
			return backupRefusal("VM " + vmID + " is not in this cluster")
		}
		// Only the points an active policy of this VM prunes are reused; a deleted or paused
		// policy's points stay, like manual and backup points.
		scheduled, other := 0, 0
		// A future point can be larger than any existing one, so the template is at least the worst case.
		template := snapshotWorstCase(record)
		templateBytes, _ := json.Marshal(template)
		templateSize := len(templateBytes)
		for _, snapshot := range record.Snapshots {
			if snapshot.Origin == protocol.SnapshotOriginSchedule && selecting[vmID][snapshot.OriginID] {
				scheduled++
			} else {
				other++
			}
			if b, _ := json.Marshal(snapshot); len(b) > templateSize {
				template, templateSize = snapshot, len(b)
			}
		}
		if other >= clusterVMSnapshotLimit {
			return backupRefusal("VM " + record.Spec.Name + " already holds the maximum of " + strconv.Itoa(clusterVMSnapshotLimit) + " snapshots that no active policy prunes")
		}
		target := min(wanted[vmID]+1, clusterVMSnapshotLimit-other)
		added := max(0, target-scheduled)
		if added == 0 {
			continue
		}
		grown := append([]protocol.ClusterVMSnapshot(nil), record.Snapshots...)
		for i := range added {
			point := template
			point.ID = "sso-" + strings.Repeat("0", 27) + strconv.FormatInt(int64(i%10), 10)
			point.Origin, point.OriginID = protocol.SnapshotOriginSchedule, template.OriginID
			if point.OriginID == "" {
				point.OriginID = strings.Repeat("p", 64)
			}
			grown = append(grown, point)
		}
		record.Snapshots = grown
		projected[vmID] = record
		for _, disk := range record.Spec.Disks {
			if registration, ok := storage[disk.StorageID]; ok && protocol.IsSharedLVM(registration) {
				need[registration.ID] += uint64(added) * uint64(disk.SizeGiB) << 30
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(need)) {
		registration := storage[id]
		if registration.Access.AvailableBytes == nil {
			return backupRefusal("the free space of shared storage " + registration.Name + " is not known yet; recheck the storage and save the policy again")
		}
		if need[id] > *registration.Access.AvailableBytes {
			return backupRefusal(fmt.Sprintf("shared storage %s has %d GiB free, but the scheduled points of these VMs can take up to %d GiB, because each point is a full-size volume per disk",
				registration.Name, *registration.Access.AvailableBytes>>30, (need[id]+(1<<30)-1)>>30))
		}
	}
	if err := clusterVMReplicaFits(s, membership, projected); err != nil {
		return backupRefusal("the cluster authority has no room for the points this policy keeps; lower the keep count or the number of VMs: " + err.Error())
	}
	return nil
}
