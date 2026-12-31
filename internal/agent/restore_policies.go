// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func policySkipped(run *protocol.BackupRun, subject, name, reason string) {
	run.Advisories = append(run.Advisories, protocol.BackupAdvisory{Code: "policy_recorded", Subject: subject, Recorded: name, Message: reason})
}

// Only the policies the operator may edit travel with the run to the master.
func queueRestorePolicies(run *protocol.BackupRun, refs *protocol.BackupReferences, grants protocol.RestorePolicyGrants) {
	if refs == nil {
		return
	}
	pending := refs.Policies
	const denied = "You cannot change this policy. Ask an administrator to add the VM."
	if !grants.Backup {
		for _, p := range pending.Backup {
			policySkipped(run, "Backup job", p.Name, denied)
		}
		pending.Backup = nil
	}
	if !grants.Snapshot {
		for _, name := range pending.Snapshot {
			policySkipped(run, "Snapshot policy", name, denied)
		}
		pending.Snapshot = nil
	}
	if !grants.HA {
		for _, name := range pending.HA {
			policySkipped(run, "HA policy", name, denied)
		}
		pending.HA = nil
	}
	if len(pending.Backup)+len(pending.Snapshot)+len(pending.HA) > 0 {
		run.PendingPolicies = &pending
	}
}

// A member's run can reach the master before its VM inventory. Wait for the
// folder unique to this restore, even when replacing a VM with the same ID.
// The VM can move to another host before its restore reaches the master.
func reconcileRestorePolicies(ctx context.Context, s *Store, run protocol.BackupRun) {
	var admitted protocol.VMCreateSpec
	if json.Unmarshal(run.AdmittedSpec, &admitted) != nil || admitted.Folder == "" || admitted.HostID != run.HostID || admitted.ClusterID != s.State.ClusterID {
		return
	}
	id := run.NewVMID
	if run.Kind == protocol.BackupKindRestoreReplace {
		id = run.VMID
	}
	records, conflicts, available, err := localClusterVMRecords(s)
	vm := records[id]
	if err != nil || !available || slices.Contains(conflicts, id) || admitted.ID != id ||
		vm.Spec.Folder != admitted.Folder || vm.HostID != vm.Spec.HostID || vm.ClusterID != run.ClusterID ||
		clusterUpdateInProgress(s) || requireClusterAuthorityWritable(s) != nil {
		return
	}
	if !restorePolicies(ctx, s, &run, vm, true) || ctx.Err() != nil {
		return
	}
	clusterBackupAuthorityMu.Lock()
	defer clusterBackupAuthorityMu.Unlock()
	if masterBackupCluster(s, run.ClusterID) != nil || requireClusterAuthorityWritable(s) != nil {
		return
	}
	current, err := loadClusterBackupRun(s, run.OperationID)
	if err != nil || current.PendingPolicies == nil || current.Status != "succeeded" {
		return
	}
	current.PendingPolicies = nil
	current.Advisories = run.Advisories
	// UpdatedAt is the restore result time. Joining policies must not reorder tests.
	_ = saveClusterBackupRun(s, current) // A failed write leaves the work for the next pass.
}

func previewRestorePolicies(s *Store, run *protocol.BackupRun) {
	if run.PendingPolicies == nil {
		return
	}
	var spec protocol.VMCreateSpec
	if json.Unmarshal(run.AdmittedSpec, &spec) != nil || !restorePolicies(context.Background(), s, run, clusterVMRecord{VMID: spec.ID, Spec: spec}, false) {
		policySkipped(run, "Policies", "", "The policies could not be checked. Review them after the restore.")
	}
}

func uniquePolicy[T any](policies []T, name string, key func(T) string) *T {
	var match *T
	for i, p := range policies {
		if key(p) == name {
			if match != nil {
				return nil
			}
			match = &policies[i]
		}
	}
	return match
}

func restorePolicies(ctx context.Context, s *Store, run *protocol.BackupRun, vm clusterVMRecord, apply bool) bool {
	m, err := Membership(s)
	if err != nil || apply && m.MasterHostID != s.State.HostID {
		return false
	}
	var jobs []protocol.BackupPolicy
	var snaps []protocol.SnapshotPolicy
	if m.MasterHostID == s.State.HostID {
		jobs, err = ListClusterBackupPolicies(s)
		if err == nil {
			snaps, err = ListClusterSnapshotPolicies(s)
		}
		if err != nil {
			return false
		}
	} else {
		found, err := walkReplicaBackupAuthority(s, m, func(page *protocol.ClusterBackupAuthority) error {
			jobs = append(jobs, page.Definitions...)
			snaps = append(snaps, page.SnapshotPolicies...)
			return nil
		})
		if err != nil || !found {
			return false
		}
	}
	const missing = "The name is missing or matches more than one policy. Choose a policy for this VM."
	const skipped = "The VM could not join this policy. Check the policy and add the VM."
	refs := run.PendingPolicies
	for _, ref := range refs.Backup {
		p := uniquePolicy(jobs, ref.Name, func(p protocol.BackupPolicy) string { return p.Name })
		if p == nil {
			policySkipped(run, "Backup job", ref.Name, missing)
			continue
		}
		changed := !slices.Contains(p.VMIDs, vm.VMID)
		if changed {
			p.VMIDs = append(p.VMIDs, vm.VMID)
		}
		i := slices.IndexFunc(p.Overrides, func(o protocol.BackupPolicyVMOverride) bool { return o.VMID == vm.VMID })
		if ref.Override == nil && i >= 0 {
			p.Overrides = slices.Delete(p.Overrides, i, i+1)
			changed = true
		} else if ref.Override != nil {
			override := *ref.Override
			override.VMID = vm.VMID
			if i < 0 {
				p.Overrides = append(p.Overrides, override)
				changed = true
			} else if !reflect.DeepEqual(p.Overrides[i], override) {
				p.Overrides[i] = override
				changed = true
			}
		}
		if !changed {
			continue
		}
		p.ExpectedRevision = &p.Revision
		err := p.Valid()
		if err == nil && apply {
			_, err = UpsertClusterBackupPolicy(s, *p)
		}
		if err != nil {
			policySkipped(run, "Backup job", ref.Name, skipped)
		}
	}
	for _, name := range refs.Snapshot {
		p := uniquePolicy(snaps, name, func(p protocol.SnapshotPolicy) string { return p.Name })
		if p == nil {
			policySkipped(run, "Snapshot policy", name, missing)
			continue
		}
		if slices.Contains(p.VMIDs, vm.VMID) {
			continue
		}
		p.VMIDs = append(p.VMIDs, vm.VMID)
		p.ExpectedRevision = &p.Revision
		err := p.Valid()
		if err == nil && apply {
			_, err = UpsertClusterSnapshotPolicy(s, *p)
		}
		if err != nil {
			policySkipped(run, "Snapshot policy", name, skipped)
		}
	}
	for _, name := range refs.HA {
		if m.HA == nil {
			policySkipped(run, "HA policy", name, missing)
			continue
		}
		next := *m.HA
		next.Policies = slices.Clone(next.Policies)
		p := uniquePolicy(next.Policies, name, func(p protocol.HAPolicy) string { return p.Name })
		if p == nil {
			policySkipped(run, "HA policy", name, missing)
			continue
		}
		if slices.Contains(p.VMIDs, vm.VMID) {
			continue
		}
		storage, err := clusterPeerStorageList(s)
		if err != nil {
			return false
		}
		if clusterHARefusal(vm, m, storage) != "" {
			policySkipped(run, "HA policy", name, "This VM needs shared disks with leases and no host devices. Review its HA settings.")
			continue
		}
		p.VMIDs = append(slices.Clone(p.VMIDs), vm.VMID)
		slices.Sort(p.VMIDs)
		cmd := protocol.Command{OperationID: run.OperationID, Kind: "cluster-ha", ClusterHA: &protocol.ClusterHARequest{ClusterID: m.ClusterID, Expected: *m.HA, HA: next}}
		if next.Valid() != nil || apply && ExecuteClusterHA(ctx, s, cmd).Status != "succeeded" {
			policySkipped(run, "HA policy", name, skipped)
			continue
		}
		m.HA = &next // A VM joins one HA policy; the next name is checked against this one.
	}
	return true
}
