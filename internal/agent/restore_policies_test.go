// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestRestorePoliciesAfterMemberOutage(t *testing.T) {
	lab, master, member, _ := memberBackupJob(t)
	owner := clusterVMTestSpec(schedVM1, member.State.HostID)
	writeClusterVMRecord(t, master, clusterVMRecord{ClusterID: owner.ClusterID, VMID: owner.ID, HostID: owner.HostID, Spec: *owner, Epoch: 1})
	snap, err := UpsertClusterSnapshotPolicy(master, testSnapshotPolicy("snap", 3, schedVM1))
	if err != nil {
		t.Fatal(err)
	}
	lab.powerOff("master-1")
	vm := clusterVMTestSpec(schedVM2, member.State.HostID)
	run := protocol.BackupRun{OperationID: "restore-policy", Kind: protocol.BackupKindRestoreNew, NewVMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, RepositoryID: "repo-1", RecoveryPointID: "point", Status: "succeeded", Stage: "committing", CreatedAt: time.Now().UTC()}
	run.UpdatedAt = run.CreatedAt
	run.AdmittedSpec, _ = json.Marshal(vm)
	refs := &protocol.BackupReferences{Policies: protocol.BackupPolicyReferences{
		Backup:   []protocol.BackupJobReference{{Name: "Nightly", Override: &protocol.BackupPolicyVMOverride{VMID: "vm-1", CaptureMode: protocol.BackupCaptureAuto}}},
		Snapshot: []string{snap.Name}, HA: []string{"restart"},
	}}
	queueRestorePolicies(&run, refs, protocol.RestorePolicyGrants{Backup: true, Snapshot: true})
	if len(run.Advisories) != 1 || run.Advisories[0].Recorded != "restart" || len(run.PendingPolicies.HA) > 0 {
		t.Fatalf("permission check: %+v", run)
	}
	if err := saveClusterBackupRun(member, run); err != nil {
		t.Fatal(err)
	}
	reconcileAdoptedBackupRuns(context.Background(), member)
	lab.powerOn("master-1")
	reportMemberBackupRuns(t, master, member)
	reconcileAdoptedBackupRuns(context.Background(), master)
	if got, err := loadClusterBackupRun(master, run.OperationID); err != nil || got.PendingPolicies == nil {
		t.Fatalf("lost before VM was reported: %+v %v", got, err)
	}
	// A stale report with the right ID must never grant a different VM these policies.
	record := clusterVMRecord{ClusterID: vm.ClusterID, VMID: vm.ID, HostID: vm.HostID, State: "stopped", Spec: *vm, Epoch: 1}
	record.Spec.Folder = "other-restore"
	writeClusterVMRecord(t, master, record)
	reconcileAdoptedBackupRuns(context.Background(), master)
	if p, err := GetClusterBackupPolicy(master, "pol-1"); err != nil || p.Revision != 1 {
		t.Fatalf("wrong VM admitted: %+v %v", p, err)
	}
	// The VM moved before its restore reached the master.
	record.Spec = *vm
	record.HostID, record.Spec.HostID = master.State.HostID, master.State.HostID
	writeClusterVMRecord(t, master, record)
	for attempt := range 2 {
		if attempt == 1 {
			// Replay after saving the policies, before marking the run.
			if err := saveClusterBackupRun(master, run); err != nil {
				t.Fatal(err)
			}
		}
		reconcileAdoptedBackupRuns(context.Background(), master)
		if got, err := loadClusterBackupRun(master, run.OperationID); err != nil || !got.UpdatedAt.Equal(run.UpdatedAt) || got.PendingPolicies != nil || len(got.Advisories) != 1 || got.Error != "" {
			t.Fatalf("completed run: %+v %v", got, err)
		}
		p, err := GetClusterBackupPolicy(master, "pol-1")
		if err != nil || !slices.Contains(p.VMIDs, vm.ID) || p.Revision != 2 || len(p.Overrides) != 1 || p.Overrides[0].VMID != vm.ID || p.Overrides[0].CaptureMode != protocol.BackupCaptureAuto {
			t.Fatalf("job: %+v %v", p, err)
		}
		if p := mustPolicy(t, master, "snap"); p.Revision != 2 || !slices.Contains(p.VMIDs, vm.ID) {
			t.Fatalf("snapshots: %+v", p)
		}
	}
}

func TestRestoreReplacePoliciesSkipUnsafeAndAmbiguousMatches(t *testing.T) {
	s := snapshotScheduleMaster(t)
	backupSeedNFSRepo(t, s)
	p := testPolicy()
	p.VMIDs = []string{schedVM1}
	for _, id := range []string{"one", "two"} {
		p.ID, p.ScheduleID = id, id
		if _, err := UpsertClusterBackupPolicy(s, p); err != nil {
			t.Fatal(err)
		}
	}
	peer, err := loadClusterPeer(s)
	if err != nil {
		t.Fatal(err)
	}
	peer.Membership.HA = &protocol.ClusterHA{Policies: []protocol.HAPolicy{haPolicy("restart")}}
	if err := peer.Membership.Valid(); err != nil {
		t.Fatal(err)
	}
	if err := saveClusterPeer(s, peer); err != nil {
		t.Fatal(err)
	}
	vm := clusterVMTestSpec(schedVM2, s.State.HostID)
	run := protocol.BackupRun{OperationID: "restore-policy", Kind: protocol.BackupKindRestoreReplace, VMID: vm.ID, ClusterID: vm.ClusterID, HostID: vm.HostID, RepositoryID: "repo-1", Status: "succeeded", Stage: "committing", CreatedAt: time.Now().UTC()}
	run.AdmittedSpec, _ = json.Marshal(vm)
	refs := &protocol.BackupReferences{Policies: protocol.BackupPolicyReferences{Backup: []protocol.BackupJobReference{{Name: "Nightly"}}, Snapshot: []string{"gone"}, HA: []string{"restart"}}}
	queueRestorePolicies(&run, refs, protocol.RestorePolicyGrants{Backup: true, HA: true, Snapshot: true})
	preview := run
	previewRestorePolicies(s, &preview)
	if len(preview.Advisories) != 3 {
		t.Fatalf("preview: %+v", preview.Advisories)
	}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	reconcileAdoptedBackupRuns(context.Background(), s)
	got, err := loadClusterBackupRun(s, run.OperationID)
	if err != nil || got.PendingPolicies != nil || !slices.Equal(got.Advisories, preview.Advisories) {
		t.Fatalf("run: %+v %v", got, err)
	}
	m, _ := Membership(s)
	if len(m.HA.Policies[0].VMIDs) != 0 {
		t.Fatal("local disk unexpectedly joined HA")
	}
	jobs, _ := ListClusterBackupPolicies(s)
	for _, job := range jobs {
		if job.Revision != 1 {
			t.Fatal("changed ambiguous job")
		}
	}
}

func TestRestorePoliciesRejoinHAOnlyOnApply(t *testing.T) {
	l := newHALab(t, protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{haPolicy("restart", haDown, haDirect(labVMB))}})
	vm := l.record()
	run := protocol.BackupRun{OperationID: "restore-ha", PendingPolicies: &protocol.BackupPolicyReferences{HA: []string{"restart"}}}
	for _, apply := range []bool{false, true} {
		if !restorePolicies(context.Background(), l.master, &run, vm, apply) || len(run.Advisories) > 0 {
			t.Fatalf("apply %v: %+v", apply, run.Advisories)
		}
		m, err := Membership(l.master)
		if err != nil || slices.Contains(m.HA.Policies[0].VMIDs, vm.VMID) != apply || !slices.Contains(m.HA.Policies[0].VMIDs, labVMB) {
			t.Fatalf("apply %v: %+v %v", apply, m.HA, err)
		}
	}
}

// A VM can join only one HA policy. Preview must account for the first assignment
// when deciding whether to skip the second.
func TestRestorePoliciesReportASecondHAPolicy(t *testing.T) {
	l := newHALab(t, protocol.ClusterHA{Enabled: true, Policies: []protocol.HAPolicy{haPolicy("first", haDown), haPolicy("second", haDown)}})
	vm := l.record()
	for _, apply := range []bool{false, true} {
		run := protocol.BackupRun{OperationID: "restore-ha", PendingPolicies: &protocol.BackupPolicyReferences{HA: []string{"first", "second"}}}
		if !restorePolicies(context.Background(), l.master, &run, vm, apply) || len(run.Advisories) != 1 || run.Advisories[0].Recorded != "second" {
			t.Fatalf("apply %v: %+v", apply, run.Advisories)
		}
		m, err := Membership(l.master)
		if err != nil || slices.Contains(m.HA.Policies[0].VMIDs, vm.VMID) != apply || slices.Contains(m.HA.Policies[1].VMIDs, vm.VMID) {
			t.Fatalf("apply %v: %+v %v", apply, m.HA, err)
		}
	}
}

// A restoring member promoted before it could report must not discard its own
// successful restore when it takes the former master's history.
func TestRestorePoliciesSurvivePromotionBeforeReport(t *testing.T) {
	s := seedBackupMaster(t)
	run := protocol.BackupRun{OperationID: "outage-restore", Kind: protocol.BackupKindRestoreNew, ClusterID: s.State.ClusterID, NewVMID: schedVM2, HostID: s.State.HostID, RepositoryID: "repo-1", Status: "succeeded", Stage: "committing", CreatedAt: time.Now().UTC(), PendingPolicies: &protocol.BackupPolicyReferences{Snapshot: []string{"Daily"}}}
	if err := saveClusterBackupRun(s, run); err != nil {
		t.Fatal(err)
	}
	root, _, release, err := stageClusterBackupAuthorityActivationPages(s, nil, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	got, err := loadClusterBackupRun(&Store{dir: filepath.Join(s.dir, root)}, run.OperationID)
	if err != nil || got.PendingPolicies == nil || !slices.Equal(got.PendingPolicies.Snapshot, run.PendingPolicies.Snapshot) {
		t.Fatalf("lost unreported restore: %+v %v", got, err)
	}
}

func TestRestorePoliciesUseRecordedDefaults(t *testing.T) {
	s := snapshotScheduleMaster(t)
	backupSeedNFSRepo(t, s)
	p := testPolicy()
	p.VMIDs = []string{schedVM1, schedVM2}
	other := protocol.BackupPolicyVMOverride{VMID: schedVM2, CaptureMode: protocol.BackupCaptureAuto}
	p.Overrides = []protocol.BackupPolicyVMOverride{{VMID: schedVM1, Retention: &protocol.BackupRetention{KeepLatest: 2}}, other}
	if _, err := UpsertClusterBackupPolicy(s, p); err != nil {
		t.Fatal(err)
	}
	refs := &protocol.BackupReferences{Policies: protocol.BackupPolicyReferences{Backup: []protocol.BackupJobReference{{Name: p.Name}}}}
	vm := clusterVMRecords(t, s)[schedVM1]
	for _, allowed := range []bool{false, true, true} {
		var run protocol.BackupRun
		queueRestorePolicies(&run, refs, protocol.RestorePolicyGrants{Backup: allowed})
		if run.PendingPolicies != nil && !restorePolicies(context.Background(), s, &run, vm, true) {
			t.Fatal("policy unavailable")
		}
		got, err := GetClusterBackupPolicy(s, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !allowed {
			if got.Revision != 1 || len(got.Overrides) != 2 || len(run.Advisories) != 1 {
				t.Fatalf("unauthorized change: %+v", got)
			}
		} else if got.Revision != 2 || !slices.Equal(got.Overrides, []protocol.BackupPolicyVMOverride{other}) || len(run.Advisories) != 0 {
			t.Fatalf("revision %d, overrides %+v, notes %+v", got.Revision, got.Overrides, run.Advisories)
		}
	}
}
