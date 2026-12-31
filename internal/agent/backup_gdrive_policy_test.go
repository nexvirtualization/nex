// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"testing"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestDrivePolicyRunsAtMostTwiceADay(t *testing.T) {
	r := newDriveTest(t)
	seedPromotionBackupVM(t, r.s)
	nfs := protocol.BackupRepository{ID: "repo-nfs", ClusterID: "cluster-1", Name: "Share", Kind: protocol.BackupRepoKindNFS, MountPath: t.TempDir(),
		Source: protocol.NFSStorageSource{Server: "nfs.example.test", Export: "/export/backups"}}
	backupSaveRepos(t, r.s, r.repo, nfs)
	hourly := func(every int) protocol.BackupScheduleRule {
		return protocol.BackupScheduleRule{Frequency: protocol.BackupScheduleHourly, EveryHours: every}
	}
	// save creates the policy, or changes the one there is.
	save := func(id, repository string, rule protocol.BackupScheduleRule) error {
		policy := testPolicy()
		policy.ID, policy.ScheduleID, policy.RepositoryID, policy.Rule = id, "sch-"+id, repository, rule
		state, err := loadClusterBackupPolicies(r.s)
		if err != nil {
			t.Fatal(err)
		}
		if existing, ok := state.Policies[id]; ok {
			policy.ExpectedRevision = &existing.Revision
		}
		_, err = UpsertClusterBackupPolicy(r.s, policy)
		return err
	}
	refused := func(when string, err error) {
		t.Helper()
		if err == nil || BackupRefusalReason(err) != "Google Drive backups can run at most twice a day." {
			t.Fatalf("%s: %v", when, err)
		}
	}
	for _, every := range []int{1, 2, 3, 4, 6, 8} {
		refused("create", save("new", r.repo.ID, hourly(every)))
	}
	allowed := []protocol.BackupScheduleRule{hourly(12), {Frequency: protocol.BackupScheduleDaily, Hour: 2},
		{Frequency: protocol.BackupScheduleWeekly, Weekdays: []int{0, 1, 2, 3, 4, 5, 6}}, {Frequency: protocol.BackupScheduleMonthly, MonthDay: 1}}
	for _, rule := range allowed {
		if err := save("drive", r.repo.ID, rule); err != nil {
			t.Fatalf("%+v: %v", rule, err)
		}
	}
	refused("change", save("drive", r.repo.ID, hourly(8)))
	if err := save("share", nfs.ID, hourly(1)); err != nil {
		t.Fatalf("hourly on NFS: %v", err)
	}
	refused("move", save("share", r.repo.ID, hourly(1)))
	if err := save("share", r.repo.ID, hourly(12)); err != nil {
		t.Fatal(err)
	}
}

func TestDrivePolicyRefusalReplay(t *testing.T) {
	r := newDriveTest(t)
	seedPromotionBackupVM(t, r.s)
	backupSaveRepos(t, r.s, r.repo)
	policy := testPolicy()
	policy.RepositoryID = r.repo.ID
	policy.Rule = protocol.BackupScheduleRule{Frequency: protocol.BackupScheduleHourly, EveryHours: 1}
	req := BackupRequest{Command: &protocol.Command{OperationID: "hourly-drive", Kind: "backup-policy-upsert", BackupPolicy: &policy}}
	first := acceptBackupRequest(t.Context(), r.s, req)
	reason := BackupRefusalReason(first.Err)
	if reason == "" {
		t.Fatalf("expected a schedule refusal, got %+v", first)
	}
	replay := acceptBackupRequest(t.Context(), r.s, req)
	if replay.Err != nil || replay.Result == nil || replay.Result.Status != "failed" || replay.Result.Error != reason {
		t.Fatalf("refusal replay: %+v, %v", replay.Result, replay.Err)
	}
}
