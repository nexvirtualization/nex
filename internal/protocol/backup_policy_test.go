// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestBackupPolicyRequiresValidCaptureAndIANA(t *testing.T) {
	p := BackupPolicy{
		ID: "pol-1", ScheduleID: "sch-1", ClusterID: "cluster-1", Name: "Nightly", Enabled: true,
		RepositoryID: "repo-1", CaptureMode: BackupCaptureStopped, TimeZone: "UTC",
		Rule:  BackupScheduleRule{Frequency: BackupScheduleDaily, Hour: 2, Minute: 30},
		VMIDs: []string{"vm-1"}, Retention: BackupRetention{KeepLatest: 7}, Revision: 1,
	}
	if err := p.Valid(); err != nil {
		t.Fatal(err)
	}
	p.CaptureMode = BackupCaptureOnline
	if err := p.Valid(); err != nil {
		t.Fatal(err)
	}
	p.CaptureMode = "online"
	if err := p.Valid(); err == nil {
		t.Fatal("alias online is not a capture mode")
	}
	p.CaptureMode = BackupCaptureStopped
	p.TimeZone = "Not/AZone"
	if err := p.Valid(); err == nil {
		t.Fatal("invalid time zone must be refused")
	}
}

func TestBackupPolicyValidAllowsOmittedClusterID(t *testing.T) {
	// Core-local upsert omits cluster_id; agent fills from enrollment before durable write.
	p := BackupPolicy{
		ID: "pol-1", ScheduleID: "sch-1", Name: "phase6-lab-policy", Enabled: true, Paused: true,
		RepositoryID: "repo-1", CaptureMode: BackupCaptureStopped, TimeZone: "UTC",
		Rule:  BackupScheduleRule{Frequency: BackupScheduleDaily, Hour: 3, Minute: 15},
		VMIDs: []string{"6199dc4e-dd2a-45c2-a5d6-9c9f76304b43"}, Retention: BackupRetention{KeepLatest: 3}, Revision: 1,
	}
	if err := p.Valid(); err != nil {
		t.Fatalf("omitted cluster_id must be accepted on request shape: %v", err)
	}
	p.ClusterID = strings.Repeat("x", 129)
	if err := p.Valid(); err == nil {
		t.Fatal("oversized cluster_id must be refused")
	}
}

func TestUnknownBackupHistoryRemainsReadable(t *testing.T) {
	run := BackupRun{OperationID: "retired-restore", Kind: "backup-retired-recovery", ClusterID: "cluster-1",
		RepositoryID: "repo-1", RecoveryPointID: "point-1", Stage: "registered", CreatedAt: time.Now().UTC()}
	for _, status := range []string{"pending", "needs_attention", "succeeded", "failed"} {
		run.Status = status
		if err := (ClusterBackupAuthority{History: []BackupRun{run}}).Valid(); err != nil {
			t.Fatalf("%s history must remain readable: %v", status, err)
		}
	}
	for _, kind := range []string{"", strings.Repeat("x", 129)} {
		run.Kind = kind
		if err := run.Valid(); err == nil {
			t.Fatal("unbounded run kind accepted")
		}
	}
}

func TestBackupAuthorityRejectsMalformedOrphanCleanup(t *testing.T) {
	stamp := time.Now().UTC()
	valid := BackupOrphanCleanup{
		OperationID: "orph-1",
		Repository: &BackupRepository{ID: "repo-1", ClusterID: "cluster-1", Name: "Backups", Kind: BackupRepoKindNFS,
			Source: NFSStorageSource{Server: "nfs.example.test", Export: "/backups"}},
		Request: OrphanCleanupRequest{
			RepositoryID: "repo-1", VMIDs: []string{"vm-gone"}, Confirmation: "delete 1 backups",
			RecoveryPoints: 1,
		},
		Status: "succeeded", Points: []BackupOrphanPointResult{
			{RecoveryPointID: "point-1", Path: "site/cluster/vms/gone/point-1", ClusterID: "cluster-1", ManifestSHA256: strings.Repeat("a", 64), VMID: "vm-gone", Status: "deleted"},
		},
		UpdatedAt: stamp,
	}
	if err := (ClusterBackupAuthority{OrphanCleanups: []BackupOrphanCleanup{valid}}).Valid(); err != nil {
		t.Fatalf("valid orphan cleanup refused: %v", err)
	}
	for name, mutate := range map[string]func(*BackupOrphanCleanup){
		"empty request":          func(c *BackupOrphanCleanup) { c.Request = OrphanCleanupRequest{} },
		"missing repository":     func(c *BackupOrphanCleanup) { c.Repository = nil },
		"missing source cluster": func(c *BackupOrphanCleanup) { c.Points[0].ClusterID = "" },
		"missing manifest":       func(c *BackupOrphanCleanup) { c.Points[0].ManifestSHA256 = "" },
		"bad status":             func(c *BackupOrphanCleanup) { c.Status = "pending" },
		"oversized error":        func(c *BackupOrphanCleanup) { c.Error = strings.Repeat("e", 4097) },
		"zero updated_at":        func(c *BackupOrphanCleanup) { c.UpdatedAt = time.Time{} },
		"bad point status":       func(c *BackupOrphanCleanup) { c.Points[0].Status = "running" },
		"missing point vmid":     func(c *BackupOrphanCleanup) { c.Points[0].VMID = "" },
		"point vm and app":       func(c *BackupOrphanCleanup) { c.Points[0].AppID = "11111111-1111-4111-8111-111111111111" },
		"bad point app id":       func(c *BackupOrphanCleanup) { c.Points[0].VMID, c.Points[0].AppID = "", "radarr" },
		"oversized point reason": func(c *BackupOrphanCleanup) { c.Points[0].Reason = strings.Repeat("r", 4097) },
	} {
		cleanup := valid
		cleanup.Points = append([]BackupOrphanPointResult(nil), valid.Points...)
		mutate(&cleanup)
		if err := (ClusterBackupAuthority{OrphanCleanups: []BackupOrphanCleanup{cleanup}}).Valid(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	app := valid
	app.Points = []BackupOrphanPointResult{valid.Points[0]}
	app.Points[0].VMID, app.Points[0].AppID = "", "11111111-1111-4111-8111-111111111111"
	if err := (ClusterBackupAuthority{OrphanCleanups: []BackupOrphanCleanup{app}}).Valid(); err != nil {
		t.Fatalf("an application point's cleanup refused: %v", err)
	}
	dup := ClusterBackupAuthority{OrphanCleanups: []BackupOrphanCleanup{valid, valid}}
	if err := dup.Valid(); err == nil {
		t.Fatal("duplicate orphan cleanup operation was accepted")
	}
}

func TestBackupScheduleDSTGapIsSkippedAndRepeatRunsOnce(t *testing.T) {
	// America/New_York 2026-03-08 spring forward: 02:30 local does not exist.
	rule := BackupScheduleRule{Frequency: BackupScheduleDaily, Hour: 2, Minute: 30}
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	gapDay := time.Date(2026, 3, 8, 0, 0, 0, 0, loc)
	if _, ok := BackupScheduleWallTime(rule, loc, gapDay); ok {
		t.Fatal("DST gap must not invent a wall time")
	}
	from := time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC)
	next, err := NextBackupOccurrence(rule, "America/New_York", from)
	if err != nil {
		t.Fatal(err)
	}
	// March 7 at 02:30 EST has passed by noon UTC. March 8 skips 02:30, so March 9 is next.
	want := time.Date(2026, 3, 9, 2, 30, 0, 0, loc).UTC()
	if !next.Equal(want) {
		t.Fatalf("next=%s want=%s (gap day skipped)", next, want)
	}

	// Fall back 2026-11-01: 01:30 occurs twice; BackupScheduleWallTime returns one UTC.
	fallDay := time.Date(2026, 11, 1, 0, 0, 0, 0, loc)
	first, ok := BackupScheduleWallTime(rule, loc, fallDay)
	if !ok {
		t.Fatal("fall-back day must produce one occurrence")
	}
	// Go's Date in the fall-back ambiguity picks the earlier (EDT) or later depending on version;
	// we only require a single stable UTC for that calendar day.
	again, ok := BackupScheduleWallTime(rule, loc, fallDay)
	if !ok || !again.Equal(first) {
		t.Fatalf("repeated local time must run once: %s vs %s", first, again)
	}
}

func TestBackupOccurrenceIDIsStableAndUnique(t *testing.T) {
	at := time.Date(2026, 9, 27, 2, 30, 0, 0, time.UTC)
	a := BackupOccurrenceID("sch-1", "vm-1", at)
	b := BackupOccurrenceID("sch-1", "vm-1", at)
	c := BackupOccurrenceID("sch-1", "vm-2", at)
	if a != b || !ValidSnapshotOperationID(a) {
		t.Fatalf("occurrence id unstable or invalid: %q", a)
	}
	if a == c {
		t.Fatal("different VMs must not share occurrence id")
	}
}

func TestRetentionEligiblePruneProtectsPinsAndAge(t *testing.T) {
	now := time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)
	points := []BackupRecoveryPoint{
		{ID: "p1", SourceVMID: "vm-1", CapturedAt: now.Add(-24 * time.Hour), Protected: true},
		{ID: "p2", SourceVMID: "vm-1", CapturedAt: now.Add(-48 * time.Hour)},
		{ID: "p3", SourceVMID: "vm-1", CapturedAt: now.Add(-72 * time.Hour)},
		{ID: "p4", SourceVMID: "vm-1", CapturedAt: now.Add(-96 * time.Hour)},
		{ID: "p5", SourceVMID: "vm-1", CapturedAt: now.Add(-1 * time.Hour)},
	}
	ret := BackupRetention{KeepLatest: 1, ProtectNewerThan: 2 * time.Hour}
	pinned := map[string]bool{"p3": true}
	keep, prune := RetentionEligiblePrune(points, "vm-1", ret, now, pinned)
	kept := map[string]bool{}
	for _, p := range keep {
		kept[p.ID] = true
	}
	if !kept["p1"] || !kept["p3"] || !kept["p5"] {
		t.Fatalf("protected/pinned/age must stay: keep=%v", keep)
	}
	// Among unprotected older: p2 newest eligible after age-protected p5; keep_latest=1 keeps p2, prunes p4.
	if !kept["p2"] {
		t.Fatalf("keep_latest should retain newest eligible: keep=%v", keep)
	}
	pruned := map[string]bool{}
	for _, p := range prune {
		pruned[p.ID] = true
	}
	if !pruned["p4"] || pruned["p1"] || pruned["p3"] || pruned["p5"] {
		t.Fatalf("prune set wrong: %v", prune)
	}
}

func TestBackupRunAcceptsScheduledMissedStatus(t *testing.T) {
	run := BackupRun{
		OperationID: "bso-abc", Kind: BackupKindScheduled, ClusterID: "cluster-1", RepositoryID: "repo-1",
		OccurrenceID: "bso-abc", Stage: "missed", Status: "missed", CreatedAt: time.Now().UTC(),
	}
	if err := run.Valid(); err != nil {
		t.Fatal(err)
	}
}

// Retention rules are a union: a point survives if any rule keeps it, and
// age-protected points do not count toward keep_latest.
func TestRetentionRulesAreAUnion(t *testing.T) {
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	point := func(id string, age time.Duration, protected bool) BackupRecoveryPoint {
		return BackupRecoveryPoint{ID: id, SourceVMID: "vm-1", CapturedAt: now.Add(-age), Protected: protected}
	}
	points := []BackupRecoveryPoint{
		point("fresh", time.Hour, false), point("newest-old", 48*time.Hour, false),
		point("older", 72*time.Hour, false), point("marked", 96*time.Hour, true), point("oldest", 120*time.Hour, false),
	}
	_, prune := RetentionEligiblePrune(points, "vm-1", BackupRetention{KeepLatest: 1, ProtectNewerThan: 24 * time.Hour}, now, nil)
	var ids []string
	for _, p := range prune {
		ids = append(ids, p.ID)
	}
	if strings.Join(ids, ",") != "older,oldest" {
		t.Fatalf("pruned %v; want the two unprotected points beyond keep_latest, which skips the age-protected one", ids)
	}
}

func TestClusterBackupManifestBoundsRecordCountsByBytes(t *testing.T) {
	const totalBytes = 500_000_000
	valid := ClusterBackupManifest{SHA256: strings.Repeat("a", 64), TotalBytes: totalBytes, PageCount: totalBytes/ClusterBackupPageLimit + 1}
	// Retained histories are not capped at a fixed number of records.
	valid.History, valid.MetadataReceipts = 150_000, 150_000
	if err := valid.Valid(); err != nil {
		t.Fatalf("large retained record counts were refused: %v", err)
	}
	for name, edit := range map[string]func(*ClusterBackupManifest){
		"history beyond the bytes": func(m *ClusterBackupManifest) { m.History = m.TotalBytes/5 + 1 },
		"counts that sum past bytes": func(m *ClusterBackupManifest) {
			m.History, m.MetadataReceipts, m.OrphanCleanups = m.TotalBytes/10, m.TotalBytes/10, m.TotalBytes/10
		},
		"negative orphan cleanups":     func(m *ClusterBackupManifest) { m.OrphanCleanups = -1 },
		"more repositories than cap":   func(m *ClusterBackupManifest) { m.Repositories = ClusterBackupMaxRepositories + 1 },
		"more definitions than cap":    func(m *ClusterBackupManifest) { m.Definitions = ClusterBackupMaxDefinitions + 1 },
		"pages larger than page limit": func(m *ClusterBackupManifest) { m.PageCount = 1 },
	} {
		m := valid
		edit(&m)
		if m.Valid() == nil {
			t.Fatalf("%s: manifest accepted: %+v", name, m)
		}
	}
}

func TestBackupScheduleHourlyAndMonthlyOccurrences(t *testing.T) {
	loc := time.UTC
	hourly := BackupScheduleRule{Frequency: BackupScheduleHourly, EveryHours: 6, Minute: 15}
	got, err := BackupOccurrenceDueSlots(hourly, "UTC", time.Date(2026, 11, 1, 0, 0, 0, 0, loc), time.Date(2026, 11, 2, 0, 0, 0, 0, loc), 8)
	if err != nil || len(got) != 4 || !got[0].Equal(time.Date(2026, 11, 1, 0, 15, 0, 0, loc)) || !got[3].Equal(time.Date(2026, 11, 1, 18, 15, 0, 0, loc)) {
		t.Fatalf("every 6 hours: %v %v", got, err)
	}
	monthly := BackupScheduleRule{Frequency: BackupScheduleMonthly, MonthDay: 15, Hour: 3, Minute: 0}
	next, err := NextBackupOccurrence(monthly, "UTC", time.Date(2026, 11, 16, 0, 0, 0, 0, loc))
	if err != nil || !next.Equal(time.Date(2026, 12, 15, 3, 0, 0, 0, loc)) {
		t.Fatalf("monthly: %v %v", next, err)
	}
	for name, rule := range map[string]BackupScheduleRule{
		"hours must divide 24":    {Frequency: BackupScheduleHourly, EveryHours: 5},
		"hourly takes no hour":    {Frequency: BackupScheduleHourly, EveryHours: 2, Hour: 3},
		"month day out of range":  {Frequency: BackupScheduleMonthly, MonthDay: 29},
		"daily with month day":    {Frequency: BackupScheduleDaily, MonthDay: 1},
		"monthly with weekdays":   {Frequency: BackupScheduleMonthly, MonthDay: 1, Weekdays: []int{1}},
		"hourly with every_hours": {Frequency: BackupScheduleDaily, EveryHours: 2},
	} {
		if rule.Valid() == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestRetentionKeepDaysKeepsRecentPointsBeyondKeepLatest(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	points := []BackupRecoveryPoint{
		{ID: "p1", SourceVMID: "vm-1", CapturedAt: now.Add(-1 * 24 * time.Hour)},
		{ID: "p2", SourceVMID: "vm-1", CapturedAt: now.Add(-2 * 24 * time.Hour)},
		{ID: "p3", SourceVMID: "vm-1", CapturedAt: now.Add(-6 * 24 * time.Hour)},
		{ID: "p4", SourceVMID: "vm-1", CapturedAt: now.Add(-9 * 24 * time.Hour)},
	}
	days := BackupRetention{KeepDays: 7}
	if err := days.Valid(); err != nil {
		t.Fatal(err)
	}
	_, prune := RetentionEligiblePrune(points, "vm-1", days, now, nil)
	if len(prune) != 1 || prune[0].ID != "p4" {
		t.Fatalf("keep_days 7 must prune only the 9 day old point: %v", prune)
	}
	both := BackupRetention{KeepLatest: 4, KeepDays: 1}
	if _, prune = RetentionEligiblePrune(points, "vm-1", both, now, nil); len(prune) != 0 {
		t.Fatalf("a point either rule keeps must stay: %v", prune)
	}
	if (BackupRetention{}).Valid() == nil {
		t.Fatal("retention with no rule was accepted")
	}
}

func TestRetentionKeepDaysKeepsPointWithUnknownCaptureTime(t *testing.T) {
	now := time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC)
	points := []BackupRecoveryPoint{
		{ID: "unknown", SourceVMID: "vm-1"},
		{ID: "recent", SourceVMID: "vm-1", CapturedAt: now.Add(-24 * time.Hour)},
		{ID: "old", SourceVMID: "vm-1", CapturedAt: now.Add(-60 * 24 * time.Hour)},
	}
	keep, prune := RetentionEligiblePrune(points, "vm-1", BackupRetention{KeepDays: 30}, now, nil)
	if len(keep) != 2 || len(prune) != 1 || prune[0].ID != "old" {
		t.Fatalf("age rule: keep=%v prune=%v; want only the dated old point pruned", keep, prune)
	}
	keep, prune = RetentionEligiblePrune(points, "vm-1", BackupRetention{KeepLatest: 1}, now, nil)
	if len(keep) != 1 || keep[0].ID != "recent" || len(prune) != 2 || prune[1].ID != "unknown" {
		t.Fatalf("count rule: keep=%v prune=%v; want the unknown point ordered last", keep, prune)
	}
}

// Retention never deletes a source's newest point, even when every rule would: a host may be
// building on it while it cannot reach the master. The newest point is not counted twice.
func TestRetentionNeverPrunesNewestPoint(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	points := []BackupRecoveryPoint{
		{ID: "newest", SourceVMID: "vm-1", CapturedAt: now.Add(-40 * 24 * time.Hour)},
		{ID: "older", SourceVMID: "vm-1", CapturedAt: now.Add(-50 * 24 * time.Hour)},
		{ID: "oldest", SourceVMID: "vm-1", CapturedAt: now.Add(-60 * 24 * time.Hour)},
	}
	keep, prune := RetentionEligiblePrune(points, "vm-1", BackupRetention{KeepDays: 7}, now, nil)
	if len(keep) != 1 || keep[0].ID != "newest" || len(prune) != 2 {
		t.Fatalf("keep_days alone: keep=%v prune=%v; want the newest point kept", keep, prune)
	}
	keep, prune = RetentionEligiblePrune(points, "vm-1", BackupRetention{KeepLatest: 2}, now, nil)
	if len(keep) != 2 || len(prune) != 1 || prune[0].ID != "oldest" {
		t.Fatalf("keep_latest 2: keep=%v prune=%v; the newest point is one of the two", keep, prune)
	}
}

func TestBackupPolicyApplicationTargets(t *testing.T) {
	const appID = "0f8fad5b-d9cb-469f-a165-70867728950e"
	base := BackupPolicy{
		ID: "pol-1", ScheduleID: "sch-1", ClusterID: "cluster-1", Name: "Nightly", Enabled: true,
		RepositoryID: "repo-1", CaptureMode: BackupCaptureAuto, TimeZone: "UTC",
		Rule:      BackupScheduleRule{Frequency: BackupScheduleDaily, Hour: 2},
		Retention: BackupRetention{KeepLatest: 7}, Revision: 1,
		Apps: []BackupPolicyApp{{AppID: appID, Folders: map[string]bool{"CONFIG": true, "DATA": false}}},
	}
	if err := base.Valid(); err != nil {
		t.Fatalf("application-only job refused: %v", err)
	}
	many := func(vms, apps int) BackupPolicy {
		p := base
		p.VMIDs, p.Apps = nil, nil
		for i := range vms {
			p.VMIDs = append(p.VMIDs, fmt.Sprintf("vm-%d", i))
		}
		for i := range apps {
			p.Apps = append(p.Apps, BackupPolicyApp{AppID: fmt.Sprintf("%08x-0000-4000-8000-000000000000", i)})
		}
		return p
	}
	for name, tc := range map[string]struct {
		policy BackupPolicy
		ok     bool
	}{
		"vm and app":   {func() BackupPolicy { p := base; p.VMIDs = []string{"vm-1"}; return p }(), true},
		"256 targets":  {many(128, 128), true},
		"257 targets":  {many(129, 128), false},
		"no targets":   {many(0, 0), false},
		"bad app id":   {func() BackupPolicy { p := base; p.Apps = []BackupPolicyApp{{AppID: "app-1"}}; return p }(), false},
		"repeated app": {func() BackupPolicy { p := base; p.Apps = append(p.Apps, p.Apps[0]); return p }(), false},
		"case-folded folders": {func() BackupPolicy {
			p := base
			p.Apps = []BackupPolicyApp{{AppID: appID, Folders: map[string]bool{"CONFIG": true, "config": false}}}
			return p
		}(), false},
		"bad folder key": {func() BackupPolicy {
			p := base
			p.Apps = []BackupPolicyApp{{AppID: appID, Folders: map[string]bool{"a/b": true}}}
			return p
		}(), false},
		"quiesced app": {func() BackupPolicy {
			p := base
			p.Apps = []BackupPolicyApp{{AppID: appID, CaptureMode: BackupCaptureQuiesced}}
			return p
		}(), false},
		"crash app": {func() BackupPolicy {
			p := base
			p.Apps = []BackupPolicyApp{{AppID: appID, CaptureMode: BackupCaptureOnline}}
			return p
		}(), true},
		"bad app retention": {func() BackupPolicy {
			p := base
			p.Apps = []BackupPolicyApp{{AppID: appID, Retention: &BackupRetention{}}}
			return p
		}(), false},
		"quiesced job with app": {func() BackupPolicy { p := base; p.CaptureMode = BackupCaptureQuiesced; return p }(), false},
		"quiesced job app crash": {func() BackupPolicy {
			p := base
			p.CaptureMode = BackupCaptureQuiesced
			p.Apps = []BackupPolicyApp{{AppID: appID, CaptureMode: BackupCaptureOnline}}
			return p
		}(), true},
	} {
		if err := tc.policy.Valid(); (err == nil) != tc.ok {
			t.Errorf("%s: Valid() = %v, want ok=%v", name, err, tc.ok)
		}
	}
	p := base
	p.Apps = []BackupPolicyApp{{AppID: appID, CaptureMode: BackupCaptureOnline, Retention: &BackupRetention{KeepLatest: 2}}}
	if p.EffectiveAppCaptureMode(appID) != BackupCaptureOnline || p.EffectiveAppRetention(appID).KeepLatest != 2 {
		t.Fatal("application override ignored")
	}
	if p.EffectiveAppCaptureMode("other") != BackupCaptureAuto || p.EffectiveAppRetention("other").KeepLatest != 7 {
		t.Fatal("job defaults not used")
	}
}

func TestBackupAppOccurrenceIDIsStableAndDiffersFromVM(t *testing.T) {
	at := time.Date(2026, 9, 27, 2, 30, 0, 0, time.UTC)
	a := BackupAppOccurrenceID("sch-1", "id-1", at)
	if a != BackupAppOccurrenceID("sch-1", "id-1", at) || !ValidSnapshotOperationID(a) {
		t.Fatalf("occurrence id unstable or invalid: %q", a)
	}
	if a == BackupOccurrenceID("sch-1", "id-1", at) || a == BackupAppOccurrenceID("sch-1", "id-2", at) {
		t.Fatal("an application occurrence must differ from a VM's and another application's")
	}
}

func TestRetentionEligiblePruneSeparatesVMAndAppSources(t *testing.T) {
	now := time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC)
	const id = "0f8fad5b-d9cb-469f-a165-70867728950e"
	points := []BackupRecoveryPoint{
		{ID: "vm-new", SourceVMID: id, CapturedAt: now.Add(-time.Hour)},
		{ID: "vm-old", SourceVMID: id, CapturedAt: now.Add(-2 * time.Hour)},
		{ID: "app-new", SourceKind: BackupSourceApp, SourceAppID: id, CapturedAt: now.Add(-time.Hour)},
		{ID: "app-old", SourceKind: BackupSourceApp, SourceAppID: id, CapturedAt: now.Add(-2 * time.Hour)},
	}
	keep, prune := RetentionEligiblePrune(points, BackupAppSourceKey(id), BackupRetention{KeepLatest: 1}, now, nil)
	if len(keep) != 1 || keep[0].ID != "app-new" || len(prune) != 1 || prune[0].ID != "app-old" {
		t.Fatalf("app retention: keep=%v prune=%v", keep, prune)
	}
	keep, prune = RetentionEligiblePrune(points, id, BackupRetention{KeepLatest: 1}, now, nil)
	if len(keep) != 1 || keep[0].ID != "vm-new" || len(prune) != 1 || prune[0].ID != "vm-old" {
		t.Fatalf("vm retention: keep=%v prune=%v", keep, prune)
	}
}

func TestBackupPolicyLimitsReadsTheOldName(t *testing.T) {
	for in, want := range map[string]string{
		`{"max_concurrent_per_host":1}`:                                 `{"max_concurrent":1}`,
		`{"max_concurrent":4,"max_concurrent_per_host":1}`:              `{"max_concurrent":4}`,
		`{"max_concurrent":4}`:                                          `{"max_concurrent":4}`,
		`{"max_concurrent_per_host":3,"added_later":{"anything":true}}`: `{"max_concurrent":3}`,
		`{}`: `{}`,
	} {
		var policy BackupPolicy
		if err := json.Unmarshal([]byte(`{"limits":`+in+`}`), &policy); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if out, err := json.Marshal(policy.Limits); err != nil || string(out) != want {
			t.Fatalf("%s became %s, want %s: %v", in, out, want, err)
		}
		if err := policy.Limits.Valid(); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
	}
	for _, in := range []string{`{"max_concurrent":33}`, `{"max_concurrent_per_host":33}`, `{"max_concurrent_per_host":-1}`} {
		var limits BackupPolicyLimits
		if err := json.Unmarshal([]byte(in), &limits); err != nil || limits.Valid() == nil {
			t.Fatalf("%s was accepted: %v", in, err)
		}
	}
}
