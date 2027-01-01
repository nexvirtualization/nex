// SPDX-License-Identifier: AGPL-3.0-only
package protocol

import (
	"fmt"
	"net/url"
	"testing"
	"time"
)

var workloadNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func vmWorkload(id, name, os string) BackupWorkload {
	return BackupWorkload{BackupWorkloadRef: BackupWorkloadRef{Kind: BackupWorkloadVM, ID: id, Name: name, OSID: os}, State: "running"}
}

func ownPoint(id, vm string, at time.Time, kind string, size int64) BackupRecoveryPoint {
	return BackupRecoveryPoint{ID: id, RepositoryID: "repo", SourceVMID: vm, CapturedAt: at, BackupType: kind, SizeBytes: size, Own: true}
}

func run(id, kind, vm, status string, at time.Time) BackupRun {
	return BackupRun{OperationID: id, Kind: kind, VMID: vm, RepositoryID: "repo", Status: status, CreatedAt: at, UpdatedAt: at.Add(time.Minute)}
}

// workloadSource: web is protected and tested, db's last run failed, desk's only policy is paused,
// lone has no policy, and the app is protected with an untested point.
func workloadSource() BackupWorkloadSource {
	h := func(n int) time.Time { return workloadNow.Add(time.Duration(n) * time.Hour) }
	app := BackupWorkload{BackupWorkloadRef: BackupWorkloadRef{Kind: BackupWorkloadApp, ID: "app1", Name: "gitea"}, State: "running"}
	appPoint := BackupRecoveryPoint{ID: "pa", RepositoryID: "repo", SourceKind: BackupSourceApp, SourceAppID: "app1", CapturedAt: h(-3), SizeBytes: 5, Own: true}
	restore := run("r1", BackupKindRestoreNew, "", "succeeded", h(-1))
	restore.RecoveryPointID, restore.SourceVMID = "pw2", "w"
	return BackupWorkloadSource{
		Workloads: []BackupWorkload{vmWorkload("w", "web", "debian"), vmWorkload("d", "db", "ubuntu"), vmWorkload("k", "desk", "mswindows"), vmWorkload("l", "lone", "alpine"), app},
		Policies: []BackupPolicy{
			{ID: "p1", Name: "Nightly", Enabled: true, RepositoryID: "repo", VMIDs: []string{"w", "d"}, Apps: []BackupPolicyApp{{AppID: "app1"}}, NextDispatchAt: h(5)},
			{ID: "p2", Name: "Desktops", Enabled: true, Paused: true, RepositoryID: "repo", VMIDs: []string{"k", "w"}, NextDispatchAt: h(6)},
		},
		Runs: []BackupRun{
			run("b1", BackupKindScheduled, "w", "succeeded", h(-6)),
			run("b2", BackupKindScheduled, "d", "succeeded", h(-6)),
			run("b3", BackupKindScheduled, "d", "failed", h(-2)),
			run("b4", BackupKindScheduled, "w", "pending", h(-1)),
			restore,
		},
		Points: []BackupRecoveryPoint{
			ownPoint("pw1", "w", h(-30), BackupTypeFull, 100),
			ownPoint("pw2", "w", h(-6), BackupTypeIncremental, 10),
			ownPoint("pd1", "d", h(-6), BackupTypeFull, 50),
			{ID: "px", RepositoryID: "repo", SourceVMID: "d", CapturedAt: h(-5), SizeBytes: 999}, // another cluster's
			appPoint,
		},
	}
}

func mustQuery(t *testing.T, raw string, activity bool) BackupWorkloadQuery {
	t.Helper()
	values, _ := url.ParseQuery(raw)
	q, err := ParseBackupWorkloadQuery(values, activity)
	if err != nil {
		t.Fatalf("query %q: %v", raw, err)
	}
	return q
}

func names(page BackupWorkloadPage) []string {
	out := []string{}
	for _, item := range page.Items {
		out = append(out, item.Name)
	}
	return out
}

func TestBackupWorkloadsRowsAndCounts(t *testing.T) {
	page := BackupWorkloads(workloadSource(), mustQuery(t, "", false))
	if got := fmt.Sprint(names(page)); got != "[db lone desk gitea web]" {
		t.Fatalf("attention order = %s", got)
	}
	if page.Total != 5 || page.Counts != (BackupWorkloadCounts{All: 5, Failed: 1, Unprotected: 1, NeverTested: 2, Paused: 1}) ||
		page.Cluster != (BackupClusterTotals{Workloads: 5, Points: 4}) {
		t.Fatalf("total %d counts %+v", page.Total, page.Counts)
	}
	byName := map[string]BackupWorkload{}
	for _, item := range page.Items {
		byName[item.Name] = item
	}
	web := byName["web"]
	if web.Points != 2 || web.Tested != 1 || web.SizeBytes != 110 || web.Policy == nil || web.Policy.ID != "p1" || web.Policy.Paused ||
		web.LastPointAt == nil || !web.LastPointAt.Equal(workloadNow.Add(-6*time.Hour)) || web.NextBackupAt == nil ||
		web.LastRun == nil || web.LastRun.Status != "succeeded" {
		t.Fatalf("web row = %+v (a pending run is not the last result; the active policy wins)", web)
	}
	if db := byName["db"]; db.Points != 1 || db.SizeBytes != 50 || db.LastRun.Status != "failed" {
		t.Fatalf("db row = %+v (another cluster's point does not count)", db)
	}
	if desk := byName["desk"]; desk.Policy == nil || !desk.Policy.Paused || desk.NextBackupAt != nil || desk.LastRun != nil {
		t.Fatalf("desk row = %+v", desk)
	}
	if lone := byName["lone"]; lone.Policy != nil || lone.Points != 0 {
		t.Fatalf("lone row = %+v", lone)
	}
}

// A run that needs attention counts as failed, a skipped run does not hide an earlier failure, and a
// missed run is plotted at the occurrence it missed rather than when the scheduler recorded it.
func TestBackupWorkloadsFailureRules(t *testing.T) {
	src := workloadSource()
	h := func(n int) time.Time { return workloadNow.Add(time.Duration(n) * time.Hour) }
	attention := run("b5", BackupKindScheduled, "w", "needs_attention", h(-1))
	skipped := run("b6", BackupKindScheduled, "d", "skipped_overlap", h(-1))
	missed := run("b7", BackupKindScheduled, "l", "missed", h(-1))
	missed.OccurrenceAt = h(-4)
	cancelled := run("b8", BackupKindScheduled, "k", "failed", h(-1))
	cancelled.Stage, cancelled.Error = "cancelled", BackupCancelledMessage
	src.Runs = append(src.Runs, attention, skipped, missed, cancelled)
	desk := BackupWorkloads(src, mustQuery(t, "q=desk", false)).Items[0]
	if desk.LastRun == nil || desk.LastRun.Status != "cancelled" {
		t.Fatalf("stopped run = %+v", desk.LastRun)
	}
	stopped := BackupActivityFor(src, mustQuery(t, "from=2026-12-19T06:00:00Z&to=2026-12-19T12:00:00Z&slots=6&q=desk", true), workloadNow)
	if len(stopped.Slots) != 0 {
		t.Fatalf("cancelled run plotted as a failure: %+v", stopped.Slots)
	}
	page := BackupWorkloads(src, mustQuery(t, "filter=failed", false))
	if got := fmt.Sprint(names(page)); got != "[db lone web]" || page.Counts.Failed != 3 {
		t.Fatalf("failed = %s counts %+v", got, page.Counts)
	}
	activity := BackupActivityFor(src, mustQuery(t, "from=2026-12-19T06:00:00Z&to=2026-12-19T12:00:00Z&slots=6&q=lone", true), workloadNow)
	if len(activity.Slots) != 1 || !activity.Slots[0].Start.Equal(h(-4)) || activity.Slots[0].Items[0].Event != BackupEventFailed {
		t.Fatalf("missed run slots = %+v", activity.Slots)
	}
}

func TestBackupWorkloadsFiltersSearchAndKind(t *testing.T) {
	for query, want := range map[string]string{
		"filter=failed":               "[db]",
		"filter=unprotected":          "[lone]",
		"filter=paused":               "[desk]",
		"filter=never_tested":         "[db gitea]",
		"kind=app":                    "[gitea]",
		"kind=vm&filter=never_tested": "[db]",
		"q=NIGHT":                     "[db gitea web]",
		"q=mswin":                     "[desk]",
		"q=zzz":                       "[]",
		"active_from=2026-12-19T09:00:00Z&active_to=2026-12-19T11:00:00Z": "[db gitea]",
	} {
		page := BackupWorkloads(workloadSource(), mustQuery(t, query, false))
		if got := fmt.Sprint(names(page)); got != want || page.Total != len(page.Items) {
			t.Errorf("%s = %s (total %d), want %s", query, got, page.Total, want)
		}
	}
	// Counts follow kind and search but not the filter.
	page := BackupWorkloads(workloadSource(), mustQuery(t, "filter=failed&kind=vm", false))
	if page.Counts.All != 4 || page.Counts.NeverTested != 1 {
		t.Fatalf("counts = %+v", page.Counts)
	}
}

func TestBackupWorkloadsSortAndPaging(t *testing.T) {
	for query, want := range map[string]string{
		"sort=name":                    "[db desk gitea lone web]",
		"sort=name&order=desc":         "[web lone gitea desk db]",
		"sort=kind":                    "[gitea db desk lone web]",
		"sort=protection":              "[lone desk db gitea web]",
		"sort=policy":                  "[desk db gitea web lone]",
		"sort=last_backup":             "[db web gitea desk lone]",
		"sort=result":                  "[db web desk gitea lone]",
		"sort=next_backup":             "[db gitea web desk lone]",
		"sort=points&order=desc":       "[web db gitea desk lone]",
		"sort=tested&order=desc":       "[web db desk gitea lone]",
		"sort=size":                    "[desk lone gitea db web]",
		"sort=name&offset=3&limit=1":   "[lone]",
		"sort=name&offset=9":           "[]",
		"sort=name&limit=2&focus=vm:w": "[web]",
		"sort=name&limit=2&focus=app:app1&offset=4": "[gitea lone]",
		"sort=name&limit=2&focus=vm:gone":           "[db desk]",
	} {
		page := BackupWorkloads(workloadSource(), mustQuery(t, query, false))
		if got := fmt.Sprint(names(page)); got != want || page.Total != 5 {
			t.Errorf("%s = %s (total %d), want %s", query, got, page.Total, want)
		}
	}
}

func TestParseBackupWorkloadQueryBounds(t *testing.T) {
	for _, raw := range []string{"limit=0", "limit=101", "offset=-1", "sort=age", "order=up", "filter=bad", "kind=ct", "x=1", "q=a&q=b",
		"active_from=2026-12-19T00:00:00Z", "focus=web", "focus=ct:1", "active_from=2026-12-19T02:00:00Z&active_to=2026-12-19T01:00:00Z", "slots=4"} {
		values, _ := url.ParseQuery(raw)
		if _, err := ParseBackupWorkloadQuery(values, false); err == nil {
			t.Errorf("workloads accepted %q", raw)
		}
	}
	for _, raw := range []string{"", "from=2026-12-19T00:00:00Z", "from=2026-12-01T00:00:00Z&to=2027-01-19T00:00:00Z",
		"from=2026-12-19T00:00:00Z&to=2026-12-20T00:00:00Z&slots=201", "from=2026-12-19T00:00:00Z&to=2026-12-20T00:00:00Z&sort=name"} {
		values, _ := url.ParseQuery(raw)
		if _, err := ParseBackupWorkloadQuery(values, true); err == nil {
			t.Errorf("activity accepted %q", raw)
		}
	}
	if q := mustQuery(t, "", false); q.Limit != 20 || q.Sort != "attention" || q.Order != "asc" || q.Filter != "all" || q.Kind != "all" {
		t.Fatalf("defaults = %+v", q)
	}
}

func TestBackupRestoreTestsLatestRestoreWins(t *testing.T) {
	at := workloadNow
	mk := func(id, status, errText string, minutes int, repo string) BackupRun {
		r := run(id, BackupKindRestoreReplace, "w", status, at.Add(time.Duration(minutes)*time.Minute))
		r.RecoveryPointID, r.RepositoryID, r.Error = "p", repo, errText
		return r
	}
	backup := run("b", BackupKindScheduled, "w", "succeeded", at.Add(time.Hour))
	backup.RecoveryPointID = "p"
	for name, c := range map[string]struct {
		runs []BackupRun
		want string
	}{
		"passed":                 {[]BackupRun{mk("a", "succeeded", "", 0, "repo")}, BackupRestoreTestPassed},
		"warning is not passed":  {[]BackupRun{mk("a", "succeeded", "disk slow", 0, "repo")}, BackupRestoreTestFailed},
		"latest failure wins":    {[]BackupRun{mk("a", "succeeded", "", 0, "repo"), mk("b", "failed", "boom", 5, "repo")}, BackupRestoreTestFailed},
		"latest success wins":    {[]BackupRun{mk("a", "failed", "boom", 0, "repo"), mk("b", "succeeded", "", 5, "repo")}, BackupRestoreTestPassed},
		"pending":                {[]BackupRun{mk("a", "pending", "", 0, "repo")}, BackupRestoreTestPending},
		"other repository":       {[]BackupRun{mk("a", "succeeded", "", 0, "other")}, ""},
		"a backup is not a test": {[]BackupRun{backup}, ""},
	} {
		test := BackupRestoreTests(c.runs)[backupPointKey("repo", "p")]
		got := ""
		if test != nil {
			got = test.Status
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
	points := []BackupRecoveryPoint{{ID: "p", RepositoryID: "repo"}, {ID: "q", RepositoryID: "repo"}}
	ApplyBackupRestoreTests(points, []BackupRun{mk("a", "failed", "boom", 0, "repo")})
	if points[0].RestoreTest == nil || points[0].RestoreTest.Error != "boom" || points[1].RestoreTest != nil {
		t.Fatalf("applied = %+v", points)
	}
}

// A workload stays tested once any restore of its backups passed: pruning the tested point and
// later backups do not undo it. Replace credits its VM, restore as new the backup's VM (not the
// copy), an application restore its application; a failed restore or a warning credits nothing.
func TestBackupWorkloadsRestoreTestedOutlivesThePoint(t *testing.T) {
	h := func(n int) time.Time { return workloadNow.Add(time.Duration(n) * time.Hour) }
	app := BackupWorkload{BackupWorkloadRef: BackupWorkloadRef{Kind: BackupWorkloadApp, ID: "app1", Name: "gitea"}}
	asNew := run("r1", BackupKindRestoreNew, "copy", "succeeded", h(-200))
	asNew.SourceVMID, asNew.RecoveryPointID = "w", "pruned"
	older := run("r0", BackupKindRestoreNew, "copy2", "succeeded", h(-300))
	older.SourceVMID = "w"
	replace := run("r2", BackupKindRestoreReplace, "d", "succeeded", h(-50))
	failed := run("r3", BackupKindRestoreReplace, "k", "failed", h(-10))
	foreign := run("foreign", BackupKindRestoreNew, "", "succeeded", h(-1))
	foreign.SourceVMID, foreign.ForeignSource = "k", true
	warned := run("r4", BackupKindRestoreReplace, "l", "succeeded", h(-10))
	warned.Error = "a disk was slow"
	appRestore := run("r5", BackupKindAppRestoreRecreate, "", "succeeded", h(-20))
	appRestore.AppID = "app1"
	src := BackupWorkloadSource{
		Workloads: []BackupWorkload{vmWorkload("w", "web", ""), vmWorkload("d", "db", ""), vmWorkload("k", "desk", ""), vmWorkload("l", "lone", ""), vmWorkload("copy", "copy", ""), app},
		Runs:      []BackupRun{older, asNew, replace, failed, warned, appRestore, foreign},
		Points: []BackupRecoveryPoint{
			ownPoint("pw", "w", h(-2), BackupTypeIncremental, 1), ownPoint("pd", "d", h(-3), BackupTypeFull, 1),
			ownPoint("pk", "k", h(-4), BackupTypeFull, 1), ownPoint("pl", "l", h(-5), BackupTypeFull, 1),
			{ID: "pa", RepositoryID: "repo", SourceKind: BackupSourceApp, SourceAppID: "app1", CapturedAt: h(-2), Own: true},
		},
	}
	src.Points = append(src.Points, BackupRecoveryPoint{ID: "foreign", SourceVMID: "w"})
	ApplyBackupRestoreTests(src.Points, src.Runs)
	if at := src.Points[0].RestoreTestedAt; at == nil || !at.Equal(asNew.UpdatedAt) ||
		src.Points[2].RestoreTestedAt != nil || src.Points[5].RestoreTestedAt != nil {
		t.Fatalf("catalog credited the wrong workload: %+v", src.Points)
	}
	page := BackupWorkloads(src, mustQuery(t, "sort=name", false))
	tested := map[string]string{}
	for _, item := range page.Items {
		if item.RestoreTestedAt != nil {
			tested[item.Name] = item.RestoreTestedAt.Format(time.RFC3339)
		}
		if item.Tested != 0 {
			t.Errorf("%s: no listed point was restored, tested = %d", item.Name, item.Tested)
		}
	}
	want := map[string]string{
		"web":   h(-200).Add(time.Minute).Format(time.RFC3339),
		"db":    h(-50).Add(time.Minute).Format(time.RFC3339),
		"gitea": h(-20).Add(time.Minute).Format(time.RFC3339),
	}
	if fmt.Sprint(tested) != fmt.Sprint(want) {
		t.Fatalf("restore tested = %v, want %v", tested, want)
	}
	if got := fmt.Sprint(names(BackupWorkloads(src, mustQuery(t, "filter=never_tested&sort=name", false)))); got != "[desk lone]" {
		t.Fatalf("never tested = %s", got)
	}
	if got := fmt.Sprint(names(BackupWorkloads(src, mustQuery(t, "sort=tested", false)))); got != "[copy desk lone web db gitea]" {
		t.Fatalf("tested sort = %s", got)
	}
	// On the timeline web's untested point carries its workload's test, and desk's point its failed restore.
	failed.RecoveryPointID, failed.Error = "pk", "boom"
	src.Runs = append(src.Runs, failed)
	marks := map[string]string{}
	for _, slot := range BackupActivityFor(src, mustQuery(t, "from=2026-12-19T00:00:00Z&to=2026-12-20T00:00:00Z&slots=24", true), workloadNow).Slots {
		for _, item := range slot.Items {
			marks[item.Workload.Name] = fmt.Sprint(item.Tested, item.RestoreFailed, item.WorkloadTested)
		}
	}
	if marks["web"] != "false false true" || marks["desk"] != "false true false" || marks["lone"] != "false false false" {
		t.Fatalf("activity marks = %v", marks)
	}
	// A failed backup run of a tested workload is not a backup the workload's test covers.
	src.Runs = append(src.Runs, run("b9", BackupKindScheduled, "w", "failed", h(-7)))
	for _, slot := range BackupActivityFor(src, mustQuery(t, "from=2026-12-19T00:00:00Z&to=2026-12-20T00:00:00Z&slots=24", true), workloadNow).Slots {
		for _, item := range slot.Items {
			if item.Event == BackupEventFailed && item.WorkloadTested {
				t.Fatalf("failed event carries the workload's test: %+v", item)
			}
		}
	}
}

func TestBackupActivityBucketsAndPriority(t *testing.T) {
	src := workloadSource()
	// Five more successes in db's failure slot, so the slot hides some.
	for i := range 5 {
		src.Workloads = append(src.Workloads, vmWorkload(fmt.Sprint("x", i), fmt.Sprint("extra", i), "debian"))
		src.Points = append(src.Points, ownPoint(fmt.Sprint("e", i), fmt.Sprint("x", i), workloadNow.Add(-2*time.Hour+time.Duration(i)*time.Minute), BackupTypeFull, 1))
	}
	q := mustQuery(t, "from=2026-12-18T12:00:00Z&to=2026-12-20T00:00:00Z&slots=36", true)
	activity := BackupActivityFor(src, q, workloadNow)
	var done, failed, scheduled int
	var busy *BackupActivitySlot
	for i, slot := range activity.Slots {
		done += slot.Done
		failed += slot.Failed
		scheduled += slot.Scheduled
		if slot.Total != slot.Done+slot.Failed+slot.Scheduled || len(slot.Items) > BackupActivitySlotItems || len(slot.Items) != min(slot.Total, 3) {
			t.Fatalf("slot %+v", slot)
		}
		if slot.End.Sub(slot.Start) != time.Hour {
			t.Fatalf("slot width %v", slot.End.Sub(slot.Start))
		}
		if slot.Total == 6 {
			busy = &activity.Slots[i]
		}
	}
	// pw1 (30 h ago) is outside; pw2, pd1, pa and the five extras inside; db's failure; four next runs (p1: web, db, gitea).
	if done != 8 || failed != 1 || scheduled != 3 || activity.Workloads != 10 {
		t.Fatalf("done %d failed %d scheduled %d", done, failed, scheduled)
	}
	if busy == nil || busy.Items[0].Event != BackupEventFailed || busy.Items[0].Workload.Name != "db" || busy.FailedHidden != 0 {
		t.Fatalf("the failure must lead its slot: %+v", busy)
	}
	tested := false
	for _, slot := range activity.Slots {
		for _, item := range slot.Items {
			tested = tested || item.Tested && item.Workload.ID == "w"
		}
	}
	if !tested {
		t.Fatal("web's tested point is not marked")
	}
	if got := BackupActivityFor(src, mustQuery(t, "from=2026-12-18T12:00:00Z&to=2026-12-20T00:00:00Z&filter=failed", true), workloadNow); len(got.Slots) != 3 {
		t.Fatalf("failed filter slots = %+v", got.Slots)
	}
}

func TestBackupActivityHiddenFailuresAreCounted(t *testing.T) {
	src := BackupWorkloadSource{}
	for i := range 6 {
		id := fmt.Sprint("v", i)
		src.Workloads = append(src.Workloads, vmWorkload(id, id, ""))
		src.Runs = append(src.Runs, run(fmt.Sprint("r", i), BackupKindScheduled, id, "failed", workloadNow.Add(-time.Duration(i)*time.Minute)))
	}
	activity := BackupActivityFor(src, mustQuery(t, "from=2026-12-19T11:00:00Z&to=2026-12-19T13:00:00Z&slots=1", true), workloadNow)
	if len(activity.Slots) != 1 || activity.Slots[0].Failed != 6 || activity.Slots[0].FailedHidden != 3 {
		t.Fatalf("slots = %+v", activity.Slots)
	}
}

// TestBackupWorkloadsScale checks the budget: 1,000 workloads and 50,000 restore points
// answered well within 200 ms on the master.
func TestBackupWorkloadsScale(t *testing.T) {
	src := BackupWorkloadSource{}
	policy := BackupPolicy{ID: "p", Name: "Nightly", Enabled: true, RepositoryID: "repo", NextDispatchAt: workloadNow.Add(time.Hour)}
	for i := range 1000 {
		id := fmt.Sprintf("vm-%04d", i)
		src.Workloads = append(src.Workloads, vmWorkload(id, id, "debian"))
		policy.VMIDs = append(policy.VMIDs, id)
		for j := range 50 {
			at := workloadNow.Add(-time.Duration(j*24)*time.Hour - time.Duration(i)*time.Second)
			src.Points = append(src.Points, ownPoint(fmt.Sprintf("%s-%d", id, j), id, at, BackupTypeIncremental, 1<<30))
			if j < 10 {
				src.Runs = append(src.Runs, run(fmt.Sprintf("r-%s-%d", id, j), BackupKindScheduled, id, "succeeded", at))
			}
		}
	}
	src.Policies = []BackupPolicy{policy}
	if len(src.Points) != 50000 {
		t.Fatalf("points = %d", len(src.Points))
	}
	start := time.Now()
	page := BackupWorkloads(src, mustQuery(t, "sort=size&order=desc&limit=100", false))
	activity := BackupActivityFor(src, mustQuery(t, "from=2026-12-12T12:00:00Z&to=2026-12-20T18:00:00Z&slots=200", true), workloadNow)
	elapsed := time.Since(start)
	if page.Total != 1000 || len(page.Items) != 100 || len(activity.Slots) == 0 {
		t.Fatalf("total %d items %d slots %d", page.Total, len(page.Items), len(activity.Slots))
	}
	budget := 200 * time.Millisecond
	if testing.Short() || raceEnabled {
		budget *= 10
	}
	if elapsed > budget {
		t.Fatalf("summaries took %v, budget %v", elapsed, budget)
	}
	t.Logf("1,000 workloads, 50,000 points: %v", elapsed)
}
