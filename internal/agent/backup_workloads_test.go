// SPDX-License-Identifier: AGPL-3.0-only
package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

// The Backups page reads: the workload summary, the activity, and the catalog and run filters the
// details pane uses, answered from the master's own records over the stats channel.
func TestBackupSummaryReadsAndFilters(t *testing.T) {
	s := seedBackupMaster(t)
	seedCoreVM(t, s, "vm-1", "guest")
	policy := testPolicy()
	policy.ClusterID = s.State.ClusterID
	if err := saveClusterBackupPolicies(s, clusterBackupPoliciesState{Policies: map[string]protocol.BackupPolicy{policy.ID: policy}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	point := func(id string, at time.Time) protocol.BackupRecoveryPoint {
		return protocol.BackupRecoveryPoint{ID: id, Path: testBackupPointPath(s.State.ClusterID, id), RepositoryID: "repo-1", ClusterID: s.State.ClusterID,
			SourceVMID: "vm-1", SourceVMName: "guest", CapturedAt: at, Consistency: protocol.BackupCaptureStopped,
			ManifestSHA256: strings.Repeat("a", 64), SizeBytes: 100, Own: true}
	}
	writeTestListing(t, s, point("point-old", now.Add(-3*time.Hour)), point("point-new", now.Add(-time.Hour)))
	for i, run := range []protocol.BackupRun{
		{Kind: protocol.BackupKindScheduled, VMID: "vm-1", Status: "succeeded", RecoveryPointID: "point-old"},
		{Kind: protocol.BackupKindRestoreNew, VMID: "vm-1", Status: "succeeded", RecoveryPointID: "point-old"},
		{Kind: protocol.BackupKindScheduled, VMID: "vm-1", Status: "failed", Error: "repository write timed out"},
	} {
		at := now.Add(time.Duration(i-3) * time.Minute)
		run.OperationID, run.ClusterID, run.RepositoryID, run.Stage, run.CreatedAt, run.UpdatedAt = "run-"+string(rune('a'+i)), s.State.ClusterID, "repo-1", "done", at, at
		if err := saveClusterBackupRun(s, run); err != nil {
			t.Fatal(err)
		}
	}
	handler := statsChannelHandler(http.NotFoundHandler(), s)
	get := func(path string, status int, into any) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != status {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if into != nil && json.Unmarshal(w.Body.Bytes(), into) != nil {
			t.Fatalf("%s: %s", path, w.Body.String())
		}
	}

	var page protocol.BackupWorkloadPage
	get("/backup-workloads?filter=failed", 200, &page)
	if page.Total != 1 || page.AnsweredBy != s.State.HostID || page.Counts.Failed != 1 || page.Counts.All != 1 || len(page.Items) != 1 {
		t.Fatalf("workloads: %#v", page)
	}
	w := page.Items[0]
	if w.Kind != protocol.BackupWorkloadVM || w.Name != "guest" || w.OSID != "linux" || w.Policy == nil || w.Policy.ID != policy.ID ||
		w.Points != 2 || w.Tested != 1 || w.SizeBytes != 200 || w.LastRun == nil || w.LastRun.Status != "failed" || w.NextBackupAt == nil {
		t.Fatalf("workload row: %#v", w)
	}

	from, to := now.Add(-24*time.Hour), now.Add(12*time.Hour)
	var activity protocol.BackupActivity
	get("/backup-activity?"+url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}, "slots": {"36"}}.Encode(), 200, &activity)
	done, failed := 0, 0
	for _, slot := range activity.Slots {
		done, failed = done+slot.Done, failed+slot.Failed
	}
	if activity.AnsweredBy != s.State.HostID || done != 2 || failed != 1 {
		t.Fatalf("activity: %#v", activity)
	}

	var catalog protocol.BackupCatalogPage
	get("/backup-catalog?restore_test=passed", 200, &catalog)
	if catalog.Total != 1 || catalog.Items[0].ID != "point-old" || catalog.Items[0].RestoreTest == nil || catalog.Items[0].RestoreTest.Status != protocol.BackupRestoreTestPassed {
		t.Fatalf("tested points: %#v", catalog)
	}
	catalog = protocol.BackupCatalogPage{}
	get("/backup-catalog?restore_test=untested", 200, &catalog)
	if catalog.Total != 1 || catalog.Items[0].ID != "point-new" || catalog.Items[0].RestoreTest != nil {
		t.Fatalf("untested points: %#v", catalog)
	}
	generation := catalog.Generation
	get("/backup-catalog", 200, &catalog)
	unfiltered := catalog.Generation
	get("/backup-catalog?app_id=11111111-1111-4111-8111-111111111111", 200, &catalog)
	if catalog.Total != 0 {
		t.Fatalf("app filter: %#v", catalog)
	}

	var runs protocol.BackupRunPage
	get("/backup-runs?vm_id=vm-1&limit=2", 200, &runs)
	if runs.Total != 3 || len(runs.Items) != 2 || runs.NextCursor != "2" {
		t.Fatalf("runs by VM: %#v", runs)
	}
	get("/backup-runs?app_id=11111111-1111-4111-8111-111111111111", 200, &runs)
	if runs.Total != 0 {
		t.Fatalf("runs by app: %#v", runs)
	}

	// A restore finishing between pages changes what restore_test keeps, so the next page is refused.
	restore := protocol.BackupRun{OperationID: "run-d", ClusterID: s.State.ClusterID, RepositoryID: "repo-1", Kind: protocol.BackupKindRestoreNew,
		VMID: "vm-1", Status: "succeeded", RecoveryPointID: "point-new", Stage: "done", CreatedAt: now, UpdatedAt: now}
	if err := saveClusterBackupRun(s, restore); err != nil {
		t.Fatal(err)
	}
	get("/backup-catalog?restore_test=untested&cursor=0&generation="+generation, 409, nil)
	// Without that filter a restore changes no page, so the cursor stays good.
	get("/backup-catalog?cursor=0&generation="+unfiltered, 200, nil)

	for _, bad := range []string{"/backup-workloads?sort=owner", "/backup-workloads?limit=101", "/backup-workloads?from=x", "/backup-activity",
		"/backup-activity?from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z", "/backup-catalog?restore_test=maybe", "/backup-runs?limit=65"} {
		get(bad, 400, nil)
	}

	// Search finds an application's points by name, as the page's search box promises.
	app := point("point-app", now.Add(-2*time.Hour))
	app.SourceKind, app.SourceVMID, app.SourceVMName, app.SourceAppID, app.SourceAppName = protocol.BackupSourceApp, "", "", "11111111-1111-4111-8111-111111111111", "Gitea"
	writeTestListing(t, s, point("point-old", now.Add(-3*time.Hour)), point("point-new", now.Add(-time.Hour)), app)
	catalog = protocol.BackupCatalogPage{}
	get("/backup-catalog?search=gitea", 200, &catalog)
	if catalog.Total != 1 || catalog.Items[0].ID != "point-app" {
		t.Fatalf("app search: %#v", catalog)
	}

	// Unreadable run history only drops the restore-test label; the points stay listed.
	foreign := protocol.BackupRun{OperationID: "run-foreign", ClusterID: "other-cluster", RepositoryID: "repo-1", Kind: protocol.BackupKindScheduled,
		VMID: "vm-1", Status: "succeeded", Stage: "done", CreatedAt: now, UpdatedAt: now}
	if err := saveClusterBackupRun(s, foreign); err != nil {
		t.Fatal(err)
	}
	catalog = protocol.BackupCatalogPage{}
	get("/backup-catalog", 200, &catalog)
	if catalog.Total != 3 || catalog.Items[0].RestoreTest != nil || catalog.Items[2].RestoreTest != nil {
		t.Fatalf("catalog without history: %#v", catalog)
	}
	get("/backup-workloads", 503, nil)
	get("/backup-catalog?restore_test=passed", 503, nil)
}
