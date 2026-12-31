// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nexvirtualization/nex/internal/protocol"
)

func TestBackupPageRelayValidatesQueriesBeforeAskingCore(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	compact := protocol.ReportRequest{Version: protocol.Version, Sequence: 1,
		Inventory: &protocol.Inventory{Hostname: "core", Managed: &protocol.ManagedState{Membership: membership}}}
	a.report(cert, compact)
	if !a.c.hostFresh(master.HostID, false) {
		t.Fatal("compact report not adopted")
	}
	for _, path := range []string{
		"/api/v1/clusters/" + cluster + "/backup-runs?cursor=",
		"/api/v1/clusters/" + cluster + "/backup-runs?cursor=0",
		"/api/v1/clusters/" + cluster + "/backup-catalog?vm_id=" + strings.Repeat("x", 129),
		"/api/v1/clusters/" + cluster + "/backup-catalog?generation=" + strings.Repeat("a", 64),
	} {
		a.call("GET", path, nil, nil, 400)
	}
	oldWait := statsAgentWait
	statsAgentWait = 10 * time.Millisecond
	t.Cleanup(func() { statsAgentWait = oldWait })
	a.call("GET", "/api/v1/clusters/"+cluster+"/backup-runs", nil, nil, 503)
}

func TestBackupPageValidationRejectsForeignAndDuplicateRows(t *testing.T) {
	page := protocol.BackupRunPage{Generation: strings.Repeat("a", 64), Total: 2, Items: []protocol.BackupRun{
		{OperationID: "run-1", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: time.Now().UTC()},
		{OperationID: "run-1", Kind: protocol.BackupKindBackupNow, ClusterID: "cluster-1", RepositoryID: "repo-1", Stage: "failed", Status: "failed", CreatedAt: time.Now().UTC()},
	}}
	b, _ := json.Marshal(page)
	if validBackupRelayPage(b, "cluster-1", false) {
		t.Fatal("accepted duplicate backup run")
	}
	page.Items[1].OperationID = "run-2"
	page.Items[1].ClusterID = "other-cluster"
	b, _ = json.Marshal(page)
	if validBackupRelayPage(b, "cluster-1", false) {
		t.Fatal("accepted foreign-cluster backup run")
	}
	// A whole-job run's manual marker is relayed with the page.
	page.Items[1].ClusterID, page.Items[1].Manual = "cluster-1", true
	b, _ = json.Marshal(page)
	if !validBackupRelayPage(b, "cluster-1", false) {
		t.Fatal("rejected a manual backup run")
	}
}

// Live progress is an observation relayed unchanged; only a malformed list fails the page.
func TestBackupPageValidationChecksLiveProgress(t *testing.T) {
	now := time.Now().UTC()
	page := protocol.BackupRunPage{Generation: strings.Repeat("a", 64), Progress: []protocol.BackupProgress{
		{OperationID: "run-1", Phase: "upload", DoneBytes: 512, TotalBytes: 1024, BytesPerSecond: 256, ObservedAt: now},
		{OperationID: "run-2", Phase: "capture", DoneBytes: 64, ObservedAt: now},
	}}
	valid := func() bool {
		b, _ := json.Marshal(page)
		return validBackupRelayPage(b, "cluster-1", false)
	}
	if !valid() {
		t.Fatal("rejected valid live progress")
	}
	page.Progress[1].OperationID = "run-1"
	if valid() {
		t.Fatal("accepted duplicate live progress")
	}
	page.Progress[1].OperationID = "run-2"
	page.Progress[1].Phase = "unknown"
	if valid() {
		t.Fatal("accepted invalid live progress")
	}
	page.Progress[1].Phase = "capture"
	for len(page.Progress) < protocol.MaxBackupRunPageProgress {
		page.Progress = append(page.Progress, protocol.BackupProgress{OperationID: fmt.Sprintf("run-%d", len(page.Progress)+1), Phase: "verify", ObservedAt: now})
	}
	if !valid() {
		t.Fatal("rejected a full live progress list")
	}
	page.Progress = append(page.Progress, protocol.BackupProgress{OperationID: "run-overflow", Phase: "verify", ObservedAt: now})
	if valid() {
		t.Fatal("accepted oversized live progress list")
	}
}

// The catalogue holds every cluster's points in a shared repository; only invalid or duplicate rows fail.
func TestBackupCatalogRelayPassesForeignPoints(t *testing.T) {
	own := protocol.BackupRecoveryPoint{ID: "point-1", RepositoryID: "repo-1", ClusterID: "cluster-1", Path: "lab/cluster-1/vms/web/point-1", SourceVMID: "vm-1",
		CapturedAt: time.Now().UTC(), Consistency: "stopped", ManifestSHA256: strings.Repeat("b", 64)}
	foreign := own
	foreign.ID, foreign.ClusterID, foreign.Path = "point-2", "cluster-2", "lab/cluster-2/vms/web/point-2"
	page := protocol.BackupCatalogPage{Generation: strings.Repeat("a", 64), Total: 2, Items: []protocol.BackupRecoveryPoint{own, foreign}}
	b, _ := json.Marshal(page)
	if !validBackupRelayPage(b, "cluster-1", true) {
		t.Fatal("rejected another cluster's recovery point")
	}
	page.Items[1].ID, page.Items[1].Path = "point-1", "lab/cluster-2/vms/web/point-1"
	b, _ = json.Marshal(page)
	if validBackupRelayPage(b, "cluster-1", true) {
		t.Fatal("accepted duplicate recovery point")
	}
	page.Items[1].ID, page.Items[1].Path = "point-2", "../point-2"
	b, _ = json.Marshal(page)
	if validBackupRelayPage(b, "cluster-1", true) {
		t.Fatal("accepted traversal recovery point path")
	}
}

// TestBackupPageRelayMapsCoreStatuses drives relayed pages through a real stats channel.
func TestBackupPageRelayMapsCoreStatuses(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	sequence := uint64(0)
	report := func() protocol.ReportResponse {
		sequence++
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)}})
	}
	report()
	a.call("GET", "/api/v1/clusters/no-such-cluster/backup-catalog", nil, nil, 404)
	a.call("GET", "/api/v1/clusters/no-such-cluster/backup-repositories", nil, nil, 404)

	base := "/api/v1/clusters/" + cluster + "/backup-catalog"
	relay, done := startStatsRelay(t, a, master.HostID, report, base+"?vm_id=vm-1")
	query, answer, result := relay.query, relay.answer, relay.result
	point := protocol.BackupRecoveryPoint{ID: "point-1", RepositoryID: "repo-1", ClusterID: cluster, Path: "lab/" + cluster + "/vms/vm-1/point-1", SourceVMID: "vm-1",
		CapturedAt: time.Now().UTC(), Consistency: "stopped", ManifestSHA256: strings.Repeat("b", 64)}
	foreign := point
	foreign.ID, foreign.ClusterID, foreign.Path = "point-2", "other-cluster", "lab/other-cluster/vms/vm-1/point-2"
	foreign.BackupType = protocol.BackupTypeIncremental
	foreign.Chain = protocol.BackupChain{RootID: "point-root", ParentID: "point-root", Depth: 1}
	generation := strings.Repeat("a", 64)
	body, _ := json.Marshal(protocol.BackupCatalogPage{Generation: generation, Total: 3, Items: []protocol.BackupRecoveryPoint{point, foreign}, NextCursor: "2", OwnTotal: 1, OwnBackupTimes: []time.Time{}})
	if req := answer(200, string(body)); req.URL.Query().Get("vm_id") != "vm-1" {
		t.Fatalf("filter not relayed: %s", req.URL)
	}
	var page protocol.BackupCatalogPage
	read(t, result(done, 200), &page)
	if len(page.Items) != 2 || page.Items[1] != foreign || page.NextCursor != "2" || page.Total != 3 || page.OwnTotal != 1 {
		t.Fatalf("relayed page %#v", page)
	}
	for _, c := range []struct {
		path       string
		core, want int
	}{
		{base, 503, 503}, // catalog unreadable is not an invalid page
		{base, 409, 503}, // a first page cannot conflict: the host is no longer master
		{base + "?cursor=1&generation=" + generation, 409, 409}, // generation changed
		{base + "?cursor=1&generation=" + generation, 400, 400},
	} {
		done = query(c.path)
		answer(c.core, `backup history`)
		result(done, c.want)
	}
	a.c.mu.Lock()
	a.c.seen[master.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	if body := a.call("GET", base, nil, nil, 503).Body.String(); strings.Contains(body, "changed") {
		t.Fatalf("stale master reported as changed history: %s", body)
	}
}

// Backup pages are read from the repositories, so while the master is not reporting the first
// reporting member by host ID answers them, and its page is relayed as it is.
func TestBackupReadsFollowAReportingMember(t *testing.T) {
	a := newClient(t)
	site := a.site()
	master := a.enroll(a.token(site, ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	members := []protocol.EnrollResponse{a.enroll(a.token(site, ""), csr(t)), a.enroll(a.token(site, ""), csr(t))}
	slices.SortFunc(members, func(x, y protocol.EnrollResponse) int { return strings.Compare(x.HostID, y.HostID) })
	membership := &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
		{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}
	for i, member := range members {
		if _, err := a.c.db.Exec("UPDATE hosts SET cluster_id=? WHERE id=?", cluster, member.HostID); err != nil {
			t.Fatal(err)
		}
		membership.Members = append(membership.Members, protocol.ClusterMember{HostID: member.HostID, Hostname: member.HostID, CertificateSHA256: strings.Repeat(string(rune('b'+i)), 64), Generation: 1, Status: "ready"})
	}
	caps := []string{}
	reporter := func(host protocol.EnrollResponse, state *protocol.ManagedState) func() protocol.ReportResponse {
		sequence := uint64(0)
		return func() protocol.ReportResponse {
			sequence++
			return a.report(certificate(t, host.CertificatePEM), protocol.ReportRequest{Version: protocol.Version, Sequence: sequence, Capabilities: caps,
				Inventory: &protocol.Inventory{Hostname: host.HostID, Managed: state}})
		}
	}
	masterState := hostDefaults(master.HostID)
	masterState.Membership = membership
	reportMaster := reporter(master, masterState)
	reportMaster()
	reportMember := reporter(members[0], hostDefaults(members[0].HostID))
	reportMember()
	reporter(members[1], hostDefaults(members[1].HostID))()
	stale := func(host string) {
		a.c.mu.Lock()
		a.c.seen[host] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
		a.c.mu.Unlock()
	}
	runs := "/api/v1/clusters/" + cluster + "/backup-runs"
	page := func(host string) string {
		return `{"generation":"` + strings.Repeat("a", 64) + `","total":0,"items":[],"answered_by":"` + host + `"}`
	}

	// A master that lost power still counts as reporting for a while, but it never opens its
	// channel, so the first reporting member answers instead, after a short wait rather than
	// the full channel wait.
	oldWait := backupMasterWait
	backupMasterWait = 300 * time.Millisecond
	t.Cleanup(func() { backupMasterWait = oldWait })

	// A browser that gives up during the master's wait is not answered by a member.
	cancelled, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest("GET", "https://nex.test"+runs, nil).WithContext(cancelled)
	request.AddCookie(a.cookie)
	served := make(chan struct{})
	go func() { a.c.Handler().ServeHTTP(httptest.NewRecorder(), request); close(served) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-served
	if asked := reportMember().StatsChannels; len(asked) != 0 {
		t.Fatal("a cancelled read asked the member")
	}

	member := newStatsRelay(t, a, members[0].HostID, reportMember)
	done := member.query(runs)
	member.connect(member.token())
	member.answer(200, page(members[0].HostID))
	if body := member.result(done, 200).Body.String(); !strings.Contains(body, `"answered_by":"`+members[0].HostID+`"`) {
		t.Fatalf("member's page while the master is silent: %s", body)
	}

	// A master that dials after the read stopped waiting still attaches, and the next read uses it.
	relay := newStatsRelay(t, a, master.HostID, reportMaster)
	relay.connect(relay.token())
	done = relay.query(runs)
	relay.answer(200, page(master.HostID))
	if body := relay.result(done, 200).Body.String(); !strings.Contains(body, `"answered_by":"`+master.HostID+`"`) {
		t.Fatalf("fresh master's page: %s", body)
	}
	// An attached master is not cut off by the short wait while it answers.
	done = relay.query(runs)
	time.Sleep(2 * backupMasterWait)
	relay.answer(200, page(master.HostID))
	if body := relay.result(done, 200).Body.String(); !strings.Contains(body, `"answered_by":"`+master.HostID+`"`) {
		t.Fatalf("slow master's page: %s", body)
	}

	// A master still starting up answers 503, so the first reporting member answers instead.
	masterRelay := relay
	done = masterRelay.query(runs)
	// Only the master, which a member can stand in for, is told so.
	if req := masterRelay.answer(503, `{"error":"starting"}`); req.URL.Query().Get(protocol.BackupMemberFallbackQuery) != "1" {
		t.Fatalf("asked the master %s", req.URL)
	}
	if req := member.answer(200, page(members[0].HostID)); req.URL.Query().Has(protocol.BackupMemberFallbackQuery) {
		t.Fatalf("asked the member %s", req.URL)
	}
	if body := member.result(done, 200).Body.String(); !strings.Contains(body, `"answered_by":"`+members[0].HostID+`"`) {
		t.Fatalf("fallback member's page: %s", body)
	}

	stale(master.HostID)
	relay = member
	done = relay.query(runs)
	if req := relay.answer(200, page(members[0].HostID)); req.URL.Path != "/backup-runs" {
		t.Fatalf("asked the member %s", req.URL)
	}
	if body := relay.result(done, 200).Body.String(); !strings.Contains(body, `"answered_by":"`+members[0].HostID+`"`) {
		t.Fatalf("member's page: %s", body)
	}
	for _, c := range []struct{ path, core string }{
		{"/api/v1/clusters/" + cluster + "/backup-catalog", "/backup-catalog"},
		{"/api/v1/clusters/" + cluster + "/backup-repositories/repo-a/files", "/backup-files"},
		{"/api/v1/clusters/" + cluster + "/protection-summary", "/protection-summary"},
	} {
		done = relay.query(c.path)
		if req := relay.answer(503, `{"error":"busy"}`); req.URL.Path != c.core {
			t.Fatalf("%s asked the member %s", c.path, req.URL)
		}
		relay.result(done, 503)
	}
	// Orphan cleanup feeds a delete, so only the master answers it.
	if body := a.call("GET", "/api/v1/clusters/"+cluster+"/backup-repositories/repo-a/orphans", nil, nil, 503).Body.String(); !strings.Contains(body, "cluster master is offline") {
		t.Fatalf("orphans without the master: %s", body)
	}

	// A member's cached protection summary is not shown once the master answers again.
	summary := "/api/v1/clusters/" + cluster + "/protection-summary"
	summaryFrom := func(host string) string {
		return `{"cluster_id":"` + cluster + `","vms":{},"apps":{},"answered_by":"` + host + `"}`
	}
	done = relay.query(summary)
	relay.answer(200, summaryFrom(members[0].HostID))
	relay.result(done, 200)
	reportMaster()
	done = masterRelay.query(summary)
	masterRelay.answer(200, summaryFrom(master.HostID))
	if body := masterRelay.result(done, 200).Body.String(); !strings.Contains(body, `"answered_by":"`+master.HostID+`"`) {
		t.Fatalf("summary once the master is back: %s", body)
	}

	stale(master.HostID)
	stale(members[0].HostID)
	stale(members[1].HostID)
	if body := a.call("GET", runs, nil, nil, 503).Body.String(); !strings.Contains(body, "no host of this cluster is reporting") {
		t.Fatalf("nothing reporting: %s", body)
	}
}

func TestBackupPolicyUpdateNeedsKnownCluster(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	policy := protocol.BackupPolicy{ID: "policy-1", ScheduleID: "schedule-1", ClusterID: cluster, Name: "Nightly", Enabled: true, RepositoryID: "repo-1",
		CaptureMode: protocol.BackupCaptureStopped, TimeZone: "UTC", Rule: protocol.BackupScheduleRule{Frequency: "daily", Hour: 2},
		VMIDs: []string{"vm-1"}, Retention: protocol.BackupRetention{KeepLatest: 7}, Revision: 3}
	managed := &protocol.ManagedState{BackupPolicies: []protocol.BackupPolicy{policy}, BackupPoliciesReported: true,
		Membership: &protocol.ClusterMembership{ClusterID: cluster, MasterHostID: master.HostID, Generation: 1, Members: []protocol.ClusterMember{
			{HostID: master.HostID, Hostname: master.HostID, CertificateSHA256: strings.Repeat("a", 64), Generation: 1, Status: "ready"}}}}
	a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: 1, Inventory: &protocol.Inventory{Hostname: "core", Managed: managed}})
	body := map[string]any{"request_id": "policy-update-1", "expected_revision": 3, "name": "Nightly", "enabled": true, "repository_id": "repo-2",
		"time_zone": "UTC", "rule": map[string]any{"frequency": "daily", "hour": 2, "minute": 0}, "vm_ids": []string{"vm-1"}, "retention": map[string]any{"keep_latest": 7}}
	path := "/api/v1/clusters/" + cluster + "/backup-policies/policy-1"
	a.call("PUT", "/api/v1/clusters/no-such-cluster/backup-policies/policy-1", body, nil, 404)
	a.call("PUT", path, body, nil, 202)
}

// The Backups page summaries are relayed from Core after the Controller checks the query, and an
// answer that is not the expected bounded shape is refused.
func TestBackupSummaryRelay(t *testing.T) {
	a := newClient(t)
	master := a.enroll(a.token(a.site(), ""), csr(t))
	cluster := a.clusterOf(master.HostID)
	cert := certificate(t, master.CertificatePEM)
	sequence := uint64(0)
	report := func() protocol.ReportResponse {
		sequence++
		return a.report(cert, protocol.ReportRequest{Version: protocol.Version, Sequence: sequence,
			Inventory: &protocol.Inventory{Hostname: "core", Managed: hostDefaults(master.HostID)}})
	}
	report()
	base := "/api/v1/clusters/" + cluster
	a.call("GET", "/api/v1/clusters/no-such-cluster/backup-workloads", nil, nil, 404)
	for _, path := range []string{
		base + "/backup-workloads?sort=owner", base + "/backup-workloads?limit=0", base + "/backup-workloads?member_fallback=1",
		base + "/backup-workloads?from=2026-12-01T00:00:00Z", base + "/backup-activity", base + "/backup-activity?from=x&to=y",
	} {
		a.call("GET", path, nil, nil, 400)
	}

	relay, done := startStatsRelay(t, a, master.HostID, report, base+"/backup-workloads?filter=failed&kind=vm")
	page := protocol.BackupWorkloadPage{Total: 1, Counts: protocol.BackupWorkloadCounts{All: 2, Failed: 1}, Items: []protocol.BackupWorkload{{
		BackupWorkloadRef: protocol.BackupWorkloadRef{Kind: "vm", ID: "vm-1", Name: "web-01"}, LastRun: &protocol.BackupWorkloadRun{Status: "failed", Error: "write timed out"}, Points: 3,
	}}}
	body, _ := json.Marshal(page)
	if req := relay.answer(200, string(body)); req.URL.Path != "/backup-workloads" || req.URL.Query().Get("filter") != "failed" || req.URL.Query().Get("kind") != "vm" {
		t.Fatalf("query not relayed: %s", req.URL)
	}
	var got protocol.BackupWorkloadPage
	read(t, relay.result(done, 200), &got)
	if got.Total != 1 || got.Items[0].LastRun.Error != "write timed out" || got.Counts.Failed != 1 {
		t.Fatalf("relayed page %#v", got)
	}
	// An account with inventory.read but not config.read sees the rows without error text.
	admin := relay.a
	relay.a = scopedAccessClient(t, a, "reader", false, accessEntry{Scope: accessScope{ClusterID: cluster}, Permissions: []string{"inventory.read"}})
	done = relay.query(base + "/backup-workloads")
	relay.answer(200, string(body))
	if reply := relay.result(done, 200).Body.String(); strings.Contains(reply, "write timed out") || !strings.Contains(reply, "web-01") {
		t.Fatalf("summary projection: %s", reply)
	}
	relay.a = admin

	from, to := time.Now().UTC().Add(-24*time.Hour).Format(time.RFC3339), time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	done = relay.query(base + "/backup-activity?slots=40&from=" + from + "&to=" + to)
	activity := protocol.BackupActivity{Slots: []protocol.BackupActivitySlot{{Total: 5, Done: 5, Items: make([]protocol.BackupActivityItem, 3)}}}
	body, _ = json.Marshal(activity)
	if req := relay.answer(200, string(body)); req.URL.Path != "/backup-activity" || req.URL.Query().Get("slots") != "40" {
		t.Fatalf("activity query not relayed: %s", req.URL)
	}
	relay.result(done, 200)

	// More named items than a slot holds, or a negative count, is not Core's answer.
	activity.Slots[0].Items = make([]protocol.BackupActivityItem, 4)
	body, _ = json.Marshal(activity)
	done = relay.query(base + "/backup-activity?from=" + from + "&to=" + to)
	relay.answer(200, string(body))
	relay.result(done, 502)
	page.Counts.Paused = -1
	body, _ = json.Marshal(page)
	done = relay.query(base + "/backup-workloads")
	relay.answer(200, string(body))
	relay.result(done, 502)
	done = relay.query(base + "/backup-workloads")
	relay.answer(503, "backup history unavailable")
	relay.result(done, 503)

	a.c.mu.Lock()
	a.c.seen[master.HostID] = time.Now().Add(-2 * a.c.cfg.StaleAfter)
	a.c.mu.Unlock()
	a.call("GET", base+"/backup-workloads", nil, nil, 503)
}
